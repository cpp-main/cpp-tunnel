#include "module.h"

#include "dashboard.h"

#include <chrono>

#include <tbox/base/defines.h>
#include <tbox/base/json.hpp>
#include <tbox/base/log.h>
#include <tbox/http/common.h>
#include <tbox/http/server/server.h>
#include <tbox/network/ip_address.h>
#include <tbox/network/sockaddr.h>
#include <tbox/network/tcp_connection.h>
#include <tbox/util/fs.h>
#include <tbox/util/json.h>

#include "../common/config_util.h"

namespace cpp_tunnel {
namespace server {

namespace {


std::string Base64Encode(const std::string &text)
{
    static const char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    std::string out;
    out.reserve((text.size() + 2) / 3 * 4);

    size_t i = 0;
    while (i + 2 < text.size()) {
        const uint32_t value =
            (static_cast<uint32_t>(static_cast<uint8_t>(text[i])) << 16) |
            (static_cast<uint32_t>(static_cast<uint8_t>(text[i + 1])) << 8) |
            static_cast<uint32_t>(static_cast<uint8_t>(text[i + 2]));
        out.push_back(kTable[(value >> 18) & 0x3f]);
        out.push_back(kTable[(value >> 12) & 0x3f]);
        out.push_back(kTable[(value >> 6) & 0x3f]);
        out.push_back(kTable[value & 0x3f]);
        i += 3;
    }

    if (i < text.size()) {
        uint32_t value = static_cast<uint32_t>(static_cast<uint8_t>(text[i])) << 16;
        if (i + 1 < text.size())
            value |= static_cast<uint32_t>(static_cast<uint8_t>(text[i + 1])) << 8;
        out.push_back(kTable[(value >> 18) & 0x3f]);
        out.push_back(kTable[(value >> 12) & 0x3f]);
        out.push_back(i + 1 < text.size() ? kTable[(value >> 6) & 0x3f] : '=');
        out.push_back('=');
    }

    return out;
}

void FillDnsDefault(tbox::Json &js_dns)
{
    js_dns["hosts_file"] = "/etc/hosts";
    js_dns["enable_cache"] = true;
    js_dns["min_ttl"] = 1;
    js_dns["max_ttl"] = 86400;
    js_dns["negative_ttl"] = 30;
    js_dns["max_cache_entries"] = 1024;
}

bool ParseBindEndpoint(const std::string &text, ClientBindEndpoint &endpoint)
{
    return SplitHostPort(TrimWhitespace(text), endpoint.host, endpoint.port);
}

bool AppendBindEndpoint(std::vector<ClientBindEndpoint> &endpoints,
                        const ClientBindEndpoint &endpoint, std::string &error)
{
    if (endpoint.host.empty() || endpoint.port == 0) {
        error = "empty bind endpoint";
        return false;
    }

    for (const auto &item : endpoints) {
        if (item.host == endpoint.host && item.port == endpoint.port) {
            error = "duplicate bind endpoint: " + endpoint.host + ":" +
                    std::to_string(endpoint.port);
            return false;
        }
    }

    if (endpoints.size() >= kMaxClientBindEndpoints) {
        error = "too many bind endpoints";
        return false;
    }

    endpoints.push_back(endpoint);
    return true;
}

bool ParseBindArray(const tbox::Json &js_value,
                    std::vector<ClientBindEndpoint> &endpoints,
                    std::string &error)
{
    if (!js_value.is_array()) {
        error = "\"binds\" must be an array";
        return false;
    }

    endpoints.clear();
    for (const auto &item : js_value) {
        if (!item.is_string()) {
            error = "\"binds\" must contain strings";
            return false;
        }

        ClientBindEndpoint endpoint;
        if (!ParseBindEndpoint(item.get<std::string>(), endpoint)) {
            error = "invalid bind endpoint: " + item.get<std::string>();
            return false;
        }
        if (!AppendBindEndpoint(endpoints, endpoint, error))
            return false;
    }

    if (endpoints.empty()) {
        error = "\"binds\" must not be empty";
        return false;
    }
    return true;
}

bool InitDns(const tbox::Json &js, tbox::dns::Dns &dns)
{
    tbox::dns::Dns::Config cfg;

    if (tbox::util::json::HasObjectField(js, "dns")) {
        const auto &js_dns = js.at("dns");

        if (tbox::util::json::HasArrayField(js_dns, "servers")) {
            for (const auto &item : js_dns.at("servers")) {
                if (!item.is_string()) {
                    LogWarn("dns server is not a string, ignored");
                    continue;
                }

                tbox::network::IPAddress ip;
                const auto addr_str = item.get<std::string>();
                if (tbox::network::IPAddress::FromString(addr_str, ip))
                    cfg.servers.push_back(ip);
                else
                    LogWarn("invalid dns server: %s, ignored", addr_str.c_str());
            }
        }

        tbox::util::json::GetField(js_dns, "hosts_file", cfg.hosts_file);
        tbox::util::json::GetField(js_dns, "enable_cache", cfg.enable_cache);

        unsigned int value = 0;
        if (tbox::util::json::GetField(js_dns, "min_ttl", value))
            cfg.min_ttl = value;
        if (tbox::util::json::GetField(js_dns, "max_ttl", value))
            cfg.max_ttl = value;
        if (tbox::util::json::GetField(js_dns, "negative_ttl", value))
            cfg.negative_ttl = value;
        if (tbox::util::json::GetField(js_dns, "max_cache_entries", value))
            cfg.max_cache_entries = value;
    }

    return dns.initialize(cfg);
}

}

Module::Module(tbox::main::Context &ctx)
  : tbox::main::Module("tunnel-server", ctx)
  , tcp_acceptor_(new tbox::network::TcpRawAcceptor(ctx.loop()))
  , dns_(ctx.loop())
  , metrics_timer_(ctx.loop()->newTimerEvent())
{
    metrics_timer_->initialize(std::chrono::seconds(1), tbox::event::Event::Mode::kPersist);
    metrics_timer_->setCallback(std::bind(&Module::onMetricsTimer, this));

    reverse_manager_ = new ReverseManager(
        ctx.loop(),
        std::bind(&Module::sendReverseOpen, this, std::placeholders::_1, std::placeholders::_2, std::placeholders::_3),
        std::bind(&Module::closeReverseSession, this, std::placeholders::_1),
        std::bind(&Module::isBlacklisted, this, std::placeholders::_1,
                  std::placeholders::_2, std::placeholders::_3));
}

Module::~Module()
{
    CHECK_DELETE_RESET_OBJ(reverse_manager_);
    CHECK_DELETE_RESET_OBJ(web_server_);
    CHECK_DELETE_RESET_OBJ(metrics_timer_);
    CHECK_DELETE_RESET_OBJ(tcp_acceptor_);
}

void Module::onFillDefaultConfig(tbox::Json &js) const
{
    js["bind"] = "0.0.0.0:8443";
    js["backlog"] = 20;
    js["target"] = "";
    js["key"] = "";
    js["key_file"] = "";
    js["clients"] = tbox::Json::array();
    js["web_bind"] = "127.0.0.1:8080";
    js["web_username"] = "admin";
    js["web_password"] = "";
    js["blacklist_file"] = "";
    js["timeout"] = 10;

    tbox::Json &js_dns = js["dns"];
    FillDnsDefault(js_dns);
}

const std::string* ServerConfig::FindClientKey(const std::string &client_id) const
{
    for (const auto &client : clients) {
        if (client.id == client_id)
            return &client.key;
    }
    return nullptr;
}

std::string ServerConfig::FindClientName(const std::string &client_id) const
{
    for (const auto &client : clients) {
        if (client.id == client_id)
            return client.name.empty() ? client.id : client.name;
    }
    return client_id;
}

bool ServerConfig::GetClientBinds(const std::string &client_id,
                                  std::vector<ClientBindEndpoint> &binds) const
{
    for (const auto &client : clients) {
        if (client.id != client_id)
            continue;

        if (client.binds_set) {
            binds = client.binds;
            return !binds.empty();
        }
        break;
    }

    binds = client_binds;
    return !binds.empty();
}

bool Module::loadKey(const tbox::Json &js)
{
    std::string key;
    std::string key_file;
    tbox::util::json::GetField(js, "key", key);
    tbox::util::json::GetField(js, "key_file", key_file);

    key = TrimWhitespace(key);

    if (key.empty() && !key_file.empty()) {
        if (!LoadSecretFile(key_file, key)) {
            LogErr("read key_file fail: %s", key_file.c_str());
            return false;
        }
    }

    if (!key.empty() && key.size() < 16)
        LogWarn("legacy pre-shared key is shorter than 16 bytes; use a long random key");

    config_.key = key;
    return true;
}

bool Module::loadClients(const tbox::Json &js)
{
    config_.clients.clear();

    const auto it = js.find("clients");
    if (it == js.end())
        return true;

    if (!it->is_array()) {
        LogErr("\"clients\" must be an array");
        return false;
    }

    const auto &js_clients = *it;
    unsigned int index = 0;

    for (const auto &item : js_clients) {
        ++index;

        if (!item.is_object()) {
            LogErr("clients[%u] is not an object", index);
            return false;
        }

        std::string id;
        std::string name;
        std::string key;
        std::string key_file;
        std::string bind;
        tbox::util::json::GetField(item, "id", id);
        tbox::util::json::GetField(item, "name", name);
        tbox::util::json::GetField(item, "key", key);
        tbox::util::json::GetField(item, "key_file", key_file);
        tbox::util::json::GetField(item, "bind", bind);
        id = TrimWhitespace(id);
        name = TrimWhitespace(name);
        key = TrimWhitespace(key);
        bind = TrimWhitespace(bind);

        if (!IsValidClientId(id)) {
            LogErr("clients[%u] has invalid id; expect 1..64 printable bytes", index);
            return false;
        }

        if (name.empty())
            name = id;
        else if (!IsValidClientId(name)) {
            LogErr("client %s has invalid name; expect 1..64 printable bytes",
                   id.c_str());
            return false;
        }

        if (config_.FindClientKey(id) != nullptr) {
            LogErr("duplicate client id: %s", id.c_str());
            return false;
        }

        std::vector<ClientBindEndpoint> binds;
        bool binds_set = false;
        const auto binds_it = item.find("binds");
        if (binds_it != item.end()) {
            std::string bind_error;
            if (!ParseBindArray(*binds_it, binds, bind_error)) {
                LogErr("client %s: %s", id.c_str(), bind_error.c_str());
                return false;
            }
            binds_set = true;
        } else if (!bind.empty()) {
            ClientBindEndpoint endpoint;
            std::string bind_error;
            if (!ParseBindEndpoint(bind, endpoint) ||
                !AppendBindEndpoint(binds, endpoint, bind_error)) {
                LogErr("client %s has invalid \"bind\": %s", id.c_str(), bind.c_str());
                return false;
            }
            binds_set = true;
        }

        if (key.empty() && !key_file.empty()) {
            if (!LoadSecretFile(key_file, key)) {
                LogErr("read key_file fail for client %s: %s",
                       id.c_str(), key_file.c_str());
                return false;
            }
        }

        if (key.empty()) {
            LogErr("client %s has no key; set \"key\" or \"key_file\"", id.c_str());
            return false;
        }

        if (key.size() < 16)
            LogWarn("client %s key is shorter than 16 bytes", id.c_str());

        ClientCredential client;
        client.id = id;
        client.name = name;
        client.key = key;
        client.binds_set = binds_set;
        client.binds = binds;
        config_.clients.push_back(client);
    }

    return true;
}

bool Module::onInit(const tbox::Json &js)
{
    tbox::util::json::GetField(js, "bind", config_.bind);
    tbox::util::json::GetField(js, "backlog", config_.backlog);
    tbox::util::json::GetField(js, "timeout", config_.timeout_seconds);

    std::string target;
    if (tbox::util::json::GetField(js, "target", target) && !target.empty()) {
        if (!SplitHostPort(target, config_.target_host, config_.target_port)) {
            LogErr("invalid \"target\", expect host:port");
            return false;
        }
    } else {
        config_.target_host.clear();
        config_.target_port = 0;
    }

    if (config_.timeout_seconds <= 0)
        config_.timeout_seconds = 10;

    const auto client_binds_it = js.find("client_binds");
    if (client_binds_it != js.end()) {
        std::string bind_error;
        if (!ParseBindArray(*client_binds_it, config_.client_binds, bind_error)) {
            LogErr("invalid \"client_binds\": %s", bind_error.c_str());
            return false;
        }
    }

    tbox::util::json::GetField(js, "web_bind", config_.web_bind);
    config_.web_bind = TrimWhitespace(config_.web_bind);
    tbox::util::json::GetField(js, "web_username", config_.web_username);
    tbox::util::json::GetField(js, "web_password", config_.web_password);
    tbox::util::json::GetField(js, "blacklist_file", config_.blacklist_file);
    config_.web_username = TrimWhitespace(config_.web_username);
    config_.blacklist_file = TrimWhitespace(config_.blacklist_file);
    if (config_.web_username.empty())
        config_.web_username = "admin";

    if (!config_.web_password.empty()) {
        web_auth_value_ = "Basic " +
            Base64Encode(config_.web_username + ":" + config_.web_password);
    } else {
        web_auth_value_.clear();
    }

    if (!loadKey(js) || !loadClients(js))
        return false;

    if (config_.key.empty() && config_.clients.empty()) {
        LogErr("no client key configured; set \"key\" or a non-empty \"clients\" list");
        return false;
    }

    config_.target_is_ip =
        tbox::network::IPAddress::FromString(config_.target_host, config_.target_ip);

    LogInfo("tunnel server: bind=%s, target=%s:%u, target_type=%s",
            config_.bind.c_str(), config_.target_host.c_str(),
            static_cast<unsigned int>(config_.target_port),
            config_.target_is_ip ? "ip" : "domain");
    LogInfo("auth: shared-key(v1)=%s, client-list(v2)=%u",
            config_.key.empty() ? "disabled" : "enabled",
            static_cast<unsigned int>(config_.clients.size()));
    LogInfo("client bind endpoints: %u, web: %s",
            static_cast<unsigned int>(config_.client_binds.size()),
            config_.web_bind.empty() ? "disabled" : config_.web_bind.c_str());
    for (const auto &endpoint : config_.client_binds)
        LogInfo("default client bind: %s:%u", endpoint.host.c_str(),
                static_cast<unsigned int>(endpoint.port));

    for (const auto &client : config_.clients)
        LogInfo("authorized client: %s (%s)", client.name.c_str(), client.id.c_str());

    LogInfo("blacklist file: %s",
            config_.blacklist_file.empty() ? "disabled (memory only)"
                                           : config_.blacklist_file.c_str());
    loadBlacklist();

    if (!tcp_acceptor_->initialize(
            tbox::network::SockAddr::FromString(config_.bind), config_.backlog)) {
        LogErr("tcp_acceptor initialize fail");
        return false;
    }

    using namespace std::placeholders;
    tcp_acceptor_->setNewConnectionCallback(
        std::bind(&Module::onNewConnection, this, _1));

    if (!InitDns(js, dns_)) {
        LogErr("dns initialize fail");
        return false;
    }

    if (!initWeb())
        LogErr("web monitor disabled due to initialization failure");

    return true;
}

bool Module::initWeb()
{
    if (config_.web_bind.empty())
        return true;

    const auto bind_addr = tbox::network::SockAddr::FromString(config_.web_bind);
    if (bind_addr.type() != tbox::network::SockAddr::kIPv4) {
        LogErr("invalid web_bind: %s", config_.web_bind.c_str());
        return false;
    }

    web_server_ = new tbox::http::server::Server(ctx().loop());
    if (!web_server_->initialize(bind_addr, 4)) {
        LogErr("web server bind fail: %s", config_.web_bind.c_str());
        CHECK_DELETE_RESET_OBJ(web_server_);
        return false;
    }

    web_server_->use(
        [this](tbox::http::server::ContextSptr ctx,
               const tbox::http::server::NextFunc &next) {
            const auto &path = ctx->req().url.path;
            if (path == "/" || path == "/api/stats" || path == "/api/blacklist") {
                onHttpRequest(ctx);
                return;
            }
            next();
        });

    return true;
}

bool Module::checkWebAuth(const tbox::http::server::ContextSptr &ctx) const
{
    if (web_auth_value_.empty())
        return true;

    const auto &headers = ctx->req().headers;
    const auto it = tbox::http::FindHeader(headers, "Authorization");
    return it != headers.end() && it->second == web_auth_value_;
}

void Module::onHttpRequest(tbox::http::server::ContextSptr ctx)
{
    if (!checkWebAuth(ctx)) {
        ctx->res().status_code = tbox::http::StatusCode::k401_Unauthorized;
        ctx->res().headers["WWW-Authenticate"] = "Basic realm=\"cpp-tunnel\"";
        ctx->res().headers["Content-Type"] = "text/plain; charset=utf-8";
        ctx->res().body = "Authentication required\n";
        return;
    }

    const auto &path = ctx->req().url.path;

    if (path == "/api/blacklist") {
        handleBlacklistRequest(ctx);
        return;
    }

    if (path == "/api/stats") {
        ctx->res().status_code = tbox::http::StatusCode::k200_OK;
        ctx->res().headers["Content-Type"] = "application/json; charset=utf-8";
        ctx->res().headers["Cache-Control"] = "no-store";
        ctx->res().body = buildStatsJson();
        return;
    }

    if (path == "/") {
        ctx->res().status_code = tbox::http::StatusCode::k200_OK;
        ctx->res().headers["Content-Type"] = "text/html; charset=utf-8";
        ctx->res().body = GetDashboardHtml();
        return;
    }

    ctx->res().status_code = tbox::http::StatusCode::k404_NotFound;
    ctx->res().body = "Not Found";
}

std::string Module::buildStatsJson()
{
    tbox::Json root;
    root["uptime_seconds"] = static_cast<double>(ctx().running_time().count()) / 1000.0;

    uint64_t up_bytes = cumulative_up_bytes_;
    uint64_t down_bytes = cumulative_down_bytes_;
    double up_kb_s = 0;
    double down_kb_s = 0;
    size_t active = 0;

    tbox::Json sessions = tbox::Json::array();

    session_cabinet_.foreach(
        [&](Session *session) {
            if (session == nullptr || session->IsControlSession())
                return;

            SessionStats stats;
            session->FillStats(stats);

            up_bytes += stats.up_bytes;
            down_bytes += stats.down_bytes;
            up_kb_s += stats.up_kb_s;
            down_kb_s += stats.down_kb_s;
            ++active;

            tbox::Json row;
            row["client_id"] = stats.client_id;
            row["client_name"] = stats.client_name;
            row["channel"] = stats.channel;
            row["peer"] = stats.peer;
            row["client_ip"] = stats.client_ip;
            row["source"] = stats.source;
            row["source_ip"] = stats.source_ip;
            row["remote"] = stats.remote;
            row["proto"] = stats.proto;
            row["direction"] = stats.direction;
            row["state"] = stats.state;
            row["protocol_version"] = stats.protocol_version;
            row["presence"] = stats.presence;
            row["up_bytes"] = stats.up_bytes;
            row["down_bytes"] = stats.down_bytes;
            row["up_kb_s"] = stats.up_kb_s;
            row["down_kb_s"] = stats.down_kb_s;
            row["duration_seconds"] = stats.duration_seconds;
            sessions.push_back(row);
        });

    tbox::Json summary;
    summary["active_sessions"] = static_cast<uint64_t>(active);
    summary["up_bytes"] = up_bytes;
    summary["down_bytes"] = down_bytes;
    summary["up_kb_s"] = up_kb_s;
    summary["down_kb_s"] = down_kb_s;

    tbox::Json blacklist = tbox::Json::array();
    for (const auto &item : blacklists_) {
        for (const auto &ip : item.second) {
            tbox::Json entry;
            entry["client_id"] = item.first.first;
            entry["channel"] = item.first.second;
            entry["ip"] = ip;
            blacklist.push_back(entry);
        }
    }

    root["summary"] = summary;
    root["sessions"] = sessions;
    root["blacklist"] = blacklist;
    return root.dump(2);
}

bool Module::loadBlacklist()
{
    blacklists_.clear();

    if (config_.blacklist_file.empty())
        return true;

    if (!tbox::util::fs::IsFileExist(config_.blacklist_file)) {
        LogInfo("blacklist file not found, starting empty: %s",
                config_.blacklist_file.c_str());
        return true;
    }

    tbox::Json js;
    if (!tbox::util::json::Load(config_.blacklist_file, js) || !js.is_object()) {
        LogWarn("invalid blacklist file: %s", config_.blacklist_file.c_str());
        return false;
    }

    const auto entries_it = js.find("entries");
    if (entries_it == js.end() || !entries_it->is_array()) {
        LogWarn("invalid blacklist file: %s", config_.blacklist_file.c_str());
        return false;
    }

    size_t count = 0;
    for (const auto &item : *entries_it) {
        std::string client_id;
        std::string channel;
        std::string ip;
        if (!tbox::util::json::GetField(item, "client_id", client_id) ||
            !tbox::util::json::GetField(item, "channel", channel) ||
            !tbox::util::json::GetField(item, "ip", ip))
            continue;

        tbox::network::IPAddress addr;
        if (client_id.empty() || channel.empty() ||
            !tbox::network::IPAddress::FromString(ip, addr))
            continue;

        blacklists_[std::make_pair(client_id, channel)].insert(addr.toString());
        ++count;
    }

    LogInfo("loaded %u blacklist entries from %s",
            static_cast<unsigned int>(count), config_.blacklist_file.c_str());
    return true;
}

bool Module::saveBlacklist() const
{
    if (config_.blacklist_file.empty())
        return true;

    tbox::Json root;
    root["version"] = 1;
    tbox::Json entries = tbox::Json::array();
    for (const auto &item : blacklists_) {
        for (const auto &ip : item.second) {
            tbox::Json entry;
            entry["client_id"] = item.first.first;
            entry["channel"] = item.first.second;
            entry["ip"] = ip;
            entries.push_back(entry);
        }
    }
    root["entries"] = entries;

    const std::string text = root.dump(2) + "\n";
    const std::string tmp_path = config_.blacklist_file + ".tmp";
    if (!tbox::util::fs::WriteStringToTextFile(tmp_path, text, true)) {
        LogErr("write blacklist temp file fail: %s", tmp_path.c_str());
        return false;
    }
    if (!tbox::util::fs::Rename(tmp_path, config_.blacklist_file)) {
        LogErr("rename blacklist file fail: %s", config_.blacklist_file.c_str());
        return false;
    }
    return true;
}

bool Module::isBlacklisted(const std::string &client_id,
                           const std::string &channel,
                           const std::string &ip) const
{
    const auto it = blacklists_.find(std::make_pair(client_id, channel));
    return it != blacklists_.end() && it->second.count(ip) > 0;
}

bool Module::addBlacklist(const std::string &client_id,
                          const std::string &channel,
                          const std::string &ip)
{
    tbox::network::IPAddress addr;
    if (!tbox::network::IPAddress::FromString(ip, addr))
        return false;

    const std::string canonical_ip = addr.toString();
    auto &ips = blacklists_[std::make_pair(client_id, channel)];
    if (!ips.insert(canonical_ip).second)
        return true;

    saveBlacklist();
    LogNotice("blacklist add: client=%s, channel=%s, ip=%s",
              client_id.c_str(), channel.c_str(), canonical_ip.c_str());
    closeSessionsForBlacklist(client_id, channel, canonical_ip);
    return true;
}

bool Module::removeBlacklist(const std::string &client_id,
                             const std::string &channel,
                             const std::string &ip)
{
    tbox::network::IPAddress addr;
    if (!tbox::network::IPAddress::FromString(ip, addr))
        return false;

    const std::string canonical_ip = addr.toString();
    const auto it = blacklists_.find(std::make_pair(client_id, channel));
    if (it == blacklists_.end() || it->second.erase(canonical_ip) == 0)
        return true;

    if (it->second.empty())
        blacklists_.erase(it);

    saveBlacklist();
    LogNotice("blacklist remove: client=%s, channel=%s, ip=%s",
              client_id.c_str(), channel.c_str(), canonical_ip.c_str());
    return true;
}

void Module::closeSessionsForBlacklist(const std::string &client_id,
                                       const std::string &channel,
                                       const std::string &ip)
{
    std::vector<Session*> matched;
    session_cabinet_.foreach(
        [&](Session *session) {
            if (session == nullptr || session->IsPresence() ||
                session->IsControlSession())
                return;

            SessionStats stats;
            session->FillStats(stats);
            if (stats.direction == "reverse" && stats.client_id == client_id &&
                stats.channel == channel && stats.source_ip == ip)
                matched.push_back(session);
        });

    for (auto *session : matched)
        session->close();

    if (!matched.empty())
        LogNotice("blacklist closed %u session(s): client=%s, channel=%s, ip=%s",
                  static_cast<unsigned int>(matched.size()),
                  client_id.c_str(), channel.c_str(), ip.c_str());
}

void Module::handleBlacklistRequest(const tbox::http::server::ContextSptr &ctx)
{
    auto &res = ctx->res();
    res.headers["Content-Type"] = "application/json; charset=utf-8";
    res.headers["Cache-Control"] = "no-store";

    auto reply_error = [&](tbox::http::StatusCode code, const std::string &error) {
        tbox::Json js;
        js["ok"] = false;
        js["error"] = error;
        res.status_code = code;
        res.body = js.dump() + "\n";
    };

    if (ctx->req().method != tbox::http::Method::kPost) {
        res.headers["Allow"] = "POST";
        reply_error(tbox::http::StatusCode::k405_MethodNotAllowed,
                    "method not allowed");
        return;
    }

    const auto &headers = ctx->req().headers;
    const auto content_type = tbox::http::FindHeader(headers, "Content-Type");
    if (content_type == headers.end() ||
        content_type->second.compare(0, 16, "application/json") != 0) {
        reply_error(tbox::http::StatusCode::k415_UnsupportedMediaType,
                    "content type must be application/json");
        return;
    }

    tbox::Json js;
    if (!tbox::util::json::Parse(ctx->req().body, js) || !js.is_object()) {
        reply_error(tbox::http::StatusCode::k400_BadRequest, "invalid json body");
        return;
    }

    std::string action;
    std::string client_id;
    std::string channel;
    std::string ip;
    if (!tbox::util::json::GetField(js, "action", action) ||
        !tbox::util::json::GetField(js, "client_id", client_id) ||
        !tbox::util::json::GetField(js, "channel", channel) ||
        !tbox::util::json::GetField(js, "ip", ip) ||
        client_id.empty() || channel.empty() || ip.empty()) {
        reply_error(tbox::http::StatusCode::k400_BadRequest, "missing fields");
        return;
    }

    tbox::network::IPAddress addr;
    if (!tbox::network::IPAddress::FromString(ip, addr)) {
        reply_error(tbox::http::StatusCode::k400_BadRequest, "invalid ip");
        return;
    }
    ip = addr.toString();

    bool ok = false;
    if (action == "add") {
        ok = addBlacklist(client_id, channel, ip);
    } else if (action == "remove") {
        ok = removeBlacklist(client_id, channel, ip);
    } else {
        reply_error(tbox::http::StatusCode::k400_BadRequest, "invalid action");
        return;
    }

    if (!ok) {
        reply_error(tbox::http::StatusCode::k400_BadRequest, "invalid ip");
        return;
    }

    tbox::Json out;
    out["ok"] = true;
    res.status_code = tbox::http::StatusCode::k200_OK;
    res.body = out.dump() + "\n";
}

void Module::startMetrics()
{
    if (metrics_timer_ != nullptr && !metrics_timer_->isEnabled())
        metrics_timer_->enable();
}

void Module::onMetricsTimer()
{
    session_cabinet_.foreach([](Session *session) {
        if (session != nullptr)
            session->UpdateRates();
    });
}

bool Module::onStart()
{
    if (!tcp_acceptor_->start()) {
        LogErr("tcp_acceptor start fail");
        return false;
    }

    startMetrics();

    if (web_server_ != nullptr) {
        if (!web_server_->start())
            LogErr("web server start fail: %s", config_.web_bind.c_str());
        else
            LogInfo("web monitor: http://%s/ (auth=%s)", config_.web_bind.c_str(),
                    web_auth_value_.empty() ? "disabled" : "basic");
    }

    LogInfo("tunnel server started, listen: %s", config_.bind.c_str());
    return true;
}

void Module::onStop()
{
    if (metrics_timer_ != nullptr)
        metrics_timer_->disable();

    if (web_server_ != nullptr)
        web_server_->stop();

    tcp_acceptor_->stop();

    session_cabinet_.foreach([](Session *session) {
        session->stop();
        CHECK_DELETE_OBJ(session);
    });
    session_cabinet_.clear();
    reverse_session_tokens_.clear();
    CHECK_DELETE_RESET_OBJ(reverse_manager_);
}

void Module::onCleanup()
{
    if (web_server_ != nullptr) {
        web_server_->cleanup();
        CHECK_DELETE_RESET_OBJ(web_server_);
    }

    tcp_acceptor_->cleanup();
    dns_.cleanup();
}

void Module::toJson(tbox::Json &js) const
{
    tbox::main::Module::toJson(js);
    js["bind"] = config_.bind;
    js["target"] = config_.target_host.empty()
                       ? std::string()
                       : config_.target_host + ":" + std::to_string(config_.target_port);
    js["client_bind_count"] = config_.client_binds.size();
    js["web_bind"] = config_.web_bind;
    js["web_auth"] = !web_auth_value_.empty();
    js["timeout"] = config_.timeout_seconds;
    js["has_key"] = !config_.key.empty();
    js["client_count"] = config_.clients.size();
}

void Module::sendReverseOpen(Session::Token token, uint32_t reverse_id,
                             const std::string &channel)
{
    Session *session = session_cabinet_.at(token);
    if (session != nullptr && session->IsPresence())
        session->sendReverseOpen(reverse_id, channel);
}

void Module::closeReverseSession(uint32_t reverse_id)
{
    auto it = reverse_session_tokens_.find(reverse_id);
    if (it == reverse_session_tokens_.end())
        return;

    // session->close() 会同步回调 onReverseSessionClosed() 删除同一条记录，
    // 因此必须先摘下索引，避免回来后再 erase 已失效的迭代器。
    const Session::Token token = it->second;
    reverse_session_tokens_.erase(it);

    Session *session = session_cabinet_.at(token);
    if (session != nullptr)
        session->close();
}

void Module::onReverseSessionAttached(uint32_t reverse_id, Session::Token token)
{
    reverse_session_tokens_[reverse_id] = token;
}

void Module::onReverseSessionClosed(uint32_t reverse_id, Session::Token token)
{
    auto it = reverse_session_tokens_.find(reverse_id);
    if (it != reverse_session_tokens_.end() && it->second == token)
        reverse_session_tokens_.erase(it);
}

void Module::onNewConnection(tbox::network::TcpConnection *new_conn)
{
    auto new_token = session_cabinet_.alloc();
    auto new_session = new Session(ctx(), *this, new_token, new_conn);
    session_cabinet_.update(new_token, new_session);
    LogDbg("session number: %u", session_cabinet_.size());
    new_session->start();
}

void Module::onSessionClosed(Session::Token token)
{
    Session *session = session_cabinet_.at(token);
    if (session != nullptr && session->IsPresence() && reverse_manager_ != nullptr)
        reverse_manager_->Unregister(token);
    if (session != nullptr && !session->IsControlSession()) {
        SessionStats stats;
        session->FillStats(stats);
        cumulative_up_bytes_ += stats.up_bytes;
        cumulative_down_bytes_ += stats.down_bytes;
    }

    auto freed_session = session_cabinet_.free(token);
    LogDbg("session number: %u", session_cabinet_.size());
    ctx().loop()->runNext([freed_session] { CHECK_DELETE_OBJ(freed_session); });
}

}
}