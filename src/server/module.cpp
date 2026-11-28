#include "module.h"

#include <chrono>

#include <tbox/base/defines.h>
#include <tbox/base/json.hpp>
#include <tbox/base/log.h>
#include <tbox/http/server/server.h>
#include <tbox/network/ip_address.h>
#include <tbox/network/sockaddr.h>
#include <tbox/network/tcp_connection.h>
#include <tbox/util/json.h>

#include "../common/config_util.h"

namespace cpp_tunnel {
namespace server {

namespace {

const char kDashboardHtml[] = R"HTML(<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>cpp-tunnel monitor</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:#f5f7fb;color:#1f2937}
header{background:#111827;color:#fff;padding:16px 24px}
header h1{margin:0;font-size:20px}
main{padding:20px 24px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:18px}
.card{background:#fff;border-radius:10px;padding:14px 16px;box-shadow:0 1px 3px #0001}
.card .label{color:#6b7280;font-size:13px}
.card .value{font-size:24px;font-weight:650;margin-top:4px}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden;box-shadow:0 1px 3px #0001}
th,td{padding:10px 12px;border-bottom:1px solid #eef1f5;text-align:left;font-size:14px;white-space:nowrap}
th{background:#f9fafb;color:#4b5563;font-weight:600}
tr:last-child td{border-bottom:0}
.muted{color:#9ca3af}
.num{text-align:right;font-variant-numeric:tabular-nums}
.est{color:#047857;font-weight:600}
</style>
</head>
<body>
<header><h1>cpp-tunnel monitor</h1></header>
<main>
<div class="cards">
<div class="card"><div class="label">活动连接</div><div class="value" id="active">-</div></div>
<div class="card"><div class="label">总上行速度</div><div class="value" id="upspeed">-</div></div>
<div class="card"><div class="label">总下行速度</div><div class="value" id="downspeed">-</div></div>
<div class="card"><div class="label">累计上行</div><div class="value" id="uptotal">-</div></div>
<div class="card"><div class="label">累计下行</div><div class="value" id="downtotal">-</div></div>
</div>
<table>
<thead><tr>
<th>client_id</th><th>客户端地址</th><th>目标地址</th><th>状态</th><th>协议</th>
<th class="num">上行 KB/s</th><th class="num">下行 KB/s</th>
<th class="num">上行总量</th><th class="num">下行总量</th><th class="num">时长</th>
</tr></thead>
<tbody id="rows"><tr><td colspan="10" class="muted">loading...</td></tr></tbody>
</table>
</main>
<script>
function fmtBytes(n){
  if(n < 1024) return n + ' B';
  const u=['KB','MB','GB','TB']; let v=n/1024, i=0;
  while(v>=1024 && i<u.length-1){v/=1024;i++;}
  return v.toFixed(v>=100?0:1)+' '+u[i];
}
function fmtDuration(s){
  s=Math.floor(s); const h=Math.floor(s/3600), m=Math.floor((s%3600)/60), r=s%60;
  if(h) return h+'h '+m+'m'; if(m) return m+'m '+r+'s'; return r+'s';
}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
async function refresh(){
  try{
    const r=await fetch('/api/stats',{cache:'no-store'});
    const d=await r.json();
    const s=d.summary||{}, rows=d.sessions||[];
    document.getElementById('active').textContent=s.active_sessions||0;
    document.getElementById('upspeed').textContent=(s.up_kb_s||0).toFixed(1)+' KB/s';
    document.getElementById('downspeed').textContent=(s.down_kb_s||0).toFixed(1)+' KB/s';
    document.getElementById('uptotal').textContent=fmtBytes(s.up_bytes||0);
    document.getElementById('downtotal').textContent=fmtBytes(s.down_bytes||0);
    if(!rows.length){document.getElementById('rows').innerHTML='<tr><td colspan="10" class="muted">暂无连接</td></tr>';return;}
    document.getElementById('rows').innerHTML=rows.map(x=>`<tr>
      <td>${esc(x.client_id||'-')}</td><td>${esc(x.peer||'-')}</td>
      <td>${esc(x.target||'-')}</td><td class="${x.state==='established'?'est':''}">${esc(x.state||'-')}</td>
      <td>v${x.protocol_version||'?'}</td>
      <td class="num">${(x.up_kb_s||0).toFixed(1)}</td>
      <td class="num">${(x.down_kb_s||0).toFixed(1)}</td>
      <td class="num">${fmtBytes(x.up_bytes||0)}</td>
      <td class="num">${fmtBytes(x.down_bytes||0)}</td>
      <td class="num">${fmtDuration(x.duration_seconds||0)}</td>
    </tr>`).join('');
  }catch(e){
    document.getElementById('rows').innerHTML='<tr><td colspan="10" class="muted">获取状态失败: '+esc(e)+'</td></tr>';
  }
}
refresh(); setInterval(refresh, 1000);
</script>
</body>
</html>)HTML";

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
}

Module::~Module()
{
    CHECK_DELETE_RESET_OBJ(web_server_);
    CHECK_DELETE_RESET_OBJ(metrics_timer_);
    CHECK_DELETE_RESET_OBJ(tcp_acceptor_);
}

void Module::onFillDefaultConfig(tbox::Json &js) const
{
    js["bind"] = "0.0.0.0:8443";
    js["backlog"] = 20;
    js["target"] = "127.0.0.1:1080";
    js["key"] = "";
    js["key_file"] = "";
    js["clients"] = tbox::Json::array();
    js["client_binds"] = tbox::Json::array({"127.0.0.1:1080"});
    js["web_bind"] = "127.0.0.1:8080";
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
        std::string key;
        std::string key_file;
        std::string bind;
        tbox::util::json::GetField(item, "id", id);
        tbox::util::json::GetField(item, "key", key);
        tbox::util::json::GetField(item, "key_file", key_file);
        tbox::util::json::GetField(item, "bind", bind);
        id = TrimWhitespace(id);
        key = TrimWhitespace(key);
        bind = TrimWhitespace(bind);

        if (!IsValidClientId(id)) {
            LogErr("clients[%u] has invalid id; expect 1..64 printable bytes", index);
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
    if (!tbox::util::json::GetField(js, "target", target) ||
        !SplitHostPort(target, config_.target_host, config_.target_port)) {
        LogErr("invalid \"target\", expect host:port");
        return false;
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
        LogInfo("authorized client id: %s", client.id.c_str());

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
            if (path == "/" || path == "/api/stats") {
                onHttpRequest(ctx);
                return;
            }
            next();
        });

    return true;
}

void Module::onHttpRequest(tbox::http::server::ContextSptr ctx)
{
    const auto &path = ctx->req().url.path;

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
        ctx->res().body = kDashboardHtml;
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
            row["peer"] = stats.peer;
            row["target"] = stats.target;
            row["state"] = stats.state;
            row["protocol_version"] = stats.protocol_version;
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

    root["summary"] = summary;
    root["sessions"] = sessions;
    return root.dump(2);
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
            LogInfo("web monitor: http://%s/", config_.web_bind.c_str());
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
    js["target"] = config_.target_host + ":" + std::to_string(config_.target_port);
    js["client_bind_count"] = config_.client_binds.size();
    js["web_bind"] = config_.web_bind;
    js["timeout"] = config_.timeout_seconds;
    js["has_key"] = !config_.key.empty();
    js["client_count"] = config_.clients.size();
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