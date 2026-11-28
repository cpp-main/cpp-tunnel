#include "module.h"

#include <functional>
#include <set>

#include <tbox/base/defines.h>
#include <tbox/base/json.hpp>
#include <tbox/base/log.h>
#include <tbox/network/ip_address.h>
#include <tbox/network/sockaddr.h>
#include <tbox/network/tcp_connection.h>
#include <tbox/util/json.h>

#include "../common/config_util.h"

namespace cpp_tunnel {
namespace client {

namespace {

void FillDnsDefault(tbox::Json &js_dns)
{
    js_dns["hosts_file"] = "/etc/hosts";
    js_dns["enable_cache"] = true;
    js_dns["min_ttl"] = 1;
    js_dns["max_ttl"] = 86400;
    js_dns["negative_ttl"] = 30;
    js_dns["max_cache_entries"] = 1024;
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

bool ParseChannel(const tbox::Json &item, size_t index, ChannelConfig &channel)
{
    if (!item.is_object()) {
        LogErr("channels[%u] is not an object", static_cast<unsigned int>(index));
        return false;
    }

    tbox::util::json::GetField(item, "name", channel.name);
    tbox::util::json::GetField(item, "direction", channel.direction);
    tbox::util::json::GetField(item, "proto", channel.proto);
    std::string local;
    std::string remote;
    tbox::util::json::GetField(item, "local", local);
    tbox::util::json::GetField(item, "remote", remote);

    channel.name = TrimWhitespace(channel.name);
    channel.direction = TrimWhitespace(channel.direction);
    channel.proto = TrimWhitespace(channel.proto);

    if (channel.name.empty())
        channel.name = "channel" + std::to_string(index + 1);
    if (!IsValidClientId(channel.name)) {
        LogErr("channels[%u] has invalid name", static_cast<unsigned int>(index));
        return false;
    }

    if (channel.direction.empty())
        channel.direction = "forward";
    if (channel.direction != "forward" && channel.direction != "reverse") {
        LogErr("channel %s: unsupported direction: %s", channel.name.c_str(), channel.direction.c_str());
        return false;
    }

    if (channel.proto.empty())
        channel.proto = "tcp";
    if (channel.proto != "tcp" && channel.proto != "udp") {
        LogErr("channel %s: unsupported proto: %s", channel.name.c_str(), channel.proto.c_str());
        return false;
    }

    if (!SplitHostPort(local, channel.local_host, channel.local_port)) {
        LogErr("channel %s: invalid local address: %s", channel.name.c_str(), local.c_str());
        return false;
    }

    if (!SplitHostPort(remote, channel.remote_host, channel.remote_port)) {
        LogErr("channel %s: invalid remote address: %s", channel.name.c_str(), remote.c_str());
        return false;
    }

    return true;
}

}

Module::Module(tbox::main::Context &ctx)
  : tbox::main::Module("tunnel-client", ctx)
  , dns_(ctx.loop())
{
}

Module::~Module()
{
    for (auto &item : reverse_tcp_starters_) {
        if (item.second != nullptr) {
            item.second->stop();
            delete item.second;
        }
    }
    reverse_tcp_starters_.clear();
    for (auto &item : reverse_udp_sessions_) {
        if (item.second != nullptr) {
            item.second->stop();
            delete item.second;
        }
    }
    reverse_udp_sessions_.clear();
    CHECK_DELETE_RESET_OBJ(presence_);
    cleanupAcceptors();
}

void Module::onFillDefaultConfig(tbox::Json &js) const
{
    js["bind"] = "";
    js["backlog"] = 20;
    js["server"] = "127.0.0.1:8443";
    js["client_id"] = "";
    js["key"] = "";
    js["key_file"] = "";
    js["timeout"] = 10;
    js["channels"] = tbox::Json::array();

    tbox::Json &js_dns = js["dns"];
    FillDnsDefault(js_dns);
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

    if (key.empty()) {
        LogErr("no pre-shared key configured; set \"key\" or \"key_file\"");
        return false;
    }

    if (key.size() < 16)
        LogWarn("pre-shared key is shorter than 16 bytes; use a long random key");

    config_.key = key;
    return true;
}

bool Module::loadChannels(const tbox::Json &js)
{
    config_.channels.clear();

    const auto it = js.find("channels");
    if (it != js.end()) {
        if (!it->is_array()) {
            LogErr("\"channels\" must be an array");
            return false;
        }

        size_t index = 0;
        std::set<std::string> names;
        for (const auto &item : *it) {
            ChannelConfig channel;
            if (!ParseChannel(item, index, channel))
                return false;

            if (!names.insert(channel.name).second) {
                LogErr("duplicate channel name: %s", channel.name.c_str());
                return false;
            }

            config_.channels.push_back(channel);
            ++index;
        }
    }

    if (config_.channels.empty() && !config_.bind.empty()) {
        //! 旧配置兼容：bind + server 端 target。
        ChannelConfig channel;
        channel.name = "legacy";
        channel.direction = "forward";
        channel.proto = "tcp";
        if (!SplitHostPort(config_.bind, channel.local_host, channel.local_port)) {
            LogErr("invalid legacy \"bind\": %s", config_.bind.c_str());
            return false;
        }
        config_.channels.push_back(channel);
    }

    if (config_.channels.empty()) {
        LogErr("no channels configured; add a non-empty \"channels\" array");
        return false;
    }

    return true;
}

bool Module::onInit(const tbox::Json &js)
{
    tbox::util::json::GetField(js, "bind", config_.bind);
    tbox::util::json::GetField(js, "backlog", config_.backlog);
    tbox::util::json::GetField(js, "timeout", config_.timeout_seconds);
    tbox::util::json::GetField(js, "client_id", config_.client_id);
    config_.client_id = TrimWhitespace(config_.client_id);

    if (!config_.client_id.empty() && !IsValidClientId(config_.client_id)) {
        LogErr("invalid \"client_id\"; expect 1..64 printable bytes");
        return false;
    }

    std::string server;
    if (!tbox::util::json::GetField(js, "server", server) ||
        !SplitHostPort(server, config_.server_host, config_.server_port)) {
        LogErr("invalid \"server\", expect host:port");
        return false;
    }

    if (config_.timeout_seconds <= 0)
        config_.timeout_seconds = 10;

    if (!loadKey(js) || !loadChannels(js))
        return false;

    config_.server_is_ip = tbox::network::IPAddress::FromString(config_.server_host, config_.server_ip);

    const std::string auth = config_.client_id.empty() ? "shared-key(v1)" : "client-id(v2):" + config_.client_id;
    LogInfo("tunnel client: server=%s:%u, auth=%s, channels=%u",
            config_.server_host.c_str(),
            static_cast<unsigned int>(config_.server_port), auth.c_str(),
            static_cast<unsigned int>(config_.channels.size()));

    for (const auto &channel : config_.channels) {
        LogInfo("channel %s: %s:%u -> %s", channel.name.c_str(),
                channel.local_host.c_str(),
                static_cast<unsigned int>(channel.local_port),
                channel.remote_host.empty() ?
                    "(server legacy target)" :
                    (channel.remote_host + ":" + std::to_string(channel.remote_port)).c_str());
    }

    if (!InitDns(js, dns_)) {
        LogErr("dns initialize fail");
        return false;
    }

    return true;
}

bool Module::onStart()
{
    if (!config_.client_id.empty()) {
        presence_ = new Presence(
            ctx(), dns_, config_,
            [this](const std::string &channel, uint32_t id) {
                onReverseOpen(channel, id);
            });
        presence_->start();
    } else {
        LogWarn("presence connection requires \"client_id\"; skipped");
    }

    if (!startAcceptors()) {
        LogErr("start local acceptors fail");
        return false;
    }
    return true;
}

bool Module::startAcceptors()
{
    if (acceptor_started_)
        return true;

    cleanupAcceptors();
    runtimes_.resize(config_.channels.size());

    for (size_t i = 0; i < config_.channels.size(); ++i) {
        const auto &channel = config_.channels[i];
        if (channel.direction == "reverse")
            continue;

        const std::string text = channel.local_host + ":" + std::to_string(channel.local_port);

        if (channel.proto == "tcp") {
            auto *acceptor = new tbox::network::TcpRawAcceptor(ctx().loop());
            if (!acceptor->initialize(tbox::network::SockAddr::FromString(text), config_.backlog)) {
                LogErr("tcp_acceptor initialize fail: %s", text.c_str());
                delete acceptor;
                cleanupAcceptors();
                return false;
            }

            acceptor->setNewConnectionCallback(
                [this, i](tbox::network::TcpConnection *conn) {
                    onNewConnection(conn, i);
                });
            runtimes_[i].tcp_acceptor = acceptor;

        } else if (channel.proto == "udp") {
            auto *socket = new tbox::network::UdpSocket(ctx().loop());
            socket->setReadBufferSize(65536);
            if (!socket->bind(tbox::network::SockAddr::FromString(text))) {
                LogErr("udp socket bind fail: %s", text.c_str());
                delete socket;
                cleanupAcceptors();
                return false;
            }

            socket->setRecvCallback(
                [this, i](const void *data, size_t size, const tbox::network::SockAddr &peer) {
                    onUdpDatagram(i, data, size, peer);
                });

            if (!socket->enable()) {
                LogErr("udp socket enable fail: %s", text.c_str());
                delete socket;
                cleanupAcceptors();
                return false;
            }
            runtimes_[i].udp_socket = socket;
        }
    }

    for (auto &runtime : runtimes_) {
        if (runtime.tcp_acceptor != nullptr && !runtime.tcp_acceptor->start()) {
            LogErr("tcp_acceptor start fail");
            cleanupAcceptors();
            return false;
        }
    }

    acceptor_started_ = true;

    std::string text;
    for (const auto &channel : config_.channels) {
        if (!text.empty())
            text += ",";
        text += channel.name + "(" + channel.direction + "/" + channel.proto + ")=" +
                channel.local_host + ":" + std::to_string(channel.local_port);
    }
    LogInfo("tunnel client started, channels: %s", text.c_str());
    return true;
}

void Module::cleanupAcceptors()
{
    for (auto &runtime : runtimes_) {
        for (auto &item : runtime.udp_sessions) {
            if (item.second != nullptr) {
                item.second->stop();
                delete item.second;
            }
        }
        runtime.udp_sessions.clear();

        if (runtime.tcp_acceptor != nullptr) {
            runtime.tcp_acceptor->stop();
            runtime.tcp_acceptor->cleanup();
            delete runtime.tcp_acceptor;
            runtime.tcp_acceptor = nullptr;
        }

        if (runtime.udp_socket != nullptr) {
            runtime.udp_socket->disable();
            delete runtime.udp_socket;
            runtime.udp_socket = nullptr;
        }
    }
    runtimes_.clear();
    acceptor_started_ = false;
}

void Module::onUdpDatagram(size_t channel_index, const void *data, size_t size, const tbox::network::SockAddr &peer)
{
    LogDbg("udp datagram: channel=%u, size=%u, from=%s",
           static_cast<unsigned int>(channel_index),
           static_cast<unsigned int>(size), peer.toString().c_str());

    if (channel_index >= runtimes_.size() ||
        channel_index >= config_.channels.size() ||
        runtimes_[channel_index].udp_socket == nullptr)
        return;

    const auto &channel = config_.channels[channel_index];
    const std::string key = peer.toString();
    auto &sessions = runtimes_[channel_index].udp_sessions;

    auto it = sessions.find(key);
    if (it == sessions.end()) {
        if (sessions.size() >= 1024)
            return;

        const tbox::network::SockAddr peer_copy = peer;
        auto *session = new UdpRelaySession(
            ctx(), *this, channel_index, channel.name, channel.proto,
            channel.remote_host, channel.remote_port, key,
            [this, channel_index, peer_copy](const void *data_ptr, size_t data_size) {
                if (channel_index < runtimes_.size() &&
                    runtimes_[channel_index].udp_socket != nullptr) {
                    runtimes_[channel_index].udp_socket->send(data_ptr, data_size, peer_copy);
                }
            });
        sessions[key] = session;
        session->start();
        it = sessions.find(key);
        if (it == sessions.end())
            return;
    }

    it->second->sendDatagram(data, size);
}

void Module::onUdpRelayClosed(size_t channel_index, const std::string &peer_key, UdpRelaySession *session)
{
    if (channel_index < runtimes_.size()) {
        auto &sessions = runtimes_[channel_index].udp_sessions;
        auto it = sessions.find(peer_key);
        if (it != sessions.end() && it->second == session)
            sessions.erase(it);
    }

    ctx().loop()->runNext([session] { delete session; });
}

void Module::onStop()
{
    if (presence_ != nullptr) {
        presence_->stop();
        CHECK_DELETE_RESET_OBJ(presence_);
    }

    for (auto &item : reverse_tcp_starters_) {
        if (item.second != nullptr) {
            item.second->stop();
            delete item.second;
        }
    }
    reverse_tcp_starters_.clear();
    reverse_tcp_tokens_.clear();
    for (auto &item : reverse_udp_sessions_) {
        if (item.second != nullptr) {
            item.second->stop();
            delete item.second;
        }
    }
    reverse_udp_sessions_.clear();

    if (acceptor_started_) {
        for (auto &runtime : runtimes_) {
            if (runtime.tcp_acceptor != nullptr)
                runtime.tcp_acceptor->stop();
            if (runtime.udp_socket != nullptr)
                runtime.udp_socket->disable();

            for (auto &item : runtime.udp_sessions) {
                if (item.second != nullptr) {
                    item.second->stop();
                    delete item.second;
                }
            }
            runtime.udp_sessions.clear();
        }
        acceptor_started_ = false;
    }

    session_cabinet_.foreach([](Session *session) {
        session->stop();
        CHECK_DELETE_OBJ(session);
    });
}

void Module::onCleanup()
{
    cleanupAcceptors();
    dns_.cleanup();
}

void Module::toJson(tbox::Json &js) const
{
    tbox::main::Module::toJson(js);
    js["server"] = config_.server_host + ":" + std::to_string(config_.server_port);
    js["client_id"] = config_.client_id;
    js["timeout"] = config_.timeout_seconds;
    js["has_key"] = !config_.key.empty();
    js["channel_count"] = config_.channels.size();
    js["acceptor_started"] = acceptor_started_;
    size_t udp_sessions = 0;
    for (const auto &runtime : runtimes_)
        udp_sessions += runtime.udp_sessions.size();
    js["udp_session_count"] = udp_sessions;
}

void Module::removeReverseStarter(uint32_t reverse_id)
{
    auto it = reverse_tcp_starters_.find(reverse_id);
    if (it == reverse_tcp_starters_.end())
        return;
    auto *starter = it->second;
    reverse_tcp_starters_.erase(it);
    starter->stop();
    ctx().loop()->runNext([starter] { delete starter; });
}

void Module::onReverseOpen(const std::string &channel_name, uint32_t reverse_id)
{
    if (reverse_tcp_starters_.find(reverse_id) != reverse_tcp_starters_.end() ||
        reverse_tcp_tokens_.find(reverse_id) != reverse_tcp_tokens_.end() ||
        reverse_udp_sessions_.find(reverse_id) != reverse_udp_sessions_.end()) {
        LogNotice("duplicate reverse open: %u", reverse_id);
        return;
    }

    const ChannelConfig *channel = nullptr;
    for (const auto &item : config_.channels) {
        if (item.name == channel_name && item.direction == "reverse") {
            channel = &item;
            break;
        }
    }
    if (channel == nullptr) {
        LogNotice("reverse open for unknown channel: %s", channel_name.c_str());
        return;
    }

    if (channel->proto == "udp") {
        auto *session = new ReverseUdpSession(
            ctx(), *this, reverse_id, channel_name,
            channel->local_host, channel->local_port);
        reverse_udp_sessions_[reverse_id] = session;
        LogInfo("reverse udp client started: channel=%s, id=%u", channel_name.c_str(), reverse_id);
        session->start();
        return;
    }

    auto *starter = new ReverseTcpStarter(
        ctx(), dns_, channel->local_host, channel->local_port,
        config_.timeout_seconds,
        [this, channel_name, channel, reverse_id](tbox::network::TcpConnection *local_conn) {
            removeReverseStarter(reverse_id);
            auto token = session_cabinet_.alloc();
            auto *session = new Session(
                ctx(), *this, token, local_conn, channel_name, "tcp",
                channel->local_host, channel->local_port,
                kConnectDirectionReverse, reverse_id);
            session_cabinet_.update(token, session);
            reverse_tcp_tokens_[reverse_id] = token;
            LogInfo("reverse tcp client started: channel=%s, id=%u", channel_name.c_str(), reverse_id);
            session->start();
        },
        [this, channel_name, reverse_id] {
            removeReverseStarter(reverse_id);
            LogNotice("reverse tcp local connect fail: %s, id=%u", channel_name.c_str(), reverse_id);
        });
    reverse_tcp_starters_[reverse_id] = starter;
    starter->start();
}

void Module::onReverseUdpClosed(uint32_t reverse_id, ReverseUdpSession *session)
{
    auto it = reverse_udp_sessions_.find(reverse_id);
    if (it != reverse_udp_sessions_.end() && it->second == session)
        reverse_udp_sessions_.erase(it);
    ctx().loop()->runNext([session] { delete session; });
}

void Module::onNewConnection(tbox::network::TcpConnection *new_conn,
                             size_t channel_index)
{
    if (channel_index >= config_.channels.size()) {
        new_conn->disconnect();
        return;
    }

    const auto &channel = config_.channels[channel_index];
    auto new_token = session_cabinet_.alloc();
    auto new_session = new Session(ctx(), *this, new_token, new_conn,
                                   channel.name, channel.proto,
                                   channel.remote_host, channel.remote_port);
    session_cabinet_.update(new_token, new_session);
    LogDbg("session number: %u", session_cabinet_.size());
    new_session->start();
}

void Module::onSessionClosed(Session::Token token)
{
    for (auto it = reverse_tcp_tokens_.begin(); it != reverse_tcp_tokens_.end();) {
        if (it->second == token)
            it = reverse_tcp_tokens_.erase(it);
        else
            ++it;
    }
    auto session = session_cabinet_.free(token);
    LogDbg("session number: %u", session_cabinet_.size());
    ctx().loop()->runNext([session] { CHECK_DELETE_OBJ(session); });
}

}
}
