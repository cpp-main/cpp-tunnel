#include "module.h"

#include <chrono>
#include <functional>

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

}

Module::Module(tbox::main::Context &ctx)
  : tbox::main::Module("tunnel-client", ctx)
  , dns_(ctx.loop())
  , bootstrap_retry_timer_(ctx.loop()->newTimerEvent())
{
    bootstrap_retry_timer_->initialize(
        std::chrono::seconds(3), tbox::event::Event::Mode::kOneshot);
    bootstrap_retry_timer_->setCallback(std::bind(&Module::startBootstrap, this));
}

Module::~Module()
{
    CHECK_DELETE_RESET_OBJ(bootstrap_);
    CHECK_DELETE_RESET_OBJ(bootstrap_retry_timer_);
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

    if (!loadKey(js))
        return false;

    config_.server_is_ip =
        tbox::network::IPAddress::FromString(config_.server_host, config_.server_ip);

    const std::string auth = config_.client_id.empty()
                                 ? "shared-key(v1)"
                                 : "client-id(v2):" + config_.client_id;
    LogInfo("tunnel client: server=%s:%u, auth=%s, local bind=%s",
            config_.server_host.c_str(),
            static_cast<unsigned int>(config_.server_port), auth.c_str(),
            config_.bind.empty() ? "(from server)" : config_.bind.c_str());

    if (!InitDns(js, dns_)) {
        LogErr("dns initialize fail");
        return false;
    }

    return true;
}

bool Module::onStart()
{
    running_ = true;

    if (!config_.client_id.empty()) {
        LogInfo("waiting for client bind config from server");
        startBootstrap();
        return true;
    }

    std::vector<ClientBindEndpoint> fallback_binds;
    if (config_.bind.empty()) {
        fallback_binds.push_back(ClientBindEndpoint{"127.0.0.1", 1080});
    } else {
        ClientBindEndpoint endpoint;
        if (!SplitHostPort(config_.bind, endpoint.host, endpoint.port)) {
            LogErr("invalid legacy \"bind\": %s", config_.bind.c_str());
            return false;
        }
        fallback_binds.push_back(endpoint);
    }

    if (!startAcceptors(fallback_binds)) {
        LogErr("start local acceptor fail");
        return false;
    }

    return true;
}

bool Module::startAcceptors(const std::vector<ClientBindEndpoint> &binds)
{
    if (acceptor_started_)
        return true;

    if (binds.empty()) {
        LogErr("no client bind endpoint provided");
        return false;
    }

    if (!acceptors_.empty())
        cleanupAcceptors();

    using namespace std::placeholders;

    for (const auto &bind : binds) {
        const std::string text = bind.host + ":" + std::to_string(bind.port);
        auto *acceptor = new tbox::network::TcpRawAcceptor(ctx().loop());
        if (!acceptor->initialize(tbox::network::SockAddr::FromString(text),
                                  config_.backlog)) {
            LogErr("tcp_acceptor initialize fail: %s", text.c_str());
            delete acceptor;
            cleanupAcceptors();
            return false;
        }

        acceptor->setNewConnectionCallback(
            std::bind(&Module::onNewConnection, this, _1));
        acceptors_.push_back(acceptor);
    }

    for (auto *acceptor : acceptors_) {
        if (!acceptor->start()) {
            LogErr("tcp_acceptor start fail");
            cleanupAcceptors();
            return false;
        }
    }

    acceptor_started_ = true;

    std::string bind_text;
    for (const auto &bind : binds) {
        if (!bind_text.empty())
            bind_text += ",";
        bind_text += bind.host + ":" + std::to_string(bind.port);
    }
    LogInfo("tunnel client started, local socks5 proxy: %s", bind_text.c_str());
    return true;
}

void Module::cleanupAcceptors()
{
    for (auto *acceptor : acceptors_) {
        if (acceptor == nullptr)
            continue;
        acceptor->stop();
        acceptor->cleanup();
        delete acceptor;
    }
    acceptors_.clear();
    acceptor_started_ = false;
}

void Module::startBootstrap()
{
    if (!running_ || acceptor_started_ || bootstrap_ != nullptr)
        return;

    bootstrap_ = new Bootstrap(ctx(), *this);
    bootstrap_->start();
}

void Module::scheduleBootstrapRetry()
{
    if (!running_ || acceptor_started_)
        return;

    LogWarn("cannot obtain client config from server; retry in 3s");
    bootstrap_retry_timer_->enable();
}

void Module::onBootstrapFinished(bool ok,
                                 const std::vector<ClientBindEndpoint> &binds)
{
    if (bootstrap_ != nullptr) {
        auto *tobe_delete = bootstrap_;
        bootstrap_ = nullptr;
        ctx().loop()->runNext([tobe_delete] { delete tobe_delete; });
    }

    if (!running_)
        return;

    if (!ok) {
        scheduleBootstrapRetry();
        return;
    }

    if (!startAcceptors(binds))
        scheduleBootstrapRetry();
}

void Module::onStop()
{
    running_ = false;

    if (bootstrap_retry_timer_ != nullptr)
        bootstrap_retry_timer_->disable();

    if (bootstrap_ != nullptr) {
        bootstrap_->stop();
        CHECK_DELETE_RESET_OBJ(bootstrap_);
    }

    if (acceptor_started_) {
        for (auto *acceptor : acceptors_) {
            if (acceptor != nullptr)
                acceptor->stop();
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
    js["bind"] = config_.bind;
    js["server"] = config_.server_host + ":" + std::to_string(config_.server_port);
    js["client_id"] = config_.client_id;
    js["timeout"] = config_.timeout_seconds;
    js["has_key"] = !config_.key.empty();
    js["acceptor_count"] = acceptors_.size();
    js["acceptor_started"] = acceptor_started_;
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
    auto session = session_cabinet_.free(token);
    LogDbg("session number: %u", session_cabinet_.size());
    ctx().loop()->runNext([session] { CHECK_DELETE_OBJ(session); });
}

}
}