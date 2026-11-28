#include "bootstrap.h"

#include <algorithm>
#include <chrono>

#include <tbox/base/defines.h>
#include <tbox/base/log.h>
#include <tbox/network/sockaddr.h>

#include "module.h"

namespace cpp_tunnel {
namespace client {

using namespace std::placeholders;
using namespace tbox;

Bootstrap::Bootstrap(main::Context &ctx, Parent &parent)
  : ctx_(ctx)
  , parent_(parent)
  , timeout_timer_(ctx.loop()->newTimerEvent())
  , handshake_(parent.config().key, parent.config().client_id, kClientFlagControl)
  , decoder_(recv_cipher_)
{
    timeout_timer_->initialize(
        std::chrono::seconds(parent.config().timeout_seconds),
        event::Event::Mode::kOneshot);
    timeout_timer_->setCallback(std::bind(&Bootstrap::onTimeout, this));
}

Bootstrap::~Bootstrap()
{
    CHECK_DELETE_RESET_OBJ(connector_);
    CHECK_DELETE_RESET_OBJ(conn_);
    CHECK_DELETE_RESET_OBJ(timeout_timer_);
}

void Bootstrap::start()
{
    if (!handshake_.IsValid()) {
        LogErr("bootstrap handshake init fail");
        finish(false);
        return;
    }

    startResolveOrConnect();
}

void Bootstrap::stop()
{
    if (state_ == State::kTerm)
        return;

    state_ = State::kTerm;
    timeout_timer_->disable();

    if (dns_token_) {
        parent_.dns().cancel(dns_token_);
        dns_token_.reset();
    }

    resetConnector();

    if (conn_ != nullptr)
        conn_->disconnect();
}

void Bootstrap::finish(bool ok, const std::vector<ClientBindEndpoint> &binds)
{
    if (state_ == State::kTerm)
        return;

    stop();
    parent_.onBootstrapFinished(ok, binds);
}

void Bootstrap::resetConnector()
{
    if (connector_ != nullptr) {
        auto *tobe_delete = connector_;
        connector_ = nullptr;
        ctx_.loop()->runNext([tobe_delete] { delete tobe_delete; });
    }
}

void Bootstrap::startResolveOrConnect()
{
    if (parent_.config().server_is_ip) {
        server_ip_vec_.assign(1, parent_.config().server_ip);
        server_ip_index_ = 0;
        startConnect(server_ip_vec_[0]);
        return;
    }

    state_ = State::kResolving;
    timeout_timer_->enable();

    dns_token_ = parent_.dns().query(
        parent_.config().server_host,
        std::bind(&Bootstrap::onDnsResult, this, _1, _2));

    if (!dns_token_) {
        LogNotice("bootstrap dns query fail");
        finish(false);
    }
}

void Bootstrap::onDnsResult(const dns::Result &result, dns::Dns::Source source)
{
    (void)source;

    if (state_ != State::kResolving)
        return;

    dns_token_.reset();
    timeout_timer_->disable();

    if (result.status != dns::Result::Status::kSuccess || result.a_vec.empty()) {
        LogNotice("bootstrap resolve server fail, status=%d",
                  static_cast<int>(result.status));
        finish(false);
        return;
    }

    server_ip_vec_.clear();
    server_ip_vec_.reserve(result.a_vec.size());
    for (const auto &a : result.a_vec)
        server_ip_vec_.push_back(a.ip);
    server_ip_index_ = 0;
    startConnect(server_ip_vec_[0]);
}

void Bootstrap::startConnect(const network::IPAddress &ip)
{
    LogDbg("bootstrap connecting server %s:%u", ip.toString().c_str(),
           static_cast<unsigned int>(parent_.config().server_port));

    connector_ = new network::TcpRawConnector(ctx_.loop());
    connector_->initialize(network::SockAddr(ip, parent_.config().server_port));
    connector_->setConnectedCallback(std::bind(&Bootstrap::onConnected, this, _1));
    connector_->setConnectFailCallback(std::bind(&Bootstrap::onConnectFail, this));
    connector_->setTryTimes(1);

    state_ = State::kConnecting;
    timeout_timer_->enable();

    if (!connector_->start()) {
        LogNotice("bootstrap start connector fail");
        finish(false);
    }
}

void Bootstrap::onConnected(network::TcpConnection *conn)
{
    if (state_ == State::kTerm)
        return;

    timeout_timer_->disable();
    resetConnector();

    conn_ = conn;
    conn_->setDisconnectedCallback(std::bind(&Bootstrap::onDisconnected, this));
    conn_->setReceiveCallback(std::bind(&Bootstrap::onReceived, this, _1), 0);

    std::vector<uint8_t> hello;
    if (!handshake_.BuildClientHello(hello) ||
        !conn_->send(hello.data(), hello.size())) {
        LogNotice("bootstrap send client hello fail");
        finish(false);
        return;
    }

    handshake_buffer_.clear();
    handshake_expected_size_ = kServerHelloSize;
    state_ = State::kHandshaking;
    timeout_timer_->enable();
}

void Bootstrap::onConnectFail()
{
    if (state_ == State::kTerm || state_ != State::kConnecting)
        return;

    timeout_timer_->disable();
    resetConnector();

    ++server_ip_index_;
    if (server_ip_index_ < server_ip_vec_.size()) {
        startConnect(server_ip_vec_[server_ip_index_]);
        return;
    }

    LogNotice("bootstrap connect server fail");
    finish(false);
}

void Bootstrap::onDisconnected()
{
    if (state_ == State::kTerm)
        return;

    LogNotice("bootstrap control connection closed");
    finish(false);
}

void Bootstrap::onReceived(network::Buffer &buff)
{
    if (state_ == State::kTerm) {
        buff.hasReadAll();
        return;
    }

    if (state_ == State::kHandshaking) {
        const auto *p = static_cast<const uint8_t*>(buff.readableBegin());
        handshake_buffer_.insert(handshake_buffer_.end(), p, p + buff.readableSize());
        buff.hasReadAll();

        if (handshake_buffer_.size() > handshake_expected_size_) {
            LogNotice("bootstrap handshake too long");
            finish(false);
            return;
        }

        if (handshake_buffer_.size() == handshake_expected_size_)
            processHandshake();
        return;
    }

    if (state_ == State::kWaitConfig) {
        if (!decoder_.Feed(buff.readableBegin(), buff.readableSize())) {
            LogNotice("bootstrap record buffer overflow");
            finish(false);
            return;
        }
        buff.hasReadAll();
        processRecords();
        return;
    }

    buff.hasReadAll();
}

void Bootstrap::processHandshake()
{
    if (handshake_buffer_.size() != kServerHelloSize ||
        !handshake_.ParseServerHello(handshake_buffer_.data(), handshake_buffer_.size())) {
        LogNotice("bootstrap verify server hello fail");
        finish(false);
        return;
    }
    handshake_buffer_.clear();

    if (!setupCipher()) {
        LogNotice("bootstrap derive session key fail");
        finish(false);
        return;
    }

    std::vector<uint8_t> finished;
    if (!handshake_.BuildClientFinished(finished) ||
        !conn_->send(finished.data(), finished.size())) {
        LogNotice("bootstrap send client finished fail");
        finish(false);
        return;
    }

    state_ = State::kWaitConfig;
    timeout_timer_->enable();
}

bool Bootstrap::setupCipher()
{
    TunnelKeys keys;
    if (!handshake_.DeriveKeys(keys))
        return false;

    const bool ok = recv_cipher_.Init(keys.server_to_client_key,
                                      keys.server_to_client_nonce);
    keys.Clear();
    return ok;
}

void Bootstrap::processRecords()
{
    for (;;) {
        Record record;
        const auto result = decoder_.Next(record);

        if (result == RecordDecoder::Result::kNeedMore)
            return;

        if (result == RecordDecoder::Result::kError) {
            LogNotice("bootstrap decrypt config record fail");
            finish(false);
            return;
        }

        if (record.type == kRecordConfig) {
            std::vector<ClientBindEndpoint> binds;
            if (!DecodeClientBindConfig(record.payload.data(), record.payload.size(),
                                        binds)) {
                LogNotice("bootstrap invalid config record");
                finish(false);
                return;
            }

            std::string bind_text;
            for (const auto &bind : binds) {
                if (!bind_text.empty())
                    bind_text += ",";
                bind_text += bind.host + ":" + std::to_string(bind.port);
            }
            LogInfo("bootstrap got client binds from server: %s", bind_text.c_str());
            finish(true, binds);
            return;
        }

        if (record.type == kRecordClose) {
            LogNotice("bootstrap control closed before config");
            finish(false);
            return;
        }

        LogNotice("bootstrap unexpected record type: %u", record.type);
        finish(false);
        return;
    }
}

void Bootstrap::onTimeout()
{
    if (state_ == State::kTerm)
        return;

    LogNotice("bootstrap timeout, state=%d", static_cast<int>(state_));
    if (state_ == State::kConnecting) {
        onConnectFail();
        return;
    }
    finish(false);
}

}
}