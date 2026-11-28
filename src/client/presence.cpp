#include "presence.h"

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

Presence::Presence(main::Context &ctx, dns::Dns &dns, const ClientConfig &config, ReverseOpenCallback on_reverse_open)
  : ctx_(ctx)
  , dns_(dns)
  , config_(config)
  , timeout_timer_(ctx.loop()->newTimerEvent())
  , retry_timer_(ctx.loop()->newTimerEvent())
  , heartbeat_timer_(ctx.loop()->newTimerEvent())
  , handshake_(config.key, config.client_id, kClientFlagPresence)
  , decoder_(recv_cipher_)
  , on_reverse_open_(std::move(on_reverse_open))
{
    timeout_timer_->initialize(std::chrono::seconds(config.timeout_seconds), event::Event::Mode::kOneshot);
    timeout_timer_->setCallback(std::bind(&Presence::onTimeout, this));

    retry_timer_->initialize(std::chrono::seconds(3), event::Event::Mode::kOneshot);
    retry_timer_->setCallback(std::bind(&Presence::onRetry, this));

    heartbeat_timer_->initialize(std::chrono::seconds(10), event::Event::Mode::kPersist);
    heartbeat_timer_->setCallback(std::bind(&Presence::onHeartbeat, this));
}

Presence::~Presence()
{
    CHECK_DELETE_RESET_OBJ(connector_);
    CHECK_DELETE_RESET_OBJ(conn_);
    CHECK_DELETE_RESET_OBJ(timeout_timer_);
    CHECK_DELETE_RESET_OBJ(retry_timer_);
    CHECK_DELETE_RESET_OBJ(heartbeat_timer_);
}

void Presence::start()
{
    if (!handshake_.IsValid()) {
        LogErr("presence handshake init fail");
        return;
    }
    startResolveOrConnect();
}

void Presence::stop()
{
    if (state_ == State::kTerm)
        return;

    state_ = State::kTerm;
    timeout_timer_->disable();
    retry_timer_->disable();
    heartbeat_timer_->disable();

    if (dns_token_) {
        dns_.cancel(dns_token_);
        dns_token_.reset();
    }

    resetConnector();

    if (conn_ != nullptr)
        conn_->disconnect();
}

void Presence::resetConnector()
{
    if (connector_ != nullptr) {
        auto *tobe_delete = connector_;
        connector_ = nullptr;
        ctx_.loop()->runNext([tobe_delete] { delete tobe_delete; });
    }
}

void Presence::startResolveOrConnect()
{
    if (state_ == State::kTerm)
        return;

    if (!handshake_.Init(config_.key, config_.client_id, kClientFlagPresence)) {
        LogErr("presence handshake re-init fail");
        scheduleRetry();
        return;
    }

    if (config_.server_is_ip) {
        server_ip_vec_.assign(1, config_.server_ip);
        server_ip_index_ = 0;
        startConnect(server_ip_vec_[0]);
        return;
    }

    state_ = State::kResolving;
    timeout_timer_->enable();

    dns_token_ = dns_.query(config_.server_host, std::bind(&Presence::onDnsResult, this, _1, _2));

    if (!dns_token_) {
        LogNotice("presence dns query fail");
        scheduleRetry();
    }
}

void Presence::onDnsResult(const dns::Result &result, dns::Dns::Source source)
{
    (void)source;

    if (state_ != State::kResolving)
        return;

    dns_token_.reset();
    timeout_timer_->disable();

    if (result.status != dns::Result::Status::kSuccess || result.a_vec.empty()) {
        LogNotice("presence resolve server fail");
        scheduleRetry();
        return;
    }

    server_ip_vec_.clear();
    server_ip_vec_.reserve(result.a_vec.size());
    for (const auto &a : result.a_vec)
        server_ip_vec_.push_back(a.ip);
    server_ip_index_ = 0;
    startConnect(server_ip_vec_[0]);
}

void Presence::startConnect(const network::IPAddress &ip)
{
    if (state_ == State::kTerm)
        return;

    connector_ = new network::TcpRawConnector(ctx_.loop());
    connector_->initialize(network::SockAddr(ip, config_.server_port));
    connector_->setConnectedCallback(std::bind(&Presence::onConnected, this, _1));
    connector_->setConnectFailCallback(std::bind(&Presence::onConnectFail, this));
    connector_->setTryTimes(1);

    state_ = State::kConnecting;
    timeout_timer_->enable();

    if (!connector_->start()) {
        LogNotice("presence start connector fail");
        scheduleRetry();
    }
}

void Presence::onConnected(network::TcpConnection *conn)
{
    if (state_ == State::kTerm)
        return;

    timeout_timer_->disable();
    resetConnector();

    conn_ = conn;
    conn_->setDisconnectedCallback(std::bind(&Presence::onDisconnected, this));
    conn_->setReceiveCallback(std::bind(&Presence::onReceived, this, _1), 0);

    std::vector<uint8_t> hello;
    if (!handshake_.BuildClientHello(hello) || !conn_->send(hello.data(), hello.size())) {
        scheduleRetry();
        return;
    }

    handshake_buffer_.clear();
    handshake_expected_size_ = kServerHelloSize;
    state_ = State::kHandshaking;
    timeout_timer_->enable();
}

void Presence::onConnectFail()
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

    LogNotice("presence connect server fail");
    scheduleRetry();
}

void Presence::onDisconnected()
{
    if (state_ == State::kTerm)
        return;
    LogNotice("presence connection closed");
    conn_ = nullptr;
    scheduleRetry();
}

void Presence::onReceived(network::Buffer &buff)
{
    if (state_ == State::kTerm) {
        buff.hasReadAll();
        return;
    }

    if (state_ == State::kOnline) {
        if (!decoder_.Feed(buff.readableBegin(), buff.readableSize())) {
            scheduleRetry();
            return;
        }
        buff.hasReadAll();
        processRecords();
        return;
    }

    if (state_ != State::kHandshaking) {
        buff.hasReadAll();
        return;
    }

    const auto *p = static_cast<const uint8_t*>(buff.readableBegin());
    handshake_buffer_.insert(handshake_buffer_.end(), p, p + buff.readableSize());
    buff.hasReadAll();

    if (handshake_buffer_.size() > handshake_expected_size_) {
        scheduleRetry();
        return;
    }
    if (handshake_buffer_.size() < handshake_expected_size_)
        return;

    if (!handshake_.ParseServerHello(handshake_buffer_.data(), handshake_buffer_.size())) {
        LogNotice("presence server authentication fail");
        scheduleRetry();
        return;
    }

    TunnelKeys keys;
    if (!handshake_.DeriveKeys(keys)) {
        scheduleRetry();
        return;
    }
    const bool cipher_ok =
        send_cipher_.Init(keys.client_to_server_key, keys.client_to_server_nonce) &&
        recv_cipher_.Init(keys.server_to_client_key, keys.server_to_client_nonce);
    keys.Clear();
    if (!cipher_ok) {
        scheduleRetry();
        return;
    }

    std::vector<uint8_t> finished;
    if (!handshake_.BuildClientFinished(finished) || !conn_->send(finished.data(), finished.size())) {
        scheduleRetry();
        return;
    }

    handshake_buffer_.clear();
    timeout_timer_->disable();
    state_ = State::kOnline;
    heartbeat_timer_->enable();
    sendPing();
    if (!sendReverseRegistrations()) {
        LogNotice("presence reverse register fail");
        scheduleRetry();
        return;
    }
    LogInfo("presence online: id=%s, server=%s:%u",
            config_.client_id.c_str(), config_.server_host.c_str(),
            static_cast<unsigned int>(config_.server_port));
}

void Presence::onHeartbeat()
{
    if (state_ != State::kOnline)
        return;
    if (!sendPing()) {
        LogNotice("presence heartbeat send fail");
        scheduleRetry();
    }
}

bool Presence::sendPing()
{
    if (conn_ == nullptr || conn_->isExpired())
        return false;

    std::vector<uint8_t> wire;
    if (!send_cipher_.Seal(kRecordPing, nullptr, 0, wire))
        return false;
    return conn_->send(wire.data(), wire.size());
}

bool Presence::sendReverseRegistrations()
{
    for (const auto &channel : config_.channels) {
        if (channel.direction != "reverse")
            continue;

        ReverseRegister request;
        request.channel_name = channel.name;
        request.proto = channel.proto;
        request.bind_host = channel.remote_host;
        request.bind_port = channel.remote_port;

        std::vector<uint8_t> payload;
        if (!EncodeReverseRegister(request, payload)) {
            LogErr("presence encode reverse register fail: %s", channel.name.c_str());
            return false;
        }

        std::vector<uint8_t> wire;
        if (!send_cipher_.Seal(kRecordReverseRegister, payload.data(), payload.size(), wire) ||
            conn_ == nullptr || !conn_->send(wire.data(), wire.size())) {
            return false;
        }

        LogInfo("presence registered reverse channel: %s %s -> %s:%u",
                channel.name.c_str(), channel.proto.c_str(),
                channel.remote_host.c_str(),
                static_cast<unsigned int>(channel.remote_port));
    }
    return true;
}

void Presence::processRecords()
{
    for (;;) {
        Record record;
        const auto result = decoder_.Next(record);
        if (result == RecordDecoder::Result::kNeedMore)
            return;
        if (result == RecordDecoder::Result::kError) {
            LogNotice("presence decrypt record fail");
            scheduleRetry();
            return;
        }

        if (record.type == kRecordPing || record.type == kRecordPong) {
            continue;
        }

        if (record.type == kRecordReverseOpen) {
            ReverseOpen request;
            if (!DecodeReverseOpen(record.payload.data(), record.payload.size(), request)) {
                LogNotice("presence invalid reverse open");
                scheduleRetry();
                return;
            }
            if (on_reverse_open_)
                on_reverse_open_(request.channel_name, request.reverse_id);
            continue;
        }

        if (record.type == kRecordReverseBindResult) {
            ReverseBindResult bind_result;
            if (!DecodeReverseBindResult(record.payload.data(), record.payload.size(), bind_result)) {
                LogNotice("presence invalid reverse bind result");
                scheduleRetry();
                return;
            }
            if (bind_result.success)
                LogInfo("reverse bind success: %s", bind_result.channel_name.c_str());
            else
                LogErr("reverse bind fail: %s: %s", bind_result.channel_name.c_str(),
                       bind_result.error.c_str());
            continue;
        }

        if (record.type == kRecordClose) {
            scheduleRetry();
            return;
        }

        LogNotice("presence unexpected record type: %u", record.type);
        scheduleRetry();
        return;
    }
}

void Presence::onTimeout()
{
    if (state_ == State::kTerm)
        return;
    LogNotice("presence timeout");
    scheduleRetry();
}

void Presence::onRetry()
{
    if (state_ == State::kTerm || state_ != State::kRetryDelay)
        return;
    startResolveOrConnect();
}

void Presence::scheduleRetry()
{
    if (state_ == State::kTerm)
        return;

    timeout_timer_->disable();
    resetConnector();
    heartbeat_timer_->disable();

    if (conn_ != nullptr) {
        conn_->disconnect();
        conn_ = nullptr;
    }

    state_ = State::kRetryDelay;
    retry_timer_->disable();
    retry_timer_->enable();
}

}
}
