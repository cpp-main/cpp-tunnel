#include "udp_relay.h"

#include <algorithm>
#include <chrono>

#include <tbox/base/defines.h>
#include <tbox/base/log.h>
#include <tbox/network/sockaddr.h>

#include "module.h"

namespace cpp_tunnel {
namespace client {

namespace {
constexpr size_t kMaxPendingDatagrams = 256;
constexpr size_t kMaxPendingBytes = 1024 * 1024;
constexpr int kIdleTimeoutSeconds = 60;
constexpr size_t kDecodeChunkSize = 64 * 1024;
}

using namespace std::placeholders;
using namespace tbox;

UdpRelaySession::UdpRelaySession(main::Context &ctx, Parent &parent,
                                 size_t channel_index,
                                 const std::string &channel_name,
                                 const std::string &proto,
                                 const std::string &remote_host, uint16_t remote_port,
                                 const std::string &peer_key,
                                 SendToLocal send_to_local)
  : ctx_(ctx)
  , parent_(parent)
  , channel_index_(channel_index)
  , channel_name_(channel_name)
  , proto_(proto)
  , remote_host_(remote_host)
  , remote_port_(remote_port)
  , peer_key_(peer_key)
  , send_to_local_(std::move(send_to_local))
  , timeout_timer_(ctx.loop()->newTimerEvent())
  , idle_timer_(ctx.loop()->newTimerEvent())
  , handshake_(parent.config().key, parent.config().client_id)
  , decoder_(recv_cipher_)
{
    timeout_timer_->initialize(
        std::chrono::seconds(parent.config().timeout_seconds),
        event::Event::Mode::kOneshot);
    timeout_timer_->setCallback(std::bind(&UdpRelaySession::onTimeout, this));

    idle_timer_->initialize(
        std::chrono::seconds(kIdleTimeoutSeconds),
        event::Event::Mode::kOneshot);
    idle_timer_->setCallback(std::bind(&UdpRelaySession::onIdle, this));
}

UdpRelaySession::~UdpRelaySession()
{
    CHECK_DELETE_RESET_OBJ(connector_);
    CHECK_DELETE_RESET_OBJ(conn_);
    CHECK_DELETE_RESET_OBJ(timeout_timer_);
    CHECK_DELETE_RESET_OBJ(idle_timer_);
}

void UdpRelaySession::start()
{
    if (!handshake_.IsValid()) {
        LogErr("udp relay handshake init fail");
        closeAndNotify();
        return;
    }
    startResolveOrConnect();
}

void UdpRelaySession::stop()
{
    if (state_ == State::kTerm)
        return;

    state_ = State::kTerm;
    timeout_timer_->disable();
    idle_timer_->disable();

    if (dns_token_) {
        parent_.dns().cancel(dns_token_);
        dns_token_.reset();
    }

    resetConnector();

    if (conn_ != nullptr)
        conn_->disconnect();
}

void UdpRelaySession::closeAndNotify()
{
    if (state_ == State::kTerm)
        return;

    stop();
    parent_.onUdpRelayClosed(channel_index_, peer_key_, this);
}

void UdpRelaySession::resetConnector()
{
    if (connector_ != nullptr) {
        auto *tobe_delete = connector_;
        connector_ = nullptr;
        ctx_.loop()->runNext([tobe_delete] { delete tobe_delete; });
    }
}

void UdpRelaySession::startResolveOrConnect()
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
        std::bind(&UdpRelaySession::onDnsResult, this, _1, _2));

    if (!dns_token_) {
        LogNotice("udp relay dns query fail");
        closeAndNotify();
    }
}

void UdpRelaySession::onDnsResult(const dns::Result &result, dns::Dns::Source source)
{
    (void)source;

    if (state_ != State::kResolving)
        return;

    dns_token_.reset();
    timeout_timer_->disable();

    if (result.status != dns::Result::Status::kSuccess || result.a_vec.empty()) {
        LogNotice("udp relay resolve server fail");
        closeAndNotify();
        return;
    }

    server_ip_vec_.clear();
    server_ip_vec_.reserve(result.a_vec.size());
    for (const auto &a : result.a_vec)
        server_ip_vec_.push_back(a.ip);
    server_ip_index_ = 0;
    startConnect(server_ip_vec_[0]);
}

void UdpRelaySession::startConnect(const network::IPAddress &ip)
{
    connector_ = new network::TcpRawConnector(ctx_.loop());
    connector_->initialize(network::SockAddr(ip, parent_.config().server_port));
    connector_->setConnectedCallback(std::bind(&UdpRelaySession::onConnected, this, _1));
    connector_->setConnectFailCallback(std::bind(&UdpRelaySession::onConnectFail, this));
    connector_->setTryTimes(1);

    state_ = State::kConnecting;
    timeout_timer_->enable();

    if (!connector_->start()) {
        LogNotice("udp relay start connector fail");
        closeAndNotify();
    }
}

void UdpRelaySession::onConnected(network::TcpConnection *conn)
{
    if (state_ == State::kTerm)
        return;

    timeout_timer_->disable();
    resetConnector();

    conn_ = conn;
    conn_->setDisconnectedCallback(std::bind(&UdpRelaySession::onDisconnected, this));
    conn_->setReceiveCallback(std::bind(&UdpRelaySession::onReceived, this, _1), 0);

    std::vector<uint8_t> hello;
    if (!handshake_.BuildClientHello(hello) ||
        !conn_->send(hello.data(), hello.size())) {
        closeAndNotify();
        return;
    }

    handshake_buffer_.clear();
    handshake_expected_size_ = kServerHelloSize;
    state_ = State::kHandshaking;
    timeout_timer_->enable();
}

void UdpRelaySession::onConnectFail()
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

    LogNotice("udp relay connect server fail");
    closeAndNotify();
}

void UdpRelaySession::onDisconnected()
{
    if (state_ == State::kTerm)
        return;
    closeAndNotify();
}

void UdpRelaySession::onReceived(network::Buffer &buff)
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
            closeAndNotify();
            return;
        }
        if (handshake_buffer_.size() == handshake_expected_size_)
            processHandshake();
        return;
    }

    if (state_ == State::kEstablished) {
        const auto *data = static_cast<const uint8_t*>(buff.readableBegin());
        const size_t total = buff.readableSize();
        size_t offset = 0;
        while (offset < total && state_ != State::kTerm) {
            const size_t chunk = std::min(kDecodeChunkSize, total - offset);
            if (!decoder_.Feed(data + offset, chunk)) {
                closeAndNotify();
                return;
            }
            processRecords();
            offset += chunk;
        }
        buff.hasReadAll();
    } else {
        buff.hasReadAll();
    }
}

void UdpRelaySession::processHandshake()
{
    if (handshake_buffer_.size() != kServerHelloSize ||
        !handshake_.ParseServerHello(handshake_buffer_.data(),
                                     handshake_buffer_.size())) {
        closeAndNotify();
        return;
    }
    handshake_buffer_.clear();

    if (!setupCiphers()) {
        closeAndNotify();
        return;
    }

    std::vector<uint8_t> finished;
    if (!handshake_.BuildClientFinished(finished) ||
        !conn_->send(finished.data(), finished.size())) {
        closeAndNotify();
        return;
    }

    if (!sendConnectRequest()) {
        closeAndNotify();
        return;
    }

    timeout_timer_->disable();
    state_ = State::kEstablished;
    resetIdleTimer();
    flushPending();
}

bool UdpRelaySession::setupCiphers()
{
    TunnelKeys keys;
    if (!handshake_.DeriveKeys(keys))
        return false;

    const bool ok =
        send_cipher_.Init(keys.client_to_server_key, keys.client_to_server_nonce) &&
        recv_cipher_.Init(keys.server_to_client_key, keys.server_to_client_nonce);
    keys.Clear();
    return ok;
}

bool UdpRelaySession::sendConnectRequest()
{
    ConnectRequest request;
    request.channel_name = channel_name_;
    request.proto = proto_;
    request.host = remote_host_;
    request.port = remote_port_;
    request.source = peer_key_;

    std::vector<uint8_t> payload;
    if (!EncodeConnectRequest(request, payload))
        return false;

    std::vector<uint8_t> wire;
    if (!send_cipher_.Seal(kRecordConnect, payload.data(), payload.size(), wire) ||
        conn_ == nullptr ||
        !conn_->send(wire.data(), wire.size()))
        return false;

    return true;
}

void UdpRelaySession::sendDatagram(const void *data, size_t size)
{
    if (state_ == State::kTerm || data == nullptr || size == 0)
        return;

    resetIdleTimer();

    if (state_ == State::kEstablished) {
        if (!sendEncryptedDatagram(data, size))
            closeAndNotify();
        return;
    }

    if (pending_datagrams_.size() >= kMaxPendingDatagrams ||
        pending_bytes_ + size > kMaxPendingBytes)
        return;

    const auto *p = static_cast<const uint8_t*>(data);
    pending_datagrams_.emplace_back(p, p + size);
    pending_bytes_ += size;
}

bool UdpRelaySession::sendEncryptedDatagram(const void *data, size_t size)
{
    std::vector<uint8_t> wire;
    return send_cipher_.Seal(kRecordData, data, size, wire) &&
           conn_ != nullptr &&
           conn_->send(wire.data(), wire.size());
}

void UdpRelaySession::flushPending()
{
    for (const auto &datagram : pending_datagrams_) {
        if (!sendEncryptedDatagram(datagram.data(), datagram.size())) {
            closeAndNotify();
            return;
        }
    }
    pending_datagrams_.clear();
    pending_bytes_ = 0;
}

void UdpRelaySession::processRecords()
{
    for (;;) {
        Record record;
        const auto result = decoder_.Next(record);

        if (result == RecordDecoder::Result::kNeedMore)
            return;

        if (result == RecordDecoder::Result::kError) {
            LogNotice("udp relay decrypt fail");
            closeAndNotify();
            return;
        }

        if (record.type == kRecordData) {
            resetIdleTimer();
            if (send_to_local_ && !record.payload.empty())
                send_to_local_(record.payload.data(), record.payload.size());
        } else if (record.type == kRecordClose) {
            closeAndNotify();
            return;
        } else {
            LogNotice("udp relay unknown record type: %u", record.type);
            closeAndNotify();
            return;
        }
    }
}

void UdpRelaySession::resetIdleTimer()
{
    if (state_ != State::kEstablished)
        return;
    idle_timer_->disable();
    idle_timer_->enable();
}

void UdpRelaySession::onTimeout()
{
    if (state_ == State::kTerm)
        return;
    if (state_ == State::kConnecting) {
        onConnectFail();
        return;
    }
    closeAndNotify();
}

void UdpRelaySession::onIdle()
{
    if (state_ == State::kTerm)
        return;
    LogDbg("udp relay idle timeout");
    closeAndNotify();
}

}
}