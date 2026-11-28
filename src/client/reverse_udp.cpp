#include "reverse_udp.h"

#include <algorithm>
#include <chrono>

#include <tbox/base/defines.h>
#include <tbox/base/log.h>
#include <tbox/network/sockaddr.h>

#include "module.h"

namespace cpp_tunnel {
namespace client {

namespace {
constexpr int kIdleTimeoutSeconds = 60;
constexpr size_t kDecodeChunkSize = 64 * 1024;
}

using namespace std::placeholders;
using namespace tbox;

ReverseUdpSession::ReverseUdpSession(main::Context &ctx, Parent &parent,
                                     uint32_t reverse_id,
                                     const std::string &channel_name,
                                     const std::string &local_host,
                                     uint16_t local_port)
  : ctx_(ctx)
  , parent_(parent)
  , reverse_id_(reverse_id)
  , channel_name_(channel_name)
  , local_host_(local_host)
  , local_port_(local_port)
  , timeout_timer_(ctx.loop()->newTimerEvent())
  , idle_timer_(ctx.loop()->newTimerEvent())
  , handshake_(parent.config().key, parent.config().client_id)
  , decoder_(recv_cipher_)
{
    timeout_timer_->initialize(std::chrono::seconds(parent.config().timeout_seconds), event::Event::Mode::kOneshot);
    timeout_timer_->setCallback(std::bind(&ReverseUdpSession::onTimeout, this));

    idle_timer_->initialize(std::chrono::seconds(kIdleTimeoutSeconds), event::Event::Mode::kOneshot);
    idle_timer_->setCallback(std::bind(&ReverseUdpSession::onIdle, this));
}

ReverseUdpSession::~ReverseUdpSession()
{
    CHECK_DELETE_RESET_OBJ(udp_socket_);
    CHECK_DELETE_RESET_OBJ(connector_);
    CHECK_DELETE_RESET_OBJ(conn_);
    CHECK_DELETE_RESET_OBJ(timeout_timer_);
    CHECK_DELETE_RESET_OBJ(idle_timer_);
}

void ReverseUdpSession::start()
{
    if (!handshake_.IsValid()) {
        closeAndNotify();
        return;
    }
    startResolveLocal();
}

void ReverseUdpSession::stop()
{
    if (state_ == State::kTerm)
        return;
    state_ = State::kTerm;
    timeout_timer_->disable();
    idle_timer_->disable();
    if (local_dns_token_) {
        parent_.dns().cancel(local_dns_token_);
        local_dns_token_.reset();
    }
    if (server_dns_token_) {
        parent_.dns().cancel(server_dns_token_);
        server_dns_token_.reset();
    }
    resetConnector();
    if (conn_ != nullptr)
        conn_->disconnect();
    if (udp_socket_ != nullptr)
        udp_socket_->disable();
}

void ReverseUdpSession::closeAndNotify()
{
    if (state_ == State::kTerm)
        return;
    stop();
    parent_.onReverseUdpClosed(reverse_id_, this);
}

void ReverseUdpSession::resetConnector()
{
    if (connector_ != nullptr) {
        auto *tobe_delete = connector_;
        connector_ = nullptr;
        ctx_.loop()->runNext([tobe_delete] { delete tobe_delete; });
    }
}

void ReverseUdpSession::startResolveLocal()
{
    timeout_timer_->enable();
    network::IPAddress ip;
    if (network::IPAddress::FromString(local_host_, ip)) {
        startLocalUdp(ip);
        return;
    }

    local_dns_token_ = parent_.dns().query(
        local_host_, std::bind(&ReverseUdpSession::onLocalDns, this, _1, _2));
    if (!local_dns_token_)
        closeAndNotify();
}

void ReverseUdpSession::onLocalDns(const dns::Result &result, dns::Dns::Source source)
{
    (void)source;
    if (state_ != State::kResolveLocal)
        return;
    local_dns_token_.reset();
    if (result.status != dns::Result::Status::kSuccess || result.a_vec.empty()) {
        closeAndNotify();
        return;
    }
    startLocalUdp(result.a_vec.front().ip);
}

void ReverseUdpSession::startLocalUdp(const network::IPAddress &ip)
{
    udp_socket_ = new network::UdpSocket(ctx_.loop());
    udp_socket_->setReadBufferSize(65536);
    if (!udp_socket_->connect(network::SockAddr(ip, local_port_))) {
        closeAndNotify();
        return;
    }
    udp_socket_->setRecvCallback(
        std::bind(&ReverseUdpSession::onLocalDatagram, this, _1, _2, _3));
    if (!udp_socket_->enable()) {
        closeAndNotify();
        return;
    }
    startResolveServer();
}

void ReverseUdpSession::startResolveServer()
{
    if (parent_.config().server_is_ip) {
        server_ip_vec_.assign(1, parent_.config().server_ip);
        server_ip_index_ = 0;
        startConnectServer(server_ip_vec_[0]);
        return;
    }

    state_ = State::kResolveServer;
    timeout_timer_->enable();
    server_dns_token_ = parent_.dns().query(parent_.config().server_host,
                                            std::bind(&ReverseUdpSession::onServerDns, this, _1, _2));
    if (!server_dns_token_)
        closeAndNotify();
}

void ReverseUdpSession::onServerDns(const dns::Result &result, dns::Dns::Source source)
{
    (void)source;
    if (state_ != State::kResolveServer)
        return;
    server_dns_token_.reset();
    timeout_timer_->disable();
    if (result.status != dns::Result::Status::kSuccess || result.a_vec.empty()) {
        closeAndNotify();
        return;
    }
    server_ip_vec_.clear();
    for (const auto &a : result.a_vec)
        server_ip_vec_.push_back(a.ip);
    server_ip_index_ = 0;
    startConnectServer(server_ip_vec_[0]);
}

void ReverseUdpSession::startConnectServer(const network::IPAddress &ip)
{
    state_ = State::kConnectServer;
    timeout_timer_->enable();
    connector_ = new network::TcpRawConnector(ctx_.loop());
    connector_->initialize(network::SockAddr(ip, parent_.config().server_port));
    connector_->setConnectedCallback(std::bind(&ReverseUdpSession::onServerConnected, this, _1));
    connector_->setConnectFailCallback(std::bind(&ReverseUdpSession::onServerConnectFail, this));
    connector_->setTryTimes(1);
    if (!connector_->start())
        closeAndNotify();
}

void ReverseUdpSession::onServerConnectFail()
{
    if (state_ == State::kTerm || state_ != State::kConnectServer)
        return;
    timeout_timer_->disable();
    resetConnector();
    ++server_ip_index_;
    if (server_ip_index_ < server_ip_vec_.size()) {
        startConnectServer(server_ip_vec_[server_ip_index_]);
        return;
    }
    closeAndNotify();
}

void ReverseUdpSession::onServerConnected(network::TcpConnection *conn)
{
    if (state_ == State::kTerm)
        return;
    timeout_timer_->disable();
    resetConnector();
    conn_ = conn;
    conn_->setDisconnectedCallback(std::bind(&ReverseUdpSession::onDisconnected, this));
    conn_->setReceiveCallback(std::bind(&ReverseUdpSession::onReceived, this, _1), 0);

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

void ReverseUdpSession::onDisconnected()
{
    if (state_ != State::kTerm)
        closeAndNotify();
}

void ReverseUdpSession::onReceived(network::Buffer &buff)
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

void ReverseUdpSession::processHandshake()
{
    if (handshake_buffer_.size() != kServerHelloSize ||
        !handshake_.ParseServerHello(handshake_buffer_.data(), handshake_buffer_.size())) {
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
        !conn_->send(finished.data(), finished.size()) ||
        !sendConnectRequest()) {
        closeAndNotify();
        return;
    }
    timeout_timer_->disable();
    state_ = State::kEstablished;
    resetIdleTimer();
}

bool ReverseUdpSession::setupCiphers()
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

bool ReverseUdpSession::sendConnectRequest()
{
    ConnectRequest request;
    request.channel_name = channel_name_;
    request.proto = "udp";
    request.host = local_host_;
    request.port = local_port_;
    request.direction = kConnectDirectionReverse;
    request.reverse_id = reverse_id_;

    std::vector<uint8_t> payload;
    std::vector<uint8_t> wire;
    return EncodeConnectRequest(request, payload) &&
           send_cipher_.Seal(kRecordConnect, payload.data(), payload.size(), wire) &&
           conn_ != nullptr && conn_->send(wire.data(), wire.size());
}

void ReverseUdpSession::onLocalDatagram(const void *data, size_t size,
                                        const network::SockAddr &peer)
{
    (void)peer;
    if (state_ != State::kEstablished || size == 0)
        return;
    resetIdleTimer();
    if (!sendEncrypted(data, size))
        closeAndNotify();
}

bool ReverseUdpSession::sendEncrypted(const void *data, size_t size)
{
    std::vector<uint8_t> wire;
    return send_cipher_.Seal(kRecordData, data, size, wire) &&
           conn_ != nullptr && conn_->send(wire.data(), wire.size());
}

void ReverseUdpSession::processRecords()
{
    for (;;) {
        Record record;
        const auto result = decoder_.Next(record);
        if (result == RecordDecoder::Result::kNeedMore)
            return;
        if (result == RecordDecoder::Result::kError) {
            closeAndNotify();
            return;
        }
        if (record.type == kRecordData) {
            resetIdleTimer();
            if (!record.payload.empty() &&
                udp_socket_->send(record.payload.data(), record.payload.size()) < 0) {
                closeAndNotify();
                return;
            }
        } else if (record.type == kRecordClose) {
            closeAndNotify();
            return;
        } else {
            closeAndNotify();
            return;
        }
    }
}

void ReverseUdpSession::resetIdleTimer()
{
    if (state_ != State::kEstablished)
        return;
    idle_timer_->disable();
    idle_timer_->enable();
}

void ReverseUdpSession::onTimeout()
{
    if (state_ != State::kTerm)
        closeAndNotify();
}

void ReverseUdpSession::onIdle()
{
    if (state_ != State::kTerm)
        closeAndNotify();
}

}
}
