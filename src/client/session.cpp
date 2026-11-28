#include "session.h"

#include <algorithm>
#include <chrono>

#include <tbox/base/defines.h>
#include <tbox/base/log.h>
#include <tbox/network/sockaddr.h>

#include "module.h"

namespace cpp_tunnel {
namespace client {

namespace {
constexpr size_t kMaxPendingPlain = 1024 * 1024;
constexpr size_t kCloseFlushTimeoutSeconds = 1;
constexpr size_t kDecodeChunkSize = 64 * 1024;
}

using namespace std::placeholders;
using namespace tbox;

Session::Session(main::Context &ctx, Parent &parent,
                 Token token, network::TcpConnection *local_conn,
                 const std::string &channel_name, const std::string &proto,
                 const std::string &remote_host, uint16_t remote_port,
                 uint8_t direction, uint32_t reverse_id)
  : ctx_(ctx)
  , parent_(parent)
  , token_(token)
  , local_conn_(local_conn)
  , timeout_timer_(ctx.loop()->newTimerEvent())
  , close_timer_(ctx.loop()->newTimerEvent())
  , channel_name_(channel_name)
  , direction_(direction)
  , reverse_id_(reverse_id)
  , remote_proto_(proto)
  , remote_host_(remote_host)
  , remote_port_(remote_port)
  , has_remote_target_(!remote_host.empty() && remote_port != 0)
  , handshake_(parent.config().key, parent.config().client_id)
  , decoder_(recv_cipher_)
{
    local_conn_->setDisconnectedCallback(std::bind(&Session::onLocalDisconnected, this));
    local_conn_->setReceiveCallback(std::bind(&Session::onLocalReceived, this, _1), 0);

    timeout_timer_->initialize(std::chrono::seconds(parent.config().timeout_seconds), event::Event::Mode::kOneshot);
    timeout_timer_->setCallback(std::bind(&Session::onTimeout, this));

    close_timer_->initialize(std::chrono::seconds(kCloseFlushTimeoutSeconds), event::Event::Mode::kOneshot);
    close_timer_->setCallback(std::bind(&Session::onCloseFlushTimeout, this));
}

Session::~Session()
{
    CHECK_DELETE_RESET_OBJ(tunnel_ctor_);
    CHECK_DELETE_RESET_OBJ(tunnel_conn_);
    CHECK_DELETE_RESET_OBJ(local_conn_);
    CHECK_DELETE_RESET_OBJ(timeout_timer_);
    CHECK_DELETE_RESET_OBJ(close_timer_);
}

void Session::start()
{
    LogDbg("[%u] session start", token_.id());

    if (!handshake_.IsValid()) {
        LogErr("[%u] invalid pre-shared key", token_.id());
        endSession();
        return;
    }

    startResolveOrConnect();
}

void Session::stop()
{
    if (state_ == State::kTerm)
        return;

    state_ = State::kTerm;
    closing_ = false;

    timeout_timer_->disable();
    close_timer_->disable();

    if (dns_token_) {
        parent_.dns().cancel(dns_token_);
        dns_token_.reset();
    }

    resetTunnelConnector();

    if (tunnel_conn_ != nullptr)
        tunnel_conn_->disconnect();

    if (local_conn_ != nullptr)
        local_conn_->disconnect();

    LogDbg("[%u] session stopped", token_.id());
}

void Session::endSession()
{
    if (state_ == State::kTerm)
        return;

    stop();
    parent_.onSessionClosed(token_);
}

void Session::resetTunnelConnector()
{
    if (tunnel_ctor_ != nullptr) {
        auto *tobe_delete = tunnel_ctor_;
        tunnel_ctor_ = nullptr;
        ctx_.loop()->runNext([tobe_delete] { delete tobe_delete; });
    }
}

void Session::startResolveOrConnect()
{
    if (state_ == State::kTerm)
        return;

    if (parent_.config().server_is_ip) {
        server_ip_vec_.assign(1, parent_.config().server_ip);
        server_ip_index_ = 0;
        startConnect(server_ip_vec_[0]);
        return;
    }

    LogDbg("[%u] resolving tunnel server: %s", token_.id(),
           parent_.config().server_host.c_str());

    state_ = State::kResolvingServer;
    timeout_timer_->enable();

    dns_token_ = parent_.dns().query(parent_.config().server_host,
                                     std::bind(&Session::onDnsResult, this, _1, _2));

    if (!dns_token_) {
        LogNotice("[%u] dns query fail", token_.id());
        endSession();
    }
}

void Session::onDnsResult(const dns::Result &result, dns::Dns::Source source)
{
    (void)source;

    if (state_ != State::kResolvingServer)
        return;

    dns_token_.reset();
    timeout_timer_->disable();

    if (result.status != dns::Result::Status::kSuccess || result.a_vec.empty()) {
        LogNotice("[%u] resolve tunnel server fail, status=%d", token_.id(),
                  static_cast<int>(result.status));
        endSession();
        return;
    }

    server_ip_vec_.clear();
    server_ip_vec_.reserve(result.a_vec.size());
    for (const auto &a : result.a_vec)
        server_ip_vec_.push_back(a.ip);
    server_ip_index_ = 0;

    startConnect(server_ip_vec_[0]);
}

void Session::startConnect(const network::IPAddress &ip)
{
    if (state_ == State::kTerm)
        return;

    LogDbg("[%u] connecting tunnel server %s:%u", token_.id(),
           ip.toString().c_str(), static_cast<unsigned int>(parent_.config().server_port));

    tunnel_ctor_ = new network::TcpRawConnector(ctx_.loop());
    tunnel_ctor_->initialize(network::SockAddr(ip, parent_.config().server_port));
    tunnel_ctor_->setConnectedCallback(std::bind(&Session::onTunnelConnected, this, _1));
    tunnel_ctor_->setConnectFailCallback(std::bind(&Session::onTunnelConnectFail, this));
    tunnel_ctor_->setTryTimes(1);

    state_ = State::kConnectingServer;
    timeout_timer_->enable();

    if (!tunnel_ctor_->start()) {
        LogNotice("[%u] start tunnel connector fail", token_.id());
        endSession();
    }
}

void Session::onTunnelConnected(network::TcpConnection *tunnel_conn)
{
    if (state_ == State::kTerm)
        return;

    timeout_timer_->disable();
    resetTunnelConnector();

    LogDbg("[%u] tunnel server connected", token_.id());

    tunnel_conn_ = tunnel_conn;
    tunnel_conn_->setDisconnectedCallback(std::bind(&Session::onTunnelDisconnected, this));
    tunnel_conn_->setReceiveCallback(std::bind(&Session::onTunnelReceived, this, _1), 0);

    std::vector<uint8_t> hello;
    if (!handshake_.BuildClientHello(hello) ||
        !tunnel_conn_->send(hello.data(), hello.size())) {
        LogNotice("[%u] send client hello fail", token_.id());
        endSession();
        return;
    }

    handshake_buffer_.clear();
    handshake_expected_size_ = kServerHelloSize;
    state_ = State::kHandshaking;
    timeout_timer_->enable();
}

void Session::onTunnelConnectFail()
{
    if (state_ == State::kTerm || state_ != State::kConnectingServer)
        return;

    timeout_timer_->disable();
    resetTunnelConnector();

    ++server_ip_index_;
    if (server_ip_index_ < server_ip_vec_.size()) {
        startConnect(server_ip_vec_[server_ip_index_]);
        return;
    }

    LogNotice("[%u] connect tunnel server fail", token_.id());
    endSession();
}

void Session::onTunnelDisconnected()
{
    if (state_ == State::kTerm)
        return;

    LogDbg("[%u] tunnel server disconnected", token_.id());
    endSession();
}

void Session::onTunnelReceived(network::Buffer &buff)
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
            LogNotice("[%u] handshake packet too long", token_.id());
            endSession();
            return;
        }

        if (handshake_buffer_.size() == handshake_expected_size_)
            processHandshake();

    } else if (state_ == State::kEstablished) {
        const auto *data = static_cast<const uint8_t*>(buff.readableBegin());
        const size_t total = buff.readableSize();
        size_t offset = 0;

        while (offset < total && state_ != State::kTerm) {
            const size_t chunk = std::min(kDecodeChunkSize, total - offset);
            if (!decoder_.Feed(data + offset, chunk)) {
                LogNotice("[%u] tunnel receive buffer overflow", token_.id());
                endSession();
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

void Session::processHandshake()
{
    if (handshake_buffer_.size() != kServerHelloSize ||
        !handshake_.ParseServerHello(handshake_buffer_.data(), handshake_buffer_.size())) {
        LogNotice("[%u] verify server hello fail", token_.id());
        endSession();
        return;
    }

    handshake_buffer_.clear();

    if (!setupCiphers()) {
        LogNotice("[%u] derive session keys fail", token_.id());
        endSession();
        return;
    }

    std::vector<uint8_t> finished;
    if (!handshake_.BuildClientFinished(finished) ||
        !tunnel_conn_->send(finished.data(), finished.size())) {
        LogNotice("[%u] send client finished fail", token_.id());
        endSession();
        return;
    }

    timeout_timer_->disable();
    state_ = State::kEstablished;
    LogDbg("[%u] tunnel established", token_.id());

    if (has_remote_target_ && !sendConnectRequest()) {
        LogNotice("[%u] send connect request fail", token_.id());
        endSession();
        return;
    }

    flushPendingPlain();
}

bool Session::sendConnectRequest()
{
    ConnectRequest request;
    request.channel_name = channel_name_;
    request.proto = remote_proto_.empty() ? "tcp" : remote_proto_;
    request.host = remote_host_;
    request.port = remote_port_;
    request.direction = direction_;
    request.reverse_id = reverse_id_;
    if (local_conn_ != nullptr)
        request.source = local_conn_->peerAddr().toString();

    std::vector<uint8_t> payload;
    if (!EncodeConnectRequest(request, payload)) {
        LogErr("[%u] encode connect request fail", token_.id());
        return false;
    }

    std::vector<uint8_t> wire;
    if (!send_cipher_.Seal(kRecordConnect, payload.data(), payload.size(), wire) ||
        tunnel_conn_ == nullptr ||
        !tunnel_conn_->send(wire.data(), wire.size())) {
        return false;
    }

    LogDbg("[%u] connect request: channel=%s, remote=%s:%u", token_.id(),
           channel_name_.c_str(), remote_host_.c_str(),
           static_cast<unsigned int>(remote_port_));
    return true;
}

bool Session::setupCiphers()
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

void Session::processRecords()
{
    for (;;) {
        Record record;
        const auto result = decoder_.Next(record);

        if (result == RecordDecoder::Result::kNeedMore)
            return;

        if (result == RecordDecoder::Result::kError) {
            LogNotice("[%u] decrypt tunnel record fail", token_.id());
            endSession();
            return;
        }

        if (record.type == kRecordData) {
            if (!record.payload.empty() &&
                !local_conn_->send(record.payload.data(), record.payload.size())) {
                LogNotice("[%u] send to local app fail", token_.id());
                endSession();
                return;
            }
        } else if (record.type == kRecordClose) {
            LogDbg("[%u] peer closed tunnel", token_.id());
            endSession();
            return;
        } else {
            LogNotice("[%u] unknown record type: %u", token_.id(), record.type);
            endSession();
            return;
        }
    }
}

void Session::onLocalReceived(network::Buffer &buff)
{
    if (state_ == State::kTerm) {
        buff.hasReadAll();
        return;
    }

    const auto *data = static_cast<const uint8_t*>(buff.readableBegin());
    const size_t size = buff.readableSize();

    if (closing_) {
        buff.hasReadAll();
        return;
    }

    if (state_ == State::kEstablished) {
        sendPlainToTunnel(data, size);
        buff.hasReadAll();
        return;
    }

    if (pending_plain_.size() + size > kMaxPendingPlain) {
        LogNotice("[%u] local pending data overflow", token_.id());
        buff.hasReadAll();
        endSession();
        return;
    }

    pending_plain_.insert(pending_plain_.end(), data, data + size);
    buff.hasReadAll();
}

void Session::sendPlainToTunnel(const uint8_t *data, size_t size)
{
    if (tunnel_conn_ == nullptr || send_cipher_.IsFailed()) {
        endSession();
        return;
    }

    size_t offset = 0;
    while (offset < size) {
        const size_t chunk = std::min(kMaxRecordPayload, size - offset);
        std::vector<uint8_t> wire;

        if (!send_cipher_.Seal(kRecordData, data + offset, chunk, wire) ||
            !tunnel_conn_->send(wire.data(), wire.size())) {
            LogNotice("[%u] send encrypted data fail", token_.id());
            endSession();
            return;
        }

        offset += chunk;
    }
}

void Session::flushPendingPlain()
{
    if (pending_plain_.empty())
        return;

    sendPlainToTunnel(pending_plain_.data(), pending_plain_.size());
    pending_plain_.clear();
}

void Session::onLocalDisconnected()
{
    if (state_ == State::kTerm)
        return;

    LogDbg("[%u] local connection disconnected", token_.id());

    if (state_ == State::kEstablished) {
        closeTunnelAfterFlush();
    } else {
        endSession();
    }
}

void Session::closeTunnelAfterFlush()
{
    if (state_ != State::kEstablished || closing_) {
        endSession();
        return;
    }

    closing_ = true;

    if (tunnel_conn_ == nullptr || tunnel_conn_->isExpired()) {
        endSession();
        return;
    }

    std::vector<uint8_t> wire;
    if (send_cipher_.Seal(kRecordClose, nullptr, 0, wire))
        tunnel_conn_->send(wire.data(), wire.size());

    //! tbox 没有暴露发送队列长度；发送 0 字节会启用可写事件，
    //! 待队列真正清空后触发 send complete 回调。
    tunnel_conn_->setSendCompleteCallback(std::bind(&Session::endSession, this));
    static const char kZero = 0;
    tunnel_conn_->send(&kZero, 0);
    close_timer_->enable();
}

void Session::onTimeout()
{
    if (state_ == State::kTerm)
        return;

    LogNotice("[%u] session timeout, state=%d", token_.id(), static_cast<int>(state_));

    if (state_ == State::kConnectingServer) {
        onTunnelConnectFail();
        return;
    }

    endSession();
}

void Session::onCloseFlushTimeout()
{
    if (state_ == State::kTerm)
        return;

    LogNotice("[%u] close flush timeout", token_.id());
    endSession();
}

}
}
