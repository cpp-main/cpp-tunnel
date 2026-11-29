#include "session.h"

#include <algorithm>
#include <chrono>

#include <tbox/base/defines.h>
#include <tbox/base/log.h>
#include <tbox/network/sockaddr.h>

#include "module.h"
#include "reverse_manager.h"

namespace cpp_tunnel {
namespace server {

namespace {
constexpr size_t kMaxPendingTarget = 1024 * 1024;
constexpr size_t kMaxHandshakeBuffer = 1024 * 1024;
constexpr size_t kCloseFlushTimeoutSeconds = 1;
constexpr size_t kDecodeChunkSize = 64 * 1024;
}

using namespace std::placeholders;
using namespace tbox;

Session::Session(main::Context &ctx, Parent &parent,
                 Token token, network::TcpConnection *client_conn)
  : ctx_(ctx)
  , parent_(parent)
  , token_(token)
  , client_conn_(client_conn)
  , timeout_timer_(ctx.loop()->newTimerEvent())
  , close_timer_(ctx.loop()->newTimerEvent())
  , presence_timer_(ctx.loop()->newTimerEvent())
  , decoder_(recv_cipher_)
{
    client_conn_->setDisconnectedCallback(std::bind(&Session::onClientDisconnected, this));
    client_conn_->setReceiveCallback(std::bind(&Session::onClientReceived, this, _1), 0);

    timeout_timer_->initialize(
        std::chrono::seconds(parent.config().timeout_seconds),
        event::Event::Mode::kOneshot);
    timeout_timer_->setCallback(std::bind(&Session::onTimeout, this));

    close_timer_->initialize(
        std::chrono::seconds(kCloseFlushTimeoutSeconds),
        event::Event::Mode::kOneshot);
    close_timer_->setCallback(std::bind(&Session::onCloseFlushTimeout, this));

    presence_timer_->initialize(
        std::chrono::seconds(30), event::Event::Mode::kOneshot);
    presence_timer_->setCallback(std::bind(&Session::onPresenceTimeout, this));
}

Session::~Session()
{
    CHECK_DELETE_RESET_OBJ(target_ctor_);
    CHECK_DELETE_RESET_OBJ(target_conn_);
    if (udp_socket_owned_)
        CHECK_DELETE_RESET_OBJ(udp_socket_);
    CHECK_DELETE_RESET_OBJ(client_conn_);
    CHECK_DELETE_RESET_OBJ(timeout_timer_);
    CHECK_DELETE_RESET_OBJ(close_timer_);
    CHECK_DELETE_RESET_OBJ(presence_timer_);
}

void Session::start()
{
    LogDbg("[%u] session start", token_.id());

    started_at_ = std::chrono::steady_clock::now();
    last_rate_at_ = started_at_;
    state_ = State::kWaitClientHello;
    timeout_timer_->enable();
}

void Session::stop()
{
    if (state_ == State::kTerm)
        return;

    state_ = State::kTerm;
    closing_ = false;

    timeout_timer_->disable();
    close_timer_->disable();
    presence_timer_->disable();

    if (reverse_) {
        parent_.reverseManager().Detach(reverse_id_);
        parent_.onReverseSessionClosed(reverse_id_, token_);
        reverse_ = false;
        reverse_udp_socket_ = nullptr;
    }

    if (dns_token_) {
        parent_.dns().cancel(dns_token_);
        dns_token_.reset();
    }

    resetTargetConnector();

    if (target_conn_ != nullptr)
        target_conn_->disconnect();

    if (client_conn_ != nullptr)
        client_conn_->disconnect();

    LogDbg("[%u] session stopped", token_.id());
}

void Session::endSession()
{
    if (state_ == State::kTerm)
        return;

    stop();
    parent_.onSessionClosed(token_);
}

void Session::resetTargetConnector()
{
    if (target_ctor_ != nullptr) {
        auto *tobe_delete = target_ctor_;
        target_ctor_ = nullptr;
        ctx_.loop()->runNext([tobe_delete] { delete tobe_delete; });
    }
}

void Session::onClientReceived(network::Buffer &buff)
{
    if (state_ == State::kTerm) {
        buff.hasReadAll();
        return;
    }

    if (state_ == State::kWaitClientHello ||
        state_ == State::kWaitClientFinished) {
        const auto *p = static_cast<const uint8_t*>(buff.readableBegin());
        handshake_buffer_.insert(handshake_buffer_.end(), p, p + buff.readableSize());
        buff.hasReadAll();

        if (handshake_buffer_.size() > kMaxHandshakeBuffer) {
            LogNotice("[%u] handshake buffer overflow", token_.id());
            endSession();
            return;
        }

        if (state_ == State::kWaitClientHello) {
            uint8_t version = 0;
            uint8_t flags = 0;
            size_t packet_size = 0;
            std::string client_id;

            const auto result = TunnelHandshake::GetClientHelloInfo(
                handshake_buffer_.data(), handshake_buffer_.size(),
                version, flags, packet_size, client_id);

            if (result == TunnelHandshake::HelloInfoResult::kNeedMore)
                return;

            if (result == TunnelHandshake::HelloInfoResult::kError) {
                LogNotice("[%u] invalid client hello", token_.id());
                endSession();
                return;
            }

            if (handshake_buffer_.size() > packet_size) {
                LogNotice("[%u] invalid client hello length", token_.id());
                endSession();
                return;
            }

            if (handshake_buffer_.size() < packet_size)
                return;

            const std::string *key = nullptr;
            if (version == kProtocolVersionV1) {
                if (!parent_.config().key.empty())
                    key = &parent_.config().key;
                else
                    LogNotice("[%u] v1 shared key is disabled", token_.id());
            } else if (version == kProtocolVersionV2) {
                key = parent_.config().FindClientKey(client_id);
                if (key == nullptr)
                    LogNotice("[%u] unknown client id: %s", token_.id(), client_id.c_str());
            } else {
                LogNotice("[%u] unsupported protocol version: %u", token_.id(), version);
            }

            if (key == nullptr) {
                endSession();
                return;
            }

            if (!handshake_.Init(*key, client_id, flags)) {
                LogErr("[%u] init handshake fail", token_.id());
                endSession();
                return;
            }

            processHello();
            return;
        }

        if (handshake_buffer_.size() >= kClientFinishedSize) {
            const std::vector<uint8_t> finished(
                handshake_buffer_.begin(),
                handshake_buffer_.begin() + static_cast<ptrdiff_t>(kClientFinishedSize));
            const std::vector<uint8_t> remaining(
                handshake_buffer_.begin() + static_cast<ptrdiff_t>(kClientFinishedSize),
                handshake_buffer_.end());
            handshake_buffer_.clear();
            processFinished(finished.data(), finished.size(), remaining);
        }
        return;
    }

    if (presence_) {
        processPresenceRecords(buff);
        return;
    }

    if (closing_) {
        buff.hasReadAll();
        return;
    }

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
}

void Session::processHello()
{
    if (!handshake_.ParseClientHello(handshake_buffer_.data(), handshake_buffer_.size())) {
        LogNotice("[%u] invalid client hello", token_.id());
        endSession();
        return;
    }
    handshake_buffer_.clear();

    LogDbg("[%u] client hello: protocol=v%u, id=%s", token_.id(),
           handshake_.Version(), handshake_.ClientId().c_str());

    std::vector<uint8_t> hello;
    if (!handshake_.BuildServerHello(hello) ||
        !client_conn_->send(hello.data(), hello.size())) {
        LogNotice("[%u] send server hello fail", token_.id());
        endSession();
        return;
    }

    state_ = State::kWaitClientFinished;
    timeout_timer_->enable();
}

void Session::processFinished(const uint8_t *data, size_t size,
                              const std::vector<uint8_t> &remaining)
{
    if (!handshake_.ParseClientFinished(data, size)) {
        LogNotice("[%u] verify client finished fail (wrong key or attacker)", token_.id());
        endSession();
        return;
    }

    if (!setupCiphers()) {
        LogNotice("[%u] derive session keys fail", token_.id());
        endSession();
        return;
    }

    ciphers_ready_ = true;
    timeout_timer_->disable();

    LogDbg("[%u] client authenticated: protocol=v%u, id=%s, control=%d",
           token_.id(), handshake_.Version(), handshake_.ClientId().c_str(),
           handshake_.IsControl() ? 1 : 0);

    if (handshake_.IsControl()) {
        sendControlConfig();
        return;
    }

    if (handshake_.IsPresence()) {
        presence_ = true;
        state_ = State::kPresence;
        timeout_timer_->disable();
        resetPresenceTimer();
        LogInfo("[%u] client online: id=%s, peer=%s", token_.id(),
                handshake_.ClientId().c_str(),
                client_conn_->peerAddr().toString().c_str());
        return;
    }

    state_ = State::kWaitConnect;
    timeout_timer_->enable();

    if (!remaining.empty()) {
        size_t offset = 0;
        while (offset < remaining.size() && state_ != State::kTerm) {
            const size_t chunk = std::min(kDecodeChunkSize, remaining.size() - offset);
            if (!decoder_.Feed(remaining.data() + offset, chunk)) {
                LogNotice("[%u] tunnel receive buffer overflow", token_.id());
                endSession();
                return;
            }
            processRecords();
            offset += chunk;
        }
    }
}

bool Session::setupCiphers()
{
    TunnelKeys keys;
    if (!handshake_.DeriveKeys(keys))
        return false;

    //! 客户端到服务端的数据用 recv_cipher_ 解密；服务端到客户端用 send_cipher_ 加密。
    const bool ok =
        recv_cipher_.Init(keys.client_to_server_key, keys.client_to_server_nonce) &&
        send_cipher_.Init(keys.server_to_client_key, keys.server_to_client_nonce);

    keys.Clear();
    return ok;
}

void Session::startResolveOrConnect(const std::string &host, uint16_t port)
{
    if (state_ == State::kTerm)
        return;

    if (host.empty() || port == 0) {
        LogNotice("[%u] invalid remote target", token_.id());
        endSession();
        return;
    }

    target_host_ = host;
    target_port_ = port;
    target_is_ip_ = network::IPAddress::FromString(host, target_ip_);
    remote_target_ = host + ":" + std::to_string(port);

    if (target_is_ip_) {
        target_ip_vec_.assign(1, target_ip_);
        target_ip_index_ = 0;
        startConnect(target_ip_vec_[0]);
        return;
    }

    LogDbg("[%u] resolving target: %s", token_.id(), target_host_.c_str());

    state_ = State::kResolvingTarget;
    timeout_timer_->enable();

    dns_token_ = parent_.dns().query(
        target_host_,
        std::bind(&Session::onDnsResult, this, _1, _2));

    if (!dns_token_) {
        LogNotice("[%u] dns query fail", token_.id());
        endSession();
    }
}

void Session::startLegacyTarget()
{
    const auto &cfg = parent_.config();
    if (cfg.target_host.empty() || cfg.target_port == 0) {
        LogNotice("[%u] no remote target supplied and no legacy target", token_.id());
        endSession();
        return;
    }

    LogDbg("[%u] using server legacy target: %s:%u", token_.id(),
           cfg.target_host.c_str(), static_cast<unsigned int>(cfg.target_port));
    startResolveOrConnect(cfg.target_host, cfg.target_port);
}

void Session::onDnsResult(const dns::Result &result, dns::Dns::Source source)
{
    (void)source;

    if (state_ != State::kResolvingTarget)
        return;

    dns_token_.reset();
    timeout_timer_->disable();

    if (result.status != dns::Result::Status::kSuccess || result.a_vec.empty()) {
        LogNotice("[%u] resolve target fail, status=%d", token_.id(),
                  static_cast<int>(result.status));
        endSession();
        return;
    }

    target_ip_vec_.clear();
    target_ip_vec_.reserve(result.a_vec.size());
    for (const auto &a : result.a_vec)
        target_ip_vec_.push_back(a.ip);
    target_ip_index_ = 0;

    startConnect(target_ip_vec_[0]);
}

void Session::startConnect(const network::IPAddress &ip)
{
    if (state_ == State::kTerm)
        return;

    if (is_udp_) {
        startUdpTarget(ip);
        return;
    }

    LogDbg("[%u] connecting target %s:%u", token_.id(),
           ip.toString().c_str(), static_cast<unsigned int>(target_port_));

    target_ctor_ = new network::TcpRawConnector(ctx_.loop());
    target_ctor_->initialize(network::SockAddr(ip, target_port_));
    target_ctor_->setConnectedCallback(std::bind(&Session::onTargetConnected, this, _1));
    target_ctor_->setConnectFailCallback(std::bind(&Session::onTargetConnectFail, this));
    target_ctor_->setTryTimes(1);

    state_ = State::kConnectingTarget;
    timeout_timer_->enable();

    if (!target_ctor_->start()) {
        LogNotice("[%u] start target connector fail", token_.id());
        endSession();
    }
}

void Session::startUdpTarget(const network::IPAddress &ip)
{
    LogDbg("[%u] connecting udp target %s:%u", token_.id(),
           ip.toString().c_str(), static_cast<unsigned int>(target_port_));

    udp_socket_ = new network::UdpSocket(ctx_.loop());
    udp_socket_->setReadBufferSize(65536);
    udp_socket_->setRecvCallback(
        std::bind(&Session::onUdpReceived, this, _1, _2, _3));

    if (!udp_socket_->connect(network::SockAddr(ip, target_port_)) ||
        !udp_socket_->enable()) {
        LogNotice("[%u] create udp target socket fail", token_.id());
        endSession();
        return;
    }

    timeout_timer_->disable();
    state_ = State::kEstablished;
    LogDbg("[%u] udp target ready", token_.id());
    flushPendingTarget();
}

void Session::onUdpReceived(const void *data, size_t size,
                            const network::SockAddr &from)
{
    (void)from;

    if (state_ != State::kEstablished || closing_ || size == 0)
        return;

    total_down_bytes_ += size;
    sendPlainToClient(kRecordData, static_cast<const uint8_t*>(data), size);
}

void Session::onTargetConnected(network::TcpConnection *target_conn)
{
    if (state_ == State::kTerm)
        return;

    timeout_timer_->disable();
    resetTargetConnector();

    target_conn_ = target_conn;
    target_conn_->setDisconnectedCallback(std::bind(&Session::onTargetDisconnected, this));
    target_conn_->setReceiveCallback(std::bind(&Session::onTargetReceived, this, _1), 0);

    state_ = State::kEstablished;
    LogDbg("[%u] target connected", token_.id());

    flushPendingTarget();
}

void Session::onTargetConnectFail()
{
    if (state_ == State::kTerm || state_ != State::kConnectingTarget)
        return;

    timeout_timer_->disable();
    resetTargetConnector();

    ++target_ip_index_;
    if (target_ip_index_ < target_ip_vec_.size()) {
        startConnect(target_ip_vec_[target_ip_index_]);
        return;
    }

    LogNotice("[%u] connect target fail", token_.id());
    closeClientAfterFlush();
}

void Session::onTargetDisconnected()
{
    if (state_ == State::kTerm)
        return;

    LogDbg("[%u] target disconnected", token_.id());
    closeClientAfterFlush();
}

void Session::onTargetReceived(network::Buffer &buff)
{
    if (state_ == State::kTerm) {
        buff.hasReadAll();
        return;
    }

    if (state_ == State::kEstablished && !closing_) {
        total_down_bytes_ += buff.readableSize();
        sendPlainToClient(kRecordData,
                          static_cast<const uint8_t*>(buff.readableBegin()),
                          buff.readableSize());
    }
    buff.hasReadAll();
}

bool Session::handleReverseConnect(const ConnectRequest &request)
{
    if (request.reverse_id == 0 ||
        (request.proto != "tcp" && request.proto != "udp")) {
        LogNotice("[%u] invalid reverse connect request", token_.id());
        endSession();
        return false;
    }

    channel_name_ = request.channel_name;
    proto_ = request.proto;
    is_udp_ = (proto_ == "udp");
    reverse_id_ = request.reverse_id;

    if (is_udp_) {
        network::UdpSocket *udp_socket = nullptr;
        network::SockAddr user_addr;
        std::vector<std::vector<uint8_t>> initial;
        std::string bind_text;
        std::string error;

        if (!parent_.reverseManager().TakeUdp(
                handshake_.ClientId(), reverse_id_, channel_name_, proto_,
                udp_socket, user_addr, initial, bind_text, error)) {
            LogNotice("[%u] take reverse udp fail: %s", token_.id(), error.c_str());
            endSession();
            return false;
        }

        reverse_ = true;
        remote_target_ = bind_text;
        source_addr_ = user_addr.toString();
        network::IPAddress visitor_ip;
        uint16_t visitor_port = 0;
        source_ip_ = user_addr.get(visitor_ip, visitor_port)
                         ? visitor_ip.toString() : std::string();
        udp_socket_ = udp_socket;
        udp_socket_owned_ = false;
        reverse_udp_socket_ = udp_socket;
        reverse_udp_user_ = user_addr;
        state_ = State::kEstablished;
        timeout_timer_->disable();
        parent_.onReverseSessionAttached(reverse_id_, token_);
        parent_.reverseManager().AttachUdp(
            reverse_id_, [this](const void *data, size_t size) {
                total_down_bytes_ += size;
                sendPlainToClient(kRecordData, static_cast<const uint8_t*>(data), size);
            });

        for (const auto &datagram : initial) {
            total_down_bytes_ += datagram.size();
            sendPlainToClient(kRecordData, datagram.data(), datagram.size());
            if (state_ == State::kTerm)
                return false;
        }

        LogInfo("[%u] reverse udp established: channel=%s, bind=%s, user=%s",
                token_.id(), channel_name_.c_str(), bind_text.c_str(),
                source_addr_.c_str());
        return true;
    }

    network::TcpConnection *user_conn = nullptr;
    std::vector<uint8_t> initial;
    std::string bind_text;
    std::string error;
    if (!parent_.reverseManager().TakeTcp(
            handshake_.ClientId(), reverse_id_, channel_name_, proto_,
            user_conn, initial, bind_text, error)) {
        LogNotice("[%u] take reverse tcp fail: %s", token_.id(), error.c_str());
        endSession();
        return false;
    }

    reverse_ = true;
    target_conn_ = user_conn;
    target_conn_->setDisconnectedCallback(std::bind(&Session::onTargetDisconnected, this));
    target_conn_->setReceiveCallback(std::bind(&Session::onTargetReceived, this, _1), 0);
    remote_target_ = bind_text;
    source_addr_ = user_conn->peerAddr().toString();
    network::IPAddress visitor_ip;
    uint16_t visitor_port = 0;
    source_ip_ = user_conn->peerAddr().get(visitor_ip, visitor_port)
                     ? visitor_ip.toString() : std::string();
    state_ = State::kEstablished;
    timeout_timer_->disable();
    parent_.onReverseSessionAttached(reverse_id_, token_);

    if (!initial.empty()) {
        total_down_bytes_ += initial.size();
        sendPlainToClient(kRecordData, initial.data(), initial.size());
        if (state_ == State::kTerm)
            return false;
    }

    LogInfo("[%u] reverse tcp established: channel=%s, bind=%s, user=%s",
            token_.id(), channel_name_.c_str(), bind_text.c_str(),
            source_addr_.c_str());
    return true;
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

        if (state_ == State::kWaitConnect) {
            if (record.type == kRecordConnect) {
                ConnectRequest request;
                if (!DecodeConnectRequest(record.payload.data(), record.payload.size(),
                                          request) ||
                    (request.proto != "tcp" && request.proto != "udp")) {
                    LogNotice("[%u] invalid connect request", token_.id());
                    endSession();
                    return;
                }

                channel_name_ = request.channel_name;
                source_addr_ = request.source;
                proto_ = request.proto;
                is_udp_ = (proto_ == "udp");
                LogDbg("[%u] connect request: channel=%s, proto=%s, remote=%s:%u",
                       token_.id(), channel_name_.c_str(), proto_.c_str(),
                       request.host.c_str(), static_cast<unsigned int>(request.port));

                if (request.direction == kConnectDirectionReverse) {
                    if (!handleReverseConnect(request))
                        return;
                } else {
                    startResolveOrConnect(request.host, request.port);
                }
                if (state_ == State::kTerm)
                    return;
                continue;
            }

            if (record.type == kRecordData) {
                startLegacyTarget();
                if (state_ == State::kTerm)
                    return;
                //! 继续走下面的数据处理，将数据放入连接建立前的待发送缓存。
            } else if (record.type == kRecordClose) {
                LogDbg("[%u] peer closed tunnel", token_.id());
                endSession();
                return;
            } else {
                LogNotice("[%u] expected connect request, got record: %u",
                          token_.id(), record.type);
                endSession();
                return;
            }
        }

        if (record.type == kRecordConnect) {
            LogNotice("[%u] duplicate connect request", token_.id());
            endSession();
            return;
        }

        if (record.type == kRecordData) {
            total_up_bytes_ += record.payload.size();

            if (state_ == State::kEstablished) {
                if (is_udp_) {
                    const ssize_t sent = record.payload.empty() ? 0 :
                        (reverse_ ? udp_socket_->send(record.payload.data(),
                                                      record.payload.size(),
                                                      reverse_udp_user_)
                                  : udp_socket_->send(record.payload.data(),
                                                      record.payload.size()));
                    if (sent < 0) {
                        LogNotice("[%u] send udp datagram fail", token_.id());
                        endSession();
                        return;
                    }
                } else if (!record.payload.empty() &&
                           !target_conn_->send(record.payload.data(), record.payload.size())) {
                    LogNotice("[%u] send to target fail", token_.id());
                    endSession();
                    return;
                }
            } else if (state_ == State::kResolvingTarget ||
                       state_ == State::kConnectingTarget) {
                if (is_udp_) {
                    size_t pending_size = 0;
                    for (const auto &item : pending_udp_datagrams_)
                        pending_size += item.size();
                    if (pending_size + record.payload.size() > kMaxPendingTarget) {
                        LogNotice("[%u] pending udp data overflow", token_.id());
                        endSession();
                        return;
                    }
                    pending_udp_datagrams_.push_back(record.payload);
                } else {
                    if (pending_target_.size() + record.payload.size() > kMaxPendingTarget) {
                        LogNotice("[%u] pending target data overflow", token_.id());
                        endSession();
                        return;
                    }
                    pending_target_.insert(pending_target_.end(),
                                           record.payload.begin(), record.payload.end());
                }
            } else {
                LogNotice("[%u] data record in invalid state", token_.id());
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

void Session::sendPlainToClient(uint8_t type, const uint8_t *data, size_t size)
{
    if (client_conn_ == nullptr || send_cipher_.IsFailed()) {
        endSession();
        return;
    }

    size_t offset = 0;
    while (offset < size) {
        const size_t chunk = std::min(kMaxRecordPayload, size - offset);
        std::vector<uint8_t> wire;

        if (!send_cipher_.Seal(type, data + offset, chunk, wire) ||
            !client_conn_->send(wire.data(), wire.size())) {
            LogNotice("[%u] send encrypted data fail", token_.id());
            endSession();
            return;
        }

        offset += chunk;
    }
}

void Session::flushPendingTarget()
{
    if (is_udp_) {
        if (udp_socket_ == nullptr) {
            endSession();
            return;
        }

        for (const auto &datagram : pending_udp_datagrams_) {
            if (!datagram.empty() &&
                udp_socket_->send(datagram.data(), datagram.size()) < 0) {
                LogNotice("[%u] flush pending udp datagram fail", token_.id());
                endSession();
                return;
            }
        }
        pending_udp_datagrams_.clear();
        return;
    }

    if (pending_target_.empty())
        return;

    if (target_conn_ == nullptr || target_conn_->isExpired()) {
        endSession();
        return;
    }

    const bool ok = target_conn_->send(pending_target_.data(), pending_target_.size());
    pending_target_.clear();

    if (!ok) {
        LogNotice("[%u] flush pending target data fail", token_.id());
        endSession();
    }
}

void Session::sendControlConfig()
{
    std::vector<ClientBindEndpoint> binds;
    if (!parent_.config().GetClientBinds(handshake_.ClientId(), binds) ||
        binds.empty()) {
        LogNotice("[%u] no client bind configured for %s", token_.id(),
                  handshake_.ClientId().c_str());
        endSession();
        return;
    }

    std::vector<uint8_t> payload;
    if (!EncodeClientBindConfig(binds, payload)) {
        LogErr("[%u] encode client bind config fail", token_.id());
        endSession();
        return;
    }

    std::string bind_text;
    for (const auto &bind : binds) {
        if (!bind_text.empty())
            bind_text += ",";
        bind_text += bind.host + ":" + std::to_string(bind.port);
    }

    LogInfo("[%u] push client bind to %s: %s", token_.id(),
            handshake_.ClientId().c_str(), bind_text.c_str());

    sendPlainToClient(kRecordConfig, payload.data(), payload.size());
    if (state_ != State::kTerm)
        closeClientAfterFlush();
}

void Session::UpdateRates()
{
    const auto now = std::chrono::steady_clock::now();
    const double elapsed = std::chrono::duration<double>(now - last_rate_at_).count();
    if (elapsed <= 0.05)
        return;

    const uint64_t up_delta = total_up_bytes_ - last_rate_up_bytes_;
    const uint64_t down_delta = total_down_bytes_ - last_rate_down_bytes_;

    up_kb_s_ = static_cast<double>(up_delta) / 1024.0 / elapsed;
    down_kb_s_ = static_cast<double>(down_delta) / 1024.0 / elapsed;

    last_rate_up_bytes_ = total_up_bytes_;
    last_rate_down_bytes_ = total_down_bytes_;
    last_rate_at_ = now;
}

void Session::FillStats(SessionStats &stats) const
{
    stats.client_id = handshake_.ClientId();
    stats.client_name = parent_.config().FindClientName(stats.client_id);
    stats.channel = presence_ ? "-" : channel_name_;
    stats.peer = (client_conn_ != nullptr)
                     ? client_conn_->peerAddr().toString() : std::string();
    stats.client_ip.clear();
    if (client_conn_ != nullptr) {
        network::IPAddress ip;
        uint16_t port = 0;
        if (client_conn_->peerAddr().get(ip, port))
            stats.client_ip = ip.toString();
    }
    stats.source = presence_ ? "-" : (source_addr_.empty() ? "-" : source_addr_);
    stats.source_ip = source_ip_;
    stats.remote = presence_ ? "-"
                             : (remote_target_.empty() ? "-" : remote_target_);
    stats.proto = presence_ ? "-" : proto_;
    stats.direction = presence_ ? "-" : (reverse_ ? "reverse" : "forward");
    stats.protocol_version = handshake_.Version();
    stats.control = handshake_.IsControl();
    stats.presence = presence_;
    stats.up_bytes = total_up_bytes_;
    stats.down_bytes = total_down_bytes_;
    stats.up_kb_s = up_kb_s_;
    stats.down_kb_s = down_kb_s_;
    stats.duration_seconds = static_cast<uint64_t>(
        std::chrono::duration<double>(
            std::chrono::steady_clock::now() - started_at_).count());

    switch (state_) {
        case State::kWaitClientHello:
        case State::kWaitClientFinished:
            stats.state = "handshake";
            break;
        case State::kWaitConnect:
            stats.state = "wait-connect";
            break;
        case State::kResolvingTarget:
            stats.state = "resolving";
            break;
        case State::kConnectingTarget:
            stats.state = "connecting";
            break;
        case State::kEstablished:
            stats.state = "established";
            break;
        case State::kPresence:
            stats.state = "online";
            break;
        case State::kTerm:
            stats.state = "closed";
            break;
    }
}

void Session::processPresenceRecords(network::Buffer &buff)
{
    const auto *data = static_cast<const uint8_t*>(buff.readableBegin());
    const size_t total = buff.readableSize();
    size_t offset = 0;

    while (offset < total && state_ != State::kTerm) {
        const size_t chunk = std::min(kDecodeChunkSize, total - offset);
        if (!decoder_.Feed(data + offset, chunk)) {
            endSession();
            return;
        }

        for (;;) {
            Record record;
            const auto result = decoder_.Next(record);
            if (result == RecordDecoder::Result::kNeedMore)
                break;
            if (result == RecordDecoder::Result::kError) {
                endSession();
                return;
            }

            if (record.type == kRecordPing || record.type == kRecordPong) {
                resetPresenceTimer();
            } else if (record.type == kRecordReverseRegister) {
                ReverseRegister request;
                std::string error;
                bool ok = DecodeReverseRegister(record.payload.data(),
                                                record.payload.size(), request);
                if (ok) {
                    network::IPAddress ip;
                    uint16_t port = 0;
                    const std::string client_ip =
                        client_conn_->peerAddr().get(ip, port) ? ip.toString() : "";
                    ok = parent_.reverseManager().Register(
                        token_, handshake_.ClientId(),
                        parent_.config().FindClientName(handshake_.ClientId()),
                        client_ip, request.channel_name, request.proto,
                        request.bind_host, request.bind_port, error);
                } else {
                    error = "invalid reverse register";
                }
                sendReverseBindResult(ok ? request.channel_name : std::string(),
                                      ok, error);
            } else if (record.type == kRecordClose) {
                endSession();
                return;
            } else {
                LogNotice("[%u] unexpected presence record: %u",
                          token_.id(), record.type);
                endSession();
                return;
            }
        }

        offset += chunk;
    }

    buff.hasReadAll();
}

void Session::resetPresenceTimer()
{
    presence_timer_->disable();
    presence_timer_->enable();
}

void Session::onPresenceTimeout()
{
    if (state_ == State::kTerm || !presence_)
        return;
    LogNotice("[%u] presence heartbeat timeout: %s", token_.id(),
              handshake_.ClientId().c_str());
    endSession();
}

bool Session::sendReverseOpen(uint32_t reverse_id, const std::string &channel)
{
    if (!presence_ || client_conn_ == nullptr || send_cipher_.IsFailed())
        return false;

    ReverseOpen request;
    request.reverse_id = reverse_id;
    request.channel_name = channel;

    std::vector<uint8_t> payload;
    std::vector<uint8_t> wire;
    if (!EncodeReverseOpen(request, payload) ||
        !send_cipher_.Seal(kRecordReverseOpen, payload.data(), payload.size(), wire) ||
        !client_conn_->send(wire.data(), wire.size()))
        return false;
    return true;
}

bool Session::sendReverseBindResult(const std::string &channel, bool success,
                                    const std::string &error)
{
    if (!presence_ || client_conn_ == nullptr || send_cipher_.IsFailed())
        return false;

    ReverseBindResult result;
    result.channel_name = channel;
    result.success = success;
    result.error = error;

    std::vector<uint8_t> payload;
    std::vector<uint8_t> wire;
    if (!EncodeReverseBindResult(result, payload) ||
        !send_cipher_.Seal(kRecordReverseBindResult, payload.data(), payload.size(), wire) ||
        !client_conn_->send(wire.data(), wire.size()))
        return false;
    return true;
}

void Session::close()
{
    endSession();
}

void Session::onClientDisconnected()
{
    if (state_ == State::kTerm)
        return;

    LogDbg("[%u] client disconnected", token_.id());
    endSession();
}

void Session::closeClientAfterFlush()
{
    if (state_ == State::kTerm || closing_)
        return;

    if (!ciphers_ready_ || client_conn_ == nullptr || client_conn_->isExpired()) {
        endSession();
        return;
    }

    closing_ = true;

    std::vector<uint8_t> wire;
    if (send_cipher_.Seal(kRecordClose, nullptr, 0, wire))
        client_conn_->send(wire.data(), wire.size());

    client_conn_->setSendCompleteCallback(std::bind(&Session::endSession, this));
    static const char kZero = 0;
    client_conn_->send(&kZero, 0);
    close_timer_->enable();
}

void Session::onTimeout()
{
    if (state_ == State::kTerm)
        return;

    LogNotice("[%u] session timeout, state=%d", token_.id(), static_cast<int>(state_));

    if (state_ == State::kConnectingTarget) {
        onTargetConnectFail();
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