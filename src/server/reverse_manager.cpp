#include "reverse_manager.h"

#include <algorithm>
#include <chrono>

#include <tbox/base/log.h>
#include <tbox/network/sockaddr.h>

namespace cpp_tunnel {
namespace server {

using namespace tbox;

namespace {
constexpr size_t kMaxInitialData = 1024 * 1024;
constexpr int kPendingTimeoutSeconds = 10;

std::string PeerIp(const network::SockAddr &addr)
{
    network::IPAddress ip;
    uint16_t port = 0;
    return addr.get(ip, port) ? ip.toString() : std::string();
}
}

ReverseManager::ReverseManager(event::Loop *loop,
                               OpenCallback open_cb,
                               CloseSessionCallback close_session_cb,
                               IsBlockedCallback is_blocked_cb)
  : loop_(loop)
  , open_cb_(std::move(open_cb))
  , close_session_cb_(std::move(close_session_cb))
  , is_blocked_cb_(std::move(is_blocked_cb))
{
}

ReverseManager::~ReverseManager()
{
    std::vector<Token> tokens;
    for (const auto &item : token_bindings_)
        tokens.push_back(item.first);
    for (const auto &token : tokens)
        Unregister(token);

    std::vector<uint32_t> pending_ids;
    for (const auto &item : pending_)
        pending_ids.push_back(item.first);
    for (uint32_t id : pending_ids)
        removePending(id, true);
    pending_.clear();
}

bool ReverseManager::Register(Token presence_token,
                              const std::string &client_id,
                              const std::string &client_name,
                              const std::string &client_ip,
                              const std::string &channel,
                              const std::string &proto,
                              const std::string &host,
                              uint16_t port,
                              std::string &error)
{
    if (channel.empty() || (proto != "tcp" && proto != "udp") ||
        host.empty() || port == 0) {
        error = "invalid reverse channel";
        return false;
    }

    for (const auto *binding : token_bindings_[presence_token]) {
        if (binding->channel == channel) {
            error = "duplicate reverse channel: " + channel;
            return false;
        }
    }

    const std::string bind_text = host + ":" + std::to_string(port);
    const std::string endpoint_key = proto + "|" + bind_text;
    if (endpoint_bindings_.find(endpoint_key) != endpoint_bindings_.end()) {
        error = "reverse endpoint already in use: " + bind_text;
        return false;
    }

    auto *binding = new Binding;
    binding->presence_token = presence_token;
    binding->client_id = client_id;
    binding->client_name = client_name;
    binding->client_ip = client_ip;
    binding->channel = channel;
    binding->proto = proto;
    binding->bind_host = host;
    binding->bind_port = port;
    binding->bind_text = bind_text;

    if (proto == "tcp") {
        binding->tcp_acceptor = new network::TcpRawAcceptor(loop_);
        if (!binding->tcp_acceptor->initialize(network::SockAddr::FromString(bind_text), 20)) {
            error = "bind " + bind_text + " fail";
            delete binding->tcp_acceptor;
            delete binding;
            return false;
        }
        binding->tcp_acceptor->setNewConnectionCallback(
            [this, binding](network::TcpConnection *conn) {
                onTcpUser(binding, conn);
            });
        if (!binding->tcp_acceptor->start()) {
            error = "start listener fail";
            binding->tcp_acceptor->cleanup();
            delete binding->tcp_acceptor;
            delete binding;
            return false;
        }
    } else {
        binding->udp_socket = new network::UdpSocket(loop_);
        binding->udp_socket->setReadBufferSize(65536);
        if (!binding->udp_socket->bind(network::SockAddr::FromString(bind_text))) {
            error = "bind " + bind_text + " fail";
            delete binding->udp_socket;
            delete binding;
            return false;
        }
        binding->udp_socket->setRecvCallback(
            [this, binding](const void *data, size_t size,
                            const network::SockAddr &from) {
                onUdpUser(binding, data, size, from);
            });
        if (!binding->udp_socket->enable()) {
            error = "enable udp listener fail";
            delete binding->udp_socket;
            delete binding;
            return false;
        }
    }

    token_bindings_[presence_token].push_back(binding);
    endpoint_bindings_[endpoint_key] = binding;

    LogInfo("reverse registered: client=%s, channel=%s, %s %s",
            client_name.c_str(), channel.c_str(), proto.c_str(), bind_text.c_str());
    return true;
}

ReverseManager::Binding* ReverseManager::findBinding(Token token,
                                                     const std::string &channel)
{
    auto it = token_bindings_.find(token);
    if (it == token_bindings_.end())
        return nullptr;
    for (auto *binding : it->second) {
        if (binding->channel == channel)
            return binding;
    }
    return nullptr;
}

void ReverseManager::closeBinding(Binding *binding)
{
    for (auto it = active_.begin(); it != active_.end();) {
        if (it->second.binding == binding) {
            const uint32_t id = it->first;
            it = active_.erase(it);
            if (close_session_cb_)
                close_session_cb_(id);
        } else {
            ++it;
        }
    }

    if (binding->tcp_acceptor != nullptr) {
        binding->tcp_acceptor->stop();
        binding->tcp_acceptor->cleanup();
        delete binding->tcp_acceptor;
        binding->tcp_acceptor = nullptr;
    }
    if (binding->udp_socket != nullptr) {
        binding->udp_socket->disable();
        delete binding->udp_socket;
        binding->udp_socket = nullptr;
    }

    const std::string endpoint_key = binding->proto + "|" + binding->bind_text;
    endpoint_bindings_.erase(endpoint_key);

    auto it = token_bindings_.find(binding->presence_token);
    if (it != token_bindings_.end()) {
        auto &vec = it->second;
        vec.erase(std::remove(vec.begin(), vec.end(), binding), vec.end());
        if (vec.empty())
            token_bindings_.erase(it);
    }

    delete binding;
}

void ReverseManager::Unregister(Token presence_token)
{
    for (auto it = active_.begin(); it != active_.end();) {
        if (it->second.presence_token == presence_token) {
            const uint32_t id = it->first;
            if (it->second.binding != nullptr && it->second.is_udp)
                it->second.binding->active_udp_sources.erase(it->second.udp_source_key);
            it = active_.erase(it);
            if (close_session_cb_)
                close_session_cb_(id);
        } else {
            ++it;
        }
    }

    for (auto it = pending_.begin(); it != pending_.end();) {
        if (it->second->presence_token == presence_token) {
            const uint32_t id = it->first;
            ++it;
            removePending(id, true);
        } else {
            ++it;
        }
    }

    auto it = token_bindings_.find(presence_token);
    if (it == token_bindings_.end())
        return;

    const auto bindings = it->second;
    for (auto *binding : bindings)
        closeBinding(binding);
}

void ReverseManager::onTcpUser(Binding *binding, network::TcpConnection *user_conn)
{
    const std::string peer_ip = PeerIp(user_conn->peerAddr());
    if (is_blocked_cb_ && !peer_ip.empty() &&
        is_blocked_cb_(binding->client_id, binding->channel, peer_ip)) {
        LogNotice("reverse tcp blocked: client=%s, channel=%s, ip=%s",
                  binding->client_id.c_str(), binding->channel.c_str(),
                  peer_ip.c_str());
        user_conn->disconnect();
        loop_->runNext([user_conn] { delete user_conn; });
        return;
    }

    if (pending_.size() >= 256) {
        user_conn->disconnect();
        loop_->runNext([user_conn] { delete user_conn; });
        return;
    }

    uint32_t id = next_reverse_id_++;
    if (next_reverse_id_ == 0)
        next_reverse_id_ = 1;

    auto *pending = new Pending;
    pending->id = id;
    pending->presence_token = binding->presence_token;
    pending->client_id = binding->client_id;
    pending->channel = binding->channel;
    pending->proto = binding->proto;
    pending->bind_text = binding->bind_text;
    pending->tcp_user = user_conn;

    user_conn->setReceiveCallback(
        [this, id](network::Buffer &buff) {
            auto it = pending_.find(id);
            if (it == pending_.end()) {
                buff.hasReadAll();
                return;
            }
            if (it->second->tcp_initial.size() + buff.readableSize() <= kMaxInitialData) {
                const auto *p = static_cast<const uint8_t*>(buff.readableBegin());
                it->second->tcp_initial.insert(it->second->tcp_initial.end(),
                                               p, p + buff.readableSize());
            }
            buff.hasReadAll();
        }, 0);
    user_conn->setDisconnectedCallback(
        [this, id, user_conn] {
            auto it = pending_.find(id);
            if (it == pending_.end()) {
                loop_->runNext([user_conn] { delete user_conn; });
                return;
            }
            Pending *pending = it->second;
            pending_.erase(it);
            if (pending->timer != nullptr) {
                pending->timer->disable();
                auto *timer = pending->timer;
            loop_->runNext([timer] { delete timer; });
            }
            pending->tcp_user = nullptr;
            delete pending;
            loop_->runNext([user_conn] { delete user_conn; });
        });

    pending->timer = loop_->newTimerEvent();
    pending->timer->initialize(std::chrono::seconds(kPendingTimeoutSeconds),
                               event::Event::Mode::kOneshot);
    pending->timer->setCallback([this, id] { onPendingTimeout(id); });
    pending->timer->enable();

    pending_[id] = pending;
    if (open_cb_)
        open_cb_(binding->presence_token, id, binding->channel);
}

void ReverseManager::onUdpUser(Binding *binding, const void *data, size_t size,
                               const network::SockAddr &from)
{
    const std::string peer_ip = PeerIp(from);
    if (is_blocked_cb_ && !peer_ip.empty() &&
        is_blocked_cb_(binding->client_id, binding->channel, peer_ip)) {
        LogNotice("reverse udp blocked: client=%s, channel=%s, ip=%s",
                  binding->client_id.c_str(), binding->channel.c_str(),
                  peer_ip.c_str());
        return;
    }

    const std::string source_key = from.toString();
    auto active_it = binding->active_udp_sources.find(source_key);
    if (active_it != binding->active_udp_sources.end()) {
        auto it = active_.find(active_it->second);
        if (it != active_.end() && it->second.udp_sink)
            it->second.udp_sink(data, size);
        return;
    }

    for (const auto &item : pending_) {
        Pending *pending = item.second;
        if (pending->is_udp && pending->presence_token == binding->presence_token &&
            pending->channel == binding->channel &&
            pending->udp_source_key == source_key) {
            if (pending->udp_initial.size() < 64)
                pending->udp_initial.emplace_back(
                    static_cast<const uint8_t*>(data),
                    static_cast<const uint8_t*>(data) + size);
            return;
        }
    }

    if (pending_.size() >= 256)
        return;

    uint32_t id = next_reverse_id_++;
    if (next_reverse_id_ == 0)
        next_reverse_id_ = 1;

    auto *pending = new Pending;
    pending->id = id;
    pending->presence_token = binding->presence_token;
    pending->client_id = binding->client_id;
    pending->channel = binding->channel;
    pending->proto = binding->proto;
    pending->bind_text = binding->bind_text;
    pending->is_udp = true;
    pending->udp_socket = binding->udp_socket;
    pending->udp_user = from;
    pending->udp_source_key = source_key;
    pending->udp_initial.emplace_back(
        static_cast<const uint8_t*>(data),
        static_cast<const uint8_t*>(data) + size);

    pending->timer = loop_->newTimerEvent();
    pending->timer->initialize(std::chrono::seconds(kPendingTimeoutSeconds),
                               event::Event::Mode::kOneshot);
    pending->timer->setCallback([this, id] { onPendingTimeout(id); });
    pending->timer->enable();

    pending_[id] = pending;
    if (open_cb_)
        open_cb_(binding->presence_token, id, binding->channel);
}

void ReverseManager::onPendingTimeout(uint32_t id)
{
    removePending(id, true);
}

void ReverseManager::removePending(uint32_t id, bool close_user)
{
    auto it = pending_.find(id);
    if (it == pending_.end())
        return;

    Pending *pending = it->second;
    pending_.erase(it);

    if (pending->timer != nullptr) {
        pending->timer->disable();
        auto *timer = pending->timer;
        loop_->runNext([timer] { delete timer; });
    }

    if (pending->tcp_user != nullptr && close_user) {
        auto *conn = pending->tcp_user;
        conn->setDisconnectedCallback(network::TcpConnection::DisconnectedCallback());
        conn->disconnect();
        loop_->runNext([conn] { delete conn; });
    }

    delete pending;
}

bool ReverseManager::TakeTcp(const std::string &client_id, uint32_t reverse_id,
                             const std::string &channel, const std::string &proto,
                             network::TcpConnection *&user_conn,
                             std::vector<uint8_t> &initial_data,
                             std::string &bind_text, std::string &error)
{
    auto it = pending_.find(reverse_id);
    if (it == pending_.end() || it->second->is_udp || it->second->tcp_user == nullptr) {
        error = "reverse session not found";
        return false;
    }

    Pending *pending = it->second;
    if (pending->client_id != client_id || pending->channel != channel ||
        pending->proto != proto) {
        error = "reverse session mismatch";
        return false;
    }

    const Token presence_token = pending->presence_token;
    user_conn = pending->tcp_user;
    initial_data = pending->tcp_initial;
    bind_text = pending->bind_text;

    pending_.erase(it);
    if (pending->timer != nullptr) {
        pending->timer->disable();
        auto *timer = pending->timer;
        loop_->runNext([timer] { delete timer; });
    }
    user_conn->setReceiveCallback(network::ByteStream::ReceiveCallback(), 0);
    user_conn->setDisconnectedCallback(network::TcpConnection::DisconnectedCallback());
    pending->tcp_user = nullptr;
    delete pending;

    Active active;
    active.id = reverse_id;
    active.presence_token = presence_token;
    active.is_udp = false;
    active_[reverse_id] = active;
    return true;
}

bool ReverseManager::TakeUdp(const std::string &client_id, uint32_t reverse_id,
                             const std::string &channel, const std::string &proto,
                             network::UdpSocket *&udp_socket,
                             network::SockAddr &user_addr,
                             std::vector<std::vector<uint8_t>> &initial_datagrams,
                             std::string &bind_text, std::string &error)
{
    auto it = pending_.find(reverse_id);
    if (it == pending_.end() || !it->second->is_udp || it->second->udp_socket == nullptr) {
        error = "reverse udp session not found";
        return false;
    }

    Pending *pending = it->second;
    if (pending->client_id != client_id || pending->channel != channel ||
        pending->proto != proto) {
        error = "reverse udp session mismatch";
        return false;
    }

    Binding *binding = findBinding(pending->presence_token, pending->channel);
    if (binding == nullptr) {
        error = "reverse binding gone";
        return false;
    }

    udp_socket = pending->udp_socket;
    user_addr = pending->udp_user;
    initial_datagrams = pending->udp_initial;
    bind_text = pending->bind_text;

    pending_.erase(it);
    if (pending->timer != nullptr) {
        pending->timer->disable();
        auto *timer = pending->timer;
        loop_->runNext([timer] { delete timer; });
    }

    Active active;
    active.id = reverse_id;
    active.presence_token = pending->presence_token;
    active.is_udp = true;
    active.binding = binding;
    active.udp_source_key = pending->udp_source_key;
    active_[reverse_id] = active;
    binding->active_udp_sources[pending->udp_source_key] = reverse_id;

    delete pending;
    return true;
}

void ReverseManager::AttachUdp(uint32_t reverse_id, UdpSink sink)
{
    auto it = active_.find(reverse_id);
    if (it != active_.end() && it->second.is_udp)
        it->second.udp_sink = std::move(sink);
}

void ReverseManager::Detach(uint32_t reverse_id)
{
    auto it = active_.find(reverse_id);
    if (it == active_.end())
        return;

    if (it->second.binding != nullptr && it->second.is_udp) {
        auto source_it = it->second.binding->active_udp_sources.find(it->second.udp_source_key);
        if (source_it != it->second.binding->active_udp_sources.end() &&
            source_it->second == reverse_id)
            it->second.binding->active_udp_sources.erase(source_it);
    }
    active_.erase(it);
}

}
}