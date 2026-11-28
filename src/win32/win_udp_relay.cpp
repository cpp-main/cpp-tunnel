#include "win_udp_relay.h"

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstring>

namespace cpp_tunnel {
namespace win32 {

namespace {

constexpr size_t kMaxQueueDatagrams = 256;
constexpr size_t kMaxQueueBytes = 1024 * 1024;
constexpr uint64_t kIdleTimeoutMs = 60 * 1000;
constexpr size_t kDecodeChunkSize = 64 * 1024;

struct LogLock {
    CRITICAL_SECTION cs;
    LogLock() { ::InitializeCriticalSection(&cs); }
    ~LogLock() { ::DeleteCriticalSection(&cs); }
};
LogLock g_log_lock;

void UdpLog(const char *fmt, ...)
{
    ::EnterCriticalSection(&g_log_lock.cs);
    std::printf("[udp-relay] ");
    va_list args;
    va_start(args, fmt);
    std::vprintf(fmt, args);
    va_end(args);
    std::printf("\n");
    std::fflush(stdout);
    ::LeaveCriticalSection(&g_log_lock.cs);
}

uint64_t NowMs()
{
    return ::GetTickCount64();
}

bool SendAll(SOCKET s, const void *data, size_t size)
{
    const auto *p = static_cast<const char*>(data);
    size_t remain = size;
    while (remain > 0) {
        const int chunk = static_cast<int>(std::min<size_t>(remain, 1 << 20));
        const int ret = ::send(s, p, chunk, 0);
        if (ret > 0) {
            p += ret;
            remain -= static_cast<size_t>(ret);
            continue;
        }
        if (ret == SOCKET_ERROR && WSAGetLastError() == WSAEINTR)
            continue;
        return false;
    }
    return true;
}

bool RecvExact(SOCKET s, void *data, size_t size)
{
    auto *p = static_cast<char*>(data);
    size_t remain = size;
    while (remain > 0) {
        const int chunk = static_cast<int>(std::min<size_t>(remain, 1 << 20));
        const int ret = ::recv(s, p, chunk, 0);
        if (ret > 0) {
            p += ret;
            remain -= static_cast<size_t>(ret);
            continue;
        }
        if (ret == 0)
            return false;
        if (WSAGetLastError() == WSAEINTR)
            continue;
        return false;
    }
    return true;
}

void SetTimeout(SOCKET s, int milliseconds)
{
    const DWORD value = static_cast<DWORD>(milliseconds);
    ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO,
                 reinterpret_cast<const char*>(&value), sizeof(value));
    ::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO,
                 reinterpret_cast<const char*>(&value), sizeof(value));
}

SOCKET ConnectServer(const std::vector<sockaddr_in> &servers, int timeout_seconds)
{
    for (const auto &addr : servers) {
        SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET)
            continue;

        u_long nonblock = 1;
        ::ioctlsocket(s, FIONBIO, &nonblock);

        int ret = ::connect(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
        if (ret == SOCKET_ERROR) {
            const int err = WSAGetLastError();
            if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
                ::closesocket(s);
                continue;
            }

            fd_set write_set;
            FD_ZERO(&write_set);
            FD_SET(s, &write_set);
            timeval tv;
            tv.tv_sec = timeout_seconds;
            tv.tv_usec = 0;
            if (::select(0, nullptr, &write_set, nullptr, &tv) <= 0) {
                ::closesocket(s);
                continue;
            }

            int so_error = 0;
            int len = sizeof(so_error);
            if (::getsockopt(s, SOL_SOCKET, SO_ERROR,
                             reinterpret_cast<char*>(&so_error), &len) != 0 ||
                so_error != 0) {
                ::closesocket(s);
                continue;
            }
        }

        nonblock = 0;
        ::ioctlsocket(s, FIONBIO, &nonblock);
        SetTimeout(s, timeout_seconds * 1000);
        return s;
    }
    return INVALID_SOCKET;
}

uint32_t Load32Be(const uint8_t *p)
{
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

std::string PeerKey(const sockaddr_in &addr)
{
    const uint8_t *ip = reinterpret_cast<const uint8_t*>(&addr.sin_addr.s_addr);
    char text[64];
    std::snprintf(text, sizeof(text), "%u.%u.%u.%u:%u",
                  ip[0], ip[1], ip[2], ip[3], ntohs(addr.sin_port));
    return text;
}

}

UdpFlow::UdpFlow(UdpRelayManager *manager, SOCKET udp_socket,
                 const ChannelConfig &channel, const std::string &key,
                 const std::string &client_id, int timeout_seconds,
                 const sockaddr_in &source, const std::string &source_key)
  : manager_(manager)
  , udp_socket_(udp_socket)
  , channel_(channel)
  , key_(key)
  , client_id_(client_id)
  , timeout_seconds_(timeout_seconds > 0 ? timeout_seconds : 10)
  , source_(source)
  , source_key_(source_key)
  , handshake_(key, client_id)
{
    ::InitializeCriticalSection(&queue_lock_);
    queue_event_ = ::CreateEvent(nullptr, FALSE, FALSE, nullptr);
    last_activity_ms_ = NowMs();
}

UdpFlow::~UdpFlow()
{
    if (queue_event_ != nullptr)
        ::CloseHandle(queue_event_);
    ::DeleteCriticalSection(&queue_lock_);
}

void UdpFlow::Start()
{
    HANDLE thread = ::CreateThread(nullptr, 0, FlowThreadProc, this, 0, nullptr);
    if (thread != nullptr)
        ::CloseHandle(thread);
    else
        RequestStop();
}

void UdpFlow::Push(const void *data, size_t size)
{
    if (stop_ || data == nullptr || size == 0)
        return;

    const auto *p = static_cast<const uint8_t*>(data);
    ::EnterCriticalSection(&queue_lock_);
    if (queue_.size() < kMaxQueueDatagrams && queue_bytes_ + size <= kMaxQueueBytes) {
        queue_.emplace_back(p, p + size);
        queue_bytes_ += size;
        last_activity_ms_ = NowMs();
    }
    ::LeaveCriticalSection(&queue_lock_);
    ::SetEvent(queue_event_);
}

void UdpFlow::RequestStop()
{
    stop_ = true;
    if (tunnel_socket_ != INVALID_SOCKET)
        ::shutdown(tunnel_socket_, SD_BOTH);
    if (queue_event_ != nullptr)
        ::SetEvent(queue_event_);
}

DWORD WINAPI UdpFlow::FlowThreadProc(LPVOID param)
{
    static_cast<UdpFlow*>(param)->Run();
    return 0;
}

DWORD WINAPI UdpFlow::SenderThreadProc(LPVOID param)
{
    static_cast<UdpFlow*>(param)->SenderLoop();
    return 0;
}

void UdpFlow::Run()
{
    sockaddr_in remote_addr;
    std::memset(&remote_addr, 0, sizeof(remote_addr));
    remote_addr.sin_family = AF_INET;
    remote_addr.sin_port = htons(channel_.remote_port);
    if (::inet_pton(AF_INET, channel_.remote_host.c_str(),
                    &remote_addr.sin_addr) != 1) {
        addrinfo hints;
        std::memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_DGRAM;
        addrinfo *result = nullptr;
        if (::getaddrinfo(channel_.remote_host.c_str(),
                          std::to_string(channel_.remote_port).c_str(),
                          &hints, &result) != 0 || result == nullptr) {
            UdpLog("resolve remote fail: %s", channel_.remote_host.c_str());
            Cleanup();
            return;
        }
        std::memcpy(&remote_addr, result->ai_addr, sizeof(sockaddr_in));
        ::freeaddrinfo(result);
    }

    if (!ConnectTunnel() || !Handshake() || !SendConnectRequest()) {
        Cleanup();
        return;
    }

    SetTimeout(tunnel_socket_, 0);
    sender_thread_ = ::CreateThread(nullptr, 0, SenderThreadProc, this, 0, nullptr);
    if (sender_thread_ == nullptr) {
        Cleanup();
        return;
    }

    bool running = true;
    while (running && !stop_) {
        if (NowMs() - last_activity_ms_ > kIdleTimeoutMs)
            break;

        fd_set read_set;
        FD_ZERO(&read_set);
        FD_SET(tunnel_socket_, &read_set);
        timeval tv;
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        const int ready = ::select(0, &read_set, nullptr, nullptr, &tv);
        if (ready == 0)
            continue;
        if (ready == SOCKET_ERROR)
            break;

        uint8_t header[kRecordHeaderSize];
        if (!RecvExact(tunnel_socket_, header, sizeof(header)))
            break;

        const uint32_t cipher_size = Load32Be(header);
        if (cipher_size < kRecordTagSize + 1 ||
            cipher_size > kMaxRecordPlain + kRecordTagSize)
            break;

        std::vector<uint8_t> wire(kRecordHeaderSize + cipher_size);
        std::memcpy(wire.data(), header, sizeof(header));
        if (!RecvExact(tunnel_socket_, wire.data() + kRecordHeaderSize, cipher_size))
            break;

        Record record;
        if (!recv_cipher_.Open(wire.data(), wire.size(), record))
            break;

        if (record.type == kRecordData) {
            if (!record.payload.empty()) {
                ::sendto(udp_socket_,
                         reinterpret_cast<const char*>(record.payload.data()),
                         static_cast<int>(record.payload.size()), 0,
                         reinterpret_cast<const sockaddr*>(&source_),
                         sizeof(source_));
            }
            last_activity_ms_ = NowMs();
        } else if (record.type == kRecordClose) {
            break;
        } else {
            break;
        }
    }

    Cleanup();
}

void UdpFlow::SenderLoop()
{
    while (!stop_) {
        ::WaitForSingleObject(queue_event_, 1000);

        std::deque<std::vector<uint8_t>> pending;
        ::EnterCriticalSection(&queue_lock_);
        pending.swap(queue_);
        queue_bytes_ = 0;
        ::LeaveCriticalSection(&queue_lock_);

        for (const auto &datagram : pending) {
            if (stop_)
                break;
            if (!SendRecord(datagram.data(), datagram.size())) {
                RequestStop();
                return;
            }
            last_activity_ms_ = NowMs();
        }
    }
}

bool UdpFlow::ConnectTunnel()
{
    tunnel_socket_ = INVALID_SOCKET;
    tunnel_socket_ = ConnectServer(manager_->servers_, timeout_seconds_);
    if (tunnel_socket_ == INVALID_SOCKET) {
        UdpLog("connect tunnel server fail");
        return false;
    }
    return true;
}

bool UdpFlow::Handshake()
{
    std::vector<uint8_t> hello;
    if (!handshake_.BuildClientHello(hello) ||
        !SendAll(tunnel_socket_, hello.data(), hello.size()))
        return false;

    std::vector<uint8_t> server_hello(kServerHelloSize);
    if (!RecvExact(tunnel_socket_, server_hello.data(), server_hello.size()) ||
        !handshake_.ParseServerHello(server_hello.data(), server_hello.size()))
        return false;

    TunnelKeys keys;
    if (!handshake_.DeriveKeys(keys))
        return false;

    const bool ok =
        send_cipher_.Init(keys.client_to_server_key, keys.client_to_server_nonce) &&
        recv_cipher_.Init(keys.server_to_client_key, keys.server_to_client_nonce);
    keys.Clear();
    if (!ok)
        return false;

    std::vector<uint8_t> finished;
    if (!handshake_.BuildClientFinished(finished) ||
        !SendAll(tunnel_socket_, finished.data(), finished.size()))
        return false;

    return true;
}

bool UdpFlow::SendConnectRequest()
{
    ConnectRequest request;
    request.channel_name = channel_.name;
    request.proto = "udp";
    request.host = channel_.remote_host;
    request.port = channel_.remote_port;
    request.source = source_key_;

    std::vector<uint8_t> payload;
    if (!EncodeConnectRequest(request, payload))
        return false;

    std::vector<uint8_t> wire;
    return send_cipher_.Seal(kRecordConnect, payload.data(), payload.size(), wire) &&
           SendAll(tunnel_socket_, wire.data(), wire.size());
}

bool UdpFlow::SendRecord(const void *data, size_t size)
{
    std::vector<uint8_t> wire;
    return send_cipher_.Seal(kRecordData, data, size, wire) &&
           SendAll(tunnel_socket_, wire.data(), wire.size());
}

void UdpFlow::Cleanup()
{
    stop_ = true;
    if (tunnel_socket_ != INVALID_SOCKET) {
        ::shutdown(tunnel_socket_, SD_BOTH);
        ::closesocket(tunnel_socket_);
        tunnel_socket_ = INVALID_SOCKET;
    }
    if (queue_event_ != nullptr)
        ::SetEvent(queue_event_);

    if (sender_thread_ != nullptr) {
        ::WaitForSingleObject(sender_thread_, 3000);
        ::CloseHandle(sender_thread_);
        sender_thread_ = nullptr;
    }

    if (manager_ != nullptr)
        manager_->RemoveFlow(source_key_, this);
    delete this;
}

UdpRelayManager::UdpRelayManager(const ChannelConfig &channel,
                                 const std::vector<sockaddr_in> &servers,
                                 const std::string &key,
                                 const std::string &client_id,
                                 int timeout_seconds)
  : channel_(channel)
  , servers_(servers)
  , key_(key)
  , client_id_(client_id)
  , timeout_seconds_(timeout_seconds)
{
    ::InitializeCriticalSection(&flows_lock_);
}

UdpRelayManager::~UdpRelayManager()
{
    Stop();
    ::DeleteCriticalSection(&flows_lock_);
}

bool UdpRelayManager::Start()
{
    udp_socket_ = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (udp_socket_ == INVALID_SOCKET)
        return false;

    sockaddr_in bind_addr;
    std::memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(channel_.local_port);
    if (::inet_pton(AF_INET, channel_.local_host.c_str(), &bind_addr.sin_addr) != 1) {
        ::closesocket(udp_socket_);
        udp_socket_ = INVALID_SOCKET;
        return false;
    }

    const char reuse = 1;
    ::setsockopt(udp_socket_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    if (::bind(udp_socket_, reinterpret_cast<const sockaddr*>(&bind_addr),
               sizeof(bind_addr)) == SOCKET_ERROR) {
        ::closesocket(udp_socket_);
        udp_socket_ = INVALID_SOCKET;
        return false;
    }

    DWORD timeout = 1000;
    ::setsockopt(udp_socket_, SOL_SOCKET, SO_RCVTIMEO,
                 reinterpret_cast<const char*>(&timeout), sizeof(timeout));

    listener_thread_ = ::CreateThread(nullptr, 0, ListenerThreadProc, this, 0, nullptr);
    if (listener_thread_ == nullptr) {
        ::closesocket(udp_socket_);
        udp_socket_ = INVALID_SOCKET;
        return false;
    }
    return true;
}

void UdpRelayManager::Stop()
{
    if (stop_)
        return;
    stop_ = true;

    if (udp_socket_ != INVALID_SOCKET) {
        ::closesocket(udp_socket_);
        udp_socket_ = INVALID_SOCKET;
    }

    if (listener_thread_ != nullptr) {
        ::WaitForSingleObject(listener_thread_, 3000);
        ::CloseHandle(listener_thread_);
        listener_thread_ = nullptr;
    }

    std::vector<UdpFlow*> flows;
    ::EnterCriticalSection(&flows_lock_);
    for (auto &item : flows_)
        flows.push_back(item.second);
    ::LeaveCriticalSection(&flows_lock_);

    for (auto *flow : flows)
        flow->RequestStop();

    for (int i = 0; i < 30; ++i) {
        ::EnterCriticalSection(&flows_lock_);
        const bool empty = flows_.empty();
        ::LeaveCriticalSection(&flows_lock_);
        if (empty)
            break;
        ::Sleep(100);
    }
}

void UdpRelayManager::RemoveFlow(const std::string &source_key, UdpFlow *flow)
{
    ::EnterCriticalSection(&flows_lock_);
    auto it = flows_.find(source_key);
    if (it != flows_.end() && it->second == flow)
        flows_.erase(it);
    ::LeaveCriticalSection(&flows_lock_);
}

DWORD WINAPI UdpRelayManager::ListenerThreadProc(LPVOID param)
{
    static_cast<UdpRelayManager*>(param)->ListenerLoop();
    return 0;
}

void UdpRelayManager::ListenerLoop()
{
    std::vector<uint8_t> buffer(65536);
    while (!stop_) {
        sockaddr_in source;
        int source_len = sizeof(source);
        const int ret = ::recvfrom(udp_socket_,
                                   reinterpret_cast<char*>(buffer.data()),
                                   static_cast<int>(buffer.size()), 0,
                                   reinterpret_cast<sockaddr*>(&source),
                                   &source_len);
        if (ret <= 0)
            continue;

        const std::string key = PeerKey(source);
        UdpFlow *flow = nullptr;

        ::EnterCriticalSection(&flows_lock_);
        auto it = flows_.find(key);
        if (it != flows_.end()) {
            flow = it->second;
        } else if (flows_.size() < 1024) {
            flow = new UdpFlow(this, udp_socket_, channel_, key_,
                               client_id_, timeout_seconds_, source, key);
            flows_[key] = flow;
            flow->Start();
        }

        if (flow != nullptr)
            flow->Push(buffer.data(), static_cast<size_t>(ret));
        ::LeaveCriticalSection(&flows_lock_);
    }
}

}
}