#include "win_reverse_udp.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <utility>

#include <ws2tcpip.h>

namespace cpp_tunnel {
namespace win32 {

namespace {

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

}

ReverseUdp::ReverseUdp(std::vector<sockaddr_in> servers, std::string key,
                       std::string client_id, ChannelConfig channel,
                       int timeout_seconds, uint32_t reverse_id)
  : servers_(std::move(servers))
  , key_(std::move(key))
  , client_id_(std::move(client_id))
  , channel_(std::move(channel))
  , timeout_seconds_(timeout_seconds > 0 ? timeout_seconds : 10)
  , reverse_id_(reverse_id)
  , handshake_(key_, client_id_)
{
}

ReverseUdp::~ReverseUdp()
{
    Shutdown();
}

void ReverseUdp::Start()
{
    HANDLE thread = ::CreateThread(nullptr, 0, ThreadProc, this, 0, nullptr);
    if (thread != nullptr)
        ::CloseHandle(thread);
    else
        delete this;
}

DWORD WINAPI ReverseUdp::ThreadProc(LPVOID param)
{
    auto *self = static_cast<ReverseUdp*>(param);
    self->Run();
    delete self;
    return 0;
}

void ReverseUdp::Run()
{
    sockaddr_in target;
    std::memset(&target, 0, sizeof(target));
    addrinfo hints;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo *result = nullptr;
    if (::getaddrinfo(channel_.local_host.c_str(),
                      std::to_string(channel_.local_port).c_str(),
                      &hints, &result) != 0 || result == nullptr) {
        std::fprintf(stderr, "reverse udp resolve local target fail: %s\n",
                     channel_.local_host.c_str());
        return;
    }
    std::memcpy(&target, result->ai_addr, sizeof(sockaddr_in));
    ::freeaddrinfo(result);

    if (!ConnectTunnel() || !Handshake() || !SendConnectRequest()) {
        Shutdown();
        return;
    }
    if (!OpenLocalUdp(target))
        return;

    SetTimeout(tunnel_socket_, 0);
    uint64_t last_activity = NowMs();
    std::vector<uint8_t> buffer(65536);

    while (!stop_) {
        if (NowMs() - last_activity > 60000)
            break;

        fd_set read_set;
        FD_ZERO(&read_set);
        FD_SET(tunnel_socket_, &read_set);
        FD_SET(udp_socket_, &read_set);
        timeval tv;
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        const int ready = ::select(0, &read_set, nullptr, nullptr, &tv);
        if (ready == 0)
            continue;
        if (ready == SOCKET_ERROR)
            break;

        if (FD_ISSET(udp_socket_, &read_set)) {
            const int size = ::recv(udp_socket_,
                                    reinterpret_cast<char*>(buffer.data()),
                                    static_cast<int>(buffer.size()), 0);
            if (size > 0) {
                if (!SendRecord(kRecordData, buffer.data(), static_cast<size_t>(size)))
                    break;
                last_activity = NowMs();
            }
        }

        if (FD_ISSET(tunnel_socket_, &read_set)) {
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
                if (!record.payload.empty() &&
                    ::send(udp_socket_,
                           reinterpret_cast<const char*>(record.payload.data()),
                           static_cast<int>(record.payload.size()), 0) < 0)
                    break;
                last_activity = NowMs();
            } else if (record.type == kRecordClose) {
                break;
            } else {
                break;
            }
        }
    }

    Shutdown();
}

bool ReverseUdp::ConnectTunnel()
{
    tunnel_socket_ = ConnectServer(servers_, timeout_seconds_);
    return tunnel_socket_ != INVALID_SOCKET;
}

bool ReverseUdp::Handshake()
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
    return handshake_.BuildClientFinished(finished) &&
           SendAll(tunnel_socket_, finished.data(), finished.size());
}

bool ReverseUdp::SendConnectRequest()
{
    ConnectRequest request;
    request.channel_name = channel_.name;
    request.proto = "udp";
    request.host = channel_.local_host;
    request.port = channel_.local_port;
    request.direction = kConnectDirectionReverse;
    request.reverse_id = reverse_id_;

    std::vector<uint8_t> payload;
    if (!EncodeConnectRequest(request, payload))
        return false;
    return SendRecord(kRecordConnect, payload.data(), payload.size());
}

bool ReverseUdp::OpenLocalUdp(const sockaddr_in &target)
{
    udp_socket_ = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (udp_socket_ == INVALID_SOCKET)
        return false;
    if (::connect(udp_socket_, reinterpret_cast<const sockaddr*>(&target),
                  sizeof(target)) == SOCKET_ERROR) {
        ::closesocket(udp_socket_);
        udp_socket_ = INVALID_SOCKET;
        return false;
    }
    return true;
}

bool ReverseUdp::SendRecord(uint8_t type, const void *data, size_t size)
{
    std::vector<uint8_t> wire;
    return send_cipher_.Seal(type, data, size, wire) &&
           SendAll(tunnel_socket_, wire.data(), wire.size());
}

void ReverseUdp::Shutdown()
{
    stop_ = true;
    if (tunnel_socket_ != INVALID_SOCKET) {
        ::shutdown(tunnel_socket_, SD_BOTH);
        ::closesocket(tunnel_socket_);
        tunnel_socket_ = INVALID_SOCKET;
    }
    if (udp_socket_ != INVALID_SOCKET) {
        ::closesocket(udp_socket_);
        udp_socket_ = INVALID_SOCKET;
    }
}

}
}