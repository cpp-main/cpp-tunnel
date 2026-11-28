#include "win_session.h"

#include <windows.h>

#include <algorithm>
#include <climits>
#include <cstdarg>
#include <cstdio>
#include <cstring>

namespace cpp_tunnel {
namespace win32 {

namespace {

struct LogLock {
    CRITICAL_SECTION cs;
    LogLock() { ::InitializeCriticalSection(&cs); }
    ~LogLock() { ::DeleteCriticalSection(&cs); }
};

LogLock g_log_lock;

struct PumpParam {
    Session *session;
    bool local_to_tunnel;
};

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

void SetNoDelay(SOCKET s)
{
    const char value = 1;
    ::setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &value, sizeof(value));
}

uint32_t Load32Be(const uint8_t *p)
{
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

}

Session::Session(SOCKET local_socket, const std::vector<sockaddr_in> &servers,
                 const std::string &key, const std::string &client_id,
                 const std::string &channel_name, const std::string &proto,
                 const std::string &remote_host, uint16_t remote_port,
                 int timeout_seconds, int id,
                 uint8_t direction, uint32_t reverse_id)
  : local_socket_(local_socket)
  , servers_(servers)
  , key_(key)
  , channel_name_(channel_name)
  , proto_(proto)
  , remote_host_(remote_host)
  , remote_port_(remote_port)
  , has_remote_target_(!remote_host.empty() && remote_port != 0)
  , direction_(direction)
  , reverse_id_(reverse_id)
  , timeout_seconds_(timeout_seconds > 0 ? timeout_seconds : 10)
  , id_(id)
  , handshake_(key, client_id)
{
}

Session::~Session()
{
    CloseSockets();
}

void Session::Log(const char *fmt, ...)
{
    ::EnterCriticalSection(&g_log_lock.cs);
    std::printf("[win-client %d] ", id_);
    va_list args;
    va_start(args, fmt);
    std::vprintf(fmt, args);
    va_end(args);
    std::printf("\n");
    std::fflush(stdout);
    ::LeaveCriticalSection(&g_log_lock.cs);
}

void Session::Abort()
{
    aborted_ = true;
    if (local_socket_ != INVALID_SOCKET)
        ::shutdown(local_socket_, SD_BOTH);
    if (tunnel_socket_ != INVALID_SOCKET)
        ::shutdown(tunnel_socket_, SD_BOTH);
}

void Session::CloseSockets()
{
    if (local_socket_ != INVALID_SOCKET) {
        ::closesocket(local_socket_);
        local_socket_ = INVALID_SOCKET;
    }
    if (tunnel_socket_ != INVALID_SOCKET) {
        ::closesocket(tunnel_socket_);
        tunnel_socket_ = INVALID_SOCKET;
    }
}

bool Session::ConnectTunnel()
{
    for (const auto &addr : servers_) {
        SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET)
            continue;

        SetNoDelay(s);

        u_long nonblock = 1;
        if (::ioctlsocket(s, FIONBIO, &nonblock) != 0) {
            ::closesocket(s);
            continue;
        }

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
            tv.tv_sec = timeout_seconds_;
            tv.tv_usec = 0;

            ret = ::select(0, nullptr, &write_set, nullptr, &tv);
            if (ret <= 0) {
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
        if (::ioctlsocket(s, FIONBIO, &nonblock) != 0) {
            ::closesocket(s);
            continue;
        }

        tunnel_socket_ = s;
        SetTimeout(tunnel_socket_, timeout_seconds_ * 1000);
        Log("connected to tunnel server");
        return true;
    }

    Log("cannot connect to any tunnel server address");
    return false;
}

bool Session::Handshake()
{
    std::vector<uint8_t> hello;
    if (!handshake_.BuildClientHello(hello)) {
        Log("generate client hello fail");
        return false;
    }
    if (!SendAll(tunnel_socket_, hello.data(), hello.size())) {
        Log("send client hello fail");
        return false;
    }

    std::vector<uint8_t> server_hello(kServerHelloSize);
    if (!RecvExact(tunnel_socket_, server_hello.data(), server_hello.size())) {
        Log("receive server hello fail");
        return false;
    }
    if (!handshake_.ParseServerHello(server_hello.data(), server_hello.size())) {
        Log("server authentication fail (wrong key or attacker)");
        return false;
    }

    TunnelKeys keys;
    if (!handshake_.DeriveKeys(keys)) {
        Log("derive session keys fail");
        return false;
    }
    if (!send_cipher_.Init(keys.client_to_server_key, keys.client_to_server_nonce) ||
        !recv_cipher_.Init(keys.server_to_client_key, keys.server_to_client_nonce)) {
        keys.Clear();
        Log("initialize session ciphers fail");
        return false;
    }
    keys.Clear();

    std::vector<uint8_t> finished;
    if (!handshake_.BuildClientFinished(finished) ||
        !SendAll(tunnel_socket_, finished.data(), finished.size())) {
        Log("send client finished fail");
        return false;
    }

    SetTimeout(tunnel_socket_, 0);
    return true;
}

bool Session::SendConnectRequest()
{
    ConnectRequest request;
    request.channel_name = channel_name_;
    request.proto = proto_.empty() ? "tcp" : proto_;
    request.host = remote_host_;
    request.port = remote_port_;
    request.direction = direction_;
    request.reverse_id = reverse_id_;

    sockaddr_in local_peer;
    int local_peer_len = sizeof(local_peer);
    if (::getpeername(local_socket_, reinterpret_cast<sockaddr*>(&local_peer),
                      &local_peer_len) == 0) {
        char ip[INET_ADDRSTRLEN] = {0};
        if (::inet_ntop(AF_INET, &local_peer.sin_addr, ip, sizeof(ip)) != nullptr) {
            request.source = std::string(ip) + ":" +
                             std::to_string(ntohs(local_peer.sin_port));
        }
    }

    std::vector<uint8_t> payload;
    if (!EncodeConnectRequest(request, payload))
        return false;

    std::vector<uint8_t> wire;
    if (!send_cipher_.Seal(kRecordConnect, payload.data(), payload.size(), wire) ||
        !SendAll(tunnel_socket_, wire.data(), wire.size()))
        return false;

    Log("connect request: channel=%s, remote=%s:%u", channel_name_.c_str(),
        remote_host_.c_str(), static_cast<unsigned int>(remote_port_));
    return true;
}

void Session::PumpLocalToTunnel()
{
    std::vector<uint8_t> buffer(65536);

    while (!aborted_) {
        const int n = ::recv(local_socket_,
                             reinterpret_cast<char*>(buffer.data()),
                             static_cast<int>(buffer.size()), 0);

        if (n > 0) {
            size_t offset = 0;
            const size_t total = static_cast<size_t>(n);
            while (offset < total) {
                const size_t chunk = std::min(kMaxRecordPayload, total - offset);
                std::vector<uint8_t> wire;
                if (!send_cipher_.Seal(kRecordData, buffer.data() + offset, chunk, wire) ||
                    !SendAll(tunnel_socket_, wire.data(), wire.size())) {
                    Log("send encrypted data fail");
                    Abort();
                    return;
                }
                offset += chunk;
            }
            continue;
        }

        if (n == 0) {
            std::vector<uint8_t> wire;
            if (send_cipher_.Seal(kRecordClose, nullptr, 0, wire))
                SendAll(tunnel_socket_, wire.data(), wire.size());
            ::shutdown(tunnel_socket_, SD_SEND);
            return;
        }

        const int err = WSAGetLastError();
        if (err == WSAEINTR)
            continue;
        Log("local recv fail: %d", err);
        Abort();
        return;
    }
}

void Session::PumpTunnelToLocal()
{
    for (;;) {
        if (aborted_)
            return;

        uint8_t header[kRecordHeaderSize];
        if (!RecvExact(tunnel_socket_, header, sizeof(header))) {
            ::shutdown(local_socket_, SD_SEND);
            ::shutdown(local_socket_, SD_RECEIVE);
            return;
        }

        const uint32_t cipher_size = Load32Be(header);
        if (cipher_size < kRecordTagSize + 1 ||
            cipher_size > kMaxRecordPlain + kRecordTagSize) {
            Log("invalid record length: %u", cipher_size);
            Abort();
            return;
        }

        std::vector<uint8_t> wire(kRecordHeaderSize + cipher_size);
        std::memcpy(wire.data(), header, sizeof(header));
        if (!RecvExact(tunnel_socket_, wire.data() + kRecordHeaderSize, cipher_size)) {
            Log("receive tunnel record fail");
            Abort();
            return;
        }

        Record record;
        if (!recv_cipher_.Open(wire.data(), wire.size(), record)) {
            Log("decrypt tunnel record fail");
            Abort();
            return;
        }

        if (record.type == kRecordData) {
            if (!record.payload.empty() &&
                !SendAll(local_socket_, record.payload.data(), record.payload.size())) {
                Log("send to local app fail");
                Abort();
                return;
            }
        } else if (record.type == kRecordClose) {
            ::shutdown(local_socket_, SD_SEND);
            ::shutdown(local_socket_, SD_RECEIVE);
            return;
        } else {
            Log("unknown record type: %u", record.type);
            Abort();
            return;
        }
    }
}

DWORD WINAPI Session::PumpThreadProc(LPVOID param)
{
    PumpParam *p = static_cast<PumpParam*>(param);
    if (p->local_to_tunnel)
        p->session->PumpLocalToTunnel();
    else
        p->session->PumpTunnelToLocal();
    delete p;
    return 0;
}

void Session::Run()
{
    if (!handshake_.IsValid()) {
        Log("invalid pre-shared key");
        CloseSockets();
        return;
    }

    SetTimeout(local_socket_, 0);
    SetNoDelay(local_socket_);

    if (!ConnectTunnel() || !Handshake()) {
        Abort();
        CloseSockets();
        return;
    }

    if (has_remote_target_ && !SendConnectRequest()) {
        Log("send connect request fail");
        Abort();
        CloseSockets();
        return;
    }

    Log("tunnel established");

    auto *writer_param = new PumpParam{this, true};
    auto *reader_param = new PumpParam{this, false};
    HANDLE writer = ::CreateThread(nullptr, 0, &Session::PumpThreadProc, writer_param, 0, nullptr);
    HANDLE reader = ::CreateThread(nullptr, 0, &Session::PumpThreadProc, reader_param, 0, nullptr);

    if (writer == nullptr || reader == nullptr) {
        Log("create relay thread fail");
        if (writer == nullptr)
            delete writer_param;
        if (reader == nullptr)
            delete reader_param;
        if (writer != nullptr)
            ::CloseHandle(writer);
        if (reader != nullptr)
            ::CloseHandle(reader);
        Abort();
        CloseSockets();
        return;
    }

    ::WaitForSingleObject(writer, INFINITE);
    ::WaitForSingleObject(reader, INFINITE);
    ::CloseHandle(writer);
    ::CloseHandle(reader);

    CloseSockets();
    Log("closed");
}

}
}