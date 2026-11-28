#include "win_bootstrap.h"

#include <algorithm>
#include <cstring>

#include <ws2tcpip.h>

namespace cpp_tunnel {
namespace win32 {

namespace {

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

bool FetchClientConfig(const std::vector<sockaddr_in> &servers,
                       uint16_t server_port,
                       const std::string &key,
                       const std::string &client_id,
                       int timeout_seconds,
                       std::vector<ClientBindEndpoint> &binds,
                       std::string &error)
{
    (void)server_port;

    TunnelHandshake handshake(key, client_id, kClientFlagControl);
    if (!handshake.IsValid()) {
        error = "invalid handshake key/client_id";
        return false;
    }

    SOCKET s = ConnectServer(servers, timeout_seconds);
    if (s == INVALID_SOCKET) {
        error = "cannot connect to tunnel server";
        return false;
    }

    bool ok = false;
    do {
        std::vector<uint8_t> hello;
        if (!handshake.BuildClientHello(hello) ||
            !SendAll(s, hello.data(), hello.size())) {
            error = "send client hello fail";
            break;
        }

        std::vector<uint8_t> server_hello(kServerHelloSize);
        if (!RecvExact(s, server_hello.data(), server_hello.size()) ||
            !handshake.ParseServerHello(server_hello.data(), server_hello.size())) {
            error = "server authentication fail";
            break;
        }

        TunnelKeys keys;
        if (!handshake.DeriveKeys(keys)) {
            error = "derive session keys fail";
            break;
        }

        TunnelCipher recv_cipher;
        if (!recv_cipher.Init(keys.server_to_client_key,
                              keys.server_to_client_nonce)) {
            keys.Clear();
            error = "initialize session cipher fail";
            break;
        }
        keys.Clear();

        std::vector<uint8_t> finished;
        if (!handshake.BuildClientFinished(finished) ||
            !SendAll(s, finished.data(), finished.size())) {
            error = "send client finished fail";
            break;
        }

        for (;;) {
            uint8_t header[kRecordHeaderSize];
            if (!RecvExact(s, header, sizeof(header))) {
                error = "control connection closed before config";
                break;
            }

            const uint32_t cipher_size = Load32Be(header);
            if (cipher_size < kRecordTagSize + 1 ||
                cipher_size > kMaxRecordPlain + kRecordTagSize) {
                error = "invalid control record length";
                break;
            }

            std::vector<uint8_t> wire(kRecordHeaderSize + cipher_size);
            std::memcpy(wire.data(), header, sizeof(header));
            if (!RecvExact(s, wire.data() + kRecordHeaderSize, cipher_size)) {
                error = "receive control record fail";
                break;
            }

            Record record;
            if (!recv_cipher.Open(wire.data(), wire.size(), record)) {
                error = "decrypt control record fail";
                break;
            }

            if (record.type == kRecordConfig) {
                if (!DecodeClientBindConfig(record.payload.data(),
                                            record.payload.size(), binds) ||
                    binds.empty()) {
                    error = "invalid bind config from server";
                    break;
                }
                ok = true;
                break;
            }

            if (record.type == kRecordClose) {
                error = "control closed before config";
                break;
            }

            error = "unexpected control record";
            break;
        }
    } while (false);

    ::shutdown(s, SD_BOTH);
    ::closesocket(s);
    return ok;
}

}
}