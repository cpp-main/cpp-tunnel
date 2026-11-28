#include "win_presence.h"

#include <algorithm>
#include <cstring>

#include <ws2tcpip.h>

#include "../common/protocol.h"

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

}

Presence::Presence(const std::vector<sockaddr_in> &servers,
                   const std::string &key, const std::string &client_id,
                   int timeout_seconds,
                   const std::vector<ChannelConfig> &channels,
                   ReverseOpenCallback on_reverse_open)
  : servers_(servers)
  , key_(key)
  , client_id_(client_id)
  , timeout_seconds_(timeout_seconds > 0 ? timeout_seconds : 10)
  , channels_(channels)
  , on_reverse_open_(std::move(on_reverse_open))
{
}

Presence::~Presence()
{
    Stop();
}

void Presence::Start()
{
    stop_ = false;
    thread_ = ::CreateThread(nullptr, 0, ThreadProc, this, 0, nullptr);
}

void Presence::Stop()
{
    stop_ = true;
    if (socket_ != INVALID_SOCKET)
        ::shutdown(socket_, SD_BOTH);

    if (thread_ != nullptr) {
        ::WaitForSingleObject(thread_, (timeout_seconds_ + 2) * 1000);
        ::CloseHandle(thread_);
        thread_ = nullptr;
    }

    if (socket_ != INVALID_SOCKET) {
        ::closesocket(socket_);
        socket_ = INVALID_SOCKET;
    }
}

DWORD WINAPI Presence::ThreadProc(LPVOID param)
{
    static_cast<Presence*>(param)->Run();
    return 0;
}

void Presence::Run()
{
    while (!stop_) {
        socket_ = ConnectServer(servers_, timeout_seconds_);
        if (socket_ == INVALID_SOCKET || !Handshake()) {
            if (socket_ != INVALID_SOCKET) {
                ::closesocket(socket_);
                socket_ = INVALID_SOCKET;
            }
            for (int i = 0; i < 30 && !stop_; ++i)
                ::Sleep(100);
            continue;
        }

        SetTimeout(socket_, 1000);
        uint64_t last_ping_ms = ::GetTickCount64();
        if (!SendPing() || !SendReverseRegistrations())
            break;

        uint8_t buf[256];
        while (!stop_) {
            const uint64_t now_ms = ::GetTickCount64();
            if (now_ms - last_ping_ms >= 10000) {
                last_ping_ms = now_ms;
                if (!SendPing())
                    break;
            }

            const int ret = ::recv(socket_, reinterpret_cast<char*>(buf),
                                   sizeof(buf), 0);
            if (ret > 0) {
                if (!decoder_.Feed(buf, static_cast<size_t>(ret)))
                    break;
                ProcessRecords();
                if (stop_)
                    break;
                continue;
            }
            if (ret == 0)
                break;
            if (ret == SOCKET_ERROR) {
                const int err = WSAGetLastError();
                if (err == WSAETIMEDOUT)
                    continue;
                if (err == WSAEINTR)
                    continue;
                break;
            }
        }

        if (socket_ != INVALID_SOCKET) {
            ::shutdown(socket_, SD_BOTH);
            ::closesocket(socket_);
            socket_ = INVALID_SOCKET;
        }

        for (int i = 0; i < 30 && !stop_; ++i)
            ::Sleep(100);
    }
}

bool Presence::ConnectTunnel()
{
    return socket_ != INVALID_SOCKET;
}

bool Presence::Handshake()
{
    TunnelHandshake handshake(key_, client_id_, kClientFlagPresence);
    if (!handshake.IsValid())
        return false;

    std::vector<uint8_t> hello;
    if (!handshake.BuildClientHello(hello) ||
        !SendAll(socket_, hello.data(), hello.size()))
        return false;

    std::vector<uint8_t> server_hello(kServerHelloSize);
    if (!RecvExact(socket_, server_hello.data(), server_hello.size()) ||
        !handshake.ParseServerHello(server_hello.data(), server_hello.size()))
        return false;

    TunnelKeys keys;
    if (!handshake.DeriveKeys(keys))
        return false;
    const bool cipher_ok =
        send_cipher_.Init(keys.client_to_server_key, keys.client_to_server_nonce) &&
        recv_cipher_.Init(keys.server_to_client_key, keys.server_to_client_nonce);
    keys.Clear();
    if (!cipher_ok)
        return false;

    std::vector<uint8_t> finished;
    return handshake.BuildClientFinished(finished) &&
           SendAll(socket_, finished.data(), finished.size());
}

bool Presence::SendReverseRegistrations()
{
    for (const auto &channel : channels_) {
        if (channel.direction != "reverse")
            continue;

        ReverseRegister request;
        request.channel_name = channel.name;
        request.proto = channel.proto;
        request.bind_host = channel.remote_host;
        request.bind_port = channel.remote_port;

        std::vector<uint8_t> payload;
        std::vector<uint8_t> wire;
        if (!EncodeReverseRegister(request, payload) ||
            !send_cipher_.Seal(kRecordReverseRegister, payload.data(), payload.size(), wire) ||
            !SendAll(socket_, wire.data(), wire.size()))
            return false;
    }
    return true;
}

void Presence::ProcessRecords()
{
    for (;;) {
        Record record;
        const auto result = decoder_.Next(record);
        if (result == RecordDecoder::Result::kNeedMore)
            return;
        if (result == RecordDecoder::Result::kError) {
            stop_ = true;
            return;
        }

        if (record.type == kRecordPing || record.type == kRecordPong)
            continue;

        if (record.type == kRecordReverseOpen) {
            ReverseOpen request;
            if (!DecodeReverseOpen(record.payload.data(), record.payload.size(), request)) {
                stop_ = true;
                return;
            }
            if (on_reverse_open_)
                on_reverse_open_(request.channel_name, request.reverse_id);
            continue;
        }

        if (record.type == kRecordReverseBindResult) {
            ReverseBindResult bind_result;
            if (!DecodeReverseBindResult(record.payload.data(), record.payload.size(),
                                         bind_result)) {
                stop_ = true;
                return;
            }
            std::printf("[presence] reverse bind %s: %s\n",
                        bind_result.success ? "ok" : "fail",
                        bind_result.channel_name.c_str());
            std::fflush(stdout);
            continue;
        }

        if (record.type == kRecordClose) {
            stop_ = true;
            return;
        }

        stop_ = true;
        return;
    }
}

bool Presence::SendPing()
{
    std::vector<uint8_t> wire;
    if (!send_cipher_.Seal(kRecordPing, nullptr, 0, wire))
        return false;
    return SendAll(socket_, wire.data(), wire.size());
}

}
}