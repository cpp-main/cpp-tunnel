#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "win_config.h"
#include "win_presence.h"
#include "win_reverse_udp.h"
#include "win_session.h"
#include "win_udp_relay.h"

namespace {

constexpr int kMaxListeners = 16;

SOCKET g_listeners[kMaxListeners];
volatile LONG g_listener_count = 0;
volatile LONG g_stop = 0;
volatile LONG g_next_session_id = 1;

BOOL WINAPI OnConsoleCtrl(DWORD)
{
    InterlockedExchange(&g_stop, 1);
    const LONG count = InterlockedCompareExchange(&g_listener_count, 0, 0);
    for (LONG i = 0; i < count && i < kMaxListeners; ++i) {
        if (g_listeners[i] != INVALID_SOCKET)
            ::closesocket(g_listeners[i]);
    }
    return TRUE;
}

bool ResolveIPv4(const std::string &host, uint16_t port,
                 std::vector<sockaddr_in> &addresses, std::string &error)
{
    addrinfo hints;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    addrinfo *result = nullptr;
    const std::string port_text = std::to_string(port);
    const int ret = ::getaddrinfo(host.c_str(), port_text.c_str(), &hints, &result);
    if (ret != 0) {
        error = "resolve " + host + " fail: " + std::to_string(ret);
        return false;
    }

    for (addrinfo *p = result; p != nullptr; p = p->ai_next) {
        if (p->ai_addr != nullptr && p->ai_addrlen == sizeof(sockaddr_in)) {
            sockaddr_in addr;
            std::memcpy(&addr, p->ai_addr, sizeof(addr));
            addresses.push_back(addr);
        }
    }
    ::freeaddrinfo(result);

    if (addresses.empty()) {
        error = "no IPv4 address for " + host;
        return false;
    }
    return true;
}

SOCKET CreateListener(const std::string &host, uint16_t port, int backlog,
                      std::string &error)
{
    std::vector<sockaddr_in> addresses;
    if (!ResolveIPv4(host, port, addresses, error))
        return INVALID_SOCKET;

    SOCKET listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) {
        error = "create listener socket fail";
        return INVALID_SOCKET;
    }

    const char reuse = 1;
    ::setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    if (::bind(listener, reinterpret_cast<const sockaddr*>(&addresses[0]),
               sizeof(addresses[0])) == SOCKET_ERROR) {
        error = "bind " + host + ":" + std::to_string(port) +
                " fail: " + std::to_string(WSAGetLastError());
        ::closesocket(listener);
        return INVALID_SOCKET;
    }

    if (::listen(listener, backlog) == SOCKET_ERROR) {
        error = "listen fail: " + std::to_string(WSAGetLastError());
        ::closesocket(listener);
        return INVALID_SOCKET;
    }

    return listener;
}

void RunSession(SOCKET client_socket, std::vector<sockaddr_in> servers,
                std::string key, std::string client_id,
                std::string channel_name, std::string proto,
                std::string remote_host, uint16_t remote_port,
                int timeout_seconds, int id)
{
    cpp_tunnel::win32::Session session(client_socket, servers, key, client_id,
                                       channel_name, proto, remote_host,
                                       remote_port, timeout_seconds, id);
    session.Run();
}

struct SessionThreadParam {
    SOCKET client_socket;
    std::vector<sockaddr_in> servers;
    std::string key;
    std::string client_id;
    std::string channel_name;
    std::string proto;
    std::string remote_host;
    uint16_t remote_port;
    int timeout_seconds;
    int id;
};

DWORD WINAPI SessionThreadProc(LPVOID param)
{
    SessionThreadParam *p = static_cast<SessionThreadParam*>(param);
    RunSession(p->client_socket, p->servers, p->key, p->client_id,
               p->channel_name, p->proto, p->remote_host, p->remote_port,
               p->timeout_seconds, p->id);
    delete p;
    return 0;
}

struct AcceptParam {
    SOCKET listener;
    std::vector<sockaddr_in> servers;
    std::string key;
    std::string client_id;
    std::string channel_name;
    std::string proto;
    std::string remote_host;
    uint16_t remote_port;
    int timeout_seconds;
};

DWORD WINAPI AcceptThreadProc(LPVOID param)
{
    AcceptParam *p = static_cast<AcceptParam*>(param);

    while (InterlockedCompareExchange(&g_stop, 0, 0) == 0) {
        SOCKET client_socket = ::accept(p->listener, nullptr, nullptr);
        if (client_socket == INVALID_SOCKET) {
            if (InterlockedCompareExchange(&g_stop, 0, 0) != 0)
                break;
            ::Sleep(100);
            continue;
        }

        const int id = static_cast<int>(
            InterlockedIncrement(&g_next_session_id));

        auto *session_param = new SessionThreadParam{
            client_socket, p->servers, p->key, p->client_id,
            p->channel_name, p->proto, p->remote_host, p->remote_port,
            p->timeout_seconds, id};
        HANDLE thread = ::CreateThread(nullptr, 0, SessionThreadProc,
                                       session_param, 0, nullptr);
        if (thread != nullptr) {
            ::CloseHandle(thread);
        } else {
            std::fprintf(stderr, "create session thread fail\n");
            delete session_param;
            ::closesocket(client_socket);
        }
    }

    delete p;
    return 0;
}

SOCKET ConnectTcpTarget(const std::string &host, uint16_t port, int timeout_seconds)
{
    addrinfo hints;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    addrinfo *result = nullptr;
    if (::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &result) != 0)
        return INVALID_SOCKET;

    SOCKET connected = INVALID_SOCKET;
    for (addrinfo *p = result; p != nullptr; p = p->ai_next) {
        SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET)
            continue;

        u_long nonblock = 1;
        ::ioctlsocket(s, FIONBIO, &nonblock);
        int ret = ::connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen));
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
        connected = s;
        break;
    }
    ::freeaddrinfo(result);
    return connected;
}

struct ReverseTcpParam {
    std::vector<sockaddr_in> servers;
    std::string key;
    std::string client_id;
    cpp_tunnel::win32::ChannelConfig channel;
    int timeout_seconds;
    uint32_t reverse_id;
};

DWORD WINAPI ReverseTcpThreadProc(LPVOID param)
{
    ReverseTcpParam *p = static_cast<ReverseTcpParam*>(param);
    SOCKET local_socket = ConnectTcpTarget(p->channel.local_host,
                                           p->channel.local_port,
                                           p->timeout_seconds);
    if (local_socket != INVALID_SOCKET) {
        const int id = static_cast<int>(InterlockedIncrement(&g_next_session_id));
        cpp_tunnel::win32::Session session(
            local_socket, p->servers, p->key, p->client_id,
            p->channel.name, "tcp", p->channel.local_host, p->channel.local_port,
            p->timeout_seconds, id, cpp_tunnel::kConnectDirectionReverse,
            p->reverse_id);
        session.Run();
    } else {
        std::fprintf(stderr, "reverse tcp local connect fail: %s:%u\n",
                     p->channel.local_host.c_str(),
                     static_cast<unsigned int>(p->channel.local_port));
    }
    delete p;
    return 0;
}

void StartReverseSession(const std::vector<sockaddr_in> &servers,
                         const cpp_tunnel::win32::ClientConfig &cfg,
                         const std::string &channel_name, uint32_t reverse_id)
{
    for (const auto &channel : cfg.channels) {
        if (channel.direction != "reverse" || channel.name != channel_name)
            continue;

        if (channel.proto == "tcp") {
            auto *param = new ReverseTcpParam{servers, cfg.key, cfg.client_id,
                                              channel, cfg.timeout_seconds,
                                              reverse_id};
            HANDLE thread = ::CreateThread(nullptr, 0, ReverseTcpThreadProc,
                                           param, 0, nullptr);
            if (thread != nullptr)
                ::CloseHandle(thread);
            else
                delete param;
        } else {
            auto *session = new cpp_tunnel::win32::ReverseUdp(
                servers, cfg.key, cfg.client_id, channel, cfg.timeout_seconds,
                reverse_id);
            session->Start();
        }
        return;
    }
}

void PrintUsage(const char *exe)
{
    std::printf("Usage: %s [-c config.json]\n", exe);
    std::printf("  -c, --config <file>   JSON config file (default: client.conf)\n");
}

}

int main(int argc, char *argv[])
{
    std::string config_path = "client.conf";

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "-c" || arg == "--config") {
            if (i + 1 >= argc) {
                PrintUsage(argv[0]);
                return 1;
            }
            config_path = argv[++i];
        } else if (arg == "-h" || arg == "--help") {
            PrintUsage(argv[0]);
            return 0;
        } else {
            std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
            PrintUsage(argv[0]);
            return 1;
        }
    }

    cpp_tunnel::win32::ClientConfig cfg;
    std::string error;
    if (!cpp_tunnel::win32::LoadClientConfig(config_path, cfg, error)) {
        std::fprintf(stderr, "config error: %s\n", error.c_str());
        return 1;
    }

    WSADATA wsa_data;
    if (::WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        std::fprintf(stderr, "WSAStartup fail\n");
        return 1;
    }

    std::vector<sockaddr_in> servers;
    if (!ResolveIPv4(cfg.server_host, cfg.server_port, servers, error)) {
        std::fprintf(stderr, "server error: %s\n", error.c_str());
        ::WSACleanup();
        return 1;
    }

    for (int i = 0; i < kMaxListeners; ++i)
        g_listeners[i] = INVALID_SOCKET;

    ::SetConsoleCtrlHandler(OnConsoleCtrl, TRUE);
    ::SetConsoleOutputCP(CP_UTF8);

    std::printf("cpp-tunnel Windows client\n");
    std::printf("  tunnel server: %s:%u (%u address%s)\n",
                cfg.server_host.c_str(), static_cast<unsigned int>(cfg.server_port),
                static_cast<unsigned int>(servers.size()), servers.size() > 1 ? "es" : "");
    std::printf("  key length: %u\n", static_cast<unsigned int>(cfg.key.size()));
    const std::string auth = cfg.client_id.empty()
                                 ? "shared-key(v1)"
                                 : "client-id(v2):" + cfg.client_id;
    std::printf("  auth: %s\n", auth.c_str());
    std::fflush(stdout);

    if (cfg.channels.empty() || cfg.channels.size() > kMaxListeners) {
        std::fprintf(stderr, "invalid channel count: %u\n",
                     static_cast<unsigned int>(cfg.channels.size()));
        ::WSACleanup();
        return 1;
    }

    std::vector<cpp_tunnel::win32::UdpRelayManager*> udp_managers;
    std::string channel_text;

    cpp_tunnel::win32::Presence *presence = nullptr;
    if (!cfg.client_id.empty()) {
        presence = new cpp_tunnel::win32::Presence(
            servers, cfg.key, cfg.client_id, cfg.timeout_seconds, cfg.channels,
            [servers, cfg](const std::string &channel, uint32_t reverse_id) {
                StartReverseSession(servers, cfg, channel, reverse_id);
            });
        presence->Start();
    } else {
        std::fprintf(stderr, "presence connection requires client_id; skipped\n");
    }

    auto stop_presence = [&]() {
        if (presence != nullptr) {
            presence->Stop();
            delete presence;
            presence = nullptr;
        }
    };

    for (const auto &channel : cfg.channels) {
        if (channel.direction == "reverse") {
            if (!channel_text.empty())
                channel_text += ",";
            channel_text += channel.name + "(reverse/" + channel.proto + ")=" +
                            channel.remote_host + ":" +
                            std::to_string(channel.remote_port);
            continue;
        }

        if (channel.proto == "tcp") {
            SOCKET listener = CreateListener(channel.local_host, channel.local_port,
                                             cfg.backlog, error);
            if (listener == INVALID_SOCKET) {
                std::fprintf(stderr, "listener error: %s\n", error.c_str());
                stop_presence();
                for (auto *manager : udp_managers) {
                    manager->Stop();
                    delete manager;
                }
                for (LONG i = 0; i < InterlockedCompareExchange(&g_listener_count, 0, 0); ++i) {
                    if (g_listeners[i] != INVALID_SOCKET)
                        ::closesocket(g_listeners[i]);
                }
                ::WSACleanup();
                return 1;
            }

            const LONG index = InterlockedIncrement(&g_listener_count) - 1;
            g_listeners[index] = listener;

            auto *param = new AcceptParam{
                listener, servers, cfg.key, cfg.client_id, channel.name,
                channel.proto, channel.remote_host, channel.remote_port,
                cfg.timeout_seconds};
            HANDLE thread = ::CreateThread(nullptr, 0, AcceptThreadProc, param, 0, nullptr);
            if (thread == nullptr) {
                std::fprintf(stderr, "create accept thread fail\n");
                delete param;
                ::closesocket(listener);
                g_listeners[index] = INVALID_SOCKET;
                stop_presence();
                ::WSACleanup();
                return 1;
            }
            ::CloseHandle(thread);

        } else if (channel.proto == "udp") {
            auto *manager = new cpp_tunnel::win32::UdpRelayManager(
                channel, servers, cfg.key, cfg.client_id, cfg.timeout_seconds);
            if (!manager->Start()) {
                std::fprintf(stderr, "udp bind fail: %s:%u\n",
                             channel.local_host.c_str(),
                             static_cast<unsigned int>(channel.local_port));
                delete manager;
                stop_presence();
                for (auto *m : udp_managers) {
                    m->Stop();
                    delete m;
                }
                for (LONG i = 0; i < InterlockedCompareExchange(&g_listener_count, 0, 0); ++i) {
                    if (g_listeners[i] != INVALID_SOCKET)
                        ::closesocket(g_listeners[i]);
                }
                ::WSACleanup();
                return 1;
            }
            udp_managers.push_back(manager);
        }

        if (!channel_text.empty())
            channel_text += ",";
        channel_text += channel.name + "(" + channel.proto + ")=" +
                        channel.local_host + ":" +
                        std::to_string(channel.local_port);
    }

    std::printf("  channels: %s\n", channel_text.c_str());
    std::printf("ready\n");
    std::fflush(stdout);

    while (InterlockedCompareExchange(&g_stop, 0, 0) == 0)
        ::Sleep(200);

    stop_presence();

    for (auto *manager : udp_managers) {
        manager->Stop();
        delete manager;
    }

    for (LONG i = 0; i < InterlockedCompareExchange(&g_listener_count, 0, 0); ++i) {
        if (g_listeners[i] != INVALID_SOCKET) {
            ::closesocket(g_listeners[i]);
            g_listeners[i] = INVALID_SOCKET;
        }
    }

    ::WSACleanup();
    std::printf("stopped\n");
    return 0;
}