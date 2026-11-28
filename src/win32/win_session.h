#ifndef CPP_TUNNEL_WIN_SESSION_H
#define CPP_TUNNEL_WIN_SESSION_H

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>

#include "../common/protocol.h"

namespace cpp_tunnel {
namespace win32 {

class Session {
  public:
    Session(SOCKET local_socket, const std::vector<sockaddr_in> &servers,
            const std::string &key, const std::string &client_id,
            const std::string &channel_name, const std::string &proto,
            const std::string &remote_host, uint16_t remote_port,
            int timeout_seconds, int id,
            uint8_t direction = kConnectDirectionForward,
            uint32_t reverse_id = 0);
    ~Session();

    void Run();

  private:
    bool ConnectTunnel();
    bool Handshake();
    bool SendConnectRequest();
    static DWORD WINAPI PumpThreadProc(LPVOID param);
    void PumpLocalToTunnel();
    void PumpTunnelToLocal();
    void Abort();
    void CloseSockets();
    void Log(const char *fmt, ...);

  private:
    SOCKET local_socket_ = INVALID_SOCKET;
    SOCKET tunnel_socket_ = INVALID_SOCKET;
    std::vector<sockaddr_in> servers_;
    std::string key_;
    std::string channel_name_;
    std::string proto_;
    std::string remote_host_;
    uint16_t remote_port_ = 0;
    bool has_remote_target_ = false;
    uint8_t direction_ = kConnectDirectionForward;
    uint32_t reverse_id_ = 0;
    int timeout_seconds_;
    int id_;

    TunnelHandshake handshake_;
    TunnelCipher send_cipher_;
    TunnelCipher recv_cipher_;
    std::atomic<bool> aborted_{false};
};

}
}
#endif //CPP_TUNNEL_WIN_SESSION_H