#ifndef CPP_TUNNEL_WIN_REVERSE_UDP_H
#define CPP_TUNNEL_WIN_REVERSE_UDP_H

#include <winsock2.h>

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

#include "../common/protocol.h"
#include "win_config.h"

namespace cpp_tunnel {
namespace win32 {

//! 反向 UDP：连接 client 本地 UDP target，并通过新 tunnel 与 server 用户数据报互通。
class ReverseUdp {
  public:
    ReverseUdp(std::vector<sockaddr_in> servers, std::string key,
               std::string client_id, ChannelConfig channel,
               int timeout_seconds, uint32_t reverse_id);
    ~ReverseUdp();

    void Start();

  private:
    static DWORD WINAPI ThreadProc(LPVOID param);
    void Run();
    bool ConnectTunnel();
    bool Handshake();
    bool SendConnectRequest();
    bool OpenLocalUdp(const sockaddr_in &target);
    bool SendRecord(uint8_t type, const void *data, size_t size);
    void Shutdown();

  private:
    std::vector<sockaddr_in> servers_;
    std::string key_;
    std::string client_id_;
    ChannelConfig channel_;
    int timeout_seconds_;
    uint32_t reverse_id_;

    std::atomic<SOCKET> tunnel_socket_{INVALID_SOCKET};
    SOCKET udp_socket_ = INVALID_SOCKET;
    TunnelHandshake handshake_;
    TunnelCipher send_cipher_;
    TunnelCipher recv_cipher_;
    std::atomic<bool> stop_{false};
};

}
}
#endif //CPP_TUNNEL_WIN_REVERSE_UDP_H