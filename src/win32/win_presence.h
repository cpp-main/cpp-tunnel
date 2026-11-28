#ifndef CPP_TUNNEL_WIN_PRESENCE_H
#define CPP_TUNNEL_WIN_PRESENCE_H

#include <winsock2.h>

#include <atomic>
#include <string>
#include <vector>

#include "../common/protocol.h"

namespace cpp_tunnel {
namespace win32 {

//! 常驻在线连接：启动即连接 server，断线每 3 秒重连。
class Presence {
  public:
    Presence(const std::vector<sockaddr_in> &servers, const std::string &key,
             const std::string &client_id, int timeout_seconds);
    ~Presence();

    void Start();
    void Stop();

  private:
    static DWORD WINAPI ThreadProc(LPVOID param);
    void Run();
    bool ConnectTunnel();
    bool Handshake();
    bool SendPing();

  private:
    std::vector<sockaddr_in> servers_;
    std::string key_;
    std::string client_id_;
    int timeout_seconds_;
    std::atomic<SOCKET> socket_{INVALID_SOCKET};
    TunnelCipher send_cipher_;
    HANDLE thread_ = nullptr;
    std::atomic<bool> stop_{false};
};

}
}
#endif //CPP_TUNNEL_WIN_PRESENCE_H