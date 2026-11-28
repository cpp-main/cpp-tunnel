#ifndef CPP_TUNNEL_WIN_UDP_RELAY_H
#define CPP_TUNNEL_WIN_UDP_RELAY_H

#include <winsock2.h>
#include <ws2tcpip.h>

#include <atomic>
#include <cstdint>
#include <deque>
#include <map>
#include <string>
#include <vector>

#include "../common/protocol.h"
#include "win_config.h"

namespace cpp_tunnel {
namespace win32 {

class UdpRelayManager;

//! 一个本地 UDP 源对应一条 TCP 加密隧道和一个 server 端 UDP socket。
class UdpFlow {
  public:
    UdpFlow(UdpRelayManager *manager, SOCKET udp_socket,
            const ChannelConfig &channel, const std::string &key,
            const std::string &client_id, int timeout_seconds,
            const sockaddr_in &source, const std::string &source_key);
    ~UdpFlow();

    void Start();
    void Push(const void *data, size_t size);
    void RequestStop();

  private:
    static DWORD WINAPI FlowThreadProc(LPVOID param);
    static DWORD WINAPI SenderThreadProc(LPVOID param);

    void Run();
    void SenderLoop();
    bool ConnectTunnel();
    bool Handshake();
    bool SendConnectRequest();
    bool SendRecord(const void *data, size_t size);
    void Cleanup();

  private:
    UdpRelayManager *manager_;
    SOCKET udp_socket_;
    ChannelConfig channel_;
    std::string key_;
    std::string client_id_;
    int timeout_seconds_;
    sockaddr_in source_;
    std::string source_key_;

    SOCKET tunnel_socket_ = INVALID_SOCKET;
    TunnelHandshake handshake_;
    TunnelCipher send_cipher_;
    TunnelCipher recv_cipher_;

    CRITICAL_SECTION queue_lock_;
    HANDLE queue_event_ = nullptr;
    std::deque<std::vector<uint8_t>> queue_;
    size_t queue_bytes_ = 0;
    std::atomic<bool> stop_{false};
    std::atomic<uint64_t> last_activity_ms_{0};
    HANDLE sender_thread_ = nullptr;
};

class UdpRelayManager {
  public:
    friend class UdpFlow;
    UdpRelayManager(const ChannelConfig &channel,
                    const std::vector<sockaddr_in> &servers,
                    const std::string &key, const std::string &client_id,
                    int timeout_seconds);
    ~UdpRelayManager();

    bool Start();
    void Stop();

    void RemoveFlow(const std::string &source_key, UdpFlow *flow);

    SOCKET udp_socket() const { return udp_socket_; }

  private:
    static DWORD WINAPI ListenerThreadProc(LPVOID param);
    void ListenerLoop();

  private:
    ChannelConfig channel_;
    std::vector<sockaddr_in> servers_;
    std::string key_;
    std::string client_id_;
    int timeout_seconds_;
    SOCKET udp_socket_ = INVALID_SOCKET;
    HANDLE listener_thread_ = nullptr;
    std::atomic<bool> stop_{false};
    CRITICAL_SECTION flows_lock_;
    std::map<std::string, UdpFlow*> flows_;
};

}
}
#endif //CPP_TUNNEL_WIN_UDP_RELAY_H