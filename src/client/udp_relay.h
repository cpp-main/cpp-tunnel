#ifndef CPP_TUNNEL_CLIENT_UDP_RELAY_H
#define CPP_TUNNEL_CLIENT_UDP_RELAY_H

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include <tbox/dns/dns.h>
#include <tbox/event/timer_event.h>
#include <tbox/main/module.h>
#include <tbox/network/ip_address.h>
#include <tbox/network/tcp_connection.h>
#include <tbox/network/tcp_raw_connector.h>

#include "../common/protocol.h"

namespace cpp_tunnel {
namespace client {

struct ClientConfig;

//! 一个本地 UDP 源地址对应一条加密 TCP 隧道；server 为它创建独立 UDP socket。
class UdpRelaySession {
  public:
    using SendToLocal = std::function<void(const void*, size_t)>;

    class Parent {
      public:
        virtual tbox::dns::Dns& dns() = 0;
        virtual const ClientConfig& config() const = 0;
        virtual void onUdpRelayClosed(size_t channel_index,
                                      const std::string &peer_key,
                                      UdpRelaySession *session) = 0;
    };

    UdpRelaySession(tbox::main::Context &ctx, Parent &parent,
                    size_t channel_index, const std::string &channel_name,
                    const std::string &proto,
                    const std::string &remote_host, uint16_t remote_port,
                    const std::string &peer_key, SendToLocal send_to_local);
    ~UdpRelaySession();

    void start();
    void stop();
    void sendDatagram(const void *data, size_t size);

  private:
    enum class State {
        kResolving,
        kConnecting,
        kHandshaking,
        kEstablished,
        kTerm,
    };

    void startResolveOrConnect();
    void startConnect(const tbox::network::IPAddress &ip);
    void onDnsResult(const tbox::dns::Result &result, tbox::dns::Dns::Source source);
    void onConnected(tbox::network::TcpConnection *conn);
    void onConnectFail();
    void onDisconnected();
    void onReceived(tbox::network::Buffer &buff);
    void onTimeout();
    void onIdle();

    void processHandshake();
    bool setupCiphers();
    bool sendConnectRequest();
    void processRecords();
    bool sendEncryptedDatagram(const void *data, size_t size);
    void flushPending();
    void closeAndNotify();
    void resetConnector();
    void resetIdleTimer();

  private:
    tbox::main::Context &ctx_;
    Parent &parent_;
    size_t channel_index_;
    std::string channel_name_;
    std::string proto_;
    std::string remote_host_;
    uint16_t remote_port_ = 0;
    std::string peer_key_;
    SendToLocal send_to_local_;

    tbox::event::TimerEvent *timeout_timer_;
    tbox::event::TimerEvent *idle_timer_;
    tbox::network::TcpConnector *connector_ = nullptr;
    tbox::network::TcpConnection *conn_ = nullptr;

    State state_ = State::kResolving;
    TunnelHandshake handshake_;
    TunnelCipher send_cipher_;
    TunnelCipher recv_cipher_;
    RecordDecoder decoder_;

    tbox::dns::Dns::Token dns_token_;
    std::vector<tbox::network::IPAddress> server_ip_vec_;
    size_t server_ip_index_ = 0;
    std::vector<uint8_t> handshake_buffer_;
    size_t handshake_expected_size_ = 0;
    std::vector<std::vector<uint8_t>> pending_datagrams_;
    size_t pending_bytes_ = 0;
};

}
}
#endif //CPP_TUNNEL_CLIENT_UDP_RELAY_H