#ifndef CPP_TUNNEL_CLIENT_REVERSE_UDP_H
#define CPP_TUNNEL_CLIENT_REVERSE_UDP_H

#include <cstdint>
#include <string>
#include <vector>

#include <tbox/dns/dns.h>
#include <tbox/event/timer_event.h>
#include <tbox/main/module.h>
#include <tbox/network/ip_address.h>
#include <tbox/network/tcp_connection.h>
#include <tbox/network/tcp_raw_connector.h>
#include <tbox/network/udp_socket.h>

#include "../common/protocol.h"

namespace cpp_tunnel {
namespace client {

struct ClientConfig;

//! 反向 UDP：收到 server 的 ReverseOpen 后，连接 client 本地 UDP target 并桥接。
class ReverseUdpSession {
  public:
    class Parent {
      public:
        virtual tbox::dns::Dns& dns() = 0;
        virtual const ClientConfig& config() const = 0;
        virtual void onReverseUdpClosed(uint32_t reverse_id, ReverseUdpSession *session) = 0;
    };

    ReverseUdpSession(tbox::main::Context &ctx, Parent &parent,
                      uint32_t reverse_id, const std::string &channel_name,
                      const std::string &local_host, uint16_t local_port);
    ~ReverseUdpSession();

    void start();
    void stop();

  private:
    enum class State {
        kResolveLocal,
        kConnectLocal,
        kResolveServer,
        kConnectServer,
        kHandshaking,
        kEstablished,
        kTerm,
    };

    void startResolveLocal();
    void onLocalDns(const tbox::dns::Result &result, tbox::dns::Dns::Source source);
    void startLocalUdp(const tbox::network::IPAddress &ip);
    void startResolveServer();
    void startConnectServer(const tbox::network::IPAddress &ip);
    void onServerDns(const tbox::dns::Result &result, tbox::dns::Dns::Source source);
    void onServerConnected(tbox::network::TcpConnection *conn);
    void onServerConnectFail();
    void onDisconnected();
    void onReceived(tbox::network::Buffer &buff);
    void onLocalDatagram(const void *data, size_t size, const tbox::network::SockAddr &peer);
    void onTimeout();
    void onIdle();
    void processHandshake();
    bool setupCiphers();
    bool sendConnectRequest();
    void processRecords();
    bool sendEncrypted(const void *data, size_t size);
    void resetIdleTimer();
    void closeAndNotify();
    void resetConnector();

  private:
    tbox::main::Context &ctx_;
    Parent &parent_;
    uint32_t reverse_id_;
    std::string channel_name_;
    std::string local_host_;
    uint16_t local_port_;

    State state_ = State::kResolveLocal;
    tbox::event::TimerEvent *timeout_timer_;
    tbox::event::TimerEvent *idle_timer_;
    tbox::network::UdpSocket *udp_socket_ = nullptr;
    tbox::network::TcpConnector *connector_ = nullptr;
    tbox::network::TcpConnection *conn_ = nullptr;

    TunnelHandshake handshake_;
    TunnelCipher send_cipher_;
    TunnelCipher recv_cipher_;
    RecordDecoder decoder_;

    tbox::dns::Dns::Token local_dns_token_;
    tbox::dns::Dns::Token server_dns_token_;
    std::vector<tbox::network::IPAddress> server_ip_vec_;
    size_t server_ip_index_ = 0;
    std::vector<uint8_t> handshake_buffer_;
    size_t handshake_expected_size_ = 0;
};

}
}
#endif //CPP_TUNNEL_CLIENT_REVERSE_UDP_H
