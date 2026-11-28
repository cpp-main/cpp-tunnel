#ifndef CPP_TUNNEL_CLIENT_BOOTSTRAP_H
#define CPP_TUNNEL_CLIENT_BOOTSTRAP_H

#include <cstdint>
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

//! 启动时通过一次 control 握手向 server 获取本地监听地址。
class Bootstrap {
  public:
    class Parent {
      public:
        virtual tbox::dns::Dns& dns() = 0;
        virtual const ClientConfig& config() const = 0;
        virtual void onBootstrapFinished(bool ok,
                                         const std::vector<ClientBindEndpoint> &binds) = 0;
    };

  public:
    Bootstrap(tbox::main::Context &ctx, Parent &parent);
    ~Bootstrap();

    void start();
    void stop();

  private:
    enum class State {
        kResolving,
        kConnecting,
        kHandshaking,
        kWaitConfig,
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

    void processHandshake();
    bool setupCipher();
    void processRecords();
    void finish(bool ok,
                const std::vector<ClientBindEndpoint> &binds =
                    std::vector<ClientBindEndpoint>());
    void resetConnector();

  private:
    tbox::main::Context &ctx_;
    Parent &parent_;
    tbox::event::TimerEvent *timeout_timer_;
    tbox::network::TcpConnector *connector_ = nullptr;
    tbox::network::TcpConnection *conn_ = nullptr;

    State state_ = State::kResolving;
    TunnelHandshake handshake_;
    TunnelCipher recv_cipher_;
    RecordDecoder decoder_;

    tbox::dns::Dns::Token dns_token_;
    std::vector<tbox::network::IPAddress> server_ip_vec_;
    size_t server_ip_index_ = 0;
    std::vector<uint8_t> handshake_buffer_;
    size_t handshake_expected_size_ = 0;
};

}
}
#endif //CPP_TUNNEL_CLIENT_BOOTSTRAP_H