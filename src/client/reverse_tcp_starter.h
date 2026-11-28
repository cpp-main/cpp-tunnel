#ifndef CPP_TUNNEL_CLIENT_REVERSE_TCP_STARTER_H
#define CPP_TUNNEL_CLIENT_REVERSE_TCP_STARTER_H

#include <functional>
#include <string>
#include <vector>

#include <tbox/dns/dns.h>
#include <tbox/event/timer_event.h>
#include <tbox/main/module.h>
#include <tbox/network/ip_address.h>
#include <tbox/network/tcp_connection.h>
#include <tbox/network/tcp_raw_connector.h>

namespace cpp_tunnel {
namespace client {

//! 为反向 TCP 通道连接 client 本地 target。
class ReverseTcpStarter {
  public:
    using ConnectedCallback = std::function<void(tbox::network::TcpConnection*)>;
    using FailedCallback = std::function<void()>;

    ReverseTcpStarter(tbox::main::Context &ctx, tbox::dns::Dns &dns,
                      const std::string &host, uint16_t port, int timeout_seconds,
                      ConnectedCallback on_connected, FailedCallback on_failed);
    ~ReverseTcpStarter();

    void start();
    void stop();

  private:
    void startConnect(const tbox::network::IPAddress &ip);
    void onDnsResult(const tbox::dns::Result &result, tbox::dns::Dns::Source source);
    void onConnected(tbox::network::TcpConnection *conn);
    void onConnectFail();
    void onTimeout();
    void resetConnector();

  private:
    tbox::main::Context &ctx_;
    tbox::dns::Dns &dns_;
    std::string host_;
    uint16_t port_;
    ConnectedCallback on_connected_;
    FailedCallback on_failed_;
    tbox::event::TimerEvent *timeout_timer_;
    tbox::network::TcpConnector *connector_ = nullptr;
    tbox::dns::Dns::Token dns_token_;
    std::vector<tbox::network::IPAddress> ips_;
    size_t ip_index_ = 0;
    bool finished_ = false;
};

}
}
#endif //CPP_TUNNEL_CLIENT_REVERSE_TCP_STARTER_H