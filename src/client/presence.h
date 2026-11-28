#ifndef CPP_TUNNEL_CLIENT_PRESENCE_H
#define CPP_TUNNEL_CLIENT_PRESENCE_H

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

//! 常驻在线连接：client 启动即连接 server，断线自动重连；不承载业务数据。
class Presence {
  public:
    using ReverseOpenCallback = std::function<void(const std::string&, uint32_t)>;

    Presence(tbox::main::Context &ctx, tbox::dns::Dns &dns, const ClientConfig &config,
             ReverseOpenCallback on_reverse_open = ReverseOpenCallback());
    ~Presence();

    void start();
    void stop();

  private:
    enum class State {
        kIdle,
        kResolving,
        kConnecting,
        kHandshaking,
        kOnline,
        kRetryDelay,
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
    void onRetry();
    void onHeartbeat();
    bool sendPing();
    bool sendReverseRegistrations();
    void processRecords();
    void scheduleRetry();
    void resetConnector();

  private:
    tbox::main::Context &ctx_;
    tbox::dns::Dns &dns_;
    const ClientConfig &config_;
    tbox::event::TimerEvent *timeout_timer_;
    tbox::event::TimerEvent *retry_timer_;
    tbox::event::TimerEvent *heartbeat_timer_;
    tbox::network::TcpConnector *connector_ = nullptr;
    tbox::network::TcpConnection *conn_ = nullptr;

    State state_ = State::kIdle;
    TunnelHandshake handshake_;
    TunnelCipher send_cipher_;
    TunnelCipher recv_cipher_;
    RecordDecoder decoder_;
    ReverseOpenCallback on_reverse_open_;
    tbox::dns::Dns::Token dns_token_;
    std::vector<tbox::network::IPAddress> server_ip_vec_;
    size_t server_ip_index_ = 0;
    std::vector<uint8_t> handshake_buffer_;
    size_t handshake_expected_size_ = 0;
};

}
}
#endif //CPP_TUNNEL_CLIENT_PRESENCE_H
