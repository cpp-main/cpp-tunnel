#ifndef CPP_TUNNEL_CLIENT_SESSION_H
#define CPP_TUNNEL_CLIENT_SESSION_H

#include <cstdint>
#include <vector>

#include <tbox/base/cabinet_token.h>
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

class Session {
  public:
    using Token = tbox::cabinet::Token;

    class Parent {
      public:
        virtual tbox::dns::Dns& dns() = 0;
        virtual void onSessionClosed(Token token) = 0;
        virtual const ClientConfig& config() const = 0;
    };

  public:
    Session(tbox::main::Context &ctx, Parent &parent,
            Token token, tbox::network::TcpConnection *local_conn,
            const std::string &channel_name, const std::string &proto,
            const std::string &remote_host, uint16_t remote_port,
            uint8_t direction = kConnectDirectionForward,
            uint32_t reverse_id = 0);
    virtual ~Session();

    void start();
    void stop();

  private:
    enum class State {
        kIdle,
        kResolvingServer,
        kConnectingServer,
        kHandshaking,
        kEstablished,
        kTerm,
    };

    void startResolveOrConnect();
    void startConnect(const tbox::network::IPAddress &ip);
    void onDnsResult(const tbox::dns::Result &result, tbox::dns::Dns::Source source);

    void onTunnelConnected(tbox::network::TcpConnection *tunnel_conn);
    void onTunnelConnectFail();
    void onTunnelDisconnected();
    void onTunnelReceived(tbox::network::Buffer &buff);

    void onLocalReceived(tbox::network::Buffer &buff);
    void onLocalDisconnected();

    void onTimeout();
    void onCloseFlushTimeout();

    void processHandshake();
    bool setupCiphers();
    bool sendConnectRequest();
    void processRecords();
    void sendPlainToTunnel(const uint8_t *data, size_t size);
    void flushPendingPlain();

    void closeTunnelAfterFlush();
    void endSession();
    void resetTunnelConnector();

  private:
    tbox::main::Context &ctx_;
    Parent &parent_;
    Token token_;
    tbox::network::TcpConnection *local_conn_;
    tbox::event::TimerEvent *timeout_timer_;
    tbox::event::TimerEvent *close_timer_;

    State state_ = State::kIdle;

    std::string channel_name_;
    uint8_t direction_ = kConnectDirectionForward;
    uint32_t reverse_id_ = 0;
    std::string remote_proto_;
    std::string remote_host_;
    uint16_t remote_port_ = 0;
    bool has_remote_target_ = false;

    TunnelHandshake handshake_;
    TunnelCipher send_cipher_;
    TunnelCipher recv_cipher_;
    RecordDecoder decoder_;

    tbox::network::TcpConnector *tunnel_ctor_ = nullptr;
    tbox::network::TcpConnection *tunnel_conn_ = nullptr;

    tbox::dns::Dns::Token dns_token_;
    std::vector<tbox::network::IPAddress> server_ip_vec_;
    size_t server_ip_index_ = 0;
    std::vector<uint8_t> handshake_buffer_;
    std::vector<uint8_t> pending_plain_;
    size_t handshake_expected_size_ = 0;
    bool closing_ = false;
};

}
}
#endif //CPP_TUNNEL_CLIENT_SESSION_H