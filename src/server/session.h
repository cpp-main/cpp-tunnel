#ifndef CPP_TUNNEL_SERVER_SESSION_H
#define CPP_TUNNEL_SERVER_SESSION_H

#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

#include <tbox/base/cabinet_token.h>
#include <tbox/dns/dns.h>
#include <tbox/event/timer_event.h>
#include <tbox/main/module.h>
#include <tbox/network/ip_address.h>
#include <tbox/network/tcp_connection.h>
#include <tbox/network/tcp_raw_connector.h>

#include "../common/protocol.h"
#include "socks5_inspector.h"

namespace cpp_tunnel {
namespace server {

struct ServerConfig;

struct SessionStats {
    std::string client_id;
    std::string peer;
    std::string target;
    std::string state;
    uint8_t protocol_version = 0;
    bool control = false;
    uint64_t up_bytes = 0;
    uint64_t down_bytes = 0;
    double up_kb_s = 0;
    double down_kb_s = 0;
    uint64_t duration_seconds = 0;
};

class Session {
  public:
    using Token = tbox::cabinet::Token;

    class Parent {
      public:
        virtual tbox::dns::Dns& dns() = 0;
        virtual void onSessionClosed(Token token) = 0;
        virtual const ServerConfig& config() const = 0;
    };

  public:
    Session(tbox::main::Context &ctx, Parent &parent,
            Token token, tbox::network::TcpConnection *client_conn);
    virtual ~Session();

    void start();
    void stop();

    void UpdateRates();
    void FillStats(SessionStats &stats) const;
    bool IsControlSession() const { return handshake_.IsControl(); }

  private:
    enum class State {
        kWaitClientHello,
        kWaitClientFinished,
        kResolvingTarget,
        kConnectingTarget,
        kEstablished,
        kTerm,
    };

    void onClientReceived(tbox::network::Buffer &buff);
    void onClientDisconnected();

    void processHello();
    void processFinished(const uint8_t *data, size_t size,
                         const std::vector<uint8_t> &remaining);
    bool setupCiphers();

    void startResolveOrConnect();
    void startConnect(const tbox::network::IPAddress &ip);
    void onDnsResult(const tbox::dns::Result &result, tbox::dns::Dns::Source source);

    void onTargetConnected(tbox::network::TcpConnection *target_conn);
    void onTargetConnectFail();
    void onTargetDisconnected();
    void onTargetReceived(tbox::network::Buffer &buff);

    void processRecords();
    void sendPlainToClient(uint8_t type, const uint8_t *data, size_t size);
    void flushPendingTarget();
    void sendControlConfig();

    void closeClientAfterFlush();
    void onTimeout();
    void onCloseFlushTimeout();

    void endSession();
    void resetTargetConnector();

  private:
    tbox::main::Context &ctx_;
    Parent &parent_;
    Token token_;
    tbox::network::TcpConnection *client_conn_;
    tbox::event::TimerEvent *timeout_timer_;
    tbox::event::TimerEvent *close_timer_;

    State state_ = State::kWaitClientHello;

    TunnelHandshake handshake_;
    TunnelCipher send_cipher_;
    TunnelCipher recv_cipher_;
    RecordDecoder decoder_;
    bool ciphers_ready_ = false;

    tbox::network::TcpConnector *target_ctor_ = nullptr;
    tbox::network::TcpConnection *target_conn_ = nullptr;

    tbox::dns::Dns::Token dns_token_;
    std::vector<tbox::network::IPAddress> target_ip_vec_;
    size_t target_ip_index_ = 0;

    std::vector<uint8_t> handshake_buffer_;
    std::vector<uint8_t> pending_target_;
    bool closing_ = false;

    Socks5Inspector socks5_inspector_;
    std::chrono::steady_clock::time_point started_at_;
    std::chrono::steady_clock::time_point last_rate_at_;
    uint64_t total_up_bytes_ = 0;
    uint64_t total_down_bytes_ = 0;
    uint64_t last_rate_up_bytes_ = 0;
    uint64_t last_rate_down_bytes_ = 0;
    double up_kb_s_ = 0;
    double down_kb_s_ = 0;
};

}
}
#endif //CPP_TUNNEL_SERVER_SESSION_H