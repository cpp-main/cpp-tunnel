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
#include <tbox/network/udp_socket.h>

#include "../common/protocol.h"

namespace cpp_tunnel {
namespace server {

struct ServerConfig;
class ReverseManager;

struct SessionStats {
    std::string client_id;
    std::string client_name;
    std::string channel;
    std::string peer;
    std::string client_ip;
    std::string source;
    std::string source_ip;
    std::string remote;
    std::string proto;
    std::string direction;
    std::string state;
    uint8_t protocol_version = 0;
    bool control = false;
    bool presence = false;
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
        virtual ReverseManager& reverseManager() = 0;
        virtual void onReverseSessionAttached(uint32_t reverse_id, Token token) = 0;
        virtual void onReverseSessionClosed(uint32_t reverse_id, Token token) = 0;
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
    bool IsPresence() const { return presence_; }
    bool sendReverseOpen(uint32_t reverse_id, const std::string &channel);
    bool sendReverseBindResult(const std::string &channel, bool success,
                               const std::string &error);
    void close();

  private:
    enum class State {
        kWaitClientHello,
        kWaitClientFinished,
        kWaitConnect,
        kResolvingTarget,
        kConnectingTarget,
        kEstablished,
        kPresence,
        kTerm,
    };

    void onClientReceived(tbox::network::Buffer &buff);
    void onClientDisconnected();
    void processPresenceRecords(tbox::network::Buffer &buff);
    void resetPresenceTimer();
    void onPresenceTimeout();

    void processHello();
    void processFinished(const uint8_t *data, size_t size,
                         const std::vector<uint8_t> &remaining);
    bool setupCiphers();

    void startResolveOrConnect(const std::string &host, uint16_t port);
    void startLegacyTarget();
    void startConnect(const tbox::network::IPAddress &ip);
    void startUdpTarget(const tbox::network::IPAddress &ip);
    void onUdpReceived(const void *data, size_t size,
                       const tbox::network::SockAddr &from);
    void onDnsResult(const tbox::dns::Result &result, tbox::dns::Dns::Source source);

    void onTargetConnected(tbox::network::TcpConnection *target_conn);
    void onTargetConnectFail();
    void onTargetDisconnected();
    void onTargetReceived(tbox::network::Buffer &buff);

    void processRecords();
    bool handleReverseConnect(const ConnectRequest &request);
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
    tbox::event::TimerEvent *presence_timer_;

    State state_ = State::kWaitClientHello;

    TunnelHandshake handshake_;
    TunnelCipher send_cipher_;
    TunnelCipher recv_cipher_;
    RecordDecoder decoder_;
    bool ciphers_ready_ = false;
    bool presence_ = false;
    bool udp_socket_owned_ = true;

    tbox::network::TcpConnector *target_ctor_ = nullptr;
    tbox::network::TcpConnection *target_conn_ = nullptr;
    tbox::network::UdpSocket *udp_socket_ = nullptr;
    std::string proto_ = "tcp";
    bool is_udp_ = false;
    std::vector<std::vector<uint8_t>> pending_udp_datagrams_;

    tbox::dns::Dns::Token dns_token_;
    std::vector<tbox::network::IPAddress> target_ip_vec_;
    size_t target_ip_index_ = 0;
    std::string target_host_;
    uint16_t target_port_ = 0;
    bool target_is_ip_ = false;
    tbox::network::IPAddress target_ip_;

    std::string channel_name_;
    std::string source_addr_;
    std::string source_ip_;
    std::string remote_target_;
    bool reverse_ = false;
    uint32_t reverse_id_ = 0;
    tbox::network::UdpSocket *reverse_udp_socket_ = nullptr;
    tbox::network::SockAddr reverse_udp_user_;

    std::vector<uint8_t> handshake_buffer_;
    std::vector<uint8_t> pending_target_;
    bool closing_ = false;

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