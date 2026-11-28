#ifndef CPP_TUNNEL_CLIENT_MODULE_H
#define CPP_TUNNEL_CLIENT_MODULE_H

#include <map>
#include <string>
#include <vector>

#include <tbox/base/cabinet.hpp>
#include <tbox/dns/dns.h>
#include <tbox/event/timer_event.h>
#include <tbox/main/module.h>
#include <tbox/network/ip_address.h>
#include <tbox/network/tcp_raw_acceptor.h>
#include <tbox/network/udp_socket.h>

#include "presence.h"
#include "session.h"
#include "udp_relay.h"

namespace cpp_tunnel {
namespace client {

struct ChannelConfig {
    std::string name;
    std::string proto;
    std::string local_host;
    uint16_t local_port = 0;
    std::string remote_host;
    uint16_t remote_port = 0;
};

struct ClientConfig {
    std::string bind;                   //!< 旧配置兼容；新配置使用 channels
    int backlog = 20;
    std::string server_host;
    uint16_t server_port = 8443;
    bool server_is_ip = false;
    tbox::network::IPAddress server_ip;
    std::string client_id;
    std::string key;
    int timeout_seconds = 10;
    std::vector<ChannelConfig> channels;
};

class Module : public tbox::main::Module,
               public Session::Parent,
               public UdpRelaySession::Parent {
  public:
    explicit Module(tbox::main::Context &ctx);
    virtual ~Module();

  protected:
    virtual void onFillDefaultConfig(tbox::Json &js) const override;
    virtual bool onInit(const tbox::Json &js) override;
    virtual bool onStart() override;
    virtual void onStop() override;
    virtual void onCleanup() override;
    virtual void toJson(tbox::Json &js) const override;

  protected:
    void onNewConnection(tbox::network::TcpConnection *new_conn, size_t channel_index);

    virtual void onSessionClosed(Session::Token token) override;
    virtual tbox::dns::Dns& dns() override { return dns_; }
    virtual const ClientConfig& config() const override { return config_; }
    virtual void onUdpRelayClosed(size_t channel_index,
                                  const std::string &peer_key,
                                  UdpRelaySession *session) override;

  private:
    struct ChannelRuntime {
        tbox::network::TcpRawAcceptor *tcp_acceptor = nullptr;
        tbox::network::UdpSocket *udp_socket = nullptr;
        std::map<std::string, UdpRelaySession*> udp_sessions;
    };

    bool loadKey(const tbox::Json &js);
    bool loadChannels(const tbox::Json &js);
    bool startAcceptors();
    void cleanupAcceptors();
    void onUdpDatagram(size_t channel_index, const void *data, size_t size,
                       const tbox::network::SockAddr &peer);

  private:
    std::vector<ChannelRuntime> runtimes_;
    tbox::cabinet::Cabinet<Session> session_cabinet_;
    tbox::dns::Dns dns_;
    ClientConfig config_;
    Presence *presence_ = nullptr;
    bool acceptor_started_ = false;
};

}
}
#endif //CPP_TUNNEL_CLIENT_MODULE_H