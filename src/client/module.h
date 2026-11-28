#ifndef CPP_TUNNEL_CLIENT_MODULE_H
#define CPP_TUNNEL_CLIENT_MODULE_H

#include <string>
#include <vector>

#include <tbox/base/cabinet.hpp>
#include <tbox/dns/dns.h>
#include <tbox/event/timer_event.h>
#include <tbox/main/module.h>
#include <tbox/network/ip_address.h>
#include <tbox/network/tcp_raw_acceptor.h>

#include "bootstrap.h"
#include "session.h"

namespace cpp_tunnel {
namespace client {

struct ClientConfig {
    std::string bind;                   //!< v1 兼容用；v2 由 server 下发监听地址
    int backlog = 20;
    std::string server_host;
    uint16_t server_port = 8443;
    bool server_is_ip = false;
    tbox::network::IPAddress server_ip;
    std::string client_id;              //!< 为空使用 v1 共享密钥；非空使用 v2
    std::string key;
    int timeout_seconds = 10;
};

class Module : public tbox::main::Module,
               public Session::Parent,
               public Bootstrap::Parent {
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
    void onNewConnection(tbox::network::TcpConnection *new_conn);

    virtual void onSessionClosed(Session::Token token) override;
    virtual tbox::dns::Dns& dns() override { return dns_; }
    virtual const ClientConfig& config() const override { return config_; }
    virtual void onBootstrapFinished(bool ok,
                                     const std::vector<ClientBindEndpoint> &binds) override;

  private:
    bool loadKey(const tbox::Json &js);
    void startBootstrap();
    bool startAcceptors(const std::vector<ClientBindEndpoint> &binds);
    void cleanupAcceptors();
    void scheduleBootstrapRetry();

  private:
    std::vector<tbox::network::TcpRawAcceptor*> acceptors_;
    tbox::cabinet::Cabinet<Session> session_cabinet_;
    tbox::dns::Dns dns_;
    ClientConfig config_;
    Bootstrap *bootstrap_ = nullptr;
    tbox::event::TimerEvent *bootstrap_retry_timer_ = nullptr;
    bool acceptor_started_ = false;
    bool running_ = false;
};

}
}
#endif //CPP_TUNNEL_CLIENT_MODULE_H