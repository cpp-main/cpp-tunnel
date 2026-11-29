#ifndef CPP_TUNNEL_SERVER_MODULE_H
#define CPP_TUNNEL_SERVER_MODULE_H

#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <tbox/base/cabinet.hpp>
#include <tbox/dns/dns.h>
#include <tbox/event/timer_event.h>
#include <tbox/http/server/types.h>
#include <tbox/main/module.h>
#include <tbox/network/ip_address.h>
#include <tbox/network/tcp_raw_acceptor.h>

#include "reverse_manager.h"
#include "session.h"

namespace tbox {
namespace http {
namespace server {
class Server;
}
}
}

namespace cpp_tunnel {
namespace server {

struct ClientCredential {
    std::string id;
    std::string name;   //!< Web 展示名称，默认与 id 相同
    std::string key;
    bool binds_set = false;
    std::vector<ClientBindEndpoint> binds;
};

struct ServerConfig {
    std::string bind;
    int backlog = 20;
    std::string target_host;
    uint16_t target_port = 1080;
    bool target_is_ip = false;
    tbox::network::IPAddress target_ip;
    std::string key;                    //!< v1 共享密钥，可为空
    std::vector<ClientCredential> clients;  //!< v2 每 client 独立密钥
    std::vector<ClientBindEndpoint> client_binds = {{"127.0.0.1", 1080}};
    std::string web_bind = "127.0.0.1:8080";     //!< Web 监控绑定，空表示关闭
    std::string web_username = "admin";
    std::string web_password;                    //!< 空表示不启用登录
    std::string blacklist_file;                  //!< 黑名单持久化文件，空表示仅内存
    int timeout_seconds = 10;

    const std::string* FindClientKey(const std::string &client_id) const;
    std::string FindClientName(const std::string &client_id) const;
    bool GetClientBinds(const std::string &client_id,
                        std::vector<ClientBindEndpoint> &binds) const;
};

class Module : public tbox::main::Module,
               public Session::Parent {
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
    virtual const ServerConfig& config() const override { return config_; }
    virtual ReverseManager& reverseManager() override { return *reverse_manager_; }
    virtual void onReverseSessionAttached(uint32_t reverse_id, Session::Token token) override;
    virtual void onReverseSessionClosed(uint32_t reverse_id, Session::Token token) override;

  private:
    bool loadKey(const tbox::Json &js);
    bool loadClients(const tbox::Json &js);
    bool initWeb();
    void sendReverseOpen(Session::Token token, uint32_t reverse_id,
                         const std::string &channel);
    void closeReverseSession(uint32_t reverse_id);
    void startMetrics();
    void onMetricsTimer();
    bool checkWebAuth(const tbox::http::server::ContextSptr &ctx) const;
    void onHttpRequest(tbox::http::server::ContextSptr ctx);
    std::string buildStatsJson();

    bool loadBlacklist();
    bool saveBlacklist() const;
    bool isBlacklisted(const std::string &client_id, const std::string &channel,
                       const std::string &ip) const;
    bool addBlacklist(const std::string &client_id, const std::string &channel,
                      const std::string &ip);
    bool removeBlacklist(const std::string &client_id, const std::string &channel,
                         const std::string &ip);
    void closeSessionsForBlacklist(const std::string &client_id,
                                   const std::string &channel,
                                   const std::string &ip);
    void handleBlacklistRequest(const tbox::http::server::ContextSptr &ctx);

  private:
    tbox::network::TcpRawAcceptor *tcp_acceptor_;
    tbox::cabinet::Cabinet<Session> session_cabinet_;
    tbox::dns::Dns dns_;
    ServerConfig config_;
    tbox::http::server::Server *web_server_ = nullptr;
    tbox::event::TimerEvent *metrics_timer_ = nullptr;
    ReverseManager *reverse_manager_ = nullptr;
    std::map<uint32_t, Session::Token> reverse_session_tokens_;
    //! (client_id, channel) -> 被拒绝的访客 IP 集合
    std::map<std::pair<std::string, std::string>, std::set<std::string>> blacklists_;
    std::string web_auth_value_;   //!< "Basic base64(username:password)"，空表示不鉴权
    uint64_t cumulative_up_bytes_ = 0;
    uint64_t cumulative_down_bytes_ = 0;
};

}
}
#endif //CPP_TUNNEL_SERVER_MODULE_H