#ifndef CPP_TUNNEL_SERVER_REVERSE_MANAGER_H
#define CPP_TUNNEL_SERVER_REVERSE_MANAGER_H

#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <tbox/base/cabinet_token.h>
#include <tbox/event/timer_event.h>
#include <tbox/network/sockaddr.h>
#include <tbox/network/tcp_connection.h>
#include <tbox/network/tcp_raw_acceptor.h>
#include <tbox/network/udp_socket.h>

namespace cpp_tunnel {
namespace server {

//! 管理 client 注册的反向监听、待配对用户连接和反向 ID。
class ReverseManager {
  public:
    using Token = tbox::cabinet::Token;
    using OpenCallback = std::function<void(Token, uint32_t, const std::string&)>;
    using CloseSessionCallback = std::function<void(uint32_t)>;
    using IsBlockedCallback = std::function<bool(const std::string&, const std::string&,
                                                 const std::string&)>;
    using UdpSink = std::function<void(const void*, size_t)>;

    ReverseManager(tbox::event::Loop *loop,
                   OpenCallback open_cb,
                   CloseSessionCallback close_session_cb,
                   IsBlockedCallback is_blocked_cb);
    ~ReverseManager();

    bool Register(Token presence_token,
                  const std::string &client_id,
                  const std::string &client_name,
                  const std::string &client_ip,
                  const std::string &channel,
                  const std::string &proto,
                  const std::string &host,
                  uint16_t port,
                  std::string &error);
    void Unregister(Token presence_token);

    bool TakeTcp(const std::string &client_id, uint32_t reverse_id,
                 const std::string &channel, const std::string &proto,
                 tbox::network::TcpConnection *&user_conn,
                 std::vector<uint8_t> &initial_data,
                 std::string &bind_text, std::string &error);

    bool TakeUdp(const std::string &client_id, uint32_t reverse_id,
                 const std::string &channel, const std::string &proto,
                 tbox::network::UdpSocket *&udp_socket,
                 tbox::network::SockAddr &user_addr,
                 std::vector<std::vector<uint8_t>> &initial_datagrams,
                 std::string &bind_text, std::string &error);

    void AttachUdp(uint32_t reverse_id, UdpSink sink);
    void Detach(uint32_t reverse_id);

  private:
    struct Binding {
        Token presence_token;
        std::string client_id;
        std::string client_name;
        std::string client_ip;
        std::string channel;
        std::string proto;
        std::string bind_host;
        uint16_t bind_port = 0;
        std::string bind_text;
        tbox::network::TcpRawAcceptor *tcp_acceptor = nullptr;
        tbox::network::UdpSocket *udp_socket = nullptr;
        std::map<std::string, uint32_t> active_udp_sources;
    };

    struct Pending {
        uint32_t id = 0;
        Token presence_token;
        std::string client_id;
        std::string channel;
        std::string proto;
        std::string bind_text;
        bool is_udp = false;

        tbox::network::TcpConnection *tcp_user = nullptr;
        std::vector<uint8_t> tcp_initial;

        tbox::network::UdpSocket *udp_socket = nullptr;
        tbox::network::SockAddr udp_user;
        std::string udp_source_key;
        std::vector<std::vector<uint8_t>> udp_initial;

        tbox::event::TimerEvent *timer = nullptr;
    };

    struct Active {
        uint32_t id = 0;
        Token presence_token;
        bool is_udp = false;
        Binding *binding = nullptr;
        std::string udp_source_key;
        UdpSink udp_sink;
    };

    void onTcpUser(Binding *binding, tbox::network::TcpConnection *user_conn);
    void onUdpUser(Binding *binding, const void *data, size_t size,
                   const tbox::network::SockAddr &from);
    void onPendingTimeout(uint32_t id);
    void removePending(uint32_t id, bool close_user);
    Binding* findBinding(Token token, const std::string &channel);
    void closeBinding(Binding *binding);
    void closeAllBindingSessions(Binding *binding);

  private:
    tbox::event::Loop *loop_;
    OpenCallback open_cb_;
    CloseSessionCallback close_session_cb_;
    IsBlockedCallback is_blocked_cb_;
    uint32_t next_reverse_id_ = 1;

    std::map<Token, std::vector<Binding*>> token_bindings_;
    std::map<std::string, Binding*> endpoint_bindings_;  //!< "tcp|host:port"
    std::map<uint32_t, Pending*> pending_;
    std::map<uint32_t, Active> active_;
};

}
}
#endif //CPP_TUNNEL_SERVER_REVERSE_MANAGER_H