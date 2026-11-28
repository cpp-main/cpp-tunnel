#ifndef CPP_TUNNEL_WIN_BOOTSTRAP_H
#define CPP_TUNNEL_WIN_BOOTSTRAP_H

#include <cstdint>
#include <string>
#include <vector>

#include <winsock2.h>

#include "../common/protocol.h"

namespace cpp_tunnel {
namespace win32 {

//! 通过 control 握手从 server 获取 client 应监听的地址列表。
bool FetchClientConfig(const std::vector<sockaddr_in> &servers,
                       uint16_t server_port,
                       const std::string &key,
                       const std::string &client_id,
                       int timeout_seconds,
                       std::vector<ClientBindEndpoint> &binds,
                       std::string &error);

}
}
#endif //CPP_TUNNEL_WIN_BOOTSTRAP_H