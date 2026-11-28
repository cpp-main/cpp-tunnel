#ifndef CPP_TUNNEL_WIN_CONFIG_H
#define CPP_TUNNEL_WIN_CONFIG_H

#include <cstdint>
#include <string>

namespace cpp_tunnel {
namespace win32 {

struct ClientConfig {
    std::string bind_host = "127.0.0.1";
    uint16_t bind_port = 1080;
    int backlog = 64;
    std::string server_host;
    uint16_t server_port = 8443;
    std::string client_id;
    std::string key;
    int timeout_seconds = 10;
};

//! 读取与 Linux 版相同的 JSON 配置文件，只提取 "tunnel-client" 对象内的字段。
bool LoadClientConfig(const std::string &path, ClientConfig &cfg, std::string &error);

}
}
#endif //CPP_TUNNEL_WIN_CONFIG_H