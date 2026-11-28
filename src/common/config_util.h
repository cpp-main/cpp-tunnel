#ifndef CPP_TUNNEL_COMMON_CONFIG_UTIL_H
#define CPP_TUNNEL_COMMON_CONFIG_UTIL_H

#include <cstdint>
#include <string>

namespace cpp_tunnel {

//! 解析 "host:port" 或 "[IPv6]:port"。目前隧道仅使用 IPv4。
bool SplitHostPort(const std::string &text, std::string &host, uint16_t &port);

//! 从文件读取密钥，去掉首尾空白。文件不存在或内容为空时返回 false。
bool LoadSecretFile(const std::string &path, std::string &secret);

std::string TrimWhitespace(const std::string &text);

}
#endif //CPP_TUNNEL_COMMON_CONFIG_UTIL_H