#include "config_util.h"

#include <cstdlib>
#include <fstream>
#include <sstream>

namespace cpp_tunnel {

std::string TrimWhitespace(const std::string &text)
{
    const char *spaces = " \t\r\n";
    const size_t begin = text.find_first_not_of(spaces);
    if (begin == std::string::npos)
        return std::string();
    const size_t end = text.find_last_not_of(spaces);
    return text.substr(begin, end - begin + 1);
}

bool SplitHostPort(const std::string &text, std::string &host, uint16_t &port)
{
    if (text.empty())
        return false;

    std::string host_part;
    std::string port_part;

    if (text[0] == '[') {
        const size_t close = text.find(']');
        if (close == std::string::npos || close + 2 > text.size() || text[close + 1] != ':')
            return false;
        host_part = text.substr(1, close - 1);
        port_part = text.substr(close + 2);
    } else {
        const size_t colon = text.rfind(':');
        if (colon == std::string::npos || colon == 0 || colon + 1 >= text.size())
            return false;
        host_part = text.substr(0, colon);
        port_part = text.substr(colon + 1);
    }

    char *end = nullptr;
    const long value = std::strtol(port_part.c_str(), &end, 10);
    if (end == nullptr || *end != '\0' || value <= 0 || value > 65535)
        return false;

    host = TrimWhitespace(host_part);
    port = static_cast<uint16_t>(value);
    return !host.empty();
}

bool LoadSecretFile(const std::string &path, std::string &secret)
{
    if (path.empty())
        return false;

    std::ifstream file(path.c_str(), std::ios::in | std::ios::binary);
    if (!file)
        return false;

    std::ostringstream buffer;
    buffer << file.rdbuf();
    secret = TrimWhitespace(buffer.str());
    return !secret.empty();
}

}