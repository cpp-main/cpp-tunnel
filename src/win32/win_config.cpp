#include "win_config.h"

#include <cstdlib>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <vector>

#include "../common/config_util.h"
#include "../common/protocol.h"

namespace cpp_tunnel {
namespace win32 {
namespace {

class JsonLite {
  public:
    explicit JsonLite(const std::string &text) : text_(text) { }

    bool FindObject(const std::string &name,
                    std::map<std::string, std::string> &fields,
                    std::vector<std::map<std::string, std::string>> &channels,
                    std::string &error)
    {
        SkipWs();
        if (!Expect('{')) {
            error = "root is not a JSON object";
            return false;
        }

        for (;;) {
            SkipWs();
            if (Peek() == '}') {
                ++pos_;
                break;
            }

            std::string key;
            if (!ParseString(key)) {
                error = "invalid root object key";
                return false;
            }

            SkipWs();
            if (!Expect(':')) {
                error = "missing ':' after key";
                return false;
            }
            SkipWs();

            if (key == name) {
                if (Peek() != '{') {
                    error = "\"" + name + "\" is not an object";
                    return false;
                }
                if (!ParseFlatObject(fields, &channels)) {
                    error = "invalid \"" + name + "\" object";
                    return false;
                }
            } else if (!SkipValue()) {
                error = "invalid JSON value";
                return false;
            }

            SkipWs();
            if (Peek() == ',') {
                ++pos_;
                continue;
            }
            if (Peek() == '}') {
                ++pos_;
                break;
            }
            error = "missing ',' or '}'";
            return false;
        }

        SkipWs();
        return true;
    }

  private:
    char Peek() const
    {
        return pos_ < text_.size() ? text_[pos_] : '\0';
    }

    void SkipWs()
    {
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n')
                break;
            ++pos_;
        }
    }

    bool Expect(char c)
    {
        if (Peek() != c)
            return false;
        ++pos_;
        return true;
    }

    static int HexValue(char c)
    {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    }

    bool ParseString(std::string &out)
    {
        SkipWs();
        if (!Expect('"'))
            return false;
        out.clear();

        while (pos_ < text_.size()) {
            const char c = text_[pos_++];
            if (c == '"')
                return true;

            if (c != '\\') {
                out.push_back(c);
                continue;
            }

            if (pos_ >= text_.size())
                return false;

            const char esc = text_[pos_++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    if (pos_ + 4 > text_.size())
                        return false;
                    int cp = 0;
                    for (int i = 0; i < 4; ++i) {
                        const int v = HexValue(text_[pos_++]);
                        if (v < 0)
                            return false;
                        cp = cp * 16 + v;
                    }
                    if (cp <= 0x7f) {
                        out.push_back(static_cast<char>(cp));
                    } else if (cp <= 0x7ff) {
                        out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
                    } else {
                        out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
                        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
                    }
                    break;
                }
                default:
                    return false;
            }
        }
        return false;
    }

    bool ParseScalar(std::string &out)
    {
        const size_t begin = pos_;
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
                c == ',' || c == '}' || c == ']')
                break;
            ++pos_;
        }
        if (pos_ == begin)
            return false;
        out = text_.substr(begin, pos_ - begin);
        return true;
    }

    bool SkipValue()
    {
        SkipWs();
        const char c = Peek();
        if (c == '{')
            return SkipObject();
        if (c == '[')
            return SkipArray();
        if (c == '"') {
            std::string ignored;
            return ParseString(ignored);
        }
        std::string ignored;
        return ParseScalar(ignored);
    }

    bool SkipObject()
    {
        if (!Expect('{'))
            return false;
        for (;;) {
            SkipWs();
            if (Peek() == '}') {
                ++pos_;
                return true;
            }
            std::string key;
            if (!ParseString(key))
                return false;
            SkipWs();
            if (!Expect(':') || !SkipValue())
                return false;
            SkipWs();
            if (Peek() == ',') {
                ++pos_;
                continue;
            }
            if (Peek() == '}') {
                ++pos_;
                return true;
            }
            return false;
        }
    }

    bool SkipArray()
    {
        if (!Expect('['))
            return false;
        for (;;) {
            SkipWs();
            if (Peek() == ']') {
                ++pos_;
                return true;
            }
            if (!SkipValue())
                return false;
            SkipWs();
            if (Peek() == ',') {
                ++pos_;
                continue;
            }
            if (Peek() == ']') {
                ++pos_;
                return true;
            }
            return false;
        }
    }

    bool ParseArrayOfObjects(std::vector<std::map<std::string, std::string>> &items)
    {
        if (!Expect('['))
            return false;

        for (;;) {
            SkipWs();
            if (Peek() == ']') {
                ++pos_;
                return true;
            }

            std::map<std::string, std::string> item;
            if (!ParseFlatObject(item, nullptr))
                return false;
            items.push_back(item);

            SkipWs();
            if (Peek() == ',') {
                ++pos_;
                continue;
            }
            if (Peek() == ']') {
                ++pos_;
                return true;
            }
            return false;
        }
    }

    bool ParseFlatObject(std::map<std::string, std::string> &fields,
                         std::vector<std::map<std::string, std::string>> *channels)
    {
        if (!Expect('{'))
            return false;

        for (;;) {
            SkipWs();
            if (Peek() == '}') {
                ++pos_;
                return true;
            }

            std::string key;
            if (!ParseString(key))
                return false;

            SkipWs();
            if (!Expect(':'))
                return false;
            SkipWs();

            const char c = Peek();
            if (c == '{') {
                if (!SkipObject())
                    return false;
            } else if (c == '[') {
                if (key == "channels" && channels != nullptr) {
                    if (!ParseArrayOfObjects(*channels))
                        return false;
                } else if (!SkipArray()) {
                    return false;
                }
            } else if (c == '"') {
                std::string value;
                if (!ParseString(value))
                    return false;
                fields[key] = value;
            } else {
                std::string value;
                if (!ParseScalar(value))
                    return false;
                fields[key] = value;
            }

            SkipWs();
            if (Peek() == ',') {
                ++pos_;
                continue;
            }
            if (Peek() == '}') {
                ++pos_;
                return true;
            }
            return false;
        }
    }

  private:
    const std::string &text_;
    size_t pos_ = 0;
};

std::string GetField(const std::map<std::string, std::string> &fields,
                     const std::string &name)
{
    const auto it = fields.find(name);
    return it == fields.end() ? std::string() : it->second;
}

}

bool LoadClientConfig(const std::string &path, ClientConfig &cfg, std::string &error)
{
    std::ifstream file(path.c_str(), std::ios::in | std::ios::binary);
    if (!file) {
        error = "cannot open config file: " + path;
        return false;
    }

    std::ostringstream buffer;
    buffer << file.rdbuf();
    const std::string text = buffer.str();

    std::map<std::string, std::string> fields;
    std::vector<std::map<std::string, std::string>> channel_fields;
    JsonLite parser(text);
    if (!parser.FindObject("tunnel-client", fields, channel_fields, error))
        return false;

    const std::string bind = GetField(fields, "bind");
    if (!bind.empty() && !SplitHostPort(bind, cfg.bind_host, cfg.bind_port)) {
        error = "invalid \"bind\", expect host:port";
        return false;
    }

    const std::string backlog = GetField(fields, "backlog");
    if (!backlog.empty()) {
        char *end = nullptr;
        const long value = std::strtol(backlog.c_str(), &end, 10);
        if (end == nullptr || *end != '\0' || value <= 0 || value > 65535) {
            error = "invalid \"backlog\"";
            return false;
        }
        cfg.backlog = static_cast<int>(value);
    }

    const std::string server = GetField(fields, "server");
    if (!SplitHostPort(server, cfg.server_host, cfg.server_port)) {
        error = "invalid \"server\", expect host:port";
        return false;
    }

    cfg.key = TrimWhitespace(GetField(fields, "key"));
    cfg.client_id = TrimWhitespace(GetField(fields, "client_id"));
    if (!cfg.client_id.empty() && !IsValidClientId(cfg.client_id)) {
        error = "invalid \"client_id\"; expect 1..64 printable bytes";
        return false;
    }

    const std::string key_file = GetField(fields, "key_file");
    if (cfg.key.empty() && !key_file.empty()) {
        if (!LoadSecretFile(key_file, cfg.key)) {
            error = "cannot read key_file: " + key_file;
            return false;
        }
    }
    if (cfg.key.empty()) {
        error = "no pre-shared key configured; set \"key\" or \"key_file\"";
        return false;
    }

    const std::string timeout = GetField(fields, "timeout");
    if (!timeout.empty()) {
        char *end = nullptr;
        const long value = std::strtol(timeout.c_str(), &end, 10);
        if (end == nullptr || *end != '\0' || value <= 0) {
            error = "invalid \"timeout\"";
            return false;
        }
        cfg.timeout_seconds = static_cast<int>(value);
    }

    size_t index = 0;
    std::set<std::string> names;
    for (const auto &item : channel_fields) {
        ChannelConfig channel;
        channel.name = TrimWhitespace(GetField(item, "name"));
        channel.direction = TrimWhitespace(GetField(item, "direction"));
        channel.proto = TrimWhitespace(GetField(item, "proto"));
        const std::string local = GetField(item, "local");
        const std::string remote = GetField(item, "remote");

        if (channel.name.empty())
            channel.name = "channel" + std::to_string(index + 1);
        if (!IsValidClientId(channel.name)) {
            error = "invalid channel name at index " + std::to_string(index);
            return false;
        }
        if (!names.insert(channel.name).second) {
            error = "duplicate channel name: " + channel.name;
            return false;
        }

        if (channel.direction.empty())
            channel.direction = "forward";
        if (channel.direction != "forward" && channel.direction != "reverse") {
            error = "unsupported channel direction: " + channel.direction;
            return false;
        }

        if (channel.proto.empty())
            channel.proto = "tcp";
        if (channel.proto != "tcp" && channel.proto != "udp") {
            error = "unsupported channel proto: " + channel.proto;
            return false;
        }

        if (!SplitHostPort(local, channel.local_host, channel.local_port)) {
            error = "invalid channel local address: " + local;
            return false;
        }
        if (!SplitHostPort(remote, channel.remote_host, channel.remote_port)) {
            error = "invalid channel remote address: " + remote;
            return false;
        }

        cfg.channels.push_back(channel);
        ++index;
    }

    if (cfg.channels.empty()) {
        ChannelConfig channel;
        channel.name = "legacy";
        channel.proto = "tcp";
        channel.local_host = cfg.bind_host;
        channel.local_port = cfg.bind_port;
        cfg.channels.push_back(channel);
    }

    return true;
}

}
}