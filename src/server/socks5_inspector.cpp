#include "socks5_inspector.h"

#include <arpa/inet.h>

#include <cstdio>
#include <cstring>

namespace cpp_tunnel {
namespace server {

namespace {
constexpr size_t kMaxHandshakeBytes = 4096;

uint16_t ReadPort(const uint8_t *p)
{
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) |
                                 static_cast<uint16_t>(p[1]));
}

std::string FormatIpv4(const uint8_t *p, uint16_t port)
{
    char text[INET_ADDRSTRLEN] = {0};
    if (::inet_ntop(AF_INET, p, text, sizeof(text)) == nullptr)
        return std::string();
    return std::string(text) + ":" + std::to_string(port);
}

std::string FormatIpv6(const uint8_t *p, uint16_t port)
{
    char text[INET6_ADDRSTRLEN] = {0};
    if (::inet_ntop(AF_INET6, p, text, sizeof(text)) == nullptr)
        return std::string();
    return std::string("[") + text + "]:" + std::to_string(port);
}
}

void Socks5Inspector::FeedClientToServer(const void *data, size_t size)
{
    if (phase_ == Phase::kDone || phase_ == Phase::kError ||
        (data == nullptr && size != 0))
        return;

    if (client_buf_.size() + size > kMaxHandshakeBytes) {
        Fail();
        return;
    }

    const auto *p = static_cast<const uint8_t*>(data);
    client_buf_.insert(client_buf_.end(), p, p + size);
    ProcessClient();
}

void Socks5Inspector::FeedServerToClient(const void *data, size_t size)
{
    if (phase_ != Phase::kWaitMethod || (data == nullptr && size != 0))
        return;

    const auto *p = static_cast<const uint8_t*>(data);
    server_buf_.insert(server_buf_.end(), p, p + size);

    if (server_buf_.size() < 2)
        return;

    const uint8_t method = server_buf_[1];
    server_buf_.clear();

    if (method == 0x00) {
        phase_ = Phase::kRequest;
    } else if (method == 0x02) {
        phase_ = Phase::kAuth;
    } else {
        Fail();
        return;
    }

    ProcessClient();
}

void Socks5Inspector::ConsumeClient(size_t size)
{
    client_buf_.erase(client_buf_.begin(),
                      client_buf_.begin() + static_cast<ptrdiff_t>(size));
}

void Socks5Inspector::Fail()
{
    phase_ = Phase::kError;
    client_buf_.clear();
    server_buf_.clear();
    target_.clear();
}

void Socks5Inspector::ProcessClient()
{
    for (;;) {
        if (phase_ == Phase::kDone || phase_ == Phase::kError)
            return;

        if (phase_ == Phase::kGreeting) {
            if (client_buf_.size() < 2)
                return;

            const uint8_t ver = client_buf_[0];
            const uint8_t nmethods = client_buf_[1];
            if (ver != 0x05 || nmethods == 0) {
                Fail();
                return;
            }
            if (client_buf_.size() < 2 + static_cast<size_t>(nmethods))
                return;

            ConsumeClient(2 + static_cast<size_t>(nmethods));
            phase_ = Phase::kWaitMethod;
            return;
        }

        if (phase_ == Phase::kWaitMethod)
            return;

        if (phase_ == Phase::kAuth) {
            if (client_buf_.size() < 2)
                return;

            const uint8_t ver = client_buf_[0];
            const size_t ulen = client_buf_[1];
            if (ver != 0x01) {
                Fail();
                return;
            }
            if (client_buf_.size() < 2 + ulen + 1)
                return;

            const size_t plen = client_buf_[2 + ulen];
            const size_t total = 2 + ulen + 1 + plen;
            if (client_buf_.size() < total)
                return;

            ConsumeClient(total);
            phase_ = Phase::kRequest;
            continue;
        }

        if (phase_ == Phase::kRequest) {
            if (client_buf_.size() < 4)
                return;

            const uint8_t ver = client_buf_[0];
            const uint8_t atyp = client_buf_[3];
            if (ver != 0x05) {
                Fail();
                return;
            }

            size_t addr_size = 0;
            if (atyp == 0x01) {
                addr_size = 4;
            } else if (atyp == 0x03) {
                if (client_buf_.size() < 5)
                    return;
                addr_size = 1 + client_buf_[4];
            } else if (atyp == 0x04) {
                addr_size = 16;
            } else {
                Fail();
                return;
            }

            const size_t total = 4 + addr_size + 2;
            if (client_buf_.size() < total)
                return;

            const uint8_t *addr = client_buf_.data() + 4;
            const uint16_t port = ReadPort(client_buf_.data() + 4 + addr_size);

            if (atyp == 0x01) {
                target_ = FormatIpv4(addr, port);
            } else if (atyp == 0x03) {
                const size_t domain_size = addr[0];
                target_.assign(reinterpret_cast<const char*>(addr + 1), domain_size);
                target_ += ":" + std::to_string(port);
            } else if (atyp == 0x04) {
                target_ = FormatIpv6(addr, port);
            }

            client_buf_.clear();
            phase_ = Phase::kDone;
            return;
        }
    }
}

}
}