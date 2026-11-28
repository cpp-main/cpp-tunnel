#ifndef CPP_TUNNEL_SERVER_SOCKS5_INSPECTOR_H
#define CPP_TUNNEL_SERVER_SOCKS5_INSPECTOR_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cpp_tunnel {
namespace server {

//! 从透传的 SOCKS5 字节流中旁路解析 CONNECT 目标，仅用于 Web 监控展示。
//! 不修改、不阻塞、不缓存业务数据。
class Socks5Inspector {
  public:
    void FeedClientToServer(const void *data, size_t size);
    void FeedServerToClient(const void *data, size_t size);

    const std::string& Target() const { return target_; }
    bool HasTarget() const { return !target_.empty(); }

  private:
    enum class Phase {
        kGreeting,
        kWaitMethod,
        kAuth,
        kRequest,
        kDone,
        kError,
    };

    void ProcessClient();
    void Fail();
    void ConsumeClient(size_t size);

  private:
    Phase phase_ = Phase::kGreeting;
    std::vector<uint8_t> client_buf_;
    std::vector<uint8_t> server_buf_;
    std::string target_;
};

}
}
#endif //CPP_TUNNEL_SERVER_SOCKS5_INSPECTOR_H