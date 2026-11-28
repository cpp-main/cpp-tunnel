#ifndef CPP_TUNNEL_COMMON_PROTOCOL_H
#define CPP_TUNNEL_COMMON_PROTOCOL_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "crypto.h"

namespace cpp_tunnel {

constexpr uint8_t kProtocolVersionV1 = 1;
constexpr uint8_t kProtocolVersionV2 = 2;
constexpr uint8_t kProtocolVersion = kProtocolVersionV1;  //!< 旧代码兼容别名
constexpr uint8_t kMagic[4] = {'C', 'P', 'T', 'N'};

constexpr size_t kHandshakeNonceSize = 16;
constexpr size_t kHandshakeProofSize = 32;
constexpr size_t kMaxClientIdSize = 64;

//! v2 ClientHello flags。
constexpr uint8_t kClientFlagData = 0x00;
constexpr uint8_t kClientFlagControl = 0x01;   //!< 仅获取客户端配置，不连接 target
constexpr uint8_t kClientFlagPresence = 0x02;  //!< 常驻在线连接，不承载业务
constexpr uint8_t kClientFlagMask = 0x03;

//! v1 ClientHello 固定 22 字节。
constexpr size_t kClientHelloV1Size = 4 + 1 + 1 + kHandshakeNonceSize;
//! v2 ClientHello = magic+version+type+flags+id_len+nonce + client_id。
constexpr size_t kClientHelloV2BaseSize = 4 + 1 + 1 + 1 + 1 + kHandshakeNonceSize;
constexpr size_t kServerHelloSize  = 4 + 1 + 1 + kHandshakeNonceSize + kHandshakeProofSize;  //!< 54
constexpr size_t kClientFinishedSize = 4 + 1 + 1 + kHandshakeProofSize;            //!< 38

constexpr uint8_t kMsgClientHello    = 1;
constexpr uint8_t kMsgServerHello    = 2;
constexpr uint8_t kMsgClientFinished = 3;

constexpr uint8_t kRecordData  = 0x01;
constexpr uint8_t kRecordClose = 0x02;
constexpr uint8_t kRecordConfig = 0x03;
constexpr uint8_t kRecordConnect = 0x04;
constexpr uint8_t kRecordPing = 0x05;
constexpr uint8_t kRecordPong = 0x06;
constexpr uint8_t kRecordReverseRegister = 0x07;
constexpr uint8_t kRecordReverseOpen = 0x08;
constexpr uint8_t kRecordReverseBindResult = 0x09;

constexpr size_t kMaxChannelNameSize = 64;
constexpr size_t kMaxConnectHostSize = 255;
constexpr size_t kMaxConnectProtoSize = 16;
constexpr size_t kMaxConnectSourceSize = 64;
constexpr size_t kMaxReverseErrorSize = 255;

constexpr uint8_t kConnectDirectionForward = 0;
constexpr uint8_t kConnectDirectionReverse = 1;

struct ConnectRequest {
    std::string channel_name;
    std::string proto;
    std::string host;
    uint16_t port = 0;
    std::string source;   //!< 浏览器/本地应用访问 client 的地址，如 127.0.0.1:54321
    uint8_t direction = kConnectDirectionForward;
    uint32_t reverse_id = 0;
};

struct ReverseRegister {
    std::string channel_name;
    std::string proto;
    std::string bind_host;
    uint16_t bind_port = 0;
};

struct ReverseOpen {
    uint32_t reverse_id = 0;
    std::string channel_name;
};

struct ReverseBindResult {
    std::string channel_name;
    bool success = false;
    std::string error;
};

bool EncodeReverseRegister(const ReverseRegister &request, std::vector<uint8_t> &payload);
bool DecodeReverseRegister(const uint8_t *data, size_t size, ReverseRegister &request);
bool EncodeReverseOpen(const ReverseOpen &request, std::vector<uint8_t> &payload);
bool DecodeReverseOpen(const uint8_t *data, size_t size, ReverseOpen &request);
bool EncodeReverseBindResult(const ReverseBindResult &result, std::vector<uint8_t> &payload);
bool DecodeReverseBindResult(const uint8_t *data, size_t size, ReverseBindResult &result);

//! 数据会话在握手后发送，告知 server 本次要连接的目标。
bool EncodeConnectRequest(const ConnectRequest &request, std::vector<uint8_t> &payload);
bool DecodeConnectRequest(const uint8_t *data, size_t size, ConnectRequest &request);

constexpr size_t kMaxClientBindEndpoints = 16;
struct ClientBindEndpoint {
    std::string host;
    uint16_t port = 0;

    ClientBindEndpoint() = default;
    ClientBindEndpoint(const std::string &h, uint16_t p) : host(h), port(p) { }
};

//! 服务端下发给 client 的监听地址列表。
bool EncodeClientBindConfig(const std::vector<ClientBindEndpoint> &endpoints,
                            std::vector<uint8_t> &payload);
bool DecodeClientBindConfig(const uint8_t *data, size_t size,
                            std::vector<ClientBindEndpoint> &endpoints);

constexpr size_t kRecordHeaderSize = 4;
constexpr size_t kRecordTagSize = 16;
constexpr size_t kMaxRecordPayload = 65535;   //!< 支持最大 UDP 数据报
constexpr size_t kMaxRecordPlain = 1 + kMaxRecordPayload;
constexpr size_t kMaxRecordWire = kRecordHeaderSize + kMaxRecordPlain + kRecordTagSize;

//! client_id 为 1..64 字节、可打印（不含控制字符）的标识。
bool IsValidClientId(const std::string &client_id);

struct TunnelKeys {
    uint8_t client_to_server_key[32];
    uint8_t client_to_server_nonce[12];
    uint8_t server_to_client_key[32];
    uint8_t server_to_client_nonce[12];

    TunnelKeys();
    ~TunnelKeys();
    void Clear();
};

//! 执行握手。客户端调用 BuildClientHello/ParseServerHello/BuildClientFinished，
//! 服务端调用 ParseClientHello/BuildServerHello/ParseClientFinished。
//!
//! 无 client_id 时使用 v1 共享密钥协议；有 client_id 时使用 v2 协议，
//! 服务端可据此选择该 client 独立密钥。
class TunnelHandshake {
  public:
    enum class HelloInfoResult {
        kNeedMore,
        kOk,
        kError,
    };

    TunnelHandshake();
    explicit TunnelHandshake(const std::string &passphrase,
                             const std::string &client_id = std::string(),
                             uint8_t flags = kClientFlagData);
    ~TunnelHandshake();

    TunnelHandshake(const TunnelHandshake&) = delete;
    TunnelHandshake& operator=(const TunnelHandshake&) = delete;

    //! 初始化或重置。client_id 为空选用 v1；非空选用 v2。
    bool Init(const std::string &passphrase,
              const std::string &client_id = std::string(),
              uint8_t flags = kClientFlagData);

    bool IsValid() const { return valid_; }
    uint8_t Version() const { return version_; }
    uint8_t Flags() const { return flags_; }
    bool IsControl() const { return (flags_ & kClientFlagControl) != 0; }
    bool IsPresence() const { return (flags_ & kClientFlagPresence) != 0; }
    const std::string& ClientId() const { return client_id_; }

    //! 服务端在 ClientHello 尚未完整时用于判断版本、总长度、flags 与 client_id。
    static HelloInfoResult GetClientHelloInfo(const uint8_t *data, size_t size,
                                              uint8_t &version, uint8_t &flags,
                                              size_t &packet_size,
                                              std::string &client_id);

    bool BuildClientHello(std::vector<uint8_t> &out);
    bool ParseServerHello(const uint8_t *data, size_t size);
    bool BuildClientFinished(std::vector<uint8_t> &out);

    bool ParseClientHello(const uint8_t *data, size_t size);
    bool BuildServerHello(std::vector<uint8_t> &out);
    bool ParseClientFinished(const uint8_t *data, size_t size);

    bool DeriveKeys(TunnelKeys &keys) const;

  private:
    bool BuildProof(const char *label, uint8_t out[kHandshakeProofSize]) const;
    bool VerifyProof(const char *label, const uint8_t *proof) const;
    void Reset();

  private:
    bool valid_ = false;
    uint8_t version_ = 0;
    uint8_t flags_ = kClientFlagData;
    std::string client_id_;
    uint8_t master_key_[32];
    uint8_t handshake_key_[32];

    uint8_t client_nonce_[kHandshakeNonceSize];
    uint8_t server_nonce_[kHandshakeNonceSize];
    bool client_nonce_set_ = false;
    bool server_nonce_set_ = false;
};

struct Record {
    uint8_t type = 0;
    std::vector<uint8_t> payload;

    void Clear();
};

//! 单方向的 AEAD 记录加密器。发送与接收方向必须各自创建一个实例。
class TunnelCipher {
  public:
    TunnelCipher();
    ~TunnelCipher();

    TunnelCipher(const TunnelCipher&) = delete;
    TunnelCipher& operator=(const TunnelCipher&) = delete;

    bool Init(const uint8_t key[32], const uint8_t nonce_prefix[12]);
    bool Seal(uint8_t type, const void *payload, size_t payload_size,
              std::vector<uint8_t> &wire);
    bool Open(const uint8_t *wire, size_t wire_size, Record &record);

    bool IsFailed() const { return failed_; }
    uint64_t Sequence() const { return sequence_; }

  private:
    void BuildNonce(uint8_t nonce[12]) const;

  private:
    uint8_t key_[32];
    uint8_t nonce_prefix_[12];
    uint64_t sequence_ = 0;
    bool initialized_ = false;
    bool failed_ = false;
};

//! 把任意长度的 TCP 字节流拆成完整记录。密文长度非法或认证失败时进入错误状态。
class RecordDecoder {
  public:
    enum class Result {
        kNeedMore,
        kRecord,
        kError,
    };

    explicit RecordDecoder(TunnelCipher &cipher);

    bool Feed(const void *data, size_t size);
    Result Next(Record &record);

    bool IsError() const { return error_; }
    size_t BufferedSize() const { return buffer_.size() - offset_; }

  private:
    void Compact();

  private:
    TunnelCipher &cipher_;
    std::vector<uint8_t> buffer_;
    size_t offset_ = 0;
    bool error_ = false;
};

}
#endif //CPP_TUNNEL_COMMON_PROTOCOL_H