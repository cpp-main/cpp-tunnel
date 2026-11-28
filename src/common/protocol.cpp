#include "protocol.h"

#include <algorithm>
#include <cstring>

namespace cpp_tunnel {
namespace {

const char kHandshakeKeyLabelV1[] = "cpp-tunnel handshake key";
const char kHandshakeKeyLabelV2[] = "cpp-tunnel v2 handshake key";
const char kServerProofLabelV1[] = "cpp-tunnel server proof";
const char kClientProofLabelV1[] = "cpp-tunnel client proof";
const char kServerProofLabelV2[] = "cpp-tunnel v2 server proof";
const char kClientProofLabelV2[] = "cpp-tunnel v2 client proof";
const char kC2sInfoV1[] = "cpp-tunnel c2s";
const char kS2cInfoV1[] = "cpp-tunnel s2c";
const char kC2sInfoV2[] = "cpp-tunnel v2 c2s";
const char kS2cInfoV2[] = "cpp-tunnel v2 s2c";

constexpr size_t kMaxBufferedBytes = 4 * 1024 * 1024;

inline uint32_t Load32Be(const uint8_t *p)
{
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline void Store32Be(uint8_t *p, uint32_t v)
{
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

inline void Store64Be(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; --i)
        p[7 - i] = static_cast<uint8_t>(v >> (i * 8));
}

inline uint16_t Load16Be(const uint8_t *p)
{
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) |
                                 static_cast<uint16_t>(p[1]));
}

inline void Store16Be(uint8_t *p, uint16_t v)
{
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}

bool CheckHeader(const uint8_t *data, size_t size, size_t expected_size,
                 uint8_t type, uint8_t version)
{
    return data != nullptr &&
           size == expected_size &&
           std::memcmp(data, kMagic, sizeof(kMagic)) == 0 &&
           data[4] == version &&
           data[5] == type;
}

void AppendBytes(std::vector<uint8_t> &out, const void *data, size_t size)
{
    const auto *p = static_cast<const uint8_t*>(data);
    out.insert(out.end(), p, p + size);
}

}

TunnelKeys::TunnelKeys()
{
    Clear();
}

TunnelKeys::~TunnelKeys()
{
    Clear();
}

void TunnelKeys::Clear()
{
    crypto::SecureZero(this, sizeof(*this));
}

bool IsValidClientId(const std::string &client_id)
{
    if (client_id.empty() || client_id.size() > kMaxClientIdSize)
        return false;

    for (unsigned char c : client_id) {
        if (c < 0x20 || c == 0x7f)
            return false;
    }
    return true;
}

bool EncodeConnectRequest(const ConnectRequest &request, std::vector<uint8_t> &payload)
{
    if (request.proto.empty() || request.proto.size() > kMaxConnectProtoSize ||
        request.channel_name.size() > kMaxChannelNameSize ||
        request.host.empty() || request.host.size() > kMaxConnectHostSize ||
        request.source.size() > kMaxConnectSourceSize ||
        request.port == 0)
        return false;

    payload.clear();
    payload.push_back(3);   //!< request version：3 增加 direction/reverse_id
    payload.push_back(static_cast<uint8_t>(request.proto.size()));
    payload.insert(payload.end(), request.proto.begin(), request.proto.end());
    payload.push_back(static_cast<uint8_t>(request.channel_name.size()));
    payload.insert(payload.end(), request.channel_name.begin(), request.channel_name.end());
    payload.push_back(static_cast<uint8_t>(request.host.size()));
    payload.insert(payload.end(), request.host.begin(), request.host.end());
    uint8_t port_bytes[2];
    Store16Be(port_bytes, request.port);
    payload.insert(payload.end(), port_bytes, port_bytes + 2);
    payload.push_back(static_cast<uint8_t>(request.source.size()));
    payload.insert(payload.end(), request.source.begin(), request.source.end());
    payload.push_back(request.direction);
    uint8_t id_bytes[4];
    Store32Be(id_bytes, request.reverse_id);
    payload.insert(payload.end(), id_bytes, id_bytes + 4);
    return true;
}

bool DecodeConnectRequest(const uint8_t *data, size_t size, ConnectRequest &request)
{
    if (data == nullptr || size < 1)
        return false;

    const uint8_t version = data[0];
    if (version < 1 || version > 3)
        return false;

    size_t offset = 1;

    auto read_string = [&](size_t max_size, std::string &out) -> bool {
        if (offset + 1 > size)
            return false;
        const size_t len = data[offset++];
        if (len > max_size || offset + len > size)
            return false;
        out.assign(reinterpret_cast<const char*>(data + offset), len);
        offset += len;
        return true;
    };

    std::string proto;
    std::string channel;
    std::string host;
    if (!read_string(kMaxConnectProtoSize, proto) ||
        !read_string(kMaxChannelNameSize, channel) ||
        !read_string(kMaxConnectHostSize, host))
        return false;

    if (proto.empty() || host.empty() || offset + 2 > size)
        return false;

    const uint16_t port = Load16Be(data + offset);
    offset += 2;

    std::string source;
    if (version >= 2) {
        if (!read_string(kMaxConnectSourceSize, source))
            return false;
    }

    uint8_t direction = kConnectDirectionForward;
    uint32_t reverse_id = 0;
    if (version >= 3) {
        if (offset + 5 > size)
            return false;
        direction = data[offset++];
        reverse_id = Load32Be(data + offset);
        offset += 4;
        if (direction != kConnectDirectionForward &&
            direction != kConnectDirectionReverse)
            return false;
    }

    if (port == 0 || offset != size)
        return false;

    request.proto = proto;
    request.channel_name = channel;
    request.host = host;
    request.port = port;
    request.source = source;
    request.direction = direction;
    request.reverse_id = reverse_id;
    return true;
}

bool EncodeReverseRegister(const ReverseRegister &request, std::vector<uint8_t> &payload)
{
    if (request.channel_name.empty() || request.channel_name.size() > kMaxChannelNameSize ||
        request.proto.empty() || request.proto.size() > kMaxConnectProtoSize ||
        request.bind_host.empty() || request.bind_host.size() > kMaxConnectHostSize ||
        request.bind_port == 0)
        return false;

    payload.clear();
    payload.push_back(1);
    payload.push_back(static_cast<uint8_t>(request.channel_name.size()));
    payload.insert(payload.end(), request.channel_name.begin(), request.channel_name.end());
    payload.push_back(static_cast<uint8_t>(request.proto.size()));
    payload.insert(payload.end(), request.proto.begin(), request.proto.end());
    payload.push_back(static_cast<uint8_t>(request.bind_host.size()));
    payload.insert(payload.end(), request.bind_host.begin(), request.bind_host.end());
    uint8_t port_bytes[2];
    Store16Be(port_bytes, request.bind_port);
    payload.insert(payload.end(), port_bytes, port_bytes + 2);
    return true;
}

bool DecodeReverseRegister(const uint8_t *data, size_t size, ReverseRegister &request)
{
    if (data == nullptr || size < 1 || data[0] != 1)
        return false;

    size_t offset = 1;
    auto read_string = [&](size_t max_size, std::string &out) -> bool {
        if (offset + 1 > size)
            return false;
        const size_t len = data[offset++];
        if (len > max_size || offset + len > size)
            return false;
        out.assign(reinterpret_cast<const char*>(data + offset), len);
        offset += len;
        return true;
    };

    std::string channel;
    std::string proto;
    std::string host;
    if (!read_string(kMaxChannelNameSize, channel) ||
        !read_string(kMaxConnectProtoSize, proto) ||
        !read_string(kMaxConnectHostSize, host))
        return false;
    if (channel.empty() || proto.empty() || host.empty() || offset + 2 > size)
        return false;

    const uint16_t port = Load16Be(data + offset);
    offset += 2;
    if (port == 0 || offset != size)
        return false;

    request.channel_name = channel;
    request.proto = proto;
    request.bind_host = host;
    request.bind_port = port;
    return true;
}

bool EncodeReverseOpen(const ReverseOpen &request, std::vector<uint8_t> &payload)
{
    if (request.reverse_id == 0 ||
        request.channel_name.empty() || request.channel_name.size() > kMaxChannelNameSize)
        return false;

    payload.clear();
    payload.push_back(1);
    uint8_t id_bytes[4];
    Store32Be(id_bytes, request.reverse_id);
    payload.insert(payload.end(), id_bytes, id_bytes + 4);
    payload.push_back(static_cast<uint8_t>(request.channel_name.size()));
    payload.insert(payload.end(), request.channel_name.begin(), request.channel_name.end());
    return true;
}

bool DecodeReverseOpen(const uint8_t *data, size_t size, ReverseOpen &request)
{
    if (data == nullptr || size < 6 || data[0] != 1)
        return false;

    const uint32_t id = Load32Be(data + 1);
    const size_t len = data[5];
    if (id == 0 || len == 0 || len > kMaxChannelNameSize || size != 6 + len)
        return false;

    request.reverse_id = id;
    request.channel_name.assign(reinterpret_cast<const char*>(data + 6), len);
    return true;
}

bool EncodeReverseBindResult(const ReverseBindResult &result, std::vector<uint8_t> &payload)
{
    if (result.channel_name.empty() || result.channel_name.size() > kMaxChannelNameSize ||
        result.error.size() > kMaxReverseErrorSize)
        return false;

    payload.clear();
    payload.push_back(1);
    payload.push_back(static_cast<uint8_t>(result.channel_name.size()));
    payload.insert(payload.end(), result.channel_name.begin(), result.channel_name.end());
    payload.push_back(result.success ? 1 : 0);
    payload.push_back(static_cast<uint8_t>(result.error.size()));
    payload.insert(payload.end(), result.error.begin(), result.error.end());
    return true;
}

bool DecodeReverseBindResult(const uint8_t *data, size_t size, ReverseBindResult &result)
{
    if (data == nullptr || size < 4 || data[0] != 1)
        return false;

    size_t offset = 1;
    const size_t channel_len = data[offset++];
    if (channel_len == 0 || channel_len > kMaxChannelNameSize ||
        offset + channel_len + 2 > size)
        return false;
    std::string channel(reinterpret_cast<const char*>(data + offset), channel_len);
    offset += channel_len;
    const bool success = data[offset++] != 0;
    const size_t error_len = data[offset++];
    if (error_len > kMaxReverseErrorSize || offset + error_len != size)
        return false;

    result.channel_name = channel;
    result.success = success;
    result.error.assign(reinterpret_cast<const char*>(data + offset), error_len);
    return true;
}

bool EncodeClientBindConfig(const std::vector<ClientBindEndpoint> &endpoints,
                            std::vector<uint8_t> &payload)
{
    if (endpoints.empty() || endpoints.size() > kMaxClientBindEndpoints)
        return false;

    for (const auto &endpoint : endpoints) {
        if (endpoint.host.empty() || endpoint.host.size() > 255 ||
            endpoint.port == 0)
            return false;
    }

    payload.clear();
    payload.push_back(1);   //!< config version
    payload.push_back(static_cast<uint8_t>(endpoints.size()));

    for (const auto &endpoint : endpoints) {
        payload.push_back(static_cast<uint8_t>(endpoint.host.size()));
        payload.insert(payload.end(), endpoint.host.begin(), endpoint.host.end());
        uint8_t port_bytes[2];
        Store16Be(port_bytes, endpoint.port);
        payload.insert(payload.end(), port_bytes, port_bytes + 2);
    }
    return true;
}

bool DecodeClientBindConfig(const uint8_t *data, size_t size,
                            std::vector<ClientBindEndpoint> &endpoints)
{
    endpoints.clear();
    if (data == nullptr || size < 2 || data[0] != 1)
        return false;

    const size_t count = data[1];
    if (count == 0 || count > kMaxClientBindEndpoints)
        return false;

    size_t offset = 2;
    for (size_t i = 0; i < count; ++i) {
        if (offset + 1 > size)
            return false;

        const size_t host_size = data[offset++];
        if (host_size == 0 || offset + host_size + 2 > size)
            return false;

        ClientBindEndpoint endpoint;
        endpoint.host.assign(reinterpret_cast<const char*>(data + offset), host_size);
        offset += host_size;
        endpoint.port = Load16Be(data + offset);
        offset += 2;

        if (endpoint.port == 0)
            return false;

        endpoints.push_back(endpoint);
    }

    return offset == size;
}

TunnelHandshake::TunnelHandshake()
{
    Reset();
}

TunnelHandshake::TunnelHandshake(const std::string &passphrase,
                                 const std::string &client_id, uint8_t flags)
{
    Reset();
    Init(passphrase, client_id, flags);
}

TunnelHandshake::~TunnelHandshake()
{
    Reset();
}

void TunnelHandshake::Reset()
{
    valid_ = false;
    version_ = 0;
    flags_ = kClientFlagData;
    client_id_.clear();
    crypto::SecureZero(master_key_, sizeof(master_key_));
    crypto::SecureZero(handshake_key_, sizeof(handshake_key_));
    std::memset(client_nonce_, 0, sizeof(client_nonce_));
    std::memset(server_nonce_, 0, sizeof(server_nonce_));
    client_nonce_set_ = false;
    server_nonce_set_ = false;
}

bool TunnelHandshake::Init(const std::string &passphrase,
                           const std::string &client_id, uint8_t flags)
{
    Reset();

    if (passphrase.empty())
        return false;

    if ((flags & ~kClientFlagMask) != 0)
        return false;

    if ((flags & kClientFlagControl) != 0 && (flags & kClientFlagPresence) != 0)
        return false;

    if (client_id.empty()) {
        if (flags != kClientFlagData)
            return false;
        version_ = kProtocolVersionV1;
    } else {
        if (!IsValidClientId(client_id))
            return false;
        version_ = kProtocolVersionV2;
        client_id_ = client_id;
        flags_ = flags;
    }

    crypto::DeriveKeyFromPassphrase(passphrase, master_key_);
    const char *label = (version_ == kProtocolVersionV2)
                            ? kHandshakeKeyLabelV2 : kHandshakeKeyLabelV1;
    crypto::HmacSha256(master_key_, sizeof(master_key_),
                       label, std::strlen(label), handshake_key_);
    valid_ = true;
    return true;
}

TunnelHandshake::HelloInfoResult TunnelHandshake::GetClientHelloInfo(
    const uint8_t *data, size_t size, uint8_t &version, uint8_t &flags,
    size_t &packet_size, std::string &client_id)
{
    if (data == nullptr || size < 6)
        return HelloInfoResult::kNeedMore;

    if (std::memcmp(data, kMagic, sizeof(kMagic)) != 0 ||
        data[5] != kMsgClientHello)
        return HelloInfoResult::kError;

    version = data[4];
    flags = kClientFlagData;
    client_id.clear();

    if (version == kProtocolVersionV1) {
        packet_size = kClientHelloV1Size;
        return size < packet_size ? HelloInfoResult::kNeedMore
                                  : HelloInfoResult::kOk;
    }

    if (version == kProtocolVersionV2) {
        if (size < 8)
            return HelloInfoResult::kNeedMore;

        flags = data[6];
        if ((flags & ~kClientFlagMask) != 0)
            return HelloInfoResult::kError;

        const size_t id_size = data[7];
        if (id_size == 0 || id_size > kMaxClientIdSize)
            return HelloInfoResult::kError;

        packet_size = kClientHelloV2BaseSize + id_size;
        if (size < packet_size)
            return HelloInfoResult::kNeedMore;

        client_id.assign(reinterpret_cast<const char*>(data + kClientHelloV2BaseSize),
                         id_size);
        if (!IsValidClientId(client_id))
            return HelloInfoResult::kError;

        return HelloInfoResult::kOk;
    }

    return HelloInfoResult::kError;
}

bool TunnelHandshake::BuildProof(const char *label, uint8_t out[kHandshakeProofSize]) const
{
    if (!client_nonce_set_ || !server_nonce_set_)
        return false;

    const bool is_v2 = (version_ == kProtocolVersionV2);
    std::vector<uint8_t> data;
    const size_t label_size = std::strlen(label);
    data.reserve(label_size + 2 + client_id_.size() +
                 sizeof(client_nonce_) + sizeof(server_nonce_));
    AppendBytes(data, label, label_size);
    if (is_v2) {
        data.push_back(flags_);
        data.push_back(static_cast<uint8_t>(client_id_.size()));
        AppendBytes(data, client_id_.data(), client_id_.size());
    }
    AppendBytes(data, client_nonce_, sizeof(client_nonce_));
    AppendBytes(data, server_nonce_, sizeof(server_nonce_));

    crypto::HmacSha256(handshake_key_, sizeof(handshake_key_),
                       data.data(), data.size(), out);
    return true;
}

bool TunnelHandshake::VerifyProof(const char *label, const uint8_t *proof) const
{
    uint8_t expected[kHandshakeProofSize];
    if (!BuildProof(label, expected))
        return false;

    const bool ok = crypto::ConstantTimeEqual(expected, proof, sizeof(expected));
    crypto::SecureZero(expected, sizeof(expected));
    return ok;
}

bool TunnelHandshake::BuildClientHello(std::vector<uint8_t> &out)
{
    if (!valid_ || client_nonce_set_)
        return false;

    if (!crypto::RandomBytes(client_nonce_, sizeof(client_nonce_)))
        return false;
    client_nonce_set_ = true;

    out.clear();
    out.insert(out.end(), kMagic, kMagic + sizeof(kMagic));
    out.push_back(version_);
    out.push_back(kMsgClientHello);

    if (version_ == kProtocolVersionV1) {
        out.insert(out.end(), client_nonce_, client_nonce_ + sizeof(client_nonce_));
    } else if (version_ == kProtocolVersionV2) {
        out.push_back(flags_);
        out.push_back(static_cast<uint8_t>(client_id_.size()));
        out.insert(out.end(), client_nonce_, client_nonce_ + sizeof(client_nonce_));
        out.insert(out.end(), client_id_.begin(), client_id_.end());
    } else {
        return false;
    }

    return true;
}

bool TunnelHandshake::ParseClientHello(const uint8_t *data, size_t size)
{
    if (!valid_ || client_nonce_set_ || data == nullptr)
        return false;

    if (version_ == kProtocolVersionV1) {
        if (!CheckHeader(data, size, kClientHelloV1Size,
                         kMsgClientHello, kProtocolVersionV1))
            return false;

        std::memcpy(client_nonce_, data + 6, sizeof(client_nonce_));
        client_nonce_set_ = true;
        return true;
    }

    if (version_ == kProtocolVersionV2) {
        const size_t expected_size = kClientHelloV2BaseSize + client_id_.size();
        if (size != expected_size ||
            std::memcmp(data, kMagic, sizeof(kMagic)) != 0 ||
            data[4] != kProtocolVersionV2 ||
            data[5] != kMsgClientHello ||
            data[6] != flags_ ||
            data[7] != client_id_.size() ||
            std::memcmp(data + kClientHelloV2BaseSize,
                        client_id_.data(), client_id_.size()) != 0)
            return false;

        std::memcpy(client_nonce_, data + 8, sizeof(client_nonce_));
        client_nonce_set_ = true;
        return true;
    }

    return false;
}

bool TunnelHandshake::BuildServerHello(std::vector<uint8_t> &out)
{
    if (!valid_ || !client_nonce_set_ || server_nonce_set_)
        return false;

    if (!crypto::RandomBytes(server_nonce_, sizeof(server_nonce_)))
        return false;
    server_nonce_set_ = true;

    uint8_t proof[kHandshakeProofSize];
    const char *label = (version_ == kProtocolVersionV2)
                            ? kServerProofLabelV2 : kServerProofLabelV1;
    if (!BuildProof(label, proof))
        return false;

    out.clear();
    out.reserve(kServerHelloSize);
    out.insert(out.end(), kMagic, kMagic + sizeof(kMagic));
    out.push_back(version_);
    out.push_back(kMsgServerHello);
    out.insert(out.end(), server_nonce_, server_nonce_ + sizeof(server_nonce_));
    out.insert(out.end(), proof, proof + sizeof(proof));

    crypto::SecureZero(proof, sizeof(proof));
    return true;
}

bool TunnelHandshake::ParseServerHello(const uint8_t *data, size_t size)
{
    if (!valid_ || !client_nonce_set_ || server_nonce_set_)
        return false;

    if (!CheckHeader(data, size, kServerHelloSize, kMsgServerHello, version_))
        return false;

    std::memcpy(server_nonce_, data + 6, sizeof(server_nonce_));
    server_nonce_set_ = true;

    const char *label = (version_ == kProtocolVersionV2)
                            ? kServerProofLabelV2 : kServerProofLabelV1;
    if (!VerifyProof(label, data + 6 + sizeof(server_nonce_))) {
        server_nonce_set_ = false;
        crypto::SecureZero(server_nonce_, sizeof(server_nonce_));
        return false;
    }

    return true;
}

bool TunnelHandshake::BuildClientFinished(std::vector<uint8_t> &out)
{
    if (!valid_ || !client_nonce_set_ || !server_nonce_set_)
        return false;

    uint8_t proof[kHandshakeProofSize];
    const char *label = (version_ == kProtocolVersionV2)
                            ? kClientProofLabelV2 : kClientProofLabelV1;
    if (!BuildProof(label, proof))
        return false;

    out.clear();
    out.reserve(kClientFinishedSize);
    out.insert(out.end(), kMagic, kMagic + sizeof(kMagic));
    out.push_back(version_);
    out.push_back(kMsgClientFinished);
    out.insert(out.end(), proof, proof + sizeof(proof));

    crypto::SecureZero(proof, sizeof(proof));
    return true;
}

bool TunnelHandshake::ParseClientFinished(const uint8_t *data, size_t size)
{
    if (!valid_ || !client_nonce_set_ || !server_nonce_set_)
        return false;

    if (!CheckHeader(data, size, kClientFinishedSize,
                     kMsgClientFinished, version_))
        return false;

    const char *label = (version_ == kProtocolVersionV2)
                            ? kClientProofLabelV2 : kClientProofLabelV1;
    return VerifyProof(label, data + 6);
}

bool TunnelHandshake::DeriveKeys(TunnelKeys &keys) const
{
    if (!valid_ || !client_nonce_set_ || !server_nonce_set_)
        return false;

    uint8_t salt[sizeof(client_nonce_) + sizeof(server_nonce_)];
    std::memcpy(salt, client_nonce_, sizeof(client_nonce_));
    std::memcpy(salt + sizeof(client_nonce_), server_nonce_, sizeof(server_nonce_));

    uint8_t c2s[32 + 12];
    uint8_t s2c[32 + 12];

    const bool is_v2 = (version_ == kProtocolVersionV2);
    const char *c2s_info = is_v2 ? kC2sInfoV2 : kC2sInfoV1;
    const char *s2c_info = is_v2 ? kS2cInfoV2 : kS2cInfoV1;

    const bool ok =
        crypto::HkdfSha256(salt, sizeof(salt), master_key_, sizeof(master_key_),
                           c2s_info, std::strlen(c2s_info), c2s, sizeof(c2s)) &&
        crypto::HkdfSha256(salt, sizeof(salt), master_key_, sizeof(master_key_),
                           s2c_info, std::strlen(s2c_info), s2c, sizeof(s2c));

    if (ok) {
        std::memcpy(keys.client_to_server_key, c2s, 32);
        std::memcpy(keys.client_to_server_nonce, c2s + 32, 12);
        std::memcpy(keys.server_to_client_key, s2c, 32);
        std::memcpy(keys.server_to_client_nonce, s2c + 32, 12);
    }

    crypto::SecureZero(salt, sizeof(salt));
    crypto::SecureZero(c2s, sizeof(c2s));
    crypto::SecureZero(s2c, sizeof(s2c));
    return ok;
}

void Record::Clear()
{
    type = 0;
    payload.clear();
}

TunnelCipher::TunnelCipher()
{
    std::memset(key_, 0, sizeof(key_));
    std::memset(nonce_prefix_, 0, sizeof(nonce_prefix_));
}

TunnelCipher::~TunnelCipher()
{
    crypto::SecureZero(key_, sizeof(key_));
    crypto::SecureZero(nonce_prefix_, sizeof(nonce_prefix_));
}

bool TunnelCipher::Init(const uint8_t key[32], const uint8_t nonce_prefix[12])
{
    if (key == nullptr || nonce_prefix == nullptr)
        return false;

    std::memcpy(key_, key, sizeof(key_));
    std::memcpy(nonce_prefix_, nonce_prefix, sizeof(nonce_prefix_));
    sequence_ = 0;
    initialized_ = true;
    failed_ = false;
    return true;
}

void TunnelCipher::BuildNonce(uint8_t nonce[12]) const
{
    std::memcpy(nonce, nonce_prefix_, 12);
    for (int i = 0; i < 8; ++i)
        nonce[11 - i] ^= static_cast<uint8_t>(sequence_ >> (i * 8));
}

bool TunnelCipher::Seal(uint8_t type, const void *payload, size_t payload_size,
                        std::vector<uint8_t> &wire)
{
    if (!initialized_ || failed_ || payload_size > kMaxRecordPayload ||
        (payload == nullptr && payload_size != 0)) {
        failed_ = true;
        return false;
    }

    const size_t cipher_size = 1 + payload_size + kRecordTagSize;
    const size_t wire_size = kRecordHeaderSize + cipher_size;
    wire.resize(wire_size);
    Store32Be(wire.data(), static_cast<uint32_t>(cipher_size));

    uint8_t aad[12];
    std::memcpy(aad, wire.data(), kRecordHeaderSize);
    Store64Be(aad + kRecordHeaderSize, sequence_);

    std::vector<uint8_t> plain(1 + payload_size);
    plain[0] = type;
    if (payload_size > 0)
        std::memcpy(plain.data() + 1, payload, payload_size);

    uint8_t nonce[12];
    BuildNonce(nonce);

    const bool ok = crypto::ChaCha20Poly1305Encrypt(
        key_, nonce, aad, sizeof(aad), plain.data(), plain.size(),
        wire.data() + kRecordHeaderSize,
        wire.data() + kRecordHeaderSize + 1 + payload_size);

    crypto::SecureZero(plain.data(), plain.size());
    crypto::SecureZero(nonce, sizeof(nonce));

    if (!ok) {
        wire.clear();
        failed_ = true;
        return false;
    }

    ++sequence_;
    return true;
}

bool TunnelCipher::Open(const uint8_t *wire, size_t wire_size, Record &record)
{
    if (!initialized_ || failed_) {
        failed_ = true;
        return false;
    }

    if (wire == nullptr || wire_size < kRecordHeaderSize + kRecordTagSize + 1) {
        failed_ = true;
        return false;
    }

    const uint32_t cipher_size = Load32Be(wire);
    if (cipher_size < kRecordTagSize + 1 ||
        cipher_size > kMaxRecordPlain + kRecordTagSize ||
        wire_size != kRecordHeaderSize + cipher_size) {
        failed_ = true;
        return false;
    }

    uint8_t aad[12];
    std::memcpy(aad, wire, kRecordHeaderSize);
    Store64Be(aad + kRecordHeaderSize, sequence_);

    uint8_t nonce[12];
    BuildNonce(nonce);

    const uint8_t *cipher = wire + kRecordHeaderSize;
    const uint8_t *tag = cipher + cipher_size - kRecordTagSize;
    const size_t plain_size = cipher_size - kRecordTagSize;

    std::vector<uint8_t> plain(plain_size);
    const bool ok = crypto::ChaCha20Poly1305Decrypt(
        key_, nonce, aad, sizeof(aad), cipher, plain_size, tag, plain.data());

    crypto::SecureZero(nonce, sizeof(nonce));

    if (!ok) {
        crypto::SecureZero(plain.data(), plain.size());
        failed_ = true;
        return false;
    }

    record.type = plain[0];
    record.payload.assign(plain.begin() + 1, plain.end());
    crypto::SecureZero(plain.data(), plain.size());
    ++sequence_;
    return true;
}

RecordDecoder::RecordDecoder(TunnelCipher &cipher)
  : cipher_(cipher)
{
}

bool RecordDecoder::Feed(const void *data, size_t size)
{
    if (error_ || (data == nullptr && size != 0))
        return false;

    if (size == 0)
        return true;

    if (BufferedSize() + size > kMaxBufferedBytes) {
        error_ = true;
        return false;
    }

    const auto *p = static_cast<const uint8_t*>(data);
    buffer_.insert(buffer_.end(), p, p + size);
    return true;
}

void RecordDecoder::Compact()
{
    if (offset_ == buffer_.size()) {
        buffer_.clear();
        offset_ = 0;
    } else if (offset_ > 0) {
        buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<ptrdiff_t>(offset_));
        offset_ = 0;
    }
}

RecordDecoder::Result RecordDecoder::Next(Record &record)
{
    if (error_)
        return Result::kError;

    const size_t available = BufferedSize();
    if (available < kRecordHeaderSize)
        return Result::kNeedMore;

    const uint8_t *head = buffer_.data() + offset_;
    const uint32_t cipher_size = Load32Be(head);
    if (cipher_size < kRecordTagSize + 1 ||
        cipher_size > kMaxRecordPlain + kRecordTagSize) {
        error_ = true;
        return Result::kError;
    }

    const size_t wire_size = kRecordHeaderSize + cipher_size;
    if (available < wire_size)
        return Result::kNeedMore;

    if (!cipher_.Open(head, wire_size, record)) {
        error_ = true;
        return Result::kError;
    }

    offset_ += wire_size;
    Compact();
    return Result::kRecord;
}

}