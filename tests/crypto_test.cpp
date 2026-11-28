#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "../src/common/crypto.h"
#include "../src/common/protocol.h"

using namespace cpp_tunnel;
using namespace cpp_tunnel::crypto;

namespace {

int g_failed = 0;

void Check(bool ok, const char *name)
{
    if (ok) {
        std::printf("PASS  %s\n", name);
    } else {
        std::printf("FAIL  %s\n", name);
        ++g_failed;
    }
}

std::vector<uint8_t> FromHex(const char *hex)
{
    std::vector<uint8_t> out;
    size_t len = std::strlen(hex);
    for (size_t i = 0; i + 1 < len; i += 2) {
        unsigned int value = 0;
        std::sscanf(hex + i, "%2x", &value);
        out.push_back(static_cast<uint8_t>(value));
    }
    return out;
}

std::string ToHex(const uint8_t *data, size_t size)
{
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (size_t i = 0; i < size; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0f]);
    }
    return out;
}

void TestSha256()
{
    uint8_t digest[32];
    Sha256Digest("abc", 3, digest);
    Check(ToHex(digest, sizeof(digest)) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "SHA-256 abc");
}

void TestHmac()
{
    const std::string key = "Jefe";
    const std::string data = "what do ya want for nothing?";
    uint8_t mac[32];
    HmacSha256(key.data(), key.size(), data.data(), data.size(), mac);
    Check(ToHex(mac, sizeof(mac)) ==
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
          "HMAC-SHA256 RFC4231 case 2");
}

void TestHkdf()
{
    const auto ikm = FromHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    const auto salt = FromHex("000102030405060708090a0b0c");
    const auto info = FromHex("f0f1f2f3f4f5f6f7f8f9");
    uint8_t okm[42];
    Check(HkdfSha256(salt.data(), salt.size(), ikm.data(), ikm.size(),
                     info.data(), info.size(), okm, sizeof(okm)),
          "HKDF-SHA256 execute");
    Check(ToHex(okm, sizeof(okm)) ==
          "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
          "34007208d5b887185865",
          "HKDF-SHA256 RFC5869 case 1");
}

void TestChaCha20Poly1305()
{
    const auto key = FromHex("808182838485868788898a8b8c8d8e8f"
                             "909192939495969798999a9b9c9d9e9f");
    const auto nonce = FromHex("070000004041424344454647");
    const auto aad = FromHex("50515253c0c1c2c3c4c5c6c7");
    const std::string plain =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one "
        "tip for the future, sunscreen would be it.";

    std::vector<uint8_t> cipher(plain.size());
    uint8_t tag[16];
    Check(key.size() == 32 && nonce.size() == 12 && aad.size() == 12,
          "RFC8439 vector sizes");
    Check(ChaCha20Poly1305Encrypt(key.data(), nonce.data(), aad.data(), aad.size(),
                                  plain.data(), plain.size(), cipher.data(), tag),
          "ChaCha20-Poly1305 encrypt execute");
    Check(ToHex(cipher.data(), cipher.size()) ==
          "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
          "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
          "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
          "3ff4def08e4b7a9de576d26586cec64b6116",
          "ChaCha20-Poly1305 RFC8439 ciphertext");
    Check(ToHex(tag, sizeof(tag)) == "1ae10b594f09e26a7e902ecbd0600691",
          "ChaCha20-Poly1305 RFC8439 tag");

    std::vector<uint8_t> decrypted(plain.size());
    Check(ChaCha20Poly1305Decrypt(key.data(), nonce.data(), aad.data(), aad.size(),
                                  cipher.data(), cipher.size(), tag, decrypted.data()),
          "ChaCha20-Poly1305 decrypt execute");
    Check(std::memcmp(decrypted.data(), plain.data(), plain.size()) == 0,
          "ChaCha20-Poly1305 plaintext roundtrip");

    tag[0] ^= 0x01;
    Check(!ChaCha20Poly1305Decrypt(key.data(), nonce.data(), aad.data(), aad.size(),
                                   cipher.data(), cipher.size(), tag, decrypted.data()),
          "ChaCha20-Poly1305 rejects tampered tag");
}

void TestHandshakeAndRecords()
{
    const std::string psk = "unit-test-preshared-key-0123456789";

    TunnelHandshake client(psk);
    TunnelHandshake server(psk);
    TunnelHandshake wrong_server("wrong-key");

    std::vector<uint8_t> hello;
    Check(client.BuildClientHello(hello), "client builds hello");
    Check(server.ParseClientHello(hello.data(), hello.size()), "server parses hello");

    std::vector<uint8_t> server_hello;
    Check(server.BuildServerHello(server_hello), "server builds hello");
    Check(client.ParseServerHello(server_hello.data(), server_hello.size()),
          "client verifies server hello");

    std::vector<uint8_t> finished;
    Check(client.BuildClientFinished(finished), "client builds finished");
    Check(server.ParseClientFinished(finished.data(), finished.size()),
          "server verifies client finished");

    TunnelKeys client_keys;
    TunnelKeys server_keys;
    Check(client.DeriveKeys(client_keys), "client derives keys");
    Check(server.DeriveKeys(server_keys), "server derives keys");
    Check(std::memcmp(client_keys.client_to_server_key,
                      server_keys.client_to_server_key, 32) == 0 &&
          std::memcmp(client_keys.server_to_client_key,
                      server_keys.server_to_client_key, 32) == 0,
          "both sides derive same keys");

    TunnelCipher client_enc, client_dec, server_enc, server_dec;
    Check(client_enc.Init(client_keys.client_to_server_key,
                          client_keys.client_to_server_nonce), "init c2s enc");
    Check(server_dec.Init(server_keys.client_to_server_key,
                          server_keys.client_to_server_nonce), "init c2s dec");
    Check(server_enc.Init(server_keys.server_to_client_key,
                          server_keys.server_to_client_nonce), "init s2c enc");
    Check(client_dec.Init(client_keys.server_to_client_key,
                          client_keys.server_to_client_nonce), "init s2c dec");

    RecordDecoder decoder(server_dec);
    for (int i = 0; i < 32; ++i) {
        std::vector<uint8_t> wire;
        std::string payload = "record-" + std::to_string(i);
        Check(client_enc.Seal(kRecordData, payload.data(), payload.size(), wire),
              "seal record");
        Check(decoder.Feed(wire.data(), wire.size()), "feed record");
        Record record;
        Check(decoder.Next(record) == RecordDecoder::Result::kRecord, "decode record");
        Check(record.type == kRecordData && record.payload ==
              std::vector<uint8_t>(payload.begin(), payload.end()), "record content");
    }

    TunnelHandshake replay_server(psk);
    Check(replay_server.ParseClientHello(hello.data(), hello.size()),
          "second server accepts hello");
    std::vector<uint8_t> other_server_hello;
    Check(replay_server.BuildServerHello(other_server_hello), "second server builds hello");
    Check(!client.ParseServerHello(other_server_hello.data(), other_server_hello.size()),
          "client rejects second server hello");

    TunnelHandshake &attacker = wrong_server;
    std::vector<uint8_t> attacker_hello;
    Check(attacker.BuildClientHello(attacker_hello), "attacker builds hello");
    TunnelHandshake real_server(psk);
    Check(real_server.ParseClientHello(attacker_hello.data(), attacker_hello.size()),
          "real server parses attacker hello");
    std::vector<uint8_t> real_hello;
    Check(real_server.BuildServerHello(real_hello), "real server builds hello");
    Check(!attacker.ParseServerHello(real_hello.data(), real_hello.size()),
          "wrong PSK rejects server proof");
}

void TestV2HandshakeAndRecords()
{
    const std::string psk = "unit-test-preshared-key-0123456789";
    const std::string client_id = "laptop-01";

    TunnelHandshake client(psk, client_id);
    Check(client.IsValid() && client.Version() == kProtocolVersionV2,
          "v2 client initialized");

    std::vector<uint8_t> hello;
    Check(client.BuildClientHello(hello), "v2 client builds hello");
    Check(hello.size() == kClientHelloV2BaseSize + client_id.size(),
          "v2 hello size");
    Check(hello[4] == kProtocolVersionV2, "v2 hello version");

    uint8_t version = 0;
    uint8_t flags = 0;
    size_t packet_size = 0;
    std::string parsed_id;
    Check(TunnelHandshake::GetClientHelloInfo(
              hello.data(), 6, version, flags, packet_size, parsed_id) ==
          TunnelHandshake::HelloInfoResult::kNeedMore, "v2 hello info needs more");
    Check(TunnelHandshake::GetClientHelloInfo(
              hello.data(), hello.size(), version, flags, packet_size, parsed_id) ==
          TunnelHandshake::HelloInfoResult::kOk, "v2 hello info ok");
    Check(version == kProtocolVersionV2 && flags == kClientFlagData &&
          parsed_id == client_id && packet_size == hello.size(),
          "v2 hello info fields");

    TunnelHandshake server;
    Check(server.Init(psk, parsed_id, flags), "v2 server init by client id");
    Check(server.ParseClientHello(hello.data(), hello.size()),
          "v2 server parses hello");

    std::vector<uint8_t> server_hello;
    Check(server.BuildServerHello(server_hello), "v2 server builds hello");
    Check(server_hello[4] == kProtocolVersionV2, "v2 server hello version");
    Check(client.ParseServerHello(server_hello.data(), server_hello.size()),
          "v2 client verifies server hello");

    std::vector<uint8_t> finished;
    Check(client.BuildClientFinished(finished), "v2 client builds finished");
    Check(server.ParseClientFinished(finished.data(), finished.size()),
          "v2 server verifies client finished");

    TunnelKeys client_keys;
    TunnelKeys server_keys;
    Check(client.DeriveKeys(client_keys) && server.DeriveKeys(server_keys),
          "v2 derive keys");
    Check(std::memcmp(client_keys.client_to_server_key,
                      server_keys.client_to_server_key, 32) == 0,
          "v2 keys match");

    TunnelCipher enc, dec;
    Check(enc.Init(client_keys.client_to_server_key,
                   client_keys.client_to_server_nonce) &&
          dec.Init(server_keys.client_to_server_key,
                   server_keys.client_to_server_nonce), "v2 ciphers init");
    std::vector<uint8_t> wire;
    const std::string payload = "v2 record";
    Check(enc.Seal(kRecordData, payload.data(), payload.size(), wire), "v2 seal");
    Record record;
    Check(dec.Open(wire.data(), wire.size(), record) &&
          record.payload == std::vector<uint8_t>(payload.begin(), payload.end()),
          "v2 record roundtrip");

    TunnelHandshake wrong_id(psk, "phone");
    Check(!wrong_id.ParseClientHello(hello.data(), hello.size()),
          "v2 rejects mismatched client id in hello");

    TunnelHandshake v1_server(psk);
    Check(!v1_server.ParseClientHello(hello.data(), hello.size()),
          "v1 server rejects v2 hello");

    TunnelHandshake v1_client(psk);
    std::vector<uint8_t> v1_hello;
    Check(v1_client.BuildClientHello(v1_hello), "v1 hello builds");
    TunnelHandshake v2_server(psk, client_id);
    Check(!v2_server.ParseClientHello(v1_hello.data(), v1_hello.size()),
          "v2 server rejects v1 hello");

    uint8_t bad_version_hello[6] = {'C', 'P', 'T', 'N', 9, kMsgClientHello};
    Check(TunnelHandshake::GetClientHelloInfo(
              bad_version_hello, sizeof(bad_version_hello),
              version, flags, packet_size, parsed_id) ==
          TunnelHandshake::HelloInfoResult::kError, "unsupported version rejected");

    TunnelHandshake control_client(psk, client_id, kClientFlagControl);
    std::vector<uint8_t> control_hello;
    Check(control_client.BuildClientHello(control_hello), "control hello builds");
    Check(TunnelHandshake::GetClientHelloInfo(
              control_hello.data(), control_hello.size(),
              version, flags, packet_size, parsed_id) ==
          TunnelHandshake::HelloInfoResult::kOk &&
          flags == kClientFlagControl, "control hello flags");
    TunnelHandshake control_server;
    Check(control_server.Init(psk, parsed_id, flags) &&
          control_server.ParseClientHello(control_hello.data(), control_hello.size()) &&
          control_server.IsControl(), "control server accepts hello");
    TunnelHandshake data_server(psk, client_id, kClientFlagData);
    Check(!data_server.ParseClientHello(control_hello.data(), control_hello.size()),
          "data server rejects control hello");

    TunnelHandshake presence_client(psk, client_id, kClientFlagPresence);
    std::vector<uint8_t> presence_hello;
    Check(presence_client.BuildClientHello(presence_hello), "presence hello builds");
    Check(TunnelHandshake::GetClientHelloInfo(
              presence_hello.data(), presence_hello.size(),
              version, flags, packet_size, parsed_id) ==
          TunnelHandshake::HelloInfoResult::kOk &&
          flags == kClientFlagPresence, "presence hello flags");
    TunnelHandshake presence_server;
    Check(presence_server.Init(psk, parsed_id, flags) &&
          presence_server.ParseClientHello(presence_hello.data(),
                                           presence_hello.size()) &&
          presence_server.IsPresence(), "presence server accepts hello");
    TunnelHandshake invalid_flags;
    Check(!invalid_flags.Init(psk, client_id,
                              kClientFlagControl | kClientFlagPresence),
          "control+presence flags rejected");

    std::vector<ClientBindEndpoint> binds;
    binds.push_back(ClientBindEndpoint{"127.0.0.1", 1080});
    binds.push_back(ClientBindEndpoint{"127.0.0.1", 1081});
    std::vector<uint8_t> config_payload;
    Check(EncodeClientBindConfig(binds, config_payload),
          "encode bind config list");
    std::vector<ClientBindEndpoint> parsed_binds;
    Check(DecodeClientBindConfig(config_payload.data(), config_payload.size(),
                                 parsed_binds) &&
          parsed_binds.size() == 2 &&
          parsed_binds[0].host == "127.0.0.1" && parsed_binds[0].port == 1080 &&
          parsed_binds[1].host == "127.0.0.1" && parsed_binds[1].port == 1081,
          "decode bind config list");
    config_payload.push_back(0);
    Check(!DecodeClientBindConfig(config_payload.data(), config_payload.size(),
                                  parsed_binds),
          "reject malformed bind config");

    ConnectRequest connect;
    connect.channel_name = "socks5";
    connect.proto = "tcp";
    connect.host = "127.0.0.1";
    connect.port = 1080;
    connect.source = "127.0.0.1:54321";
    std::vector<uint8_t> connect_payload;
    Check(EncodeConnectRequest(connect, connect_payload), "encode connect tcp");
    ConnectRequest parsed_connect;
    Check(DecodeConnectRequest(connect_payload.data(), connect_payload.size(),
                               parsed_connect) &&
          parsed_connect.channel_name == "socks5" &&
          parsed_connect.proto == "tcp" &&
          parsed_connect.host == "127.0.0.1" &&
          parsed_connect.port == 1080 &&
          parsed_connect.source == "127.0.0.1:54321", "decode connect tcp");

    connect.proto = "udp";
    connect.host = "8.8.8.8";
    connect.port = 53;
    Check(EncodeConnectRequest(connect, connect_payload) &&
          DecodeConnectRequest(connect_payload.data(), connect_payload.size(),
                               parsed_connect) &&
          parsed_connect.proto == "udp" && parsed_connect.port == 53,
          "connect udp roundtrip");

    connect_payload.push_back(0);
    Check(!DecodeConnectRequest(connect_payload.data(), connect_payload.size(),
                                parsed_connect),
          "reject malformed connect request");

    connect.direction = kConnectDirectionReverse;
    connect.reverse_id = 0x12345678;
    connect.host = "127.0.0.1";
    connect.port = 8080;
    Check(EncodeConnectRequest(connect, connect_payload) &&
          DecodeConnectRequest(connect_payload.data(), connect_payload.size(),
                               parsed_connect) &&
          parsed_connect.direction == kConnectDirectionReverse &&
          parsed_connect.reverse_id == 0x12345678,
          "connect reverse roundtrip");

    ReverseRegister reg;
    reg.channel_name = "reverse-web";
    reg.proto = "tcp";
    reg.bind_host = "0.0.0.0";
    reg.bind_port = 18080;
    std::vector<uint8_t> reg_payload;
    Check(EncodeReverseRegister(reg, reg_payload), "encode reverse register");
    ReverseRegister parsed_reg;
    Check(DecodeReverseRegister(reg_payload.data(), reg_payload.size(), parsed_reg) &&
          parsed_reg.channel_name == "reverse-web" &&
          parsed_reg.bind_port == 18080, "decode reverse register");

    ReverseOpen open;
    open.reverse_id = 0x87654321;
    open.channel_name = "reverse-web";
    std::vector<uint8_t> open_payload;
    Check(EncodeReverseOpen(open, open_payload), "encode reverse open");
    ReverseOpen parsed_open;
    Check(DecodeReverseOpen(open_payload.data(), open_payload.size(), parsed_open) &&
          parsed_open.reverse_id == 0x87654321, "decode reverse open");

    ReverseBindResult bind_result;
    bind_result.channel_name = "reverse-web";
    bind_result.success = false;
    bind_result.error = "address in use";
    std::vector<uint8_t> result_payload;
    Check(EncodeReverseBindResult(bind_result, result_payload), "encode bind result");
    ReverseBindResult parsed_result;
    Check(DecodeReverseBindResult(result_payload.data(), result_payload.size(),
                                  parsed_result) &&
          !parsed_result.success && parsed_result.error == "address in use",
          "decode bind result");
}

}

int main()
{
    TestSha256();
    TestHmac();
    TestHkdf();
    TestChaCha20Poly1305();
    TestHandshakeAndRecords();
    TestV2HandshakeAndRecords();

    std::printf("\n%s (%d failure%s)\n", g_failed ? "FAILED" : "ALL PASSED",
                g_failed, g_failed == 1 ? "" : "s");
    return g_failed == 0 ? 0 : 1;
}