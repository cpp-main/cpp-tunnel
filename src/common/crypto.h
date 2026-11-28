#ifndef CPP_TUNNEL_COMMON_CRYPTO_H
#define CPP_TUNNEL_COMMON_CRYPTO_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cpp_tunnel {
namespace crypto {

constexpr size_t kSha256Size = 32;
constexpr size_t kPoly1305TagSize = 16;
constexpr size_t kChaCha20KeySize = 32;
constexpr size_t kChaCha20NonceSize = 12;

//! 安全随机数：Linux 使用 getrandom()/urandom，Windows 使用 BCryptGenRandom。
bool RandomBytes(void *data, size_t size);

//! 把一段内存清零，避免密钥残留在栈或堆中。
void SecureZero(void *data, size_t size);

//! 常数时间比较，避免通过比较耗时推测 MAC。
bool ConstantTimeEqual(const void *lhs, const void *rhs, size_t size);

class Sha256 {
  public:
    Sha256();
    void update(const void *data, size_t size);
    void final(uint8_t out[kSha256Size]);
    void reset();

  private:
    void transform(const uint8_t block[64]);

  private:
    uint32_t state_[8];
    uint64_t total_size_;
    uint8_t buffer_[64];
    size_t buffer_size_;
};

void Sha256Digest(const void *data, size_t size, uint8_t out[kSha256Size]);

void HmacSha256(const void *key, size_t key_size,
                const void *data, size_t data_size,
                uint8_t out[kSha256Size]);

//! HKDF-SHA256，RFC 5869。
bool HkdfSha256(const void *salt, size_t salt_size,
                const void *ikm, size_t ikm_size,
                const void *info, size_t info_size,
                void *out, size_t out_size);

//! ChaCha20-Poly1305 AEAD，RFC 8439。
bool ChaCha20Poly1305Encrypt(const uint8_t key[kChaCha20KeySize],
                             const uint8_t nonce[kChaCha20NonceSize],
                             const void *aad, size_t aad_size,
                             const void *plain_text, size_t plain_size,
                             void *cipher_text, uint8_t tag[kPoly1305TagSize]);

bool ChaCha20Poly1305Decrypt(const uint8_t key[kChaCha20KeySize],
                             const uint8_t nonce[kChaCha20NonceSize],
                             const void *aad, size_t aad_size,
                             const void *cipher_text, size_t cipher_size,
                             const uint8_t tag[kPoly1305TagSize],
                             void *plain_text);

//! 从口令派生固定长度密钥。PSK 先用 SHA-256 压缩，便于用户配置任意长度字符串。
void DeriveKeyFromPassphrase(const std::string &passphrase,
                             uint8_t out[kChaCha20KeySize]);

}
}

#endif //CPP_TUNNEL_COMMON_CRYPTO_H