#include "crypto.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>

#ifdef _WIN32
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#  include <bcrypt.h>
#  ifdef _MSC_VER
#    pragma comment(lib, "bcrypt.lib")
#  endif
#else
#  include <fcntl.h>
#  include <sys/random.h>
#  include <unistd.h>
#endif

namespace cpp_tunnel {
namespace crypto {
namespace {

inline uint32_t Rotl32(uint32_t v, int count)
{
    return (v << count) | (v >> (32 - count));
}

inline uint32_t Load32(const uint8_t *p)
{
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint32_t Load32Be(const uint8_t *p)
{
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline void Store32(uint8_t *p, uint32_t v)
{
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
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
    for (int i = 7; i >= 0; --i) {
        p[7 - i] = static_cast<uint8_t>(v >> (i * 8));
    }
}

inline void Store64Le(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>(v >> (i * 8));
    }
}

void Sha256Transform(uint32_t state[8], const uint8_t block[64])
{
    static const uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
               (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
               (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
               static_cast<uint32_t>(block[i * 4 + 3]);
    }

    for (int i = 16; i < 64; ++i) {
        const uint32_t s0 = Rotl32(w[i - 15], 25) ^ Rotl32(w[i - 15], 14) ^ (w[i - 15] >> 3);
        const uint32_t s1 = Rotl32(w[i - 2], 15) ^ Rotl32(w[i - 2], 13) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; ++i) {
        const uint32_t s1 = Rotl32(e, 26) ^ Rotl32(e, 21) ^ Rotl32(e, 7);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint32_t temp1 = h + s1 + ch + k[i] + w[i];
        const uint32_t s0 = Rotl32(a, 30) ^ Rotl32(a, 19) ^ Rotl32(a, 10);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t temp2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

inline void ChaChaQuarterRound(uint32_t &a, uint32_t &b, uint32_t &c, uint32_t &d)
{
    a += b; d ^= a; d = Rotl32(d, 16);
    c += d; b ^= c; b = Rotl32(b, 12);
    a += b; d ^= a; d = Rotl32(d, 8);
    c += d; b ^= c; b = Rotl32(b, 7);
}

void ChaCha20Block(const uint8_t key[32], uint32_t counter,
                   const uint8_t nonce[12], uint8_t out[64])
{
    uint32_t x[16];
    x[0] = 0x61707865;
    x[1] = 0x3320646e;
    x[2] = 0x79622d32;
    x[3] = 0x6b206574;
    for (int i = 0; i < 8; ++i)
        x[4 + i] = Load32(key + i * 4);
    x[12] = counter;
    x[13] = Load32(nonce);
    x[14] = Load32(nonce + 4);
    x[15] = Load32(nonce + 8);

    uint32_t work[16];
    std::memcpy(work, x, sizeof(work));

    for (int i = 0; i < 10; ++i) {
        ChaChaQuarterRound(work[0], work[4], work[8], work[12]);
        ChaChaQuarterRound(work[1], work[5], work[9], work[13]);
        ChaChaQuarterRound(work[2], work[6], work[10], work[14]);
        ChaChaQuarterRound(work[3], work[7], work[11], work[15]);
        ChaChaQuarterRound(work[0], work[5], work[10], work[15]);
        ChaChaQuarterRound(work[1], work[6], work[11], work[12]);
        ChaChaQuarterRound(work[2], work[7], work[8], work[13]);
        ChaChaQuarterRound(work[3], work[4], work[9], work[14]);
    }

    for (int i = 0; i < 16; ++i)
        Store32(out + i * 4, work[i] + x[i]);
}

void ChaCha20Xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                 const uint8_t *input, uint8_t *output, size_t size)
{
    uint8_t block[64];
    size_t offset = 0;

    while (offset < size) {
        ChaCha20Block(key, counter, nonce, block);
        ++counter;

        const size_t remain = size - offset;
        const size_t block_size = remain < sizeof(block) ? remain : sizeof(block);
        for (size_t i = 0; i < block_size; ++i)
            output[offset + i] = input[offset + i] ^ block[i];

        offset += block_size;
    }
}

void Poly1305(const uint8_t *message, size_t size, const uint8_t key[32], uint8_t tag[16])
{
    const uint32_t r0 = Load32(key + 0) & 0x3ffffff;
    const uint32_t r1 = (Load32(key + 3) >> 2) & 0x3ffff03;
    const uint32_t r2 = (Load32(key + 6) >> 4) & 0x3ffc0ff;
    const uint32_t r3 = (Load32(key + 9) >> 6) & 0x3f03fff;
    const uint32_t r4 = (Load32(key + 12) >> 8) & 0x00fffff;
    const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;

    uint32_t h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;

    size_t offset = 0;
    while (offset < size) {
        uint8_t block[16] = {0};
        const size_t block_size = std::min<size_t>(16, size - offset);
        std::memcpy(block, message + offset, block_size);

        uint32_t hibit = 0;
        if (block_size == 16)
            hibit = 1u << 24;

        h0 += Load32(block + 0) & 0x3ffffff;
        h1 += (Load32(block + 3) >> 2) & 0x3ffffff;
        h2 += (Load32(block + 6) >> 4) & 0x3ffffff;
        h3 += (Load32(block + 9) >> 6) & 0x3ffffff;
        h4 += (Load32(block + 12) >> 8) | hibit;

        uint64_t d0 = static_cast<uint64_t>(h0) * r0 +
                      static_cast<uint64_t>(h1) * s4 +
                      static_cast<uint64_t>(h2) * s3 +
                      static_cast<uint64_t>(h3) * s2 +
                      static_cast<uint64_t>(h4) * s1;
        uint64_t d1 = static_cast<uint64_t>(h0) * r1 +
                      static_cast<uint64_t>(h1) * r0 +
                      static_cast<uint64_t>(h2) * s4 +
                      static_cast<uint64_t>(h3) * s3 +
                      static_cast<uint64_t>(h4) * s2;
        uint64_t d2 = static_cast<uint64_t>(h0) * r2 +
                      static_cast<uint64_t>(h1) * r1 +
                      static_cast<uint64_t>(h2) * r0 +
                      static_cast<uint64_t>(h3) * s4 +
                      static_cast<uint64_t>(h4) * s3;
        uint64_t d3 = static_cast<uint64_t>(h0) * r3 +
                      static_cast<uint64_t>(h1) * r2 +
                      static_cast<uint64_t>(h2) * r1 +
                      static_cast<uint64_t>(h3) * r0 +
                      static_cast<uint64_t>(h4) * s4;
        uint64_t d4 = static_cast<uint64_t>(h0) * r4 +
                      static_cast<uint64_t>(h1) * r3 +
                      static_cast<uint64_t>(h2) * r2 +
                      static_cast<uint64_t>(h3) * r1 +
                      static_cast<uint64_t>(h4) * r0;

        uint32_t carry = static_cast<uint32_t>(d0 >> 26);
        h0 = static_cast<uint32_t>(d0) & 0x3ffffff;
        d1 += carry;
        carry = static_cast<uint32_t>(d1 >> 26);
        h1 = static_cast<uint32_t>(d1) & 0x3ffffff;
        d2 += carry;
        carry = static_cast<uint32_t>(d2 >> 26);
        h2 = static_cast<uint32_t>(d2) & 0x3ffffff;
        d3 += carry;
        carry = static_cast<uint32_t>(d3 >> 26);
        h3 = static_cast<uint32_t>(d3) & 0x3ffffff;
        d4 += carry;
        carry = static_cast<uint32_t>(d4 >> 26);
        h4 = static_cast<uint32_t>(d4) & 0x3ffffff;
        h0 += carry * 5;
        carry = h0 >> 26;
        h0 &= 0x3ffffff;
        h1 += carry;

        offset += block_size;
    }

    uint32_t carry = h1 >> 26;
    h1 &= 0x3ffffff;
    h2 += carry;
    carry = h2 >> 26;
    h2 &= 0x3ffffff;
    h3 += carry;
    carry = h3 >> 26;
    h3 &= 0x3ffffff;
    h4 += carry;
    carry = h4 >> 26;
    h4 &= 0x3ffffff;
    h0 += carry * 5;
    carry = h0 >> 26;
    h0 &= 0x3ffffff;
    h1 += carry;

    uint32_t g0 = h0 + 5;
    carry = g0 >> 26;
    g0 &= 0x3ffffff;
    uint32_t g1 = h1 + carry;
    carry = g1 >> 26;
    g1 &= 0x3ffffff;
    uint32_t g2 = h2 + carry;
    carry = g2 >> 26;
    g2 &= 0x3ffffff;
    uint32_t g3 = h3 + carry;
    carry = g3 >> 26;
    g3 &= 0x3ffffff;
    uint32_t g4 = h4 + carry - (1u << 26);

    uint32_t mask = (g4 >> 31) - 1;
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    uint64_t f = static_cast<uint64_t>(h0 | (h1 << 26)) + Load32(key + 16);
    Store32(tag + 0, static_cast<uint32_t>(f));
    f = (f >> 32) + static_cast<uint64_t>(h1 >> 6 | h2 << 20) + Load32(key + 20);
    Store32(tag + 4, static_cast<uint32_t>(f));
    f = (f >> 32) + static_cast<uint64_t>(h2 >> 12 | h3 << 14) + Load32(key + 24);
    Store32(tag + 8, static_cast<uint32_t>(f));
    f = (f >> 32) + static_cast<uint64_t>(h3 >> 18 | h4 << 8) + Load32(key + 28);
    Store32(tag + 12, static_cast<uint32_t>(f));
}

void BuildMacData(const void *aad, size_t aad_size,
                  const void *cipher_text, size_t cipher_size,
                  std::vector<uint8_t> &mac_data)
{
    mac_data.clear();
    mac_data.reserve(aad_size + cipher_size + 32);

    const auto append_padded = [&mac_data](const void *data, size_t size) {
        const auto *p = static_cast<const uint8_t*>(data);
        mac_data.insert(mac_data.end(), p, p + size);
        if (size % 16 != 0) {
            const size_t pad = 16 - (size % 16);
            mac_data.insert(mac_data.end(), pad, 0);
        }
    };

    append_padded(aad, aad_size);
    append_padded(cipher_text, cipher_size);

    uint8_t lengths[16];
    Store64Le(lengths + 0, aad_size);
    Store64Le(lengths + 8, cipher_size);
    mac_data.insert(mac_data.end(), lengths, lengths + sizeof(lengths));
}

}

void SecureZero(void *data, size_t size)
{
    volatile uint8_t *p = static_cast<volatile uint8_t*>(data);
    while (size-- > 0)
        *p++ = 0;
}

bool ConstantTimeEqual(const void *lhs, const void *rhs, size_t size)
{
    const auto *a = static_cast<const uint8_t*>(lhs);
    const auto *b = static_cast<const uint8_t*>(rhs);
    uint8_t diff = 0;
    for (size_t i = 0; i < size; ++i)
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

bool RandomBytes(void *data, size_t size)
{
    if (data == nullptr && size != 0)
        return false;

#ifdef _WIN32
    auto *p = static_cast<unsigned char*>(data);
    while (size > 0) {
        const ULONG chunk = static_cast<ULONG>(std::min<size_t>(size, 0x40000000));
        const NTSTATUS status = BCryptGenRandom(
            nullptr, p, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (status < 0)
            return false;
        p += chunk;
        size -= chunk;
    }
    return true;
#else
    auto *p = static_cast<unsigned char*>(data);
    size_t remain = size;

    while (remain > 0) {
        const ssize_t ret = getrandom(p, remain, 0);
        if (ret > 0) {
            p += ret;
            remain -= static_cast<size_t>(ret);
            continue;
        }
        if (ret < 0 && errno == EINTR)
            continue;
        break;
    }

    if (remain == 0)
        return true;

    const int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0)
        return false;

    while (remain > 0) {
        const ssize_t ret = read(fd, p, remain);
        if (ret > 0) {
            p += ret;
            remain -= static_cast<size_t>(ret);
            continue;
        }
        if (ret < 0 && errno == EINTR)
            continue;
        close(fd);
        return false;
    }

    close(fd);
    return true;
#endif
}

Sha256::Sha256()
{
    reset();
}

void Sha256::reset()
{
    state_[0] = 0x6a09e667;
    state_[1] = 0xbb67ae85;
    state_[2] = 0x3c6ef372;
    state_[3] = 0xa54ff53a;
    state_[4] = 0x510e527f;
    state_[5] = 0x9b05688c;
    state_[6] = 0x1f83d9ab;
    state_[7] = 0x5be0cd19;
    total_size_ = 0;
    buffer_size_ = 0;
}

void Sha256::update(const void *data, size_t size)
{
    const auto *p = static_cast<const uint8_t*>(data);
    total_size_ += size;

    if (buffer_size_ > 0) {
        const size_t need = 64 - buffer_size_;
        const size_t n = std::min(need, size);
        std::memcpy(buffer_ + buffer_size_, p, n);
        buffer_size_ += n;
        p += n;
        size -= n;

        if (buffer_size_ == 64) {
            transform(buffer_);
            buffer_size_ = 0;
        }
    }

    while (size >= 64) {
        transform(p);
        p += 64;
        size -= 64;
    }

    if (size > 0) {
        std::memcpy(buffer_, p, size);
        buffer_size_ = size;
    }
}

void Sha256::final(uint8_t out[kSha256Size])
{
    const uint64_t bit_size = total_size_ * 8;
    const uint8_t padding = 0x80;
    update(&padding, 1);

    uint8_t zero = 0;
    while (buffer_size_ != 56)
        update(&zero, 1);

    uint8_t size_bytes[8];
    Store64Be(size_bytes, bit_size);
    update(size_bytes, sizeof(size_bytes));

    for (int i = 0; i < 8; ++i)
        Store32Be(out + i * 4, state_[i]);

    reset();
}

void Sha256::transform(const uint8_t block[64])
{
    Sha256Transform(state_, block);
}

void Sha256Digest(const void *data, size_t size, uint8_t out[kSha256Size])
{
    Sha256 sha;
    sha.update(data, size);
    sha.final(out);
}

void HmacSha256(const void *key, size_t key_size,
                const void *data, size_t data_size,
                uint8_t out[kSha256Size])
{
    uint8_t key_block[64] = {0};
    if (key_size > sizeof(key_block)) {
        Sha256 sha;
        sha.update(key, key_size);
        sha.final(key_block);
    } else if (key_size > 0) {
        std::memcpy(key_block, key, key_size);
    }

    uint8_t ipad[64];
    uint8_t opad[64];
    for (size_t i = 0; i < sizeof(ipad); ++i) {
        ipad[i] = static_cast<uint8_t>(key_block[i] ^ 0x36);
        opad[i] = static_cast<uint8_t>(key_block[i] ^ 0x5c);
    }

    uint8_t inner[kSha256Size];
    Sha256 sha;
    sha.update(ipad, sizeof(ipad));
    sha.update(data, data_size);
    sha.final(inner);

    sha.update(opad, sizeof(opad));
    sha.update(inner, sizeof(inner));
    sha.final(out);

    SecureZero(key_block, sizeof(key_block));
    SecureZero(ipad, sizeof(ipad));
    SecureZero(opad, sizeof(opad));
    SecureZero(inner, sizeof(inner));
}

bool HkdfSha256(const void *salt, size_t salt_size,
                const void *ikm, size_t ikm_size,
                const void *info, size_t info_size,
                void *out, size_t out_size)
{
    if (out_size > 255 * kSha256Size)
        return false;

    uint8_t prk[kSha256Size];
    HmacSha256(salt, salt_size, ikm, ikm_size, prk);

    auto *output = static_cast<uint8_t*>(out);
    uint8_t previous[kSha256Size] = {0};
    size_t previous_size = 0;
    size_t offset = 0;
    uint8_t counter = 1;

    while (offset < out_size) {
        std::vector<uint8_t> input;
        input.reserve(previous_size + info_size + 1);
        const auto *prev = static_cast<const uint8_t*>(previous);
        input.insert(input.end(), prev, prev + previous_size);
        if (info_size > 0) {
            const auto *info_bytes = static_cast<const uint8_t*>(info);
            input.insert(input.end(), info_bytes, info_bytes + info_size);
        }
        input.push_back(counter);

        HmacSha256(prk, sizeof(prk), input.data(), input.size(), previous);
        SecureZero(input.data(), input.size());
        previous_size = sizeof(previous);

        const size_t n = std::min(sizeof(previous), out_size - offset);
        std::memcpy(output + offset, previous, n);
        offset += n;
        ++counter;
    }

    SecureZero(prk, sizeof(prk));
    SecureZero(previous, sizeof(previous));
    return true;
}

bool ChaCha20Poly1305Encrypt(const uint8_t key[kChaCha20KeySize],
                             const uint8_t nonce[kChaCha20NonceSize],
                             const void *aad, size_t aad_size,
                             const void *plain_text, size_t plain_size,
                             void *cipher_text, uint8_t tag[kPoly1305TagSize])
{
    uint8_t poly_key[64];
    ChaCha20Block(key, 0, nonce, poly_key);

    const auto *plain = static_cast<const uint8_t*>(plain_text);
    auto *cipher = static_cast<uint8_t*>(cipher_text);
    ChaCha20Xor(key, nonce, 1, plain, cipher, plain_size);

    std::vector<uint8_t> mac_data;
    BuildMacData(aad, aad_size, cipher, plain_size, mac_data);
    Poly1305(mac_data.data(), mac_data.size(), poly_key, tag);

    SecureZero(poly_key, sizeof(poly_key));
    SecureZero(mac_data.data(), mac_data.size());
    return true;
}

bool ChaCha20Poly1305Decrypt(const uint8_t key[kChaCha20KeySize],
                             const uint8_t nonce[kChaCha20NonceSize],
                             const void *aad, size_t aad_size,
                             const void *cipher_text, size_t cipher_size,
                             const uint8_t tag[kPoly1305TagSize],
                             void *plain_text)
{
    uint8_t poly_key[64];
    ChaCha20Block(key, 0, nonce, poly_key);

    const auto *cipher = static_cast<const uint8_t*>(cipher_text);
    std::vector<uint8_t> mac_data;
    BuildMacData(aad, aad_size, cipher, cipher_size, mac_data);

    uint8_t expected_tag[kPoly1305TagSize];
    Poly1305(mac_data.data(), mac_data.size(), poly_key, expected_tag);

    const bool ok = ConstantTimeEqual(expected_tag, tag, sizeof(expected_tag));
    if (ok)
        ChaCha20Xor(key, nonce, 1, cipher, static_cast<uint8_t*>(plain_text), cipher_size);

    SecureZero(poly_key, sizeof(poly_key));
    SecureZero(mac_data.data(), mac_data.size());
    SecureZero(expected_tag, sizeof(expected_tag));
    return ok;
}

void DeriveKeyFromPassphrase(const std::string &passphrase,
                             uint8_t out[kChaCha20KeySize])
{
    static const char kLabel[] = "cpp-tunnel v1 master key";
    Sha256 sha;
    sha.update(kLabel, sizeof(kLabel) - 1);
    sha.update(passphrase.data(), passphrase.size());
    sha.final(out);
}

}
}