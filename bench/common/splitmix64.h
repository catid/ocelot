#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string_view>

namespace ocelot_bench {

inline constexpr uint64_t kMasterSeed = UINT64_C(0x6a09e667f3bcc909);
inline constexpr const char* kAuditDomainTag = "ocelot-audit-v1";

static inline uint64_t mix64(uint64_t z) noexcept {
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static inline uint64_t splitmix64(uint64_t& state) noexcept {
    state += UINT64_C(0x9e3779b97f4a7c15);
    return mix64(state);
}

static inline void verify_splitmix64_golden() {
    static constexpr std::array<uint64_t, 5> kGolden = {
        UINT64_C(0xe220a8397b1dcdaf),
        UINT64_C(0x6e789e6aa1b965f4),
        UINT64_C(0x06c45d188009454f),
        UINT64_C(0xf88bb8a8724c81ec),
        UINT64_C(0x1b39896a51a8749b),
    };
    uint64_t s = 0;
    for (uint64_t want : kGolden) {
        if (splitmix64(s) != want) {
            throw std::runtime_error("SplitMix64 golden vector mismatch");
        }
    }
}

// Unbiased bounded random uint64 in [0, bound) using Lemire's rejection method.
static inline uint64_t bounded_u64(uint64_t& state, uint64_t bound) noexcept {
    if (bound <= 1) return 0;
    __uint128_t m = static_cast<__uint128_t>(splitmix64(state)) * static_cast<__uint128_t>(bound);
    uint64_t l = static_cast<uint64_t>(m);
    if (l < bound) {
        uint64_t t = (~bound + 1) % bound;
        while (l < t) {
            m = static_cast<__uint128_t>(splitmix64(state)) * static_cast<__uint128_t>(bound);
            l = static_cast<uint64_t>(m);
        }
    }
    return static_cast<uint64_t>(m >> 64);
}

// Deterministic domain-tagged trial seed derivation.
static inline uint64_t domain_seed(std::string_view domain, uint64_t base_seed) noexcept {
    uint64_t h = base_seed ^ UINT64_C(0x9e3779b97f4a7c15);
    for (unsigned char c : domain) {
        h = mix64(h ^ static_cast<uint64_t>(c));
    }
    return h;
}

static inline uint64_t derive_trial_seed(uint64_t trial_id) noexcept {
    return mix64(kMasterSeed ^ mix64(trial_id));
}

// Reference SipHash-2-4 (for 16B/32B -> 64-bit short-ID projection in minisketch/bulksketch).
static inline uint64_t rotl64(uint64_t v, int b) noexcept {
    return (v << b) | (v >> (64 - b));
}

static inline uint64_t load_le64(const uint8_t* p) noexcept {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= static_cast<uint64_t>(p[i]) << (8 * i);
    }
    return v;
}

static inline uint64_t siphash24(const uint8_t* data, size_t len, uint64_t k0, uint64_t k1) noexcept {
    uint64_t v0 = UINT64_C(0x736f6d6570736575) ^ k0;
    uint64_t v1 = UINT64_C(0x646f72616e646f6d) ^ k1;
    uint64_t v2 = UINT64_C(0x6c7967656e657261) ^ k0;
    uint64_t v3 = UINT64_C(0x7465646279746573) ^ k1;

    auto sipround = [&]() noexcept {
        v0 += v1; v1 = rotl64(v1, 13); v1 ^= v0; v0 = rotl64(v0, 32);
        v2 += v3; v3 = rotl64(v3, 16); v3 ^= v2;
        v0 += v3; v3 = rotl64(v3, 21); v3 ^= v0;
        v2 += v1; v1 = rotl64(v1, 17); v1 ^= v2; v2 = rotl64(v2, 32);
    };

    const size_t blocks = len / 8;
    for (size_t i = 0; i < blocks; ++i) {
        uint64_t m = load_le64(data + i * 8);
        v3 ^= m;
        sipround(); sipround();
        v0 ^= m;
    }

    uint64_t b = static_cast<uint64_t>(len & 0xff) << 56;
    const uint8_t* tail = data + blocks * 8;
    switch (len & 7) {
        case 7: b |= static_cast<uint64_t>(tail[6]) << 48; [[fallthrough]];
        case 6: b |= static_cast<uint64_t>(tail[5]) << 40; [[fallthrough]];
        case 5: b |= static_cast<uint64_t>(tail[4]) << 32; [[fallthrough]];
        case 4: b |= static_cast<uint64_t>(tail[3]) << 24; [[fallthrough]];
        case 3: b |= static_cast<uint64_t>(tail[2]) << 16; [[fallthrough]];
        case 2: b |= static_cast<uint64_t>(tail[1]) << 8;  [[fallthrough]];
        case 1: b |= static_cast<uint64_t>(tail[0]);       [[fallthrough]];
        default: break;
    }
    v3 ^= b;
    sipround(); sipround();
    v0 ^= b;
    v2 ^= 0xff;
    sipround(); sipround(); sipround(); sipround();
    return v0 ^ v1 ^ v2 ^ v3;
}

}  // namespace ocelot_bench
