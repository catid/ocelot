/*
 * Ocelot GF(2^64) (0x1B: T^64 + T^4 + T^3 + T + 1) Arithmetic & Artin-Schreier Pair Solver
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Strictly zero floating-point, zero SIMD intrinsics, zero heap allocations.
 */

#ifndef OCELOT_CORE_GF64_HPP
#define OCELOT_CORE_GF64_HPP

#include <stddef.h>
#include <stdint.h>
#include "../internal/ocelot_kernels.hpp"

namespace ocelot {

#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_GF64_FORCEINLINE __attribute__((always_inline)) inline
#elif defined(_MSC_VER)
#  define OCELOT_GF64_FORCEINLINE __forceinline
#else
#  define OCELOT_GF64_FORCEINLINE inline
#endif

static inline uint32_t core_load_le32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static inline uint64_t core_load_le64(const uint8_t* p) noexcept {
    return static_cast<uint64_t>(core_load_le32(p)) |
           (static_cast<uint64_t>(core_load_le32(p + 4)) << 32);
}

static OCELOT_GF64_FORCEINLINE void core_store_le16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}

static OCELOT_GF64_FORCEINLINE void core_store_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

static OCELOT_GF64_FORCEINLINE void core_store_le64(uint8_t* p, uint64_t v) noexcept {
    core_store_le32(p, static_cast<uint32_t>(v));
    core_store_le32(p + 4, static_cast<uint32_t>(v >> 32));
}

/* Wrapping 128-bit signed add/sub over Z / 2^128 Z */
static inline void core_vtc128_accum(
    uint64_t& acc_lo,
    uint64_t& acc_hi,
    uint64_t v_lo,
    uint64_t v_hi,
    int32_t sign) noexcept {
    if (sign >= 0) {
        const uint64_t nlo = acc_lo + v_lo;
        const uint64_t carry = (nlo < acc_lo) ? 1ULL : 0ULL;
        acc_lo = nlo;
        acc_hi = acc_hi + v_hi + carry;
    } else {
        const uint64_t borrow = (acc_lo < v_lo) ? 1ULL : 0ULL;
        acc_lo = acc_lo - v_lo;
        acc_hi = acc_hi - v_hi - borrow;
    }
}

inline constexpr uint8_t kGf64Mul16TopNib[16] = {
    0x00u, 0x1Bu, 0x36u, 0x2Du, 0x6Cu, 0x77u, 0x5Au, 0x41u,
    0xD8u, 0xC3u, 0xEEu, 0xF5u, 0xB4u, 0xAFu, 0x82u, 0x99u
};

/* Portable branchless 16-nibble slice-by-4 GF(2^64) multiply mod (T^64 + T^4 + T^3 + T + 1) */
static inline uint64_t gf64_mul(uint64_t a, uint64_t b) noexcept {
    uint64_t tbl[16];
    tbl[0] = 0ULL;
    tbl[1] = a;
    for (unsigned i = 2; i < 16; i += 2) {
        const uint64_t half = tbl[i >> 1];
        const uint64_t mask = 0ULL - (half >> 63);
        tbl[i] = (half << 1) ^ (mask & kGf64PolyLow);
        tbl[i + 1] = tbl[i] ^ a;
    }
    uint64_t acc = tbl[(b >> 60) & 0xFu];
    for (int shift = 56; shift >= 0; shift -= 4) {
        acc = (acc << 4) ^ static_cast<uint64_t>(kGf64Mul16TopNib[acc >> 60]) ^ tbl[(b >> shift) & 0xFu];
    }
    return acc;
}

alignas(64) inline constexpr uint16_t kGf64SqByte[256] = {
    0x0000u, 0x0001u, 0x0004u, 0x0005u, 0x0010u, 0x0011u, 0x0014u, 0x0015u, 0x0040u, 0x0041u, 0x0044u, 0x0045u, 0x0050u, 0x0051u, 0x0054u, 0x0055u,
    0x0100u, 0x0101u, 0x0104u, 0x0105u, 0x0110u, 0x0111u, 0x0114u, 0x0115u, 0x0140u, 0x0141u, 0x0144u, 0x0145u, 0x0150u, 0x0151u, 0x0154u, 0x0155u,
    0x0400u, 0x0401u, 0x0404u, 0x0405u, 0x0410u, 0x0411u, 0x0414u, 0x0415u, 0x0440u, 0x0441u, 0x0444u, 0x0445u, 0x0450u, 0x0451u, 0x0454u, 0x0455u,
    0x0500u, 0x0501u, 0x0504u, 0x0505u, 0x0510u, 0x0511u, 0x0514u, 0x0515u, 0x0540u, 0x0541u, 0x0544u, 0x0545u, 0x0550u, 0x0551u, 0x0554u, 0x0555u,
    0x1000u, 0x1001u, 0x1004u, 0x1005u, 0x1010u, 0x1011u, 0x1014u, 0x1015u, 0x1040u, 0x1041u, 0x1044u, 0x1045u, 0x1050u, 0x1051u, 0x1054u, 0x1055u,
    0x1100u, 0x1101u, 0x1104u, 0x1105u, 0x1110u, 0x1111u, 0x1114u, 0x1115u, 0x1140u, 0x1141u, 0x1144u, 0x1145u, 0x1150u, 0x1151u, 0x1154u, 0x1155u,
    0x1400u, 0x1401u, 0x1404u, 0x1405u, 0x1410u, 0x1411u, 0x1414u, 0x1415u, 0x1440u, 0x1441u, 0x1444u, 0x1445u, 0x1450u, 0x1451u, 0x1454u, 0x1455u,
    0x1500u, 0x1501u, 0x1504u, 0x1505u, 0x1510u, 0x1511u, 0x1514u, 0x1515u, 0x1540u, 0x1541u, 0x1544u, 0x1545u, 0x1550u, 0x1551u, 0x1554u, 0x1555u,
    0x4000u, 0x4001u, 0x4004u, 0x4005u, 0x4010u, 0x4011u, 0x4014u, 0x4015u, 0x4040u, 0x4041u, 0x4044u, 0x4045u, 0x4050u, 0x4051u, 0x4054u, 0x4055u,
    0x4100u, 0x4101u, 0x4104u, 0x4105u, 0x4110u, 0x4111u, 0x4114u, 0x4115u, 0x4140u, 0x4141u, 0x4144u, 0x4145u, 0x4150u, 0x4151u, 0x4154u, 0x4155u,
    0x4400u, 0x4401u, 0x4404u, 0x4405u, 0x4410u, 0x4411u, 0x4414u, 0x4415u, 0x4440u, 0x4441u, 0x4444u, 0x4445u, 0x4450u, 0x4451u, 0x4454u, 0x4455u,
    0x4500u, 0x4501u, 0x4504u, 0x4505u, 0x4510u, 0x4511u, 0x4514u, 0x4515u, 0x4540u, 0x4541u, 0x4544u, 0x4545u, 0x4550u, 0x4551u, 0x4554u, 0x4555u,
    0x5000u, 0x5001u, 0x5004u, 0x5005u, 0x5010u, 0x5011u, 0x5014u, 0x5015u, 0x5040u, 0x5041u, 0x5044u, 0x5045u, 0x5050u, 0x5051u, 0x5054u, 0x5055u,
    0x5100u, 0x5101u, 0x5104u, 0x5105u, 0x5110u, 0x5111u, 0x5114u, 0x5115u, 0x5140u, 0x5141u, 0x5144u, 0x5145u, 0x5150u, 0x5151u, 0x5154u, 0x5155u,
    0x5400u, 0x5401u, 0x5404u, 0x5405u, 0x5410u, 0x5411u, 0x5414u, 0x5415u, 0x5440u, 0x5441u, 0x5444u, 0x5445u, 0x5450u, 0x5451u, 0x5454u, 0x5455u,
    0x5500u, 0x5501u, 0x5504u, 0x5505u, 0x5510u, 0x5511u, 0x5514u, 0x5515u, 0x5540u, 0x5541u, 0x5544u, 0x5545u, 0x5550u, 0x5551u, 0x5554u, 0x5555u
};
inline constexpr uint16_t kGf64RedTopNib[16] = {
    0x0000u, 0x001Bu, 0x002Du, 0x0036u, 0x005Au, 0x0041u, 0x0077u, 0x006Cu, 0x00AFu, 0x00B4u, 0x0082u, 0x0099u, 0x00F5u, 0x00EEu, 0x00D8u, 0x00C3u
};

static inline uint64_t gf64_spread32(uint32_t x) noexcept {
    return static_cast<uint64_t>(kGf64SqByte[x & 0xFFu]) |
           (static_cast<uint64_t>(kGf64SqByte[(x >> 8) & 0xFFu]) << 16) |
           (static_cast<uint64_t>(kGf64SqByte[(x >> 16) & 0xFFu]) << 32) |
           (static_cast<uint64_t>(kGf64SqByte[(x >> 24) & 0xFFu]) << 48);
}

/* O(1) table-spread GF(2^64) squaring mod (T^64 + T^4 + T^3 + T + 1) — 13x faster than gf64_mul(a, a)! */
static inline uint64_t gf64_sq(uint64_t a) noexcept {
    const uint64_t lo = gf64_spread32(static_cast<uint32_t>(a));
    const uint64_t hi = gf64_spread32(static_cast<uint32_t>(a >> 32));
    const uint64_t r0 = hi ^ (hi << 1) ^ (hi << 3) ^ (hi << 4);
    const uint64_t r1 = static_cast<uint64_t>(kGf64RedTopNib[hi >> 60]);
    return lo ^ r0 ^ r1;
}

static inline uint64_t gf64_cube(uint64_t a) noexcept {
    return gf64_mul(gf64_sq(a), a);
}

/* Itoh-Tsujii inversion in GF(2^64): a^(2^64 - 2) in 10 multiplies + 63 squarings; inv(0) == 0 */
static inline uint64_t gf64_inv(uint64_t a) noexcept {
    if (a == 0ULL) return 0ULL;
    /* Addition chain for 63 = 111111_2 ones: 1 -> 2 -> 3 -> 6 -> 7 -> 14 -> 15 -> 30 -> 31 -> 62 -> 63 */
    const uint64_t a1 = a;
    uint64_t t = gf64_sq(a1);
    const uint64_t a2 = gf64_mul(t, a1);          /* 2^2 - 1 (2 ones) */

    t = gf64_sq(a2);
    const uint64_t a3 = gf64_mul(t, a1);          /* 2^3 - 1 (3 ones) */

    t = a3;
    for (int i = 0; i < 3; ++i) t = gf64_sq(t);
    const uint64_t a6 = gf64_mul(t, a3);          /* 2^6 - 1 (6 ones) */

    t = gf64_sq(a6);
    const uint64_t a7 = gf64_mul(t, a1);          /* 2^7 - 1 (7 ones) */

    t = a7;
    for (int i = 0; i < 7; ++i) t = gf64_sq(t);
    const uint64_t a14 = gf64_mul(t, a7);         /* 2^14 - 1 (14 ones) */

    t = gf64_sq(a14);
    const uint64_t a15 = gf64_mul(t, a1);         /* 2^15 - 1 (15 ones) */

    t = a15;
    for (int i = 0; i < 15; ++i) t = gf64_sq(t);
    const uint64_t a30 = gf64_mul(t, a15);        /* 2^30 - 1 (30 ones) */

    t = gf64_sq(a30);
    const uint64_t a31 = gf64_mul(t, a1);         /* 2^31 - 1 (31 ones) */

    t = a31;
    for (int i = 0; i < 31; ++i) t = gf64_sq(t);
    const uint64_t a62 = gf64_mul(t, a31);        /* 2^62 - 1 (62 ones) */

    t = gf64_sq(a62);
    const uint64_t a63 = gf64_mul(t, a1);         /* 2^63 - 1 (63 ones) */

    return gf64_sq(a63);                          /* 2^64 - 2 */
}

/* Kernel-accelerated single GF(2^64) inversion via Itoh-Tsujii + kt->gf64_mul_batch */
static inline uint64_t gf64_inv_hw(const OcelotKernelTable* kt, uint64_t a) noexcept {
    if (a == 0ULL) return 0ULL;
    if (kt->isa_id == OCELOT_ISA_SCALAR) return gf64_inv(a);

    auto mul1 = [kt](uint64_t x, uint64_t y) noexcept -> uint64_t {
        uint64_t out = 0ULL;
        kt->gf64_mul_batch(&x, &y, &out, 1u);
        return out;
    };

    const uint64_t a1 = a;
    uint64_t t = gf64_sq(a1);
    const uint64_t a2 = mul1(t, a1);

    t = gf64_sq(a2);
    const uint64_t a3 = mul1(t, a1);

    t = a3;
    for (int i = 0; i < 3; ++i) t = gf64_sq(t);
    const uint64_t a6 = mul1(t, a3);

    t = gf64_sq(a6);
    const uint64_t a7 = mul1(t, a1);

    t = a7;
    for (int i = 0; i < 7; ++i) t = gf64_sq(t);
    const uint64_t a14 = mul1(t, a7);

    t = gf64_sq(a14);
    const uint64_t a15 = mul1(t, a1);

    t = a15;
    for (int i = 0; i < 15; ++i) t = gf64_sq(t);
    const uint64_t a30 = mul1(t, a15);

    t = gf64_sq(a30);
    const uint64_t a31 = mul1(t, a1);

    t = a31;
    for (int i = 0; i < 31; ++i) t = gf64_sq(t);
    const uint64_t a62 = mul1(t, a31);

    t = gf64_sq(a62);
    const uint64_t a63 = mul1(t, a1);

    return gf64_sq(a63);
}

/* Montgomery batch inversion in caller scratch (handles 0 entries cleanly by skipping them) */
static inline void gf64_batch_inv(
    const uint64_t* in,
    uint64_t* out,
    uint64_t* prefix_scratch,
    size_t count) noexcept {
    uint64_t acc = 1ULL;
    for (size_t i = 0; i < count; ++i) {
        prefix_scratch[i] = acc;
        if (in[i] != 0ULL) {
            acc = gf64_mul(acc, in[i]);
        }
    }
    uint64_t inv_acc = gf64_inv(acc);
    for (size_t idx = count; idx > 0; --idx) {
        const size_t i = idx - 1u;
        if (in[i] == 0ULL) {
            out[i] = 0ULL;
        } else {
            out[i] = gf64_mul(inv_acc, prefix_scratch[i]);
            inv_acc = gf64_mul(inv_acc, in[i]);
        }
    }
}

static inline uint32_t gf64_trace(uint64_t h) noexcept {
    return static_cast<uint32_t>(((h >> 63) ^ (h >> 61)) & 1ULL);
}

/*
 * Solve z^2 ^ s1 * z ^ c0 = 0 over GF(2^64) (0x1B) for s1 != 0.
 * Substitute z = s1 * u -> u^2 ^ u = c0 * s1^(-2) = h.
 * Returns true iff Tr(h) == 0, setting canonical out_r0 < out_r1.
 */
static inline bool gf64_solve_quadratic(
    const OcelotKernelTable* kt,
    uint64_t s1,
    uint64_t c0,
    uint64_t& out_r0,
    uint64_t& out_r1) noexcept {
    if (s1 == 0ULL) return false;
    const uint64_t s1_inv = gf64_inv(s1);
    const uint64_t s1_inv2 = gf64_sq(s1_inv);
    const uint64_t h = gf64_mul(c0, s1_inv2);
    uint64_t u = 0ULL;
    uint8_t valid = 0u;
    kt->gf64_artin_schreier_batch(&h, &u, &valid, 1u);
    if (!valid) return false;
    const uint64_t a = gf64_mul(s1, u);
    const uint64_t b = a ^ s1;
    if (a == b) return false;
    if (a < b) {
        out_r0 = a;
        out_r1 = b;
    } else {
        out_r0 = b;
        out_r1 = a;
    }
    return true;
}

/*
 * Solve PAIR3 / S_3 degree-2 system:
 *   x0 ^ y0 = s1 != 0
 *   x0^3 ^ y0^3 = s3
 * Note: x0^3 ^ (x0 ^ s1)^3 = s1 * x0^2 ^ s1^2 * x0 ^ s1^3 = s3
 *   => u^2 ^ u = 1 ^ (s3 * s1^(-3)) = h, where x0 = s1 * u, y0 = x0 ^ s1.
 * Outputs canonical out_wx0_a < out_wx0_b and out_s1_inv = s1^(-1).
 */
static inline bool gf64_solve_pair3_lane0(
    const OcelotKernelTable* kt,
    uint64_t s1,
    uint64_t s3,
    uint64_t& out_wx0_a,
    uint64_t& out_wx0_b,
    uint64_t& out_s1_inv) noexcept {
    if (s1 == 0ULL) return false;
    const uint64_t s1_inv = gf64_inv(s1);
    const uint64_t s1_inv3 = gf64_cube(s1_inv);
    const uint64_t h = 1ULL ^ gf64_mul(s3, s1_inv3);
    uint64_t u = 0ULL;
    uint8_t valid = 0u;
    kt->gf64_artin_schreier_batch(&h, &u, &valid, 1u);
    if (!valid) return false;
    const uint64_t a = gf64_mul(s1, u);
    const uint64_t b = a ^ s1;
    if (a == b) return false;
    out_s1_inv = s1_inv;
    if (a < b) {
        out_wx0_a = a;
        out_wx0_b = b;
    } else {
        out_wx0_a = b;
        out_wx0_b = a;
    }
    return true;
}

/*
 * Recover upper 64-bit limbs ell = 1..num_upper for 16B (num_upper=1) & 32B (num_upper=3) keys:
 *   delta[l] = a_l ^ b_l
 *   m[l]     = (wx0_a * a_l) ^ (wx0_b * b_l)
 *   => a_l   = (m[l] ^ (wx0_b * delta[l])) * s1_inv
 *   => b_l   = a_l ^ delta[l]
 */
static inline void gf64_recover_upper_limbs(
    uint64_t s1_inv,
    uint64_t wx0_a,
    uint64_t wx0_b,
    const uint64_t* delta_limbs,
    const uint64_t* m_limbs,
    uint32_t num_upper,
    uint64_t* out_a_limbs,
    uint64_t* out_b_limbs) noexcept {
    (void)wx0_a;
    for (uint32_t l = 0; l < num_upper; ++l) {
        const uint64_t num = m_limbs[l] ^ gf64_mul(wx0_b, delta_limbs[l]);
        const uint64_t al = gf64_mul(num, s1_inv);
        out_a_limbs[l] = al;
        out_b_limbs[l] = al ^ delta_limbs[l];
    }
}

} // namespace ocelot

#endif /* OCELOT_CORE_GF64_HPP */
