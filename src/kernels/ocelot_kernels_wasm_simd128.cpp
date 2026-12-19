/*
 * Ocelot Portable WebAssembly SIMD128 Kernel TU (`OCELOT_ISA_WASM_SIMD128`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Scoped flags: -msimd128 (--target=wasm32-unknown-unknown)
 * Uses 24-swizzle 4-bit nibble-sliced Karatsuba GF(2^64) (0x1B), 2-lane v128_t SipHash-2-4-128,
 * vectorized ShiftRows/MixColumns AES-128-MMO, native wasm_i64x2_mul SplitMix64, and v128_t cell combine.
 */

#include "../internal/ocelot_kernels.hpp"
#include "../internal/ocelot_q24_tables.hpp"
#include "../internal/ocelot_v2_tables.hpp"
#include <wasm_simd128.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_WASM_ALWAYS_INLINE __attribute__((always_inline)) inline
#else
#  define OCELOT_WASM_ALWAYS_INLINE inline
#endif

namespace ocelot {
namespace {
namespace wasm_simd128_impl {

static OCELOT_WASM_ALWAYS_INLINE void copy_bytes(void* dst, const void* src, size_t n) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    __builtin_memcpy(dst, src, n);
#else
    memcpy(dst, src, n);
#endif
}

static OCELOT_WASM_ALWAYS_INLINE uint32_t load_le32(const uint8_t* p) noexcept {
    uint32_t v; copy_bytes(&v, p, 4); return v;
}

static OCELOT_WASM_ALWAYS_INLINE uint64_t load_le64(const uint8_t* p) noexcept {
    uint64_t v; copy_bytes(&v, p, 8); return v;
}

static OCELOT_WASM_ALWAYS_INLINE void vtc128_add_u64(
    uint64_t& acc_lo, uint64_t& acc_hi, uint64_t v_lo, uint64_t v_hi, int32_t sign) noexcept {
    if (sign >= 0) {
        const uint64_t nlo = acc_lo + v_lo;
        acc_hi += v_hi + ((nlo < acc_lo) ? 1ULL : 0ULL);
        acc_lo = nlo;
    } else {
        const uint64_t borrow = (acc_lo < v_lo) ? 1ULL : 0ULL;
        acc_lo -= v_lo;
        acc_hi -= v_hi + borrow;
    }
}

/* ==========================================================================
 * 1. GF(2^64) (0x1B): 24-Swizzle 4-Bit Nibble-Sliced Karatsuba (wasm_i8x16_swizzle)
 * ========================================================================== */

alignas(16) static constexpr uint8_t kClmul4Lut[16][16] = {
    {0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u},
    {0x00u,0x01u,0x02u,0x03u,0x04u,0x05u,0x06u,0x07u,0x08u,0x09u,0x0Au,0x0Bu,0x0Cu,0x0Du,0x0Eu,0x0Fu},
    {0x00u,0x02u,0x04u,0x06u,0x08u,0x0Au,0x0Cu,0x0Eu,0x10u,0x12u,0x14u,0x16u,0x18u,0x1Au,0x1Cu,0x1Eu},
    {0x00u,0x03u,0x06u,0x05u,0x0Cu,0x0Fu,0x0Au,0x09u,0x18u,0x1Bu,0x1Eu,0x1Du,0x14u,0x17u,0x12u,0x11u},
    {0x00u,0x04u,0x08u,0x0Cu,0x10u,0x14u,0x18u,0x1Cu,0x20u,0x24u,0x28u,0x2Cu,0x30u,0x34u,0x38u,0x3Cu},
    {0x00u,0x05u,0x0Au,0x0Fu,0x14u,0x11u,0x1Eu,0x1Bu,0x28u,0x2Du,0x22u,0x27u,0x3Cu,0x39u,0x36u,0x33u},
    {0x00u,0x06u,0x0Cu,0x0Au,0x18u,0x1Eu,0x14u,0x12u,0x30u,0x36u,0x3Cu,0x3Au,0x28u,0x2Eu,0x24u,0x22u},
    {0x00u,0x07u,0x0Eu,0x09u,0x1Cu,0x1Bu,0x12u,0x15u,0x38u,0x3Fu,0x36u,0x31u,0x24u,0x23u,0x2Au,0x2Du},
    {0x00u,0x08u,0x10u,0x18u,0x20u,0x28u,0x30u,0x38u,0x40u,0x48u,0x50u,0x58u,0x60u,0x68u,0x70u,0x78u},
    {0x00u,0x09u,0x12u,0x1Bu,0x24u,0x2Du,0x36u,0x3Fu,0x48u,0x41u,0x5Au,0x53u,0x6Cu,0x65u,0x7Eu,0x77u},
    {0x00u,0x0Au,0x14u,0x1Eu,0x28u,0x22u,0x3Cu,0x36u,0x50u,0x5Au,0x44u,0x4Eu,0x78u,0x72u,0x6Cu,0x66u},
    {0x00u,0x0Bu,0x16u,0x1Du,0x2Cu,0x27u,0x3Au,0x31u,0x58u,0x53u,0x4Eu,0x45u,0x74u,0x7Fu,0x62u,0x69u},
    {0x00u,0x0Cu,0x18u,0x14u,0x30u,0x3Cu,0x28u,0x24u,0x60u,0x6Cu,0x78u,0x74u,0x50u,0x5Cu,0x48u,0x44u},
    {0x00u,0x0Du,0x1Au,0x17u,0x34u,0x39u,0x2Eu,0x23u,0x68u,0x65u,0x72u,0x7Fu,0x5Cu,0x51u,0x46u,0x4Bu},
    {0x00u,0x0Eu,0x1Cu,0x12u,0x38u,0x36u,0x24u,0x2Au,0x70u,0x7Eu,0x6Cu,0x62u,0x48u,0x46u,0x54u,0x5Au},
    {0x00u,0x0Fu,0x1Eu,0x11u,0x3Cu,0x33u,0x22u,0x2Du,0x78u,0x77u,0x66u,0x69u,0x44u,0x4Bu,0x5Au,0x55u}
};

static constexpr uint8_t kVlut8[8] = {0x00u, 0x1Bu, 0x2Du, 0x36u, 0x5Au, 0x41u, 0x77u, 0x6Cu};

static OCELOT_WASM_ALWAYS_INLINE v128_t poly8_mul_nibbles(v128_t va8, uint64_t b_nibbles_packed) noexcept {
    const v128_t z = wasm_i8x16_const_splat(0);
    v128_t acc = wasm_i8x16_swizzle(wasm_v128_load(kClmul4Lut[b_nibbles_packed & 0xFu]), va8);
    {
        const v128_t t = wasm_i8x16_swizzle(wasm_v128_load(kClmul4Lut[(b_nibbles_packed >> 8) & 0xFu]), va8);
        acc = wasm_v128_xor(acc, wasm_i8x16_shuffle(z, t, 0, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30));
    }
    {
        const v128_t t = wasm_i8x16_swizzle(wasm_v128_load(kClmul4Lut[(b_nibbles_packed >> 16) & 0xFu]), va8);
        acc = wasm_v128_xor(acc, wasm_i8x16_shuffle(z, t, 0, 0, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29));
    }
    {
        const v128_t t = wasm_i8x16_swizzle(wasm_v128_load(kClmul4Lut[(b_nibbles_packed >> 24) & 0xFu]), va8);
        acc = wasm_v128_xor(acc, wasm_i8x16_shuffle(z, t, 0, 0, 0, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28));
    }
    {
        const v128_t t = wasm_i8x16_swizzle(wasm_v128_load(kClmul4Lut[(b_nibbles_packed >> 32) & 0xFu]), va8);
        acc = wasm_v128_xor(acc, wasm_i8x16_shuffle(z, t, 0, 0, 0, 0, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27));
    }
    {
        const v128_t t = wasm_i8x16_swizzle(wasm_v128_load(kClmul4Lut[(b_nibbles_packed >> 40) & 0xFu]), va8);
        acc = wasm_v128_xor(acc, wasm_i8x16_shuffle(z, t, 0, 0, 0, 0, 0, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26));
    }
    {
        const v128_t t = wasm_i8x16_swizzle(wasm_v128_load(kClmul4Lut[(b_nibbles_packed >> 48) & 0xFu]), va8);
        acc = wasm_v128_xor(acc, wasm_i8x16_shuffle(z, t, 0, 0, 0, 0, 0, 0, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25));
    }
    {
        const v128_t t = wasm_i8x16_swizzle(wasm_v128_load(kClmul4Lut[(b_nibbles_packed >> 56) & 0xFu]), va8);
        acc = wasm_v128_xor(acc, wasm_i8x16_shuffle(z, t, 0, 0, 0, 0, 0, 0, 0, 16, 17, 18, 19, 20, 21, 22, 23, 24));
    }
    return acc;
}

static OCELOT_WASM_ALWAYS_INLINE uint64_t gf64_reduce_0x1b(uint64_t L, uint64_t H) noexcept {
    const uint64_t q = H ^ (H << 1);
    return (L ^ kVlut8[(H >> 60) & 7u]) ^ q ^ (q << 3);
}

static uint64_t gf64_mul_wasm(uint64_t a, uint64_t b) noexcept {
    const uint64_t ae = a & 0x0F0F0F0F0F0F0F0FULL;
    const uint64_t ao = (a >> 4) & 0x0F0F0F0F0F0F0F0FULL;
    const uint64_t ax = ae ^ ao;
    const uint64_t be = b & 0x0F0F0F0F0F0F0F0FULL;
    const uint64_t bo = (b >> 4) & 0x0F0F0F0F0F0F0F0FULL;
    const uint64_t bx = be ^ bo;

    const v128_t p0 = poly8_mul_nibbles(wasm_u64x2_make(ae, 0x8080808080808080ULL), be);
    const v128_t p2 = poly8_mul_nibbles(wasm_u64x2_make(ao, 0x8080808080808080ULL), bo);
    const v128_t p1 = wasm_v128_xor(wasm_v128_xor(
        poly8_mul_nibbles(wasm_u64x2_make(ax, 0x8080808080808080ULL), bx), p0), p2);

    const uint64_t p0_lo = wasm_u64x2_extract_lane(p0, 0), p0_hi = wasm_u64x2_extract_lane(p0, 1);
    const uint64_t p1_lo = wasm_u64x2_extract_lane(p1, 0), p1_hi = wasm_u64x2_extract_lane(p1, 1);
    const uint64_t p2_lo = wasm_u64x2_extract_lane(p2, 0), p2_hi = wasm_u64x2_extract_lane(p2, 1);

    const uint64_t L = p0_lo ^ (p1_lo << 4) ^ (p2_lo << 8);
    const uint64_t H = p0_hi ^ ((p1_hi << 4) | (p1_lo >> 60)) ^ ((p2_hi << 8) | (p2_lo >> 56));
    return gf64_reduce_0x1b(L, H);
}

static OCELOT_WASM_ALWAYS_INLINE uint64_t gf64_sqr_wasm(uint64_t x) noexcept {
    const v128_t sq_lut = wasm_i8x16_const(
        0x00, 0x01, 0x04, 0x05, 0x10, 0x11, 0x14, 0x15,
        0x40, 0x41, 0x44, 0x45, 0x50, 0x51, 0x54, 0x55);
    const v128_t vx = wasm_u64x2_make(x, 0ULL);
    const v128_t m0F = wasm_i8x16_const_splat(0x0F);
    const v128_t lo = wasm_i8x16_swizzle(sq_lut, wasm_v128_and(vx, m0F));
    const v128_t hi = wasm_i8x16_swizzle(sq_lut, wasm_v128_and(wasm_u8x16_shr(vx, 4), m0F));
    const v128_t prod = wasm_i8x16_shuffle(lo, hi,
        0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23);
    return gf64_reduce_0x1b(wasm_u64x2_extract_lane(prod, 0), wasm_u64x2_extract_lane(prod, 1));
}

/* ==========================================================================
 * 2. 2-Lane v128_t SipHash-2-4-128 & Vectorized ShiftRows/MixColumns AES-128-MMO
 * ========================================================================== */

template <int R>
static OCELOT_WASM_ALWAYS_INLINE v128_t rotl64_wasm(v128_t x) noexcept {
    if constexpr (R == 32) {
        return wasm_i32x4_shuffle(x, x, 1, 0, 3, 2);
    } else if constexpr (R == 16) {
        return wasm_i8x16_shuffle(x, x, 6, 7, 0, 1, 2, 3, 4, 5, 14, 15, 8, 9, 10, 11, 12, 13);
    } else {
        return wasm_v128_or(wasm_i64x2_shl(x, R), wasm_u64x2_shr(x, 64 - R));
    }
}

static OCELOT_WASM_ALWAYS_INLINE void sipround_wasm(v128_t& v0, v128_t& v1, v128_t& v2, v128_t& v3) noexcept {
    v0 = wasm_i64x2_add(v0, v1); v1 = rotl64_wasm<13>(v1); v1 = wasm_v128_xor(v1, v0); v0 = rotl64_wasm<32>(v0);
    v2 = wasm_i64x2_add(v2, v3); v3 = rotl64_wasm<16>(v3); v3 = wasm_v128_xor(v3, v2);
    v0 = wasm_i64x2_add(v0, v3); v3 = rotl64_wasm<21>(v3); v3 = wasm_v128_xor(v3, v0);
    v2 = wasm_i64x2_add(v2, v1); v1 = rotl64_wasm<17>(v1); v1 = wasm_v128_xor(v1, v2); v2 = rotl64_wasm<32>(v2);
}

static OCELOT_WASM_ALWAYS_INLINE void sip_absorb_wasm(
    v128_t& v0, v128_t& v1, v128_t& v2, v128_t& v3, v128_t m) noexcept {
    v3 = wasm_v128_xor(v3, m);
    sipround_wasm(v0, v1, v2, v3); sipround_wasm(v0, v1, v2, v3);
    v0 = wasm_v128_xor(v0, m);
}

static void siphash24_128_wasm(
    uint64_t k0, uint64_t k1, v128_t w0, v128_t w1, v128_t w2, v128_t w3,
    unsigned nwords, v128_t tail, v128_t& out_lo, v128_t& out_hi) noexcept {
    v128_t v0 = wasm_u64x2_splat(0x736f6d6570736575ULL ^ k0);
    v128_t v1 = wasm_u64x2_splat(0x646f72616e646f6dULL ^ k1 ^ 0xEEULL);
    v128_t v2 = wasm_u64x2_splat(0x6c7967656e657261ULL ^ k0);
    v128_t v3 = wasm_u64x2_splat(0x7465646279746573ULL ^ k1);
    if (nwords >= 1u) sip_absorb_wasm(v0, v1, v2, v3, w0);
    if (nwords >= 2u) sip_absorb_wasm(v0, v1, v2, v3, w1);
    if (nwords >= 3u) sip_absorb_wasm(v0, v1, v2, v3, w2);
    if (nwords >= 4u) sip_absorb_wasm(v0, v1, v2, v3, w3);
    sip_absorb_wasm(v0, v1, v2, v3, tail);
    v2 = wasm_v128_xor(v2, wasm_u64x2_splat(0xEEULL));
    sipround_wasm(v0, v1, v2, v3); sipround_wasm(v0, v1, v2, v3);
    sipround_wasm(v0, v1, v2, v3); sipround_wasm(v0, v1, v2, v3);
    out_lo = wasm_v128_xor(wasm_v128_xor(v0, v1), wasm_v128_xor(v2, v3));
    v1 = wasm_v128_xor(v1, wasm_u64x2_splat(0xDDULL));
    sipround_wasm(v0, v1, v2, v3); sipround_wasm(v0, v1, v2, v3);
    sipround_wasm(v0, v1, v2, v3); sipround_wasm(v0, v1, v2, v3);
    out_hi = wasm_v128_xor(wasm_v128_xor(v0, v1), wasm_v128_xor(v2, v3));
}

static v128_t siphash24_64_wasm(
    uint64_t k0, uint64_t k1, v128_t w0, v128_t w1, v128_t w2, unsigned nwords, v128_t tail) noexcept {
    v128_t v0 = wasm_u64x2_splat(0x736f6d6570736575ULL ^ k0);
    v128_t v1 = wasm_u64x2_splat(0x646f72616e646f6dULL ^ k1);
    v128_t v2 = wasm_u64x2_splat(0x6c7967656e657261ULL ^ k0);
    v128_t v3 = wasm_u64x2_splat(0x7465646279746573ULL ^ k1);
    if (nwords >= 1u) sip_absorb_wasm(v0, v1, v2, v3, w0);
    if (nwords >= 2u) sip_absorb_wasm(v0, v1, v2, v3, w1);
    if (nwords >= 3u) sip_absorb_wasm(v0, v1, v2, v3, w2);
    sip_absorb_wasm(v0, v1, v2, v3, tail);
    v2 = wasm_v128_xor(v2, wasm_u64x2_splat(0xFFULL));
    sipround_wasm(v0, v1, v2, v3); sipround_wasm(v0, v1, v2, v3);
    sipround_wasm(v0, v1, v2, v3); sipround_wasm(v0, v1, v2, v3);
    return wasm_v128_xor(wasm_v128_xor(v0, v1), wasm_v128_xor(v2, v3));
}

alignas(64) static constexpr uint8_t kAesSbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static OCELOT_WASM_ALWAYS_INLINE v128_t wasm_aes_xtime(v128_t v) noexcept {
    const v128_t hi = wasm_i8x16_shr(v, 7);
    return wasm_v128_xor(wasm_i8x16_add(v, v), wasm_v128_and(hi, wasm_i8x16_const_splat(0x1B)));
}

static v128_t aes128_mmo_wasm(const uint8_t rk[11][16], v128_t m) noexcept {
    v128_t s = wasm_v128_xor(m, wasm_v128_load(rk[0]));
    uint8_t buf[16];
    for (unsigned r = 1; r <= 9u; ++r) {
        wasm_v128_store(buf, wasm_i8x16_shuffle(s, s, 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11));
        for (unsigned j = 0; j < 16u; ++j) buf[j] = kAesSbox[buf[j]];
        const v128_t t  = wasm_v128_load(buf);
        const v128_t r1 = wasm_i8x16_shuffle(t, t, 1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12);
        const v128_t r2 = wasm_i8x16_shuffle(t, t, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
        const v128_t r3 = wasm_i8x16_shuffle(t, t, 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);
        const v128_t mc = wasm_v128_xor(wasm_aes_xtime(wasm_v128_xor(t, r1)), wasm_v128_xor(r1, wasm_v128_xor(r2, r3)));
        s = wasm_v128_xor(mc, wasm_v128_load(rk[r]));
    }
    wasm_v128_store(buf, wasm_i8x16_shuffle(s, s, 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11));
    for (unsigned j = 0; j < 16u; ++j) buf[j] = kAesSbox[buf[j]];
    return wasm_v128_xor(wasm_v128_xor(wasm_v128_load(buf), wasm_v128_load(rk[10])), m);
}

OCELOT_NOINLINE void wasm_simd128_prf_eval_batch(
    const OcelotPrfCtx* ctx, const void* keys, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi,
    uint32_t* out_tag32_odd, uint64_t* out_whitened_x0,
    uint64_t* io_vtc_lo, uint64_t* io_vtc_hi, int32_t vtc_sign) noexcept {
    if (count == 0u) return;
    const uint8_t* ptr = static_cast<const uint8_t*>(keys);
    const uint32_t kb = ctx->key_bytes;
    const bool want_vtc = (io_vtc_lo != nullptr && io_vtc_hi != nullptr);
    uint64_t vtc_lo = want_vtc ? *io_vtc_lo : 0ULL;
    uint64_t vtc_hi = want_vtc ? *io_vtc_hi : 0ULL;

    if (ctx->prf_mode == 0u) {
        size_t i = 0;
        while (i < count) {
            const size_t n = (count - i >= 2u) ? 2u : 1u;
            uint64_t kw0[2] = {0}, kw1[2] = {0}, kw2[2] = {0}, kw3[2] = {0};
            for (size_t j = 0; j < n; ++j) {
                const uint8_t* p = ptr + (i + j) * kb;
                if (kb == 4u) kw0[j] = static_cast<uint64_t>(load_le32(p));
                else if (kb == 8u) kw0[j] = load_le64(p);
                else if (kb == 16u) { kw0[j] = load_le64(p); kw1[j] = load_le64(p + 8); }
                else {
                    kw0[j] = load_le64(p); kw1[j] = load_le64(p + 8);
                    kw2[j] = load_le64(p + 16); kw3[j] = load_le64(p + 24);
                }
            }
            const v128_t vw0 = wasm_v128_load(kw0), vw1 = wasm_v128_load(kw1);
            const v128_t vw2 = wasm_v128_load(kw2), vw3 = wasm_v128_load(kw3);
            const unsigned nw = (kb == 4u) ? 0u : (kb >> 3);
            const v128_t tail = (kb == 4u)
                ? wasm_v128_or(vw0, wasm_u64x2_splat(4ULL << 56))
                : wasm_u64x2_splat(static_cast<uint64_t>(kb) << 56);
            v128_t h_lo, h_hi, v_lo, v_hi;
            siphash24_128_wasm(ctx->sip_item_k0, ctx->sip_item_k1, vw0, vw1, vw2, vw3, nw, tail, h_lo, h_hi);
            const uint64_t lo0 = wasm_u64x2_extract_lane(h_lo, 0), lo1 = wasm_u64x2_extract_lane(h_lo, 1);
            const uint64_t hi0 = wasm_u64x2_extract_lane(h_hi, 0), hi1 = wasm_u64x2_extract_lane(h_hi, 1);
            if (out_prng_lo) { out_prng_lo[i] = lo0; if (n == 2u) out_prng_lo[i + 1] = lo1; }
            if (out_prng_hi) { out_prng_hi[i] = hi0 | 1ULL; if (n == 2u) out_prng_hi[i + 1] = hi1 | 1ULL; }
            if (out_tag32_odd) {
                out_tag32_odd[i] = static_cast<uint32_t>(hi0 >> 32) | 1u;
                if (n == 2u) out_tag32_odd[i + 1] = static_cast<uint32_t>(hi1 >> 32) | 1u;
            }
            if (out_whitened_x0) {
                if (kb <= 8u) {
                    out_whitened_x0[i] = kw0[0];
                    if (n == 2u) out_whitened_x0[i + 1] = kw0[1];
                } else {
                    const v128_t wx = wasm_v128_xor(vw0, siphash24_64_wasm(
                        ctx->sip_mix_k0, ctx->sip_mix_k1, vw1, vw2, vw3, nw - 1u,
                        wasm_u64x2_splat(static_cast<uint64_t>(kb - 8u) << 56)));
                    out_whitened_x0[i] = wasm_u64x2_extract_lane(wx, 0);
                    if (n == 2u) out_whitened_x0[i + 1] = wasm_u64x2_extract_lane(wx, 1);
                }
            }
            if (want_vtc) {
                siphash24_128_wasm(ctx->sip_vtc_k0, ctx->sip_vtc_k1, vw0, vw1, vw2, vw3, nw, tail, v_lo, v_hi);
                vtc128_add_u64(vtc_lo, vtc_hi, wasm_u64x2_extract_lane(v_lo, 0), wasm_u64x2_extract_lane(v_hi, 0), vtc_sign);
                if (n == 2u) vtc128_add_u64(vtc_lo, vtc_hi, wasm_u64x2_extract_lane(v_lo, 1), wasm_u64x2_extract_lane(v_hi, 1), vtc_sign);
            }
            i += n;
        }
    } else {
        const v128_t cxor = wasm_u64x2_make(kVtcChainXorLo, kVtcChainXorHi);
        for (size_t i = 0; i < count; ++i) {
            const uint8_t* p = ptr + i * kb;
            const v128_t m0 = (kb == 4u) ? wasm_u64x2_make(static_cast<uint64_t>(load_le32(p)), 0ULL)
                            : (kb == 8u) ? wasm_u64x2_make(load_le64(p), 0ULL)
                                         : wasm_v128_load(p);
            v128_t hb = aes128_mmo_wasm(ctx->aes_rk1, m0);
            if (kb == 32u) {
                const v128_t t0 = hb;
                hb = wasm_v128_xor(aes128_mmo_wasm(ctx->aes_rk2, wasm_v128_xor(t0, wasm_v128_load(p + 16))), t0);
            }
            const uint64_t h_lo = wasm_u64x2_extract_lane(hb, 0);
            const uint64_t h_hi = wasm_u64x2_extract_lane(hb, 1);
            if (out_prng_lo) out_prng_lo[i] = h_lo;
            if (out_prng_hi) out_prng_hi[i] = h_hi | 1ULL;
            if (out_tag32_odd) out_tag32_odd[i] = static_cast<uint32_t>(h_hi >> 32) | 1u;
            if (out_whitened_x0) {
                if (kb == 4u) out_whitened_x0[i] = static_cast<uint64_t>(load_le32(p));
                else if (kb == 8u) out_whitened_x0[i] = load_le64(p);
                else if (kb == 16u) {
                    const v128_t bw = wasm_u64x2_make(load_le64(p + 8), kFeistelPadConst);
                    out_whitened_x0[i] = load_le64(p) ^ wasm_u64x2_extract_lane(aes128_mmo_wasm(ctx->aes_rk_vtc, bw), 0);
                } else {
                    const v128_t w0 = aes128_mmo_wasm(ctx->aes_rk_vtc, wasm_v128_load(p + 8));
                    const v128_t p1 = wasm_u64x2_make(load_le64(p + 24), kFeistelPadConst);
                    out_whitened_x0[i] = load_le64(p) ^ wasm_u64x2_extract_lane(aes128_mmo_wasm(ctx->aes_rk_vtc, wasm_v128_xor(w0, p1)), 0);
                }
            }
            if (want_vtc) {
                v128_t vb = aes128_mmo_wasm(ctx->aes_rk_vtc, m0);
                if (kb == 32u) vb = aes128_mmo_wasm(ctx->aes_rk_vtc, wasm_v128_xor(wasm_v128_xor(vb, wasm_v128_load(p + 16)), cxor));
                vtc128_add_u64(vtc_lo, vtc_hi, wasm_u64x2_extract_lane(vb, 0), wasm_u64x2_extract_lane(vb, 1), vtc_sign);
            }
        }
    }
    if (want_vtc) { *io_vtc_lo = vtc_lo; *io_vtc_hi = vtc_hi; }
}

/* ==========================================================================
 * 3. 2-Lane v128_t SplitMix64 (Native wasm_i64x2_mul!) & GF(2^64) / Cell Ops
 * ========================================================================== */

OCELOT_NOINLINE void wasm_simd128_splitmix64_step_batch(
    uint64_t* io_state, const uint64_t* inc_odd, uint64_t* out_rand, size_t count) noexcept {
    const v128_t c1 = wasm_u64x2_splat(0xBF58476D1CE4E5B9ULL);
    const v128_t c2 = wasm_u64x2_splat(0x94D049BB133111EBULL);
    size_t i = 0;
    for (; i + 2u <= count; i += 2u) {
        const v128_t s = wasm_i64x2_add(wasm_v128_load(io_state + i), wasm_v128_load(inc_odd + i));
        wasm_v128_store(io_state + i, s);
        v128_t z = wasm_i64x2_mul(wasm_v128_xor(s, wasm_u64x2_shr(s, 30)), c1);
        z = wasm_i64x2_mul(wasm_v128_xor(z, wasm_u64x2_shr(z, 27)), c2);
        wasm_v128_store(out_rand + i, wasm_v128_xor(z, wasm_u64x2_shr(z, 31)));
    }
    for (; i < count; ++i) {
        const uint64_t s = io_state[i] + inc_odd[i];
        io_state[i] = s;
        uint64_t z = (s ^ (s >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        out_rand[i] = z ^ (z >> 31);
    }
}

OCELOT_NOINLINE static void tu_gf64_inv8_batch(
    const uint64_t a1_in[8], uint64_t out[8]) noexcept {
    uint64_t pref[8];
    uint64_t acc = 1ULL;
    for (unsigned i = 0; i < 8u; ++i) {
        pref[i] = acc;
        if (a1_in[i] != 0ULL) acc = gf64_mul_wasm(acc, a1_in[i]);
    }
    auto sq_n = [](uint64_t v, unsigned n) noexcept -> uint64_t {
        for (unsigned r = 0; r < n; ++r) v = gf64_sqr_wasm(v);
        return v;
    };
    const uint64_t a1  = acc;
    const uint64_t a2  = gf64_mul_wasm(gf64_sqr_wasm(a1), a1);
    const uint64_t a3  = gf64_mul_wasm(gf64_sqr_wasm(a2), a1);
    const uint64_t a6  = gf64_mul_wasm(sq_n(a3, 3u), a3);
    const uint64_t a7  = gf64_mul_wasm(gf64_sqr_wasm(a6), a1);
    const uint64_t a14 = gf64_mul_wasm(sq_n(a7, 7u), a7);
    const uint64_t a28 = gf64_mul_wasm(sq_n(a14, 14u), a14);
    const uint64_t a56 = gf64_mul_wasm(sq_n(a28, 28u), a28);
    const uint64_t a63 = gf64_mul_wasm(sq_n(a56, 7u), a7);
    uint64_t inv_acc = gf64_sqr_wasm(a63);
    for (int i = 7; i >= 0; --i) {
        const uint64_t x = a1_in[i];
        if (x == 0ULL) {
            out[i] = 0ULL;
        } else {
            out[i] = gf64_mul_wasm(inv_acc, pref[i]);
            inv_acc = gf64_mul_wasm(inv_acc, x);
        }
    }
}

OCELOT_NOINLINE void wasm_simd128_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t count) noexcept {
    if (b == nullptr && count == 8u) { tu_gf64_inv8_batch(a, out); return; }
    for (size_t i = 0; i < count; ++i) out[i] = gf64_mul_wasm(a[i], b[i]);
}

OCELOT_NOINLINE void wasm_simd128_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, uint64_t* io_global_s3, size_t count) noexcept {
    uint64_t acc = io_global_s3 ? *io_global_s3 : 0ULL;
    for (size_t i = 0; i < count; ++i) {
        const uint64_t xi = x[i];
        const uint64_t x3 = gf64_mul_wasm(gf64_sqr_wasm(xi), xi);
        if (out_x3) out_x3[i] = x3;
        acc ^= x3;
    }
    if (io_global_s3) *io_global_s3 = acc;
}

OCELOT_NOINLINE void wasm_simd128_gf64_artin_schreier_batch(
    const uint64_t* h, uint64_t* out_u, uint8_t* out_valid, size_t count) noexcept {
    for (size_t i = 0; i < count; ++i) {
        const uint64_t hi = h[i];
        if ((((hi >> 63) ^ (hi >> 61)) & 1ULL) != 0ULL) {
            out_valid[i] = 0u;
            out_u[i] = 0ULL;
            continue;
        }
        out_valid[i] = 1u;
        out_u[i] =
            kArtinSchreierNib.tbl[0][(hi >>  0) & 0xFu] ^ kArtinSchreierNib.tbl[1][(hi >>  4) & 0xFu] ^
            kArtinSchreierNib.tbl[2][(hi >>  8) & 0xFu] ^ kArtinSchreierNib.tbl[3][(hi >> 12) & 0xFu] ^
            kArtinSchreierNib.tbl[4][(hi >> 16) & 0xFu] ^ kArtinSchreierNib.tbl[5][(hi >> 20) & 0xFu] ^
            kArtinSchreierNib.tbl[6][(hi >> 24) & 0xFu] ^ kArtinSchreierNib.tbl[7][(hi >> 28) & 0xFu] ^
            kArtinSchreierNib.tbl[8][(hi >> 32) & 0xFu] ^ kArtinSchreierNib.tbl[9][(hi >> 36) & 0xFu] ^
            kArtinSchreierNib.tbl[10][(hi >> 40) & 0xFu] ^ kArtinSchreierNib.tbl[11][(hi >> 44) & 0xFu] ^
            kArtinSchreierNib.tbl[12][(hi >> 48) & 0xFu] ^ kArtinSchreierNib.tbl[13][(hi >> 52) & 0xFu] ^
            kArtinSchreierNib.tbl[14][(hi >> 56) & 0xFu] ^ kArtinSchreierNib.tbl[15][(hi >> 60) & 0xFu];
    }
}

OCELOT_NOINLINE void wasm_simd128_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t count, uint64_t syndromes_odd[32]) noexcept {
    for (size_t i = 0; i < count; ++i) {
        const uint64_t xi = x[i];
        if (xi == 0ULL) continue;
        const uint64_t x2 = gf64_sqr_wasm(xi);
        uint64_t p = xi;
        syndromes_odd[0] ^= p;
        for (unsigned j = 1; j < 32u; ++j) {
            p = gf64_mul_wasm(p, x2);
            syndromes_odd[j] ^= p;
        }
    }
}

OCELOT_NOINLINE void wasm_simd128_gf64_mul_scalar_xor_batch(
    uint64_t scalar_c, const uint64_t* src, uint64_t* io_dst, size_t count) noexcept {
    if (scalar_c == 0ULL) return;
    for (size_t i = 0; i < count; ++i) io_dst[i] ^= gf64_mul_wasm(scalar_c, src[i]);
}

OCELOT_NOINLINE void wasm_simd128_cells_combine_homomorphic(
    void* dst_cells, const void* src_cells, size_t cell_count,
    uint32_t cell_stride_bytes, int32_t sign) noexcept {
    uint8_t* dst = static_cast<uint8_t*>(dst_cells);
    const uint8_t* src = static_cast<const uint8_t*>(src_cells);
    if (cell_stride_bytes == 16u || cell_stride_bytes == 32u ||
        cell_stride_bytes == 48u || cell_stride_bytes == 80u) {
        const uint32_t lead16 = (cell_stride_bytes - 16u) >> 4;
        for (size_t c = 0; c < cell_count; ++c, dst += cell_stride_bytes, src += cell_stride_bytes) {
            for (uint32_t b = 0; b < lead16; ++b) {
                const size_t off = static_cast<size_t>(b) * 16u;
                wasm_v128_store(dst + off, wasm_v128_xor(wasm_v128_load(dst + off), wasm_v128_load(src + off)));
            }
            uint8_t* td = dst + cell_stride_bytes - 16u;
            const uint8_t* ts = src + cell_stride_bytes - 16u;
            const v128_t d = wasm_v128_load(td), s = wasm_v128_load(ts);
            const v128_t vx = wasm_v128_xor(d, s);
            const v128_t va = (sign >= 0) ? wasm_i32x4_add(d, s) : wasm_i32x4_sub(d, s);
            wasm_v128_store(td, wasm_i64x2_shuffle(vx, va, 0, 3));
        }
        return;
    }
    const uint32_t xor_words = (cell_stride_bytes - 8u) >> 3;
    for (size_t c = 0; c < cell_count; ++c, dst += cell_stride_bytes, src += cell_stride_bytes) {
        for (uint32_t w = 0; w < xor_words; ++w) {
            uint64_t dv, sv;
            copy_bytes(&dv, dst + w * 8u, sizeof(dv));
            copy_bytes(&sv, src + w * 8u, sizeof(sv));
            dv ^= sv;
            copy_bytes(dst + w * 8u, &dv, sizeof(dv));
        }
        uint32_t dt[2], st[2];
        copy_bytes(dt, dst + cell_stride_bytes - 8u, sizeof(dt));
        copy_bytes(st, src + cell_stride_bytes - 8u, sizeof(st));
        if (sign >= 0) { dt[0] += st[0]; dt[1] += st[1]; }
        else           { dt[0] -= st[0]; dt[1] -= st[1]; }
        copy_bytes(dst + cell_stride_bytes - 8u, dt, sizeof(dt));
    }
}

/* Fused Slot #9: Portable Direct-Scatter + Cell-0 Hoist Q24 Ingestion */
static inline uint64_t tu_load_le64(const uint8_t* p) noexcept {
    return load_le64(p);
}
static inline void tu_prf_eval_batch(
    const OcelotPrfCtx* ctx, const void* keys, size_t count,
    uint64_t* lo, uint64_t* hi, uint32_t* tag, uint64_t* wx,
    uint64_t* vtc_lo, uint64_t* vtc_hi, int32_t vtc_sign) noexcept {
    wasm_simd128_prf_eval_batch(ctx, keys, count, lo, hi, tag, wx, vtc_lo, vtc_hi, vtc_sign);
}
static inline void tu_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, uint64_t* io_s3, size_t n) noexcept {
    wasm_simd128_gf64_cube_batch(x, out_x3, io_s3, n);
}
static inline void tu_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept {
    wasm_simd128_gf64_mul_batch(a, b, out, n);
}
static inline void tu_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t n, uint64_t syn[32]) noexcept {
    wasm_simd128_gf64_pinsketch_accum_d32(x, n, syn);
}
#include "ocelot_generic_ingest_impl.hpp"


/* OCELOT_2.0 (`OC20`) WebAssembly SIMD128 `i8x16.swizzle` Kernels (`Slots 10..13`) */
OCELOT_NOINLINE static void tu_v2_aesenc1_u64x2(
    uint64_t& io_lo, uint64_t& io_hi, uint64_t rk_lo, uint64_t rk_hi) noexcept {
    uint8_t buf[16];
    const v128_t s   = wasm_u64x2_make(io_lo, io_hi);
    const v128_t vrk = wasm_u64x2_make(rk_lo, rk_hi);
    wasm_v128_store(buf, wasm_i8x16_shuffle(s, s, 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11));
    for (unsigned j = 0u; j < 16u; ++j) buf[j] = kAesSbox[buf[j]];
    const v128_t t  = wasm_v128_load(buf);
    const v128_t r1 = wasm_i8x16_shuffle(t, t, 1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12);
    const v128_t r2 = wasm_i8x16_shuffle(t, t, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
    const v128_t r3 = wasm_i8x16_shuffle(t, t, 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);
    const v128_t mc = wasm_v128_xor(wasm_aes_xtime(wasm_v128_xor(t, r1)), wasm_v128_xor(r1, wasm_v128_xor(r2, r3)));
    const v128_t vo = wasm_v128_xor(mc, vrk);
    io_lo = wasm_u64x2_extract_lane(vo, 0);
    io_hi = wasm_u64x2_extract_lane(vo, 1);
}

static inline void tu_v2_xor128(uint8_t* dst, const uint8_t* src) noexcept {
    for (unsigned off = 0u; off < 128u; off += 16u) {
        wasm_v128_store(dst + off, wasm_v128_xor(wasm_v128_load(dst + off), wasm_v128_load(src + off)));
    }
}

static inline void tu_v2_gf256_scale128(uint8_t* io_buf, uint8_t c) noexcept {
    const v128_t tlo = wasm_v128_load(kV2Gf256.mul_lo[c]);
    const v128_t thi = wasm_v128_load(kV2Gf256.mul_hi[c]);
    const v128_t m0f = wasm_i8x16_const_splat(0x0F);
    for (unsigned off = 0u; off < 128u; off += 16u) {
        const v128_t v = wasm_v128_load(io_buf + off);
        const v128_t p = wasm_v128_xor(wasm_i8x16_swizzle(tlo, wasm_v128_and(v, m0f)), wasm_i8x16_swizzle(thi, wasm_u8x16_shr(v, 4)));
        wasm_v128_store(io_buf + off, p);
    }
}

static inline void tu_v2_gf256_mul128_xor(uint8_t* io_dst, const uint8_t* src, uint8_t c) noexcept {
    const v128_t tlo = wasm_v128_load(kV2Gf256.mul_lo[c]);
    const v128_t thi = wasm_v128_load(kV2Gf256.mul_hi[c]);
    const v128_t m0f = wasm_i8x16_const_splat(0x0F);
    for (unsigned off = 0u; off < 128u; off += 16u) {
        const v128_t v = wasm_v128_load(src + off);
        const v128_t p = wasm_v128_xor(wasm_i8x16_swizzle(tlo, wasm_v128_and(v, m0f)), wasm_i8x16_swizzle(thi, wasm_u8x16_shr(v, 4)));
        wasm_v128_store(io_dst + off, wasm_v128_xor(wasm_v128_load(io_dst + off), p));
    }
}

static inline void tu_v2_gf256_mul128_dual_xor(uint8_t* io_a, uint8_t* io_b, const uint8_t* src, uint8_t c) noexcept {
    const v128_t tlo = wasm_v128_load(kV2Gf256.mul_lo[c]);
    const v128_t thi = wasm_v128_load(kV2Gf256.mul_hi[c]);
    const v128_t m0f = wasm_i8x16_const_splat(0x0F);
    for (unsigned off = 0u; off < 128u; off += 16u) {
        const v128_t v = wasm_v128_load(src + off);
        const v128_t p = wasm_v128_xor(wasm_i8x16_swizzle(tlo, wasm_v128_and(v, m0f)), wasm_i8x16_swizzle(thi, wasm_u8x16_shr(v, 4)));
        wasm_v128_store(io_a + off, wasm_v128_xor(wasm_v128_load(io_a + off), p));
        wasm_v128_store(io_b + off, wasm_v128_xor(wasm_v128_load(io_b + off), p));
    }
}

static inline void tu_v2_gf256_mul_xor_bytes(uint8_t c, const uint8_t* src, uint8_t* io_dst, size_t n) noexcept {
    size_t i = 0u;
    if (c == 1u) {
        for (; i + 16u <= n; i += 16u) {
            wasm_v128_store(io_dst + i, wasm_v128_xor(wasm_v128_load(io_dst + i), wasm_v128_load(src + i)));
        }
        for (; i < n; ++i) io_dst[i] ^= src[i];
        return;
    }
    const v128_t tlo = wasm_v128_load(kV2Gf256.mul_lo[c]);
    const v128_t thi = wasm_v128_load(kV2Gf256.mul_hi[c]);
    const v128_t m0f = wasm_i8x16_const_splat(0x0F);
    for (; i + 16u <= n; i += 16u) {
        const v128_t v = wasm_v128_load(src + i);
        const v128_t p = wasm_v128_xor(wasm_i8x16_swizzle(tlo, wasm_v128_and(v, m0f)), wasm_i8x16_swizzle(thi, wasm_u8x16_shr(v, 4)));
        wasm_v128_store(io_dst + i, wasm_v128_xor(wasm_v128_load(io_dst + i), p));
    }
    for (; i < n; ++i) {
        const uint8_t v = src[i];
        io_dst[i] ^= static_cast<uint8_t>(kV2Gf256.mul_lo[c][v & 15u] ^ kV2Gf256.mul_hi[c][v >> 4u]);
    }
}

static inline void tu_v2_aff_qword_to_nibble_luts(uint64_t A, uint8_t out_lo[16], uint8_t out_hi[16]) noexcept;

static inline uint32_t tu_v2_gf4_nullspace_scan_impl(
    const uint8_t* w8_window,
    const uint8_t stencil_offs[11],
    const uint8_t* const h_in_planes[5],
    const uint64_t aff_mat8x8[5],
    uint32_t count,
    uint16_t* out_hit_offsets,
    uint32_t max_hits) noexcept {
    v128_t tlo[5], thi[5];
    uint8_t lo16[16], hi16[16];
    for (unsigned p = 0u; p < 5u; ++p) {
        tu_v2_aff_qword_to_nibble_luts(aff_mat8x8[p], lo16, hi16);
        tlo[p] = wasm_v128_load(lo16);
        thi[p] = wasm_v128_load(hi16);
    }
    const v128_t m0f   = wasm_i8x16_const_splat(0x0F);
    const v128_t vzero = wasm_i8x16_const_splat(0);
    uint32_t n_hits = 0u;
    for (uint32_t r = 0u; r < count; r += 16u) {
        v128_t acc = wasm_v128_load(w8_window + r + stencil_offs[0]);
        for (unsigned k = 1u; k < 11u; ++k) {
            acc = wasm_v128_xor(acc, wasm_v128_load(w8_window + r + stencil_offs[k]));
        }
        for (unsigned p = 0u; p < 5u; ++p) {
            const v128_t hv = wasm_v128_load(h_in_planes[p] + r);
            const v128_t pr = wasm_v128_xor(wasm_i8x16_swizzle(tlo[p], wasm_v128_and(hv, m0f)), wasm_i8x16_swizzle(thi[p], wasm_u8x16_shr(hv, 4)));
            acc = wasm_v128_xor(acc, pr);
        }
        uint32_t mask = static_cast<uint32_t>(wasm_i8x16_bitmask(wasm_i8x16_eq(acc, vzero)));
        if (r + 16u > count) mask &= (1u << (count - r)) - 1u;
        if (mask != 0u) {
            for (unsigned b = 0u; b < 16u; ++b) {
                if (((mask >> b) & 1u) != 0u && n_hits < max_hits) {
                    out_hit_offsets[n_hits++] = static_cast<uint16_t>(r + b);
                }
            }
        }
    }
    return n_hits;
}
#include "ocelot_v2_generic_impl.hpp"

static constexpr OcelotKernelTable kWasmSimd128Kernels = {
    OCELOT_ISA_WASM_SIMD128,
    "WASM_SIMD128",
    &wasm_simd128_prf_eval_batch,
    &wasm_simd128_splitmix64_step_batch,
    &wasm_simd128_gf64_mul_batch,
    &wasm_simd128_gf64_cube_batch,
    &wasm_simd128_gf64_artin_schreier_batch,
    &wasm_simd128_gf64_pinsketch_accum_d32,
    &wasm_simd128_gf64_mul_scalar_xor_batch,
    &wasm_simd128_cells_combine_homomorphic,
    &tu_ingest_q24_stream,
    &tu_v2_feistel_vtc_batch,
    &tu_v2_sr_irs_encode_planes128,
    &tu_v2_gf256_mul_xor_batch,
    &tu_v2_gf4_nullspace_scan
};

} // namespace wasm_simd128_impl
} // namespace

const OcelotKernelTable* ocelot_get_kernels_wasm_simd128() noexcept {
    return &wasm_simd128_impl::kWasmSimd128Kernels;
}

} // namespace ocelot
