/*
 * Ocelot Portable WebAssembly SIMD128 Kernel TU (`OCELOT_ISA_WASM_SIMD128`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Scoped flags: -msimd128
 *   - Constant-time in-register GF((2^4)^2) wasm_i8x16_swizzle dual-block AES-128-MMO (0 S-box memory loads)
 *   - 2-lane v128_t SipHash-2-4-128 & native wasm_i64x2_mul SplitMix64
 *   - 8-lane u16x8 byte-sliced Karatsuba GF(2^64) (0x1B) + 2-lane Frobenius squaring + 16-lane swizzle scalar MAC
 *   - Persistent 4-slot branchless i64.clz + v128_t Q24 streaming ingestion engine
 */

#include "../internal/ocelot_kernels.hpp"
#if defined(__wasm__) || defined(__wasm32__) || defined(__wasm64__) || defined(__wasm_simd128__)
#include "../internal/ocelot_q24_tables.hpp"
#include "../internal/ocelot_sync_tables.hpp"
#include "../internal/ocelot_sync_internal.hpp"
#include <wasm_simd128.h>
#include <string.h>

#if defined(__clang__)
#  pragma clang attribute push(__attribute__((target("simd128"))), apply_to=function)
#endif

#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_WASM_ALWAYS_INLINE __attribute__((always_inline)) inline
#else
#  define OCELOT_WASM_ALWAYS_INLINE inline
#endif

#if defined(__clang__)
#  define OCELOT_WASM_NO_AUTOVEC _Pragma("clang loop vectorize(disable) interleave(disable)")
#elif defined(__GNUC__) && (__GNUC__ >= 14)
#  define OCELOT_WASM_NO_AUTOVEC _Pragma("GCC novector")
#else
#  define OCELOT_WASM_NO_AUTOVEC
#endif

#if !defined(OCELOT_WASM_SWIZZLE_DEFINED)
#define OCELOT_WASM_SWIZZLE_DEFINED 1
static inline __attribute__((always_inline)) v128_t ocelot_wasm_swizzle(v128_t lut, v128_t idx) noexcept {
#if defined(__wasm_relaxed_simd__)
    return wasm_i8x16_relaxed_swizzle(lut, idx);
#else
    return wasm_i8x16_swizzle(lut, idx);
#endif
}
#define OCELOT_WASM_SWIZZLE(lut, idx) ocelot_wasm_swizzle((lut), (idx))
#endif

namespace ocelot {

#include "ocelot_sync_haar_wasm_impl.hpp"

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

template <typename T>
static OCELOT_WASM_ALWAYS_INLINE T* wasm_opaque_ptr(T* p) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(p));
#endif
    return p;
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
 * 1. GF(2^64) (0x1B): 2-Lane Frobenius Squaring, 8-Lane Byte-Sliced Karatsuba,
 *    and 16-Lane Transposed Nibble-Swizzle Linear Maps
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

static OCELOT_WASM_ALWAYS_INLINE uint64_t gf64_reduce_0x1b(uint64_t L, uint64_t H) noexcept {
    const uint64_t q = H ^ (H << 1);
    return (L ^ kVlut8[(H >> 60) & 7u]) ^ q ^ (q << 3);
}

/* Opus 5.6 0-shuffle 32x32 -> 63-bit carryless product (all swizzle indices < 16). */
static OCELOT_WASM_ALWAYS_INLINE uint64_t clmul32_wasm(uint32_t a, uint32_t b) noexcept {
    const uint64_t b64 = b;
    const v128_t v = wasm_v128_and(wasm_u64x2_make(b64, b64 >> 4u), wasm_i8x16_const_splat(0x0F));
    v128_t e = wasm_i8x16_const_splat(0);
    v128_t o = wasm_i8x16_const_splat(0);
    for (unsigned k = 0u; k < 4u; ++k) {
        const v128_t p = wasm_i64x2_shl(v, 8u * k);
        e = wasm_v128_xor(e, OCELOT_WASM_SWIZZLE(wasm_v128_load(kClmul4Lut[(a >> (8u * k)) & 0xFu]), p));
        o = wasm_v128_xor(o, OCELOT_WASM_SWIZZLE(wasm_v128_load(kClmul4Lut[(a >> (8u * k + 4u)) & 0xFu]), p));
    }
    const uint64_t mid = wasm_u64x2_extract_lane(e, 1) ^ wasm_u64x2_extract_lane(o, 0);
    return wasm_u64x2_extract_lane(e, 0) ^ (mid << 4u) ^ (wasm_u64x2_extract_lane(o, 1) << 8u);
}

static OCELOT_WASM_ALWAYS_INLINE uint64_t gf64_mul_wasm(uint64_t a, uint64_t b) noexcept {
    const uint32_t al = static_cast<uint32_t>(a), ah = static_cast<uint32_t>(a >> 32u);
    const uint32_t bl = static_cast<uint32_t>(b), bh = static_cast<uint32_t>(b >> 32u);
    const uint64_t p0 = clmul32_wasm(al, bl);
    const uint64_t p2 = clmul32_wasm(ah, bh);
    const uint64_t p1 = clmul32_wasm(al ^ ah, bl ^ bh) ^ p0 ^ p2;
    return gf64_reduce_0x1b(p0 ^ (p1 << 32u), p2 ^ (p1 >> 32u));
}

/* Zero-deinterleave 2-wide v128_t GF(2^64) nibble-swizzle linear map:
 * Multiplies TWO GF(2^64) elements in parallel in 16 swizzles (8 swizzles/element, 0 shuffles, 0 memory loads,
 * every swizzle index `& 0x0F < 16`!). */
static OCELOT_WASM_ALWAYS_INLINE v128_t wasm_build_nib_lut16(uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3) noexcept {
    const uint32_t m0 = 0u;
    const uint32_t m1 = static_cast<uint32_t>(b0) * 0x01010101u;
    const uint32_t m2 = static_cast<uint32_t>(b1) * 0x01010101u;
    const uint32_t m3 = m1 ^ m2;
    const uint32_t base = (m0 & 0x000000FFu) | (m1 & 0x0000FF00u) | (m2 & 0x00FF0000u) | (m3 & 0xFF000000u);
    const uint32_t c4 = static_cast<uint32_t>(b2) * 0x01010101u;
    const uint32_t c8 = static_cast<uint32_t>(b3) * 0x01010101u;
    return wasm_u32x4_make(base, base ^ c4, base ^ c8, base ^ c4 ^ c8);
}

struct WasmGf64Map2 {
    v128_t lo[8];
    v128_t hi[8];

    inline void init(uint64_t c) noexcept {
        uint64_t p[8];
        for (unsigned k = 0u; k < 8u; ++k) {
            p[k] = c;
            c = (c << 1u) ^ ((0ULL - (c >> 63u)) & 0x1BULL);
        }
        for (unsigned i = 0u; i < 8u; ++i) {
            const unsigned s = 8u * i;
            lo[i] = wasm_build_nib_lut16(
                static_cast<uint8_t>(p[0] >> s), static_cast<uint8_t>(p[1] >> s),
                static_cast<uint8_t>(p[2] >> s), static_cast<uint8_t>(p[3] >> s));
            hi[i] = wasm_build_nib_lut16(
                static_cast<uint8_t>(p[4] >> s), static_cast<uint8_t>(p[5] >> s),
                static_cast<uint8_t>(p[6] >> s), static_cast<uint8_t>(p[7] >> s));
        }
    }

    OCELOT_WASM_ALWAYS_INLINE v128_t mul_x2(v128_t vx) const noexcept {
        const v128_t m0f = wasm_i8x16_const_splat(0x0F);
        const v128_t xlo = wasm_v128_and(vx, m0f);
        const v128_t xhi = wasm_u8x16_shr(vx, 4);
        v128_t rlo = wasm_v128_xor(OCELOT_WASM_SWIZZLE(lo[0], xlo), OCELOT_WASM_SWIZZLE(hi[0], xhi));
        v128_t rhi = wasm_i64x2_const_splat(0);
#pragma clang loop unroll(full)
        for (unsigned i = 1u; i < 8u; ++i) {
            const v128_t v = wasm_v128_xor(OCELOT_WASM_SWIZZLE(lo[i], xlo), OCELOT_WASM_SWIZZLE(hi[i], xhi));
            rlo = wasm_v128_xor(rlo, wasm_i64x2_shl(v, 8u * i));
            rhi = wasm_v128_xor(rhi, wasm_u64x2_shr(v, 64u - 8u * i));
        }
        const v128_t t = wasm_v128_xor(rhi, wasm_i64x2_shl(rhi, 1));
        return wasm_v128_xor(rlo, wasm_v128_xor(t, wasm_i64x2_shl(t, 3)));
    }
};

static OCELOT_WASM_ALWAYS_INLINE uint64_t gf64_sqr_wasm(uint64_t x) noexcept {
    const v128_t sq_lut = wasm_u8x16_const(
        0x00, 0x01, 0x04, 0x05, 0x10, 0x11, 0x14, 0x15,
        0x40, 0x41, 0x44, 0x45, 0x50, 0x51, 0x54, 0x55);
    const v128_t vx = wasm_u64x2_make(x, 0ULL);
    const v128_t m0F = wasm_i8x16_const_splat(0x0F);
    const v128_t lo = OCELOT_WASM_SWIZZLE(sq_lut, wasm_v128_and(vx, m0F));
    const v128_t hi = OCELOT_WASM_SWIZZLE(sq_lut, wasm_u8x16_shr(vx, 4));
    const v128_t prod = wasm_i8x16_shuffle(lo, hi,
        0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23);
    return gf64_reduce_0x1b(wasm_u64x2_extract_lane(prod, 0), wasm_u64x2_extract_lane(prod, 1));
}

/* 2-lane in-register GF(2^64) Frobenius squaring (0 scalar lane extracts, all swizzle indices < 16!) */
static OCELOT_WASM_ALWAYS_INLINE v128_t gf64_sqr_x2_wasm(v128_t vx) noexcept {
    const v128_t sq_lut = wasm_u8x16_const(
        0x00, 0x01, 0x04, 0x05, 0x10, 0x11, 0x14, 0x15,
        0x40, 0x41, 0x44, 0x45, 0x50, 0x51, 0x54, 0x55);
    const v128_t vlut = wasm_u8x16_const(
        0x00, 0x1B, 0x2D, 0x36, 0x5A, 0x41, 0x77, 0x6C,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);
    const v128_t m0f = wasm_i8x16_const_splat(0x0F);
    const v128_t lo  = OCELOT_WASM_SWIZZLE(sq_lut, wasm_v128_and(vx, m0f));
    const v128_t hi  = OCELOT_WASM_SWIZZLE(sq_lut, wasm_u8x16_shr(vx, 4));
    const v128_t p0  = wasm_i8x16_shuffle(lo, hi, 0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23);
    const v128_t p1  = wasm_i8x16_shuffle(lo, hi, 8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31);
    const v128_t L   = wasm_i64x2_shuffle(p0, p1, 0, 2);
    const v128_t H   = wasm_i64x2_shuffle(p0, p1, 1, 3);
    const v128_t top = wasm_v128_and(wasm_u64x2_shr(H, 60), wasm_i8x16_const_splat(0x07));
    const v128_t red = wasm_v128_and(OCELOT_WASM_SWIZZLE(vlut, top), wasm_u64x2_splat(0xFFULL));
    const v128_t q   = wasm_v128_xor(H, wasm_i64x2_shl(H, 1));
    return wasm_v128_xor(wasm_v128_xor(L, red), wasm_v128_xor(q, wasm_i64x2_shl(q, 3)));
}

/* ==========================================================================
 * 2. 2-Lane v128_t SipHash-2-4-128 & In-Register GF((2^4)^2) Dual-Block AES-128-MMO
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

/* 100% Constant-Time In-Register GF((2^4)^2) OCELOT_WASM_SWIZZLE Single & Dual-Block AES-128-MMO
 * (`0` S-box memory loads, `0` store-forward stalls, 100% bit-exact under `-msimd128` & `-mrelaxed-simd`!) */
OCELOT_NOINLINE void wasm_simd128_gf64_mul_batch(const uint64_t* a, const uint64_t* b, uint64_t* out, size_t count) noexcept;
static inline void tu_v2_gf64_mul_batch(const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept { wasm_simd128_gf64_mul_batch(a, b, out, n); }
#define OCELOT_SYNC_ISA_WASM_SIMD128 1
#include "ocelot_sync_generic_impl.hpp"
#undef OCELOT_SYNC_ISA_WASM_SIMD128

OCELOT_NOINLINE static v128_t aes128_mmo_wasm(const uint8_t rk[11][16], v128_t m) noexcept {
    v128_t s = wasm_v128_xor(m, wasm_v128_load(rk[0]));
    for (unsigned r = 1u; r <= 9u; ++r) {
        s = sync_aesenc_128_wasm(s, wasm_v128_load(rk[r]));
    }
    return wasm_v128_xor(wasm_aes_sub_shift(s), wasm_v128_xor(wasm_v128_load(rk[10]), m));
}

OCELOT_NOINLINE static void aes128_mmo_x8_wasm(
    const uint8_t rk[11][16], const v128_t m[8], v128_t out[8]) noexcept {
    const v128_t vrk0  = wasm_v128_load(rk[0]);
    const v128_t vrk10 = wasm_v128_load(rk[10]);
    v128_t P[8];
    for (unsigned j = 0u; j < 8u; ++j) P[j] = wasm_v128_xor(m[j], vrk0);
    wasm_bp_transpose8(P);
    for (unsigned r = 1u; r <= 9u; ++r) {
        wasm_bp_aesenc8_shared_rk(P, wasm_v128_load(rk[r]));
    }
    wasm_bp_shift_sub8(P);
    wasm_bp_transpose8(P);
    for (unsigned j = 0u; j < 8u; ++j) {
        out[j] = wasm_v128_xor(P[j], wasm_v128_xor(vrk10, m[j]));
    }
}

OCELOT_NOINLINE static void aes128_mmo_x2_wasm(
    const uint8_t rk[11][16], v128_t m0, v128_t m1, v128_t& out0, v128_t& out1) noexcept {
    const v128_t vrk0  = wasm_v128_load(rk[0]);
    const v128_t vrk10 = wasm_v128_load(rk[10]);
    v128_t s0 = wasm_v128_xor(m0, vrk0);
    v128_t s1 = wasm_v128_xor(m1, vrk0);
    for (unsigned r = 1u; r <= 9u; ++r) {
        sync_aesenc_128_x2_wasm(s0, s1, wasm_v128_load(rk[r]));
    }
    v128_t f0, f1;
    wasm_aes_sub_shift_x2(s0, s1, f0, f1);
    out0 = wasm_v128_xor(f0, wasm_v128_xor(vrk10, m0));
    out1 = wasm_v128_xor(f1, wasm_v128_xor(vrk10, m1));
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
        size_t i = 0u;
        for (; i + 8u <= count; i += 8u) {
            v128_t m[8], hb[8];
            for (unsigned j = 0u; j < 8u; ++j) {
                const uint8_t* p = ptr + (i + j) * kb;
                m[j] = (kb == 4u) ? wasm_u64x2_make(static_cast<uint64_t>(load_le32(p)), 0ULL)
                     : (kb == 8u) ? wasm_v128_load64_zero(p)
                                  : wasm_v128_load(p);
            }
            if (out_prng_lo || out_prng_hi || out_tag32_odd) {
                aes128_mmo_x8_wasm(ctx->aes_rk1, m, hb);
                if (kb == 32u) {
                    v128_t m2[8], u[8];
                    for (unsigned j = 0u; j < 8u; ++j) {
                        m2[j] = wasm_v128_xor(hb[j], wasm_v128_load(ptr + (i + j) * 32u + 16u));
                    }
                    aes128_mmo_x8_wasm(ctx->aes_rk2, m2, u);
                    for (unsigned j = 0u; j < 8u; ++j) hb[j] = wasm_v128_xor(u[j], hb[j]);
                }
                for (unsigned j = 0u; j < 8u; ++j) {
                    const uint64_t h_lo = wasm_u64x2_extract_lane(hb[j], 0);
                    const uint64_t h_hi = wasm_u64x2_extract_lane(hb[j], 1);
                    if (out_prng_lo)   out_prng_lo[i + j]   = h_lo;
                    if (out_prng_hi)   out_prng_hi[i + j]   = h_hi | 1ULL;
                    if (out_tag32_odd) out_tag32_odd[i + j] = static_cast<uint32_t>(h_hi >> 32) | 1u;
                }
            }
            if (out_whitened_x0) {
                if (kb == 4u) {
                    for (unsigned j = 0u; j < 8u; ++j) out_whitened_x0[i + j] = static_cast<uint64_t>(load_le32(ptr + (i + j) * 4u));
                } else if (kb == 8u) {
                    for (unsigned j = 0u; j < 8u; ++j) out_whitened_x0[i + j] = load_le64(ptr + (i + j) * 8u);
                } else if (kb == 16u) {
                    v128_t wm[8], wo[8];
                    for (unsigned j = 0u; j < 8u; ++j) wm[j] = wasm_u64x2_make(load_le64(ptr + (i + j) * 16u + 8u), kFeistelPadConst);
                    aes128_mmo_x8_wasm(ctx->aes_rk_vtc, wm, wo);
                    for (unsigned j = 0u; j < 8u; ++j) out_whitened_x0[i + j] = load_le64(ptr + (i + j) * 16u) ^ wasm_u64x2_extract_lane(wo[j], 0);
                } else {
                    v128_t wm[8], wo[8];
                    for (unsigned j = 0u; j < 8u; ++j) wm[j] = wasm_v128_load(ptr + (i + j) * 32u + 8u);
                    aes128_mmo_x8_wasm(ctx->aes_rk_vtc, wm, wo);
                    for (unsigned j = 0u; j < 8u; ++j) {
                        wm[j] = wasm_v128_xor(wo[j], wasm_u64x2_make(load_le64(ptr + (i + j) * 32u + 24u), kFeistelPadConst));
                    }
                    aes128_mmo_x8_wasm(ctx->aes_rk_vtc, wm, wo);
                    for (unsigned j = 0u; j < 8u; ++j) out_whitened_x0[i + j] = load_le64(ptr + (i + j) * 32u) ^ wasm_u64x2_extract_lane(wo[j], 0);
                }
            }
            if (want_vtc) {
                v128_t vb[8];
                aes128_mmo_x8_wasm(ctx->aes_rk_vtc, m, vb);
                if (kb == 32u) {
                    v128_t vm2[8];
                    for (unsigned j = 0u; j < 8u; ++j) {
                        vm2[j] = wasm_v128_xor(wasm_v128_xor(vb[j], wasm_v128_load(ptr + (i + j) * 32u + 16u)), cxor);
                    }
                    aes128_mmo_x8_wasm(ctx->aes_rk_vtc, vm2, vb);
                }
                for (unsigned j = 0u; j < 8u; ++j) {
                    vtc128_add_u64(vtc_lo, vtc_hi, wasm_u64x2_extract_lane(vb[j], 0), wasm_u64x2_extract_lane(vb[j], 1), vtc_sign);
                }
            }
        }
        for (; i + 2u <= count; i += 2u) {
            const uint8_t* p0 = ptr + i * kb;
            const uint8_t* p1 = ptr + (i + 1u) * kb;
            const v128_t m0 = (kb == 4u) ? wasm_u64x2_make(static_cast<uint64_t>(load_le32(p0)), 0ULL)
                            : (kb == 8u) ? wasm_u64x2_make(load_le64(p0), 0ULL)
                                         : wasm_v128_load(p0);
            const v128_t m1 = (kb == 4u) ? wasm_u64x2_make(static_cast<uint64_t>(load_le32(p1)), 0ULL)
                            : (kb == 8u) ? wasm_u64x2_make(load_le64(p1), 0ULL)
                                         : wasm_v128_load(p1);
            if (out_prng_lo || out_prng_hi || out_tag32_odd) {
                v128_t hb0, hb1;
                aes128_mmo_x2_wasm(ctx->aes_rk1, m0, m1, hb0, hb1);
                if (kb == 32u) {
                    const v128_t t0 = hb0, t1 = hb1;
                    v128_t u0, u1;
                    aes128_mmo_x2_wasm(ctx->aes_rk2,
                        wasm_v128_xor(t0, wasm_v128_load(p0 + 16)),
                        wasm_v128_xor(t1, wasm_v128_load(p1 + 16)),
                        u0, u1);
                    hb0 = wasm_v128_xor(u0, t0);
                    hb1 = wasm_v128_xor(u1, t1);
                }
                const uint64_t h0_lo = wasm_u64x2_extract_lane(hb0, 0), h0_hi = wasm_u64x2_extract_lane(hb0, 1);
                const uint64_t h1_lo = wasm_u64x2_extract_lane(hb1, 0), h1_hi = wasm_u64x2_extract_lane(hb1, 1);
                if (out_prng_lo) { out_prng_lo[i] = h0_lo; out_prng_lo[i + 1u] = h1_lo; }
                if (out_prng_hi) { out_prng_hi[i] = h0_hi | 1ULL; out_prng_hi[i + 1u] = h1_hi | 1ULL; }
                if (out_tag32_odd) {
                    out_tag32_odd[i]      = static_cast<uint32_t>(h0_hi >> 32) | 1u;
                    out_tag32_odd[i + 1u] = static_cast<uint32_t>(h1_hi >> 32) | 1u;
                }
            }
            if (out_whitened_x0) {
                if (kb == 4u) {
                    out_whitened_x0[i]      = static_cast<uint64_t>(load_le32(p0));
                    out_whitened_x0[i + 1u] = static_cast<uint64_t>(load_le32(p1));
                } else if (kb == 8u) {
                    out_whitened_x0[i]      = load_le64(p0);
                    out_whitened_x0[i + 1u] = load_le64(p1);
                } else if (kb == 16u) {
                    v128_t w0, w1;
                    aes128_mmo_x2_wasm(ctx->aes_rk_vtc,
                        wasm_u64x2_make(load_le64(p0 + 8), kFeistelPadConst),
                        wasm_u64x2_make(load_le64(p1 + 8), kFeistelPadConst),
                        w0, w1);
                    out_whitened_x0[i]      = load_le64(p0) ^ wasm_u64x2_extract_lane(w0, 0);
                    out_whitened_x0[i + 1u] = load_le64(p1) ^ wasm_u64x2_extract_lane(w1, 0);
                } else {
                    v128_t w0, w1;
                    aes128_mmo_x2_wasm(ctx->aes_rk_vtc, wasm_v128_load(p0 + 8), wasm_v128_load(p1 + 8), w0, w1);
                    aes128_mmo_x2_wasm(ctx->aes_rk_vtc,
                        wasm_v128_xor(w0, wasm_u64x2_make(load_le64(p0 + 24), kFeistelPadConst)),
                        wasm_v128_xor(w1, wasm_u64x2_make(load_le64(p1 + 24), kFeistelPadConst)),
                        w0, w1);
                    out_whitened_x0[i]      = load_le64(p0) ^ wasm_u64x2_extract_lane(w0, 0);
                    out_whitened_x0[i + 1u] = load_le64(p1) ^ wasm_u64x2_extract_lane(w1, 0);
                }
            }
            if (want_vtc) {
                v128_t vb0, vb1;
                aes128_mmo_x2_wasm(ctx->aes_rk_vtc, m0, m1, vb0, vb1);
                if (kb == 32u) {
                    aes128_mmo_x2_wasm(ctx->aes_rk_vtc,
                        wasm_v128_xor(wasm_v128_xor(vb0, wasm_v128_load(p0 + 16)), cxor),
                        wasm_v128_xor(wasm_v128_xor(vb1, wasm_v128_load(p1 + 16)), cxor),
                        vb0, vb1);
                }
                vtc128_add_u64(vtc_lo, vtc_hi, wasm_u64x2_extract_lane(vb0, 0), wasm_u64x2_extract_lane(vb0, 1), vtc_sign);
                vtc128_add_u64(vtc_lo, vtc_hi, wasm_u64x2_extract_lane(vb1, 0), wasm_u64x2_extract_lane(vb1, 1), vtc_sign);
            }
        }
        for (; i < count; ++i) {
            const uint8_t* p = ptr + i * kb;
            const v128_t m0 = (kb == 4u) ? wasm_u64x2_make(static_cast<uint64_t>(load_le32(p)), 0ULL)
                            : (kb == 8u) ? wasm_u64x2_make(load_le64(p), 0ULL)
                                         : wasm_v128_load(p);
            if (out_prng_lo || out_prng_hi || out_tag32_odd) {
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
            }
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
 * 3. 2-Lane v128_t SplitMix64 & Batched Vectorized GF(2^64) / Cell Kernels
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
    for (size_t i = 0u; i < count; ++i) {
        out[i] = gf64_mul_wasm(a[i], b[i]);
    }
}

OCELOT_NOINLINE void wasm_simd128_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, size_t count) noexcept {
    size_t i = 0u;
    for (; i + 2u <= count; i += 2u) {
        const v128_t vx  = wasm_v128_load(x + i);
        const v128_t vx2 = gf64_sqr_x2_wasm(vx);
        out_x3[i]      = gf64_mul_wasm(wasm_u64x2_extract_lane(vx, 0), wasm_u64x2_extract_lane(vx2, 0));
        out_x3[i + 1u] = gf64_mul_wasm(wasm_u64x2_extract_lane(vx, 1), wasm_u64x2_extract_lane(vx2, 1));
    }
    for (; i < count; ++i) {
        const uint64_t xi = x[i];
        out_x3[i] = gf64_mul_wasm(xi, gf64_sqr_wasm(xi));
    }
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

/* 2-Lane Dual-Chain WasmGf64Map2 PinSketch-32 Accumulator:
 * Computes 32 odd powers {u^1, u^3, ..., u^63} using ONE 2-lane linear map M8(u^8)
 * stepping A_k = [u^(8k+1), u^(8k+3)] and B_k = [u^(8k+5), u^(8k+7)] independently in parallel
 * (8 swizzles/power, 0 shuffles, 0 table memory loads, 16 in-register v128_t accumulators!). */
OCELOT_NOINLINE void wasm_simd128_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t count, uint64_t syndromes_odd[32]) noexcept {
    v128_t syn[16];
    for (unsigned k = 0u; k < 16u; ++k) {
        syn[k] = wasm_v128_load(syndromes_odd + 2u * k);
    }

    WasmGf64Map2 m8;
    for (size_t i = 0u; i < count; ++i) {
        const uint64_t u1 = x[i];
        if (u1 == 0ULL) continue;

        const uint64_t u2 = gf64_sqr_wasm(u1);
        const uint64_t u4 = gf64_sqr_wasm(u2);
        const uint64_t u8 = gf64_sqr_wasm(u4);
        const uint64_t u3 = gf64_mul_wasm(u1, u2);
        const uint64_t u5 = gf64_mul_wasm(u1, u4);
        const uint64_t u7 = gf64_mul_wasm(u3, u4);

        v128_t va = wasm_u64x2_make(u1, u3);
        v128_t vb = wasm_u64x2_make(u5, u7);
        syn[0] = wasm_v128_xor(syn[0], va);
        syn[1] = wasm_v128_xor(syn[1], vb);

        m8.init(u8);
#pragma clang loop unroll(full)
        for (unsigned g = 1u; g < 8u; ++g) {
            va = m8.mul_x2(va);
            vb = m8.mul_x2(vb);
            syn[2u * g]      = wasm_v128_xor(syn[2u * g], va);
            syn[2u * g + 1u] = wasm_v128_xor(syn[2u * g + 1u], vb);
        }
    }

    for (unsigned k = 0u; k < 16u; ++k) {
        wasm_v128_store(syndromes_odd + 2u * k, syn[k]);
    }
}

OCELOT_NOINLINE void wasm_simd128_gf64_mul_scalar_xor_batch(
    uint64_t scalar_c, const uint64_t* src, uint64_t* io_dst, size_t count) noexcept {
    if (scalar_c == 0ULL || count == 0u) return;
    if (scalar_c == 1ULL) {
        size_t i = 0u;
        for (; i + 2u <= count; i += 2u) {
            wasm_v128_store(io_dst + i, wasm_v128_xor(wasm_v128_load(io_dst + i), wasm_v128_load(src + i)));
        }
        for (; i < count; ++i) io_dst[i] ^= src[i];
        return;
    }
    WasmGf64Map2 map;
    map.init(scalar_c);
    size_t i = 0u;
    for (; i + 4u <= count; i += 4u) {
        const v128_t p0 = map.mul_x2(wasm_v128_load(src + i));
        const v128_t p1 = map.mul_x2(wasm_v128_load(src + i + 2u));
        wasm_v128_store(io_dst + i,      wasm_v128_xor(wasm_v128_load(io_dst + i), p0));
        wasm_v128_store(io_dst + i + 2u, wasm_v128_xor(wasm_v128_load(io_dst + i + 2u), p1));
    }
    for (; i + 2u <= count; i += 2u) {
        const v128_t p0 = map.mul_x2(wasm_v128_load(src + i));
        wasm_v128_store(io_dst + i, wasm_v128_xor(wasm_v128_load(io_dst + i), p0));
    }
    for (; i < count; ++i) {
        io_dst[i] ^= gf64_mul_wasm(scalar_c, src[i]);
    }
}

OCELOT_NOINLINE void wasm_simd128_cells_combine_homomorphic(
    void* dst_cells, const void* src_cells, size_t cell_count,
    uint32_t cell_stride_bytes, int32_t sign) noexcept {
    uint8_t* dst = static_cast<uint8_t*>(dst_cells);
    const uint8_t* src = static_cast<const uint8_t*>(src_cells);
    if (cell_stride_bytes == 32u || cell_stride_bytes == 48u || cell_stride_bytes == 80u) {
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

/* ==========================================================================
 * 4. Fused Slot #9: Persistent 4-Slot Branchless i64.clz + v128_t Q24 Ingestion
 * ========================================================================== */

static constexpr size_t kWasmStage = 64u;

template <uint32_t NumWords>
struct alignas(16) WasmStageBuf {
    uint64_t st[kWasmStage];
    uint64_t inc[kWasmStage];
    uint32_t tag[kWasmStage];
    uint64_t words[kWasmStage][NumWords];
};

static OCELOT_WASM_ALWAYS_INLINE void accum_tc_wasm(uint8_t* dst_tc, uint64_t tc64) noexcept {
    uint32_t cur[2];
    copy_bytes(cur, dst_tc, 8u);
    cur[0] += static_cast<uint32_t>(tc64);
    cur[1] += static_cast<uint32_t>(tc64 >> 32);
    copy_bytes(dst_tc, cur, 8u);
}

template <uint32_t NumWords, uint32_t Stride>
static OCELOT_WASM_ALWAYS_INLINE void accum_cell_ptr_wasm(
    uint8_t* __restrict dst,
    const uint64_t* __restrict w,
    uint64_t tc64) noexcept {
    if constexpr (NumWords == 2u) {
        wasm_v128_store(dst, wasm_v128_xor(wasm_v128_load(dst), wasm_v128_load(w)));
    } else if constexpr (NumWords == 4u) {
        wasm_v128_store(dst +  0u, wasm_v128_xor(wasm_v128_load(dst +  0u), wasm_v128_load(w + 0)));
        wasm_v128_store(dst + 16u, wasm_v128_xor(wasm_v128_load(dst + 16u), wasm_v128_load(w + 2)));
    } else {
        wasm_v128_store(dst +  0u, wasm_v128_xor(wasm_v128_load(dst +  0u), wasm_v128_load(w + 0)));
        wasm_v128_store(dst + 16u, wasm_v128_xor(wasm_v128_load(dst + 16u), wasm_v128_load(w + 2)));
        wasm_v128_store(dst + 32u, wasm_v128_xor(wasm_v128_load(dst + 32u), wasm_v128_load(w + 4)));
        wasm_v128_store(dst + 48u, wasm_v128_xor(wasm_v128_load(dst + 48u), wasm_v128_load(w + 6)));
    }
    accum_tc_wasm(dst + (Stride - 8u), tc64);
}

template <uint32_t SchedId>
static OCELOT_WASM_ALWAYS_INLINE uint64_t next_cell_q24_raw_wasm(
    uint32_t idx,
    uint64_t u_rand) noexcept {
    constexpr const uint64_t* E =
        (SchedId == kSchedBeta120) ? kSchedE_Beta120 :
        (SchedId == kSchedBeta162) ? kSchedE_Beta162 : kSchedE_Beta150Est;
    constexpr const uint16_t* M =
        (SchedId == kSchedBeta120) ? kSchedM_Beta120 :
        (SchedId == kSchedBeta162) ? kSchedM_Beta162 : kSchedM_Beta150Est;
    constexpr uint32_t TwoC = (SchedId == kSchedBeta162) ? 3u : 2u;
    constexpr uint64_t kBias = static_cast<uint64_t>(TwoC - 2u) << 24;

    if (__builtin_expect((u_rand >> 56) != 0ULL, 1)) {
        const uint32_t e = static_cast<uint32_t>(__builtin_clzll(u_rand));
        const uint32_t m = static_cast<uint32_t>(((u_rand << e) >> 55) & 0xFFULL);
        const uint64_t inv_u_q24 = (E[e] * static_cast<uint64_t>(M[m])) >> 15;
        const uint64_t two_i_c = 2ULL * static_cast<uint64_t>(idx) + static_cast<uint64_t>(TwoC);
        return (two_i_c * inv_u_q24 - kBias) >> 25;
    }
    return static_cast<uint64_t>(next_cell_q24(idx, u_rand, E, M, TwoC));
}

template <uint32_t NumWords>
OCELOT_NOINLINE void stage_prepare_wasm(
    WasmStageBuf<NumWords>* sb,
    const OcelotPrfCtx* prf_ctx,
    const uint8_t* cptr,
    size_t ch,
    int32_t sign,
    uint32_t upper_limbs,
    uint32_t want_pinsketch,
    uint64_t* io_vtc_lo,
    uint64_t* io_vtc_hi,
    uint64_t* io_pinsketch_odd) noexcept {
    const uint32_t kb = prf_ctx->key_bytes;
    const uint32_t num_val = 1u + upper_limbs;
    alignas(16) uint64_t wx[kWasmStage];
    alignas(16) uint64_t wx_cube[kWasmStage];

    wasm_simd128_prf_eval_batch(prf_ctx, cptr, ch, sb->st, sb->inc, sb->tag, wx, io_vtc_lo, io_vtc_hi, sign);
    wasm_simd128_gf64_cube_batch(wx, wx_cube, ch);
    if (want_pinsketch && io_pinsketch_odd) {
        wasm_simd128_gf64_pinsketch_accum_d32(wx, ch, io_pinsketch_odd);
    }
    if (upper_limbs == 0u) {
        size_t i = 0u;
        for (; i + 2u <= ch; i += 2u) {
            const v128_t v0 = wasm_v128_load(wx + i);
            const v128_t v1 = wasm_v128_load(wx_cube + i);
            wasm_v128_store(sb->words[i + 0u], wasm_i64x2_shuffle(v0, v1, 0, 2));
            wasm_v128_store(sb->words[i + 1u], wasm_i64x2_shuffle(v0, v1, 1, 3));
        }
        for (; i < ch; ++i) {
            sb->words[i][0] = wx[i];
            sb->words[i][1] = wx_cube[i];
        }
    } else if constexpr (NumWords >= 4u) {
        constexpr uint32_t kMaxUpper = (NumWords >= 8u) ? 3u : 1u;
        const uint32_t ul = (upper_limbs <= kMaxUpper) ? upper_limbs : kMaxUpper;
        alignas(16) uint64_t uv[3][kWasmStage];
        alignas(16) uint64_t um[3][kWasmStage];
        for (uint32_t l = 0; l < ul; ++l) {
            OCELOT_WASM_NO_AUTOVEC
            for (size_t i = 0; i < ch; ++i) {
                uv[l][i] = load_le64(cptr + i * kb + 8u * (1u + l));
            }
            wasm_simd128_gf64_mul_batch(wx, uv[l], um[l], ch);
        }
        OCELOT_WASM_NO_AUTOVEC
        for (size_t i = 0; i < ch; ++i) {
            sb->words[i][0] = wx[i];
            for (uint32_t l = 0; l < ul; ++l) sb->words[i][1u + l] = uv[l][i];
            sb->words[i][num_val] = wx_cube[i];
            for (uint32_t l = 0; l < ul; ++l) sb->words[i][num_val + 1u + l] = um[l][i];
        }
    } else {
        (void)num_val;
    }
    if (sign < 0) {
        OCELOT_WASM_NO_AUTOVEC
        for (size_t i = 0; i < ch; ++i) sb->tag[i] = 0u - sb->tag[i];
    }
}

template <uint32_t NumWords, uint32_t Stride>
OCELOT_NOINLINE void flush_cell0_chunk_wasm(
    const WasmStageBuf<NumWords>* sb,
    size_t ch,
    uint32_t signed_cnt,
    uint8_t* io_cells) noexcept {
    uint32_t c0_tag = 0u;
    OCELOT_WASM_NO_AUTOVEC
    for (size_t i = 0; i < ch; ++i) {
        c0_tag += sb->tag[i];
    }
    if constexpr (NumWords == 2u) {
        v128_t v0 = wasm_i8x16_const_splat(0);
        for (size_t i = 0; i < ch; ++i) {
            v0 = wasm_v128_xor(v0, wasm_v128_load(sb->words[i]));
        }
        wasm_v128_store(io_cells, wasm_v128_xor(wasm_v128_load(io_cells), v0));
    } else if constexpr (NumWords == 4u) {
        v128_t v0 = wasm_i8x16_const_splat(0), v1 = wasm_i8x16_const_splat(0);
        for (size_t i = 0; i < ch; ++i) {
            v0 = wasm_v128_xor(v0, wasm_v128_load(sb->words[i] + 0));
            v1 = wasm_v128_xor(v1, wasm_v128_load(sb->words[i] + 2));
        }
        wasm_v128_store(io_cells +  0u, wasm_v128_xor(wasm_v128_load(io_cells +  0u), v0));
        wasm_v128_store(io_cells + 16u, wasm_v128_xor(wasm_v128_load(io_cells + 16u), v1));
    } else {
        v128_t v0 = wasm_i8x16_const_splat(0), v1 = wasm_i8x16_const_splat(0);
        v128_t v2 = wasm_i8x16_const_splat(0), v3 = wasm_i8x16_const_splat(0);
        for (size_t i = 0; i < ch; ++i) {
            v0 = wasm_v128_xor(v0, wasm_v128_load(sb->words[i] + 0));
            v1 = wasm_v128_xor(v1, wasm_v128_load(sb->words[i] + 2));
            v2 = wasm_v128_xor(v2, wasm_v128_load(sb->words[i] + 4));
            v3 = wasm_v128_xor(v3, wasm_v128_load(sb->words[i] + 6));
        }
        wasm_v128_store(io_cells +  0u, wasm_v128_xor(wasm_v128_load(io_cells +  0u), v0));
        wasm_v128_store(io_cells + 16u, wasm_v128_xor(wasm_v128_load(io_cells + 16u), v1));
        wasm_v128_store(io_cells + 32u, wasm_v128_xor(wasm_v128_load(io_cells + 32u), v2));
        wasm_v128_store(io_cells + 48u, wasm_v128_xor(wasm_v128_load(io_cells + 48u), v3));
    }
    const uint64_t tc64 = static_cast<uint64_t>(c0_tag) |
        (static_cast<uint64_t>(static_cast<uint32_t>(ch) * signed_cnt) << 32);
    accum_tc_wasm(io_cells + (Stride - 8u), tc64);
}

static OCELOT_WASM_ALWAYS_INLINE v128_t splitmix64_step_x2_wasm(v128_t& st, v128_t inc, v128_t c1, v128_t c2) noexcept {
    st = wasm_i64x2_add(st, inc);
    v128_t z = wasm_i64x2_mul(wasm_v128_xor(st, wasm_u64x2_shr(st, 30)), c1);
    z = wasm_i64x2_mul(wasm_v128_xor(z, wasm_u64x2_shr(z, 27)), c2);
    return wasm_v128_xor(z, wasm_u64x2_shr(z, 31));
}

template <uint32_t SchedId, uint32_t NumWords, uint32_t Stride>
OCELOT_NOINLINE void ingest_loop_wasm(
    const OcelotPrfCtx* prf_ctx,
    const uint8_t* ptr,
    size_t key_count,
    int32_t sign,
    uint32_t max_cells,
    uint32_t upper_limbs,
    uint32_t want_pinsketch,
    uint8_t* __restrict io_cells,
    uint64_t* io_vtc_lo,
    uint64_t* io_vtc_hi,
    uint64_t* io_pinsketch_odd) noexcept {
    const uint32_t kb = prf_ctx->key_bytes;
    const uint32_t signed_cnt = (sign >= 0) ? 1u : UINT32_C(0xFFFFFFFF);
    const uint64_t cnt_hi64 = static_cast<uint64_t>(signed_cnt) << 32;
    const uint64_t max_cells64 = static_cast<uint64_t>(max_cells);
    const v128_t sm_c1 = wasm_u64x2_splat(0xBF58476D1CE4E5B9ULL);
    const v128_t sm_c2 = wasm_u64x2_splat(0x94D049BB133111EBULL);

    WasmStageBuf<NumWords> sb_raw;
    WasmStageBuf<NumWords>& sb = *wasm_opaque_ptr(&sb_raw);

    alignas(16) uint64_t sv_st[4], sv_inc[4], sv_tc[4];
    uint32_t sv_idx[4];
    alignas(16) uint64_t sv_w_raw[4][NumWords];
    uint64_t (*sv_w)[NumWords] = wasm_opaque_ptr(sv_w_raw);
    uint32_t active = 0u;

    for (size_t base = 0; base < key_count; base += kWasmStage) {
        const size_t ch = ((key_count - base) > kWasmStage) ? kWasmStage : (key_count - base);
        stage_prepare_wasm<NumWords>(
            &sb, prf_ctx, ptr + base * kb, ch, sign, upper_limbs,
            want_pinsketch, io_vtc_lo, io_vtc_hi, io_pinsketch_odd);

        flush_cell0_chunk_wasm<NumWords, Stride>(&sb, ch, signed_cnt, io_cells);
        if (max_cells <= 1u) continue;

        size_t pos = 0u;
        while (active < 4u && pos < ch) {
            sv_st[active]  = sb.st[pos];
            sv_inc[active] = sb.inc[pos];
            sv_tc[active]  = static_cast<uint64_t>(sb.tag[pos]) | cnt_hi64;
            sv_idx[active] = 0u;
            for (uint32_t w = 0; w < NumWords; ++w) sv_w[active][w] = sb.words[pos][w];
            ++active;
            ++pos;
        }

        if (active == 4u) {
            v128_t vst01  = wasm_v128_load(sv_st + 0),  vst23  = wasm_v128_load(sv_st + 2);
            v128_t vinc01 = wasm_v128_load(sv_inc + 0), vinc23 = wasm_v128_load(sv_inc + 2);
            uint32_t idx0 = sv_idx[0], idx1 = sv_idx[1], idx2 = sv_idx[2], idx3 = sv_idx[3];
            uint64_t tc0 = sv_tc[0], tc1 = sv_tc[1], tc2 = sv_tc[2], tc3 = sv_tc[3];

            if constexpr (NumWords == 2u) {
                v128_t vw0 = wasm_v128_load(sv_w[0]), vw1 = wasm_v128_load(sv_w[1]);
                v128_t vw2 = wasm_v128_load(sv_w[2]), vw3 = wasm_v128_load(sv_w[3]);

                while (pos + 4u <= ch) {
                    const v128_t vu01 = splitmix64_step_x2_wasm(vst01, vinc01, sm_c1, sm_c2);
                    const v128_t vu23 = splitmix64_step_x2_wasm(vst23, vinc23, sm_c1, sm_c2);

                    const uint64_t nx0 = next_cell_q24_raw_wasm<SchedId>(idx0, wasm_u64x2_extract_lane(vu01, 0));
                    const uint64_t nx1 = next_cell_q24_raw_wasm<SchedId>(idx1, wasm_u64x2_extract_lane(vu01, 1));
                    const uint64_t nx2 = next_cell_q24_raw_wasm<SchedId>(idx2, wasm_u64x2_extract_lane(vu23, 0));
                    const uint64_t nx3 = next_cell_q24_raw_wasm<SchedId>(idx3, wasm_u64x2_extract_lane(vu23, 1));

#define OCELOT_WASM_STEP2(VST, VINC, LANE, IDX, VW, TC, NX) \
                    if (__builtin_expect((NX) < max_cells64, 1)) { \
                        IDX = static_cast<uint32_t>(NX); \
                        uint8_t* d_ = io_cells + static_cast<size_t>(NX) * Stride; \
                        wasm_v128_store(d_, wasm_v128_xor(wasm_v128_load(d_), VW)); \
                        accum_tc_wasm(d_ + (Stride - 8u), TC); \
                    } else { \
                        VST  = wasm_u64x2_replace_lane(VST, LANE, sb.st[pos]); \
                        VINC = wasm_u64x2_replace_lane(VINC, LANE, sb.inc[pos]); \
                        TC   = static_cast<uint64_t>(sb.tag[pos]) | cnt_hi64; \
                        IDX  = 0u; \
                        VW   = wasm_v128_load(sb.words[pos]); \
                        ++pos; \
                    }
                    OCELOT_WASM_STEP2(vst01, vinc01, 0, idx0, vw0, tc0, nx0)
                    OCELOT_WASM_STEP2(vst01, vinc01, 1, idx1, vw1, tc1, nx1)
                    OCELOT_WASM_STEP2(vst23, vinc23, 0, idx2, vw2, tc2, nx2)
                    OCELOT_WASM_STEP2(vst23, vinc23, 1, idx3, vw3, tc3, nx3)
#undef OCELOT_WASM_STEP2
                }
                wasm_v128_store(sv_st + 0, vst01);  wasm_v128_store(sv_st + 2, vst23);
                wasm_v128_store(sv_inc + 0, vinc01); wasm_v128_store(sv_inc + 2, vinc23);
                sv_idx[0] = idx0; sv_idx[1] = idx1; sv_idx[2] = idx2; sv_idx[3] = idx3;
                sv_tc[0] = tc0; sv_tc[1] = tc1; sv_tc[2] = tc2; sv_tc[3] = tc3;
                wasm_v128_store(sv_w[0], vw0); wasm_v128_store(sv_w[1], vw1);
                wasm_v128_store(sv_w[2], vw2); wasm_v128_store(sv_w[3], vw3);
            } else {
                const uint64_t* wp0 = sv_w[0];
                const uint64_t* wp1 = sv_w[1];
                const uint64_t* wp2 = sv_w[2];
                const uint64_t* wp3 = sv_w[3];

                while (pos + 4u <= ch) {
                    const v128_t vu01 = splitmix64_step_x2_wasm(vst01, vinc01, sm_c1, sm_c2);
                    const v128_t vu23 = splitmix64_step_x2_wasm(vst23, vinc23, sm_c1, sm_c2);

                    const uint64_t nx0 = next_cell_q24_raw_wasm<SchedId>(idx0, wasm_u64x2_extract_lane(vu01, 0));
                    const uint64_t nx1 = next_cell_q24_raw_wasm<SchedId>(idx1, wasm_u64x2_extract_lane(vu01, 1));
                    const uint64_t nx2 = next_cell_q24_raw_wasm<SchedId>(idx2, wasm_u64x2_extract_lane(vu23, 0));
                    const uint64_t nx3 = next_cell_q24_raw_wasm<SchedId>(idx3, wasm_u64x2_extract_lane(vu23, 1));

#define OCELOT_WASM_STEPP(VST, VINC, LANE, IDX, WP, TC, NX) \
                    if (__builtin_expect((NX) < max_cells64, 1)) { \
                        IDX = static_cast<uint32_t>(NX); \
                        accum_cell_ptr_wasm<NumWords, Stride>( \
                            io_cells + static_cast<size_t>(NX) * Stride, WP, TC); \
                    } else { \
                        VST  = wasm_u64x2_replace_lane(VST, LANE, sb.st[pos]); \
                        VINC = wasm_u64x2_replace_lane(VINC, LANE, sb.inc[pos]); \
                        TC   = static_cast<uint64_t>(sb.tag[pos]) | cnt_hi64; \
                        IDX  = 0u; \
                        WP   = sb.words[pos]; \
                        ++pos; \
                    }
                    OCELOT_WASM_STEPP(vst01, vinc01, 0, idx0, wp0, tc0, nx0)
                    OCELOT_WASM_STEPP(vst01, vinc01, 1, idx1, wp1, tc1, nx1)
                    OCELOT_WASM_STEPP(vst23, vinc23, 0, idx2, wp2, tc2, nx2)
                    OCELOT_WASM_STEPP(vst23, vinc23, 1, idx3, wp3, tc3, nx3)
#undef OCELOT_WASM_STEPP
                }
                wasm_v128_store(sv_st + 0, vst01);  wasm_v128_store(sv_st + 2, vst23);
                wasm_v128_store(sv_inc + 0, vinc01); wasm_v128_store(sv_inc + 2, vinc23);
                sv_idx[0] = idx0; sv_idx[1] = idx1; sv_idx[2] = idx2; sv_idx[3] = idx3;
                sv_tc[0] = tc0; sv_tc[1] = tc1; sv_tc[2] = tc2; sv_tc[3] = tc3;
                alignas(16) uint64_t tmp_w_raw[4][NumWords];
                uint64_t (*tmp_w)[NumWords] = wasm_opaque_ptr(tmp_w_raw);
                const uint64_t* wps[4] = {wp0, wp1, wp2, wp3};
                OCELOT_WASM_NO_AUTOVEC
                for (unsigned s = 0; s < 4u; ++s) {
                    for (uint32_t w = 0; w < NumWords; ++w) tmp_w[s][w] = wps[s][w];
                }
                OCELOT_WASM_NO_AUTOVEC
                for (unsigned s = 0; s < 4u; ++s) {
                    for (uint32_t w = 0; w < NumWords; ++w) sv_w[s][w] = tmp_w[s][w];
                }
            }
        }

        while (active == 4u && pos < ch) {
            uint64_t nx[4];
            OCELOT_WASM_NO_AUTOVEC
            for (unsigned s = 0; s < 4u; ++s) {
                nx[s] = next_cell_q24_raw_wasm<SchedId>(sv_idx[s], splitmix64_step_one(sv_st[s], sv_inc[s]));
            }
            OCELOT_WASM_NO_AUTOVEC
            for (unsigned s = 0; s < 4u; ++s) {
                if (nx[s] < max_cells64) {
                    sv_idx[s] = static_cast<uint32_t>(nx[s]);
                    accum_cell_ptr_wasm<NumWords, Stride>(
                        io_cells + static_cast<size_t>(nx[s]) * Stride, sv_w[s], sv_tc[s]);
                } else if (pos < ch) {
                    sv_st[s]  = sb.st[pos];
                    sv_inc[s] = sb.inc[pos];
                    sv_tc[s]  = static_cast<uint64_t>(sb.tag[pos]) | cnt_hi64;
                    sv_idx[s] = 0u;
                    for (uint32_t w = 0; w < NumWords; ++w) sv_w[s][w] = sb.words[pos][w];
                    ++pos;
                } else {
                    sv_idx[s] = max_cells;
                    active = 3u;
                }
            }
            if (active < 4u) {
                uint32_t wpos = 0u;
                OCELOT_WASM_NO_AUTOVEC
                for (unsigned s = 0; s < 4u; ++s) {
                    if (sv_idx[s] < max_cells) {
                        if (wpos != s) {
                            sv_st[wpos] = sv_st[s]; sv_inc[wpos] = sv_inc[s];
                            sv_tc[wpos] = sv_tc[s]; sv_idx[wpos] = sv_idx[s];
                            for (uint32_t w = 0; w < NumWords; ++w) sv_w[wpos][w] = sv_w[s][w];
                        }
                        ++wpos;
                    }
                }
                active = wpos;
            }
        }
    }

    OCELOT_WASM_NO_AUTOVEC
    for (uint32_t s = 0; s < active; ++s) {
        uint32_t idx = sv_idx[s];
        uint64_t ls = sv_st[s], li = sv_inc[s];
        const uint64_t tc = sv_tc[s];
        for (;;) {
            const uint64_t nx = next_cell_q24_raw_wasm<SchedId>(idx, splitmix64_step_one(ls, li));
            if (nx >= max_cells64) break;
            idx = static_cast<uint32_t>(nx);
            accum_cell_ptr_wasm<NumWords, Stride>(
                io_cells + static_cast<size_t>(nx) * Stride, sv_w[s], tc);
        }
    }
}

template <uint32_t NumWords, uint32_t Stride>
static OCELOT_WASM_ALWAYS_INLINE void dispatch_ingest_sched_wasm(
    uint32_t sched_id,
    const OcelotPrfCtx* prf_ctx,
    const uint8_t* ptr,
    size_t key_count,
    int32_t sign,
    uint32_t max_cells,
    uint32_t upper_limbs,
    uint32_t want_pinsketch,
    uint8_t* io_cells,
    uint64_t* io_vtc_lo,
    uint64_t* io_vtc_hi,
    uint64_t* io_pinsketch_odd) noexcept {
    if (sched_id == kSchedBeta120) {
        ingest_loop_wasm<kSchedBeta120, NumWords, Stride>(
            prf_ctx, ptr, key_count, sign, max_cells, upper_limbs,
            want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi, io_pinsketch_odd);
    } else if (sched_id == kSchedBeta162) {
        ingest_loop_wasm<kSchedBeta162, NumWords, Stride>(
            prf_ctx, ptr, key_count, sign, max_cells, upper_limbs,
            want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi, io_pinsketch_odd);
    } else {
        ingest_loop_wasm<kSchedBeta150, NumWords, Stride>(
            prf_ctx, ptr, key_count, sign, max_cells, upper_limbs,
            want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi, io_pinsketch_odd);
    }
}

OCELOT_NOINLINE void tu_ingest_q24_stream(
    const OcelotPrfCtx* prf_ctx,
    const void* keys,
    size_t key_count,
    int32_t sign,
    uint32_t sched_id,
    uint32_t max_cells,
    uint32_t cell_stride_bytes,
    uint32_t upper_limbs,
    uint32_t want_pinsketch,
    uint8_t* io_cells,
    uint64_t* io_vtc_lo,
    uint64_t* io_vtc_hi,
    uint64_t* io_pinsketch_odd) noexcept {
    if (key_count == 0u || max_cells == 0u) return;
    const uint8_t* ptr = static_cast<const uint8_t*>(keys);
    if (cell_stride_bytes == 32u) {
        dispatch_ingest_sched_wasm<2u, 32u>(
            sched_id, prf_ctx, ptr, key_count, sign, max_cells, upper_limbs,
            want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi, io_pinsketch_odd);
    } else if (cell_stride_bytes == 48u) {
        dispatch_ingest_sched_wasm<4u, 48u>(
            sched_id, prf_ctx, ptr, key_count, sign, max_cells, upper_limbs,
            want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi, io_pinsketch_odd);
    } else {
        dispatch_ingest_sched_wasm<8u, 80u>(
            sched_id, prf_ctx, ptr, key_count, sign, max_cells, upper_limbs,
            want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi, io_pinsketch_odd);
    }
}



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
    &tu_sync_ingest_tile,
    &tu_sync_locator_batch,
    &tu_sync_bch3_batch,
    &tu_sync_binary_factor,
    &tu_sync_binary_backsub,
    &tu_sync_recover_tile,
    &tu_kv_moments_batch,
    &tu_kv_cells_xor_purity_scan,
    &tu_page_digest_tags_syndromes,
    &tu_page_cauchy0x11d_apply_64b
};
static_assert(ocelot_kernel_table_complete(kWasmSimd128Kernels), "kWasmSimd128Kernels must populate all 19 kernel slots");

} // namespace wasm_simd128_impl
} // namespace

const OcelotKernelTable* ocelot_get_kernels_wasm_simd128() noexcept {
    return &wasm_simd128_impl::kWasmSimd128Kernels;
}

} // namespace ocelot

#if defined(__clang__)
#  pragma clang attribute pop
#endif
#endif /* defined(__wasm__) || defined(__wasm32__) || defined(__wasm64__) || defined(__wasm_simd128__) */
