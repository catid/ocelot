/*
 * Ocelot Baseline ARMv8.0-A AdvSIMD Kernel TU (`OCELOT_ISA_NEON_V80`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Scoped flags: -march=armv8-a+simd+nocrypto
 * STRICT baseline ARMv8.0-A ONLY:
 *   - ZERO Crypto 64-bit pmull .1q/.2d (mandatory 8-bit vmull_p8 / pmull .8h + vqtbl1q_u8 ONLY!)
 *   - ZERO Crypto AES (aese/aesmc), ZERO SHA3 (eor3/xar/rax1/bcax), ZERO SVE/SME/FP16/DotProd/LSE
 *   - ZERO 128-bit Q-register stack spills (str/stp/stnp/ldr/ldp/ldnp q* on sp/x29/fp)
 *   - Constant-time in-register eight-block bitsliced AES-128-MMO + fused 2-stream SipHash-2-4
 *   - 57-vmull_p8 byte-sliced Karatsuba GF(2^64) + vqtbl1q_u8 nibble-spread squaring + Artin-Schreier
 *   - Persistent 4-slot branchless ARM64 Q24 streaming sketch ingestion
 */

#include "../internal/ocelot_kernels.hpp"
#if defined(__aarch64__) || defined(_M_ARM64)
#include "../internal/ocelot_q24_tables.hpp"
#include "../internal/ocelot_sync_tables.hpp"
#include <arm_neon.h>
#include <string.h>

#if defined(__clang__)
#  pragma clang attribute push(__attribute__((target("neon,no-aes,no-sha2,no-sha3,no-sve,no-dotprod,no-lse"))), apply_to=function)
#endif

#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_NEON_ALWAYS_INLINE __attribute__((always_inline)) inline
#else
#  define OCELOT_NEON_ALWAYS_INLINE inline
#endif

namespace ocelot {
namespace {
namespace neon_v80_impl {

static OCELOT_NEON_ALWAYS_INLINE void copy_bytes(void* dst, const void* src, size_t n) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    __builtin_memcpy(dst, src, n);
#else
    memcpy(dst, src, n);
#endif
}

static OCELOT_NEON_ALWAYS_INLINE uint32_t load_le32(const uint8_t* p) noexcept {
    uint32_t v; copy_bytes(&v, p, 4); return v;
}

static OCELOT_NEON_ALWAYS_INLINE uint64_t load_le64(const uint8_t* p) noexcept {
    uint64_t v; copy_bytes(&v, p, 8); return v;
}

static OCELOT_NEON_ALWAYS_INLINE uint64_t rotl64_s(uint64_t x, unsigned r) noexcept {
    return (x << r) | (x >> (64u - r));
}

static OCELOT_NEON_ALWAYS_INLINE void vtc128_add_u64(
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

/* +w barriers block Clang/GCC from fusing 3-way XOR / rotate-XOR into post-v8.0 SHA3 eor3/xar! */
static OCELOT_NEON_ALWAYS_INLINE uint8x16_t neon_xor128(uint8x16_t a, uint8x16_t b) noexcept {
    uint8x16_t r = veorq_u8(a, b);
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+w"(r));
#endif
    return r;
}

static OCELOT_NEON_ALWAYS_INLINE uint64x2_t neon_xor_u64x2(uint64x2_t a, uint64x2_t b) noexcept {
    uint64x2_t r = veorq_u64(a, b);
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+w"(r));
#endif
    return r;
}

static OCELOT_NEON_ALWAYS_INLINE uint8x8_t neon_xor8(uint8x8_t a, uint8x8_t b) noexcept {
    uint8x8_t r = veor_u8(a, b);
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+w"(r));
#endif
    return r;
}

static OCELOT_NEON_ALWAYS_INLINE poly16x8_t neon_xor_p16(poly16x8_t a, poly16x8_t b) noexcept {
    uint16x8_t r = veorq_u16(vreinterpretq_u16_p16(a), vreinterpretq_u16_p16(b));
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+w"(r));
#endif
    return vreinterpretq_p16_u16(r);
}

template <typename T>
static OCELOT_NEON_ALWAYS_INLINE T* opaque_ptr(T* p) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(p));
#endif
    return p;
}

static OCELOT_NEON_ALWAYS_INLINE uint64x2_t make_u64x2(uint64_t a, uint64_t b) noexcept {
    return vcombine_u64(vcreate_u64(a), vcreate_u64(b));
}

/* ==========================================================================
 * 1. Baseline ARMv8.0-A 57-vmull_p8 Karatsuba + vqtbl1q_u8 Square GF(2^64)
 *    Opaque 64-bit plane staging guarantees <= 18 live vector regs (0 Q-spills!)
 * ========================================================================== */

alignas(16) static constexpr uint8_t kVlutBytes[16] = {
    0x00, 0x1B, 0x2D, 0x36, 0x5A, 0x41, 0x77, 0x6C,
    0, 0, 0, 0, 0, 0, 0, 0
};

alignas(16) static constexpr uint8_t kSqSpreadBytes[16] = {
    0x00, 0x01, 0x04, 0x05, 0x10, 0x11, 0x14, 0x15,
    0x40, 0x41, 0x44, 0x45, 0x50, 0x51, 0x54, 0x55
};

/* Baseline ARMv8.0-A 2-lane GF(2^64) squaring via vqtbl1q_u8 nibble bit-spreading (0 Crypto!) */
static OCELOT_NEON_ALWAYS_INLINE uint64x2_t gf64_sqr_tbl_2x(
    uint64x2_t vx, uint8x16_t sq_tbl, uint8x16_t vlut) noexcept {
    const uint8x16_t xb = vreinterpretq_u8_u64(vx);
    const uint8x16_t lo_s = vqtbl1q_u8(sq_tbl, vandq_u8(xb, vdupq_n_u8(0x0Fu)));
    const uint8x16_t hi_s = vqtbl1q_u8(sq_tbl, vshrq_n_u8(xb, 4));
    const uint64x2_t p0 = vreinterpretq_u64_u8(vzip1q_u8(lo_s, hi_s));
    const uint64x2_t p1 = vreinterpretq_u64_u8(vzip2q_u8(lo_s, hi_s));
    const uint64x2_t L = vuzp1q_u64(p0, p1);
    const uint64x2_t H = vuzp2q_u64(p0, p1);
    const uint64x2_t q = neon_xor_u64x2(H, vshlq_n_u64(H, 1));
    const uint64x2_t corr = vreinterpretq_u64_u8(vqtbl1q_u8(vlut, vreinterpretq_u8_u64(vshrq_n_u64(H, 60))));
    return neon_xor_u64x2(neon_xor_u64x2(L, corr), neon_xor_u64x2(q, vshlq_n_u64(q, 3)));
}

static OCELOT_NEON_ALWAYS_INLINE void transpose_4q_to_buf64(
    uint64x2_t q0, uint64x2_t q1, uint64x2_t q2, uint64x2_t q3, uint8_t* dst64) noexcept {
    const uint8x16_t v0 = vreinterpretq_u8_u64(q0);
    const uint8x16_t v1 = vreinterpretq_u8_u64(q1);
    const uint8x16_t v2 = vreinterpretq_u8_u64(q2);
    const uint8x16_t v3 = vreinterpretq_u8_u64(q3);

    const uint8x16_t a0 = vuzp1q_u8(v0, v1), a1 = vuzp2q_u8(v0, v1);
    const uint8x16_t a2 = vuzp1q_u8(v2, v3), a3 = vuzp2q_u8(v2, v3);
    const uint8x16_t b0 = vuzp1q_u8(a0, a2), b1 = vuzp2q_u8(a0, a2);
    const uint8x16_t b2 = vuzp1q_u8(a1, a3), b3 = vuzp2q_u8(a1, a3);
    const uint8x16_t c0 = vuzp1q_u8(b0, b2), c1 = vuzp2q_u8(b0, b2);
    const uint8x16_t c2 = vuzp1q_u8(b1, b3), c3 = vuzp2q_u8(b1, b3);

    vst1_u8(dst64 + 0,  vget_low_u8(c0)); vst1_u8(dst64 + 8,  vget_high_u8(c0));
    vst1_u8(dst64 + 16, vget_low_u8(c2)); vst1_u8(dst64 + 24, vget_high_u8(c2));
    vst1_u8(dst64 + 32, vget_low_u8(c1)); vst1_u8(dst64 + 40, vget_high_u8(c1));
    vst1_u8(dst64 + 48, vget_low_u8(c3)); vst1_u8(dst64 + 56, vget_high_u8(c3));
}

static OCELOT_NEON_ALWAYS_INLINE void transpose_8u64_to_buf64(
    const uint64_t* src8, uint8_t* dst64) noexcept {
    transpose_4q_to_buf64(
        vld1q_u64(src8 + 0u), vld1q_u64(src8 + 2u),
        vld1q_u64(src8 + 4u), vld1q_u64(src8 + 6u), dst64);
}

static OCELOT_NEON_ALWAYS_INLINE void transpose_buf64_to_4q(
    const uint8_t* src64,
    uint8x16_t& o0, uint8x16_t& o1, uint8x16_t& o2, uint8x16_t& o3) noexcept {
    const uint8x16_t q0 = vcombine_u8(vld1_u8(src64 + 0),  vld1_u8(src64 + 32));
    const uint8x16_t q1 = vcombine_u8(vld1_u8(src64 + 8),  vld1_u8(src64 + 40));
    const uint8x16_t q2 = vcombine_u8(vld1_u8(src64 + 16), vld1_u8(src64 + 48));
    const uint8x16_t q3 = vcombine_u8(vld1_u8(src64 + 24), vld1_u8(src64 + 56));
    const uint16x8_t s0 = vreinterpretq_u16_u8(vzip1q_u8(q0, q1));
    const uint16x8_t s1 = vreinterpretq_u16_u8(vzip2q_u8(q0, q1));
    const uint16x8_t s2 = vreinterpretq_u16_u8(vzip1q_u8(q2, q3));
    const uint16x8_t s3 = vreinterpretq_u16_u8(vzip2q_u8(q2, q3));
    const uint32x4_t t0 = vreinterpretq_u32_u16(vzip1q_u16(s0, s2));
    const uint32x4_t t1 = vreinterpretq_u32_u16(vzip2q_u16(s0, s2));
    const uint32x4_t t2 = vreinterpretq_u32_u16(vzip1q_u16(s1, s3));
    const uint32x4_t t3 = vreinterpretq_u32_u16(vzip2q_u16(s1, s3));
    o0 = vreinterpretq_u8_u32(vzip1q_u32(t0, t2));
    o1 = vreinterpretq_u8_u32(vzip2q_u32(t0, t2));
    o2 = vreinterpretq_u8_u32(vzip1q_u32(t1, t3));
    o3 = vreinterpretq_u8_u32(vzip2q_u32(t1, t3));
}

static OCELOT_NEON_ALWAYS_INLINE uint64_t xor_reduce_buf64_planes(const uint8_t* p64) noexcept {
    uint8x16_t o0, o1, o2, o3;
    transpose_buf64_to_4q(p64, o0, o1, o2, o3);
    const uint64x2_t xr = vreinterpretq_u64_u8(
        neon_xor128(neon_xor128(o0, o1), neon_xor128(o2, o3)));
    return vgetq_lane_u64(xr, 0) ^ vgetq_lane_u64(xr, 1);
}

static OCELOT_NEON_ALWAYS_INLINE void mul4_bytes_to_buf(
    const uint8_t* ap32, const uint8_t* cp32, uint8_t* out64) noexcept {
    const poly8x8_t a0 = vreinterpret_p8_u8(vld1_u8(ap32 + 0));
    const poly8x8_t a1 = vreinterpret_p8_u8(vld1_u8(ap32 + 8));
    const poly8x8_t a2 = vreinterpret_p8_u8(vld1_u8(ap32 + 16));
    const poly8x8_t a3 = vreinterpret_p8_u8(vld1_u8(ap32 + 24));
    const poly8x8_t c0 = vreinterpret_p8_u8(vld1_u8(cp32 + 0));
    const poly8x8_t c1 = vreinterpret_p8_u8(vld1_u8(cp32 + 8));
    const poly8x8_t c2 = vreinterpret_p8_u8(vld1_u8(cp32 + 16));
    const poly8x8_t c3 = vreinterpret_p8_u8(vld1_u8(cp32 + 24));

    uint16x8_t du = vreinterpretq_u16_p16(vmull_p8(a0, c0));
    vst1_u8(out64 + 0, vmovn_u16(du));
    uint8x8_t prev_hi = vshrn_n_u16(du, 8);

    du = vreinterpretq_u16_p16(neon_xor_p16(vmull_p8(a0, c1), vmull_p8(a1, c0)));
    vst1_u8(out64 + 8, neon_xor8(prev_hi, vmovn_u16(du)));
    prev_hi = vshrn_n_u16(du, 8);

    du = vreinterpretq_u16_p16(neon_xor_p16(neon_xor_p16(vmull_p8(a0, c2), vmull_p8(a1, c1)), vmull_p8(a2, c0)));
    vst1_u8(out64 + 16, neon_xor8(prev_hi, vmovn_u16(du)));
    prev_hi = vshrn_n_u16(du, 8);

    du = vreinterpretq_u16_p16(neon_xor_p16(neon_xor_p16(vmull_p8(a0, c3), vmull_p8(a1, c2)),
                                            neon_xor_p16(vmull_p8(a2, c1), vmull_p8(a3, c0))));
    vst1_u8(out64 + 24, neon_xor8(prev_hi, vmovn_u16(du)));
    prev_hi = vshrn_n_u16(du, 8);

    du = vreinterpretq_u16_p16(neon_xor_p16(neon_xor_p16(vmull_p8(a1, c3), vmull_p8(a2, c2)), vmull_p8(a3, c1)));
    vst1_u8(out64 + 32, neon_xor8(prev_hi, vmovn_u16(du)));
    prev_hi = vshrn_n_u16(du, 8);

    du = vreinterpretq_u16_p16(neon_xor_p16(vmull_p8(a2, c3), vmull_p8(a3, c2)));
    vst1_u8(out64 + 40, neon_xor8(prev_hi, vmovn_u16(du)));
    prev_hi = vshrn_n_u16(du, 8);

    du = vreinterpretq_u16_p16(vmull_p8(a3, c3));
    vst1_u8(out64 + 48, neon_xor8(prev_hi, vmovn_u16(du)));
    vst1_u8(out64 + 56, vshrn_n_u16(du, 8));
}

/* 8-lane general a[i] * b[i] via 57 vmull_p8 (<= 14 live vector regs -> 0 Q-spills!) */
OCELOT_NOINLINE void gf64_mul_8_buf_planes(
    const uint8_t* xt64, const uint8_t* bt64, uint8_t* rt64) noexcept {
    alignas(16) uint8_t tmp_raw[64 * 3 + 32 * 2];
    uint8_t* L  = opaque_ptr(tmp_raw + 0);
    uint8_t* H  = opaque_ptr(tmp_raw + 64);
    uint8_t* S  = opaque_ptr(tmp_raw + 128);
    uint8_t* xs = opaque_ptr(tmp_raw + 192);
    uint8_t* ys = opaque_ptr(tmp_raw + 224);

    mul4_bytes_to_buf(xt64, bt64, L);
    mul4_bytes_to_buf(xt64 + 32, bt64 + 32, H);

    for (unsigned k = 0; k < 32u; k += 8u) {
        vst1_u8(xs + k, neon_xor8(vld1_u8(xt64 + k), vld1_u8(xt64 + 32u + k)));
        vst1_u8(ys + k, neon_xor8(vld1_u8(bt64 + k), vld1_u8(bt64 + 32u + k)));
    }
    mul4_bytes_to_buf(xs, ys, S);

    uint8x8_t R0 = vld1_u8(L + 0),  R1 = vld1_u8(L + 8),  R2 = vld1_u8(L + 16), R3 = vld1_u8(L + 24);
    const uint8x8_t D0 = neon_xor8(vld1_u8(L + 32), vld1_u8(H + 0));
    const uint8x8_t D1 = neon_xor8(vld1_u8(L + 40), vld1_u8(H + 8));
    const uint8x8_t D2 = neon_xor8(vld1_u8(L + 48), vld1_u8(H + 16));
    const uint8x8_t D3 = neon_xor8(vld1_u8(L + 56), vld1_u8(H + 24));
    const uint8x8_t U4 = vld1_u8(H + 32), U5 = vld1_u8(H + 40), U6 = vld1_u8(H + 48), U7 = vld1_u8(H + 56);

    uint8x8_t R4 = neon_xor8(neon_xor8(R0, D0), vld1_u8(S + 0));
    uint8x8_t R5 = neon_xor8(neon_xor8(R1, D1), vld1_u8(S + 8));
    uint8x8_t R6 = neon_xor8(neon_xor8(R2, D2), vld1_u8(S + 16));
    uint8x8_t R7 = neon_xor8(neon_xor8(R3, D3), vld1_u8(S + 24));
    const uint8x8_t U0 = neon_xor8(neon_xor8(U4, D0), vld1_u8(S + 32));
    const uint8x8_t U1 = neon_xor8(neon_xor8(U5, D1), vld1_u8(S + 40));
    const uint8x8_t U2 = neon_xor8(neon_xor8(U6, D2), vld1_u8(S + 48));
    const uint8x8_t U3 = neon_xor8(neon_xor8(U7, D3), vld1_u8(S + 56));

    const poly8x8_t v1B = vdup_n_p8(0x1Bu);
#define OCELOT_FOLD_STEP(RLO, RHI, UK) \
    do { \
        const uint16x8_t red_ = vreinterpretq_u16_p16(vmull_p8(vreinterpret_p8_u8(UK), v1B)); \
        RLO = neon_xor8(RLO, vmovn_u16(red_)); \
        RHI = neon_xor8(RHI, vshrn_n_u16(red_, 8)); \
    } while (0)
    OCELOT_FOLD_STEP(R0, R1, U0);
    OCELOT_FOLD_STEP(R1, R2, U1);
    OCELOT_FOLD_STEP(R2, R3, U2);
    OCELOT_FOLD_STEP(R3, R4, U3);
    OCELOT_FOLD_STEP(R4, R5, U4);
    OCELOT_FOLD_STEP(R5, R6, U5);
    OCELOT_FOLD_STEP(R6, R7, U6);
#undef OCELOT_FOLD_STEP
    const uint16x8_t red7 = vreinterpretq_u16_p16(vmull_p8(vreinterpret_p8_u8(U7), v1B));
    R7 = neon_xor8(R7, vmovn_u16(red7));
    const uint8x8_t carry = vshrn_n_u16(red7, 8);
    const uint16x8_t redc = vreinterpretq_u16_p16(vmull_p8(vreinterpret_p8_u8(carry), v1B));
    R0 = neon_xor8(R0, vmovn_u16(redc));

    vst1_u8(rt64 + 0,  R0); vst1_u8(rt64 + 8,  R1); vst1_u8(rt64 + 16, R2); vst1_u8(rt64 + 24, R3);
    vst1_u8(rt64 + 32, R4); vst1_u8(rt64 + 40, R5); vst1_u8(rt64 + 48, R6); vst1_u8(rt64 + 56, R7);
}

static uint64_t gf64_mul_1x_scalar(uint64_t a, uint64_t b) noexcept {
    uint64_t tbl[16];
    tbl[0] = 0; tbl[1] = a;
    for (unsigned i = 2; i < 16u; i += 2u) {
        const uint64_t h = tbl[i >> 1];
        tbl[i] = (h << 1) ^ ((h >> 63) ? kGf64PolyLow : 0ULL);
        tbl[i + 1] = tbl[i] ^ a;
    }
    uint64_t lo = 0;
    for (int nib = 15; nib >= 0; --nib) {
        for (int s = 0; s < 4; ++s) lo = (lo << 1) ^ ((lo >> 63) ? kGf64PolyLow : 0ULL);
        lo ^= tbl[(b >> (nib * 4)) & 0xFu];
    }
    return lo;
}

/* ==========================================================================
 * 2. Fused 2-Stream NEON SipHash-2-4-128 & Bitsliced AES-128-MMO
 *     Strictly ZERO aese/aesmc, ZERO eor3/xar, ZERO Q-spills!
 * ========================================================================== */

alignas(16) static constexpr uint8_t kRotl16Idx[16] = {
    6, 7, 0, 1, 2, 3, 4, 5,
    14, 15, 8, 9, 10, 11, 12, 13
};

static OCELOT_NEON_ALWAYS_INLINE void sipround_s(
    uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
    v0 += v1; v1 = rotl64_s(v1, 13); v1 ^= v0; v0 = rotl64_s(v0, 32);
    v2 += v3; v3 = rotl64_s(v3, 16); v3 ^= v2;
    v0 += v3; v3 = rotl64_s(v3, 21); v3 ^= v0;
    v2 += v1; v1 = rotl64_s(v1, 17); v1 ^= v2; v2 = rotl64_s(v2, 32);
}

static OCELOT_NEON_ALWAYS_INLINE void sip_absorb_s(
    uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3, uint64_t m) noexcept {
    v3 ^= m; sipround_s(v0, v1, v2, v3); sipround_s(v0, v1, v2, v3); v0 ^= m;
}

static OCELOT_NEON_ALWAYS_INLINE void siphash24_128_1x(
    uint64_t k0, uint64_t k1, const uint8_t* p, uint32_t kb,
    uint64_t& out_lo, uint64_t& out_hi) noexcept {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1 ^ 0xEEULL;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    if (kb == 4u) {
        sip_absorb_s(v0, v1, v2, v3, static_cast<uint64_t>(load_le32(p)) | (4ULL << 56));
    } else {
        const unsigned nw = kb >> 3;
        for (unsigned w = 0; w < nw; ++w) sip_absorb_s(v0, v1, v2, v3, load_le64(p + w * 8u));
        sip_absorb_s(v0, v1, v2, v3, static_cast<uint64_t>(kb) << 56);
    }
    v2 ^= 0xEEULL;
    sipround_s(v0, v1, v2, v3); sipround_s(v0, v1, v2, v3);
    sipround_s(v0, v1, v2, v3); sipround_s(v0, v1, v2, v3);
    out_lo = v0 ^ v1 ^ v2 ^ v3;
    v1 ^= 0xDDULL;
    sipround_s(v0, v1, v2, v3); sipround_s(v0, v1, v2, v3);
    sipround_s(v0, v1, v2, v3); sipround_s(v0, v1, v2, v3);
    out_hi = v0 ^ v1 ^ v2 ^ v3;
}

static OCELOT_NEON_ALWAYS_INLINE uint64_t siphash24_64_1x(
    uint64_t k0, uint64_t k1, const uint8_t* p, uint32_t len) noexcept {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    const unsigned nw = len >> 3;
    for (unsigned w = 0; w < nw; ++w) sip_absorb_s(v0, v1, v2, v3, load_le64(p + w * 8u));
    sip_absorb_s(v0, v1, v2, v3, static_cast<uint64_t>(len) << 56);
    v2 ^= 0xFFULL;
    sipround_s(v0, v1, v2, v3); sipround_s(v0, v1, v2, v3);
    sipround_s(v0, v1, v2, v3); sipround_s(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

template <int R>
static OCELOT_NEON_ALWAYS_INLINE uint64x2_t neon_rotl64_2(uint64x2_t v, uint8x16_t rot16_tbl) noexcept {
    uint64x2_t res;
    if constexpr (R == 32) {
        (void)rot16_tbl;
        res = vreinterpretq_u64_u32(vrev64q_u32(vreinterpretq_u32_u64(v)));
    } else if constexpr (R == 16) {
        res = vreinterpretq_u64_u8(vqtbl1q_u8(vreinterpretq_u8_u64(v), rot16_tbl));
    } else {
        (void)rot16_tbl;
        uint64x2_t shr = vshrq_n_u64(v, 64 - R);
#if defined(__GNUC__) || defined(__clang__)
        __asm__("" : "+w"(shr));
#endif
        res = vsliq_n_u64(shr, v, R);
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+w"(res));
#endif
    return res;
}

static OCELOT_NEON_ALWAYS_INLINE void neon_sipround(
    uint64x2_t& v0, uint64x2_t& v1, uint64x2_t& v2, uint64x2_t& v3, uint8x16_t r16) noexcept {
    v0 = vaddq_u64(v0, v1); v1 = neon_rotl64_2<13>(v1, r16); v1 = neon_xor_u64x2(v1, v0); v0 = neon_rotl64_2<32>(v0, r16);
    v2 = vaddq_u64(v2, v3); v3 = neon_rotl64_2<16>(v3, r16); v3 = neon_xor_u64x2(v3, v2);
    v0 = vaddq_u64(v0, v3); v3 = neon_rotl64_2<21>(v3, r16); v3 = neon_xor_u64x2(v3, v0);
    v2 = vaddq_u64(v2, v1); v1 = neon_rotl64_2<17>(v1, r16); v1 = neon_xor_u64x2(v1, v2); v2 = neon_rotl64_2<32>(v2, r16);
}

static OCELOT_NEON_ALWAYS_INLINE void neon_sipround_2s(
    uint64x2_t& a0, uint64x2_t& a1, uint64x2_t& a2, uint64x2_t& a3,
    uint64x2_t& b0, uint64x2_t& b1, uint64x2_t& b2, uint64x2_t& b3,
    uint8x16_t r16) noexcept {
    a0 = vaddq_u64(a0, a1); b0 = vaddq_u64(b0, b1);
    a2 = vaddq_u64(a2, a3); b2 = vaddq_u64(b2, b3);
    a1 = neon_rotl64_2<13>(a1, r16); b1 = neon_rotl64_2<13>(b1, r16);
    a3 = neon_rotl64_2<16>(a3, r16); b3 = neon_rotl64_2<16>(b3, r16);
    a1 = neon_xor_u64x2(a1, a0);     b1 = neon_xor_u64x2(b1, b0);
    a3 = neon_xor_u64x2(a3, a2);     b3 = neon_xor_u64x2(b3, b2);
    a0 = neon_rotl64_2<32>(a0, r16); b0 = neon_rotl64_2<32>(b0, r16);

    a0 = vaddq_u64(a0, a3); b0 = vaddq_u64(b0, b3);
    a2 = vaddq_u64(a2, a1); b2 = vaddq_u64(b2, b1);
    a3 = neon_rotl64_2<21>(a3, r16); b3 = neon_rotl64_2<21>(b3, r16);
    a1 = neon_rotl64_2<17>(a1, r16); b1 = neon_rotl64_2<17>(b1, r16);
    a3 = neon_xor_u64x2(a3, a0);     b3 = neon_xor_u64x2(b3, b0);
    a1 = neon_xor_u64x2(a1, a2);     b1 = neon_xor_u64x2(b1, b2);
    a2 = neon_rotl64_2<32>(a2, r16); b2 = neon_rotl64_2<32>(b2, r16);
}

static OCELOT_NEON_ALWAYS_INLINE void sip_absorb_2s(
    uint64x2_t& a0, uint64x2_t& a1, uint64x2_t& a2, uint64x2_t& a3,
    uint64x2_t& b0, uint64x2_t& b1, uint64x2_t& b2, uint64x2_t& b3,
    uint64x2_t ma, uint64x2_t mb, uint8x16_t r16) noexcept {
    a3 = neon_xor_u64x2(a3, ma); b3 = neon_xor_u64x2(b3, mb);
    neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
    neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
    a0 = neon_xor_u64x2(a0, ma); b0 = neon_xor_u64x2(b0, mb);
}

static OCELOT_NEON_ALWAYS_INLINE void sip_absorb_neon(
    uint64x2_t& v0, uint64x2_t& v1, uint64x2_t& v2, uint64x2_t& v3,
    uint64x2_t m, uint8x16_t r16) noexcept {
    v3 = neon_xor_u64x2(v3, m);
    neon_sipround(v0, v1, v2, v3, r16);
    neon_sipround(v0, v1, v2, v3, r16);
    v0 = neon_xor_u64x2(v0, m);
}

static OCELOT_NEON_ALWAYS_INLINE void siphash24_128_2x(
    uint64_t k0, uint64_t k1, const uint8_t* p0, const uint8_t* p1, uint32_t kb,
    uint64x2_t& out_lo, uint64x2_t& out_hi) noexcept {
    const uint8x16_t r16 = vld1q_u8(kRotl16Idx);
    uint64x2_t v0 = vdupq_n_u64(0x736f6d6570736575ULL ^ k0);
    uint64x2_t v1 = vdupq_n_u64(0x646f72616e646f6dULL ^ k1 ^ 0xEEULL);
    uint64x2_t v2 = vdupq_n_u64(0x6c7967656e657261ULL ^ k0);
    uint64x2_t v3 = vdupq_n_u64(0x7465646279746573ULL ^ k1);
    if (kb == 4u) {
        const uint64x2_t m = make_u64x2(static_cast<uint64_t>(load_le32(p0)) | (4ULL << 56),
                                        static_cast<uint64_t>(load_le32(p1)) | (4ULL << 56));
        sip_absorb_neon(v0, v1, v2, v3, m, r16);
    } else {
        sip_absorb_neon(v0, v1, v2, v3, make_u64x2(load_le64(p0), load_le64(p1)), r16);
        if (kb >= 16u) sip_absorb_neon(v0, v1, v2, v3, make_u64x2(load_le64(p0 + 8), load_le64(p1 + 8)), r16);
        if (kb == 32u) {
            sip_absorb_neon(v0, v1, v2, v3, make_u64x2(load_le64(p0 + 16), load_le64(p1 + 16)), r16);
            sip_absorb_neon(v0, v1, v2, v3, make_u64x2(load_le64(p0 + 24), load_le64(p1 + 24)), r16);
        }
        sip_absorb_neon(v0, v1, v2, v3, vdupq_n_u64(static_cast<uint64_t>(kb) << 56), r16);
    }
    v2 = neon_xor_u64x2(v2, vdupq_n_u64(0xEEULL));
    neon_sipround(v0, v1, v2, v3, r16); neon_sipround(v0, v1, v2, v3, r16);
    neon_sipround(v0, v1, v2, v3, r16); neon_sipround(v0, v1, v2, v3, r16);
    out_lo = neon_xor_u64x2(neon_xor_u64x2(v0, v1), neon_xor_u64x2(v2, v3));
    v1 = neon_xor_u64x2(v1, vdupq_n_u64(0xDDULL));
    neon_sipround(v0, v1, v2, v3, r16); neon_sipround(v0, v1, v2, v3, r16);
    neon_sipround(v0, v1, v2, v3, r16); neon_sipround(v0, v1, v2, v3, r16);
    out_hi = neon_xor_u64x2(neon_xor_u64x2(v0, v1), neon_xor_u64x2(v2, v3));
}

static OCELOT_NEON_ALWAYS_INLINE uint64x2_t siphash24_64_tail_2x(
    uint64_t k0, uint64_t k1, const uint8_t* p0, const uint8_t* p1, uint32_t kb) noexcept {
    const uint8x16_t r16 = vld1q_u8(kRotl16Idx);
    uint64x2_t v0 = vdupq_n_u64(0x736f6d6570736575ULL ^ k0);
    uint64x2_t v1 = vdupq_n_u64(0x646f72616e646f6dULL ^ k1);
    uint64x2_t v2 = vdupq_n_u64(0x6c7967656e657261ULL ^ k0);
    uint64x2_t v3 = vdupq_n_u64(0x7465646279746573ULL ^ k1);
    sip_absorb_neon(v0, v1, v2, v3, make_u64x2(load_le64(p0 + 8), load_le64(p1 + 8)), r16);
    if (kb == 32u) {
        sip_absorb_neon(v0, v1, v2, v3, make_u64x2(load_le64(p0 + 16), load_le64(p1 + 16)), r16);
        sip_absorb_neon(v0, v1, v2, v3, make_u64x2(load_le64(p0 + 24), load_le64(p1 + 24)), r16);
    }
    sip_absorb_neon(v0, v1, v2, v3, vdupq_n_u64(static_cast<uint64_t>(kb - 8u) << 56), r16);
    v2 = neon_xor_u64x2(v2, vdupq_n_u64(0xFFULL));
    neon_sipround(v0, v1, v2, v3, r16); neon_sipround(v0, v1, v2, v3, r16);
    neon_sipround(v0, v1, v2, v3, r16); neon_sipround(v0, v1, v2, v3, r16);
    return neon_xor_u64x2(neon_xor_u64x2(v0, v1), neon_xor_u64x2(v2, v3));
}

template <uint32_t Kb>
OCELOT_NOINLINE void prf_sip_item_vtc_kb(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* __restrict out_prng_lo, uint64_t* __restrict out_prng_hi,
    uint32_t* __restrict out_tag32_odd, uint64_t* __restrict out_whitened_x0,
    uint64_t& vtc_lo, uint64_t& vtc_hi, int32_t vtc_sign) noexcept {
    if constexpr (Kb == 8u) {
        for (size_t k = 0; k < count; ++k) out_whitened_x0[k] = load_le64(ptr + k * 8u);
    } else if constexpr (Kb == 4u) {
        for (size_t k = 0; k < count; ++k) out_whitened_x0[k] = static_cast<uint64_t>(load_le32(ptr + k * 4u));
    } else {
        (void)out_whitened_x0;
    }

    const uint8x16_t r16 = vld1q_u8(kRotl16Idx);
    const uint64_t ik0 = ctx->sip_item_k0, ik1 = ctx->sip_item_k1;
    const uint64_t vk0 = ctx->sip_vtc_k0,  vk1 = ctx->sip_vtc_k1;

    size_t i = 0u;
#if defined(__clang__)
    _Pragma("clang loop unroll(disable) vectorize(disable) interleave(disable)")
#endif
    for (; i + 2u <= count; i += 2u) {
        const uint8_t* p0 = ptr + i * Kb;
        const uint8_t* p1 = p0 + Kb;
        uint64_t ia0 = 0x736f6d6570736575ULL ^ ik0;
        uint64_t ia1 = 0x646f72616e646f6dULL ^ ik1 ^ 0xEEULL;
        uint64_t ia2 = 0x6c7967656e657261ULL ^ ik0;
        uint64_t ia3 = 0x7465646279746573ULL ^ ik1;
#if defined(__GNUC__) || defined(__clang__)
        __asm__("" : "+r"(ia0), "+r"(ia1), "+r"(ia2), "+r"(ia3) : "r"(p0));
#endif
        uint64x2_t a0 = vdupq_n_u64(ia0), a1 = vdupq_n_u64(ia1);
        uint64x2_t a2 = vdupq_n_u64(ia2), a3 = vdupq_n_u64(ia3);

        uint64_t ib0 = 0x736f6d6570736575ULL ^ vk0;
        uint64_t ib1 = 0x646f72616e646f6dULL ^ vk1 ^ 0xEEULL;
        uint64_t ib2 = 0x6c7967656e657261ULL ^ vk0;
        uint64_t ib3 = 0x7465646279746573ULL ^ vk1;
#if defined(__GNUC__) || defined(__clang__)
        __asm__("" : "+r"(ib0), "+r"(ib1), "+r"(ib2), "+r"(ib3) : "r"(p0));
#endif
        uint64x2_t b0 = vdupq_n_u64(ib0), b1 = vdupq_n_u64(ib1);
        uint64x2_t b2 = vdupq_n_u64(ib2), b3 = vdupq_n_u64(ib3);

        if constexpr (Kb == 8u) {
            const uint64x2_t m0 = vreinterpretq_u64_u8(vld1q_u8(p0));
            sip_absorb_2s(a0, a1, a2, a3, b0, b1, b2, b3, m0, m0, r16);
            uint64_t padw = 8ULL << 56;
#if defined(__GNUC__) || defined(__clang__)
            __asm__("" : "+r"(padw) : "r"(p0));
#endif
            const uint64x2_t pad = vdupq_n_u64(padw);
            sip_absorb_2s(a0, a1, a2, a3, b0, b1, b2, b3, pad, pad, r16);
        } else if constexpr (Kb == 4u) {
            const uint64x2_t raw = vmovl_u32(vreinterpret_u32_u8(vld1_u8(p0)));
            uint64_t padw = 4ULL << 56;
#if defined(__GNUC__) || defined(__clang__)
            __asm__("" : "+r"(padw) : "r"(p0));
#endif
            const uint64x2_t m0 = vorrq_u64(raw, vdupq_n_u64(padw));
            sip_absorb_2s(a0, a1, a2, a3, b0, b1, b2, b3, m0, m0, r16);
        } else if constexpr (Kb == 16u) {
            const uint64x2_t k_a = vreinterpretq_u64_u8(vld1q_u8(p0));
            const uint64x2_t k_b = vreinterpretq_u64_u8(vld1q_u8(p1));
            const uint64x2_t m0 = vuzp1q_u64(k_a, k_b);
            const uint64x2_t m1 = vuzp2q_u64(k_a, k_b);
            sip_absorb_2s(a0, a1, a2, a3, b0, b1, b2, b3, m0, m0, r16);
            sip_absorb_2s(a0, a1, a2, a3, b0, b1, b2, b3, m1, m1, r16);
            uint64_t padw = 16ULL << 56;
#if defined(__GNUC__) || defined(__clang__)
            __asm__("" : "+r"(padw) : "r"(p0));
#endif
            const uint64x2_t pad = vdupq_n_u64(padw);
            sip_absorb_2s(a0, a1, a2, a3, b0, b1, b2, b3, pad, pad, r16);
        } else {
            const uint64x2_t k0_01 = vreinterpretq_u64_u8(vld1q_u8(p0));
            const uint64x2_t k1_01 = vreinterpretq_u64_u8(vld1q_u8(p1));
            const uint64x2_t m0 = vuzp1q_u64(k0_01, k1_01);
            const uint64x2_t m1 = vuzp2q_u64(k0_01, k1_01);
            sip_absorb_2s(a0, a1, a2, a3, b0, b1, b2, b3, m0, m0, r16);
            sip_absorb_2s(a0, a1, a2, a3, b0, b1, b2, b3, m1, m1, r16);
            const uint64x2_t k0_23 = vreinterpretq_u64_u8(vld1q_u8(p0 + 16u));
            const uint64x2_t k1_23 = vreinterpretq_u64_u8(vld1q_u8(p1 + 16u));
            const uint64x2_t m2 = vuzp1q_u64(k0_23, k1_23);
            const uint64x2_t m3 = vuzp2q_u64(k0_23, k1_23);
            sip_absorb_2s(a0, a1, a2, a3, b0, b1, b2, b3, m2, m2, r16);
            sip_absorb_2s(a0, a1, a2, a3, b0, b1, b2, b3, m3, m3, r16);
            uint64_t padw = 32ULL << 56;
#if defined(__GNUC__) || defined(__clang__)
            __asm__("" : "+r"(padw) : "r"(p0));
#endif
            const uint64x2_t pad = vdupq_n_u64(padw);
            sip_absorb_2s(a0, a1, a2, a3, b0, b1, b2, b3, pad, pad, r16);
        }

        uint64_t ee = 0xEEULL, dd = 0xDDULL, onew = 1ULL;
#if defined(__GNUC__) || defined(__clang__)
        __asm__("" : "+r"(ee), "+r"(dd), "+r"(onew) : "r"(p0));
#endif
        const uint64x2_t c_ee = vdupq_n_u64(ee);
        a2 = neon_xor_u64x2(a2, c_ee); b2 = neon_xor_u64x2(b2, c_ee);
        neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
        neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
        neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
        neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
        const uint64x2_t h_lo = neon_xor_u64x2(neon_xor_u64x2(a0, a1), neon_xor_u64x2(a2, a3));
        const uint64x2_t v_lo = neon_xor_u64x2(neon_xor_u64x2(b0, b1), neon_xor_u64x2(b2, b3));
        vst1q_u64(out_prng_lo + i, h_lo);
        const uint64_t vlo0 = vgetq_lane_u64(v_lo, 0), vlo1 = vgetq_lane_u64(v_lo, 1);

        const uint64x2_t c_dd = vdupq_n_u64(dd);
        a1 = neon_xor_u64x2(a1, c_dd); b1 = neon_xor_u64x2(b1, c_dd);
        neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
        neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
        neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
        neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
        const uint64x2_t h_hi = vorrq_u64(
            neon_xor_u64x2(neon_xor_u64x2(a0, a1), neon_xor_u64x2(a2, a3)),
            vdupq_n_u64(onew));
        const uint64x2_t v_hi = neon_xor_u64x2(neon_xor_u64x2(b0, b1), neon_xor_u64x2(b2, b3));

        vst1q_u64(out_prng_hi + i, h_hi);
        vst1_u32(out_tag32_odd + i, vorr_u32(vshrn_n_u64(h_hi, 32), vdup_n_u32(1u)));
        vtc128_add_u64(vtc_lo, vtc_hi, vlo0, vgetq_lane_u64(v_hi, 0), vtc_sign);
        vtc128_add_u64(vtc_lo, vtc_hi, vlo1, vgetq_lane_u64(v_hi, 1), vtc_sign);
    }
    if (i < count) {
        const uint8_t* p = ptr + i * Kb;
        uint64_t lo, hi, vlo, vhi;
        siphash24_128_1x(ik0, ik1, p, Kb, lo, hi);
        out_prng_lo[i] = lo;
        out_prng_hi[i] = hi | 1ULL;
        out_tag32_odd[i] = static_cast<uint32_t>(hi >> 32) | 1u;
        siphash24_128_1x(vk0, vk1, p, Kb, vlo, vhi);
        vtc128_add_u64(vtc_lo, vtc_hi, vlo, vhi, vtc_sign);
    }
}

template <uint32_t Kb>
OCELOT_NOINLINE void prf_sip_whiten_4x_kb(
    uint64_t mk0, uint64_t mk1, const uint8_t* ptr, size_t count,
    uint64_t* __restrict out_whitened_x0) noexcept {
    const uint8x16_t r16 = vld1q_u8(kRotl16Idx);
    size_t j = 0u;
    for (; j + 4u <= count; j += 4u) {
        const uint8_t* p0 = ptr + (j + 0u) * Kb;
        const uint8_t* p1 = p0 + Kb;
        const uint8_t* p2 = p1 + Kb;
        const uint8_t* p3 = p2 + Kb;
        uint64_t iv0 = 0x736f6d6570736575ULL ^ mk0;
        uint64_t iv1 = 0x646f72616e646f6dULL ^ mk1;
        uint64_t iv2 = 0x6c7967656e657261ULL ^ mk0;
        uint64_t iv3 = 0x7465646279746573ULL ^ mk1;
#if defined(__GNUC__) || defined(__clang__)
        __asm__("" : "+r"(iv0), "+r"(iv1), "+r"(iv2), "+r"(iv3));
#endif
        uint64x2_t a0 = vdupq_n_u64(iv0), a1 = vdupq_n_u64(iv1);
        uint64x2_t a2 = vdupq_n_u64(iv2), a3 = vdupq_n_u64(iv3);
        uint64x2_t b0 = a0, b1 = a1, b2 = a2, b3 = a3;
        sip_absorb_2s(a0, a1, a2, a3, b0, b1, b2, b3,
                      make_u64x2(load_le64(p0 + 8), load_le64(p1 + 8)),
                      make_u64x2(load_le64(p2 + 8), load_le64(p3 + 8)), r16);
        if constexpr (Kb == 32u) {
            sip_absorb_2s(a0, a1, a2, a3, b0, b1, b2, b3,
                          make_u64x2(load_le64(p0 + 16), load_le64(p1 + 16)),
                          make_u64x2(load_le64(p2 + 16), load_le64(p3 + 16)), r16);
            sip_absorb_2s(a0, a1, a2, a3, b0, b1, b2, b3,
                          make_u64x2(load_le64(p0 + 24), load_le64(p1 + 24)),
                          make_u64x2(load_le64(p2 + 24), load_le64(p3 + 24)), r16);
        }
        uint64_t padw = static_cast<uint64_t>(Kb - 8u) << 56, ffw = 0xFFULL;
#if defined(__GNUC__) || defined(__clang__)
        __asm__("" : "+r"(padw), "+r"(ffw));
#endif
        const uint64x2_t pad = vdupq_n_u64(padw);
        sip_absorb_2s(a0, a1, a2, a3, b0, b1, b2, b3, pad, pad, r16);
        const uint64x2_t c_ff = vdupq_n_u64(ffw);
        a2 = neon_xor_u64x2(a2, c_ff); b2 = neon_xor_u64x2(b2, c_ff);
        neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
        neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
        neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
        neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
        const uint64x2_t mix01 = neon_xor_u64x2(neon_xor_u64x2(a0, a1), neon_xor_u64x2(a2, a3));
        const uint64x2_t mix23 = neon_xor_u64x2(neon_xor_u64x2(b0, b1), neon_xor_u64x2(b2, b3));
        vst1q_u64(out_whitened_x0 + j,     neon_xor_u64x2(make_u64x2(load_le64(p0), load_le64(p1)), mix01));
        vst1q_u64(out_whitened_x0 + j + 2, neon_xor_u64x2(make_u64x2(load_le64(p2), load_le64(p3)), mix23));
    }
    for (; j < count; ++j) {
        const uint8_t* p = ptr + j * Kb;
        out_whitened_x0[j] = load_le64(p) ^ siphash24_64_1x(mk0, mk1, p + 8, Kb - 8u);
    }
}

OCELOT_NOINLINE void prf_sip_fused_full(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* __restrict out_prng_lo, uint64_t* __restrict out_prng_hi,
    uint32_t* __restrict out_tag32_odd, uint64_t* __restrict out_whitened_x0,
    uint64_t& vtc_lo, uint64_t& vtc_hi, int32_t vtc_sign) noexcept {
    const uint32_t kb = ctx->key_bytes;
    if (kb == 8u) {
        prf_sip_item_vtc_kb<8u>(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, vtc_lo, vtc_hi, vtc_sign);
    } else if (kb == 4u) {
        prf_sip_item_vtc_kb<4u>(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, vtc_lo, vtc_hi, vtc_sign);
    } else if (kb == 16u) {
        prf_sip_item_vtc_kb<16u>(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, vtc_lo, vtc_hi, vtc_sign);
        prf_sip_whiten_4x_kb<16u>(ctx->sip_mix_k0, ctx->sip_mix_k1, ptr, count, out_whitened_x0);
    } else {
        prf_sip_item_vtc_kb<32u>(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, vtc_lo, vtc_hi, vtc_sign);
        prf_sip_whiten_4x_kb<32u>(ctx->sip_mix_k0, ctx->sip_mix_k1, ptr, count, out_whitened_x0);
    }
}

OCELOT_NOINLINE void prf_sip_item_chunk(
    uint64_t k0, uint64_t k1, uint32_t kb, const uint8_t* ptr, size_t n,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi, uint32_t* out_tag32_odd) noexcept {
    size_t i = 0;
    for (; i + 2u <= n; i += 2u) {
        const uint8_t* p0 = ptr + i * kb;
        const uint8_t* p1 = p0 + kb;
        uint64x2_t h_lo, h_hi;
        siphash24_128_2x(k0, k1, p0, p1, kb, h_lo, h_hi);
        const uint64_t lo0 = vgetq_lane_u64(h_lo, 0), lo1 = vgetq_lane_u64(h_lo, 1);
        const uint64_t hi0 = vgetq_lane_u64(h_hi, 0), hi1 = vgetq_lane_u64(h_hi, 1);
        if (out_prng_lo) { out_prng_lo[i] = lo0; out_prng_lo[i + 1] = lo1; }
        if (out_prng_hi) { out_prng_hi[i] = hi0 | 1ULL; out_prng_hi[i + 1] = hi1 | 1ULL; }
        if (out_tag32_odd) {
            out_tag32_odd[i]     = static_cast<uint32_t>(hi0 >> 32) | 1u;
            out_tag32_odd[i + 1] = static_cast<uint32_t>(hi1 >> 32) | 1u;
        }
    }
    if (i < n) {
        uint64_t lo, hi;
        siphash24_128_1x(k0, k1, ptr + i * kb, kb, lo, hi);
        if (out_prng_lo) out_prng_lo[i] = lo;
        if (out_prng_hi) out_prng_hi[i] = hi | 1ULL;
        if (out_tag32_odd) out_tag32_odd[i] = static_cast<uint32_t>(hi >> 32) | 1u;
    }
}

OCELOT_NOINLINE void prf_sip_whiten_chunk(
    uint64_t k0, uint64_t k1, uint32_t kb, const uint8_t* ptr, size_t n,
    uint64_t* out_whitened_x0) noexcept {
    if (kb == 4u) {
        for (size_t i = 0; i < n; ++i) out_whitened_x0[i] = static_cast<uint64_t>(load_le32(ptr + i * 4u));
        return;
    }
    if (kb == 8u) {
        for (size_t i = 0; i < n; ++i) out_whitened_x0[i] = load_le64(ptr + i * 8u);
        return;
    }
    size_t i = 0;
    for (; i + 2u <= n; i += 2u) {
        const uint8_t* p0 = ptr + i * kb;
        const uint8_t* p1 = p0 + kb;
        const uint64x2_t mix = siphash24_64_tail_2x(k0, k1, p0, p1, kb);
        out_whitened_x0[i]     = load_le64(p0) ^ vgetq_lane_u64(mix, 0);
        out_whitened_x0[i + 1] = load_le64(p1) ^ vgetq_lane_u64(mix, 1);
    }
    if (i < n) {
        const uint8_t* p = ptr + i * kb;
        out_whitened_x0[i] = load_le64(p) ^ siphash24_64_1x(k0, k1, p + 8, kb - 8u);
    }
}

OCELOT_NOINLINE void prf_sip_vtc_chunk(
    uint64_t k0, uint64_t k1, uint32_t kb, const uint8_t* ptr, size_t n,
    uint64_t& vtc_lo, uint64_t& vtc_hi, int32_t vtc_sign) noexcept {
    size_t i = 0;
    for (; i + 2u <= n; i += 2u) {
        const uint8_t* p0 = ptr + i * kb;
        const uint8_t* p1 = p0 + kb;
        uint64x2_t v_lo, v_hi;
        siphash24_128_2x(k0, k1, p0, p1, kb, v_lo, v_hi);
        vtc128_add_u64(vtc_lo, vtc_hi, vgetq_lane_u64(v_lo, 0), vgetq_lane_u64(v_hi, 0), vtc_sign);
        vtc128_add_u64(vtc_lo, vtc_hi, vgetq_lane_u64(v_lo, 1), vgetq_lane_u64(v_hi, 1), vtc_sign);
    }
    if (i < n) {
        uint64_t lo, hi;
        siphash24_128_1x(k0, k1, ptr + i * kb, kb, lo, hi);
        vtc128_add_u64(vtc_lo, vtc_hi, lo, hi, vtc_sign);
    }
}

/* Boyar & Peralta, "A Small Depth-16 Circuit for the AES S-Box", Figs. 5, 7, 8.
 * Each byte of plane i contains bit i of the same byte from eight blocks.
 * The paper numbers bits MSB first. Fold the four output complements into
 * AddRoundKey (MixColumns and ShiftRows preserve a uniform 0x63). */
struct AesPlanes {
    uint8x16_t b0, b1, b2, b3, b4, b5, b6, b7;
};

static OCELOT_NEON_ALWAYS_INLINE AesPlanes aes_sub_bytes(AesPlanes x) noexcept {
    using V = uint8x16_t;
    const V u0 = x.b7, u1 = x.b6, u2 = x.b5, u3 = x.b4;
    const V u4 = x.b3, u5 = x.b2, u6 = x.b1, u7 = x.b0;

    const V t1 = veorq_u8(u0, u3), t2 = veorq_u8(u0, u5), t3 = veorq_u8(u0, u6);
    const V t4 = veorq_u8(u3, u5), t5 = veorq_u8(u4, u6), t6 = veorq_u8(t1, t5);
    const V t7 = veorq_u8(u1, u2), t8 = veorq_u8(u7, t6), t9 = veorq_u8(u7, t7);
    const V t10 = veorq_u8(t6, t7), t11 = veorq_u8(u1, u5), t12 = veorq_u8(u2, u5);
    const V t13 = veorq_u8(t3, t4), t14 = veorq_u8(t6, t11), t15 = veorq_u8(t5, t11);
    const V t16 = veorq_u8(t5, t12), t17 = veorq_u8(t9, t16), t18 = veorq_u8(u3, u7);
    const V t19 = veorq_u8(t7, t18), t20 = veorq_u8(t1, t19), t21 = veorq_u8(u6, u7);
    const V t22 = veorq_u8(t7, t21), t23 = veorq_u8(t2, t22), t24 = veorq_u8(t2, t10);
    const V t25 = veorq_u8(t20, t17), t26 = veorq_u8(t3, t16), t27 = veorq_u8(t1, t12);

    // Finish the first two pairs of products before computing the next
    // group. The barriers constrain scheduling and emit no instructions.
    V m1 = vandq_u8(t13, t6), m2 = vandq_u8(t23, t8), m3 = veorq_u8(t14, m1);
    V m4 = vandq_u8(t19, u7), m5 = veorq_u8(m4, m1);
    V m16 = veorq_u8(m3, m2), m17 = veorq_u8(m5, t24);
    V c3 = t3, c9 = t9, c16 = t16;
    __asm__("" : "+w"(c3), "+w"(c9), "+w"(c16) : "w"(m16), "w"(m17));

    const V m6 = vandq_u8(c3, c16);
    const V m7 = vandq_u8(t22, c9), m8 = veorq_u8(t26, m6), m9 = vandq_u8(t20, t17);
    const V m10 = veorq_u8(m9, m6), m18 = veorq_u8(m8, m7);
    V c1 = t1, c2 = t2, c4 = t4;
    __asm__("" : "+w"(c1), "+w"(c2), "+w"(c4) : "w"(m10), "w"(m18));

    const V m11 = vandq_u8(c1, t15), m12 = vandq_u8(c4, t27);
    const V m13 = veorq_u8(m12, m11), m14 = vandq_u8(c2, t10), m15 = veorq_u8(m14, m11);

    const V m19 = veorq_u8(m10, m15), m20 = veorq_u8(m16, m13), m21 = veorq_u8(m17, m15);
    const V m22 = veorq_u8(m18, m13), m23 = veorq_u8(m19, t25);

    const V m24 = veorq_u8(m22, m23), m25 = vandq_u8(m22, m20), m26 = veorq_u8(m21, m25);
    const V m27 = veorq_u8(m20, m21), m28 = veorq_u8(m23, m25), m29 = vandq_u8(m28, m27);
    const V m30 = vandq_u8(m26, m24), m31 = vandq_u8(m20, m23), m32 = vandq_u8(m27, m31);
    const V m33 = veorq_u8(m27, m25), m34 = vandq_u8(m21, m22), m35 = vandq_u8(m24, m34);
    const V m36 = veorq_u8(m24, m25), m37 = veorq_u8(m21, m29), m38 = veorq_u8(m32, m33);
    const V m39 = veorq_u8(m23, m30), m40 = veorq_u8(m35, m36), m41 = veorq_u8(m38, m40);
    V m42 = veorq_u8(m37, m39), m43 = veorq_u8(m37, m38), m44 = veorq_u8(m39, m40);
    V m45 = veorq_u8(m42, m41);

    // Re-form five cheap sums after the nonlinear middle layer. Keeping
    // their operands instead of all 18 products' inputs bounds live Qs.
    V a6 = t6, a3 = c3, a9 = c9, a1 = c1, a2 = c2;
    __asm__("" : "+w"(a6), "+w"(a3), "+w"(a9), "+w"(a1), "+w"(a2)
               : "w"(m37), "w"(m38), "w"(m39), "w"(m40));
    const V b8 = veorq_u8(u7, a6), b13 = veorq_u8(a3, c4), b17 = veorq_u8(a9, c16);
    const V b20 = veorq_u8(a1, t19), b23 = veorq_u8(a2, t22);

    V m46 = vandq_u8(m44, a6), m47 = vandq_u8(m40, b8), m48 = vandq_u8(m39, u7);
    V m49 = vandq_u8(m43, c16), m50 = vandq_u8(m38, a9), m51 = vandq_u8(m37, b17);
    V m52 = vandq_u8(m42, t15), m53 = vandq_u8(m45, t27), m54 = vandq_u8(m41, t10);
    V m55 = vandq_u8(m44, b13), m56 = vandq_u8(m40, b23), m57 = vandq_u8(m39, t19);
    V m58 = vandq_u8(m43, a3), m59 = vandq_u8(m38, t22), m60 = vandq_u8(m37, b20);
    const V m61 = vandq_u8(m42, a1), m62 = vandq_u8(m45, c4), m63 = vandq_u8(m41, a2);

    // Complete the products before the final linear map.
    __asm__("" : "+w"(m46), "+w"(m47), "+w"(m48), "+w"(m49), "+w"(m50),
                 "+w"(m51), "+w"(m52), "+w"(m53), "+w"(m54)
               : "w"(m55), "w"(m56), "w"(m57), "w"(m58), "w"(m59),
                 "w"(m60), "w"(m61), "w"(m62), "w"(m63));
    const V l0 = veorq_u8(m61, m62), l1 = veorq_u8(m50, m56), l2 = veorq_u8(m46, m48);
    const V l3 = veorq_u8(m47, m55), l4 = veorq_u8(m54, m58), l5 = veorq_u8(m49, m61);
    const V l6 = veorq_u8(m62, l5), l7 = veorq_u8(m46, l3), l8 = veorq_u8(m51, m59);
    const V l9 = veorq_u8(m52, m53), l10 = veorq_u8(m53, l4), l11 = veorq_u8(m60, l2);
    const V l12 = veorq_u8(m48, m51), l13 = veorq_u8(m50, l0), l14 = veorq_u8(m52, m61);
    const V l15 = veorq_u8(m55, l1), l16 = veorq_u8(m56, l0), l17 = veorq_u8(m57, l1);
    const V l18 = veorq_u8(m58, l8), l19 = veorq_u8(m63, l4), l20 = veorq_u8(l0, l1);
    const V l21 = veorq_u8(l1, l7), l22 = veorq_u8(l3, l12), l23 = veorq_u8(l18, l2);
    const V l24 = veorq_u8(l15, l9), l25 = veorq_u8(l6, l10), l26 = veorq_u8(l7, l9);
    const V l27 = veorq_u8(l8, l10), l28 = veorq_u8(l11, l14), l29 = veorq_u8(l11, l17);

    V s0 = veorq_u8(l6, l24), s1 = veorq_u8(l16, l26), s2 = veorq_u8(l19, l28);
    V s3 = veorq_u8(l6, l21), s4 = veorq_u8(l20, l22), s5 = veorq_u8(l25, l29);
    V s6 = veorq_u8(l13, l27), s7 = veorq_u8(l6, l23);
    __asm__ volatile("" : "+w"(s0), "+w"(s1), "+w"(s2), "+w"(s3),
                         "+w"(s4), "+w"(s5), "+w"(s6), "+w"(s7) :: "memory");
    return {s7, s6, s5, s4, s3, s2, s1, s0};
}

/* Swap bit groups in parallel in each of the 16 independent 8x8 matrices.
 * The same transpose converts back to the byte layout after the last round. */
template<int Shift>
static OCELOT_NEON_ALWAYS_INLINE void aes_swap_bits(uint8x16_t& a, uint8x16_t& b, uint8_t mask) noexcept {
    const uint8x16_t t = vandq_u8(veorq_u8(vshrq_n_u8(a, Shift), b), vdupq_n_u8(mask));
    a = veorq_u8(a, vshlq_n_u8(t, Shift));
    b = veorq_u8(b, t);
}

static OCELOT_NEON_ALWAYS_INLINE void aes_transpose(AesPlanes& x) noexcept {
    aes_swap_bits<1>(x.b0, x.b1, 0x55); aes_swap_bits<1>(x.b2, x.b3, 0x55);
    aes_swap_bits<1>(x.b4, x.b5, 0x55); aes_swap_bits<1>(x.b6, x.b7, 0x55);
    aes_swap_bits<2>(x.b0, x.b2, 0x33); aes_swap_bits<2>(x.b1, x.b3, 0x33);
    aes_swap_bits<2>(x.b4, x.b6, 0x33); aes_swap_bits<2>(x.b5, x.b7, 0x33);
    aes_swap_bits<4>(x.b0, x.b4, 0x0f); aes_swap_bits<4>(x.b1, x.b5, 0x0f);
    aes_swap_bits<4>(x.b2, x.b6, 0x0f); aes_swap_bits<4>(x.b3, x.b7, 0x0f);
}

alignas(16) static constexpr uint8_t kShSr[16] = {0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11};
alignas(16) static constexpr uint8_t kShR1[16] = {1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12};

static OCELOT_NEON_ALWAYS_INLINE uint8x16_t aes_column(
    uint8x16_t& plane, uint8x16_t sr, uint8x16_t rot) noexcept {
    const uint8x16_t y = vqtbl1q_u8(plane, sr);
    const uint8x16_t r = vqtbl1q_u8(y, rot);
    plane = veorq_u8(y, r);
    return veorq_u8(r, vreinterpretq_u8_u16(vrev32q_u16(vreinterpretq_u16_u8(plane))));
}

template<int Bit>
static OCELOT_NEON_ALWAYS_INLINE uint8x16_t aes_add_key(uint8x16_t y, uint8x16_t xt, uint8x16_t k) noexcept {
    // Complement the selected key bits to absorb the S-box affine constant.
    int8x16_t sign = vreinterpretq_s8_u8(vshlq_n_u8(k, 7 - Bit));
    // Avoid loop-carried bit masks from Clang's shift/compare folding.
    __asm__("" : "+w"(sign));
    const uint8x16_t bit = (0x63 & (1 << Bit)) ? vcgezq_s8(sign) : vcltzq_s8(sign);
    return veorq_u8(veorq_u8(y, xt), bit);
}

/* For column rotation R, MixColumns(y) = R(y) ^ R^2(d) ^ xtime(d),
 * d = y ^ R(y). In bit planes xtime is wiring plus the 0x1b feedback. */
static OCELOT_NEON_ALWAYS_INLINE AesPlanes aes_mix_key(AesPlanes x, uint8x16_t k) noexcept {
    // Materialize the two fixed permutations only after SubBytes.
    const uint8x16_t sr = vld1q_u8(opaque_ptr(kShSr));
    const uint8x16_t rot = vld1q_u8(opaque_ptr(kShR1));
    const uint8x16_t y7 = aes_column(x.b7, sr, rot);
    const uint8x16_t y0 = aes_column(x.b0, sr, rot);
    const uint8x16_t y1 = aes_column(x.b1, sr, rot);
    const uint8x16_t y2 = aes_column(x.b2, sr, rot);
    const uint8x16_t y3 = aes_column(x.b3, sr, rot);
    __asm__("" : "+w"(x.b4), "+w"(x.b5), "+w"(x.b6)
               : "w"(y7), "w"(y0), "w"(y1), "w"(y2), "w"(y3));
    const uint8x16_t y4 = aes_column(x.b4, sr, rot);
    const uint8x16_t y5 = aes_column(x.b5, sr, rot);
    const uint8x16_t y6 = aes_column(x.b6, sr, rot);
    return {aes_add_key<0>(y0, x.b7, k),
            aes_add_key<1>(y1, veorq_u8(x.b0, x.b7), k),
            aes_add_key<2>(y2, x.b1, k),
            aes_add_key<3>(y3, veorq_u8(x.b2, x.b7), k),
            aes_add_key<4>(y4, veorq_u8(x.b3, x.b7), k),
            aes_add_key<5>(y5, x.b4, k),
            aes_add_key<6>(y6, x.b5, k),
            aes_add_key<7>(y7, x.b6, k)};
}

static OCELOT_NEON_ALWAYS_INLINE uint8x16_t load_m0_1x(const uint8_t* p, uint32_t kb) noexcept {
    if (kb >= 16u) return vld1q_u8(p);
    const uint64_t lo = (kb == 4u) ? static_cast<uint64_t>(load_le32(p)) : load_le64(p);
    return vreinterpretq_u8_u64(make_u64x2(lo, 0ULL));
}

/* Keep the state transposed across all ten rounds. Only public lengths
 * affect padding, and the MMO feed-forward can read the input in place. */
OCELOT_NOINLINE static void aes128_mmo_v80_upto8(
    const uint8_t rk[11][16], const uint8_t* in16, uint8_t* out16, size_t n) noexcept {
    const uint8x16_t k0 = vld1q_u8(rk[0]);
    auto load = [&](size_t i) {
        return veorq_u8(vld1q_u8(in16 + (i < n ? 16u * i : 0u)), k0);
    };
    AesPlanes x{load(0), load(1), load(2), load(3), load(4), load(5), load(6), load(7)};
    aes_transpose(x);
    for (unsigned r = 1; r <= 10u; ++r) {
        x = aes_sub_bytes(x);
        if (r == 10u) break;
        x = aes_mix_key(x, vld1q_u8(rk[r]));
    }
    aes_transpose(x);
    // Reload the feed-forward input after the circuit to keep the
    // first block from staying live across all ten rounds.
    in16 = opaque_ptr(in16);
    const uint8x16_t k10 = veorq_u8(vld1q_u8(rk[10]), vdupq_n_u8(0x63));
    auto store = [&](size_t i, uint8x16_t b) {
        if (i < n) {
            const uint8x16_t last = veorq_u8(vqtbl1q_u8(b, vld1q_u8(kShSr)), k10);
            vst1q_u8(out16 + i * 16u, veorq_u8(last, vld1q_u8(in16 + i * 16u)));
        }
    };
    store(0, x.b0); store(1, x.b1); store(2, x.b2); store(3, x.b3);
    store(4, x.b4); store(5, x.b5); store(6, x.b6); store(7, x.b7);
}

OCELOT_NOINLINE void aes128_mmo_v80_blocks(
    const uint8_t rk[11][16], const uint8_t* in16, uint8_t* out16, size_t n) noexcept {
    while (n) {
        aes128_mmo_v80_upto8(rk, in16, out16, n);
        if (n <= 8u) break;
        n -= 8u;
        in16 += 128u;
        out16 += 128u;
    }
}

OCELOT_NOINLINE void prf_aes_v80(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi,
    uint32_t* out_tag32_odd, uint64_t* out_whitened_x0,
    uint64_t* io_vtc_lo, uint64_t* io_vtc_hi, int32_t vtc_sign) noexcept {
    const uint32_t kb = ctx->key_bytes;
    const bool want_vtc = (io_vtc_lo != nullptr && io_vtc_hi != nullptr);
    uint64_t vtc_lo = want_vtc ? *io_vtc_lo : 0ULL;
    uint64_t vtc_hi = want_vtc ? *io_vtc_hi : 0ULL;

    constexpr size_t kChunk = 64u;
    alignas(16) uint8_t blk_in_raw[kChunk * 16u];
    alignas(16) uint8_t blk_out_raw[kChunk * 16u];
    alignas(16) uint8_t blk_tmp_raw[kChunk * 16u];
    uint8_t* blk_in  = opaque_ptr(blk_in_raw);
    uint8_t* blk_out = opaque_ptr(blk_out_raw);
    uint8_t* blk_tmp = opaque_ptr(blk_tmp_raw);

    for (size_t base = 0; base < count; base += kChunk) {
        const size_t n = (count - base < kChunk) ? (count - base) : kChunk;
        const uint8_t* cptr = ptr + base * kb;

        if ((out_prng_lo || out_prng_hi || out_tag32_odd) || want_vtc) {
            for (size_t i = 0; i < n; ++i) {
                vst1q_u8(blk_in + i * 16u, load_m0_1x(cptr + i * kb, kb));
            }
        }

        if (out_prng_lo || out_prng_hi || out_tag32_odd) {
            aes128_mmo_v80_blocks(ctx->aes_rk1, blk_in, blk_out, n);
            if (kb == 32u) {
                for (size_t i = 0; i < n; ++i) {
                    const uint8x16_t t0 = vld1q_u8(blk_out + i * 16u);
                    vst1q_u8(blk_tmp + i * 16u, neon_xor128(t0, vld1q_u8(cptr + i * 32u + 16u)));
                }
                aes128_mmo_v80_blocks(ctx->aes_rk2, blk_tmp, blk_tmp, n);
                for (size_t i = 0; i < n; ++i) {
                    vst1q_u8(blk_out + i * 16u,
                             neon_xor128(vld1q_u8(blk_out + i * 16u), vld1q_u8(blk_tmp + i * 16u)));
                }
            }
            for (size_t i = 0; i < n; ++i) {
                const uint64_t h_lo = load_le64(blk_out + i * 16u);
                const uint64_t h_hi = load_le64(blk_out + i * 16u + 8u);
                if (out_prng_lo) out_prng_lo[base + i] = h_lo;
                if (out_prng_hi) out_prng_hi[base + i] = h_hi | 1ULL;
                if (out_tag32_odd) out_tag32_odd[base + i] = static_cast<uint32_t>(h_hi >> 32) | 1u;
            }
        }

        if (want_vtc) {
            aes128_mmo_v80_blocks(ctx->aes_rk_vtc, blk_in, blk_out, n);
            if (kb == 32u) {
                uint64_t clo = kVtcChainXorLo, chi = kVtcChainXorHi;
#if defined(__GNUC__) || defined(__clang__)
                __asm__("" : "+r"(clo), "+r"(chi) : "r"(cptr));
#endif
                const uint8x16_t cxor = vreinterpretq_u8_u64(make_u64x2(clo, chi));
                for (size_t i = 0; i < n; ++i) {
                    const uint8x16_t vb = vld1q_u8(blk_out + i * 16u);
                    vst1q_u8(blk_tmp + i * 16u,
                             neon_xor128(neon_xor128(vb, vld1q_u8(cptr + i * 32u + 16u)), cxor));
                }
                aes128_mmo_v80_blocks(ctx->aes_rk_vtc, blk_tmp, blk_out, n);
            }
            for (size_t i = 0; i < n; ++i) {
                vtc128_add_u64(vtc_lo, vtc_hi,
                               load_le64(blk_out + i * 16u), load_le64(blk_out + i * 16u + 8u), vtc_sign);
            }
        }

        if (out_whitened_x0) {
            if (kb == 4u) {
                for (size_t i = 0; i < n; ++i) out_whitened_x0[base + i] = static_cast<uint64_t>(load_le32(cptr + i * 4u));
            } else if (kb == 8u) {
                for (size_t i = 0; i < n; ++i) out_whitened_x0[base + i] = load_le64(cptr + i * 8u);
            } else if (kb == 16u) {
                uint64_t padc = kFeistelPadConst;
#if defined(__GNUC__) || defined(__clang__)
                __asm__("" : "+r"(padc) : "r"(cptr));
#endif
                for (size_t i = 0; i < n; ++i) {
                    vst1q_u8(blk_tmp + i * 16u,
                             vreinterpretq_u8_u64(make_u64x2(load_le64(cptr + i * 16u + 8u), padc)));
                }
                aes128_mmo_v80_blocks(ctx->aes_rk_vtc, blk_tmp, blk_out, n);
                for (size_t i = 0; i < n; ++i) {
                    out_whitened_x0[base + i] = load_le64(cptr + i * 16u) ^ load_le64(blk_out + i * 16u);
                }
            } else {
                for (size_t i = 0; i < n; ++i) {
                    vst1q_u8(blk_tmp + i * 16u, vld1q_u8(cptr + i * 32u + 8u));
                }
                aes128_mmo_v80_blocks(ctx->aes_rk_vtc, blk_tmp, blk_out, n);
                uint64_t padc = kFeistelPadConst;
#if defined(__GNUC__) || defined(__clang__)
                __asm__("" : "+r"(padc) : "r"(cptr));
#endif
                for (size_t i = 0; i < n; ++i) {
                    const uint8x16_t p1 = vreinterpretq_u8_u64(make_u64x2(load_le64(cptr + i * 32u + 24u), padc));
                    vst1q_u8(blk_tmp + i * 16u, neon_xor128(vld1q_u8(blk_out + i * 16u), p1));
                }
                aes128_mmo_v80_blocks(ctx->aes_rk_vtc, blk_tmp, blk_out, n);
                for (size_t i = 0; i < n; ++i) {
                    out_whitened_x0[base + i] = load_le64(cptr + i * 32u) ^ load_le64(blk_out + i * 16u);
                }
            }
        }
    }
    if (want_vtc) { *io_vtc_lo = vtc_lo; *io_vtc_hi = vtc_hi; }
}

OCELOT_NOINLINE void neon_v80_prf_eval_batch(
    const OcelotPrfCtx* ctx, const void* keys, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi,
    uint32_t* out_tag32_odd, uint64_t* out_whitened_x0,
    uint64_t* io_vtc_lo, uint64_t* io_vtc_hi, int32_t vtc_sign) noexcept {
    if (count == 0u) return;
    const uint8_t* ptr = static_cast<const uint8_t*>(keys);
    if (ctx->prf_mode != 0u) {
        prf_aes_v80(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd,
                    out_whitened_x0, io_vtc_lo, io_vtc_hi, vtc_sign);
        return;
    }
    const uint32_t kb = ctx->key_bytes;
    const bool want_vtc = (io_vtc_lo != nullptr && io_vtc_hi != nullptr);
    const bool full_outputs = (out_prng_lo != nullptr && out_prng_hi != nullptr &&
                               out_tag32_odd != nullptr && out_whitened_x0 != nullptr && want_vtc);
    uint64_t vtc_lo = want_vtc ? *io_vtc_lo : 0ULL;
    uint64_t vtc_hi = want_vtc ? *io_vtc_hi : 0ULL;
    if (full_outputs) {
        prf_sip_fused_full(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd,
                           out_whitened_x0, vtc_lo, vtc_hi, vtc_sign);
        *io_vtc_lo = vtc_lo;
        *io_vtc_hi = vtc_hi;
        return;
    }
    constexpr size_t kChunk = 64u;
    for (size_t base = 0; base < count; base += kChunk) {
        const size_t n = (count - base < kChunk) ? (count - base) : kChunk;
        const uint8_t* p = ptr + base * kb;
        if (out_prng_lo || out_prng_hi || out_tag32_odd) {
            prf_sip_item_chunk(ctx->sip_item_k0, ctx->sip_item_k1, kb, p, n,
                               out_prng_lo ? (out_prng_lo + base) : nullptr,
                               out_prng_hi ? (out_prng_hi + base) : nullptr,
                               out_tag32_odd ? (out_tag32_odd + base) : nullptr);
        }
        if (out_whitened_x0) {
            prf_sip_whiten_chunk(ctx->sip_mix_k0, ctx->sip_mix_k1, kb, p, n, out_whitened_x0 + base);
        }
        if (want_vtc) {
            prf_sip_vtc_chunk(ctx->sip_vtc_k0, ctx->sip_vtc_k1, kb, p, n, vtc_lo, vtc_hi, vtc_sign);
        }
    }
    if (want_vtc) { *io_vtc_lo = vtc_lo; *io_vtc_hi = vtc_hi; }
}

/* ==========================================================================
 * 3. 4-Wide Scalar-Unrolled SplitMix64 Stepper (64-bit GPR Multiply)
 * ========================================================================== */

OCELOT_NOINLINE void neon_v80_splitmix64_step_batch(
    uint64_t* __restrict io_state, const uint64_t* __restrict inc_odd, uint64_t* __restrict out_rand, size_t count) noexcept {
    size_t i = 0u;
    for (; i + 4u <= count; i += 4u) {
        const uint64_t s0 = io_state[i + 0u] + inc_odd[i + 0u];
        const uint64_t s1 = io_state[i + 1u] + inc_odd[i + 1u];
        const uint64_t s2 = io_state[i + 2u] + inc_odd[i + 2u];
        const uint64_t s3 = io_state[i + 3u] + inc_odd[i + 3u];
        io_state[i + 0u] = s0; io_state[i + 1u] = s1;
        io_state[i + 2u] = s2; io_state[i + 3u] = s3;
        uint64_t z0 = (s0 ^ (s0 >> 30)) * 0xBF58476D1CE4E5B9ULL;
        uint64_t z1 = (s1 ^ (s1 >> 30)) * 0xBF58476D1CE4E5B9ULL;
        uint64_t z2 = (s2 ^ (s2 >> 30)) * 0xBF58476D1CE4E5B9ULL;
        uint64_t z3 = (s3 ^ (s3 >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z0 = (z0 ^ (z0 >> 27)) * 0x94D049BB133111EBULL;
        z1 = (z1 ^ (z1 >> 27)) * 0x94D049BB133111EBULL;
        z2 = (z2 ^ (z2 >> 27)) * 0x94D049BB133111EBULL;
        z3 = (z3 ^ (z3 >> 27)) * 0x94D049BB133111EBULL;
        out_rand[i + 0u] = z0 ^ (z0 >> 31);
        out_rand[i + 1u] = z1 ^ (z1 >> 31);
        out_rand[i + 2u] = z2 ^ (z2 >> 31);
        out_rand[i + 3u] = z3 ^ (z3 >> 31);
    }
    for (; i < count; ++i) {
        const uint64_t s = io_state[i] + inc_odd[i];
        io_state[i] = s;
        uint64_t z = (s ^ (s >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        out_rand[i] = z ^ (z >> 31);
    }
}

/* ==========================================================================
 * 4. GF(2^64) Batch Ops (57-vmull_p8 Karatsuba, vqtbl1q_u8 Square, 0 Q-spills!)
 * ========================================================================== */

OCELOT_NOINLINE static void neon_v80_gf64_sqr_n_8(uint64_t x[8], unsigned nsq) noexcept {
    const uint8_t* vlut_p = kVlutBytes;
    const uint8_t* sq_p   = kSqSpreadBytes;
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(vlut_p), "+r"(sq_p));
#endif
    const uint8x16_t vlut = vld1q_u8(vlut_p);
    const uint8x16_t sq_tbl = vld1q_u8(sq_p);
    uint64x2_t v0 = vld1q_u64(x + 0u);
    uint64x2_t v1 = vld1q_u64(x + 2u);
    uint64x2_t v2 = vld1q_u64(x + 4u);
    uint64x2_t v3 = vld1q_u64(x + 6u);
    for (unsigned r = 0u; r < nsq; ++r) {
        v0 = gf64_sqr_tbl_2x(v0, sq_tbl, vlut);
        v1 = gf64_sqr_tbl_2x(v1, sq_tbl, vlut);
        v2 = gf64_sqr_tbl_2x(v2, sq_tbl, vlut);
        v3 = gf64_sqr_tbl_2x(v3, sq_tbl, vlut);
    }
    vst1q_u64(x + 0u, v0);
    vst1q_u64(x + 2u, v1);
    vst1q_u64(x + 4u, v2);
    vst1q_u64(x + 6u, v3);
}

OCELOT_NOINLINE static void neon_v80_gf64_mul_8(
    const uint64_t a[8], const uint64_t b[8], uint64_t out[8]) noexcept {
    alignas(16) uint8_t planes_raw[192];
    uint8_t* xt = opaque_ptr(planes_raw + 0);
    uint8_t* bt = opaque_ptr(planes_raw + 64);
    uint8_t* rt = opaque_ptr(planes_raw + 128);
    transpose_8u64_to_buf64(a, xt);
    transpose_8u64_to_buf64(b, bt);
    gf64_mul_8_buf_planes(xt, bt, rt);
    uint8x16_t o0, o1, o2, o3;
    transpose_buf64_to_4q(rt, o0, o1, o2, o3);
    vst1q_u64(out + 0u, vreinterpretq_u64_u8(o0));
    vst1q_u64(out + 2u, vreinterpretq_u64_u8(o1));
    vst1q_u64(out + 4u, vreinterpretq_u64_u8(o2));
    vst1q_u64(out + 6u, vreinterpretq_u64_u8(o3));
}

OCELOT_NOINLINE static void tu_gf64_inv8_batch(
    const uint64_t a1_in[8], uint64_t out[8]) noexcept {
    alignas(16) uint64_t a1_raw[8], c_raw[8], s_raw[8];
    uint64_t* a1 = opaque_ptr(a1_raw);
    uint64_t* c  = opaque_ptr(c_raw);
    uint64_t* s  = opaque_ptr(s_raw);
    copy_bytes(a1, a1_in, 64u);
    copy_bytes(c,  a1_in, 64u);
    neon_v80_gf64_sqr_n_8(c, 1u);
    neon_v80_gf64_mul_8(c, a1, c);
    neon_v80_gf64_sqr_n_8(c, 1u);
    neon_v80_gf64_mul_8(c, a1, c);
    copy_bytes(s, c, 64u);
    neon_v80_gf64_sqr_n_8(c, 3u);
    neon_v80_gf64_mul_8(c, s, c);
    neon_v80_gf64_sqr_n_8(c, 1u);
    neon_v80_gf64_mul_8(c, a1, c);
    copy_bytes(a1, c, 64u);
    neon_v80_gf64_sqr_n_8(c, 7u);
    neon_v80_gf64_mul_8(c, a1, c);
    copy_bytes(s, c, 64u);
    neon_v80_gf64_sqr_n_8(c, 14u);
    neon_v80_gf64_mul_8(c, s, c);
    copy_bytes(s, c, 64u);
    neon_v80_gf64_sqr_n_8(c, 28u);
    neon_v80_gf64_mul_8(c, s, c);
    neon_v80_gf64_sqr_n_8(c, 7u);
    neon_v80_gf64_mul_8(c, a1, c);
    neon_v80_gf64_sqr_n_8(c, 1u);
    copy_bytes(out, c, 64u);
}

OCELOT_NOINLINE void neon_v80_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t count) noexcept {
    if (b == nullptr && count == 8u) { tu_gf64_inv8_batch(a, out); return; }
    size_t i = 0;
    alignas(16) uint8_t planes_raw[192];
    uint8_t* xt = opaque_ptr(planes_raw + 0);
    uint8_t* bt = opaque_ptr(planes_raw + 64);
    uint8_t* rt = opaque_ptr(planes_raw + 128);
    for (; i + 8u <= count; i += 8u) {
        transpose_8u64_to_buf64(a + i, xt);
        transpose_8u64_to_buf64(b + i, bt);
        gf64_mul_8_buf_planes(xt, bt, rt);
        uint8x16_t o0, o1, o2, o3;
        transpose_buf64_to_4q(rt, o0, o1, o2, o3);
        vst1q_u64(out + i + 0u, vreinterpretq_u64_u8(o0));
        vst1q_u64(out + i + 2u, vreinterpretq_u64_u8(o1));
        vst1q_u64(out + i + 4u, vreinterpretq_u64_u8(o2));
        vst1q_u64(out + i + 6u, vreinterpretq_u64_u8(o3));
    }
    for (; i < count; ++i) out[i] = gf64_mul_1x_scalar(a[i], b[i]);
}

OCELOT_NOINLINE void neon_v80_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, size_t count) noexcept {
    size_t i = 0;
    alignas(16) uint8_t planes_raw[192];
    uint8_t* xt  = opaque_ptr(planes_raw + 0);
    uint8_t* x2t = opaque_ptr(planes_raw + 64);
    uint8_t* rt  = opaque_ptr(planes_raw + 128);
    for (; i + 8u <= count; i += 8u) {
        const uint8_t* vlut_p = kVlutBytes;
        const uint8_t* sq_p   = kSqSpreadBytes;
#if defined(__GNUC__) || defined(__clang__)
        __asm__("" : "+r"(vlut_p), "+r"(sq_p) : "r"(x + i));
#endif
        const uint8x16_t vlut = vld1q_u8(vlut_p);
        const uint8x16_t sq_tbl = vld1q_u8(sq_p);
        const uint64x2_t vx0 = vld1q_u64(x + i + 0);
        const uint64x2_t vx1 = vld1q_u64(x + i + 2);
        const uint64x2_t vx2 = vld1q_u64(x + i + 4);
        const uint64x2_t vx3 = vld1q_u64(x + i + 6);
        transpose_4q_to_buf64(vx0, vx1, vx2, vx3, xt);
        transpose_4q_to_buf64(
            gf64_sqr_tbl_2x(vx0, sq_tbl, vlut), gf64_sqr_tbl_2x(vx1, sq_tbl, vlut),
            gf64_sqr_tbl_2x(vx2, sq_tbl, vlut), gf64_sqr_tbl_2x(vx3, sq_tbl, vlut), x2t);
        gf64_mul_8_buf_planes(xt, x2t, rt);
        uint8x16_t o0, o1, o2, o3;
        transpose_buf64_to_4q(rt, o0, o1, o2, o3);
        vst1q_u64(out_x3 + i + 0u, vreinterpretq_u64_u8(o0));
        vst1q_u64(out_x3 + i + 2u, vreinterpretq_u64_u8(o1));
        vst1q_u64(out_x3 + i + 4u, vreinterpretq_u64_u8(o2));
        vst1q_u64(out_x3 + i + 6u, vreinterpretq_u64_u8(o3));
    }
    for (; i < count; ++i) {
        const uint64_t xi = x[i];
        out_x3[i] = gf64_mul_1x_scalar(gf64_mul_1x_scalar(xi, xi), xi);
    }
}

struct ArtinByteSliceTable {
    alignas(64) uint8_t tbl[16][8][16];
};

consteval ArtinByteSliceTable make_artin_slice_table() noexcept {
    const ArtinSchreierNibLut as_nib = make_artin_schreier_nib_lut_ce();
    ArtinByteSliceTable out{};
    for (unsigned nib = 0; nib < 16u; ++nib) {
        for (unsigned b = 0; b < 8u; ++b) {
            for (unsigned v = 0; v < 16u; ++v) {
                out.tbl[nib][b][v] = static_cast<uint8_t>(
                    (as_nib.tbl[nib][v] >> (b * 8u)) & 0xFFULL);
            }
        }
    }
    return out;
}

static constexpr ArtinByteSliceTable kArtinSlice = make_artin_slice_table();

// Each input byte contributes to all eight output planes. Transpose a tile
// once so each table pair serves several full-width lookups.
OCELOT_NOINLINE void artin_schreier_tiles(
    const uint64_t* h, uint64_t* out_u, uint8_t* out_valid, size_t count) noexcept {
    constexpr size_t tile = 128;
    alignas(16) uint8_t input[8 * tile], output[8 * tile];
    uint8_t* const in = opaque_ptr(input);
    uint8_t* const out = opaque_ptr(output);
    const uint8x16_t mask = vdupq_n_u8(15u);
    for (size_t base = 0; base < count;) {
        const size_t n = count - base < tile ? count - base : tile;
        for (size_t i = 0; i < n; i += 16) {
            const auto* src = reinterpret_cast<const uint8_t*>(h + base + i);
            const uint8x16x4_t a = vld4q_u8(src), b = vld4q_u8(src + 64);
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
            for (unsigned r = 0; r < 4; ++r) {
                vst1q_u8(in + r * tile + i, vuzp1q_u8(a.val[r], b.val[r]));
                vst1q_u8(in + (r + 4) * tile + i, vuzp2q_u8(a.val[r], b.val[r]));
            }
        }

        for (unsigned ib = 0; ib < 8; ++ib) {
            const auto& lo = kArtinSlice.tbl[2 * ib];
            const auto& hi = kArtinSlice.tbl[2 * ib + 1];
            for (size_t i = 0; i < n; i += 16) {
                const uint8x16_t x = vld1q_u8(in + ib * tile + i);
                const uint8x16_t l = vandq_u8(x, mask), u = vshrq_n_u8(x, 4);
#if defined(__clang__)
#pragma clang loop unroll(full)
#elif defined(__GNUC__)
#pragma GCC unroll 8
#endif
                for (unsigned r = 0; r < 8; ++r) {
                    uint8_t* dst = out + r * tile + i;
                    const uint8x16_t p = veorq_u8(vqtbl1q_u8(vld1q_u8(lo[r]), l),
                                                    vqtbl1q_u8(vld1q_u8(hi[r]), u));
                    vst1q_u8(dst, ib == 0 ? p : veorq_u8(vld1q_u8(dst), p));
                }
            }
        }

        for (size_t i = 0; i < n; i += 16) {
            const uint8x16_t top = vld1q_u8(in + 7 * tile + i);
            const uint8x16_t ok = vceqzq_u8(vandq_u8(veorq_u8(top, vshrq_n_u8(top, 2)), vdupq_n_u8(32)));
            vst1q_u8(out_valid + base + i, vshrq_n_u8(ok, 7));
            uint8x16x4_t a, b;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
            for (unsigned r = 0; r < 4; ++r) {
                const uint8x16_t x = vandq_u8(ok, vld1q_u8(out + r * tile + i));
                const uint8x16_t y = vandq_u8(ok, vld1q_u8(out + (r + 4) * tile + i));
                a.val[r] = vzip1q_u8(x, y);
                b.val[r] = vzip2q_u8(x, y);
            }
            auto* dst = reinterpret_cast<uint8_t*>(out_u + base + i);
            vst4q_u8(dst, a);
            vst4q_u8(dst + 64, b);
        }
        base += n;
    }
}

OCELOT_NOINLINE void neon_v80_gf64_artin_schreier_batch(
    const uint64_t* h, uint64_t* out_u, uint8_t* out_valid, size_t count) noexcept {
    const size_t bulk = count & ~size_t{15};
    if (bulk != 0)
        artin_schreier_tiles(h, out_u, out_valid, bulk);
    size_t i = bulk;
    const uint8x8_t m0f = vdup_n_u8(0x0Fu);
    alignas(16) uint8_t hbt_raw[64];
    alignas(16) uint8_t ubt_raw[64];
    uint8_t* hbt = opaque_ptr(hbt_raw);
    uint8_t* ubt = opaque_ptr(ubt_raw);
    for (; i + 8u <= count; i += 8u) {
        transpose_8u64_to_buf64(h + i, hbt);
        uint8x8_t ub0 = vdup_n_u8(0), ub1 = vdup_n_u8(0), ub2 = vdup_n_u8(0), ub3 = vdup_n_u8(0);
        uint8x8_t ub4 = vdup_n_u8(0), ub5 = vdup_n_u8(0), ub6 = vdup_n_u8(0), ub7 = vdup_n_u8(0);
        for (unsigned ib = 0; ib < 8u; ++ib) {
            const uint8x8_t hbi = vld1_u8(hbt + ib * 8u);
            const uint8x8_t nlo = vand_u8(hbi, m0f);
            const uint8x8_t nhi = vshr_n_u8(hbi, 4);
            const unsigned n0 = ib * 2u, n1 = n0 + 1u;
            ub0 = neon_xor8(ub0, neon_xor8(vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n0][0]), nlo), vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n1][0]), nhi)));
            ub1 = neon_xor8(ub1, neon_xor8(vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n0][1]), nlo), vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n1][1]), nhi)));
            ub2 = neon_xor8(ub2, neon_xor8(vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n0][2]), nlo), vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n1][2]), nhi)));
            ub3 = neon_xor8(ub3, neon_xor8(vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n0][3]), nlo), vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n1][3]), nhi)));
            ub4 = neon_xor8(ub4, neon_xor8(vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n0][4]), nlo), vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n1][4]), nhi)));
            ub5 = neon_xor8(ub5, neon_xor8(vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n0][5]), nlo), vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n1][5]), nhi)));
            ub6 = neon_xor8(ub6, neon_xor8(vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n0][6]), nlo), vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n1][6]), nhi)));
            ub7 = neon_xor8(ub7, neon_xor8(vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n0][7]), nlo), vqtbl1_u8(vld1q_u8(kArtinSlice.tbl[n1][7]), nhi)));
        }
        vst1_u8(ubt + 0,  ub0); vst1_u8(ubt + 8,  ub1); vst1_u8(ubt + 16, ub2); vst1_u8(ubt + 24, ub3);
        vst1_u8(ubt + 32, ub4); vst1_u8(ubt + 40, ub5); vst1_u8(ubt + 48, ub6); vst1_u8(ubt + 56, ub7);

        uint8x16_t o0, o1, o2, o3;
        transpose_buf64_to_4q(ubt, o0, o1, o2, o3);

        const uint8x8_t top_b = vld1_u8(hbt + 56u);
        const uint8x8_t tr_bad = vand_u8(neon_xor8(vshr_n_u8(top_b, 7), vshr_n_u8(top_b, 5)), vdup_n_u8(1u));
        vst1_u8(out_valid + i, vsub_u8(vdup_n_u8(1u), tr_bad));

        const uint64x2_t vzero = vdupq_n_u64(0ULL), vone = vdupq_n_u64(1ULL);
        auto mask_store = [&](size_t off, uint8x16_t oq) noexcept {
            const uint64x2_t hv = vld1q_u64(h + i + off);
            const uint64x2_t bad = vandq_u64(neon_xor_u64x2(vshrq_n_u64(hv, 63), vshrq_n_u64(hv, 61)), vone);
            vst1q_u64(out_u + i + off, vandq_u64(vreinterpretq_u64_u8(oq), vceqq_u64(bad, vzero)));
        };
        mask_store(0u, o0); mask_store(2u, o1); mask_store(4u, o2); mask_store(6u, o3);
    }
    for (; i < count; ++i) {
        const uint64_t hi = h[i];
        const uint64_t bad = ((hi >> 63) ^ (hi >> 61)) & 1ULL;
        const uint64_t ok = 1ULL - bad;
        out_valid[i] = static_cast<uint8_t>(ok);
        const uint64_t u =
            kArtinSchreierNib.tbl[0][(hi >>  0) & 0xFu] ^ kArtinSchreierNib.tbl[1][(hi >>  4) & 0xFu] ^
            kArtinSchreierNib.tbl[2][(hi >>  8) & 0xFu] ^ kArtinSchreierNib.tbl[3][(hi >> 12) & 0xFu] ^
            kArtinSchreierNib.tbl[4][(hi >> 16) & 0xFu] ^ kArtinSchreierNib.tbl[5][(hi >> 20) & 0xFu] ^
            kArtinSchreierNib.tbl[6][(hi >> 24) & 0xFu] ^ kArtinSchreierNib.tbl[7][(hi >> 28) & 0xFu] ^
            kArtinSchreierNib.tbl[8][(hi >> 32) & 0xFu] ^ kArtinSchreierNib.tbl[9][(hi >> 36) & 0xFu] ^
            kArtinSchreierNib.tbl[10][(hi >> 40) & 0xFu] ^ kArtinSchreierNib.tbl[11][(hi >> 44) & 0xFu] ^
            kArtinSchreierNib.tbl[12][(hi >> 48) & 0xFu] ^ kArtinSchreierNib.tbl[13][(hi >> 52) & 0xFu] ^
            kArtinSchreierNib.tbl[14][(hi >> 56) & 0xFu] ^ kArtinSchreierNib.tbl[15][(hi >> 60) & 0xFu];
        out_u[i] = u & (0ULL - ok);
    }
}

OCELOT_NOINLINE void neon_v80_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t count, uint64_t syndromes_odd[32]) noexcept {
    size_t i = 0;
    alignas(16) uint8_t planes_raw[128];
    uint8_t* pt  = opaque_ptr(planes_raw + 0);
    uint8_t* x2t = opaque_ptr(planes_raw + 64);
    for (; i + 8u <= count; i += 8u) {
        const uint8_t* vlut_p = kVlutBytes;
        const uint8_t* sq_p   = kSqSpreadBytes;
#if defined(__GNUC__) || defined(__clang__)
        __asm__("" : "+r"(vlut_p), "+r"(sq_p) : "r"(x + i));
#endif
        const uint8x16_t vlut = vld1q_u8(vlut_p);
        const uint8x16_t sq_tbl = vld1q_u8(sq_p);
        const uint64x2_t vx0 = vld1q_u64(x + i + 0);
        const uint64x2_t vx1 = vld1q_u64(x + i + 2);
        const uint64x2_t vx2 = vld1q_u64(x + i + 4);
        const uint64x2_t vx3 = vld1q_u64(x + i + 6);
        transpose_4q_to_buf64(vx0, vx1, vx2, vx3, pt);
        transpose_4q_to_buf64(
            gf64_sqr_tbl_2x(vx0, sq_tbl, vlut), gf64_sqr_tbl_2x(vx1, sq_tbl, vlut),
            gf64_sqr_tbl_2x(vx2, sq_tbl, vlut), gf64_sqr_tbl_2x(vx3, sq_tbl, vlut), x2t);
        syndromes_odd[0] ^= xor_reduce_buf64_planes(pt);
        for (unsigned j = 1; j < 32u; ++j) {
            gf64_mul_8_buf_planes(pt, x2t, pt);
            syndromes_odd[j] ^= xor_reduce_buf64_planes(pt);
        }
    }
    for (; i < count; ++i) {
        const uint64_t xi = x[i];
        if (xi == 0ULL) continue;
        const uint64_t x2 = gf64_mul_1x_scalar(xi, xi);
        uint64_t p = xi;
        syndromes_odd[0] ^= p;
        for (unsigned j = 1; j < 32u; ++j) {
            p = gf64_mul_1x_scalar(p, x2);
            syndromes_odd[j] ^= p;
        }
    }
}

OCELOT_NOINLINE void neon_v80_gf64_mul_scalar_xor_batch(
    uint64_t scalar_c, const uint64_t* src, uint64_t* io_dst, size_t count) noexcept {
    if (scalar_c == 0ULL || count == 0u) return;
    size_t i = 0;
    if (count >= 8u) {
        alignas(16) uint8_t planes_raw[192];
        uint8_t* xt = opaque_ptr(planes_raw + 0);
        uint8_t* bt = opaque_ptr(planes_raw + 64);
        uint8_t* rt = opaque_ptr(planes_raw + 128);
        for (unsigned k = 0; k < 8u; ++k) {
            vst1_u8(bt + k * 8u, vdup_n_u8(static_cast<uint8_t>(scalar_c >> (k * 8u))));
        }
        for (; i + 8u <= count; i += 8u) {
            transpose_8u64_to_buf64(src + i, xt);
            gf64_mul_8_buf_planes(xt, bt, rt);
            uint8x16_t o0, o1, o2, o3;
            transpose_buf64_to_4q(rt, o0, o1, o2, o3);
            vst1q_u64(io_dst + i + 0u, neon_xor_u64x2(vld1q_u64(io_dst + i + 0u), vreinterpretq_u64_u8(o0)));
            vst1q_u64(io_dst + i + 2u, neon_xor_u64x2(vld1q_u64(io_dst + i + 2u), vreinterpretq_u64_u8(o1)));
            vst1q_u64(io_dst + i + 4u, neon_xor_u64x2(vld1q_u64(io_dst + i + 4u), vreinterpretq_u64_u8(o2)));
            vst1q_u64(io_dst + i + 6u, neon_xor_u64x2(vld1q_u64(io_dst + i + 6u), vreinterpretq_u64_u8(o3)));
        }
    }
    for (; i < count; ++i) io_dst[i] ^= gf64_mul_1x_scalar(scalar_c, src[i]);
}

template <uint32_t Stride, bool IsAdd>
static OCELOT_NEON_ALWAYS_INLINE void combine_cells_fast_neon(
    uint8_t* __restrict dst,
    const uint8_t* __restrict src,
    size_t cell_count) noexcept {
    const uint32x4_t tail_xmask = vreinterpretq_u32_u64(make_u64x2(~uint64_t(0), 0ULL));
    constexpr uint32_t kLead16 = (Stride - 16u) >> 4;
    for (size_t c = 0; c < cell_count; ++c, dst += Stride, src += Stride) {
        for (uint32_t b = 0; b < kLead16; ++b) {
            const size_t off = static_cast<size_t>(b) * 16u;
            vst1q_u8(dst + off, neon_xor128(vld1q_u8(dst + off), vld1q_u8(src + off)));
        }
        uint8_t* td = dst + (Stride - 16u);
        const uint8_t* ts = src + (Stride - 16u);
        const uint8x16_t bd = vld1q_u8(td);
        const uint8x16_t bs = vld1q_u8(ts);
        const uint32x4_t vd = vreinterpretq_u32_u8(bd);
        const uint32x4_t vs = vreinterpretq_u32_u8(bs);
        const uint32x4_t vx = vreinterpretq_u32_u8(neon_xor128(bd, bs));
        const uint32x4_t va = IsAdd ? vaddq_u32(vd, vs) : vsubq_u32(vd, vs);
        vst1q_u8(td, vreinterpretq_u8_u32(vbslq_u32(tail_xmask, vx, va)));
    }
}

OCELOT_NOINLINE void neon_v80_cells_combine_homomorphic(
    void* dst_cells, const void* src_cells, size_t cell_count,
    uint32_t cell_stride_bytes, int32_t sign) noexcept {
    uint8_t* dst = static_cast<uint8_t*>(dst_cells);
    const uint8_t* src = static_cast<const uint8_t*>(src_cells);
    if (sign >= 0) {
        if (cell_stride_bytes == 32u) { combine_cells_fast_neon<32u, true>(dst, src, cell_count); return; }
        if (cell_stride_bytes == 48u) { combine_cells_fast_neon<48u, true>(dst, src, cell_count); return; }
        if (cell_stride_bytes == 80u) { combine_cells_fast_neon<80u, true>(dst, src, cell_count); return; }
    } else {
        if (cell_stride_bytes == 32u) { combine_cells_fast_neon<32u, false>(dst, src, cell_count); return; }
        if (cell_stride_bytes == 48u) { combine_cells_fast_neon<48u, false>(dst, src, cell_count); return; }
        if (cell_stride_bytes == 80u) { combine_cells_fast_neon<80u, false>(dst, src, cell_count); return; }
    }
    const uint32_t xor_words = (cell_stride_bytes - 8u) >> 3;
    for (size_t c = 0; c < cell_count; ++c, dst += cell_stride_bytes, src += cell_stride_bytes) {
#if defined(__clang__)
        _Pragma("clang loop vectorize(disable) interleave(disable)")
#elif defined(__GNUC__) && __GNUC__ >= 14
        _Pragma("GCC novector")
#endif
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

/* Fused Slot #9: Persistent 8-Lane Branchless ARM64 NEON Q24 Streaming Ingestion */
static inline uint64_t tu_load_le64(const uint8_t* p) noexcept {
    return load_le64(p);
}
static inline void tu_prf_eval_batch(
    const OcelotPrfCtx* ctx, const void* keys, size_t count,
    uint64_t* lo, uint64_t* hi, uint32_t* tag, uint64_t* wx,
    uint64_t* vtc_lo, uint64_t* vtc_hi, int32_t vtc_sign) noexcept {
    neon_v80_prf_eval_batch(ctx, keys, count, lo, hi, tag, wx, vtc_lo, vtc_hi, vtc_sign);
}
static inline void tu_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, size_t n) noexcept {
    neon_v80_gf64_cube_batch(x, out_x3, n);
}
static inline void tu_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept {
    neon_v80_gf64_mul_batch(a, b, out, n);
}
static inline void tu_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t n, uint64_t syn[32]) noexcept {
    neon_v80_gf64_pinsketch_accum_d32(x, n, syn);
}
#include "ocelot_arm64_ingest_impl.hpp"

/* OCSY 1.0 Baseline ARMv8.0-A NEON Synchronization Kernels (`Slots 10..15`, 0 Crypto, 0 Q-spills) */


static inline void tu_v2_gf64_mul_batch(const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept { neon_v80_gf64_mul_batch(a, b, out, n); }
#define OCELOT_SYNC_ISA_NEON_V80 1
#include "ocelot_sync_generic_impl.hpp"
#undef OCELOT_SYNC_ISA_NEON_V80


static constexpr OcelotKernelTable kNeonV80Kernels = {
    OCELOT_ISA_NEON_V80,
    "NEON_V80",
    &neon_v80_prf_eval_batch,
    &neon_v80_splitmix64_step_batch,
    &neon_v80_gf64_mul_batch,
    &neon_v80_gf64_cube_batch,
    &neon_v80_gf64_artin_schreier_batch,
    &neon_v80_gf64_pinsketch_accum_d32,
    &neon_v80_gf64_mul_scalar_xor_batch,
    &neon_v80_cells_combine_homomorphic,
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
static_assert(ocelot_kernel_table_complete(kNeonV80Kernels), "kNeonV80Kernels must populate all 19 kernel slots");

} // namespace neon_v80_impl
} // namespace

const OcelotKernelTable* ocelot_get_kernels_neon_v80() noexcept {
    return &neon_v80_impl::kNeonV80Kernels;
}

} // namespace ocelot

#if defined(__clang__)
#  pragma clang attribute pop
#endif
#endif /* defined(__aarch64__) || defined(_M_ARM64) */
