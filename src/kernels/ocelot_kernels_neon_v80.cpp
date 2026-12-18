/*
 * Ocelot Baseline ARMv8.0-A AdvSIMD Kernel TU (`OCELOT_ISA_NEON_V80`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Scoped flags: -march=armv8-a+simd+nocrypto
 * STRICT baseline ARMv8.0-A ONLY:
 *   - ZERO Crypto 64-bit pmull .1q/.2d (mandatory 8-bit vmull_p8 / pmull .8h ONLY!)
 *   - ZERO Crypto AES (aese/aesmc), ZERO SHA3 (eor3/xar/rax1/bcax), ZERO SVE/SME/FP16/DotProd/LSE
 *   - ZERO 128-bit Q-register stack spills (str/stp/stnp/ldr/ldp/ldnp q* on sp/x29/fp)
 *   - 57-vmull_p8 byte-sliced 4+4 Karatsuba GF(2^64) (0x1B) + 17-vmull_p8 byte-sliced square!
 */

#include "../internal/ocelot_kernels.hpp"
#include "../internal/ocelot_q24_tables.hpp"
#include "../internal/ocelot_v2_tables.hpp"
#include <arm_neon.h>
#include <string.h>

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

static OCELOT_NEON_ALWAYS_INLINE uint8_t* opaque_ptr(uint8_t* p) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(p));
#endif
    return p;
}

static OCELOT_NEON_ALWAYS_INLINE uint64x2_t make_u64x2(uint64_t a, uint64_t b) noexcept {
    return vcombine_u64(vcreate_u64(a), vcreate_u64(b));
}

/* ==========================================================================
 * 1. Baseline ARMv8.0-A 57-vmull_p8 Byte-Sliced 4+4 Karatsuba GF(2^64) (0x1B)
 * ========================================================================== */

static OCELOT_NEON_ALWAYS_INLINE void transpose_8u64_to_8d(
    const uint64_t* src8,
    uint8x8_t& x0, uint8x8_t& x1, uint8x8_t& x2, uint8x8_t& x3,
    uint8x8_t& x4, uint8x8_t& x5, uint8x8_t& x6, uint8x8_t& x7) noexcept {
    const uint8_t* p = reinterpret_cast<const uint8_t*>(src8);
    const uint8x16_t v0 = vld1q_u8(p + 0);
    const uint8x16_t v1 = vld1q_u8(p + 16);
    const uint8x16_t v2 = vld1q_u8(p + 32);
    const uint8x16_t v3 = vld1q_u8(p + 48);

    const uint8x16_t a0 = vuzp1q_u8(v0, v1), a1 = vuzp2q_u8(v0, v1);
    const uint8x16_t a2 = vuzp1q_u8(v2, v3), a3 = vuzp2q_u8(v2, v3);
    const uint8x16_t b0 = vuzp1q_u8(a0, a2), b1 = vuzp2q_u8(a0, a2);
    const uint8x16_t b2 = vuzp1q_u8(a1, a3), b3 = vuzp2q_u8(a1, a3);
    const uint8x16_t c0 = vuzp1q_u8(b0, b2), c1 = vuzp2q_u8(b0, b2);
    const uint8x16_t c2 = vuzp1q_u8(b1, b3), c3 = vuzp2q_u8(b1, b3);

    x0 = vget_low_u8(c0); x1 = vget_high_u8(c0);
    x2 = vget_low_u8(c2); x3 = vget_high_u8(c2);
    x4 = vget_low_u8(c1); x5 = vget_high_u8(c1);
    x6 = vget_low_u8(c3); x7 = vget_high_u8(c3);
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+w"(x0), "+w"(x1), "+w"(x2), "+w"(x3), "+w"(x4), "+w"(x5), "+w"(x6), "+w"(x7));
#endif
}

static OCELOT_NEON_ALWAYS_INLINE void transpose_8d_to_4q(
    uint8x8_t r0, uint8x8_t r1, uint8x8_t r2, uint8x8_t r3,
    uint8x8_t r4, uint8x8_t r5, uint8x8_t r6, uint8x8_t r7,
    uint8x16_t& o0, uint8x16_t& o1, uint8x16_t& o2, uint8x16_t& o3) noexcept {
    const uint8x16_t q0 = vcombine_u8(r0, r4);
    const uint8x16_t q1 = vcombine_u8(r1, r5);
    const uint8x16_t q2 = vcombine_u8(r2, r6);
    const uint8x16_t q3 = vcombine_u8(r3, r7);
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

static OCELOT_NEON_ALWAYS_INLINE void transpose_8d_to_8u64(
    uint8x8_t r0, uint8x8_t r1, uint8x8_t r2, uint8x8_t r3,
    uint8x8_t r4, uint8x8_t r5, uint8x8_t r6, uint8x8_t r7,
    uint64_t* dst8) noexcept {
    uint8x16_t o0, o1, o2, o3;
    transpose_8d_to_4q(r0, r1, r2, r3, r4, r5, r6, r7, o0, o1, o2, o3);
    uint8_t* p = reinterpret_cast<uint8_t*>(dst8);
    vst1q_u8(p + 0, o0);  vst1q_u8(p + 16, o1);
    vst1q_u8(p + 32, o2); vst1q_u8(p + 48, o3);
}

static OCELOT_NEON_ALWAYS_INLINE void transpose_8d_to_8u64_xor(
    uint8x8_t r0, uint8x8_t r1, uint8x8_t r2, uint8x8_t r3,
    uint8x8_t r4, uint8x8_t r5, uint8x8_t r6, uint8x8_t r7,
    uint64_t* dst8) noexcept {
    uint8x16_t o0, o1, o2, o3;
    transpose_8d_to_4q(r0, r1, r2, r3, r4, r5, r6, r7, o0, o1, o2, o3);
    uint8_t* p = reinterpret_cast<uint8_t*>(dst8);
    vst1q_u8(p + 0,  neon_xor128(vld1q_u8(p + 0),  o0));
    vst1q_u8(p + 16, neon_xor128(vld1q_u8(p + 16), o1));
    vst1q_u8(p + 32, neon_xor128(vld1q_u8(p + 32), o2));
    vst1q_u8(p + 48, neon_xor128(vld1q_u8(p + 48), o3));
}

/* Direct horizontal XOR across all 8 lanes in byte-sliced form (13 insns, 0 stack, 0 eor3!) */
static OCELOT_NEON_ALWAYS_INLINE uint64_t xor_reduce_8d_planes(
    uint8x8_t p0, uint8x8_t p1, uint8x8_t p2, uint8x8_t p3,
    uint8x8_t p4, uint8x8_t p5, uint8x8_t p6, uint8x8_t p7) noexcept {
    const uint8x16_t q0 = vcombine_u8(p0, p1);
    const uint8x16_t q1 = vcombine_u8(p2, p3);
    const uint8x16_t q2 = vcombine_u8(p4, p5);
    const uint8x16_t q3 = vcombine_u8(p6, p7);
    const uint8x16_t a0 = neon_xor128(vuzp1q_u8(q0, q1), vuzp2q_u8(q0, q1));
    const uint8x16_t a1 = neon_xor128(vuzp1q_u8(q2, q3), vuzp2q_u8(q2, q3));
    const uint8x16_t b0 = neon_xor128(vuzp1q_u8(a0, a1), vuzp2q_u8(a0, a1));
    const uint8x8_t lo = vget_low_u8(b0);
    const uint8x8_t hi = vget_high_u8(b0);
    const uint8x8_t r8 = neon_xor8(vuzp1_u8(lo, hi), vuzp2_u8(lo, hi));
    return vget_lane_u64(vreinterpret_u64_u8(r8), 0);
}

static OCELOT_NEON_ALWAYS_INLINE void mul4_bytes_vec(
    poly8x8_t a0, poly8x8_t a1, poly8x8_t a2, poly8x8_t a3,
    poly8x8_t c0, poly8x8_t c1, poly8x8_t c2, poly8x8_t c3,
    uint8x8_t out[8]) noexcept {
    uint16x8_t du;
    uint8x8_t prev_hi;

    du = vreinterpretq_u16_p16(vmull_p8(a0, c0));
    out[0] = vmovn_u16(du); prev_hi = vshrn_n_u16(du, 8);

    du = vreinterpretq_u16_p16(neon_xor_p16(vmull_p8(a0, c1), vmull_p8(a1, c0)));
    out[1] = neon_xor8(prev_hi, vmovn_u16(du)); prev_hi = vshrn_n_u16(du, 8);

    du = vreinterpretq_u16_p16(neon_xor_p16(neon_xor_p16(vmull_p8(a0, c2), vmull_p8(a1, c1)), vmull_p8(a2, c0)));
    out[2] = neon_xor8(prev_hi, vmovn_u16(du)); prev_hi = vshrn_n_u16(du, 8);

    {
        poly16x8_t acc = neon_xor_p16(vmull_p8(a0, c3), vmull_p8(a1, c2));
        acc = neon_xor_p16(acc, vmull_p8(a2, c1));
        du = vreinterpretq_u16_p16(neon_xor_p16(acc, vmull_p8(a3, c0)));
    }
    out[3] = neon_xor8(prev_hi, vmovn_u16(du)); prev_hi = vshrn_n_u16(du, 8);

    du = vreinterpretq_u16_p16(neon_xor_p16(neon_xor_p16(vmull_p8(a1, c3), vmull_p8(a2, c2)), vmull_p8(a3, c1)));
    out[4] = neon_xor8(prev_hi, vmovn_u16(du)); prev_hi = vshrn_n_u16(du, 8);

    du = vreinterpretq_u16_p16(neon_xor_p16(vmull_p8(a2, c3), vmull_p8(a3, c2)));
    out[5] = neon_xor8(prev_hi, vmovn_u16(du)); prev_hi = vshrn_n_u16(du, 8);

    du = vreinterpretq_u16_p16(vmull_p8(a3, c3));
    out[6] = neon_xor8(prev_hi, vmovn_u16(du));
    out[7] = vshrn_n_u16(du, 8);
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+w"(out[0]), "+w"(out[7]));
#endif
}

static OCELOT_NEON_ALWAYS_INLINE void fold_hi8_mod_0x1b(uint8x8_t R[8], const uint8x8_t U[8]) noexcept {
    const poly8x8_t v1B = vdup_n_p8(0x1Bu);
    for (int m = 0; m < 7; ++m) {
        const uint16x8_t red = vreinterpretq_u16_p16(vmull_p8(vreinterpret_p8_u8(U[m]), v1B));
        R[m]     = neon_xor8(R[m], vmovn_u16(red));
        R[m + 1] = neon_xor8(R[m + 1], vshrn_n_u16(red, 8));
    }
    const uint16x8_t red  = vreinterpretq_u16_p16(vmull_p8(vreinterpret_p8_u8(U[7]), v1B));
    R[7] = neon_xor8(R[7], vmovn_u16(red));
    const uint8x8_t carry = vshrn_n_u16(red, 8);
    const uint16x8_t red2 = vreinterpretq_u16_p16(vmull_p8(vreinterpret_p8_u8(carry), v1B));
    R[0] = neon_xor8(R[0], vmovn_u16(red2));
}

/* 8-lane general a[i] * b[i] via 57 vmull_p8 (b planes passed in opaque 64 B buffer -> 0 Q-spills!) */
OCELOT_NOINLINE void gf64_mul_8_from_planes(
    uint8x8_t x0, uint8x8_t x1, uint8x8_t x2, uint8x8_t x3,
    uint8x8_t x4, uint8x8_t x5, uint8x8_t x6, uint8x8_t x7,
    const uint8_t* bt64, uint8x8_t R[8]) noexcept {
    /* Stage L/D planes in 64-bit D-register scratch so GCC-13 & Clang-20 never exceed
     * 24 live V-registers (0 Q-register spills at -O3 and -O2). */
    uint8_t tmp_raw[64];
    uint8_t* tmp = opaque_ptr(tmp_raw);
    {
        uint8x8_t L[8];
        mul4_bytes_vec(
            vreinterpret_p8_u8(x0), vreinterpret_p8_u8(x1), vreinterpret_p8_u8(x2), vreinterpret_p8_u8(x3),
            vreinterpret_p8_u8(vld1_u8(bt64 + 0)),  vreinterpret_p8_u8(vld1_u8(bt64 + 8)),
            vreinterpret_p8_u8(vld1_u8(bt64 + 16)), vreinterpret_p8_u8(vld1_u8(bt64 + 24)), L);
        vst1_u8(tmp +  0, L[0]); vst1_u8(tmp +  8, L[1]);
        vst1_u8(tmp + 16, L[2]); vst1_u8(tmp + 24, L[3]);
        vst1_u8(tmp + 32, L[4]); vst1_u8(tmp + 40, L[5]);
        vst1_u8(tmp + 48, L[6]); vst1_u8(tmp + 56, L[7]);
    }
    x0 = neon_xor8(x0, x4); x1 = neon_xor8(x1, x5);
    x2 = neon_xor8(x2, x6); x3 = neon_xor8(x3, x7);
    uint8x8_t U[8];
    {
        uint8x8_t H[8];
        mul4_bytes_vec(
            vreinterpret_p8_u8(x4), vreinterpret_p8_u8(x5), vreinterpret_p8_u8(x6), vreinterpret_p8_u8(x7),
            vreinterpret_p8_u8(vld1_u8(bt64 + 32)), vreinterpret_p8_u8(vld1_u8(bt64 + 40)),
            vreinterpret_p8_u8(vld1_u8(bt64 + 48)), vreinterpret_p8_u8(vld1_u8(bt64 + 56)), H);
        vst1_u8(tmp + 32, neon_xor8(vld1_u8(tmp + 32), H[0]));
        vst1_u8(tmp + 40, neon_xor8(vld1_u8(tmp + 40), H[1]));
        vst1_u8(tmp + 48, neon_xor8(vld1_u8(tmp + 48), H[2]));
        vst1_u8(tmp + 56, neon_xor8(vld1_u8(tmp + 56), H[3]));
        U[4] = H[4]; U[5] = H[5]; U[6] = H[6]; U[7] = H[7];
    }
    {
        const uint8x8_t ys0 = neon_xor8(vld1_u8(bt64 + 0),  vld1_u8(bt64 + 32));
        const uint8x8_t ys1 = neon_xor8(vld1_u8(bt64 + 8),  vld1_u8(bt64 + 40));
        const uint8x8_t ys2 = neon_xor8(vld1_u8(bt64 + 16), vld1_u8(bt64 + 48));
        const uint8x8_t ys3 = neon_xor8(vld1_u8(bt64 + 24), vld1_u8(bt64 + 56));
        uint8x8_t S[8];
        mul4_bytes_vec(
            vreinterpret_p8_u8(x0), vreinterpret_p8_u8(x1), vreinterpret_p8_u8(x2), vreinterpret_p8_u8(x3),
            vreinterpret_p8_u8(ys0), vreinterpret_p8_u8(ys1), vreinterpret_p8_u8(ys2), vreinterpret_p8_u8(ys3), S);
        R[0] = vld1_u8(tmp +  0); R[1] = vld1_u8(tmp +  8);
        R[2] = vld1_u8(tmp + 16); R[3] = vld1_u8(tmp + 24);
        const uint8x8_t d0 = vld1_u8(tmp + 32), d1 = vld1_u8(tmp + 40);
        const uint8x8_t d2 = vld1_u8(tmp + 48), d3 = vld1_u8(tmp + 56);
        R[4] = neon_xor8(neon_xor8(R[0], d0), S[0]);
        R[5] = neon_xor8(neon_xor8(R[1], d1), S[1]);
        R[6] = neon_xor8(neon_xor8(R[2], d2), S[2]);
        R[7] = neon_xor8(neon_xor8(R[3], d3), S[3]);
        U[0] = neon_xor8(neon_xor8(U[4], d0), S[4]);
        U[1] = neon_xor8(neon_xor8(U[5], d1), S[5]);
        U[2] = neon_xor8(neon_xor8(U[6], d2), S[6]);
        U[3] = neon_xor8(neon_xor8(U[7], d3), S[7]);
    }
    fold_hi8_mod_0x1b(R, U);
}

/* 8-lane byte-sliced GF(2^64) squaring in 17 vmull_p8 (incremental fold -> 0 Q-spills on GCC & Clang!) */
static OCELOT_NEON_ALWAYS_INLINE void gf64_sqr_8_planes(
    uint8x8_t x0, uint8x8_t x1, uint8x8_t x2, uint8x8_t x3,
    uint8x8_t x4, uint8x8_t x5, uint8x8_t x6, uint8x8_t x7,
    uint8x8_t R[8]) noexcept {
    const poly8x8_t v1B = vdup_n_p8(0x1Bu);
    auto sq = [](uint8x8_t x, uint8x8_t& lo, uint8x8_t& hi) noexcept {
        const poly8x8_t px = vreinterpret_p8_u8(x);
        const uint16x8_t p = vreinterpretq_u16_p16(vmull_p8(px, px));
        lo = vmovn_u16(p);
        hi = vshrn_n_u16(p, 8);
    };
    auto fold_u = [&](uint8x8_t u, int m) noexcept {
        const uint16x8_t red = vreinterpretq_u16_p16(vmull_p8(vreinterpret_p8_u8(u), v1B));
        R[m] = neon_xor8(R[m], vmovn_u16(red));
        if (m < 7) {
            R[m + 1] = neon_xor8(R[m + 1], vshrn_n_u16(red, 8));
        } else {
            const uint8x8_t carry = vshrn_n_u16(red, 8);
            const uint16x8_t red2 = vreinterpretq_u16_p16(vmull_p8(vreinterpret_p8_u8(carry), v1B));
            R[0] = neon_xor8(R[0], vmovn_u16(red2));
        }
    };
    sq(x0, R[0], R[1]); sq(x1, R[2], R[3]); sq(x2, R[4], R[5]); sq(x3, R[6], R[7]);
#if defined(__GNUC__) && !defined(__clang__)
    __asm__("" : "+w"(R[0]), "+w"(R[1]), "+w"(R[2]), "+w"(R[3]), "+w"(R[4]), "+w"(R[5]), "+w"(R[6]), "+w"(R[7]));
#endif
    uint8x8_t lo, hi;
    sq(x4, lo, hi); fold_u(lo, 0); fold_u(hi, 1);
    sq(x5, lo, hi); fold_u(lo, 2); fold_u(hi, 3);
#if defined(__GNUC__) && !defined(__clang__)
    __asm__("" : "+w"(R[0]), "+w"(R[1]), "+w"(R[2]), "+w"(R[3]), "+w"(R[4]), "+w"(R[5]));
#endif
    sq(x6, lo, hi); fold_u(lo, 4); fold_u(hi, 5);
    sq(x7, lo, hi); fold_u(lo, 6); fold_u(hi, 7);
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
 * 2. 2-Stream NEON SipHash-2-4-128 & Baseline ARMv8.0-A AES-128-MMO
 *    3-pass L1D chunking + register-only vcombine => ZERO Q-spills, ZERO eor3!
 * ========================================================================== */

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
static OCELOT_NEON_ALWAYS_INLINE uint64x2_t neon_rotl64_2(uint64x2_t v) noexcept {
    uint64x2_t res;
    if constexpr (R == 32) {
        res = vreinterpretq_u64_u32(vrev64q_u32(vreinterpretq_u32_u64(v)));
    } else {
        res = vorrq_u64(vshlq_n_u64(v, R), vshrq_n_u64(v, 64 - R));
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+w"(res));
#endif
    return res;
}

static OCELOT_NEON_ALWAYS_INLINE void neon_sipround(
    uint64x2_t& v0, uint64x2_t& v1, uint64x2_t& v2, uint64x2_t& v3) noexcept {
    v0 = vaddq_u64(v0, v1); v1 = neon_rotl64_2<13>(v1); v1 = neon_xor_u64x2(v1, v0); v0 = neon_rotl64_2<32>(v0);
    v2 = vaddq_u64(v2, v3); v3 = neon_rotl64_2<16>(v3); v3 = neon_xor_u64x2(v3, v2);
    v0 = vaddq_u64(v0, v3); v3 = neon_rotl64_2<21>(v3); v3 = neon_xor_u64x2(v3, v0);
    v2 = vaddq_u64(v2, v1); v1 = neon_rotl64_2<17>(v1); v1 = neon_xor_u64x2(v1, v2); v2 = neon_rotl64_2<32>(v2);
}

static OCELOT_NEON_ALWAYS_INLINE void sip_absorb_neon(
    uint64x2_t& v0, uint64x2_t& v1, uint64x2_t& v2, uint64x2_t& v3, uint64x2_t m) noexcept {
    v3 = neon_xor_u64x2(v3, m);
    neon_sipround(v0, v1, v2, v3);
    neon_sipround(v0, v1, v2, v3);
    v0 = neon_xor_u64x2(v0, m);
}

static OCELOT_NEON_ALWAYS_INLINE void siphash24_128_2x(
    uint64_t k0, uint64_t k1, const uint8_t* p0, const uint8_t* p1, uint32_t kb,
    uint64x2_t& out_lo, uint64x2_t& out_hi) noexcept {
    uint64x2_t v0 = vdupq_n_u64(0x736f6d6570736575ULL ^ k0);
    uint64x2_t v1 = vdupq_n_u64(0x646f72616e646f6dULL ^ k1 ^ 0xEEULL);
    uint64x2_t v2 = vdupq_n_u64(0x6c7967656e657261ULL ^ k0);
    uint64x2_t v3 = vdupq_n_u64(0x7465646279746573ULL ^ k1);
    if (kb == 4u) {
        const uint64x2_t m = make_u64x2(static_cast<uint64_t>(load_le32(p0)) | (4ULL << 56),
                                        static_cast<uint64_t>(load_le32(p1)) | (4ULL << 56));
        sip_absorb_neon(v0, v1, v2, v3, m);
    } else {
        sip_absorb_neon(v0, v1, v2, v3, make_u64x2(load_le64(p0), load_le64(p1)));
        if (kb >= 16u) sip_absorb_neon(v0, v1, v2, v3, make_u64x2(load_le64(p0 + 8), load_le64(p1 + 8)));
        if (kb == 32u) {
            sip_absorb_neon(v0, v1, v2, v3, make_u64x2(load_le64(p0 + 16), load_le64(p1 + 16)));
            sip_absorb_neon(v0, v1, v2, v3, make_u64x2(load_le64(p0 + 24), load_le64(p1 + 24)));
        }
        sip_absorb_neon(v0, v1, v2, v3, vdupq_n_u64(static_cast<uint64_t>(kb) << 56));
    }
    v2 = neon_xor_u64x2(v2, vdupq_n_u64(0xEEULL));
    neon_sipround(v0, v1, v2, v3); neon_sipround(v0, v1, v2, v3);
    neon_sipround(v0, v1, v2, v3); neon_sipround(v0, v1, v2, v3);
    out_lo = neon_xor_u64x2(neon_xor_u64x2(v0, v1), neon_xor_u64x2(v2, v3));
    v1 = neon_xor_u64x2(v1, vdupq_n_u64(0xDDULL));
    neon_sipround(v0, v1, v2, v3); neon_sipround(v0, v1, v2, v3);
    neon_sipround(v0, v1, v2, v3); neon_sipround(v0, v1, v2, v3);
    out_hi = neon_xor_u64x2(neon_xor_u64x2(v0, v1), neon_xor_u64x2(v2, v3));
}

static OCELOT_NEON_ALWAYS_INLINE uint64x2_t siphash24_64_tail_2x(
    uint64_t k0, uint64_t k1, const uint8_t* p0, const uint8_t* p1, uint32_t kb) noexcept {
    uint64x2_t v0 = vdupq_n_u64(0x736f6d6570736575ULL ^ k0);
    uint64x2_t v1 = vdupq_n_u64(0x646f72616e646f6dULL ^ k1);
    uint64x2_t v2 = vdupq_n_u64(0x6c7967656e657261ULL ^ k0);
    uint64x2_t v3 = vdupq_n_u64(0x7465646279746573ULL ^ k1);
    sip_absorb_neon(v0, v1, v2, v3, make_u64x2(load_le64(p0 + 8), load_le64(p1 + 8)));
    if (kb == 32u) {
        sip_absorb_neon(v0, v1, v2, v3, make_u64x2(load_le64(p0 + 16), load_le64(p1 + 16)));
        sip_absorb_neon(v0, v1, v2, v3, make_u64x2(load_le64(p0 + 24), load_le64(p1 + 24)));
    }
    sip_absorb_neon(v0, v1, v2, v3, vdupq_n_u64(static_cast<uint64_t>(kb - 8u) << 56));
    v2 = neon_xor_u64x2(v2, vdupq_n_u64(0xFFULL));
    neon_sipround(v0, v1, v2, v3); neon_sipround(v0, v1, v2, v3);
    neon_sipround(v0, v1, v2, v3); neon_sipround(v0, v1, v2, v3);
    return neon_xor_u64x2(neon_xor_u64x2(v0, v1), neon_xor_u64x2(v2, v3));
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

/* Baseline ARMv8.0-A NEON ShiftRows + MixColumns FIPS-197 AES-128-MMO (0 aese/aesmc, 0 Q-spills!) */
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

static constexpr uint8_t kShSr[16] = {0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11};
static constexpr uint8_t kShR1[16] = {1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12};
static constexpr uint8_t kShR2[16] = {2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13};
static constexpr uint8_t kShR3[16] = {3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14};

static OCELOT_NEON_ALWAYS_INLINE uint8x16_t neon_aes_xtime(uint8x16_t v) noexcept {
    const uint8x16_t hi = vreinterpretq_u8_s8(vshrq_n_s8(vreinterpretq_s8_u8(v), 7));
    return neon_xor128(vaddq_u8(v, v), vandq_u8(hi, vdupq_n_u8(0x1Bu)));
}

static OCELOT_NEON_ALWAYS_INLINE uint8x16_t load_m0_1x(const uint8_t* p, uint32_t kb) noexcept {
    if (kb >= 16u) return vld1q_u8(p);
    const uint64_t lo = (kb == 4u) ? static_cast<uint64_t>(load_le32(p)) : load_le64(p);
    return vreinterpretq_u8_u64(make_u64x2(lo, 0ULL));
}

OCELOT_NOINLINE uint8x16_t aes128_mmo_v80(const uint8_t rk[11][16], uint8x16_t m) noexcept {
    const uint8x16_t sh_sr = vld1q_u8(kShSr);
    const uint8x16_t sh_r1 = vld1q_u8(kShR1);
    const uint8x16_t sh_r2 = vld1q_u8(kShR2);
    const uint8x16_t sh_r3 = vld1q_u8(kShR3);
    uint8x16_t s = neon_xor128(m, vld1q_u8(rk[0]));
    uint8_t buf_raw[16];
    uint8_t* buf = opaque_ptr(buf_raw);
    for (unsigned r = 1; r <= 9u; ++r) {
        vst1q_u8(buf, vqtbl1q_u8(s, sh_sr));
        for (unsigned j = 0; j < 16u; ++j) buf[j] = kAesSbox[buf[j]];
        const uint8x16_t t  = vld1q_u8(buf);
        const uint8x16_t r1 = vqtbl1q_u8(t, sh_r1);
        const uint8x16_t r2 = vqtbl1q_u8(t, sh_r2);
        const uint8x16_t r3 = vqtbl1q_u8(t, sh_r3);
        const uint8x16_t mc = neon_xor128(neon_aes_xtime(neon_xor128(t, r1)), neon_xor128(r1, neon_xor128(r2, r3)));
        s = neon_xor128(mc, vld1q_u8(rk[r]));
    }
    vst1q_u8(buf, vqtbl1q_u8(s, sh_sr));
    for (unsigned j = 0; j < 16u; ++j) buf[j] = kAesSbox[buf[j]];
    const uint8x16_t last = neon_xor128(vld1q_u8(buf), vld1q_u8(rk[10]));
    return neon_xor128(last, m);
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
    for (size_t i = 0; i < count; ++i) {
        const uint8_t* p = ptr + i * kb;
        if (out_prng_lo || out_prng_hi || out_tag32_odd) {
            uint8x16_t hb = aes128_mmo_v80(ctx->aes_rk1, load_m0_1x(p, kb));
            uint64x2_t hu = vreinterpretq_u64_u8(hb);
            uint64_t h_lo = vgetq_lane_u64(hu, 0), h_hi = vgetq_lane_u64(hu, 1);
            if (kb == 32u) {
#if defined(__GNUC__) || defined(__clang__)
                __asm__("" : "+r"(p), "+r"(h_lo), "+r"(h_hi));
#endif
                hb = aes128_mmo_v80(ctx->aes_rk2, neon_xor128(hb, vld1q_u8(p + 16)));
                hu = vreinterpretq_u64_u8(hb);
                h_lo ^= vgetq_lane_u64(hu, 0);
                h_hi ^= vgetq_lane_u64(hu, 1);
            }
            if (out_prng_lo) out_prng_lo[i] = h_lo;
            if (out_prng_hi) out_prng_hi[i] = h_hi | 1ULL;
            if (out_tag32_odd) out_tag32_odd[i] = static_cast<uint32_t>(h_hi >> 32) | 1u;
        }
        if (out_whitened_x0) {
#if defined(__GNUC__) || defined(__clang__)
            __asm__("" : "+r"(p));
#endif
            if (kb == 4u) out_whitened_x0[i] = static_cast<uint64_t>(load_le32(p));
            else if (kb == 8u) out_whitened_x0[i] = load_le64(p);
            else if (kb == 16u) {
                uint64_t pad = kFeistelPadConst;
#if defined(__GNUC__) || defined(__clang__)
                __asm__("" : "+r"(pad));
#endif
                const uint8x16_t bw = vreinterpretq_u8_u64(make_u64x2(load_le64(p + 8), pad));
                const uint8x16_t hw = aes128_mmo_v80(ctx->aes_rk_vtc, bw);
                out_whitened_x0[i] = load_le64(p) ^ vgetq_lane_u64(vreinterpretq_u64_u8(hw), 0);
            } else {
                const uint8x16_t w0 = aes128_mmo_v80(ctx->aes_rk_vtc, vld1q_u8(p + 8));
                uint64_t pad = kFeistelPadConst;
#if defined(__GNUC__) || defined(__clang__)
                __asm__("" : "+r"(p), "+r"(pad));
#endif
                const uint8x16_t p1 = vreinterpretq_u8_u64(make_u64x2(load_le64(p + 24), pad));
                const uint8x16_t hw = aes128_mmo_v80(ctx->aes_rk_vtc, neon_xor128(w0, p1));
                out_whitened_x0[i] = load_le64(p) ^ vgetq_lane_u64(vreinterpretq_u64_u8(hw), 0);
            }
        }
        if (want_vtc) {
#if defined(__GNUC__) || defined(__clang__)
            __asm__("" : "+r"(p));
#endif
            uint8x16_t vb = aes128_mmo_v80(ctx->aes_rk_vtc, load_m0_1x(p, kb));
            if (kb == 32u) {
                uint64_t clo = kVtcChainXorLo, chi = kVtcChainXorHi;
#if defined(__GNUC__) || defined(__clang__)
                __asm__("" : "+r"(p), "+r"(clo), "+r"(chi));
#endif
                const uint8x16_t cxor = vreinterpretq_u8_u64(make_u64x2(clo, chi));
                vb = aes128_mmo_v80(ctx->aes_rk_vtc, neon_xor128(neon_xor128(vb, vld1q_u8(p + 16)), cxor));
            }
            const uint64x2_t vu = vreinterpretq_u64_u8(vb);
            vtc128_add_u64(vtc_lo, vtc_hi, vgetq_lane_u64(vu, 0), vgetq_lane_u64(vu, 1), vtc_sign);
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
    uint64_t vtc_lo = want_vtc ? *io_vtc_lo : 0ULL;
    uint64_t vtc_hi = want_vtc ? *io_vtc_hi : 0ULL;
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
 * 3. 2-Lane NEON SplitMix64 Stepper (vmull_u32 64-bit Multiply)
 * ========================================================================== */

static OCELOT_NEON_ALWAYS_INLINE uint64x2_t neon_mul64_u64x2(uint64x2_t a, uint64x2_t b) noexcept {
    const uint32x2_t a_lo = vmovn_u64(a);
    const uint32x2_t a_hi = vshrn_n_u64(a, 32);
    const uint32x2_t b_lo = vmovn_u64(b);
    const uint32x2_t b_hi = vshrn_n_u64(b, 32);
    const uint64x2_t lo_lo = vmull_u32(a_lo, b_lo);
    const uint64x2_t cross = vaddq_u64(vmull_u32(a_lo, b_hi), vmull_u32(a_hi, b_lo));
    return vaddq_u64(lo_lo, vshlq_n_u64(cross, 32));
}

OCELOT_NOINLINE void neon_v80_splitmix64_step_batch(
    uint64_t* io_state, const uint64_t* inc_odd, uint64_t* out_rand, size_t count) noexcept {
    const uint64x2_t c1 = vdupq_n_u64(0xBF58476D1CE4E5B9ULL);
    const uint64x2_t c2 = vdupq_n_u64(0x94D049BB133111EBULL);
    size_t i = 0;
    for (; i + 2u <= count; i += 2u) {
        const uint64x2_t s = vaddq_u64(vld1q_u64(io_state + i), vld1q_u64(inc_odd + i));
        vst1q_u64(io_state + i, s);
        uint64x2_t z = neon_mul64_u64x2(neon_xor_u64x2(s, vshrq_n_u64(s, 30)), c1);
        z = neon_mul64_u64x2(neon_xor_u64x2(z, vshrq_n_u64(z, 27)), c2);
        vst1q_u64(out_rand + i, neon_xor_u64x2(z, vshrq_n_u64(z, 31)));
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
 * 4. GF(2^64) Batch Ops (57-vmull_p8 Karatsuba, 17-vmull_p8 Square, 0 Q-spills)
 * ========================================================================== */

OCELOT_NOINLINE static void tu_gf64_inv8_batch(
    const uint64_t a1_in[8], uint64_t out[8]) noexcept {
    uint8_t saved_raw[64];
    uint8_t cur_raw[64];
    uint8_t* saved_bt = opaque_ptr(saved_raw);
    uint8_t* cur_bt   = opaque_ptr(cur_raw);

    auto store_planes = [](uint8_t* dst,
                           uint8x8_t p0, uint8x8_t p1, uint8x8_t p2, uint8x8_t p3,
                           uint8x8_t p4, uint8x8_t p5, uint8x8_t p6, uint8x8_t p7) noexcept {
        vst1_u8(dst +  0, p0); vst1_u8(dst +  8, p1);
        vst1_u8(dst + 16, p2); vst1_u8(dst + 24, p3);
        vst1_u8(dst + 32, p4); vst1_u8(dst + 40, p5);
        vst1_u8(dst + 48, p6); vst1_u8(dst + 56, p7);
    };

    auto sq_inplace = [](uint8x8_t& p0, uint8x8_t& p1, uint8x8_t& p2, uint8x8_t& p3,
                         uint8x8_t& p4, uint8x8_t& p5, uint8x8_t& p6, uint8x8_t& p7) noexcept {
        uint8x8_t R[8];
        gf64_sqr_8_planes(p0, p1, p2, p3, p4, p5, p6, p7, R);
        p0 = R[0]; p1 = R[1]; p2 = R[2]; p3 = R[3];
        p4 = R[4]; p5 = R[5]; p6 = R[6]; p7 = R[7];
    };

    auto mul_bt_inplace = [](uint8x8_t& p0, uint8x8_t& p1, uint8x8_t& p2, uint8x8_t& p3,
                             uint8x8_t& p4, uint8x8_t& p5, uint8x8_t& p6, uint8x8_t& p7,
                             const uint8_t* bt) noexcept {
        uint8x8_t R[8];
        gf64_mul_8_from_planes(p0, p1, p2, p3, p4, p5, p6, p7, bt, R);
        p0 = R[0]; p1 = R[1]; p2 = R[2]; p3 = R[3];
        p4 = R[4]; p5 = R[5]; p6 = R[6]; p7 = R[7];
    };

    uint8x8_t p0, p1, p2, p3, p4, p5, p6, p7;
    transpose_8u64_to_8d(a1_in, p0, p1, p2, p3, p4, p5, p6, p7);
    store_planes(saved_bt, p0, p1, p2, p3, p4, p5, p6, p7); /* a1 */

    sq_inplace(p0, p1, p2, p3, p4, p5, p6, p7);
    mul_bt_inplace(p0, p1, p2, p3, p4, p5, p6, p7, saved_bt); /* a2 */

    sq_inplace(p0, p1, p2, p3, p4, p5, p6, p7);
    mul_bt_inplace(p0, p1, p2, p3, p4, p5, p6, p7, saved_bt); /* a3 */

    store_planes(cur_bt, p0, p1, p2, p3, p4, p5, p6, p7);
    for (unsigned r = 0; r < 3u; ++r) sq_inplace(p0, p1, p2, p3, p4, p5, p6, p7);
    mul_bt_inplace(p0, p1, p2, p3, p4, p5, p6, p7, cur_bt); /* a6 */

    sq_inplace(p0, p1, p2, p3, p4, p5, p6, p7);
    mul_bt_inplace(p0, p1, p2, p3, p4, p5, p6, p7, saved_bt); /* a7 */

    store_planes(saved_bt, p0, p1, p2, p3, p4, p5, p6, p7); /* a7 */
    for (unsigned r = 0; r < 7u; ++r) sq_inplace(p0, p1, p2, p3, p4, p5, p6, p7);
    mul_bt_inplace(p0, p1, p2, p3, p4, p5, p6, p7, saved_bt); /* a14 */

    store_planes(cur_bt, p0, p1, p2, p3, p4, p5, p6, p7);
    for (unsigned r = 0; r < 14u; ++r) sq_inplace(p0, p1, p2, p3, p4, p5, p6, p7);
    mul_bt_inplace(p0, p1, p2, p3, p4, p5, p6, p7, cur_bt); /* a28 */

    store_planes(cur_bt, p0, p1, p2, p3, p4, p5, p6, p7);
    for (unsigned r = 0; r < 28u; ++r) sq_inplace(p0, p1, p2, p3, p4, p5, p6, p7);
    mul_bt_inplace(p0, p1, p2, p3, p4, p5, p6, p7, cur_bt); /* a56 */

    for (unsigned r = 0; r < 7u; ++r) sq_inplace(p0, p1, p2, p3, p4, p5, p6, p7);
    mul_bt_inplace(p0, p1, p2, p3, p4, p5, p6, p7, saved_bt); /* a63 */

    sq_inplace(p0, p1, p2, p3, p4, p5, p6, p7); /* 2^64 - 2 */
    transpose_8d_to_8u64(p0, p1, p2, p3, p4, p5, p6, p7, out);
}

OCELOT_NOINLINE void neon_v80_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t count) noexcept {
    if (b == nullptr && count == 8u) { tu_gf64_inv8_batch(a, out); return; }
    size_t i = 0;
    uint8_t bt_raw[64];
    uint8_t* bt = opaque_ptr(bt_raw);
    for (; i + 8u <= count; i += 8u) {
        uint8x8_t y0, y1, y2, y3, y4, y5, y6, y7;
        transpose_8u64_to_8d(b + i, y0, y1, y2, y3, y4, y5, y6, y7);
        vst1_u8(bt + 0, y0);  vst1_u8(bt + 8, y1);  vst1_u8(bt + 16, y2); vst1_u8(bt + 24, y3);
        vst1_u8(bt + 32, y4); vst1_u8(bt + 40, y5); vst1_u8(bt + 48, y6); vst1_u8(bt + 56, y7);
        uint8x8_t x0, x1, x2, x3, x4, x5, x6, x7;
        transpose_8u64_to_8d(a + i, x0, x1, x2, x3, x4, x5, x6, x7);
        uint8x8_t R[8];
        gf64_mul_8_from_planes(x0, x1, x2, x3, x4, x5, x6, x7, bt, R);
        transpose_8d_to_8u64(R[0], R[1], R[2], R[3], R[4], R[5], R[6], R[7], out + i);
    }
    for (; i < count; ++i) out[i] = gf64_mul_1x_scalar(a[i], b[i]);
}

OCELOT_NOINLINE void neon_v80_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, uint64_t* io_global_s3, size_t count) noexcept {
    uint64_t acc_s3 = io_global_s3 ? *io_global_s3 : 0ULL;
    size_t i = 0;
    uint8_t x2t_raw[64];
    uint8_t* x2t = opaque_ptr(x2t_raw);
    for (; i + 8u <= count; i += 8u) {
        uint8x8_t x0, x1, x2, x3, x4, x5, x6, x7;
        transpose_8u64_to_8d(x + i, x0, x1, x2, x3, x4, x5, x6, x7);
        uint8x8_t S2[8];
        gf64_sqr_8_planes(x0, x1, x2, x3, x4, x5, x6, x7, S2);
        for (unsigned k = 0; k < 8u; ++k) vst1_u8(x2t + k * 8u, S2[k]);
        alignas(16) uint8x8_t R_raw[8];
        uint8x8_t* R = R_raw;
#if defined(__GNUC__) && !defined(__clang__)
        __asm__("" : "+r"(R));
#endif
        gf64_mul_8_from_planes(x0, x1, x2, x3, x4, x5, x6, x7, x2t, R);
        if (out_x3) {
            uint8x16_t o0, o1, o2, o3;
            transpose_8d_to_4q(R[0], R[1], R[2], R[3], R[4], R[5], R[6], R[7], o0, o1, o2, o3);
            uint8_t* p = reinterpret_cast<uint8_t*>(out_x3 + i);
            vst1q_u8(p + 0, o0);  vst1q_u8(p + 16, o1);
            vst1q_u8(p + 32, o2); vst1q_u8(p + 48, o3);
            const uint64x2_t xr = vreinterpretq_u64_u8(
                neon_xor128(neon_xor128(o0, o1), neon_xor128(o2, o3)));
            acc_s3 ^= vgetq_lane_u64(xr, 0) ^ vgetq_lane_u64(xr, 1);
        } else {
            acc_s3 ^= xor_reduce_8d_planes(R[0], R[1], R[2], R[3], R[4], R[5], R[6], R[7]);
        }
    }
    for (; i < count; ++i) {
        const uint64_t xi = x[i];
        const uint64_t x3 = gf64_mul_1x_scalar(gf64_mul_1x_scalar(xi, xi), xi);
        if (out_x3) out_x3[i] = x3;
        acc_s3 ^= x3;
    }
    if (io_global_s3) *io_global_s3 = acc_s3;
}

OCELOT_NOINLINE void neon_v80_gf64_artin_schreier_batch(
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

OCELOT_NOINLINE void neon_v80_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t count, uint64_t syndromes_odd[32]) noexcept {
    size_t i = 0;
    uint8_t x2t_raw[64];
    uint8_t* x2t = opaque_ptr(x2t_raw);
    for (; i + 8u <= count; i += 8u) {
        uint8x8_t p0, p1, p2, p3, p4, p5, p6, p7;
        transpose_8u64_to_8d(x + i, p0, p1, p2, p3, p4, p5, p6, p7);
        uint8x8_t S2[8];
        gf64_sqr_8_planes(p0, p1, p2, p3, p4, p5, p6, p7, S2);
        for (unsigned k = 0; k < 8u; ++k) vst1_u8(x2t + k * 8u, S2[k]);
        syndromes_odd[0] ^= xor_reduce_8d_planes(p0, p1, p2, p3, p4, p5, p6, p7);
        for (unsigned j = 1; j < 32u; ++j) {
            uint8x8_t N[8];
            gf64_mul_8_from_planes(p0, p1, p2, p3, p4, p5, p6, p7, x2t, N);
            p0 = N[0]; p1 = N[1]; p2 = N[2]; p3 = N[3];
            p4 = N[4]; p5 = N[5]; p6 = N[6]; p7 = N[7];
            syndromes_odd[j] ^= xor_reduce_8d_planes(p0, p1, p2, p3, p4, p5, p6, p7);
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
        uint8_t bt_raw[64];
        uint8_t* bt = opaque_ptr(bt_raw);
        for (unsigned k = 0; k < 8u; ++k) {
            vst1_u8(bt + k * 8u, vdup_n_u8(static_cast<uint8_t>(scalar_c >> (k * 8u))));
        }
        for (; i + 8u <= count; i += 8u) {
            uint8x8_t x0, x1, x2, x3, x4, x5, x6, x7;
            transpose_8u64_to_8d(src + i, x0, x1, x2, x3, x4, x5, x6, x7);
            uint8x8_t R[8];
            gf64_mul_8_from_planes(x0, x1, x2, x3, x4, x5, x6, x7, bt, R);
            transpose_8d_to_8u64_xor(R[0], R[1], R[2], R[3], R[4], R[5], R[6], R[7], io_dst + i);
        }
    }
    for (; i < count; ++i) io_dst[i] ^= gf64_mul_1x_scalar(scalar_c, src[i]);
}

OCELOT_NOINLINE void neon_v80_cells_combine_homomorphic(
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
                vst1q_u8(dst + off, neon_xor128(vld1q_u8(dst + off), vld1q_u8(src + off)));
            }
            uint8_t* t_d = dst + cell_stride_bytes - 16u;
            const uint8_t* t_s = src + cell_stride_bytes - 16u;
            const uint64x1_t xlo = veor_u64(vld1_u64(reinterpret_cast<const uint64_t*>(t_d)),
                                            vld1_u64(reinterpret_cast<const uint64_t*>(t_s)));
            const uint32x2_t dhi = vld1_u32(reinterpret_cast<const uint32_t*>(t_d + 8));
            const uint32x2_t shi = vld1_u32(reinterpret_cast<const uint32_t*>(t_s + 8));
            const uint32x2_t rhi = (sign >= 0) ? vadd_u32(dhi, shi) : vsub_u32(dhi, shi);
            vst1_u64(reinterpret_cast<uint64_t*>(t_d), xlo);
            vst1_u32(reinterpret_cast<uint32_t*>(t_d + 8), rhi);
        }
        return;
    }
    const uint32_t xor_words = (cell_stride_bytes - 8u) >> 3;
    for (size_t c = 0; c < cell_count; ++c, dst += cell_stride_bytes, src += cell_stride_bytes) {
#if defined(__clang__)
        _Pragma("clang loop vectorize(disable) interleave(disable)")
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

/* Fused Slot #9: Portable Direct-Scatter + Cell-0 Hoist Q24 Ingestion */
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
    const uint64_t* x, uint64_t* out_x3, uint64_t* io_s3, size_t n) noexcept {
    neon_v80_gf64_cube_batch(x, out_x3, io_s3, n);
}
static inline void tu_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept {
    neon_v80_gf64_mul_batch(a, b, out, n);
}
static inline void tu_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t n, uint64_t syn[32]) noexcept {
    neon_v80_gf64_pinsketch_accum_d32(x, n, syn);
}
#include "ocelot_generic_ingest_impl.hpp"


/* OCELOT_2.0 (`OC20`) Baseline ARMv8.0-A NEON Kernels (`Slots 10..13`, 0 Crypto, 0 Q-spills!) */
static inline uint8_t v80_gf_xtime(uint8_t x) noexcept {
    return static_cast<uint8_t>((static_cast<uint32_t>(x) << 1u) ^ ((x & 0x80u) ? 0x1Bu : 0u));
}

OCELOT_NOINLINE static void tu_v2_aesenc1_16(const uint8_t s[16], const uint8_t rk[16], uint8_t out[16]) noexcept {
    auto mix_col = [&](unsigned c, uint8_t a0, uint8_t a1, uint8_t a2, uint8_t a3) noexcept {
        const uint8_t xr = static_cast<uint8_t>(a0 ^ a1 ^ a2 ^ a3);
        out[c + 0u] = static_cast<uint8_t>(a0 ^ xr ^ v80_gf_xtime(static_cast<uint8_t>(a0 ^ a1)) ^ rk[c + 0u]);
        out[c + 1u] = static_cast<uint8_t>(a1 ^ xr ^ v80_gf_xtime(static_cast<uint8_t>(a1 ^ a2)) ^ rk[c + 1u]);
        out[c + 2u] = static_cast<uint8_t>(a2 ^ xr ^ v80_gf_xtime(static_cast<uint8_t>(a2 ^ a3)) ^ rk[c + 2u]);
        out[c + 3u] = static_cast<uint8_t>(a3 ^ xr ^ v80_gf_xtime(static_cast<uint8_t>(a3 ^ a0)) ^ rk[c + 3u]);
    };
    const uint8_t s0  = kAesSbox[s[0]],  s5  = kAesSbox[s[5]],  s10 = kAesSbox[s[10]], s15 = kAesSbox[s[15]];
    const uint8_t s4  = kAesSbox[s[4]],  s9  = kAesSbox[s[9]],  s14 = kAesSbox[s[14]], s3  = kAesSbox[s[3]];
    const uint8_t s8  = kAesSbox[s[8]],  s13 = kAesSbox[s[13]], s2  = kAesSbox[s[2]],  s7  = kAesSbox[s[7]];
    const uint8_t s12 = kAesSbox[s[12]], s1  = kAesSbox[s[1]],  s6  = kAesSbox[s[6]],  s11 = kAesSbox[s[11]];
    mix_col(0u,  s0,  s5,  s10, s15);
    mix_col(4u,  s4,  s9,  s14, s3);
    mix_col(8u,  s8,  s13, s2,  s7);
    mix_col(12u, s12, s1,  s6,  s11);
}

static inline void tu_v2_xor128(uint8_t* dst, const uint8_t* src) noexcept {
    for (unsigned off = 0u; off < 128u; off += 16u) {
        vst1q_u8(dst + off, neon_xor128(vld1q_u8(dst + off), vld1q_u8(src + off)));
    }
}

static inline void tu_v2_gf256_scale128(uint8_t* io_buf, uint8_t c) noexcept {
    const uint8x16_t tlo = vld1q_u8(kV2Gf256.mul_lo[c]);
    const uint8x16_t thi = vld1q_u8(kV2Gf256.mul_hi[c]);
    const uint8x16_t m0f = vdupq_n_u8(0x0Fu);
    for (unsigned off = 0u; off < 128u; off += 16u) {
        const uint8x16_t v = vld1q_u8(io_buf + off);
        const uint8x16_t p = neon_xor128(vqtbl1q_u8(tlo, vandq_u8(v, m0f)), vqtbl1q_u8(thi, vshrq_n_u8(v, 4)));
        vst1q_u8(io_buf + off, p);
    }
}

static inline void tu_v2_gf256_mul128_xor(uint8_t* io_dst, const uint8_t* src, uint8_t c) noexcept {
    const uint8x16_t tlo = vld1q_u8(kV2Gf256.mul_lo[c]);
    const uint8x16_t thi = vld1q_u8(kV2Gf256.mul_hi[c]);
    const uint8x16_t m0f = vdupq_n_u8(0x0Fu);
    for (unsigned off = 0u; off < 128u; off += 16u) {
        const uint8x16_t v = vld1q_u8(src + off);
        const uint8x16_t p = neon_xor128(vqtbl1q_u8(tlo, vandq_u8(v, m0f)), vqtbl1q_u8(thi, vshrq_n_u8(v, 4)));
        vst1q_u8(io_dst + off, neon_xor128(vld1q_u8(io_dst + off), p));
    }
}

static inline void tu_v2_gf256_mul128_dual_xor(uint8_t* io_a, uint8_t* io_b, const uint8_t* src, uint8_t c) noexcept {
    const uint8x16_t tlo = vld1q_u8(kV2Gf256.mul_lo[c]);
    const uint8x16_t thi = vld1q_u8(kV2Gf256.mul_hi[c]);
    const uint8x16_t m0f = vdupq_n_u8(0x0Fu);
    for (unsigned off = 0u; off < 128u; off += 16u) {
        const uint8x16_t v = vld1q_u8(src + off);
        const uint8x16_t p = neon_xor128(vqtbl1q_u8(tlo, vandq_u8(v, m0f)), vqtbl1q_u8(thi, vshrq_n_u8(v, 4)));
        vst1q_u8(io_a + off, neon_xor128(vld1q_u8(io_a + off), p));
        vst1q_u8(io_b + off, neon_xor128(vld1q_u8(io_b + off), p));
    }
}

static inline void tu_v2_gf256_mul_xor_bytes(uint8_t c, const uint8_t* src, uint8_t* io_dst, size_t n) noexcept {
    size_t i = 0u;
    if (c == 1u) {
        for (; i + 16u <= n; i += 16u) {
            vst1q_u8(io_dst + i, neon_xor128(vld1q_u8(io_dst + i), vld1q_u8(src + i)));
        }
        for (; i < n; ++i) io_dst[i] ^= src[i];
        return;
    }
    const uint8x16_t tlo = vld1q_u8(kV2Gf256.mul_lo[c]);
    const uint8x16_t thi = vld1q_u8(kV2Gf256.mul_hi[c]);
    const uint8x16_t m0f = vdupq_n_u8(0x0Fu);
    for (; i + 16u <= n; i += 16u) {
        const uint8x16_t v = vld1q_u8(src + i);
        const uint8x16_t p = neon_xor128(vqtbl1q_u8(tlo, vandq_u8(v, m0f)), vqtbl1q_u8(thi, vshrq_n_u8(v, 4)));
        vst1q_u8(io_dst + i, neon_xor128(vld1q_u8(io_dst + i), p));
    }
    for (; i < n; ++i) {
        const uint8_t v = src[i];
        io_dst[i] ^= static_cast<uint8_t>(kV2Gf256.mul_lo[c][v & 15u] ^ kV2Gf256.mul_hi[c][v >> 4u]);
    }
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static void neon_build_aff5_luts(const uint64_t aff_mat8x8[5], uint64_t* out_u64_20) noexcept {
    for (unsigned j = 0u; j < 5u; ++j) {
        uint64_t A = aff_mat8x8[j];
        uint64_t cols = 0ULL;
        for (unsigned in_b = 0u; in_b < 8u; ++in_b) {
            uint64_t col = 0ULL;
            for (unsigned out_b = 0u; out_b < 8u; ++out_b) {
                uint64_t bit = (A >> (8u * (7u - out_b) + in_b)) & 1ULL;
#if defined(__GNUC__) || defined(__clang__)
                __asm__("" : "+r"(bit));
#endif
                col |= (bit << out_b);
            }
            cols |= (col << (8u * in_b));
        }
        for (unsigned half = 0u; half < 2u; ++half) {
            const uint64_t c0 = (cols >> (32u * half +  0u)) & 0xFFULL;
            const uint64_t c1 = (cols >> (32u * half +  8u)) & 0xFFULL;
            const uint64_t c2 = (cols >> (32u * half + 16u)) & 0xFFULL;
            const uint64_t c3 = (cols >> (32u * half + 24u)) & 0xFFULL;
            uint64_t q0 = 0ULL;
            for (unsigned nib = 0u; nib < 8u; ++nib) {
                uint64_t v0 = ((nib & 1u) ? c0 : 0ULL) ^ ((nib & 2u) ? c1 : 0ULL) ^ ((nib & 4u) ? c2 : 0ULL);
#if defined(__GNUC__) || defined(__clang__)
                __asm__("" : "+r"(v0));
#endif
                q0 |= (v0 << (8u * nib));
            }
            const uint64_t q1 = q0 ^ (c3 * 0x0101010101010101ULL);
            out_u64_20[j * 4u + half * 2u + 0u] = q0;
            out_u64_20[j * 4u + half * 2u + 1u] = q1;
        }
    }
}

static inline uint32_t tu_v2_gf4_nullspace_scan_impl(
    const uint8_t* w8_window,
    const uint8_t stencil_offs[11],
    const uint8_t* const h_in_planes[5],
    const uint64_t aff_mat8x8[5],
    uint32_t count,
    uint16_t* out_hit_offsets,
    uint32_t max_hits) noexcept {
    alignas(16) uint64_t luts_u64[20];
    uint8_t* luts = opaque_ptr(reinterpret_cast<uint8_t*>(luts_u64));
    neon_build_aff5_luts(aff_mat8x8, reinterpret_cast<uint64_t*>(luts));
    const uint8x16_t tlo0 = vld1q_u8(luts +   0), thi0 = vld1q_u8(luts +  16);
    const uint8x16_t tlo1 = vld1q_u8(luts +  32), thi1 = vld1q_u8(luts +  48);
    const uint8x16_t tlo2 = vld1q_u8(luts +  64), thi2 = vld1q_u8(luts +  80);
    const uint8x16_t tlo3 = vld1q_u8(luts +  96), thi3 = vld1q_u8(luts + 112);
    const uint8x16_t tlo4 = vld1q_u8(luts + 128), thi4 = vld1q_u8(luts + 144);
    const uint8x16_t m0f   = vdupq_n_u8(0x0Fu);
    const uint8x16_t vzero = vdupq_n_u8(0u);

    uint32_t n_hits = 0u;
    for (uint32_t r = 0u; r < count; r += 16u) {
        uint8x16_t acc = vld1q_u8(w8_window + r + stencil_offs[0]);
        for (unsigned k = 1u; k < 11u; ++k) {
            acc = neon_xor128(acc, vld1q_u8(w8_window + r + stencil_offs[k]));
        }
        auto step_h = [&](uint8x16_t a, const uint8_t* hp, uint8x16_t vlo, uint8x16_t vhi) noexcept -> uint8x16_t {
            const uint8x16_t hv = vld1q_u8(hp + r);
            const uint8x16_t p  = neon_xor128(vqtbl1q_u8(vlo, vandq_u8(hv, m0f)), vqtbl1q_u8(vhi, vshrq_n_u8(hv, 4)));
            return neon_xor128(a, p);
        };
        acc = step_h(acc, h_in_planes[0], tlo0, thi0);
        acc = step_h(acc, h_in_planes[1], tlo1, thi1);
        acc = step_h(acc, h_in_planes[2], tlo2, thi2);
        acc = step_h(acc, h_in_planes[3], tlo3, thi3);
        acc = step_h(acc, h_in_planes[4], tlo4, thi4);

        const uint64x2_t eq = vreinterpretq_u64_u8(vceqq_u8(acc, vzero));
        const uint64_t eq0 = vgetq_lane_u64(eq, 0);
        const uint64_t eq1 = vgetq_lane_u64(eq, 1);
        if ((eq0 | eq1) != 0ULL) {
            for (unsigned b = 0u; b < 8u; ++b) {
                if (((eq0 >> (8u * b)) & 0xFFULL) != 0ULL && (r + b) < count && n_hits < max_hits) {
                    out_hit_offsets[n_hits++] = static_cast<uint16_t>(r + b);
                }
            }
            for (unsigned b = 0u; b < 8u; ++b) {
                if (((eq1 >> (8u * b)) & 0xFFULL) != 0ULL && (r + 8u + b) < count && n_hits < max_hits) {
                    out_hit_offsets[n_hits++] = static_cast<uint16_t>(r + 8u + b);
                }
            }
        }
    }
    return n_hits;
}
#include "ocelot_v2_generic_impl.hpp"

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
    &tu_v2_feistel_vtc_batch,
    &tu_v2_sr_irs_encode_planes128,
    &tu_v2_gf256_mul_xor_batch,
    &tu_v2_gf4_nullspace_scan
};

} // namespace neon_v80_impl
} // namespace

const OcelotKernelTable* ocelot_get_kernels_neon_v80() noexcept {
    return &neon_v80_impl::kNeonV80Kernels;
}

} // namespace ocelot
