/*
 * Ocelot Runtime-Gated ARM64 Crypto (FEAT_PMULL + FEAT_AES) Kernel TU (`OCELOT_ISA_NEON_PMULL`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Scoped flags: -march=armv8-a+simd+crypto (runtime-gated on AT_HWCAP HWCAP_PMULL & HWCAP_AES)
 *   - Dual-pipe 4-wide vmull_p64/vmull_high_p64 + vqtbl1q_u8 nibble-spread squaring GF(2^64) (0x1B)
 *   - Fused single-pass 8-block hardware vaeseq_u8/vaesmcq_u8 FIPS-197 AES-128-MMO
 *   - Fused 4-stream NEON SipHash-2-4-128 (vsliq_n_u64 + vqtbl1q_u8 rotl16 + vrev64q_u32 rotl32)
 *   - Vectorized 8-lane vqtbl1_u8 branchless GF(2^64) Artin-Schreier degree-2 solver
 *   - Persistent 4-slot branchless ARM64 Q24 streaming sketch ingestion
 * Strictly ZERO SVE/SME/SHA3/FP16/BF16/DotProd/LSE and ZERO 128-bit Q-register stack spills!
 */

#include "../internal/ocelot_kernels.hpp"
#include "../internal/ocelot_q24_tables.hpp"
#include "../internal/ocelot_v2_tables.hpp"
#include <arm_neon.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_PMULL_ALWAYS_INLINE __attribute__((always_inline)) inline
#else
#  define OCELOT_PMULL_ALWAYS_INLINE inline
#endif

namespace ocelot {
namespace {
namespace neon_pmull_impl {

static OCELOT_PMULL_ALWAYS_INLINE void copy_bytes(void* dst, const void* src, size_t n) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    __builtin_memcpy(dst, src, n);
#else
    memcpy(dst, src, n);
#endif
}

static OCELOT_PMULL_ALWAYS_INLINE uint32_t load_le32(const uint8_t* p) noexcept {
    uint32_t v; copy_bytes(&v, p, 4); return v;
}

static OCELOT_PMULL_ALWAYS_INLINE uint64_t load_le64(const uint8_t* p) noexcept {
    uint64_t v; copy_bytes(&v, p, 8); return v;
}

static OCELOT_PMULL_ALWAYS_INLINE uint64_t rotl64_s(uint64_t x, unsigned r) noexcept {
    return (x << r) | (x >> (64u - r));
}

static OCELOT_PMULL_ALWAYS_INLINE void vtc128_add_u64(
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

/* +w barriers prevent Clang/GCC from fusing 3-way XOR / shift-XOR into ARMv8.2-SHA3 eor3/xar! */
static OCELOT_PMULL_ALWAYS_INLINE uint8x16_t neon_xor128(uint8x16_t a, uint8x16_t b) noexcept {
    uint8x16_t r = veorq_u8(a, b);
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+w"(r));
#endif
    return r;
}

static OCELOT_PMULL_ALWAYS_INLINE uint64x2_t neon_xor_u64x2(uint64x2_t a, uint64x2_t b) noexcept {
    uint64x2_t r = veorq_u64(a, b);
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+w"(r));
#endif
    return r;
}

static OCELOT_PMULL_ALWAYS_INLINE uint8x8_t neon_xor8(uint8x8_t a, uint8x8_t b) noexcept {
    uint8x8_t r = veor_u8(a, b);
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+w"(r));
#endif
    return r;
}

static OCELOT_PMULL_ALWAYS_INLINE uint64x2_t make_u64x2(uint64_t a, uint64_t b) noexcept {
    return vcombine_u64(vcreate_u64(a), vcreate_u64(b));
}

template <typename T>
static OCELOT_PMULL_ALWAYS_INLINE T* opaque_ptr(T* p) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(p));
#endif
    return p;
}

/* ==========================================================================
 * 1. Hardware vmull_p64/vmull_high_p64 + vqtbl1q_u8 Nibble-Spread GF(2^64) (0x1B)
 * ========================================================================== */

alignas(16) static constexpr uint8_t kVlutBytes[16] = {
    0x00, 0x1B, 0x2D, 0x36, 0x5A, 0x41, 0x77, 0x6C,
    0, 0, 0, 0, 0, 0, 0, 0
};

alignas(16) static constexpr uint8_t kSqSpreadBytes[16] = {
    0x00, 0x01, 0x04, 0x05, 0x10, 0x11, 0x14, 0x15,
    0x40, 0x41, 0x44, 0x45, 0x50, 0x51, 0x54, 0x55
};

static OCELOT_PMULL_ALWAYS_INLINE uint64_t gf64_mul_pmull_1x(uint64_t a, uint64_t b) noexcept {
    const uint64x2_t p = vreinterpretq_u64_p128(vmull_p64(static_cast<poly64_t>(a), static_cast<poly64_t>(b)));
    const uint64_t L = vgetq_lane_u64(p, 0);
    const uint64_t H = vgetq_lane_u64(p, 1);
    const uint64_t q = H ^ (H << 1);
    const uint64_t corr = kVlutBytes[(H >> 60) & 7u];
    return (L ^ corr) ^ q ^ (q << 3);
}

static OCELOT_PMULL_ALWAYS_INLINE uint64x2_t gf64_reduce_2x(
    uint64x2_t p0, uint64x2_t p1, uint8x16_t vlut) noexcept {
    const uint64x2_t L = vuzp1q_u64(p0, p1);
    const uint64x2_t H = vuzp2q_u64(p0, p1);
    const uint64x2_t q = neon_xor_u64x2(H, vshlq_n_u64(H, 1));
    const uint64x2_t corr = vreinterpretq_u64_u8(vqtbl1q_u8(vlut, vreinterpretq_u8_u64(vshrq_n_u64(H, 60))));
    return neon_xor_u64x2(neon_xor_u64x2(L, corr), neon_xor_u64x2(q, vshlq_n_u64(q, 3)));
}

static OCELOT_PMULL_ALWAYS_INLINE uint64x2_t gf64_mul_pmull_2x(
    uint64x2_t va, uint64x2_t vb, uint8x16_t vlut) noexcept {
    const poly64x2_t pa = vreinterpretq_p64_u64(va);
    const poly64x2_t pb = vreinterpretq_p64_u64(vb);
    const uint64x2_t p0 = vreinterpretq_u64_p128(
        vmull_p64(vget_lane_p64(vget_low_p64(pa), 0), vget_lane_p64(vget_low_p64(pb), 0)));
    const uint64x2_t p1 = vreinterpretq_u64_p128(vmull_high_p64(pa, pb));
    return gf64_reduce_2x(p0, p1, vlut);
}

/* PMULL-free 2-lane GF(2^64) squaring via byte-pipe vqtbl1q_u8 bit spreading */
static OCELOT_PMULL_ALWAYS_INLINE uint64x2_t gf64_sqr_tbl_2x(
    uint64x2_t vx, uint8x16_t sq_tbl, uint8x16_t vlut) noexcept {
    const uint8x16_t xb = vreinterpretq_u8_u64(vx);
    const uint8x16_t lo_s = vqtbl1q_u8(sq_tbl, vandq_u8(xb, vdupq_n_u8(0x0Fu)));
    const uint8x16_t hi_s = vqtbl1q_u8(sq_tbl, vshrq_n_u8(xb, 4));
    const uint64x2_t p0 = vreinterpretq_u64_u8(vzip1q_u8(lo_s, hi_s));
    const uint64x2_t p1 = vreinterpretq_u64_u8(vzip2q_u8(lo_s, hi_s));
    return gf64_reduce_2x(p0, p1, vlut);
}

/* ==========================================================================
 * 2. Hardware FEAT_AES 10-Round FIPS-197 AES-128-MMO (Fused 8-Block Single-Pass!)
 * ========================================================================== */

static OCELOT_PMULL_ALWAYS_INLINE uint8x16_t aes128_mmo_hw_1x(const uint8_t rk[11][16], uint8x16_t m) noexcept {
    uint8x16_t s = m;
    s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(rk[0])));
    s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(rk[1])));
    s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(rk[2])));
    s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(rk[3])));
    s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(rk[4])));
    s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(rk[5])));
    s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(rk[6])));
    s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(rk[7])));
    s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(rk[8])));
    s = neon_xor128(vaeseq_u8(s, vld1q_u8(rk[9])), vld1q_u8(rk[10]));
    return neon_xor128(s, m);
}

static OCELOT_PMULL_ALWAYS_INLINE const uint8_t (*opaque_rk(const uint8_t rk[11][16]) noexcept)[16] {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(rk));
#endif
    return rk;
}

static OCELOT_PMULL_ALWAYS_INLINE void aes128_mmo_hw_4x(
    const uint8_t rk_in[11][16],
    uint8x16_t m0, uint8x16_t m1, uint8x16_t m2, uint8x16_t m3,
    uint8x16_t& o0, uint8x16_t& o1, uint8x16_t& o2, uint8x16_t& o3) noexcept {
    const uint8_t (*rk)[16] = opaque_rk(rk_in);
    uint8x16_t s0 = m0, s1 = m1, s2 = m2, s3 = m3;
#define OCELOT_AES4_RND(R) \
    do { \
        const uint8x16_t kr = vld1q_u8(rk[R]); \
        s0 = vaesmcq_u8(vaeseq_u8(s0, kr)); \
        s1 = vaesmcq_u8(vaeseq_u8(s1, kr)); \
        s2 = vaesmcq_u8(vaeseq_u8(s2, kr)); \
        s3 = vaesmcq_u8(vaeseq_u8(s3, kr)); \
    } while (0)
    OCELOT_AES4_RND(0); OCELOT_AES4_RND(1); OCELOT_AES4_RND(2);
    OCELOT_AES4_RND(3); OCELOT_AES4_RND(4); OCELOT_AES4_RND(5);
    OCELOT_AES4_RND(6); OCELOT_AES4_RND(7); OCELOT_AES4_RND(8);
#undef OCELOT_AES4_RND
    const uint8x16_t k9  = vld1q_u8(rk[9]);
    const uint8x16_t k10 = vld1q_u8(rk[10]);
    o0 = neon_xor128(neon_xor128(vaeseq_u8(s0, k9), k10), m0);
    o1 = neon_xor128(neon_xor128(vaeseq_u8(s1, k9), k10), m1);
    o2 = neon_xor128(neon_xor128(vaeseq_u8(s2, k9), k10), m2);
    o3 = neon_xor128(neon_xor128(vaeseq_u8(s3, k9), k10), m3);
}

/* 8-block dual-keyed AES-128-MMO: saturates all 4 Neoverse-V2 AES pipes with <= 18 live vector regs! */
static OCELOT_PMULL_ALWAYS_INLINE void aes128_mmo_dual_4x(
    const uint8_t rka_in[11][16], const uint8_t rkb_in[11][16],
    uint8x16_t ma0, uint8x16_t ma1, uint8x16_t ma2, uint8x16_t ma3,
    uint8x16_t mb0, uint8x16_t mb1, uint8x16_t mb2, uint8x16_t mb3,
    uint8x16_t& oa0, uint8x16_t& oa1, uint8x16_t& oa2, uint8x16_t& oa3,
    uint8x16_t& ob0, uint8x16_t& ob1, uint8x16_t& ob2, uint8x16_t& ob3) noexcept {
    const uint8_t (*rka)[16] = opaque_rk(rka_in);
    const uint8_t (*rkb)[16] = opaque_rk(rkb_in);
    uint8x16_t a0 = ma0, a1 = ma1, a2 = ma2, a3 = ma3;
    uint8x16_t b0 = mb0, b1 = mb1, b2 = mb2, b3 = mb3;
#define OCELOT_AES8_RND(R) \
    do { \
        const uint8x16_t ka = vld1q_u8(rka[R]); \
        const uint8x16_t kb_r = vld1q_u8(rkb[R]); \
        a0 = vaesmcq_u8(vaeseq_u8(a0, ka)); \
        a1 = vaesmcq_u8(vaeseq_u8(a1, ka)); \
        a2 = vaesmcq_u8(vaeseq_u8(a2, ka)); \
        a3 = vaesmcq_u8(vaeseq_u8(a3, ka)); \
        b0 = vaesmcq_u8(vaeseq_u8(b0, kb_r)); \
        b1 = vaesmcq_u8(vaeseq_u8(b1, kb_r)); \
        b2 = vaesmcq_u8(vaeseq_u8(b2, kb_r)); \
        b3 = vaesmcq_u8(vaeseq_u8(b3, kb_r)); \
    } while (0)
    OCELOT_AES8_RND(0); OCELOT_AES8_RND(1); OCELOT_AES8_RND(2);
    OCELOT_AES8_RND(3); OCELOT_AES8_RND(4); OCELOT_AES8_RND(5);
    OCELOT_AES8_RND(6); OCELOT_AES8_RND(7); OCELOT_AES8_RND(8);
#undef OCELOT_AES8_RND
    const uint8x16_t ka9  = vld1q_u8(rka[9]),  ka10 = vld1q_u8(rka[10]);
    const uint8x16_t kb9  = vld1q_u8(rkb[9]),  kb10 = vld1q_u8(rkb[10]);
    oa0 = neon_xor128(neon_xor128(vaeseq_u8(a0, ka9), ka10), ma0);
    oa1 = neon_xor128(neon_xor128(vaeseq_u8(a1, ka9), ka10), ma1);
    oa2 = neon_xor128(neon_xor128(vaeseq_u8(a2, ka9), ka10), ma2);
    oa3 = neon_xor128(neon_xor128(vaeseq_u8(a3, ka9), ka10), ma3);
    ob0 = neon_xor128(neon_xor128(vaeseq_u8(b0, kb9), kb10), mb0);
    ob1 = neon_xor128(neon_xor128(vaeseq_u8(b1, kb9), kb10), mb1);
    ob2 = neon_xor128(neon_xor128(vaeseq_u8(b2, kb9), kb10), mb2);
    ob3 = neon_xor128(neon_xor128(vaeseq_u8(b3, kb9), kb10), mb3);
}

static OCELOT_PMULL_ALWAYS_INLINE uint8x16_t load_m0_1x(const uint8_t* p, uint32_t kb) noexcept {
    if (kb >= 16u) return vld1q_u8(p);
    const uint64_t lo = (kb == 4u) ? static_cast<uint64_t>(load_le32(p)) : load_le64(p);
    return vreinterpretq_u8_u64(make_u64x2(lo, 0ULL));
}

static OCELOT_PMULL_ALWAYS_INLINE void emit_item_vec_4x(
    size_t idx,
    uint8x16_t h0, uint8x16_t h1, uint8x16_t h2, uint8x16_t h3,
    uint64_t* __restrict out_lo,
    uint64_t* __restrict out_hi,
    uint32_t* __restrict out_tag) noexcept {
    const uint64x2_t u0 = vreinterpretq_u64_u8(h0), u1 = vreinterpretq_u64_u8(h1);
    const uint64x2_t u2 = vreinterpretq_u64_u8(h2), u3 = vreinterpretq_u64_u8(h3);
    uint64_t one64 = 1ULL;
    uint32_t one32 = 1u;
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(one64), "+r"(one32) : "r"(out_lo + idx));
#endif
    const uint64x2_t v_one64 = vdupq_n_u64(one64);
    const uint64x2_t lo01 = vuzp1q_u64(u0, u1);
    const uint64x2_t hi01 = vorrq_u64(vuzp2q_u64(u0, u1), v_one64);
    const uint64x2_t lo23 = vuzp1q_u64(u2, u3);
    const uint64x2_t hi23 = vorrq_u64(vuzp2q_u64(u2, u3), v_one64);
    vst1q_u64(out_lo + idx, lo01);
    vst1q_u64(out_lo + idx + 2u, lo23);
    vst1q_u64(out_hi + idx, hi01);
    vst1q_u64(out_hi + idx + 2u, hi23);
    const uint32x4_t tags = vorrq_u32(
        vuzp2q_u32(vreinterpretq_u32_u64(hi01), vreinterpretq_u32_u64(hi23)),
        vdupq_n_u32(one32));
    vst1q_u32(out_tag + idx, tags);
}

OCELOT_NOINLINE void prf_aes_hw_fused_32(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* __restrict out_prng_lo, uint64_t* __restrict out_prng_hi,
    uint32_t* __restrict out_tag32_odd, uint64_t* __restrict out_whitened_x0,
    uint64_t& vtc_lo, uint64_t& vtc_hi, int32_t vtc_sign) noexcept {
    auto av = [&](uint8x16_t vb) noexcept {
        const uint64x2_t u = vreinterpretq_u64_u8(vb);
        vtc128_add_u64(vtc_lo, vtc_hi, vgetq_lane_u64(u, 0), vgetq_lane_u64(u, 1), vtc_sign);
    };
    auto emit_1x = [&](size_t idx, uint8x16_t hb) noexcept {
        const uint64x2_t u = vreinterpretq_u64_u8(hb);
        const uint64_t lo = vgetq_lane_u64(u, 0), hi = vgetq_lane_u64(u, 1);
        out_prng_lo[idx] = lo;
        out_prng_hi[idx] = hi | 1ULL;
        out_tag32_odd[idx] = static_cast<uint32_t>(hi >> 32) | 1u;
    };
    size_t i = 0u;
    for (; i + 4u <= count; i += 4u) {
        const uint8_t* p = ptr + i * 32u;
        /* 1. H_item (rk1 -> rk2) */
        {
            uint8x16_t t0, t1, t2, t3, h0, h1, h2, h3;
            aes128_mmo_hw_4x(opaque_rk(ctx->aes_rk1),
                             vld1q_u8(p + 0), vld1q_u8(p + 32),
                             vld1q_u8(p + 64), vld1q_u8(p + 96),
                             t0, t1, t2, t3);
            aes128_mmo_hw_4x(opaque_rk(ctx->aes_rk2),
                             neon_xor128(t0, vld1q_u8(p + 16)), neon_xor128(t1, vld1q_u8(p + 48)),
                             neon_xor128(t2, vld1q_u8(p + 80)), neon_xor128(t3, vld1q_u8(p + 112)),
                             h0, h1, h2, h3);
            emit_item_vec_4x(i,
                             neon_xor128(h0, t0), neon_xor128(h1, t1),
                             neon_xor128(h2, t2), neon_xor128(h3, t3),
                             out_prng_lo, out_prng_hi, out_tag32_odd);
        }
        /* 2. H_vtc + Feistel first block (4-block passes keep <= 16 live vector regs across GCC & Clang!) */
        {
            const auto* rkv = opaque_rk(ctx->aes_rk_vtc);
            uint8x16_t v0, v1, v2, v3;
            aes128_mmo_hw_4x(rkv,
                             vld1q_u8(p + 0),  vld1q_u8(p + 32),
                             vld1q_u8(p + 64), vld1q_u8(p + 96),
                             v0, v1, v2, v3);
            uint64_t clo = kVtcChainXorLo, chi = kVtcChainXorHi;
#if defined(__GNUC__) || defined(__clang__)
            __asm__("" : "+r"(clo), "+r"(chi) : "r"(p));
#endif
            const uint8x16_t cxor = vreinterpretq_u8_u64(make_u64x2(clo, chi));
            aes128_mmo_hw_4x(rkv,
                             neon_xor128(neon_xor128(v0, vld1q_u8(p + 16)), cxor),
                             neon_xor128(neon_xor128(v1, vld1q_u8(p + 48)), cxor),
                             neon_xor128(neon_xor128(v2, vld1q_u8(p + 80)), cxor),
                             neon_xor128(neon_xor128(v3, vld1q_u8(p + 112)), cxor),
                             v0, v1, v2, v3);
            av(v0); av(v1); av(v2); av(v3);

            uint8x16_t w0, w1, w2, w3;
            aes128_mmo_hw_4x(rkv,
                             vld1q_u8(p + 8),  vld1q_u8(p + 40),
                             vld1q_u8(p + 72), vld1q_u8(p + 104),
                             w0, w1, w2, w3);
            uint64_t padc = kFeistelPadConst;
#if defined(__GNUC__) || defined(__clang__)
            __asm__("" : "+r"(padc) : "r"(p));
#endif
            auto mk2 = [&](const uint8_t* kp) noexcept -> uint8x16_t {
                return vreinterpretq_u8_u64(make_u64x2(load_le64(kp + 24), padc));
            };
            aes128_mmo_hw_4x(rkv,
                             neon_xor128(w0, mk2(p + 0)),
                             neon_xor128(w1, mk2(p + 32)),
                             neon_xor128(w2, mk2(p + 64)),
                             neon_xor128(w3, mk2(p + 96)),
                             w0, w1, w2, w3);
            out_whitened_x0[i + 0u] = load_le64(p + 0)  ^ vgetq_lane_u64(vreinterpretq_u64_u8(w0), 0);
            out_whitened_x0[i + 1u] = load_le64(p + 32) ^ vgetq_lane_u64(vreinterpretq_u64_u8(w1), 0);
            out_whitened_x0[i + 2u] = load_le64(p + 64) ^ vgetq_lane_u64(vreinterpretq_u64_u8(w2), 0);
            out_whitened_x0[i + 3u] = load_le64(p + 96) ^ vgetq_lane_u64(vreinterpretq_u64_u8(w3), 0);
        }
    }
    const uint8x16_t cxor = vreinterpretq_u8_u64(make_u64x2(kVtcChainXorLo, kVtcChainXorHi));
    for (; i < count; ++i) {
        const uint8_t* p = ptr + i * 32u;
        const uint8x16_t m = vld1q_u8(p), u = vld1q_u8(p + 16);
        const uint8x16_t t0 = aes128_mmo_hw_1x(ctx->aes_rk1, m);
        emit_1x(i, neon_xor128(aes128_mmo_hw_1x(ctx->aes_rk2, neon_xor128(t0, u)), t0));
        const uint8x16_t vb0 = aes128_mmo_hw_1x(ctx->aes_rk_vtc, m);
        av(aes128_mmo_hw_1x(ctx->aes_rk_vtc, neon_xor128(neon_xor128(vb0, u), cxor)));
        const uint8x16_t w0 = aes128_mmo_hw_1x(ctx->aes_rk_vtc, vld1q_u8(p + 8));
        const uint8x16_t mk2 = vreinterpretq_u8_u64(make_u64x2(load_le64(p + 24), kFeistelPadConst));
        const uint8x16_t hw = aes128_mmo_hw_1x(ctx->aes_rk_vtc, neon_xor128(w0, mk2));
        out_whitened_x0[i] = load_le64(p) ^ vgetq_lane_u64(vreinterpretq_u64_u8(hw), 0);
    }
}

/* Single-pass fused AES-128-MMO batch when all 4 item/whiten/vtc outputs are active */
OCELOT_NOINLINE void prf_aes_hw_fused_full(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* __restrict out_prng_lo, uint64_t* __restrict out_prng_hi,
    uint32_t* __restrict out_tag32_odd, uint64_t* __restrict out_whitened_x0,
    uint64_t& vtc_lo, uint64_t& vtc_hi, int32_t vtc_sign) noexcept {
    const uint32_t kb = ctx->key_bytes;
    if (kb == 32u) {
        prf_aes_hw_fused_32(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd,
                            out_whitened_x0, vtc_lo, vtc_hi, vtc_sign);
        return;
    }
    const uint64x2_t vzero = vdupq_n_u64(0ULL);
    auto av = [&](uint8x16_t vb) noexcept {
        const uint64x2_t u = vreinterpretq_u64_u8(vb);
        vtc128_add_u64(vtc_lo, vtc_hi, vgetq_lane_u64(u, 0), vgetq_lane_u64(u, 1), vtc_sign);
    };
    auto emit_1x = [&](size_t idx, uint8x16_t hb) noexcept {
        const uint64x2_t u = vreinterpretq_u64_u8(hb);
        const uint64_t lo = vgetq_lane_u64(u, 0), hi = vgetq_lane_u64(u, 1);
        out_prng_lo[idx] = lo;
        out_prng_hi[idx] = hi | 1ULL;
        out_tag32_odd[idx] = static_cast<uint32_t>(hi >> 32) | 1u;
    };

    size_t i = 0u;
    if (kb == 8u) {
        for (; i + 4u <= count; i += 4u) {
            const uint8_t* kp = ptr + i * 8u;
            const uint64x2_t k01 = vreinterpretq_u64_u8(vld1q_u8(kp));
            const uint64x2_t k23 = vreinterpretq_u64_u8(vld1q_u8(kp + 16u));
            vst1q_u64(out_whitened_x0 + i, k01);
            vst1q_u64(out_whitened_x0 + i + 2u, k23);
            const uint8x16_t m0 = vreinterpretq_u8_u64(vzip1q_u64(k01, vzero));
            const uint8x16_t m1 = vreinterpretq_u8_u64(vzip2q_u64(k01, vzero));
            const uint8x16_t m2 = vreinterpretq_u8_u64(vzip1q_u64(k23, vzero));
            const uint8x16_t m3 = vreinterpretq_u8_u64(vzip2q_u64(k23, vzero));
            uint8x16_t h0, h1, h2, h3, v0, v1, v2, v3;
            aes128_mmo_dual_4x(ctx->aes_rk1, ctx->aes_rk_vtc,
                               m0, m1, m2, m3, m0, m1, m2, m3,
                               h0, h1, h2, h3, v0, v1, v2, v3);
            emit_item_vec_4x(i, h0, h1, h2, h3, out_prng_lo, out_prng_hi, out_tag32_odd);
            av(v0); av(v1); av(v2); av(v3);
        }
        for (; i < count; ++i) {
            const uint8_t* p = ptr + i * 8u;
            const uint64_t k = load_le64(p);
            out_whitened_x0[i] = k;
            const uint8x16_t m = vreinterpretq_u8_u64(make_u64x2(k, 0ULL));
            emit_1x(i, aes128_mmo_hw_1x(ctx->aes_rk1, m));
            av(aes128_mmo_hw_1x(ctx->aes_rk_vtc, m));
        }
        return;
    }

    if (kb == 4u) {
        for (; i + 4u <= count; i += 4u) {
            const uint32x4_t k4 = vreinterpretq_u32_u8(vld1q_u8(ptr + i * 4u));
            const uint64x2_t k01 = vmovl_u32(vget_low_u32(k4));
            const uint64x2_t k23 = vmovl_u32(vget_high_u32(k4));
            vst1q_u64(out_whitened_x0 + i, k01);
            vst1q_u64(out_whitened_x0 + i + 2u, k23);
            const uint8x16_t m0 = vreinterpretq_u8_u64(vzip1q_u64(k01, vzero));
            const uint8x16_t m1 = vreinterpretq_u8_u64(vzip2q_u64(k01, vzero));
            const uint8x16_t m2 = vreinterpretq_u8_u64(vzip1q_u64(k23, vzero));
            const uint8x16_t m3 = vreinterpretq_u8_u64(vzip2q_u64(k23, vzero));
            uint8x16_t h0, h1, h2, h3, v0, v1, v2, v3;
            aes128_mmo_dual_4x(ctx->aes_rk1, ctx->aes_rk_vtc,
                               m0, m1, m2, m3, m0, m1, m2, m3,
                               h0, h1, h2, h3, v0, v1, v2, v3);
            emit_item_vec_4x(i, h0, h1, h2, h3, out_prng_lo, out_prng_hi, out_tag32_odd);
            av(v0); av(v1); av(v2); av(v3);
        }
        for (; i < count; ++i) {
            const uint8_t* p = ptr + i * 4u;
            const uint64_t k = static_cast<uint64_t>(load_le32(p));
            out_whitened_x0[i] = k;
            const uint8x16_t m = vreinterpretq_u8_u64(make_u64x2(k, 0ULL));
            emit_1x(i, aes128_mmo_hw_1x(ctx->aes_rk1, m));
            av(aes128_mmo_hw_1x(ctx->aes_rk_vtc, m));
        }
        return;
    }

    /* kb == 16u */
    for (; i + 4u <= count; i += 4u) {
        const uint8_t* p = ptr + i * 16u;
        const uint8x16_t m0 = vld1q_u8(p + 0);
        const uint8x16_t m1 = vld1q_u8(p + 16);
        const uint8x16_t m2 = vld1q_u8(p + 32);
        const uint8x16_t m3 = vld1q_u8(p + 48);
        uint8x16_t h0, h1, h2, h3, v0, v1, v2, v3;
        aes128_mmo_dual_4x(ctx->aes_rk1, ctx->aes_rk_vtc,
                           m0, m1, m2, m3, m0, m1, m2, m3,
                           h0, h1, h2, h3, v0, v1, v2, v3);
        emit_item_vec_4x(i, h0, h1, h2, h3, out_prng_lo, out_prng_hi, out_tag32_odd);
        av(v0); av(v1); av(v2); av(v3);

        uint64_t padc = kFeistelPadConst;
#if defined(__GNUC__) || defined(__clang__)
        __asm__("" : "+r"(padc));
#endif
        const uint64x2_t vpad = vdupq_n_u64(padc);
        const uint8x16_t bw0 = vreinterpretq_u8_u64(vuzp2q_u64(vreinterpretq_u64_u8(vld1q_u8(p + 0)), vpad));
        const uint8x16_t bw1 = vreinterpretq_u8_u64(vuzp2q_u64(vreinterpretq_u64_u8(vld1q_u8(p + 16)), vpad));
        const uint8x16_t bw2 = vreinterpretq_u8_u64(vuzp2q_u64(vreinterpretq_u64_u8(vld1q_u8(p + 32)), vpad));
        const uint8x16_t bw3 = vreinterpretq_u8_u64(vuzp2q_u64(vreinterpretq_u64_u8(vld1q_u8(p + 48)), vpad));
        uint8x16_t w0, w1, w2, w3;
        aes128_mmo_hw_4x(ctx->aes_rk_vtc, bw0, bw1, bw2, bw3, w0, w1, w2, w3);
        out_whitened_x0[i + 0u] = load_le64(p + 0)  ^ vgetq_lane_u64(vreinterpretq_u64_u8(w0), 0);
        out_whitened_x0[i + 1u] = load_le64(p + 16) ^ vgetq_lane_u64(vreinterpretq_u64_u8(w1), 0);
        out_whitened_x0[i + 2u] = load_le64(p + 32) ^ vgetq_lane_u64(vreinterpretq_u64_u8(w2), 0);
        out_whitened_x0[i + 3u] = load_le64(p + 48) ^ vgetq_lane_u64(vreinterpretq_u64_u8(w3), 0);
    }
    for (; i < count; ++i) {
        const uint8_t* p = ptr + i * 16u;
        const uint8x16_t m = vld1q_u8(p);
        emit_1x(i, aes128_mmo_hw_1x(ctx->aes_rk1, m));
        av(aes128_mmo_hw_1x(ctx->aes_rk_vtc, m));
        const uint8x16_t bw = vreinterpretq_u8_u64(make_u64x2(load_le64(p + 8), kFeistelPadConst));
        const uint8x16_t hw = aes128_mmo_hw_1x(ctx->aes_rk_vtc, bw);
        out_whitened_x0[i] = load_le64(p) ^ vgetq_lane_u64(vreinterpretq_u64_u8(hw), 0);
    }
}

OCELOT_NOINLINE void prf_aes_hw_item_chunk(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t n,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi, uint32_t* out_tag32_odd) noexcept {
    const uint32_t kb = ctx->key_bytes;
    auto emit_h = [&](size_t idx, uint8x16_t hb) noexcept {
        const uint64x2_t u = vreinterpretq_u64_u8(hb);
        const uint64_t lo = vgetq_lane_u64(u, 0), hi = vgetq_lane_u64(u, 1);
        if (out_prng_lo) out_prng_lo[idx] = lo;
        if (out_prng_hi) out_prng_hi[idx] = hi | 1ULL;
        if (out_tag32_odd) out_tag32_odd[idx] = static_cast<uint32_t>(hi >> 32) | 1u;
    };
    size_t i = 0;
    for (; i + 4u <= n; i += 4u) {
        const uint8_t* p0 = ptr + (i + 0u) * kb;
        const uint8_t* p1 = ptr + (i + 1u) * kb;
        const uint8_t* p2 = ptr + (i + 2u) * kb;
        const uint8_t* p3 = ptr + (i + 3u) * kb;
        uint8x16_t h0, h1, h2, h3;
        aes128_mmo_hw_4x(ctx->aes_rk1, load_m0_1x(p0, kb), load_m0_1x(p1, kb),
                         load_m0_1x(p2, kb), load_m0_1x(p3, kb), h0, h1, h2, h3);
        if (kb == 32u) {
            const uint8x16_t t0 = h0, t1 = h1, t2 = h2, t3 = h3;
            aes128_mmo_hw_4x(ctx->aes_rk2,
                             neon_xor128(t0, vld1q_u8(p0 + 16)), neon_xor128(t1, vld1q_u8(p1 + 16)),
                             neon_xor128(t2, vld1q_u8(p2 + 16)), neon_xor128(t3, vld1q_u8(p3 + 16)),
                             h0, h1, h2, h3);
            h0 = neon_xor128(h0, t0); h1 = neon_xor128(h1, t1);
            h2 = neon_xor128(h2, t2); h3 = neon_xor128(h3, t3);
        }
        emit_h(i + 0u, h0); emit_h(i + 1u, h1); emit_h(i + 2u, h2); emit_h(i + 3u, h3);
    }
    for (; i < n; ++i) {
        const uint8_t* p = ptr + i * kb;
        uint8x16_t hb = aes128_mmo_hw_1x(ctx->aes_rk1, load_m0_1x(p, kb));
        if (kb == 32u) {
            const uint8x16_t t0 = hb;
            hb = neon_xor128(aes128_mmo_hw_1x(ctx->aes_rk2, neon_xor128(t0, vld1q_u8(p + 16))), t0);
        }
        emit_h(i, hb);
    }
}

OCELOT_NOINLINE void prf_aes_hw_whiten_chunk(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t n, uint64_t* out_whitened_x0) noexcept {
    const uint32_t kb = ctx->key_bytes;
    if (kb == 4u) {
        for (size_t i = 0; i < n; ++i) out_whitened_x0[i] = static_cast<uint64_t>(load_le32(ptr + i * 4u));
        return;
    }
    if (kb == 8u) {
        for (size_t i = 0; i < n; ++i) out_whitened_x0[i] = load_le64(ptr + i * 8u);
        return;
    }
    size_t i = 0;
    if (kb == 16u) {
        auto mk = [](const uint8_t* p) noexcept -> uint8x16_t {
            return vreinterpretq_u8_u64(make_u64x2(load_le64(p + 8), kFeistelPadConst));
        };
        for (; i + 4u <= n; i += 4u) {
            const uint8_t* p0 = ptr + (i + 0u) * 16u;
            const uint8_t* p1 = p0 + 16u;
            const uint8_t* p2 = p0 + 32u;
            const uint8_t* p3 = p0 + 48u;
            uint8x16_t w0, w1, w2, w3;
            aes128_mmo_hw_4x(ctx->aes_rk_vtc, mk(p0), mk(p1), mk(p2), mk(p3), w0, w1, w2, w3);
            out_whitened_x0[i + 0u] = load_le64(p0) ^ vgetq_lane_u64(vreinterpretq_u64_u8(w0), 0);
            out_whitened_x0[i + 1u] = load_le64(p1) ^ vgetq_lane_u64(vreinterpretq_u64_u8(w1), 0);
            out_whitened_x0[i + 2u] = load_le64(p2) ^ vgetq_lane_u64(vreinterpretq_u64_u8(w2), 0);
            out_whitened_x0[i + 3u] = load_le64(p3) ^ vgetq_lane_u64(vreinterpretq_u64_u8(w3), 0);
        }
        for (; i < n; ++i) {
            const uint8_t* p = ptr + i * 16u;
            const uint8x16_t hw = aes128_mmo_hw_1x(ctx->aes_rk_vtc, mk(p));
            out_whitened_x0[i] = load_le64(p) ^ vgetq_lane_u64(vreinterpretq_u64_u8(hw), 0);
        }
        return;
    }
    auto mk2 = [](const uint8_t* p) noexcept -> uint8x16_t {
        return vreinterpretq_u8_u64(make_u64x2(load_le64(p + 24), kFeistelPadConst));
    };
    for (; i + 4u <= n; i += 4u) {
        const uint8_t* p0 = ptr + (i + 0u) * 32u;
        const uint8_t* p1 = p0 + 32u;
        const uint8_t* p2 = p0 + 64u;
        const uint8_t* p3 = p0 + 96u;
        uint8x16_t w0, w1, w2, w3;
        aes128_mmo_hw_4x(ctx->aes_rk_vtc, vld1q_u8(p0 + 8), vld1q_u8(p1 + 8),
                         vld1q_u8(p2 + 8), vld1q_u8(p3 + 8), w0, w1, w2, w3);
        aes128_mmo_hw_4x(ctx->aes_rk_vtc, neon_xor128(w0, mk2(p0)), neon_xor128(w1, mk2(p1)),
                         neon_xor128(w2, mk2(p2)), neon_xor128(w3, mk2(p3)), w0, w1, w2, w3);
        out_whitened_x0[i + 0u] = load_le64(p0) ^ vgetq_lane_u64(vreinterpretq_u64_u8(w0), 0);
        out_whitened_x0[i + 1u] = load_le64(p1) ^ vgetq_lane_u64(vreinterpretq_u64_u8(w1), 0);
        out_whitened_x0[i + 2u] = load_le64(p2) ^ vgetq_lane_u64(vreinterpretq_u64_u8(w2), 0);
        out_whitened_x0[i + 3u] = load_le64(p3) ^ vgetq_lane_u64(vreinterpretq_u64_u8(w3), 0);
    }
    for (; i < n; ++i) {
        const uint8_t* p = ptr + i * 32u;
        const uint8x16_t w0 = aes128_mmo_hw_1x(ctx->aes_rk_vtc, vld1q_u8(p + 8));
        const uint8x16_t hw = aes128_mmo_hw_1x(ctx->aes_rk_vtc, neon_xor128(w0, mk2(p)));
        out_whitened_x0[i] = load_le64(p) ^ vgetq_lane_u64(vreinterpretq_u64_u8(hw), 0);
    }
}

OCELOT_NOINLINE void prf_aes_hw_vtc_chunk(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t n,
    uint64_t& vtc_lo, uint64_t& vtc_hi, int32_t vtc_sign) noexcept {
    const uint32_t kb = ctx->key_bytes;
    const uint8x16_t cxor = vreinterpretq_u8_u64(make_u64x2(kVtcChainXorLo, kVtcChainXorHi));
    auto av = [&](uint8x16_t vb) noexcept {
        const uint64x2_t u = vreinterpretq_u64_u8(vb);
        vtc128_add_u64(vtc_lo, vtc_hi, vgetq_lane_u64(u, 0), vgetq_lane_u64(u, 1), vtc_sign);
    };
    size_t i = 0;
    for (; i + 4u <= n; i += 4u) {
        const uint8_t* p0 = ptr + (i + 0u) * kb;
        const uint8_t* p1 = ptr + (i + 1u) * kb;
        const uint8_t* p2 = ptr + (i + 2u) * kb;
        const uint8_t* p3 = ptr + (i + 3u) * kb;
        uint8x16_t v0, v1, v2, v3;
        aes128_mmo_hw_4x(ctx->aes_rk_vtc, load_m0_1x(p0, kb), load_m0_1x(p1, kb),
                         load_m0_1x(p2, kb), load_m0_1x(p3, kb), v0, v1, v2, v3);
        if (kb == 32u) {
            aes128_mmo_hw_4x(ctx->aes_rk_vtc,
                neon_xor128(neon_xor128(v0, vld1q_u8(p0 + 16)), cxor),
                neon_xor128(neon_xor128(v1, vld1q_u8(p1 + 16)), cxor),
                neon_xor128(neon_xor128(v2, vld1q_u8(p2 + 16)), cxor),
                neon_xor128(neon_xor128(v3, vld1q_u8(p3 + 16)), cxor), v0, v1, v2, v3);
        }
        av(v0); av(v1); av(v2); av(v3);
    }
    for (; i < n; ++i) {
        const uint8_t* p = ptr + i * kb;
        uint8x16_t vb = aes128_mmo_hw_1x(ctx->aes_rk_vtc, load_m0_1x(p, kb));
        if (kb == 32u) vb = aes128_mmo_hw_1x(ctx->aes_rk_vtc, neon_xor128(neon_xor128(vb, vld1q_u8(p + 16)), cxor));
        av(vb);
    }
}

/* ==========================================================================
 * 3. Fused 4-Stream NEON SipHash-2-4-128 & 4-Wide SplitMix64 (0 eor3/xar, 0 Q-spills!)
 * ========================================================================== */

alignas(16) static constexpr uint8_t kRotl16Idx[16] = {
    6, 7, 0, 1, 2, 3, 4, 5,
    14, 15, 8, 9, 10, 11, 12, 13
};

static OCELOT_PMULL_ALWAYS_INLINE void sipround_s(
    uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
    v0 += v1; v1 = rotl64_s(v1, 13); v1 ^= v0; v0 = rotl64_s(v0, 32);
    v2 += v3; v3 = rotl64_s(v3, 16); v3 ^= v2;
    v0 += v3; v3 = rotl64_s(v3, 21); v3 ^= v0;
    v2 += v1; v1 = rotl64_s(v1, 17); v1 ^= v2; v2 = rotl64_s(v2, 32);
}

static OCELOT_PMULL_ALWAYS_INLINE void sip_absorb_s(
    uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3, uint64_t m) noexcept {
    v3 ^= m; sipround_s(v0, v1, v2, v3); sipround_s(v0, v1, v2, v3); v0 ^= m;
}

static OCELOT_PMULL_ALWAYS_INLINE void siphash24_128_1x(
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

static OCELOT_PMULL_ALWAYS_INLINE uint64_t siphash24_64_1x(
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
static OCELOT_PMULL_ALWAYS_INLINE uint64x2_t neon_rotl64_2(uint64x2_t v, uint8x16_t rot16_tbl) noexcept {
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

static OCELOT_PMULL_ALWAYS_INLINE void neon_sipround(
    uint64x2_t& v0, uint64x2_t& v1, uint64x2_t& v2, uint64x2_t& v3, uint8x16_t r16) noexcept {
    v0 = vaddq_u64(v0, v1); v1 = neon_rotl64_2<13>(v1, r16); v1 = neon_xor_u64x2(v1, v0); v0 = neon_rotl64_2<32>(v0, r16);
    v2 = vaddq_u64(v2, v3); v3 = neon_rotl64_2<16>(v3, r16); v3 = neon_xor_u64x2(v3, v2);
    v0 = vaddq_u64(v0, v3); v3 = neon_rotl64_2<21>(v3, r16); v3 = neon_xor_u64x2(v3, v0);
    v2 = vaddq_u64(v2, v1); v1 = neon_rotl64_2<17>(v1, r16); v1 = neon_xor_u64x2(v1, v2); v2 = neon_rotl64_2<32>(v2, r16);
}

/* 2-stream interleaved SipRound (16 live vector regs max -> 0 Q-spills, hides 100% of shift/add latency!) */
static OCELOT_PMULL_ALWAYS_INLINE void neon_sipround_2s(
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

static OCELOT_PMULL_ALWAYS_INLINE void sip_absorb_2s(
    uint64x2_t& a0, uint64x2_t& a1, uint64x2_t& a2, uint64x2_t& a3,
    uint64x2_t& b0, uint64x2_t& b1, uint64x2_t& b2, uint64x2_t& b3,
    uint64x2_t ma, uint64x2_t mb, uint8x16_t r16) noexcept {
    a3 = neon_xor_u64x2(a3, ma); b3 = neon_xor_u64x2(b3, mb);
    neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
    neon_sipround_2s(a0, a1, a2, a3, b0, b1, b2, b3, r16);
    a0 = neon_xor_u64x2(a0, ma); b0 = neon_xor_u64x2(b0, mb);
}

static OCELOT_PMULL_ALWAYS_INLINE void sip_absorb_neon(
    uint64x2_t& v0, uint64x2_t& v1, uint64x2_t& v2, uint64x2_t& v3,
    uint64x2_t m, uint8x16_t r16) noexcept {
    v3 = neon_xor_u64x2(v3, m);
    neon_sipround(v0, v1, v2, v3, r16); neon_sipround(v0, v1, v2, v3, r16);
    v0 = neon_xor_u64x2(v0, m);
}

static OCELOT_PMULL_ALWAYS_INLINE void siphash24_128_2x(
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

static OCELOT_PMULL_ALWAYS_INLINE uint64x2_t siphash24_64_tail_2x(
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

/* Fused single-pass dual-2x (H_item + H_vtc) SipHash-2-4-128 + 4-lane whiten (0 Q-spills!) */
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

OCELOT_NOINLINE void neon_pmull_prf_eval_batch(
    const OcelotPrfCtx* ctx, const void* keys, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi,
    uint32_t* out_tag32_odd, uint64_t* out_whitened_x0,
    uint64_t* io_vtc_lo, uint64_t* io_vtc_hi, int32_t vtc_sign) noexcept {
    if (count == 0u) return;
    const uint8_t* ptr = static_cast<const uint8_t*>(keys);
    const uint32_t kb = ctx->key_bytes;
    const bool want_vtc = (io_vtc_lo != nullptr && io_vtc_hi != nullptr);
    const bool full_outputs = (out_prng_lo != nullptr && out_prng_hi != nullptr &&
                               out_tag32_odd != nullptr && out_whitened_x0 != nullptr && want_vtc);
    uint64_t vtc_lo = want_vtc ? *io_vtc_lo : 0ULL;
    uint64_t vtc_hi = want_vtc ? *io_vtc_hi : 0ULL;

    if (full_outputs) {
        if (ctx->prf_mode != 0u) {
            prf_aes_hw_fused_full(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd,
                                  out_whitened_x0, vtc_lo, vtc_hi, vtc_sign);
        } else {
            prf_sip_fused_full(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd,
                               out_whitened_x0, vtc_lo, vtc_hi, vtc_sign);
        }
        *io_vtc_lo = vtc_lo;
        *io_vtc_hi = vtc_hi;
        return;
    }

    constexpr size_t kChunk = 64u;
    if (ctx->prf_mode != 0u) {
        for (size_t base = 0; base < count; base += kChunk) {
            const size_t n = (count - base < kChunk) ? (count - base) : kChunk;
            const uint8_t* p = ptr + base * kb;
            if (out_prng_lo || out_prng_hi || out_tag32_odd) {
                prf_aes_hw_item_chunk(ctx, p, n,
                                      out_prng_lo ? (out_prng_lo + base) : nullptr,
                                      out_prng_hi ? (out_prng_hi + base) : nullptr,
                                      out_tag32_odd ? (out_tag32_odd + base) : nullptr);
            }
            if (out_whitened_x0) prf_aes_hw_whiten_chunk(ctx, p, n, out_whitened_x0 + base);
            if (want_vtc) prf_aes_hw_vtc_chunk(ctx, p, n, vtc_lo, vtc_hi, vtc_sign);
        }
    } else {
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
    }
    if (want_vtc) { *io_vtc_lo = vtc_lo; *io_vtc_hi = vtc_hi; }
}

OCELOT_NOINLINE void neon_pmull_splitmix64_step_batch(
    uint64_t* __restrict io_state, const uint64_t* __restrict inc_odd, uint64_t* __restrict out_rand, size_t count) noexcept {
    /* Native 64-bit ARM64 GPR mul unrolled 4-wide: 3x fewer multiply ops than 32-bit NEON vmull_u32
     * and zero SIMD->GPR store-forwarding stalls in ocelot_slab_builder! */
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

static OCELOT_PMULL_ALWAYS_INLINE void gf64_inv8_step4(
    uint64x2_t& x0, uint64x2_t& x1, uint64x2_t& x2, uint64x2_t& x3,
    uint64x2_t y0, uint64x2_t y1, uint64x2_t y2, uint64x2_t y3,
    unsigned nsq, uint8x16_t vlut) noexcept {
    uint64x2_t t0 = x0, t1 = x1, t2 = x2, t3 = x3;
    for (unsigned r = 0; r < nsq; ++r) {
        t0 = gf64_mul_pmull_2x(t0, t0, vlut);
        t1 = gf64_mul_pmull_2x(t1, t1, vlut);
        t2 = gf64_mul_pmull_2x(t2, t2, vlut);
        t3 = gf64_mul_pmull_2x(t3, t3, vlut);
    }
    x0 = gf64_mul_pmull_2x(t0, y0, vlut);
    x1 = gf64_mul_pmull_2x(t1, y1, vlut);
    x2 = gf64_mul_pmull_2x(t2, y2, vlut);
    x3 = gf64_mul_pmull_2x(t3, y3, vlut);
}

OCELOT_NOINLINE static void tu_gf64_inv8_batch(
    const uint64_t a1_in[8], uint64_t out[8]) noexcept {
    const uint8x16_t vlut = vld1q_u8(kVlutBytes);
    const uint64x2_t a0 = vld1q_u64(a1_in + 0u), a1 = vld1q_u64(a1_in + 2u);
    const uint64x2_t a2 = vld1q_u64(a1_in + 4u), a3 = vld1q_u64(a1_in + 6u);
    uint64x2_t c0 = a0, c1 = a1, c2 = a2, c3 = a3;
    gf64_inv8_step4(c0, c1, c2, c3, a0, a1, a2, a3, 1u, vlut);
    gf64_inv8_step4(c0, c1, c2, c3, a0, a1, a2, a3, 1u, vlut);
    gf64_inv8_step4(c0, c1, c2, c3, c0, c1, c2, c3, 3u, vlut);
    gf64_inv8_step4(c0, c1, c2, c3, a0, a1, a2, a3, 1u, vlut);
    const uint64x2_t s0 = c0, s1 = c1, s2 = c2, s3 = c3;
    gf64_inv8_step4(c0, c1, c2, c3, s0, s1, s2, s3, 7u, vlut);
    gf64_inv8_step4(c0, c1, c2, c3, c0, c1, c2, c3, 14u, vlut);
    gf64_inv8_step4(c0, c1, c2, c3, c0, c1, c2, c3, 28u, vlut);
    gf64_inv8_step4(c0, c1, c2, c3, s0, s1, s2, s3, 7u, vlut);
    vst1q_u64(out + 0u, gf64_mul_pmull_2x(c0, c0, vlut));
    vst1q_u64(out + 2u, gf64_mul_pmull_2x(c1, c1, vlut));
    vst1q_u64(out + 4u, gf64_mul_pmull_2x(c2, c2, vlut));
    vst1q_u64(out + 6u, gf64_mul_pmull_2x(c3, c3, vlut));
}

OCELOT_NOINLINE void neon_pmull_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t count) noexcept {
    if (b == nullptr && count == 8u) { tu_gf64_inv8_batch(a, out); return; }
    const uint8x16_t vlut = vld1q_u8(kVlutBytes);
    size_t i = 0;
    for (; i + 4u <= count; i += 4u) {
        const uint64x2_t r0 = gf64_mul_pmull_2x(vld1q_u64(a + i),     vld1q_u64(b + i),     vlut);
        const uint64x2_t r1 = gf64_mul_pmull_2x(vld1q_u64(a + i + 2), vld1q_u64(b + i + 2), vlut);
        vst1q_u64(out + i,     r0);
        vst1q_u64(out + i + 2, r1);
    }
    for (; i < count; ++i) out[i] = gf64_mul_pmull_1x(a[i], b[i]);
}

OCELOT_NOINLINE void neon_pmull_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, uint64_t* io_global_s3, size_t count) noexcept {
    const uint8x16_t vlut = vld1q_u8(kVlutBytes);
    const uint8x16_t sq_tbl = vld1q_u8(kSqSpreadBytes);
    uint64x2_t acc0 = vdupq_n_u64(0ULL);
    uint64x2_t acc1 = vdupq_n_u64(0ULL);
    size_t i = 0;
    for (; i + 4u <= count; i += 4u) {
        const uint64x2_t vx0 = vld1q_u64(x + i);
        const uint64x2_t vx1 = vld1q_u64(x + i + 2);
        const uint64x2_t x2_0 = gf64_sqr_tbl_2x(vx0, sq_tbl, vlut);
        const uint64x2_t x2_1 = gf64_sqr_tbl_2x(vx1, sq_tbl, vlut);
        const uint64x2_t x3_0 = gf64_mul_pmull_2x(x2_0, vx0, vlut);
        const uint64x2_t x3_1 = gf64_mul_pmull_2x(x2_1, vx1, vlut);
        if (out_x3) {
            vst1q_u64(out_x3 + i,     x3_0);
            vst1q_u64(out_x3 + i + 2, x3_1);
        }
        acc0 = neon_xor_u64x2(acc0, x3_0);
        acc1 = neon_xor_u64x2(acc1, x3_1);
    }
    const uint64x2_t acc = neon_xor_u64x2(acc0, acc1);
    uint64_t s3 = vgetq_lane_u64(acc, 0) ^ vgetq_lane_u64(acc, 1);
    for (; i < count; ++i) {
        const uint64_t xi = x[i];
        const uint64_t x3 = gf64_mul_pmull_1x(gf64_mul_pmull_1x(xi, xi), xi);
        if (out_x3) out_x3[i] = x3;
        s3 ^= x3;
    }
    if (io_global_s3) *io_global_s3 ^= s3;
}

/* ==========================================================================
 * 4. Vectorized 8-Lane vqtbl1_u8 + Branchless Artin-Schreier Degree-2 Solver
 * ========================================================================== */

struct ArtinByteSliceTable {
    alignas(64) uint8_t tbl[16][8][16];
};

consteval ArtinByteSliceTable make_artin_slice_table() noexcept {
    ArtinByteSliceTable out{};
    for (unsigned nib = 0; nib < 16u; ++nib) {
        for (unsigned b = 0; b < 8u; ++b) {
            for (unsigned v = 0; v < 16u; ++v) {
                out.tbl[nib][b][v] = static_cast<uint8_t>(
                    (kArtinSchreierNib.tbl[nib][v] >> (b * 8u)) & 0xFFULL);
            }
        }
    }
    return out;
}

inline constexpr ArtinByteSliceTable kArtinSlice = make_artin_slice_table();

OCELOT_NOINLINE void neon_pmull_gf64_artin_schreier_batch(
    const uint64_t* h, uint64_t* out_u, uint8_t* out_valid, size_t count) noexcept {
    size_t i = 0u;
    const uint8x8_t m0f = vdup_n_u8(0x0Fu);
    alignas(16) uint8_t hbt_raw[64];
    uint8_t* hbt = opaque_ptr(hbt_raw);
    for (; i + 8u <= count; i += 8u) {
        {
            const uint8x16_t q0 = vreinterpretq_u8_u64(vld1q_u64(h + i + 0u));
            const uint8x16_t q1 = vreinterpretq_u8_u64(vld1q_u64(h + i + 2u));
            const uint8x16_t q2 = vreinterpretq_u8_u64(vld1q_u64(h + i + 4u));
            const uint8x16_t q3 = vreinterpretq_u8_u64(vld1q_u64(h + i + 6u));
            const uint8x16_t a0 = vuzp1q_u8(q0, q1), a1 = vuzp2q_u8(q0, q1);
            const uint8x16_t a2 = vuzp1q_u8(q2, q3), a3 = vuzp2q_u8(q2, q3);
            const uint8x16_t b0 = vuzp1q_u8(a0, a2), b1 = vuzp2q_u8(a0, a2);
            const uint8x16_t b2 = vuzp1q_u8(a1, a3), b3 = vuzp2q_u8(a1, a3);
            const uint8x16_t c0 = vuzp1q_u8(b0, b2), c1 = vuzp2q_u8(b0, b2);
            const uint8x16_t c2 = vuzp1q_u8(b1, b3), c3 = vuzp2q_u8(b1, b3);
            vst1_u8(hbt + 0,  vget_low_u8(c0)); vst1_u8(hbt + 8,  vget_high_u8(c0));
            vst1_u8(hbt + 16, vget_low_u8(c2)); vst1_u8(hbt + 24, vget_high_u8(c2));
            vst1_u8(hbt + 32, vget_low_u8(c1)); vst1_u8(hbt + 40, vget_high_u8(c1));
            vst1_u8(hbt + 48, vget_low_u8(c3)); vst1_u8(hbt + 56, vget_high_u8(c3));
        }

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

        const uint8x16_t uq0 = vcombine_u8(ub0, ub4), uq1 = vcombine_u8(ub1, ub5);
        const uint8x16_t uq2 = vcombine_u8(ub2, ub6), uq3 = vcombine_u8(ub3, ub7);
        const uint16x8_t s0 = vreinterpretq_u16_u8(vzip1q_u8(uq0, uq1));
        const uint16x8_t s1 = vreinterpretq_u16_u8(vzip2q_u8(uq0, uq1));
        const uint16x8_t s2 = vreinterpretq_u16_u8(vzip1q_u8(uq2, uq3));
        const uint16x8_t s3 = vreinterpretq_u16_u8(vzip2q_u8(uq2, uq3));
        const uint32x4_t t0 = vreinterpretq_u32_u16(vzip1q_u16(s0, s2));
        const uint32x4_t t1 = vreinterpretq_u32_u16(vzip2q_u16(s0, s2));
        const uint32x4_t t2 = vreinterpretq_u32_u16(vzip1q_u16(s1, s3));
        const uint32x4_t t3 = vreinterpretq_u32_u16(vzip2q_u16(s1, s3));
        const uint64x2_t r0 = vreinterpretq_u64_u32(vzip1q_u32(t0, t2));
        const uint64x2_t r1 = vreinterpretq_u64_u32(vzip2q_u32(t0, t2));
        const uint64x2_t r2 = vreinterpretq_u64_u32(vzip1q_u32(t1, t3));
        const uint64x2_t r3 = vreinterpretq_u64_u32(vzip2q_u32(t1, t3));

        /* Branchless trace validity mask: valid iff ((h >> 63) ^ (h >> 61)) & 1 == 0 */
        const uint8x8_t top_b = vld1_u8(hbt + 56u);
        const uint8x8_t tr_bad = vand_u8(neon_xor8(vshr_n_u8(top_b, 7), vshr_n_u8(top_b, 5)), vdup_n_u8(1u));
        const uint8x8_t valid8 = vsub_u8(vdup_n_u8(1u), tr_bad);
        vst1_u8(out_valid + i, valid8);

        const uint64x2_t vzero = vdupq_n_u64(0ULL), vone = vdupq_n_u64(1ULL);
        auto mask_store = [&](size_t off, uint64x2_t rq) noexcept {
            const uint64x2_t hv = vld1q_u64(h + i + off);
            const uint64x2_t bad = vandq_u64(neon_xor_u64x2(vshrq_n_u64(hv, 63), vshrq_n_u64(hv, 61)), vone);
            vst1q_u64(out_u + i + off, vandq_u64(rq, vceqq_u64(bad, vzero)));
        };
        mask_store(0u, r0);
        mask_store(2u, r1);
        mask_store(4u, r2);
        mask_store(6u, r3);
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

OCELOT_NOINLINE void neon_pmull_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t count, uint64_t syndromes_odd[32]) noexcept {
    size_t i = 0;
    /* Interleave four independent 2-lane odd-power chains (8 keys per outer
     * iteration) across Apple Silicon & Neoverse-V2 multi-pipe carryless
     * multipliers, reducing their XOR once per syndrome with zero Q-spills. */
    for (; i + 8u <= count; i += 8u) {
        const uint8x16_t vlut_8 = vld1q_u8(opaque_ptr(kVlutBytes));
        const uint8x16_t sq_8   = vld1q_u8(opaque_ptr(kSqSpreadBytes));
        uint64x2_t a = vld1q_u64(x + i),      b = vld1q_u64(x + i + 2u);
        uint64x2_t c = vld1q_u64(x + i + 4u), d = vld1q_u64(x + i + 6u);
        const uint64x2_t aa = gf64_sqr_tbl_2x(a, sq_8, vlut_8);
        const uint64x2_t bb = gf64_sqr_tbl_2x(b, sq_8, vlut_8);
        const uint64x2_t cc = gf64_sqr_tbl_2x(c, sq_8, vlut_8);
        const uint64x2_t dd = gf64_sqr_tbl_2x(d, sq_8, vlut_8);
        for (unsigned j = 0; ; ++j) {
            const uint64x2_t sum = neon_xor_u64x2(neon_xor_u64x2(a, b), neon_xor_u64x2(c, d));
            syndromes_odd[j] ^= vgetq_lane_u64(sum, 0) ^ vgetq_lane_u64(sum, 1);
            if (j == 31u) break;
            a = gf64_mul_pmull_2x(a, aa, vlut_8);
            b = gf64_mul_pmull_2x(b, bb, vlut_8);
            c = gf64_mul_pmull_2x(c, cc, vlut_8);
            d = gf64_mul_pmull_2x(d, dd, vlut_8);
        }
    }
    const uint8x16_t vlut = vld1q_u8(opaque_ptr(kVlutBytes));
    const uint8x16_t sq_tbl = vld1q_u8(opaque_ptr(kSqSpreadBytes));
    for (; i + 4u <= count; i += 4u) {
        uint64x2_t p0 = vld1q_u64(x + i);
        uint64x2_t p1 = vld1q_u64(x + i + 2);
        const uint64x2_t x2_0 = gf64_sqr_tbl_2x(p0, sq_tbl, vlut);
        const uint64x2_t x2_1 = gf64_sqr_tbl_2x(p1, sq_tbl, vlut);
        const uint64x2_t s0 = neon_xor_u64x2(p0, p1);
        syndromes_odd[0] ^= vgetq_lane_u64(s0, 0) ^ vgetq_lane_u64(s0, 1);
        for (unsigned j = 1; j < 32u; ++j) {
            p0 = gf64_mul_pmull_2x(p0, x2_0, vlut);
            p1 = gf64_mul_pmull_2x(p1, x2_1, vlut);
            const uint64x2_t sj = neon_xor_u64x2(p0, p1);
            syndromes_odd[j] ^= vgetq_lane_u64(sj, 0) ^ vgetq_lane_u64(sj, 1);
        }
    }
    for (; i < count; ++i) {
        const uint64_t xi = x[i];
        if (xi == 0ULL) continue;
        const uint64_t x2 = gf64_mul_pmull_1x(xi, xi);
        uint64_t p = xi;
        syndromes_odd[0] ^= p;
        for (unsigned j = 1; j < 32u; ++j) {
            p = gf64_mul_pmull_1x(p, x2);
            syndromes_odd[j] ^= p;
        }
    }
}

OCELOT_NOINLINE void neon_pmull_gf64_mul_scalar_xor_batch(
    uint64_t scalar_c, const uint64_t* src, uint64_t* io_dst, size_t count) noexcept {
    if (scalar_c == 0ULL || count == 0u) return;
    const uint8x16_t vlut = vld1q_u8(kVlutBytes);
    const uint64x2_t vc = vdupq_n_u64(scalar_c);
    size_t i = 0;
    for (; i + 4u <= count; i += 4u) {
        const uint64x2_t p0 = gf64_mul_pmull_2x(vld1q_u64(src + i),     vc, vlut);
        const uint64x2_t p1 = gf64_mul_pmull_2x(vld1q_u64(src + i + 2), vc, vlut);
        vst1q_u64(io_dst + i,     neon_xor_u64x2(vld1q_u64(io_dst + i),     p0));
        vst1q_u64(io_dst + i + 2, neon_xor_u64x2(vld1q_u64(io_dst + i + 2), p1));
    }
    for (; i < count; ++i) io_dst[i] ^= gf64_mul_pmull_1x(scalar_c, src[i]);
}

template <uint32_t Stride, bool IsAdd>
static OCELOT_PMULL_ALWAYS_INLINE void combine_cells_fast_neon(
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

OCELOT_NOINLINE void neon_pmull_cells_combine_homomorphic(
    void* dst_cells, const void* src_cells, size_t cell_count,
    uint32_t cell_stride_bytes, int32_t sign) noexcept {
    uint8_t* dst = static_cast<uint8_t*>(dst_cells);
    const uint8_t* src = static_cast<const uint8_t*>(src_cells);
    if (sign >= 0) {
        if (cell_stride_bytes == 32u) { combine_cells_fast_neon<32u, true>(dst, src, cell_count); return; }
        if (cell_stride_bytes == 16u) { combine_cells_fast_neon<16u, true>(dst, src, cell_count); return; }
        if (cell_stride_bytes == 48u) { combine_cells_fast_neon<48u, true>(dst, src, cell_count); return; }
        if (cell_stride_bytes == 80u) { combine_cells_fast_neon<80u, true>(dst, src, cell_count); return; }
    } else {
        if (cell_stride_bytes == 32u) { combine_cells_fast_neon<32u, false>(dst, src, cell_count); return; }
        if (cell_stride_bytes == 16u) { combine_cells_fast_neon<16u, false>(dst, src, cell_count); return; }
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
    neon_pmull_prf_eval_batch(ctx, keys, count, lo, hi, tag, wx, vtc_lo, vtc_hi, vtc_sign);
}
static inline void tu_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, uint64_t* io_s3, size_t n) noexcept {
    neon_pmull_gf64_cube_batch(x, out_x3, io_s3, n);
}
static inline void tu_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept {
    neon_pmull_gf64_mul_batch(a, b, out, n);
}
static inline void tu_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t n, uint64_t syn[32]) noexcept {
    neon_pmull_gf64_pinsketch_accum_d32(x, n, syn);
}
#include "ocelot_arm64_ingest_impl.hpp"


/* OCELOT_2.0 (`OC20`) ARMv8 Crypto (`FEAT_PMULL + FEAT_AES`) Kernels (`Slots 10..13`, 0 Q-spills!) */
static inline void tu_v2_aesenc1_u64x2(
    uint64_t& io_lo, uint64_t& io_hi, uint64_t rk_lo, uint64_t rk_hi) noexcept {
    const uint8x16_t vs  = vreinterpretq_u8_u64(make_u64x2(io_lo, io_hi));
    const uint8x16_t vrk = vreinterpretq_u8_u64(make_u64x2(rk_lo, rk_hi));
    const uint64x2_t vo  = vreinterpretq_u64_u8(neon_xor128(vaesmcq_u8(vaeseq_u8(vs, vdupq_n_u8(0u))), vrk));
    io_lo = vgetq_lane_u64(vo, 0);
    io_hi = vgetq_lane_u64(vo, 1);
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

static OCELOT_PMULL_ALWAYS_INLINE uint8_t* opaque_ptr(uint8_t* ptr) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(ptr));
#endif
    return ptr;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static void neon_build_aff5_luts(const uint64_t aff_mat8x8[5], uint8_t* out_bytes160) noexcept {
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
            copy_bytes(out_bytes160 + (j * 4u + half * 2u + 0u) * 8u, &q0, 8u);
            copy_bytes(out_bytes160 + (j * 4u + half * 2u + 1u) * 8u, &q1, 8u);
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
    alignas(16) uint8_t luts_raw[160];
    uint8_t* luts = opaque_ptr(luts_raw);
    neon_build_aff5_luts(aff_mat8x8, luts);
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

static constexpr OcelotKernelTable kNeonPmullKernels = {
    OCELOT_ISA_NEON_PMULL,
    "NEON_PMULL",
    &neon_pmull_prf_eval_batch,
    &neon_pmull_splitmix64_step_batch,
    &neon_pmull_gf64_mul_batch,
    &neon_pmull_gf64_cube_batch,
    &neon_pmull_gf64_artin_schreier_batch,
    &neon_pmull_gf64_pinsketch_accum_d32,
    &neon_pmull_gf64_mul_scalar_xor_batch,
    &neon_pmull_cells_combine_homomorphic,
    &tu_ingest_q24_stream,
    &tu_v2_feistel_vtc_batch,
    &tu_v2_sr_irs_encode_planes128,
    &tu_v2_gf256_mul_xor_batch,
    &tu_v2_gf4_nullspace_scan
};

} // namespace neon_pmull_impl
} // namespace

const OcelotKernelTable* ocelot_get_kernels_neon_pmull() noexcept {
    return &neon_pmull_impl::kNeonPmullKernels;
}

} // namespace ocelot
