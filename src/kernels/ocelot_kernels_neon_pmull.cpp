/*
 * Ocelot Runtime-Gated ARM64 Crypto (FEAT_PMULL + FEAT_AES) Kernel TU (`OCELOT_ISA_NEON_PMULL`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Scoped flags: -march=armv8-a+simd+crypto (runtime-gated on AT_HWCAP HWCAP_PMULL & HWCAP_AES)
 * Uses hardware vmull_p64 (64x64->128) + hardware vaeseq_u8/vaesmcq_u8 (4-way FIPS-197 AES-128-MMO).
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

static OCELOT_PMULL_ALWAYS_INLINE uint64x2_t make_u64x2(uint64_t a, uint64_t b) noexcept {
    return vcombine_u64(vcreate_u64(a), vcreate_u64(b));
}

/* ==========================================================================
 * 1. Hardware 64x64->128 vmull_p64 + vqtbl1q_u8 (1+T)(1+T^3) GF(2^64) (0x1B)
 * ========================================================================== */

static constexpr uint8_t kVlutBytes[16] = {
    0x00, 0x1B, 0x2D, 0x36, 0x5A, 0x41, 0x77, 0x6C,
    0, 0, 0, 0, 0, 0, 0, 0
};

static OCELOT_PMULL_ALWAYS_INLINE uint64_t gf64_mul_pmull_1x(uint64_t a, uint64_t b) noexcept {
    const uint64x2_t p = vreinterpretq_u64_p128(vmull_p64(static_cast<poly64_t>(a), static_cast<poly64_t>(b)));
    const uint64_t L = vgetq_lane_u64(p, 0);
    const uint64_t H = vgetq_lane_u64(p, 1);
    const uint64_t q = H ^ (H << 1);
    const uint64_t corr = kVlutBytes[(H >> 60) & 7u];
    return (L ^ corr) ^ q ^ (q << 3);
}

static OCELOT_PMULL_ALWAYS_INLINE uint64x2_t gf64_mul_pmull_2x(
    uint64x2_t va, uint64x2_t vb, uint8x16_t vlut) noexcept {
    const uint64x2_t p0 = vreinterpretq_u64_p128(vmull_p64(
        static_cast<poly64_t>(vgetq_lane_u64(va, 0)),
        static_cast<poly64_t>(vgetq_lane_u64(vb, 0))));
    const uint64x2_t p1 = vreinterpretq_u64_p128(vmull_p64(
        static_cast<poly64_t>(vgetq_lane_u64(va, 1)),
        static_cast<poly64_t>(vgetq_lane_u64(vb, 1))));
    const uint64x2_t L = vuzp1q_u64(p0, p1);
    const uint64x2_t H = vuzp2q_u64(p0, p1);
    const uint64x2_t q = neon_xor_u64x2(H, vshlq_n_u64(H, 1));
    const uint64x2_t corr = vreinterpretq_u64_u8(vqtbl1q_u8(vlut, vreinterpretq_u8_u64(vshrq_n_u64(H, 60))));
    return neon_xor_u64x2(neon_xor_u64x2(L, corr), neon_xor_u64x2(q, vshlq_n_u64(q, 3)));
}

/* ==========================================================================
 * 2. Hardware FEAT_AES 10-Round FIPS-197 AES-128-MMO (3-Pass L1D Chunked -> 0 Q-spills!)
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

static OCELOT_PMULL_ALWAYS_INLINE void aes128_mmo_hw_4x(
    const uint8_t rk[11][16],
    uint8x16_t m0, uint8x16_t m1, uint8x16_t m2, uint8x16_t m3,
    uint8x16_t& o0, uint8x16_t& o1, uint8x16_t& o2, uint8x16_t& o3) noexcept {
    uint8x16_t s0 = m0, s1 = m1, s2 = m2, s3 = m3;
    for (unsigned r = 0; r <= 8u; ++r) {
        const uint8x16_t k = vld1q_u8(rk[r]);
        s0 = vaesmcq_u8(vaeseq_u8(s0, k));
        s1 = vaesmcq_u8(vaeseq_u8(s1, k));
        s2 = vaesmcq_u8(vaeseq_u8(s2, k));
        s3 = vaesmcq_u8(vaeseq_u8(s3, k));
    }
    const uint8x16_t k9  = vld1q_u8(rk[9]);
    const uint8x16_t k10 = vld1q_u8(rk[10]);
    o0 = neon_xor128(neon_xor128(vaeseq_u8(s0, k9), k10), m0);
    o1 = neon_xor128(neon_xor128(vaeseq_u8(s1, k9), k10), m1);
    o2 = neon_xor128(neon_xor128(vaeseq_u8(s2, k9), k10), m2);
    o3 = neon_xor128(neon_xor128(vaeseq_u8(s3, k9), k10), m3);
}

static OCELOT_PMULL_ALWAYS_INLINE uint8x16_t load_m0_1x(const uint8_t* p, uint32_t kb) noexcept {
    if (kb >= 16u) return vld1q_u8(p);
    const uint64_t lo = (kb == 4u) ? static_cast<uint64_t>(load_le32(p)) : load_le64(p);
    return vreinterpretq_u8_u64(make_u64x2(lo, 0ULL));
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
 * 3. 2-Stream NEON SipHash-2-4-128 & SplitMix64 (0 SHA3 eor3/xar, 0 Q-spills!)
 * ========================================================================== */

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
static OCELOT_PMULL_ALWAYS_INLINE uint64x2_t neon_rotl64_2(uint64x2_t v) noexcept {
    uint64x2_t res;
    if constexpr (R == 32) res = vreinterpretq_u64_u32(vrev64q_u32(vreinterpretq_u32_u64(v)));
    else res = vorrq_u64(vshlq_n_u64(v, R), vshrq_n_u64(v, 64 - R));
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+w"(res));
#endif
    return res;
}

static OCELOT_PMULL_ALWAYS_INLINE void neon_sipround(
    uint64x2_t& v0, uint64x2_t& v1, uint64x2_t& v2, uint64x2_t& v3) noexcept {
    v0 = vaddq_u64(v0, v1); v1 = neon_rotl64_2<13>(v1); v1 = neon_xor_u64x2(v1, v0); v0 = neon_rotl64_2<32>(v0);
    v2 = vaddq_u64(v2, v3); v3 = neon_rotl64_2<16>(v3); v3 = neon_xor_u64x2(v3, v2);
    v0 = vaddq_u64(v0, v3); v3 = neon_rotl64_2<21>(v3); v3 = neon_xor_u64x2(v3, v0);
    v2 = vaddq_u64(v2, v1); v1 = neon_rotl64_2<17>(v1); v1 = neon_xor_u64x2(v1, v2); v2 = neon_rotl64_2<32>(v2);
}

static OCELOT_PMULL_ALWAYS_INLINE void sip_absorb_neon(
    uint64x2_t& v0, uint64x2_t& v1, uint64x2_t& v2, uint64x2_t& v3, uint64x2_t m) noexcept {
    v3 = neon_xor_u64x2(v3, m);
    neon_sipround(v0, v1, v2, v3); neon_sipround(v0, v1, v2, v3);
    v0 = neon_xor_u64x2(v0, m);
}

static OCELOT_PMULL_ALWAYS_INLINE void siphash24_128_2x(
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

static OCELOT_PMULL_ALWAYS_INLINE uint64x2_t siphash24_64_tail_2x(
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

OCELOT_NOINLINE void neon_pmull_prf_eval_batch(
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

static OCELOT_PMULL_ALWAYS_INLINE uint64x2_t neon_mul64_u64x2(uint64x2_t a, uint64x2_t b) noexcept {
    const uint32x2_t a_lo = vmovn_u64(a), a_hi = vshrn_n_u64(a, 32);
    const uint32x2_t b_lo = vmovn_u64(b), b_hi = vshrn_n_u64(b, 32);
    return vaddq_u64(vmull_u32(a_lo, b_lo), vshlq_n_u64(vaddq_u64(vmull_u32(a_lo, b_hi), vmull_u32(a_hi, b_lo)), 32));
}

OCELOT_NOINLINE void neon_pmull_splitmix64_step_batch(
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
    for (; i + 2u <= count; i += 2u) {
        vst1q_u64(out + i, gf64_mul_pmull_2x(vld1q_u64(a + i), vld1q_u64(b + i), vlut));
    }
    for (; i < count; ++i) out[i] = gf64_mul_pmull_1x(a[i], b[i]);
}

OCELOT_NOINLINE void neon_pmull_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, uint64_t* io_global_s3, size_t count) noexcept {
    const uint8x16_t vlut = vld1q_u8(kVlutBytes);
    uint64x2_t acc = vdupq_n_u64(0ULL);
    size_t i = 0;
    for (; i + 2u <= count; i += 2u) {
        const uint64x2_t vx = vld1q_u64(x + i);
        const uint64x2_t x3 = gf64_mul_pmull_2x(gf64_mul_pmull_2x(vx, vx, vlut), vx, vlut);
        if (out_x3) vst1q_u64(out_x3 + i, x3);
        acc = neon_xor_u64x2(acc, x3);
    }
    uint64_t s3 = vgetq_lane_u64(acc, 0) ^ vgetq_lane_u64(acc, 1);
    for (; i < count; ++i) {
        const uint64_t xi = x[i];
        const uint64_t x3 = gf64_mul_pmull_1x(gf64_mul_pmull_1x(xi, xi), xi);
        if (out_x3) out_x3[i] = x3;
        s3 ^= x3;
    }
    if (io_global_s3) *io_global_s3 ^= s3;
}

OCELOT_NOINLINE void neon_pmull_gf64_artin_schreier_batch(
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

OCELOT_NOINLINE void neon_pmull_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t count, uint64_t syndromes_odd[32]) noexcept {
    const uint8x16_t vlut = vld1q_u8(kVlutBytes);
    size_t i = 0;
    for (; i + 2u <= count; i += 2u) {
        uint64x2_t p = vld1q_u64(x + i);
        const uint64x2_t x2 = gf64_mul_pmull_2x(p, p, vlut);
        syndromes_odd[0] ^= vgetq_lane_u64(p, 0) ^ vgetq_lane_u64(p, 1);
        for (unsigned j = 1; j < 32u; ++j) {
            p = gf64_mul_pmull_2x(p, x2, vlut);
            syndromes_odd[j] ^= vgetq_lane_u64(p, 0) ^ vgetq_lane_u64(p, 1);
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
    for (; i + 2u <= count; i += 2u) {
        const uint64x2_t p = gf64_mul_pmull_2x(vld1q_u64(src + i), vc, vlut);
        vst1q_u64(io_dst + i, neon_xor_u64x2(vld1q_u64(io_dst + i), p));
    }
    for (; i < count; ++i) io_dst[i] ^= gf64_mul_pmull_1x(scalar_c, src[i]);
}

OCELOT_NOINLINE void neon_pmull_cells_combine_homomorphic(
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
#include "ocelot_generic_ingest_impl.hpp"


/* OCELOT_2.0 (`OC20`) ARMv8 Crypto (`FEAT_PMULL + FEAT_AES`) Kernels (`Slots 10..13`, 0 Q-spills!) */
static inline void tu_v2_aesenc1_16(const uint8_t s[16], const uint8_t rk[16], uint8_t out[16]) noexcept {
    const uint8x16_t vs  = vld1q_u8(s);
    const uint8x16_t vrk = vld1q_u8(rk);
    const uint8x16_t mc  = vaesmcq_u8(vaeseq_u8(vs, vdupq_n_u8(0u)));
    vst1q_u8(out, neon_xor128(mc, vrk));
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
