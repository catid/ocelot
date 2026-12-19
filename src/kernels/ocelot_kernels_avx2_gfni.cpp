/*
 * Ocelot AVX2 + VPCLMULQDQ + GFNI + VAES Kernel TU (`OCELOT_ISA_AVX2_GFNI`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Scoped flags: -mavx2 -mpclmul -maes -mbmi -mbmi2 -mlzcnt -mpopcnt
 *               -mgfni -mvpclmulqdq -mvaes -mno-avx512f
 * Strictly VEX-only (0 EVEX, 0 %zmm, 0 opmasks, 0 GF(2^8) GFNI).
 */

#include "../internal/ocelot_kernels.hpp"
#include "../internal/ocelot_q24_tables.hpp"
#include "../internal/ocelot_v2_tables.hpp"
#include <immintrin.h>
#include <string.h>

namespace ocelot {
namespace {
namespace avx2_gfni_impl {

static inline uint32_t load_le32(const uint8_t* p) noexcept {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static inline uint64_t load_le64(const uint8_t* p) noexcept {
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}

static inline void vtc128_add_u64(uint64_t& acc_lo, uint64_t& acc_hi,
                                  uint64_t v_lo, uint64_t v_hi, int32_t sign) noexcept {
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

static inline uint64_t hxor_ymm_u64(__m256i v) noexcept {
    const __m128i x128 = _mm_xor_si128(_mm256_castsi256_si128(v), _mm256_extracti128_si256(v, 1));
    return static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_xor_si128(x128, _mm_srli_si128(x128, 8))));
}

/* ==========================================================================
 * 1. GF(2^64) (0x1B): 4-Lane 256-bit VPCLMULQDQ (VEX-only)
 * ========================================================================== */

static inline __m256i gf64_vlut_256() noexcept {
    return _mm256_broadcastsi128_si256(_mm_setr_epi8(
        0x00, 0x1B, 0x2D, 0x36, 0x5A, 0x41, 0x77, 0x6C,
        0, 0, 0, 0, 0, 0, 0, 0));
}

static inline __m256i gf64_mul_256(__m256i va, __m256i vb, __m256i vlut) noexcept {
    const __m256i p0   = _mm256_clmulepi64_epi128(va, vb, 0x00);
    const __m256i p1   = _mm256_clmulepi64_epi128(va, vb, 0x11);
    const __m256i L    = _mm256_unpacklo_epi64(p0, p1);
    const __m256i H    = _mm256_unpackhi_epi64(p0, p1);
    const __m256i q    = _mm256_xor_si256(H, _mm256_slli_epi64(H, 1));
    const __m256i corr = _mm256_shuffle_epi8(vlut, _mm256_srli_epi64(H, 60));
    return _mm256_xor_si256(_mm256_xor_si256(L, corr), _mm256_xor_si256(q, _mm256_slli_epi64(q, 3)));
}

static inline uint64_t gf64_mul_1x(uint64_t a, uint64_t b) noexcept {
    const __m128i vlut = _mm_setr_epi8(0x00, 0x1B, 0x2D, 0x36, 0x5A, 0x41, 0x77, 0x6C, 0, 0, 0, 0, 0, 0, 0, 0);
    const __m128i p    = _mm_clmulepi64_si128(_mm_cvtsi64_si128(static_cast<long long>(a)),
                                              _mm_cvtsi64_si128(static_cast<long long>(b)), 0x00);
    const __m128i H    = _mm_srli_si128(p, 8);
    const __m128i q    = _mm_xor_si128(H, _mm_slli_epi64(H, 1));
    const __m128i corr = _mm_shuffle_epi8(vlut, _mm_srli_epi64(H, 60));
    const __m128i r    = _mm_xor_si128(_mm_xor_si128(p, corr), _mm_xor_si128(q, _mm_slli_epi64(q, 3)));
    return static_cast<uint64_t>(_mm_cvtsi128_si64(r));
}

/* ==========================================================================
 * 2. 10-Round FIPS-197 AES-128-MMO: 8-Way YMM VAES + 1-Way XMM AES-NI
 * ========================================================================== */

static inline __m128i aes128_mmo_1x(const uint8_t rk[11][16], __m128i m) noexcept {
    __m128i s = _mm_xor_si128(m, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[0])));
    for (unsigned r = 1; r <= 9; ++r) {
        s = _mm_aesenc_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[r])));
    }
    return _mm_xor_si128(_mm_aesenclast_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[10]))), m);
}

static inline void aes128_mmo_8x(
    const uint8_t rk[11][16],
    __m256i m0, __m256i m1, __m256i m2, __m256i m3,
    __m256i& o0, __m256i& o1, __m256i& o2, __m256i& o3) noexcept {
    auto bcast = [&](unsigned r) noexcept -> __m256i {
        return _mm256_broadcastsi128_si256(_mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[r])));
    };
    __m256i k = bcast(0);
    __m256i s0 = _mm256_xor_si256(m0, k), s1 = _mm256_xor_si256(m1, k);
    __m256i s2 = _mm256_xor_si256(m2, k), s3 = _mm256_xor_si256(m3, k);
    for (unsigned r = 1; r <= 9; ++r) {
        k = bcast(r);
        s0 = _mm256_aesenc_epi128(s0, k);
        s1 = _mm256_aesenc_epi128(s1, k);
        s2 = _mm256_aesenc_epi128(s2, k);
        s3 = _mm256_aesenc_epi128(s3, k);
    }
    k = bcast(10);
    o0 = _mm256_xor_si256(_mm256_aesenclast_epi128(s0, k), m0);
    o1 = _mm256_xor_si256(_mm256_aesenclast_epi128(s1, k), m1);
    o2 = _mm256_xor_si256(_mm256_aesenclast_epi128(s2, k), m2);
    o3 = _mm256_xor_si256(_mm256_aesenclast_epi128(s3, k), m3);
}

/* ==========================================================================
 * 3. 4-Stream YMM SipHash-2-4-128 & SipHash-2-4-64
 * ========================================================================== */

template <int R>
static inline __m256i rotl64_256(__m256i x) noexcept {
    if constexpr (R == 32) {
        return _mm256_shuffle_epi32(x, 0xB1);
    } else {
        return _mm256_or_si256(_mm256_slli_epi64(x, R), _mm256_srli_epi64(x, 64 - R));
    }
}

static inline void sipround_ymm(__m256i& v0, __m256i& v1, __m256i& v2, __m256i& v3) noexcept {
    v0 = _mm256_add_epi64(v0, v1); v1 = rotl64_256<13>(v1); v1 = _mm256_xor_si256(v1, v0); v0 = rotl64_256<32>(v0);
    v2 = _mm256_add_epi64(v2, v3); v3 = rotl64_256<16>(v3); v3 = _mm256_xor_si256(v3, v2);
    v0 = _mm256_add_epi64(v0, v3); v3 = rotl64_256<21>(v3); v3 = _mm256_xor_si256(v3, v0);
    v2 = _mm256_add_epi64(v2, v1); v1 = rotl64_256<17>(v1); v1 = _mm256_xor_si256(v1, v2); v2 = rotl64_256<32>(v2);
}

static inline void siphash24_128_ymm_nw(
    uint64_t k0, uint64_t k1, __m256i w0, __m256i w1, __m256i w2, __m256i w3,
    unsigned nwords, __m256i tail, __m256i& out_lo, __m256i& out_hi) noexcept {
    __m256i v0 = _mm256_set1_epi64x(static_cast<long long>(0x736f6d6570736575ULL ^ k0));
    __m256i v1 = _mm256_set1_epi64x(static_cast<long long>(0x646f72616e646f6dULL ^ k1 ^ 0xEEULL));
    __m256i v2 = _mm256_set1_epi64x(static_cast<long long>(0x6c7967656e657261ULL ^ k0));
    __m256i v3 = _mm256_set1_epi64x(static_cast<long long>(0x7465646279746573ULL ^ k1));
    auto absorb = [&](__m256i m) noexcept {
        v3 = _mm256_xor_si256(v3, m);
        sipround_ymm(v0, v1, v2, v3); sipround_ymm(v0, v1, v2, v3);
        v0 = _mm256_xor_si256(v0, m);
    };
    if (nwords >= 1u) absorb(w0);
    if (nwords >= 2u) absorb(w1);
    if (nwords >= 3u) absorb(w2);
    if (nwords >= 4u) absorb(w3);
    absorb(tail);
    v2 = _mm256_xor_si256(v2, _mm256_set1_epi64x(0xEELL));
    sipround_ymm(v0, v1, v2, v3); sipround_ymm(v0, v1, v2, v3);
    sipround_ymm(v0, v1, v2, v3); sipround_ymm(v0, v1, v2, v3);
    out_lo = _mm256_xor_si256(_mm256_xor_si256(v0, v1), _mm256_xor_si256(v2, v3));
    v1 = _mm256_xor_si256(v1, _mm256_set1_epi64x(0xDDLL));
    sipround_ymm(v0, v1, v2, v3); sipround_ymm(v0, v1, v2, v3);
    sipround_ymm(v0, v1, v2, v3); sipround_ymm(v0, v1, v2, v3);
    out_hi = _mm256_xor_si256(_mm256_xor_si256(v0, v1), _mm256_xor_si256(v2, v3));
}

static inline __m256i siphash24_64_ymm_nw(
    uint64_t k0, uint64_t k1, __m256i w0, __m256i w1, __m256i w2, unsigned nwords, __m256i tail) noexcept {
    __m256i v0 = _mm256_set1_epi64x(static_cast<long long>(0x736f6d6570736575ULL ^ k0));
    __m256i v1 = _mm256_set1_epi64x(static_cast<long long>(0x646f72616e646f6dULL ^ k1));
    __m256i v2 = _mm256_set1_epi64x(static_cast<long long>(0x6c7967656e657261ULL ^ k0));
    __m256i v3 = _mm256_set1_epi64x(static_cast<long long>(0x7465646279746573ULL ^ k1));
    auto absorb = [&](__m256i m) noexcept {
        v3 = _mm256_xor_si256(v3, m);
        sipround_ymm(v0, v1, v2, v3); sipround_ymm(v0, v1, v2, v3);
        v0 = _mm256_xor_si256(v0, m);
    };
    if (nwords >= 1u) absorb(w0);
    if (nwords >= 2u) absorb(w1);
    if (nwords >= 3u) absorb(w2);
    absorb(tail);
    v2 = _mm256_xor_si256(v2, _mm256_set1_epi64x(0xFFLL));
    sipround_ymm(v0, v1, v2, v3); sipround_ymm(v0, v1, v2, v3);
    sipround_ymm(v0, v1, v2, v3); sipround_ymm(v0, v1, v2, v3);
    return _mm256_xor_si256(_mm256_xor_si256(v0, v1), _mm256_xor_si256(v2, v3));
}

static inline __m256i load_2_m0_ymm(const uint8_t* p, uint32_t kb) noexcept {
    if (kb == 16u) return _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p));
    if (kb == 8u) {
        return _mm256_set_epi64x(0, static_cast<long long>(load_le64(p + 8)),
                                 0, static_cast<long long>(load_le64(p + 0)));
    }
    return _mm256_set_epi64x(0, static_cast<long long>(load_le32(p + 4)),
                             0, static_cast<long long>(load_le32(p + 0)));
}

static inline void emit_2x128_ymm(
    size_t i, __m256i hblk, uint64_t* out_prng_lo, uint64_t* out_prng_hi, uint32_t* out_tag32_odd) noexcept {
    uint64_t tmp[4];
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(tmp), hblk);
    for (size_t k = 0; k < 2u; ++k) {
        if (out_prng_lo) out_prng_lo[i + k] = tmp[2 * k];
        if (out_prng_hi) out_prng_hi[i + k] = tmp[2 * k + 1] | 1ULL;
        if (out_tag32_odd) out_tag32_odd[i + k] = static_cast<uint32_t>(tmp[2 * k + 1] >> 32) | 1u;
    }
}

OCELOT_NOINLINE void avx2_gfni_prf_eval_batch(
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
            const size_t n = (count - i >= 4u) ? 4u : (count - i);
            uint64_t k_w0[4] = {0}, k_w1[4] = {0}, k_w2[4] = {0}, k_w3[4] = {0};
            for (size_t j = 0; j < n; ++j) {
                const uint8_t* p = ptr + (i + j) * kb;
                if (kb == 4u) {
                    k_w0[j] = static_cast<uint64_t>(load_le32(p));
                } else if (kb == 8u) {
                    k_w0[j] = load_le64(p);
                } else if (kb == 16u) {
                    k_w0[j] = load_le64(p); k_w1[j] = load_le64(p + 8);
                } else {
                    k_w0[j] = load_le64(p); k_w1[j] = load_le64(p + 8);
                    k_w2[j] = load_le64(p + 16); k_w3[j] = load_le64(p + 24);
                }
            }
            const __m256i vw0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(k_w0));
            const __m256i vw1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(k_w1));
            const __m256i vw2 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(k_w2));
            const __m256i vw3 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(k_w3));
            const unsigned nw = (kb == 4u) ? 0u : (kb >> 3);
            const __m256i tail = (kb == 4u)
                ? _mm256_or_si256(vw0, _mm256_set1_epi64x(static_cast<long long>(4ULL << 56)))
                : _mm256_set1_epi64x(static_cast<long long>(static_cast<uint64_t>(kb) << 56));
            __m256i h_lo, h_hi, v_lo, v_hi;
            siphash24_128_ymm_nw(ctx->sip_item_k0, ctx->sip_item_k1, vw0, vw1, vw2, vw3, nw, tail, h_lo, h_hi);
            uint64_t lo4[4], hi4[4];
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(lo4), h_lo);
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(hi4), h_hi);
            for (size_t j = 0; j < n; ++j) {
                if (out_prng_lo) out_prng_lo[i + j] = lo4[j];
                if (out_prng_hi) out_prng_hi[i + j] = hi4[j] | 1ULL;
                if (out_tag32_odd) out_tag32_odd[i + j] = static_cast<uint32_t>(hi4[j] >> 32) | 1u;
            }
            if (out_whitened_x0) {
                if (kb <= 8u) {
                    for (size_t j = 0; j < n; ++j) out_whitened_x0[i + j] = k_w0[j];
                } else {
                    const __m256i mix = siphash24_64_ymm_nw(
                        ctx->sip_mix_k0, ctx->sip_mix_k1, vw1, vw2, vw3, nw - 1u,
                        _mm256_set1_epi64x(static_cast<long long>(static_cast<uint64_t>(kb - 8u) << 56)));
                    uint64_t wx4[4];
                    _mm256_storeu_si256(reinterpret_cast<__m256i*>(wx4), _mm256_xor_si256(vw0, mix));
                    for (size_t j = 0; j < n; ++j) out_whitened_x0[i + j] = wx4[j];
                }
            }
            if (want_vtc) {
                siphash24_128_ymm_nw(ctx->sip_vtc_k0, ctx->sip_vtc_k1, vw0, vw1, vw2, vw3, nw, tail, v_lo, v_hi);
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(lo4), v_lo);
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(hi4), v_hi);
                for (size_t j = 0; j < n; ++j) vtc128_add_u64(vtc_lo, vtc_hi, lo4[j], hi4[j], vtc_sign);
            }
            i += n;
        }
    } else {
        /* 8-way YMM VAES main loop */
        const __m256i cxor256 = _mm256_broadcastsi128_si256(_mm_set_epi64x(
            static_cast<long long>(kVtcChainXorHi), static_cast<long long>(kVtcChainXorLo)));
        const __m128i cxor128 = _mm_set_epi64x(
            static_cast<long long>(kVtcChainXorHi), static_cast<long long>(kVtcChainXorLo));

        size_t i = 0;
        for (; i + 8u <= count; i += 8u) {
            __m256i m0, m1, m2, m3, n0, n1, n2, n3;
            if (kb < 32u) {
                m0 = load_2_m0_ymm(ptr + (i + 0u) * kb, kb);
                m1 = load_2_m0_ymm(ptr + (i + 2u) * kb, kb);
                m2 = load_2_m0_ymm(ptr + (i + 4u) * kb, kb);
                m3 = load_2_m0_ymm(ptr + (i + 6u) * kb, kb);
            } else {
                auto ld32_pair = [](const uint8_t* p, __m256i& lo, __m256i& hi) noexcept {
                    const __m128i a0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 0));
                    const __m128i a1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 16));
                    const __m128i b0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 32));
                    const __m128i b1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 48));
                    lo = _mm256_set_m128i(b0, a0);
                    hi = _mm256_set_m128i(b1, a1);
                };
                ld32_pair(ptr + (i + 0u) * 32u, m0, n0);
                ld32_pair(ptr + (i + 2u) * 32u, m1, n1);
                ld32_pair(ptr + (i + 4u) * 32u, m2, n2);
                ld32_pair(ptr + (i + 6u) * 32u, m3, n3);
            }
            __m256i h0, h1, h2, h3;
            aes128_mmo_8x(ctx->aes_rk1, m0, m1, m2, m3, h0, h1, h2, h3);
            if (kb == 32u) {
                const __m256i t0 = h0, t1 = h1, t2 = h2, t3 = h3;
                aes128_mmo_8x(ctx->aes_rk2,
                              _mm256_xor_si256(t0, n0), _mm256_xor_si256(t1, n1),
                              _mm256_xor_si256(t2, n2), _mm256_xor_si256(t3, n3),
                              h0, h1, h2, h3);
                h0 = _mm256_xor_si256(h0, t0);
                h1 = _mm256_xor_si256(h1, t1);
                h2 = _mm256_xor_si256(h2, t2);
                h3 = _mm256_xor_si256(h3, t3);
            }
            emit_2x128_ymm(i + 0u, h0, out_prng_lo, out_prng_hi, out_tag32_odd);
            emit_2x128_ymm(i + 2u, h1, out_prng_lo, out_prng_hi, out_tag32_odd);
            emit_2x128_ymm(i + 4u, h2, out_prng_lo, out_prng_hi, out_tag32_odd);
            emit_2x128_ymm(i + 6u, h3, out_prng_lo, out_prng_hi, out_tag32_odd);

            if (out_whitened_x0) {
                if (kb == 4u) {
                    for (size_t k = 0; k < 8u; ++k) out_whitened_x0[i + k] = static_cast<uint64_t>(load_le32(ptr + (i + k) * 4u));
                } else if (kb == 8u) {
                    for (size_t k = 0; k < 8u; ++k) out_whitened_x0[i + k] = load_le64(ptr + (i + k) * 8u);
                } else if (kb == 16u) {
                    auto mk16 = [&](size_t j) noexcept -> __m256i {
                        return _mm256_set_epi64x(
                            static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(ptr + (j + 1u) * 16u + 8u)),
                            static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(ptr + (j + 0u) * 16u + 8u)));
                    };
                    __m256i w0, w1, w2, w3;
                    aes128_mmo_8x(ctx->aes_rk_vtc, mk16(i), mk16(i + 2u), mk16(i + 4u), mk16(i + 6u), w0, w1, w2, w3);
                    auto emit_w16 = [&](size_t off, __m256i wv) noexcept {
                        uint64_t tmp[4];
                        _mm256_storeu_si256(reinterpret_cast<__m256i*>(tmp), wv);
                        out_whitened_x0[i + off + 0u] = load_le64(ptr + (i + off + 0u) * 16u) ^ tmp[0];
                        out_whitened_x0[i + off + 1u] = load_le64(ptr + (i + off + 1u) * 16u) ^ tmp[2];
                    };
                    emit_w16(0u, w0); emit_w16(2u, w1); emit_w16(4u, w2); emit_w16(6u, w3);
                } else {
                    auto ld_bw0 = [&](size_t j) noexcept -> __m256i {
                        return _mm256_set_m128i(
                            _mm_loadu_si128(reinterpret_cast<const __m128i*>(ptr + (j + 1u) * 32u + 8u)),
                            _mm_loadu_si128(reinterpret_cast<const __m128i*>(ptr + (j + 0u) * 32u + 8u)));
                    };
                    auto ld_p1 = [&](size_t j) noexcept -> __m256i {
                        return _mm256_set_epi64x(
                            static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(ptr + (j + 1u) * 32u + 24u)),
                            static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(ptr + (j + 0u) * 32u + 24u)));
                    };
                    __m256i w0, w1, w2, w3;
                    aes128_mmo_8x(ctx->aes_rk_vtc, ld_bw0(i), ld_bw0(i + 2u), ld_bw0(i + 4u), ld_bw0(i + 6u), w0, w1, w2, w3);
                    aes128_mmo_8x(ctx->aes_rk_vtc,
                                  _mm256_xor_si256(w0, ld_p1(i)),      _mm256_xor_si256(w1, ld_p1(i + 2u)),
                                  _mm256_xor_si256(w2, ld_p1(i + 4u)), _mm256_xor_si256(w3, ld_p1(i + 6u)),
                                  w0, w1, w2, w3);
                    auto emit_w32 = [&](size_t off, __m256i wv) noexcept {
                        uint64_t tmp[4];
                        _mm256_storeu_si256(reinterpret_cast<__m256i*>(tmp), wv);
                        out_whitened_x0[i + off + 0u] = load_le64(ptr + (i + off + 0u) * 32u) ^ tmp[0];
                        out_whitened_x0[i + off + 1u] = load_le64(ptr + (i + off + 1u) * 32u) ^ tmp[2];
                    };
                    emit_w32(0u, w0); emit_w32(2u, w1); emit_w32(4u, w2); emit_w32(6u, w3);
                }
            }
            if (want_vtc) {
                __m256i v0, v1, v2, v3;
                aes128_mmo_8x(ctx->aes_rk_vtc, m0, m1, m2, m3, v0, v1, v2, v3);
                if (kb == 32u) {
                    aes128_mmo_8x(ctx->aes_rk_vtc,
                                  _mm256_xor_si256(_mm256_xor_si256(v0, n0), cxor256),
                                  _mm256_xor_si256(_mm256_xor_si256(v1, n1), cxor256),
                                  _mm256_xor_si256(_mm256_xor_si256(v2, n2), cxor256),
                                  _mm256_xor_si256(_mm256_xor_si256(v3, n3), cxor256),
                                  v0, v1, v2, v3);
                }
                auto acc_v256 = [&](__m256i vv) noexcept {
                    uint64_t tmp[4];
                    _mm256_storeu_si256(reinterpret_cast<__m256i*>(tmp), vv);
                    vtc128_add_u64(vtc_lo, vtc_hi, tmp[0], tmp[1], vtc_sign);
                    vtc128_add_u64(vtc_lo, vtc_hi, tmp[2], tmp[3], vtc_sign);
                };
                acc_v256(v0); acc_v256(v1); acc_v256(v2); acc_v256(v3);
            }
        }
        for (; i < count; ++i) {
            const uint8_t* p = ptr + i * kb;
            __m128i m0 = (kb == 4u) ? _mm_cvtsi64_si128(static_cast<long long>(load_le32(p)))
                       : (kb == 8u) ? _mm_cvtsi64_si128(static_cast<long long>(load_le64(p)))
                                    : _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
            __m128i hb = aes128_mmo_1x(ctx->aes_rk1, m0);
            if (kb == 32u) {
                const __m128i t0 = hb;
                hb = _mm_xor_si128(aes128_mmo_1x(ctx->aes_rk2, _mm_xor_si128(t0, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 16)))), t0);
            }
            const uint64_t h_lo = static_cast<uint64_t>(_mm_cvtsi128_si64(hb));
            const uint64_t h_hi = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(hb, 8)));
            if (out_prng_lo) out_prng_lo[i] = h_lo;
            if (out_prng_hi) out_prng_hi[i] = h_hi | 1ULL;
            if (out_tag32_odd) out_tag32_odd[i] = static_cast<uint32_t>(h_hi >> 32) | 1u;
            if (out_whitened_x0) {
                if (kb == 4u) out_whitened_x0[i] = static_cast<uint64_t>(load_le32(p));
                else if (kb == 8u) out_whitened_x0[i] = load_le64(p);
                else if (kb == 16u) {
                    const __m128i bw = _mm_set_epi64x(static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(p + 8)));
                    out_whitened_x0[i] = load_le64(p) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(aes128_mmo_1x(ctx->aes_rk_vtc, bw)));
                } else {
                    const __m128i w0 = aes128_mmo_1x(ctx->aes_rk_vtc, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 8)));
                    const __m128i p1 = _mm_set_epi64x(static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(p + 24)));
                    out_whitened_x0[i] = load_le64(p) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(aes128_mmo_1x(ctx->aes_rk_vtc, _mm_xor_si128(w0, p1))));
                }
            }
            if (want_vtc) {
                __m128i vb = aes128_mmo_1x(ctx->aes_rk_vtc, m0);
                if (kb == 32u) vb = aes128_mmo_1x(ctx->aes_rk_vtc, _mm_xor_si128(_mm_xor_si128(vb, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 16))), cxor128));
                vtc128_add_u64(vtc_lo, vtc_hi,
                               static_cast<uint64_t>(_mm_cvtsi128_si64(vb)),
                               static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(vb, 8))), vtc_sign);
            }
        }
    }

    if (want_vtc) {
        *io_vtc_lo = vtc_lo;
        *io_vtc_hi = vtc_hi;
    }
}

/* ==========================================================================
 * 4. 4-Lane YMM SplitMix64 Stepper (3x _mm256_mul_epu32 64-bit Multiply)
 * ========================================================================== */

static inline __m256i mul64_256(__m256i a, __m256i b) noexcept {
    const __m256i a_hi = _mm256_srli_epi64(a, 32);
    const __m256i b_hi = _mm256_srli_epi64(b, 32);
    const __m256i lo_lo = _mm256_mul_epu32(a, b);
    const __m256i cross = _mm256_add_epi64(_mm256_mul_epu32(a, b_hi), _mm256_mul_epu32(a_hi, b));
    return _mm256_add_epi64(lo_lo, _mm256_slli_epi64(cross, 32));
}

OCELOT_NOINLINE void avx2_gfni_splitmix64_step_batch(
    uint64_t* io_state, const uint64_t* inc_odd, uint64_t* out_rand, size_t count) noexcept {
    const __m256i c1 = _mm256_set1_epi64x(static_cast<long long>(0xBF58476D1CE4E5B9ULL));
    const __m256i c2 = _mm256_set1_epi64x(static_cast<long long>(0x94D049BB133111EBULL));
    size_t i = 0;
    for (; i + 4u <= count; i += 4u) {
        const __m256i s = _mm256_add_epi64(
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(io_state + i)),
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(inc_odd + i)));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(io_state + i), s);
        __m256i z = mul64_256(_mm256_xor_si256(s, _mm256_srli_epi64(s, 30)), c1);
        z = mul64_256(_mm256_xor_si256(z, _mm256_srli_epi64(z, 27)), c2);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_rand + i), _mm256_xor_si256(z, _mm256_srli_epi64(z, 31)));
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
 * 5. GF(2^64) Batch Ops: mul, cube, 256-bit GFNI H_AS, PinSketch d32, mul_xor
 * ========================================================================== */

OCELOT_NOINLINE static void tu_gf64_inv8_batch(
    const uint64_t a1_in[8], uint64_t out[8]) noexcept {
    const __m256i vlut = gf64_vlut_256();
    auto step_pair = [&](__m256i& x0, __m256i& x1, __m256i y0, __m256i y1, unsigned nsq) noexcept {
        __m256i t0 = x0, t1 = x1;
        for (unsigned r = 0; r < nsq; ++r) {
            t0 = gf64_mul_256(t0, t0, vlut);
            t1 = gf64_mul_256(t1, t1, vlut);
        }
        x0 = gf64_mul_256(t0, y0, vlut);
        x1 = gf64_mul_256(t1, y1, vlut);
    };
    const __m256i a1_0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(a1_in));
    const __m256i a1_1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(a1_in + 4));
    __m256i c0 = a1_0, c1 = a1_1;
    step_pair(c0, c1, a1_0, a1_1, 1u);
    step_pair(c0, c1, a1_0, a1_1, 1u);
    step_pair(c0, c1, c0,   c1,   3u);
    step_pair(c0, c1, a1_0, a1_1, 1u);
    const __m256i a7_0 = c0, a7_1 = c1;
    step_pair(c0, c1, a7_0, a7_1, 7u);
    step_pair(c0, c1, c0,   c1,  14u);
    step_pair(c0, c1, c0,   c1,  28u);
    step_pair(c0, c1, a7_0, a7_1, 7u);
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out),     gf64_mul_256(c0, c0, vlut));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + 4), gf64_mul_256(c1, c1, vlut));
}

OCELOT_NOINLINE void avx2_gfni_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t count) noexcept {
    if (b == nullptr && count == 8u) { tu_gf64_inv8_batch(a, out); return; }
    const __m256i vlut = gf64_vlut_256();
    size_t i = 0;
    for (; i + 4u <= count; i += 4u) {
        const __m256i r = gf64_mul_256(
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(a + i)),
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b + i)), vlut);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + i), r);
    }
    for (; i < count; ++i) out[i] = gf64_mul_1x(a[i], b[i]);
}

OCELOT_NOINLINE void avx2_gfni_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, uint64_t* io_global_s3, size_t count) noexcept {
    const __m256i vlut = gf64_vlut_256();
    __m256i vacc = _mm256_setzero_si256();
    size_t i = 0;
    for (; i + 4u <= count; i += 4u) {
        const __m256i vx = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(x + i));
        const __m256i x3 = gf64_mul_256(gf64_mul_256(vx, vx, vlut), vx, vlut);
        if (out_x3) _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_x3 + i), x3);
        vacc = _mm256_xor_si256(vacc, x3);
    }
    uint64_t s3 = hxor_ymm_u64(vacc);
    for (; i < count; ++i) {
        const uint64_t xi = x[i];
        const uint64_t x3 = gf64_mul_1x(gf64_mul_1x(xi, xi), xi);
        if (out_x3) out_x3[i] = x3;
        s3 ^= x3;
    }
    if (io_global_s3) *io_global_s3 ^= s3;
}

/* 8-lane 256-bit VEX VGF2P8AFFINEQB Artin-Schreier solver (0 EVEX, 0 %zmm!) */
OCELOT_NOINLINE void avx2_gfni_gf64_artin_schreier_batch(
    const uint64_t* h, uint64_t* out_u, uint8_t* out_valid, size_t count) noexcept {
    size_t i = 0;
    while (i < count) {
        const size_t n = (count - i >= 8u) ? 8u : (count - i);
        uint8_t in_planes[8][8] = {{0}};
        for (size_t lane = 0; lane < n; ++lane) {
            const uint64_t hi = h[i + lane];
            for (unsigned ib = 0; ib < 8u; ++ib) {
                in_planes[ib][lane] = static_cast<uint8_t>((hi >> (ib * 8u)) & 0xFFu);
            }
        }
        __m256i acc_lo = _mm256_setzero_si256();
        __m256i acc_hi = _mm256_setzero_si256();
        for (unsigned ib = 0; ib < 8u; ++ib) {
            uint64_t plane_u64;
            memcpy(&plane_u64, in_planes[ib], 8);
            const __m256i xb = _mm256_set1_epi64x(static_cast<long long>(plane_u64));
            acc_lo = _mm256_xor_si256(acc_lo, _mm256_gf2p8affine_epi64_epi8(
                xb, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(&kArtinSchreierGfni[ib][0])), 0));
            acc_hi = _mm256_xor_si256(acc_hi, _mm256_gf2p8affine_epi64_epi8(
                xb, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(&kArtinSchreierGfni[ib][4])), 0));
        }
        uint8_t out_planes[8][8];
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_planes[0]), acc_lo);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_planes[4]), acc_hi);
        for (size_t lane = 0; lane < n; ++lane) {
            const uint64_t hi = h[i + lane];
            if ((((hi >> 63) ^ (hi >> 61)) & 1ULL) != 0ULL) {
                out_valid[i + lane] = 0u;
                out_u[i + lane] = 0ULL;
            } else {
                uint64_t u = 0;
                for (unsigned ob = 0; ob < 8u; ++ob) {
                    u |= static_cast<uint64_t>(out_planes[ob][lane]) << (ob * 8u);
                }
                out_valid[i + lane] = 1u;
                out_u[i + lane] = u;
            }
        }
        i += n;
    }
}

OCELOT_NOINLINE void avx2_gfni_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t count, uint64_t syndromes_odd[32]) noexcept {
    const __m256i vlut = gf64_vlut_256();
    size_t i = 0;
    for (; i + 8u <= count; i += 8u) {
        __m256i p0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(x + i + 0));
        __m256i p1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(x + i + 4));
        const __m256i x2_0 = gf64_mul_256(p0, p0, vlut);
        const __m256i x2_1 = gf64_mul_256(p1, p1, vlut);
        syndromes_odd[0] ^= hxor_ymm_u64(_mm256_xor_si256(p0, p1));
        for (unsigned j = 1; j < 32u; ++j) {
            p0 = gf64_mul_256(p0, x2_0, vlut);
            p1 = gf64_mul_256(p1, x2_1, vlut);
            syndromes_odd[j] ^= hxor_ymm_u64(_mm256_xor_si256(p0, p1));
        }
    }
    for (; i < count; ++i) {
        const uint64_t xi = x[i];
        if (xi == 0ULL) continue;
        const uint64_t x2 = gf64_mul_1x(xi, xi);
        uint64_t p = xi;
        syndromes_odd[0] ^= p;
        for (unsigned j = 1; j < 32u; ++j) {
            p = gf64_mul_1x(p, x2);
            syndromes_odd[j] ^= p;
        }
    }
}

OCELOT_NOINLINE void avx2_gfni_gf64_mul_scalar_xor_batch(
    uint64_t scalar_c, const uint64_t* src, uint64_t* io_dst, size_t count) noexcept {
    if (scalar_c == 0ULL || count == 0u) return;
    const __m256i vlut = gf64_vlut_256();
    const __m256i vc   = _mm256_set1_epi64x(static_cast<long long>(scalar_c));
    size_t i = 0;
    for (; i + 4u <= count; i += 4u) {
        const __m256i p = gf64_mul_256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i)), vc, vlut);
        const __m256i d = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(io_dst + i));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(io_dst + i), _mm256_xor_si256(d, p));
    }
    for (; i < count; ++i) io_dst[i] ^= gf64_mul_1x(scalar_c, src[i]);
}

OCELOT_NOINLINE void avx2_gfni_cells_combine_homomorphic(
    void* dst_cells, const void* src_cells, size_t cell_count,
    uint32_t cell_stride_bytes, int32_t sign) noexcept {
    uint8_t* dst = static_cast<uint8_t*>(dst_cells);
    const uint8_t* src = static_cast<const uint8_t*>(src_cells);
    size_t c = 0;
    if (cell_stride_bytes == 16u) {
        for (; c + 2u <= cell_count; c += 2u, dst += 32u, src += 32u) {
            const __m256i vd = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst));
            const __m256i vs = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src));
            const __m256i vx = _mm256_xor_si256(vd, vs);
            const __m256i va = (sign >= 0) ? _mm256_add_epi32(vd, vs) : _mm256_sub_epi32(vd, vs);
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst), _mm256_blend_epi32(vx, va, 0xCC));
        }
    } else if (cell_stride_bytes == 32u) {
        for (; c < cell_count; ++c, dst += 32u, src += 32u) {
            const __m256i vd = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst));
            const __m256i vs = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src));
            const __m256i vx = _mm256_xor_si256(vd, vs);
            const __m256i va = (sign >= 0) ? _mm256_add_epi32(vd, vs) : _mm256_sub_epi32(vd, vs);
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst), _mm256_blend_epi32(vx, va, 0xC0));
        }
        return;
    } else if (cell_stride_bytes == 48u) {
        for (; c < cell_count; ++c, dst += 48u, src += 48u) {
            const __m256i d0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst));
            const __m256i s0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src));
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst), _mm256_xor_si256(d0, s0));
            const __m128i d1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + 32u));
            const __m128i s1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + 32u));
            const __m128i vx = _mm_xor_si128(d1, s1);
            const __m128i va = (sign >= 0) ? _mm_add_epi32(d1, s1) : _mm_sub_epi32(d1, s1);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + 32u), _mm_blend_epi32(vx, va, 0x0C));
        }
        return;
    } else if (cell_stride_bytes == 80u) {
        for (; c < cell_count; ++c, dst += 80u, src += 80u) {
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst),
                _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst)),
                                 _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src))));
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + 32u),
                _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + 32u)),
                                 _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + 32u))));
            const __m128i d2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + 64u));
            const __m128i s2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + 64u));
            const __m128i vx = _mm_xor_si128(d2, s2);
            const __m128i va = (sign >= 0) ? _mm_add_epi32(d2, s2) : _mm_sub_epi32(d2, s2);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + 64u), _mm_blend_epi32(vx, va, 0x0C));
        }
        return;
    }

    const uint32_t xor_words = (cell_stride_bytes - 8u) >> 3;
    for (; c < cell_count; ++c, dst += cell_stride_bytes, src += cell_stride_bytes) {
        for (uint32_t w = 0; w < xor_words; ++w) {
            uint64_t dv, sv;
            memcpy(&dv, dst + w * 8u, sizeof(dv));
            memcpy(&sv, src + w * 8u, sizeof(sv));
            dv ^= sv;
            memcpy(dst + w * 8u, &dv, sizeof(dv));
        }
        uint32_t dt[2], st[2];
        memcpy(dt, dst + cell_stride_bytes - 8u, sizeof(dt));
        memcpy(st, src + cell_stride_bytes - 8u, sizeof(st));
        if (sign >= 0) { dt[0] += st[0]; dt[1] += st[1]; }
        else           { dt[0] -= st[0]; dt[1] -= st[1]; }
        memcpy(dst + cell_stride_bytes - 8u, dt, sizeof(dt));
    }
}

/* Fused Slot #9: AVX2 Persistent 8-Lane + LZCNT/BMI2 Q24 Ingestion */
#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_A2_INGEST_INLINE __attribute__((always_inline)) inline
#else
#  define OCELOT_A2_INGEST_INLINE inline
#endif
static inline void tu_prf_eval_batch(
    const OcelotPrfCtx* ctx, const void* keys, size_t count,
    uint64_t* lo, uint64_t* hi, uint32_t* tag, uint64_t* wx,
    uint64_t* vtc_lo, uint64_t* vtc_hi, int32_t vtc_sign) noexcept {
    avx2_gfni_prf_eval_batch(ctx, keys, count, lo, hi, tag, wx, vtc_lo, vtc_hi, vtc_sign);
}
static inline void tu_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, uint64_t* io_s3, size_t n) noexcept {
    avx2_gfni_gf64_cube_batch(x, out_x3, io_s3, n);
}
static inline void tu_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept {
    avx2_gfni_gf64_mul_batch(a, b, out, n);
}
static inline void tu_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t n, uint64_t syn[32]) noexcept {
    avx2_gfni_gf64_pinsketch_accum_d32(x, n, syn);
}
#include "ocelot_avx2_ingest_impl.hpp"
#undef OCELOT_A2_INGEST_INLINE


/* OCELOT_2.0 (`OC20`) AVX2 + GFNI + VAES Kernels (`Slots 10..13`, 256b VEX GFNI, 0 EVEX) */
static inline void tu_v2_aesenc1_16(const uint8_t s[16], const uint8_t rk[16], uint8_t out[16]) noexcept {
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out),
        _mm_aesenc_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(s)),
                         _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk))));
}

#if defined(__clang__)
#  define OCELOT_A2G_NOUNROLL _Pragma("clang loop unroll(disable)")
#elif defined(__GNUC__)
#  define OCELOT_A2G_NOUNROLL _Pragma("GCC unroll 1")
#else
#  define OCELOT_A2G_NOUNROLL
#endif

static inline void tu_v2_xor128(uint8_t* dst, const uint8_t* src) noexcept {
    OCELOT_A2G_NOUNROLL
    for (unsigned off = 0u; off < 128u; off += 32u) {
        const __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + off));
        const __m256i b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + off));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + off), _mm256_xor_si256(a, b));
    }
}

static inline void tu_v2_gf256_scale128(uint8_t* io_buf, uint8_t c) noexcept {
    const __m256i vc = _mm256_set1_epi8(static_cast<char>(c));
    OCELOT_A2G_NOUNROLL
    for (unsigned off = 0u; off < 128u; off += 32u) {
        const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(io_buf + off));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(io_buf + off), _mm256_gf2p8mul_epi8(v, vc));
    }
}

static inline void tu_v2_gf256_mul128_xor(uint8_t* io_dst, const uint8_t* src, uint8_t c) noexcept {
    const __m256i vc = _mm256_set1_epi8(static_cast<char>(c));
    OCELOT_A2G_NOUNROLL
    for (unsigned off = 0u; off < 128u; off += 32u) {
        const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + off));
        const __m256i d = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(io_dst + off));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(io_dst + off), _mm256_xor_si256(d, _mm256_gf2p8mul_epi8(v, vc)));
    }
}

static inline void tu_v2_gf256_mul128_dual_xor(uint8_t* io_a, uint8_t* io_b, const uint8_t* src, uint8_t c) noexcept {
    const __m256i vc = _mm256_set1_epi8(static_cast<char>(c));
    OCELOT_A2G_NOUNROLL
    for (unsigned off = 0u; off < 128u; off += 32u) {
        const __m256i p = _mm256_gf2p8mul_epi8(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + off)), vc);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(io_a + off), _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(io_a + off)), p));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(io_b + off), _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(io_b + off)), p));
    }
}

static inline void tu_v2_gf256_mul_xor_bytes(uint8_t c, const uint8_t* src, uint8_t* io_dst, size_t n) noexcept {
    size_t i = 0u;
    if (c == 1u) {
        for (; i + 32u <= n; i += 32u) {
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(io_dst + i),
                _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(io_dst + i)),
                                 _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i))));
        }
        for (; i < n; ++i) io_dst[i] ^= src[i];
        return;
    }
    const __m256i vc = _mm256_set1_epi8(static_cast<char>(c));
    for (; i + 32u <= n; i += 32u) {
        const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
        const __m256i d = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(io_dst + i));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(io_dst + i), _mm256_xor_si256(d, _mm256_gf2p8mul_epi8(v, vc)));
    }
    for (; i < n; ++i) {
        const uint8_t v = src[i];
        io_dst[i] ^= static_cast<uint8_t>(kV2Gf256.mul_lo[c][v & 15u] ^ kV2Gf256.mul_hi[c][v >> 4u]);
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
    const __m256i a0 = _mm256_set1_epi64x(static_cast<long long>(aff_mat8x8[0]));
    const __m256i a1 = _mm256_set1_epi64x(static_cast<long long>(aff_mat8x8[1]));
    const __m256i a2 = _mm256_set1_epi64x(static_cast<long long>(aff_mat8x8[2]));
    const __m256i a3 = _mm256_set1_epi64x(static_cast<long long>(aff_mat8x8[3]));
    const __m256i a4 = _mm256_set1_epi64x(static_cast<long long>(aff_mat8x8[4]));
    const uint8_t* const p0 = h_in_planes[0];
    const uint8_t* const p1 = h_in_planes[1];
    const uint8_t* const p2 = h_in_planes[2];
    const uint8_t* const p3 = h_in_planes[3];
    const uint8_t* const p4 = h_in_planes[4];
    uint32_t n_hits = 0u;
    OCELOT_A2G_NOUNROLL
    for (uint32_t r = 0u; r < count; r += 32u) {
        const uint8_t* const wbase = w8_window + r;
        __m256i acc = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(wbase + stencil_offs[0]));
        OCELOT_A2G_NOUNROLL
        for (unsigned k = 1u; k < 11u; ++k) {
            acc = _mm256_xor_si256(acc, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(wbase + stencil_offs[k])));
        }
#if defined(__GNUC__) || defined(__clang__)
        __asm__("" : "+x"(acc));
#endif
        acc = _mm256_xor_si256(acc, _mm256_gf2p8affine_epi64_epi8(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p0 + r)), a0, 0));
#if defined(__GNUC__) || defined(__clang__)
        __asm__("" : "+x"(acc));
#endif
        acc = _mm256_xor_si256(acc, _mm256_gf2p8affine_epi64_epi8(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p1 + r)), a1, 0));
#if defined(__GNUC__) || defined(__clang__)
        __asm__("" : "+x"(acc));
#endif
        acc = _mm256_xor_si256(acc, _mm256_gf2p8affine_epi64_epi8(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p2 + r)), a2, 0));
#if defined(__GNUC__) || defined(__clang__)
        __asm__("" : "+x"(acc));
#endif
        acc = _mm256_xor_si256(acc, _mm256_gf2p8affine_epi64_epi8(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p3 + r)), a3, 0));
#if defined(__GNUC__) || defined(__clang__)
        __asm__("" : "+x"(acc));
#endif
        acc = _mm256_xor_si256(acc, _mm256_gf2p8affine_epi64_epi8(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p4 + r)), a4, 0));
        uint32_t mask = static_cast<uint32_t>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(acc, _mm256_setzero_si256())));
        if (r + 32u > count) mask &= (1u << (count - r)) - 1u;
        while (mask != 0u) {
            const unsigned b = static_cast<unsigned>(__builtin_ctz(mask));
            mask &= mask - 1u;
            if (n_hits < max_hits) out_hit_offsets[n_hits++] = static_cast<uint16_t>(r + b);
        }
    }
    return n_hits;
}
#include "ocelot_v2_generic_impl.hpp"

static constexpr OcelotKernelTable kAvx2GfniKernels = {
    OCELOT_ISA_AVX2_GFNI,
    "AVX2_GFNI",
    &avx2_gfni_prf_eval_batch,
    &avx2_gfni_splitmix64_step_batch,
    &avx2_gfni_gf64_mul_batch,
    &avx2_gfni_gf64_cube_batch,
    &avx2_gfni_gf64_artin_schreier_batch,
    &avx2_gfni_gf64_pinsketch_accum_d32,
    &avx2_gfni_gf64_mul_scalar_xor_batch,
    &avx2_gfni_cells_combine_homomorphic,
    &tu_ingest_q24_stream,
    &tu_v2_feistel_vtc_batch,
    &tu_v2_sr_irs_encode_planes128,
    &tu_v2_gf256_mul_xor_batch,
    &tu_v2_gf4_nullspace_scan
};

} // namespace avx2_gfni_impl
} // namespace

const OcelotKernelTable* ocelot_get_kernels_avx2_gfni() noexcept {
    return &avx2_gfni_impl::kAvx2GfniKernels;
}

} // namespace ocelot
