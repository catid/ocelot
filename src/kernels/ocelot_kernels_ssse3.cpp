/*
 * Ocelot SSSE3 + 128-bit PCLMULQDQ Kernel TU (`OCELOT_ISA_SSSE3`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Scoped flags: -mssse3 -mpclmul -mno-avx -mno-avx2 -mno-avx512f
 *               -mno-aes -mno-gfni -mno-bmi -mno-bmi2
 * Strictly SSE2 + SSSE3 + 128-bit PCLMULQDQ ONLY (0 SSE4, 0 AES-NI, 0 VEX/EVEX).
 */

#include "../internal/ocelot_kernels.hpp"
#include "../internal/ocelot_q24_tables.hpp"
#include "../internal/ocelot_v2_tables.hpp"
#if defined(__GNUC__) && !defined(__clang__) && (__GNUC__ <= 12)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wuninitialized"
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif
#include <tmmintrin.h>
#include <wmmintrin.h>
#include <string.h>

namespace ocelot {
namespace {
namespace ssse3_impl {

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

/* ==========================================================================
 * 1. GF(2^64) (0x1B): 128-bit PCLMULQDQ + SSSE3 pshufb vlut
 * ========================================================================== */

static inline __m128i gf64_vlut_128() noexcept {
    return _mm_setr_epi8(0x00, 0x1B, 0x2D, 0x36, 0x5A, 0x41, 0x77, 0x6C, 0, 0, 0, 0, 0, 0, 0, 0);
}

static inline __m128i gf64_mul_128(__m128i va, __m128i vb, __m128i vlut) noexcept {
    const __m128i p0   = _mm_clmulepi64_si128(va, vb, 0x00);
    const __m128i p1   = _mm_clmulepi64_si128(va, vb, 0x11);
    const __m128i L    = _mm_unpacklo_epi64(p0, p1);
    const __m128i H    = _mm_unpackhi_epi64(p0, p1);
    const __m128i q    = _mm_xor_si128(H, _mm_slli_epi64(H, 1));
    const __m128i corr = _mm_shuffle_epi8(vlut, _mm_srli_epi64(H, 60));
    return _mm_xor_si128(_mm_xor_si128(L, corr), _mm_xor_si128(q, _mm_slli_epi64(q, 3)));
}

static inline uint64_t gf64_mul_1x(uint64_t a, uint64_t b, __m128i vlut) noexcept {
    const __m128i p    = _mm_clmulepi64_si128(_mm_cvtsi64_si128(static_cast<long long>(a)),
                                              _mm_cvtsi64_si128(static_cast<long long>(b)), 0x00);
    const __m128i H    = _mm_srli_si128(p, 8);
    const __m128i q    = _mm_xor_si128(H, _mm_slli_epi64(H, 1));
    const __m128i corr = _mm_shuffle_epi8(vlut, _mm_srli_epi64(H, 60));
    const __m128i r    = _mm_xor_si128(_mm_xor_si128(p, corr), _mm_xor_si128(q, _mm_slli_epi64(q, 3)));
    return static_cast<uint64_t>(_mm_cvtsi128_si64(r));
}

static inline uint64_t hxor_xmm_u64(__m128i v) noexcept {
    return static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_xor_si128(v, _mm_srli_si128(v, 8))));
}

/* ==========================================================================
 * 2. SSSE3 Vectorized ShiftRows + MixColumns FIPS-197 AES-128-MMO (0 AES-NI!)
 * ========================================================================== */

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

static inline __m128i aes_xtime_128(__m128i v) noexcept {
    const __m128i hi = _mm_cmpgt_epi8(_mm_setzero_si128(), v);
    return _mm_xor_si128(_mm_add_epi8(v, v), _mm_and_si128(hi, _mm_set1_epi8(0x1B)));
}

static inline __m128i aes128_mmo_ssse3(const uint8_t rk[11][16], __m128i m) noexcept {
    const __m128i sh_sr = _mm_setr_epi8(0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11);
    const __m128i sh_r1 = _mm_setr_epi8(1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12);
    const __m128i sh_r2 = _mm_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
    const __m128i sh_r3 = _mm_setr_epi8(3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);
    __m128i s = _mm_xor_si128(m, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[0])));
    alignas(16) uint8_t buf[16];
    for (unsigned r = 1; r <= 9; ++r) {
        _mm_store_si128(reinterpret_cast<__m128i*>(buf), _mm_shuffle_epi8(s, sh_sr));
        for (unsigned j = 0; j < 16u; ++j) buf[j] = kAesSbox[buf[j]];
        const __m128i t = _mm_load_si128(reinterpret_cast<const __m128i*>(buf));
        const __m128i r1 = _mm_shuffle_epi8(t, sh_r1);
        const __m128i r2 = _mm_shuffle_epi8(t, sh_r2);
        const __m128i r3 = _mm_shuffle_epi8(t, sh_r3);
        const __m128i mc = _mm_xor_si128(aes_xtime_128(_mm_xor_si128(t, r1)), _mm_xor_si128(r1, _mm_xor_si128(r2, r3)));
        s = _mm_xor_si128(mc, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[r])));
    }
    _mm_store_si128(reinterpret_cast<__m128i*>(buf), _mm_shuffle_epi8(s, sh_sr));
    for (unsigned j = 0; j < 16u; ++j) buf[j] = kAesSbox[buf[j]];
    const __m128i last = _mm_load_si128(reinterpret_cast<const __m128i*>(buf));
    return _mm_xor_si128(_mm_xor_si128(last, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[10]))), m);
}

/* ==========================================================================
 * 3. 2-Stream XMM SipHash-2-4-128 & SipHash-2-4-64 (SSSE3 pshufb rotl16!)
 * ========================================================================== */

template <int R>
static inline __m128i rotl64_128(__m128i x) noexcept {
    if constexpr (R == 32) {
        return _mm_shuffle_epi32(x, 0xB1);
    } else if constexpr (R == 16) {
        return _mm_shuffle_epi8(x, _mm_setr_epi8(6, 7, 0, 1, 2, 3, 4, 5, 14, 15, 8, 9, 10, 11, 12, 13));
    } else {
        return _mm_or_si128(_mm_slli_epi64(x, R), _mm_srli_epi64(x, 64 - R));
    }
}

static inline void sipround_xmm(__m128i& v0, __m128i& v1, __m128i& v2, __m128i& v3) noexcept {
    v0 = _mm_add_epi64(v0, v1); v1 = rotl64_128<13>(v1); v1 = _mm_xor_si128(v1, v0); v0 = rotl64_128<32>(v0);
    v2 = _mm_add_epi64(v2, v3); v3 = rotl64_128<16>(v3); v3 = _mm_xor_si128(v3, v2);
    v0 = _mm_add_epi64(v0, v3); v3 = rotl64_128<21>(v3); v3 = _mm_xor_si128(v3, v0);
    v2 = _mm_add_epi64(v2, v1); v1 = rotl64_128<17>(v1); v1 = _mm_xor_si128(v1, v2); v2 = rotl64_128<32>(v2);
}

static inline void siphash24_128_xmm(
    uint64_t k0, uint64_t k1, const __m128i* words, unsigned nwords, __m128i tail,
    __m128i& out_lo, __m128i& out_hi) noexcept {
    __m128i v0 = _mm_set1_epi64x(static_cast<long long>(0x736f6d6570736575ULL ^ k0));
    __m128i v1 = _mm_set1_epi64x(static_cast<long long>(0x646f72616e646f6dULL ^ k1 ^ 0xEEULL));
    __m128i v2 = _mm_set1_epi64x(static_cast<long long>(0x6c7967656e657261ULL ^ k0));
    __m128i v3 = _mm_set1_epi64x(static_cast<long long>(0x7465646279746573ULL ^ k1));
    for (unsigned w = 0; w < nwords; ++w) {
        v3 = _mm_xor_si128(v3, words[w]);
        sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
        v0 = _mm_xor_si128(v0, words[w]);
    }
    v3 = _mm_xor_si128(v3, tail);
    sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
    v0 = _mm_xor_si128(v0, tail);
    v2 = _mm_xor_si128(v2, _mm_set1_epi64x(0xEELL));
    sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
    sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
    out_lo = _mm_xor_si128(_mm_xor_si128(v0, v1), _mm_xor_si128(v2, v3));
    v1 = _mm_xor_si128(v1, _mm_set1_epi64x(0xDDLL));
    sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
    sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
    out_hi = _mm_xor_si128(_mm_xor_si128(v0, v1), _mm_xor_si128(v2, v3));
}

static inline __m128i siphash24_64_xmm(
    uint64_t k0, uint64_t k1, const __m128i* words, unsigned nwords, __m128i tail) noexcept {
    __m128i v0 = _mm_set1_epi64x(static_cast<long long>(0x736f6d6570736575ULL ^ k0));
    __m128i v1 = _mm_set1_epi64x(static_cast<long long>(0x646f72616e646f6dULL ^ k1));
    __m128i v2 = _mm_set1_epi64x(static_cast<long long>(0x6c7967656e657261ULL ^ k0));
    __m128i v3 = _mm_set1_epi64x(static_cast<long long>(0x7465646279746573ULL ^ k1));
    for (unsigned w = 0; w < nwords; ++w) {
        v3 = _mm_xor_si128(v3, words[w]);
        sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
        v0 = _mm_xor_si128(v0, words[w]);
    }
    v3 = _mm_xor_si128(v3, tail);
    sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
    v0 = _mm_xor_si128(v0, tail);
    v2 = _mm_xor_si128(v2, _mm_set1_epi64x(0xFFLL));
    sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
    sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
    return _mm_xor_si128(_mm_xor_si128(v0, v1), _mm_xor_si128(v2, v3));
}

OCELOT_NOINLINE void ssse3_prf_eval_batch(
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
            const __m128i w[4] = {
                _mm_loadu_si128(reinterpret_cast<const __m128i*>(kw0)),
                _mm_loadu_si128(reinterpret_cast<const __m128i*>(kw1)),
                _mm_loadu_si128(reinterpret_cast<const __m128i*>(kw2)),
                _mm_loadu_si128(reinterpret_cast<const __m128i*>(kw3))
            };
            const unsigned nw = (kb == 4u) ? 0u : (kb >> 3);
            const __m128i tail = (kb == 4u)
                ? _mm_or_si128(w[0], _mm_set1_epi64x(static_cast<long long>(4ULL << 56)))
                : _mm_set1_epi64x(static_cast<long long>(static_cast<uint64_t>(kb) << 56));
            __m128i h_lo, h_hi, v_lo, v_hi;
            siphash24_128_xmm(ctx->sip_item_k0, ctx->sip_item_k1, w, nw, tail, h_lo, h_hi);
            alignas(16) uint64_t lo2[2], hi2[2];
            _mm_store_si128(reinterpret_cast<__m128i*>(lo2), h_lo);
            _mm_store_si128(reinterpret_cast<__m128i*>(hi2), h_hi);
            for (size_t j = 0; j < n; ++j) {
                if (out_prng_lo) out_prng_lo[i + j] = lo2[j];
                if (out_prng_hi) out_prng_hi[i + j] = hi2[j] | 1ULL;
                if (out_tag32_odd) out_tag32_odd[i + j] = static_cast<uint32_t>(hi2[j] >> 32) | 1u;
            }
            if (out_whitened_x0) {
                if (kb <= 8u) {
                    for (size_t j = 0; j < n; ++j) out_whitened_x0[i + j] = kw0[j];
                } else {
                    const __m128i mix = siphash24_64_xmm(
                        ctx->sip_mix_k0, ctx->sip_mix_k1, w + 1, nw - 1u,
                        _mm_set1_epi64x(static_cast<long long>(static_cast<uint64_t>(kb - 8u) << 56)));
                    alignas(16) uint64_t wx2[2];
                    _mm_store_si128(reinterpret_cast<__m128i*>(wx2), _mm_xor_si128(w[0], mix));
                    for (size_t j = 0; j < n; ++j) out_whitened_x0[i + j] = wx2[j];
                }
            }
            if (want_vtc) {
                siphash24_128_xmm(ctx->sip_vtc_k0, ctx->sip_vtc_k1, w, nw, tail, v_lo, v_hi);
                _mm_store_si128(reinterpret_cast<__m128i*>(lo2), v_lo);
                _mm_store_si128(reinterpret_cast<__m128i*>(hi2), v_hi);
                for (size_t j = 0; j < n; ++j) vtc128_add_u64(vtc_lo, vtc_hi, lo2[j], hi2[j], vtc_sign);
            }
            i += n;
        }
    } else {
        const __m128i cxor128 = _mm_set_epi64x(
            static_cast<long long>(kVtcChainXorHi), static_cast<long long>(kVtcChainXorLo));
        for (size_t i = 0; i < count; ++i) {
            const uint8_t* p = ptr + i * kb;
            const __m128i m0 = (kb == 4u) ? _mm_cvtsi64_si128(static_cast<long long>(load_le32(p)))
                             : (kb == 8u) ? _mm_cvtsi64_si128(static_cast<long long>(load_le64(p)))
                                          : _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
            __m128i hb = aes128_mmo_ssse3(ctx->aes_rk1, m0);
            if (kb == 32u) {
                const __m128i t0 = hb;
                hb = _mm_xor_si128(
                    aes128_mmo_ssse3(ctx->aes_rk2, _mm_xor_si128(t0, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 16)))),
                    t0);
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
                    out_whitened_x0[i] = load_le64(p) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(aes128_mmo_ssse3(ctx->aes_rk_vtc, bw)));
                } else {
                    const __m128i w0 = aes128_mmo_ssse3(ctx->aes_rk_vtc, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 8)));
                    const __m128i p1 = _mm_set_epi64x(static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(p + 24)));
                    out_whitened_x0[i] = load_le64(p) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(aes128_mmo_ssse3(ctx->aes_rk_vtc, _mm_xor_si128(w0, p1))));
                }
            }
            if (want_vtc) {
                __m128i vb = aes128_mmo_ssse3(ctx->aes_rk_vtc, m0);
                if (kb == 32u) {
                    vb = aes128_mmo_ssse3(ctx->aes_rk_vtc, _mm_xor_si128(_mm_xor_si128(vb, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 16))), cxor128));
                }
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

static inline __m128i mul64_128(__m128i a, __m128i b) noexcept {
    const __m128i a_hi = _mm_srli_epi64(a, 32);
    const __m128i b_hi = _mm_srli_epi64(b, 32);
    const __m128i lo_lo = _mm_mul_epu32(a, b);
    const __m128i cross = _mm_add_epi64(_mm_mul_epu32(a, b_hi), _mm_mul_epu32(a_hi, b));
    return _mm_add_epi64(lo_lo, _mm_slli_epi64(cross, 32));
}

OCELOT_NOINLINE void ssse3_splitmix64_step_batch(
    uint64_t* io_state, const uint64_t* inc_odd, uint64_t* out_rand, size_t count) noexcept {
    const __m128i c1 = _mm_set1_epi64x(static_cast<long long>(0xBF58476D1CE4E5B9ULL));
    const __m128i c2 = _mm_set1_epi64x(static_cast<long long>(0x94D049BB133111EBULL));
    size_t i = 0;
    for (; i + 2u <= count; i += 2u) {
        const __m128i s = _mm_add_epi64(
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(io_state + i)),
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(inc_odd + i)));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(io_state + i), s);
        __m128i z = mul64_128(_mm_xor_si128(s, _mm_srli_epi64(s, 30)), c1);
        z = mul64_128(_mm_xor_si128(z, _mm_srli_epi64(z, 27)), c2);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_rand + i), _mm_xor_si128(z, _mm_srli_epi64(z, 31)));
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
    const __m128i vlut = gf64_vlut_128();
    auto ld = [&](const uint64_t* p) { return _mm_loadu_si128(reinterpret_cast<const __m128i*>(p)); };
    auto st = [&](uint64_t* p, __m128i v) { _mm_storeu_si128(reinterpret_cast<__m128i*>(p), v); };
    auto step4 = [&](__m128i& x0, __m128i& x1, __m128i& x2, __m128i& x3,
                     __m128i y0, __m128i y1, __m128i y2, __m128i y3, unsigned nsq) noexcept {
        __m128i t0 = x0, t1 = x1, t2 = x2, t3 = x3;
        for (unsigned r = 0; r < nsq; ++r) {
            t0 = gf64_mul_128(t0, t0, vlut);
            t1 = gf64_mul_128(t1, t1, vlut);
            t2 = gf64_mul_128(t2, t2, vlut);
            t3 = gf64_mul_128(t3, t3, vlut);
        }
        x0 = gf64_mul_128(t0, y0, vlut);
        x1 = gf64_mul_128(t1, y1, vlut);
        x2 = gf64_mul_128(t2, y2, vlut);
        x3 = gf64_mul_128(t3, y3, vlut);
    };
    const __m128i a0 = ld(a1_in + 0u), a1 = ld(a1_in + 2u), a2 = ld(a1_in + 4u), a3 = ld(a1_in + 6u);
    __m128i c0 = a0, c1 = a1, c2 = a2, c3 = a3;
    step4(c0, c1, c2, c3, a0, a1, a2, a3, 1u);
    step4(c0, c1, c2, c3, a0, a1, a2, a3, 1u);
    step4(c0, c1, c2, c3, c0, c1, c2, c3, 3u);
    step4(c0, c1, c2, c3, a0, a1, a2, a3, 1u);
    const __m128i s0 = c0, s1 = c1, s2 = c2, s3 = c3;
    step4(c0, c1, c2, c3, s0, s1, s2, s3, 7u);
    step4(c0, c1, c2, c3, c0, c1, c2, c3, 14u);
    step4(c0, c1, c2, c3, c0, c1, c2, c3, 28u);
    step4(c0, c1, c2, c3, s0, s1, s2, s3, 7u);
    st(out + 0u, gf64_mul_128(c0, c0, vlut));
    st(out + 2u, gf64_mul_128(c1, c1, vlut));
    st(out + 4u, gf64_mul_128(c2, c2, vlut));
    st(out + 6u, gf64_mul_128(c3, c3, vlut));
}

OCELOT_NOINLINE void ssse3_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t count) noexcept {
    if (b == nullptr && count == 8u) { tu_gf64_inv8_batch(a, out); return; }
    const __m128i vlut = gf64_vlut_128();
    size_t i = 0;
    for (; i + 2u <= count; i += 2u) {
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + i),
            gf64_mul_128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(a + i)),
                         _mm_loadu_si128(reinterpret_cast<const __m128i*>(b + i)), vlut));
    }
    for (; i < count; ++i) out[i] = gf64_mul_1x(a[i], b[i], vlut);
}

OCELOT_NOINLINE void ssse3_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, uint64_t* io_global_s3, size_t count) noexcept {
    const __m128i vlut = gf64_vlut_128();
    __m128i acc = _mm_setzero_si128();
    size_t i = 0;
    for (; i + 2u <= count; i += 2u) {
        const __m128i vx = _mm_loadu_si128(reinterpret_cast<const __m128i*>(x + i));
        const __m128i x3 = gf64_mul_128(gf64_mul_128(vx, vx, vlut), vx, vlut);
        if (out_x3) _mm_storeu_si128(reinterpret_cast<__m128i*>(out_x3 + i), x3);
        acc = _mm_xor_si128(acc, x3);
    }
    uint64_t s3 = hxor_xmm_u64(acc);
    for (; i < count; ++i) {
        const uint64_t xi = x[i];
        const uint64_t x3 = gf64_mul_1x(gf64_mul_1x(xi, xi, vlut), xi, vlut);
        if (out_x3) out_x3[i] = x3;
        s3 ^= x3;
    }
    if (io_global_s3) *io_global_s3 ^= s3;
}

OCELOT_NOINLINE void ssse3_gf64_artin_schreier_batch(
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

OCELOT_NOINLINE void ssse3_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t count, uint64_t syndromes_odd[32]) noexcept {
    const __m128i vlut = gf64_vlut_128();
    size_t i = 0;
    for (; i + 2u <= count; i += 2u) {
        __m128i p = _mm_loadu_si128(reinterpret_cast<const __m128i*>(x + i));
        const __m128i x2 = gf64_mul_128(p, p, vlut);
        syndromes_odd[0] ^= hxor_xmm_u64(p);
        for (unsigned j = 1; j < 32u; ++j) {
            p = gf64_mul_128(p, x2, vlut);
            syndromes_odd[j] ^= hxor_xmm_u64(p);
        }
    }
    for (; i < count; ++i) {
        const uint64_t xi = x[i];
        if (xi == 0ULL) continue;
        const uint64_t x2 = gf64_mul_1x(xi, xi, vlut);
        uint64_t p = xi;
        syndromes_odd[0] ^= p;
        for (unsigned j = 1; j < 32u; ++j) {
            p = gf64_mul_1x(p, x2, vlut);
            syndromes_odd[j] ^= p;
        }
    }
}

OCELOT_NOINLINE void ssse3_gf64_mul_scalar_xor_batch(
    uint64_t scalar_c, const uint64_t* src, uint64_t* io_dst, size_t count) noexcept {
    if (scalar_c == 0ULL || count == 0u) return;
    const __m128i vlut = gf64_vlut_128();
    const __m128i vc   = _mm_set1_epi64x(static_cast<long long>(scalar_c));
    size_t i = 0;
    for (; i + 2u <= count; i += 2u) {
        const __m128i p = gf64_mul_128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i)), vc, vlut);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(io_dst + i),
            _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(io_dst + i)), p));
    }
    for (; i < count; ++i) io_dst[i] ^= gf64_mul_1x(scalar_c, src[i], vlut);
}

static inline void combine_tail16_sse2(uint8_t* dst, const uint8_t* src, int32_t sign) noexcept {
    const __m128i d = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst));
    const __m128i s = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src));
    const __m128i vx = _mm_xor_si128(d, s);
    const __m128i va = (sign >= 0) ? _mm_add_epi32(d, s) : _mm_sub_epi32(d, s);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(dst), _mm_unpacklo_epi64(vx, _mm_srli_si128(va, 8)));
}

OCELOT_NOINLINE void ssse3_cells_combine_homomorphic(
    void* dst_cells, const void* src_cells, size_t cell_count,
    uint32_t cell_stride_bytes, int32_t sign) noexcept {
    uint8_t* dst = static_cast<uint8_t*>(dst_cells);
    const uint8_t* src = static_cast<const uint8_t*>(src_cells);
    if (cell_stride_bytes == 16u || cell_stride_bytes == 32u ||
        cell_stride_bytes == 48u || cell_stride_bytes == 80u) {
        const uint32_t lead_16 = (cell_stride_bytes - 16u) >> 4;
        for (size_t c = 0; c < cell_count; ++c, dst += cell_stride_bytes, src += cell_stride_bytes) {
            for (uint32_t b = 0; b < lead_16; ++b) {
                const size_t off = static_cast<size_t>(b) * 16u;
                _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + off),
                    _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + off)),
                                  _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + off))));
            }
            combine_tail16_sse2(dst + cell_stride_bytes - 16u, src + cell_stride_bytes - 16u, sign);
        }
        return;
    }
    const uint32_t xor_words = (cell_stride_bytes - 8u) >> 3;
    for (size_t c = 0; c < cell_count; ++c, dst += cell_stride_bytes, src += cell_stride_bytes) {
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

/* Fused Slot #9: Portable Direct-Scatter + Cell-0 Hoist Q24 Ingestion */
static inline uint64_t tu_load_le64(const uint8_t* p) noexcept {
    return load_le64(p);
}
static inline void tu_prf_eval_batch(
    const OcelotPrfCtx* ctx, const void* keys, size_t count,
    uint64_t* lo, uint64_t* hi, uint32_t* tag, uint64_t* wx,
    uint64_t* vtc_lo, uint64_t* vtc_hi, int32_t vtc_sign) noexcept {
    ssse3_prf_eval_batch(ctx, keys, count, lo, hi, tag, wx, vtc_lo, vtc_hi, vtc_sign);
}
static inline void tu_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, uint64_t* io_s3, size_t n) noexcept {
    ssse3_gf64_cube_batch(x, out_x3, io_s3, n);
}
static inline void tu_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept {
    ssse3_gf64_mul_batch(a, b, out, n);
}
static inline void tu_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t n, uint64_t syn[32]) noexcept {
    ssse3_gf64_pinsketch_accum_d32(x, n, syn);
}
#include "ocelot_generic_ingest_impl.hpp"


/* OCELOT_2.0 (`OC20`) SSSE3 `pshufb` Kernels (`Slots 10..13`, 0 AES-NI, 0 VEX/EVEX) */
OCELOT_NOINLINE static void tu_v2_aesenc1_u64x2(
    uint64_t& io_lo, uint64_t& io_hi, uint64_t rk_lo, uint64_t rk_hi) noexcept {
    const __m128i sh_sr = _mm_setr_epi8(0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11);
    const __m128i sh_r1 = _mm_setr_epi8(1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12);
    const __m128i sh_r2 = _mm_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
    const __m128i sh_r3 = _mm_setr_epi8(3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);
    alignas(16) uint8_t buf[16];
    const __m128i vs  = _mm_set_epi64x(static_cast<long long>(io_hi), static_cast<long long>(io_lo));
    const __m128i vrk = _mm_set_epi64x(static_cast<long long>(rk_hi), static_cast<long long>(rk_lo));
    _mm_store_si128(reinterpret_cast<__m128i*>(buf), _mm_shuffle_epi8(vs, sh_sr));
    for (unsigned j = 0u; j < 16u; ++j) buf[j] = kAesSbox[buf[j]];
    const __m128i t  = _mm_load_si128(reinterpret_cast<const __m128i*>(buf));
    const __m128i r1 = _mm_shuffle_epi8(t, sh_r1);
    const __m128i r2 = _mm_shuffle_epi8(t, sh_r2);
    const __m128i r3 = _mm_shuffle_epi8(t, sh_r3);
    const __m128i mc = _mm_xor_si128(aes_xtime_128(_mm_xor_si128(t, r1)), _mm_xor_si128(r1, _mm_xor_si128(r2, r3)));
    const __m128i vo = _mm_xor_si128(mc, vrk);
    io_lo = static_cast<uint64_t>(_mm_cvtsi128_si64(vo));
    io_hi = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(vo, 8)));
}

static inline void tu_v2_xor128(uint8_t* dst, const uint8_t* src) noexcept {
    for (unsigned off = 0u; off < 128u; off += 16u) {
        const __m128i a = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + off));
        const __m128i b = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + off));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + off), _mm_xor_si128(a, b));
    }
}

static inline void tu_v2_gf256_scale128(uint8_t* io_buf, uint8_t c) noexcept {
    const __m128i tlo = _mm_load_si128(reinterpret_cast<const __m128i*>(kV2Gf256.mul_lo[c]));
    const __m128i thi = _mm_load_si128(reinterpret_cast<const __m128i*>(kV2Gf256.mul_hi[c]));
    const __m128i m0f = _mm_set1_epi8(0x0F);
    for (unsigned off = 0u; off < 128u; off += 16u) {
        const __m128i v  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(io_buf + off));
        const __m128i lo = _mm_and_si128(v, m0f);
        const __m128i hi = _mm_and_si128(_mm_srli_epi16(v, 4), m0f);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(io_buf + off), _mm_xor_si128(_mm_shuffle_epi8(tlo, lo), _mm_shuffle_epi8(thi, hi)));
    }
}

static inline void tu_v2_gf256_mul128_xor(uint8_t* io_dst, const uint8_t* src, uint8_t c) noexcept {
    const __m128i tlo = _mm_load_si128(reinterpret_cast<const __m128i*>(kV2Gf256.mul_lo[c]));
    const __m128i thi = _mm_load_si128(reinterpret_cast<const __m128i*>(kV2Gf256.mul_hi[c]));
    const __m128i m0f = _mm_set1_epi8(0x0F);
    for (unsigned off = 0u; off < 128u; off += 16u) {
        const __m128i v  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + off));
        const __m128i d  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(io_dst + off));
        const __m128i lo = _mm_and_si128(v, m0f);
        const __m128i hi = _mm_and_si128(_mm_srli_epi16(v, 4), m0f);
        const __m128i p  = _mm_xor_si128(_mm_shuffle_epi8(tlo, lo), _mm_shuffle_epi8(thi, hi));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(io_dst + off), _mm_xor_si128(d, p));
    }
}

static inline void tu_v2_gf256_mul128_dual_xor(uint8_t* io_a, uint8_t* io_b, const uint8_t* src, uint8_t c) noexcept {
    const __m128i tlo = _mm_load_si128(reinterpret_cast<const __m128i*>(kV2Gf256.mul_lo[c]));
    const __m128i thi = _mm_load_si128(reinterpret_cast<const __m128i*>(kV2Gf256.mul_hi[c]));
    const __m128i m0f = _mm_set1_epi8(0x0F);
    for (unsigned off = 0u; off < 128u; off += 16u) {
        const __m128i v  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + off));
        const __m128i lo = _mm_and_si128(v, m0f);
        const __m128i hi = _mm_and_si128(_mm_srli_epi16(v, 4), m0f);
        const __m128i p  = _mm_xor_si128(_mm_shuffle_epi8(tlo, lo), _mm_shuffle_epi8(thi, hi));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(io_a + off), _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(io_a + off)), p));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(io_b + off), _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(io_b + off)), p));
    }
}

static inline void tu_v2_gf256_mul_xor_bytes(uint8_t c, const uint8_t* src, uint8_t* io_dst, size_t n) noexcept {
    size_t i = 0u;
    if (c == 1u) {
        for (; i + 16u <= n; i += 16u) {
            _mm_storeu_si128(reinterpret_cast<__m128i*>(io_dst + i),
                _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(io_dst + i)),
                              _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i))));
        }
        for (; i < n; ++i) io_dst[i] ^= src[i];
        return;
    }
    const __m128i tlo = _mm_load_si128(reinterpret_cast<const __m128i*>(kV2Gf256.mul_lo[c]));
    const __m128i thi = _mm_load_si128(reinterpret_cast<const __m128i*>(kV2Gf256.mul_hi[c]));
    const __m128i m0f = _mm_set1_epi8(0x0F);
    for (; i + 16u <= n; i += 16u) {
        const __m128i v  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i));
        const __m128i d  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(io_dst + i));
        const __m128i lo = _mm_and_si128(v, m0f);
        const __m128i hi = _mm_and_si128(_mm_srli_epi16(v, 4), m0f);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(io_dst + i),
            _mm_xor_si128(d, _mm_xor_si128(_mm_shuffle_epi8(tlo, lo), _mm_shuffle_epi8(thi, hi))));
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
    __m128i tlo[5], thi[5];
    uint8_t lo16[16], hi16[16];
    for (unsigned p = 0u; p < 5u; ++p) {
        tu_v2_aff_qword_to_nibble_luts(aff_mat8x8[p], lo16, hi16);
        tlo[p] = _mm_loadu_si128(reinterpret_cast<const __m128i*>(lo16));
        thi[p] = _mm_loadu_si128(reinterpret_cast<const __m128i*>(hi16));
    }
    const __m128i m0f   = _mm_set1_epi8(0x0F);
    const __m128i vzero = _mm_setzero_si128();
    uint32_t n_hits = 0u;
    for (uint32_t r = 0u; r < count; r += 16u) {
        __m128i acc = _mm_loadu_si128(reinterpret_cast<const __m128i*>(w8_window + r + stencil_offs[0]));
        for (unsigned k = 1u; k < 11u; ++k) {
            acc = _mm_xor_si128(acc, _mm_loadu_si128(reinterpret_cast<const __m128i*>(w8_window + r + stencil_offs[k])));
        }
        for (unsigned p = 0u; p < 5u; ++p) {
            const __m128i hv = _mm_loadu_si128(reinterpret_cast<const __m128i*>(h_in_planes[p] + r));
            const __m128i lo = _mm_and_si128(hv, m0f);
            const __m128i hi = _mm_and_si128(_mm_srli_epi16(hv, 4), m0f);
            acc = _mm_xor_si128(acc, _mm_xor_si128(_mm_shuffle_epi8(tlo[p], lo), _mm_shuffle_epi8(thi[p], hi)));
        }
        uint32_t mask = static_cast<uint32_t>(_mm_movemask_epi8(_mm_cmpeq_epi8(acc, vzero)));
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

static constexpr OcelotKernelTable kSsse3Kernels = {
    OCELOT_ISA_SSSE3,
    "SSSE3",
    &ssse3_prf_eval_batch,
    &ssse3_splitmix64_step_batch,
    &ssse3_gf64_mul_batch,
    &ssse3_gf64_cube_batch,
    &ssse3_gf64_artin_schreier_batch,
    &ssse3_gf64_pinsketch_accum_d32,
    &ssse3_gf64_mul_scalar_xor_batch,
    &ssse3_cells_combine_homomorphic,
    &tu_ingest_q24_stream,
    &tu_v2_feistel_vtc_batch,
    &tu_v2_sr_irs_encode_planes128,
    &tu_v2_gf256_mul_xor_batch,
    &tu_v2_gf4_nullspace_scan
};

} // namespace ssse3_impl
} // namespace

const OcelotKernelTable* ocelot_get_kernels_ssse3() noexcept {
    return &ssse3_impl::kSsse3Kernels;
}

} // namespace ocelot

#if defined(__GNUC__) && !defined(__clang__) && (__GNUC__ <= 12)
#pragma GCC diagnostic pop
#endif
