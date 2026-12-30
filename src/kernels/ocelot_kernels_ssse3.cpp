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
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#include "../internal/ocelot_q24_tables.hpp"
#include "../internal/ocelot_sync_tables.hpp"
#if defined(__GNUC__) && !defined(__clang__) && (__GNUC__ <= 12)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wuninitialized"
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif
#include <tmmintrin.h>
#include <wmmintrin.h>
#include <string.h>

#if defined(__clang__)
#  pragma clang attribute push(__attribute__((target("ssse3,pclmul,no-sse4.1,no-sse4.2,no-avx,no-avx2,no-avx512f,no-aes,no-gfni,no-vaes,no-vpclmulqdq,no-bmi,no-bmi2,no-lzcnt,no-popcnt"))), apply_to=function)
#endif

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

static inline __m128i gf64_sq_tbl_128() noexcept {
    return _mm_setr_epi8(0x00, 0x01, 0x04, 0x05, 0x10, 0x11, 0x14, 0x15,
                         0x40, 0x41, 0x44, 0x45, 0x50, 0x51, 0x54, 0x55);
}

static inline __m128i gf64_sqr_128(__m128i vx, __m128i sq_tbl, __m128i vlut) noexcept {
    const __m128i mask0f = _mm_set1_epi8(0x0F);
    const __m128i lo_s   = _mm_shuffle_epi8(sq_tbl, _mm_and_si128(vx, mask0f));
    const __m128i hi_s   = _mm_shuffle_epi8(sq_tbl, _mm_and_si128(_mm_srli_epi16(vx, 4), mask0f));
    const __m128i p0     = _mm_unpacklo_epi8(lo_s, hi_s);
    const __m128i p1     = _mm_unpackhi_epi8(lo_s, hi_s);
    const __m128i L      = _mm_unpacklo_epi64(p0, p1);
    const __m128i H      = _mm_unpackhi_epi64(p0, p1);
    const __m128i q      = _mm_xor_si128(H, _mm_slli_epi64(H, 1));
    const __m128i corr   = _mm_shuffle_epi8(vlut, _mm_srli_epi64(H, 60));
    return _mm_xor_si128(_mm_xor_si128(L, corr), _mm_xor_si128(q, _mm_slli_epi64(q, 3)));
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

static inline __attribute__((always_inline)) uint64_t aes_sbox_u64(uint64_t v) noexcept {
    return static_cast<uint64_t>(kAesSbox[ v        & 0xFFu])
         | (static_cast<uint64_t>(kAesSbox[(v >>  8) & 0xFFu]) <<  8)
         | (static_cast<uint64_t>(kAesSbox[(v >> 16) & 0xFFu]) << 16)
         | (static_cast<uint64_t>(kAesSbox[(v >> 24) & 0xFFu]) << 24)
         | (static_cast<uint64_t>(kAesSbox[(v >> 32) & 0xFFu]) << 32)
         | (static_cast<uint64_t>(kAesSbox[(v >> 40) & 0xFFu]) << 40)
         | (static_cast<uint64_t>(kAesSbox[(v >> 48) & 0xFFu]) << 48)
         | (static_cast<uint64_t>(kAesSbox[(v >> 56) & 0xFFu]) << 56);
}

OCELOT_NOINLINE static void aes128_mmo_ssse3_u64(
    const uint8_t rk[11][16], uint64_t m_lo, uint64_t m_hi,
    uint64_t& out_lo, uint64_t& out_hi) noexcept {
    const __m128i sh_sr = _mm_setr_epi8(0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11);
    const __m128i sh_r1 = _mm_setr_epi8(1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12);
    const __m128i sh_r2 = _mm_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
    const __m128i sh_r3 = _mm_setr_epi8(3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);
    const __m128i m_vec = _mm_set_epi64x(static_cast<long long>(m_hi), static_cast<long long>(m_lo));
    __m128i s = _mm_xor_si128(m_vec, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[0])));
    for (unsigned r = 1; r <= 9; ++r) {
        const __m128i sr = _mm_shuffle_epi8(s, sh_sr);
        const uint64_t slo = aes_sbox_u64(static_cast<uint64_t>(_mm_cvtsi128_si64(sr)));
        const uint64_t shi = aes_sbox_u64(static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(sr, 8))));
        const __m128i t  = _mm_set_epi64x(static_cast<long long>(shi), static_cast<long long>(slo));
        const __m128i r1 = _mm_shuffle_epi8(t, sh_r1);
        const __m128i r2 = _mm_shuffle_epi8(t, sh_r2);
        const __m128i r3 = _mm_shuffle_epi8(t, sh_r3);
        const __m128i mc = _mm_xor_si128(aes_xtime_128(_mm_xor_si128(t, r1)), _mm_xor_si128(r1, _mm_xor_si128(r2, r3)));
        s = _mm_xor_si128(mc, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[r])));
    }
    const __m128i sr_last = _mm_shuffle_epi8(s, sh_sr);
    const uint64_t llo = aes_sbox_u64(static_cast<uint64_t>(_mm_cvtsi128_si64(sr_last)));
    const uint64_t lhi = aes_sbox_u64(static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(sr_last, 8))));
    const __m128i rk10 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[10]));
    out_lo = llo ^ static_cast<uint64_t>(_mm_cvtsi128_si64(rk10)) ^ m_lo;
    out_hi = lhi ^ static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(rk10, 8))) ^ m_hi;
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

OCELOT_NOINLINE static void ssse3_sip_item_pass(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi, uint32_t* out_tag32_odd) noexcept {
    const uint32_t kb = ctx->key_bytes;
    const unsigned nw = (kb == 4u) ? 0u : (kb >> 3);
    const uint64_t k0 = ctx->sip_item_k0, k1 = ctx->sip_item_k1;
    for (size_t i = 0; i < count; ) {
        const size_t n = (count - i >= 2u) ? 2u : 1u;
        const uint8_t* p0 = ptr + i * kb;
        const uint8_t* p1 = (n == 2u) ? (p0 + kb) : p0;
        uint64_t iv0 = 0x736f6d6570736575ULL ^ k0;
        uint64_t iv1 = 0x646f72616e646f6dULL ^ k1 ^ 0xEEULL;
        uint64_t iv2 = 0x6c7967656e657261ULL ^ k0;
        uint64_t iv3 = 0x7465646279746573ULL ^ k1;
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(iv0), "+r"(iv1), "+r"(iv2), "+r"(iv3));
#endif
        __m128i v0 = _mm_set1_epi64x(static_cast<long long>(iv0));
        __m128i v1 = _mm_set1_epi64x(static_cast<long long>(iv1));
        __m128i v2 = _mm_set1_epi64x(static_cast<long long>(iv2));
        __m128i v3 = _mm_set1_epi64x(static_cast<long long>(iv3));
        for (unsigned w = 0; w < nw; ++w) {
            const __m128i mw = _mm_set_epi64x(
                static_cast<long long>(load_le64(p1 + w * 8u)),
                static_cast<long long>(load_le64(p0 + w * 8u)));
            v3 = _mm_xor_si128(v3, mw);
            sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
            v0 = _mm_xor_si128(v0, mw);
        }
        const __m128i tail = (kb == 4u)
            ? _mm_set_epi64x(static_cast<long long>((4ULL << 56) | load_le32(p1)),
                             static_cast<long long>((4ULL << 56) | load_le32(p0)))
            : _mm_set1_epi64x(static_cast<long long>(static_cast<uint64_t>(kb) << 56));
        v3 = _mm_xor_si128(v3, tail);
        sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
        v0 = _mm_xor_si128(v0, tail);
        v2 = _mm_xor_si128(v2, _mm_set1_epi64x(0xEELL));
        sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
        sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
        const __m128i r_lo = _mm_xor_si128(_mm_xor_si128(v0, v1), _mm_xor_si128(v2, v3));
        const uint64_t lo0 = static_cast<uint64_t>(_mm_cvtsi128_si64(r_lo));
        const uint64_t lo1 = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(r_lo, 8)));
        v1 = _mm_xor_si128(v1, _mm_set1_epi64x(0xDDLL));
        sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
        sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
        const __m128i r_hi = _mm_xor_si128(_mm_xor_si128(v0, v1), _mm_xor_si128(v2, v3));
        const uint64_t hi0 = static_cast<uint64_t>(_mm_cvtsi128_si64(r_hi));
        const uint64_t hi1 = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(r_hi, 8)));
        if (out_prng_lo) { out_prng_lo[i] = lo0; if (n == 2u) out_prng_lo[i + 1u] = lo1; }
        if (out_prng_hi) { out_prng_hi[i] = hi0 | 1ULL; if (n == 2u) out_prng_hi[i + 1u] = hi1 | 1ULL; }
        if (out_tag32_odd) {
            out_tag32_odd[i] = static_cast<uint32_t>(hi0 >> 32) | 1u;
            if (n == 2u) out_tag32_odd[i + 1u] = static_cast<uint32_t>(hi1 >> 32) | 1u;
        }
        i += n;
    }
}

OCELOT_NOINLINE static void ssse3_sip_whiten_pass(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count, uint64_t* out_whitened_x0) noexcept {
    const uint32_t kb = ctx->key_bytes;
    if (kb == 4u) {
        for (size_t i = 0; i < count; ++i) out_whitened_x0[i] = static_cast<uint64_t>(load_le32(ptr + i * 4u));
        return;
    }
    if (kb == 8u) {
        for (size_t i = 0; i < count; ++i) out_whitened_x0[i] = load_le64(ptr + i * 8u);
        return;
    }
    const unsigned nw_rem = (kb >> 3) - 1u;
    const uint64_t k0 = ctx->sip_mix_k0, k1 = ctx->sip_mix_k1;
    for (size_t i = 0; i < count; ) {
        const size_t n = (count - i >= 2u) ? 2u : 1u;
        const uint8_t* p0 = ptr + i * kb;
        const uint8_t* p1 = (n == 2u) ? (p0 + kb) : p0;
        __m128i v0 = _mm_set1_epi64x(static_cast<long long>(0x736f6d6570736575ULL ^ k0));
        __m128i v1 = _mm_set1_epi64x(static_cast<long long>(0x646f72616e646f6dULL ^ k1));
        __m128i v2 = _mm_set1_epi64x(static_cast<long long>(0x6c7967656e657261ULL ^ k0));
        __m128i v3 = _mm_set1_epi64x(static_cast<long long>(0x7465646279746573ULL ^ k1));
        for (unsigned w = 0; w < nw_rem; ++w) {
            const __m128i mw = _mm_set_epi64x(
                static_cast<long long>(load_le64(p1 + (w + 1u) * 8u)),
                static_cast<long long>(load_le64(p0 + (w + 1u) * 8u)));
            v3 = _mm_xor_si128(v3, mw);
            sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
            v0 = _mm_xor_si128(v0, mw);
        }
        const __m128i tail = _mm_set1_epi64x(static_cast<long long>(static_cast<uint64_t>(kb - 8u) << 56));
        v3 = _mm_xor_si128(v3, tail);
        sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
        v0 = _mm_xor_si128(v0, tail);
        v2 = _mm_xor_si128(v2, _mm_set1_epi64x(0xFFLL));
        sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
        sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
        const __m128i mix = _mm_xor_si128(_mm_xor_si128(v0, v1), _mm_xor_si128(v2, v3));
        out_whitened_x0[i] = load_le64(p0) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(mix));
        if (n == 2u) out_whitened_x0[i + 1u] = load_le64(p1) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(mix, 8)));
        i += n;
    }
}

OCELOT_NOINLINE static void ssse3_sip_vtc_pass(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t& vtc_lo, uint64_t& vtc_hi, int32_t vtc_sign) noexcept {
    const uint32_t kb = ctx->key_bytes;
    const unsigned nw = (kb == 4u) ? 0u : (kb >> 3);
    const uint64_t k0 = ctx->sip_vtc_k0, k1 = ctx->sip_vtc_k1;
    for (size_t i = 0; i < count; ) {
        const size_t n = (count - i >= 2u) ? 2u : 1u;
        const uint8_t* p0 = ptr + i * kb;
        const uint8_t* p1 = (n == 2u) ? (p0 + kb) : p0;
        uint64_t iv0 = 0x736f6d6570736575ULL ^ k0;
        uint64_t iv1 = 0x646f72616e646f6dULL ^ k1 ^ 0xEEULL;
        uint64_t iv2 = 0x6c7967656e657261ULL ^ k0;
        uint64_t iv3 = 0x7465646279746573ULL ^ k1;
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(iv0), "+r"(iv1), "+r"(iv2), "+r"(iv3));
#endif
        __m128i v0 = _mm_set1_epi64x(static_cast<long long>(iv0));
        __m128i v1 = _mm_set1_epi64x(static_cast<long long>(iv1));
        __m128i v2 = _mm_set1_epi64x(static_cast<long long>(iv2));
        __m128i v3 = _mm_set1_epi64x(static_cast<long long>(iv3));
        for (unsigned w = 0; w < nw; ++w) {
            const __m128i mw = _mm_set_epi64x(
                static_cast<long long>(load_le64(p1 + w * 8u)),
                static_cast<long long>(load_le64(p0 + w * 8u)));
            v3 = _mm_xor_si128(v3, mw);
            sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
            v0 = _mm_xor_si128(v0, mw);
        }
        const __m128i tail = (kb == 4u)
            ? _mm_set_epi64x(static_cast<long long>((4ULL << 56) | load_le32(p1)),
                             static_cast<long long>((4ULL << 56) | load_le32(p0)))
            : _mm_set1_epi64x(static_cast<long long>(static_cast<uint64_t>(kb) << 56));
        v3 = _mm_xor_si128(v3, tail);
        sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
        v0 = _mm_xor_si128(v0, tail);
        v2 = _mm_xor_si128(v2, _mm_set1_epi64x(0xEELL));
        sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
        sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
        const __m128i r_lo = _mm_xor_si128(_mm_xor_si128(v0, v1), _mm_xor_si128(v2, v3));
        const uint64_t vlo0 = static_cast<uint64_t>(_mm_cvtsi128_si64(r_lo));
        const uint64_t vlo1 = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(r_lo, 8)));
        v1 = _mm_xor_si128(v1, _mm_set1_epi64x(0xDDLL));
        sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
        sipround_xmm(v0, v1, v2, v3); sipround_xmm(v0, v1, v2, v3);
        const __m128i r_hi = _mm_xor_si128(_mm_xor_si128(v0, v1), _mm_xor_si128(v2, v3));
        const uint64_t vhi0 = static_cast<uint64_t>(_mm_cvtsi128_si64(r_hi));
        const uint64_t vhi1 = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(r_hi, 8)));
        vtc128_add_u64(vtc_lo, vtc_hi, vlo0, vhi0, vtc_sign);
        if (n == 2u) vtc128_add_u64(vtc_lo, vtc_hi, vlo1, vhi1, vtc_sign);
        i += n;
    }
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
        if (out_prng_lo || out_prng_hi || out_tag32_odd) {
            ssse3_sip_item_pass(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd);
        }
        if (out_whitened_x0) {
            ssse3_sip_whiten_pass(ctx, ptr, count, out_whitened_x0);
        }
        if (want_vtc) {
            ssse3_sip_vtc_pass(ctx, ptr, count, vtc_lo, vtc_hi, vtc_sign);
            *io_vtc_lo = vtc_lo;
            *io_vtc_hi = vtc_hi;
        }
        return;
    } else {
        const bool want_item = (out_prng_lo != nullptr || out_prng_hi != nullptr || out_tag32_odd != nullptr);
        for (size_t i = 0; i < count; ++i) {
            const uint8_t* p = ptr + i * kb;
            uint64_t m0_lo = 0ULL, m0_hi = 0ULL;
            if (kb == 4u) { m0_lo = static_cast<uint64_t>(load_le32(p)); }
            else if (kb == 8u) { m0_lo = load_le64(p); }
            else { m0_lo = load_le64(p); m0_hi = load_le64(p + 8u); }

            if (want_item) {
                uint64_t h_lo = 0ULL, h_hi = 0ULL;
                aes128_mmo_ssse3_u64(ctx->aes_rk1, m0_lo, m0_hi, h_lo, h_hi);
                if (kb == 32u) {
                    uint64_t h1_lo = 0ULL, h1_hi = 0ULL;
                    aes128_mmo_ssse3_u64(ctx->aes_rk2, h_lo ^ load_le64(p + 16u), h_hi ^ load_le64(p + 24u), h1_lo, h1_hi);
                    h_lo ^= h1_lo;
                    h_hi ^= h1_hi;
                }
                if (out_prng_lo) out_prng_lo[i] = h_lo;
                if (out_prng_hi) out_prng_hi[i] = h_hi | 1ULL;
                if (out_tag32_odd) out_tag32_odd[i] = static_cast<uint32_t>(h_hi >> 32) | 1u;
            }
            if (out_whitened_x0) {
                if (kb == 4u) out_whitened_x0[i] = m0_lo;
                else if (kb == 8u) out_whitened_x0[i] = m0_lo;
                else if (kb == 16u) {
                    uint64_t w_lo = 0ULL, w_hi = 0ULL;
                    aes128_mmo_ssse3_u64(ctx->aes_rk_vtc, load_le64(p + 8u), kFeistelPadConst, w_lo, w_hi);
                    out_whitened_x0[i] = m0_lo ^ w_lo;
                } else {
                    uint64_t w0_lo = 0ULL, w0_hi = 0ULL, w1_lo = 0ULL, w1_hi = 0ULL;
                    aes128_mmo_ssse3_u64(ctx->aes_rk_vtc, load_le64(p + 8u), load_le64(p + 16u), w0_lo, w0_hi);
                    aes128_mmo_ssse3_u64(ctx->aes_rk_vtc, w0_lo ^ load_le64(p + 24u), w0_hi ^ kFeistelPadConst, w1_lo, w1_hi);
                    out_whitened_x0[i] = m0_lo ^ w1_lo;
                }
            }
            if (want_vtc) {
                uint64_t v_lo = 0ULL, v_hi = 0ULL;
                aes128_mmo_ssse3_u64(ctx->aes_rk_vtc, m0_lo, m0_hi, v_lo, v_hi);
                if (kb == 32u) {
                    aes128_mmo_ssse3_u64(ctx->aes_rk_vtc,
                        v_lo ^ load_le64(p + 16u) ^ kVtcChainXorLo,
                        v_hi ^ load_le64(p + 24u) ^ kVtcChainXorHi,
                        v_lo, v_hi);
                }
                vtc128_add_u64(vtc_lo, vtc_hi, v_lo, v_hi, vtc_sign);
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

OCELOT_NOINLINE static void tu_gf64_inv4_half(
    const uint64_t a1_in[4], uint64_t out[4]) noexcept {
    const __m128i vlut   = gf64_vlut_128();
    const __m128i sq_tbl = gf64_sq_tbl_128();
    auto ld = [&](const uint64_t* p) { return _mm_loadu_si128(reinterpret_cast<const __m128i*>(p)); };
    auto st = [&](uint64_t* p, __m128i v) { _mm_storeu_si128(reinterpret_cast<__m128i*>(p), v); };
    auto step2 = [&](__m128i& x0, __m128i& x1,
                     __m128i y0, __m128i y1, unsigned nsq) noexcept {
        __m128i t0 = x0, t1 = x1;
        for (unsigned r = 0; r < nsq; ++r) {
            t0 = gf64_sqr_128(t0, sq_tbl, vlut);
            t1 = gf64_sqr_128(t1, sq_tbl, vlut);
        }
        x0 = gf64_mul_128(t0, y0, vlut);
        x1 = gf64_mul_128(t1, y1, vlut);
    };
    const __m128i a0 = ld(a1_in + 0u), a1 = ld(a1_in + 2u);
    __m128i c0 = a0, c1 = a1;
    step2(c0, c1, a0, a1, 1u);
    step2(c0, c1, a0, a1, 1u);
    step2(c0, c1, c0, c1, 3u);
    step2(c0, c1, a0, a1, 1u);
    const __m128i s0 = c0, s1 = c1;
    step2(c0, c1, s0, s1, 7u);
    step2(c0, c1, c0, c1, 14u);
    step2(c0, c1, c0, c1, 28u);
    step2(c0, c1, s0, s1, 7u);
    st(out + 0u, gf64_sqr_128(c0, sq_tbl, vlut));
    st(out + 2u, gf64_sqr_128(c1, sq_tbl, vlut));
}

OCELOT_NOINLINE static void tu_gf64_inv8_batch(
    const uint64_t a1_in[8], uint64_t out[8]) noexcept {
    tu_gf64_inv4_half(a1_in + 0u, out + 0u);
    tu_gf64_inv4_half(a1_in + 4u, out + 4u);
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
    const uint64_t* x, uint64_t* out_x3, size_t count) noexcept {
    const __m128i vlut   = gf64_vlut_128();
    const __m128i sq_tbl = gf64_sq_tbl_128();
    size_t i = 0;
    for (; i + 2u <= count; i += 2u) {
        const __m128i vx = _mm_loadu_si128(reinterpret_cast<const __m128i*>(x + i));
        const __m128i x3 = gf64_mul_128(gf64_sqr_128(vx, sq_tbl, vlut), vx, vlut);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_x3 + i), x3);
    }
    for (; i < count; ++i) {
        const uint64_t xi = x[i];
        out_x3[i] = gf64_mul_1x(gf64_mul_1x(xi, xi, vlut), xi, vlut);
    }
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
    if (cell_stride_bytes == 32u || cell_stride_bytes == 48u || cell_stride_bytes == 80u) {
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
    const uint64_t* x, uint64_t* out_x3, size_t n) noexcept {
    ssse3_gf64_cube_batch(x, out_x3, n);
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



static inline void tu_v2_gf64_mul_batch(const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept { ssse3_gf64_mul_batch(a, b, out, n); }
#define OCELOT_SYNC_ISA_SSSE3_PCLMUL 1
#include "ocelot_sync_generic_impl.hpp"
#undef OCELOT_SYNC_ISA_SSSE3_PCLMUL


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
static_assert(ocelot_kernel_table_complete(kSsse3Kernels), "kSsse3Kernels must populate all 19 kernel slots");

} // namespace ssse3_impl
} // namespace

const OcelotKernelTable* ocelot_get_kernels_ssse3() noexcept {
    return &ssse3_impl::kSsse3Kernels;
}

} // namespace ocelot

#if defined(__GNUC__) && !defined(__clang__) && (__GNUC__ <= 12)
#pragma GCC diagnostic pop
#endif

#if defined(__clang__)
#  pragma clang attribute pop
#endif
#endif /* defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86) */
