/*
 * Ocelot AVX-512 + VPCLMULQDQ + GFNI + VAES Kernel TU (`OCELOT_ISA_AVX512_GFNI_VAES`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Scoped flags: -mavx512f -mavx512bw -mavx512vl -mavx512dq -mpclmul -mvpclmulqdq
 *               -maes -mvaes -mgfni -mbmi -mbmi2 -mlzcnt -mpopcnt
 * Zero GF(2^8) GFNI ops (pure-binary vgf2p8affineqb only), zero %zmm hot-loop spills,
 * zero dynamic stack realignment, zero heap allocations, zero .init_array constructors.
 */

#include "../internal/ocelot_kernels.hpp"
#if defined(__x86_64__) || defined(_M_X64)
#include "../internal/ocelot_q24_tables.hpp"
#include "../internal/ocelot_sync_tables.hpp"
/* Stock GCC <= 12 <avx512fintrin.h>/<emmintrin.h> defines _mm512_undefined_epi32()
 * via self-init `__m512i __Y = __Y;` inside _mm512_rol_epi64 / _mm512_castsi512_si128.
 * Push/pop strictly around <immintrin.h> so 100% of application code remains warning-enforced on GCC <= 12 too (R4-P2-01). */
#if defined(__GNUC__) && !defined(__clang__) && (__GNUC__ < 13)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wuninitialized"
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif
#include <immintrin.h>
#if defined(__GNUC__) && !defined(__clang__) && (__GNUC__ < 13)
#pragma GCC diagnostic pop
#endif
#include <string.h>

#if defined(__clang__)
#  pragma clang attribute push(__attribute__((target("avx512f,avx512bw,avx512vl,avx512dq,pclmul,vpclmulqdq,aes,vaes,gfni,bmi,bmi2,lzcnt,popcnt"))), apply_to=function)
#endif

#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_ALWAYS_INLINE __attribute__((always_inline)) inline
#else
#  define OCELOT_ALWAYS_INLINE inline
#endif

#if defined(__clang__)
#  define OCELOT_NO_AUTOVEC _Pragma("clang loop vectorize(disable) interleave(disable)")
#elif defined(__GNUC__)
#  define OCELOT_NO_AUTOVEC _Pragma("GCC ivdep")
#else
#  define OCELOT_NO_AUTOVEC
#endif

namespace ocelot {
namespace {
namespace avx512_gfni_impl {

static OCELOT_ALWAYS_INLINE uint32_t load_le32(const uint8_t* p) noexcept {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static OCELOT_ALWAYS_INLINE uint64_t load_le64(const uint8_t* p) noexcept {
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}

static OCELOT_ALWAYS_INLINE void vtc128_add_u64(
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

static OCELOT_ALWAYS_INLINE uint64_t hxor_zmm_u64(__m512i v) noexcept {
    const __m256i x256 = _mm256_xor_si256(
        _mm512_castsi512_si256(v),
        _mm512_extracti64x4_epi64(v, 1));
    const __m128i x128 = _mm_xor_si128(
        _mm256_castsi256_si128(x256),
        _mm256_extracti128_si256(x256, 1));
    const __m128i hi = _mm_srli_si128(x128, 8);
    return static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_xor_si128(x128, hi)));
}

/* ==========================================================================
 * 1. GF(2^64) (0x1B = T^64 + T^4 + T^3 + T + 1): 8-Lane 2-VPCLMULQDQ
 * ========================================================================== */

static OCELOT_ALWAYS_INLINE __m512i gf64_vlut_512() noexcept {
    return _mm512_broadcast_i32x4(_mm_setr_epi8(
        0x00, 0x1B, 0x2D, 0x36, 0x5A, 0x41, 0x77, 0x6C,
        0, 0, 0, 0, 0, 0, 0, 0));
}

static OCELOT_ALWAYS_INLINE __m512i gf64_mul_512(__m512i va, __m512i vb, __m512i vlut) noexcept {
    const __m512i p0   = _mm512_clmulepi64_epi128(va, vb, 0x00);
    const __m512i p1   = _mm512_clmulepi64_epi128(va, vb, 0x11);
    const __m512i L    = _mm512_unpacklo_epi64(p0, p1);
    const __m512i H    = _mm512_unpackhi_epi64(p0, p1);
    const __m512i q    = _mm512_xor_si512(H, _mm512_slli_epi64(H, 1));
    const __m512i corr = _mm512_shuffle_epi8(vlut, _mm512_srli_epi64(H, 60));
    const __m512i lc   = _mm512_xor_si512(L, corr);
    return _mm512_ternarylogic_epi64(lc, q, _mm512_slli_epi64(q, 3), 0x96);
}

static OCELOT_ALWAYS_INLINE __m512i gf64_sqr_512(__m512i va, __m512i vlut) noexcept {
    return gf64_mul_512(va, va, vlut);
}

/* ==========================================================================
 * 2. 10-Round FIPS-197 AES-128-MMO: 16-Way ZMM VAES + 4-Way ZMM + 1-Way XMM
 * ========================================================================== */

static OCELOT_ALWAYS_INLINE __m128i aes128_mmo_1x(const uint8_t rk[11][16], __m128i m) noexcept {
    __m128i s = _mm_xor_si128(m, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[0])));
    s = _mm_aesenc_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[1])));
    s = _mm_aesenc_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[2])));
    s = _mm_aesenc_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[3])));
    s = _mm_aesenc_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[4])));
    s = _mm_aesenc_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[5])));
    s = _mm_aesenc_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[6])));
    s = _mm_aesenc_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[7])));
    s = _mm_aesenc_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[8])));
    s = _mm_aesenc_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[9])));
    s = _mm_aesenclast_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[10])));
    return _mm_xor_si128(s, m);
}

static OCELOT_ALWAYS_INLINE __m512i aes128_mmo_4x(const uint8_t rk[11][16], __m512i m) noexcept {
    auto bcast = [&](unsigned r) noexcept -> __m512i {
        return _mm512_broadcast_i32x4(_mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[r])));
    };
    __m512i s = _mm512_xor_si512(m, bcast(0));
    s = _mm512_aesenc_epi128(s, bcast(1));
    s = _mm512_aesenc_epi128(s, bcast(2));
    s = _mm512_aesenc_epi128(s, bcast(3));
    s = _mm512_aesenc_epi128(s, bcast(4));
    s = _mm512_aesenc_epi128(s, bcast(5));
    s = _mm512_aesenc_epi128(s, bcast(6));
    s = _mm512_aesenc_epi128(s, bcast(7));
    s = _mm512_aesenc_epi128(s, bcast(8));
    s = _mm512_aesenc_epi128(s, bcast(9));
    s = _mm512_aesenclast_epi128(s, bcast(10));
    return _mm512_xor_si512(s, m);
}

static OCELOT_ALWAYS_INLINE void aes128_mmo_16x(
    const uint8_t rk[11][16],
    __m512i m0, __m512i m1, __m512i m2, __m512i m3,
    __m512i& o0, __m512i& o1, __m512i& o2, __m512i& o3) noexcept {
    auto bcast = [&](unsigned r) noexcept -> __m512i {
        return _mm512_broadcast_i32x4(_mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[r])));
    };
    __m512i k = bcast(0);
    __m512i s0 = _mm512_xor_si512(m0, k);
    __m512i s1 = _mm512_xor_si512(m1, k);
    __m512i s2 = _mm512_xor_si512(m2, k);
    __m512i s3 = _mm512_xor_si512(m3, k);
    for (unsigned r = 1; r <= 9; ++r) {
        k = bcast(r);
        s0 = _mm512_aesenc_epi128(s0, k);
        s1 = _mm512_aesenc_epi128(s1, k);
        s2 = _mm512_aesenc_epi128(s2, k);
        s3 = _mm512_aesenc_epi128(s3, k);
    }
    k = bcast(10);
    o0 = _mm512_xor_si512(_mm512_aesenclast_epi128(s0, k), m0);
    o1 = _mm512_xor_si512(_mm512_aesenclast_epi128(s1, k), m1);
    o2 = _mm512_xor_si512(_mm512_aesenclast_epi128(s2, k), m2);
    o3 = _mm512_xor_si512(_mm512_aesenclast_epi128(s3, k), m3);
}

/* ==========================================================================
 * 3. 8-Stream ZMM SipHash-2-4-128 & SipHash-2-4-64 (0 ZMM stack spills!)
 * ========================================================================== */

static OCELOT_ALWAYS_INLINE void sipround_zmm(__m512i& v0, __m512i& v1, __m512i& v2, __m512i& v3) noexcept {
    v0 = _mm512_add_epi64(v0, v1);
    v1 = _mm512_rol_epi64(v1, 13);
    v1 = _mm512_xor_si512(v1, v0);
    v0 = _mm512_rol_epi64(v0, 32);
    v2 = _mm512_add_epi64(v2, v3);
    v3 = _mm512_rol_epi64(v3, 16);
    v3 = _mm512_xor_si512(v3, v2);
    v0 = _mm512_add_epi64(v0, v3);
    v3 = _mm512_rol_epi64(v3, 21);
    v3 = _mm512_xor_si512(v3, v0);
    v2 = _mm512_add_epi64(v2, v1);
    v1 = _mm512_rol_epi64(v1, 17);
    v1 = _mm512_xor_si512(v1, v2);
    v2 = _mm512_rol_epi64(v2, 32);
}

static OCELOT_ALWAYS_INLINE void siphash24_128_zmm_tail(
    uint64_t k0, uint64_t k1, __m512i b, __m512i& out_lo, __m512i& out_hi) noexcept {
    __m512i v0 = _mm512_set1_epi64(static_cast<long long>(0x736f6d6570736575ULL ^ k0));
    __m512i v1 = _mm512_set1_epi64(static_cast<long long>(0x646f72616e646f6dULL ^ k1 ^ 0xEEULL));
    __m512i v2 = _mm512_set1_epi64(static_cast<long long>(0x6c7967656e657261ULL ^ k0));
    __m512i v3 = _mm512_set1_epi64(static_cast<long long>(0x7465646279746573ULL ^ k1));
    v3 = _mm512_xor_si512(v3, b);
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    v0 = _mm512_xor_si512(v0, b);
    v2 = _mm512_xor_si512(v2, _mm512_set1_epi64(0xEELL));
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    out_lo = _mm512_xor_si512(_mm512_xor_si512(v0, v1), _mm512_xor_si512(v2, v3));
    v1 = _mm512_xor_si512(v1, _mm512_set1_epi64(0xDDLL));
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    out_hi = _mm512_xor_si512(_mm512_xor_si512(v0, v1), _mm512_xor_si512(v2, v3));
}

static OCELOT_ALWAYS_INLINE void siphash24_128_zmm_1w(
    uint64_t k0, uint64_t k1, __m512i w0, uint64_t tail_word, __m512i& out_lo, __m512i& out_hi) noexcept {
    __m512i v0 = _mm512_set1_epi64(static_cast<long long>(0x736f6d6570736575ULL ^ k0));
    __m512i v1 = _mm512_set1_epi64(static_cast<long long>(0x646f72616e646f6dULL ^ k1 ^ 0xEEULL));
    __m512i v2 = _mm512_set1_epi64(static_cast<long long>(0x6c7967656e657261ULL ^ k0));
    __m512i v3 = _mm512_set1_epi64(static_cast<long long>(0x7465646279746573ULL ^ k1));
    const __m512i tb = _mm512_set1_epi64(static_cast<long long>(tail_word));
    v3 = _mm512_xor_si512(v3, w0);
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    v0 = _mm512_xor_si512(v0, w0);
    v3 = _mm512_xor_si512(v3, tb);
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    v0 = _mm512_xor_si512(v0, tb);
    v2 = _mm512_xor_si512(v2, _mm512_set1_epi64(0xEELL));
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    out_lo = _mm512_xor_si512(_mm512_xor_si512(v0, v1), _mm512_xor_si512(v2, v3));
    v1 = _mm512_xor_si512(v1, _mm512_set1_epi64(0xDDLL));
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    out_hi = _mm512_xor_si512(_mm512_xor_si512(v0, v1), _mm512_xor_si512(v2, v3));
}

static OCELOT_ALWAYS_INLINE void sip_absorb_zmm(
    __m512i& v0, __m512i& v1, __m512i& v2, __m512i& v3, __m512i m) noexcept {
    v3 = _mm512_xor_si512(v3, m);
    sipround_zmm(v0, v1, v2, v3);
    sipround_zmm(v0, v1, v2, v3);
    v0 = _mm512_xor_si512(v0, m);
}

static OCELOT_ALWAYS_INLINE void siphash24_128_zmm_2w(
    uint64_t k0, uint64_t k1, __m512i w0, __m512i w1, uint64_t tail_word, __m512i& out_lo, __m512i& out_hi) noexcept {
    __m512i v0 = _mm512_set1_epi64(static_cast<long long>(0x736f6d6570736575ULL ^ k0));
    __m512i v1 = _mm512_set1_epi64(static_cast<long long>(0x646f72616e646f6dULL ^ k1 ^ 0xEEULL));
    __m512i v2 = _mm512_set1_epi64(static_cast<long long>(0x6c7967656e657261ULL ^ k0));
    __m512i v3 = _mm512_set1_epi64(static_cast<long long>(0x7465646279746573ULL ^ k1));
    const __m512i tb = _mm512_set1_epi64(static_cast<long long>(tail_word));
    sip_absorb_zmm(v0, v1, v2, v3, w0);
    sip_absorb_zmm(v0, v1, v2, v3, w1);
    sip_absorb_zmm(v0, v1, v2, v3, tb);
    v2 = _mm512_xor_si512(v2, _mm512_set1_epi64(0xEELL));
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    out_lo = _mm512_xor_si512(_mm512_xor_si512(v0, v1), _mm512_xor_si512(v2, v3));
    v1 = _mm512_xor_si512(v1, _mm512_set1_epi64(0xDDLL));
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    out_hi = _mm512_xor_si512(_mm512_xor_si512(v0, v1), _mm512_xor_si512(v2, v3));
}

static OCELOT_ALWAYS_INLINE void siphash24_128_zmm_4w(
    uint64_t k0, uint64_t k1, __m512i w0, __m512i w1, __m512i w2, __m512i w3, uint64_t tail_word,
    __m512i& out_lo, __m512i& out_hi) noexcept {
    __m512i v0 = _mm512_set1_epi64(static_cast<long long>(0x736f6d6570736575ULL ^ k0));
    __m512i v1 = _mm512_set1_epi64(static_cast<long long>(0x646f72616e646f6dULL ^ k1 ^ 0xEEULL));
    __m512i v2 = _mm512_set1_epi64(static_cast<long long>(0x6c7967656e657261ULL ^ k0));
    __m512i v3 = _mm512_set1_epi64(static_cast<long long>(0x7465646279746573ULL ^ k1));
    const __m512i tb = _mm512_set1_epi64(static_cast<long long>(tail_word));
    sip_absorb_zmm(v0, v1, v2, v3, w0);
    sip_absorb_zmm(v0, v1, v2, v3, w1);
    sip_absorb_zmm(v0, v1, v2, v3, w2);
    sip_absorb_zmm(v0, v1, v2, v3, w3);
    sip_absorb_zmm(v0, v1, v2, v3, tb);
    v2 = _mm512_xor_si512(v2, _mm512_set1_epi64(0xEELL));
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    out_lo = _mm512_xor_si512(_mm512_xor_si512(v0, v1), _mm512_xor_si512(v2, v3));
    v1 = _mm512_xor_si512(v1, _mm512_set1_epi64(0xDDLL));
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    out_hi = _mm512_xor_si512(_mm512_xor_si512(v0, v1), _mm512_xor_si512(v2, v3));
}

static OCELOT_ALWAYS_INLINE __m512i siphash24_64_zmm_1w(
    uint64_t k0, uint64_t k1, __m512i w0, uint64_t tail_word) noexcept {
    __m512i v0 = _mm512_set1_epi64(static_cast<long long>(0x736f6d6570736575ULL ^ k0));
    __m512i v1 = _mm512_set1_epi64(static_cast<long long>(0x646f72616e646f6dULL ^ k1));
    __m512i v2 = _mm512_set1_epi64(static_cast<long long>(0x6c7967656e657261ULL ^ k0));
    __m512i v3 = _mm512_set1_epi64(static_cast<long long>(0x7465646279746573ULL ^ k1));
    const __m512i tb = _mm512_set1_epi64(static_cast<long long>(tail_word));
    sip_absorb_zmm(v0, v1, v2, v3, w0);
    sip_absorb_zmm(v0, v1, v2, v3, tb);
    v2 = _mm512_xor_si512(v2, _mm512_set1_epi64(0xFFLL));
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    return _mm512_xor_si512(_mm512_xor_si512(v0, v1), _mm512_xor_si512(v2, v3));
}

static OCELOT_ALWAYS_INLINE __m512i siphash24_64_zmm_3w(
    uint64_t k0, uint64_t k1, __m512i w0, __m512i w1, __m512i w2, uint64_t tail_word) noexcept {
    __m512i v0 = _mm512_set1_epi64(static_cast<long long>(0x736f6d6570736575ULL ^ k0));
    __m512i v1 = _mm512_set1_epi64(static_cast<long long>(0x646f72616e646f6dULL ^ k1));
    __m512i v2 = _mm512_set1_epi64(static_cast<long long>(0x6c7967656e657261ULL ^ k0));
    __m512i v3 = _mm512_set1_epi64(static_cast<long long>(0x7465646279746573ULL ^ k1));
    const __m512i tb = _mm512_set1_epi64(static_cast<long long>(tail_word));
    sip_absorb_zmm(v0, v1, v2, v3, w0);
    sip_absorb_zmm(v0, v1, v2, v3, w1);
    sip_absorb_zmm(v0, v1, v2, v3, w2);
    sip_absorb_zmm(v0, v1, v2, v3, tb);
    v2 = _mm512_xor_si512(v2, _mm512_set1_epi64(0xFFLL));
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    sipround_zmm(v0, v1, v2, v3); sipround_zmm(v0, v1, v2, v3);
    return _mm512_xor_si512(_mm512_xor_si512(v0, v1), _mm512_xor_si512(v2, v3));
}

static OCELOT_ALWAYS_INLINE void deinterleave_8x128_to_lohi(
    __m512i a, __m512i b, __m512i& lo8, __m512i& hi8) noexcept {
    const __m512i idx_lo = _mm512_setr_epi64(0, 2, 4, 6, 8, 10, 12, 14);
    const __m512i idx_hi = _mm512_setr_epi64(1, 3, 5, 7, 9, 11, 13, 15);
    lo8 = _mm512_permutex2var_epi64(a, idx_lo, b);
    hi8 = _mm512_permutex2var_epi64(a, idx_hi, b);
}

static OCELOT_ALWAYS_INLINE void emit_8_prf_outputs(
    size_t i, __mmask8 mask,
    __m512i h_lo, __m512i h_hi, __m512i wx0,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi,
    uint32_t* out_tag32_odd, uint64_t* out_whitened_x0) noexcept {
    if (out_prng_lo) _mm512_mask_storeu_epi64(out_prng_lo + i, mask, h_lo);
    if (out_prng_hi) _mm512_mask_storeu_epi64(out_prng_hi + i, mask, _mm512_or_si512(h_hi, _mm512_set1_epi64(1)));
    if (out_tag32_odd) {
        const __m512i t = _mm512_or_si512(_mm512_srli_epi64(h_hi, 32), _mm512_set1_epi64(1));
        _mm256_mask_storeu_epi32(out_tag32_odd + i, mask, _mm512_cvtepi64_epi32(t));
    }
    if (out_whitened_x0) _mm512_mask_storeu_epi64(out_whitened_x0 + i, mask, wx0);
}

/* Pure in-register ZMM -> GPR VTC accumulation (ZERO stack array, ZERO %zmm spill!) */
static OCELOT_ALWAYS_INLINE void vtc_accum_8_zmm(
    uint64_t& vtc_lo, uint64_t& vtc_hi,
    __m512i v_lo, __m512i v_hi, size_t n, int32_t sign) noexcept {
    auto acc_pair = [&](__m128i lo2, __m128i hi2, size_t rem) noexcept {
        if (rem >= 1u) {
            vtc128_add_u64(vtc_lo, vtc_hi,
                           static_cast<uint64_t>(_mm_cvtsi128_si64(lo2)),
                           static_cast<uint64_t>(_mm_cvtsi128_si64(hi2)), sign);
        }
        if (rem >= 2u) {
            vtc128_add_u64(vtc_lo, vtc_hi,
                           static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(lo2, 8))),
                           static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(hi2, 8))), sign);
        }
    };
    acc_pair(_mm512_castsi512_si128(v_lo), _mm512_castsi512_si128(v_hi), n);
    if (n > 2u) acc_pair(_mm512_extracti64x2_epi64(v_lo, 1), _mm512_extracti64x2_epi64(v_hi, 1), n - 2u);
    if (n > 4u) acc_pair(_mm512_extracti64x2_epi64(v_lo, 2), _mm512_extracti64x2_epi64(v_hi, 2), n - 4u);
    if (n > 6u) acc_pair(_mm512_extracti64x2_epi64(v_lo, 3), _mm512_extracti64x2_epi64(v_hi, 3), n - 6u);
}

static OCELOT_ALWAYS_INLINE void vtc_accum_4x128_zmm(
    uint64_t& vtc_lo, uint64_t& vtc_hi, __m512i vblk, int32_t sign) noexcept {
    auto acc_x = [&](__m128i x) noexcept {
        vtc128_add_u64(vtc_lo, vtc_hi,
                       static_cast<uint64_t>(_mm_cvtsi128_si64(x)),
                       static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(x, 8))), sign);
    };
    acc_x(_mm512_castsi512_si128(vblk));
    acc_x(_mm512_extracti64x2_epi64(vblk, 1));
    acc_x(_mm512_extracti64x2_epi64(vblk, 2));
    acc_x(_mm512_extracti64x2_epi64(vblk, 3));
}

static OCELOT_ALWAYS_INLINE __m512i load_4_m0_blocks(const uint8_t* ptr, uint32_t kb) noexcept {
    if (kb == 16u) return _mm512_loadu_si512(ptr);
    const __m512i z = _mm512_setzero_si512();
    const __m512i idx = _mm512_setr_epi64(0, 8, 1, 9, 2, 10, 3, 11);
    if (kb == 8u) {
        const __m256i k4 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ptr));
        return _mm512_permutex2var_epi64(_mm512_zextsi256_si512(k4), idx, z);
    }
    const __m256i k4_64 = _mm256_cvtepu32_epi64(_mm_loadu_si128(reinterpret_cast<const __m128i*>(ptr)));
    return _mm512_permutex2var_epi64(_mm512_zextsi256_si512(k4_64), idx, z);
}

OCELOT_NOINLINE void prf_siphash_kb4(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi,
    uint32_t* out_tag32_odd, uint64_t* out_whitened_x0,
    uint64_t* io_vtc_lo, uint64_t* io_vtc_hi, int32_t vtc_sign) noexcept {
    const bool want_vtc = (io_vtc_lo != nullptr && io_vtc_hi != nullptr);
    uint64_t vtc_lo = want_vtc ? *io_vtc_lo : 0ULL;
    uint64_t vtc_hi = want_vtc ? *io_vtc_hi : 0ULL;
    const __m512i len4 = _mm512_set1_epi64(static_cast<long long>(4ULL << 56));
    for (size_t i = 0; i < count; i += 8u) {
        const size_t n = (count - i >= 8u) ? 8u : (count - i);
        const __mmask8 mask = static_cast<__mmask8>((1u << n) - 1u);
        const __m512i k8 = _mm512_cvtepu32_epi64(_mm256_maskz_loadu_epi32(mask, ptr + i * 4u));
        const __m512i b  = _mm512_or_si512(k8, len4);
        __m512i h_lo, h_hi, v_lo, v_hi;
        siphash24_128_zmm_tail(ctx->sip_item_k0, ctx->sip_item_k1, b, h_lo, h_hi);
        emit_8_prf_outputs(i, mask, h_lo, h_hi, k8, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0);
        if (want_vtc) {
            siphash24_128_zmm_tail(ctx->sip_vtc_k0, ctx->sip_vtc_k1, b, v_lo, v_hi);
            vtc_accum_8_zmm(vtc_lo, vtc_hi, v_lo, v_hi, n, vtc_sign);
        }
    }
    if (want_vtc) { *io_vtc_lo = vtc_lo; *io_vtc_hi = vtc_hi; }
}

OCELOT_NOINLINE void prf_siphash_kb8(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi,
    uint32_t* out_tag32_odd, uint64_t* out_whitened_x0,
    uint64_t* io_vtc_lo, uint64_t* io_vtc_hi, int32_t vtc_sign) noexcept {
    const bool want_vtc = (io_vtc_lo != nullptr && io_vtc_hi != nullptr);
    uint64_t vtc_lo = want_vtc ? *io_vtc_lo : 0ULL;
    uint64_t vtc_hi = want_vtc ? *io_vtc_hi : 0ULL;
    for (size_t i = 0; i < count; i += 8u) {
        const size_t n = (count - i >= 8u) ? 8u : (count - i);
        const __mmask8 mask = static_cast<__mmask8>((1u << n) - 1u);
        const __m512i w0 = _mm512_maskz_loadu_epi64(mask, ptr + i * 8u);
        __m512i h_lo, h_hi, v_lo, v_hi;
        siphash24_128_zmm_1w(ctx->sip_item_k0, ctx->sip_item_k1, w0, 8ULL << 56, h_lo, h_hi);
        emit_8_prf_outputs(i, mask, h_lo, h_hi, w0, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0);
        if (want_vtc) {
            siphash24_128_zmm_1w(ctx->sip_vtc_k0, ctx->sip_vtc_k1, w0, 8ULL << 56, v_lo, v_hi);
            vtc_accum_8_zmm(vtc_lo, vtc_hi, v_lo, v_hi, n, vtc_sign);
        }
    }
    if (want_vtc) { *io_vtc_lo = vtc_lo; *io_vtc_hi = vtc_hi; }
}

OCELOT_NOINLINE void prf_siphash_kb16(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi,
    uint32_t* out_tag32_odd, uint64_t* out_whitened_x0,
    uint64_t* io_vtc_lo, uint64_t* io_vtc_hi, int32_t vtc_sign) noexcept {
    const bool want_vtc = (io_vtc_lo != nullptr && io_vtc_hi != nullptr);
    uint64_t vtc_lo = want_vtc ? *io_vtc_lo : 0ULL;
    uint64_t vtc_hi = want_vtc ? *io_vtc_hi : 0ULL;
    for (size_t i = 0; i < count; i += 8u) {
        const size_t n = (count - i >= 8u) ? 8u : (count - i);
        const __mmask8 mask = static_cast<__mmask8>((1u << n) - 1u);
        const uint32_t m0 = (n >= 4u) ? 0xFFu : ((1u << (2u * n)) - 1u);
        const uint32_t m1 = (n > 4u)  ? ((1u << (2u * (n - 4u))) - 1u) : 0u;
        __m512i w0, w1, h_lo, h_hi, v_lo, v_hi, wx0 = _mm512_setzero_si512();
        deinterleave_8x128_to_lohi(
            _mm512_maskz_loadu_epi64(static_cast<__mmask8>(m0), ptr + i * 16u),
            _mm512_maskz_loadu_epi64(static_cast<__mmask8>(m1), ptr + i * 16u + 64u), w0, w1);
        siphash24_128_zmm_2w(ctx->sip_item_k0, ctx->sip_item_k1, w0, w1, 16ULL << 56, h_lo, h_hi);
        if (out_whitened_x0) {
            wx0 = _mm512_xor_si512(w0, siphash24_64_zmm_1w(ctx->sip_mix_k0, ctx->sip_mix_k1, w1, 8ULL << 56));
        }
        emit_8_prf_outputs(i, mask, h_lo, h_hi, wx0, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0);
        if (want_vtc) {
            siphash24_128_zmm_2w(ctx->sip_vtc_k0, ctx->sip_vtc_k1, w0, w1, 16ULL << 56, v_lo, v_hi);
            vtc_accum_8_zmm(vtc_lo, vtc_hi, v_lo, v_hi, n, vtc_sign);
        }
    }
    if (want_vtc) { *io_vtc_lo = vtc_lo; *io_vtc_hi = vtc_hi; }
}

OCELOT_NOINLINE void prf_siphash_kb32_item(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi, uint32_t* out_tag32_odd) noexcept {
    const __m512i gidx = _mm512_setr_epi64(0, 4, 8, 12, 16, 20, 24, 28);
    for (size_t i = 0; i < count; i += 8u) {
        const size_t n = (count - i >= 8u) ? 8u : (count - i);
        const __mmask8 mask = static_cast<__mmask8>((1u << n) - 1u);
        const uint8_t* base = ptr + i * 32u;
        const __m512i w0 = _mm512_mask_i64gather_epi64(_mm512_setzero_si512(), mask, gidx, base + 0,  8);
        const __m512i w1 = _mm512_mask_i64gather_epi64(_mm512_setzero_si512(), mask, gidx, base + 8,  8);
        const __m512i w2 = _mm512_mask_i64gather_epi64(_mm512_setzero_si512(), mask, gidx, base + 16, 8);
        const __m512i w3 = _mm512_mask_i64gather_epi64(_mm512_setzero_si512(), mask, gidx, base + 24, 8);
        __m512i h_lo, h_hi;
        siphash24_128_zmm_4w(ctx->sip_item_k0, ctx->sip_item_k1, w0, w1, w2, w3, 32ULL << 56, h_lo, h_hi);
        emit_8_prf_outputs(i, mask, h_lo, h_hi, _mm512_setzero_si512(), out_prng_lo, out_prng_hi, out_tag32_odd, nullptr);
    }
}

OCELOT_NOINLINE void prf_siphash_kb32_whiten(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count, uint64_t* out_whitened_x0) noexcept {
    const __m512i gidx = _mm512_setr_epi64(0, 4, 8, 12, 16, 20, 24, 28);
    for (size_t i = 0; i < count; i += 8u) {
        const size_t n = (count - i >= 8u) ? 8u : (count - i);
        const __mmask8 mask = static_cast<__mmask8>((1u << n) - 1u);
        const uint8_t* base = ptr + i * 32u;
        const __m512i w0 = _mm512_mask_i64gather_epi64(_mm512_setzero_si512(), mask, gidx, base + 0,  8);
        const __m512i w1 = _mm512_mask_i64gather_epi64(_mm512_setzero_si512(), mask, gidx, base + 8,  8);
        const __m512i w2 = _mm512_mask_i64gather_epi64(_mm512_setzero_si512(), mask, gidx, base + 16, 8);
        const __m512i w3 = _mm512_mask_i64gather_epi64(_mm512_setzero_si512(), mask, gidx, base + 24, 8);
        const __m512i wx0 = _mm512_xor_si512(w0, siphash24_64_zmm_3w(ctx->sip_mix_k0, ctx->sip_mix_k1, w1, w2, w3, 24ULL << 56));
        _mm512_mask_storeu_epi64(out_whitened_x0 + i, mask, wx0);
    }
}

OCELOT_NOINLINE void prf_siphash_kb32_vtc(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t& vtc_lo, uint64_t& vtc_hi, int32_t vtc_sign) noexcept {
    const __m512i gidx = _mm512_setr_epi64(0, 4, 8, 12, 16, 20, 24, 28);
    for (size_t i = 0; i < count; i += 8u) {
        const size_t n = (count - i >= 8u) ? 8u : (count - i);
        const __mmask8 mask = static_cast<__mmask8>((1u << n) - 1u);
        const uint8_t* base = ptr + i * 32u;
        const __m512i w0 = _mm512_mask_i64gather_epi64(_mm512_setzero_si512(), mask, gidx, base + 0,  8);
        const __m512i w1 = _mm512_mask_i64gather_epi64(_mm512_setzero_si512(), mask, gidx, base + 8,  8);
        const __m512i w2 = _mm512_mask_i64gather_epi64(_mm512_setzero_si512(), mask, gidx, base + 16, 8);
        const __m512i w3 = _mm512_mask_i64gather_epi64(_mm512_setzero_si512(), mask, gidx, base + 24, 8);
        __m512i v_lo, v_hi;
        siphash24_128_zmm_4w(ctx->sip_vtc_k0, ctx->sip_vtc_k1, w0, w1, w2, w3, 32ULL << 56, v_lo, v_hi);
        vtc_accum_8_zmm(vtc_lo, vtc_hi, v_lo, v_hi, n, vtc_sign);
    }
}

OCELOT_NOINLINE void prf_siphash_kb32(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi,
    uint32_t* out_tag32_odd, uint64_t* out_whitened_x0,
    uint64_t* io_vtc_lo, uint64_t* io_vtc_hi, int32_t vtc_sign) noexcept {
    const bool want_vtc = (io_vtc_lo != nullptr && io_vtc_hi != nullptr);
    uint64_t vtc_lo = want_vtc ? *io_vtc_lo : 0ULL;
    uint64_t vtc_hi = want_vtc ? *io_vtc_hi : 0ULL;
    for (size_t i = 0; i < count; i += 256u) {
        const size_t blk = (count - i > 256u) ? 256u : (count - i);
        if (out_prng_lo || out_prng_hi || out_tag32_odd) {
            prf_siphash_kb32_item(
                ctx, ptr + i * 32u, blk,
                out_prng_lo ? (out_prng_lo + i) : nullptr,
                out_prng_hi ? (out_prng_hi + i) : nullptr,
                out_tag32_odd ? (out_tag32_odd + i) : nullptr);
        }
        if (out_whitened_x0) prf_siphash_kb32_whiten(ctx, ptr + i * 32u, blk, out_whitened_x0 + i);
        if (want_vtc) prf_siphash_kb32_vtc(ctx, ptr + i * 32u, blk, vtc_lo, vtc_hi, vtc_sign);
    }
    if (want_vtc) { *io_vtc_lo = vtc_lo; *io_vtc_hi = vtc_hi; }
}

OCELOT_NOINLINE void prf_aes_le16(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi,
    uint32_t* out_tag32_odd, uint64_t* out_whitened_x0,
    uint64_t* io_vtc_lo, uint64_t* io_vtc_hi, int32_t vtc_sign) noexcept {
    const uint32_t kb = ctx->key_bytes;
    const bool want_item = (out_prng_lo != nullptr || out_prng_hi != nullptr || out_tag32_odd != nullptr);
    const bool want_vtc = (io_vtc_lo != nullptr && io_vtc_hi != nullptr);
    uint64_t vtc_lo = want_vtc ? *io_vtc_lo : 0ULL;
    uint64_t vtc_hi = want_vtc ? *io_vtc_hi : 0ULL;

    size_t i = 0;
    for (; i + 16u <= count; i += 16u) {
        const __m512i m0 = load_4_m0_blocks(ptr + (i + 0u) * kb, kb);
        const __m512i m1 = load_4_m0_blocks(ptr + (i + 4u) * kb, kb);
        const __m512i m2 = load_4_m0_blocks(ptr + (i + 8u) * kb, kb);
        const __m512i m3 = load_4_m0_blocks(ptr + (i + 12u) * kb, kb);

        if (want_item) {
            __m512i h0, h1, h2, h3, hlo0, hhi0, hlo1, hhi1;
            aes128_mmo_16x(ctx->aes_rk1, m0, m1, m2, m3, h0, h1, h2, h3);
            deinterleave_8x128_to_lohi(h0, h1, hlo0, hhi0);
            deinterleave_8x128_to_lohi(h2, h3, hlo1, hhi1);
            emit_8_prf_outputs(i,      0xFFu, hlo0, hhi0, _mm512_setzero_si512(), out_prng_lo, out_prng_hi, out_tag32_odd, nullptr);
            emit_8_prf_outputs(i + 8u, 0xFFu, hlo1, hhi1, _mm512_setzero_si512(), out_prng_lo, out_prng_hi, out_tag32_odd, nullptr);
        }

        if (out_whitened_x0) {
            __m512i k0_lo, k0_hi, k1_lo, k1_hi, wx0, wx1;
            deinterleave_8x128_to_lohi(m0, m1, k0_lo, k0_hi);
            deinterleave_8x128_to_lohi(m2, m3, k1_lo, k1_hi);
            if (kb == 16u) {
                const __m512i pad = _mm512_set1_epi64(static_cast<long long>(kFeistelPadConst));
                const __m512i idx_a = _mm512_setr_epi64(0, 8, 1, 9, 2, 10, 3, 11);
                const __m512i idx_b = _mm512_setr_epi64(4, 8, 5, 9, 6, 10, 7, 11);
                __m512i w0, w1, w2, w3;
                aes128_mmo_16x(
                    ctx->aes_rk_vtc,
                    _mm512_permutex2var_epi64(k0_hi, idx_a, pad),
                    _mm512_permutex2var_epi64(k0_hi, idx_b, pad),
                    _mm512_permutex2var_epi64(k1_hi, idx_a, pad),
                    _mm512_permutex2var_epi64(k1_hi, idx_b, pad),
                    w0, w1, w2, w3);
                __m512i hw0, hw1, dummy;
                deinterleave_8x128_to_lohi(w0, w1, hw0, dummy);
                deinterleave_8x128_to_lohi(w2, w3, hw1, dummy);
                wx0 = _mm512_xor_si512(k0_lo, hw0);
                wx1 = _mm512_xor_si512(k1_lo, hw1);
            } else {
                wx0 = k0_lo;
                wx1 = k1_lo;
            }
            _mm512_storeu_si512(out_whitened_x0 + i,      wx0);
            _mm512_storeu_si512(out_whitened_x0 + i + 8u, wx1);
        }

        if (want_vtc) {
            __m512i v0, v1, v2, v3;
            aes128_mmo_16x(ctx->aes_rk_vtc, m0, m1, m2, m3, v0, v1, v2, v3);
            vtc_accum_4x128_zmm(vtc_lo, vtc_hi, v0, vtc_sign);
            vtc_accum_4x128_zmm(vtc_lo, vtc_hi, v1, vtc_sign);
            vtc_accum_4x128_zmm(vtc_lo, vtc_hi, v2, vtc_sign);
            vtc_accum_4x128_zmm(vtc_lo, vtc_hi, v3, vtc_sign);
        }
    }

    for (; i < count; ++i) {
        const uint8_t* p = ptr + i * kb;
        __m128i m0;
        uint64_t wx0 = 0;
        if (kb == 4u) {
            const uint32_t v = load_le32(p);
            m0 = _mm_cvtsi64_si128(static_cast<long long>(v));
            wx0 = static_cast<uint64_t>(v);
        } else if (kb == 8u) {
            const uint64_t v = load_le64(p);
            m0 = _mm_cvtsi64_si128(static_cast<long long>(v));
            wx0 = v;
        } else {
            m0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
        }
        if (want_item) {
            const __m128i hblk = aes128_mmo_1x(ctx->aes_rk1, m0);
            const uint64_t h_lo = static_cast<uint64_t>(_mm_cvtsi128_si64(hblk));
            const uint64_t h_hi = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(hblk, 8)));
            if (out_prng_lo) out_prng_lo[i] = h_lo;
            if (out_prng_hi) out_prng_hi[i] = h_hi | 1ULL;
            if (out_tag32_odd) out_tag32_odd[i] = static_cast<uint32_t>(h_hi >> 32) | 1u;
        }
        if (out_whitened_x0) {
            if (kb == 16u) {
                const __m128i bw = _mm_set_epi64x(static_cast<long long>(kFeistelPadConst),
                                                  static_cast<long long>(load_le64(p + 8)));
                wx0 = load_le64(p) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(aes128_mmo_1x(ctx->aes_rk_vtc, bw)));
            }
            out_whitened_x0[i] = wx0;
        }
        if (want_vtc) {
            const __m128i vblk = aes128_mmo_1x(ctx->aes_rk_vtc, m0);
            vtc128_add_u64(vtc_lo, vtc_hi,
                           static_cast<uint64_t>(_mm_cvtsi128_si64(vblk)),
                           static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(vblk, 8))), vtc_sign);
        }
    }

    if (want_vtc) { *io_vtc_lo = vtc_lo; *io_vtc_hi = vtc_hi; }
}

static OCELOT_ALWAYS_INLINE void load4_pair_32(const uint8_t* p, __m512i& m0, __m512i& m1) noexcept {
    const __m512i raw0 = _mm512_loadu_si512(p + 0);
    const __m512i raw1 = _mm512_loadu_si512(p + 64);
    const __m512i i0 = _mm512_setr_epi64(0, 1, 4, 5, 8, 9, 12, 13);
    const __m512i i1 = _mm512_setr_epi64(2, 3, 6, 7, 10, 11, 14, 15);
    m0 = _mm512_permutex2var_epi64(raw0, i0, raw1);
    m1 = _mm512_permutex2var_epi64(raw0, i1, raw1);
}

OCELOT_NOINLINE void prf_aes32_pass_item(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t n8,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi, uint32_t* out_tag32_odd) noexcept {
    for (size_t i = 0; i < n8; i += 8u) {
        __m512i a0, a1, b0, b1;
        load4_pair_32(ptr + (i + 0u) * 32u, a0, a1);
        load4_pair_32(ptr + (i + 4u) * 32u, b0, b1);
        const __m512i ta = aes128_mmo_4x(ctx->aes_rk1, a0);
        const __m512i ha = _mm512_xor_si512(aes128_mmo_4x(ctx->aes_rk2, _mm512_xor_si512(ta, a1)), ta);
        const __m512i tb = aes128_mmo_4x(ctx->aes_rk1, b0);
        const __m512i hb = _mm512_xor_si512(aes128_mmo_4x(ctx->aes_rk2, _mm512_xor_si512(tb, b1)), tb);
        __m512i h_lo, h_hi;
        deinterleave_8x128_to_lohi(ha, hb, h_lo, h_hi);
        emit_8_prf_outputs(i, 0xFFu, h_lo, h_hi, _mm512_setzero_si512(),
                           out_prng_lo, out_prng_hi, out_tag32_odd, nullptr);
    }
}

OCELOT_NOINLINE void prf_aes32_pass_whiten(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t n8, uint64_t* out_whitened_x0) noexcept {
    const __m512i pad_vec = _mm512_set1_epi64(static_cast<long long>(kFeistelPadConst));
    const __m512i idx_bw0 = _mm512_setr_epi64(1, 8, 3, 10, 5, 12, 7, 14);
    const __m512i idx_p1  = _mm512_setr_epi64(1, 8, 3, 9,  5, 10, 7, 11);
    for (size_t i = 0; i < n8; i += 8u) {
        __m512i a0, a1, b0, b1;
        load4_pair_32(ptr + (i + 0u) * 32u, a0, a1);
        load4_pair_32(ptr + (i + 4u) * 32u, b0, b1);
        const __m512i hwa = aes128_mmo_4x(ctx->aes_rk_vtc, _mm512_xor_si512(
            aes128_mmo_4x(ctx->aes_rk_vtc, _mm512_permutex2var_epi64(a0, idx_bw0, a1)),
            _mm512_permutex2var_epi64(a1, idx_p1, pad_vec)));
        const __m512i hwb = aes128_mmo_4x(ctx->aes_rk_vtc, _mm512_xor_si512(
            aes128_mmo_4x(ctx->aes_rk_vtc, _mm512_permutex2var_epi64(b0, idx_bw0, b1)),
            _mm512_permutex2var_epi64(b1, idx_p1, pad_vec)));
        __m512i hw_lo, k0_lo, dummy;
        deinterleave_8x128_to_lohi(hwa, hwb, hw_lo, dummy);
        deinterleave_8x128_to_lohi(a0, b0, k0_lo, dummy);
        _mm512_storeu_si512(out_whitened_x0 + i, _mm512_xor_si512(k0_lo, hw_lo));
    }
}

OCELOT_NOINLINE void prf_aes32_pass_vtc(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t n8,
    uint64_t& vtc_lo, uint64_t& vtc_hi, int32_t vtc_sign) noexcept {
    const __m512i cxor = _mm512_broadcast_i32x4(_mm_set_epi64x(
        static_cast<long long>(kVtcChainXorHi), static_cast<long long>(kVtcChainXorLo)));
    for (size_t i = 0; i < n8; i += 8u) {
        __m512i a0, a1, b0, b1;
        load4_pair_32(ptr + (i + 0u) * 32u, a0, a1);
        load4_pair_32(ptr + (i + 4u) * 32u, b0, b1);
        const __m512i va = aes128_mmo_4x(ctx->aes_rk_vtc,
            _mm512_ternarylogic_epi64(aes128_mmo_4x(ctx->aes_rk_vtc, a0), a1, cxor, 0x96));
        const __m512i vb = aes128_mmo_4x(ctx->aes_rk_vtc,
            _mm512_ternarylogic_epi64(aes128_mmo_4x(ctx->aes_rk_vtc, b0), b1, cxor, 0x96));
        vtc_accum_4x128_zmm(vtc_lo, vtc_hi, va, vtc_sign);
        vtc_accum_4x128_zmm(vtc_lo, vtc_hi, vb, vtc_sign);
    }
}

OCELOT_NOINLINE void prf_aes_32(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi,
    uint32_t* out_tag32_odd, uint64_t* out_whitened_x0,
    uint64_t* io_vtc_lo, uint64_t* io_vtc_hi, int32_t vtc_sign) noexcept {
    const bool want_vtc = (io_vtc_lo != nullptr && io_vtc_hi != nullptr);
    uint64_t vtc_lo = want_vtc ? *io_vtc_lo : 0ULL;
    uint64_t vtc_hi = want_vtc ? *io_vtc_hi : 0ULL;

    /* Tile in 256-key (8 KiB L1D-resident) chunks across 3 zero-spill ZMM passes */
    size_t i = 0;
    while (i + 8u <= count) {
        const size_t rem8 = (count - i) & ~size_t{7u};
        const size_t blk  = (rem8 > 256u) ? 256u : rem8;
        if (out_prng_lo || out_prng_hi || out_tag32_odd) {
            prf_aes32_pass_item(
                ctx, ptr + i * 32u, blk,
                out_prng_lo ? (out_prng_lo + i) : nullptr,
                out_prng_hi ? (out_prng_hi + i) : nullptr,
                out_tag32_odd ? (out_tag32_odd + i) : nullptr);
        }
        if (out_whitened_x0) {
            prf_aes32_pass_whiten(ctx, ptr + i * 32u, blk, out_whitened_x0 + i);
        }
        if (want_vtc) {
            prf_aes32_pass_vtc(ctx, ptr + i * 32u, blk, vtc_lo, vtc_hi, vtc_sign);
        }
        i += blk;
    }

    const bool want_item = (out_prng_lo != nullptr || out_prng_hi != nullptr || out_tag32_odd != nullptr);
    const __m128i cxor128 = _mm_set_epi64x(
        static_cast<long long>(kVtcChainXorHi), static_cast<long long>(kVtcChainXorLo));
    for (; i < count; ++i) {
        const uint8_t* p = ptr + i * 32u;
        const __m128i m0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
        const __m128i m1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 16));
        if (want_item) {
            const __m128i t0 = aes128_mmo_1x(ctx->aes_rk1, m0);
            const __m128i hb = _mm_xor_si128(aes128_mmo_1x(ctx->aes_rk2, _mm_xor_si128(t0, m1)), t0);
            const uint64_t h_lo = static_cast<uint64_t>(_mm_cvtsi128_si64(hb));
            const uint64_t h_hi = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(hb, 8)));
            if (out_prng_lo) out_prng_lo[i] = h_lo;
            if (out_prng_hi) out_prng_hi[i] = h_hi | 1ULL;
            if (out_tag32_odd) out_tag32_odd[i] = static_cast<uint32_t>(h_hi >> 32) | 1u;
        }
        if (out_whitened_x0) {
            const __m128i w0 = aes128_mmo_1x(ctx->aes_rk_vtc, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 8)));
            const __m128i p1 = _mm_set_epi64x(static_cast<long long>(kFeistelPadConst),
                                              static_cast<long long>(load_le64(p + 24)));
            out_whitened_x0[i] = load_le64(p) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(aes128_mmo_1x(ctx->aes_rk_vtc, _mm_xor_si128(w0, p1))));
        }
        if (want_vtc) {
            const __m128i vb = aes128_mmo_1x(ctx->aes_rk_vtc, _mm_xor_si128(_mm_xor_si128(aes128_mmo_1x(ctx->aes_rk_vtc, m0), m1), cxor128));
            vtc128_add_u64(vtc_lo, vtc_hi,
                           static_cast<uint64_t>(_mm_cvtsi128_si64(vb)),
                           static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(vb, 8))), vtc_sign);
        }
    }

    if (want_vtc) { *io_vtc_lo = vtc_lo; *io_vtc_hi = vtc_hi; }
}

OCELOT_NOINLINE void avx512_gfni_vaes_prf_eval_batch(
    const OcelotPrfCtx* ctx, const void* keys, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi,
    uint32_t* out_tag32_odd, uint64_t* out_whitened_x0,
    uint64_t* io_vtc_lo, uint64_t* io_vtc_hi, int32_t vtc_sign) noexcept {
    if (count == 0u) return;
    const uint8_t* ptr = static_cast<const uint8_t*>(keys);
    if (ctx->prf_mode == 0u) {
        if (ctx->key_bytes == 4u)
            prf_siphash_kb4(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, io_vtc_lo, io_vtc_hi, vtc_sign);
        else if (ctx->key_bytes == 8u)
            prf_siphash_kb8(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, io_vtc_lo, io_vtc_hi, vtc_sign);
        else if (ctx->key_bytes == 16u)
            prf_siphash_kb16(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, io_vtc_lo, io_vtc_hi, vtc_sign);
        else
            prf_siphash_kb32(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, io_vtc_lo, io_vtc_hi, vtc_sign);
    } else if (ctx->key_bytes <= 16u) {
        prf_aes_le16(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, io_vtc_lo, io_vtc_hi, vtc_sign);
    } else {
        prf_aes_32(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, io_vtc_lo, io_vtc_hi, vtc_sign);
    }
}

OCELOT_NOINLINE void avx512_gfni_vaes_splitmix64_step_batch(
    uint64_t* io_state, const uint64_t* inc_odd, uint64_t* out_rand, size_t count) noexcept {
    const __m512i c1 = _mm512_set1_epi64(static_cast<long long>(0xBF58476D1CE4E5B9ULL));
    const __m512i c2 = _mm512_set1_epi64(static_cast<long long>(0x94D049BB133111EBULL));
    size_t i = 0;
    for (; i + 8u <= count; i += 8u) {
        const __m512i s = _mm512_add_epi64(_mm512_loadu_si512(io_state + i), _mm512_loadu_si512(inc_odd + i));
        _mm512_storeu_si512(io_state + i, s);
        __m512i z = _mm512_mullo_epi64(_mm512_xor_si512(s, _mm512_srli_epi64(s, 30)), c1);
        z = _mm512_mullo_epi64(_mm512_xor_si512(z, _mm512_srli_epi64(z, 27)), c2);
        _mm512_storeu_si512(out_rand + i, _mm512_xor_si512(z, _mm512_srli_epi64(z, 31)));
    }
    if (i < count) {
        const __mmask8 m = static_cast<__mmask8>((1u << (count - i)) - 1u);
        const __m512i s = _mm512_add_epi64(
            _mm512_maskz_loadu_epi64(m, io_state + i),
            _mm512_maskz_loadu_epi64(m, inc_odd + i));
        _mm512_mask_storeu_epi64(io_state + i, m, s);
        __m512i z = _mm512_mullo_epi64(_mm512_xor_si512(s, _mm512_srli_epi64(s, 30)), c1);
        z = _mm512_mullo_epi64(_mm512_xor_si512(z, _mm512_srli_epi64(z, 27)), c2);
        _mm512_mask_storeu_epi64(out_rand + i, m, _mm512_xor_si512(z, _mm512_srli_epi64(z, 31)));
    }
}

OCELOT_NOINLINE static void tu_gf64_inv8_batch(
    const uint64_t a1_in[8], uint64_t out[8]) noexcept {
    const __m512i vlut = gf64_vlut_512();
    const __m512i kByteShuf = _mm512_broadcast_i32x4(
        _mm_setr_epi8(0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15));
    alignas(64) static constexpr uint16_t kWordPermArr[32] = {
        0u, 8u, 16u, 24u, 1u, 9u, 17u, 25u, 2u, 10u, 18u, 26u, 3u, 11u, 19u, 27u,
        4u, 12u, 20u, 28u, 5u, 13u, 21u, 29u, 6u, 14u, 22u, 30u, 7u, 15u, 23u, 31u
    };
    const __m512i kWordPerm = _mm512_load_si512(kWordPermArr);

    auto byte_t8 = [&](__m512i v) noexcept -> __m512i {
        return _mm512_permutexvar_epi16(kWordPerm, _mm512_shuffle_epi8(v, kByteShuf));
    };
    auto frob_gfni = [&](__m512i v, const uint64_t mat[8][8]) noexcept -> __m512i {
        const __m512i xt = byte_t8(v);
        const __m512i p0 = _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(0), xt), _mm512_load_si512(mat[0]), 0);
        const __m512i p1 = _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(1), xt), _mm512_load_si512(mat[1]), 0);
        const __m512i p2 = _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(2), xt), _mm512_load_si512(mat[2]), 0);
        const __m512i p3 = _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(3), xt), _mm512_load_si512(mat[3]), 0);
        const __m512i p4 = _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(4), xt), _mm512_load_si512(mat[4]), 0);
        const __m512i p5 = _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(5), xt), _mm512_load_si512(mat[5]), 0);
        const __m512i p6 = _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(6), xt), _mm512_load_si512(mat[6]), 0);
        const __m512i p7 = _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(7), xt), _mm512_load_si512(mat[7]), 0);
        const __m512i x012 = _mm512_ternarylogic_epi64(p0, p1, p2, 0x96);
        const __m512i x345 = _mm512_ternarylogic_epi64(p3, p4, p5, 0x96);
        const __m512i x67  = _mm512_xor_si512(p6, p7);
        return byte_t8(_mm512_ternarylogic_epi64(x012, x345, x67, 0x96));
    };

    const __m512i a1   = _mm512_loadu_si512(a1_in);
    const __m512i a2   = gf64_mul_512(gf64_sqr_512(a1, vlut), a1, vlut);
    const __m512i a3   = gf64_mul_512(gf64_sqr_512(a2, vlut), a1, vlut);
    const __m512i a3_8 = gf64_sqr_512(gf64_sqr_512(gf64_sqr_512(a3, vlut), vlut), vlut);
    const __m512i a6   = gf64_mul_512(a3_8, a3, vlut);
    const __m512i a7   = gf64_mul_512(gf64_sqr_512(a6, vlut), a1, vlut);
    const __m512i a14  = gf64_mul_512(frob_gfni(a7,  kGf64Frob7Gfni.mat),  a7,  vlut);
    const __m512i a28  = gf64_mul_512(frob_gfni(a14, kGf64Frob14Gfni.mat), a14, vlut);
    const __m512i a56  = gf64_mul_512(frob_gfni(a28, kGf64Frob28Gfni.mat), a28, vlut);
    const __m512i a63  = gf64_mul_512(frob_gfni(a56, kGf64Frob7Gfni.mat),  a7,  vlut);
    _mm512_storeu_si512(out, gf64_sqr_512(a63, vlut));
}

OCELOT_NOINLINE void avx512_gfni_vaes_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t count) noexcept {
    if (b == nullptr && count == 8u) { tu_gf64_inv8_batch(a, out); return; }
    const __m512i vlut = gf64_vlut_512();
    size_t i = 0;
    for (; i + 8u <= count; i += 8u) {
        _mm512_storeu_si512(out + i, gf64_mul_512(_mm512_loadu_si512(a + i), _mm512_loadu_si512(b + i), vlut));
    }
    if (i < count) {
        const __mmask8 m = static_cast<__mmask8>((1u << (count - i)) - 1u);
        _mm512_mask_storeu_epi64(out + i, m, gf64_mul_512(
            _mm512_maskz_loadu_epi64(m, a + i), _mm512_maskz_loadu_epi64(m, b + i), vlut));
    }
}

OCELOT_NOINLINE void avx512_gfni_vaes_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, size_t count) noexcept {
    const __m512i vlut = gf64_vlut_512();
    size_t i = 0;
    for (; i + 8u <= count; i += 8u) {
        const __m512i vx = _mm512_loadu_si512(x + i);
        const __m512i x3 = gf64_mul_512(gf64_sqr_512(vx, vlut), vx, vlut);
        _mm512_storeu_si512(out_x3 + i, x3);
    }
    if (i < count) {
        const __mmask8 m = static_cast<__mmask8>((1u << (count - i)) - 1u);
        const __m512i vx = _mm512_maskz_loadu_epi64(m, x + i);
        const __m512i x3 = gf64_mul_512(gf64_sqr_512(vx, vlut), vx, vlut);
        _mm512_mask_storeu_epi64(out_x3 + i, m, x3);
    }
}

OCELOT_NOINLINE void avx512_gfni_vaes_gf64_artin_schreier_batch(
    const uint64_t* h, uint64_t* out_u, uint8_t* out_valid, size_t count) noexcept {
    const __m512i kByteShuf = _mm512_broadcast_i32x4(
        _mm_setr_epi8(0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15));
    alignas(64) static constexpr uint16_t kWordPermArr[32] = {
        0u, 8u, 16u, 24u, 1u, 9u, 17u, 25u, 2u, 10u, 18u, 26u, 3u, 11u, 19u, 27u,
        4u, 12u, 20u, 28u, 5u, 13u, 21u, 29u, 6u, 14u, 22u, 30u, 7u, 15u, 23u, 31u
    };
    const __m512i kWordPerm = _mm512_load_si512(kWordPermArr);
    const __m512i v_one = _mm512_set1_epi64(1);

    auto byte_t8 = [&](__m512i v) noexcept -> __m512i {
        return _mm512_permutexvar_epi16(kWordPerm, _mm512_shuffle_epi8(v, kByteShuf));
    };

    for (size_t i = 0; i < count; i += 8u) {
        const size_t n = (count - i >= 8u) ? 8u : (count - i);
        const __mmask8 load_m = static_cast<__mmask8>((1u << n) - 1u);
        const __m512i vh = (n == 8u) ? _mm512_loadu_si512(h + i) : _mm512_maskz_loadu_epi64(load_m, h + i);
        const __m512i vtr = _mm512_xor_si512(_mm512_srli_epi64(vh, 63), _mm512_srli_epi64(vh, 61));
        const __mmask8 valid_m = _mm512_mask_testn_epi64_mask(load_m, vtr, v_one);

        const __m512i xt = byte_t8(vh);
        __m512i acc = _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(0), xt), _mm512_load_si512(kArtinSchreierGfni[0]), 0);
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(1), xt), _mm512_load_si512(kArtinSchreierGfni[1]), 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(2), xt), _mm512_load_si512(kArtinSchreierGfni[2]), 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(3), xt), _mm512_load_si512(kArtinSchreierGfni[3]), 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(4), xt), _mm512_load_si512(kArtinSchreierGfni[4]), 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(5), xt), _mm512_load_si512(kArtinSchreierGfni[5]), 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(6), xt), _mm512_load_si512(kArtinSchreierGfni[6]), 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(7), xt), _mm512_load_si512(kArtinSchreierGfni[7]), 0));

        _mm512_mask_storeu_epi64(out_u + i, load_m, _mm512_maskz_mov_epi64(valid_m, byte_t8(acc)));
        _mm_mask_storeu_epi8(out_valid + i, static_cast<__mmask16>(load_m),
                             _mm_maskz_set1_epi8(static_cast<__mmask16>(valid_m), 1));
    }
}

OCELOT_NOINLINE void avx512_gfni_vaes_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t count, uint64_t syndromes_odd[32]) noexcept {
    const __m512i vlut = gf64_vlut_512();
    size_t i = 0;
    for (; i + 32u <= count; i += 32u) {
        __m512i p0 = _mm512_loadu_si512(x + i + 0);
        __m512i p1 = _mm512_loadu_si512(x + i + 8);
        __m512i p2 = _mm512_loadu_si512(x + i + 16);
        __m512i p3 = _mm512_loadu_si512(x + i + 24);
        const __m512i x2_0 = gf64_sqr_512(p0, vlut);
        const __m512i x2_1 = gf64_sqr_512(p1, vlut);
        const __m512i x2_2 = gf64_sqr_512(p2, vlut);
        const __m512i x2_3 = gf64_sqr_512(p3, vlut);
        syndromes_odd[0] ^= hxor_zmm_u64(_mm512_xor_si512(_mm512_xor_si512(p0, p1), _mm512_xor_si512(p2, p3)));
        for (unsigned j = 1; j < 32u; ++j) {
            p0 = gf64_mul_512(p0, x2_0, vlut);
            p1 = gf64_mul_512(p1, x2_1, vlut);
            p2 = gf64_mul_512(p2, x2_2, vlut);
            p3 = gf64_mul_512(p3, x2_3, vlut);
            syndromes_odd[j] ^= hxor_zmm_u64(_mm512_xor_si512(_mm512_xor_si512(p0, p1), _mm512_xor_si512(p2, p3)));
        }
    }
    for (; i < count; i += 8u) {
        const size_t n = (count - i >= 8u) ? 8u : (count - i);
        const __mmask8 m = static_cast<__mmask8>((1u << n) - 1u);
        __m512i p = (n == 8u) ? _mm512_loadu_si512(x + i) : _mm512_maskz_loadu_epi64(m, x + i);
        const __m512i x2 = gf64_sqr_512(p, vlut);
        syndromes_odd[0] ^= hxor_zmm_u64(p);
        for (unsigned j = 1; j < 32u; ++j) {
            p = gf64_mul_512(p, x2, vlut);
            syndromes_odd[j] ^= hxor_zmm_u64(p);
        }
    }
}

OCELOT_NOINLINE void avx512_gfni_vaes_gf64_mul_scalar_xor_batch(
    uint64_t scalar_c, const uint64_t* src, uint64_t* io_dst, size_t count) noexcept {
    if (scalar_c == 0ULL || count == 0u) return;
    const __m512i vlut = gf64_vlut_512();
    const __m512i vc   = _mm512_set1_epi64(static_cast<long long>(scalar_c));
    size_t i = 0;
    for (; i + 16u <= count; i += 16u) {
        const __m512i p0 = gf64_mul_512(_mm512_loadu_si512(src + i),      vc, vlut);
        const __m512i p1 = gf64_mul_512(_mm512_loadu_si512(src + i + 8u), vc, vlut);
        _mm512_storeu_si512(io_dst + i,      _mm512_xor_si512(_mm512_loadu_si512(io_dst + i),      p0));
        _mm512_storeu_si512(io_dst + i + 8u, _mm512_xor_si512(_mm512_loadu_si512(io_dst + i + 8u), p1));
    }
    for (; i < count; i += 8u) {
        const size_t n = (count - i >= 8u) ? 8u : (count - i);
        const __mmask8 m = static_cast<__mmask8>((1u << n) - 1u);
        const __m512i vs = _mm512_maskz_loadu_epi64(m, src + i);
        const __m512i vd = _mm512_maskz_loadu_epi64(m, io_dst + i);
        _mm512_mask_storeu_epi64(io_dst + i, m, _mm512_xor_si512(vd, gf64_mul_512(vs, vc, vlut)));
    }
}

OCELOT_NOINLINE void avx512_gfni_vaes_cells_combine_homomorphic(
    void* dst_cells, const void* src_cells, size_t cell_count,
    uint32_t cell_stride_bytes, int32_t sign) noexcept {
    uint8_t* dst = static_cast<uint8_t*>(dst_cells);
    const uint8_t* src = static_cast<const uint8_t*>(src_cells);
    size_t c = 0;

    if (cell_stride_bytes == 32u) {
        const __mmask16 kXor = 0x3F3Fu, kAdd = 0xC0C0u;
        for (; c + 2u <= cell_count; c += 2u, dst += 64u, src += 64u) {
            const __m512i vd = _mm512_loadu_si512(dst), vs = _mm512_loadu_si512(src);
            __m512i r = _mm512_mask_xor_epi32(vd, kXor, vd, vs);
            r = (sign >= 0) ? _mm512_mask_add_epi32(r, kAdd, vd, vs) : _mm512_mask_sub_epi32(r, kAdd, vd, vs);
            _mm512_storeu_si512(dst, r);
        }
    } else if (cell_stride_bytes == 48u) {
        const __mmask16 kFull = 0x0FFFu, kXor = 0x03FFu, kAdd = 0x0C00u;
        for (; c < cell_count; ++c, dst += 48u, src += 48u) {
            const __m512i vd = _mm512_maskz_loadu_epi32(kFull, dst), vs = _mm512_maskz_loadu_epi32(kFull, src);
            __m512i r = _mm512_mask_xor_epi32(vd, kXor, vd, vs);
            r = (sign >= 0) ? _mm512_mask_add_epi32(r, kAdd, vd, vs) : _mm512_mask_sub_epi32(r, kAdd, vd, vs);
            _mm512_mask_storeu_epi32(dst, kFull, r);
        }
        return;
    } else if (cell_stride_bytes == 80u) {
        const __mmask8 kXor16 = 0x03u, kAdd16 = 0x0Cu;
        for (; c < cell_count; ++c, dst += 80u, src += 80u) {
            _mm512_storeu_si512(dst, _mm512_xor_si512(_mm512_loadu_si512(dst), _mm512_loadu_si512(src)));
            const __m128i td = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + 64u));
            const __m128i ts = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + 64u));
            __m128i r = _mm_mask_xor_epi32(td, kXor16, td, ts);
            r = (sign >= 0) ? _mm_mask_add_epi32(r, kAdd16, td, ts) : _mm_mask_sub_epi32(r, kAdd16, td, ts);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + 64u), r);
        }
        return;
    }

    const uint32_t xor_words = (cell_stride_bytes - 8u) >> 3;
    for (; c < cell_count; ++c, dst += cell_stride_bytes, src += cell_stride_bytes) {
        OCELOT_NO_AUTOVEC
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

/* Fused Slot #9: Persistent Zero-Drain V16 Q24 Ingestion */
#define OCELOT_A512_INGEST_INLINE OCELOT_ALWAYS_INLINE
static inline void tu_prf_eval_batch(
    const OcelotPrfCtx* ctx, const void* keys, size_t count,
    uint64_t* lo, uint64_t* hi, uint32_t* tag, uint64_t* wx,
    uint64_t* vtc_lo, uint64_t* vtc_hi, int32_t vtc_sign) noexcept {
    avx512_gfni_vaes_prf_eval_batch(ctx, keys, count, lo, hi, tag, wx, vtc_lo, vtc_hi, vtc_sign);
}
static inline void tu_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, size_t n) noexcept {
    avx512_gfni_vaes_gf64_cube_batch(x, out_x3, n);
}
static inline void tu_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept {
    avx512_gfni_vaes_gf64_mul_batch(a, b, out, n);
}
static inline void tu_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t n, uint64_t syn[32]) noexcept {
    avx512_gfni_vaes_gf64_pinsketch_accum_d32(x, n, syn);
}
#include "ocelot_avx512_ingest_impl.hpp"
#undef OCELOT_A512_INGEST_INLINE

static inline void tu_v2_gf64_mul_batch(const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept { avx512_gfni_vaes_gf64_mul_batch(a, b, out, n); }
#define OCELOT_SYNC_ISA_AVX512_GFNI_VAES 1
#include "ocelot_sync_generic_impl.hpp"
#undef OCELOT_SYNC_ISA_AVX512_GFNI_VAES

static constexpr OcelotKernelTable kAvx512GfniVaesKernels = {
    OCELOT_ISA_AVX512_GFNI_VAES,
    "AVX512_GFNI_VAES",
    &avx512_gfni_vaes_prf_eval_batch,
    &avx512_gfni_vaes_splitmix64_step_batch,
    &avx512_gfni_vaes_gf64_mul_batch,
    &avx512_gfni_vaes_gf64_cube_batch,
    &avx512_gfni_vaes_gf64_artin_schreier_batch,
    &avx512_gfni_vaes_gf64_pinsketch_accum_d32,
    &avx512_gfni_vaes_gf64_mul_scalar_xor_batch,
    &avx512_gfni_vaes_cells_combine_homomorphic,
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
static_assert(ocelot_kernel_table_complete(kAvx512GfniVaesKernels), "kAvx512GfniVaesKernels must populate all 19 kernel slots");

} // namespace avx512_gfni_impl
} // namespace

const OcelotKernelTable* ocelot_get_kernels_avx512_gfni_vaes() noexcept {
    return &avx512_gfni_impl::kAvx512GfniVaesKernels;
}

} // namespace ocelot

#if defined(__clang__)
#  pragma clang attribute pop
#endif
#endif /* defined(__x86_64__) || defined(_M_X64) */
