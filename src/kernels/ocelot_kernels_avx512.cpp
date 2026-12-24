/*
 * Ocelot AVX-512 + VPCLMULQDQ + AES-NI Kernel TU (`OCELOT_ISA_AVX512`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Scoped flags: -mavx512f -mavx512bw -mavx512vl -mavx512dq -mpclmul -mvpclmulqdq
 *               -maes -mbmi -mbmi2 -mlzcnt -mpopcnt -mno-gfni -mno-vaes
 * Zero GFNI, zero 256/512-bit VAES, zero %zmm hot-loop spills, zero dynamic stack realignment.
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
#  pragma clang attribute push(__attribute__((target("avx512f,avx512bw,avx512vl,avx512dq,pclmul,vpclmulqdq,aes,bmi,bmi2,lzcnt,popcnt,no-gfni,no-vaes"))), apply_to=function)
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
namespace avx512_impl {

static OCELOT_ALWAYS_INLINE uint32_t load_le32(const uint8_t* p) noexcept {
    uint32_t v; memcpy(&v, p, 4); return v;
}

static OCELOT_ALWAYS_INLINE uint64_t load_le64(const uint8_t* p) noexcept {
    uint64_t v; memcpy(&v, p, 8); return v;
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
    const __m256i x256 = _mm256_xor_si256(_mm512_castsi512_si256(v), _mm512_extracti64x4_epi64(v, 1));
    const __m128i x128 = _mm_xor_si128(_mm256_castsi256_si128(x256), _mm256_extracti128_si256(x256, 1));
    return static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_xor_si128(x128, _mm_srli_si128(x128, 8))));
}

static OCELOT_ALWAYS_INLINE __m512i gf64_vlut_512() noexcept {
    return _mm512_broadcast_i32x4(_mm_setr_epi8(
        0x00, 0x1B, 0x2D, 0x36, 0x5A, 0x41, 0x77, 0x6C, 0, 0, 0, 0, 0, 0, 0, 0));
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

static OCELOT_ALWAYS_INLINE __m128i aes128_mmo_1x(const uint8_t rk[11][16], __m128i m) noexcept {
    __m128i s = _mm_xor_si128(m, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[0])));
    for (unsigned r = 1; r <= 9; ++r) {
        s = _mm_aesenc_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[r])));
    }
    return _mm_xor_si128(_mm_aesenclast_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[10]))), m);
}

static OCELOT_ALWAYS_INLINE void aes128_mmo_4x_xmm(
    const uint8_t rk[11][16],
    __m128i m0, __m128i m1, __m128i m2, __m128i m3,
    __m128i& o0, __m128i& o1, __m128i& o2, __m128i& o3) noexcept {
    __m128i k = _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[0]));
    __m128i s0 = _mm_xor_si128(m0, k), s1 = _mm_xor_si128(m1, k);
    __m128i s2 = _mm_xor_si128(m2, k), s3 = _mm_xor_si128(m3, k);
    for (unsigned r = 1; r <= 9; ++r) {
        k = _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[r]));
        s0 = _mm_aesenc_si128(s0, k); s1 = _mm_aesenc_si128(s1, k);
        s2 = _mm_aesenc_si128(s2, k); s3 = _mm_aesenc_si128(s3, k);
    }
    k = _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[10]));
    o0 = _mm_xor_si128(_mm_aesenclast_si128(s0, k), m0);
    o1 = _mm_xor_si128(_mm_aesenclast_si128(s1, k), m1);
    o2 = _mm_xor_si128(_mm_aesenclast_si128(s2, k), m2);
    o3 = _mm_xor_si128(_mm_aesenclast_si128(s3, k), m3);
}

static OCELOT_ALWAYS_INLINE void sipround_zmm(__m512i& v0, __m512i& v1, __m512i& v2, __m512i& v3) noexcept {
    v0 = _mm512_add_epi64(v0, v1); v1 = _mm512_rol_epi64(v1, 13); v1 = _mm512_xor_si512(v1, v0); v0 = _mm512_rol_epi64(v0, 32);
    v2 = _mm512_add_epi64(v2, v3); v3 = _mm512_rol_epi64(v3, 16); v3 = _mm512_xor_si512(v3, v2);
    v0 = _mm512_add_epi64(v0, v3); v3 = _mm512_rol_epi64(v3, 21); v3 = _mm512_xor_si512(v3, v0);
    v2 = _mm512_add_epi64(v2, v1); v1 = _mm512_rol_epi64(v1, 17); v1 = _mm512_xor_si512(v1, v2); v2 = _mm512_rol_epi64(v2, 32);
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

static OCELOT_ALWAYS_INLINE void sip_absorb_zmm(
    __m512i& v0, __m512i& v1, __m512i& v2, __m512i& v3, __m512i m) noexcept {
    v3 = _mm512_xor_si512(v3, m);
    sipround_zmm(v0, v1, v2, v3);
    sipround_zmm(v0, v1, v2, v3);
    v0 = _mm512_xor_si512(v0, m);
}

static OCELOT_ALWAYS_INLINE void siphash24_128_zmm_1w(
    uint64_t k0, uint64_t k1, __m512i w0, uint64_t tail_word, __m512i& out_lo, __m512i& out_hi) noexcept {
    __m512i v0 = _mm512_set1_epi64(static_cast<long long>(0x736f6d6570736575ULL ^ k0));
    __m512i v1 = _mm512_set1_epi64(static_cast<long long>(0x646f72616e646f6dULL ^ k1 ^ 0xEEULL));
    __m512i v2 = _mm512_set1_epi64(static_cast<long long>(0x6c7967656e657261ULL ^ k0));
    __m512i v3 = _mm512_set1_epi64(static_cast<long long>(0x7465646279746573ULL ^ k1));
    const __m512i tb = _mm512_set1_epi64(static_cast<long long>(tail_word));
    sip_absorb_zmm(v0, v1, v2, v3, w0);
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

OCELOT_NOINLINE void prf_aesni(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi,
    uint32_t* out_tag32_odd, uint64_t* out_whitened_x0,
    uint64_t* io_vtc_lo, uint64_t* io_vtc_hi, int32_t vtc_sign) noexcept {
    const uint32_t kb = ctx->key_bytes;
    const bool want_vtc = (io_vtc_lo != nullptr && io_vtc_hi != nullptr);
    uint64_t vtc_lo = want_vtc ? *io_vtc_lo : 0ULL;
    uint64_t vtc_hi = want_vtc ? *io_vtc_hi : 0ULL;
    const __m128i cxor128 = _mm_set_epi64x(
        static_cast<long long>(kVtcChainXorHi), static_cast<long long>(kVtcChainXorLo));

    auto load1 = [kb](const uint8_t* p) noexcept -> __m128i {
        if (kb == 4u) return _mm_cvtsi64_si128(static_cast<long long>(load_le32(p)));
        if (kb == 8u) return _mm_cvtsi64_si128(static_cast<long long>(load_le64(p)));
        return _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
    };

    const bool want_item = (out_prng_lo != nullptr || out_prng_hi != nullptr || out_tag32_odd != nullptr);
    size_t i = 0;
    for (; i + 4u <= count; i += 4u) {
        const uint8_t* p0 = ptr + (i + 0u) * kb;
        const uint8_t* p1 = ptr + (i + 1u) * kb;
        const uint8_t* p2 = ptr + (i + 2u) * kb;
        const uint8_t* p3 = ptr + (i + 3u) * kb;
        const __m128i m0 = load1(p0), m1 = load1(p1), m2 = load1(p2), m3 = load1(p3);
        const uint8_t* ps[4] = {p0, p1, p2, p3};
        if (want_item) {
            __m128i h0, h1, h2, h3;
            aes128_mmo_4x_xmm(ctx->aes_rk1, m0, m1, m2, m3, h0, h1, h2, h3);
            if (kb == 32u) {
                const __m128i t0 = h0, t1 = h1, t2 = h2, t3 = h3;
                aes128_mmo_4x_xmm(ctx->aes_rk2,
                                  _mm_xor_si128(t0, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p0 + 16))),
                                  _mm_xor_si128(t1, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p1 + 16))),
                                  _mm_xor_si128(t2, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p2 + 16))),
                                  _mm_xor_si128(t3, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p3 + 16))),
                                  h0, h1, h2, h3);
                h0 = _mm_xor_si128(h0, t0);
                h1 = _mm_xor_si128(h1, t1);
                h2 = _mm_xor_si128(h2, t2);
                h3 = _mm_xor_si128(h3, t3);
            }
            const __m128i hs[4] = {h0, h1, h2, h3};
            for (size_t k = 0; k < 4u; ++k) {
                const uint64_t h_lo = static_cast<uint64_t>(_mm_cvtsi128_si64(hs[k]));
                const uint64_t h_hi = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(hs[k], 8)));
                if (out_prng_lo) out_prng_lo[i + k] = h_lo;
                if (out_prng_hi) out_prng_hi[i + k] = h_hi | 1ULL;
                if (out_tag32_odd) out_tag32_odd[i + k] = static_cast<uint32_t>(h_hi >> 32) | 1u;
            }
        }
        if (out_whitened_x0) {
            if (kb == 4u) for (size_t k = 0; k < 4u; ++k) out_whitened_x0[i + k] = static_cast<uint64_t>(load_le32(ps[k]));
            else if (kb == 8u) for (size_t k = 0; k < 4u; ++k) out_whitened_x0[i + k] = load_le64(ps[k]);
            else if (kb == 16u) {
                __m128i w0, w1, w2, w3;
                aes128_mmo_4x_xmm(ctx->aes_rk_vtc,
                    _mm_set_epi64x(static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(p0 + 8))),
                    _mm_set_epi64x(static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(p1 + 8))),
                    _mm_set_epi64x(static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(p2 + 8))),
                    _mm_set_epi64x(static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(p3 + 8))),
                    w0, w1, w2, w3);
                out_whitened_x0[i + 0u] = load_le64(p0) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(w0));
                out_whitened_x0[i + 1u] = load_le64(p1) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(w1));
                out_whitened_x0[i + 2u] = load_le64(p2) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(w2));
                out_whitened_x0[i + 3u] = load_le64(p3) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(w3));
            } else {
                __m128i w0, w1, w2, w3;
                aes128_mmo_4x_xmm(ctx->aes_rk_vtc,
                    _mm_loadu_si128(reinterpret_cast<const __m128i*>(p0 + 8)),
                    _mm_loadu_si128(reinterpret_cast<const __m128i*>(p1 + 8)),
                    _mm_loadu_si128(reinterpret_cast<const __m128i*>(p2 + 8)),
                    _mm_loadu_si128(reinterpret_cast<const __m128i*>(p3 + 8)), w0, w1, w2, w3);
                aes128_mmo_4x_xmm(ctx->aes_rk_vtc,
                    _mm_xor_si128(w0, _mm_set_epi64x(static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(p0 + 24)))),
                    _mm_xor_si128(w1, _mm_set_epi64x(static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(p1 + 24)))),
                    _mm_xor_si128(w2, _mm_set_epi64x(static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(p2 + 24)))),
                    _mm_xor_si128(w3, _mm_set_epi64x(static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(p3 + 24)))),
                    w0, w1, w2, w3);
                out_whitened_x0[i + 0u] = load_le64(p0) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(w0));
                out_whitened_x0[i + 1u] = load_le64(p1) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(w1));
                out_whitened_x0[i + 2u] = load_le64(p2) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(w2));
                out_whitened_x0[i + 3u] = load_le64(p3) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(w3));
            }
        }
        if (want_vtc) {
            __m128i v0, v1, v2, v3;
            aes128_mmo_4x_xmm(ctx->aes_rk_vtc, m0, m1, m2, m3, v0, v1, v2, v3);
            if (kb == 32u) {
                aes128_mmo_4x_xmm(ctx->aes_rk_vtc,
                    _mm_xor_si128(_mm_xor_si128(v0, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p0 + 16))), cxor128),
                    _mm_xor_si128(_mm_xor_si128(v1, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p1 + 16))), cxor128),
                    _mm_xor_si128(_mm_xor_si128(v2, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p2 + 16))), cxor128),
                    _mm_xor_si128(_mm_xor_si128(v3, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p3 + 16))), cxor128),
                    v0, v1, v2, v3);
            }
            const __m128i vs[4] = {v0, v1, v2, v3};
            for (size_t k = 0; k < 4u; ++k) {
                vtc128_add_u64(vtc_lo, vtc_hi,
                    static_cast<uint64_t>(_mm_cvtsi128_si64(vs[k])),
                    static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(vs[k], 8))), vtc_sign);
            }
        }
    }
    for (; i < count; ++i) {
        const uint8_t* p = ptr + i * kb;
        const __m128i m0 = load1(p);
        if (want_item) {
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
        }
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
    if (want_vtc) { *io_vtc_lo = vtc_lo; *io_vtc_hi = vtc_hi; }
}

OCELOT_NOINLINE void avx512_prf_eval_batch(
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
    } else {
        prf_aesni(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, io_vtc_lo, io_vtc_hi, vtc_sign);
    }
}

OCELOT_NOINLINE void avx512_splitmix64_step_batch(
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
    auto sq_n = [&](__m512i v, unsigned n) noexcept -> __m512i {
        for (unsigned r = 0; r < n; ++r) v = gf64_sqr_512(v, vlut);
        return v;
    };
    const __m512i a1  = _mm512_loadu_si512(a1_in);
    const __m512i a2  = gf64_mul_512(gf64_sqr_512(a1, vlut), a1, vlut);
    const __m512i a3  = gf64_mul_512(gf64_sqr_512(a2, vlut), a1, vlut);
    const __m512i a6  = gf64_mul_512(sq_n(a3, 3u), a3, vlut);
    const __m512i a7  = gf64_mul_512(gf64_sqr_512(a6, vlut), a1, vlut);
    const __m512i a14 = gf64_mul_512(sq_n(a7, 7u), a7, vlut);
    const __m512i a28 = gf64_mul_512(sq_n(a14, 14u), a14, vlut);
    const __m512i a56 = gf64_mul_512(sq_n(a28, 28u), a28, vlut);
    const __m512i a63 = gf64_mul_512(sq_n(a56, 7u), a7, vlut);
    _mm512_storeu_si512(out, gf64_sqr_512(a63, vlut));
}

OCELOT_NOINLINE void avx512_gf64_mul_batch(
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

OCELOT_NOINLINE void avx512_gf64_cube_batch(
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

OCELOT_NOINLINE void avx512_gf64_artin_schreier_batch(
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

OCELOT_NOINLINE void avx512_gf64_pinsketch_accum_d32(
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

OCELOT_NOINLINE void avx512_gf64_mul_scalar_xor_batch(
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

OCELOT_NOINLINE void avx512_cells_combine_homomorphic(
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
    avx512_prf_eval_batch(ctx, keys, count, lo, hi, tag, wx, vtc_lo, vtc_hi, vtc_sign);
}
static inline void tu_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, size_t n) noexcept {
    avx512_gf64_cube_batch(x, out_x3, n);
}
static inline void tu_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept {
    avx512_gf64_mul_batch(a, b, out, n);
}
static inline void tu_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t n, uint64_t syn[32]) noexcept {
    avx512_gf64_pinsketch_accum_d32(x, n, syn);
}
#include "ocelot_avx512_ingest_impl.hpp"
#undef OCELOT_A512_INGEST_INLINE

static inline void tu_v2_gf64_mul_batch(const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept { avx512_gf64_mul_batch(a, b, out, n); }
#define OCELOT_SYNC_ISA_AVX512 1
#include "ocelot_sync_generic_impl.hpp"
#undef OCELOT_SYNC_ISA_AVX512

static constexpr OcelotKernelTable kAvx512Kernels = {
    OCELOT_ISA_AVX512,
    "AVX512",
    &avx512_prf_eval_batch,
    &avx512_splitmix64_step_batch,
    &avx512_gf64_mul_batch,
    &avx512_gf64_cube_batch,
    &avx512_gf64_artin_schreier_batch,
    &avx512_gf64_pinsketch_accum_d32,
    &avx512_gf64_mul_scalar_xor_batch,
    &avx512_cells_combine_homomorphic,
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
static_assert(ocelot_kernel_table_complete(kAvx512Kernels), "kAvx512Kernels must populate all 19 kernel slots");

} // namespace avx512_impl
} // namespace

const OcelotKernelTable* ocelot_get_kernels_avx512() noexcept {
    return &avx512_impl::kAvx512Kernels;
}

} // namespace ocelot

#if defined(__clang__)
#  pragma clang attribute pop
#endif
#endif /* defined(__x86_64__) || defined(_M_X64) */
