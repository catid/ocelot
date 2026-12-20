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
#if defined(__GNUC__) && !defined(__clang__) && (__GNUC__ <= 12)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wuninitialized"
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif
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

#define OCELOT_VAES_BCAST_RK(rk_arr, r_idx) \
    _mm256_broadcastsi128_si256(_mm_loadu_si128(reinterpret_cast<const __m128i*>((rk_arr)[(r_idx)])))

#define OCELOT_VAES_ROUND4(s0, s1, s2, s3, rk_arr, r_idx) \
    do { \
        const __m256i kr_ = OCELOT_VAES_BCAST_RK(rk_arr, r_idx); \
        (s0) = _mm256_aesenc_epi128((s0), kr_); \
        (s1) = _mm256_aesenc_epi128((s1), kr_); \
        (s2) = _mm256_aesenc_epi128((s2), kr_); \
        (s3) = _mm256_aesenc_epi128((s3), kr_); \
    } while (0)

#define OCELOT_VAES_DUAL_ROUND8(s0, s1, s2, s3, v0, v1, v2, v3, rk_a, rk_b, r_idx) \
    do { \
        const __m256i ka_ = OCELOT_VAES_BCAST_RK(rk_a, r_idx); \
        (s0) = _mm256_aesenc_epi128((s0), ka_); \
        (s1) = _mm256_aesenc_epi128((s1), ka_); \
        (s2) = _mm256_aesenc_epi128((s2), ka_); \
        (s3) = _mm256_aesenc_epi128((s3), ka_); \
        const __m256i kb_ = OCELOT_VAES_BCAST_RK(rk_b, r_idx); \
        (v0) = _mm256_aesenc_epi128((v0), kb_); \
        (v1) = _mm256_aesenc_epi128((v1), kb_); \
        (v2) = _mm256_aesenc_epi128((v2), kb_); \
        (v3) = _mm256_aesenc_epi128((v3), kb_); \
    } while (0)

#define OCELOT_VAES_SAMEKEY_ROUND8(s0, s1, s2, s3, s4, s5, s6, s7, rk_arr, r_idx) \
    do { \
        const __m256i kr_ = OCELOT_VAES_BCAST_RK(rk_arr, r_idx); \
        (s0) = _mm256_aesenc_epi128((s0), kr_); \
        (s1) = _mm256_aesenc_epi128((s1), kr_); \
        (s2) = _mm256_aesenc_epi128((s2), kr_); \
        (s3) = _mm256_aesenc_epi128((s3), kr_); \
        (s4) = _mm256_aesenc_epi128((s4), kr_); \
        (s5) = _mm256_aesenc_epi128((s5), kr_); \
        (s6) = _mm256_aesenc_epi128((s6), kr_); \
        (s7) = _mm256_aesenc_epi128((s7), kr_); \
    } while (0)

static inline __attribute__((always_inline)) void aes128_enc8_raw_ymm(
    const uint8_t rk_in[11][16],
    __m256i& s0, __m256i& s1, __m256i& s2, __m256i& s3,
    __m256i& s4, __m256i& s5, __m256i& s6, __m256i& s7) noexcept {
    const uint8_t (*rk)[16] = rk_in;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : "+r"(rk));
#endif
    const __m256i k0 = OCELOT_VAES_BCAST_RK(rk, 0);
    s0 = _mm256_xor_si256(s0, k0); s1 = _mm256_xor_si256(s1, k0);
    s2 = _mm256_xor_si256(s2, k0); s3 = _mm256_xor_si256(s3, k0);
    s4 = _mm256_xor_si256(s4, k0); s5 = _mm256_xor_si256(s5, k0);
    s6 = _mm256_xor_si256(s6, k0); s7 = _mm256_xor_si256(s7, k0);
    OCELOT_VAES_SAMEKEY_ROUND8(s0, s1, s2, s3, s4, s5, s6, s7, rk, 1);
    OCELOT_VAES_SAMEKEY_ROUND8(s0, s1, s2, s3, s4, s5, s6, s7, rk, 2);
    OCELOT_VAES_SAMEKEY_ROUND8(s0, s1, s2, s3, s4, s5, s6, s7, rk, 3);
    OCELOT_VAES_SAMEKEY_ROUND8(s0, s1, s2, s3, s4, s5, s6, s7, rk, 4);
    OCELOT_VAES_SAMEKEY_ROUND8(s0, s1, s2, s3, s4, s5, s6, s7, rk, 5);
    OCELOT_VAES_SAMEKEY_ROUND8(s0, s1, s2, s3, s4, s5, s6, s7, rk, 6);
    OCELOT_VAES_SAMEKEY_ROUND8(s0, s1, s2, s3, s4, s5, s6, s7, rk, 7);
    OCELOT_VAES_SAMEKEY_ROUND8(s0, s1, s2, s3, s4, s5, s6, s7, rk, 8);
    OCELOT_VAES_SAMEKEY_ROUND8(s0, s1, s2, s3, s4, s5, s6, s7, rk, 9);
    const __m256i k10 = OCELOT_VAES_BCAST_RK(rk, 10);
    s0 = _mm256_aesenclast_epi128(s0, k10); s1 = _mm256_aesenclast_epi128(s1, k10);
    s2 = _mm256_aesenclast_epi128(s2, k10); s3 = _mm256_aesenclast_epi128(s3, k10);
    s4 = _mm256_aesenclast_epi128(s4, k10); s5 = _mm256_aesenclast_epi128(s5, k10);
    s6 = _mm256_aesenclast_epi128(s6, k10); s7 = _mm256_aesenclast_epi128(s7, k10);
}

static inline __attribute__((always_inline)) void aes128_enc_xor_8x_ymm(
    const uint8_t rk_in[11][16],
    __m256i in0, __m256i in1, __m256i in2, __m256i in3,
    __m256i feed0, __m256i feed1, __m256i feed2, __m256i feed3,
    __m256i& o0, __m256i& o1, __m256i& o2, __m256i& o3) noexcept {
    const uint8_t (*rk)[16] = rk_in;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : "+r"(rk));
#endif
    const __m256i k0 = OCELOT_VAES_BCAST_RK(rk, 0);
    __m256i s0 = _mm256_xor_si256(in0, k0);
    __m256i s1 = _mm256_xor_si256(in1, k0);
    __m256i s2 = _mm256_xor_si256(in2, k0);
    __m256i s3 = _mm256_xor_si256(in3, k0);
    OCELOT_VAES_ROUND4(s0, s1, s2, s3, rk, 1);
    OCELOT_VAES_ROUND4(s0, s1, s2, s3, rk, 2);
    OCELOT_VAES_ROUND4(s0, s1, s2, s3, rk, 3);
    OCELOT_VAES_ROUND4(s0, s1, s2, s3, rk, 4);
    OCELOT_VAES_ROUND4(s0, s1, s2, s3, rk, 5);
    OCELOT_VAES_ROUND4(s0, s1, s2, s3, rk, 6);
    OCELOT_VAES_ROUND4(s0, s1, s2, s3, rk, 7);
    OCELOT_VAES_ROUND4(s0, s1, s2, s3, rk, 8);
    OCELOT_VAES_ROUND4(s0, s1, s2, s3, rk, 9);
    const __m256i k10 = OCELOT_VAES_BCAST_RK(rk, 10);
    o0 = _mm256_xor_si256(_mm256_aesenclast_epi128(s0, k10), feed0);
    o1 = _mm256_xor_si256(_mm256_aesenclast_epi128(s1, k10), feed1);
    o2 = _mm256_xor_si256(_mm256_aesenclast_epi128(s2, k10), feed2);
    o3 = _mm256_xor_si256(_mm256_aesenclast_epi128(s3, k10), feed3);
}

/* ==========================================================================
 * 3. 4-Stream YMM SipHash-2-4-128 & Fused 1-Pass Zero-Spill 8/16-Stream VAES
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

#if defined(__GNUC__) && !defined(__clang__)
#  define OCELOT_NOVEC_ATTR __attribute__((optimize("no-tree-vectorize")))
#else
#  define OCELOT_NOVEC_ATTR
#endif

static inline __m256i load_sip_word4_ymm(
    const uint8_t* ptr, size_t base, size_t n, uint32_t kb, uint32_t word_off) noexcept {
    const uint64_t w0 = load_le64(ptr + (base + 0u) * kb + word_off);
    const uint64_t w1 = (n > 1u) ? load_le64(ptr + (base + 1u) * kb + word_off) : 0ULL;
    const uint64_t w2 = (n > 2u) ? load_le64(ptr + (base + 2u) * kb + word_off) : 0ULL;
    const uint64_t w3 = (n > 3u) ? load_le64(ptr + (base + 3u) * kb + word_off) : 0ULL;
    return _mm256_set_epi64x(static_cast<long long>(w3), static_cast<long long>(w2),
                             static_cast<long long>(w1), static_cast<long long>(w0));
}

static inline __m256i load_sip_kb4_tail_ymm(const uint8_t* ptr, size_t base, size_t n) noexcept {
    constexpr uint64_t kTag4 = 4ULL << 56;
    const uint64_t w0 = static_cast<uint64_t>(load_le32(ptr + (base + 0u) * 4u)) | kTag4;
    const uint64_t w1 = (n > 1u) ? (static_cast<uint64_t>(load_le32(ptr + (base + 1u) * 4u)) | kTag4) : kTag4;
    const uint64_t w2 = (n > 2u) ? (static_cast<uint64_t>(load_le32(ptr + (base + 2u) * 4u)) | kTag4) : kTag4;
    const uint64_t w3 = (n > 3u) ? (static_cast<uint64_t>(load_le32(ptr + (base + 3u) * 4u)) | kTag4) : kTag4;
    return _mm256_set_epi64x(static_cast<long long>(w3), static_cast<long long>(w2),
                             static_cast<long long>(w1), static_cast<long long>(w0));
}

static inline __attribute__((always_inline)) void extract_ymm_u64x4(
    __m256i v, uint64_t out4[4]) noexcept {
    const __m128i lo = _mm256_castsi256_si128(v);
    const __m128i hi = _mm256_extracti128_si256(v, 1);
    out4[0] = static_cast<uint64_t>(_mm_cvtsi128_si64(lo));
    out4[1] = static_cast<uint64_t>(_mm_extract_epi64(lo, 1));
    out4[2] = static_cast<uint64_t>(_mm_cvtsi128_si64(hi));
    out4[3] = static_cast<uint64_t>(_mm_extract_epi64(hi, 1));
}

static inline __attribute__((always_inline)) void sip_absorb_ymm(
    __m256i& v0, __m256i& v1, __m256i& v2, __m256i& v3, __m256i m) noexcept {
    v3 = _mm256_xor_si256(v3, m);
    sipround_ymm(v0, v1, v2, v3);
    sipround_ymm(v0, v1, v2, v3);
    v0 = _mm256_xor_si256(v0, m);
}

OCELOT_NOINLINE static void siphash24_128_chunk4_ymm(
    uint64_t k0, uint64_t k1, const uint8_t* ptr, size_t i, size_t n, uint32_t kb,
    uint64_t out_lo4[4], uint64_t out_hi4[4]) noexcept {
    __m256i v0 = _mm256_set1_epi64x(static_cast<long long>(0x736f6d6570736575ULL ^ k0));
    __m256i v1 = _mm256_set1_epi64x(static_cast<long long>(0x646f72616e646f6dULL ^ k1 ^ 0xEEULL));
    __m256i v2 = _mm256_set1_epi64x(static_cast<long long>(0x6c7967656e657261ULL ^ k0));
    __m256i v3 = _mm256_set1_epi64x(static_cast<long long>(0x7465646279746573ULL ^ k1));
    if (kb == 4u) {
        sip_absorb_ymm(v0, v1, v2, v3, load_sip_kb4_tail_ymm(ptr, i, n));
    } else {
        sip_absorb_ymm(v0, v1, v2, v3, load_sip_word4_ymm(ptr, i, n, kb, 0u));
        if (kb >= 16u) sip_absorb_ymm(v0, v1, v2, v3, load_sip_word4_ymm(ptr, i, n, kb, 8u));
        if (kb == 32u) {
            sip_absorb_ymm(v0, v1, v2, v3, load_sip_word4_ymm(ptr, i, n, kb, 16u));
            sip_absorb_ymm(v0, v1, v2, v3, load_sip_word4_ymm(ptr, i, n, kb, 24u));
        }
        sip_absorb_ymm(v0, v1, v2, v3, _mm256_set1_epi64x(static_cast<long long>(static_cast<uint64_t>(kb) << 56)));
    }
    v2 = _mm256_xor_si256(v2, _mm256_set1_epi64x(0xEELL));
    sipround_ymm(v0, v1, v2, v3);
    sipround_ymm(v0, v1, v2, v3);
    sipround_ymm(v0, v1, v2, v3);
    sipround_ymm(v0, v1, v2, v3);
    extract_ymm_u64x4(_mm256_xor_si256(_mm256_xor_si256(v0, v1), _mm256_xor_si256(v2, v3)), out_lo4);
    v1 = _mm256_xor_si256(v1, _mm256_set1_epi64x(0xDDLL));
    sipround_ymm(v0, v1, v2, v3);
    sipround_ymm(v0, v1, v2, v3);
    sipround_ymm(v0, v1, v2, v3);
    sipround_ymm(v0, v1, v2, v3);
    extract_ymm_u64x4(_mm256_xor_si256(_mm256_xor_si256(v0, v1), _mm256_xor_si256(v2, v3)), out_hi4);
}

OCELOT_NOINLINE static void siphash24_mix_chunk4_ymm(
    uint64_t k0, uint64_t k1, const uint8_t* ptr, size_t i, size_t n, uint32_t kb,
    uint64_t out_m4[4]) noexcept {
    __m256i v0 = _mm256_set1_epi64x(static_cast<long long>(0x736f6d6570736575ULL ^ k0));
    __m256i v1 = _mm256_set1_epi64x(static_cast<long long>(0x646f72616e646f6dULL ^ k1));
    __m256i v2 = _mm256_set1_epi64x(static_cast<long long>(0x6c7967656e657261ULL ^ k0));
    __m256i v3 = _mm256_set1_epi64x(static_cast<long long>(0x7465646279746573ULL ^ k1));
    sip_absorb_ymm(v0, v1, v2, v3, load_sip_word4_ymm(ptr, i, n, kb, 8u));
    if (kb == 32u) {
        sip_absorb_ymm(v0, v1, v2, v3, load_sip_word4_ymm(ptr, i, n, kb, 16u));
        sip_absorb_ymm(v0, v1, v2, v3, load_sip_word4_ymm(ptr, i, n, kb, 24u));
    }
    sip_absorb_ymm(v0, v1, v2, v3, _mm256_set1_epi64x(static_cast<long long>(static_cast<uint64_t>(kb - 8u) << 56)));
    v2 = _mm256_xor_si256(v2, _mm256_set1_epi64x(0xFFLL));
    sipround_ymm(v0, v1, v2, v3);
    sipround_ymm(v0, v1, v2, v3);
    sipround_ymm(v0, v1, v2, v3);
    sipround_ymm(v0, v1, v2, v3);
    extract_ymm_u64x4(_mm256_xor_si256(_mm256_xor_si256(v0, v1), _mm256_xor_si256(v2, v3)), out_m4);
}

OCELOT_NOINLINE OCELOT_NOVEC_ATTR static void prf_sip_item_pass_ymm(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi, uint32_t* out_tag32_odd) noexcept {
    const uint32_t kb = ctx->key_bytes;
    for (size_t i = 0; i < count; ) {
        const size_t n = (count - i >= 4u) ? 4u : (count - i);
        uint64_t lo4[4], hi4[4];
        siphash24_128_chunk4_ymm(ctx->sip_item_k0, ctx->sip_item_k1, ptr, i, n, kb, lo4, hi4);
#if defined(__clang__)
        #pragma clang loop vectorize(disable) interleave(disable)
#endif
        for (size_t j = 0; j < n; ++j) {
            if (out_prng_lo) out_prng_lo[i + j] = lo4[j];
            if (out_prng_hi) out_prng_hi[i + j] = hi4[j] | 1ULL;
            if (out_tag32_odd) out_tag32_odd[i + j] = static_cast<uint32_t>(hi4[j] >> 32) | 1u;
        }
        i += n;
    }
}

OCELOT_NOINLINE OCELOT_NOVEC_ATTR static void prf_sip_whiten_pass_ymm(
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
    for (size_t i = 0; i < count; ) {
        const size_t n = (count - i >= 4u) ? 4u : (count - i);
        uint64_t m4[4];
        siphash24_mix_chunk4_ymm(ctx->sip_mix_k0, ctx->sip_mix_k1, ptr, i, n, kb, m4);
#if defined(__clang__)
        #pragma clang loop vectorize(disable) interleave(disable)
#endif
        for (size_t j = 0; j < n; ++j) {
            out_whitened_x0[i + j] = load_le64(ptr + (i + j) * kb) ^ m4[j];
        }
        i += n;
    }
}

OCELOT_NOINLINE OCELOT_NOVEC_ATTR static void prf_sip_vtc_pass_ymm(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t& vtc_lo, uint64_t& vtc_hi, int32_t vtc_sign) noexcept {
    const uint32_t kb = ctx->key_bytes;
    for (size_t i = 0; i < count; ) {
        const size_t n = (count - i >= 4u) ? 4u : (count - i);
        uint64_t lo4[4], hi4[4];
        siphash24_128_chunk4_ymm(ctx->sip_vtc_k0, ctx->sip_vtc_k1, ptr, i, n, kb, lo4, hi4);
#if defined(__clang__)
        #pragma clang loop vectorize(disable) interleave(disable)
#endif
        for (size_t j = 0; j < n; ++j) {
            vtc128_add_u64(vtc_lo, vtc_hi, lo4[j], hi4[j], vtc_sign);
        }
        i += n;
    }
}
#undef OCELOT_NOVEC_ATTR

static inline __attribute__((always_inline)) __m256i load_2_m0_32b_ymm(const uint8_t* p) noexcept {
    return _mm256_set_m128i(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 32u)),
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 0u)));
}

static inline __attribute__((always_inline)) __m256i load_2_m1_32b_ymm(const uint8_t* p) noexcept {
    return _mm256_set_m128i(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 48u)),
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 16u)));
}

static inline __attribute__((always_inline)) __m256i load_2_bw0_32b_ymm(const uint8_t* p) noexcept {
    return _mm256_set_m128i(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 40u)),
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 8u)));
}

static inline __attribute__((always_inline)) __m256i load_2_p1_32b_ymm(const uint8_t* p) noexcept {
    uint64_t pad = kFeistelPadConst;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : "+r"(pad));
#endif
    return _mm256_set_epi64x(
        static_cast<long long>(pad), static_cast<long long>(load_le64(p + 56u)),
        static_cast<long long>(pad), static_cast<long long>(load_le64(p + 24u)));
}

static inline __attribute__((always_inline)) __m256i zero_ymm_a2g() noexcept {
#if defined(__GNUC__) || defined(__clang__)
    __m256i z;
    __asm__ volatile("vpxor %0, %0, %0" : "=x"(z));
    return z;
#else
    return _mm256_setzero_si256();
#endif
}

static inline __attribute__((always_inline)) __m256i ones_ymm_a2g() noexcept {
#if defined(__GNUC__) || defined(__clang__)
    __m256i o;
    __asm__ volatile("vpcmpeqd %0, %0, %0" : "=x"(o));
    return o;
#else
    return _mm256_set1_epi32(-1);
#endif
}

static inline __attribute__((always_inline)) const OcelotPrfCtx* opaque_prf_ctx_a2g(const OcelotPrfCtx* c) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : "+r"(c));
#endif
    return c;
}

static inline __attribute__((always_inline)) void emit_8x128_prng_vec_ymm(
    size_t i, __m256i h0, __m256i h1, __m256i h2, __m256i h3,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi, uint32_t* out_tag32_odd) noexcept {
    const __m256i plo0 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(h0, h1), 0xD8);
    const __m256i phi0 = _mm256_permute4x64_epi64(_mm256_unpackhi_epi64(h0, h1), 0xD8);
    const __m256i plo1 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(h2, h3), 0xD8);
    const __m256i phi1 = _mm256_permute4x64_epi64(_mm256_unpackhi_epi64(h2, h3), 0xD8);
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_prng_lo + i + 0u), plo0);
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_prng_lo + i + 4u), plo1);
    const __m256i all1 = ones_ymm_a2g();
    const __m256i one64 = _mm256_srli_epi64(all1, 63);
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_prng_hi + i + 0u), _mm256_or_si256(phi0, one64));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_prng_hi + i + 4u), _mm256_or_si256(phi1, one64));
    const __m256i tsh = _mm256_castps_si256(
        _mm256_shuffle_ps(_mm256_castsi256_ps(phi0), _mm256_castsi256_ps(phi1), 0xDD));
    const __m256i one32 = _mm256_srli_epi32(all1, 31);
    const __m256i tags8 = _mm256_or_si256(_mm256_permute4x64_epi64(tsh, 0xD8), one32);
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_tag32_odd + i), tags8);
}

static inline __attribute__((always_inline)) void accum_vtc_8x128_pos(
    uint64_t& vlo, uint64_t& vhi, __m256i v0, __m256i v1, __m256i v2, __m256i v3) noexcept {
    auto add2 = [&](__m256i vv) noexcept {
        const __m128i lo = _mm256_castsi256_si128(vv);
        const __m128i hi = _mm256_extracti128_si256(vv, 1);
        const uint64_t a0 = static_cast<uint64_t>(_mm_cvtsi128_si64(lo));
        const uint64_t a1 = static_cast<uint64_t>(_mm_extract_epi64(lo, 1));
        const uint64_t b0 = static_cast<uint64_t>(_mm_cvtsi128_si64(hi));
        const uint64_t b1 = static_cast<uint64_t>(_mm_extract_epi64(hi, 1));
        const uint64_t n0 = vlo + a0;
        vhi += a1 + static_cast<uint64_t>(n0 < vlo);
        const uint64_t n1 = n0 + b0;
        vhi += b1 + static_cast<uint64_t>(n1 < n0);
        vlo = n1;
    };
    add2(v0); add2(v1); add2(v2); add2(v3);
}

static inline __attribute__((always_inline)) void accum_vtc_8x128_neg(
    uint64_t& vlo, uint64_t& vhi, __m256i v0, __m256i v1, __m256i v2, __m256i v3) noexcept {
    auto sub2 = [&](__m256i vv) noexcept {
        const __m128i lo = _mm256_castsi256_si128(vv);
        const __m128i hi = _mm256_extracti128_si256(vv, 1);
        const uint64_t a0 = static_cast<uint64_t>(_mm_cvtsi128_si64(lo));
        const uint64_t a1 = static_cast<uint64_t>(_mm_extract_epi64(lo, 1));
        const uint64_t b0 = static_cast<uint64_t>(_mm_cvtsi128_si64(hi));
        const uint64_t b1 = static_cast<uint64_t>(_mm_extract_epi64(hi, 1));
        const uint64_t brw0 = static_cast<uint64_t>(vlo < a0);
        const uint64_t n0 = vlo - a0;
        vhi -= a1 + brw0;
        const uint64_t brw1 = static_cast<uint64_t>(n0 < b0);
        vlo = n0 - b0;
        vhi -= b1 + brw1;
    };
    sub2(v0); sub2(v1); sub2(v2); sub2(v3);
}

alignas(16) static constexpr uint64_t kVtcChainXor128_a2g[2] = {kVtcChainXorLo, kVtcChainXorHi};

#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_A2G_FENCE_P(ptr_var) __asm__ volatile("" : "+r"(ptr_var))
#  define OCELOT_A2G_PAIR_DONE(a, b, ptr_var) __asm__ volatile("" : "+x"(a), "+x"(b), "+r"(ptr_var))
#else
#  define OCELOT_A2G_FENCE_P(ptr_var) ((void)0)
#  define OCELOT_A2G_PAIR_DONE(a, b, ptr_var) ((void)0)
#endif

/* 1-Pass L1-Fused 16-Key Same-Key 8-Chain VAES Fast Path for 8-Byte Keys (`<= 10` live %ymm, 0 spills!) */
OCELOT_NOINLINE static size_t prf_vaes_8b_full_a2g(
    const OcelotPrfCtx* __restrict__ ctx, const uint8_t* __restrict__ ptr, size_t count,
    uint64_t* __restrict__ out_prng_lo, uint64_t* __restrict__ out_prng_hi,
    uint32_t* __restrict__ out_tag32_odd, uint64_t* __restrict__ out_whitened_x0,
    uint64_t& vtc_lo, uint64_t& vtc_hi, int32_t vtc_sign) noexcept {
    uint64_t vlo = vtc_lo, vhi = vtc_hi;
    const bool pos = (vtc_sign >= 0);
    size_t i = 0;
#if defined(__clang__)
    #pragma clang loop unroll(disable) vectorize(disable) interleave(disable)
#elif defined(__GNUC__)
    #pragma GCC unroll 1
#endif
    for (; i + 16u <= count; i += 16u) {
        const OcelotPrfCtx* c = opaque_prf_ctx_a2g(ctx);
        const uint8_t* p = ptr + i * 8u;

        /* Stage 1: 16-key Item PRNG (`rk1`, 8 YMM chains, 11 key broadcasts) + whitened_x0 copy */
        {
            __m256i s0, s1, s2, s3, s4, s5, s6, s7;
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i k0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 0u));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 0u), k0);
                const __m256i p0 = _mm256_permute4x64_epi64(k0, 0xD8);
                s0 = _mm256_unpacklo_epi64(p0, z);
                s1 = _mm256_unpackhi_epi64(p0, z);
            }
            OCELOT_A2G_PAIR_DONE(s0, s1, p);
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i k1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 32u));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 4u), k1);
                const __m256i p1 = _mm256_permute4x64_epi64(k1, 0xD8);
                s2 = _mm256_unpacklo_epi64(p1, z);
                s3 = _mm256_unpackhi_epi64(p1, z);
            }
            OCELOT_A2G_PAIR_DONE(s2, s3, p);
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i k2 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 64u));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 8u), k2);
                const __m256i p2 = _mm256_permute4x64_epi64(k2, 0xD8);
                s4 = _mm256_unpacklo_epi64(p2, z);
                s5 = _mm256_unpackhi_epi64(p2, z);
            }
            OCELOT_A2G_PAIR_DONE(s4, s5, p);
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i k3 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 96u));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 12u), k3);
                const __m256i p3 = _mm256_permute4x64_epi64(k3, 0xD8);
                s6 = _mm256_unpacklo_epi64(p3, z);
                s7 = _mm256_unpackhi_epi64(p3, z);
            }
            OCELOT_A2G_PAIR_DONE(s6, s7, p);

            aes128_enc8_raw_ymm(c->aes_rk1, s0, s1, s2, s3, s4, s5, s6, s7);

#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+x"(s0), "+x"(s1), "+x"(s2), "+x"(s3), "+r"(p));
            __asm__ volatile("" : "+x"(s4), "+x"(s5), "+x"(s6), "+x"(s7));
#endif
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i p0 = _mm256_permute4x64_epi64(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 0u)), 0xD8);
                s0 = _mm256_xor_si256(s0, _mm256_unpacklo_epi64(p0, z));
                s1 = _mm256_xor_si256(s1, _mm256_unpackhi_epi64(p0, z));
            }
            OCELOT_A2G_PAIR_DONE(s0, s1, p);
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i p1 = _mm256_permute4x64_epi64(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 32u)), 0xD8);
                s2 = _mm256_xor_si256(s2, _mm256_unpacklo_epi64(p1, z));
                s3 = _mm256_xor_si256(s3, _mm256_unpackhi_epi64(p1, z));
            }
            OCELOT_A2G_PAIR_DONE(s2, s3, p);
            emit_8x128_prng_vec_ymm(i + 0u, s0, s1, s2, s3, out_prng_lo, out_prng_hi, out_tag32_odd);

            OCELOT_A2G_FENCE_P(p);
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i p2 = _mm256_permute4x64_epi64(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 64u)), 0xD8);
                s4 = _mm256_xor_si256(s4, _mm256_unpacklo_epi64(p2, z));
                s5 = _mm256_xor_si256(s5, _mm256_unpackhi_epi64(p2, z));
            }
            OCELOT_A2G_PAIR_DONE(s4, s5, p);
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i p3 = _mm256_permute4x64_epi64(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 96u)), 0xD8);
                s6 = _mm256_xor_si256(s6, _mm256_unpacklo_epi64(p3, z));
                s7 = _mm256_xor_si256(s7, _mm256_unpackhi_epi64(p3, z));
            }
            OCELOT_A2G_PAIR_DONE(s6, s7, p);
            emit_8x128_prng_vec_ymm(i + 8u, s4, s5, s6, s7, out_prng_lo, out_prng_hi, out_tag32_odd);
        }

#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(p), "+r"(c));
#endif

        /* Stage 2: 16-key VTC (`rk_vtc`, 8 YMM chains, 11 key broadcasts) */
        {
            __m256i v0, v1, v2, v3, v4, v5, v6, v7;
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i p0 = _mm256_permute4x64_epi64(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 0u)), 0xD8);
                v0 = _mm256_unpacklo_epi64(p0, z);
                v1 = _mm256_unpackhi_epi64(p0, z);
            }
            OCELOT_A2G_PAIR_DONE(v0, v1, p);
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i p1 = _mm256_permute4x64_epi64(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 32u)), 0xD8);
                v2 = _mm256_unpacklo_epi64(p1, z);
                v3 = _mm256_unpackhi_epi64(p1, z);
            }
            OCELOT_A2G_PAIR_DONE(v2, v3, p);
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i p2 = _mm256_permute4x64_epi64(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 64u)), 0xD8);
                v4 = _mm256_unpacklo_epi64(p2, z);
                v5 = _mm256_unpackhi_epi64(p2, z);
            }
            OCELOT_A2G_PAIR_DONE(v4, v5, p);
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i p3 = _mm256_permute4x64_epi64(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 96u)), 0xD8);
                v6 = _mm256_unpacklo_epi64(p3, z);
                v7 = _mm256_unpackhi_epi64(p3, z);
            }
            OCELOT_A2G_PAIR_DONE(v6, v7, p);

            aes128_enc8_raw_ymm(c->aes_rk_vtc, v0, v1, v2, v3, v4, v5, v6, v7);

#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+x"(v0), "+x"(v1), "+x"(v2), "+x"(v3), "+r"(p));
            __asm__ volatile("" : "+x"(v4), "+x"(v5), "+x"(v6), "+x"(v7));
#endif
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i p0 = _mm256_permute4x64_epi64(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 0u)), 0xD8);
                v0 = _mm256_xor_si256(v0, _mm256_unpacklo_epi64(p0, z));
                v1 = _mm256_xor_si256(v1, _mm256_unpackhi_epi64(p0, z));
            }
            OCELOT_A2G_PAIR_DONE(v0, v1, p);
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i p1 = _mm256_permute4x64_epi64(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 32u)), 0xD8);
                v2 = _mm256_xor_si256(v2, _mm256_unpacklo_epi64(p1, z));
                v3 = _mm256_xor_si256(v3, _mm256_unpackhi_epi64(p1, z));
            }
            OCELOT_A2G_PAIR_DONE(v2, v3, p);
            if (pos) accum_vtc_8x128_pos(vlo, vhi, v0, v1, v2, v3);
            else     accum_vtc_8x128_neg(vlo, vhi, v0, v1, v2, v3);

            OCELOT_A2G_FENCE_P(p);
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i p2 = _mm256_permute4x64_epi64(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 64u)), 0xD8);
                v4 = _mm256_xor_si256(v4, _mm256_unpacklo_epi64(p2, z));
                v5 = _mm256_xor_si256(v5, _mm256_unpackhi_epi64(p2, z));
            }
            OCELOT_A2G_PAIR_DONE(v4, v5, p);
            {
                const __m256i z = zero_ymm_a2g();
                const __m256i p3 = _mm256_permute4x64_epi64(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 96u)), 0xD8);
                v6 = _mm256_xor_si256(v6, _mm256_unpacklo_epi64(p3, z));
                v7 = _mm256_xor_si256(v7, _mm256_unpackhi_epi64(p3, z));
            }
            OCELOT_A2G_PAIR_DONE(v6, v7, p);
            if (pos) accum_vtc_8x128_pos(vlo, vhi, v4, v5, v6, v7);
            else     accum_vtc_8x128_neg(vlo, vhi, v4, v5, v6, v7);
        }
    }

    if (i + 8u <= count) {
        const OcelotPrfCtx* c = opaque_prf_ctx_a2g(ctx);
        const uint8_t* p = ptr + i * 8u;
        __m256i s0, s1, s2, s3, v0, v1, v2, v3;
        {
            const __m256i ka0 = OCELOT_VAES_BCAST_RK(c->aes_rk1, 0);
            const __m256i kb0 = OCELOT_VAES_BCAST_RK(c->aes_rk_vtc, 0);
            const __m256i z = zero_ymm_a2g();
            const __m256i k0123 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 0u));
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 0u), k0123);
            const __m256i p0123 = _mm256_permute4x64_epi64(k0123, 0xD8);
            const __m256i m0 = _mm256_unpacklo_epi64(p0123, z);
            const __m256i m1 = _mm256_unpackhi_epi64(p0123, z);
            s0 = _mm256_xor_si256(m0, ka0); s1 = _mm256_xor_si256(m1, ka0);
            v0 = _mm256_xor_si256(m0, kb0); v1 = _mm256_xor_si256(m1, kb0);
        }
        OCELOT_A2G_PAIR_DONE(s0, s1, p);
        OCELOT_A2G_PAIR_DONE(v0, v1, p);
        {
            const __m256i ka0 = OCELOT_VAES_BCAST_RK(c->aes_rk1, 0);
            const __m256i kb0 = OCELOT_VAES_BCAST_RK(c->aes_rk_vtc, 0);
            const __m256i z = zero_ymm_a2g();
            const __m256i k4567 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 32u));
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 4u), k4567);
            const __m256i p4567 = _mm256_permute4x64_epi64(k4567, 0xD8);
            const __m256i m2 = _mm256_unpacklo_epi64(p4567, z);
            const __m256i m3 = _mm256_unpackhi_epi64(p4567, z);
            s2 = _mm256_xor_si256(m2, ka0); s3 = _mm256_xor_si256(m3, ka0);
            v2 = _mm256_xor_si256(m2, kb0); v3 = _mm256_xor_si256(m3, kb0);
        }
        OCELOT_A2G_PAIR_DONE(s2, s3, p);
        OCELOT_A2G_PAIR_DONE(v2, v3, p);
        OCELOT_VAES_DUAL_ROUND8(s0, s1, s2, s3, v0, v1, v2, v3, c->aes_rk1, c->aes_rk_vtc, 1);
        OCELOT_VAES_DUAL_ROUND8(s0, s1, s2, s3, v0, v1, v2, v3, c->aes_rk1, c->aes_rk_vtc, 2);
        OCELOT_VAES_DUAL_ROUND8(s0, s1, s2, s3, v0, v1, v2, v3, c->aes_rk1, c->aes_rk_vtc, 3);
        OCELOT_VAES_DUAL_ROUND8(s0, s1, s2, s3, v0, v1, v2, v3, c->aes_rk1, c->aes_rk_vtc, 4);
        OCELOT_VAES_DUAL_ROUND8(s0, s1, s2, s3, v0, v1, v2, v3, c->aes_rk1, c->aes_rk_vtc, 5);
        OCELOT_VAES_DUAL_ROUND8(s0, s1, s2, s3, v0, v1, v2, v3, c->aes_rk1, c->aes_rk_vtc, 6);
        OCELOT_VAES_DUAL_ROUND8(s0, s1, s2, s3, v0, v1, v2, v3, c->aes_rk1, c->aes_rk_vtc, 7);
        OCELOT_VAES_DUAL_ROUND8(s0, s1, s2, s3, v0, v1, v2, v3, c->aes_rk1, c->aes_rk_vtc, 8);
        OCELOT_VAES_DUAL_ROUND8(s0, s1, s2, s3, v0, v1, v2, v3, c->aes_rk1, c->aes_rk_vtc, 9);
        {
            const __m256i ka10 = OCELOT_VAES_BCAST_RK(c->aes_rk1, 10);
            s0 = _mm256_aesenclast_epi128(s0, ka10); s1 = _mm256_aesenclast_epi128(s1, ka10);
            s2 = _mm256_aesenclast_epi128(s2, ka10); s3 = _mm256_aesenclast_epi128(s3, ka10);
            const __m256i kb10 = OCELOT_VAES_BCAST_RK(c->aes_rk_vtc, 10);
            v0 = _mm256_aesenclast_epi128(v0, kb10); v1 = _mm256_aesenclast_epi128(v1, kb10);
            v2 = _mm256_aesenclast_epi128(v2, kb10); v3 = _mm256_aesenclast_epi128(v3, kb10);
        }
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+x"(s0), "+x"(s1), "+x"(s2), "+x"(s3), "+r"(p));
        __asm__ volatile("" : "+x"(v0), "+x"(v1), "+x"(v2), "+x"(v3));
#endif
        {
            const __m256i z = zero_ymm_a2g();
            const __m256i p0123 = _mm256_permute4x64_epi64(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 0u)), 0xD8);
            const __m256i m0 = _mm256_unpacklo_epi64(p0123, z);
            const __m256i m1 = _mm256_unpackhi_epi64(p0123, z);
            s0 = _mm256_xor_si256(s0, m0); s1 = _mm256_xor_si256(s1, m1);
            v0 = _mm256_xor_si256(v0, m0); v1 = _mm256_xor_si256(v1, m1);
        }
        OCELOT_A2G_PAIR_DONE(s0, s1, p);
        OCELOT_A2G_PAIR_DONE(v0, v1, p);
        {
            const __m256i z = zero_ymm_a2g();
            const __m256i p4567 = _mm256_permute4x64_epi64(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 32u)), 0xD8);
            const __m256i m2 = _mm256_unpacklo_epi64(p4567, z);
            const __m256i m3 = _mm256_unpackhi_epi64(p4567, z);
            s2 = _mm256_xor_si256(s2, m2); s3 = _mm256_xor_si256(s3, m3);
            v2 = _mm256_xor_si256(v2, m2); v3 = _mm256_xor_si256(v3, m3);
        }
        OCELOT_A2G_PAIR_DONE(s2, s3, p);
        OCELOT_A2G_PAIR_DONE(v2, v3, p);
        emit_8x128_prng_vec_ymm(i, s0, s1, s2, s3, out_prng_lo, out_prng_hi, out_tag32_odd);
        if (pos) accum_vtc_8x128_pos(vlo, vhi, v0, v1, v2, v3);
        else     accum_vtc_8x128_neg(vlo, vhi, v0, v1, v2, v3);
        i += 8u;
    }

    vtc_lo = vlo;
    vtc_hi = vhi;
    return i;
}

/* 1-Pass L1-Fused 16-Key Same-Key 8-Chain VAES Fast Path for 32-Byte Keys (`<= 11` live %ymm, 0 spills!) */
OCELOT_NOINLINE static size_t prf_vaes_32b_full_a2g(
    const OcelotPrfCtx* __restrict__ ctx, const uint8_t* __restrict__ ptr, size_t count,
    uint64_t* __restrict__ out_prng_lo, uint64_t* __restrict__ out_prng_hi,
    uint32_t* __restrict__ out_tag32_odd, uint64_t* __restrict__ out_whitened_x0,
    uint64_t& vtc_lo, uint64_t& vtc_hi, int32_t vtc_sign) noexcept {
    uint64_t vlo = vtc_lo, vhi = vtc_hi;
    const bool pos = (vtc_sign >= 0);
    size_t i = 0;
#if defined(__clang__)
    #pragma clang loop unroll(disable) vectorize(disable) interleave(disable)
#elif defined(__GNUC__)
    #pragma GCC unroll 1
#endif
    for (; i + 16u <= count; i += 16u) {
        const OcelotPrfCtx* c = opaque_prf_ctx_a2g(ctx);
        const uint8_t* p = ptr + i * 32u;

        /* Stage 1: 16-key VTC (`rk_vtc` -> `rk_vtc`, 8 YMM chains, uses out_prng_lo/hi L1D scratch before Stage 2) */
        {
            __m256i v0 = load_2_m0_32b_ymm(p + 0u);
            __m256i v1 = load_2_m0_32b_ymm(p + 64u);
            OCELOT_A2G_PAIR_DONE(v0, v1, p);
            __m256i v2 = load_2_m0_32b_ymm(p + 128u);
            __m256i v3 = load_2_m0_32b_ymm(p + 192u);
            OCELOT_A2G_PAIR_DONE(v2, v3, p);
            __m256i v4 = load_2_m0_32b_ymm(p + 256u);
            __m256i v5 = load_2_m0_32b_ymm(p + 320u);
            OCELOT_A2G_PAIR_DONE(v4, v5, p);
            __m256i v6 = load_2_m0_32b_ymm(p + 384u);
            __m256i v7 = load_2_m0_32b_ymm(p + 448u);
            OCELOT_A2G_PAIR_DONE(v6, v7, p);

            aes128_enc8_raw_ymm(c->aes_rk_vtc, v0, v1, v2, v3, v4, v5, v6, v7);

            const uint64_t* cx_p = kVtcChainXor128_a2g;
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+x"(v0), "+x"(v1), "+x"(v2), "+x"(v3), "+r"(p), "+r"(cx_p));
            __asm__ volatile("" : "+x"(v4), "+x"(v5), "+x"(v6), "+x"(v7));
#endif
            {
                const __m256i cx = _mm256_broadcastsi128_si256(_mm_load_si128(reinterpret_cast<const __m128i*>(cx_p)));
                v0 = _mm256_xor_si256(_mm256_xor_si256(v0, cx), _mm256_xor_si256(load_2_m0_32b_ymm(p + 0u),   load_2_m1_32b_ymm(p + 0u)));
                v1 = _mm256_xor_si256(_mm256_xor_si256(v1, cx), _mm256_xor_si256(load_2_m0_32b_ymm(p + 64u),  load_2_m1_32b_ymm(p + 64u)));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_prng_lo + i + 0u), v0);
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_prng_lo + i + 4u), v1);
            }
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+x"(v0), "+x"(v1), "+r"(p), "+r"(cx_p));
#endif
            {
                const __m256i cx = _mm256_broadcastsi128_si256(_mm_load_si128(reinterpret_cast<const __m128i*>(cx_p)));
                v2 = _mm256_xor_si256(_mm256_xor_si256(v2, cx), _mm256_xor_si256(load_2_m0_32b_ymm(p + 128u), load_2_m1_32b_ymm(p + 128u)));
                v3 = _mm256_xor_si256(_mm256_xor_si256(v3, cx), _mm256_xor_si256(load_2_m0_32b_ymm(p + 192u), load_2_m1_32b_ymm(p + 192u)));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_prng_lo + i + 8u), v2);
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_prng_lo + i + 12u), v3);
            }
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+x"(v2), "+x"(v3), "+r"(p), "+r"(cx_p));
#endif
            {
                const __m256i cx = _mm256_broadcastsi128_si256(_mm_load_si128(reinterpret_cast<const __m128i*>(cx_p)));
                v4 = _mm256_xor_si256(_mm256_xor_si256(v4, cx), _mm256_xor_si256(load_2_m0_32b_ymm(p + 256u), load_2_m1_32b_ymm(p + 256u)));
                v5 = _mm256_xor_si256(_mm256_xor_si256(v5, cx), _mm256_xor_si256(load_2_m0_32b_ymm(p + 320u), load_2_m1_32b_ymm(p + 320u)));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_prng_hi + i + 0u), v4);
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_prng_hi + i + 4u), v5);
            }
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+x"(v4), "+x"(v5), "+r"(p), "+r"(cx_p));
#endif
            {
                const __m256i cx = _mm256_broadcastsi128_si256(_mm_load_si128(reinterpret_cast<const __m128i*>(cx_p)));
                v6 = _mm256_xor_si256(_mm256_xor_si256(v6, cx), _mm256_xor_si256(load_2_m0_32b_ymm(p + 384u), load_2_m1_32b_ymm(p + 384u)));
                v7 = _mm256_xor_si256(_mm256_xor_si256(v7, cx), _mm256_xor_si256(load_2_m0_32b_ymm(p + 448u), load_2_m1_32b_ymm(p + 448u)));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_prng_hi + i + 8u), v6);
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_prng_hi + i + 12u), v7);
            }
            OCELOT_A2G_PAIR_DONE(v6, v7, p);

            aes128_enc8_raw_ymm(c->aes_rk_vtc, v0, v1, v2, v3, v4, v5, v6, v7);

            uint64_t* plo = out_prng_lo + i;
            uint64_t* phi = out_prng_hi + i;
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+x"(v0), "+x"(v1), "+x"(v2), "+x"(v3), "+r"(plo));
            __asm__ volatile("" : "+x"(v4), "+x"(v5), "+x"(v6), "+x"(v7), "+r"(phi));
#endif
            v0 = _mm256_xor_si256(v0, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(plo + 0u)));
            v1 = _mm256_xor_si256(v1, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(plo + 4u)));
            OCELOT_A2G_PAIR_DONE(v0, v1, plo);
            v2 = _mm256_xor_si256(v2, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(plo + 8u)));
            v3 = _mm256_xor_si256(v3, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(plo + 12u)));
            OCELOT_A2G_PAIR_DONE(v2, v3, plo);
            if (pos) accum_vtc_8x128_pos(vlo, vhi, v0, v1, v2, v3);
            else     accum_vtc_8x128_neg(vlo, vhi, v0, v1, v2, v3);

            OCELOT_A2G_FENCE_P(phi);
            v4 = _mm256_xor_si256(v4, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(phi + 0u)));
            v5 = _mm256_xor_si256(v5, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(phi + 4u)));
            OCELOT_A2G_PAIR_DONE(v4, v5, phi);
            v6 = _mm256_xor_si256(v6, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(phi + 8u)));
            v7 = _mm256_xor_si256(v7, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(phi + 12u)));
            OCELOT_A2G_PAIR_DONE(v6, v7, phi);
            if (pos) accum_vtc_8x128_pos(vlo, vhi, v4, v5, v6, v7);
            else     accum_vtc_8x128_neg(vlo, vhi, v4, v5, v6, v7);
        }

#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(p), "+r"(c));
#endif

        /* Stage 2: 16-key Item PRNG (`rk1` -> `rk2`, 8 YMM chains, overwrites out_prng_lo/hi/tag32_odd) */
        {
            __m256i s0 = load_2_m0_32b_ymm(p + 0u);
            __m256i s1 = load_2_m0_32b_ymm(p + 64u);
            OCELOT_A2G_PAIR_DONE(s0, s1, p);
            __m256i s2 = load_2_m0_32b_ymm(p + 128u);
            __m256i s3 = load_2_m0_32b_ymm(p + 192u);
            OCELOT_A2G_PAIR_DONE(s2, s3, p);
            __m256i s4 = load_2_m0_32b_ymm(p + 256u);
            __m256i s5 = load_2_m0_32b_ymm(p + 320u);
            OCELOT_A2G_PAIR_DONE(s4, s5, p);
            __m256i s6 = load_2_m0_32b_ymm(p + 384u);
            __m256i s7 = load_2_m0_32b_ymm(p + 448u);
            OCELOT_A2G_PAIR_DONE(s6, s7, p);

            aes128_enc8_raw_ymm(c->aes_rk1, s0, s1, s2, s3, s4, s5, s6, s7);

#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+x"(s0), "+x"(s1), "+x"(s2), "+x"(s3), "+r"(p), "+r"(c));
            __asm__ volatile("" : "+x"(s4), "+x"(s5), "+x"(s6), "+x"(s7));
#endif
            s0 = _mm256_xor_si256(s0, _mm256_xor_si256(load_2_m0_32b_ymm(p + 0u),   load_2_m1_32b_ymm(p + 0u)));
            s1 = _mm256_xor_si256(s1, _mm256_xor_si256(load_2_m0_32b_ymm(p + 64u),  load_2_m1_32b_ymm(p + 64u)));
            OCELOT_A2G_PAIR_DONE(s0, s1, p);
            s2 = _mm256_xor_si256(s2, _mm256_xor_si256(load_2_m0_32b_ymm(p + 128u), load_2_m1_32b_ymm(p + 128u)));
            s3 = _mm256_xor_si256(s3, _mm256_xor_si256(load_2_m0_32b_ymm(p + 192u), load_2_m1_32b_ymm(p + 192u)));
            OCELOT_A2G_PAIR_DONE(s2, s3, p);
            s4 = _mm256_xor_si256(s4, _mm256_xor_si256(load_2_m0_32b_ymm(p + 256u), load_2_m1_32b_ymm(p + 256u)));
            s5 = _mm256_xor_si256(s5, _mm256_xor_si256(load_2_m0_32b_ymm(p + 320u), load_2_m1_32b_ymm(p + 320u)));
            OCELOT_A2G_PAIR_DONE(s4, s5, p);
            s6 = _mm256_xor_si256(s6, _mm256_xor_si256(load_2_m0_32b_ymm(p + 384u), load_2_m1_32b_ymm(p + 384u)));
            s7 = _mm256_xor_si256(s7, _mm256_xor_si256(load_2_m0_32b_ymm(p + 448u), load_2_m1_32b_ymm(p + 448u)));
            OCELOT_A2G_PAIR_DONE(s6, s7, p);

            aes128_enc8_raw_ymm(c->aes_rk2, s0, s1, s2, s3, s4, s5, s6, s7);

#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+x"(s0), "+x"(s1), "+x"(s2), "+x"(s3), "+r"(p));
            __asm__ volatile("" : "+x"(s4), "+x"(s5), "+x"(s6), "+x"(s7));
#endif
            s0 = _mm256_xor_si256(s0, load_2_m1_32b_ymm(p + 0u));
            s1 = _mm256_xor_si256(s1, load_2_m1_32b_ymm(p + 64u));
            OCELOT_A2G_PAIR_DONE(s0, s1, p);
            s2 = _mm256_xor_si256(s2, load_2_m1_32b_ymm(p + 128u));
            s3 = _mm256_xor_si256(s3, load_2_m1_32b_ymm(p + 192u));
            OCELOT_A2G_PAIR_DONE(s2, s3, p);
            emit_8x128_prng_vec_ymm(i + 0u, s0, s1, s2, s3, out_prng_lo, out_prng_hi, out_tag32_odd);

            OCELOT_A2G_FENCE_P(p);
            s4 = _mm256_xor_si256(s4, load_2_m1_32b_ymm(p + 256u));
            s5 = _mm256_xor_si256(s5, load_2_m1_32b_ymm(p + 320u));
            OCELOT_A2G_PAIR_DONE(s4, s5, p);
            s6 = _mm256_xor_si256(s6, load_2_m1_32b_ymm(p + 384u));
            s7 = _mm256_xor_si256(s7, load_2_m1_32b_ymm(p + 448u));
            OCELOT_A2G_PAIR_DONE(s6, s7, p);
            emit_8x128_prng_vec_ymm(i + 8u, s4, s5, s6, s7, out_prng_lo, out_prng_hi, out_tag32_odd);
        }

#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(p), "+r"(c));
#endif

        /* Stage 3: 16-key Feistel Whitening (`rk_vtc` -> `rk_vtc`, 8 YMM chains, pre-stores feed-forward to out_whitened_x0) */
        {
            __m256i w0 = load_2_bw0_32b_ymm(p + 0u);
            __m256i w1 = load_2_bw0_32b_ymm(p + 64u);
            OCELOT_A2G_PAIR_DONE(w0, w1, p);
            __m256i w2 = load_2_bw0_32b_ymm(p + 128u);
            __m256i w3 = load_2_bw0_32b_ymm(p + 192u);
            OCELOT_A2G_PAIR_DONE(w2, w3, p);
            __m256i w4 = load_2_bw0_32b_ymm(p + 256u);
            __m256i w5 = load_2_bw0_32b_ymm(p + 320u);
            OCELOT_A2G_PAIR_DONE(w4, w5, p);
            __m256i w6 = load_2_bw0_32b_ymm(p + 384u);
            __m256i w7 = load_2_bw0_32b_ymm(p + 448u);
            OCELOT_A2G_PAIR_DONE(w6, w7, p);

            aes128_enc8_raw_ymm(c->aes_rk_vtc, w0, w1, w2, w3, w4, w5, w6, w7);

#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+x"(w0), "+x"(w1), "+x"(w2), "+x"(w3), "+r"(p), "+r"(c));
            __asm__ volatile("" : "+x"(w4), "+x"(w5), "+x"(w6), "+x"(w7));
#endif
            w0 = _mm256_xor_si256(w0, _mm256_xor_si256(load_2_bw0_32b_ymm(p + 0u),   load_2_p1_32b_ymm(p + 0u)));
            w1 = _mm256_xor_si256(w1, _mm256_xor_si256(load_2_bw0_32b_ymm(p + 64u),  load_2_p1_32b_ymm(p + 64u)));
            {
                const __m256i u01 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(w0, w1), 0xD8);
                const __m256i kw0 = _mm256_set_epi64x(
                    static_cast<long long>(load_le64(p + 96u)), static_cast<long long>(load_le64(p + 64u)),
                    static_cast<long long>(load_le64(p + 32u)), static_cast<long long>(load_le64(p + 0u)));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 0u), _mm256_xor_si256(kw0, u01));
            }
            OCELOT_A2G_PAIR_DONE(w0, w1, p);
            w2 = _mm256_xor_si256(w2, _mm256_xor_si256(load_2_bw0_32b_ymm(p + 128u), load_2_p1_32b_ymm(p + 128u)));
            w3 = _mm256_xor_si256(w3, _mm256_xor_si256(load_2_bw0_32b_ymm(p + 192u), load_2_p1_32b_ymm(p + 192u)));
            {
                const __m256i u23 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(w2, w3), 0xD8);
                const __m256i kw1 = _mm256_set_epi64x(
                    static_cast<long long>(load_le64(p + 224u)), static_cast<long long>(load_le64(p + 192u)),
                    static_cast<long long>(load_le64(p + 160u)), static_cast<long long>(load_le64(p + 128u)));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 4u), _mm256_xor_si256(kw1, u23));
            }
            OCELOT_A2G_PAIR_DONE(w2, w3, p);
            w4 = _mm256_xor_si256(w4, _mm256_xor_si256(load_2_bw0_32b_ymm(p + 256u), load_2_p1_32b_ymm(p + 256u)));
            w5 = _mm256_xor_si256(w5, _mm256_xor_si256(load_2_bw0_32b_ymm(p + 320u), load_2_p1_32b_ymm(p + 320u)));
            {
                const __m256i u45 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(w4, w5), 0xD8);
                const __m256i kw2 = _mm256_set_epi64x(
                    static_cast<long long>(load_le64(p + 352u)), static_cast<long long>(load_le64(p + 320u)),
                    static_cast<long long>(load_le64(p + 288u)), static_cast<long long>(load_le64(p + 256u)));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 8u), _mm256_xor_si256(kw2, u45));
            }
            OCELOT_A2G_PAIR_DONE(w4, w5, p);
            w6 = _mm256_xor_si256(w6, _mm256_xor_si256(load_2_bw0_32b_ymm(p + 384u), load_2_p1_32b_ymm(p + 384u)));
            w7 = _mm256_xor_si256(w7, _mm256_xor_si256(load_2_bw0_32b_ymm(p + 448u), load_2_p1_32b_ymm(p + 448u)));
            {
                const __m256i u67 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(w6, w7), 0xD8);
                const __m256i kw3 = _mm256_set_epi64x(
                    static_cast<long long>(load_le64(p + 480u)), static_cast<long long>(load_le64(p + 448u)),
                    static_cast<long long>(load_le64(p + 416u)), static_cast<long long>(load_le64(p + 384u)));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 12u), _mm256_xor_si256(kw3, u67));
            }
            OCELOT_A2G_PAIR_DONE(w6, w7, p);

            aes128_enc8_raw_ymm(c->aes_rk_vtc, w0, w1, w2, w3, w4, w5, w6, w7);

            uint64_t* pwx = out_whitened_x0 + i;
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+x"(w0), "+x"(w1), "+x"(w2), "+x"(w3), "+r"(pwx));
            __asm__ volatile("" : "+x"(w4), "+x"(w5), "+x"(w6), "+x"(w7));
#endif
            {
                const __m256i z01 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(w0, w1), 0xD8);
                const __m256i z23 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(w2, w3), 0xD8);
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(pwx + 0u),
                    _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(pwx + 0u)), z01));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(pwx + 4u),
                    _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(pwx + 4u)), z23));
            }
            OCELOT_A2G_FENCE_P(pwx);
            {
                const __m256i z45 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(w4, w5), 0xD8);
                const __m256i z67 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(w6, w7), 0xD8);
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(pwx + 8u),
                    _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(pwx + 8u)), z45));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(pwx + 12u),
                    _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(pwx + 12u)), z67));
            }
        }
    }

    if (i + 8u <= count) {
        const OcelotPrfCtx* c = opaque_prf_ctx_a2g(ctx);
        const uint8_t* p = ptr + i * 32u;
        {
            __m256i h0, h1, h2, h3;
            {
                const __m256i m0 = load_2_m0_32b_ymm(p + 0u);
                const __m256i m1 = load_2_m0_32b_ymm(p + 64u);
                const __m256i m2 = load_2_m0_32b_ymm(p + 128u);
                const __m256i m3 = load_2_m0_32b_ymm(p + 192u);
                aes128_enc_xor_8x_ymm(c->aes_rk1, m0, m1, m2, m3, m0, m1, m2, m3, h0, h1, h2, h3);
            }
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+r"(p), "+r"(c));
#endif
            {
                const __m256i n0 = load_2_m1_32b_ymm(p + 0u);
                const __m256i n1 = load_2_m1_32b_ymm(p + 64u);
                const __m256i n2 = load_2_m1_32b_ymm(p + 128u);
                const __m256i n3 = load_2_m1_32b_ymm(p + 192u);
                aes128_enc_xor_8x_ymm(
                    c->aes_rk2,
                    _mm256_xor_si256(h0, n0), _mm256_xor_si256(h1, n1),
                    _mm256_xor_si256(h2, n2), _mm256_xor_si256(h3, n3),
                    n0, n1, n2, n3, h0, h1, h2, h3);
            }
            emit_8x128_prng_vec_ymm(i, h0, h1, h2, h3, out_prng_lo, out_prng_hi, out_tag32_odd);
        }
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(p), "+r"(c));
#endif
        {
            __m256i w0, w1, w2, w3;
            {
                const __m256i b0 = load_2_bw0_32b_ymm(p + 0u);
                const __m256i b1 = load_2_bw0_32b_ymm(p + 64u);
                const __m256i b2 = load_2_bw0_32b_ymm(p + 128u);
                const __m256i b3 = load_2_bw0_32b_ymm(p + 192u);
                aes128_enc_xor_8x_ymm(c->aes_rk_vtc, b0, b1, b2, b3, b0, b1, b2, b3, w0, w1, w2, w3);
            }
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+r"(p), "+r"(c));
#endif
            {
                const __m256i iw0 = _mm256_xor_si256(w0, load_2_p1_32b_ymm(p + 0u));
                const __m256i iw1 = _mm256_xor_si256(w1, load_2_p1_32b_ymm(p + 64u));
                const __m256i iw2 = _mm256_xor_si256(w2, load_2_p1_32b_ymm(p + 128u));
                const __m256i iw3 = _mm256_xor_si256(w3, load_2_p1_32b_ymm(p + 192u));
                aes128_enc_xor_8x_ymm(c->aes_rk_vtc, iw0, iw1, iw2, iw3, iw0, iw1, iw2, iw3, w0, w1, w2, w3);
            }
            const __m256i msk0 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(w0, w1), 0xD8);
            const __m256i msk1 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(w2, w3), 0xD8);
            const __m256i kw0 = _mm256_set_epi64x(
                static_cast<long long>(load_le64(p + 96u)), static_cast<long long>(load_le64(p + 64u)),
                static_cast<long long>(load_le64(p + 32u)), static_cast<long long>(load_le64(p + 0u)));
            const __m256i kw1 = _mm256_set_epi64x(
                static_cast<long long>(load_le64(p + 224u)), static_cast<long long>(load_le64(p + 192u)),
                static_cast<long long>(load_le64(p + 160u)), static_cast<long long>(load_le64(p + 128u)));
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 0u), _mm256_xor_si256(kw0, msk0));
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 4u), _mm256_xor_si256(kw1, msk1));
        }
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(p), "+r"(c));
#endif
        {
            __m256i v0, v1, v2, v3;
            {
                const __m256i m0 = load_2_m0_32b_ymm(p + 0u);
                const __m256i m1 = load_2_m0_32b_ymm(p + 64u);
                const __m256i m2 = load_2_m0_32b_ymm(p + 128u);
                const __m256i m3 = load_2_m0_32b_ymm(p + 192u);
                aes128_enc_xor_8x_ymm(c->aes_rk_vtc, m0, m1, m2, m3, m0, m1, m2, m3, v0, v1, v2, v3);
            }
            const uint64_t* cx_p = kVtcChainXor128_a2g;
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+r"(p), "+r"(c), "+r"(cx_p));
#endif
            {
                const __m256i cxor = _mm256_broadcastsi128_si256(_mm_load_si128(reinterpret_cast<const __m128i*>(cx_p)));
                const __m256i iv0 = _mm256_xor_si256(_mm256_xor_si256(v0, load_2_m1_32b_ymm(p + 0u)), cxor);
                const __m256i iv1 = _mm256_xor_si256(_mm256_xor_si256(v1, load_2_m1_32b_ymm(p + 64u)), cxor);
                const __m256i iv2 = _mm256_xor_si256(_mm256_xor_si256(v2, load_2_m1_32b_ymm(p + 128u)), cxor);
                const __m256i iv3 = _mm256_xor_si256(_mm256_xor_si256(v3, load_2_m1_32b_ymm(p + 192u)), cxor);
                aes128_enc_xor_8x_ymm(c->aes_rk_vtc, iv0, iv1, iv2, iv3, iv0, iv1, iv2, iv3, v0, v1, v2, v3);
            }
            if (pos) accum_vtc_8x128_pos(vlo, vhi, v0, v1, v2, v3);
            else     accum_vtc_8x128_neg(vlo, vhi, v0, v1, v2, v3);
        }
        i += 8u;
    }

    vtc_lo = vlo;
    vtc_hi = vhi;
    return i;
}

#undef OCELOT_A2G_PAIR_DONE
#undef OCELOT_A2G_FENCE_P

template <uint32_t KB>
static inline __attribute__((always_inline)) __m256i load_2_m0_kb_ymm(const uint8_t* p) noexcept {
    if constexpr (KB == 16u) {
        return _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p));
    } else if constexpr (KB == 32u) {
        return load_2_m0_32b_ymm(p);
    } else if constexpr (KB == 8u) {
        return _mm256_set_epi64x(0, static_cast<long long>(load_le64(p + 8u)),
                                 0, static_cast<long long>(load_le64(p + 0u)));
    } else {
        return _mm256_set_epi64x(0, static_cast<long long>(load_le32(p + 4u)),
                                 0, static_cast<long long>(load_le32(p + 0u)));
    }
}

/* Compile-Time KB-Specialized 1-Pass 8-Block VAES General Path (`<= 9` live %ymm, 0 phi-join spills!) */
template <uint32_t KB>
OCELOT_NOINLINE static size_t prf_vaes_general_8x_kb_a2g(
    const OcelotPrfCtx* ctx, const uint8_t* ptr, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi, uint32_t* out_tag32_odd,
    uint64_t* out_whitened_x0, bool want_vtc,
    uint64_t& vtc_lo, uint64_t& vtc_hi, int32_t vtc_sign) noexcept {
    const bool want_item = (out_prng_lo != nullptr || out_prng_hi != nullptr || out_tag32_odd != nullptr);
    size_t i = 0;
#if defined(__clang__)
    #pragma clang loop unroll(disable) vectorize(disable) interleave(disable)
#elif defined(__GNUC__)
    #pragma GCC unroll 1
#endif
    for (; i + 8u <= count; i += 8u) {
        const OcelotPrfCtx* c = opaque_prf_ctx_a2g(ctx);
        const uint8_t* p = ptr + i * KB;
        if (want_item) {
            __m256i h0, h1, h2, h3;
            {
                const __m256i m0 = load_2_m0_kb_ymm<KB>(p + 0u * KB);
                const __m256i m1 = load_2_m0_kb_ymm<KB>(p + 2u * KB);
                const __m256i m2 = load_2_m0_kb_ymm<KB>(p + 4u * KB);
                const __m256i m3 = load_2_m0_kb_ymm<KB>(p + 6u * KB);
                aes128_enc_xor_8x_ymm(c->aes_rk1, m0, m1, m2, m3, m0, m1, m2, m3, h0, h1, h2, h3);
            }
            if constexpr (KB == 32u) {
#if defined(__GNUC__) || defined(__clang__)
                __asm__ volatile("" : "+r"(p), "+r"(c));
#endif
                const __m256i n0 = load_2_m1_32b_ymm(p + 0u);
                const __m256i n1 = load_2_m1_32b_ymm(p + 64u);
                const __m256i n2 = load_2_m1_32b_ymm(p + 128u);
                const __m256i n3 = load_2_m1_32b_ymm(p + 192u);
                aes128_enc_xor_8x_ymm(
                    c->aes_rk2,
                    _mm256_xor_si256(h0, n0), _mm256_xor_si256(h1, n1),
                    _mm256_xor_si256(h2, n2), _mm256_xor_si256(h3, n3),
                    n0, n1, n2, n3, h0, h1, h2, h3);
            }
            if (out_prng_lo && out_prng_hi && out_tag32_odd) {
                emit_8x128_prng_vec_ymm(i, h0, h1, h2, h3, out_prng_lo, out_prng_hi, out_tag32_odd);
            } else {
                auto emit2 = [&](size_t off, __m256i hv) noexcept {
                    uint64_t tmp[4];
                    extract_ymm_u64x4(hv, tmp);
                    for (size_t k = 0; k < 2u; ++k) {
                        if (out_prng_lo) out_prng_lo[i + off + k] = tmp[2u * k];
                        if (out_prng_hi) out_prng_hi[i + off + k] = tmp[2u * k + 1u] | 1ULL;
                        if (out_tag32_odd) out_tag32_odd[i + off + k] = static_cast<uint32_t>(tmp[2u * k + 1u] >> 32) | 1u;
                    }
                };
                emit2(0u, h0); emit2(2u, h1); emit2(4u, h2); emit2(6u, h3);
            }
        }

        if (out_whitened_x0) {
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+r"(p), "+r"(c));
#endif
            if constexpr (KB == 4u) {
                for (size_t k = 0; k < 8u; ++k) out_whitened_x0[i + k] = static_cast<uint64_t>(load_le32(p + k * 4u));
            } else if constexpr (KB == 8u) {
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 0u),
                                    _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 0u)));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 4u),
                                    _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 32u)));
            } else if constexpr (KB == 16u) {
                auto mk16 = [&](size_t off) noexcept -> __m256i {
                    return _mm256_set_epi64x(
                        static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(p + (off + 1u) * 16u + 8u)),
                        static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(p + (off + 0u) * 16u + 8u)));
                };
                const __m256i b0 = mk16(0u), b1 = mk16(2u), b2 = mk16(4u), b3 = mk16(6u);
                __m256i w0, w1, w2, w3;
                aes128_enc_xor_8x_ymm(c->aes_rk_vtc, b0, b1, b2, b3, b0, b1, b2, b3, w0, w1, w2, w3);
                const __m256i msk0 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(w0, w1), 0xD8);
                const __m256i msk1 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(w2, w3), 0xD8);
                const __m256i kw0 = _mm256_set_epi64x(
                    static_cast<long long>(load_le64(p + 48u)), static_cast<long long>(load_le64(p + 32u)),
                    static_cast<long long>(load_le64(p + 16u)), static_cast<long long>(load_le64(p + 0u)));
                const __m256i kw1 = _mm256_set_epi64x(
                    static_cast<long long>(load_le64(p + 112u)), static_cast<long long>(load_le64(p + 96u)),
                    static_cast<long long>(load_le64(p + 80u)), static_cast<long long>(load_le64(p + 64u)));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 0u), _mm256_xor_si256(kw0, msk0));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 4u), _mm256_xor_si256(kw1, msk1));
            } else {
                __m256i w0, w1, w2, w3;
                {
                    const __m256i b0 = load_2_bw0_32b_ymm(p + 0u);
                    const __m256i b1 = load_2_bw0_32b_ymm(p + 64u);
                    const __m256i b2 = load_2_bw0_32b_ymm(p + 128u);
                    const __m256i b3 = load_2_bw0_32b_ymm(p + 192u);
                    aes128_enc_xor_8x_ymm(c->aes_rk_vtc, b0, b1, b2, b3, b0, b1, b2, b3, w0, w1, w2, w3);
                }
#if defined(__GNUC__) || defined(__clang__)
                __asm__ volatile("" : "+r"(p), "+r"(c));
#endif
                {
                    const __m256i iw0 = _mm256_xor_si256(w0, load_2_p1_32b_ymm(p + 0u));
                    const __m256i iw1 = _mm256_xor_si256(w1, load_2_p1_32b_ymm(p + 64u));
                    const __m256i iw2 = _mm256_xor_si256(w2, load_2_p1_32b_ymm(p + 128u));
                    const __m256i iw3 = _mm256_xor_si256(w3, load_2_p1_32b_ymm(p + 192u));
                    aes128_enc_xor_8x_ymm(c->aes_rk_vtc, iw0, iw1, iw2, iw3, iw0, iw1, iw2, iw3, w0, w1, w2, w3);
                }
                const __m256i msk0 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(w0, w1), 0xD8);
                const __m256i msk1 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(w2, w3), 0xD8);
                const __m256i kw0 = _mm256_set_epi64x(
                    static_cast<long long>(load_le64(p + 96u)), static_cast<long long>(load_le64(p + 64u)),
                    static_cast<long long>(load_le64(p + 32u)), static_cast<long long>(load_le64(p + 0u)));
                const __m256i kw1 = _mm256_set_epi64x(
                    static_cast<long long>(load_le64(p + 224u)), static_cast<long long>(load_le64(p + 192u)),
                    static_cast<long long>(load_le64(p + 160u)), static_cast<long long>(load_le64(p + 128u)));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 0u), _mm256_xor_si256(kw0, msk0));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_whitened_x0 + i + 4u), _mm256_xor_si256(kw1, msk1));
            }
        }

        if (want_vtc) {
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+r"(p), "+r"(c));
#endif
            __m256i v0, v1, v2, v3;
            {
                const __m256i m0 = load_2_m0_kb_ymm<KB>(p + 0u * KB);
                const __m256i m1 = load_2_m0_kb_ymm<KB>(p + 2u * KB);
                const __m256i m2 = load_2_m0_kb_ymm<KB>(p + 4u * KB);
                const __m256i m3 = load_2_m0_kb_ymm<KB>(p + 6u * KB);
                aes128_enc_xor_8x_ymm(c->aes_rk_vtc, m0, m1, m2, m3, m0, m1, m2, m3, v0, v1, v2, v3);
            }
            if constexpr (KB == 32u) {
                const uint64_t* cx_p = kVtcChainXor128_a2g;
#if defined(__GNUC__) || defined(__clang__)
                __asm__ volatile("" : "+r"(p), "+r"(c), "+r"(cx_p));
#endif
                const __m256i cxor = _mm256_broadcastsi128_si256(_mm_load_si128(reinterpret_cast<const __m128i*>(cx_p)));
                const __m256i iv0 = _mm256_xor_si256(_mm256_xor_si256(v0, load_2_m1_32b_ymm(p + 0u)), cxor);
                const __m256i iv1 = _mm256_xor_si256(_mm256_xor_si256(v1, load_2_m1_32b_ymm(p + 64u)), cxor);
                const __m256i iv2 = _mm256_xor_si256(_mm256_xor_si256(v2, load_2_m1_32b_ymm(p + 128u)), cxor);
                const __m256i iv3 = _mm256_xor_si256(_mm256_xor_si256(v3, load_2_m1_32b_ymm(p + 192u)), cxor);
                aes128_enc_xor_8x_ymm(c->aes_rk_vtc, iv0, iv1, iv2, iv3, iv0, iv1, iv2, iv3, v0, v1, v2, v3);
            }
            if (vtc_sign >= 0) accum_vtc_8x128_pos(vtc_lo, vtc_hi, v0, v1, v2, v3);
            else               accum_vtc_8x128_neg(vtc_lo, vtc_hi, v0, v1, v2, v3);
        }
    }
    return i;
}

#undef OCELOT_VAES_SAMEKEY_ROUND8
#undef OCELOT_VAES_DUAL_ROUND8
#undef OCELOT_VAES_ROUND4
#undef OCELOT_VAES_BCAST_RK

OCELOT_NOINLINE void avx2_gfni_prf_eval_batch(
    const OcelotPrfCtx* ctx, const void* keys, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi,
    uint32_t* out_tag32_odd, uint64_t* out_whitened_x0,
    uint64_t* io_vtc_lo, uint64_t* io_vtc_hi, int32_t vtc_sign) noexcept {
    if (count == 0u) return;
    const uint8_t* ptr = static_cast<const uint8_t*>(keys);
    const bool want_vtc = (io_vtc_lo != nullptr && io_vtc_hi != nullptr);
    uint64_t vtc_lo = want_vtc ? *io_vtc_lo : 0ULL;
    uint64_t vtc_hi = want_vtc ? *io_vtc_hi : 0ULL;

    if (ctx->prf_mode == 0u) {
        if (out_prng_lo || out_prng_hi || out_tag32_odd) {
            prf_sip_item_pass_ymm(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd);
        }
        if (out_whitened_x0) {
            prf_sip_whiten_pass_ymm(ctx, ptr, count, out_whitened_x0);
        }
        if (want_vtc) {
            prf_sip_vtc_pass_ymm(ctx, ptr, count, vtc_lo, vtc_hi, vtc_sign);
            *io_vtc_lo = vtc_lo;
            *io_vtc_hi = vtc_hi;
        }
        return;
    }

    const uint32_t kb = ctx->key_bytes;
    const bool full_out = (
        out_prng_lo != nullptr && out_prng_hi != nullptr &&
        out_tag32_odd != nullptr && out_whitened_x0 != nullptr && want_vtc && out_prng_lo != out_prng_hi);
    size_t i = 0;
    if (count >= 8u) {
        if (kb == 8u) {
            i = full_out
                ? prf_vaes_8b_full_a2g(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, vtc_lo, vtc_hi, vtc_sign)
                : prf_vaes_general_8x_kb_a2g<8u>(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, want_vtc, vtc_lo, vtc_hi, vtc_sign);
        } else if (kb == 32u) {
            i = full_out
                ? prf_vaes_32b_full_a2g(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, vtc_lo, vtc_hi, vtc_sign)
                : prf_vaes_general_8x_kb_a2g<32u>(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, want_vtc, vtc_lo, vtc_hi, vtc_sign);
        } else if (kb == 16u) {
            i = prf_vaes_general_8x_kb_a2g<16u>(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, want_vtc, vtc_lo, vtc_hi, vtc_sign);
        } else {
            i = prf_vaes_general_8x_kb_a2g<4u>(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd, out_whitened_x0, want_vtc, vtc_lo, vtc_hi, vtc_sign);
        }
    }

    if (i < count) {
        const bool want_item = (out_prng_lo != nullptr || out_prng_hi != nullptr || out_tag32_odd != nullptr);
        const __m128i cxor128 = _mm_load_si128(reinterpret_cast<const __m128i*>(kVtcChainXor128_a2g));
        for (; i < count; ++i) {
            const uint8_t* p = ptr + i * kb;
            const __m128i m0 = (kb == 4u) ? _mm_cvtsi64_si128(static_cast<long long>(load_le32(p)))
                             : (kb == 8u) ? _mm_cvtsi64_si128(static_cast<long long>(load_le64(p)))
                                          : _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
            if (want_item) {
                __m128i hb = aes128_mmo_1x(ctx->aes_rk1, m0);
                if (kb == 32u) {
                    const __m128i t0 = hb;
                    hb = _mm_xor_si128(
                        aes128_mmo_1x(ctx->aes_rk2, _mm_xor_si128(t0, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 16u)))),
                        t0);
                }
                const uint64_t h_lo = static_cast<uint64_t>(_mm_cvtsi128_si64(hb));
                const uint64_t h_hi = static_cast<uint64_t>(_mm_extract_epi64(hb, 1));
                if (out_prng_lo) out_prng_lo[i] = h_lo;
                if (out_prng_hi) out_prng_hi[i] = h_hi | 1ULL;
                if (out_tag32_odd) out_tag32_odd[i] = static_cast<uint32_t>(h_hi >> 32) | 1u;
            }
            if (out_whitened_x0) {
                if (kb == 4u) {
                    out_whitened_x0[i] = static_cast<uint64_t>(load_le32(p));
                } else if (kb == 8u) {
                    out_whitened_x0[i] = load_le64(p);
                } else if (kb == 16u) {
                    const __m128i bw = _mm_set_epi64x(static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(p + 8u)));
                    out_whitened_x0[i] = load_le64(p) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(aes128_mmo_1x(ctx->aes_rk_vtc, bw)));
                } else {
                    const __m128i w0 = aes128_mmo_1x(ctx->aes_rk_vtc, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 8u)));
                    const __m128i p1 = _mm_set_epi64x(static_cast<long long>(kFeistelPadConst), static_cast<long long>(load_le64(p + 24u)));
                    out_whitened_x0[i] = load_le64(p) ^ static_cast<uint64_t>(_mm_cvtsi128_si64(aes128_mmo_1x(ctx->aes_rk_vtc, _mm_xor_si128(w0, p1))));
                }
            }
            if (want_vtc) {
                __m128i vb = aes128_mmo_1x(ctx->aes_rk_vtc, m0);
                if (kb == 32u) {
                    vb = aes128_mmo_1x(ctx->aes_rk_vtc, _mm_xor_si128(_mm_xor_si128(vb, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 16u))), cxor128));
                }
                vtc128_add_u64(vtc_lo, vtc_hi,
                               static_cast<uint64_t>(_mm_cvtsi128_si64(vb)),
                               static_cast<uint64_t>(_mm_extract_epi64(vb, 1)), vtc_sign);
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
static inline const uint64_t (*opaque_as_gfni_tbl(const uint64_t tbl[8][8]) noexcept)[8] {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(tbl));
#endif
    return tbl;
}

OCELOT_NOINLINE void avx2_gfni_gf64_artin_schreier_batch(
    const uint64_t* h, uint64_t* out_u, uint8_t* out_valid, size_t count) noexcept {
    const uint64_t (*gfni_tbl)[8] = opaque_as_gfni_tbl(kArtinSchreierGfni);
    size_t i = 0;
#if defined(__clang__)
    #pragma clang loop unroll(disable) vectorize(disable) interleave(disable)
#elif defined(__GNUC__)
    #pragma GCC unroll 1
#endif
    while (i < count) {
        const size_t n = (count - i >= 8u) ? 8u : (count - i);
        const uint64_t h0 = h[i + 0u];
        const uint64_t h1 = (n > 1u) ? h[i + 1u] : 0ULL;
        const uint64_t h2 = (n > 2u) ? h[i + 2u] : 0ULL;
        const uint64_t h3 = (n > 3u) ? h[i + 3u] : 0ULL;
        const uint64_t h4 = (n > 4u) ? h[i + 4u] : 0ULL;
        const uint64_t h5 = (n > 5u) ? h[i + 5u] : 0ULL;
        const uint64_t h6 = (n > 6u) ? h[i + 6u] : 0ULL;
        const uint64_t h7 = (n > 7u) ? h[i + 7u] : 0ULL;

        __m256i acc_lo = _mm256_setzero_si256();
        __m256i acc_hi = _mm256_setzero_si256();
#if defined(__clang__)
        #pragma clang loop unroll(disable) vectorize(disable) interleave(disable)
#elif defined(__GNUC__)
        #pragma GCC unroll 1
#endif
        for (unsigned ib = 0; ib < 8u; ++ib) {
            const unsigned sh = ib * 8u;
            const uint64_t plane_u64 =
                ((h0 >> sh) & 0xFFULL) |
                (((h1 >> sh) & 0xFFULL) << 8u) |
                (((h2 >> sh) & 0xFFULL) << 16u) |
                (((h3 >> sh) & 0xFFULL) << 24u) |
                (((h4 >> sh) & 0xFFULL) << 32u) |
                (((h5 >> sh) & 0xFFULL) << 40u) |
                (((h6 >> sh) & 0xFFULL) << 48u) |
                (((h7 >> sh) & 0xFFULL) << 56u);
            const __m256i xb = _mm256_set1_epi64x(static_cast<long long>(plane_u64));
            const uint64_t* row = gfni_tbl[ib];
#if defined(__GNUC__) || defined(__clang__)
            __asm__("" : "+r"(row));
#endif
            acc_lo = _mm256_xor_si256(acc_lo, _mm256_gf2p8affine_epi64_epi8(
                xb, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(row + 0u)), 0));
            acc_hi = _mm256_xor_si256(acc_hi, _mm256_gf2p8affine_epi64_epi8(
                xb, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(row + 4u)), 0));
        }

        uint64_t out_p[8];
        extract_ymm_u64x4(acc_lo, out_p + 0u);
        extract_ymm_u64x4(acc_hi, out_p + 4u);
#if defined(__clang__)
        #pragma clang loop vectorize(disable) interleave(disable)
#endif
        for (size_t lane = 0; lane < n; ++lane) {
            const uint64_t hi = h[i + lane];
            if ((((hi >> 63) ^ (hi >> 61)) & 1ULL) != 0ULL) {
                out_valid[i + lane] = 0u;
                out_u[i + lane] = 0ULL;
            } else {
                const unsigned lsh = static_cast<unsigned>(lane * 8u);
                uint64_t u = 0ULL;
                for (unsigned ob = 0; ob < 8u; ++ob) {
                    u |= ((out_p[ob] >> lsh) & 0xFFULL) << (ob * 8u);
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

/* Fused Slot #9: Dedicated AVX2+VPCLMULQDQ+VAES Zero-Spill __restrict__ Q24 Ingestion */
#if defined(__clang__)
#  define OCELOT_A2G_NO_AUTOVEC _Pragma("clang loop vectorize(disable) interleave(disable)")
#elif defined(__GNUC__) && (__GNUC__ >= 14)
#  define OCELOT_A2G_NO_AUTOVEC _Pragma("GCC novector")
#else
#  define OCELOT_A2G_NO_AUTOVEC
#endif

static inline __attribute__((always_inline)) uint32_t next_cell_q24_a2g(
    uint32_t idx, uint64_t u_rand, const Q24SchedSpec* __restrict__ sched) noexcept {
    if (__builtin_expect(u_rand == 0ULL || idx >= OCELOT_MAX_CELL, 0)) return OCELOT_CELL_END;
    const uint32_t e = static_cast<uint32_t>(__builtin_clzll(u_rand));
    const uint32_t m = static_cast<uint32_t>(((u_rand << e) >> 55) & 0xFFULL);
    uint64_t inv_u_q24 = 0ULL;
    if (__builtin_expect(e < 28u, 1)) {
        inv_u_q24 = (sched->E64[e] * static_cast<uint64_t>(sched->M16[m])) >> 15;
    } else {
        uint64_t inv_hi = 0ULL, inv_lo = 0ULL;
        mul64x64_128(sched->E64[e], static_cast<uint64_t>(sched->M16[m]), inv_hi, inv_lo);
        if (__builtin_expect((inv_hi >> 15) != 0ULL, 0)) return OCELOT_CELL_END;
        inv_u_q24 = (inv_hi << 49) | (inv_lo >> 15);
    }
    const uint64_t fac = (inv_u_q24 > (1ULL << 24)) ? (inv_u_q24 - (1ULL << 24)) : 0ULL;
    const uint64_t two_i_c = (static_cast<uint64_t>(idx) << 1) + static_cast<uint64_t>(sched->two_c);
    uint64_t add;
    if (__builtin_expect(e < 8u, 1)) {
        add = (two_i_c * fac) >> 25;
    } else {
        uint64_t p_hi = 0ULL, p_lo = 0ULL;
        mul64x64_128(two_i_c, fac, p_hi, p_lo);
        if (__builtin_expect((p_hi >> 25) != 0ULL, 0)) return OCELOT_CELL_END;
        add = (p_hi << 39) | (p_lo >> 25);
    }
    const uint64_t rem = static_cast<uint64_t>(OCELOT_MAX_CELL - idx);
    if (__builtin_expect(add >= rem, 0)) return OCELOT_CELL_END;
    return idx + static_cast<uint32_t>(add + 1ULL);
}

template <uint32_t NumWords, uint32_t Stride>
static inline __attribute__((always_inline)) void accum_cell_a2g(
    uint8_t* __restrict__ cells, uint32_t idx, const uint64_t* __restrict__ words,
    uint32_t stag, uint32_t scnt) noexcept {
    uint8_t* __restrict__ c = cells + static_cast<size_t>(idx) * Stride;
    if constexpr (NumWords == 1u) {
        uint64_t v0;
        memcpy(&v0, c, sizeof(v0));
        v0 ^= words[0];
        memcpy(c, &v0, sizeof(v0));
    } else if constexpr (NumWords == 2u) {
        _mm_storeu_si128(reinterpret_cast<__m128i*>(c),
            _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(c)),
                          _mm_loadu_si128(reinterpret_cast<const __m128i*>(words))));
    } else if constexpr (NumWords == 4u) {
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(c),
            _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(c)),
                             _mm256_loadu_si256(reinterpret_cast<const __m256i*>(words))));
    } else {
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(c),
            _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(c)),
                             _mm256_loadu_si256(reinterpret_cast<const __m256i*>(words))));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(c + 32u),
            _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(c + 32u)),
                             _mm256_loadu_si256(reinterpret_cast<const __m256i*>(words + 4u))));
    }
    uint32_t tp[2];
    memcpy(tp, c + Stride - 8u, sizeof(tp));
    tp[0] += stag;
    tp[1] += scnt;
    memcpy(c + Stride - 8u, tp, sizeof(tp));
}

template <uint32_t NumWords>
static inline __attribute__((always_inline)) void copy_words_vec_a2g(
    uint64_t* __restrict__ dst, const uint64_t* __restrict__ src) noexcept {
    if constexpr (NumWords == 1u) {
        dst[0] = src[0];
    } else if constexpr (NumWords == 2u) {
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst),
                         _mm_loadu_si128(reinterpret_cast<const __m128i*>(src)));
    } else if constexpr (NumWords == 4u) {
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst),
                            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src)));
    } else {
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst),
                            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src)));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + 4u),
                            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + 4u)));
    }
}

static constexpr size_t kA2GStage = 64u;

template <uint32_t NumWords>
struct alignas(32) A2GIngestState {
    uint64_t st[kA2GStage];
    uint64_t inc[kA2GStage];
    uint64_t wx[kA2GStage];
    uint64_t wx2[kA2GStage];
    uint32_t tag[kA2GStage];
    uint64_t words[kA2GStage * NumWords];
    uint64_t c0_words[8];
    uint64_t act_st[8];
    uint64_t act_inc[8];
    uint64_t act_w[8u * NumWords];
    uint32_t act_idx[8];
    uint32_t act_tag[8];
    uint32_t c0_tag;
    uint32_t active;
};

template <uint32_t NumWords>
static inline __attribute__((always_inline)) A2GIngestState<NumWords>* a2g_opaque_state(
    A2GIngestState<NumWords>* p) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : "+r"(p));
#endif
    return p;
}

static inline __attribute__((always_inline)) uint32_t hsum_epi32_ymm(__m256i v) noexcept {
    const __m128i s128 = _mm_add_epi32(_mm256_castsi256_si128(v), _mm256_extracti128_si256(v, 1));
    const __m128i s64  = _mm_add_epi32(s128, _mm_srli_si128(s128, 8));
    const __m128i s32  = _mm_add_epi32(s64,  _mm_srli_si128(s64, 4));
    return static_cast<uint32_t>(_mm_cvtsi128_si32(s32));
}

template <uint32_t NumWords>
OCELOT_NOINLINE static void stage_prepare_a2g(
    A2GIngestState<NumWords>* __restrict__ st,
    const OcelotPrfCtx* __restrict__ prf_ctx,
    const uint8_t* __restrict__ cptr,
    size_t ch,
    int32_t sign,
    uint32_t is_pair3,
    uint32_t upper_limbs,
    uint32_t want_global_s3,
    uint32_t want_pinsketch,
    uint64_t* io_vtc_lo,
    uint64_t* io_vtc_hi,
    uint64_t* io_global_s3,
    uint64_t* io_pinsketch_odd) noexcept {
    avx2_gfni_prf_eval_batch(prf_ctx, cptr, ch, st->st, st->inc, st->tag, st->wx, io_vtc_lo, io_vtc_hi, sign);
    if (want_pinsketch && io_pinsketch_odd) {
        avx2_gfni_gf64_pinsketch_accum_d32(st->wx, ch, io_pinsketch_odd);
    }

    /* Fast Path 1: 4B/8B PAIR3 (`NumWords == 2`, `upper_limbs == 0`, `is_pair3 == 1`) */
    if constexpr (NumWords == 2u) {
        if (upper_limbs == 0u && is_pair3 != 0u) {
            const __m256i vlut = gf64_vlut_256();
            __m256i d_c0 = zero_ymm_a2g();
            __m256i vtag_sum = zero_ymm_a2g();
            size_t i = 0;
#if defined(__clang__)
            #pragma clang loop unroll(disable) vectorize(disable) interleave(disable)
#elif defined(__GNUC__)
            #pragma GCC unroll 1
#endif
            for (; i + 8u <= ch; i += 8u) {
                const __m256i vx0 = _mm256_load_si256(reinterpret_cast<const __m256i*>(st->wx + i + 0u));
                const __m256i vx1 = _mm256_load_si256(reinterpret_cast<const __m256i*>(st->wx + i + 4u));
                const __m256i x2_0 = gf64_mul_256(vx0, vx0, vlut);
                const __m256i x2_1 = gf64_mul_256(vx1, vx1, vlut);
                const __m256i x3_0 = gf64_mul_256(x2_0, vx0, vlut);
                const __m256i x3_1 = gf64_mul_256(x2_1, vx1, vlut);

                const __m256i lo0 = _mm256_unpacklo_epi64(vx0, x3_0);
                const __m256i hi0 = _mm256_unpackhi_epi64(vx0, x3_0);
                const __m256i p0 = _mm256_permute2x128_si256(lo0, hi0, 0x20);
                const __m256i p1 = _mm256_permute2x128_si256(lo0, hi0, 0x31);
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(st->words + (i + 0u) * 2u), p0);
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(st->words + (i + 2u) * 2u), p1);

                const __m256i lo1 = _mm256_unpacklo_epi64(vx1, x3_1);
                const __m256i hi1 = _mm256_unpackhi_epi64(vx1, x3_1);
                const __m256i p2 = _mm256_permute2x128_si256(lo1, hi1, 0x20);
                const __m256i p3 = _mm256_permute2x128_si256(lo1, hi1, 0x31);
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(st->words + (i + 4u) * 2u), p2);
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(st->words + (i + 6u) * 2u), p3);

                d_c0 = _mm256_xor_si256(d_c0, _mm256_xor_si256(_mm256_xor_si256(p0, p1), _mm256_xor_si256(p2, p3)));

                __m256i vt = _mm256_load_si256(reinterpret_cast<const __m256i*>(st->tag + i));
                if (sign < 0) {
                    vt = _mm256_sub_epi32(zero_ymm_a2g(), vt);
                    _mm256_store_si256(reinterpret_cast<__m256i*>(st->tag + i), vt);
                }
                vtag_sum = _mm256_add_epi32(vtag_sum, vt);
            }
            __m128i d128 = _mm_xor_si128(_mm256_castsi256_si128(d_c0), _mm256_extracti128_si256(d_c0, 1));
            uint64_t dx0 = static_cast<uint64_t>(_mm_cvtsi128_si64(d128));
            uint64_t dx3 = static_cast<uint64_t>(_mm_extract_epi64(d128, 1));
            uint32_t dtag = hsum_epi32_ymm(vtag_sum);
            OCELOT_A2G_NO_AUTOVEC
            for (; i < ch; ++i) {
                const uint64_t xi = st->wx[i];
                const uint64_t x3 = gf64_mul_1x(gf64_mul_1x(xi, xi), xi);
                st->words[i * 2u + 0u] = xi;
                st->words[i * 2u + 1u] = x3;
                dx0 ^= xi;
                dx3 ^= x3;
                uint32_t ti = st->tag[i];
                if (sign < 0) { ti = 0u - ti; st->tag[i] = ti; }
                dtag += ti;
            }
            st->c0_words[0] ^= dx0;
            st->c0_words[1] ^= dx3;
            st->c0_tag += dtag;
            if (want_global_s3 && io_global_s3) io_global_s3[0] ^= dx3;
            return;
        }
    }

    /* Fast Path 2: 32B PAIR3 (`NumWords == 8`, `upper_limbs == 3`, `is_pair3 == 1`) */
    if constexpr (NumWords == 8u) {
        if (upper_limbs == 3u && is_pair3 != 0u) {
            const __m256i vlut = gf64_vlut_256();
            __m256i d_lo = zero_ymm_a2g();
            __m256i d_hi = zero_ymm_a2g();
            __m128i vtag_sum = _mm256_castsi256_si128(zero_ymm_a2g());
            size_t i = 0;
#if defined(__clang__)
            #pragma clang loop unroll(disable) vectorize(disable) interleave(disable)
#elif defined(__GNUC__)
            #pragma GCC unroll 1
#endif
            for (; i + 4u <= ch; i += 4u) {
                const __m256i vx4 = _mm256_load_si256(reinterpret_cast<const __m256i*>(st->wx + i));
                _mm256_store_si256(reinterpret_cast<__m256i*>(st->wx2 + i), gf64_mul_256(vx4, vx4, vlut));

                {
                    const size_t k0 = i + 0u, k1 = i + 1u;
                    const __m256i vk0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(cptr + k0 * 32u));
                    const __m256i vk1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(cptr + k1 * 32u));
                    const __m256i vwx0 = _mm256_set1_epi64x(static_cast<long long>(st->wx[k0]));
                    const __m256i vwx1 = _mm256_set1_epi64x(static_cast<long long>(st->wx[k1]));
                    const __m256i vlo0 = _mm256_blend_epi32(vk0, vwx0, 0x03);
                    const __m256i vlo1 = _mm256_blend_epi32(vk1, vwx1, 0x03);
                    _mm256_storeu_si256(reinterpret_cast<__m256i*>(st->words + k0 * 8u + 0u), vlo0);
                    _mm256_storeu_si256(reinterpret_cast<__m256i*>(st->words + k1 * 8u + 0u), vlo1);
                    d_lo = _mm256_xor_si256(d_lo, _mm256_xor_si256(vlo0, vlo1));

                    const __m256i vin0 = _mm256_blend_epi32(vk0, _mm256_set1_epi64x(static_cast<long long>(st->wx2[k0])), 0x03);
                    const __m256i vin1 = _mm256_blend_epi32(vk1, _mm256_set1_epi64x(static_cast<long long>(st->wx2[k1])), 0x03);
                    const __m256i vhi0 = gf64_mul_256(vwx0, vin0, vlut);
                    const __m256i vhi1 = gf64_mul_256(vwx1, vin1, vlut);
                    _mm256_storeu_si256(reinterpret_cast<__m256i*>(st->words + k0 * 8u + 4u), vhi0);
                    _mm256_storeu_si256(reinterpret_cast<__m256i*>(st->words + k1 * 8u + 4u), vhi1);
                    d_hi = _mm256_xor_si256(d_hi, _mm256_xor_si256(vhi0, vhi1));
                }
                {
                    const size_t k2 = i + 2u, k3 = i + 3u;
                    const __m256i vk2 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(cptr + k2 * 32u));
                    const __m256i vk3 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(cptr + k3 * 32u));
                    const __m256i vwx2 = _mm256_set1_epi64x(static_cast<long long>(st->wx[k2]));
                    const __m256i vwx3 = _mm256_set1_epi64x(static_cast<long long>(st->wx[k3]));
                    const __m256i vlo2 = _mm256_blend_epi32(vk2, vwx2, 0x03);
                    const __m256i vlo3 = _mm256_blend_epi32(vk3, vwx3, 0x03);
                    _mm256_storeu_si256(reinterpret_cast<__m256i*>(st->words + k2 * 8u + 0u), vlo2);
                    _mm256_storeu_si256(reinterpret_cast<__m256i*>(st->words + k3 * 8u + 0u), vlo3);
                    d_lo = _mm256_xor_si256(d_lo, _mm256_xor_si256(vlo2, vlo3));

                    const __m256i vin2 = _mm256_blend_epi32(vk2, _mm256_set1_epi64x(static_cast<long long>(st->wx2[k2])), 0x03);
                    const __m256i vin3 = _mm256_blend_epi32(vk3, _mm256_set1_epi64x(static_cast<long long>(st->wx2[k3])), 0x03);
                    const __m256i vhi2 = gf64_mul_256(vwx2, vin2, vlut);
                    const __m256i vhi3 = gf64_mul_256(vwx3, vin3, vlut);
                    _mm256_storeu_si256(reinterpret_cast<__m256i*>(st->words + k2 * 8u + 4u), vhi2);
                    _mm256_storeu_si256(reinterpret_cast<__m256i*>(st->words + k3 * 8u + 4u), vhi3);
                    d_hi = _mm256_xor_si256(d_hi, _mm256_xor_si256(vhi2, vhi3));
                }

                __m128i vt = _mm_load_si128(reinterpret_cast<const __m128i*>(st->tag + i));
                if (sign < 0) {
                    vt = _mm_sub_epi32(_mm256_castsi256_si128(zero_ymm_a2g()), vt);
                    _mm_store_si128(reinterpret_cast<__m128i*>(st->tag + i), vt);
                }
                vtag_sum = _mm_add_epi32(vtag_sum, vt);
            }

            _mm256_store_si256(reinterpret_cast<__m256i*>(st->c0_words + 0u),
                _mm256_xor_si256(_mm256_load_si256(reinterpret_cast<const __m256i*>(st->c0_words + 0u)), d_lo));
            _mm256_store_si256(reinterpret_cast<__m256i*>(st->c0_words + 4u),
                _mm256_xor_si256(_mm256_load_si256(reinterpret_cast<const __m256i*>(st->c0_words + 4u)), d_hi));
            if (want_global_s3 && io_global_s3) {
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(io_global_s3),
                    _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(io_global_s3)), d_hi));
            }
            const __m128i t64 = _mm_add_epi32(vtag_sum, _mm_srli_si128(vtag_sum, 8));
            uint32_t dtag = static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_add_epi32(t64, _mm_srli_si128(t64, 4))));

            OCELOT_A2G_NO_AUTOVEC
            for (; i < ch; ++i) {
                const uint64_t xi = st->wx[i];
                const uint64_t x2 = gf64_mul_1x(xi, xi);
                const uint64_t x3 = gf64_mul_1x(x2, xi);
                const uint64_t u0 = load_le64(cptr + i * 32u + 8u);
                const uint64_t u1 = load_le64(cptr + i * 32u + 16u);
                const uint64_t u2 = load_le64(cptr + i * 32u + 24u);
                const uint64_t m0 = gf64_mul_1x(xi, u0);
                const uint64_t m1 = gf64_mul_1x(xi, u1);
                const uint64_t m2 = gf64_mul_1x(xi, u2);
                uint64_t* wdst = st->words + i * 8u;
                wdst[0] = xi; wdst[1] = u0; wdst[2] = u1; wdst[3] = u2;
                wdst[4] = x3; wdst[5] = m0; wdst[6] = m1; wdst[7] = m2;
                st->c0_words[0] ^= xi; st->c0_words[1] ^= u0; st->c0_words[2] ^= u1; st->c0_words[3] ^= u2;
                st->c0_words[4] ^= x3; st->c0_words[5] ^= m0; st->c0_words[6] ^= m1; st->c0_words[7] ^= m2;
                if (want_global_s3 && io_global_s3) {
                    io_global_s3[0] ^= x3; io_global_s3[1] ^= m0; io_global_s3[2] ^= m1; io_global_s3[3] ^= m2;
                }
                uint32_t ti = st->tag[i];
                if (sign < 0) { ti = 0u - ti; st->tag[i] = ti; }
                dtag += ti;
            }
            st->c0_tag += dtag;
            return;
        }
    }

    /* General Path (SINGLETON & 16B PAIR3) */
    const uint32_t kb = prf_ctx->key_bytes;
    const uint32_t num_val = 1u + upper_limbs;
    if (is_pair3 || (want_global_s3 && io_global_s3)) {
        avx2_gfni_gf64_cube_batch(st->wx, is_pair3 ? st->wx2 : nullptr,
                                  (want_global_s3 && io_global_s3) ? &io_global_s3[0] : nullptr, ch);
    }
    OCELOT_A2G_NO_AUTOVEC
    for (size_t i = 0; i < ch; ++i) {
        uint64_t* wdst = st->words + i * NumWords;
        const uint64_t xi = st->wx[i];
        wdst[0] = xi;
        for (uint32_t l = 0; l < upper_limbs; ++l) {
            const uint64_t ul = load_le64(cptr + i * kb + 8u * (1u + l));
            wdst[1u + l] = ul;
            if (is_pair3 || (want_global_s3 && io_global_s3)) {
                const uint64_t ml = gf64_mul_1x(xi, ul);
                if (is_pair3) wdst[num_val + 1u + l] = ml;
                if (want_global_s3 && io_global_s3) io_global_s3[1u + l] ^= ml;
            }
        }
        if (is_pair3) wdst[num_val] = st->wx2[i];
        uint32_t ti = st->tag[i];
        if (sign < 0) { ti = 0u - ti; st->tag[i] = ti; }
        st->c0_tag += ti;
        for (uint32_t w = 0; w < NumWords; ++w) st->c0_words[w] ^= wdst[w];
    }
}

template <uint32_t NumWords, uint32_t Stride>
OCELOT_NOINLINE static void ingest_chunk_step_a2g(
    A2GIngestState<NumWords>* __restrict__ st,
    size_t ch,
    uint32_t max_cells,
    uint32_t signed_cnt,
    uint8_t* __restrict__ io_cells,
    const Q24SchedSpec* __restrict__ sched) noexcept {
    size_t pos = 0u;
    uint32_t active = st->active;
    while (active < 8u && pos < ch) {
        uint64_t ls = st->st[pos], li = st->inc[pos];
        const uint32_t idx1 = next_cell_q24_a2g(0u, splitmix64_step_one(ls, li), sched);
        if (idx1 < max_cells) {
            st->act_st[active] = ls;
            st->act_inc[active] = li;
            st->act_idx[active] = idx1;
            st->act_tag[active] = st->tag[pos];
            copy_words_vec_a2g<NumWords>(st->act_w + active * NumWords, st->words + pos * NumWords);
            ++active;
        }
        ++pos;
    }
    while (active == 8u && pos < ch) {
        for (unsigned s = 0; s < 8u; ++s) {
            accum_cell_a2g<NumWords, Stride>(io_cells, st->act_idx[s], st->act_w + s * NumWords, st->act_tag[s], signed_cnt);
        }
        uint64_t u0 = splitmix64_step_one(st->act_st[0], st->act_inc[0]);
        uint64_t u1 = splitmix64_step_one(st->act_st[1], st->act_inc[1]);
        uint64_t u2 = splitmix64_step_one(st->act_st[2], st->act_inc[2]);
        uint64_t u3 = splitmix64_step_one(st->act_st[3], st->act_inc[3]);
        uint64_t u4 = splitmix64_step_one(st->act_st[4], st->act_inc[4]);
        uint64_t u5 = splitmix64_step_one(st->act_st[5], st->act_inc[5]);
        uint64_t u6 = splitmix64_step_one(st->act_st[6], st->act_inc[6]);
        uint64_t u7 = splitmix64_step_one(st->act_st[7], st->act_inc[7]);
        const uint64_t u_arr[8] = {u0, u1, u2, u3, u4, u5, u6, u7};
        for (unsigned s = 0; s < 8u; ++s) {
            const uint32_t nxt = next_cell_q24_a2g(st->act_idx[s], u_arr[s], sched);
            if (nxt < max_cells) {
                st->act_idx[s] = nxt;
            } else {
                bool refilled = false;
                while (pos < ch) {
                    uint64_t ls = st->st[pos], li = st->inc[pos];
                    const uint32_t idx1 = next_cell_q24_a2g(0u, splitmix64_step_one(ls, li), sched);
                    if (idx1 < max_cells) {
                        st->act_st[s] = ls;
                        st->act_inc[s] = li;
                        st->act_idx[s] = idx1;
                        st->act_tag[s] = st->tag[pos];
                        copy_words_vec_a2g<NumWords>(st->act_w + s * NumWords, st->words + pos * NumWords);
                        ++pos;
                        refilled = true;
                        break;
                    }
                    ++pos;
                }
                if (!refilled) {
                    st->act_idx[s] = OCELOT_CELL_END;
                    active = 7u;
                }
            }
        }
        if (active < 8u) {
            uint32_t wpos = 0u;
            for (unsigned s = 0; s < 8u; ++s) {
                if (st->act_idx[s] < max_cells) {
                    if (wpos != s) {
                        st->act_st[wpos] = st->act_st[s];
                        st->act_inc[wpos] = st->act_inc[s];
                        st->act_idx[wpos] = st->act_idx[s];
                        st->act_tag[wpos] = st->act_tag[s];
                        copy_words_vec_a2g<NumWords>(st->act_w + wpos * NumWords, st->act_w + s * NumWords);
                    }
                    ++wpos;
                }
            }
            active = wpos;
        }
    }
    st->active = active;
}

template <uint32_t NumWords, uint32_t Stride>
OCELOT_NOINLINE static void ingest_finish_a2g(
    A2GIngestState<NumWords>* __restrict__ st,
    size_t key_count,
    uint32_t max_cells,
    uint32_t signed_cnt,
    uint8_t* __restrict__ io_cells,
    const Q24SchedSpec* __restrict__ sched) noexcept {
    const uint32_t active = st->active;
    for (uint32_t s = 0; s < active; ++s) {
        uint32_t idx = st->act_idx[s];
        uint64_t ls = st->act_st[s], li = st->act_inc[s];
        const uint64_t* __restrict__ wptr = st->act_w + s * NumWords;
        const uint32_t stag = st->act_tag[s];
        while (idx < max_cells) {
            accum_cell_a2g<NumWords, Stride>(io_cells, idx, wptr, stag, signed_cnt);
            idx = next_cell_q24_a2g(idx, splitmix64_step_one(ls, li), sched);
        }
    }
    accum_cell_a2g<NumWords, Stride>(
        io_cells, 0u, st->c0_words, st->c0_tag, static_cast<uint32_t>(key_count) * signed_cnt);
}

template <uint32_t NumWords, uint32_t Stride>
OCELOT_NOINLINE static void ingest_loop_a2g(
    const OcelotPrfCtx* prf_ctx,
    const uint8_t* ptr,
    size_t key_count,
    int32_t sign,
    uint32_t max_cells,
    uint32_t is_pair3,
    uint32_t upper_limbs,
    uint32_t want_global_s3,
    uint32_t want_pinsketch,
    uint8_t* io_cells,
    uint64_t* io_vtc_lo,
    uint64_t* io_vtc_hi,
    uint64_t* io_global_s3,
    uint64_t* io_pinsketch_odd,
    const Q24SchedSpec* sched) noexcept {
    const uint32_t kb = prf_ctx->key_bytes;
    const uint32_t signed_cnt = (sign >= 0) ? 1u : UINT32_C(0xFFFFFFFF);
    A2GIngestState<NumWords> state_raw;
    A2GIngestState<NumWords>* st = a2g_opaque_state(&state_raw);
    OCELOT_A2G_NO_AUTOVEC
    for (unsigned w = 0; w < 8u; ++w) st->c0_words[w] = 0ULL;
    st->c0_tag = 0u;
    st->active = 0u;

    for (size_t base = 0; base < key_count; base += kA2GStage) {
        const size_t ch = ((key_count - base) > kA2GStage) ? kA2GStage : (key_count - base);
        stage_prepare_a2g<NumWords>(st, prf_ctx, ptr + base * kb, ch, sign, is_pair3, upper_limbs,
                                    want_global_s3, want_pinsketch, io_vtc_lo, io_vtc_hi,
                                    io_global_s3, io_pinsketch_odd);
        ingest_chunk_step_a2g<NumWords, Stride>(st, ch, max_cells, signed_cnt, io_cells, sched);
    }
    ingest_finish_a2g<NumWords, Stride>(st, key_count, max_cells, signed_cnt, io_cells, sched);
}

OCELOT_NOINLINE void tu_ingest_q24_stream(
    const OcelotPrfCtx* prf_ctx,
    const void* keys,
    size_t key_count,
    int32_t sign,
    uint32_t sched_id,
    uint32_t max_cells,
    uint32_t cell_stride_bytes,
    uint32_t is_pair3,
    uint32_t upper_limbs,
    uint32_t want_global_s3,
    uint32_t want_pinsketch,
    uint8_t* io_cells,
    uint64_t* io_vtc_lo,
    uint64_t* io_vtc_hi,
    uint64_t* io_global_s3,
    uint64_t* io_pinsketch_odd) noexcept {
    if (key_count == 0u || max_cells == 0u) return;
    const Q24SchedSpec sched = q24_sched_spec(sched_id);
    const uint8_t* ptr = static_cast<const uint8_t*>(keys);
    if (cell_stride_bytes == 32u) {
        ingest_loop_a2g<2u, 32u>(prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
                                 want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
                                 io_global_s3, io_pinsketch_odd, &sched);
    } else if (cell_stride_bytes == 16u) {
        ingest_loop_a2g<1u, 16u>(prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
                                 want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
                                 io_global_s3, io_pinsketch_odd, &sched);
    } else if (cell_stride_bytes == 48u) {
        ingest_loop_a2g<4u, 48u>(prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
                                 want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
                                 io_global_s3, io_pinsketch_odd, &sched);
    } else {
        ingest_loop_a2g<8u, 80u>(prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
                                 want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
                                 io_global_s3, io_pinsketch_odd, &sched);
    }
}

#undef OCELOT_A2G_NO_AUTOVEC


/* OCELOT_2.0 (`OC20`) AVX2 + GFNI + VAES Kernels (`Slots 10..13`, 256b VEX GFNI, 0 EVEX) */
static inline void tu_v2_aesenc1_u64x2(
    uint64_t& io_lo, uint64_t& io_hi, uint64_t rk_lo, uint64_t rk_hi) noexcept {
    const __m128i vs  = _mm_set_epi64x(static_cast<long long>(io_hi), static_cast<long long>(io_lo));
    const __m128i vrk = _mm_set_epi64x(static_cast<long long>(rk_hi), static_cast<long long>(rk_lo));
    const __m128i vo  = _mm_aesenc_si128(vs, vrk);
    io_lo = static_cast<uint64_t>(_mm_cvtsi128_si64(vo));
    io_hi = static_cast<uint64_t>(_mm_extract_epi64(vo, 1));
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

#if defined(__GNUC__) && !defined(__clang__) && (__GNUC__ <= 12)
#pragma GCC diagnostic pop
#endif
