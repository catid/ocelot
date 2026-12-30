/*
 * Ocelot AVX2 + 128-bit PCLMULQDQ + AES-NI Kernel TU (`OCELOT_ISA_AVX2`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Scoped flags: -mavx2 -mpclmul -maes -mbmi -mbmi2 -mlzcnt -mpopcnt
 *               -mno-avx512f -mno-gfni -mno-vpclmulqdq -mno-vaes
 * Strictly 0 EVEX, 0 GFNI, 0 256/512-bit VPCLMULQDQ, 0 256/512-bit VAES.
 */

#include "../internal/ocelot_kernels.hpp"
#if defined(__x86_64__) || defined(_M_X64)
#include "../internal/ocelot_q24_tables.hpp"
#include "../internal/ocelot_sync_tables.hpp"
#if defined(__GNUC__) && !defined(__clang__) && (__GNUC__ <= 12)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wuninitialized"
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif
#include <immintrin.h>
#include <string.h>

#if defined(__clang__)
#  pragma clang attribute push(__attribute__((target("avx2,pclmul,aes,bmi,bmi2,lzcnt,popcnt,no-avx512f,no-gfni,no-vpclmulqdq,no-vaes"))), apply_to=function)
#endif

namespace ocelot {
namespace {
namespace avx2_impl {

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

/* 128-bit 2-lane PCLMULQDQ (0 256-bit VPCLMULQDQ!) */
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

/* 4-way pipelined 128-bit AES-NI (0 VAES %ymm!) */
static inline __m128i aes128_mmo_1x(const uint8_t rk[11][16], __m128i m) noexcept {
    __m128i s = _mm_xor_si128(m, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[0])));
    for (unsigned r = 1; r <= 9; ++r) {
        s = _mm_aesenc_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[r])));
    }
    return _mm_xor_si128(_mm_aesenclast_si128(s, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[10]))), m);
}

static inline void aes128_mmo_4x(
    const uint8_t rk[11][16],
    __m128i m0, __m128i m1, __m128i m2, __m128i m3,
    __m128i& o0, __m128i& o1, __m128i& o2, __m128i& o3) noexcept {
    const uint8_t (*rk_p)[16] = rk;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : "+r"(rk_p));
#endif
    __m128i k = _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk_p[0]));
    __m128i s0 = _mm_xor_si128(m0, k), s1 = _mm_xor_si128(m1, k);
    __m128i s2 = _mm_xor_si128(m2, k), s3 = _mm_xor_si128(m3, k);
#if defined(__clang__)
    #pragma clang loop unroll(disable)
#elif defined(__GNUC__)
    #pragma GCC unroll 1
#endif
    for (unsigned r = 1; r <= 9; ++r) {
        const uint8_t* rkr = rk_p[r];
#if defined(__GNUC__) || defined(__clang__)
        __asm__("" : "+r"(rkr));
#endif
        k = _mm_loadu_si128(reinterpret_cast<const __m128i*>(rkr));
        s0 = _mm_aesenc_si128(s0, k); s1 = _mm_aesenc_si128(s1, k);
        s2 = _mm_aesenc_si128(s2, k); s3 = _mm_aesenc_si128(s3, k);
    }
    k = _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk_p[10]));
    o0 = _mm_xor_si128(_mm_aesenclast_si128(s0, k), m0);
    o1 = _mm_xor_si128(_mm_aesenclast_si128(s1, k), m1);
    o2 = _mm_xor_si128(_mm_aesenclast_si128(s2, k), m2);
    o3 = _mm_xor_si128(_mm_aesenclast_si128(s3, k), m3);
}

template <int R>
static inline __m256i rotl64_256(__m256i x) noexcept {
    if constexpr (R == 32) return _mm256_shuffle_epi32(x, 0xB1);
    else return _mm256_or_si256(_mm256_slli_epi64(x, R), _mm256_srli_epi64(x, 64 - R));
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

OCELOT_NOINLINE void avx2_prf_eval_batch(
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
            prf_sip_item_pass_ymm(ctx, ptr, count, out_prng_lo, out_prng_hi, out_tag32_odd);
        }
        if (out_whitened_x0) {
            prf_sip_whiten_pass_ymm(ctx, ptr, count, out_whitened_x0);
        }
        if (want_vtc) {
            prf_sip_vtc_pass_ymm(ctx, ptr, count, vtc_lo, vtc_hi, vtc_sign);
        }
    } else {
        alignas(16) static constexpr uint64_t kVtcChainXor128_a2[2] = {kVtcChainXorLo, kVtcChainXorHi};
        auto load1 = [kb](const uint8_t* p) noexcept -> __m128i {
            if (kb == 4u) return _mm_cvtsi64_si128(static_cast<long long>(load_le32(p)));
            if (kb == 8u) return _mm_cvtsi64_si128(static_cast<long long>(load_le64(p)));
            return _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
        };
        auto emit1 = [&](size_t idx, __m128i hv) noexcept {
            const uint64_t h_lo = static_cast<uint64_t>(_mm_cvtsi128_si64(hv));
            const uint64_t h_hi = static_cast<uint64_t>(_mm_extract_epi64(hv, 1));
            if (out_prng_lo) out_prng_lo[idx] = h_lo;
            if (out_prng_hi) out_prng_hi[idx] = h_hi | 1ULL;
            if (out_tag32_odd) out_tag32_odd[idx] = static_cast<uint32_t>(h_hi >> 32) | 1u;
        };
        const bool want_item = (out_prng_lo != nullptr || out_prng_hi != nullptr || out_tag32_odd != nullptr);
        size_t i = 0;
        for (; i + 4u <= count; i += 4u) {
            const uint8_t* p0 = ptr + (i + 0u) * kb;
            const uint8_t* p1 = ptr + (i + 1u) * kb;
            const uint8_t* p2 = ptr + (i + 2u) * kb;
            const uint8_t* p3 = ptr + (i + 3u) * kb;
            if (want_item) {
                __m128i h0, h1, h2, h3;
                aes128_mmo_4x(ctx->aes_rk1, load1(p0), load1(p1), load1(p2), load1(p3), h0, h1, h2, h3);
                if (kb == 32u) {
                    const uint64_t t0_lo = static_cast<uint64_t>(_mm_cvtsi128_si64(h0)), t0_hi = static_cast<uint64_t>(_mm_extract_epi64(h0, 1));
                    const uint64_t t1_lo = static_cast<uint64_t>(_mm_cvtsi128_si64(h1)), t1_hi = static_cast<uint64_t>(_mm_extract_epi64(h1, 1));
                    const uint64_t t2_lo = static_cast<uint64_t>(_mm_cvtsi128_si64(h2)), t2_hi = static_cast<uint64_t>(_mm_extract_epi64(h2, 1));
                    const uint64_t t3_lo = static_cast<uint64_t>(_mm_cvtsi128_si64(h3)), t3_hi = static_cast<uint64_t>(_mm_extract_epi64(h3, 1));
                    aes128_mmo_4x(ctx->aes_rk2,
                                  _mm_xor_si128(h0, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p0 + 16))),
                                  _mm_xor_si128(h1, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p1 + 16))),
                                  _mm_xor_si128(h2, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p2 + 16))),
                                  _mm_xor_si128(h3, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p3 + 16))),
                                  h0, h1, h2, h3);
                    h0 = _mm_xor_si128(h0, _mm_set_epi64x(static_cast<long long>(t0_hi), static_cast<long long>(t0_lo)));
                    h1 = _mm_xor_si128(h1, _mm_set_epi64x(static_cast<long long>(t1_hi), static_cast<long long>(t1_lo)));
                    h2 = _mm_xor_si128(h2, _mm_set_epi64x(static_cast<long long>(t2_hi), static_cast<long long>(t2_lo)));
                    h3 = _mm_xor_si128(h3, _mm_set_epi64x(static_cast<long long>(t3_hi), static_cast<long long>(t3_lo)));
                }
                emit1(i + 0u, h0);
                emit1(i + 1u, h1);
                emit1(i + 2u, h2);
                emit1(i + 3u, h3);
            }
            if (out_whitened_x0) {
                if (kb == 4u) {
                    out_whitened_x0[i + 0u] = static_cast<uint64_t>(load_le32(p0));
                    out_whitened_x0[i + 1u] = static_cast<uint64_t>(load_le32(p1));
                    out_whitened_x0[i + 2u] = static_cast<uint64_t>(load_le32(p2));
                    out_whitened_x0[i + 3u] = static_cast<uint64_t>(load_le32(p3));
                } else if (kb == 8u) {
                    out_whitened_x0[i + 0u] = load_le64(p0);
                    out_whitened_x0[i + 1u] = load_le64(p1);
                    out_whitened_x0[i + 2u] = load_le64(p2);
                    out_whitened_x0[i + 3u] = load_le64(p3);
                } else if (kb == 16u) {
                    __m128i w0, w1, w2, w3;
                    aes128_mmo_4x(ctx->aes_rk_vtc,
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
                    aes128_mmo_4x(ctx->aes_rk_vtc,
                        _mm_loadu_si128(reinterpret_cast<const __m128i*>(p0 + 8)),
                        _mm_loadu_si128(reinterpret_cast<const __m128i*>(p1 + 8)),
                        _mm_loadu_si128(reinterpret_cast<const __m128i*>(p2 + 8)),
                        _mm_loadu_si128(reinterpret_cast<const __m128i*>(p3 + 8)), w0, w1, w2, w3);
                    aes128_mmo_4x(ctx->aes_rk_vtc,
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
                aes128_mmo_4x(ctx->aes_rk_vtc, load1(p0), load1(p1), load1(p2), load1(p3), v0, v1, v2, v3);
                if (kb == 32u) {
                    const __m128i cx = _mm_load_si128(reinterpret_cast<const __m128i*>(kVtcChainXor128_a2));
                    aes128_mmo_4x(ctx->aes_rk_vtc,
                        _mm_xor_si128(_mm_xor_si128(v0, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p0 + 16))), cx),
                        _mm_xor_si128(_mm_xor_si128(v1, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p1 + 16))), cx),
                        _mm_xor_si128(_mm_xor_si128(v2, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p2 + 16))), cx),
                        _mm_xor_si128(_mm_xor_si128(v3, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p3 + 16))), cx),
                        v0, v1, v2, v3);
                }
                vtc128_add_u64(vtc_lo, vtc_hi, static_cast<uint64_t>(_mm_cvtsi128_si64(v0)), static_cast<uint64_t>(_mm_extract_epi64(v0, 1)), vtc_sign);
                vtc128_add_u64(vtc_lo, vtc_hi, static_cast<uint64_t>(_mm_cvtsi128_si64(v1)), static_cast<uint64_t>(_mm_extract_epi64(v1, 1)), vtc_sign);
                vtc128_add_u64(vtc_lo, vtc_hi, static_cast<uint64_t>(_mm_cvtsi128_si64(v2)), static_cast<uint64_t>(_mm_extract_epi64(v2, 1)), vtc_sign);
                vtc128_add_u64(vtc_lo, vtc_hi, static_cast<uint64_t>(_mm_cvtsi128_si64(v3)), static_cast<uint64_t>(_mm_extract_epi64(v3, 1)), vtc_sign);
            }
        }
        for (; i < count; ++i) {
            const uint8_t* p = ptr + i * kb;
            if (want_item) {
                __m128i hb = aes128_mmo_1x(ctx->aes_rk1, load1(p));
                if (kb == 32u) {
                    const uint64_t t_lo = static_cast<uint64_t>(_mm_cvtsi128_si64(hb));
                    const uint64_t t_hi = static_cast<uint64_t>(_mm_extract_epi64(hb, 1));
                    hb = _mm_xor_si128(
                        aes128_mmo_1x(ctx->aes_rk2, _mm_xor_si128(hb, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 16)))),
                        _mm_set_epi64x(static_cast<long long>(t_hi), static_cast<long long>(t_lo)));
                }
                emit1(i, hb);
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
                __m128i vb = aes128_mmo_1x(ctx->aes_rk_vtc, load1(p));
                if (kb == 32u) {
                    const __m128i cx = _mm_load_si128(reinterpret_cast<const __m128i*>(kVtcChainXor128_a2));
                    vb = aes128_mmo_1x(ctx->aes_rk_vtc, _mm_xor_si128(_mm_xor_si128(vb, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 16))), cx));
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

static inline __m256i mul64_256(__m256i a, __m256i b) noexcept {
    const __m256i a_hi = _mm256_srli_epi64(a, 32);
    const __m256i b_hi = _mm256_srli_epi64(b, 32);
    const __m256i lo_lo = _mm256_mul_epu32(a, b);
    const __m256i cross = _mm256_add_epi64(_mm256_mul_epu32(a, b_hi), _mm256_mul_epu32(a_hi, b));
    return _mm256_add_epi64(lo_lo, _mm256_slli_epi64(cross, 32));
}

OCELOT_NOINLINE void avx2_splitmix64_step_batch(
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

OCELOT_NOINLINE static void tu_gf64_inv4_half(
    const uint64_t a1_in[4], uint64_t out[4]) noexcept {
    const __m128i vlut   = gf64_vlut_128();
    const __m128i sq_tbl = gf64_sq_tbl_128();
    const __m128i zero   = _mm_setzero_si128();
    const __m128i one    = _mm_set1_epi64x(1LL);
    const __m128i r0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(a1_in + 0u));
    const __m128i r1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(a1_in + 2u));
    const __m128i z0 = _mm_cmpeq_epi64(r0, zero);
    const __m128i z1 = _mm_cmpeq_epi64(r1, zero);
    const __m128i a0 = _mm_blendv_epi8(r0, one, z0);
    const __m128i a1 = _mm_blendv_epi8(r1, one, z1);
    const __m128i p01 = gf64_mul_128(a0, a1, vlut);

    __m128i c = p01;
    auto step1 = [&](__m128i y, unsigned nsq) noexcept {
        __m128i t = c;
        for (unsigned r = 0; r < nsq; ++r) {
            t = gf64_sqr_128(t, sq_tbl, vlut);
        }
        c = gf64_mul_128(t, y, vlut);
    };
    step1(p01, 1u);
    step1(p01, 1u);
    step1(c,   3u);
    step1(p01, 1u);
    const __m128i s = c;
    step1(s,  7u);
    step1(c, 14u);
    step1(c, 28u);
    step1(s,  7u);
    const __m128i inv01 = gf64_sqr_128(c, sq_tbl, vlut);

    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + 0u), _mm_andnot_si128(z0, gf64_mul_128(inv01, a1, vlut)));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + 2u), _mm_andnot_si128(z1, gf64_mul_128(inv01, a0, vlut)));
}

OCELOT_NOINLINE static void tu_gf64_inv8_batch(
    const uint64_t a1_in[8], uint64_t out[8]) noexcept {
    tu_gf64_inv4_half(a1_in + 0u, out + 0u);
    tu_gf64_inv4_half(a1_in + 4u, out + 4u);
}

OCELOT_NOINLINE void avx2_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t count) noexcept {
    if (b == nullptr && count == 8u) { tu_gf64_inv8_batch(a, out); return; }
    const __m128i vlut = gf64_vlut_128();
    size_t i = 0;
    for (; i + 4u <= count; i += 4u) {
        const __m128i r0 = gf64_mul_128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(a + i)),
                                        _mm_loadu_si128(reinterpret_cast<const __m128i*>(b + i)), vlut);
        const __m128i r1 = gf64_mul_128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(a + i + 2)),
                                        _mm_loadu_si128(reinterpret_cast<const __m128i*>(b + i + 2)), vlut);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + i), r0);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + i + 2), r1);
    }
    for (; i < count; ++i) out[i] = gf64_mul_1x(a[i], b[i], vlut);
}

OCELOT_NOINLINE void avx2_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, size_t count) noexcept {
    const __m128i vlut   = gf64_vlut_128();
    const __m128i sq_tbl = gf64_sq_tbl_128();
    size_t i = 0;
    for (; i + 4u <= count; i += 4u) {
        const __m128i v0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(x + i));
        const __m128i v1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(x + i + 2));
        const __m128i r0 = gf64_mul_128(gf64_sqr_128(v0, sq_tbl, vlut), v0, vlut);
        const __m128i r1 = gf64_mul_128(gf64_sqr_128(v1, sq_tbl, vlut), v1, vlut);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_x3 + i), r0);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_x3 + i + 2), r1);
    }
    for (; i < count; ++i) {
        const uint64_t xi = x[i];
        out_x3[i] = gf64_mul_1x(gf64_mul_1x(xi, xi, vlut), xi, vlut);
    }
}

OCELOT_NOINLINE void avx2_gf64_artin_schreier_batch(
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

OCELOT_NOINLINE void avx2_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t count, uint64_t syndromes_odd[32]) noexcept {
    const __m128i vlut   = gf64_vlut_128();
    const __m128i sq_tbl = gf64_sq_tbl_128();
    size_t i = 0;
    for (; i + 4u <= count; i += 4u) {
        __m128i p0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(x + i + 0));
        __m128i p1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(x + i + 2));
        const __m128i x2_0 = gf64_sqr_128(p0, sq_tbl, vlut);
        const __m128i x2_1 = gf64_sqr_128(p1, sq_tbl, vlut);
        syndromes_odd[0] ^= hxor_xmm_u64(_mm_xor_si128(p0, p1));
        for (unsigned j = 1; j < 32u; ++j) {
            p0 = gf64_mul_128(p0, x2_0, vlut);
            p1 = gf64_mul_128(p1, x2_1, vlut);
            syndromes_odd[j] ^= hxor_xmm_u64(_mm_xor_si128(p0, p1));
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

OCELOT_NOINLINE void avx2_gf64_mul_scalar_xor_batch(
    uint64_t scalar_c, const uint64_t* src, uint64_t* io_dst, size_t count) noexcept {
    if (scalar_c == 0ULL || count == 0u) return;
    const __m128i vlut = gf64_vlut_128();
    const __m128i vc   = _mm_set1_epi64x(static_cast<long long>(scalar_c));
    size_t i = 0;
    for (; i + 4u <= count; i += 4u) {
        const __m128i p0 = gf64_mul_128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i)), vc, vlut);
        const __m128i p1 = gf64_mul_128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i + 2)), vc, vlut);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(io_dst + i),     _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(io_dst + i)), p0));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(io_dst + i + 2), _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(io_dst + i + 2)), p1));
    }
    for (; i < count; ++i) io_dst[i] ^= gf64_mul_1x(scalar_c, src[i], vlut);
}

OCELOT_NOINLINE void avx2_cells_combine_homomorphic(
    void* dst_cells, const void* src_cells, size_t cell_count,
    uint32_t cell_stride_bytes, int32_t sign) noexcept {
    uint8_t* dst = static_cast<uint8_t*>(dst_cells);
    const uint8_t* src = static_cast<const uint8_t*>(src_cells);
    size_t c = 0;
    if (cell_stride_bytes == 32u) {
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
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst),
                _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst)),
                                 _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src))));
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
    avx2_prf_eval_batch(ctx, keys, count, lo, hi, tag, wx, vtc_lo, vtc_hi, vtc_sign);
}
static inline void tu_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, size_t n) noexcept {
    avx2_gf64_cube_batch(x, out_x3, n);
}
static inline void tu_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept {
    avx2_gf64_mul_batch(a, b, out, n);
}
static inline void tu_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t n, uint64_t syn[32]) noexcept {
    avx2_gf64_pinsketch_accum_d32(x, n, syn);
}
#include "ocelot_avx2_ingest_impl.hpp"
#undef OCELOT_A2_INGEST_INLINE



static inline void tu_v2_gf64_mul_batch(const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept { avx2_gf64_mul_batch(a, b, out, n); }
#define OCELOT_SYNC_ISA_AVX2 1
#include "ocelot_sync_generic_impl.hpp"
#undef OCELOT_SYNC_ISA_AVX2


static constexpr OcelotKernelTable kAvx2Kernels = {
    OCELOT_ISA_AVX2,
    "AVX2",
    &avx2_prf_eval_batch,
    &avx2_splitmix64_step_batch,
    &avx2_gf64_mul_batch,
    &avx2_gf64_cube_batch,
    &avx2_gf64_artin_schreier_batch,
    &avx2_gf64_pinsketch_accum_d32,
    &avx2_gf64_mul_scalar_xor_batch,
    &avx2_cells_combine_homomorphic,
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
static_assert(ocelot_kernel_table_complete(kAvx2Kernels), "kAvx2Kernels must populate all 19 kernel slots");

} // namespace avx2_impl
} // namespace

const OcelotKernelTable* ocelot_get_kernels_avx2() noexcept {
    return &avx2_impl::kAvx2Kernels;
}

} // namespace ocelot

#if defined(__GNUC__) && !defined(__clang__) && (__GNUC__ <= 12)
#pragma GCC diagnostic pop
#endif

#if defined(__clang__)
#  pragma clang attribute pop
#endif
#endif /* defined(__x86_64__) || defined(_M_X64) */
