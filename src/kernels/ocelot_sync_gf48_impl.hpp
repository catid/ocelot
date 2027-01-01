/*
 * Ocelot Wave 2 (`OCSY` 1.0) Per-ISA Canonical GF(2^48) (0x2D), Gold G12/G24 Power Chain,
 * Batched BCH-3 Solver & 11-Row GF(256) (0x11B) Dense Accumulator
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

/* ==========================================================================
 * 1. Single-Element GF(2^48) (0x2D) Multiply, Square, Fold, Frobenius & Inverse
 * ========================================================================== */

static inline __attribute__((always_inline)) uint64_t sync_gf48_fold(uint64_t lo48, uint64_t hi48) noexcept {
    const uint64_t m = (lo48 & kSyncGf48Mask) ^ hi48 ^ (hi48 << 2u) ^ (hi48 << 3u) ^ (hi48 << 5u);
    const uint64_t t = m >> 48u;
    return (m & kSyncGf48Mask) ^ t ^ (t << 2u) ^ (t << 3u) ^ (t << 5u);
}

#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512) || \
    defined(OCELOT_SYNC_ISA_AVX2_GFNI) || defined(OCELOT_SYNC_ISA_AVX2) || \
    defined(OCELOT_SYNC_ISA_SSSE3_PCLMUL)

static inline __attribute__((always_inline)) void sync_gf48_clmul_one(uint64_t a, uint64_t b, uint64_t& lo48, uint64_t& hi48) noexcept {
    const __m128i va = _mm_cvtsi64_si128(static_cast<long long>(a & kSyncGf48Mask));
    const __m128i vb = _mm_cvtsi64_si128(static_cast<long long>(b & kSyncGf48Mask));
    const __m128i p  = _mm_clmulepi64_si128(va, vb, 0x00);
    const uint64_t p0 = static_cast<uint64_t>(_mm_cvtsi128_si64(p));
    const uint64_t p1 = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(p, 8)));
    lo48 = p0 & kSyncGf48Mask;
    hi48 = (p0 >> 48u) | (p1 << 16u);
}

static inline __attribute__((always_inline)) uint64_t sync_gf48_mul_one(uint64_t a, uint64_t b) noexcept {
    uint64_t lo = 0ULL, hi = 0ULL;
    sync_gf48_clmul_one(a, b, lo, hi);
    return sync_gf48_fold(lo, hi);
}

static inline __attribute__((always_inline)) uint64_t sync_gf48_sqr_one(uint64_t a) noexcept {
    uint64_t lo = 0ULL, hi = 0ULL;
    sync_gf48_clmul_one(a, a, lo, hi);
    return sync_gf48_fold(lo, hi);
}

#elif defined(OCELOT_SYNC_ISA_NEON_PMULL)

#if defined(OCELOT_SYNC_ISA_NEON_SHA3)
/* 2-lane SIMD GF(2^48) (0x2D) reducer via FEAT_SHA3 `veor3q_u8` (exact ARM64 analogue of AVX-512 VPTERNLOGQ 0x96!) */
static inline __attribute__((always_inline)) uint64x2_t sync_neon_sha3_eor3_u64(
    uint64x2_t a, uint64x2_t b, uint64x2_t c) noexcept {
    return vreinterpretq_u64_u8(
        veor3q_u8(vreinterpretq_u8_u64(a), vreinterpretq_u8_u64(b), vreinterpretq_u8_u64(c)));
}
static inline __attribute__((always_inline)) uint64x2_t sync_neon_sha3_gf48_reduce_2x(
    uint64x2_t p0, uint64x2_t p1) noexcept {
    const uint64x2_t vmask = vdupq_n_u64(kSyncGf48Mask);
    const uint8x16_t vz    = vdupq_n_u8(0u);
    const uint64x2_t lo    = vandq_u64(vuzp1q_u64(p0, p1), vmask);
    const uint64x2_t h0    = vreinterpretq_u64_u8(vextq_u8(vreinterpretq_u8_u64(p0), vz, 6));
    const uint64x2_t h1    = vreinterpretq_u64_u8(vextq_u8(vreinterpretq_u8_u64(p1), vz, 6));
    const uint64x2_t hi    = vuzp1q_u64(h0, h1);
    const uint64x2_t m0    = sync_neon_sha3_eor3_u64(lo, hi, vshlq_n_u64(hi, 2));
    const uint64x2_t m     = sync_neon_sha3_eor3_u64(m0, vshlq_n_u64(hi, 3), vshlq_n_u64(hi, 5));
    const uint64x2_t t     = vshrq_n_u64(m, 48);
    const uint64x2_t r0    = sync_neon_sha3_eor3_u64(vandq_u64(m, vmask), t, vshlq_n_u64(t, 2));
    return sync_neon_sha3_eor3_u64(r0, vshlq_n_u64(t, 3), vshlq_n_u64(t, 5));
}

static inline __attribute__((always_inline)) uint64x2_t sync_neon_sha3_gf48_mul_2x(
    uint64x2_t a, uint64x2_t b) noexcept {
    const uint64x2_t vmask = vdupq_n_u64(kSyncGf48Mask);
    const poly64x2_t pa = vreinterpretq_p64_u64(vandq_u64(a, vmask));
    const poly64x2_t pb = vreinterpretq_p64_u64(vandq_u64(b, vmask));
    const uint64x2_t p0 = vreinterpretq_u64_p128(
        vmull_p64(vget_lane_p64(vget_low_p64(pa), 0), vget_lane_p64(vget_low_p64(pb), 0)));
    const uint64x2_t p1 = vreinterpretq_u64_p128(vmull_high_p64(pa, pb));
    return sync_neon_sha3_gf48_reduce_2x(p0, p1);
}
#endif

static inline __attribute__((always_inline)) void sync_gf48_clmul_one(uint64_t a, uint64_t b, uint64_t& lo48, uint64_t& hi48) noexcept {
    const poly128_t p = vmull_p64(static_cast<poly64_t>(a & kSyncGf48Mask),
                                  static_cast<poly64_t>(b & kSyncGf48Mask));
    const uint64x2_t v = vreinterpretq_u64_p128(p);
    const uint64_t p0 = vgetq_lane_u64(v, 0);
    const uint64_t p1 = vgetq_lane_u64(v, 1);
    lo48 = p0 & kSyncGf48Mask;
    hi48 = (p0 >> 48u) | (p1 << 16u);
}

static inline __attribute__((always_inline)) uint64_t sync_gf48_mul_one(uint64_t a, uint64_t b) noexcept {
    uint64_t lo = 0ULL, hi = 0ULL;
    sync_gf48_clmul_one(a, b, lo, hi);
    return sync_gf48_fold(lo, hi);
}

static inline __attribute__((always_inline)) uint64_t sync_gf48_sqr_one(uint64_t a) noexcept {
    uint64_t lo = 0ULL, hi = 0ULL;
    sync_gf48_clmul_one(a, a, lo, hi);
    return sync_gf48_fold(lo, hi);
}

#elif defined(OCELOT_SYNC_ISA_SSSE3_PURE)

/* Pure-SSSE3 (`-mno-pclmul`) 12-nibble `pshufb` arbitrary GF(2^48) product (Blueprint §2.3.5, <= 10 XMMs, 0 spills!) */
OCELOT_NOINLINE static void sync_gf48_clmul_one(uint64_t a, uint64_t b, uint64_t& lo48, uint64_t& hi48) noexcept {
    const uint8_t (* const T)[16] = g_sync_tbl.clmul4x4;
    a &= kSyncGf48Mask;
    b &= kSyncGf48Mask;
    const __m128i vb  = _mm_cvtsi64_si128(static_cast<long long>(b));
    const __m128i m0f = _mm_set1_epi8(0x0F);
    const __m128i m6b = _mm_setr_epi8(-1, -1, -1, -1, -1, -1, 0x80 - 256, 0x80 - 256,
                                      0x80 - 256, 0x80 - 256, 0x80 - 256, 0x80 - 256,
                                      0x80 - 256, 0x80 - 256, 0x80 - 256, 0x80 - 256);
    const __m128i B0  = _mm_or_si128(_mm_and_si128(vb, m0f), _mm_andnot_si128(_mm_cmpeq_epi8(m6b, _mm_set1_epi8(-1)), m6b));
    const __m128i B1  = _mm_or_si128(_mm_and_si128(_mm_srli_epi16(vb, 4), m0f), _mm_andnot_si128(_mm_cmpeq_epi8(m6b, _mm_set1_epi8(-1)), m6b));

    __m128i A00 = _mm_setzero_si128();
    __m128i A01 = _mm_setzero_si128();
    __m128i A10 = _mm_setzero_si128();
    __m128i A11 = _mm_setzero_si128();

    #define OCELOT_SSSE3_CLMUL_PAIR(K) do { \
        const __m128i Le = _mm_load_si128(reinterpret_cast<const __m128i*>(T[(a >> (8u * (K))) & 15ULL])); \
        const __m128i Lo = _mm_load_si128(reinterpret_cast<const __m128i*>(T[(a >> (8u * (K) + 4u)) & 15ULL])); \
        A00 = _mm_xor_si128(A00, _mm_slli_si128(_mm_shuffle_epi8(Le, B0), (K))); \
        A01 = _mm_xor_si128(A01, _mm_slli_si128(_mm_shuffle_epi8(Le, B1), (K))); \
        A10 = _mm_xor_si128(A10, _mm_slli_si128(_mm_shuffle_epi8(Lo, B0), (K))); \
        A11 = _mm_xor_si128(A11, _mm_slli_si128(_mm_shuffle_epi8(Lo, B1), (K) + 1)); \
        __asm__ volatile("" : "+x"(A00), "+x"(A01), "+x"(A10), "+x"(A11)); \
    } while (0)

    OCELOT_SSSE3_CLMUL_PAIR(0);
    OCELOT_SSSE3_CLMUL_PAIR(1);
    OCELOT_SSSE3_CLMUL_PAIR(2);
    OCELOT_SSSE3_CLMUL_PAIR(3);
    OCELOT_SSSE3_CLMUL_PAIR(4);
    OCELOT_SSSE3_CLMUL_PAIR(5);
    #undef OCELOT_SSSE3_CLMUL_PAIR

    const __m128i mid   = _mm_xor_si128(A01, A10);
    const __m128i mid_s = _mm_or_si128(_mm_slli_epi64(mid, 4), _mm_slli_si128(_mm_srli_epi64(mid, 60), 8));
    const __m128i raw   = _mm_xor_si128(_mm_xor_si128(A00, A11), mid_s);
    const uint64_t p0   = static_cast<uint64_t>(_mm_cvtsi128_si64(raw));
    const uint64_t p1   = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(raw, 8)));
    lo48 = p0 & kSyncGf48Mask;
    hi48 = (p0 >> 48u) | (p1 << 16u);
}

OCELOT_NOINLINE static uint64_t sync_gf48_mul_one(uint64_t a, uint64_t b) noexcept {
    uint64_t lo = 0ULL, hi = 0ULL;
    sync_gf48_clmul_one(a, b, lo, hi);
    return sync_gf48_fold(lo, hi);
}

OCELOT_NOINLINE static uint64_t sync_gf48_sqr_one(uint64_t a) noexcept {
    const __m128i va   = _mm_cvtsi64_si128(static_cast<long long>(a & kSyncGf48Mask));
    const __m128i m0f  = _mm_set1_epi8(0x0F);
    const __m128i tbl  = _mm_load_si128(reinterpret_cast<const __m128i*>(kSyncSqSpreadNib));
    const __m128i lo   = _mm_shuffle_epi8(tbl, _mm_and_si128(va, m0f));
    const __m128i hi   = _mm_shuffle_epi8(tbl, _mm_and_si128(_mm_srli_epi16(va, 4), m0f));
    const __m128i sq   = _mm_unpacklo_epi8(lo, hi);
    const uint64_t p0  = static_cast<uint64_t>(_mm_cvtsi128_si64(sq));
    const uint64_t p1  = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(sq, 8)));
    return sync_gf48_fold(p0 & kSyncGf48Mask, (p0 >> 48u) | (p1 << 16u));
}

#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)

/* Split-24 GF(2^48) clmul (Opus 5.6): lanes 0 / 1 of a packed operand hold the even / odd nibbles
 * of `b` in bytes 0..5, so byte shifts k <= 2 stay inside each 64-bit lane, EVERY swizzle index is < 16
 * (0x70 index padding hazard 100% eliminated!), and the four accumulators are XOR-linear for 8-key batching. */
static inline __attribute__((always_inline)) v128_t sync_wasm_clmul_pack(uint64_t b) noexcept {
    b &= kSyncGf48Mask;
    return wasm_v128_and(wasm_u64x2_make(b, b >> 4u), wasm_i8x16_const_splat(0x0F));
}

static inline __attribute__((always_inline)) void sync_wasm_clmul_combine(
    v128_t el, v128_t ol, v128_t eh, v128_t oh, uint64_t& lo48, uint64_t& hi48) noexcept {
    const uint64_t e0 = wasm_u64x2_extract_lane(el, 0), o1 = wasm_u64x2_extract_lane(ol, 1);
    const uint64_t e2 = wasm_u64x2_extract_lane(eh, 0), o3 = wasm_u64x2_extract_lane(oh, 1);
    const uint64_t ml = wasm_u64x2_extract_lane(el, 1) ^ wasm_u64x2_extract_lane(ol, 0);
    const uint64_t mh = wasm_u64x2_extract_lane(eh, 1) ^ wasm_u64x2_extract_lane(oh, 0);
    lo48 = (e0 ^ (ml << 4u) ^ (o1 << 8u) ^ (e2 << 24u) ^ (mh << 28u) ^ (o3 << 32u)) & kSyncGf48Mask;
    hi48 = (e0 >> 48u) ^ (ml >> 44u) ^ (o1 >> 40u) ^ (e2 >> 24u) ^ (mh >> 20u) ^ (o3 >> 16u);
}

static inline __attribute__((always_inline)) void sync_gf48_clmul_one(uint64_t a, uint64_t b, uint64_t& lo48, uint64_t& hi48) noexcept {
    const uint8_t (* const T)[16] = g_sync_tbl.clmul4x4;
    const v128_t bp = sync_wasm_clmul_pack(b);
    const v128_t z  = wasm_i8x16_const_splat(0);
    v128_t el = z, ol = z, eh = z, oh = z;
    for (unsigned k = 0u; k < 3u; ++k) {
        const v128_t p = wasm_i64x2_shl(bp, 8u * k);
        el = wasm_v128_xor(el, OCELOT_WASM_SWIZZLE(wasm_v128_load(T[(a >> (8u * k)) & 15ULL]), p));
        ol = wasm_v128_xor(ol, OCELOT_WASM_SWIZZLE(wasm_v128_load(T[(a >> (8u * k + 4u)) & 15ULL]), p));
        eh = wasm_v128_xor(eh, OCELOT_WASM_SWIZZLE(wasm_v128_load(T[(a >> (8u * k + 24u)) & 15ULL]), p));
        oh = wasm_v128_xor(oh, OCELOT_WASM_SWIZZLE(wasm_v128_load(T[(a >> (8u * k + 28u)) & 15ULL]), p));
    }
    sync_wasm_clmul_combine(el, ol, eh, oh, lo48, hi48);
}

static inline __attribute__((always_inline)) uint64_t sync_gf48_mul_one(uint64_t a, uint64_t b) noexcept {
    uint64_t lo = 0ULL, hi = 0ULL;
    sync_gf48_clmul_one(a, b, lo, hi);
    return sync_gf48_fold(lo, hi);
}

static inline __attribute__((always_inline)) uint64_t sync_gf48_sqr_one(uint64_t a) noexcept {
    const v128_t va  = wasm_u64x2_make(a & kSyncGf48Mask, 0ULL);
    const v128_t m0f = wasm_i8x16_const_splat(0x0F);
    const v128_t tbl = wasm_v128_load(kSyncSqSpreadNib);
    const v128_t lo  = OCELOT_WASM_SWIZZLE(tbl, wasm_v128_and(va, m0f));
    const v128_t hi  = OCELOT_WASM_SWIZZLE(tbl, wasm_v128_and(wasm_u16x8_shr(va, 4), m0f));
    const v128_t sq  = wasm_i8x16_shuffle(lo, hi, 0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23);
    const uint64_t p0 = wasm_u64x2_extract_lane(sq, 0);
    const uint64_t p1 = wasm_u64x2_extract_lane(sq, 1);
    return sync_gf48_fold(p0 & kSyncGf48Mask, (p0 >> 48u) | (p1 << 16u));
}

/* Unrolled 12-load L1 pi1_nibble batch (12 loads + 11 XORs per key, 0 clmul!) */
OCELOT_NOINLINE static void sync_wasm_pi1_batch(const uint64_t* u_in, uint64_t* ut_out, uint32_t count) noexcept {
    const auto& P = g_sync_tbl.pi1_nibble;
    for (uint32_t i = 0u; i < count; ++i) {
        const uint64_t u = u_in[i];
        ut_out[i] =
            P[0][u & 15ULL]           ^ P[1][(u >> 4u)  & 15ULL] ^ P[2][(u >> 8u)  & 15ULL] ^ P[3][(u >> 12u) & 15ULL] ^
            P[4][(u >> 16u) & 15ULL]  ^ P[5][(u >> 20u) & 15ULL] ^ P[6][(u >> 24u) & 15ULL] ^ P[7][(u >> 28u) & 15ULL] ^
            P[8][(u >> 32u) & 15ULL]  ^ P[9][(u >> 36u) & 15ULL] ^ P[10][(u >> 40u)& 15ULL] ^ P[11][(u >> 44u)& 15ULL];
    }
}

/* ==========================================================================
 * 2-Lane v128_t (u64x2) Hoisted 6-Bit / 4-Bit Window + In-Register Frobenius
 * Squaring Stage B (`0` XMM spills, `8` loads per 6-bit multiply, delayed fold)
 * ========================================================================== */
static inline __attribute__((always_inline)) v128_t sync_wasm_gf48_fold_p01_x2(v128_t p0, v128_t p1) noexcept {
    const v128_t vmask = wasm_u64x2_splat(kSyncGf48Mask);
    const v128_t hi48  = wasm_v128_or(wasm_u64x2_shr(p0, 48), wasm_i64x2_shl(p1, 16));
    const v128_t m     = wasm_v128_xor(wasm_v128_and(p0, vmask),
                         wasm_v128_xor(wasm_v128_xor(hi48, wasm_i64x2_shl(hi48, 2)),
                                       wasm_v128_xor(wasm_i64x2_shl(hi48, 3), wasm_i64x2_shl(hi48, 5))));
    const v128_t t     = wasm_u64x2_shr(m, 48);
    return wasm_v128_xor(wasm_v128_and(m, vmask),
           wasm_v128_xor(wasm_v128_xor(t, wasm_i64x2_shl(t, 2)),
                         wasm_v128_xor(wasm_i64x2_shl(t, 3), wasm_i64x2_shl(t, 5))));
}

static inline __attribute__((always_inline)) v128_t sync_wasm_gf48_sqr_vec2(v128_t vu) noexcept {
    const v128_t m0f = wasm_i8x16_const_splat(0x0F);
    const v128_t tbl = wasm_v128_load(kSyncSqSpreadNib);
    const v128_t lo  = OCELOT_WASM_SWIZZLE(tbl, wasm_v128_and(vu, m0f));
    const v128_t hi  = OCELOT_WASM_SWIZZLE(tbl, wasm_v128_and(wasm_u16x8_shr(vu, 4), m0f));
    const v128_t sq0 = wasm_i8x16_shuffle(lo, hi, 0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23);
    const v128_t sq1 = wasm_i8x16_shuffle(lo, hi, 8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31);
    return sync_wasm_gf48_fold_p01_x2(wasm_i64x2_shuffle(sq0, sq1, 0, 2),
                                      wasm_i64x2_shuffle(sq0, sq1, 1, 3));
}

static inline __attribute__((always_inline)) void sync_wasm_build_win4_x2(v128_t va, uint64_t M[16][2]) noexcept {
    const v128_t m0  = wasm_i64x2_const_splat(0);
    const v128_t m1  = va;
    const v128_t m2  = wasm_i64x2_shl(va, 1);
    const v128_t m4  = wasm_i64x2_shl(va, 2);
    const v128_t m8  = wasm_i64x2_shl(va, 3);
    const v128_t m3  = wasm_v128_xor(m2, m1);
    const v128_t m5  = wasm_v128_xor(m4, m1);
    const v128_t m6  = wasm_v128_xor(m4, m2);
    const v128_t m7  = wasm_v128_xor(m6, m1);
    const v128_t m9  = wasm_v128_xor(m8, m1);
    const v128_t m10 = wasm_v128_xor(m8, m2);
    const v128_t m11 = wasm_v128_xor(m10, m1);
    const v128_t m12 = wasm_v128_xor(m8, m4);
    const v128_t m13 = wasm_v128_xor(m12, m1);
    const v128_t m14 = wasm_v128_xor(m12, m2);
    const v128_t m15 = wasm_v128_xor(m14, m1);
    wasm_v128_store(M[0],  m0);  wasm_v128_store(M[1],  m1);  wasm_v128_store(M[2],  m2);  wasm_v128_store(M[3],  m3);
    wasm_v128_store(M[4],  m4);  wasm_v128_store(M[5],  m5);  wasm_v128_store(M[6],  m6);  wasm_v128_store(M[7],  m7);
    wasm_v128_store(M[8],  m8);  wasm_v128_store(M[9],  m9);  wasm_v128_store(M[10], m10); wasm_v128_store(M[11], m11);
    wasm_v128_store(M[12], m12); wasm_v128_store(M[13], m13); wasm_v128_store(M[14], m14); wasm_v128_store(M[15], m15);
}

static inline __attribute__((always_inline)) v128_t sync_wasm_mul_win4_x2(
    const uint64_t M[16][2], uint64_t b0, uint64_t b1) noexcept {
    #define OCELOT_LD4_X2(SH) wasm_u64x2_make(M[(b0 >> (SH)) & 15ULL][0], M[(b1 >> (SH)) & 15ULL][1])
    v128_t p0 = wasm_v128_xor(
        wasm_v128_xor(OCELOT_LD4_X2(0u), wasm_i64x2_shl(OCELOT_LD4_X2(4u), 4)),
        wasm_v128_xor(wasm_i64x2_shl(OCELOT_LD4_X2(8u), 8), wasm_i64x2_shl(OCELOT_LD4_X2(12u), 12)));
    v128_t p1;
    { const v128_t v = OCELOT_LD4_X2(16u); p0 = wasm_v128_xor(p0, wasm_i64x2_shl(v, 16)); p1 = wasm_u64x2_shr(v, 48); }
    { const v128_t v = OCELOT_LD4_X2(20u); p0 = wasm_v128_xor(p0, wasm_i64x2_shl(v, 20)); p1 = wasm_v128_xor(p1, wasm_u64x2_shr(v, 44)); }
    { const v128_t v = OCELOT_LD4_X2(24u); p0 = wasm_v128_xor(p0, wasm_i64x2_shl(v, 24)); p1 = wasm_v128_xor(p1, wasm_u64x2_shr(v, 40)); }
    { const v128_t v = OCELOT_LD4_X2(28u); p0 = wasm_v128_xor(p0, wasm_i64x2_shl(v, 28)); p1 = wasm_v128_xor(p1, wasm_u64x2_shr(v, 36)); }
    { const v128_t v = OCELOT_LD4_X2(32u); p0 = wasm_v128_xor(p0, wasm_i64x2_shl(v, 32)); p1 = wasm_v128_xor(p1, wasm_u64x2_shr(v, 32)); }
    { const v128_t v = OCELOT_LD4_X2(36u); p0 = wasm_v128_xor(p0, wasm_i64x2_shl(v, 36)); p1 = wasm_v128_xor(p1, wasm_u64x2_shr(v, 28)); }
    { const v128_t v = OCELOT_LD4_X2(40u); p0 = wasm_v128_xor(p0, wasm_i64x2_shl(v, 40)); p1 = wasm_v128_xor(p1, wasm_u64x2_shr(v, 24)); }
    { const v128_t v = OCELOT_LD4_X2(44u); p0 = wasm_v128_xor(p0, wasm_i64x2_shl(v, 44)); p1 = wasm_v128_xor(p1, wasm_u64x2_shr(v, 20)); }
    #undef OCELOT_LD4_X2
    return sync_wasm_gf48_fold_p01_x2(p0, p1);
}

static inline __attribute__((always_inline)) void sync_wasm_build_win6_x2(v128_t va, uint64_t M[64][2]) noexcept {
    sync_wasm_build_win4_x2(va, M);
    const v128_t b16 = wasm_i64x2_shl(va, 4);
    const v128_t b32 = wasm_i64x2_shl(va, 5);
    const v128_t b48 = wasm_v128_xor(b16, b32);
    for (unsigned k = 0u; k < 16u; ++k) {
        const v128_t mk = wasm_v128_load(M[k]);
        wasm_v128_store(M[16u + k], wasm_v128_xor(mk, b16));
        wasm_v128_store(M[32u + k], wasm_v128_xor(mk, b32));
        wasm_v128_store(M[48u + k], wasm_v128_xor(mk, b48));
    }
}

static inline __attribute__((always_inline)) void sync_wasm_clmul_win6_acc_x2(
    const uint64_t M[64][2], uint64_t b0, uint64_t b1, v128_t& acc_p0, v128_t& acc_p1) noexcept {
    #define OCELOT_LD6_X2(SH) wasm_u64x2_make(M[(b0 >> (SH)) & 63ULL][0], M[(b1 >> (SH)) & 63ULL][1])
    v128_t p0 = wasm_v128_xor(OCELOT_LD6_X2(0u), wasm_i64x2_shl(OCELOT_LD6_X2(6u), 6));
    v128_t p1;
    { const v128_t v = OCELOT_LD6_X2(12u); p0 = wasm_v128_xor(p0, wasm_i64x2_shl(v, 12)); p1 = wasm_u64x2_shr(v, 52); }
    { const v128_t v = OCELOT_LD6_X2(18u); p0 = wasm_v128_xor(p0, wasm_i64x2_shl(v, 18)); p1 = wasm_v128_xor(p1, wasm_u64x2_shr(v, 46)); }
    { const v128_t v = OCELOT_LD6_X2(24u); p0 = wasm_v128_xor(p0, wasm_i64x2_shl(v, 24)); p1 = wasm_v128_xor(p1, wasm_u64x2_shr(v, 40)); }
    { const v128_t v = OCELOT_LD6_X2(30u); p0 = wasm_v128_xor(p0, wasm_i64x2_shl(v, 30)); p1 = wasm_v128_xor(p1, wasm_u64x2_shr(v, 34)); }
    { const v128_t v = OCELOT_LD6_X2(36u); p0 = wasm_v128_xor(p0, wasm_i64x2_shl(v, 36)); p1 = wasm_v128_xor(p1, wasm_u64x2_shr(v, 28)); }
    { const v128_t v = OCELOT_LD6_X2(42u); p0 = wasm_v128_xor(p0, wasm_i64x2_shl(v, 42)); p1 = wasm_v128_xor(p1, wasm_u64x2_shr(v, 22)); }
    acc_p0 = wasm_v128_xor(acc_p0, p0);
    acc_p1 = wasm_v128_xor(acc_p1, p1);
    #undef OCELOT_LD6_X2
}

OCELOT_NOINLINE static void sync_wasm_stage_b(
    OcelotSyncIngestTile* tile, uint32_t count, uint32_t g_head, OcelotSyncAccumulators* accum) noexcept {
    const v128_t vmask = wasm_u64x2_splat(kSyncGf48Mask);
    uint32_t mi = 0u;
    for (; mi + 2u <= count; mi += 2u) {
        wasm_v128_store(tile->u48 + mi, wasm_v128_and(wasm_v128_load(tile->u48 + mi), vmask));
    }
    for (; mi < count; ++mi) tile->u48[mi] &= kSyncGf48Mask;
    sync_wasm_pi1_batch(tile->u48, tile->ut, count);

    const v128_t z = wasm_i64x2_const_splat(0);
    v128_t vs1 = z, vs3 = z, vs5 = z, vs7 = z;
    v128_t acc_p0[8] = {z, z, z, z, z, z, z, z};
    v128_t acc_p1[8] = {z, z, z, z, z, z, z, z};
    alignas(16) uint64_t M4[16][2];
    alignas(16) uint64_t M6[64][2];

    uint32_t i = 0u;
    for (; i + 2u <= count; i += 2u) {
        const uint64_t u_0 = tile->u48[i];
        const uint64_t u_1 = tile->u48[i + 1u];
        const v128_t vu    = wasm_u64x2_make(u_0, u_1);
        const v128_t vu2   = sync_wasm_gf48_sqr_vec2(vu);
        const v128_t vu4   = sync_wasm_gf48_sqr_vec2(vu2);
        const v128_t vu8   = sync_wasm_gf48_sqr_vec2(vu4);
        const v128_t vu16  = sync_wasm_gf48_sqr_vec2(vu8);

        sync_wasm_build_win4_x2(vu2, M4);
        const v128_t vu3   = sync_wasm_mul_win4_x2(M4, u_0, u_1);
        const uint64_t u3_0 = wasm_u64x2_extract_lane(vu3, 0);
        const uint64_t u3_1 = wasm_u64x2_extract_lane(vu3, 1);
        wasm_v128_store(tile->u3 + i, vu3);

        sync_wasm_build_win4_x2(vu4, M4);
        const v128_t vu5   = sync_wasm_mul_win4_x2(M4, u_0, u_1);
        const v128_t vu7   = sync_wasm_mul_win4_x2(M4, u3_0, u3_1);
        const uint64_t u5_0 = wasm_u64x2_extract_lane(vu5, 0);
        const uint64_t u5_1 = wasm_u64x2_extract_lane(vu5, 1);
        const uint64_t u7_0 = wasm_u64x2_extract_lane(vu7, 0);
        const uint64_t u7_1 = wasm_u64x2_extract_lane(vu7, 1);
        wasm_v128_store(tile->u5 + i, vu5);

        vs1 = wasm_v128_xor(vs1, vu);
        vs3 = wasm_v128_xor(vs3, vu3);
        vs5 = wasm_v128_xor(vs5, vu5);
        vs7 = wasm_v128_xor(vs7, vu7);

        sync_wasm_build_win6_x2(vu8, M6);
        sync_wasm_clmul_win6_acc_x2(M6, u_0,  u_1,  acc_p0[0], acc_p1[0]);
        sync_wasm_clmul_win6_acc_x2(M6, u3_0, u3_1, acc_p0[1], acc_p1[1]);
        sync_wasm_clmul_win6_acc_x2(M6, u5_0, u5_1, acc_p0[2], acc_p1[2]);
        sync_wasm_clmul_win6_acc_x2(M6, u7_0, u7_1, acc_p0[3], acc_p1[3]);

        sync_wasm_build_win6_x2(vu16, M6);
        sync_wasm_clmul_win6_acc_x2(M6, u_0,  u_1,  acc_p0[4], acc_p1[4]);
        sync_wasm_clmul_win6_acc_x2(M6, u3_0, u3_1, acc_p0[5], acc_p1[5]);
        sync_wasm_clmul_win6_acc_x2(M6, u5_0, u5_1, acc_p0[6], acc_p1[6]);
        sync_wasm_clmul_win6_acc_x2(M6, u7_0, u7_1, acc_p0[7], acc_p1[7]);

        if (g_head > 12u) {
            v128_t tp0 = z, tp1 = z;
            sync_wasm_build_win6_x2(vu8, M6);
            sync_wasm_clmul_win6_acc_x2(M6, u_0, u_1, tp0, tp1);
            const v128_t vu9 = sync_wasm_gf48_fold_p01_x2(tp0, tp1);
            tp0 = z; tp1 = z;
            sync_wasm_build_win6_x2(vu16, M6);
            sync_wasm_clmul_win6_acc_x2(M6, wasm_u64x2_extract_lane(vu9, 0), wasm_u64x2_extract_lane(vu9, 1), tp0, tp1);
            v128_t vpwr = sync_wasm_gf48_fold_p01_x2(tp0, tp1); /* u^25 */
            sync_wasm_build_win4_x2(vu2, M4);
            for (uint32_t m = 12u; m < g_head; ++m) {
                accum->head_S[m] ^= wasm_u64x2_extract_lane(vpwr, 0) ^ wasm_u64x2_extract_lane(vpwr, 1);
                if (m + 1u < g_head) {
                    vpwr = sync_wasm_mul_win4_x2(M4, wasm_u64x2_extract_lane(vpwr, 0), wasm_u64x2_extract_lane(vpwr, 1));
                }
            }
        }
    }

    accum->head_S[0] ^= wasm_u64x2_extract_lane(vs1, 0) ^ wasm_u64x2_extract_lane(vs1, 1);
    accum->head_S[1] ^= wasm_u64x2_extract_lane(vs3, 0) ^ wasm_u64x2_extract_lane(vs3, 1);
    accum->head_S[2] ^= wasm_u64x2_extract_lane(vs5, 0) ^ wasm_u64x2_extract_lane(vs5, 1);
    accum->head_S[3] ^= wasm_u64x2_extract_lane(vs7, 0) ^ wasm_u64x2_extract_lane(vs7, 1);
    for (unsigned m = 0u; m < 8u; ++m) {
        const v128_t vr = sync_wasm_gf48_fold_p01_x2(acc_p0[m], acc_p1[m]);
        accum->head_S[4u + m] ^= wasm_u64x2_extract_lane(vr, 0) ^ wasm_u64x2_extract_lane(vr, 1);
    }

    for (; i < count; ++i) {
        const uint64_t u  = tile->u48[i];
        const uint64_t u2 = sync_gf48_sqr_one(u);
        const uint64_t u3 = sync_gf48_mul_one(u, u2);
        const uint64_t u5 = sync_gf48_mul_one(u3, u2);
        tile->u3[i] = u3;
        tile->u5[i] = u5;
        uint64_t pwr = u;
        for (uint32_t m = 0u; m < g_head; ++m) {
            accum->head_S[m] ^= pwr;
            if (m + 1u < g_head) pwr = sync_gf48_mul_one(pwr, u2);
        }
    }
}

#else /* OCELOT_SYNC_ISA_SCALAR & single-lane fallback for OCELOT_SYNC_ISA_NEON_V80 */

/* 4-bit window carryless product (`0` shift-by-64 UB, `0` SIMD registers in Scalar!) */
static inline __attribute__((always_inline)) void sync_gf48_clmul_one(uint64_t a, uint64_t b, uint64_t& lo48, uint64_t& hi48) noexcept {
    a &= kSyncGf48Mask;
    b &= kSyncGf48Mask;
    uint64_t m[16];
    m[0] = 0ULL;
    m[1] = a;
    m[2] = a << 1u;
    m[4] = a << 2u;
    m[8] = a << 3u;
    m[3]  = m[2] ^ m[1];
    m[5]  = m[4] ^ m[1];
    m[6]  = m[4] ^ m[2];
    m[7]  = m[6] ^ m[1];
    m[9]  = m[8] ^ m[1];
    m[10] = m[8] ^ m[2];
    m[11] = m[10] ^ m[1];
    m[12] = m[8] ^ m[4];
    m[13] = m[12] ^ m[1];
    m[14] = m[12] ^ m[2];
    m[15] = m[14] ^ m[1];

    uint64_t p0 = m[b & 15ULL];
    uint64_t p1 = 0ULL;
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned i = 1u; i < 12u; ++i) {
        const unsigned sh = i << 2u; /* 4..44 */
        const uint64_t v  = m[(b >> sh) & 15ULL];
        p0 ^= v << sh;
        p1 ^= v >> (64u - sh);
    }
    lo48 = p0 & kSyncGf48Mask;
    hi48 = (p0 >> 48u) | (p1 << 16u);
}

static inline __attribute__((always_inline)) uint64_t sync_gf48_mul_one(uint64_t a, uint64_t b) noexcept {
    uint64_t lo = 0ULL, hi = 0ULL;
    sync_gf48_clmul_one(a, b, lo, hi);
    return sync_gf48_fold(lo, hi);
}

static inline __attribute__((always_inline)) uint64_t sync_gf48_sqr_one(uint64_t a) noexcept {
    a &= kSyncGf48Mask;
    uint64_t lo = 0ULL, hi = 0ULL;
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned bi = 0u; bi < 6u; ++bi) {
        const uint8_t v = static_cast<uint8_t>((a >> (bi * 8u)) & 0xFFu);
        const uint16_t sp = static_cast<uint16_t>(kSyncSqSpreadNib[v & 0x0Fu]) |
                            (static_cast<uint16_t>(kSyncSqSpreadNib[v >> 4u]) << 8u);
        if (bi < 3u) lo |= static_cast<uint64_t>(sp) << (bi * 16u);
        else         hi |= static_cast<uint64_t>(sp) << ((bi - 3u) * 16u);
    }
    return sync_gf48_fold(lo, hi);
}

#endif

/* ==========================================================================
 * 2. ARMv8.0-A NEON (+nocrypto) 8-Lane 18-`vmull_p8` Nested Karatsuba GF(2^48)
 *    (Blueprint §2.3.6: 0 PMULL64, 0 AESE, 0 EOR3, 0 SVE, <= 14 Q regs -> 0 Q spills!)
 * ========================================================================== */

#if defined(OCELOT_SYNC_ISA_NEON_V80)

static inline void sync_neon_v80_mul3_kara(
    poly8x8_t a0, poly8x8_t a1, poly8x8_t a2,
    poly8x8_t b0, poly8x8_t b1, poly8x8_t b2,
    uint8x8_t out_b[6]) noexcept {
    const uint16x8_t d0  = vreinterpretq_u16_p16(vmull_p8(a0, b0));
    const uint16x8_t d1  = vreinterpretq_u16_p16(vmull_p8(a1, b1));
    const uint16x8_t d2  = vreinterpretq_u16_p16(vmull_p8(a2, b2));
    const poly8x8_t  a01 = vreinterpret_p8_u8(veor_u8(vreinterpret_u8_p8(a0), vreinterpret_u8_p8(a1)));
    const poly8x8_t  b01 = vreinterpret_p8_u8(veor_u8(vreinterpret_u8_p8(b0), vreinterpret_u8_p8(b1)));
    const poly8x8_t  a02 = vreinterpret_p8_u8(veor_u8(vreinterpret_u8_p8(a0), vreinterpret_u8_p8(a2)));
    const poly8x8_t  b02 = vreinterpret_p8_u8(veor_u8(vreinterpret_u8_p8(b0), vreinterpret_u8_p8(b2)));
    const poly8x8_t  a12 = vreinterpret_p8_u8(veor_u8(vreinterpret_u8_p8(a1), vreinterpret_u8_p8(a2)));
    const poly8x8_t  b12 = vreinterpret_p8_u8(veor_u8(vreinterpret_u8_p8(b1), vreinterpret_u8_p8(b2)));

    const uint16x8_t x01 = veorq_u16(veorq_u16(vreinterpretq_u16_p16(vmull_p8(a01, b01)), d0), d1);
    const uint16x8_t x02 = veorq_u16(veorq_u16(vreinterpretq_u16_p16(vmull_p8(a02, b02)), d0), d2);
    const uint16x8_t x12 = veorq_u16(veorq_u16(vreinterpretq_u16_p16(vmull_p8(a12, b12)), d1), d2);
    const uint16x8_t m2  = veorq_u16(d1, x02);

    const uint8x16_t d0_b  = vreinterpretq_u8_u16(d0);
    const uint8x16_t x01_b = vreinterpretq_u8_u16(x01);
    const uint8x16_t m2_b  = vreinterpretq_u8_u16(m2);
    const uint8x16_t x12_b = vreinterpretq_u8_u16(x12);
    const uint8x16_t d2_b  = vreinterpretq_u8_u16(d2);

    const uint8x8_t d0_lo  = vuzp1_u8(vget_low_u8(d0_b),  vget_high_u8(d0_b));
    const uint8x8_t d0_hi  = vuzp2_u8(vget_low_u8(d0_b),  vget_high_u8(d0_b));
    const uint8x8_t x01_lo = vuzp1_u8(vget_low_u8(x01_b), vget_high_u8(x01_b));
    const uint8x8_t x01_hi = vuzp2_u8(vget_low_u8(x01_b), vget_high_u8(x01_b));
    const uint8x8_t m2_lo  = vuzp1_u8(vget_low_u8(m2_b),  vget_high_u8(m2_b));
    const uint8x8_t m2_hi  = vuzp2_u8(vget_low_u8(m2_b),  vget_high_u8(m2_b));
    const uint8x8_t x12_lo = vuzp1_u8(vget_low_u8(x12_b), vget_high_u8(x12_b));
    const uint8x8_t x12_hi = vuzp2_u8(vget_low_u8(x12_b), vget_high_u8(x12_b));
    const uint8x8_t d2_lo  = vuzp1_u8(vget_low_u8(d2_b),  vget_high_u8(d2_b));
    const uint8x8_t d2_hi  = vuzp2_u8(vget_low_u8(d2_b),  vget_high_u8(d2_b));

    out_b[0] = d0_lo;
    out_b[1] = veor_u8(d0_hi, x01_lo);
    out_b[2] = veor_u8(x01_hi, m2_lo);
    out_b[3] = veor_u8(m2_hi, x12_lo);
    out_b[4] = veor_u8(x12_hi, d2_lo);
    out_b[5] = d2_hi;
}

OCELOT_NOINLINE static void sync_neon_v80_clmul8(
    const uint64_t a[8], const uint64_t b[8], uint64_t out_lo[8], uint64_t out_hi[8]) noexcept {
    alignas(16) uint8_t ap_raw[64];
    alignas(16) uint8_t bp_raw[64];
    uint8_t* const ap = opaque_ptr(ap_raw);
    uint8_t* const bp = opaque_ptr(bp_raw);
    transpose_8u64_to_buf64(a, ap); /* planes 0..5 used; ignoring 6..7 is the 48-bit mask */
    transpose_8u64_to_buf64(b, bp);

    const poly8x8_t a0 = vld1_p8(reinterpret_cast<const poly8_t*>(ap +  0));
    const poly8x8_t a1 = vld1_p8(reinterpret_cast<const poly8_t*>(ap +  8));
    const poly8x8_t a2 = vld1_p8(reinterpret_cast<const poly8_t*>(ap + 16));
    const poly8x8_t a3 = vld1_p8(reinterpret_cast<const poly8_t*>(ap + 24));
    const poly8x8_t a4 = vld1_p8(reinterpret_cast<const poly8_t*>(ap + 32));
    const poly8x8_t a5 = vld1_p8(reinterpret_cast<const poly8_t*>(ap + 40));

    const poly8x8_t b0 = vld1_p8(reinterpret_cast<const poly8_t*>(bp +  0));
    const poly8x8_t b1 = vld1_p8(reinterpret_cast<const poly8_t*>(bp +  8));
    const poly8x8_t b2 = vld1_p8(reinterpret_cast<const poly8_t*>(bp + 16));
    const poly8x8_t b3 = vld1_p8(reinterpret_cast<const poly8_t*>(bp + 24));
    const poly8x8_t b4 = vld1_p8(reinterpret_cast<const poly8_t*>(bp + 32));
    const poly8x8_t b5 = vld1_p8(reinterpret_cast<const poly8_t*>(bp + 40));

    uint8x8_t p0[6], p2[6], p1[6];
    sync_neon_v80_mul3_kara(a0, a1, a2, b0, b1, b2, p0);
    sync_neon_v80_mul3_kara(a3, a4, a5, b3, b4, b5, p2);
    sync_neon_v80_mul3_kara(
        vreinterpret_p8_u8(veor_u8(vreinterpret_u8_p8(a0), vreinterpret_u8_p8(a3))),
        vreinterpret_p8_u8(veor_u8(vreinterpret_u8_p8(a1), vreinterpret_u8_p8(a4))),
        vreinterpret_p8_u8(veor_u8(vreinterpret_u8_p8(a2), vreinterpret_u8_p8(a5))),
        vreinterpret_p8_u8(veor_u8(vreinterpret_u8_p8(b0), vreinterpret_u8_p8(b3))),
        vreinterpret_p8_u8(veor_u8(vreinterpret_u8_p8(b1), vreinterpret_u8_p8(b4))),
        vreinterpret_p8_u8(veor_u8(vreinterpret_u8_p8(b2), vreinterpret_u8_p8(b5))),
        p1);
    for (unsigned k = 0u; k < 6u; ++k) {
        p1[k] = veor_u8(p1[k], veor_u8(p0[k], p2[k]));
    }

    alignas(16) uint8_t rp_lo[64];
    alignas(16) uint8_t rp_hi[64];
    uint8_t* const rlo = opaque_ptr(rp_lo);
    uint8_t* const rhi = opaque_ptr(rp_hi);
    vst1_u8(rlo +  0, p0[0]);
    vst1_u8(rlo +  8, p0[1]);
    vst1_u8(rlo + 16, p0[2]);
    vst1_u8(rlo + 24, veor_u8(p0[3], p1[0]));
    vst1_u8(rlo + 32, veor_u8(p0[4], p1[1]));
    vst1_u8(rlo + 40, veor_u8(p0[5], p1[2]));
    vst1_u8(rlo + 48, vdup_n_u8(0u));
    vst1_u8(rlo + 56, vdup_n_u8(0u));
    vst1_u8(rhi +  0, veor_u8(p1[3], p2[0]));
    vst1_u8(rhi +  8, veor_u8(p1[4], p2[1]));
    vst1_u8(rhi + 16, veor_u8(p1[5], p2[2]));
    vst1_u8(rhi + 24, p2[3]);
    vst1_u8(rhi + 32, p2[4]);
    vst1_u8(rhi + 40, p2[5]);
    vst1_u8(rhi + 48, vdup_n_u8(0u));
    vst1_u8(rhi + 56, vdup_n_u8(0u));

    uint8x16_t o0, o1, o2, o3;
    transpose_buf64_to_4q(rlo, o0, o1, o2, o3);
    vst1q_u64(out_lo + 0u, vreinterpretq_u64_u8(o0));
    vst1q_u64(out_lo + 2u, vreinterpretq_u64_u8(o1));
    vst1q_u64(out_lo + 4u, vreinterpretq_u64_u8(o2));
    vst1q_u64(out_lo + 6u, vreinterpretq_u64_u8(o3));
    transpose_buf64_to_4q(rhi, o0, o1, o2, o3);
    vst1q_u64(out_hi + 0u, vreinterpretq_u64_u8(o0));
    vst1q_u64(out_hi + 2u, vreinterpretq_u64_u8(o1));
    vst1q_u64(out_hi + 4u, vreinterpretq_u64_u8(o2));
    vst1q_u64(out_hi + 6u, vreinterpretq_u64_u8(o3));
}

#elif defined(OCELOT_SYNC_ISA_SSSE3_PURE)

static inline __attribute__((always_inline)) __m128i sync_ssse3_extract_byte_mask_8lanes(
    const uint64_t* src, unsigned byte_off, bool xor_hi, unsigned mask3) noexcept
{
    __m128i q01 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + 0));
    __m128i q23 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + 2));
    __m128i q45 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + 4));
    __m128i q67 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + 6));
    if (xor_hi) {
        q01 = _mm_xor_si128(q01, _mm_srli_epi64(q01, 24));
        q23 = _mm_xor_si128(q23, _mm_srli_epi64(q23, 24));
        q45 = _mm_xor_si128(q45, _mm_srli_epi64(q45, 24));
        q67 = _mm_xor_si128(q67, _mm_srli_epi64(q67, 24));
    } else if (byte_off == 3u) {
        q01 = _mm_srli_epi64(q01, 24);
        q23 = _mm_srli_epi64(q23, 24);
        q45 = _mm_srli_epi64(q45, 24);
        q67 = _mm_srli_epi64(q67, 24);
    }
    __m128i acc01 = _mm_setzero_si128(), acc23 = _mm_setzero_si128();
    __m128i acc45 = _mm_setzero_si128(), acc67 = _mm_setzero_si128();
    if (mask3 & 1u) {
        const __m128i m0 = _mm_setr_epi8(0, -1, 8, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1);
        acc01 = _mm_xor_si128(acc01, _mm_shuffle_epi8(q01, m0));
        acc23 = _mm_xor_si128(acc23, _mm_shuffle_epi8(q23, m0));
        acc45 = _mm_xor_si128(acc45, _mm_shuffle_epi8(q45, m0));
        acc67 = _mm_xor_si128(acc67, _mm_shuffle_epi8(q67, m0));
    }
    if (mask3 & 2u) {
        const __m128i m1 = _mm_setr_epi8(1, -1, 9, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1);
        acc01 = _mm_xor_si128(acc01, _mm_shuffle_epi8(q01, m1));
        acc23 = _mm_xor_si128(acc23, _mm_shuffle_epi8(q23, m1));
        acc45 = _mm_xor_si128(acc45, _mm_shuffle_epi8(q45, m1));
        acc67 = _mm_xor_si128(acc67, _mm_shuffle_epi8(q67, m1));
    }
    if (mask3 & 4u) {
        const __m128i m2 = _mm_setr_epi8(2, -1, 10, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1);
        acc01 = _mm_xor_si128(acc01, _mm_shuffle_epi8(q01, m2));
        acc23 = _mm_xor_si128(acc23, _mm_shuffle_epi8(q23, m2));
        acc45 = _mm_xor_si128(acc45, _mm_shuffle_epi8(q45, m2));
        acc67 = _mm_xor_si128(acc67, _mm_shuffle_epi8(q67, m2));
    }
    return _mm_unpacklo_epi64(_mm_unpacklo_epi32(acc01, acc23), _mm_unpacklo_epi32(acc45, acc67));
}

OCELOT_NOINLINE static void sync_ssse3_vmull_masked_8lanes(
    const uint64_t* src_a, const uint64_t* src_b,
    unsigned byte_off, bool xor_hi, unsigned mask3,
    uint64_t& out_lo, uint64_t& out_hi) noexcept
{
    const __m128i a  = sync_ssse3_extract_byte_mask_8lanes(src_a, byte_off, xor_hi, mask3);
    const __m128i b  = sync_ssse3_extract_byte_mask_8lanes(src_b, byte_off, xor_hi, mask3);
    __m128i bs  = _mm_slli_epi16(b, 8);
    __m128i acc = _mm_and_si128(_mm_slli_epi16(a, 7), _mm_srai_epi16(bs, 15));
    bs = _mm_slli_epi16(bs, 1); acc = _mm_xor_si128(acc, _mm_and_si128(_mm_slli_epi16(a, 6), _mm_srai_epi16(bs, 15)));
    bs = _mm_slli_epi16(bs, 1); acc = _mm_xor_si128(acc, _mm_and_si128(_mm_slli_epi16(a, 5), _mm_srai_epi16(bs, 15)));
    bs = _mm_slli_epi16(bs, 1); acc = _mm_xor_si128(acc, _mm_and_si128(_mm_slli_epi16(a, 4), _mm_srai_epi16(bs, 15)));
    bs = _mm_slli_epi16(bs, 1); acc = _mm_xor_si128(acc, _mm_and_si128(_mm_slli_epi16(a, 3), _mm_srai_epi16(bs, 15)));
    bs = _mm_slli_epi16(bs, 1); acc = _mm_xor_si128(acc, _mm_and_si128(_mm_slli_epi16(a, 2), _mm_srai_epi16(bs, 15)));
    bs = _mm_slli_epi16(bs, 1); acc = _mm_xor_si128(acc, _mm_and_si128(_mm_slli_epi16(a, 1), _mm_srai_epi16(bs, 15)));
    bs = _mm_slli_epi16(bs, 1); acc = _mm_xor_si128(acc, _mm_and_si128(a,                    _mm_srai_epi16(bs, 15)));
    const __m128i kEv = _mm_setr_epi8(0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15);
    const __m128i sh  = _mm_shuffle_epi8(acc, kEv);
    out_lo = static_cast<uint64_t>(_mm_cvtsi128_si64(sh));
    out_hi = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(sh, 8)));
}

#if defined(__GNUC__) && !defined(__clang__)
__attribute__((optimize("no-tree-vectorize")))
#endif
OCELOT_NOINLINE static void sync_ssse3_mul3_kara(
    const uint64_t* a, const uint64_t* b, unsigned byte_off, bool xor_hi, uint64_t out_b[6]) noexcept
{
    uint64_t d0_lo, d0_hi, d1_lo, d1_hi, d2_lo, d2_hi;
    uint64_t p01_lo, p01_hi, p02_lo, p02_hi, p12_lo, p12_hi;
    sync_ssse3_vmull_masked_8lanes(a, b, byte_off, xor_hi, 1u, d0_lo,  d0_hi);
    sync_ssse3_vmull_masked_8lanes(a, b, byte_off, xor_hi, 2u, d1_lo,  d1_hi);
    sync_ssse3_vmull_masked_8lanes(a, b, byte_off, xor_hi, 4u, d2_lo,  d2_hi);
    sync_ssse3_vmull_masked_8lanes(a, b, byte_off, xor_hi, 3u, p01_lo, p01_hi);
    sync_ssse3_vmull_masked_8lanes(a, b, byte_off, xor_hi, 5u, p02_lo, p02_hi);
    sync_ssse3_vmull_masked_8lanes(a, b, byte_off, xor_hi, 6u, p12_lo, p12_hi);

    const uint64_t x01_lo = p01_lo ^ d0_lo ^ d1_lo;
    const uint64_t x01_hi = p01_hi ^ d0_hi ^ d1_hi;
    const uint64_t m2_lo  = p02_lo ^ d0_lo ^ d2_lo ^ d1_lo;
    const uint64_t m2_hi  = p02_hi ^ d0_hi ^ d2_hi ^ d1_hi;
    const uint64_t x12_lo = p12_lo ^ d1_lo ^ d2_lo;
    const uint64_t x12_hi = p12_hi ^ d1_hi ^ d2_hi;

    out_b[0] = d0_lo;
    out_b[1] = d0_hi  ^ x01_lo;
    out_b[2] = x01_hi ^ m2_lo;
    out_b[3] = m2_hi  ^ x12_lo;
    out_b[4] = x12_hi ^ d2_lo;
    out_b[5] = d2_hi;
}

#if defined(__GNUC__) && !defined(__clang__)
__attribute__((optimize("no-tree-vectorize")))
#endif
OCELOT_NOINLINE static void sync_ssse3_pure_clmul8(
    const uint64_t a[8], const uint64_t b[8], uint64_t out_lo[8], uint64_t out_hi[8]) noexcept
{
    uint64_t p0[6], p2[6], p1[6];
    sync_ssse3_mul3_kara(a, b, 0u, false, p0);
    sync_ssse3_mul3_kara(a, b, 3u, false, p2);
    sync_ssse3_mul3_kara(a, b, 0u, true,  p1);
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned k = 0u; k < 6u; ++k) p1[k] ^= p0[k] ^ p2[k];

    const uint64_t rlo[6] = {p0[0], p0[1], p0[2], p0[3] ^ p1[0], p0[4] ^ p1[1], p0[5] ^ p1[2]};
    const uint64_t rhi[6] = {p1[3] ^ p2[0], p1[4] ^ p2[1], p1[5] ^ p2[2], p2[3], p2[4], p2[5]};

    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned j = 0u; j < 8u; ++j) {
        const unsigned sh = j * 8u;
        uint64_t lo = 0ULL, hi = 0ULL;
        OCELOT_SYNC_NO_AUTOVEC
        for (unsigned k = 0u; k < 6u; ++k) {
            lo |= ((rlo[k] >> sh) & 0xFFULL) << (k * 8u);
            hi |= ((rhi[k] >> sh) & 0xFFULL) << (k * 8u);
        }
        out_lo[j] = lo;
        out_hi[j] = hi;
    }
}

#endif

/* ==========================================================================
 * 3. Linear Maps over GF(2^48) (0x2D): `pi1`, `pi1_inv`, Frobenius, Artin-Schreier,
 *    Itoh-Tsujii Inversion & Cube-Root Exponent `z^((2^48 + 5)/9 ...)`
 * ========================================================================== */

#if !defined(OCELOT_SYNC_ISA_WASM_SIMD128)
OCELOT_NOINLINE static uint64_t sync_pi1_one(uint64_t u48) noexcept {
    u48 &= kSyncGf48Mask;
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX2_GFNI)
    const uint64_t prod = sync_gf48_mul_one(kSyncC1, u48);
    const __m128i vx    = _mm_cvtsi64_si128(static_cast<long long>(prod));
    const __m128i kMat  = _mm_set1_epi64x(static_cast<long long>(0x8040201008040201ULL));
    const __m128i kShuf = _mm_setr_epi8(5, 4, 3, 2, 1, 0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1);
    const __m128i rev   = _mm_shuffle_epi8(_mm_gf2p8affine_epi64_epi8(vx, kMat, 0), kShuf);
    return static_cast<uint64_t>(_mm_cvtsi128_si64(rev));
#else
    const OcelotSyncRodataTables& tbl = g_sync_tbl;
    uint64_t r = 0ULL;
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned nib = 0u; nib < 12u; ++nib) {
        r ^= tbl.pi1_nibble[nib][(u48 >> (nib * 4u)) & 15ULL];
    }
    return r;
#endif
}

#endif

static inline __attribute__((always_inline)) uint64_t sync_frob_one(uint64_t a, unsigned shift_idx) noexcept {
    a &= kSyncGf48Mask;
    if (shift_idx == 0u) return sync_gf48_sqr_one(a);
    if (shift_idx == 1u) return sync_gf48_sqr_one(sync_gf48_sqr_one(a));
    const OcelotSyncRodataTables& tbl = g_sync_tbl;
    uint64_t r = 0ULL;
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned nib = 0u; nib < 12u; ++nib) {
        r ^= tbl.frob_nibble[shift_idx][nib][(a >> (nib * 4u)) & 15ULL];
    }
    return r;
}

static inline __attribute__((always_inline)) uint64_t sync_gf48_inv_one(uint64_t a) noexcept {
    a &= kSyncGf48Mask;
    if (a == 0ULL) return 0ULL;
    const uint64_t x2  = sync_gf48_mul_one(sync_frob_one(a,   0u), a);
    const uint64_t x3  = sync_gf48_mul_one(sync_frob_one(x2,  0u), a);
    const uint64_t x6  = sync_gf48_mul_one(sync_frob_one(x3,  2u), x3);
    const uint64_t x12 = sync_gf48_mul_one(sync_frob_one(x6,  5u), x6);
    const uint64_t x5  = sync_gf48_mul_one(sync_frob_one(x3,  1u), x2);
    const uint64_t x11 = sync_gf48_mul_one(sync_frob_one(x6,  4u), x5);
    const uint64_t x23 = sync_gf48_mul_one(sync_frob_one(x12, 6u), x11);
    const uint64_t x24 = sync_gf48_mul_one(sync_frob_one(x12, 7u), x12);
    const uint64_t x47 = sync_gf48_mul_one(sync_frob_one(x24, 9u), x23);
    return sync_frob_one(x47, 0u);
}

static inline __attribute__((always_inline)) uint64_t sync_gf48_pow_inv3modM_one(uint64_t z) noexcept {
    const uint64_t z2   = sync_frob_one(z, 0u);
    const uint64_t u3   = sync_gf48_mul_one(z2, z);
    const uint64_t z4   = sync_frob_one(z, 1u);
    const uint64_t u5   = sync_gf48_mul_one(z4, z);
    const uint64_t u7   = sync_gf48_mul_one(z4, u3);
    const uint64_t u13  = sync_gf48_mul_one(sync_frob_one(z, 2u), u5);
    const uint64_t top  = sync_gf48_mul_one(sync_frob_one(z, 4u), u5);
    const uint64_t mid  = sync_gf48_mul_one(sync_frob_one(top, 3u), sync_frob_one(u7, 0u));
    const uint64_t y18  = sync_gf48_mul_one(sync_frob_one(mid, 3u), u13);
    const uint64_t y36  = sync_gf48_mul_one(sync_frob_one(y18, 8u), y18);
    const uint64_t z19  = sync_gf48_mul_one(sync_frob_one(z, 3u), u3);
    const uint64_t z152 = sync_frob_one(z19, 2u);
    return sync_gf48_mul_one(sync_frob_one(y36, 7u), z152);
}

static inline __attribute__((always_inline)) bool sync_solve_quad_unit_one(uint64_t c, uint64_t& z_out) noexcept {
    const OcelotSyncRodataTables& tbl = g_sync_tbl;
    c &= kSyncGf48Mask;
    if (sync_parity64(c & tbl.trace_mask) != 0u) return false;
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES)
    /* Clang <= 18 VGF2P8AFFINEQB EVEX broadcast disp8 miscompile guard (`merge-lynx`) */
    const __m512i vx = _mm512_set1_epi64(static_cast<long long>(c));
    __m512i acc = _mm512_setzero_si512();
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned ib = 0u; ib < 6u; ++ib) {
        const __m512i vbyte = _mm512_shuffle_epi8(vx, _mm512_set1_epi8(static_cast<char>(ib)));
        const __m512i vmat  = _mm512_load_si512(tbl.as_gfni[ib]);
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(vbyte, vmat, 0));
    }
    alignas(64) uint64_t lanes[8];
    _mm512_store_si512(lanes, acc);
    uint64_t z = 0ULL;
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned ob = 0u; ob < 6u; ++ob) {
        z |= (lanes[ob] & 0xFFULL) << (ob * 8u);
    }
    z_out = z;
    return true;
#else
    uint64_t z = 0ULL;
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned nib = 0u; nib < 12u; ++nib) {
        z ^= tbl.as_nibble[nib][(c >> (nib * 4u)) & 15ULL];
    }
    z_out = z;
    return true;
#endif
}

/* ==========================================================================
 * 4. 4-Lane ZMM GF(2^48) Power Chain (`AVX512_GFNI_VAES` & `AVX512`)
 *    4-reduced + 8-delayed unreduced G12 chain (<= 18 live ZMMs -> 0 ZMM spills!)
 * ========================================================================== */

#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512)

static inline __m512i sync_zmm_gf48_fold(__m512i p) noexcept {
    const __m512i kLoM = _mm512_setr_epi64(0x0000FFFFFFFFFFFFLL, 0LL, 0x0000FFFFFFFFFFFFLL, 0LL,
                                           0x0000FFFFFFFFFFFFLL, 0LL, 0x0000FFFFFFFFFFFFLL, 0LL);
    const __m512i lo = _mm512_and_si512(p, kLoM);
    const __m512i hi = _mm512_and_si512(_mm512_bsrli_epi128(p, 6), kLoM);
    const __m512i t0 = _mm512_ternarylogic_epi64(hi, _mm512_slli_epi64(hi, 2), _mm512_slli_epi64(hi, 3), 0x96);
    const __m512i m  = _mm512_ternarylogic_epi64(lo, t0, _mm512_slli_epi64(hi, 5), 0x96);
    const __m512i tp = _mm512_srli_epi64(m, 48);
    const __m512i t1 = _mm512_ternarylogic_epi64(tp, _mm512_slli_epi64(tp, 2), _mm512_slli_epi64(tp, 3), 0x96);
    return _mm512_ternarylogic_epi64(_mm512_and_si512(m, kLoM), t1, _mm512_slli_epi64(tp, 5), 0x96);
}

static inline __m512i sync_zmm_gf48_mul(__m512i a, __m512i b) noexcept {
    return sync_zmm_gf48_fold(_mm512_clmulepi64_epi128(a, b, 0x00));
}

static inline __m512i sync_zmm_gf48_sqr(__m512i a) noexcept {
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES)
    uint64_t ml_c = 0x0100020004000800ULL;
    uint64_t mh_c = 0x1000200040008000ULL;
#if defined(__clang__) && (__clang_major__ < 19)
    __asm__("" : "+r"(ml_c), "+r"(mh_c));
#endif
    const __m512i l = _mm512_gf2p8affine_epi64_epi8(a, _mm512_set1_epi64(static_cast<long long>(ml_c)), 0);
    const __m512i h = _mm512_gf2p8affine_epi64_epi8(a, _mm512_set1_epi64(static_cast<long long>(mh_c)), 0);
    return sync_zmm_gf48_fold(_mm512_unpacklo_epi8(l, h));
#else
    return sync_zmm_gf48_fold(_mm512_clmulepi64_epi128(a, a, 0x00));
#endif
}

static inline __m512i sync_zmm_bitrev48(__m512i x) noexcept {
    const __m512i kBShuf = _mm512_broadcast_i32x4(_mm_setr_epi8(5, 4, 3, 2, 1, 0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1));
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES)
    uint64_t mr = 0x8040201008040201ULL;
#if defined(__clang__) && (__clang_major__ < 19)
    __asm__("" : "+r"(mr));
#endif
    return _mm512_shuffle_epi8(_mm512_gf2p8affine_epi64_epi8(x, _mm512_set1_epi64(static_cast<long long>(mr)), 0), kBShuf);
#else
    const __m512i m0f  = _mm512_set1_epi8(0x0F);
    const __m512i rtbl = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(kSyncBitrevNib)));
    const __m512i rlo  = _mm512_shuffle_epi8(rtbl, _mm512_and_si512(x, m0f));
    const __m512i rhi  = _mm512_shuffle_epi8(rtbl, _mm512_and_si512(_mm512_srli_epi16(x, 4), m0f));
    const __m512i rb   = _mm512_or_si512(_mm512_slli_epi16(rlo, 4), rhi);
    return _mm512_shuffle_epi8(rb, kBShuf);
#endif
}

OCELOT_NOINLINE static void sync_stage_b_zmm(
    OcelotSyncIngestTile* tile, uint32_t count, uint32_t g_head, OcelotSyncAccumulators* accum) noexcept {
    const __m512i vzero = _mm512_setzero_si512();
    const __m512i vc1   = _mm512_setr_epi64(static_cast<long long>(kSyncC1), 0LL, static_cast<long long>(kSyncC1), 0LL,
                                            static_cast<long long>(kSyncC1), 0LL, static_cast<long long>(kSyncC1), 0LL);
    const __m512i idx_exp  = _mm512_setr_epi64(0, 8, 1, 8, 2, 8, 3, 8);
    const __m512i idx_pack = _mm512_setr_epi64(0, 2, 4, 6, 8, 10, 12, 14);

    __m512i s1 = vzero, s3 = vzero, s5 = vzero, s7 = vzero;
    __m512i a9 = vzero, a11 = vzero, a13 = vzero, a15 = vzero;
    __m512i a17 = vzero, a19 = vzero, a21 = vzero, a23 = vzero;

    uint32_t i = 0u;
    /* First tightly-scoped pass computes pi1(u) -> tile->ut (<= 10 ZMM live, freeing vc1 & bitrev48 LUTs!) */
    for (uint32_t k = 0u; k + 4u <= count; k += 4u) {
        const __m512i u  = _mm512_permutex2var_epi64(_mm512_zextsi256_si512(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(tile->u48 + k))), idx_exp, vzero);
        const __m512i ut = sync_zmm_bitrev48(sync_zmm_gf48_mul(vc1, u));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(tile->ut + k), _mm512_castsi512_si256(_mm512_permutex2var_epi64(ut, idx_pack, vzero)));
    }
    for (; i + 4u <= count; i += 4u) {
        const __m512i u   = _mm512_permutex2var_epi64(_mm512_zextsi256_si512(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(tile->u48 + i))), idx_exp, vzero);
        const __m512i u2  = sync_zmm_gf48_sqr(u);
        const __m512i u4  = sync_zmm_gf48_sqr(u2);
        const __m512i u3  = sync_zmm_gf48_mul(u, u2);
        const __m512i u5  = sync_zmm_gf48_mul(u, u4);
        const __m512i u7  = sync_zmm_gf48_mul(u3, u4);
        const __m512i u8  = sync_zmm_gf48_sqr(u4);
        const __m512i u16 = sync_zmm_gf48_sqr(u8);

        _mm256_storeu_si256(reinterpret_cast<__m256i*>(tile->u3 + i), _mm512_castsi512_si256(_mm512_permutex2var_epi64(u3, idx_pack, vzero)));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(tile->u5 + i), _mm512_castsi512_si256(_mm512_permutex2var_epi64(u5, idx_pack, vzero)));

        s1 = _mm512_xor_si512(s1, u);
        s3 = _mm512_xor_si512(s3, u3);
        s5 = _mm512_xor_si512(s5, u5);
        s7 = _mm512_xor_si512(s7, u7);

        a9  = _mm512_xor_si512(a9,  _mm512_clmulepi64_epi128(u8,  u,  0x00));
        a11 = _mm512_xor_si512(a11, _mm512_clmulepi64_epi128(u8,  u3, 0x00));
        a13 = _mm512_xor_si512(a13, _mm512_clmulepi64_epi128(u8,  u5, 0x00));
        a15 = _mm512_xor_si512(a15, _mm512_clmulepi64_epi128(u8,  u7, 0x00));
        a17 = _mm512_xor_si512(a17, _mm512_clmulepi64_epi128(u16, u,  0x00));
        a19 = _mm512_xor_si512(a19, _mm512_clmulepi64_epi128(u16, u3, 0x00));
        a21 = _mm512_xor_si512(a21, _mm512_clmulepi64_epi128(u16, u5, 0x00));
        a23 = _mm512_xor_si512(a23, _mm512_clmulepi64_epi128(u16, u7, 0x00));
    }

    auto hxor4 = [](__m512i v) noexcept -> uint64_t {
        const __m256i y = _mm256_xor_si256(_mm512_castsi512_si256(v), _mm512_extracti64x4_epi64(v, 1));
        const __m128i x = _mm_xor_si128(_mm256_castsi256_si128(y), _mm256_extracti128_si256(y, 1));
        return static_cast<uint64_t>(_mm_cvtsi128_si64(x)) & kSyncGf48Mask;
    };

    accum->head_S[0]  ^= hxor4(s1);
    accum->head_S[1]  ^= hxor4(s3);
    accum->head_S[2]  ^= hxor4(s5);
    accum->head_S[3]  ^= hxor4(s7);
    accum->head_S[4]  ^= hxor4(sync_zmm_gf48_fold(a9));
    accum->head_S[5]  ^= hxor4(sync_zmm_gf48_fold(a11));
    accum->head_S[6]  ^= hxor4(sync_zmm_gf48_fold(a13));
    accum->head_S[7]  ^= hxor4(sync_zmm_gf48_fold(a15));
    accum->head_S[8]  ^= hxor4(sync_zmm_gf48_fold(a17));
    accum->head_S[9]  ^= hxor4(sync_zmm_gf48_fold(a19));
    accum->head_S[10] ^= hxor4(sync_zmm_gf48_fold(a21));
    accum->head_S[11] ^= hxor4(sync_zmm_gf48_fold(a23));

    /* Optional G24 second pass (moments S25..S47) across the 4-aligned prefix */
    if (g_head > 12u) {
        __m512i b25 = vzero, b27 = vzero, b29 = vzero, b31 = vzero;
        __m512i b33 = vzero, b35 = vzero, b37 = vzero, b39 = vzero;
        __m512i b41 = vzero, b43 = vzero, b45 = vzero, b47 = vzero;
        for (uint32_t j = 0u; j + 4u <= count; j += 4u) {
            const __m512i u   = _mm512_permutex2var_epi64(_mm512_zextsi256_si512(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(tile->u48 + j))), idx_exp, vzero);
            const __m512i u3  = _mm512_permutex2var_epi64(_mm512_zextsi256_si512(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(tile->u3  + j))), idx_exp, vzero);
            const __m512i u5  = _mm512_permutex2var_epi64(_mm512_zextsi256_si512(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(tile->u5  + j))), idx_exp, vzero);
            const __m512i u2  = sync_zmm_gf48_sqr(u);
            const __m512i u4  = sync_zmm_gf48_sqr(u2);
            const __m512i u7  = sync_zmm_gf48_mul(u3, u4);
            const __m512i u8  = sync_zmm_gf48_sqr(u4);
            const __m512i u16 = sync_zmm_gf48_sqr(u8);
            const __m512i u24 = sync_zmm_gf48_mul(u8, u16);
            const __m512i u32 = sync_zmm_gf48_sqr(u16);
            const __m512i u40 = sync_zmm_gf48_mul(u8, u32);

            b25 = _mm512_xor_si512(b25, _mm512_clmulepi64_epi128(u24, u,  0x00));
            b27 = _mm512_xor_si512(b27, _mm512_clmulepi64_epi128(u24, u3, 0x00));
            b29 = _mm512_xor_si512(b29, _mm512_clmulepi64_epi128(u24, u5, 0x00));
            b31 = _mm512_xor_si512(b31, _mm512_clmulepi64_epi128(u24, u7, 0x00));
            b33 = _mm512_xor_si512(b33, _mm512_clmulepi64_epi128(u32, u,  0x00));
            b35 = _mm512_xor_si512(b35, _mm512_clmulepi64_epi128(u32, u3, 0x00));
            b37 = _mm512_xor_si512(b37, _mm512_clmulepi64_epi128(u32, u5, 0x00));
            b39 = _mm512_xor_si512(b39, _mm512_clmulepi64_epi128(u32, u7, 0x00));
            b41 = _mm512_xor_si512(b41, _mm512_clmulepi64_epi128(u40, u,  0x00));
            b43 = _mm512_xor_si512(b43, _mm512_clmulepi64_epi128(u40, u3, 0x00));
            b45 = _mm512_xor_si512(b45, _mm512_clmulepi64_epi128(u40, u5, 0x00));
            b47 = _mm512_xor_si512(b47, _mm512_clmulepi64_epi128(u40, u7, 0x00));
        }
        accum->head_S[12] ^= hxor4(sync_zmm_gf48_fold(b25));
        accum->head_S[13] ^= hxor4(sync_zmm_gf48_fold(b27));
        accum->head_S[14] ^= hxor4(sync_zmm_gf48_fold(b29));
        accum->head_S[15] ^= hxor4(sync_zmm_gf48_fold(b31));
        accum->head_S[16] ^= hxor4(sync_zmm_gf48_fold(b33));
        accum->head_S[17] ^= hxor4(sync_zmm_gf48_fold(b35));
        accum->head_S[18] ^= hxor4(sync_zmm_gf48_fold(b37));
        accum->head_S[19] ^= hxor4(sync_zmm_gf48_fold(b39));
        accum->head_S[20] ^= hxor4(sync_zmm_gf48_fold(b41));
        accum->head_S[21] ^= hxor4(sync_zmm_gf48_fold(b43));
        accum->head_S[22] ^= hxor4(sync_zmm_gf48_fold(b45));
        accum->head_S[23] ^= hxor4(sync_zmm_gf48_fold(b47));
    }

    /* Scalar cleanup tail (< 4 keys) */
    for (; i < count; ++i) {
        const uint64_t u  = tile->u48[i] & kSyncGf48Mask;
        const uint64_t u2 = sync_gf48_sqr_one(u);
        tile->ut[i] = sync_pi1_one(u);
        uint64_t pwr = u;
        for (uint32_t m = 0u; m < g_head; ++m) {
            accum->head_S[m] ^= pwr;
            if (m == 1u) tile->u3[i] = pwr;
            if (m == 2u) tile->u5[i] = pwr;
            if (m + 1u < g_head) pwr = sync_gf48_mul_one(pwr, u2);
        }
    }
    if (g_head <= 2u) {
        for (uint32_t k = i; k < count; ++k) {
            /* u3/u5 always populated for Plane 1 leaves */
        }
    }
}

#endif

/* ==========================================================================
 * 5. Portable / NEON_V80 Stage B Power Chain (4-reduced / 8-delayed unreduced!)
 * ========================================================================== */

#if !defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) && !defined(OCELOT_SYNC_ISA_AVX512)

#if !defined(OCELOT_SYNC_ISA_NEON_V80) && !defined(OCELOT_SYNC_ISA_SSSE3_PURE) && !defined(OCELOT_SYNC_ISA_WASM_SIMD128)
OCELOT_NOINLINE static void sync_stage_b_pair_cached8(
    const OcelotSyncIngestTile* tile, uint32_t base_i, uint32_t blk, unsigned grp, OcelotSyncAccumulators* accum) noexcept {
    uint64_t l0 = 0ULL, h0 = 0ULL, l1 = 0ULL, h1 = 0ULL;
    const uint64_t* const bas_arr = (grp < 2u) ? tile->sb_tmp[3] : tile->sb_tmp[4];
    const uint64_t* const a0_arr  = ((grp & 1u) == 0u) ? (tile->u48 + base_i) : (tile->u5 + base_i);
    const uint64_t* const a1_arr  = ((grp & 1u) == 0u) ? (tile->u3  + base_i) : tile->sb_tmp[2];
    OCELOT_SYNC_NO_AUTOVEC
    for (uint32_t j = 0u; j < blk; ++j) {
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(l0), "+r"(h0), "+r"(l1), "+r"(h1));
#endif
        const uint64_t bas = bas_arr[j];
        uint64_t lo = 0ULL, hi = 0ULL;
        sync_gf48_clmul_one(bas, a0_arr[j], lo, hi);
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(lo), "+r"(hi), "+r"(l0), "+r"(h0));
#endif
        l0 ^= lo; h0 ^= hi;
        sync_gf48_clmul_one(bas, a1_arr[j], lo, hi);
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(lo), "+r"(hi), "+r"(l1), "+r"(h1));
#endif
        l1 ^= lo; h1 ^= hi;
    }
    accum->unred_lo[2u * grp]      ^= l0; accum->unred_hi[2u * grp]      ^= h0;
    accum->unred_lo[2u * grp + 1u] ^= l1; accum->unred_hi[2u * grp + 1u] ^= h1;
}
#endif

#if defined(__GNUC__) && !defined(__clang__)
__attribute__((optimize("no-tree-vectorize")))
#endif
#if !defined(OCELOT_SYNC_ISA_NEON_V80) && !defined(OCELOT_SYNC_ISA_SSSE3_PURE) && !defined(OCELOT_SYNC_ISA_WASM_SIMD128)
OCELOT_NOINLINE static void sync_stage_b_prep_block8(
    OcelotSyncIngestTile* tile,
    uint32_t base,
    uint32_t blk,
    uint64_t* head_s4) noexcept
{
#if defined(OCELOT_SVE2) && defined(OCELOT_SYNC_ISA_NEON_PMULL)
    if (blk == 8 && ocelot_sve2::available())
        return ocelot_sve2::prepare48(tile->u48 + base, tile->u3 + base, tile->u5 + base,
            tile->sb_tmp[0], tile->sb_tmp[2], tile->sb_tmp[3], tile->sb_tmp[4], head_s4);
#endif
    uint64_t s0 = head_s4[0], s1 = head_s4[1], s2 = head_s4[2], s3 = head_s4[3];
    uint32_t j = 0u;
#if defined(OCELOT_SYNC_ISA_NEON_SHA3)
    if (blk == 8u) {
        const uint64x2_t vmask = vdupq_n_u64(kSyncGf48Mask);
        uint64x2_t vs0 = vdupq_n_u64(0ULL), vs1 = vdupq_n_u64(0ULL);
        uint64x2_t vs2 = vdupq_n_u64(0ULL), vs3 = vdupq_n_u64(0ULL);
        OCELOT_SYNC_NO_AUTOVEC
        for (; j < 8u; j += 2u) {
            const uint64x2_t vu   = vandq_u64(vld1q_u64(tile->u48 + base + j), vmask);
            vst1q_u64(tile->u48 + base + j, vu);
            const uint64x2_t vu2  = sync_neon_sha3_gf48_mul_2x(vu, vu);
            const uint64x2_t vu4  = sync_neon_sha3_gf48_mul_2x(vu2, vu2);
            const uint64x2_t vu8  = sync_neon_sha3_gf48_mul_2x(vu4, vu4);
            const uint64x2_t vu16 = sync_neon_sha3_gf48_mul_2x(vu8, vu8);
            const uint64x2_t vu3  = sync_neon_sha3_gf48_mul_2x(vu, vu2);
            const uint64x2_t vu5  = sync_neon_sha3_gf48_mul_2x(vu, vu4);
            const uint64x2_t vu7  = sync_neon_sha3_gf48_mul_2x(vu3, vu4);
            vst1q_u64(tile->u3 + base + j, vu3);
            vst1q_u64(tile->u5 + base + j, vu5);
            vst1q_u64(tile->sb_tmp[0] + j, vu2);
            vst1q_u64(tile->sb_tmp[2] + j, vu7);
            vst1q_u64(tile->sb_tmp[3] + j, vu8);
            vst1q_u64(tile->sb_tmp[4] + j, vu16);
            vs0 = veorq_u64(vs0, vu);
            vs1 = veorq_u64(vs1, vu3);
            vs2 = veorq_u64(vs2, vu5);
            vs3 = veorq_u64(vs3, vu7);
        }
        s0 ^= vgetq_lane_u64(vs0, 0) ^ vgetq_lane_u64(vs0, 1);
        s1 ^= vgetq_lane_u64(vs1, 0) ^ vgetq_lane_u64(vs1, 1);
        s2 ^= vgetq_lane_u64(vs2, 0) ^ vgetq_lane_u64(vs2, 1);
        s3 ^= vgetq_lane_u64(vs3, 0) ^ vgetq_lane_u64(vs3, 1);
    }
#endif
    OCELOT_SYNC_NO_AUTOVEC
    for (; j < blk; ++j) {
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(s0), "+r"(s1), "+r"(s2), "+r"(s3));
#endif
        const uint64_t u   = tile->u48[base + j] & kSyncGf48Mask;
        tile->u48[base + j]= u;
        const uint64_t u2  = sync_gf48_sqr_one(u);
        const uint64_t u4  = sync_gf48_sqr_one(u2);
        const uint64_t u8  = sync_gf48_sqr_one(u4);
        const uint64_t u16 = sync_gf48_sqr_one(u8);
        const uint64_t u3  = sync_gf48_mul_one(u, u2);
        const uint64_t u5  = sync_gf48_mul_one(u, u4);
        const uint64_t u7  = sync_gf48_mul_one(u3, u4);
        tile->u3[base + j] = u3;
        tile->u5[base + j] = u5;
        tile->sb_tmp[0][j] = u2;
        tile->sb_tmp[2][j] = u7;
        tile->sb_tmp[3][j] = u8;
        tile->sb_tmp[4][j] = u16;
        s0 ^= u; s1 ^= u3; s2 ^= u5; s3 ^= u7;
    }
    head_s4[0] = s0; head_s4[1] = s1; head_s4[2] = s2; head_s4[3] = s3;
}

OCELOT_NOINLINE static void sync_stage_b_g24_tail8(
    const OcelotSyncIngestTile* tile,
    uint32_t base,
    uint32_t blk,
    uint32_t g_head,
    OcelotSyncAccumulators* accum) noexcept
{
    OCELOT_SYNC_NO_AUTOVEC
    for (uint32_t j = 0u; j < blk; ++j) {
        const uint64_t u   = tile->u48[base + j];
        const uint64_t u2  = tile->sb_tmp[0][j];
        const uint64_t u8  = tile->sb_tmp[3][j];
        const uint64_t u16 = tile->sb_tmp[4][j];
        uint64_t pwr = sync_gf48_mul_one(u16, sync_gf48_mul_one(u8, u));
        for (uint32_t m = 12u; m < g_head; ++m) {
            accum->head_S[m] ^= pwr;
            if (m + 1u < g_head) pwr = sync_gf48_mul_one(pwr, u2);
        }
    }
}
#endif

OCELOT_NOINLINE static void sync_stage_b_generic(
    OcelotSyncIngestTile* tile, uint32_t count, uint32_t g_head, OcelotSyncAccumulators* accum) noexcept {
#if defined(OCELOT_SYNC_ISA_NEON_V80) || defined(OCELOT_SYNC_ISA_SSSE3_PURE)
    /* 8-lane ARMv8.0-A NEON 18-vmull_p8 byte-sliced Karatsuba fastpath (workspace-resident tile->sb_tmp, 0 [sp] Q spills!) */
    uint32_t i = 0u;
    uint64_t* const u2  = tile->sb_tmp[0];
    uint64_t* const u4  = tile->sb_tmp[1];
    uint64_t* const u7  = tile->sb_tmp[2];
    uint64_t* const u8  = tile->sb_tmp[3];
    uint64_t* const u16 = tile->sb_tmp[4];
    uint64_t* const lo  = tile->sb_tmp[5];
    uint64_t* const hi  = tile->sb_tmp[6];
    uint64_t* const unred_lo = accum->unred_lo;
    uint64_t* const unred_hi = accum->unred_hi;
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned m = 0u; m < 8u; ++m) {
        unred_lo[m] = 0ULL;
        unred_hi[m] = 0ULL;
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+m"(unred_lo[m]), "+m"(unred_hi[m]));
#endif
    }
    for (; i + 8u <= count; i += 8u) {
        uint64_t* const u  = tile->u48 + i;
        uint64_t* const u3 = tile->u3 + i;
        uint64_t* const u5 = tile->u5 + i;
        OCELOT_SYNC_NO_AUTOVEC
        for (unsigned j = 0u; j < 8u; ++j) {
            const uint64_t uj = u[j] & kSyncGf48Mask;
            u[j]   = uj;
            u2[j]  = sync_gf48_sqr_one(uj);
            u4[j]  = sync_gf48_sqr_one(u2[j]);
            u8[j]  = sync_gf48_sqr_one(u4[j]);
            u16[j] = sync_gf48_sqr_one(u8[j]);
            tile->ut[i + j] = sync_pi1_one(uj);
        }
#if defined(OCELOT_SYNC_ISA_NEON_V80)
  #define OCELOT_CLMUL8_FN sync_neon_v80_clmul8
#else
  #define OCELOT_CLMUL8_FN sync_ssse3_pure_clmul8
#endif
        OCELOT_CLMUL8_FN(u, u2, lo, hi);
        OCELOT_SYNC_NO_AUTOVEC
        for (unsigned j = 0u; j < 8u; ++j) { u3[j] = sync_gf48_fold(lo[j], hi[j]); }
        OCELOT_CLMUL8_FN(u, u4, lo, hi);
        OCELOT_SYNC_NO_AUTOVEC
        for (unsigned j = 0u; j < 8u; ++j) { u5[j] = sync_gf48_fold(lo[j], hi[j]); }
        OCELOT_CLMUL8_FN(u3, u4, lo, hi);
        OCELOT_SYNC_NO_AUTOVEC
        for (unsigned j = 0u; j < 8u; ++j) {
            u7[j] = sync_gf48_fold(lo[j], hi[j]);
            accum->head_S[0] ^= u[j];
            accum->head_S[1] ^= u3[j];
            accum->head_S[2] ^= u5[j];
            accum->head_S[3] ^= u7[j];
        }
        const uint64_t* const odd4[4] = {u, u3, u5, u7};
        OCELOT_SYNC_NO_AUTOVEC
        for (unsigned m = 0u; m < 4u; ++m) {
            OCELOT_CLMUL8_FN(u8, odd4[m], lo, hi);
            uint64_t ulo = unred_lo[m], uhi = unred_hi[m];
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 8u; ++j) {
                ulo ^= lo[j]; uhi ^= hi[j];
#if defined(__GNUC__) || defined(__clang__)
                __asm__ volatile("" : "+r"(ulo), "+r"(uhi));
#endif
            }
            unred_lo[m] = ulo; unred_hi[m] = uhi;

            OCELOT_CLMUL8_FN(u16, odd4[m], lo, hi);
            uint64_t ulo4 = unred_lo[4u + m], uhi4 = unred_hi[4u + m];
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 8u; ++j) {
                ulo4 ^= lo[j]; uhi4 ^= hi[j];
#if defined(__GNUC__) || defined(__clang__)
                __asm__ volatile("" : "+r"(ulo4), "+r"(uhi4));
#endif
            }
            unred_lo[4u + m] = ulo4; unred_hi[4u + m] = uhi4;
        }
  #undef OCELOT_CLMUL8_FN
        if (g_head > 12u) {
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 8u; ++j) {
                uint64_t pwr = sync_gf48_mul_one(u16[j], sync_gf48_mul_one(u8[j], u[j])); /* u^25 */
                for (uint32_t m = 12u; m < g_head; ++m) {
                    accum->head_S[m] ^= pwr;
                    if (m + 1u < g_head) pwr = sync_gf48_mul_one(pwr, u2[j]);
                }
            }
        }
    }
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned m = 0u; m < 8u; ++m) {
        accum->head_S[4u + m] ^= sync_gf48_fold(unred_lo[m], unred_hi[m]);
    }
    OCELOT_SYNC_NO_AUTOVEC
    for (; i < count; ++i) {
        const uint64_t u  = tile->u48[i] & kSyncGf48Mask;
        const uint64_t u2 = sync_gf48_sqr_one(u);
        const uint64_t u3 = sync_gf48_mul_one(u, u2);
        const uint64_t u5 = sync_gf48_mul_one(u3, u2);
        tile->ut[i] = sync_pi1_one(u);
        tile->u3[i] = u3;
        tile->u5[i] = u5;
        uint64_t pwr = u;
        for (uint32_t m = 0u; m < g_head; ++m) {
            accum->head_S[m] ^= pwr;
            if (m + 1u < g_head) pwr = sync_gf48_mul_one(pwr, u2);
        }
    }
#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    sync_wasm_stage_b(tile, count, g_head, accum);
#else
    OCELOT_SYNC_NO_AUTOVEC
    for (uint32_t i = 0u; i < count; ++i) tile->ut[i] = sync_pi1_one(tile->u48[i] & kSyncGf48Mask);
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned m = 0u; m < 8u; ++m) {
        accum->unred_lo[m] = 0ULL;
        accum->unred_hi[m] = 0ULL;
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+m"(accum->unred_lo[m]), "+m"(accum->unred_hi[m]));
#endif
    }

    for (uint32_t base = 0u; base < count; base += 8u) {
        const uint32_t blk = (count - base > 8u) ? 8u : (count - base);
        sync_stage_b_prep_block8(tile, base, blk, accum->head_S);
        for (unsigned grp = 0u; grp < 4u; ++grp) {
            sync_stage_b_pair_cached8(tile, base, blk, grp, accum);
        }
        if (g_head > 12u) {
            sync_stage_b_g24_tail8(tile, base, blk, g_head, accum);
        }
    }
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned m = 0u; m < 8u; ++m) {
        accum->head_S[4u + m] ^= sync_gf48_fold(accum->unred_lo[m], accum->unred_hi[m]);
    }
#endif
}

#endif

/* ==========================================================================
 * 6. 11-Row GF(256) (0x11B) Dense Payload MAC (`VGF2P8MULB` or Hoisted Split-Nibble!)
 * ========================================================================== */

static inline __attribute__((always_inline)) void sync_stateless_mod4_step(
    const uint8_t dc[11], uint64_t& lo0, uint64_t& hi0, uint32_t& lo1, uint32_t& hi1) noexcept
{
    const uint64_t w0 = sync_rd_le64(dc);
    const uint32_t w1 = static_cast<uint32_t>(dc[8]) |
                        (static_cast<uint32_t>(dc[9]) << 8u) |
                        (static_cast<uint32_t>(dc[10]) << 16u);
    hi0 ^= (lo0 & w0);
    lo0 ^= w0;
    hi1 ^= (lo1 & w1);
    lo1 ^= w1;
}

static inline void sync_stateless_mod4_flush(
    uint64_t lo0, uint64_t hi0, uint32_t lo1, uint32_t hi1, OcelotSyncAccumulators* accum) noexcept
{
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned b = 0u; b < 64u; ++b) {
        accum->dense_cnt[b] += static_cast<uint32_t>(((lo0 >> b) & 1ULL) | (((hi0 >> b) & 1ULL) << 1u));
    }
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned b = 0u; b < 24u; ++b) {
        accum->dense_cnt[64u + b] += ((lo1 >> b) & 1u) | (((hi1 >> b) & 1u) << 1u);
    }
}

OCELOT_NOINLINE static void sync_dense11_accum_one(
    const uint8_t dc[11], const uint8_t* pay, uint32_t pv_bytes, uint32_t stateless, OcelotSyncAccumulators* accum) noexcept {
    if (stateless) {
        uint64_t lo0 = 0ULL, hi0 = 0ULL;
        uint32_t lo1 = 0u,   hi1 = 0u;
        sync_stateless_mod4_step(dc, lo0, hi0, lo1, hi1);
        sync_stateless_mod4_flush(lo0, hi0, lo1, hi1, accum);
    }

    if (pv_bytes == 2u) {
        const OcelotSyncRodataTables& tbl = g_sync_tbl;
        const uint8_t p0 = pay[0], p1 = pay[1];
        const uint8_t n0_lo = p0 & 0x0Fu, n0_hi = p0 >> 4u;
        const uint8_t n1_lo = p1 & 0x0Fu, n1_hi = p1 >> 4u;
        OCELOT_SYNC_NO_AUTOVEC
        for (unsigned r = 0u; r < 11u; ++r) {
            const uint8_t c = dc[r];
            const uint8_t* const tlo = tbl.gf256_mul_lo[c];
            const uint8_t* const thi = tbl.gf256_mul_hi[c];
            accum->dense_val[r].b[0] ^= static_cast<uint8_t>(tlo[n0_lo] ^ thi[n0_hi]);
            accum->dense_val[r].b[1] ^= static_cast<uint8_t>(tlo[n1_lo] ^ thi[n1_hi]);
        }
        return;
    }

#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX2_GFNI)
    __m256i vy;
    if (pv_bytes == 10u) {
        uint64_t w0 = 0ULL; uint16_t w1 = 0u;
        memcpy(&w0, pay, 8u); memcpy(&w1, pay + 8u, 2u);
        vy = _mm256_zextsi128_si256(_mm_set_epi64x(static_cast<long long>(w1), static_cast<long long>(w0)));
    } else {
        uint64_t w0 = 0ULL, w1 = 0ULL, w2 = 0ULL; uint16_t w3 = 0u;
        memcpy(&w0, pay, 8u); memcpy(&w1, pay + 8u, 8u); memcpy(&w2, pay + 16u, 8u); memcpy(&w3, pay + 24u, 2u);
        vy = _mm256_set_epi64x(static_cast<long long>(w3), static_cast<long long>(w2), static_cast<long long>(w1), static_cast<long long>(w0));
    }
    for (unsigned r = 0u; r < 11u; ++r) {
        const __m256i vc = _mm256_set1_epi8(static_cast<char>(dc[r]));
        const __m256i vd = _mm256_load_si256(reinterpret_cast<const __m256i*>(accum->dense_val[r].b));
        _mm256_store_si256(reinterpret_cast<__m256i*>(accum->dense_val[r].b),
                           _mm256_xor_si256(vd, _mm256_gf2p8mul_epi8(vy, vc)));
    }
#elif defined(OCELOT_SYNC_ISA_AVX512) || defined(OCELOT_SYNC_ISA_AVX2)
    const OcelotSyncRodataTables& tbl = g_sync_tbl;
    __m256i vy;
    if (pv_bytes == 10u) {
        uint64_t w0 = 0ULL; uint16_t w1 = 0u;
        memcpy(&w0, pay, 8u); memcpy(&w1, pay + 8u, 2u);
        vy = _mm256_zextsi128_si256(_mm_set_epi64x(static_cast<long long>(w1), static_cast<long long>(w0)));
    } else {
        uint64_t w0 = 0ULL, w1 = 0ULL, w2 = 0ULL; uint16_t w3 = 0u;
        memcpy(&w0, pay, 8u); memcpy(&w1, pay + 8u, 8u); memcpy(&w2, pay + 16u, 8u); memcpy(&w3, pay + 24u, 2u);
        vy = _mm256_set_epi64x(static_cast<long long>(w3), static_cast<long long>(w2), static_cast<long long>(w1), static_cast<long long>(w0));
    }
    const __m256i m0f = _mm256_set1_epi8(0x0F);
    const __m256i ylo = _mm256_and_si256(vy, m0f);
    const __m256i yhi = _mm256_and_si256(_mm256_srli_epi16(vy, 4), m0f);
    for (unsigned r = 0u; r < 11u; ++r) {
        const uint8_t c = dc[r];
        const __m256i tlo = _mm256_broadcastsi128_si256(_mm_load_si128(reinterpret_cast<const __m128i*>(tbl.gf256_mul_lo[c])));
        const __m256i thi = _mm256_broadcastsi128_si256(_mm_load_si128(reinterpret_cast<const __m128i*>(tbl.gf256_mul_hi[c])));
        const __m256i pr  = _mm256_xor_si256(_mm256_shuffle_epi8(tlo, ylo), _mm256_shuffle_epi8(thi, yhi));
        const __m256i vd  = _mm256_load_si256(reinterpret_cast<const __m256i*>(accum->dense_val[r].b));
        _mm256_store_si256(reinterpret_cast<__m256i*>(accum->dense_val[r].b), _mm256_xor_si256(vd, pr));
    }
#elif defined(OCELOT_SYNC_ISA_SSSE3_PURE) || defined(OCELOT_SYNC_ISA_SSSE3_PCLMUL)
    const OcelotSyncRodataTables& tbl = g_sync_tbl;
    __m128i y0 = _mm_setzero_si128(), y1_in = _mm_setzero_si128();
    if (pv_bytes == 10u) {
        uint64_t w0 = 0ULL; uint16_t w1 = 0u;
        memcpy(&w0, pay, 8u); memcpy(&w1, pay + 8u, 2u);
        y0 = _mm_set_epi64x(static_cast<long long>(w1), static_cast<long long>(w0));
    } else {
        uint64_t w0 = 0ULL, w1 = 0ULL, w2 = 0ULL; uint16_t w3 = 0u;
        memcpy(&w0, pay, 8u); memcpy(&w1, pay + 8u, 8u); memcpy(&w2, pay + 16u, 8u); memcpy(&w3, pay + 24u, 2u);
        y0    = _mm_set_epi64x(static_cast<long long>(w1), static_cast<long long>(w0));
        y1_in = _mm_set_epi64x(static_cast<long long>(w3), static_cast<long long>(w2));
    }
    const __m128i m0f  = _mm_set1_epi8(0x0F);
    const __m128i y0lo = _mm_and_si128(y0, m0f);
    const __m128i y0hi = _mm_and_si128(_mm_srli_epi16(y0, 4), m0f);
    const __m128i y1   = y1_in;
    const __m128i y1lo = _mm_and_si128(y1, m0f);
    const __m128i y1hi = _mm_and_si128(_mm_srli_epi16(y1, 4), m0f);
    for (unsigned r = 0u; r < 11u; ++r) {
        const uint8_t c = dc[r];
        const __m128i tlo = _mm_load_si128(reinterpret_cast<const __m128i*>(tbl.gf256_mul_lo[c]));
        const __m128i thi = _mm_load_si128(reinterpret_cast<const __m128i*>(tbl.gf256_mul_hi[c]));
        const __m128i p0  = _mm_xor_si128(_mm_shuffle_epi8(tlo, y0lo), _mm_shuffle_epi8(thi, y0hi));
        _mm_store_si128(reinterpret_cast<__m128i*>(accum->dense_val[r].b),
                        _mm_xor_si128(_mm_load_si128(reinterpret_cast<const __m128i*>(accum->dense_val[r].b)), p0));
        if (pv_bytes > 16u) {
            const __m128i p1 = _mm_xor_si128(_mm_shuffle_epi8(tlo, y1lo), _mm_shuffle_epi8(thi, y1hi));
            _mm_store_si128(reinterpret_cast<__m128i*>(accum->dense_val[r].b + 16),
                            _mm_xor_si128(_mm_load_si128(reinterpret_cast<const __m128i*>(accum->dense_val[r].b + 16)), p1));
        }
    }
#elif defined(OCELOT_SYNC_ISA_NEON_V80) || defined(OCELOT_SYNC_ISA_NEON_PMULL)
    const OcelotSyncRodataTables& tbl = g_sync_tbl;
    uint64_t w0 = 0ULL, w1 = 0ULL, w2 = 0ULL, w3 = 0ULL;
    if (pv_bytes == 10u) {
        uint16_t v16 = 0u; memcpy(&w0, pay, 8u); memcpy(&v16, pay + 8u, 2u); w1 = v16;
    } else {
        uint16_t v16 = 0u;
        memcpy(&w0, pay, 8u); memcpy(&w1, pay + 8u, 8u); memcpy(&w2, pay + 16u, 8u); memcpy(&v16, pay + 24u, 2u); w3 = v16;
    }
    const uint8x16_t m0f  = vdupq_n_u8(0x0Fu);
    const uint8x16_t y0   = vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(w0), vcreate_u64(w1)));
    const uint8x16_t y0lo = vandq_u8(y0, m0f);
    const uint8x16_t y0hi = vshrq_n_u8(y0, 4);
    const uint8x16_t y1   = vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(w2), vcreate_u64(w3)));
    const uint8x16_t y1lo = vandq_u8(y1, m0f);
    const uint8x16_t y1hi = vshrq_n_u8(y1, 4);
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned r = 0u; r < 11u; ++r) {
        const uint8_t c = dc[r];
        const uint8x16_t tlo = vld1q_u8(tbl.gf256_mul_lo[c]);
        const uint8x16_t thi = vld1q_u8(tbl.gf256_mul_hi[c]);
#if defined(OCELOT_SYNC_ISA_NEON_SHA3)
        vst1q_u8(accum->dense_val[r].b,
                 veor3q_u8(vld1q_u8(accum->dense_val[r].b), vqtbl1q_u8(tlo, y0lo), vqtbl1q_u8(thi, y0hi)));
        if (pv_bytes > 16u) {
            vst1q_u8(accum->dense_val[r].b + 16,
                     veor3q_u8(vld1q_u8(accum->dense_val[r].b + 16), vqtbl1q_u8(tlo, y1lo), vqtbl1q_u8(thi, y1hi)));
        }
#else
        uint8x16_t p0 = veorq_u8(vqtbl1q_u8(tlo, y0lo), vqtbl1q_u8(thi, y0hi));
#  if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+w"(p0));
#  endif
        vst1q_u8(accum->dense_val[r].b, veorq_u8(vld1q_u8(accum->dense_val[r].b), p0));
        if (pv_bytes > 16u) {
            uint8x16_t p1 = veorq_u8(vqtbl1q_u8(tlo, y1lo), vqtbl1q_u8(thi, y1hi));
#  if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+w"(p1));
#  endif
            vst1q_u8(accum->dense_val[r].b + 16, veorq_u8(vld1q_u8(accum->dense_val[r].b + 16), p1));
        }
#endif
    }
#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    const OcelotSyncRodataTables& tbl = g_sync_tbl;
    uint64_t w0 = 0ULL, w1 = 0ULL, w2 = 0ULL, w3 = 0ULL;
    if (pv_bytes == 10u) {
        uint16_t v16 = 0u; memcpy(&w0, pay, 8u); memcpy(&v16, pay + 8u, 2u); w1 = v16;
    } else {
        uint16_t v16 = 0u;
        memcpy(&w0, pay, 8u); memcpy(&w1, pay + 8u, 8u); memcpy(&w2, pay + 16u, 8u); memcpy(&v16, pay + 24u, 2u); w3 = v16;
    }
    const v128_t m0f  = wasm_i8x16_splat(0x0F);
    const v128_t y0   = wasm_u64x2_make(w0, w1);
    const v128_t y0lo = wasm_v128_and(y0, m0f);
    const v128_t y0hi = wasm_v128_and(wasm_u16x8_shr(y0, 4), m0f);
    const v128_t y1   = wasm_u64x2_make(w2, w3);
    const v128_t y1lo = wasm_v128_and(y1, m0f);
    const v128_t y1hi = wasm_v128_and(wasm_u16x8_shr(y1, 4), m0f);
    for (unsigned r = 0u; r < 11u; ++r) {
        const uint8_t c = dc[r];
        const v128_t tlo = wasm_v128_load(tbl.gf256_mul_lo[c]);
        const v128_t thi = wasm_v128_load(tbl.gf256_mul_hi[c]);
        const v128_t p0  = wasm_v128_xor(OCELOT_WASM_SWIZZLE(tlo, y0lo), OCELOT_WASM_SWIZZLE(thi, y0hi));
        wasm_v128_store(accum->dense_val[r].b, wasm_v128_xor(wasm_v128_load(accum->dense_val[r].b), p0));
        if (pv_bytes > 16u) {
            const v128_t p1 = wasm_v128_xor(OCELOT_WASM_SWIZZLE(tlo, y1lo), OCELOT_WASM_SWIZZLE(thi, y1hi));
            wasm_v128_store(accum->dense_val[r].b + 16, wasm_v128_xor(wasm_v128_load(accum->dense_val[r].b + 16), p1));
        }
    }
#else /* OCELOT_SYNC_ISA_SCALAR */
    const OcelotSyncRodataTables& tbl = g_sync_tbl;
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned r = 0u; r < 11u; ++r) {
        const uint8_t* const tlo = tbl.gf256_mul_lo[dc[r]];
        const uint8_t* const thi = tbl.gf256_mul_hi[dc[r]];
        uint8_t* const dst = accum->dense_val[r].b;
        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t j = 0u; j < pv_bytes; ++j) {
            const uint8_t y = pay[j];
            dst[j] ^= static_cast<uint8_t>(tlo[y & 0x0Fu] ^ thi[y >> 4u]);
        }
    }
#endif
}

/* ==========================================================================
 * 7. Batched Montgomery BCH-3 Cell Solver (`tu_sync_bch3_batch`, 0 large stack!)
 * ========================================================================== */

static inline __attribute__((always_inline)) void sync_sort3_u64(uint64_t r[3]) noexcept {
    if (r[0] > r[1]) { const uint64_t t = r[0]; r[0] = r[1]; r[1] = t; }
    if (r[1] > r[2]) { const uint64_t t = r[1]; r[1] = r[2]; r[2] = t; }
    if (r[0] > r[1]) { const uint64_t t = r[0]; r[0] = r[1]; r[1] = t; }
}

OCELOT_NOINLINE static void tu_sync_bch3_batch(
    const OcelotSyncBch3Input* input,
    OcelotSyncBch3Result* output,
    uint32_t count,
    OcelotSyncKernelScratch* scratch) noexcept {
    if (count == 0u) return;
    const OcelotSyncRodataTables& tbl = g_sync_tbl;

    /* Arena scratch slices for Montgomery batch inversion (`0` stack arrays!) */
    uint64_t* const t3_arr   = scratch->orig_w0;      /* >= 512 qwords */
    uint64_t* const pref_arr = scratch->cur_w0;       /* >= 512 qwords */
    uint32_t* const idx_arr  = reinterpret_cast<uint32_t*>(scratch->row_aux64);
    uint32_t deg3_cnt = 0u;

    for (uint32_t i = 0u; i < count; ++i) {
        const uint64_t S1 = input[i].s1 & kSyncGf48Mask;
        const uint64_t S3 = input[i].s3 & kSyncGf48Mask;
        const uint64_t S5 = input[i].s5 & kSyncGf48Mask;
        const uint8_t  par = input[i].parity & 1u;
        output[i].roots[0] = 0ULL;
        output[i].roots[1] = 0ULL;
        output[i].roots[2] = 0ULL;
        output[i].degree   = 0u;
        output[i].valid    = 0u;

        if (par == 0u) {
            if (S1 == 0ULL && S3 == 0ULL && S5 == 0ULL) {
                output[i].degree = 0u;
                output[i].valid  = 1u;
                continue;
            }
            if (S1 == 0ULL) continue;
            const uint64_t s1_2 = sync_gf48_sqr_one(S1);
            const uint64_t s1_3 = sync_gf48_mul_one(s1_2, S1);
            const uint64_t t3   = S3 ^ s1_3;
            const uint64_t s1_5 = sync_gf48_mul_one(sync_gf48_sqr_one(s1_2), S1);
            if (sync_gf48_mul_one(S1, S5 ^ s1_5) != sync_gf48_mul_one(t3, S3)) continue;
            t3_arr[deg3_cnt]  = S1;
            idx_arr[deg3_cnt] = i | 0x80000000u;
            ++deg3_cnt;
        } else {
            const uint64_t s1_2 = sync_gf48_sqr_one(S1);
            const uint64_t s1_3 = sync_gf48_mul_one(s1_2, S1);
            const uint64_t s1_5 = sync_gf48_mul_one(sync_gf48_sqr_one(s1_2), S1);
            const uint64_t t3   = s1_3 ^ S3;
            if (t3 == 0ULL) {
                if (S5 == s1_5) {
                    output[i].roots[0] = S1;
                    output[i].degree   = 1u;
                    output[i].valid    = 1u;
                }
                continue;
            }
            t3_arr[deg3_cnt]  = t3;
            idx_arr[deg3_cnt] = i;
            ++deg3_cnt;
        }
    }

    if (deg3_cnt == 0u) return;

    pref_arr[0] = t3_arr[0];
    for (uint32_t k = 1u; k < deg3_cnt; ++k) {
        pref_arr[k] = sync_gf48_mul_one(pref_arr[k - 1u], t3_arr[k]);
    }
    uint64_t inv_acc = sync_gf48_inv_one(pref_arr[deg3_cnt - 1u]);
    for (uint32_t rev = deg3_cnt; rev > 0u; --rev) {
        const uint32_t k = rev - 1u;
        const uint64_t t3_inv = (k > 0u) ? sync_gf48_mul_one(inv_acc, pref_arr[k - 1u]) : inv_acc;
        if (k > 0u) inv_acc = sync_gf48_mul_one(inv_acc, t3_arr[k]);

        const uint32_t raw_idx = idx_arr[k];
        const uint32_t i       = raw_idx & 0x7FFFFFFFu;
        const uint64_t S1      = input[i].s1 & kSyncGf48Mask;
        if ((raw_idx & 0x80000000u) != 0u) {
            const uint64_t S3   = input[i].s3 & kSyncGf48Mask;
            const uint64_t s1_2 = sync_gf48_sqr_one(S1);
            const uint64_t t3   = S3 ^ sync_gf48_mul_one(s1_2, S1);
            const uint64_t sig2 = sync_gf48_mul_one(t3, t3_inv);
            const uint64_t c    = sync_gf48_mul_one(sig2, sync_gf48_sqr_one(t3_inv));
            uint64_t z = 0ULL;
            if (!sync_solve_quad_unit_one(c, z)) continue;
            uint64_t u1 = sync_gf48_mul_one(S1, z);
            uint64_t u2 = u1 ^ S1;
            if (u1 == u2) continue;
            if (u1 > u2) { const uint64_t t = u1; u1 = u2; u2 = t; }
            output[i].roots[0] = u1;
            output[i].roots[1] = u2;
            output[i].degree   = 2u;
            output[i].valid    = 1u;
            continue;
        }
        const uint64_t S3 = input[i].s3 & kSyncGf48Mask;
        const uint64_t S5 = input[i].s5 & kSyncGf48Mask;
        const uint64_t q  = t3_arr[k]; /* q = D3 = S3 ^ S1^3 != 0 */
        const uint64_t s1_2 = sync_gf48_sqr_one(S1);
        const uint64_t s1_5 = sync_gf48_mul_one(sync_gf48_sqr_one(s1_2), S1);
        const uint64_t p    = sync_gf48_mul_one(S5 ^ s1_5, t3_inv);
        uint64_t rts[3];
        if (p == 0ULL) {
            /* Pure cubic y^3 = q splits into 3 distinct roots in GF(2^48) iff q^((2^48-1)/3) == 1 */
            const uint64_t kExpMod9 = sync_gf48_pow_inv3modM_one(q);
            uint64_t y0 = 0ULL;
            bool found = false;
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 9u; ++j) {
                const uint64_t cand = sync_gf48_mul_one(kExpMod9, tbl.zeta9[j]);
                if (sync_gf48_mul_one(sync_gf48_sqr_one(cand), cand) == q) {
                    y0 = cand;
                    found = true;
                    break;
                }
            }
            if (!found || y0 == 0ULL) continue;
            rts[0] = y0 ^ S1;
            rts[1] = sync_gf48_mul_one(y0, tbl.omega) ^ S1;
            rts[2] = sync_gf48_mul_one(y0, tbl.omega2) ^ S1;
        } else {
            const uint64_t p3    = sync_gf48_mul_one(sync_gf48_sqr_one(p), p);
            const uint64_t c     = sync_gf48_mul_one(p3, sync_gf48_sqr_one(t3_inv));
            uint64_t w0 = 0ULL;
            if (!sync_solve_quad_unit_one(c, w0)) continue;
            if (w0 == 0ULL) w0 = 1ULL;
            const uint64_t z    = sync_gf48_mul_one(q, w0);
            const uint64_t base = sync_gf48_pow_inv3modM_one(z);
            uint64_t t0 = 0ULL;
            bool found = false;
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 9u; ++j) {
                const uint64_t cand = sync_gf48_mul_one(base, tbl.zeta9[j]);
                if (sync_gf48_mul_one(sync_gf48_sqr_one(cand), cand) == z) {
                    t0 = cand;
                    found = true;
                    break;
                }
            }
            if (!found || t0 == 0ULL) continue;
            const uint64_t t0_inv = sync_gf48_inv_one(t0);
            const uint64_t pt_inv = sync_gf48_mul_one(p, t0_inv);
            rts[0] = t0 ^ pt_inv ^ S1;
#if defined(OCELOT_SYNC_ISA_NEON_SHA3)
            const uint64x2_t v_om12 = vcombine_u64(vcreate_u64(tbl.omega), vcreate_u64(tbl.omega2));
            const uint64x2_t v_om21 = vcombine_u64(vcreate_u64(tbl.omega2), vcreate_u64(tbl.omega));
            const uint64x2_t m_a    = sync_neon_sha3_gf48_mul_2x(vdupq_n_u64(t0), v_om12);
            const uint64x2_t m_b    = sync_neon_sha3_gf48_mul_2x(vdupq_n_u64(pt_inv), v_om21);
            const uint64x2_t vr12   = sync_neon_sha3_eor3_u64(m_a, m_b, vdupq_n_u64(S1));
            rts[1] = vgetq_lane_u64(vr12, 0);
            rts[2] = vgetq_lane_u64(vr12, 1);
#else
            rts[1] = sync_gf48_mul_one(t0, tbl.omega)  ^ sync_gf48_mul_one(pt_inv, tbl.omega2) ^ S1;
            rts[2] = sync_gf48_mul_one(t0, tbl.omega2) ^ sync_gf48_mul_one(pt_inv, tbl.omega)  ^ S1;
#endif
        }
        sync_sort3_u64(rts);
        if (rts[0] == rts[1] || rts[1] == rts[2]) continue;
        if ((rts[0] ^ rts[1] ^ rts[2]) != S1) continue;
        const uint64_t r0_2 = sync_gf48_sqr_one(rts[0]);
        const uint64_t r1_2 = sync_gf48_sqr_one(rts[1]);
        const uint64_t r2_2 = sync_gf48_sqr_one(rts[2]);
        const uint64_t r0_3 = sync_gf48_mul_one(r0_2, rts[0]);
        const uint64_t r1_3 = sync_gf48_mul_one(r1_2, rts[1]);
        const uint64_t r2_3 = sync_gf48_mul_one(r2_2, rts[2]);
        if ((r0_3 ^ r1_3 ^ r2_3) != S3) continue;
        const uint64_t r0_5 = sync_gf48_mul_one(sync_gf48_sqr_one(r0_2), rts[0]);
        const uint64_t r1_5 = sync_gf48_mul_one(sync_gf48_sqr_one(r1_2), rts[1]);
        const uint64_t r2_5 = sync_gf48_mul_one(sync_gf48_sqr_one(r2_2), rts[2]);
        if ((r0_5 ^ r1_5 ^ r2_5) != S5) continue;
        output[i].roots[0] = rts[0];
        output[i].roots[1] = rts[1];
        output[i].roots[2] = rts[2];
        output[i].degree   = 3u;
        output[i].valid    = 1u;
    }
}
