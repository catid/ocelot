/*
 * Ocelot Wave 2 (`OCSY` 1.0) Cross-ISA Bit-Exact Canonical AESENC, Feistel & DualVtc128 Primitives
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Included inside the anonymous namespace of each isolated per-ISA kernel TU.
 * Selector macros set by the enclosing TU before inclusion:
 *   OCELOT_SYNC_ISA_SCALAR
 *   OCELOT_SYNC_ISA_SSSE3_PURE
 *   OCELOT_SYNC_ISA_SSSE3_PCLMUL
 *   OCELOT_SYNC_ISA_AVX2
 *   OCELOT_SYNC_ISA_AVX2_GFNI
 *   OCELOT_SYNC_ISA_AVX512
 *   OCELOT_SYNC_ISA_AVX512_GFNI_VAES
 *   OCELOT_SYNC_ISA_NEON_V80
 *   OCELOT_SYNC_ISA_NEON_PMULL
 *   OCELOT_SYNC_ISA_WASM_SIMD128
 */

#if defined(__clang__)
#  define OCELOT_SYNC_NO_AUTOVEC _Pragma("clang loop unroll(disable) vectorize(disable) interleave(disable)")
#elif defined(__GNUC__)
#  define OCELOT_SYNC_NO_AUTOVEC _Pragma("GCC unroll 1")
#else
#  define OCELOT_SYNC_NO_AUTOVEC
#endif

struct SyncU128Pair { uint64_t h0; uint64_t h1; };

static inline uint32_t sync_rd_le32(const uint8_t* p) noexcept {
    uint32_t v = 0u;
    memcpy(&v, p, 4u);
    return v;
}

static inline uint64_t sync_rd_le64(const uint8_t* p) noexcept {
    uint64_t v = 0ULL;
    memcpy(&v, p, 8u);
    return v;
}

static inline uint64_t sync_rd_le48(const uint8_t* p) noexcept {
    uint64_t lo32 = sync_rd_le32(p);
    uint16_t hi16 = 0u;
    memcpy(&hi16, p + 4u, 2u);
    return lo32 | (static_cast<uint64_t>(hi16) << 32u);
}

static inline void sync_wr_le32(uint8_t* p, uint32_t v) noexcept {
    memcpy(p, &v, 4u);
}

static inline void sync_wr_le64(uint8_t* p, uint64_t v) noexcept {
    memcpy(p, &v, 8u);
}

static inline void sync_wr_le48(uint8_t* p, uint64_t v) noexcept {
    const uint32_t lo32 = static_cast<uint32_t>(v);
    const uint16_t hi16 = static_cast<uint16_t>(v >> 32u);
    memcpy(p, &lo32, 4u);
    memcpy(p + 4u, &hi16, 2u);
}

static inline uint8_t sync_nonlinear_chk3(uint64_t u48) noexcept {
    uint64_t x = ((u48 & kSyncGf48Mask) ^ kSyncChkConst) + 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27u)) * 0x94D049BB133111EBULL;
    x = x ^ (x >> 31u);
    return static_cast<uint8_t>(x & 7ULL);
}

/* ==========================================================================
 * Single-Block Canonical AESENC: out = MixColumns(ShiftRows(SubBytes(in))) ^ rk
 * 100% bit-exact across all 10 TUs!
 * ========================================================================== */

#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512) || \
    defined(OCELOT_SYNC_ISA_AVX2_GFNI) || defined(OCELOT_SYNC_ISA_AVX2)

static inline __m128i sync_aesenc_128(__m128i s, __m128i rk) noexcept {
    return _mm_aesenc_si128(s, rk);
}

static inline __attribute__((always_inline)) void sync_aesenc_blk(const uint8_t in[16], const uint8_t rk[16], uint8_t out[16]) noexcept {
    const __m128i vs  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in));
    const __m128i vrk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out), _mm_aesenc_si128(vs, vrk));
}

static inline __attribute__((always_inline)) void sync_aesenc3_blk(
    const uint8_t in[16],
    const uint8_t rk0[16],
    const uint8_t rk1[16],
    const uint8_t rk2[16],
    uint8_t out[16]) noexcept {
    __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in));
    v = _mm_aesenc_si128(v, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk0)));
    v = _mm_aesenc_si128(v, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk1)));
    v = _mm_aesenc_si128(v, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk2)));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out), v);
}

#elif defined(OCELOT_SYNC_ISA_NEON_PMULL)

static inline uint8x16_t sync_aesenc_128(uint8x16_t s, uint8x16_t rk) noexcept {
    const uint8x16_t z = vdupq_n_u8(0u);
    return veorq_u8(vaesmcq_u8(vaeseq_u8(s, z)), rk);
}

static inline uint8x16_t sync_aesenc2_128(uint8x16_t s, uint8x16_t rk0, uint8x16_t rk1) noexcept {
    const uint8x16_t z = vdupq_n_u8(0u);
    s = vaesmcq_u8(vaeseq_u8(s, z));
    s = vaesmcq_u8(vaeseq_u8(s, rk0));
    return veorq_u8(s, rk1);
}

#if defined(OCELOT_SYNC_ISA_NEON_SHA3)
static inline uint8x16_t sync_aesenc2_xor_128(
    uint8x16_t s, uint8x16_t rk0, uint8x16_t rk1, uint8x16_t x) noexcept {
    const uint8x16_t z = vdupq_n_u8(0u);
    s = vaesmcq_u8(vaeseq_u8(s, z));
    s = vaesmcq_u8(vaeseq_u8(s, rk0));
    return veor3q_u8(x, s, rk1);
}
#endif

static inline uint8x16_t sync_aesenc3_128(
    uint8x16_t s, uint8x16_t rk0, uint8x16_t rk1, uint8x16_t rk2) noexcept {
    const uint8x16_t z = vdupq_n_u8(0u);
    s = vaesmcq_u8(vaeseq_u8(s, z));
    s = vaesmcq_u8(vaeseq_u8(s, rk0));
    s = vaesmcq_u8(vaeseq_u8(s, rk1));
    return veorq_u8(s, rk2);
}

static inline __attribute__((always_inline)) void sync_aesenc_blk(const uint8_t in[16], const uint8_t rk[16], uint8_t out[16]) noexcept {
    vst1q_u8(out, sync_aesenc_128(vld1q_u8(in), vld1q_u8(rk)));
}

static inline __attribute__((always_inline)) void sync_aesenc3_blk(
    const uint8_t in[16],
    const uint8_t rk0[16],
    const uint8_t rk1[16],
    const uint8_t rk2[16],
    uint8_t out[16]) noexcept {
    vst1q_u8(out, sync_aesenc3_128(vld1q_u8(in), vld1q_u8(rk0), vld1q_u8(rk1), vld1q_u8(rk2)));
}

#elif defined(OCELOT_SYNC_ISA_NEON_V80)

/* Four independent OCSY blocks use the low nibble in each bit plane.
 * Only the 1- and 2-bit transpose stages are needed in either direction.
 * A four-vector aggregate is returned in v0..v3 under AAPCS64. */
static inline void sync_v80_transpose4(uint8x16x4_t& v) noexcept {
    aes_swap_bits<1>(v.val[0], v.val[1], 0x55);
    aes_swap_bits<1>(v.val[2], v.val[3], 0x55);
    aes_swap_bits<2>(v.val[0], v.val[2], 0x33);
    aes_swap_bits<2>(v.val[1], v.val[3], 0x33);
}

OCELOT_NOINLINE static uint8x16x4_t sync_v80_rounds4(
    uint8x16x4_t v, const uint8_t (*rk)[16], unsigned rounds) noexcept {
    // Keep one compact loop for all round counts. Prevent tile loads from
    // being hoisted across this call and consuming extra vector registers.
    __asm__ volatile("" : "+r"(rounds) :: "memory");
    sync_v80_transpose4(v);
    AesPlanes x{v.val[0], v.val[1], v.val[2], v.val[3],
                vshrq_n_u8(v.val[0], 4), vshrq_n_u8(v.val[1], 4),
                vshrq_n_u8(v.val[2], 4), vshrq_n_u8(v.val[3], 4)};
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned r = 0; r < rounds; ++r) {
        x = aes_mix_key(aes_sub_bytes(x), vld1q_u8(rk[r]));
    }
    v.val[0] = vsliq_n_u8(x.b0, x.b4, 4);
    v.val[1] = vsliq_n_u8(x.b1, x.b5, 4);
    v.val[2] = vsliq_n_u8(x.b2, x.b6, 4);
    v.val[3] = vsliq_n_u8(x.b3, x.b7, 4);
    sync_v80_transpose4(v);
    return v;
}

/* A single sync round only needs bit zero of each S-box plane. No
 * transpose or padding is needed to extract or reassemble those bits. */
OCELOT_NOINLINE static uint8x16_t sync_aesenc_128_v80(uint8x16_t s, uint8x16_t rk) noexcept {
    const AesPlanes x = aes_sub_bytes({s, vshrq_n_u8(s, 1), vshrq_n_u8(s, 2), vshrq_n_u8(s, 3),
                                       vshrq_n_u8(s, 4), vshrq_n_u8(s, 5), vshrq_n_u8(s, 6), vshrq_n_u8(s, 7)});
    uint8x16_t y = vsliq_n_u8(x.b0, x.b1, 1);
    y = vsliq_n_u8(y, x.b2, 2);
    y = vsliq_n_u8(y, x.b3, 3);
    y = vsliq_n_u8(y, x.b4, 4);
    y = vsliq_n_u8(y, x.b5, 5);
    y = vsliq_n_u8(y, x.b6, 6);
    y = vsliq_n_u8(y, x.b7, 7);
    const uint8x16_t base = aes_column(y, vld1q_u8(kShSr), vld1q_u8(kShR1));
    const uint8x16_t hi = vreinterpretq_u8_s8(vshrq_n_s8(vreinterpretq_s8_u8(y), 7));
    const uint8x16_t xt = veorq_u8(vaddq_u8(y, y), vandq_u8(hi, vdupq_n_u8(0x1b)));
    // Keep the caller from hoisting subsequent keys across the S-box.
    __asm__ volatile("" ::: "memory");
    return veorq_u8(veorq_u8(base, xt), veorq_u8(rk, vdupq_n_u8(0x63)));
}

static inline __attribute__((always_inline)) void sync_aesenc_blk(const uint8_t in[16], const uint8_t rk[16], uint8_t out[16]) noexcept {
    vst1q_u8(out, sync_aesenc_128_v80(vld1q_u8(in), vld1q_u8(rk)));
}

static inline __attribute__((always_inline)) void sync_aesenc3_blk(
    const uint8_t in[16],
    const uint8_t rk0[16],
    const uint8_t rk1[16],
    const uint8_t rk2[16],
    uint8_t out[16]) noexcept {
    uint8x16_t v = vld1q_u8(in);
    v = sync_aesenc_128_v80(v, vld1q_u8(rk0));
    v = sync_aesenc_128_v80(v, vld1q_u8(rk1));
    v = sync_aesenc_128_v80(v, vld1q_u8(rk2));
    vst1q_u8(out, v);
}

#elif defined(OCELOT_SYNC_ISA_SSSE3_PURE) || defined(OCELOT_SYNC_ISA_SSSE3_PCLMUL)

static inline __attribute__((always_inline)) __m128i sync_ssse3_c16(
    uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3,
    uint8_t b4, uint8_t b5, uint8_t b6, uint8_t b7,
    uint8_t b8, uint8_t b9, uint8_t ba, uint8_t bb,
    uint8_t bc, uint8_t bd, uint8_t be, uint8_t bf) noexcept {
    return _mm_setr_epi8(
        static_cast<char>(b0), static_cast<char>(b1), static_cast<char>(b2), static_cast<char>(b3),
        static_cast<char>(b4), static_cast<char>(b5), static_cast<char>(b6), static_cast<char>(b7),
        static_cast<char>(b8), static_cast<char>(b9), static_cast<char>(ba), static_cast<char>(bb),
        static_cast<char>(bc), static_cast<char>(bd), static_cast<char>(be), static_cast<char>(bf));
}

static inline __attribute__((always_inline)) __m128i sync_ssse3_xtime(__m128i v) noexcept {
    const __m128i hi = _mm_cmpgt_epi8(_mm_setzero_si128(), v);
    return _mm_xor_si128(_mm_add_epi8(v, v), _mm_and_si128(hi, _mm_set1_epi8(0x1B)));
}

static inline __attribute__((always_inline)) __m128i sync_ssse3_gf16_mul_log(__m128i la, __m128i lb, __m128i tbl_exp) noexcept {
    __m128i s = _mm_add_epi8(la, lb);
    s = _mm_or_si128(s, _mm_cmpgt_epi8(s, _mm_set1_epi8(29)));
    s = _mm_sub_epi8(s, _mm_and_si128(_mm_cmpgt_epi8(s, _mm_set1_epi8(14)), _mm_set1_epi8(15)));
    return _mm_shuffle_epi8(tbl_exp, s);
}

/* Constant-time 16-lane in-register GF((2^4)^2) pshufb AESENC (`0` memory loads, `0` stack buffers!) */
#if defined(__clang__)
static inline __attribute__((always_inline)) __m128i sync_aesenc_128_ssse3(__m128i vs, __m128i vrk) noexcept {
#else
OCELOT_NOINLINE static __m128i sync_aesenc_128_ssse3(__m128i vs, __m128i vrk) noexcept {
#endif
    const __m128i m0f   = _mm_set1_epi8(0x0F);
    const __m128i sr    = _mm_shuffle_epi8(vs, sync_ssse3_c16(0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11));
    const __m128i sr_lo = _mm_and_si128(sr, m0f);
    const __m128i sr_hi = _mm_and_si128(_mm_srli_epi16(sr, 4), m0f);
    const __m128i c     = _mm_xor_si128(
        _mm_shuffle_epi8(sync_ssse3_c16(0x00, 0x01, 0x2C, 0x2D, 0x4D, 0x4C, 0x61, 0x60, 0x47, 0x46, 0x6B, 0x6A, 0x0A, 0x0B, 0x26, 0x27), sr_lo),
        _mm_shuffle_epi8(sync_ssse3_c16(0x00, 0x36, 0xDD, 0xEB, 0x3E, 0x08, 0xE3, 0xD5, 0xE7, 0xD1, 0x3A, 0x0C, 0xD9, 0xEF, 0x04, 0x32), sr_hi));
    const __m128i al  = _mm_and_si128(c, m0f);
    const __m128i ah  = _mm_and_si128(_mm_srli_epi16(c, 4), m0f);
    const __m128i apb = _mm_xor_si128(al, ah);

    const __m128i t_log = sync_ssse3_c16(0x40, 0x00, 0x01, 0x04, 0x02, 0x08, 0x05, 0x0A, 0x03, 0x0E, 0x09, 0x07, 0x06, 0x0D, 0x0B, 0x0C);
    const __m128i t_exp = sync_ssse3_c16(0x01, 0x02, 0x04, 0x08, 0x03, 0x06, 0x0C, 0x0B, 0x05, 0x0A, 0x07, 0x0E, 0x0F, 0x0D, 0x09, 0x00);
    const __m128i lal   = _mm_shuffle_epi8(t_log, al);
    const __m128i lah   = _mm_shuffle_epi8(t_log, ah);
    const __m128i lap   = _mm_shuffle_epi8(t_log, apb);

    const __m128i sqlam = _mm_shuffle_epi8(sync_ssse3_c16(0x00, 0x09, 0x02, 0x0B, 0x08, 0x01, 0x0A, 0x03, 0x06, 0x0F, 0x04, 0x0D, 0x0E, 0x07, 0x0C, 0x05), ah);
    const __m128i d     = _mm_xor_si128(sqlam, sync_ssse3_gf16_mul_log(lal, lap, t_exp));
    const __m128i ldinv = _mm_shuffle_epi8(sync_ssse3_c16(0x40, 0x00, 0x0E, 0x0B, 0x0D, 0x07, 0x0A, 0x05, 0x0C, 0x01, 0x06, 0x08, 0x09, 0x02, 0x04, 0x03), d);

    const __m128i rl = sync_ssse3_gf16_mul_log(lap, ldinv, t_exp);
    const __m128i rh = sync_ssse3_gf16_mul_log(lah, ldinv, t_exp);
    const __m128i t  = _mm_xor_si128(
        _mm_set1_epi8(0x63),
        _mm_xor_si128(
            _mm_shuffle_epi8(sync_ssse3_c16(0x00, 0x1F, 0xB2, 0xAD, 0xAB, 0xB4, 0x19, 0x06, 0x36, 0x29, 0x84, 0x9B, 0x9D, 0x82, 0x2F, 0x30), rl),
            _mm_shuffle_epi8(sync_ssse3_c16(0x00, 0x4B, 0xA3, 0xE8, 0xFE, 0xB5, 0x5D, 0x16, 0xD4, 0x9F, 0x77, 0x3C, 0x2A, 0x61, 0x89, 0xC2), rh)));

    const __m128i r1 = _mm_shuffle_epi8(t, sync_ssse3_c16(1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12));
    const __m128i r2 = _mm_shuffle_epi8(t, sync_ssse3_c16(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13));
    const __m128i r3 = _mm_shuffle_epi8(t, sync_ssse3_c16(3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14));
    const __m128i mc = _mm_xor_si128(sync_ssse3_xtime(_mm_xor_si128(t, r1)), _mm_xor_si128(r1, _mm_xor_si128(r2, r3)));
    return _mm_xor_si128(mc, vrk);
}

static inline __attribute__((always_inline)) void sync_aesenc_blk(const uint8_t in[16], const uint8_t rk[16], uint8_t out[16]) noexcept {
    const __m128i vs  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in));
    const __m128i vrk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out), sync_aesenc_128_ssse3(vs, vrk));
}

static inline __attribute__((always_inline)) void sync_aesenc3_blk(
    const uint8_t in[16],
    const uint8_t rk0[16],
    const uint8_t rk1[16],
    const uint8_t rk2[16],
    uint8_t out[16]) noexcept {
    __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in));
    v = sync_aesenc_128_ssse3(v, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk0)));
    v = sync_aesenc_128_ssse3(v, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk1)));
    v = sync_aesenc_128_ssse3(v, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk2)));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out), v);
}

#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)

static inline v128_t sync_wasm_xtime(v128_t x) noexcept {
    const v128_t hi = wasm_i8x16_shr(x, 7);
    return wasm_v128_xor(wasm_i8x16_add(x, x), wasm_v128_and(hi, wasm_i8x16_splat(0x1B)));
}

static inline v128_t sync_wasm_gf16_mul_log(v128_t la, v128_t lb, v128_t tbl_exp) noexcept {
    v128_t s = wasm_i8x16_add(la, lb);
    const v128_t wrap = wasm_v128_and(wasm_u8x16_gt(s, wasm_i8x16_splat(14)), wasm_u8x16_lt(s, wasm_i8x16_splat(30)));
    s = wasm_i8x16_sub(s, wasm_v128_and(wrap, wasm_i8x16_splat(15)));
    return wasm_i8x16_swizzle(tbl_exp, s);
}

/* Constant-time 16-lane in-register GF((2^4)^2) i8x16.swizzle AESENC (`0` memory loads, `0` stack buffers!) */
static inline v128_t sync_aesenc_128_wasm(v128_t vs, v128_t vrk) noexcept {
    const v128_t m0f   = wasm_i8x16_splat(0x0F);
    const v128_t sr    = wasm_i8x16_shuffle(vs, vs, 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11);
    const v128_t sr_lo = wasm_v128_and(sr, m0f);
    const v128_t sr_hi = wasm_u8x16_shr(sr, 4);
    const v128_t c     = wasm_v128_xor(
        wasm_i8x16_swizzle(wasm_u8x16_const(0x00, 0x01, 0x2C, 0x2D, 0x4D, 0x4C, 0x61, 0x60, 0x47, 0x46, 0x6B, 0x6A, 0x0A, 0x0B, 0x26, 0x27), sr_lo),
        wasm_i8x16_swizzle(wasm_u8x16_const(0x00, 0x36, 0xDD, 0xEB, 0x3E, 0x08, 0xE3, 0xD5, 0xE7, 0xD1, 0x3A, 0x0C, 0xD9, 0xEF, 0x04, 0x32), sr_hi));
    const v128_t al  = wasm_v128_and(c, m0f);
    const v128_t ah  = wasm_u8x16_shr(c, 4);
    const v128_t apb = wasm_v128_xor(al, ah);

    const v128_t t_log = wasm_u8x16_const(0x40, 0x00, 0x01, 0x04, 0x02, 0x08, 0x05, 0x0A, 0x03, 0x0E, 0x09, 0x07, 0x06, 0x0D, 0x0B, 0x0C);
    const v128_t t_exp = wasm_u8x16_const(0x01, 0x02, 0x04, 0x08, 0x03, 0x06, 0x0C, 0x0B, 0x05, 0x0A, 0x07, 0x0E, 0x0F, 0x0D, 0x09, 0x00);
    const v128_t lal   = wasm_i8x16_swizzle(t_log, al);
    const v128_t lah   = wasm_i8x16_swizzle(t_log, ah);
    const v128_t lap   = wasm_i8x16_swizzle(t_log, apb);

    const v128_t sqlam = wasm_i8x16_swizzle(wasm_u8x16_const(0x00, 0x09, 0x02, 0x0B, 0x08, 0x01, 0x0A, 0x03, 0x06, 0x0F, 0x04, 0x0D, 0x0E, 0x07, 0x0C, 0x05), ah);
    const v128_t d     = wasm_v128_xor(sqlam, sync_wasm_gf16_mul_log(lal, lap, t_exp));
    const v128_t ldinv = wasm_i8x16_swizzle(wasm_u8x16_const(0x40, 0x00, 0x0E, 0x0B, 0x0D, 0x07, 0x0A, 0x05, 0x0C, 0x01, 0x06, 0x08, 0x09, 0x02, 0x04, 0x03), d);

    const v128_t rl = sync_wasm_gf16_mul_log(lap, ldinv, t_exp);
    const v128_t rh = sync_wasm_gf16_mul_log(lah, ldinv, t_exp);
    const v128_t t  = wasm_v128_xor(
        wasm_i8x16_splat(0x63),
        wasm_v128_xor(
            wasm_i8x16_swizzle(wasm_u8x16_const(0x00, 0x1F, 0xB2, 0xAD, 0xAB, 0xB4, 0x19, 0x06, 0x36, 0x29, 0x84, 0x9B, 0x9D, 0x82, 0x2F, 0x30), rl),
            wasm_i8x16_swizzle(wasm_u8x16_const(0x00, 0x4B, 0xA3, 0xE8, 0xFE, 0xB5, 0x5D, 0x16, 0xD4, 0x9F, 0x77, 0x3C, 0x2A, 0x61, 0x89, 0xC2), rh)));

    const v128_t r1 = wasm_i8x16_shuffle(t, t, 1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12);
    const v128_t r2 = wasm_i8x16_shuffle(t, t, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
    const v128_t r3 = wasm_i8x16_shuffle(t, t, 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);
    const v128_t mc = wasm_v128_xor(sync_wasm_xtime(wasm_v128_xor(t, r1)), wasm_v128_xor(r1, wasm_v128_xor(r2, r3)));
    return wasm_v128_xor(mc, vrk);
}

static inline __attribute__((always_inline)) void sync_aesenc_blk(const uint8_t in[16], const uint8_t rk[16], uint8_t out[16]) noexcept {
    wasm_v128_store(out, sync_aesenc_128_wasm(wasm_v128_load(in), wasm_v128_load(rk)));
}

static inline __attribute__((always_inline)) void sync_aesenc3_blk(
    const uint8_t in[16],
    const uint8_t rk0[16],
    const uint8_t rk1[16],
    const uint8_t rk2[16],
    uint8_t out[16]) noexcept {
    v128_t v = wasm_v128_load(in);
    v = sync_aesenc_128_wasm(v, wasm_v128_load(rk0));
    v = sync_aesenc_128_wasm(v, wasm_v128_load(rk1));
    v = sync_aesenc_128_wasm(v, wasm_v128_load(rk2));
    wasm_v128_store(out, v);
}


#else /* OCELOT_SYNC_ISA_SCALAR */

/* Pure GPR Scalar 4-KB T-table AESENC (`0` SIMD registers, `100%` bit-exact to hardware AESENC!) */
static inline __attribute__((always_inline)) void sync_aesenc_blk(const uint8_t in[16], const uint8_t rk[16], uint8_t out[16]) noexcept {
    const OcelotSyncRodataTables& tbl = g_sync_tbl;
    const uint32_t c0 = tbl.aes_te0[in[0]]  ^ tbl.aes_te1[in[5]]  ^ tbl.aes_te2[in[10]] ^ tbl.aes_te3[in[15]] ^ sync_rd_le32(rk + 0);
    const uint32_t c1 = tbl.aes_te0[in[4]]  ^ tbl.aes_te1[in[9]]  ^ tbl.aes_te2[in[14]] ^ tbl.aes_te3[in[3]]  ^ sync_rd_le32(rk + 4);
    const uint32_t c2 = tbl.aes_te0[in[8]]  ^ tbl.aes_te1[in[13]] ^ tbl.aes_te2[in[2]]  ^ tbl.aes_te3[in[7]]  ^ sync_rd_le32(rk + 8);
    const uint32_t c3 = tbl.aes_te0[in[12]] ^ tbl.aes_te1[in[1]]  ^ tbl.aes_te2[in[6]]  ^ tbl.aes_te3[in[11]] ^ sync_rd_le32(rk + 12);
    sync_wr_le32(out + 0,  c0);
    sync_wr_le32(out + 4,  c1);
    sync_wr_le32(out + 8,  c2);
    sync_wr_le32(out + 12, c3);
}

static inline __attribute__((always_inline)) void sync_aesenc3_blk(
    const uint8_t in[16],
    const uint8_t rk0[16],
    const uint8_t rk1[16],
    const uint8_t rk2[16],
    uint8_t out[16]) noexcept {
    uint8_t t0[16], t1[16];
    sync_aesenc_blk(in, rk0, t0);
    sync_aesenc_blk(t0, rk1, t1);
    sync_aesenc_blk(t1, rk2, out);
}

#endif


/* ==========================================================================
 * Single-Key Canonical Feistel Whiten / Unwhiten & DualVtc128 (8B, 16B, 32B)
 * Pure in-register 128-bit vector pipelines on all SIMD ISAs (`0` stack XMM/Q loads or stores!)
 * ========================================================================== */

#if !defined(OCELOT_SYNC_ISA_SCALAR)

#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512) || \
    defined(OCELOT_SYNC_ISA_AVX2_GFNI) || defined(OCELOT_SYNC_ISA_AVX2)
using sync_v128_t = __m128i;
static inline __attribute__((always_inline)) sync_v128_t sync_v128_ld(const uint8_t* p) noexcept { return _mm_loadu_si128(reinterpret_cast<const __m128i*>(p)); }
static inline __attribute__((always_inline)) void sync_v128_st(uint8_t* p, sync_v128_t v) noexcept { _mm_storeu_si128(reinterpret_cast<__m128i*>(p), v); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_u32(uint32_t x) noexcept { return _mm_cvtsi32_si128(static_cast<int>(x)); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_u64(uint64_t x) noexcept { return _mm_cvtsi64_si128(static_cast<long long>(x)); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_u64x2(uint64_t lo, uint64_t hi) noexcept { return _mm_set_epi64x(static_cast<long long>(hi), static_cast<long long>(lo)); }
static inline __attribute__((always_inline)) uint32_t sync_v128_lo32(sync_v128_t v) noexcept { return static_cast<uint32_t>(_mm_cvtsi128_si32(v)); }
static inline __attribute__((always_inline)) uint64_t sync_v128_lo64(sync_v128_t v) noexcept { return static_cast<uint64_t>(_mm_cvtsi128_si64(v)); }
static inline __attribute__((always_inline)) uint64_t sync_v128_hi64(sync_v128_t v) noexcept { return static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(v, 8))); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_xor(sync_v128_t a, sync_v128_t b) noexcept { return _mm_xor_si128(a, b); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_aes(sync_v128_t s, sync_v128_t rk) noexcept { return sync_aesenc_128(s, rk); }
#elif defined(OCELOT_SYNC_ISA_SSSE3_PURE) || defined(OCELOT_SYNC_ISA_SSSE3_PCLMUL)
using sync_v128_t = __m128i;
static inline __attribute__((always_inline)) sync_v128_t sync_v128_ld(const uint8_t* p) noexcept { return _mm_loadu_si128(reinterpret_cast<const __m128i*>(p)); }
static inline __attribute__((always_inline)) void sync_v128_st(uint8_t* p, sync_v128_t v) noexcept { _mm_storeu_si128(reinterpret_cast<__m128i*>(p), v); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_u32(uint32_t x) noexcept { return _mm_cvtsi32_si128(static_cast<int>(x)); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_u64(uint64_t x) noexcept { return _mm_cvtsi64_si128(static_cast<long long>(x)); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_u64x2(uint64_t lo, uint64_t hi) noexcept { return _mm_set_epi64x(static_cast<long long>(hi), static_cast<long long>(lo)); }
static inline __attribute__((always_inline)) uint32_t sync_v128_lo32(sync_v128_t v) noexcept { return static_cast<uint32_t>(_mm_cvtsi128_si32(v)); }
static inline __attribute__((always_inline)) uint64_t sync_v128_lo64(sync_v128_t v) noexcept { return static_cast<uint64_t>(_mm_cvtsi128_si64(v)); }
static inline __attribute__((always_inline)) uint64_t sync_v128_hi64(sync_v128_t v) noexcept { return static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(v, 8))); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_xor(sync_v128_t a, sync_v128_t b) noexcept { return _mm_xor_si128(a, b); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_aes(sync_v128_t s, sync_v128_t rk) noexcept { return sync_aesenc_128_ssse3(s, rk); }
#elif defined(OCELOT_SYNC_ISA_NEON_PMULL)
using sync_v128_t = uint8x16_t;
static inline __attribute__((always_inline)) sync_v128_t sync_v128_ld(const uint8_t* p) noexcept { return vld1q_u8(p); }
static inline __attribute__((always_inline)) void sync_v128_st(uint8_t* p, sync_v128_t v) noexcept { vst1q_u8(p, v); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_u32(uint32_t x) noexcept { return vreinterpretq_u8_u32(vsetq_lane_u32(x, vdupq_n_u32(0u), 0)); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_u64(uint64_t x) noexcept { return vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(x), vcreate_u64(0ULL))); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_u64x2(uint64_t lo, uint64_t hi) noexcept { return vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(lo), vcreate_u64(hi))); }
static inline __attribute__((always_inline)) uint32_t sync_v128_lo32(sync_v128_t v) noexcept { return vgetq_lane_u32(vreinterpretq_u32_u8(v), 0); }
static inline __attribute__((always_inline)) uint64_t sync_v128_lo64(sync_v128_t v) noexcept { return vgetq_lane_u64(vreinterpretq_u64_u8(v), 0); }
static inline __attribute__((always_inline)) uint64_t sync_v128_hi64(sync_v128_t v) noexcept { return vgetq_lane_u64(vreinterpretq_u64_u8(v), 1); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_xor(sync_v128_t a, sync_v128_t b) noexcept { return veorq_u8(a, b); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_aes(sync_v128_t s, sync_v128_t rk) noexcept { return sync_aesenc_128(s, rk); }
#elif defined(OCELOT_SYNC_ISA_NEON_V80)
using sync_v128_t = uint8x16_t;
static inline __attribute__((always_inline)) sync_v128_t sync_v128_ld(const uint8_t* p) noexcept { return vld1q_u8(p); }
static inline __attribute__((always_inline)) void sync_v128_st(uint8_t* p, sync_v128_t v) noexcept { vst1q_u8(p, v); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_u32(uint32_t x) noexcept { return vreinterpretq_u8_u32(vsetq_lane_u32(x, vdupq_n_u32(0u), 0)); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_u64(uint64_t x) noexcept { return vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(x), vcreate_u64(0ULL))); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_u64x2(uint64_t lo, uint64_t hi) noexcept { return vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(lo), vcreate_u64(hi))); }
static inline __attribute__((always_inline)) uint32_t sync_v128_lo32(sync_v128_t v) noexcept { return vgetq_lane_u32(vreinterpretq_u32_u8(v), 0); }
static inline __attribute__((always_inline)) uint64_t sync_v128_lo64(sync_v128_t v) noexcept { return vgetq_lane_u64(vreinterpretq_u64_u8(v), 0); }
static inline __attribute__((always_inline)) uint64_t sync_v128_hi64(sync_v128_t v) noexcept { return vgetq_lane_u64(vreinterpretq_u64_u8(v), 1); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_xor(sync_v128_t a, sync_v128_t b) noexcept { return veorq_u8(a, b); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_aes(sync_v128_t s, sync_v128_t rk) noexcept { return sync_aesenc_128_v80(s, rk); }
#else /* OCELOT_SYNC_ISA_WASM_SIMD128 */
using sync_v128_t = v128_t;
static inline __attribute__((always_inline)) sync_v128_t sync_v128_ld(const uint8_t* p) noexcept { return wasm_v128_load(p); }
static inline __attribute__((always_inline)) void sync_v128_st(uint8_t* p, sync_v128_t v) noexcept { wasm_v128_store(p, v); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_u32(uint32_t x) noexcept { return wasm_u32x4_make(x, 0u, 0u, 0u); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_u64(uint64_t x) noexcept { return wasm_u64x2_make(x, 0ULL); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_u64x2(uint64_t lo, uint64_t hi) noexcept { return wasm_u64x2_make(lo, hi); }
static inline __attribute__((always_inline)) uint32_t sync_v128_lo32(sync_v128_t v) noexcept { return wasm_u32x4_extract_lane(v, 0); }
static inline __attribute__((always_inline)) uint64_t sync_v128_lo64(sync_v128_t v) noexcept { return wasm_u64x2_extract_lane(v, 0); }
static inline __attribute__((always_inline)) uint64_t sync_v128_hi64(sync_v128_t v) noexcept { return wasm_u64x2_extract_lane(v, 1); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_xor(sync_v128_t a, sync_v128_t b) noexcept { return wasm_v128_xor(a, b); }
static inline __attribute__((always_inline)) sync_v128_t sync_v128_aes(sync_v128_t s, sync_v128_t rk) noexcept { return sync_aesenc_128_wasm(s, rk); }
#endif

#if defined(OCELOT_SYNC_ISA_AVX512) || defined(OCELOT_SYNC_ISA_AVX2_GFNI) || \
    defined(OCELOT_SYNC_ISA_AVX2)   || defined(OCELOT_SYNC_ISA_NEON_PMULL)
#define OCELOT_SYNC_HAS_HW_AES_V128 1

#if defined(OCELOT_SYNC_ISA_NEON_PMULL)
static inline __attribute__((always_inline)) sync_v128_t sync_v128_aes3(
    sync_v128_t s, sync_v128_t rk0, sync_v128_t rk1, sync_v128_t rk2) noexcept {
    return sync_aesenc3_128(s, rk0, rk1, rk2);
}
#if defined(OCELOT_SYNC_ISA_NEON_SHA3)
static inline __attribute__((always_inline)) sync_v128_t sync_v128_aes2_xor(
    sync_v128_t s, sync_v128_t rk0, sync_v128_t rk1, sync_v128_t x) noexcept {
    return sync_aesenc2_xor_128(s, rk0, rk1, x);
}
#else
static inline __attribute__((always_inline)) sync_v128_t sync_v128_aes2_xor(
    sync_v128_t s, sync_v128_t rk0, sync_v128_t rk1, sync_v128_t x) noexcept {
    return sync_v128_xor(x, sync_aesenc2_128(s, rk0, rk1));
}
#endif
#else
static inline __attribute__((always_inline)) sync_v128_t sync_v128_aes3(
    sync_v128_t s, sync_v128_t rk0, sync_v128_t rk1, sync_v128_t rk2) noexcept {
    return sync_v128_aes(sync_v128_aes(sync_v128_aes(s, rk0), rk1), rk2);
}
static inline __attribute__((always_inline)) sync_v128_t sync_v128_aes2_xor(
    sync_v128_t s, sync_v128_t rk0, sync_v128_t rk1, sync_v128_t x) noexcept {
    return sync_v128_xor(x, sync_v128_aes(sync_v128_aes(s, rk0), rk1));
}
#endif

#endif

#if defined(OCELOT_SYNC_HAS_HW_AES_V128) || defined(OCELOT_SYNC_ISA_NEON_V80)
#define OCELOT_SYNC_HAS_BATCH4 1

#if defined(OCELOT_SYNC_ISA_NEON_V80)
template<unsigned Rounds>
static inline __attribute__((always_inline)) void sync_rounds4(
    sync_v128_t& a, sync_v128_t& b, sync_v128_t& c, sync_v128_t& d, const uint8_t (*keys)[16]) noexcept {
    const uint8x16x4_t v = sync_v80_rounds4({{a, b, c, d}}, keys, Rounds);
    a = v.val[0]; b = v.val[1]; c = v.val[2]; d = v.val[3];
}
#endif

static inline __attribute__((always_inline)) void sync_store_dc11_from_v128(sync_v128_t vd, uint8_t* out_dc11) noexcept {
    const uint64_t lo = sync_v128_lo64(vd);
    const uint64_t hi = sync_v128_hi64(vd);
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned r = 0u; r < 8u; ++r) {
        const uint8_t b = static_cast<uint8_t>((lo >> (r * 8u)) & 0xFFULL);
        out_dc11[r] = (b == 0u) ? static_cast<uint8_t>(r + 1u) : b;
    }
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned r = 8u; r < kSyncP2DenseRows; ++r) {
        const uint8_t b = static_cast<uint8_t>((hi >> ((r - 8u) * 8u)) & 0xFFULL);
        out_dc11[r] = (b == 0u) ? static_cast<uint8_t>(r + 1u) : b;
    }
}

OCELOT_NOINLINE static void sync_v128_locator_x4(
    const uint64_t* u4, const OcelotSyncPrpCtx* prp, uint64_t* out_coords, uint8_t* out_dc44) noexcept
{
    uint64_t m0 = u4[0] & kSyncGf48Mask;
    uint64_t m1 = u4[1] & kSyncGf48Mask;
    uint64_t m2 = u4[2] & kSyncGf48Mask;
    uint64_t m3 = u4[3] & kSyncGf48Mask;
    if (out_coords) {
        sync_v128_t s0 = sync_v128_u64(m0);
        sync_v128_t s1 = sync_v128_u64(m1);
        sync_v128_t s2 = sync_v128_u64(m2);
        sync_v128_t s3 = sync_v128_u64(m3);
#if defined(OCELOT_SYNC_ISA_NEON_V80)
        sync_rounds4<3>(s0, s1, s2, s3, prp->coords);
#else
        for (unsigned r = 0u; r < 3u; ++r) {
            const sync_v128_t rk = sync_v128_ld(prp->coords[r]);
            s0 = sync_v128_aes(s0, rk);
            s1 = sync_v128_aes(s1, rk);
            s2 = sync_v128_aes(s2, rk);
            s3 = sync_v128_aes(s3, rk);
        }
#endif
        out_coords[0] = sync_v128_lo64(s0);
        out_coords[1] = sync_v128_lo64(s1);
        out_coords[2] = sync_v128_lo64(s2);
        out_coords[3] = sync_v128_lo64(s3);
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(m0), "+r"(m1), "+r"(m2), "+r"(m3) :: "memory");
#endif
    }
    if (out_dc44) {
        sync_v128_t d0 = sync_v128_u64(m0);
        sync_v128_t d1 = sync_v128_u64(m1);
        sync_v128_t d2 = sync_v128_u64(m2);
        sync_v128_t d3 = sync_v128_u64(m3);
#if defined(OCELOT_SYNC_ISA_NEON_V80)
        sync_rounds4<3>(d0, d1, d2, d3, prp->dense);
#else
        for (unsigned r = 0u; r < 3u; ++r) {
            const sync_v128_t rk = sync_v128_ld(prp->dense[r]);
            d0 = sync_v128_aes(d0, rk);
            d1 = sync_v128_aes(d1, rk);
            d2 = sync_v128_aes(d2, rk);
            d3 = sync_v128_aes(d3, rk);
        }
#endif
        sync_store_dc11_from_v128(d0, out_dc44 +  0u);
        sync_store_dc11_from_v128(d1, out_dc44 + 11u);
        sync_store_dc11_from_v128(d2, out_dc44 + 22u);
        sync_store_dc11_from_v128(d3, out_dc44 + 33u);
    }
}

OCELOT_NOINLINE static SyncU128Pair sync_v128_whiten_vtc_key8_x4(
    const uint8_t* raw4, const OcelotSyncPrpCtx* prp, uint64_t* out_w4) noexcept
{
    uint64_t sum_h0 = 0ULL, sum_h1 = 0ULL;
    const uint64_t k0 = sync_rd_le64(raw4 +  0u);
    const uint64_t k1 = sync_rd_le64(raw4 +  8u);
    const uint64_t k2 = sync_rd_le64(raw4 + 16u);
    const uint64_t k3 = sync_rd_le64(raw4 + 24u);

    {
        sync_v128_t v0 = sync_v128_u64(k0);
        sync_v128_t v1 = sync_v128_u64(k1);
        sync_v128_t v2 = sync_v128_u64(k2);
        sync_v128_t v3 = sync_v128_u64(k3);
#if defined(OCELOT_SYNC_ISA_NEON_V80)
        sync_rounds4<3>(v0, v1, v2, v3, prp->vtc);
#else
        for (unsigned r = 0u; r < 3u; ++r) {
            const sync_v128_t vk = sync_v128_ld(prp->vtc[r]);
            v0 = sync_v128_aes(v0, vk);
            v1 = sync_v128_aes(v1, vk);
            v2 = sync_v128_aes(v2, vk);
            v3 = sync_v128_aes(v3, vk);
        }
#endif
        sum_h0 = (sync_v128_lo64(v0) | 1ULL) + (sync_v128_lo64(v1) | 1ULL) +
                 (sync_v128_lo64(v2) | 1ULL) + (sync_v128_lo64(v3) | 1ULL);
        sum_h1 = (sync_v128_hi64(v0) | 1ULL) + (sync_v128_hi64(v1) | 1ULL) +
                 (sync_v128_hi64(v2) | 1ULL) + (sync_v128_hi64(v3) | 1ULL);
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(sum_h0), "+r"(sum_h1) :: "memory");
#endif
    }

    uint32_t L0 = static_cast<uint32_t>(k0), R0 = static_cast<uint32_t>(k0 >> 32u);
    uint32_t L1 = static_cast<uint32_t>(k1), R1 = static_cast<uint32_t>(k1 >> 32u);
    uint32_t L2 = static_cast<uint32_t>(k2), R2 = static_cast<uint32_t>(k2 >> 32u);
    uint32_t L3 = static_cast<uint32_t>(k3), R3 = static_cast<uint32_t>(k3 >> 32u);
    for (unsigned r = 0u; r < 4u; ++r) {
#if defined(OCELOT_SYNC_ISA_NEON_V80)
        // Keep both Feistel halves in GPRs across the bitsliced rounds.
        __asm__("" : "+r"(L0), "+r"(L1), "+r"(L2), "+r"(L3),
                    "+r"(R0), "+r"(R1), "+r"(R2), "+r"(R3));
        sync_v128_t s0 = sync_v128_u32(R0);
        sync_v128_t s1 = sync_v128_u32(R1);
        sync_v128_t s2 = sync_v128_u32(R2);
        sync_v128_t s3 = sync_v128_u32(R3);
        sync_rounds4<2>(s0, s1, s2, s3, prp->feistel + 2 * r);
#else
        const sync_v128_t fk0 = sync_v128_ld(prp->feistel[2u * r]);
        const sync_v128_t fk1 = sync_v128_ld(prp->feistel[2u * r + 1u]);
        sync_v128_t s0 = sync_v128_aes(sync_v128_u32(R0), fk0);
        sync_v128_t s1 = sync_v128_aes(sync_v128_u32(R1), fk0);
        sync_v128_t s2 = sync_v128_aes(sync_v128_u32(R2), fk0);
        sync_v128_t s3 = sync_v128_aes(sync_v128_u32(R3), fk0);
        s0 = sync_v128_aes(s0, fk1);
        s1 = sync_v128_aes(s1, fk1);
        s2 = sync_v128_aes(s2, fk1);
        s3 = sync_v128_aes(s3, fk1);
#endif
        const uint32_t nR0 = L0 ^ sync_v128_lo32(s0); L0 = R0; R0 = nR0;
        const uint32_t nR1 = L1 ^ sync_v128_lo32(s1); L1 = R1; R1 = nR1;
        const uint32_t nR2 = L2 ^ sync_v128_lo32(s2); L2 = R2; R2 = nR2;
        const uint32_t nR3 = L3 ^ sync_v128_lo32(s3); L3 = R3; R3 = nR3;
    }
    out_w4[0] = static_cast<uint64_t>(L0) | (static_cast<uint64_t>(R0) << 32u);
    out_w4[1] = static_cast<uint64_t>(L1) | (static_cast<uint64_t>(R1) << 32u);
    out_w4[2] = static_cast<uint64_t>(L2) | (static_cast<uint64_t>(R2) << 32u);
    out_w4[3] = static_cast<uint64_t>(L3) | (static_cast<uint64_t>(R3) << 32u);
    return SyncU128Pair{sum_h0, sum_h1};
}

OCELOT_NOINLINE static void sync_v128_unwhiten_vtc_key8_x4(
    const uint8_t* wk4, const OcelotSyncPrpCtx* prp, uint8_t* out_raw4, uint64_t* out_h0, uint64_t* out_h1) noexcept
{
    const uint64_t w0 = sync_rd_le64(wk4 +  0u);
    const uint64_t w1 = sync_rd_le64(wk4 +  8u);
    const uint64_t w2 = sync_rd_le64(wk4 + 16u);
    const uint64_t w3 = sync_rd_le64(wk4 + 24u);
    uint32_t L0 = static_cast<uint32_t>(w0), R0 = static_cast<uint32_t>(w0 >> 32u);
    uint32_t L1 = static_cast<uint32_t>(w1), R1 = static_cast<uint32_t>(w1 >> 32u);
    uint32_t L2 = static_cast<uint32_t>(w2), R2 = static_cast<uint32_t>(w2 >> 32u);
    uint32_t L3 = static_cast<uint32_t>(w3), R3 = static_cast<uint32_t>(w3 >> 32u);
    for (int r = 3; r >= 0; --r) {
#if defined(OCELOT_SYNC_ISA_NEON_V80)
        // Keep both Feistel halves in GPRs across the bitsliced rounds.
        __asm__("" : "+r"(L0), "+r"(L1), "+r"(L2), "+r"(L3),
                    "+r"(R0), "+r"(R1), "+r"(R2), "+r"(R3));
        sync_v128_t s0 = sync_v128_u32(L0);
        sync_v128_t s1 = sync_v128_u32(L1);
        sync_v128_t s2 = sync_v128_u32(L2);
        sync_v128_t s3 = sync_v128_u32(L3);
        sync_rounds4<2>(s0, s1, s2, s3, prp->feistel + 2 * r);
#else
        const sync_v128_t fk0 = sync_v128_ld(prp->feistel[2 * r]);
        const sync_v128_t fk1 = sync_v128_ld(prp->feistel[2 * r + 1]);
        sync_v128_t s0 = sync_v128_aes(sync_v128_u32(L0), fk0);
        sync_v128_t s1 = sync_v128_aes(sync_v128_u32(L1), fk0);
        sync_v128_t s2 = sync_v128_aes(sync_v128_u32(L2), fk0);
        sync_v128_t s3 = sync_v128_aes(sync_v128_u32(L3), fk0);
        s0 = sync_v128_aes(s0, fk1);
        s1 = sync_v128_aes(s1, fk1);
        s2 = sync_v128_aes(s2, fk1);
        s3 = sync_v128_aes(s3, fk1);
#endif
        const uint32_t pL0 = R0 ^ sync_v128_lo32(s0); R0 = L0; L0 = pL0;
        const uint32_t pL1 = R1 ^ sync_v128_lo32(s1); R1 = L1; L1 = pL1;
        const uint32_t pL2 = R2 ^ sync_v128_lo32(s2); R2 = L2; L2 = pL2;
        const uint32_t pL3 = R3 ^ sync_v128_lo32(s3); R3 = L3; L3 = pL3;
    }
    const uint64_t k0 = static_cast<uint64_t>(L0) | (static_cast<uint64_t>(R0) << 32u);
    const uint64_t k1 = static_cast<uint64_t>(L1) | (static_cast<uint64_t>(R1) << 32u);
    const uint64_t k2 = static_cast<uint64_t>(L2) | (static_cast<uint64_t>(R2) << 32u);
    const uint64_t k3 = static_cast<uint64_t>(L3) | (static_cast<uint64_t>(R3) << 32u);
    sync_wr_le64(out_raw4 +  0u, k0);
    sync_wr_le64(out_raw4 +  8u, k1);
    sync_wr_le64(out_raw4 + 16u, k2);
    sync_wr_le64(out_raw4 + 24u, k3);

    sync_v128_t v0 = sync_v128_u64(k0);
    sync_v128_t v1 = sync_v128_u64(k1);
    sync_v128_t v2 = sync_v128_u64(k2);
    sync_v128_t v3 = sync_v128_u64(k3);
#if defined(OCELOT_SYNC_ISA_NEON_V80)
    sync_rounds4<3>(v0, v1, v2, v3, prp->vtc);
#else
    for (unsigned r = 0u; r < 3u; ++r) {
        const sync_v128_t vk = sync_v128_ld(prp->vtc[r]);
        v0 = sync_v128_aes(v0, vk);
        v1 = sync_v128_aes(v1, vk);
        v2 = sync_v128_aes(v2, vk);
        v3 = sync_v128_aes(v3, vk);
    }
#endif
    out_h0[0] = sync_v128_lo64(v0) | 1ULL; out_h1[0] = sync_v128_hi64(v0) | 1ULL;
    out_h0[1] = sync_v128_lo64(v1) | 1ULL; out_h1[1] = sync_v128_hi64(v1) | 1ULL;
    out_h0[2] = sync_v128_lo64(v2) | 1ULL; out_h1[2] = sync_v128_hi64(v2) | 1ULL;
    out_h0[3] = sync_v128_lo64(v3) | 1ULL; out_h1[3] = sync_v128_hi64(v3) | 1ULL;
}

OCELOT_NOINLINE static SyncU128Pair sync_v128_whiten_vtc_key16_x4(
    const uint8_t* raw4, const OcelotSyncPrpCtx* prp, uint8_t* out_wbuf32x4) noexcept
{
    uint64_t sum_h0 = 0ULL, sum_h1 = 0ULL;
    {
        sync_v128_t v0 = sync_v128_ld(raw4 +  0u);
        sync_v128_t v1 = sync_v128_ld(raw4 + 16u);
        sync_v128_t v2 = sync_v128_ld(raw4 + 32u);
        sync_v128_t v3 = sync_v128_ld(raw4 + 48u);
#if defined(OCELOT_SYNC_ISA_NEON_V80)
        sync_rounds4<3>(v0, v1, v2, v3, prp->vtc);
#else
        for (unsigned r = 0u; r < 3u; ++r) {
            const sync_v128_t vk = sync_v128_ld(prp->vtc[r]);
            v0 = sync_v128_aes(v0, vk);
            v1 = sync_v128_aes(v1, vk);
            v2 = sync_v128_aes(v2, vk);
            v3 = sync_v128_aes(v3, vk);
        }
#endif
        sum_h0 = (sync_v128_lo64(v0) | 1ULL) + (sync_v128_lo64(v1) | 1ULL) +
                 (sync_v128_lo64(v2) | 1ULL) + (sync_v128_lo64(v3) | 1ULL);
        sum_h1 = (sync_v128_hi64(v0) | 1ULL) + (sync_v128_hi64(v1) | 1ULL) +
                 (sync_v128_hi64(v2) | 1ULL) + (sync_v128_hi64(v3) | 1ULL);
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(sum_h0), "+r"(sum_h1) :: "memory");
#endif
    }

    uint64_t L0 = sync_rd_le64(raw4 +  0u), R0 = sync_rd_le64(raw4 +  8u);
    uint64_t L1 = sync_rd_le64(raw4 + 16u), R1 = sync_rd_le64(raw4 + 24u);
    uint64_t L2 = sync_rd_le64(raw4 + 32u), R2 = sync_rd_le64(raw4 + 40u);
    uint64_t L3 = sync_rd_le64(raw4 + 48u), R3 = sync_rd_le64(raw4 + 56u);
    for (unsigned r = 0u; r < 4u; ++r) {
#if defined(OCELOT_SYNC_ISA_NEON_V80)
        sync_v128_t s0 = sync_v128_u64(R0);
        sync_v128_t s1 = sync_v128_u64(R1);
        sync_v128_t s2 = sync_v128_u64(R2);
        sync_v128_t s3 = sync_v128_u64(R3);
        sync_rounds4<2>(s0, s1, s2, s3, prp->feistel + 2 * r);
#else
        const sync_v128_t fk0 = sync_v128_ld(prp->feistel[2u * r]);
        const sync_v128_t fk1 = sync_v128_ld(prp->feistel[2u * r + 1u]);
        sync_v128_t s0 = sync_v128_aes(sync_v128_u64(R0), fk0);
        sync_v128_t s1 = sync_v128_aes(sync_v128_u64(R1), fk0);
        sync_v128_t s2 = sync_v128_aes(sync_v128_u64(R2), fk0);
        sync_v128_t s3 = sync_v128_aes(sync_v128_u64(R3), fk0);
        s0 = sync_v128_aes(s0, fk1);
        s1 = sync_v128_aes(s1, fk1);
        s2 = sync_v128_aes(s2, fk1);
        s3 = sync_v128_aes(s3, fk1);
#endif
        const uint64_t nR0 = L0 ^ sync_v128_lo64(s0); L0 = R0; R0 = nR0;
        const uint64_t nR1 = L1 ^ sync_v128_lo64(s1); L1 = R1; R1 = nR1;
        const uint64_t nR2 = L2 ^ sync_v128_lo64(s2); L2 = R2; R2 = nR2;
        const uint64_t nR3 = L3 ^ sync_v128_lo64(s3); L3 = R3; R3 = nR3;
    }
    sync_wr_le64(out_wbuf32x4 +  0u, L0); sync_wr_le64(out_wbuf32x4 +   8u, R0);
    sync_wr_le64(out_wbuf32x4 + 32u, L1); sync_wr_le64(out_wbuf32x4 +  40u, R1);
    sync_wr_le64(out_wbuf32x4 + 64u, L2); sync_wr_le64(out_wbuf32x4 +  72u, R2);
    sync_wr_le64(out_wbuf32x4 + 96u, L3); sync_wr_le64(out_wbuf32x4 + 104u, R3);
    return SyncU128Pair{sum_h0, sum_h1};
}

OCELOT_NOINLINE static void sync_v128_unwhiten_vtc_key16_x4(
    const uint8_t* w4_16, const OcelotSyncPrpCtx* prp, uint8_t* out_raw4, uint64_t* out_h0, uint64_t* out_h1) noexcept
{
    uint64_t L0 = sync_rd_le64(w4_16 +  0u), R0 = sync_rd_le64(w4_16 +  8u);
    uint64_t L1 = sync_rd_le64(w4_16 + 16u), R1 = sync_rd_le64(w4_16 + 24u);
    uint64_t L2 = sync_rd_le64(w4_16 + 32u), R2 = sync_rd_le64(w4_16 + 40u);
    uint64_t L3 = sync_rd_le64(w4_16 + 48u), R3 = sync_rd_le64(w4_16 + 56u);
    for (int r = 3; r >= 0; --r) {
#if defined(OCELOT_SYNC_ISA_NEON_V80)
        sync_v128_t s0 = sync_v128_u64(L0);
        sync_v128_t s1 = sync_v128_u64(L1);
        sync_v128_t s2 = sync_v128_u64(L2);
        sync_v128_t s3 = sync_v128_u64(L3);
        sync_rounds4<2>(s0, s1, s2, s3, prp->feistel + 2 * r);
#else
        const sync_v128_t fk0 = sync_v128_ld(prp->feistel[2 * r]);
        const sync_v128_t fk1 = sync_v128_ld(prp->feistel[2 * r + 1]);
        sync_v128_t s0 = sync_v128_aes(sync_v128_u64(L0), fk0);
        sync_v128_t s1 = sync_v128_aes(sync_v128_u64(L1), fk0);
        sync_v128_t s2 = sync_v128_aes(sync_v128_u64(L2), fk0);
        sync_v128_t s3 = sync_v128_aes(sync_v128_u64(L3), fk0);
        s0 = sync_v128_aes(s0, fk1);
        s1 = sync_v128_aes(s1, fk1);
        s2 = sync_v128_aes(s2, fk1);
        s3 = sync_v128_aes(s3, fk1);
#endif
        const uint64_t pL0 = R0 ^ sync_v128_lo64(s0); R0 = L0; L0 = pL0;
        const uint64_t pL1 = R1 ^ sync_v128_lo64(s1); R1 = L1; L1 = pL1;
        const uint64_t pL2 = R2 ^ sync_v128_lo64(s2); R2 = L2; L2 = pL2;
        const uint64_t pL3 = R3 ^ sync_v128_lo64(s3); R3 = L3; L3 = pL3;
    }
    sync_wr_le64(out_raw4 +  0u, L0); sync_wr_le64(out_raw4 +  8u, R0);
    sync_wr_le64(out_raw4 + 16u, L1); sync_wr_le64(out_raw4 + 24u, R1);
    sync_wr_le64(out_raw4 + 32u, L2); sync_wr_le64(out_raw4 + 40u, R2);
    sync_wr_le64(out_raw4 + 48u, L3); sync_wr_le64(out_raw4 + 56u, R3);

    sync_v128_t v0 = sync_v128_ld(out_raw4 +  0u);
    sync_v128_t v1 = sync_v128_ld(out_raw4 + 16u);
    sync_v128_t v2 = sync_v128_ld(out_raw4 + 32u);
    sync_v128_t v3 = sync_v128_ld(out_raw4 + 48u);
#if defined(OCELOT_SYNC_ISA_NEON_V80)
    sync_rounds4<3>(v0, v1, v2, v3, prp->vtc);
#else
    for (unsigned r = 0u; r < 3u; ++r) {
        const sync_v128_t vk = sync_v128_ld(prp->vtc[r]);
        v0 = sync_v128_aes(v0, vk);
        v1 = sync_v128_aes(v1, vk);
        v2 = sync_v128_aes(v2, vk);
        v3 = sync_v128_aes(v3, vk);
    }
#endif
    out_h0[0] = sync_v128_lo64(v0) | 1ULL; out_h1[0] = sync_v128_hi64(v0) | 1ULL;
    out_h0[1] = sync_v128_lo64(v1) | 1ULL; out_h1[1] = sync_v128_hi64(v1) | 1ULL;
    out_h0[2] = sync_v128_lo64(v2) | 1ULL; out_h1[2] = sync_v128_hi64(v2) | 1ULL;
    out_h0[3] = sync_v128_lo64(v3) | 1ULL; out_h1[3] = sync_v128_hi64(v3) | 1ULL;
}

#if defined(OCELOT_SYNC_ISA_NEON_V80)
/* For 32-byte keys the first AESENC adds the opposite half as a
 * per-block key. Defer that XOR and batch both halves of two keys. */
OCELOT_NOINLINE static SyncU128Pair sync_v80_vtc32_x2(
    const uint8_t* raw, const OcelotSyncPrpCtx* prp, uint64_t* h0, uint64_t* h1) noexcept {
    alignas(16) static constexpr uint8_t zero[1][16] = {};
    const uint8x16_t k0 = vld1q_u8(prp->vtc[0]), k2 = vld1q_u8(prp->vtc[2]);
    uint8x16_t a = veorq_u8(vld1q_u8(raw), k0), b = veorq_u8(vld1q_u8(raw + 16), k2);
    uint8x16_t c = veorq_u8(vld1q_u8(raw + 32), k0), d = veorq_u8(vld1q_u8(raw + 48), k2);
    sync_rounds4<1>(a, b, c, d, zero);
    a = veorq_u8(a, vld1q_u8(raw + 16)); b = veorq_u8(b, vld1q_u8(raw));
    c = veorq_u8(c, vld1q_u8(raw + 48)); d = veorq_u8(d, vld1q_u8(raw + 32));
    sync_rounds4<1>(a, b, c, d, zero);
    const uint8x16_t k1 = vld1q_u8(prp->vtc[1]), k3 = vld1q_u8(prp->vtc[3]);
    a = veorq_u8(a, k1); b = veorq_u8(b, k3);
    c = veorq_u8(c, k1); d = veorq_u8(d, k3);
    // The final two AESENCs use the odd lanes as round keys.
    uint64_t b0 = sync_v128_lo64(b), b1 = sync_v128_hi64(b);
    uint64_t b2 = sync_v128_lo64(d), b3 = sync_v128_hi64(d);
    __asm__("" : "+r"(b0), "+r"(b1), "+r"(b2), "+r"(b3));
    sync_rounds4<1>(a, b, c, d, zero);
    const uint64_t x0 = (sync_v128_lo64(a) ^ b0) | 1ULL;
    const uint64_t y0 = (sync_v128_hi64(a) ^ b1) | 1ULL;
    const uint64_t x1 = (sync_v128_lo64(c) ^ b2) | 1ULL;
    const uint64_t y1 = (sync_v128_hi64(c) ^ b3) | 1ULL;
    if (h0) { h0[0] = x0; h0[1] = x1; h1[0] = y0; h1[1] = y1; }
    return {x0 + x1, y0 + y1};
}

/* Alternate the two halves in the caller's tile. An even number of
 * Feistel rounds puts the halves back in their original positions. */
OCELOT_NOINLINE static void sync_v80_feistel32_x4(
    uint8_t* tile, const OcelotSyncPrpCtx* prp, bool inverse) noexcept {
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned step = 0; step < 4; ++step) {
        const unsigned r = inverse ? 3 - step : step;
        uint8_t* src = tile + 16 * (1 - (r & 1));
        uint8_t* dst = tile + 16 * (r & 1);
        uint8x16_t a = vld1q_u8(src), b = vld1q_u8(src + 32);
        uint8x16_t c = vld1q_u8(src + 64), d = vld1q_u8(src + 96);
        sync_rounds4<2>(a, b, c, d, prp->feistel + 2 * r);
        vst1q_u8(dst, veorq_u8(vld1q_u8(dst), a));
        vst1q_u8(dst + 32, veorq_u8(vld1q_u8(dst + 32), b));
        vst1q_u8(dst + 64, veorq_u8(vld1q_u8(dst + 64), c));
        vst1q_u8(dst + 96, veorq_u8(vld1q_u8(dst + 96), d));
    }
}
#else
OCELOT_NOINLINE static SyncU128Pair sync_v128_whiten_vtc_key32_x2(
    const uint8_t* raw2, const OcelotSyncPrpCtx* prp, uint8_t* out_w2) noexcept
{
    uint64_t sum_h0 = 0ULL, sum_h1 = 0ULL;
    sync_v128_t L0 = sync_v128_ld(raw2 +  0u), R0 = sync_v128_ld(raw2 + 16u);
    sync_v128_t L1 = sync_v128_ld(raw2 + 32u), R1 = sync_v128_ld(raw2 + 48u);

    {
        const sync_v128_t vk0 = sync_v128_ld(prp->vtc[0]);
        const sync_v128_t vk1 = sync_v128_ld(prp->vtc[1]);
        const sync_v128_t vk2 = sync_v128_ld(prp->vtc[2]);
        const sync_v128_t vk3 = sync_v128_ld(prp->vtc[3]);
        sync_v128_t a0 = sync_v128_aes(sync_v128_xor(L0, vk0), R0);
        sync_v128_t b0 = sync_v128_aes(sync_v128_xor(R0, vk2), L0);
        sync_v128_t a1 = sync_v128_aes(sync_v128_xor(L1, vk0), R1);
        sync_v128_t b1 = sync_v128_aes(sync_v128_xor(R1, vk2), L1);
        a0 = sync_v128_aes(a0, vk1); b0 = sync_v128_aes(b0, vk3);
        a1 = sync_v128_aes(a1, vk1); b1 = sync_v128_aes(b1, vk3);
        const sync_v128_t v0 = sync_v128_aes(a0, b0);
        const sync_v128_t v1 = sync_v128_aes(a1, b1);
        sum_h0 = (sync_v128_lo64(v0) | 1ULL) + (sync_v128_lo64(v1) | 1ULL);
        sum_h1 = (sync_v128_hi64(v0) | 1ULL) + (sync_v128_hi64(v1) | 1ULL);
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(sum_h0), "+r"(sum_h1) :: "memory");
#endif
    }

    for (unsigned r = 0u; r < 4u; ++r) {
        const sync_v128_t fk0 = sync_v128_ld(prp->feistel[2u * r]);
        const sync_v128_t fk1 = sync_v128_ld(prp->feistel[2u * r + 1u]);
        const sync_v128_t nR0 = sync_v128_aes2_xor(R0, fk0, fk1, L0); L0 = R0; R0 = nR0;
        const sync_v128_t nR1 = sync_v128_aes2_xor(R1, fk0, fk1, L1); L1 = R1; R1 = nR1;
    }
    sync_wr_le64(out_w2 +  0u, sync_v128_lo64(L0)); sync_wr_le64(out_w2 +  8u, sync_v128_hi64(L0));
    sync_wr_le64(out_w2 + 16u, sync_v128_lo64(R0)); sync_wr_le64(out_w2 + 24u, sync_v128_hi64(R0));
    sync_wr_le64(out_w2 + 32u, sync_v128_lo64(L1)); sync_wr_le64(out_w2 + 40u, sync_v128_hi64(L1));
    sync_wr_le64(out_w2 + 48u, sync_v128_lo64(R1)); sync_wr_le64(out_w2 + 56u, sync_v128_hi64(R1));
    return SyncU128Pair{sum_h0, sum_h1};
}

OCELOT_NOINLINE static void sync_v128_unwhiten_vtc_key32_x2(
    const uint8_t* w2, const OcelotSyncPrpCtx* prp, uint8_t* out_raw2, uint64_t* out_h0, uint64_t* out_h1) noexcept
{
    sync_v128_t L0 = sync_v128_ld(w2 +  0u), R0 = sync_v128_ld(w2 + 16u);
    sync_v128_t L1 = sync_v128_ld(w2 + 32u), R1 = sync_v128_ld(w2 + 48u);
    for (int r = 3; r >= 0; --r) {
        const sync_v128_t fk0 = sync_v128_ld(prp->feistel[2 * r]);
        const sync_v128_t fk1 = sync_v128_ld(prp->feistel[2 * r + 1]);
        const sync_v128_t pL0 = sync_v128_aes2_xor(L0, fk0, fk1, R0); R0 = L0; L0 = pL0;
        const sync_v128_t pL1 = sync_v128_aes2_xor(L1, fk0, fk1, R1); R1 = L1; L1 = pL1;
    }
    sync_wr_le64(out_raw2 +  0u, sync_v128_lo64(L0)); sync_wr_le64(out_raw2 +  8u, sync_v128_hi64(L0));
    sync_wr_le64(out_raw2 + 16u, sync_v128_lo64(R0)); sync_wr_le64(out_raw2 + 24u, sync_v128_hi64(R0));
    sync_wr_le64(out_raw2 + 32u, sync_v128_lo64(L1)); sync_wr_le64(out_raw2 + 40u, sync_v128_hi64(L1));
    sync_wr_le64(out_raw2 + 48u, sync_v128_lo64(R1)); sync_wr_le64(out_raw2 + 56u, sync_v128_hi64(R1));

    const sync_v128_t vk0 = sync_v128_ld(prp->vtc[0]);
    const sync_v128_t vk1 = sync_v128_ld(prp->vtc[1]);
    const sync_v128_t vk2 = sync_v128_ld(prp->vtc[2]);
    const sync_v128_t vk3 = sync_v128_ld(prp->vtc[3]);
    sync_v128_t a0 = sync_v128_aes(sync_v128_xor(L0, vk0), R0);
    sync_v128_t b0 = sync_v128_aes(sync_v128_xor(R0, vk2), L0);
    sync_v128_t a1 = sync_v128_aes(sync_v128_xor(L1, vk0), R1);
    sync_v128_t b1 = sync_v128_aes(sync_v128_xor(R1, vk2), L1);
    a0 = sync_v128_aes(a0, vk1); b0 = sync_v128_aes(b0, vk3);
    a1 = sync_v128_aes(a1, vk1); b1 = sync_v128_aes(b1, vk3);
    const sync_v128_t v0 = sync_v128_aes(a0, b0);
    const sync_v128_t v1 = sync_v128_aes(a1, b1);
    out_h0[0] = sync_v128_lo64(v0) | 1ULL; out_h1[0] = sync_v128_hi64(v0) | 1ULL;
    out_h0[1] = sync_v128_lo64(v1) | 1ULL; out_h1[1] = sync_v128_hi64(v1) | 1ULL;
}

#endif /* OCELOT_SYNC_ISA_NEON_V80 */
#endif /* OCELOT_SYNC_HAS_BATCH4 */

static inline __attribute__((always_inline)) sync_v128_t sync_v128_aes3(sync_v128_t s, const uint8_t rk0[16], const uint8_t rk1[16], const uint8_t rk2[16]) noexcept {
    s = sync_v128_aes(s, sync_v128_ld(rk0));
    s = sync_v128_aes(s, sync_v128_ld(rk1));
    return sync_v128_aes(s, sync_v128_ld(rk2));
}

static inline __attribute__((always_inline)) uint64_t sync_whiten_key8_one(uint64_t raw_k, const OcelotSyncPrpCtx* prp) noexcept {
    uint32_t L = static_cast<uint32_t>(raw_k);
    uint32_t R = static_cast<uint32_t>(raw_k >> 32u);
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned r = 0u; r < 4u; ++r) {
        sync_v128_t v = sync_v128_aes(sync_v128_u32(R), sync_v128_ld(prp->feistel[2u * r]));
        v = sync_v128_aes(v, sync_v128_ld(prp->feistel[2u * r + 1u]));
        const uint32_t next_R = L ^ sync_v128_lo32(v);
        L = R;
        R = next_R;
    }
    return static_cast<uint64_t>(L) | (static_cast<uint64_t>(R) << 32u);
}

static inline __attribute__((always_inline)) uint64_t sync_unwhiten_key8_one(uint64_t wk, const OcelotSyncPrpCtx* prp) noexcept {
    uint32_t L = static_cast<uint32_t>(wk);
    uint32_t R = static_cast<uint32_t>(wk >> 32u);
    OCELOT_SYNC_NO_AUTOVEC
    for (int r = 3; r >= 0; --r) {
        sync_v128_t v = sync_v128_aes(sync_v128_u32(L), sync_v128_ld(prp->feistel[2 * r]));
        v = sync_v128_aes(v, sync_v128_ld(prp->feistel[2 * r + 1]));
        const uint32_t prev_L = R ^ sync_v128_lo32(v);
        R = L;
        L = prev_L;
    }
    return static_cast<uint64_t>(L) | (static_cast<uint64_t>(R) << 32u);
}

OCELOT_NOINLINE static void sync_whiten_wide_one(
    const uint8_t* raw, uint32_t key_bytes, const OcelotSyncPrpCtx* prp, uint8_t* out_w) noexcept {
    if (key_bytes == 16u) {
        uint64_t L = sync_rd_le64(raw);
        uint64_t R = sync_rd_le64(raw + 8u);
        OCELOT_SYNC_NO_AUTOVEC
        for (unsigned r = 0u; r < 4u; ++r) {
            sync_v128_t v = sync_v128_aes(sync_v128_u64(R), sync_v128_ld(prp->feistel[2u * r]));
            v = sync_v128_aes(v, sync_v128_ld(prp->feistel[2u * r + 1u]));
            const uint64_t next_R = L ^ sync_v128_lo64(v);
            L = R;
            R = next_R;
        }
        sync_wr_le64(out_w, L);
        sync_wr_le64(out_w + 8u, R);
    } else {
        uint64_t l0 = sync_rd_le64(raw + 0u),  l1 = sync_rd_le64(raw + 8u);
        uint64_t r0 = sync_rd_le64(raw + 16u), r1 = sync_rd_le64(raw + 24u);
        OCELOT_SYNC_NO_AUTOVEC
        for (unsigned r = 0u; r < 4u; ++r) {
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+r"(l0), "+r"(l1), "+r"(r0), "+r"(r1));
#endif
            sync_v128_t v = sync_v128_aes(sync_v128_u64x2(r0, r1), sync_v128_ld(prp->feistel[2u * r]));
            v = sync_v128_aes(v, sync_v128_ld(prp->feistel[2u * r + 1u]));
            const uint64_t nr0 = l0 ^ sync_v128_lo64(v);
            const uint64_t nr1 = l1 ^ sync_v128_hi64(v);
            l0 = r0; l1 = r1;
            r0 = nr0; r1 = nr1;
        }
        sync_wr_le64(out_w + 0u,  l0); sync_wr_le64(out_w + 8u,  l1);
        sync_wr_le64(out_w + 16u, r0); sync_wr_le64(out_w + 24u, r1);
    }
}

OCELOT_NOINLINE static void sync_unwhiten_wide_one(
    const uint8_t* w, uint32_t key_bytes, const OcelotSyncPrpCtx* prp, uint8_t* out_raw) noexcept {
    if (key_bytes == 16u) {
        uint64_t L = sync_rd_le64(w);
        uint64_t R = sync_rd_le64(w + 8u);
        OCELOT_SYNC_NO_AUTOVEC
        for (int r = 3; r >= 0; --r) {
            sync_v128_t v = sync_v128_aes(sync_v128_u64(L), sync_v128_ld(prp->feistel[2 * r]));
            v = sync_v128_aes(v, sync_v128_ld(prp->feistel[2 * r + 1]));
            const uint64_t prev_L = R ^ sync_v128_lo64(v);
            R = L;
            L = prev_L;
        }
        sync_wr_le64(out_raw, L);
        sync_wr_le64(out_raw + 8u, R);
    } else {
        uint64_t l0 = sync_rd_le64(w + 0u),  l1 = sync_rd_le64(w + 8u);
        uint64_t r0 = sync_rd_le64(w + 16u), r1 = sync_rd_le64(w + 24u);
        OCELOT_SYNC_NO_AUTOVEC
        for (int r = 3; r >= 0; --r) {
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+r"(l0), "+r"(l1), "+r"(r0), "+r"(r1));
#endif
            sync_v128_t v = sync_v128_aes(sync_v128_u64x2(l0, l1), sync_v128_ld(prp->feistel[2 * r]));
            v = sync_v128_aes(v, sync_v128_ld(prp->feistel[2 * r + 1]));
            const uint64_t pl0 = r0 ^ sync_v128_lo64(v);
            const uint64_t pl1 = r1 ^ sync_v128_hi64(v);
            r0 = l0; r1 = l1;
            l0 = pl0; l1 = pl1;
        }
        sync_wr_le64(out_raw + 0u,  l0); sync_wr_le64(out_raw + 8u,  l1);
        sync_wr_le64(out_raw + 16u, r0); sync_wr_le64(out_raw + 24u, r1);
    }
}

OCELOT_NOINLINE static SyncU128Pair sync_vtc128_one(
    const uint8_t* raw, uint32_t key_bytes, const OcelotSyncPrpCtx* prp) noexcept {
    sync_v128_t v;
    if (key_bytes == 8u) {
        v = sync_v128_aes3(sync_v128_u64(sync_rd_le64(raw)), prp->vtc[0], prp->vtc[1], prp->vtc[2]);
    } else if (key_bytes == 16u) {
        v = sync_v128_aes3(sync_v128_ld(raw), prp->vtc[0], prp->vtc[1], prp->vtc[2]);
    } else {
        uint64_t a0, a1;
        {
            const sync_v128_t a_in = sync_v128_xor(sync_v128_ld(raw), sync_v128_ld(prp->vtc[0]));
            const sync_v128_t a_t  = sync_v128_aes(a_in, sync_v128_ld(raw + 16u));
            const sync_v128_t a    = sync_v128_aes(a_t, sync_v128_ld(prp->vtc[1]));
            a0 = sync_v128_lo64(a);
            a1 = sync_v128_hi64(a);
        }
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(a0), "+r"(a1));
#endif
        const sync_v128_t b_in = sync_v128_xor(sync_v128_ld(raw + 16u), sync_v128_ld(prp->vtc[2]));
        const sync_v128_t b_t  = sync_v128_aes(b_in, sync_v128_ld(raw));
        const sync_v128_t b    = sync_v128_aes(b_t, sync_v128_ld(prp->vtc[3]));
        v = sync_v128_aes(sync_v128_u64x2(a0, a1), b);
    }
    return {sync_v128_lo64(v) | 1ULL, sync_v128_hi64(v) | 1ULL};
}

static inline __attribute__((always_inline)) void sync_locator_hashes_one(
    uint64_t u48, const OcelotSyncPrpCtx* prp, uint64_t* out_coord, uint8_t* out_dc11) noexcept {
    uint64_t um = u48 & kSyncGf48Mask;
    if (out_coord) {
        *out_coord = sync_v128_lo64(sync_v128_aes3(sync_v128_u64(um), prp->coords[0], prp->coords[1], prp->coords[2]));
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : "+r"(um));
#endif
    if (out_dc11) {
        const sync_v128_t vd = sync_v128_aes3(sync_v128_u64(um), prp->dense[0], prp->dense[1], prp->dense[2]);
        const uint64_t lo = sync_v128_lo64(vd);
        const uint64_t hi = sync_v128_hi64(vd);
        OCELOT_SYNC_NO_AUTOVEC
        for (unsigned r = 0u; r < 8u; ++r) {
            const uint8_t b = static_cast<uint8_t>((lo >> (r * 8u)) & 0xFFULL);
            out_dc11[r] = (b == 0u) ? static_cast<uint8_t>(r + 1u) : b;
        }
        OCELOT_SYNC_NO_AUTOVEC
        for (unsigned r = 8u; r < kSyncP2DenseRows; ++r) {
            const uint8_t b = static_cast<uint8_t>((hi >> ((r - 8u) * 8u)) & 0xFFULL);
            out_dc11[r] = (b == 0u) ? static_cast<uint8_t>(r + 1u) : b;
        }
    }
}

#else /* OCELOT_SYNC_ISA_SCALAR */

static inline uint64_t sync_whiten_key8_one(uint64_t raw_k, const OcelotSyncPrpCtx* prp) noexcept {
    uint32_t L = static_cast<uint32_t>(raw_k);
    uint32_t R = static_cast<uint32_t>(raw_k >> 32u);
    uint8_t blk[16] = {0};
    uint8_t tmp[16];
    for (unsigned r = 0u; r < 4u; ++r) {
        memset(blk, 0, 16u);
        sync_wr_le32(blk, R);
        sync_aesenc_blk(blk, prp->feistel[2u * r], tmp);
        sync_aesenc_blk(tmp, prp->feistel[2u * r + 1u], tmp);
        const uint32_t next_R = L ^ sync_rd_le32(tmp);
        L = R;
        R = next_R;
    }
    return static_cast<uint64_t>(L) | (static_cast<uint64_t>(R) << 32u);
}

static inline uint64_t sync_unwhiten_key8_one(uint64_t wk, const OcelotSyncPrpCtx* prp) noexcept {
    uint32_t L = static_cast<uint32_t>(wk);
    uint32_t R = static_cast<uint32_t>(wk >> 32u);
    uint8_t blk[16] = {0};
    uint8_t tmp[16];
    for (int r = 3; r >= 0; --r) {
        memset(blk, 0, 16u);
        sync_wr_le32(blk, L);
        sync_aesenc_blk(blk, prp->feistel[2 * r], tmp);
        sync_aesenc_blk(tmp, prp->feistel[2 * r + 1], tmp);
        const uint32_t prev_L = R ^ sync_rd_le32(tmp);
        R = L;
        L = prev_L;
    }
    return static_cast<uint64_t>(L) | (static_cast<uint64_t>(R) << 32u);
}

OCELOT_NOINLINE static void sync_whiten_wide_one(
    const uint8_t* raw, uint32_t key_bytes, const OcelotSyncPrpCtx* prp, uint8_t* out_w) noexcept {
    const uint32_t half = key_bytes >> 1u; /* 8 or 16 */
    uint8_t L[16] = {0};
    uint8_t R[16] = {0};
    uint8_t tmp[16];
    memcpy(L, raw, half);
    memcpy(R, raw + half, half);
    for (unsigned r = 0u; r < 4u; ++r) {
        memset(R + half, 0, 16u - half);
        sync_aesenc_blk(R,   prp->feistel[2u * r],      tmp);
        sync_aesenc_blk(tmp, prp->feistel[2u * r + 1u], tmp);
        uint8_t next_R[16] = {0};
        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t i = 0u; i < half; ++i) next_R[i] = static_cast<uint8_t>(L[i] ^ tmp[i]);
        memcpy(L, R, half);
        memcpy(R, next_R, half);
    }
    memcpy(out_w, L, half);
    memcpy(out_w + half, R, half);
}

OCELOT_NOINLINE static void sync_unwhiten_wide_one(
    const uint8_t* w, uint32_t key_bytes, const OcelotSyncPrpCtx* prp, uint8_t* out_raw) noexcept {
    const uint32_t half = key_bytes >> 1u; /* 8 or 16 */
    uint8_t L[16] = {0};
    uint8_t R[16] = {0};
    uint8_t tmp[16];
    memcpy(L, w, half);
    memcpy(R, w + half, half);
    for (int r = 3; r >= 0; --r) {
        memset(L + half, 0, 16u - half);
        sync_aesenc_blk(L,   prp->feistel[2 * r],     tmp);
        sync_aesenc_blk(tmp, prp->feistel[2 * r + 1], tmp);
        uint8_t prev_L[16] = {0};
        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t i = 0u; i < half; ++i) prev_L[i] = static_cast<uint8_t>(R[i] ^ tmp[i]);
        memcpy(R, L, half);
        memcpy(L, prev_L, half);
    }
    memcpy(out_raw, L, half);
    memcpy(out_raw + half, R, half);
}

OCELOT_NOINLINE static SyncU128Pair sync_vtc128_one(
    const uint8_t* raw, uint32_t key_bytes, const OcelotSyncPrpCtx* prp) noexcept {
    uint8_t v[16];
    if (key_bytes <= 16u) {
        uint8_t blk[16] = {0};
        memcpy(blk, raw, key_bytes);
        sync_aesenc3_blk(blk, prp->vtc[0], prp->vtc[1], prp->vtc[2], v);
    } else {
        uint8_t a_in[16], b_in[16], a[16], b[16], t[16];
        OCELOT_SYNC_NO_AUTOVEC
        for (unsigned i = 0u; i < 16u; ++i) {
            a_in[i] = static_cast<uint8_t>(raw[i] ^ prp->vtc[0][i]);
            b_in[i] = static_cast<uint8_t>(raw[16u + i] ^ prp->vtc[2][i]);
        }
        sync_aesenc_blk(a_in, raw + 16u, t);
        sync_aesenc_blk(t, prp->vtc[1], a);
        sync_aesenc_blk(b_in, raw, t);
        sync_aesenc_blk(t, prp->vtc[3], b);
        sync_aesenc_blk(a, b, v);
    }
    return {sync_rd_le64(v + 0u) | 1ULL, sync_rd_le64(v + 8u) | 1ULL};
}

static inline __attribute__((always_inline)) void sync_locator_hashes_one(
    uint64_t u48, const OcelotSyncPrpCtx* prp, uint64_t* out_coord, uint8_t* out_dc11) noexcept {
    uint8_t ublk[16] = {0};
    sync_wr_le48(ublk, u48 & kSyncGf48Mask);
    uint8_t out[16];
    if (out_coord) {
        sync_aesenc3_blk(ublk, prp->coords[0], prp->coords[1], prp->coords[2], out);
        *out_coord = sync_rd_le64(out);
    }
    if (out_dc11) {
        sync_aesenc3_blk(ublk, prp->dense[0], prp->dense[1], prp->dense[2], out);
        OCELOT_SYNC_NO_AUTOVEC
        for (unsigned r = 0u; r < kSyncP2DenseRows; ++r) {
            out_dc11[r] = (out[r] == 0u) ? static_cast<uint8_t>(r + 1u) : out[r];
        }
    }
}

#endif /* !OCELOT_SYNC_ISA_SCALAR */

/* ==========================================================================
 * Wide VAES Fastpaths (`AVX512_GFNI_VAES` 4-block/8-key & `AVX2_GFNI` 2-block/4-key)
 * Strictly <= 16 live vector registers (`0` ZMM / YMM stack spills!)
 * ========================================================================== */

#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES)

static inline uint64_t sync_zmm_hsum_u64(__m512i v) noexcept {
    const __m256i a = _mm256_add_epi64(_mm512_castsi512_si256(v), _mm512_extracti64x4_epi64(v, 1));
    const __m128i b = _mm_add_epi64(_mm256_castsi256_si128(a), _mm256_extracti128_si256(a, 1));
    return static_cast<uint64_t>(_mm_cvtsi128_si64(b)) + static_cast<uint64_t>(_mm_extract_epi64(b, 1));
}

static inline void sync_xmm_store11(uint8_t* dst, __m128i v) noexcept {
    const uint64_t lo64 = static_cast<uint64_t>(_mm_cvtsi128_si64(v));
    const uint32_t hi32 = static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_srli_si128(v, 8)));
    const uint16_t hi16 = static_cast<uint16_t>(hi32);
    memcpy(dst, &lo64, 8u);
    memcpy(dst + 8u, &hi16, 2u);
    dst[10] = static_cast<uint8_t>(hi32 >> 16u);
}

OCELOT_NOINLINE static void sync_vaes512_vtc_key8_x8(
    const void* raw8, const OcelotSyncPrpCtx* prp, uint64_t* out_h0, uint64_t* out_h1) noexcept {
    const __m512i vzero  = _mm512_setzero_si512();
    const __m512i kOne   = _mm512_set1_epi64(1LL);
    const __m512i idx_lo = _mm512_setr_epi64(0, 8, 1, 8, 2, 8, 3, 8);
    const __m512i idx_hi = _mm512_setr_epi64(4, 8, 5, 8, 6, 8, 7, 8);
    const __m512i idx_ev = _mm512_setr_epi64(0, 2, 4, 6, 8, 10, 12, 14);
    const __m512i idx_od = _mm512_setr_epi64(1, 3, 5, 7, 9, 11, 13, 15);
    const __m512i vk  = _mm512_loadu_si512(raw8);
    const __m512i rk0 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[0])));
    const __m512i rk1 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[1])));
    const __m512i rk2 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[2])));
    __m512i v0 = _mm512_permutex2var_epi64(vk, idx_lo, vzero);
    __m512i v1 = _mm512_permutex2var_epi64(vk, idx_hi, vzero);
    v0 = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_aesenc_epi128(v0, rk0), rk1), rk2);
    v1 = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_aesenc_epi128(v1, rk0), rk1), rk2);
    _mm512_storeu_si512(out_h0, _mm512_or_si512(_mm512_permutex2var_epi64(v0, idx_ev, v1), kOne));
    _mm512_storeu_si512(out_h1, _mm512_or_si512(_mm512_permutex2var_epi64(v0, idx_od, v1), kOne));
}

OCELOT_NOINLINE static void sync_vaes512_whiten_key8_x8(
    const void* raw8, const OcelotSyncPrpCtx* prp, uint64_t* out_w8) noexcept {
    const __m512i vzero  = _mm512_setzero_si512();
    const __m512i kMaskL = _mm512_set1_epi64(0x00000000FFFFFFFFLL);
    const __m512i idx_lo = _mm512_setr_epi64(0, 8, 1, 8, 2, 8, 3, 8);
    const __m512i idx_hi = _mm512_setr_epi64(4, 8, 5, 8, 6, 8, 7, 8);
    const __m512i idx_ev = _mm512_setr_epi64(0, 2, 4, 6, 8, 10, 12, 14);

    const __m512i vk = _mm512_loadu_si512(raw8);
    __m512i vL = _mm512_and_si512(vk, kMaskL);
    __m512i vR = _mm512_srli_epi64(vk, 32);

    for (unsigned r = 0u; r < 4u; ++r) {
        const __m512i rk0 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->feistel[2u * r])));
        const __m512i rk1 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->feistel[2u * r + 1u])));
        __m512i b0 = _mm512_permutex2var_epi64(vR, idx_lo, vzero);
        __m512i b1 = _mm512_permutex2var_epi64(vR, idx_hi, vzero);
        b0 = _mm512_aesenc_epi128(_mm512_aesenc_epi128(b0, rk0), rk1);
        b1 = _mm512_aesenc_epi128(_mm512_aesenc_epi128(b1, rk0), rk1);
        const __m512i vf = _mm512_and_si512(_mm512_permutex2var_epi64(b0, idx_ev, b1), kMaskL);
        const __m512i nR = _mm512_xor_si512(vL, vf);
        vL = vR;
        vR = nR;
    }
    _mm512_storeu_si512(out_w8, _mm512_or_si512(vL, _mm512_slli_epi64(vR, 32)));
}

OCELOT_NOINLINE static void sync_vaes512_unwhiten_key8_x8(
    const uint64_t* wk8, const OcelotSyncPrpCtx* prp, uint64_t* out_raw8) noexcept {
    const __m512i vzero  = _mm512_setzero_si512();
    const __m512i kMaskL = _mm512_set1_epi64(0x00000000FFFFFFFFLL);
    const __m512i idx_lo = _mm512_setr_epi64(0, 8, 1, 8, 2, 8, 3, 8);
    const __m512i idx_hi = _mm512_setr_epi64(4, 8, 5, 8, 6, 8, 7, 8);
    const __m512i idx_ev = _mm512_setr_epi64(0, 2, 4, 6, 8, 10, 12, 14);

    const __m512i vk = _mm512_loadu_si512(wk8);
    __m512i vL = _mm512_and_si512(vk, kMaskL);
    __m512i vR = _mm512_srli_epi64(vk, 32);

    for (int r = 3; r >= 0; --r) {
        const __m512i rk0 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->feistel[2 * r])));
        const __m512i rk1 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->feistel[2 * r + 1])));
        __m512i b0 = _mm512_permutex2var_epi64(vL, idx_lo, vzero);
        __m512i b1 = _mm512_permutex2var_epi64(vL, idx_hi, vzero);
        b0 = _mm512_aesenc_epi128(_mm512_aesenc_epi128(b0, rk0), rk1);
        b1 = _mm512_aesenc_epi128(_mm512_aesenc_epi128(b1, rk0), rk1);
        const __m512i vf = _mm512_and_si512(_mm512_permutex2var_epi64(b0, idx_ev, b1), kMaskL);
        const __m512i pL = _mm512_xor_si512(vR, vf);
        vR = vL;
        vL = pL;
    }
    _mm512_storeu_si512(out_raw8, _mm512_or_si512(vL, _mm512_slli_epi64(vR, 32)));
}

OCELOT_NOINLINE static void sync_vaes512_vtc_key8_x8_sum(
    const uint8_t* raw8, const OcelotSyncPrpCtx* prp, uint64_t& sum_h0, uint64_t& sum_h1) noexcept {
    const __m512i vzero  = _mm512_setzero_si512();
    const __m512i kOne   = _mm512_set1_epi64(1LL);
    const __m512i idx_lo = _mm512_setr_epi64(0, 8, 1, 8, 2, 8, 3, 8);
    const __m512i idx_hi = _mm512_setr_epi64(4, 8, 5, 8, 6, 8, 7, 8);
    const __m512i idx_ev = _mm512_setr_epi64(0, 2, 4, 6, 8, 10, 12, 14);
    const __m512i idx_od = _mm512_setr_epi64(1, 3, 5, 7, 9, 11, 13, 15);

    const __m512i vk  = _mm512_loadu_si512(raw8);
    const __m512i rk0 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[0])));
    const __m512i rk1 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[1])));
    const __m512i rk2 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[2])));

    __m512i v0 = _mm512_permutex2var_epi64(vk, idx_lo, vzero);
    __m512i v1 = _mm512_permutex2var_epi64(vk, idx_hi, vzero);
    v0 = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_aesenc_epi128(v0, rk0), rk1), rk2);
    v1 = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_aesenc_epi128(v1, rk0), rk1), rk2);
    sum_h0 = sync_zmm_hsum_u64(_mm512_or_si512(_mm512_permutex2var_epi64(v0, idx_ev, v1), kOne));
    sum_h1 = sync_zmm_hsum_u64(_mm512_or_si512(_mm512_permutex2var_epi64(v0, idx_od, v1), kOne));
}

OCELOT_NOINLINE static void sync_vaes512_locator_x8(
    const uint64_t* u8, const OcelotSyncPrpCtx* prp, uint64_t* out_coords, uint8_t* out_dc11) noexcept {
    const __m512i vzero  = _mm512_setzero_si512();
    const __m512i kM48   = _mm512_set1_epi64(static_cast<long long>(kSyncGf48Mask));
    const __m512i idx_lo = _mm512_setr_epi64(0, 8, 1, 8, 2, 8, 3, 8);
    const __m512i idx_hi = _mm512_setr_epi64(4, 8, 5, 8, 6, 8, 7, 8);
    const __m512i idx_ev = _mm512_setr_epi64(0, 2, 4, 6, 8, 10, 12, 14);

    const __m512i vu = _mm512_and_si512(_mm512_loadu_si512(u8), kM48);
    const __m512i b0 = _mm512_permutex2var_epi64(vu, idx_lo, vzero);
    const __m512i b1 = _mm512_permutex2var_epi64(vu, idx_hi, vzero);

    if (out_coords) {
        const __m512i ck0 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->coords[0])));
        const __m512i ck1 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->coords[1])));
        const __m512i ck2 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->coords[2])));
        const __m512i c0  = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_aesenc_epi128(b0, ck0), ck1), ck2);
        const __m512i c1  = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_aesenc_epi128(b1, ck0), ck1), ck2);
        _mm512_storeu_si512(out_coords, _mm512_permutex2var_epi64(c0, idx_ev, c1));
    }
    if (out_dc11) {
        const __m512i dk0 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->dense[0])));
        const __m512i dk1 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->dense[1])));
        const __m512i dk2 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->dense[2])));
        const __m512i kRep = _mm512_broadcast_i32x4(_mm_setr_epi8(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0, 0, 0, 0, 0));
        __m512i d0 = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_aesenc_epi128(b0, dk0), dk1), dk2);
        __m512i d1 = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_aesenc_epi128(b1, dk0), dk1), dk2);
        d0 = _mm512_mask_mov_epi8(d0, _mm512_cmpeq_epi8_mask(d0, vzero), kRep);
        d1 = _mm512_mask_mov_epi8(d1, _mm512_cmpeq_epi8_mask(d1, vzero), kRep);
        sync_xmm_store11(out_dc11 +  0u, _mm512_castsi512_si128(d0));
        sync_xmm_store11(out_dc11 + 11u, _mm512_extracti32x4_epi32(d0, 1));
        sync_xmm_store11(out_dc11 + 22u, _mm512_extracti32x4_epi32(d0, 2));
        sync_xmm_store11(out_dc11 + 33u, _mm512_extracti32x4_epi32(d0, 3));
        sync_xmm_store11(out_dc11 + 44u, _mm512_castsi512_si128(d1));
        sync_xmm_store11(out_dc11 + 55u, _mm512_extracti32x4_epi32(d1, 1));
        sync_xmm_store11(out_dc11 + 66u, _mm512_extracti32x4_epi32(d1, 2));
        sync_xmm_store11(out_dc11 + 77u, _mm512_extracti32x4_epi32(d1, 3));
    }
}

OCELOT_NOINLINE static void sync_vaes512_whiten_vtc_key32_x4_sum(
    const uint8_t* raw32, const OcelotSyncPrpCtx* prp, uint8_t* out_w32, uint64_t& sum_h0, uint64_t& sum_h1) noexcept {
    const __m512i idx_L  = _mm512_setr_epi64(0, 1,  4, 5,   8,  9, 12, 13);
    const __m512i idx_R  = _mm512_setr_epi64(2, 3,  6, 7,  10, 11, 14, 15);
    const __m512i idx_p0 = _mm512_setr_epi64(0, 1,  8, 9,   2,  3, 10, 11);
    const __m512i idx_p1 = _mm512_setr_epi64(4, 5, 12, 13,  6,  7, 14, 15);

    const __m512i c0 = _mm512_loadu_si512(raw32 + 0);
    const __m512i c1 = _mm512_loadu_si512(raw32 + 64);
    const __m512i m0 = _mm512_permutex2var_epi64(c0, idx_L, c1);
    const __m512i m1 = _mm512_permutex2var_epi64(c0, idx_R, c1);

    /* VTC128 for 4 x 32B keys */
    {
        const __m512i vk0 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[0])));
        const __m512i vk1 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[1])));
        const __m512i vk2 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[2])));
        const __m512i vk3 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[3])));
        const __m512i va  = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_xor_si512(m0, vk0), m1), vk1);
        const __m512i vb  = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_xor_si512(m1, vk2), m0), vk3);
        const __m512i vv  = _mm512_or_si512(_mm512_aesenc_epi128(va, vb), _mm512_set1_epi64(1LL));
        const __m256i vp = _mm256_add_epi64(_mm512_castsi512_si256(vv), _mm512_extracti64x4_epi64(vv, 1));
        const __m128i vs = _mm_add_epi64(_mm256_castsi256_si128(vp), _mm256_extracti128_si256(vp, 1));
        sum_h0 = static_cast<uint64_t>(_mm_cvtsi128_si64(vs));
        sum_h1 = static_cast<uint64_t>(_mm_extract_epi64(vs, 1));
    }

    /* 4-round Feistel whiten */
    __m512i L = m0, R = m1;
    for (unsigned r = 0u; r < 4u; ++r) {
        const __m512i fk0 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->feistel[2u * r])));
        const __m512i fk1 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->feistel[2u * r + 1u])));
        const __m512i f   = _mm512_aesenc_epi128(_mm512_aesenc_epi128(R, fk0), fk1);
        const __m512i nR  = _mm512_xor_si512(L, f);
        L = R;
        R = nR;
    }
    _mm512_storeu_si512(out_w32 +  0, _mm512_permutex2var_epi64(L, idx_p0, R));
    _mm512_storeu_si512(out_w32 + 64, _mm512_permutex2var_epi64(L, idx_p1, R));
}

OCELOT_NOINLINE static SyncU128Pair sync_vaes512_whiten_vtc_key16_x8_sum(
    const uint8_t* raw16, const OcelotSyncPrpCtx* prp, uint8_t* out_wbuf32x8) noexcept
{
    uint64_t sum_h0 = 0ULL, sum_h1 = 0ULL;
    const __m512i vzero  = _mm512_setzero_si512();
    const __m512i kOne   = _mm512_set1_epi64(1LL);
    const __m512i idx_ev = _mm512_setr_epi64(0, 2, 4, 6, 8, 10, 12, 14);
    const __m512i idx_od = _mm512_setr_epi64(1, 3, 5, 7, 9, 11, 13, 15);
    const __m512i idx_lo = _mm512_setr_epi64(0, 8, 1, 8, 2, 8, 3, 8);
    const __m512i idx_hi = _mm512_setr_epi64(4, 8, 5, 8, 6, 8, 7, 8);

    const __m512i c0 = _mm512_loadu_si512(raw16 +  0);
    const __m512i c1 = _mm512_loadu_si512(raw16 + 64);

    {
        const __m512i vk0 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[0])));
        const __m512i vk1 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[1])));
        const __m512i vk2 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[2])));
        const __m512i v0  = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_aesenc_epi128(c0, vk0), vk1), vk2);
        const __m512i v1  = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_aesenc_epi128(c1, vk0), vk1), vk2);
        sum_h0 = sync_zmm_hsum_u64(_mm512_or_si512(_mm512_permutex2var_epi64(v0, idx_ev, v1), kOne));
        sum_h1 = sync_zmm_hsum_u64(_mm512_or_si512(_mm512_permutex2var_epi64(v0, idx_od, v1), kOne));
    }

    __m512i vL = _mm512_permutex2var_epi64(c0, idx_ev, c1);
    __m512i vR = _mm512_permutex2var_epi64(c0, idx_od, c1);
    for (unsigned r = 0u; r < 4u; ++r) {
        const __m512i fk0 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->feistel[2u * r])));
        const __m512i fk1 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->feistel[2u * r + 1u])));
        __m512i b0 = _mm512_permutex2var_epi64(vR, idx_lo, vzero);
        __m512i b1 = _mm512_permutex2var_epi64(vR, idx_hi, vzero);
        b0 = _mm512_aesenc_epi128(_mm512_aesenc_epi128(b0, fk0), fk1);
        b1 = _mm512_aesenc_epi128(_mm512_aesenc_epi128(b1, fk0), fk1);
        const __m512i vf = _mm512_permutex2var_epi64(b0, idx_ev, b1);
        const __m512i nR = _mm512_xor_si512(vL, vf);
        vL = vR;
        vR = nR;
    }

    const __m512i idx_p0 = _mm512_setr_epi64(0,  8, 1,  9, 2, 10, 3, 11);
    const __m512i idx_p1 = _mm512_setr_epi64(4, 12, 5, 13, 6, 14, 7, 15);
    const __m512i w0 = _mm512_permutex2var_epi64(vL, idx_p0, vR);
    const __m512i w1 = _mm512_permutex2var_epi64(vL, idx_p1, vR);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out_wbuf32x8 +   0u), _mm512_castsi512_si128(w0));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out_wbuf32x8 +  32u), _mm512_extracti32x4_epi32(w0, 1));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out_wbuf32x8 +  64u), _mm512_extracti32x4_epi32(w0, 2));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out_wbuf32x8 +  96u), _mm512_extracti32x4_epi32(w0, 3));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out_wbuf32x8 + 128u), _mm512_castsi512_si128(w1));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out_wbuf32x8 + 160u), _mm512_extracti32x4_epi32(w1, 1));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out_wbuf32x8 + 192u), _mm512_extracti32x4_epi32(w1, 2));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out_wbuf32x8 + 224u), _mm512_extracti32x4_epi32(w1, 3));
    return SyncU128Pair{sum_h0, sum_h1};
}

OCELOT_NOINLINE static void sync_vaes512_unwhiten_vtc_key16_x8(
    const uint8_t* w16x8, const OcelotSyncPrpCtx* prp, uint8_t* out_raw16x8, uint64_t* out_h0, uint64_t* out_h1) noexcept
{
    const __m512i vzero  = _mm512_setzero_si512();
    const __m512i kOne   = _mm512_set1_epi64(1LL);
    const __m512i idx_ev = _mm512_setr_epi64(0, 2, 4, 6, 8, 10, 12, 14);
    const __m512i idx_od = _mm512_setr_epi64(1, 3, 5, 7, 9, 11, 13, 15);
    const __m512i idx_lo = _mm512_setr_epi64(0, 8, 1, 8, 2, 8, 3, 8);
    const __m512i idx_hi = _mm512_setr_epi64(4, 8, 5, 8, 6, 8, 7, 8);
    const __m512i idx_p0 = _mm512_setr_epi64(0,  8, 1,  9, 2, 10, 3, 11);
    const __m512i idx_p1 = _mm512_setr_epi64(4, 12, 5, 13, 6, 14, 7, 15);

    const __m512i c0 = _mm512_loadu_si512(w16x8 +  0);
    const __m512i c1 = _mm512_loadu_si512(w16x8 + 64);
    __m512i vL = _mm512_permutex2var_epi64(c0, idx_ev, c1);
    __m512i vR = _mm512_permutex2var_epi64(c0, idx_od, c1);

    for (int r = 3; r >= 0; --r) {
        const __m512i fk0 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->feistel[2 * r])));
        const __m512i fk1 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->feistel[2 * r + 1])));
        __m512i b0 = _mm512_permutex2var_epi64(vL, idx_lo, vzero);
        __m512i b1 = _mm512_permutex2var_epi64(vL, idx_hi, vzero);
        b0 = _mm512_aesenc_epi128(_mm512_aesenc_epi128(b0, fk0), fk1);
        b1 = _mm512_aesenc_epi128(_mm512_aesenc_epi128(b1, fk0), fk1);
        const __m512i vf = _mm512_permutex2var_epi64(b0, idx_ev, b1);
        const __m512i pL = _mm512_xor_si512(vR, vf);
        vR = vL;
        vL = pL;
    }

    const __m512i r0 = _mm512_permutex2var_epi64(vL, idx_p0, vR);
    const __m512i r1 = _mm512_permutex2var_epi64(vL, idx_p1, vR);
    _mm512_storeu_si512(out_raw16x8 +  0, r0);
    _mm512_storeu_si512(out_raw16x8 + 64, r1);

    const __m512i vk0 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[0])));
    const __m512i vk1 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[1])));
    const __m512i vk2 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[2])));
    const __m512i v0  = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_aesenc_epi128(r0, vk0), vk1), vk2);
    const __m512i v1  = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_aesenc_epi128(r1, vk0), vk1), vk2);
    _mm512_storeu_si512(out_h0, _mm512_or_si512(_mm512_permutex2var_epi64(v0, idx_ev, v1), kOne));
    _mm512_storeu_si512(out_h1, _mm512_or_si512(_mm512_permutex2var_epi64(v0, idx_od, v1), kOne));
}

OCELOT_NOINLINE static void sync_vaes512_unwhiten_vtc_key32_x4(
    const uint8_t* w32x4, const OcelotSyncPrpCtx* prp, uint8_t* out_raw32x4, uint64_t* out_h0, uint64_t* out_h1) noexcept
{
    const __m512i idx_L  = _mm512_setr_epi64(0, 1,  4, 5,   8,  9, 12, 13);
    const __m512i idx_R  = _mm512_setr_epi64(2, 3,  6, 7,  10, 11, 14, 15);
    const __m512i idx_p0 = _mm512_setr_epi64(0, 1,  8, 9,   2,  3, 10, 11);
    const __m512i idx_p1 = _mm512_setr_epi64(4, 5, 12, 13,  6,  7, 14, 15);

    const __m512i c0 = _mm512_loadu_si512(w32x4 +  0);
    const __m512i c1 = _mm512_loadu_si512(w32x4 + 64);
    __m512i L = _mm512_permutex2var_epi64(c0, idx_L, c1);
    __m512i R = _mm512_permutex2var_epi64(c0, idx_R, c1);

    for (int r = 3; r >= 0; --r) {
        const __m512i fk0 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->feistel[2 * r])));
        const __m512i fk1 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->feistel[2 * r + 1])));
        const __m512i f   = _mm512_aesenc_epi128(_mm512_aesenc_epi128(L, fk0), fk1);
        const __m512i pL  = _mm512_xor_si512(R, f);
        R = L;
        L = pL;
    }

    _mm512_storeu_si512(out_raw32x4 +  0, _mm512_permutex2var_epi64(L, idx_p0, R));
    _mm512_storeu_si512(out_raw32x4 + 64, _mm512_permutex2var_epi64(L, idx_p1, R));

    const __m512i vk0 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[0])));
    const __m512i vk1 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[1])));
    const __m512i vk2 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[2])));
    const __m512i vk3 = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(prp->vtc[3])));
    const __m512i va  = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_xor_si512(L, vk0), R), vk1);
    const __m512i vb  = _mm512_aesenc_epi128(_mm512_aesenc_epi128(_mm512_xor_si512(R, vk2), L), vk3);
    const __m512i vv  = _mm512_or_si512(_mm512_aesenc_epi128(va, vb), _mm512_set1_epi64(1LL));
    _mm512_mask_compressstoreu_epi64(out_h0, 0x55u, vv);
    _mm512_mask_compressstoreu_epi64(out_h1, 0xAAu, vv);
}

#endif
