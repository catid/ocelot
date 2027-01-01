/*
 * Ocelot Wave 2 (`OCSY` 1.0) Per-ISA Arena-Backed Slab-Major M4RI Factorization & Back-Substitution
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Zero large stack frames (all Gray tables, byte LUTs, and pivot buffers live in `OcelotSyncKernelScratch`),
 * zero vector register spills, zero floating-point, 100% bit-exact across all 10 TUs.
 */

static inline uint64_t* sync_slab_row_ptr(uint64_t* mat, uint32_t pitch_rows, uint32_t slab_idx, uint32_t r) noexcept {
    return mat + ((static_cast<size_t>(slab_idx) * pitch_rows + r) << 3u);
}

static inline const uint64_t* sync_slab_row_ptr(const uint64_t* mat, uint32_t pitch_rows, uint32_t slab_idx, uint32_t r) noexcept {
    return mat + ((static_cast<size_t>(slab_idx) * pitch_rows + r) << 3u);
}

static inline void sync_rhs256_zero(OcelotSyncRhs256& dst) noexcept {
    memset(dst.b, 0, 32u);
}

static inline bool sync_rhs256_is_zero(const OcelotSyncRhs256& v) noexcept {
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512) || \
    defined(OCELOT_SYNC_ISA_AVX2_GFNI) || defined(OCELOT_SYNC_ISA_AVX2)
    const __m256i vr = _mm256_load_si256(reinterpret_cast<const __m256i*>(v.b));
    return _mm256_testz_si256(vr, vr) != 0;
#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    return !wasm_v128_any_true(wasm_v128_or(wasm_v128_load(v.b), wasm_v128_load(v.b + 16)));
#else
    uint64_t acc = 0ULL;
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned q = 0u; q < 4u; ++q) {
        acc |= sync_rd_le64(v.b + q * 8u);
    }
    return acc == 0ULL;
#endif
}

static inline void sync_rhs256_xor(OcelotSyncRhs256& dst, const OcelotSyncRhs256& src) noexcept {
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512) || \
    defined(OCELOT_SYNC_ISA_AVX2_GFNI) || defined(OCELOT_SYNC_ISA_AVX2)
    const __m256i a = _mm256_load_si256(reinterpret_cast<const __m256i*>(dst.b));
    const __m256i b = _mm256_load_si256(reinterpret_cast<const __m256i*>(src.b));
    _mm256_store_si256(reinterpret_cast<__m256i*>(dst.b), _mm256_xor_si256(a, b));
#elif defined(OCELOT_SYNC_ISA_SSSE3_PURE) || defined(OCELOT_SYNC_ISA_SSSE3_PCLMUL)
    const __m128i a0 = _mm_load_si128(reinterpret_cast<const __m128i*>(dst.b));
    const __m128i b0 = _mm_load_si128(reinterpret_cast<const __m128i*>(src.b));
    const __m128i a1 = _mm_load_si128(reinterpret_cast<const __m128i*>(dst.b + 16));
    const __m128i b1 = _mm_load_si128(reinterpret_cast<const __m128i*>(src.b + 16));
    _mm_store_si128(reinterpret_cast<__m128i*>(dst.b),      _mm_xor_si128(a0, b0));
    _mm_store_si128(reinterpret_cast<__m128i*>(dst.b + 16), _mm_xor_si128(a1, b1));
#elif defined(OCELOT_SYNC_ISA_NEON_V80) || defined(OCELOT_SYNC_ISA_NEON_PMULL)
    vst1q_u8(dst.b,      veorq_u8(vld1q_u8(dst.b),      vld1q_u8(src.b)));
    vst1q_u8(dst.b + 16, veorq_u8(vld1q_u8(dst.b + 16), vld1q_u8(src.b + 16)));
#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    wasm_v128_store(dst.b,      wasm_v128_xor(wasm_v128_load(dst.b),      wasm_v128_load(src.b)));
    wasm_v128_store(dst.b + 16, wasm_v128_xor(wasm_v128_load(dst.b + 16), wasm_v128_load(src.b + 16)));
#else
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned q = 0u; q < 4u; ++q) {
        sync_wr_le64(dst.b + q * 8u, sync_rd_le64(dst.b + q * 8u) ^ sync_rd_le64(src.b + q * 8u));
    }
#endif
}

static inline void sync_rhs256_copy(OcelotSyncRhs256& dst, const OcelotSyncRhs256& src) noexcept {
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512) || \
    defined(OCELOT_SYNC_ISA_AVX2_GFNI) || defined(OCELOT_SYNC_ISA_AVX2)
    _mm256_store_si256(reinterpret_cast<__m256i*>(dst.b), _mm256_load_si256(reinterpret_cast<const __m256i*>(src.b)));
#elif defined(OCELOT_SYNC_ISA_SSSE3_PURE) || defined(OCELOT_SYNC_ISA_SSSE3_PCLMUL)
    _mm_store_si128(reinterpret_cast<__m128i*>(dst.b),      _mm_load_si128(reinterpret_cast<const __m128i*>(src.b)));
    _mm_store_si128(reinterpret_cast<__m128i*>(dst.b + 16), _mm_load_si128(reinterpret_cast<const __m128i*>(src.b + 16)));
#elif defined(OCELOT_SYNC_ISA_NEON_V80) || defined(OCELOT_SYNC_ISA_NEON_PMULL)
    vst1q_u8(dst.b,      vld1q_u8(src.b));
    vst1q_u8(dst.b + 16, vld1q_u8(src.b + 16));
#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    wasm_v128_store(dst.b,      wasm_v128_load(src.b));
    wasm_v128_store(dst.b + 16, wasm_v128_load(src.b + 16));
#else
    memcpy(dst.b, src.b, 32u);
#endif
}

static inline void sync_rhs256_swap(OcelotSyncRhs256& a, OcelotSyncRhs256& b) noexcept {
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512) || \
    defined(OCELOT_SYNC_ISA_AVX2_GFNI) || defined(OCELOT_SYNC_ISA_AVX2)
    const __m256i va = _mm256_load_si256(reinterpret_cast<const __m256i*>(a.b));
    const __m256i vb = _mm256_load_si256(reinterpret_cast<const __m256i*>(b.b));
    _mm256_store_si256(reinterpret_cast<__m256i*>(a.b), vb);
    _mm256_store_si256(reinterpret_cast<__m256i*>(b.b), va);
#elif defined(OCELOT_SYNC_ISA_SSSE3_PURE) || defined(OCELOT_SYNC_ISA_SSSE3_PCLMUL)
    const __m128i va0 = _mm_load_si128(reinterpret_cast<const __m128i*>(a.b));
    const __m128i va1 = _mm_load_si128(reinterpret_cast<const __m128i*>(a.b + 16));
    const __m128i vb0 = _mm_load_si128(reinterpret_cast<const __m128i*>(b.b));
    const __m128i vb1 = _mm_load_si128(reinterpret_cast<const __m128i*>(b.b + 16));
    _mm_store_si128(reinterpret_cast<__m128i*>(a.b),      vb0);
    _mm_store_si128(reinterpret_cast<__m128i*>(a.b + 16), vb1);
    _mm_store_si128(reinterpret_cast<__m128i*>(b.b),      va0);
    _mm_store_si128(reinterpret_cast<__m128i*>(b.b + 16), va1);
#elif defined(OCELOT_SYNC_ISA_NEON_V80) || defined(OCELOT_SYNC_ISA_NEON_PMULL)
    const uint8x16_t va0 = vld1q_u8(a.b);
    const uint8x16_t va1 = vld1q_u8(a.b + 16);
    const uint8x16_t vb0 = vld1q_u8(b.b);
    const uint8x16_t vb1 = vld1q_u8(b.b + 16);
    vst1q_u8(a.b,      vb0);
    vst1q_u8(a.b + 16, vb1);
    vst1q_u8(b.b,      va0);
    vst1q_u8(b.b + 16, va1);
#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    const v128_t va0 = wasm_v128_load(a.b);
    const v128_t va1 = wasm_v128_load(a.b + 16);
    const v128_t vb0 = wasm_v128_load(b.b);
    const v128_t vb1 = wasm_v128_load(b.b + 16);
    wasm_v128_store(a.b,      vb0);
    wasm_v128_store(a.b + 16, vb1);
    wasm_v128_store(b.b,      va0);
    wasm_v128_store(b.b + 16, va1);
#else
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned q = 0u; q < 4u; ++q) {
        const uint64_t t = sync_rd_le64(a.b + q * 8u);
        sync_wr_le64(a.b + q * 8u, sync_rd_le64(b.b + q * 8u));
        sync_wr_le64(b.b + q * 8u, t);
    }
#endif
}

static inline void sync_rhs256_xor_nib16(
    OcelotSyncRhs256& dst, const OcelotSyncRhs256 (*nib_rhs)[16], uint64_t rw0) noexcept {
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512) || \
    defined(OCELOT_SYNC_ISA_AVX2_GFNI) || defined(OCELOT_SYNC_ISA_AVX2)
    __m256i v = _mm256_load_si256(reinterpret_cast<const __m256i*>(dst.b));
    for (uint32_t s = 0u; s < 16u; ++s) {
        v = _mm256_xor_si256(v, _mm256_load_si256(reinterpret_cast<const __m256i*>(nib_rhs[s][(rw0 >> (s * 4u)) & 15ULL].b)));
    }
    _mm256_store_si256(reinterpret_cast<__m256i*>(dst.b), v);
#elif defined(OCELOT_SYNC_ISA_NEON_SHA3)
    uint8x16_t v0 = vld1q_u8(dst.b);
    uint8x16_t v1 = vld1q_u8(dst.b + 16);
    OCELOT_SYNC_NO_AUTOVEC
    for (uint32_t s = 0u; s < 16u; s += 2u) {
        const uint8_t* p0 = nib_rhs[s + 0u][(rw0 >> ((s + 0u) * 4u)) & 15ULL].b;
        const uint8_t* p1 = nib_rhs[s + 1u][(rw0 >> ((s + 1u) * 4u)) & 15ULL].b;
        v0 = veor3q_u8(v0, vld1q_u8(p0),      vld1q_u8(p1));
        v1 = veor3q_u8(v1, vld1q_u8(p0 + 16), vld1q_u8(p1 + 16));
    }
    vst1q_u8(dst.b,      v0);
    vst1q_u8(dst.b + 16, v1);
#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    v128_t v0 = wasm_v128_load(dst.b);
    v128_t v1 = wasm_v128_load(dst.b + 16);
    for (uint32_t s = 0u; s < 16u; ++s) {
        const uint8_t* p = nib_rhs[s][(rw0 >> (s * 4u)) & 15ULL].b;
        v0 = wasm_v128_xor(v0, wasm_v128_load(p));
        v1 = wasm_v128_xor(v1, wasm_v128_load(p + 16));
    }
    wasm_v128_store(dst.b, v0);
    wasm_v128_store(dst.b + 16, v1);
#else
    for (uint32_t s = 0u; s < 16u; ++s) {
        sync_rhs256_xor(dst, nib_rhs[s][(rw0 >> (s * 4u)) & 15ULL]);
    }
#endif
}

static inline void sync_slab64_swap(uint64_t* a, uint64_t* b) noexcept {
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512)
    const __m512i va = _mm512_load_si512(a);
    const __m512i vb = _mm512_load_si512(b);
    _mm512_store_si512(a, vb);
    _mm512_store_si512(b, va);
#elif defined(OCELOT_SYNC_ISA_AVX2_GFNI) || defined(OCELOT_SYNC_ISA_AVX2)
    for (unsigned h = 0u; h < 2u; ++h) {
        const __m256i va = _mm256_load_si256(reinterpret_cast<const __m256i*>(a + h * 4u));
        const __m256i vb = _mm256_load_si256(reinterpret_cast<const __m256i*>(b + h * 4u));
        _mm256_store_si256(reinterpret_cast<__m256i*>(a + h * 4u), vb);
        _mm256_store_si256(reinterpret_cast<__m256i*>(b + h * 4u), va);
    }
#elif defined(OCELOT_SYNC_ISA_SSSE3_PURE) || defined(OCELOT_SYNC_ISA_SSSE3_PCLMUL)
    for (unsigned q = 0u; q < 4u; ++q) {
        const __m128i va = _mm_load_si128(reinterpret_cast<const __m128i*>(a + q * 2u));
        const __m128i vb = _mm_load_si128(reinterpret_cast<const __m128i*>(b + q * 2u));
        _mm_store_si128(reinterpret_cast<__m128i*>(a + q * 2u), vb);
        _mm_store_si128(reinterpret_cast<__m128i*>(b + q * 2u), va);
    }
#elif defined(OCELOT_SYNC_ISA_NEON_V80) || defined(OCELOT_SYNC_ISA_NEON_PMULL)
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned q = 0u; q < 4u; ++q) {
        const uint8x16_t va = vld1q_u8(reinterpret_cast<const uint8_t*>(a + q * 2u));
        const uint8x16_t vb = vld1q_u8(reinterpret_cast<const uint8_t*>(b + q * 2u));
        vst1q_u8(reinterpret_cast<uint8_t*>(a + q * 2u), vb);
        vst1q_u8(reinterpret_cast<uint8_t*>(b + q * 2u), va);
    }
#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    for (unsigned q = 0u; q < 4u; ++q) {
        const v128_t va = wasm_v128_load(a + q * 2u);
        const v128_t vb = wasm_v128_load(b + q * 2u);
        wasm_v128_store(a + q * 2u, vb);
        wasm_v128_store(b + q * 2u, va);
    }
#else
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned q = 0u; q < 8u; ++q) {
        const uint64_t t = a[q];
        a[q] = b[q];
        b[q] = t;
    }
#endif
}

/* ==========================================================================
 * Per-ISA Single-Slab M4RI Sweep (`0` stack tables; uses `scratch->gray_mat_bytes`
 * and `scratch->gray_rhs_bytes`!)
 * ========================================================================== */

OCELOT_NOINLINE static void sync_m4ri_sweep_slab(
    uint64_t*       sb,
    uint32_t        r_piv,
    uint32_t        b_cnt,
    const uint64_t  inv_T[64],
    const int8_t    bit_to_j[64],
    const uint16_t* nz_r,
    const uint64_t* nz_w,
    uint32_t        nz_cnt,
    uint8_t*        gray_mat_buf,  /* >= 45,056 B aligned 64 */
    uint8_t*        piv_aux_buf)   /* >= 20,480 B aligned 64 (reuses gray_rhs_bytes!) */ noexcept
{
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512)
    __m512i* const piv0 = reinterpret_cast<__m512i*>(piv_aux_buf);                /* 4,096 B */
    __m512i (* const nib_p)[16] = reinterpret_cast<__m512i (*)[16]>(piv_aux_buf + 4096u); /* 16,384 B */
    const __m512i vz = _mm512_setzero_si512();

    for (uint32_t j = 0u; j < b_cnt; ++j) piv0[j] = _mm512_load_si512(sb + (static_cast<size_t>(r_piv + j) << 3u));
    for (uint32_t j = b_cnt; j < 64u; ++j) piv0[j] = vz;

    const uint32_t n_nib = (b_cnt + 3u) >> 2u;
    for (uint32_t nb = 0u; nb < n_nib; ++nb) {
        const uint32_t bo = nb << 2u;
        nib_p[nb][0] = vz;
        for (uint32_t m = 1u; m < 16u; ++m) {
            nib_p[nb][m] = _mm512_xor_si512(nib_p[nb][m & (m - 1u)], piv0[bo + sync_ctz32(m)]);
        }
    }
    for (uint32_t j = 0u; j < b_cnt; ++j) {
        const uint64_t t = inv_T[j];
        __m512i acc = vz;
        for (uint32_t nb = 0u; nb < n_nib; ++nb) {
            acc = _mm512_xor_si512(acc, nib_p[nb][(t >> (nb << 2u)) & 15ULL]);
        }
        piv0[j] = acc;
        _mm512_store_si512(sb + (static_cast<size_t>(r_piv + j) << 3u), acc);
    }
    if (nz_cnt == 0u) return;

    if (nz_cnt < 48u) {
        for (uint32_t idx = 0u; idx < nz_cnt; ++idx) {
            uint64_t m = nz_w[idx];
            uint64_t* dst = sb + (static_cast<size_t>(nz_r[idx]) << 3u);
            __m512i acc = _mm512_load_si512(dst);
            while (m != 0ULL) {
                const uint32_t b = sync_ctz64(m);
                m &= (m - 1ULL);
                const int8_t j = bit_to_j[b];
                if (j >= 0) acc = _mm512_xor_si512(acc, piv0[static_cast<unsigned>(j)]);
            }
            _mm512_store_si512(dst, acc);
        }
        return;
    }

    if (nz_cnt >= 640u) {
        __m512i (* const tab6)[64] = reinterpret_cast<__m512i (*)[64]>(gray_mat_buf);
        for (uint32_t s = 0u; s < 11u; ++s) {
            const uint32_t bo = s * 6u;
            const uint32_t k  = (s == 10u) ? 4u : 6u;
            const uint32_t tsz = 1u << k;
            tab6[s][0] = vz;
            for (uint32_t m = 1u; m < tsz; ++m) {
                const uint32_t prev = m & (m - 1u);
                const int8_t j = bit_to_j[bo + sync_ctz32(m)];
                tab6[s][m] = (j >= 0) ? _mm512_xor_si512(tab6[s][prev], piv0[static_cast<unsigned>(j)]) : tab6[s][prev];
            }
        }
        for (uint32_t idx = 0u; idx < nz_cnt; ++idx) {
            const uint64_t rw0 = nz_w[idx];
            uint64_t* dst = sb + (static_cast<size_t>(nz_r[idx]) << 3u);
            const __m512i a0 = _mm512_load_si512(dst);
            const __m512i x0 = _mm512_ternarylogic_epi64(a0, tab6[0][(rw0 >> 0u) & 63ULL], tab6[1][(rw0 >> 6u) & 63ULL], 0x96);
            const __m512i x1 = _mm512_ternarylogic_epi64(tab6[2][(rw0 >> 12u) & 63ULL], tab6[3][(rw0 >> 18u) & 63ULL], tab6[4][(rw0 >> 24u) & 63ULL], 0x96);
            const __m512i x2 = _mm512_ternarylogic_epi64(tab6[5][(rw0 >> 30u) & 63ULL], tab6[6][(rw0 >> 36u) & 63ULL], tab6[7][(rw0 >> 42u) & 63ULL], 0x96);
            const __m512i x3 = _mm512_ternarylogic_epi64(tab6[8][(rw0 >> 48u) & 63ULL], tab6[9][(rw0 >> 54u) & 63ULL], tab6[10][(rw0 >> 60u) & 15ULL], 0x96);
            const __m512i y0 = _mm512_ternarylogic_epi64(x0, x1, x2, 0x96);
            _mm512_store_si512(dst, _mm512_xor_si512(y0, x3));
        }
    } else {
        __m512i (* const tab4)[16] = reinterpret_cast<__m512i (*)[16]>(gray_mat_buf);
        for (uint32_t s = 0u; s < 16u; ++s) {
            const uint32_t bo = s << 2u;
            tab4[s][0] = vz;
            for (uint32_t m = 1u; m < 16u; ++m) {
                const uint32_t prev = m & (m - 1u);
                const int8_t j = bit_to_j[bo + sync_ctz32(m)];
                tab4[s][m] = (j >= 0) ? _mm512_xor_si512(tab4[s][prev], piv0[static_cast<unsigned>(j)]) : tab4[s][prev];
            }
        }
        for (uint32_t idx = 0u; idx < nz_cnt; ++idx) {
            const uint64_t rw0 = nz_w[idx];
            uint64_t* dst = sb + (static_cast<size_t>(nz_r[idx]) << 3u);
            const __m512i a0 = _mm512_load_si512(dst);
            const __m512i x0 = _mm512_ternarylogic_epi64(a0, tab4[0][(rw0 >> 0u) & 15ULL], tab4[1][(rw0 >> 4u) & 15ULL], 0x96);
            const __m512i x1 = _mm512_ternarylogic_epi64(tab4[2][(rw0 >> 8u) & 15ULL], tab4[3][(rw0 >> 12u) & 15ULL], tab4[4][(rw0 >> 16u) & 15ULL], 0x96);
            const __m512i x2 = _mm512_ternarylogic_epi64(tab4[5][(rw0 >> 20u) & 15ULL], tab4[6][(rw0 >> 24u) & 15ULL], tab4[7][(rw0 >> 28u) & 15ULL], 0x96);
            const __m512i x3 = _mm512_ternarylogic_epi64(tab4[8][(rw0 >> 32u) & 15ULL], tab4[9][(rw0 >> 36u) & 15ULL], tab4[10][(rw0 >> 40u) & 15ULL], 0x96);
            const __m512i x4 = _mm512_ternarylogic_epi64(tab4[11][(rw0 >> 44u) & 15ULL], tab4[12][(rw0 >> 48u) & 15ULL], tab4[13][(rw0 >> 52u) & 15ULL], 0x96);
            const __m512i x5 = _mm512_ternarylogic_epi64(x0, tab4[14][(rw0 >> 56u) & 15ULL], tab4[15][(rw0 >> 60u) & 15ULL], 0x96);
            const __m512i y0 = _mm512_ternarylogic_epi64(x1, x2, x3, 0x96);
            _mm512_store_si512(dst, _mm512_ternarylogic_epi64(x4, x5, y0, 0x96));
        }
    }

#elif defined(OCELOT_SYNC_ISA_AVX2_GFNI) || defined(OCELOT_SYNC_ISA_AVX2)
    __m256i* const piv0 = reinterpret_cast<__m256i*>(piv_aux_buf);
    __m256i (* const nib_p)[16] = reinterpret_cast<__m256i (*)[16]>(piv_aux_buf + 2048u);
    const __m256i vz = _mm256_setzero_si256();
    const uint32_t n_nib = (b_cnt + 3u) >> 2u;

    for (unsigned half = 0u; half < 2u; ++half) {
        const size_t hoff = static_cast<size_t>(half) * 4u;
        for (uint32_t j = 0u; j < b_cnt; ++j) piv0[j] = _mm256_load_si256(reinterpret_cast<const __m256i*>(sb + (static_cast<size_t>(r_piv + j) << 3u) + hoff));
        for (uint32_t j = b_cnt; j < 64u; ++j) piv0[j] = vz;

        for (uint32_t nb = 0u; nb < n_nib; ++nb) {
            const uint32_t bo = nb << 2u;
            nib_p[nb][0] = vz;
            for (uint32_t m = 1u; m < 16u; ++m) {
                nib_p[nb][m] = _mm256_xor_si256(nib_p[nb][m & (m - 1u)], piv0[bo + sync_ctz32(m)]);
            }
        }
        for (uint32_t j = 0u; j < b_cnt; ++j) {
            const uint64_t t = inv_T[j];
            __m256i acc = vz;
            for (uint32_t nb = 0u; nb < n_nib; ++nb) {
                acc = _mm256_xor_si256(acc, nib_p[nb][(t >> (nb << 2u)) & 15ULL]);
            }
            piv0[j] = acc;
            _mm256_store_si256(reinterpret_cast<__m256i*>(sb + (static_cast<size_t>(r_piv + j) << 3u) + hoff), acc);
        }
        if (nz_cnt == 0u) continue;

        if (nz_cnt < 48u) {
            for (uint32_t idx = 0u; idx < nz_cnt; ++idx) {
                uint64_t m = nz_w[idx];
                __m256i* dst = reinterpret_cast<__m256i*>(sb + (static_cast<size_t>(nz_r[idx]) << 3u) + hoff);
                __m256i acc = _mm256_load_si256(dst);
                while (m != 0ULL) {
                    const uint32_t b = sync_ctz64(m);
                    m &= (m - 1ULL);
                    const int8_t j = bit_to_j[b];
                    if (j >= 0) acc = _mm256_xor_si256(acc, piv0[static_cast<unsigned>(j)]);
                }
                _mm256_store_si256(dst, acc);
            }
            continue;
        }

        if (nz_cnt >= 640u) {
            __m256i (* const tab6)[64] = reinterpret_cast<__m256i (*)[64]>(gray_mat_buf);
            for (uint32_t s = 0u; s < 11u; ++s) {
                const uint32_t bo  = s * 6u;
                const uint32_t k   = (s == 10u) ? 4u : 6u;
                const uint32_t tsz = 1u << k;
                tab6[s][0] = vz;
                for (uint32_t m = 1u; m < tsz; ++m) {
                    const uint32_t prev = m & (m - 1u);
                    const int8_t j = bit_to_j[bo + sync_ctz32(m)];
                    tab6[s][m] = (j >= 0) ? _mm256_xor_si256(tab6[s][prev], piv0[static_cast<unsigned>(j)]) : tab6[s][prev];
                }
            }
            for (uint32_t idx = 0u; idx < nz_cnt; ++idx) {
                const uint64_t rw0 = nz_w[idx];
                __m256i* dst = reinterpret_cast<__m256i*>(sb + (static_cast<size_t>(nz_r[idx]) << 3u) + hoff);
                __m256i a0 = _mm256_load_si256(dst);
                __m256i a1 = _mm256_xor_si256(tab6[0][(rw0 >>  0u) & 63ULL], tab6[1][(rw0 >>  6u) & 63ULL]);
                __m256i a2 = _mm256_xor_si256(tab6[2][(rw0 >> 12u) & 63ULL], tab6[3][(rw0 >> 18u) & 63ULL]);
                __m256i a3 = _mm256_xor_si256(tab6[4][(rw0 >> 24u) & 63ULL], tab6[5][(rw0 >> 30u) & 63ULL]);
                a0 = _mm256_xor_si256(_mm256_xor_si256(a0, a1), _mm256_xor_si256(a2, a3));
                a1 = _mm256_xor_si256(tab6[6][(rw0 >> 36u) & 63ULL], tab6[7][(rw0 >> 42u) & 63ULL]);
                a2 = _mm256_xor_si256(tab6[8][(rw0 >> 48u) & 63ULL], tab6[9][(rw0 >> 54u) & 63ULL]);
                a3 = tab6[10][(rw0 >> 60u) & 15ULL];
                _mm256_store_si256(dst, _mm256_xor_si256(_mm256_xor_si256(a0, a1), _mm256_xor_si256(a2, a3)));
            }
        } else {
            __m256i (* const tab4)[16] = reinterpret_cast<__m256i (*)[16]>(gray_mat_buf);
            for (uint32_t s = 0u; s < 16u; ++s) {
                const uint32_t bo = s << 2u;
                tab4[s][0] = vz;
                for (uint32_t m = 1u; m < 16u; ++m) {
                    const uint32_t prev = m & (m - 1u);
                    const int8_t j = bit_to_j[bo + sync_ctz32(m)];
                    tab4[s][m] = (j >= 0) ? _mm256_xor_si256(tab4[s][prev], piv0[static_cast<unsigned>(j)]) : tab4[s][prev];
                }
            }
            for (uint32_t idx = 0u; idx < nz_cnt; ++idx) {
                const uint64_t rw0 = nz_w[idx];
                __m256i* dst = reinterpret_cast<__m256i*>(sb + (static_cast<size_t>(nz_r[idx]) << 3u) + hoff);
                __m256i a0 = _mm256_load_si256(dst);
                __m256i a1 = _mm256_xor_si256(tab4[0][(rw0 >>  0u) & 15ULL], tab4[1][(rw0 >>  4u) & 15ULL]);
                __m256i a2 = _mm256_xor_si256(tab4[2][(rw0 >>  8u) & 15ULL], tab4[3][(rw0 >> 12u) & 15ULL]);
                __m256i a3 = _mm256_xor_si256(tab4[4][(rw0 >> 16u) & 15ULL], tab4[5][(rw0 >> 20u) & 15ULL]);
                a0 = _mm256_xor_si256(_mm256_xor_si256(a0, a1), _mm256_xor_si256(a2, a3));
                a1 = _mm256_xor_si256(tab4[6][(rw0 >> 24u) & 15ULL], tab4[7][(rw0 >> 28u) & 15ULL]);
                a2 = _mm256_xor_si256(tab4[8][(rw0 >> 32u) & 15ULL], tab4[9][(rw0 >> 36u) & 15ULL]);
                a3 = _mm256_xor_si256(tab4[10][(rw0 >> 40u) & 15ULL], tab4[11][(rw0 >> 44u) & 15ULL]);
                a0 = _mm256_xor_si256(_mm256_xor_si256(a0, a1), _mm256_xor_si256(a2, a3));
                a1 = _mm256_xor_si256(tab4[12][(rw0 >> 48u) & 15ULL], tab4[13][(rw0 >> 52u) & 15ULL]);
                a2 = _mm256_xor_si256(tab4[14][(rw0 >> 56u) & 15ULL], tab4[15][(rw0 >> 60u) & 15ULL]);
                _mm256_store_si256(dst, _mm256_xor_si256(a0, _mm256_xor_si256(a1, a2)));
            }
        }
    }

#elif defined(OCELOT_SYNC_ISA_SSSE3_PURE) || defined(OCELOT_SYNC_ISA_SSSE3_PCLMUL)
    /* 4 sequential 128-bit XMM quarter-slabs (`k=4` 4-KB L1D table, <= 9 XMM regs -> 0 XMM spills!) */
    __m128i* const piv0 = reinterpret_cast<__m128i*>(piv_aux_buf);
    __m128i (* const nib_p)[16] = reinterpret_cast<__m128i (*)[16]>(piv_aux_buf + 1024u);
    __m128i (* const tab4)[16]  = reinterpret_cast<__m128i (*)[16]>(gray_mat_buf);
    const __m128i vz = _mm_setzero_si128();
    const uint32_t n_nib = (b_cnt + 3u) >> 2u;

    for (unsigned q = 0u; q < 4u; ++q) {
        const size_t qoff = static_cast<size_t>(q) * 2u;
        for (uint32_t j = 0u; j < b_cnt; ++j) piv0[j] = _mm_load_si128(reinterpret_cast<const __m128i*>(sb + (static_cast<size_t>(r_piv + j) << 3u) + qoff));
        for (uint32_t j = b_cnt; j < 64u; ++j) piv0[j] = vz;

        for (uint32_t nb = 0u; nb < n_nib; ++nb) {
            const uint32_t bo = nb << 2u;
            nib_p[nb][0] = vz;
            for (uint32_t m = 1u; m < 16u; ++m) {
                nib_p[nb][m] = _mm_xor_si128(nib_p[nb][m & (m - 1u)], piv0[bo + sync_ctz32(m)]);
            }
        }
        for (uint32_t j = 0u; j < b_cnt; ++j) {
            const uint64_t t = inv_T[j];
            __m128i acc = vz;
            for (uint32_t nb = 0u; nb < n_nib; ++nb) {
                acc = _mm_xor_si128(acc, nib_p[nb][(t >> (nb << 2u)) & 15ULL]);
            }
            piv0[j] = acc;
            _mm_store_si128(reinterpret_cast<__m128i*>(sb + (static_cast<size_t>(r_piv + j) << 3u) + qoff), acc);
        }
        if (nz_cnt == 0u) continue;

        for (uint32_t s = 0u; s < 16u; ++s) {
            const uint32_t bo = s << 2u;
            tab4[s][0] = vz;
            for (uint32_t m = 1u; m < 16u; ++m) {
                const uint32_t prev = m & (m - 1u);
                const int8_t j = bit_to_j[bo + sync_ctz32(m)];
                tab4[s][m] = (j >= 0) ? _mm_xor_si128(tab4[s][prev], piv0[static_cast<unsigned>(j)]) : tab4[s][prev];
            }
        }
        for (uint32_t idx = 0u; idx < nz_cnt; ++idx) {
            const uint64_t rw0 = nz_w[idx];
            __m128i* dst = reinterpret_cast<__m128i*>(sb + (static_cast<size_t>(nz_r[idx]) << 3u) + qoff);
            __m128i acc = _mm_load_si128(dst);
            for (unsigned s = 0u; s < 16u; s += 4u) {
                const __m128i t0 = _mm_xor_si128(tab4[s + 0u][(rw0 >> ((s + 0u) * 4u)) & 15ULL],
                                                 tab4[s + 1u][(rw0 >> ((s + 1u) * 4u)) & 15ULL]);
                const __m128i t1 = _mm_xor_si128(tab4[s + 2u][(rw0 >> ((s + 2u) * 4u)) & 15ULL],
                                                 tab4[s + 3u][(rw0 >> ((s + 3u) * 4u)) & 15ULL]);
                acc = _mm_xor_si128(acc, _mm_xor_si128(t0, t1));
            }
            _mm_store_si128(dst, acc);
        }
    }

#elif defined(OCELOT_SYNC_ISA_NEON_V80) || defined(OCELOT_SYNC_ISA_NEON_PMULL)
    /* 4 sequential 128-bit NEON quarter-slabs (`0` EOR3, <= 12 Q regs -> 0 Q spills!) */
    uint8x16_t* const piv0 = reinterpret_cast<uint8x16_t*>(piv_aux_buf);
    uint8x16_t (* const nib_p)[16] = reinterpret_cast<uint8x16_t (*)[16]>(piv_aux_buf + 1024u);
    uint8x16_t (* const tab4)[16]  = reinterpret_cast<uint8x16_t (*)[16]>(gray_mat_buf);
    const uint8x16_t vz = vdupq_n_u8(0u);
    const uint32_t n_nib = (b_cnt + 3u) >> 2u;

    for (unsigned q = 0u; q < 4u; ++q) {
        const size_t qoff = static_cast<size_t>(q) * 2u;
        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t j = 0u; j < b_cnt; ++j) piv0[j] = vld1q_u8(reinterpret_cast<const uint8_t*>(sb + (static_cast<size_t>(r_piv + j) << 3u) + qoff));
        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t j = b_cnt; j < 64u; ++j) piv0[j] = vz;

        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t nb = 0u; nb < n_nib; ++nb) {
            const uint32_t bo = nb << 2u;
            nib_p[nb][0] = vz;
            OCELOT_SYNC_NO_AUTOVEC
            for (uint32_t m = 1u; m < 16u; ++m) {
                nib_p[nb][m] = veorq_u8(nib_p[nb][m & (m - 1u)], piv0[bo + sync_ctz32(m)]);
            }
        }
        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t j = 0u; j < b_cnt; ++j) {
            const uint64_t t = inv_T[j];
            uint8x16_t acc = vz;
            OCELOT_SYNC_NO_AUTOVEC
            for (uint32_t nb = 0u; nb < n_nib; ++nb) {
                acc = veorq_u8(acc, nib_p[nb][(t >> (nb << 2u)) & 15ULL]);
            }
            piv0[j] = acc;
            vst1q_u8(reinterpret_cast<uint8_t*>(sb + (static_cast<size_t>(r_piv + j) << 3u) + qoff), acc);
        }
        if (nz_cnt == 0u) continue;

        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t s = 0u; s < 16u; ++s) {
            const uint32_t bo = s << 2u;
            tab4[s][0] = vz;
            OCELOT_SYNC_NO_AUTOVEC
            for (uint32_t m = 1u; m < 16u; ++m) {
                const uint32_t prev = m & (m - 1u);
                const int8_t j = bit_to_j[bo + sync_ctz32(m)];
                tab4[s][m] = (j >= 0) ? veorq_u8(tab4[s][prev], piv0[static_cast<unsigned>(j)]) : tab4[s][prev];
            }
        }
        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t idx = 0u; idx < nz_cnt; ++idx) {
            const uint64_t rw0 = nz_w[idx];
            uint8_t* dst = reinterpret_cast<uint8_t*>(sb + (static_cast<size_t>(nz_r[idx]) << 3u) + qoff);
            uint8x16_t acc = vld1q_u8(dst);
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned s = 0u; s < 16u; s += 2u) {
                const uint8x16_t t0 = tab4[s + 0u][(rw0 >> ((s + 0u) * 4u)) & 15ULL];
                const uint8x16_t t1 = tab4[s + 1u][(rw0 >> ((s + 1u) * 4u)) & 15ULL];
#if defined(OCELOT_SYNC_ISA_NEON_SHA3)
                acc = veor3q_u8(acc, t0, t1);
#else
                /* Inline barrier prevents Apple/Neoverse Clang from fusing 3-way veorq into FEAT_SHA3 `eor3`! */
                uint8x16_t pair = veorq_u8(t0, t1);
#  if defined(__GNUC__) || defined(__clang__)
                __asm__ volatile("" : "+w"(pair));
#  endif
                acc = veorq_u8(acc, pair);
#endif
            }
            vst1q_u8(dst, acc);
        }
    }

#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    v128_t* const piv0 = reinterpret_cast<v128_t*>(piv_aux_buf);
    v128_t (* const nib_p)[16] = reinterpret_cast<v128_t (*)[16]>(piv_aux_buf + 1024u);
    v128_t (* const tab4)[16]  = reinterpret_cast<v128_t (*)[16]>(gray_mat_buf);
    const v128_t vz = wasm_i8x16_splat(0);
    const uint32_t n_nib = (b_cnt + 3u) >> 2u;

    for (unsigned q = 0u; q < 4u; ++q) {
        const size_t qoff = static_cast<size_t>(q) * 2u;
        for (uint32_t j = 0u; j < b_cnt; ++j) piv0[j] = wasm_v128_load(sb + (static_cast<size_t>(r_piv + j) << 3u) + qoff);
        for (uint32_t j = b_cnt; j < 64u; ++j) piv0[j] = vz;

        for (uint32_t nb = 0u; nb < n_nib; ++nb) {
            const uint32_t bo = nb << 2u;
            nib_p[nb][0] = vz;
            for (uint32_t m = 1u; m < 16u; ++m) {
                nib_p[nb][m] = wasm_v128_xor(nib_p[nb][m & (m - 1u)], piv0[bo + sync_ctz32(m)]);
            }
        }
        for (uint32_t j = 0u; j < b_cnt; ++j) {
            const uint64_t t = inv_T[j];
            v128_t acc = vz;
            for (uint32_t nb = 0u; nb < n_nib; ++nb) {
                acc = wasm_v128_xor(acc, nib_p[nb][(t >> (nb << 2u)) & 15ULL]);
            }
            piv0[j] = acc;
            wasm_v128_store(sb + (static_cast<size_t>(r_piv + j) << 3u) + qoff, acc);
        }
        if (nz_cnt == 0u) continue;

        for (uint32_t s = 0u; s < 16u; ++s) {
            const uint32_t bo = s << 2u;
            tab4[s][0] = vz;
            for (uint32_t m = 1u; m < 16u; ++m) {
                const uint32_t prev = m & (m - 1u);
                const int8_t j = bit_to_j[bo + sync_ctz32(m)];
                tab4[s][m] = (j >= 0) ? wasm_v128_xor(tab4[s][prev], piv0[static_cast<unsigned>(j)]) : tab4[s][prev];
            }
        }
        for (uint32_t idx = 0u; idx < nz_cnt; ++idx) {
            const uint64_t rw0 = nz_w[idx];
            uint64_t* dst = sb + (static_cast<size_t>(nz_r[idx]) << 3u) + qoff;
            v128_t acc = wasm_v128_load(dst);
            for (unsigned s = 0u; s < 16u; s += 2u) {
                acc = wasm_v128_xor(acc, wasm_v128_xor(
                    tab4[s + 0u][(rw0 >> ((s + 0u) * 4u)) & 15ULL],
                    tab4[s + 1u][(rw0 >> ((s + 1u) * 4u)) & 15ULL]));
            }
            wasm_v128_store(dst, acc);
        }
    }

#else /* OCELOT_SYNC_ISA_SCALAR */
    uint64_t* const piv0 = reinterpret_cast<uint64_t*>(piv_aux_buf);
    uint64_t (* const nib_p)[16] = reinterpret_cast<uint64_t (*)[16]>(piv_aux_buf + 512u);
    uint64_t (* const tab4)[16]  = reinterpret_cast<uint64_t (*)[16]>(gray_mat_buf);
    const uint32_t n_nib = (b_cnt + 3u) >> 2u;

    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned lane = 0u; lane < 8u; ++lane) {
        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t j = 0u; j < b_cnt; ++j) piv0[j] = sb[(static_cast<size_t>(r_piv + j) << 3u) + lane];
        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t j = b_cnt; j < 64u; ++j) piv0[j] = 0ULL;

        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t nb = 0u; nb < n_nib; ++nb) {
            const uint32_t bo = nb << 2u;
            nib_p[nb][0] = 0ULL;
            OCELOT_SYNC_NO_AUTOVEC
            for (uint32_t m = 1u; m < 16u; ++m) {
                nib_p[nb][m] = nib_p[nb][m & (m - 1u)] ^ piv0[bo + sync_ctz32(m)];
            }
        }
        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t j = 0u; j < b_cnt; ++j) {
            const uint64_t t = inv_T[j];
            uint64_t acc = 0ULL;
            OCELOT_SYNC_NO_AUTOVEC
            for (uint32_t nb = 0u; nb < n_nib; ++nb) {
                acc ^= nib_p[nb][(t >> (nb << 2u)) & 15ULL];
            }
            piv0[j] = acc;
            sb[(static_cast<size_t>(r_piv + j) << 3u) + lane] = acc;
        }
        if (nz_cnt == 0u) continue;

        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t s = 0u; s < 16u; ++s) {
            const uint32_t bo = s << 2u;
            tab4[s][0] = 0ULL;
            OCELOT_SYNC_NO_AUTOVEC
            for (uint32_t m = 1u; m < 16u; ++m) {
                const uint32_t prev = m & (m - 1u);
                const int8_t j = bit_to_j[bo + sync_ctz32(m)];
                tab4[s][m] = (j >= 0) ? (tab4[s][prev] ^ piv0[static_cast<unsigned>(j)]) : tab4[s][prev];
            }
        }
        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t idx = 0u; idx < nz_cnt; ++idx) {
            const uint64_t rw0 = nz_w[idx];
            uint64_t& dst = sb[(static_cast<size_t>(nz_r[idx]) << 3u) + lane];
            uint64_t acc = dst;
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned s = 0u; s < 16u; s += 4u) {
                acc ^= tab4[s + 0u][(rw0 >> ((s + 0u) * 4u)) & 15ULL]
                     ^ tab4[s + 1u][(rw0 >> ((s + 1u) * 4u)) & 15ULL]
                     ^ tab4[s + 2u][(rw0 >> ((s + 2u) * 4u)) & 15ULL]
                     ^ tab4[s + 3u][(rw0 >> ((s + 3u) * 4u)) & 15ULL];
            }
            dst = acc;
        }
    }
#endif
}

/* ==========================================================================
 * Slot 13: `tu_sync_binary_factor` (Slab-Major M4RI Factorization, .su <= 2.5 KiB!)
 * ========================================================================== */

struct SyncParSlabSweepCtx {
    uint64_t*       mat;
    uint32_t        nrows;
    uint32_t        s_start;
    uint32_t        n_slabs;
    uint32_t        r_piv;
    uint32_t        b_cnt;
    const uint64_t* inv_T;
    const int8_t*   bit_to_j;
    const uint16_t* nz_r;
    const uint64_t* ow;
    uint32_t        nz_cnt;
};

static void sync_m4ri_par_slab_body(
    void* raw, uint32_t wid, uint32_t n_w, uint8_t* gmat, uint8_t* grhs) noexcept
{
    const SyncParSlabSweepCtx* const c = static_cast<const SyncParSlabSweepCtx*>(raw);
    const uint32_t sb_beg = (c->n_slabs * wid) / n_w;
    const uint32_t sb_end = (c->n_slabs * (wid + 1u)) / n_w;
    for (uint32_t si = sb_beg; si < sb_end; ++si) {
        sync_m4ri_sweep_slab(
            sync_slab_row_ptr(c->mat, c->nrows, c->s_start + si, 0u),
            c->r_piv, c->b_cnt, c->inv_T, c->bit_to_j, c->nz_r, c->ow, c->nz_cnt,
            gmat, grhs);
    }
}

OCELOT_NOINLINE static uint32_t sync_m4ri_find_pivot_cw(
    const uint64_t* cw, uint32_t nrows, uint32_t dst_r, uint64_t bit) noexcept
{
    uint32_t r = dst_r;
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512)
    const __m512i vbit = _mm512_set1_epi64(static_cast<long long>(bit));
    for (; r + 8u <= nrows; r += 8u) {
        const __mmask8 mk = _mm512_test_epi64_mask(_mm512_loadu_si512(cw + r), vbit);
        if (mk != 0u) return r + sync_ctz32(mk);
    }
#endif
    OCELOT_SYNC_NO_AUTOVEC
    for (; r < nrows; ++r) {
        if ((cw[r] & bit) != 0ULL) return r;
    }
    return UINT32_MAX;
}

OCELOT_NOINLINE static void sync_m4ri_elim_cw(
    uint64_t* cw, uint32_t nrows, uint32_t ru, uint64_t bit, uint64_t red_x) noexcept
{
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512)
    const __m512i vbit = _mm512_set1_epi64(static_cast<long long>(bit));
    const __m512i vred = _mm512_set1_epi64(static_cast<long long>(red_x));
    for (; ru + 8u <= nrows; ru += 8u) {
        const __m512i v = _mm512_loadu_si512(cw + ru);
        const __mmask8 mk = _mm512_test_epi64_mask(v, vbit);
        if (mk != 0u) _mm512_storeu_si512(cw + ru, _mm512_mask_xor_epi64(v, mk, v, vred));
    }
#elif defined(OCELOT_SYNC_ISA_AVX2_GFNI) || defined(OCELOT_SYNC_ISA_AVX2)
    const __m256i vbit = _mm256_set1_epi64x(static_cast<long long>(bit));
    const __m256i vred = _mm256_set1_epi64x(static_cast<long long>(red_x));
    for (; ru + 4u <= nrows; ru += 4u) {
        const __m256i v  = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(cw + ru));
        const __m256i eq = _mm256_cmpeq_epi64(_mm256_and_si256(v, vbit), vbit);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(cw + ru), _mm256_xor_si256(v, _mm256_and_si256(eq, vred)));
    }
#elif defined(OCELOT_SYNC_ISA_NEON_V80) || defined(OCELOT_SYNC_ISA_NEON_PMULL)
#if defined(OCELOT_SVE2) && defined(OCELOT_SYNC_ISA_NEON_PMULL)
    if (ru < nrows && nrows - ru >= 64u && ocelot_sve2::available())
        return ocelot_sve2::eliminate(cw + ru, nrows - ru, bit, red_x);
#endif
    const uint64x2_t vbit = vdupq_n_u64(bit);
    const uint64x2_t vred = vdupq_n_u64(red_x);
    OCELOT_SYNC_NO_AUTOVEC
    for (; ru + 2u <= nrows; ru += 2u) {
        const uint64x2_t v = vld1q_u64(cw + ru);
        const uint64x2_t mk = vtstq_u64(v, vbit);
        vst1q_u64(cw + ru, veorq_u64(v, vandq_u64(mk, vred)));
    }
#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    const v128_t vbit = wasm_u64x2_splat(bit);
    const v128_t vred = wasm_u64x2_splat(red_x);
    for (; ru + 2u <= nrows; ru += 2u) {
        const v128_t v = wasm_v128_load(cw + ru);
        const v128_t mk = wasm_i64x2_eq(wasm_v128_and(v, vbit), vbit);
        wasm_v128_store(cw + ru, wasm_v128_xor(v, wasm_v128_and(mk, vred)));
    }
#endif
    OCELOT_SYNC_NO_AUTOVEC
    for (; ru < nrows; ++ru) {
        if ((cw[ru] & bit) != 0ULL) cw[ru] ^= red_x;
    }
}

#if defined(__GNUC__) && !defined(__clang__)
__attribute__((optimize("no-tree-vectorize")))
#endif
OCELOT_NOINLINE static uint32_t tu_sync_binary_factor(
    OcelotSyncBinarySystem* sys,
    OcelotSyncKernelScratch* scratch) noexcept
{
    sys->rank = 0u;
    const uint32_t nrows    = sys->nrows;
    const uint32_t ncols    = sys->ncols;
    const uint32_t stride64 = sys->stride64;
    if (nrows == 0u) return 1u;
    if (ncols == 0u) {
        if (nrows > 8192u) return 0u;
        const uint32_t nb = sys->pv_bytes + (sys->stateless ? 1u : 0u);
        const uint32_t chk_b = (nb < 32u) ? nb : 32u;
        for (uint32_t r = 0u; r < nrows; ++r) {
            for (uint32_t b = 0u; b < chk_b; ++b) {
                if (sys->rhs[r].b[b] != 0u) return 0u;
            }
        }
        return 1u;
    }
    sys->rank = 0u;
    if (stride64 > 128u || (stride64 & 7u) != 0u || ncols > stride64 * 64u || nrows > 8192u) return 0u;

    uint64_t* const         mat = sys->mat;
    OcelotSyncRhs256* const rhs = sys->rhs;
    uint32_t* const         out_piv_col = sys->piv_cols;
    const uint32_t n_words     = (ncols + 63u) >> 6u;
    const uint32_t total_slabs = stride64 >> 3u;
    const bool     narrow_rhs  = (sys->pv_bytes <= 2u && sys->stateless == 0u);

    uint64_t* const cw   = scratch->cur_w0;
    uint64_t* const ow   = scratch->orig_w0;
    uint16_t* const nz_r = scratch->nz_r;

    uint32_t r_piv    = 0u;
    uint32_t out_rank = 0u;

    /* Keep pivot metadata in upper arena scratch (`gray_rhs_bytes + 20480`, 100% disjoint from tab6 & nib_p!) */
    uint8_t* const  pmeta    = scratch->gray_rhs_bytes + 20480u;
    uint64_t* const piv_w    = reinterpret_cast<uint64_t*>(pmeta);
    uint64_t* const inv_T    = reinterpret_cast<uint64_t*>(pmeta + 512u);
    int8_t* const   bit_to_j = reinterpret_cast<int8_t*>(pmeta + 1024u);

    for (uint32_t w0 = 0u; w0 < n_words && r_piv < nrows; ++w0) {
        const uint32_t c_lo    = w0 << 6u;
        const uint32_t c_hi    = (c_lo + 64u < ncols) ? (c_lo + 64u) : ncols;
        const uint32_t s_start = w0 >> 3u;
        const uint32_t lane0   = w0 & 7u;
        const uint64_t* const s0_col = sync_slab_row_ptr(mat, nrows, s_start, 0u) + lane0;

        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t r = r_piv; r < nrows; ++r) {
            const uint64_t v = s0_col[static_cast<size_t>(r) << 3u];
            cw[r] = v;
            ow[r] = v;
        }

        memset(bit_to_j, -1, 64u);
        uint64_t pmask = 0ULL;
        uint32_t b_cnt = 0u;

        for (uint32_t c = c_lo; c < c_hi && (r_piv + b_cnt) < nrows; ++c) {
            const uint32_t cb    = c & 63u;
            const uint64_t bit   = 1ULL << cb;
            const uint32_t dst_r = r_piv + b_cnt;
            const uint32_t found = sync_m4ri_find_pivot_cw(cw, nrows, dst_r, bit);
            if (found == UINT32_MAX) continue;

            if (found != dst_r) {
                for (uint32_t si = s_start; si < total_slabs; ++si) {
                    sync_slab64_swap(sync_slab_row_ptr(mat, nrows, si, dst_r),
                                     sync_slab_row_ptr(mat, nrows, si, found));
                }
                sync_rhs256_swap(rhs[dst_r], rhs[found]);
                const uint64_t tc = cw[dst_r]; cw[dst_r] = cw[found]; cw[found] = tc;
                const uint64_t to = ow[dst_r]; ow[dst_r] = ow[found]; ow[found] = to;
            }

            const uint64_t red_x = cw[dst_r];
            sync_m4ri_elim_cw(cw, nrows, dst_r + 1u, bit, red_x);

            uint64_t m = ow[dst_r] & pmask;
            uint64_t comb = 1ULL << b_cnt;
            while (m != 0ULL) {
                const uint32_t b = sync_ctz64(m);
                m &= (m - 1ULL);
                comb ^= inv_T[static_cast<unsigned>(bit_to_j[b])];
            }
            OCELOT_SYNC_NO_AUTOVEC
            for (uint32_t j = 0u; j < b_cnt; ++j) {
                if ((piv_w[j] & bit) != 0ULL) {
                    piv_w[j] ^= red_x;
                    inv_T[j] ^= comb;
                }
            }
            piv_w[b_cnt] = red_x;
            inv_T[b_cnt] = comb;
            bit_to_j[cb] = static_cast<int8_t>(b_cnt);
            pmask |= bit;
            out_piv_col[out_rank + b_cnt] = c;
            ++b_cnt;
        }

        if (b_cnt == 0u) continue;
        const uint32_t r_after  = r_piv + b_cnt;
        const uint32_t rem_rows = (r_after < nrows) ? (nrows - r_after) : 0u;

        /* RHS pivot transform + below-pivot RHS sweep using arena `scratch->gray_rhs_bytes` (0 stack tables!) */
        uint32_t nz_cnt = 0u;
        if (narrow_rhs) {
            uint16_t* const orig_r16 = reinterpret_cast<uint16_t*>(pmeta + 1152u);
            uint16_t* const piv_r16  = reinterpret_cast<uint16_t*>(pmeta + 1280u);
            OCELOT_SYNC_NO_AUTOVEC
            for (uint32_t j = 0u; j < b_cnt; ++j) memcpy(&orig_r16[j], rhs[r_piv + j].b, 2u);
            OCELOT_SYNC_NO_AUTOVEC
            for (uint32_t j = 0u; j < b_cnt; ++j) {
                uint64_t t = inv_T[j];
                uint16_t acc = 0u;
                while (t != 0ULL) {
                    acc ^= orig_r16[sync_ctz64(t)];
                    t &= (t - 1ULL);
                }
                piv_r16[j] = acc;
                memcpy(rhs[r_piv + j].b, &acc, 2u);
            }
            if (rem_rows >= 32u) {
                uint16_t (* const nib_r16)[16] = reinterpret_cast<uint16_t (*)[16]>(scratch->gray_rhs_bytes);
                OCELOT_SYNC_NO_AUTOVEC
                for (uint32_t s = 0u; s < 16u; ++s) {
                    const uint32_t bo = s << 2u;
                    nib_r16[s][0] = 0u;
                    OCELOT_SYNC_NO_AUTOVEC
                    for (uint32_t m = 1u; m < 16u; ++m) {
                        const int8_t j = bit_to_j[bo + sync_ctz32(m)];
                        nib_r16[s][m] = static_cast<uint16_t>(nib_r16[s][m & (m - 1u)] ^ ((j >= 0) ? piv_r16[static_cast<unsigned>(j)] : 0u));
                    }
                }
                for (uint32_t r = r_after; r < nrows; ++r) {
                    const uint64_t rw0 = ow[r] & pmask;
                    if (rw0 == 0ULL) continue;
                    nz_r[nz_cnt] = static_cast<uint16_t>(r);
                    ow[nz_cnt++] = rw0;
                    uint16_t vr = 0u;
                    memcpy(&vr, rhs[r].b, 2u);
                    OCELOT_SYNC_NO_AUTOVEC
                    for (uint32_t s = 0u; s < 16u; s += 4u) {
                        vr ^= static_cast<uint16_t>(
                              nib_r16[s + 0u][(rw0 >> ((s + 0u) * 4u)) & 15ULL]
                            ^ nib_r16[s + 1u][(rw0 >> ((s + 1u) * 4u)) & 15ULL]
                            ^ nib_r16[s + 2u][(rw0 >> ((s + 2u) * 4u)) & 15ULL]
                            ^ nib_r16[s + 3u][(rw0 >> ((s + 3u) * 4u)) & 15ULL]);
                    }
                    memcpy(rhs[r].b, &vr, 2u);
                }
            } else {
                for (uint32_t r = r_after; r < nrows; ++r) {
                    uint64_t rw0 = ow[r] & pmask;
                    if (rw0 == 0ULL) continue;
                    nz_r[nz_cnt] = static_cast<uint16_t>(r);
                    ow[nz_cnt++] = rw0;
                    uint16_t vr = 0u;
                    memcpy(&vr, rhs[r].b, 2u);
                    while (rw0 != 0ULL) {
                        const int8_t j = bit_to_j[sync_ctz64(rw0)];
                        rw0 &= (rw0 - 1ULL);
                        if (j >= 0) vr ^= piv_r16[static_cast<unsigned>(j)];
                    }
                    memcpy(rhs[r].b, &vr, 2u);
                }
            }
        } else {
            /* Store `orig_r[64]` and `piv_r[64]` in `scratch->gray_mat_bytes` (4 KiB <= 45 KiB!) */
            OcelotSyncRhs256* const orig_r = reinterpret_cast<OcelotSyncRhs256*>(scratch->gray_mat_bytes);
            OcelotSyncRhs256* const piv_r  = orig_r + 64u;
            OCELOT_SYNC_NO_AUTOVEC
            for (uint32_t j = 0u; j < b_cnt; ++j) sync_rhs256_copy(orig_r[j], rhs[r_piv + j]);
            OCELOT_SYNC_NO_AUTOVEC
            for (uint32_t j = 0u; j < b_cnt; ++j) {
                uint64_t t = inv_T[j];
                sync_rhs256_zero(piv_r[j]);
                while (t != 0ULL) {
                    sync_rhs256_xor(piv_r[j], orig_r[sync_ctz64(t)]);
                    t &= (t - 1ULL);
                }
                sync_rhs256_copy(rhs[r_piv + j], piv_r[j]);
            }
            if (rem_rows >= 32u) {
                OcelotSyncRhs256 (* const nib_rhs)[16] = reinterpret_cast<OcelotSyncRhs256 (*)[16]>(scratch->gray_rhs_bytes);
                OCELOT_SYNC_NO_AUTOVEC
                for (uint32_t s = 0u; s < 16u; ++s) {
                    const uint32_t bo = s << 2u;
                    sync_rhs256_zero(nib_rhs[s][0]);
                    OCELOT_SYNC_NO_AUTOVEC
                    for (uint32_t m = 1u; m < 16u; ++m) {
                        const uint32_t prev = m & (m - 1u);
                        const int8_t j = bit_to_j[bo + sync_ctz32(m)];
                        sync_rhs256_copy(nib_rhs[s][m], nib_rhs[s][prev]);
                        if (j >= 0) sync_rhs256_xor(nib_rhs[s][m], piv_r[static_cast<unsigned>(j)]);
                    }
                }
                for (uint32_t r = r_after; r < nrows; ++r) {
                    const uint64_t rw0 = ow[r] & pmask;
                    if (rw0 == 0ULL) continue;
                    nz_r[nz_cnt] = static_cast<uint16_t>(r);
                    ow[nz_cnt++] = rw0;
                    sync_rhs256_xor_nib16(rhs[r], nib_rhs, rw0);
                }
            } else {
                for (uint32_t r = r_after; r < nrows; ++r) {
                    uint64_t rw0 = ow[r] & pmask;
                    if (rw0 == 0ULL) continue;
                    nz_r[nz_cnt] = static_cast<uint16_t>(r);
                    ow[nz_cnt++] = rw0;
                    while (rw0 != 0ULL) {
                        const int8_t j = bit_to_j[sync_ctz64(rw0)];
                        rw0 &= (rw0 - 1ULL);
                        if (j >= 0) sync_rhs256_xor(rhs[r], piv_r[static_cast<unsigned>(j)]);
                    }
                }
            }
        }

        const uint32_t n_slabs = total_slabs - s_start;
        if (scratch->par_max_workers > 1u && scratch->par_run_slabs != nullptr &&
            n_slabs >= 2u && static_cast<uint64_t>(nz_cnt) * n_slabs >= 1536ULL) {
            SyncParSlabSweepCtx* const pctx = reinterpret_cast<SyncParSlabSweepCtx*>(pmeta + 1408u);
            pctx->mat      = mat;
            pctx->nrows    = nrows;
            pctx->s_start  = s_start;
            pctx->n_slabs  = n_slabs;
            pctx->r_piv    = r_piv;
            pctx->b_cnt    = b_cnt;
            pctx->inv_T    = inv_T;
            pctx->bit_to_j = bit_to_j;
            pctx->nz_r     = nz_r;
            pctx->ow       = ow;
            pctx->nz_cnt   = nz_cnt;
            const uint32_t nw = (n_slabs < scratch->par_max_workers) ? n_slabs : scratch->par_max_workers;
            if (!scratch->par_run_slabs(scratch->par_owner, nw, sync_m4ri_par_slab_body, pctx)) {
                return 0u;
            }
        } else {
            for (uint32_t si = 0u; si < n_slabs; ++si) {
                sync_m4ri_sweep_slab(
                    sync_slab_row_ptr(mat, nrows, s_start + si, 0u),
                    r_piv, b_cnt, inv_T, bit_to_j, nz_r, ow, nz_cnt,
                    scratch->gray_mat_bytes, scratch->gray_rhs_bytes);
            }
        }

        out_rank += b_cnt;
        r_piv = r_after;
    }

    sys->rank = out_rank;
    for (uint32_t r = out_rank; r < nrows; ++r) {
        if (!sync_rhs256_is_zero(rhs[r])) return 0u;
    }
    return 1u;
}

/* ==========================================================================
 * Slot 14: `tu_sync_binary_backsub` (Arena-Backed Local & Global Core Backsub, .su <= 2 KiB!)
 * ========================================================================== */

OCELOT_NOINLINE static void sync_backsub_core_impl(
    const OcelotSyncBinarySystem* sys,
    OcelotSyncBinarySolution* sol,
    OcelotSyncKernelScratch* scratch) noexcept
{
    const uint64_t* const   mat       = sys->mat;
    const uint32_t          pitch     = sys->nrows;
    OcelotSyncRhs256* const row_rhs   = sys->rhs;
    const uint32_t          rank      = sys->rank;
    const uint32_t          ncols     = sys->ncols;
    const uint32_t* const   piv_cols  = sys->piv_cols;
    const uint32_t* const   free_cols = sol->free_cols;
    const uint32_t          nu        = sol->nullity;
    OcelotSyncRhs256* const out_z0    = sol->item_v0;
    uint16_t* const         out_zmask = sol->out_zmask;
    uint16_t* const         row_zmask = reinterpret_cast<uint16_t*>(scratch->row_aux64);

    for (uint32_t c = 0u; c < ncols; ++c) {
        sync_rhs256_zero(out_z0[c]);
        out_zmask[c] = 0u;
    }
    for (uint32_t k = 0u; k < nu; ++k) {
        out_zmask[free_cols[k]] = static_cast<uint16_t>(1u << k);
    }
    if (rank == 0u || ncols == 0u) return;

    memset(row_zmask, 0, static_cast<size_t>(rank) * sizeof(uint16_t));
    /* `bv0[4][256]` (32,768 B) + `bzm[4][256]` (2,048 B) = 34,816 B <= 45,056 B in `scratch->gray_mat_bytes`! */
    OcelotSyncRhs256 (* const bv0)[256] = reinterpret_cast<OcelotSyncRhs256 (*)[256]>(scratch->gray_mat_bytes);
    uint16_t (* const bzm)[256]         = reinterpret_cast<uint16_t (*)[256]>(scratch->gray_mat_bytes + 32768u);

    const int32_t last_w = static_cast<int32_t>((ncols - 1u) >> 6u);
    int32_t r_ptr = static_cast<int32_t>(rank) - 1;

    for (int32_t w = last_w; w >= 0; --w) {
        const uint32_t wu     = static_cast<uint32_t>(w);
        const uint32_t c_base     = wu << 6u;
        const uint32_t c_lim      = (c_base + 64u < ncols) ? (c_base + 64u) : ncols;
        const uint32_t valid_bits = c_lim - c_base;
        const uint64_t word_mask  = (valid_bits >= 64u) ? ~0ULL : ((1ULL << valid_bits) - 1ULL);
        const uint64_t* const sw_col = sync_slab_row_ptr(mat, pitch, wu >> 3u, 0u) + (wu & 7u);

        while (r_ptr >= 0 && static_cast<int32_t>(piv_cols[r_ptr] >> 6u) == w) {
            const uint32_t r   = static_cast<uint32_t>(r_ptr);
            const uint32_t piv = piv_cols[r];
            const uint32_t bit = piv & 63u;
            uint64_t rem = (bit == 63u) ? 0ULL : ((sw_col[static_cast<size_t>(r) << 3u] & word_mask) & (~0ULL << (bit + 1u)));
            OcelotSyncRhs256 acc_v = row_rhs[r];
            uint16_t acc_z = row_zmask[r];
            while (rem != 0ULL) {
                const uint32_t b = sync_ctz64(rem);
                rem &= (rem - 1ULL);
                sync_rhs256_xor(acc_v, out_z0[c_base + b]);
                acc_z ^= out_zmask[c_base + b];
            }
            out_z0[piv]    = acc_v;
            out_zmask[piv] = acc_z;
            --r_ptr;
        }
        if (r_ptr < 0) break;

        if (r_ptr < 32) {
            for (int32_t r = 0; r <= r_ptr; ++r) {
                uint64_t x = sw_col[static_cast<size_t>(static_cast<uint32_t>(r)) << 3u];
                if (x == 0ULL) continue;
                OcelotSyncRhs256 av = row_rhs[r];
                uint16_t az = row_zmask[r];
                while (x != 0ULL) {
                    const uint32_t b = sync_ctz64(x);
                    x &= (x - 1ULL);
                    if (c_base + b < c_lim) {
                        sync_rhs256_xor(av, out_z0[c_base + b]);
                        az ^= out_zmask[c_base + b];
                    }
                }
                row_rhs[r]   = av;
                row_zmask[r] = az;
            }
            continue;
        }

        for (uint32_t half = 0u; half < 2u; ++half) {
            const uint32_t h_off = c_base + half * 32u;
            if (h_off >= c_lim) break;
            for (uint32_t by = 0u; by < 4u; ++by) {
                sync_rhs256_zero(bv0[by][0]);
                bzm[by][0] = 0u;
                const uint32_t cb = h_off + (by << 3u);
                for (uint32_t m = 1u; m < 256u; ++m) {
                    const uint32_t lsb  = sync_ctz32(m);
                    const uint32_t prev = m & (m - 1u);
                    OcelotSyncRhs256 vv = bv0[by][prev];
                    uint16_t zm = bzm[by][prev];
                    if (cb + lsb < c_lim) {
                        sync_rhs256_xor(vv, out_z0[cb + lsb]);
                        zm ^= out_zmask[cb + lsb];
                    }
                    bv0[by][m] = vv;
                    bzm[by][m] = zm;
                }
            }
            const uint32_t sh = half * 32u;
            for (int32_t r = 0; r <= r_ptr; ++r) {
                const uint32_t x = static_cast<uint32_t>(sw_col[static_cast<size_t>(static_cast<uint32_t>(r)) << 3u] >> sh);
                if (x == 0u) continue;
                const uint8_t b0 = static_cast<uint8_t>(x);
                const uint8_t b1 = static_cast<uint8_t>(x >> 8u);
                const uint8_t b2 = static_cast<uint8_t>(x >> 16u);
                const uint8_t b3 = static_cast<uint8_t>(x >> 24u);
#if defined(OCELOT_SYNC_ISA_NEON_SHA3)
                uint8x16_t r0 = vld1q_u8(row_rhs[r].b);
                uint8x16_t r1 = vld1q_u8(row_rhs[r].b + 16);
                r0 = veor3q_u8(r0, vld1q_u8(bv0[0][b0].b),      vld1q_u8(bv0[1][b1].b));
                r1 = veor3q_u8(r1, vld1q_u8(bv0[0][b0].b + 16), vld1q_u8(bv0[1][b1].b + 16));
                r0 = veor3q_u8(r0, vld1q_u8(bv0[2][b2].b),      vld1q_u8(bv0[3][b3].b));
                r1 = veor3q_u8(r1, vld1q_u8(bv0[2][b2].b + 16), vld1q_u8(bv0[3][b3].b + 16));
                vst1q_u8(row_rhs[r].b,      r0);
                vst1q_u8(row_rhs[r].b + 16, r1);
#else
                sync_rhs256_xor(row_rhs[r], bv0[0][b0]);
                sync_rhs256_xor(row_rhs[r], bv0[1][b1]);
                sync_rhs256_xor(row_rhs[r], bv0[2][b2]);
                sync_rhs256_xor(row_rhs[r], bv0[3][b3]);
#endif
                row_zmask[r] ^= static_cast<uint16_t>(bzm[0][b0] ^ bzm[1][b1] ^ bzm[2][b2] ^ bzm[3][b3]);
            }
        }
    }
}

OCELOT_NOINLINE static void tu_sync_binary_backsub(
    const OcelotSyncBinarySystem* sys,
    OcelotSyncBinarySolution* sol,
    OcelotSyncKernelScratch* scratch) noexcept
{
    if (sol->is_core != 0u) {
        sync_backsub_core_impl(sys, sol, scratch);
        return;
    }

    const uint64_t* const   mat           = sys->mat;
    const uint32_t          pitch         = sys->nrows;
    OcelotSyncRhs256* const row_rhs       = sys->rhs;
    const uint32_t          rank          = sys->rank;
    const uint32_t          n_g           = sys->ncols;
    const uint32_t* const   piv_cols      = sys->piv_cols;
    const uint32_t* const   free_cols     = sol->free_cols;
    const uint32_t          c_g           = sol->nullity;
    const uint64_t* const   grp_items64_g = sol->grp_items64;
    OcelotSyncRhs256* const item_v0       = sol->item_v0;
    uint64_t* const         item_ng2      = sol->item_ng2;
    uint64_t* const         item_ng_hi_g  = sol->item_ng_hi;
    uint64_t* const         row_ng        = scratch->row_aux64;

    for (uint32_t c = 0u; c < n_g; ++c) {
        const uint32_t idx = static_cast<uint32_t>(grp_items64_g[c]) & 0xFFFFFu;
        sync_rhs256_zero(item_v0[idx]);
        item_ng2[static_cast<size_t>(idx) * 2u + 0u] = 0ULL;
        item_ng2[static_cast<size_t>(idx) * 2u + 1u] = 0ULL;
        if (item_ng_hi_g) {
            item_ng_hi_g[static_cast<size_t>(c) * 2u + 0u] = 0ULL;
            item_ng_hi_g[static_cast<size_t>(c) * 2u + 1u] = 0ULL;
        }
    }
    for (uint32_t k = 0u; k < c_g; ++k) {
        const uint32_t fc  = free_cols[k];
        const uint32_t idx = static_cast<uint32_t>(grp_items64_g[fc]) & 0xFFFFFu;
        if (k < 128u) {
            item_ng2[static_cast<size_t>(idx) * 2u + (k >> 6u)] = (1ULL << (k & 63u));
        } else if (item_ng_hi_g) {
            item_ng_hi_g[static_cast<size_t>(fc) * 2u + ((k - 128u) >> 6u)] = (1ULL << (k & 63u));
        }
    }
    if (rank == 0u || n_g == 0u) return;

    const bool narrow_rhs = (sys->pv_bytes <= 2u && sys->stateless == 0u);
    const bool fit128     = (c_g <= 128u);
    const uint32_t ng_words = fit128 ? 2u : 4u;
    memset(row_ng, 0, static_cast<size_t>(rank) * ng_words * sizeof(uint64_t));

    /* Arena-backed nibble tables in `scratch->gray_mat_bytes` (`<= 17 KiB`, 0 stack tables!) */
    OcelotSyncRhs256 (* const nib_v0)[16] = reinterpret_cast<OcelotSyncRhs256 (*)[16]>(scratch->gray_mat_bytes);         /* 8,192 B */
    uint64_t (* const nib_ng)[16][4]      = reinterpret_cast<uint64_t (*)[16][4]>(scratch->gray_mat_bytes + 8192u);      /* 8,192 B */
    uint16_t (* const nib_v16)[16]        = reinterpret_cast<uint16_t (*)[16]>(scratch->gray_mat_bytes + 16384u);        /*   512 B */

    const int32_t last_w = static_cast<int32_t>((n_g - 1u) >> 6u);
    int32_t r_ptr = static_cast<int32_t>(rank) - 1;

    for (int32_t w = last_w; w >= 0; --w) {
        const uint32_t wu     = static_cast<uint32_t>(w);
        const uint32_t c_base     = wu << 6u;
        const uint32_t c_lim      = (c_base + 64u < n_g) ? (c_base + 64u) : n_g;
        const uint32_t valid_bits = c_lim - c_base;
        const uint64_t word_mask  = (valid_bits >= 64u) ? ~0ULL : ((1ULL << valid_bits) - 1ULL);
        const uint64_t* const sw_col = sync_slab_row_ptr(mat, pitch, wu >> 3u, 0u) + (wu & 7u);

        while (r_ptr >= 0 && static_cast<int32_t>(piv_cols[r_ptr] >> 6u) == w) {
            const uint32_t r   = static_cast<uint32_t>(r_ptr);
            const uint32_t piv = piv_cols[r];
            const uint32_t bit = piv & 63u;
            uint64_t rem = (bit == 63u) ? 0ULL : ((sw_col[static_cast<size_t>(r) << 3u] & word_mask) & (~0ULL << (bit + 1u)));
            OcelotSyncRhs256 acc_v = row_rhs[r];
            uint64_t* const rn = row_ng + static_cast<size_t>(r) * ng_words;
            uint64_t an0 = rn[0], an1 = rn[1];
            uint64_t an2 = fit128 ? 0ULL : rn[2];
            uint64_t an3 = fit128 ? 0ULL : rn[3];
            while (rem != 0ULL) {
                const uint32_t b = sync_ctz64(rem);
                rem &= (rem - 1ULL);
                const uint32_t col   = c_base + b;
                const uint32_t j_idx = static_cast<uint32_t>(grp_items64_g[col]) & 0xFFFFFu;
                sync_rhs256_xor(acc_v, item_v0[j_idx]);
                an0 ^= item_ng2[static_cast<size_t>(j_idx) * 2u + 0u];
                an1 ^= item_ng2[static_cast<size_t>(j_idx) * 2u + 1u];
                if (!fit128 && item_ng_hi_g) {
                    an2 ^= item_ng_hi_g[static_cast<size_t>(col) * 2u + 0u];
                    an3 ^= item_ng_hi_g[static_cast<size_t>(col) * 2u + 1u];
                }
            }
            const uint32_t p_idx = static_cast<uint32_t>(grp_items64_g[piv]) & 0xFFFFFu;
            item_v0[p_idx] = acc_v;
            item_ng2[static_cast<size_t>(p_idx) * 2u + 0u] = an0;
            item_ng2[static_cast<size_t>(p_idx) * 2u + 1u] = an1;
            if (!fit128 && item_ng_hi_g) {
                item_ng_hi_g[static_cast<size_t>(piv) * 2u + 0u] = an2;
                item_ng_hi_g[static_cast<size_t>(piv) * 2u + 1u] = an3;
            }
            --r_ptr;
        }
        if (r_ptr < 0) break;

        if (r_ptr < 28) {
            for (int32_t r = 0; r <= r_ptr; ++r) {
                uint64_t x = sw_col[static_cast<size_t>(static_cast<uint32_t>(r)) << 3u];
                if (x == 0ULL) continue;
                OcelotSyncRhs256 av = row_rhs[r];
                uint64_t* const rn = row_ng + static_cast<size_t>(static_cast<uint32_t>(r)) * ng_words;
                while (x != 0ULL) {
                    const uint32_t b = sync_ctz64(x);
                    x &= (x - 1ULL);
                    const uint32_t col = c_base + b;
                    if (col < c_lim) {
                        const uint32_t j_idx = static_cast<uint32_t>(grp_items64_g[col]) & 0xFFFFFu;
                        sync_rhs256_xor(av, item_v0[j_idx]);
                        rn[0] ^= item_ng2[static_cast<size_t>(j_idx) * 2u + 0u];
                        rn[1] ^= item_ng2[static_cast<size_t>(j_idx) * 2u + 1u];
                        if (!fit128 && item_ng_hi_g) {
                            rn[2] ^= item_ng_hi_g[static_cast<size_t>(col) * 2u + 0u];
                            rn[3] ^= item_ng_hi_g[static_cast<size_t>(col) * 2u + 1u];
                        }
                    }
                }
                row_rhs[r] = av;
            }
            continue;
        }

        /* Build 16x16 nibble Gray table for columns [c_base .. c_lim - 1] */
        for (uint32_t s = 0u; s < 16u; ++s) {
            const uint32_t cb = c_base + (s << 2u);
            nib_ng[s][0][0] = 0ULL; nib_ng[s][0][1] = 0ULL; nib_ng[s][0][2] = 0ULL; nib_ng[s][0][3] = 0ULL;
            if (narrow_rhs) nib_v16[s][0] = 0u;
            else            sync_rhs256_zero(nib_v0[s][0]);

            for (uint32_t m = 1u; m < 16u; ++m) {
                const uint32_t lsb  = sync_ctz32(m);
                const uint32_t prev = m & (m - 1u);
                const uint32_t col  = cb + lsb;
                nib_ng[s][m][0] = nib_ng[s][prev][0];
                nib_ng[s][m][1] = nib_ng[s][prev][1];
                nib_ng[s][m][2] = nib_ng[s][prev][2];
                nib_ng[s][m][3] = nib_ng[s][prev][3];
                if (narrow_rhs) nib_v16[s][m] = nib_v16[s][prev];
                else            nib_v0[s][m]  = nib_v0[s][prev];

                if (col < c_lim) {
                    const uint32_t j_idx = static_cast<uint32_t>(grp_items64_g[col]) & 0xFFFFFu;
                    nib_ng[s][m][0] ^= item_ng2[static_cast<size_t>(j_idx) * 2u + 0u];
                    nib_ng[s][m][1] ^= item_ng2[static_cast<size_t>(j_idx) * 2u + 1u];
                    if (!fit128 && item_ng_hi_g) {
                        nib_ng[s][m][2] ^= item_ng_hi_g[static_cast<size_t>(col) * 2u + 0u];
                        nib_ng[s][m][3] ^= item_ng_hi_g[static_cast<size_t>(col) * 2u + 1u];
                    }
                    if (narrow_rhs) {
                        uint16_t iv = 0u;
                        memcpy(&iv, item_v0[j_idx].b, 2u);
                        nib_v16[s][m] ^= iv;
                    } else {
                        sync_rhs256_xor(nib_v0[s][m], item_v0[j_idx]);
                    }
                }
            }
        }

        for (int32_t r = 0; r <= r_ptr; ++r) {
            const uint64_t x = sw_col[static_cast<size_t>(static_cast<uint32_t>(r)) << 3u];
            if (x == 0ULL) continue;
            uint64_t* const rn = row_ng + static_cast<size_t>(static_cast<uint32_t>(r)) * ng_words;
            uint64_t n0 = rn[0], n1 = rn[1];
            if (narrow_rhs) {
                uint16_t vr = 0u;
                memcpy(&vr, row_rhs[r].b, 2u);
                OCELOT_SYNC_NO_AUTOVEC
                for (uint32_t s = 0u; s < 16u; ++s) {
                    const uint32_t nb = static_cast<uint32_t>((x >> (s * 4u)) & 15ULL);
                    vr ^= nib_v16[s][nb];
                    n0 ^= nib_ng[s][nb][0];
                    n1 ^= nib_ng[s][nb][1];
                }
                memcpy(row_rhs[r].b, &vr, 2u);
            } else {
#if defined(OCELOT_SYNC_ISA_NEON_SHA3)
                uint8x16_t vr0 = vld1q_u8(row_rhs[r].b);
                uint8x16_t vr1 = vld1q_u8(row_rhs[r].b + 16);
                OCELOT_SYNC_NO_AUTOVEC
                for (uint32_t s = 0u; s < 16u; s += 2u) {
                    const uint32_t nb0 = static_cast<uint32_t>((x >> ((s + 0u) * 4u)) & 15ULL);
                    const uint32_t nb1 = static_cast<uint32_t>((x >> ((s + 1u) * 4u)) & 15ULL);
                    vr0 = veor3q_u8(vr0, vld1q_u8(nib_v0[s + 0u][nb0].b),      vld1q_u8(nib_v0[s + 1u][nb1].b));
                    vr1 = veor3q_u8(vr1, vld1q_u8(nib_v0[s + 0u][nb0].b + 16), vld1q_u8(nib_v0[s + 1u][nb1].b + 16));
                    n0 ^= nib_ng[s + 0u][nb0][0] ^ nib_ng[s + 1u][nb1][0];
                    n1 ^= nib_ng[s + 0u][nb0][1] ^ nib_ng[s + 1u][nb1][1];
                }
                vst1q_u8(row_rhs[r].b,      vr0);
                vst1q_u8(row_rhs[r].b + 16, vr1);
#else
                OcelotSyncRhs256 vr = row_rhs[r];
                OCELOT_SYNC_NO_AUTOVEC
                for (uint32_t s = 0u; s < 16u; ++s) {
                    const uint32_t nb = static_cast<uint32_t>((x >> (s * 4u)) & 15ULL);
                    sync_rhs256_xor(vr, nib_v0[s][nb]);
                    n0 ^= nib_ng[s][nb][0];
                    n1 ^= nib_ng[s][nb][1];
                }
                row_rhs[r] = vr;
#endif
            }
            rn[0] = n0;
            rn[1] = n1;
            if (!fit128) {
                uint64_t n2 = rn[2], n3 = rn[3];
                OCELOT_SYNC_NO_AUTOVEC
                for (uint32_t s = 0u; s < 16u; ++s) {
                    const uint32_t nb = static_cast<uint32_t>((x >> (s * 4u)) & 15ULL);
                    n2 ^= nib_ng[s][nb][2];
                    n3 ^= nib_ng[s][nb][3];
                }
                rn[2] = n2;
                rn[3] = n3;
            }
        }
    }
}
