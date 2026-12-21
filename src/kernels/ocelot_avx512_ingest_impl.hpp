/*
 * Ocelot AVX-512 Persistent Zero-Drain V16 Q24 Ingestion Engine
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Included INSIDE each AVX-512 TU's private namespace (`avx512_impl` / `avx512_gfni_impl`)
 * so every TU links its own ISA-isolated symbols with zero COMDAT/symbol collisions.
 *
 * Expects caller namespace to provide:
 *   - `OCELOT_A512_INGEST_INLINE` (always_inline macro)
 *   - `load_le64(const uint8_t*)`
 *   - `tu_prf_eval_batch`, `tu_gf64_cube_batch`, `tu_gf64_mul_batch`, `tu_gf64_pinsketch_accum_d32`
 *
 * Guarantees:
 *   - 100% pure integer AVX-512F/BW/VL/DQ + BMI1/BMI2/POPCNT (0 AVX-512CD, 0 FP, 0 GFNI)
 *   - 0 `%zmm` register stack spills (call-free leaf loops, state passed by pointer)
 *   - `.su <= 10 KiB` (strictly <= 12,288 B ceiling)
 *   - 100% bit-exact wire parity with `ocelot_get_kernels_scalar()` across all 9 profiles & 3 Q24 schedules
 */

static OCELOT_A512_INGEST_INLINE void ingest_xor_u64_u(uint8_t* p, uint64_t rhs) noexcept {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    v ^= rhs;
    memcpy(p, &v, sizeof(v));
}

static OCELOT_A512_INGEST_INLINE void ingest_add_u32x2_u(uint8_t* p, uint32_t d0, uint32_t d1) noexcept {
    uint32_t t0, t1;
    memcpy(&t0, p, sizeof(t0));
    memcpy(&t1, p + 4u, sizeof(t1));
    t0 += d0;
    t1 += d1;
    memcpy(p, &t0, sizeof(t0));
    memcpy(p + 4u, &t1, sizeof(t1));
}

static OCELOT_A512_INGEST_INLINE uint64_t ingest_hxor_zmm_u64(__m512i v) noexcept {
    const __m256i x = _mm256_xor_si256(_mm512_castsi512_si256(v), _mm512_extracti64x4_epi64(v, 1));
    const __m128i y = _mm_xor_si128(_mm256_castsi256_si128(x), _mm256_extracti128_si256(x, 1));
    return static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_xor_si128(y, _mm_srli_si128(y, 8))));
}

template <bool Fast32>
static OCELOT_A512_INGEST_INLINE void step16_q24_interleaved(
    __m512i& stA, __m512i inA, __m512i& ixA,
    __m512i& stB, __m512i inB, __m512i& ixB,
    const __m512i v_c1, const __m512i v_c2,
    const __m512i zE0_7, const __m512i v_clz_nib,
    const __m512i v_two_c, const __m512i v_one_q24,
    const Q24SchedSpec* sched,
    uint64_t fix_u[8], uint64_t fix_i[8], uint64_t fix_n[8]) noexcept {
    /* Interleaved 16-lane SplitMix64 (2x8 ZMM VPMULLQ) */
    stA = _mm512_add_epi64(stA, inA);
    stB = _mm512_add_epi64(stB, inB);
    __m512i zA = _mm512_mullo_epi64(_mm512_xor_si512(stA, _mm512_srli_epi64(stA, 30)), v_c1);
    __m512i zB = _mm512_mullo_epi64(_mm512_xor_si512(stB, _mm512_srli_epi64(stB, 30)), v_c1);
    zA = _mm512_mullo_epi64(_mm512_xor_si512(zA, _mm512_srli_epi64(zA, 27)), v_c2);
    zB = _mm512_mullo_epi64(_mm512_xor_si512(zB, _mm512_srli_epi64(zB, 27)), v_c2);
    const __m512i uA = _mm512_xor_si512(zA, _mm512_srli_epi64(zA, 31));
    const __m512i uB = _mm512_xor_si512(zB, _mm512_srli_epi64(zB, 31));

    const __m512i b7A = _mm512_srli_epi64(uA, 56);
    const __m512i b7B = _mm512_srli_epi64(uB, 56);
    const __mmask8 nzA = _mm512_test_epi64_mask(b7A, b7A);
    const __mmask8 nzB = _mm512_test_epi64_mask(b7B, b7B);

    /* Pure-integer 4-insn nibble CLZ for e in [0..7] (99.61% per lane!) */
    const __mmask64 k_lo = 0x0101010101010101ULL;
    const __m512i v0f = _mm512_set1_epi64(0xFULL);
    const __m512i v4  = _mm512_set1_epi64(4);
    const __m512i vff = _mm512_set1_epi64(0xFFULL);

    const __m512i hnA = _mm512_srli_epi64(b7A, 4), lnA = _mm512_and_si512(b7A, v0f);
    const __m512i hnB = _mm512_srli_epi64(b7B, 4), lnB = _mm512_and_si512(b7B, v0f);
    const __mmask8 hnzA = _mm512_test_epi64_mask(hnA, hnA);
    const __mmask8 hnzB = _mm512_test_epi64_mask(hnB, hnB);
    const __m512i eA = _mm512_mask_mov_epi64(
        _mm512_add_epi64(_mm512_maskz_shuffle_epi8(k_lo, v_clz_nib, lnA), v4), hnzA,
        _mm512_maskz_shuffle_epi8(k_lo, v_clz_nib, hnA));
    const __m512i eB = _mm512_mask_mov_epi64(
        _mm512_add_epi64(_mm512_maskz_shuffle_epi8(k_lo, v_clz_nib, lnB), v4), hnzB,
        _mm512_maskz_shuffle_epi8(k_lo, v_clz_nib, hnB));

    const __m512i mA = _mm512_and_si512(_mm512_srli_epi64(_mm512_sllv_epi64(uA, eA), 55), vff);
    const __m512i mB = _mm512_and_si512(_mm512_srli_epi64(_mm512_sllv_epi64(uB, eB), 55), vff);

    const __m512i vEA = _mm512_permutexvar_epi64(eA, zE0_7);
    const __m512i vEB = _mm512_permutexvar_epi64(eB, zE0_7);
    const long long* m64 = reinterpret_cast<const long long*>(sched->M64);
    const __m512i vMA = _mm512_i64gather_epi64(mA, m64, 8);
    const __m512i vMB = _mm512_i64gather_epi64(mB, m64, 8);

    /* Branchless exact Q24*Q15 step: for all e in [0..7], E[e] < 2^30, M[m] < 2^16 =>
     * inv_u < 2^31, fac < 2^31; for ALL idx < OCELOT_MAX_CELL (< 2^32), 2*idx+two_c < 2^33,
     * so full 64-bit VPMULLQ (AVX-512DQ) tic*fac < 2^64 is 100% exact with zero 32-bit truncation! */
    const __m512i invA = _mm512_srli_epi64(_mm512_mul_epu32(vEA, vMA), 15);
    const __m512i invB = _mm512_srli_epi64(_mm512_mul_epu32(vEB, vMB), 15);
    const __m512i facA = _mm512_sub_epi64(_mm512_max_epu64(invA, v_one_q24), v_one_q24);
    const __m512i facB = _mm512_sub_epi64(_mm512_max_epu64(invB, v_one_q24), v_one_q24);
    const __m512i ticA = _mm512_add_epi64(_mm512_slli_epi64(ixA, 1), v_two_c);
    const __m512i ticB = _mm512_add_epi64(_mm512_slli_epi64(ixB, 1), v_two_c);
    const __m512i prodA = Fast32 ? _mm512_mul_epu32(ticA, facA) : _mm512_mullo_epi64(ticA, facA);
    const __m512i prodB = Fast32 ? _mm512_mul_epu32(ticB, facB) : _mm512_mullo_epi64(ticB, facB);
    const __m512i addA  = _mm512_srli_epi64(prodA, 25);
    const __m512i addB  = _mm512_srli_epi64(prodB, 25);
    const __m512i v1 = _mm512_set1_epi64(1);
    __m512i nxA = _mm512_add_epi64(_mm512_add_epi64(ixA, addA), v1);
    __m512i nxB = _mm512_add_epi64(_mm512_add_epi64(ixB, addB), v1);

    if (__builtin_expect((nzA & nzB) != 0xFFu, 0)) {
        if (nzA != 0xFFu) {
            _mm512_storeu_si512(fix_u, uA);
            _mm512_storeu_si512(fix_i, ixA);
            _mm512_storeu_si512(fix_n, nxA);
            uint32_t slow = static_cast<uint32_t>(~nzA) & 0xFFu;
            while (slow) {
                const uint32_t l = static_cast<uint32_t>(__builtin_ctz(slow));
                slow &= slow - 1u;
                fix_n[l] = next_cell_q24(static_cast<uint32_t>(fix_i[l]), fix_u[l],
                                         sched->E64, sched->M16, sched->two_c);
            }
            nxA = _mm512_loadu_si512(fix_n);
        }
        if (nzB != 0xFFu) {
            _mm512_storeu_si512(fix_u, uB);
            _mm512_storeu_si512(fix_i, ixB);
            _mm512_storeu_si512(fix_n, nxB);
            uint32_t slow = static_cast<uint32_t>(~nzB) & 0xFFu;
            while (slow) {
                const uint32_t l = static_cast<uint32_t>(__builtin_ctz(slow));
                slow &= slow - 1u;
                fix_n[l] = next_cell_q24(static_cast<uint32_t>(fix_i[l]), fix_u[l],
                                         sched->E64, sched->M16, sched->two_c);
            }
            nxB = _mm512_loadu_si512(fix_n);
        }
    }
    ixA = nxA;
    ixB = nxB;
}

/* ==========================================================================
 * Path A: Narrow Keys (upper_limbs == 0: SINGLETON_13B [16B] & PAIR3 [32B])
 * ========================================================================== */

static constexpr size_t kA512NarrowStage = 128u;
static constexpr size_t kA512NarrowCap   = kA512NarrowStage + 16u;

struct A512StreamStateNarrow {
    uint64_t q_st[kA512NarrowCap + 8u];
    uint64_t q_inc[kA512NarrowCap + 8u];
    uint64_t q_idx[kA512NarrowCap + 8u];
    uint64_t q_x0[kA512NarrowCap + 8u];
    uint64_t q_x3[kA512NarrowCap + 8u];
    uint32_t q_tag[kA512NarrowCap + 8u];

    uint64_t act_st[16];
    uint64_t act_inc[16];
    uint64_t act_idx[16];
    uint64_t act_x0[16];
    uint64_t act_x3[16];
    uint32_t act_tag[16];

    uint32_t tmp_ix[16];
    uint64_t fix_u[8];
    uint64_t fix_i[8];
    uint64_t fix_n[8];
    size_t   q_head;
    size_t   q_tail;
};

template <bool IsPair3, bool Fast32>
OCELOT_NOINLINE void v16_stage_hop0_narrow(
    A512StreamStateNarrow* s,
    size_t rem,
    size_t ch,
    uint32_t max_cells,
    int32_t sign,
    uint64_t& c0_x0,
    uint64_t& c0_x3,
    uint32_t& c0_tag,
    const Q24SchedSpec* sched) noexcept {
    const __m512i v_c1 = _mm512_set1_epi64(static_cast<long long>(0xBF58476D1CE4E5B9ULL));
    const __m512i v_c2 = _mm512_set1_epi64(static_cast<long long>(0x94D049BB133111EBULL));
    const __m512i zE0_7 = _mm512_loadu_si512(sched->E64);
    const __m128i clz16 = _mm_setr_epi8(4, 3, 2, 2, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0);
    const __m512i v_clz_nib = _mm512_broadcast_i32x4(clz16);
    const __m512i v_two_c = _mm512_set1_epi64(static_cast<long long>(sched->two_c));
    const __m512i v_one_q24 = _mm512_set1_epi64(1LL << 24);
    const __m512i v_max = _mm512_set1_epi64(static_cast<long long>(max_cells));
    const __m512i v_zero = _mm512_setzero_si512();
    const __m256i v_z32 = _mm256_setzero_si256();

    size_t dst = rem;
    for (size_t i = 0; i < ch; i += 16u) {
        const size_t n1 = ((ch - i) >= 8u) ? 8u : (ch - i);
        const size_t n2 = ((ch - i) > 8u) ? (((ch - i - 8u) >= 8u) ? 8u : (ch - i - 8u)) : 0u;
        const __mmask8 vmA = (n1 == 8u) ? 0xFFu : static_cast<__mmask8>((1u << n1) - 1u);
        const __mmask8 vmB = (n2 == 8u) ? 0xFFu : static_cast<__mmask8>((1u << n2) - 1u);

        __m512i sA = _mm512_maskz_loadu_epi64(vmA, s->q_st + rem + i);
        __m512i iA = _mm512_maskz_loadu_epi64(vmA, s->q_inc + rem + i);
        __m512i xA = v_zero;
        __m512i sB = n2 ? _mm512_maskz_loadu_epi64(vmB, s->q_st + rem + i + 8u) : sA;
        __m512i iB = n2 ? _mm512_maskz_loadu_epi64(vmB, s->q_inc + rem + i + 8u) : iA;
        __m512i xB = v_zero;

        const __m512i vx0A = _mm512_maskz_loadu_epi64(vmA, s->q_x0 + rem + i);
        const __m512i vx3A = IsPair3 ? _mm512_maskz_loadu_epi64(vmA, s->q_x3 + rem + i) : v_zero;
        __m256i vtgA = _mm256_maskz_loadu_epi32(vmA, s->q_tag + rem + i);
        if (sign < 0) vtgA = _mm256_sub_epi32(v_z32, vtgA);

        const __m512i vx0B = n2 ? _mm512_maskz_loadu_epi64(vmB, s->q_x0 + rem + i + 8u) : v_zero;
        const __m512i vx3B = (IsPair3 && n2) ? _mm512_maskz_loadu_epi64(vmB, s->q_x3 + rem + i + 8u) : v_zero;
        __m256i vtgB = n2 ? _mm256_maskz_loadu_epi32(vmB, s->q_tag + rem + i + 8u) : v_z32;
        if (sign < 0 && n2) vtgB = _mm256_sub_epi32(v_z32, vtgB);

        /* Linear Cell-0 accumulation */
        c0_x0 ^= ingest_hxor_zmm_u64(vx0A);
        if constexpr (IsPair3) c0_x3 ^= ingest_hxor_zmm_u64(vx3A);
        if (n2) {
            c0_x0 ^= ingest_hxor_zmm_u64(vx0B);
            if constexpr (IsPair3) c0_x3 ^= ingest_hxor_zmm_u64(vx3B);
        }
        {
            const __m256i tsum = _mm256_add_epi32(vtgA, vtgB);
            const __m128i t128 = _mm_add_epi32(_mm256_castsi256_si128(tsum), _mm256_extracti128_si256(tsum, 1));
            const __m128i t64  = _mm_add_epi32(t128, _mm_srli_si128(t128, 8));
            const __m128i t32  = _mm_add_epi32(t64, _mm_srli_si128(t64, 4));
            c0_tag += static_cast<uint32_t>(_mm_cvtsi128_si32(t32));
        }

        step16_q24_interleaved<Fast32>(sA, iA, xA, sB, iB, xB, v_c1, v_c2, zE0_7, v_clz_nib,
                               v_two_c, v_one_q24, sched, s->fix_u, s->fix_i, s->fix_n);

        /* In-place compaction: dst <= rem + i always, and all [rem+i .. rem+i+15] are in regs! */
        const __mmask8 kA = _mm512_cmplt_epu64_mask(xA, v_max) & vmA;
        _mm512_mask_compressstoreu_epi64(s->q_st  + dst, kA, sA);
        _mm512_mask_compressstoreu_epi64(s->q_inc + dst, kA, iA);
        _mm512_mask_compressstoreu_epi64(s->q_idx + dst, kA, xA);
        _mm512_mask_compressstoreu_epi64(s->q_x0  + dst, kA, vx0A);
        if constexpr (IsPair3) _mm512_mask_compressstoreu_epi64(s->q_x3 + dst, kA, vx3A);
        _mm256_mask_compressstoreu_epi32(s->q_tag + dst, kA, vtgA);
        dst += static_cast<size_t>(_mm_popcnt_u32(kA));

        if (n2) {
            const __mmask8 kB = _mm512_cmplt_epu64_mask(xB, v_max) & vmB;
            _mm512_mask_compressstoreu_epi64(s->q_st  + dst, kB, sB);
            _mm512_mask_compressstoreu_epi64(s->q_inc + dst, kB, iB);
            _mm512_mask_compressstoreu_epi64(s->q_idx + dst, kB, xB);
            _mm512_mask_compressstoreu_epi64(s->q_x0  + dst, kB, vx0B);
            if constexpr (IsPair3) _mm512_mask_compressstoreu_epi64(s->q_x3 + dst, kB, vx3B);
            _mm256_mask_compressstoreu_epi32(s->q_tag + dst, kB, vtgB);
            dst += static_cast<size_t>(_mm_popcnt_u32(kB));
        }
    }
    s->q_head = 0u;
    s->q_tail = dst;
}

template <bool IsPair3, bool Fast32>
OCELOT_NOINLINE void v16_step_loop_narrow(
    A512StreamStateNarrow* s,
    uint8_t* cells,
    uint32_t max_cells,
    uint32_t signed_cnt,
    const Q24SchedSpec* sched) noexcept {
    constexpr uint32_t stride = IsPair3 ? 32u : 16u;
    const __m512i v_c1 = _mm512_set1_epi64(static_cast<long long>(0xBF58476D1CE4E5B9ULL));
    const __m512i v_c2 = _mm512_set1_epi64(static_cast<long long>(0x94D049BB133111EBULL));
    const __m512i zE0_7 = _mm512_loadu_si512(sched->E64);
    const __m128i clz16 = _mm_setr_epi8(4, 3, 2, 2, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0);
    const __m512i v_clz_nib = _mm512_broadcast_i32x4(clz16);
    const __m512i v_two_c = _mm512_set1_epi64(static_cast<long long>(sched->two_c));
    const __m512i v_one_q24 = _mm512_set1_epi64(1LL << 24);
    const __m512i v_max = _mm512_set1_epi64(static_cast<long long>(max_cells));

    __m512i stA = _mm512_loadu_si512(s->act_st),      stB = _mm512_loadu_si512(s->act_st + 8);
    __m512i inA = _mm512_loadu_si512(s->act_inc),     inB = _mm512_loadu_si512(s->act_inc + 8);
    __m512i ixA = _mm512_loadu_si512(s->act_idx),     ixB = _mm512_loadu_si512(s->act_idx + 8);

    size_t qh = s->q_head;
    const size_t qt = s->q_tail;
    uint32_t* ix8 = s->tmp_ix;

    while (qt - qh >= 16u) {
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(ix8),     _mm512_cvtepi64_epi32(ixA));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(ix8 + 8), _mm512_cvtepi64_epi32(ixB));

        step16_q24_interleaved<Fast32>(stA, inA, ixA, stB, inB, ixB, v_c1, v_c2, zE0_7, v_clz_nib,
                               v_two_c, v_one_q24, sched, s->fix_u, s->fix_i, s->fix_n);

        for (unsigned l = 0; l < 16u; ++l) {
            uint8_t* c = cells + static_cast<size_t>(ix8[l]) * stride;
            ingest_xor_u64_u(c, s->act_x0[l]);
            if constexpr (IsPair3) ingest_xor_u64_u(c + 8u, s->act_x3[l]);
            ingest_add_u32x2_u(c + stride - 8u, s->act_tag[l], signed_cnt);
        }

        const __mmask8 kA = _mm512_cmpge_epu64_mask(ixA, v_max);
        stA = _mm512_mask_expandloadu_epi64(stA, kA, s->q_st  + qh);
        inA = _mm512_mask_expandloadu_epi64(inA, kA, s->q_inc + qh);
        ixA = _mm512_mask_expandloadu_epi64(ixA, kA, s->q_idx + qh);
        _mm512_storeu_si512(s->act_x0, _mm512_mask_expandloadu_epi64(_mm512_loadu_si512(s->act_x0), kA, s->q_x0 + qh));
        if constexpr (IsPair3) {
            _mm512_storeu_si512(s->act_x3, _mm512_mask_expandloadu_epi64(_mm512_loadu_si512(s->act_x3), kA, s->q_x3 + qh));
        }
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(s->act_tag),
            _mm256_mask_expandloadu_epi32(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(s->act_tag)), kA, s->q_tag + qh));
        qh += static_cast<size_t>(_mm_popcnt_u32(kA));

        const __mmask8 kB = _mm512_cmpge_epu64_mask(ixB, v_max);
        stB = _mm512_mask_expandloadu_epi64(stB, kB, s->q_st  + qh);
        inB = _mm512_mask_expandloadu_epi64(inB, kB, s->q_inc + qh);
        ixB = _mm512_mask_expandloadu_epi64(ixB, kB, s->q_idx + qh);
        _mm512_storeu_si512(s->act_x0 + 8, _mm512_mask_expandloadu_epi64(_mm512_loadu_si512(s->act_x0 + 8), kB, s->q_x0 + qh));
        if constexpr (IsPair3) {
            _mm512_storeu_si512(s->act_x3 + 8, _mm512_mask_expandloadu_epi64(_mm512_loadu_si512(s->act_x3 + 8), kB, s->q_x3 + qh));
        }
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(s->act_tag + 8),
            _mm256_mask_expandloadu_epi32(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(s->act_tag + 8)), kB, s->q_tag + qh));
        qh += static_cast<size_t>(_mm_popcnt_u32(kB));
    }

    _mm512_storeu_si512(s->act_st,      stA);
    _mm512_storeu_si512(s->act_st + 8,  stB);
    _mm512_storeu_si512(s->act_inc,     inA);
    _mm512_storeu_si512(s->act_inc + 8, inB);
    _mm512_storeu_si512(s->act_idx,     ixA);
    _mm512_storeu_si512(s->act_idx + 8, ixB);
    s->q_head = qh;
}

template <bool IsPair3>
OCELOT_NOINLINE void ingest_narrow_avx512(
    const OcelotPrfCtx* prf_ctx,
    const uint8_t* keys,
    size_t key_count,
    int32_t sign,
    uint32_t max_cells,
    uint32_t want_global_s3,
    uint32_t want_pinsketch,
    uint8_t* io_cells,
    uint64_t* io_vtc_lo,
    uint64_t* io_vtc_hi,
    uint64_t* io_global_s3,
    uint64_t* io_pinsketch_odd,
    const Q24SchedSpec* sched) noexcept {
    constexpr uint32_t stride = IsPair3 ? 32u : 16u;
    const uint32_t kb = prf_ctx->key_bytes;
    const uint32_t signed_cnt = (sign >= 0) ? 1u : UINT32_C(0xFFFFFFFF);
    uint64_t c0_x0 = 0ULL, c0_x3 = 0ULL;
    uint32_t c0_tag = 0u;

    A512StreamStateNarrow st;
    st.q_head = 0u;
    st.q_tail = 0u;
    size_t key_pos = 0u;

    auto refill = [&]() noexcept {
        const size_t rem = st.q_tail - st.q_head;
        if (rem > 0u && st.q_head > 0u) {
            memmove(st.q_st,  st.q_st  + st.q_head, rem * sizeof(uint64_t));
            memmove(st.q_inc, st.q_inc + st.q_head, rem * sizeof(uint64_t));
            memmove(st.q_idx, st.q_idx + st.q_head, rem * sizeof(uint64_t));
            memmove(st.q_x0,  st.q_x0  + st.q_head, rem * sizeof(uint64_t));
            if constexpr (IsPair3) memmove(st.q_x3, st.q_x3 + st.q_head, rem * sizeof(uint64_t));
            memmove(st.q_tag, st.q_tag + st.q_head, rem * sizeof(uint32_t));
        }
        st.q_head = 0u;
        st.q_tail = rem;
        while (st.q_tail < 16u && key_pos < key_count) {
            const size_t avail = kA512NarrowCap - st.q_tail;
            const size_t lim = (avail < kA512NarrowStage) ? avail : kA512NarrowStage;
            const size_t ch = ((key_count - key_pos) > lim) ? lim : (key_count - key_pos);
            const size_t base = st.q_tail;
            tu_prf_eval_batch(prf_ctx, keys + key_pos * kb, ch,
                              st.q_st + base, st.q_inc + base, st.q_tag + base, st.q_x0 + base,
                              io_vtc_lo, io_vtc_hi, sign);
            if constexpr (IsPair3) {
                tu_gf64_cube_batch(st.q_x0 + base, st.q_x3 + base,
                                   (want_global_s3 && io_global_s3) ? &io_global_s3[0] : nullptr, ch);
            } else if (want_global_s3 && io_global_s3) {
                tu_gf64_cube_batch(st.q_x0 + base, nullptr, &io_global_s3[0], ch);
            }
            if (want_pinsketch && io_pinsketch_odd) {
                tu_gf64_pinsketch_accum_d32(st.q_x0 + base, ch, io_pinsketch_odd);
            }
            key_pos += ch;
            if (max_cells < 0x7FFFFFF0u) v16_stage_hop0_narrow<IsPair3, true>(&st, base, ch, max_cells, sign, c0_x0, c0_x3, c0_tag, sched);
            else v16_stage_hop0_narrow<IsPair3, false>(&st, base, ch, max_cells, sign, c0_x0, c0_x3, c0_tag, sched);
        }
    };

    refill();
    if (st.q_tail >= 16u) {
        memcpy(st.act_st,  st.q_st,  16u * sizeof(uint64_t));
        memcpy(st.act_inc, st.q_inc, 16u * sizeof(uint64_t));
        memcpy(st.act_idx, st.q_idx, 16u * sizeof(uint64_t));
        memcpy(st.act_x0,  st.q_x0,  16u * sizeof(uint64_t));
        if constexpr (IsPair3) memcpy(st.act_x3, st.q_x3, 16u * sizeof(uint64_t));
        memcpy(st.act_tag, st.q_tag, 16u * sizeof(uint32_t));
        st.q_head = 16u;

        for (;;) {
            if (st.q_tail - st.q_head < 16u) {
                if (key_pos >= key_count) break;
                refill();
                if (st.q_tail - st.q_head < 16u) break;
            }
            if (max_cells < 0x7FFFFFF0u) v16_step_loop_narrow<IsPair3, true>(&st, io_cells, max_cells, signed_cnt, sched);
            else v16_step_loop_narrow<IsPair3, false>(&st, io_cells, max_cells, signed_cnt, sched);
        }
        /* Final drain of the 16 surviving active lanes (runs ONCE per entire batch!) */
        for (unsigned l = 0; l < 16u; ++l) {
            uint32_t idx = static_cast<uint32_t>(st.act_idx[l]);
            uint64_t ls = st.act_st[l], li = st.act_inc[l];
            while (idx < max_cells) {
                uint8_t* c = io_cells + static_cast<size_t>(idx) * stride;
                ingest_xor_u64_u(c, st.act_x0[l]);
                if constexpr (IsPair3) ingest_xor_u64_u(c + 8u, st.act_x3[l]);
                ingest_add_u32x2_u(c + stride - 8u, st.act_tag[l], signed_cnt);
                idx = next_cell_q24(idx, splitmix64_step_one(ls, li), sched->E64, sched->M16, sched->two_c);
            }
        }
    }
    /* Drain final <= 15 staged keys */
    for (size_t i = st.q_head; i < st.q_tail; ++i) {
        uint32_t idx = static_cast<uint32_t>(st.q_idx[i]);
        uint64_t ls = st.q_st[i], li = st.q_inc[i];
        while (idx < max_cells) {
            uint8_t* c = io_cells + static_cast<size_t>(idx) * stride;
            ingest_xor_u64_u(c, st.q_x0[i]);
            if constexpr (IsPair3) ingest_xor_u64_u(c + 8u, st.q_x3[i]);
            ingest_add_u32x2_u(c + stride - 8u, st.q_tag[i], signed_cnt);
            idx = next_cell_q24(idx, splitmix64_step_one(ls, li), sched->E64, sched->M16, sched->two_c);
        }
    }
    /* Flush linear Cell 0 */
    ingest_xor_u64_u(io_cells, c0_x0);
    if constexpr (IsPair3) ingest_xor_u64_u(io_cells + 8u, c0_x3);
    ingest_add_u32x2_u(io_cells + stride - 8u, c0_tag, static_cast<uint32_t>(key_count) * signed_cnt);
}

/* ==========================================================================
 * Path B: Wide Keys (upper_limbs in {1, 3}: 32B / 48B / 80B cells)
 * ========================================================================== */

static constexpr size_t kA512WideStage = 64u;
static constexpr size_t kA512WideCap   = kA512WideStage + 16u;

struct A512StreamStateWide {
    uint64_t q_st[kA512WideCap + 8u];
    uint64_t q_inc[kA512WideCap + 8u];
    uint64_t q_idx[kA512WideCap + 8u];
    uint32_t q_tag[kA512WideCap + 8u];
    uint64_t q_words[kA512WideCap][8];

    uint64_t act_st[16];
    uint64_t act_inc[16];
    uint64_t act_idx[16];
    uint32_t act_tag[16];
    uint64_t act_words[16][8];

    uint32_t tmp_ix[16];
    uint64_t fix_u[8];
    uint64_t fix_i[8];
    uint64_t fix_n[8];
    size_t   q_head;
    size_t   q_tail;
};

/* Separate noinline helper so transient uv/um arrays do NOT inflate ingest_wide_avx512's .su frame! */
OCELOT_NOINLINE void stage_prf_wide_avx512(
    A512StreamStateWide* s,
    size_t base,
    const OcelotPrfCtx* prf_ctx,
    const uint8_t* cptr,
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
    const uint32_t kb = prf_ctx->key_bytes;
    const uint32_t num_val = 1u + upper_limbs;
    uint64_t wx[kA512WideStage];
    uint64_t wx_cube[kA512WideStage];
    uint64_t uv[3][kA512WideStage];
    uint64_t um[3][kA512WideStage];

    tu_prf_eval_batch(prf_ctx, cptr, ch,
                      s->q_st + base, s->q_inc + base, s->q_tag + base, wx,
                      io_vtc_lo, io_vtc_hi, sign);
    if (is_pair3 || (want_global_s3 && io_global_s3)) {
        tu_gf64_cube_batch(wx, is_pair3 ? wx_cube : nullptr,
                           (want_global_s3 && io_global_s3) ? &io_global_s3[0] : nullptr, ch);
    }
    if (want_pinsketch && io_pinsketch_odd) {
        tu_gf64_pinsketch_accum_d32(wx, ch, io_pinsketch_odd);
    }
#if defined(__clang__)
    #pragma clang loop vectorize(disable) interleave(disable)
#endif
    for (uint32_t l = 0; l < upper_limbs; ++l) {
#if defined(__clang__)
        #pragma clang loop vectorize(disable) interleave(disable)
#endif
        for (size_t i = 0; i < ch; ++i) {
            uv[l][i] = load_le64(cptr + i * kb + 8u * (1u + l));
        }
        if (is_pair3 || (want_global_s3 && io_global_s3)) {
            tu_gf64_mul_batch(wx, uv[l], um[l], ch);
            if (want_global_s3 && io_global_s3) {
                uint64_t acc = io_global_s3[1u + l];
#if defined(__clang__)
                #pragma clang loop vectorize(disable) interleave(disable)
#endif
                for (size_t i = 0; i < ch; ++i) acc ^= um[l][i];
                io_global_s3[1u + l] = acc;
            }
        }
    }
#if defined(__clang__)
    #pragma clang loop vectorize(disable) interleave(disable)
#endif
    for (size_t i = 0; i < ch; ++i) {
        uint64_t* dst = s->q_words[base + i];
        dst[0] = wx[i];
        for (uint32_t l = 0; l < upper_limbs; ++l) dst[1u + l] = uv[l][i];
        if (is_pair3) {
            dst[num_val] = wx_cube[i];
            for (uint32_t l = 0; l < upper_limbs; ++l) dst[num_val + 1u + l] = um[l][i];
        }
    }
}

template <uint32_t NumWords, bool Fast32>
OCELOT_NOINLINE void v16_stage_hop0_wide(
    A512StreamStateWide* s,
    size_t rem,
    size_t ch,
    uint32_t max_cells,
    int32_t sign,
    uint64_t c0_words[8],
    uint32_t& c0_tag,
    const Q24SchedSpec* sched) noexcept {
    const __m512i v_c1 = _mm512_set1_epi64(static_cast<long long>(0xBF58476D1CE4E5B9ULL));
    const __m512i v_c2 = _mm512_set1_epi64(static_cast<long long>(0x94D049BB133111EBULL));
    const __m512i zE0_7 = _mm512_loadu_si512(sched->E64);
    const __m128i clz16 = _mm_setr_epi8(4, 3, 2, 2, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0);
    const __m512i v_clz_nib = _mm512_broadcast_i32x4(clz16);
    const __m512i v_two_c = _mm512_set1_epi64(static_cast<long long>(sched->two_c));
    const __m512i v_one_q24 = _mm512_set1_epi64(1LL << 24);
    const __m512i v_max = _mm512_set1_epi64(static_cast<long long>(max_cells));
    const __m512i v_zero = _mm512_setzero_si512();

    for (size_t i = 0; i < ch; ++i) {
        if (sign < 0) s->q_tag[rem + i] = 0u - s->q_tag[rem + i];
        c0_tag += s->q_tag[rem + i];
        for (uint32_t w = 0; w < NumWords; ++w) c0_words[w] ^= s->q_words[rem + i][w];
    }

    size_t dst = rem;
    for (size_t i = 0; i < ch; i += 16u) {
        const size_t n1 = ((ch - i) >= 8u) ? 8u : (ch - i);
        const size_t n2 = ((ch - i) > 8u) ? (((ch - i - 8u) >= 8u) ? 8u : (ch - i - 8u)) : 0u;
        const __mmask8 vmA = (n1 == 8u) ? 0xFFu : static_cast<__mmask8>((1u << n1) - 1u);
        const __mmask8 vmB = (n2 == 8u) ? 0xFFu : static_cast<__mmask8>((1u << n2) - 1u);

        __m512i sA = _mm512_maskz_loadu_epi64(vmA, s->q_st + rem + i);
        __m512i iA = _mm512_maskz_loadu_epi64(vmA, s->q_inc + rem + i);
        __m512i xA = v_zero;
        __m512i sB = n2 ? _mm512_maskz_loadu_epi64(vmB, s->q_st + rem + i + 8u) : sA;
        __m512i iB = n2 ? _mm512_maskz_loadu_epi64(vmB, s->q_inc + rem + i + 8u) : iA;
        __m512i xB = v_zero;

        step16_q24_interleaved<Fast32>(sA, iA, xA, sB, iB, xB, v_c1, v_c2, zE0_7, v_clz_nib,
                               v_two_c, v_one_q24, sched, s->fix_u, s->fix_i, s->fix_n);

        const __mmask8 kA = _mm512_cmplt_epu64_mask(xA, v_max) & vmA;
        const __m256i vtgA = _mm256_maskz_loadu_epi32(vmA, s->q_tag + rem + i);
        const __m256i vtgB = n2 ? _mm256_maskz_loadu_epi32(vmB, s->q_tag + rem + i + 8u) : _mm256_setzero_si256();

        _mm512_mask_compressstoreu_epi64(s->q_st  + dst, kA, sA);
        _mm512_mask_compressstoreu_epi64(s->q_inc + dst, kA, iA);
        _mm512_mask_compressstoreu_epi64(s->q_idx + dst, kA, xA);
        _mm256_mask_compressstoreu_epi32(s->q_tag + dst, kA, vtgA);
        {
            uint32_t m = static_cast<uint32_t>(kA);
            size_t wd = dst;
            while (m) {
                const uint32_t l = static_cast<uint32_t>(__builtin_ctz(m));
                m &= m - 1u;
                if (wd != rem + i + l) {
                    if constexpr (NumWords == 8u) _mm512_storeu_si512(s->q_words[wd], _mm512_loadu_si512(s->q_words[rem + i + l]));
                    else if constexpr (NumWords == 4u) _mm256_storeu_si256(reinterpret_cast<__m256i*>(s->q_words[wd]), _mm256_loadu_si256(reinterpret_cast<const __m256i*>(s->q_words[rem + i + l])));
                    else _mm_storeu_si128(reinterpret_cast<__m128i*>(s->q_words[wd]), _mm_loadu_si128(reinterpret_cast<const __m128i*>(s->q_words[rem + i + l])));
                }
                ++wd;
            }
            dst = wd;
        }
        if (n2) {
            const __mmask8 kB = _mm512_cmplt_epu64_mask(xB, v_max) & vmB;
            _mm512_mask_compressstoreu_epi64(s->q_st  + dst, kB, sB);
            _mm512_mask_compressstoreu_epi64(s->q_inc + dst, kB, iB);
            _mm512_mask_compressstoreu_epi64(s->q_idx + dst, kB, xB);
            _mm256_mask_compressstoreu_epi32(s->q_tag + dst, kB, vtgB);
            uint32_t m = static_cast<uint32_t>(kB);
            size_t wd = dst;
            while (m) {
                const uint32_t l = static_cast<uint32_t>(__builtin_ctz(m));
                m &= m - 1u;
                if (wd != rem + i + 8u + l) {
                    if constexpr (NumWords == 8u) _mm512_storeu_si512(s->q_words[wd], _mm512_loadu_si512(s->q_words[rem + i + 8u + l]));
                    else if constexpr (NumWords == 4u) _mm256_storeu_si256(reinterpret_cast<__m256i*>(s->q_words[wd]), _mm256_loadu_si256(reinterpret_cast<const __m256i*>(s->q_words[rem + i + 8u + l])));
                    else _mm_storeu_si128(reinterpret_cast<__m128i*>(s->q_words[wd]), _mm_loadu_si128(reinterpret_cast<const __m128i*>(s->q_words[rem + i + 8u + l])));
                }
                ++wd;
            }
            dst = wd;
        }
    }
    s->q_head = 0u;
    s->q_tail = dst;
}

template <uint32_t NumWords, uint32_t Stride>
static OCELOT_A512_INGEST_INLINE void accum_wide_cell_avx512(
    uint8_t* cells, uint32_t idx, const uint64_t* words, uint32_t stag, uint32_t scnt) noexcept {
    uint8_t* c = cells + static_cast<size_t>(idx) * Stride;
    if constexpr (NumWords == 8u) {
        _mm512_storeu_si512(c, _mm512_xor_si512(_mm512_loadu_si512(c), _mm512_loadu_si512(words)));
    } else if constexpr (NumWords == 4u) {
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(c),
            _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(c)),
                             _mm256_loadu_si256(reinterpret_cast<const __m256i*>(words))));
    } else {
        _mm_storeu_si128(reinterpret_cast<__m128i*>(c),
            _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(c)),
                          _mm_loadu_si128(reinterpret_cast<const __m128i*>(words))));
    }
    ingest_add_u32x2_u(c + Stride - 8u, stag, scnt);
}

template <uint32_t NumWords, uint32_t Stride, bool Fast32>
OCELOT_NOINLINE void v16_step_loop_wide(
    A512StreamStateWide* s,
    uint8_t* cells,
    uint32_t max_cells,
    uint32_t signed_cnt,
    const Q24SchedSpec* sched) noexcept {
    const __m512i v_c1 = _mm512_set1_epi64(static_cast<long long>(0xBF58476D1CE4E5B9ULL));
    const __m512i v_c2 = _mm512_set1_epi64(static_cast<long long>(0x94D049BB133111EBULL));
    const __m512i zE0_7 = _mm512_loadu_si512(sched->E64);
    const __m128i clz16 = _mm_setr_epi8(4, 3, 2, 2, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0);
    const __m512i v_clz_nib = _mm512_broadcast_i32x4(clz16);
    const __m512i v_two_c = _mm512_set1_epi64(static_cast<long long>(sched->two_c));
    const __m512i v_one_q24 = _mm512_set1_epi64(1LL << 24);
    const __m512i v_max = _mm512_set1_epi64(static_cast<long long>(max_cells));

    __m512i stA = _mm512_loadu_si512(s->act_st),      stB = _mm512_loadu_si512(s->act_st + 8);
    __m512i inA = _mm512_loadu_si512(s->act_inc),     inB = _mm512_loadu_si512(s->act_inc + 8);
    __m512i ixA = _mm512_loadu_si512(s->act_idx),     ixB = _mm512_loadu_si512(s->act_idx + 8);

    size_t qh = s->q_head;
    const size_t qt = s->q_tail;
    uint32_t* ix8 = s->tmp_ix;

    while (qt - qh >= 16u) {
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(ix8),     _mm512_cvtepi64_epi32(ixA));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(ix8 + 8), _mm512_cvtepi64_epi32(ixB));

        step16_q24_interleaved<Fast32>(stA, inA, ixA, stB, inB, ixB, v_c1, v_c2, zE0_7, v_clz_nib,
                               v_two_c, v_one_q24, sched, s->fix_u, s->fix_i, s->fix_n);

        for (unsigned l = 0; l < 16u; ++l) {
            accum_wide_cell_avx512<NumWords, Stride>(cells, ix8[l], s->act_words[l], s->act_tag[l], signed_cnt);
        }

        const __mmask8 kA = _mm512_cmpge_epu64_mask(ixA, v_max);
        stA = _mm512_mask_expandloadu_epi64(stA, kA, s->q_st  + qh);
        inA = _mm512_mask_expandloadu_epi64(inA, kA, s->q_inc + qh);
        ixA = _mm512_mask_expandloadu_epi64(ixA, kA, s->q_idx + qh);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(s->act_tag),
            _mm256_mask_expandloadu_epi32(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(s->act_tag)), kA, s->q_tag + qh));
        {
            uint32_t m = static_cast<uint32_t>(kA);
            while (m) {
                const uint32_t l = static_cast<uint32_t>(__builtin_ctz(m));
                m &= m - 1u;
                if constexpr (NumWords == 8u) _mm512_storeu_si512(s->act_words[l], _mm512_loadu_si512(s->q_words[qh]));
                else if constexpr (NumWords == 4u) _mm256_storeu_si256(reinterpret_cast<__m256i*>(s->act_words[l]), _mm256_loadu_si256(reinterpret_cast<const __m256i*>(s->q_words[qh])));
                else _mm_storeu_si128(reinterpret_cast<__m128i*>(s->act_words[l]), _mm_loadu_si128(reinterpret_cast<const __m128i*>(s->q_words[qh])));
                ++qh;
            }
        }

        const __mmask8 kB = _mm512_cmpge_epu64_mask(ixB, v_max);
        stB = _mm512_mask_expandloadu_epi64(stB, kB, s->q_st  + qh);
        inB = _mm512_mask_expandloadu_epi64(inB, kB, s->q_inc + qh);
        ixB = _mm512_mask_expandloadu_epi64(ixB, kB, s->q_idx + qh);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(s->act_tag + 8),
            _mm256_mask_expandloadu_epi32(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(s->act_tag + 8)), kB, s->q_tag + qh));
        {
            uint32_t m = static_cast<uint32_t>(kB);
            while (m) {
                const uint32_t l = static_cast<uint32_t>(__builtin_ctz(m));
                m &= m - 1u;
                if constexpr (NumWords == 8u) _mm512_storeu_si512(s->act_words[8u + l], _mm512_loadu_si512(s->q_words[qh]));
                else if constexpr (NumWords == 4u) _mm256_storeu_si256(reinterpret_cast<__m256i*>(s->act_words[8u + l]), _mm256_loadu_si256(reinterpret_cast<const __m256i*>(s->q_words[qh])));
                else _mm_storeu_si128(reinterpret_cast<__m128i*>(s->act_words[8u + l]), _mm_loadu_si128(reinterpret_cast<const __m128i*>(s->q_words[qh])));
                ++qh;
            }
        }
    }

    _mm512_storeu_si512(s->act_st,      stA);
    _mm512_storeu_si512(s->act_st + 8,  stB);
    _mm512_storeu_si512(s->act_inc,     inA);
    _mm512_storeu_si512(s->act_inc + 8, inB);
    _mm512_storeu_si512(s->act_idx,     ixA);
    _mm512_storeu_si512(s->act_idx + 8, ixB);
    s->q_head = qh;
}

template <uint32_t NumWords, uint32_t Stride>
OCELOT_NOINLINE void ingest_wide_avx512(
    const OcelotPrfCtx* prf_ctx,
    const uint8_t* keys,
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
    uint64_t c0_words[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint32_t c0_tag = 0u;

    A512StreamStateWide st;
    st.q_head = 0u;
    st.q_tail = 0u;
    size_t key_pos = 0u;

    auto refill = [&]() noexcept {
        const size_t rem = st.q_tail - st.q_head;
        if (rem > 0u && st.q_head > 0u) {
            memmove(st.q_st,    st.q_st    + st.q_head, rem * sizeof(uint64_t));
            memmove(st.q_inc,   st.q_inc   + st.q_head, rem * sizeof(uint64_t));
            memmove(st.q_idx,   st.q_idx   + st.q_head, rem * sizeof(uint64_t));
            memmove(st.q_tag,   st.q_tag   + st.q_head, rem * sizeof(uint32_t));
            memmove(st.q_words, st.q_words + st.q_head, rem * sizeof(st.q_words[0]));
        }
        st.q_head = 0u;
        st.q_tail = rem;
        while (st.q_tail < 16u && key_pos < key_count) {
            const size_t avail = kA512WideCap - st.q_tail;
            const size_t lim = (avail < kA512WideStage) ? avail : kA512WideStage;
            const size_t ch = ((key_count - key_pos) > lim) ? lim : (key_count - key_pos);
            const size_t base = st.q_tail;
            stage_prf_wide_avx512(&st, base, prf_ctx, keys + key_pos * kb, ch, sign,
                                  is_pair3, upper_limbs, want_global_s3, want_pinsketch,
                                  io_vtc_lo, io_vtc_hi, io_global_s3, io_pinsketch_odd);
            key_pos += ch;
            if (max_cells < 0x7FFFFFF0u) v16_stage_hop0_wide<NumWords, true>(&st, base, ch, max_cells, sign, c0_words, c0_tag, sched);
            else v16_stage_hop0_wide<NumWords, false>(&st, base, ch, max_cells, sign, c0_words, c0_tag, sched);
        }
    };

    refill();
    if (st.q_tail >= 16u) {
        memcpy(st.act_st,    st.q_st,    16u * sizeof(uint64_t));
        memcpy(st.act_inc,   st.q_inc,   16u * sizeof(uint64_t));
        memcpy(st.act_idx,   st.q_idx,   16u * sizeof(uint64_t));
        memcpy(st.act_tag,   st.q_tag,   16u * sizeof(uint32_t));
        memcpy(st.act_words, st.q_words, 16u * sizeof(st.q_words[0]));
        st.q_head = 16u;

        for (;;) {
            if (st.q_tail - st.q_head < 16u) {
                if (key_pos >= key_count) break;
                refill();
                if (st.q_tail - st.q_head < 16u) break;
            }
            if (max_cells < 0x7FFFFFF0u) v16_step_loop_wide<NumWords, Stride, true>(&st, io_cells, max_cells, signed_cnt, sched);
            else v16_step_loop_wide<NumWords, Stride, false>(&st, io_cells, max_cells, signed_cnt, sched);
        }
        for (unsigned l = 0; l < 16u; ++l) {
            uint32_t idx = static_cast<uint32_t>(st.act_idx[l]);
            uint64_t ls = st.act_st[l], li = st.act_inc[l];
            while (idx < max_cells) {
                accum_wide_cell_avx512<NumWords, Stride>(io_cells, idx, st.act_words[l], st.act_tag[l], signed_cnt);
                idx = next_cell_q24(idx, splitmix64_step_one(ls, li), sched->E64, sched->M16, sched->two_c);
            }
        }
    }
    for (size_t i = st.q_head; i < st.q_tail; ++i) {
        uint32_t idx = static_cast<uint32_t>(st.q_idx[i]);
        uint64_t ls = st.q_st[i], li = st.q_inc[i];
        while (idx < max_cells) {
            accum_wide_cell_avx512<NumWords, Stride>(io_cells, idx, st.q_words[i], st.q_tag[i], signed_cnt);
            idx = next_cell_q24(idx, splitmix64_step_one(ls, li), sched->E64, sched->M16, sched->two_c);
        }
    }
    accum_wide_cell_avx512<NumWords, Stride>(
        io_cells, 0u, c0_words, c0_tag, static_cast<uint32_t>(key_count) * signed_cnt);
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
    if (upper_limbs == 0u) {
        if (is_pair3 && cell_stride_bytes == 32u) {
            ingest_narrow_avx512<true>(prf_ctx, ptr, key_count, sign, max_cells,
                                       want_global_s3, want_pinsketch, io_cells,
                                       io_vtc_lo, io_vtc_hi, io_global_s3, io_pinsketch_odd, &sched);
        } else {
            ingest_narrow_avx512<false>(prf_ctx, ptr, key_count, sign, max_cells,
                                        want_global_s3, want_pinsketch, io_cells,
                                        io_vtc_lo, io_vtc_hi, io_global_s3, io_pinsketch_odd, &sched);
        }
        return;
    }
    if (cell_stride_bytes == 80u) {
        ingest_wide_avx512<8u, 80u>(prf_ctx, ptr, key_count, sign, max_cells,
                                    is_pair3, upper_limbs, want_global_s3, want_pinsketch,
                                    io_cells, io_vtc_lo, io_vtc_hi, io_global_s3, io_pinsketch_odd, &sched);
    } else if (cell_stride_bytes == 48u) {
        ingest_wide_avx512<4u, 48u>(prf_ctx, ptr, key_count, sign, max_cells,
                                    is_pair3, upper_limbs, want_global_s3, want_pinsketch,
                                    io_cells, io_vtc_lo, io_vtc_hi, io_global_s3, io_pinsketch_odd, &sched);
    } else {
        ingest_wide_avx512<2u, 32u>(prf_ctx, ptr, key_count, sign, max_cells,
                                    is_pair3, upper_limbs, want_global_s3, want_pinsketch,
                                    io_cells, io_vtc_lo, io_vtc_hi, io_global_s3, io_pinsketch_odd, &sched);
    }
}
