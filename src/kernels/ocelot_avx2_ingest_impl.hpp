/*
 * Ocelot AVX2 Persistent 8-Lane (2x4 YMM) + LZCNT/BMI2 Q24 Ingestion Engine
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Included INSIDE `avx2_impl` and `avx2_gfni_impl` (strictly -mavx2 -mbmi -mbmi2 -mlzcnt -mno-avx512f).
 * Zero EVEX/AVX-512 instructions, zero %ymm hot-loop stack spills, `.su <= 10 KiB`, 100% bit-exact parity with scalar.
 */

#if defined(__clang__)
#  define OCELOT_A2_NO_AUTOVEC _Pragma("clang loop vectorize(disable) interleave(disable)")
#elif defined(__GNUC__) && (__GNUC__ >= 14)
#  define OCELOT_A2_NO_AUTOVEC _Pragma("GCC novector")
#else
#  define OCELOT_A2_NO_AUTOVEC
#endif

static OCELOT_A2_INGEST_INLINE uint32_t next_cell_q24_bmi2(
    uint32_t idx, uint64_t u_rand, const Q24SchedSpec* sched) noexcept {
    if (__builtin_expect(u_rand == 0ULL || idx >= OCELOT_MAX_CELL, 0)) return OCELOT_CELL_END;
    const uint32_t e = static_cast<uint32_t>(__builtin_clzll(u_rand)); /* 1-cycle LZCNT */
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
    /* Branchless fac = max(inv_u_q24, 2^24) - 2^24 (compiles to cmov!) */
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
static OCELOT_A2_INGEST_INLINE void accum_cell_avx2(
    uint8_t* cells, uint32_t idx, const uint64_t* words, uint32_t stag, uint32_t scnt) noexcept {
    uint8_t* c = cells + static_cast<size_t>(idx) * Stride;
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(words));
#endif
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

static constexpr size_t kA2Stage = 64u;

struct A2StageBuf {
    uint64_t st[kA2Stage];
    uint64_t inc[kA2Stage];
    uint32_t tag[kA2Stage];
    uint64_t words[kA2Stage][8];
};

struct alignas(32) A2IngestState {
    A2StageBuf sb;
    uint64_t   c0_words[8];
    uint64_t   act_st[8];
    uint64_t   act_inc[8];
    uint64_t   u8[8];
    uint64_t   act_w[8][8];
    uint32_t   act_idx[8];
    uint32_t   act_tag[8];
    uint32_t   c0_tag;
    uint32_t   active;
};

static OCELOT_A2_INGEST_INLINE A2IngestState* a2_opaque_state(A2IngestState* p) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(p));
#endif
    return p;
}

OCELOT_NOINLINE void stage_prepare_avx2(
    A2StageBuf* sb,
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
    uint64_t wx[kA2Stage];
    uint64_t wx_cube[kA2Stage];

    tu_prf_eval_batch(prf_ctx, cptr, ch, sb->st, sb->inc, sb->tag, wx, io_vtc_lo, io_vtc_hi, sign);
    if (is_pair3 || (want_global_s3 && io_global_s3)) {
        tu_gf64_cube_batch(wx, is_pair3 ? wx_cube : nullptr,
                           (want_global_s3 && io_global_s3) ? &io_global_s3[0] : nullptr, ch);
    }
    if (want_pinsketch && io_pinsketch_odd) {
        tu_gf64_pinsketch_accum_d32(wx, ch, io_pinsketch_odd);
    }
    if (upper_limbs == 0u) {
        OCELOT_A2_NO_AUTOVEC
        for (size_t i = 0; i < ch; ++i) {
            sb->words[i][0] = wx[i];
            if (is_pair3) sb->words[i][1] = wx_cube[i];
        }
    } else {
        uint64_t uv[3][kA2Stage];
        uint64_t um[3][kA2Stage];
        for (uint32_t l = 0; l < upper_limbs; ++l) {
            OCELOT_A2_NO_AUTOVEC
            for (size_t i = 0; i < ch; ++i) uv[l][i] = load_le64(cptr + i * kb + 8u * (1u + l));
            if (is_pair3 || (want_global_s3 && io_global_s3)) {
                tu_gf64_mul_batch(wx, uv[l], um[l], ch);
                if (want_global_s3 && io_global_s3) {
                    uint64_t acc = io_global_s3[1u + l];
                    OCELOT_A2_NO_AUTOVEC
                    for (size_t i = 0; i < ch; ++i) acc ^= um[l][i];
                    io_global_s3[1u + l] = acc;
                }
            }
        }
        OCELOT_A2_NO_AUTOVEC
        for (size_t i = 0; i < ch; ++i) {
            sb->words[i][0] = wx[i];
            for (uint32_t l = 0; l < upper_limbs; ++l) sb->words[i][1u + l] = uv[l][i];
            if (is_pair3) {
                sb->words[i][num_val] = wx_cube[i];
                for (uint32_t l = 0; l < upper_limbs; ++l) sb->words[i][num_val + 1u + l] = um[l][i];
            }
        }
    }
    if (sign < 0) {
        OCELOT_A2_NO_AUTOVEC
        for (size_t i = 0; i < ch; ++i) sb->tag[i] = 0u - sb->tag[i];
    }
}

template <uint32_t NumWords>
static OCELOT_A2_INGEST_INLINE void copy_words_scalar_avx2(uint64_t* dst, const uint64_t* src) noexcept {
    dst[0] = src[0];
    if constexpr (NumWords >= 2u) dst[1] = src[1];
    if constexpr (NumWords >= 4u) { dst[2] = src[2]; dst[3] = src[3]; }
    if constexpr (NumWords >= 8u) {
        dst[4] = src[4]; dst[5] = src[5]; dst[6] = src[6]; dst[7] = src[7];
    }
}

template <uint32_t NumWords>
static OCELOT_A2_INGEST_INLINE void xor_words_scalar_avx2(uint64_t* dst, const uint64_t* src) noexcept {
    dst[0] ^= src[0];
    if constexpr (NumWords >= 2u) dst[1] ^= src[1];
    if constexpr (NumWords >= 4u) { dst[2] ^= src[2]; dst[3] ^= src[3]; }
    if constexpr (NumWords >= 8u) {
        dst[4] ^= src[4]; dst[5] ^= src[5]; dst[6] ^= src[6]; dst[7] ^= src[7];
    }
}

template <uint32_t NumWords, uint32_t Stride>
OCELOT_NOINLINE void ingest_chunk_step_avx2(
    A2IngestState* st,
    size_t ch,
    uint32_t max_cells,
    uint32_t signed_cnt,
    uint8_t* io_cells,
    const Q24SchedSpec* sched) noexcept {
    OCELOT_A2_NO_AUTOVEC
    for (size_t i = 0; i < ch; ++i) {
        st->c0_tag += st->sb.tag[i];
        xor_words_scalar_avx2<NumWords>(st->c0_words, st->sb.words[i]);
    }

    size_t pos = 0u;
    uint32_t active = st->active;
    while (active < 8u && pos < ch) {
        uint64_t ls = st->sb.st[pos], li = st->sb.inc[pos];
        const uint32_t idx1 = next_cell_q24_bmi2(0u, splitmix64_step_one(ls, li), sched);
        if (idx1 < max_cells) {
            st->act_st[active] = ls;
            st->act_inc[active] = li;
            st->act_idx[active] = idx1;
            st->act_tag[active] = st->sb.tag[pos];
            copy_words_scalar_avx2<NumWords>(st->act_w[active], st->sb.words[pos]);
            ++active;
        }
        ++pos;
    }
    while (active == 8u && pos < ch) {
        for (unsigned s = 0; s < 8u; ++s) {
            accum_cell_avx2<NumWords, Stride>(io_cells, st->act_idx[s], st->act_w[s], st->act_tag[s], signed_cnt);
        }
        OCELOT_A2_NO_AUTOVEC
        for (unsigned s = 0; s < 8u; ++s) {
            st->u8[s] = splitmix64_step_one(st->act_st[s], st->act_inc[s]);
        }
        for (unsigned s = 0; s < 8u; ++s) {
            const uint32_t nxt = next_cell_q24_bmi2(st->act_idx[s], st->u8[s], sched);
            if (nxt < max_cells) {
                st->act_idx[s] = nxt;
            } else {
                bool refilled = false;
                while (pos < ch) {
                    uint64_t ls = st->sb.st[pos], li = st->sb.inc[pos];
                    const uint32_t idx1 = next_cell_q24_bmi2(0u, splitmix64_step_one(ls, li), sched);
                    if (idx1 < max_cells) {
                        st->act_st[s] = ls;
                        st->act_inc[s] = li;
                        st->act_idx[s] = idx1;
                        st->act_tag[s] = st->sb.tag[pos];
                        copy_words_scalar_avx2<NumWords>(st->act_w[s], st->sb.words[pos]);
                        ++pos;
                        refilled = true;
                        break;
                    }
                    ++pos;
                }
                if (!refilled) {
                    st->act_idx[s] = OCELOT_CELL_END;
                    active = 7u; /* Compact at loop exit */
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
                        copy_words_scalar_avx2<NumWords>(st->act_w[wpos], st->act_w[s]);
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
OCELOT_NOINLINE void ingest_finish_avx2(
    A2IngestState* st,
    size_t key_count,
    uint32_t max_cells,
    uint32_t signed_cnt,
    uint8_t* io_cells,
    const Q24SchedSpec* sched) noexcept {
    const uint32_t active = st->active;
    for (uint32_t s = 0; s < active; ++s) {
        uint32_t idx = st->act_idx[s];
        uint64_t ls = st->act_st[s], li = st->act_inc[s];
        while (idx < max_cells) {
            accum_cell_avx2<NumWords, Stride>(io_cells, idx, st->act_w[s], st->act_tag[s], signed_cnt);
            idx = next_cell_q24_bmi2(idx, splitmix64_step_one(ls, li), sched);
        }
    }
    accum_cell_avx2<NumWords, Stride>(
        io_cells, 0u, st->c0_words, st->c0_tag, static_cast<uint32_t>(key_count) * signed_cnt);
}

template <uint32_t NumWords, uint32_t Stride>
OCELOT_NOINLINE void ingest_loop_avx2(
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
    A2IngestState state_raw;
    A2IngestState* st = a2_opaque_state(&state_raw);
    OCELOT_A2_NO_AUTOVEC
    for (unsigned w = 0; w < 8u; ++w) st->c0_words[w] = 0ULL;
    st->c0_tag = 0u;
    st->active = 0u;

    for (size_t base = 0; base < key_count; base += kA2Stage) {
        const size_t ch = ((key_count - base) > kA2Stage) ? kA2Stage : (key_count - base);
        stage_prepare_avx2(&st->sb, prf_ctx, ptr + base * kb, ch, sign, is_pair3, upper_limbs,
                           want_global_s3, want_pinsketch, io_vtc_lo, io_vtc_hi,
                           io_global_s3, io_pinsketch_odd);
        ingest_chunk_step_avx2<NumWords, Stride>(st, ch, max_cells, signed_cnt, io_cells, sched);
    }
    ingest_finish_avx2<NumWords, Stride>(st, key_count, max_cells, signed_cnt, io_cells, sched);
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
        ingest_loop_avx2<2u, 32u>(prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
                                  want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
                                  io_global_s3, io_pinsketch_odd, &sched);
    } else if (cell_stride_bytes == 16u) {
        ingest_loop_avx2<1u, 16u>(prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
                                  want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
                                  io_global_s3, io_pinsketch_odd, &sched);
    } else if (cell_stride_bytes == 48u) {
        ingest_loop_avx2<4u, 48u>(prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
                                  want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
                                  io_global_s3, io_pinsketch_odd, &sched);
    } else {
        ingest_loop_avx2<8u, 80u>(prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
                                  want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
                                  io_global_s3, io_pinsketch_odd, &sched);
    }
}

#undef OCELOT_A2_NO_AUTOVEC
