/*
 * Ocelot Portable Direct-Scatter + Cell-0 Hoist Q24 Ingestion Engine
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Included INSIDE `scalar`, `ssse3`, `neon_v80`, `neon_pmull`, and `wasm_simd128` private namespaces.
 * Strictly zero SIMD intrinsics here (uses pure GPRs for scalar + caller-supplied `tu_prf_eval_batch`,
 * `tu_gf64_cube_batch`, `tu_gf64_mul_batch`, `tu_gf64_pinsketch_accum_d32`), guaranteeing:
 *   - 0 SSE/XMM leaks in `scalar`
 *   - 0 Q-spills & 0 `eor3` in `neon_v80` & `neon_pmull` (ELF & Mach-O, all CPUs)
 *   - `.su <= 8 KiB` (<< 12,288 B cap)
 */

#if defined(__clang__)
#  define OCELOT_GEN_NO_AUTOVEC _Pragma("clang loop vectorize(disable) interleave(disable)")
#  define OCELOT_GEN_FN_NO_AUTOVEC
#elif defined(__GNUC__)
#  if __GNUC__ >= 14
#    define OCELOT_GEN_NO_AUTOVEC _Pragma("GCC novector")
#  else
#    define OCELOT_GEN_NO_AUTOVEC
#  endif
#  define OCELOT_GEN_FN_NO_AUTOVEC __attribute__((optimize("no-tree-vectorize", "no-tree-slp-vectorize")))
#else
#  define OCELOT_GEN_NO_AUTOVEC
#  define OCELOT_GEN_FN_NO_AUTOVEC
#endif

#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_GEN_MEMCPY __builtin_memcpy
#else
#  define OCELOT_GEN_MEMCPY memcpy
#endif

static constexpr size_t kGenStage = 64u;

struct GenStageBuf {
    uint64_t st[kGenStage];
    uint64_t inc[kGenStage];
    uint32_t tag[kGenStage];
    uint64_t words[kGenStage][8];
    uint64_t c0_words[8];
    uint32_t c0_tag;
};

OCELOT_NOINLINE void gen_stage_prepare(
    GenStageBuf* sb,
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
    uint64_t wx[kGenStage];
    uint64_t wx_cube[kGenStage];

    tu_prf_eval_batch(prf_ctx, cptr, ch, sb->st, sb->inc, sb->tag, wx, io_vtc_lo, io_vtc_hi, sign);
    if (is_pair3 || (want_global_s3 && io_global_s3)) {
        tu_gf64_cube_batch(wx, is_pair3 ? wx_cube : nullptr,
                           (want_global_s3 && io_global_s3) ? &io_global_s3[0] : nullptr, ch);
    }
    if (want_pinsketch && io_pinsketch_odd) {
        tu_gf64_pinsketch_accum_d32(wx, ch, io_pinsketch_odd);
    }
    if (upper_limbs == 0u) {
        OCELOT_GEN_NO_AUTOVEC
        for (size_t i = 0; i < ch; ++i) {
            sb->words[i][0] = wx[i];
            if (is_pair3) sb->words[i][1] = wx_cube[i];
        }
    } else {
        uint64_t uv[3][kGenStage];
        uint64_t um[3][kGenStage];
        for (uint32_t l = 0; l < upper_limbs; ++l) {
            OCELOT_GEN_NO_AUTOVEC
            for (size_t i = 0; i < ch; ++i) uv[l][i] = tu_load_le64(cptr + i * kb + 8u * (1u + l));
            if (is_pair3 || (want_global_s3 && io_global_s3)) {
                tu_gf64_mul_batch(wx, uv[l], um[l], ch);
                if (want_global_s3 && io_global_s3) {
                    uint64_t acc = io_global_s3[1u + l];
                    OCELOT_GEN_NO_AUTOVEC
                    for (size_t i = 0; i < ch; ++i) acc ^= um[l][i];
                    io_global_s3[1u + l] = acc;
                }
            }
        }
        for (size_t i = 0; i < ch; ++i) {
            sb->words[i][0] = wx[i];
            OCELOT_GEN_NO_AUTOVEC
            for (uint32_t l = 0; l < upper_limbs; ++l) sb->words[i][1u + l] = uv[l][i];
            if (is_pair3) {
                sb->words[i][num_val] = wx_cube[i];
                OCELOT_GEN_NO_AUTOVEC
                for (uint32_t l = 0; l < upper_limbs; ++l) sb->words[i][num_val + 1u + l] = um[l][i];
            }
        }
    }
    if (sign < 0) {
        OCELOT_GEN_NO_AUTOVEC
        for (size_t i = 0; i < ch; ++i) sb->tag[i] = 0u - sb->tag[i];
    }
}

template <uint32_t NumWords, uint32_t Stride>
OCELOT_NOINLINE OCELOT_GEN_FN_NO_AUTOVEC void gen_scatter_chunk(
    GenStageBuf* sb,
    size_t ch,
    uint8_t* __restrict io_cells,
    uint32_t max_cells,
    uint32_t signed_cnt,
    const Q24SchedSpec* sched,
    uint32_t is_first,
    uint32_t is_last,
    size_t total_keys) noexcept {
    uint64_t* c0_words = sb->c0_words;
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(c0_words));
#endif
    uint32_t c0_tag = is_first ? 0u : sb->c0_tag;
    if (is_first) {
        OCELOT_GEN_NO_AUTOVEC
        for (uint32_t w = 0; w < NumWords; ++w) {
            c0_words[w] = 0ULL;
        }
    }

    for (size_t i = 0; i < ch; ++i) {
        const uint32_t stag = sb->tag[i];
        const uint64_t* iw = sb->words[i];
        c0_tag += stag;
        OCELOT_GEN_NO_AUTOVEC
        for (uint32_t w = 0; w < NumWords; ++w) c0_words[w] ^= iw[w];
        uint64_t ls = sb->st[i], li = sb->inc[i];
        auto advance = [&](uint32_t cell) noexcept {
            const uint64_t u = splitmix64_step_one(ls, li);
#if defined(__aarch64__) || defined(_M_ARM64) || defined(__x86_64__) || defined(_M_X64)
            return next_cell_q24_small(cell, u, *sched);
#else
            return next_cell_q24(cell, u, sched->E64, sched->M16, sched->two_c);
#endif
        };
        uint32_t idx = advance(0u);
        while (idx < max_cells) {
            uint8_t* c = io_cells + static_cast<size_t>(idx) * Stride;
            OCELOT_GEN_NO_AUTOVEC
            for (uint32_t w = 0; w < NumWords; ++w) {
                uint64_t v;
                OCELOT_GEN_MEMCPY(&v, c + w * 8u, sizeof(v));
                v ^= iw[w];
                OCELOT_GEN_MEMCPY(c + w * 8u, &v, sizeof(v));
            }
            uint32_t tp[2];
            OCELOT_GEN_MEMCPY(tp, c + Stride - 8u, sizeof(tp));
            tp[0] += stag;
            tp[1] += signed_cnt;
            OCELOT_GEN_MEMCPY(c + Stride - 8u, tp, sizeof(tp));
            idx = advance(idx);
        }
    }
    if (is_last) {
        OCELOT_GEN_NO_AUTOVEC
        for (uint32_t w = 0; w < NumWords; ++w) {
            uint64_t v;
            OCELOT_GEN_MEMCPY(&v, io_cells + w * 8u, sizeof(v));
            v ^= c0_words[w];
            OCELOT_GEN_MEMCPY(io_cells + w * 8u, &v, sizeof(v));
        }
        uint32_t tp0[2];
        OCELOT_GEN_MEMCPY(tp0, io_cells + Stride - 8u, sizeof(tp0));
        tp0[0] += c0_tag;
        tp0[1] += static_cast<uint32_t>(total_keys) * signed_cnt;
        OCELOT_GEN_MEMCPY(io_cells + Stride - 8u, tp0, sizeof(tp0));
    } else {
        sb->c0_tag = c0_tag;
    }
}

template <uint32_t NumWords, uint32_t Stride>
OCELOT_NOINLINE void gen_ingest_loop(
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
    GenStageBuf sb;

    for (size_t base = 0; base < key_count; base += kGenStage) {
        const size_t ch = ((key_count - base) > kGenStage) ? kGenStage : (key_count - base);
        gen_stage_prepare(&sb, prf_ctx, ptr + base * kb, ch, sign, is_pair3, upper_limbs,
                          want_global_s3, want_pinsketch, io_vtc_lo, io_vtc_hi,
                          io_global_s3, io_pinsketch_odd);
        gen_scatter_chunk<NumWords, Stride>(&sb, ch, io_cells, max_cells, signed_cnt, sched,
                                            (base == 0u) ? 1u : 0u,
                                            (base + ch >= key_count) ? 1u : 0u,
                                            key_count);
    }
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
        gen_ingest_loop<2u, 32u>(prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
                                 want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
                                 io_global_s3, io_pinsketch_odd, &sched);
    } else if (cell_stride_bytes == 16u) {
        gen_ingest_loop<1u, 16u>(prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
                                 want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
                                 io_global_s3, io_pinsketch_odd, &sched);
    } else if (cell_stride_bytes == 48u) {
        gen_ingest_loop<4u, 48u>(prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
                                 want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
                                 io_global_s3, io_pinsketch_odd, &sched);
    } else {
        gen_ingest_loop<8u, 80u>(prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
                                 want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
                                 io_global_s3, io_pinsketch_odd, &sched);
    }
}

#undef OCELOT_GEN_NO_AUTOVEC
#undef OCELOT_GEN_MEMCPY
