/*
 * Ocelot Persistent 4-Slot Register-Resident ARM64 NEON Q24 Streaming Ingestion Engine
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Included INSIDE `neon_v80_impl` and `neon_pmull_impl` private namespaces.
 * Keeps 4 independent SplitMix64 + Q24 skip-sampler streams 100% resident in hardware
 * GPR/NEON registers (`st0..st3`, `inc0..inc3`, `idx0..idx3`, `vw0..vw3`/`wp0..wp3`),
 * overlapping 4 latency chains across ARM64's superscalar integer & SIMD pipes with
 * zero stack-array reloads, zero sink-cell thrashing, and zero Q-register stack spills!
 */

#if defined(__clang__)
#  define OCELOT_ARM_NO_AUTOVEC _Pragma("clang loop vectorize(disable) interleave(disable)")
#elif defined(__GNUC__) && __GNUC__ >= 14
#  define OCELOT_ARM_NO_AUTOVEC _Pragma("GCC novector")
#else
#  define OCELOT_ARM_NO_AUTOVEC
#endif

#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_ARM_ING_INLINE __attribute__((always_inline)) inline
#else
#  define OCELOT_ARM_ING_INLINE inline
#endif

static constexpr size_t kArmStage = 64u;

template <uint32_t NumWords>
struct ArmStageBuf {
    alignas(16) uint64_t st[kArmStage];
    alignas(16) uint64_t inc[kArmStage];
    alignas(16) uint32_t tag[kArmStage];
    alignas(16) uint64_t words[kArmStage][NumWords];
};

template <typename T>
static OCELOT_ARM_ING_INLINE T* arm_ing_opaque_ptr(T* p) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(p));
#endif
    return p;
}

/* +w barrier blocks Clang/GCC from fusing 3-way XOR into post-v8.0 SHA3 eor3! */
static OCELOT_ARM_ING_INLINE uint64x2_t arm_ing_xor_u64x2(uint64x2_t a, uint64x2_t b) noexcept {
    uint64x2_t r = veorq_u64(a, b);
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+w"(r));
#endif
    return r;
}

static OCELOT_ARM_ING_INLINE uint64x2_t arm_ing_ld128_u64(const uint8_t* p) noexcept {
    return vreinterpretq_u64_u8(vld1q_u8(p));
}

static OCELOT_ARM_ING_INLINE void arm_ing_st128_u64(uint8_t* p, uint64x2_t v) noexcept {
    vst1q_u8(p, vreinterpretq_u8_u64(v));
}

static OCELOT_ARM_ING_INLINE void accum_tc_arm64(uint8_t* dst_tc, uint32x2_t vtc) noexcept {
    const uint32x2_t cur = vreinterpret_u32_u8(vld1_u8(dst_tc));
    vst1_u8(dst_tc, vreinterpret_u8_u32(vadd_u32(cur, vtc)));
}

template <uint32_t NumWords, uint32_t Stride>
static OCELOT_ARM_ING_INLINE void accum_cell_ptr_arm64(
    uint8_t* __restrict dst,
    const uint64_t* __restrict w,
    uint32x2_t vtc) noexcept {
    if constexpr (NumWords == 1u) {
        uint64_t cur = 0ULL;
        __builtin_memcpy(&cur, dst, 8u);
        cur ^= w[0];
        __builtin_memcpy(dst, &cur, 8u);
    } else if constexpr (NumWords == 2u) {
        arm_ing_st128_u64(dst, arm_ing_xor_u64x2(arm_ing_ld128_u64(dst), vld1q_u64(w)));
    } else if constexpr (NumWords == 4u) {
        arm_ing_st128_u64(dst +  0u, arm_ing_xor_u64x2(arm_ing_ld128_u64(dst +  0u), vld1q_u64(w + 0)));
        arm_ing_st128_u64(dst + 16u, arm_ing_xor_u64x2(arm_ing_ld128_u64(dst + 16u), vld1q_u64(w + 2)));
    } else {
        arm_ing_st128_u64(dst +  0u, arm_ing_xor_u64x2(arm_ing_ld128_u64(dst +  0u), vld1q_u64(w + 0)));
        arm_ing_st128_u64(dst + 16u, arm_ing_xor_u64x2(arm_ing_ld128_u64(dst + 16u), vld1q_u64(w + 2)));
        arm_ing_st128_u64(dst + 32u, arm_ing_xor_u64x2(arm_ing_ld128_u64(dst + 32u), vld1q_u64(w + 4)));
        arm_ing_st128_u64(dst + 48u, arm_ing_xor_u64x2(arm_ing_ld128_u64(dst + 48u), vld1q_u64(w + 6)));
    }
    accum_tc_arm64(dst + (Stride - 8u), vtc);
}

/*
 * Branch-free raw Q24 skip-sampler step returning uint64_t `nxt64`:
 *   - If `nxt64 < uint64_t(max_cells)` (with `max_cells <= OCELOT_MAX_CELL = 0xFFFFFFFEu`),
 *     `uint32_t(nxt64)` is 100% bit-identical to `next_cell_q24(idx, u_rand, E, M, TwoC)`.
 *   - If `nxt64 >= uint64_t(max_cells)`, the key's stream has terminated (`>= max_cells`).
 * Zero inner branches on the 99.609% (`u_rand >= 2^56`, `e < 8`) hot path!
 */
template <uint32_t SchedId>
static OCELOT_ARM_ING_INLINE uint64_t next_cell_q24_raw_arm64(
    uint32_t idx,
    uint64_t u_rand) noexcept {
    constexpr const uint64_t* E =
        (SchedId == kSchedBeta120) ? kSchedE_Beta120 :
        (SchedId == kSchedBeta162) ? kSchedE_Beta162 : kSchedE_Beta150Est;
    constexpr const uint16_t* M =
        (SchedId == kSchedBeta120) ? kSchedM_Beta120 :
        (SchedId == kSchedBeta162) ? kSchedM_Beta162 : kSchedM_Beta150Est;
    constexpr uint32_t TwoC = (SchedId == kSchedBeta162) ? 3u : 2u;
    constexpr uint64_t kBias = static_cast<uint64_t>(TwoC - 2u) << 24;

    if (__builtin_expect((u_rand >> 56) != 0ULL, 1)) {
        const uint32_t e = static_cast<uint32_t>(__builtin_clzll(u_rand));
        const uint32_t m = static_cast<uint32_t>(((u_rand << e) >> 55) & 0xFFULL);
        const uint64_t inv_u_q24 = (E[e] * static_cast<uint64_t>(M[m])) >> 15;
        const uint64_t two_i_c = 2ULL * static_cast<uint64_t>(idx) + static_cast<uint64_t>(TwoC);
        /* e < 8 => inv_u_q24 <= 0x656DCA93 < 2^31; two_i_c <= 0x1FFFFFFFF < 2^33
         * => two_i_c * inv_u_q24 < 2^63.8 < 2^64, folding idx + 1 with 0 overflow! */
        return (two_i_c * inv_u_q24 - kBias) >> 25;
    }
    return static_cast<uint64_t>(next_cell_q24(idx, u_rand, E, M, TwoC));
}

template <uint32_t NumWords>
OCELOT_NOINLINE void stage_prepare_arm64(
    ArmStageBuf<NumWords>* sb,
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
    alignas(16) uint64_t wx[kArmStage];
    alignas(16) uint64_t wx_cube[kArmStage];

    tu_prf_eval_batch(prf_ctx, cptr, ch, sb->st, sb->inc, sb->tag, wx, io_vtc_lo, io_vtc_hi, sign);
    if (is_pair3 || (want_global_s3 && io_global_s3)) {
        tu_gf64_cube_batch(wx, is_pair3 ? wx_cube : nullptr,
                           (want_global_s3 && io_global_s3) ? &io_global_s3[0] : nullptr, ch);
    }
    if (want_pinsketch && io_pinsketch_odd) {
        tu_gf64_pinsketch_accum_d32(wx, ch, io_pinsketch_odd);
    }
    if (upper_limbs == 0u) {
        if constexpr (NumWords == 1u) {
            OCELOT_ARM_NO_AUTOVEC
            for (size_t i = 0; i < ch; ++i) {
                sb->words[i][0] = wx[i];
            }
        } else {
            size_t i = 0u;
            for (; i + 2u <= ch; i += 2u) {
                const uint64x2_t v0 = vld1q_u64(wx + i);
                const uint64x2_t v1 = vld1q_u64(wx_cube + i);
                vst1q_u64(sb->words[i + 0u], vzip1q_u64(v0, v1));
                vst1q_u64(sb->words[i + 1u], vzip2q_u64(v0, v1));
            }
            for (; i < ch; ++i) {
                sb->words[i][0] = wx[i];
                sb->words[i][1] = wx_cube[i];
            }
        }
    } else if constexpr (NumWords >= 2u) {
        constexpr uint32_t kMaxUpper = (NumWords >= 4u) ? 3u : 1u;
        const uint32_t ul = (upper_limbs <= kMaxUpper) ? upper_limbs : kMaxUpper;
        alignas(16) uint64_t uv[3][kArmStage];
        alignas(16) uint64_t um[3][kArmStage];
        for (uint32_t l = 0; l < ul; ++l) {
            OCELOT_ARM_NO_AUTOVEC
            for (size_t i = 0; i < ch; ++i) {
                uv[l][i] = tu_load_le64(cptr + i * kb + 8u * (1u + l));
            }
            if (is_pair3 || (want_global_s3 && io_global_s3)) {
                tu_gf64_mul_batch(wx, uv[l], um[l], ch);
                if (want_global_s3 && io_global_s3) {
                    uint64_t acc = io_global_s3[1u + l];
                    OCELOT_ARM_NO_AUTOVEC
                    for (size_t i = 0; i < ch; ++i) acc ^= um[l][i];
                    io_global_s3[1u + l] = acc;
                }
            }
        }
        OCELOT_ARM_NO_AUTOVEC
        for (size_t i = 0; i < ch; ++i) {
            sb->words[i][0] = wx[i];
            for (uint32_t l = 0; l < ul; ++l) sb->words[i][1u + l] = uv[l][i];
            if constexpr (NumWords >= 4u) {
                if (is_pair3) {
                    sb->words[i][num_val] = wx_cube[i];
                    for (uint32_t l = 0; l < ul; ++l) sb->words[i][num_val + 1u + l] = um[l][i];
                }
            }
        }
    } else {
        (void)num_val;
    }
    if (sign < 0) {
        OCELOT_ARM_NO_AUTOVEC
        for (size_t i = 0; i < ch; ++i) sb->tag[i] = 0u - sb->tag[i];
    }
}

/* Hoist Cell-0 accumulation per chunk in registers and flush directly into io_cells[0] */
template <uint32_t NumWords, uint32_t Stride>
OCELOT_NOINLINE void flush_cell0_chunk_arm64(
    const ArmStageBuf<NumWords>* sb,
    size_t ch,
    uint32_t signed_cnt,
    uint8_t* io_cells) noexcept {
    uint32_t c0_tag = 0u;
    OCELOT_ARM_NO_AUTOVEC
    for (size_t i = 0; i < ch; ++i) {
        c0_tag += sb->tag[i];
    }
    if constexpr (NumWords == 1u) {
        uint64_t x0 = 0ULL;
        OCELOT_ARM_NO_AUTOVEC
        for (size_t i = 0; i < ch; ++i) x0 ^= sb->words[i][0];
        uint64_t cur = 0ULL;
        __builtin_memcpy(&cur, io_cells, 8u);
        cur ^= x0;
        __builtin_memcpy(io_cells, &cur, 8u);
    } else if constexpr (NumWords == 2u) {
        uint64x2_t v0 = vdupq_n_u64(0ULL);
        for (size_t i = 0; i < ch; ++i) {
            v0 = arm_ing_xor_u64x2(v0, vld1q_u64(sb->words[i]));
        }
        arm_ing_st128_u64(io_cells, arm_ing_xor_u64x2(arm_ing_ld128_u64(io_cells), v0));
    } else if constexpr (NumWords == 4u) {
        uint64x2_t v0 = vdupq_n_u64(0ULL), v1 = vdupq_n_u64(0ULL);
        for (size_t i = 0; i < ch; ++i) {
            v0 = arm_ing_xor_u64x2(v0, vld1q_u64(sb->words[i] + 0));
            v1 = arm_ing_xor_u64x2(v1, vld1q_u64(sb->words[i] + 2));
        }
        arm_ing_st128_u64(io_cells +  0u, arm_ing_xor_u64x2(arm_ing_ld128_u64(io_cells +  0u), v0));
        arm_ing_st128_u64(io_cells + 16u, arm_ing_xor_u64x2(arm_ing_ld128_u64(io_cells + 16u), v1));
    } else {
        uint64x2_t v0 = vdupq_n_u64(0ULL), v1 = vdupq_n_u64(0ULL);
        uint64x2_t v2 = vdupq_n_u64(0ULL), v3 = vdupq_n_u64(0ULL);
        for (size_t i = 0; i < ch; ++i) {
            v0 = arm_ing_xor_u64x2(v0, vld1q_u64(sb->words[i] + 0));
            v1 = arm_ing_xor_u64x2(v1, vld1q_u64(sb->words[i] + 2));
            v2 = arm_ing_xor_u64x2(v2, vld1q_u64(sb->words[i] + 4));
            v3 = arm_ing_xor_u64x2(v3, vld1q_u64(sb->words[i] + 6));
        }
        arm_ing_st128_u64(io_cells +  0u, arm_ing_xor_u64x2(arm_ing_ld128_u64(io_cells +  0u), v0));
        arm_ing_st128_u64(io_cells + 16u, arm_ing_xor_u64x2(arm_ing_ld128_u64(io_cells + 16u), v1));
        arm_ing_st128_u64(io_cells + 32u, arm_ing_xor_u64x2(arm_ing_ld128_u64(io_cells + 32u), v2));
        arm_ing_st128_u64(io_cells + 48u, arm_ing_xor_u64x2(arm_ing_ld128_u64(io_cells + 48u), v3));
    }
    const uint64_t tc64 = static_cast<uint64_t>(c0_tag) |
        (static_cast<uint64_t>(static_cast<uint32_t>(ch) * signed_cnt) << 32);
    accum_tc_arm64(io_cells + (Stride - 8u), vreinterpret_u32_u64(vcreate_u64(tc64)));
}

template <uint32_t SchedId, uint32_t NumWords, uint32_t Stride>
OCELOT_NOINLINE void ingest_loop_arm64(
    const OcelotPrfCtx* prf_ctx,
    const uint8_t* ptr,
    size_t key_count,
    int32_t sign,
    uint32_t max_cells,
    uint32_t is_pair3,
    uint32_t upper_limbs,
    uint32_t want_global_s3,
    uint32_t want_pinsketch,
    uint8_t* __restrict io_cells,
    uint64_t* io_vtc_lo,
    uint64_t* io_vtc_hi,
    uint64_t* io_global_s3,
    uint64_t* io_pinsketch_odd) noexcept {
    const uint32_t kb = prf_ctx->key_bytes;
    const uint32_t signed_cnt = (sign >= 0) ? 1u : UINT32_C(0xFFFFFFFF);
    const uint64_t cnt_hi64 = static_cast<uint64_t>(signed_cnt) << 32;
    const uint64_t max_cells64 = static_cast<uint64_t>(max_cells);
    ArmStageBuf<NumWords> sb_raw;
    ArmStageBuf<NumWords>* sb_p = arm_ing_opaque_ptr(&sb_raw);
    ArmStageBuf<NumWords>& sb = *sb_p;

    /* Surviving <= 4 items across 64-key chunk boundaries (only copied <= 4 times per 64 keys!) */
    uint64_t sv_st[4], sv_inc[4], sv_tc[4];
    uint32_t sv_idx[4];
    alignas(16) uint64_t sv_w_raw[4][NumWords];
    uint64_t (*sv_w)[NumWords] = arm_ing_opaque_ptr(sv_w_raw);
    uint32_t active = 0u;

    for (size_t base = 0; base < key_count; base += kArmStage) {
        const size_t ch = ((key_count - base) > kArmStage) ? kArmStage : (key_count - base);
        stage_prepare_arm64<NumWords>(
            &sb, prf_ctx, ptr + base * kb, ch, sign, is_pair3, upper_limbs,
            want_global_s3, want_pinsketch, io_vtc_lo, io_vtc_hi,
            io_global_s3, io_pinsketch_odd);

        flush_cell0_chunk_arm64<NumWords, Stride>(&sb, ch, signed_cnt, io_cells);
        if (max_cells <= 1u) continue;

        size_t pos = 0u;
        while (active < 4u && pos < ch) {
            sv_st[active]  = sb.st[pos];
            sv_inc[active] = sb.inc[pos];
            sv_tc[active]  = static_cast<uint64_t>(sb.tag[pos]) | cnt_hi64;
            sv_idx[active] = 0u;
            for (uint32_t w = 0; w < NumWords; ++w) sv_w[active][w] = sb.words[pos][w];
            ++active;
            ++pos;
        }

        if (active == 4u) {
            /* Load all 4 slots into dedicated hardware registers! */
            uint64_t st0 = sv_st[0], st1 = sv_st[1], st2 = sv_st[2], st3 = sv_st[3];
            uint64_t inc0 = sv_inc[0], inc1 = sv_inc[1], inc2 = sv_inc[2], inc3 = sv_inc[3];
            uint32_t idx0 = sv_idx[0], idx1 = sv_idx[1], idx2 = sv_idx[2], idx3 = sv_idx[3];
            uint64_t tc0 = sv_tc[0], tc1 = sv_tc[1], tc2 = sv_tc[2], tc3 = sv_tc[3];

            if constexpr (NumWords == 2u) {
                /* Register-resident 128-bit payload path (PAIR3 4B/8B & KEY128_24B) */
                uint64x2_t vw0 = vld1q_u64(sv_w[0]);
                uint64x2_t vw1 = vld1q_u64(sv_w[1]);
                uint64x2_t vw2 = vld1q_u64(sv_w[2]);
                uint64x2_t vw3 = vld1q_u64(sv_w[3]);

                while (pos + 4u <= ch) {
                    const uint64_t u0 = splitmix64_step_one(st0, inc0);
                    const uint64_t u1 = splitmix64_step_one(st1, inc1);
                    const uint64_t u2 = splitmix64_step_one(st2, inc2);
                    const uint64_t u3 = splitmix64_step_one(st3, inc3);

                    const uint64_t nx0 = next_cell_q24_raw_arm64<SchedId>(idx0, u0);
                    const uint64_t nx1 = next_cell_q24_raw_arm64<SchedId>(idx1, u1);
                    const uint64_t nx2 = next_cell_q24_raw_arm64<SchedId>(idx2, u2);
                    const uint64_t nx3 = next_cell_q24_raw_arm64<SchedId>(idx3, u3);

#define OCELOT_STEP_REG2(ST, INC, IDX, VW, TC, NX) \
                    if (__builtin_expect((NX) < max_cells64, 1)) { \
                        IDX = static_cast<uint32_t>(NX); \
                        uint8_t* d_ = io_cells + static_cast<size_t>(NX) * Stride; \
                        arm_ing_st128_u64(d_, arm_ing_xor_u64x2(arm_ing_ld128_u64(d_), VW)); \
                        accum_tc_arm64(d_ + (Stride - 8u), vreinterpret_u32_u64(vcreate_u64(TC))); \
                    } else { \
                        ST  = sb.st[pos]; \
                        INC = sb.inc[pos]; \
                        TC  = static_cast<uint64_t>(sb.tag[pos]) | cnt_hi64; \
                        IDX = 0u; \
                        VW  = vld1q_u64(sb.words[pos]); \
                        ++pos; \
                    }
                    OCELOT_STEP_REG2(st0, inc0, idx0, vw0, tc0, nx0)
                    OCELOT_STEP_REG2(st1, inc1, idx1, vw1, tc1, nx1)
                    OCELOT_STEP_REG2(st2, inc2, idx2, vw2, tc2, nx2)
                    OCELOT_STEP_REG2(st3, inc3, idx3, vw3, tc3, nx3)
#undef OCELOT_STEP_REG2
                }

                sv_st[0] = st0; sv_st[1] = st1; sv_st[2] = st2; sv_st[3] = st3;
                sv_inc[0] = inc0; sv_inc[1] = inc1; sv_inc[2] = inc2; sv_inc[3] = inc3;
                sv_idx[0] = idx0; sv_idx[1] = idx1; sv_idx[2] = idx2; sv_idx[3] = idx3;
                sv_tc[0] = tc0; sv_tc[1] = tc1; sv_tc[2] = tc2; sv_tc[3] = tc3;
                vst1q_u64(sv_w[0], vw0); vst1q_u64(sv_w[1], vw1);
                vst1q_u64(sv_w[2], vw2); vst1q_u64(sv_w[3], vw3);
            } else if constexpr (NumWords == 1u) {
                /* Register-resident 64-bit payload path (SINGLETON 4B/8B) */
                uint64_t w0 = sv_w[0][0], w1 = sv_w[1][0], w2 = sv_w[2][0], w3 = sv_w[3][0];

                while (pos + 4u <= ch) {
                    const uint64_t u0 = splitmix64_step_one(st0, inc0);
                    const uint64_t u1 = splitmix64_step_one(st1, inc1);
                    const uint64_t u2 = splitmix64_step_one(st2, inc2);
                    const uint64_t u3 = splitmix64_step_one(st3, inc3);

                    const uint64_t nx0 = next_cell_q24_raw_arm64<SchedId>(idx0, u0);
                    const uint64_t nx1 = next_cell_q24_raw_arm64<SchedId>(idx1, u1);
                    const uint64_t nx2 = next_cell_q24_raw_arm64<SchedId>(idx2, u2);
                    const uint64_t nx3 = next_cell_q24_raw_arm64<SchedId>(idx3, u3);

#define OCELOT_STEP_REG1(ST, INC, IDX, W, TC, NX) \
                    if (__builtin_expect((NX) < max_cells64, 1)) { \
                        IDX = static_cast<uint32_t>(NX); \
                        uint8_t* d_ = io_cells + static_cast<size_t>(NX) * Stride; \
                        uint64_t cur_ = 0ULL; __builtin_memcpy(&cur_, d_, 8u); cur_ ^= (W); __builtin_memcpy(d_, &cur_, 8u); \
                        accum_tc_arm64(d_ + (Stride - 8u), vreinterpret_u32_u64(vcreate_u64(TC))); \
                    } else { \
                        ST  = sb.st[pos]; \
                        INC = sb.inc[pos]; \
                        TC  = static_cast<uint64_t>(sb.tag[pos]) | cnt_hi64; \
                        IDX = 0u; \
                        W   = sb.words[pos][0]; \
                        ++pos; \
                    }
                    OCELOT_STEP_REG1(st0, inc0, idx0, w0, tc0, nx0)
                    OCELOT_STEP_REG1(st1, inc1, idx1, w1, tc1, nx1)
                    OCELOT_STEP_REG1(st2, inc2, idx2, w2, tc2, nx2)
                    OCELOT_STEP_REG1(st3, inc3, idx3, w3, tc3, nx3)
#undef OCELOT_STEP_REG1
                }

                sv_st[0] = st0; sv_st[1] = st1; sv_st[2] = st2; sv_st[3] = st3;
                sv_inc[0] = inc0; sv_inc[1] = inc1; sv_inc[2] = inc2; sv_inc[3] = inc3;
                sv_idx[0] = idx0; sv_idx[1] = idx1; sv_idx[2] = idx2; sv_idx[3] = idx3;
                sv_tc[0] = tc0; sv_tc[1] = tc1; sv_tc[2] = tc2; sv_tc[3] = tc3;
                sv_w[0][0] = w0; sv_w[1][0] = w1; sv_w[2][0] = w2; sv_w[3][0] = w3;
            } else {
                /* Zero-copy pointer-resident path for wide 48B & 80B cells! */
                const uint64_t* wp0 = sv_w[0];
                const uint64_t* wp1 = sv_w[1];
                const uint64_t* wp2 = sv_w[2];
                const uint64_t* wp3 = sv_w[3];

                while (pos + 4u <= ch) {
                    const uint64_t u0 = splitmix64_step_one(st0, inc0);
                    const uint64_t u1 = splitmix64_step_one(st1, inc1);
                    const uint64_t u2 = splitmix64_step_one(st2, inc2);
                    const uint64_t u3 = splitmix64_step_one(st3, inc3);

                    const uint64_t nx0 = next_cell_q24_raw_arm64<SchedId>(idx0, u0);
                    const uint64_t nx1 = next_cell_q24_raw_arm64<SchedId>(idx1, u1);
                    const uint64_t nx2 = next_cell_q24_raw_arm64<SchedId>(idx2, u2);
                    const uint64_t nx3 = next_cell_q24_raw_arm64<SchedId>(idx3, u3);

#define OCELOT_STEP_REGP(ST, INC, IDX, WP, TC, NX) \
                    if (__builtin_expect((NX) < max_cells64, 1)) { \
                        IDX = static_cast<uint32_t>(NX); \
                        accum_cell_ptr_arm64<NumWords, Stride>( \
                            io_cells + static_cast<size_t>(NX) * Stride, \
                            WP, \
                            vreinterpret_u32_u64(vcreate_u64(TC))); \
                    } else { \
                        ST  = sb.st[pos]; \
                        INC = sb.inc[pos]; \
                        TC  = static_cast<uint64_t>(sb.tag[pos]) | cnt_hi64; \
                        IDX = 0u; \
                        WP  = sb.words[pos]; \
                        ++pos; \
                    }
                    OCELOT_STEP_REGP(st0, inc0, idx0, wp0, tc0, nx0)
                    OCELOT_STEP_REGP(st1, inc1, idx1, wp1, tc1, nx1)
                    OCELOT_STEP_REGP(st2, inc2, idx2, wp2, tc2, nx2)
                    OCELOT_STEP_REGP(st3, inc3, idx3, wp3, tc3, nx3)
#undef OCELOT_STEP_REGP
                }

                sv_st[0] = st0; sv_st[1] = st1; sv_st[2] = st2; sv_st[3] = st3;
                sv_inc[0] = inc0; sv_inc[1] = inc1; sv_inc[2] = inc2; sv_inc[3] = inc3;
                sv_idx[0] = idx0; sv_idx[1] = idx1; sv_idx[2] = idx2; sv_idx[3] = idx3;
                sv_tc[0] = tc0; sv_tc[1] = tc1; sv_tc[2] = tc2; sv_tc[3] = tc3;
                alignas(16) uint64_t tmp_w_raw[4][NumWords];
                uint64_t (*tmp_w)[NumWords] = arm_ing_opaque_ptr(tmp_w_raw);
                const uint64_t* wps[4] = {wp0, wp1, wp2, wp3};
                OCELOT_ARM_NO_AUTOVEC
                for (unsigned s = 0; s < 4u; ++s) {
                    OCELOT_ARM_NO_AUTOVEC
                    for (uint32_t w = 0; w < NumWords; ++w) tmp_w[s][w] = wps[s][w];
                }
                OCELOT_ARM_NO_AUTOVEC
                for (unsigned s = 0; s < 4u; ++s) {
                    OCELOT_ARM_NO_AUTOVEC
                    for (uint32_t w = 0; w < NumWords; ++w) sv_w[s][w] = tmp_w[s][w];
                }
            }
        }

        /* Consume final <= 3 items of chunk while keeping 4 slots active */
        while (active == 4u && pos < ch) {
            uint64_t nx[4];
            OCELOT_ARM_NO_AUTOVEC
            for (unsigned s = 0; s < 4u; ++s) {
                nx[s] = next_cell_q24_raw_arm64<SchedId>(sv_idx[s], splitmix64_step_one(sv_st[s], sv_inc[s]));
            }
            OCELOT_ARM_NO_AUTOVEC
            for (unsigned s = 0; s < 4u; ++s) {
                if (nx[s] < max_cells64) {
                    sv_idx[s] = static_cast<uint32_t>(nx[s]);
                    accum_cell_ptr_arm64<NumWords, Stride>(
                        io_cells + static_cast<size_t>(nx[s]) * Stride,
                        sv_w[s],
                        vreinterpret_u32_u64(vcreate_u64(sv_tc[s])));
                } else if (pos < ch) {
                    sv_st[s]  = sb.st[pos];
                    sv_inc[s] = sb.inc[pos];
                    sv_tc[s]  = static_cast<uint64_t>(sb.tag[pos]) | cnt_hi64;
                    sv_idx[s] = 0u;
                    for (uint32_t w = 0; w < NumWords; ++w) sv_w[s][w] = sb.words[pos][w];
                    ++pos;
                } else {
                    sv_idx[s] = max_cells;
                    active = 3u;
                }
            }
            if (active < 4u) {
                uint32_t wpos = 0u;
                OCELOT_ARM_NO_AUTOVEC
                for (unsigned s = 0; s < 4u; ++s) {
                    if (sv_idx[s] < max_cells) {
                        if (wpos != s) {
                            sv_st[wpos] = sv_st[s]; sv_inc[wpos] = sv_inc[s];
                            sv_tc[wpos] = sv_tc[s]; sv_idx[wpos] = sv_idx[s];
                            for (uint32_t w = 0; w < NumWords; ++w) sv_w[wpos][w] = sv_w[s][w];
                        }
                        ++wpos;
                    }
                }
                active = wpos;
            }
        }
    }

    /* Final drain of <= 4 active slots after all chunks */
    OCELOT_ARM_NO_AUTOVEC
    for (uint32_t s = 0; s < active; ++s) {
        uint32_t idx = sv_idx[s];
        uint64_t ls = sv_st[s], li = sv_inc[s];
        const uint32x2_t vtc = vreinterpret_u32_u64(vcreate_u64(sv_tc[s]));
        for (;;) {
            const uint64_t nx = next_cell_q24_raw_arm64<SchedId>(idx, splitmix64_step_one(ls, li));
            if (nx >= max_cells64) break;
            idx = static_cast<uint32_t>(nx);
            accum_cell_ptr_arm64<NumWords, Stride>(
                io_cells + static_cast<size_t>(nx) * Stride, sv_w[s], vtc);
        }
    }
}

template <uint32_t NumWords, uint32_t Stride>
static OCELOT_ARM_ING_INLINE void dispatch_ingest_sched_arm64(
    uint32_t sched_id,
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
    uint64_t* io_pinsketch_odd) noexcept {
    if (sched_id == kSchedBeta120) {
        ingest_loop_arm64<kSchedBeta120, NumWords, Stride>(
            prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
            want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
            io_global_s3, io_pinsketch_odd);
    } else if (sched_id == kSchedBeta162) {
        ingest_loop_arm64<kSchedBeta162, NumWords, Stride>(
            prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
            want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
            io_global_s3, io_pinsketch_odd);
    } else {
        ingest_loop_arm64<kSchedBeta150, NumWords, Stride>(
            prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
            want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
            io_global_s3, io_pinsketch_odd);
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
    const uint8_t* ptr = static_cast<const uint8_t*>(keys);
    if (cell_stride_bytes == 32u) {
        dispatch_ingest_sched_arm64<2u, 32u>(
            sched_id, prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
            want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
            io_global_s3, io_pinsketch_odd);
    } else if (cell_stride_bytes == 16u) {
        dispatch_ingest_sched_arm64<1u, 16u>(
            sched_id, prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
            want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
            io_global_s3, io_pinsketch_odd);
    } else if (cell_stride_bytes == 48u) {
        dispatch_ingest_sched_arm64<4u, 48u>(
            sched_id, prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
            want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
            io_global_s3, io_pinsketch_odd);
    } else {
        dispatch_ingest_sched_arm64<8u, 80u>(
            sched_id, prf_ctx, ptr, key_count, sign, max_cells, is_pair3, upper_limbs,
            want_global_s3, want_pinsketch, io_cells, io_vtc_lo, io_vtc_hi,
            io_global_s3, io_pinsketch_odd);
    }
}

#undef OCELOT_ARM_ING_INLINE
#undef OCELOT_ARM_NO_AUTOVEC
