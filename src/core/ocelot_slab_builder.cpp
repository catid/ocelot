/*
 * Ocelot Heap-Free 512-Cell L1D Slab Builder, Lock-Free MT Reducer & Live Key Maintenance
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Strictly zero SIMD intrinsics, zero floating-point, zero heap allocations.
 * Stack usage per function strictly <= 10.5 KiB (<= 12,288 B .su cap).
 */

#include "ocelot_core_internal.hpp"

#include "../internal/ocelot_swiftpm_baseline.hpp"
OCELOT_SWIFTPM_BASELINE_BEGIN

namespace ocelot {
namespace {

static inline uint64_t rotl64_c(uint64_t x, unsigned b) noexcept {
    return (x << b) | (x >> (64u - b));
}

static inline void sipround_c(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
    v0 += v1; v1 = rotl64_c(v1, 13); v1 ^= v0; v0 = rotl64_c(v0, 32);
    v2 += v3; v3 = rotl64_c(v3, 16); v3 ^= v2;
    v0 += v3; v3 = rotl64_c(v3, 21); v3 ^= v0;
    v2 += v1; v1 = rotl64_c(v1, 17); v1 ^= v2; v2 = rotl64_c(v2, 32);
}

} // namespace

void ocelot_commitment_accum_batch(
    const void* keys,
    size_t count,
    uint32_t key_bytes,
    int32_t sign,
    uint64_t io_commit[4]) noexcept {
    static constexpr uint64_t kCommit0_k0 = 0x4F43454C4F544330ULL;
    static constexpr uint64_t kCommit0_k1 = 0x3235364247554152ULL;
    static constexpr uint64_t kCommit1_k0 = 0x4F43454C4F544331ULL;
    static constexpr uint64_t kCommit1_k1 = 0x57484F4C45534554ULL;

    static constexpr uint64_t iv0_a = 0x736f6d6570736575ULL ^ kCommit0_k0;
    static constexpr uint64_t iv1_a = 0x646f72616e646f6dULL ^ (kCommit0_k1 ^ 0xEEULL);
    static constexpr uint64_t iv2_a = 0x6c7967656e657261ULL ^ kCommit0_k0;
    static constexpr uint64_t iv3_a = 0x7465646279746573ULL ^ kCommit0_k1;

    static constexpr uint64_t iv0_b = 0x736f6d6570736575ULL ^ kCommit1_k0;
    static constexpr uint64_t iv1_b = 0x646f72616e646f6dULL ^ (kCommit1_k1 ^ 0xEEULL);
    static constexpr uint64_t iv2_b = 0x6c7967656e657261ULL ^ kCommit1_k0;
    static constexpr uint64_t iv3_b = 0x7465646279746573ULL ^ kCommit1_k1;

    const uint8_t* ptr = static_cast<const uint8_t*>(keys);
    const uint32_t full8 = key_bytes & ~7u;
    const uint64_t len_b = static_cast<uint64_t>(key_bytes & 0xFFu) << 56;
    const bool has_tail4 = ((key_bytes & 7u) == 4u);

    uint64_t c0 = io_commit[0], c1 = io_commit[1], c2 = io_commit[2], c3 = io_commit[3];
    for (size_t i = 0; i < count; ++i, ptr += key_bytes) {
        uint64_t a0 = iv0_a, a1 = iv1_a, a2 = iv2_a, a3 = iv3_a;
        uint64_t b0 = iv0_b, b1 = iv1_b, b2 = iv2_b, b3 = iv3_b;
        for (uint32_t off = 0u; off < full8; off += 8u) {
            const uint64_t m = core_load_le64(ptr + off);
            a3 ^= m; b3 ^= m;
            sipround_c(a0, a1, a2, a3); sipround_c(b0, b1, b2, b3);
            sipround_c(a0, a1, a2, a3); sipround_c(b0, b1, b2, b3);
            a0 ^= m; b0 ^= m;
        }
        uint64_t tb = len_b;
        if (has_tail4) tb |= static_cast<uint64_t>(core_load_le32(ptr + full8));
        a3 ^= tb; b3 ^= tb;
        sipround_c(a0, a1, a2, a3); sipround_c(b0, b1, b2, b3);
        sipround_c(a0, a1, a2, a3); sipround_c(b0, b1, b2, b3);
        a0 ^= tb; b0 ^= tb;
        a2 ^= 0xEEULL; b2 ^= 0xEEULL;
        for (int r = 0; r < 4; ++r) { sipround_c(a0, a1, a2, a3); sipround_c(b0, b1, b2, b3); }
        const uint64_t lo0 = a0 ^ a1 ^ a2 ^ a3;
        const uint64_t lo1 = b0 ^ b1 ^ b2 ^ b3;
        a1 ^= 0xDDULL; b1 ^= 0xDDULL;
        for (int r = 0; r < 4; ++r) { sipround_c(a0, a1, a2, a3); sipround_c(b0, b1, b2, b3); }
        const uint64_t hi0 = a0 ^ a1 ^ a2 ^ a3;
        const uint64_t hi1 = b0 ^ b1 ^ b2 ^ b3;
        core_vtc128_accum(c0, c1, lo0, hi0, sign);
        core_vtc128_accum(c2, c3, lo1, hi1, sign);
    }
    io_commit[0] = c0; io_commit[1] = c1; io_commit[2] = c2; io_commit[3] = c3;
}

/*
 * Two-stage cache-hot sketch accumulator (`64`-key chunks, `512`-cell L1D Slab 0 + L1D slab sweep):
 *   - Stack usage: 4 * 512 B = 2.0 KiB (well below 12 KiB .su limit).
 *   - `cursor_scratch64` lives in caller arena (`64 * 128 B = 8 KiB`), holding deferred cursors >= 512.
 */
namespace {

template <uint32_t NumXorWords, uint32_t Stride>
static OCELOT_PORTABLE_FORCE_INLINE void accum_cell_fast(
    uint8_t* __restrict io_cells,
    uint32_t idx,
    const uint64_t* __restrict xor_words,
    uint32_t signed_tag,
    uint32_t signed_cnt) noexcept {
    uint8_t* __restrict cell = io_cells + static_cast<size_t>(idx) * Stride;
    uint64_t* __restrict wptr = reinterpret_cast<uint64_t*>(cell);
    if constexpr (NumXorWords == 2u) {
        wptr[0] ^= xor_words[0];
        wptr[1] ^= xor_words[1];
    } else if constexpr (NumXorWords == 4u) {
        wptr[0] ^= xor_words[0];
        wptr[1] ^= xor_words[1];
        wptr[2] ^= xor_words[2];
        wptr[3] ^= xor_words[3];
    } else {
        for (uint32_t w = 0; w < NumXorWords; ++w) wptr[w] ^= xor_words[w];
    }
    uint32_t* __restrict tptr = reinterpret_cast<uint32_t*>(cell + (Stride - 8u));
    tptr[0] += signed_tag;
    tptr[1] += signed_cnt;
}

template <uint32_t SchedId>
static OCELOT_PORTABLE_FORCE_INLINE uint32_t next_cell_fast(
    uint32_t idx,
    uint64_t u_rand,
    uint32_t max_cells,
    uint64_t harmonic_f_end) noexcept {
    if constexpr (SchedId == kSchedHarmonic) {
        return ocelot_next_cell_bounded(idx, u_rand, kSchedHarmonic, max_cells, harmonic_f_end);
    } else {
        (void)max_cells;
        (void)harmonic_f_end;
        return ocelot_next_cell(idx, u_rand, SchedId);
    }
}

template <uint32_t SchedId, uint32_t NumXorWords, uint32_t Stride>
static OCELOT_PORTABLE_FORCE_INLINE void push_or_drain_far_item(
    uint32_t fidx,
    uint64_t st,
    uint64_t inc,
    uint32_t stag,
    uint32_t signed_cnt,
    uint32_t max_cells,
    uint64_t harmonic_f_end,
    const uint64_t* __restrict words,
    uint8_t* __restrict io_cells,
    SlabCursor* __restrict cursor_scratch64,
    uint32_t& n_far) noexcept {
    if (cursor_scratch64) {
        SlabCursor cur{};
        cur.prng_state = st;
        cur.prng_inc_odd = inc;
        for (uint32_t w = 0; w < NumXorWords; ++w) cur.words[w] = words[w];
        cur.tag32_odd = stag;
        cur.next_cell = fidx;
        cursor_scratch64[n_far++] = cur;
    } else {
        while (fidx < max_cells) {
            accum_cell_fast<NumXorWords, Stride>(io_cells, fidx, words, stag, signed_cnt);
            const uint64_t u = splitmix64_step_one(st, inc);
            fidx = next_cell_fast<SchedId>(fidx, u, max_cells, harmonic_f_end);
        }
    }
}

template <uint32_t SchedId, uint32_t NumXorWords, uint32_t Stride>
static void slab_step_chunk_specialized(
    const OcelotKernelTable* kt,
    size_t chunk,
    uint32_t max_cells,
    uint32_t slab0_end,
    int32_t sign,
    uint32_t signed_cnt,
    const uint64_t* __restrict prng_lo,
    const uint64_t* __restrict prng_hi,
    const uint32_t* __restrict tag32,
    const uint64_t item_words[64][8],
    uint8_t* __restrict io_cells,
    SlabCursor* __restrict cursor_scratch64) noexcept {
    if (max_cells == 0u || chunk == 0u) return;

    /* Hoist Cell-0 accumulation once per 64-key chunk in registers */
    uint64_t c0_words[NumXorWords] = {};
    uint32_t c0_stag = 0u;
    for (size_t i = 0; i < chunk; ++i) {
        const uint32_t stg = (sign >= 0) ? tag32[i] : (0u - tag32[i]);
        c0_stag += stg;
        for (uint32_t w = 0; w < NumXorWords; ++w) {
            c0_words[w] ^= item_words[i][w];
        }
    }
    accum_cell_fast<NumXorWords, Stride>(
        io_cells, 0u, c0_words, c0_stag, static_cast<uint32_t>(chunk) * signed_cnt);
    if (max_cells <= 1u) return;

    uint32_t n_far = 0u;
    const uint64_t harmonic_f_end =
        static_cast<uint64_t>(max_cells) * (static_cast<uint64_t>(max_cells) + 1ULL);

    /*
     * Continuous 8-Slot SIMD Work-Queue Refill for L1D Slab 0 (`cells[1..511]`):
     * Keeps all 8 lanes 100% occupied; advances directly past hoisted Cell 0 on refill.
     */
    if (chunk >= 8u) {
        alignas(64) uint64_t slot_st[8];
        alignas(64) uint64_t slot_inc[8];
        alignas(64) uint64_t u_b[8];
        uint32_t slot_idx[8];
        uint32_t slot_item[8];
        uint32_t slot_stag[8];

        for (uint32_t s = 0; s < 8u; ++s) {
            slot_st[s]   = prng_lo[s];
            slot_inc[s]  = prng_hi[s];
            slot_item[s] = s;
            slot_stag[s] = (sign >= 0) ? tag32[s] : (0u - tag32[s]);
        }
        kt->splitmix64_step_batch(slot_st, slot_inc, u_b, 8u);

        size_t next_item = 8u;
        bool can_continue_full = true;

        for (uint32_t s = 0; s < 8u; ++s) {
            const uint32_t nxt = next_cell_fast<SchedId>(0u, u_b[s], max_cells, harmonic_f_end);
            if (nxt < slab0_end) {
                slot_idx[s] = nxt;
            } else {
                if (nxt < max_cells) {
                    push_or_drain_far_item<SchedId, NumXorWords, Stride>(
                        nxt, slot_st[s], slot_inc[s], slot_stag[s], signed_cnt,
                        max_cells, harmonic_f_end, item_words[slot_item[s]],
                        io_cells, cursor_scratch64, n_far);
                }
                bool refilled = false;
                while (next_item < chunk) {
                    const uint32_t ni = static_cast<uint32_t>(next_item++);
                    uint64_t nst = prng_lo[ni];
                    const uint64_t ninc = prng_hi[ni];
                    const uint32_t nstag = (sign >= 0) ? tag32[ni] : (0u - tag32[ni]);
                    const uint64_t u0 = splitmix64_step_one(nst, ninc);
                    const uint32_t nxt0 = next_cell_fast<SchedId>(0u, u0, max_cells, harmonic_f_end);
                    if (nxt0 < slab0_end) {
                        slot_st[s]   = nst;
                        slot_inc[s]  = ninc;
                        slot_idx[s]  = nxt0;
                        slot_item[s] = ni;
                        slot_stag[s] = nstag;
                        refilled = true;
                        break;
                    }
                    if (nxt0 < max_cells) {
                        push_or_drain_far_item<SchedId, NumXorWords, Stride>(
                            nxt0, nst, ninc, nstag, signed_cnt, max_cells, harmonic_f_end,
                            item_words[ni], io_cells, cursor_scratch64, n_far);
                    }
                }
                if (!refilled) {
                    slot_idx[s] = OCELOT_CELL_END;
                    can_continue_full = false;
                }
            }
        }

        while (can_continue_full) {
            for (uint32_t s = 0; s < 8u; ++s) {
                accum_cell_fast<NumXorWords, Stride>(
                    io_cells, slot_idx[s], item_words[slot_item[s]], slot_stag[s], signed_cnt);
            }
#if defined(__aarch64__) || defined(_M_ARM64)
            for (uint32_t s = 0; s < 8u; ++s) {
                u_b[s] = splitmix64_step_one(slot_st[s], slot_inc[s]);
            }
#else
            kt->splitmix64_step_batch(slot_st, slot_inc, u_b, 8u);
#endif

            for (uint32_t s = 0; s < 8u; ++s) {
                const uint32_t nxt = next_cell_fast<SchedId>(slot_idx[s], u_b[s], max_cells, harmonic_f_end);
                if (nxt < slab0_end) {
                    slot_idx[s] = nxt;
                } else {
                    if (nxt < max_cells) {
                        push_or_drain_far_item<SchedId, NumXorWords, Stride>(
                            nxt, slot_st[s], slot_inc[s], slot_stag[s], signed_cnt,
                            max_cells, harmonic_f_end, item_words[slot_item[s]],
                            io_cells, cursor_scratch64, n_far);
                    }
                    bool refilled = false;
                    while (next_item < chunk) {
                        const uint32_t ni = static_cast<uint32_t>(next_item++);
                        uint64_t nst = prng_lo[ni];
                        const uint64_t ninc = prng_hi[ni];
                        const uint32_t nstag = (sign >= 0) ? tag32[ni] : (0u - tag32[ni]);
                        const uint64_t u0 = splitmix64_step_one(nst, ninc);
                        const uint32_t nxt0 = next_cell_fast<SchedId>(0u, u0, max_cells, harmonic_f_end);
                        if (nxt0 < slab0_end) {
                            slot_st[s]   = nst;
                            slot_inc[s]  = ninc;
                            slot_idx[s]  = nxt0;
                            slot_item[s] = ni;
                            slot_stag[s] = nstag;
                            refilled = true;
                            break;
                        }
                        if (nxt0 < max_cells) {
                            push_or_drain_far_item<SchedId, NumXorWords, Stride>(
                                nxt0, nst, ninc, nstag, signed_cnt, max_cells, harmonic_f_end,
                                item_words[ni], io_cells, cursor_scratch64, n_far);
                        }
                    }
                    if (!refilled) {
                        slot_idx[s] = OCELOT_CELL_END;
                        can_continue_full = false;
                    }
                }
            }
        }

        /* Drain the final <= 7 surviving slots */
        for (uint32_t s = 0; s < 8u; ++s) {
            uint32_t idx = slot_idx[s];
            if (idx >= slab0_end) continue;
            uint64_t st = slot_st[s];
            const uint64_t inc = slot_inc[s];
            const uint32_t it = slot_item[s];
            const uint32_t stag = slot_stag[s];
            while (idx < slab0_end) {
                accum_cell_fast<NumXorWords, Stride>(io_cells, idx, item_words[it], stag, signed_cnt);
                const uint64_t u = splitmix64_step_one(st, inc);
                idx = next_cell_fast<SchedId>(idx, u, max_cells, harmonic_f_end);
            }
            if (idx < max_cells) {
                push_or_drain_far_item<SchedId, NumXorWords, Stride>(
                    idx, st, inc, stag, signed_cnt, max_cells, harmonic_f_end,
                    item_words[it], io_cells, cursor_scratch64, n_far);
            }
        }
    } else {
        for (size_t i = 0; i < chunk; ++i) {
            const uint32_t stag = (sign >= 0) ? tag32[i] : (0u - tag32[i]);
            uint64_t st = prng_lo[i];
            const uint64_t inc = prng_hi[i];
            const uint64_t u0 = splitmix64_step_one(st, inc);
            uint32_t idx = next_cell_fast<SchedId>(0u, u0, max_cells, harmonic_f_end);
            while (idx < slab0_end) {
                accum_cell_fast<NumXorWords, Stride>(io_cells, idx, item_words[i], stag, signed_cnt);
                const uint64_t u = splitmix64_step_one(st, inc);
                idx = next_cell_fast<SchedId>(idx, u, max_cells, harmonic_f_end);
            }
            if (idx < max_cells) {
                push_or_drain_far_item<SchedId, NumXorWords, Stride>(
                    idx, st, inc, stag, signed_cnt, max_cells, harmonic_f_end,
                    item_words[i], io_cells, cursor_scratch64, n_far);
            }
        }
    }

    /* Pass 2: Sequential 512-cell L1D slab sweep for far cells >= 512 (~12% of hits) */
    while (n_far > 0u) {
        uint32_t min_cell = cursor_scratch64[0].next_cell;
        for (uint32_t c = 1u; c < n_far; ++c) {
            if (cursor_scratch64[c].next_cell < min_cell) min_cell = cursor_scratch64[c].next_cell;
        }
        const uint32_t slab_base = min_cell & ~(kL1SlabCells - 1u);
        const uint32_t slab_hi = ((max_cells - slab_base) < kL1SlabCells) ? max_cells : (slab_base + kL1SlabCells);
        uint32_t write_pos = 0u;
        for (uint32_t c = 0; c < n_far; ++c) {
            SlabCursor cur = cursor_scratch64[c];
            while (cur.next_cell < slab_hi) {
                accum_cell_fast<NumXorWords, Stride>(
                    io_cells, cur.next_cell, cur.words, cur.tag32_odd, signed_cnt);
                const uint64_t u = splitmix64_step_one(cur.prng_state, cur.prng_inc_odd);
                cur.next_cell = next_cell_fast<SchedId>(cur.next_cell, u, max_cells, harmonic_f_end);
            }
            if (cur.next_cell < max_cells) {
                cursor_scratch64[write_pos++] = cur;
            }
        }
        n_far = write_pos;
    }
}

template <uint32_t NumXorWords, uint32_t Stride>
static void dispatch_sched_chunk(
    uint32_t sched_id,
    const OcelotKernelTable* kt,
    size_t chunk,
    uint32_t max_cells,
    uint32_t slab0_end,
    int32_t sign,
    uint32_t signed_cnt,
    const uint64_t* prng_lo,
    const uint64_t* prng_hi,
    const uint32_t* tag32,
    const uint64_t item_words[64][8],
    uint8_t* io_cells,
    SlabCursor* cursor_scratch64) noexcept {
    switch (sched_id) {
        case kSchedBeta150:
            slab_step_chunk_specialized<kSchedBeta150, NumXorWords, Stride>(
                kt, chunk, max_cells, slab0_end, sign, signed_cnt, prng_lo, prng_hi, tag32, item_words, io_cells, cursor_scratch64);
            break;
        case kSchedBeta120:
            slab_step_chunk_specialized<kSchedBeta120, NumXorWords, Stride>(
                kt, chunk, max_cells, slab0_end, sign, signed_cnt, prng_lo, prng_hi, tag32, item_words, io_cells, cursor_scratch64);
            break;
        case kSchedBeta162:
            slab_step_chunk_specialized<kSchedBeta162, NumXorWords, Stride>(
                kt, chunk, max_cells, slab0_end, sign, signed_cnt, prng_lo, prng_hi, tag32, item_words, io_cells, cursor_scratch64);
            break;
        default:
            slab_step_chunk_specialized<kSchedHarmonic, NumXorWords, Stride>(
                kt, chunk, max_cells, slab0_end, sign, signed_cnt, prng_lo, prng_hi, tag32, item_words, io_cells, cursor_scratch64);
            break;
    }
}

} // namespace

void ocelot_accum_keys_into_sketch(
    const OcelotPrfCtx* prf_ctx,
    const OcelotKernelTable* kt,
    const ProfileSpec& spec,
    uint32_t flags,
    uint32_t sched_id,
    uint32_t max_cells,
    const void* keys,
    size_t key_count,
    int32_t sign,
    uint8_t* io_cells,
    uint64_t& io_vtc_lo,
    uint64_t& io_vtc_hi,
    uint64_t io_pinsketch_odd[32],
    uint64_t io_commit[4],
    uint32_t commitment_bytes,
    SlabCursor* cursor_scratch64) noexcept {
    if (key_count == 0u) return;

    const uint8_t* key_ptr = static_cast<const uint8_t*>(keys);
    const uint32_t kb = prf_ctx->key_bytes;
    const uint32_t stride = spec.ram_cell_stride;
    const uint32_t num_val_words = 1u + spec.upper_limbs;
    const uint32_t num_xor_words = 2u * num_val_words;
    const bool want_pinsketch = ((flags & ocelot::kStreamWireFlagPinsketchD32) != 0u);
    const uint32_t signed_cnt = (sign >= 0) ? 1u : UINT32_C(0xFFFFFFFF);
    const uint32_t slab0_end = (max_cells < kL1SlabCells) ? max_cells : kL1SlabCells;

    if (commitment_bytes == 32u && io_commit) {
        ocelot_commitment_accum_batch(keys, key_count, kb, sign, io_commit);
    }

    /* Fast-path: dispatch L2-resident Q24 sketches directly to fused per-ISA streaming engine */
    if (sched_id <= kSchedBeta162 && max_cells > 0u &&
        static_cast<uint64_t>(max_cells) * static_cast<uint64_t>(stride) <= 524288ULL &&
        kt->ingest_q24_stream != nullptr) {
        kt->ingest_q24_stream(
            prf_ctx,
            keys,
            key_count,
            sign,
            sched_id,
            max_cells,
            stride,
            spec.upper_limbs,
            want_pinsketch ? 1u : 0u,
            io_cells,
            &io_vtc_lo,
            &io_vtc_hi,
            io_pinsketch_odd);
        return;
    }

    alignas(64) uint64_t prng_lo[64];
    alignas(64) uint64_t prng_hi[64];
    alignas(64) uint64_t wx0[64];
    alignas(64) uint64_t wx0_cube[64];
    alignas(64) uint32_t tag32[64];
    alignas(64) uint64_t item_words[64][8];

    size_t done = 0u;
    while (done < key_count) {
        const size_t chunk = ((key_count - done) > 64u) ? 64u : (key_count - done);
        const uint8_t* cptr = key_ptr + done * kb;

        kt->prf_eval_batch(
            prf_ctx, cptr, chunk, prng_lo, prng_hi, tag32, wx0, &io_vtc_lo, &io_vtc_hi, sign);

        kt->gf64_cube_batch(wx0, wx0_cube, chunk);
        if (want_pinsketch && io_pinsketch_odd) {
            kt->gf64_pinsketch_accum_d32(wx0, chunk, io_pinsketch_odd);
        }

        if (spec.upper_limbs == 0u) {
            for (size_t i = 0; i < chunk; ++i) {
                item_words[i][0] = wx0[i];
                item_words[i][1] = wx0_cube[i];
            }
        } else {
            uint64_t upper_val[3][64];
            uint64_t upper_mom[3][64];
            for (uint32_t l = 0; l < spec.upper_limbs; ++l) {
                for (size_t i = 0; i < chunk; ++i) {
                    upper_val[l][i] = core_load_le64(cptr + i * kb + 8u * (1u + l));
                }
                kt->gf64_mul_batch(wx0, upper_val[l], upper_mom[l], chunk);
            }
            for (size_t i = 0; i < chunk; ++i) {
                item_words[i][0] = wx0[i];
                for (uint32_t l = 0; l < spec.upper_limbs; ++l) {
                    item_words[i][1u + l] = upper_val[l][i];
                }
                item_words[i][num_val_words] = wx0_cube[i];
                for (uint32_t l = 0; l < spec.upper_limbs; ++l) {
                    item_words[i][num_val_words + 1u + l] = upper_mom[l][i];
                }
            }
        }

        if (num_xor_words == 2u && stride == 32u) {
            dispatch_sched_chunk<2u, 32u>(
                sched_id, kt, chunk, max_cells, slab0_end, sign, signed_cnt, prng_lo, prng_hi, tag32, item_words, io_cells, cursor_scratch64);
        } else if (num_xor_words == 4u && stride == 48u) {
            dispatch_sched_chunk<4u, 48u>(
                sched_id, kt, chunk, max_cells, slab0_end, sign, signed_cnt, prng_lo, prng_hi, tag32, item_words, io_cells, cursor_scratch64);
        } else {
            dispatch_sched_chunk<8u, 80u>(
                sched_id, kt, chunk, max_cells, slab0_end, sign, signed_cnt, prng_lo, prng_hi, tag32, item_words, io_cells, cursor_scratch64);
        }

        done += chunk;
    }
}

namespace {

static bool layout_encoder_arena(
    const InternalStreamConfig* cfg,
    const ProfileSpec& spec,
    ArenaSlicer& slicer,
    ocelot_stream_encoder_t*& out_enc) noexcept {
    out_enc = static_cast<ocelot_stream_encoder_t*>(slicer.alloc(1u, sizeof(ocelot_stream_encoder_t)));
    uint8_t* cells = static_cast<uint8_t*>(slicer.alloc(cfg->max_cells, spec.ram_cell_stride));
    SlabCursor* cursors = static_cast<SlabCursor*>(slicer.alloc(64u, sizeof(SlabCursor)));
    const size_t ht_cap = ht_capacity_for(cfg->max_keys);
    if (cfg->max_keys > 0u && ht_cap == 0u) {
        slicer.overflow = true;
        return false;
    }
    uint8_t* kstore = (cfg->max_keys > 0u)
                          ? static_cast<uint8_t*>(slicer.alloc(cfg->max_keys, cfg->key_bytes))
                          : nullptr;
    int32_t* kslots = (ht_cap > 0u)
                          ? static_cast<int32_t*>(slicer.alloc(ht_cap, sizeof(int32_t)))
                          : nullptr;
    if (slicer.overflow) return false;
    if (out_enc) {
        out_enc->cells = cells;
        out_enc->cursor_scratch = cursors;
        out_enc->key_set.key_store = kstore;
        out_enc->key_set.slots = kslots;
        out_enc->key_set.max_keys = cfg->max_keys;
        out_enc->key_set.key_bytes = cfg->key_bytes;
        out_enc->key_set.slot_mask = (ht_cap > 0u) ? (ht_cap - 1u) : 0u;
        out_enc->key_set.reset_metadata_zero(); /* [R2-P1-01] initialize salt_epoch = 0 before first bump */
    }
    return true;
}

static void zero_encoder_sketch(ocelot_stream_encoder_t* enc) noexcept {
    enc->vtc_lo = 0ULL;
    enc->vtc_hi = 0ULL;
    memset(enc->pinsketch_odd, 0, sizeof(enc->pinsketch_odd));
    memset(enc->commit_acc, 0, sizeof(enc->commit_acc));
    memset(enc->cells, 0, static_cast<size_t>(enc->cfg.max_cells) * enc->spec.ram_cell_stride);
}

struct MtIngestTaskCtx {
    ocelot_stream_encoder_t* enc;
    const uint8_t*    keys;
    size_t            key_count;
    MtWorkerSlice*    workers; /* length = thread_count - 1 (worker 0 writes directly to enc) */
    uint32_t          expected_threads;
    uint32_t          worker0_completed;
    size_t            worker0_start;
    size_t            worker0_cnt;
    uint32_t          bad_callback;
};

static void mt_ingest_worker_cb(void* raw_ctx, uint32_t tid, uint32_t tcount) noexcept {
    MtIngestTaskCtx* ctx = static_cast<MtIngestTaskCtx*>(raw_ctx);
    if (!ctx || tcount != ctx->expected_threads || tid >= tcount) {
        if (ctx) __atomic_store_n(&ctx->bad_callback, 1u, __ATOMIC_RELEASE);
        return;
    }
    ocelot_stream_encoder_t* enc = ctx->enc;
    size_t start = 0u, slice_cnt = 0u;
    mt_partition_slice(ctx->key_count, tid, tcount, start, slice_cnt);
    const uint8_t* slice_keys = ctx->keys + start * enc->cfg.key_bytes;

    if (tid == 0u) {
        uint32_t exp0 = 0u;
        if (!__atomic_compare_exchange_n(&ctx->worker0_completed, &exp0, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&ctx->bad_callback, 1u, __ATOMIC_RELEASE);
            return;
        }
        ctx->worker0_start = start;
        ctx->worker0_cnt = slice_cnt;
        if (slice_cnt > 0u) {
            ocelot_accum_keys_into_sketch(
                &enc->prf_ctx,
                enc->kt,
                enc->spec,
                enc->cfg.flags,
                enc->sched_id,
                enc->cfg.max_cells,
                slice_keys,
                slice_cnt,
                +1,
                enc->cells,
                enc->vtc_lo,
                enc->vtc_hi,
                enc->pinsketch_odd,
                enc->commit_acc,
                (enc->cfg.track_commitment != 0u) ? 32u : 0u,
                enc->cursor_scratch);
        }
        __atomic_store_n(&ctx->worker0_completed, 2u, __ATOMIC_RELEASE);
    } else {
        MtWorkerSlice& w = ctx->workers[tid - 1u];
        uint32_t exp0 = 0u;
        if (!__atomic_compare_exchange_n(&w.completed, &exp0, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&ctx->bad_callback, 1u, __ATOMIC_RELEASE);
            return;
        }
        w.vtc_lo = 0ULL;
        w.vtc_hi = 0ULL;
        memset(w.pinsketch_odd, 0, sizeof(w.pinsketch_odd));
        memset(w.commit_acc, 0, sizeof(w.commit_acc));
        memset(w.cells, 0, static_cast<size_t>(enc->cfg.max_cells) * enc->spec.ram_cell_stride);
        if (slice_cnt > 0u) {
            ocelot_accum_keys_into_sketch(
                &enc->prf_ctx,
                enc->kt,
                enc->spec,
                enc->cfg.flags,
                enc->sched_id,
                enc->cfg.max_cells,
                slice_keys,
                slice_cnt,
                +1,
                w.cells,
                w.vtc_lo,
                w.vtc_hi,
                w.pinsketch_odd,
                w.commit_acc,
                (enc->cfg.track_commitment != 0u) ? 32u : 0u,
                w.cursors);
        }
        __atomic_store_n(&w.completed, 2u, __ATOMIC_RELEASE);
    }
}

} // namespace
} // namespace ocelot

namespace ocelot {

ocelot_status_t stream_compute_encoder_sizes(
    const InternalStreamConfig& icfg,
    const ProfileSpec& spec,
    uint32_t max_threads,
    size_t& ws_out,
    size_t& sc_out) noexcept
{
    if (max_threads == 0u || max_threads > OCELOT_SYNC_MAX_THREADS) return OCELOT_INVALID_SIZE;
    ArenaSlicer slicer{};
    slicer.init_sizing();
    ocelot_stream_encoder_t* dummy = nullptr;
    if (!layout_encoder_arena(&icfg, spec, slicer, dummy) || !slicer.finish_bytes(ws_out)) {
        return OCELOT_INVALID_SIZE;
    }
    if (max_threads <= 1u) {
        sc_out = 0u;
        return OCELOT_OK;
    }
    static_assert((sizeof(MtWorkerSlice) % OCELOT_WORKSPACE_ALIGNMENT) == 0u,
                  "MtWorkerSlice must be 64B-aligned");
    const size_t aux_workers = static_cast<size_t>(max_threads - 1u);
    ArenaSlicer s1{};
    s1.init_sizing();
    (void)s1.alloc(1u, sizeof(MtWorkerSlice));
    (void)s1.alloc(icfg.max_cells, spec.ram_cell_stride);
    (void)s1.alloc(64u, sizeof(SlabCursor));
    size_t unit_bytes = 0u;
    if (!s1.finish_bytes(unit_bytes)) return OCELOT_INVALID_SIZE;
    if (unit_bytes > 0u && aux_workers > (SIZE_MAX / unit_bytes)) return OCELOT_INVALID_SIZE;
    sc_out = unit_bytes * aux_workers;
    return OCELOT_OK;
}

static ocelot_status_t validate_and_copy_stream_exec(
    const ocelot_exec_t* exec,
    size_t req_scratch_for_exec,
    const void* arena_base,
    size_t arena_bytes,
    ocelot_exec_t& out_exec) noexcept
{
    memset(&out_exec, 0, sizeof(out_exec));
    if (!exec || exec->num_threads <= 1u) {
        out_exec.num_threads = 1u;
        return OCELOT_OK;
    }
    if (exec->num_threads > OCELOT_SYNC_MAX_THREADS) return OCELOT_INVALID_SIZE;
    if (!exec->thread_fn || !exec->scratch) return OCELOT_INVALID_INPUT;
    if ((reinterpret_cast<uintptr_t>(exec->scratch) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) != 0u) {
        return OCELOT_UNALIGNED_ARENA;
    }
    if (exec->scratch_bytes < req_scratch_for_exec) return OCELOT_BUFFER_TOO_SMALL;
    if (spans_overlap(exec->scratch, req_scratch_for_exec, arena_base, arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    out_exec = *exec;
    return OCELOT_OK;
}

static ocelot_status_t stream_encoder_ingest_serial(
    ocelot_stream_encoder_t *encoder,
    const void *keys,
    size_t key_count) noexcept
{
    const uint32_t kb = encoder->cfg.key_bytes;
    size_t key_span_bytes = 0u;
    if (!ArenaSlicer::mul_checked(key_count, kb, key_span_bytes)) return OCELOT_INVALID_SIZE;
    if (spans_overlap(keys, key_span_bytes, encoder, encoder->init_arena_bytes)) return OCELOT_INVALID_INPUT;

    const void* accum_src = keys;
    if (encoder->cfg.max_keys > 0u) {
        if (key_count > encoder->cfg.max_keys - encoder->key_set.num_keys) return OCELOT_CAPACITY;
        const uint8_t* ptr = static_cast<const uint8_t*>(keys);
        const uint32_t prev_num = encoder->key_set.num_keys;
        for (size_t i = 0; i < key_count; ++i) {
            const ocelot_status_t ins = encoder->key_set.insert(ptr + i * kb);
            if (ins != OCELOT_OK) {
                encoder->key_set.num_keys = prev_num;
                const bool r_ok = encoder->key_set.reindex_retained();
                if (!r_ok && ins != OCELOT_CAPACITY) return OCELOT_CORRUPT;
                return ins;
            }
        }
        accum_src = encoder->key_set.key_store + static_cast<size_t>(prev_num) * kb;
    }

    ocelot_accum_keys_into_sketch(
        &encoder->prf_ctx,
        encoder->kt,
        encoder->spec,
        encoder->cfg.flags,
        encoder->sched_id,
        encoder->cfg.max_cells,
        accum_src,
        key_count,
        +1,
        encoder->cells,
        encoder->vtc_lo,
        encoder->vtc_hi,
        encoder->pinsketch_odd,
        encoder->commit_acc,
        (encoder->cfg.track_commitment != 0u) ? 32u : 0u,
        encoder->cursor_scratch);
    return OCELOT_OK;
}

} // namespace ocelot

extern "C" {

ocelot_status_t ocelot_stream_encoder_init(
    const ocelot_stream_config_t *config,
    void *arena,
    size_t arena_bytes,
    const ocelot_exec_t *exec,
    ocelot_stream_encoder_t **encoder_out)
{
    if (!config || !arena || !encoder_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), encoder_out, sizeof(*encoder_out)) ||
        ocelot::spans_overlap(arena, arena_bytes, encoder_out, sizeof(*encoder_out)) ||
        (exec && ocelot::spans_overlap(exec, sizeof(*exec), encoder_out, sizeof(*encoder_out)))) {
        return OCELOT_INVALID_INPUT;
    }
    if ((reinterpret_cast<uintptr_t>(arena) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) != 0u) {
        *encoder_out = nullptr;
        return OCELOT_UNALIGNED_ARENA;
    }

    ocelot::InternalStreamConfig icfg{};
    ocelot::ProfileSpec spec{};
    const ocelot::OcelotKernelTable* kt = nullptr;
    const ocelot_status_t st = ocelot::resolve_public_stream_config(config, icfg, &spec, &kt);
    if (st != OCELOT_OK) {
        *encoder_out = nullptr;
        return st;
    }

    const uint32_t req_nt = (exec && exec->num_threads > 1u) ? exec->num_threads : 1u;
    size_t need = 0u, req_sc = 0u;
    const ocelot_status_t sz_st = ocelot::stream_compute_encoder_sizes(icfg, spec, req_nt, need, req_sc);
    if (sz_st != OCELOT_OK) {
        *encoder_out = nullptr;
        return sz_st;
    }
    if (arena_bytes < need) {
        *encoder_out = nullptr;
        return OCELOT_BUFFER_TOO_SMALL;
    }
    if (ocelot::spans_overlap(arena, need, config, sizeof(*config)) ||
        (exec && ocelot::spans_overlap(arena, need, exec, sizeof(*exec))) ||
        (config->exporter_32 && ocelot::spans_overlap(arena, need, config->exporter_32, 32u)) ||
        (config->remote_commitment_32 && ocelot::spans_overlap(arena, need, config->remote_commitment_32, 32u))) {
        *encoder_out = nullptr;
        return OCELOT_INVALID_INPUT;
    }

    ocelot_exec_t valid_exec{};
    const ocelot_status_t est = ocelot::validate_and_copy_stream_exec(exec, req_sc, arena, need, valid_exec);
    if (est != OCELOT_OK) {
        *encoder_out = nullptr;
        return est;
    }
    *encoder_out = nullptr;

    ocelot::OcelotPrfCtx tmp_prf{};
    ocelot::ocelot_prf_ctx_init(
        &tmp_prf,
        icfg.session_id,
        icfg.channel_exporter,
        icfg.exporter_bytes,
        (icfg.flags & ocelot::kStreamWireFlagPrfAes128Mmo) ? 1u : 0u,
        icfg.key_bytes);
    uint64_t salt_k0 = 0ULL, salt_k1 = 0ULL;
    if (!ocelot::ocelot_next_local_hash_salt(salt_k0, salt_k1, &tmp_prf)) {
        return OCELOT_BAD_STATE;
    }

    const ocelot_stream_config_t pub_copy = *config;
    ocelot::ArenaSlicer slicer{};
    slicer.init_arena(arena, arena_bytes);
    ocelot_stream_encoder_t* enc = nullptr;
    if (!ocelot::layout_encoder_arena(&icfg, spec, slicer, enc) || !enc) {
        return OCELOT_BUFFER_TOO_SMALL;
    }

    enc->cfg                   = icfg;
    enc->pub_cfg               = pub_copy;
    enc->pub_cfg.exporter_32   = (icfg.exporter_bytes == 32u) ? enc->cfg.channel_exporter : nullptr;
    enc->pub_cfg.remote_commitment_32 = (icfg.commitment_bytes == 32u) ? enc->cfg.remote_commitment : nullptr;
    enc->bound_exec            = valid_exec;
    memset(&enc->owned_alloc, 0, sizeof(enc->owned_alloc));
    enc->owns_arena            = false;
    enc->prf_ctx               = tmp_prf;
    enc->kt                    = kt;
    enc->spec                  = spec;
    enc->init_arena_bytes      = need;
    enc->init_cell_arena_bytes = static_cast<size_t>(icfg.max_cells) * spec.ram_cell_stride;
    enc->sched_id              = ocelot::ocelot_resolve_schedule(
        static_cast<ocelot::ocelot_stream_profile_t>(icfg.profile), icfg.flags);

    enc->key_set.apply_salt(salt_k0, salt_k1);
    enc->key_set.clear();
    ocelot::zero_encoder_sketch(enc);
    *encoder_out = enc;
    return OCELOT_OK;
}

ocelot_status_t ocelot_stream_encoder_create(
    const ocelot_stream_config_t *config,
    const ocelot_allocator_t *alloc,
    const ocelot_exec_t *exec,
    ocelot_stream_encoder_t **encoder_out)
{
    if (!config || !alloc || !alloc->alloc || !alloc->free || !encoder_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), encoder_out, sizeof(*encoder_out)) ||
        ocelot::spans_overlap(alloc, sizeof(*alloc), encoder_out, sizeof(*encoder_out)) ||
        (exec && ocelot::spans_overlap(exec, sizeof(*exec), encoder_out, sizeof(*encoder_out)))) {
        return OCELOT_INVALID_INPUT;
    }

    ocelot_stream_plan_t plan{};
    const uint32_t req_nt = (exec && exec->num_threads > 1u) ? exec->num_threads : 1u;
    const ocelot_status_t pst = ocelot_stream_plan(config, req_nt, &plan);
    if (pst != OCELOT_OK) {
        *encoder_out = nullptr;
        return pst;
    }
    const ocelot_allocator_t alloc_copy = *alloc;
    void* mem = (alloc_copy.alloc)(alloc_copy.ctx, plan.encoder_workspace_bytes, OCELOT_WORKSPACE_ALIGNMENT);
    if (!mem) {
        *encoder_out = nullptr;
        return OCELOT_CAPACITY;
    }
    ocelot_stream_encoder_t* enc = nullptr;
    const ocelot_status_t ist = ocelot_stream_encoder_init(
        config, mem, plan.encoder_workspace_bytes, exec, &enc);
    if (ist != OCELOT_OK) {
        (alloc_copy.free)(alloc_copy.ctx, mem);
        *encoder_out = nullptr;
        return ist;
    }
    enc->owned_alloc = alloc_copy;
    enc->owns_arena  = true;
    *encoder_out     = enc;
    return OCELOT_OK;
}

void ocelot_stream_encoder_destroy(ocelot_stream_encoder_t *encoder) {
    if (!encoder || !encoder->owns_arena) return;
    const ocelot_allocator_t alloc_copy = encoder->owned_alloc;
    encoder->owns_arena = false;
    if (alloc_copy.free) {
        (alloc_copy.free)(alloc_copy.ctx, encoder);
    }
}

ocelot_status_t ocelot_stream_encoder_reset(
    ocelot_stream_encoder_t *encoder,
    const ocelot_stream_config_t *config,
    const ocelot_exec_t *exec,
    uint32_t keep_keys)
{
    if (!encoder || keep_keys > 1u) return OCELOT_INVALID_INPUT;
    if (keep_keys != 0u && encoder->cfg.max_keys == 0u) return OCELOT_INVALID_INPUT;
    if (config && config != &encoder->pub_cfg &&
        (ocelot::spans_overlap(config, sizeof(*config), encoder, encoder->init_arena_bytes) ||
         (config->exporter_32 && ocelot::spans_overlap(config->exporter_32, 32u, encoder, encoder->init_arena_bytes)) ||
         (config->remote_commitment_32 && ocelot::spans_overlap(config->remote_commitment_32, 32u, encoder, encoder->init_arena_bytes)))) {
        return OCELOT_INVALID_INPUT;
    }
    if (exec && ocelot::spans_overlap(exec, sizeof(*exec), encoder, encoder->init_arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }

    const ocelot_stream_config_t pub_src = config ? *config : encoder->pub_cfg;
    ocelot::InternalStreamConfig new_cfg{};
    ocelot::ProfileSpec new_spec{};
    const ocelot::OcelotKernelTable* new_kt = nullptr;
    const ocelot_status_t st = ocelot::resolve_public_stream_config(&pub_src, new_cfg, &new_spec, &new_kt);
    if (st != OCELOT_OK) return st;

    if (new_cfg.max_keys != encoder->cfg.max_keys ||
        new_cfg.key_bytes != encoder->cfg.key_bytes ||
        static_cast<size_t>(new_cfg.max_cells) * new_spec.ram_cell_stride > encoder->init_cell_arena_bytes) {
        return OCELOT_INVALID_SIZE;
    }

    const uint32_t req_nt = (exec && exec->num_threads > 1u) ? exec->num_threads : 1u;
    size_t dummy_ws = 0u, req_sc = 0u;
    const ocelot_status_t sz_st = ocelot::stream_compute_encoder_sizes(new_cfg, new_spec, req_nt, dummy_ws, req_sc);
    if (sz_st != OCELOT_OK) return sz_st;

    ocelot_exec_t valid_exec{};
    const ocelot_status_t est = ocelot::validate_and_copy_stream_exec(
        exec, req_sc, encoder, encoder->init_arena_bytes, valid_exec);
    if (est != OCELOT_OK) return est;

    ocelot::OcelotPrfCtx new_prf{};
    ocelot::ocelot_prf_ctx_init(
        &new_prf,
        new_cfg.session_id,
        new_cfg.channel_exporter,
        new_cfg.exporter_bytes,
        (new_cfg.flags & ocelot::kStreamWireFlagPrfAes128Mmo) ? 1u : 0u,
        new_cfg.key_bytes);
    uint64_t new_k0 = 0ULL, new_k1 = 0ULL;
    if (keep_keys == 0u) {
        if (!ocelot::ocelot_next_local_hash_salt(new_k0, new_k1, &new_prf)) {
            return OCELOT_BAD_STATE;
        }
    } else if (encoder->key_set.tombstones > 0u) {
        if (!encoder->key_set.reindex_retained()) {
            return OCELOT_CORRUPT;
        }
    }

    const ocelot::InternalStreamConfig prev_cfg = encoder->cfg;
    const ocelot_stream_config_t prev_pub_cfg = encoder->pub_cfg;
    const ocelot_exec_t prev_exec = encoder->bound_exec;
    const ocelot::OcelotPrfCtx prev_prf = encoder->prf_ctx;
    const ocelot::OcelotKernelTable* const prev_kt = encoder->kt;
    const ocelot::ProfileSpec prev_spec = encoder->spec;
    const uint32_t prev_sched = encoder->sched_id;

    encoder->cfg      = new_cfg;
    encoder->pub_cfg  = pub_src;
    encoder->pub_cfg.exporter_32 = (new_cfg.exporter_bytes == 32u) ? encoder->cfg.channel_exporter : nullptr;
    encoder->pub_cfg.remote_commitment_32 = (new_cfg.commitment_bytes == 32u) ? encoder->cfg.remote_commitment : nullptr;
    encoder->bound_exec = valid_exec;
    encoder->prf_ctx  = new_prf;
    encoder->kt       = new_kt;
    encoder->spec     = new_spec;
    encoder->sched_id = ocelot::ocelot_resolve_schedule(
        static_cast<ocelot::ocelot_stream_profile_t>(new_cfg.profile), new_cfg.flags);

    ocelot::zero_encoder_sketch(encoder);
    if (keep_keys == 0u) {
        encoder->key_set.apply_salt(new_k0, new_k1);
        encoder->key_set.clear();
        return OCELOT_OK;
    }
    if (encoder->key_set.num_keys > 0u) {
        const size_t n_ret = encoder->key_set.num_keys;
        uint32_t eff_threads = encoder->bound_exec.num_threads;
        if (static_cast<size_t>(eff_threads) > n_ret) eff_threads = static_cast<uint32_t>(n_ret);
        bool ran_mt = false;
        if (eff_threads > 1u && encoder->bound_exec.thread_fn && encoder->bound_exec.scratch) {
            const uint32_t aux_w = eff_threads - 1u;
            ocelot::ArenaSlicer slicer{};
            slicer.init_arena(encoder->bound_exec.scratch, encoder->bound_exec.scratch_bytes);
            ocelot::MtWorkerSlice* workers = static_cast<ocelot::MtWorkerSlice*>(
                slicer.alloc(aux_w, sizeof(ocelot::MtWorkerSlice)));
            for (uint32_t w = 0; w < aux_w && workers && !slicer.overflow; ++w) {
                workers[w].cells = static_cast<uint8_t*>(
                    slicer.alloc(encoder->cfg.max_cells, encoder->spec.ram_cell_stride));
                workers[w].cursors = static_cast<ocelot::SlabCursor*>(
                    slicer.alloc(64u, sizeof(ocelot::SlabCursor)));
                workers[w].completed = 0u;
            }
            if (workers && !slicer.overflow) {
                ocelot::MtIngestTaskCtx task{
                    encoder, encoder->key_set.key_store, n_ret, workers, eff_threads, 0u, 0u, 0u, 0u};
                encoder->bound_exec.thread_fn(
                    encoder->bound_exec.pool_ctx, eff_threads, ocelot::mt_ingest_worker_cb, &task);
                bool all_ok = (__atomic_load_n(&task.bad_callback, __ATOMIC_ACQUIRE) == 0u) &&
                              (__atomic_load_n(&task.worker0_completed, __ATOMIC_ACQUIRE) == 2u);
                for (uint32_t w = 0; w < aux_w && all_ok; ++w) {
                    if (__atomic_load_n(&workers[w].completed, __ATOMIC_ACQUIRE) != 2u) all_ok = false;
                }
                if (!all_ok) {
                    encoder->cfg = prev_cfg;
                    encoder->pub_cfg = prev_pub_cfg;
                    encoder->pub_cfg.exporter_32 = (prev_cfg.exporter_bytes == 32u) ? encoder->cfg.channel_exporter : nullptr;
                    encoder->pub_cfg.remote_commitment_32 = (prev_cfg.commitment_bytes == 32u) ? encoder->cfg.remote_commitment : nullptr;
                    encoder->bound_exec = prev_exec;
                    encoder->prf_ctx = prev_prf;
                    encoder->kt = prev_kt;
                    encoder->spec = prev_spec;
                    encoder->sched_id = prev_sched;
                    ocelot::zero_encoder_sketch(encoder);
                    ocelot::ocelot_accum_keys_into_sketch(
                        &encoder->prf_ctx, encoder->kt, encoder->spec, encoder->cfg.flags, encoder->sched_id,
                        encoder->cfg.max_cells, encoder->key_set.key_store, encoder->key_set.num_keys, +1,
                        encoder->cells, encoder->vtc_lo, encoder->vtc_hi, encoder->pinsketch_odd,
                        encoder->commit_acc, (encoder->cfg.track_commitment != 0u) ? 32u : 0u, encoder->cursor_scratch);
                    return OCELOT_BAD_STATE;
                }
                for (uint32_t w = 0; w < aux_w; ++w) {
                    const ocelot::MtWorkerSlice& ws = workers[w];
                    encoder->kt->cells_combine_homomorphic(
                        encoder->cells, ws.cells, encoder->cfg.max_cells, encoder->spec.ram_cell_stride, +1);
                    ocelot::core_vtc128_accum(encoder->vtc_lo, encoder->vtc_hi, ws.vtc_lo, ws.vtc_hi, +1);
                    for (uint32_t p = 0; p < 32u; ++p) encoder->pinsketch_odd[p] ^= ws.pinsketch_odd[p];
                    if (encoder->cfg.track_commitment != 0u) {
                        ocelot::core_vtc128_accum(
                            encoder->commit_acc[0], encoder->commit_acc[1], ws.commit_acc[0], ws.commit_acc[1], +1);
                        ocelot::core_vtc128_accum(
                            encoder->commit_acc[2], encoder->commit_acc[3], ws.commit_acc[2], ws.commit_acc[3], +1);
                    }
                }
                ran_mt = true;
            }
        }
        if (!ran_mt) {
            ocelot::ocelot_accum_keys_into_sketch(
                &encoder->prf_ctx,
                encoder->kt,
                encoder->spec,
                encoder->cfg.flags,
                encoder->sched_id,
                encoder->cfg.max_cells,
                encoder->key_set.key_store,
                encoder->key_set.num_keys,
                +1,
                encoder->cells,
                encoder->vtc_lo,
                encoder->vtc_hi,
                encoder->pinsketch_odd,
                encoder->commit_acc,
                (encoder->cfg.track_commitment != 0u) ? 32u : 0u,
                encoder->cursor_scratch);
        }
    }
    return OCELOT_OK;
}

ocelot_status_t ocelot_stream_encoder_ingest_batch(
    ocelot_stream_encoder_t *encoder,
    const void *keys,
    size_t key_count)
{
    if (!encoder) return OCELOT_INVALID_INPUT;
    if (key_count == 0u) return OCELOT_OK;
    if (!keys) return OCELOT_INVALID_INPUT;

    const uint32_t num_threads = encoder->bound_exec.num_threads;
    ocelot_thread_fn_t thread_fn = encoder->bound_exec.thread_fn;
    void* pool_ctx = encoder->bound_exec.pool_ctx;
    void* mt_scratch = encoder->bound_exec.scratch;
    const size_t mt_scratch_bytes = encoder->bound_exec.scratch_bytes;

    if (num_threads <= 1u || !thread_fn || key_count < 2u) {
        return ocelot::stream_encoder_ingest_serial(encoder, keys, key_count);
    }

    uint32_t eff_threads = num_threads;
    if (static_cast<size_t>(eff_threads) > key_count) {
        eff_threads = static_cast<uint32_t>(key_count);
    }
    if (eff_threads <= 1u) {
        return ocelot::stream_encoder_ingest_serial(encoder, keys, key_count);
    }

    const uint8_t* ptr = static_cast<const uint8_t*>(keys);
    const uint32_t kb = encoder->cfg.key_bytes;
    size_t key_span_bytes = 0u;
    if (!ocelot::ArenaSlicer::mul_checked(key_count, kb, key_span_bytes)) {
        return OCELOT_INVALID_SIZE;
    }

    const uint32_t aux_workers = eff_threads - 1u;
    ocelot::ArenaSlicer sz_slicer{};
    sz_slicer.init_sizing();
    (void)sz_slicer.alloc(aux_workers, sizeof(ocelot::MtWorkerSlice));
    for (uint32_t w = 0; w < aux_workers; ++w) {
        (void)sz_slicer.alloc(encoder->cfg.max_cells, encoder->spec.ram_cell_stride);
        (void)sz_slicer.alloc(64u, sizeof(ocelot::SlabCursor));
    }
    size_t used_scratch_bytes = 0u;
    if (!sz_slicer.finish_bytes(used_scratch_bytes)) return OCELOT_INVALID_SIZE;
    if (!mt_scratch || mt_scratch_bytes < used_scratch_bytes) return OCELOT_BUFFER_TOO_SMALL;
    if (ocelot::spans_overlap(keys, key_span_bytes, encoder, encoder->init_arena_bytes) ||
        ocelot::spans_overlap(mt_scratch, used_scratch_bytes, encoder, encoder->init_arena_bytes) ||
        ocelot::spans_overlap(mt_scratch, used_scratch_bytes, keys, key_span_bytes)) {
        return OCELOT_INVALID_INPUT;
    }

    ocelot::ArenaSlicer slicer{};
    slicer.init_arena(mt_scratch, mt_scratch_bytes);
    ocelot::MtWorkerSlice* workers = static_cast<ocelot::MtWorkerSlice*>(
        slicer.alloc(aux_workers, sizeof(ocelot::MtWorkerSlice)));
    if (slicer.overflow || !workers) return OCELOT_BUFFER_TOO_SMALL;
    for (uint32_t w = 0; w < aux_workers; ++w) {
        workers[w].cells = static_cast<uint8_t*>(
            slicer.alloc(encoder->cfg.max_cells, encoder->spec.ram_cell_stride));
        workers[w].cursors = static_cast<ocelot::SlabCursor*>(
            slicer.alloc(64u, sizeof(ocelot::SlabCursor)));
        workers[w].completed = 0u;
        if (slicer.overflow) return OCELOT_BUFFER_TOO_SMALL;
    }

    const uint32_t prev_num = encoder->key_set.num_keys;
    const uint8_t* accum_ptr = ptr;
    if (encoder->cfg.max_keys > 0u) {
        if (key_count > encoder->cfg.max_keys - prev_num) return OCELOT_CAPACITY;
        for (size_t i = 0; i < key_count; ++i) {
            const ocelot_status_t ins = encoder->key_set.insert(ptr + i * kb);
            if (ins != OCELOT_OK) {
                encoder->key_set.num_keys = prev_num;
                const bool r_ok = encoder->key_set.reindex_retained();
                if (!r_ok && ins != OCELOT_CAPACITY) return OCELOT_CORRUPT;
                return ins;
            }
        }
        accum_ptr = encoder->key_set.key_store + static_cast<size_t>(prev_num) * kb;
    }

    ocelot::MtIngestTaskCtx task{encoder, accum_ptr, key_count, workers, eff_threads, 0u, 0u, 0u, 0u};
    thread_fn(pool_ctx, eff_threads, ocelot::mt_ingest_worker_cb, &task);

    bool all_ok = (__atomic_load_n(&task.bad_callback, __ATOMIC_ACQUIRE) == 0u) &&
                  (__atomic_load_n(&task.worker0_completed, __ATOMIC_ACQUIRE) == 2u);
    for (uint32_t w = 0; w < aux_workers && all_ok; ++w) {
        if (__atomic_load_n(&workers[w].completed, __ATOMIC_ACQUIRE) != 2u) {
            all_ok = false;
        }
    }
    if (!all_ok) {
        if (__atomic_load_n(&task.worker0_completed, __ATOMIC_ACQUIRE) == 2u && task.worker0_cnt > 0u) {
            ocelot::ocelot_accum_keys_into_sketch(
                &encoder->prf_ctx,
                encoder->kt,
                encoder->spec,
                encoder->cfg.flags,
                encoder->sched_id,
                encoder->cfg.max_cells,
                accum_ptr + task.worker0_start * kb,
                task.worker0_cnt,
                -1,
                encoder->cells,
                encoder->vtc_lo,
                encoder->vtc_hi,
                encoder->pinsketch_odd,
                encoder->commit_acc,
                (encoder->cfg.track_commitment != 0u) ? 32u : 0u,
                encoder->cursor_scratch);
        }
        if (encoder->cfg.max_keys > 0u) {
            encoder->key_set.num_keys = prev_num;
            if (!encoder->key_set.reindex_retained()) return OCELOT_CORRUPT;
        }
        return OCELOT_BAD_STATE;
    }

    for (uint32_t w = 0; w < aux_workers; ++w) {
        const ocelot::MtWorkerSlice& ws = workers[w];
        encoder->kt->cells_combine_homomorphic(
            encoder->cells, ws.cells, encoder->cfg.max_cells, encoder->spec.ram_cell_stride, +1);
        ocelot::core_vtc128_accum(encoder->vtc_lo, encoder->vtc_hi, ws.vtc_lo, ws.vtc_hi, +1);
        for (uint32_t p = 0; p < 32u; ++p) encoder->pinsketch_odd[p] ^= ws.pinsketch_odd[p];
        if (encoder->cfg.track_commitment != 0u) {
            ocelot::core_vtc128_accum(
                encoder->commit_acc[0], encoder->commit_acc[1], ws.commit_acc[0], ws.commit_acc[1], +1);
            ocelot::core_vtc128_accum(
                encoder->commit_acc[2], encoder->commit_acc[3], ws.commit_acc[2], ws.commit_acc[3], +1);
        }
    }
    return OCELOT_OK;
}

ocelot_status_t ocelot_stream_encoder_add_key(ocelot_stream_encoder_t *encoder, const void *key) {
    if (!encoder || !key) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(key, encoder->cfg.key_bytes, encoder, encoder->init_arena_bytes)) return OCELOT_INVALID_INPUT;
    uint8_t key_snap[32];
    memcpy(key_snap, key, encoder->cfg.key_bytes);
    if (encoder->cfg.max_keys > 0u) {
        const ocelot_status_t ins = encoder->key_set.insert(key_snap);
        if (ins != OCELOT_OK) return ins;
    }

    ocelot::ocelot_accum_keys_into_sketch(
        &encoder->prf_ctx,
        encoder->kt,
        encoder->spec,
        encoder->cfg.flags,
        encoder->sched_id,
        encoder->cfg.max_cells,
        key_snap,
        1u,
        +1,
        encoder->cells,
        encoder->vtc_lo,
        encoder->vtc_hi,
        encoder->pinsketch_odd,
        encoder->commit_acc,
        (encoder->cfg.track_commitment != 0u) ? 32u : 0u,
        encoder->cursor_scratch);
    return OCELOT_OK;
}

ocelot_status_t ocelot_stream_encoder_remove_key(ocelot_stream_encoder_t *encoder, const void *key) {
    if (!encoder || !key) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(key, encoder->cfg.key_bytes, encoder, encoder->init_arena_bytes)) return OCELOT_INVALID_INPUT;
    uint8_t key_snap[32];
    memcpy(key_snap, key, encoder->cfg.key_bytes);
    if (encoder->cfg.max_keys > 0u) {
        const ocelot_status_t er = encoder->key_set.erase(key_snap);
        if (er != OCELOT_OK) return er;
    }

    ocelot::ocelot_accum_keys_into_sketch(
        &encoder->prf_ctx,
        encoder->kt,
        encoder->spec,
        encoder->cfg.flags,
        encoder->sched_id,
        encoder->cfg.max_cells,
        key_snap,
        1u,
        -1,
        encoder->cells,
        encoder->vtc_lo,
        encoder->vtc_hi,
        encoder->pinsketch_odd,
        encoder->commit_acc,
        (encoder->cfg.track_commitment != 0u) ? 32u : 0u,
        encoder->cursor_scratch);
    return OCELOT_OK;
}

ocelot_status_t ocelot_stream_encoder_merge_partial(ocelot_stream_encoder_t *dst, const ocelot_stream_encoder_t *src) {
    if (!dst || !src || dst == src) return OCELOT_INVALID_INPUT;
    if (dst->cfg.profile != src->cfg.profile ||
        dst->cfg.flags != src->cfg.flags ||
        dst->cfg.key_bytes != src->cfg.key_bytes ||
        dst->cfg.max_cells != src->cfg.max_cells ||
        dst->cfg.exporter_bytes != src->cfg.exporter_bytes ||
        dst->cfg.track_commitment != src->cfg.track_commitment ||
        memcmp(dst->cfg.session_id, src->cfg.session_id, 16) != 0 ||
        (dst->cfg.exporter_bytes == 32u &&
         memcmp(dst->cfg.channel_exporter, src->cfg.channel_exporter, 32) != 0)) {
        return OCELOT_SESSION_MISMATCH;
    }
    if (dst->cfg.max_keys > 0u) {
        if (src->cfg.max_keys == 0u) return OCELOT_SESSION_MISMATCH;
        const uint32_t prev_num = dst->key_set.num_keys;
        if (src->key_set.num_keys > dst->cfg.max_keys - dst->key_set.num_keys) {
            return OCELOT_CAPACITY;
        }
        const uint32_t kb = dst->cfg.key_bytes;
        for (uint32_t i = 0; i < src->key_set.num_keys; ++i) {
            const ocelot_status_t ins = dst->key_set.insert(src->key_set.key_store + static_cast<size_t>(i) * kb);
            if (ins != OCELOT_OK) {
                dst->key_set.num_keys = prev_num;
                const bool r_ok = dst->key_set.reindex_retained();
                if (!r_ok && ins != OCELOT_CAPACITY) return OCELOT_CORRUPT;
                return ins;
            }
        }
    }

    dst->kt->cells_combine_homomorphic(
        dst->cells, src->cells, dst->cfg.max_cells, dst->spec.ram_cell_stride, +1);
    ocelot::core_vtc128_accum(dst->vtc_lo, dst->vtc_hi, src->vtc_lo, src->vtc_hi, +1);
    for (uint32_t p = 0; p < 32u; ++p) dst->pinsketch_odd[p] ^= src->pinsketch_odd[p];
    if (dst->cfg.track_commitment != 0u) {
        ocelot::core_vtc128_accum(
            dst->commit_acc[0], dst->commit_acc[1], src->commit_acc[0], src->commit_acc[1], +1);
        ocelot::core_vtc128_accum(
            dst->commit_acc[2], dst->commit_acc[3], src->commit_acc[2], src->commit_acc[3], +1);
    }
    return OCELOT_OK;
}

ocelot_status_t ocelot_stream_encoder_commitment(
    const ocelot_stream_encoder_t *encoder,
    uint8_t commitment_out[32])
{
    if (!encoder || !commitment_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(commitment_out, 32u, encoder, encoder->init_arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    if (encoder->cfg.track_commitment != 0u) {
        for (uint32_t cw = 0u; cw < 4u; ++cw) {
            ocelot::core_store_le64(commitment_out + cw * 8u, encoder->commit_acc[cw]);
        }
        return OCELOT_OK;
    }
    if (encoder->cfg.max_keys > 0u) {
        uint64_t acc[4] = {0ULL, 0ULL, 0ULL, 0ULL};
        if (encoder->key_set.num_keys > 0u) {
            ocelot::ocelot_commitment_accum_batch(
                encoder->key_set.key_store,
                encoder->key_set.num_keys,
                encoder->cfg.key_bytes,
                +1,
                acc);
        }
        for (uint32_t cw = 0u; cw < 4u; ++cw) {
            ocelot::core_store_le64(commitment_out + cw * 8u, acc[cw]);
        }
        return OCELOT_OK;
    }
    return OCELOT_BAD_STATE;
}

ocelot_status_t ocelot_stream_encoder_emit_cells(
    ocelot_stream_encoder_t *encoder,
    uint32_t cell_start,
    uint32_t cell_count,
    void *dst,
    size_t dst_bytes,
    size_t *written_out)
{
    if (!encoder || !dst || !written_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(written_out, sizeof(*written_out), encoder, encoder->init_arena_bytes) ||
        ocelot::spans_overlap(dst, dst_bytes, written_out, sizeof(*written_out))) {
        return OCELOT_INVALID_INPUT;
    }
    if (cell_count == 0u) {
        if (ocelot::spans_overlap(dst, dst_bytes, encoder, encoder->init_arena_bytes)) {
            return OCELOT_INVALID_INPUT;
        }
        return OCELOT_INVALID_SIZE;
    }
    if (cell_start >= encoder->cfg.max_cells ||
        cell_count > encoder->cfg.max_cells - cell_start) {
        if (ocelot::spans_overlap(dst, dst_bytes, encoder, encoder->init_arena_bytes)) {
            return OCELOT_INVALID_INPUT;
        }
        return OCELOT_CAPACITY;
    }

    if (cell_start > 0u && cell_count > 65535u) {
        return OCELOT_INVALID_SIZE;
    }
    const size_t hdr_bytes = (cell_start == 0u)
                                 ? OCELOT_STREAM_WIRE_HEADER_BYTES
                                 : OCELOT_STREAM_WIRE_CONT_HEADER_BYTES;
    const uint64_t trailer_bytes =
        (cell_start == 0u && (encoder->cfg.flags & ocelot::kStreamWireFlagPinsketchD32) != 0u)
            ? static_cast<uint64_t>(OCELOT_STREAM_PINSKETCH_BYTES)
            : 0ULL;
    const uint64_t total_u64 =
        static_cast<uint64_t>(hdr_bytes) + trailer_bytes +
        static_cast<uint64_t>(cell_count) * static_cast<uint64_t>(encoder->spec.wire_cell_bytes);
    if (total_u64 > static_cast<uint64_t>(SIZE_MAX)) return OCELOT_INVALID_SIZE;
    const size_t frame_bytes = static_cast<size_t>(total_u64);

    const size_t chk_dst = (dst_bytes < frame_bytes) ? dst_bytes : frame_bytes;
    if (ocelot::spans_overlap(dst, chk_dst, encoder, encoder->init_arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    if (dst_bytes < frame_bytes) return OCELOT_BUFFER_TOO_SMALL;

    uint8_t* out = static_cast<uint8_t*>(dst);
    const uint8_t wire_prof  = static_cast<uint8_t>(encoder->cfg.profile);
    const uint8_t wire_flags = static_cast<uint8_t>(encoder->cfg.flags & OCELOT_STREAM_WIRE_FLAGS_VALID_MASK);
    size_t pos = hdr_bytes;

    if (cell_start == 0u) {
        ocelot::core_store_le32(out + 0, OCELOT_STREAM_WIRE_MAGIC_ANCHOR);
        out[4] = OCELOT_STREAM_WIRE_MAJOR;
        out[5] = OCELOT_STREAM_WIRE_MINOR;
        out[6] = wire_prof;
        out[7] = wire_flags;
        ocelot::core_store_le32(out + 8, 0u);
        ocelot::core_store_le32(out + 12, cell_count);
        memcpy(out + 16, encoder->cfg.session_id, 16);
        ocelot::core_store_le64(out + 32, encoder->vtc_lo);
        ocelot::core_store_le64(out + 40, encoder->vtc_hi);
        if ((encoder->cfg.flags & ocelot::kStreamWireFlagPinsketchD32) != 0u) {
            for (uint32_t j = 0; j < 32u; ++j) {
                ocelot::core_store_le64(out + pos + j * 8u, encoder->pinsketch_odd[j]);
            }
            pos += OCELOT_STREAM_PINSKETCH_BYTES;
        }
    } else {
        ocelot::core_store_le32(out + 0, OCELOT_STREAM_WIRE_MAGIC_CONT);
        out[4] = wire_prof;
        out[5] = wire_flags;
        ocelot::core_store_le16(out + 6, static_cast<uint16_t>(cell_count));
        ocelot::core_store_le32(out + 8, cell_start);
        memcpy(out + 12, encoder->cfg.session_id, 8);
    }

    const uint8_t* src_cells = encoder->cells +
                               static_cast<size_t>(cell_start) * encoder->spec.ram_cell_stride;
    ocelot::ocelot_pack_cells_to_wire(encoder->spec, src_cells, cell_count, out + pos);
    pos += static_cast<size_t>(cell_count) * encoder->spec.wire_cell_bytes;

    *written_out = pos;
    return OCELOT_OK;
}

} // extern "C"

OCELOT_SWIFTPM_BASELINE_END
