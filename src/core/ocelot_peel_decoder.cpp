/*
 * Ocelot Streaming Resumable Peel Decoder (Singleton + 3-Core Degree-2 PAIR3 + S_3 + 6-Step VTC)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Strictly zero SIMD intrinsics, zero floating-point, zero heap allocations.
 * Stack usage per function strictly <= 10.5 KiB (<= 12,288 B .su cap).
 * Zero speculative caller-output mutation prior to full 6-step Verify-Then-Commit pass.
 */

#include "ocelot_core_internal.hpp"

namespace ocelot {
namespace {

static inline bool bitmap_get(const uint8_t* bm, uint32_t idx) noexcept {
    return ((bm[idx >> 3] >> (idx & 7u)) & 1u) != 0u;
}

static inline void bitmap_set(uint8_t* bm, uint32_t idx) noexcept {
    bm[idx >> 3] |= static_cast<uint8_t>(1u << (idx & 7u));
}

static inline void bitmap_clear(uint8_t* bm, uint32_t idx) noexcept {
    bm[idx >> 3] &= static_cast<uint8_t>(~(1u << (idx & 7u)));
}

static inline uint32_t next_pow2_u32(uint32_t n) noexcept {
    uint32_t p = 16u;
    while (p < n) {
        if (p > 0x40000000u) return 0u;
        p <<= 1;
    }
    return p;
}

static inline int32_t cell_effective_count(const ProfileSpec& spec, const uint8_t* cell) noexcept {
    int32_t raw = 0;
    memcpy(&raw, cell + spec.ram_cell_stride - 4u, sizeof(int32_t));
    if (spec.is_cnt8) {
        return static_cast<int32_t>(static_cast<int8_t>(static_cast<uint8_t>(raw & 0xFF)));
    }
    return raw;
}

static inline uint32_t cell_tag32(const ProfileSpec& spec, const uint8_t* cell) noexcept {
    uint32_t raw = 0u;
    memcpy(&raw, cell + spec.ram_cell_stride - 8u, sizeof(uint32_t));
    return raw & spec.tag_mask;
}

static inline uint64_t cell_word(const uint8_t* cell, uint32_t w) noexcept {
    uint64_t v = 0ULL;
    memcpy(&v, cell + w * 8u, sizeof(uint64_t));
    return v;
}

static inline bool cell_is_zero(const ProfileSpec& spec, const uint8_t* cell) noexcept {
    if (cell_effective_count(spec, cell) != 0) return false;
    if (cell_tag32(spec, cell) != 0u) return false;
    const uint32_t num_val_words = 1u + spec.upper_limbs;
    const uint32_t num_xor_words = spec.is_pair3 ? (2u * num_val_words) : num_val_words;
    for (uint32_t w = 0; w < num_xor_words; ++w) {
        if (cell_word(cell, w) != 0ULL) return false;
    }
    return true;
}

static inline void enqueue_cell_if_candidate(ocelot_decoder_t* dec, uint32_t idx) noexcept {
    if (!bitmap_get(dec->rx_bitmap, idx)) return;
    const uint8_t* cell = dec->diff_cells + static_cast<size_t>(idx) * dec->spec.ram_cell_stride;
    const int32_t cnt = cell_effective_count(dec->spec, cell);
    if (cnt == 1 || cnt == -1) {
        if (!bitmap_get(dec->in_queue_bitmap, idx)) {
            bitmap_set(dec->in_queue_bitmap, idx);
            dec->peel_queue[dec->q_tail] = idx;
            dec->q_tail = (dec->q_tail + 1u) & (dec->q_cap - 1u);
        }
    } else if (dec->spec.is_pair3 && (cnt == 2 || cnt == -2 || cnt == 0) && cell_word(cell, 0u) != 0ULL) {
        if (!bitmap_get(dec->in_pair_bitmap, idx)) {
            bitmap_set(dec->in_pair_bitmap, idx);
            dec->pair_queue[dec->pq_tail] = idx;
            dec->pq_tail = (dec->pq_tail + 1u) & (dec->q_cap - 1u);
        }
    }
}

/* Non-recursive O(N log N) heapsort of fixed-width `kb` byte records in unsigned memcmp order */
static void heapsort_keys_lex(uint8_t* arr, uint32_t n, uint32_t kb) noexcept {
    if (n <= 1u) return;
    uint8_t tmp[32];

    auto swap_idx = [&](uint32_t i, uint32_t j) noexcept {
        uint8_t* pi = arr + static_cast<size_t>(i) * kb;
        uint8_t* pj = arr + static_cast<size_t>(j) * kb;
        memcpy(tmp, pi, kb);
        memcpy(pi, pj, kb);
        memcpy(pj, tmp, kb);
    };

    auto sift_down = [&](uint32_t start, uint32_t end) noexcept {
        uint32_t root = start;
        for (;;) {
            uint32_t child = 2u * root + 1u;
            if (child >= end) break;
            uint32_t best = root;
            if (memcmp(arr + static_cast<size_t>(best) * kb,
                       arr + static_cast<size_t>(child) * kb, kb) < 0) {
                best = child;
            }
            if (child + 1u < end &&
                memcmp(arr + static_cast<size_t>(best) * kb,
                       arr + static_cast<size_t>(child + 1u) * kb, kb) < 0) {
                best = child + 1u;
            }
            if (best == root) break;
            swap_idx(root, best);
            root = best;
        }
    };

    for (uint32_t idx = n / 2u; idx > 0u; --idx) {
        sift_down(idx - 1u, n);
    }
    for (uint32_t end = n - 1u; end > 0u; --end) {
        swap_idx(0u, end);
        sift_down(0u, end);
    }
}

/* Reconstruct raw key bytes from whitened wx0 + upper limbs (returns false if 4B key overflows 32b) */
static bool reconstruct_raw_key(
    const ocelot_decoder_t* dec,
    uint64_t wx0,
    const uint64_t* upper_limbs,
    uint8_t out_key[32]) noexcept {
    const uint32_t kb = dec->cfg.key_bytes;
    if (kb == 4u) {
        if ((wx0 >> 32) != 0ULL) return false;
        core_store_le32(out_key, static_cast<uint32_t>(wx0));
        return true;
    }
    if (kb == 8u) {
        core_store_le64(out_key, wx0);
        return true;
    }
    /* 16B or 32B: compute Feistel lane-0 mask via kt->prf_eval_batch with zeroed lane 0 */
    uint8_t zero_l0[32];
    memset(zero_l0, 0, sizeof(zero_l0));
    for (uint32_t l = 0; l < dec->spec.upper_limbs; ++l) {
        core_store_le64(zero_l0 + 8u * (1u + l), upper_limbs[l]);
        core_store_le64(out_key + 8u * (1u + l), upper_limbs[l]);
    }
    uint64_t mask = 0ULL;
    dec->kt->prf_eval_batch(
        &dec->prf_ctx, zero_l0, 1u, nullptr, nullptr, nullptr, &mask, nullptr, nullptr, 0);
    core_store_le64(out_key, wx0 ^ mask);
    return true;
}

/* Subtract a verified peeled key `(raw_key, sign)` (`+1` = A\B, `-1` = B\A) across diff sketch */
static ocelot_status_t apply_peeled_key(
    ocelot_decoder_t* dec,
    const uint8_t* raw_key,
    int32_t item_sign,
    uint64_t prng_lo,
    uint64_t prng_hi,
    uint32_t tag32,
    uint64_t wx0,
    uint64_t vtc_delta_lo,
    uint64_t vtc_delta_hi) noexcept {
    uint32_t p_idx = 0u;
    const ocelot_status_t ins = dec->peeled_set.insert(raw_key, &p_idx);
    if (ins != OCELOT_OK) return ins;
    dec->peeled_signs[p_idx] = static_cast<int8_t>(item_sign);

    /* Subtract `item_sign` from diff_vtc -> apply `-item_sign` */
    core_vtc128_accum(dec->diff_vtc_lo, dec->diff_vtc_hi, vtc_delta_lo, vtc_delta_hi, -item_sign);

    const ProfileSpec& spec = dec->spec;
    const uint32_t stride = spec.ram_cell_stride;
    const uint32_t num_val_words = 1u + spec.upper_limbs;
    const uint32_t num_xor_words = spec.is_pair3 ? (2u * num_val_words) : num_val_words;
    const bool need_cube = spec.is_pair3 || ((dec->cfg.flags & OCELOT_FLAG_S3_ESCAPE) != 0u);
    const bool want_global_s3 = (!spec.is_pair3) && ((dec->cfg.flags & OCELOT_FLAG_S3_ESCAPE) != 0u);

    uint64_t words[8];
    words[0] = wx0;
    for (uint32_t l = 0; l < spec.upper_limbs; ++l) {
        words[1u + l] = core_load_le64(raw_key + 8u * (1u + l));
    }
    uint64_t wx0_cube = 0ULL;
    if (need_cube) {
        dec->kt->gf64_cube_batch(&wx0, &wx0_cube, want_global_s3 ? &dec->diff_s3[0] : nullptr, 1u);
    }
    if (spec.is_pair3) {
        words[num_val_words] = wx0_cube;
        for (uint32_t l = 0; l < spec.upper_limbs; ++l) {
            words[num_val_words + 1u + l] = gf64_mul(wx0, words[1u + l]);
        }
    } else if (want_global_s3) {
        for (uint32_t l = 0; l < spec.upper_limbs; ++l) {
            dec->diff_s3[1u + l] ^= gf64_mul(wx0, words[1u + l]);
        }
    }
    if ((dec->cfg.flags & OCELOT_FLAG_PINSKETCH_D32) != 0u) {
        dec->kt->gf64_pinsketch_accum_d32(&wx0, 1u, dec->diff_pinsketch_odd);
    }

    /* Subtract `item_sign`: if item_sign == +1, add -1 (sub tag, cnt - 1); if -1, add +1 */
    const uint32_t sub_tag = (item_sign > 0) ? (0u - tag32) : tag32;
    const uint32_t sub_cnt = (item_sign > 0) ? UINT32_C(0xFFFFFFFF) : 1u;

    uint64_t st = prng_lo;
    const uint64_t inc = prng_hi;
    uint32_t idx = 0u;
    const uint32_t max_c = dec->cfg.max_cells;
    while (idx < max_c) {
        uint8_t* cell = dec->diff_cells + static_cast<size_t>(idx) * stride;
        for (uint32_t w = 0; w < num_xor_words; ++w) {
            uint64_t cur = 0ULL;
            memcpy(&cur, cell + w * 8u, sizeof(uint64_t));
            cur ^= words[w];
            memcpy(cell + w * 8u, &cur, sizeof(uint64_t));
        }
        uint32_t ctag = 0u, ccnt = 0u;
        memcpy(&ctag, cell + stride - 8u, sizeof(uint32_t));
        memcpy(&ccnt, cell + stride - 4u, sizeof(uint32_t));
        ctag += sub_tag;
        ccnt += sub_cnt;
        memcpy(cell + stride - 8u, &ctag, sizeof(uint32_t));
        memcpy(cell + stride - 4u, &ccnt, sizeof(uint32_t));

        enqueue_cell_if_candidate(dec, idx);

        const uint64_t u = splitmix64_step_one(st, inc);
        idx = ocelot_next_cell(idx, u, dec->sched_id);
    }
    return OCELOT_OK;
}

/*
 * 6-Step Zero-Mutation Verify-Then-Commit (VTC) Barrier:
 *   1. Anchor Frame 0 must have arrived (`anchor_received == true`).
 *   2. Every received coded cell `c` (`rx_bitmap[c] == 1`) must have 0 XOR words, 0 tag, 0 count.
 *   3. Global S_3 (+ M_1..M_3) trailer (when enabled) must be 0.
 *   4. Global PinSketch odd syndromes (when enabled) must be 0.
 *   5. 128-bit wrapping Z/2^128Z `diff_vtc` must equal `(0, 0)` (rejects F_2-kernel false solves!).
 *   6. Optional 256-bit `remote_commitment[32]` must match reconstructed Commit(A).
 * Returns:
 *   - OCELOT_OK: verified! Populates sorted `final_only_remote` and `final_only_local` and sets `reconciled = true`.
 *   - OCELOT_CORRUPT: all received cells & S_3 vanished (0 residual), YET `diff_vtc != 0` or `remote_commitment` mismatched!
 *   - OCELOT_NEED_MORE: non-zero residual cells remain (more frames / peeling needed).
 */
static ocelot_status_t try_vtc_and_commit(ocelot_decoder_t* dec) noexcept {
    if (dec->reconciled) return OCELOT_OK;
    if (!dec->anchor_received || dec->rx_cell_count == 0u) return OCELOT_NEED_MORE;

    for (uint32_t c = 0; c < dec->max_rx_cell_plus1; ++c) {
        if (!bitmap_get(dec->rx_bitmap, c)) continue;
        const uint8_t* cell = dec->diff_cells + static_cast<size_t>(c) * dec->spec.ram_cell_stride;
        if (!cell_is_zero(dec->spec, cell)) return OCELOT_NEED_MORE;
    }

    const uint32_t s3_words = get_s3_trailer_bytes(dec->spec, dec->cfg.flags) / 8u;
    for (uint32_t w = 0; w < s3_words; ++w) {
        if (dec->diff_s3[w] != 0ULL) return OCELOT_NEED_MORE;
    }

    if ((dec->cfg.flags & OCELOT_FLAG_PINSKETCH_D32) != 0u) {
        for (uint32_t j = 0; j < 32u; ++j) {
            if (dec->diff_pinsketch_odd[j] != 0ULL) return OCELOT_CORRUPT;
        }
    }

    /* All received cells & algebraic trailers vanished! Now enforce 128-bit Z/2^128Z VTC barrier! */
    if (dec->diff_vtc_lo != 0ULL || dec->diff_vtc_hi != 0ULL) {
        return OCELOT_CORRUPT;
    }

    /* Partition staged peeled items into directional outputs and check optional 256-bit commitment */
    const uint32_t kb = dec->cfg.key_bytes;
    const uint32_t n_peeled = dec->peeled_set.num_keys;
    uint64_t recon_commit[4] = {
        dec->local_commit[0], dec->local_commit[1], dec->local_commit[2], dec->local_commit[3]
    };

    uint32_t n_rem = 0u;
    uint32_t n_loc = 0u;
    for (uint32_t i = 0; i < n_peeled; ++i) {
        const uint8_t* kp = dec->peeled_set.key_store + static_cast<size_t>(i) * kb;
        const int8_t sgn = dec->peeled_signs[i];
        if (dec->cfg.commitment_bytes == 32u) {
            ocelot_commitment_accum_batch(kp, 1u, kb, static_cast<int32_t>(sgn), recon_commit);
        }
        if (sgn > 0) {
            memcpy(dec->final_only_remote + static_cast<size_t>(n_rem++) * kb, kp, kb);
        } else {
            memcpy(dec->final_only_local + static_cast<size_t>(n_loc++) * kb, kp, kb);
        }
    }

    if (dec->cfg.commitment_bytes == 32u) {
        uint8_t commit_bytes[32];
        for (uint32_t w = 0; w < 4u; ++w) {
            core_store_le64(commit_bytes + w * 8u, recon_commit[w]);
        }
        if (memcmp(commit_bytes, dec->cfg.remote_commitment, 32u) != 0) {
            dec->final_remote_count = 0u;
            dec->final_local_count = 0u;
            return OCELOT_CORRUPT;
        }
    }

    heapsort_keys_lex(dec->final_only_remote, n_rem, kb);
    heapsort_keys_lex(dec->final_only_local, n_loc, kb);
    dec->final_remote_count = n_rem;
    dec->final_local_count = n_loc;
    dec->reconciled = true;
    return OCELOT_OK;
}

/* Try peeling one cell `c` (degree-1 singleton OR degree-2 PAIR3 algebraic cell) */

/*
 * Stateless PinSketch sign orienter when `dec->cfg.max_keys == 0` (0 local hash table!):
 *   1. First runs standard coded-cell peeling (`ocelot_decoder_step_peel`) on Packet-0 cells `0..15`,
 *      which typically peels 70-100% of `d <= 32` items directly with exact signs!
 *   2. Filters the `n_roots` PinSketch roots (+ optional `key == 0`) down to the `R <= 33` remaining
 *      unpeeled candidates, builds the `16 x R` cell-count linear system `sum_{j in S_c} b_j = (|S_c| - cnt[c])/2`
 *      modulo prime P = 1000003, performs RREF to express pivot `b_j` in terms of `F` free binary variables,
 *      and searches `{0, 1}^F` against the 128-bit Z/2^128Z `diff_vtc` sum (`< 5 us`, 0 heap allocs!).
 */
static ocelot_status_t try_pinsketch_stateless_orient(
    ocelot_decoder_t* dec,
    const uint64_t roots[32],
    uint32_t n_roots) noexcept {
    /* Peel everything Packet-0's 16 coded cells can already resolve directly */
    {
        const ocelot_status_t pst = ocelot_decoder_step_peel(dec, UINT32_MAX);
        if (pst == OCELOT_OK || pst == OCELOT_CORRUPT || pst == OCELOT_CAPACITY) return pst;
    }

    uint8_t rem_keys[33][32];
    uint64_t rem_plo[33] = {}, rem_phi[33] = {}, rem_wx0[33] = {}, rem_vlo[33] = {}, rem_vhi[33] = {};
    uint32_t rem_tag[33];
    uint32_t R = 0u;

    for (uint32_t i = 0; i < n_roots; ++i) {
        uint8_t rk[32];
        if (!reconstruct_raw_key(dec, roots[i], nullptr, rk)) return OCELOT_NEED_MORE;
        if (dec->peeled_set.contains(rk)) continue;
        memcpy(rem_keys[R], rk, dec->cfg.key_bytes);
        dec->kt->prf_eval_batch(
            &dec->prf_ctx, rk, 1u,
            &rem_plo[R], &rem_phi[R], &rem_tag[R], &rem_wx0[R], &rem_vlo[R], &rem_vhi[R], +1);
        ++R;
    }

    /* Try with `key == 0` excluded (z_try = 0) and included (z_try = 1, if not already peeled) */
    uint8_t zkey[32];
    memset(zkey, 0, sizeof(zkey));
    const bool z_can_try = !dec->peeled_set.contains(zkey) && (R < 33u);

    static constexpr int64_t kModP = 1000003;
    auto mod_p = [](int64_t x) noexcept -> int64_t {
        int64_t r = x % kModP;
        return (r < 0) ? (r + kModP) : r;
    };
    auto inv_p = [&](int64_t a) noexcept -> int64_t {
        int64_t base = mod_p(a), exp = kModP - 2, res = 1;
        while (exp > 0) {
            if (exp & 1) res = (res * base) % kModP;
            base = (base * base) % kModP;
            exp >>= 1;
        }
        return res;
    };

    const uint32_t n_cells = (dec->max_rx_cell_plus1 < 16u) ? dec->max_rx_cell_plus1 : 16u;

    for (int z_try = 0; z_try <= (z_can_try ? 1 : 0); ++z_try) {
        uint32_t M = R;
        if (z_try == 1) {
            rem_vlo[M] = 0ULL; rem_vhi[M] = 0ULL;
            memcpy(rem_keys[M], zkey, dec->cfg.key_bytes);
            dec->kt->prf_eval_batch(
                &dec->prf_ctx, zkey, 1u,
                &rem_plo[M], &rem_phi[M], &rem_tag[M], &rem_wx0[M], &rem_vlo[M], &rem_vhi[M], +1);
            ++M;
        }

        if (M == 0u) {
            if (dec->diff_vtc_lo == 0ULL && dec->diff_vtc_hi == 0ULL) {
                return try_vtc_and_commit(dec);
            }
            continue;
        }

        /* Build exact integer cell equations: sum_{j in S_c} b_j = (|S_c| - cnt[c]) / 2, b_j in {0, 1} */
        uint8_t raw_hits[16][33];
        int32_t raw_target[16];
        memset(raw_hits, 0, sizeof(raw_hits));
        uint32_t nrows = 0u;
        bool bad_parity = false;

        for (uint32_t c = 0; c < n_cells; ++c) {
            if (!bitmap_get(dec->rx_bitmap, c)) continue;
            const uint8_t* cell = dec->diff_cells + static_cast<size_t>(c) * dec->spec.ram_cell_stride;
            const int32_t cnt = cell_effective_count(dec->spec, cell);
            int32_t hit_cnt = 0;
            for (uint32_t j = 0; j < M; ++j) {
                if (ocelot_item_hits_cell(rem_plo[j], rem_phi[j], c, dec->sched_id)) {
                    raw_hits[nrows][j] = 1u;
                    ++hit_cnt;
                }
            }
            const int64_t num = static_cast<int64_t>(hit_cnt) - static_cast<int64_t>(cnt);
            if ((num & 1) != 0 || num < 0 || num > 2 * static_cast<int64_t>(hit_cnt)) {
                bad_parity = true;
                break;
            }
            raw_target[nrows] = static_cast<int32_t>(num / 2);
            ++nrows;
        }
        if (bad_parity) continue;

        /* Propagate forced {0, 1} assignments (target == 0 => all 0; target == rem_hits => all 1) before RREF */
        int8_t fixed_b[33];
        for (uint32_t j = 0; j < M; ++j) fixed_b[j] = -1;
        bool progress = true;
        while (progress && !bad_parity) {
            progress = false;
            for (uint32_t r = 0; r < nrows; ++r) {
                int32_t rem_target = raw_target[r];
                int32_t unfixed_hits = 0;
                for (uint32_t j = 0; j < M; ++j) {
                    if (!raw_hits[r][j]) continue;
                    if (fixed_b[j] >= 0) {
                        rem_target -= static_cast<int32_t>(fixed_b[j]);
                    } else {
                        ++unfixed_hits;
                    }
                }
                if (rem_target < 0 || rem_target > unfixed_hits) {
                    bad_parity = true;
                    break;
                }
                if (unfixed_hits > 0 && (rem_target == 0 || rem_target == unfixed_hits)) {
                    const int8_t val = (rem_target == 0) ? 0 : 1;
                    for (uint32_t j = 0; j < M; ++j) {
                        if (raw_hits[r][j] && fixed_b[j] < 0) {
                            fixed_b[j] = val;
                        }
                    }
                    progress = true;
                }
            }
        }
        if (bad_parity) continue;

        /* Build reduced n_cells x (M + 1) linear system over F_P on remaining unfixed columns */
        int32_t mat[16][34];
        memset(mat, 0, sizeof(mat));
        for (uint32_t r = 0; r < nrows; ++r) {
            int64_t rhs = raw_target[r];
            for (uint32_t j = 0; j < M; ++j) {
                if (!raw_hits[r][j]) continue;
                if (fixed_b[j] >= 0) {
                    rhs -= fixed_b[j];
                } else {
                    mat[r][j] = 1;
                }
            }
            mat[r][M] = static_cast<int32_t>(mod_p(rhs));
        }

        /* RREF over F_P */
        int32_t piv_col[16];
        bool is_piv[33];
        memset(is_piv, 0, sizeof(is_piv));
        uint32_t rank = 0u;
        for (uint32_t col = 0; col < M && rank < nrows; ++col) {
            if (fixed_b[col] >= 0) continue;
            uint32_t sel = nrows;
            for (uint32_t r = rank; r < nrows; ++r) {
                if (mat[r][col] != 0) { sel = r; break; }
            }
            if (sel == nrows) continue;
            if (sel != rank) {
                for (uint32_t k = col; k <= M; ++k) {
                    const int32_t t = mat[rank][k]; mat[rank][k] = mat[sel][k]; mat[sel][k] = t;
                }
            }
            const int64_t inv = inv_p(mat[rank][col]);
            for (uint32_t k = col; k <= M; ++k) {
                mat[rank][k] = static_cast<int32_t>((static_cast<int64_t>(mat[rank][k]) * inv) % kModP);
            }
            for (uint32_t r = 0; r < nrows; ++r) {
                if (r == rank || mat[r][col] == 0) continue;
                const int64_t f = mat[r][col];
                for (uint32_t k = col; k <= M; ++k) {
                    mat[r][k] = static_cast<int32_t>(mod_p(mat[r][k] - f * mat[rank][k]));
                }
            }
            piv_col[rank] = static_cast<int32_t>(col);
            is_piv[col] = true;
            ++rank;
        }

        bool inconsistent = false;
        for (uint32_t r = rank; r < nrows; ++r) {
            if (mat[r][M] != 0) { inconsistent = true; break; }
        }
        if (inconsistent) continue;

        uint32_t free_cols[33];
        uint32_t n_free = 0u;
        for (uint32_t col = 0; col < M; ++col) {
            if (fixed_b[col] < 0 && !is_piv[col]) free_cols[n_free++] = col;
        }
        if (n_free > 20u) continue; /* Overload safety cap after forced-sign elimination */

        const uint32_t combos = 1u << n_free;
        int32_t solved_signs[33];
        bool matched_vtc = false;

        for (uint32_t mask = 0u; mask < combos; ++mask) {
            uint8_t b_val[33];
            for (uint32_t j = 0; j < M; ++j) {
                b_val[j] = (fixed_b[j] >= 0) ? static_cast<uint8_t>(fixed_b[j]) : 0u;
            }
            for (uint32_t f = 0; f < n_free; ++f) {
                b_val[free_cols[f]] = static_cast<uint8_t>((mask >> f) & 1u);
            }
            bool binary_ok = true;
            for (uint32_t r = 0; r < rank; ++r) {
                int64_t rhs = mat[r][M];
                for (uint32_t f = 0; f < n_free; ++f) {
                    const uint32_t fc = free_cols[f];
                    if (b_val[fc] && mat[r][fc] != 0) {
                        rhs -= mat[r][fc];
                    }
                }
                rhs = mod_p(rhs);
                if (rhs != 0 && rhs != 1) { binary_ok = false; break; }
                b_val[piv_col[r]] = static_cast<uint8_t>(rhs);
            }
            if (!binary_ok) continue;

            uint64_t t_lo = dec->diff_vtc_lo;
            uint64_t t_hi = dec->diff_vtc_hi;
            for (uint32_t j = 0; j < M; ++j) {
                const int32_t sgn = b_val[j] ? -1 : +1;
                core_vtc128_accum(t_lo, t_hi, rem_vlo[j], rem_vhi[j], -sgn);
            }
            if (t_lo == 0ULL && t_hi == 0ULL) {
                for (uint32_t j = 0; j < M; ++j) solved_signs[j] = b_val[j] ? -1 : +1;
                matched_vtc = true;
                break;
            }
        }

        if (matched_vtc) {
            if (dec->peeled_set.num_keys + M > dec->cfg.max_diff) return OCELOT_CAPACITY;
            for (uint32_t j = 0; j < M; ++j) {
                const ocelot_status_t pst = apply_peeled_key(
                    dec, rem_keys[j], solved_signs[j],
                    rem_plo[j], rem_phi[j], rem_tag[j], rem_wx0[j], rem_vlo[j], rem_vhi[j]);
                if (pst != OCELOT_OK) return pst;
            }
            return try_vtc_and_commit(dec);
        }
    }

    return OCELOT_NEED_MORE;
}

static ocelot_status_t try_peel_one_cell(ocelot_decoder_t* dec, uint32_t c) noexcept {
    if (!bitmap_get(dec->rx_bitmap, c)) return OCELOT_OK;
    const ProfileSpec& spec = dec->spec;
    const uint8_t* cell = dec->diff_cells + static_cast<size_t>(c) * spec.ram_cell_stride;
    const int32_t cnt = cell_effective_count(spec, cell);
    const uint32_t ctag = cell_tag32(spec, cell);

    /* Case 1: Candidate degree-1 singleton (`cnt == +1` or `cnt == -1`) */
    if (cnt == 1 || cnt == -1) {
        const uint64_t wx0 = cell_word(cell, 0u);
        uint64_t upper[3] = {0ULL, 0ULL, 0ULL};
        for (uint32_t l = 0; l < spec.upper_limbs; ++l) {
            upper[l] = cell_word(cell, 1u + l);
        }

        /* On PAIR3 profiles, enforce 64-bit algebraic singleton purity BEFORE running PRF! */
        if (spec.is_pair3) {
            const uint32_t num_val_words = 1u + spec.upper_limbs;
            if (gf64_cube(wx0) != cell_word(cell, num_val_words)) return OCELOT_OK;
            for (uint32_t l = 0; l < spec.upper_limbs; ++l) {
                if (gf64_mul(wx0, upper[l]) != cell_word(cell, num_val_words + 1u + l)) {
                    return OCELOT_OK;
                }
            }
        }

        uint8_t raw_key[32];
        if (!reconstruct_raw_key(dec, wx0, upper, raw_key)) return OCELOT_OK;
        if (dec->peeled_set.contains(raw_key)) return OCELOT_OK;

        int32_t expected_sign = cnt;
        if (dec->cfg.max_keys > 0u) {
            expected_sign = dec->local_set.contains(raw_key) ? -1 : +1;
            if (expected_sign != cnt) return OCELOT_OK;
        }

        uint64_t prng_lo = 0ULL, prng_hi = 0ULL, wx0_chk = 0ULL;
        uint64_t v_lo = 0ULL, v_hi = 0ULL;
        uint32_t tag32 = 0u;
        dec->kt->prf_eval_batch(
            &dec->prf_ctx, raw_key, 1u, &prng_lo, &prng_hi, &tag32, &wx0_chk, &v_lo, &v_hi, +1);
        if (wx0_chk != wx0) return OCELOT_OK;

        const uint32_t stag = (expected_sign > 0) ? tag32 : (0u - tag32);
        if (((stag ^ ctag) & spec.tag_mask) != 0u) return OCELOT_OK;
        if (!ocelot_item_hits_cell(prng_lo, prng_hi, c, dec->sched_id)) return OCELOT_OK;

        if (dec->peeled_set.num_keys >= dec->cfg.max_diff) return OCELOT_CAPACITY;
        return apply_peeled_key(dec, raw_key, expected_sign, prng_lo, prng_hi, tag32, wx0, v_lo, v_hi);
    }

    /* Case 2: Candidate degree-2 PAIR3 algebraic cell (`cnt in {-2, 0, +2}`, `s1 != 0`) */
    if (spec.is_pair3 && (cnt == 2 || cnt == -2 || cnt == 0)) {
        const uint32_t num_val_words = 1u + spec.upper_limbs;
        const uint64_t s1 = cell_word(cell, 0u);
        if (s1 == 0ULL) return OCELOT_OK;
        const uint64_t s3 = cell_word(cell, num_val_words);

        uint64_t wx0_a = 0ULL, wx0_b = 0ULL, s1_inv = 0ULL;
        if (!gf64_solve_pair3_lane0(dec->kt, s1, s3, wx0_a, wx0_b, s1_inv)) return OCELOT_OK;

        uint64_t upper_a[3] = {0ULL, 0ULL, 0ULL};
        uint64_t upper_b[3] = {0ULL, 0ULL, 0ULL};
        if (spec.upper_limbs > 0u) {
            uint64_t delta[3], mom[3];
            for (uint32_t l = 0; l < spec.upper_limbs; ++l) {
                delta[l] = cell_word(cell, 1u + l);
                mom[l] = cell_word(cell, num_val_words + 1u + l);
            }
            gf64_recover_upper_limbs(s1_inv, wx0_a, wx0_b, delta, mom, spec.upper_limbs, upper_a, upper_b);
        }

        uint8_t raw_pair[64];
        uint8_t* raw_a = raw_pair;
        uint8_t* raw_b = raw_pair + dec->cfg.key_bytes;
        if (!reconstruct_raw_key(dec, wx0_a, upper_a, raw_a)) return OCELOT_OK;
        if (!reconstruct_raw_key(dec, wx0_b, upper_b, raw_b)) return OCELOT_OK;
        if (memcmp(raw_a, raw_b, dec->cfg.key_bytes) == 0) return OCELOT_OK;
        if (dec->peeled_set.contains(raw_a) || dec->peeled_set.contains(raw_b)) return OCELOT_OK;

        uint64_t prng_lo[2] = {0ULL, 0ULL};
        uint64_t prng_hi[2] = {0ULL, 0ULL};
        uint64_t wx0_chk[2] = {0ULL, 0ULL};
        uint32_t tag32[2] = {0u, 0u};
        dec->kt->prf_eval_batch(
            &dec->prf_ctx, raw_pair, 2u, prng_lo, prng_hi, tag32, wx0_chk, nullptr, nullptr, 0);
        if (wx0_chk[0] != wx0_a || wx0_chk[1] != wx0_b) return OCELOT_OK;

        int32_t sign_a = 0, sign_b = 0;
        if (dec->cfg.max_keys > 0u) {
            sign_a = dec->local_set.contains(raw_a) ? -1 : +1;
            sign_b = dec->local_set.contains(raw_b) ? -1 : +1;
            if (sign_a + sign_b != cnt) return OCELOT_OK;
            const uint32_t stag_a = (sign_a > 0) ? tag32[0] : (0u - tag32[0]);
            const uint32_t stag_b = (sign_b > 0) ? tag32[1] : (0u - tag32[1]);
            if ((((stag_a + stag_b) ^ ctag) & spec.tag_mask) != 0u) return OCELOT_OK;
        } else {
            if (cnt == 2) {
                sign_a = 1; sign_b = 1;
                if ((((tag32[0] + tag32[1]) ^ ctag) & spec.tag_mask) != 0u) return OCELOT_OK;
            } else if (cnt == -2) {
                sign_a = -1; sign_b = -1;
                if (((((0u - tag32[0]) + (0u - tag32[1])) ^ ctag) & spec.tag_mask) != 0u) return OCELOT_OK;
            } else {
                const uint32_t dab = (tag32[0] - tag32[1]) & spec.tag_mask;
                const uint32_t dba = (tag32[1] - tag32[0]) & spec.tag_mask;
                if (dab == ctag && dba != ctag) {
                    sign_a = 1; sign_b = -1;
                } else if (dba == ctag && dab != ctag) {
                    sign_a = -1; sign_b = 1;
                } else {
                    return OCELOT_OK;
                }
            }
        }

        /* Mandatory NextIndex self-membership purity check on BOTH roots! */
        if (!ocelot_item_hits_cell(prng_lo[0], prng_hi[0], c, dec->sched_id)) return OCELOT_OK;
        if (!ocelot_item_hits_cell(prng_lo[1], prng_hi[1], c, dec->sched_id)) return OCELOT_OK;

        if (dec->cfg.max_diff < 2u || dec->peeled_set.num_keys > dec->cfg.max_diff - 2u) {
            return OCELOT_CAPACITY;
        }

        uint64_t va_lo = 0ULL, va_hi = 0ULL, vb_lo = 0ULL, vb_hi = 0ULL;
        dec->kt->prf_eval_batch(&dec->prf_ctx, raw_a, 1u, nullptr, nullptr, nullptr, nullptr, &va_lo, &va_hi, +1);
        dec->kt->prf_eval_batch(&dec->prf_ctx, raw_b, 1u, nullptr, nullptr, nullptr, nullptr, &vb_lo, &vb_hi, +1);

        const ocelot_status_t st_a = apply_peeled_key(
            dec, raw_a, sign_a, prng_lo[0], prng_hi[0], tag32[0], wx0_a, va_lo, va_hi);
        if (st_a != OCELOT_OK) return st_a;
        return apply_peeled_key(
            dec, raw_b, sign_b, prng_lo[1], prng_hi[1], tag32[1], wx0_b, vb_lo, vb_hi);
    }

    return OCELOT_OK;
}


/* Batch-solve up to 16 degree-2 PAIR3 candidate cells using 1 Montgomery batch inversion + SIMD Artin-Schreier! */
static ocelot_status_t try_peel_pair3_batch(
    ocelot_decoder_t* dec,
    const uint32_t* cell_ids,
    uint32_t n_cand) noexcept {
    const ProfileSpec& spec = dec->spec;
    const uint32_t num_val_words = 1u + spec.upper_limbs;

    uint32_t valid_c[16];
    int32_t  valid_cnt[16];
    uint32_t valid_ctag[16];
    uint64_t s1_arr[16];
    uint64_t s3_arr[16];
    uint32_t m = 0u;

    for (uint32_t i = 0; i < n_cand; ++i) {
        const uint32_t c = cell_ids[i];
        if (!bitmap_get(dec->rx_bitmap, c)) continue;
        const uint8_t* cell = dec->diff_cells + static_cast<size_t>(c) * spec.ram_cell_stride;
        const int32_t cnt = cell_effective_count(spec, cell);
        if (cnt != 2 && cnt != -2 && cnt != 0) continue;
        const uint64_t s1 = cell_word(cell, 0u);
        if (s1 == 0ULL) continue;
        valid_c[m] = c;
        valid_cnt[m] = cnt;
        valid_ctag[m] = cell_tag32(spec, cell);
        s1_arr[m] = s1;
        s3_arr[m] = cell_word(cell, num_val_words);
        ++m;
    }
    if (m == 0u) return OCELOT_OK;

    /* 1 Montgomery inversion for all `m` cells! */
    uint64_t s1_inv[16], inv_scratch[16], s1_inv3[16], h_arr[16], u_arr[16];
    uint8_t  as_valid[16];
    gf64_batch_inv(s1_arr, s1_inv, inv_scratch, m);
    dec->kt->gf64_cube_batch(s1_inv, s1_inv3, nullptr, m);
    dec->kt->gf64_mul_batch(s3_arr, s1_inv3, h_arr, m);
    for (uint32_t j = 0; j < m; ++j) h_arr[j] ^= 1ULL;
    dec->kt->gf64_artin_schreier_batch(h_arr, u_arr, as_valid, m);

    for (uint32_t j = 0; j < m; ++j) {
        if (!as_valid[j]) continue;
        const uint32_t c = valid_c[j];
        /* Re-check cell hasn't been modified by an earlier peel in this mini-batch! */
        const uint8_t* cell = dec->diff_cells + static_cast<size_t>(c) * spec.ram_cell_stride;
        if (cell_word(cell, 0u) != s1_arr[j] ||
            cell_word(cell, num_val_words) != s3_arr[j] ||
            cell_effective_count(spec, cell) != valid_cnt[j]) {
            /* Cell changed mid-batch -> re-enqueue so updated state is evaluated cleanly */
            enqueue_cell_if_candidate(dec, c);
            continue;
        }

        const uint64_t a0 = gf64_mul(s1_arr[j], u_arr[j]);
        const uint64_t b0 = a0 ^ s1_arr[j];
        if (a0 == b0) continue;
        const uint64_t wx0_a = (a0 < b0) ? a0 : b0;
        const uint64_t wx0_b = (a0 < b0) ? b0 : a0;

        uint64_t upper_a[3] = {0ULL, 0ULL, 0ULL};
        uint64_t upper_b[3] = {0ULL, 0ULL, 0ULL};
        if (spec.upper_limbs > 0u) {
            uint64_t delta[3], mom[3];
            for (uint32_t l = 0; l < spec.upper_limbs; ++l) {
                delta[l] = cell_word(cell, 1u + l);
                mom[l] = cell_word(cell, num_val_words + 1u + l);
            }
            gf64_recover_upper_limbs(s1_inv[j], wx0_a, wx0_b, delta, mom, spec.upper_limbs, upper_a, upper_b);
        }

        uint8_t raw_pair[64];
        uint8_t* raw_a = raw_pair;
        uint8_t* raw_b = raw_pair + dec->cfg.key_bytes;
        if (!reconstruct_raw_key(dec, wx0_a, upper_a, raw_a)) continue;
        if (!reconstruct_raw_key(dec, wx0_b, upper_b, raw_b)) continue;
        if (memcmp(raw_a, raw_b, dec->cfg.key_bytes) == 0) continue;
        if (dec->peeled_set.contains(raw_a) || dec->peeled_set.contains(raw_b)) continue;

        uint64_t prng_lo[2] = {0ULL, 0ULL}, prng_hi[2] = {0ULL, 0ULL}, wx0_chk[2] = {0ULL, 0ULL};
        uint32_t tag32[2] = {0u, 0u};
        dec->kt->prf_eval_batch(
            &dec->prf_ctx, raw_pair, 2u, prng_lo, prng_hi, tag32, wx0_chk, nullptr, nullptr, 0);
        if (wx0_chk[0] != wx0_a || wx0_chk[1] != wx0_b) continue;

        const int32_t cnt = valid_cnt[j];
        const uint32_t ctag = valid_ctag[j];
        int32_t sign_a = 0, sign_b = 0;
        if (dec->cfg.max_keys > 0u) {
            sign_a = dec->local_set.contains(raw_a) ? -1 : +1;
            sign_b = dec->local_set.contains(raw_b) ? -1 : +1;
            if (sign_a + sign_b != cnt) continue;
            const uint32_t stag_a = (sign_a > 0) ? tag32[0] : (0u - tag32[0]);
            const uint32_t stag_b = (sign_b > 0) ? tag32[1] : (0u - tag32[1]);
            if ((((stag_a + stag_b) ^ ctag) & spec.tag_mask) != 0u) continue;
        } else {
            if (cnt == 2) {
                sign_a = 1; sign_b = 1;
                if ((((tag32[0] + tag32[1]) ^ ctag) & spec.tag_mask) != 0u) continue;
            } else if (cnt == -2) {
                sign_a = -1; sign_b = -1;
                if (((((0u - tag32[0]) + (0u - tag32[1])) ^ ctag) & spec.tag_mask) != 0u) continue;
            } else {
                const uint32_t dab = (tag32[0] - tag32[1]) & spec.tag_mask;
                const uint32_t dba = (tag32[1] - tag32[0]) & spec.tag_mask;
                if (dab == ctag && dba != ctag) {
                    sign_a = 1; sign_b = -1;
                } else if (dba == ctag && dab != ctag) {
                    sign_a = -1; sign_b = 1;
                } else {
                    continue;
                }
            }
        }

        if (!ocelot_item_hits_cell(prng_lo[0], prng_hi[0], c, dec->sched_id)) continue;
        if (!ocelot_item_hits_cell(prng_lo[1], prng_hi[1], c, dec->sched_id)) continue;

        if (dec->cfg.max_diff < 2u || dec->peeled_set.num_keys > dec->cfg.max_diff - 2u) {
            return OCELOT_CAPACITY;
        }

        uint64_t va_lo = 0ULL, va_hi = 0ULL, vb_lo = 0ULL, vb_hi = 0ULL;
        dec->kt->prf_eval_batch(&dec->prf_ctx, raw_a, 1u, nullptr, nullptr, nullptr, nullptr, &va_lo, &va_hi, +1);
        dec->kt->prf_eval_batch(&dec->prf_ctx, raw_b, 1u, nullptr, nullptr, nullptr, nullptr, &vb_lo, &vb_hi, +1);

        const ocelot_status_t st_a = apply_peeled_key(
            dec, raw_a, sign_a, prng_lo[0], prng_hi[0], tag32[0], wx0_a, va_lo, va_hi);
        if (st_a != OCELOT_OK) return st_a;
        const ocelot_status_t st_b = apply_peeled_key(
            dec, raw_b, sign_b, prng_lo[1], prng_hi[1], tag32[1], wx0_b, vb_lo, vb_hi);
        if (st_b != OCELOT_OK) return st_b;
        /* Break back to priority singleton queue immediately whenever a pair peels! */
        for (uint32_t rem = j + 1u; rem < m; ++rem) {
            enqueue_cell_if_candidate(dec, valid_c[rem]);
        }
        break;
    }
    return OCELOT_OK;
}

static bool layout_decoder_arena(
    const ocelot_config_t* cfg,
    const ProfileSpec& spec,
    ArenaSlicer& slicer,
    ocelot_decoder_t*& out_dec) noexcept {
    out_dec = static_cast<ocelot_decoder_t*>(slicer.alloc(1u, sizeof(ocelot_decoder_t)));
    uint8_t* diff_cells = static_cast<uint8_t*>(slicer.alloc(cfg->max_cells, spec.ram_cell_stride));
    const size_t bm_bytes = (static_cast<size_t>(cfg->max_cells) + 7u) / 8u;
    uint8_t* rx_bm = static_cast<uint8_t*>(slicer.alloc(bm_bytes, 1u));
    uint8_t* inq_bm = static_cast<uint8_t*>(slicer.alloc(bm_bytes, 1u));
    uint8_t* inp_bm = static_cast<uint8_t*>(slicer.alloc(bm_bytes, 1u));

    const uint32_t q_cap = next_pow2_u32(cfg->max_cells + 1u);
    if (q_cap == 0u) {
        slicer.overflow = true;
        return false;
    }
    uint32_t* pqueue = static_cast<uint32_t*>(slicer.alloc(q_cap, sizeof(uint32_t)));
    uint32_t* prqueue = static_cast<uint32_t*>(slicer.alloc(q_cap, sizeof(uint32_t)));
    SlabCursor* cursors = static_cast<SlabCursor*>(slicer.alloc(64u, sizeof(SlabCursor)));

    const size_t loc_ht_cap = ht_capacity_for(cfg->max_keys);
    if (cfg->max_keys > 0u && loc_ht_cap == 0u) {
        slicer.overflow = true;
        return false;
    }
    uint8_t* loc_kstore = (cfg->max_keys > 0u)
                              ? static_cast<uint8_t*>(slicer.alloc(cfg->max_keys, cfg->key_bytes))
                              : nullptr;
    int32_t* loc_slots = (loc_ht_cap > 0u)
                             ? static_cast<int32_t*>(slicer.alloc(loc_ht_cap, sizeof(int32_t)))
                             : nullptr;

    const uint32_t peel_cap = (cfg->max_diff > 0u) ? cfg->max_diff : 1u;
    const size_t peel_ht_cap = ht_capacity_for(peel_cap);
    if (peel_ht_cap == 0u) {
        slicer.overflow = true;
        return false;
    }
    uint8_t* peel_kstore = static_cast<uint8_t*>(slicer.alloc(peel_cap, cfg->key_bytes));
    int32_t* peel_slots = static_cast<int32_t*>(slicer.alloc(peel_ht_cap, sizeof(int32_t)));
    int8_t* peel_signs = static_cast<int8_t*>(slicer.alloc(peel_cap, sizeof(int8_t)));
    uint8_t* fin_rem = static_cast<uint8_t*>(slicer.alloc(peel_cap, cfg->key_bytes));
    uint8_t* fin_loc = static_cast<uint8_t*>(slicer.alloc(peel_cap, cfg->key_bytes));

    if (slicer.overflow) return false;
    if (out_dec) {
        out_dec->diff_cells = diff_cells;
        out_dec->rx_bitmap = rx_bm;
        out_dec->in_queue_bitmap = inq_bm;
        out_dec->in_pair_bitmap = inp_bm;
        out_dec->peel_queue = pqueue;
        out_dec->pair_queue = prqueue;
        out_dec->q_cap = q_cap;
        out_dec->cursor_scratch = cursors;

        out_dec->local_set.key_store = loc_kstore;
        out_dec->local_set.slots = loc_slots;
        out_dec->local_set.max_keys = cfg->max_keys;
        out_dec->local_set.key_bytes = cfg->key_bytes;
        out_dec->local_set.slot_mask = (loc_ht_cap > 0u) ? (loc_ht_cap - 1u) : 0u;

        out_dec->peeled_set.key_store = peel_kstore;
        out_dec->peeled_set.slots = peel_slots;
        out_dec->peeled_set.max_keys = cfg->max_diff;
        out_dec->peeled_set.key_bytes = cfg->key_bytes;
        out_dec->peeled_set.slot_mask = peel_ht_cap - 1u;
        out_dec->peeled_signs = peel_signs;

        out_dec->final_only_remote = fin_rem;
        out_dec->final_only_local = fin_loc;
    }
    return true;
}

static void zero_decoder_session_state(ocelot_decoder_t* dec) noexcept {
    dec->diff_vtc_lo = 0ULL;
    dec->diff_vtc_hi = 0ULL;
    memset(dec->diff_s3, 0, sizeof(dec->diff_s3));
    memset(dec->diff_pinsketch_odd, 0, sizeof(dec->diff_pinsketch_odd));
    memset(dec->local_commit, 0, sizeof(dec->local_commit));
    memset(dec->diff_cells, 0, static_cast<size_t>(dec->cfg.max_cells) * dec->spec.ram_cell_stride);
    const size_t bm_bytes = (static_cast<size_t>(dec->cfg.max_cells) + 7u) / 8u;
    memset(dec->rx_bitmap, 0, bm_bytes);
    memset(dec->in_queue_bitmap, 0, bm_bytes);
    memset(dec->in_pair_bitmap, 0, bm_bytes);
    dec->q_head = 0u;
    dec->q_tail = 0u;
    dec->pq_head = 0u;
    dec->pq_tail = 0u;
    dec->rx_cell_count = 0u;
    dec->max_rx_cell_plus1 = 0u;
    dec->peeled_set.hash_salt = dec->prf_ctx.sip_vtc_k0;
    dec->peeled_set.clear();
    dec->final_remote_count = 0u;
    dec->final_local_count = 0u;
    dec->anchor_received = false;
    dec->peel_started = false;
    dec->reconciled = false;
    dec->capacity_exceeded = false;
}

} // namespace
} // namespace ocelot

extern "C" {

ocelot_status_t ocelot_decoder_workspace_bytes(const ocelot_config_t *config, size_t *bytes_out) {
    if (!config || !bytes_out) return OCELOT_INVALID_INPUT;
    ocelot::ProfileSpec spec{};
    const ocelot_status_t st = ocelot::validate_session_config(config, &spec, nullptr);
    if (st != OCELOT_OK) return st;

    ocelot::ArenaSlicer slicer{};
    slicer.init_sizing();
    ocelot_decoder_t* dummy = nullptr;
    if (!ocelot::layout_decoder_arena(config, spec, slicer, dummy)) {
        return OCELOT_INVALID_SIZE;
    }
    size_t total = 0u;
    if (!slicer.finish_bytes(total)) return OCELOT_INVALID_SIZE;
    *bytes_out = total;
    return OCELOT_OK;
}

ocelot_status_t ocelot_pinsketch_workspace_bytes(
    const ocelot_config_t *config,
    size_t *encoder_bytes_out,
    size_t *decoder_bytes_out) {
    if (!config || !encoder_bytes_out || !decoder_bytes_out) return OCELOT_INVALID_INPUT;
    const ocelot_status_t st = ocelot::validate_session_config(config, nullptr, nullptr);
    if (st != OCELOT_OK) return st;
    /* PinSketch syndromes (256 B) and solver stack (< 3 KiB) are fully embedded inside encoder/decoder */
    *encoder_bytes_out = OCELOT_PINSKETCH_BYTES;
    *decoder_bytes_out = OCELOT_PINSKETCH_BYTES;
    return OCELOT_OK;
}

ocelot_status_t ocelot_decoder_init(
    const ocelot_config_t *config,
    void *arena,
    size_t arena_bytes,
    ocelot_decoder_t **decoder_out) {
    if (!config || !arena || !decoder_out) return OCELOT_INVALID_INPUT;
    *decoder_out = nullptr;
    if ((reinterpret_cast<uintptr_t>(arena) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) != 0u) {
        return OCELOT_UNALIGNED_ARENA;
    }
    ocelot::ProfileSpec spec{};
    const ocelot::OcelotKernelTable* kt = nullptr;
    const ocelot_status_t st = ocelot::validate_session_config(config, &spec, &kt);
    if (st != OCELOT_OK) return st;

    size_t need = 0u;
    const ocelot_status_t sz_st = ocelot_decoder_workspace_bytes(config, &need);
    if (sz_st != OCELOT_OK) return sz_st;
    if (arena_bytes < need) return OCELOT_BUFFER_TOO_SMALL;

    ocelot::ArenaSlicer slicer{};
    slicer.init_arena(arena, arena_bytes);
    ocelot_decoder_t* dec = nullptr;
    if (!ocelot::layout_decoder_arena(config, spec, slicer, dec) || !dec) {
        return OCELOT_BUFFER_TOO_SMALL;
    }

    dec->cfg = *config;
    dec->kt = kt;
    dec->spec = spec;
    dec->init_max_cells = config->max_cells;
    dec->init_max_diff = config->max_diff;
    dec->init_cell_arena_bytes = static_cast<size_t>(config->max_cells) * spec.ram_cell_stride;
    dec->sched_id = ocelot::ocelot_resolve_schedule(
        static_cast<ocelot_profile_t>(config->profile), config->flags);
    ocelot::ocelot_prf_ctx_init(
        &dec->prf_ctx,
        config->session_id,
        config->channel_exporter,
        config->exporter_bytes,
        (config->flags & OCELOT_FLAG_PRF_AES128_MMO) ? 1u : 0u,
        config->key_bytes);

    dec->local_set.hash_salt = dec->prf_ctx.sip_item_k0;
    dec->local_set.clear();
    ocelot::zero_decoder_session_state(dec);
    *decoder_out = dec;
    return OCELOT_OK;
}

ocelot_status_t ocelot_decoder_reset(
    ocelot_decoder_t *decoder,
    const ocelot_config_t *config,
    uint32_t keep_keys) {
    if (!decoder || keep_keys > 1u) return OCELOT_INVALID_INPUT;
    if (keep_keys != 0u && decoder->cfg.max_keys == 0u) return OCELOT_INVALID_INPUT;
    const ocelot_config_t new_cfg = config ? *config : decoder->cfg;

    ocelot::ProfileSpec new_spec{};
    const ocelot::OcelotKernelTable* new_kt = nullptr;
    const ocelot_status_t st = ocelot::validate_session_config(&new_cfg, &new_spec, &new_kt);
    if (st != OCELOT_OK) return st;

    if (new_cfg.max_keys != decoder->cfg.max_keys ||
        new_cfg.key_bytes != decoder->cfg.key_bytes ||
        new_cfg.max_diff > decoder->init_max_diff ||
        new_cfg.max_cells > decoder->init_max_cells ||
        static_cast<size_t>(new_cfg.max_cells) * new_spec.ram_cell_stride >
            decoder->init_cell_arena_bytes) {
        return OCELOT_INVALID_SIZE;
    }

    decoder->cfg = new_cfg;
    decoder->kt = new_kt;
    decoder->spec = new_spec;
    decoder->peeled_set.max_keys = new_cfg.max_diff;
    decoder->sched_id = ocelot::ocelot_resolve_schedule(
        static_cast<ocelot_profile_t>(new_cfg.profile), new_cfg.flags);
    ocelot::ocelot_prf_ctx_init(
        &decoder->prf_ctx,
        new_cfg.session_id,
        new_cfg.channel_exporter,
        new_cfg.exporter_bytes,
        (new_cfg.flags & OCELOT_FLAG_PRF_AES128_MMO) ? 1u : 0u,
        new_cfg.key_bytes);

    ocelot::zero_decoder_session_state(decoder);
    if (keep_keys == 0u) {
        decoder->local_set.hash_salt = decoder->prf_ctx.sip_item_k0;
        decoder->local_set.clear();
        return OCELOT_OK;
    }

    decoder->local_set.reindex_retained(decoder->prf_ctx.sip_item_k0);
    if (decoder->local_set.num_keys > 0u) {
        /* Local set B subtracts (-1) from diff_cells/diff_vtc, while local_commit accumulates +B */
        ocelot::ocelot_accum_keys_into_sketch(
            &decoder->prf_ctx,
            decoder->kt,
            decoder->spec,
            decoder->cfg.flags,
            decoder->sched_id,
            decoder->cfg.max_cells,
            decoder->local_set.key_store,
            decoder->local_set.num_keys,
            -1,
            decoder->diff_cells,
            decoder->diff_vtc_lo,
            decoder->diff_vtc_hi,
            decoder->diff_s3,
            decoder->diff_pinsketch_odd,
            nullptr,
            0u,
            decoder->cursor_scratch);
        if (decoder->cfg.commitment_bytes == 32u) {
            ocelot::ocelot_commitment_accum_batch(
                decoder->local_set.key_store,
                decoder->local_set.num_keys,
                decoder->cfg.key_bytes,
                +1,
                decoder->local_commit);
        }
    }
    return OCELOT_OK;
}

ocelot_status_t ocelot_decoder_ingest_local_batch(
    ocelot_decoder_t *decoder,
    const void *keys,
    size_t key_count) {
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (decoder->peel_started || decoder->reconciled) return OCELOT_BAD_STATE;
    if (key_count == 0u) return OCELOT_OK;
    if (!keys) return OCELOT_INVALID_INPUT;
    const uint32_t kb = decoder->cfg.key_bytes;
    if (decoder->cfg.max_keys > 0u) {
        if (key_count > decoder->cfg.max_keys - decoder->local_set.num_keys) {
            return OCELOT_CAPACITY;
        }
        const uint8_t* ptr = static_cast<const uint8_t*>(keys);
        const uint32_t prev_num = decoder->local_set.num_keys;
        for (size_t i = 0; i < key_count; ++i) {
            const ocelot_status_t ins = decoder->local_set.insert(ptr + i * kb);
            if (ins != OCELOT_OK) {
                decoder->local_set.num_keys = prev_num;
                decoder->local_set.reindex_retained(decoder->local_set.hash_salt);
                return ins;
            }
        }
    }

    ocelot::ocelot_accum_keys_into_sketch(
        &decoder->prf_ctx,
        decoder->kt,
        decoder->spec,
        decoder->cfg.flags,
        decoder->sched_id,
        decoder->cfg.max_cells,
        keys,
        key_count,
        -1,
        decoder->diff_cells,
        decoder->diff_vtc_lo,
        decoder->diff_vtc_hi,
        decoder->diff_s3,
        decoder->diff_pinsketch_odd,
        nullptr,
        0u,
        decoder->cursor_scratch);

    if (decoder->cfg.commitment_bytes == 32u) {
        ocelot::ocelot_commitment_accum_batch(keys, key_count, kb, +1, decoder->local_commit);
    }

    /* If remote frames arrived prior to local ingestion, refresh peel queue for received cells */
    if (decoder->rx_cell_count > 0u) {
        for (uint32_t c = 0; c < decoder->max_rx_cell_plus1; ++c) {
            ocelot::enqueue_cell_if_candidate(decoder, c);
        }
    }
    return OCELOT_OK;
}

ocelot_status_t ocelot_decoder_ingest_remote_frame(
    ocelot_decoder_t *decoder,
    const void *frame,
    size_t frame_bytes) {
    if (!decoder || !frame) return OCELOT_INVALID_INPUT;
    if (decoder->reconciled) return OCELOT_BAD_STATE;

    ocelot_wire_header_t hdr{};
    size_t hdr_bytes = 0u;
    const ocelot_status_t hst = ocelot_wire_header_decode(frame, frame_bytes, &hdr, &hdr_bytes);
    if (hst != OCELOT_OK) return hst;

    if (hdr.profile != static_cast<uint8_t>(decoder->cfg.profile) ||
        hdr.flags != static_cast<uint8_t>(decoder->cfg.flags & OCELOT_WIRE_FLAGS_VALID_MASK)) {
        return OCELOT_SESSION_MISMATCH;
    }
    if (hdr.cell_start == 0u) {
        if (memcmp(hdr.session_id, decoder->cfg.session_id, 16) != 0) {
            return OCELOT_SESSION_MISMATCH;
        }
    } else {
        if (memcmp(hdr.session_id, decoder->cfg.session_id, 4) != 0) {
            return OCELOT_SESSION_MISMATCH;
        }
    }

    size_t expected_bytes = 0u;
    const ocelot_status_t bst = ocelot_frame_bytes_bound(
        static_cast<ocelot_profile_t>(hdr.profile),
        hdr.flags,
        hdr.cell_start,
        hdr.cell_count,
        &expected_bytes);
    if (bst != OCELOT_OK) return bst;
    if (frame_bytes < expected_bytes) return OCELOT_INCOMPLETE;
    if (frame_bytes != expected_bytes) return OCELOT_CORRUPT;

    if (hdr.cell_start >= decoder->cfg.max_cells ||
        hdr.cell_count > decoder->cfg.max_cells - hdr.cell_start) {
        return OCELOT_CAPACITY;
    }

    /* Reject duplicate or overlapping cell spans with 0 state mutation */
    if (hdr.cell_start == 0u && decoder->anchor_received) {
        return OCELOT_OUT_OF_ORDER;
    }
    for (uint32_t c = hdr.cell_start; c < hdr.cell_start + hdr.cell_count; ++c) {
        if (ocelot::bitmap_get(decoder->rx_bitmap, c)) {
            return OCELOT_OUT_OF_ORDER;
        }
    }

    const uint8_t* in = static_cast<const uint8_t*>(frame);
    size_t pos = hdr_bytes;
    if (hdr.cell_start == 0u) {
        const uint64_t rv_lo = ocelot::core_load_le64(hdr.vtc_sum128 + 0);
        const uint64_t rv_hi = ocelot::core_load_le64(hdr.vtc_sum128 + 8);
        ocelot::core_vtc128_accum(decoder->diff_vtc_lo, decoder->diff_vtc_hi, rv_lo, rv_hi, +1);

        if ((hdr.flags & OCELOT_FLAG_PINSKETCH_D32) != 0u) {
            for (uint32_t j = 0; j < 32u; ++j) {
                decoder->diff_pinsketch_odd[j] ^= ocelot::core_load_le64(in + pos + j * 8u);
            }
            pos += OCELOT_PINSKETCH_BYTES;
        }

        const uint32_t s3_bytes = ocelot::get_s3_trailer_bytes(decoder->spec, hdr.flags);
        const uint32_t s3_words = s3_bytes / 8u;
        for (uint32_t w = 0; w < s3_words; ++w) {
            decoder->diff_s3[w] ^= ocelot::core_load_le64(in + pos + w * 8u);
        }
        pos += s3_bytes;
        decoder->anchor_received = true;
    }

    uint8_t* dst_cells = decoder->diff_cells +
                         static_cast<size_t>(hdr.cell_start) * decoder->spec.ram_cell_stride;
    ocelot::ocelot_unpack_and_accum_wire_cells(decoder->spec, in + pos, hdr.cell_count, dst_cells);

    const uint32_t end_cell = hdr.cell_start + hdr.cell_count;
    if (end_cell > decoder->max_rx_cell_plus1) {
        decoder->max_rx_cell_plus1 = end_cell;
    }
    decoder->rx_cell_count += hdr.cell_count;

    for (uint32_t c = hdr.cell_start; c < end_cell; ++c) {
        ocelot::bitmap_set(decoder->rx_bitmap, c);
        ocelot::enqueue_cell_if_candidate(decoder, c);
    }
    return OCELOT_OK;
}

ocelot_status_t ocelot_decoder_try_packet0(ocelot_decoder_t *decoder) {
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (decoder->reconciled) return OCELOT_OK;
    if (decoder->capacity_exceeded) return OCELOT_CAPACITY;
    if (!decoder->anchor_received) return OCELOT_NEED_MORE;

    decoder->peel_started = true;

    /* Fast path 1: d == 0 (or residual == 0) identical sets check */
    {
        const ocelot_status_t vst = ocelot::try_vtc_and_commit(decoder);
        if (vst == OCELOT_OK || vst == OCELOT_CORRUPT) return vst;
    }

    /* Fast path 2: Capacity-32 Packet-0 / residual PinSketch BCH algebraic solve (non-destructive if residual > 32!) */
    if ((decoder->cfg.flags & OCELOT_FLAG_PINSKETCH_D32) != 0u) {
        uint64_t roots[32];
        uint32_t n_roots = 0u;
        if (ocelot::ocelot_pinsketch_solve_d32(
                decoder->kt, decoder->diff_pinsketch_odd, roots, n_roots)) {
            if (decoder->cfg.max_keys == 0u) {
                const ocelot_status_t sst = ocelot::try_pinsketch_stateless_orient(decoder, roots, n_roots);
                if (sst == OCELOT_CAPACITY) decoder->capacity_exceeded = true;
                if (sst == OCELOT_OK || sst == OCELOT_CORRUPT || sst == OCELOT_CAPACITY) return sst;
                return OCELOT_NEED_MORE;
            }
            uint8_t cand_keys[33 * 32];
            int32_t cand_signs[33];
            uint32_t n_cand = 0u;
            bool roots_valid = true;

            uint64_t rem_vtc_lo = decoder->diff_vtc_lo;
            uint64_t rem_vtc_hi = decoder->diff_vtc_hi;

            for (uint32_t i = 0; i < n_roots; ++i) {
                uint8_t rk[32];
                if (!ocelot::reconstruct_raw_key(decoder, roots[i], nullptr, rk) ||
                    decoder->peeled_set.contains(rk)) {
                    roots_valid = false;
                    break;
                }
                const int32_t sgn = decoder->local_set.contains(rk) ? -1 : +1;
                uint64_t vlo = 0ULL, vhi = 0ULL;
                decoder->kt->prf_eval_batch(
                    &decoder->prf_ctx, rk, 1u, nullptr, nullptr, nullptr, nullptr, &vlo, &vhi, +1);
                ocelot::core_vtc128_accum(rem_vtc_lo, rem_vtc_hi, vlo, vhi, -sgn);

                memcpy(cand_keys + static_cast<size_t>(n_cand) * decoder->cfg.key_bytes,
                       rk, decoder->cfg.key_bytes);
                cand_signs[n_cand++] = sgn;
            }

            /* Check whether key == 0 (invisible to positive power sums!) is also in residual A \triangle B */
            uint8_t zkey[32];
            memset(zkey, 0, sizeof(zkey));
            if (roots_valid && (rem_vtc_lo != 0ULL || rem_vtc_hi != 0ULL) &&
                n_roots <= 32u && !decoder->peeled_set.contains(zkey)) {
                const int32_t zsgn = decoder->local_set.contains(zkey) ? -1 : +1;
                uint64_t zv_lo = 0ULL, zv_hi = 0ULL;
                decoder->kt->prf_eval_batch(
                    &decoder->prf_ctx, zkey, 1u, nullptr, nullptr, nullptr, nullptr, &zv_lo, &zv_hi, +1);
                uint64_t test_lo = rem_vtc_lo, test_hi = rem_vtc_hi;
                ocelot::core_vtc128_accum(test_lo, test_hi, zv_lo, zv_hi, -zsgn);
                if (test_lo == 0ULL && test_hi == 0ULL) {
                    rem_vtc_lo = 0ULL;
                    rem_vtc_hi = 0ULL;
                    memcpy(cand_keys + static_cast<size_t>(n_cand) * decoder->cfg.key_bytes,
                           zkey, decoder->cfg.key_bytes);
                    cand_signs[n_cand++] = zsgn;
                }
            }

            if (roots_valid && rem_vtc_lo == 0ULL && rem_vtc_hi == 0ULL) {
                if (decoder->peeled_set.num_keys > decoder->cfg.max_diff ||
                    n_cand > decoder->cfg.max_diff - decoder->peeled_set.num_keys) {
                    decoder->capacity_exceeded = true;
                    return OCELOT_CAPACITY;
                }
                for (uint32_t i = 0; i < n_cand; ++i) {
                    const uint8_t* kp = cand_keys + static_cast<size_t>(i) * decoder->cfg.key_bytes;
                    uint64_t plo = 0ULL, phi = 0ULL, wx0 = 0ULL, vlo = 0ULL, vhi = 0ULL;
                    uint32_t t32 = 0u;
                    decoder->kt->prf_eval_batch(
                        &decoder->prf_ctx, kp, 1u, &plo, &phi, &t32, &wx0, &vlo, &vhi, +1);
                    const ocelot_status_t pst = ocelot::apply_peeled_key(
                        decoder, kp, cand_signs[i], plo, phi, t32, wx0, vlo, vhi);
                    if (pst != OCELOT_OK) {
                        if (pst == OCELOT_CAPACITY) decoder->capacity_exceeded = true;
                        return pst;
                    }
                }
                return ocelot::try_vtc_and_commit(decoder);
            }
        }
    }

    /* Fast path 3: Try peeling Packet-0 coded cells (and S_3 escape if enabled) */
    const ocelot_status_t pst = ocelot_decoder_step_peel(decoder, UINT32_MAX);
    if (pst == OCELOT_OK || pst == OCELOT_CORRUPT || pst == OCELOT_CAPACITY) return pst;
    return OCELOT_NEED_MORE;
}

ocelot_status_t ocelot_decoder_try_s3_escape(ocelot_decoder_t *decoder) {
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (decoder->reconciled) return OCELOT_OK;
    if (decoder->capacity_exceeded) return OCELOT_CAPACITY;
    if (!decoder->anchor_received || !ocelot::bitmap_get(decoder->rx_bitmap, 0u)) {
        return OCELOT_NEED_MORE;
    }

    decoder->peel_started = true;

    {
        const ocelot_status_t vst = ocelot::try_vtc_and_commit(decoder);
        if (vst == OCELOT_OK || vst == OCELOT_CORRUPT) return vst;
    }

    if (decoder->spec.is_pair3 || (decoder->cfg.flags & OCELOT_FLAG_S3_ESCAPE) == 0u) {
        return OCELOT_NEED_MORE;
    }

    /* Check cell[0] (universal hit for all items!) for 1 or 2 remaining items */
    const uint8_t* cell0 = decoder->diff_cells;
    const int32_t cnt0 = ocelot::cell_effective_count(decoder->spec, cell0);
    if (cnt0 == 1 || cnt0 == -1) {
        const ocelot_status_t st1 = ocelot::try_peel_one_cell(decoder, 0u);
        if (st1 != OCELOT_OK) return st1;
        return ocelot::try_vtc_and_commit(decoder);
    }

    if (cnt0 != 2 && cnt0 != -2 && cnt0 != 0) return OCELOT_NEED_MORE;
    const uint64_t s1 = ocelot::cell_word(cell0, 0u);
    if (s1 == 0ULL) return OCELOT_NEED_MORE;
    const uint64_t s3 = decoder->diff_s3[0];

    uint64_t wx0_a = 0ULL, wx0_b = 0ULL, s1_inv = 0ULL;
    if (!ocelot::gf64_solve_pair3_lane0(decoder->kt, s1, s3, wx0_a, wx0_b, s1_inv)) {
        return OCELOT_NEED_MORE;
    }

    uint64_t upper_a[3] = {0ULL, 0ULL, 0ULL};
    uint64_t upper_b[3] = {0ULL, 0ULL, 0ULL};
    if (decoder->spec.upper_limbs > 0u) {
        uint64_t delta[3];
        for (uint32_t l = 0; l < decoder->spec.upper_limbs; ++l) {
            delta[l] = ocelot::cell_word(cell0, 1u + l);
        }
        ocelot::gf64_recover_upper_limbs(
            s1_inv, wx0_a, wx0_b, delta, &decoder->diff_s3[1], decoder->spec.upper_limbs, upper_a, upper_b);
    }

    uint8_t raw_pair[64];
    uint8_t* raw_a = raw_pair;
    uint8_t* raw_b = raw_pair + decoder->cfg.key_bytes;
    if (!ocelot::reconstruct_raw_key(decoder, wx0_a, upper_a, raw_a)) return OCELOT_NEED_MORE;
    if (!ocelot::reconstruct_raw_key(decoder, wx0_b, upper_b, raw_b)) return OCELOT_NEED_MORE;
    if (memcmp(raw_a, raw_b, decoder->cfg.key_bytes) == 0) return OCELOT_NEED_MORE;
    if (decoder->peeled_set.contains(raw_a) || decoder->peeled_set.contains(raw_b)) {
        return OCELOT_NEED_MORE;
    }

    uint64_t prng_lo[2], prng_hi[2], wx0_chk[2];
    uint32_t tag32[2];
    decoder->kt->prf_eval_batch(
        &decoder->prf_ctx, raw_pair, 2u, prng_lo, prng_hi, tag32, wx0_chk, nullptr, nullptr, 0);
    if (wx0_chk[0] != wx0_a || wx0_chk[1] != wx0_b) return OCELOT_NEED_MORE;

    uint64_t va_lo = 0ULL, va_hi = 0ULL, vb_lo = 0ULL, vb_hi = 0ULL;
    decoder->kt->prf_eval_batch(&decoder->prf_ctx, raw_a, 1u, nullptr, nullptr, nullptr, nullptr, &va_lo, &va_hi, +1);
    decoder->kt->prf_eval_batch(&decoder->prf_ctx, raw_b, 1u, nullptr, nullptr, nullptr, nullptr, &vb_lo, &vb_hi, +1);

    const uint32_t ctag0 = ocelot::cell_tag32(decoder->spec, cell0);
    int32_t sign_a = 0, sign_b = 0;
    bool found_orient = false;
    static const int32_t kCandSigns[4][2] = {{1, 1}, {-1, -1}, {1, -1}, {-1, 1}};
    for (int ci = 0; ci < 4; ++ci) {
        const int32_t sa = kCandSigns[ci][0];
        const int32_t sb_s = kCandSigns[ci][1];
        if (sa + sb_s != cnt0) continue;
        if (decoder->cfg.max_keys > 0u) {
            if (sa != (decoder->local_set.contains(raw_a) ? -1 : +1)) continue;
            if (sb_s != (decoder->local_set.contains(raw_b) ? -1 : +1)) continue;
        }
        const uint32_t stag_a = (sa > 0) ? tag32[0] : (0u - tag32[0]);
        const uint32_t stag_b = (sb_s > 0) ? tag32[1] : (0u - tag32[1]);
        if ((((stag_a + stag_b) ^ ctag0) & decoder->spec.tag_mask) != 0u) continue;

        uint64_t test_lo = decoder->diff_vtc_lo;
        uint64_t test_hi = decoder->diff_vtc_hi;
        ocelot::core_vtc128_accum(test_lo, test_hi, va_lo, va_hi, -sa);
        ocelot::core_vtc128_accum(test_lo, test_hi, vb_lo, vb_hi, -sb_s);
        if (test_lo == 0ULL && test_hi == 0ULL) {
            sign_a = sa;
            sign_b = sb_s;
            found_orient = true;
            break;
        }
    }
    if (!found_orient) return OCELOT_NEED_MORE;

    if (decoder->cfg.max_diff < 2u || decoder->peeled_set.num_keys > decoder->cfg.max_diff - 2u) {
        return OCELOT_CAPACITY;
    }

    const ocelot_status_t st_a = ocelot::apply_peeled_key(
        decoder, raw_a, sign_a, prng_lo[0], prng_hi[0], tag32[0], wx0_a, va_lo, va_hi);
    if (st_a != OCELOT_OK) return st_a;
    const ocelot_status_t st_b = ocelot::apply_peeled_key(
        decoder, raw_b, sign_b, prng_lo[1], prng_hi[1], tag32[1], wx0_b, vb_lo, vb_hi);
    if (st_b != OCELOT_OK) return st_b;

    return ocelot::try_vtc_and_commit(decoder);
}

ocelot_status_t ocelot_decoder_step_peel(ocelot_decoder_t *decoder, uint32_t pop_budget) {
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (decoder->reconciled) return OCELOT_OK;
    if (decoder->capacity_exceeded) return OCELOT_CAPACITY;
    decoder->peel_started = true;

    uint32_t pops = 0u;
    while (pops < pop_budget) {
        if (decoder->q_head != decoder->q_tail) {
            /* Priority 0: O(1) degree-1 singletons (0 GF(2^64) inversions!) */
            const uint32_t c = decoder->peel_queue[decoder->q_head];
            decoder->q_head = (decoder->q_head + 1u) & (decoder->q_cap - 1u);
            ocelot::bitmap_clear(decoder->in_queue_bitmap, c);
            ++pops;
            const ocelot_status_t pst = ocelot::try_peel_one_cell(decoder, c);
            if (pst != OCELOT_OK) {
                if (pst == OCELOT_CAPACITY) decoder->capacity_exceeded = true;
                return pst;
            }
        } else if (decoder->pq_head != decoder->pq_tail) {
            /* Priority 1: Batch up to 16 degree-2 PAIR3 candidates through 1 Montgomery inversion! */
            uint32_t batch_c[16];
            uint32_t nb = 0u;
            const uint32_t max_b = ((pop_budget - pops) < 16u) ? (pop_budget - pops) : 16u;
            while (decoder->pq_head != decoder->pq_tail && nb < max_b) {
                const uint32_t c = decoder->pair_queue[decoder->pq_head];
                decoder->pq_head = (decoder->pq_head + 1u) & (decoder->q_cap - 1u);
                ocelot::bitmap_clear(decoder->in_pair_bitmap, c);
                batch_c[nb++] = c;
            }
            pops += nb;
            const ocelot_status_t pst = ocelot::try_peel_pair3_batch(decoder, batch_c, nb);
            if (pst != OCELOT_OK) {
                if (pst == OCELOT_CAPACITY) decoder->capacity_exceeded = true;
                return pst;
            }
        } else {
            break;
        }
    }

    if (decoder->q_head != decoder->q_tail || decoder->pq_head != decoder->pq_tail) {
        return OCELOT_MORE_WORK;
    }

    /* Queue drained: check VTC, and if singleton + S_3 escape is enabled, auto-attempt 2-key closure */
    const ocelot_status_t vst = ocelot::try_vtc_and_commit(decoder);
    if (vst == OCELOT_OK || vst == OCELOT_CORRUPT) return vst;

    if (!decoder->spec.is_pair3 && (decoder->cfg.flags & OCELOT_FLAG_S3_ESCAPE) != 0u &&
        decoder->anchor_received) {
        const ocelot_status_t s3_st = ocelot_decoder_try_s3_escape(decoder);
        if (s3_st == OCELOT_CAPACITY) decoder->capacity_exceeded = true;
        if (s3_st == OCELOT_OK || s3_st == OCELOT_CORRUPT || s3_st == OCELOT_CAPACITY) {
            return s3_st;
        }
    }

    return OCELOT_NEED_MORE;
}

ocelot_status_t ocelot_decoder_diff_counts(
    const ocelot_decoder_t *decoder,
    size_t *only_remote_count_out,
    size_t *only_local_count_out) {
    if (!decoder || !only_remote_count_out || !only_local_count_out) {
        return OCELOT_INVALID_INPUT;
    }
    if (!decoder->reconciled) return OCELOT_BAD_STATE;
    *only_remote_count_out = decoder->final_remote_count;
    *only_local_count_out = decoder->final_local_count;
    return OCELOT_OK;
}

ocelot_status_t ocelot_decoder_extract_diff(
    const ocelot_decoder_t *decoder,
    void *only_remote,
    size_t remote_capacity,
    void *only_local,
    size_t local_capacity) {
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (!decoder->reconciled) return OCELOT_BAD_STATE;

    if (remote_capacity < decoder->final_remote_count ||
        local_capacity < decoder->final_local_count) {
        return OCELOT_BUFFER_TOO_SMALL;
    }
    if ((decoder->final_remote_count > 0u && !only_remote) ||
        (decoder->final_local_count > 0u && !only_local)) {
        return OCELOT_INVALID_INPUT;
    }

    const uint32_t kb = decoder->cfg.key_bytes;
    if (decoder->final_remote_count > 0u) {
        memcpy(only_remote,
               decoder->final_only_remote,
               static_cast<size_t>(decoder->final_remote_count) * kb);
    }
    if (decoder->final_local_count > 0u) {
        memcpy(only_local,
               decoder->final_only_local,
               static_cast<size_t>(decoder->final_local_count) * kb);
    }
    return OCELOT_OK;
}

} // extern "C"
