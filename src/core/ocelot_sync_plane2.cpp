/*
 * Ocelot Wave 2 (`OCSY` 1.0) Plane 2: 128-Group Partitioning, Disjoint-Leaf Haar & Dense Completion
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Baseline C++20 ONLY: zero SIMD intrinsics, zero floats, `.su <= 4,096 B`.
 */

#include "../internal/ocelot_sync_internal.hpp"

#include "../internal/ocelot_swiftpm_baseline.hpp"
OCELOT_SWIFTPM_BASELINE_BEGIN


namespace ocelot {

namespace {

OCELOT_NOINLINE static void invoke_sync_locator_batch(
    const OcelotKernelTable* kt,
    const OcelotSyncPrpCtx* prp,
    const uint64_t* locators,
    uint32_t count,
    uint64_t* coords,
    uint8_t* coeff11) noexcept {
    kt->sync_locator_batch(prp, locators, count, coords, coeff11);
}


static inline uint64_t& p2_slab_word(uint64_t* mat, uint32_t pitch_rows, uint32_t row, uint32_t word_idx) noexcept {
    return mat[((static_cast<size_t>(word_idx >> 3u) * pitch_rows + row) << 3u) + (word_idx & 7u)];
}

static inline OcelotSyncRhs256 p2_load_row_payload(const SyncDecoder& dec, uint32_t r_1idx) noexcept {
    OcelotSyncRhs256 out{};
    memset(&out, 0, sizeof(out));
    const uint32_t pv = dec.sketch.plan.P;
    const uint32_t ps = dec.sketch.plan.ps;
    memcpy(out.b, dec.sketch.row_table + static_cast<size_t>(r_1idx - 1u) * ps, pv);
    return out;
}

static inline void p2_load_binary_sign_meta(
    const SyncDecoder& dec, uint32_t b_id, uint8_t& rx_a_hi, uint8_t& local_b4) noexcept
{
    const uint32_t pv = dec.sketch.plan.P;
    const uint32_t ps = dec.sketch.plan.ps;
    const uint8_t meta = dec.sketch.row_table[static_cast<size_t>(10u + b_id) * ps + pv];
    local_b4 = static_cast<uint8_t>(meta & 3u);
    rx_a_hi  = static_cast<uint8_t>((meta >> 2u) & 1u);
}

static inline void p2_rhs_xor(OcelotSyncRhs256& dst, const OcelotSyncRhs256& src) noexcept {
    for (unsigned q = 0u; q < 4u; ++q) {
        sync_core_store_le64(dst.b + q * 8u,
            sync_core_load_le64(dst.b + q * 8u) ^ sync_core_load_le64(src.b + q * 8u));
    }
}

static inline uint8_t p2_gf256_mul(uint8_t a, uint8_t b) noexcept {
    return static_cast<uint8_t>(
        g_sync_tbl.gf256_mul_lo[a][b & 15u] ^
        g_sync_tbl.gf256_mul_hi[a][b >> 4u]);
}

} // namespace

bool sync_p2_prepare_groups(SyncDecoder& dec, bool allow_underdetermined) noexcept {
    SyncPlane2State& p2 = dec.p2;
    const uint32_t d    = dec.cached_loc_count;
    const uint32_t r_rx = dec.parse_p2_r;
    const uint32_t h_rx = (r_rx < kSyncP2DenseRows) ? r_rx : kSyncP2DenseRows;
    const uint32_t b_rx = (r_rx > kSyncP2DenseRows) ? (r_rx - kSyncP2DenseRows) : 0u;

    p2.d_items       = d;
    p2.h_rows_rx     = h_rx;
    p2.b_rows_rx     = b_rx;
    p2.g_rows_active = 0u;
    p2.c_total       = 0u;
    p2.core_rank     = 0u;
    p2.core_nullity  = 0u;
    p2.synth_grp127  = 0u;
    p2.ng_hi_used_atomic = 0u;
    dec.prepare_stage2a_err = kSyncS2aOk;
    for (uint32_t w = 0u; w < OCELOT_SYNC_MAX_THREADS; ++w) {
        dec.worker_stage2a_err[w] = kSyncS2aOk;
    }

    if (d == 0u) return true;

    uint64_t* const tmp_h    = p2.item_ng2;
    uint64_t* const tmp_locs = p2.item_ng2 + dec.sketch.plan.D;
    invoke_sync_locator_batch(dec.sketch.kt, &dec.sketch.prp, dec.locators, d, tmp_h, nullptr);

    uint32_t g_cnt[kSyncP2Groups] = {0};
    for (uint32_t i = 0u; i < d; ++i) {
        ++g_cnt[tmp_h[i] & kSyncP2GroupMask];
    }

    p2.grp_off[0] = 0u;
    for (uint32_t g = 0u; g < kSyncP2Groups; ++g) {
        if (g_cnt[g] > 1024u) {
            dec.prepare_stage2a_err = kSyncS2aHardCap;
            return false;
        }
        p2.grp_off[g + 1u] = p2.grp_off[g] + g_cnt[g];
        p2.grp_hi_off[g]   = -1;
        p2.grp_nullity[g]  = 0u;
    }

    memcpy(tmp_locs, dec.locators, static_cast<size_t>(d) * sizeof(uint64_t));
    uint16_t* const slots_lo16 = p2.slots_lo16;
    uint32_t cur_pos[kSyncP2Groups];
    memcpy(cur_pos, p2.grp_off, sizeof(cur_pos));
    for (uint32_t i = 0u; i < d; ++i) {
        const uint64_t h   = tmp_h[i];
        const uint32_t g   = static_cast<uint32_t>(h & kSyncP2GroupMask);
        const uint32_t s30 = static_cast<uint32_t>((h >> 7u) & 0x3FFFFFFFu);
        const uint32_t dst = cur_pos[g]++;
        dec.locators[dst]  = (tmp_locs[i] & kSyncGf48Mask) | (static_cast<uint64_t>(s30 >> 16u) << 48u);
        slots_lo16[dst]    = static_cast<uint16_t>(s30 & 0xFFFFu);
    }

    /*
     * Plane-2 Row Schedule & Group-127 Root Synthesis Transition (b_rx = 2174 -> 2175):
     *
     *   parse_p2_r: [0 .. 11]                [12 .. 2059]             [2060 .. 2185]        [2186 (b_rx = 2175)]
     *               0..11 dense GF(256) rows b_rx = 1..2048           b_rx = 2049..2174     b_rx = 2175 (127th local root)
     *               (0x11B completion h_rx)  Global Haar rows (gb)    Local roots g=0..125  Local root g=126 arrives!
     *                                                                                               |
     *               +-------------------------------------------------------------------------------+
     *               v
     *     Algebraic Conservation Identity:
     *       (Global Tree-1 Root [b=1]) == XOR_{g=0..127} (Group-g Local Root)
     *       ==> Group-127's local root is synthesized for free:
     *             grp127_root_rhs = row(b=1) ^ XOR_{g=0..126} row(b=2049+g)
     *       ==> `synth_grp127` flips 0 -> 1 (`loc_rcnt[127]` gains +1 local row), while
     *           `g_rows_active` DECREMENTS BY 1 (`total_gb` -> `total_gb - 1`, i.e., 2048 -> 2047)
     *           to drop redundant global row b=1 from Stage-2B!
     *
     *     Total independent binary budget `g_rows_active + sum_g loc_rcnt[g]` remains strictly
     *     monotonic (2174 -> 2175). MAINTAINER WARNING: NEVER compute an unguarded unsigned
     *     `uint32_t` delta `new_g_rows_active - old_g_rows_active` across `b_rx = 2174 -> 2175`
     *     (2047u - 2048u underflows `uint32_t` to `UINT32_MAX`)!
     */
    p2.synth_grp127 = (b_rx >= 2175u) ? 1u : 0u;
    uint32_t loc_rcnt[kSyncP2Groups] = {0};
    if (p2.synth_grp127 != 0u) {
        loc_rcnt[127u] = 1u;
    }

    const uint32_t total_gb = sync_p2_global_budget(b_rx);
    const uint32_t total_lb = b_rx - total_gb;
    if (total_lb > 0u) {
        const uint32_t root_l = (total_lb < 127u) ? total_lb : 127u;
        for (uint32_t g = 0u; g < root_l; ++g) {
            ++loc_rcnt[g];
        }
        if (total_lb > 127u) {
            const uint32_t rem  = total_lb - 127u;
            const uint32_t full = rem >> 7u;
            const uint32_t tail = rem & 127u;
            for (uint32_t g = 0u; g < kSyncP2Groups; ++g) {
                loc_rcnt[g] += full + ((g < tail) ? 1u : 0u);
            }
        }
    }
    p2.g_rows_active = (p2.synth_grp127 != 0u && total_gb >= 1u) ? (total_gb - 1u) : total_gb;

    p2.rank_deficit    = 0u;
    p2.grp_loc_roff[0] = 0u;
    uint32_t c_lb = 0u;
    uint32_t null_def_lb = 0u;
    uint32_t grp127_null_excess = 0u;
    uint32_t min_nullity_r = 0u;
    for (uint32_t g = 0u; g < kSyncP2Groups; ++g) {
        if (loc_rcnt[g] > 768u) {
            dec.prepare_stage2a_err = kSyncS2aHardCap;
            for (uint32_t i = 0u; i < d; ++i) dec.locators[i] &= kSyncGf48Mask;
            return false;
        }
        p2.grp_loc_roff[g + 1u] = p2.grp_loc_roff[g] + loc_rcnt[g];
        const uint32_t n_g = p2.grp_off[g + 1u] - p2.grp_off[g];
        if (n_g > loc_rcnt[g]) {
            const uint32_t lb_g = n_g - loc_rcnt[g];
            if (lb_g > 256u) {
                const uint32_t err = (loc_rcnt[g] >= 768u) ? kSyncS2aHardCap : kSyncS2aNullityCap;
                if (err > dec.prepare_stage2a_err) dec.prepare_stage2a_err = err;
                null_def_lb += (lb_g - 256u);
                if (g == 127u) grp127_null_excess = lb_g - 256u;
                p2.grp_nullity[g] = lb_g;
                const uint32_t r_g = sync_p2_min_r_for_group_rows(g, n_g - 256u);
                if (r_g > min_nullity_r) min_nullity_r = r_g;
            }
            c_lb += lb_g;
        }
    }
    /* P1-4: crossing binary row 2174 -> 2175 synthesizes group-127 root (+1 free local row) */
    if (p2.synth_grp127 == 0u && grp127_null_excess > 0u && null_def_lb > 1u) {
        --null_def_lb;
    }
    if (min_nullity_r > r_rx && (min_nullity_r - r_rx) > null_def_lb) {
        null_def_lb = min_nullity_r - r_rx;
    }
    if (dec.prepare_stage2a_err == kSyncS2aHardCap) {
        for (uint32_t i = 0u; i < d; ++i) dec.locators[i] &= kSyncGf48Mask;
        return false;
    }

    const uint32_t tot_def_lb = (c_lb > p2.g_rows_active + h_rx) ? (c_lb - (p2.g_rows_active + h_rx)) : 0u;
    p2.rank_deficit = (tot_def_lb > null_def_lb) ? tot_def_lb : null_def_lb;
    p2.underdetermined_lb = (tot_def_lb > 0u) ? 1u : 0u;
    if (p2.underdetermined_lb != 0u && !allow_underdetermined) {
        for (uint32_t i = 0u; i < d; ++i) dec.locators[i] &= kSyncGf48Mask;
        return false;
    }

    if (p2.synth_grp127 != 0u) {
        const uint32_t pv     = dec.sketch.plan.P;
        const uint32_t s_mode = dec.sketch.plan.s;
        OcelotSyncRhs256 acc  = p2_load_row_payload(dec, kSyncP2DenseRows + 1u);
        if (s_mode != 0u) {
            uint8_t a_hi = 0u, b4 = 0u;
            p2_load_binary_sign_meta(dec, 1u, a_hi, b4);
            acc.b[pv] = sync_stateless_rhs_bit(d, a_hi, b4);
        }
        for (uint32_t g = 0u; g < 127u; ++g) {
            const uint32_t b_grp = 2049u + g;
            OcelotSyncRhs256 gr  = p2_load_row_payload(dec, kSyncP2DenseRows + b_grp);
            if (s_mode != 0u) {
                uint8_t a_hi = 0u, b4 = 0u;
                p2_load_binary_sign_meta(dec, b_grp, a_hi, b4);
                const uint32_t n_g = p2.grp_off[g + 1u] - p2.grp_off[g];
                gr.b[pv] = sync_stateless_rhs_bit(n_g, a_hi, b4);
            }
            p2_rhs_xor(acc, gr);
        }
        p2.grp127_root_rhs = acc;
    }

    uint32_t* const loc_b_flat = reinterpret_cast<uint32_t*>(p2.core_mat);
    uint32_t loc_rpos[kSyncP2Groups];
    memcpy(loc_rpos, p2.grp_loc_roff, sizeof(loc_rpos));
    if (p2.synth_grp127 != 0u) {
        loc_b_flat[loc_rpos[127u]++] = (31u << 17u);
    }

    uint32_t g_pos = 0u;
    for (uint32_t g_ord = 1u; g_ord <= total_gb; ++g_ord) {
        if (g_ord == 1u && p2.synth_grp127 != 0u) continue;
        const uint32_t b = sync_p2_glob_ord_to_b(g_ord);
        uint32_t tree5 = 31u, p10 = 0u;
        if (g_ord > 1u) {
            const uint32_t k = g_ord - 2u;
            tree5 = k % kSyncGlobTrees;
            p10   = (k / kSyncGlobTrees) + 1u;
        }
        p2.s2b_gbids[g_pos++] = (b & 0x1FFFFu) | (tree5 << 17u) | (p10 << 22u);
    }

    uint32_t g_cur = 2048u;
    for (uint32_t l = 1u; l <= total_lb; ++l) {
        const uint32_t b = sync_p2_loc_ord_to_b(l, g_cur);
        uint32_t grp = 0u, tree5 = 31u, p10 = 0u;
        if (l <= 127u) {
            grp = l - 1u;
        } else {
            const uint32_t u    = l - 128u;
            grp                 = u & 127u;
            const uint32_t step = u >> 7u;
            tree5               = step % kSyncLocTrees;
            p10                 = (step / kSyncLocTrees) + 1u;
        }
        loc_b_flat[loc_rpos[grp]++] = (b & 0x1FFFFu) | (tree5 << 17u) | (p10 << 22u);
    }

    return true;
}

OCELOT_NOINLINE bool sync_build_local(
    SyncDecoder& dec,
    uint32_t g_begin,
    uint32_t g_end) noexcept
{
    if (g_begin >= g_end || g_begin >= kSyncP2Groups) return true;
    if (g_end > kSyncP2Groups) g_end = kSyncP2Groups;

    SyncPlane2State& p2          = dec.p2;
    const uint32_t   pv          = dec.sketch.plan.P;
    const uint32_t   s_mode      = dec.sketch.plan.s;
    const uint32_t   ps          = dec.sketch.plan.ps;
    const uint32_t*  loc_b_flat  = reinterpret_cast<const uint32_t*>(p2.core_mat);
    SyncDecWorkerScratch& ws     = *sync_dec_worker(dec, dec.group_worker_id[g_begin]);

    int16_t (* const node_to_row)[2u * kSyncLocLeaves] =
        reinterpret_cast<int16_t (*)[2u * kSyncLocLeaves]>(ws.gray_mat);
    int16_t* const  owner    = reinterpret_cast<int16_t*>(ws.gray_mat + 18432u);
    int16_t* const  leaf_row = reinterpret_cast<int16_t*>(ws.gray_mat + 19456u);
    uint16_t* const sub_cnt  = reinterpret_cast<uint16_t*>(ws.gray_mat + 20480u);
    uint64_t* const item_lw  = reinterpret_cast<uint64_t*>(ws.row_aux64);

    const uint32_t wid = dec.group_worker_id[g_begin];
    auto record_err = [&](uint32_t err) noexcept {
        if (err > dec.worker_stage2a_err[wid]) dec.worker_stage2a_err[wid] = err;
    };

    for (uint32_t g = g_begin; g < g_end; ++g) {
        const uint32_t i_start = p2.grp_off[g];
        const uint32_t n_g     = p2.grp_off[g + 1u] - i_start;
        if (n_g == 0u) {
            p2.grp_nullity[g] = 0u;
            continue;
        }

        const uint32_t m_g = p2.grp_loc_roff[g + 1u] - p2.grp_loc_roff[g];
        const uint32_t w_g = ((n_g + 511u) >> 9u) << 3u;
        if (n_g > 1024u || m_g > 768u || w_g > 16u) {
            record_err(kSyncS2aHardCap);
            continue;
        }

        if (m_g == 0u) {
            p2.grp_nullity[g] = n_g;
            if (n_g > 256u) {
                record_err(kSyncS2aNullityCap);
                continue;
            }
            uint64_t* hi_g = nullptr;
            if (n_g > 128u) {
                const uint32_t hbase = __atomic_fetch_add(&p2.ng_hi_used_atomic, n_g * 2u, __ATOMIC_RELAXED);
                if (hbase + n_g * 2u > (kSyncNgHiPoolBytes / sizeof(uint64_t))) {
                    record_err(kSyncS2aNullityCap);
                    continue;
                }
                p2.grp_hi_off[g] = static_cast<int32_t>(hbase);
                hi_g = p2.item_ng_hi + hbase;
            }
            if (dec.worker_stage2a_err[wid] != kSyncS2aOk) continue;
            memset(p2.compact_v0 + static_cast<size_t>(i_start) * ps, 0, static_cast<size_t>(n_g) * ps);
            for (uint32_t c = 0u; c < n_g; ++c) {
                uint64_t* const ng2 = p2.item_ng2 + static_cast<size_t>(i_start + c) * 2u;
                ng2[0] = 0ULL; ng2[1] = 0ULL;
                if (hi_g) { hi_g[static_cast<size_t>(c) * 2u] = 0ULL; hi_g[static_cast<size_t>(c) * 2u + 1u] = 0ULL; }
                if (c < 128u) ng2[c >> 6u] = (1ULL << (c & 63u));
                else if (hi_g) hi_g[static_cast<size_t>(c) * 2u + ((c - 128u) >> 6u)] = (1ULL << (c & 63u));
            }
            continue;
        }

        memcpy(ws.row_ids, loc_b_flat + p2.grp_loc_roff[g], static_cast<size_t>(m_g) * sizeof(uint32_t));
        memset(ws.u.s2a.loc_mat, 0, static_cast<size_t>(m_g) * w_g * sizeof(uint64_t));

        int32_t  root_row      = -1;
        uint32_t max_tree_used = 0u;
        uint32_t max_lc        = 2u;
        for (uint32_t r = 0u; r < m_g; ++r) {
            const uint32_t pkd   = ws.row_ids[r];
            const uint32_t b_id  = pkd & 0x1FFFFu;
            const uint32_t tree5 = (pkd >> 17u) & 31u;
            const uint32_t node  = (pkd >> 22u) << 1u;

            if (b_id == 0u) {
                ws.u.s2a.loc_rhs[r] = p2.grp127_root_rhs;
                root_row = static_cast<int32_t>(r);
            } else {
                ws.u.s2a.loc_rhs[r] = p2_load_row_payload(dec, kSyncP2DenseRows + b_id);
                if (tree5 == 31u) {
                    root_row = static_cast<int32_t>(r);
                    if (s_mode != 0u) {
                        uint8_t a_hi = 0u, b4 = 0u;
                        p2_load_binary_sign_meta(dec, b_id, a_hi, b4);
                        ws.u.s2a.loc_rhs[r].b[pv] = sync_stateless_rhs_bit(n_g, a_hi, b4);
                    }
                } else if (node < 2u * kSyncLocLeaves) {
                    if (tree5 + 1u > max_tree_used) max_tree_used = tree5 + 1u;
                    if (node > max_lc) max_lc = node;
                }
            }
        }

        const uint32_t d_eff       = 31u - static_cast<uint32_t>(__builtin_clz(max_lc));
        const uint32_t eff_leaves  = 1u << d_eff;
        const uint32_t rshift_leaf = kSyncLocDepth - d_eff;

        for (uint32_t lt = 0u; lt < max_tree_used; ++lt) {
            memset(node_to_row[lt], -1, (2u * eff_leaves) * sizeof(int16_t));
        }
        for (uint32_t r = 0u; r < m_g; ++r) {
            const uint32_t pkd   = ws.row_ids[r];
            const uint32_t tree5 = (pkd >> 17u) & 31u;
            const uint32_t node  = (pkd >> 22u) << 1u;
            if (tree5 != 31u && node < 2u * eff_leaves) {
                node_to_row[tree5][node] = static_cast<int16_t>(r);
            }
        }

        if (max_tree_used > 0u) {
            const uint16_t* const slots_lo16 = p2.slots_lo16 + i_start;
            const uint64_t* const locs_g     = dec.locators + i_start;
            const uint32_t max_tbl = (max_tree_used + 5u) / 6u;
            for (uint32_t c = 0u; c < n_g; ++c) {
                const uint32_t s30 = static_cast<uint32_t>(slots_lo16[c]) |
                                     (static_cast<uint32_t>(locs_g[c] >> 48u) << 16u);
                item_lw[0u * 1024u + c] = sync_p2_loc_word(g, 0u, s30 & kSyncP2SlotMask);
                if (max_tbl > 1u) item_lw[1u * 1024u + c] = sync_p2_loc_word(g, 1u, (s30 >> 10u) & kSyncP2SlotMask);
                if (max_tbl > 2u) item_lw[2u * 1024u + c] = sync_p2_loc_word(g, 2u, (s30 >> 20u) & kSyncP2SlotMask);
            }
        }

        if (max_tree_used == 0u) {
            if (root_row >= 0) {
                const uint32_t full_w = n_g >> 6u;
                for (uint32_t w = 0u; w < full_w; ++w) {
                    p2_slab_word(ws.u.s2a.loc_mat, m_g, static_cast<uint32_t>(root_row), w) = ~0ULL;
                }
                if ((n_g & 63u) != 0u) {
                    p2_slab_word(ws.u.s2a.loc_mat, m_g, static_cast<uint32_t>(root_row), full_w) =
                        (1ULL << (n_g & 63u)) - 1ULL;
                }
            }
        } else {
            const uint32_t mk = eff_leaves - 1u;
            for (uint32_t tbl = 0u; tbl < kSyncP2Tables; ++tbl) {
                if (tbl * 6u >= max_tree_used) break;
                const uint64_t* const lw_tbl = item_lw + static_cast<size_t>(tbl) * 1024u;
                for (uint32_t j = 0u; j < 6u; ++j) {
                    const uint32_t lt = tbl * 6u + j;
                    if (lt >= max_tree_used) break;

                    memset(owner, -1, (2u * eff_leaves) * sizeof(int16_t));
                    if (lt == 0u && root_row >= 0) owner[1] = static_cast<int16_t>(root_row);
                    for (uint32_t p = 1u; p < eff_leaves; ++p) {
                        const uint32_t lc = p << 1u;
                        const int16_t  rl = node_to_row[lt][lc];
                        if (rl < 0) continue;
                        owner[lc] = rl;
                        const int16_t rp = owner[p];
                        if (rp >= 0) {
                            if (s_mode == 0u) {
                                p2_rhs_xor(ws.u.s2a.loc_rhs[rp], ws.u.s2a.loc_rhs[rl]);
                            }
                            owner[lc | 1u] = rp;
                            owner[p]       = -1;
                        }
                    }

                    leaf_row[1] = owner[1];
                    for (uint32_t u = 2u; u < 2u * eff_leaves; ++u) {
                        leaf_row[u] = (owner[u] >= 0) ? owner[u] : leaf_row[u >> 1u];
                    }

                    if (s_mode != 0u) {
                        memset(sub_cnt + eff_leaves, 0, eff_leaves * sizeof(uint16_t));
                    }
                    for (uint32_t c = 0u; c < n_g; ++c) {
                        const uint32_t lf    = eff_leaves | ((sync_p2_loc_leaf(lw_tbl[c], j) >> rshift_leaf) & mk);
                        if (s_mode != 0u) ++sub_cnt[lf];
                        const int16_t  r_dst = leaf_row[lf];
                        if (r_dst >= 0) {
                            p2_slab_word(ws.u.s2a.loc_mat, m_g, static_cast<uint32_t>(r_dst), c >> 6u) |=
                                (1ULL << (c & 63u));
                        }
                    }

                    if (s_mode != 0u) {
                        for (uint32_t p = eff_leaves - 1u; p >= 1u; --p) {
                            sub_cnt[p] = static_cast<uint16_t>(sub_cnt[p << 1u] + sub_cnt[(p << 1u) | 1u]);
                            const int16_t rl = node_to_row[lt][p << 1u];
                            if (rl >= 0) {
                                const uint32_t b_id = ws.row_ids[rl] & 0x1FFFFu;
                                uint8_t a_hi = 0u, b4 = 0u;
                                p2_load_binary_sign_meta(dec, b_id, a_hi, b4);
                                ws.u.s2a.loc_rhs[rl].b[pv] = sync_stateless_rhs_bit(sub_cnt[p << 1u], a_hi, b4);
                            }
                        }
                        memset(owner, -1, (2u * eff_leaves) * sizeof(int16_t));
                        if (lt == 0u && root_row >= 0) owner[1] = static_cast<int16_t>(root_row);
                        for (uint32_t p = 1u; p < eff_leaves; ++p) {
                            const uint32_t lc = p << 1u;
                            const int16_t  rl = node_to_row[lt][lc];
                            if (rl < 0) continue;
                            owner[lc] = rl;
                            const int16_t rp = owner[p];
                            if (rp >= 0) {
                                p2_rhs_xor(ws.u.s2a.loc_rhs[rp], ws.u.s2a.loc_rhs[rl]);
                                owner[lc | 1u] = rp;
                                owner[p]       = -1;
                            }
                        }
                    }
                }
            }
        }

        if (!sync_m4ri_factor_and_backsub_local(dec, ws, g, m_g, n_g, w_g)) {
            continue;
        }
    }
    return dec.worker_stage2a_err[wid] == kSyncS2aOk;
}

OCELOT_NOINLINE bool sync_dense_complete(SyncDecoder& dec) noexcept {
    SyncPlane2State& p2   = dec.p2;
    const uint32_t   d    = p2.d_items;
    const uint32_t   h_rx = p2.h_rows_rx;
    const uint32_t   nu   = p2.core_nullity;
    const uint32_t   pv   = dec.sketch.plan.P;
    const uint32_t   s_m  = dec.sketch.plan.s;
    const uint32_t   ps   = dec.sketch.plan.ps;

    p2.inconsistent_rhs = 0u;
    if (d == 0u) return true;
    if (nu > kSyncP2DenseRows) { p2.inconsistent_rhs = 1u; return false; }
    if (nu > h_rx) { p2.rank_deficit = nu - h_rx; return false; }

    SyncDecWorkerScratch& w0 = *dec.worker0;
    OcelotSyncRhs256 (* const bkt_val)[256] = reinterpret_cast<OcelotSyncRhs256 (*)[256]>(w0.u.s2a.loc_mat);
    uint32_t (* const bkt_cnt)[256] = reinterpret_cast<uint32_t (*)[256]>(w0.gray_mat);
    uint16_t (* const bkt_wmk)[256] = reinterpret_cast<uint16_t (*)[256]>(w0.gray_mat + 11264u);
    uint8_t  (* const bkt_sgn)[256] = reinterpret_cast<uint8_t  (*)[256]>(w0.gray_mat + 16896u);
    uint8_t* const coeff_tile       = w0.gray_mat + 20480u;

    if (h_rx == 0u) return (nu == 0u);

    memset(bkt_val, 0, static_cast<size_t>(h_rx) * 256u * sizeof(OcelotSyncRhs256));
    memset(bkt_wmk, 0, static_cast<size_t>(h_rx) * 256u * sizeof(uint16_t));
    if (s_m != 0u) {
        memset(bkt_cnt, 0, static_cast<size_t>(h_rx) * 256u * sizeof(uint32_t));
        memset(bkt_sgn, 0, static_cast<size_t>(h_rx) * 256u * sizeof(uint8_t));
    }

    uint32_t off = 0u;
    while (off < d) {
        const uint32_t blk = (d - off > 1024u) ? 1024u : (d - off);
        invoke_sync_locator_batch(dec.sketch.kt, &dec.sketch.prp, dec.locators + off, blk, nullptr, coeff_tile);
        for (uint32_t i = 0u; i < blk; ++i) {
            const uint32_t idx   = off + i;
            const uint8_t* c11   = coeff_tile + static_cast<size_t>(i) * kSyncP2DenseRows;
            const uint8_t* vptr  = p2.compact_v0 + static_cast<size_t>(idx) * ps;
            const uint16_t wmask = (nu > 0u) ? static_cast<uint16_t>(p2.item_ng2[static_cast<size_t>(idx) * 2u]) : 0u;
            const uint8_t  vsgn  = (s_m != 0u) ? (vptr[pv] & 1u) : 0u;

            for (uint32_t r = 0u; r < h_rx; ++r) {
                const uint8_t cr = c11[r];
                uint8_t* const bdst = bkt_val[r][cr].b;
                sync_fast_xor_bytes(bdst, vptr, pv);
                bkt_wmk[r][cr] ^= wmask;
                if (s_m != 0u) {
                    ++bkt_cnt[r][cr];
                    bkt_sgn[r][cr] ^= vsgn;
                }
            }
        }
        off += blk;
    }

    uint8_t          A[kSyncP2DenseRows][kSyncP2DenseRows] = {{0}};
    OcelotSyncRhs256 B[kSyncP2DenseRows];
    uint32_t         s_nc[88]       = {0};
    uint8_t          s_base_xor[88] = {0};

    for (uint32_t r = 0u; r < h_rx; ++r) {
        B[r] = p2_load_row_payload(dec, r + 1u);
        for (uint32_t cr = 1u; cr < 256u; ++cr) {
            const uint8_t* const bv = bkt_val[r][cr].b;
            for (uint32_t b = 0u; b < pv; ++b) {
                if (bv[b] != 0u) B[r].b[b] ^= p2_gf256_mul(bv[b], static_cast<uint8_t>(cr));
            }
            uint16_t m = bkt_wmk[r][cr];
            while (m != 0u) {
                const uint32_t k = sync_ctz32(m);
                m &= static_cast<uint16_t>(m - 1u);
                if (k < nu) A[r][k] ^= static_cast<uint8_t>(cr);
            }
            if (s_m != 0u && bkt_cnt[r][cr] != 0u) {
                const uint32_t cnt = bkt_cnt[r][cr];
                const uint8_t  sgn = bkt_sgn[r][cr];
                for (uint32_t bit = 0u; bit < 8u; ++bit) {
                    if (((cr >> bit) & 1u) != 0u) {
                        const uint32_t sr = r * 8u + bit;
                        s_nc[sr]       += cnt;
                        s_base_xor[sr] ^= sgn;
                    }
                }
            }
        }
        if (s_m != 0u) {
            /* Pack the 8 binary orientation bits of row r into 1 GF(256) byte B[r].b[pv] (O-21a):
             * since z_k in {0, 1} subset GF(256), A * z == b_sign over GF(256) iff all 8 bitplanes match! */
            uint8_t packed_sign = 0u;
            for (uint32_t bit = 0u; bit < 8u; ++bit) {
                const uint32_t sr = r * 8u + bit;
                const uint8_t local_b4 = static_cast<uint8_t>(dec.sketch.accum.dense_cnt[sr] & 3u);
                const uint8_t rhs_bit  = static_cast<uint8_t>(
                    (sync_stateless_rhs_bit(s_nc[sr], dec.rx_dense_a_hi[sr], local_b4) ^ s_base_xor[sr]) & 1u);
                packed_sign |= static_cast<uint8_t>(rhs_bit << bit);
            }
            B[r].b[pv] = packed_sign;
        }
    }

    uint32_t piv_row = 0u;
    for (uint32_t col = 0u; col < nu && piv_row < h_rx; ++col) {
        uint32_t sel = UINT32_MAX;
        for (uint32_t r = piv_row; r < h_rx; ++r) {
            if (A[r][col] != 0u) { sel = r; break; }
        }
        if (sel == UINT32_MAX) {
            continue;
        }
        if (sel != piv_row) {
            for (uint32_t j = 0u; j < nu; ++j) {
                const uint8_t t = A[piv_row][j]; A[piv_row][j] = A[sel][j]; A[sel][j] = t;
            }
            const OcelotSyncRhs256 tr = B[piv_row]; B[piv_row] = B[sel]; B[sel] = tr;
        }
        const uint8_t inv = g_sync_tbl.gf256_inv[A[piv_row][col]];
        for (uint32_t j = col; j < nu; ++j) A[piv_row][j] = p2_gf256_mul(A[piv_row][j], inv);
        for (uint32_t b = 0u; b < ps; ++b)  B[piv_row].b[b] = p2_gf256_mul(B[piv_row].b[b], inv);

        for (uint32_t r = 0u; r < h_rx; ++r) {
            if (r == piv_row || A[r][col] == 0u) continue;
            const uint8_t f = A[r][col];
            for (uint32_t j = col; j < nu; ++j) A[r][j] ^= p2_gf256_mul(f, A[piv_row][j]);
            for (uint32_t b = 0u; b < ps; ++b)  B[r].b[b] ^= p2_gf256_mul(f, B[piv_row].b[b]);
        }
        ++piv_row;
    }
    if (piv_row < nu) {
        p2.rank_deficit = nu - piv_row;
        return false;
    }

    for (uint32_t r = nu; r < h_rx; ++r) {
        for (uint32_t b = 0u; b < ps; ++b) {
            if (B[r].b[b] != 0u) { p2.inconsistent_rhs = 1u; return false; }
        }
    }
    if (s_m != 0u) {
        for (uint32_t k = 0u; k < nu; ++k) {
            if ((B[k].b[pv] & ~uint8_t{1u}) != 0u) { p2.inconsistent_rhs = 1u; return false; }
        }
    }

    if (nu > 0u) {
        for (uint32_t i = 0u; i < d; ++i) {
            uint16_t m = static_cast<uint16_t>(p2.item_ng2[static_cast<size_t>(i) * 2u]);
            if (m == 0u) continue;
            uint8_t* const vdst = p2.compact_v0 + static_cast<size_t>(i) * ps;
            while (m != 0u) {
                const uint32_t k = sync_ctz32(m);
                m &= static_cast<uint16_t>(m - 1u);
                for (uint32_t b = 0u; b < ps; ++b) {
                    vdst[b] ^= B[k].b[b];
                }
            }
        }
    }
    return true;
}

} // namespace ocelot

OCELOT_SWIFTPM_BASELINE_END
