/*
 * Ocelot Wave 2 (`OCSY` 1.0) Plane 2: 128-Group Row Bijections, Mod-4 Orientation & Q2 State
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef OCELOT_INTERNAL_SYNC_PLANE2_HPP
#define OCELOT_INTERNAL_SYNC_PLANE2_HPP

#include "ocelot_sync_plane1.hpp"

namespace ocelot {

struct SyncP2RowDesc {
    uint32_t group;
    uint32_t tree;  /* UINT32_MAX for root */
    uint32_t node;  /* 1 for root, else 2 * parent >= 2 */
    bool     global;
};

/* Exact frozen binary row descriptor (1 <= b <= B, Blueprint Section 3.3) */
static inline SyncP2RowDesc sync_p2_describe_binary_row(uint32_t b) noexcept {
    const uint32_t g = sync_p2_global_budget(b);
    if (g != sync_p2_global_budget(b - 1u)) {
        if (g == 1u) {
            return {0u, UINT32_MAX, 1u, true};
        }
        const uint32_t k = g - 2u;
        return {0u, k % kSyncGlobTrees, 2u * (1u + (k / kSyncGlobTrees)), true};
    }
    const uint32_t l = b - g;
    if (l <= 127u) {
        return {l - 1u, UINT32_MAX, 1u, false};
    }
    const uint32_t u    = l - 128u;
    const uint32_t step = u >> 7u;
    return {u & 127u, step % kSyncLocTrees, 2u * (1u + (step / kSyncLocTrees)), false};
}

/* O(1) 0-DIVQ global ordinal (1..6133) -> binary row b */
static inline uint32_t sync_p2_glob_ord_to_b(uint32_t g_ord) noexcept {
    if (g_ord <= 2048u) return g_ord;
    const uint64_t km1 = static_cast<uint64_t>(g_ord - 1u);
    return static_cast<uint32_t>(((km1 * km1) >> 10u) + 1ULL);
}

/* O(1) amortized 0-DIVQ local ordinal (1..L_max) -> binary row b */
static inline uint32_t sync_p2_loc_ord_to_b(uint32_t l_ord, uint32_t& g_cursor) noexcept {
    while (g_cursor < kSyncMaxGlobBudget) {
        const uint64_t b_next = ((static_cast<uint64_t>(g_cursor) * g_cursor) >> 10u) + 1ULL;
        if (static_cast<uint64_t>(l_ord + g_cursor) < b_next) break;
        ++g_cursor;
    }
    return l_ord + g_cursor;
}

/* Exact minimum stored Plane-2 wire row `parse_p2_r` (`11 + b`) at which group `g` (`0..127`)
 * receives at least `target_rcnt` local rows (`synth_grp127` at `b=2175` + `1/128` round-robin). */
static inline uint32_t sync_p2_min_r_for_group_rows(uint32_t g, uint32_t target_rcnt) noexcept {
    if (target_rcnt == 0u) return 0u;
    const uint32_t l_need = (target_rcnt == 1u)
        ? ((g >= 127u) ? 127u : (g + 1u))
        : (127u + (target_rcnt - 2u) * 128u + (g + 1u));
    uint32_t g_cur = 2048u;
    const uint32_t b_need = sync_p2_loc_ord_to_b(l_need, g_cur);
    return kSyncP2DenseRows + b_need;
}

/* Exact 1-bit mod-4 orientation formula: n - a + b = 2 * |B \ A| (mod 4) */
static inline uint8_t sync_stateless_rhs_bit(uint32_t n_inc, uint8_t rx_a_hi, uint8_t local_b4) noexcept {
    const uint32_t b4 = static_cast<uint32_t>(local_b4) & 3u;
    const uint32_t a4 = (static_cast<uint32_t>(rx_a_hi & 1u) << 1u) | ((b4 + n_inc) & 1u);
    return static_cast<uint8_t>(((n_inc - a4 + b4) & 3u) >> 1u);
}

/* Plane-2 `Q2` overlay view (bound transiently during `decode` / `decode_mt`) */
struct SyncPlane2State {
    uint8_t*          compact_v0;    /* [(P + s) * D] */
    uint64_t*         item_ng2;      /* [2 * A(D)] */
    uint64_t*         item_ng_hi;    /* [32,768] (256 KiB overflow pool) */
    uint64_t*         core_mat;      /* [M * (C / 64)] */
    OcelotSyncRhs256* core_rhs;      /* [C] */
    OcelotSyncRhs256* core_z0;       /* [C] */
    uint16_t*         slots_lo16;    /* [D + 64] transient overlay at [core_z0 + 36864 .. core_orig_w0_end) */
    uint16_t*         core_zmask;    /* [C] */
    uint32_t*         core_piv_cols; /* [C] */
    uint32_t*         s2b_gbids;     /* [C] */
    uint64_t*         core_orig_w0;  /* [C] */
    uint64_t*         core_cur_w0;   /* [C] */
    uint16_t*         core_nz_r;     /* [C] */
    uint32_t*         free_cols;     /* [C] */

    uint32_t          d_items;
    uint32_t          b_rows_rx;     /* received binary rows 0..B */
    uint32_t          h_rows_rx;     /* received dense rows 0..11 */
    uint32_t          g_rows_active; /* active global rows in Stage-2B (excludes b=1 when Group-127 root synthesized) */
    uint32_t          c_total;       /* total Stage-2A nullity across all 128 groups */
    uint32_t          core_rank;
    uint32_t          core_nullity;  /* c_total - core_rank (must be <= h_rows_rx <= 11) */
    uint8_t           synth_grp127;  /* 1 iff b_rows_rx >= 2175 (Group-127 root synthesized from b=1 ^ g=0..126) */
    uint8_t           underdetermined_lb;
    uint8_t           inconsistent_rhs;
    uint8_t           pad[1];
    OcelotSyncRhs256  grp127_root_rhs;

    uint32_t          grp_off[kSyncP2Groups + 1u];
    uint32_t          grp_loc_roff[kSyncP2Groups + 1u];
    uint32_t          grp_c_off[kSyncP2Groups + 1u];
    uint32_t          grp_nullity[kSyncP2Groups];
    int32_t           grp_hi_off[kSyncP2Groups];
    uint32_t          ng_hi_used_atomic;
    uint32_t          rank_deficit;
};

} // namespace ocelot

#endif /* OCELOT_INTERNAL_SYNC_PLANE2_HPP */
