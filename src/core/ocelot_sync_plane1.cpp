/*
 * Ocelot Wave 2 (`OCSY` 1.0) Plane 1: SPLIT-HAAR-BCH3-G12/G24 JTC Transactional Peeler & Head Solver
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

OCELOT_NOINLINE static void invoke_sync_bch3_batch(
    const OcelotKernelTable* kt,
    const OcelotSyncBch3Input* in,
    OcelotSyncBch3Result* out,
    uint32_t count,
    OcelotSyncKernelScratch* sc) noexcept {
    kt->sync_bch3_batch(in, out, count, sc);
}


static inline bool p1_cell_is_zero(const SyncPlane1Cell& c) noexcept {
    return (c.r_parity == 0u) && (c.r_s1_t == 0ULL) &&
           (c.r_s3 == 0ULL) && (c.r_s5 == 0ULL) && (c.r_chk == 0u);
}

static inline void p1_init_cell_blank(SyncPlane1State& p1, uint8_t t, uint32_t c) noexcept {
    SyncPlane1Cell& cl = p1.cells[t][c];
    memset(&cl, 0, sizeof(cl));
    cl.ev_tok    = -1;
    cl.item_head = -1;
}

static inline void p1_update_nonzero_delta(SyncPlane1State& p1, bool was_zero, bool now_zero) noexcept {
    if (was_zero && !now_zero) ++p1.active_nonzero_leaves;
    else if (!was_zero && now_zero) --p1.active_nonzero_leaves;
}

static inline uint32_t p1_active_leaf_key(const SyncPlane1State& p1, uint8_t t, uint64_t u_key) noexcept {
    const uint32_t S = p1.splits_rx[t];
    if (S == 0u) return 1u;
    const uint32_t h   = 32u - static_cast<uint32_t>(__builtin_clz(S));
    const uint32_t hm1 = h - 1u;
    const uint32_t p_cand = (hm1 == 0u)
        ? 1u
        : ((1u << hm1) | static_cast<uint32_t>(u_key >> (48u - hm1)));
    if (p_cand <= S) {
        return (p_cand << 1u) | static_cast<uint32_t>((u_key >> (48u - h)) & 1ULL);
    }
    return p_cand;
}

static inline uint32_t p1_active_leaf(const SyncPlane1State& p1, uint8_t t, uint64_t u48) noexcept {
    return p1_active_leaf_key(p1, t, (t == 0u) ? u48 : sync_core_pi1(u48));
}

static inline void p1_enqueue_cell(SyncPlane1State& p1, uint8_t t, uint32_t c) noexcept {
    SyncPlane1Cell& cl = p1.cells[t][c];
    if (cl.is_split || cl.in_q || cl.frozen || p1_cell_is_zero(cl)) return;
    if (p1.q_count >= p1.q_cap) return;
    cl.in_q = 1u;
    p1.q_buf[p1.q_tail] = (static_cast<uint32_t>(t) << 31u) | c;
    if (++p1.q_tail == p1.q_cap) p1.q_tail = 0u;
    ++p1.q_count;
}

static inline int32_t p1_resolve_live_event(const SyncPlane1State& p1, int32_t ev_tok) noexcept {
    if (ev_tok < 0) return -1;
    const uint32_t idx = static_cast<uint32_t>(ev_tok) & 0x3FFFFFu;
    const uint8_t  gen = static_cast<uint8_t>((static_cast<uint32_t>(ev_tok) >> 22u) & 0x7Fu);
    if (idx >= p1.num_events_bump) return -1;
    const SyncPeelEvent& ev = p1.events[idx];
    if (ev.alive == 0u || ev.gen != gen) return -1;
    return static_cast<int32_t>(idx);
}

static inline int32_t p1_find_in_K(const SyncPlane1State& p1, uint64_t u48) noexcept {
    if (p1.root_init_done == 0u) return -1;
    const uint32_t c0 = p1_active_leaf_key(p1, 0u, u48);
    int32_t it = p1.cells[0][c0].item_head;
    while (it >= 0) {
        if ((p1.item_u48_meta[it] & kSyncGf48Mask) == u48) {
            return p1_resolve_live_event(p1, p1.item_ev_tok[it]);
        }
        it = p1.item_next0[it];
    }
    return -1;
}

static inline void p1_item_powers(uint64_t u48, uint64_t& u3_out, uint64_t& u5_out) noexcept {
    const uint64_t u2 = sync_core_gf48_sqr(u48);
    u3_out = sync_core_gf48_mul(u2, u48);
    u5_out = sync_core_gf48_mul(sync_core_gf48_sqr(u2), u48);
}

static void p1_xor_item_into_residuals(
    SyncPlane1State& p1, int32_t iid, uint32_t c0, uint32_t c1, uint64_t u3, uint64_t u5) noexcept
{
    const uint64_t meta = p1.item_u48_meta[iid];
    const uint64_t u48  = meta & kSyncGf48Mask;
    const uint8_t  chk3 = static_cast<uint8_t>((meta >> 48u) & 7ULL);
    const uint64_t ut   = p1.item_ut[iid];

    const uint32_t c_arr[2]  = {c0, c1};
    const uint64_t s1_arr[2] = {u48, ut};
    for (uint8_t t = 0u; t < 2u; ++t) {
        const uint32_t c = c_arr[t];
        SyncPlane1Cell& cl = p1.cells[t][c];
        const bool wz = p1_cell_is_zero(cl);
        const uint32_t h = sync_node_depth(c);
        const uint8_t cmask = (h == 0u) ? 7u : sync_split_chk_mask(h);
        cl.r_s1_t   ^= s1_arr[t];
        cl.r_s3     ^= u3;
        cl.r_s5     ^= u5;
        cl.r_parity ^= 1u;
        cl.r_chk    ^= (chk3 & cmask);
        cl.frozen    = 0u;
        p1_update_nonzero_delta(p1, wz, p1_cell_is_zero(cl));
    }

    p1.r_root_parity ^= 1u;
    p1.r_root_chk3   ^= chk3;
    p1.r_head_S[0]   ^= u48;
    p1.r_head_S[1]   ^= u3;
    p1.r_head_S[2]   ^= u5;
    p1.head_hi_dirty  = 1u;
}

static void p1_unlink_item_from_cell(SyncPlane1State& p1, uint8_t t, uint32_t c, int32_t iid) noexcept {
    int32_t* next_arr = (t == 0u) ? p1.item_next0 : p1.item_next1;
    int32_t* cur = &p1.cells[t][c].item_head;
    while (*cur >= 0) {
        if (*cur == iid) {
            *cur = next_arr[iid];
            next_arr[iid] = -1;
            return;
        }
        cur = &next_arr[*cur];
    }
}

static bool p1_rollback_event_idx(SyncDecoder& dec, int32_t ev_idx) noexcept {
    SyncPlane1State& p1 = dec.p1;
    if (ev_idx < 0 || static_cast<uint32_t>(ev_idx) >= p1.num_events_bump) return false;
    SyncPeelEvent& ev = p1.events[ev_idx];
    if (ev.alive == 0u) return false;
    if (p1.rollbacks_used >= p1.max_rollbacks) return false;

    const uint32_t ev_cell = ev.cell_or_next;
    const uint8_t  ev_tree = ev.tree;
    const uint8_t  ev_deg  = ev.deg;
    int32_t        iids[3] = {ev.item_ids[0], ev.item_ids[1], ev.item_ids[2]};

    const int32_t dead_tok = static_cast<int32_t>(
        (static_cast<uint32_t>(ev.gen) << 22u) | static_cast<uint32_t>(ev_idx));

    /* Scrub `dead_tok` from `ev_cell` AND any split descendants that inherited `dead_tok` (R2-SA2-P2-01) */
    const uint32_t max_cell_id = 1u + 2u * p1.splits_rx[ev_tree];
    for (uint32_t c = ev_cell; c <= max_cell_id; ++c) {
        if (p1.cells[ev_tree][c].ev_tok == dead_tok) {
            p1.cells[ev_tree][c].ev_tok = -1;
        }
    }

    ev.alive = 0u;
    ev.cell_or_next = static_cast<uint32_t>(p1.free_event_head);
    p1.free_event_head = ev_idx;
    ++p1.rollbacks_used;
    dec.session_rollbacks_used = p1.rollbacks_used;

    uint32_t touched0[3] = {0u, 0u, 0u};
    uint32_t touched1[3] = {0u, 0u, 0u};
    for (uint8_t i = 0u; i < ev_deg; ++i) {
        const int32_t iid = iids[i];
        const uint64_t u48 = p1.item_u48_meta[iid] & kSyncGf48Mask;
        const uint64_t ut  = p1.item_ut[iid];
        p1.item_u48_meta[iid] &= ~(1ULL << 51u);
        --p1.live_item_count;

        const uint32_t c0 = p1_active_leaf_key(p1, 0u, u48);
        const uint32_t c1 = p1_active_leaf_key(p1, 1u, ut);
        touched0[i] = c0;
        touched1[i] = c1;
        p1_unlink_item_from_cell(p1, 0u, c0, iid);
        p1_unlink_item_from_cell(p1, 1u, c1, iid);

        uint64_t u3 = 0ULL, u5 = 0ULL;
        p1_item_powers(u48, u3, u5);
        p1_xor_item_into_residuals(p1, iid, c0, c1, u3, u5);

        p1.item_next0[iid] = p1.free_item_head;
        p1.free_item_head  = iid;
    }
    for (uint8_t i = 0u; i < ev_deg; ++i) {
        p1_enqueue_cell(p1, 0u, touched0[i]);
        p1_enqueue_cell(p1, 1u, touched1[i]);
    }
    return true;
}

static bool p1_try_rollback_events(SyncDecoder& dec, const int32_t* evs, uint32_t n) noexcept {
    SyncPlane1State& p1 = dec.p1;
    int32_t uniq[25];
    uint32_t n_uniq = 0u;
    for (uint32_t i = 0u; i < n && n_uniq < 25u; ++i) {
        const int32_t e = evs[i];
        if (e < 0 || static_cast<uint32_t>(e) >= p1.num_events_bump) continue;
        if (p1.events[e].alive == 0u) continue;
        bool dup = false;
        for (uint32_t j = 0u; j < n_uniq; ++j) {
            if (uniq[j] == e) { dup = true; break; }
        }
        if (!dup) uniq[n_uniq++] = e;
    }
    if (n_uniq == 0u) return false;
    if (p1.rollbacks_used >= p1.max_rollbacks || n_uniq > (p1.max_rollbacks - p1.rollbacks_used)) {
        return false;
    }
    for (uint32_t i = 0u; i < n_uniq; ++i) {
        (void)p1_rollback_event_idx(dec, uniq[i]);
    }
    return true;
}

static void p1_verify_and_commit_cell(
    SyncDecoder& dec, uint8_t t, uint32_t c, const uint64_t Y[3], uint8_t deg) noexcept
{
    SyncPlane1State& p1 = dec.p1;
    SyncPlane1Cell& cl = p1.cells[t][c];
    if (cl.is_split || cl.frozen || p1_cell_is_zero(cl)) return;

    const uint32_t h = sync_node_depth(c);
    const uint8_t cmask = (h == 0u) ? 7u : sync_split_chk_mask(h);
    uint8_t chk_acc = 0u;
    for (uint8_t i = 0u; i < deg; ++i) {
        if (p1_active_leaf(p1, t, Y[i]) != c) return;
        chk_acc ^= (sync_core_nonlinear_chk3(Y[i]) & cmask);
    }
    if (chk_acc != cl.r_chk) return;

    int32_t g1_evs[3] = {-1, -1, -1};
    uint8_t n_g1 = 0u;
    for (uint8_t i = 0u; i < deg; ++i) {
        const int32_t ek = p1_find_in_K(p1, Y[i]);
        if (ek >= 0) {
            if (deg == 3u && p1.events[ek].deg < 3u) {
                cl.frozen = 1u;
                return;
            }
            g1_evs[n_g1++] = ek;
        }
    }
    if (n_g1 > 0u) {
        if (!p1_try_rollback_events(dec, g1_evs, n_g1)) return;
        cl.frozen = 0u;
        p1_enqueue_cell(p1, t, c);
        return;
    }

    const uint8_t ot = static_cast<uint8_t>(1u - t);
    int32_t g2_evs[3] = {-1, -1, -1};
    uint8_t n_g2 = 0u;
    for (uint8_t i = 0u; i < deg; ++i) {
        const uint32_t oc = p1_active_leaf(p1, ot, Y[i]);
        const SyncPlane1Cell& ocl = p1.cells[ot][oc];
        if (p1_cell_is_zero(ocl)) {
            int32_t ep = p1_resolve_live_event(p1, ocl.ev_tok);
            if (ep < 0 && ocl.item_head >= 0) {
                ep = p1_resolve_live_event(p1, p1.item_ev_tok[ocl.item_head]);
            }
            if (ep < 0) {
                cl.frozen = 1u;
                return;
            }
            if (deg == 3u && p1.events[ep].deg < 3u) {
                cl.frozen = 1u;
                return;
            }
            g2_evs[n_g2++] = ep;
        }
    }
    if (n_g2 > 0u) {
        if (!p1_try_rollback_events(dec, g2_evs, n_g2)) return;
        cl.frozen = 0u;
        p1_enqueue_cell(p1, t, c);
        return;
    }

    if (p1.live_item_count + deg > p1.max_cap_items) return;

    int32_t ev_idx = p1.free_event_head;
    uint8_t next_gen = 1u;
    if (ev_idx >= 0) {
        p1.free_event_head = static_cast<int32_t>(p1.events[ev_idx].cell_or_next);
        next_gen = static_cast<uint8_t>((p1.events[ev_idx].gen & 0x7Fu) + 1u);
        if (next_gen == 0u || next_gen > 127u) next_gen = 1u;
    } else {
        if (p1.num_events_bump >= p1.max_cap_items) return;
        ev_idx = static_cast<int32_t>(p1.num_events_bump++);
        next_gen = 1u;
    }

    const int32_t ev_tok = static_cast<int32_t>((static_cast<uint32_t>(next_gen) << 22u) | static_cast<uint32_t>(ev_idx));
    SyncPeelEvent& ev = p1.events[ev_idx];
    ev.cell_or_next = c;
    ev.tree         = t;
    ev.deg          = deg;
    ev.alive        = 1u;
    ev.gen          = next_gen;
    cl.ev_tok       = ev_tok;

    uint32_t partner_cells[3] = {0u, 0u, 0u};
    for (uint8_t i = 0u; i < deg; ++i) {
        int32_t iid = p1.free_item_head;
        if (iid >= 0) {
            p1.free_item_head = p1.item_next0[iid];
        } else {
            iid = static_cast<int32_t>(p1.num_items_bump++);
        }
        ev.item_ids[i] = iid;

        const uint64_t u48  = Y[i] & kSyncGf48Mask;
        const uint64_t ut   = sync_core_pi1(u48);
        const uint8_t  chk3 = sync_core_nonlinear_chk3(u48);
        uint64_t u3 = 0ULL, u5 = 0ULL;
        p1_item_powers(u48, u3, u5);

        p1.item_u48_meta[iid] = u48 | (static_cast<uint64_t>(chk3) << 48u) | (1ULL << 51u);
        p1.item_ut[iid]       = ut;
        p1.item_ev_tok[iid]   = ev_tok;
        ++p1.live_item_count;

        const uint32_t c0 = (t == 0u) ? c : p1_active_leaf_key(p1, 0u, u48);
        const uint32_t c1 = (t == 1u) ? c : p1_active_leaf_key(p1, 1u, ut);
        partner_cells[i]  = (t == 0u) ? c1 : c0;

        p1.item_next0[iid] = p1.cells[0][c0].item_head;
        p1.cells[0][c0].item_head = iid;
        p1.item_next1[iid] = p1.cells[1][c1].item_head;
        p1.cells[1][c1].item_head = iid;

        p1_xor_item_into_residuals(p1, iid, c0, c1, u3, u5);
    }

    for (uint8_t i = 0u; i < deg; ++i) {
        p1_enqueue_cell(p1, ot, partner_cells[i]);
    }
}

static inline bool p1_below_occupancy_ceiling(const SyncPlane1State& p1) noexcept {
    const uint32_t tot = 2u + p1.splits_rx[0] + p1.splits_rx[1];
    if (tot < 32u) return true;
    const uint32_t empty = (tot > p1.active_nonzero_leaves) ? (tot - p1.active_nonzero_leaves) : 0u;
    const uint64_t mult  = (tot < 16384u) ? 256ULL : 136ULL;
    return (static_cast<uint64_t>(empty) * mult) >= static_cast<uint64_t>(tot);
}

static void p1_sync_lazy_head_moments(SyncPlane1State& p1) noexcept {
    if (p1.head_hi_dirty == 0u) return;
    for (uint32_t m = 3u; m < p1.head_moments_rx; ++m) {
        p1.r_head_S[m] = p1.w_head_S[m];
    }
    if (p1.head_moments_rx > 3u && p1.live_item_count > 0u) {
        for (uint32_t i = 0u; i < p1.num_items_bump; ++i) {
            const uint64_t meta = p1.item_u48_meta[i];
            if ((meta & (1ULL << 51u)) == 0ULL) continue;
            const uint64_t u = meta & kSyncGf48Mask;
            if (u == 0ULL) continue;
            const uint64_t u2 = sync_core_gf48_sqr(u);
            const uint64_t u4 = sync_core_gf48_sqr(u2);
            uint64_t pwr = sync_core_gf48_mul(sync_core_gf48_mul(u2, u4), u);
            for (uint32_t m = 3u; m < p1.head_moments_rx; ++m) {
                p1.r_head_S[m] ^= pwr;
                if (m + 1u < p1.head_moments_rx) pwr = sync_core_gf48_mul(pwr, u2);
            }
        }
    }
    p1.head_hi_dirty = 0u;
}

struct SyncBchParCtx {
    SyncDecoder*                dec;
    const OcelotSyncBch3Input*  in;
    OcelotSyncBch3Result*       out;
    uint32_t                    count;
};

static void sync_bch_par_worker(void* raw, uint32_t wid, uint32_t nw) noexcept {
    const SyncBchParCtx* const ctx = static_cast<const SyncBchParCtx*>(raw);
    const uint32_t per_w = (ctx->count + nw - 1u) / nw;
    const uint32_t beg   = wid * per_w;
    if (beg >= ctx->count) return;
    uint32_t end = beg + per_w;
    if (end > ctx->count) end = ctx->count;

    SyncDecWorkerScratch* const ws = sync_dec_worker(*ctx->dec, wid);
    OcelotSyncKernelScratch ks{};
    ks.gray_mat_bytes = ws->gray_mat;
    ks.gray_rhs_bytes = ws->v.m4.gray_rhs;
    ks.orig_w0        = ws->v.m4.orig_w0;
    ks.cur_w0         = ws->v.m4.cur_w0;
    ks.row_aux64      = ws->row_aux64;
    ks.nz_r           = ws->nz_r;
    invoke_sync_bch3_batch(ctx->dec->sketch.kt, ctx->in + beg, ctx->out + beg, end - beg, &ks);
}

} // namespace

void sync_p1_init_state(SyncDecoder& dec) noexcept {
    SyncPlane1State& p1 = dec.p1;
    p1.splits_rx[0]          = 0u;
    p1.splits_rx[1]          = 0u;
    memset(p1.w_head_S, 0, sizeof(p1.w_head_S));
    memset(p1.r_head_S, 0, sizeof(p1.r_head_S));
    p1.head_moments_rx       = 0u;
    p1.w_root_parity         = 0u;
    p1.w_root_chk3           = 0u;
    p1.r_root_parity         = 0u;
    p1.r_root_chk3           = 0u;
    p1.root_init_done        = 0u;
    p1.head_hi_dirty         = 0u;
    p1.num_events_bump       = 0u;
    p1.free_event_head       = -1;
    p1.num_items_bump        = 0u;
    p1.free_item_head        = -1;
    p1.live_item_count       = 0u;
    p1.active_nonzero_leaves = 0u;
    p1.rollbacks_used        = dec.session_rollbacks_used;
    p1.max_rollbacks         = 16u * (dec.sketch.plan.D + dec.sketch.plan.S);
    p1.q_head                = 0u;
    p1.q_tail                = 0u;
    p1.q_count               = 0u;
    p1.q_deg3_len            = 0u;
    p1.out_count             = 0u;
    p1.last_try_hm           = UINT32_MAX;
    p1.last_try_splits       = UINT32_MAX;
    p1.last_try_rb           = UINT32_MAX;
}

void sync_p1_ingest_head_moment(
    SyncDecoder& dec,
    uint32_t k_1idx,
    uint64_t s_odd_delta,
    uint8_t root_par_delta,
    uint8_t root_chk_delta) noexcept
{
    SyncPlane1State& p1 = dec.p1;
    s_odd_delta &= kSyncGf48Mask;
    const uint32_t idx = k_1idx - 1u;
    p1.w_head_S[idx] = s_odd_delta;

    uint64_t sub = 0ULL;
    if (p1.live_item_count > 0u) {
        const uint64_t exp = 2ULL * static_cast<uint64_t>(k_1idx) - 1ULL;
        for (uint32_t i = 0u; i < p1.num_items_bump; ++i) {
            const uint64_t meta = p1.item_u48_meta[i];
            if ((meta & (1ULL << 51u)) != 0ULL) {
                const uint64_t u = meta & kSyncGf48Mask;
                if (u != 0ULL) sub ^= sync_core_gf48_pow(u, exp);
            }
        }
    }
    p1.r_head_S[idx] = s_odd_delta ^ sub;
    p1.head_moments_rx = k_1idx;

    if (k_1idx == 1u) {
        p1.w_root_parity = p1.r_root_parity = static_cast<uint8_t>(root_par_delta & 1u);
        p1.w_root_chk3   = p1.r_root_chk3   = static_cast<uint8_t>(root_chk_delta & 7u);
        p1_init_cell_blank(p1, 0u, 1u);
        p1_init_cell_blank(p1, 1u, 1u);
        p1.cells[0][1].r_s1_t   = s_odd_delta;
        p1.cells[1][1].r_s1_t   = sync_core_pi1(s_odd_delta);
        p1.cells[0][1].r_parity = p1.w_root_parity;
        p1.cells[1][1].r_parity = p1.w_root_parity;
        p1.cells[0][1].r_chk    = p1.w_root_chk3;
        p1.cells[1][1].r_chk    = p1.w_root_chk3;
        p1.root_init_done       = 1u;
    } else if (k_1idx == 2u) {
        p1.cells[0][1].r_s3 = s_odd_delta;
        p1.cells[1][1].r_s3 = s_odd_delta;
    } else if (k_1idx == 3u) {
        for (uint8_t t = 0u; t < 2u; ++t) {
            p1.cells[t][1].r_s5 = s_odd_delta;
            if (!p1_cell_is_zero(p1.cells[t][1])) ++p1.active_nonzero_leaves;
        }
        p1_enqueue_cell(p1, 0u, 1u);
        p1_enqueue_cell(p1, 1u, 1u);
    }
}

OCELOT_NOINLINE bool sync_ingest_split(SyncDecoder& dec, uint32_t split_ord) noexcept {
    SyncPlane1State& p1 = dec.p1;
    if (split_ord == 0u || split_ord > dec.sketch.plan.S) return false;
    const SyncSplitWireMeta m = sync_describe_split(split_ord);
    const uint8_t  t  = m.tree;
    const uint32_t p  = m.parent;
    const uint32_t lc = m.lc;
    const uint32_t rc = lc | 1u;
    if (rc >= p1.max_nodes_per_tree || p != p1.splits_rx[t] + 1u) return false;

    const uint8_t* const rec     = dec.sketch.split_log + static_cast<size_t>(split_ord - 1u) * 19u;
    const uint64_t s1_left_delta = sync_core_load_le48(rec +  0u);
    const uint64_t s3_left_delta = sync_core_load_le48(rec +  6u);
    const uint64_t s5_left_delta = sync_core_load_le48(rec + 12u);
    const uint8_t  chk_left_delta= rec[18];

    const uint32_t h     = m.h;
    const uint8_t  cmask = sync_split_chk_mask(h);

    SyncPlane1Cell& par = p1.cells[t][p];
    const bool par_was_zero  = p1_cell_is_zero(par);
    const int32_t par_ev_tok = par.ev_tok;
    const int32_t par_ev_idx = p1_resolve_live_event(p1, par_ev_tok);

    uint64_t par_w_s1  = par.r_s1_t;
    uint64_t par_w_s3  = par.r_s3;
    uint64_t par_w_s5  = par.r_s5;
    uint8_t  par_w_par = static_cast<uint8_t>(par.r_parity);
    uint8_t  par_w_chk = static_cast<uint8_t>(par.r_chk);

    int32_t* const next_arr = (t == 0u) ? p1.item_next0 : p1.item_next1;
    for (int32_t cur = par.item_head; cur >= 0; cur = next_arr[cur]) {
        const uint64_t meta = p1.item_u48_meta[cur];
        const uint64_t u48  = meta & kSyncGf48Mask;
        const uint8_t  chk3 = static_cast<uint8_t>((meta >> 48u) & 7ULL);
        const uint64_t uk   = (t == 0u) ? u48 : p1.item_ut[cur];
        uint64_t u3 = 0ULL, u5 = 0ULL;
        p1_item_powers(u48, u3, u5);
        par_w_s1  ^= uk;
        par_w_s3  ^= u3;
        par_w_s5  ^= u5;
        par_w_par ^= 1u;
        par_w_chk ^= (chk3 & cmask);
    }

    const uint8_t  w_pr     = static_cast<uint8_t>((par_w_s1 >> (48u - h)) & 1ULL);
    const uint8_t  w_pl     = static_cast<uint8_t>(par_w_par ^ w_pr);
    const uint64_t low_mask = (1ULL << (48u - h)) - 1ULL;
    const uint64_t pref_lc  = static_cast<uint64_t>(lc & ((1u << h) - 1u)) << (48u - h);
    const uint64_t w_s1_lc  = (s1_left_delta & low_mask) | (w_pl ? pref_lc : 0ULL);
    const uint64_t w_s1_rc  = (par_w_s1 ^ w_s1_lc) & kSyncGf48Mask;

    const int32_t saved_head = par.item_head;
    if (!par_was_zero) --p1.active_nonzero_leaves;
    par.is_split  = 1u;
    par.ev_tok    = -1;
    par.item_head = -1;
    p1.splits_rx[t] = p;

    p1_init_cell_blank(p1, t, lc);
    p1_init_cell_blank(p1, t, rc);
    SyncPlane1Cell& L = p1.cells[t][lc];
    SyncPlane1Cell& R = p1.cells[t][rc];

    L.r_s1_t   = w_s1_lc;
    L.r_s3     = s3_left_delta & kSyncGf48Mask;
    L.r_s5     = s5_left_delta & kSyncGf48Mask;
    L.r_parity = w_pl;
    L.r_chk    = chk_left_delta & cmask;

    R.r_s1_t   = w_s1_rc;
    R.r_s3     = (par_w_s3 ^ L.r_s3) & kSyncGf48Mask;
    R.r_s5     = (par_w_s5 ^ L.r_s5) & kSyncGf48Mask;
    R.r_parity = w_pr;
    R.r_chk    = (par_w_chk ^ L.r_chk) & cmask;

    int32_t it = saved_head;
    while (it >= 0) {
        const int32_t  nxt  = next_arr[it];
        const uint64_t meta = p1.item_u48_meta[it];
        const uint64_t u48  = meta & kSyncGf48Mask;
        const uint8_t  chk3 = static_cast<uint8_t>((meta >> 48u) & 7ULL);
        const uint64_t ukey = (t == 0u) ? u48 : p1.item_ut[it];
        uint64_t u3 = 0ULL, u5 = 0ULL;
        p1_item_powers(u48, u3, u5);

        const uint32_t dst = (((ukey >> (48u - h)) & 1ULL) != 0ULL) ? rc : lc;
        SyncPlane1Cell& ch = p1.cells[t][dst];
        ch.r_s1_t   ^= ukey;
        ch.r_s3     ^= u3;
        ch.r_s5     ^= u5;
        ch.r_parity ^= 1u;
        ch.r_chk    ^= (chk3 & cmask);
        next_arr[it] = ch.item_head;
        ch.item_head = it;
        it = nxt;
    }

    if (!p1_cell_is_zero(L)) ++p1.active_nonzero_leaves;
    if (!p1_cell_is_zero(R)) ++p1.active_nonzero_leaves;

    if (par_ev_idx >= 0 && (!p1_cell_is_zero(L) || !p1_cell_is_zero(R))) {
        (void)p1_rollback_event_idx(dec, par_ev_idx);
    } else if (par_ev_idx >= 0) {
        L.ev_tok = par_ev_tok;
        R.ev_tok = par_ev_tok;
    }

    p1_enqueue_cell(p1, t, lc);
    p1_enqueue_cell(p1, t, rc);
    return true;
}

OCELOT_NOINLINE void sync_drain_peel(SyncDecoder& dec) noexcept {
    SyncPlane1State& p1 = dec.p1;
    if (!p1_below_occupancy_ceiling(p1)) return;

    SyncDecWorkerScratch* const w0 = dec.worker0;
    OcelotSyncKernelScratch ks0{};
    ks0.gray_mat_bytes = w0->gray_mat;
    ks0.gray_rhs_bytes = w0->v.m4.gray_rhs;
    ks0.orig_w0        = w0->v.m4.orig_w0;
    ks0.cur_w0         = w0->v.m4.cur_w0;
    ks0.row_aux64      = w0->row_aux64;
    ks0.nz_r           = w0->nz_r;

    constexpr uint32_t kMaxBatch = 256u;
    OcelotSyncBch3Input* const  b_in    = reinterpret_cast<OcelotSyncBch3Input*>(w0->u.s2a.loc_mat);
    OcelotSyncBch3Result* const b_out   = reinterpret_cast<OcelotSyncBch3Result*>(w0->u.s2a.loc_mat + 1024u);
    uint64_t* const             b_orig1 = w0->u.s2a.loc_mat + 2048u;
    uint32_t* const             b_cell  = reinterpret_cast<uint32_t*>(w0->u.s2a.loc_mat + 2304u);
    uint8_t* const              b_tree  = reinterpret_cast<uint8_t*>(w0->u.s2a.loc_mat + 2432u);

    for (;;) {
        uint32_t nb2 = 0u;
        auto flush_deg2_batch = [&]() noexcept {
            if (nb2 == 0u) return;
            invoke_sync_bch3_batch(dec.sketch.kt, b_in, b_out, nb2, &ks0);
            for (uint32_t k = 0u; k < nb2; ++k) {
                const uint8_t  t = b_tree[k];
                const uint32_t c = b_cell[k];
                SyncPlane1Cell& cl = p1.cells[t][c];
                if (cl.is_split || cl.frozen || p1_cell_is_zero(cl)) continue;
                if (cl.r_parity != 0u || cl.r_s1_t != b_orig1[k] || cl.r_s3 != b_in[k].s3 || cl.r_s5 != b_in[k].s5) {
                    p1_enqueue_cell(p1, t, c);
                    continue;
                }
                if (b_out[k].valid != 0u && b_out[k].degree == 2u) {
                    p1_verify_and_commit_cell(dec, t, c, b_out[k].roots, 2u);
                }
            }
            nb2 = 0u;
        };

        while (p1.q_count > 0u || nb2 > 0u) {
            if (p1.q_count == 0u || nb2 == 64u) {
                flush_deg2_batch();
                if (p1.q_count == 0u) break;
            }
            const uint32_t tok = p1.q_buf[p1.q_head];
            if (++p1.q_head == p1.q_cap) p1.q_head = 0u;
            --p1.q_count;

            const uint8_t  t = static_cast<uint8_t>(tok >> 31u);
            const uint32_t c = tok & 0x7FFFFFFFu;
            SyncPlane1Cell& cl = p1.cells[t][c];
            cl.in_q = 0u;
            if (cl.is_split || cl.frozen || p1_cell_is_zero(cl)) continue;

            const uint64_t s1_raw = (t == 0u) ? cl.r_s1_t : sync_core_pi1_inv(cl.r_s1_t);
            if (cl.r_parity == 1u) {
                const uint64_t s1_2 = sync_core_gf48_sqr(s1_raw);
                if ((cl.r_s3 ^ sync_core_gf48_mul(s1_2, s1_raw)) == 0ULL) {
                    if ((cl.r_s5 ^ sync_core_gf48_mul(sync_core_gf48_sqr(s1_2), s1_raw)) == 0ULL) {
                        const uint64_t Y1[3] = {s1_raw, 0ULL, 0ULL};
                        p1_verify_and_commit_cell(dec, t, c, Y1, 1u);
                    }
                    continue;
                }
                if (cl.in_q3 == 0u && p1.q_deg3_len < p1.q_cap) {
                    cl.in_q3 = 1u;
                    p1.q_deg3[p1.q_deg3_len++] = tok;
                }
                continue;
            }

            b_tree[nb2]      = t;
            b_cell[nb2]      = c;
            b_orig1[nb2]     = cl.r_s1_t;
            b_in[nb2].s1     = s1_raw;
            b_in[nb2].s3     = cl.r_s3;
            b_in[nb2].s5     = cl.r_s5;
            b_in[nb2].parity = 0u;
            ++nb2;
        }

        if (p1.q_deg3_len == 0u || !p1_below_occupancy_ceiling(p1)) break;

        const uint32_t target_batch = (dec.active_threads > 1u && p1.q_deg3_len >= 64u) ? kMaxBatch : 16u;
        uint32_t nb = 0u;
        while (nb < target_batch && p1.q_deg3_len > 0u) {
            const uint32_t tok = p1.q_deg3[--p1.q_deg3_len];
            const uint8_t  t   = static_cast<uint8_t>(tok >> 31u);
            const uint32_t c   = tok & 0x7FFFFFFFu;
            SyncPlane1Cell& cl = p1.cells[t][c];
            cl.in_q3 = 0u;
            if (cl.is_split || cl.frozen || p1_cell_is_zero(cl)) continue;
            if (cl.r_parity == 0u) {
                p1_enqueue_cell(p1, t, c);
                continue;
            }
            b_tree[nb]      = t;
            b_cell[nb]      = c;
            b_orig1[nb]     = cl.r_s1_t;
            b_in[nb].s1     = (t == 0u) ? cl.r_s1_t : sync_core_pi1_inv(cl.r_s1_t);
            b_in[nb].s3     = cl.r_s3;
            b_in[nb].s5     = cl.r_s5;
            b_in[nb].parity = 1u;
            ++nb;
        }

        if (p1.q_count > 0u) {
            for (uint32_t k = 0u; k < nb; ++k) {
                SyncPlane1Cell& cl = p1.cells[b_tree[k]][b_cell[k]];
                if (cl.in_q3 == 0u && p1.q_deg3_len < p1.q_cap) {
                    cl.in_q3 = 1u;
                    p1.q_deg3[p1.q_deg3_len++] = (static_cast<uint32_t>(b_tree[k]) << 31u) | b_cell[k];
                }
            }
            continue;
        }
        if (nb == 0u) continue;

        if (dec.active_threads > 1u && nb >= 64u && dec.active_thread_fn != nullptr) {
            SyncBchParCtx pctx{&dec, b_in, b_out, nb};
            if (sync_run_parallel(dec.sketch.par_ctx, dec.active_threads, dec.active_thread_fn, dec.active_pool_ctx,
                                  &sync_bch_par_worker, &pctx) != OCELOT_OK) {
                dec.state = SyncDecState::kFailed;
                return;
            }
        } else {
            invoke_sync_bch3_batch(dec.sketch.kt, b_in, b_out, nb, &ks0);
        }

        for (uint32_t k = 0u; k < nb; ++k) {
            if (b_out[k].valid == 0u || b_out[k].degree == 0u) continue;
            const uint8_t  t = b_tree[k];
            const uint32_t c = b_cell[k];
            SyncPlane1Cell& cl = p1.cells[t][c];
            if (cl.is_split || p1_cell_is_zero(cl)) continue;
            if (cl.r_s1_t != b_orig1[k] || cl.r_s3 != b_in[k].s3 || cl.r_s5 != b_in[k].s5) {
                p1_enqueue_cell(p1, t, c);
                continue;
            }
            p1_verify_and_commit_cell(dec, t, c, b_out[k].roots, b_out[k].degree);
        }
    }
    dec.session_rollbacks_used = dec.p1.rollbacks_used;
}

static bool p1_try_full_unpeeled_head_solve(SyncDecoder& dec) noexcept {
    SyncPlane1State& p1 = dec.p1;
    const uint32_t g_head = dec.sketch.prp.g_head;
    if (dec.wire_head_rx < g_head || g_head == 0u) return false;

    uint64_t R_full[25] = {0};
    uint32_t r_cnt = 0u;
    if (!sync_core_solve_bch_head(dec.wire_head_S, g_head, dec.wire_root_parity,
                                  g_head, R_full, r_cnt, dec.worker0->bch_xpow_tbl)) {
        return false;
    }
    if (r_cnt > p1.max_cap_items) return false;

    uint8_t chk_r = 0u;
    for (uint32_t i = 0u; i < r_cnt; ++i) chk_r ^= sync_core_nonlinear_chk3(R_full[i]);
    if (chk_r != dec.wire_root_chk3) return false;

    auto xor_item_into_frontier = [&](uint64_t u) noexcept {
        const uint64_t ut = sync_core_pi1(u);
        uint64_t u3 = 0ULL, u5 = 0ULL;
        p1_item_powers(u, u3, u5);
        const uint8_t ck = sync_core_nonlinear_chk3(u);
        const uint32_t c0 = p1_active_leaf_key(p1, 0u, u);
        const uint32_t c1 = p1_active_leaf_key(p1, 1u, ut);
        for (uint8_t t = 0u; t < 2u; ++t) {
            const uint32_t c = (t == 0u) ? c0 : c1;
            SyncPlane1Cell& cl = p1.cells[t][c];
            const bool wz = p1_cell_is_zero(cl);
            const uint32_t h = sync_node_depth(c);
            const uint8_t cmask = (h == 0u) ? 7u : sync_split_chk_mask(h);
            cl.r_s1_t   ^= (t == 0u) ? u : ut;
            cl.r_s3     ^= u3;
            cl.r_s5     ^= u5;
            cl.r_parity ^= 1u;
            cl.r_chk    ^= (ck & cmask);
            p1_update_nonzero_delta(p1, wz, p1_cell_is_zero(cl));
        }
    };

    /* Validate R_full against unpeeled frontier: current_residual ^ R_full ^ K == delta ^ R_full */
    for (uint32_t i = 0u; i < r_cnt; ++i) xor_item_into_frontier(R_full[i]);
    for (uint32_t i = 0u; i < p1.num_items_bump; ++i) {
        const uint64_t meta = p1.item_u48_meta[i];
        if ((meta & (1ULL << 51u)) != 0ULL) xor_item_into_frontier(meta & kSyncGf48Mask);
    }
    const bool cleared_all = (p1.active_nonzero_leaves == 0u);
    for (uint32_t i = 0u; i < p1.num_items_bump; ++i) {
        const uint64_t meta = p1.item_u48_meta[i];
        if ((meta & (1ULL << 51u)) != 0ULL) xor_item_into_frontier(meta & kSyncGf48Mask);
    }
    for (uint32_t i = 0u; i < r_cnt; ++i) xor_item_into_frontier(R_full[i]);

    if (!cleared_all) return false;
    for (uint32_t i = 0u; i < r_cnt; ++i) dec.locators[i] = R_full[i];
    p1.out_count = r_cnt;
    return true;
}

OCELOT_NOINLINE bool sync_solve_head(SyncDecoder& dec) noexcept {
    SyncPlane1State& p1 = dec.p1;
    if (p1.head_moments_rx == 0u) return false;

    for (uint32_t guard = 0u; guard < 16u; ++guard) {
        sync_drain_peel(dec);
        if (dec.state == SyncDecState::kFailed) return false;

        if (p1.active_nonzero_leaves == 0u && p1.r_root_parity == 0u && p1.r_root_chk3 == 0u) {
            const uint32_t low_chk = (p1.head_moments_rx < 3u) ? p1.head_moments_rx : 3u;
            bool ok_low = true;
            for (uint32_t m = 0u; m < low_chk; ++m) {
                if (p1.r_head_S[m] != 0ULL) { ok_low = false; break; }
            }
            if (ok_low) {
                p1_sync_lazy_head_moments(p1);
                bool all_z = true;
                for (uint32_t m = 0u; m < p1.head_moments_rx; ++m) {
                    if (p1.r_head_S[m] != 0ULL) { all_z = false; break; }
                }
                if (all_z) {
                    uint32_t w = 0u;
                    for (uint32_t i = 0u; i < p1.num_items_bump; ++i) {
                        const uint64_t meta = p1.item_u48_meta[i];
                        if ((meta & (1ULL << 51u)) != 0ULL) {
                            dec.locators[w++] = meta & kSyncGf48Mask;
                        }
                    }
                    p1.out_count = w;
                    return true;
                }
            }
        }

        if (p1.head_moments_rx < 3u) return false;
        const uint32_t cur_splits = p1.splits_rx[0] + p1.splits_rx[1];
        if (p1.head_moments_rx == p1.last_try_hm &&
            cur_splits == p1.last_try_splits &&
            p1.rollbacks_used == p1.last_try_rb) {
            return false;
        }

        const uint32_t max_t = (p1.head_moments_rx >= dec.sketch.prp.g_head)
                                   ? p1.head_moments_rx
                                   : (p1.head_moments_rx - 2u);
        const bool at_full_head = (p1.head_moments_rx >= dec.sketch.prp.g_head);
        /* Exact pigeonhole necessary bound (O-20a): <= max_t residual keys can touch at most 2*max_t frontier leaves! */
        if (p1.active_nonzero_leaves > 2u * max_t) {
            if (at_full_head && p1.live_item_count > 0u && p1_try_full_unpeeled_head_solve(dec)) {
                return true;
            }
            return false;
        }

        p1_sync_lazy_head_moments(p1);
        p1.last_try_hm     = p1.head_moments_rx;
        p1.last_try_splits = cur_splits;
        p1.last_try_rb     = p1.rollbacks_used;

        uint64_t R[25] = {0};
        uint32_t r_cnt = 0u;
        if (!sync_core_solve_bch_head(p1.r_head_S, p1.head_moments_rx, p1.r_root_parity,
                                      max_t, R, r_cnt, dec.worker0->bch_xpow_tbl)) {
            if (at_full_head && p1.live_item_count > 0u && p1_try_full_unpeeled_head_solve(dec)) {
                return true;
            }
            return false;
        }

        uint8_t chk_r = 0u;
        for (uint32_t i = 0u; i < r_cnt; ++i) chk_r ^= sync_core_nonlinear_chk3(R[i]);
        if (chk_r != p1.r_root_chk3) {
            if (at_full_head && p1.live_item_count > 0u && p1_try_full_unpeeled_head_solve(dec)) {
                return true;
            }
            return false;
        }

        int32_t hit_evs[25];
        uint32_t n_hits = 0u;
        for (uint32_t i = 0u; i < r_cnt; ++i) {
            const int32_t ek = p1_find_in_K(p1, R[i]);
            if (ek >= 0) hit_evs[n_hits++] = ek;
        }
        if (n_hits > 0u) {
            if (at_full_head && p1_try_full_unpeeled_head_solve(dec)) {
                return true;
            }
            if (!p1_try_rollback_events(dec, hit_evs, n_hits)) return false;
            continue;
        }

        uint32_t c0s[24] = {0}, c1s[24] = {0};
        for (uint32_t i = 0u; i < r_cnt; ++i) {
            const uint64_t u  = R[i];
            const uint64_t ut = sync_core_pi1(u);
            uint64_t u3 = 0ULL, u5 = 0ULL;
            p1_item_powers(u, u3, u5);
            const uint8_t ck = sync_core_nonlinear_chk3(u);
            c0s[i] = p1_active_leaf_key(p1, 0u, u);
            c1s[i] = p1_active_leaf_key(p1, 1u, ut);
            for (uint8_t t = 0u; t < 2u; ++t) {
                const uint32_t c = (t == 0u) ? c0s[i] : c1s[i];
                SyncPlane1Cell& cl = p1.cells[t][c];
                const bool wz = p1_cell_is_zero(cl);
                const uint32_t h = sync_node_depth(c);
                const uint8_t cmask = (h == 0u) ? 7u : sync_split_chk_mask(h);
                cl.r_s1_t   ^= (t == 0u) ? u : ut;
                cl.r_s3     ^= u3;
                cl.r_s5     ^= u5;
                cl.r_parity ^= 1u;
                cl.r_chk    ^= (ck & cmask);
                p1_update_nonzero_delta(p1, wz, p1_cell_is_zero(cl));
            }
        }

        const bool cleared_all = (p1.active_nonzero_leaves == 0u);

        int32_t g2_hit = -1;
        for (uint32_t i = 0u; i < r_cnt; ++i) {
            const uint64_t u  = R[i];
            const uint64_t ut = sync_core_pi1(u);
            uint64_t u3 = 0ULL, u5 = 0ULL;
            p1_item_powers(u, u3, u5);
            const uint8_t ck = sync_core_nonlinear_chk3(u);
            for (uint8_t t = 0u; t < 2u; ++t) {
                const uint32_t c = (t == 0u) ? c0s[i] : c1s[i];
                SyncPlane1Cell& cl = p1.cells[t][c];
                const bool wz = p1_cell_is_zero(cl);
                const uint32_t h = sync_node_depth(c);
                const uint8_t cmask = (h == 0u) ? 7u : sync_split_chk_mask(h);
                cl.r_s1_t   ^= (t == 0u) ? u : ut;
                cl.r_s3     ^= u3;
                cl.r_s5     ^= u5;
                cl.r_parity ^= 1u;
                cl.r_chk    ^= (ck & cmask);
                p1_update_nonzero_delta(p1, wz, p1_cell_is_zero(cl));
                if (!cleared_all && g2_hit < 0 && p1_cell_is_zero(cl)) {
                    int32_t ep = p1_resolve_live_event(p1, cl.ev_tok);
                    if (ep < 0 && cl.item_head >= 0) {
                        ep = p1_resolve_live_event(p1, p1.item_ev_tok[cl.item_head]);
                    }
                    if (ep >= 0) g2_hit = ep;
                }
            }
        }

        if (cleared_all) {
            if (p1.live_item_count + r_cnt > p1.max_cap_items) return false;
            uint32_t w = 0u;
            for (uint32_t i = 0u; i < p1.num_items_bump; ++i) {
                const uint64_t meta = p1.item_u48_meta[i];
                if ((meta & (1ULL << 51u)) != 0ULL) {
                    dec.locators[w++] = meta & kSyncGf48Mask;
                }
            }
            for (uint32_t i = 0u; i < r_cnt; ++i) {
                dec.locators[w++] = R[i];
            }
            p1.out_count = w;
            return true;
        }

        if (at_full_head && p1.live_item_count > 0u && p1_try_full_unpeeled_head_solve(dec)) {
            return true;
        }
        if (g2_hit >= 0 && p1_rollback_event_idx(dec, g2_hit)) {
            continue;
        }
        return false;
    }
    if (p1.head_moments_rx >= dec.sketch.prp.g_head && p1_try_full_unpeeled_head_solve(dec)) {
        return true;
    }
    return false;
}

} // namespace ocelot

OCELOT_SWIFTPM_BASELINE_END
