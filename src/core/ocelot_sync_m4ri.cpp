/*
 * Ocelot Wave 2 (`OCSY` 1.0) Stage-2A & Stage-2B M4RI Orchestration & Global Tree Projection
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

OCELOT_NOINLINE static uint32_t invoke_sync_binary_factor(
    const OcelotKernelTable* kt,
    OcelotSyncBinarySystem* sys,
    OcelotSyncKernelScratch* sc) noexcept {
    return kt->sync_binary_factor(sys, sc);
}

OCELOT_NOINLINE static void invoke_sync_binary_backsub(
    const OcelotKernelTable* kt,
    const OcelotSyncBinarySystem* sys,
    OcelotSyncBinarySolution* sol,
    OcelotSyncKernelScratch* sc) noexcept {
    kt->sync_binary_backsub(sys, sol, sc);
}


static inline uint64_t& m4ri_slab_word(uint64_t* mat, uint32_t pitch_rows, uint32_t row, uint32_t word_idx) noexcept {
    return mat[((static_cast<size_t>(word_idx >> 3u) * pitch_rows + row) << 3u) + (word_idx & 7u)];
}

static inline void m4ri_rhs_xor(OcelotSyncRhs256& dst, const OcelotSyncRhs256& src) noexcept {
    for (unsigned q = 0u; q < 4u; ++q) {
        sync_core_store_le64(dst.b + q * 8u,
            sync_core_load_le64(dst.b + q * 8u) ^ sync_core_load_le64(src.b + q * 8u));
    }
}

static inline OcelotSyncRhs256 m4ri_load_row_payload(const SyncDecoder& dec, uint32_t r_1idx) noexcept {
    OcelotSyncRhs256 out{};
    memset(&out, 0, sizeof(out));
    const uint32_t pv = dec.sketch.plan.P;
    const uint32_t ps = dec.sketch.plan.ps;
    memcpy(out.b, dec.sketch.row_table + static_cast<size_t>(r_1idx - 1u) * ps, pv);
    return out;
}

static inline void m4ri_load_binary_sign_meta(
    const SyncDecoder& dec, uint32_t b_id, uint8_t& rx_a_hi, uint8_t& local_b4) noexcept
{
    const uint32_t pv = dec.sketch.plan.P;
    const uint32_t ps = dec.sketch.plan.ps;
    const uint8_t meta = dec.sketch.row_table[static_cast<size_t>(10u + b_id) * ps + pv];
    local_b4 = static_cast<uint8_t>(meta & 3u);
    rx_a_hi  = static_cast<uint8_t>((meta >> 2u) & 1u);
}

struct SyncGlobBuildCtx {
    SyncDecoder* dec;
    const int16_t (*gnode_to_row)[2u * kSyncGlobLeaves];
    uint32_t     g_max_tree;
    uint32_t     geff_leaves;
    uint32_t     grshift;
};

static void sync_build_gt_worker(void* raw, uint32_t wid, uint32_t nw) noexcept {
    const SyncGlobBuildCtx* const ctx = static_cast<const SyncGlobBuildCtx*>(raw);
    SyncDecoder& dec                  = *ctx->dec;
    SyncPlane2State& p2               = dec.p2;
    SyncDecWorkerScratch& ws          = *sync_dec_worker(dec, wid);

    const uint32_t tb = (ctx->g_max_tree * wid) / nw;
    const uint32_t te = (ctx->g_max_tree * (wid + 1u)) / nw;
    if (tb >= te) return;

    const uint32_t pv          = dec.sketch.plan.P;
    const uint32_t s_mode      = dec.sketch.plan.s;
    const uint32_t ps          = dec.sketch.plan.ps;
    const uint32_t G_cnt       = p2.g_rows_active;
    const uint32_t geff_leaves = ctx->geff_leaves;
    const uint32_t gmk         = geff_leaves - 1u;

    int16_t* const          owner    = reinterpret_cast<int16_t*>(ws.gray_mat);
    int16_t* const          leaf_row = reinterpret_cast<int16_t*>(ws.gray_mat + 4096u);
    uint32_t* const         sub_cnt  = reinterpret_cast<uint32_t*>(ws.gray_mat + 8192u);
    OcelotSyncRhs256* const leaf_v0  = reinterpret_cast<OcelotSyncRhs256*>(ws.u.s2a.loc_mat);

    const uint16_t* const slots_lo16_all = p2.slots_lo16;
    const uint64_t* const locs_all       = dec.locators;

    auto xor_word64_at_col = [&](uint32_t r_dst, uint32_t col_base, uint64_t wval) noexcept {
        if (wval == 0ULL) return;
        const uint32_t wi = col_base >> 6u;
        const uint32_t sh = col_base & 63u;
        m4ri_slab_word(p2.core_mat, G_cnt, r_dst, wi) ^= (wval << sh);
        if (sh != 0u) {
            const uint64_t hi = wval >> (64u - sh);
            if (hi != 0ULL) {
                m4ri_slab_word(p2.core_mat, G_cnt, r_dst, wi + 1u) ^= hi;
            }
        }
    };

    for (uint32_t gt = tb; gt < te; ++gt) {
        const uint32_t tbl     = gt / 3u;
        const uint32_t sub     = gt % 3u;
        const uint32_t slot_sh = tbl * 10u;
        const uint32_t gsh     = sub * 10u + ctx->grshift;

        memset(owner, -1, (2u * geff_leaves) * sizeof(int16_t));
        for (uint32_t p = 1u; p < geff_leaves; ++p) {
            const uint32_t lc = p << 1u;
            const int16_t  rl = ctx->gnode_to_row[gt][lc];
            if (rl < 0) continue;
            owner[lc] = rl;
            const int16_t rp = owner[p];
            if (rp >= 0) {
                if (s_mode == 0u) {
                    m4ri_rhs_xor(p2.core_rhs[rp], p2.core_rhs[rl]);
                }
                owner[lc | 1u] = rp;
                owner[p]       = -1;
            }
        }
        leaf_row[1] = owner[1];
        for (uint32_t u = 2u; u < 2u * geff_leaves; ++u) {
            leaf_row[u] = (owner[u] >= 0) ? owner[u] : leaf_row[u >> 1u];
        }

        if (s_mode != 0u) {
            memset(sub_cnt + geff_leaves, 0, geff_leaves * sizeof(uint32_t));
        }
        memset(leaf_v0, 0, geff_leaves * sizeof(OcelotSyncRhs256));

        for (uint32_t g = 0u; g < kSyncP2Groups; ++g) {
            const uint32_t i_start = p2.grp_off[g];
            const uint32_t n_g     = p2.grp_off[g + 1u] - i_start;
            if (n_g == 0u) continue;
            const uint32_t c_off = p2.grp_c_off[g];
            const uint32_t c_g   = p2.grp_nullity[g];
            const uint64_t* hi_g = (p2.grp_hi_off[g] >= 0) ? (p2.item_ng_hi + p2.grp_hi_off[g]) : nullptr;

            for (uint32_t c = 0u; c < n_g; ++c) {
                const uint32_t item_idx = i_start + c;
                const uint32_t s30      = static_cast<uint32_t>(slots_lo16_all[item_idx]) |
                                          (static_cast<uint32_t>(locs_all[item_idx] >> 48u) << 16u);
                const uint32_t slot     = (s30 >> slot_sh) & kSyncP2SlotMask;
                const uint8_t* v0_ptr   = p2.compact_v0 + static_cast<size_t>(item_idx) * ps;
                const uint64_t* ng2     = p2.item_ng2 + static_cast<size_t>(item_idx) * 2u;
                const uint64_t* ngh     = hi_g ? (hi_g + static_cast<size_t>(c) * 2u) : nullptr;

                for (uint32_t dom = 0u; dom < 3u; ++dom) {
                    const uint32_t lf = static_cast<uint32_t>((sync_p2_glob_triple(g, tbl, slot, dom) >> gsh) & gmk);
                    if (s_mode != 0u) ++sub_cnt[geff_leaves | lf];
                    const int16_t r_dst = leaf_row[geff_leaves | lf];
                    if (r_dst < 0) continue;

                    sync_fast_xor_bytes(leaf_v0[lf].b, v0_ptr, ps);

                    if (c_g > 0u) {
                        const uint32_t rd = static_cast<uint32_t>(r_dst);
                        xor_word64_at_col(rd, c_off, ng2[0]);
                        if (c_g > 64u) {
                            xor_word64_at_col(rd, c_off + 64u, ng2[1]);
                        }
                        if (ngh != nullptr) {
                            xor_word64_at_col(rd, c_off + 128u, ngh[0]);
                            if (c_g > 192u) {
                                xor_word64_at_col(rd, c_off + 192u, ngh[1]);
                            }
                        }
                    }
                }
            }
        }

        if (s_mode != 0u) {
            for (uint32_t p = geff_leaves - 1u; p >= 1u; --p) {
                sub_cnt[p] = sub_cnt[p << 1u] + sub_cnt[(p << 1u) | 1u];
                const int16_t rl = ctx->gnode_to_row[gt][p << 1u];
                if (rl >= 0) {
                    const uint32_t b_id = p2.s2b_gbids[rl] & 0x1FFFFu;
                    uint8_t a_hi = 0u, b4 = 0u;
                    m4ri_load_binary_sign_meta(dec, b_id, a_hi, b4);
                    p2.core_rhs[rl].b[pv] = sync_stateless_rhs_bit(sub_cnt[p << 1u], a_hi, b4);
                }
            }
            memset(owner, -1, (2u * geff_leaves) * sizeof(int16_t));
            for (uint32_t p = 1u; p < geff_leaves; ++p) {
                const uint32_t lc = p << 1u;
                const int16_t  rl = ctx->gnode_to_row[gt][lc];
                if (rl < 0) continue;
                owner[lc] = rl;
                const int16_t rp = owner[p];
                if (rp >= 0) {
                    m4ri_rhs_xor(p2.core_rhs[rp], p2.core_rhs[rl]);
                    owner[lc | 1u] = rp;
                    owner[p]       = -1;
                }
            }
        }

        for (uint32_t lf = 0u; lf < geff_leaves; ++lf) {
            const int16_t r_dst = leaf_row[geff_leaves | lf];
            if (r_dst >= 0) {
                m4ri_rhs_xor(p2.core_rhs[r_dst], leaf_v0[lf]);
            }
        }
    }
}

static void sync_sub_z_worker(void* raw, uint32_t wid, uint32_t nw) noexcept {
    SyncDecoder& dec          = *static_cast<SyncDecoder*>(raw);
    SyncPlane2State& p2       = dec.p2;
    SyncDecWorkerScratch& ws  = *sync_dec_worker(dec, wid);
    const uint32_t ps         = dec.sketch.plan.ps;

    const uint32_t gb = (kSyncP2Groups * wid) / nw;
    const uint32_t ge = (kSyncP2Groups * (wid + 1u)) / nw;

    OcelotSyncRhs256* const lut_v0 = reinterpret_cast<OcelotSyncRhs256*>(ws.gray_mat);
    uint16_t* const         lut_zm = reinterpret_cast<uint16_t*>(ws.gray_mat + 8192u);

    for (uint32_t g = gb; g < ge; ++g) {
        const uint32_t c_g = p2.grp_nullity[g];
        if (c_g == 0u) continue;
        const uint32_t i_start = p2.grp_off[g];
        const uint32_t i_end   = p2.grp_off[g + 1u];
        const uint32_t c_off   = p2.grp_c_off[g];
        const uint64_t* hi_g   = (p2.grp_hi_off[g] >= 0) ? (p2.item_ng_hi + p2.grp_hi_off[g]) : nullptr;

        for (uint32_t k_base = 0u; k_base < c_g; k_base += 8u) {
            const uint32_t k_rem = (c_g - k_base < 8u) ? (c_g - k_base) : 8u;
            const uint32_t tsz   = 1u << k_rem;
            memset(&lut_v0[0], 0, sizeof(OcelotSyncRhs256));
            lut_zm[0] = 0u;
            for (uint32_t m = 1u; m < tsz; ++m) {
                const uint32_t lsb  = sync_ctz32(m);
                const uint32_t prev = m & (m - 1u);
                lut_v0[m] = lut_v0[prev];
                m4ri_rhs_xor(lut_v0[m], p2.core_z0[c_off + k_base + lsb]);
                lut_zm[m] = static_cast<uint16_t>(lut_zm[prev] ^ p2.core_zmask[c_off + k_base + lsb]);
            }

            const uint32_t word_idx = k_base >> 6u;
            const uint32_t bit_sh   = k_base & 63u;
            const uint32_t byte_mk  = tsz - 1u;

            for (uint32_t p = i_start; p < i_end; ++p) {
                uint64_t w = 0ULL;
                if (word_idx < 2u) {
                    w = p2.item_ng2[static_cast<size_t>(p) * 2u + word_idx];
                } else if (hi_g != nullptr) {
                    w = hi_g[static_cast<size_t>(p - i_start) * 2u + (word_idx - 2u)];
                }
                if (k_base == 0u) {
                    ws.coords_tmp[p - i_start] = 0ULL;
                }
                const uint32_t idx8 = static_cast<uint32_t>((w >> bit_sh) & byte_mk);
                if (idx8 != 0u) {
                    uint8_t* const vdst = p2.compact_v0 + static_cast<size_t>(p) * ps;
                    sync_fast_xor_bytes(vdst, lut_v0[idx8].b, ps);
                    ws.coords_tmp[p - i_start] ^= lut_zm[idx8];
                }
            }
        }

        for (uint32_t p = i_start; p < i_end; ++p) {
            p2.item_ng2[static_cast<size_t>(p) * 2u + 0u] = ws.coords_tmp[p - i_start];
            p2.item_ng2[static_cast<size_t>(p) * 2u + 1u] = 0ULL;
        }
    }
}

} // namespace

bool sync_m4ri_factor_and_backsub_local(
    SyncDecoder& dec,
    SyncDecWorkerScratch& ws,
    uint32_t g,
    uint32_t m_g,
    uint32_t n_g,
    uint32_t w_g) noexcept
{
    SyncPlane2State& p2   = dec.p2;
    const uint32_t   pv   = dec.sketch.plan.P;
    const uint32_t   s_m  = dec.sketch.plan.s;
    const uint32_t   ps   = dec.sketch.plan.ps;
    const uint32_t   i_st = p2.grp_off[g];

    OcelotSyncBinarySystem sys{};
    sys.mat       = ws.u.s2a.loc_mat;
    sys.rhs       = ws.u.s2a.loc_rhs;
    sys.piv_cols  = ws.piv_cols;
    sys.nrows     = m_g;
    sys.ncols     = n_g;
    sys.stride64  = w_g;
    sys.pv_bytes  = pv;
    sys.stateless = s_m;
    sys.rank      = 0u;

    OcelotSyncKernelScratch ks{};
    ks.gray_mat_bytes = ws.gray_mat;
    ks.gray_rhs_bytes = ws.v.m4.gray_rhs;
    ks.orig_w0        = ws.v.m4.orig_w0;
    ks.cur_w0         = ws.v.m4.cur_w0;
    ks.row_aux64      = ws.row_aux64;
    ks.nz_r           = ws.nz_r;

    const uint32_t wid = dec.group_worker_id[g];
    auto record_err = [&](uint32_t err) noexcept {
        if (err > dec.worker_stage2a_err[wid]) dec.worker_stage2a_err[wid] = err;
    };

    const uint32_t factor_ok = invoke_sync_binary_factor(dec.sketch.kt, &sys, &ks);
    const uint32_t rank_g    = sys.rank;
    const uint32_t c_g       = n_g - rank_g;
    p2.grp_nullity[g] = c_g;
    if (c_g > 256u) {
        record_err((m_g >= 768u) ? kSyncS2aHardCap : kSyncS2aNullityCap);
        return false;
    }
    if (factor_ok == 0u) {
        record_err(kSyncS2aNeedMore);
        return false;
    }

    uint64_t* hi_g = nullptr;
    if (c_g > 128u) {
        const uint32_t hbase = __atomic_fetch_add(&p2.ng_hi_used_atomic, n_g * 2u, __ATOMIC_RELAXED);
        if (hbase + n_g * 2u > (kSyncNgHiPoolBytes / sizeof(uint64_t))) {
            record_err(kSyncS2aNullityCap);
            return false;
        }
        p2.grp_hi_off[g] = static_cast<int32_t>(hbase);
        hi_g = p2.item_ng_hi + hbase;
    }
    if (dec.worker_stage2a_err[wid] != kSyncS2aOk) {
        return false;
    }

    uint8_t* const  is_piv      = ws.gray_mat;
    uint32_t* const free_cols_g = ws.row_ids;
    memset(is_piv, 0, n_g);
    for (uint32_t r = 0u; r < rank_g; ++r) {
        is_piv[ws.piv_cols[r]] = 1u;
    }
    uint32_t f_cnt = 0u;
    for (uint32_t c = 0u; c < n_g; ++c) {
        if (is_piv[c] == 0u) free_cols_g[f_cnt++] = c;
        ws.coords_tmp[c] = c;
    }

    OcelotSyncBinarySolution sol{};
    sol.grp_items64 = ws.coords_tmp;
    sol.free_cols   = free_cols_g;
    sol.item_v0     = ws.v.grp_v0;
    sol.item_ng2    = p2.item_ng2 + static_cast<size_t>(i_st) * 2u;
    sol.item_ng_hi  = hi_g;
    sol.out_zmask   = nullptr;
    sol.nullity     = c_g;
    sol.is_core     = 0u;

    invoke_sync_binary_backsub(dec.sketch.kt, &sys, &sol, &ks);

    uint8_t* dst = p2.compact_v0 + static_cast<size_t>(i_st) * ps;
    for (uint32_t c = 0u; c < n_g; ++c) {
        memcpy(dst + static_cast<size_t>(c) * ps, ws.v.grp_v0[c].b, ps);
    }
    return true;
}

OCELOT_NOINLINE bool sync_solve_global(SyncDecoder& dec) noexcept {
    struct ScrubLocatorsHi16 {
        SyncDecoder& d;
        ~ScrubLocatorsHi16() noexcept {
            const uint32_t n = d.p2.d_items;
            for (uint32_t i = 0u; i < n; ++i) d.locators[i] &= kSyncGf48Mask;
        }
    } scrub_hi16{dec};
    SyncPlane2State& p2   = dec.p2;
    const uint32_t   d    = p2.d_items;
    if (d == 0u) return true;

    const uint32_t pv     = dec.sketch.plan.P;
    const uint32_t s_mode = dec.sketch.plan.s;
    const uint32_t ps     = dec.sketch.plan.ps;
    const uint32_t G_cnt  = p2.g_rows_active;
    const uint32_t h_rx   = p2.h_rows_rx;

    p2.grp_c_off[0] = 0u;
    for (uint32_t g = 0u; g < kSyncP2Groups; ++g) {
        p2.grp_c_off[g + 1u] = p2.grp_c_off[g] + p2.grp_nullity[g];
    }
    const uint32_t c_total = p2.grp_c_off[kSyncP2Groups];
    p2.c_total = c_total;

    if (c_total > G_cnt + h_rx) { p2.rank_deficit = c_total - (G_cnt + h_rx); return false; }
    if (c_total > dec.sketch.plan.C) return false;

    if (G_cnt == 0u) {
        p2.core_rank    = 0u;
        p2.core_nullity = c_total;
        if (c_total > h_rx) { p2.rank_deficit = c_total - h_rx; return false; }
        for (uint32_t k = 0u; k < c_total; ++k) {
            memset(&p2.core_z0[k], 0, sizeof(OcelotSyncRhs256));
            p2.core_zmask[k] = static_cast<uint16_t>(1u << k);
        }
        if (c_total > 0u) {
            sync_sub_z_worker(&dec, 0u, 1u);
        }
        return true;
    }

    const uint32_t c_words = (c_total == 0u) ? 8u : (((c_total + 511u) >> 9u) << 3u);
    memset(p2.core_mat, 0, static_cast<size_t>(G_cnt) * c_words * sizeof(uint64_t));

    int32_t  groot_row  = -1;
    uint32_t g_max_tree = 0u;
    uint32_t g_max_lc   = 2u;
    for (uint32_t r = 0u; r < G_cnt; ++r) {
        const uint32_t pkd   = p2.s2b_gbids[r];
        const uint32_t b_id  = pkd & 0x1FFFFu;
        const uint32_t tree5 = (pkd >> 17u) & 31u;
        const uint32_t node  = (pkd >> 22u) << 1u;
        p2.core_rhs[r] = m4ri_load_row_payload(dec, kSyncP2DenseRows + b_id);
        if (tree5 == 31u) {
            groot_row = static_cast<int32_t>(r);
        } else if (node < 2u * kSyncGlobLeaves) {
            if (tree5 + 1u > g_max_tree) g_max_tree = tree5 + 1u;
            if (node > g_max_lc) g_max_lc = node;
        }
    }

    const uint32_t gd_eff      = 31u - static_cast<uint32_t>(__builtin_clz(g_max_lc));
    const uint32_t geff_leaves = 1u << gd_eff;
    const uint32_t grshift     = kSyncGlobDepth - gd_eff;

    int16_t (* const gnode_to_row)[2u * kSyncGlobLeaves] =
        reinterpret_cast<int16_t (*)[2u * kSyncGlobLeaves]>(p2.core_z0);
    for (uint32_t gt = 0u; gt < g_max_tree; ++gt) {
        memset(gnode_to_row[gt], -1, (2u * geff_leaves) * sizeof(int16_t));
    }
    for (uint32_t r = 0u; r < G_cnt; ++r) {
        const uint32_t pkd   = p2.s2b_gbids[r];
        const uint32_t tree5 = (pkd >> 17u) & 31u;
        const uint32_t node  = (pkd >> 22u) << 1u;
        if (tree5 != 31u && node < 2u * geff_leaves) {
            gnode_to_row[tree5][node] = static_cast<int16_t>(r);
        }
    }

    if (groot_row >= 0) {
        OcelotSyncRhs256 v0_acc{};
        memset(&v0_acc, 0, sizeof(v0_acc));
        for (uint32_t g = 0u; g < kSyncP2Groups; ++g) {
            const uint32_t i_start = p2.grp_off[g];
            const uint32_t i_end   = p2.grp_off[g + 1u];
            const uint32_t c_off   = p2.grp_c_off[g];
            const uint32_t c_g     = p2.grp_nullity[g];
            const uint64_t* hi_g   = (p2.grp_hi_off[g] >= 0) ? (p2.item_ng_hi + p2.grp_hi_off[g]) : nullptr;
            uint64_t ng_acc[4]     = {0ULL, 0ULL, 0ULL, 0ULL};
            for (uint32_t p = i_start; p < i_end; ++p) {
                const uint8_t* vptr = p2.compact_v0 + static_cast<size_t>(p) * ps;
                for (uint32_t b = 0u; b < ps; ++b) v0_acc.b[b] ^= vptr[b];
                if (c_g > 0u) {
                    const uint64_t* ng2 = p2.item_ng2 + static_cast<size_t>(p) * 2u;
                    ng_acc[0] ^= ng2[0];
                    ng_acc[1] ^= ng2[1];
                    if (hi_g != nullptr) {
                        const uint64_t* ngh = hi_g + static_cast<size_t>(p - i_start) * 2u;
                        ng_acc[2] ^= ngh[0];
                        ng_acc[3] ^= ngh[1];
                    }
                }
            }
            for (uint32_t k = 0u; k < c_g; ++k) {
                if (((ng_acc[k >> 6u] >> (k & 63u)) & 1ULL) != 0ULL) {
                    const uint32_t col = c_off + k;
                    m4ri_slab_word(p2.core_mat, G_cnt, static_cast<uint32_t>(groot_row), col >> 6u) ^= (1ULL << (col & 63u));
                }
            }
        }
        if (s_mode != 0u) {
            const uint32_t b_id = p2.s2b_gbids[groot_row] & 0x1FFFFu;
            uint8_t a_hi = 0u, b4 = 0u;
            m4ri_load_binary_sign_meta(dec, b_id, a_hi, b4);
            p2.core_rhs[groot_row].b[pv] = sync_stateless_rhs_bit(d, a_hi, b4);
        }
        m4ri_rhs_xor(p2.core_rhs[groot_row], v0_acc);
    }

    if (g_max_tree > 0u) {
        SyncGlobBuildCtx bctx{&dec, gnode_to_row, g_max_tree, geff_leaves, grshift};
        if (dec.active_threads > 1u && g_max_tree >= 2u && dec.active_thread_fn != nullptr) {
            if (sync_run_parallel(dec.sketch.par_ctx, dec.active_threads, dec.active_thread_fn, dec.active_pool_ctx,
                                  &sync_build_gt_worker, &bctx) != OCELOT_OK) {
                for (uint32_t i = 0u; i < d; ++i) dec.locators[i] &= kSyncGf48Mask;
                dec.state = SyncDecState::kFailed;
                return false;
            }
        } else {
            sync_build_gt_worker(&bctx, 0u, 1u);
        }
    }
    for (uint32_t i = 0u; i < d; ++i) {
        dec.locators[i] &= kSyncGf48Mask;
    }

    if (c_total == 0u) {
        for (uint32_t r = 0u; r < G_cnt; ++r) {
            for (uint32_t b = 0u; b < ps; ++b) {
                if (p2.core_rhs[r].b[b] != 0u) return false;
            }
        }
        p2.core_rank    = 0u;
        p2.core_nullity = 0u;
        return true;
    }

    SyncDecWorkerScratch& w0 = *dec.worker0;
    OcelotSyncBinarySystem sys{};
    sys.mat       = p2.core_mat;
    sys.rhs       = p2.core_rhs;
    sys.piv_cols  = p2.core_piv_cols;
    sys.nrows     = G_cnt;
    sys.ncols     = c_total;
    sys.stride64  = c_words;
    sys.pv_bytes  = pv;
    sys.stateless = s_mode;
    sys.rank      = 0u;

    struct ParSlabBridgeCtx {
        SyncDecoder*            dec;
        OcelotSyncParSlabBodyFn body_fn;
        void*                   body_ctx;
    };
    auto par_slab_runner = [](void* owner, uint32_t nw, OcelotSyncParSlabBodyFn bfn, void* bctx) noexcept -> bool {
        SyncDecoder& d = *static_cast<SyncDecoder*>(owner);
        ParSlabBridgeCtx br{&d, bfn, bctx};
        auto tramp = [](void* raw, uint32_t wid, uint32_t n_w) noexcept {
            const ParSlabBridgeCtx* const b = static_cast<const ParSlabBridgeCtx*>(raw);
            SyncDecWorkerScratch& w = *sync_dec_worker(*b->dec, wid);
            b->body_fn(b->body_ctx, wid, n_w, w.gray_mat, w.v.m4.gray_rhs);
        };
        if (sync_run_parallel(d.sketch.par_ctx, nw, d.active_thread_fn, d.active_pool_ctx, tramp, &br) != OCELOT_OK) {
            d.state = SyncDecState::kFailed;
            return false;
        }
        return true;
    };

    OcelotSyncKernelScratch ks{};
    ks.gray_mat_bytes  = w0.gray_mat;
    ks.gray_rhs_bytes  = w0.v.m4.gray_rhs;
    ks.orig_w0         = p2.core_orig_w0;
    ks.cur_w0          = p2.core_cur_w0;
    ks.row_aux64       = w0.row_aux64;
    ks.nz_r            = p2.core_nz_r;
    if (dec.active_threads > 1u && dec.active_thread_fn != nullptr) {
        ks.par_owner       = &dec;
        ks.par_run_slabs   = par_slab_runner;
        ks.par_max_workers = (dec.active_threads > 4u) ? 4u : dec.active_threads;
    }

    if (invoke_sync_binary_factor(dec.sketch.kt, &sys, &ks) == 0u) {
        return false;
    }

    const uint32_t rank = sys.rank;
    const uint32_t nu   = c_total - rank;
    if (nu > h_rx || nu > kSyncP2DenseRows) {
        if (nu > h_rx) p2.rank_deficit = nu - h_rx;
        return false;
    }
    p2.core_rank    = rank;
    p2.core_nullity = nu;

    uint8_t* const is_piv = w0.v.m4.gray_rhs;
    memset(is_piv, 0, c_total);
    for (uint32_t r = 0u; r < rank; ++r) {
        is_piv[p2.core_piv_cols[r]] = 1u;
    }
    uint32_t f_cnt = 0u;
    for (uint32_t c = 0u; c < c_total; ++c) {
        if (is_piv[c] == 0u) p2.free_cols[f_cnt++] = c;
    }

    OcelotSyncBinarySolution sol{};
    sol.grp_items64 = nullptr;
    sol.free_cols   = p2.free_cols;
    sol.item_v0     = p2.core_z0;
    sol.item_ng2    = nullptr;
    sol.item_ng_hi  = nullptr;
    sol.out_zmask   = p2.core_zmask;
    sol.nullity     = nu;
    sol.is_core     = 1u;

    invoke_sync_binary_backsub(dec.sketch.kt, &sys, &sol, &ks);

    if (dec.active_threads > 1u && d >= 2048u && dec.active_thread_fn != nullptr) {
        if (sync_run_parallel(dec.sketch.par_ctx, dec.active_threads, dec.active_thread_fn, dec.active_pool_ctx,
                              &sync_sub_z_worker, &dec) != OCELOT_OK) {
            dec.state = SyncDecState::kFailed;
            return false;
        }
    } else {
        sync_sub_z_worker(&dec, 0u, 1u);
    }
    return true;
}

} // namespace ocelot

OCELOT_SWIFTPM_BASELINE_END
