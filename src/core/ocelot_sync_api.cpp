/*
 * Ocelot (`OCSY` 1.0) Public C99 ABI Entrypoints (`OCELOT_1.0`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Strictly zero SIMD intrinsics, zero floating-point, zero heap allocations.
 */

#include "ocelot_core_internal.hpp"
#include "../internal/ocelot_sync_internal.hpp"

#include "../internal/ocelot_swiftpm_baseline.hpp"
OCELOT_SWIFTPM_BASELINE_BEGIN


static_assert(sizeof(ocelot_sync_encoder_t) <= ocelot::kSyncHeaderArenaBytes, "encoder header overflow");
static_assert(sizeof(ocelot_sync_decoder_t) <= ocelot::kSyncHeaderArenaBytes, "decoder header overflow");

namespace {

static inline bool is_aligned64(const void* p) noexcept {
    return (reinterpret_cast<uintptr_t>(p) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) == 0u;
}

static inline ocelot_sync_config_t normalize_sync_cfg(const ocelot_sync_config_t& raw) noexcept {
    ocelot_sync_config_t c = raw;
    if (c.key_bytes == 0u) c.key_bytes = 8u;
    if (c.head_moments == 0u) c.head_moments = 12u;
    if (c.mtu_bytes == 0u) c.mtu_bytes = static_cast<uint16_t>(OCELOT_SYNC_DEFAULT_MTU);
    return c;
}

static ocelot_status_t validate_and_copy_sync_exec(
    const ocelot_exec_t* exec,
    size_t per_worker_bytes,
    const void* ws_base,
    size_t ws_bytes,
    ocelot_exec_t& out_exec) noexcept
{
    memset(&out_exec, 0, sizeof(out_exec));
    if (!exec || exec->num_threads <= 1u) {
        out_exec.num_threads = 1u;
        return OCELOT_OK;
    }
    if (exec->num_threads > OCELOT_SYNC_MAX_THREADS) return OCELOT_INVALID_SIZE;
    if (!exec->thread_fn || !exec->scratch) return OCELOT_INVALID_INPUT;
    if (!is_aligned64(exec->scratch)) return OCELOT_UNALIGNED_ARENA;

    const size_t req_sc = static_cast<size_t>(exec->num_threads - 1u) * per_worker_bytes;
    if (exec->scratch_bytes < req_sc) return OCELOT_BUFFER_TOO_SMALL;
    if (ocelot::spans_overlap(exec->scratch, req_sc, ws_base, ws_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    out_exec = *exec;
    return OCELOT_OK;
}

static ocelot_status_t sync_replay_plane1(ocelot::SyncDecoder& dec) noexcept {
    ocelot::sync_bind_plane1_overlay(dec);
    ocelot::sync_p1_init_state(dec);
    dec.p1_initialized = 1u;
    for (uint32_t k = 1u; k <= dec.wire_head_rx; ++k) {
        ocelot::sync_p1_ingest_head_moment(
            dec, k, dec.wire_head_S[k - 1u], dec.wire_root_parity, dec.wire_root_chk3);
    }
    for (uint32_t s = 1u; s <= dec.ingested_p1_split; ++s) {
        if (!ocelot::sync_ingest_split(dec, s)) {
            dec.state = ocelot::SyncDecState::kFailed;
            return OCELOT_CORRUPT;
        }
        if ((s & 31u) == 0u || s == dec.ingested_p1_split) {
            ocelot::sync_drain_peel(dec);
            if (dec.state == ocelot::SyncDecState::kFailed) return OCELOT_BAD_STATE;
        }
    }
    dec.active_overlay = 1u;
    return OCELOT_OK;
}

static void sync_loc_set_sig(const uint64_t* locs, uint32_t n, uint64_t& s0, uint64_t& s1) noexcept {
    uint64_t a = 0ULL, b = 0ULL;
    for (uint32_t i = 0u; i < n; ++i) {
        const uint64_t h = ocelot::sync_core_splitmix64(locs[i] ^ 0x9E3779B97F4A7C15ULL);
        a ^= h;
        b += h;
    }
    s0 = a;
    s1 = b;
}

static void sync_stage2a_worker(void* raw_ctx, uint32_t wid, uint32_t nw) noexcept {
    ocelot::SyncDecoder* const dec = static_cast<ocelot::SyncDecoder*>(raw_ctx);
    const uint32_t g_beg = (ocelot::kSyncP2Groups * wid) / nw;
    const uint32_t g_end = (ocelot::kSyncP2Groups * (wid + 1u)) / nw;
    for (uint32_t g = g_beg; g < g_end; ++g) {
        dec->group_worker_id[g] = wid;
    }
    if (g_beg < g_end) {
        (void)ocelot::sync_build_local(*dec, g_beg, g_end);
    }
}

static ocelot_status_t sync_try_plane2_and_commit(
    ocelot::SyncDecoder& dec,
    bool stream_exhausted,
    bool allow_terminal_cap_fail = true) noexcept
{
    dec.last_p2_try_r            = dec.parse_p2_r;
    dec.last_fail_nullity_cap    = 0u;
    dec.last_fail_commit_corrupt = 0u;

    ocelot::sync_bind_plane2_overlay(dec);
    dec.active_overlay = 2u;
    dec.p1.out_count   = dec.cached_loc_count;

    if (!ocelot::sync_p2_prepare_groups(dec, stream_exhausted)) {
        if (dec.prepare_stage2a_err == ocelot::kSyncS2aHardCap ||
            (dec.prepare_stage2a_err == ocelot::kSyncS2aNullityCap && stream_exhausted)) {
            if (allow_terminal_cap_fail) dec.state = ocelot::SyncDecState::kFailed;
            return OCELOT_CAPACITY;
        }
        if (dec.prepare_stage2a_err == ocelot::kSyncS2aNullityCap) {
            dec.last_fail_nullity_cap = 1u;
        }
        const uint32_t def = (dec.p2.rank_deficit > 0u) ? dec.p2.rank_deficit : 1u;
        dec.min_useful_p2_r = dec.parse_p2_r + def;
        return OCELOT_NEED_MORE;
    }

    if (dec.p2.d_items > 0u) {
        const uint32_t eff_nw = (dec.active_threads > 1u && dec.p2.d_items >= 512u && dec.active_thread_fn != nullptr)
                                    ? dec.active_threads
                                    : 1u;
        if (eff_nw > 1u) {
            const ocelot_status_t pst = ocelot::sync_run_parallel(
                dec.sketch.par_ctx, eff_nw, dec.active_thread_fn, dec.active_pool_ctx,
                &sync_stage2a_worker, &dec);
            if (pst != OCELOT_OK) {
                dec.state = ocelot::SyncDecState::kFailed;
                return pst;
            }
        } else {
            for (uint32_t g = 0u; g < ocelot::kSyncP2Groups; ++g) dec.group_worker_id[g] = 0u;
            (void)ocelot::sync_build_local(dec, 0u, ocelot::kSyncP2Groups);
        }

        uint32_t s2a_err = dec.prepare_stage2a_err;
        for (uint32_t w = 0u; w < eff_nw; ++w) {
            if (dec.worker_stage2a_err[w] > s2a_err) s2a_err = dec.worker_stage2a_err[w];
        }
        if (s2a_err != ocelot::kSyncS2aOk || dec.p2.underdetermined_lb != 0u) {
            for (uint32_t i = 0u; i < dec.p2.d_items; ++i) dec.locators[i] &= ocelot::kSyncGf48Mask;
        }
        if (s2a_err == ocelot::kSyncS2aHardCap ||
            (s2a_err == ocelot::kSyncS2aNullityCap && stream_exhausted)) {
            if (allow_terminal_cap_fail) dec.state = ocelot::SyncDecState::kFailed;
            return OCELOT_CAPACITY;
        }
        auto set_min_useful = [&dec]() noexcept {
            const uint32_t def = (dec.p2.rank_deficit > 0u) ? dec.p2.rank_deficit : 1u;
            dec.min_useful_p2_r = dec.parse_p2_r + def;
        };
        if (s2a_err == ocelot::kSyncS2aNullityCap) {
            uint32_t nd = 0u;
            uint32_t min_nullity_r = 0u;
            uint32_t min_pool_r = UINT32_MAX;
            for (uint32_t g = 0u; g < ocelot::kSyncP2Groups; ++g) {
                const uint32_t c_g = dec.p2.grp_nullity[g];
                const uint32_t m_g = dec.p2.grp_loc_roff[g + 1u] - dec.p2.grp_loc_roff[g];
                if (c_g > 256u) {
                    nd += (c_g - 256u);
                    const uint32_t r_g = ocelot::sync_p2_min_r_for_group_rows(g, m_g + (c_g - 256u));
                    if (r_g > min_nullity_r) min_nullity_r = r_g;
                } else if (c_g > 128u) {
                    const uint32_t r_p = ocelot::sync_p2_min_r_for_group_rows(g, m_g + (c_g - 128u));
                    if (r_p < min_pool_r) min_pool_r = r_p;
                }
            }
            /* P1-4: crossing binary row 2174 -> 2175 synthesizes group-127 root (+1 free local row) */
            if (dec.p2.synth_grp127 == 0u && dec.p2.grp_nullity[127u] > 256u && nd > 1u) {
                --nd;
            }
            if (min_nullity_r == 0u && min_pool_r != UINT32_MAX) {
                min_nullity_r = min_pool_r;
            }
            if (min_nullity_r > dec.parse_p2_r && (min_nullity_r - dec.parse_p2_r) > nd) {
                nd = min_nullity_r - dec.parse_p2_r;
            }
            if (nd > dec.p2.rank_deficit) dec.p2.rank_deficit = nd;
            dec.last_fail_nullity_cap = 1u;
            set_min_useful();
            return OCELOT_NEED_MORE;
        }
        if (s2a_err != ocelot::kSyncS2aOk) {
            set_min_useful();
            return OCELOT_NEED_MORE;
        }
        if (dec.p2.underdetermined_lb != 0u) {
            set_min_useful();
            return OCELOT_NEED_MORE;
        }
        if (!ocelot::sync_solve_global(dec)) {
            if (dec.state == ocelot::SyncDecState::kFailed) return OCELOT_BAD_STATE;
            set_min_useful();
            return OCELOT_NEED_MORE;
        }
        if (!ocelot::sync_dense_complete(dec)) {
            if (dec.p2.inconsistent_rhs != 0u) {
                dec.last_fail_commit_corrupt = 1u;
                return OCELOT_NEED_MORE;
            }
            set_min_useful();
            return OCELOT_NEED_MORE;
        }
    }

    const ocelot_status_t cst = ocelot::sync_verify_commit(dec);
    if (cst == OCELOT_CORRUPT) {
        dec.last_fail_commit_corrupt = 1u;
        return OCELOT_NEED_MORE;
    }
    return cst;
}

static void sync_noop_worker(void*, uint32_t, uint32_t) noexcept {}

static inline uint64_t load_be64(const uint8_t* p) noexcept {
    return (static_cast<uint64_t>(p[0]) << 56u) |
           (static_cast<uint64_t>(p[1]) << 48u) |
           (static_cast<uint64_t>(p[2]) << 40u) |
           (static_cast<uint64_t>(p[3]) << 32u) |
           (static_cast<uint64_t>(p[4]) << 24u) |
           (static_cast<uint64_t>(p[5]) << 16u) |
           (static_cast<uint64_t>(p[6]) <<  8u) |
           static_cast<uint64_t>(p[7]);
}

struct SyncBorrowValidateCtx {
    const uint8_t* sk;
    size_t         count;
    size_t         kb;
    uint32_t       err[OCELOT_SYNC_MAX_THREADS];
};

static void sync_borrow_validate_worker(void* raw, uint32_t wid, uint32_t nw) noexcept {
    SyncBorrowValidateCtx* const c = static_cast<SyncBorrowValidateCtx*>(raw);
    c->err[wid] = 0u;
    const size_t total_pairs = c->count - 1u;
    const size_t q           = total_pairs / nw;
    const size_t r           = total_pairs % nw;
    const size_t beg         = 1u + q * wid + (r * wid) / nw;
    const size_t end         = 1u + q * (wid + 1u) + (r * (wid + 1u)) / nw;
    if (beg >= end) return;

    const uint8_t* const sk = c->sk;
    const size_t kb = c->kb;
    uint32_t local_err = 0u;
    uint64_t prev_w0 = load_be64(sk + (beg - 1u) * kb);
    for (size_t i = beg; i < end; ++i) {
        const uint8_t* const cur = sk + i * kb;
        const uint64_t cur_w0 = load_be64(cur);
        if (prev_w0 < cur_w0) {
            prev_w0 = cur_w0;
            continue;
        }
        if (prev_w0 > cur_w0) {
            local_err = 2u;
            break;
        }
        if (kb == 8u) {
            if (local_err == 0u) local_err = 1u;
        } else {
            const int cmp = memcmp(cur - kb + 8u, cur + 8u, kb - 8u);
            if (cmp > 0) { local_err = 2u; break; }
            if (cmp == 0 && local_err == 0u) local_err = 1u;
        }
    }
    c->err[wid] = local_err;
}

static ocelot_status_t sync_decode_step(ocelot::SyncDecoder& dec) noexcept {
    if (dec.state == ocelot::SyncDecState::kVerified) return OCELOT_OK;
    if (dec.state != ocelot::SyncDecState::kReceiving) return OCELOT_BAD_STATE;

    const bool borrow_mode = (dec.cfg.storage == static_cast<uint8_t>(OCELOT_STORAGE_SORTED_VIEW));
    if (borrow_mode && dec.sorted_local_bound == 0u) {
        return OCELOT_BAD_STATE;
    }

    const uint32_t num_threads   = (dec.bound_exec.num_threads > 1u) ? dec.bound_exec.num_threads : 1u;
    ocelot_thread_fn_t thread_fn = (num_threads > 1u) ? dec.bound_exec.thread_fn : nullptr;
    void* pool_ctx               = (num_threads > 1u) ? dec.bound_exec.pool_ctx  : nullptr;
    void* scratch                = (num_threads > 1u) ? dec.bound_exec.scratch   : nullptr;

    if (num_threads > 1u &&
        (dec.validated_thread_fn != thread_fn ||
         dec.validated_pool_ctx != pool_ctx ||
         dec.validated_num_threads != num_threads)) {
        const ocelot_status_t ping_st = ocelot::sync_run_parallel(
            dec.sketch.par_ctx, num_threads, thread_fn, pool_ctx, &sync_noop_worker, nullptr);
        if (ping_st != OCELOT_OK) {
            dec.state = ocelot::SyncDecState::kFailed;
            return ping_st;
        }
        dec.validated_thread_fn   = thread_fn;
        dec.validated_pool_ctx    = pool_ctx;
        dec.validated_num_threads = num_threads;
    }

    struct ScopedDecodeCtx {
        ocelot::SyncDecoder& d;
        ~ScopedDecodeCtx() noexcept {
            d.borrowed_sorted_keys  = nullptr;
            d.borrowed_sorted_count = 0u;
            d.active_threads        = 1u;
            d.active_thread_fn      = nullptr;
            d.active_pool_ctx       = nullptr;
            d.ext_workers           = nullptr;
        }
    } guard{dec};

    dec.borrowed_sorted_keys  = borrow_mode ? static_cast<const uint8_t*>(dec.validated_sorted_keys) : nullptr;
    dec.borrowed_sorted_count = borrow_mode ? dec.validated_sorted_count : 0u;
    dec.active_threads        = num_threads;
    dec.active_thread_fn      = thread_fn;
    dec.active_pool_ctx       = pool_ctx;
    dec.ext_workers           = (num_threads > 1u) ? static_cast<ocelot::SyncDecWorkerScratch*>(scratch) : nullptr;

    const bool receiver_budget_full = (dec.parse_p2_r >= dec.sketch.plan.R && dec.parse_p1_split >= dec.sketch.plan.S);
    const bool sender_exceeds_dec   = (dec.sender_R > dec.sketch.plan.R || dec.sender_S > dec.sketch.plan.S);
    const bool stream_exhausted     = (dec.rx_bits_total >= dec.max_stream_bits) || receiver_budget_full;

    auto terminal_unsolved_status = [&]() noexcept -> ocelot_status_t {
        if (dec.last_fail_nullity_cap != 0u) return OCELOT_CAPACITY;
        if (dec.last_fail_commit_corrupt != 0u) return OCELOT_CORRUPT;
        if (receiver_budget_full && sender_exceeds_dec) return OCELOT_CAPACITY;
        return OCELOT_EXHAUSTED;
    };

    bool     had_prev_gate      = false;
    uint8_t  prev_gate_null_cap = 0u;
    uint32_t prev_gate_count    = 0u;
    uint32_t prev_gate_min_r    = 0u;
    uint64_t prev_gate_sig0     = 0ULL;
    uint64_t prev_gate_sig1     = 0ULL;
    if (dec.have_cached_locs != 0u) {
        const bool have_new_p1 = (dec.parse_p1_split > dec.last_p1_fail_splits ||
                                  dec.wire_head_rx > dec.last_p1_fail_hm);
        if (dec.last_fail_commit_corrupt != 0u || have_new_p1) {
            /* R2-P1-1 + O2-01: Always reconsider fresh Plane-1 splits/head moments first; if the
             * re-solved Plane-1 locator set matches the prior 128-bit fingerprint, preserve
             * `min_useful_p2_r` (including `kSyncS2aNullityCap` schedule jumps). */
            if (dec.last_fail_commit_corrupt == 0u &&
                dec.min_useful_p2_r > dec.parse_p2_r && !stream_exhausted) {
                had_prev_gate      = true;
                prev_gate_null_cap = dec.last_fail_nullity_cap;
                prev_gate_count    = dec.cached_loc_count;
                prev_gate_min_r    = dec.min_useful_p2_r;
                sync_loc_set_sig(dec.locators, dec.cached_loc_count, prev_gate_sig0, prev_gate_sig1);
            }
            dec.have_cached_locs = 0u;
            dec.min_useful_p2_r  = 0u;
        } else {
            if (!stream_exhausted && dec.parse_p2_r < dec.min_useful_p2_r) {
                return OCELOT_NEED_MORE;
            }
            if (dec.parse_p2_r != dec.last_p2_try_r || stream_exhausted) {
                const ocelot_status_t st = sync_try_plane2_and_commit(
                    dec, stream_exhausted, /*allow_terminal_cap_fail=*/!have_new_p1);
                if (st == OCELOT_OK || st == OCELOT_BAD_STATE) return st;
                if (st == OCELOT_CAPACITY) {
                    if (!have_new_p1) return st;
                    dec.have_cached_locs = 0u;
                    dec.min_useful_p2_r  = 0u;
                } else if (dec.last_fail_commit_corrupt != 0u || (have_new_p1 && (dec.last_fail_nullity_cap != 0u || stream_exhausted))) {
                    dec.have_cached_locs = 0u;
                    dec.min_useful_p2_r  = 0u;
                }
            }
            if (dec.have_cached_locs != 0u) {
                if (stream_exhausted) {
                    dec.state = ocelot::SyncDecState::kFailed;
                    return terminal_unsolved_status();
                }
                return OCELOT_NEED_MORE;
            }
        }
    }

    if (dec.last_fail_commit_corrupt != 0u &&
        dec.parse_p1_split == dec.last_p1_fail_splits &&
        dec.wire_head_rx == dec.last_p1_fail_hm) {
        if (stream_exhausted) {
            dec.state = ocelot::SyncDecState::kFailed;
            return OCELOT_CORRUPT;
        }
        return OCELOT_NEED_MORE;
    }

    dec.last_fail_commit_corrupt = 0u;
    dec.last_fail_nullity_cap    = 0u;

    if (dec.active_overlay != 1u) {
        const ocelot_status_t rst = sync_replay_plane1(dec);
        if (rst != OCELOT_OK) {
            return rst;
        }
    }

    while (dec.ingested_p1_split < dec.parse_p1_split) {
        const uint32_t next_sp = dec.ingested_p1_split + 1u;
        if (!ocelot::sync_ingest_split(dec, next_sp)) {
            dec.state = ocelot::SyncDecState::kFailed;
            return OCELOT_CORRUPT;
        }
        dec.ingested_p1_split = next_sp;
        if ((next_sp & 31u) == 0u || next_sp == dec.parse_p1_split) {
            ocelot::sync_drain_peel(dec);
            if (dec.state == ocelot::SyncDecState::kFailed) return OCELOT_BAD_STATE;
        }
    }

    if (!ocelot::sync_solve_head(dec)) {
        if (dec.state == ocelot::SyncDecState::kFailed) return OCELOT_BAD_STATE;
        if (stream_exhausted) {
            dec.state = ocelot::SyncDecState::kFailed;
            return (receiver_budget_full && sender_exceeds_dec) ? OCELOT_CAPACITY : OCELOT_EXHAUSTED;
        }
        return OCELOT_NEED_MORE;
    }

    if (dec.p1.out_count > dec.sketch.plan.D) {
        dec.state = ocelot::SyncDecState::kFailed;
        return OCELOT_CAPACITY;
    }

    dec.have_cached_locs    = 1u;
    dec.cached_loc_count    = dec.p1.out_count;
    dec.min_useful_p2_r     = 0u;
    dec.last_p1_fail_splits = dec.parse_p1_split;
    dec.last_p1_fail_hm     = dec.wire_head_rx;

    if (had_prev_gate && dec.p1.out_count == prev_gate_count && !stream_exhausted &&
        dec.parse_p2_r < prev_gate_min_r) {
        uint64_t new_sig0 = 0ULL, new_sig1 = 0ULL;
        sync_loc_set_sig(dec.locators, dec.p1.out_count, new_sig0, new_sig1);
        if (new_sig0 == prev_gate_sig0 && new_sig1 == prev_gate_sig1) {
            dec.min_useful_p2_r       = prev_gate_min_r;
            dec.last_fail_nullity_cap = prev_gate_null_cap;
            return OCELOT_NEED_MORE;
        }
    }

    const ocelot_status_t pst = sync_try_plane2_and_commit(dec, stream_exhausted);
    if (pst == OCELOT_OK || pst == OCELOT_CAPACITY || pst == OCELOT_BAD_STATE) {
        return pst;
    }
    if (dec.last_fail_commit_corrupt != 0u) {
        dec.have_cached_locs = 0u;
        dec.min_useful_p2_r  = 0u;
    }
    if (stream_exhausted) {
        dec.state = ocelot::SyncDecState::kFailed;
        return terminal_unsolved_status();
    }
    return OCELOT_NEED_MORE;
}

} // namespace

extern "C" {

ocelot_status_t ocelot_sync_plan(
    const ocelot_sync_config_t *config,
    uint32_t max_threads,
    ocelot_sync_plan_t *plan_out)
{
    if (!config || !plan_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), plan_out, sizeof(*plan_out))) {
        return OCELOT_INVALID_INPUT;
    }
    if (config->exporter_32 && ocelot::spans_overlap(config->exporter_32, 32u, plan_out, sizeof(*plan_out))) {
        return OCELOT_INVALID_INPUT;
    }
    if (max_threads == 0u) max_threads = 1u;
    if (max_threads > OCELOT_SYNC_MAX_THREADS) return OCELOT_INVALID_SIZE;

    const ocelot::OcelotKernelTable* kt = nullptr;
    const ocelot_status_t vst = ocelot::sync_validate_config(config, &kt);
    if (vst != OCELOT_OK) return vst;

    const ocelot_sync_config_t norm = normalize_sync_cfg(*config);
    ocelot::SyncArenaPlan ap{};
    if (!ocelot::sync_compute_arena_plan(norm, ap)) return OCELOT_INVALID_SIZE;

    ocelot_sync_plan_t out{};
    out.encoder_workspace_bytes = ap.enc_ws;
    out.decoder_workspace_bytes = ap.dec_ws;
    out.encoder_scratch_bytes   = static_cast<size_t>(max_threads - 1u) * ocelot::kSyncEncWorkerBytes;
    out.decoder_scratch_bytes   = static_cast<size_t>(max_threads - 1u) * ocelot::kSyncDecWorkerBytes;
    out.alignment               = OCELOT_WORKSPACE_ALIGNMENT;
    out.max_frame_bytes         = norm.mtu_bytes;
    out.canonical_max_diff      = ap.D;
    out.resolved_isa            = kt->isa_id;
    *plan_out = out;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_init(
    const ocelot_sync_config_t *config,
    void *workspace,
    size_t workspace_bytes,
    const ocelot_exec_t *exec,
    ocelot_sync_encoder_t **encoder_out)
{
    if (!config || !workspace || !encoder_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), encoder_out, sizeof(*encoder_out)) ||
        ocelot::spans_overlap(workspace, workspace_bytes, encoder_out, sizeof(*encoder_out)) ||
        (exec && ocelot::spans_overlap(exec, sizeof(*exec), encoder_out, sizeof(*encoder_out)))) {
        return OCELOT_INVALID_INPUT;
    }
    if (!is_aligned64(workspace)) {
        *encoder_out = nullptr;
        return OCELOT_UNALIGNED_ARENA;
    }

    const ocelot::OcelotKernelTable* kt = nullptr;
    const ocelot_status_t vst = ocelot::sync_validate_config(config, &kt);
    if (vst != OCELOT_OK) {
        *encoder_out = nullptr;
        return vst;
    }

    const ocelot_sync_config_t norm = normalize_sync_cfg(*config);
    ocelot::SyncArenaPlan plan{};
    if (!ocelot::sync_compute_arena_plan(norm, plan)) {
        *encoder_out = nullptr;
        return OCELOT_INVALID_SIZE;
    }
    if (workspace_bytes < plan.enc_ws) {
        *encoder_out = nullptr;
        return OCELOT_BUFFER_TOO_SMALL;
    }
    if (ocelot::spans_overlap(workspace, plan.enc_ws, config, sizeof(*config)) ||
        (exec && ocelot::spans_overlap(workspace, plan.enc_ws, exec, sizeof(*exec))) ||
        (config->exporter_32 && ocelot::spans_overlap(workspace, plan.enc_ws, config->exporter_32, 32u))) {
        *encoder_out = nullptr;
        return OCELOT_INVALID_INPUT;
    }

    ocelot_exec_t valid_exec{};
    const ocelot_status_t est = validate_and_copy_sync_exec(
        exec, ocelot::kSyncEncWorkerBytes, workspace, plan.enc_ws, valid_exec);
    if (est != OCELOT_OK) {
        *encoder_out = nullptr;
        return est;
    }

    ocelot::OcelotSyncPrpCtx tmp_prp{};
    ocelot::sync_prp_init(tmp_prp, norm);

    ocelot_sync_encoder_t* const h = static_cast<ocelot_sync_encoder_t*>(workspace);
    memset(h, 0, sizeof(*h));
    h->impl.cfg                = norm;
    h->impl.cfg.exporter_32    = nullptr;
    h->impl.bound_exec         = valid_exec;
    h->impl.owns_arena         = 0u;
    h->impl.workspace_base     = static_cast<uint8_t*>(workspace);
    h->impl.workspace_capacity = workspace_bytes;
    h->impl.sketch.kt          = kt;
    h->impl.sketch.plan        = plan;
    h->impl.sketch.prp         = tmp_prp;

    ocelot::sync_bind_encoder_arena(h->impl);
    *encoder_out = h;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_create(
    const ocelot_sync_config_t *config,
    const ocelot_allocator_t *alloc,
    const ocelot_exec_t *exec,
    ocelot_sync_encoder_t **encoder_out)
{
    if (!config || !alloc || !alloc->alloc || !alloc->free || !encoder_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), encoder_out, sizeof(*encoder_out)) ||
        ocelot::spans_overlap(alloc, sizeof(*alloc), encoder_out, sizeof(*encoder_out)) ||
        (exec && ocelot::spans_overlap(exec, sizeof(*exec), encoder_out, sizeof(*encoder_out)))) {
        return OCELOT_INVALID_INPUT;
    }

    ocelot_sync_plan_t plan{};
    const uint32_t req_nt = (exec && exec->num_threads > 1u) ? exec->num_threads : 1u;
    const ocelot_status_t pst = ocelot_sync_plan(config, req_nt, &plan);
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
    ocelot_sync_encoder_t* enc = nullptr;
    const ocelot_status_t ist = ocelot_sync_encoder_init(
        config, mem, plan.encoder_workspace_bytes, exec, &enc);
    if (ist != OCELOT_OK) {
        (alloc_copy.free)(alloc_copy.ctx, mem);
        *encoder_out = nullptr;
        return ist;
    }
    enc->impl.owned_alloc = alloc_copy;
    enc->impl.owns_arena  = 1u;
    *encoder_out          = enc;
    return OCELOT_OK;
}

void ocelot_sync_encoder_destroy(ocelot_sync_encoder_t *encoder) {
    if (!encoder || encoder->impl.owns_arena == 0u) return;
    if (__atomic_load_n(&encoder->impl.sketch.par_ctx.in_flight, __ATOMIC_ACQUIRE) != 0u) return;
    const ocelot_allocator_t alloc_copy = encoder->impl.owned_alloc;
    void* const base = encoder->impl.workspace_base;
    encoder->impl.owns_arena = 0u;
    if (alloc_copy.free && base) {
        (alloc_copy.free)(alloc_copy.ctx, base);
    }
}

ocelot_status_t ocelot_sync_encoder_reset(
    ocelot_sync_encoder_t *encoder,
    const ocelot_sync_config_t *config,
    const ocelot_exec_t *exec)
{
    if (!encoder || !config) return OCELOT_INVALID_INPUT;
    if (__atomic_load_n(&encoder->impl.sketch.par_ctx.async_poisoned, __ATOMIC_ACQUIRE) != 0u ||
        __atomic_load_n(&encoder->impl.sketch.par_ctx.in_flight, __ATOMIC_ACQUIRE) != 0u) {
        return OCELOT_BAD_STATE;
    }
    if (ocelot::spans_overlap(encoder->impl.workspace_base, ocelot::kSyncHeaderArenaBytes, config, sizeof(*config)) ||
        (exec && ocelot::spans_overlap(encoder->impl.workspace_base, ocelot::kSyncHeaderArenaBytes, exec, sizeof(*exec)))) {
        return OCELOT_INVALID_INPUT;
    }

    const ocelot::OcelotKernelTable* kt = nullptr;
    const ocelot_status_t vst = ocelot::sync_validate_config(config, &kt);
    if (vst != OCELOT_OK) return vst;

    const ocelot_sync_config_t norm = normalize_sync_cfg(*config);
    ocelot::SyncArenaPlan plan{};
    if (!ocelot::sync_compute_arena_plan(norm, plan)) return OCELOT_INVALID_SIZE;
    if (encoder->impl.workspace_capacity < plan.enc_ws) return OCELOT_BUFFER_TOO_SMALL;
    if (ocelot::spans_overlap(encoder->impl.workspace_base, plan.enc_ws, config, sizeof(*config)) ||
        (exec && ocelot::spans_overlap(encoder->impl.workspace_base, plan.enc_ws, exec, sizeof(*exec))) ||
        (config->exporter_32 && ocelot::spans_overlap(encoder->impl.workspace_base, plan.enc_ws, config->exporter_32, 32u))) {
        return OCELOT_INVALID_INPUT;
    }

    ocelot_exec_t valid_exec{};
    const ocelot_status_t est = validate_and_copy_sync_exec(
        exec, ocelot::kSyncEncWorkerBytes, encoder->impl.workspace_base, plan.enc_ws, valid_exec);
    if (est != OCELOT_OK) return est;

    ocelot::OcelotSyncPrpCtx tmp_prp{};
    ocelot::sync_prp_init(tmp_prp, norm);

    encoder->impl.cfg             = norm;
    encoder->impl.cfg.exporter_32 = nullptr;
    encoder->impl.bound_exec      = valid_exec;
    encoder->impl.sketch.kt       = kt;
    encoder->impl.sketch.plan     = plan;
    encoder->impl.sketch.prp      = tmp_prp;
    ocelot::sync_bind_encoder_arena(encoder->impl);
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_ingest_batch(
    ocelot_sync_encoder_t *encoder,
    const void *keys,
    size_t key_count)
{
    if (!encoder) return OCELOT_INVALID_INPUT;
    if (encoder->impl.state != ocelot::SyncEncState::kBuilding) return OCELOT_BAD_STATE;
    if (key_count == 0u) return OCELOT_OK;
    if (!keys) return OCELOT_INVALID_INPUT;

    size_t span_b = 0u;
    if (!ocelot::sync_mul_checked(key_count, encoder->impl.cfg.key_bytes, span_b)) {
        return OCELOT_INVALID_SIZE;
    }
    if (ocelot::spans_overlap(keys, span_b, encoder->impl.workspace_base, encoder->impl.sketch.plan.enc_ws)) {
        return OCELOT_INVALID_INPUT;
    }
    if (encoder->impl.cfg.max_keys > 0u) {
        if (key_count > encoder->impl.cfg.max_keys ||
            encoder->impl.sketch.ingested_keys > encoder->impl.cfg.max_keys - key_count) {
            return OCELOT_CAPACITY;
        }
    }

    const uint32_t nt = encoder->impl.bound_exec.num_threads;
    if (nt > 1u && encoder->impl.bound_exec.thread_fn != nullptr) {
        const size_t req_sc = static_cast<size_t>(nt - 1u) * ocelot::kSyncEncWorkerBytes;
        if (ocelot::spans_overlap(keys, span_b, encoder->impl.bound_exec.scratch, req_sc)) {
            return OCELOT_INVALID_INPUT;
        }
        const ocelot_status_t st = ocelot::sync_ingest_keys_mt(
            encoder->impl.sketch,
            keys,
            key_count,
            nt,
            encoder->impl.bound_exec.thread_fn,
            encoder->impl.bound_exec.pool_ctx,
            encoder->impl.bound_exec.scratch,
            /*scratch_is_dec=*/false);
        if (st != OCELOT_OK) encoder->impl.state = ocelot::SyncEncState::kFailed;
        return st;
    }

    ocelot::sync_ingest_keys(encoder->impl.sketch, keys, key_count);
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_merge_partial(
    ocelot_sync_encoder_t *dst,
    const ocelot_sync_encoder_t *src)
{
    if (!dst || !src || dst == src) return OCELOT_INVALID_INPUT;
    if (dst->impl.state != ocelot::SyncEncState::kBuilding ||
        src->impl.state != ocelot::SyncEncState::kBuilding) {
        return OCELOT_BAD_STATE;
    }
    if (dst->impl.sketch.session_tag32 != src->impl.sketch.session_tag32 ||
        dst->impl.cfg.key_bytes != src->impl.cfg.key_bytes ||
        dst->impl.sketch.wire_flags != src->impl.sketch.wire_flags ||
        dst->impl.sketch.plan.D != src->impl.sketch.plan.D ||
        memcmp(dst->impl.sketch.prp.session_tag, src->impl.sketch.prp.session_tag, 16u) != 0) {
        return OCELOT_SESSION_MISMATCH;
    }
    if (dst->impl.cfg.max_keys > 0u) {
        if (src->impl.sketch.ingested_keys > dst->impl.cfg.max_keys ||
            dst->impl.sketch.ingested_keys > dst->impl.cfg.max_keys - src->impl.sketch.ingested_keys) {
            return OCELOT_CAPACITY;
        }
    }

    ocelot::SyncSketch&       dsk = dst->impl.sketch;
    const ocelot::SyncSketch& ssk = src->impl.sketch;

    dsk.accum.vtc0        += ssk.accum.vtc0;
    dsk.accum.vtc1        += ssk.accum.vtc1;
    dsk.accum.root_parity ^= ssk.accum.root_parity;
    dsk.accum.root_chk3   ^= ssk.accum.root_chk3;
    for (uint32_t m = 0u; m < dsk.prp.g_head; ++m) {
        dsk.accum.head_S[m] ^= ssk.accum.head_S[m];
    }
    const uint32_t pv = dsk.plan.P;
    const uint32_t s  = dsk.plan.s;
    for (uint32_t r = 0u; r < ocelot::kSyncP2DenseRows; ++r) {
        ocelot::sync_fast_xor_bytes(dsk.accum.dense_val[r].b, ssk.accum.dense_val[r].b, pv);
    }
    if (s != 0u) {
        for (uint32_t sr = 0u; sr < 88u; ++sr) {
            dsk.accum.dense_cnt[sr] = static_cast<uint8_t>((dsk.accum.dense_cnt[sr] + ssk.accum.dense_cnt[sr]) & 3u);
        }
    }

    const uint32_t n_p1_lf = 1u << dsk.plan.p1_depth;
    for (uint32_t t = 0u; t < 2u; ++t) {
        for (uint32_t i = 0u; i < n_p1_lf; ++i) {
            dsk.p1_leaves[t][i].s1_t ^= ssk.p1_leaves[t][i].s1_t;
            dsk.p1_leaves[t][i].s3   ^= ssk.p1_leaves[t][i].s3;
            dsk.p1_leaves[t][i].s5   ^= ssk.p1_leaves[t][i].s5;
            dsk.p1_leaves[t][i].chk3 ^= ssk.p1_leaves[t][i].chk3;
        }
    }

    for (uint32_t w = 0u; w < ocelot::kSyncP2DirtyWords; ++w) {
        uint64_t smask = ssk.p2_dirty[w];
        if (smask == 0ULL) continue;
        const uint64_t dmask = dsk.p2_dirty[w];
        dsk.p2_dirty[w] = dmask | smask;
        while (smask != 0ULL) {
            const uint32_t bit  = ocelot::sync_ctz64(smask);
            smask &= (smask - 1ULL);
            const size_t fidx = (static_cast<size_t>(w) << 6u) | bit;
            const uint8_t* const sp = ssk.p2_slots + fidx * pv;
            uint8_t* const       dp = dsk.p2_slots + fidx * pv;
            if (((dmask >> bit) & 1ULL) == 0ULL) {
                memcpy(dp, sp, pv);
                if (s != 0u) dsk.p2_cnt4[fidx] = ssk.p2_cnt4[fidx] & 3u;
            } else {
                ocelot::sync_fast_xor_bytes(dp, sp, pv);
                if (s != 0u) dsk.p2_cnt4[fidx] = static_cast<uint8_t>((dsk.p2_cnt4[fidx] + ssk.p2_cnt4[fidx]) & 3u);
            }
        }
    }

    dsk.ingested_keys += ssk.ingested_keys;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_emit_frame(
    ocelot_sync_encoder_t *encoder,
    void *frame_out,
    size_t frame_capacity,
    size_t *frame_bytes_out)
{
    if (!encoder || !frame_out || !frame_bytes_out) return OCELOT_INVALID_INPUT;
    const size_t eff_cap = (frame_capacity < encoder->impl.cfg.mtu_bytes)
                               ? frame_capacity
                               : static_cast<size_t>(encoder->impl.cfg.mtu_bytes);
    if (ocelot::spans_overlap(frame_out, eff_cap, frame_bytes_out, sizeof(*frame_bytes_out)) ||
        ocelot::spans_overlap(frame_out, eff_cap, encoder->impl.workspace_base, encoder->impl.sketch.plan.enc_ws) ||
        ocelot::spans_overlap(frame_bytes_out, sizeof(*frame_bytes_out), encoder->impl.workspace_base, encoder->impl.sketch.plan.enc_ws)) {
        return OCELOT_INVALID_INPUT;
    }

    const ocelot_status_t st = ocelot::sync_emit_frame(
        encoder->impl, static_cast<uint8_t*>(frame_out), frame_capacity);
    if (st == OCELOT_OK) {
        *frame_bytes_out = encoder->impl.last_emitted_bytes;
    }
    return st;
}

ocelot_status_t ocelot_sync_decoder_init(
    const ocelot_sync_config_t *config,
    void *workspace,
    size_t workspace_bytes,
    const ocelot_exec_t *exec,
    ocelot_sync_decoder_t **decoder_out)
{
    if (!config || !workspace || !decoder_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), decoder_out, sizeof(*decoder_out)) ||
        ocelot::spans_overlap(workspace, workspace_bytes, decoder_out, sizeof(*decoder_out)) ||
        (exec && ocelot::spans_overlap(exec, sizeof(*exec), decoder_out, sizeof(*decoder_out)))) {
        return OCELOT_INVALID_INPUT;
    }
    if (!is_aligned64(workspace)) {
        *decoder_out = nullptr;
        return OCELOT_UNALIGNED_ARENA;
    }

    const ocelot::OcelotKernelTable* kt = nullptr;
    const ocelot_status_t vst = ocelot::sync_validate_config(config, &kt);
    if (vst != OCELOT_OK) {
        *decoder_out = nullptr;
        return vst;
    }
    if (config->orientation == static_cast<uint8_t>(OCELOT_ORIENT_MEMBER_INDEX) &&
        config->storage == static_cast<uint8_t>(OCELOT_STORAGE_NONE)) {
        *decoder_out = nullptr;
        return OCELOT_INVALID_INPUT;
    }

    const ocelot_sync_config_t norm = normalize_sync_cfg(*config);
    ocelot::SyncArenaPlan plan{};
    if (!ocelot::sync_compute_arena_plan(norm, plan)) {
        *decoder_out = nullptr;
        return OCELOT_INVALID_SIZE;
    }
    if (workspace_bytes < plan.dec_ws) {
        *decoder_out = nullptr;
        return OCELOT_BUFFER_TOO_SMALL;
    }
    if (ocelot::spans_overlap(workspace, plan.dec_ws, config, sizeof(*config)) ||
        (exec && ocelot::spans_overlap(workspace, plan.dec_ws, exec, sizeof(*exec))) ||
        (config->exporter_32 && ocelot::spans_overlap(workspace, plan.dec_ws, config->exporter_32, 32u))) {
        *decoder_out = nullptr;
        return OCELOT_INVALID_INPUT;
    }

    ocelot_exec_t valid_exec{};
    const ocelot_status_t est = validate_and_copy_sync_exec(
        exec, ocelot::kSyncDecWorkerBytes, workspace, plan.dec_ws, valid_exec);
    if (est != OCELOT_OK) {
        *decoder_out = nullptr;
        return est;
    }

    uint64_t sk0 = 0ULL, sk1 = 0ULL;
    if (plan.idx_cap > 0u && !ocelot::ocelot_next_local_hash_salt(sk0, sk1, nullptr)) {
        *decoder_out = nullptr;
        return OCELOT_BAD_STATE;
    }

    ocelot::OcelotSyncPrpCtx tmp_prp{};
    ocelot::sync_prp_init(tmp_prp, norm);

    ocelot_sync_decoder_t* const h = static_cast<ocelot_sync_decoder_t*>(workspace);
    memset(h, 0, sizeof(*h));
    h->impl.cfg                = norm;
    h->impl.cfg.exporter_32    = nullptr;
    h->impl.bound_exec         = valid_exec;
    h->impl.owns_arena         = 0u;
    h->impl.workspace_base     = static_cast<uint8_t*>(workspace);
    h->impl.workspace_capacity = workspace_bytes;
    h->impl.sketch.kt          = kt;
    h->impl.sketch.plan        = plan;
    h->impl.sketch.prp         = tmp_prp;

    (void)ocelot::sync_bind_decoder_arena(h->impl, sk0, sk1);
    *decoder_out = h;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_decoder_create(
    const ocelot_sync_config_t *config,
    const ocelot_allocator_t *alloc,
    const ocelot_exec_t *exec,
    ocelot_sync_decoder_t **decoder_out)
{
    if (!config || !alloc || !alloc->alloc || !alloc->free || !decoder_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), decoder_out, sizeof(*decoder_out)) ||
        ocelot::spans_overlap(alloc, sizeof(*alloc), decoder_out, sizeof(*decoder_out)) ||
        (exec && ocelot::spans_overlap(exec, sizeof(*exec), decoder_out, sizeof(*decoder_out)))) {
        return OCELOT_INVALID_INPUT;
    }

    ocelot_sync_plan_t plan{};
    const uint32_t req_nt = (exec && exec->num_threads > 1u) ? exec->num_threads : 1u;
    const ocelot_status_t pst = ocelot_sync_plan(config, req_nt, &plan);
    if (pst != OCELOT_OK) {
        *decoder_out = nullptr;
        return pst;
    }
    const ocelot_allocator_t alloc_copy = *alloc;
    void* mem = (alloc_copy.alloc)(alloc_copy.ctx, plan.decoder_workspace_bytes, OCELOT_WORKSPACE_ALIGNMENT);
    if (!mem) {
        *decoder_out = nullptr;
        return OCELOT_CAPACITY;
    }
    ocelot_sync_decoder_t* dec = nullptr;
    const ocelot_status_t ist = ocelot_sync_decoder_init(
        config, mem, plan.decoder_workspace_bytes, exec, &dec);
    if (ist != OCELOT_OK) {
        (alloc_copy.free)(alloc_copy.ctx, mem);
        *decoder_out = nullptr;
        return ist;
    }
    dec->impl.owned_alloc = alloc_copy;
    dec->impl.owns_arena  = 1u;
    *decoder_out          = dec;
    return OCELOT_OK;
}

void ocelot_sync_decoder_destroy(ocelot_sync_decoder_t *decoder) {
    if (!decoder || decoder->impl.owns_arena == 0u) return;
    if (__atomic_load_n(&decoder->impl.sketch.par_ctx.in_flight, __ATOMIC_ACQUIRE) != 0u) return;
    const ocelot_allocator_t alloc_copy = decoder->impl.owned_alloc;
    void* const base = decoder->impl.workspace_base;
    decoder->impl.owns_arena = 0u;
    if (alloc_copy.free && base) {
        (alloc_copy.free)(alloc_copy.ctx, base);
    }
}

ocelot_status_t ocelot_sync_decoder_reset(
    ocelot_sync_decoder_t *decoder,
    const ocelot_sync_config_t *config,
    const ocelot_exec_t *exec)
{
    if (!decoder || !config) return OCELOT_INVALID_INPUT;
    if (__atomic_load_n(&decoder->impl.sketch.par_ctx.async_poisoned, __ATOMIC_ACQUIRE) != 0u ||
        __atomic_load_n(&decoder->impl.sketch.par_ctx.in_flight, __ATOMIC_ACQUIRE) != 0u) {
        return OCELOT_BAD_STATE;
    }
    if (ocelot::spans_overlap(decoder->impl.workspace_base, ocelot::kSyncHeaderArenaBytes, config, sizeof(*config)) ||
        (exec && ocelot::spans_overlap(decoder->impl.workspace_base, ocelot::kSyncHeaderArenaBytes, exec, sizeof(*exec)))) {
        return OCELOT_INVALID_INPUT;
    }

    const ocelot::OcelotKernelTable* kt = nullptr;
    const ocelot_status_t vst = ocelot::sync_validate_config(config, &kt);
    if (vst != OCELOT_OK) return vst;
    if (config->orientation == static_cast<uint8_t>(OCELOT_ORIENT_MEMBER_INDEX) &&
        config->storage == static_cast<uint8_t>(OCELOT_STORAGE_NONE)) {
        return OCELOT_INVALID_INPUT;
    }

    const ocelot_sync_config_t norm = normalize_sync_cfg(*config);
    ocelot::SyncArenaPlan plan{};
    if (!ocelot::sync_compute_arena_plan(norm, plan)) return OCELOT_INVALID_SIZE;
    if (decoder->impl.workspace_capacity < plan.dec_ws) return OCELOT_BUFFER_TOO_SMALL;
    if (ocelot::spans_overlap(decoder->impl.workspace_base, plan.dec_ws, config, sizeof(*config)) ||
        (exec && ocelot::spans_overlap(decoder->impl.workspace_base, plan.dec_ws, exec, sizeof(*exec))) ||
        (config->exporter_32 && ocelot::spans_overlap(decoder->impl.workspace_base, plan.dec_ws, config->exporter_32, 32u))) {
        return OCELOT_INVALID_INPUT;
    }

    ocelot_exec_t valid_exec{};
    const ocelot_status_t est = validate_and_copy_sync_exec(
        exec, ocelot::kSyncDecWorkerBytes, decoder->impl.workspace_base, plan.dec_ws, valid_exec);
    if (est != OCELOT_OK) return est;

    uint64_t sk0 = 0ULL, sk1 = 0ULL;
    if (plan.idx_cap > 0u && !ocelot::ocelot_next_local_hash_salt(sk0, sk1, nullptr)) {
        return OCELOT_BAD_STATE;
    }

    ocelot::OcelotSyncPrpCtx tmp_prp{};
    ocelot::sync_prp_init(tmp_prp, norm);

    decoder->impl.cfg             = norm;
    decoder->impl.cfg.exporter_32 = nullptr;
    decoder->impl.bound_exec      = valid_exec;
    decoder->impl.sketch.kt       = kt;
    decoder->impl.sketch.plan     = plan;
    decoder->impl.sketch.prp      = tmp_prp;
    (void)ocelot::sync_bind_decoder_arena(decoder->impl, sk0, sk1);
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_decoder_ingest_local_batch(
    ocelot_sync_decoder_t *decoder,
    const void *keys,
    size_t key_count)
{
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (decoder->impl.state != ocelot::SyncDecState::kLocalBuilding) return OCELOT_BAD_STATE;
    if (decoder->impl.cfg.storage == static_cast<uint8_t>(OCELOT_STORAGE_SORTED_VIEW)) {
        return OCELOT_BAD_STATE;
    }
    if (key_count == 0u) return OCELOT_OK;
    if (!keys) return OCELOT_INVALID_INPUT;

    size_t span_b = 0u;
    if (!ocelot::sync_mul_checked(key_count, decoder->impl.cfg.key_bytes, span_b)) {
        return OCELOT_INVALID_SIZE;
    }
    if (ocelot::spans_overlap(keys, span_b, decoder->impl.workspace_base, decoder->impl.sketch.plan.dec_ws)) {
        return OCELOT_INVALID_INPUT;
    }

    const uint32_t nt = decoder->impl.bound_exec.num_threads;
    const bool use_mt = (nt > 1u && decoder->impl.bound_exec.thread_fn != nullptr);
    if (use_mt) {
        const size_t req_sc = static_cast<size_t>(nt - 1u) * ocelot::kSyncDecWorkerBytes;
        if (ocelot::spans_overlap(keys, span_b, decoder->impl.bound_exec.scratch, req_sc)) {
            return OCELOT_INVALID_INPUT;
        }
    }

    if (decoder->impl.cfg.storage == static_cast<uint8_t>(OCELOT_STORAGE_OWNED_INDEX)) {
        ocelot_status_t ist = OCELOT_OK;
        if (use_mt) {
            ist = decoder->impl.owned_index.insert_batch_transactional_mt(
                static_cast<const uint8_t*>(keys),
                key_count,
                decoder->impl.sketch.ingested_keys,
                decoder->impl.sketch.par_ctx,
                nt,
                decoder->impl.bound_exec.thread_fn,
                decoder->impl.bound_exec.pool_ctx,
                decoder->impl.worker0);
            if (ist == OCELOT_BAD_STATE) {
                decoder->impl.state = ocelot::SyncDecState::kFailed;
                return ist;
            }
        } else {
            ist = decoder->impl.owned_index.insert_batch_transactional(
                static_cast<const uint8_t*>(keys), key_count, decoder->impl.sketch.ingested_keys);
        }
        if (ist != OCELOT_OK) {
            if (ist == OCELOT_CORRUPT || ist == OCELOT_BAD_STATE) {
                decoder->impl.state = ocelot::SyncDecState::kFailed;
            }
            return ist;
        }
    } else if (decoder->impl.cfg.max_keys > 0u) {
        if (key_count > decoder->impl.cfg.max_keys ||
            decoder->impl.sketch.ingested_keys > decoder->impl.cfg.max_keys - key_count) {
            return OCELOT_CAPACITY;
        }
    }

    if (use_mt) {
        const ocelot_status_t st = ocelot::sync_ingest_keys_mt(
            decoder->impl.sketch,
            keys,
            key_count,
            nt,
            decoder->impl.bound_exec.thread_fn,
            decoder->impl.bound_exec.pool_ctx,
            decoder->impl.bound_exec.scratch,
            /*scratch_is_dec=*/true);
        if (st != OCELOT_OK) decoder->impl.state = ocelot::SyncDecState::kFailed;
        return st;
    }

    ocelot::sync_ingest_keys(decoder->impl.sketch, keys, key_count);
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_decoder_set_sorted_local(
    ocelot_sync_decoder_t *decoder,
    const void *sorted_keys,
    size_t key_count)
{
    if (!decoder) return OCELOT_INVALID_INPUT;
    ocelot::SyncDecoder& dec = decoder->impl;
    if (dec.state != ocelot::SyncDecState::kLocalBuilding) return OCELOT_BAD_STATE;
    if (dec.cfg.storage != static_cast<uint8_t>(OCELOT_STORAGE_SORTED_VIEW)) return OCELOT_BAD_STATE;
    if (dec.sorted_local_bound != 0u) return OCELOT_BAD_STATE;

    if (key_count > 0u && !sorted_keys) return OCELOT_INVALID_INPUT;
    size_t span_b = 0u;
    if (!ocelot::sync_mul_checked(key_count, dec.cfg.key_bytes, span_b)) {
        return OCELOT_INVALID_SIZE;
    }
    if (key_count > 0u &&
        ocelot::spans_overlap(sorted_keys, span_b, dec.workspace_base, dec.sketch.plan.dec_ws)) {
        return OCELOT_INVALID_INPUT;
    }
    if (dec.cfg.max_keys > 0u && key_count > dec.cfg.max_keys) {
        return OCELOT_CAPACITY;
    }

    const uint32_t nt = dec.bound_exec.num_threads;
    const bool use_mt = (nt > 1u && dec.bound_exec.thread_fn != nullptr);
    if (use_mt && key_count > 0u) {
        const size_t req_sc = static_cast<size_t>(nt - 1u) * ocelot::kSyncDecWorkerBytes;
        if (ocelot::spans_overlap(sorted_keys, span_b, dec.bound_exec.scratch, req_sc)) {
            return OCELOT_INVALID_INPUT;
        }
    }

    if (key_count >= 2u) {
        SyncBorrowValidateCtx bctx{static_cast<const uint8_t*>(sorted_keys), key_count, dec.cfg.key_bytes, {0}};
        if (use_mt && key_count >= 4096u) {
            const ocelot_status_t pst = ocelot::sync_run_parallel(
                dec.sketch.par_ctx, nt, dec.bound_exec.thread_fn, dec.bound_exec.pool_ctx,
                &sync_borrow_validate_worker, &bctx);
            if (pst != OCELOT_OK) {
                dec.state = ocelot::SyncDecState::kFailed;
                return pst;
            }
            dec.validated_thread_fn   = dec.bound_exec.thread_fn;
            dec.validated_pool_ctx    = dec.bound_exec.pool_ctx;
            dec.validated_num_threads = nt;
        } else {
            sync_borrow_validate_worker(&bctx, 0u, 1u);
        }
        bool saw_dup = false;
        const uint32_t chk_w = (use_mt && key_count >= 4096u) ? nt : 1u;
        for (uint32_t w = 0u; w < chk_w; ++w) {
            if (bctx.err[w] == 2u) return OCELOT_INVALID_INPUT;
            if (bctx.err[w] == 1u) saw_dup = true;
        }
        if (saw_dup) return OCELOT_DUPLICATE_KEY;
    }

    if (key_count > 0u) {
        if (use_mt) {
            const ocelot_status_t st = ocelot::sync_ingest_keys_mt(
                dec.sketch,
                sorted_keys,
                key_count,
                nt,
                dec.bound_exec.thread_fn,
                dec.bound_exec.pool_ctx,
                dec.bound_exec.scratch,
                /*scratch_is_dec=*/true);
            if (st != OCELOT_OK) {
                dec.state = ocelot::SyncDecState::kFailed;
                return st;
            }
            dec.validated_thread_fn   = dec.bound_exec.thread_fn;
            dec.validated_pool_ctx    = dec.bound_exec.pool_ctx;
            dec.validated_num_threads = nt;
        } else {
            ocelot::sync_ingest_keys(dec.sketch, sorted_keys, key_count);
        }
    }

    dec.validated_sorted_keys  = (key_count > 0u) ? sorted_keys : nullptr;
    dec.validated_sorted_count = key_count;
    dec.sorted_local_bound     = 1u;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_decoder_ingest_frame(
    ocelot_sync_decoder_t *decoder,
    const void *frame,
    size_t frame_bytes)
{
    if (!decoder || !frame) return OCELOT_INVALID_INPUT;
    if (decoder->impl.state != ocelot::SyncDecState::kLocalBuilding &&
        decoder->impl.state != ocelot::SyncDecState::kReceiving) {
        return OCELOT_BAD_STATE;
    }
    if (ocelot::spans_overlap(frame, frame_bytes, decoder->impl.workspace_base, decoder->impl.sketch.plan.dec_ws)) {
        return OCELOT_INVALID_INPUT;
    }
    if (decoder->impl.bound_exec.num_threads > 1u && decoder->impl.bound_exec.scratch) {
        const size_t req_sc = static_cast<size_t>(decoder->impl.bound_exec.num_threads - 1u) * ocelot::kSyncDecWorkerBytes;
        if (ocelot::spans_overlap(frame, frame_bytes, decoder->impl.bound_exec.scratch, req_sc)) {
            return OCELOT_INVALID_INPUT;
        }
    }
    return ocelot::sync_consume_frame(decoder->impl, static_cast<const uint8_t*>(frame), frame_bytes);
}

ocelot_status_t ocelot_sync_decoder_poll(
    ocelot_sync_decoder_t *decoder,
    ocelot_progress_t *progress_out)
{
    if (!decoder || !progress_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(progress_out, sizeof(*progress_out),
                              decoder->impl.workspace_base, decoder->impl.sketch.plan.dec_ws)) {
        return OCELOT_INVALID_INPUT;
    }
    if (decoder->impl.bound_exec.num_threads > 1u && decoder->impl.bound_exec.scratch) {
        const size_t req_sc = static_cast<size_t>(decoder->impl.bound_exec.num_threads - 1u) * ocelot::kSyncDecWorkerBytes;
        if (ocelot::spans_overlap(progress_out, sizeof(*progress_out), decoder->impl.bound_exec.scratch, req_sc)) {
            return OCELOT_INVALID_INPUT;
        }
    }

    const ocelot_status_t st = sync_decode_step(decoder->impl);
    if (st == OCELOT_OK) {
        progress_out->kind         = OCELOT_PROGRESS_VERIFIED;
        progress_out->remote_count = decoder->impl.verified_remote_count;
        progress_out->local_count  = decoder->impl.verified_local_count;
        return OCELOT_OK;
    }
    if (st == OCELOT_NEED_MORE) {
        progress_out->kind         = OCELOT_PROGRESS_NEED_INPUT;
        progress_out->remote_count = 0u;
        progress_out->local_count  = 0u;
        return OCELOT_OK;
    }
    return st;
}

ocelot_status_t ocelot_sync_decoder_diff_view(
    const ocelot_sync_decoder_t *decoder,
    ocelot_diff_view_t *view_out)
{
    if (!decoder || !view_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(view_out, sizeof(*view_out),
                              decoder->impl.workspace_base, decoder->impl.sketch.plan.dec_ws)) {
        return OCELOT_INVALID_INPUT;
    }
    if (decoder->impl.state != ocelot::SyncDecState::kVerified) return OCELOT_BAD_STATE;

    ocelot_diff_view_t v{};
    v.remote_only.data      = (decoder->impl.verified_remote_count > 0u) ? decoder->impl.verified_remote_keys : nullptr;
    v.remote_only.count     = decoder->impl.verified_remote_count;
    v.remote_only.key_bytes = decoder->impl.cfg.key_bytes;
    v.local_only.data       = (decoder->impl.verified_local_count > 0u) ? decoder->impl.verified_local_keys : nullptr;
    v.local_only.count      = decoder->impl.verified_local_count;
    v.local_only.key_bytes  = decoder->impl.cfg.key_bytes;
    *view_out = v;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_decoder_extract_diff(
    const ocelot_sync_decoder_t *decoder,
    void *remote_only_keys,
    size_t remote_only_capacity,
    void *local_only_keys,
    size_t local_only_capacity,
    size_t *remote_count_out,
    size_t *local_count_out)
{
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (remote_count_out && local_count_out &&
        ocelot::spans_overlap(remote_count_out, sizeof(*remote_count_out), local_count_out, sizeof(*local_count_out))) {
        return OCELOT_INVALID_INPUT;
    }
    if ((remote_count_out && ocelot::spans_overlap(remote_count_out, sizeof(*remote_count_out),
                                                   decoder->impl.workspace_base, decoder->impl.sketch.plan.dec_ws)) ||
        (local_count_out && ocelot::spans_overlap(local_count_out, sizeof(*local_count_out),
                                                  decoder->impl.workspace_base, decoder->impl.sketch.plan.dec_ws))) {
        return OCELOT_INVALID_INPUT;
    }
    if (decoder->impl.state != ocelot::SyncDecState::kVerified) return OCELOT_BAD_STATE;

    const size_t n_rem = decoder->impl.verified_remote_count;
    const size_t n_loc = decoder->impl.verified_local_count;
    const size_t kb    = decoder->impl.cfg.key_bytes;

    if (remote_only_capacity < n_rem || local_only_capacity < n_loc) {
        return OCELOT_BUFFER_TOO_SMALL;
    }
    if ((n_rem > 0u && !remote_only_keys) || (n_loc > 0u && !local_only_keys)) {
        return OCELOT_INVALID_INPUT;
    }

    size_t rem_bytes = 0u, loc_bytes = 0u;
    if (!ocelot::sync_mul_checked(n_rem, kb, rem_bytes) ||
        !ocelot::sync_mul_checked(n_loc, kb, loc_bytes)) {
        return OCELOT_INVALID_SIZE;
    }

    if ((n_rem > 0u && n_loc > 0u && ocelot::spans_overlap(remote_only_keys, rem_bytes, local_only_keys, loc_bytes)) ||
        (n_rem > 0u && ocelot::spans_overlap(remote_only_keys, rem_bytes, decoder->impl.workspace_base, decoder->impl.sketch.plan.dec_ws)) ||
        (n_loc > 0u && ocelot::spans_overlap(local_only_keys, loc_bytes, decoder->impl.workspace_base, decoder->impl.sketch.plan.dec_ws)) ||
        (remote_count_out && ocelot::spans_overlap(remote_count_out, sizeof(*remote_count_out), remote_only_keys, rem_bytes)) ||
        (remote_count_out && ocelot::spans_overlap(remote_count_out, sizeof(*remote_count_out), local_only_keys, loc_bytes)) ||
        (local_count_out && ocelot::spans_overlap(local_count_out, sizeof(*local_count_out), remote_only_keys, rem_bytes)) ||
        (local_count_out && ocelot::spans_overlap(local_count_out, sizeof(*local_count_out), local_only_keys, loc_bytes))) {
        return OCELOT_INVALID_INPUT;
    }

    if (n_rem > 0u) memcpy(remote_only_keys, decoder->impl.verified_remote_keys, rem_bytes);
    if (n_loc > 0u) memcpy(local_only_keys,  decoder->impl.verified_local_keys,  loc_bytes);
    if (remote_count_out) *remote_count_out = n_rem;
    if (local_count_out)  *local_count_out  = n_loc;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_wire_header_decode(
    const void *frame,
    size_t frame_bytes,
    ocelot_sync_wire_header_t *header_out)
{
    if (!frame || !header_out) return OCELOT_INVALID_INPUT;
    const size_t pre_chk = (frame_bytes < OCELOT_SYNC_WIRE_HEADER_BYTES) ? frame_bytes : OCELOT_SYNC_WIRE_HEADER_BYTES;
    if (ocelot::spans_overlap(frame, pre_chk, header_out, sizeof(*header_out))) {
        return OCELOT_INVALID_INPUT;
    }
    if (frame_bytes < 4u) return OCELOT_INCOMPLETE;

    const uint8_t* const in = static_cast<const uint8_t*>(frame);
    const uint32_t magic = ocelot::sync_core_load_le32(in + 0u);
    if (magic != OCELOT_SYNC_WIRE_MAGIC) return OCELOT_CORRUPT;
    if (frame_bytes < OCELOT_SYNC_WIRE_HEADER_BYTES) return OCELOT_INCOMPLETE;

    ocelot_sync_wire_header_t tmp{};
    tmp.magic         = magic;
    tmp.version_major = in[4];
    tmp.version_minor = in[5];
    tmp.key_bytes     = in[6];
    tmp.flags         = in[7];
    tmp.session_tag32 = ocelot::sync_core_load_le32(in +  8u);
    tmp.frame_seq     = ocelot::sync_core_load_le16(in + 12u);
    tmp.bit_len       = ocelot::sync_core_load_le16(in + 14u);

    if (tmp.version_major != OCELOT_SYNC_WIRE_MAJOR ||
        tmp.version_minor != OCELOT_SYNC_WIRE_MINOR) {
        return OCELOT_UNSUPPORTED_VERSION;
    }
    if (tmp.key_bytes != 8u && tmp.key_bytes != 16u && tmp.key_bytes != 32u) {
        return OCELOT_CORRUPT;
    }
    if ((tmp.flags >> OCELOT_SYNC_WIRE_TIER_SHIFT) >= ocelot::kSyncMaxDiffTiers) {
        return OCELOT_CORRUPT;
    }
    if (tmp.bit_len == 0u) return OCELOT_CORRUPT;

    const size_t hf            = (tmp.frame_seq == 0u) ? 32u : 16u;
    const size_t payload_bytes = (static_cast<size_t>(tmp.bit_len) + 7u) >> 3u;
    const size_t expected_len  = hf + payload_bytes;
    if (expected_len > OCELOT_SYNC_MAX_MTU) return OCELOT_CORRUPT;

    if (ocelot::spans_overlap(frame, (frame_bytes < expected_len) ? frame_bytes : expected_len,
                              header_out, sizeof(*header_out))) {
        return OCELOT_INVALID_INPUT;
    }
    if (frame_bytes < expected_len) return OCELOT_INCOMPLETE;
    if (frame_bytes > expected_len) return OCELOT_CORRUPT;

    const uint32_t tail_bits = static_cast<uint32_t>(tmp.bit_len) & 7u;
    if (tail_bits != 0u) {
        if ((in[expected_len - 1u] >> tail_bits) != 0u) {
            return OCELOT_CORRUPT;
        }
    }

    *header_out = tmp;
    return OCELOT_OK;
}

} // extern "C"

OCELOT_SWIFTPM_BASELINE_END
