/*
 * Ocelot Wave 2 (`OCSY` 1.0) Public 22-Function C99 API (`OCELOT_1.0`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Baseline C++20 ONLY: zero SIMD intrinsics, zero floats, zero heap allocations.
 */

#include "ocelot_core_internal.hpp"
#include "../internal/ocelot_sync_internal.hpp"

namespace {

static inline bool is_aligned64(const void* ptr) noexcept {
    return (reinterpret_cast<uintptr_t>(ptr) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) == 0u;
}

static void sync_stage2a_par_worker(void* raw, uint32_t wid, uint32_t nw) noexcept {
    ocelot::SyncDecoder& dec = *static_cast<ocelot::SyncDecoder*>(raw);
    const uint32_t gb = (ocelot::kSyncP2Groups * wid) / nw;
    const uint32_t ge = (ocelot::kSyncP2Groups * (wid + 1u)) / nw;
    if (gb < ge) {
        (void)ocelot::sync_build_local(dec, gb, ge);
    }
}

static void sync_replay_plane1(ocelot::SyncDecoder& dec) noexcept {
    if (dec.p1_initialized != 0u && dec.p1.rollbacks_used > dec.session_rollbacks_used) {
        dec.session_rollbacks_used = dec.p1.rollbacks_used;
    }
    ocelot::sync_bind_plane1_overlay(dec);
    ocelot::sync_p1_init_state(dec);
    dec.p1_initialized = 1u;
    for (uint32_t k = 1u; k <= dec.wire_head_rx; ++k) {
        ocelot::sync_p1_ingest_head_moment(
            dec, k, dec.wire_head_S[k - 1u],
            (k == 1u) ? dec.wire_root_parity : 0u,
            (k == 1u) ? dec.wire_root_chk3   : 0u);
    }
    dec.ingested_p1_split = 0u;
}

static ocelot_status_t sync_try_plane2_and_commit(
    ocelot::SyncDecoder& dec,
    bool stream_exhausted) noexcept
{
    dec.last_p2_try_r = dec.parse_p2_r;
    dec.last_fail_nullity_cap = 0u;
    dec.last_fail_commit_corrupt = 0u;
    ocelot::sync_bind_plane2_overlay(dec);
    if (!ocelot::sync_p2_prepare_groups(dec, stream_exhausted)) {
        if (dec.prepare_stage2a_err == ocelot::kSyncS2aHardCap ||
            (dec.prepare_stage2a_err == ocelot::kSyncS2aNullityCap && stream_exhausted)) {
            dec.state = ocelot::SyncDecState::kFailed;
            return OCELOT_CAPACITY;
        }
        if (dec.prepare_stage2a_err == ocelot::kSyncS2aNullityCap) {
            dec.last_fail_nullity_cap = 1u;
        }
        dec.min_useful_p2_r = dec.parse_p2_r + ((dec.p2.rank_deficit > 0u) ? dec.p2.rank_deficit : 1u);
        return OCELOT_NEED_MORE;
    }

    if (dec.p2.d_items > 0u) {
        const uint32_t nw = dec.active_threads;
        uint32_t eff_nw = 1u;
        if (nw > 1u && dec.p2.d_items >= 512u && dec.active_thread_fn != nullptr) {
            eff_nw = nw;
            for (uint32_t w = 0u; w < nw; ++w) {
                const uint32_t gb = (ocelot::kSyncP2Groups * w) / nw;
                const uint32_t ge = (ocelot::kSyncP2Groups * (w + 1u)) / nw;
                for (uint32_t g = gb; g < ge; ++g) dec.group_worker_id[g] = w;
            }
            const ocelot_status_t pst = ocelot::sync_run_parallel(
                dec.sketch.par_ctx, nw, dec.active_thread_fn, dec.active_pool_ctx, &sync_stage2a_par_worker, &dec);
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
            dec.state = ocelot::SyncDecState::kFailed;
            return OCELOT_CAPACITY;
        }
        auto set_min_useful = [&dec]() noexcept {
            const uint32_t def = (dec.p2.rank_deficit > 0u) ? dec.p2.rank_deficit : 1u;
            dec.min_useful_p2_r = dec.parse_p2_r + def;
        };
        if (s2a_err == ocelot::kSyncS2aNullityCap) {
            uint32_t nd = 0u;
            for (uint32_t g = 0u; g < ocelot::kSyncP2Groups; ++g) {
                if (dec.p2.grp_nullity[g] > 256u) nd += (dec.p2.grp_nullity[g] - 256u);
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

static ocelot_status_t sync_decode_common(
    ocelot::SyncDecoder& dec,
    const void* sorted_local_keys,
    size_t sorted_local_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void* pool_ctx,
    void* scratch,
    size_t scratch_bytes) noexcept
{
    if (dec.state == ocelot::SyncDecState::kVerified) return OCELOT_OK;
    if (dec.state != ocelot::SyncDecState::kReceiving) return OCELOT_BAD_STATE;

    const bool borrow_mode = (dec.cfg.max_keys > 0u) &&
                             ((dec.cfg.flags & OCELOT_SYNC_FLAG_BORROW_SORTED) != 0u);
    if (!borrow_mode) {
        if (sorted_local_keys != nullptr || sorted_local_count != 0u) {
            return OCELOT_INVALID_INPUT;
        }
    } else {
        if (sorted_local_count != dec.sketch.ingested_keys) {
            return OCELOT_INVALID_INPUT;
        }
        if (sorted_local_count > 0u) {
            if (!sorted_local_keys) return OCELOT_INVALID_INPUT;
            size_t span_b = 0u;
            if (!ocelot::sync_mul_checked(sorted_local_count, dec.cfg.key_bytes, span_b)) {
                return OCELOT_INVALID_SIZE;
            }
            if (ocelot::spans_overlap(sorted_local_keys, span_b, dec.workspace_base, dec.sketch.plan.dec_ws)) {
                return OCELOT_INVALID_INPUT;
            }
        }
    }

    if (num_threads == 0u || num_threads > OCELOT_SYNC_MAX_THREADS) {
        return OCELOT_INVALID_INPUT;
    }
    if (num_threads > 1u) {
        if (!thread_fn || !scratch) return OCELOT_INVALID_INPUT;
        if (!is_aligned64(scratch)) return OCELOT_UNALIGNED_ARENA;
        const size_t req_sc = static_cast<size_t>(num_threads - 1u) * ocelot::kSyncDecWorkerBytes;
        if (scratch_bytes < req_sc) return OCELOT_BUFFER_TOO_SMALL;
        if (ocelot::spans_overlap(scratch, req_sc, dec.workspace_base, dec.sketch.plan.dec_ws)) {
            return OCELOT_INVALID_INPUT;
        }
        if (borrow_mode && sorted_local_count > 0u) {
            if (ocelot::spans_overlap(scratch, req_sc, sorted_local_keys, sorted_local_count * dec.cfg.key_bytes)) {
                return OCELOT_INVALID_INPUT;
            }
        }
    }

    bool pool_ran_now = false;
    if (borrow_mode && sorted_local_count > 1u &&
        (dec.validated_sorted_keys != sorted_local_keys || dec.validated_sorted_count != sorted_local_count)) {
        struct BorrowSortCheckCtx {
            const uint8_t* sk;
            size_t         n;
            uint32_t       kb;
            uint32_t       err[OCELOT_SYNC_MAX_THREADS];
        } bctx{static_cast<const uint8_t*>(sorted_local_keys), sorted_local_count, dec.cfg.key_bytes, {0}};

        auto check_slice = [](void* raw, uint32_t wid, uint32_t nw) noexcept {
            BorrowSortCheckCtx* const c = static_cast<BorrowSortCheckCtx*>(raw);
            const size_t beg = (wid == 0u) ? 1u : ((c->n * wid) / nw);
            const size_t end = (c->n * (wid + 1u)) / nw;
            if (beg >= end || beg == 0u) return;
            const uint8_t* const sk = c->sk;
            const uint32_t kb = c->kb;
            auto load_be64 = [](const uint8_t* p) noexcept -> uint64_t {
                uint64_t v = 0ULL;
                memcpy(&v, p, 8u);
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
                return __builtin_bswap64(v);
#else
                return v;
#endif
            };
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
        };

        if (num_threads > 1u && sorted_local_count >= 4096u) {
            const ocelot_status_t pst = ocelot::sync_run_parallel(
                dec.sketch.par_ctx, num_threads, thread_fn, pool_ctx, check_slice, &bctx);
            if (pst != OCELOT_OK) {
                dec.state = ocelot::SyncDecState::kFailed;
                return pst;
            }
            pool_ran_now = true;
            dec.validated_thread_fn   = thread_fn;
            dec.validated_pool_ctx    = pool_ctx;
            dec.validated_num_threads = num_threads;
        } else {
            check_slice(&bctx, 0u, 1u);
        }
        bool saw_dup = false;
        for (uint32_t w = 0u; w < num_threads; ++w) {
            if (bctx.err[w] == 2u) return OCELOT_INVALID_INPUT;
            if (bctx.err[w] == 1u) saw_dup = true;
        }
        if (saw_dup) return OCELOT_DUPLICATE_KEY;
        dec.validated_sorted_keys  = sorted_local_keys;
        dec.validated_sorted_count = sorted_local_count;
    }

    if (num_threads > 1u && !pool_ran_now &&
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

    dec.borrowed_sorted_keys  = borrow_mode ? static_cast<const uint8_t*>(sorted_local_keys) : nullptr;
    dec.borrowed_sorted_count = borrow_mode ? sorted_local_count : 0u;
    dec.active_threads        = num_threads;
    dec.active_thread_fn      = (num_threads > 1u) ? thread_fn : nullptr;
    dec.active_pool_ctx       = (num_threads > 1u) ? pool_ctx  : nullptr;
    dec.ext_workers           = (num_threads > 1u) ? static_cast<ocelot::SyncDecWorkerScratch*>(scratch) : nullptr;

    const bool stream_exhausted = (dec.rx_bits_total >= dec.max_stream_bits);

    if (dec.have_cached_locs != 0u) {
        if (dec.last_fail_commit_corrupt != 0u) {
            dec.have_cached_locs = 0u;
            dec.min_useful_p2_r  = 0u;
        } else {
            if (!stream_exhausted && dec.parse_p2_r < dec.min_useful_p2_r) {
                return OCELOT_NEED_MORE;
            }
            if (dec.parse_p2_r != dec.last_p2_try_r || stream_exhausted) {
                const ocelot_status_t st = sync_try_plane2_and_commit(dec, stream_exhausted);
                if (st == OCELOT_OK || st == OCELOT_CAPACITY || st == OCELOT_BAD_STATE) return st;
                if (dec.last_fail_commit_corrupt != 0u ||
                    (stream_exhausted && (dec.parse_p1_split > dec.last_p1_fail_splits || dec.wire_head_rx > dec.last_p1_fail_hm))) {
                    dec.have_cached_locs = 0u;
                    dec.min_useful_p2_r  = 0u;
                }
            }
            if (dec.have_cached_locs != 0u) {
                if (stream_exhausted) {
                    dec.state = ocelot::SyncDecState::kFailed;
                    if (dec.last_fail_nullity_cap != 0u) return OCELOT_CAPACITY;
                    return OCELOT_EXHAUSTED;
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

    if (dec.active_overlay != 1u) {
        sync_replay_plane1(dec);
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
            return OCELOT_EXHAUSTED;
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
        if (dec.last_fail_nullity_cap != 0u) return OCELOT_CAPACITY;
        if (dec.last_fail_commit_corrupt != 0u) return OCELOT_CORRUPT;
        return OCELOT_EXHAUSTED;
    }
    return OCELOT_NEED_MORE;
}

} // namespace

extern "C" {

ocelot_status_t ocelot_sync_config_init(
    ocelot_sync_config_t *config_out,
    size_t config_bytes)
{
    if (!config_out) return OCELOT_INVALID_INPUT;
    if (config_bytes != sizeof(ocelot_sync_config_t)) return OCELOT_INVALID_SIZE;
    memset(config_out, 0, sizeof(*config_out));
    config_out->struct_bytes   = static_cast<uint32_t>(sizeof(ocelot_sync_config_t));
    config_out->api_version    = OCELOT_API_VERSION;
    config_out->profile        = static_cast<uint32_t>(OCELOT_SYNC_PROFILE_GOLD);
    config_out->flags          = 0u;
    config_out->isa_override   = static_cast<uint32_t>(OCELOT_ISA_AUTO);
    config_out->key_bytes      = 8u;
    config_out->max_keys       = 0u;
    config_out->max_diff       = 1024u;
    config_out->exporter_bytes = 0u;
    config_out->mtu_bytes      = OCELOT_SYNC_DEFAULT_MTU;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_workspace_bytes(
    const ocelot_sync_config_t *config,
    size_t *bytes_out)
{
    if (bytes_out) *bytes_out = 0u;
    if (!config || !bytes_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), bytes_out, sizeof(*bytes_out))) {
        return OCELOT_INVALID_INPUT;
    }
    const ocelot_status_t vst = ocelot::sync_validate_config(config, nullptr);
    if (vst != OCELOT_OK) return vst;

    ocelot::SyncArenaPlan plan{};
    if (!ocelot::sync_compute_arena_plan(*config, plan)) return OCELOT_INVALID_SIZE;
    *bytes_out = plan.enc_ws;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_mt_scratch_bytes(
    const ocelot_sync_config_t *config,
    uint32_t num_threads,
    size_t *bytes_out)
{
    if (bytes_out) *bytes_out = 0u;
    if (!config || !bytes_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), bytes_out, sizeof(*bytes_out))) {
        return OCELOT_INVALID_INPUT;
    }
    const ocelot_status_t vst = ocelot::sync_validate_config(config, nullptr);
    if (vst != OCELOT_OK) return vst;
    if (num_threads == 0u || num_threads > OCELOT_SYNC_MAX_THREADS) return OCELOT_INVALID_INPUT;

    *bytes_out = static_cast<size_t>(num_threads - 1u) * ocelot::kSyncEncWorkerBytes;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_decoder_workspace_bytes(
    const ocelot_sync_config_t *config,
    size_t *bytes_out)
{
    if (bytes_out) *bytes_out = 0u;
    if (!config || !bytes_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), bytes_out, sizeof(*bytes_out))) {
        return OCELOT_INVALID_INPUT;
    }
    const ocelot_status_t vst = ocelot::sync_validate_config(config, nullptr);
    if (vst != OCELOT_OK) return vst;

    ocelot::SyncArenaPlan plan{};
    if (!ocelot::sync_compute_arena_plan(*config, plan)) return OCELOT_INVALID_SIZE;
    *bytes_out = plan.dec_ws;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_decoder_mt_scratch_bytes(
    const ocelot_sync_config_t *config,
    uint32_t num_threads,
    size_t *bytes_out)
{
    if (bytes_out) *bytes_out = 0u;
    if (!config || !bytes_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), bytes_out, sizeof(*bytes_out))) {
        return OCELOT_INVALID_INPUT;
    }
    const ocelot_status_t vst = ocelot::sync_validate_config(config, nullptr);
    if (vst != OCELOT_OK) return vst;
    if (num_threads == 0u || num_threads > OCELOT_SYNC_MAX_THREADS) return OCELOT_INVALID_INPUT;

    *bytes_out = static_cast<size_t>(num_threads - 1u) * ocelot::kSyncDecWorkerBytes;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_frame_bytes_bound(
    const ocelot_sync_config_t *config,
    size_t *bytes_out)
{
    if (bytes_out) *bytes_out = 0u;
    if (!config || !bytes_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), bytes_out, sizeof(*bytes_out))) {
        return OCELOT_INVALID_INPUT;
    }
    const ocelot_status_t vst = ocelot::sync_validate_config(config, nullptr);
    if (vst != OCELOT_OK) return vst;
    *bytes_out = static_cast<size_t>(config->mtu_bytes);
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_init(
    const ocelot_sync_config_t *config,
    void *workspace,
    size_t workspace_bytes,
    ocelot_sync_encoder_t **encoder_out)
{
    if (encoder_out) *encoder_out = nullptr;
    if (!config || !workspace || !encoder_out) return OCELOT_INVALID_INPUT;
    if (!is_aligned64(workspace)) return OCELOT_UNALIGNED_ARENA;

    const ocelot::OcelotKernelTable* kt = nullptr;
    const ocelot_status_t vst = ocelot::sync_validate_config(config, &kt);
    if (vst != OCELOT_OK) return vst;

    ocelot::SyncArenaPlan plan{};
    if (!ocelot::sync_compute_arena_plan(*config, plan)) return OCELOT_INVALID_SIZE;
    if (workspace_bytes < plan.enc_ws) return OCELOT_BUFFER_TOO_SMALL;

    if (ocelot::spans_overlap(workspace, plan.enc_ws, config, sizeof(*config)) ||
        ocelot::spans_overlap(workspace, plan.enc_ws, encoder_out, sizeof(*encoder_out))) {
        return OCELOT_INVALID_INPUT;
    }

    const ocelot_sync_config_t cfg_copy = *config;
    ocelot_sync_encoder_t* const h = static_cast<ocelot_sync_encoder_t*>(workspace);
    memset(h, 0, sizeof(*h));
    h->impl.cfg                = cfg_copy;
    h->impl.workspace_base     = static_cast<uint8_t*>(workspace);
    h->impl.workspace_capacity = workspace_bytes;
    h->impl.sketch.kt          = kt;
    h->impl.sketch.plan        = plan;

    ocelot::sync_prp_init(h->impl.sketch.prp, h->impl.cfg);
    ocelot::sync_bind_encoder_arena(h->impl);
    *encoder_out = h;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_reset(
    ocelot_sync_encoder_t *encoder,
    const ocelot_sync_config_t *config)
{
    if (!encoder || !config) return OCELOT_INVALID_INPUT;
    if (__atomic_load_n(&encoder->impl.sketch.par_ctx.async_poisoned, __ATOMIC_ACQUIRE) != 0u ||
        __atomic_load_n(&encoder->impl.sketch.par_ctx.in_flight, __ATOMIC_ACQUIRE) != 0u) {
        return OCELOT_BAD_STATE;
    }
    if (ocelot::spans_overlap(encoder->impl.workspace_base, ocelot::kSyncHeaderArenaBytes, config, sizeof(*config))) {
        return OCELOT_INVALID_INPUT;
    }

    const ocelot::OcelotKernelTable* kt = nullptr;
    const ocelot_status_t vst = ocelot::sync_validate_config(config, &kt);
    if (vst != OCELOT_OK) return vst;

    ocelot::SyncArenaPlan plan{};
    if (!ocelot::sync_compute_arena_plan(*config, plan)) return OCELOT_INVALID_SIZE;
    if (encoder->impl.workspace_capacity < plan.enc_ws) return OCELOT_BUFFER_TOO_SMALL;
    if (ocelot::spans_overlap(encoder->impl.workspace_base, plan.enc_ws, config, sizeof(*config))) {
        return OCELOT_INVALID_INPUT;
    }

    encoder->impl.cfg         = *config;
    encoder->impl.sketch.kt   = kt;
    encoder->impl.sketch.plan = plan;
    ocelot::sync_prp_init(encoder->impl.sketch.prp, encoder->impl.cfg);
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

    ocelot::sync_ingest_keys(encoder->impl.sketch, keys, key_count);
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_ingest_batch_mt(
    ocelot_sync_encoder_t *encoder,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *scratch,
    size_t scratch_bytes)
{
    if (!encoder) return OCELOT_INVALID_INPUT;
    if (encoder->impl.state != ocelot::SyncEncState::kBuilding) return OCELOT_BAD_STATE;
    if (num_threads == 0u || num_threads > OCELOT_SYNC_MAX_THREADS) return OCELOT_INVALID_INPUT;

    size_t span_b = 0u;
    if (key_count > 0u) {
        if (!keys) return OCELOT_INVALID_INPUT;
        if (!ocelot::sync_mul_checked(key_count, encoder->impl.cfg.key_bytes, span_b)) {
            return OCELOT_INVALID_SIZE;
        }
        if (ocelot::spans_overlap(keys, span_b, encoder->impl.workspace_base, encoder->impl.sketch.plan.enc_ws)) {
            return OCELOT_INVALID_INPUT;
        }
    }

    if (num_threads > 1u) {
        if (!thread_fn || !scratch) return OCELOT_INVALID_INPUT;
        if (!is_aligned64(scratch)) return OCELOT_UNALIGNED_ARENA;
        const size_t req_sc = static_cast<size_t>(num_threads - 1u) * ocelot::kSyncEncWorkerBytes;
        if (scratch_bytes < req_sc) return OCELOT_BUFFER_TOO_SMALL;
        if (ocelot::spans_overlap(scratch, req_sc, encoder->impl.workspace_base, encoder->impl.sketch.plan.enc_ws)) {
            return OCELOT_INVALID_INPUT;
        }
        if (key_count > 0u && ocelot::spans_overlap(scratch, req_sc, keys, span_b)) {
            return OCELOT_INVALID_INPUT;
        }
    }

    if (encoder->impl.cfg.max_keys > 0u) {
        if (key_count > encoder->impl.cfg.max_keys ||
            encoder->impl.sketch.ingested_keys > encoder->impl.cfg.max_keys - key_count) {
            return OCELOT_CAPACITY;
        }
    }

    if (key_count == 0u) {
        if (num_threads > 1u) {
            const ocelot_status_t pst = ocelot::sync_run_parallel(
                encoder->impl.sketch.par_ctx, num_threads, thread_fn, pool_ctx, &sync_noop_worker, nullptr);
            if (pst != OCELOT_OK) encoder->impl.state = ocelot::SyncEncState::kFailed;
            return pst;
        }
        return OCELOT_OK;
    }
    const ocelot_status_t st = ocelot::sync_ingest_keys_mt(
        encoder->impl.sketch, keys, key_count, num_threads, thread_fn, pool_ctx, scratch, false);
    if (st != OCELOT_OK) {
        encoder->impl.state = ocelot::SyncEncState::kFailed;
    }
    return st;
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
    if (ocelot::spans_overlap(dst->impl.workspace_base, dst->impl.sketch.plan.enc_ws,
                              src->impl.workspace_base, src->impl.sketch.plan.enc_ws)) {
        return OCELOT_INVALID_INPUT;
    }

    if (dst->impl.sketch.session_tag32 != src->impl.sketch.session_tag32 ||
        dst->impl.cfg.key_bytes != src->impl.cfg.key_bytes ||
        dst->impl.cfg.max_diff != src->impl.cfg.max_diff ||
        dst->impl.sketch.wire_flags != src->impl.sketch.wire_flags ||
        memcmp(dst->impl.sketch.prp.feistel, src->impl.sketch.prp.feistel, sizeof(dst->impl.sketch.prp.feistel)) != 0) {
        return OCELOT_SESSION_MISMATCH;
    }

    if (dst->impl.cfg.max_keys > 0u) {
        if (src->impl.sketch.ingested_keys > dst->impl.cfg.max_keys ||
            dst->impl.sketch.ingested_keys > dst->impl.cfg.max_keys - src->impl.sketch.ingested_keys) {
            return OCELOT_CAPACITY;
        }
    }

    ocelot::SyncSketch& dsk       = dst->impl.sketch;
    const ocelot::SyncSketch& ssk = src->impl.sketch;
    const uint32_t pv             = dsk.plan.P;
    const uint32_t g_head         = dsk.prp.g_head;
    const uint32_t s_mode         = dsk.plan.s;

    for (uint32_t t = 0u; t < 2u; ++t) {
        const uint32_t n_p1_lf = 1u << dsk.plan.p1_depth;
        for (uint32_t lf = 0u; lf < n_p1_lf; ++lf) {
            dsk.p1_leaves[t][lf].s1_t ^= ssk.p1_leaves[t][lf].s1_t;
            dsk.p1_leaves[t][lf].s3   ^= ssk.p1_leaves[t][lf].s3;
            dsk.p1_leaves[t][lf].s5   ^= ssk.p1_leaves[t][lf].s5;
            dsk.p1_leaves[t][lf].chk3 ^= ssk.p1_leaves[t][lf].chk3;
        }
    }
    for (uint32_t m = 0u; m < g_head; ++m) dsk.accum.head_S[m] ^= ssk.accum.head_S[m];
    dsk.accum.root_parity ^= ssk.accum.root_parity;
    dsk.accum.root_chk3   ^= ssk.accum.root_chk3;

    for (uint32_t r = 0u; r < ocelot::kSyncP2DenseRows; ++r) {
        for (uint32_t b = 0u; b < pv; ++b) {
            dsk.accum.dense_val[r].b[b] ^= ssk.accum.dense_val[r].b[b];
        }
    }
    for (uint32_t w = 0u; w < ocelot::kSyncP2DirtyWords; ++w) {
        uint64_t smask = ssk.p2_dirty[w];
        if (smask == 0ULL) continue;
        const uint64_t dprev = dsk.p2_dirty[w];
        dsk.p2_dirty[w] = dprev | smask;
        while (smask != 0ULL) {
            const uint32_t bit   = ocelot::sync_ctz64(smask);
            const uint64_t bmask = 1ULL << bit;
            smask &= (smask - 1ULL);
            const size_t fidx = (static_cast<size_t>(w) << 6u) | bit;
            uint8_t* const dp       = dsk.p2_slots + fidx * pv;
            const uint8_t* const sp = ssk.p2_slots + fidx * pv;
            if ((dprev & bmask) == 0ULL) {
                memcpy(dp, sp, pv);
                if (s_mode != 0u) dsk.p2_cnt4[fidx] = ssk.p2_cnt4[fidx] & 3u;
            } else {
                for (uint32_t b = 0u; b < pv; ++b) dp[b] ^= sp[b];
                if (s_mode != 0u) {
                    dsk.p2_cnt4[fidx] = static_cast<uint8_t>((dsk.p2_cnt4[fidx] + ssk.p2_cnt4[fidx]) & 3u);
                }
            }
        }
    }
    if (s_mode != 0u) {
        for (uint32_t b = 0u; b < 88u; ++b) {
            dsk.accum.dense_cnt[b] = (dsk.accum.dense_cnt[b] + ssk.accum.dense_cnt[b]) & 3u;
        }
    }

    dsk.accum.vtc0 += ssk.accum.vtc0;
    dsk.accum.vtc1 += ssk.accum.vtc1;
    dsk.ingested_keys += ssk.ingested_keys;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_emit_frame(
    ocelot_sync_encoder_t *encoder,
    void *frame_out,
    size_t frame_capacity,
    size_t *frame_bytes_out)
{
    if (frame_bytes_out) *frame_bytes_out = 0u;
    if (!encoder || !frame_out || !frame_bytes_out) return OCELOT_INVALID_INPUT;
    const size_t chk_cap = (frame_capacity < encoder->impl.cfg.mtu_bytes)
        ? frame_capacity
        : static_cast<size_t>(encoder->impl.cfg.mtu_bytes);
    if (ocelot::spans_overlap(frame_out, chk_cap, frame_bytes_out, sizeof(*frame_bytes_out)) ||
        ocelot::spans_overlap(frame_out, chk_cap, encoder->impl.workspace_base, encoder->impl.sketch.plan.enc_ws) ||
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
    ocelot_sync_decoder_t **decoder_out)
{
    if (decoder_out) *decoder_out = nullptr;
    if (!config || !workspace || !decoder_out) return OCELOT_INVALID_INPUT;
    if (!is_aligned64(workspace)) return OCELOT_UNALIGNED_ARENA;

    const ocelot::OcelotKernelTable* kt = nullptr;
    const ocelot_status_t vst = ocelot::sync_validate_config(config, &kt);
    if (vst != OCELOT_OK) return vst;

    ocelot::SyncArenaPlan plan{};
    if (!ocelot::sync_compute_arena_plan(*config, plan)) return OCELOT_INVALID_SIZE;
    if (workspace_bytes < plan.dec_ws) return OCELOT_BUFFER_TOO_SMALL;

    if (ocelot::spans_overlap(workspace, plan.dec_ws, config, sizeof(*config)) ||
        ocelot::spans_overlap(workspace, plan.dec_ws, decoder_out, sizeof(*decoder_out))) {
        return OCELOT_INVALID_INPUT;
    }

    uint64_t sk0 = 0ULL, sk1 = 0ULL;
    if (plan.idx_cap > 0u && !ocelot::ocelot_next_local_hash_salt(sk0, sk1, nullptr)) {
        return OCELOT_CORRUPT;
    }

    const ocelot_sync_config_t cfg_copy = *config;
    ocelot_sync_decoder_t* const h = static_cast<ocelot_sync_decoder_t*>(workspace);
    memset(h, 0, sizeof(*h));
    h->impl.cfg                = cfg_copy;
    h->impl.workspace_base     = static_cast<uint8_t*>(workspace);
    h->impl.workspace_capacity = workspace_bytes;
    h->impl.sketch.kt          = kt;
    h->impl.sketch.plan        = plan;

    ocelot::sync_prp_init(h->impl.sketch.prp, h->impl.cfg);
    (void)ocelot::sync_bind_decoder_arena(h->impl, sk0, sk1);
    *decoder_out = h;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_decoder_reset(
    ocelot_sync_decoder_t *decoder,
    const ocelot_sync_config_t *config)
{
    if (!decoder || !config) return OCELOT_INVALID_INPUT;
    if (__atomic_load_n(&decoder->impl.sketch.par_ctx.async_poisoned, __ATOMIC_ACQUIRE) != 0u ||
        __atomic_load_n(&decoder->impl.sketch.par_ctx.in_flight, __ATOMIC_ACQUIRE) != 0u) {
        return OCELOT_BAD_STATE;
    }
    if (ocelot::spans_overlap(decoder->impl.workspace_base, ocelot::kSyncHeaderArenaBytes, config, sizeof(*config))) {
        return OCELOT_INVALID_INPUT;
    }

    const ocelot::OcelotKernelTable* kt = nullptr;
    const ocelot_status_t vst = ocelot::sync_validate_config(config, &kt);
    if (vst != OCELOT_OK) return vst;

    ocelot::SyncArenaPlan plan{};
    if (!ocelot::sync_compute_arena_plan(*config, plan)) return OCELOT_INVALID_SIZE;
    if (decoder->impl.workspace_capacity < plan.dec_ws) return OCELOT_BUFFER_TOO_SMALL;
    if (ocelot::spans_overlap(decoder->impl.workspace_base, plan.dec_ws, config, sizeof(*config))) {
        return OCELOT_INVALID_INPUT;
    }

    uint64_t sk0 = 0ULL, sk1 = 0ULL;
    if (plan.idx_cap > 0u && !ocelot::ocelot_next_local_hash_salt(sk0, sk1, nullptr)) {
        return OCELOT_CORRUPT;
    }

    decoder->impl.cfg         = *config;
    decoder->impl.sketch.kt   = kt;
    decoder->impl.sketch.plan = plan;
    ocelot::sync_prp_init(decoder->impl.sketch.prp, decoder->impl.cfg);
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
    if (key_count == 0u) return OCELOT_OK;
    if (!keys) return OCELOT_INVALID_INPUT;

    size_t span_b = 0u;
    if (!ocelot::sync_mul_checked(key_count, decoder->impl.cfg.key_bytes, span_b)) {
        return OCELOT_INVALID_SIZE;
    }
    if (ocelot::spans_overlap(keys, span_b, decoder->impl.workspace_base, decoder->impl.sketch.plan.dec_ws)) {
        return OCELOT_INVALID_INPUT;
    }

    if (decoder->impl.cfg.max_keys > 0u) {
        if ((decoder->impl.cfg.flags & OCELOT_SYNC_FLAG_BORROW_SORTED) != 0u) {
            if (key_count > decoder->impl.cfg.max_keys ||
                decoder->impl.sketch.ingested_keys > decoder->impl.cfg.max_keys - key_count) {
                return OCELOT_CAPACITY;
            }
        } else {
            const ocelot_status_t ist = decoder->impl.owned_index.insert_batch_transactional(
                static_cast<const uint8_t*>(keys), key_count, decoder->impl.sketch.ingested_keys);
            if (ist != OCELOT_OK) return ist;
        }
    }

    ocelot::sync_ingest_keys(decoder->impl.sketch, keys, key_count);
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_decoder_ingest_local_batch_mt(
    ocelot_sync_decoder_t *decoder,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *scratch,
    size_t scratch_bytes)
{
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (decoder->impl.state != ocelot::SyncDecState::kLocalBuilding) return OCELOT_BAD_STATE;
    if (num_threads == 0u || num_threads > OCELOT_SYNC_MAX_THREADS) return OCELOT_INVALID_INPUT;

    size_t span_b = 0u;
    if (key_count > 0u) {
        if (!keys) return OCELOT_INVALID_INPUT;
        if (!ocelot::sync_mul_checked(key_count, decoder->impl.cfg.key_bytes, span_b)) {
            return OCELOT_INVALID_SIZE;
        }
        if (ocelot::spans_overlap(keys, span_b, decoder->impl.workspace_base, decoder->impl.sketch.plan.dec_ws)) {
            return OCELOT_INVALID_INPUT;
        }
    }

    if (num_threads > 1u) {
        if (!thread_fn || !scratch) return OCELOT_INVALID_INPUT;
        if (!is_aligned64(scratch)) return OCELOT_UNALIGNED_ARENA;
        const size_t req_sc = static_cast<size_t>(num_threads - 1u) * ocelot::kSyncDecWorkerBytes;
        if (scratch_bytes < req_sc) return OCELOT_BUFFER_TOO_SMALL;
        if (ocelot::spans_overlap(scratch, req_sc, decoder->impl.workspace_base, decoder->impl.sketch.plan.dec_ws)) {
            return OCELOT_INVALID_INPUT;
        }
        if (key_count > 0u && ocelot::spans_overlap(scratch, req_sc, keys, span_b)) {
            return OCELOT_INVALID_INPUT;
        }
    }

    if (num_threads > 1u) {
        const ocelot_status_t pst = ocelot::sync_run_parallel(
            decoder->impl.sketch.par_ctx, num_threads, thread_fn, pool_ctx, &sync_noop_worker, nullptr);
        if (pst != OCELOT_OK) {
            decoder->impl.state = ocelot::SyncDecState::kFailed;
            return pst;
        }
    }

    if (decoder->impl.cfg.max_keys > 0u) {
        if ((decoder->impl.cfg.flags & OCELOT_SYNC_FLAG_BORROW_SORTED) != 0u) {
            if (key_count > decoder->impl.cfg.max_keys ||
                decoder->impl.sketch.ingested_keys > decoder->impl.cfg.max_keys - key_count) {
                return OCELOT_CAPACITY;
            }
        } else if (key_count > 0u) {
            const ocelot_status_t ist = decoder->impl.owned_index.insert_batch_transactional_mt(
                static_cast<const uint8_t*>(keys), key_count, decoder->impl.sketch.ingested_keys,
                decoder->impl.sketch.par_ctx, num_threads, thread_fn, pool_ctx,
                decoder->impl.worker0 ? decoder->impl.worker0->u.s2a.loc_mat : nullptr);
            if (ist != OCELOT_OK) {
                if (ist == OCELOT_BAD_STATE) decoder->impl.state = ocelot::SyncDecState::kFailed;
                return ist;
            }
        }
    }

    if (key_count == 0u) return OCELOT_OK;
    const ocelot_status_t st = ocelot::sync_ingest_keys_mt(
        decoder->impl.sketch, keys, key_count, num_threads, thread_fn, pool_ctx, scratch, true);
    if (st != OCELOT_OK) {
        decoder->impl.state = ocelot::SyncDecState::kFailed;
    }
    return st;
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

    return ocelot::sync_consume_frame(decoder->impl, static_cast<const uint8_t*>(frame), frame_bytes);
}

ocelot_status_t ocelot_sync_decoder_decode(
    ocelot_sync_decoder_t *decoder,
    const void *sorted_local_keys,
    size_t sorted_local_count)
{
    if (!decoder) return OCELOT_INVALID_INPUT;
    return sync_decode_common(
        decoder->impl, sorted_local_keys, sorted_local_count, 1u, nullptr, nullptr, nullptr, 0u);
}

ocelot_status_t ocelot_sync_decoder_decode_mt(
    ocelot_sync_decoder_t *decoder,
    const void *sorted_local_keys,
    size_t sorted_local_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *scratch,
    size_t scratch_bytes)
{
    if (!decoder) return OCELOT_INVALID_INPUT;
    return sync_decode_common(
        decoder->impl, sorted_local_keys, sorted_local_count,
        num_threads, thread_fn, pool_ctx, scratch, scratch_bytes);
}

ocelot_status_t ocelot_sync_decoder_diff_counts(
    const ocelot_sync_decoder_t *decoder,
    size_t *remote_only_count,
    size_t *local_only_count)
{
    if (!decoder || !remote_only_count || !local_only_count) return OCELOT_INVALID_INPUT;
    if (remote_only_count == local_only_count) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(remote_only_count, sizeof(*remote_only_count), decoder->impl.workspace_base, decoder->impl.sketch.plan.dec_ws) ||
        ocelot::spans_overlap(local_only_count, sizeof(*local_only_count), decoder->impl.workspace_base, decoder->impl.sketch.plan.dec_ws)) {
        return OCELOT_INVALID_INPUT;
    }
    if (decoder->impl.state == ocelot::SyncDecState::kFailed) return OCELOT_BAD_STATE;
    if (decoder->impl.state != ocelot::SyncDecState::kVerified) return OCELOT_INCOMPLETE;

    *remote_only_count = decoder->impl.verified_remote_count;
    *local_only_count  = decoder->impl.verified_local_count;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_decoder_extract_diff(
    const ocelot_sync_decoder_t *decoder,
    void *remote_only_keys,
    size_t remote_only_capacity,
    void *local_only_keys,
    size_t local_only_capacity)
{
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (decoder->impl.state == ocelot::SyncDecState::kFailed) return OCELOT_BAD_STATE;
    if (decoder->impl.state != ocelot::SyncDecState::kVerified) return OCELOT_INCOMPLETE;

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

    if (n_rem > 0u && n_loc > 0u &&
        ocelot::spans_overlap(remote_only_keys, rem_bytes, local_only_keys, loc_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    if (n_rem > 0u &&
        ocelot::spans_overlap(remote_only_keys, rem_bytes, decoder->impl.workspace_base, decoder->impl.sketch.plan.dec_ws)) {
        return OCELOT_INVALID_INPUT;
    }
    if (n_loc > 0u &&
        ocelot::spans_overlap(local_only_keys, loc_bytes, decoder->impl.workspace_base, decoder->impl.sketch.plan.dec_ws)) {
        return OCELOT_INVALID_INPUT;
    }

    if (n_rem > 0u) memcpy(remote_only_keys, decoder->impl.verified_remote_keys, rem_bytes);
    if (n_loc > 0u) memcpy(local_only_keys,  decoder->impl.verified_local_keys,  loc_bytes);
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
    const uint8_t valid_wire_flags = OCELOT_SYNC_WIRE_STATELESS | OCELOT_SYNC_WIRE_G24;
    if ((tmp.flags & ~valid_wire_flags) != 0u) {
        return OCELOT_UNSUPPORTED_FLAGS;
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
