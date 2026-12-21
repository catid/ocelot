/*
 * Ocelot Wave 2 (`OCSY` 1.0) Full-Key Unwhitening, Orientation, DualVtc128 Verification & Sorted Commit
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Baseline C++20 ONLY: zero SIMD intrinsics, zero floats, `.su <= 4,096 B`.
 */

#include "../internal/ocelot_sync_internal.hpp"

namespace ocelot {

namespace {

OCELOT_NOINLINE static void invoke_sync_recover_tile(
    const OcelotKernelTable* kt,
    const OcelotSyncPrpCtx* prp,
    const uint64_t* locators,
    const uint8_t* payload,
    uint32_t payload_stride,
    uint32_t count,
    uint8_t* raw_keys,
    uint64_t* hash0,
    uint64_t* hash1) noexcept {
    kt->sync_recover_tile(prp, locators, payload, payload_stride, count, raw_keys, hash0, hash1);
}


static bool borrowed_sorted_contains(
    const uint8_t* sorted_keys, size_t count, uint32_t kb, const uint8_t* target) noexcept
{
    size_t lo = 0u, hi = count;
    while (lo < hi) {
        const size_t mid = lo + ((hi - lo) >> 1u);
        const int cmp = memcmp(sorted_keys + mid * kb, target, kb);
        if (cmp == 0) return true;
        if (cmp < 0)  lo = mid + 1u;
        else          hi = mid;
    }
    return false;
}

static inline void swap_key_bytes(uint8_t* a, uint8_t* b, uint32_t kb) noexcept {
    if (kb == 8u) {
        uint64_t t;
        memcpy(&t, a, 8u);
        memcpy(a, b, 8u);
        memcpy(b, &t, 8u);
    } else {
        uint8_t tmp[32];
        memcpy(tmp, a, kb);
        memcpy(a, b, kb);
        memcpy(b, tmp, kb);
    }
}

static void heapsort_keys_lex(uint8_t* arr, size_t n, uint32_t kb) noexcept {
    if (n < 2u) return;

    auto sift_down = [&](size_t start, size_t end_excl) noexcept {
        size_t root = start;
        for (;;) {
            size_t child = (root << 1u) + 1u;
            if (child >= end_excl) break;
            if (child + 1u < end_excl &&
                memcmp(arr + child * kb, arr + (child + 1u) * kb, kb) < 0) {
                ++child;
            }
            if (memcmp(arr + root * kb, arr + child * kb, kb) < 0) {
                swap_key_bytes(arr + root * kb, arr + child * kb, kb);
                root = child;
            } else {
                break;
            }
        }
    };

    for (size_t start = (n - 2u) >> 1u;; --start) {
        sift_down(start, n);
        if (start == 0u) break;
    }
    for (size_t end = n - 1u; end > 0u; --end) {
        swap_key_bytes(arr, arr + end * kb, kb);
        sift_down(0u, end);
    }
}

struct SyncRecParCtx {
    SyncDecoder* dec;
    uint8_t*     raw_keys;
    uint8_t*     dir_flags;
    uint64_t     part_vtc0[OCELOT_SYNC_MAX_THREADS];
    uint64_t     part_vtc1[OCELOT_SYNC_MAX_THREADS];
};

static void sync_recover_worker(void* raw, uint32_t wid, uint32_t nw) noexcept {
    SyncRecParCtx* const ctx = static_cast<SyncRecParCtx*>(raw);
    SyncDecoder& dec         = *ctx->dec;
    const uint32_t d         = dec.p2.d_items;
    const uint32_t kb        = dec.cfg.key_bytes;
    const uint32_t pv        = dec.sketch.plan.P;
    const uint32_t ps        = dec.sketch.plan.ps;
    const bool stateless     = (dec.cfg.max_keys == 0u);
    const bool borrow_sorted = ((dec.cfg.flags & OCELOT_SYNC_FLAG_BORROW_SORTED) != 0u);

    const uint32_t per_w = (d + nw - 1u) / nw;
    const uint32_t beg   = wid * per_w;
    if (beg >= d) {
        ctx->part_vtc0[wid] = 0ULL;
        ctx->part_vtc1[wid] = 0ULL;
        return;
    }
    uint32_t end = beg + per_w;
    if (end > d) end = d;

    SyncDecWorkerScratch& ws = *sync_dec_worker(dec, wid);
    uint64_t* const h0_buf   = ws.v.m4.orig_w0;
    uint64_t* const h1_buf   = ws.v.m4.cur_w0;

    uint64_t acc0 = 0ULL;
    uint64_t acc1 = 0ULL;

    uint32_t i = beg;
    while (i < end) {
        const uint32_t blk = (end - i > 64u) ? 64u : (end - i);
        invoke_sync_recover_tile(
            dec.sketch.kt,
            &dec.sketch.prp,
            dec.locators + i,
            dec.p2.compact_v0 + static_cast<size_t>(i) * ps,
            ps,
            blk,
            ctx->raw_keys + static_cast<size_t>(i) * kb,
            h0_buf,
            h1_buf);

        for (uint32_t j = 0u; j < blk; ++j) {
            const uint32_t idx  = i + j;
            const uint8_t* kptr = ctx->raw_keys + static_cast<size_t>(idx) * kb;
            bool is_local = false;
            if (stateless) {
                is_local = (dec.p2.compact_v0[static_cast<size_t>(idx) * ps + pv] & 1u) != 0u;
            } else if (borrow_sorted) {
                is_local = borrowed_sorted_contains(
                    dec.borrowed_sorted_keys, dec.borrowed_sorted_count, kb, kptr);
            } else {
                is_local = dec.owned_index.contains(kptr);
            }

            ctx->dir_flags[idx] = is_local ? 1u : 0u;
            if (is_local) {
                acc0 -= h0_buf[j];
                acc1 -= h1_buf[j];
            } else {
                acc0 += h0_buf[j];
                acc1 += h1_buf[j];
            }
        }
        i += blk;
    }

    ctx->part_vtc0[wid] = acc0;
    ctx->part_vtc1[wid] = acc1;
}

} // namespace

OCELOT_NOINLINE ocelot_status_t sync_verify_commit(SyncDecoder& dec) noexcept {
    const uint32_t d  = dec.p2.d_items;
    const uint32_t kb = dec.cfg.key_bytes;

    const uint64_t target_vtc0 = dec.sender_vtc0 + dec.sketch.accum.vtc0;
    const uint64_t target_vtc1 = dec.sender_vtc1 + dec.sketch.accum.vtc1;

    if (d == 0u) {
        if (target_vtc0 != 0ULL || target_vtc1 != 0ULL) {
            return OCELOT_CORRUPT;
        }
        dec.verified_remote_keys  = nullptr;
        dec.verified_local_keys   = nullptr;
        dec.verified_remote_count = 0u;
        dec.verified_local_count  = 0u;
        dec.state                 = SyncDecState::kVerified;
        return OCELOT_OK;
    }

    uint8_t* const q2_free   = reinterpret_cast<uint8_t*>(dec.p2.item_ng2);
    uint8_t* const raw_keys  = q2_free;
    uint8_t* const out_keys  = raw_keys + static_cast<size_t>(d) * kb;
    uint8_t* const dir_flags = out_keys + static_cast<size_t>(d) * kb;

    SyncRecParCtx rctx{};
    rctx.dec       = &dec;
    rctx.raw_keys  = raw_keys;
    rctx.dir_flags = dir_flags;

    uint32_t nw_used = 1u;
    if (dec.active_threads > 1u && d >= 1024u && dec.active_thread_fn != nullptr) {
        nw_used = dec.active_threads;
        if (sync_run_parallel(dec.sketch.par_ctx, nw_used, dec.active_thread_fn, dec.active_pool_ctx,
                              &sync_recover_worker, &rctx) != OCELOT_OK) {
            dec.state = SyncDecState::kFailed;
            return OCELOT_BAD_STATE;
        }
    } else {
        /* Direct 1T path also exercises `kt->sync_recover_tile` along static call-graph from `sync_verify_commit` */
        sync_recover_worker(&rctx, 0u, 1u);
    }

    uint64_t cand_vtc0 = 0ULL;
    uint64_t cand_vtc1 = 0ULL;
    for (uint32_t w = 0u; w < nw_used; ++w) {
        cand_vtc0 += rctx.part_vtc0[w];
        cand_vtc1 += rctx.part_vtc1[w];
    }

    if (cand_vtc0 != target_vtc0 || cand_vtc1 != target_vtc1) {
        return OCELOT_CORRUPT;
    }

    size_t n_rem = 0u;
    for (uint32_t i = 0u; i < d; ++i) {
        if (dir_flags[i] == 0u) ++n_rem;
    }
    const size_t n_loc = static_cast<size_t>(d) - n_rem;

    uint8_t* const rem_dst = out_keys;
    uint8_t* const loc_dst = out_keys + n_rem * kb;
    size_t ir = 0u, il = 0u;
    for (uint32_t i = 0u; i < d; ++i) {
        const uint8_t* const kptr = raw_keys + static_cast<size_t>(i) * kb;
        if (dir_flags[i] == 0u) {
            memcpy(rem_dst + (ir++) * kb, kptr, kb);
        } else {
            memcpy(loc_dst + (il++) * kb, kptr, kb);
        }
    }

    heapsort_keys_lex(rem_dst, n_rem, kb);
    for (size_t i = 1u; i < n_rem; ++i) {
        if (memcmp(rem_dst + (i - 1u) * kb, rem_dst + i * kb, kb) == 0) return OCELOT_CORRUPT;
    }

    heapsort_keys_lex(loc_dst, n_loc, kb);
    for (size_t i = 1u; i < n_loc; ++i) {
        if (memcmp(loc_dst + (i - 1u) * kb, loc_dst + i * kb, kb) == 0) return OCELOT_CORRUPT;
    }

    dec.verified_remote_keys  = (n_rem > 0u) ? rem_dst : nullptr;
    dec.verified_local_keys   = (n_loc > 0u) ? loc_dst : nullptr;
    dec.verified_remote_count = n_rem;
    dec.verified_local_count  = n_loc;
    dec.state                 = SyncDecState::kVerified;
    return OCELOT_OK;
}

} // namespace ocelot
