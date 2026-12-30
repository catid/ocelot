/*
 * Ocelot Wave 2 (`OCSY` 1.0) Full-Key Unwhitening, Orientation, DualVtc128 Verification & Sorted Commit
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


static inline uint64_t commit_load_be64(const uint8_t* p) noexcept {
    return (static_cast<uint64_t>(p[0]) << 56u) |
           (static_cast<uint64_t>(p[1]) << 48u) |
           (static_cast<uint64_t>(p[2]) << 40u) |
           (static_cast<uint64_t>(p[3]) << 32u) |
           (static_cast<uint64_t>(p[4]) << 24u) |
           (static_cast<uint64_t>(p[5]) << 16u) |
           (static_cast<uint64_t>(p[6]) <<  8u) |
           static_cast<uint64_t>(p[7]);
}

static inline int commit_cmp_key(const uint8_t* a, const uint8_t* b, uint32_t kb) noexcept {
    const uint64_t aw0 = commit_load_be64(a);
    const uint64_t bw0 = commit_load_be64(b);
    if (aw0 != bw0) return (aw0 < bw0) ? -1 : 1;
    if (kb == 8u) return 0;
    const uint64_t aw1 = commit_load_be64(a + 8u);
    const uint64_t bw1 = commit_load_be64(b + 8u);
    if (aw1 != bw1) return (aw1 < bw1) ? -1 : 1;
    if (kb == 16u) return 0;
    const uint64_t aw2 = commit_load_be64(a + 16u);
    const uint64_t bw2 = commit_load_be64(b + 16u);
    if (aw2 != bw2) return (aw2 < bw2) ? -1 : 1;
    const uint64_t aw3 = commit_load_be64(a + 24u);
    const uint64_t bw3 = commit_load_be64(b + 24u);
    if (aw3 != bw3) return (aw3 < bw3) ? -1 : 1;
    return 0;
}

static bool borrowed_sorted_contains(
    const uint8_t* sorted_keys, size_t count, uint32_t kb, const uint8_t* target) noexcept
{
    const uint64_t tw0 = commit_load_be64(target);
    size_t lo = 0u, hi = count;
    while (lo < hi) {
        const size_t mid = lo + ((hi - lo) >> 1u);
        const uint8_t* const mk = sorted_keys + mid * kb;
        const uint64_t mw0 = commit_load_be64(mk);
        if (mw0 < tw0) {
            lo = mid + 1u;
        } else if (mw0 > tw0) {
            hi = mid;
        } else if (kb == 8u) {
            return true;
        } else {
            const int cmp = memcmp(mk + 8u, target + 8u, kb - 8u);
            if (cmp == 0) return true;
            if (cmp < 0)  lo = mid + 1u;
            else          hi = mid;
        }
    }
    return false;
}

static void small_sort_keys_lex(uint8_t* arr, size_t n, uint32_t kb) noexcept {
    if (n < 2u) return;
    static constexpr size_t kGaps[] = {701u, 301u, 132u, 57u, 23u, 10u, 4u, 1u};
    if (kb == 8u) {
        for (size_t gi = 0u; gi < 8u; ++gi) {
            const size_t gap = kGaps[gi];
            if (gap >= n) continue;
            for (size_t i = gap; i < n; ++i) {
                uint64_t cur_raw = 0ULL;
                memcpy(&cur_raw, arr + i * 8u, 8u);
                const uint64_t cur_be = commit_load_be64(arr + i * 8u);
                size_t j = i;
                while (j >= gap && commit_load_be64(arr + (j - gap) * 8u) > cur_be) {
                    memcpy(arr + j * 8u, arr + (j - gap) * 8u, 8u);
                    j -= gap;
                }
                memcpy(arr + j * 8u, &cur_raw, 8u);
            }
        }
        return;
    }
    uint8_t cur_buf[32];
    for (size_t gi = 0u; gi < 8u; ++gi) {
        const size_t gap = kGaps[gi];
        if (gap >= n) continue;
        for (size_t i = gap; i < n; ++i) {
            memcpy(cur_buf, arr + i * kb, kb);
            size_t j = i;
            while (j >= gap && commit_cmp_key(arr + (j - gap) * kb, cur_buf, kb) > 0) {
                memcpy(arr + j * kb, arr + (j - gap) * kb, kb);
                j -= gap;
            }
            memcpy(arr + j * kb, cur_buf, kb);
        }
    }
}

struct SyncRadixSortCtx {
    uint8_t*       dst;
    const uint8_t* tmp;
    const size_t*  b0_off;
    uint32_t       kb;
};

static void sync_radix_bucket_worker(void* raw, uint32_t wid, uint32_t nw) noexcept {
    const SyncRadixSortCtx* const ctx = static_cast<const SyncRadixSortCtx*>(raw);
    const uint32_t bb = (256u * wid) / nw;
    const uint32_t be = (256u * (wid + 1u)) / nw;
    const uint32_t kb = ctx->kb;

    for (uint32_t b0 = bb; b0 < be; ++b0) {
        const size_t off0 = ctx->b0_off[b0];
        const size_t cnt0 = ctx->b0_off[b0 + 1u] - off0;
        if (cnt0 == 0u) continue;
        const uint8_t* const src_b = ctx->tmp + off0 * kb;
        uint8_t* const       dst_b = ctx->dst + off0 * kb;
        if (cnt0 <= 64u) {
            memcpy(dst_b, src_b, cnt0 * kb);
            small_sort_keys_lex(dst_b, cnt0, kb);
            continue;
        }
        uint32_t c1[256] = {0};
        for (size_t i = 0u; i < cnt0; ++i) {
            ++c1[src_b[i * kb + 1u]];
        }
        uint32_t o1[257];
        uint32_t p1[256];
        uint32_t s = 0u;
        for (uint32_t v = 0u; v < 256u; ++v) {
            o1[v] = s;
            p1[v] = s;
            s += c1[v];
        }
        o1[256] = s;
        for (size_t i = 0u; i < cnt0; ++i) {
            const uint8_t* const kp = src_b + i * kb;
            const uint32_t pos = p1[kp[1u]]++;
            memcpy(dst_b + static_cast<size_t>(pos) * kb, kp, kb);
        }
        for (uint32_t v = 0u; v < 256u; ++v) {
            const uint32_t sub_n = o1[v + 1u] - o1[v];
            if (sub_n > 1u) {
                small_sort_keys_lex(dst_b + static_cast<size_t>(o1[v]) * kb, sub_n, kb);
            }
        }
    }
}

static bool radix_sort_keys_lex(
    SyncDecoder& dec, uint8_t* arr, uint8_t* scratch, size_t n, uint32_t kb, uint32_t nw_used) noexcept
{
    if (n < 2u) return true;
    if (n <= 128u) {
        small_sort_keys_lex(arr, n, kb);
        return true;
    }

    size_t b0_cnt[256] = {0};
    for (size_t i = 0u; i < n; ++i) {
        ++b0_cnt[arr[i * kb]];
    }
    size_t b0_off[257];
    size_t b0_pos[256];
    size_t acc = 0u;
    for (uint32_t b = 0u; b < 256u; ++b) {
        b0_off[b] = acc;
        b0_pos[b] = acc;
        acc += b0_cnt[b];
    }
    b0_off[256] = acc;

    for (size_t i = 0u; i < n; ++i) {
        const uint8_t* const kp = arr + i * kb;
        const size_t pos = b0_pos[kp[0u]]++;
        memcpy(scratch + pos * kb, kp, kb);
    }

    SyncRadixSortCtx sctx{arr, scratch, b0_off, kb};
    if (nw_used > 1u && n >= 4096u && dec.active_thread_fn != nullptr) {
        if (sync_run_parallel(dec.sketch.par_ctx, nw_used, dec.active_thread_fn, dec.active_pool_ctx,
                              &sync_radix_bucket_worker, &sctx) != OCELOT_OK) {
            dec.state = SyncDecState::kFailed;
            return false;
        }
    } else {
        sync_radix_bucket_worker(&sctx, 0u, 1u);
    }
    return true;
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
    const bool stateless     = (dec.cfg.orientation == static_cast<uint8_t>(OCELOT_ORIENT_MOD4));
    const bool borrow_sorted = (dec.cfg.storage == static_cast<uint8_t>(OCELOT_STORAGE_SORTED_VIEW));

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

    if (!radix_sort_keys_lex(dec, rem_dst, raw_keys, n_rem, kb, nw_used)) {
        return OCELOT_BAD_STATE;
    }
    for (size_t i = 1u; i < n_rem; ++i) {
        if (commit_cmp_key(rem_dst + (i - 1u) * kb, rem_dst + i * kb, kb) == 0) return OCELOT_CORRUPT;
    }

    if (!radix_sort_keys_lex(dec, loc_dst, raw_keys, n_loc, kb, nw_used)) {
        return OCELOT_BAD_STATE;
    }
    for (size_t i = 1u; i < n_loc; ++i) {
        if (commit_cmp_key(loc_dst + (i - 1u) * kb, loc_dst + i * kb, kb) == 0) return OCELOT_CORRUPT;
    }

    dec.verified_remote_keys  = (n_rem > 0u) ? rem_dst : nullptr;
    dec.verified_local_keys   = (n_loc > 0u) ? loc_dst : nullptr;
    dec.verified_remote_count = n_rem;
    dec.verified_local_count  = n_loc;
    dec.state                 = SyncDecState::kVerified;
    return OCELOT_OK;
}

} // namespace ocelot

OCELOT_SWIFTPM_BASELINE_END
