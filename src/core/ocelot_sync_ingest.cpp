/*
 * Ocelot Wave 2 (`OCSY` 1.0) 1T/MT Batch Ingestion & Phase-1 -> Compact Sketch Finalization
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "../internal/ocelot_sync_internal.hpp"

#include "../internal/ocelot_swiftpm_baseline.hpp"
OCELOT_SWIFTPM_BASELINE_BEGIN


namespace ocelot {

namespace {

static inline void sync_xor_bytes(uint8_t* dst, const uint8_t* src, uint32_t n) noexcept {
    uint32_t i = 0u;
    for (; i + 8u <= n; i += 8u) {
        sync_core_store_le64(dst + i, sync_core_load_le64(dst + i) ^ sync_core_load_le64(src + i));
    }
    for (; i < n; ++i) {
        dst[i] ^= src[i];
    }
}

static inline void sync_p1_xor_leaf(SyncP1LeafNode& lf, uint64_t u_key, uint64_t u3, uint64_t u5, uint8_t chk) noexcept {
    lf.s1_t ^= u_key;
    lf.s3   ^= u3;
    lf.s5   ^= u5;
    lf.chk3 ^= chk;
}

static inline void sync_p2_scatter_slot(
    SyncSketch& sk, size_t flat_idx, const uint8_t* pay, uint32_t pv, uint32_t stateless) noexcept
{
    const uint64_t bmask = 1ULL << (flat_idx & 63u);
    uint64_t& dword      = sk.p2_dirty[flat_idx >> 6u];
    uint8_t* const dst   = sk.p2_slots + flat_idx * pv;
    if ((dword & bmask) == 0ULL) {
        dword |= bmask;
        memcpy(dst, pay, pv);
        if (stateless != 0u) sk.p2_cnt4[flat_idx] = 1u;
    } else {
        sync_xor_bytes(dst, pay, pv);
        if (stateless != 0u) {
            sk.p2_cnt4[flat_idx] = static_cast<uint8_t>((sk.p2_cnt4[flat_idx] + 1u) & 3u);
        }
    }
}

static inline void sync_scatter_tile_to_sketch(
    SyncSketch& sk, const OcelotSyncIngestTile& tile, uint32_t n) noexcept
{
    const uint32_t kb        = sk.prp.key_bytes;
    const uint32_t pv        = sk.prp.pv_bytes;
    const uint32_t stateless = sk.plan.s;
    const uint32_t kRsh      = 48u - sk.plan.p1_depth;

#if defined(OCELOT_HAS_KERNEL_WASM_SIMD128)
    const bool use_simd = sk.kt->isa_id == OCELOT_ISA_WASM_SIMD128;
    if (use_simd) wasm_scatter_p1(sk, tile, n);
#endif
    for (uint32_t i = 0u; i < n; ++i) {
#if defined(OCELOT_HAS_KERNEL_WASM_SIMD128)
        if (!use_simd)
#endif
        {
            const uint64_t u48 = tile.u48[i];
            const uint64_t ut  = tile.ut[i];
            const uint64_t u3  = tile.u3[i];
            const uint64_t u5  = tile.u5[i];
            const uint8_t  chk = static_cast<uint8_t>(tile.chk[i]);

            sync_p1_xor_leaf(sk.p1_leaves[0][static_cast<size_t>(u48 >> kRsh)], u48, u3, u5, chk);
            sync_p1_xor_leaf(sk.p1_leaves[1][static_cast<size_t>(ut  >> kRsh)], ut,  u3, u5, chk);
        }

        const uint64_t h  = tile.p2h[i];
        const uint32_t g  = static_cast<uint32_t>(h & kSyncP2GroupMask);
        const uint32_t i0 = static_cast<uint32_t>((h >>  7u) & kSyncP2SlotMask);
        const uint32_t i1 = static_cast<uint32_t>((h >> 17u) & kSyncP2SlotMask);
        const uint32_t i2 = static_cast<uint32_t>((h >> 27u) & kSyncP2SlotMask);
        const size_t base = static_cast<size_t>(g) * (kSyncP2Tables * kSyncP2Slots);

        uint8_t pay2[2];
        const uint8_t* pay_ptr = nullptr;
        if (kb == 8u) {
            const uint16_t v16 = static_cast<uint16_t>(tile.w8[i] >> 48u);
            pay2[0] = static_cast<uint8_t>(v16);
            pay2[1] = static_cast<uint8_t>(v16 >> 8u);
            pay_ptr = pay2;
        } else {
            pay_ptr = tile.wbuf + static_cast<size_t>(i) * 32u + 6u;
        }

        sync_p2_scatter_slot(sk, base + i0,                        pay_ptr, pv, stateless);
        sync_p2_scatter_slot(sk, base + kSyncP2Slots + i1,         pay_ptr, pv, stateless);
        sync_p2_scatter_slot(sk, base + 2u * kSyncP2Slots + i2,    pay_ptr, pv, stateless);
    }
}

struct SyncMtMacroCtx {
    SyncSketch*            sk;
    const uint8_t*         chunk_keys;
    uint32_t               chunk_count;
    uint32_t               num_workers;
    SyncEncWorkerScratch*  w0;
    void*                  ext_base;
    bool                   is_dec_scratch;

    inline SyncEncWorkerScratch* get_worker(uint32_t wid) const noexcept {
        if (wid == 0u) return w0;
        if (is_dec_scratch) {
            return &reinterpret_cast<SyncDecWorkerScratch*>(ext_base)[wid - 1u].u.ingest;
        }
        return &reinterpret_cast<SyncEncWorkerScratch*>(ext_base)[wid - 1u];
    }
};

static void sync_mt_init_worker_accum(void* raw, uint32_t wid, uint32_t /*nw*/) noexcept {
    const SyncMtMacroCtx* const ctx = static_cast<const SyncMtMacroCtx*>(raw);
    SyncEncWorkerScratch* const ws  = ctx->get_worker(wid);
    memset(&ws->accum, 0, sizeof(ws->accum));
    ws->accum.subtract_vtc = ctx->sk->is_decoder ? 1u : 0u;
    ws->accum.stateless    = ctx->sk->plan.s;
    ws->rec_count          = 0u;
}

struct SyncMtBucketScratch {
    uint32_t off[kSyncMaxParWorkers + 1u];
    uint16_t entries[3u * kSyncMtChunkPerWorker]; /* bits 0..9: rec_idx, bit 10: l0, bit 11: l1, bit 12: p2 */
};
static_assert(sizeof(SyncMtBucketScratch) <= sizeof(SyncEncWorkerScratch::tree_scratch),
              "SyncMtBucketScratch must fit inside SyncEncWorkerScratch::tree_scratch");

static void sync_mt_compute_stage(void* raw, uint32_t wid, uint32_t nw) noexcept {
    const SyncMtMacroCtx* const ctx = static_cast<const SyncMtMacroCtx*>(raw);
    SyncEncWorkerScratch* const ws  = ctx->get_worker(wid);
    SyncMtBucketScratch* const  bkt = reinterpret_cast<SyncMtBucketScratch*>(ws->tree_scratch);

    const uint32_t total = ctx->chunk_count;
    const uint32_t per_w = (total + nw - 1u) / nw;
    const uint32_t beg   = wid * per_w;
    if (beg >= total) {
        ws->rec_count = 0u;
        for (uint32_t w = 0u; w <= nw; ++w) bkt->off[w] = 0u;
        return;
    }
    uint32_t end = beg + per_w;
    if (end > total) end = total;
    const uint32_t cnt = end - beg;
    ws->rec_count = cnt;

    const uint32_t kb       = ctx->sk->prp.key_bytes;
    const uint32_t pv       = ctx->sk->prp.pv_bytes;
    const uint32_t p1_depth = ctx->sk->plan.p1_depth;
    const uint32_t kRsh     = 48u - p1_depth;
    const uint8_t* const kbase = ctx->chunk_keys + static_cast<size_t>(beg) * kb;

    uint32_t bcnt[kSyncMaxParWorkers] = {0};
    uint32_t off = 0u;
    while (off < cnt) {
        const uint32_t blk = (cnt - off > 64u) ? 64u : (cnt - off);
        ctx->sk->kt->sync_ingest_tile(&ctx->sk->prp, kbase + static_cast<size_t>(off) * kb, blk, &ws->tile, &ws->accum);
        for (uint32_t i = 0u; i < blk; ++i) {
            const uint64_t u48 = ws->tile.u48[i] & kSyncGf48Mask;
            const uint64_t ut  = ws->tile.ut[i];
            const uint64_t p2h = ws->tile.p2h[i];
            SyncMtIngestRec& r = ws->recs[off + i];
            r.u48_chk = u48 | ((ws->tile.chk[i] & 7ULL) << 48u);
            r.ut      = ut;
            r.u3      = ws->tile.u3[i];
            sync_core_store_le48(r.u5_le,  ws->tile.u5[i]);
            sync_core_store_le48(r.p2h_le, p2h);
            if (kb == 8u) {
                const uint16_t v16 = static_cast<uint16_t>(ws->tile.w8[i] >> 48u);
                r.pay[0] = static_cast<uint8_t>(v16);
                r.pay[1] = static_cast<uint8_t>(v16 >> 8u);
            } else {
                memcpy(r.pay, ws->tile.wbuf + static_cast<size_t>(i) * 32u + 6u, pv);
            }

            const uint32_t l0 = static_cast<uint32_t>(u48 >> kRsh);
            const uint32_t l1 = static_cast<uint32_t>(ut >> kRsh);
            const uint32_t g  = static_cast<uint32_t>(p2h & kSyncP2GroupMask);
            const uint32_t w0 = static_cast<uint32_t>((static_cast<uint64_t>(l0 + 1u) * nw - 1ULL) >> p1_depth);
            const uint32_t w1 = static_cast<uint32_t>((static_cast<uint64_t>(l1 + 1u) * nw - 1ULL) >> p1_depth);
            const uint32_t wg = ((g + 1u) * nw - 1u) >> 7u;
            ++bcnt[w0];
            if (w1 != w0) ++bcnt[w1];
            if (wg != w0 && wg != w1) ++bcnt[wg];
        }
        off += blk;
    }

    uint32_t cur_pos[kSyncMaxParWorkers];
    uint32_t sum = 0u;
    for (uint32_t w = 0u; w < nw; ++w) {
        bkt->off[w] = sum;
        cur_pos[w]  = sum;
        sum += bcnt[w];
    }
    bkt->off[nw] = sum;

    for (uint32_t idx = 0u; idx < cnt; ++idx) {
        const SyncMtIngestRec& r = ws->recs[idx];
        const uint32_t l0 = static_cast<uint32_t>((r.u48_chk & kSyncGf48Mask) >> kRsh);
        const uint32_t l1 = static_cast<uint32_t>(r.ut >> kRsh);
        const uint32_t g  = static_cast<uint32_t>(r.p2h_le[0] & kSyncP2GroupMask);
        const uint32_t w0 = static_cast<uint32_t>((static_cast<uint64_t>(l0 + 1u) * nw - 1ULL) >> p1_depth);
        const uint32_t w1 = static_cast<uint32_t>((static_cast<uint64_t>(l1 + 1u) * nw - 1ULL) >> p1_depth);
        const uint32_t wg = ((g + 1u) * nw - 1u) >> 7u;

        uint32_t m0 = 1u;
        if (w1 == w0) m0 |= 2u;
        if (wg == w0) m0 |= 4u;
        bkt->entries[cur_pos[w0]++] = static_cast<uint16_t>(idx | (m0 << 10u));

        if (w1 != w0) {
            uint32_t m1 = 2u;
            if (wg == w1) m1 |= 4u;
            bkt->entries[cur_pos[w1]++] = static_cast<uint16_t>(idx | (m1 << 10u));
        }
        if (wg != w0 && wg != w1) {
            bkt->entries[cur_pos[wg]++] = static_cast<uint16_t>(idx | (4u << 10u));
        }
    }
}

static void sync_mt_scatter_stage(void* raw, uint32_t wid, uint32_t nw) noexcept {
    const SyncMtMacroCtx* const ctx = static_cast<const SyncMtMacroCtx*>(raw);
    SyncSketch& sk = *ctx->sk;
    const uint32_t pv        = sk.prp.pv_bytes;
    const uint32_t stateless = sk.plan.s;
    const uint32_t kRsh      = 48u - sk.plan.p1_depth;

    for (uint32_t src_w = 0u; src_w < nw; ++src_w) {
        const SyncEncWorkerScratch* const sw = ctx->get_worker(src_w);
        if (sw->rec_count == 0u) continue;
        const SyncMtBucketScratch* const bkt = reinterpret_cast<const SyncMtBucketScratch*>(sw->tree_scratch);
        const uint32_t eb = bkt->off[wid];
        const uint32_t ee = bkt->off[wid + 1u];
        for (uint32_t e = eb; e < ee; ++e) {
            const uint32_t ent = bkt->entries[e];
            const uint32_t ops = ent >> 10u;
            const SyncMtIngestRec& r = sw->recs[ent & 1023u];
            if ((ops & 3u) != 0u) {
                const uint64_t u48 = r.u48_chk & kSyncGf48Mask;
                const uint8_t  chk = static_cast<uint8_t>((r.u48_chk >> 48u) & 7ULL);
                const uint64_t u5  = sync_core_load_le48(r.u5_le);
                if ((ops & 1u) != 0u) {
                    const uint32_t l0 = static_cast<uint32_t>(u48 >> kRsh);
                    sync_p1_xor_leaf(sk.p1_leaves[0][l0], u48, r.u3, u5, chk);
                }
                if ((ops & 2u) != 0u) {
                    const uint32_t l1 = static_cast<uint32_t>(r.ut >> kRsh);
                    sync_p1_xor_leaf(sk.p1_leaves[1][l1], r.ut, r.u3, u5, chk);
                }
            }
            if ((ops & 4u) != 0u) {
                const uint64_t p2h  = sync_core_load_le48(r.p2h_le);
                const uint32_t g    = static_cast<uint32_t>(p2h & kSyncP2GroupMask);
                const uint32_t i0   = static_cast<uint32_t>((p2h >>  7u) & kSyncP2SlotMask);
                const uint32_t i1   = static_cast<uint32_t>((p2h >> 17u) & kSyncP2SlotMask);
                const uint32_t i2   = static_cast<uint32_t>((p2h >> 27u) & kSyncP2SlotMask);
                const size_t   base = static_cast<size_t>(g) * (kSyncP2Tables * kSyncP2Slots);
                sync_p2_scatter_slot(sk, base + i0,                     r.pay, pv, stateless);
                sync_p2_scatter_slot(sk, base + kSyncP2Slots + i1,      r.pay, pv, stateless);
                sync_p2_scatter_slot(sk, base + 2u * kSyncP2Slots + i2, r.pay, pv, stateless);
            }
        }
    }
}

static inline void sync_pack_split_rec(
    uint8_t dst[19], const SyncP1LeafNode& lc_node, uint32_t h) noexcept
{
    const uint64_t low_mask = (1ULL << (48u - h)) - 1ULL;
    const uint8_t  cmask    = sync_split_chk_mask(h);
    sync_core_store_le48(dst +  0u, lc_node.s1_t & low_mask);
    sync_core_store_le48(dst +  6u, lc_node.s3   & kSyncGf48Mask);
    sync_core_store_le48(dst + 12u, lc_node.s5   & kSyncGf48Mask);
    dst[18] = static_cast<uint8_t>(lc_node.chk3) & cmask;
}

} // namespace

OCELOT_NOINLINE void sync_ingest_keys(
    SyncSketch& sk,
    const void* keys,
    size_t count) noexcept
{
    if (count == 0u || !keys) return;
    SyncEncWorkerScratch* const w0 = sk.is_decoder
        ? &static_cast<SyncDecWorkerScratch*>(sk.worker0_scratch)->u.ingest
        : static_cast<SyncEncWorkerScratch*>(sk.worker0_scratch);

    const uint8_t* const kbytes = static_cast<const uint8_t*>(keys);
    const size_t kb = sk.prp.key_bytes;
    size_t off = 0u;
    while (off < count) {
        const uint32_t blk = (count - off > 64u) ? 64u : static_cast<uint32_t>(count - off);
        sk.kt->sync_ingest_tile(&sk.prp, kbytes + off * kb, blk, &w0->tile, &sk.accum);
        sync_scatter_tile_to_sketch(sk, w0->tile, blk);
        off += blk;
    }
    sk.ingested_keys += count;
}

ocelot_status_t sync_ingest_keys_mt(
    SyncSketch& sk,
    const void* keys,
    size_t count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void* pool_ctx,
    void* ext_scratch,
    bool is_decoder_scratch) noexcept
{
    if (count == 0u) return OCELOT_OK;
    if (num_threads <= 1u || count < 2048u) {
        /* Still exercise `sync_run_parallel` validation if caller supplied >1 threads?
         * For small batches (< 2048 keys), run a lightweight 1-pass check on `thread_fn` so
         * malformed callbacks are ALWAYS caught fail-closed regardless of batch size! */
        if (num_threads > 1u) {
            SyncMtMacroCtx dctx{};
            dctx.sk             = &sk;
            dctx.num_workers    = num_threads;
            dctx.w0             = is_decoder_scratch
                ? &static_cast<SyncDecWorkerScratch*>(sk.worker0_scratch)->u.ingest
                : static_cast<SyncEncWorkerScratch*>(sk.worker0_scratch);
            dctx.ext_base       = ext_scratch;
            dctx.is_dec_scratch = is_decoder_scratch;
            const ocelot_status_t pst = sync_run_parallel(sk.par_ctx, num_threads, thread_fn, pool_ctx, &sync_mt_init_worker_accum, &dctx);
            if (pst != OCELOT_OK) return pst;
        }
        sync_ingest_keys(sk, keys, count);
        return OCELOT_OK;
    }

    SyncMtMacroCtx mctx{};
    mctx.sk             = &sk;
    mctx.num_workers    = num_threads;
    mctx.w0             = is_decoder_scratch
        ? &static_cast<SyncDecWorkerScratch*>(sk.worker0_scratch)->u.ingest
        : static_cast<SyncEncWorkerScratch*>(sk.worker0_scratch);
    mctx.ext_base       = ext_scratch;
    mctx.is_dec_scratch = is_decoder_scratch;

    ocelot_status_t st = sync_run_parallel(sk.par_ctx, num_threads, thread_fn, pool_ctx, &sync_mt_init_worker_accum, &mctx);
    if (st != OCELOT_OK) return st;

    const uint8_t* const kbytes = static_cast<const uint8_t*>(keys);
    const size_t kb = sk.prp.key_bytes;
    const size_t macro_cap = static_cast<size_t>(num_threads) * kSyncMtChunkPerWorker;

    size_t off = 0u;
    while (off < count) {
        const uint32_t take = (count - off > macro_cap) ? static_cast<uint32_t>(macro_cap) : static_cast<uint32_t>(count - off);
        mctx.chunk_keys  = kbytes + off * kb;
        mctx.chunk_count = take;

        st = sync_run_parallel(sk.par_ctx, num_threads, thread_fn, pool_ctx, &sync_mt_compute_stage, &mctx);
        if (st != OCELOT_OK) return st;

        st = sync_run_parallel(sk.par_ctx, num_threads, thread_fn, pool_ctx, &sync_mt_scatter_stage, &mctx);
        if (st != OCELOT_OK) return st;

        off += take;
    }

    /* Merge worker `0 .. num_threads - 1` accumulators deterministically into `sk.accum` */
    const uint32_t pv      = sk.prp.pv_bytes;
    const uint32_t g_head  = sk.prp.g_head;
    const uint32_t s_mode  = sk.plan.s;
    for (uint32_t w = 0u; w < num_threads; ++w) {
        const OcelotSyncAccumulators& wa = mctx.get_worker(w)->accum;
        for (uint32_t r = 0u; r < kSyncP2DenseRows; ++r) {
            sync_xor_bytes(sk.accum.dense_val[r].b, wa.dense_val[r].b, pv);
        }
        for (uint32_t m = 0u; m < g_head; ++m) {
            sk.accum.head_S[m] ^= wa.head_S[m];
        }
        /* Note: `wa.vtc0`/`vtc1` already applied `+` (encoder) or `-` (decoder), so sum modulo 2^64! */
        sk.accum.vtc0        += wa.vtc0;
        sk.accum.vtc1        += wa.vtc1;
        sk.accum.root_parity ^= wa.root_parity;
        sk.accum.root_chk3   ^= wa.root_chk3;
        if (s_mode != 0u) {
            for (uint32_t b = 0u; b < 88u; ++b) {
                sk.accum.dense_cnt[b] = (sk.accum.dense_cnt[b] + wa.dense_cnt[b]) & 3u;
            }
        }
    }

    sk.ingested_keys += count;
    return OCELOT_OK;
}

namespace {

static inline uint8_t* sync_sketch_worker_raw(SyncSketch& sk, uint32_t wid) noexcept {
    if (wid == 0u) return static_cast<uint8_t*>(sk.worker0_scratch);
    if (sk.is_decoder != 0u) {
        return reinterpret_cast<uint8_t*>(&static_cast<SyncDecWorkerScratch*>(sk.ext_workers)[wid - 1u]);
    }
    return reinterpret_cast<uint8_t*>(&static_cast<SyncEncWorkerScratch*>(sk.ext_workers)[wid - 1u]);
}

struct SyncFinP1ParCtx {
    SyncSketch* sk;
    uint32_t    sub_p2;
    uint32_t    h_top;
};

static void sync_fin_p1_worker(void* raw, uint32_t wid, uint32_t /*nw*/) noexcept {
    const SyncFinP1ParCtx* const c = static_cast<const SyncFinP1ParCtx*>(raw);
    const uint32_t sub_p2 = c->sub_p2;
    if (wid >= 2u * sub_p2) return;

    SyncSketch& sk        = *c->sk;
    const uint32_t t      = wid / sub_p2;
    const uint32_t s      = wid % sub_p2;
#if defined(OCELOT_HAS_KERNEL_WASM_SIMD128)
    if (sk.kt->isa_id == OCELOT_ISA_WASM_SIMD128) {
        wasm_rollup_p1(sk, t, s, c->h_top);
        return;
    }
#endif
    const uint32_t S_max  = sk.plan.S;
    const uint32_t rel_d  = sk.plan.p1_depth - c->h_top;
    const uint32_t n_sub  = 1u << rel_d;
    SyncP1LeafNode* const sub_arr = sk.p1_leaves[t] + static_cast<size_t>(s) * n_sub;

    for (int32_t rel_h = static_cast<int32_t>(rel_d) - 1; rel_h >= 0; --rel_h) {
        const uint32_t n_par   = 1u << static_cast<uint32_t>(rel_h);
        const uint32_t h_par   = c->h_top + static_cast<uint32_t>(rel_h);
        const uint32_t h_child = h_par + 1u;
        const uint32_t base_id = (1u << h_par) + s * n_par;
        for (uint32_t j = 0u; j < n_par; ++j) {
            const uint32_t par_id = base_id + j;
            const uint32_t s_ord  = 2u * par_id - 1u + t;
            const SyncP1LeafNode lc = sub_arr[2u * j];
            const SyncP1LeafNode rc = sub_arr[2u * j + 1u];
            if (s_ord <= S_max) {
                sync_pack_split_rec(sk.split_log + static_cast<size_t>(s_ord - 1u) * 19u, lc, h_child);
            }
            sub_arr[j].s1_t = lc.s1_t ^ rc.s1_t;
            sub_arr[j].s3   = lc.s3   ^ rc.s3;
            sub_arr[j].s5   = lc.s5   ^ rc.s5;
            sub_arr[j].chk3 = lc.chk3 ^ rc.chk3;
        }
    }
}

struct SyncFinLocParCtx {
    SyncSketch*      sk;
    uint32_t         node_stride;
    uint32_t         L_max;
    uint32_t         n_loc_lf;
    uint32_t         loc_lsh;
    size_t           loc_tbytes;
    bool             need_loc_trees;
    OcelotSyncRhs256 part_root[kSyncMaxParWorkers];
    uint8_t          part_c4[kSyncMaxParWorkers];
    uint64_t         part_any_glob[kSyncMaxParWorkers][kSyncP2Tables];
};

static void sync_fin_loc_worker(void* raw, uint32_t wid, uint32_t nw) noexcept {
    SyncFinLocParCtx* const c = static_cast<SyncFinLocParCtx*>(raw);
    SyncSketch& sk            = *c->sk;
    const uint32_t pv         = sk.plan.P;
    const uint32_t s_mode     = sk.plan.s;
    const uint32_t ps         = sk.plan.ps;
    const uint32_t B_max      = sk.plan.B;
    const uint32_t L_max      = c->L_max;
    const uint32_t n_loc_lf   = c->n_loc_lf;
    const uint32_t loc_lsh    = c->loc_lsh;
    const size_t   loc_tbytes = c->loc_tbytes;
    const uint32_t node_stride = c->node_stride;
    const bool need_loc_trees = c->need_loc_trees;
    uint8_t* const w_raw      = sync_sketch_worker_raw(sk, wid);

    memset(&c->part_root[wid], 0, sizeof(OcelotSyncRhs256));
    c->part_c4[wid] = 0u;
    for (uint32_t t = 0u; t < kSyncP2Tables; ++t) c->part_any_glob[wid][t] = 0ULL;

    const uint32_t g_beg = (kSyncP2Groups * wid) / nw;
    const uint32_t g_end = (kSyncP2Groups * (wid + 1u)) / nw;
    constexpr uint32_t kWordsPerTbl = kSyncP2Slots / 64u;

    for (uint32_t g = g_beg; g < g_end; ++g) {
        OcelotSyncRhs256 grp_root_val{};
        memset(&grp_root_val, 0, sizeof(grp_root_val));
        uint8_t grp_root_c4 = 0u;

        for (uint32_t tbl = 0u; tbl < kSyncP2Tables; ++tbl) {
            const size_t tbl_slot_base = (static_cast<size_t>(g) * kSyncP2Tables + tbl) * kSyncP2Slots;
            const size_t tbl_word_base = tbl_slot_base >> 6u;

            uint64_t tbl_dirty_or = 0ULL;
            for (uint32_t w = 0u; w < kWordsPerTbl; ++w) {
                tbl_dirty_or |= sk.p2_dirty[tbl_word_base + w];
            }
            if (tbl_dirty_or == 0ULL) continue;
            c->part_any_glob[wid][tbl] |= tbl_dirty_or;

            const uint32_t tbl_min_ord = 128u + ((tbl * 6u) << 7u) + g;
            const bool need_this_tbl_loc = need_loc_trees && (tbl_min_ord <= L_max);
            if (!need_this_tbl_loc && tbl > 0u) continue;

            uint32_t active_j = 0u;
            if (need_this_tbl_loc) {
                while (active_j < 6u && (128u + (((tbl * 6u + active_j)) << 7u) + g) <= L_max) {
                    ++active_j;
                }
                memset(w_raw, 0, static_cast<size_t>(active_j) * loc_tbytes);
            }

            for (uint32_t w = 0u; w < kWordsPerTbl; ++w) {
                uint64_t mask = sk.p2_dirty[tbl_word_base + w];
                while (mask != 0ULL) {
                    const uint32_t bit  = sync_ctz64(mask);
                    mask &= (mask - 1ULL);
                    const uint32_t slot = (w << 6u) | bit;
                    const size_t   fidx = tbl_slot_base + slot;
                    const uint8_t* sval = sk.p2_slots + fidx * pv;
                    const uint8_t  sc4  = (s_mode != 0u) ? (sk.p2_cnt4[fidx] & 3u) : 0u;

                    if (tbl == 0u) {
                        sync_xor_bytes(grp_root_val.b, sval, pv);
                        if (s_mode != 0u) grp_root_c4 = static_cast<uint8_t>((grp_root_c4 + sc4) & 3u);
                    }
                    if (need_this_tbl_loc) {
                        const uint64_t lword = sync_p2_loc_word(g, tbl, slot);
                        for (uint32_t j = 0u; j < active_j; ++j) {
                            const uint32_t leaf = n_loc_lf | (sync_p2_loc_leaf(lword, j) >> loc_lsh);
                            uint8_t* const ndst = w_raw + static_cast<size_t>(j) * loc_tbytes +
                                                  static_cast<size_t>(leaf) * node_stride;
                            sync_xor_bytes(ndst, sval, pv);
                            if (s_mode != 0u) ndst[pv] = static_cast<uint8_t>((ndst[pv] + sc4) & 3u);
                        }
                    }
                }
            }

            if (!need_this_tbl_loc) continue;

            for (uint32_t j = 0u; j < active_j; ++j) {
                const uint32_t lt = tbl * 6u + j;
                uint8_t* const t_base = w_raw + static_cast<size_t>(j) * loc_tbytes;
                for (uint32_t par = n_loc_lf - 1u; par >= 1u; --par) {
                    uint8_t* const       pdst = t_base + static_cast<size_t>(par) * node_stride;
                    const uint8_t* const lsrc = t_base + static_cast<size_t>(par << 1u) * node_stride;
                    const uint8_t* const rsrc = t_base + static_cast<size_t>((par << 1u) | 1u) * node_stride;
                    memcpy(pdst, lsrc, pv);
                    sync_xor_bytes(pdst, rsrc, pv);
                    if (s_mode != 0u) pdst[pv] = static_cast<uint8_t>((lsrc[pv] + rsrc[pv]) & 3u);
                }

                uint32_t g_cur = 2048u;
                for (uint32_t par = 1u; par < n_loc_lf; ++par) {
                    const uint32_t step  = (par - 1u) * kSyncLocTrees + lt;
                    const uint32_t l_ord = 128u + (step << 7u) + g;
                    if (l_ord > L_max) break;
                    const uint32_t b_id = sync_p2_loc_ord_to_b(l_ord, g_cur);
                    if (b_id > B_max) break;
                    uint8_t* const       rdst = sk.row_table + static_cast<size_t>(10u + b_id) * ps;
                    const uint8_t* const lsrc = t_base + static_cast<size_t>(par << 1u) * node_stride;
                    memcpy(rdst, lsrc, pv);
                    if (s_mode != 0u) rdst[pv] = lsrc[pv] & 3u;
                }
            }
        }

        if (g < 127u) {
            const uint32_t l_ord = g + 1u;
            if (l_ord <= L_max) {
                uint32_t g_cur = 2048u;
                const uint32_t b_id = sync_p2_loc_ord_to_b(l_ord, g_cur);
                if (b_id <= B_max) {
                    uint8_t* const rdst = sk.row_table + static_cast<size_t>(10u + b_id) * ps;
                    memcpy(rdst, grp_root_val.b, pv);
                    if (s_mode != 0u) rdst[pv] = grp_root_c4 & 3u;
                }
            }
        }
        sync_xor_bytes(c->part_root[wid].b, grp_root_val.b, pv);
        if (s_mode != 0u) c->part_c4[wid] = static_cast<uint8_t>((c->part_c4[wid] + grp_root_c4) & 3u);
    }
}

struct SyncFinGlobParCtx {
    SyncSketch*   sk;
    const uint64_t* tbl_any_glob;
    uint32_t      node_stride;
    uint32_t      n_glob_lf;
    uint32_t      glob_lsh;
    size_t        leaf_bytes;
};

static void sync_fin_glob_tbl_one(const SyncFinGlobParCtx& c, uint32_t tbl, uint8_t* w_raw) noexcept {
    if (c.tbl_any_glob[tbl] == 0ULL) return;
    SyncSketch& sk            = *c.sk;
    const uint32_t pv         = sk.plan.P;
    const uint32_t s_mode     = sk.plan.s;
    const uint32_t ps         = sk.plan.ps;
    const uint32_t B_max      = sk.plan.B;
    const uint32_t M_max      = sk.plan.M;
    const uint32_t node_stride = c.node_stride;
    const uint32_t n_glob_lf  = c.n_glob_lf;
    const uint32_t glob_lsh   = c.glob_lsh;
    const size_t   leaf_bytes = c.leaf_bytes;

    if (M_max < 2u + tbl * 3u) return;
    uint32_t n_sub = 3u;
    while (n_sub > 0u && M_max < 2u + tbl * 3u + (n_sub - 1u)) {
        --n_sub;
    }
    if (n_sub == 0u) return;

    uint8_t* const par_buf = w_raw + 3u * leaf_bytes;
    memset(w_raw, 0, static_cast<size_t>(n_sub) * leaf_bytes);
    constexpr uint32_t kWordsPerTbl = kSyncP2Slots / 64u;

#if defined(OCELOT_HAS_KERNEL_WASM_SIMD128)
    if (sk.kt->isa_id == OCELOT_ISA_WASM_SIMD128 && pv >= 10u) {
        wasm_glob_buckets(sk, tbl, n_sub, glob_lsh, leaf_bytes, w_raw);
    } else
#endif
    for (uint32_t g = 0u; g < kSyncP2Groups; ++g) {
        const size_t tbl_slot_base = (static_cast<size_t>(g) * kSyncP2Tables + tbl) * kSyncP2Slots;
        const size_t tbl_word_base = tbl_slot_base >> 6u;
        for (uint32_t w = 0u; w < kWordsPerTbl; ++w) {
            uint64_t mask = sk.p2_dirty[tbl_word_base + w];
            while (mask != 0ULL) {
                const uint32_t bit  = sync_ctz64(mask);
                mask &= (mask - 1ULL);
                const uint32_t slot = (w << 6u) | bit;
                const size_t   fidx = tbl_slot_base + slot;
                const uint8_t* sval = sk.p2_slots + fidx * pv;
                const uint8_t  sc4  = (s_mode != 0u) ? (sk.p2_cnt4[fidx] & 3u) : 0u;

                for (uint32_t d = 0u; d < 3u; ++d) {
                    const uint64_t g3 = sync_p2_glob_triple(g, tbl, slot, d);
                    for (uint32_t si = 0u; si < n_sub; ++si) {
                        const uint32_t leaf10 = static_cast<uint32_t>((g3 >> (si * 10u)) & (kSyncGlobLeaves - 1u));
                        const uint32_t leaf   = leaf10 >> glob_lsh;
                        uint8_t* const ndst   = w_raw + static_cast<size_t>(si) * leaf_bytes +
                                                static_cast<size_t>(leaf) * node_stride;
                        sync_xor_bytes(ndst, sval, pv);
                        if (s_mode != 0u) ndst[pv] = static_cast<uint8_t>((ndst[pv] + sc4) & 3u);
                    }
                }
            }
        }
    }

    const uint32_t half_lf = n_glob_lf >> 1u;
    for (uint32_t si = 0u; si < n_sub; ++si) {
        const uint32_t gt = tbl * 3u + si;
        const uint8_t* const lf_base = w_raw + static_cast<size_t>(si) * leaf_bytes;

        for (uint32_t par = n_glob_lf - 1u; par >= half_lf && par >= 1u; --par) {
            const uint32_t l_idx      = (par << 1u) - n_glob_lf;
            uint8_t* const       pdst = par_buf + static_cast<size_t>(par) * node_stride;
            const uint8_t* const lsrc = lf_base + static_cast<size_t>(l_idx) * node_stride;
            const uint8_t* const rsrc = lf_base + static_cast<size_t>(l_idx + 1u) * node_stride;
            memcpy(pdst, lsrc, pv);
            sync_xor_bytes(pdst, rsrc, pv);
            if (s_mode != 0u) pdst[pv] = static_cast<uint8_t>((lsrc[pv] + rsrc[pv]) & 3u);
        }
        if (half_lf > 1u) {
            for (uint32_t par = half_lf - 1u; par >= 1u; --par) {
                uint8_t* const       pdst = par_buf + static_cast<size_t>(par) * node_stride;
                const uint8_t* const lsrc = par_buf + static_cast<size_t>(par << 1u) * node_stride;
                const uint8_t* const rsrc = par_buf + static_cast<size_t>((par << 1u) | 1u) * node_stride;
                memcpy(pdst, lsrc, pv);
                sync_xor_bytes(pdst, rsrc, pv);
                if (s_mode != 0u) pdst[pv] = static_cast<uint8_t>((lsrc[pv] + rsrc[pv]) & 3u);
            }
        }
        for (uint32_t par = 1u; par < n_glob_lf; ++par) {
            const uint32_t g_ord = 2u + (par - 1u) * kSyncGlobTrees + gt;
            if (g_ord > M_max) break;
            const uint32_t b_id = sync_p2_glob_ord_to_b(g_ord);
            if (b_id > B_max) break;
            uint8_t* const       rdst = sk.row_table + static_cast<size_t>(10u + b_id) * ps;
            const uint8_t* const lsrc = (par < half_lf)
                ? (par_buf + static_cast<size_t>(par << 1u) * node_stride)
                : (lf_base + static_cast<size_t>((par << 1u) - n_glob_lf) * node_stride);
            memcpy(rdst, lsrc, pv);
            if (s_mode != 0u) rdst[pv] = lsrc[pv] & 3u;
        }
    }
}

static void sync_fin_glob_worker(void* raw, uint32_t wid, uint32_t /*nw*/) noexcept {
    const SyncFinGlobParCtx* const c = static_cast<const SyncFinGlobParCtx*>(raw);
    if (wid >= kSyncP2Tables) return;
    sync_fin_glob_tbl_one(*c, wid, sync_sketch_worker_raw(*c->sk, wid));
}

} // namespace

OCELOT_NOINLINE void sync_finalize_sketch(SyncSketch& sk) noexcept {
    if (sk.finalized != 0u) return;
    const SyncArenaPlan& p = sk.plan;
    const uint32_t pv      = p.P;
    const uint32_t s_mode  = p.s;
    const uint32_t ps      = p.ps;
    const uint32_t S_max   = p.S;
    const uint32_t B_max   = p.B;
    const uint32_t M_max   = p.M;

    const uint32_t nw = (sk.exec_threads > 1u && sk.exec_thread_fn != nullptr && sk.ext_workers != nullptr)
                            ? sk.exec_threads
                            : 1u;

    /* 1. Plane-1 2 Haar trees rollup into `sk.split_log` (`19 * S` B) */
    if (nw >= 2u && p.p1_depth >= 4u) {
        uint32_t sub_p2 = 1u;
        uint32_t h_top  = 0u;
        while ((sub_p2 << 1u) <= (nw >> 1u) && (sub_p2 << 1u) <= 8u && (h_top + 1u) < p.p1_depth) {
            sub_p2 <<= 1u;
            ++h_top;
        }
        SyncFinP1ParCtx p1_ctx{&sk, sub_p2, h_top};
        if (sync_run_parallel(sk.par_ctx, 2u * sub_p2, sk.exec_thread_fn, sk.exec_pool_ctx,
                              &sync_fin_p1_worker, &p1_ctx) != OCELOT_OK) {
            sk.finalize_bad_pool = 1u;
            return;
        }
        if (h_top > 0u) {
            const uint32_t n_sub = 1u << (p.p1_depth - h_top);
            for (uint32_t t = 0u; t < 2u; ++t) {
                SyncP1LeafNode* const arr = sk.p1_leaves[t];
                for (uint32_t s = 1u; s < sub_p2; ++s) {
                    arr[s] = arr[static_cast<size_t>(s) * n_sub];
                }
                for (int32_t h_par = static_cast<int32_t>(h_top) - 1; h_par >= 0; --h_par) {
                    const uint32_t n_par   = 1u << static_cast<uint32_t>(h_par);
                    const uint32_t h_child = static_cast<uint32_t>(h_par) + 1u;
                    for (uint32_t j = 0u; j < n_par; ++j) {
                        const uint32_t par_id = n_par + j;
                        const uint32_t s_ord  = 2u * par_id - 1u + t;
                        const SyncP1LeafNode lc = arr[2u * j];
                        const SyncP1LeafNode rc = arr[2u * j + 1u];
                        if (s_ord <= S_max) {
                            sync_pack_split_rec(sk.split_log + static_cast<size_t>(s_ord - 1u) * 19u, lc, h_child);
                        }
                        arr[j].s1_t = lc.s1_t ^ rc.s1_t;
                        arr[j].s3   = lc.s3   ^ rc.s3;
                        arr[j].s5   = lc.s5   ^ rc.s5;
                        arr[j].chk3 = lc.chk3 ^ rc.chk3;
                    }
                }
            }
        }
    } else {
        for (uint32_t t = 0u; t < 2u; ++t) {
#if defined(OCELOT_HAS_KERNEL_WASM_SIMD128)
            if (sk.kt->isa_id == OCELOT_ISA_WASM_SIMD128) {
                wasm_rollup_p1(sk, t, 0, 0);
                continue;
            }
#endif
            SyncP1LeafNode* const arr = sk.p1_leaves[t];
            for (int32_t h_par = static_cast<int32_t>(p.p1_depth) - 1; h_par >= 0; --h_par) {
                const uint32_t n_par   = 1u << static_cast<uint32_t>(h_par);
                const uint32_t h_child = static_cast<uint32_t>(h_par) + 1u;
                for (uint32_t j = 0u; j < n_par; ++j) {
                    const uint32_t par_id = n_par + j;
                    const uint32_t s_ord  = 2u * par_id - 1u + t;
                    const SyncP1LeafNode lc = arr[2u * j];
                    const SyncP1LeafNode rc = arr[2u * j + 1u];
                    if (s_ord <= S_max) {
                        sync_pack_split_rec(sk.split_log + static_cast<size_t>(s_ord - 1u) * 19u, lc, h_child);
                    }
                    arr[j].s1_t = lc.s1_t ^ rc.s1_t;
                    arr[j].s3   = lc.s3   ^ rc.s3;
                    arr[j].s5   = lc.s5   ^ rc.s5;
                    arr[j].chk3 = lc.chk3 ^ rc.chk3;
                }
            }
        }
    }

    /* 2. Zero `row_table` (`X`) and write dense rows 0..10 */
    memset(sk.row_table, 0, p.X_bytes);
    for (uint32_t r = 0u; r < kSyncP2DenseRows; ++r) {
        uint8_t* const rdst = sk.row_table + static_cast<size_t>(r) * ps;
        memcpy(rdst, sk.accum.dense_val[r].b, pv);
        if (s_mode != 0u && sk.is_decoder == 0u) {
            uint8_t hi_mask = 0u;
            for (uint32_t bit = 0u; bit < 8u; ++bit) {
                hi_mask |= static_cast<uint8_t>(((sk.accum.dense_cnt[r * 8u + bit] >> 1u) & 1u) << bit);
            }
            rdst[pv] = hi_mask;
        }
    }

    /* 3. Plane-2 128-group local tree & group/global root expansion */
    const uint32_t node_stride   = (ps <= 4u) ? 4u : ((ps <= 16u) ? 16u : 32u);
    const uint32_t L_max         = B_max - M_max;
    const bool need_loc_trees    = (L_max > 127u);
    const uint32_t max_loc_steps = need_loc_trees ? (((L_max - 128u) >> 7u) + 1u) : 0u;
    const uint32_t max_loc_par   = (max_loc_steps > 0u) ? (1u + (max_loc_steps - 1u) / kSyncLocTrees) : 0u;
    uint32_t h_loc = 1u;
    while (h_loc < kSyncLocDepth && (1u << h_loc) <= max_loc_par) {
        ++h_loc;
    }
    const uint32_t n_loc_lf   = 1u << h_loc;
    const uint32_t loc_lsh    = kSyncLocDepth - h_loc;
    const size_t   loc_tbytes = static_cast<size_t>(2u * n_loc_lf) * node_stride;

    SyncFinLocParCtx loc_ctx{};
    loc_ctx.sk             = &sk;
    loc_ctx.node_stride    = node_stride;
    loc_ctx.L_max          = L_max;
    loc_ctx.n_loc_lf       = n_loc_lf;
    loc_ctx.loc_lsh        = loc_lsh;
    loc_ctx.loc_tbytes     = loc_tbytes;
    loc_ctx.need_loc_trees = need_loc_trees;

    if (nw >= 2u) {
        if (sync_run_parallel(sk.par_ctx, nw, sk.exec_thread_fn, sk.exec_pool_ctx,
                              &sync_fin_loc_worker, &loc_ctx) != OCELOT_OK) {
            sk.finalize_bad_pool = 1u;
            return;
        }
    } else {
        sync_fin_loc_worker(&loc_ctx, 0u, 1u);
    }

    OcelotSyncRhs256 glob_root_val{};
    memset(&glob_root_val, 0, sizeof(glob_root_val));
    uint8_t  glob_root_c4 = 0u;
    uint64_t tbl_any_glob[kSyncP2Tables] = {0ULL, 0ULL, 0ULL};
    for (uint32_t w = 0u; w < nw; ++w) {
        sync_xor_bytes(glob_root_val.b, loc_ctx.part_root[w].b, pv);
        if (s_mode != 0u) glob_root_c4 = static_cast<uint8_t>((glob_root_c4 + loc_ctx.part_c4[w]) & 3u);
        for (uint32_t t = 0u; t < kSyncP2Tables; ++t) {
            tbl_any_glob[t] |= loc_ctx.part_any_glob[w][t];
        }
    }

    if (B_max >= 1u) {
        uint8_t* const rdst = sk.row_table + static_cast<size_t>(11u) * ps;
        memcpy(rdst, glob_root_val.b, pv);
        if (s_mode != 0u) rdst[pv] = glob_root_c4 & 3u;
    }

    /* 4. 3-Domain Global Tree expansion (`gt = 0..8`) */
    uint32_t h_glob = 1u;
    const uint32_t max_glob_par = (M_max >= 2u) ? (1u + (M_max - 2u) / kSyncGlobTrees) : 0u;
    while (h_glob < kSyncGlobDepth && (1u << h_glob) <= max_glob_par) {
        ++h_glob;
    }
    const uint32_t n_glob_lf  = 1u << h_glob;
    const uint32_t glob_lsh   = kSyncGlobDepth - h_glob;
    const size_t   leaf_bytes = static_cast<size_t>(n_glob_lf) * node_stride;

    SyncFinGlobParCtx glob_ctx{&sk, tbl_any_glob, node_stride, n_glob_lf, glob_lsh, leaf_bytes};
    if (nw >= kSyncP2Tables) {
        if (sync_run_parallel(sk.par_ctx, kSyncP2Tables, sk.exec_thread_fn, sk.exec_pool_ctx,
                              &sync_fin_glob_worker, &glob_ctx) != OCELOT_OK) {
            sk.finalize_bad_pool = 1u;
            return;
        }
    } else {
        uint8_t* const w0_raw = sync_sketch_worker_raw(sk, 0u);
        for (uint32_t tbl = 0u; tbl < kSyncP2Tables; ++tbl) {
            sync_fin_glob_tbl_one(glob_ctx, tbl, w0_raw);
        }
    }

    sk.finalized = 1u;
}

} // namespace ocelot

OCELOT_SWIFTPM_BASELINE_END
