/*
 * Ocelot Wave 2 (`OCSY` 1.0) Private POD Handles, Owned/Borrowed Index & Core Entrypoints
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef OCELOT_INTERNAL_SYNC_INTERNAL_HPP
#define OCELOT_INTERNAL_SYNC_INTERNAL_HPP

#include "ocelot_sync_plane2.hpp"

namespace ocelot {

enum class SyncEncState : uint32_t {
    kBuilding  = 1u,
    kEmitting  = 2u,
    kExhausted = 3u,
    kFailed    = 4u
};

enum SyncStage2aErr : uint32_t {
    kSyncS2aOk         = 0u,
    kSyncS2aNeedMore   = 1u,
    kSyncS2aNullityCap = 2u, /* local nullity > 256 while m_g < 768 (retryable until exhausted, then OCELOT_CAPACITY) */
    kSyncS2aHardCap    = 3u, /* hard group/row/nullity-at-full-rows/overflow-pool bound exceeded -> OCELOT_CAPACITY */
};

enum class SyncDecState : uint32_t {
    kLocalBuilding = 1u,
    kReceiving     = 2u,
    kVerified      = 3u,
    kFailed        = 4u
};

/* Salted open-addressed full-key hash table for owned stateful (`max_keys > 0 && !BORROW_SORTED`) */
struct SyncLocalKeyIndex {
    uint8_t* occupied;
    uint8_t* keys;
    size_t   cap_mask;
    uint32_t key_bytes;
    uint32_t max_keys;
    uint64_t salt_k0;
    uint64_t salt_k1;

    static constexpr size_t kMaxProbeLimit = 256u;
    static constexpr uint32_t kMaxResaltAttempts = 4u;
    static constexpr size_t kShardedMaskMin = 16383u; /* cap >= 16,384 => 32 lock-free SipHash shards */

    inline void shard_bounds(uint64_t h, size_t& out_base, size_t& out_mask) const noexcept {
        if (cap_mask >= kShardedMaskMin) {
            out_mask = cap_mask >> 5u;
            out_base = static_cast<size_t>(h >> 59u) * (out_mask + 1u);
        } else {
            out_mask = cap_mask;
            out_base = 0u;
        }
    }

    void init(uint8_t* occ_buf, uint8_t* key_buf, size_t cap_pow2, uint32_t kb, uint32_t mk,
              uint64_t sk0, uint64_t sk1) noexcept;
    void clear() noexcept;
    uint64_t hash_key(const uint8_t* kptr) const noexcept;
    bool contains(const uint8_t* kptr) const noexcept;
    bool resalt_and_reindex() noexcept;
    /* Transactional batch insert: returns OCELOT_OK, OCELOT_DUPLICATE_KEY (with 0 net table changes!), OCELOT_CAPACITY, or OCELOT_CORRUPT */
    ocelot_status_t insert_batch_transactional(const uint8_t* batch_keys, size_t count, size_t cur_total) noexcept;
    ocelot_status_t insert_batch_transactional_mt(
        const uint8_t* batch_keys,
        size_t count,
        size_t cur_total,
        SyncParLaunchCtx& par_ctx,
        uint32_t num_threads,
        ocelot_thread_fn_t thread_fn,
        void* pool_ctx,
        void* staging_64k) noexcept;
};

/*
 * Shared sketch engine (`SyncSketch`) embedded in both `SyncEncoder` and `SyncDecoder`.
 * Matches `sync_ingest_keys(SyncSketch&, const void*, size_t)` and `sync_finalize_sketch(SyncSketch&)`.
 */
struct alignas(64) SyncSketch {
    OcelotSyncPrpCtx         prp;
    OcelotSyncAccumulators   accum;
    const OcelotKernelTable* kt;
    SyncArenaPlan            plan;

    /* Compact outputs populated by `sync_finalize_sketch` */
    uint8_t*                 split_log;   /* L: [19 * S] */
    uint8_t*                 row_table;   /* X: [(P + s) * R] */

    /* Phase-1 (`F`) building buffers (valid only while `finalized == 0`) */
    SyncP1LeafNode*          p1_leaves[2];/* [32,768] each at overlay_base */
    uint8_t*                 p2_slots;    /* [393,216 * P] at overlay_base + F_head */
    uint8_t*                 p2_cnt4;     /* [393,216] (if stateless, else nullptr) */
    uint64_t*                p2_dirty;    /* [6,144] (49,152 B) */

    void*                    worker0_scratch; /* SyncEncWorkerScratch* (128K) or SyncDecWorkerScratch* (256K) */
    void*                    ext_workers;     /* Bound external worker scratch for parallel finalize */
    ocelot_thread_fn_t       exec_thread_fn;
    void*                    exec_pool_ctx;
    uint32_t                 exec_threads;
    size_t                   ingested_keys;
    uint8_t                  is_decoder;
    uint8_t                  finalized;
    uint8_t                  wire_flags;
    uint8_t                  finalize_bad_pool;
    uint8_t                  pad[4];
    uint32_t                 session_tag32;
    uint32_t                 pad32;
    SyncParLaunchCtx         par_ctx;
};

/* Concrete `ocelot::SyncEncoder` (`sizeof <= 65,536 B` inside `H`) */
struct alignas(64) SyncEncoder {
    ::ocelot_sync_config_t cfg;
    ::ocelot_exec_t        bound_exec;
    ::ocelot_allocator_t   owned_alloc;
    uint8_t                owns_arena;
    SyncSketch             sketch;
    size_t                 workspace_capacity;
    uint8_t*               workspace_base;

    SyncEncState           state;
    uint32_t               frame_seq;          /* non-wrapping 0..65536 */
    uint64_t               total_stream_bits;
    uint64_t               emitted_stream_bits;

    /* Streaming wire generator state (`Phase A -> Phase B -> Exhausted`) */
    SyncBitCursor          bit_cur;
    uint32_t               gen_phase_a_k;      /* 0..g_head */
    uint32_t               gen_p2_r;           /* 0..R */
    uint32_t               gen_p1_split;       /* 0..S */
    uint32_t               gen_bres_acc;
    size_t                 last_emitted_bytes;
};
static_assert(sizeof(SyncEncoder) <= kSyncHeaderArenaBytes, "SyncEncoder must fit inside 64 KiB H header");


static inline void sync_fast_xor_bytes(uint8_t* dst, const uint8_t* src, uint32_t n) noexcept {
    uint32_t off = 0u;
    while (off + 8u <= n) {
        uint64_t a = 0ULL, b = 0ULL;
        memcpy(&a, dst + off, 8u);
        memcpy(&b, src + off, 8u);
        a ^= b;
        memcpy(dst + off, &a, 8u);
        off += 8u;
    }
    if (off + 4u <= n) {
        uint32_t a = 0u, b = 0u;
        memcpy(&a, dst + off, 4u);
        memcpy(&b, src + off, 4u);
        a ^= b;
        memcpy(dst + off, &a, 4u);
        off += 4u;
    }
    if (off + 2u <= n) {
        uint16_t a = 0u, b = 0u;
        memcpy(&a, dst + off, 2u);
        memcpy(&b, src + off, 2u);
        a ^= b;
        memcpy(dst + off, &a, 2u);
        off += 2u;
    }
    if (off < n) {
        dst[off] ^= src[off];
    }
}

/* Concrete `ocelot::SyncDecoder` (`sizeof <= 65,536 B` inside `H`) */
struct alignas(64) SyncDecoder {
    ::ocelot_sync_config_t cfg;
    ::ocelot_exec_t        bound_exec;
    ::ocelot_allocator_t   owned_alloc;
    uint8_t                owns_arena;
    uint8_t                sorted_local_bound;
    SyncSketch             sketch;
    size_t                 workspace_capacity;
    uint8_t*               workspace_base;
    uint8_t*               overlay_base;       /* workspace_base + H + L */

    SyncDecState           state;
    uint32_t               expected_seq;
    uint64_t               max_stream_bits;
    uint64_t               rx_bits_total;

    /* Received wire DualVtc128 from Frame 0 & dense stateless high bits */
    uint64_t               sender_vtc0;
    uint64_t               sender_vtc1;
    uint8_t                rx_dense_a_hi[88];

    /* Progressive bitstream parser cursor (`Phase A -> Phase B`) */
    SyncBitCursor          bit_cur;
    uint32_t               parse_phase_a_k;    /* 0..g_head */
    uint8_t                parse_phase_a_sub;  /* 0 = waiting moment k, 1 = waiting P2_ROW(k) */
    uint8_t                parse_phase_b_sub;  /* 0 = next P2_ROW, 1 = pending P1_SPLIT */
    uint8_t                p1_initialized;
    uint8_t                pad_parse;
    uint32_t               parse_p2_r;         /* stored Plane-2 rows 0..R_dec */
    uint32_t               parse_p1_split;     /* stored Plane-1 splits 0..S_dec */
    uint32_t               wire_p2_r;          /* wire Plane-2 rows 0..sender_R */
    uint32_t               wire_p1_split;      /* wire Plane-1 splits 0..sender_S */
    uint32_t               sender_D;
    uint32_t               sender_R;
    uint32_t               sender_S;
    uint8_t                rx_frame0_flags;
    uint32_t               parse_bres_acc;
    uint32_t               ingested_p1_split;  /* splits fed into `p1` so far */

    /* Replay-safe wire head archive & overlay tracker (outside `J`/`Q2` overlay!) */
    uint64_t               wire_head_S[24];
    uint32_t               wire_head_rx;
    uint8_t                wire_root_parity;
    uint8_t                wire_root_chk3;
    uint8_t                active_overlay;     /* 0 = F, 1 = J, 2 = Q2 */
    uint8_t                have_cached_locs;
    uint32_t               cached_loc_count;
    uint32_t               last_p2_try_r;
    uint32_t               min_useful_p2_r;
    uint32_t               last_p1_fail_splits;
    uint32_t               last_p1_fail_hm;

    /* Persistent Plane-1 state & recovered locator array (`locators` sits at `overlay_base + X_bytes`) */
    uint64_t*              locators;           /* [D + 64] */
    SyncPlane1State        p1;
    SyncPlane2State        p2;
    SyncLocalKeyIndex      owned_index;

    /* Active MT context & deterministic per-worker Stage-2A status words (`1..8` workers) */
    uint32_t               active_threads;
    uint32_t               prepare_stage2a_err;
    uint32_t               worker_stage2a_err[OCELOT_SYNC_MAX_THREADS];
    uint8_t                last_fail_nullity_cap;
    uint8_t                last_fail_commit_corrupt;
    uint8_t                pad_s2a[2];
    uint32_t               session_rollbacks_used;
    ocelot_thread_fn_t     active_thread_fn;
    void*                  active_pool_ctx;
    SyncDecWorkerScratch*  worker0;
    SyncDecWorkerScratch*  ext_workers;        /* [active_threads - 1] */
    uint32_t               group_worker_id[kSyncP2Groups];

    /* Borrowed sorted local keys view (valid ONLY during `decode` / `decode_mt`!) */
    const uint8_t*         borrowed_sorted_keys;
    size_t                 borrowed_sorted_count;
    const void*            validated_sorted_keys;
    size_t                 validated_sorted_count;
    ocelot_thread_fn_t     validated_thread_fn;
    void*                  validated_pool_ctx;
    uint32_t               validated_num_threads;

    /* Verified terminal output slices (parked inside `Q2` after `DualVtc128` passes!) */
    uint8_t*               verified_remote_keys;
    uint8_t*               verified_local_keys;
    size_t                 verified_remote_count;
    size_t                 verified_local_count;
};
static_assert(sizeof(SyncDecoder) <= kSyncHeaderArenaBytes, "SyncDecoder must fit inside 64 KiB H header");

/* Helper to fetch worker `wid` (`0` = arena worker0, `>= 1` = external MT scratch) */
static inline SyncDecWorkerScratch* sync_dec_worker(SyncDecoder& dec, uint32_t wid) noexcept {
    return (wid == 0u) ? dec.worker0 : &dec.ext_workers[wid - 1u];
}

#if defined(OCELOT_HAS_KERNEL_WASM_SIMD128) || defined(__wasm_simd128__)
// Private bulk operations in the isolated SIMD object. The core and
// explicitly selected scalar tier use no SIMD instructions.
void wasm_scatter_p1(SyncSketch& sk, const OcelotSyncIngestTile& tile, uint32_t n) noexcept;
void wasm_rollup_p1(SyncSketch& sk, uint32_t tree, uint32_t sub, uint32_t top) noexcept;
void wasm_glob_buckets(const SyncSketch& sk, uint32_t tbl, uint32_t count,
                       uint32_t shift, size_t tree_bytes, uint8_t* leaves) noexcept;
#endif

/* ==========================================================================
 * All 12 Mandatory `SYNC_CORE_ALGORITHMS` (Exact Itanium Mangled Signatures!)
 * ========================================================================== */
/* 1. sync_prp_init declared in ocelot_sync_prp.hpp */
OCELOT_NOINLINE void            sync_ingest_keys(SyncSketch& sk, const void* keys, size_t count) noexcept;
OCELOT_NOINLINE void            sync_finalize_sketch(SyncSketch& sk) noexcept;
OCELOT_NOINLINE ocelot_status_t sync_emit_frame(SyncEncoder& enc, uint8_t* dst, size_t cap) noexcept;
OCELOT_NOINLINE ocelot_status_t sync_consume_frame(SyncDecoder& dec, const uint8_t* src, size_t len) noexcept;
OCELOT_NOINLINE bool            sync_ingest_split(SyncDecoder& dec, uint32_t split_ord) noexcept;
OCELOT_NOINLINE void            sync_drain_peel(SyncDecoder& dec) noexcept;
OCELOT_NOINLINE bool            sync_solve_head(SyncDecoder& dec) noexcept;
OCELOT_NOINLINE bool            sync_build_local(SyncDecoder& dec, uint32_t g_begin, uint32_t g_end) noexcept;
OCELOT_NOINLINE bool            sync_solve_global(SyncDecoder& dec) noexcept;
OCELOT_NOINLINE bool            sync_dense_complete(SyncDecoder& dec) noexcept;
OCELOT_NOINLINE ocelot_status_t sync_verify_commit(SyncDecoder& dec) noexcept;

/* Supporting internal helpers across TUs */
ocelot_status_t sync_ingest_keys_mt(
    SyncSketch& sk,
    const void* keys,
    size_t count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void* pool_ctx,
    void* ext_scratch,
    bool is_decoder_scratch) noexcept;

void sync_bind_encoder_arena(SyncEncoder& enc) noexcept;
bool sync_bind_decoder_arena(SyncDecoder& dec, uint64_t sk0, uint64_t sk1) noexcept;
void sync_bind_plane1_overlay(SyncDecoder& dec) noexcept;
void sync_bind_plane2_overlay(SyncDecoder& dec) noexcept;

void sync_p1_init_state(SyncDecoder& dec) noexcept;
void sync_p1_ingest_head_moment(SyncDecoder& dec, uint32_t k_1idx, uint64_t s_odd_wire,
                                uint8_t root_par_wire, uint8_t root_chk_wire) noexcept;

bool sync_p2_prepare_groups(SyncDecoder& dec, bool allow_underdetermined = false) noexcept;
bool sync_m4ri_factor_and_backsub_local(SyncDecoder& dec, SyncDecWorkerScratch& ws,
                                        uint32_t g, uint32_t m_g, uint32_t n_g, uint32_t w_g) noexcept;
bool sync_m4ri_factor_and_backsub_core(SyncDecoder& dec) noexcept;

} // namespace ocelot

struct ocelot_sync_encoder_t {
    ocelot::SyncEncoder impl;
};

struct ocelot_sync_decoder_t {
    ocelot::SyncDecoder impl;
};

#endif /* OCELOT_INTERNAL_SYNC_INTERNAL_HPP */
