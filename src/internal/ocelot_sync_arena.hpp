/*
 * Ocelot Wave 2 (`OCSY` 1.0) Checked Arena Sizing, Worker Scratch Views & Parallel Runner
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Exact Blueprint Section 3.5 budget (`D8 <= 15.75 MiB < 16.00 MiB` across all 4 modes).
 */

#ifndef OCELOT_INTERNAL_SYNC_ARENA_HPP
#define OCELOT_INTERNAL_SYNC_ARENA_HPP

#include "ocelot_sync_prp.hpp"

namespace ocelot {

static constexpr size_t kSyncHeaderArenaBytes = 65536u;   /* H = 64 KiB */
static constexpr size_t kSyncEncWorkerBytes   = 131072u;  /* 128 KiB per encoder worker */
static constexpr size_t kSyncDecWorkerBytes   = 262144u;  /* 256 KiB per decoder worker */
static constexpr size_t kSyncP1LeafOverlayMin = 2097152u; /* 2 * 32768 * 32 B = 2.0 MiB */
static constexpr size_t kSyncNgHiPoolBytes    = 262144u;  /* 256 KiB overflow pool */

static inline bool sync_align64_checked(size_t n, size_t& out) noexcept {
    if (n > SIZE_MAX - 63u) return false;
    out = (n + 63u) & ~static_cast<size_t>(63u);
    return true;
}

static inline bool sync_add_checked(size_t a, size_t b, size_t& out) noexcept {
    if (b > SIZE_MAX - a) return false;
    out = a + b;
    return true;
}

static inline bool sync_mul_checked(size_t a, size_t b, size_t& out) noexcept {
    if (a != 0u && b > SIZE_MAX / a) return false;
    out = a * b;
    return true;
}

/* Pure-integer floor(sqrt(n)) with 0 floating-point instructions */
static inline uint64_t sync_isqrt64(uint64_t n) noexcept {
    if (n < 2ULL) return n;
    uint64_t x = static_cast<uint64_t>(1ULL) << ((64u - static_cast<unsigned>(__builtin_clzll(n)) + 1u) >> 1u);
    for (;;) {
        const uint64_t nx = (x + n / x) >> 1u;
        if (nx >= x) return x;
        x = nx;
    }
}

/* Frozen global coupling law: G(0) = 0, G(b) = min(b, max(2048, ceil(32*sqrt(b))), 6133) */
static inline uint32_t sync_p2_global_budget(uint32_t b) noexcept {
    if (b == 0u) return 0u;
    const uint64_t prod = 1024ULL * static_cast<uint64_t>(b);
    const uint64_t root = sync_isqrt64(prod);
    uint32_t c = static_cast<uint32_t>((root * root < prod) ? (root + 1ULL) : root);
    if (c < 2048u) c = 2048u;
    if (c > kSyncMaxGlobBudget) c = kSyncMaxGlobBudget;
    return (b < c) ? b : c;
}

/* 60 canonical symmetric-difference tiers 0..59 (bits 2..7 of OCSY wire flags; 60..63 reserved) */
static constexpr uint8_t kSyncMaxDiffTiers = 60u;

static constexpr uint32_t kSyncCanonicalD[kSyncMaxDiffTiers] = {
    1024u,  1216u,  1440u,  1536u,  1664u,  1920u,  2048u,  2240u,
    2431u,  2624u,  2848u,  3072u,  3584u,  3840u,  4096u,  4416u,
    4800u,  5184u,  5632u,  6144u,  6656u,  7168u,  7680u,  8192u,
    8832u,  9408u, 10000u, 10752u, 11520u, 12288u, 13312u, 14336u,
   15360u, 16384u, 17664u, 18816u, 20000u, 21504u, 23040u, 24576u,
   26624u, 28672u, 30720u, 32768u, 35328u, 37632u, 40000u, 43008u,
   46464u, 50000u, 53760u, 57600u, 61440u, 65536u, 70400u, 75264u,
   80000u, 86400u, 93184u,100000u
};

static inline uint32_t sync_quantize_diff_tier(uint32_t max_diff, uint8_t& tier_out) noexcept {
    const uint32_t req = (max_diff < 1024u) ? 1024u : max_diff;
    for (uint8_t t = 0u; t < kSyncMaxDiffTiers; ++t) {
        if (kSyncCanonicalD[t] >= req) {
            tier_out = t;
            return kSyncCanonicalD[t];
        }
    }
    tier_out = static_cast<uint8_t>(kSyncMaxDiffTiers - 1u);
    return 100000u;
}

static inline void sync_tier_wire_bounds(uint8_t tier, uint32_t& D_out, uint32_t& R_out, uint32_t& S_out) noexcept {
    const uint32_t D = kSyncCanonicalD[(tier < kSyncMaxDiffTiers) ? tier : (kSyncMaxDiffTiers - 1u)];
    const uint32_t B = D + 640u;
    const uint32_t R = B + kSyncP2DenseRows;
    const uint32_t half_s = (D / 4u) + 512u;
    const uint32_t s_per_tree = (half_s < 32767u) ? half_s : 32767u;
    D_out = D;
    R_out = R;
    S_out = 2u * s_per_tree;
}

struct SyncArenaPlan {
    uint32_t D;           /* canonical quantized max(max_diff, 1024) */
    uint8_t  d_tier;      /* 0..59 canonical tier (60..63 reserved) */
    uint32_t P;           /* key_bytes - 6 */
    uint32_t s;           /* 1 if stateless else 0 */
    uint32_t ps;          /* P + s */
    uint32_t B;           /* D + 640 */
    uint32_t R;           /* B + 11 */
    uint32_t S;           /* 2 * min(32767, D/4 + 512) */
    uint32_t p1_depth;    /* smallest d in [1, 15] with (1<<d) > S/2 */
    uint32_t M;           /* G(B) <= 6133 */
    uint32_t C;           /* 512 * ceil((M + 11) / 512) <= 6144 */
    size_t   L_bytes;     /* A(19 * S) */
    size_t   X_bytes;     /* A((P + s) * R) */
    size_t   F_head;      /* max(2097152, X_bytes) */
    size_t   F_slots;     /* 393216 * (P + s) + 49152 */
    size_t   F_bytes;     /* F_head + F_slots */
    size_t   Loc_bytes;   /* A(8 * (D + 64)) */
    size_t   J_bytes;     /* A(80 * (S + 2) + 48 * (D + 64)) */
    size_t   Q2_v0;       /* A((P + s) * D) */
    size_t   Q2_ng2;      /* 16 * A(D) */
    size_t   Q2_core_mat; /* A(M * (C / 8)) */
    size_t   Q2_core_aux; /* 96 * C */
    size_t   Q2_bytes;    /* Q2_v0 + Q2_ng2 + 262144 + Q2_core_mat + Q2_core_aux */
    size_t   idx_cap;     /* owned open-addressed hash table capacity (power of 2) or 0 */
    size_t   idx_occ;     /* A(idx_cap) */
    size_t   idx_keys;    /* A(idx_cap * key_bytes) */
    size_t   idx_bytes;   /* idx_occ + idx_keys */
    size_t   enc_ws;      /* H + L + F + 131072 */
    size_t   dec_overlay; /* max(F_bytes, X_bytes + Loc_bytes + max(J_bytes, Q2_bytes)) */
    size_t   dec_ws;      /* H + L + dec_overlay + 262144 + idx_bytes */
};

/* Compact 64-byte staged key record for lock-free MT ingestion (1024 * 64 B = 64 KiB/worker!) */
struct alignas(64) SyncMtIngestRec {
    uint64_t u48_chk;    /* bits 0..47: u48, bits 48..50: chk */
    uint64_t ut;         /* bits 0..47: pi1(u48) */
    uint64_t u3;         /* bits 0..47: u48^3 */
    uint8_t  u5_le[6];   /* 48-bit u48^5 */
    uint8_t  p2h_le[6];  /* low 48 bits of p2h (37 bits active) */
    uint8_t  pay[26];    /* up to 26 payload bytes */
    uint8_t  pad[2];
};
static_assert(sizeof(SyncMtIngestRec) == 64u, "SyncMtIngestRec must be 64 bytes");

static constexpr uint32_t kSyncMtChunkPerWorker = 1024u;

/* 128 KiB per-worker encoder scratch (`sizeof == 131,072 B` exact) */
struct alignas(64) SyncEncWorkerScratch {
    OcelotSyncIngestTile   tile;                         /*  5,120 B */
    OcelotSyncAccumulators accum;                        /*  1,216 B */
    SyncMtIngestRec        recs[kSyncMtChunkPerWorker];  /* 65,536 B */
    uint32_t               rec_count;
    uint8_t                tree_scratch[kSyncEncWorkerBytes - sizeof(OcelotSyncIngestTile) - sizeof(OcelotSyncAccumulators) - (kSyncMtChunkPerWorker * sizeof(SyncMtIngestRec)) - 64u];
};
static_assert(sizeof(SyncEncWorkerScratch) == kSyncEncWorkerBytes, "SyncEncWorkerScratch must be 131072 bytes");

struct SyncM4riScratchGroup {
    alignas(64) uint8_t  gray_rhs[22528u];               /* 22,528 B */
    alignas(64) uint64_t orig_w0[1024u];                 /*  8,192 B */
    alignas(64) uint64_t cur_w0[1024u];                  /*  8,192 B */
};

/* 256 KiB per-worker decoder scratch (`sizeof == 262,144 B` exact, Blueprint Section 3.5) */
struct alignas(64) SyncDecWorkerScratch {
    union {
        struct {
            alignas(64) uint64_t         loc_mat[768u * 16u];  /* 98,304 B (96 KiB) */
            alignas(64) OcelotSyncRhs256 loc_rhs[1024u];       /* 32,768 B (32 KiB) */
        } s2a;
        SyncEncWorkerScratch ingest;                           /* 131,072 B (128 KiB) */
    } u;
    union {
        alignas(64) uint8_t  gray_mat[45056u];                 /* 45,056 B */
        alignas(64) uint8_t  bch_xpow_tbl[48u][24u][6u];       /*  6,912 B Plane-1 Frobenius table */
    };
    union {
        SyncM4riScratchGroup             m4;                   /* 38,912 B */
        alignas(64) OcelotSyncRhs256     grp_v0[1024u];        /* 32,768 B */
    } v;
    uint32_t             piv_cols[1024u];                      /*  4,096 B */
    uint32_t             row_ids[1024u];                       /*  4,096 B */
    uint16_t             nz_r[3072u];                          /*  6,144 B */
    alignas(64) uint64_t row_aux64[3072u];                     /* 24,576 B */
    alignas(64) uint64_t coords_tmp[1024u];                    /*  8,192 B */
};
static_assert(sizeof(SyncDecWorkerScratch) == kSyncDecWorkerBytes, "SyncDecWorkerScratch must be 262144 bytes");

/* Validate config (`OCELOT_OK` or specific status) and optionally resolve sync kernels */
ocelot_status_t sync_validate_config(
    const ::ocelot_sync_config_t* cfg,
    const OcelotKernelTable** kt_out = nullptr) noexcept;

/* Compute full checked arena plan for a validated config */
bool sync_compute_arena_plan(
    const ::ocelot_sync_config_t& cfg,
    SyncArenaPlan& plan_out) noexcept;

/* Fail-closed synchronous `ocelot_thread_fn_t` parallel-for runner (arena-resident launch context, 0 stack UAR!) */
typedef void (*SyncWorkerBodyFn)(void* body_ctx, uint32_t worker_idx, uint32_t num_workers) noexcept;

static constexpr uint32_t kSyncMaxParWorkers = 64u;

struct alignas(64) SyncParLaunchCtx {
    SyncWorkerBodyFn body_fn;
    void*            body_ctx;
    uint64_t         epoch_seq;
    uint64_t         active_epoch;
    uint64_t         claim_mask;
    uint64_t         done_mask;
    uint32_t         num_workers;
    uint32_t         in_flight;
    uint32_t         bad_call;
    uint32_t         async_poisoned;
    uint32_t         worker_status[kSyncMaxParWorkers];
};

ocelot_status_t sync_run_parallel(
    SyncParLaunchCtx& lctx,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void* pool_ctx,
    SyncWorkerBodyFn body_fn,
    void* body_ctx) noexcept;

} // namespace ocelot

#endif /* OCELOT_INTERNAL_SYNC_ARENA_HPP */
