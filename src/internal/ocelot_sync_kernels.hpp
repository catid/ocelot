/*
 * Ocelot Wave 2 (`OCSY` 1.0) POD Kernel Descriptors
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Pure POD structs ONLY: zero STL headers, zero SIMD intrinsics, zero floating-point.
 */

#ifndef OCELOT_INTERNAL_SYNC_KERNELS_HPP
#define OCELOT_INTERNAL_SYNC_KERNELS_HPP

#include <stddef.h>
#include <stdint.h>
#include "ocelot_portability.hpp"

namespace ocelot {

static inline uint32_t sync_ctz64(uint64_t x) noexcept {
#if defined(__BMI__) || defined(__aarch64__) || defined(__wasm__)
    return static_cast<uint32_t>(__builtin_ctzll(x));
#elif defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    uint64_t r = 0ULL;
    __asm__("bsfq %1, %0" : "=r"(r) : "rm"(x) : "cc");
    return static_cast<uint32_t>(r);
#else
    static constexpr uint8_t kDeBruijn64[64] = {
         0,  1,  2, 53,  3,  7, 54, 27,  4, 38, 41,  8, 34, 55, 48, 28,
        62,  5, 39, 46, 44, 42, 22,  9, 24, 35, 59, 56, 49, 18, 29, 11,
        63, 52,  6, 26, 37, 40, 33, 47, 61, 45, 43, 21, 23, 58, 17, 10,
        51, 25, 36, 32, 60, 20, 57, 16, 50, 31, 19, 15, 30, 14, 13, 12
    };
    return kDeBruijn64[((x & (0ULL - x)) * 0x022FDD63CC95386DULL) >> 58u];
#endif
}

static inline uint32_t sync_ctz32(uint32_t x) noexcept {
#if defined(__BMI__) || defined(__aarch64__) || defined(__wasm__)
    return static_cast<uint32_t>(__builtin_ctz(x));
#else
    return sync_ctz64(static_cast<uint64_t>(x));
#endif
}

static constexpr uint64_t kSyncGf48Mask      = 0xFFFFFFFFFFFFULL;
static constexpr uint64_t kSyncGf48Poly      = 0x2DULL; /* x^48 + x^5 + x^3 + x^2 + 1 */
static constexpr uint64_t kSyncC1            = 0x9E3779B97F4BULL;
static constexpr uint64_t kSyncC1Inv         = 0x5096475F8E67ULL;
static constexpr uint64_t kSyncChkConst      = 0x00C4EC4B175A17E5ULL;

static constexpr uint32_t kSyncP2Groups      = 128u;
static constexpr uint32_t kSyncP2GroupMask   = 127u;
static constexpr uint32_t kSyncP2Tables      = 3u;
static constexpr uint32_t kSyncP2Slots       = 1024u;
static constexpr uint32_t kSyncP2SlotMask    = 1023u;
static constexpr uint32_t kSyncP2TotalSlots  = kSyncP2Groups * kSyncP2Tables * kSyncP2Slots; /* 393,216 */
static constexpr uint32_t kSyncP2DirtyWords  = kSyncP2TotalSlots / 64u;                      /* 6,144 */
static constexpr uint32_t kSyncP2DenseRows   = 11u;
static constexpr uint32_t kSyncGlobTrees     = 9u;
static constexpr uint32_t kSyncGlobDepth     = 10u;
static constexpr uint32_t kSyncGlobLeaves    = 1u << kSyncGlobDepth; /* 1,024 */
static constexpr uint32_t kSyncLocTrees      = 18u;
static constexpr uint32_t kSyncLocDepth      = 8u;
static constexpr uint32_t kSyncLocLeaves     = 1u << kSyncLocDepth;  /* 256 */
static constexpr uint32_t kSyncP1Depth       = 15u;
static constexpr uint32_t kSyncP1Leaves      = 1u << kSyncP1Depth;   /* 32,768 */
static constexpr uint32_t kSyncMaxGlobBudget = 6133u;
static constexpr uint32_t kSyncMaxCoreCols   = 6144u;                /* 12 * 512 */

struct alignas(32) OcelotSyncRhs256 {
    uint8_t b[32];
};

/* Session-bound immutable HKDF-SHA-256 round-key schedule (320 B exact) */
struct alignas(64) OcelotSyncPrpCtx {
    uint8_t  feistel[8][16];    /*   0..127: 4 Feistel rounds x 2 AESENC keys */
    uint8_t  vtc[4][16];        /* 128..191: DualVtc128 AESENC keys */
    uint8_t  coords[3][16];     /* 192..239: Plane-2 coordinate 3-round AESENC keys */
    uint8_t  dense[3][16];      /* 240..287: Plane-2 11-row dense GF(256) 3-round AESENC keys */
    uint8_t  session_tag[16];   /* 288..303: low 4 bytes = wire session_tag32 */
    uint32_t key_bytes;         /* 304..307: 8, 16, or 32 */
    uint32_t pv_bytes;          /* 308..311: key_bytes - 6 (2, 10, or 26) */
    uint32_t g_head;            /* 312..315: 12 or 24 */
    uint32_t stateless;         /* 316..319: 0 or 1 */
};
static_assert(sizeof(OcelotSyncPrpCtx) == 320u, "OcelotSyncPrpCtx must be 320 bytes");

/* Arena-backed 64-key SoA L1D staging tile (`0` large C++ stack buffers) */
struct alignas(64) OcelotSyncIngestTile {
    uint64_t u48[64];
    uint64_t ut[64];
    uint64_t u3[64];
    uint64_t u5[64];
    uint64_t chk[64];
    uint64_t p2h[64];           /* packed: g(7b) | (i0<<7) | (i1<<17) | (i2<<27) */
    uint64_t w8[64];            /* whitened 64-bit word for 8B keys */
    uint8_t  wbuf[64 * 32];     /* whitened 16B/32B records for wide keys */
    uint64_t sb_tmp[8][8];      /* workspace-resident 8-lane Stage-B scratch (0 [sp] Q-loads on ARM64) */
};

/* Per-worker / per-sketch algebraic & dense accumulators */
struct alignas(64) OcelotSyncAccumulators {
    OcelotSyncRhs256 dense_val[kSyncP2DenseRows];
    uint64_t         head_S[24];
    uint64_t         unred_lo[16];  /* scratch for delayed reduction */
    uint64_t         unred_hi[16];
    uint64_t         vtc0;
    uint64_t         vtc1;
    uint32_t         dense_cnt[88];
    uint32_t         subtract_vtc;  /* 0 = sender (+VTC), 1 = local receiver (-VTC) */
    uint32_t         stateless;     /* 0 or 1 */
    uint8_t          root_parity;
    uint8_t          root_chk3;
    uint8_t          pad[6];
};

struct OcelotSyncBch3Input {
    uint64_t s1;
    uint64_t s3;
    uint64_t s5;
    uint8_t  parity;
    uint8_t  pad[7];
};

struct OcelotSyncBch3Result {
    uint64_t roots[3];
    uint8_t  degree;
    uint8_t  valid;
    uint8_t  pad[6];
};

struct OcelotSyncBinarySystem {
    uint64_t*         mat;
    OcelotSyncRhs256* rhs;
    uint32_t*         piv_cols;
    uint32_t          nrows;
    uint32_t          ncols;
    uint32_t          stride64;
    uint32_t          pv_bytes;
    uint32_t          stateless;
    uint32_t          rank;
};

struct OcelotSyncBinarySolution {
    const uint64_t*   grp_items64;  /* local mode: [n_g] item index in low 20 bits; nullptr for core mode */
    const uint32_t*   free_cols;    /* [nullity] free column indices */
    OcelotSyncRhs256* item_v0;      /* local: [max_items], core: [ncols] out_z0 */
    uint64_t*         item_ng2;     /* local: [max_items * 2] primary 128-bit nullspace mask */
    uint64_t*         item_ng_hi;   /* local: [n_g * 2] overflow 128..255 bits (or nullptr) */
    uint16_t*         out_zmask;    /* core: [ncols] 16-bit free-var mask */
    uint32_t          nullity;
    uint32_t          is_core;      /* 0 = Stage-2A local backsub, 1 = Stage-2B global core backsub */
};

/* Arena-backed scratch view for M4RI, back-substitution, and batched BCH3 (keeps .su <= 4 KiB!) */
typedef void (*OcelotSyncParSlabBodyFn)(
    void* body_ctx, uint32_t wid, uint32_t nw, uint8_t* w_gray_mat, uint8_t* w_gray_rhs) noexcept;
typedef bool (*OcelotSyncParSlabRunFn)(
    void* par_owner, uint32_t nw, OcelotSyncParSlabBodyFn body_fn, void* body_ctx) noexcept;

struct alignas(64) OcelotSyncKernelScratch {
    uint8_t*               gray_mat_bytes;   /* >= 45,056 B (11 * 64 * 64 B) aligned 64; also reused for byte LUTs */
    uint8_t*               gray_rhs_bytes;   /* >= 22,528 B (11 * 64 * 32 B) aligned 64; also reused for pivot buffers */
    uint64_t*              orig_w0;          /* >= max(max_loc_rows, max_core_rows) + 16 */
    uint64_t*              cur_w0;           /* >= max(max_loc_rows, max_core_rows) + 16 */
    uint64_t*              row_aux64;        /* >= max_loc_rows * 4 words (reused as uint16_t row_zmask in core backsub) */
    uint16_t*              nz_r;             /* Stage-2A: ws.nz_r[3072] (6 KiB); Stage-2B: p2.core_nz_r[C] (<= 6,144) */
    void*                  par_owner = nullptr;        /* optional SyncDecoder* for Stage-2B parallel trailing slab sweeps */
    OcelotSyncParSlabRunFn par_run_slabs = nullptr;    /* nullptr in 1T / Stage-2A local */
    uint32_t               par_max_workers = 0u;       /* 0/1 = serial; 2..4 = parallel trailing slabs */
};

} // namespace ocelot

#endif /* OCELOT_INTERNAL_SYNC_KERNELS_HPP */
