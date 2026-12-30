/*
 * Ocelot (OCELOT_2.0) — Zero-Allocation SIMD Set, Key-Value, Multiset & Page Reconciliation
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef OCELOT_H
#define OCELOT_H

#include <stddef.h>
#include <stdint.h>

#if defined(OCELOT_STATIC)
#  define OCELOT_API extern
#elif defined(_WIN32) && defined(OCELOT_DLL)
#  if defined(OCELOT_BUILDING)
#    define OCELOT_API __declspec(dllexport)
#  else
#    define OCELOT_API __declspec(dllimport)
#  endif
#elif defined(OCELOT_BUILDING) && (defined(__GNUC__) || defined(__clang__))
#  define OCELOT_API __attribute__((visibility("default")))
#else
#  define OCELOT_API extern
#endif

#ifdef __cplusplus
#  define OCELOT_ENUM_U32 : int
extern "C" {
#else
#  define OCELOT_ENUM_U32
#endif

/* --------------------------------------------------------------------------
 * Version, Alignment & Wire Framing Constants
 * -------------------------------------------------------------------------- */

#define OCELOT_VERSION_MAJOR                   2u
#define OCELOT_VERSION_MINOR                   1u
#define OCELOT_VERSION_PATCH                   0u
#define OCELOT_API_VERSION                     2u

#define OCELOT_WORKSPACE_ALIGNMENT             64u

#define OCELOT_STREAM_WIRE_MAGIC_ANCHOR        UINT32_C(0x314C434F) /* "OCL1" LE */
#define OCELOT_STREAM_WIRE_MAGIC_CONT          UINT32_C(0x434C434F) /* "OCLC" LE */
#define OCELOT_STREAM_WIRE_MAJOR               1u
#define OCELOT_STREAM_WIRE_MINOR               0u
#define OCELOT_STREAM_WIRE_HEADER_BYTES        48u
#define OCELOT_STREAM_WIRE_CONT_HEADER_BYTES   20u /* 8 B continuation session tag */
#define OCELOT_STREAM_PACKET0_CELLS            16u
#define OCELOT_STREAM_PINSKETCH_D32_CAPACITY   32u
#define OCELOT_STREAM_PINSKETCH_BYTES          256u
#define OCELOT_CELL_END                        UINT32_C(0xffffffff)
#define OCELOT_MAX_CELL                        UINT32_C(0xfffffffe)

#define OCELOT_SYNC_WIRE_MAGIC                 UINT32_C(0x5953434f) /* "OCSY" LE */
#define OCELOT_SYNC_WIRE_MAJOR                 1u
#define OCELOT_SYNC_WIRE_MINOR                 0u
#define OCELOT_SYNC_WIRE_HEADER_BYTES          16u
#define OCELOT_SYNC_VTC_BYTES                  16u
#define OCELOT_SYNC_MAX_DIFF                   100000u
#define OCELOT_SYNC_DEFAULT_MTU                1408u
#define OCELOT_SYNC_MIN_MTU                    96u
#define OCELOT_SYNC_MAX_MTU                    8192u
#define OCELOT_SYNC_MAX_THREADS                64u

/* --------------------------------------------------------------------------
 * Status Codes & Incremental Poll Progress Model
 * -------------------------------------------------------------------------- */

typedef enum ocelot_status_t OCELOT_ENUM_U32 {
    OCELOT_OK                  = 0,
    OCELOT_NEED_MORE           = 1,
    OCELOT_INVALID_INPUT       = 2,
    OCELOT_INVALID_SIZE        = 3,
    OCELOT_UNSUPPORTED_VERSION = 4,
    OCELOT_UNSUPPORTED_PROFILE = 5,
    OCELOT_RESERVED_NONZERO    = 6,
    OCELOT_BUFFER_TOO_SMALL    = 7,
    OCELOT_UNALIGNED_ARENA     = 8,
    OCELOT_CAPACITY            = 9,
    OCELOT_DUPLICATE_KEY       = 10,
    OCELOT_MISSING_KEY         = 11,
    OCELOT_BAD_STATE           = 12,
    OCELOT_UNSUPPORTED_ISA     = 13,
    OCELOT_UNSUPPORTED_FLAGS   = 14,
    OCELOT_INCOMPLETE          = 15,
    OCELOT_CORRUPT             = 16,
    OCELOT_OUT_OF_ORDER        = 17,
    OCELOT_SESSION_MISMATCH    = 18,
    OCELOT_EXHAUSTED           = 19,
    OCELOT_MORE_WORK           = 20,
    OCELOT_STALLED             = 21,
    OCELOT_STATUS_PADDING      = 0x7fffffff
} ocelot_status_t;

typedef enum ocelot_progress_kind_t OCELOT_ENUM_U32 {
    OCELOT_PROGRESS_NEED_INPUT = 0,
    OCELOT_PROGRESS_MORE_WORK  = 1,
    OCELOT_PROGRESS_VERIFIED   = 2,
    OCELOT_PROGRESS_PADDING    = 0x7fffffff
} ocelot_progress_kind_t;

typedef struct ocelot_progress_t {
    ocelot_progress_kind_t kind;
    size_t                 remote_count;
    size_t                 local_count;
} ocelot_progress_t;

/* --------------------------------------------------------------------------
 * Runtime ISA Dispatch, Allocator, Executor & Zero-Copy Diff View
 * -------------------------------------------------------------------------- */

typedef enum ocelot_isa_t OCELOT_ENUM_U32 {
    OCELOT_ISA_AUTO             = 0,
    OCELOT_ISA_SCALAR           = 1,
    OCELOT_ISA_SSSE3            = 2,
    OCELOT_ISA_AVX2             = 3,
    OCELOT_ISA_AVX2_GFNI        = 4,
    OCELOT_ISA_AVX512           = 5,
    OCELOT_ISA_AVX512_GFNI_VAES = 6,
    OCELOT_ISA_NEON_V80         = 7, /* Baseline ARMv8.0-A AdvSIMD (0 +crypto) */
    OCELOT_ISA_NEON_PMULL       = 8, /* Runtime-gated ARMv8 Crypto (FEAT_PMULL + FEAT_AES) */
    OCELOT_ISA_WASM_SIMD128     = 9, /* WebAssembly SIMD128 */
    OCELOT_ISA_PADDING          = 0x7fffffff
} ocelot_isa_t;

typedef void (*ocelot_task_fn_t)(
    void *task_ctx,
    uint32_t thread_idx,
    uint32_t thread_count);

/*
 * Synchronous parallel-for hook: `thread_fn` MUST invoke
 * `task_fn(task_ctx, thread_idx, num_threads)` synchronously and EXACTLY ONCE
 * for every `thread_idx` in `[0, num_threads)` before returning.
 */
typedef void (*ocelot_thread_fn_t)(
    void *pool_ctx,
    uint32_t num_threads,
    ocelot_task_fn_t task_fn,
    void *task_ctx);

/*
 * Optional bound execution policy (`NULL` or `num_threads <= 1` selects serial 1T).
 * When `num_threads > 1`, `thread_fn` and 64 B-aligned `scratch` (`>= plan.*_scratch_bytes`)
 * are required. The descriptor fields are copied by value on `init`/`create`/`reset`.
 *
 * Scratch & thread-pool concurrency contract: callers sharing `scratch` across handles MUST
 * serialize calls that access `scratch`/`thread_fn` (note: local OS entropy failure during
 * `*_init` or `*_reset` returns `OCELOT_BAD_STATE`):
 *   - Stream: `ocelot_stream_encoder_ingest_batch`, `ocelot_stream_decoder_ingest_local_batch`,
 *             `ocelot_stream_encoder_reset(..., keep_keys=1)`, `ocelot_stream_decoder_reset(..., keep_keys=1)`.
 *   - Sync:   `ocelot_sync_encoder_ingest_batch`, `ocelot_sync_encoder_emit_frame` (first
 *             frame finalizes sketch), `ocelot_sync_decoder_ingest_local_batch`,
 *             `ocelot_sync_decoder_set_sorted_local`, `ocelot_sync_decoder_ingest_frame`
 *             (first frame finalizes local sketch), and `ocelot_sync_decoder_poll`.
 * All other operations (`add_key`, `remove_key`, `merge_partial`, `emit_cells`,
 * `stream_decoder_ingest_frame`, `diff_view`, `extract_diff`) never access `scratch`.
 */
typedef struct ocelot_exec_t {
    uint32_t           num_threads;
    ocelot_thread_fn_t thread_fn;
    void              *pool_ctx;
    void              *scratch;
    size_t             scratch_bytes;
} ocelot_exec_t;

/*
 * Caller-supplied aligned memory allocator for `*_create` / `*_destroy` convenience
 * constructors (`libocelot` itself links zero heap symbols).
 * `alloc(ctx, size, align)` must return `align`-byte-aligned memory (`align == 64`).
 */
typedef struct ocelot_allocator_t {
    void *(*alloc)(void *ctx, size_t size, size_t align);
    void  (*free)(void *ctx, void *ptr);
    void   *ctx;
} ocelot_allocator_t;

typedef struct ocelot_keys_view_t {
    const void *data;
    size_t      count;
    uint32_t    key_bytes;
} ocelot_keys_view_t;

typedef struct ocelot_diff_view_t {
    ocelot_keys_view_t remote_only; /* A \ B: ascending unsigned bytewise order */
    ocelot_keys_view_t local_only;  /* B \ A: ascending unsigned bytewise order */
} ocelot_diff_view_t;

/* --------------------------------------------------------------------------
 * 1. Global Diagnostics & Alignment (4 exports)
 * -------------------------------------------------------------------------- */

OCELOT_API uint32_t ocelot_api_version(void);

OCELOT_API const char *ocelot_status_string(
    ocelot_status_t status);

/* Reports the resolved stream ISA tier; sync callers should read `ocelot_sync_plan_t.resolved_isa`. */
OCELOT_API ocelot_status_t ocelot_active_isa(
    ocelot_isa_t isa_override,
    ocelot_isa_t *isa_out);

OCELOT_API size_t ocelot_workspace_alignment(void);

/* ==========================================================================
 * 2. Algebraic Coded-Cell Streaming Engine (`ocelot_stream_*`, `OCL1`/`OCLC`)
 * ========================================================================== */

typedef enum ocelot_count_width_t OCELOT_ENUM_U32 {
    OCELOT_COUNT_PACKED8       = 0, /* Default compact PAIR3 wire cell (21B on 4B/8B, 37B on 16B, 69B on 32B keys) */
    OCELOT_COUNT_ALIGNED32     = 1, /* 32-bit aligned PAIR3 wire count (24B on 4B/8B keys) */
    OCELOT_COUNT_PACKED8_TAG24 = 2, /* 20B compact 24-bit tag PAIR3 wire cell (4B/8B keys) */
    OCELOT_COUNT_PADDING       = 0x7fffffff
} ocelot_count_width_t;

/*
 * Coded-cell degree/skip schedule (`ocelot_stream_*`):
 *   - `OCELOT_SCHED_AUTO` (Beta=1.50): universal default across unknown and small/medium `d` (zero early-peel stall).
 *   - `OCELOT_SCHED_BETA_120` (Beta=1.20): lower wire overhead strictly when known/estimated `d >= 3,000` (avoid at `d <= 1,000`).
 *   - For one-shot `0.5 RTT` batch snapshots with `36 < d <= 100,000` (`8..32 B` keys), prefer `ocelot_sync_*` (`OCSY 1.0`).
 */
typedef enum ocelot_schedule_t OCELOT_ENUM_U32 {
    OCELOT_SCHED_AUTO     = 0, /* Universal default: Beta=1.50 PAIR3 Q24 schedule */
    OCELOT_SCHED_BETA_120 = 1, /* Large-gap PAIR3 Beta=1.20 Q24 schedule (use strictly when known/estimated d >= 3,000) */
    OCELOT_SCHED_BETA_162 = 2, /* Finite-stabilized Beta=1.62 Q24 schedule */
    OCELOT_SCHED_HARMONIC = 3, /* Exact 128-bit integer isqrt Yang rho(k)=2/(k+2) schedule */
    OCELOT_SCHED_PADDING  = 0x7fffffff
} ocelot_schedule_t;

typedef enum ocelot_prf_t OCELOT_ENUM_U32 {
    OCELOT_PRF_AES128_MMO = 0, /* 10-round FIPS-197 AES-128-MMO (default) */
    OCELOT_PRF_SIPHASH24  = 1, /* Universal SipHash-2-4-128 */
    OCELOT_PRF_PADDING    = 0x7fffffff
} ocelot_prf_t;

/* Stream feature flags. */
#define OCELOT_STREAM_FLAG_PINSKETCH_D32  0x0002u /* Include 256 B Packet-0 PinSketch (1-packet d <= 32 + stateful post-peel closure across d <= 36 on 4B/8B keys) */
#define OCELOT_STREAM_FLAG_COMMITMENT     0x0004u /* Track 32 B whole-set commitment on stateless max_keys == 0 encoders (local-only; 0 wire bits) */

/*
 * Deterministic schedule-aware auto-provisioned cell bound when `ocelot_stream_config_t.max_cells == 0`:
 *   - `eff_d = (max_diff > 0) ? max_diff : 64`
 *   - `OCELOT_SCHED_BETA_120`: `min(16777216, ceil(1.75 * eff_d) + 128)`
 *   - `OCELOT_SCHED_AUTO` / `BETA_162` / `HARMONIC`: `min(16777216, ceil(1.35 * eff_d) + 64)`
 * Note: `OCELOT_SCHED_AUTO`, `BETA_120`, and `BETA_162` coded cells are 100% prefix-independent of
 * `max_cells` (heterogeneous peer `max_cells` / `max_diff` never desyncs); `OCELOT_SCHED_HARMONIC`
 * bounds skip distances by `max_cells`, so `HARMONIC` peers must resolve the same `max_cells`.
 */
#define OCELOT_STREAM_AUTO_MAX_CELLS(max_diff, schedule) \
    ((uint32_t)((((uint32_t)(schedule) == (uint32_t)OCELOT_SCHED_BETA_120) \
        ? ((((uint64_t)(((uint32_t)(max_diff) > 0u) ? (uint32_t)(max_diff) : 64u) * 35ULL + 19ULL) / 20ULL) + 128ULL) \
        : ((((uint64_t)(((uint32_t)(max_diff) > 0u) ? (uint32_t)(max_diff) : 64u) * 27ULL + 19ULL) / 20ULL) + 64ULL)) > 16777216ULL \
        ? 16777216u \
        : (uint32_t)((((uint32_t)(schedule) == (uint32_t)OCELOT_SCHED_BETA_120) \
            ? ((((uint64_t)(((uint32_t)(max_diff) > 0u) ? (uint32_t)(max_diff) : 64u) * 35ULL + 19ULL) / 20ULL) + 128ULL) \
            : ((((uint64_t)(((uint32_t)(max_diff) > 0u) ? (uint32_t)(max_diff) : 64u) * 27ULL + 19ULL) / 20ULL) + 64ULL)))))

/* Low-level serialized 1-byte wire header flags (used in ocelot_stream_wire_header_t). */
#define OCELOT_STREAM_WIRE_FLAG_PINSKETCH_D32  0x02u
#define OCELOT_STREAM_WIRE_FLAG_PRF_AES128_MMO 0x04u
#define OCELOT_STREAM_WIRE_FLAG_SCHED_SHIFT    4u
#define OCELOT_STREAM_WIRE_FLAG_SCHED_MASK     0x30u
#define OCELOT_STREAM_WIRE_FLAGS_VALID_MASK    0x36u

typedef struct ocelot_stream_encoder_t ocelot_stream_encoder_t;
typedef struct ocelot_stream_decoder_t ocelot_stream_decoder_t;

/*
 * Zero-init-friendly typed streaming session configuration (`ocelot_stream_config_t cfg = { ... };`).
 * `exporter_32` and `remote_commitment_32` are nullable pointers to 32-byte buffers (`NULL` = absent),
 * copied during `init`/`create`/`reset`.
 */
typedef struct ocelot_stream_config_t {
    uint8_t        key_bytes;             /* 4, 8 (or 0 -> 8), 16, or 32 */
    uint8_t        count_width;           /* ocelot_count_width_t */
    uint8_t        schedule;              /* ocelot_schedule_t */
    uint8_t        prf;                   /* ocelot_prf_t */
    uint8_t        isa;                   /* ocelot_isa_t (0 = OCELOT_ISA_AUTO) */
    uint16_t       flags;                 /* OCELOT_STREAM_FLAG_* bitmask */
    uint32_t       max_keys;              /* 0 = stateless O(m); >0 = tracked local/encoder key capacity */
    uint32_t       max_cells;             /* Provisioned coded-cell prefix bound in [0, 16777216] (0 -> OCELOT_STREAM_AUTO_MAX_CELLS) */
    uint32_t       max_diff;              /* Max total recovered items across both directions (0..0x3FFFFFFF; 0 = identical sets) */
    uint32_t       peel_gate_x100;        /* 0 = disabled; >0 = contiguous-prefix energy gate threshold x100 */
    uint8_t        session_id[16];        /* 128-bit session nonce (full 16 B in Frame 0, low 8 B in cont frames) */
    const uint8_t *exporter_32;           /* Optional 32 B authenticated channel exporter (`NULL` = absent) */
    const uint8_t *remote_commitment_32;  /* Optional 32 B whole-set consistency commitment (`NULL` = absent) */
} ocelot_stream_config_t;

typedef struct ocelot_stream_plan_t {
    size_t       encoder_workspace_bytes;
    size_t       decoder_workspace_bytes;
    size_t       encoder_scratch_bytes;
    size_t       decoder_scratch_bytes;
    size_t       alignment;
    size_t       packet0_frame_bytes;
    uint32_t     wire_cell_bytes;
    uint8_t      wire_profile;
    uint8_t      wire_flags;
    uint16_t     reserved_pad;
    ocelot_isa_t resolved_isa;
} ocelot_stream_plan_t;

/* Exact 48-byte Frame-0 Session Anchor Wire Header (`cell_start == 0`) */
typedef struct ocelot_stream_wire_header_t {
    uint32_t magic;          /* OCELOT_STREAM_WIRE_MAGIC_ANCHOR ("OCL1") or CONT ("OCLC") */
    uint8_t  version_major;  /* 1 */
    uint8_t  version_minor;  /* 0 */
    uint8_t  profile;        /* Serialized wire profile byte */
    uint8_t  flags;          /* Serialized OCELOT_STREAM_WIRE_FLAG_* byte */
    uint32_t cell_start;     /* 0 for anchor frame; >= 1 for continuation frame */
    uint32_t cell_count;     /* Number of coded cells carried in this frame (>= 1) */
    uint8_t  session_id[16]; /* Full 128-bit session_id (low 64 bits echoed in continuation frames) */
    uint8_t  vtc_sum128[16]; /* Z/2^128Z wrapping VTC sum (LE lo64, hi64) */
} ocelot_stream_wire_header_t;

/* Exact 20-byte Continuation Frame Wire Layout (`cell_start >= 1`, 64-bit session tag) */
typedef struct ocelot_stream_wire_cont_header_t {
    uint32_t magic;          /* OCELOT_STREAM_WIRE_MAGIC_CONT ("OCLC" LE) */
    uint8_t  profile;        /* Serialized wire profile byte */
    uint8_t  flags;          /* Serialized OCELOT_STREAM_WIRE_FLAG_* byte */
    uint16_t cell_count;     /* 1..65535 coded cells in this continuation frame */
    uint32_t cell_start;     /* First coded-cell index in [1, OCELOT_MAX_CELL] */
    uint8_t  session_tag[8]; /* Low 64 bits of session_id */
} ocelot_stream_wire_cont_header_t;

typedef char ocelot_stream_abi_static_checks[
    (sizeof(ocelot_status_t) == 4 &&
     sizeof(ocelot_isa_t) == 4 &&
     sizeof(ocelot_progress_t) == 3u * sizeof(size_t) &&
     sizeof(ocelot_exec_t) == 5u * sizeof(void *) &&
     sizeof(ocelot_allocator_t) == 3u * sizeof(void *) &&
     sizeof(ocelot_keys_view_t) == 3u * sizeof(size_t) &&
     sizeof(ocelot_diff_view_t) == 2u * sizeof(ocelot_keys_view_t) &&
     sizeof(ocelot_stream_config_t) == 40u + 2u * sizeof(void *) &&
     sizeof(ocelot_stream_plan_t) == (((6u * sizeof(size_t) + 12u) + sizeof(size_t) - 1u) / sizeof(size_t)) * sizeof(size_t) &&
     sizeof(ocelot_stream_wire_header_t) == 48 &&
     sizeof(ocelot_stream_wire_cont_header_t) == 20)
    ? 1 : -1];

OCELOT_API ocelot_status_t ocelot_stream_plan(
    const ocelot_stream_config_t *config,
    uint32_t max_threads,
    ocelot_stream_plan_t *plan_out);

OCELOT_API ocelot_status_t ocelot_stream_frame_bytes(
    const ocelot_stream_plan_t *plan,
    uint32_t cell_start,
    uint32_t cell_count,
    size_t *bytes_out);

OCELOT_API uint32_t ocelot_stream_estimated_wire_crossover(
    uint32_t set_cardinality,
    uint32_t key_bytes);

OCELOT_API uint32_t ocelot_stream_burst_interleave32_frame(
    uint32_t slot_idx);

OCELOT_API uint32_t ocelot_stream_schedule_tx_frame(
    uint32_t tx_slot,
    uint32_t anchor_dup_slot,
    uint32_t use_interleave32);

OCELOT_API ocelot_status_t ocelot_stream_wire_header_encode(
    const ocelot_stream_wire_header_t *header,
    void *dst,
    size_t dst_bytes,
    size_t *written_out);

OCELOT_API ocelot_status_t ocelot_stream_wire_header_decode(
    const void *src,
    size_t src_bytes,
    ocelot_stream_wire_header_t *header_out,
    size_t *header_bytes_out);

OCELOT_API ocelot_status_t ocelot_stream_encoder_init(
    const ocelot_stream_config_t *config,
    void *arena,
    size_t arena_bytes,
    const ocelot_exec_t *exec,
    ocelot_stream_encoder_t **encoder_out);

OCELOT_API ocelot_status_t ocelot_stream_encoder_create(
    const ocelot_stream_config_t *config,
    const ocelot_allocator_t *alloc,
    const ocelot_exec_t *exec,
    ocelot_stream_encoder_t **encoder_out);

OCELOT_API void ocelot_stream_encoder_destroy(
    ocelot_stream_encoder_t *encoder);

OCELOT_API ocelot_status_t ocelot_stream_encoder_reset(
    ocelot_stream_encoder_t *encoder,
    const ocelot_stream_config_t *config,
    const ocelot_exec_t *exec,
    uint32_t keep_keys);

OCELOT_API ocelot_status_t ocelot_stream_encoder_ingest_batch(
    ocelot_stream_encoder_t *encoder,
    const void *keys,
    size_t key_count);

OCELOT_API ocelot_status_t ocelot_stream_encoder_add_key(
    ocelot_stream_encoder_t *encoder,
    const void *key);

OCELOT_API ocelot_status_t ocelot_stream_encoder_remove_key(
    ocelot_stream_encoder_t *encoder,
    const void *key);

OCELOT_API ocelot_status_t ocelot_stream_encoder_merge_partial(
    ocelot_stream_encoder_t *dst,
    const ocelot_stream_encoder_t *src);

OCELOT_API ocelot_status_t ocelot_stream_encoder_emit_cells(
    ocelot_stream_encoder_t *encoder,
    uint32_t cell_start,
    uint32_t cell_count,
    void *dst,
    size_t dst_bytes,
    size_t *written_out);

/*
 * Produce the 32-byte order-independent whole-set consistency commitment for `encoder`
 * (verified on the peer decoder via `ocelot_stream_config_t.remote_commitment_32`).
 * Always available when `max_keys > 0` (computed on demand with zero ingest overhead);
 * stateless encoders (`max_keys == 0`) must set `OCELOT_STREAM_FLAG_COMMITMENT` (or non-NULL
 * `remote_commitment_32`), returning `OCELOT_BAD_STATE` otherwise.
 */
OCELOT_API ocelot_status_t ocelot_stream_encoder_commitment(
    const ocelot_stream_encoder_t *encoder,
    uint8_t commitment_out[32]);

OCELOT_API ocelot_status_t ocelot_stream_decoder_init(
    const ocelot_stream_config_t *config,
    void *arena,
    size_t arena_bytes,
    const ocelot_exec_t *exec,
    ocelot_stream_decoder_t **decoder_out);

OCELOT_API ocelot_status_t ocelot_stream_decoder_create(
    const ocelot_stream_config_t *config,
    const ocelot_allocator_t *alloc,
    const ocelot_exec_t *exec,
    ocelot_stream_decoder_t **decoder_out);

OCELOT_API void ocelot_stream_decoder_destroy(
    ocelot_stream_decoder_t *decoder);

OCELOT_API ocelot_status_t ocelot_stream_decoder_reset(
    ocelot_stream_decoder_t *decoder,
    const ocelot_stream_config_t *config,
    const ocelot_exec_t *exec,
    uint32_t keep_keys);

OCELOT_API ocelot_status_t ocelot_stream_decoder_ingest_local_batch(
    ocelot_stream_decoder_t *decoder,
    const void *keys,
    size_t key_count);

/*
 * Ingest a remote `OCL1` anchor or `OCLC` continuation datagram.
 * Duplicate retransmissions of an already-ingested frame cell range are treated
 * as benign `OCELOT_OK` no-ops (0 state mutation).
 */
OCELOT_API ocelot_status_t ocelot_stream_decoder_ingest_frame(
    ocelot_stream_decoder_t *decoder,
    const void *frame,
    size_t frame_bytes);

OCELOT_API uint32_t ocelot_stream_decoder_has_anchor(
    const ocelot_stream_decoder_t *decoder);

OCELOT_API uint32_t ocelot_stream_decoder_contiguous_prefix_cells(
    const ocelot_stream_decoder_t *decoder);

/*
 * Advance streaming reconciliation (Packet-0 PinSketch and PAIR3 coded-cell peeling)
 * by up to `work_budget` cell pops (`UINT32_MAX` drains until quiescent).
 * Returns `OCELOT_OK` with `progress_out->kind` in `{NEED_INPUT, MORE_WORK, VERIFIED}`,
 * or an error status (`OCELOT_CORRUPT`, `OCELOT_CAPACITY`, `OCELOT_EXHAUSTED`, `OCELOT_STALLED`).
 */
OCELOT_API ocelot_status_t ocelot_stream_decoder_poll(
    ocelot_stream_decoder_t *decoder,
    uint32_t work_budget,
    uint32_t force_attempt,
    ocelot_progress_t *progress_out);

/*
 * Return zero-copy read-only views into the decoder's verified sorted diff buffers
 * (`remote_only` = A \ B, `local_only` = B \ A, ascending bytewise order).
 * Valid strictly after `OCELOT_PROGRESS_VERIFIED` until the next `reset` or `destroy`;
 * `.data` may be `NULL` when `.count == 0`.
 */
OCELOT_API ocelot_status_t ocelot_stream_decoder_diff_view(
    const ocelot_stream_decoder_t *decoder,
    ocelot_diff_view_t *view_out);

/*
 * Copy verified diff keys into caller buffers. `remote_capacity` and `local_capacity`
 * are measured in KEY COUNTS (not bytes). On any non-`OCELOT_OK` status (including
 * `OCELOT_BUFFER_TOO_SMALL`), output buffers and `remote_count_out` / `local_count_out`
 * remain untouched; query required counts via verified `ocelot_progress_t` or
 * `ocelot_stream_decoder_diff_view()`. `remote_only` / `local_only` may be `NULL` when
 * the corresponding capacity is `0`.
 */
OCELOT_API ocelot_status_t ocelot_stream_decoder_extract_diff(
    const ocelot_stream_decoder_t *decoder,
    void *remote_only,
    size_t remote_capacity,
    void *local_only,
    size_t local_capacity,
    size_t *remote_count_out,
    size_t *local_count_out);

/* ==========================================================================
 * 3. One-Way Rateless Coupled Haar & Grouped Sync Engine (`ocelot_sync_*`, `OCSY`)
 *
 * Security, Ordering & Transport Contract:
 * - `session_id[16]` MUST be non-zero (e.g., 128-bit CSPRNG session nonce).
 * - `exporter_32` SHOULD hold a 32-byte authenticated channel exporter (RFC 8446 / Noise)
 *   to derive per-session secret keys for the 4-round AESENC Feistel locator PRP and
 *   forced-odd `DualVtc128` additive verifier.
 * - Integrity scope: `DualVtc128` is a fast non-cryptographic algebraic checksum whose
 *   `<= 2^-126` per-candidate collision bound is an idealized model under independent uniform
 *   hashes, hash-independent discrepancies, and an odd-multiplicity discrepancy between honest
 *   peers (not an unconditional guarantee, and NOT a cryptographic MAC/PRF against an active
 *   adversary). When `exporter_32 == NULL` (which requires `OCELOT_SYNC_FLAG_PUBLIC_SESSION`),
 *   HKDF derives keys from `IKM = 0^32`, making the PRP and `DualVtc128` keys public and
 *   allowing forged multi-key collisions (if `exporter_32 != NULL`, the exporter is still used
 *   even if `OCELOT_SYNC_FLAG_PUBLIC_SESSION` is set). Wrap `OCSY` frames inside authenticated
 *   transport/AEAD (TLS 1.3 / QUIC / Noise) against active network attackers; against malicious
 *   authenticated peers, independently verify recovered diffs at the application layer.
 * - HKDF-SHA256 transcript: `PRK = HKDF-Extract(salt = session_id[16], IKM = exporter_32 ? exporter_32 : 0^32)`,
 *   `info = "OCSY" || U8(1) || U8(0) || U8(mode_flags) || U8(key_bytes) || U8(has_exporter ? 32 : 0)`.
 *   `max_diff` is excluded from HKDF so heterogeneous peers (`1,024 .. 100,000`) interoperate
 *   in unicast and 1-to-many multicast without matching `max_diff`.
 * - `OCSY` requires ordered contiguous-prefix frame delivery (`frame_seq = 0, 1, 2, ...`).
 * - `OCELOT_STORAGE_SORTED_VIEW` (`ocelot_sync_decoder_set_sorted_local`) requires strictly
 *   ascending unsigned lexicographic (`memcmp`) key order and immutable lifetime until
 *   `reset` or `destroy`.
 * ========================================================================== */

typedef enum ocelot_orientation_t OCELOT_ENUM_U32 {
    OCELOT_ORIENT_MEMBER_INDEX = 0, /* Stateful receiver membership lookup (`OWNED_INDEX` or `SORTED_VIEW`) */
    OCELOT_ORIENT_MOD4         = 1, /* Wire carries 1-bit mod-4 counts (supports `STORAGE_NONE` stateless receivers) */
    OCELOT_ORIENT_PADDING      = 0x7fffffff
} ocelot_orientation_t;

typedef enum ocelot_storage_t OCELOT_ENUM_U32 {
    OCELOT_STORAGE_NONE        = 0, /* No local key index (valid for encoders and `MOD4` decoders) */
    OCELOT_STORAGE_OWNED_INDEX = 1, /* Salted SipHash-1-3 arena hash table (`max_keys > 0` required) */
    OCELOT_STORAGE_SORTED_VIEW = 2, /* Immutable caller-owned sorted slice bound once via `set_sorted_local` (decoders) */
    OCELOT_STORAGE_PADDING     = 0x7fffffff
} ocelot_storage_t;

/* Explicit opt-in required when `exporter_32 == NULL` (uses `IKM = 0^32` public PRP/DualVtc128 keys; non-adversarial integrity only — wrap in TLS/QUIC/Noise against network attackers and verify diffs at the application layer against malicious peers). */
#define OCELOT_SYNC_FLAG_PUBLIC_SESSION  0x01u

/* Serialized 1-byte `OCSY` wire header flags (`bits 0..1` = mode, `bits 2..7` = sender canonical D tier `0..59`; `60..63` reserved). */
#define OCELOT_SYNC_WIRE_STATELESS       0x01u
#define OCELOT_SYNC_WIRE_G24             0x02u
#define OCELOT_SYNC_WIRE_MODE_MASK       0x03u
#define OCELOT_SYNC_WIRE_TIER_SHIFT      2u

typedef struct ocelot_sync_encoder_t ocelot_sync_encoder_t;
typedef struct ocelot_sync_decoder_t ocelot_sync_decoder_t;

typedef struct ocelot_sync_config_t {
    uint8_t        key_bytes;     /* 8 (or 0 -> 8), 16, or 32 */
    uint8_t        orientation;   /* ocelot_orientation_t */
    uint8_t        storage;       /* ocelot_storage_t */
    uint8_t        head_moments;  /* 12 (or 0 -> 12, Gold G12) or 24 (G24) */
    uint8_t        isa;           /* ocelot_isa_t (0 = OCELOT_ISA_AUTO) */
    uint8_t        flags;         /* OCELOT_SYNC_FLAG_* bitmask */
    uint16_t       mtu_bytes;     /* 0 -> OCELOT_SYNC_DEFAULT_MTU (1408), else [96, 8192] */
    uint32_t       max_keys;      /* Provisioned key-index capacity (required >0 for `OWNED_INDEX`) */
    uint32_t       max_diff;      /* Provisioned symmetric difference ceiling in [1, 100000] */
    uint8_t        session_id[16];/* Mandatory non-zero 128-bit session nonce */
    const uint8_t *exporter_32;   /* 32 B authenticated channel exporter (`NULL` requires `PUBLIC_SESSION`) */
} ocelot_sync_config_t;

typedef struct ocelot_sync_plan_t {
    size_t       encoder_workspace_bytes;
    size_t       decoder_workspace_bytes;
    size_t       encoder_scratch_bytes;
    size_t       decoder_scratch_bytes;
    size_t       alignment;
    size_t       max_frame_bytes;
    uint32_t     canonical_max_diff;
    ocelot_isa_t resolved_isa;
} ocelot_sync_plan_t;

/* Exact 16-byte decoded OCSY wire frame header (Frame 0 is followed by 16 B DualVtc128) */
typedef struct ocelot_sync_wire_header_t {
    uint32_t magic;         /* OCELOT_SYNC_WIRE_MAGIC ("OCSY" LE) */
    uint8_t  version_major; /* 1 */
    uint8_t  version_minor; /* 0 */
    uint8_t  key_bytes;     /* 8, 16, or 32 */
    uint8_t  flags;         /* OCELOT_SYNC_WIRE_* | (sender_tier << 2) */
    uint32_t session_tag32; /* 32-bit HKDF session binding tag (LE) */
    uint16_t frame_seq;     /* 0-based monotonic frame sequence number */
    uint16_t bit_len;       /* Valid bitstream bits carried in this frame */
} ocelot_sync_wire_header_t;

typedef char ocelot_sync_abi_static_checks[
    (sizeof(ocelot_sync_config_t) == 32u + sizeof(void *) &&
     sizeof(ocelot_sync_plan_t) == 6u * sizeof(size_t) + 8u &&
     sizeof(ocelot_sync_wire_header_t) == 16 &&
     offsetof(ocelot_sync_wire_header_t, session_tag32) == 8 &&
     offsetof(ocelot_sync_wire_header_t, frame_seq) == 12 &&
     offsetof(ocelot_sync_wire_header_t, bit_len) == 14) ? 1 : -1];

OCELOT_API ocelot_status_t ocelot_sync_plan(
    const ocelot_sync_config_t *config,
    uint32_t max_threads,
    ocelot_sync_plan_t *plan_out);

OCELOT_API ocelot_status_t ocelot_sync_wire_header_decode(
    const void *frame,
    size_t frame_bytes,
    ocelot_sync_wire_header_t *header_out);

OCELOT_API ocelot_status_t ocelot_sync_encoder_init(
    const ocelot_sync_config_t *config,
    void *workspace,
    size_t workspace_bytes,
    const ocelot_exec_t *exec,
    ocelot_sync_encoder_t **encoder_out);

OCELOT_API ocelot_status_t ocelot_sync_encoder_create(
    const ocelot_sync_config_t *config,
    const ocelot_allocator_t *alloc,
    const ocelot_exec_t *exec,
    ocelot_sync_encoder_t **encoder_out);

OCELOT_API void ocelot_sync_encoder_destroy(
    ocelot_sync_encoder_t *encoder);

OCELOT_API ocelot_status_t ocelot_sync_encoder_reset(
    ocelot_sync_encoder_t *encoder,
    const ocelot_sync_config_t *config,
    const ocelot_exec_t *exec);

OCELOT_API ocelot_status_t ocelot_sync_encoder_ingest_batch(
    ocelot_sync_encoder_t *encoder,
    const void *keys,
    size_t key_count);

OCELOT_API ocelot_status_t ocelot_sync_encoder_merge_partial(
    ocelot_sync_encoder_t *dst,
    const ocelot_sync_encoder_t *src);

OCELOT_API ocelot_status_t ocelot_sync_encoder_emit_frame(
    ocelot_sync_encoder_t *encoder,
    void *frame_out,
    size_t frame_capacity,
    size_t *frame_bytes_out);

OCELOT_API ocelot_status_t ocelot_sync_decoder_init(
    const ocelot_sync_config_t *config,
    void *workspace,
    size_t workspace_bytes,
    const ocelot_exec_t *exec,
    ocelot_sync_decoder_t **decoder_out);

OCELOT_API ocelot_status_t ocelot_sync_decoder_create(
    const ocelot_sync_config_t *config,
    const ocelot_allocator_t *alloc,
    const ocelot_exec_t *exec,
    ocelot_sync_decoder_t **decoder_out);

OCELOT_API void ocelot_sync_decoder_destroy(
    ocelot_sync_decoder_t *decoder);

OCELOT_API ocelot_status_t ocelot_sync_decoder_reset(
    ocelot_sync_decoder_t *decoder,
    const ocelot_sync_config_t *config,
    const ocelot_exec_t *exec);

OCELOT_API ocelot_status_t ocelot_sync_decoder_ingest_local_batch(
    ocelot_sync_decoder_t *decoder,
    const void *keys,
    size_t key_count);

/*
 * Bind an immutable, strictly ascending unsigned bytewise (`memcmp`) sorted local key slice
 * for `OCELOT_STORAGE_SORTED_VIEW`, validating order once and ingesting into the local sketch.
 * The caller MUST keep `[sorted_keys, sorted_keys + key_count * key_bytes)` alive and unmodified
 * until `ocelot_sync_decoder_reset` or `ocelot_sync_decoder_destroy`.
 */
OCELOT_API ocelot_status_t ocelot_sync_decoder_set_sorted_local(
    ocelot_sync_decoder_t *decoder,
    const void *sorted_keys,
    size_t key_count);

OCELOT_API ocelot_status_t ocelot_sync_decoder_ingest_frame(
    ocelot_sync_decoder_t *decoder,
    const void *frame,
    size_t frame_bytes);

OCELOT_API ocelot_status_t ocelot_sync_decoder_poll(
    ocelot_sync_decoder_t *decoder,
    ocelot_progress_t *progress_out);

/*
 * Return zero-copy read-only views into the decoder's verified sorted diff buffers
 * (`remote_only` = A \ B, `local_only` = B \ A, ascending bytewise order).
 * Valid strictly after `OCELOT_PROGRESS_VERIFIED` until the next `reset` or `destroy`;
 * `.data` may be `NULL` when `.count == 0`.
 */
OCELOT_API ocelot_status_t ocelot_sync_decoder_diff_view(
    const ocelot_sync_decoder_t *decoder,
    ocelot_diff_view_t *view_out);

/*
 * Copy verified diff keys into caller buffers. `remote_capacity` and `local_capacity`
 * are measured in KEY COUNTS (not bytes). On any non-`OCELOT_OK` status (including
 * `OCELOT_BUFFER_TOO_SMALL`), output buffers and `remote_count_out` / `local_count_out`
 * remain untouched; query required counts via verified `ocelot_progress_t` or
 * `ocelot_sync_decoder_diff_view()`. Buffer pointers may be `NULL` when their
 * corresponding capacity is `0`.
 */
OCELOT_API ocelot_status_t ocelot_sync_decoder_extract_diff(
    const ocelot_sync_decoder_t *decoder,
    void *remote_only,
    size_t remote_capacity,
    void *local_only,
    size_t local_capacity,
    size_t *remote_count_out,
    size_t *local_count_out);


/* --------------------------------------------------------------------------
 * 4. Key-Value Map & Arbitrary-Multiplicity Multiset Engine (`ocelot_kv_*`)
 * -------------------------------------------------------------------------- */

#define OCELOT_KV_WIRE_MAGIC_ANCHOR        UINT32_C(0x564B434F) /* "OCKV" LE */
#define OCELOT_KV_WIRE_MAGIC_CONT          UINT32_C(0x434B434F) /* "OCKC" LE */
#define OCELOT_KV_WIRE_MAJOR               2u
#define OCELOT_KV_WIRE_MINOR               0u
#define OCELOT_KV_WIRE_HEADER_BYTES        48u
#define OCELOT_KV_WIRE_CONT_HEADER_BYTES   20u
#define OCELOT_KV_PACKET0_CELLS            16u
#define OCELOT_KV_MAX_INLINE_BYTES         512u
#define OCELOT_KV_DEFAULT_INLINE           64u
#define OCELOT_KV_MAX_DIFF                 1000000u

#define OCELOT_KV_FLAG_NONE           0x0000u
#define OCELOT_KV_FLAG_PINSKETCH_D32  0x0002u /* Include 256 B Packet-0 PinSketch (MAP mode, 4B/8B keys, value_slot_bytes == 0) */
#define OCELOT_KV_FLAG_PUBLIC_SESSION 0x0004u /* Required when exporter_32 == NULL (if exporter_32 != NULL, exporter_32 is still used) */
#define OCELOT_KV_FLAG_COMMITMENT     0x0008u /* Track 32 B whole-store commitment on stateless max_records == 0 encoders (0 wire bits) */

typedef enum ocelot_kv_mode_t OCELOT_ENUM_U32 {
    OCELOT_KV_MODE_MAP      = 0, /* Unique primary-key map: GF(2^64) 0x1B Cauchy-Schwarz + inline v_A XOR v_B */
    OCELOT_KV_MODE_MULTISET = 1, /* Arbitrary signed int32 multiplicity bag: Mersenne F_(2^61-1) moments */
    OCELOT_KV_MODE_PADDING  = 0x7fffffff
} ocelot_kv_mode_t;

typedef enum ocelot_kv_value_kind_t OCELOT_ENUM_U32 {
    OCELOT_KV_VALUE_FIXED   = 0, /* Every value is exact `value_slot_bytes` (0..512 B; 0 B = key-only/multiset) */
    OCELOT_KV_VALUE_VARLEN  = 1, /* Variable `0..value_slot_bytes` inline; `> value_slot_bytes` emits 128b digest */
    OCELOT_KV_VALUE_PADDING = 0x7fffffff
} ocelot_kv_value_kind_t;

typedef enum ocelot_kv_diff_op_t OCELOT_ENUM_U32 {
    OCELOT_KV_OP_INSERT          = 0, /* Present on remote A, absent on local B (inline value recovered) */
    OCELOT_KV_OP_DELETE          = 1, /* Absent on remote A, present on local B */
    OCELOT_KV_OP_MUTATE          = 2, /* Present on both with v_A != v_B (inline v_A recovered in 0-RTT) */
    OCELOT_KV_OP_INSERT_OVERSIZE = 3, /* Insert with len(v_A) > value_slot_bytes (`remote_digest128` valid) */
    OCELOT_KV_OP_MUTATE_OVERSIZE = 4, /* Mutate with len(v_A) > value_slot_bytes (`remote_digest128` & `value_bytes` valid) */
    OCELOT_KV_OP_MULTISET_DELTA  = 5, /* Multiset mode: non-zero `delta_multiplicity = mu_A(k) - mu_B(k)` */
    OCELOT_KV_OP_PADDING         = 0x7fffffff
} ocelot_kv_diff_op_t;

typedef struct ocelot_kv_encoder_t ocelot_kv_encoder_t;
typedef struct ocelot_kv_decoder_t ocelot_kv_decoder_t;

typedef struct ocelot_kv_config_t {
    uint8_t        key_bytes;            /* 4, 8 (or 0 -> 8), 16, or 32 */
    uint8_t        mode;                 /* ocelot_kv_mode_t */
    uint8_t        value_kind;           /* ocelot_kv_value_kind_t */
    uint8_t        schedule;             /* ocelot_schedule_t (`AUTO` Beta=1.50 default) */
    uint8_t        prf;                  /* ocelot_prf_t (`AES128_MMO` default, `SIPHASH24` fallback) */
    uint8_t        isa;                  /* ocelot_isa_t (`0` = `OCELOT_ISA_AUTO`) */
    uint16_t       value_slot_bytes;     /* Inline payload capacity in [0, 512] (`0` in VARLEN -> 64 B default) */
    uint16_t       flags;                /* `OCELOT_KV_FLAG_*` */
    uint16_t       reserved_u16;         /* Must be 0 */
    uint32_t       max_records;          /* Maintained/local hash index capacity (required >0 for `MUTATE` / `upsert`) */
    uint32_t       max_cells;            /* Provisioned coded-cell bound in [0, 16777216] (`0` -> auto from `max_diff`) */
    uint32_t       max_diff;             /* Provisioned changed-key bound in [0, 1000000] */
    uint8_t        session_id[16];       /* Mandatory non-zero 128-bit session nonce */
    const uint8_t *exporter_32;          /* 32 B TLS/QUIC/Noise channel exporter (`NULL` requires OCELOT_KV_FLAG_PUBLIC_SESSION) */
    const uint8_t *remote_commitment_32; /* Optional 32 B whole-store commitment from ocelot_kv_encoder_commitment (`NULL` = absent) */
} ocelot_kv_config_t;

typedef struct ocelot_kv_plan_t {
    size_t       alignment;
    size_t       encoder_arena_bytes;
    size_t       decoder_arena_bytes;
    size_t       mt_worker_scratch_bytes;
    size_t       anchor_frame_bytes;
    size_t       wire_cell_bytes;
    uint32_t     resolved_max_cells;
    uint32_t     resolved_key_bytes;
    uint32_t     resolved_value_slot_bytes;
    ocelot_isa_t active_isa;
} ocelot_kv_plan_t;

/*
 * Decoded `OCKV` (48 B wire anchor) / `OCKC` (20 B wire continuation) header view.
 * Note: `sizeof(ocelot_kv_wire_header_t) == 52` in C memory because `cell_start` (synthesized as `0`
 * on anchor frames and decoded from bytes 8..11 on continuation frames) plus struct alignment add 4 B
 * over `OCELOT_KV_WIRE_HEADER_BYTES == 48`. Wire `mode_flags` bit layout (must match across peers):
 *   - bit 0 (`0x01`): `mode` (`0 = MAP`, `1 = MULTISET`)
 *   - bit 1 (`0x02`): `value_kind` (`0 = FIXED`, `1 = VARLEN`)
 *   - bit 2 (`0x04`): `OCELOT_KV_FLAG_PINSKETCH_D32`
 *   - bit 3 (`0x08`): `prf == OCELOT_PRF_AES128_MMO` (`0 = SIPHASH24`)
 *   - bits 4..5 (`0x30`): `schedule` (`OCELOT_SCHED_*` in `0..3`)
 */
typedef struct ocelot_kv_wire_header_t {
    uint32_t magic;
    uint8_t  version_major;
    uint8_t  version_minor;
    uint8_t  key_bytes;
    uint8_t  mode_flags;
    uint16_t value_slot_bytes;
    uint16_t reserved_u16;
    uint32_t cell_start;
    uint32_t cell_count;
    uint8_t  session_id[16];
    uint8_t  vtc_sum128[16];
} ocelot_kv_wire_header_t;

typedef struct ocelot_kv_batch_t {
    const void     *keys;                /* Contiguous `count * key_bytes` key array */
    const void     *values;              /* Contiguous strided values or packed blob (`NULL` when `value_slot_bytes == 0`) */
    const uint32_t *value_offsets;       /* Optional byte offsets into `values` for VARLEN (`NULL` = `i * value_stride`) */
    const uint32_t *value_lengths;       /* Required for VARLEN; `NULL` for FIXED (`== value_slot_bytes`) */
    const int32_t  *multiplicities;      /* Optional non-zero signed multiplicities in [INT32_MIN+1, INT32_MAX] (`NULL` = +1) */
    size_t          count;
    size_t          value_stride;        /* Used when `value_offsets == NULL` (`0` -> `value_slot_bytes`) */
} ocelot_kv_batch_t;

typedef struct ocelot_kv_diff_entry_t {
    uint32_t key_offset;                 /* Byte offset into `ocelot_kv_diff_view_t.key_arena` */
    uint32_t value_offset;               /* Byte offset into `ocelot_kv_diff_view_t.value_arena` */
    uint32_t value_bytes;                /* Exact remote `len(v_A)` (valid even for `*_OVERSIZE`) */
    int32_t  delta_multiplicity;         /* `+1` insert, `-1` delete, `0` mutate, or `mu_A - mu_B` in [INT32_MIN+1, INT32_MAX] */
    uint32_t local_index;                /* Index into local ingested records (`UINT32_MAX` if absent locally) */
    uint8_t  op;                         /* ocelot_kv_diff_op_t */
    uint8_t  reserved[3];
    uint8_t  remote_digest128[16];       /* Verified 128-bit digest of `v_A` (`0` on DELETE / MULTISET) */
} ocelot_kv_diff_entry_t;

typedef struct ocelot_kv_diff_view_t {
    const ocelot_kv_diff_entry_t *entries;
    size_t                        count;
    const uint8_t                *key_arena;
    size_t                        key_stride;
    const uint8_t                *value_arena;
    size_t                        value_arena_bytes;
} ocelot_kv_diff_view_t;

typedef char ocelot_kv_abi_static_checks[
    (sizeof(ocelot_kv_mode_t) == 4 &&
     sizeof(ocelot_kv_value_kind_t) == 4 &&
     sizeof(ocelot_kv_diff_op_t) == 4 &&
     sizeof(ocelot_kv_config_t) == 40u + 2u * sizeof(void *) &&
     sizeof(ocelot_kv_wire_header_t) == 52 &&
     sizeof(ocelot_kv_batch_t) == 5u * sizeof(void *) + 2u * sizeof(size_t) &&
     sizeof(ocelot_kv_diff_entry_t) == 40 &&
     sizeof(ocelot_kv_diff_view_t) == 6u * sizeof(size_t))
    ? 1 : -1];

OCELOT_API ocelot_status_t ocelot_kv_plan(
    const ocelot_kv_config_t *config,
    uint32_t max_threads,
    ocelot_kv_plan_t *plan_out);

OCELOT_API ocelot_status_t ocelot_kv_frame_bytes(
    const ocelot_kv_plan_t *plan,
    uint32_t use_pinsketch_d32,
    uint32_t cell_start,
    uint32_t cell_count,
    size_t *bytes_out);

OCELOT_API ocelot_status_t ocelot_kv_wire_header_decode(
    const void *src,
    size_t src_bytes,
    ocelot_kv_wire_header_t *header_out,
    size_t *header_bytes_out);

OCELOT_API ocelot_status_t ocelot_kv_encoder_init(
    const ocelot_kv_config_t *config,
    void *arena,
    size_t arena_bytes,
    const ocelot_exec_t *exec,
    ocelot_kv_encoder_t **encoder_out);

OCELOT_API ocelot_status_t ocelot_kv_encoder_create(
    const ocelot_kv_config_t *config,
    const ocelot_allocator_t *alloc,
    const ocelot_exec_t *exec,
    ocelot_kv_encoder_t **encoder_out);

OCELOT_API void ocelot_kv_encoder_destroy(
    ocelot_kv_encoder_t *encoder);

OCELOT_API ocelot_status_t ocelot_kv_encoder_reset(
    ocelot_kv_encoder_t *encoder,
    const ocelot_kv_config_t *config,
    const ocelot_exec_t *exec,
    uint32_t keep_records);

OCELOT_API ocelot_status_t ocelot_kv_encoder_ingest_batch(
    ocelot_kv_encoder_t *encoder,
    const ocelot_kv_batch_t *batch);

OCELOT_API ocelot_status_t ocelot_kv_encoder_upsert(
    ocelot_kv_encoder_t *encoder,
    const void *key,
    const void *value,
    uint32_t value_bytes,
    int32_t multiplicity);

OCELOT_API ocelot_status_t ocelot_kv_encoder_merge_partial(
    ocelot_kv_encoder_t *dst,
    const ocelot_kv_encoder_t *src);

OCELOT_API ocelot_status_t ocelot_kv_encoder_emit_cells(
    ocelot_kv_encoder_t *encoder,
    uint32_t cell_start,
    uint32_t cell_count,
    void *dst,
    size_t dst_bytes,
    size_t *written_out);

/*
 * Produce the 32-byte order-independent whole-store commitment for `encoder`
 * (verified on the peer decoder via `ocelot_kv_config_t.remote_commitment_32`).
 * Always available when `max_records > 0` (computed on demand with zero ingest overhead);
 * stateless encoders (`max_records == 0`) must set `OCELOT_KV_FLAG_COMMITMENT` (or non-NULL
 * `remote_commitment_32`), returning `OCELOT_BAD_STATE` otherwise.
 */
OCELOT_API ocelot_status_t ocelot_kv_encoder_commitment(
    const ocelot_kv_encoder_t *encoder,
    uint8_t commitment_out[32]);

OCELOT_API ocelot_status_t ocelot_kv_decoder_init(
    const ocelot_kv_config_t *config,
    void *arena,
    size_t arena_bytes,
    const ocelot_exec_t *exec,
    ocelot_kv_decoder_t **decoder_out);

OCELOT_API ocelot_status_t ocelot_kv_decoder_create(
    const ocelot_kv_config_t *config,
    const ocelot_allocator_t *alloc,
    const ocelot_exec_t *exec,
    ocelot_kv_decoder_t **decoder_out);

OCELOT_API void ocelot_kv_decoder_destroy(
    ocelot_kv_decoder_t *decoder);

OCELOT_API ocelot_status_t ocelot_kv_decoder_reset(
    ocelot_kv_decoder_t *decoder,
    const ocelot_kv_config_t *config,
    const ocelot_exec_t *exec,
    uint32_t keep_records);

OCELOT_API ocelot_status_t ocelot_kv_decoder_ingest_local_batch(
    ocelot_kv_decoder_t *decoder,
    const ocelot_kv_batch_t *batch);

OCELOT_API ocelot_status_t ocelot_kv_decoder_ingest_frame(
    ocelot_kv_decoder_t *decoder,
    const void *frame,
    size_t frame_bytes);

OCELOT_API ocelot_status_t ocelot_kv_decoder_poll(
    ocelot_kv_decoder_t *decoder,
    uint32_t work_budget,
    ocelot_progress_t *progress_out);

OCELOT_API ocelot_status_t ocelot_kv_decoder_diff_view(
    const ocelot_kv_decoder_t *decoder,
    ocelot_kv_diff_view_t *view_out);

/* --------------------------------------------------------------------------
 * 5. 4/8/16 KiB SQLite & B-Tree Page Delta-Sync Engine (`ocelot_page_*`)
 * -------------------------------------------------------------------------- */

#define OCELOT_PAGE_WIRE_MAGIC_SKETCH UINT32_C(0x4750434F) /* "OCPG" LE */
#define OCELOT_PAGE_WIRE_MAGIC_PATCH  UINT32_C(0x4450434F) /* "OCPD" LE */
#define OCELOT_PAGE_WIRE_MAJOR        2u
#define OCELOT_PAGE_WIRE_MINOR        0u
#define OCELOT_PAGE_SUBBLOCKS         64u
#define OCELOT_PAGE_TAGS_BYTES        96u
#define OCELOT_PAGE_MAX_DIRTY_PAGES   262144u

/*
 * Page wire-selector & session policy flags:
 *   - `OCELOT_PAGE_FLAG_PUBLIC_SESSION`: explicit opt-in required when `exporter_32 == NULL`
 *     (if `exporter_32 != NULL`, the exporter is still used; local-only, 0 wire bits).
 *   - `OCELOT_PAGE_FLAG_DIGEST_ONLY`: omit 96 B 12-bit sub-block tags on `PATCH_1RTT` sketches.
 * `OCPG` sketch headers (`48 B` anchor / `20 B` continuation) carry `mode_flags`
 * (`bit 0 = mode`, `bit 1 = DIGEST_ONLY`, `bit 2 = PRF_AES128_MMO`, `bits 4..5 = schedule`),
 * `subpage_correct_t`, `page_bytes >> 10`, and `session_id`; `OCPD` patch frames carry a `32 B`
 * header (`mode_flags`, `page_bytes >> 10`, `session_id`), healed/deleted page entries, and a
 * trailing `16 B` keyed SipHash-2-4-128 frame integrity tag.
 */
#define OCELOT_PAGE_FLAG_NONE           0x00u
#define OCELOT_PAGE_FLAG_PUBLIC_SESSION 0x04u
#define OCELOT_PAGE_FLAG_DIGEST_ONLY    0x08u

typedef enum ocelot_page_mode_t OCELOT_ENUM_U32 {
    OCELOT_PAGE_MODE_PATCH_1RTT  = 0, /* 1.0-RTT: Replica tag12 sketch -> Primary sparse subblocks + 0x11D Cauchy rescue */
    OCELOT_PAGE_MODE_ONEWAY_0RTT = 1, /* 0.5-RTT: Primary pushes inline 2t-row GF(256) 0x11D sub-page syndromes */
    OCELOT_PAGE_MODE_PADDING     = 0x7fffffff
} ocelot_page_mode_t;

typedef enum ocelot_page_action_op_t OCELOT_ENUM_U32 {
    OCELOT_PAGE_OP_HEALED           = 0, /* Verified page reconstructed in `result.healed_pages + healed_offset` */
    OCELOT_PAGE_OP_DELETE           = 1, /* Page present on Replica B, absent on Primary A */
    OCELOT_PAGE_OP_NEEDS_FULL_FETCH = 2, /* 0-RTT heavy split (> t dirty sub-blocks) peeled with 0 cascade stall */
    OCELOT_PAGE_OP_PADDING          = 0x7fffffff
} ocelot_page_action_op_t;

typedef struct ocelot_page_sync_t ocelot_page_sync_t;

typedef ocelot_status_t (*ocelot_page_lookup_fn_t)(
    void *ctx,
    uint32_t page_no,
    const void **page_ptr_out);

typedef struct ocelot_page_config_t {
    uint16_t       page_bytes;           /* 4096 (default when 0), 8192, or 16384 (64 sub-blocks of 64/128/256 B) */
    uint8_t        mode;                 /* ocelot_page_mode_t */
    uint8_t        subpage_correct_t;    /* 0-RTT: {1, 2, 4, 8} (default 4); 1-RTT: tag-collision rescue {1, 2} (default 1) */
    uint8_t        schedule;             /* ocelot_schedule_t */
    uint8_t        prf;                  /* ocelot_prf_t */
    uint8_t        isa;                  /* ocelot_isa_t (0 = OCELOT_ISA_AUTO) */
    uint8_t        flags;                /* OCELOT_PAGE_FLAG_PUBLIC_SESSION | OCELOT_PAGE_FLAG_DIGEST_ONLY */
    uint32_t       max_pages;            /* Local/source page index capacity (0 -> max_dirty_pages) */
    uint32_t       max_dirty_pages;      /* Provisioned changed-page ceiling in [1, 262144] */
    uint32_t       max_cells;            /* 0 -> auto-sized from max_dirty_pages */
    uint8_t        session_id[16];       /* Mandatory non-zero 128-bit session nonce */
    uint32_t       reserved_u32;         /* Must be 0 (explicit 0-padding across ILP32 & LP64) */
    const uint8_t *exporter_32;          /* Optional 32 B authenticated channel exporter (NULL = disabled) */
} ocelot_page_config_t;

typedef struct ocelot_page_plan_t {
    size_t       alignment;
    size_t       workspace_bytes;
    size_t       mt_worker_scratch_bytes;
    size_t       sketch_cell_bytes;
    size_t       anchor_sketch_bytes;
    size_t       max_patch_bytes;
    uint32_t     resolved_page_bytes;
    uint32_t     resolved_subblock_bytes;
    uint32_t     resolved_correct_t;
    uint32_t     resolved_max_cells;
    ocelot_isa_t active_isa;
} ocelot_page_plan_t;

typedef struct ocelot_page_action_t {
    uint32_t page_no;
    uint32_t healed_offset;              /* Byte offset into `result.healed_pages` (`UINT32_MAX` otherwise) */
    uint8_t  op;                         /* ocelot_page_action_op_t */
    uint8_t  dirty_subblocks;            /* Changed sub-block count (0..64) */
    uint8_t  collision_healed;           /* >0 when 0x11D Cauchy rescue healed a 12-bit sub-block tag collision */
    uint8_t  reserved0;
    uint8_t  target_digest128[16];       /* Verified 128-bit primary page digest (0 on DELETE) */
} ocelot_page_action_t;

typedef struct ocelot_page_result_t {
    const ocelot_page_action_t *actions;
    size_t                      action_count;
    const uint8_t              *healed_pages;
    size_t                      healed_count;
    size_t                      deleted_count;
    const ocelot_page_action_t *needs_full_fetch;
    size_t                      needs_full_fetch_count;
} ocelot_page_result_t;

typedef char ocelot_page_abi_static_checks[
    (sizeof(ocelot_page_mode_t) == 4 &&
     sizeof(ocelot_page_action_op_t) == 4 &&
     sizeof(ocelot_page_config_t) == 40u + sizeof(void *) &&
     sizeof(ocelot_page_action_t) == 28 &&
     sizeof(ocelot_page_result_t) == 7u * sizeof(size_t))
    ? 1 : -1];

OCELOT_API ocelot_status_t ocelot_page_plan(
    const ocelot_page_config_t *config,
    uint32_t max_threads,
    ocelot_page_plan_t *plan_out);

OCELOT_API ocelot_status_t ocelot_page_sync_init(
    const ocelot_page_config_t *config,
    void *workspace,
    size_t workspace_bytes,
    const ocelot_exec_t *exec,
    ocelot_page_sync_t **sync_out);

OCELOT_API ocelot_status_t ocelot_page_sync_create(
    const ocelot_page_config_t *config,
    const ocelot_allocator_t *alloc,
    const ocelot_exec_t *exec,
    ocelot_page_sync_t **sync_out);

OCELOT_API void ocelot_page_sync_destroy(
    ocelot_page_sync_t *sync);

OCELOT_API ocelot_status_t ocelot_page_sync_reset(
    ocelot_page_sync_t *sync,
    const ocelot_page_config_t *config,
    const ocelot_exec_t *exec,
    uint32_t keep_pages);

OCELOT_API ocelot_status_t ocelot_page_sync_ingest_pages(
    ocelot_page_sync_t *sync,
    const uint32_t *page_nos,
    const void *pages_contiguous,
    size_t page_stride,
    ocelot_page_lookup_fn_t lookup_fn,
    void *lookup_ctx,
    size_t count);

OCELOT_API ocelot_status_t ocelot_page_sync_emit_sketch(
    ocelot_page_sync_t *sync,
    uint32_t cell_start,
    uint32_t cell_count,
    void *dst,
    size_t dst_bytes,
    size_t *written_out);

OCELOT_API ocelot_status_t ocelot_page_sync_build_patch(
    ocelot_page_sync_t *primary_sync,
    const void *sketch_frames,
    const size_t *frame_lengths,
    size_t frame_count,
    ocelot_page_lookup_fn_t primary_lookup_fn,
    void *primary_lookup_ctx,
    void *patch_dst,
    size_t patch_dst_bytes,
    size_t *patch_written_out);

OCELOT_API ocelot_status_t ocelot_page_sync_apply(
    ocelot_page_sync_t *replica_sync,
    const void *wire_data,
    size_t wire_bytes,
    ocelot_page_lookup_fn_t replica_lookup_fn,
    void *replica_lookup_ctx,
    ocelot_page_result_t *result_out);


#ifdef __cplusplus
}
#endif

#endif /* OCELOT_H */
