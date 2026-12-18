/*
 * Ocelot (OCELOT_1.0) — Zero-Allocation SIMD Hybrid Rateless Set Reconciliation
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
extern "C" {
#endif

/* --------------------------------------------------------------------------
 * Version, Alignment & Wire Framing Constants
 * -------------------------------------------------------------------------- */

#define OCELOT_VERSION_MAJOR            1u
#define OCELOT_VERSION_MINOR            0u
#define OCELOT_VERSION_PATCH            1u
#define OCELOT_API_VERSION              1u

#define OCELOT_WIRE_MAGIC_ANCHOR        0x314C434Fu /* "OCL1" LE */
#define OCELOT_WIRE_MAGIC_CONT          0x434C434Fu /* "OCLC" LE */
#define OCELOT_WIRE_MAJOR               1u
#define OCELOT_WIRE_MINOR               0u
#define OCELOT_WIRE_HEADER_BYTES        48u
#define OCELOT_WIRE_CONT_HEADER_BYTES   16u
#define OCELOT_WORKSPACE_ALIGNMENT      64u
#define OCELOT_PACKET0_CELLS            16u
#define OCELOT_PINSKETCH_D32_CAPACITY   32u
#define OCELOT_PINSKETCH_BYTES          256u
#define OCELOT_CELL_END                 UINT32_C(0xffffffff)
#define OCELOT_MAX_CELL                 UINT32_C(0xfffffffe)

/* --------------------------------------------------------------------------
 * Status Codes (4-byte fixed width)
 * -------------------------------------------------------------------------- */

typedef enum ocelot_status_t {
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
    OCELOT_EXHAUSTED           = 19, /* All provisioned max_cells received without closing residual */
    OCELOT_MORE_WORK           = 20, /* pop_budget reached; call step_peel again to resume */
    OCELOT_STALLED             = 21, /* Peeling stalled beyond profile envelope without progress */
    OCELOT_STATUS_PADDING      = 0x7fffffff
} ocelot_status_t;

/* --------------------------------------------------------------------------
 * Coded Cell Profiles & Wire Feature Flags
 * -------------------------------------------------------------------------- */

typedef enum ocelot_profile_t {
    /* 4B / 8B keys: 3-core degree-2 algebraic cells (key_xor64 + s3_64 + tag + cnt) */
    OCELOT_PROFILE_PAIR3_21B     = 0x01, /* 21 B packed wire (tag32 + cnt8), 32 B RAM */
    OCELOT_PROFILE_PAIR3_20B     = 0x02, /* 20 B packed wire (tag24 + cnt8), 32 B RAM */
    OCELOT_PROFILE_PAIR3_24B     = 0x03, /* 24 B aligned wire (tag32 + cnt32), 32 B RAM */

    /* 4B / 8B keys: 2-core singleton cells (key_xor64 + tag32 + cnt) */
    OCELOT_PROFILE_SINGLETON_13B = 0x04, /* 13 B packed wire (tag32 + cnt8), 16 B RAM */
    OCELOT_PROFILE_SINGLETON_16B = 0x05, /* 16 B aligned wire (tag32 + cnt32), 16 B RAM */

    /* Native 16B (128-bit) & 32B (256-bit) multi-limb keys (Feistel lane-0 whitened) */
    OCELOT_PROFILE_KEY128_24B    = 0x11, /* 24 B wire singleton + global (S_3, M_1) */
    OCELOT_PROFILE_KEY128_PAIR3  = 0x12, /* 37 B packed wire 3-core pair (val16+s3+m1+tag32+cnt8) */
    OCELOT_PROFILE_KEY256_40B    = 0x21, /* 40 B wire singleton + global (S_3, M_1..M_3) */
    OCELOT_PROFILE_KEY256_PAIR3  = 0x22, /* 69 B packed wire 3-core pair (val32+s3+m1..3+tag32+cnt8) */

    OCELOT_PROFILE_PADDING       = 0x7fffffff
} ocelot_profile_t;

/* Wire feature & schedule flags (serialized into 1-byte wire header flags [0..7]) */
#define OCELOT_FLAG_S3_ESCAPE         0x01u /* Include global S_3 (+ M_1..w-1) trailer on singleton profiles */
#define OCELOT_FLAG_PINSKETCH_D32     0x02u /* Include 256 B Packet-0 PinSketch (d <= 32, 4B/8B keys) */
#define OCELOT_FLAG_PRF_AES128_MMO    0x04u /* 0 = SipHash-2-4-128 (universal), 1 = 10R FIPS-197 AES-128-MMO */

/* Deterministic integer skip-sampler schedule selector (bits [4..5]) */
#define OCELOT_FLAG_SCHED_SHIFT       4u
#define OCELOT_FLAG_SCHED_MASK        0x30u
#define OCELOT_SCHED_AUTO             0x00u /* Profile default: beta=1.50 int power (PAIR3), beta=1.62 Q24 (SINGLETON) */
#define OCELOT_SCHED_BETA_120         0x10u /* Asymptotic PAIR3 beta=1.20 Q24 clz64 schedule */
#define OCELOT_SCHED_BETA_162         0x20u /* Finite-stabilized beta=1.62 Q24 clz64 schedule */
#define OCELOT_SCHED_HARMONIC         0x30u /* Classical Yang beta=2.00 exact 128-bit isqrt schedule rho(k)=2/(k+2) */

#define OCELOT_WIRE_FLAGS_VALID_MASK  0x37u

/* --------------------------------------------------------------------------
 * Runtime ISA Dispatch Selector (Local execution policy; never serialized)
 * -------------------------------------------------------------------------- */

typedef enum ocelot_isa_t {
    OCELOT_ISA_AUTO             = 0,
    OCELOT_ISA_SCALAR           = 1,
    OCELOT_ISA_SSSE3            = 2,
    OCELOT_ISA_AVX2             = 3,
    OCELOT_ISA_AVX2_GFNI        = 4,
    OCELOT_ISA_AVX512           = 5,
    OCELOT_ISA_AVX512_GFNI_VAES = 6,
    OCELOT_ISA_NEON_V80         = 7, /* Baseline ARMv8.0-A AdvSIMD (0 +crypto; 57-vmull_p8 Karatsuba) */
    OCELOT_ISA_NEON_PMULL       = 8, /* Runtime-gated ARMv8 Crypto (FEAT_PMULL + FEAT_AES) */
    OCELOT_ISA_WASM_SIMD128     = 9, /* WebAssembly SIMD128 */
    OCELOT_ISA_PADDING          = 0x7fffffff
} ocelot_isa_t;

/* --------------------------------------------------------------------------
 * Opaque Handles, Thread-Pool Hook & Fixed-Size Public ABI Structs
 * -------------------------------------------------------------------------- */

typedef struct ocelot_encoder_t ocelot_encoder_t;
typedef struct ocelot_decoder_t ocelot_decoder_t;

typedef void (*ocelot_task_fn_t)(
    void *task_ctx,
    uint32_t thread_idx,
    uint32_t thread_count);

/*
 * Synchronous parallel-for hook: `thread_fn` MUST invoke
 * `task_fn(task_ctx, thread_idx, num_threads)` synchronously and EXACTLY ONCE
 * for every `thread_idx` in `[0, num_threads)` before returning.
 * Incomplete or duplicate worker invocations fail closed with `OCELOT_BAD_STATE`.
 */
typedef void (*ocelot_thread_fn_t)(
    void *pool_ctx,
    uint32_t num_threads,
    ocelot_task_fn_t task_fn,
    void *task_ctx);

/* Exact 128-byte session configuration structure */
typedef struct ocelot_config_t {
    uint32_t struct_bytes;            /* Must be sizeof(ocelot_config_t) == 128 */
    uint32_t api_version;             /* Must be OCELOT_API_VERSION == 1 */
    uint32_t profile;                 /* ocelot_profile_t */
    uint32_t flags;                   /* OCELOT_FLAG_* bitmask */
    uint32_t isa_override;            /* ocelot_isa_t (0 = OCELOT_ISA_AUTO) */
    uint32_t key_bytes;               /* 4, 8, 16, or 32 */
    uint32_t max_keys;                /* 0 = stateless O(m) mode (caller guarantees unique keys); >0 = tracked (<= 0x3FFFFFFF) */
    uint32_t max_cells;               /* Provisioned coded-cell prefix bound in [1, 16777216] */
    uint32_t max_diff;                /* Max total recovered items across both directions (<= 0x3FFFFFFF) */
    uint32_t exporter_bytes;          /* 0 or 32 */
    uint32_t commitment_bytes;        /* 0 or 32 */
    uint32_t reserved;                /* Must be 0 */
    uint8_t  session_id[16];          /* 128-bit session nonce / salt ID */
    uint8_t  channel_exporter[32];    /* Optional 256-bit authenticated channel exporter (never on wire) */
    uint8_t  remote_commitment[32];   /* Optional 256-bit whole-set consistency commitment */
} ocelot_config_t;

/* Exact 48-byte Frame-0 Session Anchor Wire Header (cell_start == 0) */
typedef struct ocelot_wire_header_t {
    uint32_t magic;                   /* OCELOT_WIRE_MAGIC_ANCHOR ("OCL1" LE) or CONT ("OCLC" LE) */
    uint8_t  version_major;           /* 1 */
    uint8_t  version_minor;           /* 0 */
    uint8_t  profile;                 /* Serialized ocelot_profile_t low byte */
    uint8_t  flags;                   /* Serialized OCELOT_FLAG_* low byte */
    uint32_t cell_start;              /* 0 for anchor frame; >= 1 for continuation frame */
    uint32_t cell_count;              /* Number of coded cells carried in this frame (>= 1) */
    uint8_t  session_id[16];          /* Full 128-bit session_id (low 32b echoed in cont frames) */
    uint8_t  vtc_sum128[16];          /* Z/2^128Z wrapping VTC sum (LE lo64, hi64) */
} ocelot_wire_header_t;

/* Exact 16-byte Continuation Frame Wire Layout (cell_start >= 1) */
typedef struct ocelot_wire_cont_header_t {
    uint32_t magic;                   /* OCELOT_WIRE_MAGIC_CONT ("OCLC" LE) */
    uint8_t  profile;                 /* Serialized ocelot_profile_t */
    uint8_t  flags;                   /* Serialized OCELOT_FLAG_* */
    uint16_t cell_count;              /* 1..65535 coded cells in this continuation frame */
    uint32_t session_tag32;           /* Low 32 bits of session_id (LE) */
    uint32_t cell_start;              /* First coded-cell index in [1, OCELOT_MAX_CELL] */
} ocelot_wire_cont_header_t;

/* Strict-C99 compile-time ABI width assertions */
typedef char ocelot_abi_static_checks[
    (sizeof(ocelot_status_t) == 4 &&
     sizeof(ocelot_profile_t) == 4 &&
     sizeof(ocelot_isa_t) == 4 &&
     sizeof(ocelot_config_t) == 128 &&
     sizeof(ocelot_wire_header_t) == 48 &&
     sizeof(ocelot_wire_cont_header_t) == 16)
    ? 1 : -1];

/* --------------------------------------------------------------------------
 * 1. Version, Diagnostics & Configuration (5 exports)
 * -------------------------------------------------------------------------- */

OCELOT_API uint32_t ocelot_api_version(void);

OCELOT_API const char *ocelot_status_string(
    ocelot_status_t status);

OCELOT_API ocelot_status_t ocelot_active_isa(
    ocelot_isa_t isa_override,
    ocelot_isa_t *isa_out);

OCELOT_API ocelot_status_t ocelot_config_init(
    ocelot_config_t *config_out,
    size_t config_bytes);

OCELOT_API uint32_t ocelot_recommended_max_diff(
    uint32_t set_cardinality,
    uint32_t key_bytes,
    ocelot_profile_t profile);

/* --------------------------------------------------------------------------
 * 2. Checked Workspace Requirements (5 exports)
 * -------------------------------------------------------------------------- */

OCELOT_API size_t ocelot_workspace_alignment(void);

OCELOT_API ocelot_status_t ocelot_encoder_workspace_bytes(
    const ocelot_config_t *config,
    size_t *bytes_out);

/*
 * Compute exact 64-byte-aligned scratch buffer size in O(1) for `ocelot_encoder_ingest_batch_mt`.
 * Returns `OCELOT_INVALID_SIZE` if `num_threads == 0` or requested worker slices overflow `size_t`,
 * and sets `*bytes_out = 0` when `num_threads == 1`.
 */
OCELOT_API ocelot_status_t ocelot_encoder_mt_scratch_bytes(
    const ocelot_config_t *config,
    uint32_t num_threads,
    size_t *bytes_out);

OCELOT_API ocelot_status_t ocelot_decoder_workspace_bytes(
    const ocelot_config_t *config,
    size_t *bytes_out);

OCELOT_API ocelot_status_t ocelot_pinsketch_workspace_bytes(
    const ocelot_config_t *config,
    size_t *encoder_bytes_out,
    size_t *decoder_bytes_out);

/* --------------------------------------------------------------------------
 * 3. Encoder Construction, Live Maintenance & Frame Emission (9 exports)
 * -------------------------------------------------------------------------- */

OCELOT_API ocelot_status_t ocelot_encoder_init(
    const ocelot_config_t *config,
    void *arena,
    size_t arena_bytes,
    ocelot_encoder_t **encoder_out);

/*
 * Reset encoder for a new session within its originally provisioned arena.
 * `keep_keys == 1` requires stateful mode (`max_keys > 0`); returns `OCELOT_INVALID_INPUT` when `max_keys == 0`.
 */
OCELOT_API ocelot_status_t ocelot_encoder_reset(
    ocelot_encoder_t *encoder,
    const ocelot_config_t *config,
    uint32_t keep_keys);

/* `keys` points to `key_count` contiguous elements of width `config->key_bytes` (4, 8, 16, or 32 B) */
OCELOT_API ocelot_status_t ocelot_encoder_ingest_batch(
    ocelot_encoder_t *encoder,
    const void *keys,
    size_t key_count);

/* Lock-free multi-threaded batch ingestion using caller thread pool & scratch buffer */
OCELOT_API ocelot_status_t ocelot_encoder_ingest_batch_mt(
    ocelot_encoder_t *encoder,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *mt_scratch,
    size_t mt_scratch_bytes);

OCELOT_API ocelot_status_t ocelot_encoder_add_key(
    ocelot_encoder_t *encoder,
    const void *key);

OCELOT_API ocelot_status_t ocelot_encoder_remove_key(
    ocelot_encoder_t *encoder,
    const void *key);

OCELOT_API ocelot_status_t ocelot_encoder_merge_partial(
    ocelot_encoder_t *dst,
    const ocelot_encoder_t *src);

OCELOT_API ocelot_status_t ocelot_encoder_emit_cells(
    ocelot_encoder_t *encoder,
    uint32_t cell_start,
    uint32_t cell_count,
    void *dst,
    size_t dst_bytes,
    size_t *written_out);

OCELOT_API ocelot_status_t ocelot_encoder_emit_packet0(
    ocelot_encoder_t *encoder,
    void *dst,
    size_t dst_bytes,
    size_t *written_out);

/* --------------------------------------------------------------------------
 * 4. Streaming Resumable Decoder & Verified Directional Extraction (9 exports)
 * -------------------------------------------------------------------------- */

OCELOT_API ocelot_status_t ocelot_decoder_init(
    const ocelot_config_t *config,
    void *arena,
    size_t arena_bytes,
    ocelot_decoder_t **decoder_out);

/*
 * Reset decoder for a new session within its originally provisioned arena (`max_cells`/`max_diff` may shrink or regrow).
 * `keep_keys == 1` requires stateful mode (`max_keys > 0`); returns `OCELOT_INVALID_INPUT` when `max_keys == 0`.
 */
OCELOT_API ocelot_status_t ocelot_decoder_reset(
    ocelot_decoder_t *decoder,
    const ocelot_config_t *config,
    uint32_t keep_keys);

OCELOT_API ocelot_status_t ocelot_decoder_ingest_local_batch(
    ocelot_decoder_t *decoder,
    const void *keys,
    size_t key_count);

OCELOT_API ocelot_status_t ocelot_decoder_ingest_remote_frame(
    ocelot_decoder_t *decoder,
    const void *frame,
    size_t frame_bytes);

/*
 * Attempt 1-RTT Packet-0 reconciliation (PinSketch d <= 32 + coded-cell peeling + S_3 escape).
 * Returns `OCELOT_OK`, `OCELOT_NEED_MORE`, `OCELOT_CAPACITY`, `OCELOT_CORRUPT`, or terminal
 * `OCELOT_STALLED` / `OCELOT_EXHAUSTED` when the provisioned cell budget is already spent.
 */
OCELOT_API ocelot_status_t ocelot_decoder_try_packet0(
    ocelot_decoder_t *decoder);

/*
 * Execute up to `pop_budget` bounded candidate-peel / conservative-recovery work units.
 * Returns `OCELOT_MORE_WORK` when `pop_budget` is reached with queued or paused work remaining;
 * pass `UINT32_MAX` to drain the current frame to a quiescent status (`OCELOT_OK`, `OCELOT_NEED_MORE`,
 * `OCELOT_CORRUPT`, `OCELOT_CAPACITY`, `OCELOT_STALLED`, or `OCELOT_EXHAUSTED`).
 */
OCELOT_API ocelot_status_t ocelot_decoder_step_peel(
    ocelot_decoder_t *decoder,
    uint32_t pop_budget);

OCELOT_API ocelot_status_t ocelot_decoder_try_s3_escape(
    ocelot_decoder_t *decoder);

/*
 * Directional semantics (remote set A reconciled against local set B):
 *   only_remote (need_only) = A \ B  (keys remote peer has that local lacks)
 *   only_local  (have_only) = B \ A  (keys local peer has that remote lacks)
 * Extracted keys are written as sorted ascending fixed-width `key_bytes` records.
 */
OCELOT_API ocelot_status_t ocelot_decoder_diff_counts(
    const ocelot_decoder_t *decoder,
    size_t *only_remote_count_out,
    size_t *only_local_count_out);

OCELOT_API ocelot_status_t ocelot_decoder_extract_diff(
    const ocelot_decoder_t *decoder,
    void *only_remote,
    size_t remote_capacity,
    void *only_local,
    size_t local_capacity);

/* --------------------------------------------------------------------------
 * 5. Wire Header Serialization & Frame Sizing (3 exports)
 * -------------------------------------------------------------------------- */

OCELOT_API ocelot_status_t ocelot_wire_header_encode(
    const ocelot_wire_header_t *header,
    void *dst,
    size_t dst_bytes,
    size_t *written_out);

OCELOT_API ocelot_status_t ocelot_wire_header_decode(
    const void *src,
    size_t src_bytes,
    ocelot_wire_header_t *header_out,
    size_t *header_bytes_out);

OCELOT_API ocelot_status_t ocelot_frame_bytes_bound(
    ocelot_profile_t profile,
    uint32_t flags,
    uint32_t cell_start,
    uint32_t cell_count,
    size_t *bytes_out);

#ifdef __cplusplus
}
#endif

#endif /* OCELOT_H */
