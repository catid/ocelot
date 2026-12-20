/*
 * Ocelot (OCELOT_1.0) — Zero-Allocation SIMD Algebraic & Rateless Set Reconciliation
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

#define OCELOT_VERSION_MAJOR            1u
#define OCELOT_VERSION_MINOR            0u
#define OCELOT_VERSION_PATCH            0u
#define OCELOT_API_VERSION              1u

#define OCELOT_STREAM_WIRE_MAGIC_ANCHOR        0x314C434Fu /* "OCL1" LE */
#define OCELOT_STREAM_WIRE_MAGIC_CONT          0x434C434Fu /* "OCLC" LE */
#define OCELOT_STREAM_WIRE_MAJOR               1u
#define OCELOT_STREAM_WIRE_MINOR               0u
#define OCELOT_STREAM_WIRE_HEADER_BYTES        48u
#define OCELOT_STREAM_WIRE_CONT_HEADER_BYTES   16u
#define OCELOT_WORKSPACE_ALIGNMENT      64u
#define OCELOT_STREAM_PACKET0_CELLS            16u
#define OCELOT_STREAM_PINSKETCH_D32_CAPACITY   32u
#define OCELOT_STREAM_PINSKETCH_BYTES          256u
#define OCELOT_CELL_END                 UINT32_C(0xffffffff)
#define OCELOT_MAX_CELL                 UINT32_C(0xfffffffe)

/* --------------------------------------------------------------------------
 * Status Codes (4-byte fixed width)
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
    OCELOT_EXHAUSTED           = 19, /* All provisioned max_cells received without closing residual */
    OCELOT_MORE_WORK           = 20, /* pop_budget reached; call step_peel again to resume */
    OCELOT_STALLED             = 21, /* Peeling stalled beyond profile envelope without progress */
    OCELOT_STATUS_PADDING      = 0x7fffffff
} ocelot_status_t;

/* --------------------------------------------------------------------------
 * Coded Cell Profiles & Wire Feature Flags
 * -------------------------------------------------------------------------- */

typedef enum ocelot_stream_profile_t OCELOT_ENUM_U32 {
    /* 4B / 8B keys: 3-core degree-2 algebraic cells (key_xor64 + s3_64 + tag + cnt) */
    OCELOT_STREAM_PROFILE_PAIR3_21B     = 0x01, /* 21 B packed wire (tag32 + cnt8), 32 B RAM */
    OCELOT_STREAM_PROFILE_PAIR3_20B     = 0x02, /* 20 B packed wire (tag24 + cnt8), 32 B RAM */
    OCELOT_STREAM_PROFILE_PAIR3_24B     = 0x03, /* 24 B aligned wire (tag32 + cnt32), 32 B RAM */

    /* 4B / 8B keys: 2-core singleton cells (key_xor64 + tag32 + cnt) */
    OCELOT_STREAM_PROFILE_SINGLETON_13B = 0x04, /* 13 B packed wire (tag32 + cnt8), 16 B RAM */
    OCELOT_STREAM_PROFILE_SINGLETON_16B = 0x05, /* 16 B aligned wire (tag32 + cnt32), 16 B RAM */

    /* Native 16B (128-bit) & 32B (256-bit) multi-limb keys (Feistel lane-0 whitened) */
    OCELOT_STREAM_PROFILE_KEY128_24B    = 0x11, /* 24 B wire singleton + global (S_3, M_1) */
    OCELOT_STREAM_PROFILE_KEY128_PAIR3  = 0x12, /* 37 B packed wire 3-core pair (val16+s3+m1+tag32+cnt8) */
    OCELOT_STREAM_PROFILE_KEY256_40B    = 0x21, /* 40 B wire singleton + global (S_3, M_1..M_3) */
    OCELOT_STREAM_PROFILE_KEY256_PAIR3  = 0x22, /* 69 B packed wire 3-core pair (val32+s3+m1..3+tag32+cnt8) */

    OCELOT_STREAM_PROFILE_PADDING       = 0x7fffffff
} ocelot_stream_profile_t;

/* Wire feature & schedule flags (serialized into 1-byte wire header flags [0..7]) */
#define OCELOT_STREAM_FLAG_S3_ESCAPE         0x01u /* Include global S_3 (+ M_1..w-1) trailer on singleton profiles */
#define OCELOT_STREAM_FLAG_PINSKETCH_D32     0x02u /* Include 256 B Packet-0 PinSketch (d <= 32, 4B/8B keys) */
#define OCELOT_STREAM_FLAG_PRF_AES128_MMO    0x04u /* 0 = SipHash-2-4-128 (universal), 1 = 10R FIPS-197 AES-128-MMO */

/* Deterministic integer skip-sampler schedule selector (bits [4..5]) */
#define OCELOT_STREAM_FLAG_SCHED_SHIFT       4u
#define OCELOT_STREAM_FLAG_SCHED_MASK        0x30u
#define OCELOT_STREAM_SCHED_AUTO             0x00u /* Profile default: beta=1.50 int power (PAIR3), beta=1.62 Q24 (SINGLETON) */
#define OCELOT_STREAM_SCHED_BETA_120         0x10u /* Asymptotic PAIR3 beta=1.20 Q24 clz64 schedule */
#define OCELOT_STREAM_SCHED_BETA_162         0x20u /* Finite-stabilized beta=1.62 Q24 clz64 schedule */
#define OCELOT_STREAM_SCHED_HARMONIC         0x30u /* Classical Yang beta=2.00 exact 128-bit isqrt schedule rho(k)=2/(k+2) */

#define OCELOT_STREAM_WIRE_FLAGS_VALID_MASK  0x37u

/* --------------------------------------------------------------------------
 * Runtime ISA Dispatch Selector (Local execution policy; never serialized)
 * -------------------------------------------------------------------------- */

typedef enum ocelot_isa_t OCELOT_ENUM_U32 {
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

typedef struct ocelot_stream_encoder_t ocelot_stream_encoder_t;
typedef struct ocelot_stream_decoder_t ocelot_stream_decoder_t;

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
typedef struct ocelot_stream_config_t {
    uint32_t struct_bytes;            /* Must be sizeof(ocelot_stream_config_t) == 128 */
    uint32_t api_version;             /* Must be OCELOT_API_VERSION == 1 */
    uint32_t profile;                 /* ocelot_stream_profile_t */
    uint32_t flags;                   /* OCELOT_STREAM_FLAG_* bitmask */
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
} ocelot_stream_config_t;

/* Exact 48-byte Frame-0 Session Anchor Wire Header (cell_start == 0) */
typedef struct ocelot_stream_wire_header_t {
    uint32_t magic;                   /* OCELOT_STREAM_WIRE_MAGIC_ANCHOR ("OCL1" LE) or CONT ("OCLC" LE) */
    uint8_t  version_major;           /* 1 */
    uint8_t  version_minor;           /* 0 */
    uint8_t  profile;                 /* Serialized ocelot_stream_profile_t low byte */
    uint8_t  flags;                   /* Serialized OCELOT_STREAM_FLAG_* low byte */
    uint32_t cell_start;              /* 0 for anchor frame; >= 1 for continuation frame */
    uint32_t cell_count;              /* Number of coded cells carried in this frame (>= 1) */
    uint8_t  session_id[16];          /* Full 128-bit session_id (low 32b echoed in cont frames) */
    uint8_t  vtc_sum128[16];          /* Z/2^128Z wrapping VTC sum (LE lo64, hi64) */
} ocelot_stream_wire_header_t;

/* Exact 16-byte Continuation Frame Wire Layout (cell_start >= 1) */
typedef struct ocelot_stream_wire_cont_header_t {
    uint32_t magic;                   /* OCELOT_STREAM_WIRE_MAGIC_CONT ("OCLC" LE) */
    uint8_t  profile;                 /* Serialized ocelot_stream_profile_t */
    uint8_t  flags;                   /* Serialized OCELOT_STREAM_FLAG_* */
    uint16_t cell_count;              /* 1..65535 coded cells in this continuation frame */
    uint32_t session_tag32;           /* Low 32 bits of session_id (LE) */
    uint32_t cell_start;              /* First coded-cell index in [1, OCELOT_MAX_CELL] */
} ocelot_stream_wire_cont_header_t;

/* Strict-C99 compile-time ABI width assertions */
typedef char ocelot_stream_abi_static_checks[
    (sizeof(ocelot_status_t) == 4 &&
     sizeof(ocelot_stream_profile_t) == 4 &&
     sizeof(ocelot_isa_t) == 4 &&
     sizeof(ocelot_stream_config_t) == 128 &&
     sizeof(ocelot_stream_wire_header_t) == 48 &&
     sizeof(ocelot_stream_wire_cont_header_t) == 16)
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

OCELOT_API ocelot_status_t ocelot_stream_config_init(
    ocelot_stream_config_t *config_out,
    size_t config_bytes);

OCELOT_API uint32_t ocelot_stream_recommended_max_diff(
    uint32_t set_cardinality,
    uint32_t key_bytes,
    ocelot_stream_profile_t profile);

/* --------------------------------------------------------------------------
 * 2. Checked Workspace Requirements (5 exports)
 * -------------------------------------------------------------------------- */

OCELOT_API size_t ocelot_workspace_alignment(void);

OCELOT_API ocelot_status_t ocelot_stream_encoder_workspace_bytes(
    const ocelot_stream_config_t *config,
    size_t *bytes_out);

/*
 * Compute exact 64-byte-aligned scratch buffer size in O(1) for `ocelot_stream_encoder_ingest_batch_mt`.
 * Returns `OCELOT_INVALID_SIZE` if `num_threads == 0` or requested worker slices overflow `size_t`,
 * and sets `*bytes_out = 0` when `num_threads == 1`.
 */
OCELOT_API ocelot_status_t ocelot_stream_encoder_mt_scratch_bytes(
    const ocelot_stream_config_t *config,
    uint32_t num_threads,
    size_t *bytes_out);

OCELOT_API ocelot_status_t ocelot_stream_decoder_workspace_bytes(
    const ocelot_stream_config_t *config,
    size_t *bytes_out);

OCELOT_API ocelot_status_t ocelot_stream_pinsketch_workspace_bytes(
    const ocelot_stream_config_t *config,
    size_t *encoder_bytes_out,
    size_t *decoder_bytes_out);

/* --------------------------------------------------------------------------
 * 3. Encoder Construction, Live Maintenance & Frame Emission (9 exports)
 * -------------------------------------------------------------------------- */

OCELOT_API ocelot_status_t ocelot_stream_encoder_init(
    const ocelot_stream_config_t *config,
    void *arena,
    size_t arena_bytes,
    ocelot_stream_encoder_t **encoder_out);

/*
 * Reset encoder for a new session within its originally provisioned arena.
 * `keep_keys == 1` requires stateful mode (`max_keys > 0`); returns `OCELOT_INVALID_INPUT` when `max_keys == 0`.
 */
OCELOT_API ocelot_status_t ocelot_stream_encoder_reset(
    ocelot_stream_encoder_t *encoder,
    const ocelot_stream_config_t *config,
    uint32_t keep_keys);

/* `keys` points to `key_count` contiguous elements of width `config->key_bytes` (4, 8, 16, or 32 B) */
OCELOT_API ocelot_status_t ocelot_stream_encoder_ingest_batch(
    ocelot_stream_encoder_t *encoder,
    const void *keys,
    size_t key_count);

/* Lock-free multi-threaded batch ingestion using caller thread pool & scratch buffer */
OCELOT_API ocelot_status_t ocelot_stream_encoder_ingest_batch_mt(
    ocelot_stream_encoder_t *encoder,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *mt_scratch,
    size_t mt_scratch_bytes);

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

OCELOT_API ocelot_status_t ocelot_stream_encoder_emit_packet0(
    ocelot_stream_encoder_t *encoder,
    void *dst,
    size_t dst_bytes,
    size_t *written_out);

/* --------------------------------------------------------------------------
 * 4. Streaming Resumable Decoder & Verified Directional Extraction (9 exports)
 * -------------------------------------------------------------------------- */

OCELOT_API ocelot_status_t ocelot_stream_decoder_init(
    const ocelot_stream_config_t *config,
    void *arena,
    size_t arena_bytes,
    ocelot_stream_decoder_t **decoder_out);

/*
 * Reset decoder for a new session within its originally provisioned arena (`max_cells`/`max_diff` may shrink or regrow).
 * `keep_keys == 1` requires stateful mode (`max_keys > 0`); returns `OCELOT_INVALID_INPUT` when `max_keys == 0`.
 */
OCELOT_API ocelot_status_t ocelot_stream_decoder_reset(
    ocelot_stream_decoder_t *decoder,
    const ocelot_stream_config_t *config,
    uint32_t keep_keys);

OCELOT_API ocelot_status_t ocelot_stream_decoder_ingest_local_batch(
    ocelot_stream_decoder_t *decoder,
    const void *keys,
    size_t key_count);

OCELOT_API ocelot_status_t ocelot_stream_decoder_ingest_remote_frame(
    ocelot_stream_decoder_t *decoder,
    const void *frame,
    size_t frame_bytes);

/*
 * Attempt 1-RTT Packet-0 reconciliation (PinSketch d <= 32 + coded-cell peeling + S_3 escape).
 * Returns `OCELOT_OK`, `OCELOT_NEED_MORE`, `OCELOT_CAPACITY`, `OCELOT_CORRUPT`, or terminal
 * `OCELOT_STALLED` / `OCELOT_EXHAUSTED` when the provisioned cell budget is already spent.
 */
OCELOT_API ocelot_status_t ocelot_stream_decoder_try_packet0(
    ocelot_stream_decoder_t *decoder);

/*
 * Execute up to `pop_budget` bounded coded-cell queue pops / conservative-recovery work units
 * (`pop_budget == 0` performs zero queue pops). Returns `OCELOT_MORE_WORK` when `pop_budget` is
 * reached with queued pops or paused recovery remaining; pass `UINT32_MAX` to drain the current
 * frame to a quiescent status (`OCELOT_OK`, `OCELOT_NEED_MORE`, `OCELOT_CORRUPT`, `OCELOT_CAPACITY`,
 * `OCELOT_STALLED`, or `OCELOT_EXHAUSTED`).
 */
OCELOT_API ocelot_status_t ocelot_stream_decoder_step_peel(
    ocelot_stream_decoder_t *decoder,
    uint32_t pop_budget);

OCELOT_API ocelot_status_t ocelot_stream_decoder_try_s3_escape(
    ocelot_stream_decoder_t *decoder);

/*
 * Directional semantics (remote set A reconciled against local set B):
 *   only_remote (need_only) = A \ B  (keys remote peer has that local lacks)
 *   only_local  (have_only) = B \ A  (keys local peer has that remote lacks)
 * Extracted keys are written as sorted ascending fixed-width `key_bytes` records.
 */
OCELOT_API ocelot_status_t ocelot_stream_decoder_diff_counts(
    const ocelot_stream_decoder_t *decoder,
    size_t *only_remote_count_out,
    size_t *only_local_count_out);

OCELOT_API ocelot_status_t ocelot_stream_decoder_extract_diff(
    const ocelot_stream_decoder_t *decoder,
    void *only_remote,
    size_t remote_capacity,
    void *only_local,
    size_t local_capacity);

/* --------------------------------------------------------------------------
 * 5. Wire Header Serialization & Frame Sizing (3 exports)
 * -------------------------------------------------------------------------- */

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

OCELOT_API ocelot_status_t ocelot_stream_frame_bytes_bound(
    ocelot_stream_profile_t profile,
    uint32_t flags,
    uint32_t cell_start,
    uint32_t cell_count,
    size_t *bytes_out);


/* ==========================================================================
 * 6. Two-Flight Algebraic & Zero-Oracle Sync C99 API (`ocelot_sync_*`, `OCSY` / `OCSR`)
 *    (20 sync exports within the unified 59-symbol `OCELOT_1.0` ABI)
 *
 *    Stage-1 < 2 KiB self-reciprocal RS remainder sketch & 128 B wide-plane
 *    retiming (`OCELOT_SYNC_FLAG_JR_IRS`):
 *    Correspondence with Jeff Reid <jeffareid@jeffareid.net>
 * ========================================================================== */

#define OCELOT_SYNC_WIRE_MAGIC                0x5953434Fu /* "OCSY" LE */
#define OCELOT_SYNC_WIRE_REQ_MAGIC            0x5253434Fu /* "OCSR" LE */
#define OCELOT_SYNC_WIRE_MAJOR                1u
#define OCELOT_SYNC_WIRE_MINOR                0u
#define OCELOT_SYNC_WIRE_HEADER_BYTES         48u
#define OCELOT_SYNC_WIRE_REQ16_BYTES          16u
#define OCELOT_SYNC_WIRE_REQ32_BYTES          32u
#define OCELOT_SYNC_MAX_DIFF_SMALL            996u
#define OCELOT_SYNC_MAX_DIFF_10K              10000u
#define OCELOT_SYNC_TIER_AUTO                 UINT32_C(0xffffffff)

typedef enum ocelot_sync_profile_t OCELOT_ENUM_U32 {
    /* 8B keys: Short-Label Pooled-Band (GF(2^8) Stage-1 RS + GF(2)/GF(4) band + GF(2^48) cubic + Mod-4 Sign + DualVtc) */
    OCELOT_SYNC_PROFILE_SLPB8        = 0x03,
    /* 8B keys: 46b locator + 18b directional payload + 16B GF(2^64) (S_1, S_3) cancelled-pair healer
     * (for n_r remaining remote locators after local peeling and ribbon nullity nu = n_r - rank_F2(B), conditional on
     * nu <= 24 with rank(V*N) == nu, or expanded 18-bit F_2 rank 18*nu following scalar failure for
     * n_r <= 1024, 0 < R_send <= 10800, 0 < nu <= 80; wide n_r > 23 span-dependent cancelled pairs require
     * H_send == 24, 0 < R_send <= 10800, n_r <= 1024, visible ribbon nullity k <= 11, full 12x(k+1) Frobenius
     * column rank, exhaustive 2^k cosets at k <= 8 or base + k basis toggles at k = 9..11 for direct/complement
     * weight <= 11, and first-min(64, n_r) 1-flip weight-12/(n_r-12) probing on cosets < 16; fails closed outside). */
    OCELOT_SYNC_PROFILE_INDEXED46 = 0x04,
    /* 32B keys: Feistel-whitened Stage-A SLPB-8 + cyclic W<=127 folded 24B payload band + 128b+32b+count full-key DualVtc
     * (conditional on ribbon nullity nu <= 24 and full projected Vandermonde rank rank(V*N) == nu; fails closed outside). */
    OCELOT_SYNC_PROFILE_CYCLIC32 = 0x05,
    /* 32B keys: Stage-A SLPB-8 + cold-DB full-key lookup peel + directional A\\B 32B band + 96B F_{2^192} (S_1, S_3, H_1, H_3)
     * Subcase A/B/C prefix-collision anchor (conditional on Stage-B ribbon nullity nu <= 24 with rank(V*N) == nu,
     * non-vanishing aggregate anchor (S_1, S_3) != (0, 0) on even-multiplicity (0..2, 0..8) single-bucket collisions,
     * and — for wide m_vis > 23 zero-heavy 191-plane hidden-h_0 extraction when not resolved by a nonzero cubic anchor —
     * both full visible binary ribbon column rank rank(B_vis) == m_vis and surviving active-row rank increase
     * rank(B_act) < rank([B_act | b_act(h_0)]); fails closed with 0 output mutation outside). */
    OCELOT_SYNC_PROFILE_LOOKUP32 = 0x07,

    OCELOT_SYNC_PROFILE_PADDING      = 0x7fffffff
} ocelot_sync_profile_t;

/* Algebraic sync session configuration flags (valid mask: 0x48u) */
#define OCELOT_SYNC_FLAG_JR_IRS               0x08u /* < 2 KiB self-reciprocal RS Stage-1 sketch (Jeff Reid) */
#define OCELOT_SYNC_FLAG_TWO_FLIGHT           0x40u /* Zero-oracle 2-flight OCSY <-> OCSR escalation */

/* OCSY wire header flight_flags bits */
#define OCELOT_SYNC_FLIGHT_MASK               0x03u
#define OCELOT_SYNC_FLIGHT_1RTT               0x00u
#define OCELOT_SYNC_FLIGHT_1                  0x01u
#define OCELOT_SYNC_FLIGHT_2                  0x02u
#define OCELOT_SYNC_FLIGHT_STAGE_B            0x03u
#define OCELOT_SYNC_WIRE_FLAG_MODE_10K        0x04u
#define OCELOT_SYNC_WIRE_FLAG_JR_IRS          0x08u
#define OCELOT_SYNC_WIRE_FLAG_PS24_ONLY       0x10u
#define OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY     0x20u

/* OCSR feedback request req_flags bits (valid mask: 0x0Fu) */
#define OCELOT_SYNC_REQ_FLAG_NEED_10K         0x01u
#define OCELOT_SYNC_REQ_FLAG_JR_IRS           0x02u
#define OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND     0x04u
#define OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND     0x08u

typedef struct ocelot_sync_encoder_t ocelot_sync_encoder_t;
typedef struct ocelot_sync_decoder_t ocelot_sync_decoder_t;

/* Sentinel returned by `ocelot_sync_lookup_key_fn_t` on callback failure/exception:
 * immediately aborts `ocelot_sync_decoder_process_frame` with `OCELOT_BAD_STATE` and
 * zero caller-output commit. */
#define OCELOT_SYNC_LOOKUP_ERROR              0xFFFFFFFFu

/*
 * Cold-DB 32-byte key lookup hook strictly for `OCELOT_SYNC_PROFILE_LOOKUP32`
 * (rejected with `OCELOT_UNSUPPORTED_PROFILE` on other profiles, and cleared on
 * successful `ocelot_sync_decoder_reset`):
 * Writes up to `max_matches` distinct local 32-byte keys whose leading 64-bit
 * little-endian word equals `h0_header64` into `out_keys32`, and returns the
 * number of matches written (`<= max_matches`). Returning `OCELOT_SYNC_LOOKUP_ERROR`
 * or any malformed candidate (wrong leading `h0_header64` prefix or duplicate 32-byte
 * key within the returned batch) immediately aborts reconciliation fail-closed with
 * `OCELOT_BAD_STATE` (`0` retries, `0` caller-output mutation); valid counts
 * `> max_matches` are clamped to `max_matches`.
 * Invoked synchronously during `ocelot_sync_decoder_process_frame`; re-entering the
 * same decoder handle from inside the callback is rejected with `OCELOT_BAD_STATE`.
 */
typedef uint32_t (*ocelot_sync_lookup_key_fn_t)(
    void *lookup_ctx,
    uint64_t h0_header64,
    void *out_keys32,
    uint32_t max_matches);

/* Exact 128-byte pointer-free Algebraic sync session configuration structure */
typedef struct ocelot_sync_config_t {
    uint32_t struct_bytes;            /* 0..3:   Must be sizeof(ocelot_sync_config_t) == 128 */
    uint32_t api_version;             /* 4..7:   Must be OCELOT_API_VERSION == 1 */
    uint32_t profile;                 /* 8..11:  ocelot_sync_profile_t */
    uint32_t flags;                   /* 12..15: OCELOT_SYNC_FLAG_* bitmask */
    uint32_t isa_override;            /* 16..19: ocelot_isa_t (0 = OCELOT_ISA_AUTO) */
    uint32_t key_bytes;               /* 20..23: 8 or 32 */
    uint32_t max_keys;                /* 24..27: 0 = stateless/callback mode; >0 = arena local index capacity */
    uint32_t max_diff;                /* 28..31: Provisioned difference ceiling in [0, 10000] */
    uint32_t exporter_bytes;          /* 32..35: 0 or 32 */
    uint32_t reserved0;               /* 36..39: Must be 0 */
    uint8_t  session_id[16];          /* 40..55: 128-bit session nonce / salt ID */
    uint8_t  channel_exporter[32];    /* 56..87: Optional 256-bit authenticated channel exporter */
    uint8_t  reserved_pad[40];        /* 88..127: Must be 0 */
} ocelot_sync_config_t;

/* Exact 48-byte authenticated OCSY wire frame header */
typedef struct ocelot_sync_wire_header_t {
    uint32_t magic;                   /* 0..3:   OCELOT_SYNC_WIRE_MAGIC ("OCSY" LE) */
    uint8_t  version_major;           /* 4:      1 */
    uint8_t  version_minor;           /* 5:      0 */
    uint8_t  profile_id;              /* 6:      Serialized profile identifier */
    uint8_t  flight_flags;            /* 7:      OCELOT_SYNC_FLIGHT_* | OCELOT_SYNC_WIRE_FLAG_* */
    uint32_t param_u32;               /* 8..11:  Self-describing band/cube/layer/tier parameters */
    uint32_t payload_bytes;           /* 12..15: Exact payload byte count following this 48 B header */
    uint64_t sender_count;            /* 16..23: Exact sender set cardinality |A| */
    uint32_t g32;                     /* 24..27: Odd-forced Z/2^32Z guard sum */
    uint32_t session_tag32;           /* 28..31: Exporter-keyed AES header authentication tag */
    uint64_t vtc_lo;                  /* 32..39: Odd-forced Z/2^128Z wrapping VTC low 64 bits */
    uint64_t vtc_hi;                  /* 40..47: Z/2^128Z wrapping VTC high 64 bits */
} ocelot_sync_wire_header_t;

/* Exact 32-byte decoded OCSR feedback request representation (16 B on wire) */
typedef struct ocelot_sync_wire_req_t {
    uint32_t magic;                   /* 0..3:   OCELOT_SYNC_WIRE_REQ_MAGIC ("OCSR" LE) */
    uint8_t  profile_id;              /* 4:      Serialized profile identifier */
    uint8_t  req_flags;               /* 5:      OCELOT_SYNC_REQ_FLAG_* (bit0=need_10k, bit1=jr_irs, bit2=stage_a_band, bit3=stage_b_band) */
    uint16_t aux_u16;                 /* 6..7:   Requested n_cube, H_rows, or packed (nc_sa & 0x3F) | (H_sb << 6) */
    uint32_t req_param_u32;           /* 8..11:  Requested R_band, packed (R_sa & 0xFFF) | (R_sb << 12), or NEED_10K max_diff budget (configured decoder max_diff e.g. 1000..10000; 0 selects full 10000) */
    uint32_t req_mac32;               /* 12..15: Exporter-keyed AES request authentication tag */
    uint16_t r_e[8];                  /* 16..31: Reserved / zero-initialized in-memory padding for 32 B C99 ABI layout (never on 16 B OCSR wire) */
} ocelot_sync_wire_req_t;

typedef char ocelot_sync_abi_static_checks[
    (sizeof(ocelot_sync_profile_t) == 4 &&
     sizeof(ocelot_sync_config_t) == 128 &&
     sizeof(ocelot_sync_wire_header_t) == 48 &&
     sizeof(ocelot_sync_wire_req_t) == 32) ? 1 : -1];

OCELOT_API ocelot_status_t ocelot_sync_config_init(
    ocelot_sync_config_t *config_out,
    size_t struct_bytes);

OCELOT_API ocelot_status_t ocelot_sync_encoder_workspace_bytes(
    const ocelot_sync_config_t *config,
    size_t *bytes_out);

OCELOT_API ocelot_status_t ocelot_sync_encoder_mt_scratch_bytes(
    const ocelot_sync_config_t *config,
    uint32_t num_threads,
    size_t *bytes_out);

OCELOT_API ocelot_status_t ocelot_sync_decoder_workspace_bytes(
    const ocelot_sync_config_t *config,
    size_t *bytes_out);

OCELOT_API ocelot_status_t ocelot_sync_frame_bytes_bound(
    const ocelot_sync_config_t *config,
    size_t *bytes_out);

OCELOT_API ocelot_status_t ocelot_sync_encoder_init(
    const ocelot_sync_config_t *config,
    void *arena,
    size_t arena_bytes,
    ocelot_sync_encoder_t **encoder_out);

OCELOT_API ocelot_status_t ocelot_sync_encoder_reset(
    ocelot_sync_encoder_t *encoder,
    const ocelot_sync_config_t *config);

/*
 * Session-wide set uniqueness contract (`OCELOT_1.0`):
 *   - Logical inputs represent sets (no duplicate keys across all `ingest_batch`,
 *     `ingest_batch_mt` worker slices, or `ingest_local_batch` calls within one
 *     session/reset epoch, and `ocelot_sync_encoder_merge_partial` requires disjoint
 *     key subsets across merged partial encoders).
 *   - Arena-indexed decoders (`max_keys > 0` on `OCELOT_SYNC_PROFILE_INDEXED46` and `OCELOT_SYNC_PROFILE_LOOKUP32`)
 *     transactionally enforce session-wide uniqueness in O(N) with zero scratch
 *     copy and fail closed with `OCELOT_DUPLICATE_KEY` (0 partial mutation).
 *   - Stateless accumulators (`max_keys == 0` encoders and stateless `SLPB8` /
 *     `OCELOT_SYNC_PROFILE_CYCLIC32` / callback-only `OCELOT_SYNC_PROFILE_LOOKUP32` decoders) treat set uniqueness
 *     and partial-merge disjointness as caller preconditions.
 */
OCELOT_API ocelot_status_t ocelot_sync_encoder_ingest_batch(
    ocelot_sync_encoder_t *encoder,
    const void *keys,
    size_t key_count);

OCELOT_API ocelot_status_t ocelot_sync_encoder_ingest_batch_mt(
    ocelot_sync_encoder_t *encoder,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *mt_scratch,
    size_t mt_scratch_bytes);

OCELOT_API ocelot_status_t ocelot_sync_encoder_merge_partial(
    ocelot_sync_encoder_t *dst,
    const ocelot_sync_encoder_t *src);

OCELOT_API ocelot_status_t ocelot_sync_encoder_emit_flight1(
    ocelot_sync_encoder_t *encoder,
    uint32_t tier_hint,
    void *dst,
    size_t dst_bytes,
    size_t *written_out);

OCELOT_API ocelot_status_t ocelot_sync_encoder_respond(
    ocelot_sync_encoder_t *encoder,
    const void *req_frame,
    size_t req_bytes,
    void *dst,
    size_t dst_bytes,
    size_t *written_out);

OCELOT_API ocelot_status_t ocelot_sync_decoder_init(
    const ocelot_sync_config_t *config,
    void *arena,
    size_t arena_bytes,
    ocelot_sync_decoder_t **decoder_out);

OCELOT_API ocelot_status_t ocelot_sync_decoder_reset(
    ocelot_sync_decoder_t *decoder,
    const ocelot_sync_config_t *config);

OCELOT_API ocelot_status_t ocelot_sync_decoder_set_lookup(
    ocelot_sync_decoder_t *decoder,
    ocelot_sync_lookup_key_fn_t lookup_fn,
    void *lookup_ctx);

OCELOT_API ocelot_status_t ocelot_sync_decoder_ingest_local_batch(
    ocelot_sync_decoder_t *decoder,
    const void *keys,
    size_t key_count);

/*
 * Process an incoming `OCSY` frame:
 *   - On `OCELOT_OK`, sets `*req_written_out = 0` (when non-NULL).
 *   - On 2-flight `OCELOT_NEED_MORE` emitting an `OCSR` feedback request, sets
 *     `*req_written_out = 16` (when non-NULL).
 *   - On non-feedback `OCELOT_NEED_MORE` (e.g. 1-RTT `ANCHOR_ONLY` with `d > 0`)
 *     or any error return, `*req_written_out` is preserved unmodified.
 */
OCELOT_API ocelot_status_t ocelot_sync_decoder_process_frame(
    ocelot_sync_decoder_t *decoder,
    const void *remote_frame,
    size_t remote_bytes,
    void *req_out,
    size_t req_capacity,
    size_t *req_written_out);

OCELOT_API ocelot_status_t ocelot_sync_decoder_diff_counts(
    const ocelot_sync_decoder_t *decoder,
    size_t *only_remote_count_out,
    size_t *only_local_count_out);

OCELOT_API ocelot_status_t ocelot_sync_decoder_extract_diff(
    const ocelot_sync_decoder_t *decoder,
    void *only_remote,
    size_t remote_capacity,
    void *only_local,
    size_t local_capacity);

OCELOT_API ocelot_status_t ocelot_sync_wire_header_decode(
    const void *src,
    size_t src_bytes,
    ocelot_sync_wire_header_t *header_out);

/* --------------------------------------------------------------------------
 * 1-Way Rateless Streaming Transport Helpers, Parallel Stateless Receiver &
 * Zero-Overhead Contiguous-Prefix Peel Gate (`OCL1` Sessions)
 * -------------------------------------------------------------------------- */

/* 4x8 burst-aware frame bijection on slots 1..32 (`0`, then `1,9,17,25,2,10,...`, then `33,34,...`). */
OCELOT_API uint32_t ocelot_stream_burst_interleave32_frame(
    uint32_t slot_idx);

/* Map transmission slot `tx_slot` to logical 16-cell frame index with optional spaced anchor retry. */
OCELOT_API uint32_t ocelot_stream_schedule_tx_frame(
    uint32_t tx_slot,
    uint32_t anchor_dup_slot,
    uint32_t use_interleave32);

/* Return 1 if Frame-0 session anchor has been ingested into `decoder`, else 0. */
OCELOT_API uint32_t ocelot_stream_decoder_has_anchor(
    const ocelot_stream_decoder_t *decoder);

/* Return exact gap-free contiguous received prefix length `[0, n)` in coded cells. */
OCELOT_API uint32_t ocelot_stream_decoder_contiguous_prefix_cells(
    const ocelot_stream_decoder_t *decoder);

/* Compute exact 64 B-aligned scratch buffer size in O(1) for stateless (`max_keys == 0`) parallel receiver ingestion. */
OCELOT_API ocelot_status_t ocelot_stream_decoder_mt_scratch_bytes(
    const ocelot_stream_config_t *config,
    uint32_t num_threads,
    size_t *bytes_out);

/*
 * Stateless (`max_keys == 0`) lock-free multi-threaded receiver local-key ingestion:
 *   - Empty (`key_count == 0`) and single-key (`key_count < 2`) batches delegate immediately to 1T;
 *     for `key_count >= 2`, validates `mt_scratch` fail-closed whenever `num_threads > 1 && thread_fn != NULL`,
 *     then delegates `2 <= key_count < 131072` to serial 1T ingestion (0 worker-wake jitter).
 *   - For `key_count >= 131072`, builds positive auxiliary worker sketches and merges in deterministic
 *     ascending worker order with exact atomic rollback on malformed thread-pool callbacks.
 */
OCELOT_API ocelot_status_t ocelot_stream_decoder_ingest_local_batch_mt(
    ocelot_stream_decoder_t *decoder,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *mt_scratch,
    size_t mt_scratch_bytes);

/* Configure zero-overhead contiguous-prefix adjacent-count peel gate (`0` = stock disabled). */
OCELOT_API ocelot_status_t ocelot_stream_decoder_set_peel_gate(
    ocelot_stream_decoder_t *decoder,
    uint32_t threshold_x100);

/* Gated streaming peel step (bypasses suppression on any gap, full receipt, or `force_final_peel != 0`).
 * `pop_budget` uses the same coded-cell queue-pop / recovery-step units as `ocelot_stream_decoder_step_peel`:
 * `pop_budget == 0` performs non-committing definitive corruption checks only, whereas `pop_budget > 0`
 * authorizes Packet-0 PinSketch algebraic insertion (0 queue pops) and threads remaining `pop_budget`
 * into nested residual cell-queue peeling, returning `OCELOT_MORE_WORK` when queued or paused work remains. */
OCELOT_API ocelot_status_t ocelot_stream_decoder_step_peel_gated(
    ocelot_stream_decoder_t *decoder,
    uint32_t pop_budget,
    uint32_t force_final_peel);

#ifdef __cplusplus
}
#endif

#endif /* OCELOT_H */
