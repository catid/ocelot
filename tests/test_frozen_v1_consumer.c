/*
 * Independent Frozen OCELOT_1.0 (v1.0.1) Legacy Consumer Assurance Suite (R2-P2-02)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Compiled strictly as C99 with `-Itests/include_frozen_v1` ONLY (never `-Iinclude`)
 * and linked dynamically against the candidate `libocelot.so.1` (`@@OCELOT_1.0`).
 * Preserves observable volatile references to all 31 frozen `OCELOT_1.0` functions
 * under `-O2` / `-O3` across both GCC and Clang, verifies all 3 frozen struct layouts
 * and 2 frozen callback typedef signatures, and executes an end-to-end `OCELOT_1.0`
 * multithreaded & single-threaded reconciliation against the live library.
 */

#include "ocelot_v1_frozen.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHK_LAYOUT(ST, FLD, OFF, SZ) \
    typedef char frozen_chk_##ST##_##FLD[(offsetof(ST, FLD) == (OFF) && sizeof(((ST *)0)->FLD) == (SZ)) ? 1 : -1]

/* Frozen OCELOT_1.0 struct sizes & field offsets (128 B, 48 B, 16 B) */
typedef char frozen_sz_cfg[(sizeof(ocelot_config_t) == 128u) ? 1 : -1];
typedef char frozen_sz_hdr[(sizeof(ocelot_wire_header_t) == 48u) ? 1 : -1];
typedef char frozen_sz_cnt[(sizeof(ocelot_wire_cont_header_t) == 16u) ? 1 : -1];

CHK_LAYOUT(ocelot_config_t, struct_bytes,      0u,  4u);
CHK_LAYOUT(ocelot_config_t, api_version,       4u,  4u);
CHK_LAYOUT(ocelot_config_t, profile,           8u,  4u);
CHK_LAYOUT(ocelot_config_t, flags,            12u,  4u);
CHK_LAYOUT(ocelot_config_t, isa_override,     16u,  4u);
CHK_LAYOUT(ocelot_config_t, key_bytes,        20u,  4u);
CHK_LAYOUT(ocelot_config_t, max_keys,         24u,  4u);
CHK_LAYOUT(ocelot_config_t, max_cells,        28u,  4u);
CHK_LAYOUT(ocelot_config_t, max_diff,         32u,  4u);
CHK_LAYOUT(ocelot_config_t, exporter_bytes,   36u,  4u);
CHK_LAYOUT(ocelot_config_t, commitment_bytes, 40u,  4u);
CHK_LAYOUT(ocelot_config_t, reserved,         44u,  4u);
CHK_LAYOUT(ocelot_config_t, session_id,       48u, 16u);
CHK_LAYOUT(ocelot_config_t, channel_exporter, 64u, 32u);
CHK_LAYOUT(ocelot_config_t, remote_commitment,96u, 32u);

CHK_LAYOUT(ocelot_wire_header_t, magic,         0u,  4u);
CHK_LAYOUT(ocelot_wire_header_t, version_major, 4u,  1u);
CHK_LAYOUT(ocelot_wire_header_t, version_minor, 5u,  1u);
CHK_LAYOUT(ocelot_wire_header_t, profile,       6u,  1u);
CHK_LAYOUT(ocelot_wire_header_t, flags,         7u,  1u);
CHK_LAYOUT(ocelot_wire_header_t, cell_start,    8u,  4u);
CHK_LAYOUT(ocelot_wire_header_t, cell_count,   12u,  4u);
CHK_LAYOUT(ocelot_wire_header_t, session_id,   16u, 16u);
CHK_LAYOUT(ocelot_wire_header_t, vtc_sum128,   32u, 16u);

CHK_LAYOUT(ocelot_wire_cont_header_t, magic,         0u, 4u);
CHK_LAYOUT(ocelot_wire_cont_header_t, profile,       4u, 1u);
CHK_LAYOUT(ocelot_wire_cont_header_t, flags,         5u, 1u);
CHK_LAYOUT(ocelot_wire_cont_header_t, cell_count,    6u, 2u);
CHK_LAYOUT(ocelot_wire_cont_header_t, session_tag32, 8u, 4u);
CHK_LAYOUT(ocelot_wire_cont_header_t, cell_start,   12u, 4u);

/* Externally visible volatile table retaining all 31 undefined ocelot_* references under GCC/Clang -O3 */
typedef void (*ocelot_generic_fn_t)(void);

volatile ocelot_generic_fn_t g_frozen_v1_abi_table[31];

static void frozen_serial_pool_cb(void *pool_ctx, uint32_t num_threads, ocelot_task_fn_t task_fn, void *task_ctx) {
    uint32_t t;
    int *calls = (int *)pool_ctx;
    if (calls) *calls += 1;
    for (t = 0u; t < num_threads; ++t) {
        task_fn(task_ctx, t, num_threads);
    }
}

static void *alloc_aligned64(size_t bytes, void **raw_out) {
    void *raw = malloc(bytes + 64u);
    uintptr_t addr;
    if (!raw) abort();
    *raw_out = raw;
    addr = ((uintptr_t)raw + 63u) & ~(uintptr_t)63u;
    return (void *)addr;
}

int main(void) {
    /* 1. Freeze exact C99 prototypes & callback typedefs and populate volatile 31-entry symbol table */
    uint32_t (*f01)(void) = &ocelot_api_version;
    const char *(*f02)(ocelot_status_t) = &ocelot_status_string;
    ocelot_status_t (*f03)(ocelot_isa_t, ocelot_isa_t *) = &ocelot_active_isa;
    ocelot_status_t (*f04)(ocelot_config_t *, size_t) = &ocelot_config_init;
    uint32_t (*f05)(uint32_t, uint32_t, ocelot_profile_t) = &ocelot_recommended_max_diff;
    size_t (*f06)(void) = &ocelot_workspace_alignment;
    ocelot_status_t (*f07)(const ocelot_config_t *, size_t *) = &ocelot_encoder_workspace_bytes;
    ocelot_status_t (*f08)(const ocelot_config_t *, uint32_t, size_t *) = &ocelot_encoder_mt_scratch_bytes;
    ocelot_status_t (*f09)(const ocelot_config_t *, size_t *) = &ocelot_decoder_workspace_bytes;
    ocelot_status_t (*f10)(const ocelot_config_t *, size_t *, size_t *) = &ocelot_pinsketch_workspace_bytes;
    ocelot_status_t (*f11)(const ocelot_config_t *, void *, size_t, ocelot_encoder_t **) = &ocelot_encoder_init;
    ocelot_status_t (*f12)(ocelot_encoder_t *, const ocelot_config_t *, uint32_t) = &ocelot_encoder_reset;
    ocelot_status_t (*f13)(ocelot_encoder_t *, const void *, size_t) = &ocelot_encoder_ingest_batch;
    ocelot_status_t (*f14)(ocelot_encoder_t *, const void *, size_t, uint32_t, ocelot_thread_fn_t, void *, void *, size_t) = &ocelot_encoder_ingest_batch_mt;
    ocelot_status_t (*f15)(ocelot_encoder_t *, const void *) = &ocelot_encoder_add_key;
    ocelot_status_t (*f16)(ocelot_encoder_t *, const void *) = &ocelot_encoder_remove_key;
    ocelot_status_t (*f17)(ocelot_encoder_t *, const ocelot_encoder_t *) = &ocelot_encoder_merge_partial;
    ocelot_status_t (*f18)(ocelot_encoder_t *, uint32_t, uint32_t, void *, size_t, size_t *) = &ocelot_encoder_emit_cells;
    ocelot_status_t (*f19)(ocelot_encoder_t *, void *, size_t, size_t *) = &ocelot_encoder_emit_packet0;
    ocelot_status_t (*f20)(const ocelot_config_t *, void *, size_t, ocelot_decoder_t **) = &ocelot_decoder_init;
    ocelot_status_t (*f21)(ocelot_decoder_t *, const ocelot_config_t *, uint32_t) = &ocelot_decoder_reset;
    ocelot_status_t (*f22)(ocelot_decoder_t *, const void *, size_t) = &ocelot_decoder_ingest_local_batch;
    ocelot_status_t (*f23)(ocelot_decoder_t *, const void *, size_t) = &ocelot_decoder_ingest_remote_frame;
    ocelot_status_t (*f24)(ocelot_decoder_t *) = &ocelot_decoder_try_packet0;
    ocelot_status_t (*f25)(ocelot_decoder_t *, uint32_t) = &ocelot_decoder_step_peel;
    ocelot_status_t (*f26)(ocelot_decoder_t *) = &ocelot_decoder_try_s3_escape;
    ocelot_status_t (*f27)(const ocelot_decoder_t *, size_t *, size_t *) = &ocelot_decoder_diff_counts;
    ocelot_status_t (*f28)(const ocelot_decoder_t *, void *, size_t, void *, size_t) = &ocelot_decoder_extract_diff;
    ocelot_status_t (*f29)(const ocelot_wire_header_t *, void *, size_t, size_t *) = &ocelot_wire_header_encode;
    ocelot_status_t (*f30)(const void *, size_t, ocelot_wire_header_t *, size_t *) = &ocelot_wire_header_decode;
    ocelot_status_t (*f31)(ocelot_profile_t, uint32_t, uint32_t, uint32_t, size_t *) = &ocelot_frame_bytes_bound;

    void (*chk_task)(void *, uint32_t, uint32_t) = (ocelot_task_fn_t)0;
    ocelot_task_fn_t chk_task_back = chk_task;
    void (*chk_thread)(void *, uint32_t, ocelot_task_fn_t, void *) = &frozen_serial_pool_cb;
    ocelot_thread_fn_t chk_thread_back = chk_thread;
    size_t i;

    (void)chk_task_back;

    g_frozen_v1_abi_table[0]  = (ocelot_generic_fn_t)f01;
    g_frozen_v1_abi_table[1]  = (ocelot_generic_fn_t)f02;
    g_frozen_v1_abi_table[2]  = (ocelot_generic_fn_t)f03;
    g_frozen_v1_abi_table[3]  = (ocelot_generic_fn_t)f04;
    g_frozen_v1_abi_table[4]  = (ocelot_generic_fn_t)f05;
    g_frozen_v1_abi_table[5]  = (ocelot_generic_fn_t)f06;
    g_frozen_v1_abi_table[6]  = (ocelot_generic_fn_t)f07;
    g_frozen_v1_abi_table[7]  = (ocelot_generic_fn_t)f08;
    g_frozen_v1_abi_table[8]  = (ocelot_generic_fn_t)f09;
    g_frozen_v1_abi_table[9]  = (ocelot_generic_fn_t)f10;
    g_frozen_v1_abi_table[10] = (ocelot_generic_fn_t)f11;
    g_frozen_v1_abi_table[11] = (ocelot_generic_fn_t)f12;
    g_frozen_v1_abi_table[12] = (ocelot_generic_fn_t)f13;
    g_frozen_v1_abi_table[13] = (ocelot_generic_fn_t)f14;
    g_frozen_v1_abi_table[14] = (ocelot_generic_fn_t)f15;
    g_frozen_v1_abi_table[15] = (ocelot_generic_fn_t)f16;
    g_frozen_v1_abi_table[16] = (ocelot_generic_fn_t)f17;
    g_frozen_v1_abi_table[17] = (ocelot_generic_fn_t)f18;
    g_frozen_v1_abi_table[18] = (ocelot_generic_fn_t)f19;
    g_frozen_v1_abi_table[19] = (ocelot_generic_fn_t)f20;
    g_frozen_v1_abi_table[20] = (ocelot_generic_fn_t)f21;
    g_frozen_v1_abi_table[21] = (ocelot_generic_fn_t)f22;
    g_frozen_v1_abi_table[22] = (ocelot_generic_fn_t)f23;
    g_frozen_v1_abi_table[23] = (ocelot_generic_fn_t)f24;
    g_frozen_v1_abi_table[24] = (ocelot_generic_fn_t)f25;
    g_frozen_v1_abi_table[25] = (ocelot_generic_fn_t)f26;
    g_frozen_v1_abi_table[26] = (ocelot_generic_fn_t)f27;
    g_frozen_v1_abi_table[27] = (ocelot_generic_fn_t)f28;
    g_frozen_v1_abi_table[28] = (ocelot_generic_fn_t)f29;
    g_frozen_v1_abi_table[29] = (ocelot_generic_fn_t)f30;
    g_frozen_v1_abi_table[30] = (ocelot_generic_fn_t)f31;

    for (i = 0u; i < 31u; ++i) {
        if (g_frozen_v1_abi_table[i] == (ocelot_generic_fn_t)0) {
            fprintf(stderr, "FAIL: null function pointer at slot %lu\n", (unsigned long)i);
            return 1;
        }
    }

    /* 2. End-to-end OCELOT_1.0 binary compatibility check using ONLY frozen v1 header */
    if (ocelot_api_version() != OCELOT_API_VERSION || ocelot_workspace_alignment() != 64u) {
        fprintf(stderr, "FAIL: OCELOT_1.0 version/alignment drift\n");
        return 1;
    }

    {
        ocelot_config_t cfg;
        size_t enc_ws = 0u, dec_ws = 0u, mt_ws = 0u, fb = 0u, wlen = 0u, nr = 0u, nl = 0u;
        void *raw_e = NULL, *raw_d = NULL, *raw_m = NULL, *raw_w = NULL;
        void *ea, *da, *ma;
        uint8_t *wire;
        ocelot_encoder_t *enc = NULL;
        ocelot_decoder_t *dec = NULL;
        uint64_t a_keys[12], b_keys[11], got_r[4], got_l[4];
        int pool_calls = 0;

        if (ocelot_config_init(&cfg, sizeof(cfg)) != OCELOT_OK) return 1;
        cfg.profile = OCELOT_PROFILE_PAIR3_21B;
        cfg.flags = OCELOT_FLAG_PRF_AES128_MMO | OCELOT_FLAG_PINSKETCH_D32;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u;
        cfg.max_cells = 64u;
        cfg.max_diff = 32u;
        cfg.session_id[0] = 0x77u;

        for (i = 0u; i < 10u; ++i) {
            a_keys[i] = 0x1111000000000000ULL + (uint64_t)i * 101ULL;
            b_keys[i] = a_keys[i];
        }
        a_keys[10] = 0xAAAA000000000001ULL;
        a_keys[11] = 0xAAAA000000000002ULL;
        b_keys[10] = 0xBBBB000000000009ULL;

        if (ocelot_encoder_workspace_bytes(&cfg, &enc_ws) != OCELOT_OK) return 1;
        if (ocelot_encoder_mt_scratch_bytes(&cfg, 2u, &mt_ws) != OCELOT_OK) return 1;
        if (ocelot_decoder_workspace_bytes(&cfg, &dec_ws) != OCELOT_OK) return 1;
        if (ocelot_frame_bytes_bound(cfg.profile, cfg.flags, 0u, cfg.max_cells, &fb) != OCELOT_OK) return 1;

        ea = alloc_aligned64(enc_ws, &raw_e);
        da = alloc_aligned64(dec_ws, &raw_d);
        ma = alloc_aligned64(mt_ws, &raw_m);
        wire = (uint8_t *)alloc_aligned64(fb, &raw_w);

        if (ocelot_encoder_init(&cfg, ea, enc_ws, &enc) != OCELOT_OK) return 1;
        if (ocelot_decoder_init(&cfg, da, dec_ws, &dec) != OCELOT_OK) return 1;
        if (ocelot_encoder_ingest_batch_mt(enc, a_keys, 12u, 2u, chk_thread_back, &pool_calls, ma, mt_ws) != OCELOT_OK) return 1;
        if (pool_calls != 1) return 1;
        if (ocelot_decoder_ingest_local_batch(dec, b_keys, 11u) != OCELOT_OK) return 1;
        if (ocelot_encoder_emit_cells(enc, 0u, cfg.max_cells, wire, fb, &wlen) != OCELOT_OK) return 1;
        if (ocelot_decoder_ingest_remote_frame(dec, wire, wlen) != OCELOT_OK) return 1;
        if (ocelot_decoder_step_peel(dec, 1024u) != OCELOT_OK) return 1;
        if (ocelot_decoder_diff_counts(dec, &nr, &nl) != OCELOT_OK || nr != 2u || nl != 1u) return 1;
        if (ocelot_decoder_extract_diff(dec, got_r, 2u, got_l, 1u) != OCELOT_OK) return 1;
        if (got_r[0] != a_keys[10] || got_r[1] != a_keys[11] || got_l[0] != b_keys[10]) return 1;

        free(raw_w);
        free(raw_m);
        free(raw_d);
        free(raw_e);
    }

    printf("PASS: test_frozen_v1_consumer (31/31 frozen OCELOT_1.0 symbols, 3 struct layouts, 2 callback typedefs & live MT roundtrip)\n");
    return 0;
}
