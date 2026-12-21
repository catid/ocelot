/*
 * Ocelot Strict-C99 Zero-Allocation Set Reconciliation Example (`reconcile_demo.c`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <ocelot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *alloc_aligned64(size_t bytes, void **raw_out) {
    size_t total = bytes + 64u;
    uint8_t *raw = (uint8_t *)malloc(total);
    uintptr_t aligned;
    if (!raw) return NULL;
    *raw_out = raw;
    aligned = ((uintptr_t)raw + 63u) & ~(uintptr_t)63u;
    return (void *)aligned;
}

int main(void) {
    ocelot_stream_config_t cfg;
    ocelot_stream_plan_t plan;
    ocelot_progress_t prog;
    size_t frame_len = 0u, n_remote = 0u, n_local = 0u, i;
    void *enc_raw = NULL, *dec_raw = NULL, *enc_arena = NULL, *dec_arena = NULL;
    uint8_t *frame = NULL;
    ocelot_stream_encoder_t *enc = NULL;
    ocelot_stream_decoder_t *dec = NULL;
    int rc = 1;

    uint64_t peer_a[105];
    uint64_t peer_b[104];
    uint64_t only_a[16];
    uint64_t only_b[16];

    /* Shared inventory of 100 8-byte IDs, plus 5 unique to A and 4 unique to B (d = 9) */
    for (i = 0u; i < 100u; ++i) {
        uint64_t id = UINT64_C(0x1000000000000000) + (uint64_t)i * UINT64_C(0x9E3779B97F4A7C15);
        peer_a[i] = id;
        peer_b[i] = id;
    }
    for (i = 0u; i < 5u; ++i) peer_a[100u + i] = UINT64_C(0xAAAA000000000001) + (uint64_t)i;
    for (i = 0u; i < 4u; ++i) peer_b[100u + i] = UINT64_C(0xBBBB000000000001) + (uint64_t)i;

    memset(&cfg, 0, sizeof(cfg));
    cfg.key_bytes  = 8u;
    cfg.cell_kind  = (uint8_t)OCELOT_CELL_PAIR3;
    cfg.flags      = OCELOT_STREAM_FLAG_PINSKETCH_D32;
    cfg.max_keys   = 256u;
    cfg.max_cells  = 128u;
    cfg.max_diff   = 64u;
    cfg.session_id[0] = 0x11u;

    if (ocelot_stream_plan(&cfg, 1u, &plan) != OCELOT_OK) return 1;

    enc_arena = alloc_aligned64(plan.encoder_workspace_bytes, &enc_raw);
    dec_arena = alloc_aligned64(plan.decoder_workspace_bytes, &dec_raw);
    frame = (uint8_t *)malloc(plan.packet0_frame_bytes);
    if (!enc_arena || !dec_arena || !frame) goto cleanup;

    /* Zero-allocation hot path: build sketch on A, send 1-RTT Packet 0, reconcile on B */
    if (ocelot_stream_encoder_init(&cfg, enc_arena, plan.encoder_workspace_bytes, NULL, &enc) != OCELOT_OK) goto cleanup;
    if (ocelot_stream_decoder_init(&cfg, dec_arena, plan.decoder_workspace_bytes, NULL, &dec) != OCELOT_OK) goto cleanup;
    if (ocelot_stream_encoder_ingest_batch(enc, peer_a, 105u) != OCELOT_OK) goto cleanup;
    if (ocelot_stream_decoder_ingest_local_batch(dec, peer_b, 104u) != OCELOT_OK) goto cleanup;

    if (ocelot_stream_encoder_emit_cells(enc, 0u, OCELOT_STREAM_PACKET0_CELLS,
                                         frame, plan.packet0_frame_bytes, &frame_len) != OCELOT_OK) goto cleanup;
    if (ocelot_stream_decoder_ingest_frame(dec, frame, frame_len) != OCELOT_OK) goto cleanup;

    if (ocelot_stream_decoder_poll(dec, UINT32_MAX, 0u, &prog) != OCELOT_OK) goto cleanup;
    if (prog.kind != OCELOT_PROGRESS_VERIFIED) goto cleanup;

    if (ocelot_stream_decoder_extract_diff(dec, only_a, 16u, only_b, 16u, &n_remote, &n_local) != OCELOT_OK) goto cleanup;
    if (n_remote != 5u || n_local != 4u) goto cleanup;

    printf("reconcile_demo: reconciled |A\\B|=%lu |B\\A|=%lu in %lu wire bytes (1-RTT Packet 0)\n",
           (unsigned long)n_remote, (unsigned long)n_local, (unsigned long)frame_len);
    rc = 0;

cleanup:
    free(frame);
    free(dec_raw);
    free(enc_raw);
    return rc;
}
