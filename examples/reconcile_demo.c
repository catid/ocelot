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
    size_t enc_ws = 0u, dec_ws = 0u, frame_cap = 0u, frame_len = 0u;
    size_t n_remote = 0u, n_local = 0u, i;
    void *enc_raw = NULL, *dec_raw = NULL, *enc_arena = NULL, *dec_arena = NULL;
    uint8_t *frame = NULL;
    ocelot_stream_encoder_t *enc = NULL;
    ocelot_stream_decoder_t *dec = NULL;
    ocelot_status_t st;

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

    if (ocelot_stream_config_init(&cfg, sizeof(cfg)) != OCELOT_OK) return 1;
    cfg.profile   = OCELOT_STREAM_PROFILE_PAIR3_21B;
    cfg.flags     = OCELOT_STREAM_FLAG_PINSKETCH_D32 | OCELOT_STREAM_FLAG_PRF_AES128_MMO;
    cfg.key_bytes = 8u;
    cfg.max_keys  = 256u;
    cfg.max_cells = 128u;
    cfg.max_diff  = 64u;
    cfg.session_id[0] = 0x11u;

    if (ocelot_stream_encoder_workspace_bytes(&cfg, &enc_ws) != OCELOT_OK) return 1;
    if (ocelot_stream_decoder_workspace_bytes(&cfg, &dec_ws) != OCELOT_OK) return 1;
    if (ocelot_stream_frame_bytes_bound((ocelot_stream_profile_t)cfg.profile, cfg.flags, 0u,
                                 OCELOT_STREAM_PACKET0_CELLS, &frame_cap) != OCELOT_OK) return 1;

    enc_arena = alloc_aligned64(enc_ws, &enc_raw);
    dec_arena = alloc_aligned64(dec_ws, &dec_raw);
    frame = (uint8_t *)malloc(frame_cap);
    if (!enc_arena || !dec_arena || !frame) return 1;

    /* Zero-allocation hot path: build sketch on A, send 1-RTT Packet 0, reconcile on B */
    if (ocelot_stream_encoder_init(&cfg, enc_arena, enc_ws, &enc) != OCELOT_OK) return 1;
    if (ocelot_stream_decoder_init(&cfg, dec_arena, dec_ws, &dec) != OCELOT_OK) return 1;
    if (ocelot_stream_encoder_ingest_batch(enc, peer_a, 105u) != OCELOT_OK) return 1;
    if (ocelot_stream_decoder_ingest_local_batch(dec, peer_b, 104u) != OCELOT_OK) return 1;

    if (ocelot_stream_encoder_emit_packet0(enc, frame, frame_cap, &frame_len) != OCELOT_OK) return 1;
    if (ocelot_stream_decoder_ingest_remote_frame(dec, frame, frame_len) != OCELOT_OK) return 1;

    st = ocelot_stream_decoder_try_packet0(dec);
    if (st != OCELOT_OK) return 1;

    if (ocelot_stream_decoder_diff_counts(dec, &n_remote, &n_local) != OCELOT_OK) return 1;
    if (n_remote != 5u || n_local != 4u) return 1;
    if (ocelot_stream_decoder_extract_diff(dec, only_a, 16u, only_b, 16u) != OCELOT_OK) return 1;

    printf("reconcile_demo: reconciled |A\\B|=%lu |B\\A|=%lu in %lu wire bytes (1-RTT Packet 0)\n",
           (unsigned long)n_remote, (unsigned long)n_local, (unsigned long)frame_len);

    free(frame);
    free(dec_raw);
    free(enc_raw);
    return 0;
}
