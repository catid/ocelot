/*
 * One-Way Rateless Set Reconciliation Demo (`OCSY` 1.0, C99 Zero-Alloc Workspaces)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <ocelot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t *align64_ptr(void *raw) {
    return (uint8_t *)(((uintptr_t)raw + 63u) & ~(uintptr_t)63u);
}

static void make_key32(uint8_t out[32], uint64_t id, uint64_t tag) {
    uint64_t z0 = (id + 1ULL) * 0x9E3779B97F4A7C15ULL ^ tag;
    uint64_t z1 = (z0 ^ (z0 >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    uint64_t z2 = (z1 ^ (z1 >> 27u)) * 0x94D049BB133111EBULL;
    uint64_t z3 = z2 ^ (z2 >> 31u) ^ (id << 17u);
    memcpy(out + 0u, &z0, 8u);
    memcpy(out + 8u, &z1, 8u);
    memcpy(out + 16u, &z2, 8u);
    memcpy(out + 24u, &z3, 8u);
}

static int cmp_key32(const void *a, const void *b) {
    return memcmp(a, b, 32u);
}

int main(void) {
    enum {
        SHARED_N = 4000,
        REM_ONLY = 40,
        LOC_ONLY = 24,
        MTU_BYTES = 1200
    };
    ocelot_sync_config_t cfg;
    size_t enc_ws = 0u, dec_ws = 0u, frame_bound = 0u;
    void *enc_raw = NULL, *dec_raw = NULL;
    uint8_t *rem_keys = NULL, *loc_keys = NULL, *out_rem = NULL, *out_loc = NULL;
    ocelot_sync_encoder_t *enc = NULL;
    ocelot_sync_decoder_t *dec = NULL;
    uint8_t frame[MTU_BYTES];
    size_t frames_sent = 0u, bytes_sent = 0u, rn = 0u, ln = 0u;
    size_t i;
    ocelot_status_t st;
    int rc = 1;

    if (ocelot_sync_config_init(&cfg, sizeof(cfg)) != OCELOT_OK) return 1;
    cfg.profile = OCELOT_SYNC_PROFILE_GOLD;
    cfg.flags = OCELOT_SYNC_FLAG_BORROW_SORTED;
    cfg.key_bytes = 32u;
    cfg.max_keys = 8192u;
    cfg.max_diff = 256u;
    cfg.mtu_bytes = MTU_BYTES;
    for (i = 0u; i < 16u; ++i) cfg.session_id[i] = (uint8_t)(0xA0u + i);

    if (ocelot_sync_encoder_workspace_bytes(&cfg, &enc_ws) != OCELOT_OK) return 1;
    if (ocelot_sync_decoder_workspace_bytes(&cfg, &dec_ws) != OCELOT_OK) return 1;
    if (ocelot_sync_frame_bytes_bound(&cfg, &frame_bound) != OCELOT_OK) return 1;
    if (frame_bound != MTU_BYTES) return 1;

    enc_raw = malloc(enc_ws + 64u);
    dec_raw = malloc(dec_ws + 64u);
    rem_keys = (uint8_t *)malloc((size_t)(SHARED_N + REM_ONLY) * 32u);
    loc_keys = (uint8_t *)malloc((size_t)(SHARED_N + LOC_ONLY) * 32u);
    out_rem = (uint8_t *)malloc((size_t)REM_ONLY * 32u);
    out_loc = (uint8_t *)malloc((size_t)LOC_ONLY * 32u);
    if (!enc_raw || !dec_raw || !rem_keys || !loc_keys || !out_rem || !out_loc) goto cleanup;

    for (i = 0u; i < (size_t)SHARED_N; ++i) {
        make_key32(rem_keys + i * 32u, (uint64_t)i, 0x1111222233334444ULL);
        memcpy(loc_keys + i * 32u, rem_keys + i * 32u, 32u);
    }
    for (i = 0u; i < (size_t)REM_ONLY; ++i) {
        make_key32(rem_keys + ((size_t)SHARED_N + i) * 32u, (uint64_t)i, 0xAAAABBBBCCCCDDDDULL);
    }
    for (i = 0u; i < (size_t)LOC_ONLY; ++i) {
        make_key32(loc_keys + ((size_t)SHARED_N + i) * 32u, (uint64_t)i, 0x5555666677778888ULL);
    }
    qsort(loc_keys, (size_t)(SHARED_N + LOC_ONLY), 32u, cmp_key32);

    if (ocelot_sync_encoder_init(&cfg, align64_ptr(enc_raw), enc_ws, &enc) != OCELOT_OK) goto cleanup;
    if (ocelot_sync_decoder_init(&cfg, align64_ptr(dec_raw), dec_ws, &dec) != OCELOT_OK) goto cleanup;

    if (ocelot_sync_encoder_ingest_batch(enc, rem_keys, (size_t)(SHARED_N + REM_ONLY)) != OCELOT_OK) goto cleanup;
    if (ocelot_sync_decoder_ingest_local_batch(dec, loc_keys, (size_t)(SHARED_N + LOC_ONLY)) != OCELOT_OK) goto cleanup;

    st = OCELOT_NEED_MORE;
    while (st == OCELOT_NEED_MORE) {
        size_t flen = 0u;
        ocelot_status_t est = ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen);
        if (est != OCELOT_OK) goto cleanup;
        ++frames_sent;
        bytes_sent += flen;
        if (ocelot_sync_decoder_ingest_frame(dec, frame, flen) != OCELOT_OK) goto cleanup;
        st = ocelot_sync_decoder_decode(dec, loc_keys, (size_t)(SHARED_N + LOC_ONLY));
    }
    if (st != OCELOT_OK) goto cleanup;
    if (ocelot_sync_decoder_diff_counts(dec, &rn, &ln) != OCELOT_OK) goto cleanup;
    if (rn != (size_t)REM_ONLY || ln != (size_t)LOC_ONLY) goto cleanup;
    if (ocelot_sync_decoder_extract_diff(dec, out_rem, rn, out_loc, ln) != OCELOT_OK) goto cleanup;

    printf("sync_rateless_demo: reconciled rem_only=%zu loc_only=%zu in %zu frames (%zu bytes)\n",
           rn, ln, frames_sent, bytes_sent);
    rc = 0;

cleanup:
    free(out_loc);
    free(out_rem);
    free(loc_keys);
    free(rem_keys);
    free(dec_raw);
    free(enc_raw);
    return rc;
}
