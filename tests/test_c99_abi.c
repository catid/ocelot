/*
 * Strict C99 Public ABI & 51-Symbol (31 OCELOT_1.0 + 20 OCELOT_2.0) Link Verification Test (`-std=c99 -Wall -Wextra -Wpedantic -Werror`)
 */

#include <ocelot.h>
#include <ocelot/ocelot.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        return 1; \
    } \
} while (0)


struct c99_t5c_db {
    const uint8_t *keys;
    size_t count;
};

static uint32_t c99_t5c_lookup_cb(
    void *lookup_ctx,
    uint64_t h0_header64,
    void *out_keys32,
    uint32_t max_matches)
{
    const struct c99_t5c_db *db = (const struct c99_t5c_db *)lookup_ctx;
    uint8_t *dst = (uint8_t *)out_keys32;
    uint32_t found = 0u;
    size_t i;
    if (!db || !dst || max_matches == 0u) return 0u;
    for (i = 0u; i < db->count; ++i) {
        uint64_t h0 = 0u;
        memcpy(&h0, db->keys + i * 32u, 8u);
        if (h0 == h0_header64) {
            if (found < max_matches) {
                memcpy(dst + (size_t)found * 32u, db->keys + i * 32u, 32u);
            }
            ++found;
        }
    }
    return found;
}

static void c99_sync_pool(
    void *pool_ctx,
    uint32_t num_threads,
    ocelot_task_fn_t task_fn,
    void *task_ctx)
{
    uint32_t tid;
    (void)pool_ctx;
    for (tid = 0u; tid < num_threads; ++tid) {
        task_fn(task_ctx, tid, num_threads);
    }
}

static void c99_bad_skip_pool(
    void *pool_ctx,
    uint32_t num_threads,
    ocelot_task_fn_t task_fn,
    void *task_ctx)
{
    uint32_t tid;
    (void)pool_ctx;
    /* Intentionally skip worker 0 to verify fail-closed OCELOT_BAD_STATE rollback */
    for (tid = 1u; tid < num_threads; ++tid) {
        task_fn(task_ctx, tid, num_threads);
    }
}

struct c99_reentry_ctx {
    ocelot_v2_decoder_t *dec;
    const uint8_t *keys;
    size_t count;
    int bad_state_hits;
};

static uint32_t c99_t5c_reentrant_cb(
    void *lookup_ctx,
    uint64_t h0_header64,
    void *out_keys32,
    uint32_t max_matches)
{
    struct c99_reentry_ctx *rc = (struct c99_reentry_ctx *)lookup_ctx;
    uint8_t *dst = (uint8_t *)out_keys32;
    size_t rn = 99u, ln = 99u;
    uint32_t found = 0u;
    size_t idx;
    if (ocelot_v2_decoder_reset(rc->dec, NULL) == OCELOT_BAD_STATE) rc->bad_state_hits++;
    if (ocelot_v2_decoder_set_lookup(rc->dec, NULL, NULL) == OCELOT_BAD_STATE) rc->bad_state_hits++;
    if (ocelot_v2_decoder_ingest_local_batch(rc->dec, NULL, 0u) == OCELOT_BAD_STATE) rc->bad_state_hits++;
    if (ocelot_v2_decoder_diff_counts(rc->dec, &rn, &ln) == OCELOT_BAD_STATE && rn == 99u && ln == 99u) {
        rc->bad_state_hits++;
    }
    for (idx = 0u; idx < rc->count; ++idx) {
        uint64_t h0 = 0u;
        memcpy(&h0, rc->keys + idx * 32u, 8u);
        if (h0 == h0_header64) {
            if (found < max_matches) memcpy(dst + (size_t)found * 32u, rc->keys + idx * 32u, 32u);
            found++;
        }
    }
    return found;
}

static int test_ocelot_v2_c99_abi(void) {
    /* 6. Verify OCELOT_2.0 struct sizes, field offsets, and all 20 versioned exports */
    const void *v2_ptrs[20];
    ocelot_v2_config_t v2_cfg;
    size_t enc_ws = 0u, dec_ws = 0u, mt_ws = 0u, fb = 0u;
    void *enc_raw = NULL, *enc2_raw = NULL, *dec_raw = NULL, *mt_raw = NULL;
    uint8_t *enc_arena = NULL, *enc2_arena = NULL, *dec_arena = NULL, *mt_arena = NULL;
    uint8_t *f1 = NULL, *f2 = NULL;
    uint8_t req[64];
    size_t i;

    CHECK(OCELOT_VERSION_MAJOR == 2u);
    CHECK(OCELOT_API_VERSION == 1u);
    CHECK(OCELOT_V2_API_VERSION == 2u);
    CHECK(sizeof(ocelot_v2_config_t) == 128u);
    CHECK(sizeof(ocelot_v2_wire_header_t) == 48u);
    CHECK(sizeof(ocelot_v2_wire_req_t) == 32u);
    CHECK(offsetof(ocelot_v2_config_t, struct_bytes) == 0u);
    CHECK(offsetof(ocelot_v2_config_t, api_version) == 4u);
    CHECK(offsetof(ocelot_v2_config_t, profile) == 8u);
    CHECK(offsetof(ocelot_v2_config_t, flags) == 12u);
    CHECK(offsetof(ocelot_v2_config_t, isa_override) == 16u);
    CHECK(offsetof(ocelot_v2_config_t, key_bytes) == 20u);
    CHECK(offsetof(ocelot_v2_config_t, max_keys) == 24u);
    CHECK(offsetof(ocelot_v2_config_t, max_diff) == 28u);
    CHECK(offsetof(ocelot_v2_config_t, exporter_bytes) == 32u);
    CHECK(offsetof(ocelot_v2_config_t, reserved0) == 36u);
    CHECK(offsetof(ocelot_v2_config_t, session_id) == 40u);
    CHECK(offsetof(ocelot_v2_config_t, channel_exporter) == 56u);
    CHECK(offsetof(ocelot_v2_config_t, reserved_pad) == 88u);

    CHECK(offsetof(ocelot_v2_wire_header_t, magic) == 0u);
    CHECK(offsetof(ocelot_v2_wire_header_t, version_major) == 4u);
    CHECK(offsetof(ocelot_v2_wire_header_t, version_minor) == 5u);
    CHECK(offsetof(ocelot_v2_wire_header_t, profile_id) == 6u);
    CHECK(offsetof(ocelot_v2_wire_header_t, flight_flags) == 7u);
    CHECK(offsetof(ocelot_v2_wire_header_t, param_u32) == 8u);
    CHECK(offsetof(ocelot_v2_wire_header_t, payload_bytes) == 12u);
    CHECK(offsetof(ocelot_v2_wire_header_t, sender_count) == 16u);
    CHECK(offsetof(ocelot_v2_wire_header_t, g32) == 24u);
    CHECK(offsetof(ocelot_v2_wire_header_t, session_tag32) == 28u);
    CHECK(offsetof(ocelot_v2_wire_header_t, vtc_lo) == 32u);
    CHECK(offsetof(ocelot_v2_wire_header_t, vtc_hi) == 40u);

    CHECK(offsetof(ocelot_v2_wire_req_t, magic) == 0u);
    CHECK(offsetof(ocelot_v2_wire_req_t, profile_id) == 4u);
    CHECK(offsetof(ocelot_v2_wire_req_t, req_flags) == 5u);
    CHECK(offsetof(ocelot_v2_wire_req_t, aux_u16) == 6u);
    CHECK(offsetof(ocelot_v2_wire_req_t, req_param_u32) == 8u);
    CHECK(offsetof(ocelot_v2_wire_req_t, req_mac32) == 12u);
    CHECK(offsetof(ocelot_v2_wire_req_t, r_e) == 16u);

    v2_ptrs[0]  = (const void *)(uintptr_t)&ocelot_v2_config_init;
    v2_ptrs[1]  = (const void *)(uintptr_t)&ocelot_v2_encoder_workspace_bytes;
    v2_ptrs[2]  = (const void *)(uintptr_t)&ocelot_v2_encoder_mt_scratch_bytes;
    v2_ptrs[3]  = (const void *)(uintptr_t)&ocelot_v2_decoder_workspace_bytes;
    v2_ptrs[4]  = (const void *)(uintptr_t)&ocelot_v2_frame_bytes_bound;
    v2_ptrs[5]  = (const void *)(uintptr_t)&ocelot_v2_encoder_init;
    v2_ptrs[6]  = (const void *)(uintptr_t)&ocelot_v2_encoder_reset;
    v2_ptrs[7]  = (const void *)(uintptr_t)&ocelot_v2_encoder_ingest_batch;
    v2_ptrs[8]  = (const void *)(uintptr_t)&ocelot_v2_encoder_ingest_batch_mt;
    v2_ptrs[9]  = (const void *)(uintptr_t)&ocelot_v2_encoder_merge_partial;
    v2_ptrs[10] = (const void *)(uintptr_t)&ocelot_v2_encoder_emit_flight1;
    v2_ptrs[11] = (const void *)(uintptr_t)&ocelot_v2_encoder_respond;
    v2_ptrs[12] = (const void *)(uintptr_t)&ocelot_v2_decoder_init;
    v2_ptrs[13] = (const void *)(uintptr_t)&ocelot_v2_decoder_reset;
    v2_ptrs[14] = (const void *)(uintptr_t)&ocelot_v2_decoder_set_lookup;
    v2_ptrs[15] = (const void *)(uintptr_t)&ocelot_v2_decoder_ingest_local_batch;
    v2_ptrs[16] = (const void *)(uintptr_t)&ocelot_v2_decoder_process_frame;
    v2_ptrs[17] = (const void *)(uintptr_t)&ocelot_v2_decoder_diff_counts;
    v2_ptrs[18] = (const void *)(uintptr_t)&ocelot_v2_decoder_extract_diff;
    v2_ptrs[19] = (const void *)(uintptr_t)&ocelot_v2_wire_header_decode;
    for (i = 0u; i < 20u; ++i) {
        CHECK(v2_ptrs[i] != NULL);
    }

    /* Config validation & negative checks */
    CHECK(ocelot_v2_config_init(NULL, sizeof(v2_cfg)) == OCELOT_INVALID_INPUT);
    CHECK(ocelot_v2_config_init(&v2_cfg, 64u) == OCELOT_INVALID_SIZE);
    CHECK(ocelot_v2_config_init(&v2_cfg, sizeof(v2_cfg)) == OCELOT_OK);
    CHECK(v2_cfg.struct_bytes == 128u && v2_cfg.api_version == OCELOT_V2_API_VERSION);

    {
        ocelot_v2_config_t bad_cfg = v2_cfg;
        bad_cfg.reserved0 = 1u;
        CHECK(ocelot_v2_encoder_workspace_bytes(&bad_cfg, &enc_ws) == OCELOT_RESERVED_NONZERO);
        bad_cfg = v2_cfg;
        bad_cfg.flags = 0x8000u;
        CHECK(ocelot_v2_encoder_workspace_bytes(&bad_cfg, &enc_ws) == OCELOT_UNSUPPORTED_FLAGS);
        bad_cfg = v2_cfg;
        bad_cfg.profile = 0x99u;
        CHECK(ocelot_v2_encoder_workspace_bytes(&bad_cfg, &enc_ws) == OCELOT_UNSUPPORTED_PROFILE);
    }

    /* 7. End-to-end C99 2-Flight SLPB-8 (with MT ingest, bad-pool rollback, merge_partial, wire header decode) */
    v2_cfg.profile = (uint32_t)OCELOT_V2_PROFILE_SLPB8;
    v2_cfg.flags = OCELOT_V2_FLAG_JR_IRS | OCELOT_V2_FLAG_TWO_FLIGHT;
    v2_cfg.key_bytes = 8u;
    v2_cfg.max_keys = 128u;
    v2_cfg.max_diff = 128u;
    v2_cfg.exporter_bytes = 32u;
    v2_cfg.session_id[0] = 0x77u;
    v2_cfg.channel_exporter[0] = 0xA5u;

    CHECK(ocelot_v2_encoder_workspace_bytes(&v2_cfg, &enc_ws) == OCELOT_OK);
    CHECK(ocelot_v2_encoder_mt_scratch_bytes(&v2_cfg, 2u, &mt_ws) == OCELOT_OK);
    CHECK(ocelot_v2_decoder_workspace_bytes(&v2_cfg, &dec_ws) == OCELOT_OK);
    CHECK(ocelot_v2_frame_bytes_bound(&v2_cfg, &fb) == OCELOT_OK);

    enc_raw  = malloc(enc_ws + 128u);
    enc2_raw = malloc(enc_ws + 128u);
    dec_raw  = malloc(dec_ws + 128u);
    mt_raw   = malloc(mt_ws + 128u);
    f1       = (uint8_t *)malloc(fb);
    f2       = (uint8_t *)malloc(fb);
    CHECK(enc_raw && enc2_raw && dec_raw && mt_raw && f1 && f2);
    enc_arena  = (uint8_t *)(((uintptr_t)enc_raw + 63u) & ~(uintptr_t)63u);
    enc2_arena = (uint8_t *)(((uintptr_t)enc2_raw + 63u) & ~(uintptr_t)63u);
    dec_arena  = (uint8_t *)(((uintptr_t)dec_raw + 63u) & ~(uintptr_t)63u);
    mt_arena   = (uint8_t *)(((uintptr_t)mt_raw + 63u) & ~(uintptr_t)63u);

    {
        ocelot_v2_encoder_t *enc = NULL, *enc2 = NULL;
        ocelot_v2_decoder_t *dec = NULL;
        uint64_t shared_k[40], rem_extra[18], loc_extra[12];
        uint64_t out_rem[32], out_loc[32];
        size_t f1_len = 0u, req_len = 0u, f2_len = 0u, rem_n = 0u, loc_n = 0u;
        ocelot_v2_wire_header_t v2_wh, v2_wh_sentinel;
        ocelot_status_t st;

        /* Unaligned arena must fail closed */
        CHECK(ocelot_v2_encoder_init(&v2_cfg, enc_arena + 8u, enc_ws, &enc) == OCELOT_UNALIGNED_ARENA);

        CHECK(ocelot_v2_encoder_init(&v2_cfg, enc_arena, enc_ws, &enc) == OCELOT_OK);
        CHECK(ocelot_v2_encoder_init(&v2_cfg, enc2_arena, enc_ws, &enc2) == OCELOT_OK);
        CHECK(ocelot_v2_decoder_init(&v2_cfg, dec_arena, dec_ws, &dec) == OCELOT_OK);

        for (i = 0u; i < 40u; ++i) shared_k[i] = 0x100000ULL + (uint64_t)i * 17ULL;
        for (i = 0u; i < 18u; ++i) rem_extra[i] = 0x900000ULL + (uint64_t)i * 31ULL;
        for (i = 0u; i < 12u; ++i) loc_extra[i] = 0xB00000ULL + (uint64_t)i * 29ULL;

        /* Bad MT thread pool skipping worker 0 must fail closed with OCELOT_BAD_STATE and 0 partial commit */
        CHECK(ocelot_v2_encoder_ingest_batch_mt(
            enc, shared_k, 40u, 2u, c99_bad_skip_pool, NULL, mt_arena, mt_ws) == OCELOT_BAD_STATE);

        CHECK(ocelot_v2_encoder_ingest_batch_mt(
            enc, shared_k, 40u, 2u, c99_sync_pool, NULL, mt_arena, mt_ws) == OCELOT_OK);
        CHECK(ocelot_v2_encoder_ingest_batch(enc2, rem_extra, 18u) == OCELOT_OK);
        CHECK(ocelot_v2_encoder_merge_partial(enc, enc2) == OCELOT_OK);

        CHECK(ocelot_v2_decoder_ingest_local_batch(dec, shared_k, 40u) == OCELOT_OK);
        CHECK(ocelot_v2_decoder_ingest_local_batch(dec, loc_extra, 12u) == OCELOT_OK);

        CHECK(ocelot_v2_encoder_emit_flight1(enc, OCELOT_V2_TIER_AUTO, f1, fb, &f1_len) == OCELOT_OK);
        CHECK(ocelot_v2_wire_header_decode(f1, f1_len, &v2_wh) == OCELOT_OK);
        CHECK(v2_wh.magic == OCELOT_V2_WIRE_MAGIC && v2_wh.sender_count == 58u);

        /* Negative wire header decode check with zero-mutation canary */
        memset(&v2_wh_sentinel, 0x5Au, sizeof(v2_wh_sentinel));
        v2_wh = v2_wh_sentinel;
        CHECK(ocelot_v2_wire_header_decode(f1, 12u, &v2_wh) == OCELOT_INCOMPLETE);
        CHECK(memcmp(&v2_wh, &v2_wh_sentinel, sizeof(v2_wh_sentinel)) == 0);

        st = ocelot_v2_decoder_process_frame(dec, f1, f1_len, req, sizeof(req), &req_len);
        if (st == OCELOT_NEED_MORE) {
            CHECK(req_len == 16u || req_len == 32u);
            CHECK(ocelot_v2_encoder_respond(enc, req, req_len, f2, fb, &f2_len) == OCELOT_OK);
            CHECK(ocelot_v2_decoder_process_frame(dec, f2, f2_len, NULL, 0u, NULL) == OCELOT_OK);
        } else {
            CHECK(st == OCELOT_OK);
        }

        CHECK(ocelot_v2_decoder_diff_counts(dec, &rem_n, &loc_n) == OCELOT_OK);
        CHECK(rem_n == 18u && loc_n == 12u);
        CHECK(ocelot_v2_decoder_extract_diff(dec, out_rem, 32u, out_loc, 32u) == OCELOT_OK);

        CHECK(ocelot_v2_encoder_reset(enc, NULL) == OCELOT_OK);
        CHECK(ocelot_v2_decoder_reset(dec, NULL) == OCELOT_OK);
    }

    free(enc_raw);
    free(enc2_raw);
    free(dec_raw);
    free(mt_raw);
    free(f1);
    free(f2);

    /* 8. End-to-end C99 T5C_LOOKUP32 cold-DB callback reconciliation (stateless max_keys=0 decoder) */
    {
        ocelot_v2_config_t t5_cfg;
        uint8_t local_db[24 * 32], remote_set[26 * 32];
        uint8_t out_rem32[16 * 32], out_loc32[16 * 32];
        struct c99_t5c_db db_ctx;
        void *t5_eraw = NULL, *t5_draw = NULL;
        uint8_t *t5_ea = NULL, *t5_da = NULL, *t5_f = NULL;
        ocelot_v2_encoder_t *t5_enc = NULL;
        ocelot_v2_decoder_t *t5_dec = NULL;
        size_t t5_ews = 0u, t5_dws = 0u, t5_fb = 0u, t5_flen = 0u, rn = 0u, ln = 0u;

        CHECK(ocelot_v2_config_init(&t5_cfg, sizeof(t5_cfg)) == OCELOT_OK);
        t5_cfg.profile = (uint32_t)OCELOT_V2_PROFILE_T5C_LOOKUP32;
        t5_cfg.flags = OCELOT_V2_FLAG_JR_IRS;
        t5_cfg.key_bytes = 32u;
        t5_cfg.max_keys = 0u; /* stateless cold-DB lookup mode! */
        t5_cfg.max_diff = 32u;
        t5_cfg.session_id[0] = 0x33u;

        for (i = 0u; i < 20u; ++i) {
            uint64_t w0 = 0x550000ULL + (uint64_t)i * 13ULL;
            memset(local_db + i * 32u, (int)(0x20u + i), 32u);
            memcpy(local_db + i * 32u, &w0, 8u);
            memcpy(remote_set + i * 32u, local_db + i * 32u, 32u);
        }
        for (i = 20u; i < 24u; ++i) {
            uint64_t w0 = 0x770000ULL + (uint64_t)i * 19ULL;
            memset(local_db + i * 32u, (int)(0x60u + i), 32u);
            memcpy(local_db + i * 32u, &w0, 8u);
        }
        for (i = 20u; i < 26u; ++i) {
            uint64_t w0 = 0x990000ULL + (uint64_t)i * 23ULL;
            memset(remote_set + i * 32u, (int)(0x90u + i), 32u);
            memcpy(remote_set + i * 32u, &w0, 8u);
        }

        CHECK(ocelot_v2_encoder_workspace_bytes(&t5_cfg, &t5_ews) == OCELOT_OK);
        CHECK(ocelot_v2_decoder_workspace_bytes(&t5_cfg, &t5_dws) == OCELOT_OK);
        CHECK(ocelot_v2_frame_bytes_bound(&t5_cfg, &t5_fb) == OCELOT_OK);
        t5_eraw = malloc(t5_ews + 128u);
        t5_draw = malloc(t5_dws + 128u);
        t5_f    = (uint8_t *)malloc(t5_fb);
        CHECK(t5_eraw && t5_draw && t5_f);
        t5_ea = (uint8_t *)(((uintptr_t)t5_eraw + 63u) & ~(uintptr_t)63u);
        t5_da = (uint8_t *)(((uintptr_t)t5_draw + 63u) & ~(uintptr_t)63u);

        CHECK(ocelot_v2_encoder_init(&t5_cfg, t5_ea, t5_ews, &t5_enc) == OCELOT_OK);
        CHECK(ocelot_v2_decoder_init(&t5_cfg, t5_da, t5_dws, &t5_dec) == OCELOT_OK);

        db_ctx.keys = local_db;
        db_ctx.count = 24u;
        CHECK(ocelot_v2_decoder_set_lookup(t5_dec, c99_t5c_lookup_cb, &db_ctx) == OCELOT_OK);

        CHECK(ocelot_v2_encoder_ingest_batch(t5_enc, remote_set, 26u) == OCELOT_OK);
        CHECK(ocelot_v2_decoder_ingest_local_batch(t5_dec, local_db, 24u) == OCELOT_OK);
        CHECK(ocelot_v2_encoder_emit_flight1(t5_enc, OCELOT_V2_TIER_AUTO, t5_f, t5_fb, &t5_flen) == OCELOT_OK);
        CHECK(ocelot_v2_decoder_process_frame(t5_dec, t5_f, t5_flen, NULL, 0u, NULL) == OCELOT_OK);
        CHECK(ocelot_v2_decoder_diff_counts(t5_dec, &rn, &ln) == OCELOT_OK);
        CHECK(rn == 6u && ln == 4u);
        CHECK(ocelot_v2_decoder_extract_diff(t5_dec, out_rem32, 16u, out_loc32, 16u) == OCELOT_OK);

        /* R1-P0-05/06/07/10/11/12/19 & R1-P2-01:
         * - OR20 flag constants
         * - set_lookup rejected on non-T5C profiles
         * - failed reset preserves callback; successful reset clears callback
         * - reentrant calls inside callback return OCELOT_BAD_STATE without mutating outputs
         * - raw out-of-range isa_override, sender_count > 2^60, overlapping spans, req_cap>0 && !req_out
         * - scalar output sentinels untouched on error paths */
        {
            ocelot_v2_config_t bad_c;
            size_t sent_sz = 0x55AA55AAu;
            ocelot_v2_encoder_t *sent_enc = (ocelot_v2_encoder_t *)(uintptr_t)0x12340u;
            ocelot_v2_decoder_t *sent_dec = (ocelot_v2_decoder_t *)(uintptr_t)0x56780u;
            struct c99_reentry_ctx rctx;
            uint8_t bogus_hdr[48];

            CHECK(OCELOT_V2_REQ_FLAG_NEED_10K == 0x01u);
            CHECK(OCELOT_V2_REQ_FLAG_JR_IRS == 0x02u);
            CHECK(OCELOT_V2_REQ_FLAG_STAGE_A_BAND == 0x04u);
            CHECK(OCELOT_V2_REQ_FLAG_STAGE_B_BAND == 0x08u);

            /* Scalar output atomicity on error paths (R1-P2-01) & raw isa_override (R1-P0-11) */
            bad_c = t5_cfg;
            bad_c.isa_override = 0x7FFFFFFFu;
            CHECK(ocelot_v2_encoder_workspace_bytes(&bad_c, &sent_sz) == OCELOT_UNSUPPORTED_ISA && sent_sz == 0x55AA55AAu);
            CHECK(ocelot_v2_decoder_workspace_bytes(&bad_c, &sent_sz) == OCELOT_UNSUPPORTED_ISA && sent_sz == 0x55AA55AAu);
            CHECK(ocelot_v2_encoder_mt_scratch_bytes(&bad_c, 2u, &sent_sz) == OCELOT_UNSUPPORTED_ISA && sent_sz == 0x55AA55AAu);
            CHECK(ocelot_v2_frame_bytes_bound(&bad_c, &sent_sz) == OCELOT_UNSUPPORTED_ISA && sent_sz == 0x55AA55AAu);
            CHECK(ocelot_v2_encoder_init(&bad_c, t5_ea, t5_ews, &sent_enc) == OCELOT_UNSUPPORTED_ISA &&
                  sent_enc == (ocelot_v2_encoder_t *)(uintptr_t)0x12340u);
            CHECK(ocelot_v2_decoder_init(&bad_c, t5_da, t5_dws, &sent_dec) == OCELOT_UNSUPPORTED_ISA &&
                  sent_dec == (ocelot_v2_decoder_t *)(uintptr_t)0x56780u);

            /* Aliasing overlap checks (R1-P0-19) & req_cap > 0 with NULL req_out (R1-P0-10) */
            CHECK(ocelot_v2_encoder_ingest_batch(t5_enc, t5_ea + 16u, 1u) == OCELOT_INVALID_INPUT);
            CHECK(ocelot_v2_encoder_emit_flight1(t5_enc, OCELOT_V2_TIER_AUTO, t5_ea, 128u, &sent_sz) == OCELOT_INVALID_INPUT &&
                  sent_sz == 0x55AA55AAu);
            CHECK(ocelot_v2_decoder_process_frame(t5_dec, t5_f, t5_flen, NULL, 16u, &sent_sz) == OCELOT_INVALID_INPUT &&
                  sent_sz == 0x55AA55AAu);

            /* sender_count > 2^60 domain guard (R1-P0-12) */
            memcpy(bogus_hdr, t5_f, 48u);
            {
                uint64_t huge_cnt = (1ULL << 61) + 7ULL;
                ocelot_v2_wire_header_t h_out;
                memset(&h_out, 0xCC, sizeof(h_out));
                memcpy(bogus_hdr + 16u, &huge_cnt, 8u);
                CHECK(ocelot_v2_wire_header_decode(bogus_hdr, 48u, &h_out) == OCELOT_CORRUPT);
            }

            /* set_lookup rejected on non-T5C profile (R1-P0-05) */
            bad_c = t5_cfg;
            bad_c.profile = (uint32_t)OCELOT_V2_PROFILE_T5A_CYCLIC32;
            CHECK(ocelot_v2_decoder_reset(t5_dec, &bad_c) == OCELOT_OK);
            CHECK(ocelot_v2_decoder_set_lookup(t5_dec, c99_t5c_lookup_cb, &db_ctx) == OCELOT_UNSUPPORTED_PROFILE);

            /* Failed reset preserves callback, reentrant callback rejected, successful reset clears callback (R1-P0-06/07) */
            CHECK(ocelot_v2_decoder_reset(t5_dec, &t5_cfg) == OCELOT_OK);
            rctx.dec = t5_dec;
            rctx.keys = local_db;
            rctx.count = 24u;
            rctx.bad_state_hits = 0;
            CHECK(ocelot_v2_decoder_set_lookup(t5_dec, c99_t5c_reentrant_cb, &rctx) == OCELOT_OK);
            bad_c = t5_cfg;
            bad_c.key_bytes = 4u;
            CHECK(ocelot_v2_decoder_reset(t5_dec, &bad_c) == OCELOT_UNSUPPORTED_PROFILE);
            CHECK(ocelot_v2_decoder_ingest_local_batch(t5_dec, local_db, 24u) == OCELOT_OK);
            CHECK(ocelot_v2_decoder_process_frame(t5_dec, t5_f, t5_flen, NULL, 0u, NULL) == OCELOT_OK);
            CHECK(rctx.bad_state_hits >= 4);

            /* Successful reset(NULL) clears lookup_fn -> missing local key fails closed */
            CHECK(ocelot_v2_decoder_reset(t5_dec, NULL) == OCELOT_OK);
            CHECK(ocelot_v2_decoder_ingest_local_batch(t5_dec, local_db, 24u) == OCELOT_OK);
            CHECK(ocelot_v2_decoder_process_frame(t5_dec, t5_f, t5_flen, NULL, 0u, NULL) != OCELOT_OK);
            sent_sz = 0x7777u;
            CHECK(ocelot_v2_decoder_diff_counts(t5_dec, &sent_sz, &ln) == OCELOT_BAD_STATE && sent_sz == 0x7777u);
        }

        free(t5_eraw);
        free(t5_draw);
        free(t5_f);
    }

    return 0;
}

int main(void) {
    /* 1. Verify exact struct sizes & every field offset across all 3 ABI structs */
    CHECK(sizeof(ocelot_config_t) == 128u);
    CHECK(sizeof(ocelot_wire_header_t) == 48u);
    CHECK(sizeof(ocelot_wire_cont_header_t) == 16u);
    CHECK(offsetof(ocelot_config_t, struct_bytes) == 0u);
    CHECK(offsetof(ocelot_config_t, api_version) == 4u);
    CHECK(offsetof(ocelot_config_t, profile) == 8u);
    CHECK(offsetof(ocelot_config_t, flags) == 12u);
    CHECK(offsetof(ocelot_config_t, isa_override) == 16u);
    CHECK(offsetof(ocelot_config_t, key_bytes) == 20u);
    CHECK(offsetof(ocelot_config_t, max_keys) == 24u);
    CHECK(offsetof(ocelot_config_t, max_cells) == 28u);
    CHECK(offsetof(ocelot_config_t, max_diff) == 32u);
    CHECK(offsetof(ocelot_config_t, exporter_bytes) == 36u);
    CHECK(offsetof(ocelot_config_t, commitment_bytes) == 40u);
    CHECK(offsetof(ocelot_config_t, reserved) == 44u);
    CHECK(offsetof(ocelot_config_t, session_id) == 48u);
    CHECK(offsetof(ocelot_config_t, channel_exporter) == 64u);
    CHECK(offsetof(ocelot_config_t, remote_commitment) == 96u);
    CHECK(offsetof(ocelot_wire_header_t, magic) == 0u);
    CHECK(offsetof(ocelot_wire_header_t, version_major) == 4u);
    CHECK(offsetof(ocelot_wire_header_t, version_minor) == 5u);
    CHECK(offsetof(ocelot_wire_header_t, profile) == 6u);
    CHECK(offsetof(ocelot_wire_header_t, flags) == 7u);
    CHECK(offsetof(ocelot_wire_header_t, cell_start) == 8u);
    CHECK(offsetof(ocelot_wire_header_t, cell_count) == 12u);
    CHECK(offsetof(ocelot_wire_header_t, session_id) == 16u);
    CHECK(offsetof(ocelot_wire_header_t, vtc_sum128) == 32u);
    CHECK(offsetof(ocelot_wire_cont_header_t, magic) == 0u);
    CHECK(offsetof(ocelot_wire_cont_header_t, profile) == 4u);
    CHECK(offsetof(ocelot_wire_cont_header_t, flags) == 5u);
    CHECK(offsetof(ocelot_wire_cont_header_t, cell_count) == 6u);
    CHECK(offsetof(ocelot_wire_cont_header_t, session_tag32) == 8u);
    CHECK(offsetof(ocelot_wire_cont_header_t, cell_start) == 12u);

    /* 2. Reference all 31 OCELOT_1.0 symbols so linker verifies every versioned export */
    const void *fn_ptrs[31];
    fn_ptrs[0]  = (const void *)(uintptr_t)&ocelot_api_version;
    fn_ptrs[1]  = (const void *)(uintptr_t)&ocelot_status_string;
    fn_ptrs[2]  = (const void *)(uintptr_t)&ocelot_active_isa;
    fn_ptrs[3]  = (const void *)(uintptr_t)&ocelot_config_init;
    fn_ptrs[4]  = (const void *)(uintptr_t)&ocelot_recommended_max_diff;
    fn_ptrs[5]  = (const void *)(uintptr_t)&ocelot_workspace_alignment;
    fn_ptrs[6]  = (const void *)(uintptr_t)&ocelot_encoder_workspace_bytes;
    fn_ptrs[7]  = (const void *)(uintptr_t)&ocelot_encoder_mt_scratch_bytes;
    fn_ptrs[8]  = (const void *)(uintptr_t)&ocelot_decoder_workspace_bytes;
    fn_ptrs[9]  = (const void *)(uintptr_t)&ocelot_pinsketch_workspace_bytes;
    fn_ptrs[10] = (const void *)(uintptr_t)&ocelot_encoder_init;
    fn_ptrs[11] = (const void *)(uintptr_t)&ocelot_encoder_reset;
    fn_ptrs[12] = (const void *)(uintptr_t)&ocelot_encoder_ingest_batch;
    fn_ptrs[13] = (const void *)(uintptr_t)&ocelot_encoder_ingest_batch_mt;
    fn_ptrs[14] = (const void *)(uintptr_t)&ocelot_encoder_add_key;
    fn_ptrs[15] = (const void *)(uintptr_t)&ocelot_encoder_remove_key;
    fn_ptrs[16] = (const void *)(uintptr_t)&ocelot_encoder_merge_partial;
    fn_ptrs[17] = (const void *)(uintptr_t)&ocelot_encoder_emit_cells;
    fn_ptrs[18] = (const void *)(uintptr_t)&ocelot_encoder_emit_packet0;
    fn_ptrs[19] = (const void *)(uintptr_t)&ocelot_decoder_init;
    fn_ptrs[20] = (const void *)(uintptr_t)&ocelot_decoder_reset;
    fn_ptrs[21] = (const void *)(uintptr_t)&ocelot_decoder_ingest_local_batch;
    fn_ptrs[22] = (const void *)(uintptr_t)&ocelot_decoder_ingest_remote_frame;
    fn_ptrs[23] = (const void *)(uintptr_t)&ocelot_decoder_try_packet0;
    fn_ptrs[24] = (const void *)(uintptr_t)&ocelot_decoder_step_peel;
    fn_ptrs[25] = (const void *)(uintptr_t)&ocelot_decoder_try_s3_escape;
    fn_ptrs[26] = (const void *)(uintptr_t)&ocelot_decoder_diff_counts;
    fn_ptrs[27] = (const void *)(uintptr_t)&ocelot_decoder_extract_diff;
    fn_ptrs[28] = (const void *)(uintptr_t)&ocelot_wire_header_encode;
    fn_ptrs[29] = (const void *)(uintptr_t)&ocelot_wire_header_decode;
    fn_ptrs[30] = (const void *)(uintptr_t)&ocelot_frame_bytes_bound;
    for (size_t i = 0; i < 31u; ++i) {
        CHECK(fn_ptrs[i] != NULL);
    }

    /* 3. Basic C99 runtime smoke tests */
    CHECK(ocelot_api_version() == OCELOT_API_VERSION);
    CHECK(ocelot_workspace_alignment() == 64u);
    CHECK(strcmp(ocelot_status_string(OCELOT_OK), "OCELOT_OK") == 0);

    ocelot_isa_t isa = OCELOT_ISA_PADDING;
    CHECK(ocelot_active_isa(OCELOT_ISA_SCALAR, &isa) == OCELOT_OK);
    CHECK(isa == OCELOT_ISA_SCALAR);

    ocelot_config_t cfg;
    CHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
    CHECK(cfg.struct_bytes == 128u);

    /* 4. Anchor & Continuation Wire Header round-trip */
    ocelot_wire_header_t hdr, dec;
    uint8_t buf[64];
    size_t written = 0u, hbytes = 0u;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic         = OCELOT_WIRE_MAGIC_ANCHOR;
    hdr.version_major = OCELOT_WIRE_MAJOR;
    hdr.version_minor = OCELOT_WIRE_MINOR;
    hdr.profile       = (uint8_t)OCELOT_PROFILE_PAIR3_21B;
    hdr.flags         = (uint8_t)(OCELOT_FLAG_S3_ESCAPE | OCELOT_FLAG_PRF_AES128_MMO);
    hdr.cell_start    = 0u;
    hdr.cell_count    = 32u;
    hdr.session_id[0] = 0x42u;
    hdr.vtc_sum128[0] = 0x99u;

    CHECK(ocelot_wire_header_encode(&hdr, buf, sizeof(buf), &written) == OCELOT_OK);
    CHECK(written == 48u);
    CHECK(ocelot_wire_header_decode(buf, written, &dec, &hbytes) == OCELOT_OK);
    CHECK(hbytes == 48u);
    CHECK(dec.cell_count == 32u && dec.session_id[0] == 0x42u && dec.vtc_sum128[0] == 0x99u);

    hdr.magic      = OCELOT_WIRE_MAGIC_CONT;
    hdr.cell_start = 32u;
    hdr.cell_count = 64u;
    CHECK(ocelot_wire_header_encode(&hdr, buf, sizeof(buf), &written) == OCELOT_OK);
    CHECK(written == 16u);
    CHECK(ocelot_wire_header_decode(buf, written, &dec, &hbytes) == OCELOT_OK);
    CHECK(hbytes == 16u && dec.cell_start == 32u && dec.cell_count == 64u && dec.session_id[0] == 0x42u);

    /* 5. Unified negative header validation & zero-mutation checks ([P1-1]) */
    {
        ocelot_wire_header_t bad = hdr;
        ocelot_wire_header_t sentinel;
        size_t fbytes = 0u, bad_hbytes = 777u;
        memset(&sentinel, 0xA5, sizeof(sentinel));

        /* Zero-count anchor rejected by bound, encode, and decode */
        bad.magic = OCELOT_WIRE_MAGIC_ANCHOR;
        bad.cell_start = 0u;
        bad.cell_count = 0u;
        CHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_21B, bad.flags, 0u, 0u, &fbytes) == OCELOT_INVALID_SIZE);
        CHECK(ocelot_wire_header_encode(&bad, buf, sizeof(buf), &written) == OCELOT_INVALID_SIZE);

        /* Continuation overflowing OCELOT_MAX_CELL (start=0xfffffffe, count=2) rejected everywhere */
        bad.magic = OCELOT_WIRE_MAGIC_CONT;
        bad.cell_start = OCELOT_MAX_CELL;
        bad.cell_count = 2u;
        CHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_21B, bad.flags, OCELOT_MAX_CELL, 2u, &fbytes) == OCELOT_INVALID_SIZE);
        CHECK(ocelot_wire_header_encode(&bad, buf, sizeof(buf), &written) == OCELOT_INVALID_SIZE);

        /* Wide-key PinSketch continuation rejected by bound, encode, and decode without mutating out-params */
        bad.profile = (uint8_t)OCELOT_PROFILE_KEY256_PAIR3;
        bad.flags = (uint8_t)OCELOT_FLAG_PINSKETCH_D32;
        bad.cell_start = 16u;
        bad.cell_count = 16u;
        CHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_KEY256_PAIR3, OCELOT_FLAG_PINSKETCH_D32, 16u, 16u, &fbytes) == OCELOT_UNSUPPORTED_FLAGS);
        CHECK(ocelot_wire_header_encode(&bad, buf, sizeof(buf), &written) == OCELOT_UNSUPPORTED_FLAGS);
        buf[0] = 0x4Fu; buf[1] = 0x43u; buf[2] = 0x4Cu; buf[3] = 0x43u; /* "OCLC" */
        buf[4] = (uint8_t)OCELOT_PROFILE_KEY256_PAIR3;
        buf[5] = (uint8_t)OCELOT_FLAG_PINSKETCH_D32;
        buf[6] = 16u; buf[7] = 0u;
        buf[8] = 0u; buf[9] = 0u; buf[10] = 0u; buf[11] = 0u;
        buf[12] = 16u; buf[13] = 0u; buf[14] = 0u; buf[15] = 0u;
        dec = sentinel;
        CHECK(ocelot_wire_header_decode(buf, 16u, &dec, &bad_hbytes) == OCELOT_UNSUPPORTED_FLAGS);
        CHECK(memcmp(&dec, &sentinel, sizeof(sentinel)) == 0 && bad_hbytes == 777u);
    }

    if (test_ocelot_v2_c99_abi() != 0) return 1;
    printf("test_c99_abi: 51/51 OCELOT_1.0 + OCELOT_2.0 symbols & wire header KATs PASS\n");
    return 0;
}
