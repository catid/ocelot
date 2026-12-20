/*
 * Strict C99 Public ABI & 61-Symbol OCELOT_1.0 Link Verification Test (`-std=c99 -Wall -Wextra -Wpedantic -Werror`)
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

/* Externally visible volatile ABI symbol table preventing -O3 DCE of all 61 OCELOT_1.0 exports */
const void *volatile g_ocelot_c99_abi_61[61] = {
    /* 31 original stream & common exports (matching fn_ptrs[0..30] order in main) */
    (const void *)(uintptr_t)&ocelot_api_version,
    (const void *)(uintptr_t)&ocelot_status_string,
    (const void *)(uintptr_t)&ocelot_active_isa,
    (const void *)(uintptr_t)&ocelot_stream_config_init,
    (const void *)(uintptr_t)&ocelot_stream_recommended_max_diff,
    (const void *)(uintptr_t)&ocelot_workspace_alignment,
    (const void *)(uintptr_t)&ocelot_stream_encoder_workspace_bytes,
    (const void *)(uintptr_t)&ocelot_stream_encoder_mt_scratch_bytes,
    (const void *)(uintptr_t)&ocelot_stream_decoder_workspace_bytes,
    (const void *)(uintptr_t)&ocelot_stream_pinsketch_workspace_bytes,
    (const void *)(uintptr_t)&ocelot_stream_encoder_init,
    (const void *)(uintptr_t)&ocelot_stream_encoder_reset,
    (const void *)(uintptr_t)&ocelot_stream_encoder_ingest_batch,
    (const void *)(uintptr_t)&ocelot_stream_encoder_ingest_batch_mt,
    (const void *)(uintptr_t)&ocelot_stream_encoder_add_key,
    (const void *)(uintptr_t)&ocelot_stream_encoder_remove_key,
    (const void *)(uintptr_t)&ocelot_stream_encoder_merge_partial,
    (const void *)(uintptr_t)&ocelot_stream_encoder_emit_cells,
    (const void *)(uintptr_t)&ocelot_stream_encoder_emit_packet0,
    (const void *)(uintptr_t)&ocelot_stream_decoder_init,
    (const void *)(uintptr_t)&ocelot_stream_decoder_reset,
    (const void *)(uintptr_t)&ocelot_stream_decoder_ingest_local_batch,
    (const void *)(uintptr_t)&ocelot_stream_decoder_ingest_remote_frame,
    (const void *)(uintptr_t)&ocelot_stream_decoder_try_packet0,
    (const void *)(uintptr_t)&ocelot_stream_decoder_step_peel,
    (const void *)(uintptr_t)&ocelot_stream_decoder_try_s3_escape,
    (const void *)(uintptr_t)&ocelot_stream_decoder_diff_counts,
    (const void *)(uintptr_t)&ocelot_stream_decoder_extract_diff,
    (const void *)(uintptr_t)&ocelot_stream_wire_header_encode,
    (const void *)(uintptr_t)&ocelot_stream_wire_header_decode,
    (const void *)(uintptr_t)&ocelot_stream_frame_bytes_bound,
    (const void *)(uintptr_t)&ocelot_stream_burst_interleave32_frame,
    (const void *)(uintptr_t)&ocelot_stream_schedule_tx_frame,
    (const void *)(uintptr_t)&ocelot_stream_decoder_has_anchor,
    (const void *)(uintptr_t)&ocelot_stream_decoder_contiguous_prefix_cells,
    (const void *)(uintptr_t)&ocelot_stream_decoder_mt_scratch_bytes,
    (const void *)(uintptr_t)&ocelot_stream_decoder_ingest_local_batch_mt,
    (const void *)(uintptr_t)&ocelot_stream_decoder_set_peel_gate,
    (const void *)(uintptr_t)&ocelot_stream_decoder_step_peel_gated,
    /* 22 sync exports */
    (const void *)(uintptr_t)&ocelot_sync_config_init,
    (const void *)(uintptr_t)&ocelot_sync_encoder_workspace_bytes,
    (const void *)(uintptr_t)&ocelot_sync_encoder_mt_scratch_bytes,
    (const void *)(uintptr_t)&ocelot_sync_decoder_workspace_bytes,
    (const void *)(uintptr_t)&ocelot_sync_decoder_mt_scratch_bytes,
    (const void *)(uintptr_t)&ocelot_sync_frame_bytes_bound,
    (const void *)(uintptr_t)&ocelot_sync_encoder_init,
    (const void *)(uintptr_t)&ocelot_sync_encoder_reset,
    (const void *)(uintptr_t)&ocelot_sync_encoder_ingest_batch,
    (const void *)(uintptr_t)&ocelot_sync_encoder_ingest_batch_mt,
    (const void *)(uintptr_t)&ocelot_sync_encoder_merge_partial,
    (const void *)(uintptr_t)&ocelot_sync_encoder_emit_frame,
    (const void *)(uintptr_t)&ocelot_sync_decoder_init,
    (const void *)(uintptr_t)&ocelot_sync_decoder_reset,
    (const void *)(uintptr_t)&ocelot_sync_decoder_ingest_local_batch,
    (const void *)(uintptr_t)&ocelot_sync_decoder_ingest_local_batch_mt,
    (const void *)(uintptr_t)&ocelot_sync_decoder_ingest_frame,
    (const void *)(uintptr_t)&ocelot_sync_decoder_decode,
    (const void *)(uintptr_t)&ocelot_sync_decoder_decode_mt,
    (const void *)(uintptr_t)&ocelot_sync_decoder_diff_counts,
    (const void *)(uintptr_t)&ocelot_sync_decoder_extract_diff,
    (const void *)(uintptr_t)&ocelot_sync_wire_header_decode
};

static void c99_sync_pool(
    void *pool_ctx,
    uint32_t num_threads,
    ocelot_task_fn_t task_fn,
    void *task_ctx)
{
    uint32_t t;
    (void)pool_ctx;
    for (t = 0u; t < num_threads; ++t) {
        task_fn(task_ctx, t, num_threads);
    }
}

static uint8_t *c99_align64(void *raw) {
    return (uint8_t *)(((uintptr_t)raw + 63u) & ~(uintptr_t)63u);
}

static int c99_cmp_bytes32(const void *a, const void *b) {
    return memcmp(a, b, 32u);
}

static int test_ocelot_sync_and_stream_ext_c99_abi(void) {
    /* 1. Exact struct sizes & field offsets for ocelot_sync_config_t (128 B) and ocelot_sync_wire_header_t (16 B) */
    CHECK(sizeof(ocelot_sync_config_t) == 128u);
    CHECK(sizeof(ocelot_sync_wire_header_t) == 16u);
    CHECK(offsetof(ocelot_sync_config_t, struct_bytes) == 0u);
    CHECK(offsetof(ocelot_sync_config_t, api_version) == 4u);
    CHECK(offsetof(ocelot_sync_config_t, profile) == 8u);
    CHECK(offsetof(ocelot_sync_config_t, flags) == 12u);
    CHECK(offsetof(ocelot_sync_config_t, isa_override) == 16u);
    CHECK(offsetof(ocelot_sync_config_t, key_bytes) == 20u);
    CHECK(offsetof(ocelot_sync_config_t, max_keys) == 24u);
    CHECK(offsetof(ocelot_sync_config_t, max_diff) == 28u);
    CHECK(offsetof(ocelot_sync_config_t, exporter_bytes) == 32u);
    CHECK(offsetof(ocelot_sync_config_t, mtu_bytes) == 36u);
    CHECK(offsetof(ocelot_sync_config_t, session_id) == 40u);
    CHECK(offsetof(ocelot_sync_config_t, channel_exporter) == 56u);
    CHECK(offsetof(ocelot_sync_config_t, reserved) == 88u);

    CHECK(offsetof(ocelot_sync_wire_header_t, magic) == 0u);
    CHECK(offsetof(ocelot_sync_wire_header_t, version_major) == 4u);
    CHECK(offsetof(ocelot_sync_wire_header_t, version_minor) == 5u);
    CHECK(offsetof(ocelot_sync_wire_header_t, key_bytes) == 6u);
    CHECK(offsetof(ocelot_sync_wire_header_t, flags) == 7u);
    CHECK(offsetof(ocelot_sync_wire_header_t, session_tag32) == 8u);
    CHECK(offsetof(ocelot_sync_wire_header_t, frame_seq) == 12u);
    CHECK(offsetof(ocelot_sync_wire_header_t, bit_len) == 14u);

    /* 2. Preserved C99 verification of the 8 additive streaming / MT-receiver / gated-peel functions */
    CHECK(ocelot_stream_burst_interleave32_frame(0u) == 0u);
    CHECK(ocelot_stream_burst_interleave32_frame(2u) == 9u);
    CHECK(ocelot_stream_schedule_tx_frame(4u, 4u, 1u) == 0u);
    {
        ocelot_stream_config_t s_cfg;
        size_t s_ews = 0u, s_dws = 0u, s_mtws = 0u, s_fb = 0u, s_flen = 0u, s_rn = 0u, s_ln = 0u;
        void *s_eraw = NULL, *s_draw = NULL, *s_mraw = NULL;
        uint8_t *s_ea = NULL, *s_da = NULL, *s_ma = NULL;
        uint8_t s_frame[2048];
        ocelot_stream_encoder_t *s_enc = NULL;
        ocelot_stream_decoder_t *s_dec = NULL;
        uint64_t rkeys[4] = {101ULL, 102ULL, 103ULL, 104ULL};
        uint64_t lkeys[3] = {101ULL, 102ULL, 205ULL};
        uint64_t orem[4], oloc[4];
        CHECK(ocelot_stream_config_init(&s_cfg, sizeof(s_cfg)) == OCELOT_OK);
        s_cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        s_cfg.key_bytes = 8u;
        s_cfg.max_keys = 0u;
        s_cfg.max_cells = 32u;
        s_cfg.max_diff = 8u;
        CHECK(ocelot_stream_encoder_workspace_bytes(&s_cfg, &s_ews) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_workspace_bytes(&s_cfg, &s_dws) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_mt_scratch_bytes(&s_cfg, 2u, &s_mtws) == OCELOT_OK && s_mtws > 0u);
        CHECK(ocelot_stream_frame_bytes_bound(s_cfg.profile, s_cfg.flags, 0u, 32u, &s_fb) == OCELOT_OK && s_fb <= sizeof(s_frame));
        s_eraw = malloc(s_ews + 128u);
        s_draw = malloc(s_dws + 128u);
        s_mraw = malloc(s_mtws + 128u);
        CHECK(s_eraw && s_draw && s_mraw);
        s_ea = c99_align64(s_eraw);
        s_da = c99_align64(s_draw);
        s_ma = c99_align64(s_mraw);
        CHECK(ocelot_stream_encoder_init(&s_cfg, s_ea, s_ews, &s_enc) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_init(&s_cfg, s_da, s_dws, &s_dec) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_has_anchor(s_dec) == 0);
        CHECK(ocelot_stream_decoder_contiguous_prefix_cells(s_dec) == 0u);
        CHECK(ocelot_stream_decoder_set_peel_gate(s_dec, 115u) == OCELOT_OK);
        CHECK(ocelot_stream_encoder_ingest_batch(s_enc, rkeys, 4u) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_local_batch_mt(s_dec, lkeys, 3u, 2u, c99_sync_pool, NULL, s_ma, s_mtws) == OCELOT_OK);
        CHECK(ocelot_stream_encoder_emit_cells(s_enc, 0u, 32u, s_frame, sizeof(s_frame), &s_flen) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_remote_frame(s_dec, s_frame, s_flen) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_has_anchor(s_dec) == 1);
        CHECK(ocelot_stream_decoder_contiguous_prefix_cells(s_dec) == 32u);
        CHECK(ocelot_stream_decoder_step_peel_gated(s_dec, 0xFFFFFFFFu, 1u) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_diff_counts(s_dec, &s_rn, &s_ln) == OCELOT_OK && s_rn == 2u && s_ln == 1u);
        CHECK(ocelot_stream_decoder_extract_diff(s_dec, orem, 4u, oloc, 4u) == OCELOT_OK);
        free(s_eraw);
        free(s_draw);
        free(s_mraw);
    }

    /* 3. Config validation & negative checks on Wave 2 ocelot_sync_* */
    {
        ocelot_sync_config_t cfg;
        ocelot_sync_config_t bad;
        size_t ws = 0u, fb = 0u;
        CHECK(ocelot_sync_config_init(NULL, sizeof(cfg)) == OCELOT_INVALID_INPUT);
        CHECK(ocelot_sync_config_init(&cfg, 64u) == OCELOT_INVALID_SIZE);
        CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        CHECK(cfg.struct_bytes == 128u && cfg.api_version == OCELOT_API_VERSION);
        CHECK(cfg.profile == OCELOT_SYNC_PROFILE_GOLD);
        CHECK(cfg.mtu_bytes == OCELOT_SYNC_DEFAULT_MTU);

        bad = cfg; bad.reserved[0] = 1u;
        CHECK(ocelot_sync_encoder_workspace_bytes(&bad, &ws) == OCELOT_RESERVED_NONZERO);
        bad = cfg; bad.reserved[39] = 1u;
        CHECK(ocelot_sync_decoder_workspace_bytes(&bad, &ws) == OCELOT_RESERVED_NONZERO);
        bad = cfg; bad.flags = 0x8000u;
        CHECK(ocelot_sync_encoder_workspace_bytes(&bad, &ws) == OCELOT_UNSUPPORTED_FLAGS);
        bad = cfg; bad.profile = 0x99u;
        CHECK(ocelot_sync_encoder_workspace_bytes(&bad, &ws) == OCELOT_UNSUPPORTED_PROFILE);
        bad = cfg; bad.key_bytes = 12u;
        CHECK(ocelot_sync_encoder_workspace_bytes(&bad, &ws) == OCELOT_INVALID_SIZE);
        bad = cfg; bad.max_diff = OCELOT_SYNC_MAX_DIFF + 1u;
        CHECK(ocelot_sync_encoder_workspace_bytes(&bad, &ws) == OCELOT_INVALID_SIZE);
        bad = cfg; bad.max_keys = 0u; bad.flags = OCELOT_SYNC_FLAG_BORROW_SORTED;
        CHECK(ocelot_sync_decoder_workspace_bytes(&bad, &ws) != OCELOT_OK);

        bad = cfg; bad.mtu_bytes = 95u;
        CHECK(ocelot_sync_frame_bytes_bound(&bad, &fb) == OCELOT_INVALID_SIZE);
        bad = cfg; bad.mtu_bytes = 8193u;
        CHECK(ocelot_sync_frame_bytes_bound(&bad, &fb) == OCELOT_INVALID_SIZE);
        bad = cfg; bad.mtu_bytes = 1200u;
        CHECK(ocelot_sync_frame_bytes_bound(&bad, &fb) == OCELOT_OK && fb == 1200u);
    }

    /* 4. Live C99 round-trip exercising all 22 ocelot_sync_* exports (owned, borrowed, stateless, MT, merge_partial, G24, tamper canary) */
    {
        ocelot_sync_config_t cfg;
        size_t ews = 0u, dws = 0u, emtws = 0u, dmtws = 0u, fb = 0u;
        void *eraw1 = NULL, *eraw2 = NULL, *draw = NULL, *emraw = NULL, *dmraw = NULL;
        uint8_t *ea1 = NULL, *ea2 = NULL, *da = NULL, *ema = NULL, *dma = NULL;
        ocelot_sync_encoder_t *enc1 = NULL, *enc2 = NULL;
        ocelot_sync_decoder_t *dec = NULL;
        uint8_t rem_keys[20u * 32u];
        uint8_t loc_keys[18u * 32u];
        uint8_t out_rem[16u * 32u];
        uint8_t out_loc[16u * 32u];
        uint8_t frame[1200];
        size_t i, flen = 0u, rn = 0u, ln = 0u;
        ocelot_status_t st;

        /* Shared: 14 keys (0..13), Remote-only: 6 keys (100..105), Local-only: 4 keys (200..203) -> d = 10 */
        memset(rem_keys, 0, sizeof(rem_keys));
        memset(loc_keys, 0, sizeof(loc_keys));
        for (i = 0u; i < 14u; ++i) {
            rem_keys[i * 32u + 0u] = (uint8_t)(i + 1u);
            rem_keys[i * 32u + 7u] = 0x11u;
            memcpy(loc_keys + i * 32u, rem_keys + i * 32u, 32u);
        }
        for (i = 0u; i < 6u; ++i) {
            rem_keys[(14u + i) * 32u + 0u] = (uint8_t)(100u + i);
            rem_keys[(14u + i) * 32u + 15u] = 0xAAu;
        }
        for (i = 0u; i < 4u; ++i) {
            loc_keys[(14u + i) * 32u + 0u] = (uint8_t)(200u + i);
            loc_keys[(14u + i) * 32u + 31u] = 0x55u;
        }
        qsort(loc_keys, 18u, 32u, c99_cmp_bytes32);

        CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.key_bytes = 32u;
        cfg.max_keys = 64u;
        cfg.max_diff = 32u;
        cfg.mtu_bytes = (uint32_t)sizeof(frame);
        cfg.flags = OCELOT_SYNC_FLAG_G24;
        cfg.exporter_bytes = 32u;
        for (i = 0u; i < 16u; ++i) cfg.session_id[i] = (uint8_t)(0x30u + i);
        for (i = 0u; i < 32u; ++i) cfg.channel_exporter[i] = (uint8_t)(0x70u + i);

        CHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK && ews > 0u);
        CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK && dws > 0u);
        {
            ocelot_sync_config_t st_cfg = cfg;
            size_t st_ews = 0u, st_dws = 0u;
            st_cfg.max_keys = 0u;
            st_cfg.flags = OCELOT_SYNC_FLAG_G24;
            CHECK(ocelot_sync_encoder_workspace_bytes(&st_cfg, &st_ews) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_workspace_bytes(&st_cfg, &st_dws) == OCELOT_OK);
            if (st_ews > ews) ews = st_ews;
            if (st_dws > dws) dws = st_dws;
        }
        CHECK(ocelot_sync_encoder_mt_scratch_bytes(&cfg, 2u, &emtws) == OCELOT_OK && emtws > 0u);
        CHECK(ocelot_sync_decoder_mt_scratch_bytes(&cfg, 2u, &dmtws) == OCELOT_OK && dmtws > 0u);
        CHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK && fb == sizeof(frame));

        eraw1 = malloc(ews + 128u);
        eraw2 = malloc(ews + 128u);
        draw = malloc(dws + 128u);
        emraw = malloc(emtws + 128u);
        dmraw = malloc(dmtws + 128u);
        CHECK(eraw1 && eraw2 && draw && emraw && dmraw);
        ea1 = c99_align64(eraw1);
        ea2 = c99_align64(eraw2);
        da = c99_align64(draw);
        ema = c99_align64(emraw);
        dma = c99_align64(dmraw);

        CHECK(ocelot_sync_encoder_init(&cfg, ea1, ews, &enc1) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_init(&cfg, ea2, ews, &enc2) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da, dws, &dec) == OCELOT_OK);

        /* Ingest half via ingest_batch_mt on enc1, half via ingest_batch on enc2, then merge_partial! */
        CHECK(ocelot_sync_encoder_ingest_batch_mt(enc1, rem_keys, 10u, 2u, c99_sync_pool, NULL, ema, emtws) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc2, rem_keys + 10u * 32u, 10u) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_merge_partial(enc1, enc2) == OCELOT_OK);

        /* Ingest local keys via ingest_local_batch_mt */
        CHECK(ocelot_sync_decoder_ingest_local_batch_mt(dec, loc_keys, 18u, 2u, c99_sync_pool, NULL, dma, dmtws) == OCELOT_OK);

        /* Stream rateless frames until decode_mt reconciles */
        st = OCELOT_NEED_MORE;
        for (i = 0u; i < 64u && st == OCELOT_NEED_MORE; ++i) {
            ocelot_sync_wire_header_t wh;
            CHECK(ocelot_sync_encoder_emit_frame(enc1, frame, sizeof(frame), &flen) == OCELOT_OK);
            CHECK(flen >= OCELOT_SYNC_WIRE_HEADER_BYTES && flen <= sizeof(frame));
            CHECK(ocelot_sync_wire_header_decode(frame, flen, &wh) == OCELOT_OK);
            CHECK(wh.magic == OCELOT_SYNC_WIRE_MAGIC &&
                  wh.version_major == OCELOT_SYNC_WIRE_MAJOR &&
                  wh.version_minor == OCELOT_SYNC_WIRE_MINOR);
            CHECK(wh.frame_seq == (uint16_t)i && wh.key_bytes == 32u);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
            st = ocelot_sync_decoder_decode_mt(dec, NULL, 0u, 2u, c99_sync_pool, NULL, dma, dmtws);
        }
        CHECK(st == OCELOT_OK);
        CHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == 6u && ln == 4u);
        CHECK(ocelot_sync_decoder_extract_diff(dec, out_rem, 6u, out_loc, 4u) == OCELOT_OK);

        /* Verify reset + borrowed sorted mode + single-thread decode + tamper zero-output-mutation */
        cfg.flags = OCELOT_SYNC_FLAG_BORROW_SORTED;
        CHECK(ocelot_sync_encoder_reset(enc1, &cfg) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_reset(dec, &cfg) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc1, rem_keys, 20u) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_keys, 18u) == OCELOT_OK);

        /* Emit Frame 0 and test tampered DualVtc128 fails closed without mutating sentinels or canaries */
        CHECK(ocelot_sync_encoder_emit_frame(enc1, frame, sizeof(frame), &flen) == OCELOT_OK);
        {
            uint8_t bad_frame[1200];
            size_t sent_rn = (size_t)-11, sent_ln = (size_t)-23;
            memset(out_rem, 0xA5, sizeof(out_rem));
            memset(out_loc, 0x5A, sizeof(out_loc));
            memcpy(bad_frame, frame, flen);
            bad_frame[20] ^= 0x02u; /* corrupt DualVtc128 in Frame 0 */
            CHECK(ocelot_sync_decoder_ingest_frame(dec, bad_frame, flen) == OCELOT_OK);
            st = ocelot_sync_decoder_decode(dec, loc_keys, 18u);
            CHECK(st != OCELOT_OK);
            CHECK((ocelot_sync_decoder_diff_counts(dec, &sent_rn, &sent_ln) == OCELOT_INCOMPLETE || ocelot_sync_decoder_diff_counts(dec, &sent_rn, &sent_ln) == OCELOT_BAD_STATE) &&
                  sent_rn == (size_t)-11 && sent_ln == (size_t)-23);
            CHECK(ocelot_sync_decoder_extract_diff(dec, out_rem, 6u, out_loc, 4u) != OCELOT_OK);
            for (i = 0u; i < sizeof(out_rem); ++i) {
                CHECK(out_rem[i] == 0xA5u && out_loc[i] == 0x5Au);
            }
        }

        /* Clean borrowed-sorted solve after reset */
        CHECK(ocelot_sync_decoder_reset(dec, &cfg) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_keys, 18u) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
        st = ocelot_sync_decoder_decode(dec, loc_keys, 18u);
        for (i = 1u; i < 64u && st == OCELOT_NEED_MORE; ++i) {
            CHECK(ocelot_sync_encoder_emit_frame(enc1, frame, sizeof(frame), &flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
            st = ocelot_sync_decoder_decode(dec, loc_keys, 18u);
        }
        CHECK(st == OCELOT_OK);
        CHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == 6u && ln == 4u);

        /* Clean stateless mod-4 solve after reset (max_keys == 0, flags == 0) */
        cfg.max_keys = 0u;
        cfg.flags = 0u;
        CHECK(ocelot_sync_encoder_reset(enc1, &cfg) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_reset(dec, &cfg) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc1, rem_keys, 20u) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_keys, 18u) == OCELOT_OK);
        st = OCELOT_NEED_MORE;
        for (i = 0u; i < 64u && st == OCELOT_NEED_MORE; ++i) {
            CHECK(ocelot_sync_encoder_emit_frame(enc1, frame, sizeof(frame), &flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
            st = ocelot_sync_decoder_decode(dec, NULL, 0u);
        }
        CHECK(st == OCELOT_OK);
        CHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == 6u && ln == 4u);

        free(eraw1);
        free(eraw2);
        free(draw);
        free(emraw);
        free(dmraw);
    }

    return 0;
}

int main(void) {
    /* 1. Verify exact struct sizes & every field offset across all 3 ABI structs */
    CHECK(sizeof(ocelot_stream_config_t) == 128u);
    CHECK(sizeof(ocelot_stream_wire_header_t) == 48u);
    CHECK(sizeof(ocelot_stream_wire_cont_header_t) == 16u);
    CHECK(offsetof(ocelot_stream_config_t, struct_bytes) == 0u);
    CHECK(offsetof(ocelot_stream_config_t, api_version) == 4u);
    CHECK(offsetof(ocelot_stream_config_t, profile) == 8u);
    CHECK(offsetof(ocelot_stream_config_t, flags) == 12u);
    CHECK(offsetof(ocelot_stream_config_t, isa_override) == 16u);
    CHECK(offsetof(ocelot_stream_config_t, key_bytes) == 20u);
    CHECK(offsetof(ocelot_stream_config_t, max_keys) == 24u);
    CHECK(offsetof(ocelot_stream_config_t, max_cells) == 28u);
    CHECK(offsetof(ocelot_stream_config_t, max_diff) == 32u);
    CHECK(offsetof(ocelot_stream_config_t, exporter_bytes) == 36u);
    CHECK(offsetof(ocelot_stream_config_t, commitment_bytes) == 40u);
    CHECK(offsetof(ocelot_stream_config_t, reserved) == 44u);
    CHECK(offsetof(ocelot_stream_config_t, session_id) == 48u);
    CHECK(offsetof(ocelot_stream_config_t, channel_exporter) == 64u);
    CHECK(offsetof(ocelot_stream_config_t, remote_commitment) == 96u);
    CHECK(offsetof(ocelot_stream_wire_header_t, magic) == 0u);
    CHECK(offsetof(ocelot_stream_wire_header_t, version_major) == 4u);
    CHECK(offsetof(ocelot_stream_wire_header_t, version_minor) == 5u);
    CHECK(offsetof(ocelot_stream_wire_header_t, profile) == 6u);
    CHECK(offsetof(ocelot_stream_wire_header_t, flags) == 7u);
    CHECK(offsetof(ocelot_stream_wire_header_t, cell_start) == 8u);
    CHECK(offsetof(ocelot_stream_wire_header_t, cell_count) == 12u);
    CHECK(offsetof(ocelot_stream_wire_header_t, session_id) == 16u);
    CHECK(offsetof(ocelot_stream_wire_header_t, vtc_sum128) == 32u);
    CHECK(offsetof(ocelot_stream_wire_cont_header_t, magic) == 0u);
    CHECK(offsetof(ocelot_stream_wire_cont_header_t, profile) == 4u);
    CHECK(offsetof(ocelot_stream_wire_cont_header_t, flags) == 5u);
    CHECK(offsetof(ocelot_stream_wire_cont_header_t, cell_count) == 6u);
    CHECK(offsetof(ocelot_stream_wire_cont_header_t, session_tag32) == 8u);
    CHECK(offsetof(ocelot_stream_wire_cont_header_t, cell_start) == 12u);

    /* 2. Reference all 31 OCELOT_1.0 symbols so linker verifies every versioned export */
    const void *fn_ptrs[31];
    fn_ptrs[0]  = (const void *)(uintptr_t)&ocelot_api_version;
    fn_ptrs[1]  = (const void *)(uintptr_t)&ocelot_status_string;
    fn_ptrs[2]  = (const void *)(uintptr_t)&ocelot_active_isa;
    fn_ptrs[3]  = (const void *)(uintptr_t)&ocelot_stream_config_init;
    fn_ptrs[4]  = (const void *)(uintptr_t)&ocelot_stream_recommended_max_diff;
    fn_ptrs[5]  = (const void *)(uintptr_t)&ocelot_workspace_alignment;
    fn_ptrs[6]  = (const void *)(uintptr_t)&ocelot_stream_encoder_workspace_bytes;
    fn_ptrs[7]  = (const void *)(uintptr_t)&ocelot_stream_encoder_mt_scratch_bytes;
    fn_ptrs[8]  = (const void *)(uintptr_t)&ocelot_stream_decoder_workspace_bytes;
    fn_ptrs[9]  = (const void *)(uintptr_t)&ocelot_stream_pinsketch_workspace_bytes;
    fn_ptrs[10] = (const void *)(uintptr_t)&ocelot_stream_encoder_init;
    fn_ptrs[11] = (const void *)(uintptr_t)&ocelot_stream_encoder_reset;
    fn_ptrs[12] = (const void *)(uintptr_t)&ocelot_stream_encoder_ingest_batch;
    fn_ptrs[13] = (const void *)(uintptr_t)&ocelot_stream_encoder_ingest_batch_mt;
    fn_ptrs[14] = (const void *)(uintptr_t)&ocelot_stream_encoder_add_key;
    fn_ptrs[15] = (const void *)(uintptr_t)&ocelot_stream_encoder_remove_key;
    fn_ptrs[16] = (const void *)(uintptr_t)&ocelot_stream_encoder_merge_partial;
    fn_ptrs[17] = (const void *)(uintptr_t)&ocelot_stream_encoder_emit_cells;
    fn_ptrs[18] = (const void *)(uintptr_t)&ocelot_stream_encoder_emit_packet0;
    fn_ptrs[19] = (const void *)(uintptr_t)&ocelot_stream_decoder_init;
    fn_ptrs[20] = (const void *)(uintptr_t)&ocelot_stream_decoder_reset;
    fn_ptrs[21] = (const void *)(uintptr_t)&ocelot_stream_decoder_ingest_local_batch;
    fn_ptrs[22] = (const void *)(uintptr_t)&ocelot_stream_decoder_ingest_remote_frame;
    fn_ptrs[23] = (const void *)(uintptr_t)&ocelot_stream_decoder_try_packet0;
    fn_ptrs[24] = (const void *)(uintptr_t)&ocelot_stream_decoder_step_peel;
    fn_ptrs[25] = (const void *)(uintptr_t)&ocelot_stream_decoder_try_s3_escape;
    fn_ptrs[26] = (const void *)(uintptr_t)&ocelot_stream_decoder_diff_counts;
    fn_ptrs[27] = (const void *)(uintptr_t)&ocelot_stream_decoder_extract_diff;
    fn_ptrs[28] = (const void *)(uintptr_t)&ocelot_stream_wire_header_encode;
    fn_ptrs[29] = (const void *)(uintptr_t)&ocelot_stream_wire_header_decode;
    fn_ptrs[30] = (const void *)(uintptr_t)&ocelot_stream_frame_bytes_bound;
    for (size_t i = 0; i < 31u; ++i) {
        g_ocelot_c99_abi_61[i] = fn_ptrs[i];
        CHECK(g_ocelot_c99_abi_61[i] != NULL);
    }

    /* 3. Basic C99 runtime smoke tests & R2-P0-01 raw high-bit / out-of-range v1 enum rejection */
    CHECK(ocelot_api_version() == OCELOT_API_VERSION);
    CHECK(ocelot_workspace_alignment() == 64u);
    CHECK(strcmp(ocelot_status_string(OCELOT_OK), "OCELOT_OK") == 0);

    ocelot_isa_t isa = OCELOT_ISA_PADDING;
    CHECK(ocelot_active_isa(OCELOT_ISA_SCALAR, &isa) == OCELOT_OK);
    CHECK(isa == OCELOT_ISA_SCALAR);
    {
        uint32_t bad_isas[3] = {0x80000000u, 0xFFFFFFFFu, 77u};
        uint32_t bad_profs[3] = {0x80000000u, 0xFFFFFFFFu, 99u};
        size_t idx_b;
        ocelot_stream_config_t v_cfg, bad_v;
        size_t out_ws = 0x12345u, out_ws2 = 0x67890u;
        uint8_t *raw_e = NULL, *raw_d = NULL, *al_e = NULL, *al_d = NULL;
        size_t ok_ews = 0u, ok_dws = 0u;
        ocelot_stream_encoder_t *ve = NULL;
        ocelot_stream_decoder_t *vd = NULL;
        CHECK(ocelot_stream_config_init(&v_cfg, sizeof(v_cfg)) == OCELOT_OK);
        v_cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        v_cfg.key_bytes = 8u;
        v_cfg.max_keys = 0u;
        v_cfg.max_cells = 32u;
        v_cfg.max_diff = 8u;
        CHECK(ocelot_stream_encoder_workspace_bytes(&v_cfg, &ok_ews) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_workspace_bytes(&v_cfg, &ok_dws) == OCELOT_OK);
        raw_e = (uint8_t *)malloc(ok_ews + 128u);
        raw_d = (uint8_t *)malloc(ok_dws + 128u);
        CHECK(raw_e && raw_d);
        al_e = (uint8_t *)(((uintptr_t)raw_e + 63u) & ~(uintptr_t)63u);
        al_d = (uint8_t *)(((uintptr_t)raw_d + 63u) & ~(uintptr_t)63u);
        CHECK(ocelot_stream_encoder_init(&v_cfg, al_e, ok_ews, &ve) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_init(&v_cfg, al_d, ok_dws, &vd) == OCELOT_OK);

        for (idx_b = 0u; idx_b < 3u; ++idx_b) {
            ocelot_isa_t raw_isa = OCELOT_ISA_SCALAR;
            ocelot_stream_profile_t raw_prof = OCELOT_STREAM_PROFILE_PAIR3_21B;
            ocelot_stream_encoder_t *se = (ocelot_stream_encoder_t *)(uintptr_t)0x1110u;
            ocelot_stream_decoder_t *sd = (ocelot_stream_decoder_t *)(uintptr_t)0x2220u;
            memcpy(&raw_isa, &bad_isas[idx_b], sizeof(uint32_t));
            memcpy(&raw_prof, &bad_profs[idx_b], sizeof(uint32_t));

            isa = OCELOT_ISA_SCALAR;
            CHECK(ocelot_active_isa(raw_isa, &isa) == OCELOT_UNSUPPORTED_ISA && isa == OCELOT_ISA_SCALAR);
            CHECK(ocelot_stream_recommended_max_diff(64u, 8u, raw_prof) == 0u);
            out_ws = 0x12345u;
            CHECK(ocelot_stream_frame_bytes_bound(raw_prof, 0u, 0u, 16u, &out_ws) == OCELOT_UNSUPPORTED_PROFILE && out_ws == 0x12345u);

            bad_v = v_cfg;
            memcpy(&bad_v.isa_override, &bad_isas[idx_b], sizeof(uint32_t));
            CHECK(ocelot_stream_encoder_workspace_bytes(&bad_v, &out_ws) == OCELOT_UNSUPPORTED_ISA && out_ws == 0x12345u);
            CHECK(ocelot_stream_encoder_mt_scratch_bytes(&bad_v, 2u, &out_ws) == OCELOT_UNSUPPORTED_ISA && out_ws == 0x12345u);
            CHECK(ocelot_stream_decoder_workspace_bytes(&bad_v, &out_ws) == OCELOT_UNSUPPORTED_ISA && out_ws == 0x12345u);
            CHECK(ocelot_stream_decoder_mt_scratch_bytes(&bad_v, 2u, &out_ws) == OCELOT_UNSUPPORTED_ISA && out_ws == 0x12345u);
            CHECK(ocelot_stream_pinsketch_workspace_bytes(&bad_v, &out_ws, &out_ws2) == OCELOT_UNSUPPORTED_ISA &&
                  out_ws == 0x12345u && out_ws2 == 0x67890u);
            CHECK(ocelot_stream_encoder_init(&bad_v, al_e, ok_ews, &se) == OCELOT_UNSUPPORTED_ISA &&
                  se == NULL);
            CHECK(ocelot_stream_decoder_init(&bad_v, al_d, ok_dws, &sd) == OCELOT_UNSUPPORTED_ISA &&
                  sd == NULL);
            CHECK(ocelot_stream_encoder_reset(ve, &bad_v, 0) == OCELOT_UNSUPPORTED_ISA);
            CHECK(ocelot_stream_decoder_reset(vd, &bad_v, 0) == OCELOT_UNSUPPORTED_ISA);

            bad_v = v_cfg;
            memcpy(&bad_v.profile, &bad_profs[idx_b], sizeof(uint32_t));
            CHECK(ocelot_stream_encoder_workspace_bytes(&bad_v, &out_ws) == OCELOT_UNSUPPORTED_PROFILE && out_ws == 0x12345u);
            CHECK(ocelot_stream_encoder_mt_scratch_bytes(&bad_v, 2u, &out_ws) == OCELOT_UNSUPPORTED_PROFILE && out_ws == 0x12345u);
            CHECK(ocelot_stream_decoder_workspace_bytes(&bad_v, &out_ws) == OCELOT_UNSUPPORTED_PROFILE && out_ws == 0x12345u);
            CHECK(ocelot_stream_decoder_mt_scratch_bytes(&bad_v, 2u, &out_ws) == OCELOT_UNSUPPORTED_PROFILE && out_ws == 0x12345u);
            CHECK(ocelot_stream_pinsketch_workspace_bytes(&bad_v, &out_ws, &out_ws2) == OCELOT_UNSUPPORTED_PROFILE &&
                  out_ws == 0x12345u && out_ws2 == 0x67890u);
            CHECK(ocelot_stream_encoder_init(&bad_v, al_e, ok_ews, &se) == OCELOT_UNSUPPORTED_PROFILE &&
                  se == NULL);
            CHECK(ocelot_stream_decoder_init(&bad_v, al_d, ok_dws, &sd) == OCELOT_UNSUPPORTED_PROFILE &&
                  sd == NULL);
            CHECK(ocelot_stream_encoder_reset(ve, &bad_v, 0) == OCELOT_UNSUPPORTED_PROFILE);
            CHECK(ocelot_stream_decoder_reset(vd, &bad_v, 0) == OCELOT_UNSUPPORTED_PROFILE);
        }
        free(raw_e);
        free(raw_d);
    }

    ocelot_stream_config_t cfg;
    CHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
    CHECK(cfg.struct_bytes == 128u);

    /* 4. Anchor & Continuation Wire Header round-trip */
    ocelot_stream_wire_header_t hdr, dec;
    uint8_t buf[64];
    size_t written = 0u, hbytes = 0u;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic         = OCELOT_STREAM_WIRE_MAGIC_ANCHOR;
    hdr.version_major = OCELOT_STREAM_WIRE_MAJOR;
    hdr.version_minor = OCELOT_STREAM_WIRE_MINOR;
    hdr.profile       = (uint8_t)OCELOT_STREAM_PROFILE_PAIR3_21B;
    hdr.flags         = (uint8_t)(OCELOT_STREAM_FLAG_S3_ESCAPE | OCELOT_STREAM_FLAG_PRF_AES128_MMO);
    hdr.cell_start    = 0u;
    hdr.cell_count    = 32u;
    hdr.session_id[0] = 0x42u;
    hdr.vtc_sum128[0] = 0x99u;

    CHECK(ocelot_stream_wire_header_encode(&hdr, buf, sizeof(buf), &written) == OCELOT_OK);
    CHECK(written == 48u);
    CHECK(ocelot_stream_wire_header_decode(buf, written, &dec, &hbytes) == OCELOT_OK);
    CHECK(hbytes == 48u);
    CHECK(dec.cell_count == 32u && dec.session_id[0] == 0x42u && dec.vtc_sum128[0] == 0x99u);

    hdr.magic      = OCELOT_STREAM_WIRE_MAGIC_CONT;
    hdr.cell_start = 32u;
    hdr.cell_count = 64u;
    CHECK(ocelot_stream_wire_header_encode(&hdr, buf, sizeof(buf), &written) == OCELOT_OK);
    CHECK(written == 16u);
    CHECK(ocelot_stream_wire_header_decode(buf, written, &dec, &hbytes) == OCELOT_OK);
    CHECK(hbytes == 16u && dec.cell_start == 32u && dec.cell_count == 64u && dec.session_id[0] == 0x42u);

    /* 5. Unified negative header validation & zero-mutation checks ([P1-1]) */
    {
        ocelot_stream_wire_header_t bad = hdr;
        ocelot_stream_wire_header_t sentinel;
        size_t fbytes = 0u, bad_hbytes = 777u;
        memset(&sentinel, 0xA5, sizeof(sentinel));

        /* Zero-count anchor rejected by bound, encode, and decode */
        bad.magic = OCELOT_STREAM_WIRE_MAGIC_ANCHOR;
        bad.cell_start = 0u;
        bad.cell_count = 0u;
        CHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, bad.flags, 0u, 0u, &fbytes) == OCELOT_INVALID_SIZE);
        CHECK(ocelot_stream_wire_header_encode(&bad, buf, sizeof(buf), &written) == OCELOT_INVALID_SIZE);

        /* Continuation overflowing OCELOT_MAX_CELL (start=0xfffffffe, count=2) rejected everywhere */
        bad.magic = OCELOT_STREAM_WIRE_MAGIC_CONT;
        bad.cell_start = OCELOT_MAX_CELL;
        bad.cell_count = 2u;
        CHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, bad.flags, OCELOT_MAX_CELL, 2u, &fbytes) == OCELOT_INVALID_SIZE);
        CHECK(ocelot_stream_wire_header_encode(&bad, buf, sizeof(buf), &written) == OCELOT_INVALID_SIZE);

        /* Wide-key PinSketch continuation rejected by bound, encode, and decode without mutating out-params */
        bad.profile = (uint8_t)OCELOT_STREAM_PROFILE_KEY256_PAIR3;
        bad.flags = (uint8_t)OCELOT_STREAM_FLAG_PINSKETCH_D32;
        bad.cell_start = 16u;
        bad.cell_count = 16u;
        CHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_KEY256_PAIR3, OCELOT_STREAM_FLAG_PINSKETCH_D32, 16u, 16u, &fbytes) == OCELOT_UNSUPPORTED_FLAGS);
        CHECK(ocelot_stream_wire_header_encode(&bad, buf, sizeof(buf), &written) == OCELOT_UNSUPPORTED_FLAGS);
        buf[0] = 0x4Fu; buf[1] = 0x43u; buf[2] = 0x4Cu; buf[3] = 0x43u; /* "OCLC" */
        buf[4] = (uint8_t)OCELOT_STREAM_PROFILE_KEY256_PAIR3;
        buf[5] = (uint8_t)OCELOT_STREAM_FLAG_PINSKETCH_D32;
        buf[6] = 16u; buf[7] = 0u;
        buf[8] = 0u; buf[9] = 0u; buf[10] = 0u; buf[11] = 0u;
        buf[12] = 16u; buf[13] = 0u; buf[14] = 0u; buf[15] = 0u;
        dec = sentinel;
        CHECK(ocelot_stream_wire_header_decode(buf, 16u, &dec, &bad_hbytes) == OCELOT_UNSUPPORTED_FLAGS);
        CHECK(memcmp(&dec, &sentinel, sizeof(sentinel)) == 0 && bad_hbytes == 777u);
    }

    if (test_ocelot_sync_and_stream_ext_c99_abi() != 0) return 1;
    for (size_t i = 0; i < 61u; ++i) {
        CHECK(g_ocelot_c99_abi_61[i] != NULL);
        for (size_t j = i + 1u; j < 61u; ++j) {
            CHECK(g_ocelot_c99_abi_61[i] != g_ocelot_c99_abi_61[j]);
        }
    }
    printf("test_c99_abi: 61/61 OCELOT_1.0 symbols & wire header KATs PASS\n");
    return 0;
}
