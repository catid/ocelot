/*
 * Strict C99 Public ABI & 50-Symbol OCELOT_1.0 Link Verification Test (`-std=c99 -Wall -Wextra -Wpedantic -Werror`)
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

/* Externally visible volatile ABI symbol table preventing -O3 DCE of all 80 OCELOT_2.0/OCELOT_2.1 exports */
const void *volatile g_ocelot_c99_abi_80[80] = {
    (const void *)(uintptr_t)&ocelot_active_isa,
    (const void *)(uintptr_t)&ocelot_api_version,
    (const void *)(uintptr_t)&ocelot_status_string,
    (const void *)(uintptr_t)&ocelot_stream_burst_interleave32_frame,
    (const void *)(uintptr_t)&ocelot_stream_decoder_contiguous_prefix_cells,
    (const void *)(uintptr_t)&ocelot_stream_decoder_create,
    (const void *)(uintptr_t)&ocelot_stream_decoder_destroy,
    (const void *)(uintptr_t)&ocelot_stream_decoder_diff_view,
    (const void *)(uintptr_t)&ocelot_stream_decoder_extract_diff,
    (const void *)(uintptr_t)&ocelot_stream_decoder_has_anchor,
    (const void *)(uintptr_t)&ocelot_stream_decoder_ingest_frame,
    (const void *)(uintptr_t)&ocelot_stream_decoder_ingest_local_batch,
    (const void *)(uintptr_t)&ocelot_stream_decoder_init,
    (const void *)(uintptr_t)&ocelot_stream_decoder_poll,
    (const void *)(uintptr_t)&ocelot_stream_decoder_reset,
    (const void *)(uintptr_t)&ocelot_stream_encoder_add_key,
    (const void *)(uintptr_t)&ocelot_stream_encoder_commitment,
    (const void *)(uintptr_t)&ocelot_stream_encoder_create,
    (const void *)(uintptr_t)&ocelot_stream_encoder_destroy,
    (const void *)(uintptr_t)&ocelot_stream_encoder_emit_cells,
    (const void *)(uintptr_t)&ocelot_stream_encoder_ingest_batch,
    (const void *)(uintptr_t)&ocelot_stream_encoder_init,
    (const void *)(uintptr_t)&ocelot_stream_encoder_merge_partial,
    (const void *)(uintptr_t)&ocelot_stream_encoder_remove_key,
    (const void *)(uintptr_t)&ocelot_stream_encoder_reset,
    (const void *)(uintptr_t)&ocelot_stream_estimated_wire_crossover,
    (const void *)(uintptr_t)&ocelot_stream_frame_bytes,
    (const void *)(uintptr_t)&ocelot_stream_plan,
    (const void *)(uintptr_t)&ocelot_stream_schedule_tx_frame,
    (const void *)(uintptr_t)&ocelot_stream_wire_header_decode,
    (const void *)(uintptr_t)&ocelot_stream_wire_header_encode,
    (const void *)(uintptr_t)&ocelot_sync_decoder_create,
    (const void *)(uintptr_t)&ocelot_sync_decoder_destroy,
    (const void *)(uintptr_t)&ocelot_sync_decoder_diff_view,
    (const void *)(uintptr_t)&ocelot_sync_decoder_extract_diff,
    (const void *)(uintptr_t)&ocelot_sync_decoder_ingest_frame,
    (const void *)(uintptr_t)&ocelot_sync_decoder_ingest_local_batch,
    (const void *)(uintptr_t)&ocelot_sync_decoder_init,
    (const void *)(uintptr_t)&ocelot_sync_decoder_poll,
    (const void *)(uintptr_t)&ocelot_sync_decoder_reset,
    (const void *)(uintptr_t)&ocelot_sync_decoder_set_sorted_local,
    (const void *)(uintptr_t)&ocelot_sync_encoder_create,
    (const void *)(uintptr_t)&ocelot_sync_encoder_destroy,
    (const void *)(uintptr_t)&ocelot_sync_encoder_emit_frame,
    (const void *)(uintptr_t)&ocelot_sync_encoder_ingest_batch,
    (const void *)(uintptr_t)&ocelot_sync_encoder_init,
    (const void *)(uintptr_t)&ocelot_sync_encoder_merge_partial,
    (const void *)(uintptr_t)&ocelot_sync_encoder_reset,
    (const void *)(uintptr_t)&ocelot_sync_plan,
    (const void *)(uintptr_t)&ocelot_sync_wire_header_decode,
    (const void *)(uintptr_t)&ocelot_workspace_alignment,
    (const void *)(uintptr_t)&ocelot_kv_decoder_create,
    (const void *)(uintptr_t)&ocelot_kv_decoder_destroy,
    (const void *)(uintptr_t)&ocelot_kv_decoder_diff_view,
    (const void *)(uintptr_t)&ocelot_kv_decoder_ingest_frame,
    (const void *)(uintptr_t)&ocelot_kv_decoder_ingest_local_batch,
    (const void *)(uintptr_t)&ocelot_kv_decoder_init,
    (const void *)(uintptr_t)&ocelot_kv_decoder_poll,
    (const void *)(uintptr_t)&ocelot_kv_decoder_reset,
    (const void *)(uintptr_t)&ocelot_kv_encoder_commitment,
    (const void *)(uintptr_t)&ocelot_kv_encoder_create,
    (const void *)(uintptr_t)&ocelot_kv_encoder_destroy,
    (const void *)(uintptr_t)&ocelot_kv_encoder_emit_cells,
    (const void *)(uintptr_t)&ocelot_kv_encoder_ingest_batch,
    (const void *)(uintptr_t)&ocelot_kv_encoder_init,
    (const void *)(uintptr_t)&ocelot_kv_encoder_merge_partial,
    (const void *)(uintptr_t)&ocelot_kv_encoder_reset,
    (const void *)(uintptr_t)&ocelot_kv_encoder_upsert,
    (const void *)(uintptr_t)&ocelot_kv_frame_bytes,
    (const void *)(uintptr_t)&ocelot_kv_plan,
    (const void *)(uintptr_t)&ocelot_kv_wire_header_decode,
    (const void *)(uintptr_t)&ocelot_page_plan,
    (const void *)(uintptr_t)&ocelot_page_sync_apply,
    (const void *)(uintptr_t)&ocelot_page_sync_build_patch,
    (const void *)(uintptr_t)&ocelot_page_sync_create,
    (const void *)(uintptr_t)&ocelot_page_sync_destroy,
    (const void *)(uintptr_t)&ocelot_page_sync_emit_sketch,
    (const void *)(uintptr_t)&ocelot_page_sync_ingest_pages,
    (const void *)(uintptr_t)&ocelot_page_sync_init,
    (const void *)(uintptr_t)&ocelot_page_sync_reset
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

typedef struct c99_alloc_tracker_t {
    size_t live_blocks;
} c99_alloc_tracker_t;

static void *c99_aligned_alloc(void *ctx, size_t size, size_t align) {
    c99_alloc_tracker_t *tr = (c99_alloc_tracker_t *)ctx;
    size_t eff_align = (align < 64u) ? 64u : align;
    size_t total = size + eff_align + sizeof(void *);
    uint8_t *raw = (uint8_t *)malloc(total);
    uintptr_t aligned;
    if (!raw) return NULL;
    aligned = ((uintptr_t)(raw + sizeof(void *)) + (eff_align - 1u)) & ~(uintptr_t)(eff_align - 1u);
    ((void **)aligned)[-1] = raw;
    memset((void *)aligned, 0, size);
    if (tr) tr->live_blocks += 1u;
    return (void *)aligned;
}

static void c99_aligned_free(void *ctx, void *ptr) {
    c99_alloc_tracker_t *tr = (c99_alloc_tracker_t *)ctx;
    if (!ptr) return;
    free(((void **)ptr)[-1]);
    if (tr && tr->live_blocks > 0u) tr->live_blocks -= 1u;
}

static uint8_t *c99_align64(void *raw) {
    return (uint8_t *)(((uintptr_t)raw + 63u) & ~(uintptr_t)63u);
}

static int c99_cmp_bytes32(const void *a, const void *b) {
    return memcmp(a, b, 32u);
}

static int test_ocelot_stream_c99_abi(void) {
    c99_alloc_tracker_t tracker = {0u};
    ocelot_allocator_t alloc;
    ocelot_stream_config_t cfg, bad;
    ocelot_stream_plan_t plan;
    ocelot_exec_t enc_exec, dec_exec;
    void *eraw = NULL, *draw = NULL, *esraw = NULL, *dsraw = NULL;
    ocelot_stream_encoder_t *enc_arena = NULL, *enc_owned = NULL;
    ocelot_stream_decoder_t *dec_arena = NULL, *dec_owned = NULL;
    uint8_t frame0[2048], framec[2048];
    size_t fb0 = 0u, fbc = 0u, flen0 = 0u, flenc = 0u, rn = 0u, ln = 0u;
    ocelot_progress_t prog;
    ocelot_diff_view_t view;
    uint64_t rkeys1[2] = {101ULL, 102ULL};
    uint64_t rkeys2[3] = {103ULL, 104ULL, 999ULL};
    uint64_t extra_k = 105ULL, rem_k = 999ULL;
    uint64_t lkeys[3] = {101ULL, 102ULL, 205ULL};
    uint64_t orem[8], oloc[8];
    uint8_t exporter[32];
    size_t i;

    alloc.alloc = &c99_aligned_alloc;
    alloc.free  = &c99_aligned_free;
    alloc.ctx   = &tracker;

    for (i = 0u; i < 32u; ++i) {
        exporter[i] = (uint8_t)(0x33u + i);
    }

    CHECK(ocelot_stream_burst_interleave32_frame(0u) == 0u);
    CHECK(ocelot_stream_burst_interleave32_frame(2u) == 9u);
    CHECK(ocelot_stream_schedule_tx_frame(4u, 4u, 1u) == 0u);
    CHECK(ocelot_stream_estimated_wire_crossover(1000u, 8u) > 0u);
    CHECK(ocelot_stream_estimated_wire_crossover(1000u, 7u) == 0u);

    memset(&cfg, 0, sizeof(cfg));
    cfg.key_bytes      = 8u;
    cfg.count_width    = (uint8_t)OCELOT_COUNT_PACKED8;
    cfg.schedule       = (uint8_t)OCELOT_SCHED_AUTO;
    cfg.prf            = (uint8_t)OCELOT_PRF_AES128_MMO;
    cfg.max_keys       = 32u;
    cfg.max_cells      = 64u;
    cfg.max_diff       = 16u;
    cfg.peel_gate_x100 = 115u;
    cfg.exporter_32    = exporter;
    for (i = 0u; i < 16u; ++i) cfg.session_id[i] = (uint8_t)(0x10u + i);

    CHECK(ocelot_stream_plan(&cfg, 2u, &plan) == OCELOT_OK);
    CHECK(plan.alignment == 64u && plan.wire_cell_bytes == 21u);
    CHECK(plan.encoder_scratch_bytes > 0u && plan.decoder_scratch_bytes > 0u);
    CHECK(ocelot_stream_frame_bytes(&plan, 0u, 16u, &fb0) == OCELOT_OK && fb0 == plan.packet0_frame_bytes);
    CHECK(ocelot_stream_frame_bytes(&plan, 16u, 16u, &fbc) == OCELOT_OK && fbc == 20u + 16u * 21u);
    /* P1-10: wide-key PinSketch plan MUST be rejected even on continuation cell_start > 0 */
    {
        ocelot_stream_plan_t wide_ps_plan = plan;
        size_t bad_fb = 999u;
        wide_ps_plan.wire_profile = 0x12u; /* KEY128_PAIR3 */
        wide_ps_plan.wire_flags   = (uint8_t)OCELOT_STREAM_WIRE_FLAG_PINSKETCH_D32;
        CHECK(ocelot_stream_frame_bytes(&wide_ps_plan, 16u, 16u, &bad_fb) == OCELOT_UNSUPPORTED_FLAGS);
        CHECK(bad_fb == 999u);
    }

    /* Negative validation checks (including removed SINGLETON profiles 0x04/0x05/0x11/0x21 & S3 flag bit 0x01) */
    bad = cfg; bad.isa = 77u;
    CHECK(ocelot_stream_plan(&bad, 1u, &plan) == OCELOT_UNSUPPORTED_ISA);
    bad = cfg; bad.count_width = 99u;
    CHECK(ocelot_stream_plan(&bad, 1u, &plan) == OCELOT_UNSUPPORTED_PROFILE);
    bad = cfg; bad.flags = 0x0001u;
    CHECK(ocelot_stream_plan(&bad, 1u, &plan) == OCELOT_UNSUPPORTED_FLAGS);
    bad = cfg; bad.flags = 0x4000u;
    CHECK(ocelot_stream_plan(&bad, 1u, &plan) == OCELOT_UNSUPPORTED_FLAGS);
    CHECK(ocelot_stream_plan(&cfg, 2u, &plan) == OCELOT_OK);
    {
        static const uint8_t removed_profiles[4] = {0x04u, 0x05u, 0x11u, 0x21u};
        uint8_t wh_buf[48];
        ocelot_stream_wire_header_t wh_in, wh_out;
        size_t wh_len = 0u, bad_fb = 0u;
        uint32_t pi;
        memset(&wh_in, 0, sizeof(wh_in));
        wh_in.magic         = OCELOT_STREAM_WIRE_MAGIC_ANCHOR;
        wh_in.version_major = 1u;
        wh_in.version_minor = 0u;
        wh_in.profile       = plan.wire_profile;
        wh_in.flags         = plan.wire_flags;
        wh_in.cell_start    = 0u;
        wh_in.cell_count    = 1u;
        CHECK(ocelot_stream_wire_header_encode(&wh_in, wh_buf, sizeof(wh_buf), &wh_len) == OCELOT_OK && wh_len == 48u);
        for (pi = 0u; pi < 4u; ++pi) {
            ocelot_stream_plan_t rp = plan;
            rp.wire_profile = removed_profiles[pi];
            CHECK(ocelot_stream_frame_bytes(&rp, 0u, 1u, &bad_fb) == OCELOT_UNSUPPORTED_PROFILE);
            wh_buf[6u] = removed_profiles[pi];
            wh_buf[7u] = plan.wire_flags;
            CHECK(ocelot_stream_wire_header_decode(wh_buf, 48u, &wh_out, &wh_len) == OCELOT_UNSUPPORTED_PROFILE);
        }
        wh_buf[6u] = plan.wire_profile;
        wh_buf[7u] = (uint8_t)(plan.wire_flags | 0x01u);
        CHECK(ocelot_stream_wire_header_decode(wh_buf, 48u, &wh_out, &wh_len) == OCELOT_UNSUPPORTED_FLAGS);
    }

    eraw  = malloc(plan.encoder_workspace_bytes + 128u);
    draw  = malloc(plan.decoder_workspace_bytes + 128u);
    esraw = malloc(plan.encoder_scratch_bytes + 128u);
    dsraw = malloc(plan.decoder_scratch_bytes + 128u);
    CHECK(eraw && draw && esraw && dsraw);

    memset(&enc_exec, 0, sizeof(enc_exec));
    enc_exec.num_threads   = 2u;
    enc_exec.thread_fn     = &c99_sync_pool;
    enc_exec.scratch       = c99_align64(esraw);
    enc_exec.scratch_bytes = plan.encoder_scratch_bytes;

    memset(&dec_exec, 0, sizeof(dec_exec));
    dec_exec.num_threads   = 2u;
    dec_exec.thread_fn     = &c99_sync_pool;
    dec_exec.scratch       = c99_align64(dsraw);
    dec_exec.scratch_bytes = plan.decoder_scratch_bytes;

    /* Test both arena-init and allocator-create + merge_partial + add_key + remove_key + reset */
    CHECK(ocelot_stream_encoder_init(&cfg, c99_align64(eraw), plan.encoder_workspace_bytes, &enc_exec, &enc_arena) == OCELOT_OK);
    CHECK(ocelot_stream_encoder_create(&cfg, &alloc, NULL, &enc_owned) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_init(&cfg, c99_align64(draw), plan.decoder_workspace_bytes, &dec_exec, &dec_arena) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_create(&cfg, &alloc, &dec_exec, &dec_owned) == OCELOT_OK);
    CHECK(tracker.live_blocks == 2u);

    CHECK(ocelot_stream_encoder_reset(enc_arena, &cfg, &enc_exec, 0u) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_reset(dec_owned, &cfg, &dec_exec, 0u) == OCELOT_OK);

    CHECK(ocelot_stream_encoder_ingest_batch(enc_arena, rkeys1, 2u) == OCELOT_OK);
    CHECK(ocelot_stream_encoder_ingest_batch(enc_owned, rkeys2, 3u) == OCELOT_OK);
    CHECK(ocelot_stream_encoder_add_key(enc_owned, &extra_k) == OCELOT_OK);
    CHECK(ocelot_stream_encoder_remove_key(enc_owned, &rem_k) == OCELOT_OK);
    CHECK(ocelot_stream_encoder_merge_partial(enc_arena, enc_owned) == OCELOT_OK);
    /* Remote set is now {101, 102, 103, 104, 105}; Local set is {101, 102, 205} -> rem_only=3, loc_only=1 */

    CHECK(ocelot_stream_decoder_has_anchor(dec_owned) == 0u);
    CHECK(ocelot_stream_decoder_contiguous_prefix_cells(dec_owned) == 0u);
    CHECK(ocelot_stream_decoder_ingest_local_batch(dec_owned, lkeys, 3u) == OCELOT_OK);

    CHECK(ocelot_stream_encoder_emit_cells(enc_arena, 0u, 16u, frame0, sizeof(frame0), &flen0) == OCELOT_OK);
    CHECK(ocelot_stream_encoder_emit_cells(enc_arena, 16u, 16u, framec, sizeof(framec), &flenc) == OCELOT_OK);

    /* Continuation first, then duplicate continuation (benign no-op), then anchor, then duplicate anchor */
    CHECK(ocelot_stream_decoder_ingest_frame(dec_owned, framec, flenc) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_ingest_frame(dec_owned, framec, flenc) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_has_anchor(dec_owned) == 0u);
    CHECK(ocelot_stream_decoder_ingest_frame(dec_owned, frame0, flen0) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_ingest_frame(dec_owned, frame0, flen0) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_has_anchor(dec_owned) == 1u);
    CHECK(ocelot_stream_decoder_contiguous_prefix_cells(dec_owned) == 32u);

    CHECK(ocelot_stream_decoder_poll(dec_owned, UINT32_MAX, 1u, &prog) == OCELOT_OK);
    CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 3u && prog.local_count == 1u);

    CHECK(ocelot_stream_decoder_diff_view(dec_owned, &view) == OCELOT_OK);
    CHECK(view.remote_only.count == 3u && view.local_only.count == 1u && view.remote_only.key_bytes == 8u);
    CHECK(ocelot_stream_decoder_extract_diff(dec_owned, orem, 8u, oloc, 8u, &rn, &ln) == OCELOT_OK);
    CHECK(rn == 3u && ln == 1u && oloc[0] == 205ULL);

    /* P1-25a: Direct C99 corrupted-frame rejection & output-buffer immutability on stream decoder */
    {
        uint8_t bad_f0[1024];
        uint64_t guard_rem[4] = {0xAAAAAAAAAAAAAAAAULL, 0xBBBBBBBBBBBBBBBBULL, 0xCCCCCCCCCCCCCCCCULL, 0xDDDDDDDDDDDDDDDDULL};
        uint64_t guard_loc[4] = {0x1111111111111111ULL, 0x2222222222222222ULL, 0x3333333333333333ULL, 0x4444444444444444ULL};
        uint64_t snap_rem[4], snap_loc[4];
        size_t grn = 77u, gln = 88u;
        ocelot_diff_view_t bad_view;
        ocelot_diff_view_t bad_view_snap;
        memcpy(snap_rem, guard_rem, sizeof(guard_rem));
        memcpy(snap_loc, guard_loc, sizeof(guard_loc));
        memset(&bad_view, 0x5A, sizeof(bad_view));
        bad_view_snap = bad_view;
        memcpy(bad_f0, frame0, flen0);
        bad_f0[32u] ^= 0x01u; /* corrupt VTC on already-anchored stream decoder */
        CHECK(ocelot_stream_decoder_ingest_frame(dec_owned, bad_f0, flen0) == OCELOT_CORRUPT);
        /* R2-P1-18: Ingest valid-header corrupted-VTC Frame 0 into fresh dec_arena with identical local keys,
         * poll to OCELOT_CORRUPT failure on the SAME decoder, verify progress & sentinel outputs stay untouched! */
        {
            const uint64_t rkeys_all[5] = {101ULL, 102ULL, 103ULL, 104ULL, 105ULL};
            ocelot_progress_t bad_prog;
            bad_prog.kind = OCELOT_PROGRESS_NEED_INPUT;
            bad_prog.remote_count = 777u;
            bad_prog.local_count  = 888u;
            CHECK(ocelot_stream_decoder_reset(dec_arena, &cfg, &dec_exec, 0u) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_ingest_local_batch(dec_arena, rkeys_all, 5u) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_ingest_frame(dec_arena, bad_f0, flen0) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_poll(dec_arena, UINT32_MAX, 1u, &bad_prog) == OCELOT_CORRUPT);
            /* R3-P1-11: Error poll return MUST leave caller progress_out untouched */
            CHECK(bad_prog.kind == OCELOT_PROGRESS_NEED_INPUT && bad_prog.remote_count == 777u && bad_prog.local_count == 888u);
            CHECK(ocelot_stream_decoder_diff_view(dec_arena, &bad_view) == OCELOT_BAD_STATE);
            CHECK(memcmp(&bad_view, &bad_view_snap, sizeof(bad_view)) == 0);
            CHECK(ocelot_stream_decoder_extract_diff(dec_arena, guard_rem, 4u, guard_loc, 4u, &grn, &gln) == OCELOT_BAD_STATE);
            CHECK(memcmp(guard_rem, snap_rem, sizeof(guard_rem)) == 0);
            CHECK(memcmp(guard_loc, snap_loc, sizeof(guard_loc)) == 0);
            CHECK(grn == 77u && gln == 88u);
        }
        /* Also verify fresh unanchored dec_arena rejects corrupted magic & truncated frame and preserves outputs */
        CHECK(ocelot_stream_decoder_reset(dec_arena, &cfg, &dec_exec, 0u) == OCELOT_OK);
        bad_f0[0u] ^= 0xFFu;
        CHECK(ocelot_stream_decoder_ingest_frame(dec_arena, bad_f0, flen0) == OCELOT_CORRUPT);
        CHECK(ocelot_stream_decoder_ingest_frame(dec_arena, frame0, 12u) == OCELOT_INCOMPLETE);
        CHECK(ocelot_stream_decoder_diff_view(dec_arena, &bad_view) == OCELOT_BAD_STATE);
        CHECK(memcmp(&bad_view, &bad_view_snap, sizeof(bad_view)) == 0);
        CHECK(ocelot_stream_decoder_extract_diff(dec_arena, guard_rem, 4u, guard_loc, 4u, &grn, &gln) == OCELOT_BAD_STATE);
        CHECK(memcmp(guard_rem, snap_rem, sizeof(guard_rem)) == 0);
        CHECK(memcmp(guard_loc, snap_loc, sizeof(guard_loc)) == 0);
        CHECK(grn == 77u && gln == 88u);
    }

    ocelot_stream_decoder_destroy(dec_arena); /* no-op on non-owned */
    ocelot_stream_encoder_destroy(enc_arena); /* no-op on non-owned */
    ocelot_stream_decoder_destroy(dec_owned);
    ocelot_stream_encoder_destroy(enc_owned);
    CHECK(tracker.live_blocks == 0u);

    free(dsraw);
    free(esraw);
    free(draw);
    free(eraw);
    return 0;
}

static int test_ocelot_sync_c99_abi(void) {
    c99_alloc_tracker_t tracker = {0u};
    ocelot_allocator_t alloc;
    ocelot_sync_config_t enc_cfg, dec_cfg, bad;
    ocelot_sync_plan_t enc_plan, dec_plan;
    ocelot_exec_t enc_exec, dec_exec;
    void *eraw = NULL, *draw = NULL, *esraw = NULL, *dsraw = NULL;
    ocelot_sync_encoder_t *enc1 = NULL, *enc2 = NULL;
    ocelot_sync_decoder_t *dec1 = NULL, *dec2 = NULL;
    uint8_t exporter[32];
    uint8_t rem_keys[20u * 32u];
    uint8_t loc_keys[18u * 32u];
    uint8_t out_rem[16u * 32u];
    uint8_t out_loc[16u * 32u];
    uint8_t frame[1200];
    ocelot_sync_wire_header_t whdr;
    ocelot_progress_t prog;
    ocelot_diff_view_t view;
    size_t i, flen = 0u, rn = 0u, ln = 0u;

    alloc.alloc = &c99_aligned_alloc;
    alloc.free  = &c99_aligned_free;
    alloc.ctx   = &tracker;

    for (i = 0u; i < 32u; ++i) exporter[i] = (uint8_t)(0x70u ^ i);

    CHECK(sizeof(ocelot_sync_wire_header_t) == 16u);
    CHECK(offsetof(ocelot_sync_wire_header_t, magic) == 0u);
    CHECK(offsetof(ocelot_sync_wire_header_t, version_major) == 4u);
    CHECK(offsetof(ocelot_sync_wire_header_t, version_minor) == 5u);
    CHECK(offsetof(ocelot_sync_wire_header_t, key_bytes) == 6u);
    CHECK(offsetof(ocelot_sync_wire_header_t, flags) == 7u);
    CHECK(offsetof(ocelot_sync_wire_header_t, session_tag32) == 8u);
    CHECK(offsetof(ocelot_sync_wire_header_t, frame_seq) == 12u);
    CHECK(offsetof(ocelot_sync_wire_header_t, bit_len) == 14u);

    memset(&enc_cfg, 0, sizeof(enc_cfg));
    enc_cfg.key_bytes    = 32u;
    enc_cfg.orientation  = (uint8_t)OCELOT_ORIENT_MEMBER_INDEX;
    enc_cfg.storage      = (uint8_t)OCELOT_STORAGE_NONE;
    enc_cfg.head_moments = 12u;
    enc_cfg.mtu_bytes    = 1200u;
    enc_cfg.max_diff     = 64u;
    enc_cfg.exporter_32  = exporter;
    for (i = 0u; i < 16u; ++i) enc_cfg.session_id[i] = (uint8_t)(0xB0u + i);

    /* Security & validation gates: zero session_id rejected; NULL exporter without PUBLIC_SESSION rejected */
    bad = enc_cfg;
    memset(bad.session_id, 0, 16u);
    CHECK(ocelot_sync_plan(&bad, 1u, &enc_plan) == OCELOT_INVALID_INPUT);
    bad = enc_cfg;
    bad.exporter_32 = NULL;
    CHECK(ocelot_sync_plan(&bad, 1u, &enc_plan) == OCELOT_INVALID_INPUT);
    bad.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
    CHECK(ocelot_sync_plan(&bad, 1u, &enc_plan) == OCELOT_OK);
    bad = enc_cfg; bad.key_bytes = 12u;
    CHECK(ocelot_sync_plan(&bad, 1u, &enc_plan) == OCELOT_INVALID_SIZE);
    bad = enc_cfg; bad.mtu_bytes = 95u;
    CHECK(ocelot_sync_plan(&bad, 1u, &enc_plan) == OCELOT_INVALID_SIZE);
    bad = enc_cfg; bad.mtu_bytes = 8193u;
    CHECK(ocelot_sync_plan(&bad, 1u, &enc_plan) == OCELOT_INVALID_SIZE);

    /* Heterogeneous max_diff + stateless sender (STORAGE_NONE) -> SORTED_VIEW receiver AND OWNED_INDEX receiver */
    dec_cfg          = enc_cfg;
    dec_cfg.storage  = (uint8_t)OCELOT_STORAGE_SORTED_VIEW;
    dec_cfg.max_diff = 2048u;

    CHECK(ocelot_sync_plan(&enc_cfg, 2u, &enc_plan) == OCELOT_OK);
    CHECK(ocelot_sync_plan(&dec_cfg, 2u, &dec_plan) == OCELOT_OK);
    CHECK(enc_plan.max_frame_bytes == 1200u);

    eraw  = malloc(enc_plan.encoder_workspace_bytes + 128u);
    draw  = malloc(dec_plan.decoder_workspace_bytes + 128u);
    esraw = malloc(enc_plan.encoder_scratch_bytes + 128u);
    dsraw = malloc(dec_plan.decoder_scratch_bytes + 128u);
    CHECK(eraw && draw && esraw && dsraw);

    memset(&enc_exec, 0, sizeof(enc_exec));
    enc_exec.num_threads   = 2u;
    enc_exec.thread_fn     = &c99_sync_pool;
    enc_exec.scratch       = c99_align64(esraw);
    enc_exec.scratch_bytes = enc_plan.encoder_scratch_bytes;

    memset(&dec_exec, 0, sizeof(dec_exec));
    dec_exec.num_threads   = 2u;
    dec_exec.thread_fn     = &c99_sync_pool;
    dec_exec.scratch       = c99_align64(dsraw);
    dec_exec.scratch_bytes = dec_plan.decoder_scratch_bytes;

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
        loc_keys[(14u + i) * 32u + 23u] = 0x55u;
    }
    qsort(loc_keys, 18u, 32u, c99_cmp_bytes32);

    CHECK(ocelot_sync_encoder_init(&enc_cfg, c99_align64(eraw), enc_plan.encoder_workspace_bytes, &enc_exec, &enc1) == OCELOT_OK);
    CHECK(ocelot_sync_encoder_create(&enc_cfg, &alloc, NULL, &enc2) == OCELOT_OK);
    CHECK(ocelot_sync_decoder_init(&dec_cfg, c99_align64(draw), dec_plan.decoder_workspace_bytes, &dec_exec, &dec1) == OCELOT_OK);

    {
        ocelot_sync_config_t owned_dec_cfg = enc_cfg;
        owned_dec_cfg.storage  = (uint8_t)OCELOT_STORAGE_OWNED_INDEX;
        owned_dec_cfg.max_keys = 64u;
        owned_dec_cfg.max_diff = 1024u;
        CHECK(ocelot_sync_decoder_create(&owned_dec_cfg, &alloc, &dec_exec, &dec2) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_reset(dec2, &owned_dec_cfg, &dec_exec) == OCELOT_OK);
    }
    CHECK(tracker.live_blocks == 2u);

    CHECK(ocelot_sync_encoder_reset(enc1, &enc_cfg, &enc_exec) == OCELOT_OK);
    CHECK(ocelot_sync_decoder_reset(dec1, &dec_cfg, &dec_exec) == OCELOT_OK);

    CHECK(ocelot_sync_encoder_ingest_batch(enc1, rem_keys, 10u) == OCELOT_OK);
    CHECK(ocelot_sync_encoder_ingest_batch(enc2, rem_keys + 10u * 32u, 10u) == OCELOT_OK);
    CHECK(ocelot_sync_encoder_merge_partial(enc1, enc2) == OCELOT_OK);

    CHECK(ocelot_sync_decoder_set_sorted_local(dec1, loc_keys, 18u) == OCELOT_OK);
    CHECK(ocelot_sync_decoder_ingest_local_batch(dec2, loc_keys, 18u) == OCELOT_OK);

    uint8_t first_sframe[1408];
    size_t first_sflen = 0u;
    prog.kind = OCELOT_PROGRESS_NEED_INPUT;
    while (prog.kind != OCELOT_PROGRESS_VERIFIED) {
        CHECK(ocelot_sync_encoder_emit_frame(enc1, frame, sizeof(frame), &flen) == OCELOT_OK);
        if (first_sflen == 0u) {
            memcpy(first_sframe, frame, flen);
            first_sflen = flen;
        }
        CHECK(ocelot_sync_wire_header_decode(frame, flen, &whdr) == OCELOT_OK);
        CHECK(whdr.magic == OCELOT_SYNC_WIRE_MAGIC && whdr.key_bytes == 32u);
        CHECK(ocelot_sync_decoder_ingest_frame(dec1, frame, flen) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_frame(dec2, frame, flen) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_poll(dec1, &prog) == OCELOT_OK);
    }
    CHECK(prog.remote_count == 6u && prog.local_count == 4u);

    CHECK(ocelot_sync_decoder_poll(dec2, &prog) == OCELOT_OK);
    CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 6u && prog.local_count == 4u);

    CHECK(ocelot_sync_decoder_diff_view(dec1, &view) == OCELOT_OK);
    CHECK(view.remote_only.count == 6u && view.local_only.count == 4u && view.remote_only.key_bytes == 32u);
    CHECK(ocelot_sync_decoder_extract_diff(dec2, out_rem, 16u, out_loc, 16u, &rn, &ln) == OCELOT_OK);
    CHECK(rn == 6u && ln == 4u);
    CHECK(memcmp(view.remote_only.data, out_rem, 6u * 32u) == 0);
    CHECK(memcmp(view.local_only.data, out_loc, 4u * 32u) == 0);

    /* P1-25a: Direct C99 corrupted-frame rejection & output-buffer immutability on sync decoder */
    {
        uint8_t bad_sframe[1408];
        uint8_t sguard_rem[32u * 4u], sguard_loc[32u * 4u];
        uint8_t ssnap_rem[32u * 4u], ssnap_loc[32u * 4u];
        ocelot_diff_view_t sview_guard, sview_snap;
        size_t srn = 55u, sln = 66u;
        memset(sguard_rem, 0xC3, sizeof(sguard_rem));
        memset(sguard_loc, 0x3C, sizeof(sguard_loc));
        memcpy(ssnap_rem, sguard_rem, sizeof(sguard_rem));
        memcpy(ssnap_loc, sguard_loc, sizeof(sguard_loc));
        memset(&sview_guard, 0xA5, sizeof(sview_guard));
        sview_snap = sview_guard;
        /* R2-P1-18: Ingest valid-header OCSY Frame 0 with corrupted DualVtc128 trailer on SAME dec1,
         * poll (must fail/stay NEED_INPUT with zeroed counts), then verify diff_view & extract_diff immutability! */
        {
            ocelot_progress_t bad_sprog;
            bad_sprog.kind = OCELOT_PROGRESS_VERIFIED;
            bad_sprog.remote_count = 999u;
            bad_sprog.local_count  = 888u;
            CHECK(ocelot_sync_decoder_reset(dec1, &dec_cfg, &dec_exec) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_set_sorted_local(dec1, loc_keys, 18u) == OCELOT_OK);
            CHECK(first_sflen > 20u);
            memcpy(bad_sframe, first_sframe, first_sflen);
            bad_sframe[16u] ^= 0x01u; /* corrupt DualVtc128 payload while keeping 16B OCSY header valid */
            CHECK(ocelot_sync_decoder_ingest_frame(dec1, bad_sframe, first_sflen) == OCELOT_OK);
            {
                ocelot_status_t pst = ocelot_sync_decoder_poll(dec1, &bad_sprog);
                /* R3-P1-11: Verify exact progress invariants on BOTH OCELOT_OK(NEED_INPUT) and OCELOT_CORRUPT error returns */
                if (pst == OCELOT_OK) {
                    CHECK(bad_sprog.kind == OCELOT_PROGRESS_NEED_INPUT &&
                          bad_sprog.remote_count == 0u && bad_sprog.local_count == 0u);
                } else {
                    CHECK(pst == OCELOT_CORRUPT);
                    CHECK(bad_sprog.kind == OCELOT_PROGRESS_VERIFIED &&
                          bad_sprog.remote_count == 999u && bad_sprog.local_count == 888u);
                }
            }
            /* R4-P1-3: Assert diff_view & extract_diff immutability immediately after non-identical corrupt poll BEFORE reset! */
            CHECK(ocelot_sync_decoder_diff_view(dec1, &sview_guard) == OCELOT_BAD_STATE);
            CHECK(memcmp(&sview_guard, &sview_snap, sizeof(sview_guard)) == 0);
            CHECK(ocelot_sync_decoder_extract_diff(dec1, sguard_rem, 4u, sguard_loc, 4u, &srn, &sln) == OCELOT_BAD_STATE);
            CHECK(memcmp(sguard_rem, ssnap_rem, sizeof(sguard_rem)) == 0);
            CHECK(memcmp(sguard_loc, ssnap_loc, sizeof(sguard_loc)) == 0);
            CHECK(srn == 55u && sln == 66u);
            /* Also exercise terminal OCELOT_CORRUPT poll directly on an identical-sets sync decoder with flipped VTC */
            {
                uint8_t rem_sorted[20u * 32u];
                ocelot_progress_t err_sprog;
                err_sprog.kind = OCELOT_PROGRESS_VERIFIED;
                err_sprog.remote_count = 333u;
                err_sprog.local_count  = 444u;
                memcpy(rem_sorted, rem_keys, sizeof(rem_sorted));
                qsort(rem_sorted, 20u, 32u, c99_cmp_bytes32);
                CHECK(ocelot_sync_decoder_reset(dec1, &dec_cfg, &dec_exec) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_set_sorted_local(dec1, rem_sorted, 20u) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_ingest_frame(dec1, bad_sframe, first_sflen) == OCELOT_OK);
                {
                    ocelot_status_t epst = ocelot_sync_decoder_poll(dec1, &err_sprog);
                    if (epst == OCELOT_OK) {
                        CHECK(err_sprog.kind == OCELOT_PROGRESS_NEED_INPUT &&
                              err_sprog.remote_count == 0u && err_sprog.local_count == 0u);
                    } else {
                        CHECK(epst == OCELOT_CORRUPT);
                        CHECK(err_sprog.kind == OCELOT_PROGRESS_VERIFIED &&
                              err_sprog.remote_count == 333u && err_sprog.local_count == 444u);
                    }
                }
            }
            CHECK(ocelot_sync_decoder_diff_view(dec1, &sview_guard) == OCELOT_BAD_STATE);
            CHECK(memcmp(&sview_guard, &sview_snap, sizeof(sview_guard)) == 0);
            CHECK(ocelot_sync_decoder_extract_diff(dec1, sguard_rem, 4u, sguard_loc, 4u, &srn, &sln) == OCELOT_BAD_STATE);
            CHECK(memcmp(sguard_rem, ssnap_rem, sizeof(sguard_rem)) == 0);
            CHECK(memcmp(sguard_loc, ssnap_loc, sizeof(sguard_loc)) == 0);
            CHECK(srn == 55u && sln == 66u);
        }
        CHECK(ocelot_sync_decoder_reset(dec1, &dec_cfg, &dec_exec) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_set_sorted_local(dec1, loc_keys, 18u) == OCELOT_OK);
        memcpy(bad_sframe, frame, flen);
        bad_sframe[0u] ^= 0x80u; /* corrupt OCSY magic */
        CHECK(ocelot_sync_decoder_ingest_frame(dec1, bad_sframe, flen) == OCELOT_CORRUPT);
        CHECK(ocelot_sync_decoder_diff_view(dec1, &sview_guard) == OCELOT_BAD_STATE);
        CHECK(memcmp(&sview_guard, &sview_snap, sizeof(sview_guard)) == 0);
        CHECK(ocelot_sync_decoder_extract_diff(dec1, sguard_rem, 4u, sguard_loc, 4u, &srn, &sln) == OCELOT_BAD_STATE);
        CHECK(memcmp(sguard_rem, ssnap_rem, sizeof(sguard_rem)) == 0);
        CHECK(memcmp(sguard_loc, ssnap_loc, sizeof(sguard_loc)) == 0);
        CHECK(srn == 55u && sln == 66u);
    }

    ocelot_sync_decoder_destroy(dec1);
    ocelot_sync_decoder_destroy(dec2);
    ocelot_sync_encoder_destroy(enc1);
    ocelot_sync_encoder_destroy(enc2);
    CHECK(tracker.live_blocks == 0u);

    free(dsraw);
    free(esraw);
    free(draw);
    free(eraw);
    return 0;
}


static int test_ocelot_v21_c99_abi(void) {
    c99_alloc_tracker_t tracker = {0u};
    ocelot_allocator_t alloc;
    uint8_t exporter[32];
    size_t i;

    alloc.alloc = &c99_aligned_alloc;
    alloc.free  = &c99_aligned_free;
    alloc.ctx   = &tracker;
    for (i = 0u; i < 32u; ++i) exporter[i] = (uint8_t)(0xA1u + i);

    /* 1. Wire struct vs wire header byte distinction for KV */
    CHECK(sizeof(ocelot_kv_wire_header_t) == 52u);
    CHECK(OCELOT_KV_WIRE_HEADER_BYTES == 48u);

    /* 2. Stream max_cells == 0 auto-sizing + ocelot_stream_encoder_commitment (stateful lazy & stateless flag) */
    {
        ocelot_stream_config_t scfg, dcfg, st_no_flag, st_flag;
        ocelot_stream_plan_t splan;
        ocelot_stream_encoder_t *senc = NULL, *st_enc0 = NULL, *st_enc1 = NULL;
        ocelot_stream_decoder_t *sdec = NULL;
        uint8_t commit_stateful[32], commit_stateless[32], bad_commit[32];
        uint8_t frame[4096];
        size_t flen = 0u;
        ocelot_progress_t prog;
        const uint64_t rkeys[4] = {11ULL, 22ULL, 33ULL, 44ULL};
        const uint64_t lkeys[3] = {11ULL, 22ULL, 99ULL};

        CHECK(OCELOT_STREAM_AUTO_MAX_CELLS(0u, OCELOT_SCHED_AUTO) == 151u);
        CHECK(OCELOT_STREAM_AUTO_MAX_CELLS(16u, OCELOT_SCHED_AUTO) == 86u);
        CHECK(OCELOT_STREAM_AUTO_MAX_CELLS(16u, OCELOT_SCHED_BETA_120) == 156u);

        memset(&scfg, 0, sizeof(scfg));
        scfg.key_bytes = 8u;
        scfg.max_keys  = 32u;
        scfg.max_cells = 0u; /* auto-sized! */
        scfg.max_diff  = 16u;
        scfg.exporter_32 = exporter;
        scfg.session_id[0] = 0x21u;

        CHECK(ocelot_stream_plan(&scfg, 1u, &splan) == OCELOT_OK);
        CHECK(ocelot_stream_encoder_create(&scfg, &alloc, NULL, &senc) == OCELOT_OK);
        CHECK(ocelot_stream_encoder_ingest_batch(senc, rkeys, 4u) == OCELOT_OK);
        CHECK(ocelot_stream_encoder_commitment(senc, commit_stateful) == OCELOT_OK);

        /* Stateless without OCELOT_STREAM_FLAG_COMMITMENT fails closed with OCELOT_BAD_STATE */
        st_no_flag = scfg;
        st_no_flag.max_keys = 0u;
        memset(commit_stateless, 0xCC, sizeof(commit_stateless));
        CHECK(ocelot_stream_encoder_create(&st_no_flag, &alloc, NULL, &st_enc0) == OCELOT_OK);
        CHECK(ocelot_stream_encoder_ingest_batch(st_enc0, rkeys, 4u) == OCELOT_OK);
        CHECK(ocelot_stream_encoder_commitment(st_enc0, commit_stateless) == OCELOT_BAD_STATE);
        CHECK(commit_stateless[0] == 0xCCu && commit_stateless[31] == 0xCCu);
        ocelot_stream_encoder_destroy(st_enc0);

        /* Stateless with OCELOT_STREAM_FLAG_COMMITMENT matches stateful commitment bit-for-bit */
        st_flag = st_no_flag;
        st_flag.flags = OCELOT_STREAM_FLAG_COMMITMENT;
        CHECK(ocelot_stream_encoder_create(&st_flag, &alloc, NULL, &st_enc1) == OCELOT_OK);
        CHECK(ocelot_stream_encoder_ingest_batch(st_enc1, rkeys, 4u) == OCELOT_OK);
        CHECK(ocelot_stream_encoder_commitment(st_enc1, commit_stateless) == OCELOT_OK);
        CHECK(memcmp(commit_stateful, commit_stateless, 32u) == 0);
        ocelot_stream_encoder_destroy(st_enc1);

        dcfg = scfg;
        dcfg.remote_commitment_32 = commit_stateful;
        CHECK(ocelot_stream_decoder_create(&dcfg, &alloc, NULL, &sdec) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_local_batch(sdec, lkeys, 3u) == OCELOT_OK);
        CHECK(ocelot_stream_encoder_emit_cells(senc, 0u, 32u, frame, sizeof(frame), &flen) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(sdec, frame, flen) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_poll(sdec, UINT32_MAX, 1u, &prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 2u && prog.local_count == 1u);

        memcpy(bad_commit, commit_stateful, 32u);
        bad_commit[0] ^= 0x01u;
        dcfg.remote_commitment_32 = bad_commit;
        CHECK(ocelot_stream_decoder_reset(sdec, &dcfg, NULL, 1u) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(sdec, frame, flen) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_poll(sdec, UINT32_MAX, 1u, &prog) == OCELOT_CORRUPT);

        ocelot_stream_decoder_destroy(sdec);
        ocelot_stream_encoder_destroy(senc);
    }

    /* 3. KV & Page PUBLIC_SESSION enforcement + ocelot_kv_encoder_commitment + MULTISET int32 overflow */
    {
        ocelot_kv_config_t kcfg, kdec_cfg, mcfg;
        ocelot_kv_plan_t kplan;
        ocelot_page_config_t pcfg;
        ocelot_page_plan_t pplan;
        ocelot_kv_encoder_t *kenc = NULL, *menc = NULL;
        ocelot_kv_decoder_t *kdec = NULL, *mdec = NULL;
        uint8_t kcommit[32], kframe[4096];
        size_t kflen = 0u;
        ocelot_progress_t kprog;
        const uint64_t k1 = 1001ULL, k2 = 1002ULL;
        const uint8_t v1[16] = {1, 2, 3, 4};
        const uint8_t v2[16] = {5, 6, 7, 8};

        memset(&kcfg, 0, sizeof(kcfg));
        kcfg.key_bytes        = 8u;
        kcfg.mode             = (uint8_t)OCELOT_KV_MODE_MAP;
        kcfg.value_kind       = (uint8_t)OCELOT_KV_VALUE_FIXED;
        kcfg.value_slot_bytes = 16u;
        kcfg.max_records      = 32u;
        kcfg.max_cells        = 32u;
        kcfg.max_diff         = 16u;
        kcfg.session_id[0]    = 0x55u;
        /* NULL exporter_32 without PUBLIC_SESSION MUST fail closed with OCELOT_INVALID_INPUT */
        CHECK(ocelot_kv_plan(&kcfg, 1u, &kplan) == OCELOT_INVALID_INPUT);
        kcfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        CHECK(ocelot_kv_plan(&kcfg, 1u, &kplan) == OCELOT_OK);

        memset(&pcfg, 0, sizeof(pcfg));
        pcfg.page_bytes      = 4096u;
        pcfg.mode            = (uint8_t)OCELOT_PAGE_MODE_PATCH_1RTT;
        pcfg.max_pages       = 16u;
        pcfg.max_dirty_pages = 8u;
        pcfg.session_id[0]   = 0x66u;
        CHECK(ocelot_page_plan(&pcfg, 1u, &pplan) == OCELOT_INVALID_INPUT);
        pcfg.flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION;
        CHECK(ocelot_page_plan(&pcfg, 1u, &pplan) == OCELOT_OK);

        CHECK(ocelot_kv_encoder_create(&kcfg, &alloc, NULL, &kenc) == OCELOT_OK);
        CHECK(ocelot_kv_encoder_upsert(kenc, &k1, v1, 16u, 1) == OCELOT_OK);
        CHECK(ocelot_kv_encoder_upsert(kenc, &k2, v2, 16u, 1) == OCELOT_OK);
        CHECK(ocelot_kv_encoder_commitment(kenc, kcommit) == OCELOT_OK);

        kdec_cfg = kcfg;
        kdec_cfg.remote_commitment_32 = kcommit;
        CHECK(ocelot_kv_decoder_create(&kdec_cfg, &alloc, NULL, &kdec) == OCELOT_OK);
        CHECK(ocelot_kv_encoder_emit_cells(kenc, 0u, 32u, kframe, sizeof(kframe), &kflen) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_ingest_frame(kdec, kframe, kflen) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_poll(kdec, UINT32_MAX, &kprog) == OCELOT_OK);
        CHECK(kprog.kind == OCELOT_PROGRESS_VERIFIED && kprog.remote_count == 2u && kprog.local_count == 0u);
        ocelot_kv_decoder_destroy(kdec);
        ocelot_kv_encoder_destroy(kenc);

        /* MULTISET delta_multiplicity out of [INT32_MIN+1, INT32_MAX] -> sticky OCELOT_CAPACITY */
        memset(&mcfg, 0, sizeof(mcfg));
        mcfg.key_bytes     = 8u;
        mcfg.mode          = (uint8_t)OCELOT_KV_MODE_MULTISET;
        mcfg.flags         = (uint16_t)(OCELOT_KV_FLAG_PUBLIC_SESSION | OCELOT_KV_FLAG_COMMITMENT);
        mcfg.max_records   = 0u;
        mcfg.max_cells     = 16u;
        mcfg.max_diff      = 8u;
        mcfg.session_id[0] = 0x77u;
        CHECK(ocelot_kv_encoder_create(&mcfg, &alloc, NULL, &menc) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_create(&mcfg, &alloc, NULL, &mdec) == OCELOT_OK);
        {
            const int32_t mu_a = 2147483647; /* INT32_MAX */
            const int32_t mu_b = -10;
            ocelot_kv_batch_t eb, db;
            memset(&eb, 0, sizeof(eb));
            memset(&db, 0, sizeof(db));
            eb.keys = &k1; eb.multiplicities = &mu_a; eb.count = 1u;
            db.keys = &k1; db.multiplicities = &mu_b; db.count = 1u;
            CHECK(ocelot_kv_encoder_ingest_batch(menc, &eb) == OCELOT_OK);
            CHECK(ocelot_kv_encoder_commitment(menc, kcommit) == OCELOT_OK);
            CHECK(ocelot_kv_decoder_ingest_local_batch(mdec, &db) == OCELOT_OK);
            CHECK(ocelot_kv_encoder_emit_cells(menc, 0u, 16u, kframe, sizeof(kframe), &kflen) == OCELOT_OK);
            CHECK(ocelot_kv_decoder_ingest_frame(mdec, kframe, kflen) == OCELOT_OK);
            CHECK(ocelot_kv_decoder_poll(mdec, UINT32_MAX, &kprog) == OCELOT_CAPACITY);
        }
        ocelot_kv_decoder_destroy(mdec);
        ocelot_kv_encoder_destroy(menc);
    }

    CHECK(tracker.live_blocks == 0u);
    return 0;
}

int main(void) {
    ocelot_isa_t isa = OCELOT_ISA_PADDING;
    ocelot_stream_wire_header_t hdr, dec;
    uint8_t buf[64];
    size_t written = 0u, hbytes = 0u, i, j;

    /* 1. Exact wire struct sizes & offsets */
    CHECK(sizeof(ocelot_stream_wire_header_t) == 48u);
    CHECK(sizeof(ocelot_stream_wire_cont_header_t) == 20u);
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
    CHECK(offsetof(ocelot_stream_wire_cont_header_t, cell_start) == 8u);
    CHECK(offsetof(ocelot_stream_wire_cont_header_t, session_tag) == 12u);

    CHECK(ocelot_api_version() == OCELOT_API_VERSION);
    CHECK(ocelot_workspace_alignment() == OCELOT_WORKSPACE_ALIGNMENT);
    CHECK(strcmp(ocelot_status_string(OCELOT_OK), "OCELOT_OK") == 0);
    CHECK(ocelot_active_isa(OCELOT_ISA_SCALAR, &isa) == OCELOT_OK && isa == OCELOT_ISA_SCALAR);
    CHECK(ocelot_active_isa((ocelot_isa_t)77, &isa) == OCELOT_UNSUPPORTED_ISA && isa == OCELOT_ISA_SCALAR);

    /* 2. Anchor (48 B) & Continuation (20 B, 8 B session tag) Wire Header round-trip */
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic         = OCELOT_STREAM_WIRE_MAGIC_ANCHOR;
    hdr.version_major = OCELOT_STREAM_WIRE_MAJOR;
    hdr.version_minor = OCELOT_STREAM_WIRE_MINOR;
    hdr.profile       = 0x01u; /* PAIR3_21B */
    hdr.flags         = (uint8_t)(OCELOT_STREAM_WIRE_FLAG_PRF_AES128_MMO);
    hdr.cell_start    = 0u;
    hdr.cell_count    = 32u;
    for (i = 0u; i < 16u; ++i) hdr.session_id[i] = (uint8_t)(0x42u + i);
    hdr.vtc_sum128[0] = 0x99u;

    CHECK(ocelot_stream_wire_header_encode(&hdr, buf, sizeof(buf), &written) == OCELOT_OK);
    CHECK(written == 48u);
    CHECK(ocelot_stream_wire_header_decode(buf, written, &dec, &hbytes) == OCELOT_OK);
    CHECK(hbytes == 48u && dec.cell_count == 32u && memcmp(dec.session_id, hdr.session_id, 16u) == 0);

    hdr.magic      = OCELOT_STREAM_WIRE_MAGIC_CONT;
    hdr.cell_start = 32u;
    hdr.cell_count = 64u;
    CHECK(ocelot_stream_wire_header_encode(&hdr, buf, sizeof(buf), &written) == OCELOT_OK);
    CHECK(written == 20u);
    CHECK(ocelot_stream_wire_header_decode(buf, written, &dec, &hbytes) == OCELOT_OK);
    CHECK(hbytes == 20u && dec.cell_start == 32u && dec.cell_count == 64u);
    CHECK(memcmp(dec.session_id, hdr.session_id, 8u) == 0);

    /* 3. Unified negative wire header validation & zero-mutation checks */
    {
        ocelot_stream_wire_header_t bad = hdr;
        ocelot_stream_wire_header_t sentinel;
        size_t bad_hbytes = 777u;
        memset(&sentinel, 0xA5, sizeof(sentinel));

        bad.magic      = OCELOT_STREAM_WIRE_MAGIC_ANCHOR;
        bad.cell_start = 0u;
        bad.cell_count = 0u;
        CHECK(ocelot_stream_wire_header_encode(&bad, buf, sizeof(buf), &written) == OCELOT_INVALID_SIZE);

        bad.magic      = OCELOT_STREAM_WIRE_MAGIC_CONT;
        bad.cell_start = OCELOT_MAX_CELL;
        bad.cell_count = 2u;
        CHECK(ocelot_stream_wire_header_encode(&bad, buf, sizeof(buf), &written) == OCELOT_INVALID_SIZE);

        /* Wide-key (KEY256_PAIR3 = profile 6) PinSketch continuation rejected without mutating out-params */
        bad.profile    = 0x22u; /* KEY256_PAIR3 */
        bad.flags      = (uint8_t)OCELOT_STREAM_WIRE_FLAG_PINSKETCH_D32;
        bad.cell_start = 16u;
        bad.cell_count = 16u;
        CHECK(ocelot_stream_wire_header_encode(&bad, buf, sizeof(buf), &written) == OCELOT_UNSUPPORTED_FLAGS);
        memset(buf, 0, 20u);
        buf[0] = 0x4Fu; buf[1] = 0x43u; buf[2] = 0x4Cu; buf[3] = 0x43u; /* "OCLC" */
        buf[4] = 0x22u;
        buf[5] = (uint8_t)OCELOT_STREAM_WIRE_FLAG_PINSKETCH_D32;
        buf[6] = 16u; buf[7] = 0u;
        buf[8] = 16u; buf[9] = 0u; buf[10] = 0u; buf[11] = 0u;
        dec = sentinel;
        CHECK(ocelot_stream_wire_header_decode(buf, 20u, &dec, &bad_hbytes) == OCELOT_UNSUPPORTED_FLAGS);
        CHECK(memcmp(&dec, &sentinel, sizeof(sentinel)) == 0 && bad_hbytes == 777u);
    }

    if (test_ocelot_stream_c99_abi() != 0) return 1;
    if (test_ocelot_sync_c99_abi() != 0) return 1;
    if (test_ocelot_v21_c99_abi() != 0) return 1;

    for (i = 0u; i < 80u; ++i) {
        CHECK(g_ocelot_c99_abi_80[i] != NULL);
        for (j = i + 1u; j < 80u; ++j) {
            CHECK(g_ocelot_c99_abi_80[i] != g_ocelot_c99_abi_80[j]);
        }
    }
    printf("test_c99_abi: 80/80 OCELOT_2.0+OCELOT_2.1 symbols & wire header KATs PASS\n");
    return 0;
}
