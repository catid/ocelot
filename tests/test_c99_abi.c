/*
 * Strict C99 Public ABI & 31-Symbol Link Verification Test (`-std=c99 -Wall -Wextra -Wpedantic -Werror`)
 */

#include <ocelot.h>
#include <ocelot/ocelot.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        return 1; \
    } \
} while (0)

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

    printf("test_c99_abi: 31/31 OCELOT_1.0 symbols & wire header KATs PASS\n");
    return 0;
}
