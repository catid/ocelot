/*
 * Ocelot libFuzzer Harness — Wire Format Parser & All 51 OCELOT_1.0 + OCELOT_2.0 C99 ABI Exports
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "ocelot.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace {

struct ByteReader {
    const uint8_t* p;
    size_t rem;

    uint8_t u8() noexcept {
        if (rem == 0u) return 0u;
        const uint8_t v = *p++;
        --rem;
        return v;
    }

    uint16_t u16() noexcept {
        const uint16_t lo = u8();
        return static_cast<uint16_t>(lo | (static_cast<uint16_t>(u8()) << 8u));
    }

    uint32_t u32() noexcept {
        uint32_t v = 0u;
        for (uint32_t i = 0u; i < 4u; ++i) {
            v |= static_cast<uint32_t>(u8()) << (8u * i);
        }
        return v;
    }

    void bytes(void* dst, size_t n) noexcept {
        uint8_t* out = static_cast<uint8_t*>(dst);
        const size_t take = (n <= rem) ? n : rem;
        if (take > 0u) {
            std::memcpy(out, p, take);
            p += take;
            rem -= take;
        }
        if (take < n) {
            std::memset(out + take, 0, n - take);
        }
    }
};

static void sync_pool_dispatch(
    void* /*pool_ctx*/,
    uint32_t num_threads,
    ocelot_task_fn_t task_fn,
    void* task_ctx) {
    for (uint32_t tid = 0u; tid < num_threads; ++tid) {
        task_fn(task_ctx, tid, num_threads);
    }
}

/* Pre-sized 64-byte-aligned stack/static fuzz workspaces (0 heap allocations in hot loop) */
alignas(64) static uint8_t g_enc_arena[262144];
alignas(64) static uint8_t g_enc2_arena[262144];
alignas(64) static uint8_t g_mt_scratch[262144];
alignas(64) static uint8_t g_dec_arena[262144];
alignas(64) static uint8_t g_v2_enc_arena[2621440];
alignas(64) static uint8_t g_v2_enc2_arena[2621440];
alignas(64) static uint8_t g_v2_mt_scratch[4194304];
alignas(64) static uint8_t g_v2_dec_arena[5242880];
alignas(64) static uint8_t g_v2_frame1[131072];
alignas(64) static uint8_t g_v2_frame2[131072];

struct FuzzT5cCtx {
    const uint8_t* keys;
    uint32_t count;
};

static uint32_t fuzz_v2_lookup_cb(
    void* lookup_ctx,
    uint64_t h0_header64,
    void* out_keys32,
    uint32_t max_matches) noexcept
{
    const FuzzT5cCtx* db = static_cast<const FuzzT5cCtx*>(lookup_ctx);
    if (!db || !out_keys32 || max_matches == 0u) return 0u;
    uint8_t* dst = static_cast<uint8_t*>(out_keys32);
    uint32_t found = 0u;
    for (uint32_t i = 0u; i < db->count; ++i) {
        uint64_t h0 = 0u;
        std::memcpy(&h0, db->keys + static_cast<size_t>(i) * 32u, 8u);
        if (h0 == h0_header64) {
            if (found < max_matches) {
                std::memcpy(dst + static_cast<size_t>(found) * 32u, db->keys + static_cast<size_t>(i) * 32u, 32u);
            }
            ++found;
        }
    }
    return found;
}

static void fuzz_ocelot_v2_path(ByteReader& br, const uint8_t* raw_data, size_t raw_size) noexcept {
    ocelot_v2_wire_header_t v2_wh{};
    (void)ocelot_v2_wire_header_decode(raw_data, raw_size, &v2_wh);

    ocelot_v2_config_t cfg{};
    (void)ocelot_v2_config_init(&cfg, sizeof(cfg));

    const uint8_t sel = br.u8();
    static constexpr uint32_t kV2Profiles[4] = {
        OCELOT_V2_PROFILE_SLPB8,
        OCELOT_V2_PROFILE_T3_INDEXED46,
        OCELOT_V2_PROFILE_T5A_CYCLIC32,
        OCELOT_V2_PROFILE_T5C_LOOKUP32,
    };
    if ((sel & 7u) == 7u) {
        cfg.profile = br.u8();
    } else {
        cfg.profile = kV2Profiles[sel & 3u];
    }

    const uint8_t fl_byte = br.u8();
    if ((sel & 8u) != 0u) {
        cfg.flags = fl_byte;
    } else {
        uint32_t fl = 0u;
        if (fl_byte & 1u) fl |= OCELOT_V2_FLAG_JR_IRS;
        if (fl_byte & 2u) fl |= OCELOT_V2_FLAG_TWO_FLIGHT;
        cfg.flags = fl;
    }

    cfg.key_bytes = (cfg.profile == OCELOT_V2_PROFILE_T5A_CYCLIC32 ||
                     cfg.profile == OCELOT_V2_PROFILE_T5C_LOOKUP32) ? 32u : 8u;
    if ((sel & 0x10u) != 0u) {
        cfg.key_bytes = static_cast<uint32_t>(br.u8() & 63u);
    }

    cfg.isa_override = (fl_byte & 4u) ? static_cast<uint32_t>(br.u8() % 10u) : 0u;
    cfg.max_keys = (fl_byte & 8u) ? 0u : static_cast<uint32_t>(16u + (br.u8() % 48u));
    cfg.max_diff = ((sel & 0x20u) != 0u) ? static_cast<uint32_t>(997u + (br.u8() % 64u)) : static_cast<uint32_t>(4u + (br.u8() % 96u));
    cfg.exporter_bytes = (fl_byte & 0x10u) ? 32u : 0u;
    br.bytes(cfg.session_id, 16u);
    if (cfg.exporter_bytes == 32u) {
        br.bytes(cfg.channel_exporter, 32u);
    }

    size_t ews = 0u, dws = 0u, mtws = 0u, fb = 0u;
    const uint32_t n_thr = (fl_byte & 0x20u) ? 2u : 1u;
    if (ocelot_v2_encoder_workspace_bytes(&cfg, &ews) != OCELOT_OK) return;
    if (ocelot_v2_decoder_workspace_bytes(&cfg, &dws) != OCELOT_OK) return;
    if (ocelot_v2_encoder_mt_scratch_bytes(&cfg, n_thr, &mtws) != OCELOT_OK) return;
    if (ocelot_v2_frame_bytes_bound(&cfg, &fb) != OCELOT_OK) return;
    if (ews > sizeof(g_v2_enc_arena) || dws > sizeof(g_v2_dec_arena) || mtws > sizeof(g_v2_mt_scratch)) {
        return;
    }

    ocelot_v2_encoder_t* enc = nullptr;
    ocelot_v2_decoder_t* dec = nullptr;
    if (ocelot_v2_encoder_init(&cfg, g_v2_enc_arena, ews, &enc) != OCELOT_OK) return;
    if (ocelot_v2_decoder_init(&cfg, g_v2_dec_arena, dws, &dec) != OCELOT_OK) return;

    alignas(8) uint8_t rem_keys[24 * 32];
    alignas(8) uint8_t loc_keys[24 * 32];
    const uint32_t kb = cfg.key_bytes;
    const uint32_t n_rem = static_cast<uint32_t>(br.u8() % 20u);
    const uint32_t n_loc = static_cast<uint32_t>(br.u8() % 20u);
    br.bytes(rem_keys, static_cast<size_t>(n_rem) * kb);
    br.bytes(loc_keys, static_cast<size_t>(n_loc) * kb);

    FuzzT5cCtx db_ctx{loc_keys, n_loc};
    if (cfg.profile == OCELOT_V2_PROFILE_T5C_LOOKUP32 && (fl_byte & 0x40u) == 0u) {
        (void)ocelot_v2_decoder_set_lookup(dec, fuzz_v2_lookup_cb, &db_ctx);
    }

    if (n_thr > 1u) {
        (void)ocelot_v2_encoder_ingest_batch_mt(
            enc, rem_keys, n_rem, n_thr, sync_pool_dispatch, nullptr, g_v2_mt_scratch, mtws);
    } else {
        (void)ocelot_v2_encoder_ingest_batch(enc, rem_keys, n_rem);
    }

    if ((fl_byte & 0x80u) != 0u) {
        ocelot_v2_encoder_t* enc2 = nullptr;
        if (ocelot_v2_encoder_init(&cfg, g_v2_enc2_arena, ews, &enc2) == OCELOT_OK) {
            uint8_t extra_k[32];
            br.bytes(extra_k, kb);
            (void)ocelot_v2_encoder_ingest_batch(enc2, extra_k, 1u);
            (void)ocelot_v2_encoder_merge_partial(enc, enc2);
        }
    }

    (void)ocelot_v2_decoder_ingest_local_batch(dec, loc_keys, n_loc);

    const uint8_t plan = br.u8();
    uint8_t req_buf[64];
    size_t req_len = 0u;
    if ((plan & 1u) != 0u) {
        /* Raw fuzzer bytes directly into OC20 decoder & responder */
        (void)ocelot_v2_decoder_process_frame(dec, br.p, br.rem, req_buf, sizeof(req_buf), &req_len);
        size_t f2_raw = 0u;
        (void)ocelot_v2_encoder_respond(enc, br.p, br.rem, g_v2_frame2, sizeof(g_v2_frame2), &f2_raw);
    } else {
        size_t f1_len = 0u;
        const uint32_t tier = (plan & 2u) ? static_cast<uint32_t>(br.u8() % 10u) : OCELOT_V2_TIER_AUTO;
        if (ocelot_v2_encoder_emit_flight1(enc, tier, g_v2_frame1, sizeof(g_v2_frame1), &f1_len) == OCELOT_OK) {
            if (f1_len > 0u && (plan & 4u) != 0u && br.rem >= 2u) {
                const size_t idx = static_cast<size_t>(br.u16()) % f1_len;
                g_v2_frame1[idx] ^= static_cast<uint8_t>(br.u8() | 1u);
            }
            const ocelot_status_t st1 = ocelot_v2_decoder_process_frame(
                dec, g_v2_frame1, f1_len, req_buf, sizeof(req_buf), &req_len);
            if (st1 == OCELOT_NEED_MORE && req_len > 0u) {
                if ((plan & 8u) != 0u && br.rem >= 2u) {
                    req_buf[br.u8() % req_len] ^= static_cast<uint8_t>(br.u8() | 1u);
                }
                size_t f2_len = 0u;
                if (ocelot_v2_encoder_respond(
                        enc, req_buf, req_len, g_v2_frame2, sizeof(g_v2_frame2), &f2_len) == OCELOT_OK) {
                    if (f2_len > 0u && (plan & 0x10u) != 0u && br.rem >= 2u) {
                        const size_t idx2 = static_cast<size_t>(br.u16()) % f2_len;
                        g_v2_frame2[idx2] ^= static_cast<uint8_t>(br.u8() | 1u);
                    }
                    uint8_t req2_buf[64];
                    size_t req2_len = 0u;
                    const ocelot_status_t st2 = ocelot_v2_decoder_process_frame(
                        dec, g_v2_frame2, f2_len, req2_buf, sizeof(req2_buf), &req2_len);
                    if (st2 == OCELOT_NEED_MORE && req2_len > 0u) {
                        size_t f3_len = 0u;
                        if (ocelot_v2_encoder_respond(
                                enc, req2_buf, req2_len, g_v2_frame1, sizeof(g_v2_frame1), &f3_len) == OCELOT_OK) {
                            (void)ocelot_v2_decoder_process_frame(
                                dec, g_v2_frame1, f3_len, nullptr, 0u, nullptr);
                        }
                    }
                }
            }
        }
    }

    size_t out_rn = 0x7777u, out_ln = 0x8888u;
    const ocelot_status_t dc_st = ocelot_v2_decoder_diff_counts(dec, &out_rn, &out_ln);
    if (dc_st == OCELOT_OK) {
        uint8_t out_r[32 * 32], out_l[32 * 32];
        if (out_rn <= 32u && out_ln <= 32u) {
            if (ocelot_v2_decoder_extract_diff(dec, out_r, out_rn, out_l, out_ln) != OCELOT_OK) {
                __builtin_trap();
            }
            /* Every committed output MUST be strictly sorted (duplicate-free) and mutually disjoint! */
            for (size_t i = 1u; i < out_rn; ++i) {
                if (std::memcmp(out_r + (i - 1u) * kb, out_r + i * kb, kb) >= 0) __builtin_trap();
            }
            for (size_t i = 1u; i < out_ln; ++i) {
                if (std::memcmp(out_l + (i - 1u) * kb, out_l + i * kb, kb) >= 0) __builtin_trap();
            }
            for (size_t i = 0u; i < out_rn; ++i) {
                for (size_t j = 0u; j < out_ln; ++j) {
                    if (std::memcmp(out_r + i * kb, out_l + j * kb, kb) == 0) __builtin_trap();
                }
            }
        }
    } else {
        /* Failure output canaries MUST remain untouched! */
        if (out_rn != 0x7777u || out_ln != 0x8888u) __builtin_trap();
        uint8_t can_r[32], can_l[32];
        std::memset(can_r, 0xA5, sizeof(can_r));
        std::memset(can_l, 0x5A, sizeof(can_l));
        if (ocelot_v2_decoder_extract_diff(dec, can_r, 1u, can_l, 1u) == OCELOT_OK) __builtin_trap();
        for (size_t i = 0u; i < sizeof(can_r); ++i) {
            if (can_r[i] != 0xA5u || can_l[i] != 0x5Au) __builtin_trap();
        }
    }

    (void)ocelot_v2_encoder_reset(enc, (plan & 0x20u) ? &cfg : nullptr);
    (void)ocelot_v2_decoder_reset(dec, (plan & 0x40u) ? &cfg : nullptr);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data) return 0;

    /* 1. Version, ISA, alignment, status strings & raw wire header fuzzing */
    (void)ocelot_api_version();
    (void)ocelot_workspace_alignment();
    (void)ocelot_status_string(static_cast<ocelot_status_t>(size > 0u ? (data[0] % 28u) : 0u));

    ocelot_isa_t active = OCELOT_ISA_AUTO;
    (void)ocelot_active_isa(OCELOT_ISA_AUTO, &active);
    if (size > 1u) {
        (void)ocelot_active_isa(static_cast<ocelot_isa_t>(data[1] % 12u), &active);
    }


    ocelot_wire_header_t wh{};
    size_t wh_consumed = 0u;
    if (ocelot_wire_header_decode(data, size, &wh, &wh_consumed) == OCELOT_OK) {
        uint8_t enc_hdr[64];
        size_t enc_hdr_len = 0u;
        if (ocelot_wire_header_encode(&wh, enc_hdr, sizeof(enc_hdr), &enc_hdr_len) == OCELOT_OK) {
            ocelot_wire_header_t wh2{};
            size_t wh2_consumed = 0u;
            (void)ocelot_wire_header_decode(enc_hdr, enc_hdr_len, &wh2, &wh2_consumed);
        }
        size_t fb_est = 0u;
        (void)ocelot_frame_bytes_bound(
            static_cast<ocelot_profile_t>(wh.profile),
            wh.flags,
            wh.cell_start,
            wh.cell_count,
            &fb_est);
    }

    ocelot_v2_wire_header_t raw_v2_wh{};
    (void)ocelot_v2_wire_header_decode(data, size, &raw_v2_wh);
    if (size < 8u) return 0;
    ByteReader br{data, size};
    if ((data[0] & 0x80u) != 0u) {
        (void)br.u8();
        fuzz_ocelot_v2_path(br, data, size);
        return 0;
    }

    /* 2. Build bounded fuzzed ocelot_config_t (including occasional invalid fields to test validation) */
    ocelot_config_t cfg{};
    (void)ocelot_config_init(&cfg, sizeof(cfg));

    const uint8_t mode = br.u8();
    static constexpr ocelot_profile_t kProfiles[8] = {
        OCELOT_PROFILE_PAIR3_21B,
        OCELOT_PROFILE_PAIR3_20B,
        OCELOT_PROFILE_PAIR3_24B,
        OCELOT_PROFILE_SINGLETON_13B,
        OCELOT_PROFILE_SINGLETON_16B,
        OCELOT_PROFILE_KEY128_24B,
        OCELOT_PROFILE_KEY256_40B,
        OCELOT_PROFILE_KEY128_PAIR3,
    };
    if ((mode & 0x0Fu) == 0x0Fu) {
        cfg.profile = static_cast<ocelot_profile_t>(br.u8());
    } else if ((mode & 0x0Fu) == 0x0Eu) {
        cfg.profile = OCELOT_PROFILE_KEY256_PAIR3;
    } else {
        cfg.profile = kProfiles[mode & 7u];
    }

    const uint8_t raw_flags = br.u8();
    if ((mode & 0x10u) != 0u) {
        cfg.flags = raw_flags;
    } else {
        uint32_t fl = 0u;
        if (raw_flags & 1u) fl |= OCELOT_FLAG_S3_ESCAPE;
        if (raw_flags & 2u) fl |= OCELOT_FLAG_PINSKETCH_D32;
        if (raw_flags & 4u) fl |= OCELOT_FLAG_PRF_AES128_MMO;
        const uint32_t scheds[4] = {
            OCELOT_SCHED_AUTO, OCELOT_SCHED_BETA_120, OCELOT_SCHED_BETA_162, OCELOT_SCHED_HARMONIC
        };
        fl |= scheds[(raw_flags >> 3u) & 3u];
        cfg.flags = fl;
    }

    switch (cfg.profile) {
        case OCELOT_PROFILE_KEY128_24B:
        case OCELOT_PROFILE_KEY128_PAIR3:
            cfg.key_bytes = 16u;
            break;
        case OCELOT_PROFILE_KEY256_40B:
        case OCELOT_PROFILE_KEY256_PAIR3:
            cfg.key_bytes = 32u;
            break;
        default:
            cfg.key_bytes = ((raw_flags & 0x40u) != 0u) ? 4u : 8u;
            break;
    }
    if ((mode & 0x20u) != 0u) {
        cfg.key_bytes = br.u8() % 40u;
    }

    cfg.max_keys = (mode & 0x40u) ? 0u : static_cast<uint32_t>(br.u8() % 48u);
    cfg.max_cells = static_cast<uint32_t>((br.u8() % 96u) + 1u);
    cfg.max_diff = static_cast<uint32_t>((br.u8() % 24u) + 1u);
    (void)ocelot_recommended_max_diff(cfg.max_keys, cfg.key_bytes, static_cast<ocelot_profile_t>(cfg.profile));
    size_t ps_ews = 0u, ps_dws = 0u;
    (void)ocelot_pinsketch_workspace_bytes(&cfg, &ps_ews, &ps_dws);

    const uint8_t ext_sel = br.u8();
    if (ext_sel & 1u) {
        cfg.exporter_bytes = 32u;
        br.bytes(cfg.channel_exporter, 32u);
    }
    if (ext_sel & 2u) {
        cfg.commitment_bytes = 32u;
        br.bytes(cfg.remote_commitment, 32u);
    }
    br.bytes(cfg.session_id, 16u);

    size_t ews = 0u, dws = 0u, mtws = 0u;
    if (ocelot_encoder_workspace_bytes(&cfg, &ews) != OCELOT_OK || ews > sizeof(g_enc_arena)) {
        return 0;
    }
    if (ocelot_decoder_workspace_bytes(&cfg, &dws) != OCELOT_OK || dws > sizeof(g_dec_arena)) {
        return 0;
    }
    const uint32_t n_thr = static_cast<uint32_t>((ext_sel >> 2u) % 4u) + 1u;
    if (ocelot_encoder_mt_scratch_bytes(&cfg, n_thr, &mtws) != OCELOT_OK || mtws > sizeof(g_mt_scratch)) {
        return 0;
    }

    /* Poison small prefix with non-zero bytes to continuously fuzz uninitialized-arena invariants */
    std::memset(g_enc_arena, 0xDE, (ews < 1024u) ? ews : 1024u);
    std::memset(g_dec_arena, 0xDE, (dws < 1024u) ? dws : 1024u);

    /* Probe unaligned and undersized rejection paths */
    ocelot_encoder_t* enc = nullptr;
    ocelot_decoder_t* dec = nullptr;
    (void)ocelot_encoder_init(&cfg, g_enc_arena + 1, ews - 1u, &enc);
    if (ews > 0u) (void)ocelot_encoder_init(&cfg, g_enc_arena, ews - 1u, &enc);

    if (ocelot_encoder_init(&cfg, g_enc_arena, ews, &enc) != OCELOT_OK) return 0;

    /* 3. Feed fuzzed remote & local keys across batch, MT batch, add_key, remove_key, and merge_partial */
    uint8_t rem_keys[32 * 32];
    uint8_t loc_keys[32 * 32];
    const uint32_t kb = cfg.key_bytes;
    const uint32_t n_rem = static_cast<uint32_t>(br.u8() % 20u);
    const uint32_t n_loc = static_cast<uint32_t>(br.u8() % 20u);
    br.bytes(rem_keys, static_cast<size_t>(n_rem) * kb);
    br.bytes(loc_keys, static_cast<size_t>(n_loc) * kb);

    if ((ext_sel & 0x10u) != 0u && n_thr > 1u) {
        (void)ocelot_encoder_ingest_batch_mt(
            enc, rem_keys, n_rem, n_thr, sync_pool_dispatch, nullptr, g_mt_scratch, mtws);
    } else {
        (void)ocelot_encoder_ingest_batch(enc, rem_keys, n_rem);
    }

    if (cfg.max_keys > 0u && n_rem > 0u) {
        if (ext_sel & 0x20u) {
            (void)ocelot_encoder_remove_key(enc, rem_keys);
        }
        if (ext_sel & 0x40u) {
            uint8_t extra_key[32];
            br.bytes(extra_key, kb);
            (void)ocelot_encoder_add_key(enc, extra_key);
        }
    }

    if ((ext_sel & 0x80u) != 0u) {
        ocelot_encoder_t* enc2 = nullptr;
        if (ocelot_encoder_init(&cfg, g_enc2_arena, ews, &enc2) == OCELOT_OK) {
            uint8_t merge_key[32];
            br.bytes(merge_key, kb);
            (void)ocelot_encoder_ingest_batch(enc2, merge_key, 1u);
            (void)ocelot_encoder_merge_partial(enc, enc2);
        }
    }

    /* Initialize decoder with fuzzed commitment_bytes (0 or 32) and ingest local key set */
    if (ocelot_decoder_init(&cfg, g_dec_arena, dws, &dec) != OCELOT_OK) return 0;
    (void)ocelot_decoder_ingest_local_batch(dec, loc_keys, n_loc);

    /* 4. Emit Packet-0 / continuation frames, optionally mutate bytes with remaining fuzz stream, and decode */
    uint8_t frame_buf[8192];
    size_t frame_len = 0u;
    const uint8_t decode_plan = br.u8();

    if ((decode_plan & 1u) != 0u) {
        /* Raw fuzzer frame directly into ocelot_decoder_ingest_remote_frame */
        (void)ocelot_decoder_ingest_remote_frame(dec, br.p, br.rem);
    } else {
        const uint32_t c0 = (cfg.max_cells > 2u && (decode_plan & 2u) != 0u) ? 1u : cfg.max_cells;
        if ((decode_plan & 4u) != 0u) {
            (void)ocelot_encoder_emit_packet0(enc, frame_buf, sizeof(frame_buf), &frame_len);
        } else {
            (void)ocelot_encoder_emit_cells(enc, 0u, c0, frame_buf, sizeof(frame_buf), &frame_len);
        }
        if (frame_len > 0u && (decode_plan & 8u) != 0u && br.rem >= 2u) {
            const size_t mut_idx = (br.rem >= 3u)
                                       ? (static_cast<size_t>(br.u16()) % frame_len)
                                       : (static_cast<size_t>(br.u8()) % frame_len);
            frame_buf[mut_idx] ^= static_cast<uint8_t>(br.u8() | 1u);
        }
        (void)ocelot_decoder_ingest_remote_frame(dec, frame_buf, frame_len);
    }

    (void)ocelot_decoder_try_packet0(dec);

    const uint32_t budget = (decode_plan & 0x10u) ? 1u : UINT32_MAX;
    for (uint32_t step = 0u; step < 32u; ++step) {
        const ocelot_status_t st = ocelot_decoder_step_peel(dec, budget);
        if (st != OCELOT_MORE_WORK) break;
    }

    if ((decode_plan & 0x20u) != 0u && cfg.max_cells > 1u) {
        size_t cont_len = 0u;
        if (ocelot_encoder_emit_cells(
                enc, 1u, cfg.max_cells - 1u, frame_buf, sizeof(frame_buf), &cont_len) == OCELOT_OK) {
            (void)ocelot_decoder_ingest_remote_frame(dec, frame_buf, cont_len);
            for (uint32_t step = 0u; step < 64u; ++step) {
                if (ocelot_decoder_step_peel(dec, budget) != OCELOT_MORE_WORK) break;
            }
        }
    }

    (void)ocelot_decoder_try_s3_escape(dec);

    size_t out_rem_n = 0u, out_loc_n = 0u;
    if (ocelot_decoder_diff_counts(dec, &out_rem_n, &out_loc_n) == OCELOT_OK) {
        uint8_t out_rem[32 * 32];
        uint8_t out_loc[32 * 32];
        if (out_rem_n <= 32u && out_loc_n <= 32u) {
            (void)ocelot_decoder_extract_diff(dec, out_rem, out_rem_n, out_loc, out_loc_n);
        }
    }

    /* 5. Exercise encoder_reset and decoder_reset (both keep_keys=0 and keep_keys=1) */
    const int keep = (cfg.max_keys > 0u && (decode_plan & 0x40u) != 0u) ? 1 : 0;
    (void)ocelot_encoder_reset(enc, &cfg, keep);
    (void)ocelot_decoder_reset(dec, &cfg, keep);

    return 0;
}
