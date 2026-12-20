/*
 * Ocelot libFuzzer Harness — Wire Format Parser & All 59 OCELOT_1.0 + OCELOT_2.0 C99 ABI Exports
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "ocelot.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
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

/* Pre-sized 64-byte-aligned static fuzz workspaces (0 heap allocations in hot loop; R3-P2-08 sized for full 10K max_diff=2500 T5A/T5C!) */
alignas(64) static uint8_t g_enc_arena[2097152];
alignas(64) static uint8_t g_enc2_arena[2097152];
alignas(64) static uint8_t g_mt_scratch[2097152];
alignas(64) static uint8_t g_dec_arena[2097152];
alignas(64) static uint8_t g_v1_frame[65536];
alignas(64) static uint8_t g_v2_enc_arena[8388608];
alignas(64) static uint8_t g_v2_enc2_arena[8388608];
alignas(64) static uint8_t g_v2_mt_scratch[16777216];
alignas(64) static uint8_t g_v2_dec_arena[33554432];
alignas(64) static uint8_t g_v2_frame1[524288];
alignas(64) static uint8_t g_v2_frame2[524288];
static constexpr uint32_t kFuzzMaxSynthKeys = 1280u;
static constexpr size_t kFuzzMaxExtractDiffs = 10000u;
alignas(64) static uint8_t g_fuzz_rem_keys[kFuzzMaxSynthKeys * 32u];
alignas(64) static uint8_t g_fuzz_loc_keys[kFuzzMaxSynthKeys * 32u];
alignas(64) static uint8_t g_fuzz_exp_rem[kFuzzMaxSynthKeys * 32u];
alignas(64) static uint8_t g_fuzz_exp_loc[kFuzzMaxSynthKeys * 32u];
alignas(64) static uint8_t g_fuzz_out_rem[kFuzzMaxExtractDiffs * 32u];
alignas(64) static uint8_t g_fuzz_out_loc[kFuzzMaxExtractDiffs * 32u];
alignas(64) static uint8_t g_fuzz_small_r[kFuzzMaxExtractDiffs * 32u];
alignas(64) static uint8_t g_fuzz_small_l[kFuzzMaxExtractDiffs * 32u];

struct Key32 {
    uint8_t b[32];
};

static bool key_less(const Key32& a, const Key32& b, uint32_t kb) noexcept {
    return std::memcmp(a.b, b.b, kb) < 0;
}

static bool key_eq(const Key32& a, const Key32& b, uint32_t kb) noexcept {
    return std::memcmp(a.b, b.b, kb) == 0;
}

/* Sorts keys, checks strict uniqueness, and computes exact sorted directional set differences */
static void compute_directional_oracle(
    const uint8_t* rem_raw,
    uint32_t n_rem,
    const uint8_t* loc_raw,
    uint32_t n_loc,
    uint32_t kb,
    bool& all_unique_out,
    uint8_t* exp_rem_out,
    size_t& exp_rn_out,
    uint8_t* exp_loc_out,
    size_t& exp_ln_out) noexcept
{
    static Key32 r_arr[kFuzzMaxSynthKeys], l_arr[kFuzzMaxSynthKeys];
    for (uint32_t i = 0u; i < n_rem; ++i) {
        std::memset(r_arr[i].b, 0, 32u);
        std::memcpy(r_arr[i].b, rem_raw + static_cast<size_t>(i) * kb, kb);
    }
    for (uint32_t i = 0u; i < n_loc; ++i) {
        std::memset(l_arr[i].b, 0, 32u);
        std::memcpy(l_arr[i].b, loc_raw + static_cast<size_t>(i) * kb, kb);
    }
    std::sort(r_arr, r_arr + n_rem, [kb](const Key32& a, const Key32& b) { return key_less(a, b, kb); });
    std::sort(l_arr, l_arr + n_loc, [kb](const Key32& a, const Key32& b) { return key_less(a, b, kb); });
    all_unique_out = true;
    for (uint32_t i = 1u; i < n_rem; ++i) {
        if (key_eq(r_arr[i - 1u], r_arr[i], kb)) all_unique_out = false;
    }
    for (uint32_t i = 1u; i < n_loc; ++i) {
        if (key_eq(l_arr[i - 1u], l_arr[i], kb)) all_unique_out = false;
    }

    size_t ri = 0u, li = 0u, rn = 0u, ln = 0u;
    while (ri < n_rem && li < n_loc) {
        const int cmp = std::memcmp(r_arr[ri].b, l_arr[li].b, kb);
        if (cmp < 0) {
            std::memcpy(exp_rem_out + rn * kb, r_arr[ri].b, kb);
            ++rn;
            ++ri;
        } else if (cmp > 0) {
            std::memcpy(exp_loc_out + ln * kb, l_arr[li].b, kb);
            ++ln;
            ++li;
        } else {
            ++ri;
            ++li;
        }
    }
    while (ri < n_rem) {
        std::memcpy(exp_rem_out + rn * kb, r_arr[ri].b, kb);
        ++rn;
        ++ri;
    }
    while (li < n_loc) {
        std::memcpy(exp_loc_out + ln * kb, l_arr[li].b, kb);
        ++ln;
        ++li;
    }
    exp_rn_out = rn;
    exp_ln_out = ln;
}

/* Fills deterministic unique keys mixed with fuzzer entropy so short inputs still reach >32 diffs and 10K profiles */
static void synthesize_key_set(
    ByteReader& br,
    uint64_t seed_base,
    uint32_t count,
    uint32_t kb,
    uint8_t* dst,
    bool force_distinct) noexcept
{
    uint64_t st = seed_base ^ (static_cast<uint64_t>(br.u32()) << 17u) ^ 0x9E3779B97F4A7C15ULL;
    for (uint32_t i = 0u; i < count; ++i) {
        uint8_t raw[32]{};
        if (!force_distinct && br.rem >= kb) {
            br.bytes(raw, kb);
        } else {
            st += 0x9E3779B97F4A7C15ULL;
            uint64_t z = st;
            z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
            z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
            z ^= (z >> 31u);
            if (br.rem > 0u) z ^= static_cast<uint64_t>(br.u8()) << ((i & 7u) * 8u);
            /* Tag low 16 bits with 4-bit pool domain + 12-bit index (up to 4,095 distinct keys/pool, preserving uniform high bits) */
            const uint64_t dom4 = (seed_base >> 48u) & 0xFULL;
            const uint64_t tag16 = (dom4 << 12u) | (static_cast<uint64_t>(i + 1u) & 0x0FFFULL);
            const uint64_t w0 = force_distinct ? ((z & ~0xFFFFULL) | tag16) : z;
            std::memcpy(raw, &w0, (kb < 8u) ? kb : 8u);
            for (uint32_t w = 1u; w * 8u < kb; ++w) {
                uint64_t wn = w0 * (0xD6E8FEB86659FD93ULL + w * 2ULL) + (static_cast<uint64_t>(i) << 9u) + w;
                std::memcpy(raw + w * 8u, &wn, 8u);
            }
            if (kb == 4u && force_distinct) {
                const uint32_t w32 = static_cast<uint32_t>((z & ~0xFFFFULL) | tag16);
                std::memcpy(raw, &w32, 4u);
            }
        }
        std::memcpy(dst + static_cast<size_t>(i) * kb, raw, kb);
    }
}

struct FuzzT5cCtx {
    const uint8_t* keys;
    uint32_t count;
    bool inject_error;
};

static uint32_t fuzz_v2_lookup_cb(
    void* lookup_ctx,
    uint64_t h0_header64,
    void* out_keys32,
    uint32_t max_matches) noexcept
{
    const FuzzT5cCtx* db = static_cast<const FuzzT5cCtx*>(lookup_ctx);
    if (!db || !out_keys32 || max_matches == 0u) return 0u;
    if (db->inject_error) return OCELOT_SYNC_LOOKUP_ERROR;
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
    ocelot_sync_wire_header_t v2_wh{};
    (void)ocelot_sync_wire_header_decode(raw_data, raw_size, &v2_wh);

    ocelot_sync_config_t cfg{};
    (void)ocelot_sync_config_init(&cfg, sizeof(cfg));

    const uint8_t sel = br.u8();
    static constexpr uint32_t kV2Profiles[4] = {
        OCELOT_SYNC_PROFILE_SLPB8,
        OCELOT_SYNC_PROFILE_INDEXED46,
        OCELOT_SYNC_PROFILE_CYCLIC32,
        OCELOT_SYNC_PROFILE_LOOKUP32,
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
        if (fl_byte & 1u) fl |= OCELOT_SYNC_FLAG_JR_IRS;
        if (fl_byte & 2u) fl |= OCELOT_SYNC_FLAG_TWO_FLIGHT;
        cfg.flags = fl;
    }

    cfg.key_bytes = (cfg.profile == OCELOT_SYNC_PROFILE_CYCLIC32 ||
                     cfg.profile == OCELOT_SYNC_PROFILE_LOOKUP32) ? 32u : 8u;
    if ((sel & 0x10u) != 0u) {
        cfg.key_bytes = static_cast<uint32_t>(br.u8() & 63u);
    }

    const bool large_tier = ((sel & 0x20u) != 0u);
    const bool deep_count = ((sel & 0x40u) != 0u);

    cfg.isa_override = (fl_byte & 4u) ? static_cast<uint32_t>(br.u8() % 10u) : 0u;
    if (large_tier) {
        cfg.max_diff = static_cast<uint32_t>(997u + (br.u16() % 1504u)); /* 997..2500 */
    } else if (deep_count) {
        cfg.max_diff = static_cast<uint32_t>(96u + (br.u8() % 160u)); /* 96..255 (>32 diffs!) */
    } else {
        cfg.max_diff = static_cast<uint32_t>(8u + (br.u8() % 96u));
    }
    const bool full_10k_scale = (large_tier && deep_count);
    cfg.max_keys = (fl_byte & 8u) ? 0u : (full_10k_scale ? 2048u : 256u);
    if (full_10k_scale && cfg.max_diff < 1200u) {
        cfg.max_diff = 1200u; /* > 996 so 1-RTT uses 10K tier and 2-Flight exercises genuine 10K escalation! */
    }
    cfg.exporter_bytes = (fl_byte & 0x10u) ? 32u : 0u;
    br.bytes(cfg.session_id, 16u);
    if (cfg.exporter_bytes == 32u) {
        br.bytes(cfg.channel_exporter, 32u);
    }

    const bool require_10k_seed_env = []() noexcept -> bool {
        const char* ev = std::getenv("OCELOT_FUZZ_REQUIRE_10K_SEED");
        return ev != nullptr && ev[0] == '1' && ev[1] == '\0';
    }();
    const bool valid_10k_cfg =
        full_10k_scale && ((sel & 0x18u) == 0u) && ((sel & 7u) < 4u) && ((fl_byte & 4u) == 0u) &&
        (cfg.profile != OCELOT_SYNC_PROFILE_INDEXED46 || cfg.max_keys > 0u);
    if (require_10k_seed_env && !valid_10k_cfg) __builtin_trap();
    size_t ews = 0u, dws = 0u, mtws = 0u, fb = 0u;
    const uint32_t n_thr = (fl_byte & 0x20u) ? 2u : 1u;
    if (ocelot_sync_encoder_workspace_bytes(&cfg, &ews) != OCELOT_OK) { if (valid_10k_cfg) __builtin_trap(); return; }
    if (ocelot_sync_decoder_workspace_bytes(&cfg, &dws) != OCELOT_OK) { if (valid_10k_cfg) __builtin_trap(); return; }
    if (ocelot_sync_encoder_mt_scratch_bytes(&cfg, n_thr, &mtws) != OCELOT_OK) { if (valid_10k_cfg) __builtin_trap(); return; }
    if (ocelot_sync_frame_bytes_bound(&cfg, &fb) != OCELOT_OK) { if (valid_10k_cfg) __builtin_trap(); return; }
    if (ews > sizeof(g_v2_enc_arena) || dws > sizeof(g_v2_dec_arena) ||
        mtws > sizeof(g_v2_mt_scratch) || fb > sizeof(g_v2_frame1)) {
        if (valid_10k_cfg) __builtin_trap();
        return;
    }

    ocelot_sync_encoder_t* enc = nullptr;
    ocelot_sync_decoder_t* dec = nullptr;
    if (ocelot_sync_encoder_init(&cfg, g_v2_enc_arena, ews, &enc) != OCELOT_OK) { if (valid_10k_cfg) __builtin_trap(); return; }
    if (ocelot_sync_decoder_init(&cfg, g_v2_dec_arena, dws, &dec) != OCELOT_OK) { if (valid_10k_cfg) __builtin_trap(); return; }

    const uint8_t plan = br.u8();
    const bool clean_valid_exchange = ((plan & 0x1Fu) == 0u);
    /* R5-P2-08: Canonical 10K valid seeds MUST execute setup, emission, processing, and 2-Flight escalation cleanly! */
    const bool must_complete_10k =
        valid_10k_cfg && clean_valid_exchange && ((fl_byte & 0xC0u) == 0u) && (br.rem >= 3u);
    if (require_10k_seed_env && !must_complete_10k) __builtin_trap();

    uint8_t* const rem_keys = g_fuzz_rem_keys;
    uint8_t* const loc_keys = g_fuzz_loc_keys;
    const uint32_t kb = cfg.key_bytes;
    uint32_t n_shared = 0u, n_rem_only = 0u, n_loc_only = 0u;
    if (full_10k_scale) {
        n_shared = static_cast<uint32_t>(16u + (br.u8() % 16u));
        n_rem_only = static_cast<uint32_t>(520u + (br.u8() % 60u)); /* 1,040..1,158 total diffs (> 996 & > 320!) */
        n_loc_only = static_cast<uint32_t>(520u + (br.u8() % 60u));
    } else if (deep_count || large_tier) {
        n_shared = static_cast<uint32_t>(8u + (br.u8() % 24u));
        n_rem_only = static_cast<uint32_t>(20u + (br.u8() % 36u));
        n_loc_only = static_cast<uint32_t>(20u + (br.u8() % 36u));
    } else {
        n_shared = static_cast<uint32_t>(br.u8() % 12u);
        n_rem_only = static_cast<uint32_t>(br.u8() % 20u);
        n_loc_only = static_cast<uint32_t>(br.u8() % 20u);
    }
    uint32_t n_rem = n_shared + n_rem_only;
    uint32_t n_loc = n_shared + n_loc_only;

    uint8_t shared_pool[32 * 32];
    synthesize_key_set(br, 0x0001000000000000ULL, n_shared, kb, shared_pool, clean_valid_exchange);
    std::memcpy(rem_keys, shared_pool, static_cast<size_t>(n_shared) * kb);
    std::memcpy(loc_keys, shared_pool, static_cast<size_t>(n_shared) * kb);
    synthesize_key_set(
        br, 0x0002000000000000ULL, n_rem_only, kb,
        rem_keys + static_cast<size_t>(n_shared) * kb, clean_valid_exchange);
    synthesize_key_set(
        br, 0x0003000000000000ULL, n_loc_only, kb,
        loc_keys + static_cast<size_t>(n_shared) * kb, clean_valid_exchange);

    const bool cb_err_mode = (!clean_valid_exchange && (fl_byte & 0x40u) != 0u && (plan & 0x80u) != 0u);
    const bool cb_registered = (cfg.profile == OCELOT_SYNC_PROFILE_LOOKUP32 &&
                                (clean_valid_exchange || (fl_byte & 0x40u) == 0u || cb_err_mode));
    FuzzT5cCtx db_ctx{loc_keys, n_loc, cb_err_mode};
    if (cb_registered) {
        (void)ocelot_sync_decoder_set_lookup(dec, fuzz_v2_lookup_cb, &db_ctx);
    }

    ocelot_status_t ing_r_st = OCELOT_OK;
    if (n_thr > 1u) {
        ing_r_st = ocelot_sync_encoder_ingest_batch_mt(
            enc, rem_keys, n_rem, n_thr, sync_pool_dispatch, nullptr, g_v2_mt_scratch, mtws);
    } else {
        ing_r_st = ocelot_sync_encoder_ingest_batch(enc, rem_keys, n_rem);
    }

    if ((fl_byte & 0x80u) != 0u && n_rem + 1u < kFuzzMaxSynthKeys) {
        ocelot_sync_encoder_t* enc2 = nullptr;
        if (ocelot_sync_encoder_init(&cfg, g_v2_enc2_arena, ews, &enc2) == OCELOT_OK) {
            uint8_t extra_k[32];
            synthesize_key_set(br, 0x0004000000000000ULL, 1u, kb, extra_k, clean_valid_exchange);
            if (ocelot_sync_encoder_ingest_batch(enc2, extra_k, 1u) == OCELOT_OK &&
                ocelot_sync_encoder_merge_partial(enc, enc2) == OCELOT_OK) {
                std::memcpy(rem_keys + static_cast<size_t>(n_rem) * kb, extra_k, kb);
                ++n_rem;
            }
        }
    }

    const ocelot_status_t ing_l_st = ocelot_sync_decoder_ingest_local_batch(dec, loc_keys, n_loc);

    bool all_unique = false;
    uint8_t* const exp_rem = g_fuzz_exp_rem;
    uint8_t* const exp_loc = g_fuzz_exp_loc;
    size_t exp_rn = 0u, exp_ln = 0u;
    compute_directional_oracle(rem_keys, n_rem, loc_keys, n_loc, kb, all_unique, exp_rem, exp_rn, exp_loc, exp_ln);

    uint8_t req_buf[64];
    size_t req_len = 0u;
    bool untampered_ran = false;
    ocelot_status_t final_proc_st = OCELOT_BAD_STATE;

    if ((plan & 1u) != 0u) {
        /* Raw fuzzer bytes directly into OC20 decoder & responder */
        (void)ocelot_sync_decoder_process_frame(dec, br.p, br.rem, req_buf, sizeof(req_buf), &req_len);
        size_t f2_raw = 0u;
        (void)ocelot_sync_encoder_respond(enc, br.p, br.rem, g_v2_frame2, sizeof(g_v2_frame2), &f2_raw);
    } else {
        size_t f1_len = 0u;
        const uint32_t tier = (!clean_valid_exchange && (plan & 2u) != 0u)
                                  ? static_cast<uint32_t>(br.u8() % 10u)
                                  : OCELOT_SYNC_TIER_AUTO;
        if (must_complete_10k) {
            if (ing_r_st != OCELOT_OK || ing_l_st != OCELOT_OK || !all_unique ||
                (exp_rn + exp_ln) <= 996u || (exp_rn + exp_ln) > cfg.max_diff ||
                exp_rn > kFuzzMaxExtractDiffs || exp_ln > kFuzzMaxExtractDiffs) {
                __builtin_trap();
            }
        }
        if (ocelot_sync_encoder_emit_flight1(enc, tier, g_v2_frame1, sizeof(g_v2_frame1), &f1_len) == OCELOT_OK) {
            bool tampered = false;
            if (!clean_valid_exchange && f1_len > 0u && (plan & 4u) != 0u && br.rem >= 2u) {
                const size_t idx = static_cast<size_t>(br.u16()) % f1_len;
                g_v2_frame1[idx] ^= static_cast<uint8_t>(br.u8() | 1u);
                tampered = true;
            }
            uint32_t sender_frames = 1u;
            const ocelot_status_t st1 = ocelot_sync_decoder_process_frame(
                dec, g_v2_frame1, f1_len, req_buf, sizeof(req_buf), &req_len);
            final_proc_st = st1;
            if (must_complete_10k) {
                if ((cfg.flags & OCELOT_SYNC_FLAG_TWO_FLIGHT) != 0u) {
                    if (st1 != OCELOT_NEED_MORE || req_len != OCELOT_SYNC_WIRE_REQ16_BYTES ||
                        (req_buf[5u] & OCELOT_SYNC_REQ_FLAG_NEED_10K) == 0u) {
                        __builtin_trap();
                    }
                } else if (st1 != OCELOT_OK) {
                    __builtin_trap();
                }
            }
            if (st1 == OCELOT_NEED_MORE && req_len > 0u) {
                if (!clean_valid_exchange && (plan & 8u) != 0u && br.rem >= 2u) {
                    req_buf[br.u8() % req_len] ^= static_cast<uint8_t>(br.u8() | 1u);
                    tampered = true;
                }
                size_t f2_len = 0u;
                if (ocelot_sync_encoder_respond(
                        enc, req_buf, req_len, g_v2_frame2, sizeof(g_v2_frame2), &f2_len) == OCELOT_OK) {
                    ++sender_frames;
                    if (!clean_valid_exchange && f2_len > 0u && (plan & 0x10u) != 0u && br.rem >= 2u) {
                        const size_t idx2 = static_cast<size_t>(br.u16()) % f2_len;
                        g_v2_frame2[idx2] ^= static_cast<uint8_t>(br.u8() | 1u);
                        tampered = true;
                    }
                    /* R2-P2-13: Strictly at most 2 sender frames; never emit a 3rd sender frame! */
                    uint8_t req2_buf[64];
                    size_t req2_len = 0x55AAu;
                    final_proc_st = ocelot_sync_decoder_process_frame(
                        dec, g_v2_frame2, f2_len, req2_buf, sizeof(req2_buf), &req2_len);
                } else if (must_complete_10k) {
                    __builtin_trap();
                }
            }
            if (sender_frames > 2u) __builtin_trap();
            if (must_complete_10k &&
                (((cfg.flags & OCELOT_SYNC_FLAG_TWO_FLIGHT) != 0u) ? (sender_frames != 2u) : (sender_frames != 1u))) {
                __builtin_trap();
            }
            untampered_ran = (!tampered && tier == OCELOT_SYNC_TIER_AUTO && !cb_err_mode &&
                              (cfg.profile != OCELOT_SYNC_PROFILE_LOOKUP32 || cb_registered) &&
                              ing_r_st == OCELOT_OK && ing_l_st == OCELOT_OK && all_unique &&
                              (exp_rn + exp_ln) <= cfg.max_diff);
        } else if (must_complete_10k) {
            __builtin_trap();
        }
        if (must_complete_10k && !untampered_ran) __builtin_trap();
    }

    size_t out_rn = 0x7777u, out_ln = 0x8888u;
    const ocelot_status_t dc_st = ocelot_sync_decoder_diff_counts(dec, &out_rn, &out_ln);
    if (untampered_ran) {
        /* Valid within-budget untampered exchange MUST succeed in <= 2 sender frames! */
        if (final_proc_st != OCELOT_OK || dc_st != OCELOT_OK) __builtin_trap();
    }
    if (dc_st == OCELOT_OK) {
        /* R4-P2-06: Uncapped extraction & full directional verification across ALL 0..10,000 outputs! */
        if (out_rn > kFuzzMaxExtractDiffs || out_ln > kFuzzMaxExtractDiffs ||
            out_rn + out_ln > cfg.max_diff) {
            __builtin_trap();
        }
        uint8_t* const out_r = g_fuzz_out_rem;
        uint8_t* const out_l = g_fuzz_out_loc;
        uint8_t* const small_r = g_fuzz_small_r;
        uint8_t* const small_l = g_fuzz_small_l;
        const size_t check_r_bytes = ((out_rn > 0u) ? out_rn : 1u) * kb;
        const size_t check_l_bytes = ((out_ln > 0u) ? out_ln : 1u) * kb;
        if (out_rn > 0u) {
            std::memset(small_r, 0xC3, check_r_bytes);
            std::memset(small_l, 0x3C, check_l_bytes);
            if (ocelot_sync_decoder_extract_diff(dec, small_r, out_rn - 1u, small_l, out_ln) != OCELOT_BUFFER_TOO_SMALL) {
                __builtin_trap();
            }
            for (size_t bi = 0u; bi < check_r_bytes; ++bi) {
                if (small_r[bi] != 0xC3u) __builtin_trap();
            }
            for (size_t bi = 0u; bi < check_l_bytes; ++bi) {
                if (small_l[bi] != 0x3Cu) __builtin_trap();
            }
        }
        if (out_ln > 0u) {
            std::memset(small_r, 0xC3, check_r_bytes);
            std::memset(small_l, 0x3C, check_l_bytes);
            if (ocelot_sync_decoder_extract_diff(dec, small_r, out_rn, small_l, out_ln - 1u) != OCELOT_BUFFER_TOO_SMALL) {
                __builtin_trap();
            }
            for (size_t bi = 0u; bi < check_r_bytes; ++bi) {
                if (small_r[bi] != 0xC3u) __builtin_trap();
            }
            for (size_t bi = 0u; bi < check_l_bytes; ++bi) {
                if (small_l[bi] != 0x3Cu) __builtin_trap();
            }
        }
        if (ocelot_sync_decoder_extract_diff(dec, out_r, out_rn, out_l, out_ln) != OCELOT_OK) {
            __builtin_trap();
        }
        /* Every committed output MUST be strictly sorted (duplicate-free) and mutually disjoint! */
        for (size_t i = 1u; i < out_rn; ++i) {
            if (std::memcmp(out_r + (i - 1u) * kb, out_r + i * kb, kb) >= 0) __builtin_trap();
        }
        for (size_t i = 1u; i < out_ln; ++i) {
            if (std::memcmp(out_l + (i - 1u) * kb, out_l + i * kb, kb) >= 0) __builtin_trap();
        }
        size_t ri = 0u, li = 0u;
        while (ri < out_rn && li < out_ln) {
            const int c = std::memcmp(out_r + ri * kb, out_l + li * kb, kb);
            if (c == 0) __builtin_trap();
            if (c < 0) ++ri; else ++li;
        }
        if (untampered_ran) {
            if (out_rn != exp_rn || out_ln != exp_ln) __builtin_trap();
            if (out_rn > 0u && std::memcmp(out_r, exp_rem, out_rn * kb) != 0) __builtin_trap();
            if (out_ln > 0u && std::memcmp(out_l, exp_loc, out_ln * kb) != 0) __builtin_trap();
        }
    } else {
        /* Failure output canaries MUST remain untouched! */
        if (out_rn != 0x7777u || out_ln != 0x8888u) __builtin_trap();
        uint8_t can_r[32], can_l[32];
        std::memset(can_r, 0xA5, sizeof(can_r));
        std::memset(can_l, 0x5A, sizeof(can_l));
        if (ocelot_sync_decoder_extract_diff(dec, can_r, 1u, can_l, 1u) != OCELOT_BAD_STATE) __builtin_trap();
        for (size_t i = 0u; i < sizeof(can_r); ++i) {
            if (can_r[i] != 0xA5u || can_l[i] != 0x5Au) __builtin_trap();
        }
    }

    (void)ocelot_sync_encoder_reset(enc, (plan & 0x20u) ? &cfg : nullptr);
    (void)ocelot_sync_decoder_reset(dec, (plan & 0x40u) ? &cfg : nullptr);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data) return 0;

    /* 1. Version, ISA, alignment, status strings, streaming helpers & raw wire header fuzzing */
    (void)ocelot_api_version();
    (void)ocelot_workspace_alignment();
    (void)ocelot_status_string(static_cast<ocelot_status_t>(size > 0u ? (data[0] % 28u) : 0u));
    if (size >= 3u) {
        (void)ocelot_stream_burst_interleave32_frame(data[0]);
        (void)ocelot_stream_schedule_tx_frame(data[0], data[1], data[2] & 1u);
    }

    ocelot_isa_t active = OCELOT_ISA_AUTO;
    (void)ocelot_active_isa(OCELOT_ISA_AUTO, &active);
    if (size > 1u) {
        ocelot_isa_t raw_isa = OCELOT_ISA_AUTO;
        const uint32_t raw_v = (data[1] & 0x80u) ? (0x80000000u | data[1]) : (data[1] % 12u);
        std::memcpy(&raw_isa, &raw_v, sizeof(uint32_t));
        (void)ocelot_active_isa(raw_isa, &active);
    }

    ocelot_stream_wire_header_t wh{};
    size_t wh_consumed = 0u;
    if (ocelot_stream_wire_header_decode(data, size, &wh, &wh_consumed) == OCELOT_OK) {
        uint8_t enc_hdr[64];
        size_t enc_hdr_len = 0u;
        if (ocelot_stream_wire_header_encode(&wh, enc_hdr, sizeof(enc_hdr), &enc_hdr_len) == OCELOT_OK) {
            ocelot_stream_wire_header_t wh2{};
            size_t wh2_consumed = 0u;
            (void)ocelot_stream_wire_header_decode(enc_hdr, enc_hdr_len, &wh2, &wh2_consumed);
        }
        size_t fb_est = 0u;
        ocelot_stream_profile_t raw_p = OCELOT_STREAM_PROFILE_PAIR3_21B;
        const uint32_t pv = wh.profile;
        std::memcpy(&raw_p, &pv, sizeof(uint32_t));
        (void)ocelot_stream_frame_bytes_bound(raw_p, wh.flags, wh.cell_start, wh.cell_count, &fb_est);
    }

    ocelot_sync_wire_header_t raw_v2_wh{};
    (void)ocelot_sync_wire_header_decode(data, size, &raw_v2_wh);
    const char* req_10k_ev = std::getenv("OCELOT_FUZZ_REQUIRE_10K_SEED");
    const bool req_10k = (req_10k_ev != nullptr && req_10k_ev[0] == '1' && req_10k_ev[1] == '\0');
    if (size < 6u) {
        if (req_10k) __builtin_trap();
        return 0;
    }
    ByteReader br{data, size};
    if ((data[0] & 0x80u) != 0u) {
        (void)br.u8();
        fuzz_ocelot_v2_path(br, data, size);
        return 0;
    }
    if (req_10k) __builtin_trap();

    /* 2. Build bounded fuzzed ocelot_stream_config_t (including occasional invalid fields to test validation) */
    ocelot_stream_config_t cfg{};
    (void)ocelot_stream_config_init(&cfg, sizeof(cfg));

    const uint8_t mode = br.u8();
    static constexpr ocelot_stream_profile_t kProfiles[8] = {
        OCELOT_STREAM_PROFILE_PAIR3_21B,
        OCELOT_STREAM_PROFILE_PAIR3_20B,
        OCELOT_STREAM_PROFILE_PAIR3_24B,
        OCELOT_STREAM_PROFILE_SINGLETON_13B,
        OCELOT_STREAM_PROFILE_SINGLETON_16B,
        OCELOT_STREAM_PROFILE_KEY128_24B,
        OCELOT_STREAM_PROFILE_KEY256_40B,
        OCELOT_STREAM_PROFILE_KEY128_PAIR3,
    };
    if ((mode & 0x0Fu) == 0x0Fu) {
        const uint32_t raw_pv = (br.u8() & 1u) ? (0x80000000u | br.u8()) : br.u8();
        std::memcpy(&cfg.profile, &raw_pv, sizeof(uint32_t));
    } else if ((mode & 0x0Fu) == 0x0Eu) {
        cfg.profile = OCELOT_STREAM_PROFILE_KEY256_PAIR3;
    } else {
        cfg.profile = kProfiles[mode & 7u];
    }

    const uint8_t raw_flags = br.u8();
    if ((mode & 0x10u) != 0u) {
        cfg.flags = raw_flags;
    } else {
        uint32_t fl = 0u;
        if (raw_flags & 1u) fl |= OCELOT_STREAM_FLAG_S3_ESCAPE;
        if (raw_flags & 2u) fl |= OCELOT_STREAM_FLAG_PINSKETCH_D32;
        if (raw_flags & 4u) fl |= OCELOT_STREAM_FLAG_PRF_AES128_MMO;
        const uint32_t scheds[4] = {
            OCELOT_STREAM_SCHED_AUTO, OCELOT_STREAM_SCHED_BETA_120, OCELOT_STREAM_SCHED_BETA_162, OCELOT_STREAM_SCHED_HARMONIC
        };
        fl |= scheds[(raw_flags >> 3u) & 3u];
        cfg.flags = fl;
    }

    switch (cfg.profile) {
        case OCELOT_STREAM_PROFILE_KEY128_24B:
        case OCELOT_STREAM_PROFILE_KEY128_PAIR3:
            cfg.key_bytes = 16u;
            break;
        case OCELOT_STREAM_PROFILE_KEY256_40B:
        case OCELOT_STREAM_PROFILE_KEY256_PAIR3:
            cfg.key_bytes = 32u;
            break;
        default:
            cfg.key_bytes = ((raw_flags & 0x40u) != 0u) ? 4u : 8u;
            break;
    }
    if ((mode & 0x20u) != 0u) {
        cfg.key_bytes = br.u8() % 40u;
    }

    const bool deep_v1 = ((raw_flags & 0x80u) != 0u);
    cfg.max_keys = (mode & 0x40u) ? 0u : static_cast<uint32_t>(deep_v1 ? 160u : (br.u8() % 64u));
    cfg.max_cells = static_cast<uint32_t>(deep_v1 ? (192u + (br.u8() % 128u)) : ((br.u8() % 96u) + 16u));
    cfg.max_diff = static_cast<uint32_t>(deep_v1 ? (48u + (br.u8() % 48u)) : ((br.u8() % 24u) + 1u));
    {
        ocelot_stream_profile_t rec_p = OCELOT_STREAM_PROFILE_PAIR3_21B;
        std::memcpy(&rec_p, &cfg.profile, sizeof(uint32_t));
        (void)ocelot_stream_recommended_max_diff(cfg.max_keys, cfg.key_bytes, rec_p);
    }
    size_t ps_ews = 0u, ps_dws = 0u;
    (void)ocelot_stream_pinsketch_workspace_bytes(&cfg, &ps_ews, &ps_dws);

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

    size_t ews = 0u, dws = 0u, mtws = 0u, dec_mtws = 0u;
    if (ocelot_stream_encoder_workspace_bytes(&cfg, &ews) != OCELOT_OK || ews > sizeof(g_enc_arena)) {
        return 0;
    }
    if (ocelot_stream_decoder_workspace_bytes(&cfg, &dws) != OCELOT_OK || dws > sizeof(g_dec_arena)) {
        return 0;
    }
    const uint32_t n_thr = static_cast<uint32_t>((ext_sel >> 2u) % 4u) + 1u;
    if (ocelot_stream_encoder_mt_scratch_bytes(&cfg, n_thr, &mtws) != OCELOT_OK || mtws > sizeof(g_mt_scratch)) {
        return 0;
    }
    if (cfg.max_keys == 0u) {
        (void)ocelot_stream_decoder_mt_scratch_bytes(&cfg, n_thr, &dec_mtws);
    }

    std::memset(g_enc_arena, 0xDE, (ews < 1024u) ? ews : 1024u);
    std::memset(g_dec_arena, 0xDE, (dws < 1024u) ? dws : 1024u);

    ocelot_stream_encoder_t* enc = nullptr;
    ocelot_stream_decoder_t* dec = nullptr;
    (void)ocelot_stream_encoder_init(&cfg, g_enc_arena + 1, ews - 1u, &enc);
    if (ews > 0u) (void)ocelot_stream_encoder_init(&cfg, g_enc_arena, ews - 1u, &enc);
    if (ocelot_stream_encoder_init(&cfg, g_enc_arena, ews, &enc) != OCELOT_OK) return 0;

    const uint8_t decode_plan = br.u8();
    const bool clean_v1 = ((decode_plan & 0x09u) == 0u && cfg.commitment_bytes == 0u);

    uint8_t rem_keys[160 * 32];
    uint8_t loc_keys[160 * 32];
    const uint32_t kb = cfg.key_bytes;
    uint32_t n_rem = deep_v1 ? static_cast<uint32_t>(24u + (br.u8() % 24u)) : static_cast<uint32_t>(br.u8() % 20u);
    uint32_t n_loc = deep_v1 ? static_cast<uint32_t>(24u + (br.u8() % 24u)) : static_cast<uint32_t>(br.u8() % 20u);
    synthesize_key_set(br, 0x5555000000000000ULL, n_rem, kb, rem_keys, clean_v1);
    synthesize_key_set(br, 0x6666000000000000ULL, n_loc, kb, loc_keys, clean_v1);

    ocelot_status_t v1_er = OCELOT_OK;
    if ((ext_sel & 0x10u) != 0u && n_thr > 1u) {
        v1_er = ocelot_stream_encoder_ingest_batch_mt(
            enc, rem_keys, n_rem, n_thr, sync_pool_dispatch, nullptr, g_mt_scratch, mtws);
    } else {
        v1_er = ocelot_stream_encoder_ingest_batch(enc, rem_keys, n_rem);
    }

    if (cfg.max_keys > 0u && n_rem > 0u && !clean_v1) {
        if (ext_sel & 0x20u) {
            (void)ocelot_stream_encoder_remove_key(enc, rem_keys);
        }
        if (ext_sel & 0x40u) {
            uint8_t extra_key[32];
            br.bytes(extra_key, kb);
            (void)ocelot_stream_encoder_add_key(enc, extra_key);
        }
    }

    if ((ext_sel & 0x80u) != 0u && n_rem < 159u) {
        ocelot_stream_encoder_t* enc2 = nullptr;
        if (ocelot_stream_encoder_init(&cfg, g_enc2_arena, ews, &enc2) == OCELOT_OK) {
            uint8_t merge_key[32];
            synthesize_key_set(br, 0x7777000000000000ULL, 1u, kb, merge_key, clean_v1);
            if (clean_v1) merge_key[kb - 1u] = 0x7Fu;
            if (ocelot_stream_encoder_ingest_batch(enc2, merge_key, 1u) == OCELOT_OK &&
                ocelot_stream_encoder_merge_partial(enc, enc2) == OCELOT_OK) {
                std::memcpy(rem_keys + static_cast<size_t>(n_rem) * kb, merge_key, kb);
                ++n_rem;
            }
        }
    }

    if (ocelot_stream_decoder_init(&cfg, g_dec_arena, dws, &dec) != OCELOT_OK) return 0;
    ocelot_status_t v1_dr = OCELOT_OK;
    if (cfg.max_keys == 0u && n_thr > 1u && dec_mtws <= sizeof(g_mt_scratch) && (decode_plan & 0x80u) != 0u) {
        v1_dr = ocelot_stream_decoder_ingest_local_batch_mt(
            dec, loc_keys, n_loc, n_thr, sync_pool_dispatch, nullptr, g_mt_scratch, dec_mtws);
    } else {
        v1_dr = ocelot_stream_decoder_ingest_local_batch(dec, loc_keys, n_loc);
    }

    const bool use_gated = ((decode_plan & 0x40u) != 0u);
    if (use_gated) {
        (void)ocelot_stream_decoder_set_peel_gate(dec, 115u);
    }

    size_t frame_len = 0u;
    if ((decode_plan & 1u) != 0u) {
        (void)ocelot_stream_decoder_ingest_remote_frame(dec, br.p, br.rem);
    } else {
        const uint32_t c0 = (cfg.max_cells > 2u && (decode_plan & 2u) != 0u) ? 1u : cfg.max_cells;
        if ((decode_plan & 4u) != 0u) {
            (void)ocelot_stream_encoder_emit_packet0(enc, g_v1_frame, sizeof(g_v1_frame), &frame_len);
        } else {
            (void)ocelot_stream_encoder_emit_cells(enc, 0u, c0, g_v1_frame, sizeof(g_v1_frame), &frame_len);
        }
        if (frame_len > 0u && (decode_plan & 8u) != 0u && br.rem >= 2u) {
            const size_t mut_idx = (br.rem >= 3u)
                                       ? (static_cast<size_t>(br.u16()) % frame_len)
                                       : (static_cast<size_t>(br.u8()) % frame_len);
            g_v1_frame[mut_idx] ^= static_cast<uint8_t>(br.u8() | 1u);
        }
        (void)ocelot_stream_decoder_ingest_remote_frame(dec, g_v1_frame, frame_len);
    }

    (void)ocelot_stream_decoder_has_anchor(dec);
    (void)ocelot_stream_decoder_contiguous_prefix_cells(dec);

    const uint32_t budget = (decode_plan & 0x10u) ? 1u : UINT32_MAX;
    if (use_gated) {
        for (uint32_t step = 0u; step < 32u; ++step) {
            const ocelot_status_t st = ocelot_stream_decoder_step_peel_gated(dec, budget, 0u);
            if (st != OCELOT_MORE_WORK) break;
        }
    } else {
        (void)ocelot_stream_decoder_try_packet0(dec);
        for (uint32_t step = 0u; step < 32u; ++step) {
            const ocelot_status_t st = ocelot_stream_decoder_step_peel(dec, budget);
            if (st != OCELOT_MORE_WORK) break;
        }
    }

    if ((decode_plan & 0x20u) != 0u && cfg.max_cells > 1u) {
        size_t cont_len = 0u;
        if (ocelot_stream_encoder_emit_cells(
                enc, 1u, cfg.max_cells - 1u, g_v1_frame, sizeof(g_v1_frame), &cont_len) == OCELOT_OK) {
            (void)ocelot_stream_decoder_ingest_remote_frame(dec, g_v1_frame, cont_len);
            for (uint32_t step = 0u; step < 64u; ++step) {
                const ocelot_status_t st = use_gated
                                               ? ocelot_stream_decoder_step_peel_gated(dec, budget, 1u)
                                               : ocelot_stream_decoder_step_peel(dec, budget);
                if (st != OCELOT_MORE_WORK) break;
            }
        }
    } else if (use_gated) {
        (void)ocelot_stream_decoder_step_peel_gated(dec, UINT32_MAX, 1u);
    }

    (void)ocelot_stream_decoder_try_s3_escape(dec);

    size_t out_rem_n = 0u, out_loc_n = 0u;
    if (ocelot_stream_decoder_diff_counts(dec, &out_rem_n, &out_loc_n) == OCELOT_OK) {
        if (out_rem_n > kFuzzMaxExtractDiffs || out_loc_n > kFuzzMaxExtractDiffs ||
            out_rem_n + out_loc_n > cfg.max_diff) {
            __builtin_trap();
        }
        uint8_t* const out_rem = g_fuzz_out_rem;
        uint8_t* const out_loc = g_fuzz_out_loc;
        if (ocelot_stream_decoder_extract_diff(dec, out_rem, out_rem_n, out_loc, out_loc_n) != OCELOT_OK) {
            __builtin_trap();
        }
        if (clean_v1 && v1_er == OCELOT_OK && v1_dr == OCELOT_OK) {
            bool uniq1 = false;
            uint8_t exp_r1[160 * 32], exp_l1[160 * 32];
            size_t exp_rn1 = 0u, exp_ln1 = 0u;
            compute_directional_oracle(rem_keys, n_rem, loc_keys, n_loc, kb, uniq1, exp_r1, exp_rn1, exp_l1, exp_ln1);
            if (uniq1 && kb >= 4u) {
                if (out_rem_n != exp_rn1 || out_loc_n != exp_ln1) __builtin_trap();
                if (out_rem_n > 0u && std::memcmp(out_rem, exp_r1, out_rem_n * kb) != 0) __builtin_trap();
                if (out_loc_n > 0u && std::memcmp(out_loc, exp_l1, out_loc_n * kb) != 0) __builtin_trap();
            }
        }
    }

    const int keep = (cfg.max_keys > 0u && (decode_plan & 0x40u) != 0u) ? 1 : 0;
    (void)ocelot_stream_encoder_reset(enc, &cfg, keep);
    (void)ocelot_stream_decoder_reset(dec, &cfg, keep);

    return 0;
}
