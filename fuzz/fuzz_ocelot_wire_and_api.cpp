/*
 * Ocelot libFuzzer Harness — Wire Format Parser & All 50 OCELOT_1.0 C99 ABI Exports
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

alignas(64) static uint8_t g_enc_arena[2097152];
alignas(64) static uint8_t g_enc2_arena[2097152];
alignas(64) static uint8_t g_mt_scratch[2097152];
alignas(64) static uint8_t g_dec_arena[2097152];
alignas(64) static uint8_t g_v1_frame[65536];
alignas(64) static uint8_t g_sync_enc_arena[16777216];
alignas(64) static uint8_t g_sync_enc2_arena[16777216];
alignas(64) static uint8_t g_sync_mt_scratch[16777216];
alignas(64) static uint8_t g_sync_dec_arena[33554432];
alignas(64) static uint8_t g_sync_frame1[524288];
static constexpr uint32_t kFuzzMaxSynthKeys = 1280u;
static constexpr size_t kFuzzMaxExtractDiffs = 10000u;
alignas(64) static uint8_t g_fuzz_rem_keys[kFuzzMaxSynthKeys * 32u];
alignas(64) static uint8_t g_fuzz_loc_keys[kFuzzMaxSynthKeys * 32u];
alignas(64) static uint8_t g_fuzz_exp_rem[kFuzzMaxSynthKeys * 32u];
alignas(64) static uint8_t g_fuzz_exp_loc[kFuzzMaxSynthKeys * 32u];
alignas(64) static uint8_t g_fuzz_out_rem[kFuzzMaxExtractDiffs * 32u];
alignas(64) static uint8_t g_fuzz_out_loc[kFuzzMaxExtractDiffs * 32u];

struct Key32 {
    uint8_t b[32];
};

static bool key_less(const Key32& a, const Key32& b, uint32_t kb) noexcept {
    return std::memcmp(a.b, b.b, kb) < 0;
}

static bool key_eq(const Key32& a, const Key32& b, uint32_t kb) noexcept {
    return std::memcmp(a.b, b.b, kb) == 0;
}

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
            ++rn; ++ri;
        } else if (cmp > 0) {
            std::memcpy(exp_loc_out + ln * kb, l_arr[li].b, kb);
            ++ln; ++li;
        } else {
            ++ri; ++li;
        }
    }
    while (ri < n_rem) {
        std::memcpy(exp_rem_out + rn * kb, r_arr[ri].b, kb);
        ++rn; ++ri;
    }
    while (li < n_loc) {
        std::memcpy(exp_loc_out + ln * kb, l_arr[li].b, kb);
        ++ln; ++li;
    }
    exp_rn_out = rn;
    exp_ln_out = ln;
}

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

static void fuzz_ocelot_sync_path(ByteReader& br, const uint8_t* raw_data, size_t raw_size) noexcept {
    ocelot_sync_wire_header_t wh{};
    (void)ocelot_sync_wire_header_decode(raw_data, raw_size, &wh);

    const uint8_t sel = br.u8();
    const uint8_t fl_byte = br.u8();

    static constexpr uint8_t kSyncKbs[3] = {8u, 16u, 32u};
    ocelot_sync_config_t enc_cfg{};
    if ((sel & 0x80u) != 0u && (fl_byte & 0x80u) != 0u) {
        enc_cfg.orientation = br.u8();
    }
    enc_cfg.key_bytes = ((sel & 0x10u) != 0u) ? static_cast<uint8_t>(br.u8() & 63u) : kSyncKbs[(sel & 3u) % 3u];
    const uint32_t mode = ((sel >> 2u) & 3u) % 3u; /* 0=owned, 1=sorted_view, 2=stateless */
    if (!((sel & 0x80u) != 0u && (fl_byte & 0x80u) != 0u)) {
        enc_cfg.orientation = static_cast<uint8_t>((mode == 2u) ? OCELOT_ORIENT_MOD4 : OCELOT_ORIENT_MEMBER_INDEX);
    }
    enc_cfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
    enc_cfg.head_moments = (fl_byte & 1u) ? 24u : 12u;

    const bool large_tier = ((sel & 0x20u) != 0u);
    const bool deep_count = ((sel & 0x40u) != 0u);
    enc_cfg.isa = (fl_byte & 4u) ? static_cast<uint8_t>(br.u8() % 10u) : 0u;
    const bool max_bounds = ((fl_byte & 0x40u) != 0u);
    if (max_bounds) {
        (void)br.u16();
        enc_cfg.max_diff = OCELOT_SYNC_MAX_DIFF;
    } else if (large_tier) {
        enc_cfg.max_diff = static_cast<uint32_t>(1024u + (br.u16() % 1500u));
    } else if (deep_count) {
        enc_cfg.max_diff = static_cast<uint32_t>(64u + (br.u8() % 192u));
    } else {
        enc_cfg.max_diff = static_cast<uint32_t>(4u + (br.u8() % 64u));
    }
    const uint16_t raw_mtu = br.u16();
    enc_cfg.mtu_bytes = static_cast<uint16_t>(max_bounds ? OCELOT_SYNC_MAX_MTU : (96u + (raw_mtu % 2048u)));
    const bool has_exp = ((fl_byte & 0x10u) != 0u);
    uint8_t exporter[32]{};
    br.bytes(enc_cfg.session_id, 16u);
    if (has_exp) {
        br.bytes(exporter, 32u);
        enc_cfg.exporter_32 = exporter;
        enc_cfg.flags = ((sel & 0x80u) != 0u) ? fl_byte : 0u;
    } else {
        enc_cfg.exporter_32 = nullptr;
        enc_cfg.flags = ((sel & 0x80u) != 0u) ? fl_byte : OCELOT_SYNC_FLAG_PUBLIC_SESSION;
    }

    const bool require_gold_seed_env = []() noexcept -> bool {
        const char* ev = std::getenv("OCELOT_FUZZ_REQUIRE_GOLD_SEED");
        return ev != nullptr && ev[0] == '1' && ev[1] == '\0';
    }();

    ocelot_sync_config_t dec_cfg = enc_cfg;
    dec_cfg.storage  = static_cast<uint8_t>(
        (mode == 2u) ? OCELOT_STORAGE_NONE : ((mode == 1u) ? OCELOT_STORAGE_SORTED_VIEW : OCELOT_STORAGE_OWNED_INDEX));
    dec_cfg.max_keys = (mode == 0u) ? ((large_tier || max_bounds) ? 2048u : 256u) : 0u;

    const uint32_t n_thr = (fl_byte & 0x20u) ? 2u : 1u;
    ocelot_sync_plan_t eplan{}, dplan{};
    if (ocelot_sync_plan(&enc_cfg, n_thr, &eplan) != OCELOT_OK ||
        ocelot_sync_plan(&dec_cfg, n_thr, &dplan) != OCELOT_OK) {
        if (require_gold_seed_env) __builtin_trap();
        return;
    }
    const size_t ews = eplan.encoder_workspace_bytes;
    const size_t dws = dplan.decoder_workspace_bytes;
    const size_t emtws = eplan.encoder_scratch_bytes;
    const size_t dmtws = dplan.decoder_scratch_bytes;
    const size_t fb = eplan.max_frame_bytes;
    if (ews > sizeof(g_sync_enc_arena) || dws > sizeof(g_sync_dec_arena) ||
        emtws > sizeof(g_sync_mt_scratch) || dmtws > sizeof(g_sync_mt_scratch) ||
        fb > sizeof(g_sync_frame1)) {
        if (require_gold_seed_env) __builtin_trap();
        return;
    }

    const ocelot_exec_t enc_ex = {n_thr, sync_pool_dispatch, nullptr, g_sync_mt_scratch, emtws};
    const ocelot_exec_t dec_ex = {n_thr, sync_pool_dispatch, nullptr, g_sync_mt_scratch, dmtws};
    ocelot_sync_encoder_t* enc = nullptr;
    ocelot_sync_decoder_t* dec = nullptr;
    if (ocelot_sync_encoder_init(&enc_cfg, g_sync_enc_arena, ews, (n_thr > 1u) ? &enc_ex : nullptr, &enc) != OCELOT_OK ||
        ocelot_sync_decoder_init(&dec_cfg, g_sync_dec_arena, dws, (n_thr > 1u) ? &dec_ex : nullptr, &dec) != OCELOT_OK) {
        if (require_gold_seed_env) __builtin_trap();
        return;
    }

    const uint8_t plan = br.u8();
    const bool clean_exchange = ((plan & 0x1Fu) == 0u);
    const uint32_t kb = enc_cfg.key_bytes;
    const uint32_t cap_keys = (dec_cfg.max_keys > 0u && dec_cfg.max_keys < 1100u) ? dec_cfg.max_keys : 256u;
    const uint32_t n_sh = static_cast<uint32_t>(br.u8() % (cap_keys / 2u + 1u));
    const uint32_t max_d_gen = (enc_cfg.max_diff < 160u) ? enc_cfg.max_diff : 160u;
    const uint32_t d_tot = clean_exchange ? (br.u8() % (max_d_gen / 2u + 1u))
                                          : (br.u8() % (max_d_gen + 16u));
    const uint32_t d_r = (d_tot == 0u) ? 0u : (br.u8() % (d_tot + 1u));
    const uint32_t d_l = d_tot - d_r;
    uint32_t n_rem = n_sh + d_r;
    uint32_t n_loc = n_sh + d_l;
    if (n_rem > kFuzzMaxSynthKeys) n_rem = kFuzzMaxSynthKeys;
    if (n_loc > kFuzzMaxSynthKeys) n_loc = kFuzzMaxSynthKeys;
    if (dec_cfg.max_keys > 0u && n_loc > dec_cfg.max_keys) n_loc = dec_cfg.max_keys;

    synthesize_key_set(br, 0x0001000000000000ULL, n_sh, kb, g_fuzz_rem_keys, true);
    if (n_sh > 0u) std::memcpy(g_fuzz_loc_keys, g_fuzz_rem_keys, static_cast<size_t>(n_sh) * kb);
    if (n_rem > n_sh) {
        synthesize_key_set(br, 0x0002000000000000ULL, n_rem - n_sh, kb,
                           g_fuzz_rem_keys + static_cast<size_t>(n_sh) * kb, clean_exchange);
    }
    if (n_loc > n_sh) {
        synthesize_key_set(br, 0x0003000000000000ULL, n_loc - n_sh, kb,
                           g_fuzz_loc_keys + static_cast<size_t>(n_sh) * kb, clean_exchange);
    }

    if (mode == 1u && n_loc > 1u) {
        static Key32 l_sort[kFuzzMaxSynthKeys];
        for (uint32_t i = 0u; i < n_loc; ++i) {
            std::memcpy(l_sort[i].b, g_fuzz_loc_keys + static_cast<size_t>(i) * kb, kb);
        }
        std::sort(l_sort, l_sort + n_loc, [kb](const Key32& a, const Key32& b) { return key_less(a, b, kb); });
        for (uint32_t i = 0u; i < n_loc; ++i) {
            std::memcpy(g_fuzz_loc_keys + static_cast<size_t>(i) * kb, l_sort[i].b, kb);
        }
    }

    ocelot_status_t er = OCELOT_OK;
    if ((fl_byte & 0x40u) != 0u && n_rem >= 2u) {
        ocelot_sync_encoder_t* enc2 = nullptr;
        if (ocelot_sync_encoder_init(&enc_cfg, g_sync_enc2_arena, ews, nullptr, &enc2) == OCELOT_OK) {
            const uint32_t split = n_rem / 2u;
            er = ocelot_sync_encoder_ingest_batch(enc, g_fuzz_rem_keys, split);
            if (er == OCELOT_OK) er = ocelot_sync_encoder_ingest_batch(enc2, g_fuzz_rem_keys + static_cast<size_t>(split) * kb, n_rem - split);
            if (er == OCELOT_OK) er = ocelot_sync_encoder_merge_partial(enc, enc2);
        }
    } else {
        er = ocelot_sync_encoder_ingest_batch(enc, (n_rem > 0u) ? g_fuzz_rem_keys : nullptr, n_rem);
    }

    ocelot_status_t dr = (mode == 1u)
        ? ocelot_sync_decoder_set_sorted_local(dec, (n_loc > 0u) ? g_fuzz_loc_keys : nullptr, n_loc)
        : ocelot_sync_decoder_ingest_local_batch(dec, (n_loc > 0u) ? g_fuzz_loc_keys : nullptr, n_loc);

    ocelot_progress_t prog{};
    if ((plan & 1u) != 0u) {
        if (require_gold_seed_env) __builtin_trap();
        (void)ocelot_sync_decoder_ingest_frame(dec, br.p, br.rem);
        (void)ocelot_sync_decoder_poll(dec, &prog);
    } else {
        ocelot_status_t st = OCELOT_OK;
        for (uint32_t f = 0u; f < 48u && prog.kind != OCELOT_PROGRESS_VERIFIED; ++f) {
            size_t flen = 0u;
            const ocelot_status_t est = ocelot_sync_encoder_emit_frame(enc, g_sync_frame1, fb, &flen);
            if (est != OCELOT_OK) break;
            if (!clean_exchange && (plan & 2u) != 0u && flen > 0u) {
                const size_t idx = static_cast<size_t>(br.u16()) % flen;
                g_sync_frame1[idx] ^= static_cast<uint8_t>(br.u8() | 1u);
            }
            if (ocelot_sync_decoder_ingest_frame(dec, g_sync_frame1, flen) != OCELOT_OK) break;
            st = ocelot_sync_decoder_poll(dec, &prog);
            if (st != OCELOT_OK) break;
        }
        if (require_gold_seed_env && (st != OCELOT_OK || prog.kind != OCELOT_PROGRESS_VERIFIED)) __builtin_trap();
    }

    ocelot_diff_view_t dv{};
    if (ocelot_sync_decoder_diff_view(dec, &dv) == OCELOT_OK) {
        const size_t out_rn = dv.remote_only.count;
        const size_t out_ln = dv.local_only.count;
        if (out_rn > kFuzzMaxExtractDiffs || out_ln > kFuzzMaxExtractDiffs || out_rn + out_ln > dplan.canonical_max_diff) {
            __builtin_trap();
        }
        size_t rn2 = 0u, ln2 = 0u;
        if (ocelot_sync_decoder_extract_diff(
                dec,
                out_rn ? g_fuzz_out_rem : nullptr, out_rn,
                out_ln ? g_fuzz_out_loc : nullptr, out_ln,
                &rn2, &ln2) != OCELOT_OK) {
            __builtin_trap();
        }
        if (clean_exchange && er == OCELOT_OK && dr == OCELOT_OK) {
            bool uniq = false;
            size_t exp_rn = 0u, exp_ln = 0u;
            compute_directional_oracle(g_fuzz_rem_keys, n_rem, g_fuzz_loc_keys, n_loc, kb,
                                       uniq, g_fuzz_exp_rem, exp_rn, g_fuzz_exp_loc, exp_ln);
            if (require_gold_seed_env && !uniq) __builtin_trap();
            if (uniq) {
                if (out_rn != exp_rn || out_ln != exp_ln) __builtin_trap();
                if (out_rn > 0u && std::memcmp(g_fuzz_out_rem, g_fuzz_exp_rem, out_rn * kb) != 0) __builtin_trap();
                if (out_ln > 0u && std::memcmp(g_fuzz_out_loc, g_fuzz_exp_loc, out_ln * kb) != 0) __builtin_trap();
            }
        } else if (require_gold_seed_env) {
            __builtin_trap();
        }
    } else if (require_gold_seed_env) {
        __builtin_trap();
    }

    (void)ocelot_sync_encoder_reset(enc, &enc_cfg, nullptr);
    (void)ocelot_sync_decoder_reset(dec, &dec_cfg, nullptr);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data) return 0;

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
    }

    ocelot_sync_wire_header_t raw_sync_wh{};
    (void)ocelot_sync_wire_header_decode(data, size, &raw_sync_wh);
    const char* req_10k_ev = std::getenv("OCELOT_FUZZ_REQUIRE_10K_SEED");
    const char* req_gold_ev = std::getenv("OCELOT_FUZZ_REQUIRE_GOLD_SEED");
    const bool req_strict_sync =
        (req_10k_ev != nullptr && req_10k_ev[0] == '1' && req_10k_ev[1] == '\0') ||
        (req_gold_ev != nullptr && req_gold_ev[0] == '1' && req_gold_ev[1] == '\0');
    if (size < 6u) {
        if (req_strict_sync) __builtin_trap();
        return 0;
    }
    ByteReader br{data, size};
    if ((data[0] & 0x80u) != 0u) {
        (void)br.u8();
        fuzz_ocelot_sync_path(br, data, size);
        return 0;
    }
    if (req_strict_sync) __builtin_trap();

    /* 2. Build bounded fuzzed ocelot_stream_config_t */
    ocelot_stream_config_t cfg{};
    const uint8_t mode = br.u8();
    const uint8_t raw_flags = br.u8();

    if ((mode & 0x0Fu) == 0x0Fu) {
        cfg.cell_kind   = br.u8();
        cfg.count_width = br.u8();
    } else {
        const uint8_t idx = mode & 7u;
        cfg.cell_kind   = (idx == 3u || idx == 4u || idx == 5u || idx == 6u) ? OCELOT_CELL_SINGLETON : OCELOT_CELL_PAIR3;
        cfg.count_width = (idx == 1u) ? OCELOT_COUNT_PACKED8_TAG24 : ((idx == 2u || idx == 4u) ? OCELOT_COUNT_ALIGNED32 : OCELOT_COUNT_PACKED8);
        if (idx == 5u || idx == 7u) cfg.key_bytes = 16u;
        else if (idx == 6u || (mode & 0x0Fu) == 0x0Eu) cfg.key_bytes = 32u;
        else cfg.key_bytes = ((raw_flags & 0x40u) != 0u) ? 4u : 8u;
    }
    if ((mode & 0x20u) != 0u) {
        cfg.key_bytes = static_cast<uint8_t>(br.u8() % 40u);
    }
    if ((mode & 0x10u) != 0u) {
        cfg.flags    = raw_flags;
        cfg.schedule = static_cast<uint8_t>((raw_flags >> 3u) & 7u);
    } else {
        uint16_t fl = 0u;
        if ((raw_flags & 1u) == 0u && cfg.cell_kind == OCELOT_CELL_SINGLETON) fl |= OCELOT_STREAM_FLAG_NO_S3_ESCAPE;
        if ((raw_flags & 2u) != 0u && cfg.key_bytes <= 8u) fl |= OCELOT_STREAM_FLAG_PINSKETCH_D32;
        cfg.flags    = fl;
        cfg.prf      = (raw_flags & 4u) ? OCELOT_PRF_AES128_MMO : OCELOT_PRF_SIPHASH24;
        cfg.schedule = static_cast<uint8_t>((raw_flags >> 3u) & 3u);
    }

    const bool deep_v1 = ((raw_flags & 0x80u) != 0u);
    cfg.max_keys  = (mode & 0x40u) ? 0u : static_cast<uint32_t>(deep_v1 ? 160u : (br.u8() % 64u));
    cfg.max_cells = static_cast<uint32_t>(deep_v1 ? (192u + (br.u8() % 128u)) : ((br.u8() % 96u) + 16u));
    cfg.max_diff  = static_cast<uint32_t>(deep_v1 ? (48u + (br.u8() % 48u)) : ((br.u8() % 24u) + 1u));
    (void)ocelot_stream_estimated_wire_crossover(cfg.max_keys, cfg.key_bytes, static_cast<ocelot_cell_kind_t>(cfg.cell_kind));

    const uint8_t ext_sel = br.u8();
    uint8_t exporter[32]{}, commitment[32]{};
    if (ext_sel & 1u) {
        br.bytes(exporter, 32u);
        cfg.exporter_32 = exporter;
    }
    if (ext_sel & 2u) {
        br.bytes(commitment, 32u);
        cfg.remote_commitment_32 = commitment;
    }
    br.bytes(cfg.session_id, 16u);

    const uint8_t decode_plan = br.u8();
    const bool use_gated = ((decode_plan & 0x40u) != 0u);
    if (use_gated) cfg.peel_gate_x100 = 115u;

    const uint32_t n_thr = static_cast<uint32_t>((ext_sel >> 2u) % 4u) + 1u;
    ocelot_stream_plan_t splan{};
    if (ocelot_stream_plan(&cfg, n_thr, &splan) != OCELOT_OK) return 0;
    const size_t ews = splan.encoder_workspace_bytes;
    const size_t dws = splan.decoder_workspace_bytes;
    const size_t mtws = splan.encoder_scratch_bytes;
    const size_t dec_mtws = splan.decoder_scratch_bytes;
    if (ews > sizeof(g_enc_arena) || dws > sizeof(g_dec_arena) ||
        mtws > sizeof(g_mt_scratch) || dec_mtws > sizeof(g_mt_scratch)) {
        return 0;
    }
    size_t fb_est = 0u;
    (void)ocelot_stream_frame_bytes(&splan, 0u, 16u, &fb_est);

    std::memset(g_enc_arena, 0xDE, (ews < 1024u) ? ews : 1024u);
    std::memset(g_dec_arena, 0xDE, (dws < 1024u) ? dws : 1024u);

    const ocelot_exec_t enc_ex = {n_thr, sync_pool_dispatch, nullptr, g_mt_scratch, mtws};
    const ocelot_exec_t dec_ex = {n_thr, sync_pool_dispatch, nullptr, g_mt_scratch, dec_mtws};
    const bool use_enc_mt = ((ext_sel & 0x10u) != 0u && n_thr > 1u);
    const bool use_dec_mt = (n_thr > 1u && (decode_plan & 0x80u) != 0u);

    ocelot_stream_encoder_t* enc = nullptr;
    ocelot_stream_decoder_t* dec = nullptr;
    (void)ocelot_stream_encoder_init(&cfg, g_enc_arena + 1, ews - 1u, nullptr, &enc);
    if (ews > 0u) (void)ocelot_stream_encoder_init(&cfg, g_enc_arena, ews - 1u, nullptr, &enc);
    if (ocelot_stream_encoder_init(&cfg, g_enc_arena, ews, use_enc_mt ? &enc_ex : nullptr, &enc) != OCELOT_OK) return 0;

    const bool clean_v1 = ((decode_plan & 0x09u) == 0u && cfg.remote_commitment_32 == nullptr);
    uint8_t rem_keys[160 * 32];
    uint8_t loc_keys[160 * 32];
    const uint32_t kb = (cfg.key_bytes == 0u) ? 8u : cfg.key_bytes;
    uint32_t n_rem = deep_v1 ? static_cast<uint32_t>(24u + (br.u8() % 24u)) : static_cast<uint32_t>(br.u8() % 20u);
    uint32_t n_loc = deep_v1 ? static_cast<uint32_t>(24u + (br.u8() % 24u)) : static_cast<uint32_t>(br.u8() % 20u);
    synthesize_key_set(br, 0x5555000000000000ULL, n_rem, kb, rem_keys, clean_v1);
    synthesize_key_set(br, 0x6666000000000000ULL, n_loc, kb, loc_keys, clean_v1);

    ocelot_status_t v1_er = ocelot_stream_encoder_ingest_batch(enc, (n_rem > 0u) ? rem_keys : nullptr, n_rem);
    if (cfg.max_keys > 0u && n_rem > 0u && !clean_v1 && (ext_sel & 0x20u) != 0u) {
        (void)ocelot_stream_encoder_remove_key(enc, rem_keys);
    }

    if ((ext_sel & 0x40u) != 0u && ews <= sizeof(g_enc2_arena)) {
        ocelot_stream_encoder_t* enc2 = nullptr;
        if (ocelot_stream_encoder_init(&cfg, g_enc2_arena, ews, nullptr, &enc2) == OCELOT_OK) {
            uint8_t merge_key[32]{};
            synthesize_key_set(br, 0x7777000000000000ULL, 1u, kb, merge_key, clean_v1);
            if (ocelot_stream_encoder_add_key(enc2, merge_key) == OCELOT_OK &&
                ocelot_stream_encoder_merge_partial(enc, enc2) == OCELOT_OK &&
                n_rem < 160u) {
                std::memcpy(rem_keys + static_cast<size_t>(n_rem) * kb, merge_key, kb);
                ++n_rem;
            }
        }
    }

    if (ocelot_stream_decoder_init(&cfg, g_dec_arena, dws, use_dec_mt ? &dec_ex : nullptr, &dec) != OCELOT_OK) return 0;
    ocelot_status_t v1_dr = ocelot_stream_decoder_ingest_local_batch(dec, (n_loc > 0u) ? loc_keys : nullptr, n_loc);

    size_t frame_len = 0u;
    if ((decode_plan & 1u) != 0u) {
        (void)ocelot_stream_decoder_ingest_frame(dec, br.p, br.rem);
    } else {
        const uint32_t c0 = (cfg.max_cells > 2u && (decode_plan & 2u) != 0u) ? 1u : cfg.max_cells;
        const uint32_t emit_cnt = ((decode_plan & 4u) != 0u && cfg.max_cells >= 16u) ? 16u : c0;
        (void)ocelot_stream_encoder_emit_cells(enc, 0u, emit_cnt, g_v1_frame, sizeof(g_v1_frame), &frame_len);
        if (frame_len > 0u && (decode_plan & 8u) != 0u && br.rem >= 2u) {
            const size_t mut_idx = (br.rem >= 3u)
                                       ? (static_cast<size_t>(br.u16()) % frame_len)
                                       : (static_cast<size_t>(br.u8()) % frame_len);
            g_v1_frame[mut_idx] ^= static_cast<uint8_t>(br.u8() | 1u);
        }
        (void)ocelot_stream_decoder_ingest_frame(dec, g_v1_frame, frame_len);
    }

    (void)ocelot_stream_decoder_has_anchor(dec);
    (void)ocelot_stream_decoder_contiguous_prefix_cells(dec);

    const uint32_t budget = (decode_plan & 0x10u) ? 1u : UINT32_MAX;
    ocelot_progress_t prog{};
    for (uint32_t step = 0u; step < 32u; ++step) {
        const ocelot_status_t st = ocelot_stream_decoder_poll(dec, budget, 0u, &prog);
        if (st != OCELOT_OK || prog.kind != OCELOT_PROGRESS_MORE_WORK) break;
    }

    if ((decode_plan & 0x20u) != 0u && cfg.max_cells > 1u) {
        size_t cont_len = 0u;
        if (ocelot_stream_encoder_emit_cells(
                enc, 1u, cfg.max_cells - 1u, g_v1_frame, sizeof(g_v1_frame), &cont_len) == OCELOT_OK) {
            (void)ocelot_stream_decoder_ingest_frame(dec, g_v1_frame, cont_len);
            for (uint32_t step = 0u; step < 64u; ++step) {
                const ocelot_status_t st = ocelot_stream_decoder_poll(dec, budget, use_gated ? 1u : 0u, &prog);
                if (st != OCELOT_OK || prog.kind != OCELOT_PROGRESS_MORE_WORK) break;
            }
        }
    } else if (use_gated) {
        (void)ocelot_stream_decoder_poll(dec, UINT32_MAX, 1u, &prog);
    }

    ocelot_diff_view_t sdv{};
    if (ocelot_stream_decoder_diff_view(dec, &sdv) == OCELOT_OK) {
        const size_t out_rem_n = sdv.remote_only.count;
        const size_t out_loc_n = sdv.local_only.count;
        if (out_rem_n > kFuzzMaxExtractDiffs || out_loc_n > kFuzzMaxExtractDiffs ||
            out_rem_n + out_loc_n > cfg.max_diff) {
            __builtin_trap();
        }
        uint8_t* const out_rem = g_fuzz_out_rem;
        uint8_t* const out_loc = g_fuzz_out_loc;
        size_t rn2 = 0u, ln2 = 0u;
        if (ocelot_stream_decoder_extract_diff(
                dec,
                out_rem_n ? out_rem : nullptr, out_rem_n,
                out_loc_n ? out_loc : nullptr, out_loc_n,
                &rn2, &ln2) != OCELOT_OK) {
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

    const uint32_t keep = (cfg.max_keys > 0u && (decode_plan & 0x40u) != 0u) ? 1u : 0u;
    (void)ocelot_stream_encoder_reset(enc, &cfg, nullptr, keep);
    (void)ocelot_stream_decoder_reset(dec, &cfg, nullptr, keep);
    return 0;
}
