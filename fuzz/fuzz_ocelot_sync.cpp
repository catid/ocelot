/*
 * Dedicated OCSY 1.0 libFuzzer Harness — Multi-Frame Bitstream, Parser & State Machine
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

namespace {

alignas(64) static uint8_t g_sync_dec_arena[16777216];
alignas(64) static uint8_t g_sync_mt_scratch[2097152];
alignas(64) static uint8_t g_sync_loc_keys[64 * 32];
alignas(64) static uint8_t g_sync_out_rem[512 * 32];
alignas(64) static uint8_t g_sync_out_loc[512 * 32];

static void inline_pool(void* /*ctx*/, uint32_t nt, ocelot_task_fn_t fn, void* tctx) {
    for (uint32_t t = 0u; t < nt; ++t) fn(tctx, t, nt);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const char* req_ev = std::getenv("OCELOT_FUZZ_REQUIRE_GOLD_SEED");
    const bool req_gold = (req_ev != nullptr && req_ev[0] == '1' && req_ev[1] == '\0');

    if (!data || size < 4u) {
        if (req_gold) __builtin_trap();
        return 0;
    }

    ocelot_sync_wire_header_t wh{};
    (void)ocelot_sync_wire_header_decode(data, size, &wh);

    const uint8_t ctl0 = data[0];
    const uint8_t ctl1 = data[1];
    const uint8_t ctl2 = data[2];
    const uint8_t* cur = data + 3u;
    size_t rem = size - 3u;

    static constexpr uint32_t kKbs[3] = {8u, 16u, 32u};
    ocelot_sync_config_t cfg{};
    (void)ocelot_sync_config_init(&cfg, sizeof(cfg));
    cfg.key_bytes = kKbs[ctl0 % 3u];
    const uint32_t mode = ((ctl0 >> 2u) & 3u) % 3u;
    cfg.max_keys = (mode == 2u) ? 0u : 64u;
    cfg.max_diff = static_cast<uint32_t>(16u + (ctl1 % 240u));
    cfg.mtu_bytes = static_cast<uint32_t>(96u + ((ctl2 & 15u) * 64u));
    cfg.flags = ((ctl0 & 0x20u) ? OCELOT_SYNC_FLAG_G24 : 0u) |
                ((mode == 1u) ? OCELOT_SYNC_FLAG_BORROW_SORTED : 0u);

    size_t dws = 0u, dmt = 0u;
    if (ocelot_sync_decoder_workspace_bytes(&cfg, &dws) != OCELOT_OK || dws > sizeof(g_sync_dec_arena)) {
        if (req_gold) __builtin_trap();
        return 0;
    }
    const uint32_t n_thr = (ctl0 & 0x40u) ? 2u : 1u;
    if (ocelot_sync_decoder_mt_scratch_bytes(&cfg, n_thr, &dmt) != OCELOT_OK || dmt > sizeof(g_sync_mt_scratch)) {
        if (req_gold) __builtin_trap();
        return 0;
    }

    ocelot_sync_decoder_t* dec = nullptr;
    if (ocelot_sync_decoder_init(&cfg, g_sync_dec_arena, dws, &dec) != OCELOT_OK) {
        if (req_gold) __builtin_trap();
        return 0;
    }

    const uint32_t n_loc = (ctl2 >> 4u) & 7u;
    for (uint32_t i = 0u; i < n_loc; ++i) {
        std::memset(g_sync_loc_keys + i * cfg.key_bytes, static_cast<int>(i + 1u), cfg.key_bytes);
    }
    if (ocelot_sync_decoder_ingest_local_batch(dec, g_sync_loc_keys, n_loc) != OCELOT_OK) {
        if (req_gold) __builtin_trap();
        return 0;
    }

    uint32_t accepted_frames = 0u;
    bool solved_ok = false;

    /* Feed length-prefixed OCSY frames (11-bit chunk length 0..2047) and trigger decode/decode_mt */
    for (uint32_t step = 0u; step < 32u && rem >= 2u; ++step) {
        size_t chunk = static_cast<size_t>(cur[0]) | (static_cast<size_t>(cur[1] & 7u) << 8u);
        cur += 2u;
        rem -= 2u;
        if (chunk > rem) chunk = rem;
        (void)ocelot_sync_wire_header_decode(cur, chunk, &wh);
        if (ocelot_sync_decoder_ingest_frame(dec, cur, chunk) == OCELOT_OK) {
            ++accepted_frames;
        }
        cur += chunk;
        rem -= chunk;

        const void* slk = (mode == 1u) ? g_sync_loc_keys : nullptr;
        const size_t sln = (mode == 1u) ? n_loc : 0u;
        const ocelot_status_t st = (n_thr > 1u)
            ? ocelot_sync_decoder_decode_mt(dec, slk, sln, n_thr, inline_pool, nullptr, g_sync_mt_scratch, dmt)
            : ocelot_sync_decoder_decode(dec, slk, sln);
        if (st == OCELOT_OK) {
            size_t rn = 0u, ln = 0u;
            if (ocelot_sync_decoder_diff_counts(dec, &rn, &ln) != OCELOT_OK) __builtin_trap();
            if (rn + ln > cfg.max_diff) __builtin_trap();
            if (rn <= 512u && ln <= 512u) {
                if (ocelot_sync_decoder_extract_diff(dec, g_sync_out_rem, rn, g_sync_out_loc, ln) != OCELOT_OK) {
                    __builtin_trap();
                }
            }
            solved_ok = true;
            break;
        }
    }

    if (req_gold && (accepted_frames == 0u || !solved_ok)) {
        __builtin_trap();
    }
    return 0;
}
