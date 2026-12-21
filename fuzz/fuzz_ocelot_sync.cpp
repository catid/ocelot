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

alignas(64) static uint8_t g_sync_enc_arena[16777216];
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

    /* O-12: Structure-aware encoder-backed Plane-2 / MT / large-max_diff (<= 100,000) & MTU (<= 8,192) fuzz pass */
    if (!req_gold && (ctl0 & 0x80u) != 0u && size >= 8u) {
        static constexpr uint32_t kDiffChoices[6] = {512u, 1024u, 2048u, 4096u, 16384u, 100000u};
        ocelot_sync_config_t scfg{};
        (void)ocelot_sync_config_init(&scfg, sizeof(scfg));
        scfg.key_bytes = kKbs[data[3] % 3u];
        const uint32_t smode = (data[3] >> 2u) % 3u;
        scfg.max_diff  = kDiffChoices[data[4] % 6u];
        scfg.max_keys  = (smode == 2u) ? 0u : 256u;
        scfg.mtu_bytes = static_cast<uint32_t>(96u + ((static_cast<uint32_t>(data[5]) * 8096u) / 255u));
        scfg.flags     = ((data[3] & 0x20u) ? OCELOT_SYNC_FLAG_G24 : 0u) |
                         ((smode == 1u) ? OCELOT_SYNC_FLAG_BORROW_SORTED : 0u);
        for (uint32_t i = 0u; i < 16u; ++i) scfg.session_id[i] = data[(6u + i) % size];

        size_t ews = 0u, dws2 = 0u, dmt2 = 0u;
        const uint32_t nt2 = (data[3] & 0x40u) ? 2u : 1u;
        if (ocelot_sync_encoder_workspace_bytes(&scfg, &ews) == OCELOT_OK && ews <= sizeof(g_sync_enc_arena) &&
            ocelot_sync_decoder_workspace_bytes(&scfg, &dws2) == OCELOT_OK && dws2 <= sizeof(g_sync_dec_arena) &&
            ocelot_sync_decoder_mt_scratch_bytes(&scfg, nt2, &dmt2) == OCELOT_OK && dmt2 <= sizeof(g_sync_mt_scratch)) {
            ocelot_sync_encoder_t* senc = nullptr;
            ocelot_sync_decoder_t* sdec = nullptr;
            if (ocelot_sync_encoder_init(&scfg, g_sync_enc_arena, ews, &senc) == OCELOT_OK &&
                ocelot_sync_decoder_init(&scfg, g_sync_dec_arena, dws2, &sdec) == OCELOT_OK) {
                const uint32_t kb = scfg.key_bytes;
                const uint32_t n_rem = static_cast<uint32_t>(data[6] % 48u);
                const uint32_t n_loc2 = static_cast<uint32_t>(data[7] % 16u);
                alignas(64) uint8_t rem_buf[48 * 32]{};
                alignas(64) uint8_t loc_buf[16 * 32]{};
                for (uint32_t i = 0u; i < n_rem; ++i) {
                    const uint64_t v = 0x100000ULL + i * 0x101ULL;
                    for (uint32_t b = 0u; b < 8u; ++b) rem_buf[i * kb + (kb - 1u - b)] = static_cast<uint8_t>(v >> (b * 8u));
                }
                for (uint32_t i = 0u; i < n_loc2; ++i) {
                    const uint64_t v = 0x100000ULL + i * 0x202ULL;
                    for (uint32_t b = 0u; b < 8u; ++b) loc_buf[i * kb + (kb - 1u - b)] = static_cast<uint8_t>(v >> (b * 8u));
                }
                (void)ocelot_sync_encoder_ingest_batch(senc, rem_buf, n_rem);
                (void)ocelot_sync_decoder_ingest_local_batch(sdec, loc_buf, n_loc2);
                uint8_t fbuf[8192];
                for (uint32_t f = 0u; f < 6u; ++f) {
                    size_t flen = 0u;
                    if (ocelot_sync_encoder_emit_frame(senc, fbuf, scfg.mtu_bytes, &flen) != OCELOT_OK) break;
                    if (((data[f % size] ^ f) & 7u) == 0u && flen > 16u) {
                        fbuf[16u + (data[(f + 1u) % size] % (flen - 16u))] ^= data[(f + 2u) % size];
                    }
                    (void)ocelot_sync_decoder_ingest_frame(sdec, fbuf, flen);
                    const void* slk2 = (smode == 1u) ? loc_buf : nullptr;
                    const size_t sln2 = (smode == 1u) ? n_loc2 : 0u;
                    const ocelot_status_t dst = (nt2 > 1u)
                        ? ocelot_sync_decoder_decode_mt(sdec, slk2, sln2, nt2, inline_pool, nullptr, g_sync_mt_scratch, dmt2)
                        : ocelot_sync_decoder_decode(sdec, slk2, sln2);
                    if (dst != OCELOT_NEED_MORE) break;
                }
            }
        }
    }
    return 0;
}
