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

    static constexpr uint8_t kKbs[3] = {8u, 16u, 32u};
    const uint32_t mode = ((ctl0 >> 2u) & 3u) % 3u;
    ocelot_sync_config_t cfg{};
    cfg.key_bytes    = kKbs[(ctl0 & 3u) % 3u];
    cfg.orientation  = static_cast<uint8_t>((mode == 2u) ? OCELOT_ORIENT_MOD4 : OCELOT_ORIENT_MEMBER_INDEX);
    cfg.storage      = static_cast<uint8_t>(
        (mode == 2u) ? OCELOT_STORAGE_NONE : ((mode == 1u) ? OCELOT_STORAGE_SORTED_VIEW : OCELOT_STORAGE_OWNED_INDEX));
    cfg.head_moments = (ctl0 & 0x20u) ? 24u : 12u;
    cfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
    cfg.max_keys     = (mode == 0u) ? 64u : 0u;
    cfg.max_diff     = static_cast<uint32_t>(16u + (ctl1 % 240u));
    cfg.mtu_bytes    = static_cast<uint16_t>(96u + ((ctl2 & 15u) * 64u));
    cfg.session_id[0] = 0x5Au;

    const uint32_t n_thr = (ctl0 & 0x40u) ? 2u : 1u;
    ocelot_sync_plan_t dplan{};
    if (ocelot_sync_plan(&cfg, n_thr, &dplan) != OCELOT_OK ||
        dplan.decoder_workspace_bytes > sizeof(g_sync_dec_arena) ||
        dplan.decoder_scratch_bytes > sizeof(g_sync_mt_scratch)) {
        if (req_gold) __builtin_trap();
        return 0;
    }

    const ocelot_exec_t dec_ex = {n_thr, inline_pool, nullptr, g_sync_mt_scratch, dplan.decoder_scratch_bytes};
    ocelot_sync_decoder_t* dec = nullptr;
    if (ocelot_sync_decoder_init(&cfg, g_sync_dec_arena, dplan.decoder_workspace_bytes,
                                 (n_thr > 1u) ? &dec_ex : nullptr, &dec) != OCELOT_OK) {
        if (req_gold) __builtin_trap();
        return 0;
    }

    const uint32_t n_loc = (ctl2 >> 4u) & 7u;
    for (uint32_t i = 0u; i < n_loc; ++i) {
        std::memset(g_sync_loc_keys + i * cfg.key_bytes, static_cast<int>(i + 1u), cfg.key_bytes);
    }
    const ocelot_status_t lst = (mode == 1u)
        ? ocelot_sync_decoder_set_sorted_local(dec, (n_loc > 0u) ? g_sync_loc_keys : nullptr, n_loc)
        : ocelot_sync_decoder_ingest_local_batch(dec, (n_loc > 0u) ? g_sync_loc_keys : nullptr, n_loc);
    if (lst != OCELOT_OK) {
        if (req_gold) __builtin_trap();
        return 0;
    }

    uint32_t accepted_frames = 0u;
    bool solved_ok = false;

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

        ocelot_progress_t prog{};
        const ocelot_status_t st = ocelot_sync_decoder_poll(dec, &prog);
        if (st == OCELOT_OK && prog.kind == OCELOT_PROGRESS_VERIFIED) {
            ocelot_diff_view_t dv{};
            if (ocelot_sync_decoder_diff_view(dec, &dv) != OCELOT_OK) __builtin_trap();
            if (prog.remote_count + prog.local_count > dplan.canonical_max_diff) __builtin_trap();
            if (prog.remote_count <= 512u && prog.local_count <= 512u) {
                size_t rn = 0u, ln = 0u;
                if (ocelot_sync_decoder_extract_diff(
                        dec, g_sync_out_rem, 512u, g_sync_out_loc, 512u, &rn, &ln) != OCELOT_OK) {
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

    /* Structure-aware encoder-backed Plane-2 / MT / large-max_diff (<= 100,000) & MTU (<= 8,192) fuzz pass */
    if (!req_gold && (ctl0 & 0x80u) != 0u && size >= 8u) {
        static constexpr uint32_t kDiffChoices[6] = {512u, 1024u, 2048u, 4096u, 16384u, 100000u};
        const uint32_t smode = (data[3] >> 2u) % 3u;
        ocelot_sync_config_t ecfg{};
        ecfg.key_bytes    = kKbs[(data[3] & 3u) % 3u];
        ecfg.orientation  = static_cast<uint8_t>((smode == 2u) ? OCELOT_ORIENT_MOD4 : OCELOT_ORIENT_MEMBER_INDEX);
        ecfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
        ecfg.head_moments = (data[3] & 0x20u) ? 24u : 12u;
        ecfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        ecfg.max_diff     = kDiffChoices[data[4] % 6u];
        ecfg.mtu_bytes    = static_cast<uint16_t>(96u + ((static_cast<uint32_t>(data[5]) * 8096u) / 255u));
        for (uint32_t i = 0u; i < 16u; ++i) ecfg.session_id[i] = data[(6u + i) % size];
        ecfg.session_id[0] |= 1u;

        ocelot_sync_config_t dcfg = ecfg;
        dcfg.storage  = static_cast<uint8_t>(
            (smode == 2u) ? OCELOT_STORAGE_NONE : ((smode == 1u) ? OCELOT_STORAGE_SORTED_VIEW : OCELOT_STORAGE_OWNED_INDEX));
        dcfg.max_keys = (smode == 0u) ? 256u : 0u;

        const uint32_t nt2 = (data[3] & 0x40u) ? 2u : 1u;
        ocelot_sync_plan_t ep2{}, dp2{};
        if (ocelot_sync_plan(&ecfg, 1u, &ep2) == OCELOT_OK && ep2.encoder_workspace_bytes <= sizeof(g_sync_enc_arena) &&
            ocelot_sync_plan(&dcfg, nt2, &dp2) == OCELOT_OK && dp2.decoder_workspace_bytes <= sizeof(g_sync_dec_arena) &&
            dp2.decoder_scratch_bytes <= sizeof(g_sync_mt_scratch)) {
            const ocelot_exec_t dex2 = {nt2, inline_pool, nullptr, g_sync_mt_scratch, dp2.decoder_scratch_bytes};
            ocelot_sync_encoder_t* senc = nullptr;
            ocelot_sync_decoder_t* sdec = nullptr;
            if (ocelot_sync_encoder_init(&ecfg, g_sync_enc_arena, ep2.encoder_workspace_bytes, nullptr, &senc) == OCELOT_OK &&
                ocelot_sync_decoder_init(&dcfg, g_sync_dec_arena, dp2.decoder_workspace_bytes,
                                         (nt2 > 1u) ? &dex2 : nullptr, &sdec) == OCELOT_OK) {
                const uint32_t kb = ecfg.key_bytes;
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
                (void)ocelot_sync_encoder_ingest_batch(senc, (n_rem > 0u) ? rem_buf : nullptr, n_rem);
                if (smode == 1u) {
                    (void)ocelot_sync_decoder_set_sorted_local(sdec, (n_loc2 > 0u) ? loc_buf : nullptr, n_loc2);
                } else {
                    (void)ocelot_sync_decoder_ingest_local_batch(sdec, (n_loc2 > 0u) ? loc_buf : nullptr, n_loc2);
                }
                uint8_t fbuf[8192];
                for (uint32_t f = 0u; f < 6u; ++f) {
                    size_t flen = 0u;
                    if (ocelot_sync_encoder_emit_frame(senc, fbuf, ecfg.mtu_bytes, &flen) != OCELOT_OK) break;
                    if (((data[f % size] ^ f) & 7u) == 0u && flen > 16u) {
                        fbuf[16u + (data[(f + 1u) % size] % (flen - 16u))] ^= data[(f + 2u) % size];
                    }
                    (void)ocelot_sync_decoder_ingest_frame(sdec, fbuf, flen);
                    ocelot_progress_t prog2{};
                    const ocelot_status_t dst = ocelot_sync_decoder_poll(sdec, &prog2);
                    if (dst != OCELOT_OK || prog2.kind == OCELOT_PROGRESS_VERIFIED) break;
                }
            }
        }
    }
    return 0;
}
