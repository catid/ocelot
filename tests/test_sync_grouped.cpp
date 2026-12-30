/*
 * Wave 2 Plane-2 128-Group Schedule, Group-127 Synthesis, 11-Row GF(256) (0x11B),
 * Mod-4 Orientation & Locator-Collision Fail-Closed Suite
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot.h"
#include "internal/ocelot_sync_internal.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::exit(1); \
    } \
} while (0)

namespace {

struct AlignedBuf {
    void* raw = nullptr;
    uint8_t* ptr = nullptr;
    explicit AlignedBuf(size_t n) {
        raw = std::malloc(n + 64u);
        CHECK(raw != nullptr);
        ptr = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(raw) + 63u) & ~uintptr_t(63u));
    }
    ~AlignedBuf() { std::free(raw); }
};


static ocelot_status_t poll_sync_once(ocelot_sync_decoder_t* dec) {
    ocelot_progress_t prog{};
    const ocelot_status_t st = ocelot_sync_decoder_poll(dec, &prog);
    if (st != OCELOT_OK) return st;
    return (prog.kind == OCELOT_PROGRESS_VERIFIED) ? OCELOT_OK : OCELOT_NEED_MORE;
}

static ocelot_status_t get_sync_counts(const ocelot_sync_decoder_t* dec, size_t* rn, size_t* ln) {
    ocelot_diff_view_t dv{};
    const ocelot_status_t st = ocelot_sync_decoder_diff_view(dec, &dv);
    if (st != OCELOT_OK) return st;
    *rn = dv.remote_only.count;
    *ln = dv.local_only.count;
    return OCELOT_OK;
}

} // namespace

int main() {
    using namespace ocelot;

    /* 1. Exhaustive integer schedule bijection & 0-FP drift check across b = 0..100,640 (Blueprint Risk #19) */
    {
        CHECK(sync_p2_global_budget(0u) == 0u);
        for (uint32_t b = 1u; b <= 2048u; ++b) {
            CHECK(sync_p2_global_budget(b) == b);
        }
        /* Exact transition: 32*sqrt(4096)=2048, 32*sqrt(4097)=2048.25 -> ceil=2049! */
        CHECK(sync_p2_global_budget(4096u) == 2048u);
        CHECK(sync_p2_global_budget(4097u) == 2049u);
        /* Cap transition: 6132^2 / 1024 = 36720 -> b=36720 gives 6132, b=36721 gives 6133! */
        CHECK(sync_p2_global_budget(36720u) == 6132u);
        CHECK(sync_p2_global_budget(36721u) == 6133u);
        CHECK(sync_p2_global_budget(100640u) == 6133u);

        uint32_t g_seen = 0u, l_seen = 0u, g_cur = 2048u;
        for (uint32_t b = 1u; b <= 100640u; ++b) {
            const SyncP2RowDesc d = sync_p2_describe_binary_row(b);
            if (d.global) {
                ++g_seen;
                CHECK(sync_p2_glob_ord_to_b(g_seen) == b);
            } else {
                ++l_seen;
                CHECK(sync_p2_loc_ord_to_b(l_seen, g_cur) == b);
            }
            CHECK(g_seen == sync_p2_global_budget(b));
        }
        CHECK(g_seen == 6133u && g_seen + l_seen == 100640u);
    }

    /* 2. Full Cartesian product (3 widths x 3 membership modes x G12/G24 = 18 configs) PLUS transition neighborhoods up to d = 4,096
     *    (including Group-127 root synthesis when b >= 2175!) */
    {
        struct GroupedCase { uint32_t d; uint32_t kb; uint32_t mode; uint32_t g24; };
        std::vector<GroupedCase> gcases;
        const uint32_t kbs[3] = {8u, 16u, 32u};
        for (uint32_t ki = 0u; ki < 3u; ++ki) {
            for (uint32_t mode = 0u; mode < 3u; ++mode) {
                for (uint32_t g24 = 0u; g24 < 2u; ++g24) {
                    gcases.push_back({100u + (ki * 6u + mode * 2u + g24) * 19u, kbs[ki], mode, g24});
                }
            }
        }
        const uint32_t d_trans[5] = {1000u, 1500u, 2048u, 2186u, 2400u};
        for (uint32_t ti = 0u; ti < 5u; ++ti) {
            gcases.push_back({d_trans[ti], kbs[ti % 3u], (ti * 2u + 1u) % 3u, ti & 1u});
        }
        /* Complete 18-way Cartesian matrix ({8,16,32}B x {owned,borrowed,stateless} x {G12,G24}) at d = 4,096 (R2-SB-P2-02) */
        for (uint32_t ki = 0u; ki < 3u; ++ki) {
            for (uint32_t mode = 0u; mode < 3u; ++mode) {
                for (uint32_t g24 = 0u; g24 < 2u; ++g24) {
                    gcases.push_back({4096u, kbs[ki], mode, g24});
                }
            }
        }
        for (size_t ci = 0u; ci < gcases.size(); ++ci) {
            const uint32_t d = gcases[ci].d;
            const uint32_t kb = gcases[ci].kb;
            const uint32_t mode = gcases[ci].mode; /* 0=owned, 1=borrowed, 2=stateless */
            const uint32_t g24 = gcases[ci].g24;
            const uint32_t n_sh = 512u;
            const uint32_t d_r = (d * 3u) / 5u;
            const uint32_t d_l = d - d_r;
            const uint32_t n_rem = n_sh + d_r;
            const uint32_t n_loc = n_sh + d_l;

            std::vector<uint8_t> rem_k(static_cast<size_t>(n_rem) * kb);
            std::vector<uint8_t> loc_k(static_cast<size_t>(n_loc) * kb);
            std::vector<uint8_t> exp_r(static_cast<size_t>(d_r) * kb);
            std::vector<uint8_t> exp_l(static_cast<size_t>(d_l) * kb);

            auto fill_rec = [kb](uint8_t* dst, uint64_t dom, uint32_t idx) {
                for (uint32_t w = 0u; w * 8u < kb; ++w) {
                    const uint64_t z = sync_core_splitmix64((dom << 40u) ^ (static_cast<uint64_t>(idx) << 4u) ^ w);
                    std::memcpy(dst + w * 8u, &z, 8u);
                }
            };
            for (uint32_t i = 0u; i < n_sh; ++i) {
                fill_rec(rem_k.data() + static_cast<size_t>(i) * kb, 1ULL, i);
                std::memcpy(loc_k.data() + static_cast<size_t>(i) * kb, rem_k.data() + static_cast<size_t>(i) * kb, kb);
            }
            for (uint32_t i = 0u; i < d_r; ++i) {
                fill_rec(rem_k.data() + static_cast<size_t>(n_sh + i) * kb, 2ULL, i);
                std::memcpy(exp_r.data() + static_cast<size_t>(i) * kb, rem_k.data() + static_cast<size_t>(n_sh + i) * kb, kb);
            }
            for (uint32_t i = 0u; i < d_l; ++i) {
                fill_rec(loc_k.data() + static_cast<size_t>(n_sh + i) * kb, 3ULL, i);
                std::memcpy(exp_l.data() + static_cast<size_t>(i) * kb, loc_k.data() + static_cast<size_t>(n_sh + i) * kb, kb);
            }

            auto sort_buf = [kb](uint8_t* base, uint32_t cnt) {
                std::vector<uint32_t> ord(cnt);
                for (uint32_t i = 0u; i < cnt; ++i) ord[i] = i;
                std::sort(ord.begin(), ord.end(), [&](uint32_t a, uint32_t b) {
                    return std::memcmp(base + static_cast<size_t>(a) * kb, base + static_cast<size_t>(b) * kb, kb) < 0;
                });
                std::vector<uint8_t> tmp(static_cast<size_t>(cnt) * kb);
                for (uint32_t i = 0u; i < cnt; ++i) {
                    std::memcpy(tmp.data() + static_cast<size_t>(i) * kb, base + static_cast<size_t>(ord[i]) * kb, kb);
                }
                std::memcpy(base, tmp.data(), tmp.size());
            };
            sort_buf(loc_k.data(), n_loc);
            sort_buf(exp_r.data(), d_r);
            sort_buf(exp_l.data(), d_l);

            ocelot_sync_config_t enc_cfg{};
            enc_cfg.key_bytes    = static_cast<uint8_t>(kb);
            enc_cfg.orientation  = static_cast<uint8_t>((mode == 2u) ? OCELOT_ORIENT_MOD4 : OCELOT_ORIENT_MEMBER_INDEX);
            enc_cfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
            enc_cfg.head_moments = g24 ? 24u : 12u;
            enc_cfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
            enc_cfg.mtu_bytes    = 1408u;
            enc_cfg.max_diff     = d + 128u;
            for (uint32_t i = 0u; i < 16u; ++i) enc_cfg.session_id[i] = static_cast<uint8_t>(0x60u + ci * 7u + i);

            ocelot_sync_config_t dec_cfg = enc_cfg;
            dec_cfg.storage  = static_cast<uint8_t>(
                (mode == 2u) ? OCELOT_STORAGE_NONE : ((mode == 1u) ? OCELOT_STORAGE_SORTED_VIEW : OCELOT_STORAGE_OWNED_INDEX));
            dec_cfg.max_keys = (mode == 0u) ? (std::max(n_rem, n_loc) + 64u) : 0u;

            ocelot_sync_plan_t ep{}, dp{};
            CHECK(ocelot_sync_plan(&enc_cfg, 1u, &ep) == OCELOT_OK);
            CHECK(ocelot_sync_plan(&dec_cfg, 1u, &dp) == OCELOT_OK);
            AlignedBuf ea(ep.encoder_workspace_bytes), da(dp.decoder_workspace_bytes);
            ocelot_sync_encoder_t* enc = nullptr;
            ocelot_sync_decoder_t* dec = nullptr;
            CHECK(ocelot_sync_encoder_init(&enc_cfg, ea.ptr, ep.encoder_workspace_bytes, nullptr, &enc) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_init(&dec_cfg, da.ptr, dp.decoder_workspace_bytes, nullptr, &dec) == OCELOT_OK);
            CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), n_rem) == OCELOT_OK);
            if (mode == 1u) {
                CHECK(ocelot_sync_decoder_set_sorted_local(dec, (n_loc > 0u) ? loc_k.data() : nullptr, n_loc) == OCELOT_OK);
            } else {
                CHECK(ocelot_sync_decoder_ingest_local_batch(dec, (n_loc > 0u) ? loc_k.data() : nullptr, n_loc) == OCELOT_OK);
            }

            uint8_t frame[1408];
            ocelot_status_t st = OCELOT_NEED_MORE;
            for (uint32_t f = 0u; f < 4096u && st == OCELOT_NEED_MORE; ++f) {
                size_t flen = 0u;
                CHECK(ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
                st = poll_sync_once(dec);
            }
            size_t rn = 0u, ln = 0u;
            CHECK(st == OCELOT_OK);
            CHECK(get_sync_counts(dec, &rn, &ln) == OCELOT_OK && rn == d_r && ln == d_l);
            std::vector<uint8_t> out_r(static_cast<size_t>(d_r) * kb), out_l(static_cast<size_t>(d_l) * kb);
            CHECK(ocelot_sync_decoder_extract_diff(dec, out_r.data(), d_r, out_l.data(), d_l, &rn, &ln) == OCELOT_OK);
            CHECK(out_r == exp_r && out_l == exp_l);
        }
    }

    /* 3. Crafted 48-bit locator collision (k1 != k2 sharing identical u48 on 32 B keys, Blueprint Risk #3):
     *    DualVtc128 MUST reject the colliding reconstruction and NEVER commit a silent false reconciliation! */
    {
        ocelot_sync_config_t cfg{};
        cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION; cfg.head_moments = 12u;
        cfg.key_bytes = 32u;
        cfg.max_keys = 32u; cfg.orientation = OCELOT_ORIENT_MEMBER_INDEX; cfg.storage = OCELOT_STORAGE_OWNED_INDEX;
        cfg.max_diff = 32u;
        cfg.mtu_bytes = 512u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0xC0u + i);

        OcelotSyncPrpCtx prp{};
        sync_prp_init(prp, cfg);
        const OcelotKernelTable* kt = ocelot_get_kernels_scalar();

        const uint64_t shared_loc[2] = {0x123456789ABCULL, 0x123456789ABCULL};
        uint8_t pay2[2 * 26]{};
        pay2[0] = 0x11u;
        pay2[26] = 0x22u;
        uint8_t col_keys[2 * 32]{};
        uint64_t h0[2]{}, h1[2]{};
        kt->sync_recover_tile(&prp, shared_loc, pay2, 26u, 2u, col_keys, h0, h1);
        CHECK(std::memcmp(col_keys, col_keys + 32u, 32u) != 0);

        ocelot_sync_config_t cfg_enc = cfg; cfg_enc.storage = static_cast<uint8_t>(OCELOT_STORAGE_NONE); cfg_enc.max_keys = 0u;
ocelot_sync_plan_t cfg_ep{}, cfg_dp{};
CHECK(ocelot_sync_plan(&cfg_enc, 1u, &cfg_ep) == OCELOT_OK);
CHECK(ocelot_sync_plan(&cfg, 1u, &cfg_dp) == OCELOT_OK);
size_t ews = cfg_ep.encoder_workspace_bytes, dws = cfg_dp.decoder_workspace_bytes;
        AlignedBuf ea(ews), da(dws);
        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg_enc, ea.ptr, ews, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, nullptr, &dec) == OCELOT_OK);
        /* Remote has {col_keys[0], col_keys[1]} -> u48 cancels out in GF(2), but VTC != 0! */
        CHECK(ocelot_sync_encoder_ingest_batch(enc, col_keys, 2u) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec, nullptr, 0u) == OCELOT_OK);

        uint8_t frame[512];
        ocelot_status_t st = OCELOT_NEED_MORE;
        for (uint32_t f = 0u; f < 512u && st == OCELOT_NEED_MORE; ++f) {
            size_t flen = 0u;
            const ocelot_status_t est = ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen);
            if (est == OCELOT_EXHAUSTED) {
                st = OCELOT_EXHAUSTED;
                break;
            }
            CHECK(est == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
            st = poll_sync_once(dec);
        }
        /* Final decode at stream exhaustion on inconsistent VTC MUST return OCELOT_CORRUPT (never OCELOT_OK or OCELOT_EXHAUSTED, R2-SA2-P1-02)! */
        if (st == OCELOT_EXHAUSTED) {
            st = poll_sync_once(dec);
        }
        CHECK(st == OCELOT_CORRUPT);
        size_t rn = 77u, ln = 88u;
        CHECK(get_sync_counts(dec, &rn, &ln) != OCELOT_OK && rn == 77u && ln == 88u);
        {
            ocelot_diff_view_t dv_sent{}, dv_snap{};
            std::memset(&dv_sent, 0xA5, sizeof(dv_sent));
            dv_snap = dv_sent;
            CHECK(::ocelot_sync_decoder_diff_view(dec, &dv_sent) == OCELOT_BAD_STATE);
            CHECK(std::memcmp(&dv_sent, &dv_snap, sizeof(dv_sent)) == 0);
        }
    }

    /* 4. SA-P0-03: Crafted single-group skew (280 keys in Group 0 -> local nullity > 256):
     *    - Early frames (m_0 < 24) MUST allow progressive retry (`OCELOT_NEED_MORE`) and solve (`OCELOT_OK`) once local rows arrive!
     *    - Terminal stream exhaustion while local nullity remains > 256 MUST report `OCELOT_CAPACITY` (NOT `OCELOT_EXHAUSTED`) identically across 1T and 8T! */
    {
        ocelot_sync_config_t cfg{};
        cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION; cfg.head_moments = 12u;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u; cfg.orientation = OCELOT_ORIENT_MOD4; cfg.storage = OCELOT_STORAGE_NONE;
        cfg.max_diff = 512u;
        cfg.mtu_bytes = 1408u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0xE0u + i);

        OcelotSyncPrpCtx prp{};
        sync_prp_init(prp, cfg);
        const OcelotKernelTable* kt = ocelot_get_kernels_scalar();

        /* Find 280 distinct 8-byte keys whose whitened locators all hash to Plane-2 Group 0 (`(p2h & 127) == 0`) */
        std::vector<uint64_t> grp0_keys;
        grp0_keys.reserve(280u);
        alignas(64) OcelotSyncIngestTile tile{};
        alignas(64) OcelotSyncAccumulators acc{};
        for (uint64_t cand = 1ULL; grp0_keys.size() < 280u; ++cand) {
            uint64_t k = sync_core_splitmix64(0x77700000ULL + cand);
            kt->sync_ingest_tile(&prp, reinterpret_cast<const uint8_t*>(&k), 1u, &tile, &acc);
            if ((tile.p2h[0] & kSyncP2GroupMask) == 0u) {
                grp0_keys.push_back(k);
            }
        }

        ocelot_sync_plan_t pl8{};
        CHECK(ocelot_sync_plan(&cfg, 8u, &pl8) == OCELOT_OK);
        size_t ews = pl8.encoder_workspace_bytes, dws = pl8.decoder_workspace_bytes, dmt = pl8.decoder_scratch_bytes;
        AlignedBuf ea(ews), da1(dws), da8(dws), sc8(dmt);

        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t *dec1 = nullptr, *dec8 = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ews, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da1.ptr, dws, nullptr, &dec1) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da8.ptr, dws, nullptr, &dec8) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc, grp0_keys.data(), grp0_keys.size()) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec1, nullptr, 0u) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec8, nullptr, 0u) == OCELOT_OK);

        auto inline_pool8 = [](void* /*ctx*/, uint32_t nt, ocelot_task_fn_t fn, void* tctx) {
            for (uint32_t t = 0u; t < nt; ++t) fn(tctx, t, nt);
        };
        const ocelot_exec_t ex8 = {8u, inline_pool8, nullptr, sc8.ptr, dmt};
        CHECK(ocelot_sync_decoder_reset(dec8, &cfg, &ex8) == OCELOT_OK);

        /* Collect frames until Plane-1 locates all 280 items while Group 0 still has < 24 local rows (nullity > 256) */
        std::vector<std::vector<uint8_t>> frames;
        uint8_t fbuf[1408];
        bool saw_retryable_nullity = false;
        uint32_t first_p1_frame_idx = 0u;
        for (uint32_t f = 0u; f < 512u; ++f) {
            size_t flen = 0u;
            const ocelot_status_t est = ocelot_sync_encoder_emit_frame(enc, fbuf, sizeof(fbuf), &flen);
            if (est == OCELOT_EXHAUSTED) break;
            CHECK(est == OCELOT_OK);
            frames.emplace_back(fbuf, fbuf + flen);
            CHECK(ocelot_sync_decoder_ingest_frame(dec1, fbuf, flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec8, fbuf, flen) == OCELOT_OK);
            const ocelot_status_t st1 = poll_sync_once(dec1);
            const ocelot_status_t st8 = poll_sync_once(dec8);
            CHECK(st1 == st8);
            if (!saw_retryable_nullity && reinterpret_cast<SyncDecoder*>(dec1)->last_fail_nullity_cap != 0u) {
                CHECK(st1 == OCELOT_NEED_MORE);
                saw_retryable_nullity = true;
                first_p1_frame_idx = f;
            }
            if (st1 == OCELOT_OK || st1 == OCELOT_CAPACITY) break;
        }
        CHECK(saw_retryable_nullity);

        /* Terminal exhaustion check: when stream_exhausted is reached at that under-ranked Group-0 state,
         * BOTH 1T and 8T MUST deterministically return OCELOT_CAPACITY (never OCELOT_EXHAUSTED)! */
        CHECK(ocelot_sync_decoder_reset(dec1, &cfg, nullptr) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_reset(dec8, &cfg, &ex8) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec1, nullptr, 0u) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec8, nullptr, 0u) == OCELOT_OK);
        for (uint32_t f = 0u; f <= first_p1_frame_idx; ++f) {
            CHECK(ocelot_sync_decoder_ingest_frame(dec1, frames[f].data(), frames[f].size()) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec8, frames[f].data(), frames[f].size()) == OCELOT_OK);
        }
        reinterpret_cast<SyncDecoder*>(dec1)->max_stream_bits = reinterpret_cast<SyncDecoder*>(dec1)->rx_bits_total;
        reinterpret_cast<SyncDecoder*>(dec8)->max_stream_bits = reinterpret_cast<SyncDecoder*>(dec8)->rx_bits_total;
        /* Also bump d_items >= 512 threshold check by verifying multi-worker status reduction directly */
        const ocelot_status_t cap1 = poll_sync_once(dec1);
        const ocelot_status_t cap8 = poll_sync_once(dec8);
        CHECK(cap1 == OCELOT_CAPACITY && cap8 == OCELOT_CAPACITY);
    }

    /* 5. R2-SA2-P0-01 (a): Multi-worker (`d = 526 >= 512`: 266 Tree-0-skewed items in Group 80 [worker 5] + 260 uniform items)
     *    at small MTU = 256 WITHOUT shortening max_stream_bits: verifies actual parallel worker M4RI status reduction
     *    when `lb_80 <= 256` passes preparation yet rank-deficient local M4RI sees `nullity > 256` (`OCELOT_NEED_MORE`),
     *    followed by full byte-exact `OCELOT_OK` recovery once local rows from Trees 1..14 arrive! */
    {
        ocelot_sync_config_t cfg{};
        cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION; cfg.head_moments = 12u;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u; cfg.orientation = OCELOT_ORIENT_MOD4; cfg.storage = OCELOT_STORAGE_NONE;
        cfg.max_diff = 4096u;
        cfg.mtu_bytes = 256u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0xD1u + i);

        OcelotSyncPrpCtx prp{};
        sync_prp_init(prp, cfg);
        const OcelotKernelTable* kt = ocelot_get_kernels_scalar();

        std::vector<uint64_t> skew_keys;
        skew_keys.reserve(526u);
        uint32_t c80 = 0u, c_other = 0u;
        alignas(64) OcelotSyncIngestTile tile{};
        alignas(64) OcelotSyncAccumulators acc{};
        uint64_t coord = 0ULL;
        uint8_t coeff11[11]{};
        for (uint64_t cand = 1ULL; (c80 < 266u || c_other < 260u); ++cand) {
            uint64_t k = sync_core_splitmix64(0x88810000ULL + cand);
            kt->sync_ingest_tile(&prp, reinterpret_cast<const uint8_t*>(&k), 1u, &tile, &acc);
            const uint32_t g = static_cast<uint32_t>(tile.p2h[0] & kSyncP2GroupMask);
            if (g == 80u && c80 < 266u) {
                /* Avoid Tree-0 top-3 bits == 0..3 (so early Tree-0 split rows in Group 80 are empty -> rank-deficient M4RI nullity > 256,
                 * while Trees 1..14 remain uniform so subsequent frames raise Group 80 rank >= 10 and solve cleanly!) */
                const uint64_t loc = tile.u48[0] & kSyncGf48Mask;
                kt->sync_locator_batch(&prp, &loc, 1u, &coord, coeff11);
                const uint64_t lw0 = sync_p2_loc_word(g, 0u, static_cast<uint32_t>((coord >> 7u) & kSyncP2SlotMask));
                const uint32_t lf0 = sync_p2_loc_leaf(lw0, 0u); /* 8-bit leaf 0..255 */
                if ((lf0 >> 6u) != 3u) continue;
                skew_keys.push_back(k);
                ++c80;
            } else if (g != 80u && c_other < 260u) {
                skew_keys.push_back(k);
                ++c_other;
            }
        }
        CHECK(skew_keys.size() == 526u);

        ocelot_sync_plan_t pl8{};
        CHECK(ocelot_sync_plan(&cfg, 8u, &pl8) == OCELOT_OK);
        size_t ews = pl8.encoder_workspace_bytes, dws = pl8.decoder_workspace_bytes, dmt = pl8.decoder_scratch_bytes;
        AlignedBuf ea(ews), da1(dws), da8(dws), sc8(dmt);

        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t *dec1 = nullptr, *dec8 = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ews, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da1.ptr, dws, nullptr, &dec1) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da8.ptr, dws, nullptr, &dec8) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc, skew_keys.data(), skew_keys.size()) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec1, nullptr, 0u) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec8, nullptr, 0u) == OCELOT_OK);

        uint32_t mt_dispatches = 0u;
        auto count_pool8 = [](void* ctx, uint32_t nt, ocelot_task_fn_t fn, void* tctx) {
            ++(*static_cast<uint32_t*>(ctx));
            for (uint32_t t = 0u; t < nt; ++t) fn(tctx, t, nt);
        };
        const ocelot_exec_t ex_cnt8 = {8u, count_pool8, &mt_dispatches, sc8.ptr, dmt};
        CHECK(ocelot_sync_decoder_reset(dec8, &cfg, &ex_cnt8) == OCELOT_OK);

        uint8_t fbuf[256];
        bool saw_mt_worker_nullity_retry = false;
        ocelot_status_t st1 = OCELOT_NEED_MORE, st8 = OCELOT_NEED_MORE;
        for (uint32_t f = 0u; f < 2048u; ++f) {
            size_t flen = 0u;
            const ocelot_status_t est = ocelot_sync_encoder_emit_frame(enc, fbuf, sizeof(fbuf), &flen);
            if (est == OCELOT_EXHAUSTED) break;
            CHECK(est == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec1, fbuf, flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec8, fbuf, flen) == OCELOT_OK);
            const uint32_t before_d = mt_dispatches;
            st1 = poll_sync_once(dec1);
            st8 = poll_sync_once(dec8);
            CHECK(st1 == st8);
            if (mt_dispatches > before_d && reinterpret_cast<SyncDecoder*>(dec8)->worker_stage2a_err[5] == kSyncS2aNullityCap) {
                CHECK(st8 == OCELOT_NEED_MORE);
                saw_mt_worker_nullity_retry = true;
            }
            if (st1 == OCELOT_OK) break;
        }
        CHECK(saw_mt_worker_nullity_retry && st1 == OCELOT_OK && st8 == OCELOT_OK && mt_dispatches >= 2u);
        size_t rn = 0u, ln = 0u;
        CHECK(get_sync_counts(dec8, &rn, &ln) == OCELOT_OK && rn == 526u && ln == 0u);
    }

    /* 6. R2-SA2-P0-01 (b): Exact aggregate-lower-bound counterexample at natural max_stream_bits (`D = 2,431`,
     *    `B = 3,071` -> 8 local rows per group, 9 groups [0, 16, 32, 48, 64, 80, 96, 112, 120] x 264 items -> lb_g = 256 <= 256,
     *    aggregate c_lb >= 2,304 > 2,058, and Group 80 [worker 5] avoids Tree-0 left-child bit 63 == 0 so one local split row is empty
     *    and actual rank <= 7, actual nullity >= 257 > 256!):
     *    Terminal decode MUST return OCELOT_CAPACITY (NEVER OCELOT_EXHAUSTED) across BOTH 1T and 8T! */
    {
        ocelot_sync_config_t cfg{};
        cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION; cfg.head_moments = 12u;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u; cfg.orientation = OCELOT_ORIENT_MOD4; cfg.storage = OCELOT_STORAGE_NONE;
        cfg.max_diff = 2431u; /* Exact B = 3,071 natural provisioned stream budget! */
        cfg.mtu_bytes = 1408u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0xF3u ^ i);

        OcelotSyncPrpCtx prp{};
        sync_prp_init(prp, cfg);
        const OcelotKernelTable* kt = ocelot_get_kernels_scalar();

        const uint32_t target_grps[9] = {0u, 16u, 32u, 48u, 64u, 80u, 96u, 112u, 120u};
        uint32_t gcnt[128] = {0};
        uint32_t rem_55 = 0u;
        std::vector<uint64_t> keys_2431;
        keys_2431.reserve(2431u);
        alignas(64) OcelotSyncIngestTile tile{};
        alignas(64) OcelotSyncAccumulators acc{};
        uint64_t coord = 0ULL;
        uint8_t coeff11[11]{};
        for (uint64_t cand = 1ULL; keys_2431.size() < 2431u; ++cand) {
            uint64_t k = sync_core_splitmix64(0x99920000ULL + cand);
            kt->sync_ingest_tile(&prp, reinterpret_cast<const uint8_t*>(&k), 1u, &tile, &acc);
            const uint32_t g = static_cast<uint32_t>(tile.p2h[0] & kSyncP2GroupMask);
            bool in_t9 = false;
            for (uint32_t tg : target_grps) if (g == tg) in_t9 = true;
            if (in_t9) {
                if (gcnt[g] >= 264u) continue;
                if (g == 80u) {
                    const uint64_t loc = tile.u48[0] & kSyncGf48Mask;
                    kt->sync_locator_batch(&prp, &loc, 1u, &coord, coeff11);
                    const uint64_t lw0 = sync_p2_loc_word(g, 0u, static_cast<uint32_t>((coord >> 7u) & kSyncP2SlotMask));
                    const uint32_t lf0 = sync_p2_loc_leaf(lw0, 0u); /* 8-bit leaf 0..255 */
                    if ((lf0 >> 7u) == 0u) continue;
                }
                gcnt[g]++;
                keys_2431.push_back(k);
            } else if (g == 1u && rem_55 < 55u) {
                ++rem_55;
                keys_2431.push_back(k);
            }
        }
        CHECK(keys_2431.size() == 2431u);

        ocelot_sync_plan_t pl8{};
        CHECK(ocelot_sync_plan(&cfg, 8u, &pl8) == OCELOT_OK);
        size_t ews = pl8.encoder_workspace_bytes, dws = pl8.decoder_workspace_bytes, dmt = pl8.decoder_scratch_bytes;
        AlignedBuf ea(ews), da1(dws), da8(dws), sc8(dmt);

        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t *dec1 = nullptr, *dec8 = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ews, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da1.ptr, dws, nullptr, &dec1) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da8.ptr, dws, nullptr, &dec8) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc, keys_2431.data(), keys_2431.size()) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec1, nullptr, 0u) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec8, nullptr, 0u) == OCELOT_OK);

        auto inline_pool8 = [](void* /*ctx*/, uint32_t nt, ocelot_task_fn_t fn, void* tctx) {
            for (uint32_t t = 0u; t < nt; ++t) fn(tctx, t, nt);
        };
        const ocelot_exec_t ex8 = {8u, inline_pool8, nullptr, sc8.ptr, dmt};
        CHECK(ocelot_sync_decoder_reset(dec8, &cfg, &ex8) == OCELOT_OK);

        uint8_t fbuf[1408];
        for (;;) {
            size_t flen = 0u;
            const ocelot_status_t est = ocelot_sync_encoder_emit_frame(enc, fbuf, sizeof(fbuf), &flen);
            if (est == OCELOT_EXHAUSTED) break;
            CHECK(est == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec1, fbuf, flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec8, fbuf, flen) == OCELOT_OK);
        }
        const ocelot_status_t term1 = poll_sync_once(dec1);
        const ocelot_status_t term8 = poll_sync_once(dec8);
        CHECK(term1 == OCELOT_CAPACITY && term8 == OCELOT_CAPACITY);

        /* 7b. R3-SA-P0-01 (M4RI rank-deficient nullity >= 257 with lb_80 == 256 + simultaneous RHS inconsistency):
         *     Flip 1 bit of group 80's zero-support local row (b_id = 2256: tree5 = 0, p10 = 1, lf0 < 128)
         *     so factor_ok == 0 (0 = 1 residual equation) occurs simultaneously with c_80 >= 257 > 256
         *     while prepare_stage2a_err == kSyncS2aOk! Both 1T and 8T MUST return OCELOT_CAPACITY! */
        CHECK(ocelot_sync_encoder_reset(enc, &cfg, nullptr) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_reset(dec1, &cfg, nullptr) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_reset(dec8, &cfg, &ex8) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc, keys_2431.data(), keys_2431.size()) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec1, nullptr, 0u) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec8, nullptr, 0u) == OCELOT_OK);
        sync_finalize_sketch(enc->impl.sketch);
        enc->impl.sketch.row_table[static_cast<size_t>(kSyncP2DenseRows + 2256u - 1u) * enc->impl.sketch.plan.ps] ^= 1u;
        for (;;) {
            size_t flen = 0u;
            const ocelot_status_t est = ocelot_sync_encoder_emit_frame(enc, fbuf, sizeof(fbuf), &flen);
            if (est == OCELOT_EXHAUSTED) break;
            CHECK(est == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec1, fbuf, flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec8, fbuf, flen) == OCELOT_OK);
        }
        const ocelot_status_t mix_m4_1 = poll_sync_once(dec1);
        const ocelot_status_t mix_m4_8 = poll_sync_once(dec8);
        CHECK(mix_m4_1 == OCELOT_CAPACITY && mix_m4_8 == OCELOT_CAPACITY);
    }

    /* 8. R3-SA-P0-01 (Prepare-time lb_80 = 265 - 8 = 257 > 256 + 8 groups x 256 + simultaneous RHS inconsistency):
     *    Astra static counterexample: group 80 has 265 items (all lf0 >= 128), 8 other groups have 256 items,
     *    plus 118 items in group 1 (D = 2,431 -> B = 3,071, 8 local rows/group, c_lb = 2,349 > 2,058),
     *    with b_id = 2256 RHS corrupted so group 80 fails M4RI consistency while prepare_stage2a_err == kSyncS2aNullityCap!
     *    Both 1T and 8T MUST return OCELOT_CAPACITY (NEVER OCELOT_EXHAUSTED)! */
    {
        ocelot_sync_config_t cfg{};
        cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION; cfg.head_moments = 12u;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u; cfg.orientation = OCELOT_ORIENT_MOD4; cfg.storage = OCELOT_STORAGE_NONE;
        cfg.max_diff = 2431u;
        cfg.mtu_bytes = 1408u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0xE7u ^ i);

        OcelotSyncPrpCtx prp{};
        sync_prp_init(prp, cfg);
        const OcelotKernelTable* kt = ocelot_get_kernels_scalar();

        const uint32_t other8_grps[8] = {0u, 16u, 32u, 48u, 64u, 96u, 112u, 120u};
        uint32_t gcnt[128] = {0};
        uint32_t rem_118 = 0u;
        std::vector<uint64_t> keys_mix;
        keys_mix.reserve(2431u);
        alignas(64) OcelotSyncIngestTile tile{};
        alignas(64) OcelotSyncAccumulators acc{};
        uint64_t coord = 0ULL;
        uint8_t coeff11[11]{};
        for (uint64_t cand = 1ULL; keys_mix.size() < 2431u; ++cand) {
            uint64_t k = sync_core_splitmix64(0x77730000ULL + cand);
            kt->sync_ingest_tile(&prp, reinterpret_cast<const uint8_t*>(&k), 1u, &tile, &acc);
            const uint32_t g = static_cast<uint32_t>(tile.p2h[0] & kSyncP2GroupMask);
            if (g == 80u) {
                if (gcnt[80] >= 265u) continue;
                const uint64_t loc = tile.u48[0] & kSyncGf48Mask;
                kt->sync_locator_batch(&prp, &loc, 1u, &coord, coeff11);
                const uint64_t lw0 = sync_p2_loc_word(80u, 0u, static_cast<uint32_t>((coord >> 7u) & kSyncP2SlotMask));
                const uint32_t lf0 = sync_p2_loc_leaf(lw0, 0u);
                if ((lf0 >> 7u) == 0u) continue;
                gcnt[80]++;
                keys_mix.push_back(k);
                continue;
            }
            bool in_o8 = false;
            for (uint32_t og : other8_grps) if (g == og) in_o8 = true;
            if (in_o8) {
                if (gcnt[g] >= 256u) continue;
                gcnt[g]++;
                keys_mix.push_back(k);
            } else if (g == 1u && rem_118 < 118u) {
                ++rem_118;
                keys_mix.push_back(k);
            }
        }
        CHECK(keys_mix.size() == 2431u && gcnt[80] == 265u);

        ocelot_sync_plan_t pl8{};
        CHECK(ocelot_sync_plan(&cfg, 8u, &pl8) == OCELOT_OK);
        size_t ews = pl8.encoder_workspace_bytes, dws = pl8.decoder_workspace_bytes, dmt = pl8.decoder_scratch_bytes;
        AlignedBuf ea(ews), da1(dws), da8(dws), sc8(dmt);

        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t *dec1 = nullptr, *dec8 = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ews, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da1.ptr, dws, nullptr, &dec1) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da8.ptr, dws, nullptr, &dec8) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc, keys_mix.data(), keys_mix.size()) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec1, nullptr, 0u) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec8, nullptr, 0u) == OCELOT_OK);
        sync_finalize_sketch(enc->impl.sketch);
        enc->impl.sketch.row_table[static_cast<size_t>(kSyncP2DenseRows + 2256u - 1u) * enc->impl.sketch.plan.ps] ^= 1u;

        auto inline_pool8 = [](void* /*ctx*/, uint32_t nt, ocelot_task_fn_t fn, void* tctx) {
            for (uint32_t t = 0u; t < nt; ++t) fn(tctx, t, nt);
        };
        const ocelot_exec_t ex8 = {8u, inline_pool8, nullptr, sc8.ptr, dmt};
        CHECK(ocelot_sync_decoder_reset(dec8, &cfg, &ex8) == OCELOT_OK);

        uint8_t fbuf[1408];
        for (;;) {
            size_t flen = 0u;
            const ocelot_status_t est = ocelot_sync_encoder_emit_frame(enc, fbuf, sizeof(fbuf), &flen);
            if (est == OCELOT_EXHAUSTED) break;
            CHECK(est == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec1, fbuf, flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec8, fbuf, flen) == OCELOT_OK);
        }
        const ocelot_status_t term1 = poll_sync_once(dec1);
        const ocelot_status_t term8 = poll_sync_once(dec8);
        CHECK(term1 == OCELOT_CAPACITY && term8 == OCELOT_CAPACITY);
    }

    /* Progressive per-frame decode() polling with rank-deficit gate & packed 1-col stateless orientation */
    for (uint32_t m_idx : {0u, 1u, 2u}) {
        ocelot_sync_config_t enc_cfg{};
        enc_cfg.key_bytes    = 8u;
        enc_cfg.orientation  = static_cast<uint8_t>((m_idx == 2u) ? OCELOT_ORIENT_MOD4 : OCELOT_ORIENT_MEMBER_INDEX);
        enc_cfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
        enc_cfg.head_moments = 12u;
        enc_cfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        enc_cfg.max_diff     = 2048u;
        enc_cfg.session_id[0] = static_cast<uint8_t>(0xC1u + m_idx);

        ocelot_sync_config_t dec_cfg = enc_cfg;
        dec_cfg.storage  = static_cast<uint8_t>(
            (m_idx == 2u) ? OCELOT_STORAGE_NONE : ((m_idx == 1u) ? OCELOT_STORAGE_SORTED_VIEW : OCELOT_STORAGE_OWNED_INDEX));
        dec_cfg.max_keys = (m_idx == 0u) ? 4096u : 0u;

        ocelot_sync_plan_t ep{}, dp{};
        CHECK(ocelot_sync_plan(&enc_cfg, 1u, &ep) == OCELOT_OK);
        CHECK(ocelot_sync_plan(&dec_cfg, 1u, &dp) == OCELOT_OK);
        AlignedBuf ea(ep.encoder_workspace_bytes), da(dp.decoder_workspace_bytes);

        std::vector<uint64_t> loc_k, rem_k;
        for (uint32_t i = 0u; i < 1000u; ++i) {
            const uint64_t v = sync_core_splitmix64(0x700000ULL + i);
            loc_k.push_back(v);
            rem_k.push_back(v);
        }
        for (uint32_t i = 0u; i < 700u; ++i) loc_k.push_back(sync_core_splitmix64(0x800000ULL + i));
        for (uint32_t i = 0u; i < 800u; ++i) rem_k.push_back(sync_core_splitmix64(0x900000ULL + i));
        std::sort(loc_k.begin(), loc_k.end(), [](uint64_t a, uint64_t b) {
            return std::memcmp(&a, &b, 8u) < 0;
        });

        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        CHECK(ocelot_sync_encoder_init(&enc_cfg, ea.ptr, ep.encoder_workspace_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&dec_cfg, da.ptr, dp.decoder_workspace_bytes, nullptr, &dec) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), rem_k.size()) == OCELOT_OK);
        if (m_idx == 1u) {
            CHECK(ocelot_sync_decoder_set_sorted_local(dec, loc_k.data(), loc_k.size()) == OCELOT_OK);
        } else {
            CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), loc_k.size()) == OCELOT_OK);
        }

        std::vector<uint64_t> exp_rem(rem_k.begin() + 1000u, rem_k.end());
        std::vector<uint64_t> exp_loc;
        exp_loc.reserve(700u);
        for (uint32_t i = 0u; i < 700u; ++i) exp_loc.push_back(sync_core_splitmix64(0x800000ULL + i));
        auto cmp8 = [](uint64_t a, uint64_t b) { return std::memcmp(&a, &b, 8u) < 0; };
        std::sort(exp_rem.begin(), exp_rem.end(), cmp8);
        std::sort(exp_loc.begin(), exp_loc.end(), cmp8);

        uint8_t fbuf[1408];
        ocelot_status_t st = OCELOT_NEED_MORE;
        uint32_t frames = 0u;
        while (st == OCELOT_NEED_MORE) {
            size_t fl = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc, fbuf, sizeof(fbuf), &fl) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, fbuf, fl) == OCELOT_OK);
            ++frames;
            st = poll_sync_once(dec);
        }
        CHECK(st == OCELOT_OK && frames >= 3u);
        std::vector<uint64_t> got_rem(800u, 0ULL), got_loc(700u, 0ULL);
        size_t rn = 0u, ln = 0u;
        CHECK(ocelot_sync_decoder_extract_diff(dec, got_rem.data(), 800u, got_loc.data(), 700u, &rn, &ln) == OCELOT_OK);
        CHECK(rn == 800u && ln == 700u);
        CHECK(got_rem == exp_rem && got_loc == exp_loc);
    }

    /* P2-16: Verify O-20 rank-deficit gate deterministically skips underdetermined Plane-2 solves and preserves exact key parity */
    for (uint32_t m_idx : {0u, 1u, 2u}) {
        ocelot_sync_config_t enc_cfg{};
        enc_cfg.key_bytes     = 32u;
        enc_cfg.orientation   = static_cast<uint8_t>((m_idx == 2u) ? OCELOT_ORIENT_MOD4 : OCELOT_ORIENT_MEMBER_INDEX);
        enc_cfg.storage       = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
        enc_cfg.head_moments  = 24u;
        enc_cfg.flags         = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        enc_cfg.max_diff      = 128u;
        enc_cfg.mtu_bytes     = 128u;
        enc_cfg.session_id[0] = static_cast<uint8_t>(0xE1u + m_idx);

        ocelot_sync_config_t dec_cfg = enc_cfg;
        dec_cfg.storage  = static_cast<uint8_t>(
            (m_idx == 2u) ? OCELOT_STORAGE_NONE : ((m_idx == 1u) ? OCELOT_STORAGE_SORTED_VIEW : OCELOT_STORAGE_OWNED_INDEX));
        dec_cfg.max_keys = (m_idx == 0u) ? 128u : 0u;

        /* Construct 66 keys (36 remote-only, 30 local-only) placed in depth-3 Tree-0/Tree-1 leaves:
         * - 21 keys (3 in each Tree-0 top-3-bit bucket 1..7) peel on Tree-0 splits 1..7;
         * - 21 keys (Tree-0 bucket 0, 3 in each Tree-1 top-3-bit bucket 1..7) peel on Tree-1 splits 1..7;
         * - 24 keys (Tree-0 bucket 0, Tree-1 bucket 0) solve via G24 head!
         * Plane-1 finishes all 66 locators at ~14 splits (~53 P2 rows < 66 -> rank_deficit >= 13),
         * so O-20 min_useful_p2_r skips >= 2 intermediate 128B frames before Plane-2 solves cleanly! */
        OcelotSyncPrpCtx prp{};
        sync_prp_init(prp, enc_cfg);
        const OcelotKernelTable* kt = ocelot_get_kernels_scalar();
        uint32_t t0_cnt[8] = {}, t1_cnt[8] = {}, both0 = 0u;
        std::vector<uint8_t> rem_only, loc_only;
        alignas(64) OcelotSyncIngestTile tile{};
        alignas(64) OcelotSyncAccumulators acc{};
        uint32_t total_picked = 0u;
        for (uint64_t cand = 1ULL; total_picked < 66u; ++cand) {
            uint8_t key[32];
            for (uint32_t w = 0u; w < 4u; ++w) {
                const uint64_t v = sync_core_splitmix64((cand << 4u) ^ w ^ (static_cast<uint64_t>(m_idx) << 40u) ^ 0x42420000ULL);
                std::memcpy(key + w * 8u, &v, 8u);
            }
            kt->sync_ingest_tile(&prp, key, 1u, &tile, &acc);
            const uint64_t u  = tile.u48[0];
            const uint64_t ut = sync_core_pi1(u);
            const uint32_t b0 = static_cast<uint32_t>(u >> 45u) & 7u;
            const uint32_t b1 = static_cast<uint32_t>(ut >> 45u) & 7u;
            bool take = false;
            if (b0 > 0u && t0_cnt[b0] < 3u) { ++t0_cnt[b0]; take = true; }
            else if (b0 == 0u && b1 > 0u && t1_cnt[b1] < 3u) { ++t1_cnt[b1]; take = true; }
            else if (b0 == 0u && b1 == 0u && both0 < 24u) { ++both0; take = true; }
            if (!take) continue;
            if (total_picked < 36u) rem_only.insert(rem_only.end(), key, key + 32u);
            else                    loc_only.insert(loc_only.end(), key, key + 32u);
            ++total_picked;
        }
        auto sort32 = [](std::vector<uint8_t>& v) {
            const size_t n = v.size() / 32u;
            std::vector<size_t> ord(n);
            for (size_t i = 0u; i < n; ++i) ord[i] = i;
            std::sort(ord.begin(), ord.end(), [&](size_t a, size_t b) {
                return std::memcmp(v.data() + a * 32u, v.data() + b * 32u, 32u) < 0;
            });
            std::vector<uint8_t> tmp(v.size());
            for (size_t i = 0u; i < n; ++i) std::memcpy(tmp.data() + i * 32u, v.data() + ord[i] * 32u, 32u);
            v.swap(tmp);
        };
        sort32(rem_only);
        sort32(loc_only);

        ocelot_sync_plan_t ep{}, dp{};
        CHECK(ocelot_sync_plan(&enc_cfg, 1u, &ep) == OCELOT_OK);
        CHECK(ocelot_sync_plan(&dec_cfg, 1u, &dp) == OCELOT_OK);
        AlignedBuf ea(ep.encoder_workspace_bytes), da(dp.decoder_workspace_bytes);
        ocelot_sync_encoder_t* enc = nullptr; ocelot_sync_decoder_t* dec = nullptr;
        CHECK(ocelot_sync_encoder_init(&enc_cfg, ea.ptr, ep.encoder_workspace_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&dec_cfg, da.ptr, dp.decoder_workspace_bytes, nullptr, &dec) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_only.data(), 36u) == OCELOT_OK);
        if (m_idx == 1u) CHECK(ocelot_sync_decoder_set_sorted_local(dec, loc_only.data(), 30u) == OCELOT_OK);
        else             CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_only.data(), 30u) == OCELOT_OK);

        uint8_t fbuf[128];
        ocelot_status_t st = OCELOT_NEED_MORE;
        uint32_t rank_deficit_skips = 0u;
        uint32_t p2_attempts = 0u;
        while (st == OCELOT_NEED_MORE) {
            size_t fl = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc, fbuf, sizeof(fbuf), &fl) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, fbuf, fl) == OCELOT_OK);
            const uint32_t prev_try_r = dec->impl.last_p2_try_r;
            const bool gated = (dec->impl.have_cached_locs != 0u && dec->impl.parse_p2_r < dec->impl.min_useful_p2_r);
            st = poll_sync_once(dec);
            if (dec->impl.last_p2_try_r != prev_try_r) ++p2_attempts;
            if (gated && st == OCELOT_NEED_MORE && dec->impl.last_p2_try_r == prev_try_r) ++rank_deficit_skips;
        }
        CHECK(st == OCELOT_OK);
        CHECK(rank_deficit_skips >= 2u && p2_attempts >= 2u);
        std::vector<uint8_t> got_rem(36u * 32u, 0u), got_loc(30u * 32u, 0u);
        size_t rn = 0u, ln = 0u;
        CHECK(ocelot_sync_decoder_extract_diff(dec, got_rem.data(), 36u, got_loc.data(), 30u, &rn, &ln) == OCELOT_OK);
        CHECK(rn == 36u && ln == 30u);
        CHECK(got_rem == rem_only && got_loc == loc_only);
    }

    /* 4. Exact b_rx = 2174 -> 2175 (p2_r = 2185 -> 2186) 96B-MTU Plane-2 frame-stepping regression
     *    in BOTH borrowed sorted-view (s=0) and stateless mod-4 (s=1) modes at d = 2,200 (32B keys, 2-3 P2 rows/frame) */
    for (uint32_t mode = 0u; mode < 2u; ++mode) {
        constexpr size_t kShared = 512u;
        constexpr size_t kRemOnly = 1120u;
        constexpr size_t kLocOnly = 1080u;
        constexpr size_t kDiff = kRemOnly + kLocOnly; /* d = 2,200 crosses b_rx = 2174 -> 2175! */

        auto sort32_lex = [](std::vector<uint8_t>& v) {
            const size_t n = v.size() / 32u;
            std::vector<size_t> ord(n);
            for (size_t i = 0u; i < n; ++i) ord[i] = i;
            std::sort(ord.begin(), ord.end(), [&](size_t a, size_t b) {
                return std::memcmp(v.data() + a * 32u, v.data() + b * 32u, 32u) < 0;
            });
            std::vector<uint8_t> tmp(v.size());
            for (size_t i = 0u; i < n; ++i) std::memcpy(tmp.data() + i * 32u, v.data() + ord[i] * 32u, 32u);
            v.swap(tmp);
        };

        auto fill_key32 = [](uint8_t* dst, uint64_t tag, uint64_t idx) {
            uint64_t s = (tag << 48u) ^ (idx * 0x9E3779B97F4A7C15ULL + 0xD1B54A32D192ED03ULL);
            for (int w = 0; w < 4; ++w) {
                s += 0x9E3779B97F4A7C15ULL;
                uint64_t z = s;
                z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
                z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
                z ^= (z >> 31u);
                std::memcpy(dst + w * 8, &z, 8u);
            }
        };

        std::vector<uint8_t> shared_keys(kShared * 32u), rem_only(kRemOnly * 32u), loc_only(kLocOnly * 32u);
        for (size_t i = 0u; i < kShared; ++i) fill_key32(shared_keys.data() + i * 32u, 1ULL, i);
        for (size_t i = 0u; i < kRemOnly; ++i) fill_key32(rem_only.data() + i * 32u, 2ULL, i);
        for (size_t i = 0u; i < kLocOnly; ++i) fill_key32(loc_only.data() + i * 32u, 3ULL, i);
        sort32_lex(rem_only);
        sort32_lex(loc_only);

        std::vector<uint8_t> set_a = shared_keys;
        set_a.insert(set_a.end(), rem_only.begin(), rem_only.end());
        std::vector<uint8_t> set_b = shared_keys;
        set_b.insert(set_b.end(), loc_only.begin(), loc_only.end());
        sort32_lex(set_a);
        sort32_lex(set_b);

        ocelot_sync_config_t enc_cfg{};
        enc_cfg.key_bytes   = 32u;
        enc_cfg.orientation = (mode == 0u) ? OCELOT_ORIENT_MEMBER_INDEX : OCELOT_ORIENT_MOD4;
        enc_cfg.storage     = OCELOT_STORAGE_NONE;
        enc_cfg.flags       = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        enc_cfg.mtu_bytes   = 96u; /* Minimum 96B MTU -> 2..3 Plane-2 rows per frame across 2174 -> 2175 */
        enc_cfg.max_diff    = 4096u;
        for (uint32_t i = 0u; i < 16u; ++i) enc_cfg.session_id[i] = static_cast<uint8_t>(0xA0u + mode * 17u + i);

        ocelot_sync_config_t dec_cfg = enc_cfg;
        dec_cfg.storage = (mode == 0u) ? OCELOT_STORAGE_SORTED_VIEW : OCELOT_STORAGE_NONE;

        ocelot_sync_plan_t ep{}, dp{};
        CHECK(ocelot_sync_plan(&enc_cfg, 1u, &ep) == OCELOT_OK);
        CHECK(ocelot_sync_plan(&dec_cfg, 1u, &dp) == OCELOT_OK);
        AlignedBuf ea(ep.encoder_workspace_bytes), da(dp.decoder_workspace_bytes);
        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        CHECK(ocelot_sync_encoder_init(&enc_cfg, ea.ptr, ep.encoder_workspace_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&dec_cfg, da.ptr, dp.decoder_workspace_bytes, nullptr, &dec) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc, set_a.data(), set_a.size() / 32u) == OCELOT_OK);
        if (mode == 0u) {
            CHECK(ocelot_sync_decoder_set_sorted_local(dec, set_b.data(), set_b.size() / 32u) == OCELOT_OK);
        } else {
            CHECK(ocelot_sync_decoder_ingest_local_batch(dec, set_b.data(), set_b.size() / 32u) == OCELOT_OK);
        }

        uint8_t fbuf[96];
        ocelot_status_t st = OCELOT_NEED_MORE;
        bool checked_2174_to_2175_transition = false;
        uint32_t prev_min_useful = 0u;

        while (st == OCELOT_NEED_MORE) {
            size_t fl = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc, fbuf, sizeof(fbuf), &fl) == OCELOT_OK);
            CHECK(fl <= 96u);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, fbuf, fl) == OCELOT_OK);

            /* The moment parse_p2_r reaches >= 2186 (b_rx >= 2175) with Plane-1 locators cached,
             * directly verify exact Stage-2A transition invariants at p2_r = 2185 (b_rx = 2174)
             * and p2_r = 2186 (b_rx = 2175) before continuing live polling! */
            if (!checked_2174_to_2175_transition &&
                dec->impl.have_cached_locs != 0u &&
                dec->impl.parse_p2_r >= 2186u) {
                const uint32_t saved_r = dec->impl.parse_p2_r;
                sync_bind_plane2_overlay(dec->impl);
                dec->impl.active_overlay = 2u;
                dec->impl.p1.out_count   = dec->impl.cached_loc_count;

                dec->impl.parse_p2_r = 2185u; /* b_rx = 2174 */
                (void)sync_p2_prepare_groups(dec->impl, true);
                const uint8_t  synth_2174 = dec->impl.p2.synth_grp127;
                const uint32_t gact_2174  = dec->impl.p2.g_rows_active;
                const uint32_t ltot_2174  = dec->impl.p2.grp_loc_roff[kSyncP2Groups];
                const uint32_t def_2174   = dec->impl.p2.rank_deficit;
                for (uint32_t i = 0u; i < dec->impl.p2.d_items; ++i) dec->impl.locators[i] &= kSyncGf48Mask;

                dec->impl.parse_p2_r = 2186u; /* b_rx = 2175 */
                (void)sync_p2_prepare_groups(dec->impl, true);
                const uint8_t  synth_2175 = dec->impl.p2.synth_grp127;
                const uint32_t gact_2175  = dec->impl.p2.g_rows_active;
                const uint32_t ltot_2175  = dec->impl.p2.grp_loc_roff[kSyncP2Groups];
                const uint32_t def_2175   = dec->impl.p2.rank_deficit;
                for (uint32_t i = 0u; i < dec->impl.p2.d_items; ++i) dec->impl.locators[i] &= kSyncGf48Mask;

                CHECK(synth_2174 == 0u && gact_2174 == 2048u && ltot_2174 == 126u);
                CHECK(synth_2175 == 1u && gact_2175 == 2047u && ltot_2175 == 128u);
                CHECK(gact_2175 + ltot_2175 == gact_2174 + ltot_2174 + 1u); /* 2175 vs 2174 monotonic! */
                CHECK(def_2175 <= def_2174); /* 0 unsigned underflow across g_rows_active 2048 -> 2047! */

                dec->impl.parse_p2_r = saved_r;
                checked_2174_to_2175_transition = true;
            }

            st = poll_sync_once(dec);
            if (dec->impl.have_cached_locs != 0u && st == OCELOT_NEED_MORE) {
                /* Verify min_useful_p2_r never underflows to huge UINT32 values */
                CHECK(dec->impl.min_useful_p2_r < 100000u);
                CHECK(dec->impl.min_useful_p2_r >= prev_min_useful);
                prev_min_useful = dec->impl.min_useful_p2_r;
            }
        }
        CHECK(st == OCELOT_OK);
        CHECK(checked_2174_to_2175_transition);

        std::vector<uint8_t> got_rem(kRemOnly * 32u, 0u), got_loc(kLocOnly * 32u, 0u);
        size_t rn = 0u, ln = 0u;
        CHECK(ocelot_sync_decoder_extract_diff(dec, got_rem.data(), kRemOnly, got_loc.data(), kLocOnly, &rn, &ln) == OCELOT_OK);
        CHECK(rn == kRemOnly && ln == kLocOnly && rn + ln == kDiff);
        CHECK(got_rem == rem_only && got_loc == loc_only);
    }

    /*
     * 6. Tri-Model Audit TB-O07 Regression:
     *    Skew 300 keys into group 0 (`n_0 = 300 > 256`, `n_{1..127} = 0`) so:
     *      (a) At `m_0 == 0, tot_def_lb == 0`, `sync_build_local` records `p2.grp_nullity[0] == 300`, and
     *      (b) Once `m_0 >= 44` (`lb_0 = 300 - m_0 <= 256` -> `null_def_lb == 0`) while Haar leaf collisions
     *          keep `c_0 = 300 - rank_0 > 256`, `ocelot_sync_m4ri.cpp` records `p2.grp_nullity[0] == c_0 > 256`
     *          and advances `min_useful_p2_r` by `c_0 - 256` before solving all 300 skewed keys 100% bit-exact!
     */
    {
        const uint32_t kSkewDiff = 300u;
        uint8_t sid_h[16], exp_h[32];
        for (uint32_t i = 0; i < 16; ++i) sid_h[i] = static_cast<uint8_t>(0x31u + i);
        for (uint32_t i = 0; i < 32; ++i) exp_h[i] = static_cast<uint8_t>(0x71u + i);

        ocelot_sync_config_t ecfg{};
        ecfg.key_bytes    = 8u;
        ecfg.orientation  = OCELOT_ORIENT_MOD4;
        ecfg.storage      = OCELOT_STORAGE_NONE;
        ecfg.head_moments = 12u;
        ecfg.mtu_bytes    = 96u;
        ecfg.max_diff     = 16384u;
        memcpy(ecfg.session_id, sid_h, 16u);
        ecfg.exporter_32  = exp_h;

        ocelot_sync_plan_t plan{};
        CHECK(ocelot_sync_plan(&ecfg, 1u, &plan) == OCELOT_OK);
        AlignedBuf ews(plan.encoder_workspace_bytes), dws(plan.decoder_workspace_bytes);
        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        CHECK(ocelot_sync_encoder_init(&ecfg, ews.ptr, plan.encoder_workspace_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&ecfg, dws.ptr, plan.decoder_workspace_bytes, nullptr, &dec) == OCELOT_OK);

        /* Mine 300 distinct 8B keys that hash to Plane-2 group 0 under this session's PRP */
        std::vector<uint8_t> rem_h;
        rem_h.reserve(kSkewDiff * 8u);
        OcelotSyncIngestTile tile{};
        OcelotSyncAccumulators acc{};
        uint8_t cand[64u * 8u];
        uint64_t seed_ctr = 1ULL;
        while (rem_h.size() < kSkewDiff * 8u) {
            for (uint32_t j = 0u; j < 64u; ++j, ++seed_ctr) {
                const uint64_t v = 0x5100000000000000ULL + seed_ctr * 0x9E3779B185EBCA87ULL;
                memcpy(cand + static_cast<size_t>(j) * 8u, &v, 8u);
            }
            memset(&acc, 0, sizeof(acc));
            acc.stateless = 1u;
            dec->impl.sketch.kt->sync_ingest_tile(&dec->impl.sketch.prp, cand, 64u, &tile, &acc);
            for (uint32_t j = 0u; j < 64u && rem_h.size() < kSkewDiff * 8u; ++j) {
                /* Force group 0 AND empty upper Haar quadrants so m_0 == 44 has dependent rows (c_0 > 256)! */
                const uint32_t s30 = static_cast<uint32_t>((tile.p2h[j] >> 7u) & 0x3FFFFFFFu);
                if ((tile.p2h[j] & kSyncP2GroupMask) == 0u &&
                    sync_p2_loc_leaf(sync_p2_loc_word(0u, 0u, s30 & kSyncP2SlotMask), 0u) < 64u) {
                    rem_h.insert(rem_h.end(), cand + static_cast<size_t>(j) * 8u, cand + static_cast<size_t>(j + 1u) * 8u);
                }
            }
        }

        CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_h.data(), kSkewDiff) == OCELOT_OK);

        std::vector<uint8_t> frame(plan.max_frame_bytes);
        bool saw_m0_nullity_300 = false;
        bool saw_m4ri_nullity_gt256 = false;
        uint32_t p2_tries = 0u;
        ocelot_status_t st = OCELOT_NEED_MORE;
        for (uint32_t seq = 0u; seq < 20000u && st == OCELOT_NEED_MORE; ++seq) {
            size_t fb = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc, frame.data(), frame.size(), &fb) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, frame.data(), fb) == OCELOT_OK);
            const uint32_t pre_r = dec->impl.parse_p2_r;
            const uint32_t prev_try = dec->impl.last_p2_try_r;
            st = poll_sync_once(dec);
            if (st == OCELOT_NEED_MORE && dec->impl.have_cached_locs != 0u && dec->impl.last_p2_try_r != prev_try) {
                ++p2_tries;
                const uint32_t m0 = dec->impl.p2.grp_loc_roff[1u] - dec->impl.p2.grp_loc_roff[0u];
                const uint32_t c0 = dec->impl.p2.grp_nullity[0u];
                if (m0 == 0u && c0 == kSkewDiff) {
                    const uint32_t exp_r = sync_p2_min_r_for_group_rows(0u, kSkewDiff - 256u);
                    CHECK(dec->impl.min_useful_p2_r == exp_r);
                    CHECK(exp_r > 2059u + 42u * 128u);
                    saw_m0_nullity_300 = true;
                }
                if (m0 > 0u && c0 > 256u) {
                    const uint32_t exp_r = sync_p2_min_r_for_group_rows(0u, m0 + (c0 - 256u));
                    CHECK(dec->impl.min_useful_p2_r >= exp_r && exp_r > pre_r);
                    saw_m4ri_nullity_gt256 = true;
                }
            }
        }
        CHECK(st == OCELOT_OK);
        CHECK(saw_m0_nullity_300);
        CHECK(saw_m4ri_nullity_gt256);
        CHECK(p2_tries <= 16u);

        size_t rn = 0u, ln = 0u;
        CHECK(get_sync_counts(dec, &rn, &ln) == OCELOT_OK);
        CHECK(rn == kSkewDiff && ln == 0u);
    }

    std::puts("PASS: test_sync_grouped (b=0..100640 bijection, 3x3x2 + d=4096 modes, b_rx=2174->2175, TB-O07 skewed nullity deficit, SA-P0-03 guard)");
    return 0;
}
