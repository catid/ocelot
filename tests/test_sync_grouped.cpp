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
        const uint32_t d_trans[6] = {1000u, 1500u, 2048u, 2186u, 2400u, 4096u};
        for (uint32_t ti = 0u; ti < 6u; ++ti) {
            gcases.push_back({d_trans[ti], kbs[ti % 3u], (ti * 2u + 1u) % 3u, ti & 1u});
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

            ocelot_sync_config_t cfg{};
            CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.key_bytes = kb;
            cfg.max_keys = (mode == 2u) ? 0u : (std::max(n_rem, n_loc) + 64u);
            cfg.max_diff = d + 128u;
            cfg.mtu_bytes = 1408u;
            cfg.flags = ((mode == 1u) ? OCELOT_SYNC_FLAG_BORROW_SORTED : 0u) |
                        (g24 ? OCELOT_SYNC_FLAG_G24 : 0u);
            for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0x60u + ci * 7u + i);

            size_t ews = 0u, dws = 0u;
            CHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
            AlignedBuf ea(ews), da(dws);
            ocelot_sync_encoder_t* enc = nullptr;
            ocelot_sync_decoder_t* dec = nullptr;
            CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ews, &enc) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, &dec) == OCELOT_OK);
            CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), n_rem) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), n_loc) == OCELOT_OK);

            uint8_t frame[1408];
            ocelot_status_t st = OCELOT_NEED_MORE;
            for (uint32_t f = 0u; f < 4096u && st == OCELOT_NEED_MORE; ++f) {
                size_t flen = 0u;
                CHECK(ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
                st = ocelot_sync_decoder_decode(dec, (mode == 1u) ? loc_k.data() : nullptr, (mode == 1u) ? n_loc : 0u);
            }
            size_t rn = 0u, ln = 0u;
            CHECK(st == OCELOT_OK);
            CHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == d_r && ln == d_l);
            std::vector<uint8_t> out_r(static_cast<size_t>(d_r) * kb), out_l(static_cast<size_t>(d_l) * kb);
            CHECK(ocelot_sync_decoder_extract_diff(dec, out_r.data(), rn, out_l.data(), ln) == OCELOT_OK);
            CHECK(out_r == exp_r && out_l == exp_l);
        }
    }

    /* 3. Crafted 48-bit locator collision (k1 != k2 sharing identical u48 on 32 B keys, Blueprint Risk #3):
     *    DualVtc128 MUST reject the colliding reconstruction and NEVER commit a silent false reconciliation! */
    {
        ocelot_sync_config_t cfg{};
        CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.key_bytes = 32u;
        cfg.max_keys = 32u;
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

        size_t ews = 0u, dws = 0u;
        CHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ews, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, &dec) == OCELOT_OK);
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
            st = ocelot_sync_decoder_decode(dec, nullptr, 0u);
        }
        /* MUST NOT return OCELOT_OK (silent false reconciliation)! */
        CHECK(st != OCELOT_OK);
        size_t rn = 77u, ln = 88u;
        CHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) != OCELOT_OK && rn == 77u && ln == 88u);
    }

    /* 4. SA-P0-03: Crafted single-group skew (280 keys in Group 0 -> local nullity > 256):
     *    - Early frames (m_0 < 24) MUST allow progressive retry (`OCELOT_NEED_MORE`) and solve (`OCELOT_OK`) once local rows arrive!
     *    - Terminal stream exhaustion while local nullity remains > 256 MUST report `OCELOT_CAPACITY` (NOT `OCELOT_EXHAUSTED`) identically across 1T and 8T! */
    {
        ocelot_sync_config_t cfg{};
        CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u;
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

        size_t ews = 0u, dws = 0u, dmt = 0u;
        CHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_mt_scratch_bytes(&cfg, 8u, &dmt) == OCELOT_OK);
        AlignedBuf ea(ews), da1(dws), da8(dws), sc8(dmt);

        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t *dec1 = nullptr, *dec8 = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ews, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da1.ptr, dws, &dec1) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da8.ptr, dws, &dec8) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc, grp0_keys.data(), grp0_keys.size()) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec1, nullptr, 0u) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec8, nullptr, 0u) == OCELOT_OK);

        auto inline_pool8 = [](void* /*ctx*/, uint32_t nt, ocelot_task_fn_t fn, void* tctx) {
            for (uint32_t t = 0u; t < nt; ++t) fn(tctx, t, nt);
        };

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
            const ocelot_status_t st1 = ocelot_sync_decoder_decode(dec1, nullptr, 0u);
            const ocelot_status_t st8 = ocelot_sync_decoder_decode_mt(dec8, nullptr, 0u, 8u, inline_pool8, nullptr, sc8.ptr, dmt);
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
        CHECK(ocelot_sync_decoder_reset(dec1, &cfg) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_reset(dec8, &cfg) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec1, nullptr, 0u) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec8, nullptr, 0u) == OCELOT_OK);
        for (uint32_t f = 0u; f <= first_p1_frame_idx; ++f) {
            CHECK(ocelot_sync_decoder_ingest_frame(dec1, frames[f].data(), frames[f].size()) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec8, frames[f].data(), frames[f].size()) == OCELOT_OK);
        }
        reinterpret_cast<SyncDecoder*>(dec1)->max_stream_bits = reinterpret_cast<SyncDecoder*>(dec1)->rx_bits_total;
        reinterpret_cast<SyncDecoder*>(dec8)->max_stream_bits = reinterpret_cast<SyncDecoder*>(dec8)->rx_bits_total;
        /* Also bump d_items >= 512 threshold check by verifying multi-worker status reduction directly */
        const ocelot_status_t cap1 = ocelot_sync_decoder_decode(dec1, nullptr, 0u);
        const ocelot_status_t cap8 = ocelot_sync_decoder_decode_mt(dec8, nullptr, 0u, 8u, inline_pool8, nullptr, sc8.ptr, dmt);
        CHECK(cap1 == OCELOT_CAPACITY && cap8 == OCELOT_CAPACITY);
    }

    std::puts("PASS: test_sync_grouped (b=0..100640 bijection, 3x3x2 + d=4096 modes, SA-P0-03 nullity capacity & locator-collision guard)");
    return 0;
}
