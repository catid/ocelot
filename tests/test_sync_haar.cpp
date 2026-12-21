/*
 * Wave 2 Plane-1 Split-Haar BCH3 Peeling, JTC Rollback, Terminal G1/G24 & Forced u48==0 Suite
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

    /* 1. Forced whitened locator u48 == 0 AND forced raw key == 0 simultaneously (Blueprint Risk #4)!
     * Construct raw key k_z whose Feistel-whitened u48 == 0 directly via scalar sync_recover_tile(u48=0, pv!=0). */
    const uint32_t kbs[3] = {8u, 16u, 32u};
    for (uint32_t ki = 0u; ki < 3u; ++ki) {
        const uint32_t kb = kbs[ki];
        for (uint32_t g24 = 0u; g24 < 2u; ++g24) {
            ocelot_sync_config_t cfg{};
            CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.key_bytes = kb;
            cfg.max_keys = 0u; /* stateless mod-4 */
            cfg.max_diff = 64u;
            cfg.mtu_bytes = 512u;
            cfg.flags = g24 ? OCELOT_SYNC_FLAG_G24 : 0u;
            for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0x41u + i + kb);

            OcelotSyncPrpCtx prp{};
            sync_prp_init(prp, cfg);
            const OcelotKernelTable* kt = ocelot_get_kernels_scalar();

            uint64_t zero_loc = 0ULL;
            uint8_t nz_pv[26]{};
            nz_pv[0] = 0x5Au;
            nz_pv[1] = 0xA5u;
            uint8_t key_u48_zero[32]{};
            uint64_t h0 = 0ULL, h1 = 0ULL;
            kt->sync_recover_tile(&prp, &zero_loc, nz_pv, prp.pv_bytes, 1u, key_u48_zero, &h0, &h1);

            /* Confirm key_u48_zero actually maps to whitened u48 == 0! */
            alignas(64) OcelotSyncIngestTile tile{};
            alignas(64) OcelotSyncAccumulators acc{};
            kt->sync_ingest_tile(&prp, key_u48_zero, 1u, &tile, &acc);
            CHECK(tile.u48[0] == 0ULL);

            /* Test sets containing {key_u48_zero, raw_zero_key, normal_keys...} */
            for (uint32_t extra = 0u; extra <= 18u; extra += 3u) {
                const uint32_t d_r = 2u + (extra / 2u);
                const uint32_t d_l = extra - (extra / 2u);
                std::vector<uint8_t> rem_k(d_r * kb, 0u);
                std::vector<uint8_t> loc_k((d_l + 1u) * kb, 0u);
                std::memcpy(rem_k.data() + 0u, key_u48_zero, kb);
                std::memset(rem_k.data() + kb, 0, kb); /* raw all-zero key */
                for (uint32_t i = 2u; i < d_r; ++i) {
                    uint64_t z = sync_core_splitmix64(0x9000ULL + i);
                    std::memcpy(rem_k.data() + i * kb, &z, 8u);
                }
                for (uint32_t i = 0u; i < d_l; ++i) {
                    uint64_t z = sync_core_splitmix64(0xB000ULL + i);
                    std::memcpy(loc_k.data() + i * kb, &z, 8u);
                }

                size_t ews = 0u, dws = 0u;
                CHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                AlignedBuf ea(ews), da(dws);
                ocelot_sync_encoder_t* enc = nullptr;
                ocelot_sync_decoder_t* dec = nullptr;
                CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ews, &enc) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, &dec) == OCELOT_OK);
                CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), d_r) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), d_l) == OCELOT_OK);

                uint8_t frame[512];
                ocelot_status_t st = OCELOT_NEED_MORE;
                for (uint32_t f = 0u; f < 128u && st == OCELOT_NEED_MORE; ++f) {
                    size_t flen = 0u;
                    CHECK(ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen) == OCELOT_OK);
                    CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
                    st = ocelot_sync_decoder_decode(dec, nullptr, 0u);
                }
                size_t rn = 0u, ln = 0u;
                CHECK(st == OCELOT_OK);
                CHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == d_r && ln == d_l);
            }
        }
    }

    /* 2. Deep Plane-1 progressive peeling + terminal G1/G24 across d = 11, 12, 13, 22, 24, 25, 350, 1500, 2400 */
    {
        const uint32_t d_grid[9] = {11u, 12u, 13u, 22u, 24u, 25u, 350u, 1500u, 2400u};
        for (uint32_t gi = 0u; gi < 9u; ++gi) {
            const uint32_t d = d_grid[gi];
            const uint32_t d_r = (d * 2u) / 3u;
            const uint32_t d_l = d - d_r;
            const uint32_t n_sh = 512u;
            std::vector<uint64_t> rem_k(n_sh + d_r), loc_k(n_sh + d_l);
            for (uint32_t i = 0u; i < n_sh; ++i) {
                rem_k[i] = sync_core_splitmix64(0x100000ULL + i);
                loc_k[i] = rem_k[i];
            }
            for (uint32_t i = 0u; i < d_r; ++i) rem_k[n_sh + i] = sync_core_splitmix64(0x400000ULL + i);
            for (uint32_t i = 0u; i < d_l; ++i) loc_k[n_sh + i] = sync_core_splitmix64(0x800000ULL + i);

            ocelot_sync_config_t cfg{};
            CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.key_bytes = 8u;
            cfg.max_keys = static_cast<uint32_t>(std::max(rem_k.size(), loc_k.size())) + 64u;
            cfg.max_diff = d + 128u;
            cfg.mtu_bytes = 1408u;
            cfg.flags = (gi & 1u) ? OCELOT_SYNC_FLAG_G24 : 0u;
            for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(gi * 17u + i);

            size_t ews = 0u, dws = 0u;
            CHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
            AlignedBuf ea(ews), da(dws);
            ocelot_sync_encoder_t* enc = nullptr;
            ocelot_sync_decoder_t* dec = nullptr;
            CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ews, &enc) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, &dec) == OCELOT_OK);
            CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), rem_k.size()) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), loc_k.size()) == OCELOT_OK);

            uint8_t frame[1408];
            ocelot_status_t st = OCELOT_NEED_MORE;
            for (uint32_t f = 0u; f < 2048u && st == OCELOT_NEED_MORE; ++f) {
                size_t flen = 0u;
                CHECK(ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
                st = ocelot_sync_decoder_decode(dec, nullptr, 0u);
            }
            size_t rn = 0u, ln = 0u;
            CHECK(st == OCELOT_OK);
            CHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == d_r && ln == d_l);
        }
    }

    /* 3. SA-P2-02: Verify Plane-1 rollback bookkeeping leaves zero dangling ev_tok references to dead events */
    {
        ocelot_sync_config_t cfg{};
        CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u;
        cfg.max_diff = 512u;
        cfg.mtu_bytes = 256u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0xA5u ^ i);

        std::vector<uint64_t> rem_k(220u);
        for (uint32_t i = 0u; i < 220u; ++i) rem_k[i] = sync_core_splitmix64(0xCC0000ULL + i);

        size_t ews = 0u, dws = 0u;
        CHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ews, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, &dec) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), rem_k.size()) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec, nullptr, 0u) == OCELOT_OK);

        uint8_t frame[256];
        for (uint32_t f = 0u; f < 32u; ++f) {
            size_t flen = 0u;
            if (ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen) != OCELOT_OK) break;
            CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
            const ocelot_status_t st = ocelot_sync_decoder_decode(dec, nullptr, 0u);
            const SyncDecoder& impl = *reinterpret_cast<const SyncDecoder*>(dec);
            if (impl.active_overlay == 1u) {
                for (uint32_t t = 0u; t < 2u; ++t) {
                    for (uint32_t c = 1u; c <= (1u + 2u * impl.p1.splits_rx[t]); ++c) {
                        const int32_t tok = impl.p1.cells[t][c].ev_tok;
                        if (!impl.p1.cells[t][c].is_split && tok >= 0) {
                            const uint32_t idx = static_cast<uint32_t>(tok) & 0x3FFFFFu;
                            CHECK(idx < impl.p1.num_events_bump && impl.p1.events[idx].alive != 0u);
                        }
                    }
                }
            }
            if (st == OCELOT_OK) break;
        }
    }

    std::puts("PASS: test_sync_haar (forced u48==0 + raw key==0, rollback ev_tok invariant, G1/G2/G3 + terminal G12/G24 peeling through d=2400)");
    return 0;
}
