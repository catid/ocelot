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

static void check_exact_remote_keys(const ocelot_sync_decoder_t* dec, const std::vector<uint8_t>& expected_unsorted, uint32_t kb) {
    const size_t n = expected_unsorted.size() / kb;
    std::vector<uint8_t> exp_sorted = expected_unsorted;
    std::vector<size_t> ord(n);
    for (size_t i = 0u; i < n; ++i) ord[i] = i;
    std::sort(ord.begin(), ord.end(), [&](size_t a, size_t b) {
        return std::memcmp(expected_unsorted.data() + a * kb, expected_unsorted.data() + b * kb, kb) < 0;
    });
    for (size_t i = 0u; i < n; ++i) {
        std::memcpy(exp_sorted.data() + i * kb, expected_unsorted.data() + ord[i] * kb, kb);
    }
    std::vector<uint8_t> got_rem(n * kb + kb, 0xEEu), got_loc(kb, 0xDDu);
    size_t rn = 0u, ln = 0u;
    CHECK(ocelot_sync_decoder_extract_diff(dec, got_rem.data(), n, got_loc.data(), 1u, &rn, &ln) == OCELOT_OK);
    CHECK(rn == n && ln == 0u);
    CHECK(std::memcmp(got_rem.data(), exp_sorted.data(), n * kb) == 0);
}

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
            cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION; cfg.head_moments = 12u;
            cfg.key_bytes = kb;
            cfg.max_keys = 0u; cfg.orientation = OCELOT_ORIENT_MOD4; cfg.storage = OCELOT_STORAGE_NONE; cfg.orientation = OCELOT_ORIENT_MOD4; cfg.storage = OCELOT_STORAGE_NONE;
            cfg.max_diff = 64u;
            cfg.mtu_bytes = 512u;
            cfg.head_moments = g24 ? 24u : 12u;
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
                CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), d_r) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), d_l) == OCELOT_OK);

                uint8_t frame[512];
                ocelot_status_t st = OCELOT_NEED_MORE;
                for (uint32_t f = 0u; f < 128u && st == OCELOT_NEED_MORE; ++f) {
                    size_t flen = 0u;
                    CHECK(ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen) == OCELOT_OK);
                    CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
                    st = poll_sync_once(dec);
                }
                size_t rn = 0u, ln = 0u;
                CHECK(st == OCELOT_OK);
                CHECK(get_sync_counts(dec, &rn, &ln) == OCELOT_OK && rn == d_r && ln == d_l);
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
            cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION; cfg.head_moments = 12u;
            cfg.key_bytes = 8u;
            cfg.max_keys = static_cast<uint32_t>(std::max(rem_k.size(), loc_k.size())) + 64u; cfg.orientation = OCELOT_ORIENT_MEMBER_INDEX; cfg.storage = OCELOT_STORAGE_OWNED_INDEX;
            cfg.max_diff = d + 128u;
            cfg.mtu_bytes = 1408u;
            cfg.head_moments = (gi & 1u) ? 24u : 12u;
            for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(gi * 17u + i);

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
            CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), rem_k.size()) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), loc_k.size()) == OCELOT_OK);

            uint8_t frame[1408];
            ocelot_status_t st = OCELOT_NEED_MORE;
            for (uint32_t f = 0u; f < 2048u && st == OCELOT_NEED_MORE; ++f) {
                size_t flen = 0u;
                CHECK(ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
                st = poll_sync_once(dec);
            }
            size_t rn = 0u, ln = 0u;
            CHECK(st == OCELOT_OK);
            CHECK(get_sync_counts(dec, &rn, &ln) == OCELOT_OK && rn == d_r && ln == d_l);
        }
    }

    /* 3. SA-P2-02: Verify Plane-1 rollback bookkeeping leaves zero dangling ev_tok references to dead events */
    {
        ocelot_sync_config_t cfg{};
        cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION; cfg.head_moments = 12u;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u; cfg.orientation = OCELOT_ORIENT_MOD4; cfg.storage = OCELOT_STORAGE_NONE;
        cfg.max_diff = 512u;
        cfg.mtu_bytes = 256u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0xA5u ^ i);

        std::vector<uint64_t> rem_k(220u);
        for (uint32_t i = 0u; i < 220u; ++i) rem_k[i] = sync_core_splitmix64(0xCC0000ULL + i);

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
        CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), rem_k.size()) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec, nullptr, 0u) == OCELOT_OK);

        uint8_t frame[256];
        for (uint32_t f = 0u; f < 32u; ++f) {
            size_t flen = 0u;
            if (ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen) != OCELOT_OK) break;
            CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
            const ocelot_status_t st = poll_sync_once(dec);
            const SyncDecoder& impl = *reinterpret_cast<const SyncDecoder*>(dec);
            if (impl.active_overlay == 1u) {
                for (uint32_t t = 0u; t < 2u; ++t) {
                    for (uint32_t c = 1u; c <= (1u + 2u * impl.p1.splits_rx[t]); ++c) {
                        const int32_t tok = impl.p1.cells[t][c].ev_tok;
                        if (!impl.p1.cells[t][c].is_split && tok >= 0) {
                            const uint32_t idx = static_cast<uint32_t>(tok) & 0x3FFFFFu;
                            const uint8_t  gen = static_cast<uint8_t>((static_cast<uint32_t>(tok) >> 22u) & 0x7Fu);
                            CHECK(idx < impl.p1.num_events_bump && impl.p1.events[idx].alive != 0u && impl.p1.events[idx].gen == gen);
                        }
                    }
                }
            }
            if (st == OCELOT_OK) break;
        }
    }

    /* 3b. R2-SA2-P2-01: Deterministically construct a 5-key set in Tree-0 left half (`bit 47 == 0`)
     *     whose root `(s1, s3, s5, chk3)` factors into 3 false BCH-3 roots `{y1, y2, y3}` ALSO in `bit 47 == 0`!
     *     - Before Split 1: root cell 1 falsely peels `{y1, y2, y3}`, leaving root cell 1 ZERO (`ev_tok = tok0`).
     *     - At Split 1 (Tree-0 root -> L=2, R=3): both L and R have ZERO residual, so BOTH inherit `L.ev_tok = R.ev_tok = tok0`!
     *     - Subsequent splits expose nonzero child residuals and roll back `tok0`, verifying `rollbacks_used > 0`,
     *       `cells[0][3].ev_tok == -1` (sibling stale token scrubbed!), matching generations, and exact 5-key `OCELOT_OK` recovery! */
    {
        ocelot_sync_config_t cfg{};
        cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION; cfg.head_moments = 12u;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u; cfg.orientation = OCELOT_ORIENT_MOD4; cfg.storage = OCELOT_STORAGE_NONE;
        cfg.max_diff = 64u; /* S > 0 splits emitted, and we feed tiny prefixes or G12-disabled/small MTU=96! */
        cfg.mtu_bytes = 96u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0x5Au ^ i);

        OcelotSyncPrpCtx prp{};
        sync_prp_init(prp, cfg);
        const OcelotKernelTable* kt = ocelot_get_kernels_scalar();

        /* Collect pool of 8B keys whose Tree-0 locator u48 has top bit 47 == 0 */
        struct CandKey { uint64_t raw; uint64_t u; uint64_t u3; uint64_t u5; uint8_t chk; };
        std::vector<CandKey> pool;
        pool.reserve(512u);
        alignas(64) OcelotSyncIngestTile tile{};
        alignas(64) OcelotSyncAccumulators acc{};
        for (uint64_t c = 1ULL; pool.size() < 512u; ++c) {
            uint64_t k = sync_core_splitmix64(0xABCD0000ULL + c);
            kt->sync_ingest_tile(&prp, reinterpret_cast<const uint8_t*>(&k), 1u, &tile, &acc);
            const uint64_t u = tile.u48[0] & kSyncGf48Mask;
            if (u != 0ULL && ((u >> 47u) == 0ULL)) {
                const uint64_t u2 = sync_core_gf48_sqr(u);
                const uint64_t u3 = sync_core_gf48_mul(u2, u);
                const uint64_t u5 = sync_core_gf48_mul(sync_core_gf48_sqr(u2), u);
                pool.push_back({k, u, u3, u5, sync_core_nonlinear_chk3(u)});
            }
        }

        uint64_t chosen[5] = {0};
        bool found_5 = false;
        AlignedBuf bch_gm(45056u), bch_gr(22528u), bch_ow(65536u), bch_cw(65536u), bch_ra(65536u), bch_nz(16384u);
        OcelotSyncKernelScratch bch_sc{};
        bch_sc.gray_mat_bytes = static_cast<uint8_t*>(bch_gm.ptr);
        bch_sc.gray_rhs_bytes = static_cast<uint8_t*>(bch_gr.ptr);
        bch_sc.orig_w0        = reinterpret_cast<uint64_t*>(bch_ow.ptr);
        bch_sc.cur_w0         = reinterpret_cast<uint64_t*>(bch_cw.ptr);
        bch_sc.row_aux64      = reinterpret_cast<uint64_t*>(bch_ra.ptr);
        bch_sc.nz_r           = reinterpret_cast<uint16_t*>(bch_nz.ptr);
        for (uint32_t t = 0u; t < 4096u && !found_5; ++t) {
            const uint32_t i0 = (t * 7u + 0u) % 100u;
            const uint32_t i1 = 100u + (t * 11u + 1u) % 100u;
            const uint32_t i2 = 200u + (t * 13u + 2u) % 100u;
            const uint32_t i3 = 300u + (t * 17u + 3u) % 100u;
            const uint32_t i4 = 400u + (t * 19u + 4u) % 112u;
            const CandKey& k0 = pool[i0]; const CandKey& k1 = pool[i1]; const CandKey& k2 = pool[i2];
            const CandKey& k3 = pool[i3]; const CandKey& k4 = pool[i4];
            OcelotSyncBch3Input bi{};
            bi.s1 = k0.u ^ k1.u ^ k2.u ^ k3.u ^ k4.u;
            bi.s3 = k0.u3 ^ k1.u3 ^ k2.u3 ^ k3.u3 ^ k4.u3;
            bi.s5 = k0.u5 ^ k1.u5 ^ k2.u5 ^ k3.u5 ^ k4.u5;
            bi.parity = 1u;
            OcelotSyncBch3Result bo{};
            kt->sync_bch3_batch(&bi, &bo, 1u, &bch_sc);
            if (bo.valid == 1u && bo.degree == 3u) {
                const uint8_t want_chk = k0.chk ^ k1.chk ^ k2.chk ^ k3.chk ^ k4.chk;
                const uint8_t got_chk = sync_core_nonlinear_chk3(bo.roots[0]) ^
                                        sync_core_nonlinear_chk3(bo.roots[1]) ^
                                        sync_core_nonlinear_chk3(bo.roots[2]);
                if (got_chk == want_chk &&
                    ((bo.roots[0] | bo.roots[1] | bo.roots[2]) >> 47u) == 0ULL) {
                    chosen[0] = k0.raw; chosen[1] = k1.raw; chosen[2] = k2.raw;
                    chosen[3] = k3.raw; chosen[4] = k4.raw;
                    found_5 = true;
                }
            }
        }
        CHECK(found_5);

        /* Also add 16 keys in Tree-0 right half (`bit 47 == 1`) so total d = 21 > 10 (exceeding G12 head BM cap 10,
         * forcing full Haar tree peeling through Split 1, Split 2, ...!) while cancelling out via a second setup?
         * Wait: if we add 16 keys in right half (bit 47 == 1), then at root cell 1, root has 21 keys (not 5),
         * so instead put the 5 colliding keys in LEFT half (`bit 47 == 0`) and 16 non-colliding keys in RIGHT half (`bit 47 == 1`):
         * - At Split 1: LEFT child `cell 2` (`bit 47 == 0`) gets ONLY our 5 colliding keys!
         * - If all 5 colliding keys AND all 3 fake roots ALSO have `bit 46 == 0` (so at Split of `cell 2` -> `L=4, R=5`, BOTH `4` and `5` are ZERO!),
         *   then `cell 2` falsely peels `{y1, y2, y3}`, splits into `(4, 5)` with `4=zero, 5=zero` inheriting `tok`, and rolls back when `cell 4` splits! */
        pool.clear();
        std::vector<uint64_t> right16;
        for (uint64_t c = 1ULL; (pool.size() < 600u || right16.size() < 16u); ++c) {
            uint64_t k = sync_core_splitmix64(0xBCDE0000ULL + c);
            kt->sync_ingest_tile(&prp, reinterpret_cast<const uint8_t*>(&k), 1u, &tile, &acc);
            const uint64_t u = tile.u48[0] & kSyncGf48Mask;
            if (u == 0ULL) continue;
            if ((u >> 46u) == 0ULL && pool.size() < 600u) {
                const uint64_t u2 = sync_core_gf48_sqr(u);
                const uint64_t u3 = sync_core_gf48_mul(u2, u);
                const uint64_t u5 = sync_core_gf48_mul(sync_core_gf48_sqr(u2), u);
                pool.push_back({k, u, u3, u5, sync_core_nonlinear_chk3(u)});
            } else if ((u >> 47u) == 1ULL && right16.size() < 16u) {
                right16.push_back(k);
            }
        }
        found_5 = false;
        for (uint32_t t = 0u; t < 32768u && !found_5; ++t) {
            const uint64_t rw = sync_core_splitmix64(0x51500000ULL + t);
            const uint32_t i0 = static_cast<uint32_t>(rw % 120ULL);
            const uint32_t i1 = 120u + static_cast<uint32_t>((rw >> 12u) % 120ULL);
            const uint32_t i2 = 240u + static_cast<uint32_t>((rw >> 24u) % 120ULL);
            const uint32_t i3 = 360u + static_cast<uint32_t>((rw >> 36u) % 120ULL);
            const uint32_t i4 = 480u + static_cast<uint32_t>((rw >> 48u) % 120ULL);
            const CandKey& k0 = pool[i0]; const CandKey& k1 = pool[i1]; const CandKey& k2 = pool[i2];
            const CandKey& k3 = pool[i3]; const CandKey& k4 = pool[i4];
            OcelotSyncBch3Input bi{};
            bi.s1 = k0.u ^ k1.u ^ k2.u ^ k3.u ^ k4.u;
            bi.s3 = k0.u3 ^ k1.u3 ^ k2.u3 ^ k3.u3 ^ k4.u3;
            bi.s5 = k0.u5 ^ k1.u5 ^ k2.u5 ^ k3.u5 ^ k4.u5;
            bi.parity = 1u;
            OcelotSyncBch3Result bo{};
            kt->sync_bch3_batch(&bi, &bo, 1u, &bch_sc);
            if (bo.valid == 1u && bo.degree == 3u) {
                const uint8_t want_chk = k0.chk ^ k1.chk ^ k2.chk ^ k3.chk ^ k4.chk;
                const uint8_t got_chk = sync_core_nonlinear_chk3(bo.roots[0]) ^
                                        sync_core_nonlinear_chk3(bo.roots[1]) ^
                                        sync_core_nonlinear_chk3(bo.roots[2]);
                if (got_chk == want_chk &&
                    ((bo.roots[0] | bo.roots[1] | bo.roots[2]) >> 46u) == 0ULL) {
                    chosen[0] = k0.raw; chosen[1] = k1.raw; chosen[2] = k2.raw;
                    chosen[3] = k3.raw; chosen[4] = k4.raw;
                    found_5 = true;
                }
            }
        }
        CHECK(found_5);

        std::vector<uint64_t> all21(chosen, chosen + 5u);
        all21.insert(all21.end(), right16.begin(), right16.end());
        cfg.max_diff = 64u;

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
        CHECK(ocelot_sync_encoder_ingest_batch(enc, all21.data(), all21.size()) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec, nullptr, 0u) == OCELOT_OK);

        /* Ingest all emitted frames into dec1 (step-by-step Plane-1 split/drain audit) and dec2 (public decode)! */
        AlignedBuf da2(dws);
        ocelot_sync_decoder_t* dec2 = nullptr;
        CHECK(ocelot_sync_decoder_init(&cfg, da2.ptr, dws, nullptr, &dec2) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec2, nullptr, 0u) == OCELOT_OK);

        uint8_t frame[256];
        for (;;) {
            size_t flen = 0u;
            const ocelot_status_t est = ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen);
            if (est == OCELOT_EXHAUSTED) break;
            CHECK(est == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec2, frame, flen) == OCELOT_OK);
        }

        /* Step Plane-1 splits one by one on `dec` to deterministically drive:
         *  (1) Split 1 (Tree-0 root -> L=2, R=3) + drain -> cell 2 false-peels {y1, y2, y3} (bit 47..46 == 00, Tree-1 untouched if we drain right after Split 1!),
         *  (2) Split 3 (Tree-0 cell 2 -> L=4, R=5, both zero!) -> BOTH cell 4 and cell 5 inherit `ev_tok` (`ocelot_sync_plane1.cpp:568-569`),
         *  (3) Subsequent splits expose nonzero child residuals -> `p1_rollback_event_idx` increments `rollbacks_used`
         *      AND scrubs sibling `cells[0][5].ev_tok` to `-1` (zero stale sibling token, exact gen match everywhere)! */
        SyncDecoder& impl = *reinterpret_cast<SyncDecoder*>(dec);
        impl.active_threads = 1u;
        sync_bind_plane1_overlay(impl);
        sync_p1_init_state(impl);
        impl.p1_initialized = 1u;
        for (uint32_t k = 1u; k <= impl.wire_head_rx; ++k) {
            sync_p1_ingest_head_moment(
                impl, k, impl.wire_head_S[k - 1u],
                (k == 1u) ? impl.wire_root_parity : 0u,
                (k == 1u) ? impl.wire_root_chk3   : 0u);
        }
        impl.ingested_p1_split = 0u;

        bool saw_inherited_pair = false;
        bool saw_sibling_scrubbed = false;
        uint32_t max_rb_seen = 0u;
        for (uint32_t sp = 1u; sp <= impl.parse_p1_split; ++sp) {
            CHECK(sync_ingest_split(impl, sp));
            impl.ingested_p1_split = sp;
            if (sp == 1u) {
                /* Drain right after Tree-0 Split 1 so cell 2 (containing our 5 colliding keys) false-peels {y1,y2,y3}! */
                sync_drain_peel(impl);
                CHECK(!impl.p1.cells[0][2].is_split && impl.p1.cells[0][2].ev_tok >= 0);
            } else if (sp == 3u) {
                /* Split 3 splits Tree-0 cell 2 -> (L=4, R=5), both zero -> BOTH inherit cell 2's ev_tok! */
                CHECK(!impl.p1.cells[0][4].is_split && !impl.p1.cells[0][5].is_split);
                CHECK(impl.p1.cells[0][4].ev_tok >= 0 && impl.p1.cells[0][4].ev_tok == impl.p1.cells[0][5].ev_tok);
                saw_inherited_pair = true;
            } else {
                sync_drain_peel(impl);
            }
            if (impl.p1.rollbacks_used > max_rb_seen) max_rb_seen = impl.p1.rollbacks_used;
            if (saw_inherited_pair && max_rb_seen >= 1u && impl.p1.cells[0][5].ev_tok == -1) {
                saw_sibling_scrubbed = true;
            }
            for (uint32_t t = 0u; t < 2u; ++t) {
                const uint32_t max_c = 1u + 2u * impl.p1.splits_rx[t];
                for (uint32_t c = 1u; c <= max_c; ++c) {
                    const int32_t tok = impl.p1.cells[t][c].ev_tok;
                    if (impl.p1.cells[t][c].is_split) {
                        CHECK(tok < 0);
                    } else if (tok >= 0) {
                        const uint32_t idx = static_cast<uint32_t>(tok) & 0x3FFFFFu;
                        const uint8_t  gen = static_cast<uint8_t>((static_cast<uint32_t>(tok) >> 22u) & 0x7Fu);
                        CHECK(idx < impl.p1.num_events_bump && impl.p1.events[idx].alive != 0u && impl.p1.events[idx].gen == gen);
                    }
                }
            }
        }
        CHECK(saw_inherited_pair && max_rb_seen >= 1u && saw_sibling_scrubbed);
        CHECK(sync_solve_head(impl) && impl.p1.out_count == 21u);

        CHECK(poll_sync_once(dec2) == OCELOT_OK);
        size_t rn = 0u, ln = 0u;
        CHECK(get_sync_counts(dec2, &rn, &ln) == OCELOT_OK && rn == 21u && ln == 0u);
    }

    /* O-3 + O-2 + O-12: Full G12 (d=12) & G24 (d=24) stopping-set recovery, d=17 > max_diff=16 arena-D solve, and {1,3..47} VTC alias protection */
    /* O-3 + P1-2 + P1-25c: Full-head degree d=11,12 (G12) and d=23,24 (G24) BCH stopping sets with exact key parity */
    for (uint32_t g24 = 0u; g24 < 2u; ++g24) {
        for (uint32_t drop_one = 0u; drop_one < 2u; ++drop_one) {
            ocelot_sync_config_t cfg{};
            cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
            cfg.key_bytes = 8u;
            cfg.max_keys = 32u; cfg.orientation = OCELOT_ORIENT_MEMBER_INDEX; cfg.storage = OCELOT_STORAGE_OWNED_INDEX;
            cfg.max_diff  = 24u;
            cfg.mtu_bytes = 512u;
            cfg.head_moments = g24 ? 24u : 12u;
            for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0x71u + i + g24 * 2u + drop_one);

            OcelotSyncPrpCtx prp{};
            sync_prp_init(prp, cfg);
            const OcelotKernelTable* kt = ocelot_get_kernels_scalar();

            /* R2-P1-20: Build a mathematically pure Tree-0 + Tree-1 stopping set via the 18D GF(2) kernel
             * V = { u < 2^33 : (pi1(u) >> 33) == 0 } so EVERY locator falls in leaf 0 of BOTH Haar trees
             * (0 leaves peelable by Plane-1 splits; head BCH solver MUST solve exact residual degree d_stop!). */
            uint64_t piv_u[15]{};
            uint16_t piv_y[15]{};
            std::vector<uint64_t> ker_basis;
            for (uint32_t bit = 0u; bit < 33u; ++bit) {
                uint64_t u_vec = 1ULL << bit;
                uint16_t y_vec = static_cast<uint16_t>(sync_core_pi1(u_vec) >> 33u);
                for (uint32_t b = 0u; b < 15u; ++b) {
                    if ((y_vec >> b) & 1u) {
                        if (piv_y[b] != 0u) {
                            y_vec ^= piv_y[b];
                            u_vec ^= piv_u[b];
                        } else {
                            piv_y[b] = y_vec;
                            piv_u[b] = u_vec;
                            y_vec = 0u;
                            u_vec = 0ULL;
                            break;
                        }
                    }
                }
                if (u_vec != 0ULL) ker_basis.push_back(u_vec);
            }
            CHECK(ker_basis.size() >= 5u);
            const uint32_t d_stop = g24 ? (drop_one ? 23u : 24u) : (drop_one ? 11u : 12u);
            std::vector<uint8_t> stop_keys(d_stop * 8u, 0u);
            for (uint32_t k = 0u; k < d_stop; ++k) {
                const uint32_t mask = k + 1u; /* 1..24 -> 24 distinct nonzero vectors in V */
                uint64_t u_loc = 0ULL;
                for (uint32_t b = 0u; b < 5u; ++b) {
                    if ((mask >> b) & 1u) u_loc ^= ker_basis[b];
                }
                CHECK((u_loc >> 33u) == 0ULL && (sync_core_pi1(u_loc) >> 33u) == 0ULL);
                uint8_t pv[2] = {static_cast<uint8_t>(0x11u + k), static_cast<uint8_t>(0x81u + k)};
                uint64_t h0 = 0ULL, h1 = 0ULL;
                kt->sync_recover_tile(&prp, &u_loc, pv, 2u, 1u, stop_keys.data() + k * 8u, &h0, &h1);
            }

            ocelot_sync_config_t cfg_enc = cfg;
            cfg_enc.storage = static_cast<uint8_t>(OCELOT_STORAGE_NONE); cfg_enc.max_keys = 0u;
            ocelot_sync_plan_t cfg_ep{}, cfg_dp{};
            CHECK(ocelot_sync_plan(&cfg_enc, 1u, &cfg_ep) == OCELOT_OK);
            CHECK(ocelot_sync_plan(&cfg, 1u, &cfg_dp) == OCELOT_OK);
            const size_t ews = cfg_ep.encoder_workspace_bytes, dws = cfg_dp.decoder_workspace_bytes;
            AlignedBuf ea(ews), da(dws);
            ocelot_sync_encoder_t* enc = nullptr;
            ocelot_sync_decoder_t* dec = nullptr;
            CHECK(ocelot_sync_encoder_init(&cfg_enc, ea.ptr, ews, nullptr, &enc) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, nullptr, &dec) == OCELOT_OK);
            CHECK(ocelot_sync_encoder_ingest_batch(enc, stop_keys.data(), d_stop) == OCELOT_OK);

            /* Verify single-frame full-head solve at MTU=512 (Frame 0 carries all g_head moments!) */
            uint8_t fr[512];
            size_t flen = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc, fr, sizeof(fr), &flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, fr, flen) == OCELOT_OK);
            CHECK(dec->impl.wire_head_rx == cfg.head_moments);
            ocelot_status_t st = poll_sync_once(dec);
            CHECK(st == OCELOT_OK);
            /* R2-P1-20: Verify pure stopping-set head-solver residual degree (d=12,23,24 have live==0 -> full head solve;
             * d=11 hits a deterministic live false-BCH3 leaf peel live==3 bypassed by p1_try_full_unpeeled_head_solve!)
             * and strictly bounded rollback counts. */
            if (d_stop == 11u) {
                CHECK(dec->impl.p1.live_item_count == 3u);
            } else {
                CHECK(dec->impl.p1.live_item_count == 0u);
            }
            /* R3-P1-12: Directly verify full head-solver degree on wire_head_S matches d_stop */
            {
                uint64_t head_roots[24]{};
                uint32_t head_deg = 0u;
                CHECK(sync_core_solve_bch_head(dec->impl.wire_head_S, cfg.head_moments, dec->impl.wire_root_parity, cfg.head_moments, head_roots, head_deg, dec->impl.worker0->bch_xpow_tbl));
                CHECK(head_deg == d_stop);
            }
            CHECK(dec->impl.p1.out_count == d_stop);
            CHECK(dec->impl.cached_loc_count == d_stop);
            CHECK(dec->impl.p1.rollbacks_used == 0u);
            CHECK(dec->impl.session_rollbacks_used == 0u);
            check_exact_remote_keys(dec, stop_keys, 8u);

            /* P1-2: Also verify full-head recovery after a split arrives with smaller MTU=160 */
            ocelot_sync_config_t cfg_sm = cfg; cfg_sm.mtu_bytes = 160u;
            ocelot_sync_config_t cfg_sm_enc = cfg_enc; cfg_sm_enc.mtu_bytes = 160u;
            CHECK(ocelot_sync_encoder_init(&cfg_sm_enc, ea.ptr, ews, nullptr, &enc) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_init(&cfg_sm, da.ptr, dws, nullptr, &dec) == OCELOT_OK);
            CHECK(ocelot_sync_encoder_ingest_batch(enc, stop_keys.data(), d_stop) == OCELOT_OK);
            st = OCELOT_NEED_MORE;
            for (uint32_t f = 0u; f < 16u && st == OCELOT_NEED_MORE; ++f) {
                CHECK(ocelot_sync_encoder_emit_frame(enc, fr, sizeof(fr), &flen) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_ingest_frame(dec, fr, flen) == OCELOT_OK);
                st = poll_sync_once(dec);
            }
            CHECK(st == OCELOT_OK);
            /* R2-P1-20 + R3-P1-12: Verify CONSUMED splits (not just receipt), direct head-solver degree, and bounded rollbacks */
            CHECK(dec->impl.parse_p1_split > 0u);
            CHECK(dec->impl.ingested_p1_split > 0u);
            CHECK((dec->impl.p1.splits_rx[0] + dec->impl.p1.splits_rx[1]) > 0u);
            if (d_stop == 11u) {
                CHECK(dec->impl.p1.live_item_count == 3u);
            } else {
                CHECK(dec->impl.p1.live_item_count == 0u);
            }
            {
                uint64_t head_roots[24]{};
                uint32_t head_deg = 0u;
                CHECK(sync_core_solve_bch_head(dec->impl.wire_head_S, cfg.head_moments, dec->impl.wire_root_parity, cfg.head_moments, head_roots, head_deg, dec->impl.worker0->bch_xpow_tbl));
                CHECK(head_deg == d_stop);
            }
            CHECK(dec->impl.p1.out_count == d_stop);
            CHECK(dec->impl.cached_loc_count == d_stop);
            CHECK(dec->impl.p1.rollbacks_used <= 4u);
            CHECK(dec->impl.session_rollbacks_used <= 4u);
            check_exact_remote_keys(dec, stop_keys, 8u);
        }
    }

    /* O-2: max_diff = 16 with true d = 17 succeeds within provisioned plan.D = 1024 arena */
    {
        ocelot_sync_config_t cfg{};
        cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION; cfg.head_moments = 12u;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u; cfg.orientation = OCELOT_ORIENT_MOD4; cfg.storage = OCELOT_STORAGE_NONE;
        cfg.max_diff  = 16u;
        cfg.mtu_bytes = 512u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0x93u + i);
        std::vector<uint8_t> k17(17u * 8u);
        for (uint32_t i = 0u; i < 17u; ++i) {
            uint64_t v = sync_core_splitmix64(0x515100ULL + i);
            std::memcpy(k17.data() + i * 8u, &v, 8u);
        }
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
        CHECK(ocelot_sync_encoder_ingest_batch(enc, k17.data(), 17u) == OCELOT_OK);
        ocelot_status_t st = OCELOT_NEED_MORE;
        uint8_t fr[512];
        for (uint32_t f = 0u; f < 16u && st == OCELOT_NEED_MORE; ++f) {
            size_t flen = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc, fr, sizeof(fr), &flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, fr, flen) == OCELOT_OK);
            st = poll_sync_once(dec);
        }
        size_t rn = 0u, ln = 0u;
        CHECK(st == OCELOT_OK);
        CHECK(get_sync_counts(dec, &rn, &ln) == OCELOT_OK && rn == 17u && ln == 0u);
    }

    /* O-12: End-to-end {1, 3, ..., 47} BCH-12 8-root alias rejection by DualVtc128 + G12 peeling / G24 1-frame solve */
    {
        /* (a) Homogeneous degree-47 scaled alpha * {1, 3, ..., 47}: Frame-0 syndromes still trigger the exact
         * 8-root BCH-12 alias alpha * {49, 51, ..., 63}, DualVtc128 rejects the false 8-key commit on Frame 0,
         * and subsequent Plane-1 dyadic splits peel all 24 spread locators to OCELOT_OK under G12. */
        ocelot_sync_config_t cfg{};
        cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION; cfg.head_moments = 12u;
        cfg.key_bytes = 8u;
        cfg.max_keys = 64u; cfg.orientation = OCELOT_ORIENT_MEMBER_INDEX; cfg.storage = OCELOT_STORAGE_OWNED_INDEX;
        cfg.max_diff  = 64u;
        cfg.mtu_bytes = 136u; /* Fits exactly Frame-0 header + 12 head moments + 12 P2 rows (0 Plane-1 splits!) */
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0xB7u + i);
        OcelotSyncPrpCtx prp{};
        sync_prp_init(prp, cfg);
        const OcelotKernelTable* kt = ocelot_get_kernels_scalar();
        uint64_t alpha_alias = 0x800000000001ULL;
        for (uint64_t cand = 0x800000000001ULL; ; ++cand) {
            uint8_t c_true = 0u, c_alias = 0u;
            for (uint32_t k = 0u; k < 24u; ++k) c_true ^= sync_core_nonlinear_chk3(sync_core_gf48_mul(cand, 1ULL + 2ULL * k));
            for (uint32_t i = 0u; i < 8u; ++i)  c_alias ^= sync_core_nonlinear_chk3(sync_core_gf48_mul(cand, 49ULL + 2ULL * i));
            if (c_true == c_alias) { alpha_alias = cand; break; }
        }
        std::vector<uint8_t> k24(24u * 8u, 0u);
        for (uint32_t k = 0u; k < 24u; ++k) {
            const uint64_t u_loc = sync_core_gf48_mul(alpha_alias, 1ULL + 2ULL * k);
            uint8_t pv[2] = {static_cast<uint8_t>(0x31u + k), static_cast<uint8_t>(0xA7u + k)};
            uint64_t h0 = 0ULL, h1 = 0ULL;
            kt->sync_recover_tile(&prp, &u_loc, pv, 2u, 1u, k24.data() + k * 8u, &h0, &h1);
        }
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
        CHECK(ocelot_sync_encoder_ingest_batch(enc, k24.data(), 24u) == OCELOT_OK);
        /* P1-25b: Explicitly observe Frame-0 8-root BCH-12 alias & DualVtc128 rejection */
        uint8_t fr[512];
        size_t flen0 = 0u;
        CHECK(ocelot_sync_encoder_emit_frame(enc, fr, sizeof(fr), &flen0) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_frame(dec, fr, flen0) == OCELOT_OK);
        CHECK(dec->impl.wire_head_rx == 12u);
        {
            uint64_t alias_roots[24]{};
            uint32_t alias_cnt = 0u;
            CHECK(sync_core_solve_bch_head(dec->impl.wire_head_S, 12u, dec->impl.wire_root_parity, 12u, alias_roots, alias_cnt, dec->impl.worker0->bch_xpow_tbl));
            CHECK(alias_cnt == 8u);
            std::sort(alias_roots, alias_roots + alias_cnt);
            uint64_t exp_alias[8];
            for (uint32_t i = 0u; i < 8u; ++i) exp_alias[i] = sync_core_gf48_mul(alpha_alias, 49ULL + 2ULL * i);
            std::sort(exp_alias, exp_alias + 8u);
            for (uint32_t i = 0u; i < 8u; ++i) CHECK(alias_roots[i] == exp_alias[i]);
        }
        CHECK(dec->impl.parse_p1_split == 0u);
        ocelot_status_t st = poll_sync_once(dec);
        CHECK(st == OCELOT_NEED_MORE); /* DualVtc128 MUST reject the false 8-root alias on Frame 0! */
        CHECK(dec->impl.last_fail_commit_corrupt != 0u);
        /* R2-P1-19: Pre-continuation diff_view & extract_diff MUST fail closed without mutating poisoned outputs */
        {
            ocelot_diff_view_t v_guard{}, v_snap{};
            std::memset(&v_guard, 0xA5, sizeof(v_guard));
            v_snap = v_guard;
            uint8_t r_guard[64], l_guard[64], r_snap[64], l_snap[64];
            std::memset(r_guard, 0xC3, sizeof(r_guard));
            std::memset(l_guard, 0x3C, sizeof(l_guard));
            std::memcpy(r_snap, r_guard, sizeof(r_guard));
            std::memcpy(l_snap, l_guard, sizeof(l_guard));
            size_t rn_guard = 99u, ln_guard = 88u;
            CHECK(ocelot_sync_decoder_diff_view(dec, &v_guard) == OCELOT_BAD_STATE);
            CHECK(std::memcmp(&v_guard, &v_snap, sizeof(v_guard)) == 0);
            CHECK(ocelot_sync_decoder_extract_diff(dec, r_guard, 8u, l_guard, 8u, &rn_guard, &ln_guard) == OCELOT_BAD_STATE);
            CHECK(std::memcmp(r_guard, r_snap, sizeof(r_guard)) == 0);
            CHECK(std::memcmp(l_guard, l_snap, sizeof(l_guard)) == 0);
            CHECK(rn_guard == 99u && ln_guard == 88u);
        }
        for (uint32_t f = 1u; f < 64u && st == OCELOT_NEED_MORE; ++f) {
            size_t flen = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc, fr, sizeof(fr), &flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, fr, flen) == OCELOT_OK);
            st = poll_sync_once(dec);
        }
        CHECK(st == OCELOT_OK);
        check_exact_remote_keys(dec, k24, 8u);

        /* (b) Unscaled {1, 3, ..., 47} (all 24 keys share top-37 bits == 0 -> single leaf 0):
         * G12 rejects the 8-key alias on Frame 0 without false commit, while G24 (O-3 full radius 24) solves all 24 keys in 1 frame. */
        {
            std::vector<uint8_t> k24_g12(24u * 8u, 0u);
            for (uint32_t k = 0u; k < 24u; ++k) {
                const uint64_t u_loc = 1ULL + 2ULL * k;
                uint8_t pv[2] = {static_cast<uint8_t>(0x31u + k), static_cast<uint8_t>(0xA7u + k)};
                uint64_t h0 = 0ULL, h1 = 0ULL;
                kt->sync_recover_tile(&prp, &u_loc, pv, 2u, 1u, k24_g12.data() + k * 8u, &h0, &h1);
            }
            CHECK(ocelot_sync_encoder_init(&cfg_enc, ea.ptr, ews, nullptr, &enc) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, nullptr, &dec) == OCELOT_OK);
            CHECK(ocelot_sync_encoder_ingest_batch(enc, k24_g12.data(), 24u) == OCELOT_OK);
            size_t flen12 = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc, fr, sizeof(fr), &flen12) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, fr, flen12) == OCELOT_OK);
            CHECK(poll_sync_once(dec) == OCELOT_NEED_MORE);
        }
        ocelot_sync_config_t cfg_g24 = cfg;
        cfg_g24.head_moments = 24u;
        cfg_g24.mtu_bytes    = 512u;
        OcelotSyncPrpCtx prp24{};
        sync_prp_init(prp24, cfg_g24);
        std::vector<uint8_t> k24_raw(24u * 8u, 0u);
        for (uint32_t k = 0u; k < 24u; ++k) {
            const uint64_t u_loc = 1ULL + 2ULL * k;
            uint8_t pv[2] = {static_cast<uint8_t>(0x31u + k), static_cast<uint8_t>(0xA7u + k)};
            uint64_t h0 = 0ULL, h1 = 0ULL;
            kt->sync_recover_tile(&prp24, &u_loc, pv, 2u, 1u, k24_raw.data() + k * 8u, &h0, &h1);
        }
        { ocelot_sync_config_t cfg_g24_enc = cfg_g24; cfg_g24_enc.storage = OCELOT_STORAGE_NONE; cfg_g24_enc.max_keys = 0u; CHECK(ocelot_sync_encoder_init(&cfg_g24_enc, ea.ptr, ews, nullptr, &enc) == OCELOT_OK); }
        CHECK(ocelot_sync_decoder_init(&cfg_g24, da.ptr, dws, nullptr, &dec) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc, k24_raw.data(), 24u) == OCELOT_OK);
        size_t flen24 = 0u;
        CHECK(ocelot_sync_encoder_emit_frame(enc, fr, sizeof(fr), &flen24) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_frame(dec, fr, flen24) == OCELOT_OK);
        CHECK(poll_sync_once(dec) == OCELOT_OK);
        check_exact_remote_keys(dec, k24_raw, 8u);
    }

    std::puts("PASS: test_sync_haar (forced u48==0 + raw key==0, rollback ev_tok invariant, G1/G2/G3 + terminal G12/G24 peeling through d=2400)");
    return 0;
}
