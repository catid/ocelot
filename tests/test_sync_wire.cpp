/*
 * Wave 2 OCSY 1.0 Wire Framing, Arbitrary MTU Bit-Cut Equivalence & Malformed Input Suite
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
    size_t cap = 0u;
    explicit AlignedBuf(size_t n) : cap(n) {
        raw = std::malloc(n + 64u);
        CHECK(raw != nullptr);
        ptr = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(raw) + 63u) & ~uintptr_t(63u));
    }
    ~AlignedBuf() { std::free(raw); }
};

} // namespace

int main() {
    /* 1. d = 0 immediate 1-frame reconciliation across 8B/16B/32B, stateful & stateless, G12 & G24 */
    const uint32_t kbs[3] = {8u, 16u, 32u};
    for (uint32_t ki = 0u; ki < 3u; ++ki) {
        const uint32_t kb = kbs[ki];
        for (uint32_t stateless = 0u; stateless < 2u; ++stateless) {
            for (uint32_t g24 = 0u; g24 < 2u; ++g24) {
                std::vector<uint8_t> shared_keys(64u * kb, 0u);
                for (uint32_t i = 0u; i < 64u; ++i) {
                    const uint64_t v = ocelot::sync_core_splitmix64(0x1000ULL + i);
                    std::memcpy(shared_keys.data() + static_cast<size_t>(i) * kb, &v, 8u);
                }

                ocelot_sync_config_t cfg{};
                CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.key_bytes = kb;
                cfg.max_keys = stateless ? 0u : 128u;
                cfg.max_diff = 64u;
                cfg.mtu_bytes = 256u;
                cfg.flags = g24 ? OCELOT_SYNC_FLAG_G24 : 0u;

                size_t ews = 0u, dws = 0u;
                CHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                AlignedBuf ea(ews), da(dws);
                ocelot_sync_encoder_t* enc = nullptr;
                ocelot_sync_decoder_t* dec = nullptr;
                CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ews, &enc) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, &dec) == OCELOT_OK);
                CHECK(ocelot_sync_encoder_ingest_batch(enc, shared_keys.data(), 64u) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_ingest_local_batch(dec, shared_keys.data(), 64u) == OCELOT_OK);

                uint8_t frame0[256]{};
                size_t flen = 0u;
                CHECK(ocelot_sync_encoder_emit_frame(enc, frame0, sizeof(frame0), &flen) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_ingest_frame(dec, frame0, flen) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_decode(dec, nullptr, 0u) == OCELOT_OK);
                size_t rn = 99u, ln = 99u;
                CHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == 0u && ln == 0u);
            }
        }
    }

    /* 2. Concatenated bitstream invariance across arbitrary odd/even MTU boundaries (96..8192 B) */
    {
        const uint32_t kb = 16u;
        const uint32_t n_sh = 100u, d_r = 18u, d_l = 15u;
        std::vector<uint8_t> rem_k((n_sh + d_r) * kb, 0u);
        std::vector<uint8_t> loc_k((n_sh + d_l) * kb, 0u);
        for (uint32_t i = 0u; i < n_sh + d_r; ++i) {
            uint64_t a = ocelot::sync_core_splitmix64(0x2200ULL + i);
            uint64_t b = ocelot::sync_core_splitmix64(0x3300ULL + i);
            std::memcpy(rem_k.data() + i * kb, &a, 8u);
            std::memcpy(rem_k.data() + i * kb + 8u, &b, 8u);
        }
        std::memcpy(loc_k.data(), rem_k.data(), n_sh * kb);
        for (uint32_t i = 0u; i < d_l; ++i) {
            uint64_t a = ocelot::sync_core_splitmix64(0x7700ULL + i);
            uint64_t b = ocelot::sync_core_splitmix64(0x8800ULL + i);
            std::memcpy(loc_k.data() + (n_sh + i) * kb, &a, 8u);
            std::memcpy(loc_k.data() + (n_sh + i) * kb + 8u, &b, 8u);
        }

        const uint32_t mtus[6] = {96u, 97u, 131u, 509u, 1408u, 8192u};
        std::vector<uint8_t> ref_bits;
        uint8_t ref_vtc[16]{};

        for (uint32_t mi = 0u; mi < 6u; ++mi) {
            ocelot_sync_config_t cfg{};
            CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.key_bytes = kb;
            cfg.max_keys = 0u;
            cfg.max_diff = 64u;
            cfg.mtu_bytes = mtus[mi];
            for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0xB0u + i);

            size_t ews = 0u, dws = 0u;
            CHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
            AlignedBuf ea(ews), da(dws);
            ocelot_sync_encoder_t* enc = nullptr;
            ocelot_sync_decoder_t* dec = nullptr;
            CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ews, &enc) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, &dec) == OCELOT_OK);
            CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), n_sh + d_r) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), n_sh + d_l) == OCELOT_OK);

            std::vector<uint8_t> cur_bits;
            uint8_t cur_vtc[16]{};
            std::vector<uint8_t> fbuf(mtus[mi]);
            bool solved = false;
            for (uint32_t seq = 0u;; ++seq) {
                size_t flen = 0u;
                const ocelot_status_t est = ocelot_sync_encoder_emit_frame(enc, fbuf.data(), fbuf.size(), &flen);
                if (est == OCELOT_EXHAUSTED) break;
                CHECK(est == OCELOT_OK);
                ocelot_sync_wire_header_t wh{};
                CHECK(ocelot_sync_wire_header_decode(fbuf.data(), flen, &wh) == OCELOT_OK);
                CHECK(wh.frame_seq == seq);
                const size_t hf = (seq == 0u) ? 32u : 16u;
                if (seq == 0u) std::memcpy(cur_vtc, fbuf.data() + 16u, 16u);
                for (uint16_t b = 0u; b < wh.bit_len; ++b) {
                    const uint8_t bit = static_cast<uint8_t>((fbuf[hf + (b >> 3u)] >> (b & 7u)) & 1u);
                    cur_bits.push_back(bit);
                }
                if (!solved) {
                    CHECK(ocelot_sync_decoder_ingest_frame(dec, fbuf.data(), flen) == OCELOT_OK);
                    const ocelot_status_t dst = ocelot_sync_decoder_decode(dec, nullptr, 0u);
                    CHECK(dst == OCELOT_OK || dst == OCELOT_NEED_MORE);
                    if (dst == OCELOT_OK) solved = true;
                }
            }
            CHECK(solved);
            size_t rn = 0u, ln = 0u;
            CHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == d_r && ln == d_l);
            if (mi == 0u) {
                ref_bits = cur_bits;
                std::memcpy(ref_vtc, cur_vtc, 16u);
            } else {
                CHECK(cur_bits == ref_bits);
                CHECK(std::memcmp(cur_vtc, ref_vtc, 16u) == 0);
            }
        }
    }

    /* 3. Wire header rejection tests (bad magic, version, key_bytes, flags, truncated, nonzero trailing pad bits) */
    {
        uint8_t raw[40]{};
        ocelot::sync_core_store_le32(raw + 0u, OCELOT_SYNC_WIRE_MAGIC);
        raw[4] = 1u;
        raw[5] = 0u;
        raw[6] = 8u;
        raw[7] = OCELOT_SYNC_WIRE_STATELESS;
        ocelot::sync_core_store_le32(raw + 8u, 0x12345678u);
        ocelot::sync_core_store_le16(raw + 12u, 0u);
        ocelot::sync_core_store_le16(raw + 14u, 5u); /* 5 bits -> 1 payload byte after 32 B Frame 0 header */
        raw[16] = 1u; /* odd vtc0 */
        raw[24] = 1u; /* odd vtc1 */
        raw[32] = 0x1Fu;

        ocelot_sync_wire_header_t wh{};
        CHECK(ocelot_sync_wire_header_decode(raw, 33u, &wh) == OCELOT_OK);
        CHECK(ocelot_sync_wire_header_decode(raw, 15u, &wh) != OCELOT_OK);
        CHECK(ocelot_sync_wire_header_decode(raw, 32u, &wh) != OCELOT_OK); /* missing 1 payload byte for 5 bits */

        uint8_t bad[40];
        std::memcpy(bad, raw, sizeof(raw));
        bad[0] ^= 0xFFu;
        CHECK(ocelot_sync_wire_header_decode(bad, 33u, &wh) == OCELOT_CORRUPT);

        std::memcpy(bad, raw, sizeof(raw));
        bad[4] = 2u; /* unsupported major version */
        CHECK(ocelot_sync_wire_header_decode(bad, 33u, &wh) != OCELOT_OK);

        std::memcpy(bad, raw, sizeof(raw));
        bad[6] = 12u; /* invalid key_bytes */
        CHECK(ocelot_sync_wire_header_decode(bad, 33u, &wh) != OCELOT_OK);

        std::memcpy(bad, raw, sizeof(raw));
        bad[7] = 0x80u; /* invalid wire flags */
        CHECK(ocelot_sync_wire_header_decode(bad, 33u, &wh) != OCELOT_OK);

        std::memcpy(bad, raw, sizeof(raw));
        bad[32] = 0x9Fu; /* nonzero high padding bit 7 when bit_len == 5 */
        CHECK(ocelot_sync_wire_header_decode(bad, 33u, &wh) != OCELOT_OK);
    }

    std::puts("PASS: test_sync_wire (OCSY 16B header, d=0, arbitrary MTU bit-cut invariance & malformed input gates)");
    return 0;
}
