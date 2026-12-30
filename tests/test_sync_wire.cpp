/*
 * OCSY 1.0 Wire Framing, Universal max_diff-Free Unicast/Multicast, Arbitrary MTU Bit-Cut & KAT Suite
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot.h"
#include "internal/ocelot_sync_internal.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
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
        raw = std::malloc((n ? n : 64u) + 64u);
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

#if !defined(__EMSCRIPTEN__)
static uint8_t hex_nib(char c) {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + (c - 'a'));
    if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(10 + (c - 'A'));
    CHECK(false);
    return 0u;
}

static std::vector<uint8_t> parse_hex_blob(const std::string& h) {
    if (h == "-" || h.empty()) return {};
    CHECK((h.size() & 1u) == 0u);
    std::vector<uint8_t> out(h.size() / 2u);
    for (size_t i = 0u; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>((hex_nib(h[2u * i]) << 4u) | hex_nib(h[2u * i + 1u]));
    }
    return out;
}

static std::vector<std::string> split_char(const std::string& str, char delim) {
    std::vector<std::string> out;
    size_t start = 0u;
    while (true) {
        const size_t pos = str.find(delim, start);
        if (pos == std::string::npos) {
            out.push_back(str.substr(start));
            break;
        }
        out.push_back(str.substr(start, pos - start));
        start = pos + 1u;
    }
    return out;
}

static void verify_shared_4lang_kats() {
    std::string src = __FILE__;
    const size_t sl = src.find_last_of("/\\");
    const std::string dir = (sl == std::string::npos) ? "." : src.substr(0u, sl);
    const std::string kat_path = dir + "/vectors/ocsy_4lang_kats.txt";
    std::ifstream in(kat_path);
    CHECK(in.is_open());

    uint32_t pos_cnt = 0u, neg_hdr_cnt = 0u, neg_dec_cnt = 0u;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        const auto cols = split_char(line, '\t');
        CHECK(!cols.empty());
        if (cols[0] == "POS") {
            CHECK(cols.size() == 15u);
            const uint32_t kb       = static_cast<uint32_t>(std::strtoul(cols[2].c_str(), nullptr, 10));
            const uint32_t mode     = static_cast<uint32_t>(std::strtoul(cols[3].c_str(), nullptr, 10));
            const uint32_t g24      = static_cast<uint32_t>(std::strtoul(cols[4].c_str(), nullptr, 10));
            const uint32_t max_keys = static_cast<uint32_t>(std::strtoul(cols[5].c_str(), nullptr, 10));
            const uint32_t max_diff = static_cast<uint32_t>(std::strtoul(cols[6].c_str(), nullptr, 10));
            const uint32_t mtu      = static_cast<uint32_t>(std::strtoul(cols[7].c_str(), nullptr, 10));
            const auto sid          = parse_hex_blob(cols[8]);
            const auto exp          = parse_hex_blob(cols[9]);
            const auto rem_k        = parse_hex_blob(cols[10]);
            const auto loc_k        = parse_hex_blob(cols[11]);
            const auto frame_hexes  = split_char(cols[12], ',');
            const auto exp_rem      = parse_hex_blob(cols[13]);
            const auto exp_loc      = parse_hex_blob(cols[14]);
            CHECK(sid.size() == 16u);

            ocelot_sync_config_t enc_cfg{};
            enc_cfg.key_bytes    = static_cast<uint8_t>(kb);
            enc_cfg.orientation  = static_cast<uint8_t>((mode == 2u) ? OCELOT_ORIENT_MOD4 : OCELOT_ORIENT_MEMBER_INDEX);
            enc_cfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
            enc_cfg.head_moments = g24 ? 24u : 12u;
            enc_cfg.mtu_bytes    = static_cast<uint16_t>(mtu);
            enc_cfg.max_diff     = max_diff;
            std::memcpy(enc_cfg.session_id, sid.data(), 16u);
            if (!exp.empty()) {
                CHECK(exp.size() == 32u);
                enc_cfg.exporter_32 = exp.data();
            } else {
                enc_cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
            }

            ocelot_sync_config_t dec_cfg = enc_cfg;
            dec_cfg.storage  = static_cast<uint8_t>(
                (mode == 2u) ? OCELOT_STORAGE_NONE : ((mode == 1u) ? OCELOT_STORAGE_SORTED_VIEW : OCELOT_STORAGE_OWNED_INDEX));
            dec_cfg.max_keys = (mode == 0u) ? max_keys : 0u;

            ocelot_sync_plan_t ep{}, dp{};
            CHECK(ocelot_sync_plan(&enc_cfg, 1u, &ep) == OCELOT_OK);
            CHECK(ocelot_sync_plan(&dec_cfg, 1u, &dp) == OCELOT_OK);
            AlignedBuf ea(ep.encoder_workspace_bytes), da(dp.decoder_workspace_bytes);
            ocelot_sync_encoder_t* enc = nullptr;
            ocelot_sync_decoder_t* dec = nullptr;
            CHECK(ocelot_sync_encoder_init(&enc_cfg, ea.ptr, ep.encoder_workspace_bytes, nullptr, &enc) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_init(&dec_cfg, da.ptr, dp.decoder_workspace_bytes, nullptr, &dec) == OCELOT_OK);
            CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.empty() ? nullptr : rem_k.data(), rem_k.size() / kb) == OCELOT_OK);
            if (mode == 1u) {
                CHECK(ocelot_sync_decoder_set_sorted_local(dec, loc_k.empty() ? nullptr : loc_k.data(), loc_k.size() / kb) == OCELOT_OK);
            } else {
                CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.empty() ? nullptr : loc_k.data(), loc_k.size() / kb) == OCELOT_OK);
            }

            std::vector<uint8_t> fbuf(ep.max_frame_bytes);
            ocelot_status_t dst = OCELOT_NEED_MORE;
            for (size_t fi = 0u; fi < frame_hexes.size(); ++fi) {
                const auto exp_f = parse_hex_blob(frame_hexes[fi]);
                size_t flen = 0u;
                CHECK(ocelot_sync_encoder_emit_frame(enc, fbuf.data(), fbuf.size(), &flen) == OCELOT_OK);
                CHECK(flen == exp_f.size() && std::memcmp(fbuf.data(), exp_f.data(), flen) == 0);
                CHECK(ocelot_sync_decoder_ingest_frame(dec, exp_f.data(), exp_f.size()) == OCELOT_OK);
                dst = poll_sync_once(dec);
                if (fi + 1u < frame_hexes.size()) CHECK(dst == OCELOT_NEED_MORE);
            }
            CHECK(dst == OCELOT_OK);
            size_t rn = 0u, ln = 0u;
            ocelot_diff_view_t dv{};
            CHECK(ocelot_sync_decoder_diff_view(dec, &dv) == OCELOT_OK);
            CHECK(dv.remote_only.count * kb == exp_rem.size() && dv.local_only.count * kb == exp_loc.size());
            std::vector<uint8_t> got_r(exp_rem.size()), got_l(exp_loc.size());
            CHECK(ocelot_sync_decoder_extract_diff(
                      dec,
                      dv.remote_only.count ? got_r.data() : nullptr, dv.remote_only.count,
                      dv.local_only.count ? got_l.data() : nullptr, dv.local_only.count,
                      &rn, &ln) == OCELOT_OK);
            CHECK(got_r == exp_rem && got_l == exp_loc);
            ++pos_cnt;
        } else if (cols[0] == "NEG_HDR") {
            CHECK(cols.size() == 3u);
            const auto raw = parse_hex_blob(cols[2]);
            ocelot_sync_wire_header_t wh{};
            CHECK(ocelot_sync_wire_header_decode(raw.data(), raw.size(), &wh) != OCELOT_OK);
            ++neg_hdr_cnt;
        } else if (cols[0] == "NEG_DEC") {
            CHECK(cols.size() == 11u);
            const uint32_t kb       = static_cast<uint32_t>(std::strtoul(cols[2].c_str(), nullptr, 10));
            const uint32_t mode     = static_cast<uint32_t>(std::strtoul(cols[3].c_str(), nullptr, 10));
            const uint32_t g24      = static_cast<uint32_t>(std::strtoul(cols[4].c_str(), nullptr, 10));
            const uint32_t max_keys = static_cast<uint32_t>(std::strtoul(cols[5].c_str(), nullptr, 10));
            const uint32_t max_diff = static_cast<uint32_t>(std::strtoul(cols[6].c_str(), nullptr, 10));
            const uint32_t mtu      = static_cast<uint32_t>(std::strtoul(cols[7].c_str(), nullptr, 10));
            const auto sid          = parse_hex_blob(cols[8]);
            CHECK(sid.size() == 16u);

            ocelot_sync_config_t cfg{};
            cfg.key_bytes    = static_cast<uint8_t>(kb);
            cfg.orientation  = static_cast<uint8_t>((mode == 2u) ? OCELOT_ORIENT_MOD4 : OCELOT_ORIENT_MEMBER_INDEX);
            cfg.storage      = static_cast<uint8_t>(
                (mode == 2u) ? OCELOT_STORAGE_NONE : ((mode == 1u) ? OCELOT_STORAGE_SORTED_VIEW : OCELOT_STORAGE_OWNED_INDEX));
            cfg.head_moments = g24 ? 24u : 12u;
            cfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
            cfg.max_keys     = (mode == 0u) ? max_keys : 0u;
            cfg.max_diff     = max_diff;
            cfg.mtu_bytes    = static_cast<uint16_t>(mtu);
            std::memcpy(cfg.session_id, sid.data(), 16u);

            ocelot_sync_plan_t dp{};
            CHECK(ocelot_sync_plan(&cfg, 1u, &dp) == OCELOT_OK);
            AlignedBuf da(dp.decoder_workspace_bytes);
            ocelot_sync_decoder_t* dec = nullptr;
            CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dp.decoder_workspace_bytes, nullptr, &dec) == OCELOT_OK);
            if (mode == 1u) {
                CHECK(ocelot_sync_decoder_set_sorted_local(dec, nullptr, 0u) == OCELOT_OK);
            }
            const auto raw_frames = split_char(cols[10], ',');
            CHECK(!raw_frames.empty());
            if (cols[9] == "ingest") {
                const auto raw = parse_hex_blob(raw_frames[0]);
                CHECK(ocelot_sync_decoder_ingest_frame(dec, raw.data(), raw.size()) != OCELOT_OK);
            } else {
                ocelot_status_t final_st = OCELOT_NEED_MORE;
                for (size_t fi = 0u; fi < raw_frames.size(); ++fi) {
                    const auto raw = parse_hex_blob(raw_frames[fi]);
                    CHECK(ocelot_sync_decoder_ingest_frame(dec, raw.data(), raw.size()) == OCELOT_OK);
                    final_st = poll_sync_once(dec);
                    if (final_st != OCELOT_NEED_MORE) break;
                }
                CHECK(final_st != OCELOT_OK);
                if (cols[1] == "neg_dec_capacity_exceeded") CHECK(final_st == OCELOT_CAPACITY);
                if (cols[1] == "neg_dec_tampered_vtc128")   CHECK(final_st == OCELOT_CORRUPT);
            }
            ++neg_dec_cnt;
        }
    }
    CHECK(pos_cnt == 18u && neg_hdr_cnt == 6u && neg_dec_cnt == 4u);
}
#endif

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

                ocelot_sync_config_t enc_cfg{};
                enc_cfg.key_bytes    = static_cast<uint8_t>(kb);
                enc_cfg.orientation  = static_cast<uint8_t>(stateless ? OCELOT_ORIENT_MOD4 : OCELOT_ORIENT_MEMBER_INDEX);
                enc_cfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
                enc_cfg.head_moments = g24 ? 24u : 12u;
                enc_cfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
                enc_cfg.max_diff     = 64u;
                enc_cfg.mtu_bytes    = 256u;
                enc_cfg.session_id[0] = 0x11u;

                ocelot_sync_config_t dec_cfg = enc_cfg;
                dec_cfg.storage  = static_cast<uint8_t>(stateless ? OCELOT_STORAGE_NONE : OCELOT_STORAGE_OWNED_INDEX);
                dec_cfg.max_keys = stateless ? 0u : 128u;

                ocelot_sync_plan_t ep{}, dp{};
                CHECK(ocelot_sync_plan(&enc_cfg, 1u, &ep) == OCELOT_OK);
                CHECK(ocelot_sync_plan(&dec_cfg, 1u, &dp) == OCELOT_OK);
                AlignedBuf ea(ep.encoder_workspace_bytes), da(dp.decoder_workspace_bytes);
                ocelot_sync_encoder_t* enc = nullptr;
                ocelot_sync_decoder_t* dec = nullptr;
                CHECK(ocelot_sync_encoder_init(&enc_cfg, ea.ptr, ep.encoder_workspace_bytes, nullptr, &enc) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_init(&dec_cfg, da.ptr, dp.decoder_workspace_bytes, nullptr, &dec) == OCELOT_OK);
                CHECK(ocelot_sync_encoder_ingest_batch(enc, shared_keys.data(), 64u) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_ingest_local_batch(dec, shared_keys.data(), 64u) == OCELOT_OK);

                uint8_t frame0[256]{};
                size_t flen = 0u;
                CHECK(ocelot_sync_encoder_emit_frame(enc, frame0, sizeof(frame0), &flen) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_ingest_frame(dec, frame0, flen) == OCELOT_OK);
                ocelot_progress_t prog{};
                CHECK(ocelot_sync_decoder_poll(dec, &prog) == OCELOT_OK);
                CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 0u && prog.local_count == 0u);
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

        const uint32_t mtus[6] = {96u, 113u, 257u, 1200u, 1408u, 8192u};
        std::vector<uint8_t> ref_bits;
        uint8_t ref_vtc[16]{};

        for (uint32_t mi = 0u; mi < 6u; ++mi) {
            ocelot_sync_config_t cfg{};
            cfg.key_bytes    = static_cast<uint8_t>(kb);
            cfg.orientation  = static_cast<uint8_t>(OCELOT_ORIENT_MOD4);
            cfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
            cfg.head_moments = 12u;
            cfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
            cfg.max_diff     = 64u;
            cfg.mtu_bytes    = static_cast<uint16_t>(mtus[mi]);
            for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0xB0u + i);

            ocelot_sync_plan_t pl{};
            CHECK(ocelot_sync_plan(&cfg, 1u, &pl) == OCELOT_OK);
            AlignedBuf ea(pl.encoder_workspace_bytes), da(pl.decoder_workspace_bytes);
            ocelot_sync_encoder_t* enc = nullptr;
            ocelot_sync_decoder_t* dec = nullptr;
            CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, pl.encoder_workspace_bytes, nullptr, &enc) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, pl.decoder_workspace_bytes, nullptr, &dec) == OCELOT_OK);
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
                CHECK(wh.frame_seq == seq && wh.key_bytes == kb);
                const size_t hdr_len = (seq == 0u) ? 32u : 16u;
                if (seq == 0u) std::memcpy(cur_vtc, fbuf.data() + 16u, 16u);
                for (uint32_t b = 0u; b < wh.bit_len; ++b) {
                    cur_bits.push_back(static_cast<uint8_t>((fbuf[hdr_len + (b >> 3u)] >> (b & 7u)) & 1u));
                }
                if (!solved) {
                    CHECK(ocelot_sync_decoder_ingest_frame(dec, fbuf.data(), flen) == OCELOT_OK);
                    const ocelot_status_t dst = poll_sync_once(dec);
                    CHECK(dst == OCELOT_OK || dst == OCELOT_NEED_MORE);
                    if (dst == OCELOT_OK) solved = true;
                }
            }
            CHECK(solved);
            ocelot_diff_view_t dv{};
            CHECK(ocelot_sync_decoder_diff_view(dec, &dv) == OCELOT_OK);
            CHECK(dv.remote_only.count == d_r && dv.local_only.count == d_l);
            if (mi == 0u) {
                ref_bits = cur_bits;
                std::memcpy(ref_vtc, cur_vtc, 16u);
            } else {
                CHECK(cur_bits == ref_bits);
                CHECK(std::memcmp(cur_vtc, ref_vtc, 16u) == 0);
            }
        }
    }

    /* 3. Wire header rejection tests (bad magic, version, key_bytes, reserved tier >= 60, truncated, nonzero pad bits) */
    {
        uint8_t raw[40]{};
        ocelot::sync_core_store_le32(raw + 0u, OCELOT_SYNC_WIRE_MAGIC);
        raw[4] = 1u;
        raw[5] = 0u;
        raw[6] = 8u;
        raw[7] = OCELOT_SYNC_WIRE_STATELESS;
        ocelot::sync_core_store_le32(raw + 8u, 0x12345678u);
        ocelot::sync_core_store_le16(raw + 12u, 0u);
        ocelot::sync_core_store_le16(raw + 14u, 5u);
        raw[16] = 1u;
        raw[24] = 1u;
        raw[32] = 0x1Fu;

        ocelot_sync_wire_header_t wh{};
        CHECK(ocelot_sync_wire_header_decode(raw, 33u, &wh) == OCELOT_OK);
        CHECK(ocelot_sync_wire_header_decode(raw, 15u, &wh) != OCELOT_OK);
        CHECK(ocelot_sync_wire_header_decode(raw, 32u, &wh) != OCELOT_OK);

        uint8_t bad[40];
        std::memcpy(bad, raw, sizeof(raw));
        bad[0] ^= 0xFFu;
        CHECK(ocelot_sync_wire_header_decode(bad, 33u, &wh) == OCELOT_CORRUPT);

        std::memcpy(bad, raw, sizeof(raw));
        bad[4] = 2u;
        CHECK(ocelot_sync_wire_header_decode(bad, 33u, &wh) != OCELOT_OK);

        std::memcpy(bad, raw, sizeof(raw));
        bad[6] = 12u;
        CHECK(ocelot_sync_wire_header_decode(bad, 33u, &wh) != OCELOT_OK);

        std::memcpy(bad, raw, sizeof(raw));
        bad[7] = 0xF8u; /* reserved canonical tier 62 >= 60 */
        CHECK(ocelot_sync_wire_header_decode(bad, 33u, &wh) == OCELOT_CORRUPT);

        std::memcpy(bad, raw, sizeof(raw));
        bad[32] = 0x9Fu;
        CHECK(ocelot_sync_wire_header_decode(bad, 33u, &wh) != OCELOT_OK);
    }

    /* 4a. Blind scheduling terminal retry when terminal frame fills MTU to the exact byte */
    {
        ocelot_sync_config_t cfg_probe{};
        cfg_probe.key_bytes    = 32u;
        cfg_probe.orientation  = static_cast<uint8_t>(OCELOT_ORIENT_MOD4);
        cfg_probe.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
        cfg_probe.head_moments = 12u;
        cfg_probe.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        cfg_probe.max_diff     = 64u;
        cfg_probe.mtu_bytes    = 1408u;
        for (uint32_t si = 0u; si < 16u; ++si) cfg_probe.session_id[si] = static_cast<uint8_t>(0x60u + si);

        ocelot_sync_plan_t pl0{};
        CHECK(ocelot_sync_plan(&cfg_probe, 1u, &pl0) == OCELOT_OK);
        AlignedBuf ea0(pl0.encoder_workspace_bytes);
        ocelot_sync_encoder_t* ep0 = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg_probe, ea0.ptr, pl0.encoder_workspace_bytes, nullptr, &ep0) == OCELOT_OK);
        uint64_t total_pay_bytes = 0ULL;
        std::vector<uint8_t> ftmp(1408u);
        for (;;) {
            size_t fl = 0u;
            const ocelot_status_t fe = ocelot_sync_encoder_emit_frame(ep0, ftmp.data(), ftmp.size(), &fl);
            if (fe == OCELOT_EXHAUSTED) break;
            CHECK(fe == OCELOT_OK);
            total_pay_bytes += (total_pay_bytes == 0ULL) ? (fl - 32u) : (fl - 16u);
        }
        uint32_t mtu_exact = 0u;
        for (uint32_t m = 128u; m <= 4096u; ++m) {
            const uint64_t p0 = m - 32u;
            const uint64_t pc = m - 16u;
            if (total_pay_bytes > p0 && ((total_pay_bytes - p0) % pc) == 0ULL) {
                mtu_exact = m;
                break;
            }
        }
        CHECK(mtu_exact >= 128u);

        ocelot_sync_config_t cfg_ex = cfg_probe;
        cfg_ex.mtu_bytes = static_cast<uint16_t>(mtu_exact);
        ocelot_sync_plan_t pl_ex{};
        CHECK(ocelot_sync_plan(&cfg_ex, 1u, &pl_ex) == OCELOT_OK);
        AlignedBuf ea(pl_ex.encoder_workspace_bytes), da(pl_ex.decoder_workspace_bytes);
        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg_ex, ea.ptr, pl_ex.encoder_workspace_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg_ex, da.ptr, pl_ex.decoder_workspace_bytes, nullptr, &dec) == OCELOT_OK);

        std::vector<uint8_t> rem64(64u * 32u, 0u);
        for (uint32_t k = 0u; k < 64u; ++k) {
            const uint64_t v0 = 0xD1000000ULL + k;
            std::memcpy(rem64.data() + static_cast<size_t>(k) * 32u, &v0, 8u);
        }
        CHECK(ocelot_sync_encoder_ingest_batch(enc, rem64.data(), 64u) == OCELOT_OK);

        std::vector<uint8_t> fbuf(mtu_exact);
        uint64_t cur_pay = 0ULL;
        uint64_t next_try_pay = total_pay_bytes + 1024ULL;
        size_t last_flen = 0u;
        bool unattempted = false;
        ocelot_status_t st = OCELOT_NEED_MORE;
        while (st == OCELOT_NEED_MORE) {
            size_t fl = 0u;
            const ocelot_status_t fe = ocelot_sync_encoder_emit_frame(enc, fbuf.data(), fbuf.size(), &fl);
            if (fe == OCELOT_EXHAUSTED && unattempted) {
                st = poll_sync_once(dec);
                unattempted = false;
                break;
            }
            CHECK(fe == OCELOT_OK);
            last_flen = fl;
            cur_pay += (cur_pay == 0ULL) ? (fl - 32u) : (fl - 16u);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, fbuf.data(), fl) == OCELOT_OK);
            unattempted = true;
            if (cur_pay >= next_try_pay) {
                st = poll_sync_once(dec);
                unattempted = false;
            }
        }
        CHECK(last_flen == mtu_exact && st == OCELOT_OK);
        ocelot_diff_view_t dv{};
        CHECK(ocelot_sync_decoder_diff_view(dec, &dv) == OCELOT_OK && dv.remote_only.count == 64u && dv.local_only.count == 0u);
    }

#if !defined(__EMSCRIPTEN__)
    /* 4b. Both 1T and 8T 32B stateless d=100,000 G12 MTU=1408 blind_geom16 terminal retry fixtures */
    {
        auto seq_pool_cb = [](void* /*ctx*/, uint32_t nt, void (*fn)(void*, uint32_t, uint32_t), void* tctx) {
            for (uint32_t tid = 0u; tid < nt; ++tid) fn(tctx, tid, nt);
        };
        const uint32_t d_tot = 100000u;
        const uint32_t d_rem = 50000u;
        const uint32_t d_loc = 50000u;
        std::vector<uint8_t> rem_keys(static_cast<size_t>(d_rem) * 32u, 0u);
        std::vector<uint8_t> loc_keys(static_cast<size_t>(d_loc) * 32u, 0u);
        auto fill32 = [](uint8_t* dst, uint64_t dom, uint32_t idx) {
            uint64_t z = ((dom << 60u) | static_cast<uint64_t>(idx + 1u) | (0x03BCC909ULL << 32u)) + 0x9E3779B97F4A7C15ULL;
            auto sm = [](uint64_t x) {
                x = (x ^ (x >> 30u)) * 0xBF58476D1CE4E5B9ULL;
                x = (x ^ (x >> 27u)) * 0x94D049BB133111EBULL;
                return x ^ (x >> 31u);
            };
            for (uint32_t w = 0u; w < 4u; ++w) {
                const uint64_t vw = sm(z + static_cast<uint64_t>(w) * 0x9E3779B97F4A7C15ULL);
                std::memcpy(dst + w * 8u, &vw, 8u);
            }
        };
        for (uint32_t i = 0u; i < d_rem; ++i) fill32(rem_keys.data() + static_cast<size_t>(i) * 32u, 1ULL, i);
        for (uint32_t i = 0u; i < d_loc; ++i) fill32(loc_keys.data() + static_cast<size_t>(i) * 32u, 2ULL, i);

        ocelot_sync_config_t cfg100k{};
        cfg100k.key_bytes    = 32u;
        cfg100k.orientation  = static_cast<uint8_t>(OCELOT_ORIENT_MOD4);
        cfg100k.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
        cfg100k.head_moments = 12u;
        cfg100k.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        cfg100k.max_diff     = d_tot;
        cfg100k.mtu_bytes    = 1408u;
        for (uint32_t si = 0u; si < 16u; ++si) cfg100k.session_id[si] = static_cast<uint8_t>(0x20u + si);

        ocelot_sync_plan_t pl8{};
        CHECK(ocelot_sync_plan(&cfg100k, 8u, &pl8) == OCELOT_OK);
        AlignedBuf ea(pl8.encoder_workspace_bytes), da1(pl8.decoder_workspace_bytes), da8(pl8.decoder_workspace_bytes);
        AlignedBuf emta(pl8.encoder_scratch_bytes), dmta(pl8.decoder_scratch_bytes);
        const ocelot_exec_t enc_ex8 = {8u, seq_pool_cb, nullptr, emta.ptr, pl8.encoder_scratch_bytes};
        const ocelot_exec_t dec_ex8 = {8u, seq_pool_cb, nullptr, dmta.ptr, pl8.decoder_scratch_bytes};

        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec1 = nullptr;
        ocelot_sync_decoder_t* dec8 = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg100k, ea.ptr, pl8.encoder_workspace_bytes, &enc_ex8, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg100k, da1.ptr, pl8.decoder_workspace_bytes, nullptr, &dec1) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg100k, da8.ptr, pl8.decoder_workspace_bytes, &dec_ex8, &dec8) == OCELOT_OK);

        CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_keys.data(), d_rem) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec1, loc_keys.data(), d_loc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec8, loc_keys.data(), d_loc) == OCELOT_OK);

        std::vector<std::vector<uint8_t>> frames;
        std::vector<uint8_t> fbuf(1408u);
        for (;;) {
            size_t fl = 0u;
            const ocelot_status_t fe = ocelot_sync_encoder_emit_frame(enc, fbuf.data(), fbuf.size(), &fl);
            if (fe == OCELOT_EXHAUSTED) break;
            CHECK(fe == OCELOT_OK);
            frames.emplace_back(fbuf.data(), fbuf.data() + fl);
        }
        CHECK(frames.size() == 2491u);
        CHECK(frames.back().size() == 873u);

        for (uint32_t thr : {1u, 8u}) {
            ocelot_sync_decoder_t* dec = (thr == 1u) ? dec1 : dec8;
            uint64_t cur_pay = 0ULL;
            uint64_t next_try_pay = 0ULL;
            bool unattempted = false;
            bool solved_on_terminal_eof = false;
            ocelot_status_t st = OCELOT_NEED_MORE;
            for (size_t fi = 0u; fi < frames.size() && st == OCELOT_NEED_MORE; ++fi) {
                const size_t fl = frames[fi].size();
                const size_t hf = (fi == 0u) ? 32u : 16u;
                cur_pay += (fl - hf);
                CHECK(ocelot_sync_decoder_ingest_frame(dec, frames[fi].data(), fl) == OCELOT_OK);
                unattempted = true;
                if (cur_pay >= next_try_pay) {
                    st = poll_sync_once(dec);
                    unattempted = false;
                    if (st == OCELOT_NEED_MORE) {
                        const uint64_t step = std::max<uint64_t>(1408u - 16u, cur_pay / 16ULL);
                        next_try_pay = cur_pay + step;
                    }
                }
            }
            if (st == OCELOT_NEED_MORE && unattempted) {
                st = poll_sync_once(dec);
                solved_on_terminal_eof = (st == OCELOT_OK);
            }
            CHECK(st == OCELOT_OK && solved_on_terminal_eof);
            ocelot_diff_view_t dv{};
            CHECK(ocelot_sync_decoder_diff_view(dec, &dv) == OCELOT_OK &&
                  dv.remote_only.count == d_rem && dv.local_only.count == d_loc);
        }
    }
#endif /* !__EMSCRIPTEN__ (heavy d=100k test only) */

    /* 5. Universal max_diff-Free Unicast & 1-to-3 Heterogeneous Multicast + Security/Storage Validation */
    {
        uint8_t exporter[32];
        for (uint32_t i = 0u; i < 32u; ++i) exporter[i] = static_cast<uint8_t>(0xA5u ^ (i * 13u));

        /* (a) Security & set_sorted_local validation gates */
        {
            ocelot_sync_config_t scfg{};
            scfg.key_bytes    = 8u;
            scfg.orientation  = static_cast<uint8_t>(OCELOT_ORIENT_MEMBER_INDEX);
            scfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_SORTED_VIEW);
            scfg.head_moments = 12u;
            scfg.max_diff     = 64u;
            ocelot_sync_plan_t spl{};
            /* Zero session_id -> OCELOT_INVALID_INPUT */
            scfg.exporter_32 = exporter;
            CHECK(ocelot_sync_plan(&scfg, 1u, &spl) == OCELOT_INVALID_INPUT);
            scfg.session_id[0] = 0x42u;
            /* NULL exporter without PUBLIC_SESSION -> OCELOT_INVALID_INPUT */
            scfg.exporter_32 = nullptr;
            CHECK(ocelot_sync_plan(&scfg, 1u, &spl) == OCELOT_INVALID_INPUT);
            scfg.exporter_32 = exporter;
            CHECK(ocelot_sync_plan(&scfg, 1u, &spl) == OCELOT_OK);

            AlignedBuf sda(spl.decoder_workspace_bytes);
            ocelot_sync_decoder_t* sdec = nullptr;
            CHECK(ocelot_sync_decoder_init(&scfg, sda.ptr, spl.decoder_workspace_bytes, nullptr, &sdec) == OCELOT_OK);
            /* poll before set_sorted_local -> OCELOT_BAD_STATE */
            ocelot_progress_t sprog{};
            CHECK(ocelot_sync_decoder_poll(sdec, &sprog) == OCELOT_BAD_STATE);
            /* Unsorted & duplicate slices rejected by set_sorted_local */
            const uint8_t unsorted[16] = {0,0,0,0,0,0,0,9, 0,0,0,0,0,0,0,2};
            const uint8_t dup_keys[16] = {0,0,0,0,0,0,0,5, 0,0,0,0,0,0,0,5};
            CHECK(ocelot_sync_decoder_set_sorted_local(sdec, unsorted, 2u) == OCELOT_INVALID_INPUT);
            CHECK(ocelot_sync_decoder_set_sorted_local(sdec, dup_keys, 2u) == OCELOT_DUPLICATE_KEY);
        }

        /* (b) Unicast heterogeneous max_diff: 500 <-> 1,000 (d=320) AND 1,024 IoT sender -> 100,000 server receiver (d=800) */
        const uint32_t pairs[2][3] = {{500u, 1000u, 320u}, {1024u, 100000u, 800u}};
        for (int pi = 0; pi < 2; ++pi) {
            const uint32_t enc_md = pairs[pi][0];
            const uint32_t dec_md = pairs[pi][1];
            const uint32_t d_case = pairs[pi][2];
            const uint32_t d_r = d_case / 2u, d_l = d_case - d_r;

            std::vector<uint64_t> rem_k(200u + d_r), loc_k(200u + d_l);
            for (uint32_t i = 0u; i < 200u; ++i) {
                const uint64_t v = ocelot::sync_core_splitmix64(0x110000ULL + i);
                rem_k[i] = v; loc_k[i] = v;
            }
            for (uint32_t i = 0u; i < d_r; ++i) rem_k[200u + i] = ocelot::sync_core_splitmix64(0x220000ULL + i);
            for (uint32_t i = 0u; i < d_l; ++i) loc_k[200u + i] = ocelot::sync_core_splitmix64(0x330000ULL + i);
            std::sort(loc_k.begin(), loc_k.end(), [](uint64_t a, uint64_t b) { return std::memcmp(&a, &b, 8u) < 0; });

            ocelot_sync_config_t ecfg{};
            ecfg.key_bytes     = 8u;
            ecfg.orientation   = static_cast<uint8_t>(OCELOT_ORIENT_MEMBER_INDEX);
            ecfg.storage       = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
            ecfg.head_moments  = 12u;
            ecfg.mtu_bytes     = 1408u;
            ecfg.max_diff      = enc_md;
            ecfg.exporter_32   = exporter;
            ecfg.session_id[0] = static_cast<uint8_t>(0x81u + pi);

            ocelot_sync_config_t dcfg = ecfg;
            dcfg.storage  = static_cast<uint8_t>(OCELOT_STORAGE_SORTED_VIEW);
            dcfg.max_diff = dec_md;

            ocelot_sync_plan_t ep{}, dp{};
            CHECK(ocelot_sync_plan(&ecfg, 1u, &ep) == OCELOT_OK);
            CHECK(ocelot_sync_plan(&dcfg, 1u, &dp) == OCELOT_OK);
            AlignedBuf ea(ep.encoder_workspace_bytes), da(dp.decoder_workspace_bytes);
            ocelot_sync_encoder_t* enc = nullptr;
            ocelot_sync_decoder_t* dec = nullptr;
            CHECK(ocelot_sync_encoder_init(&ecfg, ea.ptr, ep.encoder_workspace_bytes, nullptr, &enc) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_init(&dcfg, da.ptr, dp.decoder_workspace_bytes, nullptr, &dec) == OCELOT_OK);
            CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), rem_k.size()) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_set_sorted_local(dec, loc_k.data(), loc_k.size()) == OCELOT_OK);

            uint8_t fr[1408];
            ocelot_progress_t prog{};
            while (prog.kind != OCELOT_PROGRESS_VERIFIED) {
                size_t fl = 0u;
                CHECK(ocelot_sync_encoder_emit_frame(enc, fr, sizeof(fr), &fl) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_ingest_frame(dec, fr, fl) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_poll(dec, &prog) == OCELOT_OK);
            }
            CHECK(prog.remote_count == d_r && prog.local_count == d_l);
        }

        /* (c) 1-to-3 Heterogeneous Multicast: 100,000 server sender -> {1,024, 10,000, 100,000} receivers simultaneously
         *     at d = 800 (all 3 verify VERIFIED on identical frames) and d = 5,000 (10k & 100k VERIFIED, 1,024 OCELOT_CAPACITY)! */
        for (uint32_t d_mc : {800u, 5000u}) {
            const uint32_t d_r = d_mc / 2u, d_l = d_mc - d_r;
            std::vector<uint64_t> rem_k(500u + d_r), loc_k(500u + d_l);
            for (uint32_t i = 0u; i < 500u; ++i) {
                const uint64_t v = ocelot::sync_core_splitmix64(0x440000ULL + i);
                rem_k[i] = v; loc_k[i] = v;
            }
            for (uint32_t i = 0u; i < d_r; ++i) rem_k[500u + i] = ocelot::sync_core_splitmix64(0x550000ULL + i);
            for (uint32_t i = 0u; i < d_l; ++i) loc_k[500u + i] = ocelot::sync_core_splitmix64(0x660000ULL + i);
            std::sort(loc_k.begin(), loc_k.end(), [](uint64_t a, uint64_t b) { return std::memcmp(&a, &b, 8u) < 0; });

            ocelot_sync_config_t ecfg{};
            ecfg.key_bytes     = 8u;
            ecfg.orientation   = static_cast<uint8_t>(OCELOT_ORIENT_MEMBER_INDEX);
            ecfg.storage       = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
            ecfg.head_moments  = 12u;
            ecfg.mtu_bytes     = 1408u;
            ecfg.max_diff      = 100000u;
            ecfg.exporter_32   = exporter;
            ecfg.session_id[0] = (d_mc == 800u) ? 0x91u : 0x92u;

            const uint32_t rx_mds[3] = {1024u, 10000u, 100000u};
            ocelot_sync_config_t dcfg[3];
            ocelot_sync_plan_t ep{}, dp[3]{};
            CHECK(ocelot_sync_plan(&ecfg, 1u, &ep) == OCELOT_OK);
            for (int r = 0; r < 3; ++r) {
                dcfg[r]          = ecfg;
                dcfg[r].storage  = static_cast<uint8_t>(OCELOT_STORAGE_SORTED_VIEW);
                dcfg[r].max_diff = rx_mds[r];
                CHECK(ocelot_sync_plan(&dcfg[r], 1u, &dp[r]) == OCELOT_OK);
            }
            AlignedBuf ea(ep.encoder_workspace_bytes);
            AlignedBuf da0(dp[0].decoder_workspace_bytes), da1(dp[1].decoder_workspace_bytes), da2(dp[2].decoder_workspace_bytes);
            ocelot_sync_encoder_t* enc = nullptr;
            ocelot_sync_decoder_t* dec[3] = {nullptr, nullptr, nullptr};
            CHECK(ocelot_sync_encoder_init(&ecfg, ea.ptr, ep.encoder_workspace_bytes, nullptr, &enc) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_init(&dcfg[0], da0.ptr, dp[0].decoder_workspace_bytes, nullptr, &dec[0]) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_init(&dcfg[1], da1.ptr, dp[1].decoder_workspace_bytes, nullptr, &dec[1]) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_init(&dcfg[2], da2.ptr, dp[2].decoder_workspace_bytes, nullptr, &dec[2]) == OCELOT_OK);

            CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), rem_k.size()) == OCELOT_OK);
            for (int r = 0; r < 3; ++r) {
                CHECK(ocelot_sync_decoder_set_sorted_local(dec[r], loc_k.data(), loc_k.size()) == OCELOT_OK);
            }

            ocelot_status_t st[3] = {OCELOT_NEED_MORE, OCELOT_NEED_MORE, OCELOT_NEED_MORE};
            uint8_t fr[1408];
            while (st[0] == OCELOT_NEED_MORE || st[1] == OCELOT_NEED_MORE || st[2] == OCELOT_NEED_MORE) {
                size_t fl = 0u;
                const ocelot_status_t fe = ocelot_sync_encoder_emit_frame(enc, fr, sizeof(fr), &fl);
                CHECK(fe == OCELOT_OK);
                for (int r = 0; r < 3; ++r) {
                    if (st[r] == OCELOT_NEED_MORE) {
                        CHECK(ocelot_sync_decoder_ingest_frame(dec[r], fr, fl) == OCELOT_OK);
                        st[r] = poll_sync_once(dec[r]);
                    }
                }
            }
            if (d_mc == 800u) {
                CHECK(st[0] == OCELOT_OK && st[1] == OCELOT_OK && st[2] == OCELOT_OK);
                ocelot_diff_view_t v0{}, v1{}, v2{};
                CHECK(ocelot_sync_decoder_diff_view(dec[0], &v0) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_diff_view(dec[1], &v1) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_diff_view(dec[2], &v2) == OCELOT_OK);
                CHECK(v0.remote_only.count == d_r && v1.remote_only.count == d_r && v2.remote_only.count == d_r);
                CHECK(v0.local_only.count == d_l && v1.local_only.count == d_l && v2.local_only.count == d_l);
                CHECK(std::memcmp(v0.remote_only.data, v2.remote_only.data, d_r * 8u) == 0);
                CHECK(std::memcmp(v1.local_only.data, v2.local_only.data, d_l * 8u) == 0);
            } else {
                CHECK(st[0] == OCELOT_CAPACITY && st[1] == OCELOT_OK && st[2] == OCELOT_OK);
                ocelot_diff_view_t v1{}, v2{};
                CHECK(ocelot_sync_decoder_diff_view(dec[1], &v1) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_diff_view(dec[2], &v2) == OCELOT_OK);
                CHECK(v1.remote_only.count == d_r && v2.remote_only.count == d_r);
                CHECK(std::memcmp(v1.remote_only.data, v2.remote_only.data, d_r * 8u) == 0);
            }
        }
    }

#if !defined(__EMSCRIPTEN__)
    verify_shared_4lang_kats();
    std::puts("PASS: test_sync_wire (OCSY 16B header, d=0, MTU invariance, heterogeneous unicast & 1-to-3 multicast, 4-lang KATs)");
#else
    std::puts("PASS: test_sync_wire (OCSY 16B header, d=0, MTU invariance, heterogeneous unicast & 1-to-3 multicast)");
#endif
    return 0;
}
