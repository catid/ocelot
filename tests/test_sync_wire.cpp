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
        raw = std::malloc(n + 64u);
        CHECK(raw != nullptr);
        ptr = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(raw) + 63u) & ~uintptr_t(63u));
    }
    ~AlignedBuf() { std::free(raw); }
};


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
            const uint32_t kb = static_cast<uint32_t>(std::strtoul(cols[2].c_str(), nullptr, 10));
            const uint32_t mode = static_cast<uint32_t>(std::strtoul(cols[3].c_str(), nullptr, 10));
            const uint32_t g24 = static_cast<uint32_t>(std::strtoul(cols[4].c_str(), nullptr, 10));
            const uint32_t max_keys = static_cast<uint32_t>(std::strtoul(cols[5].c_str(), nullptr, 10));
            const uint32_t max_diff = static_cast<uint32_t>(std::strtoul(cols[6].c_str(), nullptr, 10));
            const uint32_t mtu = static_cast<uint32_t>(std::strtoul(cols[7].c_str(), nullptr, 10));
            const auto sid = parse_hex_blob(cols[8]);
            const auto exp = parse_hex_blob(cols[9]);
            const auto rem_k = parse_hex_blob(cols[10]);
            const auto loc_k = parse_hex_blob(cols[11]);
            const auto frame_hexes = split_char(cols[12], ',');
            const auto exp_rem = parse_hex_blob(cols[13]);
            const auto exp_loc = parse_hex_blob(cols[14]);
            CHECK(sid.size() == 16u);

            ocelot_sync_config_t cfg{};
            CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.key_bytes = kb;
            cfg.max_keys = max_keys;
            cfg.max_diff = max_diff;
            cfg.mtu_bytes = mtu;
            cfg.flags = (g24 ? OCELOT_SYNC_FLAG_G24 : 0u) | ((mode == 1u) ? OCELOT_SYNC_FLAG_BORROW_SORTED : 0u);
            std::memcpy(cfg.session_id, sid.data(), 16u);
            if (!exp.empty()) {
                CHECK(exp.size() == 32u);
                cfg.exporter_bytes = 32u;
                std::memcpy(cfg.channel_exporter, exp.data(), 32u);
            }

            size_t ews = 0u, dws = 0u, fb = 0u;
            CHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
            CHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK);
            AlignedBuf ea(ews), da(dws);
            ocelot_sync_encoder_t* enc = nullptr;
            ocelot_sync_decoder_t* dec = nullptr;
            CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ews, &enc) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, &dec) == OCELOT_OK);
            CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.empty() ? nullptr : rem_k.data(), rem_k.size() / kb) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.empty() ? nullptr : loc_k.data(), loc_k.size() / kb) == OCELOT_OK);

            std::vector<uint8_t> fbuf(fb);
            ocelot_status_t dst = OCELOT_NEED_MORE;
            for (size_t fi = 0u; fi < frame_hexes.size(); ++fi) {
                const auto exp_f = parse_hex_blob(frame_hexes[fi]);
                size_t flen = 0u;
                CHECK(ocelot_sync_encoder_emit_frame(enc, fbuf.data(), fbuf.size(), &flen) == OCELOT_OK);
                CHECK(flen == exp_f.size() && std::memcmp(fbuf.data(), exp_f.data(), flen) == 0);
                CHECK(ocelot_sync_decoder_ingest_frame(dec, exp_f.data(), exp_f.size()) == OCELOT_OK);
                const void* slk = (mode == 1u) ? (loc_k.empty() ? reinterpret_cast<const void*>(1u) : loc_k.data()) : nullptr;
                dst = ocelot_sync_decoder_decode(dec, slk, (mode == 1u) ? (loc_k.size() / kb) : 0u);
                if (fi + 1u < frame_hexes.size()) CHECK(dst == OCELOT_NEED_MORE);
            }
            CHECK(dst == OCELOT_OK);
            size_t rn = 0u, ln = 0u;
            CHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK);
            CHECK(rn * kb == exp_rem.size() && ln * kb == exp_loc.size());
            std::vector<uint8_t> got_r(exp_rem.size()), got_l(exp_loc.size());
            CHECK(ocelot_sync_decoder_extract_diff(dec, rn ? got_r.data() : nullptr, rn, ln ? got_l.data() : nullptr, ln) == OCELOT_OK);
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
            ocelot_sync_config_t cfg{};
            CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.key_bytes = static_cast<uint32_t>(std::strtoul(cols[2].c_str(), nullptr, 10));
            const uint32_t mode = static_cast<uint32_t>(std::strtoul(cols[3].c_str(), nullptr, 10));
            const uint32_t g24 = static_cast<uint32_t>(std::strtoul(cols[4].c_str(), nullptr, 10));
            cfg.max_keys = static_cast<uint32_t>(std::strtoul(cols[5].c_str(), nullptr, 10));
            cfg.max_diff = static_cast<uint32_t>(std::strtoul(cols[6].c_str(), nullptr, 10));
            cfg.mtu_bytes = static_cast<uint32_t>(std::strtoul(cols[7].c_str(), nullptr, 10));
            cfg.flags = (g24 ? OCELOT_SYNC_FLAG_G24 : 0u) | ((mode == 1u) ? OCELOT_SYNC_FLAG_BORROW_SORTED : 0u);
            const auto sid = parse_hex_blob(cols[8]);
            std::memcpy(cfg.session_id, sid.data(), 16u);
            const auto raw_frames = split_char(cols[10], ',');
            CHECK(!raw_frames.empty());
            size_t dws = 0u;
            CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
            AlignedBuf da(dws);
            ocelot_sync_decoder_t* dec = nullptr;
            CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, &dec) == OCELOT_OK);
            if (cols[9] == "ingest") {
                const auto raw = parse_hex_blob(raw_frames[0]);
                CHECK(ocelot_sync_decoder_ingest_frame(dec, raw.data(), raw.size()) != OCELOT_OK);
            } else {
                ocelot_status_t final_st = OCELOT_NEED_MORE;
                for (size_t fi = 0u; fi < raw_frames.size(); ++fi) {
                    const auto raw = parse_hex_blob(raw_frames[fi]);
                    CHECK(ocelot_sync_decoder_ingest_frame(dec, raw.data(), raw.size()) == OCELOT_OK);
                    final_st = ocelot_sync_decoder_decode(dec, nullptr, 0u);
                    if (final_st != OCELOT_NEED_MORE) break;
                }
                CHECK(final_st != OCELOT_OK);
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

    /* 4a. R2-SD-P1-01: Blind scheduling terminal retry when terminal frame fills MTU to the exact byte */
    {
        ocelot_sync_config_t cfg_probe{};
        CHECK(ocelot_sync_config_init(&cfg_probe, sizeof(cfg_probe)) == OCELOT_OK);
        cfg_probe.key_bytes = 32u;
        cfg_probe.max_keys  = 0u;
        cfg_probe.max_diff  = 64u;
        cfg_probe.mtu_bytes = 1408u;
        for (uint32_t si = 0u; si < 16u; ++si) cfg_probe.session_id[si] = static_cast<uint8_t>(0x60u + si);

        size_t ews0 = 0u;
        CHECK(ocelot_sync_encoder_workspace_bytes(&cfg_probe, &ews0) == OCELOT_OK);
        AlignedBuf ea0(ews0);
        ocelot_sync_encoder_t* ep0 = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg_probe, ea0.ptr, ews0, &ep0) == OCELOT_OK);
        uint64_t total_pay_bytes = 0ULL;
        std::vector<uint8_t> ftmp(1408u);
        for (;;) {
            size_t fl = 0u;
            const ocelot_status_t fe = ocelot_sync_encoder_emit_frame(ep0, ftmp.data(), ftmp.size(), &fl);
            if (fe == OCELOT_EXHAUSTED) break;
            CHECK(fe == OCELOT_OK);
            total_pay_bytes += (total_pay_bytes == 0ULL) ? (fl - 32u) : (fl - 16u);
        }
        /* Pick mtu_exact in [96..8192] so total_pay_bytes == (mtu_exact - 32) + k * (mtu_exact - 16) -> final frame == mtu_exact! */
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
        cfg_ex.mtu_bytes = mtu_exact;
        size_t ews = 0u, dws = 0u;
        CHECK(ocelot_sync_encoder_workspace_bytes(&cfg_ex, &ews) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_workspace_bytes(&cfg_ex, &dws) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg_ex, ea.ptr, ews, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg_ex, da.ptr, dws, &dec) == OCELOT_OK);

        std::vector<uint8_t> rem64(64u * 32u, 0u);
        for (uint32_t k = 0u; k < 64u; ++k) {
            const uint64_t v0 = 0xD1000000ULL + k;
            std::memcpy(rem64.data() + static_cast<size_t>(k) * 32u, &v0, 8u);
        }
        CHECK(ocelot_sync_encoder_ingest_batch(enc, rem64.data(), 64u) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec, nullptr, 0u) == OCELOT_OK);

        /* Set next_try_pay beyond total_pay_bytes on the penultimate frame so terminal exact-MTU frame requires EOF terminal retry */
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
                st = ocelot_sync_decoder_decode(dec, nullptr, 0u);
                unattempted = false;
                break;
            }
            CHECK(fe == OCELOT_OK);
            last_flen = fl;
            cur_pay += (cur_pay == 0ULL) ? (fl - 32u) : (fl - 16u);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, fbuf.data(), fl) == OCELOT_OK);
            unattempted = true;
            if (cur_pay >= next_try_pay) {
                st = ocelot_sync_decoder_decode(dec, nullptr, 0u);
                unattempted = false;
            }
        }
        CHECK(last_flen == mtu_exact);
        CHECK(st == OCELOT_OK);
        size_t rn = 0u, ln = 0u;
        CHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == 64u && ln == 0u);
    }

#if !defined(__EMSCRIPTEN__)
    /* 4b. R2-SD-P1-01: Both 1T and 8T 32B stateless d=100,000 G12 MTU=1408 blind_geom16 terminal retry fixtures */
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
        CHECK(ocelot_sync_config_init(&cfg100k, sizeof(cfg100k)) == OCELOT_OK);
        cfg100k.key_bytes = 32u;
        cfg100k.max_keys  = 0u;
        cfg100k.max_diff  = d_tot;
        cfg100k.mtu_bytes = 1408u;
        for (uint32_t si = 0u; si < 16u; ++si) cfg100k.session_id[si] = static_cast<uint8_t>(0x20u + si);

        size_t ews = 0u, dws = 0u, emt8 = 0u, dmt8 = 0u;
        CHECK(ocelot_sync_encoder_workspace_bytes(&cfg100k, &ews) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_workspace_bytes(&cfg100k, &dws) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_mt_scratch_bytes(&cfg100k, 8u, &emt8) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_mt_scratch_bytes(&cfg100k, 8u, &dmt8) == OCELOT_OK);
        AlignedBuf ea(ews), da1(dws), da8(dws), emta(emt8), dmta(dmt8);
        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec1 = nullptr;
        ocelot_sync_decoder_t* dec8 = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg100k, ea.ptr, ews, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg100k, da1.ptr, dws, &dec1) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg100k, da8.ptr, dws, &dec8) == OCELOT_OK);

        CHECK(ocelot_sync_encoder_ingest_batch_mt(enc, rem_keys.data(), d_rem, 8u, seq_pool_cb, nullptr, emta.ptr, emt8) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec1, loc_keys.data(), d_loc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch_mt(dec8, loc_keys.data(), d_loc, 8u, seq_pool_cb, nullptr, dmta.ptr, dmt8) == OCELOT_OK);

        /* Pre-emit all frames once and run blind_geom16 independently on 1T and 8T */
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
                    st = (thr > 1u)
                        ? ocelot_sync_decoder_decode_mt(dec, nullptr, 0u, thr, seq_pool_cb, nullptr, dmta.ptr, dmt8)
                        : ocelot_sync_decoder_decode(dec, nullptr, 0u);
                    unattempted = false;
                    if (st == OCELOT_NEED_MORE) {
                        const uint64_t step = std::max<uint64_t>(1408u - 16u, cur_pay / 16ULL);
                        next_try_pay = cur_pay + step;
                    }
                }
            }
            if (st == OCELOT_NEED_MORE && unattempted) {
                st = (thr > 1u)
                    ? ocelot_sync_decoder_decode_mt(dec, nullptr, 0u, thr, seq_pool_cb, nullptr, dmta.ptr, dmt8)
                    : ocelot_sync_decoder_decode(dec, nullptr, 0u);
                solved_on_terminal_eof = (st == OCELOT_OK);
            }
            CHECK(st == OCELOT_OK && solved_on_terminal_eof);
            size_t rn = 0u, ln = 0u;
            CHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == d_rem && ln == d_loc);
        }
    }

    verify_shared_4lang_kats();
#endif
    std::puts("PASS: test_sync_wire (OCSY 16B header, d=0, arbitrary MTU bit-cut invariance, blind terminal retry & malformed input gates)");
    return 0;
}
