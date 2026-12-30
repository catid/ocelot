/*
 * Ocelot Wave 2 (`OCSY` 1.0) Framing, Bitstream Generator & Progressive Parser
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot_core_internal.hpp"
#include "../internal/ocelot_sync_internal.hpp"

#include "../internal/ocelot_swiftpm_baseline.hpp"
OCELOT_SWIFTPM_BASELINE_BEGIN


namespace ocelot {

uint64_t sync_compute_total_stream_bits(
    uint32_t g_head,
    uint32_t pv_bytes,
    uint32_t stateless,
    uint32_t R_rows,
    uint32_t S_splits) noexcept
{
    const uint32_t B_rows = R_rows - kSyncP2DenseRows;
    uint64_t total = 4ULL + 48ULL * static_cast<uint64_t>(g_head)
                   + 8ULL * static_cast<uint64_t>(pv_bytes) * static_cast<uint64_t>(R_rows);
    if (stateless != 0u) {
        total += static_cast<uint64_t>(B_rows) + 88ULL;
    }
    for (uint32_t s = 1u; s <= S_splits; ++s) {
        const SyncSplitWireMeta m = sync_describe_split(s);
        total += static_cast<uint64_t>(m.total_bits);
    }
    return total;
}

namespace {

static void sync_enc_emit_p2_row(SyncEncoder& enc, uint32_t r_1idx) noexcept {
    const uint32_t pv = enc.sketch.plan.P;
    const uint32_t s  = enc.sketch.plan.s;
    const uint32_t ps = enc.sketch.plan.ps;
    const uint8_t* const rsrc = enc.sketch.row_table + static_cast<size_t>(r_1idx - 1u) * ps;
    enc.bit_cur.append_bytes(rsrc, pv);
    if (s != 0u) {
        if (r_1idx <= kSyncP2DenseRows) {
            enc.bit_cur.append_bits(rsrc[pv], 8u);
        } else {
            enc.bit_cur.append_bits((rsrc[pv] >> 1u) & 1u, 1u);
        }
    }
}

static void sync_enc_emit_p1_split(SyncEncoder& enc, uint32_t s_1idx) noexcept {
    const SyncSplitWireMeta m = sync_describe_split(s_1idx);
    const uint8_t* const rec  = enc.sketch.split_log + static_cast<size_t>(s_1idx - 1u) * 19u;
    enc.bit_cur.append_bits(sync_core_load_le48(rec +  0u), m.s1_bits);
    enc.bit_cur.append_bits(sync_core_load_le48(rec +  6u), 48u);
    enc.bit_cur.append_bits(sync_core_load_le48(rec + 12u), 48u);
    enc.bit_cur.append_bits(rec[18], m.cb);
}

static void sync_enc_pump_bits(SyncEncoder& enc) noexcept {
    const uint32_t g_head = enc.sketch.prp.g_head;
    const uint32_t pv     = enc.sketch.plan.P;
    const uint32_t R_max  = enc.sketch.plan.R;
    const uint32_t S_max  = enc.sketch.plan.S;

    /* Keep <= 768 bits staged inside 128 B `bit_cur.buf` (`0` overflow!) */
    while (enc.bit_cur.avail_bits() < 384u) {
        enc.bit_cur.compact();
        if (enc.gen_phase_a_k < g_head) {
            const uint32_t k = ++enc.gen_phase_a_k;
            if (k == 1u) {
                enc.bit_cur.append_bits(enc.sketch.accum.root_parity & 1u, 1u);
                enc.bit_cur.append_bits(enc.sketch.accum.root_chk3   & 7u, 3u);
            }
            enc.bit_cur.append_bits(enc.sketch.accum.head_S[k - 1u] & kSyncGf48Mask, 48u);
            enc.gen_p2_r = k;
            sync_enc_emit_p2_row(enc, k);
            continue;
        }
        if (enc.gen_p2_r < R_max) {
            const uint32_t r = ++enc.gen_p2_r;
            sync_enc_emit_p2_row(enc, r);
            enc.gen_bres_acc += sync_bresenham_ws(r, pv);
            if (enc.gen_bres_acc >= 100u) {
                enc.gen_bres_acc -= 100u;
                if (enc.gen_p1_split < S_max) {
                    const uint32_t sp = ++enc.gen_p1_split;
                    sync_enc_emit_p1_split(enc, sp);
                }
            }
            continue;
        }
        if (enc.gen_p1_split < S_max) {
            const uint32_t sp = ++enc.gen_p1_split;
            sync_enc_emit_p1_split(enc, sp);
            continue;
        }
        break;
    }
}

static void sync_dec_consume_p2_row(SyncDecoder& dec, uint32_t r_1idx) noexcept {
    const uint32_t pv = dec.sketch.plan.P;
    const uint32_t s  = dec.sketch.plan.s;
    const uint32_t ps = dec.sketch.plan.ps;
    uint8_t* const rdst = dec.sketch.row_table + static_cast<size_t>(r_1idx - 1u) * ps;

    uint8_t wire_pay[32];
    dec.bit_cur.consume_bytes(wire_pay, pv);
    for (uint32_t i = 0u; i < pv; ++i) {
        rdst[i] ^= wire_pay[i];
    }
    if (s != 0u) {
        if (r_1idx <= kSyncP2DenseRows) {
            const uint8_t hi_mask = static_cast<uint8_t>(dec.bit_cur.consume_bits(8u));
            const uint32_t base   = (r_1idx - 1u) * 8u;
            for (uint32_t bit = 0u; bit < 8u; ++bit) {
                dec.rx_dense_a_hi[base + bit] = static_cast<uint8_t>((hi_mask >> bit) & 1u);
            }
        } else {
            const uint8_t a_hi = static_cast<uint8_t>(dec.bit_cur.consume_bits(1u) & 1ULL);
            rdst[pv] = static_cast<uint8_t>((rdst[pv] & 3u) | (a_hi << 2u));
        }
    }
}

static void sync_dec_consume_p1_split(SyncDecoder& dec, uint32_t s_1idx) noexcept {
    const SyncSplitWireMeta m = sync_describe_split(s_1idx);
    uint8_t* const rec        = dec.sketch.split_log + static_cast<size_t>(s_1idx - 1u) * 19u;
    const uint64_t w_s1_low   = dec.bit_cur.consume_bits(m.s1_bits);
    const uint64_t w_s3       = dec.bit_cur.consume_bits(48u);
    const uint64_t w_s5       = dec.bit_cur.consume_bits(48u);
    const uint8_t  w_chk      = static_cast<uint8_t>(dec.bit_cur.consume_bits(m.cb));

    sync_core_store_le48(rec +  0u, sync_core_load_le48(rec +  0u) ^ w_s1_low);
    sync_core_store_le48(rec +  6u, sync_core_load_le48(rec +  6u) ^ w_s3);
    sync_core_store_le48(rec + 12u, sync_core_load_le48(rec + 12u) ^ w_s5);
    rec[18] = static_cast<uint8_t>((rec[18] ^ w_chk) & sync_split_chk_mask(m.h));
}

static void sync_dec_drain_complete_units(SyncDecoder& dec) noexcept {
    const uint32_t g_head = dec.sketch.prp.g_head;
    const uint32_t pv     = dec.sketch.plan.P;
    const uint32_t s_mode = dec.sketch.plan.s;
    const uint32_t R_dec  = dec.sketch.plan.R;
    const uint32_t S_dec  = dec.sketch.plan.S;
    const uint32_t R_wire = dec.sender_R;
    const uint32_t S_wire = dec.sender_S;

    for (;;) {
        if (dec.parse_phase_a_k < g_head) {
            const uint32_t k = dec.parse_phase_a_k + 1u;
            if (dec.parse_phase_a_sub == 0u) {
                const uint32_t need = (k == 1u) ? 52u : 48u;
                if (dec.bit_cur.avail_bits() < need) break;
                uint8_t rpar = 0u, rchk = 0u;
                if (k == 1u) {
                    rpar = static_cast<uint8_t>((dec.bit_cur.consume_bits(1u) ^ dec.sketch.accum.root_parity) & 1ULL);
                    rchk = static_cast<uint8_t>((dec.bit_cur.consume_bits(3u) ^ dec.sketch.accum.root_chk3)   & 7ULL);
                    dec.wire_root_parity = rpar;
                    dec.wire_root_chk3   = rchk;
                }
                const uint64_t s_delta = (dec.bit_cur.consume_bits(48u) ^ dec.sketch.accum.head_S[k - 1u]) & kSyncGf48Mask;
                dec.wire_head_S[k - 1u] = s_delta;
                dec.wire_head_rx        = k;
                if (dec.active_overlay == 1u && dec.p1_initialized != 0u) {
                    sync_p1_ingest_head_moment(dec, k, s_delta, rpar, rchk);
                }
                dec.parse_phase_a_sub = 1u;
            }
            if (dec.parse_phase_a_sub == 1u) {
                const uint32_t need = sync_p2_row_wire_bits(k, pv, s_mode);
                if (dec.bit_cur.avail_bits() < need) break;
                if (k <= R_dec) {
                    sync_dec_consume_p2_row(dec, k);
                    dec.parse_p2_r = k;
                } else {
                    dec.bit_cur.rd_bit += need;
                }
                dec.wire_p2_r         = k;
                dec.parse_phase_a_k   = k;
                dec.parse_phase_a_sub = 0u;
                continue;
            }
        }

        if (dec.parse_phase_b_sub == 1u) {
            const uint32_t sp   = dec.wire_p1_split + 1u;
            const uint32_t need = sync_describe_split(sp).total_bits;
            if (dec.bit_cur.avail_bits() < need) break;
            if (sp <= S_dec) {
                sync_dec_consume_p1_split(dec, sp);
                dec.parse_p1_split = sp;
            } else {
                dec.bit_cur.rd_bit += need;
            }
            dec.wire_p1_split     = sp;
            dec.parse_phase_b_sub = 0u;
            continue;
        }

        if (dec.wire_p2_r < R_wire) {
            const uint32_t r    = dec.wire_p2_r + 1u;
            const uint32_t need = sync_p2_row_wire_bits(r, pv, s_mode);
            if (dec.bit_cur.avail_bits() < need) break;
            if (r <= R_dec) {
                sync_dec_consume_p2_row(dec, r);
                dec.parse_p2_r = r;
            } else {
                dec.bit_cur.rd_bit += need;
            }
            dec.wire_p2_r = r;
            dec.parse_bres_acc += sync_bresenham_ws(r, pv);
            if (dec.parse_bres_acc >= 100u) {
                dec.parse_bres_acc -= 100u;
                if (dec.wire_p1_split < S_wire) {
                    dec.parse_phase_b_sub = 1u;
                }
            }
            continue;
        }

        if (dec.wire_p1_split < S_wire) {
            const uint32_t sp   = dec.wire_p1_split + 1u;
            const uint32_t need = sync_describe_split(sp).total_bits;
            if (dec.bit_cur.avail_bits() < need) break;
            if (sp <= S_dec) {
                sync_dec_consume_p1_split(dec, sp);
                dec.parse_p1_split = sp;
            } else {
                dec.bit_cur.rd_bit += need;
            }
            dec.wire_p1_split = sp;
            continue;
        }
        break;
    }
    dec.bit_cur.compact();
}

} // namespace

OCELOT_NOINLINE ocelot_status_t sync_emit_frame(
    SyncEncoder& enc,
    uint8_t* dst,
    size_t cap) noexcept
{
    enc.last_emitted_bytes = 0u;
    if (enc.state == SyncEncState::kFailed) return OCELOT_BAD_STATE;
    if (enc.state == SyncEncState::kExhausted || enc.emitted_stream_bits >= enc.total_stream_bits) {
        enc.state = SyncEncState::kExhausted;
        return OCELOT_EXHAUSTED;
    }
    if (enc.frame_seq > 65535u) {
        enc.state = SyncEncState::kExhausted;
        return OCELOT_EXHAUSTED;
    }

    const size_t hf      = (enc.frame_seq == 0u) ? 32u : 16u;
    const size_t eff_cap = (cap < enc.cfg.mtu_bytes) ? cap : static_cast<size_t>(enc.cfg.mtu_bytes);
    const uint64_t rem_bits  = enc.total_stream_bits - enc.emitted_stream_bits;
    const uint64_t rem_bytes = (rem_bits + 7ULL) >> 3u;

    /* Terminal frames may be < 96 B if `eff_cap >= hf + rem_bytes`; non-terminal frames require >= 96 B */
    const bool is_terminal = (eff_cap >= hf) && (rem_bytes <= static_cast<uint64_t>(eff_cap - hf));
    if (!is_terminal && eff_cap < OCELOT_SYNC_MIN_MTU) {
        return OCELOT_BUFFER_TOO_SMALL;
    }
    if (eff_cap <= hf) {
        return OCELOT_BUFFER_TOO_SMALL;
    }

    const uint64_t max_body_bits = static_cast<uint64_t>(eff_cap - hf) * 8ULL;
    const uint64_t take_bits     = (rem_bits < max_body_bits) ? rem_bits : max_body_bits;
    const uint64_t after_bits    = rem_bits - take_bits;

    /* Reject caller-selected frame size that cannot complete within remaining uint16_t sequence space! */
    if (after_bits > 0ULL) {
        if (enc.frame_seq == 65535u || eff_cap <= 16u) {
            return OCELOT_BUFFER_TOO_SMALL;
        }
        const uint64_t bits_per_cont = static_cast<uint64_t>(eff_cap - 16u) * 8ULL;
        const uint64_t frames_needed = (after_bits + bits_per_cont - 1ULL) / bits_per_cont;
        if (frames_needed > static_cast<uint64_t>(65535u - enc.frame_seq)) {
            return OCELOT_BUFFER_TOO_SMALL;
        }
    }

    /* Capacity and sequence checks passed: seal sketch on first emission! */
    if (enc.state == SyncEncState::kBuilding) {
        sync_finalize_sketch(enc.sketch);
        if (enc.sketch.finalize_bad_pool != 0u) {
            enc.state = SyncEncState::kFailed;
            return OCELOT_BAD_STATE;
        }
        enc.state = SyncEncState::kEmitting;
    }

    const uint16_t bit_len    = static_cast<uint16_t>(take_bits);
    const size_t   body_bytes = static_cast<size_t>((take_bits + 7ULL) >> 3u);
    const size_t   frame_len  = hf + body_bytes;

    /* Serialize 16-byte `OCSY` wire header */
    sync_core_store_le32(dst +  0u, OCELOT_SYNC_WIRE_MAGIC);
    dst[4] = static_cast<uint8_t>(OCELOT_SYNC_WIRE_MAJOR);
    dst[5] = static_cast<uint8_t>(OCELOT_SYNC_WIRE_MINOR);
    dst[6] = static_cast<uint8_t>(enc.cfg.key_bytes);
    dst[7] = enc.sketch.wire_flags;
    sync_core_store_le32(dst +  8u, enc.sketch.session_tag32);
    sync_core_store_le16(dst + 12u, static_cast<uint16_t>(enc.frame_seq));
    sync_core_store_le16(dst + 14u, bit_len);

    if (enc.frame_seq == 0u) {
        sync_core_store_le64(dst + 16u, enc.sketch.accum.vtc0);
        sync_core_store_le64(dst + 24u, enc.sketch.accum.vtc1);
    }

    uint8_t* const body_dst = dst + hf;
    const size_t full_bytes = static_cast<size_t>(take_bits >> 3u);
    const uint32_t tail_bits = static_cast<uint32_t>(take_bits & 7ULL);

    for (size_t b = 0u; b < full_bytes; ++b) {
        if (enc.bit_cur.avail_bits() < 8u) sync_enc_pump_bits(enc);
        body_dst[b] = static_cast<uint8_t>(enc.bit_cur.consume_bits(8u));
    }
    if (tail_bits > 0u) {
        if (enc.bit_cur.avail_bits() < tail_bits) sync_enc_pump_bits(enc);
        /* High `8 - tail_bits` padding bits are canonically zeroed! */
        body_dst[full_bytes] = static_cast<uint8_t>(enc.bit_cur.consume_bits(tail_bits));
    }
    enc.bit_cur.compact();

    enc.emitted_stream_bits += take_bits;
    ++enc.frame_seq;
    if (enc.emitted_stream_bits >= enc.total_stream_bits) {
        enc.state = SyncEncState::kExhausted;
    }
    enc.last_emitted_bytes = frame_len;
    return OCELOT_OK;
}

OCELOT_NOINLINE ocelot_status_t sync_consume_frame(
    SyncDecoder& dec,
    const uint8_t* src,
    size_t len) noexcept
{
    ::ocelot_sync_wire_header_t hdr{};
    const ocelot_status_t hst = ::ocelot_sync_wire_header_decode(src, len, &hdr);
    if (hst != OCELOT_OK) {
        return (hst == OCELOT_INCOMPLETE) ? OCELOT_CORRUPT : hst;
    }

    if (hdr.session_tag32 != dec.sketch.session_tag32 ||
        hdr.key_bytes != static_cast<uint8_t>(dec.cfg.key_bytes) ||
        (hdr.flags & OCELOT_SYNC_WIRE_MODE_MASK) != (dec.sketch.wire_flags & OCELOT_SYNC_WIRE_MODE_MASK)) {
        return OCELOT_SESSION_MISMATCH;
    }
    if (static_cast<uint32_t>(hdr.frame_seq) != dec.expected_seq) {
        return OCELOT_OUT_OF_ORDER;
    }
    if (hdr.frame_seq == 0u) {
        uint32_t sD = 0u, sR = 0u, sS = 0u;
        sync_tier_wire_bounds(static_cast<uint8_t>(hdr.flags >> OCELOT_SYNC_WIRE_TIER_SHIFT), sD, sR, sS);
        const uint64_t s_max_bits = sync_compute_total_stream_bits(
            dec.sketch.prp.g_head, dec.sketch.plan.P, dec.sketch.plan.s, sR, sS);
        if (static_cast<uint64_t>(hdr.bit_len) > s_max_bits) {
            return OCELOT_CORRUPT;
        }
        dec.rx_frame0_flags = hdr.flags;
        dec.sender_D        = sD;
        dec.sender_R        = sR;
        dec.sender_S        = sS;
        dec.max_stream_bits = s_max_bits;
    } else {
        if (hdr.flags != dec.rx_frame0_flags) {
            return OCELOT_SESSION_MISMATCH;
        }
        if (dec.rx_bits_total + static_cast<uint64_t>(hdr.bit_len) > dec.max_stream_bits) {
            return OCELOT_CORRUPT;
        }
        if (hdr.frame_seq == 65535u &&
            dec.rx_bits_total + static_cast<uint64_t>(hdr.bit_len) < dec.max_stream_bits) {
            return OCELOT_CORRUPT;
        }
    }

    /* Frame is 100% valid: seal local sketch on first accepted frame! */
    if (dec.state == SyncDecState::kLocalBuilding) {
        if (dec.cfg.storage == static_cast<uint8_t>(OCELOT_STORAGE_SORTED_VIEW) &&
            dec.sorted_local_bound == 0u) {
            return OCELOT_BAD_STATE;
        }
        sync_finalize_sketch(dec.sketch);
        if (dec.sketch.finalize_bad_pool != 0u) {
            dec.state = SyncDecState::kFailed;
            return OCELOT_BAD_STATE;
        }
        sync_bind_plane1_overlay(dec);
        sync_p1_init_state(dec);
        dec.p1_initialized = 1u;
        dec.state          = SyncDecState::kReceiving;
    }

    if (hdr.frame_seq == 0u) {
        dec.sender_vtc0 = sync_core_load_le64(src + 16u);
        dec.sender_vtc1 = sync_core_load_le64(src + 24u);
    }

    const size_t hf = (hdr.frame_seq == 0u) ? 32u : 16u;
    const uint8_t* const body = src + hf;
    uint32_t rem_bits = hdr.bit_len;
    size_t   byte_off = 0u;

    /* Stream body bits in small 32-byte chunks into `bit_cur`, draining complete units continuously */
    while (rem_bits > 0u) {
        const uint32_t space_bits = (sizeof(dec.bit_cur.buf) * 8u) - dec.bit_cur.wr_bit;
        uint32_t chunk_bits = (rem_bits < 256u) ? rem_bits : 256u;
        if (chunk_bits > space_bits) chunk_bits = space_bits & ~7u;
        const uint32_t full_b = chunk_bits >> 3u;
        if (full_b > 0u) {
            dec.bit_cur.append_bytes(body + byte_off, full_b);
            byte_off   += full_b;
            rem_bits   -= (full_b << 3u);
            chunk_bits -= (full_b << 3u);
        }
        if (chunk_bits > 0u) {
            dec.bit_cur.append_bits(body[byte_off], chunk_bits);
            ++byte_off;
            rem_bits -= chunk_bits;
        }
        sync_dec_drain_complete_units(dec);
    }

    dec.rx_bits_total += hdr.bit_len;
    ++dec.expected_seq;
    return OCELOT_OK;
}

} // namespace ocelot

OCELOT_SWIFTPM_BASELINE_END
