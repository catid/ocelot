/*
 * Ocelot Wave 2 (`OCSY` 1.0) Bitstream Interleaver, Residual Bit Cursor & Framing Helpers
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef OCELOT_INTERNAL_SYNC_WIRE_HPP
#define OCELOT_INTERNAL_SYNC_WIRE_HPP

#include "ocelot_sync_arena.hpp"

namespace ocelot {

/* Frozen pure-integer Bresenham step weight (Blueprint Section 3.6) */
static inline uint32_t sync_bresenham_ws(uint32_t r_after_inc, uint32_t pv_bytes) noexcept {
    if (r_after_inc < 128u) return 48u;
    if (r_after_inc < 1024u) return (pv_bytes <= 4u) ? 42u : 43u;
    return (pv_bytes <= 4u) ? 40u : 42u;
}

static inline uint32_t sync_node_depth(uint32_t node) noexcept {
    return 31u - static_cast<uint32_t>(__builtin_clz(node));
}

static inline uint8_t sync_split_chk_bits(uint32_t child_depth) noexcept {
    return (child_depth < 4u) ? 3u : 1u;
}

static inline uint8_t sync_split_chk_mask(uint32_t child_depth) noexcept {
    return (child_depth < 4u) ? 7u : 1u;
}

/* Split ordinal s in 1..S -> (tree in {0,1}, parent p >= 1, left child lc = 2*p, depth h, check bits cb, total split bits) */
struct SyncSplitWireMeta {
    uint8_t  tree;
    uint32_t parent;
    uint32_t lc;
    uint32_t h;
    uint8_t  cb;
    uint32_t s1_bits;
    uint32_t total_bits;
};

static inline SyncSplitWireMeta sync_describe_split(uint32_t s_1idx) noexcept {
    SyncSplitWireMeta m{};
    m.tree       = static_cast<uint8_t>((s_1idx - 1u) & 1u);
    m.parent     = (s_1idx + 1u) >> 1u;
    m.lc         = m.parent << 1u;
    m.h          = sync_node_depth(m.lc);
    m.cb         = sync_split_chk_bits(m.h);
    m.s1_bits    = 48u - m.h;
    m.total_bits = m.s1_bits + 96u + m.cb;
    return m;
}

static inline uint32_t sync_p2_row_wire_bits(uint32_t r_1idx, uint32_t pv_bytes, uint32_t stateless) noexcept {
    uint32_t bits = 8u * pv_bytes;
    if (stateless != 0u) {
        bits += (r_1idx <= kSyncP2DenseRows) ? 8u : 1u;
    }
    return bits;
}

/* Exact total bitstream length T in bits for provisioned (g_head, pv, stateless, R, S) */
uint64_t sync_compute_total_stream_bits(
    uint32_t g_head,
    uint32_t pv_bytes,
    uint32_t stateless,
    uint32_t R_rows,
    uint32_t S_splits) noexcept;

/*
 * Cross-frame bit accumulator / emitter buffer (`<= 1,024` bits = 128 bytes, 0 ring-buffer overflow!).
 * Allows arbitrary 1-bit..65,408-bit frame boundaries and unlimited consecutive `ingest_frame` calls.
 */
struct SyncBitCursor {
    uint8_t  buf[128];
    uint32_t wr_bit;
    uint32_t rd_bit;

    inline __attribute__((always_inline)) void clear() noexcept {
        wr_bit = 0u;
        rd_bit = 0u;
    }

    inline __attribute__((always_inline)) uint32_t avail_bits() const noexcept {
        return wr_bit - rd_bit;
    }

    inline __attribute__((always_inline)) void compact() noexcept {
        if (rd_bit >= 8u) {
            const uint32_t drop_bytes = rd_bit >> 3u;
            const uint32_t live_bytes = ((wr_bit + 7u) >> 3u) - drop_bytes;
            if (live_bytes > 0u) {
                memmove(buf, buf + drop_bytes, live_bytes);
            }
            rd_bit -= (drop_bytes << 3u);
            wr_bit -= (drop_bytes << 3u);
        }
        if (rd_bit == wr_bit) {
            rd_bit = 0u;
            wr_bit = 0u;
        }
    }

    inline __attribute__((always_inline)) void append_bits(uint64_t val, uint32_t nbits) noexcept {
        if (nbits == 0u) return;
        if (nbits < 64u) val &= ((1ULL << nbits) - 1ULL);
        uint32_t rem = nbits;
        while (rem > 0u) {
            const uint32_t bi = wr_bit >> 3u;
            const uint32_t bo = wr_bit & 7u;
            if (bo == 0u) buf[bi] = 0u;
            const uint32_t space = 8u - bo;
            const uint32_t take  = (rem < space) ? rem : space;
            const uint8_t  mask  = static_cast<uint8_t>((1u << take) - 1u);
            buf[bi] |= static_cast<uint8_t>((val & mask) << bo);
            val    >>= take;
            wr_bit += take;
            rem    -= take;
        }
    }

    inline __attribute__((always_inline)) void append_bytes(const uint8_t* src, uint32_t nbytes) noexcept {
        if ((wr_bit & 7u) == 0u) {
            memcpy(buf + (wr_bit >> 3u), src, nbytes);
            wr_bit += (nbytes << 3u);
            return;
        }
        for (uint32_t i = 0u; i < nbytes; ++i) {
            append_bits(src[i], 8u);
        }
    }

    inline __attribute__((always_inline)) uint64_t consume_bits(uint32_t nbits) noexcept {
        if (nbits == 0u) return 0ULL;
        uint64_t out = 0ULL;
        uint32_t sh  = 0u;
        uint32_t rem = nbits;
        while (rem > 0u) {
            const uint32_t bi = rd_bit >> 3u;
            const uint32_t bo = rd_bit & 7u;
            const uint32_t space = 8u - bo;
            const uint32_t take  = (rem < space) ? rem : space;
            const uint8_t  mask  = static_cast<uint8_t>((1u << take) - 1u);
            out    |= static_cast<uint64_t>((buf[bi] >> bo) & mask) << sh;
            rd_bit += take;
            sh     += take;
            rem    -= take;
        }
        return out;
    }

    inline __attribute__((always_inline)) void consume_bytes(uint8_t* dst, uint32_t nbytes) noexcept {
        if ((rd_bit & 7u) == 0u) {
            memcpy(dst, buf + (rd_bit >> 3u), nbytes);
            rd_bit += (nbytes << 3u);
            return;
        }
        for (uint32_t i = 0u; i < nbytes; ++i) {
            dst[i] = static_cast<uint8_t>(consume_bits(8u));
        }
    }
};

} // namespace ocelot

#endif /* OCELOT_INTERNAL_SYNC_WIRE_HPP */
