/*
 * Ocelot Wave 2 (`OCSY` 1.0) Session-Bound HKDF-SHA-256 PRP & Coordinate Helpers
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Baseline C++20 ONLY: zero SIMD headers, zero STL containers, zero floating-point.
 */

#ifndef OCELOT_INTERNAL_SYNC_PRP_HPP
#define OCELOT_INTERNAL_SYNC_PRP_HPP

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "ocelot.h"
#include "ocelot_kernels.hpp"
#include "ocelot_sync_tables.hpp"

namespace ocelot {

static inline uint16_t sync_core_load_le16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8u));
}

static inline uint32_t sync_core_load_le32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8u) |
           (static_cast<uint32_t>(p[2]) << 16u) |
           (static_cast<uint32_t>(p[3]) << 24u);
}

static inline uint64_t sync_core_load_le48(const uint8_t* p) noexcept {
    return static_cast<uint64_t>(sync_core_load_le32(p)) |
           (static_cast<uint64_t>(sync_core_load_le16(p + 4)) << 32u);
}

static inline uint64_t sync_core_load_le64(const uint8_t* p) noexcept {
    return static_cast<uint64_t>(sync_core_load_le32(p)) |
           (static_cast<uint64_t>(sync_core_load_le32(p + 4)) << 32u);
}

static inline void sync_core_store_le16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8u);
}

static inline void sync_core_store_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8u);
    p[2] = static_cast<uint8_t>(v >> 16u);
    p[3] = static_cast<uint8_t>(v >> 24u);
}

static inline void sync_core_store_le48(uint8_t* p, uint64_t v) noexcept {
    sync_core_store_le32(p, static_cast<uint32_t>(v));
    sync_core_store_le16(p + 4, static_cast<uint16_t>(v >> 32u));
}

static inline void sync_core_store_le64(uint8_t* p, uint64_t v) noexcept {
    sync_core_store_le32(p, static_cast<uint32_t>(v));
    sync_core_store_le32(p + 4, static_cast<uint32_t>(v >> 32u));
}

static inline uint64_t sync_core_splitmix64(uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27u)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31u);
}

static inline uint8_t sync_core_nonlinear_chk3(uint64_t u48) noexcept {
    return static_cast<uint8_t>(sync_core_splitmix64((u48 & kSyncGf48Mask) ^ kSyncChkConst) & 7ULL);
}

static inline uint64_t sync_core_mix64(uint64_t x, uint64_t A, uint64_t B) noexcept {
    x = (x ^ (x >> 30u)) * A;
    x = (x ^ (x >> 27u)) * B;
    return x ^ (x >> 31u);
}

static constexpr uint64_t kSyncMixA = 0xBF58476D1CE4E5B9ULL;
static constexpr uint64_t kSyncMixB = 0x94D049BB133111EBULL;
static constexpr uint64_t kSyncGlobDom[3] = {
    0x6A09E667F3BCC908ULL,
    0x3C6EF372FE94F82BULL,
    0xA54FF53A5F1D36F1ULL
};
static constexpr uint64_t kSyncLocDom = 0xBB67AE8584CAA73BULL;

/* Collision-free slot encoding: (g << 18) | (t << 15) | slot */
static inline uint64_t sync_p2_slot_key(uint32_t g, uint32_t tbl, uint32_t slot) noexcept {
    return (static_cast<uint64_t>(g) << 18u) |
           (static_cast<uint64_t>(tbl) << 15u) |
           static_cast<uint64_t>(slot);
}

/* Packed 3 x 10-bit global leaves (bits 0..29) for domain d in {0, 1, 2} */
static inline uint64_t sync_p2_glob_triple(uint32_t g, uint32_t tbl, uint32_t slot, uint32_t dom_idx) noexcept {
    return sync_core_mix64(sync_p2_slot_key(g, tbl, slot) ^ kSyncGlobDom[dom_idx], kSyncMixA, kSyncMixB);
}

/* Raw mix word for 6 x 8-bit local leaves */
static inline uint64_t sync_p2_loc_word(uint32_t g, uint32_t tbl, uint32_t slot) noexcept {
    return sync_core_mix64(sync_p2_slot_key(g, tbl, slot) ^ kSyncLocDom, kSyncMixB, kSyncMixA);
}

/* Extract 8-bit local leaf (0..255) for sub-tree j in {0..5} of physical table tbl */
static inline uint32_t sync_p2_loc_leaf(uint64_t loc_word, uint32_t j) noexcept {
    return (static_cast<uint32_t>((loc_word >> (7u * j)) & 127ULL) << 1u) |
           static_cast<uint32_t>((loc_word >> (42u + j)) & 1ULL);
}

/* Compute serialized 2-bit wire mode flags (excludes 6-bit sender D tier so HKDF is max_diff-free) */
static inline uint8_t sync_wire_mode_flags(const ::ocelot_sync_config_t& cfg) noexcept {
    uint8_t wf = (cfg.orientation == static_cast<uint8_t>(OCELOT_ORIENT_MOD4)) ? OCELOT_SYNC_WIRE_STATELESS : 0u;
    if (cfg.head_moments == 24u) wf |= OCELOT_SYNC_WIRE_G24;
    return wf;
}

/* Mandatory SYNC_CORE_ALGORITHMS #1: exact Itanium signature */
OCELOT_NOINLINE void sync_prp_init(
    OcelotSyncPrpCtx& prp,
    const ::ocelot_sync_config_t& cfg) noexcept;

} // namespace ocelot

#endif /* OCELOT_INTERNAL_SYNC_PRP_HPP */
