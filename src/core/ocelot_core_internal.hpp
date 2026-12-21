/*
 * Ocelot Internal Zero-Alloc Arena Layout, Key Hash Table & Engine Structures
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Pure POD structs, zero STL, zero floating-point, zero heap allocations.
 */

#ifndef OCELOT_CORE_INTERNAL_HPP
#define OCELOT_CORE_INTERNAL_HPP

#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && (__BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__)
#  error "Ocelot requires a little-endian target architecture."
#endif

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "ocelot.h"
#include "../internal/ocelot_kernels.hpp"
#include "ocelot_gf64.hpp"
#include "ocelot_sampler.hpp"

namespace ocelot {

static constexpr uint32_t kL1SlabCells = 512u;
static constexpr uint32_t kMaxProvisionedCells = (1u << 24); /* 16,777,216 cells */

/* Checked overflow-free 64-byte-aligned arena layout planner & slicer */
struct ArenaSlicer {
    uint8_t* base;
    size_t   capacity;
    size_t   offset;
    bool     overflow;

    __attribute__((always_inline)) static inline bool align_up_checked(size_t val, size_t align, size_t& out) noexcept {
        const size_t mask = align - 1u;
        if (val > SIZE_MAX - mask) return false;
        out = (val + mask) & ~mask;
        return true;
    }

    __attribute__((always_inline)) static inline bool mul_checked(size_t a, size_t b, size_t& out) noexcept {
        if (a != 0u && b > SIZE_MAX / a) return false;
        out = a * b;
        return true;
    }

    __attribute__((always_inline)) inline void init_sizing() noexcept {
        base = nullptr;
        capacity = SIZE_MAX;
        offset = 0u;
        overflow = false;
    }

    __attribute__((always_inline)) inline void init_arena(void* ptr, size_t bytes) noexcept {
        base = static_cast<uint8_t*>(ptr);
        capacity = bytes;
        offset = 0u;
        overflow = false;
    }

    __attribute__((always_inline)) inline void* alloc(size_t count, size_t elem_bytes, size_t align = OCELOT_WORKSPACE_ALIGNMENT) noexcept {
        if (overflow) return nullptr;
        size_t aligned_off = 0u;
        if (!align_up_checked(offset, align, aligned_off)) {
            overflow = true;
            return nullptr;
        }
        size_t total_bytes = 0u;
        if (!mul_checked(count, elem_bytes, total_bytes)) {
            overflow = true;
            return nullptr;
        }
        if (total_bytes > capacity || aligned_off > capacity - total_bytes) {
            overflow = true;
            return nullptr;
        }
        offset = aligned_off + total_bytes;
        return base ? (base + aligned_off) : nullptr;
    }

    __attribute__((always_inline)) inline bool finish_bytes(size_t& out_bytes) const noexcept {
        if (overflow) return false;
        return align_up_checked(offset, OCELOT_WORKSPACE_ALIGNMENT, out_bytes);
    }
};

struct ProfileSpec {
    uint32_t wire_cell_bytes;
    uint32_t ram_cell_stride;
    uint32_t key_bytes_min;
    uint32_t key_bytes_max;
    uint32_t upper_limbs;      /* 0 for 4B/8B, 1 for 16B, 3 for 32B */
    uint32_t tag_mask;         /* 0x00FFFFFFu for PAIR3_20B, else 0xFFFFFFFFu */
    bool     is_pair3;
    bool     is_cnt8;
};

static inline bool get_profile_spec_raw(uint32_t raw_profile, ProfileSpec& out) noexcept {
    switch (raw_profile) {
        case static_cast<uint32_t>(OCELOT_STREAM_PROFILE_PAIR3_21B):
            out = {21u, 32u, 4u, 8u, 0u, 0xFFFFFFFFu, true, true};
            return true;
        case static_cast<uint32_t>(OCELOT_STREAM_PROFILE_PAIR3_20B):
            out = {20u, 32u, 4u, 8u, 0u, 0x00FFFFFFu, true, true};
            return true;
        case static_cast<uint32_t>(OCELOT_STREAM_PROFILE_PAIR3_24B):
            out = {24u, 32u, 4u, 8u, 0u, 0xFFFFFFFFu, true, false};
            return true;
        case static_cast<uint32_t>(OCELOT_STREAM_PROFILE_SINGLETON_13B):
            out = {13u, 16u, 4u, 8u, 0u, 0xFFFFFFFFu, false, true};
            return true;
        case static_cast<uint32_t>(OCELOT_STREAM_PROFILE_SINGLETON_16B):
            out = {16u, 16u, 4u, 8u, 0u, 0xFFFFFFFFu, false, false};
            return true;
        case static_cast<uint32_t>(OCELOT_STREAM_PROFILE_KEY128_24B):
            out = {24u, 32u, 16u, 16u, 1u, 0xFFFFFFFFu, false, false};
            return true;
        case static_cast<uint32_t>(OCELOT_STREAM_PROFILE_KEY128_PAIR3):
            out = {37u, 48u, 16u, 16u, 1u, 0xFFFFFFFFu, true, true};
            return true;
        case static_cast<uint32_t>(OCELOT_STREAM_PROFILE_KEY256_40B):
            out = {40u, 48u, 32u, 32u, 3u, 0xFFFFFFFFu, false, false};
            return true;
        case static_cast<uint32_t>(OCELOT_STREAM_PROFILE_KEY256_PAIR3):
            out = {69u, 80u, 32u, 32u, 3u, 0xFFFFFFFFu, true, true};
            return true;
        default:
            return false;
    }
}

static inline bool get_profile_spec(ocelot_stream_profile_t profile, ProfileSpec& out) noexcept {
    return get_profile_spec_raw(static_cast<uint32_t>(profile), out);
}

static inline bool is_valid_isa_raw(uint32_t raw_isa) noexcept {
    return raw_isa <= static_cast<uint32_t>(OCELOT_ISA_WASM_SIMD128);
}

struct InternalStreamConfig {
    uint32_t profile;
    uint32_t flags;
    uint32_t isa_override;
    uint32_t key_bytes;
    uint32_t max_keys;
    uint32_t max_cells;
    uint32_t max_diff;
    uint32_t exporter_bytes;
    uint32_t commitment_bytes;
    uint32_t peel_gate_x100;
    uint8_t  session_id[16];
    uint8_t  channel_exporter[32];
    uint8_t  remote_commitment[32];
};

static inline uint32_t get_s3_trailer_bytes(const ProfileSpec& spec, uint32_t wire_flags) noexcept {
    if ((wire_flags & kStreamWireFlagS3Escape) == 0u || spec.is_pair3) return 0u;
    if (spec.upper_limbs == 1u) return 16u;
    if (spec.upper_limbs == 3u) return 32u;
    return 8u;
}

static inline ocelot_status_t resolve_public_stream_config(
    const ::ocelot_stream_config_t* pub,
    InternalStreamConfig& out,
    ProfileSpec* spec_out = nullptr,
    const OcelotKernelTable** kt_out = nullptr) noexcept
{
    if (!pub) return OCELOT_INVALID_INPUT;
    memset(&out, 0, sizeof(out));

    const uint32_t kb = (pub->key_bytes == 0u) ? 8u : static_cast<uint32_t>(pub->key_bytes);
    if (kb != 4u && kb != 8u && kb != 16u && kb != 32u) return OCELOT_INVALID_SIZE;

    if (pub->cell_kind > static_cast<uint8_t>(OCELOT_CELL_SINGLETON)) return OCELOT_UNSUPPORTED_PROFILE;
    if (pub->count_width > static_cast<uint8_t>(OCELOT_COUNT_PACKED8_TAG24)) return OCELOT_UNSUPPORTED_PROFILE;
    if (pub->schedule > static_cast<uint8_t>(OCELOT_SCHED_HARMONIC)) return OCELOT_UNSUPPORTED_FLAGS;
    if (pub->prf > static_cast<uint8_t>(OCELOT_PRF_SIPHASH24)) return OCELOT_UNSUPPORTED_FLAGS;

    const uint16_t valid_pub_flags = OCELOT_STREAM_FLAG_NO_S3_ESCAPE | OCELOT_STREAM_FLAG_PINSKETCH_D32;
    if ((pub->flags & ~valid_pub_flags) != 0u) return OCELOT_UNSUPPORTED_FLAGS;
    if ((pub->flags & OCELOT_STREAM_FLAG_PINSKETCH_D32) != 0u && kb > 8u) {
        return OCELOT_UNSUPPORTED_FLAGS;
    }

    uint32_t wire_prof = 0u;
    const bool is_pair3 = (pub->cell_kind == static_cast<uint8_t>(OCELOT_CELL_PAIR3));
    if (kb <= 8u) {
        if (is_pair3) {
            if (pub->count_width == static_cast<uint8_t>(OCELOT_COUNT_PACKED8)) wire_prof = OCELOT_STREAM_PROFILE_PAIR3_21B;
            else if (pub->count_width == static_cast<uint8_t>(OCELOT_COUNT_ALIGNED32)) wire_prof = OCELOT_STREAM_PROFILE_PAIR3_24B;
            else wire_prof = OCELOT_STREAM_PROFILE_PAIR3_20B;
        } else {
            if (pub->count_width == static_cast<uint8_t>(OCELOT_COUNT_PACKED8)) wire_prof = OCELOT_STREAM_PROFILE_SINGLETON_13B;
            else if (pub->count_width == static_cast<uint8_t>(OCELOT_COUNT_ALIGNED32)) wire_prof = OCELOT_STREAM_PROFILE_SINGLETON_16B;
            else return OCELOT_UNSUPPORTED_PROFILE;
        }
    } else if (kb == 16u) {
        if (is_pair3) {
            if (pub->count_width != static_cast<uint8_t>(OCELOT_COUNT_PACKED8)) return OCELOT_UNSUPPORTED_PROFILE;
            wire_prof = OCELOT_STREAM_PROFILE_KEY128_PAIR3;
        } else {
            if (pub->count_width == static_cast<uint8_t>(OCELOT_COUNT_PACKED8_TAG24)) return OCELOT_UNSUPPORTED_PROFILE;
            wire_prof = OCELOT_STREAM_PROFILE_KEY128_24B;
        }
    } else {
        if (is_pair3) {
            if (pub->count_width != static_cast<uint8_t>(OCELOT_COUNT_PACKED8)) return OCELOT_UNSUPPORTED_PROFILE;
            wire_prof = OCELOT_STREAM_PROFILE_KEY256_PAIR3;
        } else {
            if (pub->count_width == static_cast<uint8_t>(OCELOT_COUNT_PACKED8_TAG24)) return OCELOT_UNSUPPORTED_PROFILE;
            wire_prof = OCELOT_STREAM_PROFILE_KEY256_40B;
        }
    }

    uint32_t wire_flags = 0u;
    if (!is_pair3 && (pub->flags & OCELOT_STREAM_FLAG_NO_S3_ESCAPE) == 0u) {
        wire_flags |= kStreamWireFlagS3Escape;
    } else if (is_pair3 && (pub->flags & OCELOT_STREAM_FLAG_NO_S3_ESCAPE) != 0u) {
        return OCELOT_UNSUPPORTED_FLAGS;
    }
    if ((pub->flags & OCELOT_STREAM_FLAG_PINSKETCH_D32) != 0u) {
        wire_flags |= kStreamWireFlagPinsketchD32;
    }
    if (pub->prf == static_cast<uint8_t>(OCELOT_PRF_AES128_MMO)) {
        wire_flags |= kStreamWireFlagPrfAes128Mmo;
    }
    wire_flags |= (static_cast<uint32_t>(pub->schedule) << OCELOT_STREAM_WIRE_FLAG_SCHED_SHIFT);

    if (pub->max_cells == 0u || pub->max_cells > kMaxProvisionedCells) return OCELOT_INVALID_SIZE;
    if (pub->max_keys > 0x3FFFFFFFu || pub->max_diff > 0x3FFFFFFFu) return OCELOT_INVALID_SIZE;

    ProfileSpec spec{};
    if (!get_profile_spec_raw(wire_prof, spec)) return OCELOT_UNSUPPORTED_PROFILE;

    if (!is_valid_isa_raw(pub->isa)) return OCELOT_UNSUPPORTED_ISA;
    ocelot_status_t isa_st = OCELOT_OK;
    const OcelotKernelTable* kt = ocelot_resolve_kernels(static_cast<ocelot_isa_t>(pub->isa), &isa_st);
    if (!kt) return isa_st;

    out.profile        = wire_prof;
    out.flags          = wire_flags;
    out.isa_override   = pub->isa;
    out.key_bytes      = kb;
    out.max_keys       = pub->max_keys;
    out.max_cells      = pub->max_cells;
    out.max_diff       = pub->max_diff;
    out.peel_gate_x100 = pub->peel_gate_x100;
    memcpy(out.session_id, pub->session_id, 16u);
    if (pub->exporter_32) {
        out.exporter_bytes = 32u;
        memcpy(out.channel_exporter, pub->exporter_32, 32u);
    }
    if (pub->remote_commitment_32) {
        out.commitment_bytes = 32u;
        memcpy(out.remote_commitment, pub->remote_commitment_32, 32u);
    }

    if (spec_out) *spec_out = spec;
    if (kt_out) *kt_out = kt;
    return OCELOT_OK;
}

ocelot_status_t stream_compute_encoder_sizes(
    const InternalStreamConfig& icfg,
    const ProfileSpec& spec,
    uint32_t max_threads,
    size_t& ws_out,
    size_t& sc_out) noexcept;

ocelot_status_t stream_decoder_try_s3_escape_internal(ocelot_stream_decoder_t *decoder) noexcept;
ocelot_status_t stream_decoder_step_peel_internal(
    ocelot_stream_decoder_t *decoder, uint32_t pop_budget) noexcept;

ocelot_status_t stream_compute_decoder_sizes(
    const InternalStreamConfig& icfg,
    const ProfileSpec& spec,
    uint32_t max_threads,
    size_t& ws_out,
    size_t& sc_out) noexcept;

ocelot_status_t stream_frame_bytes_internal(
    uint32_t raw_profile,
    uint32_t wire_flags,
    uint32_t cell_start,
    uint32_t cell_count,
    size_t* bytes_out) noexcept;

/* Next power of two >= 2 * max_items (or 0 if max_items == 0), overflow-safe up to 2^31 */
static inline size_t ht_capacity_for(uint32_t max_items) noexcept {
    if (max_items == 0u) return 0u;
    size_t need = static_cast<size_t>(max_items) * 2u;
    if (need < 16u) need = 16u;
    size_t cap = 16u;
    while (cap < need) {
        if (cap > (SIZE_MAX >> 1)) return 0u;
        cap <<= 1;
    }
    return cap;
}

/* Per-instance 128-bit CSPRNG local hash salt generator (`src/core/ocelot_dispatch.cpp`) [C1] */
/* Overflow-free disjoint byte-span overlap check [P1-OC-2] */
__attribute__((always_inline)) static inline bool spans_overlap(
    const void* a,
    size_t a_len,
    const void* b,
    size_t b_len) noexcept {
    if (!a || !b || a_len == 0u || b_len == 0u) return false;
    const uintptr_t pa = reinterpret_cast<uintptr_t>(a);
    const uintptr_t pb = reinterpret_cast<uintptr_t>(b);
    if (pa < pb) return (pb - pa) < a_len;
    return (pa - pb) < b_len;
}

bool ocelot_next_local_hash_salt(
    uint64_t& out_k0,
    uint64_t& out_k1,
    const OcelotPrfCtx* fallback_prf = nullptr) noexcept;

static inline uint64_t core_rotl64_local(uint64_t x, unsigned r) noexcept {
    return (x << r) | (x >> (64u - r));
}

static inline void sipround_local(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
    v0 += v1; v1 = core_rotl64_local(v1, 13); v1 ^= v0; v0 = core_rotl64_local(v0, 32);
    v2 += v3; v3 = core_rotl64_local(v3, 16); v3 ^= v2;
    v0 += v3; v3 = core_rotl64_local(v3, 21); v3 ^= v0;
    v2 += v1; v1 = core_rotl64_local(v1, 17); v1 ^= v2; v2 = core_rotl64_local(v2, 32);
}

/* Non-invertible 128-bit-keyed fixed-width SipHash-1-3 for local open-addressed key tables [C1] */
__attribute__((always_inline)) static inline uint64_t hash_key_local(
    const uint8_t* key,
    uint32_t key_bytes,
    uint64_t k0,
    uint64_t k1) noexcept {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0 ^ (static_cast<uint64_t>(key_bytes) << 56);
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    if (key_bytes == 8u) {
        const uint64_t m0 = core_load_le64(key);
        v3 ^= m0; sipround_local(v0, v1, v2, v3); v0 ^= m0;
    } else if (key_bytes == 4u) {
        const uint64_t m0 = static_cast<uint64_t>(core_load_le32(key));
        v3 ^= m0; sipround_local(v0, v1, v2, v3); v0 ^= m0;
    } else if (key_bytes == 16u) {
        const uint64_t m0 = core_load_le64(key);
        const uint64_t m1 = core_load_le64(key + 8u);
        v3 ^= m0; sipround_local(v0, v1, v2, v3); v0 ^= m0;
        v3 ^= m1; sipround_local(v0, v1, v2, v3); v0 ^= m1;
    } else if (key_bytes == 32u) {
        const uint64_t m0 = core_load_le64(key);
        const uint64_t m1 = core_load_le64(key + 8u);
        const uint64_t m2 = core_load_le64(key + 16u);
        const uint64_t m3 = core_load_le64(key + 24u);
        v3 ^= m0; sipround_local(v0, v1, v2, v3); v0 ^= m0;
        v3 ^= m1; sipround_local(v0, v1, v2, v3); v0 ^= m1;
        v3 ^= m2; sipround_local(v0, v1, v2, v3); v0 ^= m2;
        v3 ^= m3; sipround_local(v0, v1, v2, v3); v0 ^= m3;
    }
    v2 ^= 0xFFULL;
    sipround_local(v0, v1, v2, v3);
    sipround_local(v0, v1, v2, v3);
    sipround_local(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

/* Open-addressed dense key set living entirely in caller arena (-1 = empty, -2 = tombstone) */
__attribute__((noinline)) static inline int32_t find_with_hash_sharded_static(
    const int32_t* slots,
    const uint8_t* key_store,
    uint32_t key_bytes,
    size_t slot_mask,
    size_t max_probe_seen,
    const uint8_t* key,
    uint64_t h) noexcept {
    const size_t smask = slot_mask >> 5u;
    const size_t sbase = static_cast<size_t>(h >> 59u) * (smask + 1u);
    size_t pos = sbase | (static_cast<size_t>(h) & smask);
    const size_t limit = (max_probe_seen < smask) ? max_probe_seen : smask;
    for (size_t probes = 0u; probes <= limit; ++probes) {
        const int32_t v = slots[pos];
        if (v == -1) return -1;
        if (v >= 0) {
            const uint8_t* cand = key_store + static_cast<size_t>(v) * key_bytes;
            if (memcmp(cand, key, key_bytes) == 0) return v;
        }
        pos = sbase | ((pos + 1u) & smask);
    }
    return -1;
}

template <bool AllowSharding = false>
struct ArenaKeySetBase {
    static constexpr size_t kMaxProbeLimit = 256u;
    static constexpr uint32_t kDefaultResaltAttempts = 4u;

    uint8_t* key_store;
    int32_t* slots;
    uint32_t max_keys;
    uint32_t num_keys;
    uint32_t tombstones;
    uint32_t key_bytes;
    size_t   slot_mask;
    uint64_t hash_salt_k0;
    uint64_t hash_salt_k1;
    size_t   max_probe_seen;
    size_t   probe_limit_override; /* 0 = kMaxProbeLimit (256); >0 = deterministic probe-cap test limit */
    uint32_t salt_epoch;           /* monotonic salt generation counter (never 0 once initialized) [P0-02] */
    bool     disable_resalt;       /* false (default) = up to 4 CSPRNG re-salt attempts on probe cap */
    bool     emergency_resalted;

    __attribute__((always_inline)) inline void bump_salt_epoch() noexcept {
        ++salt_epoch;
        if (salt_epoch == 0u) salt_epoch = 1u;
    }

    static constexpr size_t kShardedMaskMin = 16383u; /* cap >= 16,384 => 32 shards of >= 512 slots (overflow < 2^-142) */

    __attribute__((always_inline)) inline size_t shard_mask() const noexcept {
        if constexpr (AllowSharding) {
            return (slot_mask >= kShardedMaskMin) ? (slot_mask >> 5u) : slot_mask;
        } else {
            return slot_mask;
        }
    }

    __attribute__((always_inline)) inline void shard_bounds(uint64_t h, size_t& out_base, size_t& out_mask) const noexcept {
        if constexpr (AllowSharding) {
            if (slot_mask >= kShardedMaskMin) {
                out_mask = slot_mask >> 5u;
                out_base = static_cast<size_t>(h >> 59u) * (out_mask + 1u);
                return;
            }
        }
        (void)h;
        out_mask = slot_mask;
        out_base = 0u;
    }

    __attribute__((always_inline)) inline size_t effective_probe_limit() const noexcept {
        const size_t sm  = shard_mask();
        const size_t lim = (probe_limit_override > 0u) ? probe_limit_override : kMaxProbeLimit;
        return (lim < sm) ? lim : sm;
    }

    __attribute__((always_inline)) inline void reset_metadata_zero() noexcept {
        num_keys = 0u;
        tombstones = 0u;
        hash_salt_k0 = 0ULL;
        hash_salt_k1 = 0ULL;
        max_probe_seen = 0u;
        probe_limit_override = 0u;
        salt_epoch = 0u;
        disable_resalt = false;
        emergency_resalted = false;
    }

    __attribute__((always_inline)) inline void apply_salt(uint64_t k0, uint64_t k1) noexcept {
        hash_salt_k0 = k0;
        hash_salt_k1 = k1;
        max_probe_seen = 0u;
        probe_limit_override = 0u;
        disable_resalt = false;
        emergency_resalted = false;
        bump_salt_epoch();
    }

    __attribute__((always_inline)) inline bool init_random_salt(
        const OcelotPrfCtx* fallback_prf = nullptr) noexcept {
        uint64_t k0 = 0ULL, k1 = 0ULL;
        if (!ocelot_next_local_hash_salt(k0, k1, fallback_prf)) {
            return false;
        }
        apply_salt(k0, k1);
        return true;
    }

    __attribute__((always_inline)) inline void clear() noexcept {
        num_keys = 0u;
        tombstones = 0u;
        max_probe_seen = 0u;
        if (slots && slot_mask > 0u) {
            const size_t cap = slot_mask + 1u;
            for (size_t i = 0; i < cap; ++i) slots[i] = -1;
        }
    }

    __attribute__((always_inline)) inline bool reindex_try_salt(
        uint64_t try_k0,
        uint64_t try_k1,
        size_t max_steps,
        bool allow_unbounded) noexcept {
        if (!slots || slot_mask == 0u) {
            if (try_k0 != hash_salt_k0 || try_k1 != hash_salt_k1) {
                hash_salt_k0 = try_k0;
                hash_salt_k1 = try_k1;
                bump_salt_epoch();
            }
            tombstones = 0u;
            max_probe_seen = 0u;
            return true;
        }
        const size_t cap = slot_mask + 1u;
        for (size_t i = 0; i < cap; ++i) slots[i] = -1;
        size_t new_max_p = 0u;
        for (uint32_t idx = 0; idx < num_keys; ++idx) {
            const uint8_t* kp = key_store + static_cast<size_t>(idx) * key_bytes;
            const uint64_t h  = hash_key_local(kp, key_bytes, try_k0, try_k1);
            size_t sbase = 0u, smask = 0u;
            shard_bounds(h, sbase, smask);
            size_t pos = sbase | (static_cast<size_t>(h) & smask);
            size_t probes = 0u;
            while (slots[pos] >= 0) {
                if ((!allow_unbounded && ++probes > max_steps) || (allow_unbounded && ++probes > smask)) {
                    return false;
                }
                pos = sbase | ((pos + 1u) & smask);
            }
            if (probes > new_max_p) new_max_p = probes;
            slots[pos] = static_cast<int32_t>(idx);
        }
        if (try_k0 != hash_salt_k0 || try_k1 != hash_salt_k1) {
            hash_salt_k0 = try_k0;
            hash_salt_k1 = try_k1;
            bump_salt_epoch();
        }
        tombstones = 0u;
        max_probe_seen = new_max_p;
        return true;
    }

    /*
     * Rebuild slots[] across all retained keys 0 .. num_keys - 1 [P1-01]:
     *   1. Try current salt within `effective_probe_limit()`.
     *   2. If order changes (e.g. after swap-with-last erase) exceed the probe bound under the
     *      current salt, try up to `max_resalt_attempts` fresh CSPRNG salts (`bump_salt_epoch()`).
     *   3. If all bounded attempts fail (e.g. deterministic probe-cap test with `max_resalt_attempts == 0`),
     *      run a complete unbounded pass so `slots[]` is 100% guaranteed complete on EVERY exit path!
     */
    __attribute__((always_inline)) inline bool reindex_retained() noexcept {
        if (!slots || slot_mask == 0u) {
            tombstones = 0u;
            max_probe_seen = 0u;
            return true;
        }
        const size_t max_steps = effective_probe_limit();
        if (reindex_try_salt(hash_salt_k0, hash_salt_k1, max_steps, false)) {
            return true;
        }
        const uint32_t n_att = disable_resalt ? 0u : kDefaultResaltAttempts;
        for (uint32_t att = 0u; att < n_att; ++att) {
            uint64_t nk0 = 0ULL, nk1 = 0ULL;
            if (!ocelot_next_local_hash_salt(nk0, nk1)) break;
            if (reindex_try_salt(nk0, nk1, max_steps, false)) {
                emergency_resalted = true;
                return true;
            }
        }
        (void)reindex_try_salt(hash_salt_k0, hash_salt_k1, shard_mask(), true);
        return false;
    }

    __attribute__((always_inline)) inline uint64_t hash_of(const uint8_t* key) const noexcept {
        return hash_key_local(key, key_bytes, hash_salt_k0, hash_salt_k1);
    }

    __attribute__((always_inline)) inline int32_t find_with_hash(const uint8_t* key, uint64_t h) const noexcept {
        if (!slots || num_keys == 0u) return -1;
        if constexpr (AllowSharding) {
            if (slot_mask >= kShardedMaskMin) {
                return find_with_hash_sharded_static(slots, key_store, key_bytes, slot_mask, max_probe_seen, key, h);
            }
        }
        size_t pos = static_cast<size_t>(h) & slot_mask;
        const size_t limit = (max_probe_seen < slot_mask) ? max_probe_seen : slot_mask;
        for (size_t probes = 0u; probes <= limit; ++probes) {
            const int32_t v = slots[pos];
            if (v == -1) return -1;
            if (v >= 0) {
                const uint8_t* cand = key_store + static_cast<size_t>(v) * key_bytes;
                if (memcmp(cand, key, key_bytes) == 0) return v;
            }
            pos = (pos + 1u) & slot_mask;
        }
        return -1;
    }

    __attribute__((always_inline)) inline int32_t find(const uint8_t* key) const noexcept {
        if (!slots || num_keys == 0u) return -1;
        return find_with_hash(key, hash_of(key));
    }

    __attribute__((always_inline)) inline bool contains_with_hash(const uint8_t* key, uint64_t h) const noexcept {
        return find_with_hash(key, h) >= 0;
    }

    __attribute__((always_inline)) inline bool contains(const uint8_t* key) const noexcept {
        return find(key) >= 0;
    }

    __attribute__((always_inline)) inline ocelot_status_t insert_with_hash(
        const uint8_t* key,
        uint64_t h_init,
        uint32_t* out_idx = nullptr) noexcept {
        if (num_keys >= max_keys || !slots) return OCELOT_CAPACITY;
        const uint32_t entry_epoch = salt_epoch;
        const size_t max_steps = effective_probe_limit();
        if ((static_cast<size_t>(num_keys) + static_cast<size_t>(tombstones)) * 4u >= (slot_mask + 1u) * 3u &&
            tombstones > 0u) {
            if (!reindex_retained()) {
                return OCELOT_CORRUPT;
            }
        }
        const uint32_t total_attempts = 1u + (disable_resalt ? 0u : kDefaultResaltAttempts);
        for (uint32_t attempt = 0u; attempt < total_attempts; ++attempt) {
            const uint64_t h = (attempt == 0u && salt_epoch == entry_epoch) ? h_init : hash_of(key);
            size_t sbase = 0u, smask = 0u;
            shard_bounds(h, sbase, smask);
            size_t pos = sbase | (static_cast<size_t>(h) & smask);
            size_t first_tomb = SIZE_MAX;
            size_t tomb_probes = 0u;
            for (size_t probes = 0u;; ++probes) {
                const int32_t v = slots[pos];
                if (v == -1) {
                    const size_t dst_slot = (first_tomb != SIZE_MAX) ? first_tomb : pos;
                    const size_t placed_dist = (first_tomb != SIZE_MAX) ? tomb_probes : probes;
                    if (first_tomb != SIZE_MAX) --tombstones;
                    const uint32_t idx = num_keys++;
                    memcpy(key_store + static_cast<size_t>(idx) * key_bytes, key, key_bytes);
                    slots[dst_slot] = static_cast<int32_t>(idx);
                    if (placed_dist > max_probe_seen) max_probe_seen = placed_dist;
                    if (out_idx) *out_idx = idx;
                    return OCELOT_OK;
                }
                if (v == -2) {
                    if (first_tomb == SIZE_MAX) {
                        first_tomb = pos;
                        tomb_probes = probes;
                    } else if (probes >= max_probe_seen) {
                        --tombstones;
                        const uint32_t idx = num_keys++;
                        memcpy(key_store + static_cast<size_t>(idx) * key_bytes, key, key_bytes);
                        slots[first_tomb] = static_cast<int32_t>(idx);
                        if (tomb_probes > max_probe_seen) max_probe_seen = tomb_probes;
                        if (out_idx) *out_idx = idx;
                        return OCELOT_OK;
                    }
                } else {
                    const uint8_t* cand = key_store + static_cast<size_t>(v) * key_bytes;
                    if (memcmp(cand, key, key_bytes) == 0) return OCELOT_DUPLICATE_KEY;
                }
                if (probes >= max_steps) {
                    break;
                }
                pos = sbase | ((pos + 1u) & smask);
            }
            if (max_probe_seen > max_steps) {
                size_t dpos = sbase | ((pos + 1u) & smask);
                const size_t dlim = (max_probe_seen < smask) ? max_probe_seen : smask;
                for (size_t probes = max_steps + 1u; probes <= dlim; ++probes) {
                    const int32_t v = slots[dpos];
                    if (v == -1) break;
                    if (v >= 0) {
                        const uint8_t* cand = key_store + static_cast<size_t>(v) * key_bytes;
                        if (memcmp(cand, key, key_bytes) == 0) return OCELOT_DUPLICATE_KEY;
                    }
                    dpos = sbase | ((dpos + 1u) & smask);
                }
            }
            if (attempt + 1u < total_attempts) {
                uint64_t nk0 = 0ULL, nk1 = 0ULL;
                if (!ocelot_next_local_hash_salt(nk0, nk1)) break;
                emergency_resalted = true;
                if (reindex_try_salt(nk0, nk1, max_steps, false)) {
                    continue;
                }
                /* Restore complete index of existing keys before next attempt or failure return [P1-01] */
                (void)reindex_try_salt(hash_salt_k0, hash_salt_k1, shard_mask(), true);
            }
        }
        return OCELOT_CORRUPT;
    }

    __attribute__((always_inline)) inline ocelot_status_t insert(const uint8_t* key, uint32_t* out_idx = nullptr) noexcept {
        if (num_keys >= max_keys || !slots) return OCELOT_CAPACITY;
        /* Take one immutable stack snapshot so hash, dedup compare, and key_store copy see identical bytes [P2-02, N9] */
        uint8_t key_snap[32];
        memcpy(key_snap, key, key_bytes);
        return insert_with_hash(key_snap, hash_of(key_snap), out_idx);
    }

    __attribute__((always_inline)) inline ocelot_status_t erase(const uint8_t* key) noexcept {
        if (!slots || num_keys == 0u) return OCELOT_MISSING_KEY;
        uint8_t key_snap[32];
        memcpy(key_snap, key, key_bytes);
        const uint64_t h = hash_key_local(key_snap, key_bytes, hash_salt_k0, hash_salt_k1);
        size_t sbase = 0u, smask = 0u;
        shard_bounds(h, sbase, smask);
        size_t pos = sbase | (static_cast<size_t>(h) & smask);
        const size_t limit = (max_probe_seen < smask) ? max_probe_seen : smask;
        for (size_t probes = 0u; probes <= limit; ++probes) {
            const int32_t v = slots[pos];
            if (v == -1) return OCELOT_MISSING_KEY;
            if (v >= 0) {
                const uint8_t* cand = key_store + static_cast<size_t>(v) * key_bytes;
                if (memcmp(cand, key_snap, key_bytes) == 0) {
                    const uint32_t del_idx = static_cast<uint32_t>(v);
                    const uint32_t last_idx = num_keys - 1u;
                    slots[pos] = -2;
                    ++tombstones;
                    if (del_idx != last_idx) {
                        uint8_t* dst_k = key_store + static_cast<size_t>(del_idx) * key_bytes;
                        const uint8_t* last_k = key_store + static_cast<size_t>(last_idx) * key_bytes;
                        memcpy(dst_k, last_k, key_bytes);
                        const uint64_t lh = hash_key_local(dst_k, key_bytes, hash_salt_k0, hash_salt_k1);
                        size_t lbase = 0u, lmask = 0u;
                        shard_bounds(lh, lbase, lmask);
                        size_t lpos = lbase | (static_cast<size_t>(lh) & lmask);
                        for (size_t lp = 0u; lp <= lmask; ++lp) {
                            if (slots[lpos] == static_cast<int32_t>(last_idx)) {
                                slots[lpos] = static_cast<int32_t>(del_idx);
                                break;
                            }
                            lpos = lbase | ((lpos + 1u) & lmask);
                        }
                    }
                    --num_keys;
                    return OCELOT_OK;
                }
            }
            pos = sbase | ((pos + 1u) & smask);
        }
        return OCELOT_MISSING_KEY;
    }

    /*
     * Bounded chunked tail removal of [new_count .. num_keys) [Fable N1, R2-P2-01, P2-06]:
     *   - Intermediate 32-key pause chunks (`new_count > 0`, `!reached_final_target`) perform strictly
     *     O(chunk) reverse tombstoning (`idx = num_keys - 1`, `0` swap-with-last index shifts, preserving
     *     every surviving probe chain and dense index `0 .. num_keys - 1`).
     *   - Terminal `new_count == 0` executes one linear `O(slot_mask + 1)` (`<= 4 * max_diff` slots) `clear()`
     *     at the end of a full rewind, eliminating all tombstones; partial rewinds (`new_count > 0`) compact
     *     via `O(slot_mask + 1)` `reindex_retained()` at most once at `reached_final_target` if `(num_keys + tombstones) >= 75%`.
     */
    __attribute__((always_inline)) inline bool pop_back_tail(
        uint32_t new_count,
        bool reached_final_target) noexcept {
        if (num_keys <= new_count) return true;
        if (!slots || slot_mask == 0u || new_count == 0u) {
            num_keys = new_count;
            if (new_count == 0u) clear();
            return true;
        }
        while (num_keys > new_count) {
            const uint32_t last_idx = num_keys - 1u;
            const uint8_t* kp = key_store + static_cast<size_t>(last_idx) * key_bytes;
            const uint64_t lh = hash_key_local(kp, key_bytes, hash_salt_k0, hash_salt_k1);
            size_t lbase = 0u, lmask = 0u;
            shard_bounds(lh, lbase, lmask);
            size_t pos = lbase | (static_cast<size_t>(lh) & lmask);
            for (size_t probes = 0u; probes <= lmask; ++probes) {
                if (slots[pos] == static_cast<int32_t>(last_idx)) {
                    slots[pos] = -2;
                    ++tombstones;
                    break;
                }
                pos = lbase | ((pos + 1u) & lmask);
            }
            num_keys = last_idx;
        }
        if (reached_final_target && tombstones > 0u &&
            (static_cast<size_t>(num_keys) + static_cast<size_t>(tombstones)) * 4u >= (slot_mask + 1u) * 3u) {
            return reindex_retained();
        }
        return true;
    }
};

using ArenaKeySet        = ArenaKeySetBase<false>;
using ShardedArenaKeySet = ArenaKeySetBase<true>;

/* Continuation cursor for L1D 512-cell slab builder (`max_cells > 512`) */
struct alignas(64) SlabCursor {
    uint64_t prng_state;
    uint64_t prng_inc_odd;
    uint64_t words[8];         /* precomputed cell XOR words (wx0, upper limbs, s3, m1..m3) */
    uint32_t tag32_odd;
    uint32_t next_cell;
};

/* Whole-set 256-bit order-independent commitment accumulator (used when commitment_bytes == 32) */
void ocelot_commitment_accum_batch(
    const void* keys,
    size_t count,
    uint32_t key_bytes,
    int32_t sign,
    uint64_t io_commit[4]) noexcept;

/* Wire cell & frame serialization (`src/core/ocelot_wire.cpp`) */
void ocelot_pack_cells_to_wire(
    const ProfileSpec& spec,
    const uint8_t* src_ram_cells,
    uint32_t cell_count,
    uint8_t* dst_wire) noexcept;

void ocelot_unpack_and_accum_wire_cells(
    const ProfileSpec& spec,
    const uint8_t* src_wire,
    uint32_t cell_count,
    uint8_t* io_ram_cells) noexcept;

/* Packet-0 PinSketch capacity-32 GF(2^64) BCH solver (`src/core/ocelot_pinsketch.cpp`) */
bool ocelot_pinsketch_solve_d32(
    const OcelotKernelTable* kt,
    const uint64_t syndromes_odd[32],
    uint64_t out_roots[32],
    uint32_t& out_root_count) noexcept;

struct alignas(64) MtWorkerSlice {
    uint64_t    vtc_lo;
    uint64_t    vtc_hi;
    uint64_t    global_s3[4];
    uint64_t    pinsketch_odd[32];
    uint64_t    commit_acc[4];
    uint8_t*    cells;
    SlabCursor* cursors;
    uint32_t    completed;
};

static inline void mt_partition_slice(
    size_t n,
    uint32_t tid,
    uint32_t tcount,
    size_t& out_start,
    size_t& out_cnt) noexcept {
    const size_t base = n / static_cast<size_t>(tcount);
    const size_t rem = n % static_cast<size_t>(tcount);
    const size_t w = static_cast<size_t>(tid);
    const size_t extra = (w < rem) ? w : rem;
    out_start = w * base + extra;
    out_cnt = base + ((w < rem) ? 1u : 0u);
}

/* Shared sketch accumulation engine (`src/core/ocelot_slab_builder.cpp`) */
void ocelot_accum_keys_into_sketch(
    const OcelotPrfCtx* prf_ctx,
    const OcelotKernelTable* kt,
    const ProfileSpec& spec,
    uint32_t flags,
    uint32_t sched_id,
    uint32_t max_cells,
    const void* keys,
    size_t key_count,
    int32_t sign,
    uint8_t* io_cells,
    uint64_t& io_vtc_lo,
    uint64_t& io_vtc_hi,
    uint64_t io_global_s3[4],
    uint64_t io_pinsketch_odd[32],
    uint64_t io_commit[4],
    uint32_t commitment_bytes,
    SlabCursor* cursor_scratch64) noexcept;

} // namespace ocelot

struct alignas(64) ocelot_stream_encoder_t {
    ocelot::InternalStreamConfig      cfg;
    ocelot::OcelotPrfCtx              prf_ctx;
    const ocelot::OcelotKernelTable*  kt;
    ocelot::ProfileSpec               spec;
    uint32_t                          sched_id;
    size_t                            init_arena_bytes;
    size_t                            init_cell_arena_bytes;
    uint64_t                          vtc_lo;
    uint64_t                          vtc_hi;
    uint64_t                          global_s3[4];
    uint64_t                          pinsketch_odd[32];
    uint64_t                          commit_acc[4];
    uint8_t*                          cells;
    ocelot::SlabCursor*               cursor_scratch; /* 64 cursors in arena (8 KiB, 0 stack!) */
    ocelot::ArenaKeySet               key_set;
    /* Cold configuration / lifecycle fields kept at struct tail to preserve hot cacheline layout */
    ocelot_stream_config_t            pub_cfg;
    ocelot_exec_t                     bound_exec;
    ocelot_allocator_t                owned_alloc;
    bool                              owns_arena;
};

struct alignas(64) ocelot_stream_decoder_t {
    ocelot::InternalStreamConfig      cfg;
    ocelot::OcelotPrfCtx              prf_ctx;
    const ocelot::OcelotKernelTable*  kt;
    ocelot::ProfileSpec               spec;
    uint32_t                          sched_id;

    uint64_t                          diff_vtc_lo;
    uint64_t                          diff_vtc_hi;
    uint64_t                          diff_s3[4];
    uint64_t                          diff_pinsketch_odd[32];
    uint64_t                          local_commit[4];

    uint8_t*                          diff_cells;
    uint8_t*                          rx_bitmap;
    uint8_t*                          in_queue_bitmap;
    uint8_t*                          in_pair_bitmap;
    uint32_t*                         peel_queue;
    uint32_t*                         pair_queue;
    uint32_t                          q_head;
    uint32_t                          q_tail;
    uint32_t                          pq_head;
    uint32_t                          pq_tail;
    uint32_t                          q_cap;          /* power-of-2 >= max_cells + 1 */
    uint32_t                          rx_cell_count;
    uint32_t                          max_rx_cell_plus1;

    ocelot::SlabCursor*               cursor_scratch; /* 64 cursors in arena */
    ocelot::ShardedArenaKeySet        local_set;
    ocelot::ArenaKeySet               peeled_set;
    int8_t*                           peeled_signs;   /* +1 = only_remote (A\B), -1 = only_local (B\A) */

    uint8_t*                          final_only_remote;
    uint8_t*                          final_only_local;
    uint32_t                          final_remote_count;
    uint32_t                          final_local_count;

    uint32_t                          init_max_cells;
    uint32_t                          init_max_diff;
    size_t                            init_arena_bytes;
    size_t                            init_cell_arena_bytes;

    uint32_t                          pair_peels_applied;
    uint32_t                          first_pair_cell;
    uint32_t                          banned_pair_cell;
    uint32_t                          last_undo_rx_cells;
    uint32_t                          max_peeled_seen;
    uint32_t                          frames_since_progress;

    uint32_t                          recovery_bad_cell;
    uint32_t                          recovery_pure_singletons;
    uint32_t                          recovery_cursor;
    uint8_t                           recovery_phase;
    bool                              recovery_pre_corrupt;
    bool                              recovery_saw_corrupt;
    bool                              recovery_saw_capacity;
    bool                              needs_requeue_on_rx;
    bool                              last_vtc_commit_mismatch;
    bool                              first_pair_may_be_phantom;
    bool                              saw_unverified_vanish;
    bool                              saw_tentative_vanish;
    bool                              anchor_received;
    bool                              peel_started;
    bool                              reconciled;
    bool                              capacity_exceeded;
    bool                              gate_awake;
    bool                              stateful_pinsketch_tried;
    bool                              s3_escape_failed;
    uint32_t                          gate_adj_cursor;
    uint32_t                          gate_threshold_x100;
    uint64_t                          local_keys_ingested;
    uint64_t                          gate_adj_energy_lo;
    uint64_t                          gate_adj_energy_hi;
    /* Cold configuration / lifecycle fields kept at struct tail to preserve hot cacheline layout */
    ocelot_stream_config_t            pub_cfg;
    ocelot_exec_t                     bound_exec;
    ocelot_allocator_t                owned_alloc;
    uint64_t                          anchor_remote_vtc_lo;
    uint64_t                          anchor_remote_vtc_hi;
    bool                              owns_arena;
};
#if INTPTR_MAX == INT64_MAX
static_assert(sizeof(ocelot_stream_decoder_t) <= 1728u, "ocelot_stream_decoder_t must remain <= 1728 B");
#endif

#endif /* OCELOT_CORE_INTERNAL_HPP */
