/*
 * Ocelot Deterministic Pure-Integer Scale-Free Skip Samplers (0 Floating-Point Ops!)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Implements 4 wire-deterministic scale-free pure-integer schedules:
 *   - kSchedBeta150  (PAIR3 default): 1.0 KiB monotonic Q24*Q15 clz64 table (beta=1.50, c=1.0)
 *   - kSchedBeta120  (OCELOT_STREAM_SCHED_BETA_120): 1.0 KiB monotonic Q24*Q15 clz64 table (beta=1.20, c=1.0)
 *   - kSchedBeta162  (SINGLETON default / OCELOT_STREAM_SCHED_BETA_162): 1.0 KiB monotonic Q24*Q15 clz64 table (beta=1.62, c=1.5)
 *   - kSchedHarmonic (OCELOT_STREAM_SCHED_HARMONIC): exact Yang 128-bit isqrt bracket F(k) = (k + 1)(k + 2)
 */

#ifndef OCELOT_CORE_SAMPLER_HPP
#define OCELOT_CORE_SAMPLER_HPP

#include <stddef.h>
#include <stdint.h>
#include "ocelot.h"
#include "../internal/ocelot_q24_tables.hpp"

namespace ocelot {

/* Internal serialized wire profile IDs (preserved for exact wire compatibility & Itanium mangling) */
enum ocelot_stream_profile_t : int {
    OCELOT_STREAM_PROFILE_PAIR3_21B     = 0x01,
    OCELOT_STREAM_PROFILE_PAIR3_20B     = 0x02,
    OCELOT_STREAM_PROFILE_PAIR3_24B     = 0x03,
    OCELOT_STREAM_PROFILE_SINGLETON_13B = 0x04,
    OCELOT_STREAM_PROFILE_SINGLETON_16B = 0x05,
    OCELOT_STREAM_PROFILE_KEY128_24B    = 0x11,
    OCELOT_STREAM_PROFILE_KEY128_PAIR3  = 0x12,
    OCELOT_STREAM_PROFILE_KEY256_40B    = 0x21,
    OCELOT_STREAM_PROFILE_KEY256_PAIR3  = 0x22,
};

static constexpr uint32_t kStreamWireFlagS3Escape     = OCELOT_STREAM_WIRE_FLAG_S3_ESCAPE;
static constexpr uint32_t kStreamWireFlagPinsketchD32 = OCELOT_STREAM_WIRE_FLAG_PINSKETCH_D32;
static constexpr uint32_t kStreamWireFlagPrfAes128Mmo = OCELOT_STREAM_WIRE_FLAG_PRF_AES128_MMO;
static constexpr uint32_t kStreamWireSchedMask        = OCELOT_STREAM_WIRE_FLAG_SCHED_MASK;
static constexpr uint32_t kStreamWireSchedAuto        = 0x00u;
static constexpr uint32_t kStreamWireSchedBeta120     = 0x10u;
static constexpr uint32_t kStreamWireSchedBeta162     = 0x20u;
static constexpr uint32_t kStreamWireSchedHarmonic    = 0x30u;

static inline bool core_profile_is_pair3_raw(uint32_t p) noexcept {
    return p == static_cast<uint32_t>(OCELOT_STREAM_PROFILE_PAIR3_21B) ||
           p == static_cast<uint32_t>(OCELOT_STREAM_PROFILE_PAIR3_20B) ||
           p == static_cast<uint32_t>(OCELOT_STREAM_PROFILE_PAIR3_24B) ||
           p == static_cast<uint32_t>(OCELOT_STREAM_PROFILE_KEY128_PAIR3) ||
           p == static_cast<uint32_t>(OCELOT_STREAM_PROFILE_KEY256_PAIR3);
}

static inline uint32_t ocelot_resolve_schedule(ocelot_stream_profile_t profile, uint32_t flags) noexcept {
    const uint32_t sel = flags & kStreamWireSchedMask;
    if (sel == kStreamWireSchedBeta120) return kSchedBeta120;
    if (sel == kStreamWireSchedBeta162) return kSchedBeta162;
    if (sel == kStreamWireSchedHarmonic) return kSchedHarmonic;
    return core_profile_is_pair3_raw(static_cast<uint32_t>(profile)) ? kSchedBeta150 : kSchedBeta162;
}

/* Exact 128-by-64 unsigned division given strict precondition hi < d (quotient fits in uint64_t) */
static inline uint64_t div128_by_64(uint64_t hi, uint64_t lo, uint64_t d) noexcept {
#if defined(__SIZEOF_INT128__) && !defined(__aarch64__) && !defined(_M_ARM64)
    const __uint128_t num = (static_cast<__uint128_t>(hi) << 64) | static_cast<__uint128_t>(lo);
    return static_cast<uint64_t>(num / static_cast<__uint128_t>(d));
#elif defined(__aarch64__) || defined(_M_ARM64)
    /* Inline normalized base-2^32 2-by-1 division (avoids out-of-line libgcc __udivti3 call on ARM64;
     * uses a single 64/32 hardware udiv whenever quotient < 2^32, i.e., un1 < vn1). */
    const uint32_t s = clz64_gpr(d);
    const uint64_t dn = d << s;
    const uint64_t un1 = (s == 0u) ? hi : ((hi << s) | (lo >> (64u - s)));
    const uint64_t un0 = lo << s;

    const uint64_t vn1 = dn >> 32;
    const uint64_t vn0 = dn & 0xFFFFFFFFULL;
    const uint64_t un0_hi = un0 >> 32;
    const uint64_t un0_lo = un0 & 0xFFFFFFFFULL;

    uint64_t q1 = 0ULL;
    uint64_t un21 = (un1 << 32) | un0_hi;
    if (__builtin_expect(un1 >= vn1, 0)) {
        q1 = un1 / vn1;
        uint64_t rhat = un1 - q1 * vn1;
        while (q1 >= (1ULL << 32) || q1 * vn0 > (rhat << 32) + un0_hi) {
            --q1;
            rhat += vn1;
            if (rhat >= (1ULL << 32)) break;
        }
        un21 = (un1 << 32) + un0_hi - q1 * dn;
    }

    uint64_t q0 = un21 / vn1;
    uint64_t rhat0 = un21 - q0 * vn1;
    while (q0 >= (1ULL << 32) || q0 * vn0 > (rhat0 << 32) + un0_lo) {
        --q0;
        rhat0 += vn1;
        if (rhat0 >= (1ULL << 32)) break;
    }
    return (q1 << 32) | q0;
#else
    uint64_t q = 0ULL;
    uint64_t rem = hi;
    for (int bit = 63; bit >= 0; --bit) {
        const uint64_t carry = rem >> 63;
        rem = (rem << 1) | ((lo >> bit) & 1ULL);
        if (carry || rem >= d) {
            rem -= d;
            q |= (1ULL << bit);
        }
    }
    return q;
#endif
}

struct IsqrtSeedTable {
    uint16_t tbl[192];
};

consteval IsqrtSeedTable make_isqrt_seed_table() noexcept {
    IsqrtSeedTable t{};
    for (uint32_t i = 0; i < 192u; ++i) {
        const uint32_t mid4 = (2u * (64u + i) + 1u) * 512u;
        uint32_t r2 = 256u;
        while ((r2 + 1u) * (r2 + 1u) <= mid4) ++r2;
        t.tbl[i] = static_cast<uint16_t>((r2 + 1u) >> 1);
    }
    return t;
}

extern const IsqrtSeedTable kIsqrtSeedTable;

/* Exact floor(sqrt(x)) for 64-bit unsigned integer x (0 udivs for x < 65536, 1 for x < 2^30, 2 otherwise) */
static inline uint64_t isqrt64(uint64_t x) noexcept {
    if (x < 2ULL) return x;
    const uint32_t lz = clz64_gpr(x) & ~1u;
    const uint32_t top8 = static_cast<uint32_t>((x << lz) >> 56);
    const uint32_t half_shift = (64u - lz) >> 1;
    const uint64_t seed = kIsqrtSeedTable.tbl[top8 - 64u];
    if (half_shift <= 8u) {
        uint64_t r = (seed >> (8u - half_shift)) + 1ULL;
        while (r * r > x) --r;
        return r;
    }
    uint64_t r = seed << (half_shift - 8u);
    r = (r + x / r) >> 1;
    if (half_shift > 15u) {
        r = (r + x / r) >> 1;
        if (r > 0xFFFFFFFFULL) r = 0xFFFFFFFFULL;
    }
    if (r * r > x) --r;
    return r;
}

static inline uint64_t mul_hi64(uint64_t a, uint64_t b) noexcept {
    uint64_t hi = 0ULL, lo = 0ULL;
    mul64x64_128(a, b, hi, lo);
    return hi;
}

/* Advance from hit cell `idx` to the next hit cell in (idx, OCELOT_MAX_CELL], or OCELOT_CELL_END */
static inline uint32_t ocelot_next_cell(uint32_t idx, uint64_t u_rand, uint32_t sched_id) noexcept {
    if (idx >= OCELOT_MAX_CELL || u_rand == 0ULL) return OCELOT_CELL_END;
    switch (sched_id) {
        case kSchedBeta150:
            return next_cell_q24(idx, u_rand, kSchedE_Beta150Est, kSchedM_Beta150Est, 2u);
        case kSchedBeta120:
            return next_cell_q24(idx, u_rand, kSchedE_Beta120, kSchedM_Beta120, 2u);
        case kSchedBeta162:
            return next_cell_q24(idx, u_rand, kSchedE_Beta162, kSchedM_Beta162, 3u);
        case kSchedHarmonic:
        default: {
            const uint64_t fi = static_cast<uint64_t>(idx + 1u) * static_cast<uint64_t>(idx + 2u);
            if (idx < 4095u) {
                const uint64_t f_nxt = static_cast<uint64_t>(idx + 2u) * static_cast<uint64_t>(idx + 3u);
                if (mul_hi64(u_rand, f_nxt) >= fi) return idx + 1u;
            }
            if (u_rand < fi) return OCELOT_CELL_END;
            const uint64_t q = div128_by_64(fi - 1ULL, ~uint64_t(0), u_rand);
            /* Exact upper bracket F(OCELOT_MAX_CELL) = (2^32 - 1) * 2^32 = 0xFFFFFFFF00000000 (`kSamplerMaxM`) */
            const uint64_t f_max = (static_cast<uint64_t>(OCELOT_MAX_CELL) + 1ULL) << 32;
            if (q >= f_max) return OCELOT_CELL_END;
            const uint64_t s = isqrt64(q);
            /* Even when s == 0xFFFFFFFF, s * (s + 1) == 0xFFFFFFFF00000000 fits in uint64_t and > q */
            const uint64_t j = (s * (s + 1ULL) <= q) ? s : (s - 1ULL);
            if (j > static_cast<uint64_t>(OCELOT_MAX_CELL)) return OCELOT_CELL_END;
            return (j <= static_cast<uint64_t>(idx)) ? (idx + 1u) : static_cast<uint32_t>(j);
        }
    }
}

/* Bounded next-cell advance for sketch builders that terminate as soon as next_cell >= max_cells.
 * For kSchedHarmonic, harmonic_f_end = uint64_t(max_cells) * uint64_t(max_cells + 1u), allowing an
 * exact 1-umulh exit check (`mul_hi64(u_rand, harmonic_f_end) < fi <=> q >= harmonic_f_end <=> j >= max_cells`). */
static inline uint32_t ocelot_next_cell_bounded(
    uint32_t idx,
    uint64_t u_rand,
    uint32_t sched_id,
    uint32_t max_cells,
    uint64_t harmonic_f_end) noexcept {
    if (sched_id != kSchedHarmonic) {
        return ocelot_next_cell(idx, u_rand, sched_id);
    }
    if (idx + 1u >= max_cells || idx >= OCELOT_MAX_CELL || u_rand == 0ULL) return OCELOT_CELL_END;
    const uint64_t fi = static_cast<uint64_t>(idx + 1u) * static_cast<uint64_t>(idx + 2u);
    if (idx < 4095u) {
        const uint64_t f_nxt = static_cast<uint64_t>(idx + 2u) * static_cast<uint64_t>(idx + 3u);
        if (mul_hi64(u_rand, f_nxt) >= fi) return idx + 1u;
        if (idx < 128u && idx + 2u < max_cells) {
            const uint64_t f_nxt2 = static_cast<uint64_t>(idx + 3u) * static_cast<uint64_t>(idx + 4u);
            if (mul_hi64(u_rand, f_nxt2) >= fi) return idx + 2u;
        }
    }
    if (mul_hi64(u_rand, harmonic_f_end) < fi) return OCELOT_CELL_END;
    const uint64_t q = div128_by_64(fi - 1ULL, ~uint64_t(0), u_rand);
    const uint64_t s = isqrt64(q);
    const uint64_t j = (s * (s + 1ULL) <= q) ? s : (s - 1ULL);
    return (j <= static_cast<uint64_t>(idx)) ? (idx + 1u) : static_cast<uint32_t>(j);
}

/* Exact self-membership purity check: returns true iff item with (prng_lo, prng_hi_odd) hits target_cell */
static inline bool ocelot_item_hits_cell(
    uint64_t prng_lo,
    uint64_t prng_hi_odd,
    uint32_t target_cell,
    uint32_t sched_id) noexcept {
    if (target_cell == 0u) return true;
    uint64_t st = prng_lo;
    const uint64_t inc = prng_hi_odd | 1ULL;
    uint32_t idx = 0u;
    while (idx < target_cell) {
        const uint64_t u = splitmix64_step_one(st, inc);
        idx = ocelot_next_cell(idx, u, sched_id);
    }
    return idx == target_cell;
}

} // namespace ocelot

#endif /* OCELOT_CORE_SAMPLER_HPP */
