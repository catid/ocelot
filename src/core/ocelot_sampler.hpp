/*
 * Ocelot Deterministic Pure-Integer Scale-Free Skip Samplers (0 Floating-Point Ops!)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Implements 4 wire-deterministic scale-free pure-integer schedules:
 *   - kSchedBeta150  (PAIR3 default): 1.0 KiB monotonic Q24*Q15 clz64 table (beta=1.50, c=1.0)
 *   - kSchedBeta120  (OCELOT_SCHED_BETA_120): 1.0 KiB monotonic Q24*Q15 clz64 table (beta=1.20, c=1.0)
 *   - kSchedBeta162  (SINGLETON default / OCELOT_SCHED_BETA_162): 1.0 KiB monotonic Q24*Q15 clz64 table (beta=1.62, c=1.5)
 *   - kSchedHarmonic (OCELOT_SCHED_HARMONIC): exact Yang 128-bit isqrt bracket F(k) = (k + 1)(k + 2)
 */

#ifndef OCELOT_CORE_SAMPLER_HPP
#define OCELOT_CORE_SAMPLER_HPP

#include <stddef.h>
#include <stdint.h>
#include "ocelot.h"
#include "../internal/ocelot_q24_tables.hpp"

namespace ocelot {

static inline bool core_profile_is_pair3(ocelot_profile_t p) noexcept {
    return p == OCELOT_PROFILE_PAIR3_21B ||
           p == OCELOT_PROFILE_PAIR3_20B ||
           p == OCELOT_PROFILE_PAIR3_24B ||
           p == OCELOT_PROFILE_KEY128_PAIR3 ||
           p == OCELOT_PROFILE_KEY256_PAIR3;
}

static inline uint32_t ocelot_resolve_schedule(ocelot_profile_t profile, uint32_t flags) noexcept {
    const uint32_t sel = flags & OCELOT_FLAG_SCHED_MASK;
    if (sel == OCELOT_SCHED_BETA_120) return kSchedBeta120;
    if (sel == OCELOT_SCHED_BETA_162) return kSchedBeta162;
    if (sel == OCELOT_SCHED_HARMONIC) return kSchedHarmonic;
    return core_profile_is_pair3(profile) ? kSchedBeta150 : kSchedBeta162;
}

/* Exact 128-by-64 unsigned division given strict precondition hi < d (quotient fits in uint64_t) */
static inline uint64_t div128_by_64(uint64_t hi, uint64_t lo, uint64_t d) noexcept {
#if defined(__SIZEOF_INT128__)
    const __uint128_t num = (static_cast<__uint128_t>(hi) << 64) | static_cast<__uint128_t>(lo);
    return static_cast<uint64_t>(num / static_cast<__uint128_t>(d));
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

/* Exact floor(sqrt(x)) for 64-bit unsigned integer x */
static inline uint64_t isqrt64(uint64_t x) noexcept {
    if (x < 2ULL) return x;
    const uint32_t shift = ((63u - clz64_gpr(x)) >> 1) + 1u;
    uint64_t r = 1ULL << shift;
    uint64_t r1 = (r + x / r) >> 1;
    while (r1 < r) {
        r = r1;
        r1 = (r + x / r) >> 1;
    }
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
#if defined(__APPLE__) && defined(__aarch64__)
            /* Rounding u down to its high word times 2^32 gives an upper
             * bound on the quotient with one native divide. For idx < 65535
             * even the largest bound is below F(OCELOT_MAX_CELL). Accept
             * only if j*(j+1)*u < fi*2^64 with the original, full-width u. */
            if (idx < 65535u && (u_rand >> 32) != 0u) {
                const uint64_t upper = ((fi << 32) - 1u) / (u_rand >> 32);
                const uint64_t root = isqrt64(upper);
                const uint64_t j = (root * (root + 1u) <= upper) ? root : root - 1u;
                if (mul_hi64(u_rand, j * (j + 1u)) < fi) return static_cast<uint32_t>(j);
            }
#endif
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
