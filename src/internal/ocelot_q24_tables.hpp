/*
 * Ocelot Pure-Integer Q24*Q15 Skip-Sampler Tables & Scalar Oracle
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Single source of truth shared between `src/core/ocelot_sampler.hpp` and
 * isolated per-ISA SIMD kernel TUs. Pure POD `.rodata` tables (0 SIMD headers,
 * 0 STL, 0 `.init_array`, 0 floating-point).
 */

#ifndef OCELOT_INTERNAL_Q24_TABLES_HPP
#define OCELOT_INTERNAL_Q24_TABLES_HPP

#include <stddef.h>
#include <stdint.h>
#include "ocelot_portability.hpp"
#include "ocelot.h"

namespace ocelot {

enum OcelotSchedId : uint32_t {
    kSchedBeta150  = 0u,
    kSchedBeta120  = 1u,
    kSchedBeta162  = 2u,
    kSchedHarmonic = 3u
};

struct Q24M64Table {
    alignas(64) uint64_t tbl[256];
};

consteval Q24M64Table make_q24_m64_table(const uint16_t src[256]) {
    Q24M64Table out{};
    for (unsigned i = 0; i < 256u; ++i) {
        out.tbl[i] = static_cast<uint64_t>(src[i]);
    }
    return out;
}

alignas(64) extern const uint64_t kSchedE_Beta120[64];
alignas(64) extern const uint16_t kSchedM_Beta120[256];
alignas(64) extern const uint64_t kSchedE_Beta162[64];
alignas(64) extern const uint16_t kSchedM_Beta162[256];
alignas(64) extern const uint64_t kSchedE_Beta150Est[64];
alignas(64) extern const uint16_t kSchedM_Beta150Est[256];

extern const Q24M64Table kSchedM64_Beta150;
extern const Q24M64Table kSchedM64_Beta120;
extern const Q24M64Table kSchedM64_Beta162;

struct Q24SchedSpec {
    const uint64_t* E64;
    const uint16_t* M16;
    const uint64_t* M64;
    uint32_t        two_c;
};

#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_Q24_FORCE_INLINE __attribute__((always_inline)) inline
#elif defined(_MSC_VER)
#  define OCELOT_Q24_FORCE_INLINE __forceinline
#else
#  define OCELOT_Q24_FORCE_INLINE inline
#endif

static OCELOT_Q24_FORCE_INLINE Q24SchedSpec q24_sched_spec(uint32_t sched_id) noexcept {
    if (sched_id == kSchedBeta120) {
        return {kSchedE_Beta120, kSchedM_Beta120, kSchedM64_Beta120.tbl, 2u};
    }
    if (sched_id == kSchedBeta162) {
        return {kSchedE_Beta162, kSchedM_Beta162, kSchedM64_Beta162.tbl, 3u};
    }
    return {kSchedE_Beta150Est, kSchedM_Beta150Est, kSchedM64_Beta150.tbl, 2u};
}

/* Pure GPR branchless clz64 (u must be != 0) */
static OCELOT_Q24_FORCE_INLINE uint32_t clz64_gpr(uint64_t x) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    return static_cast<uint32_t>(__builtin_clzll(x));
#else
    uint32_t n = 0u;
    if ((x >> 32) == 0ULL) { n += 32u; x <<= 32; }
    if ((x >> 48) == 0ULL) { n += 16u; x <<= 16; }
    if ((x >> 56) == 0ULL) { n += 8u;  x <<= 8;  }
    if ((x >> 60) == 0ULL) { n += 4u;  x <<= 4;  }
    if ((x >> 62) == 0ULL) { n += 2u;  x <<= 2;  }
    if ((x >> 63) == 0ULL) { n += 1u; }
    return n;
#endif
}

/* Portable 64x64 -> 128-bit unsigned multiply */
static OCELOT_Q24_FORCE_INLINE void mul64x64_128(uint64_t a, uint64_t b, uint64_t& out_hi, uint64_t& out_lo) noexcept {
#if defined(__SIZEOF_INT128__) && !defined(__wasm32__)
    const __uint128_t p = static_cast<__uint128_t>(a) * static_cast<__uint128_t>(b);
    out_lo = static_cast<uint64_t>(p);
    out_hi = static_cast<uint64_t>(p >> 64);
#else
    const uint64_t a0 = a & 0xFFFFFFFFULL, a1 = a >> 32;
    const uint64_t b0 = b & 0xFFFFFFFFULL, b1 = b >> 32;
    const uint64_t p00 = a0 * b0;
    const uint64_t p01 = a0 * b1;
    const uint64_t p10 = a1 * b0;
    const uint64_t p11 = a1 * b1;
    const uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFULL) + (p10 & 0xFFFFFFFFULL);
    out_lo = (p00 & 0xFFFFFFFFULL) | (mid << 32);
    out_hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
#endif
}

static OCELOT_Q24_FORCE_INLINE uint32_t next_cell_q24(
    uint32_t idx,
    uint64_t u_rand,
    const uint64_t E[64],
    const uint16_t M[256],
    uint32_t two_c) noexcept {
    if (u_rand == 0ULL || idx >= OCELOT_MAX_CELL) return OCELOT_CELL_END;
    const uint32_t e = clz64_gpr(u_rand);
    const uint32_t m = static_cast<uint32_t>(((u_rand << e) >> 55) & 0xFFULL);
    uint64_t inv_u_q24 = 0ULL;
    if (__builtin_expect(e < 28u, 1)) {
        inv_u_q24 = (E[e] * static_cast<uint64_t>(M[m])) >> 15;
    } else {
        uint64_t inv_hi = 0ULL, inv_lo = 0ULL;
        mul64x64_128(E[e], static_cast<uint64_t>(M[m]), inv_hi, inv_lo);
        if ((inv_hi >> 15) != 0ULL) return OCELOT_CELL_END;
        inv_u_q24 = (inv_hi << 49) | (inv_lo >> 15);
    }
    uint64_t step = 1ULL;
    if (inv_u_q24 > (1ULL << 24)) {
        const uint64_t fac = inv_u_q24 - (1ULL << 24);
        const uint64_t two_i_c = 2ULL * static_cast<uint64_t>(idx) + static_cast<uint64_t>(two_c);
        uint64_t p_hi, p_lo;
        mul64x64_128(two_i_c, fac, p_hi, p_lo);
        if ((p_hi >> 25) != 0ULL) return OCELOT_CELL_END;
        const uint64_t add = (p_hi << 39) | (p_lo >> 25);
        if (add >= static_cast<uint64_t>(OCELOT_MAX_CELL - idx)) return OCELOT_CELL_END;
        step = add + 1ULL;
    }
    const uint64_t rem = static_cast<uint64_t>(OCELOT_MAX_CELL - idx);
    if (step > rem) return OCELOT_CELL_END;
    return idx + static_cast<uint32_t>(step);
}

/* Direct scatter & peeling prefix fastpath: for e < 16 all three schedules have
 * 2^24 <= E[e] < 2^37 and 2^15 <= M[m] < 2^16. Thus inv is in [2^24, 2^38),
 * and (2*idx + two_c)*inv < 2^55 for idx < 32768. Folding idx+1 into the
 * numerator after Q15 truncation preserves both rounding steps bit-for-bit. */
static OCELOT_Q24_FORCE_INLINE uint32_t next_cell_q24_small(
    uint32_t idx, uint64_t u, const Q24SchedSpec& sched) noexcept {
    if (__builtin_expect(u >= (1ULL << 48) && idx < 32768u, 1)) {
        const uint32_t e = clz64_gpr(u);
        const uint32_t m = static_cast<uint32_t>((u << e) >> 55) & 255u;
        const uint64_t inv = (sched.E64[e] * sched.M16[m]) >> 15;
        const uint64_t bias = static_cast<uint64_t>(sched.two_c - 2u) << 24;
        return static_cast<uint32_t>(((2ULL * idx + sched.two_c) * inv - bias) >> 25);
    }
    return next_cell_q24(idx, u, sched.E64, sched.M16, sched.two_c);
}

static OCELOT_Q24_FORCE_INLINE uint64_t splitmix64_step_one(uint64_t& io_state, uint64_t inc_odd) noexcept {
    const uint64_t s = io_state + inc_odd;
    io_state = s;
    uint64_t z = (s ^ (s >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

#undef OCELOT_Q24_FORCE_INLINE

} // namespace ocelot

#endif /* OCELOT_INTERNAL_Q24_TABLES_HPP */
