/*
 * Ocelot Deterministic Pure-Integer Scale-Free Skip Samplers (0 Floating-Point Ops!)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Implements 4 wire-deterministic scale-free schedules:
 *   - kSchedBeta150  (PAIR3 default): exact integer F(k) = floor(sqrt(4096 * (k + 1)^3))
 *   - kSchedBeta120  (OCELOT_SCHED_BETA_120): 1.0 KiB Q24*Q15 clz64 table (beta=1.20, c=1.0)
 *   - kSchedBeta162  (SINGLETON default / OCELOT_SCHED_BETA_162): 1.0 KiB Q24*Q15 clz64 table (beta=1.62, c=1.5)
 *   - kSchedHarmonic (OCELOT_SCHED_HARMONIC): exact Yang 128-bit isqrt bracket F(k) = (k + 1)(k + 2)
 */

#ifndef OCELOT_CORE_SAMPLER_HPP
#define OCELOT_CORE_SAMPLER_HPP

#include <stddef.h>
#include <stdint.h>
#include "ocelot.h"

namespace ocelot {

enum OcelotSchedId : uint32_t {
    kSchedBeta150  = 0u,
    kSchedBeta120  = 1u,
    kSchedBeta162  = 2u,
    kSchedHarmonic = 3u
};

alignas(64) inline constexpr uint64_t kSchedE_Beta120[64] = {
    0x0000000001000000ULL, 0x0000000001C823E0ULL, 0x00000000032CBFD5ULL, 0x0000000005A8279AULL,
    0x000000000A14517DULL, 0x0000000011F59AC4ULL, 0x0000000020000000ULL, 0x0000000039047C0FULL,
    0x000000006597FA95ULL, 0x00000000B504F334ULL, 0x00000001428A2F99ULL, 0x000000023EB35879ULL,
    0x0000000400000000ULL, 0x00000007208F81D4ULL, 0x0000000CB2FF529FULL, 0x00000016A09E667FULL,
    0x000000285145F31BULL, 0x00000047D66B0F1FULL, 0x0000008000000000ULL, 0x000000E411F03A76ULL,
    0x000001965FEA53D7ULL, 0x000002D413CCCFE7ULL, 0x0000050A28BE635DULL, 0x000008FACD61E3EBULL,
    0x0000100000000000ULL, 0x00001C823E074EC1ULL, 0x000032CBFD4A7ADDULL, 0x00005A827999FCEFULL,
    0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL,
    0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL,
    0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL,
    0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL,
    0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL,
    0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL,
    0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL,
    0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL,
    0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL
};
alignas(64) inline constexpr uint16_t kSchedM_Beta120[256] = {
    58291u, 58102u, 57915u, 57729u, 57544u, 57361u, 57179u, 56998u, 56818u, 56640u, 56463u, 56287u, 56112u, 55938u, 55766u, 55595u,
    55425u, 55256u, 55088u, 54921u, 54756u, 54591u, 54428u, 54265u, 54104u, 53944u, 53785u, 53627u, 53470u, 53313u, 53158u, 53004u,
    52851u, 52699u, 52548u, 52397u, 52248u, 52100u, 51952u, 51806u, 51660u, 51515u, 51371u, 51228u, 51086u, 50945u, 50805u, 50665u,
    50526u, 50389u, 50252u, 50115u, 49980u, 49845u, 49712u, 49578u, 49446u, 49315u, 49184u, 49054u, 48925u, 48796u, 48669u, 48542u,
    48416u, 48290u, 48165u, 48041u, 47918u, 47795u, 47673u, 47552u, 47431u, 47311u, 47192u, 47073u, 46955u, 46838u, 46721u, 46605u,
    46489u, 46375u, 46260u, 46147u, 46034u, 45921u, 45810u, 45699u, 45588u, 45478u, 45369u, 45260u, 45152u, 45044u, 44937u, 44830u,
    44724u, 44619u, 44514u, 44409u, 44306u, 44202u, 44100u, 43997u, 43896u, 43794u, 43694u, 43593u, 43494u, 43395u, 43296u, 43198u,
    43100u, 43003u, 42906u, 42810u, 42714u, 42619u, 42524u, 42429u, 42335u, 42242u, 42149u, 42056u, 41964u, 41873u, 41781u, 41690u,
    41600u, 41510u, 41421u, 41332u, 41243u, 41155u, 41067u, 40979u, 40892u, 40806u, 40719u, 40634u, 40548u, 40463u, 40379u, 40294u,
    40210u, 40127u, 40044u, 39961u, 39879u, 39797u, 39715u, 39634u, 39553u, 39473u, 39393u, 39313u, 39233u, 39154u, 39075u, 38997u,
    38919u, 38841u, 38764u, 38687u, 38610u, 38534u, 38458u, 38382u, 38307u, 38232u, 38157u, 38083u, 38009u, 37935u, 37861u, 37788u,
    37715u, 37643u, 37571u, 37499u, 37427u, 37356u, 37285u, 37214u, 37144u, 37074u, 37004u, 36934u, 36865u, 36796u, 36727u, 36659u,
    36591u, 36523u, 36455u, 36388u, 36321u, 36254u, 36188u, 36122u, 36056u, 35990u, 35925u, 35859u, 35795u, 35730u, 35666u, 35601u,
    35537u, 35474u, 35410u, 35347u, 35284u, 35222u, 35159u, 35097u, 35035u, 34974u, 34912u, 34851u, 34790u, 34729u, 34669u, 34609u,
    34549u, 34489u, 34429u, 34370u, 34311u, 34252u, 34193u, 34135u, 34076u, 34018u, 33961u, 33903u, 33846u, 33789u, 33732u, 33675u,
    33618u, 33562u, 33506u, 33450u, 33394u, 33339u, 33283u, 33228u, 33173u, 33119u, 33064u, 33010u, 32956u, 32902u, 32848u, 32795u
};

alignas(64) inline constexpr uint64_t kSchedE_Beta162[64] = {
    0x0000000001000000ULL, 0x000000000188B336ULL, 0x00000000025A6553ULL, 0x00000000039C10DBULL,
    0x00000000058980B3ULL, 0x00000000087E6D63ULL, 0x000000000D0789B2ULL, 0x0000000013FCA9DEULL,
    0x000000001EA8E200ULL, 0x000000002F0810A1ULL, 0x000000004825460BULL, 0x000000006EAB9491ULL,
    0x00000000A9C434DAULL, 0x00000001046B4900ULL, 0x000000018F7A95D6ULL, 0x0000000264CB5C94ULL,
    0x00000003AC046178ULL, 0x00000005A1F8C2FBULL, 0x00000008A3F65C42ULL, 0x0000000D411DB606ULL,
    0x0000001454FCD39FULL, 0x0000001F305EDCE2ULL, 0x0000002FD7E6AC08ULL, 0x0000004964174A46ULL,
    0x0000007094A428D3ULL, 0x000000ACB26B1873ULL, 0x00000108EA193E10ULL, 0x000001965FEA53D7ULL,
    0x0000026F5F59C410ULL, 0x000003BC3E64DF75ULL, 0x000005BADCF4301EULL, 0x000008CA25346CD2ULL,
    0x00000D7BB02BDA0DULL, 0x000014AED618D599ULL, 0x00001FBA3274C6BAULL, 0x000030AB5328B228ULL,
    0x00004AA8696AB414ULL, 0x0000728624F47367ULL, 0x0000800000000000ULL, 0x0000800000000000ULL,
    0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL,
    0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL,
    0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL,
    0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL,
    0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL,
    0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL, 0x0000800000000000ULL
};
alignas(64) inline constexpr uint16_t kSchedM_Beta162[256] = {
    50205u, 50085u, 49965u, 49846u, 49728u, 49610u, 49494u, 49378u, 49262u, 49148u, 49034u, 48920u, 48808u, 48696u, 48585u, 48474u,
    48364u, 48255u, 48147u, 48039u, 47931u, 47825u, 47719u, 47613u, 47508u, 47404u, 47300u, 47197u, 47095u, 46993u, 46892u, 46791u,
    46691u, 46591u, 46492u, 46393u, 46296u, 46198u, 46101u, 46005u, 45909u, 45814u, 45719u, 45625u, 45531u, 45438u, 45345u, 45252u,
    45161u, 45069u, 44979u, 44888u, 44798u, 44709u, 44620u, 44531u, 44443u, 44356u, 44269u, 44182u, 44096u, 44010u, 43925u, 43840u,
    43755u, 43671u, 43588u, 43504u, 43422u, 43339u, 43257u, 43176u, 43095u, 43014u, 42933u, 42853u, 42774u, 42695u, 42616u, 42537u,
    42459u, 42381u, 42304u, 42227u, 42151u, 42074u, 41998u, 41923u, 41848u, 41773u, 41699u, 41624u, 41551u, 41477u, 41404u, 41331u,
    41259u, 41187u, 41115u, 41044u, 40973u, 40902u, 40831u, 40761u, 40691u, 40622u, 40553u, 40484u, 40415u, 40347u, 40279u, 40211u,
    40144u, 40077u, 40010u, 39943u, 39877u, 39811u, 39746u, 39680u, 39615u, 39550u, 39486u, 39421u, 39357u, 39294u, 39230u, 39167u,
    39104u, 39042u, 38979u, 38917u, 38855u, 38794u, 38732u, 38671u, 38610u, 38550u, 38489u, 38429u, 38369u, 38310u, 38250u, 38191u,
    38132u, 38074u, 38015u, 37957u, 37899u, 37841u, 37784u, 37727u, 37670u, 37613u, 37556u, 37500u, 37444u, 37388u, 37332u, 37277u,
    37221u, 37166u, 37111u, 37057u, 37002u, 36948u, 36894u, 36840u, 36787u, 36733u, 36680u, 36627u, 36574u, 36522u, 36469u, 36417u,
    36365u, 36313u, 36262u, 36210u, 36159u, 36108u, 36057u, 36007u, 35956u, 35906u, 35856u, 35806u, 35756u, 35707u, 35657u, 35608u,
    35559u, 35510u, 35461u, 35413u, 35365u, 35316u, 35268u, 35221u, 35173u, 35125u, 35078u, 35031u, 34984u, 34937u, 34891u, 34844u,
    34798u, 34752u, 34706u, 34660u, 34614u, 34569u, 34523u, 34478u, 34433u, 34388u, 34343u, 34299u, 34254u, 34210u, 34166u, 34122u,
    34078u, 34034u, 33991u, 33947u, 33904u, 33861u, 33818u, 33775u, 33732u, 33690u, 33647u, 33605u, 33563u, 33521u, 33479u, 33437u,
    33396u, 33354u, 33313u, 33272u, 33231u, 33190u, 33149u, 33108u, 33068u, 33027u, 32987u, 32947u, 32907u, 32867u, 32827u, 32788u
};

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

/* Pure GPR branchless clz64 (never emits lzcnt/bsr UB; u must be != 0) */
static inline uint32_t clz64_gpr(uint64_t x) noexcept {
    uint32_t n = 0u;
    if ((x >> 32) == 0ULL) { n += 32u; x <<= 32; }
    if ((x >> 48) == 0ULL) { n += 16u; x <<= 16; }
    if ((x >> 56) == 0ULL) { n += 8u;  x <<= 8;  }
    if ((x >> 60) == 0ULL) { n += 4u;  x <<= 4;  }
    if ((x >> 62) == 0ULL) { n += 2u;  x <<= 2;  }
    if ((x >> 63) == 0ULL) { n += 1u; }
    return n;
}

/* Portable 64x64 -> 128-bit unsigned multiply (zero __int128 requirement for 32-bit targets) */
static inline void mul64x64_128(uint64_t a, uint64_t b, uint64_t& out_hi, uint64_t& out_lo) noexcept {
#if defined(__SIZEOF_INT128__)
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

/* Exact floor(sqrt(hi * 2^64 + lo)) where result fits in uint64_t (hi < 2^64) */
static inline uint64_t isqrt128(uint64_t hi, uint64_t lo) noexcept {
    if (hi == 0ULL) return isqrt64(lo);
    const uint32_t lz = clz64_gpr(hi);
    const uint32_t bitlen = 128u - lz;
    uint32_t shift = (bitlen + 1u) >> 1;
    uint64_t r = (shift >= 64u) ? ~uint64_t(0) : (1ULL << shift);
    for (int iter = 0; iter < 8; ++iter) {
        uint64_t q = (hi >= r) ? ~uint64_t(0) : div128_by_64(hi, lo, r);
        uint64_t nr = (r >> 1) + (q >> 1) + ((r & q & 1ULL));
        if (nr >= r) break;
        r = nr;
    }
    /* Exact bracket adjustment */
    for (;;) {
        uint64_t sq_hi, sq_lo;
        mul64x64_128(r, r, sq_hi, sq_lo);
        if (sq_hi < hi || (sq_hi == hi && sq_lo <= lo)) break;
        --r;
    }
    while (r < ~uint64_t(0)) {
        const uint64_t rp1 = r + 1ULL;
        uint64_t sq_hi, sq_lo;
        mul64x64_128(rp1, rp1, sq_hi, sq_lo);
        if (sq_hi > hi || (sq_hi == hi && sq_lo > lo)) break;
        r = rp1;
    }
    return r;
}

/* Exact floor(sqrt(4096 * (k + 1)^3)) for 0 <= k <= OCELOT_MAX_CELL */
static inline uint64_t f_beta150(uint32_t k) noexcept {
    const uint64_t kp1 = static_cast<uint64_t>(k) + 1ULL;
    /* kp1 <= 2^32 - 1 => kp1^2 < 2^64 */
    const uint64_t sq = kp1 * kp1;
    uint64_t c_hi, c_lo;
    mul64x64_128(sq, kp1, c_hi, c_lo);
    /* Multiply 96-bit cube by 4096 (<< 12): fits in 108 bits < 128 bits */
    const uint64_t n_hi = (c_hi << 12) | (c_lo >> 52);
    const uint64_t n_lo = c_lo << 12;
    return isqrt128(n_hi, n_lo);
}

/* Fast exact floor(cbrt(r_hi * 2^64 + r_lo)) given result <= 2^32 */
static inline uint64_t icbrt96(uint64_t r_hi, uint64_t r_lo) noexcept {
    if (r_hi == 0ULL && r_lo < 8ULL) {
        return (r_lo == 0ULL) ? 0ULL : 1ULL;
    }
    uint32_t bitlen = (r_hi != 0ULL) ? (128u - clz64_gpr(r_hi)) : (64u - clz64_gpr(r_lo));
    uint32_t shift = (bitlen + 2u) / 3u;
    uint64_t x = (shift >= 33u) ? (1ULL << 32) : (1ULL << shift);
    for (int iter = 0; iter < 10; ++iter) {
        /* x <= 2^32 => x^2 fits in uint64_t (or 2^64 special-cased) */
        if (x > 0xFFFFFFFFULL) x = 0xFFFFFFFFULL;
        const uint64_t x2 = x * x;
        const uint64_t q = (r_hi >= x2) ? 0xFFFFFFFFULL : div128_by_64(r_hi, r_lo, x2);
        const uint64_t nx = (2ULL * x + q) / 3ULL;
        if (nx >= x) break;
        x = nx;
    }
    /* Exact bracket check: x^3 <= R < (x + 1)^3 */
    for (;;) {
        const uint64_t x2 = x * x;
        uint64_t c_hi, c_lo;
        mul64x64_128(x2, x, c_hi, c_lo);
        if (c_hi < r_hi || (c_hi == r_hi && c_lo <= r_lo)) break;
        --x;
    }
    while (x < 0xFFFFFFFFULL) {
        const uint64_t xp1 = x + 1ULL;
        const uint64_t x2 = xp1 * xp1;
        uint64_t c_hi, c_lo;
        mul64x64_128(x2, xp1, c_hi, c_lo);
        if (c_hi > r_hi || (c_hi == r_hi && c_lo > r_lo)) break;
        x = xp1;
    }
    return x;
}

static inline uint32_t next_cell_q24(
    uint32_t idx,
    uint64_t u_rand,
    const uint64_t E[64],
    const uint16_t M[256],
    uint32_t two_c) noexcept {
    if (u_rand == 0ULL || idx >= OCELOT_MAX_CELL) return OCELOT_CELL_END;
    const uint32_t e = clz64_gpr(u_rand);
    const uint32_t m = static_cast<uint32_t>(((u_rand << e) >> 55) & 0xFFULL);
    const uint64_t inv_u_q24 = (E[e] * static_cast<uint64_t>(M[m])) >> 15;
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

/* Advance from hit cell `idx` to the next hit cell in (idx, OCELOT_MAX_CELL], or OCELOT_CELL_END */
static inline uint32_t ocelot_next_cell(uint32_t idx, uint64_t u_rand, uint32_t sched_id) noexcept {
    if (idx >= OCELOT_MAX_CELL || u_rand == 0ULL) return OCELOT_CELL_END;
    switch (sched_id) {
        case kSchedBeta150: {
            const uint64_t fi = f_beta150(idx);
            if (u_rand < fi) return OCELOT_CELL_END; /* Q >= 2^64 > F(OCELOT_MAX_CELL) */
            const uint64_t q = div128_by_64(fi - 1ULL, ~uint64_t(0), u_rand);
            const uint64_t f_max = 0x003FFFFFFFFFFFFFULL; /* >= F_150(2^32 - 1) */
            if (q >= f_max) return OCELOT_CELL_END;
            const uint64_t qp1 = q + 1ULL;
            uint64_t sq_hi, sq_lo;
            mul64x64_128(qp1, qp1, sq_hi, sq_lo);
            /* Subtract 1 from (sq_hi : sq_lo) */
            if (sq_lo == 0ULL) --sq_hi;
            --sq_lo;
            /* Shift right by 12 to divide by 4096 */
            const uint64_t r_lo = (sq_lo >> 12) | (sq_hi << 52);
            const uint64_t r_hi = sq_hi >> 12;
            const uint64_t j = icbrt96(r_hi, r_lo);
            if (j > static_cast<uint64_t>(OCELOT_MAX_CELL)) return OCELOT_CELL_END;
            return (j <= static_cast<uint64_t>(idx)) ? (idx + 1u) : static_cast<uint32_t>(j);
        }
        case kSchedBeta120:
            return next_cell_q24(idx, u_rand, kSchedE_Beta120, kSchedM_Beta120, 2u);
        case kSchedBeta162:
            return next_cell_q24(idx, u_rand, kSchedE_Beta162, kSchedM_Beta162, 3u);
        case kSchedHarmonic:
        default: {
            const uint64_t fi = static_cast<uint64_t>(idx + 1u) * static_cast<uint64_t>(idx + 2u);
            if (u_rand < fi) return OCELOT_CELL_END;
            const uint64_t q = div128_by_64(fi - 1ULL, ~uint64_t(0), u_rand);
            const uint64_t f_max = static_cast<uint64_t>(OCELOT_MAX_CELL) *
                                   (static_cast<uint64_t>(OCELOT_MAX_CELL) + 1ULL);
            if (q >= f_max) return OCELOT_CELL_END;
            const uint64_t s = isqrt64(q);
            /* Check s * (s + 1) <= q without overflow (s < 2^32) */
            const uint64_t j = (s * (s + 1ULL) <= q) ? s : (s - 1ULL);
            if (j > static_cast<uint64_t>(OCELOT_MAX_CELL)) return OCELOT_CELL_END;
            return (j <= static_cast<uint64_t>(idx)) ? (idx + 1u) : static_cast<uint32_t>(j);
        }
    }
}

static inline uint64_t splitmix64_step_one(uint64_t& io_state, uint64_t inc_odd) noexcept {
    const uint64_t s = io_state + inc_odd;
    io_state = s;
    uint64_t z = (s ^ (s >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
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
