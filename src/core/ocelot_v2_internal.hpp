/*
 * Ocelot 2.0 (`OC20` / `OR20`) Internal Zero-Alloc Arena Layout & Algebraic Core
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Stage-1 < 2 KiB self-reciprocal RS remainder sketch (`1 <= m <= 32`) &
 * 128 B wide-plane retiming:
 *   Correspondence with Jeff Reid <jeffareid@jeffareid.net>
 * Wide-m (`33 <= m <= 255`) Stage-1 sketch:
 *   Cantor/LCH-basis Pruned Transposed Additive FFT + +72 B Factored Frobenius
 *   linearized-polynomial basis-change bridge (`T -> Syn` and adjoint `Mon -> LCH`).
 *
 * Strictly zero SIMD intrinsics, zero floating-point, zero STL heap containers,
 * and zero heap allocations after arena initialization.
 */

#ifndef OCELOT_CORE_V2_INTERNAL_HPP
#define OCELOT_CORE_V2_INTERNAL_HPP

#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && (__BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__)
#  error "OCELOT_2.0 requires a little-endian target architecture."
#endif

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "ocelot.h"
#include "ocelot_core_internal.hpp"
#include "../internal/ocelot_v2_tables.hpp"

namespace ocelot {

/* Generalized capacity-capped GF(2^64) (0x1B) PinSketch solver (ocelot_pinsketch.cpp) */
bool ocelot_v2_pinsketch_solve_cap(
    const OcelotKernelTable* kt,
    const uint64_t* syndromes_odd,
    uint32_t cap,
    int32_t expected_parity,
    uint64_t out_roots[32],
    uint32_t& out_root_count) noexcept;

/* ==========================================================================
 * 1. Pure Integer Bit & Endian Helpers (0 BMI/POPCNT/LZCNT/libgcc emissions)
 * ========================================================================== */

struct V2DeBruijn64Table {
    uint8_t idx[64];
};

consteval V2DeBruijn64Table make_v2_debruijn64_table() {
    V2DeBruijn64Table t{};
    for (unsigned b = 0u; b < 64u; ++b) {
        const uint64_t bit = 1ULL << b;
        const unsigned slot = static_cast<unsigned>((bit * 0x03F79D71B4CB0A89ULL) >> 58u);
        t.idx[slot] = static_cast<uint8_t>(b);
    }
    return t;
}

inline constexpr V2DeBruijn64Table kV2DeBruijn64 = make_v2_debruijn64_table();

static inline uint32_t v2_ctz64(uint64_t x) noexcept {
    const uint64_t lsb = x & (~x + 1ULL);
    return kV2DeBruijn64.idx[static_cast<uint32_t>((lsb * 0x03F79D71B4CB0A89ULL) >> 58u)];
}

static inline uint32_t v2_ctz32(uint32_t x) noexcept {
    return v2_ctz64(static_cast<uint64_t>(x));
}

static inline uint32_t v2_popcnt64(uint64_t x) noexcept {
    x = x - ((x >> 1u) & 0x5555555555555555ULL);
    x = (x & 0x3333333333333333ULL) + ((x >> 2u) & 0x3333333333333333ULL);
    x = (x + (x >> 4u)) & 0x0F0F0F0F0F0F0F0FULL;
    return static_cast<uint32_t>((x * 0x0101010101010101ULL) >> 56u);
}

static inline uint32_t v2_parity64(uint64_t x) noexcept {
    x ^= x >> 32u;
    x ^= x >> 16u;
    x ^= x >> 8u;
    x ^= x >> 4u;
    return static_cast<uint32_t>((0x6996u >> (x & 15ULL)) & 1u);
}

static inline uint16_t v2_load_le16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8u));
}

static inline uint32_t v2_load_le24(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8u) |
           (static_cast<uint32_t>(p[2]) << 16u);
}

static inline uint64_t v2_load_le48(const uint8_t* p) noexcept {
    return static_cast<uint64_t>(core_load_le32(p)) |
           (static_cast<uint64_t>(v2_load_le16(p + 4u)) << 32u);
}

static inline void v2_store_le24(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8u);
    p[2] = static_cast<uint8_t>(v >> 16u);
}

static inline void v2_store_le48(uint8_t* p, uint64_t v) noexcept {
    core_store_le32(p, static_cast<uint32_t>(v));
    core_store_le16(p + 4u, static_cast<uint16_t>(v >> 32u));
}

/* ==========================================================================
 * 2. Checked Pre-Allocated Scratch Bump Arena (0 Heap Allocations!)
 * ========================================================================== */

#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_V2_FORCEINLINE __attribute__((always_inline)) inline
#elif defined(_MSC_VER)
#  define OCELOT_V2_FORCEINLINE __forceinline
#else
#  define OCELOT_V2_FORCEINLINE inline
#endif

struct V2BumpArena {
    uint8_t* base;
    size_t   cap;
    size_t   off;

    OCELOT_V2_FORCEINLINE void init(uint8_t* p, size_t bytes) noexcept {
        base = p;
        cap  = bytes;
        off  = 0u;
    }

    OCELOT_V2_FORCEINLINE size_t mark() const noexcept { return off; }

    OCELOT_V2_FORCEINLINE void rewind(size_t m) noexcept {
        if (m <= off) off = m;
    }

    OCELOT_V2_FORCEINLINE void* alloc_raw(size_t count, size_t elem_bytes, size_t align = 64u) noexcept {
        const size_t mask = align - 1u;
        if (off > SIZE_MAX - mask) return nullptr;
        const size_t aoff = (off + mask) & ~mask;
        if (count != 0u && elem_bytes > SIZE_MAX / count) return nullptr;
        const size_t nbytes = count * elem_bytes;
        if (nbytes > cap || aoff > cap - nbytes) return nullptr;
        off = aoff + nbytes;
        return base + aoff;
    }

    template <typename T>
    OCELOT_V2_FORCEINLINE T* alloc(size_t count, size_t align = 64u) noexcept {
        return static_cast<T*>(alloc_raw(count, sizeof(T), align));
    }

    template <typename T>
    OCELOT_V2_FORCEINLINE T* alloc_zero(size_t count, size_t align = 64u) noexcept {
        const size_t n = (count == 0u) ? 1u : count;
        T* p = static_cast<T*>(alloc_raw(n, sizeof(T), align));
        if (p) memset(p, 0, n * sizeof(T));
        return p;
    }
};

/* ==========================================================================
 * 3. GF(2^48) (0x2D: T^48 + T^5 + T^3 + T^2 + 1) & GF(4) Arithmetic
 * ========================================================================== */

inline constexpr uint64_t kV2Gf44Mask = 0xFFFFFFFFFFFULL;

static OCELOT_V2_FORCEINLINE uint64_t v2_gf48_fold96(uint64_t lo48, uint64_t hi48) noexcept {
    const uint64_t m = lo48 ^ (hi48 << 5u) ^ (hi48 << 3u) ^ (hi48 << 2u) ^ hi48;
    const uint64_t top = m >> 48u;
    return (m & kV2Gf48Mask) ^ (top << 5u) ^ (top << 3u) ^ (top << 2u) ^ top;
}

static OCELOT_V2_FORCEINLINE uint64_t v2_gf48_mul(uint64_t a, uint64_t b) noexcept {
    a &= kV2Gf48Mask;
    b &= kV2Gf48Mask;
    uint64_t lo = 0ULL;
    uint64_t hi = 0ULL;
    for (unsigned k = 0u; k < 48u; ++k) {
        const uint64_t mask = 0ULL - ((b >> k) & 1ULL);
        const uint64_t ak = a & mask;
        if (k == 0u) {
            lo ^= ak;
        } else {
            lo ^= (ak << k) & kV2Gf48Mask;
            hi ^= (ak >> (48u - k));
        }
    }
    return v2_gf48_fold96(lo, hi);
}

static OCELOT_V2_FORCEINLINE uint64_t v2_gf48_sqr(uint64_t a) noexcept {
    a &= kV2Gf48Mask;
    auto expand24 = [](uint32_t v) noexcept -> uint64_t {
        uint64_t x = v & 0xFFFFFFu;
        x = ((x & 0xFF0000ULL) << 16u) | (x & 0x00FFFFULL);
        x = (x | (x << 8u))  & 0x00FF00FF00FFULL;
        x = (x | (x << 4u))  & 0x0F0F0F0F0F0FULL;
        x = (x | (x << 2u))  & 0x333333333333ULL;
        x = (x | (x << 1u))  & 0x555555555555ULL;
        return x;
    };
    const uint64_t lo = expand24(static_cast<uint32_t>(a & 0xFFFFFFULL));
    const uint64_t hi = expand24(static_cast<uint32_t>((a >> 24u) & 0xFFFFFFULL));
    return v2_gf48_fold96(lo, hi);
}

/* 3-way 24b x 24b Karatsuba batch multiply in GF(2^48) (0x2D) via kt->gf64_mul_batch (all 9 ISAs!) */
static inline void v2_gf48_mul_batch_hw(
    const OcelotKernelTable* kt,
    const uint64_t* a,
    const uint64_t* b,
    uint64_t* out,
    size_t count) noexcept
{
    static constexpr size_t kChunk = 32u;
    uint64_t a0[kChunk], a1[kChunk], am[kChunk];
    uint64_t b0[kChunk], b1[kChunk], bm[kChunk];
    uint64_t p0[kChunk], p2[kChunk], pm[kChunk];

    for (size_t base = 0u; base < count; base += kChunk) {
        const size_t n = (count - base < kChunk) ? (count - base) : kChunk;
        for (size_t i = 0u; i < n; ++i) {
            const uint64_t ai = a[base + i] & kV2Gf48Mask;
            const uint64_t bi = b[base + i] & kV2Gf48Mask;
            a0[i] = ai & 0xFFFFFFULL;
            a1[i] = ai >> 24u;
            am[i] = a0[i] ^ a1[i];
            b0[i] = bi & 0xFFFFFFULL;
            b1[i] = bi >> 24u;
            bm[i] = b0[i] ^ b1[i];
        }
        kt->gf64_mul_batch(a0, b0, p0, n);
        kt->gf64_mul_batch(a1, b1, p2, n);
        kt->gf64_mul_batch(am, bm, pm, n);
        for (size_t i = 0u; i < n; ++i) {
            const uint64_t p1 = pm[i] ^ p0[i] ^ p2[i];
            const uint64_t lo48 = (p0[i] ^ ((p1 & 0xFFFFFFULL) << 24u)) & kV2Gf48Mask;
            const uint64_t hi48 = (p1 >> 24u) ^ p2[i];
            out[base + i] = v2_gf48_fold96(lo48, hi48);
        }
    }
}

/* Specialized GF(2^48) (0x2D) x 18-bit short-label (b < 2^18, e.g. 1 <= alpha <= 2^17) batch multiply:
 *   deg(a) <= 47 and deg(b) <= 17 => deg(a * b) <= 64, with sole degree-64 coefficient c64 = a_47 & b_17.
 *   One kt->gf64_mul_batch call computes (a * b) mod (x^64 + 0x1B); XORing (c64 * 0x1B) recovers the exact
 *   low 64 bits of a * b and (c64 << 16) supplies bit 64 to v2_gf48_fold96, reducing SLPB-8 cubic ingestion
 *   from 72 -> 26 GF(2^64) batch calls per 24-row block (-63.89%) across all 7 ISAs with 0 wire change. */
static inline void v2_gf48_mul_short18_batch_hw(
    const OcelotKernelTable* kt,
    const uint64_t* a,
    const uint64_t* b_short,
    uint64_t* out,
    size_t count) noexcept
{
    static constexpr size_t kChunk = 32u;
    uint64_t ac[kChunk], bc[kChunk], prod[kChunk];
    uint8_t  c64[kChunk];

    for (size_t base = 0u; base < count; base += kChunk) {
        const size_t n = (count - base < kChunk) ? (count - base) : kChunk;
        for (size_t i = 0u; i < n; ++i) {
            const uint64_t ai = a[base + i] & kV2Gf48Mask;
            const uint64_t bi = b_short[base + i] & 0x3FFFFULL;
            ac[i]  = ai;
            bc[i]  = bi;
            c64[i] = static_cast<uint8_t>((ai >> 47u) & (bi >> 17u) & 1ULL);
        }
        kt->gf64_mul_batch(ac, bc, prod, n);
        for (size_t i = 0u; i < n; ++i) {
            const uint64_t ci   = static_cast<uint64_t>(c64[i]);
            const uint64_t tp   = prod[i] ^ (ci * 0x1BULL);
            const uint64_t lo48 = tp & kV2Gf48Mask;
            const uint64_t hi48 = (tp >> 48u) ^ (ci << 16u);
            out[base + i] = v2_gf48_fold96(lo48, hi48);
        }
    }
}

static OCELOT_V2_FORCEINLINE uint64_t v2_gf48_inv(uint64_t a) noexcept {
    a &= kV2Gf48Mask;
    if (a == 0ULL) return 0ULL;
    /* a^(2^48 - 2) via square-and-multiply */
    uint64_t acc = 1ULL;
    uint64_t cur = v2_gf48_sqr(a);
    for (unsigned i = 1u; i < 48u; ++i) {
        acc = v2_gf48_mul(acc, cur);
        if (i + 1u < 48u) cur = v2_gf48_sqr(cur);
    }
    return acc;
}

static OCELOT_V2_FORCEINLINE bool v2_gf48_split_cubic_pair(
    uint64_t U,
    uint64_t C,
    uint64_t& x1_out,
    uint64_t& x2_out) noexcept
{
    U &= kV2Gf48Mask;
    C &= kV2Gf48Mask;
    if (U == 0ULL) return false;
    const uint64_t u2 = v2_gf48_sqr(U);
    const uint64_t u3 = v2_gf48_mul(u2, U);
    if (C == u3) {
        /* Valid zero-component pair {0, U}: 0 ^ U == U and 0^3 ^ U^3 == U^3 */
        x1_out = 0ULL;
        x2_out = U;
        return true;
    }
    uint64_t rem = v2_gf48_mul(C ^ u3, v2_gf48_inv(u3));
    uint64_t z = 0ULL;
    for (unsigned b = 48u; b >= 1u && rem != 0ULL; --b) {
        if ((rem >> (b - 1u)) & 1ULL) {
            if (!kV2Gf48As.as_has[b]) return false;
            rem ^= kV2Gf48As.as_piv_y[b];
            z   ^= kV2Gf48As.as_piv_x[b];
        }
    }
    if (rem != 0ULL || (v2_gf48_sqr(z) ^ z) != v2_gf48_mul(C ^ u3, v2_gf48_inv(u3))) return false;
    x1_out = v2_gf48_mul(U, z);
    x2_out = x1_out ^ U;
    return (x1_out != x2_out);
}

static inline uint8_t v2_gf4_mul(uint8_t a, uint8_t b) noexcept {
    static constexpr uint8_t kMul[16] = {
        0, 0, 0, 0,
        0, 1, 2, 3,
        0, 2, 3, 1,
        0, 3, 1, 2
    };
    return kMul[((a & 3u) << 2u) | (b & 3u)];
}

static inline uint8_t v2_gf4_inv(uint8_t a) noexcept {
    static constexpr uint8_t kInv[4] = {0, 1, 3, 2};
    return kInv[a & 3u];
}

static inline uint64_t v2_mul_gf4_w_x48(uint64_t x) noexcept {
    const uint64_t p0 = x & 0x555555555555ULL;
    const uint64_t p1 = (x >> 1u) & 0x555555555555ULL;
    return p1 | ((p0 ^ p1) << 1u);
}

static inline uint64_t v2_mul_gf4_x48(uint64_t x, uint8_t c) noexcept {
    c &= 3u;
    if (c == 0u) return 0ULL;
    if (c == 1u) return x;
    const uint64_t xw = v2_mul_gf4_w_x48(x);
    return (c == 2u) ? xw : (x ^ xw);
}

struct alignas(16) V2Gf4Vec64 {
    uint64_t p0;
    uint64_t p1;
};

static inline V2Gf4Vec64 v2_gf4v64_zero() noexcept { return {0ULL, 0ULL}; }
static inline V2Gf4Vec64 v2_gf4v64_xor(V2Gf4Vec64 a, V2Gf4Vec64 b) noexcept { return {a.p0 ^ b.p0, a.p1 ^ b.p1}; }
static inline V2Gf4Vec64 v2_gf4v64_unit(uint32_t k) noexcept { return {1ULL << k, 0ULL}; }
static inline void v2_gf4v64_xor_mul(V2Gf4Vec64& dst, V2Gf4Vec64 src, uint8_t c) noexcept {
    c &= 3u;
    if (c == 0u) return;
    if (c == 1u) { dst.p0 ^= src.p0; dst.p1 ^= src.p1; }
    else if (c == 2u) { dst.p0 ^= src.p1; dst.p1 ^= (src.p0 ^ src.p1); }
    else { dst.p0 ^= (src.p0 ^ src.p1); dst.p1 ^= src.p0; }
}
static inline uint8_t v2_gf4v64_dot64(V2Gf4Vec64 a, V2Gf4Vec64 b) noexcept {
    const uint64_t d0 = (a.p0 & b.p0) ^ (a.p1 & b.p1);
    const uint64_t d1 = (a.p0 & b.p1) ^ (a.p1 & (b.p0 ^ b.p1));
    return static_cast<uint8_t>(v2_parity64(d0) | (v2_parity64(d1) << 1u));
}

/* ==========================================================================
 * 4. DualVtc (128b + 32b Odd-Forced Wrapping Checksum), Pay24 & Sign Sketch
 * ========================================================================== */

struct V2DualVtc {
    uint64_t lo;
    uint64_t hi;
    uint32_t g32;
    int64_t  cnt;

    OCELOT_V2_FORCEINLINE void clear() noexcept { lo = 0ULL; hi = 0ULL; g32 = 0u; cnt = 0; }

    OCELOT_V2_FORCEINLINE void add_hash(uint64_t hlo, uint64_t hhi, uint32_t h32) noexcept {
        const uint64_t nlo = lo + hlo;
        hi += hhi + ((nlo < lo) ? 1ULL : 0ULL);
        lo = nlo;
        g32 += h32;
        ++cnt;
    }

    OCELOT_V2_FORCEINLINE void sub_hash(uint64_t hlo, uint64_t hhi, uint32_t h32) noexcept {
        const uint64_t borrow = (lo < hlo) ? 1ULL : 0ULL;
        lo -= hlo;
        hi -= hhi + borrow;
        g32 -= h32;
        --cnt;
    }

    OCELOT_V2_FORCEINLINE void merge_add(const V2DualVtc& o) noexcept {
        const uint64_t nlo = lo + o.lo;
        hi += o.hi + ((nlo < lo) ? 1ULL : 0ULL);
        lo = nlo;
        g32 += o.g32;
        cnt += o.cnt;
    }

    static OCELOT_V2_FORCEINLINE V2DualVtc diff(const V2DualVtc& rem, const V2DualVtc& loc) noexcept {
        V2DualVtc d{};
        const uint64_t borrow = (rem.lo < loc.lo) ? 1ULL : 0ULL;
        d.lo  = rem.lo - loc.lo;
        d.hi  = rem.hi - (loc.hi + borrow);
        d.g32 = rem.g32 - loc.g32;
        d.cnt = rem.cnt - loc.cnt;
        return d;
    }

    OCELOT_V2_FORCEINLINE bool is_zero() const noexcept {
        return (lo == 0ULL) && (hi == 0ULL) && (g32 == 0u) && (cnt == 0);
    }
};

struct alignas(32) V2Pay24 {
    uint64_t w[4]; /* w[0..2] = 24 B payload, w[3] = nullspace bitmask scratch */
};

static inline void v2_xor_pay24(V2Pay24& dst, const V2Pay24& src) noexcept {
    dst.w[0] ^= src.w[0];
    dst.w[1] ^= src.w[1];
    dst.w[2] ^= src.w[2];
    dst.w[3] ^= src.w[3];
}

struct V2SignChoices {
    uint16_t b0;
    uint16_t b1;
    uint16_t b2;
    uint32_t dense32;
};

static inline V2SignChoices v2_sign_hash_key(uint64_t y, uint64_t kseed) noexcept {
    const uint64_t h1 = v2_mix64(y ^ kseed ^ 0xA5A5F0F012345678ULL);
    const uint64_t h2 = v2_mix64(y ^ (kseed * 0x9E3779B97F4A7C15ULL) ^ 0x517CC1B727220A95ULL);
    V2SignChoices sc{};
    sc.b0 = static_cast<uint16_t>((static_cast<uint64_t>(static_cast<uint32_t>(h1)) * 4360ULL) >> 32u);
    sc.b1 = static_cast<uint16_t>((static_cast<uint64_t>(static_cast<uint32_t>(h1 >> 32u)) * 4360ULL) >> 32u);
    sc.b2 = static_cast<uint16_t>((static_cast<uint64_t>(static_cast<uint32_t>(h2)) * 4360ULL) >> 32u);
    sc.dense32 = static_cast<uint32_t>(h2 >> 32u) | 1u;
    return sc;
}

struct V2Mod4SignSketch {
    uint8_t* c_bins;    /* [3 * 448] when !has_fine, [3 * 4368] when has_fine */
    uint32_t stride;    /* 448 or 4368 */
    uint32_t d_lo;
    uint32_t d_hi;
    bool     has_fine;

    OCELOT_V2_FORCEINLINE void clear() noexcept {
        d_lo = 0u;
        d_hi = 0u;
        if (c_bins) memset(c_bins, 0, 3u * stride);
    }

    OCELOT_V2_FORCEINLINE void add_y(uint64_t y, uint64_t kseed) noexcept {
        const V2SignChoices sc = v2_sign_hash_key(y, kseed);
        d_hi ^= (d_lo & sc.dense32);
        d_lo ^= sc.dense32;
        if (has_fine) {
            c_bins[0u * stride + sc.b0] = static_cast<uint8_t>((c_bins[0u * stride + sc.b0] + 1u) & 3u);
            c_bins[1u * stride + sc.b1] = static_cast<uint8_t>((c_bins[1u * stride + sc.b1] + 1u) & 3u);
            c_bins[2u * stride + sc.b2] = static_cast<uint8_t>((c_bins[2u * stride + sc.b2] + 1u) & 3u);
        } else {
            const uint16_t q0 = sc.b0 / 10u;
            const uint16_t q1 = sc.b1 / 10u;
            const uint16_t q2 = sc.b2 / 10u;
            c_bins[0u * stride + q0] = static_cast<uint8_t>((c_bins[0u * stride + q0] + 1u) & 3u);
            c_bins[1u * stride + q1] = static_cast<uint8_t>((c_bins[1u * stride + q1] + 1u) & 3u);
            c_bins[2u * stride + q2] = static_cast<uint8_t>((c_bins[2u * stride + q2] + 1u) & 3u);
        }
    }

    OCELOT_V2_FORCEINLINE void merge_from(const V2Mod4SignSketch& o) noexcept {
        const uint32_t carry = d_lo & o.d_lo;
        d_lo ^= o.d_lo;
        d_hi ^= o.d_hi ^ carry;
        const uint32_t lim = has_fine ? 4360u : 436u;
        for (uint32_t t = 0u; t < 3u; ++t) {
            uint8_t* dst = c_bins + t * stride;
            const uint8_t* src = o.c_bins + t * o.stride;
            for (uint32_t i = 0u; i < lim; ++i) {
                dst[i] = static_cast<uint8_t>((dst[i] + src[i]) & 3u);
            }
        }
    }
};

/* ==========================================================================
 * 5. SLPB-8 Layer Profiles & Arena-Allocated Sketch Structures
 * ========================================================================== */

inline constexpr uint32_t kV2Slpb8Prof64[7]   = {64, 18, 6, 3, 1, 1, 1};
inline constexpr uint32_t kV2Slpb8Prof256[11] = {241, 106, 39, 15, 7, 4, 2, 1, 1, 1, 1};
inline constexpr uint32_t kV2Slpb8Prof1K[18]  = {256, 256, 256, 174, 110, 68, 40, 23, 14, 8, 5, 3, 2, 2, 1, 1, 1, 1};
inline constexpr uint32_t kV2Slpb8Prof10K[16] = {256, 256, 256, 164, 96, 56, 32, 18, 10, 6, 4, 3, 2, 2, 1, 1};

static inline uint32_t v2_slpb8_pack_param(uint32_t R_band, uint32_t n_cube, uint32_t n_lay, uint32_t tier_id) noexcept {
    return (R_band & 0xFFFu) | ((n_cube & 0x3Fu) << 12u) | ((n_lay & 0x1Fu) << 18u) | ((tier_id & 0x7u) << 23u);
}
static inline uint32_t v2_slpb8_param_R(uint32_t p)     noexcept { return p & 0xFFFu; }
static inline uint32_t v2_slpb8_param_ncube(uint32_t p) noexcept { return (p >> 12u) & 0x3Fu; }
static inline uint32_t v2_slpb8_param_nlay(uint32_t p)  noexcept { return (p >> 18u) & 0x1Fu; }
static inline uint32_t v2_slpb8_param_tier(uint32_t p)  noexcept { return (p >> 23u) & 0x7u; }
static inline uint32_t v2_slpb8_param_resv(uint32_t p)  noexcept { return p >> 26u; }

static inline uint32_t v2_rowmap_small(uint32_t r996, uint32_t R) noexcept {
    if (r996 >= 996u) r996 -= 996u;
    return (R == 996u) ? r996 : ((r996 * R) / 996u);
}

static inline uint32_t v2_rowmap_10k(uint32_t r1396, uint32_t R) noexcept {
    if (r1396 >= 1396u) r1396 -= 1396u;
    return (R == 1396u) ? r1396 : ((r1396 * R) / 1396u);
}

struct V2Slpb8Sketch {
    bool             mode_10k;
    V2DualVtc        vtc;
    uint64_t         ps24[24];
    V2Mod4SignSketch sign_sk;

    /* Small mode (`!mode_10k`): allocated in arena */
    uint8_t  (*s1_small)[32];   /* [256][32] = 8,192 B */
    uint64_t   par_small[4];
    uint64_t*  band996;         /* [1000] = 8,000 B */
    uint64_t   heavy24[24];
    uint64_t   cube[24];

    /* 10K mode (`mode_10k`): allocated in arena only when provisioned max_diff > 996 */
    uint8_t  (*s1_10k)[256][16]; /* [16][256][16] = 65,536 B */
    uint64_t (*par_10k)[4];      /* [16][4] */
    uint64_t (*band10k)[1400];   /* [8][1400] = 89,600 B */
    uint64_t (*heavy10k)[24];    /* [8][24] */
    uint64_t (*cube10k)[24];     /* [8][24] */

    void clear() noexcept;
    void merge_from(const V2Slpb8Sketch& o) noexcept;
};

/* T3 8-byte key sketch (embeds Stage-A SLPB-8 on 46b locators + 18b directional band + 16B GF(2^64) healer) */
struct V2T3Sketch {
    uint32_t      R_pay;
    int32_t       H_pay;
    V2Slpb8Sketch stage_a;
    V2DualVtc     full_vtc64;
    uint64_t      heal_s1;
    uint64_t      heal_s3;
    uint32_t*     pay_band;     /* [R_pay] */
    uint64_t      pay_heavy[24];/* 24 x 8 B direct GF(2^64) (0x1B) Vandermonde rows: sum loc46^r * pay18 */

    void clear() noexcept;
    void merge_from(const V2T3Sketch& o) noexcept;
};

/* 96 B zero-kernel T5C extension-field BCH (d_min = 5) anchor over F_{2^192} = F_{2^64}[u]/(u^3 + u + 1):
 *   - xor_tail[3] = S_1 = sum T_k in F_{2^192}
 *   - cubic_z[3]  = S_3 = sum T_k^3 in F_{2^192}
 *   - lh_s1[3]    = sum (h0_k * T_k) in (F_{2^64})^3
 *   - lh_s3[3]    = sum (h0_k * (T_k^3)) in (F_{2^64})^3
 * For ANY 2 or 4 distinct 32 B keys sharing cancelled prefix h0 (i.e. all even-multiplicity (1,1),
 * (2,0), (0,2), and (2,2) collision shapes; and any 1..3 distinct tails except the single all-zero tail),
 * (S_1, S_3) != (0, 0) in F_{2^192}^2, recovering h0 = lh_s1[c] * S_1[c]^(-1) or lh_s3[c] * S_3[c]^(-1). */
struct V2T5CAnchor {
    uint64_t xor_tail[3];
    uint64_t cubic_z[3];
    uint64_t lh_s1[3];
    uint64_t lh_s3[3];

    OCELOT_V2_FORCEINLINE void clear() noexcept {
        for (unsigned c = 0u; c < 3u; ++c) {
            xor_tail[c] = 0ULL;
            cubic_z[c]  = 0ULL;
            lh_s1[c]    = 0ULL;
            lh_s3[c]    = 0ULL;
        }
    }
    OCELOT_V2_FORCEINLINE void xor_from(const V2T5CAnchor& o) noexcept {
        for (unsigned c = 0u; c < 3u; ++c) {
            xor_tail[c] ^= o.xor_tail[c];
            cubic_z[c]  ^= o.cubic_z[c];
            lh_s1[c]    ^= o.lh_s1[c];
            lh_s3[c]    ^= o.lh_s3[c];
        }
    }
};

/* T5A / T5C 32-byte key sketch (embeds Stage-A SLPB-8 on 64b lane-0 + cyclic payload band + 24 GF(2^64) Vandermonde heavy rows + DualVtc) */
struct V2T5Sketch {
    uint32_t      R_band;
    int32_t       H_rows;
    bool          is_t5c;
    V2Slpb8Sketch stage_a;
    V2DualVtc     full_vtc32;
    V2T5CAnchor   t5c_anchor;
    V2Pay24*      band_y;       /* [R_band] (w[3] carries h0 * phi(tail) in T5C) */
    V2Pay24       heavy[24];    /* 24 x 24 B direct GF(2^64) (0x1B) Vandermonde rows: sum loc^r * w[0..2] */

    void clear() noexcept;
    void merge_from(const V2T5Sketch& o) noexcept;
};

/* Optional arena-backed open-addressing hash index for `max_keys > 0` (`T3` loc46->key8 or `T5C` h0->key32) */
enum class V2HtInsertStatus : uint8_t {
    kInserted  = 0u,
    kDuplicate = 1u,
    kFull      = 2u
};

struct V2LocalKeyHt {
    static constexpr uint32_t kNilSlot = 0xFFFFFFFFu;
    uint64_t* tags;        /* [cap_pow2], 0 = empty, `tag = loc46 | 1` or `(h0 >> 1) | (1ULL << 63)` */
    uint8_t*  vals;        /* [cap_pow2 * key_bytes], open-addressed by full-key hash (O(1) even on shared h0!) */
    uint32_t* prefix_head; /* [cap_pow2], head slot of doubly-linked prefix bucket chain (kNilSlot = empty) */
    uint32_t* prefix_prev; /* [cap_pow2], prev slot in prefix bucket chain */
    uint32_t* prefix_next; /* [cap_pow2], next slot in prefix bucket chain */
    uint32_t  cap;         /* power of 2 (0 if disabled / callback-only mode) */
    uint32_t  mask;
    uint32_t  count;
    uint32_t  max_keys;
    uint32_t  key_bytes;

    void clear() noexcept;
    bool contains_8b(uint64_t loc46, uint64_t key64) const noexcept;
    bool contains_32b(uint64_t h0, const uint8_t key32[32]) const noexcept;
    V2HtInsertStatus insert_8b(uint64_t loc46, uint64_t key64) noexcept;
    bool remove_8b(uint64_t loc46, uint64_t key64) noexcept;
    uint32_t lookup_8b(uint64_t loc46, uint64_t out_keys[8], uint32_t max_out) const noexcept;
    V2HtInsertStatus insert_32b(uint64_t h0, const uint8_t key32[32]) noexcept;
    bool remove_32b(uint64_t h0, const uint8_t key32[32]) noexcept;
    uint32_t lookup_32b(uint64_t h0, uint8_t* out_keys32, uint32_t max_out) const noexcept;
};

/* Optional T5C multi-key collision-bucket Stage-A orientation callback (<=2 remote, <=8 local) */
using V2T5CDupResolveFn = uint32_t (*)(
    const void* ctx,
    const uint64_t* y_odd,
    uint32_t n_odd,
    uint64_t out_h0_cands[8],
    ocelot_status_t& out_fault_st,
    V2BumpArena& arena) noexcept;

/* Saved decoder 2-flight continuation state across Flight 1 -> OR20 -> Flight 2 */
struct V2FlightState {
    uint8_t   phase;         /* 0=idle, 1=awaiting_slpb8_f2, 2=awaiting_slpb8_10k_f2, 4=awaiting_stage_b */
    V2DualVtc dvtc;
    uint64_t  diff_ps[24];
    uint8_t   sign_small[168];
    uint32_t* odd_L_small;   /* [2048] in arena */
    uint32_t  n_odd_small;
    uint32_t  req_R_small;
    uint32_t  req_nc_small;

    /* Outer snapshot continuity & T3/T5C continuation anchors (R1-P1-01, R1-Nit-02) */
    V2DualVtc   outer_dvtc;
    bool        has_outer_dvtc;
    uint64_t    t3_diff_s1;
    uint64_t    t3_diff_s3;
    V2T5CAnchor t5c_diff_anchor;

    /* For T3 / T5A / T5C 2-flight Stage-B payload continuation */
    uint64_t* stage_a_rem;   /* [max_diff_cap] */
    uint64_t* stage_a_loc;   /* [max_diff_cap] */
    uint32_t  n_stage_a_rem;
    uint32_t  n_stage_a_loc;
    uint32_t  req_stage_b_R;
    uint32_t  req_stage_b_H;
};

} // namespace ocelot

struct ocelot_sync_encoder_t {
    ocelot_sync_config_t               cfg;
    const ocelot::OcelotKernelTable* kt;
    ocelot::OcelotV2PrpCtx           prp;
    uint64_t                         kseed;
    bool                             has_10k;
    bool                             use_jr_flag;

    /* Primary sketch (small d <= 996, plus 10K d <= 10,000 when max_diff > 996) */
    ocelot::V2Slpb8Sketch            slpb_small;
    ocelot::V2Slpb8Sketch            slpb_10k;
    ocelot::V2T3Sketch               t3_small;
    ocelot::V2T3Sketch               t3_10k;
    ocelot::V2T5Sketch               t5_small;
    ocelot::V2T5Sketch               t5_10k;

    uint8_t*                         scratch_base;
    size_t                           scratch_bytes;
    size_t                           arena_bytes;
    uint32_t                         busy_depth;
};

struct ocelot_sync_decoder_t {
    ocelot_sync_config_t               cfg;
    const ocelot::OcelotKernelTable* kt;
    ocelot::OcelotV2PrpCtx           prp;
    uint64_t                         kseed;
    bool                             has_10k;
    bool                             use_jr_flag;

    ocelot_sync_lookup_key_fn_t        lookup_fn;
    void*                            lookup_ctx;
    ocelot::V2LocalKeyHt             local_ht;
    bool                             local_overflow;

    ocelot::V2Slpb8Sketch            slpb_small;
    ocelot::V2Slpb8Sketch            slpb_10k;
    ocelot::V2T3Sketch               t3_small;
    ocelot::V2T3Sketch               t3_10k;
    ocelot::V2T5Sketch               t5_small;
    ocelot::V2T5Sketch               t5_10k;

    ocelot::V2FlightState            fstate;

    uint8_t*                         final_remote;
    uint8_t*                         final_local;
    size_t                           final_remote_cnt;
    size_t                           final_local_cnt;
    uint32_t                         max_out_cap;
    bool                             reconciled;

    uint8_t*                         scratch_base;
    size_t                           scratch_bytes;
    size_t                           arena_bytes;
    uint32_t                         busy_depth;
};

namespace ocelot {

/* ==========================================================================
 * 6. Canonical Cross-TU Documented Core Algorithms (Reachable from OCELOT_2.0 ABI)
 * ========================================================================== */

void ocelot_v2_prp_ctx_init(
    OcelotV2PrpCtx* prp_out,
    uint64_t* kseed_out,
    const uint8_t session_id[16],
    const uint8_t* channel_exporter,
    uint32_t exporter_bytes) noexcept;

void ocelot_v2_hybrid_encode_layer256(
    const uint8_t col_256[256],
    uint32_t m_checks,
    uint8_t out_sig[256],
    const OcelotKernelTable* opt_kt = nullptr) noexcept;

void ocelot_v2_hybrid_encode_wide_planes(
    const OcelotKernelTable* kt,
    const uint8_t* planes_256x128,
    uint32_t m_checks,
    uint8_t* out_rem_256x128,
    uint8_t* scratch_44k) noexcept;

bool ocelot_v2_hybrid_decode_layer256(
    const uint8_t* wire_sig,
    uint32_t m_checks,
    const uint32_t* known_erasures,
    uint32_t n_erasures,
    const uint32_t* candidate_buckets,
    uint32_t n_candidates,
    uint8_t out_delta[256],
    V2BumpArena& arena) noexcept;

bool ocelot_v2_slpb8_recover_short_group(
    const OcelotKernelTable* kt,
    const uint64_t diff_par[4],
    const uint8_t* wire_checks_diff,
    const uint32_t* prof,
    uint32_t n_lay,
    uint16_t* out_L16,
    uint32_t max_out,
    uint32_t& out_cnt,
    V2BumpArena& arena) noexcept;

void ocelot_v2_slpb8_ingest_y_batch(
    const OcelotKernelTable* kt,
    uint64_t kseed,
    const uint64_t* y_vals,
    size_t count,
    V2Slpb8Sketch& sk) noexcept;

bool ocelot_v2_slpb8_solve_band_gf4(
    const OcelotKernelTable* kt,
    const uint64_t* Y_band,
    uint32_t R,
    const uint64_t* H_obs,
    uint32_t H,
    bool is_10k_eighth,
    const uint32_t* odd_L,
    uint32_t n_odd,
    uint64_t* X_odd_out,
    uint32_t* hid_L_out,
    uint64_t* X_hid_out,
    uint32_t& n_hid_out,
    V2BumpArena& arena) noexcept;

bool ocelot_v2_t5_solve_cyclic_band(
    const OcelotKernelTable* kt,
    const uint64_t* locs,
    uint32_t d,
    uint32_t R_full,
    uint32_t R_send,
    const V2Pay24* Y_in,
    const V2Pay24* H_in,
    int32_t H_rows,
    V2Pay24* X_out,
    V2BumpArena& arena) noexcept;

/* OC20 / OR20 authenticated wire header helpers (ocelot_v2_slpb8.cpp) */
uint32_t v2_compute_header_tag32(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    const ocelot_sync_wire_header_t& hdr) noexcept;

uint32_t v2_compute_req_mac32(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    const uint8_t* raw_req,
    size_t req_bytes) noexcept;

void v2_pack_header48(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    const V2DualVtc& vtc,
    uint8_t profile_id,
    uint8_t flight_flags,
    uint32_t param_u32,
    uint32_t payload_bytes,
    uint8_t dst48[48]) noexcept;

ocelot_status_t v2_unpack_and_auth_header48(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    const uint8_t* wire_in,
    size_t wire_len,
    uint8_t expected_profile,
    const V2DualVtc& local_vtc,
    ocelot_sync_wire_header_t& out_hdr,
    V2DualVtc& out_dvtc) noexcept;

void v2_pack_req16(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint8_t profile_id,
    uint8_t req_flags,
    uint16_t aux_u16,
    uint32_t req_param_u32,
    uint8_t dst16[16]) noexcept;

ocelot_status_t v2_unpack_and_auth_req(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    const uint8_t* src,
    size_t len,
    uint8_t expected_profile,
    ocelot_sync_wire_req_t& out_req) noexcept;

/* SLPB-8 Stage-A encode/decode helpers shared with T3 / T5A / T5C */
void v2_sort_bytes_lex(
    uint8_t* keys,
    size_t count,
    uint32_t key_bytes,
    V2BumpArena& arena) noexcept;

bool v2_slpb8_validate_embedded_schema(
    const ocelot_sync_wire_header_t& sh,
    bool expected_10k,
    uint8_t expected_flight,
    bool allow_anchor_ps24,
    size_t expected_total_bytes) noexcept;

size_t v2_slpb8_encode_frame(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint64_t kseed,
    const V2Slpb8Sketch& sk_a,
    uint32_t tier_budget,
    uint8_t* wire_out,
    V2BumpArena& arena,
    uint32_t custom_R = 0u,
    uint32_t custom_ncube = 0u,
    uint8_t jr_wire_flag = 0u) noexcept;

ocelot_status_t v2_slpb8_decode_frame_1rtt(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint64_t kseed,
    const V2Slpb8Sketch& local_b,
    const uint8_t* wire_in,
    size_t wire_len,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    uint32_t max_out,
    V2BumpArena& arena,
    V2T5CDupResolveFn opt_dup_fn = nullptr,
    const void* opt_dup_ctx = nullptr) noexcept;

size_t v2_slpb8_emit_f1(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    const V2Slpb8Sketch& sk,
    uint8_t* wire_out,
    V2BumpArena& arena,
    uint8_t jr_wire_flag = 0u) noexcept;

size_t v2_slpb8_emit_f2(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    const V2Slpb8Sketch& sk_small,
    const V2Slpb8Sketch* sk_10k,
    const ocelot_sync_wire_req_t& req,
    uint8_t* wire_out,
    V2BumpArena& arena,
    uint8_t enc_jr_wire_flag = 0u) noexcept;

ocelot_status_t v2_slpb8_process_2flight(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint64_t kseed,
    const V2Slpb8Sketch& local_small,
    const V2Slpb8Sketch* local_10k,
    V2FlightState& fst,
    const uint8_t* wire_in,
    size_t wire_len,
    uint8_t* req_out,
    size_t req_cap,
    size_t& req_written,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    uint32_t max_out,
    V2BumpArena& arena,
    uint8_t jr_req_flag = 0u,
    V2T5CDupResolveFn opt_dup_fn = nullptr,
    const void* opt_dup_ctx = nullptr) noexcept;

/* T3 / T5A / T5C profile backends (ocelot_v2_t3_t5.cpp) */
void v2_t5_hash_w96(
    uint64_t loc,
    uint32_t R,
    uint32_t& start,
    uint8_t offs[11],
    uint8_t bins4[4]) noexcept;

uint32_t v2_t5_band_fold_row(uint32_t r_full, uint32_t R_full, uint32_t R_send) noexcept;
void v2_t5_plan_exact_band(uint32_t n_unk, uint32_t R_full, uint32_t& out_R_send, uint32_t& out_H_send) noexcept;

void v2_t3_ingest_batch(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint64_t kseed,
    const uint8_t* keys8,
    size_t count,
    V2T3Sketch& sk,
    V2LocalKeyHt* opt_ht,
    bool* opt_ht_overflow,
    V2BumpArena& arena) noexcept;

void v2_t5_ingest_batch(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint64_t kseed,
    const uint8_t* keys32,
    size_t count,
    V2T5Sketch& sk,
    V2LocalKeyHt* opt_ht,
    bool* opt_ht_overflow,
    V2BumpArena& arena) noexcept;

ocelot_status_t v2_t3_emit_flight1(
    ocelot_sync_encoder_t* enc,
    uint32_t tier_budget,
    uint8_t* dst,
    size_t dst_bytes,
    size_t& written,
    V2BumpArena& arena) noexcept;

ocelot_status_t v2_t3_respond(
    ocelot_sync_encoder_t* enc,
    const ocelot_sync_wire_req_t& req,
    uint8_t* dst,
    size_t dst_bytes,
    size_t& written,
    V2BumpArena& arena) noexcept;

ocelot_status_t v2_t3_process_frame(
    ocelot_sync_decoder_t* dec,
    const uint8_t* frame,
    size_t frame_bytes,
    uint8_t* req_out,
    size_t req_cap,
    size_t& req_written,
    V2BumpArena& arena) noexcept;

ocelot_status_t v2_t5_emit_flight1(
    ocelot_sync_encoder_t* enc,
    uint32_t tier_budget,
    uint8_t* dst,
    size_t dst_bytes,
    size_t& written,
    V2BumpArena& arena) noexcept;

ocelot_status_t v2_t5_respond(
    ocelot_sync_encoder_t* enc,
    const ocelot_sync_wire_req_t& req,
    uint8_t* dst,
    size_t dst_bytes,
    size_t& written,
    V2BumpArena& arena) noexcept;

ocelot_status_t v2_t5c_try_heal_prefix_bucket(
    ocelot_sync_decoder_t* dec,
    const V2DualVtc& dvtc32,
    const V2T5CAnchor& base_anc,
    uint64_t h0_col,
    uint8_t* cand_rem,
    size_t base_nr,
    uint8_t* cand_loc,
    size_t base_nl,
    V2BumpArena& arena) noexcept;

ocelot_status_t v2_t5_process_frame(
    ocelot_sync_decoder_t* dec,
    const uint8_t* frame,
    size_t frame_bytes,
    uint8_t* req_out,
    size_t req_cap,
    size_t& req_written,
    V2BumpArena& arena) noexcept;

} // namespace ocelot

#endif /* OCELOT_CORE_V2_INTERNAL_HPP */
