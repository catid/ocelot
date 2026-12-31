/*
 * Ocelot (`OCSY` 1.0) Baseline GPR GF(2^48) (`0x2D`), BCH-3 & Berlekamp-Massey / Frobenius Head Solver
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Baseline C++20 ONLY: zero SIMD intrinsics, zero floats, caller-arena `xpow_tbl` (`.su <= 5,248 B`).
 */

#include "../internal/ocelot_sync_plane1.hpp"

#include "../internal/ocelot_swiftpm_baseline.hpp"
OCELOT_SWIFTPM_BASELINE_BEGIN


namespace ocelot {

namespace {

static_assert(sizeof(SyncBchHeadScratch) == 48u * 24u * 6u, "SyncBchHeadScratch must be 6,912 bytes");

static inline uint64_t core_gf48_fold(uint64_t lo64, uint64_t hi32) noexcept {
    const uint64_t lo = lo64 & kSyncGf48Mask;
    const uint64_t hi = ((lo64 >> 48u) | (hi32 << 16u)) & kSyncGf48Mask;
    const uint64_t m  = lo ^ (hi << 5u) ^ (hi << 3u) ^ (hi << 2u) ^ hi;
    const uint64_t tp = m >> 48u;
    return (m & kSyncGf48Mask) ^ (tp << 5u) ^ (tp << 3u) ^ (tp << 2u) ^ tp;
}

static inline uint64_t core_frob(uint64_t a, unsigned shift_idx) noexcept {
    if (shift_idx == 0u) return sync_core_gf48_sqr(a);
    if (shift_idx == 1u) return sync_core_gf48_sqr(sync_core_gf48_sqr(a));
    uint64_t r = 0ULL;
    for (unsigned nib = 0u; nib < 12u; ++nib) {
        r ^= g_sync_tbl.frob_nibble[shift_idx][nib][(a >> (nib * 4u)) & 15ULL];
    }
    return r;
}

static uint64_t core_pow_inv3modM(uint64_t z) noexcept {
    const uint64_t z2   = core_frob(z, 0u);
    const uint64_t u3   = sync_core_gf48_mul(z2, z);
    const uint64_t z4   = core_frob(z, 1u);
    const uint64_t u5   = sync_core_gf48_mul(z4, z);
    const uint64_t u7   = sync_core_gf48_mul(z4, u3);
    const uint64_t u13  = sync_core_gf48_mul(core_frob(z, 2u), u5);
    const uint64_t top  = sync_core_gf48_mul(core_frob(z, 4u), u5);
    const uint64_t mid  = sync_core_gf48_mul(core_frob(top, 3u), core_frob(u7, 0u));
    const uint64_t y18  = sync_core_gf48_mul(core_frob(mid, 3u), u13);
    const uint64_t y36  = sync_core_gf48_mul(core_frob(y18, 8u), y18);
    const uint64_t z19  = sync_core_gf48_mul(core_frob(z, 3u), u3);
    const uint64_t z152 = core_frob(z19, 2u);
    return sync_core_gf48_mul(core_frob(y36, 7u), z152);
}

static inline uint32_t core_parity64(uint64_t x) noexcept {
    x ^= x >> 32u;
    x ^= x >> 16u;
    x ^= x >>  8u;
    x ^= x >>  4u;
    return static_cast<uint32_t>((0x6996u >> (x & 15ULL)) & 1u);
}

/* Bounded degree <= 25 polynomial over GF(2^48) (216 B; smaller-first `work[8]` = 1,728 B, `.su <= 5,248 B`) */
struct CorePoly48 {
    int32_t  deg;
    uint64_t c[26];
};

static inline void poly_norm(CorePoly48& p) noexcept {
    while (p.deg >= 0 && p.c[p.deg] == 0ULL) --p.deg;
}

static void poly_make_monic(CorePoly48& p) noexcept {
    poly_norm(p);
    if (p.deg < 0 || p.c[p.deg] == 1ULL) return;
    const uint64_t inv = sync_core_gf48_inv(p.c[p.deg]);
    for (int32_t i = 0; i < p.deg; ++i) {
        p.c[i] = sync_core_gf48_mul(p.c[i], inv);
    }
    p.c[p.deg] = 1ULL;
}

OCELOT_NOINLINE static CorePoly48 poly_mod(CorePoly48 a, const CorePoly48& b) noexcept {
    while (a.deg >= b.deg) {
        const uint64_t lead  = a.c[a.deg];
        const int32_t  shift = a.deg - b.deg;
        if (lead != 0ULL) {
            a.c[a.deg] = 0ULL;
            for (int32_t i = 0; i < b.deg; ++i) {
                if (b.c[i] != 0ULL) a.c[i + shift] ^= sync_core_gf48_mul(lead, b.c[i]);
            }
        }
        poly_norm(a);
    }
    return a;
}

OCELOT_NOINLINE static CorePoly48 poly_div_exact(CorePoly48 a, const CorePoly48& b) noexcept {
    CorePoly48 q{};
    q.deg = a.deg - b.deg;
    for (int32_t i = 0; i <= q.deg; ++i) q.c[i] = 0ULL;
    while (a.deg >= b.deg) {
        const uint64_t lead  = a.c[a.deg];
        const int32_t  shift = a.deg - b.deg;
        q.c[shift] = lead;
        if (lead != 0ULL) {
            a.c[a.deg] = 0ULL;
            for (int32_t i = 0; i < b.deg; ++i) {
                if (b.c[i] != 0ULL) a.c[i + shift] ^= sync_core_gf48_mul(lead, b.c[i]);
            }
        }
        poly_norm(a);
    }
    poly_norm(q);
    return q;
}

OCELOT_NOINLINE static CorePoly48 poly_sqr_mod(const CorePoly48& a, const CorePoly48& m) noexcept {
    if (a.deg < 0) return a;
    uint64_t tmp[52] = {0};
    for (int32_t i = 0; i <= a.deg; ++i) {
        if (a.c[i] != 0ULL) tmp[2 * i] = sync_core_gf48_sqr(a.c[i]);
    }
    int32_t d = 2 * a.deg;
    while (d >= m.deg) {
        const uint64_t lead = tmp[d];
        if (lead != 0ULL) {
            const int32_t sh = d - m.deg;
            tmp[d] = 0ULL;
            for (int32_t i = 0; i < m.deg; ++i) {
                if (m.c[i] != 0ULL) tmp[i + sh] ^= sync_core_gf48_mul(lead, m.c[i]);
            }
        }
        --d;
    }
    while (d >= 0 && tmp[d] == 0ULL) --d;
    CorePoly48 res{};
    res.deg = d;
    for (int32_t i = 0; i <= d; ++i) res.c[i] = tmp[i];
    return res;
}

OCELOT_NOINLINE static CorePoly48 poly_gcd(CorePoly48 a, CorePoly48 b) noexcept {
    poly_make_monic(a);
    poly_make_monic(b);
    while (b.deg >= 0) {
        if (b.deg == 0) {
            CorePoly48 one{};
            one.deg  = 0;
            one.c[0] = 1ULL;
            return one;
        }
        CorePoly48 r = poly_mod(a, b);
        poly_make_monic(r);
        a = b;
        b = r;
    }
    return a;
}

static uint64_t poly_eval(const CorePoly48& p, uint64_t x) noexcept {
    uint64_t acc = 0ULL;
    for (int32_t i = p.deg; i >= 0; --i) {
        acc = sync_core_gf48_mul(acc, x) ^ p.c[i];
    }
    return acc;
}

static bool solve_monic_quad48(uint64_t a, uint64_t b, uint64_t& r0_out, uint64_t& r1_out) noexcept {
    a &= kSyncGf48Mask;
    b &= kSyncGf48Mask;
    if (a == 0ULL) return false;
    const uint64_t inv_a = sync_core_gf48_inv(a);
    const uint64_t ratio = sync_core_gf48_mul(b, sync_core_gf48_sqr(inv_a));
    uint64_t z = 0ULL;
    if (!sync_core_solve_quad_unit(ratio, z)) return false;
    const uint64_t r0 = sync_core_gf48_mul(a, z);
    r0_out = r0;
    r1_out = r0 ^ a;
    return r0_out != r1_out;
}

static bool solve_cbrt48(uint64_t z, uint64_t& r_out) noexcept {
    z &= kSyncGf48Mask;
    if (z == 0ULL) { r_out = 0ULL; return true; }
    const uint64_t base = core_pow_inv3modM(z);
    const uint64_t b3   = sync_core_gf48_mul(sync_core_gf48_sqr(base), base);
    if (b3 == z) { r_out = base; return true; }
    if (sync_core_gf48_mul(b3, g_sync_tbl.omega) == z)  { r_out = sync_core_gf48_mul(base, g_sync_tbl.zeta9[1]); return true; }
    if (sync_core_gf48_mul(b3, g_sync_tbl.omega2) == z) { r_out = sync_core_gf48_mul(base, g_sync_tbl.zeta9[2]); return true; }
    return false;
}

/* Closed-form monic cubic X^3 + a X^2 + b X + c = 0 with 3 distinct roots in GF(2^48) (0 GCDs!) */
OCELOT_NOINLINE static bool solve_monic_cubic48(
    uint64_t a, uint64_t b, uint64_t c, uint64_t out3[3]) noexcept
{
    a &= kSyncGf48Mask; b &= kSyncGf48Mask; c &= kSyncGf48Mask;
    const uint64_t p = sync_core_gf48_sqr(a) ^ b;
    const uint64_t q = sync_core_gf48_mul(a, b) ^ c;
    if (q == 0ULL) return false; /* in char 2, q == 0 implies Y_1 = 0 and Y_2 == Y_3 */

    if (p == 0ULL) {
        uint64_t r0 = 0ULL;
        if (!solve_cbrt48(q, r0) || r0 == 0ULL) return false;
        out3[0] = r0 ^ a;
        out3[1] = sync_core_gf48_mul(r0, g_sync_tbl.omega)  ^ a;
        out3[2] = sync_core_gf48_mul(r0, g_sync_tbl.omega2) ^ a;
    } else {
        const uint64_t p3    = sync_core_gf48_mul(sync_core_gf48_sqr(p), p);
        const uint64_t q_inv = sync_core_gf48_inv(q);
        const uint64_t rhs   = sync_core_gf48_mul(p3, sync_core_gf48_sqr(q_inv));
        uint64_t w0 = 0ULL;
        if (!sync_core_solve_quad_unit(rhs, w0)) return false;
        const uint64_t z = sync_core_gf48_mul(q, w0);
        uint64_t t0 = 0ULL;
        if (!solve_cbrt48(z, t0) || t0 == 0ULL) return false;
        const uint64_t pt = sync_core_gf48_mul(p, sync_core_gf48_inv(t0));
        out3[0] = t0 ^ pt ^ a;
        out3[1] = sync_core_gf48_mul(t0, g_sync_tbl.omega)  ^ sync_core_gf48_mul(pt, g_sync_tbl.omega2) ^ a;
        out3[2] = sync_core_gf48_mul(t0, g_sync_tbl.omega2) ^ sync_core_gf48_mul(pt, g_sync_tbl.omega)  ^ a;
    }
    return (out3[0] != out3[1]) && (out3[0] != out3[2]) && (out3[1] != out3[2]);
}

/* Closed-form monic quartic X^4 + a X^3 + b X^2 + c X + d = 0 via cubic resolvent + Artin-Schreier quadratics (0 GCDs!) */
OCELOT_NOINLINE static bool solve_monic_quartic48(
    uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t out4[4]) noexcept
{
    a &= kSyncGf48Mask; b &= kSyncGf48Mask; c &= kSyncGf48Mask; d &= kSyncGf48Mask;
    const uint64_t rc1 = sync_core_gf48_mul(a, c);
    const uint64_t rc0 = sync_core_gf48_mul(sync_core_gf48_sqr(a), d) ^ sync_core_gf48_sqr(c);
    uint64_t gammas[3] = {0};
    if (!solve_monic_cubic48(b, rc1, rc0, gammas)) return false;

    /* At least two of the 3 distinct resolvent roots are nonzero! */
    const uint64_t g = (gammas[0] != 0ULL) ? gammas[0] : gammas[1];
    if (g == 0ULL) return false;

    uint64_t u1 = 0ULL, u2 = 0ULL;
    if (!solve_monic_quad48(g, d, u1, u2)) return false;

    const uint64_t s1 = sync_core_gf48_mul(c ^ sync_core_gf48_mul(a, u1), sync_core_gf48_inv(g));
    const uint64_t s2 = s1 ^ a;
    if (sync_core_gf48_mul(s1, s2) != (b ^ g)) return false;

    if (!solve_monic_quad48(s1, u1, out4[0], out4[1])) return false;
    if (!solve_monic_quad48(s2, u2, out4[2], out4[3])) return false;
    return (out4[0] != out4[2]) && (out4[0] != out4[3]) &&
           (out4[1] != out4[2]) && (out4[1] != out4[3]);
}

/* Precomputed X^(2^j) mod root_p(X) Frobenius table splitter for 5 <= deg <= 24
 * using per-call caller-arena `xpow_tbl` (6,912 B off stack, max `.su <= 5,248 B`). */
OCELOT_NOINLINE static bool factor_frobenius_table48(
    const CorePoly48& root_p,
    uint64_t* out_roots,
    uint32_t& out_cnt,
    SyncBchHeadScratch& xpow_tbl) noexcept
{
    const int32_t L = root_p.deg;
    memset(xpow_tbl, 0, sizeof(SyncBchHeadScratch));

    CorePoly48 xpow{};
    xpow.deg  = 1;
    xpow.c[0] = 0ULL;
    xpow.c[1] = 1ULL;
    for (uint32_t j = 0u; j < 48u; ++j) {
        for (int32_t k = 0; k <= xpow.deg && k < L; ++k) {
            sync_core_store_le48(xpow_tbl[j][k], xpow.c[k]);
        }
        xpow = poly_sqr_mod(xpow, root_p);
    }
    /* Complete-splitting pre-check: X^(2^48) == X (mod root_p) */
    if (xpow.deg != 1 || xpow.c[1] != 1ULL || xpow.c[0] != 0ULL) {
        return false;
    }

    struct WorkItem {
        CorePoly48 poly;
        uint32_t   next_b;
    };
    WorkItem work[8];
    uint32_t wlen = 0u;
    work[wlen++] = WorkItem{root_p, 0u};

    while (wlen > 0u) {
        const WorkItem item = work[--wlen];
        CorePoly48 cur = item.poly;
        poly_make_monic(cur);
        if (cur.deg <= 0) continue;
        if (cur.deg == 1) {
            out_roots[out_cnt++] = cur.c[0];
            continue;
        }
        if (cur.deg == 2) {
            uint64_t r0 = 0ULL, r1 = 0ULL;
            if (!solve_monic_quad48(cur.c[1], cur.c[0], r0, r1)) return false;
            out_roots[out_cnt++] = r0;
            out_roots[out_cnt++] = r1;
            continue;
        }
        if (cur.deg == 3) {
            uint64_t r3[3] = {0};
            if (!solve_monic_cubic48(cur.c[2], cur.c[1], cur.c[0], r3)) return false;
            out_roots[out_cnt++] = r3[0];
            out_roots[out_cnt++] = r3[1];
            out_roots[out_cnt++] = r3[2];
            continue;
        }
        if (cur.deg == 4) {
            uint64_t r4[4] = {0};
            if (!solve_monic_quartic48(cur.c[3], cur.c[2], cur.c[1], cur.c[0], r4)) return false;
            for (unsigned u = 0u; u < 4u; ++u) out_roots[out_cnt++] = r4[u];
            continue;
        }

        bool split_ok = false;
        for (uint32_t b = item.next_b; b < 48u; ++b) {
            CorePoly48 tr_root{};
            tr_root.deg = L - 1;
            for (int32_t k = 0; k < L; ++k) tr_root.c[k] = 0ULL;

            uint64_t alpha_j = uint64_t{1} << b;
            for (uint32_t j = 0u; j < 48u; ++j) {
                if (alpha_j == 1ULL) {
                    for (int32_t k = 0; k < L; ++k) {
                        tr_root.c[k] ^= sync_core_load_le48(xpow_tbl[j][k]);
                    }
                } else {
                    for (int32_t k = 0; k < L; ++k) {
                        const uint64_t cjk = sync_core_load_le48(xpow_tbl[j][k]);
                        if (cjk != 0ULL) tr_root.c[k] ^= sync_core_gf48_mul(alpha_j, cjk);
                    }
                }
                alpha_j = sync_core_gf48_sqr(alpha_j);
            }
            poly_norm(tr_root);
            CorePoly48 tr = (cur.deg < L) ? poly_mod(tr_root, cur) : tr_root;
            CorePoly48 g  = poly_gcd(cur, tr);
            if (g.deg >= 1 && g.deg < cur.deg) {
                CorePoly48 q = poly_div_exact(cur, g);
                if (wlen + 2u > 8u) return false;
                if (g.deg < q.deg) {
                    work[wlen++] = WorkItem{q, b + 1u};
                    work[wlen++] = WorkItem{g, b + 1u};
                } else {
                    work[wlen++] = WorkItem{g, b + 1u};
                    work[wlen++] = WorkItem{q, b + 1u};
                }
                split_ok = true;
                break;
            }
        }
        if (!split_ok) return false;
    }
    return true;
}

/* Closed-form L <= 4 + deterministic precomputed-Frobenius splitter for 5 <= L <= 24 */
OCELOT_NOINLINE static bool factor_all_linear_roots(
    const CorePoly48& f_in,
    uint64_t* out_roots,
    uint32_t& out_cnt,
    SyncBchHeadScratch& xpow_scratch) noexcept
{
    out_cnt = 0u;
    if (f_in.deg == 0) return true;
    if (f_in.deg < 0 || f_in.deg > 24) return false;

    CorePoly48 cur = f_in;
    poly_make_monic(cur);
    if (cur.deg == 1) {
        out_roots[out_cnt++] = cur.c[0];
        return true;
    }
    if (cur.deg == 2) {
        uint64_t r0 = 0ULL, r1 = 0ULL;
        if (!solve_monic_quad48(cur.c[1], cur.c[0], r0, r1)) return false;
        out_roots[out_cnt++] = r0;
        out_roots[out_cnt++] = r1;
        return true;
    }
    if (cur.deg == 3) {
        uint64_t r3[3] = {0};
        if (!solve_monic_cubic48(cur.c[2], cur.c[1], cur.c[0], r3)) return false;
        out_roots[out_cnt++] = r3[0];
        out_roots[out_cnt++] = r3[1];
        out_roots[out_cnt++] = r3[2];
        return true;
    }
    if (cur.deg == 4) {
        uint64_t r4[4] = {0};
        if (!solve_monic_quartic48(cur.c[3], cur.c[2], cur.c[1], cur.c[0], r4)) return false;
        for (unsigned u = 0u; u < 4u; ++u) out_roots[out_cnt++] = r4[u];
        return true;
    }
    return factor_frobenius_table48(cur, out_roots, out_cnt, xpow_scratch);
}
} // namespace

uint64_t sync_core_gf48_mul(uint64_t a, uint64_t b) noexcept {
    a &= kSyncGf48Mask;
    b &= kSyncGf48Mask;
    /* Unreduced 4-bit multiples 0..15 * a (max degree <= 47 + 3 = 50 < 64) */
    const uint64_t a2 = a << 1u;
    const uint64_t a4 = a << 2u;
    const uint64_t a8 = a << 3u;
    const uint64_t tbl[16] = {
        0ULL,            a,               a2,              a2 ^ a,
        a4,              a4 ^ a,          a4 ^ a2,         a4 ^ a2 ^ a,
        a8,              a8 ^ a,          a8 ^ a2,         a8 ^ a2 ^ a,
        a8 ^ a4,         a8 ^ a4 ^ a,     a8 ^ a4 ^ a2,    a8 ^ a4 ^ a2 ^ a
    };
    uint64_t lo = tbl[b & 15ULL];
    uint64_t hi = 0ULL;
    for (unsigned s = 4u; s < 48u; s += 4u) {
        const uint64_t p = tbl[(b >> s) & 15ULL];
        lo ^= (p << s);
        if (s >= 16u) {
            hi ^= (p >> (64u - s));
        }
    }
    return core_gf48_fold(lo, hi);
}

uint64_t sync_core_gf48_sqr(uint64_t a) noexcept {
    a &= kSyncGf48Mask;
    uint64_t lo = 0ULL, hi = 0ULL;
    for (unsigned ib = 0u; ib < 6u; ++ib) {
        const uint8_t x    = static_cast<uint8_t>((a >> (ib * 8u)) & 0xFFULL);
        const uint16_t sq8 = static_cast<uint16_t>(g_sync_tbl.clmul4x4[x & 15u][x & 15u]) |
                             (static_cast<uint16_t>(g_sync_tbl.clmul4x4[x >> 4u][x >> 4u]) << 8u);
        const unsigned sh = ib * 16u;
        if (sh < 64u) lo ^= static_cast<uint64_t>(sq8) << sh;
        else          hi ^= static_cast<uint64_t>(sq8) << (sh - 64u);
    }
    return core_gf48_fold(lo, hi);
}

uint64_t sync_core_gf48_inv(uint64_t a) noexcept {
    a &= kSyncGf48Mask;
    if (a == 0ULL) return 0ULL;
    const uint64_t x2  = sync_core_gf48_mul(core_frob(a,  0u), a);
    const uint64_t x3  = sync_core_gf48_mul(core_frob(x2, 0u), a);
    const uint64_t x6  = sync_core_gf48_mul(core_frob(x3, 2u), x3);
    const uint64_t x12 = sync_core_gf48_mul(core_frob(x6, 5u), x6);
    const uint64_t x5  = sync_core_gf48_mul(core_frob(x3, 1u), x2);
    const uint64_t x11 = sync_core_gf48_mul(core_frob(x6, 4u), x5);
    const uint64_t x23 = sync_core_gf48_mul(core_frob(x12, 6u), x11);
    const uint64_t x24 = sync_core_gf48_mul(core_frob(x12, 7u), x12);
    const uint64_t x47 = sync_core_gf48_mul(core_frob(x24, 9u), x23);
    return core_frob(x47, 0u);
}

uint64_t sync_core_gf48_pow(uint64_t a, uint64_t e) noexcept {
    uint64_t res  = 1ULL;
    uint64_t base = a & kSyncGf48Mask;
    while (e > 0ULL) {
        if ((e & 1ULL) != 0ULL) res = sync_core_gf48_mul(res, base);
        e >>= 1u;
        if (e > 0ULL) base = sync_core_gf48_sqr(base);
    }
    return res;
}

uint64_t sync_core_bitrev48(uint64_t x) noexcept {
    static constexpr uint8_t kNibRev[16] = {
        0x0u,0x8u,0x4u,0xCu,0x2u,0xAu,0x6u,0xEu,0x1u,0x9u,0x5u,0xDu,0x3u,0xBu,0x7u,0xFu
    };
    x &= kSyncGf48Mask;
    uint64_t r = 0ULL;
    for (unsigned b = 0u; b < 6u; ++b) {
        const uint8_t v  = static_cast<uint8_t>((x >> (b * 8u)) & 0xFFULL);
        const uint8_t rv = static_cast<uint8_t>((kNibRev[v & 15u] << 4u) | kNibRev[v >> 4u]);
        r |= static_cast<uint64_t>(rv) << ((5u - b) * 8u);
    }
    return r;
}

uint64_t sync_core_pi1(uint64_t u48) noexcept {
    uint64_t r = 0ULL;
    u48 &= kSyncGf48Mask;
    for (unsigned nib = 0u; nib < 12u; ++nib) {
        r ^= g_sync_tbl.pi1_nibble[nib][(u48 >> (nib * 4u)) & 15ULL];
    }
    return r;
}

uint64_t sync_core_pi1_inv(uint64_t ut) noexcept {
    uint64_t r = 0ULL;
    ut &= kSyncGf48Mask;
    for (unsigned nib = 0u; nib < 12u; ++nib) {
        r ^= g_sync_tbl.pi1_inv_nibble[nib][(ut >> (nib * 4u)) & 15ULL];
    }
    return r;
}

bool sync_core_solve_quad_unit(uint64_t c, uint64_t& z_out) noexcept {
    c &= kSyncGf48Mask;
    if (core_parity64(c & g_sync_tbl.trace_mask) != 0u) return false;
    uint64_t z = 0ULL;
    for (unsigned nib = 0u; nib < 12u; ++nib) {
        z ^= g_sync_tbl.as_nibble[nib][(c >> (nib * 4u)) & 15ULL];
    }
    z_out = z;
    return true;
}

bool sync_core_solve_bch3_cell(
    uint8_t parity,
    uint64_t S1,
    uint64_t S3,
    uint64_t S5,
    uint64_t out_roots[3],
    uint8_t& out_deg) noexcept
{
    S1 &= kSyncGf48Mask; S3 &= kSyncGf48Mask; S5 &= kSyncGf48Mask;
    out_deg = 0u;
    if ((parity & 1u) == 0u) {
        if (S1 == 0ULL && S3 == 0ULL && S5 == 0ULL) return true;
        if (S1 == 0ULL) return false;
        const uint64_t s1_2 = sync_core_gf48_sqr(S1);
        const uint64_t s1_3 = sync_core_gf48_mul(s1_2, S1);
        const uint64_t s1_5 = sync_core_gf48_mul(sync_core_gf48_sqr(s1_2), S1);
        const uint64_t D3   = S3 ^ s1_3;
        const uint64_t D5   = S5 ^ s1_5;
        if (sync_core_gf48_mul(S1, D5) != sync_core_gf48_mul(D3, S3)) return false;
        uint64_t u1 = 0ULL, u2 = 0ULL;
        if (D3 == 0ULL) {
            u1 = 0ULL;
            u2 = S1;
        } else {
            const uint64_t rhs = sync_core_gf48_mul(D3, sync_core_gf48_inv(s1_3));
            uint64_t z = 0ULL;
            if (!sync_core_solve_quad_unit(rhs, z)) return false;
            u1 = sync_core_gf48_mul(S1, z);
            u2 = u1 ^ S1;
        }
        if (u1 == u2) return false;
        if (u1 > u2) { const uint64_t t = u1; u1 = u2; u2 = t; }
        out_roots[0] = u1;
        out_roots[1] = u2;
        out_deg = 2u;
        return true;
    }

    const uint64_t s1_2 = sync_core_gf48_sqr(S1);
    const uint64_t s1_3 = sync_core_gf48_mul(s1_2, S1);
    const uint64_t s1_5 = sync_core_gf48_mul(sync_core_gf48_sqr(s1_2), S1);
    const uint64_t D3   = S3 ^ s1_3;
    if (D3 == 0ULL) {
        if (S5 != s1_5) return false;
        out_roots[0] = S1;
        out_deg = 1u;
        return true;
    }

    const uint64_t D3_inv = sync_core_gf48_inv(D3);
    const uint64_t p      = sync_core_gf48_mul(S5 ^ s1_5, D3_inv);
    const uint64_t q      = D3;

    if (p == 0ULL) {
        const uint64_t base = core_pow_inv3modM(q);
        const uint64_t b3   = sync_core_gf48_mul(sync_core_gf48_sqr(base), base);
        uint64_t r0 = 0ULL;
        bool found = false;
        if (b3 == q) { r0 = base; found = true; }
        else if (sync_core_gf48_mul(b3, g_sync_tbl.omega) == q)  { r0 = sync_core_gf48_mul(base, g_sync_tbl.zeta9[1]); found = true; }
        else if (sync_core_gf48_mul(b3, g_sync_tbl.omega2) == q) { r0 = sync_core_gf48_mul(base, g_sync_tbl.zeta9[2]); found = true; }
        if (!found) return false;
        out_roots[0] = r0 ^ S1;
        out_roots[1] = sync_core_gf48_mul(r0, g_sync_tbl.omega)  ^ S1;
        out_roots[2] = sync_core_gf48_mul(r0, g_sync_tbl.omega2) ^ S1;
    } else {
        const uint64_t p3 = sync_core_gf48_mul(sync_core_gf48_sqr(p), p);
        const uint64_t c  = sync_core_gf48_mul(p3, sync_core_gf48_sqr(D3_inv));
        uint64_t w0 = 0ULL;
        if (!sync_core_solve_quad_unit(c, w0)) return false;
        const uint64_t z    = sync_core_gf48_mul(q, w0);
        const uint64_t base = core_pow_inv3modM(z);
        const uint64_t b3   = sync_core_gf48_mul(sync_core_gf48_sqr(base), base);
        uint64_t t0 = 0ULL;
        bool found = false;
        if (b3 == z) { t0 = base; found = true; }
        else if (sync_core_gf48_mul(b3, g_sync_tbl.omega) == z)  { t0 = sync_core_gf48_mul(base, g_sync_tbl.zeta9[1]); found = true; }
        else if (sync_core_gf48_mul(b3, g_sync_tbl.omega2) == z) { t0 = sync_core_gf48_mul(base, g_sync_tbl.zeta9[2]); found = true; }
        if (!found || t0 == 0ULL) return false;
        const uint64_t pt = sync_core_gf48_mul(p, sync_core_gf48_inv(t0));
        out_roots[0] = t0 ^ pt ^ S1;
        out_roots[1] = sync_core_gf48_mul(t0, g_sync_tbl.omega)  ^ sync_core_gf48_mul(pt, g_sync_tbl.omega2) ^ S1;
        out_roots[2] = sync_core_gf48_mul(t0, g_sync_tbl.omega2) ^ sync_core_gf48_mul(pt, g_sync_tbl.omega)  ^ S1;
    }

    if (out_roots[0] > out_roots[1]) { const uint64_t t = out_roots[0]; out_roots[0] = out_roots[1]; out_roots[1] = t; }
    if (out_roots[1] > out_roots[2]) { const uint64_t t = out_roots[1]; out_roots[1] = out_roots[2]; out_roots[2] = t; }
    if (out_roots[0] > out_roots[1]) { const uint64_t t = out_roots[0]; out_roots[0] = out_roots[1]; out_roots[1] = t; }
    if (out_roots[0] == out_roots[1] || out_roots[1] == out_roots[2]) return false;

    const uint64_t r0 = out_roots[0], r1 = out_roots[1], r2 = out_roots[2];
    if ((r0 ^ r1 ^ r2) != S1) return false;
    const uint64_t r0_2 = sync_core_gf48_sqr(r0), r1_2 = sync_core_gf48_sqr(r1), r2_2 = sync_core_gf48_sqr(r2);
    if ((sync_core_gf48_mul(r0_2, r0) ^ sync_core_gf48_mul(r1_2, r1) ^ sync_core_gf48_mul(r2_2, r2)) != S3) return false;
    if ((sync_core_gf48_mul(sync_core_gf48_sqr(r0_2), r0) ^
         sync_core_gf48_mul(sync_core_gf48_sqr(r1_2), r1) ^
         sync_core_gf48_mul(sync_core_gf48_sqr(r2_2), r2)) != S5) return false;
    out_deg = 3u;
    return true;
}

bool sync_core_solve_bch_head(
    const uint64_t* S_odd,
    uint32_t num_odd_moments,
    uint8_t parity,
    uint32_t max_t,
    uint64_t* out_roots,
    uint32_t& out_count,
    SyncBchHeadScratch& xpow_scratch) noexcept
{
    out_count = 0u;
    if (num_odd_moments < 3u) return false;
    if (num_odd_moments > 24u) num_odd_moments = 24u;

    /* Expand 2*m consecutive syndromes S_1 .. S_{2m} via Frobenius S_{2j} = S_j^2 */
    const uint32_t n_syn = 2u * num_odd_moments;
    uint64_t S[49] = {0};
    bool all_zero = true;
    for (uint32_t k = 1u; k <= num_odd_moments; ++k) {
        const uint64_t v = S_odd[k - 1u] & kSyncGf48Mask;
        S[2u * k - 1u] = v;
        if (v != 0ULL) all_zero = false;
    }
    for (uint32_t j = 2u; j <= n_syn; j += 2u) {
        S[j] = sync_core_gf48_sqr(S[j >> 1u]);
    }

    if (all_zero) {
        if ((parity & 1u) == 1u) {
            if (max_t < 1u) return false;
            out_roots[0] = 0ULL;
            out_count    = 1u;
        }
        return true;
    }

    /* Odd-step binary Berlekamp-Massey over S[1..n_syn]: strictly valid for unweighted binary
     * power sums where S_{2j} = S_j^2 implies even-step discrepancies vanish identically
     * while still advancing the shift m_step. */
    uint64_t C[49] = {0}, B[49] = {0}, T[49] = {0};
    C[0] = 1ULL;
    B[0] = 1ULL;
    uint32_t L = 0u, m_step = 1u;
    uint64_t b_val = 1ULL;

    for (uint32_t n = 1u; n <= n_syn; n += 2u) {
        uint64_t d = S[n];
        for (uint32_t i = 1u; i <= L; ++i) {
            if (C[i] != 0ULL && S[n - i] != 0ULL) {
                d ^= sync_core_gf48_mul(C[i], S[n - i]);
            }
        }
        if (d == 0ULL) {
            m_step += 2u;
        } else {
            memcpy(T, C, sizeof(C));
            const uint64_t coef = sync_core_gf48_mul(d, sync_core_gf48_inv(b_val));
            for (uint32_t i = 0u; i + m_step <= n_syn; ++i) {
                if (B[i] != 0ULL) C[i + m_step] ^= sync_core_gf48_mul(coef, B[i]);
            }
            if (2u * L <= n - 1u) {
                L      = n - L;
                memcpy(B, T, sizeof(B));
                b_val  = d;
                m_step = 2u;
            } else {
                m_step += 2u;
            }
        }
    }

    if (L == 0u || L > max_t || L > 24u) return false;
    if (C[L] == 0ULL) return false;

    /* Reciprocal monic root polynomial P(X) = X^L + C[1]*X^{L-1} + ... + C[L] = prod (X + u_i) for nonzero roots u_i */
    CorePoly48 P{};
    P.deg = static_cast<int32_t>(L);
    for (uint32_t i = 0u; i <= L; ++i) {
        P.c[L - i] = C[i];
    }
    if (P.c[0] == 0ULL) return false;

    uint64_t nz_roots[24] = {0};
    uint32_t nz_cnt = 0u;
    if (!factor_all_linear_roots(P, nz_roots, nz_cnt, xpow_scratch) || nz_cnt != L) return false;

    /* Insertion sort & verify distinctness + evaluation P(r) == 0 */
    for (uint32_t i = 0u; i < nz_cnt; ++i) {
        if (nz_roots[i] == 0ULL || poly_eval(P, nz_roots[i]) != 0ULL) return false;
        uint64_t key = nz_roots[i];
        uint32_t j = i;
        while (j > 0u && nz_roots[j - 1u] > key) {
            nz_roots[j] = nz_roots[j - 1u];
            --j;
        }
        nz_roots[j] = key;
    }
    for (uint32_t i = 1u; i < nz_cnt; ++i) {
        if (nz_roots[i] == nz_roots[i - 1u]) return false;
    }

    /* Check parity for presence of locator `u48 == 0` (which contributes 0 to all S_1..S_{2m} but 1 to parity!) */
    const bool has_zero_root = ((nz_cnt & 1u) != static_cast<uint32_t>(parity & 1u));
    const uint32_t tot_cnt = nz_cnt + (has_zero_root ? 1u : 0u);
    if (tot_cnt > max_t) return false;

    /* Forward geometric r^2 verification against ALL received odd moments S_1, S_3, ..., S_{2m-1}
     * reusing the dead S[0..num_odd_moments-1] buffer (0 extra stack bytes). */
    for (uint32_t k = 0u; k < num_odd_moments; ++k) {
        S[k] = 0ULL;
    }
    for (uint32_t i = 0u; i < nz_cnt; ++i) {
        uint64_t pwr = nz_roots[i];
        const uint64_t r2 = sync_core_gf48_sqr(pwr);
        S[0] ^= pwr;
        for (uint32_t k = 1u; k < num_odd_moments; ++k) {
            pwr = sync_core_gf48_mul(pwr, r2);
            S[k] ^= pwr;
        }
    }
    for (uint32_t k = 0u; k < num_odd_moments; ++k) {
        if (S[k] != (S_odd[k] & kSyncGf48Mask)) return false;
    }

    uint32_t w = 0u;
    if (has_zero_root) out_roots[w++] = 0ULL;
    for (uint32_t i = 0u; i < nz_cnt; ++i) out_roots[w++] = nz_roots[i];
    out_count = w;
    return true;
}

} // namespace ocelot

OCELOT_SWIFTPM_BASELINE_END
