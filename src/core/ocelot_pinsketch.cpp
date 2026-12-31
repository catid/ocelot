/*
 * Ocelot Packet-0 PinSketch Capacity-32 GF(2^64) (0x1B) BCH Decoder
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Algorithm:
 *   1. Pre-BM Newton-identity fastpaths for d in {1, 2} (cap >= 3) and inversion-free d = 3
 *      (cap >= 4, covering both S_1 != 0 and zero-sum S_1 == 0 triples), verified across all
 *      cap odd syndromes inside OCELOT_NOINLINE helpers before touching caller outputs.
 *   2. Reconstruct S_1..S_{2*cap} via S_{2k} = S_k^2 and run 32-step odd-only inversion-free
 *      Berlekamp-Massey over GF(2^64) (d_{2k} == 0 identically for unweighted binary power sums,
 *      1 single terminal inversion) -> monic Lambda(x), L <= cap.
 *   3. Closed-form base solvers for L in {1, 2, 3, 4} (0 polynomial squarings, 0 Euclidean GCDs):
 *      addition-chain 0x1C71C71C71C71C72 Cardano cubic (6 multiplies + 61 table-spread squarings,
 *      0 extra lookup tables) and Montgomery batch-inverted Ferrari quartic (covering singular
 *      resolvent rc0 == 0 and zero-sum quartics + 2-lane Artin-Schreier).
 *   4. For 5 <= L <= 32: square-free check gcd(Lambda, deriv(Lambda)) == 1 + fused 64-step
 *      Frobenius chain x^(2^i) mod Lambda(x) simultaneously verifying x^(2^64) == x (mod Lambda)
 *      and building adaptive 4/8-wide trace batches Tr(T^b * x) mod Lambda(x), followed by
 *      deterministic Berlekamp trace splitting (terminating at deg <= 4 on software-GF64 ISAs and
 *      deg <= 2 on hardware-CLMUL ISAs, <= 8 KiB .su, 0 speculative caller-output mutation).
 */

#include "ocelot_core_internal.hpp"

#include "../internal/ocelot_swiftpm_baseline.hpp"
OCELOT_SWIFTPM_BASELINE_BEGIN

namespace ocelot {
namespace {

struct Poly32 {
    uint32_t deg;
    uint64_t c[33]; /* ascending: c[0] + c[1]*x + ... + c[deg]*x^deg */
};

static constexpr uint32_t kTraceBatch = 8u;

/* Compile-time GF(2^64) (T^64 + T^4 + T^3 + T + 1) primitive 3rd root of unity omega in GF(4) \ GF(2) */
consteval uint64_t ce_gf64_mul(uint64_t a, uint64_t b) noexcept {
    uint64_t res = 0ULL;
    for (int i = 0; i < 64; ++i) {
        if ((b >> i) & 1ULL) res ^= a;
        const uint64_t hi = a >> 63u;
        a <<= 1u;
        if (hi) a ^= 0x1BULL;
    }
    return res;
}

consteval uint64_t ce_gf64_pow(uint64_t base, uint64_t exp) noexcept {
    uint64_t r = 1ULL;
    while (exp > 0ULL) {
        if (exp & 1ULL) r = ce_gf64_mul(r, base);
        base = ce_gf64_mul(base, base);
        exp >>= 1u;
    }
    return r;
}

consteval uint64_t ce_find_gf64_omega() noexcept {
    constexpr uint64_t kM64 = (~uint64_t{0}) / 3ULL; /* (2^64 - 1) / 3 = 0x5555555555555555 */
    for (uint64_t g = 2ULL; g < 64ULL; ++g) {
        const uint64_t w = ce_gf64_pow(g, kM64);
        if (w != 0ULL && w != 1ULL && ce_gf64_mul(w, w) == (w ^ 1ULL)) {
            return w;
        }
    }
    return 0ULL;
}

static constexpr uint64_t kGf64Omega  = ce_find_gf64_omega();
static constexpr uint64_t kGf64Omega2 = kGf64Omega ^ 1ULL;
static_assert(kGf64Omega != 0ULL && ce_gf64_mul(kGf64Omega, kGf64Omega) == kGf64Omega2);
static_assert(ce_gf64_mul(kGf64Omega2, kGf64Omega) == 1ULL);

static inline bool has_hw_clmul(const OcelotKernelTable* kt) noexcept {
    switch (kt->isa_id) {
        case OCELOT_ISA_SSSE3:
        case OCELOT_ISA_AVX2:
        case OCELOT_ISA_AVX2_GFNI:
        case OCELOT_ISA_AVX512:
        case OCELOT_ISA_AVX512_GFNI_VAES:
        case OCELOT_ISA_NEON_PMULL:
            return true;
        default:
            return false;
    }
}

static inline uint64_t gf64_mul_fast(const OcelotKernelTable* kt, uint64_t a, uint64_t b) noexcept {
    if (has_hw_clmul(kt)) {
        uint64_t out = 0ULL;
        kt->gf64_mul_batch(&a, &b, &out, 1u);
        return out;
    }
    return gf64_mul(a, b);
}

static inline uint64_t gf64_inv_fast(const OcelotKernelTable* kt, uint64_t a) noexcept {
    return has_hw_clmul(kt) ? gf64_inv_hw(kt, a) : gf64_inv(a);
}

static inline bool gf64_solve_quadratic_with_inv(
    const OcelotKernelTable* kt,
    uint64_t s1,
    uint64_t s1_inv,
    uint64_t c0,
    uint64_t& out_r0,
    uint64_t& out_r1) noexcept {
    if (s1 == 0ULL) return false;
    const uint64_t h = gf64_mul_fast(kt, c0, gf64_sq(s1_inv));
    uint64_t u = 0ULL;
    uint8_t valid = 0u;
    kt->gf64_artin_schreier_batch(&h, &u, &valid, 1u);
    if (!valid) return false;
    const uint64_t a = gf64_mul_fast(kt, s1, u);
    const uint64_t b = a ^ s1;
    if (a == b) return false;
    out_r0 = (a < b) ? a : b;
    out_r1 = (a < b) ? b : a;
    return true;
}

static inline bool gf64_solve_quadratic_fast(
    const OcelotKernelTable* kt,
    uint64_t s1,
    uint64_t c0,
    uint64_t& out_r0,
    uint64_t& out_r1) noexcept {
    if (s1 == 0ULL) return false;
    return gf64_solve_quadratic_with_inv(kt, s1, gf64_inv_fast(kt, s1), c0, out_r0, out_r1);
}

/*
 * Structured addition-chain exponentiation z^e_3 in GF(2^64), where:
 *   e_3 = ((2^64 - 1)/3 + 1)/3 = 0x1C71C71C71C71C72ULL
 * Binary structure of 0x1C71C71C71C71C72:
 *   0x1C7 = (7 << 6) | 7 = (2^3 - 1) * (2^6 + 1)
 *   0x1C71C71C71C71C72 = ((0x1C7 * (1 + 2^12 + 2^24 + 2^36 + 2^48)) << 4) | 2
 * Total cost: 6 field multiplies + 61 O(1) table-spread squarings.
 */
static inline uint64_t gf64_cbrt_checked(const OcelotKernelTable* kt, uint64_t z, bool& ok) noexcept {
    if (z == 0ULL) { ok = true; return 0ULL; }
    const uint64_t z2  = gf64_sq(z);
    const uint64_t z4  = gf64_sq(z2);
    const uint64_t z7  = gf64_mul_fast(kt, gf64_mul_fast(kt, z4, z2), z); /* exp = 0x7 */

    uint64_t t = z7;
    for (int i = 0; i < 6; ++i) t = gf64_sq(t);
    const uint64_t u12 = gf64_mul_fast(kt, t, z7);                        /* exp = 0x1C7 (12 bits) */

    t = u12;
    for (int i = 0; i < 12; ++i) t = gf64_sq(t);
    const uint64_t u24 = gf64_mul_fast(kt, t, u12);                       /* exp = 0x1C71C7 (24 bits) */

    t = u24;
    for (int i = 0; i < 24; ++i) t = gf64_sq(t);
    const uint64_t u48 = gf64_mul_fast(kt, t, u24);                       /* exp = 0x1C71C71C71C7 (48 bits) */

    t = u48;
    for (int i = 0; i < 12; ++i) t = gf64_sq(t);
    const uint64_t u60 = gf64_mul_fast(kt, t, u12);                       /* exp = 0x1C71C71C71C71C7 (60 bits) */

    t = u60;
    for (int i = 0; i < 4; ++i) t = gf64_sq(t);
    const uint64_t r = gf64_mul_fast(kt, t, z2);                          /* exp = 0x1C71C71C71C71C72 */

    ok = (gf64_mul_fast(kt, gf64_sq(r), r) == z);
    return r;
}

/* Closed-form monic cubic X^3 ^ a X^2 ^ b X ^ c = 0 for 3 distinct nonzero roots in GF(2^64) */
OCELOT_NOINLINE static bool gf64_solve_monic_cubic_nz(
    const OcelotKernelTable* kt,
    uint64_t a,
    uint64_t b,
    uint64_t c,
    uint64_t out3[3]) noexcept {
    if (c == 0ULL) return false;
    const uint64_t p = gf64_sq(a) ^ b;
    const uint64_t q = gf64_mul_fast(kt, a, b) ^ c;
    if (q == 0ULL) return false; /* double root in char 2 */

    if (p == 0ULL) {
        bool ok = false;
        const uint64_t r0 = gf64_cbrt_checked(kt, q, ok);
        if (!ok || r0 == 0ULL) return false;
        out3[0] = r0 ^ a;
        out3[1] = gf64_mul_fast(kt, r0, kGf64Omega) ^ a;
        out3[2] = gf64_mul_fast(kt, r0, kGf64Omega2) ^ a;
    } else {
        const uint64_t p3 = gf64_mul_fast(kt, gf64_sq(p), p);
        uint64_t u1 = 0ULL, u2 = 0ULL;
        if (!gf64_solve_quadratic_fast(kt, q, p3, u1, u2) || u1 == 0ULL) return false;
        bool ok = false;
        const uint64_t t0 = gf64_cbrt_checked(kt, u1, ok);
        if (!ok || t0 == 0ULL) return false;
        const uint64_t v0 = gf64_mul_fast(kt, p, gf64_inv_fast(kt, t0));
        const uint64_t lhs[4] = {t0, v0, t0, v0};
        const uint64_t rhs[4] = {kGf64Omega, kGf64Omega2, kGf64Omega2, kGf64Omega};
        uint64_t pr[4];
        kt->gf64_mul_batch(lhs, rhs, pr, 4u);
        out3[0] = t0 ^ v0 ^ a;
        out3[1] = pr[0] ^ pr[1] ^ a;
        out3[2] = pr[2] ^ pr[3] ^ a;
    }
    if (out3[0] == 0ULL || out3[1] == 0ULL || out3[2] == 0ULL) return false;
    return (out3[0] != out3[1]) && (out3[0] != out3[2]) && (out3[1] != out3[2]);
}

/* Closed-form monic quartic X^4 ^ a X^3 ^ b X^2 ^ c X ^ d = 0 for 4 distinct nonzero roots in GF(2^64).
 * Batch-inverts (g, b ^ g) = (g, s1 * s2) in one inversion + 2-lane Artin-Schreier batch. */
OCELOT_NOINLINE static bool gf64_solve_monic_quartic_nz(
    const OcelotKernelTable* kt,
    uint64_t a,
    uint64_t b,
    uint64_t c,
    uint64_t d,
    uint64_t out4[4]) noexcept {
    if (d == 0ULL) return false;
    const uint64_t rc1 = gf64_mul_fast(kt, a, c);
    const uint64_t rc0 = gf64_mul_fast(kt, gf64_sq(a), d) ^ gf64_sq(c);

    uint64_t g = 0ULL;
    if (rc0 == 0ULL) {
        if (b == 0ULL) return false;
        if (rc1 == 0ULL) {
            g = b;
        } else {
            uint64_t g0 = 0ULL, g1 = 0ULL;
            if (!gf64_solve_quadratic_fast(kt, b, rc1, g0, g1)) return false;
            g = (g0 != 0ULL) ? g0 : g1;
        }
    } else {
        uint64_t gammas[3];
        if (!gf64_solve_monic_cubic_nz(kt, b, rc1, rc0, gammas)) return false;
        g = gammas[0];
    }
    if (g == 0ULL) return false;
    const uint64_t bg = b ^ g;
    if (bg == 0ULL) return false; /* s1 * s2 == 0 => double root */

    /* Batch-invert g and bg = (b ^ g) = s1 * s2 in ONE gf64_inv_fast call */
    const uint64_t g_bg = gf64_mul_fast(kt, g, bg);
    const uint64_t inv_g_bg = gf64_inv_fast(kt, g_bg);
    const uint64_t g_inv  = gf64_mul_fast(kt, bg, inv_g_bg);
    const uint64_t bg_inv = gf64_mul_fast(kt, g,  inv_g_bg);

    uint64_t u1 = 0ULL, u2 = 0ULL;
    if (!gf64_solve_quadratic_with_inv(kt, g, g_inv, d, u1, u2)) return false;

    const uint64_t s1 = gf64_mul_fast(kt, c ^ gf64_mul_fast(kt, a, u1), g_inv);
    const uint64_t s2 = s1 ^ a;
    if (s1 == 0ULL || s2 == 0ULL || gf64_mul_fast(kt, s1, s2) != bg) return false;

    const uint64_t s1_inv = gf64_mul_fast(kt, s2, bg_inv);
    const uint64_t s2_inv = gf64_mul_fast(kt, s1, bg_inv);
    const uint64_t h_in[2] = {
        gf64_mul_fast(kt, u1, gf64_sq(s1_inv)),
        gf64_mul_fast(kt, u2, gf64_sq(s2_inv))
    };
    uint64_t u_out[2] = {};
    uint8_t valid[2] = {};
    kt->gf64_artin_schreier_batch(h_in, u_out, valid, 2u);
    if (!valid[0] || !valid[1]) return false;

    out4[0] = gf64_mul_fast(kt, s1, u_out[0]);
    out4[1] = out4[0] ^ s1;
    out4[2] = gf64_mul_fast(kt, s2, u_out[1]);
    out4[3] = out4[2] ^ s2;
    if (out4[0] == 0ULL || out4[1] == 0ULL || out4[2] == 0ULL || out4[3] == 0ULL) return false;
    return (out4[0] != out4[1]) && (out4[2] != out4[3]) &&
           (out4[0] != out4[2]) && (out4[0] != out4[3]) &&
           (out4[1] != out4[2]) && (out4[1] != out4[3]);
}

static inline void poly_zero(Poly32& p) noexcept {
    p.deg = 0u;
    memset(p.c, 0, sizeof(p.c));
}

static inline void poly_trim(Poly32& p) noexcept {
    while (p.deg > 0u && p.c[p.deg] == 0ULL) {
        --p.deg;
    }
}

static inline bool poly_is_zero(const Poly32& p) noexcept {
    return p.deg == 0u && p.c[0] == 0ULL;
}

static inline void poly_make_monic(const OcelotKernelTable* kt, Poly32& p) noexcept {
    poly_trim(p);
    if (poly_is_zero(p)) return;
    const uint64_t lead = p.c[p.deg];
    if (lead == 1ULL) return;
    const uint64_t inv = gf64_inv_hw(kt, lead);
    if (p.deg > 0u) {
        uint64_t scaled[32];
        memset(scaled, 0, p.deg * sizeof(uint64_t));
        kt->gf64_mul_scalar_xor_batch(inv, p.c, scaled, p.deg);
        memcpy(p.c, scaled, p.deg * sizeof(uint64_t));
    }
    p.c[p.deg] = 1ULL;
}

/* R = A mod B (B must be monic with B.deg >= 1) */
static void poly_mod_monic(const OcelotKernelTable* kt, const Poly32& a, const Poly32& b, Poly32& r) noexcept {
    r = a;
    poly_trim(r);
    if (poly_is_zero(r) || r.deg < b.deg) return;
    for (int k = static_cast<int>(r.deg); k >= static_cast<int>(b.deg); --k) {
        const uint64_t lead = r.c[k];
        if (lead == 0ULL) continue;
        r.c[k] = 0ULL;
        const uint32_t shift = static_cast<uint32_t>(k) - b.deg;
        kt->gf64_mul_scalar_xor_batch(lead, b.c, r.c + shift, b.deg);
    }
    r.deg = b.deg - 1u;
    poly_trim(r);
}

/* P = P^2 mod F (F monic with 5 <= F.deg <= 32, P.deg < F.deg) */
static void poly_sq_mod_monic(const OcelotKernelTable* kt, Poly32& p, const Poly32& f) noexcept {
    uint64_t sq[65];
    uint64_t c_sq[33];
    memset(sq, 0, sizeof(sq));
    const uint32_t plen = p.deg + 1u;
    if (has_hw_clmul(kt)) {
        kt->gf64_mul_batch(p.c, p.c, c_sq, plen);
    } else {
        for (uint32_t i = 0; i < plen; ++i) {
            c_sq[i] = gf64_sq(p.c[i]);
        }
    }
    for (uint32_t i = 0; i < plen; ++i) {
        sq[2u * i] = c_sq[i];
    }
    const int max_d = static_cast<int>(2u * p.deg);
    for (int k = max_d; k >= static_cast<int>(f.deg); --k) {
        const uint64_t lead = sq[k];
        if (lead == 0ULL) continue;
        sq[k] = 0ULL;
        const uint32_t shift = static_cast<uint32_t>(k) - f.deg;
        kt->gf64_mul_scalar_xor_batch(lead, f.c, sq + shift, f.deg);
    }
    poly_zero(p);
    p.deg = f.deg - 1u;
    for (uint32_t i = 0; i <= p.deg; ++i) {
        p.c[i] = sq[i];
    }
    poly_trim(p);
}

/*
 * Single 64-step Frobenius chain x^(2^step) mod Lambda(x):
 *   - Simultaneously builds `width` (<= kTraceBatch) trace polynomials Tr(T^(63-(base_b+j)) * x)
 *     mod Lambda(x) via (c * x)^(2^step) = c^(2^step) * x^(2^step) mod Lambda(x).
 *   - When `check_split == true`, also checks x^(2^64) == x mod Lambda(x) at zero extra squarings.
 */
OCELOT_NOINLINE static bool build_frobenius_trace_batch(
    const OcelotKernelTable* kt,
    const Poly32& lam,
    uint32_t base_b,
    uint32_t width,
    Poly32 tr_batch[kTraceBatch],
    bool check_split) noexcept {
    const uint32_t n_tr = (base_b + width <= 64u) ? width : (64u - base_b);
    uint64_t c_cur[kTraceBatch];
    for (uint32_t j = 0; j < n_tr; ++j) {
        poly_zero(tr_batch[j]);
        c_cur[j] = 1ULL << (63u - (base_b + j));
    }

    Poly32 p_pow;
    poly_zero(p_pow);
    p_pow.deg = 1u;
    p_pow.c[1] = 1ULL;

    for (uint32_t step = 0u; step < 64u; ++step) {
        const uint32_t plen = p_pow.deg + 1u;
        for (uint32_t j = 0; j < n_tr; ++j) {
            kt->gf64_mul_scalar_xor_batch(c_cur[j], p_pow.c, tr_batch[j].c, plen);
        }
        if (has_hw_clmul(kt)) {
            kt->gf64_mul_batch(c_cur, c_cur, c_cur, n_tr);
        } else {
            for (uint32_t j = 0; j < n_tr; ++j) {
                c_cur[j] = gf64_sq(c_cur[j]);
            }
        }
        poly_sq_mod_monic(kt, p_pow, lam);
    }

    for (uint32_t j = 0; j < n_tr; ++j) {
        tr_batch[j].deg = lam.deg - 1u;
        poly_trim(tr_batch[j]);
    }

    if (check_split) {
        return (p_pow.deg == 1u && p_pow.c[0] == 0ULL && p_pow.c[1] == 1ULL);
    }
    return true;
}

/* Monic GCD of A and B (A monic of deg >= 1, B arbitrary of deg <= 32) */
static void poly_gcd_monic(const OcelotKernelTable* kt, Poly32 a, Poly32 b, Poly32& out_g) noexcept {
    poly_trim(b);
    while (!poly_is_zero(b)) {
        poly_make_monic(kt, b);
        if (b.deg == 0u) {
            poly_zero(out_g);
            out_g.c[0] = 1ULL;
            return;
        }
        Poly32 r;
        poly_mod_monic(kt, a, b, r);
        a = b;
        b = r;
    }
    poly_make_monic(kt, a);
    out_g = a;
}

/* Exact quotient Q = F / G for monic F, G with G | F */
static bool poly_div_exact_monic(const OcelotKernelTable* kt, const Poly32& f, const Poly32& g, Poly32& q) noexcept {
    if (g.deg > f.deg || g.deg == 0u) return false;
    Poly32 rem = f;
    poly_zero(q);
    q.deg = f.deg - g.deg;
    for (int k = static_cast<int>(f.deg); k >= static_cast<int>(g.deg); --k) {
        const uint64_t coef = rem.c[k];
        const uint32_t q_idx = static_cast<uint32_t>(k) - g.deg;
        q.c[q_idx] = coef;
        if (coef != 0ULL) {
            rem.c[k] = 0ULL;
            kt->gf64_mul_scalar_xor_batch(coef, g.c, rem.c + q_idx, g.deg);
        }
    }
    rem.deg = g.deg - 1u;
    poly_trim(rem);
    return poly_is_zero(rem);
}

/* Odd-step-only 32-step inversion-free Berlekamp-Massey producing monic Lambda(x) with 1 terminal inversion.
 * Valid strictly for unweighted binary power sums where S_{2k} = S_k^2 implies d_{2k} == 0 identically. */
OCELOT_NOINLINE static bool synth_monic_locator_bm_cap(
    const OcelotKernelTable* kt,
    const uint64_t* syndromes_odd,
    uint32_t cap,
    Poly32& out_lam,
    uint64_t& out_s1) noexcept {
    if (cap == 0u || cap > 32u) return false;
    uint64_t S[65];
    memset(S, 0, sizeof(S));
    for (uint32_t j = 0; j < cap; ++j) {
        S[2u * j + 1u] = syndromes_odd[j];
    }
    for (uint32_t k = 1u; k <= cap; ++k) {
        S[2u * k] = gf64_sq(S[k]);
    }
    out_s1 = S[1];

    uint64_t C[65];
    uint64_t B[65];
    uint64_t T[65];
    memset(C, 0, sizeof(C));
    memset(B, 0, sizeof(B));
    C[0] = 1ULL;
    B[0] = 1ULL;
    uint32_t L = 0u;
    uint32_t deg_B = 0u;
    uint32_t m = 1u;
    uint64_t b = 1ULL;

    /* Step by 2 across n = 0, 2, ..., 2*cap - 2: odd n (S_{2k}) has discrepancy d == 0 identically */
    for (uint32_t n = 0; n < 2u * cap; n += 2u) {
        uint64_t s_rev[65];
        uint64_t prod[65];
        for (uint32_t i = 0; i <= L; ++i) {
            s_rev[i] = S[n + 1u - i];
        }
        kt->gf64_mul_batch(C, s_rev, prod, L + 1u);
        uint64_t d = 0ULL;
        for (uint32_t i = 0; i <= L; ++i) {
            d ^= prod[i];
        }

        if (d == 0ULL) {
            m += 2u;
        } else {
            const uint32_t old_L = L;
            const uint32_t new_L = (2u * old_L <= n) ? (n + 1u - old_L) : old_L;
            memcpy(T, C, (old_L + 1u) * sizeof(uint64_t));

            uint64_t c_scaled[65];
            memset(c_scaled, 0, (new_L + 1u) * sizeof(uint64_t));
            kt->gf64_mul_scalar_xor_batch(b, C, c_scaled, old_L + 1u);
            memcpy(C, c_scaled, (new_L + 1u) * sizeof(uint64_t));
            kt->gf64_mul_scalar_xor_batch(d, B, C + m, deg_B + 1u);

            if (2u * old_L <= n) {
                L = new_L;
                memset(B, 0, sizeof(B));
                memcpy(B, T, (old_L + 1u) * sizeof(uint64_t));
                deg_B = old_L;
                b = d;
                m = 2u; /* 1 for step n + 1 for skipped guaranteed-zero step n+1 */
            } else {
                m += 2u;
            }
        }
    }

    if (L == 0u || L > cap || C[0] == 0ULL) return false;

    const uint64_t inv_c0 = gf64_inv_hw(kt, C[0]);
    uint64_t c_monic[32];
    memset(c_monic, 0, sizeof(c_monic));
    kt->gf64_mul_scalar_xor_batch(inv_c0, C + 1, c_monic, L);

    poly_zero(out_lam);
    out_lam.deg = L;
    out_lam.c[L] = 1ULL;
    for (uint32_t i = 1u; i <= L; ++i) {
        out_lam.c[L - i] = c_monic[i - 1u];
    }
    return (out_lam.c[0] != 0ULL);
}

struct SplitTask {
    Poly32   f;
    uint32_t next_b;
};

static void sort_u64_asc(uint64_t* arr, uint32_t n) noexcept {
    for (uint32_t i = 1; i < n; ++i) {
        const uint64_t key = arr[i];
        uint32_t j = i;
        while (j > 0u && arr[j - 1u] > key) {
            arr[j] = arr[j - 1u];
            --j;
        }
        arr[j] = key;
    }
}

/* Cold-on-large-d commit helpers: keep 256 B syndrome buffer off the L >= 5 stack frame,
 * compare all cap * sizeof(uint64_t) syndrome bytes before mutating out_roots, and reconcile
 * expected_parity for a zero root. */
OCELOT_NOINLINE static bool commit_roots_small(
    const OcelotKernelTable* kt,
    const uint64_t* syndromes_odd,
    uint32_t cap,
    uint32_t has_zero,
    uint64_t* roots_nz,
    uint32_t L,
    uint64_t out_roots[32],
    uint32_t& out_root_count) noexcept {
    if (L + has_zero > cap) return false;
    sort_u64_asc(roots_nz, L);
    for (uint32_t i = 1u; i < L; ++i) {
        if (roots_nz[i] == roots_nz[i - 1u]) return false;
    }
    uint64_t chk[32] = {};
    kt->gf64_pinsketch_accum_d32(roots_nz, L, chk);
    if (memcmp(chk, syndromes_odd, static_cast<size_t>(cap) * sizeof(uint64_t)) != 0) return false;
    if (has_zero != 0u) {
        out_roots[0] = 0ULL;
        for (uint32_t i = 0; i < L; ++i) out_roots[i + 1u] = roots_nz[i];
        out_root_count = L + 1u;
    } else {
        for (uint32_t i = 0; i < L; ++i) out_roots[i] = roots_nz[i];
        out_root_count = L;
    }
    return true;
}

OCELOT_NOINLINE static bool commit_newton_d123(
    const OcelotKernelTable* kt,
    const uint64_t* syndromes_odd,
    uint32_t cap,
    int32_t expected_parity,
    uint32_t deg,
    uint64_t s1,
    uint64_t d3_or_s3,
    uint64_t n5_or_s5,
    uint64_t out_roots[32],
    uint32_t& out_root_count) noexcept {
    const uint32_t has_zero =
        (expected_parity >= 0 && ((deg & 1u) != (static_cast<uint32_t>(expected_parity) & 1u))) ? 1u : 0u;
    if (deg + has_zero > cap) return false;
    uint64_t r[3];
    if (deg == 1u) {
        if (s1 == 0ULL) return false;
        r[0] = s1;
    } else if (deg == 2u) {
        const uint64_t s1_inv = gf64_inv_fast(kt, s1);
        const uint64_t e2     = gf64_mul_fast(kt, d3_or_s3, s1_inv);
        if (!gf64_solve_quadratic_with_inv(kt, s1, s1_inv, e2, r[0], r[1]) || r[0] == 0ULL || r[1] == 0ULL) {
            return false;
        }
    } else if (s1 != 0ULL) {
        const uint64_t inv_d3 = gf64_inv_fast(kt, d3_or_s3);
        const uint64_t e2     = gf64_mul_fast(kt, n5_or_s5, inv_d3);
        const uint64_t e3     = d3_or_s3 ^ gf64_mul_fast(kt, s1, e2);
        if (e3 == 0ULL || !gf64_solve_monic_cubic_nz(kt, s1, e2, e3, r)) return false;
    } else {
        const uint64_t e2 = gf64_mul_fast(kt, n5_or_s5, gf64_inv_fast(kt, d3_or_s3));
        if (!gf64_solve_monic_cubic_nz(kt, 0ULL, e2, d3_or_s3, r)) return false;
    }
    return commit_roots_small(kt, syndromes_odd, cap, has_zero, r, deg, out_roots, out_root_count);
}

} // namespace

bool ocelot_pinsketch_solve_cap(
    const OcelotKernelTable* kt,
    const uint64_t* syndromes_odd,
    uint32_t cap,
    int32_t expected_parity,
    uint64_t out_roots[32],
    uint32_t& out_root_count) noexcept {
    out_root_count = 0u;
    if (!kt || !syndromes_odd || !out_roots || cap == 0u || cap > 32u) return false;

    bool all_zero = true;
    for (uint32_t j = 0; j < cap; ++j) {
        if (syndromes_odd[j] != 0ULL) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) {
        if (expected_parity >= 0 && ((static_cast<uint32_t>(expected_parity) & 1u) == 1u)) {
            out_roots[0] = 0ULL;
            out_root_count = 1u;
        }
        return true;
    }

    /* Pre-BM Newton-identity fastpath for d = 1, 2 (cap >= 3) and inversion-free d = 3 (cap >= 4) */
    if (cap >= 3u) {
        const uint64_t s1 = syndromes_odd[0];
        const uint64_t s3 = syndromes_odd[1];
        const uint64_t s5 = syndromes_odd[2];
        if (s1 != 0ULL) {
            const uint64_t s1_2 = gf64_sq(s1);
            uint64_t p0[2];
            const uint64_t a0[2] = {s1_2, s1_2};
            const uint64_t b0[2] = {s1,   s3};
            kt->gf64_mul_batch(a0, b0, p0, 2u); /* p0[0] = s1^3, p0[1] = s1^2 * s3 */
            const uint64_t s1_3 = p0[0];
            const uint64_t d3   = s3 ^ s1_3;
            if (d3 == 0ULL) {
                if (s5 == gf64_mul_fast(kt, s1_2, s1_3) &&
                    commit_newton_d123(kt, syndromes_odd, cap, expected_parity, 1u, s1, 0ULL, 0ULL, out_roots, out_root_count)) {
                    return true;
                }
            } else {
                const uint64_t n5    = s5 ^ p0[1]; /* = e_2 * D_3 for any d <= 3 */
                const uint64_t s1_n5 = gf64_mul_fast(kt, s1, n5);
                const uint64_t d3_2  = gf64_sq(d3);
                if (s1_n5 == d3_2) {
                    if (commit_newton_d123(kt, syndromes_odd, cap, expected_parity, 2u, s1, d3, 0ULL, out_roots, out_root_count)) {
                        return true;
                    }
                } else if (cap >= 4u) {
                    /* Inversion-free d = 3 check: D_3 * (S_7 ^ S_1 * S_3^2) == n_5 * S_5 ^ (D_3^2 ^ S_1 * n_5) * S_1^4 */
                    const uint64_t s7   = syndromes_odd[3];
                    const uint64_t s1_4 = gf64_sq(s1_2);
                    const uint64_t s3_2 = gf64_sq(s3);
                    uint64_t m3[3];
                    const uint64_t la[3] = {s1, n5, d3_2 ^ s1_n5};
                    const uint64_t lb[3] = {s3_2, s5, s1_4};
                    kt->gf64_mul_batch(la, lb, m3, 3u);
                    if (gf64_mul_fast(kt, d3, s7 ^ m3[0]) == (m3[1] ^ m3[2]) &&
                        commit_newton_d123(kt, syndromes_odd, cap, expected_parity, 3u, s1, d3, n5, out_roots, out_root_count)) {
                        return true;
                    }
                }
            }
        } else if (cap >= 4u && s3 != 0ULL) {
            /* Inversion-free d = 3 zero-sum triple (S_1 == 0) check: S_3 * S_7 == S_5^2 */
            const uint64_t s7 = syndromes_odd[3];
            if (gf64_mul_fast(kt, s3, s7) == gf64_sq(s5) &&
                commit_newton_d123(kt, syndromes_odd, cap, expected_parity, 3u, 0ULL, s3, s5, out_roots, out_root_count)) {
                return true;
            }
        }
    }

    Poly32 lam;
    uint64_t s1 = 0ULL;
    if (!synth_monic_locator_bm_cap(kt, syndromes_odd, cap, lam, s1)) return false;
    const uint32_t L = lam.deg;
    const uint32_t has_zero_root =
        (expected_parity >= 0 && ((L & 1u) != (static_cast<uint32_t>(expected_parity) & 1u))) ? 1u : 0u;
    if (L + has_zero_root > cap) return false;

    /* Fast closed-form L == 1, 2, 3, 4 (0 polynomial squarings, 0 Euclidean GCDs) */
    if (L == 1u) {
        if (lam.c[0] != s1 || lam.c[0] == 0ULL) return false;
        uint64_t r1[1] = {lam.c[0]};
        return commit_roots_small(kt, syndromes_odd, cap, has_zero_root, r1, 1u, out_roots, out_root_count);
    }
    if (L == 2u) {
        uint64_t r2[2];
        if (!gf64_solve_quadratic_fast(kt, lam.c[1], lam.c[0], r2[0], r2[1]) || r2[0] == 0ULL || r2[1] == 0ULL) return false;
        return commit_roots_small(kt, syndromes_odd, cap, has_zero_root, r2, 2u, out_roots, out_root_count);
    }
    if (L == 3u) {
        uint64_t r3[3];
        if (!gf64_solve_monic_cubic_nz(kt, lam.c[2], lam.c[1], lam.c[0], r3)) return false;
        return commit_roots_small(kt, syndromes_odd, cap, has_zero_root, r3, 3u, out_roots, out_root_count);
    }
    if (L == 4u) {
        uint64_t r4[4];
        if (!gf64_solve_monic_quartic_nz(kt, lam.c[3], lam.c[2], lam.c[1], lam.c[0], r4)) return false;
        return commit_roots_small(kt, syndromes_odd, cap, has_zero_root, r4, 4u, out_roots, out_root_count);
    }

    /* L >= 5: Square-free check gcd(Lambda, deriv(Lambda)) == 1 */
    Poly32 dlam;
    poly_zero(dlam);
    for (uint32_t i = 1u; i <= L; i += 2u) {
        dlam.c[i - 1u] = lam.c[i];
        if (lam.c[i] != 0ULL) dlam.deg = i - 1u;
    }
    if (poly_is_zero(dlam)) return false;
    {
        Poly32 g_sqf;
        poly_gcd_monic(kt, lam, dlam, g_sqf);
        if (g_sqf.deg != 0u) return false;
    }

    /* Fused Split-field check x^(2^64) == x mod Lambda + adaptive Frobenius trace batch */
    const uint32_t batch_w = (!has_hw_clmul(kt) && L <= 12u) ? 4u : kTraceBatch;
    uint32_t cache_base = 0u;
    Poly32 tr_batch[kTraceBatch];
    if (!build_frobenius_trace_batch(kt, lam, 0u, batch_w, tr_batch, /*check_split=*/true)) {
        return false;
    }

    /* Bounded DFS stack: pushing larger factor first bounds stack depth <= 5 (<= 3 when stopping at deg <= 4) */
    SplitTask stack[8];
    uint64_t cand_roots[32];
    uint32_t sp = 0u;
    uint32_t n_roots = 0u;

    auto handle_factor = [&](const Poly32& fac, uint32_t nb) noexcept -> bool {
        if (fac.deg == 0u) return true;
        if (fac.deg == 1u) {
            if (n_roots >= 32u || fac.c[0] == 0ULL) return false;
            cand_roots[n_roots++] = fac.c[0];
            return true;
        }
        if (fac.deg == 2u) {
            uint64_t r0 = 0ULL, r1 = 0ULL;
            if (!gf64_solve_quadratic_fast(kt, fac.c[1], fac.c[0], r0, r1)) return false;
            if (n_roots + 2u > 32u || r0 == 0ULL || r1 == 0ULL) return false;
            cand_roots[n_roots++] = r0;
            cand_roots[n_roots++] = r1;
            return true;
        }
        if (!has_hw_clmul(kt)) {
            if (fac.deg == 3u) {
                uint64_t r3[3];
                if (!gf64_solve_monic_cubic_nz(kt, fac.c[2], fac.c[1], fac.c[0], r3)) return false;
                if (n_roots + 3u > 32u) return false;
                cand_roots[n_roots++] = r3[0];
                cand_roots[n_roots++] = r3[1];
                cand_roots[n_roots++] = r3[2];
                return true;
            }
            if (fac.deg == 4u) {
                uint64_t r4[4];
                if (!gf64_solve_monic_quartic_nz(kt, fac.c[3], fac.c[2], fac.c[1], fac.c[0], r4)) return false;
                if (n_roots + 4u > 32u) return false;
                cand_roots[n_roots++] = r4[0];
                cand_roots[n_roots++] = r4[1];
                cand_roots[n_roots++] = r4[2];
                cand_roots[n_roots++] = r4[3];
                return true;
            }
        }
        if (sp >= 8u) return false;
        stack[sp++] = {fac, nb};
        return true;
    };

    stack[sp++] = {lam, 0u};

    while (sp > 0u) {
        const SplitTask cur = stack[--sp];
        bool split_ok = false;
        for (uint32_t b_idx = cur.next_b; b_idx < 64u; ++b_idx) {
            if (b_idx < cache_base || b_idx >= cache_base + batch_w) {
                cache_base = (b_idx / batch_w) * batch_w;
                (void)build_frobenius_trace_batch(kt, lam, cache_base, batch_w, tr_batch, /*check_split=*/false);
            }
            Poly32 acc;
            poly_mod_monic(kt, tr_batch[b_idx - cache_base], cur.f, acc);
            Poly32 f0;
            poly_gcd_monic(kt, cur.f, acc, f0);
            if (f0.deg >= 1u && f0.deg < cur.f.deg) {
                Poly32 f1;
                if (!poly_div_exact_monic(kt, cur.f, f0, f1)) return false;
                if (f0.deg >= f1.deg) {
                    if (!handle_factor(f0, b_idx + 1u)) return false;
                    if (!handle_factor(f1, b_idx + 1u)) return false;
                } else {
                    if (!handle_factor(f1, b_idx + 1u)) return false;
                    if (!handle_factor(f0, b_idx + 1u)) return false;
                }
                split_ok = true;
                break;
            }
        }
        if (!split_ok) return false;
    }

    if (n_roots != L) return false;
    const size_t chk_bytes = static_cast<size_t>(cap) * sizeof(uint64_t);
    sort_u64_asc(cand_roots, n_roots);
    for (uint32_t i = 1u; i < n_roots; ++i) {
        if (cand_roots[i] == cand_roots[i - 1u]) return false;
    }

    /* Final algebraic syndrome verification across all cap odd syndromes before mutating out_roots */
    uint64_t verify_syn[32];
    memset(verify_syn, 0, sizeof(verify_syn));
    kt->gf64_pinsketch_accum_d32(cand_roots, n_roots, verify_syn);
    if (memcmp(verify_syn, syndromes_odd, chk_bytes) != 0) return false;

    if (has_zero_root) {
        out_roots[0] = 0ULL;
        for (uint32_t i = 0; i < n_roots; ++i) {
            out_roots[i + 1u] = cand_roots[i];
        }
        out_root_count = n_roots + 1u;
    } else {
        memcpy(out_roots, cand_roots, static_cast<size_t>(n_roots) * sizeof(uint64_t));
        out_root_count = n_roots;
    }
    return true;
}

bool ocelot_pinsketch_solve_d32(
    const OcelotKernelTable* kt,
    const uint64_t syndromes_odd[32],
    uint64_t out_roots[32],
    uint32_t& out_root_count) noexcept {
    return ocelot_pinsketch_solve_cap(kt, syndromes_odd, 32u, -1, out_roots, out_root_count);
}

} // namespace ocelot

OCELOT_SWIFTPM_BASELINE_END
