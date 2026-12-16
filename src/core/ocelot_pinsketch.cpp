/*
 * Ocelot Packet-0 PinSketch Capacity-32 GF(2^64) (0x1B) BCH Decoder
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Algorithm:
 *   1. Reconstruct S_1..S_64 via S_{2k} = S_k^2 from the 32 odd power sums (256 B).
 *   2. 64-step Berlekamp-Massey over GF(2^64) -> monic locator Lambda(x) of degree L <= 32.
 *   3. Square-free & split-field precheck x^(2^64) == x (mod Lambda(x)) rejecting d > 32 in O(L*64).
 *   4. Deterministic Berlekamp trace splitting Tr(T^b * x) mod f(x) (b = 0..63, 0 RNG!) with
 *      Artin-Schreier H_AS closed-form base cases at deg <= 2 and <= 6-deep DFS stack (< 3 KiB .su!).
 */

#include "ocelot_core_internal.hpp"

namespace ocelot {
namespace {

struct Poly32 {
    uint32_t deg;
    uint64_t c[33]; /* ascending: c[0] + c[1]*x + ... + c[deg]*x^deg */
};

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

static inline void poly_make_monic(Poly32& p) noexcept {
    poly_trim(p);
    if (poly_is_zero(p)) return;
    const uint64_t lead = p.c[p.deg];
    if (lead == 1ULL) return;
    const uint64_t inv = gf64_inv(lead);
    for (uint32_t i = 0; i < p.deg; ++i) {
        if (p.c[i] != 0ULL) p.c[i] = gf64_mul(p.c[i], inv);
    }
    p.c[p.deg] = 1ULL;
}

/* R = A mod B (B must be monic with B.deg >= 1) */
static void poly_mod_monic(const Poly32& a, const Poly32& b, Poly32& r) noexcept {
    r = a;
    poly_trim(r);
    if (poly_is_zero(r) || r.deg < b.deg) return;
    for (int k = static_cast<int>(r.deg); k >= static_cast<int>(b.deg); --k) {
        const uint64_t lead = r.c[k];
        if (lead == 0ULL) continue;
        r.c[k] = 0ULL;
        const uint32_t shift = static_cast<uint32_t>(k) - b.deg;
        for (uint32_t j = 0; j < b.deg; ++j) {
            if (b.c[j] != 0ULL) {
                r.c[shift + j] ^= gf64_mul(lead, b.c[j]);
            }
        }
    }
    r.deg = b.deg - 1u;
    poly_trim(r);
}

/* P = P^2 mod F (F monic with 3 <= F.deg <= 32, P.deg < F.deg) */
static void poly_sq_mod_monic(Poly32& p, const Poly32& f) noexcept {
    uint64_t sq[65];
    memset(sq, 0, sizeof(sq));
    for (uint32_t i = 0; i <= p.deg; ++i) {
        if (p.c[i] != 0ULL) {
            sq[2u * i] = gf64_sq(p.c[i]);
        }
    }
    const int max_d = static_cast<int>(2u * p.deg);
    for (int k = max_d; k >= static_cast<int>(f.deg); --k) {
        const uint64_t lead = sq[k];
        if (lead == 0ULL) continue;
        sq[k] = 0ULL;
        const uint32_t shift = static_cast<uint32_t>(k) - f.deg;
        for (uint32_t j = 0; j < f.deg; ++j) {
            if (f.c[j] != 0ULL) {
                sq[shift + j] ^= gf64_mul(lead, f.c[j]);
            }
        }
    }
    poly_zero(p);
    p.deg = f.deg - 1u;
    for (uint32_t i = 0; i <= p.deg; ++i) {
        p.c[i] = sq[i];
    }
    poly_trim(p);
}

/* Monic GCD of A and B (A monic of deg >= 1, B arbitrary of deg <= 32) */
static void poly_gcd_monic(Poly32 a, Poly32 b, Poly32& out_g) noexcept {
    poly_trim(b);
    while (!poly_is_zero(b)) {
        poly_make_monic(b);
        if (b.deg == 0u) {
            poly_zero(out_g);
            out_g.c[0] = 1ULL;
            return;
        }
        Poly32 r;
        poly_mod_monic(a, b, r);
        a = b;
        b = r;
    }
    poly_make_monic(a);
    out_g = a;
}

/* Exact quotient Q = F / G for monic F, G with G | F */
static bool poly_div_exact_monic(const Poly32& f, const Poly32& g, Poly32& q) noexcept {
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
            for (uint32_t j = 0; j < g.deg; ++j) {
                if (g.c[j] != 0ULL) {
                    rem.c[q_idx + j] ^= gf64_mul(coef, g.c[j]);
                }
            }
        }
    }
    rem.deg = g.deg - 1u;
    poly_trim(rem);
    return poly_is_zero(rem);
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

} // namespace

bool ocelot_pinsketch_solve_d32(
    const OcelotKernelTable* kt,
    const uint64_t syndromes_odd[32],
    uint64_t out_roots[32],
    uint32_t& out_root_count) noexcept {
    out_root_count = 0u;

    bool all_zero = true;
    for (uint32_t j = 0; j < 32u; ++j) {
        if (syndromes_odd[j] != 0ULL) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) return true;

    /* 1. Expand S_1..S_64 using S_{2k} = S_k^2 */
    uint64_t S[65];
    S[0] = 0ULL;
    for (uint32_t j = 0; j < 32u; ++j) {
        S[2u * j + 1u] = syndromes_odd[j];
    }
    for (uint32_t k = 1u; k <= 32u; ++k) {
        S[2u * k] = gf64_sq(S[k]);
    }

    /* 2. 64-step Berlekamp-Massey over GF(2^64) on A[n] = S[n + 1] */
    uint64_t C[65];
    uint64_t B[65];
    uint64_t T[65];
    memset(C, 0, sizeof(C));
    memset(B, 0, sizeof(B));
    C[0] = 1ULL;
    B[0] = 1ULL;
    uint32_t L = 0u;
    uint32_t m = 1u;
    uint64_t b = 1ULL;

    for (uint32_t n = 0; n < 64u; ++n) {
        uint64_t d = S[n + 1u];
        for (uint32_t i = 1u; i <= L; ++i) {
            if (C[i] != 0ULL && S[n + 1u - i] != 0ULL) {
                d ^= gf64_mul(C[i], S[n + 1u - i]);
            }
        }
        if (d == 0ULL) {
            ++m;
        } else {
            const uint32_t old_L = L;
            memcpy(T, C, (old_L + 1u) * sizeof(uint64_t));
            const uint64_t coef = gf64_mul(d, gf64_inv(b));
            for (uint32_t i = 0; i <= 64u - m; ++i) {
                if (B[i] != 0ULL) {
                    C[i + m] ^= gf64_mul(coef, B[i]);
                }
            }
            if (2u * L <= n) {
                L = n + 1u - L;
                memset(B, 0, sizeof(B));
                memcpy(B, T, (old_L + 1u) * sizeof(uint64_t));
                b = d;
                m = 1u;
            } else {
                ++m;
            }
        }
    }

    if (L == 0u || L > 32u) return false;

    /* Convert reciprocal C(z) = 1 + C_1 z + ... + C_L z^L into monic Lambda(x) = x^L + C_1 x^{L-1} + ... + C_L */
    Poly32 lam;
    poly_zero(lam);
    lam.deg = L;
    lam.c[L] = 1ULL;
    for (uint32_t i = 1u; i <= L; ++i) {
        lam.c[L - i] = C[i];
    }
    if (lam.c[0] == 0ULL) return false; /* 0 cannot be a root of non-zero power sums */

    /* Fast closed-form L == 1 and L == 2 */
    if (L == 1u) {
        if (lam.c[0] != S[1]) return false;
        /* Verify all 32 odd syndromes to reject overloaded d > 32 masquerading as L=1 */
        uint64_t chk[32];
        memset(chk, 0, sizeof(chk));
        kt->gf64_pinsketch_accum_d32(&lam.c[0], 1u, chk);
        if (memcmp(chk, syndromes_odd, sizeof(chk)) != 0) return false;
        out_roots[0] = lam.c[0];
        out_root_count = 1u;
        return true;
    }
    if (L == 2u) {
        uint64_t r0 = 0ULL, r1 = 0ULL;
        if (!gf64_solve_quadratic(kt, lam.c[1], lam.c[0], r0, r1)) return false;
        if (r0 == 0ULL || r1 == 0ULL) return false;
        const uint64_t pair[2] = {r0, r1};
        uint64_t chk[32];
        memset(chk, 0, sizeof(chk));
        kt->gf64_pinsketch_accum_d32(pair, 2u, chk);
        if (memcmp(chk, syndromes_odd, sizeof(chk)) != 0) return false;
        out_roots[0] = r0;
        out_roots[1] = r1;
        out_root_count = 2u;
        return true;
    }

    /* Square-free check: gcd(Lambda, Lambda') must be 1 */
    Poly32 dlam;
    poly_zero(dlam);
    for (uint32_t i = 1u; i <= L; i += 2u) {
        dlam.c[i - 1u] = lam.c[i];
        if (lam.c[i] != 0ULL) dlam.deg = i - 1u;
    }
    if (poly_is_zero(dlam)) return false;
    {
        Poly32 g_sqf;
        poly_gcd_monic(lam, dlam, g_sqf);
        if (g_sqf.deg != 0u) return false;
    }

    /* Split-field check at b = 0: compute Tr(x) mod Lambda AND verify x^(2^64) == x mod Lambda */
    Poly32 p_pow, tr0;
    poly_zero(p_pow);
    p_pow.deg = 1u;
    p_pow.c[1] = 1ULL; /* x */
    tr0 = p_pow;
    for (uint32_t step = 1u; step < 64u; ++step) {
        poly_sq_mod_monic(p_pow, lam);
        for (uint32_t i = 0; i <= p_pow.deg; ++i) tr0.c[i] ^= p_pow.c[i];
        if (p_pow.deg > tr0.deg) tr0.deg = p_pow.deg;
    }
    poly_trim(tr0);
    /* One more square gives x^(2^64) mod Lambda: MUST equal x iff Lambda splits over GF(2^64)! */
    poly_sq_mod_monic(p_pow, lam);
    if (p_pow.deg != 1u || p_pow.c[0] != 0ULL || p_pow.c[1] != 1ULL) {
        return false;
    }

    /* Bounded DFS stack: pushing larger factor first guarantees stack depth <= 6 (< 2 KiB stack!) */
    SplitTask stack[8];
    uint32_t sp = 0u;
    uint32_t n_roots = 0u;

    auto handle_factor = [&](const Poly32& fac, uint32_t nb) noexcept -> bool {
        if (fac.deg == 0u) return true;
        if (fac.deg == 1u) {
            if (n_roots >= 32u || fac.c[0] == 0ULL) return false;
            out_roots[n_roots++] = fac.c[0];
            return true;
        }
        if (fac.deg == 2u) {
            uint64_t r0 = 0ULL, r1 = 0ULL;
            if (!gf64_solve_quadratic(kt, fac.c[1], fac.c[0], r0, r1)) return false;
            if (n_roots + 2u > 32u || r0 == 0ULL || r1 == 0ULL) return false;
            out_roots[n_roots++] = r0;
            out_roots[n_roots++] = r1;
            return true;
        }
        if (sp >= 8u) return false;
        stack[sp++] = {fac, nb};
        return true;
    };

    /* Use already-computed tr0 for b = 0 split if non-trivial! */
    Poly32 g0;
    poly_gcd_monic(lam, tr0, g0);
    if (g0.deg >= 1u && g0.deg < lam.deg) {
        Poly32 g1;
        if (!poly_div_exact_monic(lam, g0, g1)) return false;
        if (g0.deg >= g1.deg) {
            if (!handle_factor(g0, 1u)) return false;
            if (!handle_factor(g1, 1u)) return false;
        } else {
            if (!handle_factor(g1, 1u)) return false;
            if (!handle_factor(g0, 1u)) return false;
        }
    } else {
        stack[sp++] = {lam, 1u};
    }

    while (sp > 0u) {
        const SplitTask cur = stack[--sp];
        bool split_ok = false;
        for (uint32_t basis = cur.next_b; basis < 64u; ++basis) {
            Poly32 pw, acc;
            poly_zero(pw);
            pw.deg = 1u;
            pw.c[1] = 1ULL << basis; /* T^basis * x */
            acc = pw;
            for (uint32_t step = 1u; step < 64u; ++step) {
                poly_sq_mod_monic(pw, cur.f);
                for (uint32_t i = 0; i <= pw.deg; ++i) acc.c[i] ^= pw.c[i];
                if (pw.deg > acc.deg) acc.deg = pw.deg;
            }
            poly_trim(acc);
            Poly32 f0;
            poly_gcd_monic(cur.f, acc, f0);
            if (f0.deg >= 1u && f0.deg < cur.f.deg) {
                Poly32 f1;
                if (!poly_div_exact_monic(cur.f, f0, f1)) return false;
                if (f0.deg >= f1.deg) {
                    if (!handle_factor(f0, basis + 1u)) return false;
                    if (!handle_factor(f1, basis + 1u)) return false;
                } else {
                    if (!handle_factor(f1, basis + 1u)) return false;
                    if (!handle_factor(f0, basis + 1u)) return false;
                }
                split_ok = true;
                break;
            }
        }
        if (!split_ok) return false;
    }

    if (n_roots != L) return false;
    sort_u64_asc(out_roots, n_roots);
    for (uint32_t i = 1u; i < n_roots; ++i) {
        if (out_roots[i] == out_roots[i - 1u]) return false;
    }

    /* Final algebraic syndrome verification across all 32 odd syndromes */
    uint64_t verify_syn[32];
    memset(verify_syn, 0, sizeof(verify_syn));
    kt->gf64_pinsketch_accum_d32(out_roots, n_roots, verify_syn);
    if (memcmp(verify_syn, syndromes_odd, sizeof(verify_syn)) != 0) return false;

    out_root_count = n_roots;
    return true;
}

} // namespace ocelot
