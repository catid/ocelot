/*
 * Ocelot Packet-0 PinSketch Capacity-32 GF(2^64) (0x1B) BCH Decoder
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Algorithm:
 *   1. Reconstruct S_1..S_64 via S_{2k} = S_k^2 from the 32 odd power sums (256 B).
 *   2. 64-step Inversion-Free Berlekamp-Massey over GF(2^64) (1 single terminal inversion) -> monic Lambda(x), L <= 32.
 *   3. Square-free check gcd(Lambda, deriv(Lambda)) == 1 + fused 64-step Frobenius chain x^(2^i) mod Lambda(x)
 *      simultaneously verifying split-field x^(2^64) == x (mod Lambda) AND building 8 trace polynomials
 *      Tr(T^b * x) mod Lambda(x) in one pass (0 extra polynomial squarings for 99.9%+ of decodes!).
 *   4. Deterministic Berlekamp trace splitting via single poly_mod_monic reduction per factor +
 *      Artin-Schreier H_AS closed-form base cases at deg <= 2 and <= 6-deep DFS stack (<= 9 KiB .su).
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

/* P = P^2 mod F (F monic with 3 <= F.deg <= 32, P.deg < F.deg) using SIMD batch squaring */
static void poly_sq_mod_monic(const OcelotKernelTable* kt, Poly32& p, const Poly32& f) noexcept {
    uint64_t sq[65];
    uint64_t c_sq[33];
    memset(sq, 0, sizeof(sq));
    const uint32_t plen = p.deg + 1u;
    kt->gf64_mul_batch(p.c, p.c, c_sq, plen);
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
 *   - Simultaneously builds `kTraceBatch` trace polynomials Tr(T^(63-(base_b+j)) * x) mod Lambda(x)
 *     via (c * x)^(2^step) = c^(2^step) * x^(2^step) mod Lambda(x).
 *   - When `check_split == true`, also checks x^(2^64) == x mod Lambda(x) at zero extra squarings!
 */
__attribute__((noinline)) static bool build_frobenius_trace_batch(
    const OcelotKernelTable* kt,
    const Poly32& lam,
    uint32_t base_b,
    Poly32 tr_batch[kTraceBatch],
    bool check_split) noexcept {
    const uint32_t n_tr = (base_b + kTraceBatch <= 64u) ? kTraceBatch : (64u - base_b);
    uint64_t c_cur[kTraceBatch];
    for (uint32_t j = 0; j < n_tr; ++j) {
        poly_zero(tr_batch[j]);
        c_cur[j] = 1ULL << (63u - (base_b + j));
    }

    Poly32 p_pow;
    poly_zero(p_pow);
    p_pow.deg = 1u;
    p_pow.c[1] = 1ULL; /* x (deg 1 < lam.deg since lam.deg >= 3) */

    for (uint32_t step = 0u; step < 64u; ++step) {
        const uint32_t plen = p_pow.deg + 1u;
        for (uint32_t j = 0; j < n_tr; ++j) {
            kt->gf64_mul_scalar_xor_batch(c_cur[j], p_pow.c, tr_batch[j].c, plen);
        }
        kt->gf64_mul_batch(c_cur, c_cur, c_cur, n_tr);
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

/* Inversion-free 64-step Berlekamp-Massey producing monic Lambda(x) with 1 single field inversion */
__attribute__((noinline)) static bool synth_monic_locator_bm_cap(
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

    for (uint32_t n = 0; n < 2u * cap; ++n) {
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
            ++m;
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
                m = 1u;
            } else {
                ++m;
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

/* O3 cold-on-large-d commit helper: keeps 256B syndrome buffer off d>=3 stack frame,
 * compares exactly cap * sizeof(uint64_t) bytes (preserving PS24 fast path), and reconciles
 * expected_parity for a zero root (e.g. {0, 1} under even parity). */
OCELOT_NOINLINE static bool commit_newton_d12(
    const OcelotKernelTable* kt,
    const uint64_t* syndromes_odd,
    uint32_t cap,
    int32_t expected_parity,
    uint64_t u,
    uint64_t v,
    bool is_d1,
    uint64_t out_roots[32],
    uint32_t& out_root_count) noexcept {
    const size_t chk_bytes = static_cast<size_t>(cap) * sizeof(uint64_t);
    uint64_t chk[32] = {};
    if (is_d1) {
        const uint32_t has_zero =
            (expected_parity >= 0 && ((1u & 1u) != (static_cast<uint32_t>(expected_parity) & 1u))) ? 1u : 0u;
        if (1u + has_zero > cap) return false;
        kt->gf64_pinsketch_accum_d32(&u, 1u, chk);
        if (memcmp(chk, syndromes_odd, chk_bytes) != 0) return false;
        if (has_zero != 0u) {
            out_roots[0] = 0ULL;
            out_roots[1] = u;
            out_root_count = 2u;
        } else {
            out_roots[0] = u;
            out_root_count = 1u;
        }
        return true;
    }
    const uint32_t has_zero =
        (expected_parity >= 0 && ((2u & 1u) != (static_cast<uint32_t>(expected_parity) & 1u))) ? 1u : 0u;
    if (2u + has_zero > cap) return false;
    const uint64_t u_inv = gf64_inv_hw(kt, u);
    const uint64_t u_inv2 = gf64_sq(u_inv);
    uint64_t u_inv3 = 0ULL;
    kt->gf64_mul_batch(&u_inv2, &u_inv, &u_inv3, 1u); /* u^(-3) */
    uint64_t vu_inv3 = 0ULL;
    kt->gf64_mul_batch(&v, &u_inv3, &vu_inv3, 1u);
    const uint64_t h = 1ULL ^ vu_inv3;
    uint64_t root_u = 0ULL;
    uint8_t valid = 0u;
    kt->gf64_artin_schreier_batch(&h, &root_u, &valid, 1u);
    if (!valid) return false;
    uint64_t a = 0ULL;
    kt->gf64_mul_batch(&u, &root_u, &a, 1u);
    const uint64_t b = a ^ u;
    if (a == 0ULL || b == 0ULL || a == b) return false;
    const uint64_t pair[2] = {(a < b) ? a : b, (a < b) ? b : a};
    kt->gf64_pinsketch_accum_d32(pair, 2u, chk);
    if (memcmp(chk, syndromes_odd, chk_bytes) != 0) return false;
    if (has_zero != 0u) {
        out_roots[0] = 0ULL;
        out_roots[1] = pair[0];
        out_roots[2] = pair[1];
        out_root_count = 3u;
    } else {
        out_roots[0] = pair[0];
        out_roots[1] = pair[1];
        out_root_count = 2u;
    }
    return true;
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

    /* O3: Pre-BM64 Newton-identity fast path for d = 1, 2 (requires cap >= 3 for S_1, S_3, S_5) */
    if (cap >= 3u) {
        if (const uint64_t u = syndromes_odd[0]; u != 0ULL) {
            const uint64_t v = syndromes_odd[1];
            const uint64_t s5 = syndromes_odd[2];
            const uint64_t u2 = gf64_sq(u);
            uint64_t p0[2];
            const uint64_t a0[2] = {u2, u};
            const uint64_t b0[2] = {u, s5};
            kt->gf64_mul_batch(a0, b0, p0, 2u); /* p0[0] = w = u^3, p0[1] = u * S_5 */
            const uint64_t w = p0[0];
            if (v == w) {
                uint64_t u5 = 0ULL;
                kt->gf64_mul_batch(&u2, &w, &u5, 1u);
                if (s5 == u5 &&
                    commit_newton_d12(kt, syndromes_odd, cap, expected_parity, u, v, true, out_roots, out_root_count)) {
                    return true;
                }
            } else {
                uint64_t wv = 0ULL;
                kt->gf64_mul_batch(&w, &v, &wv, 1u);
                if (p0[1] == (gf64_sq(v ^ w) ^ wv) &&
                    commit_newton_d12(kt, syndromes_odd, cap, expected_parity, u, v, false, out_roots, out_root_count)) {
                    return true;
                }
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

    const size_t chk_bytes = static_cast<size_t>(cap) * sizeof(uint64_t);

    /* Fast closed-form L == 1 and L == 2 */
    if (L == 1u) {
        if (lam.c[0] != s1) return false;
        uint64_t chk[32];
        memset(chk, 0, sizeof(chk));
        kt->gf64_pinsketch_accum_d32(&lam.c[0], 1u, chk);
        if (memcmp(chk, syndromes_odd, chk_bytes) != 0) return false;
        if (has_zero_root) {
            out_roots[0] = 0ULL;
            out_roots[1] = lam.c[0];
            out_root_count = 2u;
        } else {
            out_roots[0] = lam.c[0];
            out_root_count = 1u;
        }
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
        if (memcmp(chk, syndromes_odd, chk_bytes) != 0) return false;
        if (has_zero_root) {
            out_roots[0] = 0ULL;
            out_roots[1] = r0;
            out_roots[2] = r1;
            out_root_count = 3u;
        } else {
            out_roots[0] = r0;
            out_roots[1] = r1;
            out_root_count = 2u;
        }
        return true;
    }

    /* Square-free check: gcd(Lambda, deriv(Lambda)) must be 1 */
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

    /* Fused Split-field check x^(2^64) == x mod Lambda + first 8 Frobenius trace polynomials */
    uint32_t cache_base = 0u;
    Poly32 tr_batch[kTraceBatch];
    if (!build_frobenius_trace_batch(kt, lam, 0u, tr_batch, /*check_split=*/true)) {
        return false;
    }

    /* Bounded DFS stack: pushing larger factor first guarantees stack depth <= 6 (< 2.3 KiB stack) */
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

    stack[sp++] = {lam, 0u};

    while (sp > 0u) {
        const SplitTask cur = stack[--sp];
        bool split_ok = false;
        for (uint32_t b_idx = cur.next_b; b_idx < 64u; ++b_idx) {
            if (b_idx < cache_base || b_idx >= cache_base + kTraceBatch) {
                cache_base = (b_idx / kTraceBatch) * kTraceBatch;
                (void)build_frobenius_trace_batch(kt, lam, cache_base, tr_batch, /*check_split=*/false);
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
    sort_u64_asc(out_roots, n_roots);
    for (uint32_t i = 1u; i < n_roots; ++i) {
        if (out_roots[i] == out_roots[i - 1u]) return false;
    }

    /* Final algebraic syndrome verification across all cap odd syndromes */
    uint64_t verify_syn[32];
    memset(verify_syn, 0, sizeof(verify_syn));
    kt->gf64_pinsketch_accum_d32(out_roots, n_roots, verify_syn);
    if (memcmp(verify_syn, syndromes_odd, chk_bytes) != 0) return false;

    if (has_zero_root) {
        for (uint32_t i = n_roots; i > 0u; --i) {
            out_roots[i] = out_roots[i - 1u];
        }
        out_roots[0] = 0ULL;
        out_root_count = n_roots + 1u;
    } else {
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
