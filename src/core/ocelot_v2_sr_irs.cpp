/*
 * Ocelot 2.0 (`OC20`) Zero-Header-Bit Hybrid Stage-1 Algebraic Sketch Engine
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Regime-optimal deterministic `m`-threshold dispatch (0 wire header bits):
 *   - `1 <= m <= 32`:   Jeff Reid `< 2 KiB` self-reciprocal RS remainder sketch
 *                       (`kJrIrsRoCache`) & retimed 128 B wide-plane division.
 *                       Correspondence with Jeff Reid <jeffareid@jeffareid.net>
 *   - `33 <= m <= 255`: Cantor/LCH-basis Pruned Transposed Additive FFT +
 *                       `+72 B` Factored Frobenius `T -> Syn` basis-change bridge
 *                       (`kV2FrobLch`, O(m log^2 m) conversion).
 *   - `m == 256`:       Raw identity (`0` field multiplications).
 *
 * Strictly zero SIMD intrinsics, zero floating-point, zero STL heap containers,
 * and zero heap allocations.
 */

#include "ocelot_v2_internal.hpp"

namespace ocelot {

namespace {

static void v2_jr_encode_1b_small(
    const uint8_t col_256[256],
    uint32_t m_checks,
    uint8_t out_sig[256]) noexcept
{
    /* Precondition: 2 <= m_checks <= 32 */
    const uint32_t r = m_checks - 1u;
    uint8_t gtmp[256];
    uint8_t b_unused = 0u;
    uint8_t beta = 1u;
    const uint8_t* half_c = jr_sr_get_half_coefs(m_checks, gtmp, b_unused, beta);
    (void)b_unused;

    const uint32_t h_len = r >> 1u;

    uint8_t rem[32] = {};
    uint8_t acc_last = 0u;
    for (int u = 254; u >= 0; --u) {
        const uint8_t s = col_256[u];
        acc_last = static_cast<uint8_t>(kV2Gf256.mul(acc_last, beta) ^ s);
        const uint8_t fb = rem[r - 1u];
        for (uint32_t k = r - 1u; k >= 1u; --k) {
            rem[k] = rem[k - 1u];
        }
        rem[0] = static_cast<uint8_t>(s ^ fb); /* g_low[0] == 1 */
        for (uint32_t k = 1u; k <= h_len; ++k) {
            const uint8_t p = kV2Gf256.mul(fb, half_c[k - 1u]);
            rem[k] ^= p;
            if (r - k != k) rem[r - k] ^= p;
        }
    }

    out_sig[0] = static_cast<uint8_t>(acc_last ^ col_256[255]);
    memcpy(out_sig + 1u, rem, r);
}

static void v2_lch_encode_1b_wide(
    const uint8_t col_256[256],
    uint32_t m_checks,
    uint8_t out_sig[256],
    const OcelotKernelTable* opt_kt) noexcept
{
    /* Precondition: 33 <= m_checks <= 255 (Literal 8-step Cantor basis) */
    alignas(64) uint8_t work[256];
    memcpy(work, col_256, 256u);

    for (uint32_t k = 0u; k < 8u; ++k) {
        const uint32_t half = 1u << k;
        const uint32_t step = half << 1u;
        for (uint32_t base = 0u; base < 256u; base += step) {
            if (k == 7u && m_checks <= 128u) {
                for (uint32_t i = 0u; i < m_checks; ++i) {
                    out_sig[i] = static_cast<uint8_t>(work[i] ^ work[128u + i]);
                }
                return;
            }
            if (k == 6u && m_checks <= 64u) {
                for (uint32_t i = 0u; i < m_checks; ++i) {
                    work[base + i] ^= work[base + 64u + i];
                }
                continue;
            }
            const uint8_t w = kV2Gf256.afft_skew[k][base];
            if (opt_kt && half >= 32u) {
                opt_kt->v2_gf256_mul_xor_batch(1u, work + base + half, work + base, half);
                opt_kt->v2_gf256_mul_xor_batch(w,  work + base, work + base + half, half);
            } else {
                for (uint32_t i = 0u; i < half; ++i) {
                    const uint8_t y0 = static_cast<uint8_t>(work[base + i] ^ work[base + half + i]);
                    const uint8_t y1 = static_cast<uint8_t>(work[base + half + i] ^ kV2Gf256.mul(y0, w));
                    work[base + i] = y0;
                    work[base + half + i] = y1;
                }
            }
        }
    }
    memcpy(out_sig, work, m_checks);
}

/* Scalar Berlekamp-Massey over GF(2^8) (0x11B): returns locator degree L >= 1, or -1 on overflow */
static int v2_bm_gf256_1b(const uint8_t* syn, uint32_t dm, uint8_t out_lam[256]) noexcept {
    uint8_t C[256] = {1u};
    uint8_t B[256] = {1u};
    uint8_t T[256];
    uint32_t L = 0u;
    uint32_t m_step = 1u;
    uint8_t b = 1u;

    for (uint32_t n = 0u; n < dm; ++n) {
        uint8_t d = syn[n];
        for (uint32_t i = 1u; i <= L; ++i) {
            d ^= kV2Gf256.mul(C[i], syn[n - i]);
        }
        if (d == 0u) {
            ++m_step;
        } else {
            memcpy(T, C, dm + 1u);
            const uint8_t coef = kV2Gf256.mul(d, kV2Gf256.inv[b]);
            for (uint32_t i = 0u; i + m_step <= dm; ++i) {
                C[i + m_step] ^= kV2Gf256.mul(coef, B[i]);
            }
            if (2u * L <= n) {
                L = n + 1u - L;
                memcpy(B, T, dm + 1u);
                b = d;
                m_step = 1u;
            } else {
                ++m_step;
            }
        }
    }
    if (L == 0u || 2u * L > dm || L >= dm) return -1;
    memcpy(out_lam, C, L + 1u);
    return static_cast<int>(L);
}

static bool v2_jr_decode_1b_small(
    const uint8_t* wire_sig,
    uint32_t m,
    const uint32_t* known_e,
    uint32_t ke,
    const uint32_t* cand_u,
    uint32_t nc,
    uint8_t out_D[256],
    V2BumpArena& arena) noexcept
{
    /* Precondition: 2 <= m <= 32 */
    const uint32_t r = m - 1u;
    const uint32_t t_half = r >> 1u;
    const uint32_t b_exp = (r & 1u) ? ((255u - t_half) % 255u) : (128u - t_half);
    const uint32_t beta_exp = (b_exp + r) % 255u;
    const uint32_t forney_mul = (256u - b_exp) % 255u;
    const uint8_t  e_last = wire_sig[0];
    const uint8_t* rem = wire_sig + 1u;

    const size_t mark = arena.mark();
    uint8_t* buf = arena.alloc_zero<uint8_t>(4096u, 64u);
    if (!buf) return false;

    uint8_t* Syn      = buf + 0u;
    uint8_t* Gamma    = buf + 256u;
    uint8_t* St       = buf + 512u;
    uint8_t* Lambda   = buf + 768u;
    uint8_t* Psi      = buf + 1024u;
    uint8_t* Psi_d    = buf + 1280u;
    uint8_t* Omega    = buf + 1536u;
    uint32_t* ke_nz   = reinterpret_cast<uint32_t*>(buf + 1792u);
    uint32_t* cand_nz = reinterpret_cast<uint32_t*>(buf + 2816u);

    for (uint32_t k = 0u; k < r; ++k) {
        const uint8_t root = kV2Gf256.exp[(b_exp + k) % 255u];
        uint8_t acc = 0u;
        for (int j = static_cast<int>(r) - 1; j >= 0; --j) {
            acc = static_cast<uint8_t>(kV2Gf256.mul(acc, root) ^ rem[j]);
        }
        Syn[k] = acc;
    }
    Syn[r] = e_last;

    bool ke_has_255 = false;
    bool cand_has_255 = false;
    uint32_t n_ke_nz = 0u;
    uint32_t n_cand_nz = 0u;
    for (uint32_t i = 0u; i < ke; ++i) {
        if (known_e[i] == 255u) ke_has_255 = true;
        else if (known_e[i] < 255u) ke_nz[n_ke_nz++] = known_e[i];
    }
    for (uint32_t i = 0u; i < nc; ++i) {
        if (cand_u[i] == 255u) cand_has_255 = true;
        else if (cand_u[i] < 255u) cand_nz[n_cand_nz++] = cand_u[i];
    }

    auto try_solve = [&](bool drop_255) noexcept -> bool {
        memset(out_D, 0, 256u);
        const uint32_t m_wk = drop_255 ? r : m;
        if (n_ke_nz > m_wk) return false;

        memset(Gamma, 0, 64u);
        Gamma[0] = 1u;
        for (uint32_t idx = 0u; idx < n_ke_nz; ++idx) {
            const uint8_t xu = kV2Gf256.exp[ke_nz[idx]];
            for (int j = static_cast<int>(idx) + 1; j >= 1; --j) {
                Gamma[j] ^= kV2Gf256.mul(Gamma[j - 1], xu);
            }
        }

        const uint32_t dm = m_wk - n_ke_nz;
        uint8_t st_or = 0u;
        for (uint32_t k = 0u; k < dm; ++k) {
            uint8_t acc = 0u;
            for (uint32_t i = 0u; i <= n_ke_nz; ++i) {
                acc ^= kV2Gf256.mul(Gamma[i], Syn[k + n_ke_nz - i]);
            }
            St[k] = acc;
            st_or |= acc;
        }

        memset(Lambda, 0, 64u);
        Lambda[0] = 1u;
        uint32_t deg_L = 0u;
        uint32_t ue_locs[32];
        uint32_t n_ue = 0u;

        if (st_or != 0u) {
            if (dm < 2u || n_cand_nz == 0u) return false;
            const int dl = v2_bm_gf256_1b(St, dm, Lambda);
            if (dl <= 0) return false;
            deg_L = static_cast<uint32_t>(dl);

            for (uint32_t ci = 0u; ci < n_cand_nz; ++ci) {
                const uint32_t u = cand_nz[ci];
                const uint8_t z = kV2Gf256.exp[(255u - u) % 255u];
                uint8_t acc = Lambda[deg_L];
                for (int j = static_cast<int>(deg_L) - 1; j >= 0; --j) {
                    acc = static_cast<uint8_t>(kV2Gf256.mul(acc, z) ^ Lambda[j]);
                }
                if (acc == 0u) {
                    if (n_ue < 32u) ue_locs[n_ue] = u;
                    ++n_ue;
                }
            }
            if (n_ue != deg_L) return false;
        }

        const uint32_t A = n_ke_nz + n_ue;
        uint32_t all_u[64];
        uint8_t eval_last = 0u;
        if (A > 0u) {
            if (A > m_wk) return false;
            memset(Psi, 0, 64u);
            for (uint32_t i = 0u; i <= n_ke_nz; ++i) {
                for (uint32_t j = 0u; j <= deg_L; ++j) {
                    Psi[i + j] ^= kV2Gf256.mul(Gamma[i], Lambda[j]);
                }
            }
            for (uint32_t k = 0u; k < A; ++k) {
                uint8_t acc = 0u;
                for (uint32_t i = 0u; i <= k; ++i) {
                    acc ^= kV2Gf256.mul(Syn[k - i], Psi[i]);
                }
                Omega[k] = acc;
            }
            memset(Psi_d, 0, 64u);
            for (uint32_t i = 1u; i <= A; i += 2u) Psi_d[i - 1u] = Psi[i];

            for (uint32_t i = 0u; i < n_ke_nz; ++i) all_u[i] = ke_nz[i];
            for (uint32_t i = 0u; i < n_ue; ++i)    all_u[n_ke_nz + i] = ue_locs[i];

            for (uint32_t idx = 0u; idx < A; ++idx) {
                const uint32_t u = all_u[idx];
                const uint8_t z = kV2Gf256.exp[(255u - u) % 255u];
                uint8_t num = Omega[A - 1u];
                uint8_t den = Psi_d[A - 1u];
                for (int j = static_cast<int>(A) - 2; j >= 0; --j) {
                    num = static_cast<uint8_t>(kV2Gf256.mul(num, z) ^ Omega[j]);
                    den = static_cast<uint8_t>(kV2Gf256.mul(den, z) ^ Psi_d[j]);
                }
                if (den == 0u) return false;
                const uint8_t sc = kV2Gf256.mul(kV2Gf256.exp[(forney_mul * u) % 255u], kV2Gf256.inv[den]);
                const uint8_t val = kV2Gf256.mul(num, sc);
                out_D[u] = val;
                eval_last ^= kV2Gf256.mul(val, kV2Gf256.exp[(beta_exp * u) % 255u]);
            }
        }

        if (drop_255) {
            out_D[255] = static_cast<uint8_t>(e_last ^ eval_last);
        } else if (eval_last != e_last) {
            return false;
        }

        uint8_t chk[32] = {};
        for (uint32_t idx = 0u; idx < A; ++idx) {
            const uint32_t u = all_u[idx];
            const uint8_t val = out_D[u];
            if (val == 0u) continue;
            uint32_t e = (b_exp * u) % 255u;
            for (uint32_t k = 0u; k < r; ++k) {
                chk[k] ^= kV2Gf256.mul(val, kV2Gf256.exp[e]);
                e += u;
                if (e >= 255u) e -= 255u;
            }
        }
        return (memcmp(chk, Syn, r) == 0);
    };

    bool ok = false;
    if (ke_has_255) {
        ok = try_solve(true);
    } else if (try_solve(false)) {
        ok = true;
    } else if (cand_has_255) {
        ok = try_solve(true);
    }
    arena.rewind(mark);
    return ok;
}

static bool v2_lch_decode_1b_wide(
    const uint8_t* wire_sig,
    uint32_t m,
    const uint32_t* known_e,
    uint32_t ke,
    const uint32_t* cand_u,
    uint32_t nc,
    uint8_t out_D[256],
    V2BumpArena& arena) noexcept
{
    /* Precondition: 33 <= m <= 255 */
    const size_t mark = arena.mark();
    uint8_t* buf = arena.alloc_zero<uint8_t>(4608u, 64u);
    if (!buf) return false;

    uint8_t* Syn      = buf + 0u;
    uint8_t* Gamma    = buf + 256u;
    uint8_t* St       = buf + 512u;
    uint8_t* Lambda   = buf + 768u;
    uint8_t* Psi      = buf + 1024u;
    uint8_t* Psi_d    = buf + 1280u;
    uint8_t* Omega    = buf + 1536u;
    uint8_t* chk      = buf + 1792u;
    uint32_t* ke_nz   = reinterpret_cast<uint32_t*>(buf + 2048u);
    uint32_t* cand_nz = reinterpret_cast<uint32_t*>(buf + 3072u);

    /* O(m log^2 m) Factored Frobenius basis conversion: T[0..m-1] -> Syn[0..m-1] */
    memcpy(Syn, wire_sig, m);
    for (uint32_t k = 0u; k < 8u; ++k) {
        const uint32_t half = 1u << k;
        if (half >= m) break;
        const uint32_t step = half << 1u;
        const uint8_t inv_ckk = kV2FrobLch.inv_ckk[k];
        for (uint32_t base = 0u; base < m; base += step) {
            if (base + half >= m) break;
            const uint32_t rem_hi = m - (base + half);
            const uint32_t len_hi = (rem_hi < half) ? rem_hi : half;
            for (uint32_t j = 0u; j < len_hi; ++j) {
                uint8_t acc = Syn[base + half + j];
                for (uint32_t d = 0u; d < k; ++d) {
                    const uint8_t c_kd = kV2FrobLch.frob_c[k][d];
                    if (c_kd != 0u) {
                        acc ^= kV2Gf256.mul(c_kd, Syn[base + j + (1u << d)]);
                    }
                }
                if (inv_ckk != 1u) acc = kV2Gf256.mul(acc, inv_ckk);
                Syn[base + half + j] = acc;
            }
        }
    }

    bool ke_has_0 = false;
    bool cand_has_0 = false;
    uint32_t n_ke_nz = 0u;
    uint32_t n_cand_nz = 0u;
    for (uint32_t i = 0u; i < ke; ++i) {
        if (known_e[i] == 0u) ke_has_0 = true;
        else if (known_e[i] < 256u) ke_nz[n_ke_nz++] = known_e[i];
    }
    for (uint32_t i = 0u; i < nc; ++i) {
        if (cand_u[i] == 0u) cand_has_0 = true;
        else if (cand_u[i] < 256u) cand_nz[n_cand_nz++] = cand_u[i];
    }

    auto try_solve = [&](bool drop_0) noexcept -> bool {
        memset(out_D, 0, 256u);
        const uint32_t m_wk = drop_0 ? (m - 1u) : m;
        const uint8_t* syn_wk = drop_0 ? (Syn + 1u) : Syn;
        if (n_ke_nz > m_wk) return false;

        memset(Gamma, 0, 256u);
        Gamma[0] = 1u;
        for (uint32_t idx = 0u; idx < n_ke_nz; ++idx) {
            const uint8_t xu = kV2Gf256.cantor_pt[ke_nz[idx]];
            for (int j = static_cast<int>(idx) + 1; j >= 1; --j) {
                Gamma[j] ^= kV2Gf256.mul(Gamma[j - 1], xu);
            }
        }

        const uint32_t dm = m_wk - n_ke_nz;
        uint8_t st_or = 0u;
        for (uint32_t k = 0u; k < dm; ++k) {
            uint8_t acc = 0u;
            for (uint32_t i = 0u; i <= n_ke_nz; ++i) {
                acc ^= kV2Gf256.mul(Gamma[i], syn_wk[k + n_ke_nz - i]);
            }
            St[k] = acc;
            st_or |= acc;
        }

        memset(Lambda, 0, 256u);
        Lambda[0] = 1u;
        uint32_t deg_L = 0u;
        uint32_t ue_locs[256];
        uint32_t n_ue = 0u;

        if (st_or != 0u) {
            if (dm < 2u || n_cand_nz == 0u) return false;
            const int dl = v2_bm_gf256_1b(St, dm, Lambda);
            if (dl <= 0) return false;
            deg_L = static_cast<uint32_t>(dl);

            for (uint32_t ci = 0u; ci < n_cand_nz; ++ci) {
                const uint32_t u = cand_nz[ci];
                const uint8_t z = kV2Gf256.inv[kV2Gf256.cantor_pt[u]];
                uint8_t acc = Lambda[deg_L];
                for (int j = static_cast<int>(deg_L) - 1; j >= 0; --j) {
                    acc = static_cast<uint8_t>(kV2Gf256.mul(acc, z) ^ Lambda[j]);
                }
                if (acc == 0u) {
                    if (n_ue < 256u) ue_locs[n_ue] = u;
                    ++n_ue;
                }
            }
            if (n_ue != deg_L) return false;
        }

        const uint32_t A = n_ke_nz + n_ue;
        uint32_t all_u[256];
        uint8_t xor_nz = 0u;
        if (A > 0u) {
            if (A > m_wk) return false;
            memset(Psi, 0, 256u);
            for (uint32_t i = 0u; i <= n_ke_nz; ++i) {
                for (uint32_t j = 0u; j <= deg_L; ++j) {
                    Psi[i + j] ^= kV2Gf256.mul(Gamma[i], Lambda[j]);
                }
            }
            for (uint32_t k = 0u; k < A; ++k) {
                uint8_t acc = 0u;
                for (uint32_t i = 0u; i <= k; ++i) {
                    acc ^= kV2Gf256.mul(syn_wk[k - i], Psi[i]);
                }
                Omega[k] = acc;
            }
            memset(Psi_d, 0, 256u);
            for (uint32_t i = 1u; i <= A; i += 2u) Psi_d[i - 1u] = Psi[i];

            for (uint32_t i = 0u; i < n_ke_nz; ++i) all_u[i] = ke_nz[i];
            for (uint32_t i = 0u; i < n_ue; ++i)    all_u[n_ke_nz + i] = ue_locs[i];

            for (uint32_t idx = 0u; idx < A; ++idx) {
                const uint32_t u = all_u[idx];
                const uint8_t xu = kV2Gf256.cantor_pt[u];
                const uint8_t z = kV2Gf256.inv[xu];
                uint8_t num = Omega[A - 1u];
                uint8_t den = Psi_d[A - 1u];
                for (int j = static_cast<int>(A) - 2; j >= 0; --j) {
                    num = static_cast<uint8_t>(kV2Gf256.mul(num, z) ^ Omega[j]);
                    den = static_cast<uint8_t>(kV2Gf256.mul(den, z) ^ Psi_d[j]);
                }
                if (den == 0u) return false;
                /* drop_0 == true: b=1 => val = num / den; drop_0 == false: b=0 => val = X_u * num / den */
                uint8_t val = kV2Gf256.mul(num, kV2Gf256.inv[den]);
                if (!drop_0) val = kV2Gf256.mul(val, xu);
                out_D[u] = val;
                xor_nz ^= val;
            }
        }

        if (drop_0) {
            out_D[0] = static_cast<uint8_t>(Syn[0] ^ xor_nz);
        } else if (xor_nz != Syn[0]) {
            return false;
        }

        /* Exact verification of all m - 1 narrow-sense syndromes Syn[1..m-1] */
        memset(chk, 0, m);
        chk[0] = static_cast<uint8_t>(out_D[0] ^ xor_nz);
        for (uint32_t idx = 0u; idx < A; ++idx) {
            const uint32_t u = all_u[idx];
            const uint8_t val = out_D[u];
            if (val == 0u) continue;
            const uint32_t step_e = kV2Gf256.log[kV2Gf256.cantor_pt[u]];
            uint32_t e = step_e;
            for (uint32_t k = 1u; k < m; ++k) {
                chk[k] ^= kV2Gf256.mul(val, kV2Gf256.exp[e]);
                e += step_e;
                if (e >= 255u) e -= 255u;
            }
        }
        return (memcmp(chk, Syn, m) == 0);
    };

    bool ok = false;
    if (ke_has_0) {
        ok = try_solve(true);
    } else if (try_solve(false)) {
        ok = true;
    } else if (cand_has_0) {
        ok = try_solve(true);
    }
    arena.rewind(mark);
    return ok;
}

static bool v2_gf256_pin_odd(
    const uint8_t* S_odd,
    int t_avail,
    uint8_t parity_bit,
    uint8_t out_roots[20],
    int& out_deg) noexcept
{
    static constexpr int kMaxS1Layers = 20;
    if (t_avail <= 0 || t_avail > kMaxS1Layers) return false;
    if (t_avail == 1) {
        if (parity_bit == 1u) { out_roots[0] = S_odd[0]; out_deg = 1; return true; }
        if (S_odd[0] == 0u)   { out_deg = 0; return true; }
        return false;
    }
    if (t_avail == 2) {
        const uint8_t s1 = S_odd[0];
        const uint8_t s3 = S_odd[1];
        if (parity_bit == 0u) {
            if (s1 == 0u) {
                if (s3 == 0u) { out_deg = 0; return true; }
                return false;
            }
            const uint8_t s1_3 = kV2Gf256.z8_odd_pow[s1][1];
            const uint8_t c = static_cast<uint8_t>(kV2Gf256.mul(s3, kV2Gf256.inv[s1_3]) ^ 1u);
            const uint8_t u = kV2Gf256.z8_quad_root[c];
            if (u == 0xFFu) return false;
            const uint8_t x1 = kV2Gf256.mul(s1, u);
            const uint8_t x2 = static_cast<uint8_t>(x1 ^ s1);
            if (x1 == x2) return false;
            out_roots[0] = x1;
            out_roots[1] = x2;
            out_deg = 2;
            return true;
        } else {
            const uint8_t s1_3 = kV2Gf256.z8_odd_pow[s1][1];
            if (s1_3 == s3) { out_roots[0] = s1; out_deg = 1; return true; }
            return false;
        }
    }

    bool all_z = true;
    for (int i = 0; i < t_avail; ++i) {
        if (S_odd[i] != 0u) { all_z = false; break; }
    }
    if (all_z) {
        if (parity_bit == 0u) { out_deg = 0; return true; }
        if (parity_bit == 1u) { out_roots[0] = 0u; out_deg = 1; return true; }
        return false;
    }

    uint8_t S[44] = {};
    for (int i = 0; i < t_avail; ++i) S[2 * i + 1] = S_odd[i];
    for (int k = 2; k <= 2 * t_avail; k += 2) S[k] = kV2Gf256.mul(S[k >> 1], S[k >> 1]);

    uint8_t C[44] = {1u};
    uint8_t B[44] = {1u};
    uint8_t T[44];
    int L = 0;
    int m = 1;
    uint8_t b = 1u;
    for (int n = 0; n < 2 * t_avail; ++n) {
        uint8_t d = S[n + 1];
        for (int i = 1; i <= L; ++i) d ^= kV2Gf256.mul(C[i], S[n + 1 - i]);
        if (d == 0u) {
            ++m;
        } else {
            memcpy(T, C, sizeof(T));
            const uint8_t coef = kV2Gf256.mul(d, kV2Gf256.inv[b]);
            if (2 * L <= n && (n + 1 - L) > t_avail) return false;
            const int lim = (t_avail < (42 - m)) ? t_avail : (42 - m);
            for (int i = 0; i <= lim; ++i) C[i + m] ^= kV2Gf256.mul(coef, B[i]);
            if (2 * L <= n) {
                L = n + 1 - L;
                memcpy(B, T, sizeof(B));
                b = d;
                m = 1;
            } else {
                ++m;
            }
        }
    }
    if (L <= 0 || L > t_avail) return false;
    const int has_zero = ((L & 1) != (parity_bit & 1)) ? 1 : 0;
    if (L + has_zero > kMaxS1Layers) return false;
    if (C[L] == 0u) return false;

    int nr = 0;
    if (L == 1) {
        out_roots[nr++] = C[1];
    } else {
        for (uint32_t z = 1u; z < 256u; ++z) {
            uint8_t acc = 1u;
            for (int j = 1; j <= L; ++j) {
                acc = static_cast<uint8_t>(kV2Gf256.mul(acc, static_cast<uint8_t>(z)) ^ C[j]);
            }
            if (acc == 0u) {
                if (nr < 20) out_roots[nr] = static_cast<uint8_t>(z);
                ++nr;
            }
        }
        if (nr != L) return false;
    }
    if (has_zero) out_roots[nr++] = 0u;

    for (int r = 0; r < t_avail; ++r) {
        uint8_t acc = 0u;
        for (int i = 0; i < nr; ++i) acc ^= kV2Gf256.z8_odd_pow[out_roots[i]][r];
        if (acc != S_odd[r]) return false;
    }
    out_deg = nr;
    return true;
}

} // namespace

OCELOT_NOINLINE void ocelot_v2_hybrid_encode_layer256(
    const uint8_t col_256[256],
    uint32_t m_checks,
    uint8_t out_sig[256],
    const OcelotKernelTable* opt_kt) noexcept
{
    if (m_checks == 0u || m_checks > 256u) return;
    if (m_checks == 1u) {
        uint8_t x = 0u;
        for (uint32_t u = 0u; u < 256u; ++u) x ^= col_256[u];
        out_sig[0] = x;
        return;
    }
    if (m_checks == 256u) {
        memcpy(out_sig, col_256, 256u);
        return;
    }
    if (m_checks >= kV2HybridLchMinM) {
        v2_lch_encode_1b_wide(col_256, m_checks, out_sig, opt_kt);
    } else {
        v2_jr_encode_1b_small(col_256, m_checks, out_sig);
    }
}

OCELOT_NOINLINE void ocelot_v2_hybrid_encode_wide_planes(
    const OcelotKernelTable* kt,
    const uint8_t* planes_256x128,
    uint32_t m_checks,
    uint8_t* out_rem_256x128,
    uint8_t* scratch_44k) noexcept
{
    if (!kt || m_checks == 0u || m_checks > 256u) return;
    kt->v2_sr_irs_encode_planes128(planes_256x128, m_checks, out_rem_256x128, scratch_44k);
}

OCELOT_NOINLINE bool ocelot_v2_hybrid_decode_layer256(
    const uint8_t* wire_sig,
    uint32_t m_checks,
    const uint32_t* known_erasures,
    uint32_t n_erasures,
    const uint32_t* candidate_buckets,
    uint32_t n_candidates,
    uint8_t out_delta[256],
    V2BumpArena& arena) noexcept
{
    memset(out_delta, 0, 256u);
    if (m_checks > 256u) return false;
    if (m_checks == 0u) return (n_erasures == 0u);
    if (m_checks == 1u) {
        if (n_erasures == 0u) {
            if (wire_sig[0] == 0u) return true;
            if (n_candidates == 1u && candidate_buckets[0] < 256u) {
                out_delta[candidate_buckets[0]] = wire_sig[0];
                return true;
            }
            return false;
        }
        if (n_erasures == 1u && known_erasures[0] < 256u) {
            out_delta[known_erasures[0]] = wire_sig[0];
            return true;
        }
        return false;
    }
    if (m_checks == 256u) {
        memcpy(out_delta, wire_sig, 256u);
        return true;
    }
    if (m_checks >= kV2HybridLchMinM) {
        return v2_lch_decode_1b_wide(wire_sig, m_checks, known_erasures, n_erasures, candidate_buckets, n_candidates, out_delta, arena);
    }
    return v2_jr_decode_1b_small(wire_sig, m_checks, known_erasures, n_erasures, candidate_buckets, n_candidates, out_delta, arena);
}

OCELOT_NOINLINE bool ocelot_v2_slpb8_recover_short_group(
    const OcelotKernelTable* kt,
    const uint64_t diff_par[4],
    const uint8_t* wire_checks_diff,
    const uint32_t* prof,
    uint32_t n_lay,
    uint16_t* out_L16,
    uint32_t max_out,
    uint32_t& out_cnt,
    V2BumpArena& arena) noexcept
{
    if (n_lay == 0u || n_lay > 18u) return false;

    const size_t mark = arena.mark();
    /* Keep all 256x20 tables in arena so stack frame stays <= 512 B! */
    uint8_t* tbl = arena.alloc_zero<uint8_t>(256u * (1u + 1u + 20u + 20u + 20u + 4u) + 3072u, 64u);
    if (!tbl) return false;

    uint8_t* parity      = tbl + 0u;                      /* 256 B */
    uint8_t* solved      = tbl + 256u;                    /* 256 B */
    auto* actual         = reinterpret_cast<uint8_t (*)[20]>(tbl + 512u);   /* 5,120 B */
    auto* future         = reinterpret_cast<uint8_t (*)[20]>(tbl + 5632u);  /* 5,120 B */
    auto* roots          = reinterpret_cast<uint8_t (*)[20]>(tbl + 10752u); /* 5,120 B */
    int*  deg            = reinterpret_cast<int*>(tbl + 15872u);            /* 1,024 B */
    uint8_t* pred_col    = tbl + 16896u;                  /* 256 B */
    uint8_t* pred_sig    = tbl + 17152u;                  /* 256 B */
    uint8_t* diff_sig1   = tbl + 17408u;                  /* 256 B */
    uint8_t* delta1      = tbl + 17664u;                  /* 256 B */
    uint32_t* ke_list    = reinterpret_cast<uint32_t*>(tbl + 17920u); /* 1,024 B */
    uint32_t* cand_list  = reinterpret_cast<uint32_t*>(tbl + 18944u); /* 1,024 B */

    for (uint32_t u = 0u; u < 256u; ++u) {
        parity[u] = static_cast<uint8_t>((diff_par[u >> 6u] >> (u & 63u)) & 1ULL);
        solved[u] = (parity[u] == 0u) ? 1u : 0u;
        deg[u]    = 0;
    }

    for (uint32_t j = 0u; j < n_lay; ++j) {
        const uint32_t m_rows = prof[j];
        if (m_rows > 256u) { arena.rewind(mark); return false; }

        uint32_t n_ke = 0u;
        uint32_t n_cand = 0u;
        bool pred_any = false;
        for (uint32_t u = 0u; u < 256u; ++u) {
            if (solved[u]) {
                const uint8_t fv = future[u][j];
                pred_col[u] = fv;
                if (fv != 0u) pred_any = true;
                cand_list[n_cand++] = u;
            } else {
                pred_col[u] = 0u;
                ke_list[n_ke++] = u;
            }
        }

        const uint8_t* wsig = wire_checks_diff + j * 256u;
        if (pred_any) {
            ocelot_v2_hybrid_encode_layer256(pred_col, m_rows, pred_sig, kt);
            for (uint32_t r = 0u; r < m_rows; ++r) {
                diff_sig1[r] = static_cast<uint8_t>(wsig[r] ^ pred_sig[r]);
            }
        } else {
            memcpy(diff_sig1, wsig, m_rows);
        }

        if (!ocelot_v2_hybrid_decode_layer256(diff_sig1, m_rows, ke_list, n_ke, cand_list, n_cand, delta1, arena)) {
            arena.rewind(mark);
            return false;
        }

        for (uint32_t u = 0u; u < 256u; ++u) {
            const uint8_t val = static_cast<uint8_t>(pred_col[u] ^ delta1[u]);
            actual[u][j] = val;
            if (!solved[u] || val != pred_col[u]) {
                solved[u] = 0u;
                if (((j + 1u) & 1u) == parity[u]) {
                    int nd = 0;
                    if (v2_gf256_pin_odd(actual[u], static_cast<int>(j + 1u), parity[u], roots[u], nd)) {
                        solved[u] = 1u;
                        deg[u] = nd;
                        for (uint32_t f = j + 1u; f < n_lay; ++f) {
                            uint8_t acc = 0u;
                            for (int k = 0; k < nd; ++k) acc ^= kV2Gf256.z8_odd_pow[roots[u][k]][f];
                            future[u][f] = acc;
                        }
                    }
                }
            }
        }
    }

    out_cnt = 0u;
    for (uint32_t u = 0u; u < 256u; ++u) {
        if (!solved[u] || deg[u] < 0 || deg[u] > 20) {
            arena.rewind(mark);
            return false;
        }
        for (uint32_t j = 0u; j < n_lay; ++j) {
            uint8_t acc = 0u;
            for (int k = 0; k < deg[u]; ++k) acc ^= kV2Gf256.z8_odd_pow[roots[u][k]][j];
            if (acc != actual[u][j]) {
                arena.rewind(mark);
                return false;
            }
        }
        if (out_cnt + static_cast<uint32_t>(deg[u]) > max_out) {
            arena.rewind(mark);
            return false;
        }
        for (int k = 0; k < deg[u]; ++k) {
            out_L16[out_cnt++] = static_cast<uint16_t>((u << 8u) | roots[u][k]);
        }
    }

    arena.rewind(mark);
    return true;
}

} // namespace ocelot
