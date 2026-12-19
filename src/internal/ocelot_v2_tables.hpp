/*
 * OCELOT_2.0 (`OC20`) Compile-Time Immutable `.rodata` Algebraic Tables
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Stage-1 < 2 KiB self-reciprocal RS remainder generator cache (`JrSelfRecipRoCache`):
 * Correspondence with Jeff Reid <jeffareid@jeffareid.net>
 *
 * Strictly 100% `consteval` -> `.rodata`:
 *   - ZERO `.init_array` runtime constructors
 *   - ZERO floating-point types or literals
 *   - ZERO SIMD vector types (100% portable across x86-64, ARM64, and wasm32)
 */

#ifndef OCELOT_INTERNAL_V2_TABLES_HPP
#define OCELOT_INTERNAL_V2_TABLES_HPP

#include <stddef.h>
#include <stdint.h>

namespace ocelot {

static constexpr inline uint64_t v2_mix64(uint64_t z) noexcept {
    z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31u);
}

static constexpr inline uint64_t v2_splitmix64(uint64_t& x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    return v2_mix64(x);
}

static constexpr inline uint32_t v2_mulhi64_u32(uint64_t a, uint32_t b) noexcept {
    const uint64_t alo = a & 0xFFFFFFFFULL;
    const uint64_t ahi = a >> 32u;
    const uint64_t p0  = alo * static_cast<uint64_t>(b);
    const uint64_t p1  = ahi * static_cast<uint64_t>(b) + (p0 >> 32u);
    return static_cast<uint32_t>(p1 >> 32u);
}

/* ==========================================================================
 * 1. GF(2^8) = F_2[x] / (x^8 + x^4 + x^3 + x + 1) (0x11B, generator 0x03)
 *    + Split-Nibble SIMD Tables + 256-Point Additive FFT Skew Multipliers
 * ========================================================================== */

static constexpr inline uint8_t v2_gf256_xtime_aes(uint8_t v) noexcept {
    return static_cast<uint8_t>((static_cast<uint32_t>(v) << 1u) ^ ((v & 0x80u) ? 0x1Bu : 0u));
}

static constexpr inline uint8_t v2_gf256_mul_raw(uint8_t a, uint8_t b) noexcept {
    uint8_t acc = 0u;
    for (unsigned bit = 0u; bit < 8u; ++bit) {
        if ((b >> bit) & 1u) acc ^= a;
        a = v2_gf256_xtime_aes(a);
    }
    return acc;
}

struct alignas(64) V2Gf256RoTables {
    uint8_t exp[512];
    uint8_t log[256];
    uint8_t inv[256];
    alignas(64) uint8_t mul_lo[256][16];
    alignas(64) uint8_t mul_hi[256][16];
    alignas(64) uint8_t z8_quad_root[256];
    alignas(64) uint8_t z8_odd_pow[256][32];
    uint8_t cantor_basis[8];
    uint8_t cantor_pt[256];
    alignas(64) uint8_t afft_skew[8][256];

    constexpr inline uint8_t mul(uint8_t a, uint8_t b) const noexcept {
        return (a && b) ? exp[static_cast<unsigned>(log[a]) + static_cast<unsigned>(log[b])] : 0u;
    }
};

consteval V2Gf256RoTables make_v2_gf256_ro_tables() {
    V2Gf256RoTables t{};
    uint8_t x = 1u;
    for (unsigned i = 0u; i < 255u; ++i) {
        t.exp[i] = x;
        t.exp[i + 255u] = x;
        t.log[x] = static_cast<uint8_t>(i);
        x = static_cast<uint8_t>(v2_gf256_xtime_aes(x) ^ x); /* x * 0x03 in 0x11B */
    }
    t.exp[510] = t.exp[0];
    t.exp[511] = t.exp[1];
    t.log[0] = 0u;
    t.inv[0] = 0u;
    for (unsigned i = 1u; i < 256u; ++i) {
        t.inv[i] = t.exp[255u - t.log[i]];
    }
    for (unsigned c = 0u; c < 256u; ++c) {
        for (unsigned nib = 0u; nib < 16u; ++nib) {
            t.mul_lo[c][nib] = v2_gf256_mul_raw(static_cast<uint8_t>(c), static_cast<uint8_t>(nib));
            t.mul_hi[c][nib] = v2_gf256_mul_raw(static_cast<uint8_t>(c), static_cast<uint8_t>(nib << 4u));
        }
    }
    for (unsigned i = 0u; i < 256u; ++i) {
        t.z8_quad_root[i] = 0xFFu;
    }
    for (unsigned u = 0u; u < 256u; ++u) {
        const uint8_t u8 = static_cast<uint8_t>(u);
        const uint8_t c  = static_cast<uint8_t>(t.mul(u8, u8) ^ u8);
        if (t.z8_quad_root[c] == 0xFFu) {
            t.z8_quad_root[c] = u8;
        }
    }
    for (unsigned z = 1u; z < 256u; ++z) {
        const uint8_t z8 = static_cast<uint8_t>(z);
        const uint8_t z2 = t.mul(z8, z8);
        uint8_t cur = z8;
        for (unsigned r = 0u; r < 20u; ++r) {
            t.z8_odd_pow[z][r] = cur;
            cur = t.mul(cur, z2);
        }
    }
    /* Literal 8-step Cantor (1989) recurrence over GF(2^8) (0x11B):
     *   beta_0 = 0x01, beta_k^2 + beta_k = beta_{k-1} (canonical bit-0 == 0 root):
     *   {0x01, 0xBC, 0x5C, 0x0C, 0xAE, 0x5A, 0x0E, 0x84}.
     * Automatically satisfies W_k(beta_k) == 1 at every level k = 0..7! */
    constexpr uint8_t kCantor8[8] = {0x01u, 0xBCu, 0x5Cu, 0x0Cu, 0xAEu, 0x5Au, 0x0Eu, 0x84u};
    for (unsigned b = 0u; b < 8u; ++b) t.cantor_basis[b] = kCantor8[b];
    for (unsigned u = 0u; u < 256u; ++u) {
        uint8_t pt = 0u;
        for (unsigned b = 0u; b < 8u; ++b) {
            if ((u >> b) & 1u) pt ^= kCantor8[b];
        }
        t.cantor_pt[u] = pt;
    }
    uint8_t W[8][256] = {};
    for (unsigned u = 0u; u < 256u; ++u) W[0][u] = t.cantor_pt[u];
    for (unsigned k = 1u; k < 8u; ++k) {
        const uint8_t inv_sk = t.inv[W[k - 1u][1u << (k - 1u)]];
        for (unsigned u = 0u; u < 256u; ++u) {
            const uint8_t nx = t.mul(W[k - 1u][u], inv_sk);
            W[k][u] = static_cast<uint8_t>(t.mul(nx, nx) ^ nx);
        }
    }
    for (unsigned k = 0u; k < 8u; ++k) {
        const uint8_t inv_d = t.inv[W[k][1u << k]];
        for (unsigned u = 0u; u < 256u; ++u) {
            W[k][u] = t.mul(W[k][u], inv_d);
            t.afft_skew[k][u] = W[k][u];
        }
    }
    return t;
}

inline constexpr V2Gf256RoTables kV2Gf256 = make_v2_gf256_ro_tables();

/* ==========================================================================
 * 2. Compact < 2 KiB Self-Reciprocal RS Generator Cache (`JrSelfRecipRoCache`)
 *    Correspondence with Jeff Reid <jeffareid@jeffareid.net>
 *
 *    For degree r = m - 1 in [1..254]:
 *      - Even r = 2t:     b = 128 - t,       roots alpha^{128-t .. 127+t}
 *      - Odd  r = 2t + 1: b = (255 - t)%255, roots alpha^{-t .. 0 .. +t}
 *      - Next consecutive root: beta_last = alpha^{(b + r) % 255}
 *      - Palindromic symmetry: g_r[k] == g_r[r - k] (stores only r/2 bytes!)
 * ========================================================================== */

struct alignas(64) JrSelfRecipRoCache {
    static constexpr size_t kMaxHalfBytes = 896u;
    uint8_t  half_coefs[kMaxHalfBytes];
    uint16_t off[256];
    uint8_t  b_start[256];
    uint8_t  beta_last[256];
    uint16_t used_bytes;
};

static_assert(sizeof(JrSelfRecipRoCache) <= 2048u, "JrSelfRecipRoCache must stay <= 2 KiB L1D");

static constexpr inline void jr_sr_compute_poly_raw(
    uint32_t r,
    uint8_t* g_full,
    uint8_t& b_out,
    uint8_t& beta_out) noexcept {
    const uint32_t t = r >> 1u;
    const uint32_t b = (r & 1u) ? ((255u - t) % 255u) : (128u - t);
    b_out = static_cast<uint8_t>(b);
    beta_out = kV2Gf256.exp[(b + r) % 255u];
    g_full[0] = 1u;
    for (uint32_t i = 1u; i <= r; ++i) g_full[i] = 0u;
    for (uint32_t j = 0u; j < r; ++j) {
        const uint8_t root = kV2Gf256.exp[(b + j) % 255u];
        for (int k = static_cast<int>(j) + 1; k >= 1; --k) {
            g_full[k] = static_cast<uint8_t>(g_full[k - 1] ^ kV2Gf256.mul(g_full[k], root));
        }
        g_full[0] = kV2Gf256.mul(g_full[0], root);
    }
}

consteval JrSelfRecipRoCache make_jr_self_recip_ro_cache() {
    JrSelfRecipRoCache c{};
    for (unsigned i = 0u; i < 256u; ++i) {
        c.off[i] = 0xFFFFu;
        c.b_start[i] = 0u;
        c.beta_last[i] = 1u;
    }
    constexpr uint8_t kCachedM[] = {
        2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 23, 25,
        32, 33, 39, 40, 56, 64, 65, 68, 96, 106, 110, 128, 164, 174, 241
    };
    uint8_t gtmp[256] = {};
    for (uint8_t m : kCachedM) {
        const uint32_t r = static_cast<uint32_t>(m) - 1u;
        const uint32_t half = r >> 1u;
        uint8_t b = 0u, bl = 0u;
        jr_sr_compute_poly_raw(r, gtmp, b, bl);
        c.b_start[m] = b;
        c.beta_last[m] = bl;
        if (static_cast<size_t>(c.used_bytes) + half <= JrSelfRecipRoCache::kMaxHalfBytes) {
            c.off[m] = c.used_bytes;
            for (uint32_t k = 1u; k <= half; ++k) {
                c.half_coefs[c.used_bytes + k - 1u] = gtmp[k];
            }
            c.used_bytes = static_cast<uint16_t>(c.used_bytes + half);
        }
    }
    return c;
}

inline constexpr JrSelfRecipRoCache kJrIrsRoCache = make_jr_self_recip_ro_cache();

static inline const uint8_t* jr_sr_get_half_coefs(
    uint32_t m,
    uint8_t fallback_gtmp[256],
    uint8_t& b_out,
    uint8_t& beta_out) noexcept {
    const uint32_t r = m - 1u;
    if (m < 256u && kJrIrsRoCache.off[m] != 0xFFFFu) {
        b_out = kJrIrsRoCache.b_start[m];
        beta_out = kJrIrsRoCache.beta_last[m];
        return kJrIrsRoCache.half_coefs + kJrIrsRoCache.off[m];
    }
    jr_sr_compute_poly_raw(r, fallback_gtmp, b_out, beta_out);
    return fallback_gtmp + 1u;
}

/* ==========================================================================
 * 3. GF(2^48) = F_2[z] / (z^48 + z^5 + z^3 + z^2 + 1) (0x2D) Artin-Schreier
 * ========================================================================== */

static constexpr uint64_t kV2Gf48Mask = (1ULL << 48u) - 1ULL;

static constexpr inline uint64_t v2_gf48_mul_const(uint64_t a, uint64_t b) noexcept {
    a &= kV2Gf48Mask;
    b &= kV2Gf48Mask;
    uint64_t lo = 0ULL;
    for (unsigned i = 0u; i < 48u; ++i) {
        if ((b >> i) & 1ULL) {
            lo ^= a;
        }
        const uint64_t top = (a >> 47u) & 1ULL;
        a = ((a << 1u) & kV2Gf48Mask) ^ (top ? 0x2DULL : 0ULL);
    }
    return lo & kV2Gf48Mask;
}

struct alignas(64) V2Gf48AsRoTable {
    uint64_t as_piv_y[49];
    uint64_t as_piv_x[49];
    uint8_t  as_has[49];
};

consteval V2Gf48AsRoTable make_v2_gf48_as_ro_table() {
    V2Gf48AsRoTable t{};
    for (unsigned j = 1u; j < 48u; ++j) {
        uint64_t x = 1ULL << j;
        uint64_t y = v2_gf48_mul_const(x, x) ^ x;
        while (y != 0ULL) {
            unsigned bit = 0u;
            for (unsigned b = 48u; b >= 1u; --b) {
                if ((y >> (b - 1u)) & 1ULL) { bit = b; break; }
            }
            if (!t.as_has[bit]) {
                t.as_has[bit] = 1u;
                t.as_piv_y[bit] = y;
                t.as_piv_x[bit] = x;
                break;
            }
            y ^= t.as_piv_y[bit];
            x ^= t.as_piv_x[bit];
        }
    }
    return t;
}

inline constexpr V2Gf48AsRoTable kV2Gf48As = make_v2_gf48_as_ro_table();

/* ==========================================================================
 * 4. SLPB-8 Stencils (`1.3 KiB`) & Closed-Form Heavy Pattern Generator
 *    + T5A/T5C/T3 Heavy Flush Matrix (`6 KiB`)
 * ========================================================================== */

struct alignas(64) V2Slpb8RoStencils {
    uint8_t  stencils[108][11];
    uint8_t  rot16[108];
    uint64_t heavy_base_rng;
};

consteval V2Slpb8RoStencils make_v2_slpb8_ro_stencils() {
    V2Slpb8RoStencils s{};
    uint64_t rng = 0x7825050CAFEBABEULL;
    for (unsigned q = 0u; q < 108u; ++q) {
        s.stencils[q][0] = 0u;
        for (unsigned k = 0u; k < 9u; ++k) {
            s.stencils[q][1u + k] = static_cast<uint8_t>(1u + k * 9u + (v2_splitmix64(rng) % 9ULL));
        }
        s.stencils[q][10] = static_cast<uint8_t>(82u + (v2_splitmix64(rng) % 14ULL));
        s.rot16[q] = static_cast<uint8_t>(v2_splitmix64(rng) & 15ULL);
    }
    s.heavy_base_rng = rng;
    return s;
}

inline constexpr V2Slpb8RoStencils kV2Slpb8Stencils = make_v2_slpb8_ro_stencils();

/* Exact closed-form 48-bit packed GF(4) heavy pattern for label L in [0..65535] (bit-exact match to Slpb8Patterns) */
static constexpr inline uint64_t v2_slpb8_heavy_w0(uint32_t L16) noexcept {
    return v2_mix64(kV2Slpb8Stencils.heavy_base_rng + 0x9E3779B97F4A7C15ULL * (static_cast<uint64_t>(L16 & 65535u) + 1ULL));
}

static constexpr inline uint64_t v2_slpb8_heavy_mask64(uint32_t L16) noexcept {
    const uint64_t w0 = v2_slpb8_heavy_w0(L16);
    uint64_t m1 = 0ULL;
    uint64_t mw = 0ULL;
    for (unsigned r = 0u; r < 24u; ++r) {
        const uint64_t c = (w0 >> (2u * r)) & 3ULL;
        if (c & 1ULL) m1 |= (1ULL << r);
        if (c & 2ULL) mw |= (1ULL << r);
    }
    return m1 | (mw << 32u);
}

struct alignas(64) V2T5AFlushRoMatrix {
    uint8_t M[256][24];
};

consteval V2T5AFlushRoMatrix make_v2_t5a_flush_ro_matrix() {
    /* Exact 232 x 24 Cauchy matrix over GF(2^8) (0x11B):
     *   bins b in [0..231] (4 disjoint 58-bin pools -> 58^4 = 11,316,496 tuples)
     *   use x_b = b; rows r in [0..23] use disjoint y_r = 232 + r (232 + 24 = 256).
     *   Every k x k minor (1 <= k <= 24) is an exact non-vanishing Cauchy determinant. */
    V2T5AFlushRoMatrix m{};
    for (unsigned b = 0u; b < 232u; ++b) {
        for (unsigned r = 0u; r < 24u; ++r) {
            m.M[b][r] = kV2Gf256.inv[static_cast<uint8_t>(b ^ (232u + r))];
        }
    }
    for (unsigned b = 232u; b < 256u; ++b) {
        for (unsigned r = 0u; r < 24u; ++r) {
            const uint8_t d = kV2Gf256.inv[static_cast<uint8_t>((b - 232u) ^ (232u + ((r + 1u) % 24u)))];
            m.M[b][r] = d ? d : 1u;
        }
    }
    return m;
}

inline constexpr V2T5AFlushRoMatrix kV2T5AFlushMat = make_v2_t5a_flush_ro_matrix();

/* ==========================================================================
 * 1b. Zero-Header-Bit OC20 Hybrid Threshold & +72 B Factored Frobenius
 *     Linearized-Polynomial Basis-Change Bridge (LCH Novel <-> Monomial)
 *     - 1 <= m <= 32:   Jeff Reid ersr6a retimed SR-IRS (< 2 KiB kJrIrsRoCache)
 *     - 33 <= m <= 255: Cantor/LCH-basis Pruned Transposed Additive FFT +
 *                       O(m log^2 m) Factored Frobenius T -> Syn bridge
 *     - m == 256:       Identity
 * ========================================================================== */

inline constexpr uint32_t kV2HybridLchMinM = 33u;

struct alignas(8) V2FrobLchRoBridge {
    uint8_t frob_c[8][8];
    uint8_t inv_ckk[8];
};
static_assert(sizeof(V2FrobLchRoBridge) == 72u, "kV2FrobLch must occupy exact 72 B");

consteval V2FrobLchRoBridge make_v2_frob_lch_ro_bridge() {
    V2FrobLchRoBridge f{};
    uint8_t w_vals[8][256]{};
    uint8_t w_poly[8][256]{};
    for (unsigned u = 0u; u < 256u; ++u) w_vals[0][u] = kV2Gf256.cantor_pt[u];
    w_poly[0][1] = 1u;
    for (unsigned k = 1u; k < 8u; ++k) {
        const uint8_t inv_sk = kV2Gf256.inv[w_vals[k - 1u][1u << (k - 1u)]];
        uint8_t p[256]{};
        for (unsigned i = 0u; i <= (1u << (k - 1u)); ++i) {
            p[i] = kV2Gf256.mul(w_poly[k - 1u][i], inv_sk);
        }
        for (unsigned i = 0u; i <= (1u << (k - 1u)); ++i) {
            if (p[i]) w_poly[k][2u * i] ^= kV2Gf256.mul(p[i], p[i]);
            w_poly[k][i] ^= p[i];
        }
        for (unsigned u = 0u; u < 256u; ++u) {
            const uint8_t nx = kV2Gf256.mul(w_vals[k - 1u][u], inv_sk);
            w_vals[k][u] = static_cast<uint8_t>(kV2Gf256.mul(nx, nx) ^ nx);
        }
    }
    for (unsigned k = 0u; k < 8u; ++k) {
        const uint8_t inv_d = kV2Gf256.inv[w_vals[k][1u << k]];
        for (unsigned u = 0u; u < 256u; ++u) {
            w_vals[k][u] = kV2Gf256.mul(w_vals[k][u], inv_d);
        }
        for (unsigned d = 0u; d <= k; ++d) {
            f.frob_c[k][d] = kV2Gf256.mul(w_poly[k][1u << d], inv_d);
        }
        f.inv_ckk[k] = kV2Gf256.inv[f.frob_c[k][k]];
    }
    return f;
}

inline constexpr V2FrobLchRoBridge kV2FrobLch = make_v2_frob_lch_ro_bridge();

} // namespace ocelot

#endif /* OCELOT_INTERNAL_V2_TABLES_HPP */
