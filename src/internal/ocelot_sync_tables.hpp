/*
 * Ocelot Wave 2 (`OCSY` 1.0) Compile-Time `consteval` `.rodata` Algebraic & AES Tables
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Pure POD `.rodata` tables: zero SIMD headers, zero STL, zero `.init_array`, zero floats.
 */

#ifndef OCELOT_INTERNAL_SYNC_TABLES_HPP
#define OCELOT_INTERNAL_SYNC_TABLES_HPP

#include <stddef.h>
#include <stdint.h>
#include "ocelot_sync_kernels.hpp"

namespace ocelot {

/* FIPS-197 AES S-box */
alignas(64) static constexpr uint8_t kSyncAesSbox[256] = {
    0x63u,0x7cu,0x77u,0x7bu,0xf2u,0x6bu,0x6fu,0xc5u,0x30u,0x01u,0x67u,0x2bu,0xfeu,0xd7u,0xabu,0x76u,
    0xcau,0x82u,0xc9u,0x7du,0xfau,0x59u,0x47u,0xf0u,0xadu,0xd4u,0xa2u,0xafu,0x9cu,0xa4u,0x72u,0xc0u,
    0xb7u,0xfdu,0x93u,0x26u,0x36u,0x3fu,0xf7u,0xccu,0x34u,0xa5u,0xe5u,0xf1u,0x71u,0xd8u,0x31u,0x15u,
    0x04u,0xc7u,0x23u,0xc3u,0x18u,0x96u,0x05u,0x9au,0x07u,0x12u,0x80u,0xe2u,0xebu,0x27u,0xb2u,0x75u,
    0x09u,0x83u,0x2cu,0x1au,0x1bu,0x6eu,0x5au,0xa0u,0x52u,0x3bu,0xd6u,0xb3u,0x29u,0xe3u,0x2fu,0x84u,
    0x53u,0xd1u,0x00u,0xedu,0x20u,0xfcu,0xb1u,0x5bu,0x6au,0xcbu,0xbeu,0x39u,0x4au,0x4cu,0x58u,0xcfu,
    0xd0u,0xefu,0xaau,0xfbu,0x43u,0x4du,0x33u,0x85u,0x45u,0xf9u,0x02u,0x7fu,0x50u,0x3cu,0x9fu,0xa8u,
    0x51u,0xa3u,0x40u,0x8fu,0x92u,0x9du,0x38u,0xf5u,0xbcu,0xb6u,0xdau,0x21u,0x10u,0xffu,0xf3u,0xd2u,
    0xcdu,0x0cu,0x13u,0xecu,0x5fu,0x97u,0x44u,0x17u,0xc4u,0xa7u,0x7eu,0x3du,0x64u,0x5du,0x19u,0x73u,
    0x60u,0x81u,0x4fu,0xdcu,0x22u,0x2au,0x90u,0x88u,0x46u,0xeeu,0xb8u,0x14u,0xdeu,0x5eu,0x0bu,0xdbu,
    0xe0u,0x32u,0x3au,0x0au,0x49u,0x06u,0x24u,0x5cu,0xc2u,0xd3u,0xacu,0x62u,0x91u,0x95u,0xe4u,0x79u,
    0xe7u,0xc8u,0x37u,0x6du,0x8du,0xd5u,0x4eu,0xa9u,0x6cu,0x56u,0xf4u,0xeau,0x65u,0x7au,0xaeu,0x08u,
    0xbau,0x78u,0x25u,0x2eu,0x1cu,0xa6u,0xb4u,0xc6u,0xe8u,0xddu,0x74u,0x1fu,0x4bu,0xbdu,0x8bu,0x8au,
    0x70u,0x3eu,0xb5u,0x66u,0x48u,0x03u,0xf6u,0x0eu,0x61u,0x35u,0x57u,0xb9u,0x86u,0xc1u,0x1du,0x9eu,
    0xe1u,0xf8u,0x98u,0x11u,0x69u,0xd9u,0x8eu,0x94u,0x9bu,0x1eu,0x87u,0xe9u,0xceu,0x55u,0x28u,0xdfu,
    0x8cu,0xa1u,0x89u,0x0du,0xbfu,0xe6u,0x42u,0x68u,0x41u,0x99u,0x2du,0x0fu,0xb0u,0x54u,0xbbu,0x16u
};

alignas(16) static constexpr uint8_t kSyncSqSpreadNib[16] = {
    0x00u, 0x01u, 0x04u, 0x05u, 0x10u, 0x11u, 0x14u, 0x15u,
    0x40u, 0x41u, 0x44u, 0x45u, 0x50u, 0x51u, 0x54u, 0x55u
};

alignas(16) static constexpr uint8_t kSyncBitrevNib[16] = {
    0x00u, 0x08u, 0x04u, 0x0Cu, 0x02u, 0x0Au, 0x06u, 0x0Eu,
    0x01u, 0x09u, 0x05u, 0x0Du, 0x03u, 0x0Bu, 0x07u, 0x0Fu
};

/* Branchless 64-bit XOR-parity (0 popcnt opcode required in baseline core TUs) */
constexpr uint32_t sync_parity64(uint64_t x) noexcept {
    x ^= x >> 32u;
    x ^= x >> 16u;
    x ^= x >> 8u;
    x ^= x >> 4u;
    x ^= x >> 2u;
    x ^= x >> 1u;
    return static_cast<uint32_t>(x & 1ULL);
}

/* Pure-integer GF(256) multiply over Rijndael 0x11B (exact hardware VGF2P8MULB match) */
constexpr uint8_t sync_gf256_mul_0x11b(uint8_t a, uint8_t b) noexcept {
    uint32_t p = 0u;
    uint32_t x = a;
    uint32_t y = b;
    for (unsigned i = 0u; i < 8u; ++i) {
        p ^= (0u - (y & 1u)) & x;
        const uint32_t hi = (x >> 7u) & 1u;
        x = ((x << 1u) & 0xFFu) ^ ((0u - hi) & 0x1Bu);
        y >>= 1u;
    }
    return static_cast<uint8_t>(p);
}

/* Pure-integer 96-bit fold modulo x^48 + x^5 + x^3 + x^2 + 1 (0x2D) */
constexpr uint64_t sync_gf48_fold96(uint64_t lo48, uint64_t hi48) noexcept {
    const uint64_t m = (lo48 & kSyncGf48Mask) ^ hi48 ^ (hi48 << 2u) ^ (hi48 << 3u) ^ (hi48 << 5u);
    const uint64_t t = m >> 48u;
    return (m & kSyncGf48Mask) ^ t ^ (t << 2u) ^ (t << 3u) ^ (t << 5u);
}

constexpr void sync_gf48_clmul_raw(uint64_t a, uint64_t b, uint64_t& out_lo48, uint64_t& out_hi48) noexcept {
    a &= kSyncGf48Mask;
    b &= kSyncGf48Mask;
    uint64_t p0 = 0ULL;
    uint64_t p1 = 0ULL;
    for (unsigned i = 0u; i < 48u; ++i) {
        const uint64_t mask = 0ULL - ((b >> i) & 1ULL);
        const uint64_t ai = a & mask;
        p0 ^= ai << i;
        if (i > 0u) {
            p1 ^= ai >> (64u - i);
        }
    }
    out_lo48 = p0 & kSyncGf48Mask;
    out_hi48 = (p0 >> 48u) | (p1 << 16u);
}

constexpr uint64_t sync_gf48_mul_ce(uint64_t a, uint64_t b) noexcept {
    uint64_t lo = 0ULL, hi = 0ULL;
    sync_gf48_clmul_raw(a, b, lo, hi);
    return sync_gf48_fold96(lo, hi);
}

constexpr uint64_t sync_gf48_sqr_ce(uint64_t a) noexcept {
    a &= kSyncGf48Mask;
    uint64_t lo = 0ULL, hi = 0ULL;
    for (unsigned nib = 0u; nib < 6u; ++nib) {
        const uint8_t b = static_cast<uint8_t>((a >> (nib * 8u)) & 0xFFu);
        const uint16_t sp = static_cast<uint16_t>(kSyncSqSpreadNib[b & 0x0Fu]) |
                            (static_cast<uint16_t>(kSyncSqSpreadNib[b >> 4u]) << 8u);
        if (nib < 3u) lo |= static_cast<uint64_t>(sp) << (nib * 16u);
        else          hi |= static_cast<uint64_t>(sp) << ((nib - 3u) * 16u);
    }
    return sync_gf48_fold96(lo, hi);
}

constexpr uint64_t sync_gf48_pow_ce(uint64_t base, uint64_t exp) noexcept {
    uint64_t res = 1ULL;
    base &= kSyncGf48Mask;
    while (exp > 0ULL) {
        if (exp & 1ULL) res = sync_gf48_mul_ce(res, base);
        exp >>= 1u;
        if (exp > 0ULL) base = sync_gf48_sqr_ce(base);
    }
    return res;
}

constexpr uint64_t sync_bitrev48_ce(uint64_t u) noexcept {
    u &= kSyncGf48Mask;
    uint64_t r = 0ULL;
    for (unsigned bi = 0u; bi < 6u; ++bi) {
        const uint8_t v = static_cast<uint8_t>((u >> (bi * 8u)) & 0xFFu);
        const uint8_t rb = static_cast<uint8_t>((kSyncBitrevNib[v & 0x0Fu] << 4u) | kSyncBitrevNib[v >> 4u]);
        r |= static_cast<uint64_t>(rb) << ((5u - bi) * 8u);
    }
    return r;
}

/* Single strong `.rodata` table bundle (defined once in `src/core/ocelot_sync_prp.cpp`, 0 COMDAT!) */
struct alignas(64) OcelotSyncRodataTables {
    /* 1. GF(256) 0x11B split-nibble multiply & inverse tables (8,448 B) */
    alignas(64) uint8_t  gf256_mul_lo[256][16];
    alignas(64) uint8_t  gf256_mul_hi[256][16];
    alignas(64) uint8_t  gf256_inv[256];

    /* 2. Pure-SSSE3 / WASM 4-bit x 4-bit carryless polynomial product table (256 B) */
    alignas(64) uint8_t  clmul4x4[16][16];

    /* 3. Scalar AES T-table Te0..Te3 (4,096 B) */
    alignas(64) uint32_t aes_te0[256];
    alignas(64) uint32_t aes_te1[256];
    alignas(64) uint32_t aes_te2[256];
    alignas(64) uint32_t aes_te3[256];

    /* 4. GF(2^48) 0x2D Artin-Schreier, Frobenius shifts {1,2,3,4,5,6,11,12,18,23}, & Tree-1 pi1/pi1_inv */
    alignas(64) uint64_t as_nibble[12][16];
    alignas(64) uint64_t frob_nibble[10][12][16];
    alignas(64) uint64_t pi1_nibble[12][16];      /* u -> bitrev48(C1 * u) */
    alignas(64) uint64_t pi1_inv_nibble[12][16];  /* ut -> C1^{-1} * bitrev48(ut) */

    /* 5. Byte-sliced nibble LUTs [in_byte 0..5][out_byte 0..5][16] for 16-wide PSHUFB / TBL / swizzle */
    alignas(64) uint8_t  c1_mul_lo[6][6][16];
    alignas(64) uint8_t  c1_mul_hi[6][6][16];

    /* 6. VGF2P8AFFINEQB 64x64 linear-operator panels [in_byte 0..7][out_byte 0..7] */
    alignas(64) uint64_t as_gfni[8][8];
    alignas(64) uint64_t frob_gfni[10][8][8];
    alignas(64) uint64_t c1_mul_gfni[8][8];

    /* 7. Field invariants & roots of unity */
    uint64_t trace_mask;
    uint64_t delta;
    uint64_t omega;
    uint64_t omega2;
    uint64_t zeta9[9];
};

consteval void pack_gfni48_panel(const uint64_t basis_img[48], uint64_t out_mat[8][8]) {
    for (unsigned ib = 0u; ib < 8u; ++ib) {
        for (unsigned ob = 0u; ob < 8u; ++ob) {
            uint64_t w = 0ULL;
            if (ib < 6u && ob < 6u) {
                for (unsigned obit = 0u; obit < 8u; ++obit) {
                    uint8_t row = 0u;
                    const unsigned dst_bit = ob * 8u + obit;
                    for (unsigned ibit = 0u; ibit < 8u; ++ibit) {
                        if ((basis_img[ib * 8u + ibit] >> dst_bit) & 1ULL) {
                            row |= static_cast<uint8_t>(1u << ibit);
                        }
                    }
                    w |= static_cast<uint64_t>(row) << ((7u - obit) * 8u);
                }
            }
            out_mat[ib][ob] = w;
        }
    }
}

consteval void pack_nibble48_lut(const uint64_t basis_img[48], uint64_t out_nib[12][16]) {
    for (unsigned nib = 0u; nib < 12u; ++nib) {
        for (unsigned m = 0u; m < 16u; ++m) {
            uint64_t acc = 0ULL;
            for (unsigned k = 0u; k < 4u; ++k) {
                if ((m >> k) & 1u) acc ^= basis_img[nib * 4u + k];
            }
            out_nib[nib][m] = acc;
        }
    }
}

consteval OcelotSyncRodataTables make_sync_rodata_tables() {
    OcelotSyncRodataTables t{};

    /* 1. GF(256) 0x11B split-nibble & inverse (O(256) xtime basis & generator 0x03 power table) */
    for (unsigned c = 0u; c < 256u; ++c) {
        uint8_t b[8]{};
        uint32_t cur = c;
        for (unsigned k = 0u; k < 8u; ++k) {
            b[k] = static_cast<uint8_t>(cur);
            cur = ((cur << 1u) & 0xFFu) ^ ((cur & 0x80u) ? 0x1Bu : 0u);
        }
        for (unsigned n = 0u; n < 16u; ++n) {
            t.gf256_mul_lo[c][n] = static_cast<uint8_t>(
                ((n & 1u) ? b[0] : 0u) ^ ((n & 2u) ? b[1] : 0u) ^
                ((n & 4u) ? b[2] : 0u) ^ ((n & 8u) ? b[3] : 0u));
            t.gf256_mul_hi[c][n] = static_cast<uint8_t>(
                ((n & 1u) ? b[4] : 0u) ^ ((n & 2u) ? b[5] : 0u) ^
                ((n & 4u) ? b[6] : 0u) ^ ((n & 8u) ? b[7] : 0u));
        }
    }
    t.gf256_inv[0] = 0u;
    {
        uint8_t exp_tbl[256]{};
        uint32_t cur = 1u;
        for (unsigned i = 0u; i < 255u; ++i) {
            exp_tbl[i] = static_cast<uint8_t>(cur);
            const uint32_t xt = ((cur << 1u) & 0xFFu) ^ ((cur & 0x80u) ? 0x1Bu : 0u);
            cur = xt ^ cur; /* multiply by generator 0x03 in GF(2^8)/0x11B */
        }
        exp_tbl[255] = 1u;
        for (unsigned i = 0u; i < 255u; ++i) {
            t.gf256_inv[exp_tbl[i]] = exp_tbl[255u - i];
        }
    }

    /* 2. 4x4 carryless polynomial product */
    for (unsigned a = 0u; a < 16u; ++a) {
        for (unsigned b = 0u; b < 16u; ++b) {
            unsigned p = 0u;
            for (unsigned i = 0u; i < 4u; ++i) {
                if ((b >> i) & 1u) p ^= (a << i);
            }
            t.clmul4x4[a][b] = static_cast<uint8_t>(p);
        }
    }

    /* 3. AES scalar T-tables (LE32: [z, y, y, z^y]) */
    for (unsigned x = 0u; x < 256u; ++x) {
        const uint32_t y  = kSyncAesSbox[x];
        const uint32_t z  = ((y << 1u) & 0xFFu) ^ (((y >> 7u) & 1u) ? 0x1Bu : 0u);
        const uint32_t zy = z ^ y;
        const uint32_t te = z | (y << 8u) | (y << 16u) | (zy << 24u);
        t.aes_te0[x] = te;
        t.aes_te1[x] = (te << 8u)  | (te >> 24u);
        t.aes_te2[x] = (te << 16u) | (te >> 16u);
        t.aes_te3[x] = (te << 24u) | (te >> 8u);
    }

    /* 4. GF(2^48) trace, delta, Artin-Schreier z^2 + z = c (cached sq_pow[48][48]) */
    uint64_t sq_pow[48][48]{};
    for (unsigned b = 0u; b < 48u; ++b) {
        sq_pow[0][b] = 1ULL << b;
    }
    for (unsigned r = 1u; r < 48u; ++r) {
        for (unsigned b = 0u; b < 48u; ++b) {
            sq_pow[r][b] = sync_gf48_sqr_ce(sq_pow[r - 1u][b]);
        }
    }
    uint64_t piv_y[48]{};
    uint64_t piv_x[48]{};
    bool     has_piv[48]{};
    for (unsigned i = 0u; i < 48u; ++i) {
        const uint64_t basis = 1ULL << i;
        uint64_t tr = 0ULL;
        for (unsigned j = 0u; j < 48u; ++j) {
            tr ^= sq_pow[j][i];
        }
        if (tr & 1ULL) {
            t.trace_mask |= basis;
            if (t.delta == 0ULL) t.delta = basis;
        }
        uint64_t y = sq_pow[1][i] ^ basis;
        uint64_t x = basis;
        for (int b = 47; b >= 0 && y != 0ULL; --b) {
            if ((y >> static_cast<unsigned>(b)) & 1ULL) {
                if (!has_piv[b]) {
                    has_piv[b] = true;
                    piv_y[b] = y;
                    piv_x[b] = x;
                    break;
                }
                y ^= piv_y[b];
                x ^= piv_x[b];
            }
        }
    }
    uint64_t as_basis[48]{};
    for (unsigned i = 0u; i < 48u; ++i) {
        uint64_t y = (1ULL << i) ^ (((t.trace_mask >> i) & 1ULL) ? t.delta : 0ULL);
        uint64_t z = 0ULL;
        for (int b = 47; b >= 0 && y != 0ULL; --b) {
            if ((y >> static_cast<unsigned>(b)) & 1ULL) {
                y ^= piv_y[b];
                z ^= piv_x[b];
            }
        }
        as_basis[i] = z;
    }
    pack_nibble48_lut(as_basis, t.as_nibble);
    pack_gfni48_panel(as_basis, t.as_gfni);

    /* 5. Primitive 9th & 3rd roots of unity in GF(2^48) */
    constexpr uint64_t kM = 31274997412295ULL; /* (2^48 - 1) / 9 */
    for (uint64_t g = 2ULL; ; ++g) {
        const uint64_t z = sync_gf48_pow_ce(g, kM);
        const uint64_t z3 = sync_gf48_mul_ce(sync_gf48_sqr_ce(z), z);
        if (z != 1ULL && z3 != 1ULL) {
            t.zeta9[0] = 1ULL;
            for (unsigned j = 1u; j < 9u; ++j) {
                t.zeta9[j] = sync_gf48_mul_ce(t.zeta9[j - 1u], z);
            }
            t.omega  = t.zeta9[3];
            t.omega2 = t.zeta9[6];
            break;
        }
    }

    /* 6. Frobenius shifts {1, 2, 3, 4, 5, 6, 11, 12, 18, 23} */
    constexpr unsigned kFrobShifts[10] = {1u, 2u, 3u, 4u, 5u, 6u, 11u, 12u, 18u, 23u};
    for (unsigned si = 0u; si < 10u; ++si) {
        uint64_t f_basis[48]{};
        for (unsigned b = 0u; b < 48u; ++b) {
            f_basis[b] = sq_pow[kFrobShifts[si]][b];
        }
        pack_nibble48_lut(f_basis, t.frob_nibble[si]);
        pack_gfni48_panel(f_basis, t.frob_gfni[si]);
    }

    /* 7. Tree-1 C1 multiplication, pi1, and pi1_inv linear operators */
    uint64_t c1_basis[48]{};
    uint64_t pi1_basis[48]{};
    uint64_t pi1_inv_basis[48]{};
    for (unsigned b = 0u; b < 48u; ++b) {
        const uint64_t e = 1ULL << b;
        const uint64_t ce = sync_gf48_mul_ce(kSyncC1, e);
        c1_basis[b]      = ce;
        pi1_basis[b]     = sync_bitrev48_ce(ce);
        pi1_inv_basis[b] = sync_gf48_mul_ce(kSyncC1Inv, sync_bitrev48_ce(e));
    }
    pack_nibble48_lut(pi1_basis, t.pi1_nibble);
    pack_nibble48_lut(pi1_inv_basis, t.pi1_inv_nibble);
    pack_gfni48_panel(c1_basis, t.c1_mul_gfni);

    for (unsigned ib = 0u; ib < 6u; ++ib) {
        for (unsigned m = 0u; m < 16u; ++m) {
            const uint64_t prod_lo = sync_gf48_mul_ce(kSyncC1, static_cast<uint64_t>(m) << (ib * 8u));
            const uint64_t prod_hi = sync_gf48_mul_ce(kSyncC1, static_cast<uint64_t>(m) << (ib * 8u + 4u));
            for (unsigned ob = 0u; ob < 6u; ++ob) {
                t.c1_mul_lo[ib][ob][m] = static_cast<uint8_t>((prod_lo >> (ob * 8u)) & 0xFFu);
                t.c1_mul_hi[ib][ob][m] = static_cast<uint8_t>((prod_hi >> (ob * 8u)) & 0xFFu);
            }
        }
    }

    return t;
}

/* Compile-time algebraic & KAT self-checks */
static_assert(sync_gf48_mul_ce(kSyncC1, kSyncC1Inv) == 1ULL, "C1 * C1^{-1} != 1 mod 0x2D");
static_assert(sync_gf48_mul_ce(kSyncC1, 0x123456789ABCULL) == 0x4AC296D0CE75ULL, "Blueprint §2.4 C1*u KAT mismatch");
static_assert(sync_bitrev48_ce(sync_gf48_mul_ce(kSyncC1, 0x123456789ABCULL)) == 0xAE730B694352ULL, "Blueprint §2.4 ut KAT mismatch");
static_assert(sync_gf48_pow_ce(0x123456789ABCULL, 3ULL) == 0xD1D4E9404286ULL, "Blueprint §2.4 S3 KAT mismatch");
static_assert(sync_gf48_pow_ce(0x123456789ABCULL, 5ULL) == 0xD890757521DAULL, "Blueprint §2.4 S5 KAT mismatch");
static_assert(sync_gf48_pow_ce(0x123456789ABCULL, 23ULL) == 0xBED295CC30C8ULL, "Blueprint §2.4 S23 KAT mismatch");

extern const OcelotSyncRodataTables g_sync_tbl;

} // namespace ocelot

#endif /* OCELOT_INTERNAL_SYNC_TABLES_HPP */
