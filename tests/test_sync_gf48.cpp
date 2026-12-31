/*
 * Wave 2 GF(2^48) (0x2D), HKDF-SHA-256 PRP, Feistel/DualVtc128 & BCH3/G12/G24 KAT Suite
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot.h"
#include "internal/ocelot_sync_internal.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::exit(1); \
    } \
} while (0)

int main() {
    using namespace ocelot;
    struct HeadScratchHolder {
        SyncBchHeadScratch tbl;
    };
    auto head_sc = std::make_unique<HeadScratchHolder>();

    auto ref_gf48_mul_shift = [](uint64_t a, uint64_t b) noexcept -> uint64_t {
        uint64_t acc = 0ULL;
        a &= kSyncGf48Mask;
        b &= kSyncGf48Mask;
        for (unsigned i = 0u; i < 48u; ++i) {
            if (((b >> i) & 1ULL) != 0ULL) acc ^= a;
            const uint64_t hi = (a >> 47u) & 1ULL;
            a = ((a << 1u) & kSyncGf48Mask) ^ (hi * 0x2DULL);
        }
        return acc;
    };

    /* Independent full 48-step per-step Berlekamp-Massey reference checks that odd-step BM
     * produces identical connection polynomial C(z) and L on ALL valid and malformed inputs! */
    auto ref_bm48_full_steps = [&](const uint64_t* S_odd, uint32_t m_odd, uint64_t out_C[49], uint32_t& out_L) noexcept {
        const uint32_t n_syn = 2u * m_odd;
        uint64_t S[49] = {0};
        for (uint32_t k = 1u; k <= m_odd; ++k) S[2u * k - 1u] = S_odd[k - 1u] & kSyncGf48Mask;
        for (uint32_t j = 2u; j <= n_syn; j += 2u) S[j] = sync_core_gf48_sqr(S[j >> 1u]);

        uint64_t C[49] = {0}, B[49] = {0}, T[49] = {0};
        C[0] = 1ULL; B[0] = 1ULL;
        uint32_t L = 0u, m_step = 1u;
        uint64_t b_val = 1ULL;
        for (uint32_t n = 1u; n <= n_syn; ++n) {
            uint64_t d = S[n];
            for (uint32_t i = 1u; i <= L; ++i) {
                if (C[i] != 0ULL && S[n - i] != 0ULL) d ^= ref_gf48_mul_shift(C[i], S[n - i]);
            }
            if (d == 0ULL) {
                ++m_step;
            } else {
                std::memcpy(T, C, sizeof(C));
                const uint64_t coef = ref_gf48_mul_shift(d, sync_core_gf48_inv(b_val));
                for (uint32_t i = 0u; i + m_step <= n_syn; ++i) {
                    if (B[i] != 0ULL) C[i + m_step] ^= ref_gf48_mul_shift(coef, B[i]);
                }
                if (2u * L <= n - 1u) {
                    L = n - L;
                    std::memcpy(B, T, sizeof(B));
                    b_val = d;
                    m_step = 1u;
                } else {
                    ++m_step;
                }
            }
        }
        std::memcpy(out_C, C, sizeof(C));
        out_L = L;
    };

    auto ref_bm48_odd_steps = [&](const uint64_t* S_odd, uint32_t m_odd, uint64_t out_C[49], uint32_t& out_L) noexcept {
        const uint32_t n_syn = 2u * m_odd;
        uint64_t S[49] = {0};
        for (uint32_t k = 1u; k <= m_odd; ++k) S[2u * k - 1u] = S_odd[k - 1u] & kSyncGf48Mask;
        for (uint32_t j = 2u; j <= n_syn; j += 2u) S[j] = sync_core_gf48_sqr(S[j >> 1u]);

        uint64_t C[49] = {0}, B[49] = {0}, T[49] = {0};
        C[0] = 1ULL; B[0] = 1ULL;
        uint32_t L = 0u, m_step = 1u;
        uint64_t b_val = 1ULL;
        for (uint32_t n = 1u; n <= n_syn; n += 2u) {
            uint64_t d = S[n];
            for (uint32_t i = 1u; i <= L; ++i) {
                if (C[i] != 0ULL && S[n - i] != 0ULL) d ^= sync_core_gf48_mul(C[i], S[n - i]);
            }
            if (d == 0ULL) {
                m_step += 2u;
            } else {
                std::memcpy(T, C, sizeof(C));
                const uint64_t coef = sync_core_gf48_mul(d, sync_core_gf48_inv(b_val));
                for (uint32_t i = 0u; i + m_step <= n_syn; ++i) {
                    if (B[i] != 0ULL) C[i + m_step] ^= sync_core_gf48_mul(coef, B[i]);
                }
                if (2u * L <= n - 1u) {
                    L = n - L;
                    std::memcpy(B, T, sizeof(B));
                    b_val = d;
                    m_step = 2u;
                } else {
                    m_step += 2u;
                }
            }
        }
        std::memcpy(out_C, C, sizeof(C));
        out_L = L;
    };

    /* 1. Blueprint Section 2.4 exact GF(2^48) (0x2D) power chain & pi1 KATs */
    {
        const uint64_t u = 0x123456789abcULL;
        const uint64_t c1_u = sync_core_gf48_mul(UINT64_C(0x9e3779b97f4b), u);
        CHECK(c1_u == 0x4ac296d0ce75ULL);
        const uint64_t ut = sync_core_pi1(u);
        CHECK(ut == 0xae730b694352ULL);
        CHECK(sync_core_pi1_inv(ut) == u);
        CHECK(sync_core_bitrev48(sync_core_bitrev48(u)) == u);

        static const uint64_t kExpOdd[12] = {
            0x123456789abcULL, 0xd1d4e9404286ULL, 0xd890757521daULL, 0xaaaf8e9361ceULL,
            0x4426abb7b1a5ULL, 0x539929ccf56bULL, 0x84a0bf34c08bULL, 0x1d915ccfdf25ULL,
            0xe4b39a7b3d33ULL, 0xffa0235c8decULL, 0xff8e8cc60d6cULL, 0xbed295cc30c8ULL
        };
        const uint64_t u2 = sync_core_gf48_sqr(u);
        uint64_t cur = u;
        for (uint32_t k = 0u; k < 12u; ++k) {
            CHECK(cur == kExpOdd[k]);
            cur = sync_core_gf48_mul(cur, u2);
        }
    }

    /* 2. Blueprint Section 2.2.5 exact max_diff-free HKDF-SHA-256 + Feistel + VTC + Coord + Dense11 KATs */
    {
        const OcelotKernelTable* kt = ocelot_get_kernels_scalar();
        for (uint32_t pass = 0u; pass < 2u; ++pass) {
            const uint32_t kb = (pass == 0u) ? 8u : 32u;
            ocelot_sync_config_t cfg{};
            cfg.key_bytes    = static_cast<uint8_t>(kb);
            cfg.orientation  = static_cast<uint8_t>(OCELOT_ORIENT_MEMBER_INDEX);
            cfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_OWNED_INDEX);
            cfg.head_moments = 12u;
            cfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
            cfg.max_keys     = 1000u;
            cfg.max_diff     = 100000u;
            for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(i + 1u);

            OcelotSyncPrpCtx prp{};
            sync_prp_init(prp, cfg);

            /* Verify max_diff invariance of HKDF-SHA-256 session transcript */
            ocelot_sync_config_t cfg_1k = cfg;
            cfg_1k.max_diff = 1024u;
            OcelotSyncPrpCtx prp_1k{};
            sync_prp_init(prp_1k, cfg_1k);
            CHECK(std::memcmp(&prp, &prp_1k, sizeof(prp)) == 0);

            static const uint8_t kF0_8[16]  = {0xa7,0xff,0x7a,0x74,0x09,0x92,0x03,0x20,0x05,0x07,0xda,0x12,0xaa,0x74,0xbf,0x40};
            static const uint8_t kF0_32[16] = {0xd2,0xeb,0x37,0x5d,0x24,0x9a,0x0e,0x6e,0x9c,0x65,0x1b,0x23,0x4b,0x62,0x13,0x70};
            static const uint8_t kTag8[4]   = {0xd6,0x2f,0x82,0x1b};
            static const uint8_t kTag32[4]  = {0xe3,0xc2,0xc1,0x3c};
            CHECK(std::memcmp(prp.feistel[0], (kb == 8u) ? kF0_8 : kF0_32, 16u) == 0);
            CHECK(std::memcmp(prp.session_tag, (kb == 8u) ? kTag8 : kTag32, 4u) == 0);

            uint8_t raw[32]{};
            for (uint32_t i = 0u; i < kb; ++i) raw[i] = static_cast<uint8_t>(i);
            alignas(64) OcelotSyncIngestTile tile{};
            alignas(64) OcelotSyncAccumulators acc{};
            kt->sync_ingest_tile(&prp, raw, 1u, &tile, &acc);

            if (kb == 8u) {
                CHECK(tile.w8[0] == 0xb3e5871438dc23a5ULL);
                CHECK(tile.u48[0] == 0x871438dc23a5ULL);
                CHECK(acc.vtc0 == 0x7203766951b08bddULL && acc.vtc1 == 0x376a5cbe9d526f25ULL);
            } else {
                static const uint8_t kW32[32] = {
                    0x75,0x10,0xe1,0x4e,0x43,0x2e,0x6e,0x99,0x3a,0x07,0x74,0xa2,0xb7,0x35,0xe6,0x79,0x76,0xcc,0x2d,0x9d,0x2b,0x14,0xe0,0xe8,0xa9,0xf8,0xd4,0x48,0x0e,0x38,0x3e,0xf9
                };
                CHECK(std::memcmp(tile.wbuf, kW32, 32u) == 0);
                CHECK(acc.vtc0 == 0xdfa96956dc1179d5ULL && acc.vtc1 == 0x76526802d891859fULL);
            }
        }
    }

    /* 3. Field axioms, quadratic solver, BCH-3 & G12/G24 head solver (including u=0 root) */
    uint64_t st = 0x9E3779B97F4A7C15ULL;
    for (uint32_t i = 0u; i < 4096u; ++i) {
        st = sync_core_splitmix64(st);
        const uint64_t a = st & kSyncGf48Mask;
        const uint64_t b = sync_core_splitmix64(st ^ 1ULL) & kSyncGf48Mask;
        const uint64_t c = sync_core_splitmix64(st ^ 2ULL) & kSyncGf48Mask;
        CHECK(sync_core_gf48_mul(a, b ^ c) == (sync_core_gf48_mul(a, b) ^ sync_core_gf48_mul(a, c)));
        CHECK(sync_core_gf48_sqr(a ^ b) == (sync_core_gf48_sqr(a) ^ sync_core_gf48_sqr(b)));
        if (a != 0ULL) {
            CHECK(sync_core_gf48_mul(a, sync_core_gf48_inv(a)) == 1ULL);
        }
        /* Unit quadratic z^2 + z = c_valid where c_valid = a^2 ^ a */
        const uint64_t c_valid = sync_core_gf48_sqr(a) ^ a;
        uint64_t z = 0ULL;
        CHECK(sync_core_solve_quad_unit(c_valid, z));
        CHECK((sync_core_gf48_sqr(z) ^ z) == c_valid);
    }

    /* 4. Exhaustive BCH-3 (d=0..3) and G12/G24 (d=0..24) with and without u=0 */
    for (uint32_t with_zero = 0u; with_zero < 2u; ++with_zero) {
        for (uint32_t d = (with_zero ? 1u : 0u); d <= 24u; ++d) {
            uint64_t roots[24]{};
            for (uint32_t r = 0u; r < d; ++r) {
                if (with_zero && r == 0u) {
                    roots[r] = 0ULL;
                } else {
                    st = sync_core_splitmix64(st + r + 17ULL);
                    roots[r] = (st & kSyncGf48Mask) | 1ULL;
                }
            }
            std::sort(roots, roots + d);

            uint64_t S24[24]{};
            for (uint32_t r = 0u; r < d; ++r) {
                const uint64_t u = roots[r];
                if (u == 0ULL) continue;
                const uint64_t u2 = sync_core_gf48_sqr(u);
                uint64_t cur = u;
                for (uint32_t k = 0u; k < 24u; ++k) {
                    S24[k] ^= cur;
                    cur = sync_core_gf48_mul(cur, u2);
                }
            }

            if (d <= 3u) {
                uint64_t out3[3]{};
                uint8_t deg = 0u;
                CHECK(sync_core_solve_bch3_cell(static_cast<uint8_t>(d & 1u), S24[0], S24[1], S24[2], out3, deg));
                CHECK(deg == d);
                for (uint8_t a = 1u; a < deg; ++a) { uint64_t v = out3[a]; uint8_t b = a; while (b > 0u && out3[b - 1u] > v) { out3[b] = out3[b - 1u]; --b; } out3[b] = v; }
                for (uint32_t r = 0u; r < d; ++r) CHECK(out3[r] == roots[r]);
            }

            uint64_t out_h[32]{};
            uint32_t cnt = 0u;
            if (d <= 12u) {
                CHECK(sync_core_solve_bch_head(S24, 12u, static_cast<uint8_t>(d & 1u), 12u, out_h, cnt, head_sc->tbl));
                CHECK(cnt == d);
                std::sort(out_h, out_h + cnt);
                for (uint32_t r = 0u; r < d; ++r) CHECK(out_h[r] == roots[r]);
            } else if (sync_core_solve_bch_head(S24, 12u, static_cast<uint8_t>(d & 1u), 12u, out_h, cnt, head_sc->tbl)) {
                /* Over-radius inputs may either reject or return a syndrome-consistent <=12 alias (O-12) */
                CHECK(cnt <= 12u && (cnt & 1u) == (d & 1u));
                std::sort(out_h, out_h + cnt);
                for (uint32_t r = 1u; r < cnt; ++r) CHECK(out_h[r] != out_h[r - 1u]);
                for (uint32_t k = 0u; k < 12u; ++k) {
                    uint64_t acc = 0ULL;
                    for (uint32_t r = 0u; r < cnt; ++r) {
                        if (out_h[r] != 0ULL) acc ^= sync_core_gf48_pow(out_h[r], 2ULL * k + 1ULL);
                    }
                    CHECK(acc == S24[k]);
                }
            }
            CHECK(sync_core_solve_bch_head(S24, 24u, static_cast<uint8_t>(d & 1u), 24u, out_h, cnt, head_sc->tbl));
            CHECK(cnt == d);
            std::sort(out_h, out_h + cnt);
            for (uint32_t r = 0u; r < d; ++r) CHECK(out_h[r] == roots[r]);
        }
    }

    /* 5. O-12: Explicit 24-locator G12 syndrome alias {1,3,...,47} <-> {49,51,...,63} */
    {
        uint64_t S_alias[12]{};
        for (uint64_t u = 1ULL; u <= 47ULL; u += 2ULL) {
            for (uint32_t k = 0u; k < 12u; ++k) {
                S_alias[k] ^= sync_core_gf48_pow(u, 2ULL * k + 1ULL);
            }
        }
        uint64_t out_alias[24]{};
        uint32_t cnt_alias = 0u;
        CHECK(sync_core_solve_bch_head(S_alias, 12u, 0u, 12u, out_alias, cnt_alias, head_sc->tbl));
        CHECK(cnt_alias == 8u);
        std::sort(out_alias, out_alias + cnt_alias);
        for (uint32_t i = 0u; i < 8u; ++i) {
            CHECK(out_alias[i] == 49ULL + 2ULL * i);
        }
    }

    /* 6. Closed-form L=3, L=4 (incl. forced gamma_1 = 0 where x0*x1 == x2*x3) & precomputed Frobenius L=5..24 */
    {
        /* Forced gamma_1 = 0 quartics: pick x0, x1, x2 distinct non-zero, set x3 = x0 * x1 * x2^-1 */
        uint64_t seed_q = 0x22446688AACCEE11ULL;
        auto next_q = [&seed_q]() noexcept -> uint64_t {
            seed_q += 0x9E3779B97F4A7C15ULL;
            return sync_core_splitmix64(seed_q);
        };
        uint32_t ran_q = 0u, ran_c = 0u;
        for (uint32_t trial = 0u; trial < 64u; ++trial) {
            uint64_t r4[4]{};
            r4[0] = (next_q() & kSyncGf48Mask) | 1ULL;
            r4[1] = (next_q() & kSyncGf48Mask) | 2ULL;
            if (r4[1] == r4[0]) r4[1] ^= 4ULL;
            r4[2] = (next_q() & kSyncGf48Mask) | 8ULL;
            while (r4[2] == r4[0] || r4[2] == r4[1]) r4[2] = (r4[2] + 3ULL) & kSyncGf48Mask;
            r4[3] = sync_core_gf48_mul(sync_core_gf48_mul(r4[0], r4[1]), sync_core_gf48_inv(r4[2]));
            if (r4[3] == 0ULL || r4[3] == r4[0] || r4[3] == r4[1] || r4[3] == r4[2]) continue;
            std::sort(r4, r4 + 4);

            /* Also force a == 0 (sum == 0) on half the trials: x0 + x1 + x2 + x3 = 0 */
            if ((trial & 1u) != 0u) {
                r4[3] = r4[0] ^ r4[1] ^ r4[2];
                if (r4[3] == 0ULL || r4[3] == r4[0] || r4[3] == r4[1] || r4[3] == r4[2]) continue;
                std::sort(r4, r4 + 4);
            }

            uint64_t S12[12]{};
            for (uint32_t i = 0u; i < 4u; ++i) {
                for (uint32_t k = 0u; k < 12u; ++k) {
                    S12[k] ^= sync_core_gf48_pow(r4[i], 2ULL * k + 1ULL);
                }
            }
            uint64_t out4[24]{};
            uint32_t cnt4 = 0u;
            CHECK(sync_core_solve_bch_head(S12, 12u, 0u, 12u, out4, cnt4, head_sc->tbl));
            CHECK(cnt4 == 4u);
            std::sort(out4, out4 + 4u);
            for (uint32_t i = 0u; i < 4u; ++i) CHECK(out4[i] == r4[i]);
            ++ran_q;
        }
        CHECK(ran_q >= 60u);

        /* Forced a == 0 cubics: x0 + x1 + x2 == 0 => x2 = x0 ^ x1 */
        for (uint32_t trial = 0u; trial < 32u; ++trial) {
            uint64_t r3[3]{};
            r3[0] = (next_q() & kSyncGf48Mask) | 1ULL;
            r3[1] = (next_q() & kSyncGf48Mask) | 2ULL;
            if (r3[1] == r3[0]) r3[1] ^= 4ULL;
            r3[2] = r3[0] ^ r3[1];
            std::sort(r3, r3 + 3);
            uint64_t S12[12]{};
            for (uint32_t i = 0u; i < 3u; ++i) {
                for (uint32_t k = 0u; k < 12u; ++k) {
                    S12[k] ^= sync_core_gf48_pow(r3[i], 2ULL * k + 1ULL);
                }
            }
            uint64_t out3[24]{};
            uint32_t cnt3 = 0u;
            CHECK(sync_core_solve_bch_head(S12, 12u, 1u, 12u, out3, cnt3, head_sc->tbl));
            CHECK(cnt3 == 3u);
            std::sort(out3, out3 + 3u);
            for (uint32_t i = 0u; i < 3u; ++i) CHECK(out3[i] == r3[i]);
            ++ran_c;
        }
        CHECK(ran_c == 32u);

        /* P2-17: Exhaustive cross-check of all 10 Frobenius shifts x all 48 GF(2^48) basis images */
        static constexpr uint32_t kFrobShifts[10] = {1u, 2u, 3u, 4u, 5u, 6u, 11u, 12u, 18u, 23u};
        for (uint32_t si = 0u; si < 10u; ++si) {
            const uint64_t exp_pow = 1ULL << kFrobShifts[si];
            for (uint32_t b = 0u; b < 48u; ++b) {
                const uint64_t basis = 1ULL << b;
                uint64_t tbl_img = 0ULL;
                for (uint32_t nib = 0u; nib < 12u; ++nib) {
                    tbl_img ^= g_sync_tbl.frob_nibble[si][nib][(basis >> (nib * 4u)) & 15ULL];
                }
                const uint64_t pow_img = sync_core_gf48_pow(basis, exp_pow);
                CHECK(tbl_img == pow_img);
            }
        }
    }

    /* 7. Slice-by-4 GF(2^48) exhaustive 48x48 basis + 20,000 random products, odd-step BM == full-step BM
     *    differential parity across valid, single-bit corrupted, beyond-radius (d=25..36) & 500 random
     *    malformed syndrome vectors, and disjoint scratch invariance. */
    {
        for (unsigned bi = 0u; bi < 48u; ++bi) {
            for (unsigned bj = 0u; bj < 48u; ++bj) {
                const uint64_t a = 1ULL << bi;
                const uint64_t b = 1ULL << bj;
                CHECK(sync_core_gf48_mul(a, b) == ref_gf48_mul_shift(a, b));
            }
        }
        uint64_t m_st = 0x517CC1B727220A95ULL;
        for (uint32_t i = 0u; i < 20000u; ++i) {
            m_st = sync_core_splitmix64(m_st);
            const uint64_t a = m_st;
            m_st = sync_core_splitmix64(m_st);
            const uint64_t b = m_st;
            CHECK(sync_core_gf48_mul(a, b) == ref_gf48_mul_shift(a, b));
        }

        auto head_sc2 = std::make_unique<HeadScratchHolder>();
        std::memset(head_sc2->tbl, 0xCC, sizeof(head_sc2->tbl));

        /* Valid + single-bit syndrome corruptions across partial & full heads m_odd in {3, 6, 12, 24} */
        for (uint32_t m_odd : {3u, 6u, 12u, 24u}) {
            for (uint32_t d = 1u; d <= m_odd; ++d) {
                uint64_t roots[24]{};
                for (uint32_t r = 0u; r < d; ++r) {
                    m_st = sync_core_splitmix64(m_st + r + 1ULL);
                    uint64_t v = (r == 0u && (d & 3u) == 0u) ? 0ULL : ((m_st & kSyncGf48Mask) | 1ULL);
                    while (std::find(roots, roots + r, v) != roots + r) {
                        m_st = sync_core_splitmix64(m_st);
                        v = (m_st & kSyncGf48Mask) | 1ULL;
                    }
                    roots[r] = v;
                }
                std::sort(roots, roots + d);
                uint64_t S_odd[24]{};
                for (uint32_t r = 0u; r < d; ++r) {
                    if (roots[r] == 0ULL) continue;
                    const uint64_t u2 = sync_core_gf48_sqr(roots[r]);
                    uint64_t cur = roots[r];
                    for (uint32_t k = 0u; k < m_odd; ++k) {
                        S_odd[k] ^= cur;
                        cur = sync_core_gf48_mul(cur, u2);
                    }
                }
                uint64_t C_full[49]{}, C_odd[49]{};
                uint32_t L_full = 0u, L_odd = 0u;
                ref_bm48_full_steps(S_odd, m_odd, C_full, L_full);
                ref_bm48_odd_steps(S_odd, m_odd, C_odd, L_odd);
                CHECK(L_full == L_odd && std::memcmp(C_full, C_odd, sizeof(C_full)) == 0);

                uint64_t r1[25]{}, r2[25]{};
                uint32_t n1 = 0u, n2 = 0u;
                const uint8_t par = static_cast<uint8_t>(d & 1u);
                CHECK(sync_core_solve_bch_head(S_odd, m_odd, par, m_odd, r1, n1, head_sc->tbl));
                CHECK(sync_core_solve_bch_head(S_odd, m_odd, par, m_odd, r2, n2, head_sc2->tbl));
                CHECK(n1 == d && n2 == d && std::memcmp(r1, roots, d * sizeof(uint64_t)) == 0);
                CHECK(std::memcmp(r1, r2, d * sizeof(uint64_t)) == 0);

                /* Single-bit corruption */
                uint64_t bad_S[24]{};
                std::memcpy(bad_S, S_odd, sizeof(S_odd));
                bad_S[d % m_odd] ^= (1ULL << ((d * 11u) % 48u));
                ref_bm48_full_steps(bad_S, m_odd, C_full, L_full);
                ref_bm48_odd_steps(bad_S, m_odd, C_odd, L_odd);
                CHECK(L_full == L_odd && std::memcmp(C_full, C_odd, sizeof(C_full)) == 0);
                uint64_t canary48[25];
                std::memset(canary48, 0xA5, sizeof(canary48));
                std::memcpy(r1, canary48, sizeof(canary48));
                n1 = 99u;
                const bool ok_bad = sync_core_solve_bch_head(bad_S, m_odd, par, m_odd, r1, n1, head_sc->tbl);
                if (!ok_bad) {
                    CHECK(n1 == 0u && std::memcmp(r1, canary48, sizeof(canary48)) == 0);
                } else {
                    /* Any accepted low-degree alias must satisfy all m_odd odd moments & parity */
                    CHECK(n1 <= m_odd && (n1 & 1u) == par);
                    for (uint32_t k = 0u; k < m_odd; ++k) {
                        uint64_t acc = 0ULL;
                        for (uint32_t i = 0u; i < n1; ++i) {
                            if (r1[i] != 0ULL) acc ^= sync_core_gf48_pow(r1[i], 2ULL * k + 1ULL);
                        }
                        CHECK(acc == bad_S[k]);
                    }
                }
            }
        }

        /* Beyond-radius d = 25..36 & 500 completely random malformed syndrome vectors */
        for (uint32_t trial = 0u; trial < 500u; ++trial) {
            uint64_t S_mal[24]{};
            const uint32_t m_odd = 3u + (trial % 22u);
            if (trial < 120u) {
                const uint32_t d_over = 25u + (trial % 12u);
                uint64_t roots[36]{};
                for (uint32_t i = 0u; i < d_over; ++i) {
                    m_st = sync_core_splitmix64(m_st);
                    uint64_t v = (m_st & kSyncGf48Mask) | 1ULL;
                    while (std::find(roots, roots + i, v) != roots + i) {
                        m_st = sync_core_splitmix64(m_st);
                        v = (m_st & kSyncGf48Mask) | 1ULL;
                    }
                    roots[i] = v;
                    const uint64_t u2 = sync_core_gf48_sqr(v);
                    uint64_t cur = v;
                    for (uint32_t k = 0u; k < 24u; ++k) {
                        S_mal[k] ^= cur;
                        cur = sync_core_gf48_mul(cur, u2);
                    }
                }
            } else {
                for (uint32_t k = 0u; k < 24u; ++k) {
                    m_st = sync_core_splitmix64(m_st);
                    S_mal[k] = m_st & kSyncGf48Mask;
                }
            }
            uint64_t C_full[49]{}, C_odd[49]{};
            uint32_t L_full = 0u, L_odd = 0u;
            ref_bm48_full_steps(S_mal, m_odd, C_full, L_full);
            ref_bm48_odd_steps(S_mal, m_odd, C_odd, L_odd);
            CHECK(L_full == L_odd && std::memcmp(C_full, C_odd, sizeof(C_full)) == 0);

            uint64_t out_m[25]{};
            uint32_t cnt_m = 0u;
            const uint8_t par = static_cast<uint8_t>(trial & 1u);
            if (sync_core_solve_bch_head(S_mal, m_odd, par, m_odd, out_m, cnt_m, head_sc->tbl)) {
                CHECK(cnt_m <= m_odd && (cnt_m & 1u) == par);
                for (uint32_t i = 1u; i < cnt_m; ++i) CHECK(out_m[i - 1u] < out_m[i]);
                for (uint32_t k = 0u; k < m_odd; ++k) {
                    uint64_t acc = 0ULL;
                    for (uint32_t i = 0u; i < cnt_m; ++i) {
                        if (out_m[i] != 0ULL) acc ^= sync_core_gf48_pow(out_m[i], 2ULL * k + 1ULL);
                    }
                    CHECK(acc == (S_mal[k] & kSyncGf48Mask));
                }
            }
        }
    }

    std::puts("PASS: test_sync_gf48 (Blueprint §2.2.5 & §2.4 KATs, GF(2^48) 0x2D, BCH-3, G12/G24 & u=0)");
    return 0;
}
