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

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::exit(1); \
    } \
} while (0)

int main() {
    using namespace ocelot;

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

    /* 2. Blueprint Section 2.2.5 exact HKDF-SHA-256 + Feistel + VTC + Coord + Dense11 KATs */
    {
        const OcelotKernelTable* kt = ocelot_get_kernels_scalar();
        for (uint32_t pass = 0u; pass < 2u; ++pass) {
            const uint32_t kb = (pass == 0u) ? 8u : 32u;
            ocelot_sync_config_t cfg{};
            CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.key_bytes = kb;
            cfg.max_keys = 1000u;
            cfg.max_diff = 100000u;
            for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(i);

            OcelotSyncPrpCtx prp{};
            sync_prp_init(prp, cfg);

            static const uint8_t kF0_8[16]  = {0x12,0x3a,0x4e,0xa8,0x6e,0x99,0x45,0x81,0x79,0x78,0xdc,0x88,0x33,0x97,0x23,0x1a};
            static const uint8_t kF0_32[16] = {0xcd,0xe4,0xc0,0x5e,0xf3,0xe1,0x77,0x26,0xf4,0xcc,0xb8,0x05,0xfd,0x64,0xee,0x41};
            static const uint8_t kTag8[4]   = {0x98,0x7a,0x69,0xdc};
            static const uint8_t kTag32[4]  = {0x29,0x31,0x05,0x49};
            CHECK(std::memcmp(prp.feistel[0], (kb == 8u) ? kF0_8 : kF0_32, 16u) == 0);
            CHECK(std::memcmp(prp.session_tag, (kb == 8u) ? kTag8 : kTag32, 4u) == 0);

            uint8_t raw[32]{};
            for (uint32_t i = 0u; i < kb; ++i) raw[i] = static_cast<uint8_t>(i);
            alignas(64) OcelotSyncIngestTile tile{};
            alignas(64) OcelotSyncAccumulators acc{};
            kt->sync_ingest_tile(&prp, raw, 1u, &tile, &acc);

            if (kb == 8u) {
                CHECK(tile.w8[0] == 0x6dba71f89a07bd44ULL);
                CHECK(tile.u48[0] == 0x71f89a07bd44ULL);
                CHECK(acc.vtc0 == 0xd2177ea287376359ULL && acc.vtc1 == 0x9a3d62185779b7efULL);
            } else {
                static const uint8_t kW32[32] = {
                    0x29,0x37,0x7b,0x7d,0x79,0x4a,0x8b,0x3c,0x0b,0x3c,0x4d,0x95,0x37,0x16,0x16,0x86,
                    0xca,0x37,0x2f,0xea,0xd6,0xcc,0x74,0x62,0x2d,0xc4,0xb1,0x47,0x5b,0xaf,0x59,0xd8
                };
                CHECK(std::memcmp(tile.wbuf, kW32, 32u) == 0);
                CHECK(acc.vtc0 == 0x4555cd381228709bULL && acc.vtc1 == 0xd1f93595a2bdf0d1ULL);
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
                CHECK(sync_core_solve_bch_head(S24, 12u, static_cast<uint8_t>(d & 1u), 12u, out_h, cnt));
                CHECK(cnt == d);
                std::sort(out_h, out_h + cnt);
                for (uint32_t r = 0u; r < d; ++r) CHECK(out_h[r] == roots[r]);
            } else if (sync_core_solve_bch_head(S24, 12u, static_cast<uint8_t>(d & 1u), 12u, out_h, cnt)) {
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
            CHECK(sync_core_solve_bch_head(S24, 24u, static_cast<uint8_t>(d & 1u), 24u, out_h, cnt));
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
        CHECK(sync_core_solve_bch_head(S_alias, 12u, 0u, 12u, out_alias, cnt_alias));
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
        for (uint32_t trial = 0u; trial < 64u; ++trial) {
            uint64_t r4[4]{};
            r4[0] = (sync_core_splitmix64(seed_q) & kSyncGf48Mask) | 1ULL;
            r4[1] = (sync_core_splitmix64(seed_q) & kSyncGf48Mask) | 2ULL;
            if (r4[1] == r4[0]) r4[1] ^= 4ULL;
            r4[2] = (sync_core_splitmix64(seed_q) & kSyncGf48Mask) | 8ULL;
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
            CHECK(sync_core_solve_bch_head(S12, 12u, 0u, 12u, out4, cnt4));
            CHECK(cnt4 == 4u);
            std::sort(out4, out4 + 4u);
            for (uint32_t i = 0u; i < 4u; ++i) CHECK(out4[i] == r4[i]);
        }

        /* Forced a == 0 cubics: x0 + x1 + x2 == 0 => x2 = x0 ^ x1 */
        for (uint32_t trial = 0u; trial < 32u; ++trial) {
            uint64_t r3[3]{};
            r3[0] = (sync_core_splitmix64(seed_q) & kSyncGf48Mask) | 1ULL;
            r3[1] = (sync_core_splitmix64(seed_q) & kSyncGf48Mask) | 2ULL;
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
            CHECK(sync_core_solve_bch_head(S12, 12u, 1u, 12u, out3, cnt3));
            CHECK(cnt3 == 3u);
            std::sort(out3, out3 + 3u);
            for (uint32_t i = 0u; i < 3u; ++i) CHECK(out3[i] == r3[i]);
        }
    }

    std::puts("PASS: test_sync_gf48 (Blueprint §2.2.5 & §2.4 KATs, GF(2^48) 0x2D, BCH-3, G12/G24 & u=0)");
    return 0;
}
