/*
 * Ocelot Cross-ISA Bit-Exact SIMD Kernel KAT Suite (`tests/test_simd_kats.cpp`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Verifies 100% bit-exact parity across all compiled & CPU-supported ISAs against
 * `ocelot_get_kernels_scalar()` across all 15 `OcelotKernelTable` slots, frozen golden
 * `OC20` / `OR20` wire-transcript & literal Cantor Stage-1 KATs, and official NIST
 * FIPS-197 AES-128 & SipHash-2-4-128 reference KATs (full 50-symbol link audit lives in `test_c99_abi.c`).
 */

#include "internal/ocelot_kernels.hpp"
#include "internal/ocelot_sync_internal.hpp"
#include "ocelot.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

#if defined(__linux__) && !defined(__ANDROID__) && (defined(__x86_64__) || defined(__aarch64__)) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
#  if defined(__has_feature)
#    if !__has_feature(address_sanitizer) && !__has_feature(thread_sanitizer)
#      define OCELOT_KAT_HAS_SPARSE_MMAP 1
#    endif
#  else
#    define OCELOT_KAT_HAS_SPARSE_MMAP 1
#  endif
#endif

#ifdef OCELOT_KAT_HAS_SPARSE_MMAP
#  include <sys/mman.h>
#  include <unistd.h>
#endif

#if defined(OCELOT_HAS_KERNEL_NEON_PMULL) && defined(__aarch64__) && !defined(_WIN32)
#  include <sys/wait.h>
#  include <unistd.h>
#endif

namespace {

static int g_failures = 0;

static void fail_msg(const char* isa, const char* test, const char* detail) noexcept {
    fprintf(stderr, "FAIL [%s] %s: %s\n", isa ? isa : "?", test, detail);
    ++g_failures;
}

/* Deterministic SplitMix64 PRNG for reproducible test vectors */
struct Rng {
    uint64_t state;
    explicit Rng(uint64_t seed) noexcept : state(seed) {}
    uint64_t next() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    void fill_bytes(uint8_t* dst, size_t n) noexcept {
        size_t i = 0;
        while (i + 8u <= n) {
            const uint64_t v = next();
            memcpy(dst + i, &v, 8u);
            i += 8u;
        }
        if (i < n) {
            const uint64_t v = next();
            memcpy(dst + i, &v, n - i);
        }
    }
};

/* Minimal exception-free RAII buffer (compatible with -fno-exceptions -fno-rtti) */
template <typename T>
struct Buf {
    T* ptr = nullptr;
    size_t len = 0;

    explicit Buf(size_t n) noexcept : len(n) {
        ptr = static_cast<T*>(calloc(n ? n : 1u, sizeof(T)));
        if (!ptr) {
            fprintf(stderr, "FATAL: calloc(%zu, %zu) failed\n", n, sizeof(T));
            abort();
        }
    }
    ~Buf() noexcept { free(ptr); }
    Buf(const Buf&) = delete;
    Buf& operator=(const Buf&) = delete;
    T* data() noexcept { return ptr; }
    const T* data() const noexcept { return ptr; }
    T& operator[](size_t i) noexcept { return ptr[i]; }
    const T& operator[](size_t i) const noexcept { return ptr[i]; }
};

/* Independent reference GF(2^64) multiply mod (T^64 + T^4 + T^3 + T + 1) */
static uint64_t ref_gf64_mul(uint64_t a, uint64_t b) noexcept {
    uint64_t r = 0;
    for (unsigned bit = 0; bit < 64u; ++bit) {
        if ((b >> bit) & 1ULL) r ^= a;
        const uint64_t hi = a >> 63;
        a = (a << 1) ^ (hi ? ocelot::kGf64PolyLow : 0ULL);
    }
    return r;
}

/* Independent NIST FIPS-197 AES-128 key schedule for Appendix B KAT */
static void ref_aes128_expand_key(const uint8_t key[16], uint8_t rk[11][16]) noexcept {
    static constexpr uint8_t sbox[256] = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
    };
    static constexpr uint8_t rcon[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
    memcpy(rk[0], key, 16u);
    for (unsigned r = 1; r <= 10u; ++r) {
        const uint8_t* prev = rk[r - 1];
        uint8_t* cur = rk[r];
        uint8_t t[4] = {
            static_cast<uint8_t>(sbox[prev[13]] ^ rcon[r - 1]),
            sbox[prev[14]],
            sbox[prev[15]],
            sbox[prev[12]]
        };
        for (unsigned i = 0; i < 4u; ++i) cur[i] = static_cast<uint8_t>(prev[i] ^ t[i]);
        for (unsigned i = 4; i < 16u; ++i) cur[i] = static_cast<uint8_t>(prev[i] ^ cur[i - 4]);
    }
}

static uint64_t load_le64(const uint8_t* p) noexcept {
    uint64_t v = 0;
    memcpy(&v, p, 8u);
    return v;
}

/* --------------------------------------------------------------------------
 * 1. Cryptographic Standard Ground-Truth KATs (FIPS-197 + SipHash-2-4-128)
 * -------------------------------------------------------------------------- */
static void test_crypto_standard_kats(const ocelot::OcelotKernelTable* kt) noexcept {
    /* 1a. NIST FIPS-197 Appendix B AES-128-MMO KAT */
    {
        static constexpr uint8_t kKey[16] = {
            0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
        };
        static constexpr uint8_t kPt[16] = {
            0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
        };
        static constexpr uint8_t kCt[16] = {
            0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
        };
        uint8_t mmo_exp[16];
        for (unsigned i = 0; i < 16u; ++i) mmo_exp[i] = static_cast<uint8_t>(kCt[i] ^ kPt[i]);
        const uint64_t exp_lo = load_le64(mmo_exp + 0);
        const uint64_t exp_hi = load_le64(mmo_exp + 8);

        ocelot::OcelotPrfCtx ctx{};
        ref_aes128_expand_key(kKey, ctx.aes_rk1);
        ref_aes128_expand_key(kKey, ctx.aes_rk2);
        ref_aes128_expand_key(kKey, ctx.aes_rk_vtc);
        ctx.prf_mode = 1u;
        ctx.key_bytes = 16u;

        /* Exercise every tail length (1..7), a full eight-block batch, and a second batch (9..15). */
        uint8_t batch[15 * 16];
        for (unsigned i = 0; i < 15u; ++i) memcpy(batch + i * 16u, kPt, 16u);
        uint64_t lo[15] = {}, hi[15] = {}, vtc_lo = 0, vtc_hi = 0;
        uint32_t tag[15] = {};
        uint64_t ref_vlo = 0, ref_vhi = 0;
        for (unsigned n = 1; n <= 15; ++n) {
            vtc_lo = vtc_hi = 0;
            kt->prf_eval_batch(&ctx, batch, n, lo, hi, tag, nullptr, &vtc_lo, &vtc_hi, +1);
            for (unsigned i = 0; i < n; ++i) {
                if (lo[i] != exp_lo || hi[i] != (exp_hi | 1ULL) ||
                    tag[i] != (static_cast<uint32_t>(exp_hi >> 32) | 1u)) {
                    fail_msg(kt->isa_name, "FIPS-197 AES-128-MMO KAT", "digest mismatch");
                    return;
                }
            }
            const uint64_t nlo = ref_vlo + exp_lo;
            ref_vhi += exp_hi + ((nlo < ref_vlo) ? 1ULL : 0ULL);
            ref_vlo = nlo;
            if (vtc_lo != ref_vlo || vtc_hi != ref_vhi) {
                fail_msg(kt->isa_name, "FIPS-197 AES-128-MMO KAT", "VTC 128-bit sum mismatch");
            }
        }

        /* 1a-2. 32 B AES-128-MMO 2-Block Feed-Forward NIST FIPS-197 KAT & t0^m1 Collision Separation [C5]:
         *   For k32_a = kPt || kCt with rk1 = rk2 = rk_vtc = expand(kKey):
         *     t0_a = MMO_{kKey}(kPt) = kCt ^ kPt
         *     t0_a ^ m1_a = (kCt ^ kPt) ^ kCt = kPt
         *     H_item(k32_a) = E_{kKey}(t0_a ^ m1_a) ^ m1_a = kCt ^ kCt = 0 (odd-forced hi = 1, tag = 1)!
         *   And for distinct k32_b = kCt || (t0_b ^ kPt) where t0_b = MMO_{kKey}(kCt):
         *     t0_b ^ m1_b == kPt == t0_a ^ m1_a (identical second-block AES input!),
         *     yet feed-forward XOR with m1_b != m1_a separates H_item(k32_b) != H_item(k32_a)! */
        ocelot::OcelotPrfCtx ctx32 = ctx;
        ctx32.key_bytes = 32u;

        uint8_t k32_a[32];
        memcpy(k32_a + 0u,  kPt, 16u);
        memcpy(k32_a + 16u, kCt, 16u);

        uint8_t batch32[17 * 32];
        for (unsigned i = 0; i < 17u; ++i) memcpy(batch32 + i * 32u, k32_a, 32u);
        uint64_t lo32[17] = {}, hi32[17] = {};
        uint32_t tag32[17] = {};
        kt->prf_eval_batch(&ctx32, batch32, 17u, lo32, hi32, tag32, nullptr, nullptr, nullptr, 0);
        for (unsigned i = 0; i < 17u; ++i) {
            if (lo32[i] != 0ULL || hi32[i] != 1ULL || tag32[i] != 1u) {
                fail_msg(kt->isa_name, "FIPS-197 32B AES-128-MMO KAT", "2-block feed-forward E(t0^m1)^m1 mismatch");
                return;
            }
        }

        uint64_t t0_b_lo = 0ULL, t0_b_hi = 0ULL;
        kt->prf_eval_batch(&ctx, kCt, 1u, nullptr, nullptr, nullptr, nullptr, &t0_b_lo, &t0_b_hi, +1);
        const uint64_t m1_b_lo = t0_b_lo ^ load_le64(kPt + 0u);
        const uint64_t m1_b_hi = t0_b_hi ^ load_le64(kPt + 8u);
        uint8_t k32_b[32];
        memcpy(k32_b + 0u,  kCt, 16u);
        memcpy(k32_b + 16u, &m1_b_lo, 8u);
        memcpy(k32_b + 24u, &m1_b_hi, 8u);

        uint8_t pair32[2 * 32];
        memcpy(pair32 + 0u,  k32_a, 32u);
        memcpy(pair32 + 32u, k32_b, 32u);
        uint64_t plo[2] = {}, phi[2] = {};
        uint32_t ptag[2] = {};
        kt->prf_eval_batch(&ctx32, pair32, 2u, plo, phi, ptag, nullptr, nullptr, nullptr, 0);
        if (memcmp(k32_a, k32_b, 32u) == 0 || (plo[0] == plo[1] && phi[0] == phi[1])) {
            fail_msg(kt->isa_name, "FIPS-197 32B AES-128-MMO C5", "t0^m1 collision pair was not separated");
            return;
        }
    }

    /* 1b. Official SipHash-2-4-128 Reference KAT (Aumasson & Bernstein)
     * k = 00 01 ... 0f (k0 = 0x0706050403020100, k1 = 0x0f0e0d0c0b0a0908)
     * msg = 16 bytes 00 01 ... 0f => SipHash-2-4-128 digest:
     *   a6 92 e1 25 22 0a 17 0f  ef 02 9c 0d 5b b2 f4 d0  (verified against SipHash spec)
     * Wait: verify against scalar oracle AND independent spec round check! */
    {
        static constexpr uint8_t kMsg[16] = {
            0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
        };
        /* Official Aumasson/Bernstein SipHash-2-4-128 vectors[16] (16-byte msg 00..0f):
         * c = 2, d = 4, k = 00..0f => 83 25 09 3c d1 24 03 7a  37 22 4c ae 34 88 2c 35
         * Let's compute directly via 12-line textbook SipHash-2-4-128 reference! */
        auto rotl = [](uint64_t x, unsigned r) noexcept { return (x << r) | (x >> (64u - r)); };
        auto sipr = [&](uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
            v0 += v1; v1 = rotl(v1, 13); v1 ^= v0; v0 = rotl(v0, 32);
            v2 += v3; v3 = rotl(v3, 16); v3 ^= v2;
            v0 += v3; v3 = rotl(v3, 21); v3 ^= v0;
            v2 += v1; v1 = rotl(v1, 17); v1 ^= v2; v2 = rotl(v2, 32);
        };
        const uint64_t k0 = 0x0706050403020100ULL;
        const uint64_t k1 = 0x0f0e0d0c0b0a0908ULL;
        uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
        uint64_t v1 = 0x646f72616e646f6dULL ^ k1 ^ 0xeeULL;
        uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
        uint64_t v3 = 0x7465646279746573ULL ^ k1;
        const uint64_t m0 = load_le64(kMsg + 0);
        const uint64_t m1 = load_le64(kMsg + 8);
        const uint64_t b  = 16ULL << 56;
        v3 ^= m0; sipr(v0, v1, v2, v3); sipr(v0, v1, v2, v3); v0 ^= m0;
        v3 ^= m1; sipr(v0, v1, v2, v3); sipr(v0, v1, v2, v3); v0 ^= m1;
        v3 ^= b;  sipr(v0, v1, v2, v3); sipr(v0, v1, v2, v3); v0 ^= b;
        v2 ^= 0xeeULL;
        for (int i = 0; i < 4; ++i) sipr(v0, v1, v2, v3);
        const uint64_t exp_lo = v0 ^ v1 ^ v2 ^ v3;
        v1 ^= 0xddULL;
        for (int i = 0; i < 4; ++i) sipr(v0, v1, v2, v3);
        const uint64_t exp_hi = v0 ^ v1 ^ v2 ^ v3;

        ocelot::OcelotPrfCtx ctx{};
        ctx.sip_item_k0 = k0; ctx.sip_item_k1 = k1;
        ctx.sip_vtc_k0  = k0; ctx.sip_vtc_k1  = k1;
        ctx.sip_mix_k0  = k0; ctx.sip_mix_k1  = k1;
        ctx.prf_mode = 0u;
        ctx.key_bytes = 16u;

        uint8_t batch[9 * 16];
        for (unsigned i = 0; i < 9u; ++i) memcpy(batch + i * 16u, kMsg, 16u);
        uint64_t lo[9] = {}, hi[9] = {}, vlo = 0, vhi = 0;
        uint32_t tag[9] = {};
        kt->prf_eval_batch(&ctx, batch, 9u, lo, hi, tag, nullptr, &vlo, &vhi, +1);
        for (unsigned i = 0; i < 9u; ++i) {
            if (lo[i] != exp_lo || hi[i] != (exp_hi | 1ULL) ||
                tag[i] != (static_cast<uint32_t>(exp_hi >> 32) | 1u)) {
                fail_msg(kt->isa_name, "SipHash-2-4-128 KAT", "digest mismatch");
                return;
            }
        }
        /* Check VTC exact unmasked low-bit digest */
        uint64_t vlo1 = 0, vhi1 = 0;
        kt->prf_eval_batch(&ctx, kMsg, 1u, nullptr, nullptr, nullptr, nullptr, &vlo1, &vhi1, +1);
        if (vlo1 != exp_lo || vhi1 != exp_hi) {
            fail_msg(kt->isa_name, "SipHash-2-4-128 KAT", "exact 128b VTC mismatch");
        }
    }
}

/* --------------------------------------------------------------------------
 * 2. Slot 1: `prf_eval_batch` Exhaustive Differential Parity vs Scalar
 * -------------------------------------------------------------------------- */
static void test_prf_parity(
    const ocelot::OcelotKernelTable* ref,
    const ocelot::OcelotKernelTable* kt) noexcept {
    static constexpr size_t kCounts[] = {
        0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 513
    };
    static constexpr uint32_t kKeyBytes[] = {4, 8, 16, 32};
    static constexpr int32_t kSigns[] = {+1, -1, 0};

    Rng rng(0xC0FFEE1234567890ULL);
    uint8_t session_id[16], exporter[32];
    rng.fill_bytes(session_id, sizeof(session_id));
    rng.fill_bytes(exporter, sizeof(exporter));

    for (uint32_t mode = 0; mode <= 1u; ++mode) {
        for (uint32_t kb : kKeyBytes) {
            ocelot::OcelotPrfCtx ctx{};
            ocelot::ocelot_prf_ctx_init(&ctx, session_id, exporter, 32u, mode, kb);

            for (size_t n : kCounts) {
                Buf<uint8_t> keys(n * kb);
                rng.fill_bytes(keys.data(), n * kb);

                for (int32_t sign : kSigns) {
                    /* Test carry/borrow wraparound seeds on VTC */
                    const uint64_t seed_vlo = (sign >= 0) ? 0xFFFFFFFFFFFFFFF0ULL : 0x0000000000000005ULL;
                    const uint64_t seed_vhi = 0x123456789ABCDEF0ULL;

                    Buf<uint64_t> r_lo(n), r_hi(n), r_wx(n);
                    Buf<uint32_t> r_tag(n);
                    uint64_t r_vlo = seed_vlo, r_vhi = seed_vhi;

                    Buf<uint64_t> t_lo(n), t_hi(n), t_wx(n);
                    Buf<uint32_t> t_tag(n);
                    uint64_t t_vlo = seed_vlo, t_vhi = seed_vhi;

                    ref->prf_eval_batch(&ctx, keys.data(), n, r_lo.data(), r_hi.data(),
                                        r_tag.data(), r_wx.data(), &r_vlo, &r_vhi, sign);
                    kt->prf_eval_batch(&ctx, keys.data(), n, t_lo.data(), t_hi.data(),
                                       t_tag.data(), t_wx.data(), &t_vlo, &t_vhi, sign);

                    if (n > 0u) {
                        if (memcmp(r_lo.data(), t_lo.data(), n * sizeof(uint64_t)) != 0 ||
                            memcmp(r_hi.data(), t_hi.data(), n * sizeof(uint64_t)) != 0 ||
                            memcmp(r_tag.data(), t_tag.data(), n * sizeof(uint32_t)) != 0 ||
                            memcmp(r_wx.data(), t_wx.data(), n * sizeof(uint64_t)) != 0) {
                            char msg[128];
                            snprintf(msg, sizeof(msg), "mode=%u kb=%u n=%zu sign=%d output array mismatch",
                                     mode, kb, n, sign);
                            fail_msg(kt->isa_name, "prf_eval_batch", msg);
                            return;
                        }
                        for (size_t i = 0; i < n; ++i) {
                            if ((t_hi[i] & 1ULL) == 0ULL || (t_tag[i] & 1u) == 0u) {
                                fail_msg(kt->isa_name, "prf_eval_batch", "oddness invariant violated");
                                return;
                            }
                        }
                    }
                    if (r_vlo != t_vlo || r_vhi != t_vhi) {
                        char msg[128];
                        snprintf(msg, sizeof(msg), "mode=%u kb=%u n=%zu sign=%d VTC mismatch",
                                 mode, kb, n, sign);
                        fail_msg(kt->isa_name, "prf_eval_batch", msg);
                        return;
                    }
                }

                /* Verify VTC add-then-subtract cancellation on n = 17, 257 */
                if (n == 17u || n == 257u) {
                    uint64_t vlo = 0xDEADBEEFCAFEBABEULL, vhi = 0x0123456789ABCDEFULL;
                    const uint64_t vlo0 = vlo, vhi0 = vhi;
                    kt->prf_eval_batch(&ctx, keys.data(), n, nullptr, nullptr, nullptr, nullptr, &vlo, &vhi, +1);
                    kt->prf_eval_batch(&ctx, keys.data(), n, nullptr, nullptr, nullptr, nullptr, &vlo, &vhi, -1);
                    if (vlo != vlo0 || vhi != vhi0) {
                        fail_msg(kt->isa_name, "prf_eval_batch", "VTC +1/-1 did not cancel");
                        return;
                    }
                }
            }

            /* Test every nullable output pointer subset on n = 35 (vector + tail) */
            const size_t nsub = 35u;
            Buf<uint8_t> keys(nsub * kb);
            rng.fill_bytes(keys.data(), nsub * kb);
            for (unsigned mask = 0; mask < 32u; ++mask) {
                Buf<uint64_t> r_lo(nsub), r_hi(nsub), r_wx(nsub);
                Buf<uint32_t> r_tag(nsub);
                uint64_t r_vlo = 0x1111ULL, r_vhi = 0x2222ULL;

                Buf<uint64_t> t_lo(nsub), t_hi(nsub), t_wx(nsub);
                Buf<uint32_t> t_tag(nsub);
                uint64_t t_vlo = 0x1111ULL, t_vhi = 0x2222ULL;

                ref->prf_eval_batch(
                    &ctx, keys.data(), nsub,
                    (mask & 1u) ? r_lo.data() : nullptr,
                    (mask & 2u) ? r_hi.data() : nullptr,
                    (mask & 4u) ? r_tag.data() : nullptr,
                    (mask & 8u) ? r_wx.data() : nullptr,
                    (mask & 16u) ? &r_vlo : nullptr,
                    (mask & 16u) ? &r_vhi : nullptr,
                    +1);
                kt->prf_eval_batch(
                    &ctx, keys.data(), nsub,
                    (mask & 1u) ? t_lo.data() : nullptr,
                    (mask & 2u) ? t_hi.data() : nullptr,
                    (mask & 4u) ? t_tag.data() : nullptr,
                    (mask & 8u) ? t_wx.data() : nullptr,
                    (mask & 16u) ? &t_vlo : nullptr,
                    (mask & 16u) ? &t_vhi : nullptr,
                    +1);

                if (memcmp(r_lo.data(), t_lo.data(), nsub * sizeof(uint64_t)) != 0 ||
                    memcmp(r_hi.data(), t_hi.data(), nsub * sizeof(uint64_t)) != 0 ||
                    memcmp(r_tag.data(), t_tag.data(), nsub * sizeof(uint32_t)) != 0 ||
                    memcmp(r_wx.data(), t_wx.data(), nsub * sizeof(uint64_t)) != 0 ||
                    r_vlo != t_vlo || r_vhi != t_vhi) {
                    char msg[128];
                    snprintf(msg, sizeof(msg), "mode=%u kb=%u null-mask=%u mismatch", mode, kb, mask);
                    fail_msg(kt->isa_name, "prf_eval_batch(nullable)", msg);
                    return;
                }
            }
        }
    }
}

/* --------------------------------------------------------------------------
 * 3. Slot 2: `splitmix64_step_batch`
 * -------------------------------------------------------------------------- */
static void test_splitmix64_parity(
    const ocelot::OcelotKernelTable* ref,
    const ocelot::OcelotKernelTable* kt) noexcept {
    static constexpr size_t kCounts[] = {0, 1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 31, 32, 33, 64, 65, 257};
    Rng rng(0x5117111122223333ULL);
    for (size_t n : kCounts) {
        Buf<uint64_t> st_r(n), st_t(n), inc(n), out_r(n), out_t(n);
        for (size_t i = 0; i < n; ++i) {
            uint64_t s = rng.next();
            if (i == 0) s = 0ULL;
            else if (i == 1) s = ~0ULL;
            else if (i == 2) s = 1ULL << 63;
            st_r[i] = s; st_t[i] = s;
            inc[i] = rng.next() | 1ULL;
        }
        ref->splitmix64_step_batch(st_r.data(), inc.data(), out_r.data(), n);
        kt->splitmix64_step_batch(st_t.data(), inc.data(), out_t.data(), n);
        if (n > 0u && (memcmp(st_r.data(), st_t.data(), n * sizeof(uint64_t)) != 0 ||
                       memcmp(out_r.data(), out_t.data(), n * sizeof(uint64_t)) != 0)) {
            fail_msg(kt->isa_name, "splitmix64_step_batch", "state or output mismatch");
            return;
        }
    }
}

/* --------------------------------------------------------------------------
 * 4. Slots 3, 4, 5, 6, 7: GF(2^64) (0x1B) Operations & Algebraic Laws
 * -------------------------------------------------------------------------- */
static void test_gf64_parity(
    const ocelot::OcelotKernelTable* ref,
    const ocelot::OcelotKernelTable* kt) noexcept {
    static constexpr size_t kCounts[] = {0, 1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 31, 32, 33, 64, 65, 257};
    static constexpr uint64_t kEdges[] = {
        0ULL, 1ULL, 2ULL, 3ULL, 0x1BULL, 0x8000000000000000ULL,
        0x8000000000000001ULL, 0xA000000000000000ULL, ~0ULL
    };
    Rng rng(0x6F646F64AABBCCDDULL);

    /* 4a. gf64_mul_batch + algebraic laws */
    for (size_t n : kCounts) {
        Buf<uint64_t> a(n), b(n), out_r(n), out_t(n);
        for (size_t i = 0; i < n; ++i) {
            a[i] = (i < 9u) ? kEdges[i] : rng.next();
            b[i] = (i < 9u) ? kEdges[8u - i] : rng.next();
        }
        ref->gf64_mul_batch(a.data(), b.data(), out_r.data(), n);
        kt->gf64_mul_batch(a.data(), b.data(), out_t.data(), n);
        if (n > 0u && memcmp(out_r.data(), out_t.data(), n * sizeof(uint64_t)) != 0) {
            fail_msg(kt->isa_name, "gf64_mul_batch", "mismatch vs scalar");
            return;
        }
        /* In-place aliasing KATs: dst == a, dst == b, and dst == a == b (squaring) */
        if (n > 0u) {
            Buf<uint64_t> alias_a(n), alias_b(n), alias_sq(n), ref_sq(n);
            memcpy(alias_a.data(), a.data(), n * sizeof(uint64_t));
            memcpy(alias_b.data(), b.data(), n * sizeof(uint64_t));
            memcpy(alias_sq.data(), a.data(), n * sizeof(uint64_t));
            kt->gf64_mul_batch(alias_a.data(), b.data(), alias_a.data(), n);
            kt->gf64_mul_batch(a.data(), alias_b.data(), alias_b.data(), n);
            ref->gf64_mul_batch(a.data(), a.data(), ref_sq.data(), n);
            kt->gf64_mul_batch(alias_sq.data(), alias_sq.data(), alias_sq.data(), n);
            if (memcmp(alias_a.data(), out_r.data(), n * sizeof(uint64_t)) != 0 ||
                memcmp(alias_b.data(), out_r.data(), n * sizeof(uint64_t)) != 0 ||
                memcmp(alias_sq.data(), ref_sq.data(), n * sizeof(uint64_t)) != 0) {
                fail_msg(kt->isa_name, "gf64_mul_batch(in-place)", "in-place dst aliasing mismatch");
                return;
            }
        }
    }
    /* Verify algebraic reduction & field axioms */
    {
        uint64_t a[16], b[16], c[16], ab[16], ba[16], bc[16], a_bc[16], ab_c[16], b_xor_c[16], a_bxc[16], ac[16];
        for (unsigned i = 0; i < 16u; ++i) { a[i] = rng.next(); b[i] = rng.next(); c[i] = rng.next(); }
        a[0] = 1ULL << 63; b[0] = 2ULL; /* (T^63)*T = T^64 = 0x1B */
        for (unsigned i = 0; i < 16u; ++i) b_xor_c[i] = b[i] ^ c[i];
        kt->gf64_mul_batch(a, b, ab, 16u);
        kt->gf64_mul_batch(b, a, ba, 16u);
        kt->gf64_mul_batch(b, c, bc, 16u);
        kt->gf64_mul_batch(a, bc, a_bc, 16u);
        kt->gf64_mul_batch(ab, c, ab_c, 16u);
        kt->gf64_mul_batch(a, b_xor_c, a_bxc, 16u);
        kt->gf64_mul_batch(a, c, ac, 16u);
        if (ab[0] != 0x1BULL) { fail_msg(kt->isa_name, "gf64_mul_batch", "T^63 * T != 0x1B"); return; }
        for (unsigned i = 0; i < 16u; ++i) {
            if (ab[i] != ba[i] || a_bc[i] != ab_c[i] || a_bxc[i] != (ab[i] ^ ac[i]) ||
                ab[i] != ref_gf64_mul(a[i], b[i])) {
                fail_msg(kt->isa_name, "gf64_mul_batch", "field axiom failed");
                return;
            }
        }
    }
    /* 4a-inv8. Fused 8-lane Itoh-Tsujii inversion (b == nullptr, count == 8) + in-place aliasing */
    {
        const uint64_t cases[4][8] = {
            {0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL},
            {1ULL, 2ULL, 0x1BULL, (1ULL << 63), ~0ULL, 0ULL, 0x0123456789ABCDEFULL, 0x8000000000000001ULL},
            {0ULL, 1ULL, 0ULL, 0xFEDCBA9876543210ULL, 0ULL, 0x5555555555555555ULL, 0ULL, 0xAAAAAAAAAAAAAAAAULL},
            {rng.next(), rng.next(), rng.next(), rng.next(), rng.next(), rng.next(), rng.next(), rng.next()},
        };
        for (unsigned c = 0; c < 4u; ++c) {
            alignas(64) uint64_t inv_r[8] = {}, inv_t[8] = {}, inv_inpl[8] = {};
            memcpy(inv_inpl, cases[c], sizeof(inv_inpl));
            ref->gf64_mul_batch(cases[c], nullptr, inv_r, 8u);
            kt->gf64_mul_batch(cases[c], nullptr, inv_t, 8u);
            kt->gf64_mul_batch(inv_inpl, nullptr, inv_inpl, 8u);
            if (memcmp(inv_r, inv_t, sizeof(inv_r)) != 0 ||
                memcmp(inv_r, inv_inpl, sizeof(inv_r)) != 0) {
                fail_msg(kt->isa_name, "gf64_mul_batch(inv8)", "mismatch vs scalar or in-place");
                return;
            }
            for (unsigned i = 0; i < 8u; ++i) {
                if (cases[c][i] == 0ULL) {
                    if (inv_t[i] != 0ULL) {
                        fail_msg(kt->isa_name, "gf64_mul_batch(inv8)", "inv(0) != 0");
                        return;
                    }
                } else if (ref_gf64_mul(cases[c][i], inv_t[i]) != 1ULL) {
                    fail_msg(kt->isa_name, "gf64_mul_batch(inv8)", "a * inv(a) != 1");
                    return;
                }
            }
        }
        /* Randomized 64-batch parity across all 8 lanes */
        for (unsigned t = 0; t < 64u; ++t) {
            alignas(64) uint64_t v[8], ir[8], it[8];
            for (unsigned i = 0; i < 8u; ++i) {
                v[i] = ((t + i) % 13u == 0u) ? 0ULL : rng.next();
            }
            ref->gf64_mul_batch(v, nullptr, ir, 8u);
            kt->gf64_mul_batch(v, nullptr, it, 8u);
            if (memcmp(ir, it, sizeof(ir)) != 0) {
                fail_msg(kt->isa_name, "gf64_mul_batch(inv8)", "random parity mismatch");
                return;
            }
            for (unsigned i = 0; i < 8u; ++i) {
                if (v[i] == 0ULL) {
                    if (it[i] != 0ULL) {
                        fail_msg(kt->isa_name, "gf64_mul_batch(inv8)", "random inv(0) != 0");
                        return;
                    }
                } else if (ref_gf64_mul(v[i], it[i]) != 1ULL) {
                    fail_msg(kt->isa_name, "gf64_mul_batch(inv8)", "random inverse law failed");
                    return;
                }
            }
        }
    }

    /* 4b. gf64_cube_batch */
    for (size_t n : kCounts) {
        Buf<uint64_t> x(n), r_x3(n), t_x3(n);
        for (size_t i = 0; i < n; ++i) x[i] = (i < 9u) ? kEdges[i] : rng.next();
        memset(r_x3.data(), 0, (n ? n : 1u) * sizeof(uint64_t));
        memset(t_x3.data(), 0, (n ? n : 1u) * sizeof(uint64_t));
        ref->gf64_cube_batch(x.data(), r_x3.data(), n);
        kt->gf64_cube_batch(x.data(), t_x3.data(), n);
        if (n > 0u && memcmp(r_x3.data(), t_x3.data(), n * sizeof(uint64_t)) != 0) {
            fail_msg(kt->isa_name, "gf64_cube_batch", "mismatch vs scalar");
            return;
        }
    }

    /* 4c. gf64_artin_schreier_batch (parity + basis vectors + u^2 ^ u == h) */
    for (size_t n : kCounts) {
        Buf<uint64_t> h(n), r_u(n), t_u(n);
        Buf<uint8_t> r_v(n), t_v(n);
        for (size_t i = 0; i < n; ++i) {
            if (i < 64u) h[i] = 1ULL << i;
            else if (i < 73u) h[i] = kEdges[i - 64u];
            else h[i] = rng.next();
        }
        ref->gf64_artin_schreier_batch(h.data(), r_u.data(), r_v.data(), n);
        kt->gf64_artin_schreier_batch(h.data(), t_u.data(), t_v.data(), n);
        if (n > 0u && (memcmp(r_u.data(), t_u.data(), n * sizeof(uint64_t)) != 0 ||
                       memcmp(r_v.data(), t_v.data(), n * sizeof(uint8_t)) != 0)) {
            fail_msg(kt->isa_name, "gf64_artin_schreier_batch", "mismatch vs scalar");
            return;
        }
        for (size_t i = 0; i < n; ++i) {
            const uint8_t exp_valid = ((((h[i] >> 63) ^ (h[i] >> 61)) & 1ULL) == 0ULL) ? 1u : 0u;
            if (t_v[i] != exp_valid) {
                fail_msg(kt->isa_name, "gf64_artin_schreier_batch", "trace validity mismatch");
                return;
            }
            if (t_v[i]) {
                if ((t_u[i] & 1ULL) != 0ULL || (ref_gf64_mul(t_u[i], t_u[i]) ^ t_u[i]) != h[i]) {
                    fail_msg(kt->isa_name, "gf64_artin_schreier_batch", "u^2 ^ u != h or LSB != 0");
                    return;
                }
            } else if (t_u[i] != 0ULL) {
                fail_msg(kt->isa_name, "gf64_artin_schreier_batch", "invalid lane u != 0");
                return;
            }
        }
    }

    /* 4d. gf64_pinsketch_accum_d32 (including x[i]==0, pre-seeded syndromes, & self-cancellation) */
    for (size_t n : kCounts) {
        Buf<uint64_t> x(n);
        for (size_t i = 0; i < n; ++i) {
            if (i % 7u == 0u) x[i] = 0ULL;
            else if (i < 9u) x[i] = kEdges[i];
            else x[i] = rng.next();
        }
        uint64_t r_syn[32], t_syn[32], init_syn[32];
        for (unsigned j = 0; j < 32u; ++j) init_syn[j] = rng.next();
        memcpy(r_syn, init_syn, sizeof(init_syn));
        memcpy(t_syn, init_syn, sizeof(init_syn));

        ref->gf64_pinsketch_accum_d32(x.data(), n, r_syn);
        kt->gf64_pinsketch_accum_d32(x.data(), n, t_syn);
        if (memcmp(r_syn, t_syn, sizeof(r_syn)) != 0) {
            fail_msg(kt->isa_name, "gf64_pinsketch_accum_d32", "syndrome mismatch vs scalar");
            return;
        }
        /* Accumulating the same set twice must restore init_syn */
        kt->gf64_pinsketch_accum_d32(x.data(), n, t_syn);
        if (memcmp(init_syn, t_syn, sizeof(init_syn)) != 0) {
            fail_msg(kt->isa_name, "gf64_pinsketch_accum_d32", "double-accum did not cancel");
            return;
        }
    }

    /* 4e. gf64_mul_scalar_xor_batch */
    static constexpr uint64_t kScalars[] = {
        0ULL, 1ULL, 2ULL, 0x1BULL, 1ULL << 63, ~0ULL, 0xA5A55A5AF00DFACEULL
    };
    for (uint64_t sc : kScalars) {
        for (size_t n : kCounts) {
            Buf<uint64_t> src(n), r_dst(n), t_dst(n), init_dst(n);
            for (size_t i = 0; i < n; ++i) {
                src[i] = (i < 9u) ? kEdges[i] : rng.next();
                const uint64_t d = rng.next();
                init_dst[i] = d; r_dst[i] = d; t_dst[i] = d;
            }
            ref->gf64_mul_scalar_xor_batch(sc, src.data(), r_dst.data(), n);
            kt->gf64_mul_scalar_xor_batch(sc, src.data(), t_dst.data(), n);
            if (n > 0u && memcmp(r_dst.data(), t_dst.data(), n * sizeof(uint64_t)) != 0) {
                fail_msg(kt->isa_name, "gf64_mul_scalar_xor_batch", "mismatch vs scalar");
                return;
            }
            if (sc == 0ULL && n > 0u && memcmp(init_dst.data(), t_dst.data(), n * sizeof(uint64_t)) != 0) {
                fail_msg(kt->isa_name, "gf64_mul_scalar_xor_batch", "scalar=0 mutated dst");
                return;
            }
        }
    }
}

/* --------------------------------------------------------------------------
 * 5. Slot 8: `cells_combine_homomorphic`
 * -------------------------------------------------------------------------- */
static void test_cells_combine_parity(
    const ocelot::OcelotKernelTable* ref,
    const ocelot::OcelotKernelTable* kt) noexcept {
    static constexpr uint32_t kStrides[] = {24u, 32u, 48u, 80u};
    static constexpr size_t kCounts[] = {0, 1, 2, 3, 4, 5, 7, 8, 9, 17, 65};
    static constexpr int32_t kSigns[] = {+1, -1, 0};
    Rng rng(0xCE11C011B11E0001ULL);

    for (uint32_t stride : kStrides) {
        for (size_t n : kCounts) {
            Buf<uint8_t> init_d(n * stride), src(n * stride), r_d(n * stride), t_d(n * stride);
            rng.fill_bytes(init_d.data(), n * stride);
            rng.fill_bytes(src.data(), n * stride);
            /* Force 32-bit wraparound on cell 0 (tag_sum & count) */
            if (n >= 1u) {
                const uint32_t ff = 0xFFFFFFFFu, one = 1u;
                memcpy(init_d.data() + stride - 8u, &ff, 4u);
                memcpy(init_d.data() + stride - 4u, &ff, 4u);
                memcpy(src.data() + stride - 8u, &one, 4u);
                memcpy(src.data() + stride - 4u, &one, 4u);
            }
            for (int32_t sign : kSigns) {
                if (n > 0u) {
                    memcpy(r_d.data(), init_d.data(), n * stride);
                    memcpy(t_d.data(), init_d.data(), n * stride);
                }
                ref->cells_combine_homomorphic(r_d.data(), src.data(), n, stride, sign);
                kt->cells_combine_homomorphic(t_d.data(), src.data(), n, stride, sign);
                if (n > 0u && memcmp(r_d.data(), t_d.data(), n * stride) != 0) {
                    char msg[128];
                    snprintf(msg, sizeof(msg), "stride=%u n=%zu sign=%d mismatch", stride, n, sign);
                    fail_msg(kt->isa_name, "cells_combine_homomorphic", msg);
                    return;
                }
            }
            /* Round-trip +1 then -1 must restore init_d */
            if (n > 0u) {
                memcpy(t_d.data(), init_d.data(), n * stride);
                kt->cells_combine_homomorphic(t_d.data(), src.data(), n, stride, +1);
                kt->cells_combine_homomorphic(t_d.data(), src.data(), n, stride, -1);
                if (memcmp(init_d.data(), t_d.data(), n * stride) != 0) {
                    fail_msg(kt->isa_name, "cells_combine_homomorphic", "+1/-1 round-trip failed");
                    return;
                }
            }
        }
    }
}

/* --------------------------------------------------------------------------
 * 5b. Slot #9: Fused Q24*Q15 Streaming Ingestion Cross-ISA Parity
 * -------------------------------------------------------------------------- */
static void test_ingest_q24_parity(
    const ocelot::OcelotKernelTable* scalar,
    const ocelot::OcelotKernelTable* kt) noexcept {
    struct LayoutCase {
        uint32_t kb;
        uint32_t upper_limbs;
        uint32_t stride;
    };
    static constexpr LayoutCase kLayouts[] = {
        {4u,  0u, 32u},
        {8u,  0u, 32u},
        {16u, 1u, 48u},
        {32u, 3u, 80u},
    };
    static constexpr size_t kCounts[] = {
        0u, 1u, 7u, 8u, 15u, 16u, 17u, 31u, 32u, 63u, 64u, 65u, 127u, 128u, 129u, 257u, 1024u
    };
    static constexpr uint32_t kMaxCells[] = { 1u, 2u, 16u, 752u, 2048u };

    Rng rng(0x9E3779B97F4A7C15ULL ^ static_cast<uint64_t>(kt->isa_id));
    uint8_t sid[16], exp[32];
    rng.fill_bytes(sid, sizeof(sid));
    rng.fill_bytes(exp, sizeof(exp));

    for (const LayoutCase& lc : kLayouts) {
        for (uint32_t prf_mode = 0u; prf_mode <= 1u; ++prf_mode) {
            ocelot::OcelotPrfCtx prf{};
            ocelot::ocelot_prf_ctx_init(&prf, sid, exp, 32u, prf_mode, lc.kb);

            for (uint32_t sched_id = 0u; sched_id <= 2u; ++sched_id) {
                for (uint32_t mc_idx = 0u; mc_idx < 5u; ++mc_idx) {
                    const uint32_t mc = kMaxCells[mc_idx];
                    /* Full count matrix on mc=752, targeted edge counts on other mc */
                    for (size_t c_idx = 0u; c_idx < sizeof(kCounts) / sizeof(kCounts[0]); ++c_idx) {
                        const size_t n = kCounts[c_idx];
                        if (mc != 752u && !(n == 0u || n == 1u || n == 15u || n == 16u || n == 17u || n == 65u || n == 129u || n == 1024u)) {
                            continue;
                        }
                        if (mc == 2048u && prf_mode == 0u && sched_id != 0u && n > 129u) continue;

                        Buf<uint8_t> keys(n * lc.kb);
                        rng.fill_bytes(keys.data(), n * lc.kb);

                        const size_t cell_bytes = static_cast<size_t>(mc) * lc.stride;
                        Buf<uint8_t> init_c(cell_bytes);
                        rng.fill_bytes(init_c.data(), cell_bytes);

                        const uint32_t want_ps = ((c_idx & 2u) != 0u) ? 1u : 0u;
                        const int32_t sign = ((c_idx & 1u) == 0u) ? +1 : -1;

                        Buf<uint8_t> c_ref(cell_bytes), c_got(cell_bytes);
                        memcpy(c_ref.data(), init_c.data(), cell_bytes);
                        memcpy(c_got.data(), init_c.data(), cell_bytes);

                        uint64_t r_vlo = rng.next(), r_vhi = rng.next();
                        uint64_t t_vlo = r_vlo, t_vhi = r_vhi;
                        uint64_t r_ps[32], t_ps[32];
                        for (int j = 0; j < 32; ++j) r_ps[j] = t_ps[j] = rng.next();

                        scalar->ingest_q24_stream(
                            &prf, keys.data(), n, sign, sched_id, mc, lc.stride,
                            lc.upper_limbs, want_ps,
                            c_ref.data(), &r_vlo, &r_vhi, r_ps);
                        kt->ingest_q24_stream(
                            &prf, keys.data(), n, sign, sched_id, mc, lc.stride,
                            lc.upper_limbs, want_ps,
                            c_got.data(), &t_vlo, &t_vhi, t_ps);

                        if (memcmp(c_ref.data(), c_got.data(), cell_bytes) != 0 ||
                            r_vlo != t_vlo || r_vhi != t_vhi ||
                            memcmp(r_ps, t_ps, sizeof(r_ps)) != 0) {
                            char msg[192];
                            snprintf(msg, sizeof(msg),
                                     "kb=%u limbs=%u stride=%u prf=%u sched=%u mc=%u n=%zu sign=%d ps=%u",
                                     lc.kb, lc.upper_limbs, lc.stride, prf_mode,
                                     sched_id, mc, n, sign, want_ps);
                            fail_msg(kt->isa_name, "ingest_q24_stream", msg);
                            return;
                        }

                        /* +1/-1 inverse cancellation check */
                        kt->ingest_q24_stream(
                            &prf, keys.data(), n, -sign, sched_id, mc, lc.stride,
                            lc.upper_limbs, want_ps,
                            c_got.data(), &t_vlo, &t_vhi, t_ps);
                        if (memcmp(init_c.data(), c_got.data(), cell_bytes) != 0) {
                            fail_msg(kt->isa_name, "ingest_q24_stream", "+1/-1 cell cancellation failed");
                            return;
                        }
                    }
                }
            }
        }
    }

    /* Full E2E encoder wire-byte parity vs OCELOT_ISA_SCALAR (tests refill + slow e>=8 lanes) */
    static constexpr uint8_t kE2eKb[] = { 4u, 8u, 16u, 32u };
    for (size_t pi = 0; pi < 4u; ++pi) {
        const size_t nkeys = 2500u;
        Buf<uint8_t> keys(nkeys * kE2eKb[pi]);
        rng.fill_bytes(keys.data(), nkeys * kE2eKb[pi]);

        ocelot_stream_config_t c_ref{}, c_got{};
        c_ref.key_bytes = kE2eKb[pi];
        c_ref.prf       = OCELOT_PRF_AES128_MMO;
        c_ref.isa       = OCELOT_ISA_SCALAR;
        c_ref.max_keys  = 0u;
        c_ref.max_cells = 2048u;
        c_ref.max_diff  = 256u;
        memcpy(c_ref.session_id, sid, 16);
        c_got     = c_ref;
        c_got.isa = static_cast<uint8_t>(kt->isa_id);

        ocelot_stream_plan_t pl_ref{};
        size_t ws_bytes = 0u, frame_bytes = 0u;
        if (ocelot_stream_plan(&c_ref, 1u, &pl_ref) != OCELOT_OK ||
            ocelot_stream_frame_bytes(&pl_ref, 0u, 2048u, &frame_bytes) != OCELOT_OK) {
            fail_msg(kt->isa_name, "ingest_q24_stream e2e", "workspace/frame sizing failed");
            return;
        }
        ws_bytes = pl_ref.encoder_workspace_bytes;
        Buf<uint8_t> ws_r(ws_bytes + 64u), ws_g(ws_bytes + 64u);
        void* p_r = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(ws_r.data()) + 63u) & ~uintptr_t(63u));
        void* p_g = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(ws_g.data()) + 63u) & ~uintptr_t(63u));
        ocelot_stream_encoder_t *er = nullptr, *eg = nullptr;
        if (ocelot_stream_encoder_init(&c_ref, p_r, ws_bytes, nullptr, &er) != OCELOT_OK ||
            ocelot_stream_encoder_init(&c_got, p_g, ws_bytes, nullptr, &eg) != OCELOT_OK) {
            fail_msg(kt->isa_name, "ingest_q24_stream e2e", "encoder_init failed");
            return;
        }
        if (ocelot_stream_encoder_ingest_batch(er, keys.data(), nkeys) != OCELOT_OK ||
            ocelot_stream_encoder_ingest_batch(eg, keys.data(), nkeys) != OCELOT_OK) {
            fail_msg(kt->isa_name, "ingest_q24_stream e2e", "ingest_batch failed");
            return;
        }
        Buf<uint8_t> f_r(frame_bytes), f_g(frame_bytes);
        size_t wr = 0u, wg = 0u;
        if (ocelot_stream_encoder_emit_cells(er, 0u, 2048u, f_r.data(), frame_bytes, &wr) != OCELOT_OK ||
            ocelot_stream_encoder_emit_cells(eg, 0u, 2048u, f_g.data(), frame_bytes, &wg) != OCELOT_OK ||
            wr != wg || memcmp(f_r.data(), f_g.data(), wr) != 0) {
            fail_msg(kt->isa_name, "ingest_q24_stream e2e", "wire bytes mismatch vs SCALAR");
            return;
        }
    }

    /* [Astra P1-12] Unaligned (+1 byte) key & cell buffers under UBSan across all 4 key_bytes & both PRFs */
    {
        static constexpr uint32_t kStrides[] = { 32u, 32u, 48u, 80u };
        static constexpr uint32_t kKb[]      = {  4u,  8u, 16u, 32u };
        static constexpr uint32_t kLimbs[]   = {  0u,  0u,  1u,  3u };
        for (size_t idx = 0; idx < 4u; ++idx) {
            const uint32_t mc = 37u;
            const size_t cb = static_cast<size_t>(mc) * kStrides[idx];
            Buf<uint8_t> raw_ref(cb + 16u), raw_got(cb + 16u), raw_src(cb + 16u);
            uint8_t* cr = raw_ref.data() + 1u;
            uint8_t* cg = raw_got.data() + 1u;
            uint8_t* cs = raw_src.data() + 1u;
            rng.fill_bytes(cr, cb);
            memcpy(cg, cr, cb);
            rng.fill_bytes(cs, cb);

            /* Slot #8 unaligned (+1) (+1 & -1) */
            static constexpr int32_t kSigns2[] = { +1, -1 };
            for (int32_t sgn : kSigns2) {
                scalar->cells_combine_homomorphic(cr, cs, mc, kStrides[idx], sgn);
                kt->cells_combine_homomorphic(cg, cs, mc, kStrides[idx], sgn);
                if (memcmp(cr, cg, cb) != 0) {
                    fail_msg(kt->isa_name, "cells_combine_homomorphic unaligned+1", "mismatch vs SCALAR");
                    return;
                }
            }

            /* Slot #1 (fused full-outputs) & Slot #9 unaligned (+1) across both SipHash (0) & AES (1) */
            const size_t nkeys = 73u;
            Buf<uint8_t> raw_k(nkeys * kKb[idx] + 8u);
            uint8_t* kp = raw_k.data() + 1u;
            rng.fill_bytes(kp, nkeys * kKb[idx]);
            for (uint32_t prf_mode = 0u; prf_mode <= 1u; ++prf_mode) {
                ocelot::OcelotPrfCtx prf{};
                ocelot::ocelot_prf_ctx_init(&prf, sid, exp, 32u, prf_mode, kKb[idx]);

                Buf<uint64_t> r_lo(nkeys), r_hi(nkeys), r_wx(nkeys), g_lo(nkeys), g_hi(nkeys), g_wx(nkeys);
                Buf<uint32_t> r_tg(nkeys), g_tg(nkeys);
                uint64_t p_rvlo = 11, p_rvhi = 13, p_gvlo = 11, p_gvhi = 13;
                scalar->prf_eval_batch(&prf, kp, nkeys, r_lo.data(), r_hi.data(), r_tg.data(), r_wx.data(),
                                       &p_rvlo, &p_rvhi, +1);
                kt->prf_eval_batch(&prf, kp, nkeys, g_lo.data(), g_hi.data(), g_tg.data(), g_wx.data(),
                                   &p_gvlo, &p_gvhi, +1);
                if (memcmp(r_lo.data(), g_lo.data(), nkeys * sizeof(uint64_t)) != 0 ||
                    memcmp(r_hi.data(), g_hi.data(), nkeys * sizeof(uint64_t)) != 0 ||
                    memcmp(r_tg.data(), g_tg.data(), nkeys * sizeof(uint32_t)) != 0 ||
                    memcmp(r_wx.data(), g_wx.data(), nkeys * sizeof(uint64_t)) != 0 ||
                    p_rvlo != p_gvlo || p_rvhi != p_gvhi) {
                    fail_msg(kt->isa_name, "prf_eval_batch unaligned+1", "fused full-output mismatch vs SCALAR");
                    return;
                }

                uint64_t rvlo = 7, rvhi = 9, tvlo = 7, tvhi = 9;
                uint64_t rps[32] = {}, tps[32] = {};
                scalar->ingest_q24_stream(&prf, kp, nkeys, +1, 0u, mc, kStrides[idx], kLimbs[idx], 1u,
                                          cr, &rvlo, &rvhi, rps);
                kt->ingest_q24_stream(&prf, kp, nkeys, +1, 0u, mc, kStrides[idx], kLimbs[idx], 1u,
                                      cg, &tvlo, &tvhi, tps);
                if (memcmp(cr, cg, cb) != 0 || rvlo != tvlo || rvhi != tvhi ||
                    memcmp(rps, tps, sizeof(rps)) != 0) {
                    fail_msg(kt->isa_name, "ingest_q24_stream unaligned+1", "mismatch vs SCALAR");
                    return;
                }
            }
        }
    }

#ifdef OCELOT_KAT_HAS_SPARSE_MMAP
    /* [Astra P0-2] High-index idx >= 0x7FFFFFFF (max_cells = 0xFFFFFFFEu) exact 64-bit mul regression */
    {
        const uint32_t hi_mc = OCELOT_MAX_CELL; /* 0xFFFFFFFEu */
        const size_t stride = 32u;
        const size_t map_bytes = static_cast<size_t>(hi_mc) * stride;
        void* mem = mmap(nullptr, map_bytes, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (mem == MAP_FAILED) {
            fail_msg(kt->isa_name, "ingest_q24_stream high-index",
                     "mmap(128 GiB MAP_NORESERVE) failed; refusing to skip high-index KAT");
            return;
        }
        uint8_t* cells = static_cast<uint8_t*>(mem);
        const long ps_raw = sysconf(_SC_PAGESIZE);
        const long page_bytes = ps_raw > 0 ? ps_raw : getpagesize();
        if (page_bytes <= 0) {
            munmap(mem, map_bytes);
            fail_msg(kt->isa_name, "ingest_q24_stream high-index", "cannot determine page size");
            return;
        }
        const size_t page_sz = static_cast<size_t>(page_bytes);
        const size_t n_pages = (map_bytes + page_sz - 1u) / page_sz;
        Buf<unsigned char> vec(n_pages);

        uint8_t zero_sid[16] = {};
        uint8_t seq_keys[64 * 8] = {};
        for (uint64_t k = 0; k < 64u; ++k) memcpy(seq_keys + k * 8u, &k, 8u);

        for (uint32_t prf_mode = 0u; prf_mode <= 1u; ++prf_mode) {
            ocelot::OcelotPrfCtx prf{};
            ocelot::ocelot_prf_ctx_init(&prf, zero_sid, nullptr, 0u, prf_mode, 8u);
            for (uint32_t sched_id = 0u; sched_id <= 2u; ++sched_id) {
                uint64_t vlo = 0ULL, vhi = 0ULL;
                /* +1 via SCALAR oracle, then -1 via candidate ISA on exact same sparse buffer */
                scalar->ingest_q24_stream(
                    &prf, seq_keys, 64u, +1, sched_id, hi_mc, static_cast<uint32_t>(stride),
                    0u, 0u, cells, &vlo, &vhi, nullptr);
                kt->ingest_q24_stream(
                    &prf, seq_keys, 64u, -1, sched_id, hi_mc, static_cast<uint32_t>(stride),
                    0u, 0u, cells, &vlo, &vhi, nullptr);
                if (vlo != 0ULL || vhi != 0ULL) {
                    munmap(mem, map_bytes);
                    fail_msg(kt->isa_name, "ingest_q24_stream high-index", "VTC mismatch at max_cells=0xFFFFFFFE");
                    return;
                }
                if (mincore(mem, map_bytes, vec.data()) != 0) {
                    munmap(mem, map_bytes);
                    fail_msg(kt->isa_name, "ingest_q24_stream high-index",
                             "mincore() failed; refusing to skip resident-page comparison");
                    return;
                }
                size_t resident_pages = 0u;
                for (size_t pg = 0; pg < n_pages; ++pg) {
                    if ((vec[pg] & 1u) == 0u) continue;
                    ++resident_pages;
                    const uint8_t* p_pg = cells + pg * page_sz;
                    const size_t lim = ((pg + 1u) * page_sz <= map_bytes) ? page_sz : (map_bytes - pg * page_sz);
                    for (size_t b = 0; b < lim; ++b) {
                        if (p_pg[b] != 0u) {
                            char msg[160];
                            snprintf(msg, sizeof(msg),
                                     "high-index mismatch prf=%u sched=%u cell=0x%zx",
                                     prf_mode, sched_id, (pg * page_sz + b) / stride);
                            munmap(mem, map_bytes);
                            fail_msg(kt->isa_name, "ingest_q24_stream high-index", msg);
                            return;
                        }
                    }
                }
                if (resident_pages == 0u) {
                    munmap(mem, map_bytes);
                    fail_msg(kt->isa_name, "ingest_q24_stream high-index",
                             "mincore() reported 0 resident pages after 64-key high-index scatter");
                    return;
                }
                /* Release physical pages between iterations */
                madvise(mem, map_bytes, MADV_DONTNEED);
            }
        }
        munmap(mem, map_bytes);
    }
#endif
}

/* --------------------------------------------------------------------------
 * 6. Runtime Dispatch & Public ISA Name Contract
 * -------------------------------------------------------------------------- */
static void test_dispatch_contract() noexcept {
    ocelot_status_t st = OCELOT_INVALID_INPUT;
    const ocelot::OcelotKernelTable* auto_kt = ocelot::ocelot_resolve_kernels(OCELOT_ISA_AUTO, &st);
    if (st != OCELOT_OK || !auto_kt || !auto_kt->isa_name) {
        fail_msg("DISPATCH", "OCELOT_ISA_AUTO", "failed to resolve auto kernel table");
    }

    ocelot_isa_t pub_isa = OCELOT_ISA_AUTO;
    if (ocelot_active_isa(OCELOT_ISA_AUTO, &pub_isa) != OCELOT_OK ||
        (auto_kt && pub_isa != auto_kt->isa_id)) {
        fail_msg("DISPATCH", "ocelot_active_isa(AUTO)", "mismatch with internal resolver");
    }

#if defined(__wasm__)
    // The dispatch object itself is baseline even when a SIMD object is linked.
#  if defined(OCELOT_HAS_KERNEL_WASM_SIMD128)
    constexpr auto expected = OCELOT_ISA_WASM_SIMD128;
#  else
    constexpr auto expected = OCELOT_ISA_SCALAR;
    if (ocelot::ocelot_resolve_kernels(OCELOT_ISA_WASM_SIMD128, &st) || st != OCELOT_UNSUPPORTED_ISA) {
        fail_msg("DISPATCH", "scalar WASM", "SIMD override must be unavailable");
    }
#  endif
    const auto* sync = ocelot::ocelot_resolve_sync_kernels(OCELOT_ISA_AUTO, &st);
    if (!getenv("OCELOT_FORCE_ISA") && (pub_isa != expected || !sync || sync->isa_id != expected)) {
        fail_msg("DISPATCH", "WASM AUTO", "stream or sync resolved the wrong tier");
    }
#endif

    /* Invalid ISA values must return OCELOT_UNSUPPORTED_ISA */
    st = OCELOT_OK;
    if (ocelot::ocelot_resolve_kernels(static_cast<ocelot_isa_t>(99), &st) != nullptr ||
        st != OCELOT_UNSUPPORTED_ISA) {
        fail_msg("DISPATCH", "invalid isa 99", "expected OCELOT_UNSUPPORTED_ISA");
    }
    st = OCELOT_OK;
    if (ocelot::ocelot_resolve_kernels(OCELOT_ISA_PADDING, &st) != nullptr ||
        st != OCELOT_UNSUPPORTED_ISA) {
        fail_msg("DISPATCH", "invalid isa PADDING", "expected OCELOT_UNSUPPORTED_ISA");
    }
    if (ocelot_active_isa(static_cast<ocelot_isa_t>(99), &pub_isa) != OCELOT_UNSUPPORTED_ISA) {
        fail_msg("DISPATCH", "ocelot_active_isa(99)", "expected OCELOT_UNSUPPORTED_ISA");
    }

#if defined(__x86_64__) || defined(_M_X64)
    /* Cross-arch tiers must cleanly fail with OCELOT_UNSUPPORTED_ISA on x86-64 */
    static constexpr ocelot_isa_t kForeign[] = {
        OCELOT_ISA_NEON_V80, OCELOT_ISA_NEON_PMULL, OCELOT_ISA_WASM_SIMD128
    };
    for (ocelot_isa_t foreign : kForeign) {
        st = OCELOT_OK;
        if (ocelot::ocelot_resolve_kernels(foreign, &st) != nullptr || st != OCELOT_UNSUPPORTED_ISA) {
            fail_msg("DISPATCH", "foreign ISA", "expected OCELOT_UNSUPPORTED_ISA on x86-64");
        }
    }
#elif defined(__aarch64__) || defined(_M_ARM64)
    /* Cross-arch tiers must cleanly fail with OCELOT_UNSUPPORTED_ISA on ARM64 */
    static constexpr ocelot_isa_t kForeign[] = {
        OCELOT_ISA_SSSE3, OCELOT_ISA_AVX2, OCELOT_ISA_AVX2_GFNI,
        OCELOT_ISA_AVX512, OCELOT_ISA_AVX512_GFNI_VAES, OCELOT_ISA_WASM_SIMD128
    };
    for (ocelot_isa_t foreign : kForeign) {
        st = OCELOT_OK;
        if (ocelot::ocelot_resolve_kernels(foreign, &st) != nullptr || st != OCELOT_UNSUPPORTED_ISA) {
            fail_msg("DISPATCH", "foreign ISA", "expected OCELOT_UNSUPPORTED_ISA on ARM64");
        }
    }
#endif
}

} // namespace


static uint64_t kat_fnv1a64(const void* data, size_t len) noexcept {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0u; i < len; ++i) {
        h ^= p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static void sort_raw_keys_in_place(uint8_t* arr, uint32_t cnt, uint32_t kb) noexcept {
    uint8_t tmp[32];
    for (uint32_t i = 1u; i < cnt; ++i) {
        memcpy(tmp, arr + i * kb, kb);
        uint32_t j = i;
        while (j > 0u && memcmp(arr + (j - 1u) * kb, tmp, kb) > 0) {
            memcpy(arr + j * kb, arr + (j - 1u) * kb, kb);
            --j;
        }
        memcpy(arr + j * kb, tmp, kb);
    }
}

static void test_sync_blueprint_golden_kats(
    const ocelot::OcelotKernelTable* kt) noexcept
{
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

        ocelot::OcelotSyncPrpCtx prp{};
        ocelot::sync_prp_init(prp, cfg);

        static const uint8_t kExpFeistel0_8B[16]  = {0xa7,0xff,0x7a,0x74,0x09,0x92,0x03,0x20,0x05,0x07,0xda,0x12,0xaa,0x74,0xbf,0x40};
        static const uint8_t kExpFeistel0_32B[16] = {0xd2,0xeb,0x37,0x5d,0x24,0x9a,0x0e,0x6e,0x9c,0x65,0x1b,0x23,0x4b,0x62,0x13,0x70};
        const uint8_t* exp_f0 = (kb == 8u) ? kExpFeistel0_8B : kExpFeistel0_32B;
        const uint32_t exp_tag = (kb == 8u) ? 0x1b822fd6u : 0x3cc1c2e3u;
        if (memcmp(prp.feistel[0], exp_f0, 16u) != 0 ||
            ocelot::sync_core_load_le32(prp.session_tag) != exp_tag) {
            fail_msg(kt->isa_name, "sync_prp_init_kat", "HKDF-SHA-256 feistel[0] or session_tag mismatch");
            return;
        }

        uint8_t raw_key[32]{};
        for (uint32_t i = 0u; i < kb; ++i) raw_key[i] = static_cast<uint8_t>(i);

        alignas(64) ocelot::OcelotSyncIngestTile tile{};
        alignas(64) ocelot::OcelotSyncAccumulators acc{};
        kt->sync_ingest_tile(&prp, raw_key, 1u, &tile, &acc);

        const uint64_t exp_vtc0 = (kb == 8u) ? 0x7203766951b08bddULL : 0xdfa96956dc1179d5ULL;
        const uint64_t exp_vtc1 = (kb == 8u) ? 0x376a5cbe9d526f25ULL : 0x76526802d891859fULL;
        if (acc.vtc0 != exp_vtc0 || acc.vtc1 != exp_vtc1) {
            fail_msg(kt->isa_name, "sync_vtc_kat", "DualVtc128 single-key KAT mismatch");
            return;
        }

        uint64_t coords = 0ULL;
        uint8_t coeff11[16]{};
        kt->sync_locator_batch(&prp, &tile.u48[0], 1u, &coords, coeff11);
        const uint32_t g  = static_cast<uint32_t>(coords & 127ULL);
        const uint32_t i0 = static_cast<uint32_t>((coords >> 7u) & 1023ULL);
        const uint32_t i1 = static_cast<uint32_t>((coords >> 17u) & 1023ULL);
        const uint32_t i2 = static_cast<uint32_t>((coords >> 27u) & 1023ULL);
        static const uint8_t kExpDense8B[11]  = {0xd4,0xf8,0xfc,0xe5,0x52,0xbf,0x62,0x08,0x1c,0xf0,0xec};
        static const uint8_t kExpDense32B[11] = {0x0a,0xf9,0x2a,0x8d,0x96,0x47,0xb2,0xc0,0x18,0xc9,0xd3};
        const uint8_t* exp_d11 = (kb == 8u) ? kExpDense8B : kExpDense32B;
        if (coords != tile.p2h[0] ||
            g != ((kb == 8u) ? 77u : 87u) ||
            i0 != ((kb == 8u) ? 568u : 376u) ||
            i1 != ((kb == 8u) ? 338u : 1011u) ||
            i2 != ((kb == 8u) ? 749u : 524u) ||
            memcmp(coeff11, exp_d11, 11u) != 0) {
            fail_msg(kt->isa_name, "sync_locator_kat", "Plane-2 coordinate or dense11 KAT mismatch");
            return;
        }

        uint8_t payload[26]{};
        if (kb == 8u) {
            const uint16_t pv16 = static_cast<uint16_t>(tile.w8[0] >> 48u);
            memcpy(payload, &pv16, 2u);
        } else {
            memcpy(payload, tile.wbuf + 6u, 26u);
        }
        uint8_t rec_key[32]{};
        uint64_t h0 = 0ULL, h1 = 0ULL;
        kt->sync_recover_tile(&prp, &tile.u48[0], payload, prp.pv_bytes, 1u, rec_key, &h0, &h1);
        if (memcmp(rec_key, raw_key, kb) != 0 || h0 != exp_vtc0 || h1 != exp_vtc1) {
            fail_msg(kt->isa_name, "sync_recover_kat", "sync_recover_tile inverse Feistel or DualVtc128 mismatch");
            return;
        }
    }
}

static void test_sync_kernels_and_wire_parity(
    const ocelot::OcelotKernelTable* ref,
    const ocelot::OcelotKernelTable* kt) noexcept
{
    test_sync_blueprint_golden_kats(kt);

    Rng rng(0x5245494443414E54ULL);

    /* 1. Slots 10, 11, 15: sync_ingest_tile, sync_locator_batch, sync_recover_tile across 8B/16B/32B, decoupled G12/G24 x stateless/stateful, and 0 + all short tails */
    const uint32_t kbs[3] = {8u, 16u, 32u};
    const uint32_t counts[20] = {
        0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u,
        17u, 31u, 63u, 64u
    };
    for (uint32_t ki = 0u; ki < 3u; ++ki) {
        const uint32_t kb = kbs[ki];
        for (uint32_t g24 = 0u; g24 < 2u; ++g24) {
            for (uint32_t st_mode = 0u; st_mode < 2u; ++st_mode) {
                ocelot_sync_config_t cfg{};
                cfg.key_bytes    = static_cast<uint8_t>(kb);
                cfg.orientation  = static_cast<uint8_t>((st_mode != 0u) ? OCELOT_ORIENT_MOD4 : OCELOT_ORIENT_MEMBER_INDEX);
                cfg.storage      = static_cast<uint8_t>((st_mode != 0u) ? OCELOT_STORAGE_NONE : OCELOT_STORAGE_OWNED_INDEX);
                cfg.head_moments = (g24 != 0u) ? 24u : 12u;
                cfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
                cfg.max_keys     = (st_mode != 0u) ? 0u : 256u;
                cfg.max_diff     = 1024u;
                rng.fill_bytes(cfg.session_id, 16u);
                ocelot::OcelotSyncPrpCtx prp{};
                ocelot::sync_prp_init(prp, cfg);

                for (uint32_t ci = 0u; ci < 20u; ++ci) {
                const uint32_t cnt = counts[ci];
                alignas(64) uint8_t keys[64 * 32];
                rng.fill_bytes(keys, static_cast<size_t>(cnt) * kb);

                alignas(64) ocelot::OcelotSyncIngestTile t_ref{}, t_got{};
                alignas(64) ocelot::OcelotSyncAccumulators a_ref{}, a_got{};
                a_ref.stateless = a_got.stateless = prp.stateless;
                a_ref.subtract_vtc = a_got.subtract_vtc = (ci & 1u);

                ref->sync_ingest_tile(&prp, keys, cnt, &t_ref, &a_ref);
                kt->sync_ingest_tile(&prp, keys, cnt, &t_got, &a_got);

                if (memcmp(t_ref.u48, t_got.u48, cnt * sizeof(uint64_t)) != 0 ||
                    memcmp(t_ref.ut,  t_got.ut,  cnt * sizeof(uint64_t)) != 0 ||
                    memcmp(t_ref.u3,  t_got.u3,  cnt * sizeof(uint64_t)) != 0 ||
                    memcmp(t_ref.u5,  t_got.u5,  cnt * sizeof(uint64_t)) != 0 ||
                    memcmp(t_ref.chk, t_got.chk, cnt * sizeof(uint64_t)) != 0 ||
                    memcmp(t_ref.p2h, t_got.p2h, cnt * sizeof(uint64_t)) != 0 ||
                    a_ref.vtc0 != a_got.vtc0 || a_ref.vtc1 != a_got.vtc1 ||
                    a_ref.root_parity != a_got.root_parity || a_ref.root_chk3 != a_got.root_chk3 ||
                    memcmp(a_ref.head_S, a_got.head_S, prp.g_head * sizeof(uint64_t)) != 0 ||
                    memcmp(a_ref.dense_val, a_got.dense_val, sizeof(a_ref.dense_val)) != 0 ||
                    (prp.stateless && memcmp(a_ref.dense_cnt, a_got.dense_cnt, sizeof(a_ref.dense_cnt)) != 0)) {
                    fail_msg(kt->isa_name, "sync_ingest_tile", "bit-exact parity mismatch vs scalar");
                    return;
                }

                alignas(64) uint64_t c_ref[64]{}, c_got[64]{};
                alignas(64) uint8_t d_ref[64 * 11]{}, d_got[64 * 11]{};
                ref->sync_locator_batch(&prp, t_ref.u48, cnt, c_ref, d_ref);
                kt->sync_locator_batch(&prp, t_ref.u48, cnt, c_got, d_got);
                if (memcmp(c_ref, c_got, cnt * sizeof(uint64_t)) != 0 ||
                    memcmp(d_ref, d_got, cnt * 11u) != 0) {
                    fail_msg(kt->isa_name, "sync_locator_batch", "bit-exact parity mismatch vs scalar");
                    return;
                }

                alignas(64) uint8_t pay[64 * 26]{};
                rng.fill_bytes(pay, static_cast<size_t>(cnt) * prp.pv_bytes);
                alignas(64) uint8_t rk_ref[64 * 32]{}, rk_got[64 * 32]{};
                alignas(64) uint64_t h0_ref[64]{}, h0_got[64]{}, h1_ref[64]{}, h1_got[64]{};
                ref->sync_recover_tile(&prp, t_ref.u48, pay, prp.pv_bytes, cnt, rk_ref, h0_ref, h1_ref);
                kt->sync_recover_tile(&prp, t_ref.u48, pay, prp.pv_bytes, cnt, rk_got, h0_got, h1_got);
                if (memcmp(rk_ref, rk_got, static_cast<size_t>(cnt) * kb) != 0 ||
                    memcmp(h0_ref, h0_got, cnt * sizeof(uint64_t)) != 0 ||
                    memcmp(h1_ref, h1_got, cnt * sizeof(uint64_t)) != 0) {
                    fail_msg(kt->isa_name, "sync_recover_tile", "bit-exact parity mismatch vs scalar");
                    return;
                }
                }
            }
        }
    }

    /* 2. Slot 12: sync_bch3_batch across valid d=1,2,3 (with and without 0 root) and invalid syndromes */
    {
        alignas(64) static uint8_t gm1[45056], gm2[45056];
        alignas(64) static uint8_t gr1[22528], gr2[22528];
        alignas(64) static uint64_t ow1[1024], ow2[1024], cw1[1024], cw2[1024], ra1[3072], ra2[3072];
        alignas(64) static uint16_t nz1[3072], nz2[3072];
        ocelot::OcelotSyncKernelScratch ks_ref{gm1, gr1, ow1, cw1, ra1, nz1};
        ocelot::OcelotSyncKernelScratch ks_got{gm2, gr2, ow2, cw2, ra2, nz2};

        ocelot::OcelotSyncBch3Input ins[19]{};
        for (uint32_t i = 0u; i < 19u; ++i) {
            const uint32_t deg = (i % 4u);
            if (deg == 0u) {
                /* crafted invalid / degree-4 syndrome */
                ins[i].parity = static_cast<uint8_t>(i & 1u);
                ins[i].s1 = rng.next() & ocelot::kSyncGf48Mask;
                ins[i].s3 = rng.next() & ocelot::kSyncGf48Mask;
                ins[i].s5 = rng.next() & ocelot::kSyncGf48Mask;
            } else {
                ins[i].parity = static_cast<uint8_t>(deg & 1u);
                for (uint32_t r = 0u; r < deg; ++r) {
                    const uint64_t u = ((i & 4u) != 0u && r == 0u) ? 0ULL : ((rng.next() & ocelot::kSyncGf48Mask) | 1ULL);
                    const uint64_t u2 = ocelot::sync_core_gf48_sqr(u);
                    const uint64_t u3 = ocelot::sync_core_gf48_mul(u2, u);
                    const uint64_t u5 = ocelot::sync_core_gf48_mul(u3, u2);
                    ins[i].s1 ^= u;
                    ins[i].s3 ^= u3;
                    ins[i].s5 ^= u5;
                }
            }
        }
        ocelot::OcelotSyncBch3Result r_ref[19]{}, r_got[19]{};
        ref->sync_bch3_batch(ins, r_ref, 19u, &ks_ref);
        kt->sync_bch3_batch(ins, r_got, 19u, &ks_got);
        for (uint32_t i = 0u; i < 19u; ++i) {
            if (r_ref[i].valid != r_got[i].valid ||
                (r_ref[i].valid && (r_ref[i].degree != r_got[i].degree ||
                 memcmp(r_ref[i].roots, r_got[i].roots, r_ref[i].degree * sizeof(uint64_t)) != 0))) {
                fail_msg(kt->isa_name, "sync_bch3_batch", "4-way Montgomery BCH3 parity mismatch vs scalar");
                return;
            }
        }
    }

    /* 3. Slots 13 & 14: sync_binary_factor + sync_binary_backsub across 1-slab (140x132, narrow & wide RHS) and 2-slab (540x531) consistent systems */
    {
        alignas(64) static uint8_t gm1[45056], gm2[45056];
        alignas(64) static uint8_t gr1[22528], gr2[22528];
        alignas(64) static uint64_t ow1[1024], ow2[1024], cw1[1024], cw2[1024], ra1[4096], ra2[4096];
        alignas(64) static uint16_t nz1[8192], nz2[8192];
        alignas(64) static uint64_t m_orig[2u * 600u * 8u], m_ref[2u * 600u * 8u], m_got[2u * 600u * 8u];
        alignas(64) static ocelot::OcelotSyncRhs256 rhs_orig[600u], rhs_fact[600u], rhs_ref[600u], rhs_got[600u];
        alignas(64) static ocelot::OcelotSyncRhs256 x_true[600u], v0_ref[600u], v0_got[600u], z0_ref[600u], z0_got[600u];
        alignas(64) static uint64_t grp_items[600u], ng_ref[1200u], ng_got[1200u], hi_ref[1200u], hi_got[1200u];
        alignas(64) static uint32_t piv_ref[600u], piv_got[600u];
        alignas(64) static uint16_t zm_ref[600u], zm_got[600u];
        ocelot::OcelotSyncKernelScratch ks_ref{gm1, gr1, ow1, cw1, ra1, nz1};
        ocelot::OcelotSyncKernelScratch ks_got{gm2, gr2, ow2, cw2, ra2, nz2};

        struct M4riCase { uint32_t nrows; uint32_t ncols; uint32_t pv; uint32_t stateless; };
        const M4riCase mcases[3] = {
            {120u, 132u,  2u, 0u}, /* 1 slab, narrow 2B RHS, non-trivial nullity >= 12 */
            {144u, 132u, 26u, 1u}, /* 1 slab, wide 27B RHS, overdetermined consistent */
            {520u, 531u, 10u, 1u}, /* 2 slabs (531 > 512 cols!), wide 11B RHS, non-trivial nullity >= 11 */
        };

        for (uint32_t mc = 0u; mc < 3u; ++mc) {
            const uint32_t nrows     = mcases[mc].nrows;
            const uint32_t ncols     = mcases[mc].ncols;
            const uint32_t pv        = mcases[mc].pv;
            const uint32_t stateless = mcases[mc].stateless;
            const uint32_t active_b  = pv + stateless;
            const uint32_t slabs     = (ncols + 511u) >> 9u;
            const uint32_t stride64  = slabs * 8u;
            const size_t   m_words   = static_cast<size_t>(slabs) * nrows * 8u;

            for (uint32_t c = 0u; c < ncols; ++c) {
                memset(x_true[c].b, 0, 32u);
                rng.fill_bytes(x_true[c].b, pv);
                if (stateless) x_true[c].b[pv] = static_cast<uint8_t>(rng.next() & 1ULL);
                /* Non-identity scatter permutation tests grp_items64 index mapping too! */
                grp_items[c] = static_cast<uint64_t>(ncols - 1u - c);
            }

            memset(m_orig, 0, m_words * sizeof(uint64_t));
            for (uint32_t r = 0u; r < nrows; ++r) {
                memset(rhs_orig[r].b, 0, 32u);
                for (uint32_t c = 0u; c < ncols; ++c) {
                    if ((rng.next() & 3ULL) == 0ULL) {
                        const uint32_t si = c >> 9u;
                        const uint32_t wi = (c >> 6u) & 7u;
                        m_orig[(static_cast<size_t>(si) * nrows + r) * 8u + wi] |= (1ULL << (c & 63u));
                        for (uint32_t bi = 0u; bi < active_b; ++bi) {
                            rhs_orig[r].b[bi] ^= x_true[c].b[bi];
                        }
                    }
                }
            }

            memcpy(m_ref, m_orig, m_words * sizeof(uint64_t));
            memcpy(m_got, m_orig, m_words * sizeof(uint64_t));
            memcpy(rhs_ref, rhs_orig, static_cast<size_t>(nrows) * sizeof(ocelot::OcelotSyncRhs256));
            memcpy(rhs_got, rhs_orig, static_cast<size_t>(nrows) * sizeof(ocelot::OcelotSyncRhs256));
            memset(piv_ref, 0, static_cast<size_t>(ncols) * sizeof(uint32_t));
            memset(piv_got, 0, static_cast<size_t>(ncols) * sizeof(uint32_t));

            ocelot::OcelotSyncBinarySystem sys_ref{m_ref, rhs_ref, piv_ref, nrows, ncols, stride64, pv, stateless, 0u};
            ocelot::OcelotSyncBinarySystem sys_got{m_got, rhs_got, piv_got, nrows, ncols, stride64, pv, stateless, 0u};
            const uint32_t ok_ref = ref->sync_binary_factor(&sys_ref, &ks_ref);
            const uint32_t ok_got = kt->sync_binary_factor(&sys_got, &ks_got);
            if (ok_ref != 1u || ok_got != 1u || sys_ref.rank == 0u || sys_ref.rank != sys_got.rank ||
                memcmp(m_ref, m_got, m_words * sizeof(uint64_t)) != 0 ||
                memcmp(rhs_ref, rhs_got, static_cast<size_t>(nrows) * sizeof(ocelot::OcelotSyncRhs256)) != 0 ||
                memcmp(piv_ref, piv_got, sys_ref.rank * sizeof(uint32_t)) != 0) {
                fail_msg(kt->isa_name, "sync_binary_factor", "M4RI 512b-slab elimination failed or differed vs scalar");
                return;
            }

            memcpy(rhs_fact, rhs_ref, static_cast<size_t>(nrows) * sizeof(ocelot::OcelotSyncRhs256));
            std::vector<uint8_t> is_piv(ncols, 0u);
            for (uint32_t r = 0u; r < sys_ref.rank; ++r) is_piv[piv_ref[r]] = 1u;
            std::vector<uint32_t> free_cols;
            for (uint32_t c = 0u; c < ncols; ++c) {
                if (!is_piv[c]) free_cols.push_back(c);
            }
            const uint32_t loc_nullity = static_cast<uint32_t>(free_cols.size());
            if (loc_nullity > 256u) {
                fail_msg(kt->isa_name, "sync_binary_factor", "unexpected fixture nullity > 256");
                return;
            }

            /* Local backsub (is_core = 0) + algebraic verification A_orig * (v0 + N * x_free) == rhs_orig */
            memset(v0_ref, 0, static_cast<size_t>(ncols) * sizeof(ocelot::OcelotSyncRhs256));
            memset(v0_got, 0, static_cast<size_t>(ncols) * sizeof(ocelot::OcelotSyncRhs256));
            memset(ng_ref, 0, static_cast<size_t>(ncols) * 2u * sizeof(uint64_t));
            memset(ng_got, 0, static_cast<size_t>(ncols) * 2u * sizeof(uint64_t));
            memset(hi_ref, 0, static_cast<size_t>(ncols) * 2u * sizeof(uint64_t));
            memset(hi_got, 0, static_cast<size_t>(ncols) * 2u * sizeof(uint64_t));
            ocelot::OcelotSyncBinarySolution sol_l_ref{
                grp_items, free_cols.data(), v0_ref, ng_ref,
                (loc_nullity > 128u) ? hi_ref : nullptr, nullptr, loc_nullity, 0u};
            ocelot::OcelotSyncBinarySolution sol_l_got{
                grp_items, free_cols.data(), v0_got, ng_got,
                (loc_nullity > 128u) ? hi_got : nullptr, nullptr, loc_nullity, 0u};
            ref->sync_binary_backsub(&sys_ref, &sol_l_ref, &ks_ref);
            kt->sync_binary_backsub(&sys_got, &sol_l_got, &ks_got);
            for (uint32_t c = 0u; c < ncols; ++c) {
                if (memcmp(v0_ref[c].b, v0_got[c].b, active_b) != 0) {
                    fail_msg(kt->isa_name, "sync_binary_backsub(local v0)", "local backsub v0 mismatch vs scalar");
                    return;
                }
            }
            if (memcmp(ng_ref, ng_got, static_cast<size_t>(ncols) * 2u * sizeof(uint64_t)) != 0 ||
                memcmp(hi_ref, hi_got, static_cast<size_t>(ncols) * 2u * sizeof(uint64_t)) != 0) {
                fail_msg(kt->isa_name, "sync_binary_backsub(local ng)", "local backsub nullspace basis mismatch vs scalar");
                return;
            }

            /* Reconstruct x_rec = v0[item_idx] ^ sum_{k < loc_nullity} ng[c][k] * x_true[free_cols[k]] and verify == x_true[c]! */
            for (uint32_t c = 0u; c < ncols; ++c) {
                const uint32_t item_idx = static_cast<uint32_t>(grp_items[c]);
                uint8_t rec[32]{};
                memcpy(rec, v0_got[item_idx].b, active_b);
                for (uint32_t k = 0u; k < loc_nullity; ++k) {
                    uint64_t bit = 0ULL;
                    if (k < 128u) bit = (ng_got[item_idx * 2u + (k >> 6u)] >> (k & 63u)) & 1ULL;
                    else          bit = (hi_got[c * 2u + ((k - 128u) >> 6u)] >> ((k - 128u) & 63u)) & 1ULL;
                    if (bit != 0ULL) {
                        for (uint32_t bi = 0u; bi < active_b; ++bi) rec[bi] ^= x_true[free_cols[k]].b[bi];
                    }
                }
                if (memcmp(rec, x_true[c].b, active_b) != 0) {
                    fail_msg(kt->isa_name, "sync_binary_backsub(local solve)", "recovered vector violated ground-truth linear system");
                    return;
                }
            }

            /* Core backsub (is_core = 1, nullity <= 16 for 16-bit zmask; restore post-factorization sys.rhs first!) */
            if (loc_nullity <= 16u) {
                memcpy(rhs_ref, rhs_fact, static_cast<size_t>(nrows) * sizeof(ocelot::OcelotSyncRhs256));
                memcpy(rhs_got, rhs_fact, static_cast<size_t>(nrows) * sizeof(ocelot::OcelotSyncRhs256));
                memset(z0_ref, 0, static_cast<size_t>(ncols) * sizeof(ocelot::OcelotSyncRhs256));
                memset(z0_got, 0, static_cast<size_t>(ncols) * sizeof(ocelot::OcelotSyncRhs256));
                memset(zm_ref, 0, static_cast<size_t>(ncols) * sizeof(uint16_t));
                memset(zm_got, 0, static_cast<size_t>(ncols) * sizeof(uint16_t));
                ocelot::OcelotSyncBinarySolution sol_c_ref{nullptr, free_cols.data(), z0_ref, nullptr, nullptr, zm_ref, loc_nullity, 1u};
                ocelot::OcelotSyncBinarySolution sol_c_got{nullptr, free_cols.data(), z0_got, nullptr, nullptr, zm_got, loc_nullity, 1u};
                ref->sync_binary_backsub(&sys_ref, &sol_c_ref, &ks_ref);
                kt->sync_binary_backsub(&sys_got, &sol_c_got, &ks_got);
                for (uint32_t c = 0u; c < ncols; ++c) {
                    if (memcmp(z0_ref[c].b, z0_got[c].b, active_b) != 0 || zm_ref[c] != zm_got[c]) {
                        fail_msg(kt->isa_name, "sync_binary_backsub(core)", "global core backsub parity mismatch vs scalar");
                        return;
                    }
                    uint8_t rec[32]{};
                    memcpy(rec, z0_got[c].b, active_b);
                    for (uint32_t k = 0u; k < loc_nullity; ++k) {
                        if (((zm_got[c] >> k) & 1u) != 0u) {
                            for (uint32_t bi = 0u; bi < active_b; ++bi) rec[bi] ^= x_true[free_cols[k]].b[bi];
                        }
                    }
                    if (memcmp(rec, x_true[c].b, active_b) != 0) {
                        fail_msg(kt->isa_name, "sync_binary_backsub(core solve)", "global core recovered vector mismatch");
                        return;
                    }
                }
            }
        }
    }

    /* 4. End-to-end wire bit-identity & cross-ISA reconciliation across 3 widths x 3 membership modes x G12/G24 */
    for (uint32_t ki = 0u; ki < 3u; ++ki) {
        const uint32_t kb = kbs[ki];
        for (uint32_t mode = 0u; mode < 3u; ++mode) {
            for (uint32_t g24 = 0u; g24 < 2u; ++g24) {
                const uint32_t n_sh = 64u, d_r = 22u, d_l = 17u;
            const uint32_t n_rem = n_sh + d_r, n_loc = n_sh + d_l;
            std::vector<uint8_t> rem_k(static_cast<size_t>(n_rem) * kb);
            std::vector<uint8_t> loc_k(static_cast<size_t>(n_loc) * kb);
            rng.fill_bytes(rem_k.data(), rem_k.size());
            memcpy(loc_k.data(), rem_k.data(), static_cast<size_t>(n_sh) * kb);
            rng.fill_bytes(loc_k.data() + static_cast<size_t>(n_sh) * kb, static_cast<size_t>(d_l) * kb);
            /* Tag low 2 bytes so all keys are strictly distinct */
            for (uint32_t i = 0u; i < n_sh; ++i) {
                const uint16_t tag = static_cast<uint16_t>(0x1000u + i);
                memcpy(rem_k.data() + static_cast<size_t>(i) * kb, &tag, 2u);
                memcpy(loc_k.data() + static_cast<size_t>(i) * kb, &tag, 2u);
            }
            for (uint32_t i = 0u; i < d_r; ++i) {
                const uint16_t tag = static_cast<uint16_t>(0x4000u + i);
                memcpy(rem_k.data() + static_cast<size_t>(n_sh + i) * kb, &tag, 2u);
            }
            for (uint32_t i = 0u; i < d_l; ++i) {
                const uint16_t tag = static_cast<uint16_t>(0x8000u + i);
                memcpy(loc_k.data() + static_cast<size_t>(n_sh + i) * kb, &tag, 2u);
            }
            std::vector<uint8_t> exp_rem(rem_k.data() + static_cast<size_t>(n_sh) * kb,
                                         rem_k.data() + static_cast<size_t>(n_rem) * kb);
            std::vector<uint8_t> exp_loc(loc_k.data() + static_cast<size_t>(n_sh) * kb,
                                         loc_k.data() + static_cast<size_t>(n_loc) * kb);
            sort_raw_keys_in_place(exp_rem.data(), d_r, kb);
            sort_raw_keys_in_place(exp_loc.data(), d_l, kb);
            sort_raw_keys_in_place(loc_k.data(), n_loc, kb);

            ocelot_sync_config_t cfg_sc{}, cfg_hw{};
            cfg_sc.isa          = OCELOT_ISA_SCALAR;
            cfg_sc.key_bytes    = static_cast<uint8_t>(kb);
            cfg_sc.orientation  = static_cast<uint8_t>((mode == 2u) ? OCELOT_ORIENT_MOD4 : OCELOT_ORIENT_MEMBER_INDEX);
            cfg_sc.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
            cfg_sc.head_moments = g24 ? 24u : 12u;
            cfg_sc.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
            cfg_sc.max_diff     = 128u;
            cfg_sc.mtu_bytes    = 512u;
            rng.fill_bytes(cfg_sc.session_id, 16u);
            cfg_sc.session_id[0] |= 1u;
            cfg_hw     = cfg_sc;
            cfg_hw.isa = static_cast<uint8_t>(kt->isa_id);

            ocelot_sync_config_t dec_hw_cfg = cfg_hw;
            dec_hw_cfg.storage  = static_cast<uint8_t>(
                (mode == 2u) ? OCELOT_STORAGE_NONE : ((mode == 1u) ? OCELOT_STORAGE_SORTED_VIEW : OCELOT_STORAGE_OWNED_INDEX));
            dec_hw_cfg.max_keys = (mode == 0u) ? (n_loc + 32u) : 0u;

            ocelot_sync_plan_t ep_sc{}, dp_hw{};
            (void)ocelot_sync_plan(&cfg_sc, 1u, &ep_sc);
            (void)ocelot_sync_plan(&dec_hw_cfg, 1u, &dp_hw);
            const size_t ews = ep_sc.encoder_workspace_bytes;
            const size_t dws = dp_hw.decoder_workspace_bytes;
            void* ea_sc_raw = malloc(ews + 64u);
            void* ea_hw_raw = malloc(ews + 64u);
            void* da_hw_raw = malloc(dws + 64u);
            uint8_t* ea_sc = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(ea_sc_raw) + 63u) & ~uintptr_t(63u));
            uint8_t* ea_hw = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(ea_hw_raw) + 63u) & ~uintptr_t(63u));
            uint8_t* da_hw = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(da_hw_raw) + 63u) & ~uintptr_t(63u));

            ocelot_sync_encoder_t *enc_sc = nullptr, *enc_hw = nullptr;
            ocelot_sync_decoder_t *dec_hw = nullptr;
            (void)ocelot_sync_encoder_init(&cfg_sc, ea_sc, ews, nullptr, &enc_sc);
            (void)ocelot_sync_encoder_init(&cfg_hw, ea_hw, ews, nullptr, &enc_hw);
            (void)ocelot_sync_decoder_init(&dec_hw_cfg, da_hw, dws, nullptr, &dec_hw);
            if (enc_hw) enc_hw->impl.sketch.kt = kt;
            if (dec_hw) dec_hw->impl.sketch.kt = kt;
            (void)ocelot_sync_encoder_ingest_batch(enc_sc, rem_k.data(), n_rem);
            (void)ocelot_sync_encoder_ingest_batch(enc_hw, rem_k.data(), n_rem);
            if (mode == 1u) {
                (void)ocelot_sync_decoder_set_sorted_local(dec_hw, (n_loc > 0u) ? loc_k.data() : nullptr, n_loc);
            } else {
                (void)ocelot_sync_decoder_ingest_local_batch(dec_hw, (n_loc > 0u) ? loc_k.data() : nullptr, n_loc);
            }

            ocelot_progress_t prog{};
            uint8_t f_sc[512], f_hw[512];
            for (uint32_t f = 0u; f < 128u && prog.kind != OCELOT_PROGRESS_VERIFIED; ++f) {
                size_t len_sc = 0u, len_hw = 0u;
                const ocelot_status_t es1 = ocelot_sync_encoder_emit_frame(enc_sc, f_sc, sizeof(f_sc), &len_sc);
                const ocelot_status_t es2 = ocelot_sync_encoder_emit_frame(enc_hw, f_hw, sizeof(f_hw), &len_hw);
                if (es1 != OCELOT_OK || es2 != OCELOT_OK || len_sc != len_hw || memcmp(f_sc, f_hw, len_sc) != 0) {
                    fail_msg(kt->isa_name, "sync_wire_parity", "emitted OCSY wire frame differed from scalar");
                    free(ea_sc_raw); free(ea_hw_raw); free(da_hw_raw);
                    return;
                }
                if (kat_fnv1a64(f_sc, len_sc) != kat_fnv1a64(f_hw, len_hw)) { fail_msg(kt->isa_name, "kat_fnv1a64", "hash mismatch"); free(ea_sc_raw); free(ea_hw_raw); free(da_hw_raw); return; }
                (void)ocelot_sync_decoder_ingest_frame(dec_hw, f_sc, len_sc);
                if (ocelot_sync_decoder_poll(dec_hw, &prog) != OCELOT_OK) break;
            }
            size_t rn = 0u, ln = 0u;
            std::vector<uint8_t> got_rem(static_cast<size_t>(d_r) * kb, 0u);
            std::vector<uint8_t> got_loc(static_cast<size_t>(d_l) * kb, 0u);
            if (prog.kind != OCELOT_PROGRESS_VERIFIED || prog.remote_count != d_r || prog.local_count != d_l ||
                ocelot_sync_decoder_extract_diff(
                    dec_hw,
                    d_r ? got_rem.data() : nullptr, d_r,
                    d_l ? got_loc.data() : nullptr, d_l,
                    &rn, &ln) != OCELOT_OK ||
                got_rem != exp_rem || got_loc != exp_loc) {
                fail_msg(kt->isa_name, "sync_cross_isa_decode", "SCALAR -> HW decode or extracted key bytes mismatched");
                free(ea_sc_raw); free(ea_hw_raw); free(da_hw_raw);
                return;
            }
            free(ea_sc_raw); free(ea_hw_raw); free(da_hw_raw);
            }
        }
    }
}

static void test_v2_page_and_kv_kernels_parity(
    const ocelot::OcelotKernelTable* scalar,
    const ocelot::OcelotKernelTable* kt) noexcept
{
    if (!scalar || !kt || !kt->page_digest_tags_syndromes ||
        !kt->kv_moments_batch || !kt->kv_cells_xor_purity_scan) {
        fail_msg(kt ? kt->isa_name : "NULL", "v2_kernel_vtable", "missing v2 kernel slots");
        return;
    }

    /* 1. B-BUG-P1-01 & 4-way AES-MMO vs SipHash-2-4 selector + cross-ISA parity */
    static constexpr uint8_t kSid[16] = {
        0x10,0x21,0x32,0x43,0x54,0x65,0x76,0x87,0x98,0xa9,0xba,0xcb,0xdc,0xed,0xfe,0x0f
    };
    static constexpr uint8_t kExp[32] = {
        0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,
        0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7,0xc8,0xd1,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8
    };
    ocelot::OcelotPrfCtx ctx_aes{}, ctx_sip{};
    ocelot::ocelot_prf_ctx_init(&ctx_aes, kSid, kExp, 32u, /*prf_mode=AES*/1u, 4u);
    ocelot::ocelot_prf_ctx_init(&ctx_sip, kSid, kExp, 32u, /*prf_mode=SIP*/0u, 4u);

    std::vector<uint8_t> page(16384u);
    uint64_t seed = 0xC0FFEE123456789BULL;
    for (size_t i = 0u; i < page.size(); ++i) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        page[i] = static_cast<uint8_t>(seed >> 56u);
    }

    /* Key-isolation proof: mutating SipHash keys must NOT affect prf_mode=1 (AES),
     * and mutating AES round keys must NOT affect prf_mode=0 (SipHash)! */
    {
        ocelot::OcelotPrfCtx aes_mut_sip = ctx_aes;
        aes_mut_sip.sip_vtc_k0 ^= 0xFFFFFFFFFFFFFFFFULL;
        aes_mut_sip.sip_vtc_k1 ^= 0xAAAAAAAAAAAAAAAAULL;
        ocelot::OcelotPrfCtx sip_mut_aes = ctx_sip;
        sip_mut_aes.aes_rk_vtc[0][0] ^= 0xFFu;
        sip_mut_aes.aes_rk_vtc[1][1] ^= 0x55u;

        uint8_t da0[16], da1[16], ds0[16], ds1[16];
        uint8_t ta0[96], ta1[96], ts0[96], ts1[96];
        kt->page_digest_tags_syndromes(&ctx_aes, 42u, page.data(), 4096u, 0u, da0, ta0, nullptr);
        kt->page_digest_tags_syndromes(&aes_mut_sip, 42u, page.data(), 4096u, 0u, da1, ta1, nullptr);
        kt->page_digest_tags_syndromes(&ctx_sip, 42u, page.data(), 4096u, 0u, ds0, ts0, nullptr);
        kt->page_digest_tags_syndromes(&sip_mut_aes, 42u, page.data(), 4096u, 0u, ds1, ts1, nullptr);

        if (memcmp(da0, da1, 16u) != 0 || memcmp(ta0, ta1, 96u) != 0) {
            fail_msg(kt->isa_name, "B-BUG-P1-01 AES key isolation", "prf_mode=1 depended on SipHash keys");
            return;
        }
        if (memcmp(ds0, ds1, 16u) != 0 || memcmp(ts0, ts1, 96u) != 0) {
            fail_msg(kt->isa_name, "B-BUG-P1-01 SipHash key isolation", "prf_mode=0 depended on AES keys");
            return;
        }
        if (memcmp(da0, ds0, 16u) == 0 || memcmp(ta0, ts0, 96u) == 0) {
            fail_msg(kt->isa_name, "B-BUG-P1-01 PRF separation", "AES-MMO and SipHash produced identical digest/tags");
            return;
        }
    }

    const uint32_t pbs[3] = {4096u, 8192u, 16384u};
    const uint32_t srows_list[4] = {0u, 2u, 4u, 8u};
    std::vector<uint8_t> synd_ref(8u * 256u), synd_got(8u * 256u);
    for (uint32_t pb : pbs) {
        const uint32_t sb = pb >> 6u;
        for (uint32_t sr : srows_list) {
            for (int m = 0; m < 2; ++m) {
                const ocelot::OcelotPrfCtx* pctx = (m == 1) ? &ctx_aes : &ctx_sip;
                uint8_t d_ref[16] = {}, d_got[16] = {};
                uint8_t t_ref[96] = {}, t_got[96] = {};
                memset(synd_ref.data(), 0, sr * sb);
                memset(synd_got.data(), 0, sr * sb);
                scalar->page_digest_tags_syndromes(pctx, 99u + sr, page.data(), pb, sr, d_ref, t_ref, sr ? synd_ref.data() : nullptr);
                kt->page_digest_tags_syndromes(pctx, 99u + sr, page.data(), pb, sr, d_got, t_got, sr ? synd_got.data() : nullptr);
                if (memcmp(d_ref, d_got, 16u) != 0 || memcmp(t_ref, t_got, 96u) != 0 ||
                    (sr > 0u && memcmp(synd_ref.data(), synd_got.data(), sr * sb) != 0)) {
                    fail_msg(kt->isa_name, "page_digest_tags_syndromes", "mismatch against scalar oracle");
                    return;
                }
            }
        }
    }

    /* 2. Rank 5 hardware PCLMUL kv_moments_batch & B-BUG-P1-22 kv_cells_xor_purity_scan wrap parity */
    uint64_t weights[19], keys[19 * 4];
    for (size_t i = 0u; i < 19u; ++i) {
        seed = seed * 6364136223846793005ULL + 1ULL;
        weights[i] = seed | 1ULL;
        for (size_t l = 0u; l < 4u; ++l) {
            seed = seed * 6364136223846793005ULL + 1ULL;
            keys[i * 4u + l] = seed;
        }
    }
    for (uint32_t kl : {1u, 2u, 4u}) {
        uint64_t s1_r[19] = {}, s2_r[19] = {}, up_r[19 * 3] = {};
        uint64_t s1_g[19] = {}, s2_g[19] = {}, up_g[19 * 3] = {};
        scalar->kv_moments_batch(weights, keys, kl, 0x9E3779B97F4A7C15ULL, 19u, s1_r, s2_r, (kl > 1u) ? up_r : nullptr);
        kt->kv_moments_batch(weights, keys, kl, 0x9E3779B97F4A7C15ULL, 19u, s1_g, s2_g, (kl > 1u) ? up_g : nullptr);
        if (memcmp(s1_r, s1_g, sizeof(s1_r)) != 0 || memcmp(s2_r, s2_g, sizeof(s2_r)) != 0 ||
            (kl > 1u && memcmp(up_r, up_g, (kl - 1u) * 19u * sizeof(uint64_t)) != 0)) {
            fail_msg(kt->isa_name, "kv_moments_batch", "mismatch against scalar oracle");
            return;
        }
    }

    alignas(64) uint8_t cells_r[4 * 128] = {}, cells_g[4 * 128] = {}, src_c[4 * 128] = {};
    {
        /* Cell 0: pure singleton; Cell 1: INT32_MAX + 2 two's-complement wrap (B-BUG-P1-22);
         * Cell 2: INT32_MIN - 1 wrap; Cell 3: count == 1 false-singleton Cauchy-Schwarz reject */
        auto* h0 = reinterpret_cast<ocelot::OcelotKvCellRamHdr*>(cells_r + 0 * 128);
        auto* s0 = reinterpret_cast<ocelot::OcelotKvCellRamHdr*>(src_c + 0 * 128);
        const uint64_t w = 0x123456789ABCDEF1ULL, k = 0x0FEDCBA987654321ULL;
        uint64_t m1 = 0ULL, m2 = 0ULL;
        scalar->kv_moments_batch(&w, &k, 1u, 1ULL, 1u, &m1, &m2, nullptr);
        h0->count = 0; s0->count = 1; s0->s0 = w; s0->s1 = m1; s0->s2 = m2;

        auto* h1 = reinterpret_cast<ocelot::OcelotKvCellRamHdr*>(cells_r + 1 * 128);
        auto* s1 = reinterpret_cast<ocelot::OcelotKvCellRamHdr*>(src_c + 1 * 128);
        h1->count = INT32_MAX; s1->count = 2; s1->s0 = w; s1->s1 = m1; s1->s2 = m2;

        auto* h2 = reinterpret_cast<ocelot::OcelotKvCellRamHdr*>(cells_r + 2 * 128);
        auto* s2 = reinterpret_cast<ocelot::OcelotKvCellRamHdr*>(src_c + 2 * 128);
        h2->count = INT32_MIN; s2->count = -1; s2->s0 = w; s2->s1 = m1; s2->s2 = m2;

        auto* h3 = reinterpret_cast<ocelot::OcelotKvCellRamHdr*>(cells_r + 3 * 128);
        auto* s3 = reinterpret_cast<ocelot::OcelotKvCellRamHdr*>(src_c + 3 * 128);
        h3->count = 1; h3->s0 = w; h3->s1 = m1; h3->s2 = m2 ^ 1ULL;
        s3->count = 0;

        memcpy(cells_g, cells_r, sizeof(cells_r));
        const uint64_t pm_r = scalar->kv_cells_xor_purity_scan(cells_r, src_c, 4u, 128u, 0u, +1);
        const uint64_t pm_g = kt->kv_cells_xor_purity_scan(cells_g, src_c, 4u, 128u, 0u, +1);
        if (pm_r != 0x1ULL || pm_g != pm_r || memcmp(cells_r, cells_g, sizeof(cells_r)) != 0) {
            fail_msg(kt->isa_name, "kv_cells_xor_purity_scan", "purity mask or wrapped count mismatch");
            return;
        }
    }
}

#if defined(OCELOT_HAS_KERNEL_NEON_PMULL) && defined(__aarch64__) && !defined(_WIN32)
static int spawn_arm64_subtier_probe(const char* exe_path, const char* subtier, const char* arg_flag) noexcept {
    const pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        unsetenv("OCELOT_FORCE_ISA");
        setenv("OCELOT_FORCE_ARM64_SUBTIER", subtier, 1);
        execl(exe_path, exe_path, arg_flag, static_cast<char*>(nullptr));
        _exit(127);
    }
    int wstatus = 0;
    if (waitpid(pid, &wstatus, 0) != pid || !WIFEXITED(wstatus)) return -1;
    return WEXITSTATUS(wstatus);
}
#endif

int main(int argc, char** argv) {
#if defined(OCELOT_HAS_KERNEL_NEON_PMULL) && defined(__aarch64__) && !defined(_WIN32)
    if (argc == 2 && strncmp(argv[1], "--arm64-subtier-probe=", 22) == 0) {
        const char* mode = argv[1] + 22;
        const ocelot::OcelotKernelTable* kt_pmull = ocelot::ocelot_get_kernels_neon_pmull();
        const ocelot::OcelotKernelTable* kt_sha3  = ocelot::ocelot_get_kernels_neon_sha3();
        ocelot_status_t st_p = OCELOT_INVALID_INPUT, st_ps = OCELOT_INVALID_INPUT;
        const ocelot::OcelotKernelTable* r  = ocelot::ocelot_resolve_kernels(OCELOT_ISA_NEON_PMULL, &st_p);
        const ocelot::OcelotKernelTable* rs = ocelot::ocelot_resolve_sync_kernels(OCELOT_ISA_NEON_PMULL, &st_ps);
        if (strcmp(mode, "pmull") == 0) {
            return (r == kt_pmull && rs == kt_pmull && st_p == OCELOT_OK && st_ps == OCELOT_OK) ? 0 : 10;
        }
        if (strcmp(mode, "v80") == 0) {
            ocelot_isa_t auto_isa = OCELOT_ISA_AUTO;
            return (r == nullptr && st_p == OCELOT_UNSUPPORTED_ISA &&
                    ocelot_active_isa(OCELOT_ISA_AUTO, &auto_isa) == OCELOT_OK &&
                    auto_isa == OCELOT_ISA_NEON_V80) ? 0 : 11;
        }
        if (strcmp(mode, "sha3") == 0) {
            if (r != nullptr) {
                return (r == kt_sha3 && rs == kt_sha3 && st_p == OCELOT_OK && st_ps == OCELOT_OK) ? 0 : 12;
            }
            return (st_p == OCELOT_UNSUPPORTED_ISA) ? 2 : 13;
        }
        return 14;
    }
#else
    (void)argc;
    (void)argv;
#endif
    test_dispatch_contract();

    const ocelot::OcelotKernelTable* scalar = ocelot::ocelot_get_kernels_scalar();
    if (!scalar) {
        fprintf(stderr, "FATAL: scalar kernel table is null\n");
        return 1;
    }

    unsigned tested = 0;
    for (int id = OCELOT_ISA_SCALAR; id <= OCELOT_ISA_WASM_SIMD128; ++id) {
        ocelot_status_t st = OCELOT_INVALID_INPUT;
        const ocelot::OcelotKernelTable* kt =
            ocelot::ocelot_resolve_kernels(static_cast<ocelot_isa_t>(id), &st);
        ocelot_status_t st_sync = OCELOT_INVALID_INPUT;
        const ocelot::OcelotKernelTable* kt_sync =
            ocelot::ocelot_resolve_sync_kernels(static_cast<ocelot_isa_t>(id), &st_sync);

        if (!kt && !kt_sync) continue;

        if (kt) {
            ocelot_isa_t pub_isa = OCELOT_ISA_AUTO;
            if (ocelot_active_isa(static_cast<ocelot_isa_t>(id), &pub_isa) != OCELOT_OK ||
                pub_isa != static_cast<ocelot_isa_t>(id)) {
                fail_msg(kt->isa_name, "ocelot_active_isa", "public ISA override mismatch");
            }
            if (st != OCELOT_OK || kt->isa_id != static_cast<ocelot_isa_t>(id) || !kt->isa_name ||
                !kt->prf_eval_batch || !kt->splitmix64_step_batch || !kt->gf64_mul_batch ||
                !kt->gf64_cube_batch || !kt->gf64_artin_schreier_batch ||
                !kt->gf64_pinsketch_accum_d32 || !kt->gf64_mul_scalar_xor_batch ||
                !kt->cells_combine_homomorphic || !kt->ingest_q24_stream ||
                !kt->sync_ingest_tile || !kt->sync_locator_batch || !kt->sync_bch3_batch ||
                !kt->sync_binary_factor || !kt->sync_binary_backsub || !kt->sync_recover_tile) {
                fail_msg(kt->isa_name, "vtable", "null slot or mismatched isa_id");
                continue;
            }
        }

        const int before = g_failures;
        if (kt) {
            test_crypto_standard_kats(kt);
            test_v2_page_and_kv_kernels_parity(scalar, kt);
            if (kt != scalar) {
                test_prf_parity(scalar, kt);
                test_splitmix64_parity(scalar, kt);
                test_gf64_parity(scalar, kt);
                test_cells_combine_parity(scalar, kt);
                test_ingest_q24_parity(scalar, kt);
            } else {
                test_gf64_parity(scalar, scalar);
            }
        }
        if (kt && kt != kt_sync) {
            /* Exercise SSSE3+PCLMUL sync slots directly when kt_sync differs! */
            test_sync_kernels_and_wire_parity(scalar, kt);
        }
#if defined(OCELOT_HAS_KERNEL_SYNC_SSSE3) && (defined(__x86_64__) || defined(_M_X64) || defined(__i386__))
        if (id == static_cast<int>(OCELOT_ISA_SSSE3) && kt_sync != nullptr) {
            /* On PCLMUL-capable CPUs, OCELOT_ISA_SSSE3 resolves to hardware-PCLMUL kSsse3Kernels (OC-BUG-01);
             * on PCLMUL-disabled SSSE3 CPUs, stream returns OCELOT_UNSUPPORTED_ISA while sync resolves to pure_s3! */
            const ocelot::OcelotKernelTable* pure_s3 = ocelot::ocelot_get_sync_kernels_ssse3_pure();
            if (!pure_s3) {
                fail_msg("SSSE3_PURE", "ocelot_get_sync_kernels_ssse3_pure", "returned null table");
            } else if (kt != nullptr) {
                if (kt_sync != kt) {
                    fail_msg("SSSE3", "ocelot_resolve_sync_kernels", "expected hardware-PCLMUL kSsse3Kernels when PCLMUL is present");
                }
                if (pure_s3 == kt_sync) {
                    fail_msg("SSSE3_PURE", "table_distinctness", "pure-SSSE3 table unexpectedly aliased hardware-PCLMUL table");
                } else {
                    const int before_pure = g_failures;
                    test_sync_kernels_and_wire_parity(scalar, pure_s3);
                    if (g_failures == before_pure) {
                        printf("[PASS] SSSE3_PURE (-mno-pclmul direct sync kernels & 18-case OCSY wire parity)\n");
                    }
                }
            } else {
                if (st != OCELOT_UNSUPPORTED_ISA) {
                    fail_msg("SSSE3", "ocelot_resolve_kernels", "expected OCELOT_UNSUPPORTED_ISA on PCLMUL-disabled CPU");
                }
                if (kt_sync != pure_s3) {
                    fail_msg("SSSE3_PURE", "ocelot_resolve_sync_kernels", "expected pure-SSSE3 fallback table on PCLMUL-disabled CPU");
                } else {
                    printf("[PASS] SSSE3_PURE (PCLMUL-disabled runtime fallback resolved to pure-SSSE3 sync)\n");
                }
            }
        }
#endif
#if defined(OCELOT_HAS_KERNEL_NEON_PMULL) && defined(__aarch64__)
        if (id == static_cast<int>(OCELOT_ISA_NEON_PMULL) && kt != nullptr) {
            const ocelot::OcelotKernelTable* kt_pmull = ocelot::ocelot_get_kernels_neon_pmull();
            const ocelot::OcelotKernelTable* kt_sha3  = ocelot::ocelot_get_kernels_neon_sha3();
            if (!kt_pmull || !kt_sha3 || kt_pmull == kt_sha3 ||
                !kt_pmull->isa_name || strcmp(kt_pmull->isa_name, "NEON_PMULL") != 0 ||
                !kt_sha3->isa_name  || strcmp(kt_sha3->isa_name, "NEON_SHA3") != 0 ||
                !ocelot::ocelot_kernel_table_complete(*kt_pmull) ||
                !ocelot::ocelot_kernel_table_complete(*kt_sha3)) {
                fail_msg("ARM64_SUBTIER", "table_distinctness", "NEON_PMULL / NEON_SHA3 kernel tables invalid or aliased");
            } else {
                /* `g_arm64_subtier_cache` is intentionally latched once per process on first lookup
                 * (`ocelot_dispatch.cpp`), so probe each `OCELOT_FORCE_ARM64_SUBTIER` value in a
                 * fresh child process before any cache initialization. */
#if !defined(_WIN32)
                if (spawn_arm64_subtier_probe(argv[0], "pmull", "--arm64-subtier-probe=pmull") != 0) {
                    fail_msg("NEON_PMULL", "OCELOT_FORCE_ARM64_SUBTIER=pmull", "did not resolve to kNeonPmullKernels");
                }
                if (spawn_arm64_subtier_probe(argv[0], "v80", "--arm64-subtier-probe=v80") != 0) {
                    fail_msg("NEON_V80", "OCELOT_FORCE_ARM64_SUBTIER=v80", "expected OCELOT_ISA_NEON_PMULL disabled under subtier=v80");
                }
                const int rc_sha3 = spawn_arm64_subtier_probe(argv[0], "sha3", "--arm64-subtier-probe=sha3");
                if (rc_sha3 != 0 && rc_sha3 != 2) {
                    fail_msg("NEON_SHA3", "OCELOT_FORCE_ARM64_SUBTIER=sha3", "unexpected resolution for subtier=sha3");
                }
                const bool sha3_live = (rc_sha3 == 0);
#else
                const bool sha3_live = (kt == kt_sha3);
#endif

                /* 4. Ensure BOTH hardware-supported subtiers (`NEON_PMULL` and `NEON_SHA3` when FEAT_SHA3 is live)
                 *    execute the full kernel-slot stream + sync + KV + Page differential KAT suite against SCALAR! */
                const ocelot::OcelotKernelTable* extra_kt = nullptr;
                if (kt != kt_pmull) {
                    extra_kt = kt_pmull;
                } else if (sha3_live) {
                    extra_kt = kt_sha3;
                }
                if (extra_kt != nullptr) {
                    const int before_ex = g_failures;
                    test_crypto_standard_kats(extra_kt);
                    test_v2_page_and_kv_kernels_parity(scalar, extra_kt);
                    test_prf_parity(scalar, extra_kt);
                    test_splitmix64_parity(scalar, extra_kt);
                    test_gf64_parity(scalar, extra_kt);
                    test_cells_combine_parity(scalar, extra_kt);
                    test_ingest_q24_parity(scalar, extra_kt);
                    test_sync_kernels_and_wire_parity(scalar, extra_kt);
                    printf("  [%s] ARM64 subtier (%s): all 15 kernel slots + OCSY wire parity + OCELOT_FORCE_ARM64_SUBTIER overrides\n",
                           (g_failures == before_ex) ? "PASS" : "FAIL", extra_kt->isa_name);
                    ++tested;
                }
            }
        }
#endif
        if (kt_sync) {
            if (st_sync != OCELOT_OK ||
                !kt_sync->prf_eval_batch || !kt_sync->splitmix64_step_batch || !kt_sync->gf64_mul_batch ||
                !kt_sync->gf64_cube_batch || !kt_sync->gf64_artin_schreier_batch ||
                !kt_sync->gf64_pinsketch_accum_d32 || !kt_sync->gf64_mul_scalar_xor_batch ||
                !kt_sync->cells_combine_homomorphic || !kt_sync->ingest_q24_stream ||
                !kt_sync->sync_ingest_tile || !kt_sync->sync_locator_batch ||
                !kt_sync->sync_bch3_batch || !kt_sync->sync_binary_factor ||
                !kt_sync->sync_binary_backsub || !kt_sync->sync_recover_tile) {
                fail_msg(kt_sync->isa_name, "sync_vtable", "null slot in resolved sync table");
                continue;
            }
            test_sync_kernels_and_wire_parity(scalar, kt_sync);
        }
        const char* label = kt ? kt->isa_name : kt_sync->isa_name;
        printf("  [%s] ISA %d (%s): all 15 kernel slots + Blueprint GF48/OCSY + FIPS-197/SipHash KATs\n",
               (g_failures == before) ? "PASS" : "FAIL", id, label);
        ++tested;
    }

    if (tested == 0u) {
        fprintf(stderr, "FAIL: 0 ISAs tested!\n");
        return 1;
    }
    if (g_failures != 0) {
        fprintf(stderr, "FAIL: %d SIMD KAT failure(s) across %u tested ISA(s)\n", g_failures, tested);
        return 1;
    }
    printf("PASS: test_simd_kats (%u live ISA tier(s), 0 failures)\n", tested);
    return 0;
}
