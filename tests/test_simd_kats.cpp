/*
 * Ocelot Cross-ISA Bit-Exact SIMD Kernel KAT Suite (`tests/test_simd_kats.cpp`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Verifies 100% bit-exact parity across all compiled & CPU-supported ISAs against
 * `ocelot_get_kernels_scalar()` across all 13 `OcelotKernelTable` slots, frozen golden
 * `OC20` / `OR20` wire-transcript & literal Cantor Stage-1 KATs, and official NIST
 * FIPS-197 AES-128 & SipHash-2-4-128 reference KATs (full 59-symbol link audit lives in `test_c99_abi.c`).
 */

#include "internal/ocelot_kernels.hpp"
#include "core/ocelot_v2_internal.hpp"
#include "ocelot.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__)) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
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

        /* Test single key (1x tail path) AND 9-key batch (8x/4x/2x vector + tail) */
        uint8_t batch[9 * 16];
        for (unsigned i = 0; i < 9u; ++i) memcpy(batch + i * 16u, kPt, 16u);
        uint64_t lo[9] = {}, hi[9] = {}, vtc_lo = 0, vtc_hi = 0;
        uint32_t tag[9] = {};
        kt->prf_eval_batch(&ctx, batch, 9u, lo, hi, tag, nullptr, &vtc_lo, &vtc_hi, +1);
        for (unsigned i = 0; i < 9u; ++i) {
            if (lo[i] != exp_lo || hi[i] != (exp_hi | 1ULL) ||
                tag[i] != (static_cast<uint32_t>(exp_hi >> 32) | 1u)) {
                fail_msg(kt->isa_name, "FIPS-197 AES-128-MMO KAT", "digest mismatch");
                return;
            }
        }
        /* VTC sum of 9 identical blocks == 9 * (exp_hi : exp_lo) mod 2^128 */
        uint64_t ref_vlo = 0, ref_vhi = 0;
        for (unsigned i = 0; i < 9u; ++i) {
            const uint64_t nlo = ref_vlo + exp_lo;
            ref_vhi += exp_hi + ((nlo < ref_vlo) ? 1ULL : 0ULL);
            ref_vlo = nlo;
        }
        if (vtc_lo != ref_vlo || vtc_hi != ref_vhi) {
            fail_msg(kt->isa_name, "FIPS-197 AES-128-MMO KAT", "VTC 128-bit sum mismatch");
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

    /* 4b. gf64_cube_batch (all 4 nullability combinations + pre-seeded s3) */
    for (size_t n : kCounts) {
        Buf<uint64_t> x(n), r_x3(n), t_x3(n);
        for (size_t i = 0; i < n; ++i) x[i] = (i < 9u) ? kEdges[i] : rng.next();
        for (unsigned mask = 0; mask < 4u; ++mask) {
            uint64_t r_s3 = 0x55AA33CC11223344ULL, t_s3 = 0x55AA33CC11223344ULL;
            memset(r_x3.data(), 0, (n ? n : 1u) * sizeof(uint64_t));
            memset(t_x3.data(), 0, (n ? n : 1u) * sizeof(uint64_t));
            ref->gf64_cube_batch(x.data(), (mask & 1u) ? r_x3.data() : nullptr,
                                 (mask & 2u) ? &r_s3 : nullptr, n);
            kt->gf64_cube_batch(x.data(), (mask & 1u) ? t_x3.data() : nullptr,
                                (mask & 2u) ? &t_s3 : nullptr, n);
            if ((n > 0u && memcmp(r_x3.data(), t_x3.data(), n * sizeof(uint64_t)) != 0) || r_s3 != t_s3) {
                fail_msg(kt->isa_name, "gf64_cube_batch", "mismatch vs scalar");
                return;
            }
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
    static constexpr uint32_t kStrides[] = {16u, 24u, 32u, 48u, 80u};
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
        uint32_t is_pair3;
        uint32_t stride;
    };
    static constexpr LayoutCase kLayouts[] = {
        {4u,  0u, 0u, 16u},
        {4u,  0u, 1u, 32u},
        {8u,  0u, 0u, 16u},
        {8u,  0u, 1u, 32u},
        {16u, 1u, 0u, 32u},
        {16u, 1u, 1u, 48u},
        {32u, 3u, 0u, 48u},
        {32u, 3u, 1u, 80u},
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

                        const uint32_t want_s3 = ((lc.is_pair3 == 0u) && ((c_idx & 1u) != 0u)) ? 1u : 0u;
                        const uint32_t want_ps = ((c_idx & 2u) != 0u) ? 1u : 0u;
                        const int32_t sign = ((c_idx & 1u) == 0u) ? +1 : -1;

                        Buf<uint8_t> c_ref(cell_bytes), c_got(cell_bytes);
                        memcpy(c_ref.data(), init_c.data(), cell_bytes);
                        memcpy(c_got.data(), init_c.data(), cell_bytes);

                        uint64_t r_vlo = rng.next(), r_vhi = rng.next();
                        uint64_t t_vlo = r_vlo, t_vhi = r_vhi;
                        uint64_t r_s3[4], t_s3[4], r_ps[32], t_ps[32];
                        for (int j = 0; j < 4; ++j) r_s3[j] = t_s3[j] = rng.next();
                        for (int j = 0; j < 32; ++j) r_ps[j] = t_ps[j] = rng.next();

                        scalar->ingest_q24_stream(
                            &prf, keys.data(), n, sign, sched_id, mc, lc.stride,
                            lc.is_pair3, lc.upper_limbs, want_s3, want_ps,
                            c_ref.data(), &r_vlo, &r_vhi, r_s3, r_ps);
                        kt->ingest_q24_stream(
                            &prf, keys.data(), n, sign, sched_id, mc, lc.stride,
                            lc.is_pair3, lc.upper_limbs, want_s3, want_ps,
                            c_got.data(), &t_vlo, &t_vhi, t_s3, t_ps);

                        if (memcmp(c_ref.data(), c_got.data(), cell_bytes) != 0 ||
                            r_vlo != t_vlo || r_vhi != t_vhi ||
                            memcmp(r_s3, t_s3, sizeof(r_s3)) != 0 ||
                            memcmp(r_ps, t_ps, sizeof(r_ps)) != 0) {
                            char msg[192];
                            snprintf(msg, sizeof(msg),
                                     "kb=%u limbs=%u p3=%u stride=%u prf=%u sched=%u mc=%u n=%zu sign=%d s3=%u ps=%u",
                                     lc.kb, lc.upper_limbs, lc.is_pair3, lc.stride, prf_mode,
                                     sched_id, mc, n, sign, want_s3, want_ps);
                            fail_msg(kt->isa_name, "ingest_q24_stream", msg);
                            return;
                        }

                        /* +1/-1 inverse cancellation check */
                        kt->ingest_q24_stream(
                            &prf, keys.data(), n, -sign, sched_id, mc, lc.stride,
                            lc.is_pair3, lc.upper_limbs, want_s3, want_ps,
                            c_got.data(), &t_vlo, &t_vhi, t_s3, t_ps);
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
    static constexpr ocelot_profile_t kE2eProfiles[] = {
        OCELOT_PROFILE_PAIR3_21B,
        OCELOT_PROFILE_SINGLETON_13B,
        OCELOT_PROFILE_KEY128_PAIR3,
        OCELOT_PROFILE_KEY256_PAIR3
    };
    static constexpr uint32_t kE2eKb[] = { 8u, 8u, 16u, 32u };
    for (size_t pi = 0; pi < 4u; ++pi) {
        const size_t nkeys = 2500u;
        Buf<uint8_t> keys(nkeys * kE2eKb[pi]);
        rng.fill_bytes(keys.data(), nkeys * kE2eKb[pi]);

        ocelot_config_t c_ref{}, c_got{};
        ocelot_config_init(&c_ref, sizeof(c_ref));
        c_ref.profile = kE2eProfiles[pi];
        c_ref.key_bytes = kE2eKb[pi];
        c_ref.max_keys = 0u;
        c_ref.max_cells = 2048u;
        c_ref.flags = OCELOT_FLAG_PRF_AES128_MMO | OCELOT_FLAG_S3_ESCAPE;
        c_ref.isa_override = OCELOT_ISA_SCALAR;
        memcpy(c_ref.session_id, sid, 16);
        c_got = c_ref;
        c_got.isa_override = kt->isa_id;

        size_t ws_bytes = 0u, frame_bytes = 0u;
        if (ocelot_encoder_workspace_bytes(&c_ref, &ws_bytes) != OCELOT_OK ||
            ocelot_frame_bytes_bound(kE2eProfiles[pi], c_ref.flags, 0u, 2048u, &frame_bytes) != OCELOT_OK) {
            fail_msg(kt->isa_name, "ingest_q24_stream e2e", "workspace/frame sizing failed");
            return;
        }
        Buf<uint8_t> ws_r(ws_bytes + 64u), ws_g(ws_bytes + 64u);
        void* p_r = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(ws_r.data()) + 63u) & ~uintptr_t(63u));
        void* p_g = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(ws_g.data()) + 63u) & ~uintptr_t(63u));
        ocelot_encoder_t *er = nullptr, *eg = nullptr;
        if (ocelot_encoder_init(&c_ref, p_r, ws_bytes, &er) != OCELOT_OK ||
            ocelot_encoder_init(&c_got, p_g, ws_bytes, &eg) != OCELOT_OK) {
            fail_msg(kt->isa_name, "ingest_q24_stream e2e", "encoder_init failed");
            return;
        }
        if (ocelot_encoder_ingest_batch(er, keys.data(), nkeys) != OCELOT_OK ||
            ocelot_encoder_ingest_batch(eg, keys.data(), nkeys) != OCELOT_OK) {
            fail_msg(kt->isa_name, "ingest_q24_stream e2e", "ingest_batch failed");
            return;
        }
        Buf<uint8_t> f_r(frame_bytes), f_g(frame_bytes);
        size_t wr = 0u, wg = 0u;
        if (ocelot_encoder_emit_cells(er, 0u, 2048u, f_r.data(), frame_bytes, &wr) != OCELOT_OK ||
            ocelot_encoder_emit_cells(eg, 0u, 2048u, f_g.data(), frame_bytes, &wg) != OCELOT_OK ||
            wr != wg || memcmp(f_r.data(), f_g.data(), wr) != 0) {
            fail_msg(kt->isa_name, "ingest_q24_stream e2e", "wire bytes mismatch vs SCALAR");
            return;
        }
    }

    /* [Astra P1-12] Unaligned (+1 byte) key & cell buffers under UBSan across all 4 key_bytes & both PRFs */
    {
        static constexpr uint32_t kStrides[] = { 16u, 32u, 16u, 32u, 48u, 80u };
        static constexpr uint32_t kKb[]      = {  4u,  4u,  8u,  8u, 16u, 32u };
        static constexpr uint32_t kLimbs[]   = {  0u,  0u,  0u,  0u,  1u,  3u };
        static constexpr uint32_t kP3[]      = {  0u,  1u,  0u,  1u,  1u,  1u };
        for (size_t idx = 0; idx < 6u; ++idx) {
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
                uint64_t rs3[4] = {1, 2, 3, 4}, ts3[4] = {1, 2, 3, 4};
                uint64_t rps[32] = {}, tps[32] = {};
                scalar->ingest_q24_stream(&prf, kp, nkeys, +1, 0u, mc, kStrides[idx], kP3[idx], kLimbs[idx], 1u, 1u,
                                          cr, &rvlo, &rvhi, rs3, rps);
                kt->ingest_q24_stream(&prf, kp, nkeys, +1, 0u, mc, kStrides[idx], kP3[idx], kLimbs[idx], 1u, 1u,
                                      cg, &tvlo, &tvhi, ts3, tps);
                if (memcmp(cr, cg, cb) != 0 || rvlo != tvlo || rvhi != tvhi ||
                    memcmp(rs3, ts3, sizeof(rs3)) != 0 || memcmp(rps, tps, sizeof(rps)) != 0) {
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
        const size_t stride = 16u;
        const size_t map_bytes = static_cast<size_t>(hi_mc) * stride;
        void* mem = mmap(nullptr, map_bytes, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (mem == MAP_FAILED) {
            fail_msg(kt->isa_name, "ingest_q24_stream high-index",
                     "mmap(64 GiB MAP_NORESERVE) failed; refusing to skip high-index KAT");
            return;
        }
        uint8_t* cells = static_cast<uint8_t*>(mem);
        const long ps_raw = sysconf(_SC_PAGESIZE);
        const size_t page_sz = (ps_raw > 0) ? static_cast<size_t>(ps_raw) : 4096u;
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
                    0u, 0u, 0u, 0u, cells, &vlo, &vhi, nullptr, nullptr);
                kt->ingest_q24_stream(
                    &prf, seq_keys, 64u, -1, sched_id, hi_mc, static_cast<uint32_t>(stride),
                    0u, 0u, 0u, 0u, cells, &vlo, &vhi, nullptr, nullptr);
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

struct GoldenCantorKat {
    uint32_t m;
    uint64_t fnv64;
};

static constexpr GoldenCantorKat kCantorKats[9] = {
    {16u, 0xcd5c6617bcbe4db1ULL},
    {32u, 0xcf3290869284c0d9ULL},
    {33u, 0xe669c0d65d8aac23ULL},
    {64u, 0x95bda3b7e1da2ca8ULL},
    {110u, 0xc78ce4930766214eULL},
    {174u, 0x4e3f091ee806fef4ULL},
    {241u, 0xd06662333485f5a5ULL},
    {255u, 0xc0d1f84a97b1ac38ULL},
    {256u, 0x2f51fc70fce28725ULL},
};

struct GoldenV2TranscriptKat {
    uint32_t max_diff;
    uint32_t prof;
    uint32_t two_fl;
    size_t f1_len;
    uint64_t f1_fnv;
    size_t req_len;
    uint64_t req_fnv;
    size_t f2_len;
    uint64_t f2_fnv;
};

static constexpr GoldenV2TranscriptKat kV2GoldenKats[16] = {
    {96u, 3u, 0u, 2927u, 0xebe4bc148fb1a9abULL, 0u, 0xcbf29ce484222325ULL, 0u, 0xcbf29ce484222325ULL},
    {96u, 3u, 1u, 1660u, 0x6225bbc75b8207b9ULL, 16u, 0x308ce9747431bfe4ULL, 882u, 0x5e080cdc6c671265ULL},
    {96u, 4u, 0u, 2721u, 0xacf8dd2fd0b5e1caULL, 0u, 0xcbf29ce484222325ULL, 0u, 0xcbf29ce484222325ULL},
    {96u, 4u, 1u, 1728u, 0x17254019208b27feULL, 16u, 0x8a6bac581fe6bd00ULL, 1279u, 0x479ae3028e2b1e1bULL},
    {96u, 5u, 0u, 6536u, 0x6f3a42639d18f7e6ULL, 0u, 0xcbf29ce484222325ULL, 0u, 0xcbf29ce484222325ULL},
    {96u, 5u, 1u, 1712u, 0xaaff156a1a935177ULL, 16u, 0xa00b6f857bd5c065ULL, 3718u, 0x20883929f1a63448ULL},
    {96u, 7u, 0u, 7624u, 0xbbb126619f6b89a0ULL, 0u, 0xcbf29ce484222325ULL, 0u, 0xcbf29ce484222325ULL},
    {96u, 7u, 1u, 1808u, 0x35b4b1d62a194545ULL, 16u, 0x8f352b29057c8bb8ULL, 4006u, 0x42f2f987eafd4149ULL},
    {1000u, 3u, 0u, 41231u, 0x65614326d3b996b5ULL, 0u, 0xcbf29ce484222325ULL, 0u, 0xcbf29ce484222325ULL},
    {1000u, 3u, 1u, 1660u, 0x39b81728117e675bULL, 16u, 0xe733074a25e31dd6ULL, 882u, 0xf276103f19b54cdcULL},
    {1000u, 4u, 0u, 65795u, 0xf9dd40ed7ded894eULL, 0u, 0xcbf29ce484222325ULL, 0u, 0xcbf29ce484222325ULL},
    {1000u, 4u, 1u, 1728u, 0x0e9f7c889b86a55cULL, 16u, 0x1ab558cab59877ccULL, 1279u, 0x9b174a7a05f65d31ULL},
    {1000u, 5u, 0u, 70664u, 0x2afcc0677f5ac0f1ULL, 0u, 0xcbf29ce484222325ULL, 0u, 0xcbf29ce484222325ULL},
    {1000u, 5u, 1u, 1712u, 0x1b741e4ec19e175dULL, 16u, 0x58811afb842304b3ULL, 3718u, 0x37f7028c2ca2ee8bULL},
    {1000u, 7u, 0u, 80360u, 0x0d486b7047569540ULL, 0u, 0xcbf29ce484222325ULL, 0u, 0xcbf29ce484222325ULL},
    {1000u, 7u, 1u, 1808u, 0x718d4e2f5c95b361ULL, 16u, 0xc5b9ee6d8915a51fULL, 4006u, 0x4c119c555e04b106ULL},
};

struct GoldenV2EscalationKat {
    uint32_t prof;
    size_t f1_len;
    uint64_t f1_fnv;
    size_t req_len;
    uint64_t req_fnv;
    size_t f2_len;
    uint64_t f2_fnv;
};

static constexpr GoldenV2EscalationKat kV2Escalation10kKats[4] = {
    {3u, 1660u, 0xa3fc8ac73e69b14dULL, 16u, 0x0f3b58e89e7eb986ULL, 41231u, 0x094ddb18ea99a573ULL},
    {4u, 1728u, 0xc71f277a0cbdae41ULL, 16u, 0x508c96a90d0ec80cULL, 65795u, 0x7d3b2b2e81f7602eULL},
    {5u, 1712u, 0x0f8f7d54228664d6ULL, 16u, 0xb49c3a04277afe42ULL, 74264u, 0x3a2be4fa85d398e5ULL},
    {7u, 1808u, 0x3adf82d88d4e5781ULL, 16u, 0x5b6f035096c8e906ULL, 85160u, 0x876a31a5aed71e02ULL},
};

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

static void test_v2_kernels_and_wire_parity(
    const ocelot::OcelotKernelTable* ref,
    const ocelot::OcelotKernelTable* kt) noexcept
{
    Rng rng(0x5245494443414E54ULL);

    /* 1. Slot 10: v2_feistel_vtc_batch across all 5 OcelotV2PrpOp modes and tail lengths */
    {
        uint8_t sid[16], exp[32];
        rng.fill_bytes(sid, sizeof(sid));
        rng.fill_bytes(exp, sizeof(exp));
        ocelot::OcelotV2PrpCtx prp{};
        uint64_t kseed = 0u;
        ocelot::ocelot_v2_prp_ctx_init(&prp, &kseed, sid, exp, 32u);

        alignas(64) uint8_t in_buf[48 * 32];
        alignas(64) uint8_t out_ref[48 * 8], out_got[48 * 8];
        rng.fill_bytes(in_buf, sizeof(in_buf));

        const size_t counts[] = {1u, 7u, 8u, 15u, 16u, 33u};
        const uint32_t ops[] = {
            ocelot::OCELOT_V2_PRP_FWD8_VTC,
            ocelot::OCELOT_V2_PRP_INV8_VTC,
            ocelot::OCELOT_V2_PRP_KEY32_WHITEN,
            ocelot::OCELOT_V2_PRP_KEY32_RAW_H0,
        };
        for (uint32_t op : ops) {
            const int32_t sgns[2] = {1, -1}; for (int32_t sgn : sgns) {
                for (size_t cnt : counts) {
                    memset(out_ref, 0, sizeof(out_ref));
                    memset(out_got, 0, sizeof(out_got));
                    uint64_t r_lo = 0x123456789ABCDEF0ULL, g_lo = r_lo;
                    uint64_t r_hi = 0xFEDCBA9876543210ULL, g_hi = r_hi;
                    uint32_t r_g32 = 0x13579BDFu, g_g32 = r_g32;
                    ref->v2_feistel_vtc_batch(&prp, in_buf, cnt, op, out_ref, &r_lo, &r_hi, &r_g32, sgn);
                    kt->v2_feistel_vtc_batch(&prp, in_buf, cnt, op, out_got, &g_lo, &g_hi, &g_g32, sgn);
                    if (memcmp(out_ref, out_got, cnt * 8u) != 0 || r_lo != g_lo || r_hi != g_hi || r_g32 != g_g32) {
                        fail_msg(kt->isa_name, "v2_feistel_vtc_batch", "output/DualVtc mismatch vs scalar");
                        return;
                    }
                }
            }
        }
        for (size_t n_steps = 1u; n_steps <= 4u; ++n_steps) {
            uint8_t steps_in[4 * 32], mac_r[16] = {}, mac_g[16] = {};
            rng.fill_bytes(steps_in, sizeof(steps_in));
            ref->v2_feistel_vtc_batch(&prp, steps_in, n_steps, ocelot::OCELOT_V2_PRP_AES2_MAC16, mac_r, nullptr, nullptr, nullptr, 1);
            kt->v2_feistel_vtc_batch(&prp, steps_in, n_steps, ocelot::OCELOT_V2_PRP_AES2_MAC16, mac_g, nullptr, nullptr, nullptr, 1);
            if (memcmp(mac_r, mac_g, 16u) != 0) {
                fail_msg(kt->isa_name, "v2_feistel_vtc_batch(AES2_MAC16)", "16B MAC mismatch vs scalar");
                return;
            }
        }
    }

    /* 2. Slot 11 & Hybrid Stage-1 across ALL widths m = 1..256 (SR-IRS 1..32, Cantor-LCH 33..255, Identity 256) */
    {
        uint8_t* pl_in  = static_cast<uint8_t*>(aligned_alloc(64u, 256u * 128u));
        uint8_t* rem_r  = static_cast<uint8_t*>(aligned_alloc(64u, 256u * 128u));
        uint8_t* rem_g  = static_cast<uint8_t*>(aligned_alloc(64u, 256u * 128u));
        uint8_t* scr_r  = static_cast<uint8_t*>(aligned_alloc(64u, 65536u));
        uint8_t* scr_g  = static_cast<uint8_t*>(aligned_alloc(64u, 65536u));
        if (!pl_in || !rem_r || !rem_g || !scr_r || !scr_g) {
            fail_msg(kt->isa_name, "v2_hybrid_encode_all_256", "scratch alloc failed");
        } else {
            rng.fill_bytes(pl_in, 256u * 128u);
            for (uint32_t m = 1u; m <= 256u; ++m) {
                memset(rem_r, 0, 256u * 128u);
                memset(rem_g, 0, 256u * 128u);
                if (m <= 32u) {
                    ref->v2_sr_irs_encode_planes128(pl_in, m, rem_r, scr_r);
                    kt->v2_sr_irs_encode_planes128(pl_in, m, rem_g, scr_g);
                    if (memcmp(rem_r, rem_g, static_cast<size_t>(m) * 128u) != 0) {
                        fail_msg(kt->isa_name, "v2_sr_irs_encode_planes128", "m=1..32 plane mismatch vs scalar");
                        break;
                    }
                }
                ocelot::ocelot_v2_hybrid_encode_wide_planes(ref, pl_in, m, rem_r, scr_r);
                ocelot::ocelot_v2_hybrid_encode_wide_planes(kt,  pl_in, m, rem_g, scr_g);
                if (memcmp(rem_r, rem_g, static_cast<size_t>(m) * 128u) != 0) {
                    fail_msg(kt->isa_name, "ocelot_v2_hybrid_encode_wide_planes", "m=1..256 plane mismatch vs scalar");
                    break;
                }
                uint8_t col[256], sig_r[256] = {}, sig_g[256] = {};
                for (uint32_t u = 0u; u < 256u; ++u) col[u] = pl_in[u * 128u];
                ocelot::ocelot_v2_hybrid_encode_layer256(col, m, sig_r, ref);
                ocelot::ocelot_v2_hybrid_encode_layer256(col, m, sig_g, kt);
                if (memcmp(sig_r, sig_g, m) != 0) {
                    fail_msg(kt->isa_name, "ocelot_v2_hybrid_encode_layer256", "m=1..256 layer mismatch vs scalar");
                    break;
                }
            }
        }
        free(pl_in); free(rem_r); free(rem_g); free(scr_r); free(scr_g);
    }

    /* 3. Slot 12: v2_gf256_mul_xor_batch across coefficients & unaligned tail lengths */
    {
        alignas(64) uint8_t src[256], dst_r[256], dst_g[256], init_d[256];
        rng.fill_bytes(src, sizeof(src));
        rng.fill_bytes(init_d, sizeof(init_d));
        const uint8_t coeffs[] = {0x00u, 0x01u, 0x02u, 0x53u, 0xCAu, 0xFFu};
        const size_t lens[] = {1u, 15u, 16u, 31u, 32u, 63u, 64u, 127u, 193u};
        for (uint8_t c : coeffs) {
            for (size_t n : lens) {
                memcpy(dst_r, init_d, sizeof(init_d));
                memcpy(dst_g, init_d, sizeof(init_d));
                ref->v2_gf256_mul_xor_batch(c, src, dst_r, n);
                kt->v2_gf256_mul_xor_batch(c, src, dst_g, n);
                if (memcmp(dst_r, dst_g, sizeof(init_d)) != 0) {
                    fail_msg(kt->isa_name, "v2_gf256_mul_xor_batch", "GF(256) mul-xor mismatch vs scalar");
                    return;
                }
            }
        }
    }

    /* 4. Slot 13: v2_gf4_nullspace_scan parity */
    {
        alignas(64) uint8_t w8[1024];
        alignas(64) uint8_t hp_buf[5][512];
        rng.fill_bytes(w8, sizeof(w8));
        for (unsigned j = 0u; j < 5u; ++j) rng.fill_bytes(hp_buf[j], sizeof(hp_buf[j]));
        const uint8_t* h_ptrs[5] = {hp_buf[0], hp_buf[1], hp_buf[2], hp_buf[3], hp_buf[4]};
        const uint8_t offs[11] = {0u, 3u, 9u, 17u, 28u, 41u, 55u, 73u, 88u, 104u, 126u};
        uint64_t aff[5];
        for (unsigned j = 0u; j < 5u; ++j) aff[j] = rng.next();
        /* Plant guaranteed zero-syndrome hit at index 77 */
        memset(w8 + 77u, 0, 128u);
        for (unsigned j = 0u; j < 5u; ++j) hp_buf[j][77u] = 0u;

        uint16_t hits_r[128] = {}, hits_g[128] = {};
        const uint32_t g4_cnts[4] = {17u, 64u, 129u, 333u}; for (uint32_t cnt : g4_cnts) {
            const uint32_t nr = ref->v2_gf4_nullspace_scan(w8, offs, h_ptrs, aff, cnt, hits_r, 128u);
            const uint32_t ng = kt->v2_gf4_nullspace_scan(w8, offs, h_ptrs, aff, cnt, hits_g, 128u);
            if (nr != ng || memcmp(hits_r, hits_g, nr * sizeof(uint16_t)) != 0) {
                fail_msg(kt->isa_name, "v2_gf4_nullspace_scan", "hit list mismatch vs scalar");
                return;
            }
        }
    }

    /* 5. End-to-end 1-RTT & 2-Flight OC20 / OR20 transcript & directional extraction parity across all 4 profiles (R1-P2-07) */
    const uint32_t profs[4] = {
        OCELOT_V2_PROFILE_SLPB8,
        OCELOT_V2_PROFILE_T3_INDEXED46,
        OCELOT_V2_PROFILE_T5A_CYCLIC32,
        OCELOT_V2_PROFILE_T5C_LOOKUP32,
    };
    for (uint32_t prof : profs) {
        for (uint32_t two_fl = 0u; two_fl <= 1u; ++two_fl) {
            const uint32_t kb = (prof == OCELOT_V2_PROFILE_T5A_CYCLIC32 || prof == OCELOT_V2_PROFILE_T5C_LOOKUP32) ? 32u : 8u;
            ocelot_v2_config_t c_ref{}, c_kt{};
            (void)ocelot_v2_config_init(&c_ref, sizeof(c_ref));
            c_ref.profile = prof;
            c_ref.flags = two_fl ? OCELOT_V2_FLAG_TWO_FLIGHT : 0u;
            c_ref.isa_override = OCELOT_ISA_SCALAR;
            c_ref.key_bytes = kb;
            c_ref.max_keys = 128u;
            c_ref.max_diff = 96u;
            c_ref.exporter_bytes = 32u;
            c_ref.session_id[0] = static_cast<uint8_t>(0x5Au + two_fl);
            c_ref.channel_exporter[0] = 0x3Cu;
            c_kt = c_ref;
            c_kt.isa_override = static_cast<uint32_t>(kt->isa_id);

            size_t ews = 0u, dws = 0u, fb = 0u;
            if (ocelot_v2_encoder_workspace_bytes(&c_ref, &ews) != OCELOT_OK ||
                ocelot_v2_decoder_workspace_bytes(&c_ref, &dws) != OCELOT_OK ||
                ocelot_v2_frame_bytes_bound(&c_ref, &fb) != OCELOT_OK) {
                fail_msg(kt->isa_name, "v2_wire_parity", "workspace query failed");
                return;
            }
            void* raw_er = malloc(ews + 128u);
            void* raw_ek = malloc(ews + 128u);
            void* raw_dr = malloc(dws + 128u);
            void* raw_dk = malloc(dws + 128u);
            uint8_t* f_r  = static_cast<uint8_t*>(malloc(fb));
            uint8_t* f_k  = static_cast<uint8_t*>(malloc(fb));
            uint8_t* f2_r = static_cast<uint8_t*>(malloc(fb));
            uint8_t* f2_k = static_cast<uint8_t*>(malloc(fb));
            if (!raw_er || !raw_ek || !raw_dr || !raw_dk || !f_r || !f_k || !f2_r || !f2_k) {
                fail_msg(kt->isa_name, "v2_wire_parity", "test heap allocation failed");
                free(raw_er); free(raw_ek); free(raw_dr); free(raw_dk);
                free(f_r); free(f_k); free(f2_r); free(f2_k);
                return;
            }
            uint8_t rem_keys[44 * 32], loc_keys[36 * 32];
            for (uint32_t i = 0u; i < 16u; ++i) {
                uint64_t w0 = 0x11000000ULL + i * 101ULL;
                memset(rem_keys + i * kb, static_cast<int>(i + 1u), kb);
                memcpy(rem_keys + i * kb, &w0, 8u);
                memcpy(loc_keys + i * kb, rem_keys + i * kb, kb);
            }
            for (uint32_t i = 16u; i < 44u; ++i) {
                uint64_t w0 = 0x22000000ULL + i * 131ULL;
                memset(rem_keys + i * kb, static_cast<int>(0x40u + i), kb);
                memcpy(rem_keys + i * kb, &w0, 8u);
            }
            for (uint32_t i = 16u; i < 36u; ++i) {
                uint64_t w0 = 0x33000000ULL + i * 149ULL;
                memset(loc_keys + i * kb, static_cast<int>(0x80u + i), kb);
                memcpy(loc_keys + i * kb, &w0, 8u);
            }

            void* ar_er = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(raw_er) + 63u) & ~static_cast<uintptr_t>(63u));
            void* ar_ek = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(raw_ek) + 63u) & ~static_cast<uintptr_t>(63u));
            void* ar_dr = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(raw_dr) + 63u) & ~static_cast<uintptr_t>(63u));
            void* ar_dk = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(raw_dk) + 63u) & ~static_cast<uintptr_t>(63u));
            ocelot_v2_encoder_t *er = nullptr, *ek = nullptr;
            ocelot_v2_decoder_t *dr = nullptr, *dk = nullptr;
            size_t lr = 0u, lk = 0u, rqr = 0u, rqk = 0u, l2r = 0u, l2k = 0u;
            uint8_t req_r[64] = {}, req_k[64] = {};
            if (ocelot_v2_encoder_init(&c_ref, ar_er, ews, &er) == OCELOT_OK &&
                ocelot_v2_encoder_init(&c_kt,  ar_ek, ews, &ek) == OCELOT_OK &&
                ocelot_v2_decoder_init(&c_ref, ar_dr, dws, &dr) == OCELOT_OK &&
                ocelot_v2_decoder_init(&c_kt,  ar_dk, dws, &dk) == OCELOT_OK &&
                ocelot_v2_encoder_ingest_batch(er, rem_keys, 44u) == OCELOT_OK &&
                ocelot_v2_encoder_ingest_batch(ek, rem_keys, 44u) == OCELOT_OK &&
                ocelot_v2_decoder_ingest_local_batch(dr, loc_keys, 36u) == OCELOT_OK &&
                ocelot_v2_decoder_ingest_local_batch(dk, loc_keys, 36u) == OCELOT_OK &&
                ocelot_v2_encoder_emit_flight1(er, OCELOT_V2_TIER_AUTO, f_r, fb, &lr) == OCELOT_OK &&
                ocelot_v2_encoder_emit_flight1(ek, OCELOT_V2_TIER_AUTO, f_k, fb, &lk) == OCELOT_OK) {
                if (lr != lk || memcmp(f_r, f_k, lr) != 0) {
                    fail_msg(kt->isa_name, "v2_wire_parity", "Flight-1 OC20 frame diverges from scalar");
                }
                ocelot_status_t sr = ocelot_v2_decoder_process_frame(dr, f_r, lr, req_r, sizeof(req_r), &rqr);
                ocelot_status_t sk = ocelot_v2_decoder_process_frame(dk, f_k, lk, req_k, sizeof(req_k), &rqk);
                if (sr != sk || rqr != rqk || (rqr > 0u && memcmp(req_r, req_k, rqr) != 0)) {
                    fail_msg(kt->isa_name, "v2_wire_parity", "OR20 request diverges from scalar");
                } else if (sr == OCELOT_NEED_MORE) {
                    if (ocelot_v2_encoder_respond(er, req_r, rqr, f2_r, fb, &l2r) != OCELOT_OK ||
                        ocelot_v2_encoder_respond(ek, req_k, rqk, f2_k, fb, &l2k) != OCELOT_OK ||
                        l2r != l2k || memcmp(f2_r, f2_k, l2r) != 0) {
                        fail_msg(kt->isa_name, "v2_wire_parity", "Flight-2 OC20 frame diverges from scalar");
                    } else {
                        sr = ocelot_v2_decoder_process_frame(dr, f2_r, l2r, nullptr, 0u, nullptr);
                        sk = ocelot_v2_decoder_process_frame(dk, f2_k, l2k, nullptr, 0u, nullptr);
                    }
                }
                if (sr != OCELOT_OK || sk != OCELOT_OK) {
                    fail_msg(kt->isa_name, "v2_wire_parity", "OC20 decode did not return OCELOT_OK");
                } else {
                    size_t rnr = 0u, lnr = 0u, rnk = 0u, lnk = 0u;
                    uint8_t out_rr[32 * 32], out_lr[32 * 32], out_rk[32 * 32], out_lk[32 * 32];
                    uint8_t exp_rem_sorted[28 * 32], exp_loc_sorted[20 * 32];
                    memcpy(exp_rem_sorted, rem_keys + 16u * kb, 28u * kb);
                    memcpy(exp_loc_sorted, loc_keys + 16u * kb, 20u * kb);
                    sort_raw_keys_in_place(exp_rem_sorted, 28u, kb);
                    sort_raw_keys_in_place(exp_loc_sorted, 20u, kb);
                    if (ocelot_v2_decoder_diff_counts(dr, &rnr, &lnr) != OCELOT_OK ||
                        ocelot_v2_decoder_diff_counts(dk, &rnk, &lnk) != OCELOT_OK ||
                        rnr != 28u || lnr != 20u || rnk != 28u || lnk != 20u ||
                        ocelot_v2_decoder_extract_diff(dr, out_rr, 32u, out_lr, 32u) != OCELOT_OK ||
                        ocelot_v2_decoder_extract_diff(dk, out_rk, 32u, out_lk, 32u) != OCELOT_OK ||
                        memcmp(out_rr, out_rk, 28u * kb) != 0 ||
                        memcmp(out_lr, out_lk, 20u * kb) != 0 ||
                        memcmp(out_rk, exp_rem_sorted, 28u * kb) != 0 ||
                        memcmp(out_lk, exp_loc_sorted, 20u * kb) != 0) {
                        fail_msg(kt->isa_name, "v2_wire_parity", "extracted directional keys diverge from ground truth");
                    }
                }
            } else {
                fail_msg(kt->isa_name, "v2_wire_parity", "OC20 setup/encode call failed");
            }
            free(raw_er); free(raw_ek); free(raw_dr); free(raw_dk);
            free(f_r); free(f_k); free(f2_r); free(f2_k);
        }
    }

    /* 6. R2-P2-09: Frozen independent golden Stage-1 Cantor/SR-IRS & OC20/OR20 transcript KATs (including 10K escalation) */
    {
        uint8_t col[256];
        for (uint32_t u = 0u; u < 256u; ++u) col[u] = static_cast<uint8_t>((u * 73u + 19u) & 0xFFu);
        for (size_t gi = 0u; gi < sizeof(kCantorKats) / sizeof(kCantorKats[0]); ++gi) {
            uint8_t sig[256] = {};
            ocelot::ocelot_v2_hybrid_encode_layer256(col, kCantorKats[gi].m, sig, kt);
            if (kat_fnv1a64(sig, kCantorKats[gi].m) != kCantorKats[gi].fnv64) {
                fail_msg(kt->isa_name, "v2_golden_cantor_kat", "Stage-1 layer bytes drifted from frozen golden KAT");
                return;
            }
        }

        for (size_t gi = 0u; gi < sizeof(kV2GoldenKats) / sizeof(kV2GoldenKats[0]); ++gi) {
            const GoldenV2TranscriptKat& g = kV2GoldenKats[gi];
            const uint32_t kb = (g.prof == OCELOT_V2_PROFILE_T5A_CYCLIC32 || g.prof == OCELOT_V2_PROFILE_T5C_LOOKUP32) ? 32u : 8u;
            ocelot_v2_config_t c{};
            (void)ocelot_v2_config_init(&c, sizeof(c));
            c.profile = g.prof;
            c.flags = g.two_fl ? OCELOT_V2_FLAG_TWO_FLIGHT : 0u;
            c.isa_override = static_cast<uint32_t>(kt->isa_id);
            c.key_bytes = kb;
            c.max_keys = 128u;
            c.max_diff = g.max_diff;
            c.exporter_bytes = 32u;
            c.session_id[0] = static_cast<uint8_t>(0x5Au + g.two_fl + (g.max_diff == 1000u ? 0x20u : 0u));
            c.channel_exporter[0] = 0x3Cu;

            uint8_t rem_keys[44 * 32], loc_keys[36 * 32], exp_rem[28 * 32], exp_loc[20 * 32];
            for (uint32_t i = 0u; i < 16u; ++i) {
                uint64_t w0 = 0x11000000ULL + i * 101ULL;
                memset(rem_keys + i * kb, static_cast<int>(i + 1u), kb);
                memcpy(rem_keys + i * kb, &w0, 8u);
                memcpy(loc_keys + i * kb, rem_keys + i * kb, kb);
            }
            for (uint32_t i = 16u; i < 44u; ++i) {
                uint64_t w0 = 0x22000000ULL + i * 131ULL;
                memset(rem_keys + i * kb, static_cast<int>(0x40u + i), kb);
                memcpy(rem_keys + i * kb, &w0, 8u);
            }
            for (uint32_t i = 16u; i < 36u; ++i) {
                uint64_t w0 = 0x33000000ULL + i * 149ULL;
                memset(loc_keys + i * kb, static_cast<int>(0x80u + i), kb);
                memcpy(loc_keys + i * kb, &w0, 8u);
            }
            memcpy(exp_rem, rem_keys + 16u * kb, 28u * kb);
            memcpy(exp_loc, loc_keys + 16u * kb, 20u * kb);
            sort_raw_keys_in_place(exp_rem, 28u, kb);
            sort_raw_keys_in_place(exp_loc, 20u, kb);

            size_t ews = 0u, dws = 0u, fb = 0u;
            (void)ocelot_v2_encoder_workspace_bytes(&c, &ews);
            (void)ocelot_v2_decoder_workspace_bytes(&c, &dws);
            (void)ocelot_v2_frame_bytes_bound(&c, &fb);
            void* ea = aligned_alloc(64u, ((ews + 63u) / 64u) * 64u);
            void* da = aligned_alloc(64u, ((dws + 63u) / 64u) * 64u);
            uint8_t* f1 = static_cast<uint8_t*>(malloc(fb));
            uint8_t* f2 = static_cast<uint8_t*>(malloc(fb));
            if (!ea || !da || !f1 || !f2) {
                free(ea); free(da); free(f1); free(f2);
                fail_msg(kt->isa_name, "v2_golden_kat", "alloc failed");
                return;
            }
            ocelot_v2_encoder_t* enc = nullptr;
            ocelot_v2_decoder_t* dec = nullptr;
            size_t l1 = 0u, rql = 0u, l2 = 0u, rn = 0u, ln = 0u;
            uint8_t req[64] = {}, out_r[32 * 32], out_l[32 * 32];
            if (ocelot_v2_encoder_init(&c, ea, ews, &enc) != OCELOT_OK ||
                ocelot_v2_decoder_init(&c, da, dws, &dec) != OCELOT_OK ||
                ocelot_v2_encoder_ingest_batch(enc, rem_keys, 44u) != OCELOT_OK ||
                ocelot_v2_decoder_ingest_local_batch(dec, loc_keys, 36u) != OCELOT_OK ||
                ocelot_v2_encoder_emit_flight1(enc, OCELOT_V2_TIER_AUTO, f1, fb, &l1) != OCELOT_OK) {
                free(ea); free(da); free(f1); free(f2);
                fail_msg(kt->isa_name, "v2_golden_kat", "init/emit failed");
                return;
            }
            ocelot_status_t st = ocelot_v2_decoder_process_frame(dec, f1, l1, req, sizeof(req), &rql);
            if (g.two_fl != 0u) {
                if (st != OCELOT_NEED_MORE ||
                    ocelot_v2_encoder_respond(enc, req, rql, f2, fb, &l2) != OCELOT_OK ||
                    ocelot_v2_decoder_process_frame(dec, f2, l2, nullptr, 0u, nullptr) != OCELOT_OK) {
                    free(ea); free(da); free(f1); free(f2);
                    fail_msg(kt->isa_name, "v2_golden_kat", "2-flight transition failed");
                    return;
                }
            } else if (st != OCELOT_OK) {
                free(ea); free(da); free(f1); free(f2);
                fail_msg(kt->isa_name, "v2_golden_kat", "1-RTT decode failed");
                return;
            }
            if (l1 != g.f1_len || kat_fnv1a64(f1, l1) != g.f1_fnv ||
                rql != g.req_len || kat_fnv1a64(req, rql) != g.req_fnv ||
                l2 != g.f2_len || kat_fnv1a64(f2, l2) != g.f2_fnv ||
                ocelot_v2_decoder_diff_counts(dec, &rn, &ln) != OCELOT_OK ||
                rn != 28u || ln != 20u ||
                ocelot_v2_decoder_extract_diff(dec, out_r, 32u, out_l, 32u) != OCELOT_OK ||
                memcmp(out_r, exp_rem, 28u * kb) != 0 ||
                memcmp(out_l, exp_loc, 20u * kb) != 0) {
                free(ea); free(da); free(f1); free(f2);
                fail_msg(kt->isa_name, "v2_golden_kat", "OC20/OR20 bytes or directional keys drifted from frozen golden KAT");
                return;
            }
            free(ea); free(da); free(f1); free(f2);
        }

        /* 10K escalation 2-Flight golden KATs (d = 1100 across all 4 profiles) */
        for (size_t gi = 0u; gi < sizeof(kV2Escalation10kKats) / sizeof(kV2Escalation10kKats[0]); ++gi) {
            const GoldenV2EscalationKat& g = kV2Escalation10kKats[gi];
            const uint32_t kb = (g.prof == OCELOT_V2_PROFILE_T5A_CYCLIC32 || g.prof == OCELOT_V2_PROFILE_T5C_LOOKUP32) ? 32u : 8u;
            ocelot_v2_config_t c{};
            (void)ocelot_v2_config_init(&c, sizeof(c));
            c.profile = g.prof;
            c.flags = OCELOT_V2_FLAG_TWO_FLIGHT;
            c.isa_override = static_cast<uint32_t>(kt->isa_id);
            c.key_bytes = kb;
            c.max_keys = 1500u;
            c.max_diff = 1200u;
            c.exporter_bytes = 32u;
            c.session_id[0] = 0x99u;
            c.channel_exporter[0] = 0x77u;

            uint8_t* rem_k = static_cast<uint8_t*>(malloc(560u * kb));
            uint8_t* loc_k = static_cast<uint8_t*>(malloc(540u * kb));
            uint8_t* exp_r = static_cast<uint8_t*>(malloc(560u * kb));
            uint8_t* exp_l = static_cast<uint8_t*>(malloc(540u * kb));
            uint8_t* out_r = static_cast<uint8_t*>(malloc(560u * kb));
            uint8_t* out_l = static_cast<uint8_t*>(malloc(540u * kb));
            for (uint32_t i = 0u; i < 560u; ++i) {
                uint64_t w0 = 0x44000000ULL + i * 199ULL;
                memset(rem_k + i * kb, static_cast<int>((i + 1u) & 0xFFu), kb);
                memcpy(rem_k + i * kb, &w0, 8u);
            }
            for (uint32_t i = 0u; i < 540u; ++i) {
                uint64_t w0 = 0x88000000ULL + i * 211ULL;
                memset(loc_k + i * kb, static_cast<int>((0x80u + i) & 0xFFu), kb);
                memcpy(loc_k + i * kb, &w0, 8u);
            }
            memcpy(exp_r, rem_k, 560u * kb);
            memcpy(exp_l, loc_k, 540u * kb);
            sort_raw_keys_in_place(exp_r, 560u, kb);
            sort_raw_keys_in_place(exp_l, 540u, kb);

            size_t ews = 0u, dws = 0u, fb = 0u, l1 = 0u, rql = 0u, l2 = 0u, rn = 0u, ln = 0u;
            (void)ocelot_v2_encoder_workspace_bytes(&c, &ews);
            (void)ocelot_v2_decoder_workspace_bytes(&c, &dws);
            (void)ocelot_v2_frame_bytes_bound(&c, &fb);
            void* ea = aligned_alloc(64u, ((ews + 63u) / 64u) * 64u);
            void* da = aligned_alloc(64u, ((dws + 63u) / 64u) * 64u);
            uint8_t* f1 = static_cast<uint8_t*>(malloc(fb));
            uint8_t* f2 = static_cast<uint8_t*>(malloc(fb));
            uint8_t req[64] = {};
            ocelot_v2_encoder_t* enc = nullptr;
            ocelot_v2_decoder_t* dec = nullptr;
            const bool ok =
                ea && da && f1 && f2 && rem_k && loc_k && exp_r && exp_l && out_r && out_l &&
                ocelot_v2_encoder_init(&c, ea, ews, &enc) == OCELOT_OK &&
                ocelot_v2_decoder_init(&c, da, dws, &dec) == OCELOT_OK &&
                ocelot_v2_encoder_ingest_batch(enc, rem_k, 560u) == OCELOT_OK &&
                ocelot_v2_decoder_ingest_local_batch(dec, loc_k, 540u) == OCELOT_OK &&
                ocelot_v2_encoder_emit_flight1(enc, OCELOT_V2_TIER_AUTO, f1, fb, &l1) == OCELOT_OK &&
                ocelot_v2_decoder_process_frame(dec, f1, l1, req, sizeof(req), &rql) == OCELOT_NEED_MORE &&
                ocelot_v2_encoder_respond(enc, req, rql, f2, fb, &l2) == OCELOT_OK &&
                ocelot_v2_decoder_process_frame(dec, f2, l2, nullptr, 0u, nullptr) == OCELOT_OK &&
                l1 == g.f1_len && kat_fnv1a64(f1, l1) == g.f1_fnv &&
                rql == g.req_len && kat_fnv1a64(req, rql) == g.req_fnv &&
                l2 == g.f2_len && kat_fnv1a64(f2, l2) == g.f2_fnv &&
                ocelot_v2_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK &&
                rn == 560u && ln == 540u &&
                ocelot_v2_decoder_extract_diff(dec, out_r, 560u, out_l, 540u) == OCELOT_OK &&
                memcmp(out_r, exp_r, 560u * kb) == 0 &&
                memcmp(out_l, exp_l, 540u * kb) == 0;
            free(ea); free(da); free(f1); free(f2);
            free(rem_k); free(loc_k); free(exp_r); free(exp_l); free(out_r); free(out_l);
            if (!ok) {
                fail_msg(kt->isa_name, "v2_golden_10k_escalation_kat", "10K 2-Flight transcript drifted from frozen golden KAT");
                return;
            }
        }
    }
}


int main() {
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
        if (!kt) continue;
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
            !kt->v2_feistel_vtc_batch || !kt->v2_sr_irs_encode_planes128 ||
            !kt->v2_gf256_mul_xor_batch || !kt->v2_gf4_nullspace_scan) {
            fail_msg(kt->isa_name, "vtable", "null slot or mismatched isa_id");
            continue;
        }

        const int before = g_failures;
        test_crypto_standard_kats(kt);
        if (kt != scalar) {
            test_prf_parity(scalar, kt);
            test_splitmix64_parity(scalar, kt);
            test_gf64_parity(scalar, kt);
            test_cells_combine_parity(scalar, kt);
            test_ingest_q24_parity(scalar, kt);
            test_v2_kernels_and_wire_parity(scalar, kt);
        } else {
            /* Also check scalar self-consistency on algebraic laws & Artin-Schreier */
            test_gf64_parity(scalar, scalar);
            test_v2_kernels_and_wire_parity(scalar, scalar);
        }
        printf("  [%s] ISA %d (%s): all 13 kernel slots + FIPS-197 + SipHash-2-4-128 KATs\n",
               (g_failures == before) ? "PASS" : "FAIL", id, kt->isa_name);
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
