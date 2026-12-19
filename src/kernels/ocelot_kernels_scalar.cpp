/*
 * Ocelot Portable Baseline Scalar Kernel Oracle (`OCELOT_ISA_SCALAR`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Strictly zero SIMD intrinsics, zero heap allocations, 100% portable 32/64-bit C++20.
 * Serves as the authoritative bit-exact reference oracle for all SIMD kernel TUs.
 */

#include "../internal/ocelot_kernels.hpp"
#include "../internal/ocelot_q24_tables.hpp"
#include "../internal/ocelot_v2_tables.hpp"
#include <string.h>

namespace ocelot {
namespace {

static inline uint32_t load_le32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static inline uint64_t load_le64(const uint8_t* p) noexcept {
    return static_cast<uint64_t>(load_le32(p)) |
           (static_cast<uint64_t>(load_le32(p + 4)) << 32);
}

static inline void store_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

static inline void store_le64(uint8_t* p, uint64_t v) noexcept {
    store_le32(p, static_cast<uint32_t>(v));
    store_le32(p + 4, static_cast<uint32_t>(v >> 32));
}

static inline uint64_t rotl64(uint64_t x, unsigned b) noexcept {
    return (x << b) | (x >> (64u - b));
}

static inline void sipround(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
    v0 += v1; v1 = rotl64(v1, 13); v1 ^= v0; v0 = rotl64(v0, 32);
    v2 += v3; v3 = rotl64(v3, 16); v3 ^= v2;
    v0 += v3; v3 = rotl64(v3, 21); v3 ^= v0;
    v2 += v1; v1 = rotl64(v1, 17); v1 ^= v2; v2 = rotl64(v2, 32);
}

static uint64_t siphash24_64(uint64_t k0, uint64_t k1, const uint8_t* in, size_t inlen) noexcept {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    const uint8_t* end = in + (inlen - (inlen & 7u));
    for (; in != end; in += 8) {
        const uint64_t m = load_le64(in);
        v3 ^= m;
        sipround(v0, v1, v2, v3);
        sipround(v0, v1, v2, v3);
        v0 ^= m;
    }
    uint64_t b = static_cast<uint64_t>(inlen & 0xFFu) << 56;
    switch (inlen & 7u) {
        case 7: b |= static_cast<uint64_t>(in[6]) << 48; [[fallthrough]];
        case 6: b |= static_cast<uint64_t>(in[5]) << 40; [[fallthrough]];
        case 5: b |= static_cast<uint64_t>(in[4]) << 32; [[fallthrough]];
        case 4: b |= static_cast<uint64_t>(in[3]) << 24; [[fallthrough]];
        case 3: b |= static_cast<uint64_t>(in[2]) << 16; [[fallthrough]];
        case 2: b |= static_cast<uint64_t>(in[1]) << 8;  [[fallthrough]];
        case 1: b |= static_cast<uint64_t>(in[0]);       break;
        case 0: break;
    }
    v3 ^= b;
    sipround(v0, v1, v2, v3);
    sipround(v0, v1, v2, v3);
    v0 ^= b;
    v2 ^= 0xFFULL;
    sipround(v0, v1, v2, v3);
    sipround(v0, v1, v2, v3);
    sipround(v0, v1, v2, v3);
    sipround(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

/* Standard 128-bit SipHash-2-4 (`v1 ^= 0xEE` before tail, `v1 ^= 0xDD` for second 64b word) */
static void siphash24_128(uint64_t k0, uint64_t k1, const uint8_t* in, size_t inlen,
                          uint64_t& out_lo, uint64_t& out_hi) noexcept {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1 ^ 0xEEULL;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    const uint8_t* end = in + (inlen - (inlen & 7u));
    for (; in != end; in += 8) {
        const uint64_t m = load_le64(in);
        v3 ^= m;
        sipround(v0, v1, v2, v3);
        sipround(v0, v1, v2, v3);
        v0 ^= m;
    }
    uint64_t b = static_cast<uint64_t>(inlen & 0xFFu) << 56;
    switch (inlen & 7u) {
        case 7: b |= static_cast<uint64_t>(in[6]) << 48; [[fallthrough]];
        case 6: b |= static_cast<uint64_t>(in[5]) << 40; [[fallthrough]];
        case 5: b |= static_cast<uint64_t>(in[4]) << 32; [[fallthrough]];
        case 4: b |= static_cast<uint64_t>(in[3]) << 24; [[fallthrough]];
        case 3: b |= static_cast<uint64_t>(in[2]) << 16; [[fallthrough]];
        case 2: b |= static_cast<uint64_t>(in[1]) << 8;  [[fallthrough]];
        case 1: b |= static_cast<uint64_t>(in[0]);       break;
        case 0: break;
    }
    v3 ^= b;
    sipround(v0, v1, v2, v3);
    sipround(v0, v1, v2, v3);
    v0 ^= b;
    v2 ^= 0xEEULL;
    sipround(v0, v1, v2, v3);
    sipround(v0, v1, v2, v3);
    sipround(v0, v1, v2, v3);
    sipround(v0, v1, v2, v3);
    out_lo = v0 ^ v1 ^ v2 ^ v3;

    v1 ^= 0xDDULL;
    sipround(v0, v1, v2, v3);
    sipround(v0, v1, v2, v3);
    sipround(v0, v1, v2, v3);
    sipround(v0, v1, v2, v3);
    out_hi = v0 ^ v1 ^ v2 ^ v3;
}

/* FIPS-197 AES S-Box & Portable Reference Block Encryption */
alignas(64) static constexpr uint8_t kAesSbox[256] = {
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

static inline uint8_t aes_xtime(uint8_t x) noexcept {
    return static_cast<uint8_t>((x << 1) ^ ((x & 0x80u) ? 0x1Bu : 0x00u));
}

static void aes128_expand_key(const uint8_t key[16], uint8_t rk[11][16]) noexcept {
    static constexpr uint8_t kRcon[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36};
    memcpy(rk[0], key, 16);
    for (unsigned r = 0; r < 10; ++r) {
        const uint8_t* prev = rk[r];
        uint8_t* next = rk[r + 1];
        uint8_t t0 = kAesSbox[prev[13]] ^ kRcon[r];
        uint8_t t1 = kAesSbox[prev[14]];
        uint8_t t2 = kAesSbox[prev[15]];
        uint8_t t3 = kAesSbox[prev[12]];
        next[0] = prev[0] ^ t0; next[1] = prev[1] ^ t1; next[2] = prev[2] ^ t2; next[3] = prev[3] ^ t3;
        for (unsigned c = 4; c < 16; c += 4) {
            next[c + 0] = prev[c + 0] ^ next[c - 4];
            next[c + 1] = prev[c + 1] ^ next[c - 3];
            next[c + 2] = prev[c + 2] ^ next[c - 2];
            next[c + 3] = prev[c + 3] ^ next[c - 1];
        }
    }
}

/* FIPS-197 10-round AES-128 Matyas-Meyer-Oseas: out = AES128_Enc(rk, in) ^ in */
static void aes128_mmo_block(const uint8_t rk[11][16], const uint8_t in[16], uint8_t out[16]) noexcept {
    uint8_t s[16];
    for (unsigned i = 0; i < 16; ++i) s[i] = in[i] ^ rk[0][i];
    for (unsigned r = 1; r <= 9; ++r) {
        uint8_t t[16];
        /* SubBytes + ShiftRows */
        t[0]  = kAesSbox[s[0]];  t[1]  = kAesSbox[s[5]];  t[2]  = kAesSbox[s[10]]; t[3]  = kAesSbox[s[15]];
        t[4]  = kAesSbox[s[4]];  t[5]  = kAesSbox[s[9]];  t[6]  = kAesSbox[s[14]]; t[7]  = kAesSbox[s[3]];
        t[8]  = kAesSbox[s[8]];  t[9]  = kAesSbox[s[13]]; t[10] = kAesSbox[s[2]];  t[11] = kAesSbox[s[7]];
        t[12] = kAesSbox[s[12]]; t[13] = kAesSbox[s[1]];  t[14] = kAesSbox[s[6]];  t[15] = kAesSbox[s[11]];
        /* MixColumns + AddRoundKey */
        for (unsigned c = 0; c < 16; c += 4) {
            const uint8_t a0 = t[c], a1 = t[c + 1], a2 = t[c + 2], a3 = t[c + 3];
            const uint8_t xr = a0 ^ a1 ^ a2 ^ a3;
            s[c + 0] = a0 ^ xr ^ aes_xtime(a0 ^ a1) ^ rk[r][c + 0];
            s[c + 1] = a1 ^ xr ^ aes_xtime(a1 ^ a2) ^ rk[r][c + 1];
            s[c + 2] = a2 ^ xr ^ aes_xtime(a2 ^ a3) ^ rk[r][c + 2];
            s[c + 3] = a3 ^ xr ^ aes_xtime(a3 ^ a0) ^ rk[r][c + 3];
        }
    }
    /* Final round (SubBytes + ShiftRows + AddRoundKey + MMO feed-forward `^ in`) */
    out[0]  = kAesSbox[s[0]]  ^ rk[10][0]  ^ in[0];
    out[1]  = kAesSbox[s[5]]  ^ rk[10][1]  ^ in[1];
    out[2]  = kAesSbox[s[10]] ^ rk[10][2]  ^ in[2];
    out[3]  = kAesSbox[s[15]] ^ rk[10][3]  ^ in[3];
    out[4]  = kAesSbox[s[4]]  ^ rk[10][4]  ^ in[4];
    out[5]  = kAesSbox[s[9]]  ^ rk[10][5]  ^ in[5];
    out[6]  = kAesSbox[s[14]] ^ rk[10][6]  ^ in[6];
    out[7]  = kAesSbox[s[3]]  ^ rk[10][7]  ^ in[7];
    out[8]  = kAesSbox[s[8]]  ^ rk[10][8]  ^ in[8];
    out[9]  = kAesSbox[s[13]] ^ rk[10][9]  ^ in[9];
    out[10] = kAesSbox[s[2]]  ^ rk[10][10] ^ in[10];
    out[11] = kAesSbox[s[7]]  ^ rk[10][11] ^ in[11];
    out[12] = kAesSbox[s[12]] ^ rk[10][12] ^ in[12];
    out[13] = kAesSbox[s[1]]  ^ rk[10][13] ^ in[13];
    out[14] = kAesSbox[s[6]]  ^ rk[10][14] ^ in[14];
    out[15] = kAesSbox[s[11]] ^ rk[10][15] ^ in[15];
}

/* Wrapping 128-bit signed add/sub helper (portable without requiring __int128 on 32-bit targets) */
static inline void vtc128_accum(uint64_t& acc_lo, uint64_t& acc_hi,
                                uint64_t v_lo, uint64_t v_hi, int32_t sign) noexcept {
    if (sign >= 0) {
        const uint64_t nlo = acc_lo + v_lo;
        const uint64_t carry = (nlo < acc_lo) ? 1ULL : 0ULL;
        acc_lo = nlo;
        acc_hi = acc_hi + v_hi + carry;
    } else {
        const uint64_t borrow = (acc_lo < v_lo) ? 1ULL : 0ULL;
        acc_lo = acc_lo - v_lo;
        acc_hi = acc_hi - v_hi - borrow;
    }
}

alignas(64) static constexpr uint16_t kScalarSqByte[256] = {
    0x0000u, 0x0001u, 0x0004u, 0x0005u, 0x0010u, 0x0011u, 0x0014u, 0x0015u, 0x0040u, 0x0041u, 0x0044u, 0x0045u, 0x0050u, 0x0051u, 0x0054u, 0x0055u,
    0x0100u, 0x0101u, 0x0104u, 0x0105u, 0x0110u, 0x0111u, 0x0114u, 0x0115u, 0x0140u, 0x0141u, 0x0144u, 0x0145u, 0x0150u, 0x0151u, 0x0154u, 0x0155u,
    0x0400u, 0x0401u, 0x0404u, 0x0405u, 0x0410u, 0x0411u, 0x0414u, 0x0415u, 0x0440u, 0x0441u, 0x0444u, 0x0445u, 0x0450u, 0x0451u, 0x0454u, 0x0455u,
    0x0500u, 0x0501u, 0x0504u, 0x0505u, 0x0510u, 0x0511u, 0x0514u, 0x0515u, 0x0540u, 0x0541u, 0x0544u, 0x0545u, 0x0550u, 0x0551u, 0x0554u, 0x0555u,
    0x1000u, 0x1001u, 0x1004u, 0x1005u, 0x1010u, 0x1011u, 0x1014u, 0x1015u, 0x1040u, 0x1041u, 0x1044u, 0x1045u, 0x1050u, 0x1051u, 0x1054u, 0x1055u,
    0x1100u, 0x1101u, 0x1104u, 0x1105u, 0x1110u, 0x1111u, 0x1114u, 0x1115u, 0x1140u, 0x1141u, 0x1144u, 0x1145u, 0x1150u, 0x1151u, 0x1154u, 0x1155u,
    0x1400u, 0x1401u, 0x1404u, 0x1405u, 0x1410u, 0x1411u, 0x1414u, 0x1415u, 0x1440u, 0x1441u, 0x1444u, 0x1445u, 0x1450u, 0x1451u, 0x1454u, 0x1455u,
    0x1500u, 0x1501u, 0x1504u, 0x1505u, 0x1510u, 0x1511u, 0x1514u, 0x1515u, 0x1540u, 0x1541u, 0x1544u, 0x1545u, 0x1550u, 0x1551u, 0x1554u, 0x1555u,
    0x4000u, 0x4001u, 0x4004u, 0x4005u, 0x4010u, 0x4011u, 0x4014u, 0x4015u, 0x4040u, 0x4041u, 0x4044u, 0x4045u, 0x4050u, 0x4051u, 0x4054u, 0x4055u,
    0x4100u, 0x4101u, 0x4104u, 0x4105u, 0x4110u, 0x4111u, 0x4114u, 0x4115u, 0x4140u, 0x4141u, 0x4144u, 0x4145u, 0x4150u, 0x4151u, 0x4154u, 0x4155u,
    0x4400u, 0x4401u, 0x4404u, 0x4405u, 0x4410u, 0x4411u, 0x4414u, 0x4415u, 0x4440u, 0x4441u, 0x4444u, 0x4445u, 0x4450u, 0x4451u, 0x4454u, 0x4455u,
    0x4500u, 0x4501u, 0x4504u, 0x4505u, 0x4510u, 0x4511u, 0x4514u, 0x4515u, 0x4540u, 0x4541u, 0x4544u, 0x4545u, 0x4550u, 0x4551u, 0x4554u, 0x4555u,
    0x5000u, 0x5001u, 0x5004u, 0x5005u, 0x5010u, 0x5011u, 0x5014u, 0x5015u, 0x5040u, 0x5041u, 0x5044u, 0x5045u, 0x5050u, 0x5051u, 0x5054u, 0x5055u,
    0x5100u, 0x5101u, 0x5104u, 0x5105u, 0x5110u, 0x5111u, 0x5114u, 0x5115u, 0x5140u, 0x5141u, 0x5144u, 0x5145u, 0x5150u, 0x5151u, 0x5154u, 0x5155u,
    0x5400u, 0x5401u, 0x5404u, 0x5405u, 0x5410u, 0x5411u, 0x5414u, 0x5415u, 0x5440u, 0x5441u, 0x5444u, 0x5445u, 0x5450u, 0x5451u, 0x5454u, 0x5455u,
    0x5500u, 0x5501u, 0x5504u, 0x5505u, 0x5510u, 0x5511u, 0x5514u, 0x5515u, 0x5540u, 0x5541u, 0x5544u, 0x5545u, 0x5550u, 0x5551u, 0x5554u, 0x5555u
};
static constexpr uint16_t kScalarRedTopNib[16] = {
    0x0000u, 0x001Bu, 0x002Du, 0x0036u, 0x005Au, 0x0041u, 0x0077u, 0x006Cu, 0x00AFu, 0x00B4u, 0x0082u, 0x0099u, 0x00F5u, 0x00EEu, 0x00D8u, 0x00C3u
};
static inline uint64_t gf64_sq_scalar(uint64_t a) noexcept {
    const uint32_t x0 = static_cast<uint32_t>(a);
    const uint32_t x1 = static_cast<uint32_t>(a >> 32);
    const uint64_t lo = static_cast<uint64_t>(kScalarSqByte[x0 & 0xFFu]) |
                        (static_cast<uint64_t>(kScalarSqByte[(x0 >> 8) & 0xFFu]) << 16) |
                        (static_cast<uint64_t>(kScalarSqByte[(x0 >> 16) & 0xFFu]) << 32) |
                        (static_cast<uint64_t>(kScalarSqByte[(x0 >> 24) & 0xFFu]) << 48);
    const uint64_t hi = static_cast<uint64_t>(kScalarSqByte[x1 & 0xFFu]) |
                        (static_cast<uint64_t>(kScalarSqByte[(x1 >> 8) & 0xFFu]) << 16) |
                        (static_cast<uint64_t>(kScalarSqByte[(x1 >> 16) & 0xFFu]) << 32) |
                        (static_cast<uint64_t>(kScalarSqByte[(x1 >> 24) & 0xFFu]) << 48);
    return lo ^ hi ^ (hi << 1) ^ (hi << 3) ^ (hi << 4) ^ static_cast<uint64_t>(kScalarRedTopNib[hi >> 60]);
}

/* Exact GF(2^64) multiply over T^64 + T^4 + T^3 + T + 1 (0x1B) */
static inline uint64_t gf64_mul_scalar(uint64_t a, uint64_t b) noexcept {
    /* 4-bit slice table (16 entries = 128 B on stack, constant-time / fast portable) */
    uint64_t tbl[16];
    tbl[0] = 0;
    tbl[1] = a;
    for (unsigned i = 2; i < 16; i += 2) {
        const uint64_t half = tbl[i >> 1];
        tbl[i] = (half << 1) ^ ((half >> 63) ? kGf64PolyLow : 0ULL);
        tbl[i + 1] = tbl[i] ^ a;
    }
    uint64_t lo = 0;
    for (int nib = 15; nib >= 0; --nib) {
        /* Shift lo left by 4 in GF(2^64) (0x1B) */
        for (int s = 0; s < 4; ++s) {
            lo = (lo << 1) ^ ((lo >> 63) ? kGf64PolyLow : 0ULL);
        }
        lo ^= tbl[(b >> (nib * 4)) & 0xFu];
    }
    return lo;
}

OCELOT_NOINLINE void scalar_prf_eval_batch(
    const OcelotPrfCtx* ctx,
    const void* keys,
    size_t count,
    uint64_t* out_prng_lo,
    uint64_t* out_prng_hi,
    uint32_t* out_tag32_odd,
    uint64_t* out_whitened_x0,
    uint64_t* io_vtc_lo,
    uint64_t* io_vtc_hi,
    int32_t vtc_sign) noexcept {
    const uint8_t* ptr = static_cast<const uint8_t*>(keys);
    const uint32_t kb = ctx->key_bytes;
    uint64_t vtc_lo = io_vtc_lo ? *io_vtc_lo : 0ULL;
    uint64_t vtc_hi = io_vtc_hi ? *io_vtc_hi : 0ULL;
    const bool want_vtc = (io_vtc_lo != nullptr && io_vtc_hi != nullptr);

    for (size_t i = 0; i < count; ++i, ptr += kb) {
        uint64_t h_lo = 0, h_hi = 0;
        uint64_t v_lo = 0, v_hi = 0;
        uint64_t wx0 = 0;

        if (ctx->prf_mode == 0u) {
            /* Mode 0: Universal SipHash-2-4-128 */
            siphash24_128(ctx->sip_item_k0, ctx->sip_item_k1, ptr, kb, h_lo, h_hi);
            if (want_vtc) {
                siphash24_128(ctx->sip_vtc_k0, ctx->sip_vtc_k1, ptr, kb, v_lo, v_hi);
            }
            if (out_whitened_x0) {
                if (kb == 4u) {
                    wx0 = static_cast<uint64_t>(load_le32(ptr));
                } else if (kb == 8u) {
                    wx0 = load_le64(ptr);
                } else {
                    wx0 = load_le64(ptr) ^ siphash24_64(ctx->sip_mix_k0, ctx->sip_mix_k1, ptr + 8, kb - 8u);
                }
            }
        } else {
            /* Mode 1: 10-round FIPS-197 AES-128-MMO (sequential 2-block chained on 32B) */
            uint8_t m0[16] = {0};
            if (kb == 4u) {
                store_le32(m0, load_le32(ptr));
                wx0 = static_cast<uint64_t>(load_le32(ptr));
            } else if (kb == 8u) {
                memcpy(m0, ptr, 8);
                wx0 = load_le64(ptr);
            } else {
                memcpy(m0, ptr, 16);
            }

            if (kb <= 16u) {
                uint8_t h_blk[16];
                aes128_mmo_block(ctx->aes_rk1, m0, h_blk);
                h_lo = load_le64(h_blk + 0);
                h_hi = load_le64(h_blk + 8);
                if (want_vtc) {
                    uint8_t v_blk[16];
                    aes128_mmo_block(ctx->aes_rk_vtc, m0, v_blk);
                    v_lo = load_le64(v_blk + 0);
                    v_hi = load_le64(v_blk + 8);
                }
                if (out_whitened_x0 && kb == 16u) {
                    uint8_t bw[16], hw[16];
                    memcpy(bw, ptr + 8, 8);
                    store_le64(bw + 8, kFeistelPadConst);
                    aes128_mmo_block(ctx->aes_rk_vtc, bw, hw);
                    wx0 = load_le64(ptr) ^ load_le64(hw);
                }
            } else {
                /* kb == 32u: Sequential 2-block chained MMO (feed-forward m1 only [C5]) */
                uint8_t t0[16], in1[16], h_blk[16];
                aes128_mmo_block(ctx->aes_rk1, m0, t0);
                for (unsigned b = 0; b < 16; ++b) in1[b] = t0[b] ^ ptr[16 + b];
                aes128_mmo_block(ctx->aes_rk2, in1, h_blk);
                for (unsigned b = 0; b < 16; ++b) h_blk[b] ^= t0[b];
                h_lo = load_le64(h_blk + 0);
                h_hi = load_le64(h_blk + 8);

                if (want_vtc) {
                    uint8_t v0[16], vin1[16], v_blk[16], cxor[16];
                    store_le64(cxor + 0, kVtcChainXorLo);
                    store_le64(cxor + 8, kVtcChainXorHi);
                    aes128_mmo_block(ctx->aes_rk_vtc, m0, v0);
                    for (unsigned b = 0; b < 16; ++b) vin1[b] = v0[b] ^ ptr[16 + b] ^ cxor[b];
                    aes128_mmo_block(ctx->aes_rk_vtc, vin1, v_blk);
                    v_lo = load_le64(v_blk + 0);
                    v_hi = load_le64(v_blk + 8);
                }
                if (out_whitened_x0) {
                    uint8_t bw0[16], w0[16], bw1[16], pad1[16], hw[16];
                    memcpy(bw0, ptr + 8, 16);
                    aes128_mmo_block(ctx->aes_rk_vtc, bw0, w0);
                    memcpy(pad1, ptr + 24, 8);
                    store_le64(pad1 + 8, kFeistelPadConst);
                    for (unsigned b = 0; b < 16; ++b) bw1[b] = w0[b] ^ pad1[b];
                    aes128_mmo_block(ctx->aes_rk_vtc, bw1, hw);
                    wx0 = load_le64(ptr) ^ load_le64(hw);
                }
            }
        }

        if (out_prng_lo) out_prng_lo[i] = h_lo;
        if (out_prng_hi) out_prng_hi[i] = h_hi | 1ULL;
        if (out_tag32_odd) out_tag32_odd[i] = static_cast<uint32_t>(h_hi >> 32) | 1u;
        if (out_whitened_x0) out_whitened_x0[i] = wx0;
        if (want_vtc) vtc128_accum(vtc_lo, vtc_hi, v_lo, v_hi, vtc_sign);
    }

    if (want_vtc) {
        *io_vtc_lo = vtc_lo;
        *io_vtc_hi = vtc_hi;
    }
}

OCELOT_NOINLINE void scalar_splitmix64_step_batch(
    uint64_t* io_state,
    const uint64_t* inc_odd,
    uint64_t* out_rand,
    size_t count) noexcept {
    for (size_t i = 0; i < count; ++i) {
        const uint64_t s = io_state[i] + inc_odd[i];
        io_state[i] = s;
        uint64_t z = (s ^ (s >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        out_rand[i] = z ^ (z >> 31);
    }
}

OCELOT_NOINLINE static void tu_gf64_inv8_batch(
    const uint64_t a1_in[8], uint64_t out[8]) noexcept {
    uint64_t pref[8];
    uint64_t acc = 1ULL;
    for (unsigned i = 0; i < 8u; ++i) {
        pref[i] = acc;
        if (a1_in[i] != 0ULL) acc = gf64_mul_scalar(acc, a1_in[i]);
    }
    auto sq_n = [](uint64_t v, unsigned n) noexcept -> uint64_t {
        for (unsigned r = 0; r < n; ++r) v = gf64_sq_scalar(v);
        return v;
    };
    const uint64_t a1  = acc;
    const uint64_t a2  = gf64_mul_scalar(gf64_sq_scalar(a1), a1);
    const uint64_t a3  = gf64_mul_scalar(gf64_sq_scalar(a2), a1);
    const uint64_t a6  = gf64_mul_scalar(sq_n(a3, 3u), a3);
    const uint64_t a7  = gf64_mul_scalar(gf64_sq_scalar(a6), a1);
    const uint64_t a14 = gf64_mul_scalar(sq_n(a7, 7u), a7);
    const uint64_t a28 = gf64_mul_scalar(sq_n(a14, 14u), a14);
    const uint64_t a56 = gf64_mul_scalar(sq_n(a28, 28u), a28);
    const uint64_t a63 = gf64_mul_scalar(sq_n(a56, 7u), a7);
    uint64_t inv_acc = gf64_sq_scalar(a63);
    for (int i = 7; i >= 0; --i) {
        const uint64_t x = a1_in[i];
        if (x == 0ULL) {
            out[i] = 0ULL;
        } else {
            out[i] = gf64_mul_scalar(inv_acc, pref[i]);
            inv_acc = gf64_mul_scalar(inv_acc, x);
        }
    }
}

OCELOT_NOINLINE void scalar_gf64_mul_batch(
    const uint64_t* a,
    const uint64_t* b,
    uint64_t* out,
    size_t count) noexcept {
    if (b == nullptr && count == 8u) { tu_gf64_inv8_batch(a, out); return; }
    for (size_t i = 0; i < count; ++i) {
        out[i] = gf64_mul_scalar(a[i], b[i]);
    }
}

OCELOT_NOINLINE void scalar_gf64_cube_batch(
    const uint64_t* x,
    uint64_t* out_x3,
    uint64_t* io_global_s3,
    size_t count) noexcept {
    uint64_t acc_s3 = io_global_s3 ? *io_global_s3 : 0ULL;
    for (size_t i = 0; i < count; ++i) {
        const uint64_t xi = x[i];
        const uint64_t x2 = gf64_sq_scalar(xi);
        const uint64_t x3 = gf64_mul_scalar(x2, xi);
        if (out_x3) out_x3[i] = x3;
        acc_s3 ^= x3;
    }
    if (io_global_s3) *io_global_s3 = acc_s3;
}

OCELOT_NOINLINE void scalar_gf64_artin_schreier_batch(
    const uint64_t* h,
    uint64_t* out_u,
    uint8_t* out_valid,
    size_t count) noexcept {
    for (size_t i = 0; i < count; ++i) {
        const uint64_t hi = h[i];
        const uint64_t tr = ((hi >> 63) ^ (hi >> 61)) & 1ULL;
        if (tr != 0ULL) {
            out_valid[i] = 0u;
            out_u[i] = 0ULL;
            continue;
        }
        uint64_t u = 0ULL;
        for (unsigned nib = 0; nib < 16; ++nib) {
            u ^= kArtinSchreierNib.tbl[nib][(hi >> (nib * 4)) & 0xFu];
        }
        out_valid[i] = 1u;
        out_u[i] = u;
    }
}

OCELOT_NOINLINE void scalar_gf64_pinsketch_accum_d32(
    const uint64_t* x,
    size_t count,
    uint64_t syndromes_odd[32]) noexcept {
    for (size_t i = 0; i < count; ++i) {
        const uint64_t xi = x[i];
        if (xi == 0ULL) continue;
        const uint64_t x2 = gf64_sq_scalar(xi);
        uint64_t p = xi;
        syndromes_odd[0] ^= p;
        for (unsigned j = 1; j < 32; ++j) {
            p = gf64_mul_scalar(p, x2);
            syndromes_odd[j] ^= p;
        }
    }
}

OCELOT_NOINLINE void scalar_gf64_mul_scalar_xor_batch(
    uint64_t scalar_c,
    const uint64_t* src,
    uint64_t* io_dst,
    size_t count) noexcept {
    if (scalar_c == 0ULL) return;
    for (size_t i = 0; i < count; ++i) {
        io_dst[i] ^= gf64_mul_scalar(scalar_c, src[i]);
    }
}

OCELOT_NOINLINE void scalar_cells_combine_homomorphic(
    void* dst_cells,
    const void* src_cells,
    size_t cell_count,
    uint32_t cell_stride_bytes,
    int32_t sign) noexcept {
    uint8_t* dst = static_cast<uint8_t*>(dst_cells);
    const uint8_t* src = static_cast<const uint8_t*>(src_cells);
    const uint32_t xor_words = (cell_stride_bytes - 8u) >> 3;
    for (size_t c = 0; c < cell_count; ++c, dst += cell_stride_bytes, src += cell_stride_bytes) {
        for (uint32_t w = 0; w < xor_words; ++w) {
            uint64_t dv, sv;
            memcpy(&dv, dst + w * 8u, sizeof(dv));
            memcpy(&sv, src + w * 8u, sizeof(sv));
            dv ^= sv;
            memcpy(dst + w * 8u, &dv, sizeof(dv));
        }
        uint32_t dt[2], st[2];
        memcpy(dt, dst + cell_stride_bytes - 8u, sizeof(dt));
        memcpy(st, src + cell_stride_bytes - 8u, sizeof(st));
        if (sign >= 0) { dt[0] += st[0]; dt[1] += st[1]; }
        else           { dt[0] -= st[0]; dt[1] -= st[1]; }
        memcpy(dst + cell_stride_bytes - 8u, dt, sizeof(dt));
    }
}

/* Fused Slot #9: Portable Direct-Scatter + Cell-0 Hoist Q24 Ingestion */
static inline uint64_t tu_load_le64(const uint8_t* p) noexcept {
    return load_le64(p);
}
static inline void tu_prf_eval_batch(
    const OcelotPrfCtx* ctx, const void* keys, size_t count,
    uint64_t* lo, uint64_t* hi, uint32_t* tag, uint64_t* wx,
    uint64_t* vtc_lo, uint64_t* vtc_hi, int32_t vtc_sign) noexcept {
    scalar_prf_eval_batch(ctx, keys, count, lo, hi, tag, wx, vtc_lo, vtc_hi, vtc_sign);
}
static inline void tu_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, uint64_t* io_s3, size_t n) noexcept {
    scalar_gf64_cube_batch(x, out_x3, io_s3, n);
}
static inline void tu_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept {
    scalar_gf64_mul_batch(a, b, out, n);
}
static inline void tu_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t n, uint64_t syn[32]) noexcept {
    scalar_gf64_pinsketch_accum_d32(x, n, syn);
}
#include "ocelot_generic_ingest_impl.hpp"


/* OCELOT_2.0 (`OC20`) Scalar Reference Kernels (`Slots 10..13`) */
#if defined(__clang__)
#  define OCELOT_SCALAR_NO_AUTOVEC _Pragma("clang loop vectorize(disable) interleave(disable)")
#else
#  define OCELOT_SCALAR_NO_AUTOVEC
#endif

OCELOT_NOINLINE static void tu_v2_aesenc1_u64x2(
    uint64_t& io_lo, uint64_t& io_hi, uint64_t rk_lo, uint64_t rk_hi) noexcept {
    uint8_t s[16], rk[16], out[16], t[16];
    for (unsigned b = 0u; b < 8u; ++b) {
        s[b]       = static_cast<uint8_t>(io_lo >> (8u * b));
        s[8u + b]  = static_cast<uint8_t>(io_hi >> (8u * b));
        rk[b]      = static_cast<uint8_t>(rk_lo >> (8u * b));
        rk[8u + b] = static_cast<uint8_t>(rk_hi >> (8u * b));
    }
    t[0]  = kAesSbox[s[0]];  t[1]  = kAesSbox[s[5]];  t[2]  = kAesSbox[s[10]]; t[3]  = kAesSbox[s[15]];
    t[4]  = kAesSbox[s[4]];  t[5]  = kAesSbox[s[9]];  t[6]  = kAesSbox[s[14]]; t[7]  = kAesSbox[s[3]];
    t[8]  = kAesSbox[s[8]];  t[9]  = kAesSbox[s[13]]; t[10] = kAesSbox[s[2]];  t[11] = kAesSbox[s[7]];
    t[12] = kAesSbox[s[12]]; t[13] = kAesSbox[s[1]];  t[14] = kAesSbox[s[6]];  t[15] = kAesSbox[s[11]];
    for (unsigned c = 0u; c < 16u; c += 4u) {
        const uint8_t a0 = t[c], a1 = t[c + 1u], a2 = t[c + 2u], a3 = t[c + 3u];
        const uint8_t xr = static_cast<uint8_t>(a0 ^ a1 ^ a2 ^ a3);
        out[c + 0u] = static_cast<uint8_t>(a0 ^ xr ^ aes_xtime(static_cast<uint8_t>(a0 ^ a1)) ^ rk[c + 0u]);
        out[c + 1u] = static_cast<uint8_t>(a1 ^ xr ^ aes_xtime(static_cast<uint8_t>(a1 ^ a2)) ^ rk[c + 1u]);
        out[c + 2u] = static_cast<uint8_t>(a2 ^ xr ^ aes_xtime(static_cast<uint8_t>(a2 ^ a3)) ^ rk[c + 2u]);
        out[c + 3u] = static_cast<uint8_t>(a3 ^ xr ^ aes_xtime(static_cast<uint8_t>(a3 ^ a0)) ^ rk[c + 3u]);
    }
    uint64_t nlo = 0ULL, nhi = 0ULL;
    for (unsigned b = 0u; b < 8u; ++b) {
        nlo |= static_cast<uint64_t>(out[b]) << (8u * b);
        nhi |= static_cast<uint64_t>(out[8u + b]) << (8u * b);
    }
    io_lo = nlo;
    io_hi = nhi;
}

static inline void tu_v2_xor128(uint8_t* dst, const uint8_t* src) noexcept {
    OCELOT_SCALAR_NO_AUTOVEC
    for (unsigned i = 0u; i < 128u; i += 8u) {
        uint64_t a, b;
        memcpy(&a, dst + i, 8u);
        memcpy(&b, src + i, 8u);
        a ^= b;
        memcpy(dst + i, &a, 8u);
    }
}

static inline void tu_v2_gf256_scale128(uint8_t* io_buf, uint8_t c) noexcept {
    const uint8_t* lo = kV2Gf256.mul_lo[c];
    const uint8_t* hi = kV2Gf256.mul_hi[c];
    OCELOT_SCALAR_NO_AUTOVEC
    for (unsigned i = 0u; i < 128u; ++i) {
        const uint8_t v = io_buf[i];
        io_buf[i] = static_cast<uint8_t>(lo[v & 15u] ^ hi[v >> 4u]);
    }
}

static inline void tu_v2_gf256_mul128_xor(uint8_t* io_dst, const uint8_t* src, uint8_t c) noexcept {
    const uint8_t* lo = kV2Gf256.mul_lo[c];
    const uint8_t* hi = kV2Gf256.mul_hi[c];
    OCELOT_SCALAR_NO_AUTOVEC
    for (unsigned i = 0u; i < 128u; ++i) {
        const uint8_t v = src[i];
        io_dst[i] ^= static_cast<uint8_t>(lo[v & 15u] ^ hi[v >> 4u]);
    }
}

static inline void tu_v2_gf256_mul128_dual_xor(uint8_t* io_a, uint8_t* io_b, const uint8_t* src, uint8_t c) noexcept {
    const uint8_t* lo = kV2Gf256.mul_lo[c];
    const uint8_t* hi = kV2Gf256.mul_hi[c];
    OCELOT_SCALAR_NO_AUTOVEC
    for (unsigned i = 0u; i < 128u; ++i) {
        const uint8_t v = src[i];
        const uint8_t p = static_cast<uint8_t>(lo[v & 15u] ^ hi[v >> 4u]);
        io_a[i] ^= p;
        io_b[i] ^= p;
    }
}

static inline void tu_v2_gf256_mul_xor_bytes(uint8_t c, const uint8_t* src, uint8_t* io_dst, size_t n) noexcept {
    if (c == 1u) {
        OCELOT_SCALAR_NO_AUTOVEC
        for (size_t i = 0u; i < n; ++i) io_dst[i] ^= src[i];
        return;
    }
    const uint8_t* lo = kV2Gf256.mul_lo[c];
    const uint8_t* hi = kV2Gf256.mul_hi[c];
    OCELOT_SCALAR_NO_AUTOVEC
    for (size_t i = 0u; i < n; ++i) {
        const uint8_t v = src[i];
        io_dst[i] ^= static_cast<uint8_t>(lo[v & 15u] ^ hi[v >> 4u]);
    }
}

static inline void tu_v2_aff_qword_to_nibble_luts(uint64_t A, uint8_t out_lo[16], uint8_t out_hi[16]) noexcept;

static inline uint32_t tu_v2_gf4_nullspace_scan_impl(
    const uint8_t* w8_window,
    const uint8_t stencil_offs[11],
    const uint8_t* const h_in_planes[5],
    const uint64_t aff_mat8x8[5],
    uint32_t count,
    uint16_t* out_hit_offsets,
    uint32_t max_hits) noexcept {
    uint8_t lo[5][16], hi[5][16];
    for (unsigned p = 0u; p < 5u; ++p) {
        tu_v2_aff_qword_to_nibble_luts(aff_mat8x8[p], lo[p], hi[p]);
    }
    uint32_t n_hits = 0u;
    OCELOT_SCALAR_NO_AUTOVEC
    for (uint32_t r = 0u; r < count; ++r) {
        uint8_t acc = 0u;
        for (unsigned k = 0u; k < 11u; ++k) acc ^= w8_window[r + stencil_offs[k]];
        for (unsigned p = 0u; p < 5u; ++p) {
            const uint8_t hv = h_in_planes[p][r];
            acc ^= static_cast<uint8_t>(lo[p][hv & 15u] ^ hi[p][hv >> 4u]);
        }
        if (acc == 0u && n_hits < max_hits) {
            out_hit_offsets[n_hits++] = static_cast<uint16_t>(r);
        }
    }
    return n_hits;
}
#include "ocelot_v2_generic_impl.hpp"

static constexpr OcelotKernelTable kScalarKernels = {
    OCELOT_ISA_SCALAR,
    "SCALAR",
    &scalar_prf_eval_batch,
    &scalar_splitmix64_step_batch,
    &scalar_gf64_mul_batch,
    &scalar_gf64_cube_batch,
    &scalar_gf64_artin_schreier_batch,
    &scalar_gf64_pinsketch_accum_d32,
    &scalar_gf64_mul_scalar_xor_batch,
    &scalar_cells_combine_homomorphic,
    &tu_ingest_q24_stream,
    &tu_v2_feistel_vtc_batch,
    &tu_v2_sr_irs_encode_planes128,
    &tu_v2_gf256_mul_xor_batch,
    &tu_v2_gf4_nullspace_scan
};

} // namespace

void ocelot_prf_ctx_init(
    OcelotPrfCtx* ctx,
    const uint8_t session_id[16],
    const uint8_t* channel_exporter,
    uint32_t exporter_bytes,
    uint32_t prf_mode,
    uint32_t key_bytes) noexcept {
    memset(ctx, 0, sizeof(*ctx));
    ctx->prf_mode  = prf_mode;
    ctx->key_bytes = key_bytes;

    const uint64_t master_k0 = load_le64(session_id + 0) ^ 0x4F43454C4F543031ULL;
    const uint64_t master_k1 = load_le64(session_id + 8) ^ 0x56315F4B44465F30ULL;

    /* Domain-separated KDF buffer: session_id[16] || exporter[0..32] || key_bytes_u32 || domain_u32 */
    uint8_t kdf_buf[56] = {0};
    memcpy(kdf_buf, session_id, 16);
    const uint32_t exp_len = (channel_exporter && exporter_bytes == 32u) ? 32u : 0u;
    if (exp_len > 0u) {
        memcpy(kdf_buf + 16, channel_exporter, 32);
    }
    store_le32(kdf_buf + 16 + exp_len, key_bytes);

    auto derive_pair = [&](uint32_t dom_tag, uint64_t& out0, uint64_t& out1) noexcept {
        store_le32(kdf_buf + 20 + exp_len, dom_tag);
        siphash24_128(master_k0, master_k1, kdf_buf, 24u + exp_len, out0, out1);
    };

    derive_pair(0x314D5449u, ctx->sip_item_k0, ctx->sip_item_k1); /* "ITM1" */
    derive_pair(0x31435456u, ctx->sip_vtc_k0,  ctx->sip_vtc_k1);  /* "VTC1" */
    derive_pair(0x3158494Du, ctx->sip_mix_k0,  ctx->sip_mix_k1);  /* "MIX1" */

    uint64_t rk2_k0 = 0, rk2_k1 = 0;
    derive_pair(0x324D5449u, rk2_k0, rk2_k1);                     /* "ITM2" */

    uint8_t raw_k[16];
    store_le64(raw_k + 0, ctx->sip_item_k0);
    store_le64(raw_k + 8, ctx->sip_item_k1);
    aes128_expand_key(raw_k, ctx->aes_rk1);

    store_le64(raw_k + 0, rk2_k0);
    store_le64(raw_k + 8, rk2_k1);
    aes128_expand_key(raw_k, ctx->aes_rk2);

    store_le64(raw_k + 0, ctx->sip_vtc_k0);
    store_le64(raw_k + 8, ctx->sip_vtc_k1);
    aes128_expand_key(raw_k, ctx->aes_rk_vtc);
}

const OcelotKernelTable* ocelot_get_kernels_scalar() noexcept {
    return &kScalarKernels;
}

} // namespace ocelot
