/*
 * Ocelot Internal SIMD Kernel Vtable & Compile-Time .rodata Tables
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Isolation contract:
 *   - Pure POD structs & function pointers ONLY (zero STL headers, zero SIMD intrinsics).
 *   - Every kernel TU compiles with its own isolated ISA flags and `-fno-exceptions -fno-rtti -fno-lto`.
 *   - Zero `.init_array` runtime constructors: all tables are `inline constexpr` in `.rodata`.
 */

#ifndef OCELOT_INTERNAL_KERNELS_HPP
#define OCELOT_INTERNAL_KERNELS_HPP

#include <stddef.h>
#include <stdint.h>
#include "ocelot.h"

#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
#  define OCELOT_NOINLINE __declspec(noinline)
#else
#  define OCELOT_NOINLINE
#endif

namespace ocelot {

/* --------------------------------------------------------------------------
 * Canonical GF(2^64) Polynomial: P(T) = T^64 + T^4 + T^3 + T + 1 (0x1B)
 * -------------------------------------------------------------------------- */

inline constexpr uint64_t kGf64PolyLow     = 0x1BULL;
inline constexpr uint64_t kGf64TraceMask64 = 0xA000000000000000ULL; /* Tr(h) = h[63] ^ h[61] */
inline constexpr uint64_t kVtcChainXorLo   = 0x6A09E667F3BCC908ULL;
inline constexpr uint64_t kVtcChainXorHi   = 0xBB67AE8584CAA73BULL;
inline constexpr uint64_t kFeistelPadConst = 0x9E3779B97F4A7C15ULL;

/*
 * Rank-63 Artin-Schreier Right-Inverse Matrix H_AS (512 B in .rodata):
 *   For any h in GF(2^64) (0x1B) with Tr(h) = ((h >> 63) ^ (h >> 61)) & 1 == 0,
 *   u = XOR_{b : (h >> b) & 1} kArtinSchreierH[b] satisfies:
 *     (u & 1) == 0  and  u^2 ^ u == h  in GF(2^64) (0x1B).
 */
alignas(64) inline constexpr uint64_t kArtinSchreierH[64] = {
    0x19C9369F278ADC02ULL, 0x84B2B22AB2383EE4ULL, 0x84B2B22AB2383EE6ULL, 0x9D7B84B495B3E3F6ULL,
    0x84B2B22AB2383EE2ULL, 0x37C470B49213F790ULL, 0x9D7B84B495B3E3FEULL, 0x0001000A0105137CULL,
    0x84B2B22AB2383EF2ULL, 0x368E964A8EDCE1FCULL, 0x37C470B49213F7B0ULL, 0x19C9368E278FDF4CULL,
    0x9D7B84B495B3E3BEULL, 0x2E4DA23CBC7D4570ULL, 0x0001000A010513FCULL, 0x84F35772BAC24232ULL,
    0x84B2B22AB2383FF2ULL, 0x37C570BA9314E4FCULL, 0x368E964A8EDCE3FCULL, 0xB377C390213CDB0EULL,
    0x37C470B49213F3B0ULL, 0x85ED5A3AA99C24F2ULL, 0x19C9368E278FD74CULL, 0xAABFF0000780000EULL,
    0x9D7B84B495B3F3BEULL, 0x84B6B3DAB03038F2ULL, 0x2E4DA23CBC7D6570ULL, 0x000511EA03494FFCULL,
    0x0001000A010553FCULL, 0xAE0C0220343C6C0EULL, 0x84F35772BAC2C232ULL, 0x800000008000000EULL,
    0x84B2B22AB2393FF2ULL, 0xB376C29C202BC97EULL, 0x37C570BA9316E4FCULL, 0x9C3062488879E6CEULL,
    0x368E964A8ED8E3FCULL, 0x0041E42C08E47E70ULL, 0xB377C3902134DB0EULL, 0x85B9B108A60F56CEULL,
    0x37C470B49203F3B0ULL, 0x19DD3B6E21F3CB4CULL, 0x85ED5A3AA9BC24F2ULL, 0x198DDF682C428AC0ULL,
    0x19C9368E27CFD74CULL, 0x04B7C68431CA84B0ULL, 0xAABFF0000700000EULL, 0x8040655489FFEFBEULL,
    0x9D7B84B494B3F3BEULL, 0x18C1354E32BFA74CULL, 0x84B6B3DAB23038F2ULL, 0xAAF613CC0F74627EULL,
    0x2E4DA23CB87D6570ULL, 0x3248B3D6B3342A8CULL, 0x000511EA0B494FFCULL, 0xB60813C00E70700EULL,
    0x0001000A110553FCULL, 0x1E0D022A05393FFCULL, 0xAE0C0220143C6C0EULL, 0x0E0C0220143C6C00ULL,
    0x84F35772FAC2C232ULL, 0xC041E55948FBFDCEULL, 0x800000000000000EULL, 0x0000000000000000ULL
};

/*
 * Hardware-verified VGF2P8AFFINEQB panels [in_byte 0..7][out_byte 0..7] (512 B in .rodata):
 *   Loading row `kArtinSchreierGfni[ib]` into a ZMM register (8 qwords = out_byte 0..7)
 *   and applying `_mm512_gf2p8affine_epi64_epi8(x_inbyte_ib, zm, 0)` evaluates all 8 output
 *   bytes across up to 8 independent 64-bit elements in parallel (8 GFNI insns per 8 solves!).
 */
alignas(64) inline constexpr uint64_t kArtinSchreierGfni[8][8] = {
    {0x005DCEC0E8DEDE7EULL, 0xE8FE3717B77E6969ULL, 0xE86980177E5E0049ULL, 0xC93749007E17007EULL, 0x01976997697E0069ULL, 0x001749003737205EULL, 0xC95E20495E5E6937ULL, 0x69207E496920005EULL},
    {0x00915A5AF7F76B57ULL, 0x7EDD2D094D17BE1EULL, 0x7C9C6A2B3731A29AULL, 0x588F3AA2B5A900B7ULL, 0x00CB3C6BB4B5821CULL, 0x80AB9A008F2D8433ULL, 0xF893263A9191BC8FULL, 0x1C26B7381E260091ULL},
    {0x00A9CECE37376737ULL, 0x5D5D630959375E5EULL, 0x50506E6D3F0904E4ULL, 0xEAD7C42413690037ULL, 0x006750673A33045AULL, 0x086D4420F7D3BA8DULL, 0xEA8DBEE489A97AF7ULL, 0x7A9E37C05E9E00A9ULL},
    {0x00E3B9B95F5F1E1BULL, 0x1D592C2A13277D41ULL, 0x1D41342C27274C41ULL, 0x19482544676600C7ULL, 0x005A051E476D4A0BULL, 0x4A6641004A064007ULL, 0x5D432E2543434542ULL, 0x01246725012400E3ULL},
    {0x00CBDEDE3737BF9DULL, 0x53F9AD63E13DFE5EULL, 0x8B86E49B5D6B3830ULL, 0x4495903805C3009DULL, 0x001522BF46251846ULL, 0xC05B300095AD6EF3ULL, 0xE4535690CBCB6695ULL, 0xC6569D085E5600CBULL},
    {0x00C4D2D2A5A51EADULL, 0x939BB48A118593BBULL, 0x93BB94B48686BAB6ULL, 0xF651588C213E0085ULL, 0x0016B31E850F8A31ULL, 0x8A3EB80E5FD3ED68ULL, 0x7E606F5E6264977FULL, 0x1F41255A1B4100C4ULL},
    {0x008DEBEB5D5D5E65ULL, 0x536B526485BFD903ULL, 0x53033A52BFBFD803ULL, 0x68EE89D837360035ULL, 0x00663B5E3551EEEDULL, 0xEEBC0300EE360035ULL, 0x530D5CB10D0D3B0EULL, 0x01B8951BA3B8008DULL},
    {0x0074676713132323ULL, 0x23132E2E232E3D30ULL, 0x23300D2E2E2E3030ULL, 0x03100E301D103010ULL, 0x20130023301E3000ULL, 0x301E300010203020ULL, 0x33100E0E10103010ULL, 0x000E1E0E02042074ULL}
};

/* Compile-time 2 KiB 4-bit nibble LUT [nibble_idx 0..15][nib_val 0..15] for non-GFNI ISAs */
struct ArtinSchreierNibLut {
    alignas(64) uint64_t tbl[16][16];
};

consteval ArtinSchreierNibLut make_artin_schreier_nib_lut() {
    ArtinSchreierNibLut out{};
    for (unsigned nib = 0; nib < 16; ++nib) {
        for (unsigned val = 0; val < 16; ++val) {
            uint64_t acc = 0;
            for (unsigned b = 0; b < 4; ++b) {
                if ((val >> b) & 1u) {
                    acc ^= kArtinSchreierH[nib * 4 + b];
                }
            }
            out.tbl[nib][val] = acc;
        }
    }
    return out;
}

inline constexpr ArtinSchreierNibLut kArtinSchreierNib = make_artin_schreier_nib_lut();

/* Compile-time VGF2P8AFFINEQB 64x64 F_2-linear Frobenius jump panels x -> x^(2^s) mod 0x1B */
struct GfniLinear64Panel {
    alignas(64) uint64_t mat[8][8];
};

consteval uint64_t gf64_sq_consteval(uint64_t a) {
    uint64_t lo = 0ULL;
    uint64_t hi = 0ULL;
    for (unsigned i = 0; i < 32u; ++i) {
        if ((a >> i) & 1ULL) lo |= (1ULL << (2u * i));
        if ((a >> (i + 32u)) & 1ULL) hi |= (1ULL << (2u * i));
    }
    constexpr uint8_t kVlut[8] = {0x00u, 0x1Bu, 0x2Du, 0x36u, 0x5Au, 0x41u, 0x77u, 0x6Cu};
    const uint64_t q = hi ^ (hi << 1);
    return lo ^ static_cast<uint64_t>(kVlut[hi >> 60]) ^ q ^ (q << 3);
}

consteval GfniLinear64Panel make_gfni_linear64_panel(const uint64_t images[64]) {
    GfniLinear64Panel out{};
    for (unsigned ib = 0; ib < 8u; ++ib) {
        for (unsigned ob = 0; ob < 8u; ++ob) {
            uint64_t w = 0ULL;
            for (unsigned obit = 0; obit < 8u; ++obit) {
                uint8_t row = 0u;
                const unsigned dst_bit = ob * 8u + obit;
                for (unsigned ibit = 0; ibit < 8u; ++ibit) {
                    if ((images[ib * 8u + ibit] >> dst_bit) & 1ULL) {
                        row |= static_cast<uint8_t>(1u << ibit);
                    }
                }
                w |= static_cast<uint64_t>(row) << ((7u - obit) * 8u);
            }
            out.mat[ib][ob] = w;
        }
    }
    return out;
}

consteval GfniLinear64Panel make_gf64_frob_gfni_panel(unsigned num_sq) {
    uint64_t imgs[64]{};
    for (unsigned b = 0; b < 64u; ++b) {
        uint64_t v = 1ULL << b;
        for (unsigned s = 0; s < num_sq; ++s) {
            v = gf64_sq_consteval(v);
        }
        imgs[b] = v;
    }
    return make_gfni_linear64_panel(imgs);
}

consteval bool gfni_panel_matches_ref(const GfniLinear64Panel& p, const uint64_t ref[8][8]) {
    for (unsigned ib = 0; ib < 8u; ++ib) {
        for (unsigned ob = 0; ob < 8u; ++ob) {
            if (p.mat[ib][ob] != ref[ib][ob]) return false;
        }
    }
    return true;
}

static_assert(gfni_panel_matches_ref(make_gfni_linear64_panel(kArtinSchreierH), kArtinSchreierGfni),
              "GFNI 64x64 bit-matrix packing mismatch across 64 words");

inline constexpr GfniLinear64Panel kGf64Frob7Gfni  = make_gf64_frob_gfni_panel(7u);
inline constexpr GfniLinear64Panel kGf64Frob14Gfni = make_gf64_frob_gfni_panel(14u);
inline constexpr GfniLinear64Panel kGf64Frob28Gfni = make_gf64_frob_gfni_panel(28u);

/* --------------------------------------------------------------------------
 * Pre-Expanded Session PRF & KDF Context (64 B aligned POD)
 * -------------------------------------------------------------------------- */

struct alignas(64) OcelotPrfCtx {
    uint8_t  aes_rk1[11][16];     /* FIPS-197 10R AES-128 round keys: Role A block 0 */
    uint8_t  aes_rk2[11][16];     /* FIPS-197 10R AES-128 round keys: Role A 32B chained block 1 */
    uint8_t  aes_rk_vtc[11][16];  /* FIPS-197 10R AES-128 round keys: 128b VTC & Feistel whitening */
    uint64_t sip_item_k0;         /* SipHash-2-4-128 Role A key */
    uint64_t sip_item_k1;
    uint64_t sip_vtc_k0;          /* SipHash-2-4-128 VTC key */
    uint64_t sip_vtc_k1;
    uint64_t sip_mix_k0;          /* SipHash-2-4-64 Feistel lane-0 whitening key */
    uint64_t sip_mix_k1;
    uint32_t prf_mode;            /* 0 = SipHash-2-4-128, 1 = 10R FIPS-197 AES-128-MMO */
    uint32_t key_bytes;           /* 4, 8, 16, or 32 */
};

void ocelot_prf_ctx_init(
    OcelotPrfCtx* ctx,
    const uint8_t session_id[16],
    const uint8_t* channel_exporter,
    uint32_t exporter_bytes,
    uint32_t prf_mode,
    uint32_t key_bytes) noexcept;

/* --------------------------------------------------------------------------
 * Exact Kernel Vtable Contract (`OcelotKernelTable`)
 *
 * Bit-identity contract across all 9 TUs:
 *   1. `prf_eval_batch`:
 *      Evaluates `count` contiguous keys (`stride = ctx->key_bytes` in {4, 8, 16, 32}).
 *      - Mode 0 (`SipHash-2-4-128`, standard `v1 ^= 0xee` 128b output):
 *          `(h_lo, h_hi) = SipHash24_128(sip_item_k0, sip_item_k1, key_ptr, key_bytes)`
 *          `(v_lo, v_hi) = SipHash24_128(sip_vtc_k0,  sip_vtc_k1,  key_ptr, key_bytes)`
 *          `whitened_x0`: `load_le32(key_ptr)` (4B), `load_le64(key_ptr)` (8B), or
 *          `load_le64(key_ptr) ^ SipHash24_64(sip_mix_k0, sip_mix_k1, key_ptr + 8, key_bytes - 8)` (16B/32B).
 *      - Mode 1 (`10-round FIPS-197 AES-128-MMO`, sequential 2-block chained on 32B):
 *          Pack 16B block `m0`: `[le64(load_le32(p)), 0]` (4B), `[load_le64(p), 0]` (8B), `p[0..15]` (16B/32B).
 *          * For 4B/8B/16B:
 *              `H_item = AES128_Enc(aes_rk1, m0) ^ m0` -> `(h_lo, h_hi)` (LE)
 *              `H_vtc  = AES128_Enc(aes_rk_vtc, m0) ^ m0` -> `(v_lo, v_hi)` (LE)
 *              If 16B: `bw = [load_le64(p+8), kFeistelPadConst]`, `hw = AES128_Enc(aes_rk_vtc, bw) ^ bw`,
 *                      `whitened_x0 = load_le64(p) ^ load_le64(hw)`.
 *          * For 32B (`m1 = p[16..31]`):
 *              `t0 = AES128_Enc(aes_rk1, m0) ^ m0`; `in1 = t0 ^ m1`;
 *              `H_item = AES128_Enc(aes_rk2, in1) ^ m1` -> `(h_lo, h_hi)` (LE)
 *              `v0 = AES128_Enc(aes_rk_vtc, m0) ^ m0`; `vin1 = v0 ^ m1 ^ [kVtcChainXorLo, kVtcChainXorHi]`;
 *              `H_vtc  = AES128_Enc(aes_rk_vtc, vin1) ^ vin1` -> `(v_lo, v_hi)` (LE)
 *              `bw0 = p[8..23]`; `w0 = AES128_Enc(aes_rk_vtc, bw0) ^ bw0`;
 *              `bw1 = w0 ^ [load_le64(p+24), kFeistelPadConst]`; `hw = AES128_Enc(aes_rk_vtc, bw1) ^ bw1`;
 *              `whitened_x0 = load_le64(p) ^ load_le64(hw)`.
 *      - Outputs (each pointer except `keys` and `ctx` may be nullptr when unused):
 *          `out_prng_lo[i]     = h_lo`
 *          `out_prng_hi[i]     = h_hi | 1ULL`
 *          `out_tag32_odd[i]   = ((uint32_t)(h_hi >> 32)) | 1u`
 *          `out_whitened_x0[i] = whitened_x0`
 *          If `io_vtc_lo && io_vtc_hi`: wrapping 128-bit add (`vtc_sign >= 0`) or sub (`vtc_sign < 0`)
 *          of `(v_hi : v_lo)` into `(*io_vtc_hi : *io_vtc_lo)`.
 *          Domain-separation & integrity note: `out_tag32_odd` intentionally aliases the upper 31 bits
 *          of `out_prng_hi` as a fast per-cell peeling pre-filter; end-to-end soundness relies strictly on
 *          the independent `128`-bit `H_vtc` commitment (`sip_vtc_k*` / `aes_rk_vtc`). In AES-128-MMO mode,
 *          Feistel whitening reuses `aes_rk_vtc` with `kFeistelPadConst` (distinct from `kVtcChainXor*`).
 *
 *   2. `splitmix64_step_batch`:
 *      `s = io_state[i] + inc_odd[i]; io_state[i] = s;`
 *      `z = (s ^ (s >> 30)) * 0xBF58476D1CE4E5B9ULL;`
 *      `z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;`
 *      `out_rand[i] = z ^ (z >> 31);`
 *
 *   3. `gf64_mul_batch`: `out[i] = a[i] * b[i] mod (T^64 + T^4 + T^3 + T + 1)`;
 *      when `b == nullptr && count == 8`, computes fused 8-lane Itoh-Tsujii inversion
 *      `out[i] = a[i]^(2^64 - 2)` (`0 -> 0`, alias-safe for `out == a`).
 *   4. `gf64_cube_batch`: `x3 = x[i]^3`; writes `out_x3[i]` (if non-null) & XORs into `*io_global_s3` (if non-null).
 *   5. `gf64_artin_schreier_batch`: checks `((h[i]>>63)^(h[i]>>61))&1 == 0` -> `out_valid[i]`, `out_u[i] = H_AS * h[i]`.
 *   6. `gf64_pinsketch_accum_d32`: XOR-accumulates `x[i]^(2*j + 1)` (`j = 0..31`) into `syndromes_odd[0..31]`.
 *   7. `gf64_mul_scalar_xor_batch`: `io_dst[i] ^= scalar_c * src[i]` in GF(2^64) (0x1B).
 *   8. `cells_combine_homomorphic`: For `cell_count` cells of `cell_stride_bytes` in {16, 32, 48, 80},
 *      XORs the leading `cell_stride_bytes - 8` bytes and adds (`sign >= 0`) or subtracts (`sign < 0`)
 *      the trailing `uint32_t tag_sum` (at `stride - 8`) and `int32_t count` (at `stride - 4`) mod 2^32.
 *   9. `ingest_q24_stream`: Fused per-ISA Q24*Q15 skip-sampling + PRF + GF(2^64) + homomorphic cell
 *      scatter with linear Cell-0 hoisting (`sched_id` in {0, 1, 2}, `max_cells <= OCELOT_MAX_CELL`).
 *      Produces 100% bit-exact identical cells, VTC, `global_s3`, and `pinsketch_odd` as scalar oracle.
 * -------------------------------------------------------------------------- */


/* --------------------------------------------------------------------------
 * OCELOT_2.0 (`OC20`) 4-Round AES-Feistel PRP & DualVtc Context (128 B POD)
 * -------------------------------------------------------------------------- */

enum OcelotV2PrpOp : uint32_t {
    OCELOT_V2_PRP_FWD8_VTC      = 0u, /* 8B key -> 64b y + signed DualVtc */
    OCELOT_V2_PRP_INV8_VTC      = 1u, /* 64b y -> 8B key + signed DualVtc */
    OCELOT_V2_PRP_KEY32_WHITEN  = 2u, /* 32B key -> whitened h0 + 128b primary + 32b dependent guard DualVtc */
    OCELOT_V2_PRP_KEY32_RAW_H0  = 3u, /* 32B key -> raw LE h0 + 128b primary + 32b dependent guard DualVtc */
    OCELOT_V2_PRP_AES2_MAC16    = 4u  /* Single 16B block 2-round AES chain (in_buf=16B, count=rk_pair_code, out_buf=16B) */
};

struct alignas(64) OcelotV2PrpCtx {
    uint8_t  rk[6][16];           /* 6 128-bit round keys derived from session_id (+ optional channel_exporter) */
    uint64_t kseed;               /* 64-bit auxiliary domain-separated Sign / T3 / Subcase-B salt */
    uint64_t pad_reserved[3];
};

struct OcelotKernelTable {
    ocelot_isa_t isa_id;
    const char*  isa_name;

    void (*prf_eval_batch)(
        const OcelotPrfCtx* ctx,
        const void* keys,
        size_t count,
        uint64_t* out_prng_lo,
        uint64_t* out_prng_hi,
        uint32_t* out_tag32_odd,
        uint64_t* out_whitened_x0,
        uint64_t* io_vtc_lo,
        uint64_t* io_vtc_hi,
        int32_t vtc_sign) noexcept;

    void (*splitmix64_step_batch)(
        uint64_t* io_state,
        const uint64_t* inc_odd,
        uint64_t* out_rand,
        size_t count) noexcept;

    void (*gf64_mul_batch)(
        const uint64_t* a,
        const uint64_t* b,
        uint64_t* out,
        size_t count) noexcept;

    void (*gf64_cube_batch)(
        const uint64_t* x,
        uint64_t* out_x3,
        uint64_t* io_global_s3,
        size_t count) noexcept;

    void (*gf64_artin_schreier_batch)(
        const uint64_t* h,
        uint64_t* out_u,
        uint8_t* out_valid,
        size_t count) noexcept;

    void (*gf64_pinsketch_accum_d32)(
        const uint64_t* x,
        size_t count,
        uint64_t syndromes_odd[32]) noexcept;

    void (*gf64_mul_scalar_xor_batch)(
        uint64_t scalar_c,
        const uint64_t* src,
        uint64_t* io_dst,
        size_t count) noexcept;

    void (*cells_combine_homomorphic)(
        void* dst_cells,
        const void* src_cells,
        size_t cell_count,
        uint32_t cell_stride_bytes,
        int32_t sign) noexcept;

    void (*ingest_q24_stream)(
        const OcelotPrfCtx* prf_ctx,
        const void* keys,
        size_t key_count,
        int32_t sign,
        uint32_t sched_id,
        uint32_t max_cells,
        uint32_t cell_stride_bytes,
        uint32_t is_pair3,
        uint32_t upper_limbs,
        uint32_t want_global_s3,
        uint32_t want_pinsketch,
        uint8_t* io_cells,
        uint64_t* io_vtc_lo,
        uint64_t* io_vtc_hi,
        uint64_t* io_global_s3,
        uint64_t* io_pinsketch_odd) noexcept;

    void (*v2_feistel_vtc_batch)(
        const OcelotV2PrpCtx* prp,
        const void* in_buf,
        size_t count,
        uint32_t op_mode,
        void* out_buf,
        uint64_t* io_vtc_lo,
        uint64_t* io_vtc_hi,
        uint32_t* io_vtc_g32,
        int32_t vtc_sign) noexcept;

    void (*v2_sr_irs_encode_planes128)(
        const uint8_t* planes_256x128,
        uint32_t m_checks,
        uint8_t* out_rem_256x128,
        uint8_t* scratch_44k) noexcept;

    void (*v2_gf256_mul_xor_batch)(
        uint8_t coeff_gf256,
        const uint8_t* src,
        uint8_t* io_dst,
        size_t byte_count) noexcept;

    uint32_t (*v2_gf4_nullspace_scan)(
        const uint8_t* w8_window,
        const uint8_t stencil_offs[11],
        const uint8_t* const h_in_planes[5],
        const uint64_t aff_mat8x8[5],
        uint32_t count,
        uint16_t* out_hit_offsets,
        uint32_t max_hits) noexcept;
};

/* Per-TU immutable `.rodata` kernel-table getters (one per isolated translation unit) */
const OcelotKernelTable* ocelot_get_kernels_scalar() noexcept;
const OcelotKernelTable* ocelot_get_kernels_ssse3() noexcept;
const OcelotKernelTable* ocelot_get_kernels_avx2() noexcept;
const OcelotKernelTable* ocelot_get_kernels_avx2_gfni() noexcept;
const OcelotKernelTable* ocelot_get_kernels_avx512() noexcept;
const OcelotKernelTable* ocelot_get_kernels_avx512_gfni_vaes() noexcept;
const OcelotKernelTable* ocelot_get_kernels_neon_v80() noexcept;
const OcelotKernelTable* ocelot_get_kernels_neon_pmull() noexcept;
const OcelotKernelTable* ocelot_get_kernels_wasm_simd128() noexcept;


/* Runtime dispatcher (`src/core/ocelot_dispatch.cpp`) */
const OcelotKernelTable* ocelot_resolve_kernels(
    ocelot_isa_t isa_override,
    ocelot_status_t* status_out = nullptr) noexcept;

} // namespace ocelot

#endif /* OCELOT_INTERNAL_KERNELS_HPP */
