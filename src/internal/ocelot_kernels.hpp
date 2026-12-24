/*
 * Ocelot Internal SIMD Kernel Vtable & Compile-Time .rodata Tables
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Isolation contract:
 *   - Pure POD structs & function pointers ONLY (zero STL headers, zero SIMD intrinsics).
 *   - Every kernel TU compiles with its own isolated ISA flags and `-fno-exceptions -fno-rtti -fno-lto`.
 *   - Zero `.init_array` runtime constructors & zero COMDAT groups: shared tables live once in `.rodata`.
 */

#ifndef OCELOT_INTERNAL_KERNELS_HPP
#define OCELOT_INTERNAL_KERNELS_HPP

#include <stddef.h>
#include <stdint.h>
#include "ocelot_portability.hpp"
#include "ocelot.h"
#include "ocelot_sync_kernels.hpp"

#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
#  define OCELOT_NOINLINE __declspec(noinline)
#else
#  define OCELOT_NOINLINE
#endif

#if defined(OCELOT_SWIFTPM)
#  if defined(__aarch64__) || defined(_M_ARM64)
#    ifndef OCELOT_HAS_KERNEL_NEON_V80
#      define OCELOT_HAS_KERNEL_NEON_V80 1
#    endif
#    ifndef OCELOT_HAS_KERNEL_NEON_PMULL
#      define OCELOT_HAS_KERNEL_NEON_PMULL 1
#    endif
#  elif defined(__x86_64__) || defined(_M_X64)
#    ifndef OCELOT_HAS_KERNEL_SSSE3
#      define OCELOT_HAS_KERNEL_SSSE3 1
#    endif
#    ifndef OCELOT_HAS_KERNEL_SYNC_SSSE3
#      define OCELOT_HAS_KERNEL_SYNC_SSSE3 1
#    endif
#    ifndef OCELOT_HAS_KERNEL_AVX2
#      define OCELOT_HAS_KERNEL_AVX2 1
#    endif
#    ifndef OCELOT_HAS_KERNEL_AVX2_GFNI
#      define OCELOT_HAS_KERNEL_AVX2_GFNI 1
#    endif
#    ifndef OCELOT_HAS_KERNEL_AVX512
#      define OCELOT_HAS_KERNEL_AVX512 1
#    endif
#    ifndef OCELOT_HAS_KERNEL_AVX512_GFNI_VAES
#      define OCELOT_HAS_KERNEL_AVX512_GFNI_VAES 1
#    endif
#  elif defined(__wasm__) || defined(__wasm32__) || defined(__wasm64__) || defined(__wasm_simd128__)
#    ifndef OCELOT_HAS_KERNEL_WASM_SIMD128
#      define OCELOT_HAS_KERNEL_WASM_SIMD128 1
#    endif
#  endif
#endif

namespace ocelot {

/* --------------------------------------------------------------------------
 * Canonical GF(2^64) Polynomial: P(T) = T^64 + T^4 + T^3 + T + 1 (0x1B)
 * -------------------------------------------------------------------------- */

static constexpr uint64_t kGf64PolyLow     = 0x1BULL;
static constexpr uint64_t kGf64TraceMask64 = 0xA000000000000000ULL; /* Tr(h) = h[63] ^ h[61] */
static constexpr uint64_t kVtcChainXorLo   = 0x6A09E667F3BCC908ULL;
static constexpr uint64_t kVtcChainXorHi   = 0xBB67AE8584CAA73BULL;
static constexpr uint64_t kFeistelPadConst = 0x9E3779B97F4A7C15ULL;

/* Shared Mersenne prime F_{2^61 - 1} arithmetic & SipHash-2-4 round (0 floats, 0 COMDAT) */
static constexpr uint64_t kFp61Prime = 0x1FFFFFFFFFFFFFFFULL; /* 2^61 - 1 */

static inline uint64_t ocelot_fp61_add(uint64_t a, uint64_t b) noexcept {
    uint64_t s = a + b;
    if (s >= kFp61Prime) s -= kFp61Prime;
    return s;
}

static inline uint64_t ocelot_fp61_sub(uint64_t a, uint64_t b) noexcept {
    return (a >= b) ? (a - b) : (kFp61Prime - (b - a));
}

static inline uint64_t ocelot_fp61_mul(uint64_t a, uint64_t b) noexcept {
#if defined(__SIZEOF_INT128__)
    __extension__ typedef unsigned __int128 ocelot_fp61_u128_t;
    const ocelot_fp61_u128_t p = static_cast<ocelot_fp61_u128_t>(a) * static_cast<ocelot_fp61_u128_t>(b);
    const uint64_t lo = static_cast<uint64_t>(p) & kFp61Prime;
    const uint64_t hi = static_cast<uint64_t>(p >> 61u);
    uint64_t s = lo + hi;
    s = (s & kFp61Prime) + (s >> 61u);
    if (s >= kFp61Prime) s -= kFp61Prime;
    return s;
#else
    const uint64_t a0 = static_cast<uint32_t>(a);
    const uint64_t a1 = a >> 32u;
    const uint64_t b0 = static_cast<uint32_t>(b);
    const uint64_t b1 = b >> 32u;
    const uint64_t p00 = a0 * b0;
    const uint64_t p01 = a0 * b1;
    const uint64_t p10 = a1 * b0;
    const uint64_t p11 = a1 * b1;
    const uint64_t mid = (p00 >> 32u) + static_cast<uint32_t>(p01) + static_cast<uint32_t>(p10);
    const uint64_t lo64 = (p00 & 0xFFFFFFFFULL) | (mid << 32u);
    const uint64_t hi64 = p11 + (p01 >> 32u) + (p10 >> 32u) + (mid >> 32u);
    const uint64_t lo = lo64 & kFp61Prime;
    const uint64_t hi = (lo64 >> 61u) | (hi64 << 3u);
    uint64_t s = lo + hi;
    s = (s & kFp61Prime) + (s >> 61u);
    if (s >= kFp61Prime) s -= kFp61Prime;
    return s;
#endif
}

static inline void ocelot_sipround(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
    auto rotl64 = [](uint64_t x, unsigned b) noexcept -> uint64_t {
        return (x << b) | (x >> (64u - b));
    };
    v0 += v1;
    v1 = rotl64(v1, 13u);
    v1 ^= v0;
    v0 = rotl64(v0, 32u);
    v2 += v3;
    v3 = rotl64(v3, 16u);
    v3 ^= v2;
    v0 += v3;
    v3 = rotl64(v3, 21u);
    v3 ^= v0;
    v2 += v1;
    v1 = rotl64(v1, 17u);
    v1 ^= v2;
    v2 = rotl64(v2, 32u);
}

/* Primitive Reed-Solomon GF(256) (0x11D: x^8 + x^4 + x^3 + x^2 + 1) shared split tables */
consteval uint8_t v2_gf256_mul_0x11d_ce(uint8_t a, uint8_t b) {
    uint8_t acc = 0u;
    for (unsigned i = 0u; i < 8u; ++i) {
        if ((b >> i) & 1u) acc ^= a;
        const uint8_t hi = static_cast<uint8_t>(a & 0x80u);
        a = static_cast<uint8_t>(a << 1u);
        if (hi) a ^= 0x1Du;
    }
    return acc;
}

struct V2Gf256SplitTables {
    alignas(64) uint8_t lo[256][16];
    alignas(64) uint8_t hi[256][16];
    alignas(64) uint8_t exp_pow[256];
};

consteval V2Gf256SplitTables v2_make_gf256_split_tables() {
    V2Gf256SplitTables t{};
    for (unsigned c = 0u; c < 256u; ++c) {
        for (unsigned n = 0u; n < 16u; ++n) {
            t.lo[c][n] = v2_gf256_mul_0x11d_ce(static_cast<uint8_t>(c), static_cast<uint8_t>(n));
            t.hi[c][n] = v2_gf256_mul_0x11d_ce(static_cast<uint8_t>(c), static_cast<uint8_t>(n << 4u));
        }
    }
    uint8_t cur = 1u;
    for (unsigned k = 0u; k < 255u; ++k) {
        t.exp_pow[k] = cur;
        cur = v2_gf256_mul_0x11d_ce(cur, 0x02u);
    }
    t.exp_pow[255] = 1u;
    return t;
}

extern const V2Gf256SplitTables kV2Gf256Tbl;

/*
 * Rank-63 Artin-Schreier Right-Inverse Matrix H_AS (512 B in .rodata):
 *   For any h in GF(2^64) (0x1B) with Tr(h) = ((h >> 63) ^ (h >> 61)) & 1 == 0,
 *   u = XOR_{b : (h >> b) & 1} kArtinSchreierH[b] satisfies:
 *     (u & 1) == 0  and  u^2 ^ u == h  in GF(2^64) (0x1B).
 */
struct ArtinSchreierNibLut {
    alignas(64) uint64_t tbl[16][16];
};

consteval ArtinSchreierNibLut make_artin_schreier_nib_lut(const uint64_t as_h[64]) {
    ArtinSchreierNibLut out{};
    for (unsigned nib = 0; nib < 16; ++nib) {
        for (unsigned val = 0; val < 16; ++val) {
            uint64_t acc = 0;
            for (unsigned b = 0; b < 4; ++b) {
                if ((val >> b) & 1u) {
                    acc ^= as_h[nib * 4 + b];
                }
            }
            out.tbl[nib][val] = acc;
        }
    }
    return out;
}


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

consteval ArtinSchreierNibLut make_artin_schreier_nib_lut_ce() {
    constexpr uint64_t kAsH[64] = {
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
    return make_artin_schreier_nib_lut(kAsH);
}

alignas(64) extern const uint64_t kArtinSchreierH[64];
alignas(64) extern const uint64_t kArtinSchreierGfni[8][8];
extern const ArtinSchreierNibLut kArtinSchreierNib;
extern const GfniLinear64Panel kGf64Frob7Gfni;
extern const GfniLinear64Panel kGf64Frob14Gfni;
extern const GfniLinear64Panel kGf64Frob28Gfni;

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
 *   4. `gf64_cube_batch`: `out_x3[i] = x[i]^3` in GF(2^64) (0x1B).
 *   5. `gf64_artin_schreier_batch`: checks `((h[i]>>63)^(h[i]>>61))&1 == 0` -> `out_valid[i]`, `out_u[i] = H_AS * h[i]`.
 *   6. `gf64_pinsketch_accum_d32`: XOR-accumulates `x[i]^(2*j + 1)` (`j = 0..31`) into `syndromes_odd[0..31]`.
 *   7. `gf64_mul_scalar_xor_batch`: `io_dst[i] ^= scalar_c * src[i]` in GF(2^64) (0x1B).
 *   8. `cells_combine_homomorphic`: For `cell_count` cells of `cell_stride_bytes` in {32, 48, 80},
 *      XORs the leading `cell_stride_bytes - 8` bytes and adds (`sign >= 0`) or subtracts (`sign < 0`)
 *      the trailing `uint32_t tag_sum` (at `stride - 8`) and `int32_t count` (at `stride - 4`) mod 2^32.
 *   9. `ingest_q24_stream`: Fused per-ISA Q24*Q15 skip-sampling + PRF + GF(2^64) + homomorphic cell
 *      scatter with linear Cell-0 hoisting (`sched_id` in {0, 1, 2}, `max_cells <= OCELOT_MAX_CELL`).
 *      Produces 100% bit-exact identical cells, VTC, and `pinsketch_odd` as scalar oracle.
 * -------------------------------------------------------------------------- */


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
        uint32_t upper_limbs,
        uint32_t want_pinsketch,
        uint8_t* io_cells,
        uint64_t* io_vtc_lo,
        uint64_t* io_vtc_hi,
        uint64_t* io_pinsketch_odd) noexcept;

    void (*sync_ingest_tile)(
        const OcelotSyncPrpCtx* prp,
        const uint8_t* keys,
        uint32_t count,
        OcelotSyncIngestTile* tile,
        OcelotSyncAccumulators* accum) noexcept;

    void (*sync_locator_batch)(
        const OcelotSyncPrpCtx* prp,
        const uint64_t* locators,
        uint32_t count,
        uint64_t* coords,
        uint8_t* coeff11) noexcept;

    void (*sync_bch3_batch)(
        const OcelotSyncBch3Input* input,
        OcelotSyncBch3Result* output,
        uint32_t count,
        OcelotSyncKernelScratch* scratch) noexcept;

    uint32_t (*sync_binary_factor)(
        OcelotSyncBinarySystem* system,
        OcelotSyncKernelScratch* scratch) noexcept;

    void (*sync_binary_backsub)(
        const OcelotSyncBinarySystem* system,
        OcelotSyncBinarySolution* solution,
        OcelotSyncKernelScratch* scratch) noexcept;

    void (*sync_recover_tile)(
        const OcelotSyncPrpCtx* prp,
        const uint64_t* locators,
        const uint8_t* payload,
        uint32_t payload_stride,
        uint32_t count,
        uint8_t* raw_keys,
        uint64_t* hash0,
        uint64_t* hash1) noexcept;

    void (*kv_moments_batch)(
        const uint64_t* weights,
        const uint64_t* keys_flat,
        uint32_t limbs,
        uint64_t alpha,
        size_t count,
        uint64_t* out_s1,
        uint64_t* out_s2,
        uint64_t* out_upper) noexcept;

    uint64_t (*kv_cells_xor_purity_scan)(
        uint8_t* dst_cells,
        const uint8_t* src_cells,
        size_t cell_count,
        uint32_t cell_stride,
        uint32_t mode,
        int32_t sign) noexcept;

    void (*page_digest_tags_syndromes)(
        const OcelotPrfCtx* prf_ctx,
        uint32_t page_no,
        const uint8_t* page_data,
        uint32_t page_bytes,
        uint32_t syndrome_rows,
        uint8_t out_digest16[16],
        uint8_t* out_tags96,
        uint8_t* out_syndromes) noexcept;

    void (*page_cauchy0x11d_apply_64b)(
        uint8_t* io_dst,
        const uint8_t* const* srcs,
        const uint8_t* coeffs,
        uint32_t num_srcs,
        uint32_t subblock_bytes) noexcept;
};

struct alignas(64) OcelotKvCellRamHdr {
    int32_t  count;
    uint32_t meta32;
    uint64_t s0;
    uint64_t s1;
    uint64_t s2;
    uint64_t upper[4];
};
static_assert(sizeof(OcelotKvCellRamHdr) == 64u, "OcelotKvCellRamHdr must be exactly 64 bytes");

static_assert(sizeof(void*) != 4u || sizeof(OcelotKernelTable) == 84u,
              "ILP32 OcelotKernelTable must be 84 bytes (2 metadata + 19 function slots)");
static_assert(sizeof(void*) != 8u || sizeof(OcelotKernelTable) == 168u,
              "LP64 OcelotKernelTable must be 168 bytes (2 metadata + 19 function slots)");
static_assert(sizeof(void*) != 8u || (
    offsetof(OcelotKernelTable, isa_id)                     ==   0u &&
    offsetof(OcelotKernelTable, isa_name)                   ==   8u &&
    offsetof(OcelotKernelTable, prf_eval_batch)             ==  16u &&
    offsetof(OcelotKernelTable, splitmix64_step_batch)      ==  24u &&
    offsetof(OcelotKernelTable, gf64_mul_batch)             ==  32u &&
    offsetof(OcelotKernelTable, gf64_cube_batch)            ==  40u &&
    offsetof(OcelotKernelTable, gf64_artin_schreier_batch)  ==  48u &&
    offsetof(OcelotKernelTable, gf64_pinsketch_accum_d32)   ==  56u &&
    offsetof(OcelotKernelTable, gf64_mul_scalar_xor_batch)  ==  64u &&
    offsetof(OcelotKernelTable, cells_combine_homomorphic)  ==  72u &&
    offsetof(OcelotKernelTable, ingest_q24_stream)          ==  80u &&
    offsetof(OcelotKernelTable, sync_ingest_tile)           ==  88u &&
    offsetof(OcelotKernelTable, sync_locator_batch)         ==  96u &&
    offsetof(OcelotKernelTable, sync_bch3_batch)            == 104u &&
    offsetof(OcelotKernelTable, sync_binary_factor)         == 112u &&
    offsetof(OcelotKernelTable, sync_binary_backsub)        == 120u &&
    offsetof(OcelotKernelTable, sync_recover_tile)          == 128u &&
    offsetof(OcelotKernelTable, kv_moments_batch)           == 136u &&
    offsetof(OcelotKernelTable, kv_cells_xor_purity_scan)   == 144u &&
    offsetof(OcelotKernelTable, page_digest_tags_syndromes) == 152u &&
    offsetof(OcelotKernelTable, page_cauchy0x11d_apply_64b) == 160u),
    "LP64 OcelotKernelTable slot offset mismatch");

constexpr bool ocelot_kernel_table_complete(const OcelotKernelTable& t) noexcept {
    return t.isa_name                   != nullptr &&
           t.prf_eval_batch             != nullptr &&
           t.splitmix64_step_batch      != nullptr &&
           t.gf64_mul_batch             != nullptr &&
           t.gf64_cube_batch            != nullptr &&
           t.gf64_artin_schreier_batch  != nullptr &&
           t.gf64_pinsketch_accum_d32   != nullptr &&
           t.gf64_mul_scalar_xor_batch  != nullptr &&
           t.cells_combine_homomorphic  != nullptr &&
           t.ingest_q24_stream          != nullptr &&
           t.sync_ingest_tile           != nullptr &&
           t.sync_locator_batch         != nullptr &&
           t.sync_bch3_batch            != nullptr &&
           t.sync_binary_factor         != nullptr &&
           t.sync_binary_backsub        != nullptr &&
           t.sync_recover_tile          != nullptr &&
           t.kv_moments_batch           != nullptr &&
           t.kv_cells_xor_purity_scan   != nullptr &&
           t.page_digest_tags_syndromes != nullptr &&
           t.page_cauchy0x11d_apply_64b != nullptr;
}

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

/* Runtime-gated ARMv8.2-A FEAT_SHA3 (`eor3`) subtier inside `ocelot_kernels_neon_pmull.cpp` */
extern const OcelotKernelTable kNeonSha3Kernels;
static inline const OcelotKernelTable* ocelot_get_kernels_neon_sha3() noexcept {
    return &kNeonSha3Kernels;
}


/* Pure-SSSE3 (`-mssse3 -mno-pclmul -mno-aes`) synchronization kernel getter (`src/kernels/ocelot_sync_ssse3.cpp`) */
const OcelotKernelTable* ocelot_get_sync_kernels_ssse3_pure() noexcept;

/* Runtime dispatcher (`src/core/ocelot_dispatch.cpp`) */
const OcelotKernelTable* ocelot_resolve_sync_kernels(
    ocelot_isa_t isa_override,
    ocelot_status_t* status_out = nullptr) noexcept;
const OcelotKernelTable* ocelot_resolve_kernels(
    ocelot_isa_t isa_override,
    ocelot_status_t* status_out = nullptr) noexcept;

} // namespace ocelot

#endif /* OCELOT_INTERNAL_KERNELS_HPP */
