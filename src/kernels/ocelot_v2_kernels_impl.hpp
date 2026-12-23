/*
 * Ocelot v2.0 (`OCELOT_2.0`) Unified Per-ISA 4-Slot Kernel Entry Points (`Slots 16..19`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Included at the bottom of `ocelot_sync_generic_impl.hpp` across all 10 isolated ISA tiers
 * (9 CMake TUs + pure-SSSE3 sync helper + runtime-gated ARMv8.2-A `FEAT_SHA3`).
 * Strictly 0 floating-point, 0 heap allocations, 0 COMDAT groups, 0 hot-loop register spills.
 */

static constexpr uint64_t kV2Fp61Prime = 0x1FFFFFFFFFFFFFFFULL; /* 2^61 - 1 */

static inline uint64_t v2_fp61_add(uint64_t a, uint64_t b) noexcept {
    uint64_t s = a + b;
    if (s >= kV2Fp61Prime) s -= kV2Fp61Prime;
    return s;
}

static inline uint64_t v2_fp61_sub(uint64_t a, uint64_t b) noexcept {
    return (a >= b) ? (a - b) : (kV2Fp61Prime - (b - a));
}

static inline uint64_t v2_fp61_mul(uint64_t a, uint64_t b) noexcept {
#if defined(__SIZEOF_INT128__)
    __extension__ typedef unsigned __int128 v2_u128_t;
    const v2_u128_t p = static_cast<v2_u128_t>(a) * static_cast<v2_u128_t>(b);
    const uint64_t lo = static_cast<uint64_t>(p) & kV2Fp61Prime;
    const uint64_t hi = static_cast<uint64_t>(p >> 61u);
    uint64_t s = lo + hi;
    s = (s & kV2Fp61Prime) + (s >> 61u);
    if (s >= kV2Fp61Prime) s -= kV2Fp61Prime;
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
    const uint64_t lo = lo64 & kV2Fp61Prime;
    const uint64_t hi = (lo64 >> 61u) | (hi64 << 3u);
    uint64_t s = lo + hi;
    s = (s & kV2Fp61Prime) + (s >> 61u);
    if (s >= kV2Fp61Prime) s -= kV2Fp61Prime;
    return s;
#endif
}

/* Portable compile-time & scalar GF(2^64) (0x1B) helpers */
static inline uint64_t v2_gf64_sq_scalar(uint64_t a) noexcept {
    static constexpr uint8_t kSpreadNib[16] = {
        0x00u, 0x01u, 0x04u, 0x05u, 0x10u, 0x11u, 0x14u, 0x15u,
        0x40u, 0x41u, 0x44u, 0x45u, 0x50u, 0x51u, 0x54u, 0x55u
    };
    static constexpr uint8_t kRedTop[16] = {
        0x00u, 0x1Bu, 0x2Du, 0x36u, 0x5Au, 0x41u, 0x77u, 0x6Cu,
        0xAFu, 0xB4u, 0x82u, 0x99u, 0xF5u, 0xEEu, 0xD8u, 0xC3u
    };
    uint64_t lo = 0ULL;
    uint64_t hi = 0ULL;
    for (unsigned nib = 0u; nib < 8u; ++nib) {
        lo |= static_cast<uint64_t>(kSpreadNib[(a >> (nib * 4u)) & 0xFu]) << (nib * 8u);
        hi |= static_cast<uint64_t>(kSpreadNib[(a >> (32u + nib * 4u)) & 0xFu]) << (nib * 8u);
    }
    const uint64_t r0 = hi ^ (hi << 1u) ^ (hi << 3u) ^ (hi << 4u);
    return lo ^ r0 ^ static_cast<uint64_t>(kRedTop[hi >> 60u]);
}

/* Primitive Reed-Solomon GF(256) (0x11D: x^8 + x^4 + x^3 + x^2 + 1) compile-time tables */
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

static constexpr V2Gf256SplitTables kV2Gf256Tbl = v2_make_gf256_split_tables();

#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX2_GFNI)
struct V2Gf256GfniMatrices {
    alignas(64) uint64_t mat[256];
};

consteval V2Gf256GfniMatrices v2_make_gf256_gfni_matrices() {
    V2Gf256GfniMatrices m{};
    for (unsigned c = 0u; c < 256u; ++c) {
        uint64_t w = 0ULL;
        for (unsigned obit = 0u; obit < 8u; ++obit) {
            uint8_t row = 0u;
            for (unsigned ibit = 0u; ibit < 8u; ++ibit) {
                const uint8_t prod = v2_gf256_mul_0x11d_ce(static_cast<uint8_t>(c), static_cast<uint8_t>(1u << ibit));
                if ((prod >> obit) & 1u) {
                    row |= static_cast<uint8_t>(1u << ibit);
                }
            }
            w |= static_cast<uint64_t>(row) << ((7u - obit) * 8u);
        }
        m.mat[c] = w;
    }
    return m;
}

static constexpr V2Gf256GfniMatrices kV2Gf256Gfni = v2_make_gf256_gfni_matrices();
#endif

/* Per-ISA 64-byte XOR helper: io_dst[0..64) ^= src[0..64) */
static inline void v2_xor_64b(uint8_t* io_dst, const uint8_t* src) noexcept {
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512)
    const __m512i a = _mm512_loadu_si512(io_dst);
    const __m512i b = _mm512_loadu_si512(src);
    _mm512_storeu_si512(io_dst, _mm512_xor_si512(a, b));
#elif defined(OCELOT_SYNC_ISA_AVX2_GFNI) || defined(OCELOT_SYNC_ISA_AVX2)
    for (uint32_t off = 0u; off < 64u; off += 32u) {
        const __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(io_dst + off));
        const __m256i b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + off));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(io_dst + off), _mm256_xor_si256(a, b));
    }
#elif defined(OCELOT_SYNC_ISA_SSSE3_PCLMUL) || defined(OCELOT_SYNC_ISA_SSSE3_PURE)
    for (uint32_t off = 0u; off < 64u; off += 16u) {
        const __m128i a = _mm_loadu_si128(reinterpret_cast<const __m128i*>(io_dst + off));
        const __m128i b = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + off));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(io_dst + off), _mm_xor_si128(a, b));
    }
#elif defined(OCELOT_SYNC_ISA_NEON_PMULL) || defined(OCELOT_SYNC_ISA_NEON_V80)
    for (uint32_t off = 0u; off < 64u; off += 16u) {
        const uint8x16_t a = vld1q_u8(io_dst + off);
        const uint8x16_t b = vld1q_u8(src + off);
        vst1q_u8(io_dst + off, veorq_u8(a, b));
    }
#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    for (uint32_t off = 0u; off < 64u; off += 16u) {
        const v128_t a = wasm_v128_load(io_dst + off);
        const v128_t b = wasm_v128_load(src + off);
        wasm_v128_store(io_dst + off, wasm_v128_xor(a, b));
    }
#else
    for (uint32_t off = 0u; off < 64u; off += 8u) {
        const uint64_t a = sync_rd_le64(io_dst + off);
        const uint64_t b = sync_rd_le64(src + off);
        sync_wr_le64(io_dst + off, a ^ b);
    }
#endif
}

/* Per-ISA GF(256) (0x11D) 64-byte multiply-accumulate: io_dst[0..64) ^= coeff * src[0..64) */
static inline void v2_gf256_mul_acc_64b(uint8_t* io_dst, const uint8_t* src, uint8_t coeff) noexcept {
    if (coeff == 0u) return;
    if (coeff == 1u) {
        v2_xor_64b(io_dst, src);
        return;
    }
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES)
    const __m512i mat = _mm512_set1_epi64(static_cast<long long>(kV2Gf256Gfni.mat[coeff]));
    const __m512i vx  = _mm512_loadu_si512(src);
    const __m512i vd  = _mm512_loadu_si512(io_dst);
    const __m512i vp  = _mm512_gf2p8affine_epi64_epi8(vx, mat, 0);
    _mm512_storeu_si512(io_dst, _mm512_xor_si512(vd, vp));
#elif defined(OCELOT_SYNC_ISA_AVX512)
    const __m512i vlo   = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(kV2Gf256Tbl.lo[coeff])));
    const __m512i vhi   = _mm512_broadcast_i32x4(_mm_load_si128(reinterpret_cast<const __m128i*>(kV2Gf256Tbl.hi[coeff])));
    const __m512i vmask = _mm512_set1_epi8(0x0F);
    const __m512i vx    = _mm512_loadu_si512(src);
    const __m512i vd    = _mm512_loadu_si512(io_dst);
    const __m512i plo   = _mm512_shuffle_epi8(vlo, _mm512_and_si512(vx, vmask));
    const __m512i phi   = _mm512_shuffle_epi8(vhi, _mm512_and_si512(_mm512_srli_epi16(vx, 4), vmask));
    _mm512_storeu_si512(io_dst, _mm512_ternarylogic_epi64(vd, plo, phi, 0x96));
#elif defined(OCELOT_SYNC_ISA_AVX2_GFNI)
    const __m256i mat = _mm256_set1_epi64x(static_cast<long long>(kV2Gf256Gfni.mat[coeff]));
    for (uint32_t off = 0u; off < 64u; off += 32u) {
        const __m256i vx = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + off));
        const __m256i vd = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(io_dst + off));
        const __m256i vp = _mm256_gf2p8affine_epi64_epi8(vx, mat, 0);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(io_dst + off), _mm256_xor_si256(vd, vp));
    }
#elif defined(OCELOT_SYNC_ISA_AVX2)
    const __m128i tlo128 = _mm_load_si128(reinterpret_cast<const __m128i*>(kV2Gf256Tbl.lo[coeff]));
    const __m128i thi128 = _mm_load_si128(reinterpret_cast<const __m128i*>(kV2Gf256Tbl.hi[coeff]));
    const __m256i vlo    = _mm256_broadcastsi128_si256(tlo128);
    const __m256i vhi    = _mm256_broadcastsi128_si256(thi128);
    const __m256i vmask  = _mm256_set1_epi8(0x0F);
    for (uint32_t off = 0u; off < 64u; off += 32u) {
        const __m256i vx  = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + off));
        const __m256i vd  = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(io_dst + off));
        const __m256i plo = _mm256_shuffle_epi8(vlo, _mm256_and_si256(vx, vmask));
        const __m256i phi = _mm256_shuffle_epi8(vhi, _mm256_and_si256(_mm256_srli_epi16(vx, 4), vmask));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(io_dst + off), _mm256_xor_si256(vd, _mm256_xor_si256(plo, phi)));
    }
#elif defined(OCELOT_SYNC_ISA_SSSE3_PCLMUL) || defined(OCELOT_SYNC_ISA_SSSE3_PURE)
    const __m128i vlo   = _mm_load_si128(reinterpret_cast<const __m128i*>(kV2Gf256Tbl.lo[coeff]));
    const __m128i vhi   = _mm_load_si128(reinterpret_cast<const __m128i*>(kV2Gf256Tbl.hi[coeff]));
    const __m128i vmask = _mm_set1_epi8(0x0F);
    for (uint32_t off = 0u; off < 64u; off += 16u) {
        const __m128i vx  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + off));
        const __m128i vd  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(io_dst + off));
        const __m128i plo = _mm_shuffle_epi8(vlo, _mm_and_si128(vx, vmask));
        const __m128i phi = _mm_shuffle_epi8(vhi, _mm_and_si128(_mm_srli_epi16(vx, 4), vmask));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(io_dst + off), _mm_xor_si128(vd, _mm_xor_si128(plo, phi)));
    }
#elif defined(OCELOT_SYNC_ISA_NEON_SHA3)
    const uint8x16_t vlo   = vld1q_u8(kV2Gf256Tbl.lo[coeff]);
    const uint8x16_t vhi   = vld1q_u8(kV2Gf256Tbl.hi[coeff]);
    const uint8x16_t vmask = vdupq_n_u8(0x0Fu);
    for (uint32_t off = 0u; off < 64u; off += 16u) {
        const uint8x16_t vx  = vld1q_u8(src + off);
        const uint8x16_t vd  = vld1q_u8(io_dst + off);
        const uint8x16_t plo = vqtbl1q_u8(vlo, vandq_u8(vx, vmask));
        const uint8x16_t phi = vqtbl1q_u8(vhi, vshrq_n_u8(vx, 4));
        vst1q_u8(io_dst + off, veor3q_u8(vd, plo, phi));
    }
#elif defined(OCELOT_SYNC_ISA_NEON_PMULL) || defined(OCELOT_SYNC_ISA_NEON_V80)
    const uint8x16_t vlo   = vld1q_u8(kV2Gf256Tbl.lo[coeff]);
    const uint8x16_t vhi   = vld1q_u8(kV2Gf256Tbl.hi[coeff]);
    const uint8x16_t vmask = vdupq_n_u8(0x0Fu);
    for (uint32_t off = 0u; off < 64u; off += 16u) {
        const uint8x16_t vx  = vld1q_u8(src + off);
        const uint8x16_t vd  = vld1q_u8(io_dst + off);
        const uint8x16_t plo = vqtbl1q_u8(vlo, vandq_u8(vx, vmask));
        const uint8x16_t phi = vqtbl1q_u8(vhi, vshrq_n_u8(vx, 4));
        vst1q_u8(io_dst + off, veorq_u8(vd, veorq_u8(plo, phi)));
    }
#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    const v128_t vlo   = wasm_v128_load(kV2Gf256Tbl.lo[coeff]);
    const v128_t vhi   = wasm_v128_load(kV2Gf256Tbl.hi[coeff]);
    const v128_t vmask = wasm_i8x16_splat(0x0F);
    for (uint32_t off = 0u; off < 64u; off += 16u) {
        const v128_t vx  = wasm_v128_load(src + off);
        const v128_t vd  = wasm_v128_load(io_dst + off);
        const v128_t plo = wasm_i8x16_swizzle(vlo, wasm_v128_and(vx, vmask));
        const v128_t phi = wasm_i8x16_swizzle(vhi, wasm_u8x16_shr(vx, 4));
        wasm_v128_store(io_dst + off, wasm_v128_xor(vd, wasm_v128_xor(plo, phi)));
    }
#else
    const uint8_t* const tlo = kV2Gf256Tbl.lo[coeff];
    const uint8_t* const thi = kV2Gf256Tbl.hi[coeff];
    for (uint32_t off = 0u; off < 64u; ++off) {
        const uint8_t b = src[off];
        io_dst[off] ^= static_cast<uint8_t>(tlo[b & 0x0Fu] ^ thi[b >> 4u]);
    }
#endif
}

/* Portable scalar GF(2^64) (0x1B: x^64 + x^4 + x^3 + x + 1) multiply for sparse Gate-2 verification
 * and alpha^3 setup (`0` stack arrays, `0` vector-register stack touches on x86-64 or ARM64). */
OCELOT_NOINLINE static uint64_t v2_gf64_mul_scalar(uint64_t a, uint64_t b) noexcept {
    uint64_t lo = 0ULL;
    uint64_t hi = 0ULL;
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned k = 0u; k < 64u; ++k) {
        const uint64_t mask = 0ULL - ((b >> k) & 1ULL);
        lo ^= (a << k) & mask;
        if (k > 0u) {
            hi ^= (a >> (64u - k)) & mask;
        }
    }
    static constexpr uint8_t kRedTop[16] = {
        0x00u, 0x1Bu, 0x2Du, 0x36u, 0x5Au, 0x41u, 0x77u, 0x6Cu,
        0xAFu, 0xB4u, 0x82u, 0x99u, 0xF5u, 0xEEu, 0xD8u, 0xC3u
    };
    const uint64_t r0 = hi ^ (hi << 1u) ^ (hi << 3u) ^ (hi << 4u);
    return lo ^ r0 ^ static_cast<uint64_t>(kRedTop[hi >> 60u]);
}

/* Zero-stack-spill 3-round canonical AESENC on a 128-bit state held in two callee-saved 64-bit GPRs.
 * Bit-identical to `sync_aesenc3_blk` on little-endian byte order across all 10 ISA tiers. */
static inline void v2_aesenc3_u64x2(
    uint64_t& lo,
    uint64_t& hi,
    const uint8_t (*rk)[16]) noexcept
{
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__wasm__)
    __asm__ volatile("" : "+r"(lo), "+r"(hi));
#endif
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512) || \
    defined(OCELOT_SYNC_ISA_AVX2_GFNI) || defined(OCELOT_SYNC_ISA_AVX2)
    __m128i v = _mm_set_epi64x(static_cast<long long>(hi), static_cast<long long>(lo));
    v = _mm_aesenc_si128(v, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[0])));
    v = _mm_aesenc_si128(v, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[1])));
    v = _mm_aesenc_si128(v, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[2])));
#  if defined(__x86_64__) || defined(_M_X64)
    lo = static_cast<uint64_t>(_mm_cvtsi128_si64(v));
    hi = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(v, 8)));
#  else
    lo = static_cast<uint32_t>(_mm_cvtsi128_si32(v)) |
         (static_cast<uint64_t>(static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_srli_si128(v, 4)))) << 32u);
    hi = static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_srli_si128(v, 8))) |
         (static_cast<uint64_t>(static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_srli_si128(v, 12)))) << 32u);
#  endif
#elif defined(OCELOT_SYNC_ISA_SSSE3_PURE) || defined(OCELOT_SYNC_ISA_SSSE3_PCLMUL)
    __m128i v = _mm_set_epi64x(static_cast<long long>(hi), static_cast<long long>(lo));
#  if defined(__clang__)
#    pragma clang loop unroll(disable) vectorize(disable)
#  endif
    for (unsigned r = 0u; r < 3u; ++r) {
        v = sync_aesenc_128_ssse3(v, _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk[r])));
    }
#  if defined(__x86_64__) || defined(_M_X64)
    lo = static_cast<uint64_t>(_mm_cvtsi128_si64(v));
    hi = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(v, 8)));
#  else
    lo = static_cast<uint32_t>(_mm_cvtsi128_si32(v)) |
         (static_cast<uint64_t>(static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_srli_si128(v, 4)))) << 32u);
    hi = static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_srli_si128(v, 8))) |
         (static_cast<uint64_t>(static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_srli_si128(v, 12)))) << 32u);
#  endif
#elif defined(OCELOT_SYNC_ISA_NEON_PMULL)
    uint8x16_t v = vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(lo), vcreate_u64(hi)));
    v = sync_aesenc3_128(v, vld1q_u8(rk[0]), vld1q_u8(rk[1]), vld1q_u8(rk[2]));
    const uint64x2_t v64 = vreinterpretq_u64_u8(v);
    lo = vgetq_lane_u64(v64, 0);
    hi = vgetq_lane_u64(v64, 1);
#elif defined(OCELOT_SYNC_ISA_NEON_V80)
    uint8x16_t v = vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(lo), vcreate_u64(hi)));
    v = sync_aesenc_128_v80(v, vld1q_u8(rk[0]));
    v = sync_aesenc_128_v80(v, vld1q_u8(rk[1]));
    v = sync_aesenc_128_v80(v, vld1q_u8(rk[2]));
    const uint64x2_t v64 = vreinterpretq_u64_u8(v);
    lo = vgetq_lane_u64(v64, 0);
    hi = vgetq_lane_u64(v64, 1);
#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    v128_t v = wasm_i64x2_make(static_cast<int64_t>(lo), static_cast<int64_t>(hi));
    v = sync_aesenc_128_wasm(v, wasm_v128_load(rk[0]));
    v = sync_aesenc_128_wasm(v, wasm_v128_load(rk[1]));
    v = sync_aesenc_128_wasm(v, wasm_v128_load(rk[2]));
    lo = static_cast<uint64_t>(wasm_i64x2_extract_lane(v, 0));
    hi = static_cast<uint64_t>(wasm_i64x2_extract_lane(v, 1));
#else
    uint8_t blk[16];
    sync_wr_le64(blk + 0u, lo);
    sync_wr_le64(blk + 8u, hi);
    sync_aesenc3_blk(blk, rk[0], rk[1], rk[2], blk);
    lo = sync_rd_le64(blk + 0u);
    hi = sync_rd_le64(blk + 8u);
#endif
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__wasm__)
    __asm__ volatile("" : "+r"(lo), "+r"(hi));
#endif
}

OCELOT_NOINLINE static void tu_kv_moments_batch(
    const uint64_t* weights,
    const uint64_t* keys_flat,
    uint32_t limbs,
    uint64_t alpha,
    size_t count,
    uint64_t* out_s1,
    uint64_t* out_s2,
    uint64_t* out_upper) noexcept
{
    if (count == 0u) return;

    /* Zero stack buffers: stage tau directly in `out_s1[0..count)` and scratch in `out_s2[0..count)`,
     * invoking full-width `tu_v2_gf64_mul_batch` on caller memory (`0` vector stack touches!). */
    if (limbs == 1u) {
        OCELOT_SYNC_NO_AUTOVEC
        for (size_t i = 0u; i < count; ++i) {
            out_s2[i] = v2_gf64_sq_scalar(keys_flat[i]);
        }
        tu_v2_gf64_mul_batch(weights, keys_flat, out_s1, count);
        tu_v2_gf64_mul_batch(weights, out_s2, out_s2, count);
        return;
    }

    const uint64_t a2 = (limbs >= 3u) ? v2_gf64_sq_scalar(alpha) : 0ULL;
    const uint64_t a3 = (limbs >= 4u) ? v2_gf64_mul_scalar(a2, alpha) : 0ULL;
    const uint32_t u_stride = limbs - 1u;

    OCELOT_SYNC_NO_AUTOVEC
    for (size_t i = 0u; i < count; ++i) {
        out_s1[i] = keys_flat[i * limbs];
    }

    for (uint32_t l = 1u; l < limbs; ++l) {
        const uint64_t ap = (l == 1u) ? alpha : ((l == 2u) ? a2 : a3);
        if (out_upper != nullptr) {
            OCELOT_SYNC_NO_AUTOVEC
            for (size_t i = 0u; i < count; ++i) {
                out_s2[i] = keys_flat[i * limbs + l];
            }
            tu_v2_gf64_mul_batch(weights, out_s2, out_s2, count);
            OCELOT_SYNC_NO_AUTOVEC
            for (size_t i = 0u; i < count; ++i) {
                out_upper[i * u_stride + (l - 1u)] = out_s2[i];
            }
        }
        OCELOT_SYNC_NO_AUTOVEC
        for (size_t i = 0u; i < count; ++i) {
            const uint64_t kl = keys_flat[i * limbs + l];
            out_s1[i] ^= v2_gf64_mul_scalar(kl, ap);
        }
    }

    OCELOT_SYNC_NO_AUTOVEC
    for (size_t i = 0u; i < count; ++i) {
        out_s2[i] = v2_gf64_sq_scalar(out_s1[i]);
    }
    tu_v2_gf64_mul_batch(weights, out_s1, out_s1, count);
    tu_v2_gf64_mul_batch(weights, out_s2, out_s2, count);
}

OCELOT_NOINLINE static uint64_t tu_kv_cells_xor_purity_scan(
    uint8_t* dst_cells,
    const uint8_t* src_cells,
    size_t cell_count,
    uint32_t cell_stride,
    uint32_t mode,
    int32_t sign) noexcept
{
    if (cell_count == 0u || dst_cells == nullptr) return 0ULL;
    const size_t n = (cell_count <= 64u) ? cell_count : 64u;
    uint64_t pure_mask = 0ULL;

    if (mode == 0u) {
        for (size_t i = 0u; i < n; ++i) {
            uint8_t* const dp = dst_cells + i * cell_stride;
            OcelotKvCellRamHdr* const dh = reinterpret_cast<OcelotKvCellRamHdr*>(dp);
            if (src_cells != nullptr) {
                const uint8_t* const sp = src_cells + i * cell_stride;
                const OcelotKvCellRamHdr* const sh = reinterpret_cast<const OcelotKvCellRamHdr*>(sp);
                const int32_t new_cnt = (sign >= 0) ? (dh->count + sh->count) : (dh->count - sh->count);
                for (uint32_t off = 0u; off < cell_stride; off += 64u) {
                    v2_xor_64b(dp + off, sp + off);
                }
                dh->count = new_cnt;
            }
            const int32_t c = dh->count;
            const uint64_t s0 = dh->s0;
            if (s0 != 0ULL && (c >= -1 && c <= 1)) {
                if (v2_gf64_sq_scalar(dh->s1) == v2_gf64_mul_scalar(s0, dh->s2)) {
                    pure_mask |= (1ULL << i);
                }
            }
        }
    } else {
        for (size_t i = 0u; i < n; ++i) {
            OcelotKvCellRamHdr* const dh = reinterpret_cast<OcelotKvCellRamHdr*>(dst_cells + i * cell_stride);
            if (src_cells != nullptr) {
                const OcelotKvCellRamHdr* const sh =
                    reinterpret_cast<const OcelotKvCellRamHdr*>(src_cells + i * cell_stride);
                if (sign >= 0) {
                    dh->count += sh->count;
                    dh->s0 = v2_fp61_add(dh->s0, sh->s0);
                    dh->s1 = v2_fp61_add(dh->s1, sh->s1);
                    dh->s2 = v2_fp61_add(dh->s2, sh->s2);
                    OCELOT_SYNC_NO_AUTOVEC
                    for (uint32_t u = 0u; u < 4u; ++u) dh->upper[u] = v2_fp61_add(dh->upper[u], sh->upper[u]);
                } else {
                    dh->count -= sh->count;
                    dh->s0 = v2_fp61_sub(dh->s0, sh->s0);
                    dh->s1 = v2_fp61_sub(dh->s1, sh->s1);
                    dh->s2 = v2_fp61_sub(dh->s2, sh->s2);
                    OCELOT_SYNC_NO_AUTOVEC
                    for (uint32_t u = 0u; u < 4u; ++u) dh->upper[u] = v2_fp61_sub(dh->upper[u], sh->upper[u]);
                }
            }
            if (dh->count != 0 && dh->s0 != 0ULL) {
                if (v2_fp61_mul(dh->s1, dh->s1) == v2_fp61_mul(dh->s0, dh->s2)) {
                    pure_mask |= (1ULL << i);
                }
            }
        }
    }
    return pure_mask;
}

static inline void v2_sipround(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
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

/* Dedicated SIMD syndrome pass (`0` stack arrays, `<= 6` live vector registers!). */
OCELOT_NOINLINE static void v2_page_syndromes_pass(
    const uint8_t* page_data,
    uint32_t sub_bytes,
    uint32_t syndrome_rows,
    uint8_t* out_syndromes) noexcept
{
    for (size_t z = 0u; z < static_cast<size_t>(syndrome_rows) * sub_bytes; ++z) {
        out_syndromes[z] = 0u;
    }
    for (uint32_t j = 0u; j < 64u; ++j) {
        const uint8_t* const sb = page_data + static_cast<size_t>(j) * sub_bytes;
        for (uint32_t r = 0u; r < syndrome_rows; ++r) {
            const uint32_t exp_idx = ((r + 1u) * j) % 255u;
            const uint8_t coeff = (j == 0u) ? 1u : kV2Gf256Tbl.exp_pow[exp_idx];
            uint8_t* const row_dst = out_syndromes + static_cast<size_t>(r) * sub_bytes;
            for (uint32_t c64 = 0u; c64 < sub_bytes; c64 += 64u) {
                v2_gf256_mul_acc_64b(row_dst + c64, sb + c64, coeff);
            }
        }
    }
}

OCELOT_NOINLINE static void tu_page_digest_tags_syndromes(
    const OcelotPrfCtx* prf_ctx,
    uint32_t page_no,
    const uint8_t* page_data,
    uint32_t page_bytes,
    uint32_t syndrome_rows,
    uint8_t* out_digest16,
    uint8_t* out_tags96,
    uint8_t* out_syndromes) noexcept
{
    const uint32_t sub_bytes = page_bytes >> 6u; /* 64, 128, or 256 B */

    if (prf_ctx->prf_mode == 0u) {
        /* Keep 128-bit digest & sub-block MMO states strictly in 64-bit GPR pairs (`0` stack arrays!). */
        uint64_t page_lo = sync_rd_le64(prf_ctx->aes_rk_vtc[0] + 0u) ^ static_cast<uint64_t>(page_no);
        uint64_t page_hi = sync_rd_le64(prf_ctx->aes_rk_vtc[0] + 8u) ^ (static_cast<uint64_t>(page_bytes) << 32u);
        uint32_t even_tag = 0u;

        OCELOT_SYNC_NO_AUTOVEC
        for (uint32_t j = 0u; j < 64u; ++j) {
            const uint8_t* const sb = page_data + static_cast<size_t>(j) * sub_bytes;
            uint64_t sb_lo = sync_rd_le64(prf_ctx->aes_rk1[0] + 0u) ^ ((static_cast<uint64_t>(page_no) << 8u) | j);
            uint64_t sb_hi = sync_rd_le64(prf_ctx->aes_rk1[0] + 8u) ^ 0x4F43504753554231ULL;

            OCELOT_SYNC_NO_AUTOVEC
            for (uint32_t off = 0u; off < sub_bytes; off += 16u) {
                uint64_t blk_lo = sync_rd_le64(sb + off + 0u);
                uint64_t blk_hi = sync_rd_le64(sb + off + 8u);
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__wasm__)
                __asm__ volatile("" : "+r"(blk_lo), "+r"(blk_hi), "+r"(sb_lo), "+r"(sb_hi), "+r"(page_lo), "+r"(page_hi));
#endif
                uint64_t mix_lo = sb_lo ^ blk_lo;
                uint64_t mix_hi = sb_hi ^ blk_hi;
                v2_aesenc3_u64x2(mix_lo, mix_hi, prf_ctx->aes_rk1 + 1);
                sb_lo = mix_lo ^ blk_lo;
                sb_hi = mix_hi ^ blk_hi;
            }
            const uint32_t tag12 = static_cast<uint32_t>(sb_lo) & 0x0FFFu;
            if (out_tags96 != nullptr) {
                if ((j & 1u) == 0u) {
                    even_tag = tag12;
                } else {
                    const uint32_t packed24 = even_tag | (tag12 << 12u);
                    const uint32_t p = j >> 1u;
                    out_tags96[3u * p + 0u] = static_cast<uint8_t>(packed24);
                    out_tags96[3u * p + 1u] = static_cast<uint8_t>(packed24 >> 8u);
                    out_tags96[3u * p + 2u] = static_cast<uint8_t>(packed24 >> 16u);
                }
            }

#if (defined(__GNUC__) || defined(__clang__)) && !defined(__wasm__)
            __asm__ volatile("" : "+r"(sb_lo), "+r"(sb_hi), "+r"(page_lo), "+r"(page_hi));
#endif
            uint64_t fold_lo = page_lo ^ sb_lo;
            uint64_t fold_hi = page_hi ^ sb_hi;
            v2_aesenc3_u64x2(fold_lo, fold_hi, prf_ctx->aes_rk2 + 1);
            page_lo = fold_lo ^ sb_lo;
            page_hi = fold_hi ^ sb_hi;
        }

#if (defined(__GNUC__) || defined(__clang__)) && !defined(__wasm__)
        __asm__ volatile("" : "+r"(page_lo), "+r"(page_hi));
#endif
        uint64_t fin_lo = page_lo;
        uint64_t fin_hi = page_hi;
        v2_aesenc3_u64x2(fin_lo, fin_hi, prf_ctx->aes_rk_vtc + 1);
        sync_wr_le64(out_digest16 + 0u, fin_lo ^ page_lo);
        sync_wr_le64(out_digest16 + 8u, fin_hi ^ page_hi);
    } else {
        const uint64_t k0 = prf_ctx->sip_item_k0;
        const uint64_t k1 = prf_ctx->sip_item_k1;
        uint64_t pv0 = k0 ^ 0x736f6d6570736575ULL;
        uint64_t pv1 = k1 ^ (0x646f72616e646f6dULL ^ 0xeeULL);
        uint64_t pv2 = k0 ^ 0x6c7967656e657261ULL;
        uint64_t pv3 = k1 ^ 0x7465646279746573ULL;
        const uint64_t hdr_w = (static_cast<uint64_t>(page_bytes) << 32u) | static_cast<uint64_t>(page_no);
        pv3 ^= hdr_w;
        v2_sipround(pv0, pv1, pv2, pv3);
        v2_sipround(pv0, pv1, pv2, pv3);
        pv0 ^= hdr_w;
        uint32_t even_tag = 0u;

        for (uint32_t j = 0u; j < 64u; ++j) {
            const uint8_t* const sb = page_data + static_cast<size_t>(j) * sub_bytes;
            uint64_t sv0 = k0 ^ 0x736f6d6570736575ULL ^ ((static_cast<uint64_t>(page_no) << 8u) | j);
            uint64_t sv1 = k1 ^ 0x646f72616e646f6dULL;
            uint64_t sv2 = k0 ^ 0x6c7967656e657261ULL;
            uint64_t sv3 = k1 ^ 0x7465646279746573ULL;
            for (uint32_t off = 0u; off < sub_bytes; off += 8u) {
                const uint64_t m = sync_rd_le64(sb + off);
                sv3 ^= m;
                v2_sipround(sv0, sv1, sv2, sv3);
                v2_sipround(sv0, sv1, sv2, sv3);
                sv0 ^= m;
                pv3 ^= m;
                v2_sipround(pv0, pv1, pv2, pv3);
                v2_sipround(pv0, pv1, pv2, pv3);
                pv0 ^= m;
            }
            sv2 ^= 0xffULL;
            for (unsigned r = 0u; r < 4u; ++r) v2_sipround(sv0, sv1, sv2, sv3);
            const uint32_t tag12 = static_cast<uint32_t>((sv0 ^ sv1 ^ sv2 ^ sv3) & 0x0FFFu);
            if (out_tags96 != nullptr) {
                if ((j & 1u) == 0u) {
                    even_tag = tag12;
                } else {
                    const uint32_t packed24 = even_tag | (tag12 << 12u);
                    const uint32_t p = j >> 1u;
                    out_tags96[3u * p + 0u] = static_cast<uint8_t>(packed24);
                    out_tags96[3u * p + 1u] = static_cast<uint8_t>(packed24 >> 8u);
                    out_tags96[3u * p + 2u] = static_cast<uint8_t>(packed24 >> 16u);
                }
            }
        }
        pv2 ^= 0xeeULL;
        for (unsigned r = 0u; r < 4u; ++r) v2_sipround(pv0, pv1, pv2, pv3);
        const uint64_t d_lo = pv0 ^ pv1 ^ pv2 ^ pv3;
        pv1 ^= 0xddULL;
        for (unsigned r = 0u; r < 4u; ++r) v2_sipround(pv0, pv1, pv2, pv3);
        const uint64_t d_hi = pv0 ^ pv1 ^ pv2 ^ pv3;
        sync_wr_le64(out_digest16 + 0u, d_lo);
        sync_wr_le64(out_digest16 + 8u, d_hi);
    }

    if (syndrome_rows > 0u && out_syndromes != nullptr) {
        v2_page_syndromes_pass(page_data, sub_bytes, syndrome_rows, out_syndromes);
    }
}

OCELOT_NOINLINE static void tu_page_cauchy0x11d_apply_64b(
    uint8_t* io_dst,
    const uint8_t* const* srcs,
    const uint8_t* coeffs,
    uint32_t num_srcs,
    uint32_t subblock_bytes) noexcept
{
    for (uint32_t k = 0u; k < num_srcs; ++k) {
        const uint8_t c = coeffs[k];
        if (c == 0u) continue;
        const uint8_t* const sp = srcs[k];
        for (uint32_t off = 0u; off < subblock_bytes; off += 64u) {
            v2_gf256_mul_acc_64b(io_dst + off, sp + off, c);
        }
    }
}
