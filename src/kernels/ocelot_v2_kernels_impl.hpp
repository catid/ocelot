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

    uint64_t alpha_pow[4] = {1ULL, alpha, 0ULL, 0ULL};
    if (limbs >= 3u) {
        alpha_pow[2] = v2_gf64_sq_scalar(alpha);
        tu_v2_gf64_mul_batch(&alpha_pow[2], &alpha, &alpha_pow[3], 1u);
    }

    size_t base = 0u;
    alignas(64) uint64_t tau_buf[16];
    alignas(64) uint64_t tau2_buf[16];
    alignas(64) uint64_t tmp_a[16];
    alignas(64) uint64_t tmp_b[16];

    while (base < count) {
        const size_t n = ((count - base) < 16u) ? (count - base) : 16u;
        if (limbs == 1u) {
            for (size_t j = 0u; j < n; ++j) {
                tau_buf[j] = keys_flat[base + j];
            }
        } else {
            for (size_t j = 0u; j < n; ++j) {
                tau_buf[j] = keys_flat[(base + j) * limbs];
            }
            for (uint32_t l = 1u; l < limbs; ++l) {
                for (size_t j = 0u; j < n; ++j) {
                    tmp_a[j] = keys_flat[(base + j) * limbs + l];
                    tmp_b[j] = alpha_pow[l];
                }
                if (out_upper != nullptr) {
                    alignas(64) uint64_t prod_u[16];
                    tu_v2_gf64_mul_batch(weights + base, tmp_a, prod_u, n);
                    const uint32_t u_stride = limbs - 1u;
                    for (size_t j = 0u; j < n; ++j) {
                        out_upper[(base + j) * u_stride + (l - 1u)] = prod_u[j];
                    }
                }
                tu_v2_gf64_mul_batch(tmp_a, tmp_b, tmp_a, n);
                for (size_t j = 0u; j < n; ++j) {
                    tau_buf[j] ^= tmp_a[j];
                }
            }
        }
        for (size_t j = 0u; j < n; ++j) {
            tau2_buf[j] = v2_gf64_sq_scalar(tau_buf[j]);
        }
        tu_v2_gf64_mul_batch(weights + base, tau_buf, out_s1 + base, n);
        tu_v2_gf64_mul_batch(weights + base, tau2_buf, out_s2 + base, n);
        base += n;
    }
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
        alignas(64) uint64_t s0_arr[64];
        alignas(64) uint64_t s2_arr[64];
        alignas(64) uint64_t s1_sq[64];
        alignas(64) uint64_t s0_s2[64];
        uint64_t gate1_mask = 0ULL;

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
            s0_arr[i] = s0;
            s2_arr[i] = dh->s2;
            if (s0 != 0ULL && (c >= -1 && c <= 1)) {
                gate1_mask |= (1ULL << i);
                s1_sq[i] = v2_gf64_sq_scalar(dh->s1);
            } else {
                s1_sq[i] = 0ULL;
            }
        }
        if (gate1_mask != 0ULL) {
            tu_v2_gf64_mul_batch(s0_arr, s2_arr, s0_s2, n);
            for (size_t i = 0u; i < n; ++i) {
                if (((gate1_mask >> i) & 1ULL) != 0ULL && s1_sq[i] == s0_s2[i]) {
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
                    for (uint32_t u = 0u; u < 4u; ++u) dh->upper[u] = v2_fp61_add(dh->upper[u], sh->upper[u]);
                } else {
                    dh->count -= sh->count;
                    dh->s0 = v2_fp61_sub(dh->s0, sh->s0);
                    dh->s1 = v2_fp61_sub(dh->s1, sh->s1);
                    dh->s2 = v2_fp61_sub(dh->s2, sh->s2);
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
    v0 += v1; v1 = rotl64(v1, 13u); v1 ^= v0; v0 = rotl64(v0, 32u);
    v2 += v3; v3 = rotl64(v3, 16u); v3 ^= v2;
    v0 += v3; v3 = rotl64(v3, 21u); v3 ^= v0;
    v2 += v1; v1 = rotl64(v1, 17u); v1 ^= v2; v2 = rotl64(v2, 32u);
}

OCELOT_NOINLINE static void tu_page_digest_tags_syndromes(
    const OcelotPrfCtx* prf_ctx,
    uint32_t page_no,
    const uint8_t* page_data,
    uint32_t page_bytes,
    uint32_t syndrome_rows,
    uint8_t out_digest16[16],
    uint8_t* out_tags96,
    uint8_t* out_syndromes) noexcept
{
    const uint32_t sub_bytes = page_bytes >> 6u;
    if (syndrome_rows > 0u && out_syndromes != nullptr) {
        memset(out_syndromes, 0, static_cast<size_t>(syndrome_rows) * sub_bytes);
    }

    uint16_t tags12[64];
    if (prf_ctx->prf_mode != 0u) {
        uint8_t page_acc[16];
        sync_wr_le64(page_acc + 0u, static_cast<uint64_t>(page_no) ^ 0x5047444947455354ULL);
        sync_wr_le64(page_acc + 8u, static_cast<uint64_t>(page_bytes) * 0x9E3779B97F4A7C15ULL);
        sync_aesenc3_blk(page_acc, prf_ctx->aes_rk1[1], prf_ctx->aes_rk1[2], prf_ctx->aes_rk1[3], page_acc);

        for (uint32_t j = 0u; j < 64u; ++j) {
            const uint8_t* const sb = page_data + static_cast<size_t>(j) * sub_bytes;
            uint8_t sb_acc[16];
            sync_wr_le64(sb_acc + 0u, (static_cast<uint64_t>(page_no) << 8u) | static_cast<uint64_t>(j));
            sync_wr_le64(sb_acc + 8u, 0x243F6A8885A308D3ULL ^ (static_cast<uint64_t>(j) * 0xBF58476D1CE4E5B9ULL));

            for (uint32_t off = 0u; off < sub_bytes; off += 16u) {
                uint8_t blk[16];
                for (uint32_t b = 0u; b < 16u; ++b) blk[b] = static_cast<uint8_t>(sb_acc[b] ^ sb[off + b]);
                sync_aesenc3_blk(blk, prf_ctx->aes_rk1[4], prf_ctx->aes_rk1[5], prf_ctx->aes_rk1[6], sb_acc);
                for (uint32_t b = 0u; b < 16u; ++b) sb_acc[b] ^= sb[off + b];
            }
            tags12[j] = static_cast<uint16_t>(sync_rd_le32(sb_acc) & 0x0FFFu);

            uint8_t fold_in[16];
            for (uint32_t b = 0u; b < 16u; ++b) fold_in[b] = static_cast<uint8_t>(page_acc[b] ^ sb_acc[b]);
            sync_aesenc3_blk(fold_in, prf_ctx->aes_rk2[1], prf_ctx->aes_rk2[2], prf_ctx->aes_rk2[3], page_acc);
            for (uint32_t b = 0u; b < 16u; ++b) page_acc[b] ^= sb_acc[b];

            if (syndrome_rows > 0u && out_syndromes != nullptr) {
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
        sync_aesenc3_blk(page_acc, prf_ctx->aes_rk_vtc[1], prf_ctx->aes_rk_vtc[2], prf_ctx->aes_rk_vtc[3], out_digest16);
        for (uint32_t b = 0u; b < 16u; ++b) out_digest16[b] ^= page_acc[b];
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
            tags12[j] = static_cast<uint16_t>((sv0 ^ sv1 ^ sv2 ^ sv3) & 0x0FFFu);

            if (syndrome_rows > 0u && out_syndromes != nullptr) {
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
        pv2 ^= 0xeeULL;
        for (unsigned r = 0u; r < 4u; ++r) v2_sipround(pv0, pv1, pv2, pv3);
        const uint64_t d_lo = pv0 ^ pv1 ^ pv2 ^ pv3;
        pv1 ^= 0xddULL;
        for (unsigned r = 0u; r < 4u; ++r) v2_sipround(pv0, pv1, pv2, pv3);
        const uint64_t d_hi = pv0 ^ pv1 ^ pv2 ^ pv3;
        sync_wr_le64(out_digest16 + 0u, d_lo);
        sync_wr_le64(out_digest16 + 8u, d_hi);
    }

    if (out_tags96 != nullptr) {
        for (uint32_t p = 0u; p < 32u; ++p) {
            const uint32_t t0 = tags12[2u * p];
            const uint32_t t1 = tags12[2u * p + 1u];
            const uint32_t packed24 = t0 | (t1 << 12u);
            out_tags96[3u * p + 0u] = static_cast<uint8_t>(packed24);
            out_tags96[3u * p + 1u] = static_cast<uint8_t>(packed24 >> 8u);
            out_tags96[3u * p + 2u] = static_cast<uint8_t>(packed24 >> 16u);
        }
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
