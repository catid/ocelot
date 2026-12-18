/*
 * OCELOT_2.0 Unified Shootout — GF(2^56) (0x95) Radical Micro-Solvers (deg 1..4)
 * and Method E (2-CLMUL Deferred-Reduction %zmm Dot + 7-Jump Galois Gate +
 * Zero-L^3 Subgroup Moment Recurrence + Pre-Radical (a,D,J) Overload Gate, deg 5..10).
 *
 * Strictly zero hot-path heap allocations (-fno-exceptions -fno-rtti -fno-lto).
 */
#ifndef OCELOT_V2_GF56_METHOD_E_HPP
#define OCELOT_V2_GF56_METHOD_E_HPP

#include "v2_common.hpp"

namespace ocelot_v2 {

static constexpr uint64_t GF56_MASK     = (1ULL << 56) - 1ULL;
static constexpr uint64_t GF56_POLY_LOW = 0x95ULL;
static constexpr uint64_t GF56_OMEGA    = 0x10004084ULL;
static constexpr uint64_t GF56_OMEGA2   = 0x10004085ULL;

static inline uint64_t gf56_mul(uint64_t a, uint64_t b) noexcept {
    const __m128i va  = _mm_cvtsi64_si128(static_cast<long long>(a));
    const __m128i vbs = _mm_cvtsi64_si128(static_cast<long long>(b << 8));
    const __m128i vp  = _mm_cvtsi64_si128(static_cast<long long>(GF56_POLY_LOW));
    const __m128i p   = _mm_clmulepi64_si128(va, vbs, 0x00);
    const __m128i L   = _mm_srli_epi64(p, 8);
    const __m128i Hsh = _mm_slli_epi64(_mm_srli_si128(p, 8), 8);
    const __m128i r1  = _mm_clmulepi64_si128(Hsh, vp, 0x00);
    const __m128i R1L = _mm_srli_epi64(r1, 8);
    const __m128i H2  = _mm_srli_si128(r1, 8);
    const __m128i r2  = _mm_clmulepi64_si128(H2, vp, 0x00);
    const __m128i res = _mm_xor_si128(_mm_xor_si128(L, R1L), r2);
    return static_cast<uint64_t>(_mm_cvtsi128_si64(res)) & GF56_MASK;
}

static inline __m512i gf56_mul_512(__m512i va, __m512i vb) noexcept {
    const __m512i vpoly = _mm512_set1_epi64(static_cast<long long>(GF56_POLY_LOW));
    const __m512i vmask = _mm512_set1_epi64(static_cast<long long>(GF56_MASK));
    const __m512i vbs   = _mm512_slli_epi64(vb, 8);
    const __m512i p0    = _mm512_clmulepi64_epi128(va, vbs, 0x00);
    const __m512i p1    = _mm512_clmulepi64_epi128(va, vbs, 0x11);
    const __m512i L     = _mm512_srli_epi64(_mm512_unpacklo_epi64(p0, p1), 8);
    const __m512i Hsh   = _mm512_slli_epi64(_mm512_unpackhi_epi64(p0, p1), 8);

    const __m512i r0    = _mm512_clmulepi64_epi128(Hsh, vpoly, 0x00);
    const __m512i r1    = _mm512_clmulepi64_epi128(Hsh, vpoly, 0x11);
    const __m512i R1L   = _mm512_srli_epi64(_mm512_unpacklo_epi64(r0, r1), 8);
    const __m512i H2    = _mm512_unpackhi_epi64(r0, r1);

    const __m512i q0    = _mm512_clmulepi64_epi128(H2, vpoly, 0x00);
    const __m512i q1    = _mm512_clmulepi64_epi128(H2, vpoly, 0x11);
    const __m512i R2    = _mm512_unpacklo_epi64(q0, q1);
    return _mm512_and_si512(_mm512_ternarylogic_epi64(L, R1L, R2, 0x96), vmask);
}

/* 2-CLMUL Deferred-Reduction %zmm GF(2^56) Dot Product Accumulator (Astra Round-3 Shortcut) */
struct alignas(64) Gf56DotAcc512 {
    __m512i e = _mm512_setzero_si512();
    __m512i o = _mm512_setzero_si512();

    inline void fmadd(__m512i a, __m512i b) noexcept {
        e = _mm512_xor_si512(e, _mm512_clmulepi64_epi128(a, b, 0x00));
        o = _mm512_xor_si512(o, _mm512_clmulepi64_epi128(a, b, 0x11));
    }

    inline __m512i reduce() const noexcept {
        const __m512i mask56 = _mm512_set1_epi64(static_cast<long long>(GF56_MASK));
        const __m512i poly   = _mm512_set1_epi64(static_cast<long long>(GF56_POLY_LOW));
        __m512i L    = _mm512_unpacklo_epi64(e, o);
        __m512i H64  = _mm512_unpackhi_epi64(e, o);
        __m512i H    = _mm512_or_si512(_mm512_srli_epi64(L, 56), _mm512_slli_epi64(H64, 8));
        __m512i b    = _mm512_srli_epi64(H, 48);
        __m512i corr = _mm512_xor_si512(_mm512_srli_epi64(b, 1),
                       _mm512_xor_si512(_mm512_srli_epi64(b, 4), _mm512_srli_epi64(b, 6)));
        __m512i Q    = _mm512_xor_si512(H, corr);
        __m512i re   = _mm512_clmulepi64_epi128(Q, poly, 0x00);
        __m512i ro   = _mm512_clmulepi64_epi128(Q, poly, 0x11);
        __m512i R    = _mm512_unpacklo_epi64(re, ro);
        return _mm512_and_si512(_mm512_xor_si512(L, R), mask56);
    }
};

static inline uint64_t pack_gfni_8x8(const uint8_t img_of_inbit[8]) noexcept {
    uint64_t A = 0ULL;
    for (int out_bit = 0; out_bit < 8; ++out_bit) {
        uint8_t row = 0;
        for (int in_bit = 0; in_bit < 8; ++in_bit) {
            if ((img_of_inbit[in_bit] >> out_bit) & 1u) row |= static_cast<uint8_t>(1u << in_bit);
        }
        A |= static_cast<uint64_t>(row) << (8 * (7 - out_bit));
    }
    return A;
}

struct alignas(64) GfniLinear56 {
    alignas(64) uint64_t mat[7][8];

    void init_from_bit_images(const uint64_t bit_img[56]) noexcept {
        std::memset(mat, 0, sizeof(mat));
        for (int in_b = 0; in_b < 7; ++in_b) {
            for (int out_b = 0; out_b < 7; ++out_b) {
                uint8_t sub_img[8];
                for (int ib = 0; ib < 8; ++ib) {
                    sub_img[ib] = static_cast<uint8_t>((bit_img[in_b * 8 + ib] >> (8 * out_b)) & 0xFFULL);
                }
                mat[in_b][out_b] = pack_gfni_8x8(sub_img);
            }
        }
    }

    inline __m512i apply_8x512(__m512i vx) const noexcept {
        const __m512i kByteShuf = _mm512_broadcast_i32x4(
            _mm_setr_epi8(0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15));
        alignas(64) static constexpr uint16_t kWordPermArr[32] = {
            0u, 8u, 16u, 24u, 1u, 9u, 17u, 25u, 2u, 10u, 18u, 26u, 3u, 11u, 19u, 27u,
            4u, 12u, 20u, 28u, 5u, 13u, 21u, 29u, 6u, 14u, 22u, 30u, 7u, 15u, 23u, 31u
        };
        const __m512i kWordPerm = _mm512_load_si512(kWordPermArr);
        const __m512i xt = _mm512_permutexvar_epi16(kWordPerm, _mm512_shuffle_epi8(vx, kByteShuf));

        __m512i acc = _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(0), xt), _mm512_load_si512(mat[0]), 0);
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(1), xt), _mm512_load_si512(mat[1]), 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(2), xt), _mm512_load_si512(mat[2]), 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(3), xt), _mm512_load_si512(mat[3]), 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(4), xt), _mm512_load_si512(mat[4]), 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(5), xt), _mm512_load_si512(mat[5]), 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(
            _mm512_permutexvar_epi64(_mm512_set1_epi64(6), xt), _mm512_load_si512(mat[6]), 0));
        return _mm512_permutexvar_epi16(kWordPerm, _mm512_shuffle_epi8(acc, kByteShuf));
    }
};

struct Gf56Tables {
    GfniLinear56 gfni_frob[29];
    GfniLinear56 gfni_as;
    uint64_t as_bit[56];
    uint64_t as_byte_lut[7][256];
    uint64_t sqrt_bit[56];
    uint64_t sqrt_byte_lut[7][256];
    uint64_t pow2k_lut[29][7][256];

    Gf56Tables() noexcept {
        std::memset(as_bit, 0, sizeof(as_bit));
        uint64_t basis[56], inv_u[56];
        int piv_col[56];
        int np = 0;
        for (int i = 0; i < 56; ++i) {
            uint64_t ei = 1ULL << i;
            uint64_t v  = gf56_mul(ei, ei) ^ ei;
            uint64_t uv = ei;
            for (int k = 0; k < np; ++k) {
                if ((v >> piv_col[k]) & 1ULL) {
                    v  ^= basis[k];
                    uv ^= inv_u[k];
                }
            }
            if (v != 0ULL) {
                piv_col[np] = __builtin_ctzll(v);
                basis[np]   = v;
                inv_u[np]   = uv;
                ++np;
            }
        }
        assert(np == 55);
        for (int idx = 0; idx < np; ++idx) {
            int pc = piv_col[idx];
            for (int j = 0; j < idx; ++j) {
                if ((basis[j] >> pc) & 1ULL) {
                    basis[j] ^= basis[idx];
                    inv_u[j] ^= inv_u[idx];
                }
            }
        }
        for (int idx = 0; idx < np; ++idx) as_bit[piv_col[idx]] = inv_u[idx];
        for (int b = 0; b < 7; ++b) {
            for (int val = 0; val < 256; ++val) {
                uint64_t acc = 0ULL;
                for (int bit = 0; bit < 8; ++bit) if ((val >> bit) & 1) acc ^= as_bit[b * 8 + bit];
                as_byte_lut[b][val] = acc;
            }
        }
        for (int i = 0; i < 56; ++i) {
            uint64_t cur = 1ULL << i;
            for (int s = 0; s < 55; ++s) cur = gf56_mul(cur, cur);
            sqrt_bit[i] = cur;
        }
        for (int b = 0; b < 7; ++b) {
            for (int val = 0; val < 256; ++val) {
                uint64_t acc = 0ULL;
                for (int bit = 0; bit < 8; ++bit) if ((val >> bit) & 1) acc ^= sqrt_bit[b * 8 + bit];
                sqrt_byte_lut[b][val] = acc;
            }
        }
        for (int k = 1; k <= 28; ++k) {
            uint64_t bit_img[56];
            for (int i = 0; i < 56; ++i) {
                uint64_t cur = 1ULL << i;
                for (int st = 0; st < k; ++st) cur = gf56_mul(cur, cur);
                bit_img[i] = cur;
            }
            for (int b = 0; b < 7; ++b) {
                for (int val = 0; val < 256; ++val) {
                    uint64_t acc = 0ULL;
                    for (int bit = 0; bit < 8; ++bit) if ((val >> bit) & 1) acc ^= bit_img[b * 8 + bit];
                    pow2k_lut[k][b][val] = acc;
                }
            }
            gfni_frob[k].init_from_bit_images(bit_img);
        }
        gfni_as.init_from_bit_images(as_bit);
    }
};
inline const Gf56Tables G56;

static inline __m512i gf56_frob_512(__m512i vx, int k) noexcept {
    return G56.gfni_frob[k].apply_8x512(vx);
}

static inline __m512i gf56_inv_512(__m512i a) noexcept {
    const __m512i a2    = gf56_frob_512(a, 1);
    const __m512i a_2   = gf56_mul_512(a2, a);
    const __m512i a_3   = gf56_mul_512(gf56_frob_512(a_2, 1), a);
    const __m512i a_6   = gf56_mul_512(gf56_frob_512(a_3, 3), a_3);
    const __m512i a_7   = gf56_mul_512(gf56_frob_512(a_6, 1), a);
    const __m512i a_13  = gf56_mul_512(gf56_frob_512(a_7, 6), a_6);
    const __m512i a_14  = gf56_mul_512(gf56_frob_512(a_13, 1), a);
    const __m512i a_27  = gf56_mul_512(gf56_frob_512(a_14, 13), a_13);
    const __m512i a_28  = gf56_mul_512(gf56_frob_512(a_27, 1), a);
    const __m512i all55 = gf56_mul_512(gf56_frob_512(a_28, 27), a_27);
    return gf56_frob_512(all55, 1);
}

/* Astra 0x1c71c71c71c71c Inverse-Cube-Root (9 muls + 8 GFNI maps): outputs z = t^{1/3}, w = z^{-1}, and z*w == 1 mask! */
static inline __mmask8 gf56_inv_cbrt_512(__m512i t, __m512i& out_z, __m512i& out_w) noexcept {
    __m512i t2 = gf56_frob_512(t, 1), t4 = gf56_frob_512(t2, 1), t8 = gf56_frob_512(t4, 1), t16 = gf56_frob_512(t8, 1);
    __m512i a1 = gf56_mul_512(gf56_mul_512(t4, t8), t16);
    __m512i a2 = gf56_mul_512(a1, gf56_frob_512(a1, 6));
    __m512i a4 = gf56_mul_512(a2, gf56_frob_512(a2, 12));
    __m512i a8 = gf56_mul_512(a4, gf56_frob_512(a4, 24));
    __m512i w  = gf56_mul_512(a1, gf56_frob_512(a8, 6));
    __m512i z  = gf56_mul_512(t, gf56_frob_512(w, 1));
    out_z = z;
    out_w = w;
    return _mm512_cmpeq_epi64_mask(gf56_mul_512(z, w), _mm512_set1_epi64(1ULL));
}

static inline __mmask8 solve_quad56_gfni_8x512(__m512i va, __m512i vb, __m512i& out_r0, __m512i& out_r1) noexcept {
    const __m512i vzero = _mm512_setzero_si512();
    const __mmask8 nz_a = _mm512_cmpneq_epi64_mask(va, vzero);
    if (!nz_a) return 0;
    const __mmask8 z_b  = _mm512_cmpeq_epi64_mask(vb, vzero) & nz_a;
    const __m512i vainv = gf56_inv_512(va);
    const __m512i vh    = gf56_mul_512(vb, gf56_frob_512(vainv, 1));
    const __mmask8 tr_ok = _mm512_mask_testn_epi64_mask(nz_a, _mm512_srli_epi64(vh, 49), _mm512_set1_epi64(1LL));
    if (!(tr_ok | z_b)) return 0;

    const __m512i vu = G56.gfni_as.apply_8x512(vh);
    const __m512i vx = _mm512_maskz_mov_epi64(~z_b, gf56_mul_512(va, vu));
    const __m512i vy = _mm512_xor_si512(vx, va);
    const __mmask8 neq = _mm512_cmpneq_epi64_mask(vx, vy);
    const __mmask8 swap_m = _mm512_cmpgt_epu64_mask(vx, vy);
    out_r0 = _mm512_mask_blend_epi64(swap_m, vx, vy);
    out_r1 = _mm512_mask_blend_epi64(swap_m, vy, vx);
    return (tr_ok | z_b) & neq;
}

static inline __mmask8 solve_depressed_cubic56_fast_512(__m512i vp, __m512i vq, __m512i& oy0, __m512i& oy1, __m512i& oy2) noexcept {
    const __m512i zero = _mm512_setzero_si512();
    __mmask8 q_nz = _mm512_cmpneq_epi64_mask(vq, zero);
    __mmask8 p_z  = _mm512_cmpeq_epi64_mask(vp, zero);
    __m512i vp3 = gf56_mul_512(gf56_frob_512(vp, 1), vp);
    __m512i t1 = zero, t2 = zero;
    __mmask8 qok = solve_quad56_gfni_8x512(vq, vp3, t1, t2);
    __m512i z, w;
    __mmask8 cok = gf56_inv_cbrt_512(_mm512_mask_blend_epi64(p_z, t1, vq), z, w);
    __m512i pw = _mm512_maskz_mov_epi64(~p_z, gf56_mul_512(vp, w));
    const __m512i vw1 = _mm512_set1_epi64(static_cast<long long>(GF56_OMEGA));
    const __m512i vw2 = _mm512_set1_epi64(static_cast<long long>(GF56_OMEGA2));
    oy0 = _mm512_xor_si512(z, pw);
    oy1 = _mm512_xor_si512(gf56_mul_512(z, vw1), gf56_mul_512(pw, vw2));
    oy2 = _mm512_xor_si512(gf56_mul_512(z, vw2), gf56_mul_512(pw, vw1));
    return q_nz & (qok | p_z) & cok;
}

static inline uint32_t gf56_trace(uint64_t h) noexcept { return static_cast<uint32_t>((h >> 49) & 1ULL); }

static inline uint64_t gf56_half_trace(uint64_t h) noexcept {
    return G56.as_byte_lut[0][ h        & 0xFF] ^ G56.as_byte_lut[1][(h >>  8) & 0xFF] ^
           G56.as_byte_lut[2][(h >> 16) & 0xFF] ^ G56.as_byte_lut[3][(h >> 24) & 0xFF] ^
           G56.as_byte_lut[4][(h >> 32) & 0xFF] ^ G56.as_byte_lut[5][(h >> 40) & 0xFF] ^
           G56.as_byte_lut[6][(h >> 48) & 0xFF];
}

static inline uint64_t gf56_sqrt(uint64_t h) noexcept {
    return G56.sqrt_byte_lut[0][ h        & 0xFF] ^ G56.sqrt_byte_lut[1][(h >>  8) & 0xFF] ^
           G56.sqrt_byte_lut[2][(h >> 16) & 0xFF] ^ G56.sqrt_byte_lut[3][(h >> 24) & 0xFF] ^
           G56.sqrt_byte_lut[4][(h >> 32) & 0xFF] ^ G56.sqrt_byte_lut[5][(h >> 40) & 0xFF] ^
           G56.sqrt_byte_lut[6][(h >> 48) & 0xFF];
}

static inline uint64_t gf56_pow2k(uint64_t h, int k) noexcept {
    const auto& T = G56.pow2k_lut[k];
    return T[0][ h        & 0xFF] ^ T[1][(h >>  8) & 0xFF] ^ T[2][(h >> 16) & 0xFF] ^
           T[3][(h >> 24) & 0xFF] ^ T[4][(h >> 32) & 0xFF] ^ T[5][(h >> 40) & 0xFF] ^
           T[6][(h >> 48) & 0xFF];
}

static inline uint64_t gf56_sqr(uint64_t a) noexcept { return gf56_pow2k(a, 1); }

static inline uint64_t gf56_inv(uint64_t a) noexcept {
    if (a == 0ULL) return 0ULL;
    const uint64_t a2    = gf56_pow2k(a, 1);
    const uint64_t a_2   = gf56_mul(a2, a);
    const uint64_t a_3   = gf56_mul(gf56_pow2k(a_2, 1), a);
    const uint64_t a_6   = gf56_mul(gf56_pow2k(a_3, 3), a_3);
    const uint64_t a_7   = gf56_mul(gf56_pow2k(a_6, 1), a);
    const uint64_t a_13  = gf56_mul(gf56_pow2k(a_7, 6), a_6);
    const uint64_t a_14  = gf56_mul(gf56_pow2k(a_13, 1), a);
    const uint64_t a_27  = gf56_mul(gf56_pow2k(a_14, 13), a_13);
    const uint64_t a_28  = gf56_mul(gf56_pow2k(a_27, 1), a);
    const uint64_t all55 = gf56_mul(gf56_pow2k(a_28, 27), a_27);
    return gf56_pow2k(all55, 1);
}

static inline bool gf56_cbrt_if_cube(uint64_t t, uint64_t& out_z0) noexcept {
    const uint64_t p1  = t;
    const uint64_t p2  = gf56_mul(gf56_pow2k(p1, 2), p1);
    const uint64_t p4  = gf56_mul(gf56_pow2k(p2, 4), p2);
    const uint64_t p8  = gf56_mul(gf56_pow2k(p4, 8), p4);
    const uint64_t p12 = gf56_mul(gf56_pow2k(p8, 8), p4);
    const uint64_t p16 = gf56_mul(gf56_pow2k(p12, 8), p4);
    const uint64_t tm3 = gf56_mul(gf56_pow2k(p16, 24), p12);
    if (tm3 != 1ULL) return false;
    const uint64_t t2 = gf56_pow2k(t, 1), t4 = gf56_pow2k(t, 2);
    const uint64_t b1 = gf56_mul(gf56_mul(t4, t2), t);
    const uint64_t b2 = gf56_mul(gf56_pow2k(b1, 6), b1);
    const uint64_t b4 = gf56_mul(gf56_pow2k(b2, 12), b2);
    const uint64_t b8 = gf56_mul(gf56_pow2k(b4, 24), b4);
    const uint64_t b9 = gf56_mul(gf56_pow2k(b8, 6), b1);
    out_z0 = gf56_mul(gf56_pow2k(b9, 3), t);
    return true;
}

static inline uint64_t gf56_pow(uint64_t a, uint64_t e) noexcept {
    uint64_t res = 1ULL;
    while (e) {
        if (e & 1ULL) res = gf56_mul(res, a);
        a = gf56_sqr(a);
        e >>= 1;
    }
    return res;
}

static inline void gf56_mont_inv_scalar(const uint64_t* in, uint64_t* out, int n) noexcept {
    if (n <= 0) return;
    uint64_t pref[64];
    uint64_t acc = 1ULL;
    for (int i = 0; i < n; ++i) {
        pref[i] = acc;
        acc = gf56_mul(acc, in[i] ? in[i] : 1ULL);
    }
    uint64_t inv_all = gf56_inv(acc);
    for (int i = n - 1; i >= 0; --i) {
        uint64_t v = in[i] ? in[i] : 1ULL;
        out[i] = in[i] ? gf56_mul(inv_all, pref[i]) : 0ULL;
        inv_all = gf56_mul(inv_all, v);
    }
}

static inline bool solve_quad56(uint64_t a, uint64_t b, uint64_t& r0, uint64_t& r1) noexcept {
    if (a == 0ULL) return false;
    if (b == 0ULL) { r0 = 0ULL; r1 = a; return true; }
    const uint64_t ainv = gf56_inv(a);
    const uint64_t h = gf56_mul(b, gf56_sqr(ainv));
    if (gf56_trace(h) != 0u) return false;
    const uint64_t u = gf56_half_trace(h);
    const uint64_t x = gf56_mul(a, u);
    const uint64_t y = x ^ a;
    if (x == y) return false;
    r0 = (x < y) ? x : y;
    r1 = (x < y) ? y : x;
    return true;
}

static inline bool solve_depressed_cubic56(uint64_t p, uint64_t q, uint64_t out[3]) noexcept {
    if (q == 0ULL) return false;
    uint64_t z0 = 0ULL;
    if (p == 0ULL) {
        if (!gf56_cbrt_if_cube(q, z0)) return false;
        out[0] = z0; out[1] = gf56_mul(GF56_OMEGA, z0); out[2] = gf56_mul(GF56_OMEGA2, z0);
    } else {
        const uint64_t p3 = gf56_mul(gf56_sqr(p), p);
        uint64_t t0 = 0ULL, t1 = 0ULL;
        if (!solve_quad56(q, p3, t0, t1)) return false;
        const uint64_t t = (t0 != 0ULL) ? t0 : t1;
        if (!gf56_cbrt_if_cube(t, z0)) return false;
        const uint64_t pz = gf56_mul(p, gf56_inv(z0));
        out[0] = z0 ^ pz;
        out[1] = gf56_mul(GF56_OMEGA, z0)  ^ gf56_mul(GF56_OMEGA2, pz);
        out[2] = gf56_mul(GF56_OMEGA2, z0) ^ gf56_mul(GF56_OMEGA, pz);
    }
    if (out[0] > out[1]) std::swap(out[0], out[1]);
    if (out[1] > out[2]) std::swap(out[1], out[2]);
    if (out[0] > out[1]) std::swap(out[0], out[1]);
    return (out[0] != out[1] && out[1] != out[2]);
}

static inline bool solve_cubic56(uint64_t s1, uint64_t e2, uint64_t e3, uint64_t out[3]) noexcept {
    if (e3 == 0ULL) {
        uint64_t r0, r1;
        if (!solve_quad56(s1, e2, r0, r1) || r0 == 0ULL) return false;
        out[0] = 0ULL; out[1] = r0; out[2] = r1;
        return true;
    }
    const uint64_t p = gf56_sqr(s1) ^ e2;
    const uint64_t q = gf56_mul(s1, e2) ^ e3;
    uint64_t ys[3];
    if (!solve_depressed_cubic56(p, q, ys)) return false;
    for (int i = 0; i < 3; ++i) out[i] = ys[i] ^ s1;
    std::sort(out, out + 3);
    return true;
}

static inline bool solve_quartic56(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t out[4]) noexcept {
    if (d == 0ULL) {
        uint64_t cs[3];
        if (!solve_cubic56(a, b, c, cs) || cs[0] == 0ULL) return false;
        out[0] = 0ULL; out[1] = cs[0]; out[2] = cs[1]; out[3] = cs[2];
        return true;
    }
    if (a == 0ULL) {
        if (c == 0ULL) return false;
        uint64_t ps[3];
        if (!solve_depressed_cubic56(b, c, ps)) return false;
        for (int i = 0; i < 3; ++i) {
            uint64_t p = ps[i];
            if (p == 0ULL) continue;
            uint64_t q0, q1;
            if (!solve_quad56(gf56_sqr(p) ^ b, d, q0, q1)) continue;
            uint64_t r0, r1, r2, r3;
            if (solve_quad56(p, q0, r0, r1) && solve_quad56(p, q1, r2, r3)) {
                out[0] = r0; out[1] = r1; out[2] = r2; out[3] = r3;
                std::sort(out, out + 4);
                if (out[0] != out[1] && out[1] != out[2] && out[2] != out[3]) return true;
            }
        }
        return false;
    }
    const uint64_t ac = gf56_mul(a, c);
    const uint64_t P  = gf56_sqr(b) ^ ac;
    const uint64_t Q  = gf56_sqr(c) ^ gf56_mul(b, ac) ^ gf56_mul(gf56_sqr(a), d);
    uint64_t cand_u[3];
    int nu = 0;
    if (Q == 0ULL) cand_u[nu++] = 0ULL;
    else {
        if (!solve_depressed_cubic56(P, Q, cand_u)) return false;
        nu = 3;
    }
    const uint64_t ainv = gf56_inv(a);
    for (int i = 0; i < nu; ++i) {
        const uint64_t u = cand_u[i];
        uint64_t p1, p2;
        if (!solve_quad56(a, u, p1, p2)) continue;
        const uint64_t bu = b ^ u;
        const uint64_t q1 = gf56_mul(c ^ gf56_mul(p1, bu), ainv);
        const uint64_t q2 = gf56_mul(c ^ gf56_mul(p2, bu), ainv);
        uint64_t r0, r1, r2, r3;
        if (p1 != 0ULL && p2 != 0ULL && solve_quad56(p1, q1, r0, r1) && solve_quad56(p2, q2, r2, r3)) {
            out[0] = r0; out[1] = r1; out[2] = r2; out[3] = r3;
            std::sort(out, out + 4);
            if (out[0] != out[1] && out[1] != out[2] && out[2] != out[3]) return true;
        }
    }
    return false;
}

static inline bool solve_quartic56_linearized_f2(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t out[4]) noexcept {
    if (a == 0ULL || d == 0ULL) return solve_quartic56(a, b, c, d, out);
    const uint64_t ainv = gf56_inv(a);
    const uint64_t x0   = gf56_sqrt(gf56_mul(c, ainv));
    const uint64_t x0_2 = gf56_sqr(x0);
    const uint64_t fx0  = gf56_sqr(x0_2) ^ gf56_mul(a, gf56_mul(x0_2, x0)) ^ gf56_mul(b, x0_2) ^ gf56_mul(c, x0) ^ d;
    if (fx0 == 0ULL) {
        uint64_t c2 = a ^ x0;
        uint64_t c1 = b ^ gf56_mul(c2, x0);
        uint64_t c0 = c ^ gf56_mul(c1, x0);
        if (!solve_cubic56(c2, c1, c0, out + 1)) return false;
        out[0] = x0;
        std::sort(out, out + 4);
        return (out[0] != out[1] && out[1] != out[2] && out[2] != out[3]);
    }
    const uint64_t beta = b ^ gf56_mul(a, x0);
    uint64_t mat[56], comb[56];
    uint64_t z1 = 1ULL, z2 = 1ULL, z4 = 1ULL;
    for (int j = 0; j < 56; ++j) {
        mat[j]  = gf56_mul(fx0, z4) ^ gf56_mul(beta, z2) ^ gf56_mul(a, z1);
        comb[j] = (1ULL << j);
        z1 = (z1 << 1); if (z1 & (1ULL << 56)) z1 = (z1 ^ (1ULL << 56)) ^ GF56_POLY_LOW;
        z2 = gf56_mul(z2, 4ULL);
        z4 = gf56_mul(z4, 16ULL);
    }
    uint64_t basis_v[56], basis_c[56];
    int piv_bit[56], np = 0;
    uint64_t ker[4]; int nk = 0;
    for (int j = 0; j < 56; ++j) {
        uint64_t v = mat[j], cm = comb[j];
        for (int p = 0; p < np; ++p) if ((v >> piv_bit[p]) & 1ULL) { v ^= basis_v[p]; cm ^= basis_c[p]; }
        if (v == 0ULL) {
            if (nk >= 2) return false;
            ker[nk++] = cm;
        } else {
            int pb = __builtin_ctzll(v);
            piv_bit[np] = pb; basis_v[np] = v; basis_c[np] = cm; ++np;
        }
    }
    if (nk != 2) return false;
    uint64_t rhs = 1ULL, y0 = 0ULL;
    for (int p = 0; p < np; ++p) if ((rhs >> piv_bit[p]) & 1ULL) { rhs ^= basis_v[p]; y0 ^= basis_c[p]; }
    if (rhs != 0ULL) return false;
    uint64_t ys[4] = {y0, y0 ^ ker[0], y0 ^ ker[1], y0 ^ ker[0] ^ ker[1]};
    for (int i = 0; i < 4; ++i) {
        if (ys[i] == 0ULL) return false;
        out[i] = x0 ^ gf56_inv(ys[i]);
    }
    std::sort(out, out + 4);
    return (out[0] != out[1] && out[1] != out[2] && out[2] != out[3]);
}

struct Poly10 {
    uint64_t c[24];
    int deg;
};

static inline void poly_norm(Poly10& p) noexcept { while (p.deg >= 0 && p.c[p.deg] == 0ULL) --p.deg; }

static inline void poly_make_monic(Poly10& p) noexcept {
    poly_norm(p);
    if (p.deg < 0 || p.c[p.deg] == 1ULL) return;
    const uint64_t inv = gf56_inv(p.c[p.deg]);
    for (int i = 0; i < p.deg; ++i) p.c[i] = gf56_mul(p.c[i], inv);
    p.c[p.deg] = 1ULL;
}

static inline Poly10 poly_mod(Poly10 a, const Poly10& b) noexcept {
    poly_norm(a);
    const uint64_t inv_b = (b.c[b.deg] == 1ULL) ? 1ULL : gf56_inv(b.c[b.deg]);
    while (a.deg >= b.deg) {
        const uint64_t coef = (inv_b == 1ULL) ? a.c[a.deg] : gf56_mul(a.c[a.deg], inv_b);
        const int sh = a.deg - b.deg;
        a.c[a.deg] = 0ULL;
        for (int i = 0; i < b.deg; ++i) if (b.c[i]) a.c[i + sh] ^= gf56_mul(coef, b.c[i]);
        poly_norm(a);
    }
    return a;
}

static inline Poly10 poly_gcd(Poly10 a, Poly10 b) noexcept {
    poly_norm(a); poly_norm(b);
    while (b.deg >= 0) { Poly10 r = poly_mod(a, b); a = b; b = r; }
    poly_make_monic(a);
    return a;
}

static inline Poly10 poly_div_monic(Poly10 a, const Poly10& b) noexcept {
    Poly10 q{}; q.deg = a.deg - b.deg;
    for (int i = 0; i <= q.deg; ++i) q.c[i] = 0ULL;
    while (a.deg >= b.deg) {
        const uint64_t coef = a.c[a.deg];
        const int sh = a.deg - b.deg;
        q.c[sh] = coef;
        a.c[a.deg] = 0ULL;
        for (int i = 0; i < b.deg; ++i) if (b.c[i]) a.c[i + sh] ^= gf56_mul(coef, b.c[i]);
        poly_norm(a);
    }
    return q;
}

static inline bool solve_monic_upto10(const Poly10& f, uint64_t* out_roots, uint64_t seed = 0x9E3779B97F4A7C15ULL, bool already_checked_split = false) noexcept {
    const int d = f.deg;
    if (d == 0) return true;
    if (d == 1) { out_roots[0] = f.c[0]; return true; }
    if (d == 2) return solve_quad56(f.c[1], f.c[0], out_roots[0], out_roots[1]);
    if (d == 3) return solve_cubic56(f.c[2], f.c[1], f.c[0], out_roots);
    if (d == 4) return solve_quartic56(f.c[3], f.c[2], f.c[1], f.c[0], out_roots);
    if (f.c[0] == 0ULL) {
        Poly10 sub{}; sub.deg = d - 1;
        for (int i = 0; i < d; ++i) sub.c[i] = f.c[i + 1];
        if (!solve_monic_upto10(sub, out_roots + 1, seed, already_checked_split)) return false;
        out_roots[0] = 0ULL;
        std::sort(out_roots, out_roots + d);
        for (int i = 1; i < d; ++i) if (out_roots[i] == out_roots[i - 1]) return false;
        return true;
    }

    uint64_t x4i[11][11] = {};
    {
        uint64_t cur[11] = {1ULL};
        for (int p = 1; p <= 4 * (d - 1); ++p) {
            uint64_t top = cur[d - 1];
            for (int k = d - 1; k >= 1; --k) cur[k] = cur[k - 1] ^ (top && f.c[k] ? gf56_mul(top, f.c[k]) : 0ULL);
            cur[0] = top ? gf56_mul(top, f.c[0]) : 0ULL;
            if ((p & 3) == 0) std::memcpy(x4i[p >> 2], cur, static_cast<size_t>(d) * sizeof(uint64_t));
        }
    }

    uint64_t P4[28][11] = {};
    uint64_t cur[11] = {};
    cur[1] = 1ULL;
    for (int r = 0; r < 28; ++r) {
        std::memcpy(P4[r], cur, static_cast<size_t>(d) * sizeof(uint64_t));
        uint64_t nxt[11] = { gf56_pow2k(cur[0], 2) };
        for (int i = 1; i < d; ++i) {
            if (!cur[i]) continue;
            uint64_t c4 = gf56_pow2k(cur[i], 2);
            for (int k = 0; k < d; ++k) if (x4i[i][k]) nxt[k] ^= gf56_mul(c4, x4i[i][k]);
        }
        std::memcpy(cur, nxt, static_cast<size_t>(d) * sizeof(uint64_t));
    }
    if (!already_checked_split) {
        if (cur[0] != 0ULL || cur[1] != 1ULL) return false;
        for (int k = 2; k < d; ++k) if (cur[k] != 0ULL) return false;
    }

    uint64_t st = seed ^ f.c[0] ^ (f.c[1] << 7);
    for (int att = 0; att < 32; ++att) {
        st += 0x9E3779B97F4A7C15ULL;
        uint64_t alpha = ((st ^ (st >> 30)) * 0xBF58476D1CE4E5B9ULL) & GF56_MASK;
        if (alpha == 0ULL) alpha = 1ULL;

        uint64_t s2[11] = {};
        uint64_t ap = alpha;
        for (int r = 0; r < 28; ++r) {
            for (int k = 0; k < d; ++k) if (P4[r][k]) s2[k] ^= gf56_mul(ap, P4[r][k]);
            if (r < 27) ap = gf56_pow2k(ap, 2);
        }
        Poly10 sqp{}; sqp.deg = 2 * (d - 1);
        for (int k = 0; k <= sqp.deg; ++k) sqp.c[k] = 0ULL;
        for (int k = 0; k < d; ++k) if (s2[k]) sqp.c[2 * k] = gf56_sqr(s2[k]);
        Poly10 trp = poly_mod(sqp, f);
        if (trp.deg < d - 1) { for (int k = trp.deg + 1; k < d; ++k) trp.c[k] = 0ULL; trp.deg = d - 1; }
        for (int k = 0; k < d; ++k) trp.c[k] ^= s2[k];
        poly_norm(trp);
        if (trp.deg <= 0) continue;

        Poly10 g = poly_gcd(f, trp);
        if (g.deg > 0 && g.deg < d) {
            if (!solve_monic_upto10(g, out_roots, st ^ 0x13579ULL, true)) return false;
            Poly10 q = poly_div_monic(f, g);
            if (!solve_monic_upto10(q, out_roots + g.deg, st ^ 0x2468ACEULL, true)) return false;
            std::sort(out_roots, out_roots + d);
            for (int i = 1; i < d; ++i) if (out_roots[i] == out_roots[i - 1]) return false;
            return true;
        }
    }
    return false;
}

static inline int bm_char2_odd56(const uint64_t* S_odd, int k_avail, Poly10& out_monic) noexcept {
    uint64_t S[22] = {};
    for (int j = 1; j <= k_avail; ++j) S[2 * j - 1] = S_odd[j - 1];
    for (int m = 1; m <= k_avail; ++m) S[2 * m] = gf56_sqr(S[m]);

    uint64_t C[24] = {1ULL}, B[24] = {1ULL}, T[24];
    int L = 0, lenC = 1, lenB = 1, m_sh = 1;
    uint64_t b = 1ULL;
    for (int n = 1; n <= 2 * k_avail; ++n) {
        uint64_t disc = S[n];
        for (int i = 1; i <= L; ++i) if (i < lenC && C[i] && S[n - i]) disc ^= gf56_mul(C[i], S[n - i]);
        if (disc == 0ULL) {
            m_sh += 1;
        } else {
            std::memcpy(T, C, static_cast<size_t>(lenC) * sizeof(uint64_t));
            int lenT = lenC;
            const uint64_t coef = (b == 1ULL) ? disc : gf56_mul(disc, gf56_inv(b));
            if (lenB + m_sh > lenC) lenC = lenB + m_sh;
            for (int i = 0; i < lenB; ++i) if (B[i]) C[i + m_sh] ^= gf56_mul(coef, B[i]);
            if (2 * L <= n - 1) {
                L = n - L;
                std::memcpy(B, T, static_cast<size_t>(lenT) * sizeof(uint64_t));
                lenB = lenT;
                b = disc;
                m_sh = 1;
            } else {
                m_sh += 1;
            }
        }
    }
    if (L > k_avail || lenC - 1 > L) return -1;
    out_monic.deg = L;
    for (int i = 0; i < L; ++i) out_monic.c[i] = (L - i < lenC) ? C[L - i] : 0ULL;
    out_monic.c[L] = 1ULL;
    return L;
}

struct SubfieldGf256InGf56 {
    uint64_t basis[8];
    uint64_t frob[8][8];
    SubfieldGf256InGf56() noexcept {
        const uint64_t exp_sub = GF56_MASK / 255ULL;
        uint64_t g = 1ULL;
        for (uint64_t cand = 2; ; ++cand) {
            g = gf56_pow(cand, exp_sub);
            if (g != 1ULL && gf56_pow(g, 17) != 1ULL && gf56_pow(g, 51) != 1ULL && gf56_pow(g, 85) != 1ULL) break;
        }
        uint64_t cur = 1ULL;
        for (int s = 0; s < 8; ++s) {
            basis[s] = cur;
            uint64_t f = cur;
            for (int r = 0; r < 8; ++r) { frob[s][r] = f; f = gf56_sqr(f); }
            cur = gf56_mul(cur, g);
        }
    }
};
inline const SubfieldGf256InGf56 SUB256_56;

struct F4ProjTable {
    uint64_t c[4][4];
    F4ProjTable() noexcept {
        for (int s = 0; s < 4; ++s)
            for (int j = 0; j < 4; ++j) c[s][j] = SUB256_56.frob[s][2 * j];
    }
};
inline const F4ProjTable F4T56;

/* Method E: 2-CLMUL Deferred-Reduction + 7-Jump Galois Gate + Zero-L^3 Recurrence + Pre-Radical (a,D,J) Gate! */
template <int D>
static uint8_t method_E_astra_fused_batch8(const Poly10* fs, int count, uint64_t out_roots[8][D]) noexcept {
    static_assert(D >= 5 && D <= 10, "D in 5..10");
    if (count <= 0) return 0;

    // Handle any lane with c[0] == 0 (root x == 0!) cleanly via scalar reduction while batching nonzero-constant lanes
    uint8_t zero_root_mask = 0;
    Poly10 fs_clean[8];
    for (int ln = 0; ln < 8; ++ln) {
        if (ln < count && fs[ln].c[0] == 0ULL) {
            zero_root_mask |= static_cast<uint8_t>(1u << ln);
            fs_clean[ln] = Poly10{};
            fs_clean[ln].deg = D;
            fs_clean[ln].c[D] = 1ULL;
            fs_clean[ln].c[0] = 1ULL; // dummy non-splitting placeholder in %zmm batch
        } else {
            fs_clean[ln] = fs[ln < count ? ln : 0];
        }
    }

    alignas(64) uint64_t fc_arr[D][8] = {};
    for (int ln = 0; ln < 8; ++ln) {
        for (int m = 0; m < D; ++m) fc_arr[m][ln] = fs_clean[ln].c[m];
    }
    __m512i fc[D];
    for (int m = 0; m < D; ++m) fc[m] = _mm512_load_si512(fc_arr[m]);

    __m512i Xmod[D - 1][D];
    for (int m = 0; m < D; ++m) Xmod[0][m] = fc[m];
    for (int k = 1; k < D - 1; ++k) {
        __m512i top = Xmod[k - 1][D - 1];
        Xmod[k][0] = gf56_mul_512(top, fc[0]);
        for (int m = 1; m < D; ++m)
            Xmod[k][m] = _mm512_xor_si512(Xmod[k - 1][m - 1], gf56_mul_512(top, fc[m]));
    }

    auto sqr_mod_f = [&](const __m512i in[D], __m512i out[D]) noexcept {
        __m512i sq[D];
        for (int m = 0; m < D; ++m) sq[m] = gf56_frob_512(in[m], 1);
        for (int t = 0; t < D; ++t) {
            Gf56DotAcc512 acc;
            for (int m = (D + 1) >> 1; m < D; ++m) acc.fmadd(sq[m], Xmod[2 * m - D][t]);
            __m512i r = acc.reduce();
            if ((t & 1) == 0) r = _mm512_xor_si512(r, sq[t >> 1]);
            out[t] = r;
        }
    };
    auto mul_mod_f = [&](const __m512i a[D], const __m512i b[D], __m512i out[D]) noexcept {
        __m512i prod[2 * D - 1];
        for (int k = 0; k < 2 * D - 1; ++k) {
            Gf56DotAcc512 acc;
            int i0 = std::max(0, k - D + 1), i1 = std::min(D - 1, k);
            for (int i = i0; i <= i1; ++i) acc.fmadd(a[i], b[k - i]);
            prod[k] = acc.reduce();
        }
        for (int t = 0; t < D; ++t) {
            Gf56DotAcc512 acc;
            for (int k = D; k < 2 * D - 1; ++k) acc.fmadd(prod[k], Xmod[k - D][t]);
            out[t] = _mm512_xor_si512(prod[t], acc.reduce());
        }
    };

    __m512i R[D], P0[D], P2[D], P4[D], P6[D], tmp[D];
    for (int m = 0; m < D; ++m) {
        R[m] = (m == 1) ? _mm512_set1_epi64(1ULL) : _mm512_setzero_si512();
        P0[m] = R[m];
    }
    for (int j = 1; j <= 8; ++j) { sqr_mod_f(R, tmp); for (int m = 0; m < D; ++m) R[m] = tmp[m]; }
    for (int m = 0; m < D; ++m) P0[m] = _mm512_xor_si512(P0[m], R[m]);

    __m512i Epow[D][D];
    for (int m = 0; m < D; ++m) Epow[1][m] = R[m];
    for (int k = 2; k < D; ++k) {
        if ((k & 1) == 0) sqr_mod_f(Epow[k >> 1], Epow[k]);
        else mul_mod_f(Epow[k - 1], Epow[1], Epow[k]);
    }
    for (int step8 = 2; step8 <= 6; ++step8) {
        __m512i cf[D], nxt[D];
        for (int m = 0; m < D; ++m) cf[m] = gf56_frob_512(R[m], 8);
        for (int t = 0; t < D; ++t) {
            Gf56DotAcc512 acc;
            for (int k = 1; k < D; ++k) acc.fmadd(cf[k], Epow[k][t]);
            nxt[t] = (t == 0) ? _mm512_xor_si512(cf[0], acc.reduce()) : acc.reduce();
        }
        for (int m = 0; m < D; ++m) { R[m] = nxt[m]; P0[m] = _mm512_xor_si512(P0[m], R[m]); }
    }
    __m512i cf7[D], diff_or = _mm512_setzero_si512();
    for (int m = 0; m < D; ++m) cf7[m] = gf56_frob_512(R[m], 8);
    for (int t = 0; t < D; ++t) {
        Gf56DotAcc512 acc;
        for (int k = 1; k < D; ++k) acc.fmadd(cf7[k], Epow[k][t]);
        __m512i r7t = (t == 0) ? _mm512_xor_si512(cf7[0], acc.reduce()) : acc.reduce();
        __m512i ex = (t == 1) ? _mm512_set1_epi64(1ULL) : _mm512_setzero_si512();
        diff_or = _mm512_or_si512(diff_or, _mm512_xor_si512(r7t, ex));
    }
    __mmask8 split_mask = _mm512_cmpeq_epi64_mask(diff_or, _mm512_setzero_si512()) & static_cast<__mmask8>(~zero_root_mask);

    uint8_t ok_mask = 0;
    if (zero_root_mask) {
        for (int ln = 0; ln < count; ++ln) {
            if ((zero_root_mask & (1u << ln)) && solve_monic_upto10(fs[ln], out_roots[ln])) {
                ok_mask |= static_cast<uint8_t>(1u << ln);
            }
        }
    }
    if ((split_mask & ((1u << count) - 1u)) == 0) return ok_mask;

    sqr_mod_f(P0, tmp); sqr_mod_f(tmp, P2);
    sqr_mod_f(P2, tmp); sqr_mod_f(tmp, P4);
    sqr_mod_f(P4, tmp); sqr_mod_f(tmp, P6);

    __m512i L1[D], L2[D];
    for (int m = 0; m < D; ++m)
        L1[m] = _mm512_xor_si512(_mm512_xor_si512(P0[m], P2[m]), _mm512_xor_si512(P4[m], P6[m]));
    sqr_mod_f(L1, L2);

    __m512i Sv[2 * D + 2];
    Sv[0] = _mm512_set1_epi64(static_cast<long long>(D & 1));
    for (int k = 1; k <= 2 * D; ++k) {
        if ((k & 1) == 0) {
            Sv[k] = gf56_frob_512(Sv[k >> 1], 1);
        } else {
            Gf56DotAcc512 acc;
            int lim = (k <= D) ? (k - 1) : D;
            for (int j = 1; j <= lim; ++j) acc.fmadd(fc[D - j], Sv[k - j]);
            __m512i v = acc.reduce();
            Sv[k] = (k <= D) ? _mm512_xor_si512(v, fc[D - k]) : v;
        }
    }

    __m512i Av[2 * D + 2], Bv[2 * D + 2];
    {
        Gf56DotAcc512 a0, b0;
        for (int m = 0; m < D; ++m) { a0.fmadd(L1[m], Sv[m]); b0.fmadd(L2[m], Sv[m]); }
        Av[0] = a0.reduce(); Bv[0] = b0.reduce();
    }
    for (int i = 1; i < D; ++i) {
        if ((i & 1) == 0) {
            Av[i] = gf56_frob_512(Bv[i >> 1], 1);
            Bv[i] = gf56_frob_512(Av[i >> 1], 1);
        } else {
            Gf56DotAcc512 ai, bi;
            for (int m = 0; m < D; ++m) { ai.fmadd(L1[m], Sv[m + i]); bi.fmadd(L2[m], Sv[m + i]); }
            Av[i] = ai.reduce(); Bv[i] = bi.reduce();
        }
    }
    for (int i = D; i <= D + 6; ++i) {
        if ((i & 1) == 0 && (i >> 1) < D) Av[i] = gf56_frob_512(Bv[i >> 1], 1);
        else {
            Gf56DotAcc512 ai;
            for (int j = 1; j <= D; ++j) ai.fmadd(fc[D - j], Av[i - j]);
            Av[i] = ai.reduce();
        }
    }
    for (int i = D; i <= 7; ++i) {
        if ((i & 1) == 0) Bv[i] = gf56_frob_512(Av[i >> 1], 1);
        else {
            Gf56DotAcc512 bi;
            for (int j = 1; j <= D; ++j) bi.fmadd(fc[D - j], Bv[i - j]);
            Bv[i] = bi.reduce();
        }
    }

    static constexpr int RS[5] = {0, 1, 3, 5, 7};
    __m512i vw4 = _mm512_set1_epi64(static_cast<long long>(GF56_OMEGA));
    alignas(64) uint64_t sg_arr[4][5][8];
    for (int ri = 0; ri < 5; ++ri) {
        int r = RS[ri];
        __m512i m0 = Sv[r], m1 = Av[r], m2 = Bv[r];
        Gf56DotAcc512 cacc;
        for (int m = 0; m < D; ++m) cacc.fmadd(L2[m], Av[m + r]);
        __m512i m3 = cacc.reduce();
        __m512i w1 = gf56_mul_512(vw4, m1), w2 = gf56_mul_512(vw4, m2);
        _mm512_store_si512(sg_arr[0][ri], _mm512_xor_si512(m0, m3));
        _mm512_store_si512(sg_arr[1][ri], _mm512_xor_si512(m3, _mm512_xor_si512(m2, m1)));
        _mm512_store_si512(sg_arr[2][ri], _mm512_xor_si512(m3, _mm512_xor_si512(w2, _mm512_xor_si512(w1, m1))));
        _mm512_store_si512(sg_arr[3][ri], _mm512_xor_si512(m3, _mm512_xor_si512(_mm512_xor_si512(w2, m2), w1)));
    }

    struct SubItem { uint8_t ln; uint64_t s1, s3, s5, s7, d2, E, H, K, J; };
    SubItem q2[32], q3[32], q4[32];
    int n2 = 0, n3 = 0, n4 = 0;
    uint64_t inv_in[64], inv_out[64];
    int n_inv = 0, inv_idx2[32], inv_idx3[32], inv_idx4[32];
    int root_cnt[8] = {};
    uint8_t lane_bad = 0;

    for (int ln = 0; ln < count; ++ln) {
        if (!(split_mask & (1u << ln))) continue;
        int sz[4]; uint64_t c_d2[4], c_E[4], c_H[4], c_J[4], c_s1_4[4];
        int tot_sz = 0;
        for (int c = 0; c < 4; ++c) {
            uint64_t p0 = sg_arr[c][0][ln], a = sg_arr[c][1][ln], s3 = sg_arr[c][2][ln], s5 = sg_arr[c][3][ln];
            uint64_t a2 = gf56_sqr(a), a3 = gf56_mul(a2, a), a4 = gf56_sqr(a2);
            uint64_t d2 = s3 ^ a3;
            uint64_t E = s5 ^ gf56_mul(a4, a);
            uint64_t J = gf56_mul(d2, s3) ^ gf56_mul(a, E);
            c_d2[c] = d2; c_E[c] = E; c_H[c] = E ^ gf56_mul(a2, d2); c_J[c] = J; c_s1_4[c] = a4;
            if (p0) sz[c] = (d2 == 0) ? 1 : 3;
            else    sz[c] = (J != 0) ? 4 : ((a != 0) ? 2 : 0);
            tot_sz += sz[c];
        }
        if (tot_sz != D) { lane_bad |= static_cast<uint8_t>(1u << ln); continue; }

        for (int c = 0; c < 4; ++c) {
            uint64_t a = sg_arr[c][1][ln], s3 = sg_arr[c][2][ln], s5 = sg_arr[c][3][ln], s7 = sg_arr[c][4][ln];
            if (sz[c] == 0) continue;
            if (sz[c] == 1) { out_roots[ln][root_cnt[ln]++] = a; continue; }
            if (sz[c] == 2) {
                inv_idx2[n2] = n_inv; inv_in[n_inv++] = a;
                q2[n2++] = {static_cast<uint8_t>(ln), a, s3, s5, s7, c_d2[c], 0, 0, 0, 0};
            } else if (sz[c] == 3) {
                inv_idx3[n3] = n_inv; inv_in[n_inv++] = c_d2[c];
                q3[n3++] = {static_cast<uint8_t>(ln), a, s3, s5, s7, c_d2[c], c_E[c], c_H[c], 0, 0};
            } else {
                uint64_t K = s7 ^ gf56_mul(a, gf56_sqr(s3)) ^ gf56_mul(c_d2[c], c_s1_4[c]);
                if (a != 0) {
                    inv_idx4[n4] = n_inv; inv_in[n_inv++] = gf56_mul(a, c_J[c]);
                    q4[n4++] = {static_cast<uint8_t>(ln), a, s3, s5, s7, c_d2[c], c_E[c], c_H[c], K, c_J[c]};
                } else {
                    uint64_t out4[4];
                    uint64_t is3 = gf56_inv(s3), e2 = gf56_mul(s5, is3), e4 = gf56_mul(s7 ^ gf56_mul(e2, s5), is3);
                    if (solve_quartic56_linearized_f2(0, e2, s3, e4, out4)) {
                        for (int j = 0; j < 4; ++j) out_roots[ln][root_cnt[ln]++] = out4[j];
                    } else lane_bad |= static_cast<uint8_t>(1u << ln);
                }
            }
        }
    }

    gf56_mont_inv_scalar(inv_in, inv_out, n_inv);

    for (int base = 0; base < n2; base += 8) {
        int m = std::min(8, n2 - base);
        alignas(64) uint64_t a_arr[8] = {}, b_arr[8] = {}, r0[8], r1[8];
        for (int i = 0; i < m; ++i) {
            a_arr[i] = q2[base + i].s1;
            b_arr[i] = gf56_mul(q2[base + i].d2, inv_out[inv_idx2[base + i]]);
        }
        __m512i vr0, vr1;
        __mmask8 ok = solve_quad56_gfni_8x512(_mm512_load_si512(a_arr), _mm512_load_si512(b_arr), vr0, vr1);
        _mm512_store_si512(r0, vr0); _mm512_store_si512(r1, vr1);
        for (int i = 0; i < m; ++i) {
            uint8_t ln = q2[base + i].ln;
            if ((ok & (1u << i)) && r0[i] != r1[i]) {
                out_roots[ln][root_cnt[ln]++] = r0[i];
                out_roots[ln][root_cnt[ln]++] = r1[i];
            } else lane_bad |= static_cast<uint8_t>(1u << ln);
        }
    }
    for (int base = 0; base < n3; base += 8) {
        int m = std::min(8, n3 - base);
        alignas(64) uint64_t p_arr[8] = {}, q_arr[8] = {}, s1_arr[8] = {}, y0[8], y1[8], y2[8];
        for (int i = 0; i < m; ++i) {
            const auto& it = q3[base + i];
            uint64_t e2 = gf56_mul(it.H, inv_out[inv_idx3[base + i]]), e3 = it.d2 ^ gf56_mul(it.s1, e2);
            p_arr[i] = e2 ^ gf56_sqr(it.s1); q_arr[i] = e3 ^ gf56_mul(it.s1, e2); s1_arr[i] = it.s1;
        }
        __m512i vy0, vy1, vy2;
        __mmask8 ok = solve_depressed_cubic56_fast_512(_mm512_load_si512(p_arr), _mm512_load_si512(q_arr), vy0, vy1, vy2);
        __m512i vs1 = _mm512_load_si512(s1_arr);
        _mm512_store_si512(y0, _mm512_xor_si512(vy0, vs1));
        _mm512_store_si512(y1, _mm512_xor_si512(vy1, vs1));
        _mm512_store_si512(y2, _mm512_xor_si512(vy2, vs1));
        for (int i = 0; i < m; ++i) {
            uint8_t ln = q3[base + i].ln;
            if ((ok & (1u << i)) && y0[i] != y1[i] && y0[i] != y2[i] && y1[i] != y2[i]) {
                out_roots[ln][root_cnt[ln]++] = y0[i];
                out_roots[ln][root_cnt[ln]++] = y1[i];
                out_roots[ln][root_cnt[ln]++] = y2[i];
            } else lane_bad |= static_cast<uint8_t>(1u << ln);
        }
    }
    for (int base = 0; base < n4; base += 8) {
        int m = std::min(8, n4 - base);
        alignas(64) uint64_t A[8] = {}, B[8] = {}, C[8] = {}, Df[8] = {}, invA[8] = {};
        for (int i = 0; i < m; ++i) {
            const auto& it = q4[base + i];
            uint64_t inv_aJ = inv_out[inv_idx4[base + i]];
            uint64_t ia = gf56_mul(it.J, inv_aJ), iJ = gf56_mul(it.s1, inv_aJ);
            uint64_t e2 = gf56_mul(gf56_mul(it.H, it.s3) ^ gf56_mul(it.s1, it.K), iJ);
            uint64_t e4 = gf56_mul(gf56_mul(it.d2, it.K) ^ gf56_mul(it.E, it.H), iJ);
            A[i] = it.s1; B[i] = e2; C[i] = it.d2 ^ gf56_mul(it.s1, e2); Df[i] = e4; invA[i] = ia;
        }
        __m512i va = _mm512_load_si512(A), vb = _mm512_load_si512(B), vc = _mm512_load_si512(C), vd = _mm512_load_si512(Df), via = _mm512_load_si512(invA);
        __m512i vP = _mm512_xor_si512(gf56_mul_512(va, vc), gf56_frob_512(vb, 1));
        __m512i vQ = _mm512_xor_si512(_mm512_xor_si512(gf56_frob_512(vc, 1), gf56_mul_512(va, gf56_mul_512(vb, vc))),
                                      gf56_mul_512(gf56_frob_512(va, 1), vd));
        __m512i vu0, vu1, vu2;
        __mmask8 cok = solve_depressed_cubic56_fast_512(vP, vQ, vu0, vu1, vu2);
        __m512i vy = _mm512_xor_si512(vu0, vb);
        __m512i vp1, vp2;
        __mmask8 pok = solve_quad56_gfni_8x512(va, vu0, vp1, vp2);
        __m512i vq1 = gf56_mul_512(_mm512_xor_si512(vc, gf56_mul_512(vp1, vy)), via);
        __m512i vq2 = _mm512_xor_si512(vq1, vy);
        __m512i vr0, vr1, vr2, vr3;
        __mmask8 ok1 = solve_quad56_gfni_8x512(vp1, vq1, vr0, vr1);
        __mmask8 ok2 = solve_quad56_gfni_8x512(vp2, vq2, vr2, vr3);
        __mmask8 all_ok = cok & pok & ok1 & ok2;
        alignas(64) uint64_t r0[8], r1[8], r2[8], r3[8];
        _mm512_store_si512(r0, vr0); _mm512_store_si512(r1, vr1); _mm512_store_si512(r2, vr2); _mm512_store_si512(r3, vr3);
        for (int i = 0; i < m; ++i) {
            uint8_t ln = q4[base + i].ln;
            if (all_ok & (1u << i)) {
                out_roots[ln][root_cnt[ln]++] = r0[i]; out_roots[ln][root_cnt[ln]++] = r1[i];
                out_roots[ln][root_cnt[ln]++] = r2[i]; out_roots[ln][root_cnt[ln]++] = r3[i];
            } else lane_bad |= static_cast<uint8_t>(1u << ln);
        }
    }

    uint8_t retry_mask = 0;
    for (int ln = 0; ln < count; ++ln) {
        if (!(split_mask & (1u << ln))) continue;
        if (!(lane_bad & (1u << ln)) && root_cnt[ln] == D) ok_mask |= static_cast<uint8_t>(1u << ln);
        else retry_mask |= static_cast<uint8_t>(1u << ln);
    }
    if (retry_mask) {
        alignas(64) uint64_t Pa[4][D][8], Sa[2 * D + 2][8];
        for (int m = 0; m < D; ++m) {
            _mm512_store_si512(Pa[0][m], P0[m]); _mm512_store_si512(Pa[1][m], P2[m]);
            _mm512_store_si512(Pa[2][m], P4[m]); _mm512_store_si512(Pa[3][m], P6[m]);
        }
        for (int k = 0; k <= 2 * D; ++k) _mm512_store_si512(Sa[k], Sv[k]);
        for (int ln = 0; ln < count; ++ln) {
            if (!(retry_mask & (1u << ln))) continue;
            uint64_t S_ln[2 * D + 2];
            for (int k = 0; k <= 2 * D; ++k) S_ln[k] = Sa[k][ln];
            uint64_t xm[D - 1][D];
            for (int m = 0; m < D; ++m) xm[0][m] = fs_clean[ln].c[m];
            for (int k = 1; k < D - 1; ++k) {
                uint64_t top = xm[k - 1][D - 1];
                xm[k][0] = gf56_mul(top, fs_clean[ln].c[0]);
                for (int m = 1; m < D; ++m) xm[k][m] = xm[k - 1][m - 1] ^ gf56_mul(top, fs_clean[ln].c[m]);
            }
            bool solved = false;
            for (int s = 1; s < 4 && !solved; ++s) {
                uint64_t l1[D], l2[D] = {};
                for (int m = 0; m < D; ++m) {
                    l1[m] = gf56_mul(F4T56.c[s][0], Pa[0][m][ln]) ^ gf56_mul(F4T56.c[s][1], Pa[1][m][ln])
                          ^ gf56_mul(F4T56.c[s][2], Pa[2][m][ln]) ^ gf56_mul(F4T56.c[s][3], Pa[3][m][ln]);
                }
                for (int m = 0; m < D; ++m) {
                    uint64_t sq = gf56_sqr(l1[m]);
                    if (2 * m < D) l2[2 * m] ^= sq;
                    else for (int t = 0; t < D; ++t) l2[t] ^= gf56_mul(sq, xm[2 * m - D][t]);
                }
                uint64_t A[2 * D + 2] = {}, B[2 * D + 2] = {};
                for (int m = 0; m < D; ++m) { A[0] ^= gf56_mul(l1[m], S_ln[m]); B[0] ^= gf56_mul(l2[m], S_ln[m]); }
                for (int i = 1; i < D; ++i) {
                    if ((i & 1) == 0) { A[i] = gf56_sqr(B[i >> 1]); B[i] = gf56_sqr(A[i >> 1]); }
                    else { for (int m = 0; m < D; ++m) { A[i] ^= gf56_mul(l1[m], S_ln[m + i]); B[i] ^= gf56_mul(l2[m], S_ln[m + i]); } }
                }
                for (int i = D; i <= D + 6; ++i) {
                    if ((i & 1) == 0 && (i >> 1) < D) A[i] = gf56_sqr(B[i >> 1]);
                    else for (int j = 1; j <= D; ++j) A[i] ^= gf56_mul(fs_clean[ln].c[D - j], A[i - j]);
                }
                for (int i = D; i <= 7; ++i) {
                    if ((i & 1) == 0) B[i] = gf56_sqr(A[i >> 1]);
                    else for (int j = 1; j <= D; ++j) B[i] ^= gf56_mul(fs_clean[ln].c[D - j], B[i - j]);
                }
                uint64_t sg[4][5];
                for (int ri = 0; ri < 5; ++ri) {
                    int r = RS[ri];
                    uint64_t m0 = S_ln[r], m1 = A[r], m2 = B[r], m3 = 0;
                    for (int m = 0; m < D; ++m) m3 ^= gf56_mul(l2[m], A[m + r]);
                    uint64_t w1 = gf56_mul(GF56_OMEGA, m1), w2 = gf56_mul(GF56_OMEGA, m2);
                    sg[0][ri] = m0 ^ m3; sg[1][ri] = m3 ^ m2 ^ m1;
                    sg[2][ri] = m3 ^ w2 ^ (w1 ^ m1); sg[3][ri] = m3 ^ (w2 ^ m2) ^ w1;
                }
                int sz[4], tot = 0; uint64_t d2v[4], Ev[4], Hv[4], Jv[4];
                for (int c = 0; c < 4; ++c) {
                    uint64_t a = sg[c][1], s3 = sg[c][2], s5 = sg[c][3];
                    uint64_t a2 = gf56_sqr(a), a3 = gf56_mul(a2, a), a4 = gf56_sqr(a2);
                    d2v[c] = s3 ^ a3; Ev[c] = s5 ^ gf56_mul(a4, a);
                    Hv[c] = Ev[c] ^ gf56_mul(a2, d2v[c]); Jv[c] = gf56_mul(d2v[c], s3) ^ gf56_mul(a, Ev[c]);
                    sz[c] = sg[c][0] ? (d2v[c] == 0 ? 1 : 3) : (Jv[c] != 0 ? 4 : (a != 0 ? 2 : 0));
                    tot += sz[c];
                }
                if (tot != D) continue;
                int pos = 0; bool ok = true;
                for (int c = 0; c < 4 && ok; ++c) {
                    uint64_t a = sg[c][1], s3 = sg[c][2], s5 = sg[c][3], s7 = sg[c][4];
                    if (sz[c] == 0) continue;
                    if (sz[c] == 1) { out_roots[ln][pos++] = a; }
                    else if (sz[c] == 2) { ok = solve_quad56(a, gf56_mul(d2v[c], gf56_inv(a)), out_roots[ln][pos], out_roots[ln][pos+1]); pos += 2; }
                    else if (sz[c] == 3) { uint64_t e2 = gf56_mul(Hv[c], gf56_inv(d2v[c])), e3 = d2v[c] ^ gf56_mul(a, e2); ok = solve_cubic56(a, e2, e3, out_roots[ln] + pos); pos += 3; }
                    else {
                        uint64_t K = s7 ^ gf56_mul(a, gf56_sqr(s3)) ^ gf56_mul(d2v[c], gf56_sqr(gf56_sqr(a)));
                        if (a == 0) { uint64_t is3 = gf56_inv(s3), e2 = gf56_mul(s5, is3), e4 = gf56_mul(s7 ^ gf56_mul(e2, s5), is3); ok = solve_quartic56_linearized_f2(0, e2, s3, e4, out_roots[ln] + pos); }
                        else { uint64_t iJ = gf56_inv(Jv[c]), e2 = gf56_mul(gf56_mul(Hv[c], s3) ^ gf56_mul(a, K), iJ), e4 = gf56_mul(gf56_mul(d2v[c], K) ^ gf56_mul(Ev[c], Hv[c]), iJ); ok = solve_quartic56(a, e2, d2v[c] ^ gf56_mul(a, e2), e4, out_roots[ln] + pos); }
                        pos += 4;
                    }
                }
                if (ok && pos == D) { ok_mask |= static_cast<uint8_t>(1u << ln); solved = true; }
            }
            if (!solved && solve_monic_upto10(fs_clean[ln], out_roots[ln], 0x9E3779B97F4A7C15ULL, true)) {
                ok_mask |= static_cast<uint8_t>(1u << ln);
            }
        }
    }
    return ok_mask;
}

} // namespace ocelot_v2

#endif // OCELOT_V2_GF56_METHOD_E_HPP
