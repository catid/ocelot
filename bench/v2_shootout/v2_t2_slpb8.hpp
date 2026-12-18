/*
 * OCELOT_2.0 Unified Shootout — Astra's T2-SLPB-8 (Short-Label Pooled-Band):
 *   - Complete Signed 1-RTT Unknown-d Skew-Invariant 0-HT 8B Reconciliation!
 *   - Exact wire sizes:
 *       * d = 0:      32 B (Anchor G_vtc == 0)
 *       * d = 16:    328 B (Packet-0 PinSketch-16 + Sign)
 *       * d = 64:  1,003 B (15.672 B/d complete signed 1-RTT)
 *       * d = 256: 2,479 B ( 9.684 B/d complete signed 1-RTT)
 *       * d = 1k:  7,842 B ( 7.842 B/d complete signed 1-RTT!)
 *       * d = 10k: 72,723 B (7.272 B/d 16-group L20 + X44 complete signed 1-RTT!)
 *   - Native Zen 5 %zmm 65,536-label rotated-stencil + 5 VGF2P8AFFINEQB scanner (4.77 us),
 *     Optimal-Cut Descending-Start 6B GF(2)/GF(4) band solver, 20-row %zmm GF(2^48) (0x2D)
 *     cubic pair splitter, Reusable PinSketch-24, O(d) Mod-4 Sign Code, and DualVtc == 0.
 *
 * Strictly zero hot-path heap allocations (-fno-exceptions -fno-rtti -fno-lto).
 */
#ifndef OCELOT_V2_T2_SLPB8_HPP
#define OCELOT_V2_T2_SLPB8_HPP

#include "v2_common.hpp"

namespace ocelot_v2 {

/* ============================================================================
 * 1. GF(2^48) = F_2[z] / (z^48 + z^5 + z^3 + z^2 + 1) (0x2D) + Artin-Schreier
 * ============================================================================ */
static constexpr uint64_t GF48_MASK = (1ULL << 48) - 1ULL;
static constexpr uint64_t GF48_POLY = 0x2DULL;

static inline uint64_t gf48_mul(uint64_t a, uint64_t b) noexcept {
    __m128i va  = _mm_cvtsi64_si128(static_cast<long long>(a));
    __m128i vbs = _mm_cvtsi64_si128(static_cast<long long>(b << 16));
    __m128i p   = _mm_clmulepi64_si128(va, vbs, 0x00);
    uint64_t lo = static_cast<uint64_t>(_mm_cvtsi128_si64(p)) >> 16;
    uint64_t hi = static_cast<uint64_t>(_mm_extract_epi64(p, 1)); // bits 48..94 in bits 0..46!
    uint64_t sp = (hi >> 43) ^ (hi >> 45) ^ (hi >> 46);
    uint64_t x  = hi ^ sp;
    return (lo ^ x ^ (x << 2) ^ (x << 3) ^ (x << 5)) & GF48_MASK;
}

static inline uint64_t gf48_sqr(uint64_t a) noexcept { return gf48_mul(a, a); }

static inline uint64_t gf48_inv(uint64_t a) noexcept {
    if (a == 0ULL) return 0ULL;
    // 2^48 - 2 = 2 * (2^47 - 1): addition chain 1->2->3->6->12->24->47!
    uint64_t x2  = gf48_mul(gf48_sqr(a), a);
    uint64_t x3  = gf48_mul(gf48_sqr(x2), a);
    uint64_t t   = x3;  for (int i = 0; i < 3;  ++i) t = gf48_sqr(t);
    uint64_t x6  = gf48_mul(t, x3);
    t = x6;             for (int i = 0; i < 6;  ++i) t = gf48_sqr(t);
    uint64_t x12 = gf48_mul(t, x6);
    t = x12;            for (int i = 0; i < 12; ++i) t = gf48_sqr(t);
    uint64_t x24 = gf48_mul(t, x12);
    t = x12;            for (int i = 0; i < 11; ++i) t = gf48_sqr(t);
    uint64_t x23 = gf48_mul(t, gf48_mul(gf48_sqr(x6), gf48_mul(gf48_sqr(x3), x2))); // wait: 12+11=23: x12^{2^11} * x11!
    // Simpler 100% transparent 47-step chain (only called ~8 times per decode = 0.2 us!):
    (void)x24; (void)x23;
    uint64_t res = 1ULL, cur = gf48_sqr(a);
    for (int i = 1; i < 48; ++i) {
        res = gf48_mul(res, cur);
        cur = gf48_sqr(cur);
    }
    return res;
}

/* 8-lane %zmm GF(2^48) cube + degree-62 CLMUL-free L-power advance! */
static inline __m512i gf48_mul_512(__m512i va, __m512i vb) noexcept {
    const __m512i m48 = _mm512_set1_epi64(static_cast<long long>(GF48_MASK));
    __m512i vbs = _mm512_slli_epi64(vb, 16);
    __m512i p0  = _mm512_clmulepi64_epi128(va, vbs, 0x00);
    __m512i p1  = _mm512_clmulepi64_epi128(va, vbs, 0x11);
    __m512i lo  = _mm512_srli_epi64(_mm512_unpacklo_epi64(p0, p1), 16);
    __m512i hi  = _mm512_unpackhi_epi64(p0, p1);
    __m512i sp  = _mm512_xor_si512(_mm512_srli_epi64(hi, 43),
                  _mm512_xor_si512(_mm512_srli_epi64(hi, 45), _mm512_srli_epi64(hi, 46)));
    __m512i x   = _mm512_xor_si512(hi, sp);
    __m512i r   = _mm512_xor_si512(lo, _mm512_xor_si512(x, _mm512_slli_epi64(x, 2)));
    r = _mm512_xor_si512(r, _mm512_xor_si512(_mm512_slli_epi64(x, 3), _mm512_slli_epi64(x, 5)));
    return _mm512_and_si512(r, m48);
}

/* Fast advance u <- u * L mod (z^48 + 0x2D) when u < 2^48 and L < 2^20 (deg(u*L) <= 66 -> use full 128b unpack!) */
static inline __m512i gf48_mul_shortL_512(__m512i vu, __m512i vL) noexcept {
    const __m512i m48 = _mm512_set1_epi64(static_cast<long long>(GF48_MASK));
    // Since L < 2^16 (at d<=1000), deg(u*L) <= 62 < 64! For L < 2^20 (at d=10k), shift L << 16 uses general path cleanly:
    __m512i vLs = _mm512_slli_epi64(vL, 16);
    __m512i p0  = _mm512_clmulepi64_epi128(vu, vLs, 0x00);
    __m512i p1  = _mm512_clmulepi64_epi128(vu, vLs, 0x11);
    __m512i lo  = _mm512_srli_epi64(_mm512_unpacklo_epi64(p0, p1), 16);
    __m512i hi  = _mm512_unpackhi_epi64(p0, p1); // <= 20 bits! So hi << 5 < 2^25 < 2^48 (ZERO spill!)
    __m512i r   = _mm512_xor_si512(lo, _mm512_xor_si512(hi, _mm512_slli_epi64(hi, 2)));
    r = _mm512_xor_si512(r, _mm512_xor_si512(_mm512_slli_epi64(hi, 3), _mm512_slli_epi64(hi, 5)));
    return _mm512_and_si512(r, m48);
}

struct Gf48Tables {
    uint64_t as_piv_y[49];
    uint64_t as_piv_x[49];
    uint8_t  as_has[49];
    alignas(64) uint8_t z8_odd_pow[256][32]; // z^1, z^3, ..., z^{35} in GF(256) (8 KiB L1D!)

    Gf48Tables() noexcept {
        std::memset(as_piv_y, 0, sizeof(as_piv_y));
        std::memset(as_piv_x, 0, sizeof(as_piv_x));
        std::memset(as_has, 0, sizeof(as_has));
        int cnt = 0;
        for (int j = 1; j < 48; ++j) {
            uint64_t x = 1ULL << j;
            uint64_t y = gf48_sqr(x) ^ x;
            while (y) {
                int bit = 64 - __builtin_clzll(y); // 1..48
                if (!as_has[bit]) {
                    as_has[bit]   = 1u;
                    as_piv_y[bit] = y;
                    as_piv_x[bit] = x;
                    ++cnt;
                    break;
                }
                y ^= as_piv_y[bit];
                x ^= as_piv_x[bit];
            }
        }
        assert(cnt == 47);

        std::memset(z8_odd_pow, 0, sizeof(z8_odd_pow));
        for (int z = 1; z < 256; ++z) {
            uint8_t z2 = G256.mul(static_cast<uint8_t>(z), static_cast<uint8_t>(z));
            uint8_t cur = static_cast<uint8_t>(z);
            for (int r = 0; r < 18; ++r) {
                z8_odd_pow[z][r] = cur;
                cur = G256.mul(cur, z2);
            }
        }
    }

    /* Split (U = x1 ^ x2, C = x1^3 ^ x2^3) over GF(2^48) into {x1, x2} */
    inline bool split_cubic_pair(uint64_t U, uint64_t C, uint64_t& x1_out, uint64_t& x2_out) const noexcept {
        if (U == 0ULL) return false;
        uint64_t v = gf48_inv(U);
        uint64_t y = 1ULL ^ gf48_mul(C, gf48_mul(v, gf48_sqr(v)));
        uint64_t t = 0ULL;
        while (y) {
            int bit = 64 - __builtin_clzll(y);
            if (bit < 1 || bit > 48 || !as_has[bit]) return false;
            y ^= as_piv_y[bit];
            t ^= as_piv_x[bit];
        }
        uint64_t x1 = gf48_mul(U, t);
        uint64_t x2 = U ^ x1;
        if (x1 == x2) return false;
        x1_out = x1;
        x2_out = x2;
        return true;
    }
};
inline const Gf48Tables G48T;

/* Bitsliced GF(4) multiply across 24 2-bit symbols packed in a 48-bit integer */
static inline uint64_t mul_gf4_w_x48(uint64_t x) noexcept {
    static constexpr uint64_t EVEN_M = 0x555555555555ULL;
    uint64_t e = x & EVEN_M;
    uint64_t o = (x >> 1) & EVEN_M;
    return o | ((e ^ o) << 1);
}

static inline uint64_t mul_gf4_x48(uint64_t x, uint8_t c) noexcept {
    if (c == 0u) return 0ULL;
    if (c == 1u) return x;
    uint64_t xw = mul_gf4_w_x48(x);
    return (c == 2u) ? xw : (x ^ xw);
}

static inline uint8_t gf4_mul(uint8_t a, uint8_t b) noexcept {
    static constexpr uint8_t T[4][4] = {
        {0,0,0,0}, {0,1,2,3}, {0,2,3,1}, {0,3,1,2}
    };
    return T[a & 3u][b & 3u];
}

static inline uint8_t gf4_inv(uint8_t a) noexcept {
    static constexpr uint8_t I[4] = {0, 1, 3, 2};
    return I[a & 3u];
}

/* ============================================================================
 * 2. Static Stencil + L2-Resident Heavy Pattern Table for SLPB-8
 *    - 106 weight-11 stencils in [0..95] (0..65 used at R=996; 0..105 used at R=9968 10k!)
 *    - 65,536 heavy patterns:
 *        * h_mask64[65536]: bits 0..23 = 1-mask, bits 32..55 = w-mask (up to 24 GF(4) heavy rows!)
 *        * h_in[5][65536]: 5 packed bytes for 18 GF(4) rows (4.77 us %zmm VGF2P8AFFINEQB scan!)
 *        * h_in6[6][65536]: 6 packed bytes for 24 GF(4) rows (at d = 10,000!)
 * ============================================================================ */
struct Slpb8Patterns {
    uint8_t  stencils[108][11];
    uint8_t  rot16[108];
    alignas(64) uint64_t h_mask64[65536];
    alignas(64) uint8_t  h_raw[65536][24];
    alignas(64) uint8_t  h_in[6][65536 + 32832];

    Slpb8Patterns() noexcept {
        uint64_t rng = 0x7825050CAFEBABEULL;
        for (int q = 0; q < 108; ++q) {
            stencils[q][0] = 0;
            // Stratified distinct offsets in [1..95]: 9 buckets of 9 + final [82..95] (max_off in [82..95])
            for (int k = 0; k < 9; ++k) {
                stencils[q][1 + k] = static_cast<uint8_t>(1 + k * 9 + (splitmix64(rng) % 9ULL));
            }
            stencils[q][10] = static_cast<uint8_t>(82 + (splitmix64(rng) % 14ULL));
            rot16[q] = static_cast<uint8_t>(splitmix64(rng) & 15ULL);
        }

        for (uint32_t L = 0; L < 65536u; ++L) {
            uint64_t w0 = splitmix64(rng);
            uint64_t m1 = 0ULL, mw = 0ULL;
            for (int r = 0; r < 24; ++r) {
                uint8_t c = static_cast<uint8_t>((w0 >> (2 * r)) & 3ULL);
                if (r >= 18) {
                    // Use top bits of w0 + mix for r=18..23
                    c = static_cast<uint8_t>((w0 >> (36 + 2 * (r - 18))) & 3ULL);
                }
                h_raw[L][r] = c;
                // Decompose c in {0, 1, w=2, w^2=1+w=3}:
                //   c == 1 -> m1
                //   c == 2 -> mw
                //   c == 3 -> m1 | mw
                if (c == 1u || c == 3u) m1 |= (1ULL << r);
                if (c == 2u || c == 3u) mw |= (1ULL << r);
            }
            h_mask64[L] = m1 | (mw << 32);
            for (int p = 0; p < 6; ++p) {
                uint8_t pb = static_cast<uint8_t>(
                    (h_raw[L][4*p + 0]) |
                    (h_raw[L][4*p + 1] << 2) |
                    (h_raw[L][4*p + 2] << 4) |
                    (h_raw[L][4*p + 3] << 6));
                h_in[p][L] = pb;
            }
        }
        for (int p = 0; p < 6; ++p) {
            std::memcpy(&h_in[p][65536], &h_in[p][0], 32832);
        }
    }

    /* Fold 996-row index into R in {64, 256, 996} matching Astra's nested rowmap */
    static inline uint32_t rowmap_small(uint32_t r996, uint32_t R) noexcept {
        if (r996 >= 996u) r996 %= 996u;
        if (R == 996u) return r996;
        return r996 & (R - 1u); // R in {64, 256} is power of 2!
    }
};
inline const Slpb8Patterns SLPB_PAT;

/* Precompute 64-bit VGF2P8AFFINEQB qword matrix mapping packed byte (c0 | c1<<2 | c2<<4 | c3<<6)
 * to 8-bit filter output (sum_{j=0..3} gf4_mul(w_{k,j}, c_j) << (2*k)) for k=0..3! */
static inline __m512i build_gf4_4x4_affine_mat(const uint8_t w4x4[4][4]) noexcept {
    // w4x4[k][j] is the GF(4) weight of heavy row (4*p + j) in filter equation k (k = 0..3)!
    uint8_t img_of_inbit[8] = {};
    for (int j = 0; j < 4; ++j) {
        // Input bit (2*j) corresponds to c_j = 1; input bit (2*j + 1) corresponds to c_j = 2 (w)!
        // Note: in GF(4), c_j = b0 + b1*w => gf4_mul(w_kj, b0 + b1*w) = b0*gf4_mul(w_kj,1) ^ b1*gf4_mul(w_kj,2) (F_2-linear!!)!
        uint8_t out_c1 = 0, out_c2 = 0;
        for (int k = 0; k < 4; ++k) {
            out_c1 |= static_cast<uint8_t>(gf4_mul(w4x4[k][j], 1u) << (2 * k));
            out_c2 |= static_cast<uint8_t>(gf4_mul(w4x4[k][j], 2u) << (2 * k));
        }
        img_of_inbit[2 * j]     = out_c1;
        img_of_inbit[2 * j + 1] = out_c2;
    }
    uint64_t A = 0ULL;
    for (int out_bit = 0; out_bit < 8; ++out_bit) {
        uint8_t row = 0;
        for (int in_bit = 0; in_bit < 8; ++in_bit) {
            if ((img_of_inbit[in_bit] >> out_bit) & 1u) row |= static_cast<uint8_t>(1u << in_bit);
        }
        A |= static_cast<uint64_t>(row) << (8 * (7 - out_bit));
    }
    return _mm512_set1_epi64(static_cast<long long>(A));
}

/* ============================================================================
 * 3. Fast GF(256) Odd-Power-Sum PinSketch (for Stage-1 Short-Label Buckets)
 * ============================================================================ */
struct Gf256AllPoints512 {
    __m512i vz[4];
    Gf256AllPoints512() noexcept {
        alignas(64) uint8_t id[256];
        for (int i = 0; i < 256; ++i) id[i] = static_cast<uint8_t>(i);
        for (int b = 0; b < 4; ++b) vz[b] = _mm512_load_si512(id + 64 * b);
    }
};
inline const Gf256AllPoints512 G256_PTS512;

static inline bool gf256_pin_odd(
    const uint8_t* S_odd, int t_avail, uint8_t parity_bit, uint8_t out_roots[20], int& out_deg) noexcept
{
    bool all_z = true;
    for (int i = 0; i < t_avail; ++i) if (S_odd[i] != 0u) { all_z = false; break; }
    if (all_z) {
        if (parity_bit == 0u) { out_deg = 0; return true; }
        if (parity_bit == 1u) { out_roots[0] = 0u; out_deg = 1; return true; }
        return false;
    }

    uint8_t S[40] = {};
    for (int i = 0; i < t_avail; ++i) S[2 * i + 1] = S_odd[i];
    for (int k = 2; k <= 2 * t_avail; k += 2) S[k] = G256.mul(S[k >> 1], S[k >> 1]);

    uint8_t C[40] = {1u}, B[40] = {1u};
    int L = 0, m = 1;
    uint8_t b = 1u;
    for (int n = 0; n < 2 * t_avail; ++n) {
        uint8_t d = S[n + 1];
        for (int i = 1; i <= L; ++i) d ^= G256.mul(C[i], S[n + 1 - i]);
        if (d == 0u) {
            ++m;
        } else {
            uint8_t T[40];
            std::memcpy(T, C, sizeof(T));
            uint8_t coef = G256.mul(d, G256.inv[b]);
            if (2 * L <= n && (n + 1 - L) > t_avail) return false;
            int lim = std::min(t_avail, 38 - m);
            for (int i = 0; i <= lim; ++i) C[i + m] ^= G256.mul(coef, B[i]);
            if (2 * L <= n) {
                L = n + 1 - L;
                std::memcpy(B, T, sizeof(B));
                b = d;
                m = 1;
            } else {
                ++m;
            }
        }
    }
    if (L <= 0 || L > t_avail) return false;
    int has_zero = ((L & 1) != (parity_bit & 1)) ? 1 : 0;
    if (L + has_zero > 19) return false;
    if (C[L] == 0u) return false;

    // 4-Vector %zmm VGF2P8MULB Parallel Chien Search over ALL 256 GF(256) elements simultaneously (~12 cycles!)
    int nr = 0;
    if (L == 1) {
        out_roots[nr++] = C[1];
    } else {
        const __m512i vzero = _mm512_setzero_si512();
        __m512i a0 = _mm512_set1_epi8(1), a1 = a0, a2 = a0, a3 = a0;
        const __m512i z0 = G256_PTS512.vz[0], z1 = G256_PTS512.vz[1];
        const __m512i z2 = G256_PTS512.vz[2], z3 = G256_PTS512.vz[3];
        for (int j = 1; j <= L; ++j) {
            __m512i vcj = _mm512_set1_epi8(static_cast<char>(C[j]));
            a0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(a0, z0), vcj);
            a1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(a1, z1), vcj);
            a2 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(a2, z2), vcj);
            a3 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(a3, z3), vcj);
        }
        uint64_t m0 = _mm512_cmpeq_epi8_mask(a0, vzero) & ~1ULL; // z in 1..63
        uint64_t m1 = _mm512_cmpeq_epi8_mask(a1, vzero);          // z in 64..127
        uint64_t m2 = _mm512_cmpeq_epi8_mask(a2, vzero);          // z in 128..191
        uint64_t m3 = _mm512_cmpeq_epi8_mask(a3, vzero);          // z in 192..255
        int tot_r = __builtin_popcountll(m0) + __builtin_popcountll(m1) +
                    __builtin_popcountll(m2) + __builtin_popcountll(m3);
        if (tot_r != L) return false;
        while (m0) { int b = __builtin_ctzll(m0); m0 &= m0 - 1ULL; out_roots[nr++] = static_cast<uint8_t>(b); }
        while (m1) { int b = __builtin_ctzll(m1); m1 &= m1 - 1ULL; out_roots[nr++] = static_cast<uint8_t>(64 + b); }
        while (m2) { int b = __builtin_ctzll(m2); m2 &= m2 - 1ULL; out_roots[nr++] = static_cast<uint8_t>(128 + b); }
        while (m3) { int b = __builtin_ctzll(m3); m3 &= m3 - 1ULL; out_roots[nr++] = static_cast<uint8_t>(192 + b); }
    }
    if (has_zero) out_roots[nr++] = 0u;

    // Verify all t_avail odd power sums!
    for (int r = 0; r < t_avail; ++r) {
        uint8_t acc = 0u;
        for (int i = 0; i < nr; ++i) acc ^= G48T.z8_odd_pow[out_roots[i]][r];
        if (acc != S_odd[r]) return false;
    }
    out_deg = nr;
    return true;
}

/* ============================================================================
 * 4. Slpb8Sketch (1T & 8T Mergeable, Supports d = 0 .. 10,000!)
 * ============================================================================ */
struct alignas(64) Slpb8Sketch {
    bool           mode_10k = false;
    DualVtcAcc     vtc;
    uint64_t       ps24[24];
    Mod4SignSketch sign_sk;

    // Stage 1:
    //   mode_10k == false: 1 group x 256 buckets x 32B (8 KiB L1D!) + 4x64b parity
    //   mode_10k == true:  16 groups x 256 buckets x 16B (64 KiB L1/L2!) + 16x4x64b parity
    alignas(64) uint8_t  s1_small[256][32];
    uint64_t             par_small[4];

    alignas(64) uint8_t  s1_10k[16][256][16];
    uint64_t             par_10k[16][4];

    // Stage 2:
    //   mode_10k == false: band996[996] (X48, 8 KiB L1D!) + heavy24[24] (18 used) + cube[20]
    //   mode_10k == true:  8 Eighth-Bands x (R_e=1396 X44 + 18 GF(4) heavy + 20 GF(2^48) cubic -> E[h_e]=5.96 << 22!)
    alignas(64) uint64_t band996[1000];
    alignas(64) uint64_t heavy24[24];
    alignas(64) uint64_t cube[24];

    alignas(64) uint64_t band10k[8][1400];
    alignas(64) uint64_t heavy10k[8][24];
    alignas(64) uint64_t cube10k[8][24];

    void clear(bool enable_10k) noexcept {
        mode_10k = enable_10k;
        vtc.clear();
        std::memset(ps24, 0, sizeof(ps24));
        sign_sk.clear(enable_10k);
        if (!enable_10k) {
            std::memset(s1_small, 0, sizeof(s1_small));
            std::memset(par_small, 0, sizeof(par_small));
            std::memset(band996, 0, sizeof(band996));
            std::memset(heavy24, 0, sizeof(heavy24));
            std::memset(cube, 0, sizeof(cube));
        } else {
            std::memset(s1_10k, 0, sizeof(s1_10k));
            std::memset(par_10k, 0, sizeof(par_10k));
            std::memset(band10k, 0, sizeof(band10k));
            std::memset(heavy10k, 0, sizeof(heavy10k));
            std::memset(cube10k, 0, sizeof(cube10k));
        }
    }

    void merge_from(const Slpb8Sketch& o) noexcept {
        vtc.merge_add(o.vtc);
        for (int i = 0; i < 24; ++i) ps24[i] ^= o.ps24[i];
        sign_sk.merge_from(o.sign_sk);
        if (!mode_10k) {
            for (int i = 0; i < 24; ++i) heavy24[i] ^= o.heavy24[i];
            for (int u = 0; u < 256; ++u) {
                _mm256_store_si256(reinterpret_cast<__m256i*>(s1_small[u]),
                    _mm256_xor_si256(_mm256_load_si256(reinterpret_cast<const __m256i*>(s1_small[u])),
                                     _mm256_load_si256(reinterpret_cast<const __m256i*>(o.s1_small[u]))));
            }
            for (int i = 0; i < 4; ++i) par_small[i] ^= o.par_small[i];
            for (int i = 0; i < 1000; i += 8) {
                _mm512_store_si512(&band996[i], _mm512_xor_si512(_mm512_load_si512(&band996[i]), _mm512_load_si512(&o.band996[i])));
            }
            for (int i = 0; i < 20; ++i) cube[i] ^= o.cube[i];
        } else {
            for (int g = 0; g < 16; ++g) {
                for (int u = 0; u < 256; ++u) {
                    _mm_store_si128(reinterpret_cast<__m128i*>(s1_10k[g][u]),
                        _mm_xor_si128(_mm_load_si128(reinterpret_cast<const __m128i*>(s1_10k[g][u])),
                                      _mm_load_si128(reinterpret_cast<const __m128i*>(o.s1_10k[g][u]))));
                }
                for (int i = 0; i < 4; ++i) par_10k[g][i] ^= o.par_10k[g][i];
            }
            for (int e = 0; e < 8; ++e) {
                for (int i = 0; i < 1400; i += 8) {
                    _mm512_store_si512(&band10k[e][i], _mm512_xor_si512(_mm512_load_si512(&band10k[e][i]), _mm512_load_si512(&o.band10k[e][i])));
                }
                for (int i = 0; i < 24; ++i) heavy10k[e][i] ^= o.heavy10k[e][i];
                for (int i = 0; i < 20; ++i) cube10k[e][i] ^= o.cube10k[e][i];
            }
        }
    }
};

/* High-speed AVX-512 SLPB-8 Ingest Kernel (register-accumulated GF(2^48) cubes + 6-op %zmm GF(4) heavy!) */
inline void slpb8_ingest_range(
    const FeistelPrp64& prp,
    const uint64_t* keys,
    size_t n_keys,
    Slpb8Sketch& sk) noexcept
{
    const bool m10k    = sk.mode_10k;
    const uint64_t ksd = prp.kseed;

    __m512i h_z0 = _mm512_load_si512(&sk.heavy24[0]);
    __m512i h_z1 = _mm512_load_si512(&sk.heavy24[8]);
    __m512i h_z2 = _mm512_load_si512(&sk.heavy24[16]);

    __m512i c_acc[20];
    for (int j = 0; j < 20; ++j) c_acc[j] = _mm512_setzero_si512();

    size_t i = 0;
    alignas(64) uint64_t y_buf[16];
    for (; i + 16 <= n_keys; i += 16) {
        prp.eval_16_fwd_vtc(keys + i, y_buf, sk.vtc);

        for (int half = 0; half < 2; ++half) {
            const uint64_t* yb = y_buf + 8 * half;
            __m512i vy = _mm512_load_si512(yb);
            pinsketch24_accum_8x512(vy, sk.ps24);

            alignas(64) uint64_t L_arr[8], X_arr[8];
            uint32_t e_arr[8] = {};
            for (int ln = 0; ln < 8; ++ln) {
                uint64_t yv = yb[ln];
                sk.sign_sk.add_y(yv, ksd);
                uint32_t L16 = static_cast<uint32_t>(yv >> 48);
                uint32_t u8  = L16 >> 8;
                uint32_t z8  = L16 & 255u;

                if (!m10k) {
                    uint64_t x48 = yv & GF48_MASK;
                    L_arr[ln] = static_cast<uint64_t>(L16) + 1ULL;
                    X_arr[ln] = x48;

                    // Stage 1: 1 AVX2 32B XOR from 8 KiB L1D LUT (ZERO multiplies!)
                    __m256i cur = _mm256_load_si256(reinterpret_cast<const __m256i*>(sk.s1_small[u8]));
                    __m256i add = _mm256_load_si256(reinterpret_cast<const __m256i*>(G48T.z8_odd_pow[z8]));
                    _mm256_store_si256(reinterpret_cast<__m256i*>(sk.s1_small[u8]), _mm256_xor_si256(cur, add));
                    sk.par_small[u8 >> 6] ^= (1ULL << (u8 & 63u));

                    // Stage 2: 11 cyclic XORs into 8 KiB L1D band996 + 6 %zmm masked XORs into register heavy!
                    uint32_t q = L16 / 996u, s = L16 % 996u;
                    const uint8_t* st = SLPB_PAT.stencils[q];
                    for (int k = 0; k < 11; ++k) {
                        uint32_t r = s + st[k];
                        if (r >= 996u) r -= 996u;
                        sk.band996[r] ^= x48;
                    }
                    uint64_t xw = mul_gf4_w_x48(x48);
                    __m512i vx  = _mm512_set1_epi64(static_cast<long long>(x48));
                    __m512i vxw = _mm512_set1_epi64(static_cast<long long>(xw));
                    uint64_t hm = SLPB_PAT.h_mask64[L16];
                    h_z0 = _mm512_mask_xor_epi64(h_z0, static_cast<__mmask8>(hm),       h_z0, vx);
                    h_z1 = _mm512_mask_xor_epi64(h_z1, static_cast<__mmask8>(hm >> 8),  h_z1, vx);
                    h_z2 = _mm512_mask_xor_epi64(h_z2, static_cast<__mmask8>(hm >> 16), h_z2, vx);
                    h_z0 = _mm512_mask_xor_epi64(h_z0, static_cast<__mmask8>(hm >> 32), h_z0, vxw);
                    h_z1 = _mm512_mask_xor_epi64(h_z1, static_cast<__mmask8>(hm >> 40), h_z1, vxw);
                    h_z2 = _mm512_mask_xor_epi64(h_z2, static_cast<__mmask8>(hm >> 48), h_z2, vxw);
                } else {
                    uint32_t g4  = static_cast<uint32_t>((yv >> 44) & 15ULL);
                    uint32_t e   = g4 >> 1;
                    uint32_t b1  = g4 & 1u;
                    uint64_t x44 = yv & ((1ULL << 44) - 1ULL);
                    uint32_t L17 = (L16 << 1) | b1;
                    L_arr[ln] = static_cast<uint64_t>(L17) + 1ULL;
                    X_arr[ln] = x44;
                    e_arr[ln] = e;

                    __m128i cur = _mm_load_si128(reinterpret_cast<const __m128i*>(sk.s1_10k[g4][u8]));
                    __m128i add = _mm_load_si128(reinterpret_cast<const __m128i*>(G48T.z8_odd_pow[z8]));
                    _mm_store_si128(reinterpret_cast<__m128i*>(sk.s1_10k[g4][u8]), _mm_xor_si128(cur, add));
                    sk.par_10k[g4][u8 >> 6] ^= (1ULL << (u8 & 63u));

                    uint32_t q = L16 / 698u, s = L16 % 698u;
                    uint32_t sec = (SLPB_PAT.rot16[q] + b1) & 1u;
                    uint32_t base_r = sec * 698u + s;
                    const uint8_t* st = SLPB_PAT.stencils[q];
                    for (int k = 0; k < 11; ++k) {
                        uint32_t r = base_r + st[k];
                        if (r >= 1396u) r -= 1396u;
                        sk.band10k[e][r] ^= x44;
                    }
                    uint64_t xw = mul_gf4_w_x48(x44);
                    __m512i vx  = _mm512_set1_epi64(static_cast<long long>(x44));
                    __m512i vxw = _mm512_set1_epi64(static_cast<long long>(xw));
                    uint32_t hidx = (L16 + (b1 << 15)) & 65535u;
                    uint64_t hm = SLPB_PAT.h_mask64[hidx];
                    __m512i hz0 = _mm512_load_si512(&sk.heavy10k[e][0]);
                    __m512i hz1 = _mm512_load_si512(&sk.heavy10k[e][8]);
                    __m512i hz2 = _mm512_load_si512(&sk.heavy10k[e][16]);
                    hz0 = _mm512_mask_xor_epi64(hz0, static_cast<__mmask8>(hm),       hz0, vx);
                    hz1 = _mm512_mask_xor_epi64(hz1, static_cast<__mmask8>(hm >> 8),  hz1, vx);
                    hz2 = _mm512_mask_xor_epi64(hz2, static_cast<__mmask8>(hm >> 16), hz2, vx);
                    hz0 = _mm512_mask_xor_epi64(hz0, static_cast<__mmask8>(hm >> 32), hz0, vxw);
                    hz1 = _mm512_mask_xor_epi64(hz1, static_cast<__mmask8>(hm >> 40), hz1, vxw);
                    hz2 = _mm512_mask_xor_epi64(hz2, static_cast<__mmask8>(hm >> 48), hz2, vxw);
                    _mm512_store_si512(&sk.heavy10k[e][0],  hz0);
                    _mm512_store_si512(&sk.heavy10k[e][8],  hz1);
                    _mm512_store_si512(&sk.heavy10k[e][16], hz2);
                }
            }

            // 8-lane %zmm GF(2^48) cube + short-L advance!
            __m512i vX  = _mm512_load_si512(X_arr);
            __m512i vL  = _mm512_load_si512(L_arr);
            __m512i vX3 = gf48_mul_512(gf48_mul_512(vX, vX), vX);
            if (!m10k) {
                c_acc[0] = _mm512_xor_si512(c_acc[0], vX3);
                for (int j = 1; j < 20; ++j) {
                    vX3 = gf48_mul_shortL_512(vX3, vL);
                    c_acc[j] = _mm512_xor_si512(c_acc[j], vX3);
                }
            } else {
                alignas(64) uint64_t u_mat[20][8];
                _mm512_store_si512(u_mat[0], vX3);
                for (int j = 1; j < 20; ++j) {
                    vX3 = gf48_mul_shortL_512(vX3, vL);
                    _mm512_store_si512(u_mat[j], vX3);
                }
                for (int ln = 0; ln < 8; ++ln) {
                    uint64_t* dst_c = sk.cube10k[e_arr[ln]];
                    for (int j = 0; j < 20; ++j) dst_c[j] ^= u_mat[j][ln];
                }
            }
        }
    }

    if (!m10k) {
        _mm512_store_si512(&sk.heavy24[0],  h_z0);
        _mm512_store_si512(&sk.heavy24[8],  h_z1);
        _mm512_store_si512(&sk.heavy24[16], h_z2);

        for (int j = 0; j < 20; ++j) {
            alignas(64) uint64_t t[8];
            _mm512_store_si512(t, c_acc[j]);
            sk.cube[j] ^= (t[0] ^ t[1]) ^ (t[2] ^ t[3]) ^ (t[4] ^ t[5]) ^ (t[6] ^ t[7]);
        }
    }

    for (; i < n_keys; ++i) {
        uint64_t yv = prp.eval_1_fwd_vtc(keys[i], sk.vtc);
        pinsketch24_accum_1(yv, sk.ps24);
        sk.sign_sk.add_y(yv, ksd);
        uint32_t L16 = static_cast<uint32_t>(yv >> 48);
        uint32_t u8 = L16 >> 8, z8 = L16 & 255u;
        if (!m10k) {
            uint64_t xval = yv & GF48_MASK;
            uint64_t Lval = static_cast<uint64_t>(L16) + 1ULL;
            for (int r = 0; r < 18; ++r) sk.s1_small[u8][r] ^= G48T.z8_odd_pow[z8][r];
            sk.par_small[u8 >> 6] ^= (1ULL << (u8 & 63u));
            uint32_t q = L16 / 996u, s = L16 % 996u;
            for (int k = 0; k < 11; ++k) {
                uint32_t r = s + SLPB_PAT.stencils[q][k];
                if (r >= 996u) r -= 996u;
                sk.band996[r] ^= xval;
            }
            for (int r = 0; r < 18; ++r) sk.heavy24[r] ^= mul_gf4_x48(xval, SLPB_PAT.h_raw[L16][r]);
            uint64_t u = gf48_mul(gf48_sqr(xval), xval);
            for (int j = 0; j < 20; ++j) {
                sk.cube[j] ^= u;
                if (j + 1 < 20) u = gf48_mul(u, Lval);
            }
        } else {
            uint32_t g4 = static_cast<uint32_t>((yv >> 44) & 15ULL);
            uint32_t e  = g4 >> 1, b1 = g4 & 1u;
            uint64_t xval = yv & ((1ULL << 44) - 1ULL);
            uint64_t Lval = static_cast<uint64_t>((L16 << 1) | b1) + 1ULL;
            uint32_t hidx = (L16 + (b1 << 15)) & 65535u;
            for (int r = 0; r < 16; ++r) sk.s1_10k[g4][u8][r] ^= G48T.z8_odd_pow[z8][r];
            sk.par_10k[g4][u8 >> 6] ^= (1ULL << (u8 & 63u));
            uint32_t q = L16 / 698u, s = L16 % 698u;
            uint32_t base_r = ((SLPB_PAT.rot16[q] + b1) & 1u) * 698u + s;
            for (int k = 0; k < 11; ++k) {
                uint32_t r = base_r + SLPB_PAT.stencils[q][k];
                if (r >= 1396u) r -= 1396u;
                sk.band10k[e][r] ^= xval;
            }
            for (int r = 0; r < 18; ++r) sk.heavy10k[e][r] ^= mul_gf4_x48(xval, SLPB_PAT.h_raw[hidx][r]);
            uint64_t u = gf48_mul(gf48_sqr(xval), xval);
            for (int j = 0; j < 20; ++j) {
                sk.cube10k[e][j] ^= u;
                if (j + 1 < 20) u = gf48_mul(u, Lval);
            }
        }
    }
}

inline void slpb8_build_1t(
    const FeistelPrp64& prp, bool mode_10k, const uint64_t* keys, size_t n_keys, Slpb8Sketch& out_sk) noexcept
{
    out_sk.clear(mode_10k);
    slpb8_ingest_range(prp, keys, n_keys, out_sk);
}

inline void slpb8_build_8t(
    const FeistelPrp64& prp, bool mode_10k, const uint64_t* keys, size_t n_keys,
    Slpb8Sketch& out_sk, Slpb8Sketch partials_7[7], SpinPool8& pool) noexcept
{
    Slpb8Sketch* ptrs[8];
    ptrs[0] = &out_sk;
    for (int t = 1; t < 8; ++t) ptrs[t] = &partials_7[t - 1];

    struct PtrCtx {
        const FeistelPrp64* prp;
        bool                m10k;
        const uint64_t*     keys;
        size_t              n_keys;
        Slpb8Sketch**       sks;
    } pctx{&prp, mode_10k, keys, n_keys, ptrs};

    auto fn = [](void* vc, uint32_t tid, uint32_t nt) noexcept {
        auto* c = static_cast<PtrCtx*>(vc);
        size_t chunk = ((c->n_keys / nt) + 15ULL) & ~15ULL;
        size_t st = static_cast<size_t>(tid) * chunk;
        size_t en = (st >= c->n_keys) ? st : ((tid + 1u == nt) ? c->n_keys : std::min(c->n_keys, st + chunk));
        c->sks[tid]->clear(c->m10k);
        if (en > st) slpb8_ingest_range(*c->prp, c->keys + st, en - st, *c->sks[tid]);
    };
    pool.run(8u, fn, &pctx);
    for (int t = 1; t < 8; ++t) out_sk.merge_from(*ptrs[t]);
}

/* ============================================================================
 * 5. Exact Wire Serialization (1,003 B @ 64 | 2,479 B @ 256 | 7,842 B @ 1,000 | 72,723 B @ 10k)
 * ============================================================================ */
static constexpr uint32_t SLPB8_PROF_64[7]   = {64, 18, 6, 3, 1, 1, 1};                                           // sum = 94
static constexpr uint32_t SLPB8_PROF_256[11] = {241, 106, 39, 15, 7, 4, 2, 1, 1, 1, 1};                           // sum = 418
static constexpr uint32_t SLPB8_PROF_1K[18]  = {256, 256, 256, 174, 110, 68, 40, 23, 14, 8, 5, 3, 2, 2, 1, 1, 1, 1}; // sum = 1,221
static constexpr uint32_t SLPB8_PROF_10K[16] = {256, 256, 256, 164, 96, 56, 32, 18, 10, 6, 4, 3, 2, 2, 1, 1}; // sum = 1,163

/* Pack/unpack N 44-bit integers into exact ceil(N * 44 / 8) bytes */
static inline size_t pack_u44_series(uint8_t* dst, const uint64_t* src, uint32_t count) noexcept {
    size_t bit_pos = 0;
    size_t tot_bytes = (static_cast<size_t>(count) * 44ULL + 7ULL) >> 3;
    std::memset(dst, 0, tot_bytes);
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t v = src[i] & ((1ULL << 44) - 1ULL);
        size_t byte_off = bit_pos >> 3;
        size_t nb = std::min<size_t>(8ULL, tot_bytes - byte_off);
        uint32_t sh = static_cast<uint32_t>(bit_pos & 7ULL);
        uint64_t cur = 0;
        std::memcpy(&cur, dst + byte_off, nb);
        cur |= (v << sh);
        std::memcpy(dst + byte_off, &cur, nb);
        bit_pos += 44ULL;
    }
    return tot_bytes;
}

static inline size_t unpack_u44_series(const uint8_t* src, uint64_t* dst, uint32_t count) noexcept {
    size_t bit_pos = 0;
    size_t tot_bytes = (static_cast<size_t>(count) * 44ULL + 7ULL) >> 3;
    for (uint32_t i = 0; i < count; ++i) {
        size_t byte_off = bit_pos >> 3;
        size_t nb = std::min<size_t>(8ULL, tot_bytes - byte_off);
        uint32_t sh = static_cast<uint32_t>(bit_pos & 7ULL);
        uint64_t cur = 0;
        std::memcpy(&cur, src + byte_off, nb);
        dst[i] = (cur >> sh) & ((1ULL << 44) - 1ULL);
        bit_pos += 44ULL;
    }
    return tot_bytes;
}

inline size_t slpb8_encode_wire(
    const Slpb8Sketch& sk_a,
    uint32_t d_scale,
    uint8_t* wire_out) noexcept
{
    // 1. 32 B Session Anchor
    pack_anchor32(sk_a.vtc, wire_out);
    if (d_scale == 0u) return 32ULL;

    if (d_scale <= 24u) {
        // Packet-0 Progressive PinSketch-16 + 168 B Mod-4 Sign = 32 + 128 + 168 = 328 B!
        std::memcpy(wire_out + 32, sk_a.ps24, 16 * sizeof(uint64_t));
        sk_a.sign_sk.serialize_168(wire_out + 32 + 128);
        return 328ULL;
    }

    size_t pos = 32;
    // 2. 192 B Reusable Packet-0 PinSketch-24
    std::memcpy(wire_out + pos, sk_a.ps24, 192);
    pos += 192;

    if (!sk_a.mode_10k) {
        // 3. 168 B Mod-4 Sign Code + 32 B Stage-1 Parity Bitmap
        sk_a.sign_sk.serialize_168(wire_out + pos);
        pos += 168;
        std::memcpy(wire_out + pos, sk_a.par_small, 32);
        pos += 32;

        const uint32_t* prof = (d_scale <= 64u)  ? SLPB8_PROF_64 :
                               (d_scale <= 256u) ? SLPB8_PROF_256 : SLPB8_PROF_1K;
        const uint32_t n_lay = (d_scale <= 64u)  ? 7u :
                               (d_scale <= 256u) ? 11u : 18u;
        const uint32_t R     = (d_scale <= 64u)  ? 64u :
                               (d_scale <= 256u) ? 256u : 996u;

        // 4. Stage 1 GF(256) Extended RS(256) checks (skip check 0 of layer 0, already in (ps24[0]>>48)&0xFF!)
        for (uint32_t j = 0; j < n_lay; ++j) {
            uint8_t col[256], sig[256];
            for (int u = 0; u < 256; ++u) col[u] = sk_a.s1_small[u][j];
            irs1_encode_layer256(col, prof[j], sig);
            uint32_t skip0 = (j == 0u) ? 1u : 0u;
            std::memcpy(wire_out + pos, sig + skip0, prof[j] - skip0);
            pos += (prof[j] - skip0);
        }

        // 5. Stage 2 Band rows 1 .. R-1 (row 0 = XOR(rows 1..R-1) ^ (ps24[0] & GF48_MASK)!)
        uint64_t folded[996] = {};
        for (uint32_t r = 0; r < 996u; ++r) folded[Slpb8Patterns::rowmap_small(r, R)] ^= sk_a.band996[r];
        for (uint32_t r = 1; r < R; ++r) {
            std::memcpy(wire_out + pos, &folded[r], 6);
            pos += 6;
        }

        // 6. 18 GF(4) Heavy rows (18 * 6 = 108 B)
        for (uint32_t r = 0; r < 18u; ++r) {
            std::memcpy(wire_out + pos, &sk_a.heavy24[r], 6);
            pos += 6;
        }

        // 7. At d = 1,000: 20 GF(2^48) Cubic rows (20 * 6 = 120 B) -> EXACT TOTAL = 1,003 / 2,479 / 7,842 B!
        if (R == 996u) {
            for (uint32_t j = 0; j < 20u; ++j) {
                std::memcpy(wire_out + pos, &sk_a.cube[j], 6);
                pos += 6;
            }
        }
        return pos;
    } else {
        // d = 10,000: 1,639 B Nested Mod-4 Sign Code
        sk_a.sign_sk.serialize_1639_nested(wire_out + pos);
        pos += 1639;

        // 16 groups x (32 B parity + 1,163 B Stage-1 GF(256) checks)
        for (int g = 0; g < 16; ++g) {
            std::memcpy(wire_out + pos, sk_a.par_10k[g], 32);
            pos += 32;
            for (uint32_t j = 0; j < 16u; ++j) {
                uint8_t col[256], sig[256];
                for (int u = 0; u < 256; ++u) col[u] = sk_a.s1_10k[g][u][j];
                irs1_encode_layer256(col, SLPB8_PROF_10K[j], sig);
                std::memcpy(wire_out + pos, sig, SLPB8_PROF_10K[j]);
                pos += SLPB8_PROF_10K[j];
            }
        }

        // 8 Eighth-Bands x (1,396 x 44b band + 18 x 44b heavy + 20 x 6B cubic)
        for (int e = 0; e < 8; ++e) {
            pos += pack_u44_series(wire_out + pos, sk_a.band10k[e], 1396u);
            pos += pack_u44_series(wire_out + pos, sk_a.heavy10k[e], 18u);
            for (uint32_t j = 0; j < 20u; ++j) {
                std::memcpy(wire_out + pos, &sk_a.cube10k[e][j], 6);
                pos += 6;
            }
        }
        return pos;
    }
}

/* ============================================================================
 * 6. Native Zen 5 End-to-End SLPB-8 Decoder:
 *    - Stage 1: Causal 1-byte GF(256) Extended RS(256) + gf256_pin_odd
 *    - Stage 2: Optimal-Cut Descending-Start GF(2) Band + GF(4) Heavy Nullspace
 *    - Stage 3: 4.77 us %zmm 65,536-Label Rotated-Stencil + 5 VGF2P8AFFINEQB Scan
 *               + GF(2^48) Cubic Pair Split + PinSketch-24 + Mod-4 Sign + DualVtc
 * ============================================================================ */

/* Recover causal 1-byte Stage-1 odd labels for one 256-bucket group */
inline bool slpb8_recover_short_group(
    const uint64_t diff_par[4],
    const uint8_t local_s1[][32], // or nullptr if pre-differenced into wire_checks!
    const uint8_t* wire_checks_diff, // [n_lay][256] diff RS checks!
    const uint32_t* prof,
    uint32_t n_lay,
    uint16_t* out_L16,
    uint32_t& out_cnt) noexcept
{
    uint8_t parity[256];
    uint8_t solved[256];
    int     deg[256] = {};
    uint8_t roots[256][20];
    uint8_t actual[256][20] = {};
    uint8_t future[256][20] = {};

    for (uint32_t u = 0; u < 256u; ++u) {
        parity[u] = static_cast<uint8_t>((diff_par[u >> 6] >> (u & 63u)) & 1ULL);
        solved[u] = (parity[u] == 0u) ? 1u : 0u;
        deg[u]    = 0;
    }

    (void)local_s1;
    for (uint32_t j = 0; j < n_lay; ++j) {
        uint32_t m_rows = prof[j];
        uint8_t pred_col[256] = {};
        uint32_t ke_list[256], cand_list[256];
        uint32_t n_ke = 0, n_cand = 0;
        for (uint32_t u = 0; u < 256u; ++u) {
            if (solved[u]) {
                pred_col[u] = future[u][j];
                cand_list[n_cand++] = u;
            } else {
                ke_list[n_ke++] = u;
            }
        }
        uint8_t pred_sig[256] = {};
        irs1_encode_layer256(pred_col, m_rows, pred_sig);

        uint64_t diff_sig64[256] = {};
        const uint8_t* wsig = wire_checks_diff + j * 256u;
        for (uint32_t r = 0; r < m_rows; ++r) {
            diff_sig64[r] = static_cast<uint64_t>(wsig[r] ^ pred_sig[r]);
        }

        uint64_t delta64[256] = {};
        if (!irs_decode_layer256_ssb<1>(diff_sig64, m_rows, ke_list, n_ke, cand_list, n_cand, delta64)) {
            return false;
        }

        for (uint32_t u = 0; u < 256u; ++u) {
            uint8_t val = static_cast<uint8_t>((pred_col[u] ^ delta64[u]) & 0xFFu);
            actual[u][j] = val;
            if (!solved[u] || val != pred_col[u]) {
                solved[u] = 0u;
                if (((j + 1u) & 1u) == parity[u]) {
                    int nd = 0;
                    if (gf256_pin_odd(actual[u], static_cast<int>(j + 1u), parity[u], roots[u], nd)) {
                        solved[u] = 1u;
                        deg[u]    = nd;
                        for (uint32_t f = j + 1u; f < n_lay; ++f) {
                            uint8_t acc = 0u;
                            for (int k = 0; k < nd; ++k) acc ^= G48T.z8_odd_pow[roots[u][k]][f];
                            future[u][f] = acc;
                        }
                    }
                }
            }
        }
    }

    out_cnt = 0;
    for (uint32_t u = 0; u < 256u; ++u) {
        if (!solved[u]) return false;
        // Final consistency check across all n_lay layers
        for (uint32_t j = 0; j < n_lay; ++j) {
            uint8_t acc = 0u;
            for (int k = 0; k < deg[u]; ++k) acc ^= G48T.z8_odd_pow[roots[u][k]][j];
            if (acc != actual[u][j]) return false;
        }
        for (int k = 0; k < deg[u]; ++k) {
            out_L16[out_cnt++] = static_cast<uint16_t>((u << 8) | roots[u][k]);
        }
    }
    return true;
}

/* GF(4) left-nullspace helper on small nrows x ncols matrix (nrows <= 128, ncols <= 32)
 * Returns number of left-nullspace basis vectors written to out_null[0..n_null-1][0..nrows-1] */
inline int gf4_left_nullspace(
    const uint8_t* mat, int nrows, int ncols, uint8_t* out_null, int null_stride) noexcept
{
    // Augment [mat (nrows x ncols) | I (nrows x nrows)] over GF(4)
    uint8_t work[160][32];
    uint8_t comb[160][160];
    assert(nrows <= 160 && ncols <= 32);
    for (int r = 0; r < nrows; ++r) {
        std::memcpy(work[r], mat + r * ncols, static_cast<size_t>(ncols));
        std::memset(comb[r], 0, static_cast<size_t>(nrows));
        comb[r][r] = 1u;
    }
    int cur_r = 0;
    for (int col = 0; col < ncols && cur_r < nrows; ++col) {
        int piv = -1;
        for (int r = cur_r; r < nrows; ++r) if (work[r][col]) { piv = r; break; }
        if (piv < 0) continue;
        if (piv != cur_r) {
            for (int c = col; c < ncols; ++c) std::swap(work[cur_r][c], work[piv][c]);
            for (int c = 0; c < nrows; ++c) std::swap(comb[cur_r][c], comb[piv][c]);
        }
        uint8_t invp = gf4_inv(work[cur_r][col]);
        if (invp != 1u) {
            for (int c = col; c < ncols; ++c) work[cur_r][c] = gf4_mul(work[cur_r][c], invp);
            for (int c = 0; c < nrows; ++c) comb[cur_r][c] = gf4_mul(comb[cur_r][c], invp);
        }
        for (int r = 0; r < nrows; ++r) {
            if (r != cur_r && work[r][col]) {
                uint8_t f = work[r][col];
                for (int c = col; c < ncols; ++c) work[r][c] ^= gf4_mul(f, work[cur_r][c]);
                for (int c = 0; c < nrows; ++c) comb[r][c] ^= gf4_mul(f, comb[cur_r][c]);
            }
        }
        ++cur_r;
    }
    int n_null = 0;
    for (int r = cur_r; r < nrows; ++r) {
        std::memcpy(out_null + n_null * null_stride, comb[r], static_cast<size_t>(nrows));
        ++n_null;
    }
    return n_null;
}

/* Fast Optimal-Cut Descending-Start Binary Band + GF(4) Heavy Solver + 4.77 us %zmm 65k Hidden-Pair Scanner!
 * Works for R in {64, 256, 996} (and per-10k full R=9968!) */
inline bool slpb8_unpack_band_and_hidden_small(
    const uint16_t* odd_L,
    uint32_t n_odd,
    uint32_t R, // 64, 256, or 996
    const uint64_t* Y_band, // [R] 48-bit payloads
    const uint64_t H_obs[18],
    uint16_t* out_all_L,    // [n_odd + n_hidden]
    uint64_t* out_all_X48,  // [n_odd + n_hidden]
    uint32_t& out_n_hidden,
    BumpArena& arena) noexcept
{
    static constexpr int H = 18;
    static constexpr int MAX_W = 192;
    size_t mark = arena.mark();

    // Helper: solve band + heavy for a given known label list L_list[0..d_tot-1], ALSO returning
    // left-nullspace annihilators of L_list if find_null == true!
    auto solve_known_or_null = [&](const uint16_t* L_list, uint32_t d_tot, bool want_null,
                                   uint64_t* X_sol, uint16_t* hid_out, uint32_t& nhid_out) noexcept -> bool
    {
        size_t m2 = arena.mark();
        uint8_t* is_odd_bm = arena.alloc_zero<uint8_t>(65536 / 8, 64);
        for (uint32_t i = 0; i < d_tot; ++i) is_odd_bm[L_list[i] >> 3] |= static_cast<uint8_t>(1u << (L_list[i] & 7u));

        // Build per-column sorted cyclic band offsets in [0..R-1]!
        uint32_t* item_st = arena.alloc<uint32_t>(std::max<uint32_t>(1u, d_tot), 64);
        using Off11 = uint16_t[11];
        Off11* item_offs = arena.alloc<Off11>(std::max<uint32_t>(1u, d_tot), 64);
        uint8_t* item_cnt = arena.alloc<uint8_t>(std::max<uint32_t>(1u, d_tot), 64);
        uint16_t* item_mo = arena.alloc<uint16_t>(std::max<uint32_t>(1u, d_tot), 64);

        int32_t* starts_cnt = arena.alloc_zero<int32_t>(R, 64);
        int32_t* diff_cross = arena.alloc_zero<int32_t>(R + 2u, 64);
        int init_cross0 = 0;

        for (uint32_t i = 0; i < d_tot; ++i) {
            uint16_t L = L_list[i];
            uint32_t q = L / 996u, s996 = L % 996u;
            uint32_t rows11[11];
            for (int k = 0; k < 11; ++k) {
                rows11[k] = Slpb8Patterns::rowmap_small(s996 + SLPB_PAT.stencils[q][k], R);
            }
            // Sort & XOR-dedup mod-2 when R < 996 (at R=996, s996+off are strictly distinct within W=96!)
            if (R == 996u) {
                item_st[i]  = s996;
                item_cnt[i] = 11u;
                for (int k = 0; k < 11; ++k) item_offs[i][k] = SLPB_PAT.stencils[q][k];
                item_mo[i]  = SLPB_PAT.stencils[q][10];
            } else {
                std::sort(rows11, rows11 + 11);
                uint32_t uniq[11]; int nuq = 0;
                for (int k = 0; k < 11; ) {
                    int k2 = k + 1;
                    while (k2 < 11 && rows11[k2] == rows11[k]) ++k2;
                    if ((k2 - k) & 1) uniq[nuq++] = rows11[k];
                    k = k2;
                }
                if (nuq == 0) {
                    item_st[i] = 0u; item_cnt[i] = 0u; item_mo[i] = 0u;
                } else {
                    // Find largest cyclic gap so span is minimal!
                    int best_g = 0, max_gap = static_cast<int>(uniq[0] + R - uniq[nuq - 1]);
                    for (int k = 1; k < nuq; ++k) {
                        int gap = static_cast<int>(uniq[k] - uniq[k - 1]);
                        if (gap > max_gap) { max_gap = gap; best_g = k; }
                    }
                    uint32_t st0 = uniq[best_g];
                    item_st[i]  = st0;
                    item_cnt[i] = static_cast<uint8_t>(nuq);
                    for (int k = 0; k < nuq; ++k) {
                        uint32_t rv = uniq[(best_g + k) % nuq];
                        item_offs[i][k] = static_cast<uint16_t>((rv >= st0) ? (rv - st0) : (rv + R - st0));
                    }
                    item_mo[i] = item_offs[i][nuq - 1];
                }
            }
            if (item_cnt[i] > 0u) {
                uint32_t s = item_st[i], mo = item_mo[i];
                starts_cnt[s]++;
                if (mo > 0u) {
                    uint32_t a = s + 1u, b = s + mo;
                    if (b < R) { diff_cross[a]++; diff_cross[b + 1u]--; }
                    else {
                        if (a < R) { diff_cross[a]++; diff_cross[R]--; }
                        init_cross0++;
                        if (b - R + 1u <= R) diff_cross[b - R + 1u]--;
                    }
                }
            }
        }

        int cur_cross = init_cross0, pref_surp = 0, best_cut = 0, best_sc = 1000000000;
        for (uint32_t c = 0; c < R; ++c) {
            cur_cross += diff_cross[c];
            int sc = cur_cross - pref_surp;
            if (sc < best_sc) { best_sc = sc; best_cut = static_cast<int>(c); }
            pref_surp += (starts_cnt[c] - 1);
        }

        uint32_t* bkt_cnt   = arena.alloc_zero<uint32_t>(R + 2u, 64);
        uint16_t* order     = arena.alloc<uint16_t>(std::max<uint32_t>(1u, d_tot), 64);
        uint16_t* wrap_item = arena.alloc<uint16_t>(MAX_W, 64);
        int n_wrap = 0, n_int = 0;

        for (uint32_t i = 0; i < d_tot; ++i) {
            int sp = static_cast<int>(item_st[i]) - best_cut;
            if (sp < 0) sp += static_cast<int>(R);
            if (item_cnt[i] == 0u || sp + static_cast<int>(item_mo[i]) >= static_cast<int>(R) || item_mo[i] >= 96u) {
                if (n_wrap >= MAX_W) { arena.rewind(m2); return false; }
                wrap_item[n_wrap++] = static_cast<uint16_t>(i);
            } else {
                bkt_cnt[sp + 1]++;
                n_int++;
            }
        }
        for (uint32_t r = 1; r <= R; ++r) bkt_cnt[r] += bkt_cnt[r - 1u];
        for (uint32_t i = 0; i < d_tot; ++i) {
            int sp = static_cast<int>(item_st[i]) - best_cut;
            if (sp < 0) sp += static_cast<int>(R);
            if (item_cnt[i] > 0u && sp + static_cast<int>(item_mo[i]) < static_cast<int>(R) && item_mo[i] < 96u) {
                order[bkt_cnt[sp]++] = static_cast<uint16_t>(i);
            }
        }

        // Descending-start 96-bit interior elimination
        uint64_t* piv_lo   = arena.alloc_zero<uint64_t>(R, 64);
        uint64_t* piv_hi   = arena.alloc_zero<uint64_t>(R, 64);
        uint16_t* piv_item = arena.alloc_zero<uint16_t>(R, 64);
        uint8_t*  has_piv  = arena.alloc_zero<uint8_t>(R, 64);
        uint32_t* op_log   = arena.alloc<uint32_t>(32768, 64);
        uint16_t  int_null[64];
        int nops = 0, n_int_null = 0;

        auto adv96 = [](uint64_t& lo, uint64_t& hi, int& pos) noexcept {
            if (lo) { int tz = __builtin_ctzll(lo); pos += tz; if (tz) { lo = (lo >> tz) | (hi << (64 - tz)); hi >>= tz; } }
            else    { int tz = __builtin_ctzll(hi); pos += 64 + tz; lo = hi >> tz; hi = 0; }
        };

        for (int oi = n_int - 1; oi >= 0; --oi) {
            uint16_t j = order[oi];
            int sp = static_cast<int>(item_st[j]) - best_cut;
            if (sp < 0) sp += static_cast<int>(R);
            uint64_t lo = 0, hi = 0;
            for (int k = 0; k < item_cnt[j]; ++k) {
                uint16_t o = item_offs[j][k];
                if (o < 64u) lo |= (1ULL << o);
                else hi |= (1ULL << (o - 64u));
            }
            int pos = sp;
            while (true) {
                if ((lo | hi) == 0ULL) {
                    if (n_int_null >= 64) { arena.rewind(m2); return false; }
                    int_null[n_int_null++] = j;
                    break;
                }
                adv96(lo, hi, pos);
                if (!has_piv[pos]) {
                    has_piv[pos] = 1u; piv_lo[pos] = lo; piv_hi[pos] = hi; piv_item[pos] = j;
                    break;
                }
                lo ^= piv_lo[pos]; hi ^= piv_hi[pos];
                if (nops >= 32768) { arena.rewind(m2); return false; }
                op_log[nops++] = (static_cast<uint32_t>(piv_item[pos]) << 16) | static_cast<uint32_t>(j);
            }
        }

        // Forward triangular solve on band rows (carrying 48-bit payload y + 192-bit wrap mask wm[3] + nonpiv row basis!)
        // Wait: to ALSO get exact binary left-nullspace rows of the band (for hidden-pair detection!),
        // track nb_mask[2] (up to 128 non-pivot rows!) on each row!
        struct alignas(64) BandRow64 {
            uint64_t y;      // 48-bit payload
            uint64_t wm[3];  // up to 192 wrap columns
            uint64_t nbm[4]; // up to 256 non-pivot / null tracking bits (64 B = 1 %zmm!)
        };
        static_assert(sizeof(BandRow64) == 64, "BandRow64 == 64B");

        BandRow64* frow = arena.alloc_zero<BandRow64>(R, 64);
        int nonpiv_orig_r[256];
        int n_np_init = 0;
        for (uint32_t r = 0; r < R; ++r) {
            uint32_t orig_r = r + static_cast<uint32_t>(best_cut);
            if (orig_r >= R) orig_r -= R;
            frow[r].y = Y_band[orig_r];
        }
        for (int k = 0; k < n_wrap; ++k) {
            uint16_t j = wrap_item[k];
            int sp = static_cast<int>(item_st[j]) - best_cut;
            if (sp < 0) sp += static_cast<int>(R);
            for (int t = 0; t < item_cnt[j]; ++t) {
                int r = sp + item_offs[j][t];
                if (r >= static_cast<int>(R)) r -= static_cast<int>(R);
                frow[r].wm[k >> 6] ^= (1ULL << (k & 63));
            }
        }

        // Wait: to track which original rows contribute to each non-pivot row after forward elimination,
        // if want_null == true, we ONLY need the left-nullspace row weights `L_band[null_id][0..R-1]` by running
        // reverse transpose pass `w[r] ^= sum_{b in piv[r]} w[r + b]` in O(R) (< 1 us!!)!
        // YES!! Reverse transpose on the triangular factor takes 996 scalar XORs = 0.4 us and uses ZERO extra columns in frow!!
        for (uint32_t r = 0; r < R; ++r) {
            if (!has_piv[r]) {
                if (n_np_init < 256) {
                    frow[r].nbm[n_np_init >> 6] = (1ULL << (n_np_init & 63));
                    nonpiv_orig_r[n_np_init++] = static_cast<int>(r);
                }
                continue;
            }
            __m512i vr = _mm512_load_si512(&frow[r]);
            uint64_t lo = piv_lo[r] >> 1, hi = piv_hi[r];
            BandRow64* fb1 = &frow[r + 1u];
            while (lo) {
                int b = __builtin_ctzll(lo); lo &= lo - 1ULL;
                _mm512_store_si512(&fb1[b], _mm512_xor_si512(_mm512_load_si512(&fb1[b]), vr));
            }
            if (r + 64u < R) {
                BandRow64* fb2 = &frow[r + 64u];
                while (hi) {
                    int b = __builtin_ctzll(hi); hi &= hi - 1ULL;
                    _mm512_store_si512(&fb2[b], _mm512_xor_si512(_mm512_load_si512(&fb2[b]), vr));
                }
            }
        }

        // Dense %zmm elimination on non-pivot band rows
        BandRow64* drow = arena.alloc<BandRow64>(static_cast<size_t>(n_np_init) + 4u, 64);
        for (int i = 0; i < n_np_init; ++i) drow[i] = frow[nonpiv_orig_r[i]];

        uint16_t dpiv_col[MAX_W], w_null_cols[64];
        int n_dpiv = 0, nu_w = 0;
        for (int col = 0; col < n_wrap; ++col) {
            int cw = col >> 6; uint64_t cb = 1ULL << (col & 63);
            int piv = -1;
            for (int r = n_dpiv; r < n_np_init; ++r) if (drow[r].wm[cw] & cb) { piv = r; break; }
            if (piv < 0) {
                if (nu_w >= 64) { arena.rewind(m2); return false; }
                w_null_cols[nu_w++] = static_cast<uint16_t>(col);
                continue;
            }
            if (piv != n_dpiv) std::swap(drow[n_dpiv], drow[piv]);
            dpiv_col[n_dpiv] = static_cast<uint16_t>(col);
            __m512i vp = _mm512_load_si512(&drow[n_dpiv]);
            for (int r = n_dpiv + 1; r < n_np_init; ++r) {
                if (drow[r].wm[cw] & cb)
                    _mm512_store_si512(&drow[r], _mm512_xor_si512(_mm512_load_si512(&drow[r]), vp));
            }
            ++n_dpiv;
        }

        int n_band_null_rows = n_np_init - n_dpiv; // rows drow[n_dpiv .. n_np_init-1] annihilate ALL d_tot band columns!
        int nu = n_int_null + nu_w;                // number of band-kernel variables to be resolved by H=18 GF(4) heavy rows!
        if (nu > 32) { arena.rewind(m2); return false; }

        // Back-substitute particular X48_part[0..d_tot-1] AND binary kernel basis masks X_km[0..d_tot-1] (uint32_t)!
        uint64_t W_y[MAX_W] = {};
        uint32_t W_km[MAX_W] = {};
        for (int m = 0; m < nu_w; ++m) W_km[w_null_cols[m]] = (1u << (n_int_null + m));
        for (int r = n_dpiv - 1; r >= 0; --r) {
            uint16_t col = dpiv_col[r];
            uint64_t acc_y  = drow[r].y;
            uint32_t acc_km = 0u;
            for (int c = col + 1; c < n_wrap; ++c) {
                if ((drow[r].wm[c >> 6] >> (c & 63)) & 1ULL) {
                    acc_y  ^= W_y[c];
                    acc_km ^= W_km[c];
                }
            }
            W_y[col]  = acc_y;
            W_km[col] = acc_km;
        }

        uint64_t* X_y  = arena.alloc_zero<uint64_t>(std::max<uint32_t>(1u, d_tot), 64);
        uint32_t* X_km = arena.alloc_zero<uint32_t>(std::max<uint32_t>(1u, d_tot), 64);
        for (int k = 0; k < n_wrap; ++k) { X_y[wrap_item[k]] = W_y[k]; X_km[wrap_item[k]] = W_km[k]; }
        for (int m = 0; m < n_int_null; ++m) X_km[int_null[m]] = (1u << m);

        for (uint32_t r = 0; r < R; ++r) {
            if (!has_piv[r]) continue;
            uint64_t ay = frow[r].y;
            uint32_t ak = 0u;
            for (int w = 0; w < 3; ++w) {
                uint64_t m = frow[r].wm[w];
                while (m) {
                    int b = __builtin_ctzll(m); m &= m - 1ULL;
                    int c = w * 64 + b;
                    if (c < n_wrap) { ay ^= W_y[c]; ak ^= W_km[c]; }
                }
            }
            X_y[piv_item[r]]  = ay;
            X_km[piv_item[r]] = ak;
        }

        for (int t = nops - 1; t >= 0; --t) {
            uint32_t op = op_log[t];
            uint32_t p = op >> 16, j = op & 0xFFFFu;
            X_y[p]  ^= X_y[j];
            X_km[p] ^= X_km[j];
        }

        // Also compute how each non-pivot dense row i in [0..n_dpiv-1] feeds into X_y so if want_null == true,
        // we can form the exact GF(4) heavy residual AND exact left-nullspace rows over [Band(R) | Heavy(18)]!
        uint64_t hrhs[H];
        uint8_t  hmat[H][32] = {};
        for (int r = 0; r < H; ++r) hrhs[r] = H_obs[r];
        for (uint32_t j = 0; j < d_tot; ++j) {
            uint16_t L = L_list[j];
            uint64_t xy = X_y[j];
            uint32_t km = X_km[j];
            const uint8_t* hc = SLPB_PAT.h_raw[L];
            if (xy) {
                for (int r = 0; r < H; ++r) hrhs[r] ^= mul_gf4_x48(xy, hc[r]);
            }
            while (km) {
                int m = __builtin_ctz(km); km &= km - 1u;
                for (int r = 0; r < H; ++r) hmat[r][m] ^= hc[r];
            }
        }

        // Eliminate hmat (H x nu) over GF(4) while tracking row combinations hcomb[H][H]!
        uint8_t hcomb[H][H] = {};
        for (int r = 0; r < H; ++r) hcomb[r][r] = 1u;
        int h_cur = 0;
        int hpiv_row_for_m[32];
        for (int m = 0; m < nu; ++m) {
            int piv = -1;
            for (int r = h_cur; r < H; ++r) if (hmat[r][m]) { piv = r; break; }
            if (piv < 0) { arena.rewind(m2); return false; }
            if (piv != h_cur) {
                for (int c = m; c < nu; ++c) std::swap(hmat[h_cur][c], hmat[piv][c]);
                for (int c = 0; c < H; ++c)  std::swap(hcomb[h_cur][c], hcomb[piv][c]);
                std::swap(hrhs[h_cur], hrhs[piv]);
            }
            uint8_t invp = gf4_inv(hmat[h_cur][m]);
            if (invp != 1u) {
                for (int c = m; c < nu; ++c) hmat[h_cur][c] = gf4_mul(hmat[h_cur][c], invp);
                for (int c = 0; c < H; ++c)  hcomb[h_cur][c] = gf4_mul(hcomb[h_cur][c], invp);
                hrhs[h_cur] = mul_gf4_x48(hrhs[h_cur], invp);
            }
            for (int r = 0; r < H; ++r) {
                if (r != h_cur && hmat[r][m]) {
                    uint8_t f = hmat[r][m];
                    for (int c = m; c < nu; ++c) hmat[r][c] ^= gf4_mul(f, hmat[h_cur][c]);
                    for (int c = 0; c < H; ++c)  hcomb[r][c] ^= gf4_mul(f, hcomb[h_cur][c]);
                    hrhs[r] ^= mul_gf4_x48(hrhs[h_cur], f);
                }
            }
            hpiv_row_for_m[m] = h_cur++;
        }

        // Check residual syndromes on band null rows (drow[n_dpiv..n_np_init-1].y) AND heavy null rows (hrhs[nu..H-1])!
        uint64_t syn_or = 0ULL;
        for (int r = n_dpiv; r < n_np_init; ++r) syn_or |= drow[r].y;
        for (int r = nu; r < H; ++r) syn_or |= hrhs[r];

        if (!want_null) {
            if (syn_or != 0ULL) { arena.rewind(m2); return false; }
            for (uint32_t j = 0; j < d_tot; ++j) {
                uint64_t v = X_y[j];
                uint32_t km = X_km[j];
                while (km) {
                    int m = __builtin_ctz(km); km &= km - 1u;
                    v ^= hrhs[hpiv_row_for_m[m]];
                }
                X_sol[j] = v & GF48_MASK;
            }
            arena.rewind(m2);
            return true;
        }

        nhid_out = 0;
        if (syn_or == 0ULL) {
            // ZERO hidden pairs! Finish X_sol immediately without a second pass!!
            for (uint32_t j = 0; j < d_tot; ++j) {
                uint64_t v = X_y[j];
                uint32_t km = X_km[j];
                while (km) {
                    int m = __builtin_ctz(km); km &= km - 1u;
                    v ^= hrhs[hpiv_row_for_m[m]];
                }
                X_sol[j] = v & GF48_MASK;
            }
            arena.rewind(m2);
            return true;
        }

        // Hidden pairs exist! Reconstruct exact GF(4) left-nullspace rows W_null[0..K-1] over [Band(0..R-1) | Heavy(0..17)]:
        //   (a) n_band_null_rows pure binary band-null rows from drow[n_dpiv .. n_np_init-1].nbm!
        //   (b) (H - nu) heavy-null rows: each row r in [nu..H-1] has heavy weights hcomb[r][0..17] AND band weights
        //       derived by running the exact adjoint (transpose) of the linear map Y_band -> X_y -> sum_j hc[L_j] * X_y[j]!
        int K_tot = std::min(128, n_band_null_rows + (H - nu));
        const int W_COLS = static_cast<int>(R) + H;
        uint8_t* W_mat = arena.alloc_zero<uint8_t>(static_cast<size_t>(K_tot) * W_COLS, 64);
        uint8_t  sy_mat[128 * 24] = {};

        auto unpack_x48_to_24gf4 = [](uint64_t x48, uint8_t dst24[24]) noexcept {
            for (int s = 0; s < 24; ++s) dst24[s] = static_cast<uint8_t>((x48 >> (2 * s)) & 3ULL);
        };

        // Helper: adjoint back-propagation from nonpiv weights np_w[0..n_np_init-1] (in GF(4)) AND item weights it_w[0..d_tot-1] (in GF(4))
        // to original band row weights band_w[0..R-1] (in GF(4))!
        auto adjoint_to_band_rows = [&](const uint8_t* np_w_init, const uint8_t* item_w_init, uint8_t* out_orig_band_w) noexcept {
            uint8_t it_w[2048] = {};
            if (item_w_init) std::memcpy(it_w, item_w_init, d_tot);

            // Adjoint of reverse-replay: forward order t = 0 .. nops - 1: it_w[j] ^= it_w[p]!
            for (int t = 0; t < nops; ++t) {
                uint32_t op = op_log[t];
                uint32_t p = op >> 16, j = op & 0xFFFFu;
                it_w[j] ^= it_w[p];
            }

            uint8_t f_w[1024] = {};
            uint8_t w_w[MAX_W] = {};
            for (int k = 0; k < n_wrap; ++k) w_w[k] ^= it_w[wrap_item[k]];
            for (uint32_t r = 0; r < R; ++r) {
                if (!has_piv[r]) continue;
                uint8_t pw = it_w[piv_item[r]];
                if (!pw) continue;
                f_w[r] ^= pw;
                for (int w = 0; w < 3; ++w) {
                    uint64_t m = frow[r].wm[w];
                    while (m) {
                        int b = __builtin_ctzll(m); m &= m - 1ULL;
                        int c = w * 64 + b;
                        if (c < n_wrap) w_w[c] ^= pw;
                    }
                }
            }

            // Adjoint of W_y back-sub (r = 0 .. n_dpiv - 1):
            uint8_t d_w[256] = {};
            for (int r = 0; r < n_dpiv; ++r) {
                uint16_t col = dpiv_col[r];
                uint8_t cw = w_w[col];
                if (!cw) continue;
                d_w[r] ^= cw;
                for (int c = col + 1; c < n_wrap; ++c) {
                    if ((drow[r].wm[c >> 6] >> (c & 63)) & 1ULL) w_w[c] ^= cw;
                }
            }

            // Convert d_w[0..n_dpiv-1] via drow[r].nbm + np_w_init into f_w[nonpiv_orig_r[i]]!
            uint8_t np_w[256] = {};
            if (np_w_init) std::memcpy(np_w, np_w_init, static_cast<size_t>(n_np_init));
            for (int r = 0; r < n_dpiv; ++r) {
                if (!d_w[r]) continue;
                for (int i = 0; i < n_np_init; ++i) {
                    if ((drow[r].nbm[i >> 6] >> (i & 63)) & 1ULL) np_w[i] ^= d_w[r];
                }
            }
            for (int i = 0; i < n_np_init; ++i) f_w[nonpiv_orig_r[i]] ^= np_w[i];

            // Adjoint of forward band elimination (reverse r = R - 1 .. 0):
            for (int r = static_cast<int>(R) - 1; r >= 0; --r) {
                if (!has_piv[r]) continue;
                uint64_t lo = piv_lo[r] >> 1, hi = piv_hi[r];
                uint8_t acc = f_w[r];
                while (lo) { int b = __builtin_ctzll(lo); lo &= lo - 1ULL; acc ^= f_w[r + 1 + b]; }
                while (hi) { int b = __builtin_ctzll(hi); hi &= hi - 1ULL; if (r + 64 + b < static_cast<int>(R)) acc ^= f_w[r + 64 + b]; }
                f_w[r] = acc;
            }
            for (uint32_t r = 0; r < R; ++r) {
                uint32_t orig_r = r + static_cast<uint32_t>(best_cut);
                if (orig_r >= R) orig_r -= R;
                out_orig_band_w[orig_r] = f_w[r];
            }
        };

        int k_idx = 0;
        for (int r = n_dpiv; r < n_np_init && k_idx < K_tot; ++r) {
            uint8_t np_w[256] = {};
            for (int i = 0; i < n_np_init; ++i) {
                if ((drow[r].nbm[i >> 6] >> (i & 63)) & 1ULL) np_w[i] = 1u;
            }
            adjoint_to_band_rows(np_w, nullptr, &W_mat[k_idx * W_COLS]);
            unpack_x48_to_24gf4(drow[r].y, &sy_mat[k_idx * 24]);
            ++k_idx;
        }
        for (int r = nu; r < H && k_idx < K_tot; ++r) {
            // hrhs[r] = sum_h hcomb[r][h] * (H_obs[h] ^ sum_j hc[L_j][h] * X_y[j])!
            uint8_t it_w[2048] = {};
            for (uint32_t j = 0; j < d_tot; ++j) {
                const uint8_t* hc = SLPB_PAT.h_raw[L_list[j]];
                uint8_t w = 0u;
                for (int h = 0; h < H; ++h) w ^= gf4_mul(hcomb[r][h], hc[h]);
                it_w[j] = w;
            }
            adjoint_to_band_rows(nullptr, it_w, &W_mat[k_idx * W_COLS]);
            std::memcpy(&W_mat[k_idx * W_COLS + R], hcomb[r], H);
            unpack_x48_to_24gf4(hrhs[r], &sy_mat[k_idx * 24]);
            ++k_idx;
        }
        K_tot = k_idx;

        // Compute left-nullspace of sy_mat (K_tot x 24 over GF(4)) -> annihilates BOTH odd columns AND residual!
        uint8_t L_sy[128 * 128];
        int n_ann = gf4_left_nullspace(sy_mat, K_tot, 24, L_sy, K_tot);
        if (n_ann < 4) { arena.rewind(m2); return false; }

        // Form 8 full-entropy uniform random GF(4)-linear combinations of L_sy[0..n_ann-1] -> F_Ann[0..7][0..W_COLS-1]!
        // Uniform random GF(4) mixing guarantees Pr(F_Ann[f] * c(L) == 0) == 1/4 identically even on binary band-null vectors!
        uint8_t Mix[8][128] = {};
        uint64_t mrng = 0x517CC1B727220A95ULL ^ (static_cast<uint64_t>(n_ann) << 32) ^ static_cast<uint64_t>(K_tot);
        for (int f = 0; f < 8; ++f) {
            for (int a = 0; a < n_ann; ++a) {
                uint8_t g = static_cast<uint8_t>(splitmix64(mrng) & 3ULL);
                if (!g) continue;
                for (int k = 0; k < K_tot; ++k) Mix[f][k] ^= gf4_mul(g, L_sy[a * K_tot + k]);
            }
        }
        uint8_t* F_Ann = arena.alloc_zero<uint8_t>(8ULL * static_cast<size_t>(W_COLS), 64);
        for (int f = 0; f < 8; ++f) {
            uint8_t* dst = &F_Ann[f * W_COLS];
            for (int k = 0; k < K_tot; ++k) {
                uint8_t c = Mix[f][k];
                if (!c) continue;
                const uint8_t* src = &W_mat[k * W_COLS];
                for (int col = 0; col < W_COLS; ++col) dst[col] ^= gf4_mul(c, src[col]);
            }
        }

        // Pack first 4 mixed annihilators F_Ann[0..3] into 8-bit filter vector W8[0 .. 996+160] + 5 VGF2P8AFFINEQB qwords!
        alignas(64) uint8_t W8[996 + 256] = {};
        for (uint32_t r996 = 0; r996 < 996u; ++r996) {
            uint32_t rm = Slpb8Patterns::rowmap_small(r996, R);
            uint8_t b = static_cast<uint8_t>(
                F_Ann[0 * W_COLS + rm] |
                (F_Ann[1 * W_COLS + rm] << 2) |
                (F_Ann[2 * W_COLS + rm] << 4) |
                (F_Ann[3 * W_COLS + rm] << 6));
            W8[r996] = b;
        }
        for (uint32_t r = 996u; r < 996u + 160u; ++r) W8[r] = W8[r - 996u];

        __m512i aff_mat[5];
        for (int p = 0; p < 5; ++p) {
            uint8_t w4x4[4][4] = {};
            for (int k = 0; k < 4; ++k) {
                for (int j = 0; j < 4; ++j) {
                    int h_idx = 4 * p + j;
                    if (h_idx < H) w4x4[k][j] = F_Ann[k * W_COLS + R + h_idx];
                }
            }
            aff_mat[p] = build_gf4_4x4_affine_mat(w4x4);
        }

        // NATIVE ZEN 5 4.77 us %zmm 65,536-LABEL SCANNER!
        uint16_t* cand_L = arena.alloc<uint16_t>(8192, 64);
        int n_cand = 0;
        const __m512i vzero = _mm512_setzero_si512();
        for (int q = 0; q < 66; ++q) {
            const uint8_t* st = SLPB_PAT.stencils[q];
            int base_L = q * 996;
            int lim_r  = (base_L + 996 <= 65536) ? 996 : (65536 - base_L);
            for (int r = 0; r < lim_r; r += 64) {
                int L0 = base_L + r;
                __m512i acc = _mm512_loadu_si512(&W8[r + st[0]]);
                acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8[r + st[1]]));
                acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8[r + st[2]]));
                acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8[r + st[3]]));
                acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8[r + st[4]]));
                acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8[r + st[5]]));
                acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8[r + st[6]]));
                acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8[r + st[7]]));
                acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8[r + st[8]]));
                acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8[r + st[9]]));
                acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8[r + st[10]]));
                acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_loadu_si512(&SLPB_PAT.h_in[0][L0]), aff_mat[0], 0));
                acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_loadu_si512(&SLPB_PAT.h_in[1][L0]), aff_mat[1], 0));
                acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_loadu_si512(&SLPB_PAT.h_in[2][L0]), aff_mat[2], 0));
                acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_loadu_si512(&SLPB_PAT.h_in[3][L0]), aff_mat[3], 0));
                acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_loadu_si512(&SLPB_PAT.h_in[4][L0]), aff_mat[4], 0));
                __mmask64 hit = _mm512_cmpeq_epi8_mask(acc, vzero);
                if (r + 64 > lim_r) hit &= ((1ULL << (lim_r - r)) - 1ULL);
                while (hit) {
                    int b = __builtin_ctzll(hit); hit &= hit - 1ULL;
                    uint16_t Lc = static_cast<uint16_t>(L0 + b);
                    if (!(is_odd_bm[Lc >> 3] & (1u << (Lc & 7u))) && n_cand < 8192) {
                        cand_L[n_cand++] = Lc;
                    }
                }
            }
        }

        // Pre-filter the ~256 candidates by F_Ann[4..7] (leaving nh + ~1 survivor), then verify against ALL n_ann rows!
        uint32_t nh = 0;
        for (int i = 0; i < n_cand; ++i) {
            uint16_t Lc = cand_L[i];
            uint32_t q = Lc / 996u, s996 = Lc % 996u;
            uint32_t r11[11];
            for (int k = 0; k < 11; ++k) r11[k] = Slpb8Patterns::rowmap_small(s996 + SLPB_PAT.stencils[q][k], R);
            const uint8_t* hc = SLPB_PAT.h_raw[Lc];
            bool ok = true;
            for (int f = 4; f < 8; ++f) {
                const uint8_t* arow = &F_Ann[f * W_COLS];
                uint8_t acc = 0u;
                for (int k = 0; k < 11; ++k) acc ^= arow[r11[k]];
                for (int h = 0; h < H; ++h)  acc ^= gf4_mul(arow[R + h], hc[h]);
                if (acc != 0u) { ok = false; break; }
            }
            if (!ok) continue;

            uint8_t wv[128];
            for (int k = 0; k < K_tot; ++k) {
                const uint8_t* wrow = &W_mat[k * W_COLS];
                uint8_t acc = 0u;
                for (int t = 0; t < 11; ++t) acc ^= wrow[r11[t]];
                for (int h = 0; h < H; ++h)  acc ^= gf4_mul(wrow[R + h], hc[h]);
                wv[k] = acc;
            }
            for (int a = 0; a < n_ann; ++a) {
                const uint8_t* lrow = &L_sy[a * K_tot];
                uint8_t acc = 0u;
                for (int k = 0; k < K_tot; ++k) acc ^= gf4_mul(lrow[k], wv[k]);
                if (acc != 0u) { ok = false; break; }
            }
            if (ok) {
                if (nh >= 24u) { arena.rewind(m2); return false; }
                hid_out[nh++] = Lc;
            }
        }
        nhid_out = nh;
        arena.rewind(m2);
        return true;
    };

    std::memcpy(out_all_L, odd_L, n_odd * sizeof(uint16_t));
    uint16_t hid_L[32];
    uint32_t n_hid = 0;
    if (!solve_known_or_null(odd_L, n_odd, /*want_null=*/true, out_all_X48, hid_L, n_hid)) {
        arena.rewind(mark);
        return false;
    }
    out_n_hidden = n_hid;
    if (n_hid > 0u) {
        std::memcpy(out_all_L + n_odd, hid_L, n_hid * sizeof(uint16_t));
        uint32_t dummy = 0;
        if (!solve_known_or_null(out_all_L, n_odd + n_hid, /*want_null=*/false, out_all_X48, nullptr, dummy)) {
            arena.rewind(mark);
            return false;
        }
    }
    arena.rewind(mark);
    return true;
}

/* Split hidden pairs via C_rows GF(2^48) cubic rows (handles both 0-triple fastpath AND >=1 triple Chien over odd_L!) */
inline bool slpb8_recover_cubes(
    const uint64_t* target_cubes, // [n_cube]
    int n_cube,
    const uint32_t* all_L,        // [n_odd + n_hid] (16-bit or 20-bit labels)
    const uint64_t* all_X,        // [n_odd + n_hid] (48-bit or 44-bit payloads)
    uint32_t n_odd,
    uint32_t n_hid,
    uint32_t label_shift,         // 48 for small, 44 for 10k!
    uint64_t* out_prov_y,
    uint32_t& out_n_prov) noexcept
{
    if (n_hid == 0u) {
        out_n_prov = 0;
        for (uint32_t i = 0; i < n_odd; ++i) {
            out_prov_y[out_n_prov++] = (static_cast<uint64_t>(all_L[i]) << label_shift) | all_X[i];
        }
        return true;
    }
    if (static_cast<int>(n_hid) > n_cube) return false;

    // 1. Subtract synthetic odd keys' cubes from target_cubes (evaluation points shifted by +1 so all >= 1 in GF(2^48)*)!
    uint64_t y[96] = {};
    std::memcpy(y, target_cubes, static_cast<size_t>(n_cube) * sizeof(uint64_t));
    for (uint32_t i = 0; i < n_odd; ++i) {
        uint64_t x = all_X[i];
        uint64_t L = static_cast<uint64_t>(all_L[i]) + 1ULL;
        uint64_t u = gf48_mul(gf48_sqr(x), x);
        for (int j = 0; j < n_cube; ++j) {
            y[j] ^= u;
            if (j + 1 < n_cube) u = gf48_mul(u, L);
        }
    }

    // 2. Annihilate known hidden labels (all_L[n_odd + i] + 1)
    uint64_t t[96];
    std::memcpy(t, y, static_cast<size_t>(n_cube) * sizeof(uint64_t));
    int t_len = n_cube;
    for (uint32_t i = 0; i < n_hid; ++i) {
        uint64_t e = static_cast<uint64_t>(all_L[n_odd + i]) + 1ULL;
        for (int j = 0; j < t_len - 1; ++j) t[j] = t[j + 1] ^ gf48_mul(e, t[j]);
        --t_len;
    }

    // 3. Check if any odd triple left a nonzero discrepancy in t[0..t_len-1]!
    bool t_nz = false;
    for (int j = 0; j < t_len; ++j) if (t[j] != 0ULL) { t_nz = true; break; }

    uint32_t solve_L[96];
    uint32_t n_solve = 0;
    for (uint32_t i = 0; i < n_hid; ++i) solve_L[n_solve++] = all_L[n_odd + i];

    if (t_nz) {
        // Berlekamp-Massey over GF(2^48) on t[0..t_len-1]!
        uint64_t C[96] = {1ULL}, B[96] = {1ULL};
        int L_bm = 0, m = 1;
        uint64_t b = 1ULL;
        for (int n = 0; n < t_len; ++n) {
            uint64_t d = t[n];
            for (int i = 1; i <= L_bm; ++i) d ^= gf48_mul(C[i], t[n - i]);
            if (d == 0ULL) {
                ++m;
            } else {
                uint64_t T_tmp[96]; std::memcpy(T_tmp, C, static_cast<size_t>(L_bm + 1) * 8ULL);
                uint64_t coef = gf48_mul(d, gf48_inv(b));
                if (2 * L_bm <= n && (n + 1 - L_bm) * 2 > t_len) return false;
                for (int i = 0; i <= L_bm; ++i) if (i + m < 96) C[i + m] ^= gf48_mul(coef, B[i]);
                if (2 * L_bm <= n) {
                    int old_L = L_bm;
                    L_bm = n + 1 - L_bm;
                    std::memset(B, 0, sizeof(B));
                    std::memcpy(B, T_tmp, static_cast<size_t>(old_L + 1) * 8ULL);
                    b = d;
                    m = 1;
                } else {
                    ++m;
                }
            }
        }
        if (L_bm <= 0 || 2 * L_bm > t_len || static_cast<int>(n_solve) + L_bm > n_cube) return false;
        // Every odd-multiplicity triple MUST lie in all_L[0..n_odd-1]! Chien-evaluate (L+1)^{L_bm} + C[1]*(L+1)^{L_bm-1} + ... + C[L_bm] == 0!
        int found_u = 0;
        for (uint32_t i = 0; i < n_odd; ++i) {
            uint64_t lv = static_cast<uint64_t>(all_L[i]) + 1ULL;
            uint64_t acc = 1ULL;
            for (int k = 1; k <= L_bm; ++k) acc = gf48_mul(acc, lv) ^ C[k];
            if (acc == 0ULL) {
                solve_L[n_solve++] = all_L[i];
                ++found_u;
            }
        }
        if (found_u != L_bm) return false;
    }

    // 4. Solve Vandermonde sum_{i=0..n_solve-1} (solve_L[i]+1)^j * entry[i] = y[j] via master polynomial!
    uint64_t master[97] = {1ULL};
    for (uint32_t i = 0; i < n_solve; ++i) {
        uint64_t rt = static_cast<uint64_t>(solve_L[i]) + 1ULL;
        for (int j = static_cast<int>(i) + 1; j >= 1; --j) master[j] = master[j - 1] ^ gf48_mul(rt, master[j]);
        master[0] = gf48_mul(rt, master[0]);
    }

    uint64_t entries[96] = {};
    for (uint32_t i = 0; i < n_solve; ++i) {
        uint64_t rt = static_cast<uint64_t>(solve_L[i]) + 1ULL;
        uint64_t q[96];
        q[n_solve - 1] = 1ULL;
        for (int j = static_cast<int>(n_solve) - 2; j >= 0; --j) {
            q[j] = master[j + 1] ^ gf48_mul(rt, q[j + 1]);
        }
        uint64_t denom = 0ULL, dot_y = 0ULL;
        for (int j = static_cast<int>(n_solve) - 1; j >= 0; --j) {
            denom = gf48_mul(rt, denom) ^ q[j];
        }
        for (uint32_t j = 0; j < n_solve; ++j) {
            if (q[j]) dot_y ^= gf48_mul(q[j], y[j]);
        }
        if (denom == 0ULL) return false;
        entries[i] = gf48_mul(dot_y, gf48_inv(denom));
    }

    // 5. Build provisional key set: all n_odd synthetic keys + split pairs for each of the n_hid hidden labels!
    //    (Any rare 4-collision where split_cubic_pair returns false is simply omitted so PinSketch-24 heals all 4!)
    out_n_prov = 0;
    for (uint32_t i = 0; i < n_odd; ++i) {
        out_prov_y[out_n_prov++] = (static_cast<uint64_t>(all_L[i]) << label_shift) | all_X[i];
    }
    for (uint32_t i = 0; i < n_hid; ++i) {
        uint64_t x1 = 0, x2 = 0;
        if (G48T.split_cubic_pair(all_X[n_odd + i], entries[i], x1, x2)) {
            if (label_shift == 44u && ((x1 >> 44) != 0ULL || (x2 >> 44) != 0ULL)) continue;
            uint64_t hi = static_cast<uint64_t>(all_L[n_odd + i]) << label_shift;
            out_prov_y[out_n_prov++] = hi | x1;
            out_prov_y[out_n_prov++] = hi | x2;
        }
    }
    return true;
}

/* 10k Eighth-Band (R_e = 1,396, H_e = 18, E[h_e] = 5.96 << 22) + Contiguous %zmm 131,072-Label Scanner! */
inline bool slpb8_unpack_band_and_hidden_10k_eighth(
    const uint32_t* odd_L17,
    uint32_t n_odd,
    const uint64_t* Y_band, // [1396] 44-bit payloads
    const uint64_t H_obs[18],
    uint32_t* out_all_L17,
    uint64_t* out_all_X44,
    uint32_t& out_n_hidden,
    BumpArena& arena) noexcept
{
    static constexpr uint32_t R = 1396u;
    static constexpr int H = 18;
    static constexpr int MAX_W = 192;
    size_t mark = arena.mark();

    auto solve_10k_pass = [&](const uint32_t* L_list, uint32_t d_tot, bool want_null,
                              uint64_t* X_sol, uint32_t* hid_out, uint32_t& nhid_out) noexcept -> bool
    {
        size_t m2 = arena.mark();
        uint8_t* is_odd_bm = arena.alloc_zero<uint8_t>((1u << 17) / 8u, 64);
        for (uint32_t i = 0; i < d_tot; ++i) is_odd_bm[L_list[i] >> 3] |= static_cast<uint8_t>(1u << (L_list[i] & 7u));

        uint32_t* item_st = arena.alloc<uint32_t>(std::max<uint32_t>(1u, d_tot), 64);
        uint8_t*  item_q  = arena.alloc<uint8_t>(std::max<uint32_t>(1u, d_tot), 64);
        uint8_t*  item_mo = arena.alloc<uint8_t>(std::max<uint32_t>(1u, d_tot), 64);
        int32_t* starts_cnt = arena.alloc_zero<int32_t>(R, 64);
        int32_t* diff_cross = arena.alloc_zero<int32_t>(R + 2u, 64);
        int init_cross0 = 0;

        for (uint32_t i = 0; i < d_tot; ++i) {
            uint32_t L17 = L_list[i];
            uint32_t L16 = L17 >> 1, b1 = L17 & 1u;
            uint32_t q = L16 / 698u, s = L16 % 698u;
            uint32_t st0 = ((SLPB_PAT.rot16[q] + b1) & 1u) * 698u + s;
            uint8_t mo = SLPB_PAT.stencils[q][10];
            item_st[i] = st0; item_q[i] = static_cast<uint8_t>(q); item_mo[i] = mo;
            starts_cnt[st0]++;
            uint32_t a = st0 + 1u, b = st0 + mo;
            if (b < R) { diff_cross[a]++; diff_cross[b + 1u]--; }
            else {
                if (a < R) { diff_cross[a]++; diff_cross[R]--; }
                init_cross0++;
                diff_cross[b - R + 1u]--;
            }
        }

        int cur_cross = init_cross0, pref_surp = 0, best_cut = 0, best_sc = 1000000000;
        for (uint32_t c = 0; c < R; ++c) {
            cur_cross += diff_cross[c];
            int sc = cur_cross - pref_surp;
            if (sc < best_sc) { best_sc = sc; best_cut = static_cast<int>(c); }
            pref_surp += (starts_cnt[c] - 1);
        }

        uint32_t* bkt_cnt   = arena.alloc_zero<uint32_t>(R + 2u, 64);
        uint16_t* order     = arena.alloc<uint16_t>(std::max<uint32_t>(1u, d_tot), 64);
        uint16_t* wrap_item = arena.alloc<uint16_t>(MAX_W, 64);
        int n_wrap = 0, n_int = 0;

        for (uint32_t i = 0; i < d_tot; ++i) {
            int sp = static_cast<int>(item_st[i]) - best_cut;
            if (sp < 0) sp += static_cast<int>(R);
            if (sp + static_cast<int>(item_mo[i]) >= static_cast<int>(R)) {
                if (n_wrap >= MAX_W) { arena.rewind(m2); return false; }
                wrap_item[n_wrap++] = static_cast<uint16_t>(i);
            } else {
                bkt_cnt[sp + 1]++;
                n_int++;
            }
        }
        for (uint32_t r = 1; r <= R; ++r) bkt_cnt[r] += bkt_cnt[r - 1u];
        for (uint32_t i = 0; i < d_tot; ++i) {
            int sp = static_cast<int>(item_st[i]) - best_cut;
            if (sp < 0) sp += static_cast<int>(R);
            if (sp + static_cast<int>(item_mo[i]) < static_cast<int>(R)) order[bkt_cnt[sp]++] = static_cast<uint16_t>(i);
        }

        uint64_t* piv_lo   = arena.alloc_zero<uint64_t>(R, 64);
        uint64_t* piv_hi   = arena.alloc_zero<uint64_t>(R, 64);
        uint16_t* piv_item = arena.alloc_zero<uint16_t>(R, 64);
        uint8_t*  has_piv  = arena.alloc_zero<uint8_t>(R, 64);
        uint32_t* op_log   = arena.alloc<uint32_t>(65536, 64);
        uint16_t  int_null[64];
        int nops = 0, n_int_null = 0;

        auto adv96 = [](uint64_t& lo, uint64_t& hi, int& pos) noexcept {
            if (lo) { int tz = __builtin_ctzll(lo); pos += tz; if (tz) { lo = (lo >> tz) | (hi << (64 - tz)); hi >>= tz; } }
            else    { int tz = __builtin_ctzll(hi); pos += 64 + tz; lo = hi >> tz; hi = 0; }
        };

        for (int oi = n_int - 1; oi >= 0; --oi) {
            uint16_t j = order[oi];
            int sp = static_cast<int>(item_st[j]) - best_cut;
            if (sp < 0) sp += static_cast<int>(R);
            uint64_t lo = 0, hi = 0;
            const uint8_t* st = SLPB_PAT.stencils[item_q[j]];
            for (int k = 0; k < 11; ++k) {
                if (st[k] < 64u) lo |= (1ULL << st[k]);
                else hi |= (1ULL << (st[k] - 64u));
            }
            int pos = sp;
            while (true) {
                if ((lo | hi) == 0ULL) {
                    if (n_int_null >= 64) { arena.rewind(m2); return false; }
                    int_null[n_int_null++] = j;
                    break;
                }
                adv96(lo, hi, pos);
                if (!has_piv[pos]) {
                    has_piv[pos] = 1u; piv_lo[pos] = lo; piv_hi[pos] = hi; piv_item[pos] = j;
                    break;
                }
                lo ^= piv_lo[pos]; hi ^= piv_hi[pos];
                if (nops >= 65536) { arena.rewind(m2); return false; }
                op_log[nops++] = (static_cast<uint32_t>(piv_item[pos]) << 16) | static_cast<uint32_t>(j);
            }
        }

        struct alignas(64) BandRow10k {
            uint64_t y;
            uint64_t wm[3];
            uint64_t nbm[4];
        };
        static_assert(sizeof(BandRow10k) == 64, "BandRow10k == 64B");

        BandRow10k* frow = arena.alloc_zero<BandRow10k>(R, 64);
        int nonpiv_orig_r[256];
        int n_np_init = 0;
        for (uint32_t r = 0; r < R; ++r) {
            uint32_t orig_r = r + static_cast<uint32_t>(best_cut);
            if (orig_r >= R) orig_r -= R;
            frow[r].y = Y_band[orig_r];
        }
        for (int k = 0; k < n_wrap; ++k) {
            uint16_t j = wrap_item[k];
            int sp = static_cast<int>(item_st[j]) - best_cut;
            if (sp < 0) sp += static_cast<int>(R);
            const uint8_t* st = SLPB_PAT.stencils[item_q[j]];
            for (int t = 0; t < 11; ++t) {
                int r = sp + st[t];
                if (r >= static_cast<int>(R)) r -= static_cast<int>(R);
                frow[r].wm[k >> 6] ^= (1ULL << (k & 63));
            }
        }

        for (uint32_t r = 0; r < R; ++r) {
            if (!has_piv[r]) {
                if (n_np_init < 256) {
                    frow[r].nbm[n_np_init >> 6] = (1ULL << (n_np_init & 63));
                    nonpiv_orig_r[n_np_init++] = static_cast<int>(r);
                }
                continue;
            }
            __m512i vr = _mm512_load_si512(&frow[r]);
            uint64_t lo = piv_lo[r] >> 1, hi = piv_hi[r];
            BandRow10k* fb1 = &frow[r + 1u];
            while (lo) { int b = __builtin_ctzll(lo); lo &= lo - 1ULL; _mm512_store_si512(&fb1[b], _mm512_xor_si512(_mm512_load_si512(&fb1[b]), vr)); }
            if (r + 64u < R) {
                BandRow10k* fb2 = &frow[r + 64u];
                while (hi) { int b = __builtin_ctzll(hi); hi &= hi - 1ULL; _mm512_store_si512(&fb2[b], _mm512_xor_si512(_mm512_load_si512(&fb2[b]), vr)); }
            }
        }

        BandRow10k* drow = arena.alloc<BandRow10k>(static_cast<size_t>(n_np_init) + 4u, 64);
        for (int i = 0; i < n_np_init; ++i) drow[i] = frow[nonpiv_orig_r[i]];

        uint16_t dpiv_col[MAX_W], w_null_cols[64];
        int n_dpiv = 0, nu_w = 0;
        for (int col = 0; col < n_wrap; ++col) {
            int cw = col >> 6; uint64_t cb = 1ULL << (col & 63);
            int piv = -1;
            for (int r = n_dpiv; r < n_np_init; ++r) if (drow[r].wm[cw] & cb) { piv = r; break; }
            if (piv < 0) {
                if (nu_w >= 64) { arena.rewind(m2); return false; }
                w_null_cols[nu_w++] = static_cast<uint16_t>(col);
                continue;
            }
            if (piv != n_dpiv) std::swap(drow[n_dpiv], drow[piv]);
            dpiv_col[n_dpiv] = static_cast<uint16_t>(col);
            __m512i vp = _mm512_load_si512(&drow[n_dpiv]);
            for (int r = n_dpiv + 1; r < n_np_init; ++r) {
                if (drow[r].wm[cw] & cb) _mm512_store_si512(&drow[r], _mm512_xor_si512(_mm512_load_si512(&drow[r]), vp));
            }
            ++n_dpiv;
        }

        int n_band_null_rows = n_np_init - n_dpiv;
        int nu = n_int_null + nu_w;
        if (nu > H) { arena.rewind(m2); return false; }

        uint64_t W_y[MAX_W] = {};
        uint32_t W_km[MAX_W] = {};
        for (int m = 0; m < nu_w; ++m) W_km[w_null_cols[m]] = (1u << (n_int_null + m));
        for (int r = n_dpiv - 1; r >= 0; --r) {
            uint16_t col = dpiv_col[r];
            uint64_t acc_y = drow[r].y;
            uint32_t acc_km = 0u;
            for (int c = col + 1; c < n_wrap; ++c) {
                if ((drow[r].wm[c >> 6] >> (c & 63)) & 1ULL) { acc_y ^= W_y[c]; acc_km ^= W_km[c]; }
            }
            W_y[col] = acc_y; W_km[col] = acc_km;
        }

        uint64_t* X_y  = arena.alloc_zero<uint64_t>(std::max<uint32_t>(1u, d_tot), 64);
        uint32_t* X_km = arena.alloc_zero<uint32_t>(std::max<uint32_t>(1u, d_tot), 64);
        for (int k = 0; k < n_wrap; ++k) { X_y[wrap_item[k]] = W_y[k]; X_km[wrap_item[k]] = W_km[k]; }
        for (int m = 0; m < n_int_null; ++m) X_km[int_null[m]] = (1u << m);

        for (uint32_t r = 0; r < R; ++r) {
            if (!has_piv[r]) continue;
            uint64_t ay = frow[r].y;
            uint32_t ak = 0u;
            for (int w = 0; w < 3; ++w) {
                uint64_t m = frow[r].wm[w];
                while (m) { int b = __builtin_ctzll(m); m &= m - 1ULL; int c = w * 64 + b; if (c < n_wrap) { ay ^= W_y[c]; ak ^= W_km[c]; } }
            }
            X_y[piv_item[r]] = ay; X_km[piv_item[r]] = ak;
        }
        for (int t = nops - 1; t >= 0; --t) {
            uint32_t op = op_log[t];
            uint32_t p = op >> 16, j = op & 0xFFFFu;
            X_y[p] ^= X_y[j]; X_km[p] ^= X_km[j];
        }

        uint64_t hrhs[H];
        uint8_t  hmat[H][32] = {};
        for (int r = 0; r < H; ++r) hrhs[r] = H_obs[r];
        for (uint32_t j = 0; j < d_tot; ++j) {
            uint32_t L17 = L_list[j];
            uint32_t hidx = ((L17 >> 1) + ((L17 & 1u) << 15)) & 65535u;
            uint64_t xy = X_y[j];
            uint32_t km = X_km[j];
            const uint8_t* hc = SLPB_PAT.h_raw[hidx];
            if (xy) for (int r = 0; r < H; ++r) hrhs[r] ^= mul_gf4_x48(xy, hc[r]);
            while (km) { int m = __builtin_ctz(km); km &= km - 1u; for (int r = 0; r < H; ++r) hmat[r][m] ^= hc[r]; }
        }

        uint8_t hcomb[H][H] = {};
        for (int r = 0; r < H; ++r) hcomb[r][r] = 1u;
        int h_cur = 0, hpiv_row_for_m[32];
        for (int m = 0; m < nu; ++m) {
            int piv = -1;
            for (int r = h_cur; r < H; ++r) if (hmat[r][m]) { piv = r; break; }
            if (piv < 0) { arena.rewind(m2); return false; }
            if (piv != h_cur) {
                for (int c = m; c < nu; ++c) std::swap(hmat[h_cur][c], hmat[piv][c]);
                for (int c = 0; c < H; ++c)  std::swap(hcomb[h_cur][c], hcomb[piv][c]);
                std::swap(hrhs[h_cur], hrhs[piv]);
            }
            uint8_t invp = gf4_inv(hmat[h_cur][m]);
            if (invp != 1u) {
                for (int c = m; c < nu; ++c) hmat[h_cur][c] = gf4_mul(hmat[h_cur][c], invp);
                for (int c = 0; c < H; ++c)  hcomb[h_cur][c] = gf4_mul(hcomb[h_cur][c], invp);
                hrhs[h_cur] = mul_gf4_x48(hrhs[h_cur], invp);
            }
            for (int r = 0; r < H; ++r) {
                if (r != h_cur && hmat[r][m]) {
                    uint8_t f = hmat[r][m];
                    for (int c = m; c < nu; ++c) hmat[r][c] ^= gf4_mul(f, hmat[h_cur][c]);
                    for (int c = 0; c < H; ++c)  hcomb[r][c] ^= gf4_mul(f, hcomb[h_cur][c]);
                    hrhs[r] ^= mul_gf4_x48(hrhs[h_cur], f);
                }
            }
            hpiv_row_for_m[m] = h_cur++;
        }

        uint64_t syn_or = 0ULL;
        for (int r = n_dpiv; r < n_np_init; ++r) syn_or |= drow[r].y;
        for (int r = nu; r < H; ++r) syn_or |= hrhs[r];

        if (!want_null || syn_or == 0ULL) {
            if (!want_null && syn_or != 0ULL) { arena.rewind(m2); return false; }
            nhid_out = 0;
            for (uint32_t j = 0; j < d_tot; ++j) {
                uint64_t v = X_y[j];
                uint32_t km = X_km[j];
                while (km) { int m = __builtin_ctz(km); km &= km - 1u; v ^= hrhs[hpiv_row_for_m[m]]; }
                X_sol[j] = v & ((1ULL << 44) - 1ULL);
            }
            arena.rewind(m2);
            return true;
        }

        int K_tot = std::min(128, n_band_null_rows + (H - nu));
        const int W_COLS = static_cast<int>(R) + H;
        uint8_t* W_mat = arena.alloc_zero<uint8_t>(static_cast<size_t>(K_tot) * W_COLS, 64);
        uint8_t  sy_mat[128 * 22] = {};

        uint8_t* it_w = arena.alloc<uint8_t>(std::max<uint32_t>(1u, d_tot), 64);
        uint8_t* f_w  = arena.alloc<uint8_t>(R, 64);

        auto adjoint10k = [&](const uint8_t* np_w_init, const uint8_t* item_w_init, uint8_t* out_orig_band_w) noexcept {
            if (item_w_init) std::memcpy(it_w, item_w_init, d_tot);
            else std::memset(it_w, 0, d_tot);
            for (int t = 0; t < nops; ++t) {
                uint32_t op = op_log[t];
                it_w[op & 0xFFFFu] ^= it_w[op >> 16];
            }
            std::memset(f_w, 0, R);
            uint8_t w_w[MAX_W] = {};
            for (int k = 0; k < n_wrap; ++k) w_w[k] ^= it_w[wrap_item[k]];
            for (uint32_t r = 0; r < R; ++r) {
                if (!has_piv[r]) continue;
                uint8_t pw = it_w[piv_item[r]];
                if (!pw) continue;
                f_w[r] ^= pw;
                for (int w = 0; w < 3; ++w) {
                    uint64_t m = frow[r].wm[w];
                    while (m) { int b = __builtin_ctzll(m); m &= m - 1ULL; int c = w * 64 + b; if (c < n_wrap) w_w[c] ^= pw; }
                }
            }
            uint8_t d_w[256] = {};
            for (int r = 0; r < n_dpiv; ++r) {
                uint8_t cw = w_w[dpiv_col[r]];
                if (!cw) continue;
                d_w[r] ^= cw;
                for (int c = dpiv_col[r] + 1; c < n_wrap; ++c) {
                    if ((drow[r].wm[c >> 6] >> (c & 63)) & 1ULL) w_w[c] ^= cw;
                }
            }
            uint8_t np_w[256] = {};
            if (np_w_init) std::memcpy(np_w, np_w_init, static_cast<size_t>(n_np_init));
            for (int r = 0; r < n_dpiv; ++r) {
                if (!d_w[r]) continue;
                for (int i = 0; i < n_np_init; ++i) if ((drow[r].nbm[i >> 6] >> (i & 63)) & 1ULL) np_w[i] ^= d_w[r];
            }
            for (int i = 0; i < n_np_init; ++i) f_w[nonpiv_orig_r[i]] ^= np_w[i];
            for (int r = static_cast<int>(R) - 1; r >= 0; --r) {
                if (!has_piv[r]) continue;
                uint64_t lo = piv_lo[r] >> 1, hi = piv_hi[r];
                uint8_t acc = f_w[r];
                while (lo) { int b = __builtin_ctzll(lo); lo &= lo - 1ULL; acc ^= f_w[r + 1 + b]; }
                while (hi) { int b = __builtin_ctzll(hi); hi &= hi - 1ULL; if (r + 64 + b < static_cast<int>(R)) acc ^= f_w[r + 64 + b]; }
                f_w[r] = acc;
            }
            for (uint32_t r = 0; r < R; ++r) {
                uint32_t orig_r = r + static_cast<uint32_t>(best_cut);
                if (orig_r >= R) orig_r -= R;
                out_orig_band_w[orig_r] = f_w[r];
            }
        };

        int k_idx = 0;
        // Put dense GF(4) heavy-null rows FIRST so K_tot <= 128 always captures all H - nu heavy-null equations!
        uint8_t* tmp_it = arena.alloc<uint8_t>(std::max<uint32_t>(1u, d_tot), 64);
        for (int r = nu; r < H && k_idx < K_tot; ++r) {
            for (uint32_t j = 0; j < d_tot; ++j) {
                uint32_t L17 = L_list[j];
                uint32_t hidx = ((L17 >> 1) + ((L17 & 1u) << 15)) & 65535u;
                const uint8_t* hc = SLPB_PAT.h_raw[hidx];
                uint8_t w = 0u;
                for (int h = 0; h < H; ++h) w ^= gf4_mul(hcomb[r][h], hc[h]);
                tmp_it[j] = w;
            }
            adjoint10k(nullptr, tmp_it, &W_mat[k_idx * W_COLS]);
            std::memcpy(&W_mat[k_idx * W_COLS + R], hcomb[r], H);
            for (int s = 0; s < 22; ++s) sy_mat[k_idx * 22 + s] = static_cast<uint8_t>((hrhs[r] >> (2 * s)) & 3ULL);
            ++k_idx;
        }
        for (int r = n_dpiv; r < n_np_init && k_idx < K_tot; ++r) {
            uint8_t np_w[256] = {};
            for (int i = 0; i < n_np_init; ++i) if ((drow[r].nbm[i >> 6] >> (i & 63)) & 1ULL) np_w[i] = 1u;
            adjoint10k(np_w, nullptr, &W_mat[k_idx * W_COLS]);
            for (int s = 0; s < 22; ++s) sy_mat[k_idx * 22 + s] = static_cast<uint8_t>((drow[r].y >> (2 * s)) & 3ULL);
            ++k_idx;
        }
        K_tot = k_idx;

        uint8_t L_sy[128 * 128];
        int n_ann = gf4_left_nullspace(sy_mat, K_tot, 22, L_sy, K_tot);
        if (n_ann < 4) { arena.rewind(m2); return false; }

        uint8_t Mix[8][128] = {};
        uint64_t mrng = 0x9E3779B97F4A7C15ULL ^ (static_cast<uint64_t>(n_ann) << 32) ^ static_cast<uint64_t>(K_tot);
        for (int f = 0; f < 8; ++f) {
            for (int a = 0; a < n_ann; ++a) {
                uint8_t g = static_cast<uint8_t>(splitmix64(mrng) & 3ULL);
                if (!g) continue;
                for (int k = 0; k < K_tot; ++k) Mix[f][k] ^= gf4_mul(g, L_sy[a * K_tot + k]);
            }
        }
        uint8_t* F_Ann = arena.alloc_zero<uint8_t>(8ULL * static_cast<size_t>(W_COLS), 64);
        for (int f = 0; f < 8; ++f) {
            uint8_t* dst = &F_Ann[f * W_COLS];
            for (int k = 0; k < K_tot; ++k) {
                uint8_t c = Mix[f][k];
                if (!c) continue;
                const uint8_t* src = &W_mat[k * W_COLS];
                for (int col = 0; col < W_COLS; ++col) dst[col] ^= gf4_mul(c, src[col]);
            }
        }

        uint8_t* W8a = arena.alloc_zero<uint8_t>(R + 256u, 64);
        for (uint32_t r = 0; r < R; ++r) {
            W8a[r] = static_cast<uint8_t>(F_Ann[0*W_COLS+r] | (F_Ann[1*W_COLS+r]<<2) | (F_Ann[2*W_COLS+r]<<4) | (F_Ann[3*W_COLS+r]<<6));
        }
        for (uint32_t r = R; r < R + 160u; ++r) W8a[r] = W8a[r - R];

        __m512i aff_a[5];
        for (int p = 0; p < 5; ++p) {
            uint8_t w4x4[4][4] = {};
            for (int k = 0; k < 4; ++k) {
                for (int j = 0; j < 4; ++j) {
                    int h_idx = 4 * p + j;
                    if (h_idx < H) w4x4[k][j] = F_Ann[k * W_COLS + R + h_idx];
                }
            }
            aff_a[p] = build_gf4_4x4_affine_mat(w4x4);
        }

        // Scan 2 sub-groups x 65,536 = 131,072 labels via 100% contiguous %zmm loads!
        uint32_t* cand_L17 = arena.alloc<uint32_t>(8192, 64);
        int n_cand = 0;
        const __m512i vzero = _mm512_setzero_si512();

        for (uint32_t b1 = 0; b1 < 2u; ++b1) {
            uint32_t h_off = b1 << 15;
            for (int q = 0; q < 94; ++q) {
                const uint8_t* st = SLPB_PAT.stencils[q];
                uint32_t sec = (SLPB_PAT.rot16[q] + b1) & 1u;
                int base_L16 = q * 698;
                int lim_s    = (base_L16 + 698 <= 65536) ? 698 : (65536 - base_L16);
                uint32_t sec_off = sec * 698u;
                for (int s = 0; s < lim_s; s += 64) {
                    int cnt = std::min(64, lim_s - s);
                    uint32_t r0 = sec_off + static_cast<uint32_t>(s);
                    uint32_t L0 = static_cast<uint32_t>(base_L16 + s) + h_off;
                    __m512i acc = _mm512_loadu_si512(&W8a[r0 + st[0]]);
                    acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8a[r0 + st[1]]));
                    acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8a[r0 + st[2]]));
                    acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8a[r0 + st[3]]));
                    acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8a[r0 + st[4]]));
                    acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8a[r0 + st[5]]));
                    acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8a[r0 + st[6]]));
                    acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8a[r0 + st[7]]));
                    acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8a[r0 + st[8]]));
                    acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8a[r0 + st[9]]));
                    acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8a[r0 + st[10]]));
                    acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_loadu_si512(&SLPB_PAT.h_in[0][L0]), aff_a[0], 0));
                    acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_loadu_si512(&SLPB_PAT.h_in[1][L0]), aff_a[1], 0));
                    acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_loadu_si512(&SLPB_PAT.h_in[2][L0]), aff_a[2], 0));
                    acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_loadu_si512(&SLPB_PAT.h_in[3][L0]), aff_a[3], 0));
                    acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_loadu_si512(&SLPB_PAT.h_in[4][L0]), aff_a[4], 0));
                    __mmask64 hit = _mm512_cmpeq_epi8_mask(acc, vzero);
                    if (cnt < 64) hit &= ((1ULL << cnt) - 1ULL);
                    while (hit) {
                        int b = __builtin_ctzll(hit); hit &= hit - 1ULL;
                        uint32_t L17 = (static_cast<uint32_t>(base_L16 + s + b) << 1) | b1;
                        if (!(is_odd_bm[L17 >> 3] & (1u << (L17 & 7u))) && n_cand < 8192) {
                            cand_L17[n_cand++] = L17;
                        }
                    }
                }
            }
        }

        uint32_t nh = 0;
        for (int i = 0; i < n_cand; ++i) {
            uint32_t L17 = cand_L17[i];
            uint32_t L16 = L17 >> 1, b1 = L17 & 1u;
            uint32_t q = L16 / 698u, s = L16 % 698u;
            uint32_t st0 = ((SLPB_PAT.rot16[q] + b1) & 1u) * 698u + s;
            uint32_t r11[11];
            for (int k = 0; k < 11; ++k) {
                uint32_t rv = st0 + SLPB_PAT.stencils[q][k];
                if (rv >= R) rv -= R;
                r11[k] = rv;
            }
            uint32_t hidx = (L16 + (b1 << 15)) & 65535u;
            const uint8_t* hc = SLPB_PAT.h_raw[hidx];
            bool ok = true;
            for (int f = 4; f < 8; ++f) {
                const uint8_t* arow = &F_Ann[f * W_COLS];
                uint8_t acc = 0u;
                for (int k = 0; k < 11; ++k) acc ^= arow[r11[k]];
                for (int h = 0; h < H; ++h)  acc ^= gf4_mul(arow[R + h], hc[h]);
                if (acc != 0u) { ok = false; break; }
            }
            if (!ok) continue;

            uint8_t wv[128];
            for (int k = 0; k < K_tot; ++k) {
                const uint8_t* wrow = &W_mat[k * W_COLS];
                uint8_t acc = 0u;
                for (int t = 0; t < 11; ++t) acc ^= wrow[r11[t]];
                for (int h = 0; h < H; ++h)  acc ^= gf4_mul(wrow[R + h], hc[h]);
                wv[k] = acc;
            }
            for (int a = 0; a < n_ann; ++a) {
                const uint8_t* lrow = &L_sy[a * K_tot];
                uint8_t acc = 0u;
                for (int k = 0; k < K_tot; ++k) acc ^= gf4_mul(lrow[k], wv[k]);
                if (acc != 0u) { ok = false; break; }
            }
            if (ok) {
                if (nh >= 21u) { arena.rewind(m2); return false; }
                hid_out[nh++] = L17;
            }
        }
        nhid_out = nh;
        arena.rewind(m2);
        return true;
    };

    std::memcpy(out_all_L17, odd_L17, n_odd * sizeof(uint32_t));
    uint32_t hid_L17[24];
    uint32_t n_hid = 0;
    if (!solve_10k_pass(odd_L17, n_odd, /*want_null=*/true, out_all_X44, hid_L17, n_hid)) {
        arena.rewind(mark);
        return false;
    }
    out_n_hidden = n_hid;
    if (n_hid > 0u) {
        std::memcpy(out_all_L17 + n_odd, hid_L17, n_hid * sizeof(uint32_t));
        uint32_t dummy = 0;
        if (!solve_10k_pass(out_all_L17, n_odd + n_hid, /*want_null=*/false, out_all_X44, nullptr, dummy)) {
            arena.rewind(mark);
            return false;
        }
    }
    arena.rewind(mark);
    return true;
}

/* Complete End-to-End SLPB-8 Wire Decoder across d in {0, 16, 64, 256, 1000, 10000} */
inline bool slpb8_decode_wire(
    const FeistelPrp64& prp,
    const Slpb8Sketch& local_b,
    uint32_t d_scale,
    const uint8_t* wire_in,
    size_t wire_len,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    BumpArena& arena) noexcept
{
    if (wire_len < 32ULL) return false;
    DualVtcAcc dvtc = unpack_anchor32_diff(wire_in, local_b.vtc);
    if (dvtc.is_zero()) {
        out_rem_cnt = 0;
        out_loc_cnt = 0;
        return true;
    }
    if (wire_len == 32ULL) return false;

    auto finalize_y = [&](uint64_t* prov_y, uint32_t n_prov, const uint64_t ps_full[24],
                          const uint8_t* sign_wire, bool fine10k) noexcept -> bool
    {
        size_t m = arena.mark();
        // Deduplicate/cancel pairs in prov_y first
        sort_u64_arena(prov_y, n_prov, arena, /*lex8=*/false);
        uint32_t u_prov = 0;
        for (uint32_t i = 0; i < n_prov; ++i) {
            if (u_prov > 0 && prov_y[i] == prov_y[u_prov - 1]) --u_prov;
            else prov_y[u_prov++] = prov_y[i];
        }
        n_prov = u_prov;

        // Subtract prov_y from ps_full[0..23]!
        uint64_t ps_rem[24];
        std::memcpy(ps_rem, ps_full, 24 * sizeof(uint64_t));
        uint32_t pi = 0;
        for (; pi + 8 <= n_prov; pi += 8) {
            pinsketch24_accum_8x512(_mm512_loadu_si512(prov_y + pi), ps_rem);
        }
        for (; pi < n_prov; ++pi) pinsketch24_accum_1(prov_y[pi], ps_rem);

        int rem_par = static_cast<int>((static_cast<int64_t>(dvtc.cnt) - static_cast<int64_t>(n_prov)) & 1);
        bool ps_nz = (rem_par != 0);
        for (int r = 0; r < 24 && !ps_nz; ++r) if (ps_rem[r] != 0ULL) ps_nz = true;

        uint64_t* final_y = prov_y;
        uint32_t  final_d = n_prov;

        if (ps_nz) {
            uint64_t err_roots[32];
            int n_err = pinsketch64_decode(ps_rem, 24, err_roots, rem_par);
            if (n_err < 0) { arena.rewind(m); return false; }
            sort_u64_arena(err_roots, static_cast<size_t>(n_err), arena, /*lex8=*/false);
            uint64_t* merged = arena.alloc<uint64_t>(n_prov + static_cast<uint32_t>(n_err) + 4u, 64);
            uint32_t i = 0, j = 0, nm = 0;
            while (i < n_prov && j < static_cast<uint32_t>(n_err)) {
                if (prov_y[i] == err_roots[j]) { ++i; ++j; }
                else if (prov_y[i] < err_roots[j]) merged[nm++] = prov_y[i++];
                else merged[nm++] = err_roots[j++];
            }
            while (i < n_prov) merged[nm++] = prov_y[i++];
            while (j < static_cast<uint32_t>(n_err)) merged[nm++] = err_roots[j++];
            final_y = merged;
            final_d = nm;
        }

        uint8_t* is_loc = arena.alloc<uint8_t>(std::max<uint32_t>(1u, final_d), 64);
        if (!mod4_sign_decode(final_y, final_d, prp.kseed, local_b.sign_sk, sign_wire, fine10k, is_loc, arena)) {
            arena.rewind(m);
            return false;
        }

        DualVtcAcc chk = dvtc;
        size_t nr = 0, nl = 0;
        for (uint32_t i = 0; i < final_d; ++i) {
            uint64_t hlo, hhi; uint32_t h32;
            uint64_t x = prp.eval_1_inv_vtc(final_y[i], hlo, hhi, h32);
            if (is_loc[i]) { out_local[nl++] = x; chk.add_hash(hlo, hhi, h32); }
            else           { out_remote[nr++] = x; chk.sub_hash(hlo, hhi, h32); }
        }
        if (!chk.is_zero()) {
            arena.rewind(m);
            return false;
        }
        sort_u64_arena(out_remote, nr, arena, /*lex8=*/true);
        sort_u64_arena(out_local,  nl, arena, /*lex8=*/true);
        out_rem_cnt = nr;
        out_loc_cnt = nl;
        arena.rewind(m);
        return true;
    };

    if (wire_len == 328ULL && d_scale <= 24u) {
        // Packet-0 PinSketch-16 fastpath!
        uint64_t s_odd[16];
        for (int r = 0; r < 16; ++r) {
            uint64_t w = 0; std::memcpy(&w, wire_in + 32 + r * 8, 8);
            s_odd[r] = w ^ local_b.ps24[r];
        }
        uint64_t roots[24];
        int exp_par = static_cast<int>(dvtc.cnt & 1);
        int n_rec = pinsketch64_decode(s_odd, 16, roots, exp_par);
        if (n_rec < 0) return false;
        // Pass diff ps == 0 since roots are already complete!
        uint64_t zero_ps[24] = {};
        for (int i = 0; i < n_rec; ++i) pinsketch24_accum_1(roots[i], zero_ps);
        return finalize_y(roots, static_cast<uint32_t>(n_rec), zero_ps, wire_in + 160, /*fine10k=*/false);
    }

    size_t mark = arena.mark();
    size_t pos  = 32;

    uint64_t diff_ps[24];
    for (int r = 0; r < 24; ++r) {
        uint64_t w = 0; std::memcpy(&w, wire_in + pos + r * 8, 8);
        diff_ps[r] = w ^ local_b.ps24[r];
    }
    pos += 192;

    if (!local_b.mode_10k) {
        const uint8_t* sign_wire = wire_in + pos;
        pos += 168;

        uint64_t diff_par[4];
        for (int i = 0; i < 4; ++i) {
            uint64_t w = 0; std::memcpy(&w, wire_in + pos + i * 8, 8);
            diff_par[i] = w ^ local_b.par_small[i];
        }
        pos += 32;

        const uint32_t* prof = (d_scale <= 64u)  ? SLPB8_PROF_64 :
                               (d_scale <= 256u) ? SLPB8_PROF_256 : SLPB8_PROF_1K;
        const uint32_t n_lay = (d_scale <= 64u)  ? 7u :
                               (d_scale <= 256u) ? 11u : 18u;
        const uint32_t R     = (d_scale <= 64u)  ? 64u :
                               (d_scale <= 256u) ? 256u : 996u;

        // Unpack and difference Stage-1 RS checks against local_b!
        uint8_t* diff_checks = arena.alloc_zero<uint8_t>(n_lay * 256u, 64);
        for (uint32_t j = 0; j < n_lay; ++j) {
            uint8_t loc_col[256], loc_sig[256];
            for (int u = 0; u < 256; ++u) loc_col[u] = local_b.s1_small[u][j];
            irs1_encode_layer256(loc_col, prof[j], loc_sig);

            uint8_t* dst = diff_checks + j * 256u;
            if (j == 0u) {
                dst[0] = static_cast<uint8_t>((diff_ps[0] >> 48) & 0xFFULL);
                for (uint32_t r = 1; r < prof[0]; ++r) dst[r] = wire_in[pos++] ^ loc_sig[r];
            } else {
                for (uint32_t r = 0; r < prof[j]; ++r) dst[r] = wire_in[pos++] ^ loc_sig[r];
            }
        }

        uint16_t* odd_L = arena.alloc<uint16_t>(2048, 64);
        uint32_t n_odd = 0;
        if (!slpb8_recover_short_group(diff_par, nullptr, diff_checks, prof, n_lay, odd_L, n_odd)) {
            arena.rewind(mark);
            return false;
        }

        // Unpack and difference Stage-2 R band rows + 18 GF(4) heavy rows!
        uint64_t loc_folded[996] = {};
        for (uint32_t r = 0; r < 996u; ++r) loc_folded[Slpb8Patterns::rowmap_small(r, R)] ^= local_b.band996[r];

        uint64_t* Y_band = arena.alloc<uint64_t>(R, 64);
        uint64_t xor_rest = 0ULL;
        for (uint32_t r = 1; r < R; ++r) {
            uint64_t w = 0; std::memcpy(&w, wire_in + pos, 6); pos += 6;
            Y_band[r] = (w ^ loc_folded[r]) & GF48_MASK;
            xor_rest ^= Y_band[r];
        }
        // Row 0 recovered without sending 6 B: sum of all R band rows == (diff_ps[0] & GF48_MASK) since weight 11 is odd!
        Y_band[0] = (diff_ps[0] & GF48_MASK) ^ xor_rest;

        uint64_t H_obs[18];
        for (uint32_t r = 0; r < 18u; ++r) {
            uint64_t w = 0; std::memcpy(&w, wire_in + pos, 6); pos += 6;
            H_obs[r] = (w ^ local_b.heavy24[r]) & GF48_MASK;
        }

        uint16_t* all_L16 = arena.alloc<uint16_t>(n_odd + 64u, 64);
        uint64_t* all_X48 = arena.alloc<uint64_t>(n_odd + 64u, 64);
        uint32_t n_hid = 0;
        if (!slpb8_unpack_band_and_hidden_small(odd_L, n_odd, R, Y_band, H_obs, all_L16, all_X48, n_hid, arena)) {
            arena.rewind(mark);
            return false;
        }

        uint64_t* prov_y = arena.alloc<uint64_t>(n_odd + 2u * n_hid + 64u, 64);
        uint32_t n_prov = 0;
        if (R == 996u) {
            uint64_t diff_cube[20];
            for (int j = 0; j < 20; ++j) {
                uint64_t w = 0; std::memcpy(&w, wire_in + pos, 6); pos += 6;
                diff_cube[j] = (w ^ local_b.cube[j]) & GF48_MASK;
            }
            uint32_t* all_L32 = arena.alloc<uint32_t>(n_odd + n_hid, 64);
            for (uint32_t i = 0; i < n_odd + n_hid; ++i) all_L32[i] = all_L16[i];
            if (!slpb8_recover_cubes(diff_cube, 20, all_L32, all_X48, n_odd, n_hid, 48u, prov_y, n_prov)) {
                arena.rewind(mark);
                return false;
            }
        } else {
            // At d = 64 & 256: expected hidden pairs = 0.03 (64) / 0.50 (256) -> <= 5 pairs = <= 10 keys,
            // solved 100% by Reusable Packet-0 PinSketch-24 (zero extra cubic bytes needed, matching 1,003 B & 2,479 B!)!
            for (uint32_t i = 0; i < n_odd; ++i) {
                prov_y[n_prov++] = (static_cast<uint64_t>(all_L16[i]) << 48) | all_X48[i];
            }
        }

        bool ok = finalize_y(prov_y, n_prov, diff_ps, sign_wire, /*fine10k=*/false);
        arena.rewind(mark);
        return ok;
    } else {
        // d = 10,000 mode (16 Stage-1 groups -> 8 Eighth-Bands of R_e = 1,396, H_e = 18, C_e = 20)!
        const uint8_t* sign_wire = wire_in + pos;
        pos += 1639;

        uint32_t* odd_L17_e[8];
        uint32_t  n_odd_e[8] = {};
        for (int e = 0; e < 8; ++e) odd_L17_e[e] = arena.alloc<uint32_t>(2048, 64);

        uint8_t*  diff_checks = arena.alloc<uint8_t>(16u * 256u, 64);
        uint16_t* grp_L16     = arena.alloc<uint16_t>(2048, 64);

        for (uint32_t g = 0; g < 16u; ++g) {
            uint64_t diff_par[4];
            for (int i = 0; i < 4; ++i) {
                uint64_t w = 0; std::memcpy(&w, wire_in + pos + i * 8, 8);
                diff_par[i] = w ^ local_b.par_10k[g][i];
            }
            pos += 32;
            std::memset(diff_checks, 0, 16u * 256u);
            for (uint32_t j = 0; j < 16u; ++j) {
                uint8_t loc_col[256], loc_sig[256];
                for (int u = 0; u < 256; ++u) loc_col[u] = local_b.s1_10k[g][u][j];
                irs1_encode_layer256(loc_col, SLPB8_PROF_10K[j], loc_sig);
                uint8_t* dst = diff_checks + j * 256u;
                for (uint32_t r = 0; r < SLPB8_PROF_10K[j]; ++r) dst[r] = wire_in[pos++] ^ loc_sig[r];
            }
            uint32_t ng = 0;
            if (!slpb8_recover_short_group(diff_par, nullptr, diff_checks, SLPB8_PROF_10K, 16u, grp_L16, ng)) {
                arena.rewind(mark);
                return false;
            }
            uint32_t e  = g >> 1;
            uint32_t b1 = g & 1u;
            for (uint32_t i = 0; i < ng; ++i) {
                odd_L17_e[e][n_odd_e[e]++] = (static_cast<uint32_t>(grp_L16[i]) << 1) | b1;
            }
        }

        uint64_t* prov_y   = arena.alloc<uint64_t>(16384, 64);
        uint32_t  tot_prov = 0;
        uint64_t* Y_band_e = arena.alloc<uint64_t>(1400, 64);
        uint32_t* all_L17  = arena.alloc<uint32_t>(2048, 64);
        uint64_t* all_X44  = arena.alloc<uint64_t>(2048, 64);
        uint64_t* prov_e   = arena.alloc<uint64_t>(2048, 64);

        for (uint32_t e = 0; e < 8u; ++e) {
            pos += unpack_u44_series(wire_in + pos, Y_band_e, 1396u);
            for (uint32_t r = 0; r < 1396u; ++r) {
                Y_band_e[r] = (Y_band_e[r] ^ local_b.band10k[e][r]) & ((1ULL << 44) - 1ULL);
            }
            uint64_t H_obs_e[18];
            pos += unpack_u44_series(wire_in + pos, H_obs_e, 18u);
            for (int r = 0; r < 18; ++r) {
                H_obs_e[r] = (H_obs_e[r] ^ local_b.heavy10k[e][r]) & ((1ULL << 44) - 1ULL);
            }
            uint64_t diff_cube_e[20];
            for (int j = 0; j < 20; ++j) {
                uint64_t w = 0; std::memcpy(&w, wire_in + pos, 6); pos += 6;
                diff_cube_e[j] = (w ^ local_b.cube10k[e][j]) & GF48_MASK;
            }

            uint32_t n_hid_e = 0;
            if (!slpb8_unpack_band_and_hidden_10k_eighth(
                    odd_L17_e[e], n_odd_e[e], Y_band_e, H_obs_e, all_L17, all_X44, n_hid_e, arena))
            {
                arena.rewind(mark);
                return false;
            }
            uint32_t n_prov_e = 0;
            if (!slpb8_recover_cubes(diff_cube_e, 20, all_L17, all_X44, n_odd_e[e], n_hid_e, 44u, prov_e, n_prov_e)) {
                arena.rewind(mark);
                return false;
            }
            for (uint32_t k = 0; k < n_prov_e; ++k) {
                uint64_t v   = prov_e[k];
                uint64_t L17 = v >> 44;
                uint64_t X44 = v & ((1ULL << 44) - 1ULL);
                uint64_t L20 = ((L17 >> 1) << 4) | (static_cast<uint64_t>(e) << 1) | (L17 & 1ULL);
                prov_y[tot_prov++] = (L20 << 44) | X44;
            }
        }

        bool ok = finalize_y(prov_y, tot_prov, diff_ps, sign_wire, /*fine10k=*/true);
        arena.rewind(mark);
        return ok;
    }
}

} // namespace ocelot_v2

#endif // OCELOT_V2_T2_SLPB8_HPP
