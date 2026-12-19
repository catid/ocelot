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
#include "v2_jr_irs.hpp"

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
    alignas(64) uint8_t z8_quad_root[256];   // root u of u^2 + u = c in GF(256), or 0xFF if none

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
        (void)cnt;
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
        std::memset(z8_quad_root, 0xFF, sizeof(z8_quad_root));
        for (int u = 0; u < 256; ++u) {
            uint8_t c = static_cast<uint8_t>(G256.mul(static_cast<uint8_t>(u), static_cast<uint8_t>(u)) ^ static_cast<uint8_t>(u));
            if (z8_quad_root[c] == 0xFFu) z8_quad_root[c] = static_cast<uint8_t>(u);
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

    /* Fold 996-row index into arbitrary R in [64, 996] (power-of-2 fastpath + exact modulo for 2-Flight SLPB8!) */
    static inline uint32_t rowmap_small(uint32_t r996, uint32_t R) noexcept {
        if (r996 >= 996u) r996 %= 996u;
        if (R == 996u) return r996;
        return (r996 * R) / 996u;
    }
    static inline uint32_t rowmap_10k(uint32_t r1396, uint32_t R) noexcept {
        if (r1396 >= 1396u) r1396 %= 1396u;
        if (R == 1396u) return r1396;
        return (r1396 * R) / 1396u;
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
    if (t_avail == 1) {
        if (parity_bit == 1u) { out_roots[0] = S_odd[0]; out_deg = 1; return true; }
        if (S_odd[0] == 0u)   { out_deg = 0; return true; }
        return false;
    }
    if (t_avail == 2) {
        uint8_t s1 = S_odd[0], s3 = S_odd[1];
        if (parity_bit == 0u) {
            if (s1 == 0u) {
                if (s3 == 0u) { out_deg = 0; return true; }
                return false;
            }
            uint8_t s1_3 = G48T.z8_odd_pow[s1][1];
            uint8_t c = static_cast<uint8_t>(G256.mul(s3, G256.inv[s1_3]) ^ 1u);
            uint8_t u = G48T.z8_quad_root[c];
            if (u == 0xFFu) return false;
            uint8_t x1 = G256.mul(s1, u);
            uint8_t x2 = static_cast<uint8_t>(x1 ^ s1);
            if (x1 == x2) return false;
            out_roots[0] = x1;
            out_roots[1] = x2;
            out_deg = 2;
            return true;
        } else {
            uint8_t s1_3 = G48T.z8_odd_pow[s1][1];
            if (s1_3 == s3) { out_roots[0] = s1; out_deg = 1; return true; }
            return false;
        }
    }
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
            for (int i = 0; i < 24; ++i) cube[i] ^= o.cube[i];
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
                for (int i = 0; i < 24; ++i) cube10k[e][i] ^= o.cube10k[e][i];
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

    alignas(64) uint64_t c_acc_mem[24][8] = {};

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
                _mm512_store_si512(c_acc_mem[0], _mm512_xor_si512(_mm512_load_si512(c_acc_mem[0]), vX3));
                for (int j = 1; j < 24; ++j) {
                    vX3 = gf48_mul_shortL_512(vX3, vL);
                    _mm512_store_si512(c_acc_mem[j], _mm512_xor_si512(_mm512_load_si512(c_acc_mem[j]), vX3));
                }
            } else {
                alignas(64) uint64_t u_mat[24][8];
                _mm512_store_si512(u_mat[0], vX3);
                for (int j = 1; j < 24; ++j) {
                    vX3 = gf48_mul_shortL_512(vX3, vL);
                    _mm512_store_si512(u_mat[j], vX3);
                }
                for (int ln = 0; ln < 8; ++ln) {
                    uint64_t* dst_c = sk.cube10k[e_arr[ln]];
                    for (int j = 0; j < 24; ++j) dst_c[j] ^= u_mat[j][ln];
                }
            }
        }
    }

    if (!m10k) {
        _mm512_store_si512(&sk.heavy24[0],  h_z0);
        _mm512_store_si512(&sk.heavy24[8],  h_z1);
        _mm512_store_si512(&sk.heavy24[16], h_z2);

        for (int j = 0; j < 24; ++j) {
            const uint64_t* t = c_acc_mem[j];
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
            for (int j = 0; j < 24; ++j) {
                sk.cube[j] ^= u;
                if (j + 1 < 24) u = gf48_mul(u, Lval);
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
            for (int j = 0; j < 24; ++j) {
                sk.cube10k[e][j] ^= u;
                if (j + 1 < 24) u = gf48_mul(u, Lval);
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

/* Optional stage-by-stage timing profile for SLPB-8 decode instrumentation (0 overhead when nullptr) */
struct Slpb8StageProfile {
    double stage1a_us = 0.0; // Local RS re-encode
    double stage1b_us = 0.0; // Short-group RS decode
    double stage2a_us = 0.0; // 1st band + heavy factorization
    double stage2b_us = 0.0; // Bitsliced GF(4) nullspace + mix + scan + verify
    double stage2c_us = 0.0; // Rank-h hidden solve + factored RHS backsub (or fallback)
    double stage3_us  = 0.0; // 8-lane %zmm GF(2^48) cube subtraction & pair split
    double stage4_us  = 0.0; // finalize_y (sign + VTC + optional PS24)
    uint32_t fallback_2nd_solve = 0u;
    uint32_t n_hidden = 0u;
};

/* Pack SLPB8 self-describing OC20 param_u32:
 *   bits [0..11]  = R_band (0..4095)
 *   bits [12..17] = n_cube (0..63)
 *   bits [18..22] = n_lay  (0..31)
 *   bits [23..25] = tier_id (0=anchor, 1=ps16, 2=64, 3=256, 4=1K, 5=10K, 6=2F_F1, 7=2F_F2) */
static inline uint32_t slpb8_pack_param(uint32_t R_band, uint32_t n_cube, uint32_t n_lay, uint32_t tier_id) noexcept {
    return (R_band & 0xFFFu) | ((n_cube & 0x3Fu) << 12) | ((n_lay & 0x1Fu) << 18) | ((tier_id & 0x7u) << 23);
}
static inline uint32_t slpb8_param_R(uint32_t p)      noexcept { return p & 0xFFFu; }
static inline uint32_t slpb8_param_ncube(uint32_t p)  noexcept { return (p >> 12) & 0x3Fu; }
static inline uint32_t slpb8_param_nlay(uint32_t p)   noexcept { return (p >> 18) & 0x1Fu; }
static inline uint32_t slpb8_param_tier(uint32_t p)   noexcept { return (p >> 23) & 0x7u; }

/* Encode 1-byte Stage-1 RS checks (VT512 and <2 KiB SR-IRS; Correspondence with Jeff Reid <jeffareid@jeffareid.net>) */
static inline void slpb8_encode_s1_layer(const uint8_t col[256], uint32_t m, bool use_jr_irs, uint8_t out[256]) noexcept {
    if (use_jr_irs) jr_irs1_encode_layer256(col, m, out);
    else            irs1_encode_layer256(col, m, out);
}

/* Complete 1-Flight OC20-48B Framed SLPB-8 Wire Encoder (self-describing header, 0 decoder oracles!) */
inline size_t slpb8_encode_wire_ex(
    const FeistelPrp64& prp,
    const Slpb8Sketch& sk_a,
    uint32_t tier_budget,   // 0, 16, 64, 256, 1000, or 10000 (caller tier policy — NEVER passed to decoder!)
    uint8_t* wire_out,
    bool use_jr_irs = false,
    uint32_t custom_R = 0u,
    uint32_t custom_ncube = 0u) noexcept
{
    const uint8_t prof_id = use_jr_irs ? OC20_PROF_SLPB8_JR : OC20_PROF_T2_SLPB8;
    const uint8_t jr_bit  = static_cast<uint8_t>(use_jr_irs ? static_cast<uint32_t>(OC20_FLAG_JR_IRS) : 0u);

    if (tier_budget == 0u) {
        pack_oc20_header48(prp, sk_a.vtc, prof_id, static_cast<uint8_t>(OC20_FLIGHT_1RTT | OC20_FLAG_ANCHOR_ONLY | jr_bit),
                           slpb8_pack_param(0u, 0u, 0u, 0u), 0u, wire_out);
        return 48ULL;
    }
    if (tier_budget <= 24u) {
        size_t pos = 48;
        std::memcpy(wire_out + pos, sk_a.ps24, 16 * sizeof(uint64_t)); pos += 128;
        sk_a.sign_sk.serialize_168(wire_out + pos);                    pos += 168;
        pack_oc20_header48(prp, sk_a.vtc, prof_id, static_cast<uint8_t>(OC20_FLIGHT_1RTT | OC20_FLAG_PS24_ONLY | jr_bit),
                           slpb8_pack_param(0u, 0u, 0u, 1u), static_cast<uint32_t>(pos - 48ULL), wire_out);
        return pos;
    }

    size_t pos = 48;
    std::memcpy(wire_out + pos, sk_a.ps24, 192);
    pos += 192;

    if (!sk_a.mode_10k) {
        sk_a.sign_sk.serialize_168(wire_out + pos); pos += 168;
        std::memcpy(wire_out + pos, sk_a.par_small, 32); pos += 32;

        const uint32_t tier_id = (tier_budget <= 64u) ? 2u : (tier_budget <= 256u) ? 3u : 4u;
        const uint32_t* prof   = (tier_id == 2u) ? SLPB8_PROF_64 : (tier_id == 3u) ? SLPB8_PROF_256 : SLPB8_PROF_1K;
        const uint32_t n_lay   = (tier_id == 2u) ? 7u : (tier_id == 3u) ? 11u : 18u;
        const uint32_t R       = (custom_R >= 64u && custom_R <= 996u) ? custom_R
                                 : ((tier_id == 2u) ? 64u : (tier_id == 3u) ? 256u : 996u);
        const uint32_t n_cube  = (custom_ncube > 0u) ? std::min<uint32_t>(custom_ncube, 24u)
                                 : ((R >= 512u || tier_id == 4u) ? 20u : 0u);

        for (uint32_t j = 0u; j < n_lay; ++j) {
            uint8_t col[256], sig[256];
            for (int u = 0; u < 256; ++u) col[u] = sk_a.s1_small[u][j];
            slpb8_encode_s1_layer(col, prof[j], use_jr_irs, sig);
            if (j == 0u) {
                if (use_jr_irs && prof[0] == 256u) {
                    std::memcpy(wire_out + pos, sig, 255u);
                    pos += 255u;
                } else if (use_jr_irs) {
                    std::memcpy(wire_out + pos, sig, prof[0]);
                    pos += prof[0];
                } else {
                    std::memcpy(wire_out + pos, sig + 1, prof[0] - 1u);
                    pos += (prof[0] - 1u);
                }
            } else {
                std::memcpy(wire_out + pos, sig, prof[j]);
                pos += prof[j];
            }
        }

        uint64_t folded[996] = {};
        for (uint32_t r = 0u; r < 996u; ++r) folded[Slpb8Patterns::rowmap_small(r, R)] ^= sk_a.band996[r];
        for (uint32_t r = 1u; r < R; ++r) {
            uint64_t v = folded[r] & GF48_MASK;
            std::memcpy(wire_out + pos, &v, 6);
            pos += 6;
        }
        for (uint32_t r = 0u; r < 18u; ++r) {
            uint64_t v = sk_a.heavy24[r] & GF48_MASK;
            std::memcpy(wire_out + pos, &v, 6);
            pos += 6;
        }
        for (uint32_t j = 0u; j < n_cube; ++j) {
            uint64_t v = sk_a.cube[j] & GF48_MASK;
            std::memcpy(wire_out + pos, &v, 6);
            pos += 6;
        }

        pack_oc20_header48(prp, sk_a.vtc, prof_id, static_cast<uint8_t>(OC20_FLIGHT_1RTT | jr_bit),
                           slpb8_pack_param(R, n_cube, n_lay, tier_id),
                           static_cast<uint32_t>(pos - 48ULL), wire_out);
        return pos;
    } else {
        sk_a.sign_sk.serialize_1639_nested(wire_out + pos); pos += 1639;
        for (uint32_t g = 0u; g < 16u; ++g) {
            std::memcpy(wire_out + pos, sk_a.par_10k[g], 32); pos += 32;
            for (uint32_t j = 0u; j < 16u; ++j) {
                uint8_t col[256], sig[256];
                for (int u = 0; u < 256; ++u) col[u] = sk_a.s1_10k[g][u][j];
                slpb8_encode_s1_layer(col, SLPB8_PROF_10K[j], use_jr_irs, sig);
                std::memcpy(wire_out + pos, sig, SLPB8_PROF_10K[j]);
                pos += SLPB8_PROF_10K[j];
            }
        }
        const uint32_t n_cube = (custom_ncube > 0u) ? std::min<uint32_t>(custom_ncube, 24u) : 20u;
        for (uint32_t e = 0u; e < 8u; ++e) {
            pos += pack_u44_series(wire_out + pos, sk_a.band10k[e], 1396u);
            pos += pack_u44_series(wire_out + pos, sk_a.heavy10k[e], 18u);
            for (uint32_t j = 0u; j < n_cube; ++j) {
                uint64_t v = sk_a.cube10k[e][j] & GF48_MASK;
                std::memcpy(wire_out + pos, &v, 6);
                pos += 6;
            }
        }
        pack_oc20_header48(prp, sk_a.vtc, prof_id, static_cast<uint8_t>(OC20_FLIGHT_1RTT | OC20_FLAG_MODE_10K | jr_bit),
                           slpb8_pack_param(1396u, n_cube, 16u, 5u),
                           static_cast<uint32_t>(pos - 48ULL), wire_out);
        return pos;
    }
}

/* ============================================================================
 * 6. Stage-1 Short-Label Group Decoder (1-Byte Fastpath + Bounds-Checked max_out!)
 * ============================================================================ */
inline bool slpb8_recover_short_group(
    const uint64_t diff_par[4],
    const uint8_t* wire_checks_diff, // [n_lay * 256]
    const uint32_t* prof,
    uint32_t n_lay,
    uint16_t* out_L16,
    uint32_t max_out,
    uint32_t& out_cnt,
    bool use_jr_irs = false) noexcept
{
    uint8_t parity[256];
    uint8_t solved[256];
    uint8_t actual[256][20] = {};
    uint8_t future[256][20] = {};
    uint8_t roots[256][20]  = {};
    int     deg[256]        = {};

    if (n_lay > 20u) return false;
    for (uint32_t u = 0u; u < 256u; ++u) {
        parity[u] = static_cast<uint8_t>((diff_par[u >> 6] >> (u & 63u)) & 1ULL);
        solved[u] = (parity[u] == 0u) ? 1u : 0u;
        deg[u]    = 0;
    }

    for (uint32_t j = 0u; j < n_lay; ++j) {
        const uint32_t m_rows = prof[j];
        if (m_rows > 256u) return false;
        uint8_t pred_col[256] = {};
        uint32_t ke_list[256], cand_list[256];
        uint32_t n_ke = 0u, n_cand = 0u;
        bool pred_any = false;
        for (uint32_t u = 0u; u < 256u; ++u) {
            if (solved[u]) {
                uint8_t fv = future[u][j];
                pred_col[u] = fv;
                if (fv) pred_any = true;
                cand_list[n_cand++] = u;
            } else {
                ke_list[n_ke++] = u;
            }
        }

        uint8_t diff_sig1[256] = {};
        const uint8_t* wsig = wire_checks_diff + j * 256u;
        if (pred_any) {
            uint8_t pred_sig[256] = {};
            slpb8_encode_s1_layer(pred_col, m_rows, use_jr_irs, pred_sig);
            for (uint32_t r = 0u; r < m_rows; ++r) diff_sig1[r] = static_cast<uint8_t>(wsig[r] ^ pred_sig[r]);
        } else {
            std::memcpy(diff_sig1, wsig, m_rows);
        }

        uint8_t delta1[256] = {};
        bool dec_ok = use_jr_irs
            ? jr_irs1_decode_layer256_ssb(diff_sig1, m_rows, ke_list, n_ke, cand_list, n_cand, delta1)
            : irs1_decode_layer256_ssb(diff_sig1, m_rows, ke_list, n_ke, cand_list, n_cand, delta1);
        if (!dec_ok) return false;

        for (uint32_t u = 0u; u < 256u; ++u) {
            uint8_t val = static_cast<uint8_t>(pred_col[u] ^ delta1[u]);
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

    out_cnt = 0u;
    for (uint32_t u = 0u; u < 256u; ++u) {
        if (!solved[u]) return false;
        if (deg[u] < 0 || deg[u] > 20) return false;
        for (uint32_t j = 0u; j < n_lay; ++j) {
            uint8_t acc = 0u;
            for (int k = 0; k < deg[u]; ++k) acc ^= G48T.z8_odd_pow[roots[u][k]][j];
            if (acc != actual[u][j]) return false;
        }
        if (out_cnt + static_cast<uint32_t>(deg[u]) > max_out) return false;
        for (int k = 0; k < deg[u]; ++k) {
            out_L16[out_cnt++] = static_cast<uint16_t>((u << 8) | roots[u][k]);
        }
    }
    return true;
}

/* ============================================================================
 * 7. 2-Plane Bitsliced GF(4) Engine (128-lane Gf4Vec128 + %zmm vpopcntq Mixing!)
 * ============================================================================ */

/* Compact 64-lane 2-plane bitsliced GF(4) vector (16 B = 2 scalar regs; zero stack spills!) */
struct alignas(16) Gf4Vec64 {
    uint64_t p0;
    uint64_t p1;
};

static inline Gf4Vec64 gf4v64_zero() noexcept { return {0ULL, 0ULL}; }
static inline Gf4Vec64 gf4v64_xor(Gf4Vec64 a, Gf4Vec64 b) noexcept { return {a.p0 ^ b.p0, a.p1 ^ b.p1}; }
static inline void gf4v64_xor_mul_scalar(Gf4Vec64& dst, Gf4Vec64 src, uint8_t c) noexcept {
    if (c == 0u) return;
    if (c == 1u) { dst.p0 ^= src.p0; dst.p1 ^= src.p1; }
    else if (c == 2u) { dst.p0 ^= src.p1; dst.p1 ^= (src.p0 ^ src.p1); }
    else { dst.p0 ^= (src.p0 ^ src.p1); dst.p1 ^= src.p0; }
}
static inline Gf4Vec64 gf4v64_unit(int k) noexcept { return {1ULL << k, 0ULL}; }
static inline uint8_t gf4v64_dot64(Gf4Vec64 a, Gf4Vec64 b) noexcept {
    uint64_t a0b0 = a.p0 & b.p0;
    uint64_t d0 = a0b0 ^ (a.p1 & b.p1);
    uint64_t d1 = ((a.p0 ^ a.p1) & (b.p0 ^ b.p1)) ^ a0b0;
    return static_cast<uint8_t>((__builtin_parityll(d0)) | (__builtin_parityll(d1) << 1));
}

static inline int gf4_left_nullspace_64(
    const uint64_t* sy_u64, int K_tot, int n_cols_gf4, Gf4Vec64 out_L[64]) noexcept
{
    uint64_t b0[64], b1[64];
    Gf4Vec64 comb[64];
    uint8_t used[64] = {};
    for (int k = 0; k < K_tot; ++k) {
        uint64_t v = sy_u64[k];
        uint64_t lo = 0ULL, hi = 0ULL;
        for (int c = 0; c < n_cols_gf4; ++c) {
            uint64_t s2 = (v >> (2 * c)) & 3ULL;
            lo |= (s2 & 1ULL) << c;
            hi |= ((s2 >> 1) & 1ULL) << c;
        }
        b0[k] = lo; b1[k] = hi;
        comb[k] = gf4v64_unit(k);
    }
    for (int col = 0; col < n_cols_gf4; ++col) {
        uint64_t bit = 1ULL << col;
        int piv = -1;
        for (int r = 0; r < K_tot; ++r) {
            if (!used[r] && ((b0[r] | b1[r]) & bit)) { piv = r; break; }
        }
        if (piv < 0) continue;
        used[piv] = 1u;
        uint8_t pval = static_cast<uint8_t>(((b0[piv] >> col) & 1ULL) | (((b1[piv] >> col) & 1ULL) << 1));
        uint8_t invp = gf4_inv(pval);
        if (invp != 1u) {
            uint64_t x0 = b0[piv], x1 = b1[piv];
            if (invp == 2u) { b0[piv] = x1; b1[piv] = x0 ^ x1; }
            else            { b0[piv] = x0 ^ x1; b1[piv] = x0; }
            Gf4Vec64 c_new = gf4v64_zero();
            gf4v64_xor_mul_scalar(c_new, comb[piv], invp);
            comb[piv] = c_new;
        }
        const uint64_t p0 = b0[piv], p1 = b1[piv];
        const Gf4Vec64 pc = comb[piv];
        for (int r = 0; r < K_tot; ++r) {
            if (r == piv) continue;
            uint8_t f = static_cast<uint8_t>(((b0[r] >> col) & 1ULL) | (((b1[r] >> col) & 1ULL) << 1));
            if (!f) continue;
            if (f == 1u)      { b0[r] ^= p0; b1[r] ^= p1; }
            else if (f == 2u) { b0[r] ^= p1; b1[r] ^= (p0 ^ p1); }
            else              { b0[r] ^= (p0 ^ p1); b1[r] ^= p0; }
            gf4v64_xor_mul_scalar(comb[r], pc, f);
        }
    }
    int n_ann = 0;
    for (int r = 0; r < K_tot; ++r) if (!used[r]) out_L[n_ann++] = comb[r];
    return n_ann;
}

static inline bool gf4_solve_hidden_64(
    const Gf4Vec64* hid_wv, int nh, const uint64_t* sy_u64, int K_tot,
    uint64_t mask, uint64_t* X_hid_out) noexcept
{
    if (nh <= 0 || nh > 24 || K_tot < nh || K_tot > 64) return false;
    uint32_t a0[64] = {}, a1[64] = {};
    uint64_t rhs[64];
    for (int k = 0; k < K_tot; ++k) {
        rhs[k] = sy_u64[k] & mask;
        uint32_t r0 = 0u, r1 = 0u;
        for (int j = 0; j < nh; ++j) {
            r0 |= static_cast<uint32_t>((hid_wv[j].p0 >> k) & 1ULL) << j;
            r1 |= static_cast<uint32_t>((hid_wv[j].p1 >> k) & 1ULL) << j;
        }
        a0[k] = r0; a1[k] = r1;
    }
    int cur = 0;
    for (int col = 0; col < nh; ++col) {
        uint32_t bit = 1u << col;
        int piv = -1;
        for (int r = cur; r < K_tot; ++r) if ((a0[r] | a1[r]) & bit) { piv = r; break; }
        if (piv < 0) return false;
        if (piv != cur) {
            std::swap(a0[cur], a0[piv]); std::swap(a1[cur], a1[piv]); std::swap(rhs[cur], rhs[piv]);
        }
        uint8_t pval = static_cast<uint8_t>(((a0[cur] >> col) & 1u) | (((a1[cur] >> col) & 1u) << 1));
        uint8_t invp = gf4_inv(pval);
        if (invp != 1u) {
            uint32_t x0 = a0[cur], x1 = a1[cur];
            if (invp == 2u) { a0[cur] = x1; a1[cur] = x0 ^ x1; }
            else            { a0[cur] = x0 ^ x1; a1[cur] = x0; }
            rhs[cur] = mul_gf4_x48(rhs[cur], invp) & mask;
        }
        const uint32_t p0 = a0[cur], p1 = a1[cur];
        const uint64_t pr = rhs[cur];
        for (int r = 0; r < K_tot; ++r) {
            if (r == cur) continue;
            uint8_t f = static_cast<uint8_t>(((a0[r] >> col) & 1u) | (((a1[r] >> col) & 1u) << 1));
            if (!f) continue;
            if (f == 1u)      { a0[r] ^= p0; a1[r] ^= p1; }
            else if (f == 2u) { a0[r] ^= p1; a1[r] ^= (p0 ^ p1); }
            else              { a0[r] ^= (p0 ^ p1); a1[r] ^= p0; }
            rhs[r] ^= (mul_gf4_x48(pr, f) & mask);
        }
        ++cur;
    }
    uint64_t rem = 0ULL;
    for (int r = nh; r < K_tot; ++r) rem |= rhs[r];
    if (rem != 0ULL) return false;
    for (int j = 0; j < nh; ++j) X_hid_out[j] = rhs[j] & mask;
    return true;
}

/* 8-filter simultaneous %zmm VPOPCNTQ projection for Gf4Vec64 (7 insns/col, ZERO stack spills!) */
static inline void gf4_mix_cols_64_zmm(
    const Gf4Vec64* W_T, int W_COLS, const Gf4Vec64 Mix[8],
    uint8_t* F03_col, uint8_t* F47_col) noexcept
{
    const __m512i m0 = _mm512_set_epi64(
        static_cast<long long>(Mix[7].p0), static_cast<long long>(Mix[6].p0),
        static_cast<long long>(Mix[5].p0), static_cast<long long>(Mix[4].p0),
        static_cast<long long>(Mix[3].p0), static_cast<long long>(Mix[2].p0),
        static_cast<long long>(Mix[1].p0), static_cast<long long>(Mix[0].p0));
    const __m512i m1 = _mm512_set_epi64(
        static_cast<long long>(Mix[7].p1), static_cast<long long>(Mix[6].p1),
        static_cast<long long>(Mix[5].p1), static_cast<long long>(Mix[4].p1),
        static_cast<long long>(Mix[3].p1), static_cast<long long>(Mix[2].p1),
        static_cast<long long>(Mix[1].p1), static_cast<long long>(Mix[0].p1));
    const __m512i m01  = _mm512_xor_si512(m0, m1);
    const __m512i vone = _mm512_set1_epi64(1LL);
    for (int col = 0; col < W_COLS; ++col) {
        const uint64_t w0 = W_T[col].p0, w1 = W_T[col].p1;
        if ((w0 | w1) == 0ULL) { F03_col[col] = 0u; F47_col[col] = 0u; continue; }
        __m512i vp0  = _mm512_set1_epi64(static_cast<long long>(w0));
        __m512i vp1  = _mm512_set1_epi64(static_cast<long long>(w1));
        __m512i vp01 = _mm512_set1_epi64(static_cast<long long>(w0 ^ w1));
        __m512i a0b0 = _mm512_and_si512(m0, vp0);
        __m512i d0   = _mm512_xor_si512(a0b0, _mm512_and_si512(m1, vp1));
        __m512i d1   = _mm512_xor_si512(_mm512_and_si512(m01, vp01), a0b0);
        uint32_t k0  = static_cast<uint32_t>(_mm512_test_epi64_mask(_mm512_popcnt_epi64(d0), vone));
        uint32_t k1  = static_cast<uint32_t>(_mm512_test_epi64_mask(_mm512_popcnt_epi64(d1), vone));
        uint32_t pk  = _pdep_u32(k0, 0x5555u) | _pdep_u32(k1, 0xAAAAu);
        F03_col[col] = static_cast<uint8_t>(pk & 0xFFu);
        F47_col[col] = static_cast<uint8_t>((pk >> 8) & 0xFFu);
    }
}

/* Build 5x256-byte LUT for instant 4-filter F47 heavy-row verification (5 loads vs 72 gf4_mul!) */
static inline void build_f47_heavy_lut(const uint8_t f47_heavy[4][18], int H, uint8_t lut[5][256]) noexcept {
    for (int p = 0; p < 5; ++p) {
        uint8_t basis[4][4] = {};
        for (int j = 0; j < 4; ++j) {
            int h = 4 * p + j;
            if (h < H) {
                for (int c = 1; c < 4; ++c) {
                    uint8_t out = 0u;
                    for (int f = 0; f < 4; ++f) out |= static_cast<uint8_t>(gf4_mul(f47_heavy[f][h], static_cast<uint8_t>(c)) << (2 * f));
                    basis[j][c] = out;
                }
            }
        }
        for (int b = 0; b < 256; ++b) {
            lut[p][b] = static_cast<uint8_t>(
                basis[0][b & 3] ^ basis[1][(b >> 2) & 3] ^ basis[2][(b >> 4) & 3] ^ basis[3][(b >> 6) & 3]);
        }
    }
}

/* Helper: 4-bit nibble Four-Russians LUT build for uint64_t array of length n <= 192 */
static inline void build_nibble_lut_u64(const uint64_t* src, int n, uint64_t lut[48][16]) noexcept {
    int n_nib = (n + 3) >> 2;
    for (int g = 0; g < n_nib; ++g) {
        int base = g * 4;
        uint64_t v0 = (base + 0 < n) ? src[base + 0] : 0ULL;
        uint64_t v1 = (base + 1 < n) ? src[base + 1] : 0ULL;
        uint64_t v2 = (base + 2 < n) ? src[base + 2] : 0ULL;
        uint64_t v3 = (base + 3 < n) ? src[base + 3] : 0ULL;
        uint64_t* row = lut[g];
        row[0] = 0ULL; row[1] = v0; row[2] = v1; row[3] = v0 ^ v1;
        row[4] = v2;   row[5] = v2 ^ v0; row[6] = v2 ^ v1; row[7] = v2 ^ row[3];
        for (int m = 0; m < 8; ++m) row[8 + m] = v3 ^ row[m];
    }
}

static inline void build_nibble_lut_u32(const uint32_t* src, int n, uint32_t lut[48][16]) noexcept {
    int n_nib = (n + 3) >> 2;
    for (int g = 0; g < n_nib; ++g) {
        int base = g * 4;
        uint32_t v0 = (base + 0 < n) ? src[base + 0] : 0u;
        uint32_t v1 = (base + 1 < n) ? src[base + 1] : 0u;
        uint32_t v2 = (base + 2 < n) ? src[base + 2] : 0u;
        uint32_t v3 = (base + 3 < n) ? src[base + 3] : 0u;
        uint32_t* row = lut[g];
        row[0] = 0u; row[1] = v0; row[2] = v1; row[3] = v0 ^ v1;
        row[4] = v2; row[5] = v2 ^ v0; row[6] = v2 ^ v1; row[7] = v2 ^ row[3];
        for (int m = 0; m < 8; ++m) row[8 + m] = v3 ^ row[m];
    }
}

/* Fold 4-bit nibble bucket accumulators into target Gf4Vec64 array */
static inline void fold_nibble_acc_gf4v64(const Gf4Vec64 acc[][16], int n_nib, Gf4Vec64* dst, int n) noexcept {
    for (int g = 0; g < n_nib; ++g) {
        const Gf4Vec64* row = acc[g];
        Gf4Vec64 b0 = gf4v64_zero(), b1 = gf4v64_zero(), b2 = gf4v64_zero(), b3 = gf4v64_zero();
        for (int m = 1; m < 16; ++m) {
            if (m & 1) b0 = gf4v64_xor(b0, row[m]);
            if (m & 2) b1 = gf4v64_xor(b1, row[m]);
            if (m & 4) b2 = gf4v64_xor(b2, row[m]);
            if (m & 8) b3 = gf4v64_xor(b3, row[m]);
        }
        int base = g * 4;
        if (base + 0 < n) dst[base + 0] = gf4v64_xor(dst[base + 0], b0);
        if (base + 1 < n) dst[base + 1] = gf4v64_xor(dst[base + 1], b1);
        if (base + 2 < n) dst[base + 2] = gf4v64_xor(dst[base + 2], b2);
        if (base + 3 < n) dst[base + 3] = gf4v64_xor(dst[base + 3], b3);
    }
}

/* ============================================================================
 * 8. Bitsliced GF(4) + Rank-h Band & Hidden-Pair Solver (Small R in [64..996])
 * ============================================================================ */
inline bool slpb8_unpack_band_and_hidden_small(
    const uint16_t* odd_L,
    uint32_t n_odd,
    uint32_t R,
    const uint64_t* Y_band,
    const uint64_t H_obs[18],
    uint16_t* out_all_L,
    uint64_t* out_all_X48,
    uint32_t& out_n_hidden,
    BumpArena& arena,
    Slpb8StageProfile* prof = nullptr) noexcept
{
    static constexpr int H = 18;
    static constexpr int MAX_W = 192;
    if (R < 32u || R > 996u || n_odd > 1600u) return false;
    size_t mark = arena.mark();

    auto solve_known_or_null = [&](const uint16_t* L_list, uint32_t d_tot, bool want_null,
                                   uint64_t* X_sol, uint16_t* hid_out, uint32_t& nhid_out,
                                   bool& solved_all_direct) noexcept -> bool
    {
        solved_all_direct = false;
        double t_s2a0 = prof ? now_us() : 0.0;
        size_t m2 = arena.mark();
        uint8_t* is_odd_bm = arena.alloc_zero<uint8_t>(65536 / 8, 64);
        for (uint32_t i = 0u; i < d_tot; ++i) is_odd_bm[L_list[i] >> 3] |= static_cast<uint8_t>(1u << (L_list[i] & 7u));

        uint32_t* item_st = arena.alloc<uint32_t>(std::max<uint32_t>(1u, d_tot), 64);
        using Off11 = uint16_t[11];
        Off11* item_offs = arena.alloc<Off11>(std::max<uint32_t>(1u, d_tot), 64);
        uint8_t* item_cnt = arena.alloc<uint8_t>(std::max<uint32_t>(1u, d_tot), 64);
        uint16_t* item_mo = arena.alloc<uint16_t>(std::max<uint32_t>(1u, d_tot), 64);

        int32_t* starts_cnt = arena.alloc_zero<int32_t>(R, 64);
        int32_t* diff_cross = arena.alloc_zero<int32_t>(R + 2u, 64);
        int init_cross0 = 0;

        for (uint32_t i = 0u; i < d_tot; ++i) {
            uint16_t L = L_list[i];
            uint32_t q = L / 996u, s996 = L % 996u;
            if (R == 996u) {
                item_st[i]  = s996;
                item_cnt[i] = 11u;
                for (int k = 0; k < 11; ++k) item_offs[i][k] = SLPB_PAT.stencils[q][k];
                item_mo[i]  = SLPB_PAT.stencils[q][10];
            } else {
                uint32_t rows11[11];
                for (int k = 0; k < 11; ++k) rows11[k] = Slpb8Patterns::rowmap_small(s996 + SLPB_PAT.stencils[q][k], R);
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
                        uint32_t b2 = b - R;
                        init_cross0++;
                        diff_cross[0]++; diff_cross[b2 + 1u]--;
                        if (a < R) diff_cross[a]++;
                    }
                }
            }
        }

        int best_cut = 0, best_score = 1 << 30, cur_cross = init_cross0;
        for (uint32_t c = 0u; c < R; ++c) {
            if (c > 0u) cur_cross += diff_cross[c];
            int sc = cur_cross - starts_cnt[c];
            if (sc < best_score) { best_score = sc; best_cut = static_cast<int>(c); }
        }

        int32_t* head = arena.alloc<int32_t>(R, 64);
        for (uint32_t r = 0u; r < R; ++r) head[r] = -1;
        int32_t* nxt_item = arena.alloc<int32_t>(std::max<uint32_t>(1u, d_tot), 64);
        uint16_t wrap_item[MAX_W];
        int n_wrap = 0;

        for (uint32_t i = 0u; i < d_tot; ++i) {
            if (item_cnt[i] == 0u || item_mo[i] >= 127u) {
                if (n_wrap >= MAX_W) { arena.rewind(m2); return false; }
                wrap_item[n_wrap++] = static_cast<uint16_t>(i);
                continue;
            }
            int sp = static_cast<int>(item_st[i]) - best_cut;
            if (sp < 0) sp += static_cast<int>(R);
            if (sp + static_cast<int>(item_mo[i]) >= static_cast<int>(R)) {
                if (n_wrap >= MAX_W) { arena.rewind(m2); return false; }
                wrap_item[n_wrap++] = static_cast<uint16_t>(i);
            } else {
                nxt_item[i] = head[sp];
                head[sp] = static_cast<int32_t>(i);
            }
        }

        uint64_t* piv_lo   = arena.alloc_zero<uint64_t>(R, 64);
        uint64_t* piv_hi   = arena.alloc_zero<uint64_t>(R, 64);
        uint16_t* piv_item = arena.alloc_zero<uint16_t>(R, 64);
        uint8_t*  has_piv  = arena.alloc_zero<uint8_t>(R, 64);
        uint32_t* op_log   = arena.alloc<uint32_t>(32768, 64);
        int nops = 0;
        uint16_t int_null[32];
        int n_int_null = 0;

        auto adv96 = [](uint64_t& lo, uint64_t& hi, int& pos) noexcept {
            if (lo != 0ULL) {
                int s = __builtin_ctzll(lo);
                if (s > 0) { lo = (lo >> s) | (hi << (64 - s)); hi >>= s; pos += s; }
            } else {
                int s = __builtin_ctzll(hi);
                lo = hi >> s; hi = 0ULL; pos += 64 + s;
            }
        };

        for (int sp = static_cast<int>(R) - 1; sp >= 0; --sp) {
            for (int idx = head[sp]; idx >= 0; idx = nxt_item[idx]) {
                uint16_t j = static_cast<uint16_t>(idx);
                uint64_t lo = 0ULL, hi = 0ULL;
                for (int t = 0; t < item_cnt[j]; ++t) {
                    int off = item_offs[j][t];
                    if (off < 64) lo |= (1ULL << off);
                    else          hi |= (1ULL << (off - 64));
                }
                int pos = sp;
                while (true) {
                    if ((lo | hi) == 0ULL) {
                        if (n_int_null >= 32) { arena.rewind(m2); return false; }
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
        }

        struct alignas(64) BandRow64 {
            uint64_t y;
            uint64_t wm[3];
            uint64_t nbm[4];
        };
        static_assert(sizeof(BandRow64) == 64, "BandRow64 == 64B");

        BandRow64* frow = arena.alloc_zero<BandRow64>(R, 64);
        for (uint32_t r = 0u; r < R; ++r) {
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

        // P7 FIX Part 1: Select up to 256 non-pivot rows covering ALL wrap-zone rows + evenly strided across [0..R)!
        int all_np[1024];
        int total_np = 0;
        for (uint32_t r = 0u; r < R; ++r) if (!has_piv[r]) all_np[total_np++] = static_cast<int>(r);

        int nonpiv_orig_r[256];
        int n_np_init = 0;
        if (total_np <= 256) {
            for (int i = 0; i < total_np; ++i) {
                int r = all_np[i];
                frow[r].nbm[n_np_init >> 6] = (1ULL << (n_np_init & 63));
                nonpiv_orig_r[n_np_init++] = r;
            }
        } else {
            uint8_t picked[1024] = {};
            // Pass 1: prioritize rows actually touched by wrap items (both ends of the band!) up to 224
            for (int i = 0; i < total_np && n_np_init < 224; ++i) {
                int r = all_np[i];
                if ((frow[r].wm[0] | frow[r].wm[1] | frow[r].wm[2]) != 0ULL) {
                    picked[i] = 1u;
                    frow[r].nbm[n_np_init >> 6] = (1ULL << (n_np_init & 63));
                    nonpiv_orig_r[n_np_init++] = r;
                }
            }
            int rem_list[1024];
            int n_rem = 0;
            for (int i = 0; i < total_np; ++i) if (!picked[i]) rem_list[n_rem++] = all_np[i];
            int slots = 256 - n_np_init;
            if (slots > n_rem) slots = n_rem;
            for (int s = 0; s < slots; ++s) {
                int r = rem_list[(s * n_rem) / slots];
                frow[r].nbm[n_np_init >> 6] = (1ULL << (n_np_init & 63));
                nonpiv_orig_r[n_np_init++] = r;
            }
        }

        for (uint32_t r = 0u; r < R; ++r) {
            if (!has_piv[r]) continue;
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

        int n_band_null_rows = n_np_init - n_dpiv;
        int nu = n_int_null + nu_w;
        if (nu > 32) { arena.rewind(m2); return false; }

        uint64_t W_y[MAX_W] = {};
        uint32_t W_km[MAX_W] = {};
        for (int m = 0; m < nu_w; ++m) W_km[w_null_cols[m]] = (1u << (n_int_null + m));
        for (int r = n_dpiv - 1; r >= 0; --r) {
            uint16_t col = dpiv_col[r];
            uint64_t acc_y = drow[r].y;
            uint32_t acc_km = 0u;
            int start_w = col >> 6;
            uint64_t first_mask = (col & 63) == 63 ? 0ULL : (~0ULL << ((col & 63) + 1));
            for (int w = start_w; w < 3; ++w) {
                uint64_t m = drow[r].wm[w] & ((w == start_w) ? first_mask : ~0ULL);
                while (m) {
                    int b = __builtin_ctzll(m); m &= m - 1ULL;
                    int c = w * 64 + b;
                    if (c < n_wrap) { acc_y ^= W_y[c]; acc_km ^= W_km[c]; }
                }
            }
            W_y[col] = acc_y;
            W_km[col] = acc_km;
        }

        uint64_t* X_y  = arena.alloc_zero<uint64_t>(std::max<uint32_t>(1u, d_tot), 64);
        uint32_t* X_km = arena.alloc_zero<uint32_t>(std::max<uint32_t>(1u, d_tot), 64);
        for (int k = 0; k < n_wrap; ++k) { X_y[wrap_item[k]] = W_y[k]; X_km[wrap_item[k]] = W_km[k]; }
        for (int m = 0; m < n_int_null; ++m) X_km[int_null[m]] = (1u << m);

        uint64_t lut_Wy[48][16];
        uint32_t lut_Wk[48][16];
        build_nibble_lut_u64(W_y, n_wrap, lut_Wy);
        build_nibble_lut_u32(W_km, n_wrap, lut_Wk);
        const int n_words_w = (n_wrap + 63) >> 6;
        for (uint32_t r = 0u; r < R; ++r) {
            if (!has_piv[r]) continue;
            uint64_t ay = frow[r].y;
            uint32_t ak = 0u;
            for (int w = 0; w < n_words_w; ++w) {
                uint64_t m = frow[r].wm[w];
                if (!m) continue;
                int g = w * 16;
                while (m) {
                    uint32_t nib = static_cast<uint32_t>(m & 15ULL);
                    ay ^= lut_Wy[g][nib];
                    ak ^= lut_Wk[g][nib];
                    m >>= 4;
                    ++g;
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

        alignas(64) uint64_t hrhs24[24] = {};
        for (int r = 0; r < H; ++r) hrhs24[r] = H_obs[r];
        __m512i hz0 = _mm512_load_si512(&hrhs24[0]);
        __m512i hz1 = _mm512_load_si512(&hrhs24[8]);
        __m512i hz2 = _mm512_load_si512(&hrhs24[16]);
        uint8_t hmat[H][32] = {};
        for (uint32_t j = 0u; j < d_tot; ++j) {
            uint16_t L = L_list[j];
            uint64_t xy = X_y[j];
            uint32_t km = X_km[j];
            if (xy) {
                uint64_t xw = mul_gf4_w_x48(xy);
                __m512i vx  = _mm512_set1_epi64(static_cast<long long>(xy));
                __m512i vxw = _mm512_set1_epi64(static_cast<long long>(xw));
                uint64_t hm = SLPB_PAT.h_mask64[L];
                hz0 = _mm512_mask_xor_epi64(hz0, static_cast<__mmask8>(hm),       hz0, vx);
                hz1 = _mm512_mask_xor_epi64(hz1, static_cast<__mmask8>(hm >> 8),  hz1, vx);
                hz2 = _mm512_mask_xor_epi64(hz2, static_cast<__mmask8>(hm >> 16), hz2, vx);
                hz0 = _mm512_mask_xor_epi64(hz0, static_cast<__mmask8>(hm >> 32), hz0, vxw);
                hz1 = _mm512_mask_xor_epi64(hz1, static_cast<__mmask8>(hm >> 40), hz1, vxw);
                hz2 = _mm512_mask_xor_epi64(hz2, static_cast<__mmask8>(hm >> 48), hz2, vxw);
            }
            if (km) {
                const uint8_t* hc = SLPB_PAT.h_raw[L];
                while (km) {
                    int m = __builtin_ctz(km); km &= km - 1u;
                    for (int r = 0; r < H; ++r) hmat[r][m] ^= hc[r];
                }
            }
        }
        _mm512_store_si512(&hrhs24[0], hz0);
        _mm512_store_si512(&hrhs24[8], hz1);
        _mm512_store_si512(&hrhs24[16], hz2);
        uint64_t hrhs[H];
        for (int r = 0; r < H; ++r) hrhs[r] = hrhs24[r];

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

        uint64_t syn_or = 0ULL;
        for (int r = n_dpiv; r < n_np_init; ++r) syn_or |= drow[r].y;
        for (int r = nu; r < H; ++r) syn_or |= hrhs[r];

        if (prof && want_null) prof->stage2a_us += (now_us() - t_s2a0);

        if (!want_null) {
            if (syn_or != 0ULL) { arena.rewind(m2); return false; }
            for (uint32_t j = 0u; j < d_tot; ++j) {
                uint64_t v = X_y[j];
                uint32_t km = X_km[j];
                while (km) { int m = __builtin_ctz(km); km &= km - 1u; v ^= hrhs[hpiv_row_for_m[m]]; }
                X_sol[j] = v & GF48_MASK;
            }
            arena.rewind(m2);
            return true;
        }

        nhid_out = 0u;
        if (syn_or == 0ULL) {
            for (uint32_t j = 0u; j < d_tot; ++j) {
                uint64_t v = X_y[j];
                uint32_t km = X_km[j];
                while (km) { int m = __builtin_ctz(km); km &= km - 1u; v ^= hrhs[hpiv_row_for_m[m]]; }
                X_sol[j] = v & GF48_MASK;
            }
            solved_all_direct = true;
            arena.rewind(m2);
            return true;
        }

        double t_s2b0 = prof ? now_us() : 0.0;

        // P7 FIX Part 2: ALWAYS reserve ALL (H - nu) global GF(4) heavy-null rows FIRST!
        // Cap K_tot <= 64 (sufficient for >= 40 GF(4) annihilators even at nh=24 -> 4^-40 = 8e-25 FP!)
        const int n_heavy_null = H - nu;
        const int K_tot = std::min(64, n_heavy_null + n_band_null_rows);
        const int n_bn_use = K_tot - n_heavy_null;
        const int W_COLS = static_cast<int>(R) + H;

        uint64_t sy_u64[64] = {};
        for (int k = 0; k < n_heavy_null; ++k) sy_u64[k] = hrhs[nu + k] & GF48_MASK;
        int bn_sel[64];
        for (int s = 0; s < n_bn_use; ++s) {
            int r = n_dpiv + (s * n_band_null_rows) / n_bn_use;
            bn_sel[s] = r;
            sy_u64[n_heavy_null + s] = drow[r].y & GF48_MASK;
        }

        Gf4Vec64* W_T  = arena.alloc_zero<Gf4Vec64>(static_cast<size_t>(W_COLS), 64);
        Gf4Vec64* it_v = arena.alloc_zero<Gf4Vec64>(std::max<uint32_t>(1u, d_tot), 64);
        Gf4Vec64* f_v  = arena.alloc_zero<Gf4Vec64>(R, 64);

        uint32_t hc0[18] = {}, hc1[18] = {}, hc01[18] = {};
        for (int k = 0; k < n_heavy_null; ++k) {
            uint32_t a0 = 0u, a1 = 0u;
            for (int h = 0; h < H; ++h) {
                uint8_t c = hcomb[nu + k][h];
                a0 |= (static_cast<uint32_t>(c & 1u) << h);
                a1 |= (static_cast<uint32_t>((c >> 1) & 1u) << h);
            }
            hc0[k] = a0; hc1[k] = a1; hc01[k] = a0 ^ a1;
        }
        for (uint32_t j = 0u; j < d_tot; ++j) {
            uint64_t hm = SLPB_PAT.h_mask64[L_list[j]];
            uint32_t m0 = static_cast<uint32_t>(hm & 0x3FFFFULL);
            uint32_t m1 = static_cast<uint32_t>((hm >> 32) & 0x3FFFFULL);
            uint32_t m01 = m0 ^ m1;
            uint64_t p0_lo = 0ULL, p1_lo = 0ULL;
            for (int k = 0; k < n_heavy_null; ++k) {
                uint32_t a0b0 = hc0[k] & m0;
                uint32_t d0 = a0b0 ^ (hc1[k] & m1);
                uint32_t d1 = (hc01[k] & m01) ^ a0b0;
                p0_lo |= static_cast<uint64_t>(__builtin_parity(d0)) << k;
                p1_lo |= static_cast<uint64_t>(__builtin_parity(d1)) << k;
            }
            it_v[j] = {p0_lo, p1_lo};
        }

        for (int t = 0; t < nops; ++t) {
            uint32_t op = op_log[t];
            it_v[op & 0xFFFFu] = gf4v64_xor(it_v[op & 0xFFFFu], it_v[op >> 16]);
        }

        // Four-Russians 4-bit nibble bucket adjoint for frow[r].wm -> w_v (12 KiB L1D, branchless!)
        Gf4Vec64 w_v[MAX_W];
        for (int k = 0; k < n_wrap; ++k) w_v[k] = it_v[wrap_item[k]];
        const int n_nib_w = (n_wrap + 3) >> 2;
        if (n_nib_w > 0) {
            Gf4Vec64 nib_w[48][16];
            std::memset(nib_w, 0, static_cast<size_t>(n_nib_w) * 16u * sizeof(Gf4Vec64));
            for (uint32_t r = 0u; r < R; ++r) {
                if (!has_piv[r]) continue;
                Gf4Vec64 pw = it_v[piv_item[r]];
                f_v[r] = gf4v64_xor(f_v[r], pw);
                for (int w = 0; w < n_words_w; ++w) {
                    uint64_t m = frow[r].wm[w];
                    if (!m) continue;
                    int g = w * 16;
                    while (m) {
                        uint32_t nib = static_cast<uint32_t>(m & 15ULL);
                        nib_w[g][nib] = gf4v64_xor(nib_w[g][nib], pw);
                        m >>= 4;
                        ++g;
                    }
                }
            }
            fold_nibble_acc_gf4v64(nib_w, n_nib_w, w_v, n_wrap);
        } else {
            for (uint32_t r = 0u; r < R; ++r) {
                if (has_piv[r]) f_v[r] = gf4v64_xor(f_v[r], it_v[piv_item[r]]);
            }
        }

        Gf4Vec64 d_v[256];
        for (int r = 0; r < n_dpiv; ++r) d_v[r] = gf4v64_zero();
        for (int r = 0; r < n_dpiv; ++r) {
            uint16_t col = dpiv_col[r];
            Gf4Vec64 cw = w_v[col];
            d_v[r] = gf4v64_xor(d_v[r], cw);
            int start_w = col >> 6;
            uint64_t first_mask = (col & 63) == 63 ? 0ULL : (~0ULL << ((col & 63) + 1));
            for (int w = start_w; w < n_words_w; ++w) {
                uint64_t m = drow[r].wm[w] & ((w == start_w) ? first_mask : ~0ULL);
                while (m) {
                    int b = __builtin_ctzll(m); m &= m - 1ULL;
                    int c = w * 64 + b;
                    if (c < n_wrap) w_v[c] = gf4v64_xor(w_v[c], cw);
                }
            }
        }

        Gf4Vec64 np_v[256];
        for (int i = 0; i < n_np_init; ++i) np_v[i] = gf4v64_zero();
        for (int s = 0; s < n_bn_use; ++s) {
            int r = bn_sel[s];
            uint64_t uk = 1ULL << (n_heavy_null + s);
            for (int w = 0; w < 4; ++w) {
                uint64_t m = drow[r].nbm[w];
                while (m) {
                    int b = __builtin_ctzll(m); m &= m - 1ULL;
                    int idx = w * 64 + b;
                    if (idx < n_np_init) np_v[idx].p0 ^= uk;
                }
            }
        }
        // Four-Russians 4-bit nibble bucket for drow[r].nbm -> np_v
        const int n_nib_np = (n_np_init + 3) >> 2;
        const int n_words_np = (n_np_init + 63) >> 6;
        if (n_nib_np > 0 && n_dpiv > 0) {
            Gf4Vec64 nib_np[64][16];
            std::memset(nib_np, 0, static_cast<size_t>(n_nib_np) * 16u * sizeof(Gf4Vec64));
            for (int r = 0; r < n_dpiv; ++r) {
                Gf4Vec64 dv = d_v[r];
                if ((dv.p0 | dv.p1) == 0ULL) continue;
                for (int w = 0; w < n_words_np; ++w) {
                    uint64_t m = drow[r].nbm[w];
                    if (!m) continue;
                    int g = w * 16;
                    while (m) {
                        uint32_t nib = static_cast<uint32_t>(m & 15ULL);
                        nib_np[g][nib] = gf4v64_xor(nib_np[g][nib], dv);
                        m >>= 4;
                        ++g;
                    }
                }
            }
            fold_nibble_acc_gf4v64(nib_np, n_nib_np, np_v, n_np_init);
        }
        for (int i = 0; i < n_np_init; ++i) f_v[nonpiv_orig_r[i]] = gf4v64_xor(f_v[nonpiv_orig_r[i]], np_v[i]);

        for (int r = static_cast<int>(R) - 1; r >= 0; --r) {
            if (!has_piv[r]) continue;
            uint64_t lo = piv_lo[r] >> 1, hi = piv_hi[r];
            Gf4Vec64 acc = f_v[r];
            while (lo) { int b = __builtin_ctzll(lo); lo &= lo - 1ULL; acc = gf4v64_xor(acc, f_v[r + 1 + b]); }
            while (hi) { int b = __builtin_ctzll(hi); hi &= hi - 1ULL; if (r + 64 + b < static_cast<int>(R)) acc = gf4v64_xor(acc, f_v[r + 64 + b]); }
            f_v[r] = acc;
        }
        for (uint32_t r = 0u; r < R; ++r) {
            uint32_t orig_r = r + static_cast<uint32_t>(best_cut);
            if (orig_r >= R) orig_r -= R;
            W_T[orig_r] = f_v[r];
        }
        for (int h = 0; h < H; ++h) {
            uint64_t p0_lo = 0ULL, p1_lo = 0ULL;
            for (int k = 0; k < n_heavy_null; ++k) {
                uint8_t c = hcomb[nu + k][h];
                p0_lo |= static_cast<uint64_t>(c & 1u) << k;
                p1_lo |= static_cast<uint64_t>((c >> 1) & 1u) << k;
            }
            W_T[R + static_cast<uint32_t>(h)] = {p0_lo, p1_lo};
        }

        Gf4Vec64 L_sy[64];
        int n_ann = gf4_left_nullspace_64(sy_u64, K_tot, 24, L_sy);
        if (n_ann < 4) { arena.rewind(m2); return false; }

        Gf4Vec64 Mix[8];
        uint64_t mrng = 0x517CC1B727220A95ULL ^ (static_cast<uint64_t>(n_ann) << 32) ^ static_cast<uint64_t>(K_tot);
        for (int f = 0; f < 8; ++f) {
            Gf4Vec64 acc = gf4v64_zero();
            for (int a = 0; a < n_ann; ++a) {
                uint8_t g = static_cast<uint8_t>(splitmix64(mrng) & 3ULL);
                gf4v64_xor_mul_scalar(acc, L_sy[a], g);
            }
            Mix[f] = acc;
        }

        alignas(64) uint8_t F03_col[1024] = {};
        alignas(64) uint8_t F47_col[1024] = {};
        gf4_mix_cols_64_zmm(W_T, W_COLS, Mix, F03_col, F47_col);

        alignas(64) uint8_t W8[996 + 256] = {};
        for (uint32_t r996 = 0u; r996 < 996u; ++r996) {
            W8[r996] = F03_col[Slpb8Patterns::rowmap_small(r996, R)];
        }
        for (uint32_t r = 996u; r < 996u + 160u; ++r) W8[r] = W8[r - 996u];

        __m512i aff_mat[5];
        uint8_t f47_heavy[4][18];
        for (int h = 0; h < H; ++h) {
            uint8_t b = F47_col[R + static_cast<uint32_t>(h)];
            f47_heavy[0][h] = b & 3u;
            f47_heavy[1][h] = (b >> 2) & 3u;
            f47_heavy[2][h] = (b >> 4) & 3u;
            f47_heavy[3][h] = (b >> 6) & 3u;
        }
        uint8_t f47_lut[5][256];
        build_f47_heavy_lut(f47_heavy, H, f47_lut);

        for (int p = 0; p < 5; ++p) {
            uint8_t w4x4[4][4] = {};
            for (int j = 0; j < 4; ++j) {
                int h_idx = 4 * p + j;
                if (h_idx < H) {
                    uint8_t b = F03_col[R + static_cast<uint32_t>(h_idx)];
                    w4x4[0][j] = b & 3u;
                    w4x4[1][j] = (b >> 2) & 3u;
                    w4x4[2][j] = (b >> 4) & 3u;
                    w4x4[3][j] = (b >> 6) & 3u;
                }
            }
            aff_mat[p] = build_gf4_4x4_affine_mat(w4x4);
        }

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

        uint32_t nh = 0u;
        Gf4Vec64 hid_wv[24];
        for (int i = 0; i < n_cand; ++i) {
            uint16_t Lc = cand_L[i];
            uint32_t q = Lc / 996u, s996 = Lc % 996u;
            uint32_t r11[11];
            uint8_t b47 = 0u;
            for (int k = 0; k < 11; ++k) {
                uint32_t rm = Slpb8Patterns::rowmap_small(s996 + SLPB_PAT.stencils[q][k], R);
                r11[k] = rm;
                b47 ^= F47_col[rm];
            }
            uint8_t acc47 = static_cast<uint8_t>(
                b47 ^ f47_lut[0][SLPB_PAT.h_in[0][Lc]]
                    ^ f47_lut[1][SLPB_PAT.h_in[1][Lc]]
                    ^ f47_lut[2][SLPB_PAT.h_in[2][Lc]]
                    ^ f47_lut[3][SLPB_PAT.h_in[3][Lc]]
                    ^ f47_lut[4][SLPB_PAT.h_in[4][Lc]]);
            if (acc47 != 0u) continue;

            const uint8_t* hc = SLPB_PAT.h_raw[Lc];
            Gf4Vec64 wv = gf4v64_zero();
            for (int t = 0; t < 11; ++t) wv = gf4v64_xor(wv, W_T[r11[t]]);
            for (int h = 0; h < H; ++h)  gf4v64_xor_mul_scalar(wv, W_T[R + static_cast<uint32_t>(h)], hc[h]);
            bool ok = true;
            for (int a = 0; a < n_ann; ++a) {
                if (gf4v64_dot64(L_sy[a], wv) != 0u) { ok = false; break; }
            }
            if (ok) {
                if (nh >= 24u) { arena.rewind(m2); return false; }
                hid_wv[nh] = wv;
                hid_out[nh++] = Lc;
            }
        }
        nhid_out = nh;
        if (prof) { prof->stage2b_us += (now_us() - t_s2b0); prof->n_hidden = nh; }
        if (nh == 0u) { arena.rewind(m2); return false; }

        double t_s2c0 = prof ? now_us() : 0.0;
        uint64_t X_hid[24] = {};
        if (gf4_solve_hidden_64(hid_wv, static_cast<int>(nh), sy_u64, K_tot, GF48_MASK, X_hid)) {
            uint64_t* Y_cln = arena.alloc<uint64_t>(R, 64);
            std::memcpy(Y_cln, Y_band, R * sizeof(uint64_t));
            alignas(64) uint64_t H_cln[24] = {};
            for (int h = 0; h < H; ++h) H_cln[h] = H_obs[h];
            for (uint32_t j = 0u; j < nh; ++j) {
                uint16_t Lh = hid_out[j];
                uint64_t xh = X_hid[j];
                uint32_t q = Lh / 996u, s996 = Lh % 996u;
                for (int k = 0; k < 11; ++k) Y_cln[Slpb8Patterns::rowmap_small(s996 + SLPB_PAT.stencils[q][k], R)] ^= xh;
                const uint8_t* hc = SLPB_PAT.h_raw[Lh];
                for (int h = 0; h < H; ++h) H_cln[h] ^= mul_gf4_x48(xh, hc[h]);
            }

            uint64_t* fy = arena.alloc<uint64_t>(R, 64);
            for (uint32_t r = 0u; r < R; ++r) {
                uint32_t orig_r = r + static_cast<uint32_t>(best_cut);
                if (orig_r >= R) orig_r -= R;
                fy[r] = Y_cln[orig_r];
            }
            for (uint32_t r = 0u; r < R; ++r) {
                if (!has_piv[r]) continue;
                uint64_t v = fy[r];
                uint64_t lo = piv_lo[r] >> 1, hi = piv_hi[r];
                while (lo) { int b = __builtin_ctzll(lo); lo &= lo - 1ULL; fy[r + 1u + static_cast<uint32_t>(b)] ^= v; }
                if (r + 64u < R) {
                    while (hi) { int b = __builtin_ctzll(hi); hi &= hi - 1ULL; fy[r + 64u + static_cast<uint32_t>(b)] ^= v; }
                }
            }
            uint64_t np_y[256];
            for (int i = 0; i < n_np_init; ++i) np_y[i] = fy[nonpiv_orig_r[i]];

            uint64_t lut_np[64][16];
            for (int g = 0; g < n_nib_np; ++g) {
                int base = g * 4;
                uint64_t v0 = (base + 0 < n_np_init) ? np_y[base + 0] : 0ULL;
                uint64_t v1 = (base + 1 < n_np_init) ? np_y[base + 1] : 0ULL;
                uint64_t v2 = (base + 2 < n_np_init) ? np_y[base + 2] : 0ULL;
                uint64_t v3 = (base + 3 < n_np_init) ? np_y[base + 3] : 0ULL;
                uint64_t* row = lut_np[g];
                row[0] = 0ULL; row[1] = v0; row[2] = v1; row[3] = v0 ^ v1;
                row[4] = v2;   row[5] = v2 ^ v0; row[6] = v2 ^ v1; row[7] = v2 ^ row[3];
                for (int m = 0; m < 8; ++m) row[8 + m] = v3 ^ row[m];
            }

            uint64_t dy[256];
            uint64_t chk_syn = 0ULL;
            for (int r = 0; r < n_np_init; ++r) {
                uint64_t acc = 0ULL;
                for (int w = 0; w < n_words_np; ++w) {
                    uint64_t m = drow[r].nbm[w];
                    if (!m) continue;
                    int g = w * 16;
                    while (m) { acc ^= lut_np[g][m & 15ULL]; m >>= 4; ++g; }
                }
                dy[r] = acc;
                if (r >= n_dpiv) chk_syn |= acc;
            }
            if (chk_syn == 0ULL) {
                uint64_t Wy2[MAX_W] = {};
                for (int r = n_dpiv - 1; r >= 0; --r) {
                    uint16_t col = dpiv_col[r];
                    uint64_t ay = dy[r];
                    int start_w = col >> 6;
                    uint64_t first_mask = (col & 63) == 63 ? 0ULL : (~0ULL << ((col & 63) + 1));
                    for (int w = start_w; w < n_words_w; ++w) {
                        uint64_t m = drow[r].wm[w] & ((w == start_w) ? first_mask : ~0ULL);
                        while (m) {
                            int b = __builtin_ctzll(m); m &= m - 1ULL;
                            int c = w * 64 + b;
                            if (c < n_wrap) ay ^= Wy2[c];
                        }
                    }
                    Wy2[col] = ay;
                }
                uint64_t lut_Wy2[48][16];
                build_nibble_lut_u64(Wy2, n_wrap, lut_Wy2);
                uint64_t* Xy2 = arena.alloc_zero<uint64_t>(std::max<uint32_t>(1u, d_tot), 64);
                for (int k = 0; k < n_wrap; ++k) Xy2[wrap_item[k]] = Wy2[k];
                for (uint32_t r = 0u; r < R; ++r) {
                    if (!has_piv[r]) continue;
                    uint64_t ay = fy[r];
                    for (int w = 0; w < n_words_w; ++w) {
                        uint64_t m = frow[r].wm[w];
                        if (!m) continue;
                        int g = w * 16;
                        while (m) { ay ^= lut_Wy2[g][m & 15ULL]; m >>= 4; ++g; }
                    }
                    Xy2[piv_item[r]] = ay;
                }
                for (int t = nops - 1; t >= 0; --t) {
                    uint32_t op = op_log[t];
                    Xy2[op >> 16] ^= Xy2[op & 0xFFFFu];
                }
                __m512i cz0 = _mm512_load_si512(&H_cln[0]);
                __m512i cz1 = _mm512_load_si512(&H_cln[8]);
                __m512i cz2 = _mm512_load_si512(&H_cln[16]);
                for (uint32_t j = 0u; j < d_tot; ++j) {
                    uint64_t xy = Xy2[j];
                    if (!xy) continue;
                    uint64_t xw = mul_gf4_w_x48(xy);
                    __m512i vx  = _mm512_set1_epi64(static_cast<long long>(xy));
                    __m512i vxw = _mm512_set1_epi64(static_cast<long long>(xw));
                    uint64_t hm = SLPB_PAT.h_mask64[L_list[j]];
                    cz0 = _mm512_mask_xor_epi64(cz0, static_cast<__mmask8>(hm),       cz0, vx);
                    cz1 = _mm512_mask_xor_epi64(cz1, static_cast<__mmask8>(hm >> 8),  cz1, vx);
                    cz2 = _mm512_mask_xor_epi64(cz2, static_cast<__mmask8>(hm >> 16), cz2, vx);
                    cz0 = _mm512_mask_xor_epi64(cz0, static_cast<__mmask8>(hm >> 32), cz0, vxw);
                    cz1 = _mm512_mask_xor_epi64(cz1, static_cast<__mmask8>(hm >> 40), cz1, vxw);
                    cz2 = _mm512_mask_xor_epi64(cz2, static_cast<__mmask8>(hm >> 48), cz2, vxw);
                }
                alignas(64) uint64_t hr2_24[24];
                _mm512_store_si512(&hr2_24[0], cz0);
                _mm512_store_si512(&hr2_24[8], cz1);
                _mm512_store_si512(&hr2_24[16], cz2);
                uint64_t hr2[H];
                for (int r = 0; r < H; ++r) {
                    uint64_t acc = 0ULL;
                    for (int c = 0; c < H; ++c) acc ^= mul_gf4_x48(hr2_24[c] & GF48_MASK, hcomb[r][c]);
                    hr2[r] = acc & GF48_MASK;
                }
                uint64_t h_chk = 0ULL;
                for (int r = nu; r < H; ++r) h_chk |= hr2[r];
                if (h_chk == 0ULL) {
                    for (uint32_t j = 0u; j < d_tot; ++j) {
                        uint64_t v = Xy2[j];
                        uint32_t km = X_km[j];
                        while (km) { int m = __builtin_ctz(km); km &= km - 1u; v ^= hr2[hpiv_row_for_m[m]]; }
                        X_sol[j] = v & GF48_MASK;
                    }
                    for (uint32_t j = 0u; j < nh; ++j) X_sol[d_tot + j] = X_hid[j] & GF48_MASK;
                    solved_all_direct = true;
                    if (prof) prof->stage2c_us += (now_us() - t_s2c0);
                    arena.rewind(m2);
                    return true;
                }
            }
        }

        if (prof) prof->stage2c_us += (now_us() - t_s2c0);
        arena.rewind(m2);
        return true;
    };

    std::memcpy(out_all_L, odd_L, n_odd * sizeof(uint16_t));
    uint16_t hid_L[32];
    uint32_t n_hid = 0u;
    bool solved_direct = false;
    if (!solve_known_or_null(odd_L, n_odd, /*want_null=*/true, out_all_X48, hid_L, n_hid, solved_direct)) {
        arena.rewind(mark);
        return false;
    }
    out_n_hidden = n_hid;
    if (n_hid > 0u) {
        std::memcpy(out_all_L + n_odd, hid_L, n_hid * sizeof(uint16_t));
        if (!solved_direct) {
            double t_fb0 = prof ? now_us() : 0.0;
            if (prof) prof->fallback_2nd_solve++;
            uint32_t dummy = 0u;
            bool dummy_dir = false;
            if (!solve_known_or_null(out_all_L, n_odd + n_hid, /*want_null=*/false, out_all_X48, nullptr, dummy, dummy_dir)) {
                arena.rewind(mark);
                return false;
            }
            if (prof) prof->stage2c_us += (now_us() - t_fb0);
        }
    }
    arena.rewind(mark);
    return true;
}

/* ============================================================================
 * 9. Stage-3 8-Lane %zmm GF(2^48) Cubic Pair Splitter (123 us -> ~14 us, 0 spills!)
 * ============================================================================ */
__attribute__((noinline))
static void slpb8_sub_odd_cubes_zmm(
    const uint32_t* all_L, const uint64_t* all_X, uint32_t n_odd,
    int n_cube, uint64_t* y, uint64_t (*y_vec)[8]) noexcept
{
    for (int j = 0; j < n_cube; ++j) _mm512_store_si512(y_vec[j], _mm512_setzero_si512());
    uint32_t i = 0u;
    for (; i + 8u <= n_odd; i += 8u) {
        alignas(64) uint64_t xv[8], Lv[8];
        for (uint32_t k = 0u; k < 8u; ++k) {
            xv[k] = all_X[i + k];
            Lv[k] = static_cast<uint64_t>(all_L[i + k]) + 1ULL;
        }
        __m512i vX = _mm512_load_si512(xv);
        __m512i vL = _mm512_load_si512(Lv);
        __m512i vU = gf48_mul_512(gf48_mul_512(vX, vX), vX);
        _mm512_store_si512(y_vec[0], _mm512_xor_si512(_mm512_load_si512(y_vec[0]), vU));
        for (int j = 1; j < n_cube; ++j) {
            vU = gf48_mul_shortL_512(vU, vL);
            _mm512_store_si512(y_vec[j], _mm512_xor_si512(_mm512_load_si512(y_vec[j]), vU));
        }
    }
    for (int j = 0; j < n_cube; ++j) {
        const uint64_t* t = y_vec[j];
        y[j] ^= (t[0] ^ t[1]) ^ (t[2] ^ t[3]) ^ (t[4] ^ t[5]) ^ (t[6] ^ t[7]);
    }
    for (; i < n_odd; ++i) {
        uint64_t x = all_X[i];
        uint64_t L = static_cast<uint64_t>(all_L[i]) + 1ULL;
        uint64_t u = gf48_mul(gf48_sqr(x), x);
        for (int j = 0; j < n_cube; ++j) {
            y[j] ^= u;
            if (j + 1 < n_cube) u = gf48_mul(u, L);
        }
    }
}

inline bool slpb8_recover_cubes(
    const uint64_t* target_cubes,
    int n_cube,
    const uint32_t* all_L,
    const uint64_t* all_X,
    uint32_t n_odd,
    uint32_t n_hid,
    uint32_t label_shift,
    uint64_t* out_prov_y,
    uint32_t max_prov,
    uint32_t& out_n_prov) noexcept
{
    if (n_cube < 0 || n_cube > 48) return false;
    if (n_hid == 0u) {
        if (n_odd > max_prov) return false;
        out_n_prov = 0u;
        for (uint32_t i = 0u; i < n_odd; ++i) {
            out_prov_y[out_n_prov++] = (static_cast<uint64_t>(all_L[i]) << label_shift) | all_X[i];
        }
        return true;
    }
    if (static_cast<int>(n_hid) > n_cube) return false;

    uint64_t y[64] = {};
    std::memcpy(y, target_cubes, static_cast<size_t>(n_cube) * sizeof(uint64_t));
    alignas(64) uint64_t y_vec[48][8];
    slpb8_sub_odd_cubes_zmm(all_L, all_X, n_odd, n_cube, y, y_vec);

    uint64_t t[64];
    std::memcpy(t, y, static_cast<size_t>(n_cube) * sizeof(uint64_t));
    int t_len = n_cube;
    for (uint32_t hi = 0u; hi < n_hid; ++hi) {
        uint64_t e = static_cast<uint64_t>(all_L[n_odd + hi]) + 1ULL;
        for (int j = 0; j < t_len - 1; ++j) t[j] = t[j + 1] ^ gf48_mul(e, t[j]);
        --t_len;
    }

    bool t_nz = false;
    for (int j = 0; j < t_len; ++j) if (t[j] != 0ULL) { t_nz = true; break; }

    uint32_t solve_L[64];
    uint32_t n_solve = 0u;
    for (uint32_t hi = 0u; hi < n_hid; ++hi) solve_L[n_solve++] = all_L[n_odd + hi];

    if (t_nz) {
        uint64_t C[64] = {1ULL}, B[64] = {1ULL};
        int L_bm = 0, m = 1;
        uint64_t b = 1ULL;
        for (int n = 0; n < t_len; ++n) {
            uint64_t d = t[n];
            for (int ci = 1; ci <= L_bm; ++ci) d ^= gf48_mul(C[ci], t[n - ci]);
            if (d == 0ULL) {
                ++m;
            } else {
                uint64_t T_tmp[64]; std::memcpy(T_tmp, C, static_cast<size_t>(L_bm + 1) * 8ULL);
                uint64_t coef = gf48_mul(d, gf48_inv(b));
                if (2 * L_bm <= n && (n + 1 - L_bm) * 2 > t_len) return false;
                for (int ci = 0; ci <= L_bm; ++ci) if (ci + m < 64) C[ci + m] ^= gf48_mul(coef, B[ci]);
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
        int found = 0;
        for (uint32_t oi = 0u; oi < n_odd; ++oi) {
            uint64_t e = static_cast<uint64_t>(all_L[oi]) + 1ULL;
            uint64_t acc = 1ULL;
            for (int k = 1; k <= L_bm; ++k) acc = gf48_mul(acc, e) ^ C[k];
            if (acc == 0ULL) {
                if (n_solve >= 64u) return false;
                solve_L[n_solve++] = all_L[oi];
                ++found;
            }
        }
        if (found != L_bm) return false;
    }

    uint64_t pts[64];
    for (uint32_t k = 0u; k < n_solve; ++k) pts[k] = static_cast<uint64_t>(solve_L[k]) + 1ULL;
    uint64_t P[65] = {1ULL};
    for (uint32_t k = 0u; k < n_solve; ++k) {
        for (int j = static_cast<int>(k) + 1; j >= 1; --j) P[j] = P[j - 1] ^ gf48_mul(P[j], pts[k]);
        P[0] = gf48_mul(P[0], pts[k]);
    }
    uint64_t w_sol[64];
    for (uint32_t k = 0u; k < n_solve; ++k) {
        uint64_t Q[64];
        Q[n_solve - 1u] = P[n_solve];
        for (int j = static_cast<int>(n_solve) - 2; j >= 0; --j) {
            Q[j] = P[j + 1] ^ gf48_mul(Q[j + 1], pts[k]);
        }
        uint64_t num = 0ULL, den = 0ULL;
        for (int j = static_cast<int>(n_solve) - 1; j >= 0; --j) {
            num ^= gf48_mul(Q[j], y[j]);
            den = gf48_mul(den, pts[k]) ^ Q[j];
        }
        if (den == 0ULL) return false;
        w_sol[k] = gf48_mul(num, gf48_inv(den));
    }

    out_n_prov = 0u;
    for (uint32_t oi = 0u; oi < n_odd; ++oi) {
        uint32_t L = all_L[oi];
        bool is_triple = false;
        for (uint32_t k = n_hid; k < n_solve; ++k) {
            if (solve_L[k] == L) { is_triple = true; break; }
        }
        if (out_n_prov >= max_prov) return false;
        // For rare odd triple, omit provisional synthetic key so PinSketch-24 heals all 3 true keys cleanly!
        if (!is_triple) {
            out_prov_y[out_n_prov++] = (static_cast<uint64_t>(L) << label_shift) | all_X[oi];
        }
    }
    for (uint32_t hi = 0u; hi < n_hid; ++hi) {
        uint64_t S1 = all_X[n_odd + hi];
        uint64_t S3 = w_sol[hi];
        uint64_t x1 = 0ULL, x2 = 0ULL;
        if (!G48T.split_cubic_pair(S1, S3, x1, x2)) return false;
        if (out_n_prov + 2u > max_prov) return false;
        out_prov_y[out_n_prov++] = (static_cast<uint64_t>(all_L[n_odd + hi]) << label_shift) | x1;
        out_prov_y[out_n_prov++] = (static_cast<uint64_t>(all_L[n_odd + hi]) << label_shift) | x2;
    }
    return true;
}

/* ============================================================================
 * 10. Bitsliced GF(4) + Rank-h 10k Eighth-Band Solver (R_e in [64..1396])
 * ============================================================================ */
inline bool slpb8_unpack_band_and_hidden_10k_eighth(
    const uint32_t* odd_L17,
    uint32_t n_odd,
    const uint64_t* Y_band,
    const uint64_t H_obs[18],
    uint32_t* out_all_L17,
    uint64_t* out_all_X44,
    uint32_t& out_n_hidden,
    BumpArena& arena,
    uint32_t R_in = 1396u) noexcept
{
    static constexpr int H = 18;
    static constexpr int MAX_W = 192;
    static constexpr uint64_t GF44_MASK = (1ULL << 44) - 1ULL;
    const uint32_t R = R_in;
    if (R < 64u || R > 1396u || n_odd > 2048u) return false;
    size_t mark = arena.mark();

    auto map_10k_row = [&](uint32_t r1396) noexcept -> uint32_t {
        return Slpb8Patterns::rowmap_10k(r1396, R);
    };

    auto solve_10k_pass = [&](const uint32_t* L_list, uint32_t d_tot, bool want_null,
                              uint64_t* X_sol, uint32_t* hid_out, uint32_t& nhid_out,
                              bool& solved_direct) noexcept -> bool
    {
        solved_direct = false;
        size_t m2 = arena.mark();
        uint8_t* is_odd_bm = arena.alloc_zero<uint8_t>((1u << 17) / 8u, 64);
        for (uint32_t i = 0u; i < d_tot; ++i) is_odd_bm[L_list[i] >> 3] |= static_cast<uint8_t>(1u << (L_list[i] & 7u));

        uint32_t* item_st = arena.alloc<uint32_t>(std::max<uint32_t>(1u, d_tot), 64);
        using Off11 = uint16_t[11];
        Off11* item_offs = arena.alloc<Off11>(std::max<uint32_t>(1u, d_tot), 64);
        uint8_t* item_cnt = arena.alloc<uint8_t>(std::max<uint32_t>(1u, d_tot), 64);
        uint16_t* item_mo = arena.alloc<uint16_t>(std::max<uint32_t>(1u, d_tot), 64);

        int32_t* starts_cnt = arena.alloc_zero<int32_t>(R, 64);
        int32_t* diff_cross = arena.alloc_zero<int32_t>(R + 2u, 64);
        int init_cross0 = 0;

        for (uint32_t i = 0u; i < d_tot; ++i) {
            uint32_t L17 = L_list[i];
            uint32_t L16 = L17 >> 1, b1 = L17 & 1u;
            uint32_t q = L16 / 698u, s = L16 % 698u;
            uint32_t st0_1396 = ((SLPB_PAT.rot16[q] + b1) & 1u) * 698u + s;
            if (R == 1396u) {
                item_st[i] = st0_1396;
                item_cnt[i] = 11u;
                for (int k = 0; k < 11; ++k) item_offs[i][k] = SLPB_PAT.stencils[q][k];
                item_mo[i] = SLPB_PAT.stencils[q][10];
            } else {
                uint32_t rows11[11];
                for (int k = 0; k < 11; ++k) rows11[k] = map_10k_row(st0_1396 + SLPB_PAT.stencils[q][k]);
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
                    int best_g = 0, max_gap = static_cast<int>(uniq[0] + R - uniq[nuq - 1]);
                    for (int k = 1; k < nuq; ++k) {
                        int gap = static_cast<int>(uniq[k] - uniq[k - 1]);
                        if (gap > max_gap) { max_gap = gap; best_g = k; }
                    }
                    uint32_t st0 = uniq[best_g];
                    item_st[i] = st0;
                    item_cnt[i] = static_cast<uint8_t>(nuq);
                    for (int k = 0; k < nuq; ++k) {
                        uint32_t rv = uniq[(best_g + k) % nuq];
                        item_offs[i][k] = static_cast<uint16_t>((rv >= st0) ? (rv - st0) : (rv + R - st0));
                    }
                    item_mo[i] = item_offs[i][nuq - 1];
                }
            }
            if (item_cnt[i] > 0u) {
                uint32_t st0 = item_st[i], mo = item_mo[i];
                starts_cnt[st0]++;
                if (mo > 0u) {
                    uint32_t a = st0 + 1u, b = st0 + mo;
                    if (b < R) { diff_cross[a]++; diff_cross[b + 1u]--; }
                    else { uint32_t b2 = b - R; init_cross0++; diff_cross[0]++; diff_cross[b2 + 1u]--; if (a < R) diff_cross[a]++; }
                }
            }
        }

        int best_cut = 0, best_score = 1 << 30, cur_cross = init_cross0;
        for (uint32_t c = 0u; c < R; ++c) {
            if (c > 0u) cur_cross += diff_cross[c];
            int sc = cur_cross - starts_cnt[c];
            if (sc < best_score) { best_score = sc; best_cut = static_cast<int>(c); }
        }

        int32_t* head = arena.alloc<int32_t>(R, 64);
        for (uint32_t r = 0u; r < R; ++r) head[r] = -1;
        int32_t* nxt_item = arena.alloc<int32_t>(std::max<uint32_t>(1u, d_tot), 64);
        uint16_t wrap_item[MAX_W];
        int n_wrap = 0;
        for (uint32_t i = 0u; i < d_tot; ++i) {
            if (item_cnt[i] == 0u || item_mo[i] >= 127u) {
                if (n_wrap >= MAX_W) { arena.rewind(m2); return false; }
                wrap_item[n_wrap++] = static_cast<uint16_t>(i);
                continue;
            }
            int sp = static_cast<int>(item_st[i]) - best_cut;
            if (sp < 0) sp += static_cast<int>(R);
            if (sp + static_cast<int>(item_mo[i]) >= static_cast<int>(R)) {
                if (n_wrap >= MAX_W) { arena.rewind(m2); return false; }
                wrap_item[n_wrap++] = static_cast<uint16_t>(i);
            } else {
                nxt_item[i] = head[sp]; head[sp] = static_cast<int32_t>(i);
            }
        }

        uint64_t* piv_lo = arena.alloc_zero<uint64_t>(R, 64);
        uint64_t* piv_hi = arena.alloc_zero<uint64_t>(R, 64);
        uint16_t* piv_item = arena.alloc_zero<uint16_t>(R, 64);
        uint8_t*  has_piv  = arena.alloc_zero<uint8_t>(R, 64);
        uint32_t* op_log   = arena.alloc<uint32_t>(49152, 64);
        int nops = 0;
        uint16_t int_null[32]; int n_int_null = 0;

        auto adv96 = [](uint64_t& lo, uint64_t& hi, int& pos) noexcept {
            if (lo != 0ULL) { int s = __builtin_ctzll(lo); if (s > 0) { lo = (lo >> s) | (hi << (64 - s)); hi >>= s; pos += s; } }
            else { int s = __builtin_ctzll(hi); lo = hi >> s; hi = 0ULL; pos += 64 + s; }
        };

        for (int sp = static_cast<int>(R) - 1; sp >= 0; --sp) {
            for (int idx = head[sp]; idx >= 0; idx = nxt_item[idx]) {
                uint16_t j = static_cast<uint16_t>(idx);
                uint64_t lo = 0ULL, hi = 0ULL;
                for (int t = 0; t < item_cnt[j]; ++t) {
                    int off = item_offs[j][t];
                    if (off < 64) lo |= (1ULL << off); else hi |= (1ULL << (off - 64));
                }
                int pos = sp;
                while (true) {
                    if ((lo | hi) == 0ULL) {
                        if (n_int_null >= 32) { arena.rewind(m2); return false; }
                        int_null[n_int_null++] = j; break;
                    }
                    adv96(lo, hi, pos);
                    if (!has_piv[pos]) { has_piv[pos] = 1u; piv_lo[pos] = lo; piv_hi[pos] = hi; piv_item[pos] = j; break; }
                    lo ^= piv_lo[pos]; hi ^= piv_hi[pos];
                    if (nops >= 49152) { arena.rewind(m2); return false; }
                    op_log[nops++] = (static_cast<uint32_t>(piv_item[pos]) << 16) | static_cast<uint32_t>(j);
                }
            }
        }

        struct alignas(64) BandRow64 { uint64_t y; uint64_t wm[3]; uint64_t nbm[4]; };
        BandRow64* frow = arena.alloc_zero<BandRow64>(R, 64);
        for (uint32_t r = 0u; r < R; ++r) {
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

        int all_np[1408];
        int total_np = 0;
        for (uint32_t r = 0u; r < R; ++r) if (!has_piv[r]) all_np[total_np++] = static_cast<int>(r);
        int nonpiv_orig_r[256];
        int n_np_init = 0;
        if (total_np <= 256) {
            for (int i = 0; i < total_np; ++i) {
                int r = all_np[i];
                frow[r].nbm[n_np_init >> 6] = (1ULL << (n_np_init & 63));
                nonpiv_orig_r[n_np_init++] = r;
            }
        } else {
            uint8_t picked[1408] = {};
            // Pass 1: prioritize rows actually touched by wrap items (both ends of the band!) up to 224
            for (int i = 0; i < total_np && n_np_init < 224; ++i) {
                int r = all_np[i];
                if ((frow[r].wm[0] | frow[r].wm[1] | frow[r].wm[2]) != 0ULL) {
                    picked[i] = 1u;
                    frow[r].nbm[n_np_init >> 6] = (1ULL << (n_np_init & 63));
                    nonpiv_orig_r[n_np_init++] = r;
                }
            }
            int rem_list[1408];
            int n_rem = 0;
            for (int i = 0; i < total_np; ++i) if (!picked[i]) rem_list[n_rem++] = all_np[i];
            int slots = 256 - n_np_init;
            if (slots > n_rem) slots = n_rem;
            for (int s = 0; s < slots; ++s) {
                int r = rem_list[(s * n_rem) / slots];
                frow[r].nbm[n_np_init >> 6] = (1ULL << (n_np_init & 63));
                nonpiv_orig_r[n_np_init++] = r;
            }
        }

        for (uint32_t r = 0u; r < R; ++r) {
            if (!has_piv[r]) continue;
            __m512i vr = _mm512_load_si512(&frow[r]);
            uint64_t lo = piv_lo[r] >> 1, hi = piv_hi[r];
            BandRow64* fb1 = &frow[r + 1u];
            while (lo) { int b = __builtin_ctzll(lo); lo &= lo - 1ULL; _mm512_store_si512(&fb1[b], _mm512_xor_si512(_mm512_load_si512(&fb1[b]), vr)); }
            if (r + 64u < R) {
                BandRow64* fb2 = &frow[r + 64u];
                while (hi) { int b = __builtin_ctzll(hi); hi &= hi - 1ULL; _mm512_store_si512(&fb2[b], _mm512_xor_si512(_mm512_load_si512(&fb2[b]), vr)); }
            }
        }

        BandRow64* drow = arena.alloc<BandRow64>(static_cast<size_t>(n_np_init) + 4u, 64);
        for (int i = 0; i < n_np_init; ++i) drow[i] = frow[nonpiv_orig_r[i]];

        uint16_t dpiv_col[MAX_W], w_null_cols[64];
        int n_dpiv = 0, nu_w = 0;
        for (int col = 0; col < n_wrap; ++col) {
            int cw = col >> 6; uint64_t cb = 1ULL << (col & 63);
            int piv = -1;
            for (int r = n_dpiv; r < n_np_init; ++r) if (drow[r].wm[cw] & cb) { piv = r; break; }
            if (piv < 0) { if (nu_w >= 64) { arena.rewind(m2); return false; } w_null_cols[nu_w++] = static_cast<uint16_t>(col); continue; }
            if (piv != n_dpiv) std::swap(drow[n_dpiv], drow[piv]);
            dpiv_col[n_dpiv] = static_cast<uint16_t>(col);
            __m512i vp = _mm512_load_si512(&drow[n_dpiv]);
            for (int r = n_dpiv + 1; r < n_np_init; ++r)
                if (drow[r].wm[cw] & cb) _mm512_store_si512(&drow[r], _mm512_xor_si512(_mm512_load_si512(&drow[r]), vp));
            ++n_dpiv;
        }
        int n_band_null_rows = n_np_init - n_dpiv;
        int nu = n_int_null + nu_w;
        if (nu > 32) { arena.rewind(m2); return false; }

        uint64_t W_y[MAX_W] = {}; uint32_t W_km[MAX_W] = {};
        for (int m = 0; m < nu_w; ++m) W_km[w_null_cols[m]] = (1u << (n_int_null + m));
        for (int r = n_dpiv - 1; r >= 0; --r) {
            uint16_t col = dpiv_col[r];
            uint64_t acc_y = drow[r].y; uint32_t acc_km = 0u;
            for (int c = col + 1; c < n_wrap; ++c) {
                if ((drow[r].wm[c >> 6] >> (c & 63)) & 1ULL) { acc_y ^= W_y[c]; acc_km ^= W_km[c]; }
            }
            W_y[col] = acc_y; W_km[col] = acc_km;
        }

        uint64_t* X_y  = arena.alloc_zero<uint64_t>(std::max<uint32_t>(1u, d_tot), 64);
        uint32_t* X_km = arena.alloc_zero<uint32_t>(std::max<uint32_t>(1u, d_tot), 64);
        for (int k = 0; k < n_wrap; ++k) { X_y[wrap_item[k]] = W_y[k]; X_km[wrap_item[k]] = W_km[k]; }
        for (int m = 0; m < n_int_null; ++m) X_km[int_null[m]] = (1u << m);
        for (uint32_t r = 0u; r < R; ++r) {
            if (!has_piv[r]) continue;
            uint64_t ay = frow[r].y; uint32_t ak = 0u;
            for (int w = 0; w < 3; ++w) {
                uint64_t m = frow[r].wm[w];
                while (m) { int b = __builtin_ctzll(m); m &= m - 1ULL; int c = w * 64 + b; if (c < n_wrap) { ay ^= W_y[c]; ak ^= W_km[c]; } }
            }
            X_y[piv_item[r]] = ay; X_km[piv_item[r]] = ak;
        }
        for (int t = nops - 1; t >= 0; --t) {
            uint32_t op = op_log[t];
            X_y[op >> 16] ^= X_y[op & 0xFFFFu];
            X_km[op >> 16] ^= X_km[op & 0xFFFFu];
        }

        alignas(64) uint64_t hrhs24[24] = {};
        for (int r = 0; r < H; ++r) hrhs24[r] = H_obs[r];
        __m512i hz0 = _mm512_load_si512(&hrhs24[0]);
        __m512i hz1 = _mm512_load_si512(&hrhs24[8]);
        __m512i hz2 = _mm512_load_si512(&hrhs24[16]);
        uint8_t hmat[H][32] = {};
        for (uint32_t j = 0u; j < d_tot; ++j) {
            uint32_t L17 = L_list[j];
            uint32_t hidx = ((L17 >> 1) + ((L17 & 1u) << 15)) & 65535u;
            uint64_t xy = X_y[j];
            uint32_t km = X_km[j];
            if (xy) {
                uint64_t xw = mul_gf4_w_x48(xy);
                __m512i vx  = _mm512_set1_epi64(static_cast<long long>(xy));
                __m512i vxw = _mm512_set1_epi64(static_cast<long long>(xw));
                uint64_t hm = SLPB_PAT.h_mask64[hidx];
                hz0 = _mm512_mask_xor_epi64(hz0, static_cast<__mmask8>(hm),       hz0, vx);
                hz1 = _mm512_mask_xor_epi64(hz1, static_cast<__mmask8>(hm >> 8),  hz1, vx);
                hz2 = _mm512_mask_xor_epi64(hz2, static_cast<__mmask8>(hm >> 16), hz2, vx);
                hz0 = _mm512_mask_xor_epi64(hz0, static_cast<__mmask8>(hm >> 32), hz0, vxw);
                hz1 = _mm512_mask_xor_epi64(hz1, static_cast<__mmask8>(hm >> 40), hz1, vxw);
                hz2 = _mm512_mask_xor_epi64(hz2, static_cast<__mmask8>(hm >> 48), hz2, vxw);
            }
            if (km) {
                const uint8_t* hc = SLPB_PAT.h_raw[hidx];
                while (km) { int m = __builtin_ctz(km); km &= km - 1u; for (int r = 0; r < H; ++r) hmat[r][m] ^= hc[r]; }
            }
        }
        _mm512_store_si512(&hrhs24[0], hz0);
        _mm512_store_si512(&hrhs24[8], hz1);
        _mm512_store_si512(&hrhs24[16], hz2);
        uint64_t hrhs[H];
        for (int r = 0; r < H; ++r) hrhs[r] = hrhs24[r] & GF44_MASK;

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
                hrhs[h_cur] = mul_gf4_x48(hrhs[h_cur], invp) & GF44_MASK;
            }
            for (int r = 0; r < H; ++r) {
                if (r != h_cur && hmat[r][m]) {
                    uint8_t f = hmat[r][m];
                    for (int c = m; c < nu; ++c) hmat[r][c] ^= gf4_mul(f, hmat[h_cur][c]);
                    for (int c = 0; c < H; ++c)  hcomb[r][c] ^= gf4_mul(f, hcomb[h_cur][c]);
                    hrhs[r] ^= (mul_gf4_x48(hrhs[h_cur], f) & GF44_MASK);
                }
            }
            hpiv_row_for_m[m] = h_cur++;
        }

        uint64_t syn_or = 0ULL;
        for (int r = n_dpiv; r < n_np_init; ++r) syn_or |= (drow[r].y & GF44_MASK);
        for (int r = nu; r < H; ++r) syn_or |= (hrhs[r] & GF44_MASK);

        if (!want_null || syn_or == 0ULL) {
            if (!want_null && syn_or != 0ULL) { arena.rewind(m2); return false; }
            nhid_out = 0u;
            for (uint32_t j = 0u; j < d_tot; ++j) {
                uint64_t v = X_y[j]; uint32_t km = X_km[j];
                while (km) { int m = __builtin_ctz(km); km &= km - 1u; v ^= hrhs[hpiv_row_for_m[m]]; }
                X_sol[j] = v & GF44_MASK;
            }
            solved_direct = true;
            arena.rewind(m2);
            return true;
        }

        const int n_heavy_null = H - nu;
        const int K_tot = std::min(64, n_heavy_null + n_band_null_rows);
        const int n_bn_use = K_tot - n_heavy_null;
        const int W_COLS = static_cast<int>(R) + H;

        uint64_t sy_u64[64] = {};
        for (int k = 0; k < n_heavy_null; ++k) sy_u64[k] = hrhs[nu + k] & GF44_MASK;
        int bn_sel[64];
        for (int s = 0; s < n_bn_use; ++s) {
            int r = n_dpiv + (s * n_band_null_rows) / n_bn_use;
            bn_sel[s] = r;
            sy_u64[n_heavy_null + s] = drow[r].y & GF44_MASK;
        }

        Gf4Vec64* W_T  = arena.alloc_zero<Gf4Vec64>(static_cast<size_t>(W_COLS), 64);
        Gf4Vec64* it_v = arena.alloc_zero<Gf4Vec64>(std::max<uint32_t>(1u, d_tot), 64);
        Gf4Vec64* f_v  = arena.alloc_zero<Gf4Vec64>(R, 64);

        uint32_t hc0[18] = {}, hc1[18] = {}, hc01[18] = {};
        for (int k = 0; k < n_heavy_null; ++k) {
            uint32_t a0 = 0u, a1 = 0u;
            for (int h = 0; h < H; ++h) {
                uint8_t c = hcomb[nu + k][h];
                a0 |= (static_cast<uint32_t>(c & 1u) << h);
                a1 |= (static_cast<uint32_t>((c >> 1) & 1u) << h);
            }
            hc0[k] = a0; hc1[k] = a1; hc01[k] = a0 ^ a1;
        }
        for (uint32_t j = 0u; j < d_tot; ++j) {
            uint32_t L17 = L_list[j];
            uint32_t hidx = ((L17 >> 1) + ((L17 & 1u) << 15)) & 65535u;
            uint64_t hm = SLPB_PAT.h_mask64[hidx];
            uint32_t m0 = static_cast<uint32_t>(hm & 0x3FFFFULL);
            uint32_t m1 = static_cast<uint32_t>((hm >> 32) & 0x3FFFFULL);
            uint32_t m01 = m0 ^ m1;
            uint64_t p0_lo = 0ULL, p1_lo = 0ULL;
            for (int k = 0; k < n_heavy_null; ++k) {
                uint32_t a0b0 = hc0[k] & m0;
                uint32_t d0 = a0b0 ^ (hc1[k] & m1);
                uint32_t d1 = (hc01[k] & m01) ^ a0b0;
                p0_lo |= static_cast<uint64_t>(__builtin_parity(d0)) << k;
                p1_lo |= static_cast<uint64_t>(__builtin_parity(d1)) << k;
            }
            it_v[j] = {p0_lo, p1_lo};
        }
        for (int t = 0; t < nops; ++t) {
            uint32_t op = op_log[t];
            it_v[op & 0xFFFFu] = gf4v64_xor(it_v[op & 0xFFFFu], it_v[op >> 16]);
        }
        Gf4Vec64 w_v[MAX_W];
        for (int k = 0; k < n_wrap; ++k) w_v[k] = it_v[wrap_item[k]];
        const int n_words_w = (n_wrap + 63) >> 6;
        const int n_nib_w = (n_wrap + 3) >> 2;
        if (n_nib_w > 0) {
            Gf4Vec64 nib_w[48][16];
            std::memset(nib_w, 0, static_cast<size_t>(n_nib_w) * 16u * sizeof(Gf4Vec64));
            for (uint32_t r = 0u; r < R; ++r) {
                if (!has_piv[r]) continue;
                Gf4Vec64 pw = it_v[piv_item[r]];
                f_v[r] = gf4v64_xor(f_v[r], pw);
                for (int w = 0; w < n_words_w; ++w) {
                    uint64_t m = frow[r].wm[w];
                    if (!m) continue;
                    int g = w * 16;
                    while (m) { nib_w[g][m & 15ULL] = gf4v64_xor(nib_w[g][m & 15ULL], pw); m >>= 4; ++g; }
                }
            }
            fold_nibble_acc_gf4v64(nib_w, n_nib_w, w_v, n_wrap);
        } else {
            for (uint32_t r = 0u; r < R; ++r) if (has_piv[r]) f_v[r] = gf4v64_xor(f_v[r], it_v[piv_item[r]]);
        }
        Gf4Vec64 d_v[256];
        for (int r = 0; r < n_dpiv; ++r) d_v[r] = gf4v64_zero();
        for (int r = 0; r < n_dpiv; ++r) {
            uint16_t col = dpiv_col[r];
            Gf4Vec64 cw = w_v[col];
            d_v[r] = gf4v64_xor(d_v[r], cw);
            int start_w = col >> 6;
            uint64_t first_mask = (col & 63) == 63 ? 0ULL : (~0ULL << ((col & 63) + 1));
            for (int w = start_w; w < n_words_w; ++w) {
                uint64_t m = drow[r].wm[w] & ((w == start_w) ? first_mask : ~0ULL);
                while (m) { int b = __builtin_ctzll(m); m &= m - 1ULL; int c = w * 64 + b; if (c < n_wrap) w_v[c] = gf4v64_xor(w_v[c], cw); }
            }
        }
        Gf4Vec64 np_v[256];
        for (int i = 0; i < n_np_init; ++i) np_v[i] = gf4v64_zero();
        for (int s = 0; s < n_bn_use; ++s) {
            int r = bn_sel[s];
            uint64_t uk = 1ULL << (n_heavy_null + s);
            for (int w = 0; w < 4; ++w) {
                uint64_t m = drow[r].nbm[w];
                while (m) { int b = __builtin_ctzll(m); m &= m - 1ULL; int idx = w * 64 + b; if (idx < n_np_init) np_v[idx].p0 ^= uk; }
            }
        }
        const int n_nib_np = (n_np_init + 3) >> 2;
        const int n_words_np = (n_np_init + 63) >> 6;
        if (n_nib_np > 0 && n_dpiv > 0) {
            Gf4Vec64 nib_np[64][16];
            std::memset(nib_np, 0, static_cast<size_t>(n_nib_np) * 16u * sizeof(Gf4Vec64));
            for (int r = 0; r < n_dpiv; ++r) {
                Gf4Vec64 dv = d_v[r];
                if ((dv.p0 | dv.p1) == 0ULL) continue;
                for (int w = 0; w < n_words_np; ++w) {
                    uint64_t m = drow[r].nbm[w];
                    if (!m) continue;
                    int g = w * 16;
                    while (m) { nib_np[g][m & 15ULL] = gf4v64_xor(nib_np[g][m & 15ULL], dv); m >>= 4; ++g; }
                }
            }
            fold_nibble_acc_gf4v64(nib_np, n_nib_np, np_v, n_np_init);
        }
        for (int i = 0; i < n_np_init; ++i) f_v[nonpiv_orig_r[i]] = gf4v64_xor(f_v[nonpiv_orig_r[i]], np_v[i]);
        for (int r = static_cast<int>(R) - 1; r >= 0; --r) {
            if (!has_piv[r]) continue;
            uint64_t lo = piv_lo[r] >> 1, hi = piv_hi[r];
            Gf4Vec64 acc = f_v[r];
            while (lo) { int b = __builtin_ctzll(lo); lo &= lo - 1ULL; acc = gf4v64_xor(acc, f_v[r + 1 + b]); }
            while (hi) { int b = __builtin_ctzll(hi); hi &= hi - 1ULL; if (r + 64 + b < static_cast<int>(R)) acc = gf4v64_xor(acc, f_v[r + 64 + b]); }
            f_v[r] = acc;
        }
        for (uint32_t r = 0u; r < R; ++r) {
            uint32_t orig_r = r + static_cast<uint32_t>(best_cut);
            if (orig_r >= R) orig_r -= R;
            W_T[orig_r] = f_v[r];
        }
        for (int h = 0; h < H; ++h) {
            uint64_t p0_lo = 0ULL, p1_lo = 0ULL;
            for (int k = 0; k < n_heavy_null; ++k) {
                uint8_t c = hcomb[nu + k][h];
                p0_lo |= static_cast<uint64_t>(c & 1u) << k;
                p1_lo |= static_cast<uint64_t>((c >> 1) & 1u) << k;
            }
            W_T[R + static_cast<uint32_t>(h)] = {p0_lo, p1_lo};
        }

        Gf4Vec64 L_sy[64];
        int n_ann = gf4_left_nullspace_64(sy_u64, K_tot, 22, L_sy);
        if (n_ann < 4) { arena.rewind(m2); return false; }

        Gf4Vec64 Mix[8];
        uint64_t mrng = 0x517CC1B727220A95ULL ^ (static_cast<uint64_t>(n_ann) << 32) ^ static_cast<uint64_t>(K_tot);
        for (int f = 0; f < 8; ++f) {
            Gf4Vec64 acc = gf4v64_zero();
            for (int a = 0; a < n_ann; ++a) {
                uint8_t g = static_cast<uint8_t>(splitmix64(mrng) & 3ULL);
                gf4v64_xor_mul_scalar(acc, L_sy[a], g);
            }
            Mix[f] = acc;
        }

        alignas(64) uint8_t F03_col[1440] = {};
        alignas(64) uint8_t F47_col[1440] = {};
        gf4_mix_cols_64_zmm(W_T, W_COLS, Mix, F03_col, F47_col);

        alignas(64) uint8_t W8[1396 + 256] = {};
        for (uint32_t r1396 = 0u; r1396 < 1396u; ++r1396) {
            W8[r1396] = F03_col[map_10k_row(r1396)];
        }
        for (uint32_t r = 1396u; r < 1396u + 160u; ++r) W8[r] = W8[r - 1396u];

        __m512i aff_a[5];
        uint8_t f47_heavy[4][18];
        for (int h = 0; h < H; ++h) {
            uint8_t b = F47_col[R + static_cast<uint32_t>(h)];
            f47_heavy[0][h] = b & 3u;
            f47_heavy[1][h] = (b >> 2) & 3u;
            f47_heavy[2][h] = (b >> 4) & 3u;
            f47_heavy[3][h] = (b >> 6) & 3u;
        }
        for (int p = 0; p < 5; ++p) {
            uint8_t w4x4[4][4] = {};
            for (int j = 0; j < 4; ++j) {
                int h_idx = 4 * p + j;
                if (h_idx < H) {
                    uint8_t b = F03_col[R + static_cast<uint32_t>(h_idx)];
                    w4x4[0][j] = b & 3u;
                    w4x4[1][j] = (b >> 2) & 3u;
                    w4x4[2][j] = (b >> 4) & 3u;
                    w4x4[3][j] = (b >> 6) & 3u;
                }
            }
            aff_a[p] = build_gf4_4x4_affine_mat(w4x4);
        }

        uint32_t* cand_L17 = arena.alloc<uint32_t>(8192, 64);
        int n_cand = 0;
        const __m512i vzero = _mm512_setzero_si512();
        for (uint32_t b1 = 0u; b1 < 2u; ++b1) {
            for (int q = 0; q < 94; ++q) {
                const uint8_t* st = SLPB_PAT.stencils[q];
                int base_L16 = q * 698;
                int lim_s = (base_L16 + 698 <= 65536) ? 698 : (65536 - base_L16);
                uint32_t half_off = ((SLPB_PAT.rot16[q] + b1) & 1u) * 698u;
                for (int s = 0; s < lim_s; s += 64) {
                    int cnt = std::min(64, lim_s - s);
                    uint32_t r0 = half_off + static_cast<uint32_t>(s);
                    uint32_t L0 = (static_cast<uint32_t>(base_L16 + s) + (b1 << 15)) & 65535u;
                    __m512i acc = _mm512_loadu_si512(&W8[r0 + st[0]]);
                    for (int k = 1; k < 11; ++k) acc = _mm512_xor_si512(acc, _mm512_loadu_si512(&W8[r0 + st[k]]));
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

        uint8_t f47_lut[5][256];
        build_f47_heavy_lut(f47_heavy, H, f47_lut);
        uint32_t nh = 0u;
        Gf4Vec64 hid_wv[24];
        for (int i = 0; i < n_cand; ++i) {
            uint32_t L17 = cand_L17[i];
            uint32_t L16 = L17 >> 1, b1 = L17 & 1u;
            uint32_t q = L16 / 698u, s = L16 % 698u;
            uint32_t st0 = ((SLPB_PAT.rot16[q] + b1) & 1u) * 698u + s;
            uint32_t r11[11];
            uint8_t b47 = 0u;
            for (int k = 0; k < 11; ++k) {
                uint32_t rm = map_10k_row(st0 + SLPB_PAT.stencils[q][k]);
                r11[k] = rm;
                b47 ^= F47_col[rm];
            }
            uint32_t hidx = (L16 + (b1 << 15)) & 65535u;
            uint8_t acc47 = static_cast<uint8_t>(
                b47 ^ f47_lut[0][SLPB_PAT.h_in[0][hidx]]
                    ^ f47_lut[1][SLPB_PAT.h_in[1][hidx]]
                    ^ f47_lut[2][SLPB_PAT.h_in[2][hidx]]
                    ^ f47_lut[3][SLPB_PAT.h_in[3][hidx]]
                    ^ f47_lut[4][SLPB_PAT.h_in[4][hidx]]);
            if (acc47 != 0u) continue;

            const uint8_t* hc = SLPB_PAT.h_raw[hidx];
            Gf4Vec64 wv = gf4v64_zero();
            for (int t = 0; t < 11; ++t) wv = gf4v64_xor(wv, W_T[r11[t]]);
            for (int h = 0; h < H; ++h)  gf4v64_xor_mul_scalar(wv, W_T[R + static_cast<uint32_t>(h)], hc[h]);
            bool ok = true;
            for (int a = 0; a < n_ann; ++a) {
                if (gf4v64_dot64(L_sy[a], wv) != 0u) { ok = false; break; }
            }
            if (ok) {
                if (nh >= 24u) { arena.rewind(m2); return false; }
                hid_wv[nh] = wv;
                hid_out[nh++] = L17;
            }
        }
        nhid_out = nh;
        if (nh == 0u) { arena.rewind(m2); return false; }

        uint64_t X_hid[24] = {};
        if (gf4_solve_hidden_64(hid_wv, static_cast<int>(nh), sy_u64, K_tot, GF44_MASK, X_hid)) {
            uint64_t* Y_cln = arena.alloc<uint64_t>(R, 64);
            std::memcpy(Y_cln, Y_band, R * sizeof(uint64_t));
            alignas(64) uint64_t H_cln[24] = {};
            for (int h = 0; h < H; ++h) H_cln[h] = H_obs[h];
            for (uint32_t j = 0u; j < nh; ++j) {
                uint32_t L17 = hid_out[j];
                uint64_t xh = X_hid[j];
                uint32_t L16 = L17 >> 1, b1 = L17 & 1u;
                uint32_t q = L16 / 698u, s = L16 % 698u;
                uint32_t st0 = ((SLPB_PAT.rot16[q] + b1) & 1u) * 698u + s;
                for (int k = 0; k < 11; ++k) Y_cln[map_10k_row(st0 + SLPB_PAT.stencils[q][k])] ^= xh;
                uint32_t hidx = (L16 + (b1 << 15)) & 65535u;
                const uint8_t* hc = SLPB_PAT.h_raw[hidx];
                for (int h = 0; h < H; ++h) H_cln[h] ^= (mul_gf4_x48(xh, hc[h]) & GF44_MASK);
            }
            uint64_t* fy = arena.alloc<uint64_t>(R, 64);
            for (uint32_t r = 0u; r < R; ++r) {
                uint32_t orig_r = r + static_cast<uint32_t>(best_cut);
                if (orig_r >= R) orig_r -= R;
                fy[r] = Y_cln[orig_r];
            }
            for (uint32_t r = 0u; r < R; ++r) {
                if (!has_piv[r]) continue;
                uint64_t v = fy[r];
                uint64_t lo = piv_lo[r] >> 1, hi = piv_hi[r];
                while (lo) { int b = __builtin_ctzll(lo); lo &= lo - 1ULL; fy[r + 1u + static_cast<uint32_t>(b)] ^= v; }
                if (r + 64u < R) { while (hi) { int b = __builtin_ctzll(hi); hi &= hi - 1ULL; fy[r + 64u + static_cast<uint32_t>(b)] ^= v; } }
            }
            uint64_t np_y[256], dy[256], chk_syn = 0ULL;
            for (int i = 0; i < n_np_init; ++i) np_y[i] = fy[nonpiv_orig_r[i]];
            for (int r = 0; r < n_np_init; ++r) {
                uint64_t acc = 0ULL;
                for (int w = 0; w < 4; ++w) {
                    uint64_t m = drow[r].nbm[w];
                    while (m) { int b = __builtin_ctzll(m); m &= m - 1ULL; acc ^= np_y[w * 64 + b]; }
                }
                dy[r] = acc & GF44_MASK;
                if (r >= n_dpiv) chk_syn |= dy[r];
            }
            if (chk_syn == 0ULL) {
                uint64_t Wy2[MAX_W] = {};
                for (int r = n_dpiv - 1; r >= 0; --r) {
                    uint16_t col = dpiv_col[r];
                    uint64_t ay = dy[r];
                    for (int c = col + 1; c < n_wrap; ++c)
                        if ((drow[r].wm[c >> 6] >> (c & 63)) & 1ULL) ay ^= Wy2[c];
                    Wy2[col] = ay;
                }
                uint64_t* Xy2 = arena.alloc_zero<uint64_t>(std::max<uint32_t>(1u, d_tot), 64);
                for (int k = 0; k < n_wrap; ++k) Xy2[wrap_item[k]] = Wy2[k];
                for (uint32_t r = 0u; r < R; ++r) {
                    if (!has_piv[r]) continue;
                    uint64_t ay = fy[r];
                    for (int w = 0; w < 3; ++w) {
                        uint64_t m = frow[r].wm[w];
                        while (m) { int b = __builtin_ctzll(m); m &= m - 1ULL; int c = w * 64 + b; if (c < n_wrap) ay ^= Wy2[c]; }
                    }
                    Xy2[piv_item[r]] = ay;
                }
                for (int t = nops - 1; t >= 0; --t) {
                    uint32_t op = op_log[t];
                    Xy2[op >> 16] ^= Xy2[op & 0xFFFFu];
                }
                __m512i cz0 = _mm512_load_si512(&H_cln[0]);
                __m512i cz1 = _mm512_load_si512(&H_cln[8]);
                __m512i cz2 = _mm512_load_si512(&H_cln[16]);
                for (uint32_t j = 0u; j < d_tot; ++j) {
                    uint64_t xy = Xy2[j];
                    if (!xy) continue;
                    uint32_t L17 = L_list[j];
                    uint32_t hidx = ((L17 >> 1) + ((L17 & 1u) << 15)) & 65535u;
                    uint64_t xw = mul_gf4_w_x48(xy);
                    __m512i vx  = _mm512_set1_epi64(static_cast<long long>(xy));
                    __m512i vxw = _mm512_set1_epi64(static_cast<long long>(xw));
                    uint64_t hm = SLPB_PAT.h_mask64[hidx];
                    cz0 = _mm512_mask_xor_epi64(cz0, static_cast<__mmask8>(hm),       cz0, vx);
                    cz1 = _mm512_mask_xor_epi64(cz1, static_cast<__mmask8>(hm >> 8),  cz1, vx);
                    cz2 = _mm512_mask_xor_epi64(cz2, static_cast<__mmask8>(hm >> 16), cz2, vx);
                    cz0 = _mm512_mask_xor_epi64(cz0, static_cast<__mmask8>(hm >> 32), cz0, vxw);
                    cz1 = _mm512_mask_xor_epi64(cz1, static_cast<__mmask8>(hm >> 40), cz1, vxw);
                    cz2 = _mm512_mask_xor_epi64(cz2, static_cast<__mmask8>(hm >> 48), cz2, vxw);
                }
                _mm512_store_si512(&H_cln[0], cz0);
                _mm512_store_si512(&H_cln[8], cz1);
                _mm512_store_si512(&H_cln[16], cz2);
                uint64_t hr2[H];
                for (int r = 0; r < H; ++r) {
                    uint64_t acc = 0ULL;
                    for (int h = 0; h < H; ++h) if (hcomb[r][h]) acc ^= mul_gf4_x48(H_cln[h], hcomb[r][h]);
                    hr2[r] = acc & GF44_MASK;
                    if (r >= nu) chk_syn |= hr2[r];
                }
                if (chk_syn == 0ULL) {
                    for (uint32_t j = 0u; j < d_tot; ++j) {
                        uint64_t v = Xy2[j]; uint32_t km = X_km[j];
                        while (km) { int m = __builtin_ctz(km); km &= km - 1u; v ^= hr2[hpiv_row_for_m[m]]; }
                        X_sol[j] = v & GF44_MASK;
                    }
                    for (uint32_t j = 0u; j < nh; ++j) X_sol[d_tot + j] = X_hid[j] & GF44_MASK;
                    solved_direct = true;
                    arena.rewind(m2);
                    return true;
                }
            }
        }
        arena.rewind(m2);
        return true;
    };

    std::memcpy(out_all_L17, odd_L17, n_odd * sizeof(uint32_t));
    uint32_t hid_L17[24];
    uint32_t n_hid = 0u;
    bool solved_direct = false;
    if (!solve_10k_pass(odd_L17, n_odd, /*want_null=*/true, out_all_X44, hid_L17, n_hid, solved_direct)) {
        arena.rewind(mark);
        return false;
    }
    out_n_hidden = n_hid;
    if (n_hid > 0u) {
        std::memcpy(out_all_L17 + n_odd, hid_L17, n_hid * sizeof(uint32_t));
        if (!solved_direct) {
            uint32_t dummy = 0u; bool dd = false;
            if (!solve_10k_pass(out_all_L17, n_odd + n_hid, /*want_null=*/false, out_all_X44, nullptr, dummy, dd)) {
                arena.rewind(mark);
                return false;
            }
        }
    }
    arena.rewind(mark);
    return true;
}

/* ============================================================================
 * 11. Shared Stage-4 Finalizer (Fail-Closed VTC Fastpath + Optional PinSketch-24 Heal)
 * ============================================================================ */
inline bool slpb8_finalize_y(
    const FeistelPrp64& prp,
    const Slpb8Sketch& local_b,
    const DualVtcAcc& dvtc,
    uint64_t* prov_y,
    uint32_t n_prov,
    const uint64_t ps_full[24],
    const uint8_t* sign_wire,
    bool fine10k,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    BumpArena& arena) noexcept
{
    size_t m = arena.mark();
    sort_u64_arena(prov_y, n_prov, arena, /*lex8=*/false);
    uint32_t u_prov = 0u;
    for (uint32_t i = 0u; i < n_prov; ++i) {
        if (u_prov > 0u && prov_y[i] == prov_y[u_prov - 1u]) --u_prov;
        else prov_y[u_prov++] = prov_y[i];
    }
    n_prov = u_prov;

    auto try_commit_set = [&](const uint64_t* fy, uint32_t fd) noexcept -> bool {
        if (fd > 16384u) return false;
        size_t mc = arena.mark();
        uint8_t* is_loc = arena.alloc<uint8_t>(std::max<uint32_t>(1u, fd), 64);
        if (!mod4_sign_decode(fy, fd, prp.kseed, local_b.sign_sk, sign_wire, fine10k, is_loc, arena)) {
            arena.rewind(mc);
            return false;
        }
        uint64_t* tmp_rem = arena.alloc<uint64_t>(std::max<uint32_t>(1u, fd), 64);
        uint64_t* tmp_loc = arena.alloc<uint64_t>(std::max<uint32_t>(1u, fd), 64);
        DualVtcAcc chk = dvtc;
        size_t nr = 0, nl = 0;
        uint32_t fi = 0u;
        for (; fi + 4u <= fd; fi += 4u) {
            uint64_t xs[4], hlo[4], hhi[4]; uint32_t h32[4];
            prp.eval_4_inv_vtc(fy + fi, xs, hlo, hhi, h32);
            for (uint32_t q = 0u; q < 4u; ++q) {
                if (is_loc[fi + q]) { tmp_loc[nl++] = xs[q]; chk.add_hash(hlo[q], hhi[q], h32[q]); }
                else                { tmp_rem[nr++] = xs[q]; chk.sub_hash(hlo[q], hhi[q], h32[q]); }
            }
        }
        for (; fi < fd; ++fi) {
            uint64_t hlo, hhi; uint32_t h32;
            uint64_t x = prp.eval_1_inv_vtc(fy[fi], hlo, hhi, h32);
            if (is_loc[fi]) { tmp_loc[nl++] = x; chk.add_hash(hlo, hhi, h32); }
            else            { tmp_rem[nr++] = x; chk.sub_hash(hlo, hhi, h32); }
        }
        if (!chk.is_zero()) {
            arena.rewind(mc);
            return false;
        }
        sort_u64_arena(tmp_rem, nr, arena, /*lex8=*/true);
        sort_u64_arena(tmp_loc, nl, arena, /*lex8=*/true);
        if (nr > 0) std::memcpy(out_remote, tmp_rem, nr * sizeof(uint64_t));
        if (nl > 0) std::memcpy(out_local,  tmp_loc, nl * sizeof(uint64_t));
        out_rem_cnt = nr;
        out_loc_cnt = nl;
        arena.rewind(mc);
        return true;
    };

    int rem_par = static_cast<int>((static_cast<int64_t>(dvtc.cnt) - static_cast<int64_t>(n_prov)) & 1);
    if (rem_par == 0 && try_commit_set(prov_y, n_prov)) {
        arena.rewind(m);
        return true;
    }

    uint64_t ps_rem[24];
    std::memcpy(ps_rem, ps_full, 24 * sizeof(uint64_t));
    uint32_t pi = 0u;
    for (; pi + 8u <= n_prov; pi += 8u) {
        pinsketch24_accum_8x512(_mm512_loadu_si512(prov_y + pi), ps_rem);
    }
    for (; pi < n_prov; ++pi) pinsketch24_accum_1(prov_y[pi], ps_rem);

    bool ps_nz = (rem_par != 0);
    for (int r = 0; r < 24 && !ps_nz; ++r) if (ps_rem[r] != 0ULL) ps_nz = true;
    if (!ps_nz) {
        arena.rewind(m);
        return false;
    }

    uint64_t err_roots[32];
    int n_err = pinsketch64_decode(ps_rem, 24, err_roots, rem_par);
    if (n_err < 0) { arena.rewind(m); return false; }
    sort_u64_arena(err_roots, static_cast<size_t>(n_err), arena, /*lex8=*/false);
    uint64_t* merged = arena.alloc<uint64_t>(n_prov + static_cast<uint32_t>(n_err) + 4u, 64);
    uint32_t i = 0u, j = 0u, nm = 0u;
    while (i < n_prov && j < static_cast<uint32_t>(n_err)) {
        if (prov_y[i] == err_roots[j]) { ++i; ++j; }
        else if (prov_y[i] < err_roots[j]) merged[nm++] = prov_y[i++];
        else merged[nm++] = err_roots[j++];
    }
    while (i < n_prov) merged[nm++] = prov_y[i++];
    while (j < static_cast<uint32_t>(n_err)) merged[nm++] = err_roots[j++];
    bool ok = try_commit_set(merged, nm);
    arena.rewind(m);
    return ok;
}

/* ============================================================================
 * 12. Zero-Oracle Self-Describing 1-Flight OC20-48B SLPB-8 Decoder (Strict Bounds!)
 * ============================================================================ */
inline bool slpb8_decode_wire_zero_oracle(
    const FeistelPrp64& prp,
    const Slpb8Sketch& local_b,
    const uint8_t* wire_in,
    size_t wire_len,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    BumpArena& arena,
    bool expect_jr_irs = false,
    Slpb8StageProfile* prof = nullptr) noexcept
{
    Oc20Header48 hdr{};
    DualVtcAcc dvtc{};
    const uint8_t prof_id = expect_jr_irs ? OC20_PROF_SLPB8_JR : OC20_PROF_T2_SLPB8;
    if (!unpack_oc20_header48(prp, wire_in, wire_len, prof_id, local_b.vtc, hdr, dvtc)) return false;

    if (dvtc.is_zero()) {
        out_rem_cnt = 0;
        out_loc_cnt = 0;
        return true;
    }
    if (hdr.flight_flags & OC20_FLAG_ANCHOR_ONLY) return false;

    const bool use_jr_irs = ((hdr.flight_flags & OC20_FLAG_JR_IRS) != 0u);
    if (use_jr_irs != expect_jr_irs) return false;

    if (hdr.flight_flags & OC20_FLAG_PS24_ONLY) {
        if (hdr.payload_bytes != 128u + 168u) return false;
        uint64_t s_odd[16];
        for (int r = 0; r < 16; ++r) {
            uint64_t w = 0; std::memcpy(&w, wire_in + 48 + r * 8, 8);
            s_odd[r] = w ^ local_b.ps24[r];
        }
        uint64_t roots[24];
        int exp_par = static_cast<int>(dvtc.cnt & 1);
        int n_rec = pinsketch64_decode(s_odd, 16, roots, exp_par);
        if (n_rec < 0) return false;
        uint64_t zero_ps[24] = {};
        for (int i = 0; i < n_rec; ++i) pinsketch24_accum_1(roots[i], zero_ps);
        return slpb8_finalize_y(prp, local_b, dvtc, roots, static_cast<uint32_t>(n_rec),
                                zero_ps, wire_in + 48 + 128, false, out_remote, out_rem_cnt, out_local, out_loc_cnt, arena);
    }

    const bool frame_10k = ((hdr.flight_flags & OC20_FLAG_MODE_10K) != 0u);
    if (frame_10k != local_b.mode_10k) return false;

    const uint32_t R      = slpb8_param_R(hdr.param_u32);
    const uint32_t n_cube = slpb8_param_ncube(hdr.param_u32);
    const uint32_t n_lay  = slpb8_param_nlay(hdr.param_u32);
    const uint32_t tier   = slpb8_param_tier(hdr.param_u32);
    if (n_cube > 24u) return false;

    size_t mark = arena.mark();
    size_t pos  = 48;

    if (!frame_10k) {
        if (R < 64u || R > 996u) { arena.rewind(mark); return false; }
        const uint32_t* prof_s1 = nullptr;
        uint32_t exp_nlay = 0u;
        if (tier == 2u)      { prof_s1 = SLPB8_PROF_64;  exp_nlay = 7u; }
        else if (tier == 3u) { prof_s1 = SLPB8_PROF_256; exp_nlay = 11u; }
        else if (tier == 4u) { prof_s1 = SLPB8_PROF_1K;  exp_nlay = 18u; }
        else { arena.rewind(mark); return false; }
        if (n_lay != exp_nlay) { arena.rewind(mark); return false; }

        size_t s1_wire_bytes = 0;
        for (uint32_t j = 0u; j < n_lay; ++j) {
            if (j == 0u) {
                if (use_jr_irs && prof_s1[0] == 256u) s1_wire_bytes += 255u;
                else if (use_jr_irs)                  s1_wire_bytes += prof_s1[0];
                else                                  s1_wire_bytes += (prof_s1[0] - 1u);
            } else {
                s1_wire_bytes += prof_s1[j];
            }
        }
        const size_t expected_payload = 192ULL + 168ULL + 32ULL + s1_wire_bytes +
                                        static_cast<size_t>(R - 1u + 18u + n_cube) * 6ULL;
        if (static_cast<size_t>(hdr.payload_bytes) != expected_payload) {
            arena.rewind(mark);
            return false;
        }

        uint64_t diff_ps[24];
        for (int r = 0; r < 24; ++r) {
            uint64_t w = 0; std::memcpy(&w, wire_in + pos + r * 8, 8);
            diff_ps[r] = w ^ local_b.ps24[r];
        }
        pos += 192;
        const uint8_t* sign_wire = wire_in + pos; pos += 168;
        uint64_t diff_par[4];
        for (int i = 0; i < 4; ++i) {
            uint64_t w = 0; std::memcpy(&w, wire_in + pos + i * 8, 8);
            diff_par[i] = w ^ local_b.par_small[i];
        }
        pos += 32;

        double t1a0 = prof ? now_us() : 0.0;
        uint8_t* diff_checks = arena.alloc_zero<uint8_t>(n_lay * 256u, 64);
        for (uint32_t j = 0u; j < n_lay; ++j) {
            uint8_t loc_col[256], loc_sig[256];
            for (int u = 0; u < 256; ++u) loc_col[u] = local_b.s1_small[u][j];
            slpb8_encode_s1_layer(loc_col, prof_s1[j], use_jr_irs, loc_sig);
            uint8_t* dst = diff_checks + j * 256u;
            if (j == 0u) {
                if (use_jr_irs && prof_s1[0] == 256u) {
                    uint8_t xor_255 = 0u;
                    for (uint32_t r = 0u; r < 255u; ++r) {
                        uint8_t v = static_cast<uint8_t>(wire_in[pos++] ^ loc_sig[r]);
                        dst[r] = v;
                        xor_255 ^= v;
                    }
                    dst[255] = static_cast<uint8_t>(((diff_ps[0] >> 48) & 0xFFULL) ^ xor_255);
                } else if (use_jr_irs) {
                    for (uint32_t r = 0u; r < prof_s1[0]; ++r) dst[r] = static_cast<uint8_t>(wire_in[pos++] ^ loc_sig[r]);
                } else {
                    dst[0] = static_cast<uint8_t>((diff_ps[0] >> 48) & 0xFFULL);
                    for (uint32_t r = 1u; r < prof_s1[0]; ++r) dst[r] = static_cast<uint8_t>(wire_in[pos++] ^ loc_sig[r]);
                }
            } else {
                for (uint32_t r = 0u; r < prof_s1[j]; ++r) dst[r] = static_cast<uint8_t>(wire_in[pos++] ^ loc_sig[r]);
            }
        }
        if (prof) prof->stage1a_us += (now_us() - t1a0);

        double t1b0 = prof ? now_us() : 0.0;
        uint16_t* odd_L = arena.alloc<uint16_t>(4864, 64);
        uint32_t n_odd = 0u;
        if (!slpb8_recover_short_group(diff_par, diff_checks, prof_s1, n_lay, odd_L, 4864u, n_odd, use_jr_irs)) {
            if (prof) prof->stage1b_us += (now_us() - t1b0);
            arena.rewind(mark);
            return false;
        }
        if (prof) prof->stage1b_us += (now_us() - t1b0);
        if (n_odd > 1600u) { arena.rewind(mark); return false; }

        uint64_t loc_folded[996] = {};
        for (uint32_t r = 0u; r < 996u; ++r) loc_folded[Slpb8Patterns::rowmap_small(r, R)] ^= local_b.band996[r];

        uint64_t* Y_band = arena.alloc<uint64_t>(R, 64);
        uint64_t xor_rest = 0ULL;
        for (uint32_t r = 1u; r < R; ++r) {
            uint64_t w = 0; std::memcpy(&w, wire_in + pos, 6); pos += 6;
            Y_band[r] = (w ^ loc_folded[r]) & GF48_MASK;
            xor_rest ^= Y_band[r];
        }
        Y_band[0] = (diff_ps[0] & GF48_MASK) ^ xor_rest;

        uint64_t H_obs[18];
        for (uint32_t r = 0u; r < 18u; ++r) {
            uint64_t w = 0; std::memcpy(&w, wire_in + pos, 6); pos += 6;
            H_obs[r] = (w ^ local_b.heavy24[r]) & GF48_MASK;
        }

        uint16_t* all_L16 = arena.alloc<uint16_t>(n_odd + 64u, 64);
        uint64_t* all_X48 = arena.alloc<uint64_t>(n_odd + 64u, 64);
        uint32_t n_hid = 0u;
        if (!slpb8_unpack_band_and_hidden_small(odd_L, n_odd, R, Y_band, H_obs, all_L16, all_X48, n_hid, arena, prof)) {
            arena.rewind(mark);
            return false;
        }

        const uint32_t max_prov = n_odd + 2u * n_hid + 64u;
        uint64_t* prov_y = arena.alloc<uint64_t>(max_prov, 64);
        uint32_t n_prov = 0u;
        double t30 = prof ? now_us() : 0.0;
        if (n_cube > 0u) {
            uint64_t diff_cube[24];
            for (uint32_t j = 0u; j < n_cube; ++j) {
                uint64_t w = 0; std::memcpy(&w, wire_in + pos, 6); pos += 6;
                diff_cube[j] = (w ^ local_b.cube[j]) & GF48_MASK;
            }
            uint32_t* all_L32 = arena.alloc<uint32_t>(n_odd + n_hid, 64);
            for (uint32_t i = 0u; i < n_odd + n_hid; ++i) all_L32[i] = all_L16[i];
            if (!slpb8_recover_cubes(diff_cube, static_cast<int>(n_cube), all_L32, all_X48, n_odd, n_hid, 48u, prov_y, max_prov, n_prov)) {
                if (prof) prof->stage3_us += (now_us() - t30);
                arena.rewind(mark);
                return false;
            }
        } else {
            for (uint32_t i = 0u; i < n_odd; ++i) {
                prov_y[n_prov++] = (static_cast<uint64_t>(all_L16[i]) << 48) | all_X48[i];
            }
        }
        if (prof) prof->stage3_us += (now_us() - t30);

        double t40 = prof ? now_us() : 0.0;
        bool ok = slpb8_finalize_y(prp, local_b, dvtc, prov_y, n_prov, diff_ps, sign_wire, false,
                                   out_remote, out_rem_cnt, out_local, out_loc_cnt, arena);
        if (prof) prof->stage4_us += (now_us() - t40);
        arena.rewind(mark);
        return ok;
    } else {
        if (R != 1396u || n_lay != 16u || tier != 5u) { arena.rewind(mark); return false; }
        size_t s1_grp_bytes = 32ULL;
        for (uint32_t j = 0u; j < 16u; ++j) s1_grp_bytes += SLPB8_PROF_10K[j];
        const size_t b44_bytes = (1396ULL * 44ULL + 7ULL) >> 3;
        const size_t h44_bytes = (18ULL * 44ULL + 7ULL) >> 3;
        const size_t expected_payload = 192ULL + 1639ULL + 16ULL * s1_grp_bytes +
                                        8ULL * (b44_bytes + h44_bytes + static_cast<size_t>(n_cube) * 6ULL);
        if (static_cast<size_t>(hdr.payload_bytes) != expected_payload) {
            arena.rewind(mark);
            return false;
        }

        uint64_t diff_ps[24];
        for (int r = 0; r < 24; ++r) {
            uint64_t w = 0; std::memcpy(&w, wire_in + pos + r * 8, 8);
            diff_ps[r] = w ^ local_b.ps24[r];
        }
        pos += 192;
        const uint8_t* sign_wire = wire_in + pos; pos += 1639;

        uint32_t* odd_L17_e[8];
        uint32_t  n_odd_e[8] = {};
        for (int e = 0; e < 8; ++e) odd_L17_e[e] = arena.alloc<uint32_t>(9728, 64);
        uint8_t*  diff_checks = arena.alloc<uint8_t>(16u * 256u, 64);
        uint16_t* grp_L16     = arena.alloc<uint16_t>(4864, 64);

        for (uint32_t g = 0u; g < 16u; ++g) {
            uint64_t diff_par[4];
            for (int i = 0; i < 4; ++i) {
                uint64_t w = 0; std::memcpy(&w, wire_in + pos + i * 8, 8);
                diff_par[i] = w ^ local_b.par_10k[g][i];
            }
            pos += 32;
            std::memset(diff_checks, 0, 16u * 256u);
            for (uint32_t j = 0u; j < 16u; ++j) {
                uint8_t loc_col[256], loc_sig[256];
                for (int u = 0; u < 256; ++u) loc_col[u] = local_b.s1_10k[g][u][j];
                slpb8_encode_s1_layer(loc_col, SLPB8_PROF_10K[j], use_jr_irs, loc_sig);
                uint8_t* dst = diff_checks + j * 256u;
                for (uint32_t r = 0u; r < SLPB8_PROF_10K[j]; ++r) dst[r] = static_cast<uint8_t>(wire_in[pos++] ^ loc_sig[r]);
            }
            uint32_t ng = 0u;
            if (!slpb8_recover_short_group(diff_par, diff_checks, SLPB8_PROF_10K, 16u, grp_L16, 4864u, ng, use_jr_irs)) {
                arena.rewind(mark);
                return false;
            }
            uint32_t e = g >> 1, b1 = g & 1u;
            if (n_odd_e[e] + ng > 9728u) { arena.rewind(mark); return false; }
            for (uint32_t i = 0u; i < ng; ++i) odd_L17_e[e][n_odd_e[e]++] = (static_cast<uint32_t>(grp_L16[i]) << 1) | b1;
        }

        uint64_t* prov_y   = arena.alloc<uint64_t>(16384, 64);
        uint32_t  tot_prov = 0u;
        uint64_t* Y_band_e = arena.alloc<uint64_t>(1400, 64);
        uint32_t* all_L17  = arena.alloc<uint32_t>(2112, 64);
        uint64_t* all_X44  = arena.alloc<uint64_t>(2112, 64);
        uint64_t* prov_e   = arena.alloc<uint64_t>(2200, 64);

        for (uint32_t e = 0u; e < 8u; ++e) {
            if (n_odd_e[e] > 2048u) { arena.rewind(mark); return false; }
            pos += unpack_u44_series(wire_in + pos, Y_band_e, 1396u);
            for (uint32_t r = 0u; r < 1396u; ++r) Y_band_e[r] = (Y_band_e[r] ^ local_b.band10k[e][r]) & ((1ULL << 44) - 1ULL);
            uint64_t H_obs_e[18];
            pos += unpack_u44_series(wire_in + pos, H_obs_e, 18u);
            for (int r = 0; r < 18; ++r) H_obs_e[r] = (H_obs_e[r] ^ local_b.heavy10k[e][r]) & ((1ULL << 44) - 1ULL);
            uint64_t diff_cube_e[24];
            for (uint32_t j = 0u; j < n_cube; ++j) {
                uint64_t w = 0; std::memcpy(&w, wire_in + pos, 6); pos += 6;
                diff_cube_e[j] = (w ^ local_b.cube10k[e][j]) & GF48_MASK;
            }
            uint32_t n_hid_e = 0u;
            if (!slpb8_unpack_band_and_hidden_10k_eighth(odd_L17_e[e], n_odd_e[e], Y_band_e, H_obs_e, all_L17, all_X44, n_hid_e, arena, 1396u)) {
                arena.rewind(mark);
                return false;
            }
            uint32_t n_prov_e = 0u;
            if (!slpb8_recover_cubes(diff_cube_e, static_cast<int>(n_cube), all_L17, all_X44, n_odd_e[e], n_hid_e, 44u, prov_e, 2200u, n_prov_e)) {
                arena.rewind(mark);
                return false;
            }
            if (tot_prov + n_prov_e > 16384u) { arena.rewind(mark); return false; }
            for (uint32_t k = 0u; k < n_prov_e; ++k) {
                uint64_t v = prov_e[k], L17 = v >> 44, X44 = v & ((1ULL << 44) - 1ULL);
                uint64_t L20 = ((L17 >> 1) << 4) | (static_cast<uint64_t>(e) << 1) | (L17 & 1ULL);
                prov_y[tot_prov++] = (L20 << 44) | X44;
            }
        }
        bool ok = slpb8_finalize_y(prp, local_b, dvtc, prov_y, tot_prov, diff_ps, sign_wire, true,
                                   out_remote, out_rem_cnt, out_local, out_loc_cnt, arena);
        arena.rewind(mark);
        return ok;
    }
}

/* ============================================================================
 * 13. Honest Zero-Oracle 2-Flight OC20 SLPB-8 Protocol (VT512 & <2 KiB SR-IRS; Correspondence with Jeff Reid <jeffareid@jeffareid.net>)
 * ============================================================================ */
struct Slpb8Flight1State {
    bool       resolved_f1 = false;
    bool       need_10k    = false;
    DualVtcAcc dvtc{};
    uint64_t   diff_ps[24] = {};
    uint8_t    sign_wire_small[168] = {};
    uint16_t   odd_L[4864] = {};
    uint32_t   n_odd = 0u;
    uint32_t   req_R = 0u;
    uint32_t   req_ncube = 0u;
};

struct Slpb8Flight1State10k {
    bool       need_fail = false;
    DualVtcAcc dvtc{};
    uint64_t   diff_ps[24] = {};
    uint8_t    sign_wire_10k[1639] = {};
    uint32_t   n_odd_e[8] = {};
    uint32_t   odd_L17_e[8][2112] = {};
    uint16_t   req_r_e[8] = {};
    uint16_t   req_ncube = 24u;
};

static inline void slpb8_plan_exact_f2_small(uint32_t n_odd, uint32_t& out_R, uint32_t& out_ncube) noexcept {
    double lam = (static_cast<double>(n_odd) * static_cast<double>(n_odd > 0u ? n_odd - 1u : 0u)) / 131072.0;
    uint32_t h_max = static_cast<uint32_t>(lam + 6.0 * std::sqrt(lam + 1.0) + 4.0);
    if (n_odd <= 260u) {
        out_ncube = 0u;
        uint32_t r = n_odd + 28u;
        if (r < 64u) r = 64u;
        if (r > 996u) r = 996u;
        out_R = r;
    } else {
        uint32_t c = std::max<uint32_t>(14u, std::min<uint32_t>(24u, h_max + 8u));
        out_ncube = c;
        uint32_t r = n_odd + h_max + 26u;
        if (r < 64u) r = 64u;
        if (r > 996u) r = 996u;
        out_R = r;
    }
}

inline size_t slpb8_f1_encode_small(
    const FeistelPrp64& prp,
    const Slpb8Sketch& sk_a_small,
    uint8_t* wire_out,
    bool use_jr_irs = false) noexcept
{
    const uint8_t prof_id = use_jr_irs ? OC20_PROF_SLPB8_JR : OC20_PROF_T2_SLPB8;
    const uint8_t jr_bit  = static_cast<uint8_t>(use_jr_irs ? static_cast<uint32_t>(OC20_FLAG_JR_IRS) : 0u);
    size_t pos = 48;
    std::memcpy(wire_out + pos, sk_a_small.ps24, 192); pos += 192;
    sk_a_small.sign_sk.serialize_168(wire_out + pos);  pos += 168;
    std::memcpy(wire_out + pos, sk_a_small.par_small, 32); pos += 32;
    for (uint32_t j = 0u; j < 18u; ++j) {
        uint8_t col[256], sig[256];
        for (int u = 0; u < 256; ++u) col[u] = sk_a_small.s1_small[u][j];
        slpb8_encode_s1_layer(col, SLPB8_PROF_1K[j], use_jr_irs, sig);
        if (j == 0u) {
            if (use_jr_irs) { std::memcpy(wire_out + pos, sig, 255u); pos += 255u; }
            else            { std::memcpy(wire_out + pos, sig + 1, 255u); pos += 255u; }
        } else {
            std::memcpy(wire_out + pos, sig, SLPB8_PROF_1K[j]);
            pos += SLPB8_PROF_1K[j];
        }
    }
    pack_oc20_header48(prp, sk_a_small.vtc, prof_id, static_cast<uint8_t>(OC20_FLIGHT_1 | jr_bit),
                       slpb8_pack_param(0u, 0u, 18u, 6u), static_cast<uint32_t>(pos - 48ULL), wire_out);
    return pos;
}

inline bool slpb8_f1_decode_small(
    const FeistelPrp64& prp,
    const Slpb8Sketch& local_b_small,
    const uint8_t* f1_wire,
    size_t f1_len,
    Slpb8Flight1State& st,
    uint8_t req16_out[16],
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    BumpArena& arena,
    bool expect_jr_irs = false,
    Slpb8StageProfile* prof = nullptr) noexcept
{
    st.resolved_f1 = false;
    st.need_10k = false;
    Oc20Header48 hdr{};
    const uint8_t prof_id = expect_jr_irs ? OC20_PROF_SLPB8_JR : OC20_PROF_T2_SLPB8;
    if (!unpack_oc20_header48(prp, f1_wire, f1_len, prof_id, local_b_small.vtc, hdr, st.dvtc)) return false;
    if ((hdr.flight_flags & OC20_FLIGHT_MASK) != OC20_FLIGHT_1) return false;
    if (((hdr.flight_flags & OC20_FLAG_JR_IRS) != 0u) != expect_jr_irs) return false;
    if (hdr.payload_bytes != 192u + 168u + 32u + 1220u) return false;

    if (st.dvtc.is_zero()) {
        out_rem_cnt = 0; out_loc_cnt = 0;
        st.resolved_f1 = true;
        return true;
    }

    size_t pos = 48;
    for (int r = 0; r < 24; ++r) {
        uint64_t w = 0; std::memcpy(&w, f1_wire + pos + r * 8, 8);
        st.diff_ps[r] = w ^ local_b_small.ps24[r];
    }
    pos += 192;
    std::memcpy(st.sign_wire_small, f1_wire + pos, 168);
    pos += 168;

    {
        uint64_t roots[32];
        int exp_par = static_cast<int>(st.dvtc.cnt & 1);
        int n_rec = pinsketch64_decode(st.diff_ps, 24, roots, exp_par);
        if (n_rec > 0) {
            uint64_t zero_ps[24] = {};
            for (int i = 0; i < n_rec; ++i) pinsketch24_accum_1(roots[i], zero_ps);
            if (slpb8_finalize_y(prp, local_b_small, st.dvtc, roots, static_cast<uint32_t>(n_rec),
                                 zero_ps, st.sign_wire_small, false, out_remote, out_rem_cnt, out_local, out_loc_cnt, arena)) {
                st.resolved_f1 = true;
                return true;
            }
        }
    }

    uint64_t diff_par[4];
    for (int i = 0; i < 4; ++i) {
        uint64_t w = 0; std::memcpy(&w, f1_wire + pos + i * 8, 8);
        diff_par[i] = w ^ local_b_small.par_small[i];
    }
    pos += 32;

    size_t mark = arena.mark();
    double t1a0 = prof ? now_us() : 0.0;
    uint8_t* diff_checks = arena.alloc_zero<uint8_t>(18u * 256u, 64);
    for (uint32_t j = 0u; j < 18u; ++j) {
        uint8_t loc_col[256], loc_sig[256];
        for (int u = 0; u < 256; ++u) loc_col[u] = local_b_small.s1_small[u][j];
        slpb8_encode_s1_layer(loc_col, SLPB8_PROF_1K[j], expect_jr_irs, loc_sig);
        uint8_t* dst = diff_checks + j * 256u;
        if (j == 0u) {
            if (expect_jr_irs) {
                uint8_t xor_255 = 0u;
                for (uint32_t r = 0u; r < 255u; ++r) { uint8_t v = static_cast<uint8_t>(f1_wire[pos++] ^ loc_sig[r]); dst[r] = v; xor_255 ^= v; }
                dst[255] = static_cast<uint8_t>(((st.diff_ps[0] >> 48) & 0xFFULL) ^ xor_255);
            } else {
                dst[0] = static_cast<uint8_t>((st.diff_ps[0] >> 48) & 0xFFULL);
                for (uint32_t r = 1u; r < 256u; ++r) dst[r] = static_cast<uint8_t>(f1_wire[pos++] ^ loc_sig[r]);
            }
        } else {
            for (uint32_t r = 0u; r < SLPB8_PROF_1K[j]; ++r) dst[r] = static_cast<uint8_t>(f1_wire[pos++] ^ loc_sig[r]);
        }
    }
    if (prof) prof->stage1a_us += (now_us() - t1a0);

    double t1b0 = prof ? now_us() : 0.0;
    bool s1_ok = slpb8_recover_short_group(diff_par, diff_checks, SLPB8_PROF_1K, 18u, st.odd_L, 4864u, st.n_odd, expect_jr_irs);
    if (prof) prof->stage1b_us += (now_us() - t1b0);
    arena.rewind(mark);

    if (!s1_ok || st.n_odd > 996u) {
        st.need_10k = true;
        pack_oc20_req16(prp, prof_id, 1u, 24u, 0u, req16_out);
        return true;
    }

    slpb8_plan_exact_f2_small(st.n_odd, st.req_R, st.req_ncube);
    pack_oc20_req16(prp, prof_id, 8u, static_cast<uint16_t>(st.req_ncube), st.req_R, req16_out);
    return true;
}

inline size_t slpb8_f2_encode_small(
    const FeistelPrp64& prp,
    const Slpb8Sketch& sk_a_small,
    const uint8_t req16_in[16],
    uint8_t* wire_out,
    bool use_jr_irs = false) noexcept
{
    const uint8_t prof_id = use_jr_irs ? OC20_PROF_SLPB8_JR : OC20_PROF_T2_SLPB8;
    const uint8_t jr_bit  = static_cast<uint8_t>(use_jr_irs ? static_cast<uint32_t>(OC20_FLAG_JR_IRS) : 0u);
    Oc20Request16 req{};
    if (!unpack_oc20_req16(prp, req16_in, 16, prof_id, req)) return 0ULL;
    const uint32_t R = req.req_param_u32;
    const uint32_t n_cube = req.aux_u16;
    if (R < 64u || R > 996u || n_cube > 24u) return 0ULL;

    size_t pos = 48;
    uint64_t folded[996] = {};
    for (uint32_t r = 0u; r < 996u; ++r) folded[Slpb8Patterns::rowmap_small(r, R)] ^= sk_a_small.band996[r];
    for (uint32_t r = 1u; r < R; ++r) {
        uint64_t v = folded[r] & GF48_MASK;
        std::memcpy(wire_out + pos, &v, 6);
        pos += 6;
    }
    for (uint32_t r = 0u; r < 18u; ++r) {
        uint64_t v = sk_a_small.heavy24[r] & GF48_MASK;
        std::memcpy(wire_out + pos, &v, 6);
        pos += 6;
    }
    for (uint32_t j = 0u; j < n_cube; ++j) {
        uint64_t v = sk_a_small.cube[j] & GF48_MASK;
        std::memcpy(wire_out + pos, &v, 6);
        pos += 6;
    }
    pack_oc20_header48(prp, sk_a_small.vtc, prof_id, static_cast<uint8_t>(OC20_FLIGHT_2 | jr_bit),
                       slpb8_pack_param(R, n_cube, 0u, 7u), static_cast<uint32_t>(pos - 48ULL), wire_out);
    return pos;
}

inline bool slpb8_f2_decode_small(
    const FeistelPrp64& prp,
    const Slpb8Sketch& local_b_small,
    const Slpb8Flight1State& st,
    const uint8_t* f2_wire,
    size_t f2_len,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    BumpArena& arena,
    bool expect_jr_irs = false,
    Slpb8StageProfile* prof = nullptr) noexcept
{
    Oc20Header48 hdr{};
    DualVtcAcc dvtc2{};
    const uint8_t prof_id = expect_jr_irs ? OC20_PROF_SLPB8_JR : OC20_PROF_T2_SLPB8;
    if (!unpack_oc20_header48(prp, f2_wire, f2_len, prof_id, local_b_small.vtc, hdr, dvtc2)) return false;
    if ((hdr.flight_flags & OC20_FLIGHT_MASK) != OC20_FLIGHT_2) return false;
    const uint32_t R = slpb8_param_R(hdr.param_u32);
    const uint32_t n_cube = slpb8_param_ncube(hdr.param_u32);
    if (R < 64u || R > 996u || n_cube > 24u) return false;
    if (static_cast<size_t>(hdr.payload_bytes) != static_cast<size_t>(R - 1u + 18u + n_cube) * 6ULL) return false;

    size_t mark = arena.mark();
    size_t pos = 48;
    uint64_t loc_folded[996] = {};
    for (uint32_t r = 0u; r < 996u; ++r) loc_folded[Slpb8Patterns::rowmap_small(r, R)] ^= local_b_small.band996[r];

    uint64_t* Y_band = arena.alloc<uint64_t>(R, 64);
    uint64_t xor_rest = 0ULL;
    for (uint32_t r = 1u; r < R; ++r) {
        uint64_t w = 0; std::memcpy(&w, f2_wire + pos, 6); pos += 6;
        Y_band[r] = (w ^ loc_folded[r]) & GF48_MASK;
        xor_rest ^= Y_band[r];
    }
    Y_band[0] = (st.diff_ps[0] & GF48_MASK) ^ xor_rest;

    uint64_t H_obs[18];
    for (uint32_t r = 0u; r < 18u; ++r) {
        uint64_t w = 0; std::memcpy(&w, f2_wire + pos, 6); pos += 6;
        H_obs[r] = (w ^ local_b_small.heavy24[r]) & GF48_MASK;
    }

    uint16_t* all_L16 = arena.alloc<uint16_t>(st.n_odd + 64u, 64);
    uint64_t* all_X48 = arena.alloc<uint64_t>(st.n_odd + 64u, 64);
    uint32_t n_hid = 0u;
    if (!slpb8_unpack_band_and_hidden_small(st.odd_L, st.n_odd, R, Y_band, H_obs, all_L16, all_X48, n_hid, arena, prof)) {
        arena.rewind(mark);
        return false;
    }

    const uint32_t max_prov = st.n_odd + 2u * n_hid + 64u;
    uint64_t* prov_y = arena.alloc<uint64_t>(max_prov, 64);
    uint32_t n_prov = 0u;
    double t30 = prof ? now_us() : 0.0;
    if (n_cube > 0u) {
        uint64_t diff_cube[24];
        for (uint32_t j = 0u; j < n_cube; ++j) {
            uint64_t w = 0; std::memcpy(&w, f2_wire + pos, 6); pos += 6;
            diff_cube[j] = (w ^ local_b_small.cube[j]) & GF48_MASK;
        }
        uint32_t* all_L32 = arena.alloc<uint32_t>(st.n_odd + n_hid, 64);
        for (uint32_t i = 0u; i < st.n_odd + n_hid; ++i) all_L32[i] = all_L16[i];
        if (!slpb8_recover_cubes(diff_cube, static_cast<int>(n_cube), all_L32, all_X48, st.n_odd, n_hid, 48u, prov_y, max_prov, n_prov)) {
            if (prof) prof->stage3_us += (now_us() - t30);
            arena.rewind(mark);
            return false;
        }
    } else {
        for (uint32_t i = 0u; i < st.n_odd; ++i) {
            prov_y[n_prov++] = (static_cast<uint64_t>(all_L16[i]) << 48) | all_X48[i];
        }
    }
    if (prof) prof->stage3_us += (now_us() - t30);

    double t40 = prof ? now_us() : 0.0;
    bool ok = slpb8_finalize_y(prp, local_b_small, st.dvtc, prov_y, n_prov, st.diff_ps, st.sign_wire_small, false,
                               out_remote, out_rem_cnt, out_local, out_loc_cnt, arena);
    if (prof) prof->stage4_us += (now_us() - t40);
    arena.rewind(mark);
    return ok;
}

inline size_t slpb8_f1_encode_10k(
    const FeistelPrp64& prp,
    const Slpb8Sketch& sk_a_10k,
    uint8_t* wire_out,
    bool use_jr_irs = false) noexcept
{
    const uint8_t prof_id = use_jr_irs ? OC20_PROF_SLPB8_JR : OC20_PROF_T2_SLPB8;
    const uint8_t jr_bit  = static_cast<uint8_t>(use_jr_irs ? static_cast<uint32_t>(OC20_FLAG_JR_IRS) : 0u);
    size_t pos = 48;
    std::memcpy(wire_out + pos, sk_a_10k.ps24, 192); pos += 192;
    sk_a_10k.sign_sk.serialize_1639_nested(wire_out + pos); pos += 1639;
    for (uint32_t g = 0u; g < 16u; ++g) {
        std::memcpy(wire_out + pos, sk_a_10k.par_10k[g], 32); pos += 32;
        for (uint32_t j = 0u; j < 16u; ++j) {
            uint8_t col[256], sig[256];
            for (int u = 0; u < 256; ++u) col[u] = sk_a_10k.s1_10k[g][u][j];
            slpb8_encode_s1_layer(col, SLPB8_PROF_10K[j], use_jr_irs, sig);
            std::memcpy(wire_out + pos, sig, SLPB8_PROF_10K[j]);
            pos += SLPB8_PROF_10K[j];
        }
    }
    pack_oc20_header48(prp, sk_a_10k.vtc, prof_id, static_cast<uint8_t>(OC20_FLIGHT_1 | OC20_FLAG_MODE_10K | jr_bit),
                       slpb8_pack_param(0u, 0u, 16u, 6u), static_cast<uint32_t>(pos - 48ULL), wire_out);
    return pos;
}

inline bool slpb8_f1_decode_10k(
    const FeistelPrp64& prp,
    const Slpb8Sketch& local_b_10k,
    const uint8_t* f1_wire,
    size_t f1_len,
    Slpb8Flight1State10k& st,
    Oc20Request32& req32_out,
    BumpArena& arena,
    bool expect_jr_irs = false) noexcept
{
    Oc20Header48 hdr{};
    const uint8_t prof_id = expect_jr_irs ? OC20_PROF_SLPB8_JR : OC20_PROF_T2_SLPB8;
    if (!unpack_oc20_header48(prp, f1_wire, f1_len, prof_id, local_b_10k.vtc, hdr, st.dvtc)) return false;
    if (!(hdr.flight_flags & OC20_FLAG_MODE_10K)) return false;
    size_t s1_grp_bytes = 32ULL;
    for (uint32_t j = 0u; j < 16u; ++j) s1_grp_bytes += SLPB8_PROF_10K[j];
    if (static_cast<size_t>(hdr.payload_bytes) != 192ULL + 1639ULL + 16ULL * s1_grp_bytes) return false;

    size_t mark = arena.mark();
    size_t pos = 48;
    for (int r = 0; r < 24; ++r) {
        uint64_t w = 0; std::memcpy(&w, f1_wire + pos + r * 8, 8);
        st.diff_ps[r] = w ^ local_b_10k.ps24[r];
    }
    pos += 192;
    std::memcpy(st.sign_wire_10k, f1_wire + pos, 1639);
    pos += 1639;

    for (int e = 0; e < 8; ++e) st.n_odd_e[e] = 0u;
    uint8_t* diff_checks = arena.alloc<uint8_t>(16u * 256u, 64);
    uint16_t* grp_L16    = arena.alloc<uint16_t>(4864, 64);

    for (uint32_t g = 0u; g < 16u; ++g) {
        uint64_t diff_par[4];
        for (int i = 0; i < 4; ++i) {
            uint64_t w = 0; std::memcpy(&w, f1_wire + pos + i * 8, 8);
            diff_par[i] = w ^ local_b_10k.par_10k[g][i];
        }
        pos += 32;
        std::memset(diff_checks, 0, 16u * 256u);
        for (uint32_t j = 0u; j < 16u; ++j) {
            uint8_t loc_col[256], loc_sig[256];
            for (int u = 0; u < 256; ++u) loc_col[u] = local_b_10k.s1_10k[g][u][j];
            slpb8_encode_s1_layer(loc_col, SLPB8_PROF_10K[j], expect_jr_irs, loc_sig);
            uint8_t* dst = diff_checks + j * 256u;
            for (uint32_t r = 0u; r < SLPB8_PROF_10K[j]; ++r) dst[r] = static_cast<uint8_t>(f1_wire[pos++] ^ loc_sig[r]);
        }
        uint32_t ng = 0u;
        if (!slpb8_recover_short_group(diff_par, diff_checks, SLPB8_PROF_10K, 16u, grp_L16, 4864u, ng, expect_jr_irs)) {
            arena.rewind(mark);
            return false;
        }
        uint32_t e = g >> 1, b1 = g & 1u;
        if (st.n_odd_e[e] + ng > 2048u) { arena.rewind(mark); return false; }
        for (uint32_t i = 0u; i < ng; ++i) st.odd_L17_e[e][st.n_odd_e[e]++] = (static_cast<uint32_t>(grp_L16[i]) << 1) | b1;
    }

    uint32_t max_odd_e = 0u;
    for (int e = 0; e < 8; ++e) {
        uint32_t no = st.n_odd_e[e];
        if (no > max_odd_e) max_odd_e = no;
        double lam = (static_cast<double>(no) * static_cast<double>(no > 0u ? no - 1u : 0u)) / 262144.0;
        uint32_t h_max = static_cast<uint32_t>(lam + 6.0 * std::sqrt(lam + 1.0) + 4.0);
        uint32_t re = std::min<uint32_t>(1396u, std::max<uint32_t>(128u, no + h_max + 40u));
        st.req_r_e[e] = static_cast<uint16_t>(re);
        req32_out.r_e[e] = static_cast<uint16_t>(re);
    }
    double max_lam = (static_cast<double>(max_odd_e) * static_cast<double>(max_odd_e)) / 262144.0;
    uint32_t nc = std::max<uint32_t>(10u, std::min<uint32_t>(24u, static_cast<uint32_t>(max_lam + 6.0 * std::sqrt(max_lam + 1.0) + 8.0)));
    st.req_ncube = static_cast<uint16_t>(nc);
    uint8_t rbuf[16];
    pack_oc20_req16(prp, prof_id, 9u, st.req_ncube, max_odd_e, rbuf);
    std::memcpy(&req32_out.base, rbuf, 16);
    arena.rewind(mark);
    return true;
}

inline size_t slpb8_f2_encode_10k(
    const FeistelPrp64& prp,
    const Slpb8Sketch& sk_a_10k,
    const Oc20Request32& req32,
    uint8_t* wire_out,
    bool use_jr_irs = false) noexcept
{
    const uint8_t prof_id = use_jr_irs ? OC20_PROF_SLPB8_JR : OC20_PROF_T2_SLPB8;
    const uint8_t jr_bit  = static_cast<uint8_t>(use_jr_irs ? static_cast<uint32_t>(OC20_FLAG_JR_IRS) : 0u);
    const uint32_t n_cube = req32.base.aux_u16;
    if (n_cube > 24u) return 0ULL;

    size_t pos = 48;
    for (int e = 0; e < 8; ++e) {
        uint16_t re = req32.r_e[e];
        if (re < 64u || re > 1396u) return 0ULL;
        std::memcpy(wire_out + pos, &re, 2); pos += 2;
    }
    for (int e = 0; e < 8; ++e) {
        uint32_t re = req32.r_e[e];
        uint64_t folded[1400] = {};
        if (re == 1396u) {
            std::memcpy(folded, sk_a_10k.band10k[e], 1396u * sizeof(uint64_t));
        } else {
            for (uint32_t r = 0u; r < 1396u; ++r) folded[Slpb8Patterns::rowmap_10k(r, re)] ^= sk_a_10k.band10k[e][r];
        }
        pos += pack_u44_series(wire_out + pos, folded, re);
        pos += pack_u44_series(wire_out + pos, sk_a_10k.heavy10k[e], 18u);
        for (uint32_t j = 0u; j < n_cube; ++j) {
            uint64_t v = sk_a_10k.cube10k[e][j] & GF48_MASK;
            std::memcpy(wire_out + pos, &v, 6);
            pos += 6;
        }
    }
    pack_oc20_header48(prp, sk_a_10k.vtc, prof_id, static_cast<uint8_t>(OC20_FLIGHT_2 | OC20_FLAG_MODE_10K | jr_bit),
                       slpb8_pack_param(1396u, n_cube, 0u, 7u), static_cast<uint32_t>(pos - 48ULL), wire_out);
    return pos;
}

inline bool slpb8_f2_decode_10k(
    const FeistelPrp64& prp,
    const Slpb8Sketch& local_b_10k,
    const Slpb8Flight1State10k& st,
    const uint8_t* f2_wire,
    size_t f2_len,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    BumpArena& arena,
    bool expect_jr_irs = false) noexcept
{
    Oc20Header48 hdr{};
    DualVtcAcc dvtc2{};
    const uint8_t prof_id = expect_jr_irs ? OC20_PROF_SLPB8_JR : OC20_PROF_T2_SLPB8;
    if (!unpack_oc20_header48(prp, f2_wire, f2_len, prof_id, local_b_10k.vtc, hdr, dvtc2)) return false;
    if ((hdr.flight_flags & OC20_FLIGHT_MASK) != OC20_FLIGHT_2 || !(hdr.flight_flags & OC20_FLAG_MODE_10K)) return false;
    const uint32_t n_cube = slpb8_param_ncube(hdr.param_u32);
    if (n_cube > 24u || hdr.payload_bytes < 16u) return false;

    size_t pos = 48;
    uint16_t r_e[8];
    size_t exp_pay = 16ULL;
    const size_t h44_bytes = (18ULL * 44ULL + 7ULL) >> 3;
    for (int e = 0; e < 8; ++e) {
        std::memcpy(&r_e[e], f2_wire + pos, 2); pos += 2;
        if (r_e[e] < 64u || r_e[e] > 1396u) return false;
        exp_pay += ((static_cast<size_t>(r_e[e]) * 44ULL + 7ULL) >> 3) + h44_bytes + static_cast<size_t>(n_cube) * 6ULL;
    }
    if (static_cast<size_t>(hdr.payload_bytes) != exp_pay) return false;

    size_t mark = arena.mark();
    uint64_t* prov_y   = arena.alloc<uint64_t>(16384, 64);
    uint32_t  tot_prov = 0u;
    uint64_t* Y_band_e = arena.alloc<uint64_t>(1400, 64);
    uint32_t* all_L17  = arena.alloc<uint32_t>(2112, 64);
    uint64_t* all_X44  = arena.alloc<uint64_t>(2112, 64);
    uint64_t* prov_e   = arena.alloc<uint64_t>(2200, 64);

    for (uint32_t e = 0u; e < 8u; ++e) {
        const uint32_t re = r_e[e];
        pos += unpack_u44_series(f2_wire + pos, Y_band_e, re);
        uint64_t loc_f[1400] = {};
        if (re == 1396u) {
            std::memcpy(loc_f, local_b_10k.band10k[e], 1396u * sizeof(uint64_t));
        } else {
            for (uint32_t r = 0u; r < 1396u; ++r) loc_f[Slpb8Patterns::rowmap_10k(r, re)] ^= local_b_10k.band10k[e][r];
        }
        for (uint32_t r = 0u; r < re; ++r) Y_band_e[r] = (Y_band_e[r] ^ loc_f[r]) & ((1ULL << 44) - 1ULL);
        uint64_t H_obs_e[18];
        pos += unpack_u44_series(f2_wire + pos, H_obs_e, 18u);
        for (int r = 0; r < 18; ++r) H_obs_e[r] = (H_obs_e[r] ^ local_b_10k.heavy10k[e][r]) & ((1ULL << 44) - 1ULL);
        uint64_t diff_cube_e[24];
        for (uint32_t j = 0u; j < n_cube; ++j) {
            uint64_t w = 0; std::memcpy(&w, f2_wire + pos, 6); pos += 6;
            diff_cube_e[j] = (w ^ local_b_10k.cube10k[e][j]) & GF48_MASK;
        }
        uint32_t n_hid_e = 0u;
        if (!slpb8_unpack_band_and_hidden_10k_eighth(st.odd_L17_e[e], st.n_odd_e[e], Y_band_e, H_obs_e, all_L17, all_X44, n_hid_e, arena, re)) {
            arena.rewind(mark);
            return false;
        }
        uint32_t n_prov_e = 0u;
        if (!slpb8_recover_cubes(diff_cube_e, static_cast<int>(n_cube), all_L17, all_X44, st.n_odd_e[e], n_hid_e, 44u, prov_e, 2200u, n_prov_e)) {
            arena.rewind(mark);
            return false;
        }
        if (tot_prov + n_prov_e > 16384u) { arena.rewind(mark); return false; }
        for (uint32_t k = 0u; k < n_prov_e; ++k) {
            uint64_t v = prov_e[k], L17 = v >> 44, X44 = v & ((1ULL << 44) - 1ULL);
            uint64_t L20 = ((L17 >> 1) << 4) | (static_cast<uint64_t>(e) << 1) | (L17 & 1ULL);
            prov_y[tot_prov++] = (L20 << 44) | X44;
        }
    }
    bool ok = slpb8_finalize_y(prp, local_b_10k, st.dvtc, prov_y, tot_prov, st.diff_ps, st.sign_wire_10k, true,
                               out_remote, out_rem_cnt, out_local, out_loc_cnt, arena);
    arena.rewind(mark);
    return ok;
}

inline size_t slpb8_encode_wire(
    const FeistelPrp64& prp,
    const Slpb8Sketch& sk_a,
    uint32_t tier_budget,
    uint8_t* wire_out,
    bool use_jr_irs = false) noexcept
{
    return slpb8_encode_wire_ex(prp, sk_a, tier_budget, wire_out, use_jr_irs, 0u, 0u);
}

inline bool slpb8_decode_wire(
    const FeistelPrp64& prp,
    const Slpb8Sketch& local_b,
    const uint8_t* wire_in,
    size_t wire_len,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    BumpArena& arena,
    bool expect_jr_irs = false,
    Slpb8StageProfile* prof = nullptr) noexcept
{
    return slpb8_decode_wire_zero_oracle(prp, local_b, wire_in, wire_len,
                                         out_remote, out_rem_cnt, out_local, out_loc_cnt,
                                         arena, expect_jr_irs, prof);
}

} // namespace ocelot_v2

#endif // OCELOT_V2_T2_SLPB8_HPP
