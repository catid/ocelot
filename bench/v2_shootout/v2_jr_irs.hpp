/*
 * OCELOT_2.0 Wave B — Isolated Jeff Reid Stage-1 256-Bucket IRS Remainder Sketch:
 *   S(x) mod g_r(x) + E_last = S(beta_r) ^ S[255]  (exact m = r + 1 wire bytes!)
 *
 * Self-reciprocal polynomial constant-sharing & 128 B paired-ZMM schedule:
 * Correspondence with Jeff Reid <jeffareid@jeffareid.net>
 *
 * Key properties:
 *   - Compact L1D-resident palindromic generator table (< 2 KiB total vs 576 KiB VT512!).
 *   - 100% homomorphic: (R_A ^ R_B, E_A ^ E_B) == sketch(S_A ^ S_B).
 *   - Exact Extended-RS(256) MDS decoding power (m consecutive roots when S[255] == 0,
 *     m - 1 consecutive roots when S[255] != 0; m == 256 sends raw bytes with 0 DFT).
 *   - Zero hot-path heap allocations (-fno-exceptions -fno-rtti -fno-lto), 0 %zmm spills.
 */
#ifndef OCELOT_V2_JR_IRS_HPP
#define OCELOT_V2_JR_IRS_HPP

#include <type_traits>
#include <utility>
#include "v2_common.hpp"

namespace ocelot_v2 {

/* Compact < 2 KiB L1D cache of self-reciprocal generator polynomials for SLPB8 & T5C profiles!
 * For degree r = m - 1 in [1..254]:
 *   - Even r = 2t:     b = 128 - t,       roots alpha^{128-t .. 127+t}, t unique constants
 *   - Odd  r = 2t + 1: b = (255 - t)%255, roots alpha^{-t .. 0 .. +t},  t unique constants
 *   - Next consecutive root: beta_last = alpha^{(b + r) % 255} (carries S[255] cleanly!). */
struct alignas(64) JrSelfRecipCache {
    static constexpr size_t MAX_HALF_BYTES = 896; // 640 B actual for all 24 SLPB8/T5C profiles!
    uint8_t  half_coefs[MAX_HALF_BYTES]; // palindromic half g[1 .. r/2] (g[0] = g[r] = 1 implicit)
    uint16_t off[256];                   // byte offset in half_coefs (0xFFFF = not pre-cached)
    uint8_t  b_start[256];               // starting exponent b for degree r = m - 1
    uint8_t  beta_last[256];             // alpha^{(b + r) % 255}
    uint16_t used_bytes = 0;

    static inline void compute_poly_raw(uint32_t r, uint8_t* g_full, uint8_t& b_out, uint8_t& beta_out) noexcept {
        uint32_t t = r >> 1;
        uint32_t b = (r & 1u) ? ((255u - t) % 255u) : (128u - t);
        b_out = static_cast<uint8_t>(b);
        beta_out = G256.exp[(b + r) % 255u];
        g_full[0] = 1u;
        for (uint32_t i = 1u; i <= r; ++i) g_full[i] = 0u;
        for (uint32_t j = 0u; j < r; ++j) {
            uint8_t root = G256.exp[(b + j) % 255u];
            // Multiply g(x) by (x + root): g_new[k] = g[k-1] ^ root * g[k]
            for (int k = static_cast<int>(j) + 1; k >= 1; --k) {
                g_full[k] = g_full[k - 1] ^ G256.mul(g_full[k], root);
            }
            g_full[0] = G256.mul(g_full[0], root);
        }
    }

    JrSelfRecipCache() noexcept {
        std::memset(half_coefs, 0, sizeof(half_coefs));
        for (int i = 0; i < 256; ++i) {
            off[i] = 0xFFFFu;
            b_start[i] = 0u;
            beta_last[i] = 1u;
        }
        // Pre-cache all unique m in [2..255] across SLPB8_PROF_{64,256,1K,10K} + power-of-2 / T5C widths
        static constexpr uint8_t kCachedM[] = {
            2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 23, 25,
            32, 33, 39, 40, 56, 64, 65, 68, 96, 106, 110, 128, 164, 174, 241
        };
        uint8_t gtmp[256];
        for (uint8_t m : kCachedM) {
            uint32_t r = static_cast<uint32_t>(m) - 1u;
            uint32_t half = r >> 1;
            uint8_t b = 0, bl = 0;
            compute_poly_raw(r, gtmp, b, bl);
            b_start[m] = b;
            beta_last[m] = bl;
            if (static_cast<size_t>(used_bytes) + half <= MAX_HALF_BYTES) {
                off[m] = used_bytes;
                for (uint32_t k = 1u; k <= half; ++k) half_coefs[used_bytes + k - 1u] = gtmp[k];
                used_bytes = static_cast<uint16_t>(used_bytes + half);
            }
        }
    }

    // Reconstruct full 256B zero-padded g_r[0..r-1] (g_r[0]=1, g_r[k]=g_r[r-k]=half[k-1]) in L1D registers
    inline void load_g_low(uint32_t m, uint8_t g_low[256], uint8_t& b_out, uint8_t& beta_out) const noexcept {
        uint32_t r = m - 1u;
        std::memset(g_low, 0, 256);
        if (m < 256u && off[m] != 0xFFFFu) {
            b_out = b_start[m];
            beta_out = beta_last[m];
            g_low[0] = 1u;
            const uint8_t* h = half_coefs + off[m];
            const uint32_t half = r >> 1;
            for (uint32_t k = 1u; k <= half; ++k) {
                uint8_t c = h[k - 1u];
                g_low[k] = c;
                g_low[r - k] = c;
            }
        } else {
            uint8_t gtmp[256];
            compute_poly_raw(r, gtmp, b_out, beta_out);
            std::memcpy(g_low, gtmp, r);
        }
    }
};
static_assert(sizeof(JrSelfRecipCache) <= 2048u, "JrSelfRecipCache strictly < 2 KiB L1D!");
inline const JrSelfRecipCache JR_IRS_CACHE;

/* 1-Byte Self-Reciprocal Remainder Sketch Encoder (ZERO VT512 accesses, <= 4 %zmm regs, 0 spills!)
 * Output format (exact m bytes):
 *   - m == 0:   0 bytes
 *   - m == 1:   out[0] = XOR_{u=0..255} S[u]
 *   - m == 256: out[0..255] = S[0..255] (raw identity, 0 muls!)
 *   - 2..255:   out[0] = P(beta_last) ^ S[255], out[1..m-1] = (P(x) mod g_{m-1}(x))[0..m-2] */
static inline void jr_irs1_encode_layer256(const uint8_t S_col[256], uint32_t m, uint8_t* out_sig) noexcept {
    if (m == 0u) return;
    if (m == 1u) {
        __m512i x = _mm512_xor_si512(
            _mm512_xor_si512(_mm512_loadu_si512(S_col + 0),   _mm512_loadu_si512(S_col + 64)),
            _mm512_xor_si512(_mm512_loadu_si512(S_col + 128), _mm512_loadu_si512(S_col + 192)));
        __m256i x256 = _mm256_xor_si256(_mm512_castsi512_si256(x), _mm512_extracti64x4_epi64(x, 1));
        __m128i x128 = _mm_xor_si128(_mm256_castsi256_si128(x256), _mm256_extracti128_si256(x256, 1));
        uint64_t v = static_cast<uint64_t>(_mm_cvtsi128_si64(x128)) ^ static_cast<uint64_t>(_mm_extract_epi64(x128, 1));
        v ^= v >> 32; v ^= v >> 16; v ^= v >> 8;
        out_sig[0] = static_cast<uint8_t>(v & 0xFFu);
        return;
    }
    if (m == 256u) {
        std::memcpy(out_sig, S_col, 256);
        return;
    }

    const uint32_t r = m - 1u;
    alignas(64) uint8_t g_low[256];
    uint8_t b_st = 0u, beta = 1u;
    JR_IRS_CACHE.load_g_low(m, g_low, b_st, beta);
    (void)b_st;

    uint8_t acc_last = 0u;
    if (r <= 64u) {
        // Entire remainder fits in ONE single %zmm register!
        // Shift left by 1 byte via vpermb (idx[0]=0 masked out, idx[k]=k-1)
        alignas(64) uint8_t sh_idx[64];
        sh_idx[0] = 0u;
        for (int k = 1; k < 64; ++k) sh_idx[k] = static_cast<uint8_t>(k - 1);
        const __m512i vsh = _mm512_load_si512(sh_idx);
        const __mmask64 m_shift = ~1ULL; // zero lane 0 on shift-left
        const __m512i vg = _mm512_load_si512(g_low);
        __m512i vrem = _mm512_setzero_si512();
        const uint32_t top_lane = r - 1u;
        const __m512i vtop_idx = _mm512_set1_epi8(static_cast<char>(top_lane));

        for (int u = 254; u >= 0; --u) {
            uint8_t s = S_col[u];
            acc_last = G256.mul(acc_last, beta) ^ s;
            // Horner P(x) mod g_r(x): fb = rem[r-1]; rem = (rem << 1 byte | s) ^ fb * g_low
            __m512i vfb  = _mm512_permutexvar_epi8(vtop_idx, vrem);
            __m512i vshf = _mm512_mask_permutexvar_epi8(_mm512_set1_epi8(static_cast<char>(s)), m_shift, vsh, vrem);
            vrem = _mm512_xor_si512(vshf, _mm512_gf2p8mul_epi8(vfb, vg));
        }
        alignas(64) uint8_t rem_out[64];
        _mm512_store_si512(rem_out, vrem);
        out_sig[0] = acc_last ^ S_col[255];
        std::memcpy(out_sig + 1, rem_out, r);
    } else {
        // Multi-ZMM (2..4 %zmm regs, 0 spills!) for r in [65..254]
        alignas(64) uint8_t sh_idx[64];
        sh_idx[0] = 63u;
        for (int k = 1; k < 64; ++k) sh_idx[k] = static_cast<uint8_t>(k - 1);
        const __m512i vsh = _mm512_load_si512(sh_idx);
        const __mmask64 m_lo1 = ~1ULL;
        const __mmask64 m_b0  = 1ULL;
        const uint32_t n64 = (r + 63u) >> 6;
        const __m512i vg0 = _mm512_load_si512(g_low + 0);
        const __m512i vg1 = _mm512_load_si512(g_low + 64);
        const __m512i vg2 = (n64 > 2u) ? _mm512_load_si512(g_low + 128) : _mm512_setzero_si512();
        const __m512i vg3 = (n64 > 3u) ? _mm512_load_si512(g_low + 192) : _mm512_setzero_si512();
        __m512i r0 = _mm512_setzero_si512();
        __m512i r1 = _mm512_setzero_si512();
        __m512i r2 = _mm512_setzero_si512();
        __m512i r3 = _mm512_setzero_si512();
        const uint32_t top_blk  = (r - 1u) >> 6;
        const __m512i  vtop_idx = _mm512_set1_epi8(static_cast<char>((r - 1u) & 63u));

        for (int u = 254; u >= 0; --u) {
            uint8_t s = S_col[u];
            acc_last = G256.mul(acc_last, beta) ^ s;
            __m512i vsrc = (top_blk == 1u) ? r1 : ((top_blk == 2u) ? r2 : r3);
            __m512i vfb  = _mm512_permutexvar_epi8(vtop_idx, vsrc);

            __m512i s0 = _mm512_permutexvar_epi8(vsh, r0);
            __m512i s1 = _mm512_permutexvar_epi8(vsh, r1);
            __m512i n0 = _mm512_mask_mov_epi8(_mm512_set1_epi8(static_cast<char>(s)), m_lo1, s0);
            __m512i n1 = _mm512_mask_blend_epi8(m_b0, s1, s0);
            r0 = _mm512_xor_si512(n0, _mm512_gf2p8mul_epi8(vfb, vg0));
            if (n64 > 2u) {
                __m512i s2 = _mm512_permutexvar_epi8(vsh, r2);
                __m512i n2 = _mm512_mask_blend_epi8(m_b0, s2, s1);
                if (n64 > 3u) {
                    __m512i s3 = _mm512_permutexvar_epi8(vsh, r3);
                    __m512i n3 = _mm512_mask_blend_epi8(m_b0, s3, s2);
                    r3 = _mm512_xor_si512(n3, _mm512_gf2p8mul_epi8(vfb, vg3));
                }
                r2 = _mm512_xor_si512(n2, _mm512_gf2p8mul_epi8(vfb, vg2));
            }
            r1 = _mm512_xor_si512(n1, _mm512_gf2p8mul_epi8(vfb, vg1));
        }
        alignas(64) uint8_t rem_out[256];
        _mm512_store_si512(rem_out + 0, r0);
        _mm512_store_si512(rem_out + 64, r1);
        if (n64 > 2u) _mm512_store_si512(rem_out + 128, r2);
        if (n64 > 3u) _mm512_store_si512(rem_out + 192, r3);
        out_sig[0] = acc_last ^ S_col[255];
        std::memcpy(out_sig + 1, rem_out, r);
    }
}

/* Clean-room Jeff Reid 128 B Multi-Plane Self-Reciprocal LFSR Encoders (AVX-512+GFNI & AVX-512BW vpshufb):
 *   1. Algebraic degree-r prefix split P(x) = H(x)*x^r + L(x) reducing LFSR division steps from 255 to K = 255 - r.
 *   2. Register-resident retimed vpternlogq (0x96) + compile-time mod-r static register rotation for small r <= 7
 *      (128 B paired ZMMs, 4c GFNI critical path, hidden lookahead load, 0 vmovdqa64 shift copies, 0 ring RMWs)
 *      and medium r in [8..16] (compact non-unrolled 2 x 64 B register-resident passes, <= 30/32 ZMMs, 0 ring RMWs).
 *   3. 4-step pre-broadcast L1D-strip-tiled power-of-2 circular ring LFSR for r in [17..254] (0 inner vpbroadcastb/vpshufb-setup,
 *      branchless power-of-2 ring mask with front-packed cache lines, 4x fewer L1D ring RMWs, single-touch 4-way Horner P(beta_last), 0 %zmm spills).
 *
 * Correspondence with Jeff Reid <jeffareid@jeffareid.net>
 *
 * Input:  planes[256][128] (256 buckets x 128 byte-planes)
 * Output: out_rem[m][128]  (row 0 = P(beta_last)^S[255], rows 1..r = rem[0..r-1])
 * Scratch: ring[256][128]  (64B-aligned 32 KiB caller scratch; 0 hot heap allocs, 0 %zmm spills) */

namespace jr_irs_detail {

// Extract palindromic half-coefficients c[0 .. (r/2)-1] = g_r[1 .. r/2] and beta_last without touching 256B g_low when cached.
static inline const uint8_t* get_half_coefs(
    uint32_t m, uint8_t* fallback_gtmp256, uint8_t& beta_out) noexcept
{
    const uint32_t r = m - 1u;
    if (m < 256u && JR_IRS_CACHE.off[m] != 0xFFFFu) {
        beta_out = JR_IRS_CACHE.beta_last[m];
        return JR_IRS_CACHE.half_coefs + JR_IRS_CACHE.off[m];
    }
    uint8_t b_unused = 0u;
    JrSelfRecipCache::compute_poly_raw(r, fallback_gtmp256, b_unused, beta_out);
    return fallback_gtmp256 + 1u;
}

static inline uint8_t gf256_xtime_aes(uint8_t v) noexcept {
    return static_cast<uint8_t>((static_cast<uint32_t>(v) << 1) ^ ((v & 0x80u) ? 0x1Bu : 0u));
}

// Build 512-bit broadcast vpshufb lo16 & hi16 nibble tables for constant c over GF(2^8)/0x11B (0 stack, 0 .rodata!).
static inline void build_pshufb_tables_512(uint8_t c, __m512i& out_lo, __m512i& out_hi) noexcept {
    const uint64_t c1 = c;
    const uint64_t c2 = gf256_xtime_aes(static_cast<uint8_t>(c1));
    const uint64_t c4 = gf256_xtime_aes(static_cast<uint8_t>(c2));
    const uint64_t c8 = gf256_xtime_aes(static_cast<uint8_t>(c4));
    const uint64_t lo_lo = (c1 * 0x0100010001000100ULL)
                         ^ (c2 * 0x0101000001010000ULL)
                         ^ (c4 * 0x0101010100000000ULL);
    const uint64_t lo_hi = lo_lo ^ (c8 * 0x0101010101010101ULL);

    const uint64_t h1 = gf256_xtime_aes(static_cast<uint8_t>(c8));
    const uint64_t h2 = gf256_xtime_aes(static_cast<uint8_t>(h1));
    const uint64_t h4 = gf256_xtime_aes(static_cast<uint8_t>(h2));
    const uint64_t h8 = gf256_xtime_aes(static_cast<uint8_t>(h4));
    const uint64_t hi_lo = (h1 * 0x0100010001000100ULL)
                         ^ (h2 * 0x0101000001010000ULL)
                         ^ (h4 * 0x0101010100000000ULL);
    const uint64_t hi_hi = hi_lo ^ (h8 * 0x0101010101010101ULL);

    out_lo = _mm512_broadcast_i32x4(_mm_set_epi64x(static_cast<long long>(lo_hi), static_cast<long long>(lo_lo)));
    out_hi = _mm512_broadcast_i32x4(_mm_set_epi64x(static_cast<long long>(hi_hi), static_cast<long long>(hi_lo)));
}

static inline __m512i mul_nib_512(__m512i lo, __m512i hi, __m512i tlo, __m512i thi) noexcept {
    return _mm512_xor_si512(_mm512_shuffle_epi8(tlo, lo), _mm512_shuffle_epi8(thi, hi));
}

// m == 1: 4-way vpternlogq 128 B XOR reduction across all 256 buckets
static inline void encode_m1_128(const uint8_t (*planes)[128], uint8_t (*out_rem)[128]) noexcept {
    __m512i a0 = _mm512_setzero_si512(), a1 = _mm512_setzero_si512();
    __m512i b0 = _mm512_setzero_si512(), b1 = _mm512_setzero_si512();
    for (uint32_t u = 0u; u < 256u; u += 4u) {
        a0 = _mm512_ternarylogic_epi64(a0, _mm512_loadu_si512(planes[u + 0u] + 0),  _mm512_loadu_si512(planes[u + 1u] + 0),  0x96);
        a1 = _mm512_ternarylogic_epi64(a1, _mm512_loadu_si512(planes[u + 0u] + 64), _mm512_loadu_si512(planes[u + 1u] + 64), 0x96);
        b0 = _mm512_ternarylogic_epi64(b0, _mm512_loadu_si512(planes[u + 2u] + 0),  _mm512_loadu_si512(planes[u + 3u] + 0),  0x96);
        b1 = _mm512_ternarylogic_epi64(b1, _mm512_loadu_si512(planes[u + 2u] + 64), _mm512_loadu_si512(planes[u + 3u] + 64), 0x96);
    }
    _mm512_storeu_si512(out_rem[0] + 0,  _mm512_xor_si512(a0, b0));
    _mm512_storeu_si512(out_rem[0] + 64, _mm512_xor_si512(a1, b1));
}

// r == 1 (m == 2): g_1(x) = x + 1 -> rem[0] = XOR_{u=0..254} S[u] (0 muls!), E_last = P(beta) ^ S[255] via 4-way Horner
__attribute__((noinline))
static void encode_r1_gfni_128(const uint8_t (*planes)[128], uint8_t beta, uint8_t (*out_rem)[128]) noexcept {
    const uint8_t b2 = G256.mul(beta, beta);
    const uint8_t b3 = G256.mul(b2, beta);
    const uint8_t b4 = G256.mul(b2, b2);
    const __m512i vb1 = _mm512_set1_epi8(static_cast<char>(beta));
    const __m512i vb2 = _mm512_set1_epi8(static_cast<char>(b2));
    const __m512i vb3 = _mm512_set1_epi8(static_cast<char>(b3));
    const __m512i vb4 = _mm512_set1_epi8(static_cast<char>(b4));

    __m512i s254_0 = _mm512_loadu_si512(planes[254] + 0),  s254_1 = _mm512_loadu_si512(planes[254] + 64);
    __m512i s253_0 = _mm512_loadu_si512(planes[253] + 0),  s253_1 = _mm512_loadu_si512(planes[253] + 64);
    __m512i s252_0 = _mm512_loadu_si512(planes[252] + 0),  s252_1 = _mm512_loadu_si512(planes[252] + 64);

    __m512i ea0 = _mm512_setzero_si512(), ea1 = _mm512_setzero_si512();
    __m512i eb0 = s254_0, eb1 = s254_1;
    __m512i ec0 = s253_0, ec1 = s253_1;
    __m512i ed0 = s252_0, ed1 = s252_1;
    __m512i x0 = _mm512_ternarylogic_epi64(s254_0, s253_0, s252_0, 0x96);
    __m512i x1 = _mm512_ternarylogic_epi64(s254_1, s253_1, s252_1, 0x96);

    for (int u = 251; u >= 0; u -= 4) {
        if (u >= 8) {
            _mm_prefetch(reinterpret_cast<const char*>(planes[u - 8] + 0),  _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(planes[u - 8] + 64), _MM_HINT_T0);
        }
        const __m512i d0a = _mm512_loadu_si512(planes[u + 0] + 0),  d0b = _mm512_loadu_si512(planes[u + 0] + 64);
        const __m512i d1a = _mm512_loadu_si512(planes[u - 1] + 0),  d1b = _mm512_loadu_si512(planes[u - 1] + 64);
        const __m512i d2a = _mm512_loadu_si512(planes[u - 2] + 0),  d2b = _mm512_loadu_si512(planes[u - 2] + 64);
        const __m512i d3a = _mm512_loadu_si512(planes[u - 3] + 0),  d3b = _mm512_loadu_si512(planes[u - 3] + 64);

        ea0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(ea0, vb4), d0a);
        ea1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(ea1, vb4), d0b);
        eb0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(eb0, vb4), d1a);
        eb1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(eb1, vb4), d1b);
        ec0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(ec0, vb4), d2a);
        ec1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(ec1, vb4), d2b);
        ed0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(ed0, vb4), d3a);
        ed1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(ed1, vb4), d3b);

        x0 = _mm512_ternarylogic_epi64(x0, _mm512_ternarylogic_epi64(d0a, d1a, d2a, 0x96), d3a, 0x96);
        x1 = _mm512_ternarylogic_epi64(x1, _mm512_ternarylogic_epi64(d0b, d1b, d2b, 0x96), d3b, 0x96);
    }

    const __m512i e0 = _mm512_ternarylogic_epi64(
        _mm512_xor_si512(_mm512_gf2p8mul_epi8(ea0, vb3), _mm512_gf2p8mul_epi8(eb0, vb2)),
        _mm512_xor_si512(_mm512_gf2p8mul_epi8(ec0, vb1), ed0),
        _mm512_loadu_si512(planes[255] + 0), 0x96);
    const __m512i e1 = _mm512_ternarylogic_epi64(
        _mm512_xor_si512(_mm512_gf2p8mul_epi8(ea1, vb3), _mm512_gf2p8mul_epi8(eb1, vb2)),
        _mm512_xor_si512(_mm512_gf2p8mul_epi8(ec1, vb1), ed1),
        _mm512_loadu_si512(planes[255] + 64), 0x96);

    _mm512_storeu_si512(out_rem[0] + 0,  e0);
    _mm512_storeu_si512(out_rem[0] + 64, e1);
    _mm512_storeu_si512(out_rem[1] + 0,  x0);
    _mm512_storeu_si512(out_rem[1] + 64, x1);
}

#define OC20_PREFETCH_128(PLANES, U) \
    do { \
        if ((U) >= 6) { \
            _mm_prefetch(reinterpret_cast<const char*>((PLANES)[(U) - 6] + 0),  _MM_HINT_T0); \
            _mm_prefetch(reinterpret_cast<const char*>((PLANES)[(U) - 6] + 64), _MM_HINT_T0); \
        } \
    } while (0)

// r == 2 (m == 3): 128 B paired-ZMM retimed vpternlogq + mod-2 static rotation (0 vmovdqa64 copies, <= 14/32 ZMMs)
__attribute__((noinline))
static void encode_r2_gfni_128(const uint8_t (*planes)[128], const uint8_t* c, uint8_t beta, uint8_t (*out_rem)[128]) noexcept {
    const __m512i vc0   = _mm512_set1_epi8(static_cast<char>(c[0]));
    const __m512i vbeta = _mm512_set1_epi8(static_cast<char>(beta));
    __m512i x0a = _mm512_loadu_si512(planes[254] + 0),  x0b = _mm512_loadu_si512(planes[254] + 64);
    __m512i x1a = _mm512_setzero_si512(),               x1b = _mm512_setzero_si512();
    __m512i e0  = x0a,                                  e1  = x0b;

    #define OC20_SR2_GFNI_STEP(A0, A1, B0, B1, UN) \
        do { \
            OC20_PREFETCH_128(planes, (UN)); \
            const __m512i dna_ = _mm512_loadu_si512(planes[(UN)] + 0); \
            const __m512i dnb_ = _mm512_loadu_si512(planes[(UN)] + 64); \
            e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vbeta), dna_); \
            e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vbeta), dnb_); \
            const __m512i p0a_ = _mm512_gf2p8mul_epi8(A0, vc0); \
            const __m512i p0b_ = _mm512_gf2p8mul_epi8(B0, vc0); \
            A1 = _mm512_ternarylogic_epi64(A1, p0a_, dna_, 0x96); \
            B1 = _mm512_ternarylogic_epi64(B1, p0b_, dnb_, 0x96); \
        } while (0)

    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (int u = 253; u >= 2; u -= 2) {
        OC20_SR2_GFNI_STEP(x0a, x1a, x0b, x1b, u);
        OC20_SR2_GFNI_STEP(x1a, x0a, x1b, x0b, u - 1);
    }
    #undef OC20_SR2_GFNI_STEP

    const __m512i s1a = _mm512_loadu_si512(planes[1] + 0), s1b = _mm512_loadu_si512(planes[1] + 64);
    const __m512i s0a = _mm512_loadu_si512(planes[0] + 0), s0b = _mm512_loadu_si512(planes[0] + 64);
    e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vbeta), s1a);
    e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vbeta), s1b);
    e0 = _mm512_ternarylogic_epi64(_mm512_gf2p8mul_epi8(e0, vbeta), s0a, _mm512_loadu_si512(planes[255] + 0),  0x96);
    e1 = _mm512_ternarylogic_epi64(_mm512_gf2p8mul_epi8(e1, vbeta), s0b, _mm512_loadu_si512(planes[255] + 64), 0x96);

    _mm512_storeu_si512(out_rem[0] + 0,  e0);
    _mm512_storeu_si512(out_rem[0] + 64, e1);
    _mm512_storeu_si512(out_rem[2] + 0,  _mm512_ternarylogic_epi64(x1a, _mm512_gf2p8mul_epi8(x0a, vc0), s1a, 0x96));
    _mm512_storeu_si512(out_rem[2] + 64, _mm512_ternarylogic_epi64(x1b, _mm512_gf2p8mul_epi8(x0b, vc0), s1b, 0x96));
    _mm512_storeu_si512(out_rem[1] + 0,  _mm512_xor_si512(x0a, s0a));
    _mm512_storeu_si512(out_rem[1] + 64, _mm512_xor_si512(x0b, s0b));
}

// r == 3 (m == 4): 128 B paired-ZMM retimed vpternlogq + mod-3 static rotation (0 vmovdqa64 copies, <= 16/32 ZMMs)
__attribute__((noinline))
static void encode_r3_gfni_128(const uint8_t (*planes)[128], const uint8_t* c, uint8_t beta, uint8_t (*out_rem)[128]) noexcept {
    const __m512i vc0   = _mm512_set1_epi8(static_cast<char>(c[0]));
    const __m512i vbeta = _mm512_set1_epi8(static_cast<char>(beta));
    __m512i x0a = _mm512_loadu_si512(planes[254] + 0),  x0b = _mm512_loadu_si512(planes[254] + 64);
    __m512i x1a = _mm512_setzero_si512(),               x1b = _mm512_setzero_si512();
    __m512i x2a = _mm512_setzero_si512(),               x2b = _mm512_setzero_si512();
    __m512i e0  = x0a,                                  e1  = x0b;

    #define OC20_SR3_GFNI_STEP(A0, A1, A2, B0, B1, B2, UN) \
        do { \
            OC20_PREFETCH_128(planes, (UN)); \
            const __m512i dna_ = _mm512_loadu_si512(planes[(UN)] + 0); \
            const __m512i dnb_ = _mm512_loadu_si512(planes[(UN)] + 64); \
            e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vbeta), dna_); \
            e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vbeta), dnb_); \
            const __m512i p0a_ = _mm512_gf2p8mul_epi8(A0, vc0); \
            const __m512i p0b_ = _mm512_gf2p8mul_epi8(B0, vc0); \
            A1 = _mm512_ternarylogic_epi64(A1, p0a_, dna_, 0x96); \
            B1 = _mm512_ternarylogic_epi64(B1, p0b_, dnb_, 0x96); \
            A2 = _mm512_xor_si512(A2, p0a_); \
            B2 = _mm512_xor_si512(B2, p0b_); \
        } while (0)

    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (int u = 253; u >= 5; u -= 3) {
        OC20_SR3_GFNI_STEP(x0a, x1a, x2a, x0b, x1b, x2b, u);
        OC20_SR3_GFNI_STEP(x1a, x2a, x0a, x1b, x2b, x0b, u - 1);
        OC20_SR3_GFNI_STEP(x2a, x0a, x1a, x2b, x0b, x1b, u - 2);
    }
    OC20_SR3_GFNI_STEP(x0a, x1a, x2a, x0b, x1b, x2b, 4);
    OC20_SR3_GFNI_STEP(x1a, x2a, x0a, x1b, x2b, x0b, 3);
    #undef OC20_SR3_GFNI_STEP

    // Active state is (x2, x0, x1)
    const __m512i s2a = _mm512_loadu_si512(planes[2] + 0), s2b = _mm512_loadu_si512(planes[2] + 64);
    const __m512i s1a = _mm512_loadu_si512(planes[1] + 0), s1b = _mm512_loadu_si512(planes[1] + 64);
    const __m512i s0a = _mm512_loadu_si512(planes[0] + 0), s0b = _mm512_loadu_si512(planes[0] + 64);
    e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vbeta), s2a);
    e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vbeta), s2b);
    e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vbeta), s1a);
    e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vbeta), s1b);
    e0 = _mm512_ternarylogic_epi64(_mm512_gf2p8mul_epi8(e0, vbeta), s0a, _mm512_loadu_si512(planes[255] + 0),  0x96);
    e1 = _mm512_ternarylogic_epi64(_mm512_gf2p8mul_epi8(e1, vbeta), s0b, _mm512_loadu_si512(planes[255] + 64), 0x96);

    const __m512i p0a = _mm512_gf2p8mul_epi8(x2a, vc0), p0b = _mm512_gf2p8mul_epi8(x2b, vc0);
    _mm512_storeu_si512(out_rem[0] + 0,  e0);
    _mm512_storeu_si512(out_rem[0] + 64, e1);
    _mm512_storeu_si512(out_rem[3] + 0,  _mm512_ternarylogic_epi64(x0a, p0a, s2a, 0x96));
    _mm512_storeu_si512(out_rem[3] + 64, _mm512_ternarylogic_epi64(x0b, p0b, s2b, 0x96));
    _mm512_storeu_si512(out_rem[2] + 0,  _mm512_ternarylogic_epi64(x1a, p0a, s1a, 0x96));
    _mm512_storeu_si512(out_rem[2] + 64, _mm512_ternarylogic_epi64(x1b, p0b, s1b, 0x96));
    _mm512_storeu_si512(out_rem[1] + 0,  _mm512_xor_si512(x2a, s0a));
    _mm512_storeu_si512(out_rem[1] + 64, _mm512_xor_si512(x2b, s0b));
}

// r == 4 (m == 5): 128 B paired-ZMM retimed vpternlogq + mod-4 static rotation (0 vmovdqa64 copies, <= 19/32 ZMMs)
__attribute__((noinline))
static void encode_r4_gfni_128(const uint8_t (*planes)[128], const uint8_t* c, uint8_t beta, uint8_t (*out_rem)[128]) noexcept {
    const __m512i vc0   = _mm512_set1_epi8(static_cast<char>(c[0]));
    const __m512i vc1   = _mm512_set1_epi8(static_cast<char>(c[1]));
    const __m512i vbeta = _mm512_set1_epi8(static_cast<char>(beta));
    __m512i x0a = _mm512_loadu_si512(planes[254] + 0),  x0b = _mm512_loadu_si512(planes[254] + 64);
    __m512i x1a = _mm512_setzero_si512(),               x1b = _mm512_setzero_si512();
    __m512i x2a = _mm512_setzero_si512(),               x2b = _mm512_setzero_si512();
    __m512i x3a = _mm512_setzero_si512(),               x3b = _mm512_setzero_si512();
    __m512i e0  = x0a,                                  e1  = x0b;

    #define OC20_SR4_GFNI_STEP(A0, A1, A2, A3, B0, B1, B2, B3, UN) \
        do { \
            OC20_PREFETCH_128(planes, (UN)); \
            const __m512i dna_ = _mm512_loadu_si512(planes[(UN)] + 0); \
            const __m512i dnb_ = _mm512_loadu_si512(planes[(UN)] + 64); \
            e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vbeta), dna_); \
            e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vbeta), dnb_); \
            const __m512i p0a_ = _mm512_gf2p8mul_epi8(A0, vc0); \
            const __m512i p0b_ = _mm512_gf2p8mul_epi8(B0, vc0); \
            A1 = _mm512_ternarylogic_epi64(A1, p0a_, dna_, 0x96); \
            B1 = _mm512_ternarylogic_epi64(B1, p0b_, dnb_, 0x96); \
            A3 = _mm512_xor_si512(A3, p0a_); \
            B3 = _mm512_xor_si512(B3, p0b_); \
            const __m512i p1a_ = _mm512_gf2p8mul_epi8(A0, vc1); \
            const __m512i p1b_ = _mm512_gf2p8mul_epi8(B0, vc1); \
            A2 = _mm512_xor_si512(A2, p1a_); \
            B2 = _mm512_xor_si512(B2, p1b_); \
        } while (0)

    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (int u = 253; u >= 6; u -= 4) {
        OC20_SR4_GFNI_STEP(x0a, x1a, x2a, x3a, x0b, x1b, x2b, x3b, u);
        OC20_SR4_GFNI_STEP(x1a, x2a, x3a, x0a, x1b, x2b, x3b, x0b, u - 1);
        OC20_SR4_GFNI_STEP(x2a, x3a, x0a, x1a, x2b, x3b, x0b, x1b, u - 2);
        OC20_SR4_GFNI_STEP(x3a, x0a, x1a, x2a, x3b, x0b, x1b, x2b, u - 3);
    }
    OC20_SR4_GFNI_STEP(x0a, x1a, x2a, x3a, x0b, x1b, x2b, x3b, 5);
    OC20_SR4_GFNI_STEP(x1a, x2a, x3a, x0a, x1b, x2b, x3b, x0b, 4);
    #undef OC20_SR4_GFNI_STEP

    // Active state is (x2, x3, x0, x1)
    for (int u = 3; u >= 0; --u) {
        e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vbeta), _mm512_loadu_si512(planes[u] + 0));
        e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vbeta), _mm512_loadu_si512(planes[u] + 64));
    }
    const __m512i p0a = _mm512_gf2p8mul_epi8(x2a, vc0), p0b = _mm512_gf2p8mul_epi8(x2b, vc0);
    const __m512i p1a = _mm512_gf2p8mul_epi8(x2a, vc1), p1b = _mm512_gf2p8mul_epi8(x2b, vc1);
    _mm512_storeu_si512(out_rem[0] + 0,  _mm512_xor_si512(e0, _mm512_loadu_si512(planes[255] + 0)));
    _mm512_storeu_si512(out_rem[0] + 64, _mm512_xor_si512(e1, _mm512_loadu_si512(planes[255] + 64)));
    _mm512_storeu_si512(out_rem[4] + 0,  _mm512_ternarylogic_epi64(x3a, p0a, _mm512_loadu_si512(planes[3] + 0),  0x96));
    _mm512_storeu_si512(out_rem[4] + 64, _mm512_ternarylogic_epi64(x3b, p0b, _mm512_loadu_si512(planes[3] + 64), 0x96));
    _mm512_storeu_si512(out_rem[3] + 0,  _mm512_ternarylogic_epi64(x0a, p1a, _mm512_loadu_si512(planes[2] + 0),  0x96));
    _mm512_storeu_si512(out_rem[3] + 64, _mm512_ternarylogic_epi64(x0b, p1b, _mm512_loadu_si512(planes[2] + 64), 0x96));
    _mm512_storeu_si512(out_rem[2] + 0,  _mm512_ternarylogic_epi64(x1a, p0a, _mm512_loadu_si512(planes[1] + 0),  0x96));
    _mm512_storeu_si512(out_rem[2] + 64, _mm512_ternarylogic_epi64(x1b, p0b, _mm512_loadu_si512(planes[1] + 64), 0x96));
    _mm512_storeu_si512(out_rem[1] + 0,  _mm512_xor_si512(x2a, _mm512_loadu_si512(planes[0] + 0)));
    _mm512_storeu_si512(out_rem[1] + 64, _mm512_xor_si512(x2b, _mm512_loadu_si512(planes[0] + 64)));
}

// r == 5 (m == 6): 128 B paired-ZMM retimed vpternlogq + mod-5 static rotation (0 vmovdqa64 copies, <= 21/32 ZMMs)
__attribute__((noinline))
static void encode_r5_gfni_128(const uint8_t (*planes)[128], const uint8_t* c, uint8_t beta, uint8_t (*out_rem)[128]) noexcept {
    const __m512i vc0   = _mm512_set1_epi8(static_cast<char>(c[0]));
    const __m512i vc1   = _mm512_set1_epi8(static_cast<char>(c[1]));
    const __m512i vbeta = _mm512_set1_epi8(static_cast<char>(beta));
    __m512i x0a = _mm512_loadu_si512(planes[254] + 0),  x0b = _mm512_loadu_si512(planes[254] + 64);
    __m512i x1a = _mm512_setzero_si512(),               x1b = _mm512_setzero_si512();
    __m512i x2a = _mm512_setzero_si512(),               x2b = _mm512_setzero_si512();
    __m512i x3a = _mm512_setzero_si512(),               x3b = _mm512_setzero_si512();
    __m512i x4a = _mm512_setzero_si512(),               x4b = _mm512_setzero_si512();
    __m512i e0  = x0a,                                  e1  = x0b;

    #define OC20_SR5_GFNI_STEP(A0, A1, A2, A3, A4, B0, B1, B2, B3, B4, UN) \
        do { \
            OC20_PREFETCH_128(planes, (UN)); \
            const __m512i dna_ = _mm512_loadu_si512(planes[(UN)] + 0); \
            const __m512i dnb_ = _mm512_loadu_si512(planes[(UN)] + 64); \
            e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vbeta), dna_); \
            e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vbeta), dnb_); \
            const __m512i p0a_ = _mm512_gf2p8mul_epi8(A0, vc0); \
            const __m512i p0b_ = _mm512_gf2p8mul_epi8(B0, vc0); \
            A1 = _mm512_ternarylogic_epi64(A1, p0a_, dna_, 0x96); \
            B1 = _mm512_ternarylogic_epi64(B1, p0b_, dnb_, 0x96); \
            A4 = _mm512_xor_si512(A4, p0a_); \
            B4 = _mm512_xor_si512(B4, p0b_); \
            const __m512i p1a_ = _mm512_gf2p8mul_epi8(A0, vc1); \
            const __m512i p1b_ = _mm512_gf2p8mul_epi8(B0, vc1); \
            A2 = _mm512_xor_si512(A2, p1a_); \
            B2 = _mm512_xor_si512(B2, p1b_); \
            A3 = _mm512_xor_si512(A3, p1a_); \
            B3 = _mm512_xor_si512(B3, p1b_); \
        } while (0)

    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (int u = 253; u >= 9; u -= 5) {
        OC20_SR5_GFNI_STEP(x0a, x1a, x2a, x3a, x4a, x0b, x1b, x2b, x3b, x4b, u);
        OC20_SR5_GFNI_STEP(x1a, x2a, x3a, x4a, x0a, x1b, x2b, x3b, x4b, x0b, u - 1);
        OC20_SR5_GFNI_STEP(x2a, x3a, x4a, x0a, x1a, x2b, x3b, x4b, x0b, x1b, u - 2);
        OC20_SR5_GFNI_STEP(x3a, x4a, x0a, x1a, x2a, x3b, x4b, x0b, x1b, x2b, u - 3);
        OC20_SR5_GFNI_STEP(x4a, x0a, x1a, x2a, x3a, x4b, x0b, x1b, x2b, x3b, u - 4);
    }
    OC20_SR5_GFNI_STEP(x0a, x1a, x2a, x3a, x4a, x0b, x1b, x2b, x3b, x4b, 8);
    OC20_SR5_GFNI_STEP(x1a, x2a, x3a, x4a, x0a, x1b, x2b, x3b, x4b, x0b, 7);
    OC20_SR5_GFNI_STEP(x2a, x3a, x4a, x0a, x1a, x2b, x3b, x4b, x0b, x1b, 6);
    OC20_SR5_GFNI_STEP(x3a, x4a, x0a, x1a, x2a, x3b, x4b, x0b, x1b, x2b, 5);
    #undef OC20_SR5_GFNI_STEP

    // Active state is (x4, x0, x1, x2, x3)
    for (int u = 4; u >= 0; --u) {
        e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vbeta), _mm512_loadu_si512(planes[u] + 0));
        e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vbeta), _mm512_loadu_si512(planes[u] + 64));
    }
    const __m512i p0a = _mm512_gf2p8mul_epi8(x4a, vc0), p0b = _mm512_gf2p8mul_epi8(x4b, vc0);
    const __m512i p1a = _mm512_gf2p8mul_epi8(x4a, vc1), p1b = _mm512_gf2p8mul_epi8(x4b, vc1);
    _mm512_storeu_si512(out_rem[0] + 0,  _mm512_xor_si512(e0, _mm512_loadu_si512(planes[255] + 0)));
    _mm512_storeu_si512(out_rem[0] + 64, _mm512_xor_si512(e1, _mm512_loadu_si512(planes[255] + 64)));
    _mm512_storeu_si512(out_rem[5] + 0,  _mm512_ternarylogic_epi64(x0a, p0a, _mm512_loadu_si512(planes[4] + 0),  0x96));
    _mm512_storeu_si512(out_rem[5] + 64, _mm512_ternarylogic_epi64(x0b, p0b, _mm512_loadu_si512(planes[4] + 64), 0x96));
    _mm512_storeu_si512(out_rem[4] + 0,  _mm512_ternarylogic_epi64(x1a, p1a, _mm512_loadu_si512(planes[3] + 0),  0x96));
    _mm512_storeu_si512(out_rem[4] + 64, _mm512_ternarylogic_epi64(x1b, p1b, _mm512_loadu_si512(planes[3] + 64), 0x96));
    _mm512_storeu_si512(out_rem[3] + 0,  _mm512_ternarylogic_epi64(x2a, p1a, _mm512_loadu_si512(planes[2] + 0),  0x96));
    _mm512_storeu_si512(out_rem[3] + 64, _mm512_ternarylogic_epi64(x2b, p1b, _mm512_loadu_si512(planes[2] + 64), 0x96));
    _mm512_storeu_si512(out_rem[2] + 0,  _mm512_ternarylogic_epi64(x3a, p0a, _mm512_loadu_si512(planes[1] + 0),  0x96));
    _mm512_storeu_si512(out_rem[2] + 64, _mm512_ternarylogic_epi64(x3b, p0b, _mm512_loadu_si512(planes[1] + 64), 0x96));
    _mm512_storeu_si512(out_rem[1] + 0,  _mm512_xor_si512(x4a, _mm512_loadu_si512(planes[0] + 0)));
    _mm512_storeu_si512(out_rem[1] + 64, _mm512_xor_si512(x4b, _mm512_loadu_si512(planes[0] + 64)));
}

// r == 6 (m == 7): 128 B paired-ZMM retimed vpternlogq + mod-6 static rotation (0 vmovdqa64 copies, <= 24/32 ZMMs)
__attribute__((noinline))
static void encode_r6_gfni_128(const uint8_t (*planes)[128], const uint8_t* c, uint8_t beta, uint8_t (*out_rem)[128]) noexcept {
    const __m512i vc0   = _mm512_set1_epi8(static_cast<char>(c[0]));
    const __m512i vc1   = _mm512_set1_epi8(static_cast<char>(c[1]));
    const __m512i vc2   = _mm512_set1_epi8(static_cast<char>(c[2]));
    const __m512i vbeta = _mm512_set1_epi8(static_cast<char>(beta));
    __m512i x0a = _mm512_loadu_si512(planes[254] + 0),  x0b = _mm512_loadu_si512(planes[254] + 64);
    __m512i x1a = _mm512_setzero_si512(),               x1b = _mm512_setzero_si512();
    __m512i x2a = _mm512_setzero_si512(),               x2b = _mm512_setzero_si512();
    __m512i x3a = _mm512_setzero_si512(),               x3b = _mm512_setzero_si512();
    __m512i x4a = _mm512_setzero_si512(),               x4b = _mm512_setzero_si512();
    __m512i x5a = _mm512_setzero_si512(),               x5b = _mm512_setzero_si512();
    __m512i e0  = x0a,                                  e1  = x0b;

    #define OC20_SR6_GFNI_STEP(A0, A1, A2, A3, A4, A5, B0, B1, B2, B3, B4, B5, UN) \
        do { \
            OC20_PREFETCH_128(planes, (UN)); \
            const __m512i dna_ = _mm512_loadu_si512(planes[(UN)] + 0); \
            const __m512i dnb_ = _mm512_loadu_si512(planes[(UN)] + 64); \
            e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vbeta), dna_); \
            e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vbeta), dnb_); \
            const __m512i p0a_ = _mm512_gf2p8mul_epi8(A0, vc0); \
            const __m512i p0b_ = _mm512_gf2p8mul_epi8(B0, vc0); \
            A1 = _mm512_ternarylogic_epi64(A1, p0a_, dna_, 0x96); \
            B1 = _mm512_ternarylogic_epi64(B1, p0b_, dnb_, 0x96); \
            A5 = _mm512_xor_si512(A5, p0a_); \
            B5 = _mm512_xor_si512(B5, p0b_); \
            const __m512i p1a_ = _mm512_gf2p8mul_epi8(A0, vc1); \
            const __m512i p1b_ = _mm512_gf2p8mul_epi8(B0, vc1); \
            A2 = _mm512_xor_si512(A2, p1a_); \
            B2 = _mm512_xor_si512(B2, p1b_); \
            A4 = _mm512_xor_si512(A4, p1a_); \
            B4 = _mm512_xor_si512(B4, p1b_); \
            const __m512i p2a_ = _mm512_gf2p8mul_epi8(A0, vc2); \
            const __m512i p2b_ = _mm512_gf2p8mul_epi8(B0, vc2); \
            A3 = _mm512_xor_si512(A3, p2a_); \
            B3 = _mm512_xor_si512(B3, p2b_); \
            __asm__ volatile("" : "+v"(A1), "+v"(A2), "+v"(A3), "+v"(A4), "+v"(A5), \
                                  "+v"(B1), "+v"(B2), "+v"(B3), "+v"(B4), "+v"(B5), \
                                  "+v"(e0), "+v"(e1)); \
        } while (0)

    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (int u = 253; u >= 8; u -= 6) {
        OC20_SR6_GFNI_STEP(x0a, x1a, x2a, x3a, x4a, x5a, x0b, x1b, x2b, x3b, x4b, x5b, u);
        OC20_SR6_GFNI_STEP(x1a, x2a, x3a, x4a, x5a, x0a, x1b, x2b, x3b, x4b, x5b, x0b, u - 1);
        OC20_SR6_GFNI_STEP(x2a, x3a, x4a, x5a, x0a, x1a, x2b, x3b, x4b, x5b, x0b, x1b, u - 2);
        OC20_SR6_GFNI_STEP(x3a, x4a, x5a, x0a, x1a, x2a, x3b, x4b, x5b, x0b, x1b, x2b, u - 3);
        OC20_SR6_GFNI_STEP(x4a, x5a, x0a, x1a, x2a, x3a, x4b, x5b, x0b, x1b, x2b, x3b, u - 4);
        OC20_SR6_GFNI_STEP(x5a, x0a, x1a, x2a, x3a, x4a, x5b, x0b, x1b, x2b, x3b, x4b, u - 5);
    }
    OC20_SR6_GFNI_STEP(x0a, x1a, x2a, x3a, x4a, x5a, x0b, x1b, x2b, x3b, x4b, x5b, 7);
    OC20_SR6_GFNI_STEP(x1a, x2a, x3a, x4a, x5a, x0a, x1b, x2b, x3b, x4b, x5b, x0b, 6);
    #undef OC20_SR6_GFNI_STEP

    // Active state is (x2, x3, x4, x5, x0, x1)
    for (int u = 5; u >= 0; --u) {
        e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vbeta), _mm512_loadu_si512(planes[u] + 0));
        e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vbeta), _mm512_loadu_si512(planes[u] + 64));
    }
    const __m512i p0a = _mm512_gf2p8mul_epi8(x2a, vc0), p0b = _mm512_gf2p8mul_epi8(x2b, vc0);
    const __m512i p1a = _mm512_gf2p8mul_epi8(x2a, vc1), p1b = _mm512_gf2p8mul_epi8(x2b, vc1);
    const __m512i p2a = _mm512_gf2p8mul_epi8(x2a, vc2), p2b = _mm512_gf2p8mul_epi8(x2b, vc2);
    _mm512_storeu_si512(out_rem[0] + 0,  _mm512_xor_si512(e0, _mm512_loadu_si512(planes[255] + 0)));
    _mm512_storeu_si512(out_rem[0] + 64, _mm512_xor_si512(e1, _mm512_loadu_si512(planes[255] + 64)));
    _mm512_storeu_si512(out_rem[6] + 0,  _mm512_ternarylogic_epi64(x3a, p0a, _mm512_loadu_si512(planes[5] + 0),  0x96));
    _mm512_storeu_si512(out_rem[6] + 64, _mm512_ternarylogic_epi64(x3b, p0b, _mm512_loadu_si512(planes[5] + 64), 0x96));
    _mm512_storeu_si512(out_rem[5] + 0,  _mm512_ternarylogic_epi64(x4a, p1a, _mm512_loadu_si512(planes[4] + 0),  0x96));
    _mm512_storeu_si512(out_rem[5] + 64, _mm512_ternarylogic_epi64(x4b, p1b, _mm512_loadu_si512(planes[4] + 64), 0x96));
    _mm512_storeu_si512(out_rem[4] + 0,  _mm512_ternarylogic_epi64(x5a, p2a, _mm512_loadu_si512(planes[3] + 0),  0x96));
    _mm512_storeu_si512(out_rem[4] + 64, _mm512_ternarylogic_epi64(x5b, p2b, _mm512_loadu_si512(planes[3] + 64), 0x96));
    _mm512_storeu_si512(out_rem[3] + 0,  _mm512_ternarylogic_epi64(x0a, p1a, _mm512_loadu_si512(planes[2] + 0),  0x96));
    _mm512_storeu_si512(out_rem[3] + 64, _mm512_ternarylogic_epi64(x0b, p1b, _mm512_loadu_si512(planes[2] + 64), 0x96));
    _mm512_storeu_si512(out_rem[2] + 0,  _mm512_ternarylogic_epi64(x1a, p0a, _mm512_loadu_si512(planes[1] + 0),  0x96));
    _mm512_storeu_si512(out_rem[2] + 64, _mm512_ternarylogic_epi64(x1b, p0b, _mm512_loadu_si512(planes[1] + 64), 0x96));
    _mm512_storeu_si512(out_rem[1] + 0,  _mm512_xor_si512(x2a, _mm512_loadu_si512(planes[0] + 0)));
    _mm512_storeu_si512(out_rem[1] + 64, _mm512_xor_si512(x2b, _mm512_loadu_si512(planes[0] + 64)));
}

// r == 7 (m == 8): 1-pass 128 B paired-ZMM outside-in register-resident retimed vpternlogq kernel
// (< 14 I-cache lines, <= 26/32 ZMMs, 0 %zmm spills, 0 ring DRAM RFOs, monotonic 128 B contiguous DRAM streaming!)
__attribute__((noinline))
static void encode_r7_gfni_128(const uint8_t (*planes)[128], const uint8_t* c, uint8_t beta, uint8_t (*out_rem)[128]) noexcept {
    const __m512i vbeta = _mm512_set1_epi8(static_cast<char>(beta));
    const __m512i vc0   = _mm512_set1_epi8(static_cast<char>(c[0]));
    const __m512i vc1   = _mm512_set1_epi8(static_cast<char>(c[1]));
    const __m512i vc2   = _mm512_set1_epi8(static_cast<char>(c[2]));

    __m512i x0a = _mm512_loadu_si512(planes[254] + 0),  x0b = _mm512_loadu_si512(planes[254] + 64);
    __m512i x1a = _mm512_setzero_si512(),               x1b = _mm512_setzero_si512();
    __m512i x2a = _mm512_setzero_si512(),               x2b = _mm512_setzero_si512();
    __m512i x3a = _mm512_setzero_si512(),               x3b = _mm512_setzero_si512();
    __m512i x4a = _mm512_setzero_si512(),               x4b = _mm512_setzero_si512();
    __m512i x5a = _mm512_setzero_si512(),               x5b = _mm512_setzero_si512();
    __m512i x6a = _mm512_setzero_si512(),               x6b = _mm512_setzero_si512();
    __m512i e0  = x0a,                                  e1  = x0b;

    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (int u = 253; u >= 7; --u) {
        OC20_PREFETCH_128(planes, u);
        const __m512i dna = _mm512_loadu_si512(planes[u] + 0);
        const __m512i dnb = _mm512_loadu_si512(planes[u] + 64);
        e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vbeta), dna);
        e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vbeta), dnb);
        __m512i fba = x0a, fbb = x0b;
        __m512i hia, hib;
        { const __m512i p0a = _mm512_gf2p8mul_epi8(fba, vc0), p0b = _mm512_gf2p8mul_epi8(fbb, vc0);
          x0a = _mm512_ternarylogic_epi64(x1a, p0a, dna, 0x96);
          x0b = _mm512_ternarylogic_epi64(x1b, p0b, dnb, 0x96);
          hia = _mm512_xor_si512(x6a, p0a); hib = _mm512_xor_si512(x6b, p0b);
          x6a = fba; x6b = fbb; }
        __asm__ volatile("" : "+v"(fba), "+v"(fbb), "+v"(hia), "+v"(hib));
        { const __m512i p1a = _mm512_gf2p8mul_epi8(fba, vc1), p1b = _mm512_gf2p8mul_epi8(fbb, vc1);
          x1a = _mm512_xor_si512(x2a, p1a); x1b = _mm512_xor_si512(x2b, p1b);
          const __m512i sva = _mm512_xor_si512(x5a, p1a), svb = _mm512_xor_si512(x5b, p1b);
          x5a = hia; x5b = hib; hia = sva; hib = svb; }
        __asm__ volatile("" : "+v"(fba), "+v"(fbb), "+v"(hia), "+v"(hib));
        { const __m512i p2a = _mm512_gf2p8mul_epi8(fba, vc2), p2b = _mm512_gf2p8mul_epi8(fbb, vc2);
          x2a = _mm512_xor_si512(x3a, p2a); x2b = _mm512_xor_si512(x3b, p2b);
          x3a = _mm512_xor_si512(x4a, p2a); x3b = _mm512_xor_si512(x4b, p2b);
          x4a = hia; x4b = hib; }
    }

    for (int u = 6; u >= 0; --u) {
        e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vbeta), _mm512_loadu_si512(planes[u] + 0));
        e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vbeta), _mm512_loadu_si512(planes[u] + 64));
    }
    _mm512_storeu_si512(out_rem[0] + 0,  _mm512_xor_si512(e0,  _mm512_loadu_si512(planes[255] + 0)));
    _mm512_storeu_si512(out_rem[0] + 64, _mm512_xor_si512(e1,  _mm512_loadu_si512(planes[255] + 64)));
    _mm512_storeu_si512(out_rem[1] + 0,  _mm512_xor_si512(x0a, _mm512_loadu_si512(planes[0] + 0)));
    _mm512_storeu_si512(out_rem[1] + 64, _mm512_xor_si512(x0b, _mm512_loadu_si512(planes[0] + 64)));

    __m512i fba = x0a, fbb = x0b;
    { const __m512i p0a = _mm512_gf2p8mul_epi8(fba, vc0), p0b = _mm512_gf2p8mul_epi8(fbb, vc0);
      _mm512_storeu_si512(out_rem[7] + 0,  _mm512_ternarylogic_epi64(x1a, p0a, _mm512_loadu_si512(planes[6] + 0),  0x96));
      _mm512_storeu_si512(out_rem[7] + 64, _mm512_ternarylogic_epi64(x1b, p0b, _mm512_loadu_si512(planes[6] + 64), 0x96));
      _mm512_storeu_si512(out_rem[2] + 0,  _mm512_ternarylogic_epi64(x6a, p0a, _mm512_loadu_si512(planes[1] + 0),  0x96));
      _mm512_storeu_si512(out_rem[2] + 64, _mm512_ternarylogic_epi64(x6b, p0b, _mm512_loadu_si512(planes[1] + 64), 0x96)); }
    __asm__ volatile("" : "+v"(fba), "+v"(fbb));
    { const __m512i p1a = _mm512_gf2p8mul_epi8(fba, vc1), p1b = _mm512_gf2p8mul_epi8(fbb, vc1);
      _mm512_storeu_si512(out_rem[6] + 0,  _mm512_ternarylogic_epi64(x2a, p1a, _mm512_loadu_si512(planes[5] + 0),  0x96));
      _mm512_storeu_si512(out_rem[6] + 64, _mm512_ternarylogic_epi64(x2b, p1b, _mm512_loadu_si512(planes[5] + 64), 0x96));
      _mm512_storeu_si512(out_rem[3] + 0,  _mm512_ternarylogic_epi64(x5a, p1a, _mm512_loadu_si512(planes[2] + 0),  0x96));
      _mm512_storeu_si512(out_rem[3] + 64, _mm512_ternarylogic_epi64(x5b, p1b, _mm512_loadu_si512(planes[2] + 64), 0x96)); }
    __asm__ volatile("" : "+v"(fba), "+v"(fbb));
    { const __m512i p2a = _mm512_gf2p8mul_epi8(fba, vc2), p2b = _mm512_gf2p8mul_epi8(fbb, vc2);
      _mm512_storeu_si512(out_rem[5] + 0,  _mm512_ternarylogic_epi64(x3a, p2a, _mm512_loadu_si512(planes[4] + 0),  0x96));
      _mm512_storeu_si512(out_rem[5] + 64, _mm512_ternarylogic_epi64(x3b, p2b, _mm512_loadu_si512(planes[4] + 64), 0x96));
      _mm512_storeu_si512(out_rem[4] + 0,  _mm512_ternarylogic_epi64(x4a, p2a, _mm512_loadu_si512(planes[3] + 0),  0x96));
      _mm512_storeu_si512(out_rem[4] + 64, _mm512_ternarylogic_epi64(x4b, p2b, _mm512_loadu_si512(planes[3] + 64), 0x96)); }
}

// Medium r in [8..12] (m in [9..13]): compact non-unrolled 2 x 64 B register-resident retimed vpternlogq kernel
// (< 700 B / <= 11 I-cache lines, <= 26/32 ZMMs, 0 %zmm spills, 0 ring DRAM RFOs, L2 prefetch on +64 half!)
template <uint32_t R>
__attribute__((noinline))
static void encode_med_gfni_64x2(const uint8_t (*planes)[128], const uint8_t* c, uint8_t beta, uint8_t (*out_rem)[128]) noexcept {
    static_assert(R >= 8u && R <= 12u, "R in [8..12]");
    constexpr uint32_t H = R >> 1;
    const __m512i vbeta = _mm512_set1_epi8(static_cast<char>(beta));
    const __m512i vc0 = _mm512_set1_epi8(static_cast<char>(c[0]));
    const __m512i vc1 = _mm512_set1_epi8(static_cast<char>(c[1]));
    const __m512i vc2 = _mm512_set1_epi8(static_cast<char>(c[2]));
    const __m512i vc3 = _mm512_set1_epi8(static_cast<char>(c[3]));
    const __m512i vc4 = (H >= 5u) ? _mm512_set1_epi8(static_cast<char>(c[4])) : _mm512_setzero_si512();
    const __m512i vc5 = (H >= 6u) ? _mm512_set1_epi8(static_cast<char>(c[5])) : _mm512_setzero_si512();

    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (uint32_t off = 0u; off < 128u; off += 64u) {
        __m512i x0  = _mm512_loadu_si512(planes[254] + off);
        __m512i x1  = _mm512_setzero_si512(), x2  = _mm512_setzero_si512(), x3  = _mm512_setzero_si512();
        __m512i x4  = _mm512_setzero_si512(), x5  = _mm512_setzero_si512(), x6  = _mm512_setzero_si512();
        __m512i x7  = _mm512_setzero_si512(), x8  = _mm512_setzero_si512(), x9  = _mm512_setzero_si512();
        __m512i x10 = _mm512_setzero_si512(), x11 = _mm512_setzero_si512();
        __m512i e   = x0;

        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 1
        #endif
        for (int u = 253; u >= static_cast<int>(R); --u) {
            if (off == 0u && u >= 16) {
                _mm_prefetch(reinterpret_cast<const char*>(planes[u - 16] + 0),  _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(planes[u + 0]  + 64), _MM_HINT_T1);
            }
            const __m512i dn = _mm512_loadu_si512(planes[u] + off);
            e = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e, vbeta), dn);
            const __m512i fb = x0;
            const __m512i p0 = _mm512_gf2p8mul_epi8(fb, vc0);
            const __m512i p1 = _mm512_gf2p8mul_epi8(fb, vc1);
            const __m512i p2 = _mm512_gf2p8mul_epi8(fb, vc2);
            const __m512i p3 = _mm512_gf2p8mul_epi8(fb, vc3);
            if constexpr (R == 8u) {
                x0 = _mm512_ternarylogic_epi64(x1, p0, dn, 0x96);
                x1 = _mm512_xor_si512(x2, p1);
                x2 = _mm512_xor_si512(x3, p2);
                x3 = _mm512_xor_si512(x4, p3);
                x4 = _mm512_xor_si512(x5, p2);
                x5 = _mm512_xor_si512(x6, p1);
                x6 = _mm512_xor_si512(x7, p0);
                x7 = fb;
            } else if constexpr (R == 9u) {
                x0 = _mm512_ternarylogic_epi64(x1, p0, dn, 0x96);
                x1 = _mm512_xor_si512(x2, p1);
                x2 = _mm512_xor_si512(x3, p2);
                x3 = _mm512_xor_si512(x4, p3);
                x4 = _mm512_xor_si512(x5, p3);
                x5 = _mm512_xor_si512(x6, p2);
                x6 = _mm512_xor_si512(x7, p1);
                x7 = _mm512_xor_si512(x8, p0);
                x8 = fb;
            } else if constexpr (R == 10u) {
                const __m512i p4 = _mm512_gf2p8mul_epi8(fb, vc4);
                x0 = _mm512_ternarylogic_epi64(x1, p0, dn, 0x96);
                x1 = _mm512_xor_si512(x2, p1);
                x2 = _mm512_xor_si512(x3, p2);
                x3 = _mm512_xor_si512(x4, p3);
                x4 = _mm512_xor_si512(x5, p4);
                x5 = _mm512_xor_si512(x6, p3);
                x6 = _mm512_xor_si512(x7, p2);
                x7 = _mm512_xor_si512(x8, p1);
                x8 = _mm512_xor_si512(x9, p0);
                x9 = fb;
            } else if constexpr (R == 11u) {
                const __m512i p4 = _mm512_gf2p8mul_epi8(fb, vc4);
                x0 = _mm512_ternarylogic_epi64(x1, p0, dn, 0x96);
                x1 = _mm512_xor_si512(x2, p1);
                x2 = _mm512_xor_si512(x3, p2);
                x3 = _mm512_xor_si512(x4, p3);
                x4 = _mm512_xor_si512(x5, p4);
                x5 = _mm512_xor_si512(x6, p4);
                x6 = _mm512_xor_si512(x7, p3);
                x7 = _mm512_xor_si512(x8, p2);
                x8 = _mm512_xor_si512(x9, p1);
                x9 = _mm512_xor_si512(x10, p0);
                x10 = fb;
            } else {
                const __m512i p4 = _mm512_gf2p8mul_epi8(fb, vc4);
                const __m512i p5 = _mm512_gf2p8mul_epi8(fb, vc5);
                x0  = _mm512_ternarylogic_epi64(x1, p0, dn, 0x96);
                x1  = _mm512_xor_si512(x2,  p1);
                x2  = _mm512_xor_si512(x3,  p2);
                x3  = _mm512_xor_si512(x4,  p3);
                x4  = _mm512_xor_si512(x5,  p4);
                x5  = _mm512_xor_si512(x6,  p5);
                x6  = _mm512_xor_si512(x7,  p4);
                x7  = _mm512_xor_si512(x8,  p3);
                x8  = _mm512_xor_si512(x9,  p2);
                x9  = _mm512_xor_si512(x10, p1);
                x10 = _mm512_xor_si512(x11, p0);
                x11 = fb;
            }
        }

        for (int u = static_cast<int>(R) - 1; u >= 0; --u) {
            e = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e, vbeta), _mm512_loadu_si512(planes[u] + off));
        }
        _mm512_storeu_si512(out_rem[0] + off, _mm512_xor_si512(e, _mm512_loadu_si512(planes[255] + off)));

        const __m512i p0 = _mm512_gf2p8mul_epi8(x0, vc0), p1 = _mm512_gf2p8mul_epi8(x0, vc1);
        const __m512i p2 = _mm512_gf2p8mul_epi8(x0, vc2), p3 = _mm512_gf2p8mul_epi8(x0, vc3);
        _mm512_storeu_si512(out_rem[1] + off, _mm512_xor_si512(x0, _mm512_loadu_si512(planes[0] + off)));
        if constexpr (R == 8u) {
            _mm512_storeu_si512(out_rem[8] + off, _mm512_ternarylogic_epi64(x1, p0, _mm512_loadu_si512(planes[7] + off), 0x96));
            _mm512_storeu_si512(out_rem[7] + off, _mm512_ternarylogic_epi64(x2, p1, _mm512_loadu_si512(planes[6] + off), 0x96));
            _mm512_storeu_si512(out_rem[6] + off, _mm512_ternarylogic_epi64(x3, p2, _mm512_loadu_si512(planes[5] + off), 0x96));
            _mm512_storeu_si512(out_rem[5] + off, _mm512_ternarylogic_epi64(x4, p3, _mm512_loadu_si512(planes[4] + off), 0x96));
            _mm512_storeu_si512(out_rem[4] + off, _mm512_ternarylogic_epi64(x5, p2, _mm512_loadu_si512(planes[3] + off), 0x96));
            _mm512_storeu_si512(out_rem[3] + off, _mm512_ternarylogic_epi64(x6, p1, _mm512_loadu_si512(planes[2] + off), 0x96));
            _mm512_storeu_si512(out_rem[2] + off, _mm512_ternarylogic_epi64(x7, p0, _mm512_loadu_si512(planes[1] + off), 0x96));
        } else if constexpr (R == 9u) {
            _mm512_storeu_si512(out_rem[9] + off, _mm512_ternarylogic_epi64(x1, p0, _mm512_loadu_si512(planes[8] + off), 0x96));
            _mm512_storeu_si512(out_rem[8] + off, _mm512_ternarylogic_epi64(x2, p1, _mm512_loadu_si512(planes[7] + off), 0x96));
            _mm512_storeu_si512(out_rem[7] + off, _mm512_ternarylogic_epi64(x3, p2, _mm512_loadu_si512(planes[6] + off), 0x96));
            _mm512_storeu_si512(out_rem[6] + off, _mm512_ternarylogic_epi64(x4, p3, _mm512_loadu_si512(planes[5] + off), 0x96));
            _mm512_storeu_si512(out_rem[5] + off, _mm512_ternarylogic_epi64(x5, p3, _mm512_loadu_si512(planes[4] + off), 0x96));
            _mm512_storeu_si512(out_rem[4] + off, _mm512_ternarylogic_epi64(x6, p2, _mm512_loadu_si512(planes[3] + off), 0x96));
            _mm512_storeu_si512(out_rem[3] + off, _mm512_ternarylogic_epi64(x7, p1, _mm512_loadu_si512(planes[2] + off), 0x96));
            _mm512_storeu_si512(out_rem[2] + off, _mm512_ternarylogic_epi64(x8, p0, _mm512_loadu_si512(planes[1] + off), 0x96));
        } else if constexpr (R == 10u) {
            const __m512i p4 = _mm512_gf2p8mul_epi8(x0, vc4);
            _mm512_storeu_si512(out_rem[10] + off, _mm512_ternarylogic_epi64(x1, p0, _mm512_loadu_si512(planes[9] + off), 0x96));
            _mm512_storeu_si512(out_rem[9]  + off, _mm512_ternarylogic_epi64(x2, p1, _mm512_loadu_si512(planes[8] + off), 0x96));
            _mm512_storeu_si512(out_rem[8]  + off, _mm512_ternarylogic_epi64(x3, p2, _mm512_loadu_si512(planes[7] + off), 0x96));
            _mm512_storeu_si512(out_rem[7]  + off, _mm512_ternarylogic_epi64(x4, p3, _mm512_loadu_si512(planes[6] + off), 0x96));
            _mm512_storeu_si512(out_rem[6]  + off, _mm512_ternarylogic_epi64(x5, p4, _mm512_loadu_si512(planes[5] + off), 0x96));
            _mm512_storeu_si512(out_rem[5]  + off, _mm512_ternarylogic_epi64(x6, p3, _mm512_loadu_si512(planes[4] + off), 0x96));
            _mm512_storeu_si512(out_rem[4]  + off, _mm512_ternarylogic_epi64(x7, p2, _mm512_loadu_si512(planes[3] + off), 0x96));
            _mm512_storeu_si512(out_rem[3]  + off, _mm512_ternarylogic_epi64(x8, p1, _mm512_loadu_si512(planes[2] + off), 0x96));
            _mm512_storeu_si512(out_rem[2]  + off, _mm512_ternarylogic_epi64(x9, p0, _mm512_loadu_si512(planes[1] + off), 0x96));
        } else if constexpr (R == 11u) {
            const __m512i p4 = _mm512_gf2p8mul_epi8(x0, vc4);
            _mm512_storeu_si512(out_rem[11] + off, _mm512_ternarylogic_epi64(x1,  p0, _mm512_loadu_si512(planes[10] + off), 0x96));
            _mm512_storeu_si512(out_rem[10] + off, _mm512_ternarylogic_epi64(x2,  p1, _mm512_loadu_si512(planes[9]  + off), 0x96));
            _mm512_storeu_si512(out_rem[9]  + off, _mm512_ternarylogic_epi64(x3,  p2, _mm512_loadu_si512(planes[8]  + off), 0x96));
            _mm512_storeu_si512(out_rem[8]  + off, _mm512_ternarylogic_epi64(x4,  p3, _mm512_loadu_si512(planes[7]  + off), 0x96));
            _mm512_storeu_si512(out_rem[7]  + off, _mm512_ternarylogic_epi64(x5,  p4, _mm512_loadu_si512(planes[6]  + off), 0x96));
            _mm512_storeu_si512(out_rem[6]  + off, _mm512_ternarylogic_epi64(x6,  p4, _mm512_loadu_si512(planes[5]  + off), 0x96));
            _mm512_storeu_si512(out_rem[5]  + off, _mm512_ternarylogic_epi64(x7,  p3, _mm512_loadu_si512(planes[4]  + off), 0x96));
            _mm512_storeu_si512(out_rem[4]  + off, _mm512_ternarylogic_epi64(x8,  p2, _mm512_loadu_si512(planes[3]  + off), 0x96));
            _mm512_storeu_si512(out_rem[3]  + off, _mm512_ternarylogic_epi64(x9,  p1, _mm512_loadu_si512(planes[2]  + off), 0x96));
            _mm512_storeu_si512(out_rem[2]  + off, _mm512_ternarylogic_epi64(x10, p0, _mm512_loadu_si512(planes[1]  + off), 0x96));
        } else {
            const __m512i p4 = _mm512_gf2p8mul_epi8(x0, vc4), p5 = _mm512_gf2p8mul_epi8(x0, vc5);
            _mm512_storeu_si512(out_rem[12] + off, _mm512_ternarylogic_epi64(x1,  p0, _mm512_loadu_si512(planes[11] + off), 0x96));
            _mm512_storeu_si512(out_rem[11] + off, _mm512_ternarylogic_epi64(x2,  p1, _mm512_loadu_si512(planes[10] + off), 0x96));
            _mm512_storeu_si512(out_rem[10] + off, _mm512_ternarylogic_epi64(x3,  p2, _mm512_loadu_si512(planes[9]  + off), 0x96));
            _mm512_storeu_si512(out_rem[9]  + off, _mm512_ternarylogic_epi64(x4,  p3, _mm512_loadu_si512(planes[8]  + off), 0x96));
            _mm512_storeu_si512(out_rem[8]  + off, _mm512_ternarylogic_epi64(x5,  p4, _mm512_loadu_si512(planes[7]  + off), 0x96));
            _mm512_storeu_si512(out_rem[7]  + off, _mm512_ternarylogic_epi64(x6,  p5, _mm512_loadu_si512(planes[6]  + off), 0x96));
            _mm512_storeu_si512(out_rem[6]  + off, _mm512_ternarylogic_epi64(x7,  p4, _mm512_loadu_si512(planes[5]  + off), 0x96));
            _mm512_storeu_si512(out_rem[5]  + off, _mm512_ternarylogic_epi64(x8,  p3, _mm512_loadu_si512(planes[4]  + off), 0x96));
            _mm512_storeu_si512(out_rem[4]  + off, _mm512_ternarylogic_epi64(x9,  p2, _mm512_loadu_si512(planes[3]  + off), 0x96));
            _mm512_storeu_si512(out_rem[3]  + off, _mm512_ternarylogic_epi64(x10, p1, _mm512_loadu_si512(planes[2]  + off), 0x96));
            _mm512_storeu_si512(out_rem[2]  + off, _mm512_ternarylogic_epi64(x11, p0, _mm512_loadu_si512(planes[1]  + off), 0x96));
        }
    }
}

static inline __m512i load_cv_nohoist(const uint8_t (*cv)[64], uint32_t idx) noexcept {
    const uint8_t* p = cv[idx];
    __asm__ volatile("" : "+r"(p));
    return _mm512_load_si512(p);
}

// Medium-high r in [13..16] (m in [14..17]): outside-in single-carry register-resident retimed vpternlogq kernel
// Holds x0..x_{R-1} + e in ZMMs (<= 20/32 ZMMs!) and fuses EVEX memory operands from L1D cv_hi (0 %zmm stack spills!)
template <uint32_t R>
__attribute__((noinline))
static void encode_med_hi_gfni_64x2(
    const uint8_t (*planes)[128],
    const uint8_t* c,
    uint8_t beta,
    uint8_t (*out_rem)[128],
    uint8_t (*ring)[128]) noexcept
{
    static_assert(R >= 13u && R <= 16u, "R in [13..16]");
    constexpr uint32_t H = R >> 1; // 6..8
    uint8_t (*cv_hi)[64] = reinterpret_cast<uint8_t (*)[64]>(ring) + 8;
    for (uint32_t k = 0u; k < H; ++k) {
        _mm512_store_si512(cv_hi[k], _mm512_set1_epi8(static_cast<char>(c[k])));
    }
    _mm512_store_si512(cv_hi[H], _mm512_set1_epi8(static_cast<char>(beta)));
    __asm__ volatile("" : "+r"(cv_hi) :: "memory");

    #define OC20_OUTSIDE_PAIR(XL, XN, XHR, VC) do { \
        const __m512i pk_ = _mm512_gf2p8mul_epi8(fb, (VC)); \
        (XL) = _mm512_xor_si512((XN), pk_); \
        const __m512i sv_ = (XHR); \
        (XHR) = _mm512_xor_si512(hi, pk_); \
        hi = sv_; \
    } while (0)

    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (uint32_t off = 0u; off < 128u; off += 64u) {
        __m512i x0  = _mm512_loadu_si512(planes[254] + off);
        __m512i x1  = _mm512_setzero_si512(), x2  = _mm512_setzero_si512(), x3  = _mm512_setzero_si512();
        __m512i x4  = _mm512_setzero_si512(), x5  = _mm512_setzero_si512(), x6  = _mm512_setzero_si512();
        __m512i x7  = _mm512_setzero_si512(), x8  = _mm512_setzero_si512(), x9  = _mm512_setzero_si512();
        __m512i x10 = _mm512_setzero_si512(), x11 = _mm512_setzero_si512(), x12 = _mm512_setzero_si512();
        __m512i x13 = _mm512_setzero_si512(), x14 = _mm512_setzero_si512(), x15 = _mm512_setzero_si512();
        __m512i e   = x0;

        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 1
        #endif
        for (int u = 253; u >= static_cast<int>(R); --u) {
            if (off == 0u && u >= 16) {
                _mm_prefetch(reinterpret_cast<const char*>(planes[u - 16] + 0),  _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(planes[u + 0]  + 64), _MM_HINT_T1);
            }
            const __m512i dn = _mm512_loadu_si512(planes[u] + off);
            e = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e, load_cv_nohoist(cv_hi, H)), dn);
            __m512i fb = x0;
            if constexpr (R == 13u) {
                __m512i hi = x12; x12 = fb;
                { const __m512i p0 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 0u)); x0 = _mm512_ternarylogic_epi64(x1, p0, dn, 0x96); const __m512i sv = x11; x11 = _mm512_xor_si512(hi, p0); hi = sv; }
                OC20_OUTSIDE_PAIR(x1, x2, x10, load_cv_nohoist(cv_hi, 1u)); __asm__ volatile("" : "+v"(fb), "+v"(hi));
                OC20_OUTSIDE_PAIR(x2, x3, x9,  load_cv_nohoist(cv_hi, 2u));
                OC20_OUTSIDE_PAIR(x3, x4, x8,  load_cv_nohoist(cv_hi, 3u)); __asm__ volatile("" : "+v"(fb), "+v"(hi));
                OC20_OUTSIDE_PAIR(x4, x5, x7,  load_cv_nohoist(cv_hi, 4u));
                { const __m512i p5 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 5u)); x5 = _mm512_xor_si512(x6, p5); x6 = _mm512_xor_si512(hi, p5); }
            } else if constexpr (R == 14u) {
                __m512i hi = x13; x13 = fb;
                { const __m512i p0 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 0u)); x0 = _mm512_ternarylogic_epi64(x1, p0, dn, 0x96); const __m512i sv = x12; x12 = _mm512_xor_si512(hi, p0); hi = sv; }
                OC20_OUTSIDE_PAIR(x1, x2, x11, load_cv_nohoist(cv_hi, 1u)); __asm__ volatile("" : "+v"(fb), "+v"(hi));
                OC20_OUTSIDE_PAIR(x2, x3, x10, load_cv_nohoist(cv_hi, 2u));
                OC20_OUTSIDE_PAIR(x3, x4, x9,  load_cv_nohoist(cv_hi, 3u)); __asm__ volatile("" : "+v"(fb), "+v"(hi));
                OC20_OUTSIDE_PAIR(x4, x5, x8,  load_cv_nohoist(cv_hi, 4u));
                OC20_OUTSIDE_PAIR(x5, x6, x7,  load_cv_nohoist(cv_hi, 5u)); __asm__ volatile("" : "+v"(fb), "+v"(hi));
                { const __m512i p6 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 6u)); x6 = _mm512_xor_si512(hi, p6); }
            } else if constexpr (R == 15u) {
                __m512i hi = x14; x14 = fb;
                { const __m512i p0 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 0u)); x0 = _mm512_ternarylogic_epi64(x1, p0, dn, 0x96); const __m512i sv = x13; x13 = _mm512_xor_si512(hi, p0); hi = sv; }
                OC20_OUTSIDE_PAIR(x1, x2, x12, load_cv_nohoist(cv_hi, 1u)); __asm__ volatile("" : "+v"(fb), "+v"(hi));
                OC20_OUTSIDE_PAIR(x2, x3, x11, load_cv_nohoist(cv_hi, 2u));
                OC20_OUTSIDE_PAIR(x3, x4, x10, load_cv_nohoist(cv_hi, 3u)); __asm__ volatile("" : "+v"(fb), "+v"(hi));
                OC20_OUTSIDE_PAIR(x4, x5, x9,  load_cv_nohoist(cv_hi, 4u));
                OC20_OUTSIDE_PAIR(x5, x6, x8,  load_cv_nohoist(cv_hi, 5u)); __asm__ volatile("" : "+v"(fb), "+v"(hi));
                { const __m512i p6 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 6u)); x6 = _mm512_xor_si512(x7, p6); x7 = _mm512_xor_si512(hi, p6); }
            } else {
                __m512i hi = x15; x15 = fb;
                { const __m512i p0 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 0u)); x0 = _mm512_ternarylogic_epi64(x1, p0, dn, 0x96); const __m512i sv = x14; x14 = _mm512_xor_si512(hi, p0); hi = sv; }
                OC20_OUTSIDE_PAIR(x1, x2, x13, load_cv_nohoist(cv_hi, 1u)); __asm__ volatile("" : "+v"(fb), "+v"(hi));
                OC20_OUTSIDE_PAIR(x2, x3, x12, load_cv_nohoist(cv_hi, 2u));
                OC20_OUTSIDE_PAIR(x3, x4, x11, load_cv_nohoist(cv_hi, 3u)); __asm__ volatile("" : "+v"(fb), "+v"(hi));
                OC20_OUTSIDE_PAIR(x4, x5, x10, load_cv_nohoist(cv_hi, 4u));
                OC20_OUTSIDE_PAIR(x5, x6, x9,  load_cv_nohoist(cv_hi, 5u)); __asm__ volatile("" : "+v"(fb), "+v"(hi));
                OC20_OUTSIDE_PAIR(x6, x7, x8,  load_cv_nohoist(cv_hi, 6u)); __asm__ volatile("" : "+v"(fb), "+v"(hi));
                { const __m512i p7 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 7u)); x7 = _mm512_xor_si512(hi, p7); }
            }
        }

        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 1
        #endif
        for (int u = static_cast<int>(R) - 1; u >= 0; --u) {
            e = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e, load_cv_nohoist(cv_hi, H)), _mm512_loadu_si512(planes[u] + off));
        }
        _mm512_storeu_si512(out_rem[0] + off, _mm512_xor_si512(e, _mm512_loadu_si512(planes[255] + off)));
        _mm512_storeu_si512(out_rem[1] + off, _mm512_xor_si512(x0, _mm512_loadu_si512(planes[0] + off)));

        __m512i fb = x0;
        { const __m512i p0 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 0u));
          _mm512_storeu_si512(out_rem[R] + off, _mm512_ternarylogic_epi64(x1, p0, _mm512_loadu_si512(planes[R - 1u] + off), 0x96));
          const __m512i xlast = (R == 13u) ? x12 : ((R == 14u) ? x13 : ((R == 15u) ? x14 : x15));
          _mm512_storeu_si512(out_rem[2] + off, _mm512_ternarylogic_epi64(xlast, p0, _mm512_loadu_si512(planes[1] + off), 0x96)); }
        __asm__ volatile("" : "+v"(fb));
        { const __m512i p1 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 1u));
          _mm512_storeu_si512(out_rem[R - 1u] + off, _mm512_ternarylogic_epi64(x2, p1, _mm512_loadu_si512(planes[R - 2u] + off), 0x96));
          const __m512i xm = (R == 13u) ? x11 : ((R == 14u) ? x12 : ((R == 15u) ? x13 : x14));
          _mm512_storeu_si512(out_rem[3] + off, _mm512_ternarylogic_epi64(xm, p1, _mm512_loadu_si512(planes[2] + off), 0x96)); }
        __asm__ volatile("" : "+v"(fb));
        { const __m512i p2 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 2u));
          _mm512_storeu_si512(out_rem[R - 2u] + off, _mm512_ternarylogic_epi64(x3, p2, _mm512_loadu_si512(planes[R - 3u] + off), 0x96));
          const __m512i xm = (R == 13u) ? x10 : ((R == 14u) ? x11 : ((R == 15u) ? x12 : x13));
          _mm512_storeu_si512(out_rem[4] + off, _mm512_ternarylogic_epi64(xm, p2, _mm512_loadu_si512(planes[3] + off), 0x96)); }
        __asm__ volatile("" : "+v"(fb));
        { const __m512i p3 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 3u));
          _mm512_storeu_si512(out_rem[R - 3u] + off, _mm512_ternarylogic_epi64(x4, p3, _mm512_loadu_si512(planes[R - 4u] + off), 0x96));
          const __m512i xm = (R == 13u) ? x9 : ((R == 14u) ? x10 : ((R == 15u) ? x11 : x12));
          _mm512_storeu_si512(out_rem[5] + off, _mm512_ternarylogic_epi64(xm, p3, _mm512_loadu_si512(planes[4] + off), 0x96)); }
        __asm__ volatile("" : "+v"(fb));
        { const __m512i p4 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 4u));
          _mm512_storeu_si512(out_rem[R - 4u] + off, _mm512_ternarylogic_epi64(x5, p4, _mm512_loadu_si512(planes[R - 5u] + off), 0x96));
          const __m512i xm = (R == 13u) ? x8 : ((R == 14u) ? x9 : ((R == 15u) ? x10 : x11));
          _mm512_storeu_si512(out_rem[6] + off, _mm512_ternarylogic_epi64(xm, p4, _mm512_loadu_si512(planes[5] + off), 0x96)); }
        __asm__ volatile("" : "+v"(fb));
        { const __m512i p5 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 5u));
          _mm512_storeu_si512(out_rem[R - 5u] + off, _mm512_ternarylogic_epi64(x6, p5, _mm512_loadu_si512(planes[R - 6u] + off), 0x96));
          const __m512i xm = (R == 13u) ? x7 : ((R == 14u) ? x8 : ((R == 15u) ? x9 : x10));
          _mm512_storeu_si512(out_rem[7] + off, _mm512_ternarylogic_epi64(xm, p5, _mm512_loadu_si512(planes[6] + off), 0x96)); }
        __asm__ volatile("" : "+v"(fb));
        if constexpr (R == 14u) {
            const __m512i p6 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 6u));
            _mm512_storeu_si512(out_rem[8] + off, _mm512_ternarylogic_epi64(x7, p6, _mm512_loadu_si512(planes[7] + off), 0x96));
        } else if constexpr (R == 15u) {
            const __m512i p6 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 6u));
            _mm512_storeu_si512(out_rem[9] + off, _mm512_ternarylogic_epi64(x7, p6, _mm512_loadu_si512(planes[8] + off), 0x96));
            _mm512_storeu_si512(out_rem[8] + off, _mm512_ternarylogic_epi64(x8, p6, _mm512_loadu_si512(planes[7] + off), 0x96));
        } else if constexpr (R == 16u) {
            const __m512i p6 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 6u));
            const __m512i p7 = _mm512_gf2p8mul_epi8(fb, load_cv_nohoist(cv_hi, 7u));
            _mm512_storeu_si512(out_rem[10] + off, _mm512_ternarylogic_epi64(x7, p6, _mm512_loadu_si512(planes[9] + off), 0x96));
            _mm512_storeu_si512(out_rem[9]  + off, _mm512_ternarylogic_epi64(x8, p7, _mm512_loadu_si512(planes[8] + off), 0x96));
            _mm512_storeu_si512(out_rem[8]  + off, _mm512_ternarylogic_epi64(x9, p6, _mm512_loadu_si512(planes[7] + off), 0x96));
        }
    }
    #undef OC20_OUTSIDE_PAIR
}

// 2-step 128 B paired-ZMM pre-broadcast circular ring LFSR for r in [17..48] (m in [18..49], AVX-512 + GFNI, <= 25/32 ZMMs, 0 spills!)
// Holds vc0..vc7 (first 8 symmetric coefficients) in ZMM registers, pre-broadcasts c[8..H-1] once (<= 16 lines),
// and streams planes[254..0][128] monotonically in 1 single contiguous 128 B pass with 2x fewer L1D ring RMWs!
__attribute__((noinline))
static void encode_ring2_128_gfni(
    const uint8_t (*planes)[128],
    uint32_t r,
    const uint8_t* c,
    uint8_t beta,
    uint8_t (*out_rem)[128],
    uint8_t (*ring)[128]) noexcept
{
    const uint32_t H    = r >> 1; // in [8..24] for r in [17..48]
    const uint32_t K    = 255u - r;
    const uint32_t K2   = K & ~1u;
    const uint32_t cap  = (r <= 32u) ? 32u : 64u;
    const uint32_t mask = cap - 1u;

    const uint8_t b2    = G256.mul(beta, beta);
    uint8_t (*cv_ext)[64] = reinterpret_cast<uint8_t (*)[64]>(ring + cap);
    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (uint32_t i = 0u; i < H; ++i) {
        _mm512_store_si512(cv_ext[i], _mm512_set1_epi8(static_cast<char>(c[i])));
    }
    _mm512_store_si512(cv_ext[H + 0u], _mm512_set1_epi8(static_cast<char>(beta)));
    _mm512_store_si512(cv_ext[H + 1u], _mm512_set1_epi8(static_cast<char>(b2)));
    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (uint32_t i = 0u; i < r; ++i) {
        _mm512_store_si512(ring[i] + 0,  _mm512_setzero_si512());
        _mm512_store_si512(ring[i] + 64, _mm512_setzero_si512());
    }
    __asm__ volatile("" : "+r"(cv_ext), "+r"(ring) :: "memory");

    __m512i e0 = _mm512_setzero_si512();
    __m512i e1 = _mm512_setzero_si512();
    uint32_t w = 0u;

    #define OC20_R2_PAIR_REG(IDX, VREG) do { \
        const __m512i m0a_ = _mm512_gf2p8mul_epi8(fb0a, (VREG)), m0b_ = _mm512_gf2p8mul_epi8(fb0b, (VREG)); \
        const __m512i m1a_ = _mm512_gf2p8mul_epi8(fb1a, (VREG)), m1b_ = _mm512_gf2p8mul_epi8(fb1b, (VREG)); \
        uint8_t* pl_ = ring[(w + ((IDX) - 1u)) & mask]; \
        _mm512_store_si512(pl_ + 0,  _mm512_ternarylogic_epi64(La, m0a_, _mm512_load_si512(pl_ + 0),  0x96)); \
        _mm512_store_si512(pl_ + 64, _mm512_ternarylogic_epi64(Lb, m0b_, _mm512_load_si512(pl_ + 64), 0x96)); \
        La = m1a_; Lb = m1b_; \
        uint8_t* pr_ = ring[(w + r - 2u - (IDX)) & mask]; \
        _mm512_store_si512(pr_ + 0,  _mm512_ternarylogic_epi64(Ra, m1a_, _mm512_load_si512(pr_ + 0),  0x96)); \
        _mm512_store_si512(pr_ + 64, _mm512_ternarylogic_epi64(Rb, m1b_, _mm512_load_si512(pr_ + 64), 0x96)); \
        Ra = m0a_; Rb = m0b_; \
    } while (0)

    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (uint32_t j = 0u; j < K2; j += 2u) {
        const uint32_t u = 254u - j;
        if (u >= 18u) {
            _mm_prefetch(reinterpret_cast<const char*>(planes[u - 16u] + 0),  _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(planes[u - 16u] + 64), _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(planes[u - 17u] + 0),  _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(planes[u - 17u] + 64), _MM_HINT_T0);
        }
        const __m512i d0a = _mm512_loadu_si512(planes[u - 0u] + 0),  d0b = _mm512_loadu_si512(planes[u - 0u] + 64);
        const __m512i d1a = _mm512_loadu_si512(planes[u - 1u] + 0),  d1b = _mm512_loadu_si512(planes[u - 1u] + 64);

        const __m512i vb1 = load_cv_nohoist(cv_ext, H + 0u);
        const __m512i vb2 = load_cv_nohoist(cv_ext, H + 1u);
        e0 = _mm512_ternarylogic_epi64(_mm512_gf2p8mul_epi8(e0, vb2), _mm512_gf2p8mul_epi8(d0a, vb1), d1a, 0x96);
        e1 = _mm512_ternarylogic_epi64(_mm512_gf2p8mul_epi8(e1, vb2), _mm512_gf2p8mul_epi8(d0b, vb1), d1b, 0x96);

        const uint8_t* r0 = ring[(w + 0u) & mask];
        const uint8_t* r1 = ring[(w + 1u) & mask];
        const __m512i vc0  = load_cv_nohoist(cv_ext, 0u);
        const __m512i fb0a = _mm512_xor_si512(d0a, _mm512_load_si512(r0 + 0));
        const __m512i fb0b = _mm512_xor_si512(d0b, _mm512_load_si512(r0 + 64));
        __m512i Ra = _mm512_gf2p8mul_epi8(fb0a, vc0);
        __m512i Rb = _mm512_gf2p8mul_epi8(fb0b, vc0);
        const __m512i fb1a = _mm512_ternarylogic_epi64(d1a, Ra, _mm512_load_si512(r1 + 0),  0x96);
        const __m512i fb1b = _mm512_ternarylogic_epi64(d1b, Rb, _mm512_load_si512(r1 + 64), 0x96);
        __m512i La = _mm512_gf2p8mul_epi8(fb1a, vc0);
        __m512i Lb = _mm512_gf2p8mul_epi8(fb1b, vc0);

        w += 2u;
        uint8_t* wt1 = ring[(w + r - 1u) & mask];
        uint8_t* wt2 = ring[(w + r - 2u) & mask];
        _mm512_store_si512(wt1 + 0,  fb1a);
        _mm512_store_si512(wt1 + 64, fb1b);
        _mm512_store_si512(wt2 + 0,  _mm512_xor_si512(fb0a, La));
        _mm512_store_si512(wt2 + 64, _mm512_xor_si512(fb0b, Lb));

        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 2
        #endif
        for (uint32_t i = 1u; i + 1u < H; ++i) {
            const __m512i vc = load_cv_nohoist(cv_ext, i);
            OC20_R2_PAIR_REG(i, vc);
        }

        {
            const __m512i vc  = load_cv_nohoist(cv_ext, H - 1u);
            const __m512i m0a = _mm512_gf2p8mul_epi8(fb0a, vc), m0b = _mm512_gf2p8mul_epi8(fb0b, vc);
            const __m512i m1a = _mm512_gf2p8mul_epi8(fb1a, vc), m1b = _mm512_gf2p8mul_epi8(fb1b, vc);
            if ((r & 1u) == 0u) {
                uint8_t* p0 = ring[(w + H - 2u) & mask];
                uint8_t* p1 = ring[(w + H - 1u) & mask];
                _mm512_store_si512(p0 + 0,  _mm512_ternarylogic_epi64(La, m0a, _mm512_load_si512(p0 + 0),  0x96));
                _mm512_store_si512(p0 + 64, _mm512_ternarylogic_epi64(Lb, m0b, _mm512_load_si512(p0 + 64), 0x96));
                _mm512_store_si512(p1 + 0,  _mm512_ternarylogic_epi64(Ra, m1a, _mm512_load_si512(p1 + 0),  0x96));
                _mm512_store_si512(p1 + 64, _mm512_ternarylogic_epi64(Rb, m1b, _mm512_load_si512(p1 + 64), 0x96));
            } else {
                uint8_t* p0 = ring[(w + H - 2u) & mask];
                uint8_t* p1 = ring[(w + H - 1u) & mask];
                uint8_t* p2 = ring[(w + H)      & mask];
                _mm512_store_si512(p0 + 0,  _mm512_ternarylogic_epi64(La,  m0a, _mm512_load_si512(p0 + 0),  0x96));
                _mm512_store_si512(p0 + 64, _mm512_ternarylogic_epi64(Lb,  m0b, _mm512_load_si512(p0 + 64), 0x96));
                _mm512_store_si512(p1 + 0,  _mm512_ternarylogic_epi64(m0a, m1a, _mm512_load_si512(p1 + 0),  0x96));
                _mm512_store_si512(p1 + 64, _mm512_ternarylogic_epi64(m0b, m1b, _mm512_load_si512(p1 + 64), 0x96));
                _mm512_store_si512(p2 + 0,  _mm512_ternarylogic_epi64(Ra,  m1a, _mm512_load_si512(p2 + 0),  0x96));
                _mm512_store_si512(p2 + 64, _mm512_ternarylogic_epi64(Rb,  m1b, _mm512_load_si512(p2 + 64), 0x96));
            }
        }
    }
    #undef OC20_R2_PAIR_REG

    if (K2 < K) {
        const __m512i vb1 = load_cv_nohoist(cv_ext, H + 0u);
        const __m512i dja = _mm512_loadu_si512(planes[254u - K2] + 0), djb = _mm512_loadu_si512(planes[254u - K2] + 64);
        e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vb1), dja);
        e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vb1), djb);
        const uint8_t* r0 = ring[w & mask];
        const __m512i fba = _mm512_xor_si512(dja, _mm512_load_si512(r0 + 0));
        const __m512i fbb = _mm512_xor_si512(djb, _mm512_load_si512(r0 + 64));
        uint8_t* wt = ring[(w + r) & mask];
        _mm512_store_si512(wt + 0,  fba);
        _mm512_store_si512(wt + 64, fbb);

        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 1
        #endif
        for (uint32_t i = 0u; i + 1u < H; ++i) {
            const __m512i vc = load_cv_nohoist(cv_ext, i);
            const __m512i ma = _mm512_gf2p8mul_epi8(fba, vc), mb = _mm512_gf2p8mul_epi8(fbb, vc);
            uint8_t* pa = ring[(w + 1u + i) & mask];
            uint8_t* pb = ring[(w + r - 1u - i) & mask];
            _mm512_store_si512(pa + 0,  _mm512_xor_si512(_mm512_load_si512(pa + 0),  ma));
            _mm512_store_si512(pa + 64, _mm512_xor_si512(_mm512_load_si512(pa + 64), mb));
            _mm512_store_si512(pb + 0,  _mm512_xor_si512(_mm512_load_si512(pb + 0),  ma));
            _mm512_store_si512(pb + 64, _mm512_xor_si512(_mm512_load_si512(pb + 64), mb));
        }
        const __m512i vcm = load_cv_nohoist(cv_ext, H - 1u);
        const __m512i mma = _mm512_gf2p8mul_epi8(fba, vcm), mmb = _mm512_gf2p8mul_epi8(fbb, vcm);
        uint8_t* pm0 = ring[(w + H) & mask];
        _mm512_store_si512(pm0 + 0,  _mm512_xor_si512(_mm512_load_si512(pm0 + 0),  mma));
        _mm512_store_si512(pm0 + 64, _mm512_xor_si512(_mm512_load_si512(pm0 + 64), mmb));
        if ((r & 1u) != 0u) {
            uint8_t* pm1 = ring[(w + H + 1u) & mask];
            _mm512_store_si512(pm1 + 0,  _mm512_xor_si512(_mm512_load_si512(pm1 + 0),  mma));
            _mm512_store_si512(pm1 + 64, _mm512_xor_si512(_mm512_load_si512(pm1 + 64), mmb));
        }
        ++w;
    }

    const __m512i vb1 = load_cv_nohoist(cv_ext, H + 0u);
    const __m512i vb2 = load_cv_nohoist(cv_ext, H + 1u);
    int u = static_cast<int>(r) - 1;
    for (; u >= 1; u -= 2) {
        const __m512i s0a = _mm512_loadu_si512(planes[u - 0] + 0), s0b = _mm512_loadu_si512(planes[u - 0] + 64);
        const __m512i s1a = _mm512_loadu_si512(planes[u - 1] + 0), s1b = _mm512_loadu_si512(planes[u - 1] + 64);
        const uint8_t* q0 = ring[(w + r - 1u - static_cast<uint32_t>(u - 0)) & mask];
        const uint8_t* q1 = ring[(w + r - 1u - static_cast<uint32_t>(u - 1)) & mask];
        _mm512_storeu_si512(out_rem[1 + u - 0] + 0,  _mm512_xor_si512(_mm512_load_si512(q0 + 0),  s0a));
        _mm512_storeu_si512(out_rem[1 + u - 0] + 64, _mm512_xor_si512(_mm512_load_si512(q0 + 64), s0b));
        _mm512_storeu_si512(out_rem[1 + u - 1] + 0,  _mm512_xor_si512(_mm512_load_si512(q1 + 0),  s1a));
        _mm512_storeu_si512(out_rem[1 + u - 1] + 64, _mm512_xor_si512(_mm512_load_si512(q1 + 64), s1b));
        e0 = _mm512_ternarylogic_epi64(_mm512_gf2p8mul_epi8(e0, vb2), _mm512_gf2p8mul_epi8(s0a, vb1), s1a, 0x96);
        e1 = _mm512_ternarylogic_epi64(_mm512_gf2p8mul_epi8(e1, vb2), _mm512_gf2p8mul_epi8(s0b, vb1), s1b, 0x96);
    }
    if (u == 0) {
        const __m512i sa = _mm512_loadu_si512(planes[0] + 0), sb = _mm512_loadu_si512(planes[0] + 64);
        const uint8_t* q = ring[(w + r - 1u) & mask];
        _mm512_storeu_si512(out_rem[1] + 0,  _mm512_xor_si512(_mm512_load_si512(q + 0),  sa));
        _mm512_storeu_si512(out_rem[1] + 64, _mm512_xor_si512(_mm512_load_si512(q + 64), sb));
        e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vb1), sa);
        e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vb1), sb);
    }
    _mm512_storeu_si512(out_rem[0] + 0,  _mm512_xor_si512(e0, _mm512_loadu_si512(planes[255] + 0)));
    _mm512_storeu_si512(out_rem[0] + 64, _mm512_xor_si512(e1, _mm512_loadu_si512(planes[255] + 64)));
}

// Single L1D-strip 4-step update helper for encode_ring4_gfni_128 (<= 16/32 ZMMs, 0 spills, noinline prevents 4x I-cache bloat!)
__attribute__((noinline))
static void ring4_strip_gfni_64(
    const uint8_t (*planes)[128],
    uint32_t off,
    bool do_prefetch_128,
    uint8_t (*rb)[64],
    const uint8_t (*cv)[64],
    uint8_t* e_slot,
    uint32_t r,
    uint32_t H,
    uint32_t mask,
    uint32_t j_begin,
    uint32_t j_end) noexcept
{
    uint32_t w = j_begin;
    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (uint32_t j = j_begin; j < j_end; j += 4u) {
        if (do_prefetch_128 && j <= 231u) {
            const uint32_t up = 254u - j - 20u;
            _mm_prefetch(reinterpret_cast<const char*>(planes[up - 0u] + 0),  _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(planes[up - 0u] + 64), _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(planes[up - 1u] + 0),  _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(planes[up - 1u] + 64), _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(planes[up - 2u] + 0),  _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(planes[up - 2u] + 64), _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(planes[up - 3u] + 0),  _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(planes[up - 3u] + 64), _MM_HINT_T0);
        }
        const __m512i d0 = _mm512_loadu_si512(planes[254u - j] + off);
        const __m512i d1 = _mm512_loadu_si512(planes[253u - j] + off);
        const __m512i d2 = _mm512_loadu_si512(planes[252u - j] + off);
        const __m512i d3 = _mm512_loadu_si512(planes[251u - j] + off);

        {
            const __m512i e_prev = _mm512_load_si512(e_slot);
            const __m512i e_hi = _mm512_xor_si512(
                _mm512_gf2p8mul_epi8(e_prev, _mm512_load_si512(cv[H + 3u])),
                _mm512_gf2p8mul_epi8(d0,     _mm512_load_si512(cv[H + 2u])));
            const __m512i e_md = _mm512_xor_si512(
                _mm512_gf2p8mul_epi8(d1, _mm512_load_si512(cv[H + 1u])),
                _mm512_gf2p8mul_epi8(d2, _mm512_load_si512(cv[H + 0u])));
            _mm512_store_si512(e_slot, _mm512_ternarylogic_epi64(e_hi, e_md, d3, 0x96));
        }

        const __m512i vc0  = _mm512_load_si512(cv[0]);
        const __m512i vc1  = _mm512_load_si512(cv[1]);
        const __m512i vc2  = _mm512_load_si512(cv[2]);
        const __m512i fb0  = _mm512_xor_si512(d0, _mm512_load_si512(rb[(w + 0u) & mask]));
        const __m512i m0_0 = _mm512_gf2p8mul_epi8(fb0, vc0);
        const __m512i fb1  = _mm512_ternarylogic_epi64(d1, m0_0, _mm512_load_si512(rb[(w + 1u) & mask]), 0x96);
        const __m512i m0_1 = _mm512_gf2p8mul_epi8(fb0, vc1);
        const __m512i m1_0 = _mm512_gf2p8mul_epi8(fb1, vc0);
        const __m512i fb2  = _mm512_ternarylogic_epi64(
            _mm512_xor_si512(d2, _mm512_load_si512(rb[(w + 2u) & mask])), m0_1, m1_0, 0x96);
        const __m512i m0_2 = _mm512_gf2p8mul_epi8(fb0, vc2);
        const __m512i m1_1 = _mm512_gf2p8mul_epi8(fb1, vc1);
        const __m512i m2_0 = _mm512_gf2p8mul_epi8(fb2, vc0);
        const __m512i fb3  = _mm512_ternarylogic_epi64(
            _mm512_ternarylogic_epi64(d3, m0_2, _mm512_load_si512(rb[(w + 3u) & mask]), 0x96), m1_1, m2_0, 0x96);

        w += 4u;
        const __m512i m3_0 = _mm512_gf2p8mul_epi8(fb3, vc0);
        _mm512_store_si512(rb[(w + r - 1u) & mask], fb3);
        _mm512_store_si512(rb[(w + r - 2u) & mask], _mm512_xor_si512(fb2, m3_0));
        __m512i L0 = m3_0;
        __m512i R2 = _mm512_xor_si512(fb1, m2_0);
        __m512i R1 = _mm512_xor_si512(fb0, m1_0);
        __m512i R0 = m0_0;

        const __m512i m2_1 = _mm512_gf2p8mul_epi8(fb2, vc1);
        const __m512i m3_1 = _mm512_gf2p8mul_epi8(fb3, vc1);
        _mm512_store_si512(rb[(w + r - 3u) & mask], _mm512_xor_si512(R2, m3_1));
        __m512i L1 = _mm512_xor_si512(L0, m2_1);
        L0 = m3_1;
        R2 = _mm512_xor_si512(R1, m2_1);
        R1 = _mm512_xor_si512(R0, m1_1);
        R0 = m0_1;

        const __m512i m1_2 = _mm512_gf2p8mul_epi8(fb1, vc2);
        const __m512i m2_2 = _mm512_gf2p8mul_epi8(fb2, vc2);
        const __m512i m3_2 = _mm512_gf2p8mul_epi8(fb3, vc2);
        _mm512_store_si512(rb[(w + r - 4u) & mask], _mm512_xor_si512(R2, m3_2));
        __m512i L2 = _mm512_xor_si512(L1, m1_2);
        L1 = _mm512_xor_si512(L0, m2_2);
        L0 = m3_2;
        R2 = _mm512_xor_si512(R1, m2_2);
        R1 = _mm512_xor_si512(R0, m1_2);
        R0 = m0_2;

        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 2
        #endif
        for (uint32_t i = 3u; i + 1u < H; ++i) {
            const __m512i vc = _mm512_load_si512(cv[i]);
            const __m512i m0 = _mm512_gf2p8mul_epi8(fb0, vc);
            const __m512i m1 = _mm512_gf2p8mul_epi8(fb1, vc);
            const __m512i m2 = _mm512_gf2p8mul_epi8(fb2, vc);
            const __m512i m3 = _mm512_gf2p8mul_epi8(fb3, vc);

            uint8_t* pl = rb[(w + i - 3u) & mask];
            _mm512_store_si512(pl, _mm512_ternarylogic_epi64(L2, m0, _mm512_load_si512(pl), 0x96));
            L2 = _mm512_xor_si512(L1, m1);
            L1 = _mm512_xor_si512(L0, m2);
            L0 = m3;

            uint8_t* pr = rb[(w + r - 2u - i) & mask];
            _mm512_store_si512(pr, _mm512_ternarylogic_epi64(R2, m3, _mm512_load_si512(pr), 0x96));
            R2 = _mm512_xor_si512(R1, m2);
            R1 = _mm512_xor_si512(R0, m1);
            R0 = m0;
        }

        {
            const __m512i vc = _mm512_load_si512(cv[H - 1u]);
            const __m512i m0 = _mm512_gf2p8mul_epi8(fb0, vc);
            const __m512i m1 = _mm512_gf2p8mul_epi8(fb1, vc);
            const __m512i m2 = _mm512_gf2p8mul_epi8(fb2, vc);
            const __m512i m3 = _mm512_gf2p8mul_epi8(fb3, vc);
            if ((r & 1u) == 0u) {
                uint8_t* p0 = rb[(w + H - 4u) & mask];
                uint8_t* p1 = rb[(w + H - 3u) & mask];
                uint8_t* p2 = rb[(w + H - 2u) & mask];
                uint8_t* p3 = rb[(w + H - 1u) & mask];
                _mm512_store_si512(p0, _mm512_ternarylogic_epi64(L2, m0, _mm512_load_si512(p0), 0x96));
                _mm512_store_si512(p1, _mm512_ternarylogic_epi64(_mm512_xor_si512(L1, m1), R0, _mm512_load_si512(p1), 0x96));
                _mm512_store_si512(p2, _mm512_ternarylogic_epi64(_mm512_xor_si512(L0, m2), R1, _mm512_load_si512(p2), 0x96));
                _mm512_store_si512(p3, _mm512_ternarylogic_epi64(R2, m3, _mm512_load_si512(p3), 0x96));
            } else {
                uint8_t* p0 = rb[(w + H - 4u) & mask];
                uint8_t* p1 = rb[(w + H - 3u) & mask];
                uint8_t* p2 = rb[(w + H - 2u) & mask];
                uint8_t* p3 = rb[(w + H - 1u) & mask];
                uint8_t* p4 = rb[(w + H)      & mask];
                _mm512_store_si512(p0, _mm512_ternarylogic_epi64(L2, m0, _mm512_load_si512(p0), 0x96));
                _mm512_store_si512(p1, _mm512_ternarylogic_epi64(_mm512_xor_si512(L1, m1), m0, _mm512_load_si512(p1), 0x96));
                _mm512_store_si512(p2, _mm512_ternarylogic_epi64(_mm512_ternarylogic_epi64(L0, R0, m2, 0x96), m1, _mm512_load_si512(p2), 0x96));
                _mm512_store_si512(p3, _mm512_ternarylogic_epi64(_mm512_xor_si512(R1, m3), m2, _mm512_load_si512(p3), 0x96));
                _mm512_store_si512(p4, _mm512_ternarylogic_epi64(R2, m3, _mm512_load_si512(p4), 0x96));
            }
        }
    }
}

__attribute__((noinline))
static void ring4_tail_and_writeback_gfni_64(
    const uint8_t (*planes)[128],
    uint32_t off,
    uint8_t (*rb)[64],
    const uint8_t (*cv)[64],
    const uint8_t* e_slot,
    uint32_t r,
    uint32_t H,
    uint32_t mask,
    uint32_t K4,
    uint32_t K,
    uint8_t (*out_rem)[128]) noexcept
{
    uint32_t w = K4;
    __m512i e = (K4 > 0u) ? _mm512_load_si512(e_slot) : _mm512_setzero_si512();
    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (uint32_t j = K4; j < K; ++j) {
        const __m512i dj = _mm512_loadu_si512(planes[254u - j] + off);
        e = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e, _mm512_load_si512(cv[H + 0u])), dj);
        const __m512i fb = _mm512_xor_si512(dj, _mm512_load_si512(rb[w & mask]));
        _mm512_store_si512(rb[(w + r) & mask], fb);

        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 1
        #endif
        for (uint32_t i = 0u; i + 1u < H; ++i) {
            const __m512i mv = _mm512_gf2p8mul_epi8(fb, _mm512_load_si512(cv[i]));
            uint8_t* pa = rb[(w + 1u + i) & mask];
            uint8_t* pb = rb[(w + r - 1u - i) & mask];
            _mm512_store_si512(pa, _mm512_xor_si512(_mm512_load_si512(pa), mv));
            _mm512_store_si512(pb, _mm512_xor_si512(_mm512_load_si512(pb), mv));
        }
        const __m512i mm = _mm512_gf2p8mul_epi8(fb, _mm512_load_si512(cv[H - 1u]));
        uint8_t* pm0 = rb[(w + H) & mask];
        _mm512_store_si512(pm0, _mm512_xor_si512(_mm512_load_si512(pm0), mm));
        if ((r & 1u) != 0u) {
            uint8_t* pm1 = rb[(w + H + 1u) & mask];
            _mm512_store_si512(pm1, _mm512_xor_si512(_mm512_load_si512(pm1), mm));
        }
        ++w;
    }

    int u = static_cast<int>(r) - 1;
    for (; u >= 3; u -= 4) {
        const __m512i s0 = _mm512_loadu_si512(planes[u - 0] + off);
        const __m512i s1 = _mm512_loadu_si512(planes[u - 1] + off);
        const __m512i s2 = _mm512_loadu_si512(planes[u - 2] + off);
        const __m512i s3 = _mm512_loadu_si512(planes[u - 3] + off);

        _mm512_storeu_si512(out_rem[1 + u - 0] + off, _mm512_xor_si512(_mm512_load_si512(rb[(w + r - 1u - static_cast<uint32_t>(u - 0)) & mask]), s0));
        _mm512_storeu_si512(out_rem[1 + u - 1] + off, _mm512_xor_si512(_mm512_load_si512(rb[(w + r - 1u - static_cast<uint32_t>(u - 1)) & mask]), s1));
        _mm512_storeu_si512(out_rem[1 + u - 2] + off, _mm512_xor_si512(_mm512_load_si512(rb[(w + r - 1u - static_cast<uint32_t>(u - 2)) & mask]), s2));
        _mm512_storeu_si512(out_rem[1 + u - 3] + off, _mm512_xor_si512(_mm512_load_si512(rb[(w + r - 1u - static_cast<uint32_t>(u - 3)) & mask]), s3));

        const __m512i e_hi = _mm512_xor_si512(
            _mm512_gf2p8mul_epi8(e,  _mm512_load_si512(cv[H + 3u])),
            _mm512_gf2p8mul_epi8(s0, _mm512_load_si512(cv[H + 2u])));
        const __m512i e_md = _mm512_xor_si512(
            _mm512_gf2p8mul_epi8(s1, _mm512_load_si512(cv[H + 1u])),
            _mm512_gf2p8mul_epi8(s2, _mm512_load_si512(cv[H + 0u])));
        e = _mm512_ternarylogic_epi64(e_hi, e_md, s3, 0x96);
    }
    for (; u >= 0; --u) {
        const __m512i s = _mm512_loadu_si512(planes[u] + off);
        _mm512_storeu_si512(out_rem[1 + u] + off, _mm512_xor_si512(_mm512_load_si512(rb[(w + r - 1u - static_cast<uint32_t>(u)) & mask]), s));
        e = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e, _mm512_load_si512(cv[H + 0u])), s);
    }
    _mm512_storeu_si512(out_rem[0] + off, _mm512_xor_si512(e, _mm512_loadu_si512(planes[255] + off)));
}

// 4-step pre-broadcast L1D-strip-tiled power-of-2 circular ring LFSR for r in [49..254] (AVX-512 + GFNI, <= 16/32 ZMMs, 0 spills!)
__attribute__((noinline))
static void encode_ring4_gfni_128(
    const uint8_t (*planes)[128],
    uint32_t r,
    const uint8_t* c,
    uint8_t beta,
    uint8_t (*out_rem)[128],
    uint8_t (*ring)[128]) noexcept
{
    const uint32_t H    = r >> 1;
    const uint32_t K    = 255u - r;
    const uint32_t K4   = K & ~3u;
    const uint32_t cap  = 1u << (32u - static_cast<uint32_t>(__builtin_clz(r - 1u))); // next_pow2(r) in [64..256]
    const uint32_t mask = cap - 1u;

    uint8_t (*ring64)[64] = reinterpret_cast<uint8_t (*)[64]>(ring);
    const bool dual_l1_tiled = (cap <= 128u); // 2*cap + H + 6 <= 256 + 64 + 6 = 326 < 512!
    uint8_t (*cv)[64] = ring64 + (dual_l1_tiled ? (2u * cap) : cap);

    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (uint32_t i = 0u; i < H; ++i) {
        _mm512_store_si512(cv[i], _mm512_set1_epi8(static_cast<char>(c[i])));
    }

    const uint8_t b2 = G256.mul(beta, beta);
    const uint8_t b3 = G256.mul(b2, beta);
    const uint8_t b4 = G256.mul(b2, b2);
    _mm512_store_si512(cv[H + 0u], _mm512_set1_epi8(static_cast<char>(beta)));
    _mm512_store_si512(cv[H + 1u], _mm512_set1_epi8(static_cast<char>(b2)));
    _mm512_store_si512(cv[H + 2u], _mm512_set1_epi8(static_cast<char>(b3)));
    _mm512_store_si512(cv[H + 3u], _mm512_set1_epi8(static_cast<char>(b4)));
    __asm__ volatile("" : "+r"(cv), "+r"(ring64) :: "memory");

    const uint32_t ring_stride = dual_l1_tiled ? cap : 0u;
    const uint32_t e_stride    = dual_l1_tiled ? 1u  : 0u;
    const uint32_t jb          = dual_l1_tiled ? 32u : 256u;
    const uint32_t n_outer     = dual_l1_tiled ? 1u  : 2u;

    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (uint32_t outer = 0u; outer < n_outer; ++outer) {
        const uint32_t sub_begin = dual_l1_tiled ? 0u : outer;
        const uint32_t sub_end   = dual_l1_tiled ? 2u : (outer + 1u);

        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 1
        #endif
        for (uint32_t sub = sub_begin; sub < sub_end; ++sub) {
            uint8_t (*rb)[64] = ring64 + sub * ring_stride;
            #if defined(__clang__)
            #pragma clang loop unroll(disable)
            #elif defined(__GNUC__)
            #pragma GCC unroll 1
            #endif
            for (uint32_t i = 0u; i < r; ++i) {
                _mm512_store_si512(rb[i], _mm512_setzero_si512());
            }
            if (K4 > 0u) {
                _mm512_store_si512(cv[H + 4u + sub * e_stride], _mm512_setzero_si512());
            }
        }

        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 1
        #endif
        for (uint32_t j0 = 0u; j0 < K4; j0 += jb) {
            const uint32_t j_end = (j0 + jb < K4) ? (j0 + jb) : K4;
            #if defined(__clang__)
            #pragma clang loop unroll(disable)
            #elif defined(__GNUC__)
            #pragma GCC unroll 1
            #endif
            for (uint32_t sub = sub_begin; sub < sub_end; ++sub) {
                ring4_strip_gfni_64(
                    planes, sub * 64u, sub == 0u,
                    ring64 + sub * ring_stride, cv, cv[H + 4u + sub * e_stride],
                    r, H, mask, j0, j_end);
            }
        }

        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 1
        #endif
        for (uint32_t sub = sub_begin; sub < sub_end; ++sub) {
            ring4_tail_and_writeback_gfni_64(
                planes, sub * 64u,
                ring64 + sub * ring_stride, cv, cv[H + 4u + sub * e_stride],
                r, H, mask, K4, K, out_rem);
        }
    }
}

/* ============================================================================
 * Pure AVX-512F + AVX-512BW (vpshufb, ZERO GFNI!) Wide-Plane Companion Kernels
 * ============================================================================ */

__attribute__((noinline))
static void encode_r1_pshufb_128(const uint8_t (*planes)[128], uint8_t beta, uint8_t (*out_rem)[128]) noexcept {
    const __m512i m0f = _mm512_set1_epi8(0x0F);
    const uint8_t b2  = G256.mul(beta, beta);
    __m512i b1_lo, b1_hi, b2_lo, b2_hi;
    build_pshufb_tables_512(beta, b1_lo, b1_hi);
    build_pshufb_tables_512(b2,   b2_lo, b2_hi);

    __m512i ea0 = _mm512_loadu_si512(planes[254] + 0),  ea1 = _mm512_loadu_si512(planes[254] + 64);
    __m512i eb0 = _mm512_loadu_si512(planes[253] + 0),  eb1 = _mm512_loadu_si512(planes[253] + 64);
    __m512i xr0 = _mm512_xor_si512(ea0, eb0),           xr1 = _mm512_xor_si512(ea1, eb1);

    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (int u = 252; u >= 2; u -= 2) {
        if (u >= 18) {
            _mm_prefetch(reinterpret_cast<const char*>(planes[u - 16] + 0),  _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(planes[u - 16] + 64), _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(planes[u - 17] + 0),  _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(planes[u - 17] + 64), _MM_HINT_T0);
        }
        const __m512i d0a = _mm512_loadu_si512(planes[u - 0] + 0),  d0b = _mm512_loadu_si512(planes[u - 0] + 64);
        const __m512i d1a = _mm512_loadu_si512(planes[u - 1] + 0),  d1b = _mm512_loadu_si512(planes[u - 1] + 64);
        ea0 = _mm512_ternarylogic_epi64(d0a, _mm512_shuffle_epi8(b2_lo, _mm512_and_si512(ea0, m0f)), _mm512_shuffle_epi8(b2_hi, _mm512_and_si512(_mm512_srli_epi16(ea0, 4), m0f)), 0x96);
        ea1 = _mm512_ternarylogic_epi64(d0b, _mm512_shuffle_epi8(b2_lo, _mm512_and_si512(ea1, m0f)), _mm512_shuffle_epi8(b2_hi, _mm512_and_si512(_mm512_srli_epi16(ea1, 4), m0f)), 0x96);
        eb0 = _mm512_ternarylogic_epi64(d1a, _mm512_shuffle_epi8(b2_lo, _mm512_and_si512(eb0, m0f)), _mm512_shuffle_epi8(b2_hi, _mm512_and_si512(_mm512_srli_epi16(eb0, 4), m0f)), 0x96);
        eb1 = _mm512_ternarylogic_epi64(d1b, _mm512_shuffle_epi8(b2_lo, _mm512_and_si512(eb1, m0f)), _mm512_shuffle_epi8(b2_hi, _mm512_and_si512(_mm512_srli_epi16(eb1, 4), m0f)), 0x96);
        xr0 = _mm512_ternarylogic_epi64(xr0, d0a, d1a, 0x96);
        xr1 = _mm512_ternarylogic_epi64(xr1, d0b, d1b, 0x96);
    }
    const __m512i s0a = _mm512_loadu_si512(planes[0] + 0), s0b = _mm512_loadu_si512(planes[0] + 64);
    ea0 = _mm512_ternarylogic_epi64(s0a, _mm512_shuffle_epi8(b2_lo, _mm512_and_si512(ea0, m0f)), _mm512_shuffle_epi8(b2_hi, _mm512_and_si512(_mm512_srli_epi16(ea0, 4), m0f)), 0x96);
    ea1 = _mm512_ternarylogic_epi64(s0b, _mm512_shuffle_epi8(b2_lo, _mm512_and_si512(ea1, m0f)), _mm512_shuffle_epi8(b2_hi, _mm512_and_si512(_mm512_srli_epi16(ea1, 4), m0f)), 0x96);
    xr0 = _mm512_xor_si512(xr0, s0a);
    xr1 = _mm512_xor_si512(xr1, s0b);

    const __m512i pb0 = mul_nib_512(_mm512_and_si512(eb0, m0f), _mm512_and_si512(_mm512_srli_epi16(eb0, 4), m0f), b1_lo, b1_hi);
    const __m512i pb1 = mul_nib_512(_mm512_and_si512(eb1, m0f), _mm512_and_si512(_mm512_srli_epi16(eb1, 4), m0f), b1_lo, b1_hi);
    _mm512_storeu_si512(out_rem[0] + 0,  _mm512_ternarylogic_epi64(ea0, pb0, _mm512_loadu_si512(planes[255] + 0),  0x96));
    _mm512_storeu_si512(out_rem[0] + 64, _mm512_ternarylogic_epi64(ea1, pb1, _mm512_loadu_si512(planes[255] + 64), 0x96));
    _mm512_storeu_si512(out_rem[1] + 0,  xr0);
    _mm512_storeu_si512(out_rem[1] + 64, xr1);
}

// Register-resident retimed vpshufb for small r in [2..7] (2 x 64B passes, <= 22/32 ZMMs, 0 spills, 0 ring RMWs!)
template <uint32_t R>
__attribute__((noinline))
static void encode_small_pshufb_64x2(const uint8_t (*planes)[128], const uint8_t* c, uint8_t beta, uint8_t (*out_rem)[128]) noexcept {
    static_assert(R >= 2u && R <= 7u, "R in [2..7]");
    constexpr uint32_t H = R >> 1;
    const __m512i m0f = _mm512_set1_epi8(0x0F);
    __m512i blo, bhi, tlo0, thi0, tlo1 = _mm512_setzero_si512(), thi1 = _mm512_setzero_si512(), tlo2 = _mm512_setzero_si512(), thi2 = _mm512_setzero_si512();
    build_pshufb_tables_512(beta, blo, bhi);
    build_pshufb_tables_512(c[0], tlo0, thi0);
    if constexpr (H >= 2u) build_pshufb_tables_512(c[1], tlo1, thi1);
    if constexpr (H >= 3u) build_pshufb_tables_512(c[2], tlo2, thi2);

    #define OC20_PSH_E(EV, DV) \
        EV = _mm512_ternarylogic_epi64((DV), \
            _mm512_shuffle_epi8(blo, _mm512_and_si512((EV), m0f)), \
            _mm512_shuffle_epi8(bhi, _mm512_and_si512(_mm512_srli_epi16((EV), 4), m0f)), 0x96)

    for (uint32_t off = 0u; off < 128u; off += 64u) {
        __m512i x0 = _mm512_loadu_si512(planes[254] + off);
        __m512i x1 = _mm512_setzero_si512(), x2 = _mm512_setzero_si512(), x3 = _mm512_setzero_si512();
        __m512i x4 = _mm512_setzero_si512(), x5 = _mm512_setzero_si512(), x6 = _mm512_setzero_si512();
        __m512i e  = x0;

        if constexpr (R == 2u) {
            #define STEP_P2(A0, A1, UN) do { \
                const __m512i dn_ = _mm512_loadu_si512(planes[(UN)] + off); \
                OC20_PSH_E(e, dn_); \
                const __m512i lo_ = _mm512_and_si512(A0, m0f), hi_ = _mm512_and_si512(_mm512_srli_epi16(A0, 4), m0f); \
                A1 = _mm512_ternarylogic_epi64(_mm512_xor_si512(A1, dn_), _mm512_shuffle_epi8(tlo0, lo_), _mm512_shuffle_epi8(thi0, hi_), 0x96); \
            } while (0)
            for (int u = 253; u >= 2; u -= 2) { STEP_P2(x0, x1, u); STEP_P2(x1, x0, u - 1); }
            #undef STEP_P2
            const __m512i s1 = _mm512_loadu_si512(planes[1] + off), s0 = _mm512_loadu_si512(planes[0] + off);
            OC20_PSH_E(e, s1); OC20_PSH_E(e, s0);
            const __m512i p0 = mul_nib_512(_mm512_and_si512(x0, m0f), _mm512_and_si512(_mm512_srli_epi16(x0, 4), m0f), tlo0, thi0);
            _mm512_storeu_si512(out_rem[2] + off, _mm512_ternarylogic_epi64(x1, p0, s1, 0x96));
            _mm512_storeu_si512(out_rem[1] + off, _mm512_xor_si512(x0, s0));
        } else if constexpr (R == 3u) {
            #define STEP_P3(A0, A1, A2, UN) do { \
                const __m512i dn_ = _mm512_loadu_si512(planes[(UN)] + off); \
                OC20_PSH_E(e, dn_); \
                const __m512i p0_ = mul_nib_512(_mm512_and_si512(A0, m0f), _mm512_and_si512(_mm512_srli_epi16(A0, 4), m0f), tlo0, thi0); \
                A1 = _mm512_ternarylogic_epi64(A1, p0_, dn_, 0x96); A2 = _mm512_xor_si512(A2, p0_); \
            } while (0)
            for (int u = 253; u >= 5; u -= 3) { STEP_P3(x0, x1, x2, u); STEP_P3(x1, x2, x0, u - 1); STEP_P3(x2, x0, x1, u - 2); }
            STEP_P3(x0, x1, x2, 4); STEP_P3(x1, x2, x0, 3);
            #undef STEP_P3
            for (int u = 2; u >= 0; --u) { const __m512i s = _mm512_loadu_si512(planes[u] + off); OC20_PSH_E(e, s); }
            const __m512i p0 = mul_nib_512(_mm512_and_si512(x2, m0f), _mm512_and_si512(_mm512_srli_epi16(x2, 4), m0f), tlo0, thi0);
            _mm512_storeu_si512(out_rem[3] + off, _mm512_ternarylogic_epi64(x0, p0, _mm512_loadu_si512(planes[2] + off), 0x96));
            _mm512_storeu_si512(out_rem[2] + off, _mm512_ternarylogic_epi64(x1, p0, _mm512_loadu_si512(planes[1] + off), 0x96));
            _mm512_storeu_si512(out_rem[1] + off, _mm512_xor_si512(x2, _mm512_loadu_si512(planes[0] + off)));
        } else if constexpr (R == 4u) {
            #define STEP_P4(A0, A1, A2, A3, UN) do { \
                const __m512i dn_ = _mm512_loadu_si512(planes[(UN)] + off); \
                OC20_PSH_E(e, dn_); \
                const __m512i lo_ = _mm512_and_si512(A0, m0f), hi_ = _mm512_and_si512(_mm512_srli_epi16(A0, 4), m0f); \
                const __m512i p0_ = mul_nib_512(lo_, hi_, tlo0, thi0); \
                A1 = _mm512_ternarylogic_epi64(A1, p0_, dn_, 0x96); A3 = _mm512_xor_si512(A3, p0_); \
                A2 = _mm512_ternarylogic_epi64(A2, _mm512_shuffle_epi8(tlo1, lo_), _mm512_shuffle_epi8(thi1, hi_), 0x96); \
            } while (0)
            for (int u = 253; u >= 6; u -= 4) {
                STEP_P4(x0, x1, x2, x3, u); STEP_P4(x1, x2, x3, x0, u - 1);
                STEP_P4(x2, x3, x0, x1, u - 2); STEP_P4(x3, x0, x1, x2, u - 3);
            }
            STEP_P4(x0, x1, x2, x3, 5); STEP_P4(x1, x2, x3, x0, 4);
            #undef STEP_P4
            for (int u = 3; u >= 0; --u) { const __m512i s = _mm512_loadu_si512(planes[u] + off); OC20_PSH_E(e, s); }
            const __m512i lo = _mm512_and_si512(x2, m0f), hi = _mm512_and_si512(_mm512_srli_epi16(x2, 4), m0f);
            const __m512i p0 = mul_nib_512(lo, hi, tlo0, thi0), p1 = mul_nib_512(lo, hi, tlo1, thi1);
            _mm512_storeu_si512(out_rem[4] + off, _mm512_ternarylogic_epi64(x3, p0, _mm512_loadu_si512(planes[3] + off), 0x96));
            _mm512_storeu_si512(out_rem[3] + off, _mm512_ternarylogic_epi64(x0, p1, _mm512_loadu_si512(planes[2] + off), 0x96));
            _mm512_storeu_si512(out_rem[2] + off, _mm512_ternarylogic_epi64(x1, p0, _mm512_loadu_si512(planes[1] + off), 0x96));
            _mm512_storeu_si512(out_rem[1] + off, _mm512_xor_si512(x2, _mm512_loadu_si512(planes[0] + off)));
        } else if constexpr (R == 5u) {
            #define STEP_P5(A0, A1, A2, A3, A4, UN) do { \
                const __m512i dn_ = _mm512_loadu_si512(planes[(UN)] + off); \
                OC20_PSH_E(e, dn_); \
                const __m512i lo_ = _mm512_and_si512(A0, m0f), hi_ = _mm512_and_si512(_mm512_srli_epi16(A0, 4), m0f); \
                const __m512i p0_ = mul_nib_512(lo_, hi_, tlo0, thi0), p1_ = mul_nib_512(lo_, hi_, tlo1, thi1); \
                A1 = _mm512_ternarylogic_epi64(A1, p0_, dn_, 0x96); A4 = _mm512_xor_si512(A4, p0_); \
                A2 = _mm512_xor_si512(A2, p1_); A3 = _mm512_xor_si512(A3, p1_); \
            } while (0)
            for (int u = 253; u >= 9; u -= 5) {
                STEP_P5(x0, x1, x2, x3, x4, u); STEP_P5(x1, x2, x3, x4, x0, u - 1);
                STEP_P5(x2, x3, x4, x0, x1, u - 2); STEP_P5(x3, x4, x0, x1, x2, u - 3);
                STEP_P5(x4, x0, x1, x2, x3, u - 4);
            }
            STEP_P5(x0, x1, x2, x3, x4, 8); STEP_P5(x1, x2, x3, x4, x0, 7);
            STEP_P5(x2, x3, x4, x0, x1, 6); STEP_P5(x3, x4, x0, x1, x2, 5);
            #undef STEP_P5
            for (int u = 4; u >= 0; --u) { const __m512i s = _mm512_loadu_si512(planes[u] + off); OC20_PSH_E(e, s); }
            const __m512i lo = _mm512_and_si512(x4, m0f), hi = _mm512_and_si512(_mm512_srli_epi16(x4, 4), m0f);
            const __m512i p0 = mul_nib_512(lo, hi, tlo0, thi0), p1 = mul_nib_512(lo, hi, tlo1, thi1);
            _mm512_storeu_si512(out_rem[5] + off, _mm512_ternarylogic_epi64(x0, p0, _mm512_loadu_si512(planes[4] + off), 0x96));
            _mm512_storeu_si512(out_rem[4] + off, _mm512_ternarylogic_epi64(x1, p1, _mm512_loadu_si512(planes[3] + off), 0x96));
            _mm512_storeu_si512(out_rem[3] + off, _mm512_ternarylogic_epi64(x2, p1, _mm512_loadu_si512(planes[2] + off), 0x96));
            _mm512_storeu_si512(out_rem[2] + off, _mm512_ternarylogic_epi64(x3, p0, _mm512_loadu_si512(planes[1] + off), 0x96));
            _mm512_storeu_si512(out_rem[1] + off, _mm512_xor_si512(x4, _mm512_loadu_si512(planes[0] + off)));
        } else if constexpr (R == 6u) {
            #define STEP_P6(A0, A1, A2, A3, A4, A5, UN) do { \
                const __m512i dn_ = _mm512_loadu_si512(planes[(UN)] + off); \
                OC20_PSH_E(e, dn_); \
                const __m512i lo_ = _mm512_and_si512(A0, m0f), hi_ = _mm512_and_si512(_mm512_srli_epi16(A0, 4), m0f); \
                const __m512i p0_ = mul_nib_512(lo_, hi_, tlo0, thi0), p1_ = mul_nib_512(lo_, hi_, tlo1, thi1); \
                A1 = _mm512_ternarylogic_epi64(A1, p0_, dn_, 0x96); A5 = _mm512_xor_si512(A5, p0_); \
                A2 = _mm512_xor_si512(A2, p1_); A4 = _mm512_xor_si512(A4, p1_); \
                A3 = _mm512_ternarylogic_epi64(A3, _mm512_shuffle_epi8(tlo2, lo_), _mm512_shuffle_epi8(thi2, hi_), 0x96); \
            } while (0)
            for (int u = 253; u >= 8; u -= 6) {
                STEP_P6(x0, x1, x2, x3, x4, x5, u);     STEP_P6(x1, x2, x3, x4, x5, x0, u - 1);
                STEP_P6(x2, x3, x4, x5, x0, x1, u - 2); STEP_P6(x3, x4, x5, x0, x1, x2, u - 3);
                STEP_P6(x4, x5, x0, x1, x2, x3, u - 4); STEP_P6(x5, x0, x1, x2, x3, x4, u - 5);
            }
            STEP_P6(x0, x1, x2, x3, x4, x5, 7); STEP_P6(x1, x2, x3, x4, x5, x0, 6);
            #undef STEP_P6
            for (int u = 5; u >= 0; --u) { const __m512i s = _mm512_loadu_si512(planes[u] + off); OC20_PSH_E(e, s); }
            const __m512i lo = _mm512_and_si512(x2, m0f), hi = _mm512_and_si512(_mm512_srli_epi16(x2, 4), m0f);
            const __m512i p0 = mul_nib_512(lo, hi, tlo0, thi0), p1 = mul_nib_512(lo, hi, tlo1, thi1), p2 = mul_nib_512(lo, hi, tlo2, thi2);
            _mm512_storeu_si512(out_rem[6] + off, _mm512_ternarylogic_epi64(x3, p0, _mm512_loadu_si512(planes[5] + off), 0x96));
            _mm512_storeu_si512(out_rem[5] + off, _mm512_ternarylogic_epi64(x4, p1, _mm512_loadu_si512(planes[4] + off), 0x96));
            _mm512_storeu_si512(out_rem[4] + off, _mm512_ternarylogic_epi64(x5, p2, _mm512_loadu_si512(planes[3] + off), 0x96));
            _mm512_storeu_si512(out_rem[3] + off, _mm512_ternarylogic_epi64(x0, p1, _mm512_loadu_si512(planes[2] + off), 0x96));
            _mm512_storeu_si512(out_rem[2] + off, _mm512_ternarylogic_epi64(x1, p0, _mm512_loadu_si512(planes[1] + off), 0x96));
            _mm512_storeu_si512(out_rem[1] + off, _mm512_xor_si512(x2, _mm512_loadu_si512(planes[0] + off)));
        } else {
            #define STEP_P7(A0, A1, A2, A3, A4, A5, A6, UN) do { \
                const __m512i dn_ = _mm512_loadu_si512(planes[(UN)] + off); \
                OC20_PSH_E(e, dn_); \
                const __m512i lo_ = _mm512_and_si512(A0, m0f), hi_ = _mm512_and_si512(_mm512_srli_epi16(A0, 4), m0f); \
                const __m512i p0_ = mul_nib_512(lo_, hi_, tlo0, thi0), p1_ = mul_nib_512(lo_, hi_, tlo1, thi1), p2_ = mul_nib_512(lo_, hi_, tlo2, thi2); \
                A1 = _mm512_ternarylogic_epi64(A1, p0_, dn_, 0x96); A6 = _mm512_xor_si512(A6, p0_); \
                A2 = _mm512_xor_si512(A2, p1_); A5 = _mm512_xor_si512(A5, p1_); \
                A3 = _mm512_xor_si512(A3, p2_); A4 = _mm512_xor_si512(A4, p2_); \
                __asm__ volatile("" : "+v"(A1), "+v"(A2), "+v"(A3), "+v"(A4), "+v"(A5), "+v"(A6), "+v"(e)); \
            } while (0)
            for (int u = 253; u >= 9; u -= 7) {
                STEP_P7(x0, x1, x2, x3, x4, x5, x6, u);     STEP_P7(x1, x2, x3, x4, x5, x6, x0, u - 1);
                STEP_P7(x2, x3, x4, x5, x6, x0, x1, u - 2); STEP_P7(x3, x4, x5, x6, x0, x1, x2, u - 3);
                STEP_P7(x4, x5, x6, x0, x1, x2, x3, u - 4); STEP_P7(x5, x6, x0, x1, x2, x3, x4, u - 5);
                STEP_P7(x6, x0, x1, x2, x3, x4, x5, u - 6);
            }
            STEP_P7(x0, x1, x2, x3, x4, x5, x6, 8); STEP_P7(x1, x2, x3, x4, x5, x6, x0, 7);
            #undef STEP_P7
            for (int u = 6; u >= 0; --u) { const __m512i s = _mm512_loadu_si512(planes[u] + off); OC20_PSH_E(e, s); }
            const __m512i lo = _mm512_and_si512(x2, m0f), hi = _mm512_and_si512(_mm512_srli_epi16(x2, 4), m0f);
            const __m512i p0 = mul_nib_512(lo, hi, tlo0, thi0), p1 = mul_nib_512(lo, hi, tlo1, thi1), p2 = mul_nib_512(lo, hi, tlo2, thi2);
            _mm512_storeu_si512(out_rem[7] + off, _mm512_ternarylogic_epi64(x3, p0, _mm512_loadu_si512(planes[6] + off), 0x96));
            _mm512_storeu_si512(out_rem[6] + off, _mm512_ternarylogic_epi64(x4, p1, _mm512_loadu_si512(planes[5] + off), 0x96));
            _mm512_storeu_si512(out_rem[5] + off, _mm512_ternarylogic_epi64(x5, p2, _mm512_loadu_si512(planes[4] + off), 0x96));
            _mm512_storeu_si512(out_rem[4] + off, _mm512_ternarylogic_epi64(x6, p2, _mm512_loadu_si512(planes[3] + off), 0x96));
            _mm512_storeu_si512(out_rem[3] + off, _mm512_ternarylogic_epi64(x0, p1, _mm512_loadu_si512(planes[2] + off), 0x96));
            _mm512_storeu_si512(out_rem[2] + off, _mm512_ternarylogic_epi64(x1, p0, _mm512_loadu_si512(planes[1] + off), 0x96));
            _mm512_storeu_si512(out_rem[1] + off, _mm512_xor_si512(x2, _mm512_loadu_si512(planes[0] + off)));
        }
        _mm512_storeu_si512(out_rem[0] + off, _mm512_xor_si512(e, _mm512_loadu_si512(planes[255] + off)));
    }
    #undef OC20_PSH_E
}

// 4-step pre-broadcast power-of-2 circular ring LFSR for r in [8..254] (Pure AVX-512BW vpshufb, 0 GFNI, <= 22/32 ZMMs, 0 spills!)
__attribute__((noinline))
static void encode_ring4_pshufb_128(
    const uint8_t (*planes)[128],
    uint32_t r,
    const uint8_t* c,
    uint8_t beta,
    uint8_t (*out_rem)[128],
    uint8_t (*ring)[128]) noexcept
{
    const uint32_t H    = r >> 1;
    const uint32_t K    = 255u - r;
    const uint32_t cap  = 1u << (32u - static_cast<uint32_t>(__builtin_clz(r - 1u))); // next_pow2(r) in [8..256]
    const uint32_t mask = cap - 1u;

    // Front-packed layout in caller's 32 KiB ring[256][128] (= 512 x 64B vectors):
    //   - ring64[0 .. cap - 1]:       compact power-of-2 circular ring (cap <= 256)
    //   - tcache[0 .. 2*H - 1]:       ring64 + cap (pre-broadcast lo16/hi16 tables, 2*H <= 254)
    //   - tcache[2*H + 0 .. 2*H + 1]: blo, bhi (max index 256 + 254 + 1 = 511 < 512!)
    //   - tcache[2*H + 2]:            saved e when K >= 4 (r <= 251 -> H <= 125 -> max index 256 + 250 + 2 = 508 < 512!)
    uint8_t (*ring64)[64] = reinterpret_cast<uint8_t (*)[64]>(ring);
    uint8_t (*tcache)[64] = ring64 + cap;

    #if defined(__clang__)
    #pragma clang loop unroll(disable)
    #elif defined(__GNUC__)
    #pragma GCC unroll 1
    #endif
    for (uint32_t i = 0u; i < H; ++i) {
        __m512i tlo, thi;
        build_pshufb_tables_512(c[i], tlo, thi);
        _mm512_store_si512(tcache[2u * i + 0u], tlo);
        _mm512_store_si512(tcache[2u * i + 1u], thi);
    }

    {
        __m512i blo, bhi;
        build_pshufb_tables_512(beta, blo, bhi);
        _mm512_store_si512(tcache[2u * H + 0u], blo);
        _mm512_store_si512(tcache[2u * H + 1u], bhi);
    }
    __asm__ volatile("" : "+r"(tcache), "+r"(ring64) :: "memory");

    const __m512i m0f = _mm512_set1_epi8(0x0F);
    auto mul_tc = [&](__m512i lo, __m512i hi, uint32_t idx) noexcept -> __m512i {
        return mul_nib_512(lo, hi, _mm512_load_si512(tcache[2u * idx + 0u]), _mm512_load_si512(tcache[2u * idx + 1u]));
    };

    for (uint32_t off = 0u; off < 128u; off += 64u) {
        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 1
        #endif
        for (uint32_t i = 0u; i < r; ++i) {
            _mm512_store_si512(ring64[i], _mm512_setzero_si512());
        }
        if (K >= 4u) {
            _mm512_store_si512(tcache[2u * H + 2u], _mm512_setzero_si512());
        }

        uint32_t w = 0u;
        uint32_t j = 0u;
        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 1
        #endif
        for (; j + 4u <= K; j += 4u) {
            if (j + 12u <= K) {
                _mm_prefetch(reinterpret_cast<const char*>(planes[254u - j - 8u] + off), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(planes[254u - j - 9u] + off), _MM_HINT_T0);
            }
            const __m512i d0 = _mm512_loadu_si512(planes[254u - j] + off);
            const __m512i d1 = _mm512_loadu_si512(planes[253u - j] + off);
            const __m512i d2 = _mm512_loadu_si512(planes[252u - j] + off);
            const __m512i d3 = _mm512_loadu_si512(planes[251u - j] + off);

            {
                const __m512i blo = _mm512_load_si512(tcache[2u * H + 0u]);
                const __m512i bhi = _mm512_load_si512(tcache[2u * H + 1u]);
                __m512i ev = _mm512_load_si512(tcache[2u * H + 2u]);
                auto se = [&](__m512i dv) noexcept -> __m512i {
                    return _mm512_ternarylogic_epi64(
                        dv,
                        _mm512_shuffle_epi8(blo, _mm512_and_si512(ev, m0f)),
                        _mm512_shuffle_epi8(bhi, _mm512_and_si512(_mm512_srli_epi16(ev, 4), m0f)),
                        0x96);
                };
                ev = se(d0); ev = se(d1); ev = se(d2); ev = se(d3);
                _mm512_store_si512(tcache[2u * H + 2u], ev);
            }

            const __m512i fb0  = _mm512_xor_si512(d0, _mm512_load_si512(ring64[(w + 0u) & mask]));
            const __m512i lo0  = _mm512_and_si512(fb0, m0f), hi0 = _mm512_and_si512(_mm512_srli_epi16(fb0, 4), m0f);
            const __m512i m0_0 = mul_tc(lo0, hi0, 0u);
            const __m512i fb1  = _mm512_ternarylogic_epi64(d1, m0_0, _mm512_load_si512(ring64[(w + 1u) & mask]), 0x96);
            const __m512i lo1  = _mm512_and_si512(fb1, m0f), hi1 = _mm512_and_si512(_mm512_srli_epi16(fb1, 4), m0f);
            const __m512i m0_1 = mul_tc(lo0, hi0, 1u);
            const __m512i m1_0 = mul_tc(lo1, hi1, 0u);
            const __m512i fb2  = _mm512_ternarylogic_epi64(
                _mm512_xor_si512(d2, _mm512_load_si512(ring64[(w + 2u) & mask])), m0_1, m1_0, 0x96);
            const __m512i lo2  = _mm512_and_si512(fb2, m0f), hi2 = _mm512_and_si512(_mm512_srli_epi16(fb2, 4), m0f);
            const __m512i m0_2 = mul_tc(lo0, hi0, 2u);
            const __m512i m1_1 = mul_tc(lo1, hi1, 1u);
            const __m512i m2_0 = mul_tc(lo2, hi2, 0u);
            const __m512i fb3  = _mm512_ternarylogic_epi64(
                _mm512_ternarylogic_epi64(d3, m0_2, _mm512_load_si512(ring64[(w + 3u) & mask]), 0x96), m1_1, m2_0, 0x96);
            const __m512i lo3  = _mm512_and_si512(fb3, m0f), hi3 = _mm512_and_si512(_mm512_srli_epi16(fb3, 4), m0f);

            w += 4u;
            const __m512i m3_0 = mul_tc(lo3, hi3, 0u);
            _mm512_store_si512(ring64[(w + r - 1u) & mask], fb3);
            _mm512_store_si512(ring64[(w + r - 2u) & mask], _mm512_xor_si512(fb2, m3_0));
            __m512i L0 = m3_0;
            __m512i R2 = _mm512_xor_si512(fb1, m2_0);
            __m512i R1 = _mm512_xor_si512(fb0, m1_0);
            __m512i R0 = m0_0;

            const __m512i m2_1 = mul_tc(lo2, hi2, 1u);
            const __m512i m3_1 = mul_tc(lo3, hi3, 1u);
            _mm512_store_si512(ring64[(w + r - 3u) & mask], _mm512_xor_si512(R2, m3_1));
            __m512i L1 = _mm512_xor_si512(L0, m2_1);
            L0 = m3_1;
            R2 = _mm512_xor_si512(R1, m2_1);
            R1 = _mm512_xor_si512(R0, m1_1);
            R0 = m0_1;

            const __m512i m1_2 = mul_tc(lo1, hi1, 2u);
            const __m512i m2_2 = mul_tc(lo2, hi2, 2u);
            const __m512i m3_2 = mul_tc(lo3, hi3, 2u);
            _mm512_store_si512(ring64[(w + r - 4u) & mask], _mm512_xor_si512(R2, m3_2));
            __m512i L2 = _mm512_xor_si512(L1, m1_2);
            L1 = _mm512_xor_si512(L0, m2_2);
            L0 = m3_2;
            R2 = _mm512_xor_si512(R1, m2_2);
            R1 = _mm512_xor_si512(R0, m1_2);
            R0 = m0_2;

            #if defined(__clang__)
            #pragma clang loop unroll(disable)
            #elif defined(__GNUC__)
            #pragma GCC unroll 1
            #endif
            for (uint32_t i = 3u; i + 1u < H; ++i) {
                const __m512i tlo = _mm512_load_si512(tcache[2u * i + 0u]);
                const __m512i thi = _mm512_load_si512(tcache[2u * i + 1u]);
                const __m512i m0  = mul_nib_512(lo0, hi0, tlo, thi);
                const __m512i m1  = mul_nib_512(lo1, hi1, tlo, thi);
                const __m512i m2  = mul_nib_512(lo2, hi2, tlo, thi);
                const __m512i m3  = mul_nib_512(lo3, hi3, tlo, thi);

                uint8_t* pl = ring64[(w + i - 3u) & mask];
                _mm512_store_si512(pl, _mm512_ternarylogic_epi64(L2, m0, _mm512_load_si512(pl), 0x96));
                L2 = _mm512_xor_si512(L1, m1);
                L1 = _mm512_xor_si512(L0, m2);
                L0 = m3;

                uint8_t* pr = ring64[(w + r - 2u - i) & mask];
                _mm512_store_si512(pr, _mm512_ternarylogic_epi64(R2, m3, _mm512_load_si512(pr), 0x96));
                R2 = _mm512_xor_si512(R1, m2);
                R1 = _mm512_xor_si512(R0, m1);
                R0 = m0;
                __asm__ volatile("" : "+v"(L2), "+v"(R2));
            }

            {
                const __m512i tlo = _mm512_load_si512(tcache[2u * (H - 1u) + 0u]);
                const __m512i thi = _mm512_load_si512(tcache[2u * (H - 1u) + 1u]);
                const __m512i m0  = mul_nib_512(lo0, hi0, tlo, thi);
                const __m512i m1  = mul_nib_512(lo1, hi1, tlo, thi);
                const __m512i m2  = mul_nib_512(lo2, hi2, tlo, thi);
                const __m512i m3  = mul_nib_512(lo3, hi3, tlo, thi);
                if ((r & 1u) == 0u) {
                    uint8_t* p0 = ring64[(w + H - 4u) & mask];
                    uint8_t* p1 = ring64[(w + H - 3u) & mask];
                    uint8_t* p2 = ring64[(w + H - 2u) & mask];
                    uint8_t* p3 = ring64[(w + H - 1u) & mask];
                    _mm512_store_si512(p0, _mm512_ternarylogic_epi64(L2, m0, _mm512_load_si512(p0), 0x96));
                    _mm512_store_si512(p1, _mm512_ternarylogic_epi64(_mm512_xor_si512(L1, m1), R0, _mm512_load_si512(p1), 0x96));
                    _mm512_store_si512(p2, _mm512_ternarylogic_epi64(_mm512_xor_si512(L0, m2), R1, _mm512_load_si512(p2), 0x96));
                    _mm512_store_si512(p3, _mm512_ternarylogic_epi64(R2, m3, _mm512_load_si512(p3), 0x96));
                } else {
                    uint8_t* p0 = ring64[(w + H - 4u) & mask];
                    uint8_t* p1 = ring64[(w + H - 3u) & mask];
                    uint8_t* p2 = ring64[(w + H - 2u) & mask];
                    uint8_t* p3 = ring64[(w + H - 1u) & mask];
                    uint8_t* p4 = ring64[(w + H)      & mask];
                    _mm512_store_si512(p0, _mm512_ternarylogic_epi64(L2, m0, _mm512_load_si512(p0), 0x96));
                    _mm512_store_si512(p1, _mm512_ternarylogic_epi64(_mm512_xor_si512(L1, m1), m0, _mm512_load_si512(p1), 0x96));
                    _mm512_store_si512(p2, _mm512_ternarylogic_epi64(_mm512_ternarylogic_epi64(L0, R0, m2, 0x96), m1, _mm512_load_si512(p2), 0x96));
                    _mm512_store_si512(p3, _mm512_ternarylogic_epi64(_mm512_xor_si512(R1, m3), m2, _mm512_load_si512(p3), 0x96));
                    _mm512_store_si512(p4, _mm512_ternarylogic_epi64(R2, m3, _mm512_load_si512(p4), 0x96));
                }
            }
        }

        const __m512i blo = _mm512_load_si512(tcache[2u * H + 0u]);
        const __m512i bhi = _mm512_load_si512(tcache[2u * H + 1u]);
        __m512i e = (K >= 4u) ? _mm512_load_si512(tcache[2u * H + 2u]) : _mm512_setzero_si512();
        auto step_e = [&](__m512i ev, __m512i dv) noexcept -> __m512i {
            return _mm512_ternarylogic_epi64(
                dv,
                _mm512_shuffle_epi8(blo, _mm512_and_si512(ev, m0f)),
                _mm512_shuffle_epi8(bhi, _mm512_and_si512(_mm512_srli_epi16(ev, 4), m0f)),
                0x96);
        };
        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 1
        #endif
        for (; j < K; ++j) {
            const __m512i dj = _mm512_loadu_si512(planes[254u - j] + off);
            e = step_e(e, dj);
            const __m512i fb = _mm512_xor_si512(dj, _mm512_load_si512(ring64[w & mask]));
            _mm512_store_si512(ring64[(w + r) & mask], fb);
            const __m512i lo = _mm512_and_si512(fb, m0f), hi = _mm512_and_si512(_mm512_srli_epi16(fb, 4), m0f);

            #if defined(__clang__)
            #pragma clang loop unroll(disable)
            #elif defined(__GNUC__)
            #pragma GCC unroll 1
            #endif
            for (uint32_t i = 0u; i + 1u < H; ++i) {
                const __m512i mv = mul_tc(lo, hi, i);
                uint8_t* pa = ring64[(w + 1u + i) & mask];
                uint8_t* pb = ring64[(w + r - 1u - i) & mask];
                _mm512_store_si512(pa, _mm512_xor_si512(_mm512_load_si512(pa), mv));
                _mm512_store_si512(pb, _mm512_xor_si512(_mm512_load_si512(pb), mv));
            }
            const __m512i mm = mul_tc(lo, hi, H - 1u);
            uint8_t* pm0 = ring64[(w + H) & mask];
            _mm512_store_si512(pm0, _mm512_xor_si512(_mm512_load_si512(pm0), mm));
            if ((r & 1u) != 0u) {
                uint8_t* pm1 = ring64[(w + H + 1u) & mask];
                _mm512_store_si512(pm1, _mm512_xor_si512(_mm512_load_si512(pm1), mm));
            }
            ++w;
        }

        int u = static_cast<int>(r) - 1;
        for (; u >= 3; u -= 4) {
            const __m512i s0 = _mm512_loadu_si512(planes[u - 0] + off);
            const __m512i s1 = _mm512_loadu_si512(planes[u - 1] + off);
            const __m512i s2 = _mm512_loadu_si512(planes[u - 2] + off);
            const __m512i s3 = _mm512_loadu_si512(planes[u - 3] + off);

            _mm512_storeu_si512(out_rem[1 + u - 0] + off, _mm512_xor_si512(_mm512_load_si512(ring64[(w + r - 1u - static_cast<uint32_t>(u - 0)) & mask]), s0));
            _mm512_storeu_si512(out_rem[1 + u - 1] + off, _mm512_xor_si512(_mm512_load_si512(ring64[(w + r - 1u - static_cast<uint32_t>(u - 1)) & mask]), s1));
            _mm512_storeu_si512(out_rem[1 + u - 2] + off, _mm512_xor_si512(_mm512_load_si512(ring64[(w + r - 1u - static_cast<uint32_t>(u - 2)) & mask]), s2));
            _mm512_storeu_si512(out_rem[1 + u - 3] + off, _mm512_xor_si512(_mm512_load_si512(ring64[(w + r - 1u - static_cast<uint32_t>(u - 3)) & mask]), s3));

            e = step_e(step_e(step_e(step_e(e, s0), s1), s2), s3);
        }
        for (; u >= 0; --u) {
            const __m512i s = _mm512_loadu_si512(planes[u] + off);
            _mm512_storeu_si512(out_rem[1 + u] + off, _mm512_xor_si512(_mm512_load_si512(ring64[(w + r - 1u - static_cast<uint32_t>(u)) & mask]), s));
            e = step_e(e, s);
        }
        _mm512_storeu_si512(out_rem[0] + off, _mm512_xor_si512(e, _mm512_loadu_si512(planes[255] + off)));
    }
}

#undef OC20_PREFETCH_128

} // namespace jr_irs_detail

__attribute__((noinline))
static inline void jr_irs_encode_planes128_avx512(
    const uint8_t (*planes)[128],
    uint32_t m,
    uint8_t (*out_rem)[128],
    uint8_t (*ring)[128]) noexcept
{
    if (m == 0u || m > 256u) return;
    if (m == 1u) {
        jr_irs_detail::encode_m1_128(planes, out_rem);
        return;
    }
    if (m == 256u) {
        std::memcpy(out_rem, planes, 256u * 128u);
        return;
    }

    uint8_t beta = 1u;
    uint8_t fallback_gtmp[256];
    const uint8_t* c = jr_irs_detail::get_half_coefs(m, fallback_gtmp, beta);
    const uint32_t r = m - 1u;
    switch (r) {
        case 1u:  jr_irs_detail::encode_r1_gfni_128(planes, beta, out_rem); break;
        case 2u:  jr_irs_detail::encode_r2_gfni_128(planes, c, beta, out_rem); break;
        case 3u:  jr_irs_detail::encode_r3_gfni_128(planes, c, beta, out_rem); break;
        case 4u:  jr_irs_detail::encode_r4_gfni_128(planes, c, beta, out_rem); break;
        case 5u:  jr_irs_detail::encode_r5_gfni_128(planes, c, beta, out_rem); break;
        case 6u:  jr_irs_detail::encode_r6_gfni_128(planes, c, beta, out_rem); break;
        case 7u:  jr_irs_detail::encode_r7_gfni_128(planes, c, beta, out_rem); break;
        case 8u:  jr_irs_detail::encode_med_gfni_64x2<8u>(planes, c, beta, out_rem); break;
        case 9u:  jr_irs_detail::encode_med_gfni_64x2<9u>(planes, c, beta, out_rem); break;
        case 10u: jr_irs_detail::encode_med_gfni_64x2<10u>(planes, c, beta, out_rem); break;
        case 11u: jr_irs_detail::encode_med_gfni_64x2<11u>(planes, c, beta, out_rem); break;
        case 12u: jr_irs_detail::encode_med_gfni_64x2<12u>(planes, c, beta, out_rem); break;
        case 13u: jr_irs_detail::encode_med_hi_gfni_64x2<13u>(planes, c, beta, out_rem, ring); break;
        case 14u: jr_irs_detail::encode_med_hi_gfni_64x2<14u>(planes, c, beta, out_rem, ring); break;
        case 15u: jr_irs_detail::encode_med_hi_gfni_64x2<15u>(planes, c, beta, out_rem, ring); break;
        case 16u: jr_irs_detail::encode_med_hi_gfni_64x2<16u>(planes, c, beta, out_rem, ring); break;
        default:
            if (r <= 48u) jr_irs_detail::encode_ring2_128_gfni(planes, r, c, beta, out_rem, ring);
            else          jr_irs_detail::encode_ring4_gfni_128(planes, r, c, beta, out_rem, ring);
            break;
    }
}

__attribute__((noinline))
static inline void jr_irs_encode_planes128_avx512_pshufb(
    const uint8_t (*planes)[128],
    uint32_t m,
    uint8_t (*out_rem)[128],
    uint8_t (*ring)[128]) noexcept
{
    if (m == 0u || m > 256u) return;
    if (m == 1u) {
        jr_irs_detail::encode_m1_128(planes, out_rem);
        return;
    }
    if (m == 256u) {
        std::memcpy(out_rem, planes, 256u * 128u);
        return;
    }

    uint8_t beta = 1u;
    uint8_t fallback_gtmp[256];
    const uint8_t* c = jr_irs_detail::get_half_coefs(m, fallback_gtmp, beta);
    const uint32_t r = m - 1u;
    switch (r) {
        case 1u: jr_irs_detail::encode_r1_pshufb_128(planes, beta, out_rem); break;
        case 2u: jr_irs_detail::encode_small_pshufb_64x2<2u>(planes, c, beta, out_rem); break;
        case 3u: jr_irs_detail::encode_small_pshufb_64x2<3u>(planes, c, beta, out_rem); break;
        case 4u: jr_irs_detail::encode_small_pshufb_64x2<4u>(planes, c, beta, out_rem); break;
        case 5u: jr_irs_detail::encode_small_pshufb_64x2<5u>(planes, c, beta, out_rem); break;
        case 6u: jr_irs_detail::encode_small_pshufb_64x2<6u>(planes, c, beta, out_rem); break;
        case 7u: jr_irs_detail::encode_small_pshufb_64x2<7u>(planes, c, beta, out_rem); break;
        default: jr_irs_detail::encode_ring4_pshufb_128(planes, r, c, beta, out_rem, ring); break;
    }
}

/* 1-Byte Jeff Reid Self-Reciprocal Remainder Sketch Decoder (ZERO VT512 accesses, 0 %zmm spills!)
 * Evaluates exact consecutive syndromes Syn[0..r-1] = R(alpha^{b+k}) and Syn[r] = E_last,
 * runs b-shifted SSB-BM + 64-lane %zmm Forney, and verifies sparsely over ONLY the A nonzero buckets! */
static inline bool jr_irs1_decode_layer256_ssb(
    const uint8_t* wire_sig, uint32_t m,
    const uint32_t* known_e, uint32_t ke,
    const uint32_t* cand_u, uint32_t nc,
    uint8_t out_D[256]) noexcept
{
    std::memset(out_D, 0, 256);
    if (m == 0u) return (ke == 0u);
    if (m > 256u) return false;
    if (m == 256u) {
        std::memcpy(out_D, wire_sig, 256);
        return true;
    }
    if (m == 1u) {
        if (ke == 0u) {
            if (wire_sig[0] == 0u) return true;
            if (nc == 1u) { out_D[cand_u[0]] = wire_sig[0]; return true; }
            return false;
        }
        if (ke == 1u && known_e[0] < 256u) {
            out_D[known_e[0]] = wire_sig[0];
            return true;
        }
        return false;
    }

    const uint32_t r = m - 1u;
    const uint32_t t_half = r >> 1;
    const uint32_t b_exp = (r & 1u) ? ((255u - t_half) % 255u) : (128u - t_half);
    const uint8_t  e_last = wire_sig[0];
    const uint8_t* rem = wire_sig + 1;

    // 1. Evaluate r consecutive syndromes Syn[k] = rem(alpha^{b + k}) via %zmm Horner (<= 4 %zmm regs!)
    alignas(64) uint8_t Syn[320] = {};
    alignas(64) uint8_t pts[256] = {};
    for (uint32_t k = 0u; k < r; ++k) pts[k] = G256.exp[(b_exp + k) % 255u];
    const uint32_t n64 = (r + 63u) >> 6;
    __m512i vp0 = _mm512_load_si512(pts + 0);
    __m512i vp1 = (n64 > 1u) ? _mm512_load_si512(pts + 64)  : _mm512_setzero_si512();
    __m512i vp2 = (n64 > 2u) ? _mm512_load_si512(pts + 128) : _mm512_setzero_si512();
    __m512i vp3 = (n64 > 3u) ? _mm512_load_si512(pts + 192) : _mm512_setzero_si512();
    __m512i vs0 = _mm512_setzero_si512();
    __m512i vs1 = _mm512_setzero_si512();
    __m512i vs2 = _mm512_setzero_si512();
    __m512i vs3 = _mm512_setzero_si512();
    for (int j = static_cast<int>(r) - 1; j >= 0; --j) {
        __m512i vc = _mm512_set1_epi8(static_cast<char>(rem[j]));
        vs0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(vs0, vp0), vc);
        if (n64 > 1u) vs1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(vs1, vp1), vc);
        if (n64 > 2u) vs2 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(vs2, vp2), vc);
        if (n64 > 3u) vs3 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(vs3, vp3), vc);
    }
    _mm512_store_si512(Syn + 0, vs0);
    if (n64 > 1u) _mm512_store_si512(Syn + 64, vs1);
    if (n64 > 2u) _mm512_store_si512(Syn + 128, vs2);
    if (n64 > 3u) _mm512_store_si512(Syn + 192, vs3);
    Syn[r] = e_last; // valid as m-th consecutive syndrome when S[255] == 0!

    bool ke_has_255 = false, cand_has_255 = false;
    uint32_t ke_nz[256], cand_nz[256];
    uint32_t n_ke_nz = 0u, n_cand_nz = 0u;
    for (uint32_t i = 0u; i < ke; ++i) {
        if (known_e[i] == 255u) ke_has_255 = true;
        else if (known_e[i] < 255u) ke_nz[n_ke_nz++] = known_e[i];
    }
    for (uint32_t i = 0u; i < nc; ++i) {
        if (cand_u[i] == 255u) cand_has_255 = true;
        else if (cand_u[i] < 255u) cand_nz[n_cand_nz++] = cand_u[i];
    }

    const uint32_t forney_mul = (256u - b_exp) % 255u; // (1 - b_exp) mod 255!
    const uint32_t beta_exp = (b_exp + r) % 255u;

    auto try_solve_jr = [&](bool drop_255) noexcept -> bool {
        std::memset(out_D, 0, 256);
        const uint32_t m_wk = drop_255 ? r : m;
        if (n_ke_nz > m_wk) return false;

        alignas(64) uint8_t Gamma[320] = {1};
        for (uint32_t idx = 0u; idx < n_ke_nz; ++idx) {
            const __m256i vxu = _mm256_set1_epi8(static_cast<char>(G256.exp[ke_nz[idx]]));
            const uint32_t n32 = (idx + 32u) >> 5;
            __m256i prev[10];
            for (uint32_t b = 0u; b < n32; ++b) prev[b] = _mm256_load_si256(reinterpret_cast<const __m256i*>(Gamma + 32 * b));
            for (uint32_t b = 0u; b < n32; ++b) {
                __m256i dst = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(Gamma + 1 + 32 * b));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(Gamma + 1 + 32 * b),
                                    _mm256_xor_si256(dst, _mm256_gf2p8mul_epi8(prev[b], vxu)));
            }
        }

        const uint32_t dm = m_wk - n_ke_nz;
        alignas(64) uint8_t St[256] = {};
        uint8_t st_or = 0u;
        if (dm > 0u) {
            const uint32_t dm64 = (dm + 63u) >> 6;
            __m512i a0 = _mm512_setzero_si512();
            __m512i a1 = _mm512_setzero_si512();
            __m512i a2 = _mm512_setzero_si512();
            __m512i a3 = _mm512_setzero_si512();
            for (uint32_t i = 0u; i <= n_ke_nz; ++i) {
                uint8_t g = Gamma[i];
                if (!g) continue;
                const __m512i vg = _mm512_set1_epi8(static_cast<char>(g));
                const uint8_t* sp = Syn + (n_ke_nz - i);
                a0 = _mm512_xor_si512(a0, _mm512_gf2p8mul_epi8(_mm512_loadu_si512(sp + 0), vg));
                if (dm64 > 1u) a1 = _mm512_xor_si512(a1, _mm512_gf2p8mul_epi8(_mm512_loadu_si512(sp + 64), vg));
                if (dm64 > 2u) a2 = _mm512_xor_si512(a2, _mm512_gf2p8mul_epi8(_mm512_loadu_si512(sp + 128), vg));
                if (dm64 > 3u) a3 = _mm512_xor_si512(a3, _mm512_gf2p8mul_epi8(_mm512_loadu_si512(sp + 192), vg));
            }
            _mm512_store_si512(St + 0, a0);
            if (dm64 > 1u) _mm512_store_si512(St + 64, a1);
            if (dm64 > 2u) _mm512_store_si512(St + 128, a2);
            if (dm64 > 3u) _mm512_store_si512(St + 192, a3);
            for (uint32_t t = 0u; t < dm; ++t) st_or |= St[t];
        }

        uint8_t Lambda[256] = {1};
        uint32_t deg_L = 0u;
        uint32_t ue_locs[256];
        uint32_t n_ue = 0u;

        if (st_or != 0u) {
            if (dm < 2u || n_cand_nz == 0u) return false;
            alignas(64) uint8_t St_lanes[1][256];
            std::memcpy(St_lanes[0], St, dm);
            int dl = ssb_bm_avx512(St_lanes, 1, static_cast<int>(dm), Lambda);
            if (dl <= 0 || 2 * dl > static_cast<int>(dm) || dl >= static_cast<int>(dm)) return false;
            deg_L = static_cast<uint32_t>(dl);

            for (uint32_t ci = 0u; ci < n_cand_nz; ci += 64u) {
                const uint32_t cnt = std::min<uint32_t>(64u, n_cand_nz - ci);
                alignas(64) uint8_t xv[64] = {};
                for (uint32_t k = 0u; k < cnt; ++k) xv[k] = G256.exp[(255u - cand_nz[ci + k]) % 255u];
                __m512i vx = _mm512_load_si512(xv);
                __m512i va = _mm512_set1_epi8(static_cast<char>(Lambda[deg_L]));
                for (int j = static_cast<int>(deg_L) - 1; j >= 0; --j) {
                    va = _mm512_xor_si512(_mm512_gf2p8mul_epi8(va, vx), _mm512_set1_epi8(static_cast<char>(Lambda[j])));
                }
                __mmask64 valid = (cnt == 64u) ? ~0ULL : ((1ULL << cnt) - 1ULL);
                __mmask64 m0 = _mm512_cmpeq_epi8_mask(va, _mm512_setzero_si512()) & valid;
                while (m0) {
                    int b = __builtin_ctzll(m0); m0 &= m0 - 1ULL;
                    ue_locs[n_ue++] = cand_nz[ci + static_cast<uint32_t>(b)];
                }
            }
            if (n_ue != deg_L) return false;
        }

        const uint32_t A = n_ke_nz + n_ue;
        uint32_t all_u[255];
        uint8_t eval_last = 0u;
        if (A > 0u) {
            if (A > m_wk) return false;
            alignas(64) uint8_t Psi[320] = {};
            std::memcpy(Psi, Gamma, n_ke_nz + 1u);
            for (uint32_t idx = 0u; idx < n_ue; ++idx) {
                const __m256i vxu = _mm256_set1_epi8(static_cast<char>(G256.exp[ue_locs[idx]]));
                const uint32_t deg_cur = n_ke_nz + idx;
                const uint32_t n32 = (deg_cur + 32u) >> 5;
                __m256i prev[10];
                for (uint32_t b = 0u; b < n32; ++b) prev[b] = _mm256_load_si256(reinterpret_cast<const __m256i*>(Psi + 32 * b));
                for (uint32_t b = 0u; b < n32; ++b) {
                    __m256i dst = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(Psi + 1 + 32 * b));
                    _mm256_storeu_si256(reinterpret_cast<__m256i*>(Psi + 1 + 32 * b),
                                        _mm256_xor_si256(dst, _mm256_gf2p8mul_epi8(prev[b], vxu)));
                }
            }

            alignas(64) uint8_t Syn_pad[576] = {};
            std::memcpy(Syn_pad + 256, Syn, A);
            alignas(64) uint8_t Omega[256] = {};
            const uint32_t a64 = (A + 63u) >> 6;
            __m512i o0 = _mm512_setzero_si512();
            __m512i o1 = _mm512_setzero_si512();
            __m512i o2 = _mm512_setzero_si512();
            __m512i o3 = _mm512_setzero_si512();
            for (uint32_t i = 0u; i < A; ++i) {
                uint8_t p = Psi[i];
                if (!p) continue;
                const __m512i vp = _mm512_set1_epi8(static_cast<char>(p));
                const uint8_t* sp = Syn_pad + 256 - i;
                o0 = _mm512_xor_si512(o0, _mm512_gf2p8mul_epi8(_mm512_loadu_si512(sp + 0), vp));
                if (a64 > 1u) o1 = _mm512_xor_si512(o1, _mm512_gf2p8mul_epi8(_mm512_loadu_si512(sp + 64), vp));
                if (a64 > 2u) o2 = _mm512_xor_si512(o2, _mm512_gf2p8mul_epi8(_mm512_loadu_si512(sp + 128), vp));
                if (a64 > 3u) o3 = _mm512_xor_si512(o3, _mm512_gf2p8mul_epi8(_mm512_loadu_si512(sp + 192), vp));
            }
            _mm512_store_si512(Omega + 0, o0);
            if (a64 > 1u) _mm512_store_si512(Omega + 64, o1);
            if (a64 > 2u) _mm512_store_si512(Omega + 128, o2);
            if (a64 > 3u) _mm512_store_si512(Omega + 192, o3);

            for (uint32_t i = 0u; i < n_ke_nz; ++i) all_u[i] = ke_nz[i];
            for (uint32_t i = 0u; i < n_ue; ++i) all_u[n_ke_nz + i] = ue_locs[i];

            uint8_t Psi_d[320] = {};
            for (uint32_t i = 1u; i <= A; i += 2u) Psi_d[i - 1u] = Psi[i];

            for (uint32_t idx = 0u; idx < A; idx += 64u) {
                const uint32_t cnt = std::min<uint32_t>(64u, A - idx);
                alignas(64) uint8_t xv[64] = {}, nv[64], dv[64];
                for (uint32_t k = 0u; k < cnt; ++k) xv[k] = G256.exp[(255u - all_u[idx + k]) % 255u];
                __m512i vx = _mm512_load_si512(xv);
                __m512i vnum = _mm512_set1_epi8(static_cast<char>(Omega[A - 1u]));
                __m512i vden = _mm512_set1_epi8(static_cast<char>(Psi_d[A - 1u]));
                for (int j = static_cast<int>(A) - 2; j >= 0; --j) {
                    vnum = _mm512_xor_si512(_mm512_gf2p8mul_epi8(vnum, vx), _mm512_set1_epi8(static_cast<char>(Omega[j])));
                    vden = _mm512_xor_si512(_mm512_gf2p8mul_epi8(vden, vx), _mm512_set1_epi8(static_cast<char>(Psi_d[j])));
                }
                _mm512_store_si512(nv, vnum);
                _mm512_store_si512(dv, vden);
                for (uint32_t k = 0u; k < cnt; ++k) {
                    if (!dv[k]) return false;
                    uint32_t u = all_u[idx + k];
                    uint8_t sc = G256.mul(G256.exp[(forney_mul * u) % 255u], G256.inv[dv[k]]);
                    uint8_t val = G256.mul(nv[k], sc);
                    out_D[u] = val;
                    eval_last ^= G256.mul(val, G256.exp[(beta_exp * u) % 255u]);
                }
            }
        }

        if (drop_255) {
            out_D[255] = e_last ^ eval_last;
        } else {
            if (eval_last != e_last) return false;
        }

        // Exact sparse verification of ALL r syndromes Syn[0..r-1] using ONLY tiny 512B G256.exp (ZERO VT512!)
        // For each recovered nonzero bucket u with value val: contributes val * alpha^{(b_exp + k)*u} = (val * alpha^{b_exp*u}) * (alpha^u)^k!
        alignas(64) uint8_t chk[256] = {};
        const uint32_t r64 = (r + 63u) >> 6;
        __m512i c0 = _mm512_setzero_si512();
        __m512i c1 = _mm512_setzero_si512();
        __m512i c2 = _mm512_setzero_si512();
        __m512i c3 = _mm512_setzero_si512();
        for (uint32_t idx = 0u; idx < A; ++idx) {
            uint32_t u = all_u[idx];
            uint8_t val = out_D[u];
            if (!val) continue;
            // Geometric progression across k = 0..r-1: term(k) = val * alpha^{((b_exp + k)*u) % 255}
            uint32_t e0 = (b_exp * u) % 255u;
            uint32_t step = u;
            alignas(64) uint8_t pows[256];
            uint32_t e = e0;
            for (uint32_t k = 0u; k < r; ++k) {
                pows[k] = G256.exp[e];
                e += step;
                if (e >= 255u) e -= 255u;
            }
            __m512i vv = _mm512_set1_epi8(static_cast<char>(val));
            c0 = _mm512_xor_si512(c0, _mm512_gf2p8mul_epi8(vv, _mm512_load_si512(pows + 0)));
            if (r64 > 1u) c1 = _mm512_xor_si512(c1, _mm512_gf2p8mul_epi8(vv, _mm512_load_si512(pows + 64)));
            if (r64 > 2u) c2 = _mm512_xor_si512(c2, _mm512_gf2p8mul_epi8(vv, _mm512_load_si512(pows + 128)));
            if (r64 > 3u) c3 = _mm512_xor_si512(c3, _mm512_gf2p8mul_epi8(vv, _mm512_load_si512(pows + 192)));
        }
        _mm512_store_si512(chk + 0, c0);
        if (r64 > 1u) _mm512_store_si512(chk + 64, c1);
        if (r64 > 2u) _mm512_store_si512(chk + 128, c2);
        if (r64 > 3u) _mm512_store_si512(chk + 192, c3);
        return std::memcmp(chk, Syn, r) == 0;
    };

    if (ke_has_255) return try_solve_jr(true);
    if (try_solve_jr(false)) return true;
    if (cand_has_255 && m >= 2u) return try_solve_jr(true);
    return false;
}

} // namespace ocelot_v2

#endif // OCELOT_V2_JR_IRS_HPP
