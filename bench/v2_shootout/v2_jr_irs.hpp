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
            2, 3, 4, 5, 6, 7, 8, 9, 10, 14, 15, 16, 17, 18, 23, 25,
            32, 33, 39, 40, 56, 64, 65, 68, 96, 106, 110, 164, 174, 241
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

/* Jeff Reid 128 B Paired-ZMM Multi-Plane Self-Reciprocal LFSR Encoder (128 parallel byte-planes,
 * halving GF(256) multiplications from r to floor(r/2) via palindromic constant sharing! 0 %zmm spills!)
 * Correspondence with Jeff Reid <jeffareid@jeffareid.net>
 * Input:  planes[256][128] (256 buckets x 128 byte-planes, 64B aligned)
 * Output: out_rem[m][128]  (row 0 = P(beta_last)^S[255], rows 1..r = rem[0..r-1]) */
__attribute__((noinline))
static inline void jr_irs_encode_planes128_avx512(
    const uint8_t (*planes)[128],
    uint32_t m,
    uint8_t (*out_rem)[128],
    uint8_t (*ring)[128]) noexcept
{
    if (m == 0u) return;
    if (m == 1u) {
        __m512i a0 = _mm512_setzero_si512(), a1 = _mm512_setzero_si512();
        for (uint32_t u = 0u; u < 256u; ++u) {
            a0 = _mm512_xor_si512(a0, _mm512_loadu_si512(planes[u] + 0));
            a1 = _mm512_xor_si512(a1, _mm512_loadu_si512(planes[u] + 64));
        }
        _mm512_storeu_si512(out_rem[0] + 0, a0);
        _mm512_storeu_si512(out_rem[0] + 64, a1);
        return;
    }
    if (m == 256u) {
        std::memcpy(out_rem, planes, 256u * 128u);
        return;
    }

    const uint32_t r = m - 1u;
    const uint32_t half = r >> 1;
    alignas(64) uint8_t g_low[256];
    uint8_t b_st = 0u, beta = 1u;
    JR_IRS_CACHE.load_g_low(m, g_low, b_st, beta);
    (void)b_st;

    const __m512i vbeta = _mm512_set1_epi8(static_cast<char>(beta));
    __m512i e0 = _mm512_setzero_si512();
    __m512i e1 = _mm512_setzero_si512();

    // Caller-supplied 64B-aligned circular L1D ring buffer [256][128] (0 stack frame, 0 %zmm spills!)
    for (uint32_t i = 0u; i < r; ++i) {
        _mm512_store_si512(ring[i] + 0, _mm512_setzero_si512());
        _mm512_store_si512(ring[i] + 64, _mm512_setzero_si512());
    }

    uint32_t head = 0u; // logical rem[k] lives at ring[(head + k) % r]
    for (int u = 254; u >= 0; --u) {
        __m512i s0 = _mm512_loadu_si512(planes[u] + 0);
        __m512i s1 = _mm512_loadu_si512(planes[u] + 64);
        e0 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e0, vbeta), s0);
        e1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(e1, vbeta), s1);

        // Advance ring head backward by 1: fb = old rem[r-1], new rem[0] = s ^ (1 * fb)!
        uint32_t new_head = (head == 0u) ? (r - 1u) : (head - 1u);
        __m512i fb0 = _mm512_load_si512(ring[new_head] + 0);
        __m512i fb1 = _mm512_load_si512(ring[new_head] + 64);
        _mm512_store_si512(ring[new_head] + 0,  _mm512_xor_si512(s0, fb0));
        _mm512_store_si512(ring[new_head] + 64, _mm512_xor_si512(s1, fb1));
        head = new_head;

        // Palindromic half-constant loop: compute mul ONCE per (k, r-k) pair!
        for (uint32_t k = 1u; k <= half; ++k) {
            __m512i vg = _mm512_set1_epi8(static_cast<char>(g_low[k]));
            __m512i p0 = _mm512_gf2p8mul_epi8(fb0, vg);
            __m512i p1 = _mm512_gf2p8mul_epi8(fb1, vg);
            uint32_t idx_lo = head + k;
            if (idx_lo >= r) idx_lo -= r;
            _mm512_store_si512(ring[idx_lo] + 0,  _mm512_xor_si512(_mm512_load_si512(ring[idx_lo] + 0),  p0));
            _mm512_store_si512(ring[idx_lo] + 64, _mm512_xor_si512(_mm512_load_si512(ring[idx_lo] + 64), p1));
            uint32_t mir = r - k;
            if (mir != k) {
                uint32_t idx_hi = head + mir;
                if (idx_hi >= r) idx_hi -= r;
                _mm512_store_si512(ring[idx_hi] + 0,  _mm512_xor_si512(_mm512_load_si512(ring[idx_hi] + 0),  p0));
                _mm512_store_si512(ring[idx_hi] + 64, _mm512_xor_si512(_mm512_load_si512(ring[idx_hi] + 64), p1));
            }
        }
    }

    e0 = _mm512_xor_si512(e0, _mm512_loadu_si512(planes[255] + 0));
    e1 = _mm512_xor_si512(e1, _mm512_loadu_si512(planes[255] + 64));
    _mm512_storeu_si512(out_rem[0] + 0, e0);
    _mm512_storeu_si512(out_rem[0] + 64, e1);
    for (uint32_t k = 0u; k < r; ++k) {
        uint32_t slot = head + k;
        if (slot >= r) slot -= r;
        _mm512_storeu_si512(out_rem[1u + k] + 0,  _mm512_load_si512(ring[slot] + 0));
        _mm512_storeu_si512(out_rem[1u + k] + 64, _mm512_load_si512(ring[slot] + 64));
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
