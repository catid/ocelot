/*
 * OCELOT_2.0 (`OC20`) Pure AVX-512BW (`vpshufb`, 0 GFNI, 0 VAES) Kernel Implementation (`Slots 10..13`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Self-reciprocal polynomial constant-sharing & 128 B paired-ZMM retimed schedule:
 * Correspondence with Jeff Reid <jeffareid@jeffareid.net>
 *
 * Strictly zero GFNI, zero 256/512b VAES, zero %zmm (%rsp/%rbp) stack spills, .su <= 1024 B.
 */

namespace v2_jr_bw_detail {
static inline void build_pshufb_tables_512(uint8_t c, __m512i& out_lo, __m512i& out_hi) noexcept {
    const uint64_t c1 = c;
    const uint64_t c2 = v2_gf256_xtime_aes(static_cast<uint8_t>(c1));
    const uint64_t c4 = v2_gf256_xtime_aes(static_cast<uint8_t>(c2));
    const uint64_t c8 = v2_gf256_xtime_aes(static_cast<uint8_t>(c4));
    const uint64_t lo_lo = (c1 * 0x0100010001000100ULL)
                         ^ (c2 * 0x0101000001010000ULL)
                         ^ (c4 * 0x0101010100000000ULL);
    const uint64_t lo_hi = lo_lo ^ (c8 * 0x0101010101010101ULL);

    const uint64_t h1 = v2_gf256_xtime_aes(static_cast<uint8_t>(c8));
    const uint64_t h2 = v2_gf256_xtime_aes(static_cast<uint8_t>(h1));
    const uint64_t h4 = v2_gf256_xtime_aes(static_cast<uint8_t>(h2));
    const uint64_t h8 = v2_gf256_xtime_aes(static_cast<uint8_t>(h4));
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
static void encode_r1_pshufb_128(const uint8_t (*planes)[128], uint8_t beta, uint8_t (*out_rem)[128]) noexcept {
    const __m512i m0f = _mm512_set1_epi8(0x0F);
    const uint8_t b2  = kV2Gf256.mul(beta, beta);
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
    static_assert(R == 2u || R == 3u || R == 5u, "Production-reachable R in {2,3,5}");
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
        const bool use_r4 = (K >= 4u && r >= 8u);
        if (use_r4) {
            _mm512_store_si512(tcache[2u * H + 2u], _mm512_setzero_si512());
        }

        uint32_t w = 0u;
        uint32_t j = 0u;
        const uint32_t K_r4 = use_r4 ? K : 0u;
        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 1
        #endif
        for (; j + 4u <= K_r4; j += 4u) {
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
        __m512i e = use_r4 ? _mm512_load_si512(tcache[2u * H + 2u]) : _mm512_setzero_si512();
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

__attribute__((noinline))
static void encode_lch_afft_pshufb_128(
    const uint8_t (*planes)[128],
    uint32_t m,
    uint8_t (*out_T)[128],
    uint8_t (*work)[128]) noexcept
{
    memcpy(work, planes, 256u * 128u);
    const __m512i m0f = _mm512_set1_epi8(0x0F);

    for (uint32_t k = 0u; k < 8u; ++k) {
        const uint32_t half = 1u << k;
        const uint32_t step = half << 1u;
        for (uint32_t base = 0u; base < 256u; base += step) {
            if (k == 7u && m <= 128u) {
                for (uint32_t i = 0u; i < m; ++i) {
                    _mm512_storeu_si512(out_T[i] + 0,  _mm512_xor_si512(_mm512_load_si512(work[i] + 0),  _mm512_load_si512(work[128u + i] + 0)));
                    _mm512_storeu_si512(out_T[i] + 64, _mm512_xor_si512(_mm512_load_si512(work[i] + 64), _mm512_load_si512(work[128u + i] + 64)));
                }
                return;
            }
            if (k == 6u && m <= 64u) {
                for (uint32_t i = 0u; i < m; ++i) {
                    _mm512_store_si512(work[base + i] + 0,  _mm512_xor_si512(_mm512_load_si512(work[base + i] + 0),  _mm512_load_si512(work[base + 64u + i] + 0)));
                    _mm512_store_si512(work[base + i] + 64, _mm512_xor_si512(_mm512_load_si512(work[base + i] + 64), _mm512_load_si512(work[base + 64u + i] + 64)));
                }
                continue;
            }
            __m512i tlo, thi;
            build_pshufb_tables_512(kV2Gf256.afft_skew[k][base], tlo, thi);
            #if defined(__clang__)
            #pragma clang loop unroll(disable)
            #elif defined(__GNUC__)
            #pragma GCC unroll 1
            #endif
            for (uint32_t i = 0u; i < half; ++i) {
                const __m512i a0 = _mm512_load_si512(work[base + i] + 0),        b0 = _mm512_load_si512(work[base + half + i] + 0);
                const __m512i a1 = _mm512_load_si512(work[base + i] + 64),       b1 = _mm512_load_si512(work[base + half + i] + 64);
                const __m512i y0_0 = _mm512_xor_si512(a0, b0),                   y0_1 = _mm512_xor_si512(a1, b1);
                const __m512i y1_0 = _mm512_ternarylogic_epi64(b0,
                    _mm512_shuffle_epi8(tlo, _mm512_and_si512(y0_0, m0f)),
                    _mm512_shuffle_epi8(thi, _mm512_and_si512(_mm512_srli_epi16(y0_0, 4), m0f)), 0x96);
                const __m512i y1_1 = _mm512_ternarylogic_epi64(b1,
                    _mm512_shuffle_epi8(tlo, _mm512_and_si512(y0_1, m0f)),
                    _mm512_shuffle_epi8(thi, _mm512_and_si512(_mm512_srli_epi16(y0_1, 4), m0f)), 0x96);
                _mm512_store_si512(work[base + i] + 0,  y0_0);
                _mm512_store_si512(work[base + i] + 64, y0_1);
                _mm512_store_si512(work[base + half + i] + 0,  y1_0);
                _mm512_store_si512(work[base + half + i] + 64, y1_1);
            }
        }
    }
    memcpy(out_T, work, m * 128u);
}

} // namespace v2_jr_bw_detail

static inline void tu_v2_aesenc1_16(const uint8_t s[16], const uint8_t rk[16], uint8_t out[16]) noexcept {
    const __m128i vs  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(s));
    const __m128i vrk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out), _mm_aesenc_si128(vs, vrk));
}

#define OCELOT_V2_CUSTOM_SR_IRS 1

static inline void tu_v2_gf256_mul_xor_bytes(
    uint8_t coeff, const uint8_t* src, uint8_t* io_dst, size_t byte_count) noexcept {
    size_t i = 0u;
    if (coeff == 1u) {
        for (; i + 64u <= byte_count; i += 64u) {
            _mm512_storeu_si512(io_dst + i, _mm512_xor_si512(_mm512_loadu_si512(io_dst + i), _mm512_loadu_si512(src + i)));
        }
        for (; i < byte_count; ++i) io_dst[i] ^= src[i];
        return;
    }
    __m512i tlo, thi;
    v2_jr_bw_detail::build_pshufb_tables_512(coeff, tlo, thi);
    const __m512i m0f = _mm512_set1_epi8(0x0F);
    for (; i + 64u <= byte_count; i += 64u) {
        const __m512i vs = _mm512_loadu_si512(src + i);
        const __m512i vd = _mm512_loadu_si512(io_dst + i);
        const __m512i lo = _mm512_and_si512(vs, m0f);
        const __m512i hi = _mm512_and_si512(_mm512_srli_epi16(vs, 4), m0f);
        _mm512_storeu_si512(io_dst + i, _mm512_ternarylogic_epi64(vd, _mm512_shuffle_epi8(tlo, lo), _mm512_shuffle_epi8(thi, hi), 0x96));
    }
    for (; i < byte_count; ++i) {
        const uint8_t v = src[i];
        io_dst[i] ^= static_cast<uint8_t>(kV2Gf256.mul_lo[coeff][v & 15u] ^ kV2Gf256.mul_hi[coeff][v >> 4u]);
    }
}

static inline uint32_t tu_v2_gf4_nullspace_scan_impl(
    const uint8_t* w8_window,
    const uint8_t stencil_offs[11],
    const uint8_t* const h_in_planes[5],
    const uint64_t aff_mat8x8[5],
    uint32_t count,
    uint16_t* out_hit_offsets,
    uint32_t max_hits) noexcept {
    struct NibQwords { uint64_t lo0, lo1, hi0, hi1; };
    NibQwords nq[5];
    for (unsigned p = 0u; p < 5u; ++p) {
        const uint64_t A = aff_mat8x8[p];
        uint8_t img[8] = {};
        for (unsigned in_b = 0u; in_b < 8u; ++in_b) {
            uint8_t col = 0u;
            for (unsigned out_b = 0u; out_b < 8u; ++out_b) {
                const uint8_t row = static_cast<uint8_t>(A >> (8u * (7u - out_b)));
                if ((row >> in_b) & 1u) col |= static_cast<uint8_t>(1u << out_b);
            }
            img[in_b] = col;
        }
        uint64_t l0 = 0ULL, l1 = 0ULL, h0 = 0ULL, h1 = 0ULL;
        for (unsigned nib = 0u; nib < 8u; ++nib) {
            const uint64_t vl = static_cast<uint64_t>(((nib & 1u) ? img[0] : 0u) ^ ((nib & 2u) ? img[1] : 0u) ^ ((nib & 4u) ? img[2] : 0u));
            const uint64_t vh = static_cast<uint64_t>(((nib & 1u) ? img[4] : 0u) ^ ((nib & 2u) ? img[5] : 0u) ^ ((nib & 4u) ? img[6] : 0u));
            l0 |= (vl << (8u * nib));
            l1 |= ((vl ^ static_cast<uint64_t>(img[3])) << (8u * nib));
            h0 |= (vh << (8u * nib));
            h1 |= ((vh ^ static_cast<uint64_t>(img[7])) << (8u * nib));
        }
        nq[p] = {l0, l1, h0, h1};
    }
    auto bc128 = [](uint64_t q0, uint64_t q1) noexcept -> __m512i {
        return _mm512_broadcast_i32x4(_mm_set_epi64x(static_cast<long long>(q1), static_cast<long long>(q0)));
    };
    const __m512i tlo0 = bc128(nq[0].lo0, nq[0].lo1), thi0 = bc128(nq[0].hi0, nq[0].hi1);
    const __m512i tlo1 = bc128(nq[1].lo0, nq[1].lo1), thi1 = bc128(nq[1].hi0, nq[1].hi1);
    const __m512i tlo2 = bc128(nq[2].lo0, nq[2].lo1), thi2 = bc128(nq[2].hi0, nq[2].hi1);
    const __m512i tlo3 = bc128(nq[3].lo0, nq[3].lo1), thi3 = bc128(nq[3].hi0, nq[3].hi1);
    const __m512i tlo4 = bc128(nq[4].lo0, nq[4].lo1), thi4 = bc128(nq[4].hi0, nq[4].hi1);

    const __m512i m0f   = _mm512_set1_epi8(0x0F);
    const __m512i vzero = _mm512_setzero_si512();
    const uint8_t s0 = stencil_offs[0], s1 = stencil_offs[1], s2 = stencil_offs[2], s3 = stencil_offs[3];
    const uint8_t s4 = stencil_offs[4], s5 = stencil_offs[5], s6 = stencil_offs[6], s7 = stencil_offs[7];
    const uint8_t s8 = stencil_offs[8], s9 = stencil_offs[9], s10 = stencil_offs[10];

    uint32_t n_hits = 0u;
    #if defined(__clang__)
    #pragma clang loop unroll(disable) vectorize(disable) interleave(disable)
#elif defined(__GNUC__)
    #pragma GCC unroll 1
#endif
    for (uint32_t r = 0u; r < count; r += 64u) {
        __m512i acc = _mm512_loadu_si512(w8_window + r + s0);
        acc = _mm512_ternarylogic_epi64(acc, _mm512_loadu_si512(w8_window + r + s1), _mm512_loadu_si512(w8_window + r + s2), 0x96);
        acc = _mm512_ternarylogic_epi64(acc, _mm512_loadu_si512(w8_window + r + s3), _mm512_loadu_si512(w8_window + r + s4), 0x96);
        acc = _mm512_ternarylogic_epi64(acc, _mm512_loadu_si512(w8_window + r + s5), _mm512_loadu_si512(w8_window + r + s6), 0x96);
        acc = _mm512_ternarylogic_epi64(acc, _mm512_loadu_si512(w8_window + r + s7), _mm512_loadu_si512(w8_window + r + s8), 0x96);
        acc = _mm512_ternarylogic_epi64(acc, _mm512_loadu_si512(w8_window + r + s9), _mm512_loadu_si512(w8_window + r + s10), 0x96);

        auto apply_aff = [&](__m512i a, const uint8_t* hp, __m512i vlo, __m512i vhi) noexcept -> __m512i {
            const __m512i hv = _mm512_loadu_si512(hp + r);
            const __m512i lo = _mm512_and_si512(hv, m0f);
            const __m512i hi = _mm512_and_si512(_mm512_srli_epi16(hv, 4), m0f);
            return _mm512_ternarylogic_epi64(a, _mm512_shuffle_epi8(vlo, lo), _mm512_shuffle_epi8(vhi, hi), 0x96);
        };
        acc = apply_aff(acc, h_in_planes[0], tlo0, thi0);
        acc = apply_aff(acc, h_in_planes[1], tlo1, thi1);
        acc = apply_aff(acc, h_in_planes[2], tlo2, thi2);
        acc = apply_aff(acc, h_in_planes[3], tlo3, thi3);
        acc = apply_aff(acc, h_in_planes[4], tlo4, thi4);

        uint64_t hit = static_cast<uint64_t>(_mm512_cmpeq_epi8_mask(acc, vzero));
        if (r + 64u > count) hit &= (1ULL << (count - r)) - 1ULL;
        while (hit != 0ULL) {
            const unsigned b = static_cast<unsigned>(__builtin_ctzll(hit));
            hit &= hit - 1ULL;
            if (n_hits < max_hits) out_hit_offsets[n_hits++] = static_cast<uint16_t>(r + b);
        }
    }
    return n_hits;
}

#include "ocelot_v2_generic_impl.hpp"
#undef OCELOT_V2_CUSTOM_SR_IRS

__attribute__((noinline))
static void avx512_bw_v2_sr_irs_encode_planes128(
    const uint8_t* planes_256x128,
    uint32_t m_checks,
    uint8_t* out_rem_256x128,
    uint8_t* scratch_44k) noexcept {
    if (m_checks == 0u || m_checks > 256u) return;
    const auto* planes = reinterpret_cast<const uint8_t (*)[128]>(planes_256x128);
    auto* out_rem      = reinterpret_cast<uint8_t (*)[128]>(out_rem_256x128);
    auto* ring         = reinterpret_cast<uint8_t (*)[128]>(scratch_44k);

    if (m_checks == 1u) {
        v2_jr_bw_detail::encode_m1_128(planes, out_rem);
        return;
    }
    if (m_checks == 256u) {
        memcpy(out_rem_256x128, planes_256x128, 256u * 128u);
        return;
    }
    if (m_checks >= kV2HybridLchMinM) {
        v2_jr_bw_detail::encode_lch_afft_pshufb_128(planes, m_checks, out_rem, ring);
        return;
    }

    uint8_t b_unused = 0u;
    uint8_t beta = 1u;
    uint8_t* fallback_gtmp = scratch_44k + 44032u;
    const uint8_t* c = jr_sr_get_half_coefs(m_checks, fallback_gtmp, b_unused, beta);
    (void)b_unused;
    const uint32_t r = m_checks - 1u;

    /* Production-reachable wide SR-IRS degrees are r in {1, 2, 3, 5, 9, 17, 31};
     * arbitrary r >= 4 (e.g., full m=1..256 KATs) routes through encode_ring4_pshufb_128. */
    switch (r) {
        case 1u: v2_jr_bw_detail::encode_r1_pshufb_128(planes, beta, out_rem); break;
        case 2u: v2_jr_bw_detail::encode_small_pshufb_64x2<2u>(planes, c, beta, out_rem); break;
        case 3u: v2_jr_bw_detail::encode_small_pshufb_64x2<3u>(planes, c, beta, out_rem); break;
        case 5u: v2_jr_bw_detail::encode_small_pshufb_64x2<5u>(planes, c, beta, out_rem); break;
        default: v2_jr_bw_detail::encode_ring4_pshufb_128(planes, r, c, beta, out_rem, ring); break;
    }
}
