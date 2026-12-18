/*
 * OCELOT_2.0 (`OC20`) AVX-512 + GFNI + VAES Kernel Implementation (`Slots 10..13`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Self-reciprocal polynomial constant-sharing & 128 B paired-ZMM retimed schedule:
 * Correspondence with Jeff Reid <jeffareid@jeffareid.net>
 *
 * Strictly zero hot-path allocations, zero %zmm (%rsp/%rbp) stack spills, .su <= 1024 B.
 */

namespace v2_jr_gfni_detail {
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
    const uint8_t b2 = kV2Gf256.mul(beta, beta);
    const uint8_t b3 = kV2Gf256.mul(b2, beta);
    const uint8_t b4 = kV2Gf256.mul(b2, b2);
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

    const uint8_t b2    = kV2Gf256.mul(beta, beta);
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

// 3-Pass Register-Fused Pruned Transposed LCH Additive FFT for 33 <= m <= 255 (<= 20/32 ZMMs, 0 spills!)
__attribute__((noinline))
static void encode_lch_afft_gfni_128(
    const uint8_t (*planes)[128],
    uint32_t m,
    uint8_t (*out_T)[128],
    uint8_t (*work)[128]) noexcept
{
    for (uint32_t off = 0u; off < 128u; off += 64u) {
        // Pass 1: Fused Radix-8 (stages k = 0, 1, 2)
        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 1
        #endif
        for (uint32_t base = 0u; base < 256u; base += 8u) {
            const __m512i r0 = _mm512_loadu_si512(planes[base + 0u] + off);
            const __m512i r1 = _mm512_loadu_si512(planes[base + 1u] + off);
            const __m512i r2 = _mm512_loadu_si512(planes[base + 2u] + off);
            const __m512i r3 = _mm512_loadu_si512(planes[base + 3u] + off);
            const __m512i r4 = _mm512_loadu_si512(planes[base + 4u] + off);
            const __m512i r5 = _mm512_loadu_si512(planes[base + 5u] + off);
            const __m512i r6 = _mm512_loadu_si512(planes[base + 6u] + off);
            const __m512i r7 = _mm512_loadu_si512(planes[base + 7u] + off);

            const __m512i y0 = _mm512_xor_si512(r0, r1);
            const __m512i y1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(y0, _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[0][base + 0u]))), r1);
            const __m512i y2 = _mm512_xor_si512(r2, r3);
            const __m512i y3 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(y2, _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[0][base + 2u]))), r3);
            const __m512i y4 = _mm512_xor_si512(r4, r5);
            const __m512i y5 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(y4, _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[0][base + 4u]))), r5);
            const __m512i y6 = _mm512_xor_si512(r6, r7);
            const __m512i y7 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(y6, _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[0][base + 6u]))), r7);

            const __m512i w10 = _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[1][base + 0u]));
            const __m512i w14 = _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[1][base + 4u]));
            const __m512i z0 = _mm512_xor_si512(y0, y2), z2 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(z0, w10), y2);
            const __m512i z1 = _mm512_xor_si512(y1, y3), z3 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(z1, w10), y3);
            const __m512i z4 = _mm512_xor_si512(y4, y6), z6 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(z4, w14), y6);
            const __m512i z5 = _mm512_xor_si512(y5, y7), z7 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(z5, w14), y7);

            const __m512i w2 = _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[2][base]));
            const __m512i u0 = _mm512_xor_si512(z0, z4), u4 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(u0, w2), z4);
            const __m512i u1 = _mm512_xor_si512(z1, z5), u5 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(u1, w2), z5);
            const __m512i u2 = _mm512_xor_si512(z2, z6), u6 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(u2, w2), z6);
            const __m512i u3 = _mm512_xor_si512(z3, z7), u7 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(u3, w2), z7);

            _mm512_store_si512(work[base + 0u] + off, u0);
            _mm512_store_si512(work[base + 1u] + off, u1);
            _mm512_store_si512(work[base + 2u] + off, u2);
            _mm512_store_si512(work[base + 3u] + off, u3);
            _mm512_store_si512(work[base + 4u] + off, u4);
            _mm512_store_si512(work[base + 5u] + off, u5);
            _mm512_store_si512(work[base + 6u] + off, u6);
            _mm512_store_si512(work[base + 7u] + off, u7);
        }

        // Pass 2: Fused Radix-8 (stages k = 3, 4, 5) with hoisted skews
        for (uint32_t blk = 0u; blk < 256u; blk += 64u) {
            const __m512i w3_0  = _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[3][blk + 0u]));
            const __m512i w3_16 = _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[3][blk + 16u]));
            const __m512i w3_32 = _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[3][blk + 32u]));
            const __m512i w3_48 = _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[3][blk + 48u]));
            const __m512i w4_0  = _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[4][blk + 0u]));
            const __m512i w4_32 = _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[4][blk + 32u]));
            const __m512i w5_0  = _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[5][blk]));

            #if defined(__clang__)
            #pragma clang loop unroll(disable)
            #elif defined(__GNUC__)
            #pragma GCC unroll 1
            #endif
            for (uint32_t sub = 0u; sub < 8u; ++sub) {
                const uint32_t b = blk + sub;
                const __m512i r0 = _mm512_load_si512(work[b + 0u]  + off);
                const __m512i r1 = _mm512_load_si512(work[b + 8u]  + off);
                const __m512i r2 = _mm512_load_si512(work[b + 16u] + off);
                const __m512i r3 = _mm512_load_si512(work[b + 24u] + off);
                const __m512i r4 = _mm512_load_si512(work[b + 32u] + off);
                const __m512i r5 = _mm512_load_si512(work[b + 40u] + off);
                const __m512i r6 = _mm512_load_si512(work[b + 48u] + off);
                const __m512i r7 = _mm512_load_si512(work[b + 56u] + off);

                const __m512i y0 = _mm512_xor_si512(r0, r1), y1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(y0, w3_0),  r1);
                const __m512i y2 = _mm512_xor_si512(r2, r3), y3 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(y2, w3_16), r3);
                const __m512i y4 = _mm512_xor_si512(r4, r5), y5 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(y4, w3_32), r5);
                const __m512i y6 = _mm512_xor_si512(r6, r7), y7 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(y6, w3_48), r7);

                const __m512i z0 = _mm512_xor_si512(y0, y2), z2 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(z0, w4_0),  y2);
                const __m512i z1 = _mm512_xor_si512(y1, y3), z3 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(z1, w4_0),  y3);
                const __m512i z4 = _mm512_xor_si512(y4, y6), z6 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(z4, w4_32), y6);
                const __m512i z5 = _mm512_xor_si512(y5, y7), z7 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(z5, w4_32), y7);

                const __m512i u0 = _mm512_xor_si512(z0, z4), u4 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(u0, w5_0), z4);
                const __m512i u1 = _mm512_xor_si512(z1, z5), u5 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(u1, w5_0), z5);
                const __m512i u2 = _mm512_xor_si512(z2, z6), u6 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(u2, w5_0), z6);
                const __m512i u3 = _mm512_xor_si512(z3, z7), u7 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(u3, w5_0), z7);

                _mm512_store_si512(work[b + 0u]  + off, u0);
                _mm512_store_si512(work[b + 8u]  + off, u1);
                _mm512_store_si512(work[b + 16u] + off, u2);
                _mm512_store_si512(work[b + 24u] + off, u3);
                _mm512_store_si512(work[b + 32u] + off, u4);
                _mm512_store_si512(work[b + 40u] + off, u5);
                _mm512_store_si512(work[b + 48u] + off, u6);
                _mm512_store_si512(work[b + 56u] + off, u7);
            }
        }

        // Pass 3: Pruned Fused Radix-4 (stages k = 6, 7) -> out_T[0..m-1]
        const __m512i w6_0   = _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[6][0]));
        const __m512i w6_128 = _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[6][128]));
        const __m512i w7_0   = _mm512_set1_epi8(static_cast<char>(kV2Gf256.afft_skew[7][0]));
        const uint32_t lim64 = (m < 64u) ? m : 64u;

        #if defined(__clang__)
        #pragma clang loop unroll(disable)
        #elif defined(__GNUC__)
        #pragma GCC unroll 1
        #endif
        for (uint32_t i = 0u; i < lim64; ++i) {
            const __m512i z0 = _mm512_load_si512(work[i + 0u]   + off);
            const __m512i z1 = _mm512_load_si512(work[i + 64u]  + off);
            const __m512i z2 = _mm512_load_si512(work[i + 128u] + off);
            const __m512i z3 = _mm512_load_si512(work[i + 192u] + off);

            const __m512i x0 = _mm512_xor_si512(z0, z1);
            const __m512i x2 = _mm512_xor_si512(z2, z3);
            const __m512i t0 = _mm512_xor_si512(x0, x2);
            _mm512_storeu_si512(out_T[i] + off, t0);

            if (128u + i < m) {
                _mm512_storeu_si512(out_T[128u + i] + off, _mm512_xor_si512(_mm512_gf2p8mul_epi8(t0, w7_0), x2));
            }
            if (64u + i < m) {
                const __m512i x1 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(x0, w6_0), z1);
                const __m512i x3 = _mm512_xor_si512(_mm512_gf2p8mul_epi8(x2, w6_128), z3);
                const __m512i t1 = _mm512_xor_si512(x1, x3);
                _mm512_storeu_si512(out_T[64u + i] + off, t1);
                if (192u + i < m) {
                    _mm512_storeu_si512(out_T[192u + i] + off, _mm512_xor_si512(_mm512_gf2p8mul_epi8(t1, w7_0), x3));
                }
            }
        }
    }
}

} // namespace v2_jr_gfni_detail

static inline uint64_t avx512_gfni_rd_le64(const uint8_t* p) noexcept {
    uint64_t v; memcpy(&v, p, 8u); return v;
}
static inline void avx512_gfni_wr_le64(uint8_t* p, uint64_t v) noexcept { memcpy(p, &v, 8u); }

static inline void avx512_gfni_accum_dual_vtc(
    uint64_t& acc_lo, uint64_t& acc_hi, uint32_t& acc_g32,
    uint64_t hlo, uint64_t hhi, uint32_t h32, int32_t sign) noexcept {
    if (sign >= 0) {
        const uint64_t nlo = acc_lo + hlo;
        acc_hi += hhi + ((nlo < acc_lo) ? 1ULL : 0ULL);
        acc_lo = nlo;
        acc_g32 += h32;
    } else {
        const uint64_t borrow = (acc_lo < hlo) ? 1ULL : 0ULL;
        acc_lo -= hlo;
        acc_hi -= hhi + borrow;
        acc_g32 -= h32;
    }
}

__attribute__((noinline))
static void avx512_gfni_vaes_v2_feistel_vtc_batch(
    const OcelotV2PrpCtx* prp,
    const void* in_buf,
    size_t count,
    uint32_t op_mode,
    void* out_buf,
    uint64_t* io_vtc_lo,
    uint64_t* io_vtc_hi,
    uint32_t* io_vtc_g32,
    int32_t vtc_sign) noexcept {
    if (!prp) return;
    if (op_mode == OCELOT_V2_PRP_AES2_MAC16) {
        if (!in_buf || !out_buf) return;
        const uint8_t* steps = static_cast<const uint8_t*>(in_buf);
        __m128i st = _mm_setzero_si128();
        for (size_t s = 0u; s < count; ++s) {
            const __m128i px = _mm_loadu_si128(reinterpret_cast<const __m128i*>(steps + s * 32u));
            const __m128i rk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(steps + s * 32u + 16u));
            st = _mm_aesenc_si128(_mm_xor_si128(st, px), rk);
        }
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out_buf), st);
        return;
    }
    if (count == 0u || !in_buf) return;

    const bool want_vtc = (io_vtc_lo != nullptr && io_vtc_hi != nullptr && io_vtc_g32 != nullptr);
    uint64_t acc_lo  = want_vtc ? *io_vtc_lo  : 0ULL;
    uint64_t acc_hi  = want_vtc ? *io_vtc_hi  : 0ULL;
    uint32_t acc_g32 = want_vtc ? *io_vtc_g32 : 0u;
    const uint8_t* src = static_cast<const uint8_t*>(in_buf);
    uint8_t* dst = static_cast<uint8_t*>(out_buf);

    if (op_mode == OCELOT_V2_PRP_FWD8_VTC || op_mode == OCELOT_V2_PRP_INV8_VTC) {
        const bool is_fwd = (op_mode == OCELOT_V2_PRP_FWD8_VTC);
        const __m512i rk0 = _mm512_broadcast_i32x4(_mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[0])));
        const __m512i rk1 = _mm512_broadcast_i32x4(_mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[1])));
        const __m512i rk2 = _mm512_broadcast_i32x4(_mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[2])));
        const __m512i rk3 = _mm512_broadcast_i32x4(_mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[3])));
        const __m512i rk4 = _mm512_broadcast_i32x4(_mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[4])));
        const __m512i rk5 = _mm512_broadcast_i32x4(_mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[5])));
        const __m512i mask32     = _mm512_set_epi32(0, 0, 0, -1, 0, 0, 0, -1, 0, 0, 0, -1, 0, 0, 0, -1);
        const __m512i expand_idx = _mm512_setr_epi64(0, 0, 1, 0, 2, 0, 3, 0);
        const __m512i pack_idx   = _mm512_setr_epi64(0, 2, 4, 6, 1, 3, 5, 7);

        size_t i = 0u;
        for (; i + 4u <= count; i += 4u) {
            const __m256i vk = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i * 8u));
            const __m512i orig = _mm512_maskz_permutexvar_epi64(0x55u, expand_idx, _mm512_zextsi256_si512(vk));
            __m512i vL = _mm512_and_si512(orig, mask32);
            __m512i vR = _mm512_srli_epi64(orig, 32u);

            if (is_fwd) {
                __m512i f0 = _mm512_and_si512(_mm512_aesenc_epi128(_mm512_aesenc_epi128(vR, rk0), rk1), mask32);
                __m512i n0 = _mm512_xor_si512(vL, f0); vL = vR; vR = n0;
                __m512i f1 = _mm512_and_si512(_mm512_aesenc_epi128(_mm512_aesenc_epi128(vR, rk1), rk2), mask32);
                __m512i n1 = _mm512_xor_si512(vL, f1); vL = vR; vR = n1;
                __m512i f2 = _mm512_and_si512(_mm512_aesenc_epi128(_mm512_aesenc_epi128(vR, rk2), rk3), mask32);
                __m512i n2 = _mm512_xor_si512(vL, f2); vL = vR; vR = n2;
                __m512i f3 = _mm512_and_si512(_mm512_aesenc_epi128(_mm512_aesenc_epi128(vR, rk3), rk0), mask32);
                __m512i n3 = _mm512_xor_si512(vL, f3); vL = vR; vR = n3;
            } else {
                __m512i f3 = _mm512_and_si512(_mm512_aesenc_epi128(_mm512_aesenc_epi128(vL, rk3), rk0), mask32);
                __m512i o3 = _mm512_xor_si512(vR, f3); vR = vL; vL = o3;
                __m512i f2 = _mm512_and_si512(_mm512_aesenc_epi128(_mm512_aesenc_epi128(vL, rk2), rk3), mask32);
                __m512i o2 = _mm512_xor_si512(vR, f2); vR = vL; vL = o2;
                __m512i f1 = _mm512_and_si512(_mm512_aesenc_epi128(_mm512_aesenc_epi128(vL, rk1), rk2), mask32);
                __m512i o1 = _mm512_xor_si512(vR, f1); vR = vL; vL = o1;
                __m512i f0 = _mm512_and_si512(_mm512_aesenc_epi128(_mm512_aesenc_epi128(vL, rk0), rk1), mask32);
                __m512i o0 = _mm512_xor_si512(vR, f0); vR = vL; vL = o0;
            }

            const __m512i vout = _mm512_or_si512(_mm512_slli_epi64(vR, 32u), vL);
            if (dst) {
                const __m256i packed = _mm512_castsi512_si256(_mm512_permutexvar_epi64(pack_idx, vout));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i * 8u), packed);
            }
            if (want_vtc) {
                const __m512i vx = is_fwd ? orig : vout;
                const __m512i vy = is_fwd ? vout : orig;
                const __m512i vin = _mm512_or_si512(vy, _mm512_bslli_epi128(vx, 8));
                const __m512i vh  = _mm512_xor_si512(_mm512_aesenc_epi128(_mm512_aesenc_epi128(vin, rk4), rk5), vin);

                const __m128i h0 = _mm512_castsi512_si128(vh);
                const __m128i h1 = _mm512_extracti64x2_epi64(vh, 1);
                const __m128i h2 = _mm512_extracti64x2_epi64(vh, 2);
                const __m128i h3 = _mm512_extracti64x2_epi64(vh, 3);

                const uint64_t lo0 = static_cast<uint64_t>(_mm_cvtsi128_si64(h0)) | 1ULL;
                const uint64_t hi0 = static_cast<uint64_t>(_mm_extract_epi64(h0, 1));
                avx512_gfni_accum_dual_vtc(acc_lo, acc_hi, acc_g32, lo0, hi0, static_cast<uint32_t>((lo0 ^ (hi0 >> 32u)) | 1ULL), vtc_sign);

                const uint64_t lo1 = static_cast<uint64_t>(_mm_cvtsi128_si64(h1)) | 1ULL;
                const uint64_t hi1 = static_cast<uint64_t>(_mm_extract_epi64(h1, 1));
                avx512_gfni_accum_dual_vtc(acc_lo, acc_hi, acc_g32, lo1, hi1, static_cast<uint32_t>((lo1 ^ (hi1 >> 32u)) | 1ULL), vtc_sign);

                const uint64_t lo2 = static_cast<uint64_t>(_mm_cvtsi128_si64(h2)) | 1ULL;
                const uint64_t hi2 = static_cast<uint64_t>(_mm_extract_epi64(h2, 1));
                avx512_gfni_accum_dual_vtc(acc_lo, acc_hi, acc_g32, lo2, hi2, static_cast<uint32_t>((lo2 ^ (hi2 >> 32u)) | 1ULL), vtc_sign);

                const uint64_t lo3 = static_cast<uint64_t>(_mm_cvtsi128_si64(h3)) | 1ULL;
                const uint64_t hi3 = static_cast<uint64_t>(_mm_extract_epi64(h3, 1));
                avx512_gfni_accum_dual_vtc(acc_lo, acc_hi, acc_g32, lo3, hi3, static_cast<uint32_t>((lo3 ^ (hi3 >> 32u)) | 1ULL), vtc_sign);
            }
        }
        const __m128i rk128[6] = {
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[0])),
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[1])),
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[2])),
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[3])),
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[4])),
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[5]))
        };
        for (; i < count; ++i) {
            const uint64_t in_w = avx512_gfni_rd_le64(src + i * 8u);
            uint32_t L = static_cast<uint32_t>(in_w);
            uint32_t R = static_cast<uint32_t>(in_w >> 32u);
            if (is_fwd) {
                for (unsigned r = 0u; r < 4u; ++r) {
                    const __m128i a1 = _mm_aesenc_si128(_mm_cvtsi32_si128(static_cast<int>(R)), rk128[r]);
                    const uint32_t f = static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_aesenc_si128(a1, rk128[(r + 1u) & 3u])));
                    const uint32_t nR = L ^ f; L = R; R = nR;
                }
            } else {
                for (int r = 3; r >= 0; --r) {
                    const __m128i a1 = _mm_aesenc_si128(_mm_cvtsi32_si128(static_cast<int>(L)), rk128[r]);
                    const uint32_t f = static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_aesenc_si128(a1, rk128[(static_cast<unsigned>(r) + 1u) & 3u])));
                    const uint32_t oL = R ^ f; R = L; L = oL;
                }
            }
            const uint64_t out_w = (static_cast<uint64_t>(R) << 32u) | static_cast<uint64_t>(L);
            if (dst) avx512_gfni_wr_le64(dst + i * 8u, out_w);
            if (want_vtc) {
                const uint64_t x_val = is_fwd ? in_w : out_w;
                const uint64_t y_val = is_fwd ? out_w : in_w;
                const __m128i vin = _mm_set_epi64x(static_cast<long long>(x_val), static_cast<long long>(y_val));
                const __m128i vh  = _mm_xor_si128(_mm_aesenc_si128(_mm_aesenc_si128(vin, rk128[4]), rk128[5]), vin);
                const uint64_t hlo = static_cast<uint64_t>(_mm_cvtsi128_si64(vh)) | 1ULL;
                const uint64_t hhi = static_cast<uint64_t>(_mm_extract_epi64(vh, 1));
                const uint32_t h32 = static_cast<uint32_t>((hlo ^ (hhi >> 32u)) | 1ULL);
                avx512_gfni_accum_dual_vtc(acc_lo, acc_hi, acc_g32, hlo, hhi, h32, vtc_sign);
            }
        }
    } else if (op_mode == OCELOT_V2_PRP_KEY32_WHITEN || op_mode == OCELOT_V2_PRP_KEY32_RAW_H0) {
        const bool do_whiten = (op_mode == OCELOT_V2_PRP_KEY32_WHITEN);
        const __m128i rk2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[2]));
        const __m128i rk3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[3]));
        const __m128i rk4 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[4]));
        const __m128i rk5 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(prp->rk[5]));
        for (size_t i = 0u; i < count; ++i) {
            const uint8_t* kp = src + i * 32u;
            const __m128i b0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(kp + 0u));
            const __m128i b1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(kp + 16u));
            if (want_vtc) {
                const __m128i h0 = _mm_aesenc_si128(_mm_aesenc_si128(_mm_xor_si128(b0, rk4), b1), rk5);
                const __m128i h1 = _mm_aesenc_si128(_mm_aesenc_si128(_mm_xor_si128(b1, rk5), b0), rk4);
                const __m128i vh = _mm_xor_si128(_mm_xor_si128(h0, h1), _mm_xor_si128(b0, b1));
                const uint64_t hlo = static_cast<uint64_t>(_mm_cvtsi128_si64(vh)) | 1ULL;
                const uint64_t hhi = static_cast<uint64_t>(_mm_extract_epi64(vh, 1));
                const uint32_t h32 = static_cast<uint32_t>(((hlo * 0x9E3779B97F4A7C15ULL) >> 32u) ^ hhi) | 1u;
                avx512_gfni_accum_dual_vtc(acc_lo, acc_hi, acc_g32, hlo, hhi, h32, vtc_sign);
            }
            if (dst) {
                uint64_t w0 = avx512_gfni_rd_le64(kp + 0u);
                if (do_whiten) {
                    const __m128i p01 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(kp + 8u));
                    const __m128i p2  = _mm_cvtsi64_si128(static_cast<long long>(avx512_gfni_rd_le64(kp + 24u)));
                    const __m128i m   = _mm_aesenc_si128(_mm_aesenc_si128(p01, rk2), _mm_xor_si128(p2, rk3));
                    w0 ^= static_cast<uint64_t>(_mm_cvtsi128_si64(m)) ^ static_cast<uint64_t>(_mm_extract_epi64(m, 1));
                }
                avx512_gfni_wr_le64(dst + i * 8u, w0);
            }
        }
    }

    if (want_vtc) {
        *io_vtc_lo  = acc_lo;
        *io_vtc_hi  = acc_hi;
        *io_vtc_g32 = acc_g32;
    }
}

__attribute__((noinline))
static void avx512_gfni_vaes_v2_sr_irs_encode_planes128(
    const uint8_t* planes_256x128,
    uint32_t m_checks,
    uint8_t* out_rem_256x128,
    uint8_t* scratch_44k) noexcept {
    if (m_checks == 0u || m_checks > 256u) return;
    const auto* planes = reinterpret_cast<const uint8_t (*)[128]>(planes_256x128);
    auto* out_rem      = reinterpret_cast<uint8_t (*)[128]>(out_rem_256x128);
    auto* ring         = reinterpret_cast<uint8_t (*)[128]>(scratch_44k);

    if (m_checks == 1u) {
        v2_jr_gfni_detail::encode_m1_128(planes, out_rem);
        return;
    }
    if (m_checks == 256u) {
        memcpy(out_rem_256x128, planes_256x128, 256u * 128u);
        return;
    }
    if (m_checks >= kV2HybridLchMinM) {
        v2_jr_gfni_detail::encode_lch_afft_gfni_128(planes, m_checks, out_rem, ring);
        return;
    }

    uint8_t b_unused = 0u;
    uint8_t beta = 1u;
    uint8_t* fallback_gtmp = scratch_44k + 44032u;
    const uint8_t* c = jr_sr_get_half_coefs(m_checks, fallback_gtmp, b_unused, beta);
    (void)b_unused;
    const uint32_t r = m_checks - 1u;

    switch (r) {
        case 1u:  v2_jr_gfni_detail::encode_r1_gfni_128(planes, beta, out_rem); break;
        case 2u:  v2_jr_gfni_detail::encode_r2_gfni_128(planes, c, beta, out_rem); break;
        case 3u:  v2_jr_gfni_detail::encode_r3_gfni_128(planes, c, beta, out_rem); break;
        case 4u:  v2_jr_gfni_detail::encode_r4_gfni_128(planes, c, beta, out_rem); break;
        case 5u:  v2_jr_gfni_detail::encode_r5_gfni_128(planes, c, beta, out_rem); break;
        case 6u:  v2_jr_gfni_detail::encode_r6_gfni_128(planes, c, beta, out_rem); break;
        case 7u:  v2_jr_gfni_detail::encode_r7_gfni_128(planes, c, beta, out_rem); break;
        case 8u:  v2_jr_gfni_detail::encode_med_gfni_64x2<8u>(planes, c, beta, out_rem); break;
        case 9u:  v2_jr_gfni_detail::encode_med_gfni_64x2<9u>(planes, c, beta, out_rem); break;
        case 10u: v2_jr_gfni_detail::encode_med_gfni_64x2<10u>(planes, c, beta, out_rem); break;
        case 11u: v2_jr_gfni_detail::encode_med_gfni_64x2<11u>(planes, c, beta, out_rem); break;
        case 12u: v2_jr_gfni_detail::encode_med_gfni_64x2<12u>(planes, c, beta, out_rem); break;
        case 13u: v2_jr_gfni_detail::encode_med_hi_gfni_64x2<13u>(planes, c, beta, out_rem, ring); break;
        case 14u: v2_jr_gfni_detail::encode_med_hi_gfni_64x2<14u>(planes, c, beta, out_rem, ring); break;
        case 15u: v2_jr_gfni_detail::encode_med_hi_gfni_64x2<15u>(planes, c, beta, out_rem, ring); break;
        case 16u: v2_jr_gfni_detail::encode_med_hi_gfni_64x2<16u>(planes, c, beta, out_rem, ring); break;
        default:
            v2_jr_gfni_detail::encode_ring2_128_gfni(planes, r, c, beta, out_rem, ring);
            break;
    }
}

__attribute__((noinline))
static void avx512_gfni_vaes_v2_gf256_mul_xor_batch(
    uint8_t coeff_gf256,
    const uint8_t* src,
    uint8_t* io_dst,
    size_t byte_count) noexcept {
    if (coeff_gf256 == 0u || byte_count == 0u) return;
    size_t i = 0u;
    if (coeff_gf256 == 1u) {
        for (; i + 64u <= byte_count; i += 64u) {
            const __m512i vs = _mm512_loadu_si512(src + i);
            const __m512i vd = _mm512_loadu_si512(io_dst + i);
            _mm512_storeu_si512(io_dst + i, _mm512_xor_si512(vd, vs));
        }
        for (; i < byte_count; ++i) io_dst[i] ^= src[i];
        return;
    }
    const __m512i vc = _mm512_set1_epi8(static_cast<char>(coeff_gf256));
    for (; i + 64u <= byte_count; i += 64u) {
        const __m512i vs = _mm512_loadu_si512(src + i);
        const __m512i vd = _mm512_loadu_si512(io_dst + i);
        _mm512_storeu_si512(io_dst + i, _mm512_xor_si512(vd, _mm512_gf2p8mul_epi8(vs, vc)));
    }
    if (i < byte_count) {
        const __mmask64 m = (1ULL << (byte_count - i)) - 1ULL;
        const __m512i vs = _mm512_maskz_loadu_epi8(m, src + i);
        const __m512i vd = _mm512_maskz_loadu_epi8(m, io_dst + i);
        _mm512_mask_storeu_epi8(io_dst + i, m, _mm512_xor_si512(vd, _mm512_gf2p8mul_epi8(vs, vc)));
    }
}

__attribute__((noinline))
static uint32_t avx512_gfni_vaes_v2_gf4_nullspace_scan(
    const uint8_t* w8_window,
    const uint8_t stencil_offs[11],
    const uint8_t* const h_in_planes[5],
    const uint64_t aff_mat8x8[5],
    uint32_t count,
    uint16_t* out_hit_offsets,
    uint32_t max_hits) noexcept {
    if (count == 0u || max_hits == 0u) return 0u;
    const __m512i a0 = _mm512_set1_epi64(static_cast<long long>(aff_mat8x8[0]));
    const __m512i a1 = _mm512_set1_epi64(static_cast<long long>(aff_mat8x8[1]));
    const __m512i a2 = _mm512_set1_epi64(static_cast<long long>(aff_mat8x8[2]));
    const __m512i a3 = _mm512_set1_epi64(static_cast<long long>(aff_mat8x8[3]));
    const __m512i a4 = _mm512_set1_epi64(static_cast<long long>(aff_mat8x8[4]));
    const __m512i vzero = _mm512_setzero_si512();
    const uint8_t s0 = stencil_offs[0], s1 = stencil_offs[1], s2 = stencil_offs[2], s3 = stencil_offs[3];
    const uint8_t s4 = stencil_offs[4], s5 = stencil_offs[5], s6 = stencil_offs[6], s7 = stencil_offs[7];
    const uint8_t s8 = stencil_offs[8], s9 = stencil_offs[9], s10 = stencil_offs[10];
    const uint8_t* h0 = h_in_planes[0];
    const uint8_t* h1 = h_in_planes[1];
    const uint8_t* h2 = h_in_planes[2];
    const uint8_t* h3 = h_in_planes[3];
    const uint8_t* h4 = h_in_planes[4];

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
        acc = _mm512_ternarylogic_epi64(acc,
            _mm512_gf2p8affine_epi64_epi8(_mm512_loadu_si512(h0 + r), a0, 0),
            _mm512_gf2p8affine_epi64_epi8(_mm512_loadu_si512(h1 + r), a1, 0), 0x96);
        acc = _mm512_ternarylogic_epi64(acc,
            _mm512_gf2p8affine_epi64_epi8(_mm512_loadu_si512(h2 + r), a2, 0),
            _mm512_gf2p8affine_epi64_epi8(_mm512_loadu_si512(h3 + r), a3, 0), 0x96);
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_loadu_si512(h4 + r), a4, 0));

        uint64_t hit = static_cast<uint64_t>(_mm512_cmpeq_epi8_mask(acc, vzero));
        if (r + 64u > count) {
            hit &= (1ULL << (count - r)) - 1ULL;
        }
        while (hit != 0ULL) {
            const unsigned b = static_cast<unsigned>(__builtin_ctzll(hit));
            hit &= hit - 1ULL;
            if (n_hits < max_hits) {
                out_hit_offsets[n_hits++] = static_cast<uint16_t>(r + b);
            }
        }
    }
    return n_hits;
}
