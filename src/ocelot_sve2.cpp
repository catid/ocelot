// SPDX-License-Identifier: BSD-3-Clause
#include "ocelot_sve2.hpp"
#include <arm_sve.h>

namespace ocelot_sve2 {

// Pair products interleave their low and high limbs per 128-bit segment.
// TRN1/TRN2 restore the even/odd order at every SVE vector length.
template<bool Short>
static inline svuint64_t mul(svuint64_t a, svuint64_t b) noexcept {
    const auto p = svpmullb_pair_u64(a,b), q = svpmullt_pair_u64(a,b);
    const auto lo = svtrn1_u64(p,q), hi = svtrn2_u64(p,q);
    const auto pg = svptrue_b64();
    if constexpr (Short) {
        constexpr uint64_t mask = 0xffffffffffffULL;
        const auto h = svorr_u64_x(pg,svlsr_n_u64_x(pg,lo,48),svlsl_n_u64_x(pg,hi,16));
        auto r = sveor3_u64(svand_n_u64_x(pg,lo,mask),h,svlsl_n_u64_x(pg,h,2));
        r = sveor3_u64(r,svlsl_n_u64_x(pg,h,3),svlsl_n_u64_x(pg,h,5));
        const auto t = svlsr_n_u64_x(pg,r,48);
        r = sveor3_u64(svand_n_u64_x(pg,r,mask),t,svlsl_n_u64_x(pg,t,2));
        return sveor3_u64(r,svlsl_n_u64_x(pg,t,3),svlsl_n_u64_x(pg,t,5));
    } else {
        // Fold twice modulo x^64 + x^4 + x^3 + x + 1.
        const auto v = sveor_u64_x(pg,hi,svlsl_n_u64_x(pg,hi,1));
        const auto t = svlsr_n_u64_x(pg,v,61);
        const auto corr = sveor_u64_x(pg,t,svlsl_n_u64_x(pg,t,1));
        return sveor3_u64(sveor3_u64(lo,v,svlsl_n_u64_x(pg,v,3)),corr,svlsl_n_u64_x(pg,corr,3));
    }
}

void product(const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept {
    #pragma GCC unroll 4
    for (size_t i = 0; i < n; i += svcntd()) {
        const auto pg = svwhilelt_b64(i,n);
        svst1_u64(pg,out+i,mul<false>(svld1_u64(pg,a+i),svld1_u64(pg,b+i)));
    }
}

void odd(const uint64_t* x, size_t n, uint64_t* syn) noexcept {
    const auto all = svptrue_b64();
    const size_t step = svcntd();
    size_t i = 0;
    for (; n - i >= 4*step; i += 4*step) {
        auto a = svld1_u64(all,x+i), b = svld1_u64(all,x+i+step);
        auto c = svld1_u64(all,x+i+2*step), d = svld1_u64(all,x+i+3*step);
        const auto aa = mul<false>(a,a), bb = mul<false>(b,b);
        const auto cc = mul<false>(c,c), dd = mul<false>(d,d);
        for (unsigned j = 0; ; ++j) {
            syn[j] ^= sveorv_u64(all,sveor_u64_x(all,sveor3_u64(a,b,c),d));
            if (j == 31) break;
            a = mul<false>(a,aa);
            b = mul<false>(b,bb);
            c = mul<false>(c,cc);
            d = mul<false>(d,dd);
        }
    }
    for (; i < n; i += step) {
        const auto pg = svwhilelt_b64(i,n);
        auto v = svld1_u64(pg,x+i);
        const auto square = mul<false>(v,v);
        syn[0] ^= sveorv_u64(pg,v);
        for (unsigned j = 1; j < 32; ++j) {
            v = mul<false>(v,square);
            syn[j] ^= sveorv_u64(pg,v);
        }
    }
}

// M4RI current-word elimination. The final predicate also guards odd row counts.
void eliminate(uint64_t* rows, size_t count, uint64_t bit, uint64_t pivot) noexcept {
    const auto mask = svdup_n_u64(bit), red = svdup_n_u64(pivot);
    const size_t step = svcntd();
    const auto all = svptrue_b64();
    size_t i = 0;
    for (; count - i >= 4*step; i += 4*step) {
        #pragma GCC unroll 4
        for (size_t lane = 0; lane < 4; ++lane) {
            uint64_t* p = rows+i+lane*step;
            const auto word = svld1_u64(all,p);
            const auto hit = svcmpne_n_u64(all,svand_u64_x(all,word,mask),0);
            svst1_u64(all,p,sveor_u64_m(hit,word,red));
        }
    }
    for (; i < count; i += step) {
        const auto pg = svwhilelt_b64(i,count);
        const auto word = svld1_u64(pg,rows+i);
        const auto hit = svcmpne_n_u64(pg,svand_u64_x(pg,word,mask),0);
        svst1_u64(pg,rows+i,sveor_u64_m(hit,word,red));
    }
}

void prepare48(uint64_t* a, uint64_t* a3, uint64_t* a5, uint64_t* a2,
               uint64_t* a7, uint64_t* a8, uint64_t* a16, uint64_t* head) noexcept {
    for (size_t i = 0; i < 8; i += svcntd()) {
        const auto pg = svwhilelt_b64(i,size_t(8));
        const auto u = svand_n_u64_x(pg,svld1_u64(pg,a+i),0xffffffffffffULL);
        const auto u2 = mul<true>(u,u), u4 = mul<true>(u2,u2);
        const auto u3 = mul<true>(u,u2), u5 = mul<true>(u,u4);
        const auto u7 = mul<true>(u3,u4), u8 = mul<true>(u4,u4);
        svst1_u64(pg,a+i,u);
        svst1_u64(pg,a2+i,u2);
        svst1_u64(pg,a3+i,u3);
        svst1_u64(pg,a5+i,u5);
        svst1_u64(pg,a7+i,u7);
        svst1_u64(pg,a8+i,u8);
        svst1_u64(pg,a16+i,mul<true>(u8,u8));
        head[0] ^= sveorv_u64(pg,u);
        head[1] ^= sveorv_u64(pg,u3);
        head[2] ^= sveorv_u64(pg,u5);
        head[3] ^= sveorv_u64(pg,u7);
    }
}
}
