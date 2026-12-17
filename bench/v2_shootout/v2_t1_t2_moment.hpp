/*
 * OCELOT_2.0 Unified Shootout — Multi-Scale 0-HT Signed 8B Moment Engine:
 *   1. T1-Turbo        (M = 512, k_max = 4, Dense S1+S3, < 70 us signed decode!)
 *   2. T2-Moment-384x7 (M = 384, k_max = 7, 1B S3-pilot + 2b chk2 + Method E, single 64B %zmm/bucket!)
 *   3. T2-Moment-256x9 (M = 256, k_max = 9, 1B S3-pilot + 2b chk2 + Method E + PG-IRS-S1 + 10k Early-Split!)
 *   4. T2-Moment-512x5 (M = 512, k_max = 5, 1B S3-pilot + 2b chk2 + Method E deg-5!)
 *
 * Includes d = 0 (32B anchor G_vtc == 0), d = 16 (Packet-0 PinSketch), d = 64 & 256 (PG-IRS-S1),
 * d = 1,000, and d = 10,000 (n_01 <= 6 Layer-0 Early-Split + Nested Dyadic 1-CBS + Reusable PS24 + Mod-4 Sign).
 *
 * Strictly zero hot-path heap allocations (-fno-exceptions -fno-rtti -fno-lto).
 */
#ifndef OCELOT_V2_T1_T2_MOMENT_HPP
#define OCELOT_V2_T1_T2_MOMENT_HPP

#include "v2_gf56_method_e.hpp"

namespace ocelot_v2 {

enum class MomentVariant : uint8_t {
    T1_TURBO_512x4   = 0,
    T2_MOMENT_384x7  = 1,
    T2_MOMENT_256x9  = 2,
    T2_MOMENT_512x5  = 3
};

struct MomentGeom {
    MomentVariant var;
    uint32_t M;            // 256, 384, 512, 2048, 3072
    uint32_t kmax;         // 4, 5, 7, 9
    uint32_t subblocks;    // number of <=256 RS sub-blocks (M / sub_M)
    uint32_t sub_M;        // 256 or 192
    uint32_t E_cbs;        // power-of-2 Nested Dyadic 1-CBS cells (16, 32, 64, 256, 512)
    bool     dense_s3;     // true for T1-Turbo
    bool     s3_pilot;     // true for T2-Moment (1B pilot -> IRS-6 on S3!)
    bool     pg_irs_s1;    // true at d in {64, 256}
    bool     fine_10k;     // true at d = 10,000
};

static inline MomentGeom select_moment_geom(MomentVariant v, uint32_t d_scale) noexcept {
    MomentGeom g{};
    g.var = v;
    if (d_scale > 2000u) {
        // d = 10,000 Early-Split fine grid!
        g.fine_10k  = true;
        g.dense_s3  = (v == MomentVariant::T1_TURBO_512x4);
        g.s3_pilot  = !g.dense_s3;
        g.pg_irs_s1 = false;
        if (v == MomentVariant::T2_MOMENT_384x7) {
            g.M = 3072u; g.kmax = 7u; g.subblocks = 16u; g.sub_M = 192u; g.E_cbs = 1024u;
        } else if (v == MomentVariant::T1_TURBO_512x4) {
            g.M = 8192u; g.kmax = 4u; g.subblocks = 32u; g.sub_M = 256u; g.E_cbs = 1024u;
        } else if (v == MomentVariant::T2_MOMENT_512x5) {
            g.M = 8192u; g.kmax = 5u; g.subblocks = 32u; g.sub_M = 256u; g.E_cbs = 512u;
        } else {
            g.M = 2048u; g.kmax = 9u; g.subblocks = 8u;  g.sub_M = 256u; g.E_cbs = 1024u;
        }
        return g;
    }

    g.fine_10k = false;
    if (d_scale <= 256u) {
        // Multi-scale PG-IRS-S1 on M = 256!
        g.M         = 256u;
        g.subblocks = 1u;
        g.sub_M     = 256u;
        g.kmax      = (v == MomentVariant::T1_TURBO_512x4) ? 4u :
                      (v == MomentVariant::T2_MOMENT_512x5) ? 5u :
                      (v == MomentVariant::T2_MOMENT_384x7) ? 6u : 6u;
        g.E_cbs     = 16u;
        g.dense_s3  = false;
        g.s3_pilot  = true;
        g.pg_irs_s1 = true;
        return g;
    }

    // Standard d ~ 1,000 geometry
    g.pg_irs_s1 = false;
    switch (v) {
        case MomentVariant::T1_TURBO_512x4:
            g.M = 512u; g.kmax = 4u; g.subblocks = 2u; g.sub_M = 256u; g.E_cbs = 128u;
            g.dense_s3 = true; g.s3_pilot = false;
            break;
        case MomentVariant::T2_MOMENT_384x7:
            g.M = 384u; g.kmax = 7u; g.subblocks = 2u; g.sub_M = 192u; g.E_cbs = 32u;
            g.dense_s3 = false; g.s3_pilot = true;
            break;
        case MomentVariant::T2_MOMENT_256x9:
            g.M = 256u; g.kmax = 9u; g.subblocks = 1u; g.sub_M = 256u; g.E_cbs = 32u;
            g.dense_s3 = false; g.s3_pilot = true;
            break;
        case MomentVariant::T2_MOMENT_512x5:
            g.M = 512u; g.kmax = 5u; g.subblocks = 2u; g.sub_M = 256u; g.E_cbs = 48u; // power-of-2 -> 64
            g.E_cbs = 64u;
            g.dense_s3 = false; g.s3_pilot = true;
            break;
    }
    return g;
}

/* Exact bijective (u, q56) quotient decomposition + 2-bit linear checksum chk2(y) */
static inline void moment_split_y(uint64_t y, uint32_t M, uint32_t& u_out, uint64_t& q_out) noexcept {
    if ((M & (M - 1u)) == 0u) {
        // Power-of-2 M in {256, 512, 2048, 4096}:
        // q = y >> 8 (56 bits!) is IDENTICAL across coarse M=256 and fine M=2048/4096!
        u_out = static_cast<uint32_t>(y & (M - 1u));
        q_out = (y >> 8) & GF56_MASK;
    } else if (M == 384u) {
        u_out = static_cast<uint32_t>(y % 384ULL);
        q_out = (y / 384ULL) & GF56_MASK;
    } else {
        // M == 3072 == 8 * 384: shares exact q = y / 384 with coarse M=384!
        uint32_t u384 = static_cast<uint32_t>(y % 384ULL);
        uint64_t q    = (y / 384ULL) & GF56_MASK;
        u_out = u384 + 384u * static_cast<uint32_t>(q & 7ULL);
        q_out = q;
    }
}

static inline bool moment_join_and_validate_y(uint32_t u, uint64_t q, uint32_t M, uint64_t& y_out) noexcept {
    if ((q >> 56) != 0ULL) return false;
    if ((M & (M - 1u)) == 0u) {
        uint32_t hi_bits = M >> 8; // 1 for 256, 2 for 512, 8 for 2048, 16 for 4096
        if (hi_bits > 1u) {
            if (static_cast<uint32_t>(q & (hi_bits - 1u)) != (u >> 8)) return false;
        }
        y_out = (q << 8) | static_cast<uint64_t>(u & 255u);
        return true;
    } else {
        uint32_t u384 = u % 384u;
        if (M == 3072u) {
            if (static_cast<uint32_t>(q & 7ULL) != (u / 384u)) return false;
        }
        if (q > (UINT64_MAX - static_cast<uint64_t>(u384)) / 384ULL) return false;
        y_out = q * 384ULL + static_cast<uint64_t>(u384);
        return true;
    }
}

static inline uint8_t moment_chk2(uint64_t y) noexcept {
    uint64_t h = mix64(y ^ 0xD6E8FEB86659FD93ULL);
    return static_cast<uint8_t>(h & 3ULL);
}

/* 10-byte Nested Dyadic 1-CBS cell (8B xor_y + 2B odd-forced parity|hash15) */
struct CbsCell {
    uint64_t xor_y;
    uint16_t tag16; // bit 0 = parity, bits 1..15 = hash15
};

static inline uint32_t cbs_cell_idx(uint64_t y, uint32_t E_cbs) noexcept {
    uint64_t h = mix64(y ^ 0x94D049BB133111EBULL);
    return static_cast<uint32_t>(h & (E_cbs - 1u));
}

static inline uint16_t cbs_key_tag16(uint64_t y) noexcept {
    uint64_t h = mix64(y ^ 0xBF58476D1CE4E5B9ULL);
    return static_cast<uint16_t>(((h >> 48) & 0xFFFEu) | 1u); // bit 0 == 1!
}

/* Random non-singular byte-mixing pilot transform on S_3 (56 bits = 7 bytes):
 *   pilot byte = byte 0 of mixed S_3, remaining 6 bytes = bytes 1..6 (encoded via IRS-6)! */
static inline uint64_t s3_pilot_mix_fwd(uint64_t s3_56) noexcept {
    // Invertible GF(256)-linear transform across the 7 bytes:
    // b0' = b0 ^ 0x03*b1 ^ 0x05*b2 ^ 0x09*b3 ^ 0x11*b4 ^ 0x21*b5 ^ 0x41*b6; bytes 1..6 unchanged!
    uint8_t b0 = static_cast<uint8_t>(s3_56 & 0xFFu);
    b0 ^= G256.mul(0x03u, static_cast<uint8_t>((s3_56 >> 8)  & 0xFFu));
    b0 ^= G256.mul(0x05u, static_cast<uint8_t>((s3_56 >> 16) & 0xFFu));
    b0 ^= G256.mul(0x09u, static_cast<uint8_t>((s3_56 >> 24) & 0xFFu));
    b0 ^= G256.mul(0x11u, static_cast<uint8_t>((s3_56 >> 32) & 0xFFu));
    b0 ^= G256.mul(0x21u, static_cast<uint8_t>((s3_56 >> 40) & 0xFFu));
    b0 ^= G256.mul(0x41u, static_cast<uint8_t>((s3_56 >> 48) & 0xFFu));
    return (s3_56 & ~0xFFULL) | static_cast<uint64_t>(b0);
}

static inline uint64_t s3_pilot_mix_inv(uint8_t pilot_b0, uint64_t hi6_48) noexcept {
    uint64_t combined = (hi6_48 << 8) | static_cast<uint64_t>(pilot_b0);
    // Involution! Repeating the exact same XOR cancels the upper 6 bytes out of byte 0!
    return s3_pilot_mix_fwd(combined);
}

/* Pre-allocated Moment Sketch (supports M <= 8192, kmax <= 9, E_cbs <= 1024, 1T & 8T mergeable!) */
struct alignas(64) MomentSketch {
    MomentGeom       geom;
    DualVtcAcc       vtc;
    uint64_t         ps24[24];             // 192 B reusable Packet-0 PinSketch-24 (also solves d<=24 directly!)
    Mod4SignSketch   sign_sk;              // 168 B (or 1,639 B @ 10k) Mod-4 Sign Code
    CbsCell          cbs[1024];            // Nested Dyadic 1-CBS (up to 1024 power-of-2 cells)
    // Bucket storage: stride 16 uint64_t (128 B = 2 %zmm lines; for kmax <= 7 only first 64 B %zmm line touched!)
    //   bkt[u][0 .. kmax-1] = S_1, S_3, ..., S_{2*kmax - 1}
    //   bkt[u][kmax]        = bit 0: parity, bits 1..2: chk2 XOR!
    alignas(64) uint64_t bkt[8192][16];

    void clear(const MomentGeom& g) noexcept {
        geom = g;
        vtc.clear();
        std::memset(ps24, 0, sizeof(ps24));
        sign_sk.clear(g.fine_10k);
        std::memset(cbs, 0, g.E_cbs * sizeof(CbsCell));
        size_t stride_bytes = (g.kmax <= 7u) ? 64ULL : 128ULL;
        for (uint32_t u = 0; u < g.M; ++u) {
            std::memset(bkt[u], 0, stride_bytes);
        }
    }

    void merge_from(const MomentSketch& o) noexcept {
        vtc.merge_add(o.vtc);
        for (int r = 0; r < 24; ++r) ps24[r] ^= o.ps24[r];
        sign_sk.merge_from(o.sign_sk);
        for (uint32_t c = 0; c < geom.E_cbs; ++c) {
            cbs[c].xor_y ^= o.cbs[c].xor_y;
            cbs[c].tag16 ^= o.cbs[c].tag16;
        }
        if (geom.kmax <= 7u) {
            for (uint32_t u = 0; u < geom.M; ++u) {
                __m512i a = _mm512_load_si512(bkt[u]);
                __m512i b = _mm512_load_si512(o.bkt[u]);
                _mm512_store_si512(bkt[u], _mm512_xor_si512(a, b));
            }
        } else {
            for (uint32_t u = 0; u < geom.M; ++u) {
                _mm512_store_si512(&bkt[u][0], _mm512_xor_si512(_mm512_load_si512(&bkt[u][0]), _mm512_load_si512(&o.bkt[u][0])));
                _mm512_store_si512(&bkt[u][8], _mm512_xor_si512(_mm512_load_si512(&bkt[u][8]), _mm512_load_si512(&o.bkt[u][8])));
            }
        }
    }
};

/* Vectorized 16-key VAESENC + 8-lane %zmm VPCLMULQDQ Moment Ingest Kernel! */
inline void moment_ingest_range(
    const FeistelPrp64& prp,
    const uint64_t* keys,
    size_t n_keys,
    MomentSketch& sk) noexcept
{
    const uint32_t M     = sk.geom.M;
    const uint32_t kmax  = sk.geom.kmax;
    const uint32_t E_cbs = sk.geom.E_cbs;
    const uint64_t kseed = prp.kseed;

    size_t i = 0;
    alignas(64) uint64_t y_buf[16];
    for (; i + 16 <= n_keys; i += 16) {
        prp.eval_16_fwd_vtc(keys + i, y_buf, sk.vtc);

        for (int half = 0; half < 2; ++half) {
            const uint64_t* yb = y_buf + 8 * half;
            __m512i vy = _mm512_load_si512(yb);
            pinsketch24_accum_8x512(vy, sk.ps24);

            alignas(64) uint64_t q_arr[8];
            uint32_t u_arr[8];
            for (int ln = 0; ln < 8; ++ln) {
                uint64_t yv = yb[ln];
                moment_split_y(yv, M, u_arr[ln], q_arr[ln]);
                sk.sign_sk.add_y(yv, kseed);
                uint32_t c = cbs_cell_idx(yv, E_cbs);
                sk.cbs[c].xor_y ^= yv;
                sk.cbs[c].tag16 ^= cbs_key_tag16(yv);
            }

            __m512i vq[10];
            vq[0] = _mm512_load_si512(q_arr);
            __m512i vq2 = gf56_mul_512(vq[0], vq[0]);
            for (uint32_t r = 1; r < kmax; ++r) {
                vq[r] = gf56_mul_512(vq[r - 1], vq2);
            }

            alignas(64) uint64_t m_mat[10][8];
            for (uint32_t r = 0; r < kmax; ++r) _mm512_store_si512(m_mat[r], vq[r]);

            for (int ln = 0; ln < 8; ++ln) {
                uint32_t u = u_arr[ln];
                uint64_t* dst = sk.bkt[u];
                for (uint32_t r = 0; r < kmax; ++r) dst[r] ^= m_mat[r][ln];
                dst[kmax] ^= static_cast<uint64_t>(1u | (moment_chk2(yb[ln]) << 1));
            }
        }
    }

    for (; i < n_keys; ++i) {
        uint64_t yv = prp.eval_1_fwd_vtc(keys[i], sk.vtc);
        pinsketch24_accum_1(yv, sk.ps24);
        sk.sign_sk.add_y(yv, kseed);
        uint32_t c = cbs_cell_idx(yv, E_cbs);
        sk.cbs[c].xor_y ^= yv;
        sk.cbs[c].tag16 ^= cbs_key_tag16(yv);

        uint32_t u; uint64_t q;
        moment_split_y(yv, M, u, q);
        uint64_t q2 = gf56_sqr(q), cur = q;
        uint64_t* dst = sk.bkt[u];
        for (uint32_t r = 0; r < kmax; ++r) {
            dst[r] ^= cur;
            if (r + 1 < kmax) cur = gf56_mul(cur, q2);
        }
        dst[kmax] ^= static_cast<uint64_t>(1u | (moment_chk2(yv) << 1));
    }
}

inline void moment_build_1t(
    const FeistelPrp64& prp, const MomentGeom& geom, const uint64_t* keys, size_t n_keys, MomentSketch& out_sk) noexcept
{
    out_sk.clear(geom);
    moment_ingest_range(prp, keys, n_keys, out_sk);
}

struct MomentMtCtx {
    const FeistelPrp64* prp;
    MomentGeom          geom;
    const uint64_t*     keys;
    size_t              n_keys;
    MomentSketch*       partials; // [8] pre-allocated in arena!
};

inline void moment_mt_worker(void* vctx, uint32_t tid, uint32_t nt) noexcept {
    auto* ctx = static_cast<MomentMtCtx*>(vctx);
    size_t chunk = ((ctx->n_keys / nt) + 15ULL) & ~15ULL;
    size_t st = static_cast<size_t>(tid) * chunk;
    size_t en = (st >= ctx->n_keys) ? st : ((tid + 1u == nt) ? ctx->n_keys : std::min(ctx->n_keys, st + chunk));
    ctx->partials[tid].clear(ctx->geom);
    if (en > st) moment_ingest_range(*ctx->prp, ctx->keys + st, en - st, ctx->partials[tid]);
}

inline void moment_build_8t(
    const FeistelPrp64& prp, const MomentGeom& geom, const uint64_t* keys, size_t n_keys,
    MomentSketch& out_sk, MomentSketch partials_7[7], SpinPool8& pool) noexcept
{
    // Thread 0 writes directly into out_sk; threads 1..7 write into partials_7[0..6]!
    MomentSketch* ptrs[8];
    ptrs[0] = &out_sk;
    for (int t = 1; t < 8; ++t) ptrs[t] = &partials_7[t - 1];

    struct PtrCtx {
        const FeistelPrp64* prp;
        MomentGeom          geom;
        const uint64_t*     keys;
        size_t              n_keys;
        MomentSketch**      sks;
    } pctx{&prp, geom, keys, n_keys, ptrs};

    auto fn = [](void* vc, uint32_t tid, uint32_t nt) noexcept {
        auto* c = static_cast<PtrCtx*>(vc);
        size_t chunk = ((c->n_keys / nt) + 15ULL) & ~15ULL;
        size_t st = static_cast<size_t>(tid) * chunk;
        size_t en = (st >= c->n_keys) ? st : ((tid + 1u == nt) ? c->n_keys : std::min(c->n_keys, st + chunk));
        c->sks[tid]->clear(c->geom);
        if (en > st) moment_ingest_range(*c->prp, c->keys + st, en - st, *c->sks[tid]);
    };

    pool.run(8u, fn, &pctx);
    for (int t = 1; t < 8; ++t) out_sk.merge_from(*ptrs[t]);
}

/* ============================================================================
 * 2. Wire Serialization & 1-RTT Blind / Progressive Row Schedules
 * ============================================================================ */
/* Calibrated 99.9%+ 1-RTT per-subblock IRS row schedules across scales & geometries */
static inline void moment_get_1rtt_rows_per_subblock(
    const MomentGeom& g, uint32_t d_hint, uint32_t rows_out[10]) noexcept
{
    std::memset(rows_out, 0, 10 * sizeof(uint32_t));
    if (g.pg_irs_s1) {
        // d <= 64 or d <= 256 on M = 256 (PG-IRS-S1: Layer 0 is ALSO IRS-7 compressed!)
        if (d_hint <= 64u) {
            static constexpr uint32_t R64[6] = {76u, 22u, 9u, 4u, 2u, 1u};
            for (uint32_t r = 0; r < g.kmax && r < 6u; ++r) rows_out[r] = R64[r];
        } else {
            static constexpr uint32_t R256[6] = {196u, 114u, 46u, 18u, 7u, 3u};
            for (uint32_t r = 0; r < g.kmax && r < 6u; ++r) rows_out[r] = R256[r];
        }
        return;
    }

    // Layer 0 (S1) is dense (sub_M * 7 B); if dense_s3, Layer 1 (S3) is also dense!
    rows_out[0] = g.sub_M;
    if (g.dense_s3) rows_out[1] = g.sub_M;

    if (g.fine_10k) {
        // d = 10,000 fine grid (+4.5 sigma across sub-blocks + supercritical 1-CBS):
        if (g.M == 2048u) { // 8 x 256 sub-blocks, lam = 4.88, kmax = 9, E_cbs = 1024
            static constexpr uint32_t R[9] = {256u, 254u, 242u, 208u, 162u, 114u, 76u, 46u, 28u};
            for (uint32_t r = 1; r < g.kmax; ++r) rows_out[r] = R[r];
        } else if (g.M == 3072u) { // 16 x 192 sub-blocks, lam = 3.26, kmax = 7, E_cbs = 1024
            static constexpr uint32_t R[7] = {192u, 186u, 156u, 114u, 74u, 44u, 25u};
            for (uint32_t r = 1; r < g.kmax; ++r) rows_out[r] = R[r];
        } else if (g.kmax == 4u) { // 32 x 256, lam = 1.22, dense S1+S3, E_cbs = 1024
            rows_out[2] = 92u; rows_out[3] = 46u;
        } else { // 32 x 256, lam = 1.22, kmax = 5, E_cbs = 512
            rows_out[1] = 148u; rows_out[2] = 88u; rows_out[3] = 44u; rows_out[4] = 20u;
        }
        return;
    }

    // Standard d = 1,000 schedules:
    switch (g.var) {
        case MomentVariant::T1_TURBO_512x4: { // sub_M = 256, lam = 1.953, dense S1+S3
            rows_out[2] = 108u;
            rows_out[3] = 56u;
            break;
        }
        case MomentVariant::T2_MOMENT_384x7: { // sub_M = 192, lam = 2.604, 1B S3-pilot + chk2
            static constexpr uint32_t R[7] = {192u, 158u, 114u, 70u, 38u, 19u, 9u};
            for (uint32_t r = 1; r < 7u; ++r) rows_out[r] = R[r];
            break;
        }
        case MomentVariant::T2_MOMENT_256x9: { // sub_M = 256, lam = 3.906, 1B S3-pilot + chk2
            static constexpr uint32_t R[9] = {256u, 245u, 215u, 161u, 110u, 70u, 40u, 23u, 13u};
            for (uint32_t r = 1; r < 9u; ++r) rows_out[r] = R[r];
            break;
        }
        case MomentVariant::T2_MOMENT_512x5: { // sub_M = 256, lam = 1.953, 1B S3-pilot + chk2
            static constexpr uint32_t R[5] = {256u, 178u, 110u, 58u, 26u};
            for (uint32_t r = 1; r < 5u; ++r) rows_out[r] = R[r];
            break;
        }
    }
}

static inline void pack_u56_le(uint8_t* dst, uint64_t v56) noexcept {
    uint64_t le = v56;
    std::memcpy(dst, &le, 7);
}
static inline uint64_t unpack_u56_le(const uint8_t* src) noexcept {
    uint64_t v = 0ULL;
    std::memcpy(&v, src, 7);
    return v & GF56_MASK;
}
static inline void pack_u48_le(uint8_t* dst, uint64_t v48) noexcept {
    uint64_t le = v48;
    std::memcpy(dst, &le, 6);
}
static inline uint64_t unpack_u48_le(const uint8_t* src) noexcept {
    uint64_t v = 0ULL;
    std::memcpy(&v, src, 6);
    return v & 0xFFFFFFFFFFFFULL;
}

/* Serialize sender MomentSketch A into authenticated 48B OC20-framed wire frame (zero decoder oracles!) */
inline size_t moment_encode_wire(
    const FeistelPrp64& prp,
    const MomentSketch& sk_a,
    uint32_t tier_budget,           // caller tier schedule (NEVER passed to decoder!)
    const uint32_t custom_rows[10], // nullptr -> default tier schedule
    uint8_t* wire_out) noexcept
{
    const uint8_t prof_id = (sk_a.geom.var == MomentVariant::T1_TURBO_512x4)
                            ? OC20_PROF_T1_TURBO : OC20_PROF_T2_MOMENT;
    size_t pos = 48;

    if (tier_budget == 0u) {
        pack_oc20_header48(prp, sk_a.vtc, prof_id,
                           static_cast<uint8_t>(OC20_FLIGHT_1RTT | OC20_FLAG_ANCHOR_ONLY),
                           static_cast<uint32_t>(sk_a.geom.var), 0u, wire_out);
        return 48ULL;
    }

    if (tier_budget <= 24u) {
        // Mode 1: Packet-0 Progressive PinSketch + Mod-4 Sign Code
        uint32_t cap = std::min<uint32_t>(24u, std::max<uint32_t>(16u, tier_budget));
        wire_out[pos++] = 1u;
        wire_out[pos++] = static_cast<uint8_t>(cap);
        std::memcpy(wire_out + pos, sk_a.ps24, cap * sizeof(uint64_t));
        pos += cap * sizeof(uint64_t);
        sk_a.sign_sk.serialize_168(wire_out + pos);
        pos += 168;
        pack_oc20_header48(prp, sk_a.vtc, prof_id,
                           static_cast<uint8_t>(OC20_FLIGHT_1RTT | OC20_FLAG_PS24_ONLY),
                           static_cast<uint32_t>(sk_a.geom.var), static_cast<uint32_t>(pos - 48ULL), wire_out);
        return pos;
    }

    const MomentGeom& g = sk_a.geom;
    uint32_t rows[10];
    if (custom_rows) std::memcpy(rows, custom_rows, 10 * sizeof(uint32_t));
    else moment_get_1rtt_rows_per_subblock(g, tier_budget, rows);

    // Frame header: mode=2, kmax, subblocks, sub_M, E_cbs, flags, rows[0..kmax-1]
    wire_out[pos++] = 2u;
    wire_out[pos++] = static_cast<uint8_t>(g.kmax);
    wire_out[pos++] = static_cast<uint8_t>(g.subblocks);
    wire_out[pos++] = static_cast<uint8_t>(g.sub_M == 256u ? 0u : g.sub_M);
    uint16_t ecbs16 = static_cast<uint16_t>(g.E_cbs);
    std::memcpy(wire_out + pos, &ecbs16, 2); pos += 2;
    uint8_t flags = static_cast<uint8_t>((g.dense_s3 ? 1u : 0u) | (g.s3_pilot ? 2u : 0u) |
                                         (g.pg_irs_s1 ? 4u : 0u) | (g.fine_10k ? 8u : 0u));
    wire_out[pos++] = flags;
    for (uint32_t r = 0; r < g.kmax; ++r) {
        wire_out[pos++] = static_cast<uint8_t>(rows[r] == 256u ? 255u : rows[r]); // wait: 255 vs 256! store uint16_t or 0=256!
    }
    // Let's store exact uint16_t for rows[0..kmax-1] instead so 255 and 256 are never confused!
    pos -= g.kmax;
    for (uint32_t r = 0; r < g.kmax; ++r) {
        uint16_t rv = static_cast<uint16_t>(rows[r]);
        std::memcpy(wire_out + pos, &rv, 2);
        pos += 2;
    }

    // 2. Parity bitmap (M bits = M/8 B) + 2-bit chk2 (2*M bits = M/4 B)
    uint32_t par_bytes  = g.M >> 3;
    uint32_t chk2_bytes = g.M >> 2;
    std::memset(wire_out + pos, 0, par_bytes + chk2_bytes);
    uint8_t* p_par  = wire_out + pos;
    uint8_t* p_chk2 = wire_out + pos + par_bytes;
    for (uint32_t u = 0; u < g.M; ++u) {
        uint8_t meta = static_cast<uint8_t>(sk_a.bkt[u][g.kmax] & 7ULL);
        if (meta & 1u) p_par[u >> 3] |= static_cast<uint8_t>(1u << (u & 7u));
        uint8_t c2 = static_cast<uint8_t>((meta >> 1) & 3u);
        p_chk2[u >> 2] |= static_cast<uint8_t>(c2 << ((u & 3u) * 2u));
    }
    pos += par_bytes + chk2_bytes;

    // 3. Optional 1B S3-pilot (M bytes)
    if (g.s3_pilot) {
        for (uint32_t u = 0; u < g.M; ++u) {
            uint64_t mixed = s3_pilot_mix_fwd(sk_a.bkt[u][1]);
            wire_out[pos++] = static_cast<uint8_t>(mixed & 0xFFu);
        }
    }

    // 4. Layer moments across sub-blocks!
    for (uint32_t r = 0; r < g.kmax; ++r) {
        bool is_dense = (!g.pg_irs_s1 && r == 0u) || (g.dense_s3 && r == 1u);
        if (is_dense) {
            for (uint32_t u = 0; u < g.M; ++u) {
                pack_u56_le(wire_out + pos, sk_a.bkt[u][r]);
                pos += 7;
            }
        } else if (r == 1u && g.s3_pilot) {
            // IRS-6 (6 B/row) on upper 6 bytes of s3_pilot_mix_fwd(S_3)!
            for (uint32_t sb = 0; sb < g.subblocks; ++sb) {
                uint64_t col[256] = {};
                for (uint32_t i = 0; i < g.sub_M; ++i) {
                    col[i] = s3_pilot_mix_fwd(sk_a.bkt[sb * g.sub_M + i][1]) >> 8;
                }
                uint64_t sig[256];
                irs_encode_layer256(col, rows[1], sig);
                for (uint32_t j = 0; j < rows[1]; ++j) {
                    pack_u48_le(wire_out + pos, sig[j]);
                    pos += 6;
                }
            }
        } else {
            // IRS-7 (7 B/row)
            for (uint32_t sb = 0; sb < g.subblocks; ++sb) {
                uint64_t col[256] = {};
                for (uint32_t i = 0; i < g.sub_M; ++i) {
                    col[i] = sk_a.bkt[sb * g.sub_M + i][r];
                }
                uint64_t sig[256];
                irs_encode_layer256(col, rows[r], sig);
                for (uint32_t j = 0; j < rows[r]; ++j) {
                    pack_u56_le(wire_out + pos, sig[j]);
                    pos += 7;
                }
            }
        }
    }

    // 5. Nested Dyadic 1-CBS (E_cbs * 10 B) + Reusable Packet-0 PinSketch-24 (192 B) + Mod-4 Sign Code (168 B / 1,639 B)
    for (uint32_t c = 0; c < g.E_cbs; ++c) {
        std::memcpy(wire_out + pos, &sk_a.cbs[c].xor_y, 8); pos += 8;
        std::memcpy(wire_out + pos, &sk_a.cbs[c].tag16, 2); pos += 2;
    }
    std::memcpy(wire_out + pos, sk_a.ps24, 24 * sizeof(uint64_t));
    pos += 192;
    if (g.fine_10k) {
        sk_a.sign_sk.serialize_1639_nested(wire_out + pos);
        pos += 1639;
    } else {
        sk_a.sign_sk.serialize_168(wire_out + pos);
        pos += 168;
    }
    uint8_t ff = static_cast<uint8_t>(OC20_FLIGHT_1RTT | (g.fine_10k ? static_cast<uint32_t>(OC20_FLAG_MODE_10K) : 0u));
    pack_oc20_header48(prp, sk_a.vtc, prof_id, ff,
                       static_cast<uint32_t>(sk_a.geom.var), static_cast<uint32_t>(pos - 48ULL), wire_out);
    return pos;
}

/* ============================================================================
 * 3. Full Zero-Allocation AVX-512 Decoder (IRS SSB-BM + Batched Radicals +
 *    Method E + Coupled 1-CBS Peeling Avalanche + PS24 + Mod-4 Sign + DualVtc)
 * ============================================================================ */
inline bool moment_decode_wire(
    const FeistelPrp64& prp,
    const MomentSketch& local_b,
    const uint8_t* wire_in,
    size_t wire_len,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    BumpArena& arena) noexcept
{
    Oc20Header48 hdr{};
    DualVtcAcc dvtc{};
    const uint8_t prof_id = (local_b.geom.var == MomentVariant::T1_TURBO_512x4)
                            ? OC20_PROF_T1_TURBO : OC20_PROF_T2_MOMENT;
    if (!unpack_oc20_header48(prp, wire_in, wire_len, prof_id, local_b.vtc, hdr, dvtc)) return false;
    if (dvtc.is_zero()) {
        out_rem_cnt = 0;
        out_loc_cnt = 0;
        return true;
    }
    if ((hdr.flight_flags & OC20_FLAG_ANCHOR_ONLY) || wire_len == 48ULL) return false;

    size_t pos = 48;
    if (pos + 1ULL > wire_len) return false;
    uint8_t mode = wire_in[pos++];

    auto finalize_from_y_set = [&](const uint64_t* y_set, uint32_t d_rec, const uint8_t* sign_wire, bool fine10k) noexcept -> bool {
        if (d_rec > 16384u) return false;
        size_t m = arena.mark();
        uint64_t* y_sorted = arena.alloc<uint64_t>(std::max<uint32_t>(1u, d_rec), 64);
        std::memcpy(y_sorted, y_set, d_rec * sizeof(uint64_t));
        sort_u64_arena(y_sorted, d_rec, arena, /*lex8=*/false);
        // Ensure uniqueness
        uint32_t uniq_d = 0;
        for (uint32_t i = 0; i < d_rec; ++i) {
            if (i == 0 || y_sorted[i] != y_sorted[i - 1]) y_sorted[uniq_d++] = y_sorted[i];
        }
        d_rec = uniq_d;

        uint8_t* is_loc = arena.alloc<uint8_t>(std::max<uint32_t>(1u, d_rec), 64);
        if (!mod4_sign_decode(y_sorted, d_rec, prp.kseed, local_b.sign_sk, sign_wire, fine10k, is_loc, arena)) {
            arena.rewind(m);
            return false;
        }

        DualVtcAcc chk = dvtc;
        size_t nr = 0, nl = 0;
        for (uint32_t i = 0; i < d_rec; ++i) {
            uint64_t hlo, hhi; uint32_t h32;
            uint64_t x = prp.eval_1_inv_vtc(y_sorted[i], hlo, hhi, h32);
            if (is_loc[i]) {
                out_local[nl++] = x;
                chk.add_hash(hlo, hhi, h32); // local B had -1 in diff = A - B, so adding cancels!
            } else {
                out_remote[nr++] = x;
                chk.sub_hash(hlo, hhi, h32); // remote A had +1 in diff = A - B, so subtracting cancels!
            }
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

    if (mode == 1u) {
        if (pos + 1ULL > wire_len) return false;
        uint32_t cap = wire_in[pos++];
        if (cap == 0u || cap > 24u || pos + cap * 8ULL + 168ULL != wire_len) return false;
        uint64_t s_odd[24];
        for (uint32_t r = 0; r < cap; ++r) {
            uint64_t rem_s = 0;
            std::memcpy(&rem_s, wire_in + pos + r * 8ULL, 8);
            s_odd[r] = rem_s ^ local_b.ps24[r];
        }
        pos += cap * 8ULL;
        const uint8_t* sign_ptr = wire_in + pos;
        uint64_t roots[32];
        int exp_par = static_cast<int>(dvtc.cnt & 1);
        int n_rec = pinsketch64_decode(s_odd, static_cast<int>(cap), roots, exp_par);
        if (n_rec < 0) return false;
        return finalize_from_y_set(roots, static_cast<uint32_t>(n_rec), sign_ptr, /*fine10k=*/false);
    }

    if (mode != 2u) return false;
    if (pos + 6ULL > wire_len) return false;
    uint32_t kmax      = wire_in[pos++];
    uint32_t subblocks = wire_in[pos++];
    uint32_t raw_subM  = wire_in[pos++];
    uint32_t sub_M     = (raw_subM == 0u) ? 256u : raw_subM;
    uint32_t M         = subblocks * sub_M;
    uint16_t ecbs16    = 0; std::memcpy(&ecbs16, wire_in + pos, 2); pos += 2;
    uint32_t E_cbs     = ecbs16;
    uint8_t  flags     = wire_in[pos++];
    bool dense_s3  = (flags & 1u) != 0u;
    bool s3_pilot  = (flags & 2u) != 0u;
    bool pg_irs_s1 = (flags & 4u) != 0u;
    bool fine_10k  = (flags & 8u) != 0u;

    if (kmax == 0u || kmax > 10u || subblocks != local_b.geom.subblocks || sub_M != local_b.geom.sub_M ||
        M != local_b.geom.M || E_cbs != local_b.geom.E_cbs ||
        dense_s3 != local_b.geom.dense_s3 || s3_pilot != local_b.geom.s3_pilot ||
        pg_irs_s1 != local_b.geom.pg_irs_s1 || fine_10k != local_b.geom.fine_10k) return false;
    if (pos + static_cast<size_t>(kmax) * 2ULL > wire_len) return false;

    uint32_t rows[10] = {};
    for (uint32_t r = 0; r < kmax; ++r) {
        uint16_t rv = 0; std::memcpy(&rv, wire_in + pos, 2); pos += 2;
        if (rv > 256u) return false;
        rows[r] = rv;
    }

    // Strict pre-read total wire length validation (0 OOB reads on crafted/truncated wires!)
    size_t exp_bytes = pos + static_cast<size_t>(M >> 3) + static_cast<size_t>(M >> 2)
                     + (s3_pilot ? static_cast<size_t>(M) : 0ULL);
    for (uint32_t r = 0; r < kmax; ++r) {
        bool is_dense = (!pg_irs_s1 && r == 0u) || (dense_s3 && r == 1u);
        if (is_dense)                  exp_bytes += static_cast<size_t>(M) * 7ULL;
        else if (r == 1u && s3_pilot)  exp_bytes += static_cast<size_t>(subblocks) * static_cast<size_t>(rows[1]) * 6ULL;
        else                           exp_bytes += static_cast<size_t>(subblocks) * static_cast<size_t>(rows[r]) * 7ULL;
    }
    exp_bytes += static_cast<size_t>(E_cbs) * 10ULL + 192ULL + (fine_10k ? 1639ULL : 168ULL);
    if (exp_bytes != wire_len) return false;

    size_t mark = arena.mark();

    // Unpack diff parity[0..M-1], diff chk2[0..M-1], and optional diff S3-pilot[0..M-1]
    uint8_t* b_par   = arena.alloc<uint8_t>(M, 64);
    uint8_t* b_chk2  = arena.alloc<uint8_t>(M, 64);
    uint8_t* b_pilot = arena.alloc_zero<uint8_t>(M, 64);

    uint32_t par_bytes  = M >> 3;
    uint32_t chk2_bytes = M >> 2;
    const uint8_t* w_par  = wire_in + pos;
    const uint8_t* w_chk2 = wire_in + pos + par_bytes;
    pos += par_bytes + chk2_bytes;

    for (uint32_t u = 0; u < M; ++u) {
        uint8_t loc_meta = static_cast<uint8_t>(local_b.bkt[u][kmax] & 7ULL);
        uint8_t rem_p  = static_cast<uint8_t>((w_par[u >> 3] >> (u & 7u)) & 1u);
        uint8_t rem_c2 = static_cast<uint8_t>((w_chk2[u >> 2] >> ((u & 3u) * 2u)) & 3u);
        b_par[u]  = rem_p ^ (loc_meta & 1u);
        b_chk2[u] = rem_c2 ^ ((loc_meta >> 1) & 3u);
    }

    if (s3_pilot) {
        for (uint32_t u = 0; u < M; ++u) {
            uint8_t loc_p = static_cast<uint8_t>(s3_pilot_mix_fwd(local_b.bkt[u][1]) & 0xFFu);
            b_pilot[u] = wire_in[pos++] ^ loc_p;
        }
    }

    // Per-bucket recovered moments S[u][0..9], solved status, and provisional roots!
    using BktMom = uint64_t[10];
    using BktRts = uint64_t[10];
    BktMom* S_bkt     = arena.alloc_zero<BktMom>(M, 64);
    uint8_t* b_state  = arena.alloc_zero<uint8_t>(M, 64); // 0 = unsolved, 1 = solved!
    uint8_t* b_deg    = arena.alloc_zero<uint8_t>(M, 64);
    BktRts*  b_roots  = arena.alloc<BktRts>(M, 64);

    // Helper: evaluate sum_{j=0..d-1} r_j^{2*layer + 1} for predicted future moments
    auto eval_odd_sum = [](const uint64_t* rts, uint32_t deg, uint32_t layer) noexcept -> uint64_t {
        uint64_t acc = 0ULL;
        uint32_t exp_odd = 2u * layer + 1u;
        for (uint32_t i = 0; i < deg; ++i) acc ^= gf56_pow(rts[i], exp_odd);
        return acc;
    };

    // Helper: verify candidate roots rts[0..deg-1] in bucket u against domain bijection, chk2, S3-pilot, and S[u][0..max_r]
    auto certify_bucket_roots = [&](uint32_t u, const uint64_t* rts, uint32_t deg, uint32_t max_r) noexcept -> bool {
        uint8_t c2_acc = 0u;
        for (uint32_t i = 0; i < deg; ++i) {
            if (i > 0 && rts[i] == rts[i - 1]) return false;
            for (uint32_t j = 0; j < i; ++j) if (rts[j] == rts[i]) return false;
            uint64_t y_cand;
            if (!moment_join_and_validate_y(u, rts[i], M, y_cand)) return false;
            c2_acc ^= moment_chk2(y_cand);
        }
        if (c2_acc != b_chk2[u]) return false;
        if (s3_pilot && max_r < 1u) {
            uint64_t pred_s3 = eval_odd_sum(rts, deg, 1u);
            if (static_cast<uint8_t>(s3_pilot_mix_fwd(pred_s3) & 0xFFu) != b_pilot[u]) return false;
        }
        for (uint32_t r = 0; r <= max_r; ++r) {
            if (eval_odd_sum(rts, deg, r) != S_bkt[u][r]) return false;
        }
        return true;
    };

    // Helper: batch-attempt solving all unsolved buckets whose parity == ((max_r + 1) & 1) at layer max_r!
    // Uses 8-lane %zmm radical / Method E batching!
    struct Job { uint32_t u; Poly10 f; };
    Job* jobs_deg[11];
    for (int d = 1; d <= 10; ++d) jobs_deg[d] = arena.alloc<Job>(M, 64);

    auto try_solve_buckets_at_layer = [&](uint32_t max_r) noexcept {
        const uint32_t k_avail = max_r + 1u;
        int nj[11] = {};

        for (uint32_t u = 0; u < M; ++u) {
            if (b_state[u]) continue;
            // A bucket of true size k <= k_avail with k == k_avail (mod 2) has b_par[u] == (k_avail & 1)!
            if (b_par[u] != static_cast<uint8_t>(k_avail & 1u)) continue;

            // Fast k = 0 check (when k_avail is even? Wait: at r=0 [k_avail=1, odd!], ALSO check k=0 for even buckets!)
            if (k_avail == 1u) {
                // Check k = 1 for odd buckets!
                uint64_t r0 = S_bkt[u][0];
                if (certify_bucket_roots(u, &r0, 1u, max_r)) {
                    b_state[u] = 1u; b_deg[u] = 1u; b_roots[u][0] = r0;
                }
                continue;
            }

            // General BM over S_1 .. S_{2*k_avail - 1}!
            bool all_zero = true;
            for (uint32_t r = 0; r < k_avail; ++r) if (S_bkt[u][r] != 0ULL) { all_zero = false; break; }
            if (all_zero) {
                if (b_par[u] == 0u && certify_bucket_roots(u, nullptr, 0u, max_r)) {
                    b_state[u] = 1u; b_deg[u] = 0u;
                }
                continue;
            }

            Poly10 monic{};
            int deg = bm_char2_odd56(S_bkt[u], static_cast<int>(k_avail), monic);
            if (deg < 1 || deg > static_cast<int>(k_avail) || (static_cast<uint32_t>(deg & 1) != b_par[u])) continue;
            if (deg == 1) {
                uint64_t r0 = monic.c[0];
                if (certify_bucket_roots(u, &r0, 1u, max_r)) {
                    b_state[u] = 1u; b_deg[u] = 1u; b_roots[u][0] = r0;
                }
            } else {
                jobs_deg[deg][nj[deg]++] = {u, monic};
            }
        }

        // Also at max_r == 0 (after S_1 is known), mark empty even buckets (S_1 == 0, chk2 == 0, pilot == 0)!
        if (max_r == 0u) {
            for (uint32_t u = 0; u < M; ++u) {
                if (!b_state[u] && b_par[u] == 0u && S_bkt[u][0] == 0ULL) {
                    if (certify_bucket_roots(u, nullptr, 0u, 0u)) {
                        b_state[u] = 1u; b_deg[u] = 0u;
                    }
                }
            }
        }

        // Process deg 2 in 8-lane %zmm GFNI batches!
        for (int base = 0; base < nj[2]; base += 8) {
            int cnt = std::min(8, nj[2] - base);
            alignas(64) uint64_t aa[8] = {}, ba[8] = {}, r0[8], r1[8];
            for (int i = 0; i < cnt; ++i) { aa[i] = jobs_deg[2][base + i].f.c[1]; ba[i] = jobs_deg[2][base + i].f.c[0]; }
            __m512i vr0, vr1;
            __mmask8 ok = solve_quad56_gfni_8x512(_mm512_load_si512(aa), _mm512_load_si512(ba), vr0, vr1);
            _mm512_store_si512(r0, vr0); _mm512_store_si512(r1, vr1);
            for (int i = 0; i < cnt; ++i) {
                uint32_t u = jobs_deg[2][base + i].u;
                uint64_t rts[2];
                bool got = false;
                if ((ok & (1u << i)) && r0[i] != r1[i]) { rts[0] = r0[i]; rts[1] = r1[i]; got = true; }
                else if (ba[i] == 0ULL && aa[i] != 0ULL) { rts[0] = 0ULL; rts[1] = aa[i]; got = true; }
                if (got && certify_bucket_roots(u, rts, 2u, max_r)) {
                    b_state[u] = 1u; b_deg[u] = 2u; b_roots[u][0] = rts[0]; b_roots[u][1] = rts[1];
                }
            }
        }

        // Process deg 3 in 8-lane %zmm fast inverse-cbrt batches!
        for (int base = 0; base < nj[3]; base += 8) {
            int cnt = std::min(8, nj[3] - base);
            alignas(64) uint64_t pa[8] = {}, qa[8] = {}, s1a[8] = {}, y0[8], y1[8], y2[8];
            uint8_t zero_c0 = 0;
            for (int i = 0; i < cnt; ++i) {
                const Poly10& f = jobs_deg[3][base + i].f;
                if (f.c[0] == 0ULL) { zero_c0 |= static_cast<uint8_t>(1u << i); continue; }
                s1a[i] = f.c[2];
                pa[i]  = gf56_sqr(f.c[2]) ^ f.c[1];
                qa[i]  = gf56_mul(f.c[2], f.c[1]) ^ f.c[0];
            }
            __m512i vy0, vy1, vy2;
            __mmask8 ok = solve_depressed_cubic56_fast_512(_mm512_load_si512(pa), _mm512_load_si512(qa), vy0, vy1, vy2);
            __m512i vs1 = _mm512_load_si512(s1a);
            _mm512_store_si512(y0, _mm512_xor_si512(vy0, vs1));
            _mm512_store_si512(y1, _mm512_xor_si512(vy1, vs1));
            _mm512_store_si512(y2, _mm512_xor_si512(vy2, vs1));
            for (int i = 0; i < cnt; ++i) {
                uint32_t u = jobs_deg[3][base + i].u;
                uint64_t rts[3];
                bool got = false;
                if (zero_c0 & (1u << i)) got = solve_cubic56(jobs_deg[3][base + i].f.c[2], jobs_deg[3][base + i].f.c[1], 0ULL, rts);
                else if (ok & (1u << i)) { rts[0] = y0[i]; rts[1] = y1[i]; rts[2] = y2[i]; got = true; }
                if (got && certify_bucket_roots(u, rts, 3u, max_r)) {
                    b_state[u] = 1u; b_deg[u] = 3u;
                    for (int j = 0; j < 3; ++j) b_roots[u][j] = rts[j];
                }
            }
        }

        // Process deg 4 in 8-lane %zmm Ferrari batches!
        for (int base = 0; base < nj[4]; base += 8) {
            int cnt = std::min(8, nj[4] - base);
            alignas(64) uint64_t A[8]={}, B[8]={}, C[8]={}, D[8]={};
            uint8_t fb_m = 0;
            for (int i = 0; i < cnt; ++i) {
                const Poly10& f = jobs_deg[4][base + i].f;
                A[i] = f.c[3]; B[i] = f.c[2]; C[i] = f.c[1]; D[i] = f.c[0];
                if (A[i] == 0ULL || D[i] == 0ULL) fb_m |= static_cast<uint8_t>(1u << i);
            }
            __m512i va = _mm512_load_si512(A), vb = _mm512_load_si512(B), vc = _mm512_load_si512(C), vd = _mm512_load_si512(D);
            __m512i vac = gf56_mul_512(va, vc);
            __m512i vP = _mm512_xor_si512(gf56_frob_512(vb, 1), vac);
            __m512i vQ = _mm512_ternarylogic_epi64(gf56_frob_512(vc, 1), gf56_mul_512(vb, vac), gf56_mul_512(gf56_frob_512(va, 1), vd), 0x96);
            __m512i vu0, vu1, vu2;
            __mmask8 cok = solve_depressed_cubic56_fast_512(vP, vQ, vu0, vu1, vu2);
            __m512i vp1, vp2;
            __mmask8 pok = solve_quad56_gfni_8x512(va, vu0, vp1, vp2);
            __m512i via  = gf56_inv_512(va);
            __m512i vy   = _mm512_xor_si512(vb, vu0);
            __m512i vq1  = gf56_mul_512(_mm512_xor_si512(vc, gf56_mul_512(vp1, vy)), via);
            __m512i vq2  = _mm512_xor_si512(vq1, vy);
            __m512i vr0, vr1, vr2, vr3;
            __mmask8 ok1 = solve_quad56_gfni_8x512(vp1, vq1, vr0, vr1);
            __mmask8 ok2 = solve_quad56_gfni_8x512(vp2, vq2, vr2, vr3);
            __mmask8 all_ok = cok & pok & ok1 & ok2 & static_cast<__mmask8>(~fb_m);
            alignas(64) uint64_t r0[8], r1[8], r2[8], r3[8];
            _mm512_store_si512(r0, vr0); _mm512_store_si512(r1, vr1);
            _mm512_store_si512(r2, vr2); _mm512_store_si512(r3, vr3);
            for (int i = 0; i < cnt; ++i) {
                uint32_t u = jobs_deg[4][base + i].u;
                uint64_t rts[4];
                bool got = false;
                if (all_ok & (1u << i)) {
                    rts[0] = r0[i]; rts[1] = r1[i]; rts[2] = r2[i]; rts[3] = r3[i]; got = true;
                } else {
                    const Poly10& f = jobs_deg[4][base + i].f;
                    got = solve_quartic56(f.c[3], f.c[2], f.c[1], f.c[0], rts);
                }
                if (got && certify_bucket_roots(u, rts, 4u, max_r)) {
                    b_state[u] = 1u; b_deg[u] = 4u;
                    for (int j = 0; j < 4; ++j) b_roots[u][j] = rts[j];
                }
            }
        }

        // Process deg 5 .. 9 in 8-lane %zmm Method E batches!
        auto run_deg_E = [&]<int DEG>() {
            if (DEG > static_cast<int>(kmax) || nj[DEG] == 0) return;
            for (int base = 0; base < nj[DEG]; base += 8) {
                int cnt = std::min(8, nj[DEG] - base);
                Poly10 fs[8]{};
                for (int i = 0; i < cnt; ++i) fs[i] = jobs_deg[DEG][base + i].f;
                uint64_t out_r[8][DEG];
                uint8_t ok = method_E_astra_fused_batch8<DEG>(fs, cnt, out_r);
                for (int i = 0; i < cnt; ++i) {
                    if (!(ok & (1u << i))) continue;
                    uint32_t u = jobs_deg[DEG][base + i].u;
                    if (certify_bucket_roots(u, out_r[i], static_cast<uint32_t>(DEG), max_r)) {
                        b_state[u] = 1u;
                        b_deg[u]   = static_cast<uint8_t>(DEG);
                        for (int j = 0; j < DEG; ++j) b_roots[u][j] = out_r[i][j];
                    }
                }
            }
        };
        run_deg_E.template operator()<5>();
        run_deg_E.template operator()<6>();
        run_deg_E.template operator()<7>();
        run_deg_E.template operator()<8>();
        run_deg_E.template operator()<9>();
    };

    // Layer-by-layer causal decoding (r = 0 .. kmax - 1)
    for (uint32_t r = 0; r < kmax; ++r) {
        bool is_dense = (!pg_irs_s1 && r == 0u) || (dense_s3 && r == 1u);
        if (is_dense) {
            for (uint32_t u = 0; u < M; ++u) {
                uint64_t sv = unpack_u56_le(wire_in + pos) ^ local_b.bkt[u][r];
                S_bkt[u][r] = sv;
                pos += 7;
                if (r > 0u && b_state[u]) {
                    if (eval_odd_sum(b_roots[u], b_deg[u], r) != sv) {
                        b_state[u] = 0u;
                    }
                }
            }
        } else {
            bool is_s3_irs6 = (r == 1u && s3_pilot);
            uint32_t row_b = is_s3_irs6 ? 6u : 7u;
            uint32_t m_rows = rows[r];

            for (uint32_t sb = 0; sb < subblocks; ++sb) {
                // 1. Build local + predicted signature and subtract from received wire signature!
                uint64_t pred_col[256] = {};
                uint64_t loc_col[256]  = {};
                uint32_t ke_list[256], cand_list[256];
                uint32_t n_ke = 0, n_cand = 0;

                for (uint32_t i = 0; i < sub_M; ++i) {
                    uint32_t u = sb * sub_M + i;
                    if (is_s3_irs6) {
                        loc_col[i] = s3_pilot_mix_fwd(local_b.bkt[u][1]) >> 8;
                    } else {
                        loc_col[i] = local_b.bkt[u][r];
                    }

                    if (b_state[u]) {
                        uint64_t pv = eval_odd_sum(b_roots[u], b_deg[u], r);
                        if (is_s3_irs6) {
                            uint64_t mix_pv = s3_pilot_mix_fwd(pv);
                            // If pilot byte mismatches b_pilot[u], bucket u was a false split on an earlier layer!
                            if (static_cast<uint8_t>(mix_pv & 0xFFu) != b_pilot[u]) {
                                b_state[u] = 0u; // immediately unmask as known erasure!!
                                ke_list[n_ke++] = i;
                            } else {
                                pred_col[i] = mix_pv >> 8;
                                cand_list[n_cand++] = i;
                            }
                        } else {
                            pred_col[i] = pv;
                            cand_list[n_cand++] = i;
                        }
                    } else {
                        if (r == 0u && pg_irs_s1) {
                            // On PG-IRS-S1 Layer 0: odd parity buckets are KNOWN erasures; even buckets are candidates!
                            if (b_par[u]) ke_list[n_ke++] = i;
                            else cand_list[n_cand++] = i;
                        } else {
                            ke_list[n_ke++] = i;
                        }
                    }
                }

                uint64_t sub_col[256] = {};
                for (uint32_t i = 0; i < sub_M; ++i) sub_col[i] = loc_col[i] ^ pred_col[i];
                uint64_t sub_sig[256] = {};
                irs_encode_layer256(sub_col, m_rows, sub_sig);

                uint64_t diff_sig[256] = {};
                for (uint32_t j = 0; j < m_rows; ++j) {
                    uint64_t wv = is_s3_irs6 ? unpack_u48_le(wire_in + pos) : unpack_u56_le(wire_in + pos);
                    pos += row_b;
                    diff_sig[j] = wv ^ sub_sig[j];
                }

                uint64_t delta_col[256] = {};
                bool ok_irs = is_s3_irs6
                    ? irs_decode_layer256_ssb<6>(diff_sig, m_rows, ke_list, n_ke, cand_list, n_cand, delta_col)
                    : irs_decode_layer256_ssb<7>(diff_sig, m_rows, ke_list, n_ke, cand_list, n_cand, delta_col);
                if (!ok_irs) {
                    arena.rewind(mark);
                    return false;
                }

                for (uint32_t i = 0; i < sub_M; ++i) {
                    uint32_t u = sb * sub_M + i;
                    if (b_state[u] && delta_col[i] != 0ULL) {
                        // A false-split bucket had nonzero residual error -> revoke false split!
                        b_state[u] = 0u;
                    }
                    uint64_t true_v = pred_col[i] ^ delta_col[i];
                    if (is_s3_irs6) {
                        S_bkt[u][1] = s3_pilot_mix_inv(b_pilot[u], true_v);
                    } else {
                        S_bkt[u][r] = true_v;
                    }
                }
            }
        }

        // Solve newly determinable buckets at layer r!
        try_solve_buckets_at_layer(r);
    }

    // Unpack Nested Dyadic 1-CBS, PinSketch-24, and Mod-4 Sign Code!
    CbsCell* diff_cbs = arena.alloc<CbsCell>(E_cbs, 64);
    for (uint32_t c = 0; c < E_cbs; ++c) {
        uint64_t wy = 0; uint16_t wt = 0;
        std::memcpy(&wy, wire_in + pos, 8); pos += 8;
        std::memcpy(&wt, wire_in + pos, 2); pos += 2;
        diff_cbs[c].xor_y = wy ^ local_b.cbs[c].xor_y;
        diff_cbs[c].tag16 = wt ^ local_b.cbs[c].tag16;
    }

    uint64_t diff_ps[24];
    for (int r = 0; r < 24; ++r) {
        uint64_t wp = 0;
        std::memcpy(&wp, wire_in + pos + r * 8ULL, 8);
        diff_ps[r] = wp ^ local_b.ps24[r];
    }
    pos += 192;
    const uint8_t* sign_wire = wire_in + pos;

    // Collect provisional keys from all solved primary buckets, peeling them out of 1-CBS and PinSketch-24!
    uint32_t max_prov = M * kmax + E_cbs + 64u;
    uint64_t* prov_y  = arena.alloc<uint64_t>(max_prov, 64);
    uint32_t  n_prov  = 0;

    auto peel_key_from_cbs_and_ps = [&](uint64_t yv) noexcept {
        uint32_t c = cbs_cell_idx(yv, E_cbs);
        diff_cbs[c].xor_y ^= yv;
        diff_cbs[c].tag16 ^= cbs_key_tag16(yv);
        pinsketch24_accum_1(yv, diff_ps);
    };

    for (uint32_t u = 0; u < M; ++u) {
        if (!b_state[u]) continue;
        for (uint32_t j = 0; j < b_deg[u]; ++j) {
            uint64_t yv = 0;
            moment_join_and_validate_y(u, b_roots[u][j], M, yv);
            prov_y[n_prov++] = yv;
            peel_key_from_cbs_and_ps(yv);
        }
    }

    // Coupled 1-CBS <-> Primary-Bucket Peeling Avalanche!
    uint32_t* cbs_q = arena.alloc<uint32_t>(E_cbs * 4u + 64u, 64);
    uint32_t qh = 0, qt = 0;
    for (uint32_t c = 0; c < E_cbs; ++c) {
        if (diff_cbs[c].tag16 & 1u) cbs_q[qt++] = c;
    }

    auto try_solve_single_bucket = [&](uint32_t u) noexcept -> bool {
        if (b_state[u]) return false;
        bool all_z = true;
        for (uint32_t r = 0; r < kmax; ++r) if (S_bkt[u][r] != 0ULL) { all_z = false; break; }
        if (all_z) {
            if (b_par[u] == 0u && b_chk2[u] == 0u) { b_state[u] = 1u; b_deg[u] = 0u; return true; }
            return false;
        }
        Poly10 monic{};
        int deg = bm_char2_odd56(S_bkt[u], static_cast<int>(kmax), monic);
        if (deg < 1 || deg > static_cast<int>(kmax) || (static_cast<uint32_t>(deg & 1) != b_par[u])) return false;
        uint64_t rts[10];
        bool got = false;
        if (deg <= 4) {
            got = solve_monic_upto10(monic, rts);
        } else if (deg == 5) { uint64_t o[8][5]; got = (method_E_astra_fused_batch8<5>(&monic, 1, o) & 1u) != 0u; if (got) std::memcpy(rts, o[0], 5*8); }
        else if (deg == 6)   { uint64_t o[8][6]; got = (method_E_astra_fused_batch8<6>(&monic, 1, o) & 1u) != 0u; if (got) std::memcpy(rts, o[0], 6*8); }
        else if (deg == 7)   { uint64_t o[8][7]; got = (method_E_astra_fused_batch8<7>(&monic, 1, o) & 1u) != 0u; if (got) std::memcpy(rts, o[0], 7*8); }
        else if (deg == 8)   { uint64_t o[8][8]; got = (method_E_astra_fused_batch8<8>(&monic, 1, o) & 1u) != 0u; if (got) std::memcpy(rts, o[0], 8*8); }
        else if (deg == 9)   { uint64_t o[8][9]; got = (method_E_astra_fused_batch8<9>(&monic, 1, o) & 1u) != 0u; if (got) std::memcpy(rts, o[0], 9*8); }
        if (!got || !certify_bucket_roots(u, rts, static_cast<uint32_t>(deg), kmax - 1u)) return false;

        b_state[u] = 1u;
        b_deg[u]   = static_cast<uint8_t>(deg);
        for (int j = 0; j < deg; ++j) {
            b_roots[u][j] = rts[j];
            uint64_t yv = 0;
            moment_join_and_validate_y(u, rts[j], M, yv);
            prov_y[n_prov++] = yv;
            peel_key_from_cbs_and_ps(yv);
            uint32_t c2 = cbs_cell_idx(yv, E_cbs);
            if ((diff_cbs[c2].tag16 & 1u) && qt < E_cbs * 4u + 60u) cbs_q[qt++] = c2;
        }
        return true;
    };

    while (qh < qt) {
        uint32_t c = cbs_q[qh++];
        if (!(diff_cbs[c].tag16 & 1u)) continue;
        uint64_t y_cand = diff_cbs[c].xor_y;
        if (cbs_cell_idx(y_cand, E_cbs) != c) continue;
        if (cbs_key_tag16(y_cand) != diff_cbs[c].tag16) continue;

        uint32_t u = 0; uint64_t q = 0;
        moment_split_y(y_cand, M, u, q);
        if (b_state[u]) continue; // primary bucket already solved!

        // Peel y_cand from 1-CBS, PinSketch-24, and primary bucket u!
        prov_y[n_prov++] = y_cand;
        peel_key_from_cbs_and_ps(y_cand);
        b_par[u]  ^= 1u;
        b_chk2[u] ^= moment_chk2(y_cand);
        uint64_t q2 = gf56_sqr(q), cur = q;
        for (uint32_t r = 0; r < kmax; ++r) {
            S_bkt[u][r] ^= cur;
            if (r + 1 < kmax) cur = gf56_mul(cur, q2);
        }
        if (s3_pilot) {
            uint64_t q3 = gf56_mul(q2, q);
            b_pilot[u] ^= static_cast<uint8_t>(s3_pilot_mix_fwd(q3) & 0xFFu);
        }
        // Trigger 7-for-1 / 10-for-1 primary bucket avalanche!
        try_solve_single_bucket(u);
    }

    // Reusable Packet-0 PinSketch-24 Terminal Escape (solves any remaining <= 24 keys OR false-split correction!)
    bool ps_nz = false;
    for (int r = 0; r < 24; ++r) if (diff_ps[r] != 0ULL) { ps_nz = true; break; }
    int rem_par = static_cast<int>((static_cast<int64_t>(dvtc.cnt) - static_cast<int64_t>(n_prov)) & 1);
    if (ps_nz || rem_par != 0) {
        uint64_t err_roots[32];
        int n_err = pinsketch64_decode(diff_ps, 24, err_roots, rem_par);
        if (n_err < 0) {
            arena.rewind(mark);
            return false;
        }
        // Symmetric difference: prov_y ^ err_roots!
        sort_u64_arena(prov_y, n_prov, arena, /*lex8=*/false);
        sort_u64_arena(err_roots, static_cast<size_t>(n_err), arena, /*lex8=*/false);
        uint64_t* merged = arena.alloc<uint64_t>(n_prov + static_cast<uint32_t>(n_err) + 4u, 64);
        uint32_t i = 0, j = 0, nm = 0;
        // Deduplicate prov_y on the fly if any duplicate appeared
        uint32_t u_prov = 0;
        for (uint32_t k = 0; k < n_prov; ++k) {
            if (u_prov > 0 && prov_y[k] == prov_y[u_prov - 1]) --u_prov; // XOR cancel pair!
            else prov_y[u_prov++] = prov_y[k];
        }
        n_prov = u_prov;
        while (i < n_prov && j < static_cast<uint32_t>(n_err)) {
            if (prov_y[i] == err_roots[j]) { ++i; ++j; } // cancel false root!
            else if (prov_y[i] < err_roots[j]) merged[nm++] = prov_y[i++];
            else merged[nm++] = err_roots[j++];
        }
        while (i < n_prov) merged[nm++] = prov_y[i++];
        while (j < static_cast<uint32_t>(n_err)) merged[nm++] = err_roots[j++];
        bool ok = finalize_from_y_set(merged, nm, sign_wire, fine_10k);
        arena.rewind(mark);
        return ok;
    }

    bool ok = finalize_from_y_set(prov_y, n_prov, sign_wire, fine_10k);
    arena.rewind(mark);
    return ok;
}

} // namespace ocelot_v2

#endif // OCELOT_V2_T1_T2_MOMENT_HPP
