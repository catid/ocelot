/*
 * Ocelot 2.0 (`OC20` / `OR20`) T3 (8B Indexed-46b), T5A (32B Cyclic) & T5C (32B Cold-DB)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Strictly zero SIMD intrinsics, zero floating-point, zero STL heap containers,
 * and zero heap allocations after arena initialization.
 */

#include "ocelot_v2_internal.hpp"

namespace ocelot {

/* ==========================================================================
 * 1. Arena Local Key Hash Index (`max_keys > 0` for T3 & T5C)
 * ========================================================================== */

void V2LocalKeyHt::clear() noexcept {
    count = 0u;
    if (tags && cap > 0u) {
        memset(tags, 0, static_cast<size_t>(cap) * sizeof(uint64_t));
    }
}

bool V2LocalKeyHt::insert_8b(uint64_t loc46, uint64_t key64) noexcept {
    if (cap == 0u || !tags || !vals || count >= max_keys) return false;
    const uint64_t tag = loc46 | 1ULL;
    uint32_t slot = static_cast<uint32_t>(v2_mix64(tag)) & mask;
    for (uint32_t probe = 0u; probe < cap; ++probe) {
        const uint64_t cur = tags[slot];
        if (cur == 0ULL) {
            tags[slot] = tag;
            core_store_le64(vals + static_cast<size_t>(slot) * 8u, key64);
            ++count;
            return true;
        }
        if (cur == tag && core_load_le64(vals + static_cast<size_t>(slot) * 8u) == key64) {
            return false; /* duplicate key */
        }
        slot = (slot + 1u) & mask;
    }
    return false;
}

uint32_t V2LocalKeyHt::lookup_8b(uint64_t loc46, uint64_t out_keys[8], uint32_t max_out) const noexcept {
    if (cap == 0u || !tags || !vals || max_out == 0u) return 0u;
    const uint64_t tag = loc46 | 1ULL;
    uint32_t slot = static_cast<uint32_t>(v2_mix64(tag)) & mask;
    uint32_t found = 0u;
    for (uint32_t probe = 0u; probe < cap; ++probe) {
        const uint64_t cur = tags[slot];
        if (cur == 0ULL) break;
        if (cur == tag) {
            if (found < max_out) {
                out_keys[found] = core_load_le64(vals + static_cast<size_t>(slot) * 8u);
            }
            ++found;
        }
        slot = (slot + 1u) & mask;
    }
    return (found < max_out) ? found : max_out;
}

bool V2LocalKeyHt::insert_32b(uint64_t h0, const uint8_t key32[32]) noexcept {
    if (cap == 0u || !tags || !vals || count >= max_keys) return false;
    const uint64_t tag = (h0 >> 1u) | (1ULL << 63u);
    uint32_t slot = static_cast<uint32_t>(v2_mix64(h0)) & mask;
    for (uint32_t probe = 0u; probe < cap; ++probe) {
        const uint64_t cur = tags[slot];
        uint8_t* vp = vals + static_cast<size_t>(slot) * 32u;
        if (cur == 0ULL) {
            tags[slot] = tag;
            memcpy(vp, key32, 32u);
            ++count;
            return true;
        }
        if (cur == tag && memcmp(vp, key32, 32u) == 0) {
            return false; /* duplicate key */
        }
        slot = (slot + 1u) & mask;
    }
    return false;
}

uint32_t V2LocalKeyHt::lookup_32b(uint64_t h0, uint8_t* out_keys32, uint32_t max_out) const noexcept {
    if (cap == 0u || !tags || !vals || max_out == 0u) return 0u;
    const uint64_t tag = (h0 >> 1u) | (1ULL << 63u);
    uint32_t slot = static_cast<uint32_t>(v2_mix64(h0)) & mask;
    uint32_t found = 0u;
    for (uint32_t probe = 0u; probe < cap; ++probe) {
        const uint64_t cur = tags[slot];
        if (cur == 0ULL) break;
        const uint8_t* vp = vals + static_cast<size_t>(slot) * 32u;
        if (cur == tag && core_load_le64(vp) == h0) {
            if (found < max_out) {
                memcpy(out_keys32 + static_cast<size_t>(found) * 32u, vp, 32u);
            }
            ++found;
        }
        slot = (slot + 1u) & mask;
    }
    return (found < max_out) ? found : max_out;
}

/* ==========================================================================
 * 2. T3 & T5 Sketch Maintenance, Bit-Packing & W<=127 Cyclic Band Hash
 * ========================================================================== */

namespace {

static inline uint64_t v2_t3_key_to_loc46(uint64_t x, uint64_t kseed, uint32_t& pay18_out) noexcept {
    uint32_t L = static_cast<uint32_t>(x);
    uint32_t R = static_cast<uint32_t>(x >> 32u);
    for (unsigned r = 0u; r < 4u; ++r) {
        const uint64_t rk = v2_mix64(kseed + 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(r + 1u));
        const uint32_t f  = static_cast<uint32_t>(v2_mix64(static_cast<uint64_t>(R) ^ rk) >> 32u);
        const uint32_t nR = L ^ f;
        L = R;
        R = nR;
    }
    const uint64_t y = (static_cast<uint64_t>(R) << 32u) | static_cast<uint64_t>(L);
    pay18_out = static_cast<uint32_t>(y & 0x3FFFFULL);
    return ((y >> 18u) << 1u) | 1ULL;
}

static inline uint64_t v2_t3_loc46_pay18_to_key(uint64_t loc46, uint32_t pay18, uint64_t kseed) noexcept {
    const uint64_t y = ((loc46 >> 1u) << 18u) | (static_cast<uint64_t>(pay18) & 0x3FFFFULL);
    uint32_t L = static_cast<uint32_t>(y);
    uint32_t R = static_cast<uint32_t>(y >> 32u);
    for (int r = 3; r >= 0; --r) {
        const uint64_t rk = v2_mix64(kseed + 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(r + 1));
        const uint32_t f  = static_cast<uint32_t>(v2_mix64(static_cast<uint64_t>(L) ^ rk) >> 32u);
        const uint32_t oL = R ^ f;
        R = L;
        L = oL;
    }
    return (static_cast<uint64_t>(R) << 32u) | static_cast<uint64_t>(L);
}

static inline uint64_t v2_t3_loc46_to_stage_a_pre(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint64_t loc46,
    bool mode_10k) noexcept
{
    const uint64_t raw46 = loc46 >> 1u;
    const uint64_t y_loc = mode_10k
        ? (((raw46 >> 26u) << 44u) | (raw46 & ((1ULL << 26u) - 1ULL)))
        : (((raw46 >> 30u) << 48u) | (raw46 & ((1ULL << 30u) - 1ULL)));
    uint8_t in_b[8], out_b[8];
    core_store_le64(in_b, y_loc);
    kt->v2_feistel_vtc_batch(prp, in_b, 1u, OCELOT_V2_PRP_INV8_VTC, out_b, nullptr, nullptr, nullptr, 1);
    return core_load_le64(out_b);
}

static inline uint64_t v2_t3_stage_a_pre_to_loc46(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint64_t pre_x,
    bool mode_10k) noexcept
{
    uint8_t in_b[8], out_b[8];
    core_store_le64(in_b, pre_x);
    kt->v2_feistel_vtc_batch(prp, in_b, 1u, OCELOT_V2_PRP_FWD8_VTC, out_b, nullptr, nullptr, nullptr, 1);
    const uint64_t y_loc = core_load_le64(out_b);
    const uint64_t raw46 = mode_10k
        ? (((y_loc >> 44u) << 26u) | (y_loc & ((1ULL << 26u) - 1ULL)))
        : (((y_loc >> 48u) << 30u) | (y_loc & ((1ULL << 30u) - 1ULL)));
    return (raw46 << 1u) | 1ULL;
}

static size_t v2_pack_bits_u64(uint8_t* dst, const uint64_t* src, uint32_t count, uint32_t bits) noexcept {
    const size_t tot_bytes = (static_cast<size_t>(count) * static_cast<size_t>(bits) + 7u) >> 3u;
    memset(dst, 0, tot_bytes);
    const uint64_t mask = (bits == 64u) ? ~0ULL : ((1ULL << bits) - 1ULL);
    size_t bit_pos = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        const uint64_t v = src[i] & mask;
        const size_t byte_off = bit_pos >> 3u;
        const uint32_t sh = static_cast<uint32_t>(bit_pos & 7u);
        const size_t rem = tot_bytes - byte_off;
        const size_t nb = (rem < 8u) ? rem : 8u;
        uint64_t cur = 0ULL;
        memcpy(&cur, dst + byte_off, nb);
        cur |= (v << sh);
        memcpy(dst + byte_off, &cur, nb);
        if (sh + bits > 64u && byte_off + 8u < tot_bytes) {
            dst[byte_off + 8u] |= static_cast<uint8_t>(v >> (64u - sh));
        }
        bit_pos += bits;
    }
    return tot_bytes;
}

static size_t v2_unpack_bits_u64(const uint8_t* src, uint64_t* dst, uint32_t count, uint32_t bits) noexcept {
    const size_t tot_bytes = (static_cast<size_t>(count) * static_cast<size_t>(bits) + 7u) >> 3u;
    const uint64_t mask = (bits == 64u) ? ~0ULL : ((1ULL << bits) - 1ULL);
    size_t bit_pos = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        const size_t byte_off = bit_pos >> 3u;
        const uint32_t sh = static_cast<uint32_t>(bit_pos & 7u);
        const size_t rem = tot_bytes - byte_off;
        const size_t nb = (rem < 8u) ? rem : 8u;
        uint64_t cur = 0ULL;
        memcpy(&cur, src + byte_off, nb);
        uint64_t v = cur >> sh;
        if (sh + bits > 64u && byte_off + 8u < tot_bytes) {
            v |= static_cast<uint64_t>(src[byte_off + 8u]) << (64u - sh);
        }
        dst[i] = v & mask;
        bit_pos += bits;
    }
    return tot_bytes;
}

static void v2_flush_pay24_bins(
    const OcelotKernelTable* kt,
    const V2Pay24 bins[256],
    V2Pay24* heavy_io,
    int32_t H_rows) noexcept
{
    for (uint32_t b = 0u; b < 256u; ++b) {
        if ((bins[b].w[0] | bins[b].w[1] | bins[b].w[2]) == 0ULL) continue;
        uint8_t src24[24];
        core_store_le64(src24 + 0u,  bins[b].w[0]);
        core_store_le64(src24 + 8u,  bins[b].w[1]);
        core_store_le64(src24 + 16u, bins[b].w[2]);
        for (int32_t r = 0; r < H_rows; ++r) {
            uint8_t dst24[24];
            core_store_le64(dst24 + 0u,  heavy_io[r].w[0]);
            core_store_le64(dst24 + 8u,  heavy_io[r].w[1]);
            core_store_le64(dst24 + 16u, heavy_io[r].w[2]);
            kt->v2_gf256_mul_xor_batch(kV2T5AFlushMat.M[b][r], src24, dst24, 24u);
            heavy_io[r].w[0] = core_load_le64(dst24 + 0u);
            heavy_io[r].w[1] = core_load_le64(dst24 + 8u);
            heavy_io[r].w[2] = core_load_le64(dst24 + 16u);
        }
    }
}

static void v2_scale_pay24_gf256(const OcelotKernelTable* kt, V2Pay24& p, uint8_t c) noexcept {
    if (c == 1u) return;
    if (c == 0u) { p.w[0] = p.w[1] = p.w[2] = 0ULL; return; }
    uint8_t src24[24], dst24[24] = {};
    core_store_le64(src24 + 0u,  p.w[0]);
    core_store_le64(src24 + 8u,  p.w[1]);
    core_store_le64(src24 + 16u, p.w[2]);
    kt->v2_gf256_mul_xor_batch(c, src24, dst24, 24u);
    p.w[0] = core_load_le64(dst24 + 0u);
    p.w[1] = core_load_le64(dst24 + 8u);
    p.w[2] = core_load_le64(dst24 + 16u);
}

static void v2_fmadd_pay24_gf256(const OcelotKernelTable* kt, V2Pay24& dst, const V2Pay24& src, uint8_t c) noexcept {
    if (c == 0u) return;
    uint8_t src24[24], dst24[24];
    core_store_le64(src24 + 0u,  src.w[0]);
    core_store_le64(src24 + 8u,  src.w[1]);
    core_store_le64(src24 + 16u, src.w[2]);
    core_store_le64(dst24 + 0u,  dst.w[0]);
    core_store_le64(dst24 + 8u,  dst.w[1]);
    core_store_le64(dst24 + 16u, dst.w[2]);
    kt->v2_gf256_mul_xor_batch(c, src24, dst24, 24u);
    dst.w[0] = core_load_le64(dst24 + 0u);
    dst.w[1] = core_load_le64(dst24 + 8u);
    dst.w[2] = core_load_le64(dst24 + 16u);
}

} // namespace

void V2T3Sketch::clear() noexcept {
    stage_a.clear();
    full_vtc64.clear();
    heal_s1 = 0ULL;
    heal_s3 = 0ULL;
    if (pay_band && R_pay > 0u) memset(pay_band, 0, static_cast<size_t>(R_pay) * sizeof(uint32_t));
    memset(pay_bins, 0, sizeof(pay_bins));
    memset(pay_heavy, 0, sizeof(pay_heavy));
    finalized = false;
}

void V2T3Sketch::finalize_heavy(const OcelotKernelTable* kt) noexcept {
    if (finalized) return;
    memset(pay_heavy, 0, sizeof(pay_heavy));
    if (R_pay > 0u && H_pay > 0) {
        for (uint32_t b = 0u; b < 256u; ++b) {
            if (pay_bins[b] == 0u) continue;
            uint8_t src3[3];
            v2_store_le24(src3, pay_bins[b]);
            for (int32_t r = 0; r < H_pay; ++r) {
                uint8_t dst3[3];
                v2_store_le24(dst3, pay_heavy[r]);
                kt->v2_gf256_mul_xor_batch(kV2T5AFlushMat.M[b][r], src3, dst3, 3u);
                pay_heavy[r] = v2_load_le24(dst3);
            }
        }
    }
    finalized = true;
}

void V2T3Sketch::merge_from(const V2T3Sketch& o) noexcept {
    stage_a.merge_from(o.stage_a);
    full_vtc64.merge_add(o.full_vtc64);
    heal_s1 ^= o.heal_s1;
    heal_s3 ^= o.heal_s3;
    for (uint32_t r = 0u; r < R_pay; ++r) pay_band[r] ^= o.pay_band[r];
    for (uint32_t b = 0u; b < 256u; ++b) pay_bins[b] ^= o.pay_bins[b];
    finalized = false;
}

void V2T5Sketch::clear() noexcept {
    stage_a.clear();
    full_vtc32.clear();
    if (band_y && R_band > 0u) memset(band_y, 0, static_cast<size_t>(R_band) * sizeof(V2Pay24));
    memset(bins, 0, sizeof(bins));
    memset(heavy, 0, sizeof(heavy));
    finalized = false;
}

void V2T5Sketch::finalize_heavy(const OcelotKernelTable* kt) noexcept {
    if (finalized) return;
    memset(heavy, 0, sizeof(heavy));
    if (R_band > 0u && H_rows > 0) {
        v2_flush_pay24_bins(kt, bins, heavy, H_rows);
    }
    finalized = true;
}

void V2T5Sketch::merge_from(const V2T5Sketch& o) noexcept {
    stage_a.merge_from(o.stage_a);
    full_vtc32.merge_add(o.full_vtc32);
    for (uint32_t r = 0u; r < R_band; ++r) v2_xor_pay24(band_y[r], o.band_y[r]);
    for (uint32_t b = 0u; b < 256u; ++b) v2_xor_pay24(bins[b], o.bins[b]);
    finalized = false;
}

void v2_t5_hash_w96(
    uint64_t loc,
    uint32_t R,
    uint32_t& start,
    uint8_t offs[11],
    uint8_t& b0,
    uint8_t& b1) noexcept
{
    uint64_t h1 = loc * 0x9E3779B97F4A7C15ULL;
    h1 ^= h1 >> 33u; h1 *= 0xFF51AFD7ED558CCDULL; h1 ^= h1 >> 33u;
    uint64_t h2 = (loc ^ 0x517CC1B727220A95ULL) * 0xC4CEB9FE1A85EC53ULL;
    h2 ^= h2 >> 33u; h2 *= 0x94D049BB133111EBULL; h2 ^= h2 >> 33u;
    uint64_t h3 = (loc ^ 0xD6E8FEB86659FD93ULL) * 0x9E3779B97F4A7C15ULL;
    h3 ^= h3 >> 32u; h3 *= 0xBF58476D1CE4E5B9ULL; h3 ^= h3 >> 31u;

    start = v2_mulhi64_u32(h1, R);
    b0    = static_cast<uint8_t>(h3 & 127ULL);
    b1    = static_cast<uint8_t>(128ULL + ((h3 >> 7u) & 127ULL));

    offs[0] = 0u;
    if (R >= 4000u) {
        uint64_t t = h2;
        for (unsigned k = 0u; k < 9u; ++k) {
            offs[1u + k] = static_cast<uint8_t>(1u + k * 12u + (((t & 63ULL) * 12ULL) >> 6u));
            t >>= 6u;
        }
        offs[10] = static_cast<uint8_t>(109u + ((((h3 >> 16u) & 63ULL) * 18ULL) >> 6u));
    } else if (R >= 128u) {
        uint64_t t = h2;
        for (unsigned k = 0u; k < 9u; ++k) {
            offs[1u + k] = static_cast<uint8_t>(1u + k * 9u + (((t & 63ULL) * 9ULL) >> 6u));
            t >>= 6u;
        }
        offs[10] = static_cast<uint8_t>(82u + ((((h3 >> 16u) & 63ULL) * 14ULL) >> 6u));
    } else if (R >= 56u) {
        uint64_t t = h2;
        for (unsigned k = 0u; k < 9u; ++k) {
            offs[1u + k] = static_cast<uint8_t>(1u + k * 4u + (((t & 63ULL) * 4ULL) >> 6u));
            t >>= 6u;
        }
        offs[10] = static_cast<uint8_t>(37u + ((((h3 >> 16u) & 63ULL) * 11ULL) >> 6u));
    } else {
        uint64_t t = h2;
        unsigned out_k = 1u;
        for (unsigned blk = 0u; blk < 5u; ++blk) {
            const unsigned omit = static_cast<unsigned>(((t & 15ULL) * 3ULL) >> 4u);
            t >>= 4u;
            for (unsigned sub = 0u; sub < 3u; ++sub) {
                if (sub != omit) offs[out_k++] = static_cast<uint8_t>(1u + 3u * blk + sub);
            }
        }
    }
}

uint32_t v2_t5_band_fold_row(uint32_t r_full, uint32_t R_full, uint32_t R_send) noexcept {
    if (r_full >= R_full) r_full %= R_full;
    if (R_send == 0u || R_send >= R_full) return r_full;
    return r_full % R_send;
}

void v2_t5_plan_exact_band(uint32_t n_unk, uint32_t R_full, uint32_t& out_R_send, uint32_t& out_H_send) noexcept {
    if (n_unk == 0u) {
        out_R_send = 0u;
        out_H_send = 0u;
        return;
    }
    if (n_unk <= 20u) {
        const uint32_t h = (n_unk + 5u) & ~1u;
        out_R_send = 0u;
        out_H_send = (h < 24u) ? h : 24u;
        return;
    }
    if (n_unk <= 136u) {
        const uint32_t r1 = (n_unk + 20u < 160u) ? (n_unk + 20u) : 160u;
        out_R_send = (r1 < R_full) ? r1 : R_full;
        out_H_send = 12u;
        return;
    }
    if (R_full == 10800u) {
        static constexpr uint32_t kDiv10800[24] = {
            180u, 200u, 216u, 240u, 270u, 300u, 360u, 400u,
            432u, 450u, 540u, 600u, 675u, 720u, 900u, 1080u,
            1200u, 1350u, 1800u, 2160u, 2700u, 3600u, 5400u, 10800u
        };
        out_H_send = 24u;
        const uint32_t need = n_unk + (n_unk / 20u) + 48u;
        out_R_send = 10800u;
        for (unsigned i = 0u; i < 24u; ++i) {
            if (kDiv10800[i] >= need) {
                out_R_send = kDiv10800[i];
                break;
            }
        }
        return;
    }
    out_H_send = (n_unk > 900u) ? 24u : 12u;
    if (R_full == 1024u) {
        if (n_unk <= 440u) {
            uint32_t rs = n_unk + 32u;
            if (rs < 164u) rs = 164u;
            out_R_send = (rs <= 480u) ? rs : 512u;
        } else if (n_unk <= 484u) {
            out_R_send = 512u;
        } else {
            out_R_send = 1024u;
        }
        return;
    }
    const uint32_t rs = n_unk + 32u;
    out_R_send = (rs < R_full) ? rs : R_full;
}

/* ==========================================================================
 * 3. Universal Cyclic Minimum-Cut + GF(2^8) Heavy-Flush Solver (T3 / T5A / T5C)
 * ========================================================================== */

namespace {

struct alignas(64) V2T5FusedRow {
    V2Pay24  y;
    uint64_t wm[4]; /* up to 256 wrap columns */
};

static bool v2_solve_gf256_heavy_system(
    const OcelotKernelTable* kt,
    uint8_t (*hmat)[32],
    V2Pay24* hrhs,
    int32_t H_rows,
    int32_t nu) noexcept
{
    if (nu < 0 || nu > H_rows || nu > 24) return false;
    for (int32_t col = 0; col < nu; ++col) {
        int32_t piv = -1;
        for (int32_t r = col; r < H_rows; ++r) {
            if (hmat[r][col] != 0u) { piv = r; break; }
        }
        if (piv < 0) return false;
        if (piv != col) {
            for (int32_t c2 = col; c2 < nu; ++c2) {
                const uint8_t t = hmat[col][c2];
                hmat[col][c2] = hmat[piv][c2];
                hmat[piv][c2] = t;
            }
            const V2Pay24 tp = hrhs[col];
            hrhs[col] = hrhs[piv];
            hrhs[piv] = tp;
        }
        const uint8_t invp = kV2Gf256.inv[hmat[col][col]];
        for (int32_t c2 = col; c2 < nu; ++c2) {
            hmat[col][c2] = kV2Gf256.mul(hmat[col][c2], invp);
        }
        v2_scale_pay24_gf256(kt, hrhs[col], invp);
        for (int32_t r = 0; r < H_rows; ++r) {
            if (r != col && hmat[r][col] != 0u) {
                const uint8_t f = hmat[r][col];
                for (int32_t c2 = col; c2 < nu; ++c2) {
                    hmat[r][c2] ^= kV2Gf256.mul(f, hmat[col][c2]);
                }
                v2_fmadd_pay24_gf256(kt, hrhs[r], hrhs[col], f);
            }
        }
    }
    for (int32_t r = nu; r < H_rows; ++r) {
        if ((hrhs[r].w[0] | hrhs[r].w[1] | hrhs[r].w[2]) != 0ULL) return false;
    }
    return true;
}

} // namespace

OCELOT_NOINLINE bool ocelot_v2_t5_solve_cyclic_band(
    const OcelotKernelTable* kt,
    const uint64_t* locs,
    uint32_t d,
    uint32_t R_full,
    uint32_t R_send,
    const V2Pay24* Y_in,
    const V2Pay24* H_in,
    int32_t H_rows,
    V2Pay24* X_out,
    V2BumpArena& arena) noexcept
{
    if (d == 0u) return true;
    if (!kt || !locs || !X_out || H_rows < 0 || H_rows > 24 || R_full == 0u || R_send > R_full) return false;

    const size_t mark = arena.mark();

    /* Case 1: Pure dense GF(2^8) heavy solve (R_send == 0, d <= H_rows <= 24) */
    if (R_send == 0u) {
        if (d > static_cast<uint32_t>(H_rows) || d > 24u || !H_in) return false;
        auto* hmat = reinterpret_cast<uint8_t (*)[32]>(arena.alloc_zero<uint8_t>(24u * 32u, 64u));
        V2Pay24* hrhs = arena.alloc_zero<V2Pay24>(24u, 64u);
        if (!hmat || !hrhs) { arena.rewind(mark); return false; }

        for (int32_t r = 0; r < H_rows; ++r) {
            hrhs[r] = H_in[r];
            hrhs[r].w[3] = 0ULL;
        }
        for (uint32_t j = 0u; j < d; ++j) {
            uint32_t s = 0u;
            uint8_t offs[11], b0 = 0u, b1 = 0u;
            v2_t5_hash_w96(locs[j], R_full, s, offs, b0, b1);
            for (int32_t r = 0; r < H_rows; ++r) {
                hmat[r][j] = static_cast<uint8_t>(kV2T5AFlushMat.M[b0][r] ^ kV2T5AFlushMat.M[b1][r]);
            }
        }
        if (!v2_solve_gf256_heavy_system(kt, hmat, hrhs, H_rows, static_cast<int32_t>(d))) {
            arena.rewind(mark);
            return false;
        }
        for (uint32_t j = 0u; j < d; ++j) X_out[j] = hrhs[j];
        arena.rewind(mark);
        return true;
    }

    if (!Y_in) return false;

    /* Case 2: Small dense GF(2) + GF(2^8) solve (1 <= R_send <= 160, d <= 160) */
    if (R_send <= 160u && d <= 160u) {
        struct alignas(64) DenseRow {
            V2Pay24  y;
            uint64_t m[3];
        };
        DenseRow* rows  = arena.alloc_zero<DenseRow>(R_send, 64u);
        V2Pay24*  X_y   = arena.alloc_zero<V2Pay24>(160u, 64u);
        uint32_t* X_km  = arena.alloc_zero<uint32_t>(160u, 64u);
        V2Pay24*  bins  = arena.alloc_zero<V2Pay24>(256u, 64u);
        auto*     hmat  = reinterpret_cast<uint8_t (*)[32]>(arena.alloc_zero<uint8_t>(24u * 32u, 64u));
        V2Pay24*  hrhs  = arena.alloc_zero<V2Pay24>(24u, 64u);
        uint8_t*  ib    = arena.alloc_zero<uint8_t>(320u, 64u);
        if (!rows || !X_y || !X_km || !bins || !hmat || !hrhs || !ib) {
            arena.rewind(mark);
            return false;
        }
        uint8_t* item_b0 = ib;
        uint8_t* item_b1 = ib + 160u;

        for (uint32_t r = 0u; r < R_send; ++r) {
            rows[r].y = Y_in[r];
            rows[r].y.w[3] = 0ULL;
        }
        for (uint32_t j = 0u; j < d; ++j) {
            uint32_t s = 0u;
            uint8_t offs[11], b0 = 0u, b1 = 0u;
            v2_t5_hash_w96(locs[j], R_full, s, offs, b0, b1);
            item_b0[j] = b0;
            item_b1[j] = b1;
            for (unsigned k = 0u; k < 11u; ++k) {
                uint32_t r0 = s + offs[k];
                if (r0 >= R_full) r0 -= R_full;
                const uint32_t rf = v2_t5_band_fold_row(r0, R_full, R_send);
                rows[rf].m[j >> 6u] ^= (1ULL << (j & 63u));
            }
        }

        int32_t piv_col[160];
        int32_t null_col[32];
        int32_t n_piv = 0;
        int32_t nu = 0;
        for (uint32_t col = 0u; col < d; ++col) {
            const uint32_t cw = col >> 6u;
            const uint64_t cb = 1ULL << (col & 63u);
            int32_t piv = -1;
            for (uint32_t r = static_cast<uint32_t>(n_piv); r < R_send; ++r) {
                if ((rows[r].m[cw] & cb) != 0ULL) { piv = static_cast<int32_t>(r); break; }
            }
            if (piv < 0) {
                if (nu >= 24) { arena.rewind(mark); return false; }
                null_col[nu++] = static_cast<int32_t>(col);
                continue;
            }
            if (piv != n_piv) {
                const DenseRow tmp = rows[n_piv];
                rows[n_piv] = rows[piv];
                rows[piv] = tmp;
            }
            piv_col[n_piv] = static_cast<int32_t>(col);
            for (uint32_t r = static_cast<uint32_t>(n_piv + 1); r < R_send; ++r) {
                if ((rows[r].m[cw] & cb) != 0ULL) {
                    v2_xor_pay24(rows[r].y, rows[n_piv].y);
                    rows[r].m[0] ^= rows[n_piv].m[0];
                    rows[r].m[1] ^= rows[n_piv].m[1];
                    rows[r].m[2] ^= rows[n_piv].m[2];
                }
            }
            ++n_piv;
        }
        for (uint32_t r = static_cast<uint32_t>(n_piv); r < R_send; ++r) {
            if ((rows[r].y.w[0] | rows[r].y.w[1] | rows[r].y.w[2]) != 0ULL) {
                arena.rewind(mark);
                return false;
            }
        }
        for (int32_t m = 0; m < nu; ++m) X_km[null_col[m]] = (1u << static_cast<uint32_t>(m));
        for (int32_t r = n_piv - 1; r >= 0; --r) {
            const int32_t col = piv_col[r];
            V2Pay24 ay = rows[r].y;
            uint32_t ak = 0u;
            for (uint32_t c = static_cast<uint32_t>(col + 1); c < d; ++c) {
                if (((rows[r].m[c >> 6u] >> (c & 63u)) & 1ULL) != 0ULL) {
                    v2_xor_pay24(ay, X_y[c]);
                    ak ^= X_km[c];
                }
            }
            X_y[col] = ay;
            X_km[col] = ak;
        }
        if (nu > 0) {
            if (nu > H_rows || !H_in) { arena.rewind(mark); return false; }
            for (int32_t r = 0; r < H_rows; ++r) { hrhs[r] = H_in[r]; hrhs[r].w[3] = 0ULL; }
            for (uint32_t j = 0u; j < d; ++j) {
                V2Pay24 pj = X_y[j];
                pj.w[3] = X_km[j];
                v2_xor_pay24(bins[item_b0[j]], pj);
                v2_xor_pay24(bins[item_b1[j]], pj);
            }
            for (uint32_t b = 0u; b < 256u; ++b) {
                uint32_t km = static_cast<uint32_t>(bins[b].w[3]);
                bins[b].w[3] = 0ULL;
                while (km != 0u) {
                    const uint32_t m = v2_ctz32(km);
                    km &= km - 1u;
                    for (int32_t r = 0; r < H_rows; ++r) hmat[r][m] ^= kV2T5AFlushMat.M[b][r];
                }
            }
            v2_flush_pay24_bins(kt, bins, hrhs, H_rows);
            if (!v2_solve_gf256_heavy_system(kt, hmat, hrhs, H_rows, nu)) {
                arena.rewind(mark);
                return false;
            }
            for (uint32_t j = 0u; j < d; ++j) {
                uint32_t km = X_km[j];
                while (km != 0u) {
                    const uint32_t m = v2_ctz32(km);
                    km &= km - 1u;
                    v2_xor_pay24(X_y[j], hrhs[m]);
                }
            }
        } else if (H_rows > 0 && H_in) {
            /* Verify heavy rows agree even when nu == 0 */
            for (int32_t r = 0; r < H_rows; ++r) { hrhs[r] = H_in[r]; hrhs[r].w[3] = 0ULL; }
            for (uint32_t j = 0u; j < d; ++j) {
                v2_xor_pay24(bins[item_b0[j]], X_y[j]);
                v2_xor_pay24(bins[item_b1[j]], X_y[j]);
            }
            v2_flush_pay24_bins(kt, bins, hrhs, H_rows);
            for (int32_t r = 0; r < H_rows; ++r) {
                if ((hrhs[r].w[0] | hrhs[r].w[1] | hrhs[r].w[2]) != 0ULL) {
                    arena.rewind(mark);
                    return false;
                }
            }
        }
        for (uint32_t j = 0u; j < d; ++j) X_out[j] = X_y[j];
        arena.rewind(mark);
        return true;
    }

    /* Case 3: General Minimum-Cut W <= 127 Cyclic Band + 256-col Wrap + GF(2^8) Heavy Solve */
    static constexpr int32_t kMaxWrap = 256;
    const uint32_t R = R_send;

    uint32_t* item_st    = arena.alloc<uint32_t>(d, 64u);
    auto*     item_offs  = reinterpret_cast<uint16_t (*)[11]>(arena.alloc<uint16_t>(static_cast<size_t>(d) * 11u, 64u));
    uint8_t*  item_cnt   = arena.alloc<uint8_t>(d, 64u);
    uint16_t* item_mo    = arena.alloc<uint16_t>(d, 64u);
    uint8_t*  item_b0    = arena.alloc<uint8_t>(d, 64u);
    uint8_t*  item_b1    = arena.alloc<uint8_t>(d, 64u);
    int32_t*  starts_cnt = arena.alloc_zero<int32_t>(R + 2u, 64u);
    int32_t*  diff_cross = arena.alloc_zero<int32_t>(R + 2u, 64u);
    if (!item_st || !item_offs || !item_cnt || !item_mo || !item_b0 || !item_b1 || !starts_cnt || !diff_cross) {
        arena.rewind(mark);
        return false;
    }

    int32_t init_cross0 = 0;
    for (uint32_t i = 0u; i < d; ++i) {
        uint32_t s_full = 0u;
        uint8_t offs_full[11], b0 = 0u, b1 = 0u;
        v2_t5_hash_w96(locs[i], R_full, s_full, offs_full, b0, b1);
        item_b0[i] = b0;
        item_b1[i] = b1;

        if (R == R_full) {
            item_st[i] = s_full;
            item_cnt[i] = 11u;
            for (unsigned k = 0u; k < 11u; ++k) item_offs[i][k] = offs_full[k];
            item_mo[i] = offs_full[10];
        } else {
            uint32_t r11[11];
            for (unsigned k = 0u; k < 11u; ++k) {
                uint32_t r0 = s_full + offs_full[k];
                if (r0 >= R_full) r0 -= R_full;
                r11[k] = v2_t5_band_fold_row(r0, R_full, R);
            }
            for (unsigned a = 1u; a < 11u; ++a) {
                const uint32_t key = r11[a];
                unsigned b = a;
                while (b > 0u && r11[b - 1u] > key) { r11[b] = r11[b - 1u]; --b; }
                r11[b] = key;
            }
            uint32_t uniq[11];
            uint32_t nuq = 0u;
            for (unsigned k = 0u; k < 11u; ++k) {
                if (nuq > 0u && uniq[nuq - 1u] == r11[k]) --nuq;
                else uniq[nuq++] = r11[k];
            }
            if (nuq == 0u) {
                item_st[i] = 0u;
                item_cnt[i] = 0u;
                item_mo[i] = 0u;
            } else {
                uint32_t best_g = 0u;
                uint32_t max_gap = uniq[0] + R - uniq[nuq - 1u];
                for (uint32_t k = 1u; k < nuq; ++k) {
                    const uint32_t gap = uniq[k] - uniq[k - 1u];
                    if (gap > max_gap) { max_gap = gap; best_g = k; }
                }
                const uint32_t st0 = uniq[best_g];
                item_st[i] = st0;
                item_cnt[i] = static_cast<uint8_t>(nuq);
                for (uint32_t k = 0u; k < nuq; ++k) {
                    const uint32_t rv = uniq[(best_g + k) % nuq];
                    item_offs[i][k] = static_cast<uint16_t>((rv >= st0) ? (rv - st0) : (rv + R - st0));
                }
                item_mo[i] = item_offs[i][nuq - 1u];
            }
        }

        if (item_cnt[i] > 0u && item_mo[i] < 127u) {
            const uint32_t s = item_st[i];
            const uint32_t mo = item_mo[i];
            starts_cnt[s]++;
            if (mo > 0u) {
                const uint32_t a = s + 1u;
                const uint32_t b = s + mo;
                if (b < R) {
                    diff_cross[a]++;
                    diff_cross[b + 1u]--;
                } else {
                    if (a < R) { diff_cross[a]++; diff_cross[R]--; }
                    init_cross0++;
                    if (b - R + 1u <= R) diff_cross[b - R + 1u]--;
                }
            }
        }
    }

    int32_t cur_cross = init_cross0;
    int32_t pref_surp = 0;
    int32_t best_cut = 0;
    int32_t best_score = 1000000000;
    for (uint32_t c = 0u; c < R; ++c) {
        cur_cross += diff_cross[c];
        const int32_t sc = cur_cross - pref_surp;
        if (cur_cross < kMaxWrap && sc < best_score) {
            best_score = sc;
            best_cut = static_cast<int32_t>(c);
        }
        pref_surp += (starts_cnt[c] - 1);
    }

    uint32_t* bucket_cnt = arena.alloc_zero<uint32_t>(R + 2u, 64u);
    uint16_t* order      = arena.alloc<uint16_t>(d, 64u);
    uint16_t* wrap_item  = arena.alloc<uint16_t>(kMaxWrap, 64u);
    if (!bucket_cnt || !order || !wrap_item) { arena.rewind(mark); return false; }

    int32_t n_wrap = 0;
    int32_t n_int = 0;
    for (uint32_t i = 0u; i < d; ++i) {
        if (item_cnt[i] == 0u || item_mo[i] >= 127u) {
            if (n_wrap >= kMaxWrap) { arena.rewind(mark); return false; }
            wrap_item[n_wrap++] = static_cast<uint16_t>(i);
            continue;
        }
        int32_t sp = static_cast<int32_t>(item_st[i]) - best_cut;
        if (sp < 0) sp += static_cast<int32_t>(R);
        if (sp + static_cast<int32_t>(item_mo[i]) >= static_cast<int32_t>(R)) {
            if (n_wrap >= kMaxWrap) { arena.rewind(mark); return false; }
            wrap_item[n_wrap++] = static_cast<uint16_t>(i);
        } else {
            bucket_cnt[sp + 1]++;
            n_int++;
        }
    }
    for (uint32_t r = 1u; r <= R; ++r) bucket_cnt[r] += bucket_cnt[r - 1u];
    for (uint32_t i = 0u; i < d; ++i) {
        if (item_cnt[i] == 0u || item_mo[i] >= 127u) continue;
        int32_t sp = static_cast<int32_t>(item_st[i]) - best_cut;
        if (sp < 0) sp += static_cast<int32_t>(R);
        if (sp + static_cast<int32_t>(item_mo[i]) < static_cast<int32_t>(R)) {
            order[bucket_cnt[sp]++] = static_cast<uint16_t>(i);
        }
    }

    uint64_t* piv_lo   = arena.alloc_zero<uint64_t>(R, 64u);
    uint64_t* piv_hi   = arena.alloc_zero<uint64_t>(R, 64u);
    uint16_t* piv_item = arena.alloc_zero<uint16_t>(R, 64u);
    uint8_t*  has_piv  = arena.alloc_zero<uint8_t>(R, 64u);
    const uint32_t max_ops = (d * 100u > 65536u) ? (d * 100u) : 65536u;
    uint32_t* op_log   = arena.alloc<uint32_t>(max_ops, 64u);
    if (!piv_lo || !piv_hi || !piv_item || !has_piv || !op_log) { arena.rewind(mark); return false; }

    uint16_t int_null[32];
    int32_t nops = 0;
    int32_t n_int_null = 0;

    auto adv128 = [](uint64_t& lo, uint64_t& hi, int32_t& pos) noexcept {
        if (lo != 0ULL) {
            const uint32_t tz = v2_ctz64(lo);
            pos += static_cast<int32_t>(tz);
            if (tz > 0u) {
                lo = (lo >> tz) | (hi << (64u - tz));
                hi >>= tz;
            }
        } else {
            const uint32_t tz = v2_ctz64(hi);
            pos += static_cast<int32_t>(64u + tz);
            lo = hi >> tz;
            hi = 0ULL;
        }
    };

    for (int32_t oi = n_int - 1; oi >= 0; --oi) {
        const uint16_t j = order[oi];
        int32_t sp = static_cast<int32_t>(item_st[j]) - best_cut;
        if (sp < 0) sp += static_cast<int32_t>(R);
        uint64_t lo = 0ULL;
        uint64_t hi = 0ULL;
        for (uint8_t k = 0u; k < item_cnt[j]; ++k) {
            const uint16_t off = item_offs[j][k];
            if (off < 64u) lo |= (1ULL << off);
            else           hi |= (1ULL << (off - 64u));
        }
        int32_t pos = sp;
        for (;;) {
            if ((lo | hi) == 0ULL) {
                if (n_int_null >= 24) { arena.rewind(mark); return false; }
                int_null[n_int_null++] = j;
                break;
            }
            adv128(lo, hi, pos);
            if (!has_piv[pos]) {
                has_piv[pos] = 1u;
                piv_lo[pos] = lo;
                piv_hi[pos] = hi;
                piv_item[pos] = j;
                break;
            }
            lo ^= piv_lo[pos];
            hi ^= piv_hi[pos];
            if (static_cast<uint32_t>(nops) >= max_ops) { arena.rewind(mark); return false; }
            op_log[nops++] = (static_cast<uint32_t>(piv_item[pos]) << 16u) | static_cast<uint32_t>(j);
        }
    }

    V2T5FusedRow* frow = arena.alloc<V2T5FusedRow>(R, 64u);
    if (!frow) { arena.rewind(mark); return false; }
    for (uint32_t r = 0u; r < R; ++r) {
        uint32_t orig_r = r + static_cast<uint32_t>(best_cut);
        if (orig_r >= R) orig_r -= R;
        frow[r].y = Y_in[orig_r];
        frow[r].y.w[3] = 0ULL;
        frow[r].wm[0] = 0ULL;
        frow[r].wm[1] = 0ULL;
        frow[r].wm[2] = 0ULL;
        frow[r].wm[3] = 0ULL;
    }
    for (int32_t k = 0; k < n_wrap; ++k) {
        const uint16_t j = wrap_item[k];
        int32_t sp = static_cast<int32_t>(item_st[j]) - best_cut;
        if (sp < 0) sp += static_cast<int32_t>(R);
        const uint32_t word = static_cast<uint32_t>(k) >> 6u;
        const uint64_t bit  = 1ULL << (static_cast<uint32_t>(k) & 63u);
        for (uint8_t t = 0u; t < item_cnt[j]; ++t) {
            int32_t r = sp + static_cast<int32_t>(item_offs[j][t]);
            if (r >= static_cast<int32_t>(R)) r -= static_cast<int32_t>(R);
            frow[r].wm[word] ^= bit;
        }
    }

    for (uint32_t r = 0u; r < R; ++r) {
        if (!has_piv[r]) continue;
        const V2T5FusedRow& pr = frow[r];
        uint64_t lo = piv_lo[r] >> 1u;
        uint64_t hi = piv_hi[r];
        while (lo != 0ULL) {
            const uint32_t b = v2_ctz64(lo);
            lo &= lo - 1ULL;
            V2T5FusedRow& dst = frow[r + 1u + b];
            v2_xor_pay24(dst.y, pr.y);
            dst.wm[0] ^= pr.wm[0]; dst.wm[1] ^= pr.wm[1]; dst.wm[2] ^= pr.wm[2]; dst.wm[3] ^= pr.wm[3];
        }
        if (r + 64u < R) {
            while (hi != 0ULL) {
                const uint32_t b = v2_ctz64(hi);
                hi &= hi - 1ULL;
                if (r + 64u + b < R) {
                    V2T5FusedRow& dst = frow[r + 64u + b];
                    v2_xor_pay24(dst.y, pr.y);
                    dst.wm[0] ^= pr.wm[0]; dst.wm[1] ^= pr.wm[1]; dst.wm[2] ^= pr.wm[2]; dst.wm[3] ^= pr.wm[3];
                }
            }
        }
    }

    uint32_t n_np = 0u;
    for (uint32_t r = 0u; r < R; ++r) if (!has_piv[r]) ++n_np;
    V2T5FusedRow* drow = arena.alloc<V2T5FusedRow>(n_np + 1u, 64u);
    if (!drow) { arena.rewind(mark); return false; }
    uint32_t np_idx = 0u;
    for (uint32_t r = 0u; r < R; ++r) if (!has_piv[r]) drow[np_idx++] = frow[r];

    int32_t dpiv_col[kMaxWrap];
    int32_t w_null_cols[32];
    int32_t n_dpiv = 0;
    int32_t nu_w = 0;
    for (int32_t col = 0; col < n_wrap; ++col) {
        const uint32_t cw = static_cast<uint32_t>(col) >> 6u;
        const uint64_t cb = 1ULL << (static_cast<uint32_t>(col) & 63u);
        int32_t piv = -1;
        for (uint32_t r = static_cast<uint32_t>(n_dpiv); r < n_np; ++r) {
            if ((drow[r].wm[cw] & cb) != 0ULL) { piv = static_cast<int32_t>(r); break; }
        }
        if (piv < 0) {
            if (n_int_null + nu_w >= 24) { arena.rewind(mark); return false; }
            w_null_cols[nu_w++] = col;
            continue;
        }
        if (piv != n_dpiv) {
            const V2T5FusedRow tmp = drow[n_dpiv];
            drow[n_dpiv] = drow[piv];
            drow[piv] = tmp;
        }
        dpiv_col[n_dpiv] = col;
        const V2T5FusedRow& pr = drow[n_dpiv];
        for (uint32_t r = static_cast<uint32_t>(n_dpiv + 1); r < n_np; ++r) {
            if ((drow[r].wm[cw] & cb) != 0ULL) {
                v2_xor_pay24(drow[r].y, pr.y);
                drow[r].wm[0] ^= pr.wm[0]; drow[r].wm[1] ^= pr.wm[1];
                drow[r].wm[2] ^= pr.wm[2]; drow[r].wm[3] ^= pr.wm[3];
            }
        }
        ++n_dpiv;
    }

    for (uint32_t r = static_cast<uint32_t>(n_dpiv); r < n_np; ++r) {
        if ((drow[r].y.w[0] | drow[r].y.w[1] | drow[r].y.w[2]) != 0ULL) {
            arena.rewind(mark);
            return false;
        }
    }

    const int32_t nu = n_int_null + nu_w;
    if (nu > H_rows) { arena.rewind(mark); return false; }

    V2Pay24* W_part = arena.alloc_zero<V2Pay24>(kMaxWrap, 64u);
    auto*    lut4   = reinterpret_cast<V2Pay24 (*)[16]>(arena.alloc_zero<V2Pay24>(64u * 16u, 64u));
    V2Pay24* X_work = arena.alloc_zero<V2Pay24>(d, 64u);
    if (!W_part || !lut4 || !X_work) { arena.rewind(mark); return false; }

    for (int32_t m = 0; m < nu_w; ++m) {
        W_part[w_null_cols[m]].w[3] = 1ULL << static_cast<uint32_t>(n_int_null + m);
    }
    for (int32_t r = n_dpiv - 1; r >= 0; --r) {
        const int32_t col = dpiv_col[r];
        V2Pay24 acc = drow[r].y;
        const uint32_t start_w = static_cast<uint32_t>(col) >> 6u;
        const uint64_t first_mask = ((col & 63) == 63) ? 0ULL : (~0ULL << ((static_cast<uint32_t>(col) & 63u) + 1u));
        for (uint32_t w = start_w; w < 4u; ++w) {
            uint64_t m = drow[r].wm[w] & ((w == start_w) ? first_mask : ~0ULL);
            while (m != 0ULL) {
                const uint32_t b = v2_ctz64(m);
                m &= m - 1ULL;
                const int32_t c = static_cast<int32_t>(w * 64u + b);
                if (c < n_wrap) v2_xor_pay24(acc, W_part[c]);
            }
        }
        W_part[col] = acc;
    }

    const int32_t n_nib = (n_wrap + 3) >> 2;
    for (int32_t g = 0; g < n_nib; ++g) {
        const int32_t base = g * 4;
        for (uint32_t mask = 1u; mask < 16u; ++mask) {
            const uint32_t lsb = v2_ctz32(mask);
            lut4[g][mask] = lut4[g][mask ^ (1u << lsb)];
            if (base + static_cast<int32_t>(lsb) < n_wrap) {
                v2_xor_pay24(lut4[g][mask], W_part[base + static_cast<int32_t>(lsb)]);
            }
        }
    }

    for (int32_t k = 0; k < n_wrap; ++k) X_work[wrap_item[k]] = W_part[k];
    for (int32_t m = 0; m < n_int_null; ++m) X_work[int_null[m]].w[3] = 1ULL << static_cast<uint32_t>(m);

    const int32_t n_words_w = (n_wrap + 63) >> 6;
    for (uint32_t r = 0u; r < R; ++r) {
        if (!has_piv[r]) continue;
        V2Pay24 acc = frow[r].y;
        for (int32_t w = 0; w < n_words_w; ++w) {
            uint64_t m = frow[r].wm[w];
            int32_t g = w * 16;
            while (m != 0ULL) {
                const uint32_t nib = static_cast<uint32_t>(m & 15ULL);
                if (nib != 0u) v2_xor_pay24(acc, lut4[g][nib]);
                m >>= 4u;
                ++g;
            }
        }
        X_work[piv_item[r]] = acc;
    }

    for (int32_t t = nops - 1; t >= 0; --t) {
        const uint32_t op = op_log[t];
        v2_xor_pay24(X_work[op >> 16u], X_work[op & 0xFFFFu]);
    }

    if (nu > 0 || (H_rows > 0 && H_in != nullptr)) {
        V2Pay24* bins = arena.alloc_zero<V2Pay24>(256u, 64u);
        auto*    hmat = reinterpret_cast<uint8_t (*)[32]>(arena.alloc_zero<uint8_t>(24u * 32u, 64u));
        V2Pay24* hrhs = arena.alloc_zero<V2Pay24>(24u, 64u);
        if (!bins || !hmat || !hrhs) { arena.rewind(mark); return false; }

        for (int32_t r = 0; r < H_rows; ++r) {
            hrhs[r] = H_in ? H_in[r] : V2Pay24{};
            hrhs[r].w[3] = 0ULL;
        }
        for (uint32_t j = 0u; j < d; ++j) {
            v2_xor_pay24(bins[item_b0[j]], X_work[j]);
            v2_xor_pay24(bins[item_b1[j]], X_work[j]);
        }
        for (uint32_t b = 0u; b < 256u; ++b) {
            uint32_t km = static_cast<uint32_t>(bins[b].w[3]);
            bins[b].w[3] = 0ULL;
            while (km != 0u) {
                const uint32_t m = v2_ctz32(km);
                km &= km - 1u;
                for (int32_t r = 0; r < H_rows; ++r) hmat[r][m] ^= kV2T5AFlushMat.M[b][r];
            }
        }
        v2_flush_pay24_bins(kt, bins, hrhs, H_rows);

        if (nu > 0) {
            if (!v2_solve_gf256_heavy_system(kt, hmat, hrhs, H_rows, nu)) {
                arena.rewind(mark);
                return false;
            }
            for (uint32_t j = 0u; j < d; ++j) {
                uint32_t km = static_cast<uint32_t>(X_work[j].w[3]);
                X_work[j].w[3] = 0ULL;
                while (km != 0u) {
                    const uint32_t m = v2_ctz32(km);
                    km &= km - 1u;
                    v2_xor_pay24(X_work[j], hrhs[m]);
                }
            }
        } else {
            for (int32_t r = 0; r < H_rows; ++r) {
                if ((hrhs[r].w[0] | hrhs[r].w[1] | hrhs[r].w[2]) != 0ULL) {
                    arena.rewind(mark);
                    return false;
                }
            }
            for (uint32_t j = 0u; j < d; ++j) X_work[j].w[3] = 0ULL;
        }
    }

    for (uint32_t j = 0u; j < d; ++j) X_out[j] = X_work[j];
    arena.rewind(mark);
    return true;
}

/* ==========================================================================
 * 4. T3 (8B Indexed-46b) Ingest, 1-RTT & Zero-Oracle 2-Flight Codec
 * ========================================================================== */

void v2_t3_ingest_batch(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint64_t kseed,
    const uint8_t* keys8,
    size_t count,
    V2T3Sketch& sk,
    V2LocalKeyHt* opt_ht,
    bool* opt_ht_overflow,
    V2BumpArena& arena) noexcept
{
    if (count == 0u) return;
    sk.finalized = false;

    const size_t mark = arena.mark();
    static constexpr size_t kChunk = 256u;
    uint64_t* kbuf  = arena.alloc<uint64_t>(kChunk, 64u);
    uint64_t* cbuf  = arena.alloc<uint64_t>(kChunk, 64u);
    uint64_t* yloc  = arena.alloc<uint64_t>(kChunk, 64u);
    if (!kbuf || !cbuf || !yloc) { arena.rewind(mark); return; }

    /* Accumulate full-key DualVtc on raw 8B keys via Slot 10 */
    kt->v2_feistel_vtc_batch(prp, keys8, count, OCELOT_V2_PRP_FWD8_VTC, nullptr,
                             &sk.full_vtc64.lo, &sk.full_vtc64.hi, &sk.full_vtc64.g32, 1);
    sk.full_vtc64.cnt += static_cast<int64_t>(count);

    for (size_t base = 0u; base < count; base += kChunk) {
        const size_t n = (count - base < kChunk) ? (count - base) : kChunk;
        for (size_t i = 0u; i < n; ++i) {
            const uint64_t kv = core_load_le64(keys8 + (base + i) * 8u);
            kbuf[i] = kv;
            sk.heal_s1 ^= kv;

            uint32_t pay18 = 0u;
            const uint64_t loc46 = v2_t3_key_to_loc46(kv, kseed, pay18);
            if (opt_ht && opt_ht->cap > 0u) {
                if (!opt_ht->insert_8b(loc46, kv) && opt_ht->count >= opt_ht->max_keys && opt_ht_overflow) {
                    *opt_ht_overflow = true;
                }
            }

            if (sk.R_pay > 0u) {
                uint32_t st = 0u;
                uint8_t offs[11], b0 = 0u, b1 = 0u;
                v2_t5_hash_w96(loc46, sk.R_pay, st, offs, b0, b1);
                for (unsigned t = 0u; t < 11u; ++t) {
                    uint32_t r = st + offs[t];
                    if (r >= sk.R_pay) r -= sk.R_pay;
                    sk.pay_band[r] ^= pay18;
                }
                sk.pay_bins[b0] ^= pay18;
                sk.pay_bins[b1] ^= pay18;
            }

            const uint64_t raw46 = loc46 >> 1u;
            yloc[i] = sk.stage_a.mode_10k
                ? (((raw46 >> 26u) << 44u) | (raw46 & ((1ULL << 26u) - 1ULL)))
                : (((raw46 >> 30u) << 48u) | (raw46 & ((1ULL << 30u) - 1ULL)));

            /* Stage-A VTC uses the Feistel preimage of yloc[i] */
            const uint64_t pre_x = v2_t3_loc46_to_stage_a_pre(kt, prp, loc46, sk.stage_a.mode_10k);
            uint8_t pre_b[8];
            core_store_le64(pre_b, pre_x);
            kt->v2_feistel_vtc_batch(prp, pre_b, 1u, OCELOT_V2_PRP_FWD8_VTC, nullptr,
                                     &sk.stage_a.vtc.lo, &sk.stage_a.vtc.hi, &sk.stage_a.vtc.g32, 1);
            sk.stage_a.vtc.cnt += 1;
        }
        kt->gf64_cube_batch(kbuf, cbuf, &sk.heal_s3, n);
        ocelot_v2_slpb8_ingest_y_batch(kt, kseed, yloc, n, sk.stage_a);
    }
    arena.rewind(mark);
}

ocelot_status_t v2_t3_emit_flight1(
    ocelot_v2_encoder_t* enc,
    uint32_t tier_budget,
    uint8_t* dst,
    size_t dst_bytes,
    size_t& written,
    V2BumpArena& arena) noexcept
{
    const bool two_fl = ((enc->cfg.flags & OCELOT_V2_FLAG_TWO_FLIGHT) != 0u);
    if (two_fl) {
        enc->t3_small.finalize_heavy(enc->kt);
        if (enc->has_10k) enc->t3_10k.finalize_heavy(enc->kt);
        if (dst_bytes < 48u + 16u + 4u + 1700u) return OCELOT_BUFFER_TOO_SMALL;
        size_t pos = 48u;
        core_store_le64(dst + pos, enc->t3_small.heal_s1); pos += 8u;
        core_store_le64(dst + pos, enc->t3_small.heal_s3); pos += 8u;
        const size_t sa_len = v2_slpb8_emit_f1(enc->kt, &enc->prp, enc->t3_small.stage_a, dst + pos + 4u, arena);
        if (sa_len == 0u) return OCELOT_CAPACITY;
        core_store_le32(dst + pos, static_cast<uint32_t>(sa_len));
        pos += 4u + sa_len;
        v2_pack_header48(enc->kt, &enc->prp, enc->t3_small.full_vtc64,
                         static_cast<uint8_t>(OCELOT_V2_PROFILE_T3_INDEXED46),
                         static_cast<uint8_t>(OCELOT_V2_FLIGHT_1),
                         enc->t3_small.R_pay, static_cast<uint32_t>(pos - 48u), dst);
        written = pos;
        return OCELOT_OK;
    }

    const bool use_10k = (tier_budget > OCELOT_V2_MAX_DIFF_SMALL && enc->has_10k);
    V2T3Sketch& sk = use_10k ? enc->t3_10k : enc->t3_small;
    sk.finalize_heavy(enc->kt);

    if (tier_budget == 0u) {
        if (dst_bytes < 48u) return OCELOT_BUFFER_TOO_SMALL;
        v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc64,
                         static_cast<uint8_t>(OCELOT_V2_PROFILE_T3_INDEXED46),
                         static_cast<uint8_t>(OCELOT_V2_FLIGHT_1RTT | OCELOT_V2_WIRE_FLAG_ANCHOR_ONLY),
                         sk.R_pay, 0u, dst);
        written = 48u;
        return OCELOT_OK;
    }

    const size_t mark = arena.mark();
    uint8_t* tmp_sa = arena.alloc<uint8_t>(131072u, 64u);
    uint64_t* bh30  = arena.alloc<uint64_t>(1040u, 64u);
    uint64_t* u18   = (sk.R_pay > 0u) ? arena.alloc<uint64_t>(sk.R_pay, 64u) : nullptr;
    if (!tmp_sa || !bh30 || (sk.R_pay > 0u && !u18)) { arena.rewind(mark); return OCELOT_CAPACITY; }

    const size_t sa_full = v2_slpb8_encode_frame(enc->kt, &enc->prp, enc->kseed, sk.stage_a, tier_budget, tmp_sa, arena);
    if (sa_full == 0u) { arena.rewind(mark); return OCELOT_CAPACITY; }

    const size_t pay18_bytes = (sk.R_pay > 0u)
        ? (((static_cast<size_t>(sk.R_pay) * 18u + 7u) >> 3u) + static_cast<size_t>(sk.H_pay) * 3u)
        : 0u;
    if (dst_bytes < 48u + 16u + 4u + sa_full + 4u + pay18_bytes) {
        arena.rewind(mark);
        return OCELOT_BUFFER_TOO_SMALL;
    }

    size_t pos = 48u;
    core_store_le64(dst + pos, sk.heal_s1); pos += 8u;
    core_store_le64(dst + pos, sk.heal_s3); pos += 8u;

    const bool compress30 = (tier_budget > 24u && !sk.stage_a.mode_10k);
    if (!compress30) {
        core_store_le32(dst + pos, static_cast<uint32_t>(sa_full));
        memcpy(dst + pos + 4u, tmp_sa, sa_full);
        pos += 4u + sa_full;
    } else {
        ocelot_v2_wire_header_t sh{};
        (void)ocelot_v2_wire_header_decode(tmp_sa, sa_full, &sh);
        const uint32_t R_sa  = v2_slpb8_param_R(sh.param_u32);
        const uint32_t n_lay = v2_slpb8_param_nlay(sh.param_u32);
        const uint32_t tid   = v2_slpb8_param_tier(sh.param_u32);
        const uint32_t* prof = (tid == 2u) ? kV2Slpb8Prof64 : (tid == 3u) ? kV2Slpb8Prof256 : kV2Slpb8Prof1K;
        size_t prefix_len = 48u + 192u + 168u + 32u;
        for (uint32_t j = 0u; j < n_lay; ++j) {
            if (j == 0u && prof[0] >= kV2HybridLchMinM) prefix_len += (prof[0] - 1u);
            else                                        prefix_len += prof[j];
        }
        const uint32_t n_bh = (R_sa - 1u) + 18u;
        size_t rd = prefix_len;
        for (uint32_t i = 0u; i < n_bh; ++i) {
            bh30[i] = v2_load_le48(tmp_sa + rd) & 0x3FFFFFFFULL;
            rd += 6u;
        }
        const size_t rem_cubic = sa_full - rd;
        const size_t c_start = pos + 4u;
        memcpy(dst + c_start, tmp_sa, prefix_len);
        size_t c_cur = c_start + prefix_len;
        c_cur += v2_pack_bits_u64(dst + c_cur, bh30, n_bh, 30u);
        if (rem_cubic > 0u) {
            memcpy(dst + c_cur, tmp_sa + rd, rem_cubic);
            c_cur += rem_cubic;
        }
        const uint32_t comp_len = static_cast<uint32_t>(c_cur - c_start);
        core_store_le32(dst + pos, comp_len);
        pos = c_cur;
    }

    core_store_le32(dst + pos, sk.R_pay);
    pos += 4u;
    if (sk.R_pay > 0u) {
        for (uint32_t r = 0u; r < sk.R_pay; ++r) u18[r] = sk.pay_band[r];
        pos += v2_pack_bits_u64(dst + pos, u18, sk.R_pay, 18u);
        for (int32_t h = 0; h < sk.H_pay; ++h) {
            v2_store_le24(dst + pos, sk.pay_heavy[h]);
            pos += 3u;
        }
    }

    const uint8_t ff = static_cast<uint8_t>(OCELOT_V2_FLIGHT_1RTT | (use_10k ? OCELOT_V2_WIRE_FLAG_MODE_10K : 0u));
    v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc64,
                     static_cast<uint8_t>(OCELOT_V2_PROFILE_T3_INDEXED46),
                     ff, sk.R_pay, static_cast<uint32_t>(pos - 48u), dst);
    written = pos;
    arena.rewind(mark);
    return OCELOT_OK;
}

ocelot_status_t v2_t3_respond(
    ocelot_v2_encoder_t* enc,
    const ocelot_v2_wire_req_t& req,
    uint8_t* dst,
    size_t dst_bytes,
    size_t& written,
    V2BumpArena& arena) noexcept
{
    if ((req.req_flags & 0x08u) != 0u) {
        /* Stage-B directional 18-bit payload response */
        const bool use_10k = ((req.req_flags & 0x01u) != 0u);
        if (use_10k && !enc->has_10k) return OCELOT_CAPACITY;
        V2T3Sketch& sk = use_10k ? enc->t3_10k : enc->t3_small;
        sk.finalize_heavy(enc->kt);
        const uint32_t rs = req.req_param_u32;
        const uint32_t hs = req.aux_u16;
        if (rs > sk.R_pay || hs > 24u) return OCELOT_CORRUPT;
        const size_t u18b = (rs > 0u) ? ((static_cast<size_t>(rs) * 18u + 7u) >> 3u) : 0u;
        const size_t need = 48u + u18b + static_cast<size_t>(hs) * 3u;
        if (dst_bytes < need) return OCELOT_BUFFER_TOO_SMALL;

        const size_t mark = arena.mark();
        size_t pos = 48u;
        if (rs > 0u) {
            uint64_t* folded = arena.alloc_zero<uint64_t>(rs, 64u);
            if (!folded) { arena.rewind(mark); return OCELOT_CAPACITY; }
            for (uint32_t r = 0u; r < sk.R_pay; ++r) {
                folded[v2_t5_band_fold_row(r, sk.R_pay, rs)] ^= sk.pay_band[r];
            }
            pos += v2_pack_bits_u64(dst + pos, folded, rs, 18u);
        }
        for (uint32_t h = 0u; h < hs; ++h) {
            v2_store_le24(dst + pos, sk.pay_heavy[h]);
            pos += 3u;
        }
        const uint8_t ff = static_cast<uint8_t>(OCELOT_V2_FLIGHT_STAGE_B | (use_10k ? OCELOT_V2_WIRE_FLAG_MODE_10K : 0u));
        v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc64,
                         static_cast<uint8_t>(OCELOT_V2_PROFILE_T3_INDEXED46),
                         ff, (rs & 0xFFFFu) | ((hs & 0x3Fu) << 16u),
                         static_cast<uint32_t>(pos - 48u), dst);
        written = pos;
        arena.rewind(mark);
        return OCELOT_OK;
    }

    /* Stage-A SLPB-8 Flight-2 / 10K-Flight-1 escalation */
    if (dst_bytes < 131072u) {
        /* Check exact output size in temp arena slice first */
        const size_t mark = arena.mark();
        uint8_t* tmp = arena.alloc<uint8_t>(131072u, 64u);
        if (!tmp) return OCELOT_CAPACITY;
        ocelot_v2_wire_req_t sa_req = req;
        sa_req.profile_id = static_cast<uint8_t>(OCELOT_V2_PROFILE_SLPB8);
        const size_t sa_len = v2_slpb8_emit_f2(enc->kt, &enc->prp, enc->t3_small.stage_a,
                                               enc->has_10k ? &enc->t3_10k.stage_a : nullptr, sa_req, tmp, arena);
        if (sa_len == 0u) { arena.rewind(mark); return OCELOT_CORRUPT; }
        if (dst_bytes < 48u + sa_len) { arena.rewind(mark); return OCELOT_BUFFER_TOO_SMALL; }
        memcpy(dst + 48u, tmp, sa_len);
        const bool is_10k_f1 = ((req.req_flags & 0x01u) != 0u && (req.req_flags & 0x04u) == 0u);
        const V2T3Sketch& sk = ((req.req_flags & 0x01u) != 0u && enc->has_10k) ? enc->t3_10k : enc->t3_small;
        v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc64,
                         static_cast<uint8_t>(OCELOT_V2_PROFILE_T3_INDEXED46),
                         static_cast<uint8_t>(OCELOT_V2_FLIGHT_2 | (is_10k_f1 ? OCELOT_V2_WIRE_FLAG_MODE_10K : 0u)),
                         static_cast<uint32_t>(sa_len), static_cast<uint32_t>(sa_len), dst);
        written = 48u + sa_len;
        arena.rewind(mark);
        return OCELOT_OK;
    }

    ocelot_v2_wire_req_t sa_req = req;
    sa_req.profile_id = static_cast<uint8_t>(OCELOT_V2_PROFILE_SLPB8);
    const size_t sa_len = v2_slpb8_emit_f2(enc->kt, &enc->prp, enc->t3_small.stage_a,
                                           enc->has_10k ? &enc->t3_10k.stage_a : nullptr, sa_req, dst + 48u, arena);
    if (sa_len == 0u) return OCELOT_CORRUPT;
    const V2T3Sketch& sk = ((req.req_flags & 0x01u) != 0u && enc->has_10k) ? enc->t3_10k : enc->t3_small;
    v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc64,
                     static_cast<uint8_t>(OCELOT_V2_PROFILE_T3_INDEXED46),
                     static_cast<uint8_t>(OCELOT_V2_FLIGHT_2),
                     static_cast<uint32_t>(sa_len), static_cast<uint32_t>(sa_len), dst);
    written = 48u + sa_len;
    return OCELOT_OK;
}

namespace {

static uint32_t v2_t3_lookup_loc46(const ocelot_v2_decoder_t* dec, uint64_t loc46, uint64_t out_cands[8]) noexcept {
    if (dec->lookup_fn) {
        uint8_t buf[64] = {};
        uint32_t n = dec->lookup_fn(dec->lookup_ctx, loc46, buf, 8u);
        if (n > 8u) n = 8u;
        for (uint32_t i = 0u; i < n; ++i) out_cands[i] = core_load_le64(buf + i * 8u);
        return n;
    }
    return dec->local_ht.lookup_8b(loc46, out_cands, 8u);
}

static ocelot_status_t v2_t3_finish_stage_b(
    ocelot_v2_decoder_t* dec,
    const V2T3Sketch& local_b,
    const V2DualVtc& dvtc64,
    uint64_t diff_s1,
    uint64_t diff_s3,
    const uint64_t* rem_pre,
    size_t nr,
    const uint64_t* loc_pre,
    size_t nl,
    uint32_t Rp_send,
    int32_t hp_send,
    const V2Pay24* Y_pay,
    const V2Pay24* H_pay,
    V2BumpArena& arena) noexcept
{
    if (nr + nl > dec->max_out_cap) return OCELOT_CAPACITY;
    const size_t mark = arena.mark();

    uint64_t* rem_loc  = arena.alloc<uint64_t>((nr > 0u) ? nr : 1u, 64u);
    uint64_t* loc_l46  = arena.alloc<uint64_t>((nl > 0u) ? nl : 1u, 64u);
    uint64_t* cand_rem = arena.alloc<uint64_t>(nr + 4u, 64u);
    uint64_t* cand_loc = arena.alloc<uint64_t>(nl + 4u, 64u);
    V2Pay24*  Y_work   = (Rp_send > 0u) ? arena.alloc<V2Pay24>(Rp_send, 64u) : nullptr;
    V2Pay24*  X_rem    = (nr > 0u) ? arena.alloc<V2Pay24>(nr, 64u) : nullptr;
    V2Pay24*  pbins    = arena.alloc_zero<V2Pay24>(256u, 64u);
    if (!rem_loc || !loc_l46 || !cand_rem || !cand_loc || !pbins || (Rp_send > 0u && !Y_work) || (nr > 0u && !X_rem)) {
        arena.rewind(mark);
        return OCELOT_CAPACITY;
    }

    for (size_t i = 0u; i < nr; ++i) {
        rem_loc[i] = v2_t3_stage_a_pre_to_loc46(dec->kt, &dec->prp, rem_pre[i], local_b.stage_a.mode_10k);
    }

    size_t amb_idx[4] = {};
    uint64_t amb_cands[4][8] = {};
    uint32_t amb_nf[4] = {};
    uint32_t n_amb = 0u;
    uint32_t total_combos = 1u;

    for (size_t i = 0u; i < nl; ++i) {
        const uint64_t loc46 = v2_t3_stage_a_pre_to_loc46(dec->kt, &dec->prp, loc_pre[i], local_b.stage_a.mode_10k);
        loc_l46[i] = loc46;
        uint64_t cands[8];
        const uint32_t nf = v2_t3_lookup_loc46(dec, loc46, cands);
        if (nf == 0u) { arena.rewind(mark); return OCELOT_MISSING_KEY; }
        cand_loc[i] = cands[0];
        if (nf > 1u && n_amb < 4u) {
            amb_idx[n_amb] = i;
            amb_nf[n_amb] = nf;
            for (uint32_t m = 0u; m < nf; ++m) amb_cands[n_amb][m] = cands[m];
            total_combos *= nf;
            ++n_amb;
        }
    }

    for (uint32_t combo = 0u; combo < total_combos; ++combo) {
        uint32_t tc = combo;
        for (uint32_t a = 0u; a < n_amb; ++a) {
            cand_loc[amb_idx[a]] = amb_cands[a][tc % amb_nf[a]];
            tc /= amb_nf[a];
        }

        V2Pay24 H_work[24] = {};
        for (int32_t h = 0; h < hp_send; ++h) H_work[h] = H_pay[h];
        if (Rp_send > 0u) memcpy(Y_work, Y_pay, static_cast<size_t>(Rp_send) * sizeof(V2Pay24));

        if ((Rp_send > 0u || hp_send > 0) && nl > 0u) {
            memset(pbins, 0, 256u * sizeof(V2Pay24));
            for (size_t i = 0u; i < nl; ++i) {
                uint32_t p18 = 0u;
                (void)v2_t3_key_to_loc46(cand_loc[i], dec->kseed, p18);
                V2Pay24 pv{{p18, 0ULL, 0ULL, 0ULL}};
                uint32_t st = 0u;
                uint8_t offs[11], b0 = 0u, b1 = 0u;
                v2_t5_hash_w96(loc_l46[i], local_b.R_pay, st, offs, b0, b1);
                if (Rp_send > 0u) {
                    for (unsigned t = 0u; t < 11u; ++t) {
                        uint32_t r0 = st + offs[t];
                        if (r0 >= local_b.R_pay) r0 -= local_b.R_pay;
                        v2_xor_pay24(Y_work[v2_t5_band_fold_row(r0, local_b.R_pay, Rp_send)], pv);
                    }
                }
                v2_xor_pay24(pbins[b0], pv);
                v2_xor_pay24(pbins[b1], pv);
            }
            for (uint32_t b = 0u; b < 256u; ++b) {
                if (pbins[b].w[0] == 0ULL) continue;
                uint8_t src3[3];
                v2_store_le24(src3, static_cast<uint32_t>(pbins[b].w[0]));
                for (int32_t h = 0; h < hp_send; ++h) {
                    uint8_t dst3[3];
                    v2_store_le24(dst3, static_cast<uint32_t>(H_work[h].w[0]));
                    dec->kt->v2_gf256_mul_xor_batch(kV2T5AFlushMat.M[b][h], src3, dst3, 3u);
                    H_work[h].w[0] = v2_load_le24(dst3);
                }
            }
        }

        if (nr > 0u) {
            if (!ocelot_v2_t5_solve_cyclic_band(dec->kt, rem_loc, static_cast<uint32_t>(nr),
                                                local_b.R_pay, Rp_send, Y_work, H_work, hp_send, X_rem, arena)) {
                continue;
            }
            bool bad18 = false;
            for (size_t i = 0u; i < nr; ++i) {
                if ((X_rem[i].w[0] >> 18u) != 0ULL) { bad18 = true; break; }
                cand_rem[i] = v2_t3_loc46_pay18_to_key(rem_loc[i], static_cast<uint32_t>(X_rem[i].w[0]), dec->kseed);
            }
            if (bad18) continue;
        }

        size_t cur_nr = nr;
        size_t cur_nl = nl;
        V2DualVtc chk = dvtc64;
        if (cur_nr > 0u) {
            dec->kt->v2_feistel_vtc_batch(&dec->prp, cand_rem, cur_nr, OCELOT_V2_PRP_FWD8_VTC, nullptr,
                                          &chk.lo, &chk.hi, &chk.g32, -1);
            chk.cnt -= static_cast<int64_t>(cur_nr);
        }
        if (cur_nl > 0u) {
            dec->kt->v2_feistel_vtc_batch(&dec->prp, cand_loc, cur_nl, OCELOT_V2_PRP_FWD8_VTC, nullptr,
                                          &chk.lo, &chk.hi, &chk.g32, 1);
            chk.cnt += static_cast<int64_t>(cur_nl);
        }

        if (!chk.is_zero()) {
            /* Attempt 16B GF(2^64) (S_1, S_3) cancelled-pair healer when A and B collided on 46b loc46! */
            uint64_t rs1 = diff_s1;
            uint64_t rs3 = diff_s3;
            for (size_t i = 0u; i < cur_nr; ++i) {
                rs1 ^= cand_rem[i];
                uint64_t c3 = 0ULL;
                dec->kt->gf64_cube_batch(&cand_rem[i], &c3, nullptr, 1u);
                rs3 ^= c3;
            }
            for (size_t i = 0u; i < cur_nl; ++i) {
                rs1 ^= cand_loc[i];
                uint64_t c3 = 0ULL;
                dec->kt->gf64_cube_batch(&cand_loc[i], &c3, nullptr, 1u);
                rs3 ^= c3;
            }
            uint64_t x1 = 0ULL, x2 = 0ULL, tr = 0ULL;
            if (rs1 != 0ULL && gf64_solve_pair3_lane0(dec->kt, rs1, rs3, x1, x2, tr) && cur_nr + 1u + cur_nl + 1u <= dec->max_out_cap) {
                uint32_t p1 = 0u, p2 = 0u;
                const uint64_t l1 = v2_t3_key_to_loc46(x1, dec->kseed, p1);
                const uint64_t l2 = v2_t3_key_to_loc46(x2, dec->kseed, p2);
                if (l1 == l2) {
                    uint64_t lcands[8];
                    const uint32_t nf1 = v2_t3_lookup_loc46(dec, l1, lcands);
                    bool x1_in_b = false;
                    for (uint32_t m = 0u; m < nf1; ++m) if (lcands[m] == x1) x1_in_b = true;
                    const uint64_t kb = x1_in_b ? x1 : x2;
                    const uint64_t ka = x1_in_b ? x2 : x1;
                    cand_rem[cur_nr++] = ka;
                    cand_loc[cur_nl++] = kb;
                    dec->kt->v2_feistel_vtc_batch(&dec->prp, &ka, 1u, OCELOT_V2_PRP_FWD8_VTC, nullptr, &chk.lo, &chk.hi, &chk.g32, -1);
                    dec->kt->v2_feistel_vtc_batch(&dec->prp, &kb, 1u, OCELOT_V2_PRP_FWD8_VTC, nullptr, &chk.lo, &chk.hi, &chk.g32, 1);
                }
            }
        }

        if (chk.is_zero()) {
            for (size_t i = 0u; i < cur_nr; ++i) core_store_le64(dec->final_remote + i * 8u, cand_rem[i]);
            for (size_t i = 0u; i < cur_nl; ++i) core_store_le64(dec->final_local + i * 8u, cand_loc[i]);
            v2_sort_bytes_lex(dec->final_remote, cur_nr, 8u, arena);
            v2_sort_bytes_lex(dec->final_local, cur_nl, 8u, arena);
            dec->final_remote_cnt = cur_nr;
            dec->final_local_cnt = cur_nl;
            dec->reconciled = true;
            dec->fstate.phase = 0u;
            arena.rewind(mark);
            return OCELOT_OK;
        }
    }

    arena.rewind(mark);
    return OCELOT_STALLED;
}

} // namespace

ocelot_status_t v2_t3_process_frame(
    ocelot_v2_decoder_t* dec,
    const uint8_t* frame,
    size_t frame_bytes,
    uint8_t* req_out,
    size_t req_cap,
    size_t& req_written,
    V2BumpArena& arena) noexcept
{
    req_written = 0u;
    if (dec->local_overflow) return OCELOT_CAPACITY;
    dec->t3_small.finalize_heavy(dec->kt);
    if (dec->has_10k) dec->t3_10k.finalize_heavy(dec->kt);

    ocelot_v2_wire_header_t hdr{};
    V2DualVtc dvtc64{};
    const ocelot_status_t hst = v2_unpack_and_auth_header48(
        dec->kt, &dec->prp, frame, frame_bytes,
        static_cast<uint8_t>(OCELOT_V2_PROFILE_T3_INDEXED46),
        dec->t3_small.full_vtc64, hdr, dvtc64);
    if (hst != OCELOT_OK) return hst;

    if (dvtc64.is_zero()) {
        dec->final_remote_cnt = 0u;
        dec->final_local_cnt = 0u;
        dec->reconciled = true;
        dec->fstate.phase = 0u;
        return OCELOT_OK;
    }

    const uint8_t fl = static_cast<uint8_t>(hdr.flight_flags & OCELOT_V2_FLIGHT_MASK);
    if (fl == OCELOT_V2_FLIGHT_1RTT) {
        if ((hdr.flight_flags & OCELOT_V2_WIRE_FLAG_ANCHOR_ONLY) != 0u || frame_bytes == 48u) {
            return OCELOT_NEED_MORE;
        }
        const bool frame_10k = ((hdr.flight_flags & OCELOT_V2_WIRE_FLAG_MODE_10K) != 0u);
        if (frame_10k && !dec->has_10k) return OCELOT_CAPACITY;
        const V2T3Sketch& local_b = frame_10k ? dec->t3_10k : dec->t3_small;

        if (frame_bytes < 48u + 16u + 4u + 48u + 4u) return OCELOT_CORRUPT;
        size_t pos = 48u;
        const uint64_t rem_s1 = core_load_le64(frame + pos); pos += 8u;
        const uint64_t rem_s3 = core_load_le64(frame + pos); pos += 8u;
        const uint32_t comp_len = core_load_le32(frame + pos); pos += 4u;
        if (comp_len < 48u || comp_len > frame_bytes - pos || frame_bytes - pos - comp_len < 4u) {
            return OCELOT_CORRUPT;
        }

        const size_t mark = arena.mark();
        uint8_t* sa_buf = arena.alloc<uint8_t>(131072u, 64u);
        uint64_t* bh30  = arena.alloc<uint64_t>(1040u, 64u);
        if (!sa_buf || !bh30) { arena.rewind(mark); return OCELOT_CAPACITY; }

        size_t sa_len = 0u;
        ocelot_v2_wire_header_t sh{};
        memcpy(&sh, frame + pos, 48u);
        sh.magic = core_load_le32(frame + pos);
        sh.param_u32 = core_load_le32(frame + pos + 8u);
        sh.payload_bytes = core_load_le32(frame + pos + 12u);
        if (sh.magic != OCELOT_V2_WIRE_MAGIC) { arena.rewind(mark); return OCELOT_CORRUPT; }

        const bool non_compressed =
            ((sh.flight_flags & (OCELOT_V2_WIRE_FLAG_ANCHOR_ONLY | OCELOT_V2_WIRE_FLAG_PS24_ONLY | OCELOT_V2_WIRE_FLAG_MODE_10K)) != 0u);
        if (non_compressed) {
            if (static_cast<size_t>(sh.payload_bytes) + 48u != comp_len) { arena.rewind(mark); return OCELOT_CORRUPT; }
            memcpy(sa_buf, frame + pos, comp_len);
            sa_len = comp_len;
        } else {
            const uint32_t R_sa   = v2_slpb8_param_R(sh.param_u32);
            const uint32_t n_cube = v2_slpb8_param_ncube(sh.param_u32);
            const uint32_t n_lay  = v2_slpb8_param_nlay(sh.param_u32);
            const uint32_t tid    = v2_slpb8_param_tier(sh.param_u32);
            const uint32_t* prof  = (tid == 2u) ? kV2Slpb8Prof64 : (tid == 3u) ? kV2Slpb8Prof256 : (tid == 4u) ? kV2Slpb8Prof1K : nullptr;
            const uint32_t exp_nl = (tid == 2u) ? 7u : (tid == 3u) ? 11u : 18u;
            if (!prof || n_lay != exp_nl || R_sa < 64u || R_sa > 996u || n_cube > 24u) {
                arena.rewind(mark);
                return OCELOT_CORRUPT;
            }
            size_t prefix_len = 48u + 192u + 168u + 32u;
            for (uint32_t j = 0u; j < n_lay; ++j) {
                if (j == 0u && prof[0] >= kV2HybridLchMinM) prefix_len += (prof[0] - 1u);
                else                                        prefix_len += prof[j];
            }
            const uint32_t n_bh = (R_sa - 1u) + 18u;
            const size_t p30_bytes = (static_cast<size_t>(n_bh) * 30u + 7u) >> 3u;
            const size_t rem_c = static_cast<size_t>(n_cube) * 6u;
            if (comp_len != prefix_len + p30_bytes + rem_c) { arena.rewind(mark); return OCELOT_CORRUPT; }
            memcpy(sa_buf, frame + pos, prefix_len);
            (void)v2_unpack_bits_u64(frame + pos + prefix_len, bh30, n_bh, 30u);
            size_t wr = prefix_len;
            for (uint32_t i = 0u; i < n_bh; ++i) {
                v2_store_le48(sa_buf + wr, bh30[i]);
                wr += 6u;
            }
            if (rem_c > 0u) {
                memcpy(sa_buf + wr, frame + pos + prefix_len + p30_bytes, rem_c);
                wr += rem_c;
            }
            sa_len = wr;
            if (static_cast<size_t>(sh.payload_bytes) + 48u != sa_len) { arena.rewind(mark); return OCELOT_CORRUPT; }
        }
        pos += comp_len;

        const uint32_t Rp = core_load_le32(frame + pos); pos += 4u;
        if (Rp != local_b.R_pay) { arena.rewind(mark); return OCELOT_CORRUPT; }
        const size_t u18_bytes = (Rp > 0u) ? ((static_cast<size_t>(Rp) * 18u + 7u) >> 3u) : 0u;
        const size_t h3_bytes  = (Rp > 0u) ? (static_cast<size_t>(local_b.H_pay) * 3u) : 0u;
        if (pos + u18_bytes + h3_bytes != frame_bytes) { arena.rewind(mark); return OCELOT_CORRUPT; }

        uint64_t* rem_pre = arena.alloc<uint64_t>(dec->max_out_cap, 64u);
        uint64_t* loc_pre = arena.alloc<uint64_t>(dec->max_out_cap, 64u);
        if (!rem_pre || !loc_pre) { arena.rewind(mark); return OCELOT_CAPACITY; }
        size_t nr = 0u, nl = 0u;
        const ocelot_status_t sa_st = v2_slpb8_decode_frame_1rtt(
            dec->kt, &dec->prp, dec->kseed, local_b.stage_a, sa_buf, sa_len,
            rem_pre, nr, loc_pre, nl, dec->max_out_cap, arena);
        if (sa_st != OCELOT_OK) { arena.rewind(mark); return sa_st; }

        V2Pay24* Y_pay = (Rp > 0u) ? arena.alloc_zero<V2Pay24>(Rp, 64u) : nullptr;
        uint64_t* raw18 = (Rp > 0u) ? arena.alloc<uint64_t>(Rp, 64u) : nullptr;
        if (Rp > 0u && (!Y_pay || !raw18)) { arena.rewind(mark); return OCELOT_CAPACITY; }
        V2Pay24 H_pay[24] = {};
        if (Rp > 0u) {
            pos += v2_unpack_bits_u64(frame + pos, raw18, Rp, 18u);
            for (uint32_t r = 0u; r < Rp; ++r) Y_pay[r].w[0] = raw18[r] ^ local_b.pay_band[r];
            for (int32_t h = 0; h < local_b.H_pay; ++h) {
                H_pay[h].w[0] = (v2_load_le24(frame + pos) ^ local_b.pay_heavy[h]) & 0xFFFFFFu;
                pos += 3u;
            }
        }

        const ocelot_status_t fin_st = v2_t3_finish_stage_b(
            dec, local_b, dvtc64, rem_s1 ^ local_b.heal_s1, rem_s3 ^ local_b.heal_s3,
            rem_pre, nr, loc_pre, nl, Rp, local_b.H_pay, Y_pay, H_pay, arena);
        arena.rewind(mark);
        return fin_st;
    }

    /* Zero-Oracle 2-Flight Mode */
    if ((dec->cfg.flags & OCELOT_V2_FLAG_TWO_FLIGHT) == 0u) return OCELOT_CORRUPT;

    if (fl == OCELOT_V2_FLIGHT_1 || fl == OCELOT_V2_FLIGHT_2) {
        size_t pos = 48u;
        if (fl == OCELOT_V2_FLIGHT_1) {
            if (frame_bytes < 48u + 16u + 4u + 48u) return OCELOT_CORRUPT;
            dec->fstate.diff_ps[22] = core_load_le64(frame + pos) ^ dec->t3_small.heal_s1; pos += 8u;
            dec->fstate.diff_ps[23] = core_load_le64(frame + pos) ^ dec->t3_small.heal_s3; pos += 8u;
            const uint32_t sa_len = core_load_le32(frame + pos); pos += 4u;
            if (pos + sa_len != frame_bytes) return OCELOT_CORRUPT;
        }
        const uint8_t* sa_ptr = frame + pos;
        const size_t sa_len = frame_bytes - pos;

        /* Save diff_s1/s3 in dedicated fields across Stage-A */
        const uint64_t saved_s1 = (fl == OCELOT_V2_FLIGHT_1) ? (core_load_le64(frame + 48u) ^ dec->t3_small.heal_s1) : dec->fstate.req_stage_b_R;
        const uint64_t saved_s3 = (fl == OCELOT_V2_FLIGHT_1) ? (core_load_le64(frame + 56u) ^ dec->t3_small.heal_s3) : dec->fstate.req_stage_b_H;
        (void)saved_s1; (void)saved_s3;

        uint8_t sa_req_buf[32];
        size_t sa_req_len = 0u;
        size_t nr = 0u, nl = 0u;
        const ocelot_status_t sa_st = v2_slpb8_process_2flight(
            dec->kt, &dec->prp, dec->kseed, dec->t3_small.stage_a,
            dec->has_10k ? &dec->t3_10k.stage_a : nullptr, dec->fstate,
            sa_ptr, sa_len, sa_req_buf, sizeof(sa_req_buf), sa_req_len,
            dec->fstate.stage_a_rem, nr, dec->fstate.stage_a_loc, nl, dec->max_out_cap, arena);

        if (fl == OCELOT_V2_FLIGHT_1) {
            /* Store heal_s1/s3 in stage_a_rem[max_out_cap..max_out_cap+1] */
            dec->fstate.stage_a_rem[dec->max_out_cap + 0u] = core_load_le64(frame + 48u) ^ dec->t3_small.heal_s1;
            dec->fstate.stage_a_rem[dec->max_out_cap + 1u] = core_load_le64(frame + 56u) ^ dec->t3_small.heal_s3;
        }

        if (sa_st == OCELOT_NEED_MORE) {
            if (req_cap < sa_req_len) return OCELOT_BUFFER_TOO_SMALL;
            /* Re-sign OR20 request under OCELOT_V2_PROFILE_T3_INDEXED46 */
            ocelot_v2_wire_req_t rq{};
            if (v2_unpack_and_auth_req(dec->kt, &dec->prp, sa_req_buf, sa_req_len,
                                       static_cast<uint8_t>(OCELOT_V2_PROFILE_SLPB8), rq) != OCELOT_OK) {
                return OCELOT_CORRUPT;
            }
            if (sa_req_len == 32u) {
                v2_pack_req32(dec->kt, &dec->prp, static_cast<uint8_t>(OCELOT_V2_PROFILE_T3_INDEXED46),
                              rq.req_flags, rq.aux_u16, rq.r_e, req_out);
            } else {
                v2_pack_req16(dec->kt, &dec->prp, static_cast<uint8_t>(OCELOT_V2_PROFILE_T3_INDEXED46),
                              rq.req_flags, rq.aux_u16, rq.req_param_u32, req_out);
            }
            req_written = sa_req_len;
            return OCELOT_NEED_MORE;
        }
        if (sa_st != OCELOT_OK) return sa_st;

        /* Stage-A locators solved! If nr == 0 (0/100 B-only skew), finish immediately with 0 Stage-B bytes! */
        dec->fstate.n_stage_a_rem = static_cast<uint32_t>(nr);
        dec->fstate.n_stage_a_loc = static_cast<uint32_t>(nl);
        const V2T3Sketch& local_b = dec->fstate.used_10k ? dec->t3_10k : dec->t3_small;
        if (nr == 0u) {
            return v2_t3_finish_stage_b(dec, local_b, dvtc64,
                                        dec->fstate.stage_a_rem[dec->max_out_cap + 0u],
                                        dec->fstate.stage_a_rem[dec->max_out_cap + 1u],
                                        dec->fstate.stage_a_rem, 0u, dec->fstate.stage_a_loc, nl,
                                        0u, 0, nullptr, nullptr, arena);
        }

        if (req_cap < 16u) return OCELOT_BUFFER_TOO_SMALL;
        uint32_t R_send = 0u, H_send = 0u;
        v2_t5_plan_exact_band(static_cast<uint32_t>(nr), local_b.R_pay, R_send, H_send);
        dec->fstate.req_stage_b_R = R_send;
        dec->fstate.req_stage_b_H = H_send;
        dec->fstate.phase = 4u;
        const uint8_t rflags = static_cast<uint8_t>(0x08u | (dec->fstate.used_10k ? 0x01u : 0u));
        v2_pack_req16(dec->kt, &dec->prp, static_cast<uint8_t>(OCELOT_V2_PROFILE_T3_INDEXED46),
                      rflags, static_cast<uint16_t>(H_send), R_send, req_out);
        req_written = 16u;
        return OCELOT_NEED_MORE;
    }

    if (fl == OCELOT_V2_FLIGHT_STAGE_B && dec->fstate.phase == 4u) {
        const V2T3Sketch& local_b = dec->fstate.used_10k ? dec->t3_10k : dec->t3_small;
        const uint32_t rs = hdr.param_u32 & 0xFFFFu;
        const uint32_t hs = (hdr.param_u32 >> 16u) & 0x3Fu;
        if (rs != dec->fstate.req_stage_b_R || hs != dec->fstate.req_stage_b_H || rs > local_b.R_pay || hs > 24u) {
            return OCELOT_CORRUPT;
        }
        const size_t u18b = (rs > 0u) ? ((static_cast<size_t>(rs) * 18u + 7u) >> 3u) : 0u;
        if (48u + u18b + static_cast<size_t>(hs) * 3u != frame_bytes) return OCELOT_CORRUPT;

        const size_t mark = arena.mark();
        V2Pay24* Y_pay = (rs > 0u) ? arena.alloc_zero<V2Pay24>(rs, 64u) : nullptr;
        uint64_t* raw18 = (rs > 0u) ? arena.alloc<uint64_t>(rs, 64u) : nullptr;
        if (rs > 0u && (!Y_pay || !raw18)) { arena.rewind(mark); return OCELOT_CAPACITY; }
        size_t pos = 48u;
        if (rs > 0u) {
            pos += v2_unpack_bits_u64(frame + pos, raw18, rs, 18u);
            for (uint32_t r = 0u; r < rs; ++r) Y_pay[r].w[0] = raw18[r];
            for (uint32_t r = 0u; r < local_b.R_pay; ++r) {
                Y_pay[v2_t5_band_fold_row(r, local_b.R_pay, rs)].w[0] ^= local_b.pay_band[r];
            }
        }
        V2Pay24 H_pay[24] = {};
        for (uint32_t h = 0u; h < hs; ++h) {
            H_pay[h].w[0] = (v2_load_le24(frame + pos) ^ local_b.pay_heavy[h]) & 0xFFFFFFu;
            pos += 3u;
        }
        const ocelot_status_t st = v2_t3_finish_stage_b(
            dec, local_b, dvtc64,
            dec->fstate.stage_a_rem[dec->max_out_cap + 0u],
            dec->fstate.stage_a_rem[dec->max_out_cap + 1u],
            dec->fstate.stage_a_rem, dec->fstate.n_stage_a_rem,
            dec->fstate.stage_a_loc, dec->fstate.n_stage_a_loc,
            rs, static_cast<int32_t>(hs), Y_pay, H_pay, arena);
        arena.rewind(mark);
        return st;
    }

    return OCELOT_OUT_OF_ORDER;
}

/* ==========================================================================
 * 5. T5A (32B Cyclic) & T5C (32B Cold-DB Lookup) Ingest, 1-RTT & 2-Flight
 * ========================================================================== */

void v2_t5_ingest_batch(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint64_t kseed,
    const uint8_t* keys32,
    size_t count,
    V2T5Sketch& sk,
    V2LocalKeyHt* opt_ht,
    bool* opt_ht_overflow,
    V2BumpArena& arena) noexcept
{
    if (count == 0u) return;
    sk.finalized = false;

    const size_t mark = arena.mark();
    static constexpr size_t kChunk = 256u;
    uint64_t* h0_buf = arena.alloc<uint64_t>(kChunk, 64u);
    uint64_t* y_buf  = arena.alloc<uint64_t>(kChunk, 64u);
    if (!h0_buf || !y_buf) { arena.rewind(mark); return; }

    const uint32_t op = sk.is_t5c ? OCELOT_V2_PRP_KEY32_RAW_H0 : OCELOT_V2_PRP_KEY32_WHITEN;

    for (size_t base = 0u; base < count; base += kChunk) {
        const size_t n = (count - base < kChunk) ? (count - base) : kChunk;
        const uint8_t* chunk_p = keys32 + base * 32u;

        kt->v2_feistel_vtc_batch(prp, chunk_p, n, op, h0_buf,
                                 &sk.full_vtc32.lo, &sk.full_vtc32.hi, &sk.full_vtc32.g32, 1);
        sk.full_vtc32.cnt += static_cast<int64_t>(n);

        for (size_t i = 0u; i < n; ++i) {
            const uint8_t* kp = chunk_p + i * 32u;
            const uint64_t h0 = h0_buf[i];
            if (sk.is_t5c && opt_ht && opt_ht->cap > 0u) {
                if (!opt_ht->insert_32b(h0, kp) && opt_ht->count >= opt_ht->max_keys && opt_ht_overflow) {
                    *opt_ht_overflow = true;
                }
            }
            if (sk.R_band > 0u) {
                V2Pay24 pv{{core_load_le64(kp + 8u), core_load_le64(kp + 16u), core_load_le64(kp + 24u), 0ULL}};
                uint32_t st = 0u;
                uint8_t offs[11], b0 = 0u, b1 = 0u;
                v2_t5_hash_w96(h0, sk.R_band, st, offs, b0, b1);
                for (unsigned t = 0u; t < 11u; ++t) {
                    uint32_t r = st + offs[t];
                    if (r >= sk.R_band) r -= sk.R_band;
                    v2_xor_pay24(sk.band_y[r], pv);
                }
                v2_xor_pay24(sk.bins[b0], pv);
                v2_xor_pay24(sk.bins[b1], pv);
            }
        }

        kt->v2_feistel_vtc_batch(prp, h0_buf, n, OCELOT_V2_PRP_FWD8_VTC, y_buf,
                                 &sk.stage_a.vtc.lo, &sk.stage_a.vtc.hi, &sk.stage_a.vtc.g32, 1);
        sk.stage_a.vtc.cnt += static_cast<int64_t>(n);
        ocelot_v2_slpb8_ingest_y_batch(kt, kseed, y_buf, n, sk.stage_a);
    }
    arena.rewind(mark);
}

ocelot_status_t v2_t5_emit_flight1(
    ocelot_v2_encoder_t* enc,
    uint32_t tier_budget,
    uint8_t* dst,
    size_t dst_bytes,
    size_t& written,
    V2BumpArena& arena) noexcept
{
    const uint8_t prof_id = static_cast<uint8_t>(enc->cfg.profile);
    const uint8_t jr_bit = enc->use_jr_flag ? OCELOT_V2_WIRE_FLAG_JR_IRS : 0u;
    const bool two_fl = ((enc->cfg.flags & OCELOT_V2_FLAG_TWO_FLIGHT) != 0u);

    if (two_fl) {
        enc->t5_small.finalize_heavy(enc->kt);
        if (enc->has_10k) enc->t5_10k.finalize_heavy(enc->kt);
        if (dst_bytes < 48u + 4u + 1700u) return OCELOT_BUFFER_TOO_SMALL;
        const size_t sa_len = v2_slpb8_emit_f1(enc->kt, &enc->prp, enc->t5_small.stage_a, dst + 52u, arena);
        if (sa_len == 0u) return OCELOT_CAPACITY;
        core_store_le32(dst + 48u, static_cast<uint32_t>(sa_len));
        const size_t pos = 52u + sa_len;
        v2_pack_header48(enc->kt, &enc->prp, enc->t5_small.full_vtc32, prof_id,
                         static_cast<uint8_t>(OCELOT_V2_FLIGHT_1 | jr_bit),
                         enc->t5_small.R_band, static_cast<uint32_t>(pos - 48u), dst);
        written = pos;
        return OCELOT_OK;
    }

    const bool use_10k = (tier_budget > OCELOT_V2_MAX_DIFF_SMALL && enc->has_10k);
    V2T5Sketch& sk = use_10k ? enc->t5_10k : enc->t5_small;
    sk.finalize_heavy(enc->kt);

    if (tier_budget == 0u) {
        if (dst_bytes < 48u) return OCELOT_BUFFER_TOO_SMALL;
        v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc32, prof_id,
                         static_cast<uint8_t>(OCELOT_V2_FLIGHT_1RTT | OCELOT_V2_WIRE_FLAG_ANCHOR_ONLY | jr_bit),
                         sk.R_band, 0u, dst);
        written = 48u;
        return OCELOT_OK;
    }

    const size_t mark = arena.mark();
    uint8_t* tmp_sa = arena.alloc<uint8_t>(131072u, 64u);
    if (!tmp_sa) return OCELOT_CAPACITY;
    const size_t sa_len = v2_slpb8_encode_frame(enc->kt, &enc->prp, enc->kseed, sk.stage_a, tier_budget, tmp_sa, arena);
    if (sa_len == 0u) { arena.rewind(mark); return OCELOT_CAPACITY; }

    /* Scale R_send to tier_budget when tier_budget < sk.R_band so small-d tiers are compact! */
    uint32_t R_send = sk.R_band;
    uint32_t H_send = static_cast<uint32_t>(sk.H_rows);
    if (tier_budget < sk.R_band) {
        v2_t5_plan_exact_band(tier_budget, sk.R_band, R_send, H_send);
    }

    const size_t sb_bytes = (static_cast<size_t>(R_send) + static_cast<size_t>(H_send)) * 24u;
    const size_t need = 48u + 4u + sa_len + 5u + sb_bytes;
    if (dst_bytes < need) { arena.rewind(mark); return OCELOT_BUFFER_TOO_SMALL; }

    size_t pos = 48u;
    core_store_le32(dst + pos, static_cast<uint32_t>(sa_len)); pos += 4u;
    memcpy(dst + pos, tmp_sa, sa_len); pos += sa_len;
    core_store_le32(dst + pos, R_send); pos += 4u;
    dst[pos++] = static_cast<uint8_t>(H_send);

    if (R_send > 0u) {
        if (R_send == sk.R_band) {
            for (uint32_t r = 0u; r < R_send; ++r) {
                core_store_le64(dst + pos + 0u,  sk.band_y[r].w[0]);
                core_store_le64(dst + pos + 8u,  sk.band_y[r].w[1]);
                core_store_le64(dst + pos + 16u, sk.band_y[r].w[2]);
                pos += 24u;
            }
        } else {
            V2Pay24* folded = arena.alloc_zero<V2Pay24>(R_send, 64u);
            if (!folded) { arena.rewind(mark); return OCELOT_CAPACITY; }
            for (uint32_t r = 0u; r < sk.R_band; ++r) {
                v2_xor_pay24(folded[v2_t5_band_fold_row(r, sk.R_band, R_send)], sk.band_y[r]);
            }
            for (uint32_t r = 0u; r < R_send; ++r) {
                core_store_le64(dst + pos + 0u,  folded[r].w[0]);
                core_store_le64(dst + pos + 8u,  folded[r].w[1]);
                core_store_le64(dst + pos + 16u, folded[r].w[2]);
                pos += 24u;
            }
        }
    }
    for (uint32_t h = 0u; h < H_send; ++h) {
        core_store_le64(dst + pos + 0u,  sk.heavy[h].w[0]);
        core_store_le64(dst + pos + 8u,  sk.heavy[h].w[1]);
        core_store_le64(dst + pos + 16u, sk.heavy[h].w[2]);
        pos += 24u;
    }

    const uint8_t ff = static_cast<uint8_t>(OCELOT_V2_FLIGHT_1RTT | jr_bit | (use_10k ? OCELOT_V2_WIRE_FLAG_MODE_10K : 0u));
    v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc32, prof_id, ff, sk.R_band, static_cast<uint32_t>(pos - 48u), dst);
    written = pos;
    arena.rewind(mark);
    return OCELOT_OK;
}

ocelot_status_t v2_t5_respond(
    ocelot_v2_encoder_t* enc,
    const ocelot_v2_wire_req_t& req,
    uint8_t* dst,
    size_t dst_bytes,
    size_t& written,
    V2BumpArena& arena) noexcept
{
    const uint8_t prof_id = static_cast<uint8_t>(enc->cfg.profile);
    const uint8_t jr_bit = enc->use_jr_flag ? OCELOT_V2_WIRE_FLAG_JR_IRS : 0u;

    if ((req.req_flags & 0x08u) != 0u) {
        /* Stage-B folded 24 B payload band response */
        const bool use_10k = ((req.req_flags & 0x01u) != 0u);
        if (use_10k && !enc->has_10k) return OCELOT_CAPACITY;
        V2T5Sketch& sk = use_10k ? enc->t5_10k : enc->t5_small;
        sk.finalize_heavy(enc->kt);

        const uint32_t rs = req.req_param_u32;
        const uint32_t hs = req.aux_u16;
        if (rs > sk.R_band || hs > 24u) return OCELOT_CORRUPT;
        const size_t need = 48u + (static_cast<size_t>(rs) + static_cast<size_t>(hs)) * 24u;
        if (dst_bytes < need) return OCELOT_BUFFER_TOO_SMALL;

        const size_t mark = arena.mark();
        size_t pos = 48u;
        if (rs > 0u) {
            if (rs == sk.R_band) {
                for (uint32_t r = 0u; r < rs; ++r) {
                    core_store_le64(dst + pos + 0u,  sk.band_y[r].w[0]);
                    core_store_le64(dst + pos + 8u,  sk.band_y[r].w[1]);
                    core_store_le64(dst + pos + 16u, sk.band_y[r].w[2]);
                    pos += 24u;
                }
            } else {
                V2Pay24* folded = arena.alloc_zero<V2Pay24>(rs, 64u);
                if (!folded) { arena.rewind(mark); return OCELOT_CAPACITY; }
                for (uint32_t r = 0u; r < sk.R_band; ++r) {
                    v2_xor_pay24(folded[v2_t5_band_fold_row(r, sk.R_band, rs)], sk.band_y[r]);
                }
                for (uint32_t r = 0u; r < rs; ++r) {
                    core_store_le64(dst + pos + 0u,  folded[r].w[0]);
                    core_store_le64(dst + pos + 8u,  folded[r].w[1]);
                    core_store_le64(dst + pos + 16u, folded[r].w[2]);
                    pos += 24u;
                }
            }
        }
        for (uint32_t h = 0u; h < hs; ++h) {
            core_store_le64(dst + pos + 0u,  sk.heavy[h].w[0]);
            core_store_le64(dst + pos + 8u,  sk.heavy[h].w[1]);
            core_store_le64(dst + pos + 16u, sk.heavy[h].w[2]);
            pos += 24u;
        }
        const uint8_t ff = static_cast<uint8_t>(OCELOT_V2_FLIGHT_STAGE_B | jr_bit | (use_10k ? OCELOT_V2_WIRE_FLAG_MODE_10K : 0u));
        v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc32, prof_id, ff,
                         (rs & 0xFFFFu) | ((hs & 0x3Fu) << 16u),
                         static_cast<uint32_t>(pos - 48u), dst);
        written = pos;
        arena.rewind(mark);
        return OCELOT_OK;
    }

    const size_t mark = arena.mark();
    uint8_t* tmp = arena.alloc<uint8_t>(131072u, 64u);
    if (!tmp) return OCELOT_CAPACITY;
    ocelot_v2_wire_req_t sa_req = req;
    sa_req.profile_id = static_cast<uint8_t>(OCELOT_V2_PROFILE_SLPB8);
    const size_t sa_len = v2_slpb8_emit_f2(enc->kt, &enc->prp, enc->t5_small.stage_a,
                                           enc->has_10k ? &enc->t5_10k.stage_a : nullptr, sa_req, tmp, arena);
    if (sa_len == 0u) { arena.rewind(mark); return OCELOT_CORRUPT; }
    if (dst_bytes < 48u + sa_len) { arena.rewind(mark); return OCELOT_BUFFER_TOO_SMALL; }
    memcpy(dst + 48u, tmp, sa_len);
    const V2T5Sketch& sk = ((req.req_flags & 0x01u) != 0u && enc->has_10k) ? enc->t5_10k : enc->t5_small;
    v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc32, prof_id,
                     static_cast<uint8_t>(OCELOT_V2_FLIGHT_2 | jr_bit),
                     static_cast<uint32_t>(sa_len), static_cast<uint32_t>(sa_len), dst);
    written = 48u + sa_len;
    arena.rewind(mark);
    return OCELOT_OK;
}

namespace {

static uint32_t v2_t5c_lookup_h0(const ocelot_v2_decoder_t* dec, uint64_t h0, uint8_t out_cands32[8 * 32]) noexcept {
    if (dec->lookup_fn) {
        uint32_t n = dec->lookup_fn(dec->lookup_ctx, h0, out_cands32, 8u);
        if (n > 8u) n = 8u;
        return n;
    }
    return dec->local_ht.lookup_32b(h0, out_cands32, 8u);
}

static ocelot_status_t v2_t5_finish_stage_b(
    ocelot_v2_decoder_t* dec,
    const V2T5Sketch& local_b,
    const V2DualVtc& dvtc32,
    const uint64_t* rem_h0,
    size_t nr,
    const uint64_t* loc_h0,
    size_t nl,
    uint32_t R_send,
    int32_t H_send,
    const V2Pay24* Y_diff_in,
    const V2Pay24* H_diff_in,
    V2BumpArena& arena) noexcept
{
    if (nr + nl > dec->max_out_cap) return OCELOT_CAPACITY;
    const size_t mark = arena.mark();

    if (!local_b.is_t5c) {
        /* T5A: solve all d_tot = nr + nl 24B payloads from symmetric band, then unwhiten lane-0! */
        const uint32_t d_tot = static_cast<uint32_t>(nr + nl);
        uint64_t* all_h0   = arena.alloc<uint64_t>(d_tot + 1u, 64u);
        V2Pay24*  X_pay    = arena.alloc<V2Pay24>(d_tot + 1u, 64u);
        uint8_t*  cand_rem = arena.alloc<uint8_t>((nr + 1u) * 32u, 64u);
        uint8_t*  cand_loc = arena.alloc<uint8_t>((nl + 1u) * 32u, 64u);
        if (!all_h0 || !X_pay || !cand_rem || !cand_loc) { arena.rewind(mark); return OCELOT_CAPACITY; }

        for (size_t i = 0u; i < nr; ++i) all_h0[i] = rem_h0[i];
        for (size_t i = 0u; i < nl; ++i) all_h0[nr + i] = loc_h0[i];

        if (!ocelot_v2_t5_solve_cyclic_band(dec->kt, all_h0, d_tot, local_b.R_band, R_send,
                                            Y_diff_in, H_diff_in, H_send, X_pay, arena)) {
            arena.rewind(mark);
            return OCELOT_STALLED;
        }

        V2DualVtc chk = dvtc32;
        for (size_t i = 0u; i < nr; ++i) {
            uint8_t zkey[32] = {};
            core_store_le64(zkey + 8u,  X_pay[i].w[0]);
            core_store_le64(zkey + 16u, X_pay[i].w[1]);
            core_store_le64(zkey + 24u, X_pay[i].w[2]);
            uint64_t mask0 = 0ULL;
            dec->kt->v2_feistel_vtc_batch(&dec->prp, zkey, 1u, OCELOT_V2_PRP_KEY32_WHITEN, &mask0, nullptr, nullptr, nullptr, 1);
            uint8_t* kp = cand_rem + i * 32u;
            core_store_le64(kp + 0u,  rem_h0[i] ^ mask0);
            core_store_le64(kp + 8u,  X_pay[i].w[0]);
            core_store_le64(kp + 16u, X_pay[i].w[1]);
            core_store_le64(kp + 24u, X_pay[i].w[2]);
        }
        for (size_t i = 0u; i < nl; ++i) {
            uint8_t zkey[32] = {};
            core_store_le64(zkey + 8u,  X_pay[nr + i].w[0]);
            core_store_le64(zkey + 16u, X_pay[nr + i].w[1]);
            core_store_le64(zkey + 24u, X_pay[nr + i].w[2]);
            uint64_t mask0 = 0ULL;
            dec->kt->v2_feistel_vtc_batch(&dec->prp, zkey, 1u, OCELOT_V2_PRP_KEY32_WHITEN, &mask0, nullptr, nullptr, nullptr, 1);
            uint8_t* kp = cand_loc + i * 32u;
            core_store_le64(kp + 0u,  loc_h0[i] ^ mask0);
            core_store_le64(kp + 8u,  X_pay[nr + i].w[0]);
            core_store_le64(kp + 16u, X_pay[nr + i].w[1]);
            core_store_le64(kp + 24u, X_pay[nr + i].w[2]);
        }

        if (nr > 0u) {
            dec->kt->v2_feistel_vtc_batch(&dec->prp, cand_rem, nr, OCELOT_V2_PRP_KEY32_RAW_H0, nullptr,
                                          &chk.lo, &chk.hi, &chk.g32, -1);
            chk.cnt -= static_cast<int64_t>(nr);
        }
        if (nl > 0u) {
            dec->kt->v2_feistel_vtc_batch(&dec->prp, cand_loc, nl, OCELOT_V2_PRP_KEY32_RAW_H0, nullptr,
                                          &chk.lo, &chk.hi, &chk.g32, 1);
            chk.cnt += static_cast<int64_t>(nl);
        }
        if (!chk.is_zero()) {
            arena.rewind(mark);
            return OCELOT_STALLED;
        }

        if (nr > 0u) memcpy(dec->final_remote, cand_rem, nr * 32u);
        if (nl > 0u) memcpy(dec->final_local, cand_loc, nl * 32u);
        v2_sort_bytes_lex(dec->final_remote, nr, 32u, arena);
        v2_sort_bytes_lex(dec->final_local, nl, 32u, arena);
        dec->final_remote_cnt = nr;
        dec->final_local_cnt = nl;
        dec->reconciled = true;
        dec->fstate.phase = 0u;
        arena.rewind(mark);
        return OCELOT_OK;
    }

    /* T5C: Lookup nl B\A keys in cold DB / local_ht, peel from directional band, solve nr A\B payloads, verify 256b DualVtc! */
    uint8_t* cand_rem = arena.alloc<uint8_t>((nr + 1u) * 32u, 64u);
    uint8_t* cand_loc = arena.alloc<uint8_t>((nl + 1u) * 32u, 64u);
    V2Pay24* Y_work   = (R_send > 0u) ? arena.alloc<V2Pay24>(R_send, 64u) : nullptr;
    V2Pay24* X_rem    = (nr > 0u) ? arena.alloc<V2Pay24>(nr, 64u) : nullptr;
    V2Pay24* pbins    = arena.alloc_zero<V2Pay24>(256u, 64u);
    uint8_t* amb_pool = arena.alloc<uint8_t>(4u * 8u * 32u, 64u);
    if (!cand_rem || !cand_loc || !pbins || !amb_pool || (R_send > 0u && !Y_work) || (nr > 0u && !X_rem)) {
        arena.rewind(mark);
        return OCELOT_CAPACITY;
    }

    size_t amb_idx[4] = {};
    uint32_t amb_nf[4] = {};
    uint32_t n_amb = 0u;
    uint32_t total_combos = 1u;

    for (size_t i = 0u; i < nl; ++i) {
        uint8_t cands32[8 * 32];
        const uint32_t nf = v2_t5c_lookup_h0(dec, loc_h0[i], cands32);
        if (nf == 0u) { arena.rewind(mark); return OCELOT_MISSING_KEY; }
        memcpy(cand_loc + i * 32u, cands32, 32u);
        if (nf > 1u && n_amb < 4u) {
            amb_idx[n_amb] = i;
            amb_nf[n_amb] = nf;
            memcpy(amb_pool + static_cast<size_t>(n_amb) * 8u * 32u, cands32, static_cast<size_t>(nf) * 32u);
            total_combos *= nf;
            ++n_amb;
        }
    }

    for (uint32_t combo = 0u; combo < total_combos; ++combo) {
        uint32_t tc = combo;
        for (uint32_t a = 0u; a < n_amb; ++a) {
            const uint32_t pick = tc % amb_nf[a];
            tc /= amb_nf[a];
            memcpy(cand_loc + amb_idx[a] * 32u, amb_pool + (static_cast<size_t>(a) * 8u + pick) * 32u, 32u);
        }

        V2Pay24 H_work[24] = {};
        for (int32_t h = 0; h < H_send; ++h) H_work[h] = H_diff_in ? H_diff_in[h] : V2Pay24{};
        if (R_send > 0u && Y_diff_in) memcpy(Y_work, Y_diff_in, static_cast<size_t>(R_send) * sizeof(V2Pay24));

        if ((R_send > 0u || H_send > 0) && nl > 0u) {
            memset(pbins, 0, 256u * sizeof(V2Pay24));
            for (size_t i = 0u; i < nl; ++i) {
                const uint8_t* kp = cand_loc + i * 32u;
                V2Pay24 pv{{core_load_le64(kp + 8u), core_load_le64(kp + 16u), core_load_le64(kp + 24u), 0ULL}};
                uint32_t st = 0u;
                uint8_t offs[11], b0 = 0u, b1 = 0u;
                v2_t5_hash_w96(core_load_le64(kp), local_b.R_band, st, offs, b0, b1);
                if (R_send > 0u) {
                    for (unsigned t = 0u; t < 11u; ++t) {
                        uint32_t r0 = st + offs[t];
                        if (r0 >= local_b.R_band) r0 -= local_b.R_band;
                        v2_xor_pay24(Y_work[v2_t5_band_fold_row(r0, local_b.R_band, R_send)], pv);
                    }
                }
                v2_xor_pay24(pbins[b0], pv);
                v2_xor_pay24(pbins[b1], pv);
            }
            if (H_send > 0) v2_flush_pay24_bins(dec->kt, pbins, H_work, H_send);
        }

        if (nr > 0u) {
            if (!ocelot_v2_t5_solve_cyclic_band(dec->kt, rem_h0, static_cast<uint32_t>(nr),
                                                local_b.R_band, R_send, Y_work, H_work, H_send, X_rem, arena)) {
                continue;
            }
            for (size_t i = 0u; i < nr; ++i) {
                uint8_t* kp = cand_rem + i * 32u;
                core_store_le64(kp + 0u,  rem_h0[i]);
                core_store_le64(kp + 8u,  X_rem[i].w[0]);
                core_store_le64(kp + 16u, X_rem[i].w[1]);
                core_store_le64(kp + 24u, X_rem[i].w[2]);
            }
        }

        V2DualVtc chk = dvtc32;
        if (nr > 0u) {
            dec->kt->v2_feistel_vtc_batch(&dec->prp, cand_rem, nr, OCELOT_V2_PRP_KEY32_RAW_H0, nullptr,
                                          &chk.lo, &chk.hi, &chk.g32, -1);
            chk.cnt -= static_cast<int64_t>(nr);
        }
        if (nl > 0u) {
            dec->kt->v2_feistel_vtc_batch(&dec->prp, cand_loc, nl, OCELOT_V2_PRP_KEY32_RAW_H0, nullptr,
                                          &chk.lo, &chk.hi, &chk.g32, 1);
            chk.cnt += static_cast<int64_t>(nl);
        }
        if (chk.is_zero()) {
            if (nr > 0u) memcpy(dec->final_remote, cand_rem, nr * 32u);
            if (nl > 0u) memcpy(dec->final_local, cand_loc, nl * 32u);
            v2_sort_bytes_lex(dec->final_remote, nr, 32u, arena);
            v2_sort_bytes_lex(dec->final_local, nl, 32u, arena);
            dec->final_remote_cnt = nr;
            dec->final_local_cnt = nl;
            dec->reconciled = true;
            dec->fstate.phase = 0u;
            arena.rewind(mark);
            return OCELOT_OK;
        }
    }

    arena.rewind(mark);
    return OCELOT_STALLED;
}

} // namespace

ocelot_status_t v2_t5_process_frame(
    ocelot_v2_decoder_t* dec,
    const uint8_t* frame,
    size_t frame_bytes,
    uint8_t* req_out,
    size_t req_cap,
    size_t& req_written,
    V2BumpArena& arena) noexcept
{
    req_written = 0u;
    if (dec->local_overflow) return OCELOT_CAPACITY;
    dec->t5_small.finalize_heavy(dec->kt);
    if (dec->has_10k) dec->t5_10k.finalize_heavy(dec->kt);

    const uint8_t prof_id = static_cast<uint8_t>(dec->cfg.profile);
    ocelot_v2_wire_header_t hdr{};
    V2DualVtc dvtc32{};
    const ocelot_status_t hst = v2_unpack_and_auth_header48(
        dec->kt, &dec->prp, frame, frame_bytes, prof_id,
        dec->t5_small.full_vtc32, hdr, dvtc32);
    if (hst != OCELOT_OK) return hst;

    if (dvtc32.is_zero()) {
        dec->final_remote_cnt = 0u;
        dec->final_local_cnt = 0u;
        dec->reconciled = true;
        dec->fstate.phase = 0u;
        return OCELOT_OK;
    }

    const uint8_t fl = static_cast<uint8_t>(hdr.flight_flags & OCELOT_V2_FLIGHT_MASK);
    if (fl == OCELOT_V2_FLIGHT_1RTT) {
        if ((hdr.flight_flags & OCELOT_V2_WIRE_FLAG_ANCHOR_ONLY) != 0u || frame_bytes == 48u) {
            return OCELOT_NEED_MORE;
        }
        const bool frame_10k = ((hdr.flight_flags & OCELOT_V2_WIRE_FLAG_MODE_10K) != 0u);
        if (frame_10k && !dec->has_10k) return OCELOT_CAPACITY;
        const V2T5Sketch& local_b = frame_10k ? dec->t5_10k : dec->t5_small;

        if (frame_bytes < 48u + 4u + 48u + 5u) return OCELOT_CORRUPT;
        size_t pos = 48u;
        const uint32_t sa_len = core_load_le32(frame + pos); pos += 4u;
        if (sa_len < 48u || sa_len > frame_bytes - pos || frame_bytes - pos - sa_len < 5u) {
            return OCELOT_CORRUPT;
        }
        const uint32_t R_send = core_load_le32(frame + pos + sa_len);
        const int32_t H_send = static_cast<int32_t>(frame[pos + sa_len + 4u]);
        if (R_send > local_b.R_band || H_send < 0 || H_send > 24 || hdr.param_u32 != local_b.R_band) {
            return OCELOT_CORRUPT;
        }
        const size_t sb_bytes = (static_cast<size_t>(R_send) + static_cast<size_t>(H_send)) * 24u;
        if (pos + sa_len + 5u + sb_bytes != frame_bytes) return OCELOT_CORRUPT;

        const size_t mark = arena.mark();
        uint64_t* rem_h0 = arena.alloc<uint64_t>(dec->max_out_cap, 64u);
        uint64_t* loc_h0 = arena.alloc<uint64_t>(dec->max_out_cap, 64u);
        if (!rem_h0 || !loc_h0) { arena.rewind(mark); return OCELOT_CAPACITY; }
        size_t nr = 0u, nl = 0u;
        const ocelot_status_t sa_st = v2_slpb8_decode_frame_1rtt(
            dec->kt, &dec->prp, dec->kseed, local_b.stage_a, frame + pos, sa_len,
            rem_h0, nr, loc_h0, nl, dec->max_out_cap, arena);
        if (sa_st != OCELOT_OK) { arena.rewind(mark); return sa_st; }
        pos += sa_len + 5u;

        V2Pay24* Y_diff = (R_send > 0u) ? arena.alloc_zero<V2Pay24>(R_send, 64u) : nullptr;
        if (R_send > 0u && !Y_diff) { arena.rewind(mark); return OCELOT_CAPACITY; }
        for (uint32_t r = 0u; r < R_send; ++r) {
            Y_diff[r].w[0] = core_load_le64(frame + pos + 0u);
            Y_diff[r].w[1] = core_load_le64(frame + pos + 8u);
            Y_diff[r].w[2] = core_load_le64(frame + pos + 16u);
            pos += 24u;
        }
        if (R_send > 0u) {
            for (uint32_t r = 0u; r < local_b.R_band; ++r) {
                v2_xor_pay24(Y_diff[v2_t5_band_fold_row(r, local_b.R_band, R_send)], local_b.band_y[r]);
            }
        }
        V2Pay24 H_diff[24] = {};
        for (int32_t h = 0; h < H_send; ++h) {
            H_diff[h].w[0] = core_load_le64(frame + pos + 0u)  ^ local_b.heavy[h].w[0];
            H_diff[h].w[1] = core_load_le64(frame + pos + 8u)  ^ local_b.heavy[h].w[1];
            H_diff[h].w[2] = core_load_le64(frame + pos + 16u) ^ local_b.heavy[h].w[2];
            pos += 24u;
        }

        const ocelot_status_t st = v2_t5_finish_stage_b(
            dec, local_b, dvtc32, rem_h0, nr, loc_h0, nl, R_send, H_send, Y_diff, H_diff, arena);
        arena.rewind(mark);
        return st;
    }

    /* Zero-Oracle 2-Flight Mode */
    if ((dec->cfg.flags & OCELOT_V2_FLAG_TWO_FLIGHT) == 0u) return OCELOT_CORRUPT;

    if (fl == OCELOT_V2_FLIGHT_1 || fl == OCELOT_V2_FLIGHT_2) {
        size_t pos = 48u;
        if (fl == OCELOT_V2_FLIGHT_1) {
            if (frame_bytes < 52u + 48u) return OCELOT_CORRUPT;
            const uint32_t sa_len = core_load_le32(frame + 48u);
            pos = 52u;
            if (pos + sa_len != frame_bytes) return OCELOT_CORRUPT;
        }

        uint8_t sa_req_buf[32];
        size_t sa_req_len = 0u;
        size_t nr = 0u, nl = 0u;
        const ocelot_status_t sa_st = v2_slpb8_process_2flight(
            dec->kt, &dec->prp, dec->kseed, dec->t5_small.stage_a,
            dec->has_10k ? &dec->t5_10k.stage_a : nullptr, dec->fstate,
            frame + pos, frame_bytes - pos, sa_req_buf, sizeof(sa_req_buf), sa_req_len,
            dec->fstate.stage_a_rem, nr, dec->fstate.stage_a_loc, nl, dec->max_out_cap, arena);

        if (sa_st == OCELOT_NEED_MORE) {
            if (req_cap < sa_req_len) return OCELOT_BUFFER_TOO_SMALL;
            ocelot_v2_wire_req_t rq{};
            if (v2_unpack_and_auth_req(dec->kt, &dec->prp, sa_req_buf, sa_req_len,
                                       static_cast<uint8_t>(OCELOT_V2_PROFILE_SLPB8), rq) != OCELOT_OK) {
                return OCELOT_CORRUPT;
            }
            if (sa_req_len == 32u) {
                v2_pack_req32(dec->kt, &dec->prp, prof_id, rq.req_flags, rq.aux_u16, rq.r_e, req_out);
            } else {
                v2_pack_req16(dec->kt, &dec->prp, prof_id, rq.req_flags, rq.aux_u16, rq.req_param_u32, req_out);
            }
            req_written = sa_req_len;
            return OCELOT_NEED_MORE;
        }
        if (sa_st != OCELOT_OK) return sa_st;

        dec->fstate.n_stage_a_rem = static_cast<uint32_t>(nr);
        dec->fstate.n_stage_a_loc = static_cast<uint32_t>(nl);
        const V2T5Sketch& local_b = dec->fstate.used_10k ? dec->t5_10k : dec->t5_small;

        const uint32_t n_unk = local_b.is_t5c ? static_cast<uint32_t>(nr) : static_cast<uint32_t>(nr + nl);
        if (n_unk == 0u) {
            /* T5C with nr == 0 (A subseteq B): 0 Stage-B payload bytes needed! */
            return v2_t5_finish_stage_b(dec, local_b, dvtc32,
                                        dec->fstate.stage_a_rem, 0u, dec->fstate.stage_a_loc, nl,
                                        0u, 0, nullptr, nullptr, arena);
        }

        if (req_cap < 16u) return OCELOT_BUFFER_TOO_SMALL;
        uint32_t R_send = 0u, H_send = 0u;
        v2_t5_plan_exact_band(n_unk, local_b.R_band, R_send, H_send);
        dec->fstate.req_stage_b_R = R_send;
        dec->fstate.req_stage_b_H = H_send;
        dec->fstate.phase = 4u;
        const uint8_t rflags = static_cast<uint8_t>(0x08u | (dec->fstate.used_10k ? 0x01u : 0u));
        v2_pack_req16(dec->kt, &dec->prp, prof_id, rflags, static_cast<uint16_t>(H_send), R_send, req_out);
        req_written = 16u;
        return OCELOT_NEED_MORE;
    }

    if (fl == OCELOT_V2_FLIGHT_STAGE_B && dec->fstate.phase == 4u) {
        const V2T5Sketch& local_b = dec->fstate.used_10k ? dec->t5_10k : dec->t5_small;
        const uint32_t rs = hdr.param_u32 & 0xFFFFu;
        const uint32_t hs = (hdr.param_u32 >> 16u) & 0x3Fu;
        if (rs != dec->fstate.req_stage_b_R || hs != dec->fstate.req_stage_b_H || rs > local_b.R_band || hs > 24u) {
            return OCELOT_CORRUPT;
        }
        if (48u + (static_cast<size_t>(rs) + static_cast<size_t>(hs)) * 24u != frame_bytes) {
            return OCELOT_CORRUPT;
        }

        const size_t mark = arena.mark();
        V2Pay24* Y_diff = (rs > 0u) ? arena.alloc_zero<V2Pay24>(rs, 64u) : nullptr;
        if (rs > 0u && !Y_diff) { arena.rewind(mark); return OCELOT_CAPACITY; }
        size_t pos = 48u;
        for (uint32_t r = 0u; r < rs; ++r) {
            Y_diff[r].w[0] = core_load_le64(frame + pos + 0u);
            Y_diff[r].w[1] = core_load_le64(frame + pos + 8u);
            Y_diff[r].w[2] = core_load_le64(frame + pos + 16u);
            pos += 24u;
        }
        if (rs > 0u) {
            for (uint32_t r = 0u; r < local_b.R_band; ++r) {
                v2_xor_pay24(Y_diff[v2_t5_band_fold_row(r, local_b.R_band, rs)], local_b.band_y[r]);
            }
        }
        V2Pay24 H_diff[24] = {};
        for (uint32_t h = 0u; h < hs; ++h) {
            H_diff[h].w[0] = core_load_le64(frame + pos + 0u)  ^ local_b.heavy[h].w[0];
            H_diff[h].w[1] = core_load_le64(frame + pos + 8u)  ^ local_b.heavy[h].w[1];
            H_diff[h].w[2] = core_load_le64(frame + pos + 16u) ^ local_b.heavy[h].w[2];
            pos += 24u;
        }

        const ocelot_status_t st = v2_t5_finish_stage_b(
            dec, local_b, dvtc32,
            dec->fstate.stage_a_rem, dec->fstate.n_stage_a_rem,
            dec->fstate.stage_a_loc, dec->fstate.n_stage_a_loc,
            rs, static_cast<int32_t>(hs), Y_diff, H_diff, arena);
        arena.rewind(mark);
        return st;
    }

    return OCELOT_OUT_OF_ORDER;
}

} // namespace ocelot
