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

static OCELOT_V2_FORCEINLINE uint64_t v2_full_hash_32b(const uint8_t key32[32]) noexcept {
    const uint64_t w0 = core_load_le64(key32 + 0u);
    const uint64_t w1 = core_load_le64(key32 + 8u);
    const uint64_t w2 = core_load_le64(key32 + 16u);
    const uint64_t w3 = core_load_le64(key32 + 24u);
    return v2_mix64(w0 ^ v2_mix64(w1 + 0x9E3779B97F4A7C15ULL) ^
                    v2_mix64(w2 + 0xBF58476D1CE4E5B9ULL) ^
                    v2_mix64(w3 + 0x94D049BB133111EBULL));
}

static OCELOT_V2_FORCEINLINE void v2_ht_link_prefix(
    V2LocalKeyHt& ht, uint32_t slot, uint64_t tag) noexcept
{
    const uint32_t b = static_cast<uint32_t>(v2_mix64(tag)) & ht.mask;
    const uint32_t old_head = ht.prefix_head[b];
    ht.prefix_prev[slot] = V2LocalKeyHt::kNilSlot;
    ht.prefix_next[slot] = old_head;
    if (old_head != V2LocalKeyHt::kNilSlot) {
        ht.prefix_prev[old_head] = slot;
    }
    ht.prefix_head[b] = slot;
}

static OCELOT_V2_FORCEINLINE void v2_ht_unlink_prefix(
    V2LocalKeyHt& ht, uint32_t slot, uint64_t tag) noexcept
{
    const uint32_t b = static_cast<uint32_t>(v2_mix64(tag)) & ht.mask;
    const uint32_t prv = ht.prefix_prev[slot];
    const uint32_t nxt = ht.prefix_next[slot];
    if (prv != V2LocalKeyHt::kNilSlot) {
        ht.prefix_next[prv] = nxt;
    } else {
        ht.prefix_head[b] = nxt;
    }
    if (nxt != V2LocalKeyHt::kNilSlot) {
        ht.prefix_prev[nxt] = prv;
    }
    ht.prefix_prev[slot] = V2LocalKeyHt::kNilSlot;
    ht.prefix_next[slot] = V2LocalKeyHt::kNilSlot;
}

static OCELOT_V2_FORCEINLINE void v2_ht_relocate_prefix_node(
    V2LocalKeyHt& ht, uint32_t old_slot, uint32_t new_slot, uint64_t tag) noexcept
{
    const uint32_t b = static_cast<uint32_t>(v2_mix64(tag)) & ht.mask;
    const uint32_t prv = ht.prefix_prev[old_slot];
    const uint32_t nxt = ht.prefix_next[old_slot];
    ht.prefix_prev[new_slot] = prv;
    ht.prefix_next[new_slot] = nxt;
    if (prv != V2LocalKeyHt::kNilSlot) {
        ht.prefix_next[prv] = new_slot;
    } else {
        ht.prefix_head[b] = new_slot;
    }
    if (nxt != V2LocalKeyHt::kNilSlot) {
        ht.prefix_prev[nxt] = new_slot;
    }
    ht.prefix_prev[old_slot] = V2LocalKeyHt::kNilSlot;
    ht.prefix_next[old_slot] = V2LocalKeyHt::kNilSlot;
}

void V2LocalKeyHt::clear() noexcept {
    count = 0u;
    if (cap > 0u) {
        if (tags) memset(tags, 0, static_cast<size_t>(cap) * sizeof(uint64_t));
        if (prefix_head) memset(prefix_head, 0xFF, static_cast<size_t>(cap) * sizeof(uint32_t));
    }
}

bool V2LocalKeyHt::contains_8b(uint64_t loc46, uint64_t key64) const noexcept {
    if (cap == 0u || !tags || !vals) return false;
    const uint64_t tag = loc46 | 1ULL;
    uint32_t slot = static_cast<uint32_t>(v2_mix64(key64)) & mask;
    for (uint32_t probe = 0u; probe < cap; ++probe) {
        const uint64_t cur = tags[slot];
        if (cur == 0ULL) return false;
        if (cur == tag && core_load_le64(vals + static_cast<size_t>(slot) * 8u) == key64) {
            return true;
        }
        slot = (slot + 1u) & mask;
    }
    return false;
}

V2HtInsertStatus V2LocalKeyHt::insert_8b(uint64_t loc46, uint64_t key64) noexcept {
    if (cap == 0u || !tags || !vals || !prefix_head || !prefix_prev || !prefix_next) return V2HtInsertStatus::kFull;
    const uint64_t tag = loc46 | 1ULL;
    uint32_t slot = static_cast<uint32_t>(v2_mix64(key64)) & mask;
    for (uint32_t probe = 0u; probe < cap; ++probe) {
        const uint64_t cur = tags[slot];
        if (cur == 0ULL) {
            if (count >= max_keys) return V2HtInsertStatus::kFull;
            tags[slot] = tag;
            core_store_le64(vals + static_cast<size_t>(slot) * 8u, key64);
            v2_ht_link_prefix(*this, slot, tag);
            ++count;
            return V2HtInsertStatus::kInserted;
        }
        if (cur == tag && core_load_le64(vals + static_cast<size_t>(slot) * 8u) == key64) {
            return V2HtInsertStatus::kDuplicate;
        }
        slot = (slot + 1u) & mask;
    }
    return V2HtInsertStatus::kFull;
}

bool V2LocalKeyHt::remove_8b(uint64_t loc46, uint64_t key64) noexcept {
    if (cap == 0u || !tags || !vals || !prefix_head || !prefix_prev || !prefix_next) return false;
    const uint64_t tag = loc46 | 1ULL;
    uint32_t slot = static_cast<uint32_t>(v2_mix64(key64)) & mask;
    for (uint32_t probe = 0u; probe < cap; ++probe) {
        const uint64_t cur = tags[slot];
        if (cur == 0ULL) return false;
        if (cur == tag && core_load_le64(vals + static_cast<size_t>(slot) * 8u) == key64) {
            v2_ht_unlink_prefix(*this, slot, cur);
            --count;
            uint32_t empty = slot;
            uint32_t scan = (empty + 1u) & mask;
            for (uint32_t step = 0u; step < cap && tags[scan] != 0ULL; ++step) {
                const uint64_t scan_tag = tags[scan];
                const uint64_t scan_key = core_load_le64(vals + static_cast<size_t>(scan) * 8u);
                const uint32_t home = static_cast<uint32_t>(v2_mix64(scan_key)) & mask;
                if (((empty - home) & mask) < ((scan - home) & mask)) {
                    tags[empty] = scan_tag;
                    core_store_le64(vals + static_cast<size_t>(empty) * 8u, scan_key);
                    v2_ht_relocate_prefix_node(*this, scan, empty, scan_tag);
                    empty = scan;
                }
                scan = (scan + 1u) & mask;
            }
            tags[empty] = 0ULL;
            return true;
        }
        slot = (slot + 1u) & mask;
    }
    return false;
}

uint32_t V2LocalKeyHt::lookup_8b(uint64_t loc46, uint64_t out_keys[8], uint32_t max_out) const noexcept {
    if (cap == 0u || !tags || !vals || !prefix_head || !prefix_next || max_out == 0u) return 0u;
    const uint64_t tag = loc46 | 1ULL;
    const uint32_t b = static_cast<uint32_t>(v2_mix64(tag)) & mask;
    uint32_t found = 0u;
    uint32_t cur_slot = prefix_head[b];
    for (uint32_t guard = 0u; cur_slot != kNilSlot && guard < cap; ++guard) {
        if (tags[cur_slot] == tag) {
            out_keys[found++] = core_load_le64(vals + static_cast<size_t>(cur_slot) * 8u);
            if (found >= max_out) break;
        }
        cur_slot = prefix_next[cur_slot];
    }
    return found;
}

bool V2LocalKeyHt::contains_32b(uint64_t h0, const uint8_t key32[32]) const noexcept {
    if (cap == 0u || !tags || !vals) return false;
    const uint64_t tag = (h0 >> 1u) | (1ULL << 63u);
    uint32_t slot = static_cast<uint32_t>(v2_full_hash_32b(key32)) & mask;
    for (uint32_t probe = 0u; probe < cap; ++probe) {
        const uint64_t cur = tags[slot];
        if (cur == 0ULL) return false;
        const uint8_t* vp = vals + static_cast<size_t>(slot) * 32u;
        if (cur == tag && memcmp(vp, key32, 32u) == 0) {
            return true;
        }
        slot = (slot + 1u) & mask;
    }
    return false;
}

V2HtInsertStatus V2LocalKeyHt::insert_32b(uint64_t h0, const uint8_t key32[32]) noexcept {
    if (cap == 0u || !tags || !vals || !prefix_head || !prefix_prev || !prefix_next) return V2HtInsertStatus::kFull;
    const uint64_t tag = (h0 >> 1u) | (1ULL << 63u);
    uint32_t slot = static_cast<uint32_t>(v2_full_hash_32b(key32)) & mask;
    for (uint32_t probe = 0u; probe < cap; ++probe) {
        const uint64_t cur = tags[slot];
        uint8_t* vp = vals + static_cast<size_t>(slot) * 32u;
        if (cur == 0ULL) {
            if (count >= max_keys) return V2HtInsertStatus::kFull;
            tags[slot] = tag;
            memcpy(vp, key32, 32u);
            v2_ht_link_prefix(*this, slot, tag);
            ++count;
            return V2HtInsertStatus::kInserted;
        }
        if (cur == tag && memcmp(vp, key32, 32u) == 0) {
            return V2HtInsertStatus::kDuplicate;
        }
        slot = (slot + 1u) & mask;
    }
    return V2HtInsertStatus::kFull;
}

bool V2LocalKeyHt::remove_32b(uint64_t h0, const uint8_t key32[32]) noexcept {
    if (cap == 0u || !tags || !vals || !prefix_head || !prefix_prev || !prefix_next) return false;
    const uint64_t tag = (h0 >> 1u) | (1ULL << 63u);
    uint32_t slot = static_cast<uint32_t>(v2_full_hash_32b(key32)) & mask;
    for (uint32_t probe = 0u; probe < cap; ++probe) {
        const uint64_t cur = tags[slot];
        if (cur == 0ULL) return false;
        const uint8_t* vp = vals + static_cast<size_t>(slot) * 32u;
        if (cur == tag && memcmp(vp, key32, 32u) == 0) {
            v2_ht_unlink_prefix(*this, slot, cur);
            --count;
            uint32_t empty = slot;
            uint32_t scan = (empty + 1u) & mask;
            for (uint32_t step = 0u; step < cap && tags[scan] != 0ULL; ++step) {
                const uint64_t scan_tag = tags[scan];
                const uint8_t* scan_vp = vals + static_cast<size_t>(scan) * 32u;
                const uint32_t home = static_cast<uint32_t>(v2_full_hash_32b(scan_vp)) & mask;
                if (((empty - home) & mask) < ((scan - home) & mask)) {
                    tags[empty] = scan_tag;
                    memcpy(vals + static_cast<size_t>(empty) * 32u, scan_vp, 32u);
                    v2_ht_relocate_prefix_node(*this, scan, empty, scan_tag);
                    empty = scan;
                }
                scan = (scan + 1u) & mask;
            }
            tags[empty] = 0ULL;
            return true;
        }
        slot = (slot + 1u) & mask;
    }
    return false;
}

uint32_t V2LocalKeyHt::lookup_32b(uint64_t h0, uint8_t* out_keys32, uint32_t max_out) const noexcept {
    if (cap == 0u || !tags || !vals || !prefix_head || !prefix_next || max_out == 0u) return 0u;
    const uint64_t tag = (h0 >> 1u) | (1ULL << 63u);
    const uint32_t b = static_cast<uint32_t>(v2_mix64(tag)) & mask;
    uint32_t found = 0u;
    uint32_t cur_slot = prefix_head[b];
    for (uint32_t guard = 0u; cur_slot != kNilSlot && guard < cap; ++guard) {
        const uint8_t* vp = vals + static_cast<size_t>(cur_slot) * 32u;
        if (tags[cur_slot] == tag && core_load_le64(vp) == h0) {
            memcpy(out_keys32 + static_cast<size_t>(found) * 32u, vp, 32u);
            ++found;
            if (found >= max_out) break;
        }
        cur_slot = prefix_next[cur_slot];
    }
    return found;
}

/* ==========================================================================
 * 2. T3 & T5 Sketch Maintenance, Portable LE Bit-Packing & 96 B GF(2^192) Anchor
 * ========================================================================== */

namespace {

static constexpr size_t kMaxEmbeddedSlpb8Bytes = 114688u;
static constexpr size_t kT5CAnchorWireBytes    = 96u;

static inline bool v2_dvtc_eq(const V2DualVtc& a, const V2DualVtc& b) noexcept {
    return a.lo == b.lo && a.hi == b.hi && a.g32 == b.g32 && a.cnt == b.cnt;
}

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

static void v2_accum_vtc8_u64_array(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    const uint64_t* keys,
    size_t count,
    V2DualVtc& io_vtc,
    int32_t sign) noexcept
{
    uint8_t le_buf[64u * 8u];
    for (size_t base = 0u; base < count; base += 64u) {
        const size_t n = (count - base < 64u) ? (count - base) : 64u;
        for (size_t i = 0u; i < n; ++i) {
            core_store_le64(le_buf + i * 8u, keys[base + i]);
        }
        kt->v2_feistel_vtc_batch(prp, le_buf, n, OCELOT_V2_PRP_FWD8_VTC, nullptr,
                                 &io_vtc.lo, &io_vtc.hi, &io_vtc.g32, sign);
    }
    if (sign >= 0) io_vtc.cnt += static_cast<int64_t>(count);
    else           io_vtc.cnt -= static_cast<int64_t>(count);
}

static size_t v2_pack_bits_u64(uint8_t* dst, const uint64_t* src, uint32_t count, uint32_t bits) noexcept {
    const size_t tot_bytes = (static_cast<size_t>(count) * static_cast<size_t>(bits) + 7u) >> 3u;
    if (tot_bytes == 0u) return 0u;
    memset(dst, 0, tot_bytes);
    const uint64_t mask = (bits == 64u) ? ~0ULL : ((1ULL << bits) - 1ULL);
    size_t bit_pos = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        const uint64_t v = src[i] & mask;
        const size_t byte_off = bit_pos >> 3u;
        const uint32_t sh = static_cast<uint32_t>(bit_pos & 7u);
        const size_t rem = tot_bytes - byte_off;
        const size_t nb = (rem < 8u) ? rem : 8u;
        const uint64_t lo_part = (sh == 0u) ? v : (v << sh);
        for (size_t b = 0u; b < nb; ++b) {
            dst[byte_off + b] |= static_cast<uint8_t>((lo_part >> (b * 8u)) & 0xFFULL);
        }
        if (sh > 0u && sh + bits > 64u && byte_off + 8u < tot_bytes) {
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
        for (size_t b = 0u; b < nb; ++b) {
            cur |= static_cast<uint64_t>(src[byte_off + b]) << (b * 8u);
        }
        uint64_t v = (sh == 0u) ? cur : (cur >> sh);
        if (sh > 0u && sh + bits > 64u && byte_off + 8u < tot_bytes) {
            v |= static_cast<uint64_t>(src[byte_off + 8u]) << (64u - sh);
        }
        dst[i] = v & mask;
        bit_pos += bits;
    }
    return tot_bytes;
}

struct V2Gf192 {
    uint64_t w[3];
};

static inline V2Gf192 v2_gf192_xor(const V2Gf192& a, const V2Gf192& b) noexcept {
    return V2Gf192{{a.w[0] ^ b.w[0], a.w[1] ^ b.w[1], a.w[2] ^ b.w[2]}};
}

static inline bool v2_gf192_is_zero(const V2Gf192& a) noexcept {
    return (a.w[0] | a.w[1] | a.w[2]) == 0ULL;
}

/* Extension field F_{2^192} = F_{2^64}[u] / (u^3 + u + 1) over F_{2^64} (0x1B) */
static inline V2Gf192 v2_gf192_mul(const V2Gf192& a, const V2Gf192& b) noexcept {
    const uint64_t c0 = gf64_mul(a.w[0], b.w[0]);
    const uint64_t c1 = gf64_mul(a.w[0], b.w[1]) ^ gf64_mul(a.w[1], b.w[0]);
    const uint64_t c2 = gf64_mul(a.w[0], b.w[2]) ^ gf64_mul(a.w[1], b.w[1]) ^ gf64_mul(a.w[2], b.w[0]);
    const uint64_t c3 = gf64_mul(a.w[1], b.w[2]) ^ gf64_mul(a.w[2], b.w[1]);
    const uint64_t c4 = gf64_mul(a.w[2], b.w[2]);
    return V2Gf192{{c0 ^ c3, c1 ^ c3 ^ c4, c2 ^ c4}};
}

static inline V2Gf192 v2_gf192_cube(const V2Gf192& a) noexcept {
    return v2_gf192_mul(v2_gf192_mul(a, a), a);
}

static inline V2Gf192 v2_gf192_inv(const V2Gf192& a) noexcept {
    const V2Gf192 aq{{a.w[0], a.w[2], a.w[1] ^ a.w[2]}};
    const V2Gf192 aq2{{aq.w[0], aq.w[2], aq.w[1] ^ aq.w[2]}};
    const V2Gf192 conj = v2_gf192_mul(aq, aq2);
    const V2Gf192 norm = v2_gf192_mul(a, conj);
    const uint64_t inv_n = gf64_inv(norm.w[0]);
    return V2Gf192{{gf64_mul(conj.w[0], inv_n), gf64_mul(conj.w[1], inv_n), gf64_mul(conj.w[2], inv_n)}};
}

static bool v2_gf192_solve_pair3(
    const OcelotKernelTable* kt,
    const V2Gf192& s1,
    const V2Gf192& s3,
    V2Gf192& out_p1,
    V2Gf192& out_p2) noexcept
{
    if (v2_gf192_is_zero(s1)) return false;
    const V2Gf192 inv_s1 = v2_gf192_inv(s1);
    const V2Gf192 h = v2_gf192_xor(V2Gf192{{1ULL, 0ULL, 0ULL}}, v2_gf192_mul(s3, v2_gf192_cube(inv_s1)));
    uint64_t u0 = 0ULL;
    uint8_t valid = 0u;
    kt->gf64_artin_schreier_batch(&h.w[0], &u0, &valid, 1u);
    if (!valid) return false;

    const uint64_t R = h.w[2] ^ gf64_sq(h.w[1]);
    const uint64_t y = gf64_sq(R) ^ R;
    uint64_t z = 0ULL;
    uint64_t cur = y;
    for (unsigned j = 0u; j < 21u; ++j) {
        z ^= cur;
        cur = gf64_sq(gf64_sq(gf64_sq(cur)));
    }
    const uint64_t W = gf64_sq(z);
    uint64_t u2 = R ^ W;
    for (unsigned j = 0u; j < 62u; ++j) {
        u2 = gf64_sq(u2);
    }
    const uint64_t u1 = gf64_sq(u2) ^ h.w[1];
    const V2Gf192 U{{u0, u1, u2}};
    out_p1 = v2_gf192_mul(s1, U);
    out_p2 = v2_gf192_xor(out_p1, s1);
    if (v2_gf192_is_zero(v2_gf192_xor(out_p1, out_p2))) return false;
    const V2Gf192 chk_s3 = v2_gf192_xor(v2_gf192_cube(out_p1), v2_gf192_cube(out_p2));
    return v2_gf192_is_zero(v2_gf192_xor(chk_s3, s3));
}

static inline uint64_t v2_t5c_tail_phi(uint64_t kseed, uint64_t w1, uint64_t w2, uint64_t w3) noexcept {
    const uint64_t a1 = v2_mix64(kseed ^ 0x243F6A8885A308D3ULL) | 1ULL;
    const uint64_t a2 = v2_mix64(kseed ^ 0x13198A2E03707344ULL) | 1ULL;
    const uint64_t a3 = v2_mix64(kseed ^ 0xA4093822299F31D0ULL) | 1ULL;
    return gf64_mul(a1, w1) ^ gf64_mul(a2, w2) ^ gf64_mul(a3, w3);
}

/* 16-point Vandermonde MDS row functional over GF(2^64): any nonzero (w1, w2, w3) != 0 vanishes on <= 2 of 16 residues (R3-P0-02) */
static inline uint64_t v2_t5c_tail_phi_row(uint64_t kseed, uint32_t row_idx, uint64_t w1, uint64_t w2, uint64_t w3) noexcept {
    const uint64_t a1 = v2_mix64(kseed ^ 0x243F6A8885A308D3ULL) | 1ULL;
    const uint64_t a2 = v2_mix64(kseed ^ 0x13198A2E03707344ULL) | 1ULL;
    const uint64_t a3 = v2_mix64(kseed ^ 0xA4093822299F31D0ULL) | 1ULL;
    const uint64_t g  = static_cast<uint64_t>((row_idx & 15u) + 1u);
    const uint64_t g2 = gf64_sq(g);
    return gf64_mul(a1, w1) ^ gf64_mul(g, gf64_mul(a2, w2)) ^ gf64_mul(g2, gf64_mul(a3, w3));
}

static inline void v2_t5c_anchor_acc_key(
    V2T5CAnchor& anc,
    uint64_t kseed,
    uint64_t h0,
    uint64_t w1,
    uint64_t w2,
    uint64_t w3,
    uint64_t& out_lh) noexcept
{
    const uint64_t phi = v2_t5c_tail_phi(kseed, w1, w2, w3);
    out_lh = gf64_mul(h0, phi);
    anc.xor_tail[0] ^= w1;
    anc.xor_tail[1] ^= w2;
    anc.xor_tail[2] ^= w3;
    const V2Gf192 c3 = v2_gf192_cube(V2Gf192{{w1, w2, w3}});
    anc.cubic_z[0] ^= c3.w[0];
    anc.cubic_z[1] ^= c3.w[1];
    anc.cubic_z[2] ^= c3.w[2];
    anc.lh_s1[0]   ^= gf64_mul(h0, w1);
    anc.lh_s1[1]   ^= gf64_mul(h0, w2);
    anc.lh_s1[2]   ^= gf64_mul(h0, w3);
    anc.lh_s3[0]   ^= gf64_mul(h0, c3.w[0]);
    anc.lh_s3[1]   ^= gf64_mul(h0, c3.w[1]);
    anc.lh_s3[2]   ^= gf64_mul(h0, c3.w[2]);
}

static inline bool v2_t5c_anchor_is_zero(const V2T5CAnchor& anc) noexcept {
    uint64_t acc = 0ULL;
    for (unsigned c = 0u; c < 3u; ++c) {
        acc |= anc.xor_tail[c] | anc.cubic_z[c] | anc.lh_s1[c] | anc.lh_s3[c];
    }
    return acc == 0ULL;
}

static bool v2_t5c_anchor_recover_h0(const V2T5CAnchor& anc, uint64_t& out_h0) noexcept {
    bool have = false;
    uint64_t cand = 0ULL;
    for (unsigned c = 0u; c < 3u; ++c) {
        if (anc.xor_tail[c] != 0ULL) {
            cand = gf64_mul(anc.lh_s1[c], gf64_inv(anc.xor_tail[c]));
            have = true;
            break;
        }
    }
    if (!have) {
        for (unsigned c = 0u; c < 3u; ++c) {
            if (anc.cubic_z[c] != 0ULL) {
                cand = gf64_mul(anc.lh_s3[c], gf64_inv(anc.cubic_z[c]));
                have = true;
                break;
            }
        }
    }
    if (!have) return false;
    for (unsigned c = 0u; c < 3u; ++c) {
        if (gf64_mul(cand, anc.xor_tail[c]) != anc.lh_s1[c]) return false;
        if (gf64_mul(cand, anc.cubic_z[c])  != anc.lh_s3[c]) return false;
    }
    out_h0 = cand;
    return true;
}

static inline void v2_pack_t5c_anchor96(const V2T5CAnchor& anc, uint8_t dst[96]) noexcept {
    core_store_le64(dst + 0u,  anc.xor_tail[0]);
    core_store_le64(dst + 8u,  anc.xor_tail[1]);
    core_store_le64(dst + 16u, anc.xor_tail[2]);
    core_store_le64(dst + 24u, anc.cubic_z[0]);
    core_store_le64(dst + 32u, anc.cubic_z[1]);
    core_store_le64(dst + 40u, anc.cubic_z[2]);
    core_store_le64(dst + 48u, anc.lh_s1[0]);
    core_store_le64(dst + 56u, anc.lh_s1[1]);
    core_store_le64(dst + 64u, anc.lh_s1[2]);
    core_store_le64(dst + 72u, anc.lh_s3[0]);
    core_store_le64(dst + 80u, anc.lh_s3[1]);
    core_store_le64(dst + 88u, anc.lh_s3[2]);
}

static inline V2T5CAnchor v2_unpack_diff_t5c_anchor96(const uint8_t src[96], const V2T5CAnchor& loc) noexcept {
    V2T5CAnchor d{};
    d.xor_tail[0] = core_load_le64(src + 0u)  ^ loc.xor_tail[0];
    d.xor_tail[1] = core_load_le64(src + 8u)  ^ loc.xor_tail[1];
    d.xor_tail[2] = core_load_le64(src + 16u) ^ loc.xor_tail[2];
    d.cubic_z[0]  = core_load_le64(src + 24u) ^ loc.cubic_z[0];
    d.cubic_z[1]  = core_load_le64(src + 32u) ^ loc.cubic_z[1];
    d.cubic_z[2]  = core_load_le64(src + 40u) ^ loc.cubic_z[2];
    d.lh_s1[0]    = core_load_le64(src + 48u) ^ loc.lh_s1[0];
    d.lh_s1[1]    = core_load_le64(src + 56u) ^ loc.lh_s1[1];
    d.lh_s1[2]    = core_load_le64(src + 64u) ^ loc.lh_s1[2];
    d.lh_s3[0]    = core_load_le64(src + 72u) ^ loc.lh_s3[0];
    d.lh_s3[1]    = core_load_le64(src + 80u) ^ loc.lh_s3[1];
    d.lh_s3[2]    = core_load_le64(src + 88u) ^ loc.lh_s3[2];
    return d;
}

} // namespace

void V2T3Sketch::clear() noexcept {
    stage_a.clear();
    full_vtc64.clear();
    heal_s1 = 0ULL;
    heal_s3 = 0ULL;
    if (pay_band && R_pay > 0u) memset(pay_band, 0, static_cast<size_t>(R_pay) * sizeof(uint32_t));
    memset(pay_heavy, 0, sizeof(pay_heavy));
}

void V2T3Sketch::merge_from(const V2T3Sketch& o) noexcept {
    stage_a.merge_from(o.stage_a);
    full_vtc64.merge_add(o.full_vtc64);
    heal_s1 ^= o.heal_s1;
    heal_s3 ^= o.heal_s3;
    for (uint32_t r = 0u; r < R_pay; ++r) pay_band[r] ^= o.pay_band[r];
    for (unsigned h = 0u; h < 24u; ++h) pay_heavy[h] ^= o.pay_heavy[h];
}

void V2T5Sketch::clear() noexcept {
    stage_a.clear();
    full_vtc32.clear();
    t5c_anchor.clear();
    if (band_y && R_band > 0u) memset(band_y, 0, static_cast<size_t>(R_band) * sizeof(V2Pay24));
    memset(heavy, 0, sizeof(heavy));
}

void V2T5Sketch::merge_from(const V2T5Sketch& o) noexcept {
    stage_a.merge_from(o.stage_a);
    full_vtc32.merge_add(o.full_vtc32);
    t5c_anchor.xor_from(o.t5c_anchor);
    for (uint32_t r = 0u; r < R_band; ++r) v2_xor_pay24(band_y[r], o.band_y[r]);
    for (unsigned h = 0u; h < 24u; ++h) v2_xor_pay24(heavy[h], o.heavy[h]);
}

void v2_t5_hash_w96(
    uint64_t loc,
    uint32_t R,
    uint32_t& start,
    uint8_t offs[11],
    uint8_t bins4[4]) noexcept
{
    uint64_t h1 = loc * 0x9E3779B97F4A7C15ULL;
    h1 ^= h1 >> 33u; h1 *= 0xFF51AFD7ED558CCDULL; h1 ^= h1 >> 33u;
    uint64_t h2 = (loc ^ 0x517CC1B727220A95ULL) * 0xC4CEB9FE1A85EC53ULL;
    h2 ^= h2 >> 33u; h2 *= 0x94D049BB133111EBULL; h2 ^= h2 >> 33u;
    uint64_t h3 = (loc ^ 0xD6E8FEB86659FD93ULL) * 0x9E3779B97F4A7C15ULL;
    h3 ^= h3 >> 32u; h3 *= 0xBF58476D1CE4E5B9ULL; h3 ^= h3 >> 31u;
    uint64_t h4 = (loc ^ 0x94D049BB133111EBULL) * 0xBF58476D1CE4E5B9ULL;
    h4 ^= h4 >> 30u; h4 *= 0xFF51AFD7ED558CCDULL; h4 ^= h4 >> 32u;

    start = v2_mulhi64_u32(h1, R);
    bins4[0] = static_cast<uint8_t>(0u   + ((static_cast<uint64_t>(static_cast<uint32_t>(h3))         * 58ULL) >> 32u));
    bins4[1] = static_cast<uint8_t>(58u  + ((static_cast<uint64_t>(static_cast<uint32_t>(h3 >> 32u)) * 58ULL) >> 32u));
    bins4[2] = static_cast<uint8_t>(116u + ((static_cast<uint64_t>(static_cast<uint32_t>(h4))         * 58ULL) >> 32u));
    bins4[3] = static_cast<uint8_t>(174u + ((static_cast<uint64_t>(static_cast<uint32_t>(h4 >> 32u)) * 58ULL) >> 32u));

    offs[0] = 0u;
    if (R >= 4000u) {
        uint64_t t = h2;
        for (unsigned k = 0u; k < 9u; ++k) {
            offs[1u + k] = static_cast<uint8_t>(1u + k * 12u + (((t & 63ULL) * 12ULL) >> 6u));
            t >>= 6u;
        }
        offs[10] = static_cast<uint8_t>(109u + ((((h3 >> 16u) & 63ULL) * 18ULL) >> 6u));
    } else if (R >= 136u) {
        uint64_t mask_lo = 0ULL, mask_hi = 0ULL;
        uint64_t st_rnd = h2 ^ (h3 * 0x9E3779B97F4A7C15ULL);
        for (unsigned k = 0u; k < 10u; ++k) {
            st_rnd = st_rnd * 0xBF58476D1CE4E5B9ULL + 0x94D049BB133111EBULL;
            const uint64_t z = st_rnd ^ (st_rnd >> 29u);
            uint32_t cand = 1u + static_cast<uint32_t>((static_cast<uint64_t>(static_cast<uint32_t>(z)) * 126ULL) >> 32u);
            for (;;) {
                const bool taken = (cand < 64u)
                    ? (((mask_lo >> cand) & 1ULL) != 0ULL)
                    : (((mask_hi >> (cand - 64u)) & 1ULL) != 0ULL);
                if (!taken) break;
                cand = (cand == 126u) ? 1u : (cand + 1u);
            }
            if (cand < 64u) mask_lo |= (1ULL << cand);
            else            mask_hi |= (1ULL << (cand - 64u));
        }
        unsigned out_k = 1u;
        while (mask_lo != 0ULL) {
            const uint32_t b = v2_ctz64(mask_lo);
            mask_lo &= mask_lo - 1ULL;
            offs[out_k++] = static_cast<uint8_t>(b);
        }
        while (mask_hi != 0ULL) {
            const uint32_t b = v2_ctz64(mask_hi);
            mask_hi &= mask_hi - 1ULL;
            offs[out_k++] = static_cast<uint8_t>(64u + b);
        }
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
    if (n_unk == 0u || R_full == 0u) {
        out_R_send = 0u;
        out_H_send = 0u;
        return;
    }
    /* Always transmit all 24 GF(2^64) Vandermonde heavy rows when n_unk > 0 (R2-P0-03, R2-P0-04) */
    out_H_send = 24u;
    if (n_unk <= 132u) {
        uint32_t r1 = n_unk + 28u;
        if (r1 < 36u)  r1 = 36u;
        if (r1 > 160u) r1 = 160u;
        out_R_send = (r1 < R_full) ? r1 : R_full;
        return;
    }
    if (n_unk <= 460u) {
        uint32_t rs = n_unk + 36u;
        if (rs > 512u) rs = 512u;
        out_R_send = (rs < R_full) ? rs : R_full;
        return;
    }
    if (R_full == 10800u) {
        static constexpr uint32_t kDiv10800[14] = {
            540u, 600u, 675u, 720u, 900u, 1080u,
            1200u, 1350u, 1800u, 2160u, 2700u, 3600u, 5400u, 10800u
        };
        const uint32_t need = n_unk + (n_unk / 20u) + 48u;
        out_R_send = 10800u;
        for (unsigned i = 0u; i < 14u; ++i) {
            if (kDiv10800[i] >= need) {
                out_R_send = kDiv10800[i];
                break;
            }
        }
        return;
    }
    out_R_send = R_full;
}

/* ==========================================================================
 * 3. Universal Cyclic Minimum-Cut + GF(2^64) Vandermonde Solver & Annihilator
 * ========================================================================== */

namespace {

struct alignas(64) V2T5FusedRow {
    V2Pay24  y;
    uint64_t wm[4];
};

static bool v2_solve_gf64_heavy_system(
    uint64_t (*hmat)[32],
    V2Pay24* hrhs,
    int32_t H_rows,
    int32_t nu) noexcept
{
    if (nu < 0 || nu > H_rows || nu > 24) return false;
    for (int32_t col = 0; col < nu; ++col) {
        int32_t piv = -1;
        for (int32_t r = col; r < H_rows; ++r) {
            if (hmat[r][col] != 0ULL) { piv = r; break; }
        }
        if (piv < 0) return false;
        if (piv != col) {
            for (int32_t c2 = col; c2 < nu; ++c2) {
                const uint64_t t = hmat[col][c2];
                hmat[col][c2] = hmat[piv][c2];
                hmat[piv][c2] = t;
            }
            const V2Pay24 tp = hrhs[col];
            hrhs[col] = hrhs[piv];
            hrhs[piv] = tp;
        }
        const uint64_t invp = gf64_inv(hmat[col][col]);
        hmat[col][col] = 1ULL;
        for (int32_t c2 = col + 1; c2 < nu; ++c2) {
            hmat[col][c2] = gf64_mul(hmat[col][c2], invp);
        }
        hrhs[col].w[0] = gf64_mul(hrhs[col].w[0], invp);
        hrhs[col].w[1] = gf64_mul(hrhs[col].w[1], invp);
        hrhs[col].w[2] = gf64_mul(hrhs[col].w[2], invp);
        hrhs[col].w[3] = 0ULL;

        for (int32_t r = 0; r < H_rows; ++r) {
            if (r != col && hmat[r][col] != 0ULL) {
                const uint64_t f = hmat[r][col];
                hmat[r][col] = 0ULL;
                for (int32_t c2 = col + 1; c2 < nu; ++c2) {
                    hmat[r][c2] ^= gf64_mul(f, hmat[col][c2]);
                }
                hrhs[r].w[0] ^= gf64_mul(f, hrhs[col].w[0]);
                hrhs[r].w[1] ^= gf64_mul(f, hrhs[col].w[1]);
                hrhs[r].w[2] ^= gf64_mul(f, hrhs[col].w[2]);
            }
        }
    }
    for (int32_t r = nu; r < H_rows; ++r) {
        if ((hrhs[r].w[0] | hrhs[r].w[1] | hrhs[r].w[2]) != 0ULL) return false;
    }
    return true;
}

static bool v2_eval_and_solve_gf64_heavy(
    const OcelotKernelTable* kt,
    const uint64_t* locs,
    uint32_t d,
    V2Pay24* X_io,
    const uint32_t* opt_km,
    int32_t nu,
    const V2Pay24* H_in,
    int32_t H_rows,
    V2BumpArena& arena) noexcept
{
    if (nu > 0 && (nu > H_rows || !H_in)) return false;
    if (nu == 0 && (H_rows <= 0 || !H_in)) {
        for (uint32_t j = 0u; j < d; ++j) X_io[j].w[3] = 0ULL;
        return true;
    }

    const size_t mark = arena.mark();
    uint64_t* p_cur = arena.alloc<uint64_t>(d, 64u);
    uint64_t* p_nxt = arena.alloc<uint64_t>(d, 64u);
    uint64_t* x0    = arena.alloc<uint64_t>(d, 64u);
    uint64_t* x1    = arena.alloc<uint64_t>(d, 64u);
    uint64_t* x2    = arena.alloc<uint64_t>(d, 64u);
    uint64_t* tmp   = arena.alloc<uint64_t>(d, 64u);
    auto*     hmat  = reinterpret_cast<uint64_t (*)[32]>(arena.alloc_zero<uint64_t>(24u * 32u, 64u));
    V2Pay24*  hrhs  = arena.alloc_zero<V2Pay24>(24u, 64u);
    if (!p_cur || !p_nxt || !x0 || !x1 || !x2 || !tmp || !hmat || !hrhs) {
        arena.rewind(mark);
        return false;
    }

    for (int32_t r = 0; r < H_rows; ++r) {
        hrhs[r] = H_in ? H_in[r] : V2Pay24{};
        hrhs[r].w[3] = 0ULL;
    }

    uint64_t or0 = 0ULL, or1 = 0ULL, or2 = 0ULL;
    for (uint32_t j = 0u; j < d; ++j) {
        p_cur[j] = locs[j];
        x0[j] = X_io[j].w[0]; or0 |= x0[j];
        x1[j] = X_io[j].w[1]; or1 |= x1[j];
        x2[j] = X_io[j].w[2]; or2 |= x2[j];
    }

    for (int32_t r = 0; r < H_rows; ++r) {
        if (or0 != 0ULL) {
            kt->gf64_mul_batch(p_cur, x0, tmp, d);
            uint64_t acc = 0ULL;
            for (uint32_t j = 0u; j < d; ++j) acc ^= tmp[j];
            hrhs[r].w[0] ^= acc;
        }
        if (or1 != 0ULL) {
            kt->gf64_mul_batch(p_cur, x1, tmp, d);
            uint64_t acc = 0ULL;
            for (uint32_t j = 0u; j < d; ++j) acc ^= tmp[j];
            hrhs[r].w[1] ^= acc;
        }
        if (or2 != 0ULL) {
            kt->gf64_mul_batch(p_cur, x2, tmp, d);
            uint64_t acc = 0ULL;
            for (uint32_t j = 0u; j < d; ++j) acc ^= tmp[j];
            hrhs[r].w[2] ^= acc;
        }

        if (nu > 0) {
            for (uint32_t j = 0u; j < d; ++j) {
                uint32_t km = opt_km ? opt_km[j] : static_cast<uint32_t>(X_io[j].w[3]);
                while (km != 0u) {
                    const uint32_t m = v2_ctz32(km);
                    km &= km - 1u;
                    hmat[r][m] ^= p_cur[j];
                }
            }
        }

        if (r + 1 < H_rows) {
            kt->gf64_mul_batch(p_cur, locs, p_nxt, d);
            uint64_t* sw = p_cur;
            p_cur = p_nxt;
            p_nxt = sw;
        }
    }

    if (nu > 0) {
        if (!v2_solve_gf64_heavy_system(hmat, hrhs, H_rows, nu)) {
            arena.rewind(mark);
            return false;
        }
        for (uint32_t j = 0u; j < d; ++j) {
            uint32_t km = opt_km ? opt_km[j] : static_cast<uint32_t>(X_io[j].w[3]);
            X_io[j].w[3] = 0ULL;
            while (km != 0u) {
                const uint32_t m = v2_ctz32(km);
                km &= km - 1u;
                v2_xor_pay24(X_io[j], hrhs[m]);
            }
        }
    } else {
        for (int32_t r = 0; r < H_rows; ++r) {
            if ((hrhs[r].w[0] | hrhs[r].w[1] | hrhs[r].w[2]) != 0ULL) {
                arena.rewind(mark);
                return false;
            }
        }
        for (uint32_t j = 0u; j < d; ++j) X_io[j].w[3] = 0ULL;
    }

    arena.rewind(mark);
    return true;
}

/* Monic GF(2^64) Vandermonde annihilator for m_vis <= 23 visible locators + 1 hidden locator
 * using M[0] = Y_sum (power 0, when opt_M0 != nullptr) + H_work[0..H_rows-1] (powers 1..H_rows) (R3-P0-02, R3-P0-04) */
static bool v2_vandermonde_annihilate_single_hidden(
    const uint64_t* vis_locs,
    uint32_t m_vis,
    const V2Pay24* opt_M0,
    const V2Pay24* H_work,
    int32_t H_rows,
    uint64_t& out_loc,
    V2Pay24& out_delta) noexcept
{
    out_loc = 0ULL;
    out_delta = V2Pay24{};
    const int32_t n_mom = H_rows + (opt_M0 ? 1 : 0);
    const uint32_t max_vis = opt_M0 ? 23u : 22u;
    if (!H_work || H_rows < 0 || H_rows > 24 || m_vis > max_vis ||
        n_mom < static_cast<int32_t>(m_vis + 2u) || (m_vis > 0u && !vis_locs)) {
        return false;
    }

    V2Pay24 M[25] = {};
    if (opt_M0) {
        M[0] = *opt_M0;
        for (int32_t r = 0; r < H_rows; ++r) M[r + 1] = H_work[r];
    } else {
        for (int32_t r = 0; r < H_rows; ++r) M[r] = H_work[r];
    }

    uint64_t poly[25] = {};
    poly[0] = 1ULL;
    uint32_t deg = 0u;
    for (uint32_t i = 0u; i < m_vis; ++i) {
        const uint64_t mi = vis_locs[i];
        poly[deg + 1u] = poly[deg];
        for (uint32_t k = deg; k > 0u; --k) {
            poly[k] = poly[k - 1u] ^ gf64_mul(mi, poly[k]);
        }
        poly[0] = gf64_mul(mi, poly[0]);
        ++deg;
    }

    uint64_t z0[3] = {0ULL, 0ULL, 0ULL};
    uint64_t z1[3] = {0ULL, 0ULL, 0ULL};
    for (uint32_t k = 0u; k <= deg; ++k) {
        const uint64_t ck = poly[k];
        if (ck == 0ULL) continue;
        for (unsigned c = 0u; c < 3u; ++c) {
            z0[c] ^= gf64_mul(ck, M[k].w[c]);
            z1[c] ^= gf64_mul(ck, M[k + 1u].w[c]);
        }
    }

    int piv_c = -1;
    for (unsigned c = 0u; c < 3u; ++c) {
        if (z0[c] != 0ULL) { piv_c = static_cast<int>(c); break; }
    }
    if (piv_c < 0) return false;

    const uint64_t L = gf64_mul(z1[piv_c], gf64_inv(z0[piv_c]));
    for (unsigned c = 0u; c < 3u; ++c) {
        if (gf64_mul(L, z0[c]) != z1[c]) return false;
    }
    if (!opt_M0 && L == 0ULL) return false;

    uint64_t pL = opt_M0 ? 1ULL : L;
    for (uint32_t i = 0u; i < m_vis; ++i) {
        const uint64_t diff = L ^ vis_locs[i];
        if (diff == 0ULL) return false;
        pL = gf64_mul(pL, diff);
    }
    if (pL == 0ULL) return false;

    const uint64_t inv_pL = gf64_inv(pL);
    out_loc = L;
    out_delta.w[0] = gf64_mul(z0[0], inv_pL);
    out_delta.w[1] = gf64_mul(z0[1], inv_pL);
    out_delta.w[2] = gf64_mul(z0[2], inv_pL);
    out_delta.w[3] = 0ULL;
    return true;
}

static inline V2Pay24 v2_sum_band_rows(const V2Pay24* Y, uint32_t R_send) noexcept {
    V2Pay24 s{};
    if (!Y) return s;
    for (uint32_t r = 0u; r < R_send; ++r) {
        s.w[0] ^= Y[r].w[0];
        s.w[1] ^= Y[r].w[1];
        s.w[2] ^= Y[r].w[2];
    }
    return s;
}

static bool v2_extract_band_single_residual(
    const uint64_t* locs,
    uint32_t d,
    uint32_t R_full,
    uint32_t R_send,
    const V2Pay24* Y_in,
    V2Pay24& out_delta,
    uint64_t* opt_dual_mask,
    uint64_t& out_target_mask,
    V2BumpArena& arena,
    uint16_t good_q_mask = 0xFFFFu,
    const uint8_t* opt_active_row = nullptr) noexcept
{
    out_delta = V2Pay24{};
    out_target_mask = 0ULL;
    if (R_send == 0u || R_full == 0u || R_send > R_full || !Y_in || (d > 0u && !locs)) return false;

    auto row_is_active = [&](uint32_t rf) noexcept -> bool {
        if (((good_q_mask >> (rf & 15u)) & 1u) == 0u) return false;
        if (opt_active_row && opt_active_row[rf] == 0u) return false;
        return true;
    };

    const size_t mark = arena.mark();

    if (d == 0u) {
        bool have_nz = false;
        uint32_t act_bit = 0u;
        if (opt_dual_mask) memset(opt_dual_mask, 0, static_cast<size_t>(R_send) * sizeof(uint64_t));
        for (uint32_t r = 0u; r < R_send; ++r) {
            if (!row_is_active(r)) continue;
            const V2Pay24& v = Y_in[r];
            const bool nz = ((v.w[0] | v.w[1] | v.w[2]) != 0ULL);
            if (nz) {
                if (!have_nz) {
                    out_delta = v;
                    have_nz = true;
                } else if (v.w[0] != out_delta.w[0] || v.w[1] != out_delta.w[1] ||
                           v.w[2] != out_delta.w[2]) {
                    arena.rewind(mark);
                    return false;
                }
            }
            if (act_bit < 64u) {
                if (opt_dual_mask) opt_dual_mask[r] = (1ULL << act_bit);
                if (nz) out_target_mask |= (1ULL << act_bit);
                ++act_bit;
            } else if (nz && out_target_mask == 0ULL) {
                if (opt_dual_mask) opt_dual_mask[r] |= 1ULL;
                out_target_mask |= 1ULL;
            }
        }
        arena.rewind(mark);
        return have_nz;
    }

    if (R_send <= 512u && d <= 512u) {
        /* R4-P0-06 / R5-Nit-03: Carry 512-bit orig[8] row-combination mask in-place (96 KiB max vs ~2.502 MiB ExtOp log!) */
        struct alignas(64) DenseExtRow {
            V2Pay24  y;
            uint64_t m[8];
            uint64_t orig[8];
            uint8_t  is_act;
        };
        DenseExtRow* rows = arena.alloc_zero<DenseExtRow>(R_send, 64u);
        if (!rows) { arena.rewind(mark); return false; }

        const uint32_t orig_words = (R_send + 63u) >> 6u;
        const uint32_t col_words  = (d + 63u) >> 6u;
        for (uint32_t r = 0u; r < R_send; ++r) {
            if (row_is_active(r)) {
                rows[r].is_act = 1u;
                rows[r].y = Y_in[r];
                if (opt_dual_mask) rows[r].orig[r >> 6u] = (1ULL << (r & 63u));
            }
        }
        for (uint32_t j = 0u; j < d; ++j) {
            uint32_t s = 0u;
            uint8_t offs[11], bins4[4];
            v2_t5_hash_w96(locs[j], R_full, s, offs, bins4);
            for (unsigned k = 0u; k < 11u; ++k) {
                uint32_t r0 = s + offs[k];
                if (r0 >= R_full) r0 -= R_full;
                const uint32_t rf = v2_t5_band_fold_row(r0, R_full, R_send);
                if (row_is_active(rf)) {
                    rows[rf].m[j >> 6u] ^= (1ULL << (j & 63u));
                }
            }
        }
        uint32_t n_piv = 0u;
        for (uint32_t col = 0u; col < d; ++col) {
            const uint32_t cw = col >> 6u;
            const uint64_t cb = 1ULL << (col & 63u);
            int32_t piv = -1;
            for (uint32_t r = n_piv; r < R_send; ++r) {
                if ((rows[r].m[cw] & cb) != 0ULL) { piv = static_cast<int32_t>(r); break; }
            }
            if (piv < 0) continue;
            if (static_cast<uint32_t>(piv) != n_piv) {
                const DenseExtRow tmp = rows[n_piv];
                rows[n_piv] = rows[piv];
                rows[piv] = tmp;
            }
            for (uint32_t r = n_piv + 1u; r < R_send; ++r) {
                if ((rows[r].m[cw] & cb) != 0ULL) {
                    v2_xor_pay24(rows[r].y, rows[n_piv].y);
                    for (uint32_t w = cw; w < col_words; ++w) rows[r].m[w] ^= rows[n_piv].m[w];
                    if (opt_dual_mask) {
                        for (uint32_t w = 0u; w < orig_words; ++w) rows[r].orig[w] ^= rows[n_piv].orig[w];
                    }
                }
            }
            ++n_piv;
        }
        if (n_piv >= R_send) { arena.rewind(mark); return false; }

        bool have_nz = false;
        uint32_t act_null_idx[512];
        uint32_t n_act_null = 0u;
        for (uint32_t r = n_piv; r < R_send; ++r) {
            if (rows[r].is_act == 0u) continue;
            act_null_idx[n_act_null++] = r;
            const V2Pay24& v = rows[r].y;
            const bool nz = ((v.w[0] | v.w[1] | v.w[2]) != 0ULL);
            if (nz) {
                if (!have_nz) { out_delta = v; have_nz = true; }
                else if (v.w[0] != out_delta.w[0] || v.w[1] != out_delta.w[1] ||
                         v.w[2] != out_delta.w[2]) {
                    arena.rewind(mark);
                    return false;
                }
            }
        }
        if (!have_nz || n_act_null == 0u) { arena.rewind(mark); return false; }

        const uint32_t k_lim = (n_act_null < 64u) ? n_act_null : 64u;
        for (uint32_t idx = 0u; idx < k_lim; ++idx) {
            const V2Pay24& v = rows[act_null_idx[idx]].y;
            if ((v.w[0] | v.w[1] | v.w[2]) != 0ULL) out_target_mask |= (1ULL << idx);
        }
        if (opt_dual_mask) {
            memset(opt_dual_mask, 0, static_cast<size_t>(R_send) * sizeof(uint64_t));
            auto scatter_orig_row = [&](uint32_t r_idx, uint64_t dbit) noexcept {
                const uint64_t* ob = rows[r_idx].orig;
                for (uint32_t w = 0u; w < orig_words; ++w) {
                    uint64_t word = ob[w];
                    while (word != 0ULL) {
                        const uint32_t b = v2_ctz64(word);
                        word &= word - 1ULL;
                        const uint32_t s = (w << 6u) + b;
                        if (s < R_send) opt_dual_mask[s] ^= dbit;
                    }
                }
            };
            if (out_target_mask != 0ULL) {
                for (uint32_t idx = 0u; idx < k_lim; ++idx) {
                    scatter_orig_row(act_null_idx[idx], (1ULL << idx));
                }
            } else {
                uint32_t bit = 0u;
                for (uint32_t idx = 0u; idx < n_act_null && bit < 64u; ++idx) {
                    const uint32_t r_idx = act_null_idx[idx];
                    const V2Pay24& v = rows[r_idx].y;
                    if ((v.w[0] | v.w[1] | v.w[2]) != 0ULL || bit > 0u) {
                        scatter_orig_row(r_idx, (1ULL << bit));
                        if ((v.w[0] | v.w[1] | v.w[2]) != 0ULL) out_target_mask |= (1ULL << bit);
                        ++bit;
                    }
                }
            }
        }
        arena.rewind(mark);
        return true;
    }

    static constexpr int32_t kMaxWrap = 256;
    const uint32_t R = R_send;

    uint32_t* item_st    = arena.alloc<uint32_t>(d, 64u);
    auto*     item_offs  = reinterpret_cast<uint16_t (*)[11]>(arena.alloc<uint16_t>(static_cast<size_t>(d) * 11u, 64u));
    uint8_t*  item_cnt   = arena.alloc<uint8_t>(d, 64u);
    uint16_t* item_mo    = arena.alloc<uint16_t>(d, 64u);
    int32_t*  starts_cnt = arena.alloc_zero<int32_t>(R + 2u, 64u);
    int32_t*  diff_cross = arena.alloc_zero<int32_t>(R + 2u, 64u);
    if (!item_st || !item_offs || !item_cnt || !item_mo || !starts_cnt || !diff_cross) {
        arena.rewind(mark);
        return false;
    }

    int32_t init_cross0 = 0;
    for (uint32_t i = 0u; i < d; ++i) {
        uint32_t s_full = 0u;
        uint8_t offs_full[11], bins4[4];
        v2_t5_hash_w96(locs[i], R_full, s_full, offs_full, bins4);

        if (R == R_full && good_q_mask == 0xFFFFu && opt_active_row == nullptr) {
            item_st[i] = s_full;
            item_cnt[i] = 11u;
            for (unsigned k = 0u; k < 11u; ++k) item_offs[i][k] = offs_full[k];
            item_mo[i] = offs_full[10];
        } else {
            uint32_t r11[11];
            uint32_t nr11 = 0u;
            for (unsigned k = 0u; k < 11u; ++k) {
                uint32_t r0 = s_full + offs_full[k];
                if (r0 >= R_full) r0 -= R_full;
                const uint32_t rf = v2_t5_band_fold_row(r0, R_full, R);
                if (row_is_active(rf)) {
                    r11[nr11++] = rf;
                }
            }
            for (uint32_t a = 1u; a < nr11; ++a) {
                const uint32_t key = r11[a];
                uint32_t b = a;
                while (b > 0u && r11[b - 1u] > key) { r11[b] = r11[b - 1u]; --b; }
                r11[b] = key;
            }
            uint32_t uniq[11];
            uint32_t nuq = 0u;
            for (uint32_t k = 0u; k < nr11; ++k) {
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

    uint64_t* piv_lo  = arena.alloc_zero<uint64_t>(R, 64u);
    uint64_t* piv_hi  = arena.alloc_zero<uint64_t>(R, 64u);
    uint8_t*  has_piv = arena.alloc_zero<uint8_t>(R, 64u);
    if (!piv_lo || !piv_hi || !has_piv) { arena.rewind(mark); return false; }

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
        uint64_t lo = 0ULL, hi = 0ULL;
        for (uint8_t k = 0u; k < item_cnt[j]; ++k) {
            const uint16_t off = item_offs[j][k];
            if (off < 64u) lo |= (1ULL << off);
            else           hi |= (1ULL << (off - 64u));
        }
        int32_t pos = sp;
        while ((lo | hi) != 0ULL) {
            adv128(lo, hi, pos);
            if (!has_piv[pos]) {
                has_piv[pos] = 1u;
                piv_lo[pos] = lo;
                piv_hi[pos] = hi;
                break;
            }
            lo ^= piv_lo[pos];
            hi ^= piv_hi[pos];
        }
    }

    V2T5FusedRow* frow = arena.alloc<V2T5FusedRow>(R, 64u);
    if (!frow) { arena.rewind(mark); return false; }
    for (uint32_t r = 0u; r < R; ++r) {
        uint32_t orig_r = r + static_cast<uint32_t>(best_cut);
        if (orig_r >= R) orig_r -= R;
        frow[r].y = row_is_active(orig_r) ? Y_in[orig_r] : V2Pay24{};
        frow[r].wm[0] = frow[r].wm[1] = frow[r].wm[2] = frow[r].wm[3] = 0ULL;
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

    auto cut_row_is_active = [&](uint32_t r_cut) noexcept -> bool {
        uint32_t orig_r = r_cut + static_cast<uint32_t>(best_cut);
        if (orig_r >= R) orig_r -= R;
        return row_is_active(orig_r);
    };

    uint32_t n_np = 0u;
    for (uint32_t r = 0u; r < R; ++r) if (!has_piv[r] && cut_row_is_active(r)) ++n_np;
    if (n_np == 0u) { arena.rewind(mark); return false; }

    /* R4-P0-06 / R5-Nit-03: Bitpacked pivot history (<= 33 KiB at R=1024 vs ~3.015 MiB WrapOp array!) */
    V2T5FusedRow* drow = arena.alloc<V2T5FusedRow>(n_np + 1u, 64u);
    const size_t words_np = (static_cast<size_t>(n_np) + 63u) >> 6u;
    uint32_t* piv_swap  = opt_dual_mask ? arena.alloc<uint32_t>(static_cast<size_t>(kMaxWrap), 64u) : nullptr;
    uint64_t* elim_bits = opt_dual_mask ? arena.alloc_zero<uint64_t>(static_cast<size_t>(kMaxWrap) * words_np, 64u) : nullptr;
    if (!drow || (opt_dual_mask && (!piv_swap || !elim_bits))) { arena.rewind(mark); return false; }

    uint32_t np_idx = 0u;
    for (uint32_t r = 0u; r < R; ++r) if (!has_piv[r] && cut_row_is_active(r)) drow[np_idx++] = frow[r];

    int32_t n_dpiv = 0;
    for (int32_t col = 0; col < n_wrap; ++col) {
        const uint32_t cw = static_cast<uint32_t>(col) >> 6u;
        const uint64_t cb = 1ULL << (static_cast<uint32_t>(col) & 63u);
        int32_t piv = -1;
        for (uint32_t r = static_cast<uint32_t>(n_dpiv); r < n_np; ++r) {
            if ((drow[r].wm[cw] & cb) != 0ULL) { piv = static_cast<int32_t>(r); break; }
        }
        if (piv < 0) continue;
        if (opt_dual_mask) piv_swap[n_dpiv] = static_cast<uint32_t>(piv);
        if (piv != n_dpiv) {
            const V2T5FusedRow tmp = drow[n_dpiv];
            drow[n_dpiv] = drow[piv];
            drow[piv] = tmp;
        }
        const V2T5FusedRow& pr = drow[n_dpiv];
        uint64_t* ebits = opt_dual_mask ? (elim_bits + static_cast<size_t>(n_dpiv) * words_np) : nullptr;
        for (uint32_t r = static_cast<uint32_t>(n_dpiv + 1); r < n_np; ++r) {
            if ((drow[r].wm[cw] & cb) != 0ULL) {
                v2_xor_pay24(drow[r].y, pr.y);
                drow[r].wm[0] ^= pr.wm[0]; drow[r].wm[1] ^= pr.wm[1];
                drow[r].wm[2] ^= pr.wm[2]; drow[r].wm[3] ^= pr.wm[3];
                if (ebits) ebits[r >> 6u] |= (1ULL << (r & 63u));
            }
        }
        ++n_dpiv;
    }

    if (static_cast<uint32_t>(n_dpiv) >= n_np) { arena.rewind(mark); return false; }

    bool have_nz = false;
    const uint32_t n_null_rows = n_np - static_cast<uint32_t>(n_dpiv);
    const uint32_t k_lim = (n_null_rows < 64u) ? n_null_rows : 64u;

    for (uint32_t idx = 0u; idx < n_null_rows; ++idx) {
        const V2Pay24& v = drow[static_cast<uint32_t>(n_dpiv) + idx].y;
        const bool nz = ((v.w[0] | v.w[1] | v.w[2]) != 0ULL);
        if (nz) {
            if (!have_nz) {
                out_delta = v;
                have_nz = true;
            } else if (v.w[0] != out_delta.w[0] || v.w[1] != out_delta.w[1] ||
                       v.w[2] != out_delta.w[2]) {
                arena.rewind(mark);
                return false;
            }
        }
        if (idx < k_lim && nz) {
            out_target_mask |= (1ULL << idx);
        }
    }

    if (!have_nz) {
        arena.rewind(mark);
        return false;
    }

    if (opt_dual_mask) {
        uint64_t* d_dual = arena.alloc_zero<uint64_t>(n_np, 64u);
        uint64_t* f_dual = arena.alloc_zero<uint64_t>(R, 64u);
        if (!d_dual || !f_dual) { arena.rewind(mark); return false; }

        if (out_target_mask != 0ULL) {
            for (uint32_t idx = 0u; idx < k_lim; ++idx) {
                d_dual[static_cast<uint32_t>(n_dpiv) + idx] = (1ULL << idx);
            }
        } else {
            uint32_t bit = 0u;
            for (uint32_t idx = 0u; idx < n_null_rows && bit < 64u; ++idx) {
                const V2Pay24& v = drow[static_cast<uint32_t>(n_dpiv) + idx].y;
                if ((v.w[0] | v.w[1] | v.w[2]) != 0ULL || bit > 0u) {
                    d_dual[static_cast<uint32_t>(n_dpiv) + idx] = (1ULL << bit);
                    if ((v.w[0] | v.w[1] | v.w[2]) != 0ULL) out_target_mask |= (1ULL << bit);
                    ++bit;
                }
            }
        }

        for (int32_t step = n_dpiv - 1; step >= 0; --step) {
            const uint32_t st_u = static_cast<uint32_t>(step);
            const uint64_t* ebits = elim_bits + static_cast<size_t>(st_u) * words_np;
            uint64_t acc = d_dual[st_u];
            for (size_t w = 0u; w < words_np; ++w) {
                uint64_t word = ebits[w];
                while (word != 0ULL) {
                    const uint32_t b = v2_ctz64(word);
                    word &= word - 1ULL;
                    const uint32_t r_idx = static_cast<uint32_t>((w << 6u) + b);
                    if (r_idx < n_np) acc ^= d_dual[r_idx];
                }
            }
            d_dual[st_u] = acc;
            const uint32_t sw_r = piv_swap[st_u];
            if (sw_r != st_u) {
                const uint64_t t = d_dual[st_u];
                d_dual[st_u] = d_dual[sw_r];
                d_dual[sw_r] = t;
            }
        }

        uint32_t r_np_i = 0u;
        for (uint32_t r = 0u; r < R; ++r) {
            if (!has_piv[r] && cut_row_is_active(r)) f_dual[r] = d_dual[r_np_i++];
        }

        for (int32_t r = static_cast<int32_t>(R) - 1; r >= 0; --r) {
            if (!has_piv[r]) continue;
            uint64_t acc = f_dual[r];
            uint64_t lo = piv_lo[r] >> 1u;
            uint64_t hi = piv_hi[r];
            while (lo != 0ULL) {
                const uint32_t b = v2_ctz64(lo);
                lo &= lo - 1ULL;
                acc ^= f_dual[static_cast<uint32_t>(r) + 1u + b];
            }
            if (static_cast<uint32_t>(r) + 64u < R) {
                while (hi != 0ULL) {
                    const uint32_t b = v2_ctz64(hi);
                    hi &= hi - 1ULL;
                    if (static_cast<uint32_t>(r) + 64u + b < R) {
                        acc ^= f_dual[static_cast<uint32_t>(r) + 64u + b];
                    }
                }
            }
            f_dual[r] = acc;
        }

        for (uint32_t r = 0u; r < R; ++r) {
            uint32_t orig_r = r + static_cast<uint32_t>(best_cut);
            if (orig_r >= R) orig_r -= R;
            opt_dual_mask[orig_r] = f_dual[r];
        }
    }

    arena.rewind(mark);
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

    if (R_send == 0u) {
        if (d > static_cast<uint32_t>(H_rows) || d > 24u || !H_in) return false;
        auto* hmat = reinterpret_cast<uint64_t (*)[32]>(arena.alloc_zero<uint64_t>(24u * 32u, 64u));
        V2Pay24* hrhs = arena.alloc_zero<V2Pay24>(24u, 64u);
        if (!hmat || !hrhs) { arena.rewind(mark); return false; }

        for (int32_t r = 0; r < H_rows; ++r) {
            hrhs[r] = H_in[r];
            hrhs[r].w[3] = 0ULL;
        }
        for (uint32_t j = 0u; j < d; ++j) {
            uint64_t pw = locs[j];
            hmat[0][j] = pw;
            for (int32_t r = 1; r < H_rows; ++r) {
                pw = gf64_mul(pw, locs[j]);
                hmat[r][j] = pw;
            }
        }
        if (!v2_solve_gf64_heavy_system(hmat, hrhs, H_rows, static_cast<int32_t>(d))) {
            arena.rewind(mark);
            return false;
        }
        for (uint32_t j = 0u; j < d; ++j) X_out[j] = hrhs[j];
        arena.rewind(mark);
        return true;
    }

    if (!Y_in) return false;

    if (R_send <= 512u && d <= 512u) {
        struct alignas(64) DenseRow {
            V2Pay24  y;
            uint64_t m[8];
        };
        DenseRow* rows = arena.alloc_zero<DenseRow>(R_send, 64u);
        V2Pay24*  X_y  = arena.alloc_zero<V2Pay24>(512u, 64u);
        uint32_t* X_km = arena.alloc_zero<uint32_t>(512u, 64u);
        if (!rows || !X_y || !X_km) {
            arena.rewind(mark);
            return false;
        }

        const uint32_t n_words = (d + 63u) >> 6u;
        for (uint32_t r = 0u; r < R_send; ++r) {
            rows[r].y = Y_in[r];
            rows[r].y.w[3] = 0ULL;
        }
        for (uint32_t j = 0u; j < d; ++j) {
            uint32_t s = 0u;
            uint8_t offs[11], bins4[4];
            v2_t5_hash_w96(locs[j], R_full, s, offs, bins4);
            for (unsigned k = 0u; k < 11u; ++k) {
                uint32_t r0 = s + offs[k];
                if (r0 >= R_full) r0 -= R_full;
                const uint32_t rf = v2_t5_band_fold_row(r0, R_full, R_send);
                rows[rf].m[j >> 6u] ^= (1ULL << (j & 63u));
            }
        }

        int32_t piv_col[512];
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
                    for (uint32_t w = cw; w < n_words; ++w) rows[r].m[w] ^= rows[n_piv].m[w];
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
        if (!v2_eval_and_solve_gf64_heavy(kt, locs, d, X_y, X_km, nu, H_in, H_rows, arena)) {
            arena.rewind(mark);
            return false;
        }
        for (uint32_t j = 0u; j < d; ++j) X_out[j] = X_y[j];
        arena.rewind(mark);
        return true;
    }

    static constexpr int32_t kMaxWrap = 256;
    const uint32_t R = R_send;

    uint32_t* item_st    = arena.alloc<uint32_t>(d, 64u);
    auto*     item_offs  = reinterpret_cast<uint16_t (*)[11]>(arena.alloc<uint16_t>(static_cast<size_t>(d) * 11u, 64u));
    uint8_t*  item_cnt   = arena.alloc<uint8_t>(d, 64u);
    uint16_t* item_mo    = arena.alloc<uint16_t>(d, 64u);
    int32_t*  starts_cnt = arena.alloc_zero<int32_t>(R + 2u, 64u);
    int32_t*  diff_cross = arena.alloc_zero<int32_t>(R + 2u, 64u);
    if (!item_st || !item_offs || !item_cnt || !item_mo || !starts_cnt || !diff_cross) {
        arena.rewind(mark);
        return false;
    }

    int32_t init_cross0 = 0;
    for (uint32_t i = 0u; i < d; ++i) {
        uint32_t s_full = 0u;
        uint8_t offs_full[11], bins4[4];
        v2_t5_hash_w96(locs[i], R_full, s_full, offs_full, bins4);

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
        uint64_t lo = 0ULL, hi = 0ULL;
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
        frow[r].wm[0] = frow[r].wm[1] = frow[r].wm[2] = frow[r].wm[3] = 0ULL;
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

    if (!v2_eval_and_solve_gf64_heavy(kt, locs, d, X_work, nullptr, nu, H_in, H_rows, arena)) {
        arena.rewind(mark);
        return false;
    }

    for (uint32_t j = 0u; j < d; ++j) X_out[j] = X_work[j];
    arena.rewind(mark);
    return true;
}

/* ==========================================================================
 * 4. T3 (8B Indexed-46b) Ingest, 1-RTT & True 2-Flight Codec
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

    const size_t mark = arena.mark();
    static constexpr size_t kChunk = 256u;
    uint64_t* kbuf  = arena.alloc<uint64_t>(kChunk, 64u);
    uint64_t* cbuf  = arena.alloc<uint64_t>(kChunk, 64u);
    uint64_t* yloc  = arena.alloc<uint64_t>(kChunk, 64u);
    uint64_t* l46b  = arena.alloc<uint64_t>(kChunk, 64u);
    uint64_t* pcur  = arena.alloc<uint64_t>(kChunk, 64u);
    uint64_t* pnxt  = arena.alloc<uint64_t>(kChunk, 64u);
    uint8_t*  pre_b = arena.alloc<uint8_t>(kChunk * 8u, 64u);
    if (!kbuf || !cbuf || !yloc || !l46b || !pcur || !pnxt || !pre_b) { arena.rewind(mark); return; }

    kt->v2_feistel_vtc_batch(prp, keys8, count, OCELOT_V2_PRP_FWD8_VTC, nullptr,
                             &sk.full_vtc64.lo, &sk.full_vtc64.hi, &sk.full_vtc64.g32, 1);
    sk.full_vtc64.cnt += static_cast<int64_t>(count);

    for (size_t base = 0u; base < count; base += kChunk) {
        const size_t n = (count - base < kChunk) ? (count - base) : kChunk;
        uint64_t pay_or = 0ULL;
        for (size_t i = 0u; i < n; ++i) {
            const uint64_t kv = core_load_le64(keys8 + (base + i) * 8u);
            kbuf[i] = kv;
            sk.heal_s1 ^= kv;

            uint32_t pay18 = 0u;
            const uint64_t loc46 = v2_t3_key_to_loc46(kv, kseed, pay18);
            l46b[i] = loc46;
            pcur[i] = pay18;
            pay_or |= pay18;

            if (opt_ht && opt_ht->cap > 0u) {
                const V2HtInsertStatus ist = opt_ht->insert_8b(loc46, kv);
                if (ist == V2HtInsertStatus::kFull && opt_ht_overflow) {
                    *opt_ht_overflow = true;
                }
            }

            if (sk.R_pay > 0u && pay18 != 0u) {
                uint32_t st = 0u;
                uint8_t offs[11], bins4[4];
                v2_t5_hash_w96(loc46, sk.R_pay, st, offs, bins4);
                for (unsigned t = 0u; t < 11u; ++t) {
                    uint32_t r = st + offs[t];
                    if (r >= sk.R_pay) r -= sk.R_pay;
                    sk.pay_band[r] ^= pay18;
                }
            }

            const uint64_t raw46 = loc46 >> 1u;
            const uint64_t yv = sk.stage_a.mode_10k
                ? (((raw46 >> 26u) << 44u) | (raw46 & ((1ULL << 26u) - 1ULL)))
                : (((raw46 >> 30u) << 48u) | (raw46 & ((1ULL << 30u) - 1ULL)));
            yloc[i] = yv;
            core_store_le64(pre_b + i * 8u, yv);
        }

        if (sk.R_pay > 0u && sk.H_pay > 0 && pay_or != 0ULL) {
            for (int32_t h = 0; h < sk.H_pay; ++h) {
                kt->gf64_mul_batch(pcur, l46b, pnxt, n);
                uint64_t acc = 0ULL;
                for (size_t i = 0u; i < n; ++i) acc ^= pnxt[i];
                sk.pay_heavy[h] ^= acc;
                uint64_t* sw = pcur; pcur = pnxt; pnxt = sw;
            }
        }

        /* Batch Stage-A INV8 + VTC accumulation in LE byte form (R2-P2-06) */
        kt->v2_feistel_vtc_batch(prp, pre_b, n, OCELOT_V2_PRP_INV8_VTC, nullptr,
                                 &sk.stage_a.vtc.lo, &sk.stage_a.vtc.hi, &sk.stage_a.vtc.g32, 1);
        sk.stage_a.vtc.cnt += static_cast<int64_t>(n);

        kt->gf64_cube_batch(kbuf, cbuf, &sk.heal_s3, n);
        ocelot_v2_slpb8_ingest_y_batch(kt, kseed, yloc, n, sk.stage_a);
    }
    arena.rewind(mark);
}

namespace {

static ocelot_status_t v2_t3_serialize_complete_frame(
    ocelot_sync_encoder_t* enc,
    const V2T3Sketch& sk,
    uint32_t tier_budget,
    uint8_t flight_byte,
    uint8_t* dst,
    size_t dst_bytes,
    size_t& written,
    V2BumpArena& arena) noexcept
{
    const uint8_t jr_bit = enc->use_jr_flag ? OCELOT_SYNC_WIRE_FLAG_JR_IRS : 0u;

    if (tier_budget == 0u) {
        if (dst_bytes < 48u) return OCELOT_BUFFER_TOO_SMALL;
        v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc64,
                         static_cast<uint8_t>(OCELOT_SYNC_PROFILE_INDEXED46),
                         static_cast<uint8_t>(flight_byte | OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY | jr_bit),
                         sk.R_pay, 0u, dst);
        written = 48u;
        return OCELOT_OK;
    }

    const size_t mark = arena.mark();
    uint8_t* tmp_sa = arena.alloc<uint8_t>(131072u, 64u);
    uint64_t* bh30  = arena.alloc<uint64_t>(1040u, 64u);
    uint64_t* u18   = (sk.R_pay > 0u) ? arena.alloc<uint64_t>(sk.R_pay, 64u) : nullptr;
    if (!tmp_sa || !bh30 || (sk.R_pay > 0u && !u18)) { arena.rewind(mark); return OCELOT_CAPACITY; }

    const size_t sa_full = v2_slpb8_encode_frame(
        enc->kt, &enc->prp, enc->kseed, sk.stage_a, tier_budget, tmp_sa, arena, 0u, 0u, jr_bit);
    if (sa_full == 0u) { arena.rewind(mark); return OCELOT_CAPACITY; }

    const bool compress30 = (tier_budget > 24u && !sk.stage_a.mode_10k);
    size_t prefix_len = 0u, p30_bytes = 0u, rem_cubic = 0u, sa_wire_len = sa_full;
    uint32_t n_bh = 0u;

    if (compress30) {
        ocelot_sync_wire_header_t sh{};
        (void)ocelot_sync_wire_header_decode(tmp_sa, sa_full, &sh);
        const uint32_t R_sa  = v2_slpb8_param_R(sh.param_u32);
        const uint32_t n_lay = v2_slpb8_param_nlay(sh.param_u32);
        const uint32_t tid   = v2_slpb8_param_tier(sh.param_u32);
        const uint32_t* prof = (tid == 2u) ? kV2Slpb8Prof64 : (tid == 3u) ? kV2Slpb8Prof256 : kV2Slpb8Prof1K;
        prefix_len = 48u + 192u + 168u + 32u;
        for (uint32_t j = 0u; j < n_lay; ++j) {
            prefix_len += (j == 0u && prof[0] >= kV2HybridLchMinM) ? (prof[0] - 1u) : prof[j];
        }
        n_bh = (R_sa - 1u) + 18u;
        p30_bytes = (static_cast<size_t>(n_bh) * 30u + 7u) >> 3u;
        const size_t rd_end = prefix_len + static_cast<size_t>(n_bh) * 6u;
        rem_cubic = sa_full - rd_end;
        sa_wire_len = prefix_len + p30_bytes + rem_cubic;
    }

    const size_t pay18_bytes = (sk.R_pay > 0u)
        ? (((static_cast<size_t>(sk.R_pay) * 18u + 7u) >> 3u) + static_cast<size_t>(sk.H_pay) * 8u)
        : 0u;
    const size_t exact_need = 48u + 16u + 4u + sa_wire_len + 4u + pay18_bytes;
    if (dst_bytes < exact_need) {
        arena.rewind(mark);
        return OCELOT_BUFFER_TOO_SMALL;
    }

    size_t pos = 48u;
    core_store_le64(dst + pos, sk.heal_s1); pos += 8u;
    core_store_le64(dst + pos, sk.heal_s3); pos += 8u;

    if (!compress30) {
        core_store_le32(dst + pos, static_cast<uint32_t>(sa_full));
        memcpy(dst + pos + 4u, tmp_sa, sa_full);
        pos += 4u + sa_full;
    } else {
        size_t rd = prefix_len;
        for (uint32_t i = 0u; i < n_bh; ++i) {
            bh30[i] = v2_load_le48(tmp_sa + rd) & 0x3FFFFFFFULL;
            rd += 6u;
        }
        const size_t c_start = pos + 4u;
        memcpy(dst + c_start, tmp_sa, prefix_len);
        size_t c_cur = c_start + prefix_len;
        c_cur += v2_pack_bits_u64(dst + c_cur, bh30, n_bh, 30u);
        if (rem_cubic > 0u) {
            memcpy(dst + c_cur, tmp_sa + rd, rem_cubic);
            c_cur += rem_cubic;
        }
        core_store_le32(dst + pos, static_cast<uint32_t>(c_cur - c_start));
        pos = c_cur;
    }

    core_store_le32(dst + pos, sk.R_pay);
    pos += 4u;
    if (sk.R_pay > 0u) {
        for (uint32_t r = 0u; r < sk.R_pay; ++r) u18[r] = sk.pay_band[r];
        pos += v2_pack_bits_u64(dst + pos, u18, sk.R_pay, 18u);
        for (int32_t h = 0; h < sk.H_pay; ++h) {
            core_store_le64(dst + pos, sk.pay_heavy[h]);
            pos += 8u;
        }
    }

    const uint8_t ff = static_cast<uint8_t>(
        flight_byte | jr_bit | (sk.stage_a.mode_10k ? OCELOT_SYNC_WIRE_FLAG_MODE_10K : 0u));
    v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc64,
                     static_cast<uint8_t>(OCELOT_SYNC_PROFILE_INDEXED46),
                     ff, sk.R_pay, static_cast<uint32_t>(pos - 48u), dst);
    written = pos;
    arena.rewind(mark);
    return OCELOT_OK;
}

} // namespace

ocelot_status_t v2_t3_emit_flight1(
    ocelot_sync_encoder_t* enc,
    uint32_t tier_budget,
    uint8_t* dst,
    size_t dst_bytes,
    size_t& written,
    V2BumpArena& arena) noexcept
{
    const uint8_t jr_bit = enc->use_jr_flag ? OCELOT_SYNC_WIRE_FLAG_JR_IRS : 0u;
    const bool two_fl = ((enc->cfg.flags & OCELOT_SYNC_FLAG_TWO_FLIGHT) != 0u);
    if (two_fl) {
        const size_t mark = arena.mark();
        uint8_t* tmp_f1 = arena.alloc<uint8_t>(2048u, 64u);
        if (!tmp_f1) return OCELOT_CAPACITY;
        const size_t sa_len = v2_slpb8_emit_f1(enc->kt, &enc->prp, enc->t3_small.stage_a, tmp_f1, arena, jr_bit);
        if (sa_len == 0u) { arena.rewind(mark); return OCELOT_CAPACITY; }
        const size_t exact_need = 48u + 16u + 4u + sa_len;
        if (dst_bytes < exact_need) { arena.rewind(mark); return OCELOT_BUFFER_TOO_SMALL; }
        size_t pos = 48u;
        core_store_le64(dst + pos, enc->t3_small.heal_s1); pos += 8u;
        core_store_le64(dst + pos, enc->t3_small.heal_s3); pos += 8u;
        core_store_le32(dst + pos, static_cast<uint32_t>(sa_len)); pos += 4u;
        memcpy(dst + pos, tmp_f1, sa_len); pos += sa_len;
        v2_pack_header48(enc->kt, &enc->prp, enc->t3_small.full_vtc64,
                         static_cast<uint8_t>(OCELOT_SYNC_PROFILE_INDEXED46),
                         static_cast<uint8_t>(OCELOT_SYNC_FLIGHT_1 | jr_bit),
                         enc->t3_small.R_pay, static_cast<uint32_t>(pos - 48u), dst);
        written = pos;
        arena.rewind(mark);
        return OCELOT_OK;
    }

    const bool use_10k = (tier_budget > OCELOT_SYNC_MAX_DIFF_SMALL && enc->has_10k);
    const V2T3Sketch& sk = use_10k ? enc->t3_10k : enc->t3_small;
    return v2_t3_serialize_complete_frame(enc, sk, tier_budget, OCELOT_SYNC_FLIGHT_1RTT, dst, dst_bytes, written, arena);
}

ocelot_status_t v2_t3_respond(
    ocelot_sync_encoder_t* enc,
    const ocelot_sync_wire_req_t& req,
    uint8_t* dst,
    size_t dst_bytes,
    size_t& written,
    V2BumpArena& arena) noexcept
{
    const uint8_t jr_bit = (enc->use_jr_flag || ((req.req_flags & OCELOT_SYNC_REQ_FLAG_JR_IRS) != 0u))
        ? OCELOT_SYNC_WIRE_FLAG_JR_IRS : 0u;
    const uint8_t act_flags = static_cast<uint8_t>(req.req_flags & ~OCELOT_SYNC_REQ_FLAG_JR_IRS);

    if (act_flags == OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND) {
        const V2T3Sketch& sk = enc->t3_small;
        const uint32_t rs = req.req_param_u32;
        const uint32_t hs = req.aux_u16;
        if (rs > sk.R_pay || hs > 24u) return OCELOT_CORRUPT;
        const size_t u18b = (rs > 0u) ? ((static_cast<size_t>(rs) * 18u + 7u) >> 3u) : 0u;
        const size_t need = 48u + u18b + static_cast<size_t>(hs) * 8u;

        /* Preflight scratch before checking/writing dst (R2-P2-07) */
        const size_t mark = arena.mark();
        uint64_t* folded = (rs > 0u) ? arena.alloc_zero<uint64_t>(rs, 64u) : nullptr;
        if (rs > 0u && !folded) { arena.rewind(mark); return OCELOT_CAPACITY; }
        if (dst_bytes < need) { arena.rewind(mark); return OCELOT_BUFFER_TOO_SMALL; }

        size_t pos = 48u;
        if (rs > 0u) {
            for (uint32_t r = 0u; r < sk.R_pay; ++r) {
                folded[v2_t5_band_fold_row(r, sk.R_pay, rs)] ^= sk.pay_band[r];
            }
            pos += v2_pack_bits_u64(dst + pos, folded, rs, 18u);
        }
        for (uint32_t h = 0u; h < hs; ++h) {
            core_store_le64(dst + pos, sk.pay_heavy[h]);
            pos += 8u;
        }
        v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc64,
                         static_cast<uint8_t>(OCELOT_SYNC_PROFILE_INDEXED46),
                         static_cast<uint8_t>(OCELOT_SYNC_FLIGHT_STAGE_B | jr_bit),
                         (rs & 0xFFFFu) | ((hs & 0x3Fu) << 16u),
                         static_cast<uint32_t>(pos - 48u), dst);
        written = pos;
        arena.rewind(mark);
        return OCELOT_OK;
    }

    if (act_flags == (OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND | OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND)) {
        const V2T3Sketch& sk = enc->t3_small;
        const uint32_t R_sa  = req.req_param_u32 & 0xFFFu;
        const uint32_t R_sb  = (req.req_param_u32 >> 12u) & 0xFFFFu;
        const uint32_t nc_sa = req.aux_u16 & 0x3Fu;
        const uint32_t H_sb  = (req.aux_u16 >> 6u) & 0x3Fu;
        if ((req.req_param_u32 >> 28u) != 0u || (req.aux_u16 >> 12u) != 0u ||
            R_sa < 64u || R_sa > 996u || nc_sa == 0u || nc_sa > 24u ||
            R_sb > sk.R_pay || H_sb > 24u) {
            return OCELOT_CORRUPT;
        }

        /* Preflight BOTH tmp_sa and folded before touching dst (R2-P2-07) */
        const size_t mark = arena.mark();
        uint8_t*  tmp_sa = arena.alloc<uint8_t>(16384u, 64u);
        uint64_t* folded = (R_sb > 0u) ? arena.alloc_zero<uint64_t>(R_sb, 64u) : nullptr;
        if (!tmp_sa || (R_sb > 0u && !folded)) { arena.rewind(mark); return OCELOT_CAPACITY; }

        ocelot_sync_wire_req_t sa_req{};
        sa_req.magic         = OCELOT_SYNC_WIRE_REQ_MAGIC;
        sa_req.profile_id    = static_cast<uint8_t>(OCELOT_SYNC_PROFILE_SLPB8);
        sa_req.req_flags     = static_cast<uint8_t>(OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND | (req.req_flags & OCELOT_SYNC_REQ_FLAG_JR_IRS));
        sa_req.aux_u16       = static_cast<uint16_t>(nc_sa);
        sa_req.req_param_u32 = R_sa;
        const size_t sa_len = v2_slpb8_emit_f2(enc->kt, &enc->prp, sk.stage_a, nullptr, sa_req, tmp_sa, arena, jr_bit);
        if (sa_len == 0u) { arena.rewind(mark); return OCELOT_CORRUPT; }

        const size_t u18b = (R_sb > 0u) ? ((static_cast<size_t>(R_sb) * 18u + 7u) >> 3u) : 0u;
        const size_t need = 48u + 4u + sa_len + u18b + static_cast<size_t>(H_sb) * 8u;
        if (dst_bytes < need) { arena.rewind(mark); return OCELOT_BUFFER_TOO_SMALL; }

        size_t pos = 48u;
        core_store_le32(dst + pos, static_cast<uint32_t>(sa_len)); pos += 4u;
        memcpy(dst + pos, tmp_sa, sa_len); pos += sa_len;
        if (R_sb > 0u) {
            for (uint32_t r = 0u; r < sk.R_pay; ++r) {
                folded[v2_t5_band_fold_row(r, sk.R_pay, R_sb)] ^= sk.pay_band[r];
            }
            pos += v2_pack_bits_u64(dst + pos, folded, R_sb, 18u);
        }
        for (uint32_t h = 0u; h < H_sb; ++h) {
            core_store_le64(dst + pos, sk.pay_heavy[h]);
            pos += 8u;
        }
        v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc64,
                         static_cast<uint8_t>(OCELOT_SYNC_PROFILE_INDEXED46),
                         static_cast<uint8_t>(OCELOT_SYNC_FLIGHT_2 | jr_bit),
                         (R_sb & 0xFFFFu) | ((H_sb & 0x3Fu) << 16u),
                         static_cast<uint32_t>(pos - 48u), dst);
        written = pos;
        arena.rewind(mark);
        return OCELOT_OK;
    }

    if (act_flags == OCELOT_SYNC_REQ_FLAG_NEED_10K) {
        if (req.aux_u16 != 0u) return OCELOT_CORRUPT;
        uint32_t tier_10k = (req.req_param_u32 == 0u) ? OCELOT_SYNC_MAX_DIFF_10K : req.req_param_u32;
        if (tier_10k <= OCELOT_SYNC_MAX_DIFF_SMALL || tier_10k > OCELOT_SYNC_MAX_DIFF_10K) return OCELOT_CORRUPT;
        if (!enc->has_10k) return OCELOT_CAPACITY;
        return v2_t3_serialize_complete_frame(
            enc, enc->t3_10k, tier_10k, OCELOT_SYNC_FLIGHT_2, dst, dst_bytes, written, arena);
    }

    return OCELOT_CORRUPT;
}

namespace {

static uint32_t v2_t3_lookup_loc46(const ocelot_sync_decoder_t* dec, uint64_t loc46, uint64_t out_cands[8]) noexcept {
    return dec->local_ht.lookup_8b(loc46, out_cands, 8u);
}

static bool v2_t3_check_well_formed_and_vtc(
    const ocelot_sync_decoder_t* dec,
    const V2DualVtc& dvtc64,
    const uint64_t* cand_rem,
    size_t nr,
    const uint64_t* cand_loc,
    size_t nl) noexcept
{
    if (nr + nl > dec->max_out_cap) return false;

    for (size_t i = 0u; i < nr; ++i) {
        uint32_t p_unused = 0u;
        const uint64_t l46 = v2_t3_key_to_loc46(cand_rem[i], dec->kseed, p_unused);
        if (dec->local_ht.contains_8b(l46, cand_rem[i])) return false;
        for (size_t j = 0u; j < i; ++j) {
            if (cand_rem[j] == cand_rem[i]) return false;
        }
    }
    for (size_t i = 0u; i < nl; ++i) {
        uint32_t p_unused = 0u;
        const uint64_t l46 = v2_t3_key_to_loc46(cand_loc[i], dec->kseed, p_unused);
        if (!dec->local_ht.contains_8b(l46, cand_loc[i])) return false;
        for (size_t j = 0u; j < i; ++j) {
            if (cand_loc[j] == cand_loc[i]) return false;
        }
        for (size_t j = 0u; j < nr; ++j) {
            if (cand_rem[j] == cand_loc[i]) return false;
        }
    }

    V2DualVtc chk = dvtc64;
    if (nr > 0u) v2_accum_vtc8_u64_array(dec->kt, &dec->prp, cand_rem, nr, chk, -1);
    if (nl > 0u) v2_accum_vtc8_u64_array(dec->kt, &dec->prp, cand_loc, nl, chk,  1);
    return chk.is_zero();
}

static void v2_t3_commit_solution(
    ocelot_sync_decoder_t* dec,
    const uint64_t* cand_rem,
    size_t nr,
    const uint64_t* cand_loc,
    size_t nl,
    V2BumpArena& arena) noexcept
{
    for (size_t i = 0u; i < nr; ++i) core_store_le64(dec->final_remote + i * 8u, cand_rem[i]);
    for (size_t i = 0u; i < nl; ++i) core_store_le64(dec->final_local + i * 8u, cand_loc[i]);
    v2_sort_bytes_lex(dec->final_remote, nr, 8u, arena);
    v2_sort_bytes_lex(dec->final_local, nl, 8u, arena);
    dec->final_remote_cnt = nr;
    dec->final_local_cnt = nl;
    dec->reconciled = true;
    dec->fstate.phase = 0u;
}

static void v2_t3_peel_one_pay18(
    uint64_t loc46,
    uint32_t pay18,
    uint32_t R_full,
    uint32_t Rp_send,
    int32_t hp_send,
    V2Pay24* Y_io,
    V2Pay24* H_io) noexcept
{
    if (R_full == 0u || pay18 == 0u) return;
    uint32_t st = 0u;
    uint8_t offs[11], bins4[4];
    v2_t5_hash_w96(loc46, R_full, st, offs, bins4);
    if (Rp_send > 0u && Y_io) {
        for (unsigned t = 0u; t < 11u; ++t) {
            uint32_t r0 = st + offs[t];
            if (r0 >= R_full) r0 -= R_full;
            Y_io[v2_t5_band_fold_row(r0, R_full, Rp_send)].w[0] ^= pay18;
        }
    }
    if (hp_send > 0 && H_io) {
        uint64_t pw = static_cast<uint64_t>(pay18);
        for (int32_t h = 0; h < hp_send; ++h) {
            pw = gf64_mul(pw, loc46);
            H_io[h].w[0] ^= pw;
        }
    }
}


/* R4-P0-04 & R6-Nit-05: T3 18-bit payload solver over n_r <= 1024 remaining post-local-peel remote locators,
 * with F_2 bit-expanded heavy fallback when 0 < ribbon_nullity <= 80 following scalar solver failure (0 < R_send <= 10800) */
static bool v2_t3_solve_band_pay18(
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
    if (ocelot_v2_t5_solve_cyclic_band(kt, locs, d, R_full, R_send, Y_in, H_in, H_rows, X_out, arena)) {
        return true;
    }
    if (d == 0u || !kt || !locs || !Y_in || !H_in || !X_out ||
        H_rows <= 0 || H_rows > 24 || R_send == 0u || R_send > 10800u || d > 1024u || R_send > R_full) {
        return false;
    }

    static constexpr uint32_t kMaxFree = 80u; /* 18 * 80 = 1440 <= 1536 F_2 heavy equations */
    const size_t mark = arena.mark();
    struct alignas(64) T3F2Row {
        uint64_t y18;
        uint64_t m[16];
    };
    T3F2Row*  rows   = arena.alloc_zero<T3F2Row>(R_send, 64u);
    uint32_t* x_part = arena.alloc_zero<uint32_t>(d, 64u);
    uint64_t* dep_lo = arena.alloc_zero<uint64_t>(d, 64u);
    uint64_t* dep_hi = arena.alloc_zero<uint64_t>(d, 64u);
    if (!rows || !x_part || !dep_lo || !dep_hi) { arena.rewind(mark); return false; }

    const uint32_t col_words = (d + 63u) >> 6u;
    for (uint32_t r = 0u; r < R_send; ++r) {
        if ((Y_in[r].w[0] >> 18u) != 0ULL || (Y_in[r].w[1] | Y_in[r].w[2]) != 0ULL) {
            arena.rewind(mark);
            return false;
        }
        rows[r].y18 = Y_in[r].w[0] & 0x3FFFFULL;
    }
    for (uint32_t j = 0u; j < d; ++j) {
        uint32_t s = 0u;
        uint8_t offs[11], bins4[4];
        v2_t5_hash_w96(locs[j], R_full, s, offs, bins4);
        for (unsigned k = 0u; k < 11u; ++k) {
            uint32_t r0 = s + offs[k];
            if (r0 >= R_full) r0 -= R_full;
            const uint32_t rf = v2_t5_band_fold_row(r0, R_full, R_send);
            rows[rf].m[j >> 6u] ^= (1ULL << (j & 63u));
        }
    }

    uint32_t piv_col[1024];
    uint32_t free_col[kMaxFree];
    uint32_t n_piv = 0u;
    uint32_t nu = 0u;
    for (uint32_t col = 0u; col < d; ++col) {
        const uint32_t cw = col >> 6u;
        const uint64_t cb = 1ULL << (col & 63u);
        int32_t piv = -1;
        for (uint32_t r = n_piv; r < R_send; ++r) {
            if ((rows[r].m[cw] & cb) != 0ULL) { piv = static_cast<int32_t>(r); break; }
        }
        if (piv < 0) {
            if (nu >= kMaxFree) { arena.rewind(mark); return false; }
            free_col[nu++] = col;
            continue;
        }
        if (static_cast<uint32_t>(piv) != n_piv) {
            const T3F2Row tmp = rows[n_piv];
            rows[n_piv] = rows[piv];
            rows[piv] = tmp;
        }
        piv_col[n_piv] = col;
        for (uint32_t r = n_piv + 1u; r < R_send; ++r) {
            if ((rows[r].m[cw] & cb) != 0ULL) {
                rows[r].y18 ^= rows[n_piv].y18;
                for (uint32_t w = cw; w < col_words; ++w) rows[r].m[w] ^= rows[n_piv].m[w];
            }
        }
        ++n_piv;
    }
    for (uint32_t r = n_piv; r < R_send; ++r) {
        if (rows[r].y18 != 0ULL) { arena.rewind(mark); return false; }
    }
    if (nu == 0u || nu * 18u > static_cast<uint32_t>(H_rows) * 64u) {
        arena.rewind(mark);
        return false;
    }

    for (uint32_t f = 0u; f < nu; ++f) {
        if (f < 64u) dep_lo[free_col[f]] = (1ULL << f);
        else         dep_hi[free_col[f]] = (1ULL << (f - 64u));
    }
    for (int32_t pr = static_cast<int32_t>(n_piv) - 1; pr >= 0; --pr) {
        const uint32_t pcol = piv_col[pr];
        uint32_t acc_y = static_cast<uint32_t>(rows[pr].y18);
        uint64_t acc_lo = 0ULL, acc_hi = 0ULL;
        const uint32_t sw = pcol >> 6u;
        for (uint32_t w = sw; w < col_words; ++w) {
            uint64_t word = rows[pr].m[w];
            if (w == sw) word &= ~((1ULL << (pcol & 63u)) | ((1ULL << (pcol & 63u)) - 1ULL));
            while (word != 0ULL) {
                const uint32_t b = v2_ctz64(word);
                word &= word - 1ULL;
                const uint32_t c2 = (w << 6u) + b;
                acc_y  ^= x_part[c2];
                acc_lo ^= dep_lo[c2];
                acc_hi ^= dep_hi[c2];
            }
        }
        x_part[pcol] = acc_y;
        dep_lo[pcol] = acc_lo;
        dep_hi[pcol] = acc_hi;
    }

    const uint32_t n_bcols = 18u * nu;
    const uint32_t n_brows = static_cast<uint32_t>(H_rows) * 64u;
    const uint32_t bwords  = (n_bcols + 63u) >> 6u; /* <= 23 */
    struct BitEqRow {
        uint64_t m[23];
        uint8_t  rhs;
    };
    BitEqRow* brows = arena.alloc_zero<BitEqRow>(n_brows, 64u);
    uint64_t* p_cur = arena.alloc<uint64_t>(d, 64u);
    uint64_t* p_nxt = arena.alloc<uint64_t>(d, 64u);
    uint64_t* x64   = arena.alloc<uint64_t>(d, 64u);
    uint64_t* tmp   = arena.alloc<uint64_t>(d, 64u);
    if (!brows || !p_cur || !p_nxt || !x64 || !tmp) { arena.rewind(mark); return false; }

    for (uint32_t j = 0u; j < d; ++j) {
        p_cur[j] = locs[j];
        x64[j] = x_part[j];
    }

    for (int32_t h = 0; h < H_rows; ++h) {
        kt->gf64_mul_batch(p_cur, x64, tmp, d);
        uint64_t res_h = H_in[h].w[0];
        for (uint32_t j = 0u; j < d; ++j) res_h ^= tmp[j];

        uint64_t v_f[kMaxFree] = {};
        for (uint32_t j = 0u; j < d; ++j) {
            uint64_t lo = dep_lo[j], hi = dep_hi[j];
            while (lo != 0ULL) {
                const uint32_t b = v2_ctz64(lo);
                lo &= lo - 1ULL;
                v_f[b] ^= p_cur[j];
            }
            while (hi != 0ULL) {
                const uint32_t b = v2_ctz64(hi);
                hi &= hi - 1ULL;
                v_f[64u + b] ^= p_cur[j];
            }
        }

        const uint32_t r_base = static_cast<uint32_t>(h) * 64u;
        for (uint32_t bit = 0u; bit < 64u; ++bit) {
            brows[r_base + bit].rhs = static_cast<uint8_t>((res_h >> bit) & 1ULL);
        }
        for (uint32_t f = 0u; f < nu; ++f) {
            uint64_t cur_v = v_f[f];
            for (uint32_t b = 0u; b < 18u; ++b) {
                const uint32_t bc = f * 18u + b;
                const uint32_t bw = bc >> 6u;
                const uint64_t bb = 1ULL << (bc & 63u);
                uint64_t wbits = cur_v;
                while (wbits != 0ULL) {
                    const uint32_t rb = v2_ctz64(wbits);
                    wbits &= wbits - 1ULL;
                    brows[r_base + rb].m[bw] |= bb;
                }
                if (b + 1u < 18u) cur_v = gf64_mul(cur_v, 2ULL);
            }
        }

        if (h + 1 < H_rows) {
            kt->gf64_mul_batch(p_cur, locs, p_nxt, d);
            uint64_t* sw = p_cur; p_cur = p_nxt; p_nxt = sw;
        }
    }

    for (uint32_t bc = 0u; bc < n_bcols; ++bc) {
        const uint32_t bw = bc >> 6u;
        const uint64_t bb = 1ULL << (bc & 63u);
        int32_t piv = -1;
        for (uint32_t r = bc; r < n_brows; ++r) {
            if ((brows[r].m[bw] & bb) != 0ULL) { piv = static_cast<int32_t>(r); break; }
        }
        if (piv < 0) { arena.rewind(mark); return false; } /* Must have full F_2 column rank! */
        if (static_cast<uint32_t>(piv) != bc) {
            const BitEqRow tr = brows[bc];
            brows[bc] = brows[piv];
            brows[piv] = tr;
        }
        for (uint32_t r = 0u; r < n_brows; ++r) {
            if (r != bc && (brows[r].m[bw] & bb) != 0ULL) {
                brows[r].rhs ^= brows[bc].rhs;
                for (uint32_t w = bw; w < bwords; ++w) brows[r].m[w] ^= brows[bc].m[w];
            }
        }
    }
    for (uint32_t r = n_bcols; r < n_brows; ++r) {
        if (brows[r].rhs != 0u) { arena.rewind(mark); return false; }
    }

    uint32_t z_free[kMaxFree] = {};
    for (uint32_t f = 0u; f < nu; ++f) {
        uint32_t z = 0u;
        for (uint32_t b = 0u; b < 18u; ++b) {
            if (brows[f * 18u + b].rhs != 0u) z |= (1u << b);
        }
        z_free[f] = z;
    }
    for (uint32_t j = 0u; j < d; ++j) {
        uint32_t val = x_part[j];
        uint64_t lo = dep_lo[j], hi = dep_hi[j];
        while (lo != 0ULL) {
            const uint32_t b = v2_ctz64(lo);
            lo &= lo - 1ULL;
            val ^= z_free[b];
        }
        while (hi != 0ULL) {
            const uint32_t b = v2_ctz64(hi);
            hi &= hi - 1ULL;
            val ^= z_free[64u + b];
        }
        X_out[j] = V2Pay24{{static_cast<uint64_t>(val), 0ULL, 0ULL, 0ULL}};
    }
    arena.rewind(mark);
    return true;
}

static bool v2_t3_try_commit_peeled_pair(
    ocelot_sync_decoder_t* dec,
    const V2T3Sketch& local_b,
    const V2DualVtc& dvtc64,
    uint64_t diff_s1,
    uint64_t diff_s3,
    uint64_t l_cand,
    uint32_t delta_p18,
    const uint64_t* rem_loc,
    size_t nr,
    uint64_t* cand_rem,
    uint64_t* cand_loc,
    size_t nl,
    uint32_t Rp_send,
    int32_t hp_send,
    const V2Pay24* Y_work,
    const V2Pay24* H_work,
    V2Pay24* Y_try,
    V2Pay24* X_rem,
    V2BumpArena& arena) noexcept
{
    if ((l_cand & 1ULL) != 1ULL || (l_cand >> 47u) != 0ULL || delta_p18 == 0u || (delta_p18 >> 18u) != 0u) {
        return false;
    }
    uint64_t bucket_keys[8];
    const uint32_t nf = v2_t3_lookup_loc46(dec, l_cand, bucket_keys);
    if (nf == 0u) return false;

    if (Rp_send > 0u) memcpy(Y_try, Y_work, static_cast<size_t>(Rp_send) * sizeof(V2Pay24));
    V2Pay24 H_try[24];
    memcpy(H_try, H_work, sizeof(H_try));
    v2_t3_peel_one_pay18(l_cand, delta_p18, local_b.R_pay, Rp_send, hp_send, Y_try, H_try);

    if (nr > 0u) {
        if (!v2_t3_solve_band_pay18(dec->kt, rem_loc, static_cast<uint32_t>(nr),
                                    local_b.R_pay, Rp_send, Y_try, H_try, hp_send, X_rem, arena)) {
            return false;
        }
        for (size_t i = 0u; i < nr; ++i) {
            if ((X_rem[i].w[0] >> 18u) != 0ULL) return false;
            cand_rem[i] = v2_t3_loc46_pay18_to_key(rem_loc[i], static_cast<uint32_t>(X_rem[i].w[0]), dec->kseed);
        }
    }

    for (uint32_t b = 0u; b < nf; ++b) {
        const uint64_t kb = bucket_keys[b];
        uint32_t pb = 0u;
        if (v2_t3_key_to_loc46(kb, dec->kseed, pb) != l_cand) continue;
        const uint64_t ka = v2_t3_loc46_pay18_to_key(l_cand, pb ^ delta_p18, dec->kseed);

        cand_rem[nr] = ka;
        cand_loc[nl] = kb;

        uint64_t rs1 = diff_s1, rs3 = diff_s3;
        for (size_t i = 0u; i <= nr; ++i) {
            rs1 ^= cand_rem[i];
            uint64_t c3 = 0ULL;
            dec->kt->gf64_cube_batch(&cand_rem[i], &c3, nullptr, 1u);
            rs3 ^= c3;
        }
        for (size_t i = 0u; i <= nl; ++i) {
            rs1 ^= cand_loc[i];
            uint64_t c3 = 0ULL;
            dec->kt->gf64_cube_batch(&cand_loc[i], &c3, nullptr, 1u);
            rs3 ^= c3;
        }
        if (rs1 == 0ULL && rs3 == 0ULL &&
            v2_t3_check_well_formed_and_vtc(dec, dvtc64, cand_rem, nr + 1u, cand_loc, nl + 1u)) {
            v2_t3_commit_solution(dec, cand_rem, nr + 1u, cand_loc, nl + 1u, arena);
            return true;
        }
    }
    return false;
}

static ocelot_status_t v2_t3_finish_stage_b(
    ocelot_sync_decoder_t* dec,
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
    V2Pay24*  Y_try    = (Rp_send > 0u) ? arena.alloc<V2Pay24>(Rp_send, 64u) : nullptr;
    V2Pay24*  X_rem    = (nr > 0u) ? arena.alloc<V2Pay24>(nr, 64u) : nullptr;
    uint64_t* dual_m   = (Rp_send > 0u) ? arena.alloc<uint64_t>(Rp_send, 64u) : nullptr;
    uint64_t* p_cur    = (nl > 0u) ? arena.alloc<uint64_t>(nl, 64u) : nullptr;
    uint64_t* p_nxt    = (nl > 0u) ? arena.alloc<uint64_t>(nl, 64u) : nullptr;
    if (!rem_loc || !loc_l46 || !cand_rem || !cand_loc ||
        (Rp_send > 0u && (!Y_work || !Y_try || !dual_m)) ||
        (nr > 0u && !X_rem) || (nl > 0u && (!p_cur || !p_nxt))) {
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
        if (H_pay) {
            for (int32_t h = 0; h < hp_send; ++h) H_work[h] = H_pay[h];
        }
        if (Rp_send > 0u && Y_pay) {
            memcpy(Y_work, Y_pay, static_cast<size_t>(Rp_send) * sizeof(V2Pay24));
        }

        if ((Rp_send > 0u || hp_send > 0) && nl > 0u) {
            uint64_t pay_or = 0ULL;
            for (size_t i = 0u; i < nl; ++i) {
                uint32_t p18 = 0u;
                (void)v2_t3_key_to_loc46(cand_loc[i], dec->kseed, p18);
                p_cur[i] = p18;
                pay_or |= p18;
                if (Rp_send > 0u && p18 != 0u) {
                    uint32_t st = 0u;
                    uint8_t offs[11], bins4[4];
                    v2_t5_hash_w96(loc_l46[i], local_b.R_pay, st, offs, bins4);
                    for (unsigned t = 0u; t < 11u; ++t) {
                        uint32_t r0 = st + offs[t];
                        if (r0 >= local_b.R_pay) r0 -= local_b.R_pay;
                        Y_work[v2_t5_band_fold_row(r0, local_b.R_pay, Rp_send)].w[0] ^= p18;
                    }
                }
            }
            if (hp_send > 0 && pay_or != 0ULL) {
                for (int32_t h = 0; h < hp_send; ++h) {
                    dec->kt->gf64_mul_batch(p_cur, loc_l46, p_nxt, nl);
                    uint64_t acc = 0ULL;
                    for (size_t i = 0u; i < nl; ++i) acc ^= p_nxt[i];
                    H_work[h].w[0] ^= acc;
                    uint64_t* sw = p_cur; p_cur = p_nxt; p_nxt = sw;
                }
            }
        }

        bool direct_ok = (nr == 0u);
        if (nr > 0u) {
            if (v2_t3_solve_band_pay18(dec->kt, rem_loc, static_cast<uint32_t>(nr),
                                       local_b.R_pay, Rp_send, Y_work, H_work, hp_send, X_rem, arena)) {
                bool bad18 = false;
                for (size_t i = 0u; i < nr; ++i) {
                    if ((X_rem[i].w[0] >> 18u) != 0ULL) { bad18 = true; break; }
                    cand_rem[i] = v2_t3_loc46_pay18_to_key(rem_loc[i], static_cast<uint32_t>(X_rem[i].w[0]), dec->kseed);
                }
                direct_ok = !bad18;
            }
        }

        if (direct_ok && v2_t3_check_well_formed_and_vtc(dec, dvtc64, cand_rem, nr, cand_loc, nl)) {
            v2_t3_commit_solution(dec, cand_rem, nr, cand_loc, nl, arena);
            arena.rewind(mark);
            return OCELOT_OK;
        }

        if (direct_ok && nr + nl + 2u <= dec->max_out_cap) {
            uint64_t rs1 = diff_s1;
            uint64_t rs3 = diff_s3;
            for (size_t i = 0u; i < nr; ++i) {
                rs1 ^= cand_rem[i];
                uint64_t c3 = 0ULL;
                dec->kt->gf64_cube_batch(&cand_rem[i], &c3, nullptr, 1u);
                rs3 ^= c3;
            }
            for (size_t i = 0u; i < nl; ++i) {
                rs1 ^= cand_loc[i];
                uint64_t c3 = 0ULL;
                dec->kt->gf64_cube_batch(&cand_loc[i], &c3, nullptr, 1u);
                rs3 ^= c3;
            }
            uint64_t x1 = 0ULL, x2 = 0ULL, tr = 0ULL;
            if (rs1 != 0ULL && gf64_solve_pair3_lane0(dec->kt, rs1, rs3, x1, x2, tr)) {
                uint32_t p1 = 0u, p2 = 0u;
                const uint64_t l1 = v2_t3_key_to_loc46(x1, dec->kseed, p1);
                const uint64_t l2 = v2_t3_key_to_loc46(x2, dec->kseed, p2);
                if (l1 == l2) {
                    const uint64_t pairs[2][2] = {{x1, x2}, {x2, x1}};
                    for (unsigned sw = 0u; sw < 2u; ++sw) {
                        cand_rem[nr] = pairs[sw][0];
                        cand_loc[nl] = pairs[sw][1];
                        if (v2_t3_check_well_formed_and_vtc(dec, dvtc64, cand_rem, nr + 1u, cand_loc, nl + 1u)) {
                            v2_t3_commit_solution(dec, cand_rem, nr + 1u, cand_loc, nl + 1u, arena);
                            arena.rewind(mark);
                            return OCELOT_OK;
                        }
                    }
                }
            }
        }

        if (!direct_ok && nr > 0u && dec->local_ht.cap > 0u && nr + nl + 2u <= dec->max_out_cap) {
            const V2Pay24 m0_sum = (Rp_send > 0u) ? v2_sum_band_rows(Y_work, Rp_send) : V2Pay24{};
            const V2Pay24* opt_m0 = (Rp_send > 0u) ? &m0_sum : nullptr;

            /* 1. 25-moment monic GF(2^64) Vandermonde annihilator: zero ribbon-span assumption for nr <= 23 (R3-P0-04) */
            if (nr <= (opt_m0 ? 23u : 22u) && (hp_send + (opt_m0 ? 1 : 0)) >= static_cast<int32_t>(nr + 2u)) {
                uint64_t l_cand = 0ULL;
                V2Pay24 delta_v{};
                if (v2_vandermonde_annihilate_single_hidden(
                        rem_loc, static_cast<uint32_t>(nr), opt_m0, H_work, hp_send, l_cand, delta_v) &&
                    (delta_v.w[0] >> 18u) == 0ULL) {
                    if (v2_t3_try_commit_peeled_pair(
                            dec, local_b, dvtc64, diff_s1, diff_s3,
                            l_cand, static_cast<uint32_t>(delta_v.w[0]),
                            rem_loc, nr, cand_rem, cand_loc, nl,
                            Rp_send, hp_send, Y_work, H_work, Y_try, X_rem, arena)) {
                        arena.rewind(mark);
                        return OCELOT_OK;
                    }
                }
            }

            /* 2. Wide-nr ribbon nullspace residual fallback (when b(l_hid) is outside visible ribbon span) */
            if (Rp_send > 0u) {
                V2Pay24 delta_pay{};
                uint64_t target_mask = 0ULL;
                if (v2_extract_band_single_residual(rem_loc, static_cast<uint32_t>(nr), local_b.R_pay, Rp_send,
                                                    Y_work, delta_pay, dual_m, target_mask, arena)) {
                    const uint32_t delta_p18 = static_cast<uint32_t>(delta_pay.w[0]);
                    if (delta_p18 != 0u && (delta_pay.w[0] >> 18u) == 0ULL && target_mask != 0ULL) {
                        for (uint32_t slot = 0u; slot < dec->local_ht.cap; ++slot) {
                            const uint64_t l_cand = dec->local_ht.tags[slot];
                            if (l_cand == 0ULL) continue;
                            uint32_t st = 0u;
                            uint8_t offs[11], bins4[4];
                            v2_t5_hash_w96(l_cand, local_b.R_pay, st, offs, bins4);
                            uint64_t sig = 0ULL;
                            for (unsigned t = 0u; t < 11u; ++t) {
                                uint32_t r0 = st + offs[t];
                                if (r0 >= local_b.R_pay) r0 -= local_b.R_pay;
                                sig ^= dual_m[v2_t5_band_fold_row(r0, local_b.R_pay, Rp_send)];
                            }
                            if (sig != target_mask) continue;
                            if (v2_t3_try_commit_peeled_pair(
                                    dec, local_b, dvtc64, diff_s1, diff_s3,
                                    l_cand, delta_p18,
                                    rem_loc, nr, cand_rem, cand_loc, nl,
                                    Rp_send, hp_send, Y_work, H_work, Y_try, X_rem, arena)) {
                                arena.rewind(mark);
                                return OCELOT_OK;
                            }
                        }
                    }
                }

                /* 3. Wide-nr span-dependent recovery when b(l_hid) in col(B_vis), including dependent/equal-incidence
                 *    visible columns (0 <= nullity(B_vis) <= 11 via 12x(k+1) Frobenius + Artin-Schreier, R4-P0-05)
                 *    and Known-Visible Complementation + 1-visible-flip PinSketch-12 (R4-P0-07)! */
                if (hp_send == 24 && Rp_send <= 10800u && nr <= 1024u) {
                    const size_t rmark = arena.mark();
                    struct alignas(64) SpanVisRow {
                        uint64_t y18;
                        uint64_t m[16];
                    };
                    const uint32_t d_vis = static_cast<uint32_t>(nr);
                    const uint32_t c_words = (d_vis + 63u) >> 6u;
                    SpanVisRow* srows = arena.alloc_zero<SpanVisRow>(Rp_send, 64u);
                    uint32_t* x_tilde = arena.alloc_zero<uint32_t>(d_vis, 64u);
                    uint32_t* e_mask  = arena.alloc_zero<uint32_t>(d_vis, 64u);
                    uint64_t* pw_cur  = arena.alloc<uint64_t>(d_vis, 64u);
                    uint64_t* pw_nxt  = arena.alloc<uint64_t>(d_vis, 64u);
                    uint64_t* prod_v  = arena.alloc<uint64_t>(d_vis, 64u);
                    uint64_t* xt_64   = arena.alloc<uint64_t>(d_vis, 64u);
                    bool band_consistent = (srows && x_tilde && e_mask && pw_cur && pw_nxt && prod_v && xt_64);
                    for (uint32_t r = 0u; r < Rp_send && band_consistent; ++r) {
                        if ((Y_work[r].w[0] >> 18u) != 0ULL) band_consistent = false;
                        else srows[r].y18 = Y_work[r].w[0] & 0x3FFFFULL;
                    }
                    uint32_t piv_c[1024];
                    uint32_t free_c[12];
                    uint32_t n_piv = 0u;
                    uint32_t k_null = 0u;
                    if (band_consistent) {
                        for (uint32_t j = 0u; j < d_vis; ++j) {
                            uint32_t s = 0u;
                            uint8_t offs[11], bins4[4];
                            v2_t5_hash_w96(rem_loc[j], local_b.R_pay, s, offs, bins4);
                            for (unsigned t = 0u; t < 11u; ++t) {
                                uint32_t r0 = s + offs[t];
                                if (r0 >= local_b.R_pay) r0 -= local_b.R_pay;
                                srows[v2_t5_band_fold_row(r0, local_b.R_pay, Rp_send)].m[j >> 6u] ^= (1ULL << (j & 63u));
                            }
                        }
                        for (uint32_t col = 0u; col < d_vis; ++col) {
                            const uint32_t cw = col >> 6u;
                            const uint64_t cb = 1ULL << (col & 63u);
                            int32_t piv = -1;
                            for (uint32_t r = n_piv; r < Rp_send; ++r) {
                                if ((srows[r].m[cw] & cb) != 0ULL) { piv = static_cast<int32_t>(r); break; }
                            }
                            if (piv < 0) {
                                if (k_null >= 11u) { band_consistent = false; break; }
                                free_c[k_null++] = col;
                                continue;
                            }
                            if (static_cast<uint32_t>(piv) != n_piv) {
                                const SpanVisRow tr = srows[n_piv];
                                srows[n_piv] = srows[piv];
                                srows[piv] = tr;
                            }
                            piv_c[n_piv] = col;
                            for (uint32_t r = n_piv + 1u; r < Rp_send; ++r) {
                                if ((srows[r].m[cw] & cb) != 0ULL) {
                                    srows[r].y18 ^= srows[n_piv].y18;
                                    for (uint32_t w = cw; w < c_words; ++w) srows[r].m[w] ^= srows[n_piv].m[w];
                                }
                            }
                            ++n_piv;
                        }
                        for (uint32_t r = n_piv; r < Rp_send && band_consistent; ++r) {
                            if (srows[r].y18 != 0ULL) band_consistent = false;
                        }
                    }

                    if (band_consistent) {
                        for (uint32_t f = 0u; f < k_null; ++f) e_mask[free_c[f]] = (1u << f);
                        for (int32_t pr = static_cast<int32_t>(n_piv) - 1; pr >= 0; --pr) {
                            const uint32_t pcol = piv_c[pr];
                            uint32_t ay = static_cast<uint32_t>(srows[pr].y18);
                            uint32_t am = 0u;
                            const uint32_t sw = pcol >> 6u;
                            for (uint32_t w = sw; w < c_words; ++w) {
                                uint64_t word = srows[pr].m[w];
                                if (w == sw) word &= ~((1ULL << (pcol & 63u)) | ((1ULL << (pcol & 63u)) - 1ULL));
                                while (word != 0ULL) {
                                    const uint32_t b = v2_ctz64(word);
                                    word &= word - 1ULL;
                                    const uint32_t c2 = (w << 6u) + b;
                                    ay ^= x_tilde[c2];
                                    am ^= e_mask[c2];
                                }
                            }
                            x_tilde[pcol] = ay;
                            e_mask[pcol]  = am;
                        }

                        uint64_t R_mom[25] = {};
                        uint64_t V_mom[25][11] = {};
                        uint64_t S_vis_odd[12] = {};
                        uint64_t xsum = 0ULL;
                        for (uint32_t j = 0u; j < d_vis; ++j) {
                            xt_64[j]  = x_tilde[j];
                            pw_cur[j] = rem_loc[j];
                            xsum ^= xt_64[j];
                            uint32_t em = e_mask[j];
                            while (em != 0u) {
                                const uint32_t f = v2_ctz32(em);
                                em &= em - 1u;
                                V_mom[0][f] ^= 1ULL;
                            }
                        }
                        R_mom[0] = m0_sum.w[0] ^ xsum;

                        for (uint32_t m = 1u; m <= 24u; ++m) {
                            dec->kt->gf64_mul_batch(pw_cur, xt_64, prod_v, d_vis);
                            uint64_t acc_r = 0ULL;
                            uint64_t acc_s = 0ULL;
                            for (uint32_t j = 0u; j < d_vis; ++j) {
                                acc_r ^= prod_v[j];
                                acc_s ^= pw_cur[j];
                                uint32_t em = e_mask[j];
                                while (em != 0u) {
                                    const uint32_t f = v2_ctz32(em);
                                    em &= em - 1u;
                                    V_mom[m][f] ^= pw_cur[j];
                                }
                            }
                            R_mom[m] = H_work[m - 1u].w[0] ^ acc_r;
                            if ((m & 1u) != 0u) S_vis_odd[m >> 1u] = acc_s;
                            if (m < 24u) {
                                dec->kt->gf64_mul_batch(pw_cur, rem_loc, pw_nxt, d_vis);
                                uint64_t* sw = pw_cur; pw_cur = pw_nxt; pw_nxt = sw;
                            }
                        }

                        /* Solve 12 x (k_null + 1) Frobenius linear system:
                         *   beta_0 * R_{2m} + sum_{i=0}^{k_null-1} beta_{i+1} * V_{2m, i} = R_m^2  (m = 1..12) */
                        const uint32_t n_unk_f = k_null + 1u;
                        uint64_t fmat[12][13] = {};
                        for (uint32_t m = 1u; m <= 12u; ++m) {
                            fmat[m - 1u][0] = R_mom[2u * m];
                            for (uint32_t i = 0u; i < k_null; ++i) fmat[m - 1u][1u + i] = V_mom[2u * m][i];
                            fmat[m - 1u][n_unk_f] = gf64_sq(R_mom[m]);
                        }
                        bool frob_lin_ok = true;
                        for (uint32_t col = 0u; col < n_unk_f; ++col) {
                            int32_t piv = -1;
                            for (uint32_t r = col; r < 12u; ++r) {
                                if (fmat[r][col] != 0ULL) { piv = static_cast<int32_t>(r); break; }
                            }
                            if (piv < 0) { frob_lin_ok = false; break; }
                            if (static_cast<uint32_t>(piv) != col) {
                                for (uint32_t c2 = col; c2 <= n_unk_f; ++c2) {
                                    const uint64_t t = fmat[col][c2];
                                    fmat[col][c2] = fmat[piv][c2];
                                    fmat[piv][c2] = t;
                                }
                            }
                            const uint64_t inv_p = gf64_inv(fmat[col][col]);
                            fmat[col][col] = 1ULL;
                            for (uint32_t c2 = col + 1u; c2 <= n_unk_f; ++c2) {
                                fmat[col][c2] = gf64_mul(fmat[col][c2], inv_p);
                            }
                            for (uint32_t r = 0u; r < 12u; ++r) {
                                if (r != col && fmat[r][col] != 0ULL) {
                                    const uint64_t fac = fmat[r][col];
                                    fmat[r][col] = 0ULL;
                                    for (uint32_t c2 = col + 1u; c2 <= n_unk_f; ++c2) {
                                        fmat[r][c2] ^= gf64_mul(fac, fmat[col][c2]);
                                    }
                                }
                            }
                        }
                        for (uint32_t r = n_unk_f; r < 12u && frob_lin_ok; ++r) {
                            if (fmat[r][n_unk_f] != 0ULL) frob_lin_ok = false;
                        }

                        const uint64_t dp64 = frob_lin_ok ? fmat[0][n_unk_f] : 0ULL;
                        if (frob_lin_ok && dp64 != 0ULL && (dp64 >> 18u) == 0ULL) {
                            const uint64_t inv_dp  = gf64_inv(dp64);
                            const uint64_t inv_dp2 = gf64_sq(inv_dp);
                            uint64_t alpha0[11] = {};
                            bool as_ok = true;
                            for (uint32_t i = 0u; i < k_null; ++i) {
                                const uint64_t rhs_as = gf64_mul(fmat[1u + i][n_unk_f], inv_dp2);
                                uint64_t z_root = 0ULL;
                                uint8_t valid = 0u;
                                dec->kt->gf64_artin_schreier_batch(&rhs_as, &z_root, &valid, 1u);
                                if (!valid) { as_ok = false; break; }
                                alpha0[i] = gf64_mul(dp64, z_root);
                                if ((alpha0[i] >> 18u) != 0ULL) { as_ok = false; break; }
                            }

                            if (as_ok) {
                                uint64_t p_all[25] = {};
                                for (uint32_t m = 0u; m <= 24u; ++m) {
                                    uint64_t num = R_mom[m];
                                    for (uint32_t i = 0u; i < k_null; ++i) {
                                        num ^= gf64_mul(alpha0[i], V_mom[m][i]);
                                    }
                                    p_all[m] = gf64_mul(num, inv_dp);
                                }
                                bool frob_ok = (p_all[0] <= 1ULL);
                                for (uint32_t m = 1u; m <= 12u && frob_ok; ++m) {
                                    if (p_all[2u * m] != gf64_sq(p_all[m])) frob_ok = false;
                                }

                                if (frob_ok) {
                                    uint64_t base_odd[12];
                                    for (uint32_t q = 0u; q < 12u; ++q) base_odd[q] = p_all[2u * q + 1u];
                                    const uint32_t base_p0 = static_cast<uint32_t>(p_all[0]);

                                    uint64_t tried_cands[16] = {};
                                    uint32_t n_tried = 0u;
                                    auto try_odd_pinsketch = [&](const uint64_t syn12[12], uint32_t par0,
                                                                 uint64_t banned_vis, bool& solved_out) noexcept {
                                        uint64_t roots[32] = {};
                                        uint32_t n_roots = 0u;
                                        if (!ocelot_v2_pinsketch_solve_cap(
                                                dec->kt, syn12, 12u, static_cast<int32_t>(par0 & 1u), roots, n_roots) ||
                                            n_roots < 1u || n_roots > 12u) {
                                            return;
                                        }
                                        uint64_t l_cand = 0ULL;
                                        uint32_t n_unmatched = 0u;
                                        for (uint32_t ri = 0u; ri < n_roots; ++ri) {
                                            if (roots[ri] == banned_vis) return;
                                            bool in_vis = false;
                                            for (uint32_t j = 0u; j < d_vis; ++j) {
                                                if (rem_loc[j] == roots[ri]) { in_vis = true; break; }
                                            }
                                            if (!in_vis) {
                                                l_cand = roots[ri];
                                                ++n_unmatched;
                                            }
                                        }
                                        if (n_unmatched != 1u) return;
                                        for (uint32_t ti = 0u; ti < n_tried; ++ti) {
                                            if (tried_cands[ti] == l_cand) return;
                                        }
                                        if (n_tried < 16u) tried_cands[n_tried++] = l_cand;
                                        if (v2_t3_try_commit_peeled_pair(
                                                dec, local_b, dvtc64, diff_s1, diff_s3,
                                                l_cand, static_cast<uint32_t>(dp64),
                                                rem_loc, nr, cand_rem, cand_loc, nl,
                                                Rp_send, hp_send, Y_work, H_work, Y_try, X_rem, arena)) {
                                            solved_out = true;
                                        }
                                    };

                                    /* R5-P0-03: Exhaust all 2^k cosets for k <= 8 (<= 256 cosets, 0 B stack table!),
                                     * and probe base + k single-basis toggles for k = 9..11; run 1-visible-flip
                                     * weight-12 probing across the first min(64, nr) locators on ci < 16! */
                                    const bool exhaustive_cosets = (k_null <= 8u);
                                    const uint32_t n_cosets = exhaustive_cosets ? (1u << k_null) : (1u + k_null);

                                    const uint32_t flip_lim = (d_vis < 64u) ? d_vis : 64u;
                                    bool solved_span = false;
                                    for (uint32_t ci = 0u; ci < n_cosets && !solved_span; ++ci) {
                                        const uint32_t cm = exhaustive_cosets
                                            ? ci
                                            : ((ci == 0u) ? 0u : (1u << (ci - 1u)));
                                        uint64_t q_odd[12];
                                        for (uint32_t q = 0u; q < 12u; ++q) q_odd[q] = base_odd[q];
                                        uint32_t q_p0 = base_p0;
                                        for (uint32_t i = 0u; i < k_null; ++i) {
                                            if (((cm >> i) & 1u) != 0u) {
                                                q_p0 ^= static_cast<uint32_t>(V_mom[0][i] & 1ULL);
                                                for (uint32_t q = 0u; q < 12u; ++q) q_odd[q] ^= V_mom[2u * q + 1u][i];
                                            }
                                        }
                                        /* (a) Direct PinSketch-12: wt(u) <= 11 */
                                        try_odd_pinsketch(q_odd, q_p0, 0ULL, solved_span);
                                        if (solved_span) break;

                                        /* (b) Known-Visible Complementary PinSketch-12: nr - wt(u) <= 11 (R4-P0-07 L(47)!) */
                                        uint64_t comp_odd[12];
                                        for (uint32_t q = 0u; q < 12u; ++q) comp_odd[q] = q_odd[q] ^ S_vis_odd[q];
                                        const uint32_t comp_p0 = q_p0 ^ (d_vis & 1u);
                                        try_odd_pinsketch(comp_odd, comp_p0, 0ULL, solved_span);
                                        if (solved_span) break;

                                        /* (c) 1-visible-flip probing: wt(u) == 12 or nr - wt(u) == 12 (100% of nr <= 25!) */
                                        for (uint32_t a = 0u; ci < 16u && a < flip_lim && !solved_span; ++a) {
                                            const uint64_t la = rem_loc[a];
                                            const uint64_t la2 = gf64_sq(la);
                                            uint64_t fl_dir[12], fl_cmp[12];
                                            uint64_t lp = la;
                                            for (uint32_t q = 0u; q < 12u; ++q) {
                                                fl_dir[q] = q_odd[q] ^ lp;
                                                fl_cmp[q] = comp_odd[q] ^ lp;
                                                if (q + 1u < 12u) lp = gf64_mul(lp, la2);
                                            }
                                            try_odd_pinsketch(fl_dir, q_p0 ^ 1u, la, solved_span);
                                            if (!solved_span) {
                                                try_odd_pinsketch(fl_cmp, comp_p0 ^ 1u, la, solved_span);
                                            }
                                        }
                                    }
                                    if (solved_span) {
                                        arena.rewind(mark);
                                        return OCELOT_OK;
                                    }
                                }
                            }
                        }
                    }
                    arena.rewind(rmark);
                }
            }
        }
    }

    arena.rewind(mark);
    return OCELOT_STALLED;
}

static ocelot_status_t v2_t3_decode_complete_body(
    ocelot_sync_decoder_t* dec,
    const V2T3Sketch& local_b,
    const ocelot_sync_wire_header_t& hdr,
    const V2DualVtc& dvtc64,
    const uint8_t* frame,
    size_t frame_bytes,
    bool is_flight2_10k,
    V2BumpArena& arena) noexcept
{
    if ((hdr.flight_flags & OCELOT_SYNC_WIRE_FLAG_PS24_ONLY) != 0u) return OCELOT_CORRUPT;
    const bool frame_10k = ((hdr.flight_flags & OCELOT_SYNC_WIRE_FLAG_MODE_10K) != 0u);

    if ((hdr.flight_flags & OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY) != 0u) {
        if (is_flight2_10k || frame_10k || hdr.payload_bytes != 0u || hdr.param_u32 != local_b.R_pay) {
            return OCELOT_CORRUPT;
        }
        if (dvtc64.is_zero()) {
            v2_t3_commit_solution(dec, nullptr, 0u, nullptr, 0u, arena);
            return OCELOT_OK;
        }
        return OCELOT_NEED_MORE;
    }

    if (hdr.param_u32 != local_b.R_pay) return OCELOT_CORRUPT;
    if (frame_bytes < 48u + 16u + 4u + 48u + 4u) return OCELOT_CORRUPT;

    size_t pos = 48u;
    const uint64_t rem_s1 = core_load_le64(frame + pos); pos += 8u;
    const uint64_t rem_s3 = core_load_le64(frame + pos); pos += 8u;
    const uint32_t comp_len = core_load_le32(frame + pos); pos += 4u;
    if (comp_len < 48u || comp_len > kMaxEmbeddedSlpb8Bytes ||
        comp_len > frame_bytes - pos || frame_bytes - pos - comp_len < 4u) {
        return OCELOT_CORRUPT;
    }

    const size_t mark = arena.mark();
    const uint8_t* sa_ptr = nullptr;
    size_t sa_len = 0u;

    ocelot_sync_wire_header_t sh{};
    if (ocelot_sync_wire_header_decode(frame + pos, comp_len, &sh) != OCELOT_OK ||
        sh.profile_id != OCELOT_SYNC_PROFILE_SLPB8) {
        arena.rewind(mark);
        return OCELOT_CORRUPT;
    }

    if (((sh.flight_flags ^ hdr.flight_flags) & OCELOT_SYNC_WIRE_FLAG_JR_IRS) != 0u) {
        arena.rewind(mark);
        return OCELOT_CORRUPT;
    }
    const bool non_compressed =
        ((sh.flight_flags & (OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY | OCELOT_SYNC_WIRE_FLAG_PS24_ONLY | OCELOT_SYNC_WIRE_FLAG_MODE_10K)) != 0u);
    if (non_compressed) {
        if (!v2_slpb8_validate_embedded_schema(sh, frame_10k, OCELOT_SYNC_FLIGHT_1RTT, !frame_10k, comp_len)) {
            arena.rewind(mark);
            return OCELOT_CORRUPT;
        }
        sa_ptr = frame + pos;
        sa_len = comp_len;
    } else {
        if (frame_10k) {
            arena.rewind(mark);
            return OCELOT_CORRUPT;
        }
        const uint32_t R_sa   = v2_slpb8_param_R(sh.param_u32);
        const uint32_t n_cube = v2_slpb8_param_ncube(sh.param_u32);
        const uint32_t n_lay  = v2_slpb8_param_nlay(sh.param_u32);
        const uint32_t tid    = v2_slpb8_param_tier(sh.param_u32);
        const uint32_t* prof  = (tid == 2u) ? kV2Slpb8Prof64 : (tid == 3u) ? kV2Slpb8Prof256 : (tid == 4u) ? kV2Slpb8Prof1K : nullptr;
        const uint32_t exp_nl = (tid == 2u) ? 7u : (tid == 3u) ? 11u : 18u;
        if (!prof || n_lay != exp_nl || R_sa < 64u || R_sa > 996u || n_cube == 0u || n_cube > 24u) {
            arena.rewind(mark);
            return OCELOT_CORRUPT;
        }
        size_t prefix_len = 48u + 192u + 168u + 32u;
        for (uint32_t j = 0u; j < n_lay; ++j) {
            prefix_len += (j == 0u && prof[0] >= kV2HybridLchMinM) ? (prof[0] - 1u) : prof[j];
        }
        const uint32_t n_bh = (R_sa - 1u) + 18u;
        const size_t p30_bytes = (static_cast<size_t>(n_bh) * 30u + 7u) >> 3u;
        const size_t rem_c = static_cast<size_t>(n_cube) * 6u;
        const size_t exp_sa_len = prefix_len + static_cast<size_t>(n_bh) * 6u + rem_c;
        if (comp_len != prefix_len + p30_bytes + rem_c ||
            !v2_slpb8_validate_embedded_schema(sh, false, OCELOT_SYNC_FLIGHT_1RTT, false, exp_sa_len) ||
            exp_sa_len > kMaxEmbeddedSlpb8Bytes) {
            arena.rewind(mark);
            return OCELOT_CORRUPT;
        }
        if (!dvtc64.is_zero()) {
            uint8_t* sa_buf = arena.alloc<uint8_t>(exp_sa_len, 64u);
            uint64_t* bh30  = arena.alloc<uint64_t>(n_bh + 1u, 64u);
            if (!sa_buf || !bh30) { arena.rewind(mark); return OCELOT_CAPACITY; }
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
            sa_ptr = sa_buf;
            sa_len = wr;
        }
    }
    pos += comp_len;

    const uint32_t Rp = core_load_le32(frame + pos); pos += 4u;
    if (Rp != local_b.R_pay) { arena.rewind(mark); return OCELOT_CORRUPT; }
    const size_t u18_bytes = (Rp > 0u) ? ((static_cast<size_t>(Rp) * 18u + 7u) >> 3u) : 0u;
    const size_t h8_bytes  = (Rp > 0u) ? (static_cast<size_t>(local_b.H_pay) * 8u) : 0u;
    if (pos + u18_bytes + h8_bytes != frame_bytes) { arena.rewind(mark); return OCELOT_CORRUPT; }

    if (dvtc64.is_zero()) {
        v2_t3_commit_solution(dec, nullptr, 0u, nullptr, 0u, arena);
        arena.rewind(mark);
        return OCELOT_OK;
    }

    const size_t cap = (dec->max_out_cap > 0u) ? dec->max_out_cap : 1u;
    uint64_t* rem_pre = arena.alloc<uint64_t>(cap, 64u);
    uint64_t* loc_pre = arena.alloc<uint64_t>(cap, 64u);
    if (!rem_pre || !loc_pre) { arena.rewind(mark); return OCELOT_CAPACITY; }
    size_t nr = 0u, nl = 0u;
    ocelot_status_t sa_st = v2_slpb8_decode_frame_1rtt(
        dec->kt, &dec->prp, dec->kseed, local_b.stage_a, sa_ptr, sa_len,
        rem_pre, nr, loc_pre, nl, dec->max_out_cap, arena);
    if (sa_st != OCELOT_OK) {
        if (is_flight2_10k && sa_st == OCELOT_NEED_MORE) sa_st = OCELOT_STALLED;
        arena.rewind(mark);
        return sa_st;
    }

    V2Pay24* Y_pay = (Rp > 0u) ? arena.alloc_zero<V2Pay24>(Rp, 64u) : nullptr;
    uint64_t* raw18 = (Rp > 0u) ? arena.alloc<uint64_t>(Rp, 64u) : nullptr;
    if (Rp > 0u && (!Y_pay || !raw18)) { arena.rewind(mark); return OCELOT_CAPACITY; }
    V2Pay24 H_pay[24] = {};
    if (Rp > 0u) {
        pos += v2_unpack_bits_u64(frame + pos, raw18, Rp, 18u);
        for (uint32_t r = 0u; r < Rp; ++r) Y_pay[r].w[0] = raw18[r] ^ local_b.pay_band[r];
        for (int32_t h = 0; h < local_b.H_pay; ++h) {
            H_pay[h].w[0] = core_load_le64(frame + pos) ^ local_b.pay_heavy[h];
            pos += 8u;
        }
    }

    ocelot_status_t fin_st = v2_t3_finish_stage_b(
        dec, local_b, dvtc64, rem_s1 ^ local_b.heal_s1, rem_s3 ^ local_b.heal_s3,
        rem_pre, nr, loc_pre, nl, Rp, local_b.H_pay, Y_pay, H_pay, arena);
    if (is_flight2_10k && fin_st == OCELOT_NEED_MORE) fin_st = OCELOT_STALLED;
    arena.rewind(mark);
    return fin_st;
}

} // namespace

ocelot_status_t v2_t3_process_frame(
    ocelot_sync_decoder_t* dec,
    const uint8_t* frame,
    size_t frame_bytes,
    uint8_t* req_out,
    size_t req_cap,
    size_t& req_written,
    V2BumpArena& arena) noexcept
{
    req_written = 0u;
    if (req_cap > 0u && !req_out) return OCELOT_INVALID_INPUT;
    if (dec->local_overflow) return OCELOT_CAPACITY;

    const uint8_t jr_req_bit = dec->use_jr_flag ? OCELOT_SYNC_REQ_FLAG_JR_IRS : 0u;
    ocelot_sync_wire_header_t hdr{};
    V2DualVtc dvtc64{};
    const ocelot_status_t hst = v2_unpack_and_auth_header48(
        dec->kt, &dec->prp, frame, frame_bytes,
        static_cast<uint8_t>(OCELOT_SYNC_PROFILE_INDEXED46),
        dec->t3_small.full_vtc64, hdr, dvtc64);
    if (hst != OCELOT_OK) return hst;

    const uint8_t fl = static_cast<uint8_t>(hdr.flight_flags & OCELOT_SYNC_FLIGHT_MASK);
    if (fl == OCELOT_SYNC_FLIGHT_1RTT) {
        if ((dec->cfg.flags & OCELOT_SYNC_FLAG_TWO_FLIGHT) != 0u) return OCELOT_CORRUPT;
        if (dec->fstate.phase != 0u) return OCELOT_BAD_STATE;
        const bool frame_10k = ((hdr.flight_flags & OCELOT_SYNC_WIRE_FLAG_MODE_10K) != 0u);
        if (frame_10k && !dec->has_10k) return OCELOT_CAPACITY;
        const V2T3Sketch& local_b = frame_10k ? dec->t3_10k : dec->t3_small;
        return v2_t3_decode_complete_body(dec, local_b, hdr, dvtc64, frame, frame_bytes, false, arena);
    }

    if ((dec->cfg.flags & OCELOT_SYNC_FLAG_TWO_FLIGHT) == 0u) return OCELOT_CORRUPT;

    if (fl == OCELOT_SYNC_FLIGHT_1) {
        if (dec->fstate.phase != 0u) return OCELOT_OUT_OF_ORDER;
        if ((hdr.flight_flags & (OCELOT_SYNC_WIRE_FLAG_MODE_10K | OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY | OCELOT_SYNC_WIRE_FLAG_PS24_ONLY)) != 0u) {
            return OCELOT_CORRUPT;
        }
        if (hdr.param_u32 != dec->t3_small.R_pay || frame_bytes < 48u + 16u + 4u + 48u) return OCELOT_CORRUPT;
        const uint64_t diff_s1 = core_load_le64(frame + 48u) ^ dec->t3_small.heal_s1;
        const uint64_t diff_s3 = core_load_le64(frame + 56u) ^ dec->t3_small.heal_s3;
        const uint32_t sa_len = core_load_le32(frame + 64u);
        if (68u + static_cast<size_t>(sa_len) != frame_bytes) return OCELOT_CORRUPT;

        ocelot_sync_wire_header_t sh{};
        if (ocelot_sync_wire_header_decode(frame + 68u, sa_len, &sh) != OCELOT_OK ||
            ((sh.flight_flags ^ hdr.flight_flags) & OCELOT_SYNC_WIRE_FLAG_JR_IRS) != 0u ||
            !v2_slpb8_validate_embedded_schema(sh, false, OCELOT_SYNC_FLIGHT_1, false, sa_len)) {
            return OCELOT_CORRUPT;
        }
        if (dvtc64.is_zero()) {
            v2_t3_commit_solution(dec, nullptr, 0u, nullptr, 0u, arena);
            return OCELOT_OK;
        }

        const size_t mark = arena.mark();
        const size_t cap = (dec->max_out_cap > 0u) ? dec->max_out_cap : 1u;
        uint32_t* stg_odd = arena.alloc<uint32_t>(2048u, 64u);
        uint64_t* tmp_rem = arena.alloc<uint64_t>(cap, 64u);
        uint64_t* tmp_loc = arena.alloc<uint64_t>(cap, 64u);
        if (!stg_odd || !tmp_rem || !tmp_loc) { arena.rewind(mark); return OCELOT_CAPACITY; }

        V2FlightState stg = dec->fstate;
        stg.odd_L_small = stg_odd;

        uint8_t sa_req_buf[32];
        size_t sa_req_len = 0u;
        size_t nr = 0u, nl = 0u;
        const ocelot_status_t sa_st = v2_slpb8_process_2flight(
            dec->kt, &dec->prp, dec->kseed, dec->t3_small.stage_a,
            dec->has_10k ? &dec->t3_10k.stage_a : nullptr, stg,
            frame + 68u, sa_len, sa_req_buf, sizeof(sa_req_buf), sa_req_len,
            tmp_rem, nr, tmp_loc, nl, dec->max_out_cap, arena, jr_req_bit);

        if (sa_st == OCELOT_OK) {
            if (nr == 0u) {
                const ocelot_status_t fst = v2_t3_finish_stage_b(
                    dec, dec->t3_small, dvtc64, diff_s1, diff_s3,
                    tmp_rem, 0u, tmp_loc, nl, 0u, 0, nullptr, nullptr, arena);
                arena.rewind(mark);
                return fst;
            }
            if (!req_out || req_cap < 16u) {
                arena.rewind(mark);
                return OCELOT_BUFFER_TOO_SMALL;
            }
            uint32_t R_sb = 0u, H_sb = 0u;
            v2_t5_plan_exact_band(static_cast<uint32_t>(nr) + 2u, dec->t3_small.R_pay, R_sb, H_sb);
            memcpy(dec->fstate.stage_a_rem, tmp_rem, nr * sizeof(uint64_t));
            memcpy(dec->fstate.stage_a_loc, tmp_loc, nl * sizeof(uint64_t));
            dec->fstate.n_stage_a_rem  = static_cast<uint32_t>(nr);
            dec->fstate.n_stage_a_loc  = static_cast<uint32_t>(nl);
            dec->fstate.req_stage_b_R  = R_sb;
            dec->fstate.req_stage_b_H  = H_sb;
            dec->fstate.t3_diff_s1     = diff_s1;
            dec->fstate.t3_diff_s3     = diff_s3;
            dec->fstate.outer_dvtc     = dvtc64;
            dec->fstate.has_outer_dvtc = true;
            dec->fstate.phase          = 4u;
            v2_pack_req16(dec->kt, &dec->prp, static_cast<uint8_t>(OCELOT_SYNC_PROFILE_INDEXED46),
                          static_cast<uint8_t>(OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND | jr_req_bit),
                          static_cast<uint16_t>(H_sb), R_sb, req_out);
            req_written = 16u;
            arena.rewind(mark);
            return OCELOT_NEED_MORE;
        }

        if (sa_st == OCELOT_NEED_MORE) {
            ocelot_sync_wire_req_t rq{};
            if (v2_unpack_and_auth_req(dec->kt, &dec->prp, sa_req_buf, sa_req_len,
                                       static_cast<uint8_t>(OCELOT_SYNC_PROFILE_SLPB8), rq) != OCELOT_OK) {
                arena.rewind(mark);
                return OCELOT_STALLED;
            }
            if (!req_out || req_cap < 16u) {
                arena.rewind(mark);
                return OCELOT_BUFFER_TOO_SMALL;
            }
            const uint8_t rq_act = static_cast<uint8_t>(rq.req_flags & ~OCELOT_SYNC_REQ_FLAG_JR_IRS);
            if (rq_act == OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND) {
                const uint32_t R_sa  = rq.req_param_u32;
                const uint32_t nc_sa = rq.aux_u16;
                uint32_t d_ub = stg.n_odd_small + 2u * nc_sa;
                if (d_ub > 1000u) d_ub = 1000u;
                const int64_t num2 = static_cast<int64_t>(d_ub) + dvtc64.cnt;
                uint32_t n_rem_ub = (num2 <= 0) ? 4u : (static_cast<uint32_t>((num2 + 1) / 2) + 4u);
                if (n_rem_ub > 1000u) n_rem_ub = 1000u;
                uint32_t R_sb = 0u, H_sb = 0u;
                v2_t5_plan_exact_band(n_rem_ub, dec->t3_small.R_pay, R_sb, H_sb);

                stg.odd_L_small = dec->fstate.odd_L_small;
                memcpy(dec->fstate.odd_L_small, stg_odd, stg.n_odd_small * sizeof(uint32_t));
                dec->fstate = stg;
                dec->fstate.req_stage_b_R  = R_sb;
                dec->fstate.req_stage_b_H  = H_sb;
                dec->fstate.t3_diff_s1     = diff_s1;
                dec->fstate.t3_diff_s3     = diff_s3;
                dec->fstate.outer_dvtc     = dvtc64;
                dec->fstate.has_outer_dvtc = true;

                const uint16_t aux = static_cast<uint16_t>((nc_sa & 0x3Fu) | ((H_sb & 0x3Fu) << 6u));
                const uint32_t prm = (R_sa & 0xFFFu) | ((R_sb & 0xFFFFu) << 12u);
                v2_pack_req16(dec->kt, &dec->prp, static_cast<uint8_t>(OCELOT_SYNC_PROFILE_INDEXED46),
                              static_cast<uint8_t>(OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND | OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND | jr_req_bit),
                              aux, prm, req_out);
                req_written = 16u;
                arena.rewind(mark);
                return OCELOT_NEED_MORE;
            }
            if (rq_act == OCELOT_SYNC_REQ_FLAG_NEED_10K) {
                stg.odd_L_small = dec->fstate.odd_L_small;
                dec->fstate = stg;
                dec->fstate.outer_dvtc     = dvtc64;
                dec->fstate.has_outer_dvtc = true;
                v2_pack_req16(dec->kt, &dec->prp, static_cast<uint8_t>(OCELOT_SYNC_PROFILE_INDEXED46),
                              static_cast<uint8_t>(OCELOT_SYNC_REQ_FLAG_NEED_10K | jr_req_bit),
                              0u, rq.req_param_u32, req_out);
                req_written = 16u;
                arena.rewind(mark);
                return OCELOT_NEED_MORE;
            }
            arena.rewind(mark);
            return OCELOT_STALLED;
        }

        arena.rewind(mark);
        return sa_st;
    }

    if (fl == OCELOT_SYNC_FLIGHT_STAGE_B && dec->fstate.phase == 4u) {
        if ((hdr.flight_flags & (OCELOT_SYNC_WIRE_FLAG_MODE_10K | OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY | OCELOT_SYNC_WIRE_FLAG_PS24_ONLY)) != 0u) {
            return OCELOT_CORRUPT;
        }
        if (!dec->fstate.has_outer_dvtc || !v2_dvtc_eq(dvtc64, dec->fstate.outer_dvtc)) {
            return OCELOT_SESSION_MISMATCH;
        }
        const V2T3Sketch& local_b = dec->t3_small;
        const uint32_t rs = hdr.param_u32 & 0xFFFFu;
        const uint32_t hs = (hdr.param_u32 >> 16u) & 0x3Fu;
        if ((hdr.param_u32 >> 22u) != 0u || rs != dec->fstate.req_stage_b_R || hs != dec->fstate.req_stage_b_H ||
            rs > local_b.R_pay || hs > 24u) {
            return OCELOT_CORRUPT;
        }
        const size_t u18b = (rs > 0u) ? ((static_cast<size_t>(rs) * 18u + 7u) >> 3u) : 0u;
        if (48u + u18b + static_cast<size_t>(hs) * 8u != frame_bytes) return OCELOT_CORRUPT;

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
            H_pay[h].w[0] = core_load_le64(frame + pos) ^ local_b.pay_heavy[h];
            pos += 8u;
        }
        ocelot_status_t st = v2_t3_finish_stage_b(
            dec, local_b, dvtc64, dec->fstate.t3_diff_s1, dec->fstate.t3_diff_s3,
            dec->fstate.stage_a_rem, dec->fstate.n_stage_a_rem,
            dec->fstate.stage_a_loc, dec->fstate.n_stage_a_loc,
            rs, static_cast<int32_t>(hs), Y_pay, H_pay, arena);
        if (st == OCELOT_NEED_MORE) st = OCELOT_STALLED;
        arena.rewind(mark);
        return st;
    }

    if (fl == OCELOT_SYNC_FLIGHT_2 && dec->fstate.phase == 1u) {
        if ((hdr.flight_flags & (OCELOT_SYNC_WIRE_FLAG_MODE_10K | OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY | OCELOT_SYNC_WIRE_FLAG_PS24_ONLY)) != 0u) {
            return OCELOT_CORRUPT;
        }
        if (!dec->fstate.has_outer_dvtc || !v2_dvtc_eq(dvtc64, dec->fstate.outer_dvtc)) {
            return OCELOT_SESSION_MISMATCH;
        }
        const V2T3Sketch& local_b = dec->t3_small;
        const uint32_t rs = hdr.param_u32 & 0xFFFFu;
        const uint32_t hs = (hdr.param_u32 >> 16u) & 0x3Fu;
        if ((hdr.param_u32 >> 22u) != 0u || rs != dec->fstate.req_stage_b_R || hs != dec->fstate.req_stage_b_H ||
            rs > local_b.R_pay || hs > 24u || frame_bytes < 48u + 4u + 48u) {
            return OCELOT_CORRUPT;
        }
        const uint32_t sa_len = core_load_le32(frame + 48u);
        const size_t u18b = (rs > 0u) ? ((static_cast<size_t>(rs) * 18u + 7u) >> 3u) : 0u;
        const size_t sb_bytes = u18b + static_cast<size_t>(hs) * 8u;
        if (sa_len < 48u || 52u + static_cast<size_t>(sa_len) + sb_bytes != frame_bytes) {
            return OCELOT_CORRUPT;
        }
        ocelot_sync_wire_header_t sh_f2{};
        if (ocelot_sync_wire_header_decode(frame + 52u, sa_len, &sh_f2) != OCELOT_OK ||
            ((sh_f2.flight_flags ^ hdr.flight_flags) & OCELOT_SYNC_WIRE_FLAG_JR_IRS) != 0u ||
            !v2_slpb8_validate_embedded_schema(sh_f2, false, OCELOT_SYNC_FLIGHT_2, false, sa_len)) {
            return OCELOT_CORRUPT;
        }

        /* R5-P2-03: Stage Flight-2 Stage-A outputs in scratch arena so rejected Flight-2 leaves dec->fstate byte-immutable! */
        const size_t mark = arena.mark();
        const size_t cap = (dec->max_out_cap > 0u) ? dec->max_out_cap : 1u;
        uint32_t* stg_odd = arena.alloc<uint32_t>(2048u, 64u);
        uint64_t* tmp_rem = arena.alloc<uint64_t>(cap, 64u);
        uint64_t* tmp_loc = arena.alloc<uint64_t>(cap, 64u);
        if (!stg_odd || !tmp_rem || !tmp_loc) { arena.rewind(mark); return OCELOT_CAPACITY; }
        if (dec->fstate.n_odd_small > 0u) {
            memcpy(stg_odd, dec->fstate.odd_L_small, dec->fstate.n_odd_small * sizeof(uint32_t));
        }
        V2FlightState stg_f2 = dec->fstate;
        stg_f2.odd_L_small = stg_odd;
        stg_f2.stage_a_rem = tmp_rem;
        stg_f2.stage_a_loc = tmp_loc;
        size_t nr = 0u, nl = 0u, dummy_wr = 0u;
        ocelot_status_t sa_st = v2_slpb8_process_2flight(
            dec->kt, &dec->prp, dec->kseed, local_b.stage_a, nullptr, stg_f2,
            frame + 52u, sa_len, nullptr, 0u, dummy_wr,
            tmp_rem, nr, tmp_loc, nl, dec->max_out_cap, arena, jr_req_bit);
        if (sa_st != OCELOT_OK) {
            arena.rewind(mark);
            return (sa_st == OCELOT_NEED_MORE) ? OCELOT_STALLED : sa_st;
        }

        V2Pay24* Y_pay = (rs > 0u) ? arena.alloc_zero<V2Pay24>(rs, 64u) : nullptr;
        uint64_t* raw18 = (rs > 0u) ? arena.alloc<uint64_t>(rs, 64u) : nullptr;
        if (rs > 0u && (!Y_pay || !raw18)) { arena.rewind(mark); return OCELOT_CAPACITY; }
        size_t pos = 52u + sa_len;
        if (rs > 0u) {
            pos += v2_unpack_bits_u64(frame + pos, raw18, rs, 18u);
            for (uint32_t r = 0u; r < rs; ++r) Y_pay[r].w[0] = raw18[r];
            for (uint32_t r = 0u; r < local_b.R_pay; ++r) {
                Y_pay[v2_t5_band_fold_row(r, local_b.R_pay, rs)].w[0] ^= local_b.pay_band[r];
            }
        }
        V2Pay24 H_pay[24] = {};
        for (uint32_t h = 0u; h < hs; ++h) {
            H_pay[h].w[0] = core_load_le64(frame + pos) ^ local_b.pay_heavy[h];
            pos += 8u;
        }
        ocelot_status_t st = v2_t3_finish_stage_b(
            dec, local_b, dvtc64, dec->fstate.t3_diff_s1, dec->fstate.t3_diff_s3,
            tmp_rem, nr, tmp_loc, nl,
            rs, static_cast<int32_t>(hs), Y_pay, H_pay, arena);
        if (st == OCELOT_NEED_MORE) st = OCELOT_STALLED;
        arena.rewind(mark);
        return st;
    }

    if (fl == OCELOT_SYNC_FLIGHT_2 && dec->fstate.phase == 2u) {
        if ((hdr.flight_flags & OCELOT_SYNC_WIRE_FLAG_MODE_10K) == 0u) return OCELOT_CORRUPT;
        if (!dec->has_10k) return OCELOT_CAPACITY;
        if (!dec->fstate.has_outer_dvtc || !v2_dvtc_eq(dvtc64, dec->fstate.outer_dvtc)) {
            return OCELOT_SESSION_MISMATCH;
        }
        return v2_t3_decode_complete_body(dec, dec->t3_10k, hdr, dvtc64, frame, frame_bytes, true, arena);
    }

    return OCELOT_OUT_OF_ORDER;
}

/* ==========================================================================
 * 5. T5A (32B Cyclic) & T5C (32B Cold-DB Lookup) Ingest, 1-RTT & True 2-Flight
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

    const size_t mark = arena.mark();
    static constexpr size_t kChunk = 256u;
    uint8_t*  h0_raw = arena.alloc<uint8_t>(kChunk * 8u, 64u);
    uint8_t*  y_raw  = arena.alloc<uint8_t>(kChunk * 8u, 64u);
    uint64_t* h0_buf = arena.alloc<uint64_t>(kChunk, 64u);
    uint64_t* y_buf  = arena.alloc<uint64_t>(kChunk, 64u);
    uint64_t* c0     = arena.alloc<uint64_t>(kChunk, 64u);
    uint64_t* c1     = arena.alloc<uint64_t>(kChunk, 64u);
    uint64_t* c2     = arena.alloc<uint64_t>(kChunk, 64u);
    uint64_t* n0     = arena.alloc<uint64_t>(kChunk, 64u);
    uint64_t* n1     = arena.alloc<uint64_t>(kChunk, 64u);
    uint64_t* n2     = arena.alloc<uint64_t>(kChunk, 64u);
    if (!h0_raw || !y_raw || !h0_buf || !y_buf || !c0 || !c1 || !c2 || !n0 || !n1 || !n2) {
        arena.rewind(mark);
        return;
    }

    const uint32_t op = sk.is_t5c ? OCELOT_V2_PRP_KEY32_RAW_H0 : OCELOT_V2_PRP_KEY32_WHITEN;

    for (size_t base = 0u; base < count; base += kChunk) {
        const size_t n = (count - base < kChunk) ? (count - base) : kChunk;
        const uint8_t* chunk_p = keys32 + base * 32u;

        kt->v2_feistel_vtc_batch(prp, chunk_p, n, op, h0_raw,
                                 &sk.full_vtc32.lo, &sk.full_vtc32.hi, &sk.full_vtc32.g32, 1);
        sk.full_vtc32.cnt += static_cast<int64_t>(n);

        uint64_t or0 = 0ULL, or1 = 0ULL, or2 = 0ULL;
        for (size_t i = 0u; i < n; ++i) {
            const uint8_t* kp = chunk_p + i * 32u;
            const uint64_t h0 = core_load_le64(h0_raw + i * 8u);
            h0_buf[i] = h0;
            const uint64_t w1 = core_load_le64(kp + 8u);
            const uint64_t w2 = core_load_le64(kp + 16u);
            const uint64_t w3 = core_load_le64(kp + 24u);
            c0[i] = w1; or0 |= w1;
            c1[i] = w2; or1 |= w2;
            c2[i] = w3; or2 |= w3;

            if (sk.is_t5c && opt_ht && opt_ht->cap > 0u) {
                const V2HtInsertStatus ist = opt_ht->insert_32b(h0, kp);
                if (ist == V2HtInsertStatus::kFull && opt_ht_overflow) {
                    *opt_ht_overflow = true;
                }
            }

            uint64_t lh = 0ULL;
            if (sk.is_t5c) {
                v2_t5c_anchor_acc_key(sk.t5c_anchor, kseed, h0, w1, w2, w3, lh);
            }

            if (sk.R_band > 0u) {
                uint32_t st = 0u;
                uint8_t offs[11], bins4[4];
                v2_t5_hash_w96(h0, sk.R_band, st, offs, bins4);
                for (unsigned t = 0u; t < 11u; ++t) {
                    uint32_t r = st + offs[t];
                    if (r >= sk.R_band) r -= sk.R_band;
                    const uint64_t lh_r = sk.is_t5c ? gf64_mul(h0, v2_t5c_tail_phi_row(kseed, r, w1, w2, w3)) : 0ULL;
                    const V2Pay24 pv_band{{w1, w2, w3, lh_r}};
                    v2_xor_pay24(sk.band_y[r], pv_band);
                }
            }
        }

        if (sk.R_band > 0u && sk.H_rows > 0 && (or0 | or1 | or2) != 0ULL) {
            for (int32_t h = 0; h < sk.H_rows; ++h) {
                if (or0 != 0ULL) {
                    kt->gf64_mul_batch(c0, h0_buf, n0, n);
                    uint64_t acc = 0ULL;
                    for (size_t i = 0u; i < n; ++i) acc ^= n0[i];
                    sk.heavy[h].w[0] ^= acc;
                    uint64_t* sw = c0; c0 = n0; n0 = sw;
                }
                if (or1 != 0ULL) {
                    kt->gf64_mul_batch(c1, h0_buf, n1, n);
                    uint64_t acc = 0ULL;
                    for (size_t i = 0u; i < n; ++i) acc ^= n1[i];
                    sk.heavy[h].w[1] ^= acc;
                    uint64_t* sw = c1; c1 = n1; n1 = sw;
                }
                if (or2 != 0ULL) {
                    kt->gf64_mul_batch(c2, h0_buf, n2, n);
                    uint64_t acc = 0ULL;
                    for (size_t i = 0u; i < n; ++i) acc ^= n2[i];
                    sk.heavy[h].w[2] ^= acc;
                    uint64_t* sw = c2; c2 = n2; n2 = sw;
                }
            }
        }

        kt->v2_feistel_vtc_batch(prp, h0_raw, n, OCELOT_V2_PRP_FWD8_VTC, y_raw,
                                 &sk.stage_a.vtc.lo, &sk.stage_a.vtc.hi, &sk.stage_a.vtc.g32, 1);
        for (size_t i = 0u; i < n; ++i) y_buf[i] = core_load_le64(y_raw + i * 8u);
        sk.stage_a.vtc.cnt += static_cast<int64_t>(n);
        ocelot_v2_slpb8_ingest_y_batch(kt, kseed, y_buf, n, sk.stage_a);
    }
    arena.rewind(mark);
}

namespace {

static size_t v2_t5_stage_b_wire_bytes(bool is_t5c, uint32_t R_send, uint32_t H_send) noexcept {
    const size_t row_b = is_t5c ? 32u : 24u;
    return static_cast<size_t>(R_send) * row_b + static_cast<size_t>(H_send) * 24u;
}

static void v2_t5_write_stage_b_payload_preflighted(
    const V2T5Sketch& sk,
    uint32_t R_send,
    uint32_t H_send,
    V2Pay24* opt_folded,
    uint8_t* dst,
    size_t& pos) noexcept
{
    const size_t row_b = sk.is_t5c ? 32u : 24u;
    if (R_send > 0u) {
        if (R_send == sk.R_band) {
            for (uint32_t r = 0u; r < R_send; ++r) {
                core_store_le64(dst + pos + 0u,  sk.band_y[r].w[0]);
                core_store_le64(dst + pos + 8u,  sk.band_y[r].w[1]);
                core_store_le64(dst + pos + 16u, sk.band_y[r].w[2]);
                if (sk.is_t5c) core_store_le64(dst + pos + 24u, sk.band_y[r].w[3]);
                pos += row_b;
            }
        } else {
            memset(opt_folded, 0, static_cast<size_t>(R_send) * sizeof(V2Pay24));
            for (uint32_t r = 0u; r < sk.R_band; ++r) {
                v2_xor_pay24(opt_folded[v2_t5_band_fold_row(r, sk.R_band, R_send)], sk.band_y[r]);
            }
            for (uint32_t r = 0u; r < R_send; ++r) {
                core_store_le64(dst + pos + 0u,  opt_folded[r].w[0]);
                core_store_le64(dst + pos + 8u,  opt_folded[r].w[1]);
                core_store_le64(dst + pos + 16u, opt_folded[r].w[2]);
                if (sk.is_t5c) core_store_le64(dst + pos + 24u, opt_folded[r].w[3]);
                pos += row_b;
            }
        }
    }
    for (uint32_t h = 0u; h < H_send; ++h) {
        core_store_le64(dst + pos + 0u,  sk.heavy[h].w[0]);
        core_store_le64(dst + pos + 8u,  sk.heavy[h].w[1]);
        core_store_le64(dst + pos + 16u, sk.heavy[h].w[2]);
        pos += 24u;
    }
}

static ocelot_status_t v2_t5_serialize_complete_frame(
    ocelot_sync_encoder_t* enc,
    const V2T5Sketch& sk,
    uint32_t tier_budget,
    uint8_t flight_byte,
    uint8_t* dst,
    size_t dst_bytes,
    size_t& written,
    V2BumpArena& arena) noexcept
{
    const uint8_t prof_id = static_cast<uint8_t>(enc->cfg.profile);
    const uint8_t jr_bit = enc->use_jr_flag ? OCELOT_SYNC_WIRE_FLAG_JR_IRS : 0u;

    if (tier_budget == 0u) {
        if (dst_bytes < 48u) return OCELOT_BUFFER_TOO_SMALL;
        v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc32, prof_id,
                         static_cast<uint8_t>(flight_byte | OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY | jr_bit),
                         sk.R_band, 0u, dst);
        written = 48u;
        return OCELOT_OK;
    }

    uint32_t R_send = sk.R_band;
    uint32_t H_send = static_cast<uint32_t>(sk.H_rows);
    if (tier_budget < sk.R_band) {
        v2_t5_plan_exact_band(tier_budget, sk.R_band, R_send, H_send);
    }

    /* Preflight ALL scratch allocations before checking/writing dst (R2-P2-07) */
    const size_t mark = arena.mark();
    uint8_t* tmp_sa = arena.alloc<uint8_t>(131072u, 64u);
    V2Pay24* folded = (R_send > 0u && R_send != sk.R_band) ? arena.alloc<V2Pay24>(R_send, 64u) : nullptr;
    if (!tmp_sa || (R_send > 0u && R_send != sk.R_band && !folded)) {
        arena.rewind(mark);
        return OCELOT_CAPACITY;
    }
    const size_t sa_len = v2_slpb8_encode_frame(
        enc->kt, &enc->prp, enc->kseed, sk.stage_a, tier_budget, tmp_sa, arena, 0u, 0u, jr_bit);
    if (sa_len == 0u) { arena.rewind(mark); return OCELOT_CAPACITY; }

    const size_t anc_bytes = sk.is_t5c ? kT5CAnchorWireBytes : 0u;
    const size_t sb_bytes  = v2_t5_stage_b_wire_bytes(sk.is_t5c, R_send, H_send);
    const size_t need      = 48u + anc_bytes + 4u + sa_len + 5u + sb_bytes;
    if (dst_bytes < need) { arena.rewind(mark); return OCELOT_BUFFER_TOO_SMALL; }

    size_t pos = 48u;
    if (sk.is_t5c) {
        v2_pack_t5c_anchor96(sk.t5c_anchor, dst + pos);
        pos += kT5CAnchorWireBytes;
    }
    core_store_le32(dst + pos, static_cast<uint32_t>(sa_len)); pos += 4u;
    memcpy(dst + pos, tmp_sa, sa_len); pos += sa_len;
    core_store_le32(dst + pos, R_send); pos += 4u;
    dst[pos++] = static_cast<uint8_t>(H_send);

    v2_t5_write_stage_b_payload_preflighted(sk, R_send, H_send, folded, dst, pos);

    const uint8_t ff = static_cast<uint8_t>(
        flight_byte | jr_bit | (sk.stage_a.mode_10k ? OCELOT_SYNC_WIRE_FLAG_MODE_10K : 0u));
    v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc32, prof_id, ff, sk.R_band, static_cast<uint32_t>(pos - 48u), dst);
    written = pos;
    arena.rewind(mark);
    return OCELOT_OK;
}

} // namespace

ocelot_status_t v2_t5_emit_flight1(
    ocelot_sync_encoder_t* enc,
    uint32_t tier_budget,
    uint8_t* dst,
    size_t dst_bytes,
    size_t& written,
    V2BumpArena& arena) noexcept
{
    const uint8_t prof_id = static_cast<uint8_t>(enc->cfg.profile);
    const uint8_t jr_bit = enc->use_jr_flag ? OCELOT_SYNC_WIRE_FLAG_JR_IRS : 0u;
    const bool two_fl = ((enc->cfg.flags & OCELOT_SYNC_FLAG_TWO_FLIGHT) != 0u);

    if (two_fl) {
        const size_t mark = arena.mark();
        uint8_t* tmp_f1 = arena.alloc<uint8_t>(2048u, 64u);
        if (!tmp_f1) return OCELOT_CAPACITY;
        const size_t sa_len = v2_slpb8_emit_f1(enc->kt, &enc->prp, enc->t5_small.stage_a, tmp_f1, arena, jr_bit);
        if (sa_len == 0u) { arena.rewind(mark); return OCELOT_CAPACITY; }
        const size_t anc_b = enc->t5_small.is_t5c ? kT5CAnchorWireBytes : 0u;
        const size_t exact_need = 48u + anc_b + 4u + sa_len;
        if (dst_bytes < exact_need) { arena.rewind(mark); return OCELOT_BUFFER_TOO_SMALL; }
        size_t pos = 48u;
        if (enc->t5_small.is_t5c) {
            v2_pack_t5c_anchor96(enc->t5_small.t5c_anchor, dst + pos);
            pos += kT5CAnchorWireBytes;
        }
        core_store_le32(dst + pos, static_cast<uint32_t>(sa_len)); pos += 4u;
        memcpy(dst + pos, tmp_f1, sa_len); pos += sa_len;
        v2_pack_header48(enc->kt, &enc->prp, enc->t5_small.full_vtc32, prof_id,
                         static_cast<uint8_t>(OCELOT_SYNC_FLIGHT_1 | jr_bit),
                         enc->t5_small.R_band, static_cast<uint32_t>(pos - 48u), dst);
        written = pos;
        arena.rewind(mark);
        return OCELOT_OK;
    }

    const bool use_10k = (tier_budget > OCELOT_SYNC_MAX_DIFF_SMALL && enc->has_10k);
    const V2T5Sketch& sk = use_10k ? enc->t5_10k : enc->t5_small;
    return v2_t5_serialize_complete_frame(enc, sk, tier_budget, OCELOT_SYNC_FLIGHT_1RTT, dst, dst_bytes, written, arena);
}

ocelot_status_t v2_t5_respond(
    ocelot_sync_encoder_t* enc,
    const ocelot_sync_wire_req_t& req,
    uint8_t* dst,
    size_t dst_bytes,
    size_t& written,
    V2BumpArena& arena) noexcept
{
    const uint8_t prof_id = static_cast<uint8_t>(enc->cfg.profile);
    const uint8_t jr_bit  = (enc->use_jr_flag || ((req.req_flags & OCELOT_SYNC_REQ_FLAG_JR_IRS) != 0u))
        ? OCELOT_SYNC_WIRE_FLAG_JR_IRS : 0u;
    const uint8_t act_flags = static_cast<uint8_t>(req.req_flags & ~OCELOT_SYNC_REQ_FLAG_JR_IRS);

    if (act_flags == OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND) {
        const V2T5Sketch& sk = enc->t5_small;
        const uint32_t rs = req.req_param_u32;
        const uint32_t hs = req.aux_u16;
        if (rs > sk.R_band || hs > 24u) return OCELOT_CORRUPT;
        const size_t need = 48u + v2_t5_stage_b_wire_bytes(sk.is_t5c, rs, hs);

        const size_t mark = arena.mark();
        V2Pay24* folded = (rs > 0u && rs != sk.R_band) ? arena.alloc<V2Pay24>(rs, 64u) : nullptr;
        if (rs > 0u && rs != sk.R_band && !folded) { arena.rewind(mark); return OCELOT_CAPACITY; }
        if (dst_bytes < need) { arena.rewind(mark); return OCELOT_BUFFER_TOO_SMALL; }

        size_t pos = 48u;
        v2_t5_write_stage_b_payload_preflighted(sk, rs, hs, folded, dst, pos);
        v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc32, prof_id,
                         static_cast<uint8_t>(OCELOT_SYNC_FLIGHT_STAGE_B | jr_bit),
                         (rs & 0xFFFFu) | ((hs & 0x3Fu) << 16u),
                         static_cast<uint32_t>(pos - 48u), dst);
        written = pos;
        arena.rewind(mark);
        return OCELOT_OK;
    }

    if (act_flags == (OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND | OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND)) {
        const V2T5Sketch& sk = enc->t5_small;
        const uint32_t R_sa  = req.req_param_u32 & 0xFFFu;
        const uint32_t R_sb  = (req.req_param_u32 >> 12u) & 0xFFFFu;
        const uint32_t nc_sa = req.aux_u16 & 0x3Fu;
        const uint32_t H_sb  = (req.aux_u16 >> 6u) & 0x3Fu;
        if ((req.req_param_u32 >> 28u) != 0u || (req.aux_u16 >> 12u) != 0u ||
            R_sa < 64u || R_sa > 996u || nc_sa == 0u || nc_sa > 24u ||
            R_sb > sk.R_band || H_sb > 24u) {
            return OCELOT_CORRUPT;
        }

        const size_t mark = arena.mark();
        uint8_t* tmp_sa = arena.alloc<uint8_t>(16384u, 64u);
        V2Pay24* folded = (R_sb > 0u && R_sb != sk.R_band) ? arena.alloc<V2Pay24>(R_sb, 64u) : nullptr;
        if (!tmp_sa || (R_sb > 0u && R_sb != sk.R_band && !folded)) { arena.rewind(mark); return OCELOT_CAPACITY; }

        ocelot_sync_wire_req_t sa_req{};
        sa_req.magic         = OCELOT_SYNC_WIRE_REQ_MAGIC;
        sa_req.profile_id    = static_cast<uint8_t>(OCELOT_SYNC_PROFILE_SLPB8);
        sa_req.req_flags     = static_cast<uint8_t>(OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND | (req.req_flags & OCELOT_SYNC_REQ_FLAG_JR_IRS));
        sa_req.aux_u16       = static_cast<uint16_t>(nc_sa);
        sa_req.req_param_u32 = R_sa;
        const size_t sa_len = v2_slpb8_emit_f2(enc->kt, &enc->prp, sk.stage_a, nullptr, sa_req, tmp_sa, arena, jr_bit);
        if (sa_len == 0u) { arena.rewind(mark); return OCELOT_CORRUPT; }

        const size_t need = 48u + 4u + sa_len + v2_t5_stage_b_wire_bytes(sk.is_t5c, R_sb, H_sb);
        if (dst_bytes < need) { arena.rewind(mark); return OCELOT_BUFFER_TOO_SMALL; }

        size_t pos = 48u;
        core_store_le32(dst + pos, static_cast<uint32_t>(sa_len)); pos += 4u;
        memcpy(dst + pos, tmp_sa, sa_len); pos += sa_len;
        v2_t5_write_stage_b_payload_preflighted(sk, R_sb, H_sb, folded, dst, pos);
        v2_pack_header48(enc->kt, &enc->prp, sk.full_vtc32, prof_id,
                         static_cast<uint8_t>(OCELOT_SYNC_FLIGHT_2 | jr_bit),
                         (R_sb & 0xFFFFu) | ((H_sb & 0x3Fu) << 16u),
                         static_cast<uint32_t>(pos - 48u), dst);
        written = pos;
        arena.rewind(mark);
        return OCELOT_OK;
    }

    if (act_flags == OCELOT_SYNC_REQ_FLAG_NEED_10K) {
        if (req.aux_u16 != 0u) return OCELOT_CORRUPT;
        uint32_t tier_10k = (req.req_param_u32 == 0u) ? OCELOT_SYNC_MAX_DIFF_10K : req.req_param_u32;
        if (tier_10k <= OCELOT_SYNC_MAX_DIFF_SMALL || tier_10k > OCELOT_SYNC_MAX_DIFF_10K) return OCELOT_CORRUPT;
        if (!enc->has_10k) return OCELOT_CAPACITY;
        return v2_t5_serialize_complete_frame(
            enc, enc->t5_10k, tier_10k, OCELOT_SYNC_FLIGHT_2, dst, dst_bytes, written, arena);
    }

    return OCELOT_CORRUPT;
}

namespace {

enum class V2LookupFault : uint8_t {
    kNone         = 0u,
    kBadCandidate = 1u,
    kBackendError = 2u
};

static inline ocelot_status_t v2_fault_to_status(V2LookupFault f) noexcept {
    (void)f;
    return OCELOT_BAD_STATE;
}

static uint32_t v2_t5c_lookup_h0(
    const ocelot_sync_decoder_t* dec,
    uint64_t h0,
    uint8_t out_cands32[8 * 32],
    V2LookupFault& fault_out) noexcept
{
    fault_out = V2LookupFault::kNone;
    memset(out_cands32, 0, 8u * 32u);
    if (dec->lookup_fn) {
        uint8_t raw[8 * 32] = {};
        uint32_t n = dec->lookup_fn(dec->lookup_ctx, h0, raw, 8u);
        if (n == OCELOT_SYNC_LOOKUP_ERROR) {
            fault_out = V2LookupFault::kBackendError;
            return 0u;
        }
        if (n > 8u) n = 8u;
        for (uint32_t i = 0u; i < n; ++i) {
            const uint8_t* rec = raw + i * 32u;
            if (core_load_le64(rec) != h0) {
                fault_out = V2LookupFault::kBadCandidate;
                return 0u;
            }
            for (uint32_t j = 0u; j < i; ++j) {
                if (memcmp(raw + j * 32u, rec, 32u) == 0) {
                    fault_out = V2LookupFault::kBadCandidate;
                    return 0u;
                }
            }
            memcpy(out_cands32 + i * 32u, rec, 32u);
        }
        return n;
    }
    return dec->local_ht.lookup_32b(h0, out_cands32, 8u);
}

static bool v2_t5c_key_in_local(
    const ocelot_sync_decoder_t* dec,
    const uint8_t key32[32],
    V2LookupFault& fault_out) noexcept
{
    fault_out = V2LookupFault::kNone;
    const uint64_t h0 = core_load_le64(key32);
    if (dec->lookup_fn) {
        uint8_t cands[8 * 32];
        const uint32_t nf = v2_t5c_lookup_h0(dec, h0, cands, fault_out);
        if (fault_out != V2LookupFault::kNone) return false;
        for (uint32_t i = 0u; i < nf; ++i) {
            if (memcmp(cands + i * 32u, key32, 32u) == 0) return true;
        }
        return false;
    }
    return dec->local_ht.contains_32b(h0, key32);
}

static bool v2_t5_check_well_formed_and_vtc(
    const ocelot_sync_decoder_t* dec,
    bool is_t5c,
    const V2DualVtc& dvtc32,
    const uint8_t* cand_rem,
    size_t nr,
    const uint8_t* cand_loc,
    size_t nl,
    V2LookupFault& fault_out) noexcept
{
    fault_out = V2LookupFault::kNone;
    if (nr + nl > dec->max_out_cap) return false;

    for (size_t i = 0u; i < nr; ++i) {
        const uint8_t* ki = cand_rem + i * 32u;
        for (size_t j = 0u; j < i; ++j) {
            if (memcmp(cand_rem + j * 32u, ki, 32u) == 0) return false;
        }
        if (is_t5c) {
            /* Unconditional remote-key exclusion across both indexed and callback lookup (R2-P1-09) */
            if (dec->lookup_fn) {
                const bool in_loc = v2_t5c_key_in_local(dec, ki, fault_out);
                if (fault_out != V2LookupFault::kNone || in_loc) return false;
            } else if (dec->local_ht.cap > 0u) {
                if (dec->local_ht.contains_32b(core_load_le64(ki), ki)) return false;
            }
        }
    }
    for (size_t i = 0u; i < nl; ++i) {
        const uint8_t* ki = cand_loc + i * 32u;
        for (size_t j = 0u; j < i; ++j) {
            if (memcmp(cand_loc + j * 32u, ki, 32u) == 0) return false;
        }
        for (size_t j = 0u; j < nr; ++j) {
            if (memcmp(cand_rem + j * 32u, ki, 32u) == 0) return false;
        }
        if (is_t5c) {
            if (dec->lookup_fn) {
                const bool in_loc = v2_t5c_key_in_local(dec, ki, fault_out);
                if (fault_out != V2LookupFault::kNone || !in_loc) return false;
            } else if (dec->local_ht.cap > 0u) {
                if (!dec->local_ht.contains_32b(core_load_le64(ki), ki)) return false;
            }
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
    return chk.is_zero();
}

static void v2_t5_commit_solution(
    ocelot_sync_decoder_t* dec,
    const uint8_t* cand_rem,
    size_t nr,
    const uint8_t* cand_loc,
    size_t nl,
    V2BumpArena& arena) noexcept
{
    if (nr > 0u) memcpy(dec->final_remote, cand_rem, nr * 32u);
    if (nl > 0u) memcpy(dec->final_local, cand_loc, nl * 32u);
    v2_sort_bytes_lex(dec->final_remote, nr, 32u, arena);
    v2_sort_bytes_lex(dec->final_local, nl, 32u, arena);
    dec->final_remote_cnt = nr;
    dec->final_local_cnt = nl;
    dec->reconciled = true;
    dec->fstate.phase = 0u;
}

static void v2_t5c_peel_band_item(
    uint64_t kseed,
    uint64_t h0,
    const V2Pay24& pv_band,
    uint32_t R_full,
    uint32_t R_send,
    int32_t H_send,
    V2Pay24* Y_io,
    V2Pay24* H_io) noexcept
{
    if (R_full == 0u) return;
    uint32_t st = 0u;
    uint8_t offs[11], bins4[4];
    v2_t5_hash_w96(h0, R_full, st, offs, bins4);
    if (R_send > 0u && Y_io) {
        for (unsigned t = 0u; t < 11u; ++t) {
            uint32_t r0 = st + offs[t];
            if (r0 >= R_full) r0 -= R_full;
            const uint64_t lh_r = gf64_mul(h0, v2_t5c_tail_phi_row(kseed, r0, pv_band.w[0], pv_band.w[1], pv_band.w[2]));
            const V2Pay24 pv_r{{pv_band.w[0], pv_band.w[1], pv_band.w[2], lh_r}};
            v2_xor_pay24(Y_io[v2_t5_band_fold_row(r0, R_full, R_send)], pv_r);
        }
    }
    if (H_send > 0 && H_io && (pv_band.w[0] | pv_band.w[1] | pv_band.w[2]) != 0ULL) {
        uint64_t p0 = pv_band.w[0], p1 = pv_band.w[1], p2 = pv_band.w[2];
        for (int32_t h = 0; h < H_send; ++h) {
            p0 = gf64_mul(p0, h0);
            p1 = gf64_mul(p1, h0);
            p2 = gf64_mul(p2, h0);
            H_io[h].w[0] ^= p0; H_io[h].w[1] ^= p1; H_io[h].w[2] ^= p2;
        }
    }
}

/* Zero-kernel wide T5C ribbon hidden-prefix extractor using 191-plane F_2 quotient + 16-point MDS w[3] lane (R3-P0-02) */
static bool v2_t5c_extract_band_hidden_h0(
    const OcelotKernelTable* kt,
    uint64_t kseed,
    const uint64_t* vis_h0,
    uint32_t m_vis,
    uint32_t R_full,
    uint32_t R_send,
    const V2Pay24* Y_in,
    uint64_t& out_h0,
    V2Pay24& out_delta,
    V2BumpArena& arena) noexcept
{
    out_h0 = 0ULL;
    out_delta = V2Pay24{};
    if (!kt || !Y_in || R_send == 0u || R_full == 0u || R_send > R_full) return false;

    uint64_t unused_mask = 0ULL;
    if (!v2_extract_band_single_residual(vis_h0, m_vis, R_full, R_send, Y_in, out_delta, nullptr, unused_mask, arena, 0xFFFFu)) {
        return false;
    }
    out_delta.w[3] = 0ULL;

    unsigned piv_w = 3u;
    uint32_t piv_b = 0u;
    for (unsigned w = 0u; w < 3u; ++w) {
        if (out_delta.w[w] != 0ULL) {
            piv_w = w;
            piv_b = v2_ctz64(out_delta.w[w]);
            break;
        }
    }
    if (piv_w >= 3u) return false;

    uint16_t good_q_mask = 0u;
    uint64_t inv_phi[16] = {};
    for (uint32_t q = 0u; q < 16u; ++q) {
        const uint64_t ph = v2_t5c_tail_phi_row(kseed, q, out_delta.w[0], out_delta.w[1], out_delta.w[2]);
        if (ph != 0ULL) {
            good_q_mask |= static_cast<uint16_t>(1u << q);
            inv_phi[q] = gf64_inv(ph);
        }
    }
    if (good_q_mask == 0u) return false;

    const size_t mark = arena.mark();
    V2Pay24* Y_proj     = arena.alloc_zero<V2Pay24>(R_send, 64u);
    V2Pay24* X_tilde    = (m_vis > 0u) ? arena.alloc_zero<V2Pay24>(m_vis, 64u) : nullptr;
    V2Pay24* Y_good     = arena.alloc_zero<V2Pay24>(R_send, 64u);
    uint8_t* active_row = arena.alloc<uint8_t>(R_send, 64u);
    if (!Y_proj || (m_vis > 0u && !X_tilde) || !Y_good || !active_row) {
        arena.rewind(mark);
        return false;
    }
    uint32_t n_pure_good = 0u;
    for (uint32_t r = 0u; r < R_send; ++r) {
        const bool is_pure = ((R_send & 15u) == 0u) || (r + R_send >= R_full);
        const bool is_good = (((good_q_mask >> (r & 15u)) & 1u) != 0u);
        active_row[r] = (is_pure && is_good) ? 1u : 0u;
        if (active_row[r] != 0u) ++n_pure_good;
    }
    if (n_pure_good == 0u) {
        arena.rewind(mark);
        return false;
    }

    for (uint32_t r = 0u; r < R_send; ++r) {
        const uint64_t b_r = (Y_in[r].w[piv_w] >> piv_b) & 1ULL;
        Y_proj[r].w[0] = Y_in[r].w[0] ^ (b_r ? out_delta.w[0] : 0ULL);
        Y_proj[r].w[1] = Y_in[r].w[1] ^ (b_r ? out_delta.w[1] : 0ULL);
        Y_proj[r].w[2] = Y_in[r].w[2] ^ (b_r ? out_delta.w[2] : 0ULL);
    }

    if (m_vis > 0u) {
        if (!ocelot_v2_t5_solve_cyclic_band(kt, vis_h0, m_vis, R_full, R_send, Y_proj, nullptr, 0, X_tilde, arena)) {
            arena.rewind(mark);
            return false;
        }
    }

    for (uint32_t r = 0u; r < R_send; ++r) Y_good[r].w[3] = Y_in[r].w[3];
    for (uint32_t j = 0u; j < m_vis; ++j) {
        uint32_t st = 0u;
        uint8_t offs[11], bins4[4];
        v2_t5_hash_w96(vis_h0[j], R_full, st, offs, bins4);
        const V2Pay24& xt = X_tilde[j];
        for (unsigned t = 0u; t < 11u; ++t) {
            uint32_t r0 = st + offs[t];
            if (r0 >= R_full) r0 -= R_full;
            const uint32_t rf = v2_t5_band_fold_row(r0, R_full, R_send);
            const uint64_t lh_r = gf64_mul(vis_h0[j], v2_t5c_tail_phi_row(kseed, r0, xt.w[0], xt.w[1], xt.w[2]));
            Y_good[rf].w[3] ^= lh_r;
        }
    }

    for (uint32_t r = 0u; r < R_send; ++r) {
        if (active_row[r] != 0u) {
            const uint32_t q = r & 15u;
            const uint64_t b_r = (Y_in[r].w[piv_w] >> piv_b) & 1ULL;
            const uint64_t z_r = gf64_mul(Y_good[r].w[3], inv_phi[q]);
            Y_good[r] = V2Pay24{{b_r, z_r, 0ULL, 0ULL}};
        } else {
            Y_good[r] = V2Pay24{};
        }
    }

    V2Pay24 res_z{};
    uint64_t unused_m2 = 0ULL;
    const bool ok = v2_extract_band_single_residual(
        vis_h0, m_vis, R_full, R_send, Y_good, res_z, nullptr, unused_m2, arena, good_q_mask, active_row);
    arena.rewind(mark);
    if (!ok || res_z.w[0] != 1ULL) return false;
    out_h0 = res_z.w[1];
    return true;
}

struct V2T5CDupResolveCtx {
    ocelot_sync_decoder_t* dec;
    const V2T5Sketch*    local_b;
    const V2T5CAnchor*   diff_anc;
    uint32_t             R_send;
    int32_t              H_send;
    const V2Pay24*       Y_diff;
    const V2Pay24*       H_diff;
};

static uint32_t v2_t5c_resolve_stage_a_dup(
    const void* ctx_ptr,
    const uint64_t* y_odd,
    uint32_t n_odd,
    uint64_t out_h0_cands[8],
    ocelot_status_t& out_fault_st,
    V2BumpArena& arena) noexcept
{
    out_fault_st = OCELOT_OK;
    const V2T5CDupResolveCtx* ctx = static_cast<const V2T5CDupResolveCtx*>(ctx_ptr);
    if (!ctx || !ctx->dec || !ctx->local_b || !ctx->diff_anc) return 0u;

    uint32_t n_cands = 0u;
    auto push_cand = [&](uint64_t h0) noexcept {
        for (uint32_t k = 0u; k < n_cands; ++k) {
            if (out_h0_cands[k] == h0) return;
        }
        if (n_cands < 8u) out_h0_cands[n_cands++] = h0;
    };

    if (n_odd == 0u) {
        uint64_t h0 = 0ULL;
        if (v2_t5c_anchor_recover_h0(*ctx->diff_anc, h0)) push_cand(h0);
        return n_cands;
    }

    const size_t mark = arena.mark();
    uint8_t*  y_le  = arena.alloc<uint8_t>(static_cast<size_t>(n_odd) * 8u, 64u);
    uint8_t*  h0_le = arena.alloc<uint8_t>(static_cast<size_t>(n_odd) * 8u, 64u);
    uint64_t* m_h0  = arena.alloc<uint64_t>(n_odd, 64u);
    if (!y_le || !h0_le || !m_h0) { arena.rewind(mark); return 0u; }

    for (uint32_t i = 0u; i < n_odd; ++i) core_store_le64(y_le + static_cast<size_t>(i) * 8u, y_odd[i]);
    ctx->dec->kt->v2_feistel_vtc_batch(&ctx->dec->prp, y_le, n_odd, OCELOT_V2_PRP_INV8_VTC,
                                       h0_le, nullptr, nullptr, nullptr, 1);
    for (uint32_t i = 0u; i < n_odd; ++i) m_h0[i] = core_load_le64(h0_le + static_cast<size_t>(i) * 8u);

    for (uint32_t i = 0u; i < n_odd && n_cands < 4u; ++i) {
        uint8_t bkt[8 * 32];
        V2LookupFault flt = V2LookupFault::kNone;
        const uint32_t nf = v2_t5c_lookup_h0(ctx->dec, m_h0[i], bkt, flt);
        if (flt != V2LookupFault::kNone) {
            out_fault_st = v2_fault_to_status(flt);
            arena.rewind(mark);
            return 0u;
        }
        if (nf >= 2u) push_cand(m_h0[i]);
    }

    const V2Pay24 m0_sum = (ctx->Y_diff && ctx->R_send > 0u)
        ? v2_sum_band_rows(ctx->Y_diff, ctx->R_send)
        : V2Pay24{{ctx->diff_anc->xor_tail[0], ctx->diff_anc->xor_tail[1], ctx->diff_anc->xor_tail[2], 0ULL}};

    if (n_odd <= 23u && ctx->H_diff && (ctx->H_send + 1) >= static_cast<int32_t>(n_odd + 2u)) {
        uint64_t h0_v = 0ULL;
        V2Pay24 delta_v{};
        if (v2_vandermonde_annihilate_single_hidden(m_h0, n_odd, &m0_sum, ctx->H_diff, ctx->H_send, h0_v, delta_v)) {
            push_cand(h0_v);
        }
    }

    if (ctx->Y_diff && ctx->R_send > 0u) {
        uint64_t h0_b = 0ULL;
        V2Pay24 delta_b{};
        if (v2_t5c_extract_band_hidden_h0(
                ctx->dec->kt, ctx->dec->kseed, m_h0, n_odd,
                ctx->local_b->R_band, ctx->R_send, ctx->Y_diff, h0_b, delta_b, arena)) {
            push_cand(h0_b);
        }
    }

    if (ctx->Y_diff && ctx->H_diff && ctx->R_send > 0u && ctx->H_send > 0) {
        V2Pay24* X_odd = arena.alloc<V2Pay24>(n_odd, 64u);
        if (X_odd && ocelot_v2_t5_solve_cyclic_band(
                ctx->dec->kt, m_h0, n_odd, ctx->local_b->R_band, ctx->R_send,
                ctx->Y_diff, ctx->H_diff, ctx->H_send, X_odd, arena)) {
            V2T5CAnchor res_anc = *ctx->diff_anc;
            for (uint32_t i = 0u; i < n_odd; ++i) {
                uint64_t lh_t = 0ULL;
                v2_t5c_anchor_acc_key(res_anc, ctx->dec->kseed, m_h0[i],
                                      X_odd[i].w[0], X_odd[i].w[1], X_odd[i].w[2], lh_t);
            }
            uint64_t h0_z = 0ULL;
            if (v2_t5c_anchor_recover_h0(res_anc, h0_z)) push_cand(h0_z);
        }
    }

    arena.rewind(mark);
    return n_cands;
}

} // namespace

/* Canonical T5C prefix-bucket healer (non-static in namespace ocelot for source-gate reachability, R2-P1-03) */
ocelot_status_t v2_t5c_try_heal_prefix_bucket(
    ocelot_sync_decoder_t* dec,
    const V2DualVtc& dvtc32,
    const V2T5CAnchor& base_anc,
    uint64_t h0_col,
    uint8_t* cand_rem,
    size_t base_nr,
    uint8_t* cand_loc,
    size_t base_nl,
    V2BumpArena& arena) noexcept
{
    uint8_t bucket[8 * 32];
    V2LookupFault fault = V2LookupFault::kNone;
    const uint32_t nf = v2_t5c_lookup_h0(dec, h0_col, bucket, fault);
    if (fault != V2LookupFault::kNone) return v2_fault_to_status(fault);

    /* Enforce uniform MISSING_KEY when local bucket lacks minimum required keys (R2-P1-09) */
    const int64_t delta_cnt = static_cast<int64_t>(base_nr) - static_cast<int64_t>(base_nl) - dvtc32.cnt;
    int64_t min_loc_i64 = (delta_cnt > 0) ? delta_cnt : 0;
    if (delta_cnt == 0 && !v2_t5c_anchor_is_zero(base_anc)) min_loc_i64 = 1;
    if (min_loc_i64 > 8) return OCELOT_STALLED;
    if (nf < static_cast<uint32_t>(min_loc_i64)) return OCELOT_MISSING_KEY;

    const uint32_t n_masks = 1u << nf;
    for (uint32_t mask = 0u; mask < n_masks; ++mask) {
        V2T5CAnchor res = base_anc;
        size_t add_nl = 0u;
        bool dup_loc = false;
        for (uint32_t b = 0u; b < nf; ++b) {
            if (((mask >> b) & 1u) == 0u) continue;
            const uint8_t* rec = bucket + b * 32u;
            for (size_t j = 0u; j < base_nl; ++j) {
                if (memcmp(cand_loc + j * 32u, rec, 32u) == 0) { dup_loc = true; break; }
            }
            if (dup_loc || base_nr + base_nl + add_nl + 1u > dec->max_out_cap) { dup_loc = true; break; }
            memcpy(cand_loc + (base_nl + add_nl) * 32u, rec, 32u);
            ++add_nl;
            uint64_t lh_tmp = 0ULL;
            v2_t5c_anchor_acc_key(res, dec->kseed, h0_col,
                                  core_load_le64(rec + 8u), core_load_le64(rec + 16u), core_load_le64(rec + 24u), lh_tmp);
        }
        if (dup_loc) continue;

        const size_t cur_nl = base_nl + add_nl;
        const int64_t rem_needed = dvtc32.cnt + static_cast<int64_t>(cur_nl) - static_cast<int64_t>(base_nr);
        if (rem_needed < 0 || rem_needed > 2) continue;
        if (base_nr + static_cast<size_t>(rem_needed) + cur_nl > dec->max_out_cap) continue;

        if (rem_needed == 0) {
            if (!v2_t5c_anchor_is_zero(res)) continue;
            V2LookupFault fault2 = V2LookupFault::kNone;
            if (v2_t5_check_well_formed_and_vtc(dec, true, dvtc32, cand_rem, base_nr, cand_loc, cur_nl, fault2)) {
                v2_t5_commit_solution(dec, cand_rem, base_nr, cand_loc, cur_nl, arena);
                return OCELOT_OK;
            }
            if (fault2 != V2LookupFault::kNone) return v2_fault_to_status(fault2);
        } else if (rem_needed == 1) {
            uint8_t* kp = cand_rem + base_nr * 32u;
            core_store_le64(kp + 0u,  h0_col);
            core_store_le64(kp + 8u,  res.xor_tail[0]);
            core_store_le64(kp + 16u, res.xor_tail[1]);
            core_store_le64(kp + 24u, res.xor_tail[2]);
            bool in_b = false;
            for (uint32_t b = 0u; b < nf; ++b) {
                if (memcmp(bucket + b * 32u, kp, 32u) == 0) { in_b = true; break; }
            }
            if (in_b) continue;
            V2LookupFault fault2 = V2LookupFault::kNone;
            if (v2_t5_check_well_formed_and_vtc(dec, true, dvtc32, cand_rem, base_nr + 1u, cand_loc, cur_nl, fault2)) {
                v2_t5_commit_solution(dec, cand_rem, base_nr + 1u, cand_loc, cur_nl, arena);
                return OCELOT_OK;
            }
            if (fault2 != V2LookupFault::kNone) return v2_fault_to_status(fault2);
        } else if (rem_needed == 2) {
            const V2Gf192 s1{{res.xor_tail[0], res.xor_tail[1], res.xor_tail[2]}};
            const V2Gf192 s3{{res.cubic_z[0],  res.cubic_z[1],  res.cubic_z[2]}};
            V2Gf192 p1{}, p2{};
            if (!v2_gf192_solve_pair3(dec->kt, s1, s3, p1, p2)) continue;
            uint8_t* k1 = cand_rem + (base_nr + 0u) * 32u;
            uint8_t* k2 = cand_rem + (base_nr + 1u) * 32u;
            core_store_le64(k1 + 0u,  h0_col);
            core_store_le64(k1 + 8u,  p1.w[0]);
            core_store_le64(k1 + 16u, p1.w[1]);
            core_store_le64(k1 + 24u, p1.w[2]);
            core_store_le64(k2 + 0u,  h0_col);
            core_store_le64(k2 + 8u,  p2.w[0]);
            core_store_le64(k2 + 16u, p2.w[1]);
            core_store_le64(k2 + 24u, p2.w[2]);
            bool in_b = false;
            for (uint32_t b = 0u; b < nf; ++b) {
                if (memcmp(bucket + b * 32u, k1, 32u) == 0 || memcmp(bucket + b * 32u, k2, 32u) == 0) {
                    in_b = true;
                    break;
                }
            }
            if (in_b) continue;
            V2LookupFault fault2 = V2LookupFault::kNone;
            if (v2_t5_check_well_formed_and_vtc(dec, true, dvtc32, cand_rem, base_nr + 2u, cand_loc, cur_nl, fault2)) {
                v2_t5_commit_solution(dec, cand_rem, base_nr + 2u, cand_loc, cur_nl, arena);
                return OCELOT_OK;
            }
            if (fault2 != V2LookupFault::kNone) return v2_fault_to_status(fault2);
        }
    }
    return OCELOT_STALLED;
}

namespace {

static ocelot_status_t v2_t5_finish_stage_b(
    ocelot_sync_decoder_t* dec,
    const V2T5Sketch& local_b,
    const V2DualVtc& dvtc32,
    const V2T5CAnchor& diff_anchor,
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

        for (size_t i = 0u; i < nr; ++i) {
            uint8_t zkey[32] = {};
            uint8_t mask_le[8] = {};
            core_store_le64(zkey + 8u,  X_pay[i].w[0]);
            core_store_le64(zkey + 16u, X_pay[i].w[1]);
            core_store_le64(zkey + 24u, X_pay[i].w[2]);
            dec->kt->v2_feistel_vtc_batch(&dec->prp, zkey, 1u, OCELOT_V2_PRP_KEY32_WHITEN, mask_le, nullptr, nullptr, nullptr, 1);
            const uint64_t mask0 = core_load_le64(mask_le);
            uint8_t* kp = cand_rem + i * 32u;
            core_store_le64(kp + 0u,  rem_h0[i] ^ mask0);
            core_store_le64(kp + 8u,  X_pay[i].w[0]);
            core_store_le64(kp + 16u, X_pay[i].w[1]);
            core_store_le64(kp + 24u, X_pay[i].w[2]);
        }
        for (size_t i = 0u; i < nl; ++i) {
            uint8_t zkey[32] = {};
            uint8_t mask_le[8] = {};
            core_store_le64(zkey + 8u,  X_pay[nr + i].w[0]);
            core_store_le64(zkey + 16u, X_pay[nr + i].w[1]);
            core_store_le64(zkey + 24u, X_pay[nr + i].w[2]);
            dec->kt->v2_feistel_vtc_batch(&dec->prp, zkey, 1u, OCELOT_V2_PRP_KEY32_WHITEN, mask_le, nullptr, nullptr, nullptr, 1);
            const uint64_t mask0 = core_load_le64(mask_le);
            uint8_t* kp = cand_loc + i * 32u;
            core_store_le64(kp + 0u,  loc_h0[i] ^ mask0);
            core_store_le64(kp + 8u,  X_pay[nr + i].w[0]);
            core_store_le64(kp + 16u, X_pay[nr + i].w[1]);
            core_store_le64(kp + 24u, X_pay[nr + i].w[2]);
        }

        V2LookupFault fault_unused = V2LookupFault::kNone;
        if (!v2_t5_check_well_formed_and_vtc(dec, false, dvtc32, cand_rem, nr, cand_loc, nl, fault_unused)) {
            arena.rewind(mark);
            return OCELOT_STALLED;
        }
        v2_t5_commit_solution(dec, cand_rem, nr, cand_loc, nl, arena);
        arena.rewind(mark);
        return OCELOT_OK;
    }

    uint8_t*  cand_rem = arena.alloc<uint8_t>((nr + 16u) * 32u, 64u);
    uint8_t*  cand_loc = arena.alloc<uint8_t>((nl + 16u) * 32u, 64u);
    V2Pay24*  Y_work   = (R_send > 0u) ? arena.alloc<V2Pay24>(R_send, 64u) : nullptr;
    V2Pay24*  Y_try    = (R_send > 0u) ? arena.alloc<V2Pay24>(R_send, 64u) : nullptr;
    V2Pay24*  X_rem    = (nr > 0u) ? arena.alloc<V2Pay24>(nr, 64u) : nullptr;
    uint8_t*  amb_pool = arena.alloc<uint8_t>(4u * 8u * 32u, 64u);
    uint64_t* lh0      = (nl > 0u) ? arena.alloc<uint64_t>(nl, 64u) : nullptr;
    uint64_t* c0       = (nl > 0u) ? arena.alloc<uint64_t>(nl, 64u) : nullptr;
    uint64_t* c1       = (nl > 0u) ? arena.alloc<uint64_t>(nl, 64u) : nullptr;
    uint64_t* c2       = (nl > 0u) ? arena.alloc<uint64_t>(nl, 64u) : nullptr;
    uint64_t* n0       = (nl > 0u) ? arena.alloc<uint64_t>(nl, 64u) : nullptr;
    uint64_t* n1       = (nl > 0u) ? arena.alloc<uint64_t>(nl, 64u) : nullptr;
    uint64_t* n2       = (nl > 0u) ? arena.alloc<uint64_t>(nl, 64u) : nullptr;
    if (!cand_rem || !cand_loc || !amb_pool ||
        (R_send > 0u && (!Y_work || !Y_try)) || (nr > 0u && !X_rem) ||
        (nl > 0u && (!lh0 || !c0 || !c1 || !c2 || !n0 || !n1 || !n2))) {
        arena.rewind(mark);
        return OCELOT_CAPACITY;
    }

    size_t amb_idx[4] = {};
    uint32_t amb_nf[4] = {};
    uint32_t n_amb = 0u;
    uint32_t total_combos = 1u;

    for (size_t i = 0u; i < nl; ++i) {
        uint8_t cands32[8 * 32];
        V2LookupFault fault = V2LookupFault::kNone;
        const uint32_t nf = v2_t5c_lookup_h0(dec, loc_h0[i], cands32, fault);
        if (fault != V2LookupFault::kNone) { arena.rewind(mark); return v2_fault_to_status(fault); }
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

    bool saw_missing_key = false;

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
            uint64_t or0 = 0ULL, or1 = 0ULL, or2 = 0ULL;
            for (size_t i = 0u; i < nl; ++i) {
                const uint8_t* kp = cand_loc + i * 32u;
                const uint64_t h0_i = core_load_le64(kp + 0u);
                const uint64_t w1   = core_load_le64(kp + 8u);
                const uint64_t w2   = core_load_le64(kp + 16u);
                const uint64_t w3   = core_load_le64(kp + 24u);
                lh0[i] = h0_i;
                c0[i] = w1; or0 |= w1;
                c1[i] = w2; or1 |= w2;
                c2[i] = w3; or2 |= w3;
                if (R_send > 0u) {
                    uint32_t st = 0u;
                    uint8_t offs[11], bins4[4];
                    v2_t5_hash_w96(h0_i, local_b.R_band, st, offs, bins4);
                    for (unsigned t = 0u; t < 11u; ++t) {
                        uint32_t r0 = st + offs[t];
                        if (r0 >= local_b.R_band) r0 -= local_b.R_band;
                        const uint64_t lh_r = gf64_mul(h0_i, v2_t5c_tail_phi_row(dec->kseed, r0, w1, w2, w3));
                        const V2Pay24 pv_band{{w1, w2, w3, lh_r}};
                        v2_xor_pay24(Y_work[v2_t5_band_fold_row(r0, local_b.R_band, R_send)], pv_band);
                    }
                }
            }
            if (H_send > 0 && (or0 | or1 | or2) != 0ULL) {
                for (int32_t h = 0; h < H_send; ++h) {
                    if (or0 != 0ULL) {
                        dec->kt->gf64_mul_batch(c0, lh0, n0, nl);
                        uint64_t acc = 0ULL;
                        for (size_t i = 0u; i < nl; ++i) acc ^= n0[i];
                        H_work[h].w[0] ^= acc;
                        uint64_t* sw = c0; c0 = n0; n0 = sw;
                    }
                    if (or1 != 0ULL) {
                        dec->kt->gf64_mul_batch(c1, lh0, n1, nl);
                        uint64_t acc = 0ULL;
                        for (size_t i = 0u; i < nl; ++i) acc ^= n1[i];
                        H_work[h].w[1] ^= acc;
                        uint64_t* sw = c1; c1 = n1; n1 = sw;
                    }
                    if (or2 != 0ULL) {
                        dec->kt->gf64_mul_batch(c2, lh0, n2, nl);
                        uint64_t acc = 0ULL;
                        for (size_t i = 0u; i < nl; ++i) acc ^= n2[i];
                        H_work[h].w[2] ^= acc;
                        uint64_t* sw = c2; c2 = n2; n2 = sw;
                    }
                }
            }
        }

        bool direct_ok = (nr == 0u);
        if (nr > 0u) {
            if (ocelot_v2_t5_solve_cyclic_band(dec->kt, rem_h0, static_cast<uint32_t>(nr),
                                               local_b.R_band, R_send, Y_work, H_work, H_send, X_rem, arena)) {
                for (size_t i = 0u; i < nr; ++i) {
                    uint8_t* kp = cand_rem + i * 32u;
                    core_store_le64(kp + 0u,  rem_h0[i]);
                    core_store_le64(kp + 8u,  X_rem[i].w[0]);
                    core_store_le64(kp + 16u, X_rem[i].w[1]);
                    core_store_le64(kp + 24u, X_rem[i].w[2]);
                }
                direct_ok = true;
            }
        }

        V2LookupFault fault_chk = V2LookupFault::kNone;
        if (direct_ok && v2_t5_check_well_formed_and_vtc(dec, true, dvtc32, cand_rem, nr, cand_loc, nl, fault_chk)) {
            v2_t5_commit_solution(dec, cand_rem, nr, cand_loc, nl, arena);
            arena.rewind(mark);
            return OCELOT_OK;
        }
        if (fault_chk != V2LookupFault::kNone) {
            arena.rewind(mark);
            return v2_fault_to_status(fault_chk);
        }

        if (direct_ok) {
            V2T5CAnchor res_anc = diff_anchor;
            for (size_t i = 0u; i < nr; ++i) {
                const uint8_t* kp = cand_rem + i * 32u;
                uint64_t lh_t = 0ULL;
                v2_t5c_anchor_acc_key(res_anc, dec->kseed, core_load_le64(kp),
                                      core_load_le64(kp + 8u), core_load_le64(kp + 16u), core_load_le64(kp + 24u), lh_t);
            }
            for (size_t i = 0u; i < nl; ++i) {
                const uint8_t* kp = cand_loc + i * 32u;
                uint64_t lh_t = 0ULL;
                v2_t5c_anchor_acc_key(res_anc, dec->kseed, core_load_le64(kp),
                                      core_load_le64(kp + 8u), core_load_le64(kp + 16u), core_load_le64(kp + 24u), lh_t);
            }

            /* Zero-kernel 96 B BCH (d_min = 5) prefix recovery (R2-P0-02) */
            uint64_t h0_canc = 0ULL;
            if (v2_t5c_anchor_recover_h0(res_anc, h0_canc)) {
                const ocelot_status_t hst = v2_t5c_try_heal_prefix_bucket(
                    dec, dvtc32, res_anc, h0_canc, cand_rem, nr, cand_loc, nl, arena);
                if (hst == OCELOT_OK || hst == OCELOT_INVALID_INPUT || hst == OCELOT_BAD_STATE) {
                    arena.rewind(mark);
                    return hst;
                }
                if (hst == OCELOT_MISSING_KEY) saw_missing_key = true;
            }

            for (size_t idx = 0u; idx < nr; ++idx) {
                V2T5CAnchor anc_without_i = res_anc;
                const uint8_t* kp = cand_rem + idx * 32u;
                uint64_t lh_t = 0ULL;
                v2_t5c_anchor_acc_key(anc_without_i, dec->kseed, rem_h0[idx],
                                      core_load_le64(kp + 8u), core_load_le64(kp + 16u), core_load_le64(kp + 24u), lh_t);
                uint8_t saved_k[32];
                memcpy(saved_k, kp, 32u);
                if (idx + 1u < nr) memmove(cand_rem + idx * 32u, cand_rem + (idx + 1u) * 32u, (nr - 1u - idx) * 32u);
                const ocelot_status_t hst = v2_t5c_try_heal_prefix_bucket(
                    dec, dvtc32, anc_without_i, rem_h0[idx], cand_rem, nr - 1u, cand_loc, nl, arena);
                if (hst == OCELOT_OK || hst == OCELOT_INVALID_INPUT || hst == OCELOT_BAD_STATE) {
                    arena.rewind(mark);
                    return hst;
                }
                if (idx + 1u < nr) memmove(cand_rem + (idx + 1u) * 32u, cand_rem + idx * 32u, (nr - 1u - idx) * 32u);
                memcpy(cand_rem + idx * 32u, saved_k, 32u);
            }

            for (size_t idx = 0u; idx < nl; ++idx) {
                V2T5CAnchor anc_without_j = res_anc;
                const uint8_t* kp = cand_loc + idx * 32u;
                uint64_t lh_t = 0ULL;
                v2_t5c_anchor_acc_key(anc_without_j, dec->kseed, loc_h0[idx],
                                      core_load_le64(kp + 8u), core_load_le64(kp + 16u), core_load_le64(kp + 24u), lh_t);
                uint8_t saved_k[32];
                memcpy(saved_k, kp, 32u);
                if (idx + 1u < nl) memmove(cand_loc + idx * 32u, cand_loc + (idx + 1u) * 32u, (nl - 1u - idx) * 32u);
                const ocelot_status_t hst = v2_t5c_try_heal_prefix_bucket(
                    dec, dvtc32, anc_without_j, loc_h0[idx], cand_rem, nr, cand_loc, nl - 1u, arena);
                if (hst == OCELOT_OK || hst == OCELOT_INVALID_INPUT || hst == OCELOT_BAD_STATE) {
                    arena.rewind(mark);
                    return hst;
                }
                if (idx + 1u < nl) memmove(cand_loc + (idx + 1u) * 32u, cand_loc + idx * 32u, (nl - 1u - idx) * 32u);
                memcpy(cand_loc + idx * 32u, saved_k, 32u);
            }
        }

        if (!direct_ok && nr > 0u) {
            auto try_peel_and_heal = [&](uint64_t h0_canc, const V2Pay24& delta_pay_in, ocelot_status_t& out_terminal) noexcept -> bool {
                V2Pay24 delta_pay = delta_pay_in;
                delta_pay.w[3] = 0ULL;
                if (R_send > 0u) memcpy(Y_try, Y_work, static_cast<size_t>(R_send) * sizeof(V2Pay24));
                V2Pay24 H_try[24];
                memcpy(H_try, H_work, sizeof(H_try));
                v2_t5c_peel_band_item(dec->kseed, h0_canc, delta_pay, local_b.R_band, R_send, H_send, Y_try, H_try);

                if (!ocelot_v2_t5_solve_cyclic_band(dec->kt, rem_h0, static_cast<uint32_t>(nr),
                                                    local_b.R_band, R_send, Y_try, H_try, H_send, X_rem, arena)) {
                    return false;
                }
                for (size_t i = 0u; i < nr; ++i) {
                    uint8_t* kp = cand_rem + i * 32u;
                    core_store_le64(kp + 0u,  rem_h0[i]);
                    core_store_le64(kp + 8u,  X_rem[i].w[0]);
                    core_store_le64(kp + 16u, X_rem[i].w[1]);
                    core_store_le64(kp + 24u, X_rem[i].w[2]);
                }
                V2T5CAnchor res_anc = diff_anchor;
                size_t base_nr = 0u;
                for (size_t i = 0u; i < nr; ++i) {
                    if (rem_h0[i] == h0_canc) continue;
                    const uint8_t* kp = cand_rem + i * 32u;
                    uint64_t lh_t = 0ULL;
                    v2_t5c_anchor_acc_key(res_anc, dec->kseed, core_load_le64(kp),
                                          core_load_le64(kp + 8u), core_load_le64(kp + 16u), core_load_le64(kp + 24u), lh_t);
                    if (base_nr != i) memcpy(cand_rem + base_nr * 32u, kp, 32u);
                    ++base_nr;
                }
                size_t base_nl = 0u;
                for (size_t i = 0u; i < nl; ++i) {
                    if (loc_h0[i] == h0_canc) continue;
                    const uint8_t* kp = cand_loc + i * 32u;
                    uint64_t lh_t = 0ULL;
                    v2_t5c_anchor_acc_key(res_anc, dec->kseed, core_load_le64(kp),
                                          core_load_le64(kp + 8u), core_load_le64(kp + 16u), core_load_le64(kp + 24u), lh_t);
                    if (base_nl != i) memcpy(cand_loc + base_nl * 32u, kp, 32u);
                    ++base_nl;
                }
                const ocelot_status_t hst = v2_t5c_try_heal_prefix_bucket(
                    dec, dvtc32, res_anc, h0_canc, cand_rem, base_nr, cand_loc, base_nl, arena);
                if (hst == OCELOT_OK || hst == OCELOT_INVALID_INPUT || hst == OCELOT_BAD_STATE) {
                    out_terminal = hst;
                    return true;
                }
                if (hst == OCELOT_MISSING_KEY) saw_missing_key = true;
                return false;
            };

            const V2Pay24 m0_sum = (R_send > 0u) ? v2_sum_band_rows(Y_work, R_send) : V2Pay24{};
            const V2Pay24* opt_m0 = (R_send > 0u) ? &m0_sum : nullptr;

            if (nr <= (opt_m0 ? 23u : 22u) && (H_send + (opt_m0 ? 1 : 0)) >= static_cast<int32_t>(nr + 2u)) {
                uint64_t h0_canc = 0ULL;
                V2Pay24 delta_v{};
                if (v2_vandermonde_annihilate_single_hidden(
                        rem_h0, static_cast<uint32_t>(nr), opt_m0, H_work, H_send, h0_canc, delta_v)) {
                    ocelot_status_t term = OCELOT_STALLED;
                    if (try_peel_and_heal(h0_canc, delta_v, term)) {
                        arena.rewind(mark);
                        return term;
                    }
                }
            }

            if (R_send > 0u) {
                uint64_t h0_canc = 0ULL;
                V2Pay24 delta_pay{};
                if (v2_t5c_extract_band_hidden_h0(
                        dec->kt, dec->kseed, rem_h0, static_cast<uint32_t>(nr),
                        local_b.R_band, R_send, Y_work, h0_canc, delta_pay, arena)) {
                    ocelot_status_t term = OCELOT_STALLED;
                    if (try_peel_and_heal(h0_canc, delta_pay, term)) {
                        arena.rewind(mark);
                        return term;
                    }
                }
            }
        }
    }

    arena.rewind(mark);
    return saw_missing_key ? OCELOT_MISSING_KEY : OCELOT_STALLED;
}

static void v2_t5_unpack_stage_b_diff(
    const V2T5Sketch& local_b,
    const uint8_t* src,
    uint32_t R_send,
    int32_t H_send,
    V2Pay24* Y_diff,
    V2Pay24 H_diff[24]) noexcept
{
    size_t pos = 0u;
    const size_t row_b = local_b.is_t5c ? 32u : 24u;
    for (uint32_t r = 0u; r < R_send; ++r) {
        Y_diff[r].w[0] = core_load_le64(src + pos + 0u);
        Y_diff[r].w[1] = core_load_le64(src + pos + 8u);
        Y_diff[r].w[2] = core_load_le64(src + pos + 16u);
        Y_diff[r].w[3] = local_b.is_t5c ? core_load_le64(src + pos + 24u) : 0ULL;
        pos += row_b;
    }
    if (R_send > 0u) {
        for (uint32_t r = 0u; r < local_b.R_band; ++r) {
            v2_xor_pay24(Y_diff[v2_t5_band_fold_row(r, local_b.R_band, R_send)], local_b.band_y[r]);
        }
    }
    for (int32_t h = 0; h < H_send; ++h) {
        H_diff[h].w[0] = core_load_le64(src + pos + 0u)  ^ local_b.heavy[h].w[0];
        H_diff[h].w[1] = core_load_le64(src + pos + 8u)  ^ local_b.heavy[h].w[1];
        H_diff[h].w[2] = core_load_le64(src + pos + 16u) ^ local_b.heavy[h].w[2];
        H_diff[h].w[3] = 0ULL;
        pos += 24u;
    }
}

static ocelot_status_t v2_t5_decode_complete_body(
    ocelot_sync_decoder_t* dec,
    const V2T5Sketch& local_b,
    const ocelot_sync_wire_header_t& hdr,
    const V2DualVtc& dvtc32,
    const uint8_t* frame,
    size_t frame_bytes,
    bool is_flight2_10k,
    V2BumpArena& arena) noexcept
{
    if ((hdr.flight_flags & OCELOT_SYNC_WIRE_FLAG_PS24_ONLY) != 0u) return OCELOT_CORRUPT;
    const bool frame_10k = ((hdr.flight_flags & OCELOT_SYNC_WIRE_FLAG_MODE_10K) != 0u);

    if ((hdr.flight_flags & OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY) != 0u) {
        if (is_flight2_10k || frame_10k || hdr.payload_bytes != 0u || hdr.param_u32 != local_b.R_band) {
            return OCELOT_CORRUPT;
        }
        if (dvtc32.is_zero()) {
            v2_t5_commit_solution(dec, nullptr, 0u, nullptr, 0u, arena);
            return OCELOT_OK;
        }
        return OCELOT_NEED_MORE;
    }

    if (hdr.param_u32 != local_b.R_band) return OCELOT_CORRUPT;
    const size_t anc_b = local_b.is_t5c ? kT5CAnchorWireBytes : 0u;
    if (frame_bytes < 48u + anc_b + 4u + 48u + 5u) return OCELOT_CORRUPT;

    size_t pos = 48u;
    V2T5CAnchor diff_anc{};
    if (local_b.is_t5c) {
        diff_anc = v2_unpack_diff_t5c_anchor96(frame + pos, local_b.t5c_anchor);
        pos += kT5CAnchorWireBytes;
    }
    const uint32_t sa_len = core_load_le32(frame + pos); pos += 4u;
    if (sa_len < 48u || sa_len > kMaxEmbeddedSlpb8Bytes ||
        sa_len > frame_bytes - pos || frame_bytes - pos - sa_len < 5u) {
        return OCELOT_CORRUPT;
    }
    const uint32_t R_send = core_load_le32(frame + pos + sa_len);
    const int32_t  H_send = static_cast<int32_t>(frame[pos + sa_len + 4u]);
    if (R_send > local_b.R_band || H_send < 0 || H_send > 24) return OCELOT_CORRUPT;
    if (local_b.R_band == 0u && (R_send != 0u || H_send != 0)) return OCELOT_CORRUPT;
    if (local_b.R_band > 0u && (R_send == 0u || H_send == 0)) return OCELOT_CORRUPT;
    const size_t sb_bytes = v2_t5_stage_b_wire_bytes(local_b.is_t5c, R_send, static_cast<uint32_t>(H_send));
    if (pos + sa_len + 5u + sb_bytes != frame_bytes) return OCELOT_CORRUPT;

    /* Validate full embedded SLPB-8 schema BEFORE dvtc32.is_zero() shortcut (R2-P1-06) */
    ocelot_sync_wire_header_t sh{};
    if (ocelot_sync_wire_header_decode(frame + pos, sa_len, &sh) != OCELOT_OK ||
        ((sh.flight_flags ^ hdr.flight_flags) & OCELOT_SYNC_WIRE_FLAG_JR_IRS) != 0u ||
        !v2_slpb8_validate_embedded_schema(sh, frame_10k, OCELOT_SYNC_FLIGHT_1RTT, !frame_10k, sa_len)) {
        return OCELOT_CORRUPT;
    }
    if (dvtc32.is_zero()) {
        v2_t5_commit_solution(dec, nullptr, 0u, nullptr, 0u, arena);
        return OCELOT_OK;
    }

    const size_t mark = arena.mark();
    const size_t cap = (dec->max_out_cap > 0u) ? dec->max_out_cap : 1u;
    uint64_t* rem_h0 = arena.alloc<uint64_t>(cap, 64u);
    uint64_t* loc_h0 = arena.alloc<uint64_t>(cap, 64u);
    V2Pay24*  Y_diff = (R_send > 0u) ? arena.alloc_zero<V2Pay24>(R_send, 64u) : nullptr;
    if (!rem_h0 || !loc_h0 || (R_send > 0u && !Y_diff)) { arena.rewind(mark); return OCELOT_CAPACITY; }

    /* Unpack Stage-B diff BEFORE Stage-A decode so T5C (+2/-2) doubled-prefix orientation has H_diff & Y_diff (R2-P0-02) */
    V2Pay24 H_diff[24] = {};
    v2_t5_unpack_stage_b_diff(local_b, frame + pos + sa_len + 5u, R_send, H_send, Y_diff, H_diff);

    V2T5CDupResolveCtx dup_ctx{dec, &local_b, &diff_anc, R_send, H_send, Y_diff, H_diff};
    size_t nr = 0u, nl = 0u;
    ocelot_status_t sa_st = v2_slpb8_decode_frame_1rtt(
        dec->kt, &dec->prp, dec->kseed, local_b.stage_a, frame + pos, sa_len,
        rem_h0, nr, loc_h0, nl, dec->max_out_cap, arena,
        local_b.is_t5c ? &v2_t5c_resolve_stage_a_dup : nullptr,
        local_b.is_t5c ? &dup_ctx : nullptr);
    if (sa_st != OCELOT_OK) {
        if (is_flight2_10k && sa_st == OCELOT_NEED_MORE) sa_st = OCELOT_STALLED;
        arena.rewind(mark);
        return sa_st;
    }

    ocelot_status_t st = v2_t5_finish_stage_b(
        dec, local_b, dvtc32, diff_anc, rem_h0, nr, loc_h0, nl, R_send, H_send, Y_diff, H_diff, arena);
    if (is_flight2_10k && st == OCELOT_NEED_MORE) st = OCELOT_STALLED;
    arena.rewind(mark);
    return st;
}

} // namespace

ocelot_status_t v2_t5_process_frame(
    ocelot_sync_decoder_t* dec,
    const uint8_t* frame,
    size_t frame_bytes,
    uint8_t* req_out,
    size_t req_cap,
    size_t& req_written,
    V2BumpArena& arena) noexcept
{
    req_written = 0u;
    if (req_cap > 0u && !req_out) return OCELOT_INVALID_INPUT;
    if (dec->local_overflow) return OCELOT_CAPACITY;

    const uint8_t prof_id = static_cast<uint8_t>(dec->cfg.profile);
    const uint8_t jr_req_bit = dec->use_jr_flag ? OCELOT_SYNC_REQ_FLAG_JR_IRS : 0u;
    ocelot_sync_wire_header_t hdr{};
    V2DualVtc dvtc32{};
    const ocelot_status_t hst = v2_unpack_and_auth_header48(
        dec->kt, &dec->prp, frame, frame_bytes, prof_id,
        dec->t5_small.full_vtc32, hdr, dvtc32);
    if (hst != OCELOT_OK) return hst;

    const uint8_t fl = static_cast<uint8_t>(hdr.flight_flags & OCELOT_SYNC_FLIGHT_MASK);
    if (fl == OCELOT_SYNC_FLIGHT_1RTT) {
        if ((dec->cfg.flags & OCELOT_SYNC_FLAG_TWO_FLIGHT) != 0u) return OCELOT_CORRUPT;
        if (dec->fstate.phase != 0u) return OCELOT_BAD_STATE;
        const bool frame_10k = ((hdr.flight_flags & OCELOT_SYNC_WIRE_FLAG_MODE_10K) != 0u);
        if (frame_10k && !dec->has_10k) return OCELOT_CAPACITY;
        const V2T5Sketch& local_b = frame_10k ? dec->t5_10k : dec->t5_small;
        return v2_t5_decode_complete_body(dec, local_b, hdr, dvtc32, frame, frame_bytes, false, arena);
    }

    if ((dec->cfg.flags & OCELOT_SYNC_FLAG_TWO_FLIGHT) == 0u) return OCELOT_CORRUPT;

    if (fl == OCELOT_SYNC_FLIGHT_1) {
        if (dec->fstate.phase != 0u) return OCELOT_OUT_OF_ORDER;
        if ((hdr.flight_flags & (OCELOT_SYNC_WIRE_FLAG_MODE_10K | OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY | OCELOT_SYNC_WIRE_FLAG_PS24_ONLY)) != 0u) {
            return OCELOT_CORRUPT;
        }
        const bool is_t5c = dec->t5_small.is_t5c;
        const size_t anc_b = is_t5c ? kT5CAnchorWireBytes : 0u;
        if (hdr.param_u32 != dec->t5_small.R_band || frame_bytes < 48u + anc_b + 4u + 48u) return OCELOT_CORRUPT;

        size_t pos = 48u;
        V2T5CAnchor diff_anc{};
        if (is_t5c) {
            diff_anc = v2_unpack_diff_t5c_anchor96(frame + pos, dec->t5_small.t5c_anchor);
            pos += kT5CAnchorWireBytes;
        }
        const uint32_t sa_len = core_load_le32(frame + pos); pos += 4u;
        if (pos + sa_len != frame_bytes) return OCELOT_CORRUPT;

        ocelot_sync_wire_header_t sh{};
        if (ocelot_sync_wire_header_decode(frame + pos, sa_len, &sh) != OCELOT_OK ||
            ((sh.flight_flags ^ hdr.flight_flags) & OCELOT_SYNC_WIRE_FLAG_JR_IRS) != 0u ||
            !v2_slpb8_validate_embedded_schema(sh, false, OCELOT_SYNC_FLIGHT_1, false, sa_len)) {
            return OCELOT_CORRUPT;
        }
        if (dvtc32.is_zero()) {
            v2_t5_commit_solution(dec, nullptr, 0u, nullptr, 0u, arena);
            return OCELOT_OK;
        }

        const size_t mark = arena.mark();
        const size_t cap = (dec->max_out_cap > 0u) ? dec->max_out_cap : 1u;
        uint32_t* stg_odd = arena.alloc<uint32_t>(2048u, 64u);
        uint64_t* tmp_rem = arena.alloc<uint64_t>(cap, 64u);
        uint64_t* tmp_loc = arena.alloc<uint64_t>(cap, 64u);
        if (!stg_odd || !tmp_rem || !tmp_loc) { arena.rewind(mark); return OCELOT_CAPACITY; }

        V2FlightState stg = dec->fstate;
        stg.odd_L_small = stg_odd;

        /* In Flight 1, pure (2,0) / (0,2) collisions (n_odd == 0) resolve immediately via 96 B diff_anc! */
        V2T5CDupResolveCtx f1_dup_ctx{dec, &dec->t5_small, &diff_anc, 0u, 0, nullptr, nullptr};
        uint8_t sa_req_buf[32];
        size_t sa_req_len = 0u;
        size_t nr = 0u, nl = 0u;
        const ocelot_status_t sa_st = v2_slpb8_process_2flight(
            dec->kt, &dec->prp, dec->kseed, dec->t5_small.stage_a,
            dec->has_10k ? &dec->t5_10k.stage_a : nullptr, stg,
            frame + pos, sa_len, sa_req_buf, sizeof(sa_req_buf), sa_req_len,
            tmp_rem, nr, tmp_loc, nl, dec->max_out_cap, arena, jr_req_bit,
            is_t5c ? &v2_t5c_resolve_stage_a_dup : nullptr,
            is_t5c ? &f1_dup_ctx : nullptr);

        if (sa_st == OCELOT_OK) {
            if (is_t5c && nr == 0u) {
                const ocelot_status_t fst = v2_t5_finish_stage_b(
                    dec, dec->t5_small, dvtc32, diff_anc,
                    tmp_rem, 0u, tmp_loc, nl, 0u, 0, nullptr, nullptr, arena);
                arena.rewind(mark);
                return fst;
            }
            if (!req_out || req_cap < 16u) {
                arena.rewind(mark);
                return OCELOT_BUFFER_TOO_SMALL;
            }
            const uint32_t n_unk = is_t5c ? (static_cast<uint32_t>(nr) + 2u) : static_cast<uint32_t>(nr + nl);
            uint32_t R_sb = 0u, H_sb = 0u;
            v2_t5_plan_exact_band(n_unk, dec->t5_small.R_band, R_sb, H_sb);
            if (is_t5c && n_unk >= 24u && R_sb > 0u) {
                R_sb = (R_sb + 15u) & ~15u;
                if (R_sb > dec->t5_small.R_band) R_sb = dec->t5_small.R_band;
            }
            memcpy(dec->fstate.stage_a_rem, tmp_rem, nr * sizeof(uint64_t));
            memcpy(dec->fstate.stage_a_loc, tmp_loc, nl * sizeof(uint64_t));
            dec->fstate.n_stage_a_rem   = static_cast<uint32_t>(nr);
            dec->fstate.n_stage_a_loc   = static_cast<uint32_t>(nl);
            dec->fstate.req_stage_b_R   = R_sb;
            dec->fstate.req_stage_b_H   = H_sb;
            dec->fstate.t5c_diff_anchor = diff_anc;
            dec->fstate.outer_dvtc      = dvtc32;
            dec->fstate.has_outer_dvtc  = true;
            dec->fstate.phase           = 4u;
            v2_pack_req16(dec->kt, &dec->prp, prof_id,
                          static_cast<uint8_t>(OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND | jr_req_bit),
                          static_cast<uint16_t>(H_sb), R_sb, req_out);
            req_written = 16u;
            arena.rewind(mark);
            return OCELOT_NEED_MORE;
        }

        if (sa_st == OCELOT_NEED_MORE) {
            ocelot_sync_wire_req_t rq{};
            if (v2_unpack_and_auth_req(dec->kt, &dec->prp, sa_req_buf, sa_req_len,
                                       static_cast<uint8_t>(OCELOT_SYNC_PROFILE_SLPB8), rq) != OCELOT_OK) {
                arena.rewind(mark);
                return OCELOT_STALLED;
            }
            if (!req_out || req_cap < 16u) {
                arena.rewind(mark);
                return OCELOT_BUFFER_TOO_SMALL;
            }
            const uint8_t rq_act = static_cast<uint8_t>(rq.req_flags & ~OCELOT_SYNC_REQ_FLAG_JR_IRS);
            if (rq_act == OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND) {
                const uint32_t R_sa  = rq.req_param_u32;
                const uint32_t nc_sa = rq.aux_u16;
                uint32_t d_ub = stg.n_odd_small + 2u * nc_sa;
                if (d_ub > 1000u) d_ub = 1000u;
                uint32_t n_unk_est = d_ub;
                if (is_t5c) {
                    const int64_t num2 = static_cast<int64_t>(d_ub) + dvtc32.cnt;
                    n_unk_est = (num2 <= 0) ? 4u : (static_cast<uint32_t>((num2 + 1) / 2) + 4u);
                    if (n_unk_est < stg.n_odd_small + 2u) n_unk_est = stg.n_odd_small + 2u;
                    if (n_unk_est > 1000u) n_unk_est = 1000u;
                }
                uint32_t R_sb = 0u, H_sb = 0u;
                v2_t5_plan_exact_band(n_unk_est, dec->t5_small.R_band, R_sb, H_sb);
                if (is_t5c && n_unk_est >= 24u && R_sb > 0u) {
                    R_sb = (R_sb + 15u) & ~15u;
                    if (R_sb > dec->t5_small.R_band) R_sb = dec->t5_small.R_band;
                }

                stg.odd_L_small = dec->fstate.odd_L_small;
                memcpy(dec->fstate.odd_L_small, stg_odd, stg.n_odd_small * sizeof(uint32_t));
                dec->fstate = stg;
                dec->fstate.req_stage_b_R   = R_sb;
                dec->fstate.req_stage_b_H   = H_sb;
                dec->fstate.t5c_diff_anchor = diff_anc;
                dec->fstate.outer_dvtc      = dvtc32;
                dec->fstate.has_outer_dvtc  = true;

                const uint16_t aux = static_cast<uint16_t>((nc_sa & 0x3Fu) | ((H_sb & 0x3Fu) << 6u));
                const uint32_t prm = (R_sa & 0xFFFu) | ((R_sb & 0xFFFFu) << 12u);
                v2_pack_req16(dec->kt, &dec->prp, prof_id,
                              static_cast<uint8_t>(OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND | OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND | jr_req_bit),
                              aux, prm, req_out);
                req_written = 16u;
                arena.rewind(mark);
                return OCELOT_NEED_MORE;
            }
            if (rq_act == OCELOT_SYNC_REQ_FLAG_NEED_10K) {
                stg.odd_L_small = dec->fstate.odd_L_small;
                dec->fstate = stg;
                dec->fstate.outer_dvtc     = dvtc32;
                dec->fstate.has_outer_dvtc = true;
                v2_pack_req16(dec->kt, &dec->prp, prof_id,
                              static_cast<uint8_t>(OCELOT_SYNC_REQ_FLAG_NEED_10K | jr_req_bit),
                              0u, rq.req_param_u32, req_out);
                req_written = 16u;
                arena.rewind(mark);
                return OCELOT_NEED_MORE;
            }
            arena.rewind(mark);
            return OCELOT_STALLED;
        }

        arena.rewind(mark);
        return sa_st;
    }

    if (fl == OCELOT_SYNC_FLIGHT_STAGE_B && dec->fstate.phase == 4u) {
        if ((hdr.flight_flags & (OCELOT_SYNC_WIRE_FLAG_MODE_10K | OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY | OCELOT_SYNC_WIRE_FLAG_PS24_ONLY)) != 0u) {
            return OCELOT_CORRUPT;
        }
        if (!dec->fstate.has_outer_dvtc || !v2_dvtc_eq(dvtc32, dec->fstate.outer_dvtc)) {
            return OCELOT_SESSION_MISMATCH;
        }
        const V2T5Sketch& local_b = dec->t5_small;
        const uint32_t rs = hdr.param_u32 & 0xFFFFu;
        const uint32_t hs = (hdr.param_u32 >> 16u) & 0x3Fu;
        if ((hdr.param_u32 >> 22u) != 0u || rs != dec->fstate.req_stage_b_R || hs != dec->fstate.req_stage_b_H ||
            rs > local_b.R_band || hs > 24u) {
            return OCELOT_CORRUPT;
        }
        const size_t sb_bytes = v2_t5_stage_b_wire_bytes(local_b.is_t5c, rs, hs);
        if (48u + sb_bytes != frame_bytes) return OCELOT_CORRUPT;

        const size_t mark = arena.mark();
        V2Pay24* Y_diff = (rs > 0u) ? arena.alloc_zero<V2Pay24>(rs, 64u) : nullptr;
        if (rs > 0u && !Y_diff) { arena.rewind(mark); return OCELOT_CAPACITY; }
        V2Pay24 H_diff[24] = {};
        v2_t5_unpack_stage_b_diff(local_b, frame + 48u, rs, static_cast<int32_t>(hs), Y_diff, H_diff);

        ocelot_status_t st = v2_t5_finish_stage_b(
            dec, local_b, dvtc32, dec->fstate.t5c_diff_anchor,
            dec->fstate.stage_a_rem, dec->fstate.n_stage_a_rem,
            dec->fstate.stage_a_loc, dec->fstate.n_stage_a_loc,
            rs, static_cast<int32_t>(hs), Y_diff, H_diff, arena);
        if (st == OCELOT_NEED_MORE) st = OCELOT_STALLED;
        arena.rewind(mark);
        return st;
    }

    if (fl == OCELOT_SYNC_FLIGHT_2 && dec->fstate.phase == 1u) {
        if ((hdr.flight_flags & (OCELOT_SYNC_WIRE_FLAG_MODE_10K | OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY | OCELOT_SYNC_WIRE_FLAG_PS24_ONLY)) != 0u) {
            return OCELOT_CORRUPT;
        }
        if (!dec->fstate.has_outer_dvtc || !v2_dvtc_eq(dvtc32, dec->fstate.outer_dvtc)) {
            return OCELOT_SESSION_MISMATCH;
        }
        const V2T5Sketch& local_b = dec->t5_small;
        const uint32_t rs = hdr.param_u32 & 0xFFFFu;
        const uint32_t hs = (hdr.param_u32 >> 16u) & 0x3Fu;
        if ((hdr.param_u32 >> 22u) != 0u || rs != dec->fstate.req_stage_b_R || hs != dec->fstate.req_stage_b_H ||
            rs > local_b.R_band || hs > 24u || frame_bytes < 48u + 4u + 48u) {
            return OCELOT_CORRUPT;
        }
        const uint32_t sa_len = core_load_le32(frame + 48u);
        const size_t sb_bytes = v2_t5_stage_b_wire_bytes(local_b.is_t5c, rs, hs);
        if (sa_len < 48u || 52u + static_cast<size_t>(sa_len) + sb_bytes != frame_bytes) {
            return OCELOT_CORRUPT;
        }
        ocelot_sync_wire_header_t sh_f2{};
        if (ocelot_sync_wire_header_decode(frame + 52u, sa_len, &sh_f2) != OCELOT_OK ||
            ((sh_f2.flight_flags ^ hdr.flight_flags) & OCELOT_SYNC_WIRE_FLAG_JR_IRS) != 0u ||
            !v2_slpb8_validate_embedded_schema(sh_f2, false, OCELOT_SYNC_FLIGHT_2, false, sa_len)) {
            return OCELOT_CORRUPT;
        }

        const size_t mark = arena.mark();
        V2Pay24* Y_diff = (rs > 0u) ? arena.alloc_zero<V2Pay24>(rs, 64u) : nullptr;
        if (rs > 0u && !Y_diff) { arena.rewind(mark); return OCELOT_CAPACITY; }
        V2Pay24 H_diff[24] = {};
        v2_t5_unpack_stage_b_diff(local_b, frame + 52u + sa_len, rs, static_cast<int32_t>(hs), Y_diff, H_diff);

        V2T5CDupResolveCtx f2_dup_ctx{
            dec, &local_b, &dec->fstate.t5c_diff_anchor, rs, static_cast<int32_t>(hs), Y_diff, H_diff
        };
        /* R5-P2-03: Stage Flight-2 Stage-A outputs in scratch arena so rejected Flight-2 leaves dec->fstate byte-immutable! */
        const size_t cap = (dec->max_out_cap > 0u) ? dec->max_out_cap : 1u;
        uint32_t* stg_odd = arena.alloc<uint32_t>(2048u, 64u);
        uint64_t* tmp_rem = arena.alloc<uint64_t>(cap, 64u);
        uint64_t* tmp_loc = arena.alloc<uint64_t>(cap, 64u);
        if (!stg_odd || !tmp_rem || !tmp_loc) { arena.rewind(mark); return OCELOT_CAPACITY; }
        if (dec->fstate.n_odd_small > 0u) {
            memcpy(stg_odd, dec->fstate.odd_L_small, dec->fstate.n_odd_small * sizeof(uint32_t));
        }
        V2FlightState stg_f2 = dec->fstate;
        stg_f2.odd_L_small = stg_odd;
        stg_f2.stage_a_rem = tmp_rem;
        stg_f2.stage_a_loc = tmp_loc;
        size_t nr = 0u, nl = 0u, dummy_wr = 0u;
        ocelot_status_t sa_st = v2_slpb8_process_2flight(
            dec->kt, &dec->prp, dec->kseed, local_b.stage_a, nullptr, stg_f2,
            frame + 52u, sa_len, nullptr, 0u, dummy_wr,
            tmp_rem, nr, tmp_loc, nl, dec->max_out_cap, arena, jr_req_bit,
            local_b.is_t5c ? &v2_t5c_resolve_stage_a_dup : nullptr,
            local_b.is_t5c ? &f2_dup_ctx : nullptr);
        if (sa_st != OCELOT_OK) {
            arena.rewind(mark);
            return (sa_st == OCELOT_NEED_MORE) ? OCELOT_STALLED : sa_st;
        }

        ocelot_status_t st = v2_t5_finish_stage_b(
            dec, local_b, dvtc32, dec->fstate.t5c_diff_anchor,
            tmp_rem, nr, tmp_loc, nl,
            rs, static_cast<int32_t>(hs), Y_diff, H_diff, arena);
        if (st == OCELOT_NEED_MORE) st = OCELOT_STALLED;
        arena.rewind(mark);
        return st;
    }

    if (fl == OCELOT_SYNC_FLIGHT_2 && dec->fstate.phase == 2u) {
        if ((hdr.flight_flags & OCELOT_SYNC_WIRE_FLAG_MODE_10K) == 0u) return OCELOT_CORRUPT;
        if (!dec->has_10k) return OCELOT_CAPACITY;
        if (!dec->fstate.has_outer_dvtc || !v2_dvtc_eq(dvtc32, dec->fstate.outer_dvtc)) {
            return OCELOT_SESSION_MISMATCH;
        }
        return v2_t5_decode_complete_body(dec, dec->t5_10k, hdr, dvtc32, frame, frame_bytes, true, arena);
    }

    return OCELOT_OUT_OF_ORDER;
}

} // namespace ocelot
