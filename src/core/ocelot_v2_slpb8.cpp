/*
 * Ocelot 2.0 (`OC20` / `OR20`) SLPB-8 Engine, Authenticated Framing & C99 ABI
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Stage-1 < 2 KiB self-reciprocal RS remainder sketch (`1 <= m <= 32`) &
 * 128 B wide-plane retiming:
 *   Correspondence with Jeff Reid <jeffareid@jeffareid.net>
 * Wide-m (`33 <= m <= 255`) Stage-1 sketch:
 *   Cantor/LCH-basis Pruned Transposed Additive FFT + +72 B Factored Frobenius
 *   linearized-polynomial basis-change bridge (`T -> Syn` and adjoint `Mon -> LCH`).
 *
 * Strictly zero SIMD intrinsics, zero floating-point, zero STL heap containers,
 * and zero heap allocations after arena initialization.
 */

#include "ocelot_v2_internal.hpp"

static_assert(sizeof(ocelot_sync_config_t) == 128u, "ocelot_sync_config_t == 128 B");
static_assert(sizeof(ocelot_sync_wire_header_t) == 48u, "ocelot_sync_wire_header_t == 48 B");
static_assert(sizeof(ocelot_sync_wire_req_t) == 32u, "ocelot_sync_wire_req_t == 32 B");

namespace ocelot {

/* ==========================================================================
 * 1. Session PRP Derivation & Authenticated OC20 / OR20 Wire Framing
 * ========================================================================== */

OCELOT_NOINLINE void ocelot_v2_prp_ctx_init(
    OcelotV2PrpCtx* prp_out,
    uint64_t* kseed_out,
    const uint8_t session_id[16],
    const uint8_t* channel_exporter,
    uint32_t exporter_bytes) noexcept
{
    if (!prp_out) return;
    memset(prp_out, 0, sizeof(*prp_out));

    uint64_t s_lo = session_id ? core_load_le64(session_id + 0u) : 0ULL;
    uint64_t s_hi = session_id ? core_load_le64(session_id + 8u) : 0ULL;
    if (exporter_bytes == 32u && channel_exporter != nullptr) {
        const uint64_t e0 = core_load_le64(channel_exporter + 0u);
        const uint64_t e1 = core_load_le64(channel_exporter + 8u);
        const uint64_t e2 = core_load_le64(channel_exporter + 16u);
        const uint64_t e3 = core_load_le64(channel_exporter + 24u);
        s_lo ^= v2_mix64(e0 ^ (e2 * 0x9E3779B97F4A7C15ULL));
        s_hi ^= v2_mix64(e1 ^ (e3 * 0xBF58476D1CE4E5B9ULL));
    }

    const uint64_t kseed = v2_mix64(s_lo ^ (s_hi * 0x9E3779B97F4A7C15ULL) ^ 0x4F43323053454544ULL);
    prp_out->kseed = kseed;
    if (kseed_out) *kseed_out = kseed;

    for (unsigned r = 0u; r < 6u; ++r) {
        uint64_t a = v2_mix64(s_lo + 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(r + 1u));
        uint64_t b = v2_mix64(s_hi ^ (0xBF58476D1CE4E5B9ULL * static_cast<uint64_t>(r + 3u)));
        core_store_le64(prp_out->rk[r] + 0u, a);
        core_store_le64(prp_out->rk[r] + 8u, b);
    }
}

uint32_t v2_compute_header_tag32(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    const ocelot_sync_wire_header_t& hdr) noexcept
{
    uint8_t raw[48];
    core_store_le32(raw + 0u,  hdr.magic);
    raw[4] = hdr.version_major;
    raw[5] = hdr.version_minor;
    raw[6] = hdr.profile_id;
    raw[7] = hdr.flight_flags;
    core_store_le32(raw + 8u,  hdr.param_u32);
    core_store_le32(raw + 12u, hdr.payload_bytes);
    core_store_le64(raw + 16u, hdr.sender_count);
    core_store_le32(raw + 24u, hdr.g32);
    core_store_le32(raw + 28u, 0u); /* zero session_tag32 slot during MAC */
    core_store_le64(raw + 32u, hdr.vtc_lo);
    core_store_le64(raw + 40u, hdr.vtc_hi);

    uint8_t steps[4u * 32u] = {};
    for (unsigned b = 0u; b < 16u; ++b) steps[0u * 32u + b] = raw[b] ^ prp->rk[4][b];
    memcpy(steps + 0u * 32u + 16u, prp->rk[5], 16u);
    memcpy(steps + 1u * 32u + 0u,  raw + 16u,  16u);
    memcpy(steps + 1u * 32u + 16u, prp->rk[0], 16u);
    memcpy(steps + 2u * 32u + 0u,  raw + 32u,  16u);
    memcpy(steps + 2u * 32u + 16u, prp->rk[1], 16u);
    /* step 3 pre_xor == 0 */
    memcpy(steps + 3u * 32u + 16u, prp->rk[2], 16u);

    uint8_t mac16[16] = {};
    kt->v2_feistel_vtc_batch(prp, steps, 4u, OCELOT_V2_PRP_AES2_MAC16, mac16, nullptr, nullptr, nullptr, 1);
    const uint64_t lo = core_load_le64(mac16 + 0u);
    const uint64_t hi = core_load_le64(mac16 + 8u);
    return static_cast<uint32_t>((lo ^ (lo >> 32u) ^ hi ^ (hi >> 32u)) & 0xFFFFFFFFULL);
}

uint32_t v2_compute_req_mac32(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    const uint8_t* raw_req,
    size_t req_bytes) noexcept
{
    uint8_t b0[16];
    memcpy(b0, raw_req, 16u);
    b0[12] = b0[13] = b0[14] = b0[15] = 0u;

    uint8_t steps[3u * 32u] = {};
    for (unsigned b = 0u; b < 16u; ++b) steps[0u * 32u + b] = b0[b] ^ prp->rk[5][b];
    memcpy(steps + 0u * 32u + 16u, prp->rk[3], 16u);
    memcpy(steps + 1u * 32u + 16u, prp->rk[4], 16u);
    (void)req_bytes;
    const size_t n_steps = 2u;

    uint8_t mac16[16] = {};
    kt->v2_feistel_vtc_batch(prp, steps, n_steps, OCELOT_V2_PRP_AES2_MAC16, mac16, nullptr, nullptr, nullptr, 1);
    const uint64_t lo = core_load_le64(mac16 + 0u);
    const uint64_t hi = core_load_le64(mac16 + 8u);
    return static_cast<uint32_t>((lo ^ (lo >> 32u) ^ hi ^ (hi >> 32u)) & 0xFFFFFFFFULL);
}

void v2_pack_header48(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    const V2DualVtc& vtc,
    uint8_t profile_id,
    uint8_t flight_flags,
    uint32_t param_u32,
    uint32_t payload_bytes,
    uint8_t dst48[48]) noexcept
{
    ocelot_sync_wire_header_t hdr{};
    hdr.magic         = OCELOT_SYNC_WIRE_MAGIC;
    hdr.version_major = OCELOT_SYNC_WIRE_MAJOR;
    hdr.version_minor = OCELOT_SYNC_WIRE_MINOR;
    hdr.profile_id    = profile_id;
    hdr.flight_flags  = flight_flags;
    hdr.param_u32     = param_u32;
    hdr.payload_bytes = payload_bytes;
    hdr.sender_count  = static_cast<uint64_t>(vtc.cnt);
    hdr.g32           = vtc.g32;
    hdr.vtc_lo        = vtc.lo;
    hdr.vtc_hi        = vtc.hi;
    hdr.session_tag32 = v2_compute_header_tag32(kt, prp, hdr);

    core_store_le32(dst48 + 0u,  hdr.magic);
    dst48[4] = hdr.version_major;
    dst48[5] = hdr.version_minor;
    dst48[6] = hdr.profile_id;
    dst48[7] = hdr.flight_flags;
    core_store_le32(dst48 + 8u,  hdr.param_u32);
    core_store_le32(dst48 + 12u, hdr.payload_bytes);
    core_store_le64(dst48 + 16u, hdr.sender_count);
    core_store_le32(dst48 + 24u, hdr.g32);
    core_store_le32(dst48 + 28u, hdr.session_tag32);
    core_store_le64(dst48 + 32u, hdr.vtc_lo);
    core_store_le64(dst48 + 40u, hdr.vtc_hi);
}

ocelot_status_t v2_unpack_and_auth_header48(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    const uint8_t* wire_in,
    size_t wire_len,
    uint8_t expected_profile,
    const V2DualVtc& local_vtc,
    ocelot_sync_wire_header_t& out_hdr,
    V2DualVtc& out_dvtc) noexcept
{
    const ocelot_status_t dst = ocelot_sync_wire_header_decode(wire_in, wire_len, &out_hdr);
    if (dst != OCELOT_OK) return dst;
    if (out_hdr.profile_id != expected_profile) return OCELOT_UNSUPPORTED_PROFILE;
    if (static_cast<size_t>(out_hdr.payload_bytes) > wire_len - 48u ||
        static_cast<size_t>(out_hdr.payload_bytes) + 48u != wire_len) {
        return OCELOT_CORRUPT;
    }
    static constexpr uint64_t kV2MaxSetCard = (1ULL << 60u);
    if (out_hdr.sender_count > kV2MaxSetCard) return OCELOT_CORRUPT;
    if ((out_hdr.flight_flags & ~0x3Fu) != 0u) return OCELOT_CORRUPT;
    const uint32_t exp_tag = v2_compute_header_tag32(kt, prp, out_hdr);
    if (out_hdr.session_tag32 != exp_tag) return OCELOT_SESSION_MISMATCH;

    V2DualVtc rem{};
    rem.lo  = out_hdr.vtc_lo;
    rem.hi  = out_hdr.vtc_hi;
    rem.g32 = out_hdr.g32;
    rem.cnt = static_cast<int64_t>(out_hdr.sender_count);
    out_dvtc = V2DualVtc::diff(rem, local_vtc);
    return OCELOT_OK;
}

void v2_pack_req16(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint8_t profile_id,
    uint8_t req_flags,
    uint16_t aux_u16,
    uint32_t req_param_u32,
    uint8_t dst16[16]) noexcept
{
    core_store_le32(dst16 + 0u, OCELOT_SYNC_WIRE_REQ_MAGIC);
    dst16[4] = profile_id;
    dst16[5] = req_flags;
    core_store_le16(dst16 + 6u, aux_u16);
    core_store_le32(dst16 + 8u, req_param_u32);
    core_store_le32(dst16 + 12u, 0u);
    const uint32_t mac = v2_compute_req_mac32(kt, prp, dst16, 16u);
    core_store_le32(dst16 + 12u, mac);
}

ocelot_status_t v2_unpack_and_auth_req(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    const uint8_t* src,
    size_t len,
    uint8_t expected_profile,
    ocelot_sync_wire_req_t& out_req) noexcept
{
    if (!src) return OCELOT_INVALID_INPUT;
    if (len < 16u) return OCELOT_INCOMPLETE;
    if (len != 16u) return OCELOT_CORRUPT;
    memset(&out_req, 0, sizeof(out_req));
    out_req.magic         = core_load_le32(src + 0u);
    out_req.profile_id    = src[4];
    out_req.req_flags     = src[5];
    out_req.aux_u16       = v2_load_le16(src + 6u);
    out_req.req_param_u32 = core_load_le32(src + 8u);
    out_req.req_mac32     = core_load_le32(src + 12u);
    if (out_req.magic != OCELOT_SYNC_WIRE_REQ_MAGIC) return OCELOT_CORRUPT;
    if (out_req.profile_id != expected_profile) return OCELOT_UNSUPPORTED_PROFILE;
    if ((out_req.req_flags & ~0x0Fu) != 0u) return OCELOT_CORRUPT;
    const uint8_t act_flags = static_cast<uint8_t>(out_req.req_flags & ~OCELOT_SYNC_REQ_FLAG_JR_IRS);
    if (act_flags == 0u) return OCELOT_CORRUPT;
    if ((act_flags & OCELOT_SYNC_REQ_FLAG_NEED_10K) != 0u && act_flags != OCELOT_SYNC_REQ_FLAG_NEED_10K) {
        return OCELOT_CORRUPT;
    }
    if (expected_profile == OCELOT_SYNC_PROFILE_SLPB8 && (act_flags & OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND) != 0u) {
        return OCELOT_CORRUPT;
    }
    const uint32_t exp_mac = v2_compute_req_mac32(kt, prp, src, 16u);
    if (out_req.req_mac32 != exp_mac) return OCELOT_SESSION_MISMATCH;
    return OCELOT_OK;
}

/* ==========================================================================
 * 2. Arena Merge Sort, Mod-4 Sign Serialization/Decode & SLPB-8 Ingest
 * ========================================================================== */

void v2_sort_bytes_lex(
    uint8_t* keys,
    size_t count,
    uint32_t key_bytes,
    V2BumpArena& arena) noexcept
{
    if (count <= 1u || !keys) return;
    if (count <= 32u) {
        uint8_t tmp[32];
        for (size_t i = 1u; i < count; ++i) {
            memcpy(tmp, keys + i * key_bytes, key_bytes);
            size_t j = i;
            while (j > 0u && memcmp(keys + (j - 1u) * key_bytes, tmp, key_bytes) > 0) {
                memcpy(keys + j * key_bytes, keys + (j - 1u) * key_bytes, key_bytes);
                --j;
            }
            memcpy(keys + j * key_bytes, tmp, key_bytes);
        }
        return;
    }

    const size_t mark = arena.mark();
    uint8_t* aux = arena.alloc<uint8_t>(count * static_cast<size_t>(key_bytes), 64u);
    if (!aux) {
        struct LexRange { size_t lo; size_t hi; uint32_t bit_idx; };
        LexRange stk[257];
        uint32_t sp_idx = 0u;
        const uint32_t total_bits = key_bytes * 8u;
        stk[sp_idx++] = LexRange{0u, count, 0u};
        uint8_t tmp[32];
        while (sp_idx > 0u) {
            const LexRange cur = stk[--sp_idx];
            if (cur.hi - cur.lo <= 16u || cur.bit_idx >= total_bits) {
                if (cur.bit_idx < total_bits) {
                    for (size_t i = cur.lo + 1u; i < cur.hi; ++i) {
                        memcpy(tmp, keys + i * key_bytes, key_bytes);
                        size_t j = i;
                        while (j > cur.lo && memcmp(keys + (j - 1u) * key_bytes, tmp, key_bytes) > 0) {
                            memcpy(keys + j * key_bytes, keys + (j - 1u) * key_bytes, key_bytes);
                            --j;
                        }
                        memcpy(keys + j * key_bytes, tmp, key_bytes);
                    }
                }
                continue;
            }
            const uint32_t byte_off = cur.bit_idx >> 3u;
            const uint8_t  bit_mask = static_cast<uint8_t>(0x80u >> (cur.bit_idx & 7u));
            size_t i = cur.lo, j = cur.hi;
            while (i < j) {
                if ((keys[i * key_bytes + byte_off] & bit_mask) == 0u) {
                    ++i;
                } else {
                    --j;
                    if (i != j) {
                        memcpy(tmp, keys + i * key_bytes, key_bytes);
                        memcpy(keys + i * key_bytes, keys + j * key_bytes, key_bytes);
                        memcpy(keys + j * key_bytes, tmp, key_bytes);
                    }
                }
            }
            if (i == cur.lo || i == cur.hi) {
                stk[sp_idx++] = LexRange{cur.lo, cur.hi, cur.bit_idx + 1u};
            } else {
                stk[sp_idx++] = LexRange{i, cur.hi, cur.bit_idx + 1u};
                stk[sp_idx++] = LexRange{cur.lo, i, cur.bit_idx + 1u};
            }
        }
        return;
    }

    uint8_t* src = keys;
    uint8_t* dst = aux;
    for (size_t width = 1u; width < count; width <<= 1u) {
        for (size_t lo = 0u; lo < count; lo += (width << 1u)) {
            const size_t mid = (lo + width < count) ? (lo + width) : count;
            const size_t hi  = (lo + (width << 1u) < count) ? (lo + (width << 1u)) : count;
            size_t a = lo, b = mid, k = lo;
            while (a < mid && b < hi) {
                if (memcmp(src + a * key_bytes, src + b * key_bytes, key_bytes) <= 0) {
                    memcpy(dst + k * key_bytes, src + a * key_bytes, key_bytes);
                    ++a;
                } else {
                    memcpy(dst + k * key_bytes, src + b * key_bytes, key_bytes);
                    ++b;
                }
                ++k;
            }
            if (a < mid) memcpy(dst + k * key_bytes, src + a * key_bytes, (mid - a) * key_bytes);
            if (b < hi)  memcpy(dst + k * key_bytes, src + b * key_bytes, (hi - b) * key_bytes);
        }
        uint8_t* sw = src;
        src = dst;
        dst = sw;
    }
    if (src != keys) {
        memcpy(keys, src, count * static_cast<size_t>(key_bytes));
    }
    arena.rewind(mark);
}

namespace {

static void v2_sort_u64_num(uint64_t* arr, size_t count, V2BumpArena& arena) noexcept {
    if (count <= 1u) return;
    if (count <= 32u) {
        for (size_t i = 1u; i < count; ++i) {
            const uint64_t v = arr[i];
            size_t j = i;
            while (j > 0u && arr[j - 1u] > v) { arr[j] = arr[j - 1u]; --j; }
            arr[j] = v;
        }
        return;
    }
    const size_t mark = arena.mark();
    uint64_t* aux = arena.alloc<uint64_t>(count, 64u);
    if (!aux) {
        struct U64Range { size_t lo; size_t hi; int bit; };
        U64Range stk[65];
        uint32_t sp_idx = 0u;
        stk[sp_idx++] = U64Range{0u, count, 63};
        while (sp_idx > 0u) {
            const U64Range cur = stk[--sp_idx];
            if (cur.hi - cur.lo <= 16u || cur.bit < 0) {
                if (cur.bit >= 0) {
                    for (size_t i = cur.lo + 1u; i < cur.hi; ++i) {
                        const uint64_t v = arr[i];
                        size_t j = i;
                        while (j > cur.lo && arr[j - 1u] > v) { arr[j] = arr[j - 1u]; --j; }
                        arr[j] = v;
                    }
                }
                continue;
            }
            const uint64_t mask = 1ULL << static_cast<unsigned>(cur.bit);
            size_t i = cur.lo, j = cur.hi;
            while (i < j) {
                if ((arr[i] & mask) == 0ULL) {
                    ++i;
                } else {
                    --j;
                    const uint64_t t = arr[i]; arr[i] = arr[j]; arr[j] = t;
                }
            }
            if (i == cur.lo || i == cur.hi) {
                stk[sp_idx++] = U64Range{cur.lo, cur.hi, cur.bit - 1};
            } else {
                stk[sp_idx++] = U64Range{i, cur.hi, cur.bit - 1};
                stk[sp_idx++] = U64Range{cur.lo, i, cur.bit - 1};
            }
        }
        return;
    }
    uint64_t* src = arr;
    uint64_t* dst = aux;
    for (size_t width = 1u; width < count; width <<= 1u) {
        for (size_t lo = 0u; lo < count; lo += (width << 1u)) {
            const size_t mid = (lo + width < count) ? (lo + width) : count;
            const size_t hi  = (lo + (width << 1u) < count) ? (lo + (width << 1u)) : count;
            size_t a = lo, b = mid, k = lo;
            while (a < mid && b < hi) {
                if (src[a] <= src[b]) dst[k++] = src[a++];
                else                  dst[k++] = src[b++];
            }
            while (a < mid) dst[k++] = src[a++];
            while (b < hi)  dst[k++] = src[b++];
        }
        uint64_t* sw = src;
        src = dst;
        dst = sw;
    }
    if (src != arr) memcpy(arr, src, count * sizeof(uint64_t));
    arena.rewind(mark);
}

static void v2_sign_serialize_168(const V2Mod4SignSketch& sk, uint8_t out168[168]) noexcept {
    memset(out168, 0, 168u);
    uint32_t bit_idx = 0u;
    for (uint32_t t = 0u; t < 3u; ++t) {
        const uint8_t* base = sk.c_bins + t * sk.stride;
        for (uint32_t b = 0u; b < 436u; ++b) {
            uint8_t v = 0u;
            if (sk.has_fine) {
                uint32_t s = 0u;
                for (uint32_t k = 0u; k < 10u; ++k) s += base[10u * b + k];
                v = static_cast<uint8_t>((s >> 1u) & 1u);
            } else {
                v = static_cast<uint8_t>((base[b] >> 1u) & 1u);
            }
            out168[bit_idx >> 3u] |= static_cast<uint8_t>(v << (bit_idx & 7u));
            ++bit_idx;
        }
    }
    for (uint32_t d = 0u; d < 32u; ++d) {
        const uint8_t v = static_cast<uint8_t>((sk.d_hi >> d) & 1u);
        out168[bit_idx >> 3u] |= static_cast<uint8_t>(v << (bit_idx & 7u));
        ++bit_idx;
    }
}

static void v2_sign_serialize_1639(const V2Mod4SignSketch& sk, uint8_t out1639[1639]) noexcept {
    memset(out1639, 0, 1639u);
    v2_sign_serialize_168(sk, out1639);
    uint32_t bit_idx = 1340u;
    for (uint32_t t = 0u; t < 3u; ++t) {
        const uint8_t* base = sk.c_bins + t * sk.stride;
        for (uint32_t b = 0u; b < 436u; ++b) {
            for (uint32_t k = 0u; k < 9u; ++k) {
                const uint8_t v = static_cast<uint8_t>((base[10u * b + k] >> 1u) & 1u);
                out1639[bit_idx >> 3u] |= static_cast<uint8_t>(v << (bit_idx & 7u));
                ++bit_idx;
            }
        }
    }
}

static void v2_sign_xor_double_y(uint8_t* wire_sign, bool use_fine10k, uint64_t y_dup, uint64_t kseed) noexcept {
    const V2SignChoices sc = v2_sign_hash_key(y_dup, kseed);
    auto flip_bit = [&](uint32_t bidx) noexcept {
        wire_sign[bidx >> 3u] ^= static_cast<uint8_t>(1u << (bidx & 7u));
    };
    const uint32_t bs[3] = {sc.b0, sc.b1, sc.b2};
    for (uint32_t t = 0u; t < 3u; ++t) {
        const uint32_t cb  = bs[t] / 10u;
        const uint32_t sub = bs[t] % 10u;
        flip_bit(t * 436u + cb);
        if (use_fine10k && sub < 9u) {
            flip_bit(1340u + (t * 436u + cb) * 9u + sub);
        }
    }
    for (uint32_t db = 0u; db < 32u; ++db) {
        if (((sc.dense32 >> db) & 1u) != 0u) flip_bit(1308u + db);
    }
}

static bool v2_mod4_sign_decode(
    const uint64_t* y_D,
    uint32_t d,
    uint64_t kseed,
    const V2Mod4SignSketch& local_B,
    const uint8_t* wire_sign,
    bool use_fine10k,
    uint8_t* out_is_local,
    V2BumpArena& arena) noexcept
{
    const uint32_t M  = use_fine10k ? 4360u : 436u;
    const uint32_t M3 = 3u * M;
    const size_t mark = arena.mark();
    const uint32_t alloc_d = (d > 0u) ? d : 1u;

    V2SignChoices* choices = arena.alloc<V2SignChoices>(alloc_d, 64u);
    uint16_t* T_sp    = arena.alloc_zero<uint16_t>(M3, 64u);
    uint32_t* bin_deg = arena.alloc_zero<uint32_t>(M3, 64u);
    uint32_t* bin_xor = arena.alloc_zero<uint32_t>(M3, 64u);
    uint8_t*  rhs_sp  = arena.alloc<uint8_t>(M3, 64u);
    uint32_t* q       = arena.alloc<uint32_t>(M3, 64u);
    uint8_t*  solved  = arena.alloc_zero<uint8_t>(alloc_d, 64u);
    if (!choices || !T_sp || !bin_deg || !bin_xor || !rhs_sp || !q || !solved) {
        arena.rewind(mark);
        return false;
    }

    uint32_t td_lo = 0u;
    uint32_t td_hi = 0u;
    for (uint32_t i = 0u; i < d; ++i) {
        V2SignChoices sc = v2_sign_hash_key(y_D[i], kseed);
        if (!use_fine10k) {
            sc.b0 = static_cast<uint16_t>(sc.b0 / 10u);
            sc.b1 = static_cast<uint16_t>(sc.b1 / 10u);
            sc.b2 = static_cast<uint16_t>(sc.b2 / 10u);
        }
        choices[i] = sc;
        td_hi ^= (td_lo & sc.dense32);
        td_lo ^= sc.dense32;

        const uint32_t r0 = sc.b0;
        const uint32_t r1 = M + sc.b1;
        const uint32_t r2 = 2u * M + sc.b2;
        T_sp[r0]++; T_sp[r1]++; T_sp[r2]++;
        bin_deg[r0]++; bin_xor[r0] ^= i;
        bin_deg[r1]++; bin_xor[r1] ^= i;
        bin_deg[r2]++; bin_xor[r2] ^= i;
    }

    auto get_bit = [&](uint32_t bidx) noexcept -> uint8_t {
        return static_cast<uint8_t>((wire_sign[bidx >> 3u] >> (bidx & 7u)) & 1u);
    };

    if (!use_fine10k) {
        for (uint32_t t = 0u; t < 3u; ++t) {
            const uint8_t* base = local_B.c_bins + t * local_B.stride;
            for (uint32_t b = 0u; b < 436u; ++b) {
                const uint32_t idx = t * 436u + b;
                uint8_t cb = 0u;
                if (local_B.has_fine) {
                    uint32_t s = 0u;
                    for (uint32_t k = 0u; k < 10u; ++k) s += base[10u * b + k];
                    cb = static_cast<uint8_t>(s & 3u);
                } else {
                    cb = base[b];
                }
                const uint8_t low_a = static_cast<uint8_t>((cb + T_sp[idx]) & 1u);
                const uint8_t ca = static_cast<uint8_t>(low_a + 2u * get_bit(idx));
                const uint8_t need = static_cast<uint8_t>((T_sp[idx] + 4u - ca + cb) & 3u);
                if ((need & 1u) != 0u) { arena.rewind(mark); return false; }
                rhs_sp[idx] = static_cast<uint8_t>(need >> 1u);
            }
        }
    } else {
        if (!local_B.has_fine) { arena.rewind(mark); return false; }
        uint32_t fine_cursor = 1340u;
        for (uint32_t t = 0u; t < 3u; ++t) {
            const uint8_t* base = local_B.c_bins + t * local_B.stride;
            for (uint32_t b = 0u; b < 436u; ++b) {
                uint32_t sum_low = 0u;
                uint32_t sum_first9 = 0u;
                uint8_t low10[10], cb10[10];
                for (uint32_t k = 0u; k < 10u; ++k) {
                    const uint32_t fidx = t * 4360u + 10u * b + k;
                    cb10[k] = base[10u * b + k];
                    low10[k] = static_cast<uint8_t>((cb10[k] + T_sp[fidx]) & 1u);
                    sum_low += low10[k];
                }
                const uint8_t ca_par = static_cast<uint8_t>(((sum_low & 1u) + 2u * get_bit(t * 436u + b)) & 3u);
                for (uint32_t k = 0u; k < 9u; ++k) {
                    const uint32_t fidx = t * 4360u + 10u * b + k;
                    const uint8_t ca_k = static_cast<uint8_t>(low10[k] + 2u * get_bit(fine_cursor++));
                    sum_first9 += ca_k;
                    const uint8_t need = static_cast<uint8_t>((T_sp[fidx] + 4u - ca_k + cb10[k]) & 3u);
                    if ((need & 1u) != 0u) { arena.rewind(mark); return false; }
                    rhs_sp[fidx] = static_cast<uint8_t>(need >> 1u);
                }
                const uint32_t fidx9 = t * 4360u + 10u * b + 9u;
                const uint8_t ca_9 = static_cast<uint8_t>((ca_par + 40u - (sum_first9 & 3u)) & 3u);
                if ((ca_9 & 1u) != low10[9]) { arena.rewind(mark); return false; }
                const uint8_t need9 = static_cast<uint8_t>((T_sp[fidx9] + 4u - ca_9 + cb10[9]) & 3u);
                if ((need9 & 1u) != 0u) { arena.rewind(mark); return false; }
                rhs_sp[fidx9] = static_cast<uint8_t>(need9 >> 1u);
            }
        }
    }

    uint32_t rhs_dense32 = 0u;
    for (uint32_t db = 0u; db < 32u; ++db) {
        const uint8_t cb = static_cast<uint8_t>(((local_B.d_hi >> db) & 1u) * 2u + ((local_B.d_lo >> db) & 1u));
        const uint8_t td = static_cast<uint8_t>(((td_hi >> db) & 1u) * 2u + ((td_lo >> db) & 1u));
        const uint8_t low_a = static_cast<uint8_t>((cb + td) & 1u);
        const uint8_t ca = static_cast<uint8_t>(low_a + 2u * get_bit(1308u + db));
        const uint8_t need = static_cast<uint8_t>((td + 4u - ca + cb) & 3u);
        if ((need & 1u) != 0u) { arena.rewind(mark); return false; }
        if ((need >> 1u) != 0u) rhs_dense32 |= (1u << db);
    }

    uint32_t qh = 0u, qt = 0u;
    for (uint32_t r = 0u; r < M3; ++r) {
        if (bin_deg[r] == 1u) q[qt++] = r;
    }

    uint32_t n_solved = 0u;
    while (qh < qt) {
        const uint32_t r = q[qh++];
        if (bin_deg[r] != 1u) continue;
        const uint32_t item = bin_xor[r];
        if (solved[item]) continue;
        const uint8_t bit = rhs_sp[r];
        solved[item] = 1u;
        out_is_local[item] = bit;
        ++n_solved;
        if (bit != 0u) rhs_dense32 ^= choices[item].dense32;

        const V2SignChoices& sc = choices[item];
        const uint32_t rs[3] = {sc.b0, M + sc.b1, 2u * M + sc.b2};
        for (unsigned k = 0u; k < 3u; ++k) {
            const uint32_t rk = rs[k];
            bin_deg[rk]--;
            bin_xor[rk] ^= item;
            rhs_sp[rk] ^= bit;
            if (bin_deg[rk] == 1u) q[qt++] = rk;
        }
    }

    if (n_solved < d) {
        const uint32_t rem_cnt = d - n_solved;
        uint32_t* rem_ids  = arena.alloc<uint32_t>(rem_cnt, 64u);
        int32_t* id_to_col = arena.alloc<int32_t>(d, 64u);
        if (!rem_ids || !id_to_col) { arena.rewind(mark); return false; }

        uint32_t cidx = 0u;
        for (uint32_t i = 0u; i < d; ++i) {
            if (!solved[i]) { id_to_col[i] = static_cast<int32_t>(cidx); rem_ids[cidx++] = i; }
            else id_to_col[i] = -1;
        }

        const uint32_t n_words = (rem_cnt + 1u + 63u) >> 6u;
        uint32_t max_rows = 32u;
        for (uint32_t r = 0u; r < M3; ++r) if (bin_deg[r] > 0u) ++max_rows;

        int32_t* row_map = arena.alloc<int32_t>(M3, 64u);
        uint64_t* mat    = arena.alloc_zero<uint64_t>(static_cast<size_t>(max_rows) * n_words, 64u);
        if (!row_map || !mat) { arena.rewind(mark); return false; }

        uint32_t n_rows = 0u;
        for (uint32_t r = 0u; r < M3; ++r) {
            if (bin_deg[r] > 0u) {
                row_map[r] = static_cast<int32_t>(n_rows);
                if (rhs_sp[r] != 0u) {
                    mat[static_cast<size_t>(n_rows) * n_words + (rem_cnt >> 6u)] |= (1ULL << (rem_cnt & 63u));
                }
                ++n_rows;
            } else {
                if (rhs_sp[r] != 0u) { arena.rewind(mark); return false; }
                row_map[r] = -1;
            }
        }
        const uint32_t dense_base = n_rows;
        for (uint32_t db = 0u; db < 32u; ++db) {
            if (((rhs_dense32 >> db) & 1u) != 0u) {
                mat[static_cast<size_t>(dense_base + db) * n_words + (rem_cnt >> 6u)] |= (1ULL << (rem_cnt & 63u));
            }
        }
        n_rows += 32u;

        for (uint32_t c = 0u; c < rem_cnt; ++c) {
            const uint32_t item = rem_ids[c];
            const V2SignChoices& sc = choices[item];
            const uint32_t rs[3] = {sc.b0, M + sc.b1, 2u * M + sc.b2};
            for (unsigned k = 0u; k < 3u; ++k) {
                const int32_t ridx = row_map[rs[k]];
                if (ridx >= 0) {
                    mat[static_cast<size_t>(ridx) * n_words + (c >> 6u)] ^= (1ULL << (c & 63u));
                }
            }
            for (uint32_t db = 0u; db < 32u; ++db) {
                if (((sc.dense32 >> db) & 1u) != 0u) {
                    mat[static_cast<size_t>(dense_base + db) * n_words + (c >> 6u)] ^= (1ULL << (c & 63u));
                }
            }
        }

        uint32_t cur_r = 0u;
        for (uint32_t col = 0u; col < rem_cnt; ++col) {
            const uint32_t cw = col >> 6u;
            const uint64_t cb = 1ULL << (col & 63u);
            int32_t piv = -1;
            for (uint32_t r = cur_r; r < n_rows; ++r) {
                if ((mat[static_cast<size_t>(r) * n_words + cw] & cb) != 0ULL) { piv = static_cast<int32_t>(r); break; }
            }
            if (piv < 0) { arena.rewind(mark); return false; }
            if (static_cast<uint32_t>(piv) != cur_r) {
                for (uint32_t w = 0u; w < n_words; ++w) {
                    const uint64_t t = mat[static_cast<size_t>(cur_r) * n_words + w];
                    mat[static_cast<size_t>(cur_r) * n_words + w] = mat[static_cast<size_t>(piv) * n_words + w];
                    mat[static_cast<size_t>(piv) * n_words + w] = t;
                }
            }
            const uint64_t* prow = mat + static_cast<size_t>(cur_r) * n_words;
            for (uint32_t r = 0u; r < n_rows; ++r) {
                if (r != cur_r && (mat[static_cast<size_t>(r) * n_words + cw] & cb) != 0ULL) {
                    uint64_t* drow = mat + static_cast<size_t>(r) * n_words;
                    for (uint32_t w = cw; w < n_words; ++w) drow[w] ^= prow[w];
                }
            }
            ++cur_r;
        }
        for (uint32_t r = rem_cnt; r < n_rows; ++r) {
            if (((mat[static_cast<size_t>(r) * n_words + (rem_cnt >> 6u)] >> (rem_cnt & 63u)) & 1ULL) != 0ULL) {
                arena.rewind(mark);
                return false;
            }
        }
        for (uint32_t col = 0u; col < rem_cnt; ++col) {
            const uint8_t bit = static_cast<uint8_t>((mat[static_cast<size_t>(col) * n_words + (rem_cnt >> 6u)] >> (rem_cnt & 63u)) & 1ULL);
            out_is_local[rem_ids[col]] = bit;
        }
    } else {
        if (rhs_dense32 != 0u) {
            arena.rewind(mark);
            return false;
        }
        for (uint32_t r = 0u; r < M3; ++r) {
            if (rhs_sp[r] != 0u) {
                arena.rewind(mark);
                return false;
            }
        }
    }

    arena.rewind(mark);
    return true;
}

} // namespace

void V2Slpb8Sketch::clear() noexcept {
    vtc.clear();
    memset(ps24, 0, sizeof(ps24));
    sign_sk.clear();
    if (!mode_10k) {
        if (s1_small) memset(s1_small, 0, 256u * 32u);
        memset(par_small, 0, sizeof(par_small));
        if (band996) memset(band996, 0, 1000u * sizeof(uint64_t));
        memset(heavy24, 0, sizeof(heavy24));
        memset(cube, 0, sizeof(cube));
    } else {
        if (s1_10k) memset(s1_10k, 0, 16u * 256u * 16u);
        if (par_10k) memset(par_10k, 0, 16u * 4u * sizeof(uint64_t));
        if (band10k) memset(band10k, 0, 8u * 1400u * sizeof(uint64_t));
        if (heavy10k) memset(heavy10k, 0, 8u * 24u * sizeof(uint64_t));
        if (cube10k) memset(cube10k, 0, 8u * 24u * sizeof(uint64_t));
    }
}

void V2Slpb8Sketch::merge_from(const V2Slpb8Sketch& o) noexcept {
    vtc.merge_add(o.vtc);
    for (unsigned i = 0u; i < 24u; ++i) ps24[i] ^= o.ps24[i];
    sign_sk.merge_from(o.sign_sk);
    if (!mode_10k) {
        for (unsigned u = 0u; u < 256u; ++u) {
            for (unsigned j = 0u; j < 32u; ++j) s1_small[u][j] ^= o.s1_small[u][j];
        }
        for (unsigned i = 0u; i < 4u; ++i) par_small[i] ^= o.par_small[i];
        for (unsigned i = 0u; i < 1000u; ++i) band996[i] ^= o.band996[i];
        for (unsigned i = 0u; i < 24u; ++i) heavy24[i] ^= o.heavy24[i];
        for (unsigned i = 0u; i < 24u; ++i) cube[i] ^= o.cube[i];
    } else {
        for (unsigned g = 0u; g < 16u; ++g) {
            for (unsigned u = 0u; u < 256u; ++u) {
                for (unsigned j = 0u; j < 16u; ++j) s1_10k[g][u][j] ^= o.s1_10k[g][u][j];
            }
            for (unsigned i = 0u; i < 4u; ++i) par_10k[g][i] ^= o.par_10k[g][i];
        }
        for (unsigned e = 0u; e < 8u; ++e) {
            for (unsigned i = 0u; i < 1400u; ++i) band10k[e][i] ^= o.band10k[e][i];
            for (unsigned i = 0u; i < 24u; ++i) heavy10k[e][i] ^= o.heavy10k[e][i];
            for (unsigned i = 0u; i < 24u; ++i) cube10k[e][i] ^= o.cube10k[e][i];
        }
    }
}

OCELOT_NOINLINE void ocelot_v2_slpb8_ingest_y_batch(
    const OcelotKernelTable* kt,
    uint64_t kseed,
    const uint64_t* y_vals,
    size_t count,
    V2Slpb8Sketch& sk) noexcept
{
    if (!kt || !y_vals || count == 0u) return;

    /* 1. Hardware SIMD PinSketch-24 odd power sums via Slot 6 (GF(2^64) 0x1B) */
    uint64_t ps32[32] = {};
    kt->gf64_pinsketch_accum_d32(y_vals, count, ps32);
    for (unsigned r = 0u; r < 24u; ++r) sk.ps24[r] ^= ps32[r];

    /* 2. Stage-1/2 + batched 3-way 24b x 24b Karatsuba GF(2^48) (0x2D) cubes via Slot 3 */
    static constexpr size_t kBlk = 32u;
    uint64_t x_arr[kBlk], l_arr[kBlk], x2_arr[kBlk], u_arr[kBlk];
    uint8_t  e_arr[kBlk];

    for (size_t base = 0u; base < count; base += kBlk) {
        const size_t n = (count - base < kBlk) ? (count - base) : kBlk;
        for (size_t i = 0u; i < n; ++i) {
            const uint64_t yv = y_vals[base + i];
            sk.sign_sk.add_y(yv, kseed);
            const uint32_t L16 = static_cast<uint32_t>(yv >> 48u);
            const uint32_t u8  = L16 >> 8u;
            const uint32_t z8  = L16 & 255u;

            if (!sk.mode_10k) {
                const uint64_t xval = yv & kV2Gf48Mask;
                x_arr[i] = xval;
                l_arr[i] = static_cast<uint64_t>(L16) + 1ULL;
                e_arr[i] = 0u;

                for (unsigned r = 0u; r < 18u; ++r) sk.s1_small[u8][r] ^= kV2Gf256.z8_odd_pow[z8][r];
                sk.par_small[u8 >> 6u] ^= (1ULL << (u8 & 63u));

                const uint32_t q = L16 / 996u;
                const uint32_t s = L16 % 996u;
                for (unsigned k = 0u; k < 11u; ++k) {
                    uint32_t r = s + kV2Slpb8Stencils.stencils[q][k];
                    if (r >= 996u) r -= 996u;
                    sk.band996[r] ^= xval;
                }
                const uint64_t w0 = v2_slpb8_heavy_w0(L16);
                const uint64_t xw = v2_mul_gf4_w_x48(xval);
                for (unsigned r = 0u; r < 18u; ++r) {
                    const uint8_t c2 = static_cast<uint8_t>((w0 >> (2u * r)) & 3ULL);
                    if (c2 & 1u) sk.heavy24[r] ^= xval;
                    if (c2 & 2u) sk.heavy24[r] ^= xw;
                }
            } else {
                const uint32_t g4 = static_cast<uint32_t>((yv >> 44u) & 15ULL);
                const uint32_t e  = g4 >> 1u;
                const uint32_t b1 = g4 & 1u;
                const uint64_t xval = yv & kV2Gf44Mask;
                x_arr[i] = xval;
                l_arr[i] = static_cast<uint64_t>((L16 << 1u) | b1) + 1ULL;
                e_arr[i] = static_cast<uint8_t>(e);

                for (unsigned r = 0u; r < 16u; ++r) sk.s1_10k[g4][u8][r] ^= kV2Gf256.z8_odd_pow[z8][r];
                sk.par_10k[g4][u8 >> 6u] ^= (1ULL << (u8 & 63u));

                const uint32_t q = L16 / 698u;
                const uint32_t s = L16 % 698u;
                const uint32_t base_r = ((kV2Slpb8Stencils.rot16[q] + b1) & 1u) * 698u + s;
                for (unsigned k = 0u; k < 11u; ++k) {
                    uint32_t r = base_r + kV2Slpb8Stencils.stencils[q][k];
                    if (r >= 1396u) r -= 1396u;
                    sk.band10k[e][r] ^= xval;
                }
                const uint32_t hidx = (L16 + (b1 << 15u)) & 65535u;
                const uint64_t w0 = v2_slpb8_heavy_w0(hidx);
                const uint64_t xw = v2_mul_gf4_w_x48(xval);
                for (unsigned r = 0u; r < 18u; ++r) {
                    const uint8_t c2 = static_cast<uint8_t>((w0 >> (2u * r)) & 3ULL);
                    if (c2 & 1u) sk.heavy10k[e][r] ^= xval;
                    if (c2 & 2u) sk.heavy10k[e][r] ^= xw;
                }
            }
        }

        for (size_t i = 0u; i < n; ++i) x2_arr[i] = v2_gf48_sqr(x_arr[i]);
        v2_gf48_mul_batch_hw(kt, x2_arr, x_arr, u_arr, n);
        for (unsigned j = 0u; j < 24u; ++j) {
            if (!sk.mode_10k) {
                for (size_t i = 0u; i < n; ++i) sk.cube[j] ^= u_arr[i];
            } else {
                for (size_t i = 0u; i < n; ++i) sk.cube10k[e_arr[i]][j] ^= u_arr[i];
            }
            if (j + 1u < 24u) {
                v2_gf48_mul_short18_batch_hw(kt, u_arr, l_arr, u_arr, n);
            }
        }
    }
}

/* ==========================================================================
 * 3. SLPB-8 Stage-2 GF(2)/GF(4) Subspace-MUSIC Band Solver (Slot 13),
 *    Stage-3 GF(2^48) (0x2D) Cubic Splitter & PinSketch-24 Residual Healer
 * ========================================================================== */

namespace {

static size_t v2_slpb8_pack_bits_u64(
    uint8_t* dst,
    const uint64_t* vals,
    uint32_t count,
    uint32_t bits) noexcept
{
    const size_t tot_bytes = (static_cast<size_t>(count) * static_cast<size_t>(bits) + 7u) >> 3u;
    if (tot_bytes == 0u) return 0u;
    memset(dst, 0, tot_bytes);
    const uint64_t mask = (bits == 64u) ? ~0ULL : ((1ULL << bits) - 1ULL);
    size_t bit_pos = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        const uint64_t v = vals[i] & mask;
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

static size_t v2_slpb8_unpack_bits_u64(
    const uint8_t* src,
    uint64_t* dst,
    uint32_t count,
    uint32_t bits) noexcept
{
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

static inline uint64_t v2_slpb8_label_heavy_w0(uint32_t lbl, bool is_10k_eighth) noexcept {
    if (!is_10k_eighth) {
        return v2_slpb8_heavy_w0(lbl & 65535u);
    }
    const uint32_t L16 = (lbl >> 1u) & 65535u;
    const uint32_t b1  = lbl & 1u;
    const uint32_t hidx = (L16 + (b1 << 15u)) & 65535u;
    return v2_slpb8_heavy_w0(hidx);
}

static inline void v2_slpb8_label_band_taps(
    uint32_t lbl,
    uint32_t R,
    bool is_10k_eighth,
    uint32_t out_rows[11]) noexcept
{
    if (!is_10k_eighth) {
        const uint32_t L16 = lbl & 65535u;
        const uint32_t q = L16 / 996u;
        const uint32_t s = L16 % 996u;
        for (unsigned k = 0u; k < 11u; ++k) {
            uint32_t rf = s + kV2Slpb8Stencils.stencils[q][k];
            if (rf >= 996u) rf -= 996u;
            out_rows[k] = (R == 996u) ? rf : (rf % R);
        }
    } else {
        const uint32_t L16 = (lbl >> 1u) & 65535u;
        const uint32_t b1  = lbl & 1u;
        const uint32_t q = L16 / 698u;
        const uint32_t s = L16 % 698u;
        const uint32_t base_r = ((kV2Slpb8Stencils.rot16[q] + b1) & 1u) * 698u + s;
        for (unsigned k = 0u; k < 11u; ++k) {
            uint32_t rf = base_r + kV2Slpb8Stencils.stencils[q][k];
            if (rf >= 1396u) rf -= 1396u;
            out_rows[k] = (R == 1396u) ? rf : (rf % R);
        }
    }
}

struct V2Gf4NullRow {
    uint64_t b_p0[22];
    uint64_t b_p1[22];
    uint8_t  h_c[18];
    uint64_t rhs;
};

static inline void v2_gf4_nullrow_axpy(
    V2Gf4NullRow& dst,
    const V2Gf4NullRow& src,
    uint8_t c,
    uint32_t r_words,
    uint32_t H) noexcept
{
    c &= 3u;
    if (c == 0u) return;
    if (c == 1u) {
        for (uint32_t w = 0u; w < r_words; ++w) {
            dst.b_p0[w] ^= src.b_p0[w];
            dst.b_p1[w] ^= src.b_p1[w];
        }
    } else if (c == 2u) {
        for (uint32_t w = 0u; w < r_words; ++w) {
            const uint64_t s0 = src.b_p0[w];
            const uint64_t s1 = src.b_p1[w];
            dst.b_p0[w] ^= s1;
            dst.b_p1[w] ^= (s0 ^ s1);
        }
    } else {
        for (uint32_t w = 0u; w < r_words; ++w) {
            const uint64_t s0 = src.b_p0[w];
            const uint64_t s1 = src.b_p1[w];
            dst.b_p0[w] ^= (s0 ^ s1);
            dst.b_p1[w] ^= s0;
        }
    }
    for (uint32_t h = 0u; h < H; ++h) {
        dst.h_c[h] ^= v2_gf4_mul(src.h_c[h], c);
    }
    dst.rhs ^= v2_mul_gf4_x48(src.rhs, c);
}

static inline void v2_gf4_nullrow_scale(
    V2Gf4NullRow& row,
    uint8_t c,
    uint32_t r_words,
    uint32_t H) noexcept
{
    c &= 3u;
    if (c == 1u) return;
    if (c == 2u) {
        for (uint32_t w = 0u; w < r_words; ++w) {
            const uint64_t s0 = row.b_p0[w];
            const uint64_t s1 = row.b_p1[w];
            row.b_p0[w] = s1;
            row.b_p1[w] = s0 ^ s1;
        }
    } else if (c == 3u) {
        for (uint32_t w = 0u; w < r_words; ++w) {
            const uint64_t s0 = row.b_p0[w];
            const uint64_t s1 = row.b_p1[w];
            row.b_p0[w] = s0 ^ s1;
            row.b_p1[w] = s0;
        }
    } else {
        memset(row.b_p0, 0, sizeof(row.b_p0));
        memset(row.b_p1, 0, sizeof(row.b_p1));
    }
    for (uint32_t h = 0u; h < H; ++h) row.h_c[h] = v2_gf4_mul(row.h_c[h], c);
    row.rhs = v2_mul_gf4_x48(row.rhs, c);
}

static inline uint8_t v2_gf4_eval_nullrow_on_label(
    const V2Gf4NullRow& nr,
    const uint32_t taps[11],
    uint64_t w0,
    uint32_t H) noexcept
{
    uint8_t acc = 0u;
    for (unsigned k = 0u; k < 11u; ++k) {
        const uint32_t r = taps[k];
        const uint32_t rw = r >> 6u;
        const uint32_t rb = r & 63u;
        const uint8_t b0 = static_cast<uint8_t>((nr.b_p0[rw] >> rb) & 1ULL);
        const uint8_t b1 = static_cast<uint8_t>((nr.b_p1[rw] >> rb) & 1ULL);
        acc ^= static_cast<uint8_t>(b0 | (b1 << 1u));
    }
    for (uint32_t h = 0u; h < H; ++h) {
        const uint8_t ch = static_cast<uint8_t>((w0 >> (2u * h)) & 3ULL);
        acc ^= v2_gf4_mul(nr.h_c[h], ch);
    }
    return acc;
}

static bool v2_slpb8_reduce_columns_gf4(
    const uint64_t* Y_band,
    uint32_t R,
    const uint64_t* H_obs,
    uint32_t H,
    bool is_10k_eighth,
    const uint32_t* cols,
    uint32_t n_cols,
    uint64_t* X_out,
    bool& out_zero_residual,
    bool& out_full_rank,
    V2Gf4NullRow* opt_null_rows,
    uint32_t max_null_rows,
    uint32_t& out_n_null,
    V2BumpArena& arena) noexcept
{
    out_zero_residual = false;
    out_full_rank = false;
    out_n_null = 0u;

    const uint32_t r_words = (R + 63u) >> 6u;
    const uint32_t c_words = (n_cols > 0u) ? ((n_cols + 63u) >> 6u) : 1u;
    const size_t mark = arena.mark();

    uint64_t* b_mat  = arena.alloc_zero<uint64_t>(static_cast<size_t>(R) * c_words, 64u);
    uint64_t* b_orig = opt_null_rows ? arena.alloc_zero<uint64_t>(static_cast<size_t>(R) * r_words, 64u) : nullptr;
    uint64_t* b_rhs  = arena.alloc<uint64_t>(R, 64u);
    uint32_t* piv_col_of_row = arena.alloc<uint32_t>(R + 1u, 16u);
    uint32_t* free_cols      = arena.alloc<uint32_t>(n_cols + 1u, 16u);
    if (!b_mat || (opt_null_rows && !b_orig) || !b_rhs || !piv_col_of_row || !free_cols) {
        arena.rewind(mark);
        return false;
    }

    const uint64_t x_mask = is_10k_eighth ? kV2Gf44Mask : kV2Gf48Mask;
    for (uint32_t r = 0u; r < R; ++r) {
        b_rhs[r] = Y_band[r] & x_mask;
        if (b_orig) b_orig[static_cast<size_t>(r) * r_words + (r >> 6u)] = (1ULL << (r & 63u));
    }

    for (uint32_t c = 0u; c < n_cols; ++c) {
        uint32_t taps[11];
        v2_slpb8_label_band_taps(cols[c], R, is_10k_eighth, taps);
        const uint32_t cw = c >> 6u;
        const uint64_t cb = 1ULL << (c & 63u);
        for (unsigned k = 0u; k < 11u; ++k) {
            b_mat[static_cast<size_t>(taps[k]) * c_words + cw] ^= cb;
        }
    }

    uint32_t r_B = 0u;
    uint32_t n_free = 0u;
    for (uint32_t c = 0u; c < n_cols; ++c) {
        const uint32_t cw = c >> 6u;
        const uint64_t cb = 1ULL << (c & 63u);
        int32_t piv = -1;
        for (uint32_t r = r_B; r < R; ++r) {
            if ((b_mat[static_cast<size_t>(r) * c_words + cw] & cb) != 0ULL) {
                piv = static_cast<int32_t>(r);
                break;
            }
        }
        if (piv < 0) {
            free_cols[n_free++] = c;
            continue;
        }
        if (static_cast<uint32_t>(piv) != r_B) {
            uint64_t* rp = b_mat + static_cast<size_t>(piv) * c_words;
            uint64_t* rc = b_mat + static_cast<size_t>(r_B) * c_words;
            for (uint32_t w = cw; w < c_words; ++w) {
                const uint64_t t = rp[w]; rp[w] = rc[w]; rc[w] = t;
            }
            if (b_orig) {
                uint64_t* op = b_orig + static_cast<size_t>(piv) * r_words;
                uint64_t* oc = b_orig + static_cast<size_t>(r_B) * r_words;
                for (uint32_t w = 0u; w < r_words; ++w) {
                    const uint64_t t = op[w]; op[w] = oc[w]; oc[w] = t;
                }
            }
            const uint64_t tr = b_rhs[piv]; b_rhs[piv] = b_rhs[r_B]; b_rhs[r_B] = tr;
        }

        const uint64_t* prow = b_mat + static_cast<size_t>(r_B) * c_words;
        const uint64_t* porig = b_orig ? (b_orig + static_cast<size_t>(r_B) * r_words) : nullptr;
        const uint64_t prhs = b_rhs[r_B];
        for (uint32_t r = 0u; r < R; ++r) {
            if (r != r_B && (b_mat[static_cast<size_t>(r) * c_words + cw] & cb) != 0ULL) {
                uint64_t* drow = b_mat + static_cast<size_t>(r) * c_words;
                for (uint32_t w = cw; w < c_words; ++w) drow[w] ^= prow[w];
                if (b_orig) {
                    uint64_t* dorig = b_orig + static_cast<size_t>(r) * r_words;
                    for (uint32_t w = 0u; w < r_words; ++w) dorig[w] ^= porig[w];
                }
                b_rhs[r] ^= prhs;
            }
        }
        piv_col_of_row[r_B] = c;
        ++r_B;
    }

    const uint32_t f_stride = (n_free > 0u) ? n_free : 1u;
    uint8_t* h_mat = arena.alloc_zero<uint8_t>(static_cast<size_t>(H) * f_stride, 16u);
    V2Gf4NullRow* h_rows = arena.alloc_zero<V2Gf4NullRow>(H + 1u, 16u);
    uint32_t* h_piv_fi = arena.alloc<uint32_t>(H + 1u, 16u);
    if (!h_mat || !h_rows || !h_piv_fi) {
        arena.rewind(mark);
        return false;
    }

    for (uint32_t h = 0u; h < H; ++h) {
        h_rows[h].h_c[h] = 1u;
        h_rows[h].rhs = H_obs[h] & x_mask;
    }

    for (uint32_t fi = 0u; fi < n_free; ++fi) {
        const uint64_t w0 = v2_slpb8_label_heavy_w0(cols[free_cols[fi]], is_10k_eighth);
        for (uint32_t h = 0u; h < H; ++h) {
            h_mat[static_cast<size_t>(h) * f_stride + fi] = static_cast<uint8_t>((w0 >> (2u * h)) & 3ULL);
        }
    }

    for (uint32_t p = 0u; p < r_B; ++p) {
        const uint32_t cp = piv_col_of_row[p];
        const uint64_t w0 = v2_slpb8_label_heavy_w0(cols[cp], is_10k_eighth);
        const uint64_t* prow = b_mat + static_cast<size_t>(p) * c_words;
        const uint64_t* porig = b_orig ? (b_orig + static_cast<size_t>(p) * r_words) : nullptr;
        const uint64_t prhs = b_rhs[p];

        for (uint32_t h = 0u; h < H; ++h) {
            const uint8_t coef = static_cast<uint8_t>((w0 >> (2u * h)) & 3ULL);
            if (coef == 0u) continue;
            uint8_t* hm = h_mat + static_cast<size_t>(h) * f_stride;
            for (uint32_t fi = 0u; fi < n_free; ++fi) {
                const uint32_t fc = free_cols[fi];
                if ((prow[fc >> 6u] >> (fc & 63u)) & 1ULL) {
                    hm[fi] ^= coef;
                }
            }
            h_rows[h].rhs ^= v2_mul_gf4_x48(prhs, coef);
            if (porig) {
                if (coef & 1u) {
                    for (uint32_t w = 0u; w < r_words; ++w) h_rows[h].b_p0[w] ^= porig[w];
                }
                if (coef & 2u) {
                    for (uint32_t w = 0u; w < r_words; ++w) h_rows[h].b_p1[w] ^= porig[w];
                }
            }
        }
    }

    uint32_t r_H = 0u;
    for (uint32_t fi = 0u; fi < n_free && r_H < H; ++fi) {
        int32_t piv = -1;
        for (uint32_t h = r_H; h < H; ++h) {
            if (h_mat[static_cast<size_t>(h) * f_stride + fi] != 0u) {
                piv = static_cast<int32_t>(h);
                break;
            }
        }
        if (piv < 0) continue;
        if (static_cast<uint32_t>(piv) != r_H) {
            for (uint32_t f2 = fi; f2 < n_free; ++f2) {
                const uint8_t t = h_mat[static_cast<size_t>(piv) * f_stride + f2];
                h_mat[static_cast<size_t>(piv) * f_stride + f2] = h_mat[static_cast<size_t>(r_H) * f_stride + f2];
                h_mat[static_cast<size_t>(r_H) * f_stride + f2] = t;
            }
            const V2Gf4NullRow tr = h_rows[piv];
            h_rows[piv] = h_rows[r_H];
            h_rows[r_H] = tr;
        }
        const uint8_t invp = v2_gf4_inv(h_mat[static_cast<size_t>(r_H) * f_stride + fi]);
        for (uint32_t f2 = fi; f2 < n_free; ++f2) {
            h_mat[static_cast<size_t>(r_H) * f_stride + f2] =
                v2_gf4_mul(h_mat[static_cast<size_t>(r_H) * f_stride + f2], invp);
        }
        v2_gf4_nullrow_scale(h_rows[r_H], invp, r_words, H);

        for (uint32_t h = 0u; h < H; ++h) {
            const uint8_t factor = h_mat[static_cast<size_t>(h) * f_stride + fi];
            if (h != r_H && factor != 0u) {
                for (uint32_t f2 = fi; f2 < n_free; ++f2) {
                    h_mat[static_cast<size_t>(h) * f_stride + f2] ^=
                        v2_gf4_mul(factor, h_mat[static_cast<size_t>(r_H) * f_stride + f2]);
                }
                v2_gf4_nullrow_axpy(h_rows[h], h_rows[r_H], factor, r_words, H);
            }
        }
        h_piv_fi[r_H] = fi;
        ++r_H;
    }

    uint64_t resid_or = 0ULL;
    for (uint32_t r = r_B; r < R; ++r) resid_or |= b_rhs[r];
    for (uint32_t h = r_H; h < H; ++h) resid_or |= h_rows[h].rhs;

    out_zero_residual = (resid_or == 0ULL);
    out_full_rank = (r_H == n_free);

    if (out_zero_residual && out_full_rank && X_out) {
        for (uint32_t ph = 0u; ph < r_H; ++ph) {
            const uint32_t fi = h_piv_fi[ph];
            X_out[free_cols[fi]] = h_rows[ph].rhs & x_mask;
        }
        for (uint32_t p = 0u; p < r_B; ++p) {
            uint64_t xv = b_rhs[p];
            const uint64_t* prow = b_mat + static_cast<size_t>(p) * c_words;
            for (uint32_t fi = 0u; fi < n_free; ++fi) {
                const uint32_t fc = free_cols[fi];
                if ((prow[fc >> 6u] >> (fc & 63u)) & 1ULL) {
                    xv ^= X_out[fc];
                }
            }
            X_out[piv_col_of_row[p]] = xv & x_mask;
        }
    }

    if (opt_null_rows) {
        uint32_t nn = 0u;
        for (uint32_t r = r_B; r < R && nn < max_null_rows; ++r) {
            V2Gf4NullRow& dst = opt_null_rows[nn++];
            memset(&dst, 0, sizeof(dst));
            memcpy(dst.b_p0, b_orig + static_cast<size_t>(r) * r_words, r_words * sizeof(uint64_t));
            dst.rhs = b_rhs[r];
        }
        for (uint32_t h = r_H; h < H && nn < max_null_rows; ++h) {
            opt_null_rows[nn++] = h_rows[h];
        }
        out_n_null = nn;
    }

    arena.rewind(mark);
    return true;
}

} // namespace

OCELOT_NOINLINE bool ocelot_v2_slpb8_solve_band_gf4(
    const OcelotKernelTable* kt,
    const uint64_t* Y_band,
    uint32_t R,
    const uint64_t* H_obs,
    uint32_t H,
    bool is_10k_eighth,
    const uint32_t* odd_L,
    uint32_t n_odd,
    uint64_t* X_odd_out,
    uint32_t* hid_L_out,
    uint64_t* X_hid_out,
    uint32_t& n_hid_out,
    V2BumpArena& arena) noexcept
{
    n_hid_out = 0u;
    const uint32_t R_full = is_10k_eighth ? 1396u : 996u;
    if (!kt || !Y_band || !H_obs || R < 32u || R > R_full || H == 0u || H > 18u) return false;
    if (n_odd > 0u && (!odd_L || !X_odd_out)) return false;

    const size_t mark = arena.mark();
    const uint32_t max_null = (R + H) + 2u;
    V2Gf4NullRow* null_rows = arena.alloc<V2Gf4NullRow>(max_null, 64u);
    if (!null_rows) return false;

    bool zero_resid = false;
    bool full_rank = false;
    uint32_t n_null = 0u;
    if (!v2_slpb8_reduce_columns_gf4(Y_band, R, H_obs, H, is_10k_eighth, odd_L, n_odd,
                                     X_odd_out, zero_resid, full_rank,
                                     null_rows, max_null, n_null, arena)) {
        arena.rewind(mark);
        return false;
    }

    if (zero_resid) {
        arena.rewind(mark);
        return full_rank;
    }

    if (!hid_L_out || !X_hid_out || n_null == 0u) {
        arena.rewind(mark);
        return false;
    }

    const uint32_t P = is_10k_eighth ? 22u : 24u;
    const uint32_t r_words = (R + 63u) >> 6u;
    uint32_t r_Z = 0u;
    for (uint32_t pj = 0u; pj < P && r_Z < n_null; ++pj) {
        int32_t piv = -1;
        for (uint32_t t = r_Z; t < n_null; ++t) {
            const uint8_t cj = static_cast<uint8_t>((null_rows[t].rhs >> (2u * pj)) & 3ULL);
            if (cj != 0u) { piv = static_cast<int32_t>(t); break; }
        }
        if (piv < 0) continue;
        if (static_cast<uint32_t>(piv) != r_Z) {
            const V2Gf4NullRow tr = null_rows[piv];
            null_rows[piv] = null_rows[r_Z];
            null_rows[r_Z] = tr;
        }
        const uint8_t cp = static_cast<uint8_t>((null_rows[r_Z].rhs >> (2u * pj)) & 3ULL);
        v2_gf4_nullrow_scale(null_rows[r_Z], v2_gf4_inv(cp), r_words, H);
        for (uint32_t t = 0u; t < n_null; ++t) {
            if (t == r_Z) continue;
            const uint8_t factor = static_cast<uint8_t>((null_rows[t].rhs >> (2u * pj)) & 3ULL);
            if (factor != 0u) {
                v2_gf4_nullrow_axpy(null_rows[t], null_rows[r_Z], factor, r_words, H);
            }
        }
        ++r_Z;
    }

    if (n_null <= r_Z + 3u) {
        arena.rewind(mark);
        return false;
    }
    const uint32_t K_orth = n_null - r_Z;

    uint32_t placed_heavy = 0u;
    for (uint32_t t = n_null; t > r_Z && placed_heavy < 4u; --t) {
        const uint32_t idx = t - 1u;
        uint8_t hor = 0u;
        for (uint32_t h = 0u; h < H; ++h) hor |= null_rows[idx].h_c[h];
        if (hor != 0u) {
            const uint32_t dst_idx = r_Z + placed_heavy;
            if (idx != dst_idx) {
                const V2Gf4NullRow tmp = null_rows[dst_idx];
                null_rows[dst_idx] = null_rows[idx];
                null_rows[idx] = tmp;
            }
            ++placed_heavy;
        }
    }

    const uint32_t n_scan = (K_orth < 4u) ? K_orth : 4u;
    uint8_t* w8_band = arena.alloc_zero<uint8_t>(R, 64u);
    uint8_t* w8_full = arena.alloc_zero<uint8_t>(R_full + 160u, 64u);
    uint8_t* h_planes_buf = arena.alloc_zero<uint8_t>(5u * 1024u, 64u);
    uint16_t* hit_offs = arena.alloc<uint16_t>(1024u, 64u);
    const uint32_t bm_words = is_10k_eighth ? 2048u : 1024u;
    uint64_t* odd_bm = arena.alloc_zero<uint64_t>(bm_words, 64u);
    uint32_t* cand_hid = arena.alloc<uint32_t>(128u, 16u);
    if (!w8_band || !w8_full || !h_planes_buf || !hit_offs || !odd_bm || !cand_hid) {
        arena.rewind(mark);
        return false;
    }

    for (uint32_t i = 0u; i < n_odd; ++i) {
        const uint32_t lbl = odd_L[i];
        if ((lbl >> 6u) < bm_words) odd_bm[lbl >> 6u] |= (1ULL << (lbl & 63u));
    }

    uint64_t aff_mat8x8[5] = {};
    for (uint32_t k = 0u; k < n_scan; ++k) {
        const V2Gf4NullRow& nr = null_rows[r_Z + k];
        for (uint32_t r = 0u; r < R; ++r) {
            const uint32_t rw = r >> 6u;
            const uint32_t rb = r & 63u;
            const uint8_t b0 = static_cast<uint8_t>((nr.b_p0[rw] >> rb) & 1ULL);
            const uint8_t b1 = static_cast<uint8_t>((nr.b_p1[rw] >> rb) & 1ULL);
            w8_band[r] |= static_cast<uint8_t>((b0 | (b1 << 1u)) << (2u * k));
        }
        const uint32_t out_b0 = 2u * k + 0u;
        const uint32_t out_b1 = 2u * k + 1u;
        for (uint32_t h = 0u; h < H; ++h) {
            const uint8_t v = nr.h_c[h] & 3u;
            if (v == 0u) continue;
            const uint32_t p = h >> 2u;
            const uint32_t in_b0 = 2u * (h & 3u) + 0u;
            const uint32_t in_b1 = 2u * (h & 3u) + 1u;
            const uint64_t v0 = v & 1u;
            const uint64_t v1 = (v >> 1u) & 1u;
            const uint64_t v01 = v0 ^ v1;
            aff_mat8x8[p] |= (v0  << (8u * (7u - out_b0) + in_b0));
            aff_mat8x8[p] |= (v1  << (8u * (7u - out_b0) + in_b1));
            aff_mat8x8[p] |= (v1  << (8u * (7u - out_b1) + in_b0));
            aff_mat8x8[p] |= (v01 << (8u * (7u - out_b1) + in_b1));
        }
    }

    for (uint32_t rf = 0u; rf < R_full; ++rf) {
        w8_full[rf] = (R == R_full) ? w8_band[rf] : w8_band[rf % R];
    }
    for (uint32_t i = 0u; i < 140u; ++i) w8_full[R_full + i] = w8_full[i];

    uint8_t* h_planes[5] = {
        h_planes_buf + 0u * 1024u,
        h_planes_buf + 1u * 1024u,
        h_planes_buf + 2u * 1024u,
        h_planes_buf + 3u * 1024u,
        h_planes_buf + 4u * 1024u
    };
    const uint8_t* h_ptrs[5] = {h_planes[0], h_planes[1], h_planes[2], h_planes[3], h_planes[4]};

    uint32_t n_cand = 0u;
    if (!is_10k_eighth) {
        for (uint32_t q = 0u; q < 66u; ++q) {
            const uint32_t l_base = q * 996u;
            const uint32_t cnt = (65536u - l_base < 996u) ? (65536u - l_base) : 996u;
            for (uint32_t s = 0u; s < cnt; ++s) {
                const uint64_t w0 = v2_slpb8_heavy_w0(l_base + s);
                h_planes[0][s] = static_cast<uint8_t>(w0 & 0xFFULL);
                h_planes[1][s] = static_cast<uint8_t>((w0 >> 8u) & 0xFFULL);
                h_planes[2][s] = static_cast<uint8_t>((w0 >> 16u) & 0xFFULL);
                h_planes[3][s] = static_cast<uint8_t>((w0 >> 24u) & 0xFFULL);
                h_planes[4][s] = static_cast<uint8_t>((w0 >> 32u) & 0x0FULL);
            }
            const uint32_t nh = kt->v2_gf4_nullspace_scan(
                w8_full, kV2Slpb8Stencils.stencils[q], h_ptrs, aff_mat8x8, cnt, hit_offs, 1024u);
            for (uint32_t hi = 0u; hi < nh; ++hi) {
                const uint32_t lbl = l_base + hit_offs[hi];
                if ((odd_bm[lbl >> 6u] >> (lbl & 63u)) & 1ULL) continue;
                uint32_t taps[11];
                v2_slpb8_label_band_taps(lbl, R, false, taps);
                const uint64_t w0 = v2_slpb8_heavy_w0(lbl);
                bool ok = true;
                for (uint32_t t = r_Z + n_scan; t < n_null; ++t) {
                    if (v2_gf4_eval_nullrow_on_label(null_rows[t], taps, w0, H) != 0u) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    if (n_cand >= 64u) { arena.rewind(mark); return false; }
                    cand_hid[n_cand++] = lbl;
                }
            }
        }
    } else {
        for (uint32_t q = 0u; q < 94u; ++q) {
            const uint32_t l_base = q * 698u;
            const uint32_t cnt = (65536u - l_base < 698u) ? (65536u - l_base) : 698u;
            for (uint32_t b1 = 0u; b1 < 2u; ++b1) {
                for (uint32_t s = 0u; s < cnt; ++s) {
                    const uint32_t hidx = (l_base + s + (b1 << 15u)) & 65535u;
                    const uint64_t w0 = v2_slpb8_heavy_w0(hidx);
                    h_planes[0][s] = static_cast<uint8_t>(w0 & 0xFFULL);
                    h_planes[1][s] = static_cast<uint8_t>((w0 >> 8u) & 0xFFULL);
                    h_planes[2][s] = static_cast<uint8_t>((w0 >> 16u) & 0xFFULL);
                    h_planes[3][s] = static_cast<uint8_t>((w0 >> 24u) & 0xFFULL);
                    h_planes[4][s] = static_cast<uint8_t>((w0 >> 32u) & 0x0FULL);
                }
                const uint32_t base_0 = ((kV2Slpb8Stencils.rot16[q] + b1) & 1u) * 698u;
                const uint32_t nh = kt->v2_gf4_nullspace_scan(
                    w8_full + base_0, kV2Slpb8Stencils.stencils[q], h_ptrs, aff_mat8x8, cnt, hit_offs, 1024u);
                for (uint32_t hi = 0u; hi < nh; ++hi) {
                    const uint32_t lbl = ((l_base + hit_offs[hi]) << 1u) | b1;
                    if ((odd_bm[lbl >> 6u] >> (lbl & 63u)) & 1ULL) continue;
                    uint32_t taps[11];
                    v2_slpb8_label_band_taps(lbl, R, true, taps);
                    const uint64_t w0 = v2_slpb8_label_heavy_w0(lbl, true);
                    bool ok = true;
                    for (uint32_t t = r_Z + n_scan; t < n_null; ++t) {
                        if (v2_gf4_eval_nullrow_on_label(null_rows[t], taps, w0, H) != 0u) {
                            ok = false;
                            break;
                        }
                    }
                    if (ok) {
                        if (n_cand >= 64u) { arena.rewind(mark); return false; }
                        cand_hid[n_cand++] = lbl;
                    }
                }
            }
        }
    }

    if (n_cand == 0u) {
        arena.rewind(mark);
        return false;
    }

    const uint32_t n_tot = n_odd + n_cand;
    uint32_t* all_cols = arena.alloc<uint32_t>(n_tot, 16u);
    uint64_t* all_X    = arena.alloc_zero<uint64_t>(n_tot, 16u);
    if (!all_cols || !all_X) {
        arena.rewind(mark);
        return false;
    }
    if (n_odd > 0u) memcpy(all_cols, odd_L, static_cast<size_t>(n_odd) * sizeof(uint32_t));
    memcpy(all_cols + n_odd, cand_hid, static_cast<size_t>(n_cand) * sizeof(uint32_t));

    bool zr2 = false, fr2 = false;
    uint32_t nn2 = 0u;
    if (!v2_slpb8_reduce_columns_gf4(Y_band, R, H_obs, H, is_10k_eighth, all_cols, n_tot,
                                     all_X, zr2, fr2, nullptr, 0u, nn2, arena) ||
        !zr2 || !fr2) {
        arena.rewind(mark);
        return false;
    }

    if (n_odd > 0u) memcpy(X_odd_out, all_X, static_cast<size_t>(n_odd) * sizeof(uint64_t));
    uint32_t nh_out = 0u;
    for (uint32_t m = 0u; m < n_cand; ++m) {
        const uint64_t xv = all_X[n_odd + m];
        if (xv != 0ULL) {
            if (nh_out >= 32u) { arena.rewind(mark); return false; }
            hid_L_out[nh_out] = cand_hid[m];
            X_hid_out[nh_out] = xv;
            ++nh_out;
        }
    }
    n_hid_out = nh_out;
    arena.rewind(mark);
    return true;
}

namespace {

static inline uint64_t v2_slpb8_compose_y(
    uint32_t lbl,
    uint64_t xval,
    bool is_10k_eighth,
    uint32_t eighth_e) noexcept
{
    if (!is_10k_eighth) {
        return (static_cast<uint64_t>(lbl & 65535u) << 48u) | (xval & kV2Gf48Mask);
    }
    const uint64_t L16 = static_cast<uint64_t>((lbl >> 1u) & 65535u);
    const uint64_t g4  = static_cast<uint64_t>(((eighth_e & 7u) << 1u) | (lbl & 1u));
    return (L16 << 48u) | (g4 << 44u) | (xval & kV2Gf44Mask);
}

static bool v2_slpb8_recover_cubes(
    const OcelotKernelTable* kt,
    const uint64_t* diff_cube,
    uint32_t n_cube,
    bool is_10k_eighth,
    uint32_t eighth_e,
    const uint32_t* odd_L,
    const uint64_t* X_odd,
    uint32_t n_odd,
    const uint32_t* hid_L,
    const uint64_t* X_hid,
    uint32_t n_hid,
    uint64_t* out_y,
    uint32_t max_y,
    uint32_t& io_y_cnt,
    V2BumpArena& arena) noexcept
{
    if (n_cube > 24u) return false;

    const size_t mark = arena.mark();
    uint64_t Syn[24] = {};
    for (uint32_t j = 0u; j < n_cube; ++j) Syn[j] = diff_cube[j] & kV2Gf48Mask;

    if (n_odd > 0u && n_cube > 0u) {
        static constexpr uint32_t kBlk = 32u;
        uint64_t xa[kBlk], x2[kBlk], ua[kBlk], la[kBlk];
        for (uint32_t base = 0u; base < n_odd; base += kBlk) {
            const uint32_t n = (n_odd - base < kBlk) ? (n_odd - base) : kBlk;
            for (uint32_t i = 0u; i < n; ++i) {
                xa[i] = X_odd[base + i] & kV2Gf48Mask;
                x2[i] = v2_gf48_sqr(xa[i]);
                la[i] = static_cast<uint64_t>(odd_L[base + i]) + 1ULL;
            }
            v2_gf48_mul_batch_hw(kt, x2, xa, ua, n);
            for (uint32_t j = 0u; j < n_cube; ++j) {
                for (uint32_t i = 0u; i < n; ++i) Syn[j] ^= ua[i];
                if (j + 1u < n_cube) v2_gf48_mul_batch_hw(kt, ua, la, ua, n);
            }
        }
    }

    uint64_t syn_or = 0ULL;
    for (uint32_t j = 0u; j < n_cube; ++j) syn_or |= Syn[j];

    if (syn_or == 0ULL && n_hid == 0u) {
        if (io_y_cnt + n_odd > max_y) { arena.rewind(mark); return false; }
        for (uint32_t i = 0u; i < n_odd; ++i) {
            out_y[io_y_cnt++] = v2_slpb8_compose_y(odd_L[i], X_odd[i], is_10k_eighth, eighth_e);
        }
        arena.rewind(mark);
        return true;
    }

    if (n_hid > n_cube) {
        arena.rewind(mark);
        return false;
    }

    uint64_t Gamma[26] = {1ULL};
    for (uint32_t m = 0u; m < n_hid; ++m) {
        const uint64_t am = static_cast<uint64_t>(hid_L[m]) + 1ULL;
        for (int j = static_cast<int>(m) + 1; j >= 1; --j) {
            Gamma[j] ^= v2_gf48_mul(Gamma[j - 1], am);
        }
    }

    const uint32_t dm = n_cube - n_hid;
    uint64_t St[25] = {};
    uint64_t st_or = 0ULL;
    for (uint32_t k = 0u; k < dm; ++k) {
        uint64_t acc = 0ULL;
        for (uint32_t i = 0u; i <= n_hid; ++i) {
            acc ^= v2_gf48_mul(Gamma[i], Syn[k + n_hid - i]);
        }
        St[k] = acc;
        st_or |= acc;
    }

    uint8_t* odd_is_multi = (n_odd > 0u) ? arena.alloc_zero<uint8_t>(n_odd, 16u) : nullptr;
    if (n_odd > 0u && !odd_is_multi) { arena.rewind(mark); return false; }

    uint64_t Lambda[26] = {1ULL};
    uint32_t deg_L = 0u;
    uint32_t n_ue = 0u;

    if (st_or != 0ULL) {
        if (dm < 2u || n_odd == 0u) {
            arena.rewind(mark);
            return false;
        }
        uint64_t C[26] = {1ULL};
        uint64_t B[26] = {1ULL};
        uint64_t T[26] = {};
        uint32_t L = 0u;
        uint32_t m_step = 1u;
        uint64_t b = 1ULL;

        for (uint32_t n = 0u; n < dm; ++n) {
            uint64_t d = St[n];
            for (uint32_t i = 1u; i <= L; ++i) d ^= v2_gf48_mul(C[i], St[n - i]);
            if (d == 0ULL) {
                ++m_step;
            } else {
                memcpy(T, C, sizeof(C));
                const uint64_t coef = v2_gf48_mul(d, v2_gf48_inv(b));
                for (uint32_t i = 0u; i + m_step <= dm; ++i) {
                    C[i + m_step] ^= v2_gf48_mul(coef, B[i]);
                }
                if (2u * L <= n) {
                    L = n + 1u - L;
                    memcpy(B, T, sizeof(B));
                    b = d;
                    m_step = 1u;
                } else {
                    ++m_step;
                }
            }
        }
        if (L == 0u || 2u * L > dm) {
            arena.rewind(mark);
            return false;
        }
        deg_L = L;
        memcpy(Lambda, C, (deg_L + 1u) * sizeof(uint64_t));

        /* Reciprocal-free Chien evaluation: alpha != 0 => Lambda(alpha^-1) == 0 <=> alpha^deg_L * Lambda(alpha^-1) == 0 */
        for (uint32_t i = 0u; i < n_odd; ++i) {
            const uint64_t alpha = static_cast<uint64_t>(odd_L[i]) + 1ULL;
            uint64_t acc = Lambda[0];
            for (uint32_t j = 1u; j <= deg_L; ++j) {
                acc = v2_gf48_mul(acc, alpha) ^ Lambda[j];
            }
            if (acc == 0ULL) {
                odd_is_multi[i] = 1u;
                ++n_ue;
            }
        }
        if (n_ue != deg_L) {
            arena.rewind(mark);
            return false;
        }
    }

    for (uint32_t i = 0u; i < n_odd; ++i) {
        if (!odd_is_multi || odd_is_multi[i] == 0u) {
            if (io_y_cnt >= max_y) { arena.rewind(mark); return false; }
            out_y[io_y_cnt++] = v2_slpb8_compose_y(odd_L[i], X_odd[i], is_10k_eighth, eighth_e);
        }
    }

    const uint32_t A = n_hid + n_ue;
    if (n_hid > 0u) {
        if (A > n_cube) { arena.rewind(mark); return false; }
        uint64_t Psi[26] = {};
        for (uint32_t i = 0u; i <= n_hid; ++i) {
            for (uint32_t j = 0u; j <= deg_L; ++j) {
                Psi[i + j] ^= v2_gf48_mul(Gamma[i], Lambda[j]);
            }
        }
        uint64_t Omega[26] = {};
        for (uint32_t k = 0u; k < A; ++k) {
            uint64_t acc = 0ULL;
            for (uint32_t i = 0u; i <= k; ++i) {
                acc ^= v2_gf48_mul(Syn[k - i], Psi[i]);
            }
            Omega[k] = acc;
        }
        uint64_t Psi_d[26] = {};
        for (uint32_t i = 1u; i <= A; i += 2u) Psi_d[i - 1u] = Psi[i];

        /* Reciprocal-free Forney evaluation (scale num & den by am^(A-1)) + Montgomery simultaneous denominator inversion */
        uint64_t nums[26] = {}, dens[26] = {}, pref[26] = {};
        for (uint32_t m = 0u; m < n_hid; ++m) {
            const uint64_t am = static_cast<uint64_t>(hid_L[m]) + 1ULL;
            uint64_t num = Omega[0];
            uint64_t den = Psi_d[0];
            for (uint32_t j = 1u; j < A; ++j) {
                num = v2_gf48_mul(num, am) ^ Omega[j];
                den = v2_gf48_mul(den, am) ^ Psi_d[j];
            }
            if (den == 0ULL) { arena.rewind(mark); return false; }
            nums[m] = num;
            dens[m] = den;
            pref[m] = (m == 0u) ? den : v2_gf48_mul(pref[m - 1u], den);
        }
        uint64_t inv_acc = v2_gf48_inv(pref[n_hid - 1u]);
        for (uint32_t m = n_hid; m-- > 0u;) {
            const uint64_t den_inv = (m == 0u) ? inv_acc : v2_gf48_mul(inv_acc, pref[m - 1u]);
            if (m != 0u) inv_acc = v2_gf48_mul(inv_acc, dens[m]);
            dens[m] = den_inv;
        }
        for (uint32_t m = 0u; m < n_hid; ++m) {
            const uint64_t am = static_cast<uint64_t>(hid_L[m]) + 1ULL;
            const uint64_t Cm = v2_gf48_mul(am, v2_gf48_mul(nums[m], dens[m]));
            uint64_t x1 = 0ULL, x2 = 0ULL;
            if (v2_gf48_split_cubic_pair(X_hid[m], Cm, x1, x2)) {
                const uint64_t mask = is_10k_eighth ? kV2Gf44Mask : kV2Gf48Mask;
                if (((x1 | x2) & ~mask) == 0ULL) {
                    if (io_y_cnt + 2u > max_y) { arena.rewind(mark); return false; }
                    out_y[io_y_cnt++] = v2_slpb8_compose_y(hid_L[m], x1, is_10k_eighth, eighth_e);
                    out_y[io_y_cnt++] = v2_slpb8_compose_y(hid_L[m], x2, is_10k_eighth, eighth_e);
                }
            }
        }
    }

    arena.rewind(mark);
    return true;
}

static ocelot_status_t v2_slpb8_finalize_y(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint64_t kseed,
    const V2DualVtc& dvtc,
    const uint64_t diff_ps24[24],
    const V2Mod4SignSketch& local_sign,
    const uint8_t* wire_sign,
    bool use_fine10k,
    uint64_t* y_list,
    uint32_t y_cnt,
    uint32_t max_y_buf,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    uint32_t max_out,
    V2BumpArena& arena,
    V2T5CDupResolveFn opt_dup_fn = nullptr,
    const void* opt_dup_ctx = nullptr) noexcept
{
    out_rem_cnt = 0u;
    out_loc_cnt = 0u;

    if (y_cnt > 1u) {
        v2_sort_u64_num(y_list, y_cnt, arena);
        uint32_t wr = 0u;
        uint32_t i = 0u;
        while (i < y_cnt) {
            uint32_t j = i + 1u;
            while (j < y_cnt && y_list[j] == y_list[i]) ++j;
            if (((j - i) & 1u) != 0u) y_list[wr++] = y_list[i];
            i = j;
        }
        y_cnt = wr;
    }

    uint64_t ps_guess[32] = {};
    if (y_cnt > 0u) {
        kt->gf64_pinsketch_accum_d32(y_list, y_cnt, ps_guess);
    }
    uint64_t ps_rem[32] = {};
    uint64_t rem_or = 0ULL;
    for (unsigned r = 0u; r < 24u; ++r) {
        ps_rem[r] = diff_ps24[r] ^ ps_guess[r];
        rem_or |= ps_rem[r];
    }

    const int32_t rem_parity = static_cast<int32_t>((static_cast<uint64_t>(dvtc.cnt) ^ static_cast<uint64_t>(y_cnt)) & 1ULL);
    if (rem_or != 0ULL || rem_parity != 0) {
        uint64_t fix_roots[32] = {};
        uint32_t n_fix = 0u;
        if (!ocelot_v2_pinsketch_solve_cap(kt, ps_rem, 24u, rem_parity, fix_roots, n_fix)) {
            return OCELOT_NEED_MORE;
        }
        if (y_cnt + n_fix > max_y_buf) return OCELOT_CAPACITY;
        for (uint32_t k = 0u; k < n_fix; ++k) y_list[y_cnt++] = fix_roots[k];
    }
    if (y_cnt > 1u) {
        v2_sort_u64_num(y_list, y_cnt, arena);
        uint32_t wr = 0u;
        uint32_t i = 0u;
        while (i < y_cnt) {
            uint32_t j = i + 1u;
            while (j < y_cnt && y_list[j] == y_list[i]) ++j;
            if (((j - i) & 1u) != 0u) y_list[wr++] = y_list[i];
            i = j;
        }
        y_cnt = wr;
    }

    if (y_cnt > max_out) return OCELOT_CAPACITY;

    const size_t mark = arena.mark();
    const uint32_t alloc_y = (y_cnt > 0u) ? y_cnt : 1u;
    uint8_t* is_loc  = arena.alloc_zero<uint8_t>(alloc_y, 64u);
    uint8_t* y_rem_b = arena.alloc<uint8_t>(static_cast<size_t>(alloc_y) * 8u, 64u);
    uint8_t* y_loc_b = arena.alloc<uint8_t>(static_cast<size_t>(alloc_y) * 8u, 64u);
    uint8_t* k_rem_b = arena.alloc<uint8_t>(static_cast<size_t>(alloc_y) * 8u, 64u);
    uint8_t* k_loc_b = arena.alloc<uint8_t>(static_cast<size_t>(alloc_y) * 8u, 64u);
    uint64_t* k_rem  = arena.alloc<uint64_t>(alloc_y, 64u);
    uint64_t* k_loc  = arena.alloc<uint64_t>(alloc_y, 64u);
    if (!is_loc || !y_rem_b || !y_loc_b || !k_rem_b || !k_loc_b || !k_rem || !k_loc) {
        arena.rewind(mark);
        return OCELOT_CAPACITY;
    }

    uint32_t nr = 0u, nl = 0u;
    auto try_orient = [&](const uint8_t* ws_cur, const V2DualVtc& dvtc_cur) noexcept -> bool {
        memset(is_loc, 0, alloc_y);
        if (!v2_mod4_sign_decode(y_list, y_cnt, kseed, local_sign, ws_cur, use_fine10k, is_loc, arena)) {
            return false;
        }
        nr = 0u; nl = 0u;
        for (uint32_t i = 0u; i < y_cnt; ++i) {
            if (is_loc[i]) { core_store_le64(y_loc_b + static_cast<size_t>(nl) * 8u, y_list[i]); ++nl; }
            else           { core_store_le64(y_rem_b + static_cast<size_t>(nr) * 8u, y_list[i]); ++nr; }
        }
        if (static_cast<int64_t>(nr) - static_cast<int64_t>(nl) != dvtc_cur.cnt) return false;
        V2DualVtc chk = dvtc_cur;
        if (nr > 0u) {
            kt->v2_feistel_vtc_batch(prp, y_rem_b, nr, OCELOT_V2_PRP_INV8_VTC, k_rem_b,
                                     &chk.lo, &chk.hi, &chk.g32, -1);
            chk.cnt -= static_cast<int64_t>(nr);
            for (uint32_t i = 0u; i < nr; ++i) k_rem[i] = core_load_le64(k_rem_b + static_cast<size_t>(i) * 8u);
        }
        if (nl > 0u) {
            kt->v2_feistel_vtc_batch(prp, y_loc_b, nl, OCELOT_V2_PRP_INV8_VTC, k_loc_b,
                                     &chk.lo, &chk.hi, &chk.g32, 1);
            chk.cnt += static_cast<int64_t>(nl);
            for (uint32_t i = 0u; i < nl; ++i) k_loc[i] = core_load_le64(k_loc_b + static_cast<size_t>(i) * 8u);
        }
        return chk.is_zero();
    };

    bool oriented = try_orient(wire_sign, dvtc);
    if (!oriented && opt_dup_fn != nullptr) {
        uint64_t h0_cands[8] = {};
        ocelot_status_t dup_fault_st = OCELOT_OK;
        const uint32_t n_cands = opt_dup_fn(opt_dup_ctx, y_list, y_cnt, h0_cands, dup_fault_st, arena);
        if (dup_fault_st != OCELOT_OK) {
            arena.rewind(mark);
            return dup_fault_st;
        }
        if (n_cands > 0u) {
            const size_t ws_len = use_fine10k ? 1639u : 168u;
            uint8_t* ws_adj = arena.alloc<uint8_t>(ws_len, 64u);
            if (!ws_adj) { arena.rewind(mark); return OCELOT_CAPACITY; }
            auto peel_even_copies = [&](const uint8_t h0_b[8], int32_t m_even) noexcept -> V2DualVtc {
                V2DualVtc v = dvtc;
                const int32_t sgn = (m_even > 0) ? -1 : 1;
                const uint32_t reps = static_cast<uint32_t>((m_even > 0) ? m_even : -m_even);
                for (uint32_t c = 0u; c < reps; ++c) {
                    kt->v2_feistel_vtc_batch(prp, h0_b, 1u, OCELOT_V2_PRP_FWD8_VTC, nullptr,
                                             &v.lo, &v.hi, &v.g32, sgn);
                }
                v.cnt -= static_cast<int64_t>(m_even);
                return v;
            };
            for (uint32_t ci = 0u; ci < n_cands && !oriented; ++ci) {
                uint8_t h0_b[8], yd_b[8];
                core_store_le64(h0_b, h0_cands[ci]);
                uint64_t dlo = 0ULL, dhi = 0ULL;
                uint32_t dg = 0u;
                kt->v2_feistel_vtc_batch(prp, h0_b, 1u, OCELOT_V2_PRP_FWD8_VTC, yd_b, &dlo, &dhi, &dg, 1);
                const uint64_t y_dup = core_load_le64(yd_b);

                static constexpr int32_t kEvenPairDeltas[2] = {-4, -8};
                for (unsigned ei = 0u; ei < 2u && !oriented; ++ei) {
                    if (try_orient(wire_sign, peel_even_copies(h0_b, kEvenPairDeltas[ei]))) {
                        oriented = true;
                    }
                }
                if (!oriented) {
                    memcpy(ws_adj, wire_sign, ws_len);
                    v2_sign_xor_double_y(ws_adj, use_fine10k, y_dup, kseed);
                    static constexpr int32_t kOddPairDeltas[3] = {2, -2, -6};
                    for (unsigned oi = 0u; oi < 3u && !oriented; ++oi) {
                        if (try_orient(ws_adj, peel_even_copies(h0_b, kOddPairDeltas[oi]))) {
                            oriented = true;
                        }
                    }
                }
            }
        }
    }

    if (!oriented) {
        arena.rewind(mark);
        return OCELOT_NEED_MORE;
    }

    if (nr > 1u) v2_sort_u64_num(k_rem, nr, arena);
    if (nl > 1u) v2_sort_u64_num(k_loc, nl, arena);
    for (uint32_t i = 1u; i < nr; ++i) {
        if (k_rem[i] == k_rem[i - 1u]) { arena.rewind(mark); return OCELOT_NEED_MORE; }
    }
    for (uint32_t i = 1u; i < nl; ++i) {
        if (k_loc[i] == k_loc[i - 1u]) { arena.rewind(mark); return OCELOT_NEED_MORE; }
    }
    uint32_t ir = 0u, il = 0u;
    while (ir < nr && il < nl) {
        if (k_rem[ir] == k_loc[il]) { arena.rewind(mark); return OCELOT_NEED_MORE; }
        if (k_rem[ir] < k_loc[il]) ++ir;
        else ++il;
    }
    if (nr > 0u) memcpy(out_remote, k_rem, static_cast<size_t>(nr) * sizeof(uint64_t));
    if (nl > 0u) memcpy(out_local,  k_loc, static_cast<size_t>(nl) * sizeof(uint64_t));
    out_rem_cnt = nr;
    out_loc_cnt = nl;
    arena.rewind(mark);
    return OCELOT_OK;
}

static void v2_slpb8_choose_small_tier(
    uint32_t tier_budget,
    uint32_t custom_R,
    uint32_t custom_ncube,
    uint32_t& out_tid,
    const uint32_t*& out_prof,
    uint32_t& out_nlay,
    uint32_t& out_R,
    uint32_t& out_ncube) noexcept
{
    if (tier_budget <= 64u) {
        out_tid   = 2u;
        out_prof  = kV2Slpb8Prof64;
        out_nlay  = 7u;
        out_R     = 84u;
        out_ncube = 6u;
    } else if (tier_budget <= 256u) {
        out_tid   = 3u;
        out_prof  = kV2Slpb8Prof256;
        out_nlay  = 11u;
        out_R     = 316u;
        out_ncube = 12u;
    } else {
        out_tid   = 4u;
        out_prof  = kV2Slpb8Prof1K;
        out_nlay  = 18u;
        out_R     = 996u;
        out_ncube = 20u;
    }
    if (custom_R >= 64u && custom_R <= 996u) out_R = custom_R;
    if (custom_ncube >= 1u && custom_ncube <= 24u) out_ncube = custom_ncube;
}

} // namespace

/* ==========================================================================
 * 4. SLPB-8 1-RTT & Zero-Oracle 2-Flight Wire Frame Codec (`OC20` <-> `OR20`)
 * ========================================================================== */

bool v2_slpb8_validate_embedded_schema(
    const ocelot_sync_wire_header_t& sh,
    bool expected_10k,
    uint8_t expected_flight,
    bool allow_anchor_ps24,
    size_t expected_total_bytes) noexcept
{
    if (sh.profile_id != OCELOT_SYNC_PROFILE_SLPB8) return false;
    if ((sh.flight_flags & ~0x3Fu) != 0u) return false;
    if ((sh.flight_flags & OCELOT_SYNC_FLIGHT_MASK) != expected_flight) return false;
    const bool w10 = ((sh.flight_flags & OCELOT_SYNC_WIRE_FLAG_MODE_10K) != 0u);
    const bool anc = ((sh.flight_flags & OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY) != 0u);
    const bool ps2 = ((sh.flight_flags & OCELOT_SYNC_WIRE_FLAG_PS24_ONLY) != 0u);
    if (w10 != expected_10k) return false;
    if (anc && ps2) return false;
    if ((anc || ps2) && (!allow_anchor_ps24 || w10 || expected_flight != OCELOT_SYNC_FLIGHT_1RTT)) return false;
    if (static_cast<size_t>(sh.payload_bytes) + 48u != expected_total_bytes) return false;
    if (anc) return (sh.param_u32 == 0u && sh.payload_bytes == 0u);
    if (ps2) return (sh.param_u32 == 24u && sh.payload_bytes == 360u);
    if (v2_slpb8_param_resv(sh.param_u32) != 0u) return false;
    if (expected_flight == OCELOT_SYNC_FLIGHT_1) {
        return (!w10 &&
                v2_slpb8_param_nlay(sh.param_u32) == 18u &&
                v2_slpb8_param_tier(sh.param_u32) == 4u &&
                v2_slpb8_param_R(sh.param_u32) == 0u &&
                v2_slpb8_param_ncube(sh.param_u32) == 0u &&
                sh.payload_bytes == (192u + 168u + 32u + 1220u));
    }
    if (expected_flight == OCELOT_SYNC_FLIGHT_2 && !w10) {
        const uint32_t R_b    = v2_slpb8_param_R(sh.param_u32);
        const uint32_t n_cube = v2_slpb8_param_ncube(sh.param_u32);
        const uint32_t n_lay  = v2_slpb8_param_nlay(sh.param_u32);
        const uint32_t tid    = v2_slpb8_param_tier(sh.param_u32);
        if (tid != 4u || n_lay != 18u || R_b < 64u || R_b > 996u || n_cube == 0u || n_cube > 24u) return false;
        const size_t exp_pay = static_cast<size_t>((R_b - 1u) + 18u + n_cube) * 6u;
        return sh.payload_bytes == exp_pay;
    }
    if (!w10) {
        const uint32_t R_b    = v2_slpb8_param_R(sh.param_u32);
        const uint32_t n_cube = v2_slpb8_param_ncube(sh.param_u32);
        const uint32_t n_lay  = v2_slpb8_param_nlay(sh.param_u32);
        const uint32_t tid    = v2_slpb8_param_tier(sh.param_u32);
        const uint32_t* prof  = (tid == 2u) ? kV2Slpb8Prof64 : (tid == 3u) ? kV2Slpb8Prof256 : (tid == 4u) ? kV2Slpb8Prof1K : nullptr;
        const uint32_t exp_nl = (tid == 2u) ? 7u : (tid == 3u) ? 11u : 18u;
        if (!prof || n_lay != exp_nl || R_b < 64u || R_b > 996u || n_cube == 0u || n_cube > 24u) return false;
        size_t s1_bytes = 0u;
        for (uint32_t j = 0u; j < n_lay; ++j) {
            s1_bytes += (j == 0u && prof[0] >= kV2HybridLchMinM) ? (prof[0] - 1u) : prof[j];
        }
        const size_t exp_pay = 192u + 168u + 32u + s1_bytes + static_cast<size_t>((R_b - 1u) + 18u + n_cube) * 6u;
        return sh.payload_bytes == exp_pay;
    } else {
        const uint32_t R_e    = v2_slpb8_param_R(sh.param_u32);
        const uint32_t n_cube = v2_slpb8_param_ncube(sh.param_u32);
        const uint32_t n_lay  = v2_slpb8_param_nlay(sh.param_u32);
        const uint32_t tid    = v2_slpb8_param_tier(sh.param_u32);
        if (tid != 5u || n_lay != 16u || R_e < 128u || R_e > 1396u || n_cube == 0u || n_cube > 24u) return false;
        size_t s1_10k_bytes = 0u;
        for (uint32_t j = 0u; j < 16u; ++j) s1_10k_bytes += 16u * kV2Slpb8Prof10K[j];
        const size_t per_e_bh = (static_cast<size_t>(R_e + 18u) * 44u + 7u) >> 3u;
        const size_t exp_pay10 = 192u + 1639u + 512u + s1_10k_bytes + 8u * (per_e_bh + static_cast<size_t>(n_cube) * 6u);
        return sh.payload_bytes == exp_pay10;
    }
}

size_t v2_slpb8_encode_frame(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint64_t kseed,
    const V2Slpb8Sketch& sk_a,
    uint32_t tier_budget,
    uint8_t* wire_out,
    V2BumpArena& arena,
    uint32_t custom_R,
    uint32_t custom_ncube,
    uint8_t jr_wire_flag) noexcept
{
    (void)kseed;
    if (!kt || !prp || !wire_out) return 0u;
    const uint8_t jrf = static_cast<uint8_t>(jr_wire_flag & OCELOT_SYNC_WIRE_FLAG_JR_IRS);

    if (tier_budget == 0u) {
        v2_pack_header48(kt, prp, sk_a.vtc, static_cast<uint8_t>(OCELOT_SYNC_PROFILE_SLPB8),
                         static_cast<uint8_t>(OCELOT_SYNC_FLIGHT_1RTT | OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY | jrf),
                         0u, 0u, wire_out);
        return 48u;
    }

    if (!sk_a.mode_10k && tier_budget <= 24u && custom_R == 0u && custom_ncube == 0u) {
        size_t pos = 48u;
        for (unsigned r = 0u; r < 24u; ++r) {
            core_store_le64(wire_out + pos, sk_a.ps24[r]);
            pos += 8u;
        }
        v2_sign_serialize_168(sk_a.sign_sk, wire_out + pos);
        pos += 168u;
        v2_pack_header48(kt, prp, sk_a.vtc, static_cast<uint8_t>(OCELOT_SYNC_PROFILE_SLPB8),
                         static_cast<uint8_t>(OCELOT_SYNC_FLIGHT_1RTT | OCELOT_SYNC_WIRE_FLAG_PS24_ONLY | jrf),
                         24u, static_cast<uint32_t>(pos - 48u), wire_out);
        return pos;
    }

    const size_t mark = arena.mark();

    if (!sk_a.mode_10k) {
        uint32_t tid = 0u, n_lay = 0u, R_band = 0u, n_cube = 0u;
        const uint32_t* prof = nullptr;
        v2_slpb8_choose_small_tier(tier_budget, custom_R, custom_ncube, tid, prof, n_lay, R_band, n_cube);

        uint8_t* planes = arena.alloc_zero<uint8_t>(256u * 128u, 64u);
        uint8_t* rem_p  = arena.alloc_zero<uint8_t>(256u * 128u, 64u);
        uint8_t* scr44  = arena.alloc<uint8_t>(45056u, 64u);
        uint64_t* y_fold = arena.alloc_zero<uint64_t>(R_band, 64u);
        if (!planes || !rem_p || !scr44 || !y_fold) {
            arena.rewind(mark);
            return 0u;
        }

        size_t pos = 48u;
        for (unsigned r = 0u; r < 24u; ++r) {
            core_store_le64(wire_out + pos, sk_a.ps24[r]);
            pos += 8u;
        }
        v2_sign_serialize_168(sk_a.sign_sk, wire_out + pos);
        pos += 168u;
        for (unsigned i = 0u; i < 4u; ++i) {
            core_store_le64(wire_out + pos, sk_a.par_small[i]);
            pos += 8u;
        }

        for (uint32_t j = 0u; j < n_lay; ++j) {
            const uint32_t m_j = prof[j];
            uint8_t sig[256];
            if ((j == 0u && m_j < 256u) || (j == 3u && n_lay == 18u)) {
                for (uint32_t u = 0u; u < 256u; ++u) planes[u * 128u] = sk_a.s1_small[u][j];
                ocelot_v2_hybrid_encode_wide_planes(kt, planes, m_j, rem_p, scr44);
                for (uint32_t r = 0u; r < m_j; ++r) sig[r] = rem_p[r * 128u];
            } else {
                uint8_t col[256];
                for (uint32_t u = 0u; u < 256u; ++u) col[u] = sk_a.s1_small[u][j];
                ocelot_v2_hybrid_encode_layer256(col, m_j, sig, kt);
            }
            if (j == 0u && m_j >= kV2HybridLchMinM) {
                memcpy(wire_out + pos, sig + 1u, m_j - 1u);
                pos += (m_j - 1u);
            } else {
                memcpy(wire_out + pos, sig, m_j);
                pos += m_j;
            }
        }

        for (uint32_t rf = 0u; rf < 996u; ++rf) {
            const uint32_t r = (R_band == 996u) ? rf : (rf % R_band);
            y_fold[r] ^= (sk_a.band996[rf] & kV2Gf48Mask);
        }
        for (uint32_t r = 0u; r + 1u < R_band; ++r) {
            v2_store_le48(wire_out + pos, y_fold[r]);
            pos += 6u;
        }
        for (uint32_t h = 0u; h < 18u; ++h) {
            v2_store_le48(wire_out + pos, sk_a.heavy24[h]);
            pos += 6u;
        }
        for (uint32_t c = 0u; c < n_cube; ++c) {
            v2_store_le48(wire_out + pos, sk_a.cube[c]);
            pos += 6u;
        }

        const uint32_t param = v2_slpb8_pack_param(R_band, n_cube, n_lay, tid);
        v2_pack_header48(kt, prp, sk_a.vtc, static_cast<uint8_t>(OCELOT_SYNC_PROFILE_SLPB8),
                         static_cast<uint8_t>(OCELOT_SYNC_FLIGHT_1RTT | jrf),
                         param, static_cast<uint32_t>(pos - 48u), wire_out);
        arena.rewind(mark);
        return pos;
    }

    const uint32_t R_e = (custom_R >= 128u && custom_R <= 1396u)
        ? custom_R
        : ((tier_budget <= 2500u) ? 420u : (tier_budget <= 5000u) ? 780u : 1396u);
    const uint32_t n_cube = (custom_ncube >= 4u && custom_ncube <= 24u) ? custom_ncube : 20u;

    uint8_t* planes = arena.alloc_zero<uint8_t>(256u * 128u, 64u);
    uint8_t* rem_p  = arena.alloc_zero<uint8_t>(256u * 128u, 64u);
    uint8_t* scr44  = arena.alloc<uint8_t>(45056u, 64u);
    uint64_t* y_fold = arena.alloc<uint64_t>(R_e + 18u, 64u);
    if (!planes || !rem_p || !scr44 || !y_fold) {
        arena.rewind(mark);
        return 0u;
    }

    size_t pos = 48u;
    for (unsigned r = 0u; r < 24u; ++r) {
        core_store_le64(wire_out + pos, sk_a.ps24[r]);
        pos += 8u;
    }
    v2_sign_serialize_1639(sk_a.sign_sk, wire_out + pos);
    pos += 1639u;
    for (unsigned g = 0u; g < 16u; ++g) {
        for (unsigned i = 0u; i < 4u; ++i) {
            core_store_le64(wire_out + pos, sk_a.par_10k[g][i]);
            pos += 8u;
        }
    }

    for (uint32_t j = 0u; j < 16u; ++j) {
        const uint32_t m_j = kV2Slpb8Prof10K[j];
        for (uint32_t u = 0u; u < 256u; ++u) {
            uint8_t* dst16 = planes + u * 128u;
            for (uint32_t g = 0u; g < 16u; ++g) dst16[g] = sk_a.s1_10k[g][u][j];
        }
        ocelot_v2_hybrid_encode_wide_planes(kt, planes, m_j, rem_p, scr44);
        for (uint32_t r = 0u; r < m_j; ++r) {
            memcpy(wire_out + pos, rem_p + r * 128u, 16u);
            pos += 16u;
        }
    }

    for (uint32_t e = 0u; e < 8u; ++e) {
        memset(y_fold, 0, static_cast<size_t>(R_e + 18u) * sizeof(uint64_t));
        for (uint32_t rf = 0u; rf < 1396u; ++rf) {
            const uint32_t r = (R_e == 1396u) ? rf : (rf % R_e);
            y_fold[r] ^= (sk_a.band10k[e][rf] & kV2Gf44Mask);
        }
        for (uint32_t h = 0u; h < 18u; ++h) y_fold[R_e + h] = sk_a.heavy10k[e][h] & kV2Gf44Mask;
        pos += v2_slpb8_pack_bits_u64(wire_out + pos, y_fold, R_e + 18u, 44u);
        for (uint32_t c = 0u; c < n_cube; ++c) {
            v2_store_le48(wire_out + pos, sk_a.cube10k[e][c]);
            pos += 6u;
        }
    }

    const uint32_t param = v2_slpb8_pack_param(R_e, n_cube, 16u, 5u);
    v2_pack_header48(kt, prp, sk_a.vtc, static_cast<uint8_t>(OCELOT_SYNC_PROFILE_SLPB8),
                     static_cast<uint8_t>(OCELOT_SYNC_FLIGHT_1RTT | OCELOT_SYNC_WIRE_FLAG_MODE_10K | jrf),
                     param, static_cast<uint32_t>(pos - 48u), wire_out);
    arena.rewind(mark);
    return pos;
}

static ocelot_status_t v2_slpb8_decode_body_checked(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint64_t kseed,
    const V2Slpb8Sketch& local_b,
    const ocelot_sync_wire_header_t& hdr,
    const V2DualVtc& dvtc,
    const uint8_t* wire_in,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    uint32_t max_out,
    V2BumpArena& arena,
    V2T5CDupResolveFn opt_dup_fn = nullptr,
    const void* opt_dup_ctx = nullptr) noexcept;

ocelot_status_t v2_slpb8_decode_frame_1rtt(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint64_t kseed,
    const V2Slpb8Sketch& local_b,
    const uint8_t* wire_in,
    size_t wire_len,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    uint32_t max_out,
    V2BumpArena& arena,
    V2T5CDupResolveFn opt_dup_fn,
    const void* opt_dup_ctx) noexcept
{
    out_rem_cnt = 0u;
    out_loc_cnt = 0u;
    if (!kt || !prp || !wire_in) return OCELOT_INVALID_INPUT;

    ocelot_sync_wire_header_t hdr{};
    V2DualVtc dvtc{};
    const ocelot_status_t hst = v2_unpack_and_auth_header48(
        kt, prp, wire_in, wire_len, static_cast<uint8_t>(OCELOT_SYNC_PROFILE_SLPB8),
        local_b.vtc, hdr, dvtc);
    if (hst != OCELOT_OK) return hst;
    if ((hdr.flight_flags & OCELOT_SYNC_FLIGHT_MASK) != OCELOT_SYNC_FLIGHT_1RTT) return OCELOT_CORRUPT;
    return v2_slpb8_decode_body_checked(
        kt, prp, kseed, local_b, hdr, dvtc, wire_in,
        out_remote, out_rem_cnt, out_local, out_loc_cnt, max_out, arena, opt_dup_fn, opt_dup_ctx);
}

static ocelot_status_t v2_slpb8_decode_body_checked(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint64_t kseed,
    const V2Slpb8Sketch& local_b,
    const ocelot_sync_wire_header_t& hdr,
    const V2DualVtc& dvtc,
    const uint8_t* wire_in,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    uint32_t max_out,
    V2BumpArena& arena,
    V2T5CDupResolveFn opt_dup_fn,
    const void* opt_dup_ctx) noexcept
{
    const bool wire_10k = ((hdr.flight_flags & OCELOT_SYNC_WIRE_FLAG_MODE_10K) != 0u);
    const bool is_anc   = ((hdr.flight_flags & OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY) != 0u);
    const bool is_ps24  = ((hdr.flight_flags & OCELOT_SYNC_WIRE_FLAG_PS24_ONLY) != 0u);
    if (wire_10k != local_b.mode_10k) return OCELOT_CORRUPT;
    if (is_anc && is_ps24) return OCELOT_CORRUPT;

    if (is_anc) {
        if (wire_10k || hdr.param_u32 != 0u || hdr.payload_bytes != 0u) return OCELOT_CORRUPT;
        return dvtc.is_zero() ? OCELOT_OK : OCELOT_NEED_MORE;
    }

    if (is_ps24) {
        if (wire_10k || hdr.param_u32 != 24u || hdr.payload_bytes != 360u) return OCELOT_CORRUPT;
        if (dvtc.is_zero()) return OCELOT_OK;
        uint64_t diff_ps[24];
        size_t pos = 48u;
        for (unsigned r = 0u; r < 24u; ++r) {
            diff_ps[r] = core_load_le64(wire_in + pos) ^ local_b.ps24[r];
            pos += 8u;
        }
        uint64_t y_buf[64] = {};
        return v2_slpb8_finalize_y(kt, prp, kseed, dvtc, diff_ps, local_b.sign_sk,
                                   wire_in + pos, false, y_buf, 0u, 64u,
                                   out_remote, out_rem_cnt, out_local, out_loc_cnt, max_out, arena,
                                   opt_dup_fn, opt_dup_ctx);
    }

    const size_t mark = arena.mark();

    if (v2_slpb8_param_resv(hdr.param_u32) != 0u) {
        return OCELOT_CORRUPT;
    }

    if (!wire_10k) {
        const uint32_t R_band = v2_slpb8_param_R(hdr.param_u32);
        const uint32_t n_cube = v2_slpb8_param_ncube(hdr.param_u32);
        const uint32_t n_lay  = v2_slpb8_param_nlay(hdr.param_u32);
        const uint32_t tid    = v2_slpb8_param_tier(hdr.param_u32);
        const uint32_t* prof  = (tid == 2u) ? kV2Slpb8Prof64 : (tid == 3u) ? kV2Slpb8Prof256 : (tid == 4u) ? kV2Slpb8Prof1K : nullptr;
        const uint32_t exp_nl = (tid == 2u) ? 7u : (tid == 3u) ? 11u : 18u;
        if (!prof || n_lay != exp_nl || R_band < 64u || R_band > 996u || n_cube == 0u || n_cube > 24u) {
            arena.rewind(mark);
            return OCELOT_CORRUPT;
        }
        size_t s1_bytes = 0u;
        for (uint32_t j = 0u; j < n_lay; ++j) {
            s1_bytes += (j == 0u && prof[0] >= kV2HybridLchMinM) ? (prof[0] - 1u) : prof[j];
        }
        const size_t exp_pay = 192u + 168u + 32u + s1_bytes + static_cast<size_t>((R_band - 1u) + 18u + n_cube) * 6u;
        if (hdr.payload_bytes != exp_pay) {
            arena.rewind(mark);
            return OCELOT_CORRUPT;
        }
        if (dvtc.is_zero()) {
            arena.rewind(mark);
            return OCELOT_OK;
        }

        size_t pos = 48u;
        uint64_t diff_ps[24];
        for (unsigned r = 0u; r < 24u; ++r) {
            diff_ps[r] = core_load_le64(wire_in + pos) ^ local_b.ps24[r];
            pos += 8u;
        }
        const uint8_t* wire_sign = wire_in + pos;
        pos += 168u;

        {
            uint64_t y_fast[64] = {};
            const ocelot_status_t pst = v2_slpb8_finalize_y(
                kt, prp, kseed, dvtc, diff_ps, local_b.sign_sk, wire_sign, false,
                y_fast, 0u, 64u, out_remote, out_rem_cnt, out_local, out_loc_cnt, max_out, arena, opt_dup_fn, opt_dup_ctx);
            if (pst == OCELOT_OK || pst == OCELOT_CAPACITY || pst == OCELOT_BAD_STATE || pst == OCELOT_INVALID_INPUT) {
                arena.rewind(mark);
                return pst;
            }
        }

        uint64_t diff_par[4];
        for (unsigned i = 0u; i < 4u; ++i) {
            diff_par[i] = core_load_le64(wire_in + pos) ^ local_b.par_small[i];
            pos += 8u;
        }

        uint8_t* wchecks_diff = arena.alloc_zero<uint8_t>(20u * 256u, 64u);
        uint16_t* odd_L16     = arena.alloc<uint16_t>(2048u, 64u);
        uint32_t* odd_L32     = arena.alloc<uint32_t>(2048u, 64u);
        uint64_t* Y_band      = arena.alloc_zero<uint64_t>(R_band, 64u);
        uint64_t* X_odd       = arena.alloc_zero<uint64_t>(2048u, 64u);
        uint32_t* hid_L       = arena.alloc<uint32_t>(64u, 64u);
        uint64_t* X_hid       = arena.alloc<uint64_t>(64u, 64u);
        uint64_t* y_rec       = arena.alloc<uint64_t>(max_out + 128u, 64u);
        if (!wchecks_diff || !odd_L16 || !odd_L32 || !Y_band || !X_odd || !hid_L || !X_hid || !y_rec) {
            arena.rewind(mark);
            return OCELOT_CAPACITY;
        }

        for (uint32_t j = 0u; j < n_lay; ++j) {
            const uint32_t m_j = prof[j];
            uint8_t loc_col[256], loc_sig[256];
            for (uint32_t u = 0u; u < 256u; ++u) loc_col[u] = local_b.s1_small[u][j];
            ocelot_v2_hybrid_encode_layer256(loc_col, m_j, loc_sig, kt);
            uint8_t* dst_sig = wchecks_diff + j * 256u;
            if (j == 0u && m_j >= kV2HybridLchMinM) {
                for (uint32_t r = 1u; r < m_j; ++r) {
                    dst_sig[r] = static_cast<uint8_t>(wire_in[pos + (r - 1u)] ^ loc_sig[r]);
                }
                pos += (m_j - 1u);
                const uint8_t xor_all_s1 = static_cast<uint8_t>((diff_ps[0] >> 48u) & 0xFFULL);
                if (m_j == 256u) {
                    uint8_t acc = xor_all_s1;
                    for (uint32_t u = 1u; u < 256u; ++u) acc ^= dst_sig[u];
                    dst_sig[0] = acc;
                } else {
                    dst_sig[0] = xor_all_s1;
                }
            } else {
                for (uint32_t r = 0u; r < m_j; ++r) {
                    dst_sig[r] = static_cast<uint8_t>(wire_in[pos + r] ^ loc_sig[r]);
                }
                pos += m_j;
            }
        }

        uint32_t n_odd = 0u;
        if (!ocelot_v2_slpb8_recover_short_group(kt, diff_par, wchecks_diff, prof, n_lay,
                                                 odd_L16, 2048u, n_odd, arena)) {
            arena.rewind(mark);
            return OCELOT_NEED_MORE;
        }
        for (uint32_t i = 0u; i < n_odd; ++i) odd_L32[i] = odd_L16[i];

        for (uint32_t rf = 0u; rf < 996u; ++rf) {
            const uint32_t r = (R_band == 996u) ? rf : (rf % R_band);
            Y_band[r] ^= (local_b.band996[rf] & kV2Gf48Mask);
        }
        uint64_t xor_rows = diff_ps[0] & kV2Gf48Mask;
        for (uint32_t r = 0u; r + 1u < R_band; ++r) {
            Y_band[r] ^= (v2_load_le48(wire_in + pos) & kV2Gf48Mask);
            xor_rows ^= Y_band[r];
            pos += 6u;
        }
        Y_band[R_band - 1u] = xor_rows;

        uint64_t H_diff[18];
        for (uint32_t h = 0u; h < 18u; ++h) {
            H_diff[h] = (v2_load_le48(wire_in + pos) ^ local_b.heavy24[h]) & kV2Gf48Mask;
            pos += 6u;
        }
        uint64_t C_diff[24] = {};
        for (uint32_t c = 0u; c < n_cube; ++c) {
            C_diff[c] = (v2_load_le48(wire_in + pos) ^ local_b.cube[c]) & kV2Gf48Mask;
            pos += 6u;
        }

        uint32_t n_hid = 0u;
        if (!ocelot_v2_slpb8_solve_band_gf4(kt, Y_band, R_band, H_diff, 18u, false,
                                            odd_L32, n_odd, X_odd, hid_L, X_hid, n_hid, arena)) {
            arena.rewind(mark);
            return OCELOT_NEED_MORE;
        }

        uint32_t y_cnt = 0u;
        if (!v2_slpb8_recover_cubes(kt, C_diff, n_cube, false, 0u,
                                    odd_L32, X_odd, n_odd, hid_L, X_hid, n_hid,
                                    y_rec, max_out + 128u, y_cnt, arena)) {
            arena.rewind(mark);
            return OCELOT_NEED_MORE;
        }

        const ocelot_status_t fst = v2_slpb8_finalize_y(
            kt, prp, kseed, dvtc, diff_ps, local_b.sign_sk, wire_sign, false,
            y_rec, y_cnt, max_out + 128u, out_remote, out_rem_cnt, out_local, out_loc_cnt, max_out, arena, opt_dup_fn, opt_dup_ctx);
        arena.rewind(mark);
        return fst;
    }

    const uint32_t R_e    = v2_slpb8_param_R(hdr.param_u32);
    const uint32_t n_cube = v2_slpb8_param_ncube(hdr.param_u32);
    const uint32_t n_lay  = v2_slpb8_param_nlay(hdr.param_u32);
    const uint32_t tid    = v2_slpb8_param_tier(hdr.param_u32);
    if (tid != 5u || n_lay != 16u || R_e < 128u || R_e > 1396u || n_cube == 0u || n_cube > 24u) {
        arena.rewind(mark);
        return OCELOT_CORRUPT;
    }

    size_t s1_10k_bytes = 0u;
    for (uint32_t j = 0u; j < 16u; ++j) s1_10k_bytes += 16u * kV2Slpb8Prof10K[j];
    const size_t per_e_bh = (static_cast<size_t>(R_e + 18u) * 44u + 7u) >> 3u;
    const size_t exp_pay10 = 192u + 1639u + 512u + s1_10k_bytes + 8u * (per_e_bh + static_cast<size_t>(n_cube) * 6u);
    if (hdr.payload_bytes != exp_pay10) {
        arena.rewind(mark);
        return OCELOT_CORRUPT;
    }
    if (dvtc.is_zero()) {
        arena.rewind(mark);
        return OCELOT_OK;
    }

    size_t pos = 48u;
    uint64_t diff_ps[24];
    for (unsigned r = 0u; r < 24u; ++r) {
        diff_ps[r] = core_load_le64(wire_in + pos) ^ local_b.ps24[r];
        pos += 8u;
    }
    const uint8_t* wire_sign = wire_in + pos;
    pos += 1639u;

    {
        uint64_t y_fast[64] = {};
        const ocelot_status_t pst = v2_slpb8_finalize_y(
            kt, prp, kseed, dvtc, diff_ps, local_b.sign_sk, wire_sign, true,
            y_fast, 0u, 64u, out_remote, out_rem_cnt, out_local, out_loc_cnt, max_out, arena, opt_dup_fn, opt_dup_ctx);
        if (pst == OCELOT_OK || pst == OCELOT_CAPACITY || pst == OCELOT_BAD_STATE || pst == OCELOT_INVALID_INPUT) {
            arena.rewind(mark);
            return pst;
        }
    }

    uint64_t diff_par10[16][4];
    for (unsigned g = 0u; g < 16u; ++g) {
        for (unsigned i = 0u; i < 4u; ++i) {
            diff_par10[g][i] = core_load_le64(wire_in + pos) ^ local_b.par_10k[g][i];
            pos += 8u;
        }
    }

    uint8_t* planes   = arena.alloc_zero<uint8_t>(256u * 128u, 64u);
    uint8_t* rem_p    = arena.alloc_zero<uint8_t>(256u * 128u, 64u);
    uint8_t* scr44    = arena.alloc<uint8_t>(45056u, 64u);
    uint8_t* wc_all   = arena.alloc_zero<uint8_t>(16u * 20u * 256u, 64u);
    uint16_t* tmp_L16 = arena.alloc<uint16_t>(2048u, 64u);
    uint32_t* odd_e   = arena.alloc<uint32_t>(3072u, 64u);
    uint64_t* Y_band  = arena.alloc<uint64_t>(R_e + 18u, 64u);
    uint64_t* X_odd   = arena.alloc<uint64_t>(3072u, 64u);
    uint32_t* hid_L   = arena.alloc<uint32_t>(64u, 64u);
    uint64_t* X_hid   = arena.alloc<uint64_t>(64u, 64u);
    uint64_t* y_rec   = arena.alloc<uint64_t>(max_out + 128u, 64u);
    if (!planes || !rem_p || !scr44 || !wc_all || !tmp_L16 || !odd_e || !Y_band || !X_odd || !hid_L || !X_hid || !y_rec) {
        arena.rewind(mark);
        return OCELOT_CAPACITY;
    }

    for (uint32_t j = 0u; j < 16u; ++j) {
        const uint32_t m_j = kV2Slpb8Prof10K[j];
        for (uint32_t u = 0u; u < 256u; ++u) {
            uint8_t* dst16 = planes + u * 128u;
            for (uint32_t g = 0u; g < 16u; ++g) dst16[g] = local_b.s1_10k[g][u][j];
        }
        ocelot_v2_hybrid_encode_wide_planes(kt, planes, m_j, rem_p, scr44);
        for (uint32_t r = 0u; r < m_j; ++r) {
            const uint8_t* loc16 = rem_p + r * 128u;
            for (uint32_t g = 0u; g < 16u; ++g) {
                wc_all[(g * 20u + j) * 256u + r] = static_cast<uint8_t>(wire_in[pos + g] ^ loc16[g]);
            }
            pos += 16u;
        }
    }

    uint32_t y_cnt = 0u;
    for (uint32_t e = 0u; e < 8u; ++e) {
        uint32_t n_odd_e = 0u;
        for (uint32_t b1 = 0u; b1 < 2u; ++b1) {
            const uint32_t g = (e << 1u) | b1;
            uint32_t cnt_g = 0u;
            if (!ocelot_v2_slpb8_recover_short_group(
                    kt, diff_par10[g], wc_all + (g * 20u) * 256u,
                    kV2Slpb8Prof10K, 16u, tmp_L16, 2048u, cnt_g, arena)) {
                arena.rewind(mark);
                return OCELOT_NEED_MORE;
            }
            if (n_odd_e + cnt_g > 3072u) {
                arena.rewind(mark);
                return OCELOT_NEED_MORE;
            }
            for (uint32_t i = 0u; i < cnt_g; ++i) {
                odd_e[n_odd_e++] = (static_cast<uint32_t>(tmp_L16[i]) << 1u) | b1;
            }
        }

        pos += v2_slpb8_unpack_bits_u64(wire_in + pos, Y_band, R_e + 18u, 44u);
        for (uint32_t rf = 0u; rf < 1396u; ++rf) {
            const uint32_t r = (R_e == 1396u) ? rf : (rf % R_e);
            Y_band[r] ^= (local_b.band10k[e][rf] & kV2Gf44Mask);
        }
        uint64_t H_diff[18];
        for (uint32_t h = 0u; h < 18u; ++h) {
            H_diff[h] = (Y_band[R_e + h] ^ local_b.heavy10k[e][h]) & kV2Gf44Mask;
        }
        uint64_t C_diff[24] = {};
        for (uint32_t c = 0u; c < n_cube; ++c) {
            C_diff[c] = (v2_load_le48(wire_in + pos) ^ local_b.cube10k[e][c]) & kV2Gf48Mask;
            pos += 6u;
        }

        uint32_t n_hid_e = 0u;
        if (!ocelot_v2_slpb8_solve_band_gf4(kt, Y_band, R_e, H_diff, 18u, true,
                                            odd_e, n_odd_e, X_odd, hid_L, X_hid, n_hid_e, arena)) {
            arena.rewind(mark);
            return OCELOT_NEED_MORE;
        }
        if (!v2_slpb8_recover_cubes(kt, C_diff, n_cube, true, e,
                                    odd_e, X_odd, n_odd_e, hid_L, X_hid, n_hid_e,
                                    y_rec, max_out + 128u, y_cnt, arena)) {
            arena.rewind(mark);
            return OCELOT_NEED_MORE;
        }
    }

    const ocelot_status_t fst = v2_slpb8_finalize_y(
        kt, prp, kseed, dvtc, diff_ps, local_b.sign_sk, wire_sign, true,
        y_rec, y_cnt, max_out + 128u, out_remote, out_rem_cnt, out_local, out_loc_cnt, max_out, arena, opt_dup_fn, opt_dup_ctx);
    arena.rewind(mark);
    return fst;
}

size_t v2_slpb8_emit_f1(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    const V2Slpb8Sketch& sk,
    uint8_t* wire_out,
    V2BumpArena& arena,
    uint8_t jr_wire_flag) noexcept
{
    if (!kt || !prp || !wire_out || sk.mode_10k) return 0u;
    (void)arena;

    size_t pos = 48u;
    for (unsigned r = 0u; r < 24u; ++r) {
        core_store_le64(wire_out + pos, sk.ps24[r]);
        pos += 8u;
    }
    v2_sign_serialize_168(sk.sign_sk, wire_out + pos);
    pos += 168u;
    for (unsigned i = 0u; i < 4u; ++i) {
        core_store_le64(wire_out + pos, sk.par_small[i]);
        pos += 8u;
    }
    for (uint32_t j = 0u; j < 18u; ++j) {
        const uint32_t m_j = kV2Slpb8Prof1K[j];
        uint8_t col[256], sig[256];
        for (uint32_t u = 0u; u < 256u; ++u) col[u] = sk.s1_small[u][j];
        ocelot_v2_hybrid_encode_layer256(col, m_j, sig, kt);
        if (j == 0u) {
            memcpy(wire_out + pos, sig + 1u, m_j - 1u);
            pos += (m_j - 1u);
        } else {
            memcpy(wire_out + pos, sig, m_j);
            pos += m_j;
        }
    }
    const uint32_t param = v2_slpb8_pack_param(0u, 0u, 18u, 4u);
    v2_pack_header48(kt, prp, sk.vtc, static_cast<uint8_t>(OCELOT_SYNC_PROFILE_SLPB8),
                     static_cast<uint8_t>(OCELOT_SYNC_FLIGHT_1 | (jr_wire_flag & OCELOT_SYNC_WIRE_FLAG_JR_IRS)),
                     param, static_cast<uint32_t>(pos - 48u), wire_out);
    return pos;
}

size_t v2_slpb8_emit_f2(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    const V2Slpb8Sketch& sk_small,
    const V2Slpb8Sketch* sk_10k,
    const ocelot_sync_wire_req_t& req,
    uint8_t* wire_out,
    V2BumpArena& arena,
    uint8_t enc_jr_wire_flag) noexcept
{
    if (!kt || !prp || !wire_out) return 0u;
    const uint8_t jrf = static_cast<uint8_t>(
        (enc_jr_wire_flag | ((req.req_flags & OCELOT_SYNC_REQ_FLAG_JR_IRS) != 0u ? OCELOT_SYNC_WIRE_FLAG_JR_IRS : 0u)) &
        OCELOT_SYNC_WIRE_FLAG_JR_IRS);
    const uint8_t act_flags = static_cast<uint8_t>(req.req_flags & ~OCELOT_SYNC_REQ_FLAG_JR_IRS);
    if ((act_flags & OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND) != 0u) return 0u;
    const bool need_10k = ((act_flags & OCELOT_SYNC_REQ_FLAG_NEED_10K) != 0u);
    const bool has_s1   = ((act_flags & OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND) != 0u);

    if (!need_10k) {
        if (!has_s1 || sk_small.mode_10k) return 0u;
        const uint32_t R_req  = req.req_param_u32;
        const uint32_t nc_req = req.aux_u16;
        if (R_req < 64u || R_req > 996u || nc_req == 0u || nc_req > 24u) return 0u;

        const size_t mark = arena.mark();
        uint64_t* y_fold = arena.alloc_zero<uint64_t>(R_req, 64u);
        if (!y_fold) return 0u;
        for (uint32_t rf = 0u; rf < 996u; ++rf) {
            const uint32_t r = (R_req == 996u) ? rf : (rf % R_req);
            y_fold[r] ^= (sk_small.band996[rf] & kV2Gf48Mask);
        }
        size_t pos = 48u;
        for (uint32_t r = 0u; r + 1u < R_req; ++r) {
            v2_store_le48(wire_out + pos, y_fold[r]);
            pos += 6u;
        }
        for (uint32_t h = 0u; h < 18u; ++h) {
            v2_store_le48(wire_out + pos, sk_small.heavy24[h]);
            pos += 6u;
        }
        for (uint32_t c = 0u; c < nc_req; ++c) {
            v2_store_le48(wire_out + pos, sk_small.cube[c]);
            pos += 6u;
        }
        const uint32_t param = v2_slpb8_pack_param(R_req, nc_req, 18u, 4u);
        v2_pack_header48(kt, prp, sk_small.vtc, static_cast<uint8_t>(OCELOT_SYNC_PROFILE_SLPB8),
                         static_cast<uint8_t>(OCELOT_SYNC_FLIGHT_2 | jrf),
                         param, static_cast<uint32_t>(pos - 48u), wire_out);
        arena.rewind(mark);
        return pos;
    }

    if (has_s1 || !sk_10k || !sk_10k->mode_10k || req.aux_u16 != 0u) return 0u;
    uint32_t tier_10k = req.req_param_u32;
    if (tier_10k == 0u) tier_10k = OCELOT_SYNC_MAX_DIFF_10K;
    if (tier_10k <= OCELOT_SYNC_MAX_DIFF_SMALL || tier_10k > OCELOT_SYNC_MAX_DIFF_10K) return 0u;
    const size_t len = v2_slpb8_encode_frame(kt, prp, 0ULL, *sk_10k, tier_10k, wire_out, arena, 0u, 0u, jrf);
    if (len < 48u) return 0u;
    const uint32_t param = core_load_le32(wire_out + 8u);
    const uint32_t pay_b = core_load_le32(wire_out + 12u);
    const uint8_t  ff    = static_cast<uint8_t>(
        (wire_out[7] & ~OCELOT_SYNC_FLIGHT_MASK) | OCELOT_SYNC_FLIGHT_2 | OCELOT_SYNC_WIRE_FLAG_MODE_10K | jrf);
    v2_pack_header48(kt, prp, sk_10k->vtc, static_cast<uint8_t>(OCELOT_SYNC_PROFILE_SLPB8),
                     ff, param, pay_b, wire_out);
    return len;
}

static inline bool v2_dvtc_eq(const V2DualVtc& a, const V2DualVtc& b) noexcept {
    return a.lo == b.lo && a.hi == b.hi && a.g32 == b.g32 && a.cnt == b.cnt;
}

ocelot_status_t v2_slpb8_process_2flight(
    const OcelotKernelTable* kt,
    const OcelotV2PrpCtx* prp,
    uint64_t kseed,
    const V2Slpb8Sketch& local_small,
    const V2Slpb8Sketch* local_10k,
    V2FlightState& fst,
    const uint8_t* wire_in,
    size_t wire_len,
    uint8_t* req_out,
    size_t req_cap,
    size_t& req_written,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    uint32_t max_out,
    V2BumpArena& arena,
    uint8_t jr_req_flag,
    V2T5CDupResolveFn opt_dup_fn,
    const void* opt_dup_ctx) noexcept
{
    req_written = 0u;
    out_rem_cnt = 0u;
    out_loc_cnt = 0u;
    if (!kt || !prp || !wire_in) return OCELOT_INVALID_INPUT;
    if (req_cap > 0u && !req_out) return OCELOT_INVALID_INPUT;
    if (wire_len < OCELOT_SYNC_WIRE_HEADER_BYTES) return OCELOT_INCOMPLETE;

    const bool wire_is_10k = ((wire_in[7] & OCELOT_SYNC_WIRE_FLAG_MODE_10K) != 0u);
    const V2Slpb8Sketch& auth_local = (wire_is_10k && local_10k) ? *local_10k : local_small;
    ocelot_sync_wire_header_t hdr{};
    V2DualVtc dvtc{};
    const ocelot_status_t hst = v2_unpack_and_auth_header48(
        kt, prp, wire_in, wire_len, static_cast<uint8_t>(OCELOT_SYNC_PROFILE_SLPB8),
        auth_local.vtc, hdr, dvtc);
    if (hst != OCELOT_OK) return hst;
    if ((hdr.flight_flags & (OCELOT_SYNC_WIRE_FLAG_ANCHOR_ONLY | OCELOT_SYNC_WIRE_FLAG_PS24_ONLY)) != 0u) {
        return OCELOT_CORRUPT;
    }
    const uint8_t fl = hdr.flight_flags & OCELOT_SYNC_FLIGHT_MASK;

    const size_t mark = arena.mark();

    if (fl == OCELOT_SYNC_FLIGHT_1) {
        if (fst.phase != 0u) {
            arena.rewind(mark);
            return OCELOT_OUT_OF_ORDER;
        }
        if (wire_is_10k || hdr.payload_bytes != (192u + 168u + 32u + 1220u)) {
            arena.rewind(mark);
            return OCELOT_CORRUPT;
        }
        if (v2_slpb8_param_resv(hdr.param_u32) != 0u ||
            v2_slpb8_param_nlay(hdr.param_u32) != 18u || v2_slpb8_param_tier(hdr.param_u32) != 4u ||
            v2_slpb8_param_R(hdr.param_u32) != 0u || v2_slpb8_param_ncube(hdr.param_u32) != 0u) {
            arena.rewind(mark);
            return OCELOT_CORRUPT;
        }
        if (dvtc.is_zero()) {
            fst.phase = 0u;
            arena.rewind(mark);
            return OCELOT_OK;
        }

        uint64_t tmp_diff_ps[24];
        uint8_t  tmp_sign_small[168];
        size_t pos = 48u;
        for (unsigned r = 0u; r < 24u; ++r) {
            tmp_diff_ps[r] = core_load_le64(wire_in + pos) ^ local_small.ps24[r];
            pos += 8u;
        }
        memcpy(tmp_sign_small, wire_in + pos, 168u);
        pos += 168u;

        {
            uint64_t y_fast[64] = {};
            const ocelot_status_t pst = v2_slpb8_finalize_y(
                kt, prp, kseed, dvtc, tmp_diff_ps, local_small.sign_sk, tmp_sign_small, false,
                y_fast, 0u, 64u, out_remote, out_rem_cnt, out_local, out_loc_cnt, max_out, arena, opt_dup_fn, opt_dup_ctx);
            if (pst == OCELOT_OK || pst == OCELOT_CAPACITY || pst == OCELOT_BAD_STATE || pst == OCELOT_INVALID_INPUT) {
                if (pst == OCELOT_OK) fst.phase = 0u;
                arena.rewind(mark);
                return pst;
            }
        }

        /* Validate req_out BEFORE mutating fst so BUFFER_TOO_SMALL is 100% retry-safe (R1-P1-04) */
        if (!req_out || req_cap < 16u) {
            arena.rewind(mark);
            return OCELOT_BUFFER_TOO_SMALL;
        }

        uint64_t diff_par[4];
        for (unsigned i = 0u; i < 4u; ++i) {
            diff_par[i] = core_load_le64(wire_in + pos) ^ local_small.par_small[i];
            pos += 8u;
        }

        uint8_t* wchecks_diff = arena.alloc_zero<uint8_t>(20u * 256u, 64u);
        uint16_t* tmp_L16     = arena.alloc<uint16_t>(2048u, 64u);
        if (!wchecks_diff || !tmp_L16) {
            arena.rewind(mark);
            return OCELOT_CAPACITY;
        }

        for (uint32_t j = 0u; j < 18u; ++j) {
            const uint32_t m_j = kV2Slpb8Prof1K[j];
            uint8_t loc_col[256], loc_sig[256];
            for (uint32_t u = 0u; u < 256u; ++u) loc_col[u] = local_small.s1_small[u][j];
            ocelot_v2_hybrid_encode_layer256(loc_col, m_j, loc_sig, kt);
            uint8_t* dst_sig = wchecks_diff + j * 256u;
            if (j == 0u) {
                for (uint32_t r = 1u; r < 256u; ++r) {
                    dst_sig[r] = static_cast<uint8_t>(wire_in[pos + (r - 1u)] ^ loc_sig[r]);
                }
                pos += 255u;
                uint8_t acc = static_cast<uint8_t>((tmp_diff_ps[0] >> 48u) & 0xFFULL);
                for (uint32_t u = 1u; u < 256u; ++u) acc ^= dst_sig[u];
                dst_sig[0] = acc;
            } else {
                for (uint32_t r = 0u; r < m_j; ++r) {
                    dst_sig[r] = static_cast<uint8_t>(wire_in[pos + r] ^ loc_sig[r]);
                }
                pos += m_j;
            }
        }

        uint32_t n_odd = 0u;
        const bool ok_small = ocelot_v2_slpb8_recover_short_group(
            kt, diff_par, wchecks_diff, kV2Slpb8Prof1K, 18u, tmp_L16, 2048u, n_odd, arena);

        if (ok_small && n_odd <= OCELOT_SYNC_MAX_DIFF_SMALL) {
            if (n_odd > max_out) {
                arena.rewind(mark);
                return OCELOT_CAPACITY;
            }
            memcpy(fst.diff_ps, tmp_diff_ps, sizeof(tmp_diff_ps));
            memcpy(fst.sign_small, tmp_sign_small, sizeof(tmp_sign_small));
            fst.dvtc = dvtc;
            for (uint32_t i = 0u; i < n_odd; ++i) fst.odd_L_small[i] = tmp_L16[i];
            fst.n_odd_small = n_odd;
            fst.phase = 1u;

            uint32_t nc_req = (n_odd * n_odd) / 24576u + 8u;
            if (nc_req < 6u)  nc_req = 6u;
            if (nc_req > 24u) nc_req = 24u;
            uint32_t R_req = 996u;
            if (n_odd <= 260u) {
                R_req = ((n_odd + nc_req) * 140u) / 100u + 36u;
                if (R_req < 84u)  R_req = 84u;
                if (R_req > 498u) R_req = 498u; /* 498 divides 996 evenly (996 / 2)! */
            }

            fst.req_R_small  = R_req;
            fst.req_nc_small = nc_req;
            v2_pack_req16(kt, prp, static_cast<uint8_t>(OCELOT_SYNC_PROFILE_SLPB8),
                          static_cast<uint8_t>(OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND | (jr_req_flag & OCELOT_SYNC_REQ_FLAG_JR_IRS)), static_cast<uint16_t>(nc_req), R_req, req_out);
            req_written = 16u;
            arena.rewind(mark);
            return OCELOT_NEED_MORE;
        }

        if (!local_10k || !local_10k->mode_10k) {
            arena.rewind(mark);
            return OCELOT_CAPACITY;
        }
        fst.dvtc = dvtc;
        fst.phase = 2u;
        const uint32_t tier_10k = (max_out > OCELOT_SYNC_MAX_DIFF_SMALL && max_out <= OCELOT_SYNC_MAX_DIFF_10K)
            ? max_out : OCELOT_SYNC_MAX_DIFF_10K;
        v2_pack_req16(kt, prp, static_cast<uint8_t>(OCELOT_SYNC_PROFILE_SLPB8),
                      static_cast<uint8_t>(OCELOT_SYNC_REQ_FLAG_NEED_10K | (jr_req_flag & OCELOT_SYNC_REQ_FLAG_JR_IRS)), 0u, tier_10k, req_out);
        req_written = 16u;
        arena.rewind(mark);
        return OCELOT_NEED_MORE;
    }

    if (fl != OCELOT_SYNC_FLIGHT_2) {
        arena.rewind(mark);
        return (fl == OCELOT_SYNC_FLIGHT_STAGE_B) ? OCELOT_OUT_OF_ORDER : OCELOT_CORRUPT;
    }

    if (fst.phase == 1u) {
        if (wire_is_10k) {
            arena.rewind(mark);
            return OCELOT_CORRUPT;
        }
        /* Enforce sender snapshot continuity across Flight 1 -> Flight 2 (R1-P1-01) */
        if (!v2_dvtc_eq(dvtc, fst.dvtc)) {
            arena.rewind(mark);
            return OCELOT_SESSION_MISMATCH;
        }
        if (v2_slpb8_param_resv(hdr.param_u32) != 0u ||
            v2_slpb8_param_nlay(hdr.param_u32) != 18u ||
            v2_slpb8_param_tier(hdr.param_u32) != 4u) {
            arena.rewind(mark);
            return OCELOT_CORRUPT;
        }
        const uint32_t R_band = v2_slpb8_param_R(hdr.param_u32);
        const uint32_t n_cube = v2_slpb8_param_ncube(hdr.param_u32);
        if (R_band != fst.req_R_small || n_cube != fst.req_nc_small) {
            arena.rewind(mark);
            return OCELOT_CORRUPT;
        }
        const size_t exp_pay = static_cast<size_t>((R_band - 1u) + 18u + n_cube) * 6u;
        if (hdr.payload_bytes != exp_pay) {
            arena.rewind(mark);
            return OCELOT_CORRUPT;
        }

        uint64_t* Y_band = arena.alloc_zero<uint64_t>(R_band, 64u);
        uint64_t* X_odd  = arena.alloc_zero<uint64_t>(2048u, 64u);
        uint32_t* hid_L  = arena.alloc<uint32_t>(64u, 64u);
        uint64_t* X_hid  = arena.alloc<uint64_t>(64u, 64u);
        uint64_t* y_rec  = arena.alloc<uint64_t>(max_out + 128u, 64u);
        if (!Y_band || !X_odd || !hid_L || !X_hid || !y_rec) {
            arena.rewind(mark);
            return OCELOT_CAPACITY;
        }

        for (uint32_t rf = 0u; rf < 996u; ++rf) {
            const uint32_t r = (R_band == 996u) ? rf : (rf % R_band);
            Y_band[r] ^= (local_small.band996[rf] & kV2Gf48Mask);
        }
        size_t pos = 48u;
        uint64_t xor_rows = fst.diff_ps[0] & kV2Gf48Mask;
        for (uint32_t r = 0u; r + 1u < R_band; ++r) {
            Y_band[r] ^= (v2_load_le48(wire_in + pos) & kV2Gf48Mask);
            xor_rows ^= Y_band[r];
            pos += 6u;
        }
        Y_band[R_band - 1u] = xor_rows & kV2Gf48Mask;

        uint64_t H_diff[18];
        for (uint32_t h = 0u; h < 18u; ++h) {
            H_diff[h] = (v2_load_le48(wire_in + pos) ^ local_small.heavy24[h]) & kV2Gf48Mask;
            pos += 6u;
        }
        uint64_t C_diff[24] = {};
        for (uint32_t c = 0u; c < n_cube; ++c) {
            C_diff[c] = (v2_load_le48(wire_in + pos) ^ local_small.cube[c]) & kV2Gf48Mask;
            pos += 6u;
        }

        uint32_t n_hid = 0u;
        if (!ocelot_v2_slpb8_solve_band_gf4(kt, Y_band, R_band, H_diff, 18u, false,
                                            fst.odd_L_small, fst.n_odd_small, X_odd,
                                            hid_L, X_hid, n_hid, arena)) {
            arena.rewind(mark);
            return OCELOT_STALLED;
        }

        uint32_t y_cnt = 0u;
        if (!v2_slpb8_recover_cubes(kt, C_diff, n_cube, false, 0u,
                                    fst.odd_L_small, X_odd, fst.n_odd_small,
                                    hid_L, X_hid, n_hid, y_rec, max_out + 128u, y_cnt, arena)) {
            arena.rewind(mark);
            return OCELOT_STALLED;
        }

        ocelot_status_t st = v2_slpb8_finalize_y(
            kt, prp, kseed, fst.dvtc, fst.diff_ps, local_small.sign_sk, fst.sign_small, false,
            y_rec, y_cnt, max_out + 128u, out_remote, out_rem_cnt, out_local, out_loc_cnt, max_out, arena, opt_dup_fn, opt_dup_ctx);
        if (st == OCELOT_NEED_MORE) st = OCELOT_STALLED;
        if (st == OCELOT_OK) fst.phase = 0u;
        arena.rewind(mark);
        return st;
    }

    if (fst.phase == 2u) {
        /* Complete 10K Flight 2: exact 2-sender-frame completion (R1-P0-15) */
        if (!local_10k || !wire_is_10k) {
            arena.rewind(mark);
            return OCELOT_CORRUPT;
        }
        if (!v2_dvtc_eq(dvtc, fst.dvtc)) {
            arena.rewind(mark);
            return OCELOT_SESSION_MISMATCH;
        }
        ocelot_status_t st = v2_slpb8_decode_body_checked(
            kt, prp, kseed, *local_10k, hdr, dvtc, wire_in,
            out_remote, out_rem_cnt, out_local, out_loc_cnt, max_out, arena, opt_dup_fn, opt_dup_ctx);
        if (st == OCELOT_NEED_MORE) st = OCELOT_STALLED;
        if (st == OCELOT_OK) fst.phase = 0u;
        arena.rewind(mark);
        return st;
    }

    arena.rewind(mark);
    return OCELOT_OUT_OF_ORDER;
}

} // namespace ocelot

/* ==========================================================================
 * 5. Public `OCELOT_2.0` C99 ABI Entry Points (20 Exports, Zero Heap)
 * ========================================================================== */

namespace {

static constexpr uint32_t kV2ValidFlagsMask = (OCELOT_SYNC_FLAG_JR_IRS | OCELOT_SYNC_FLAG_TWO_FLIGHT);
static constexpr uint64_t kV2MaxSetCardinality = (1ULL << 60u);

static bool v2_is_known_isa_u32(uint32_t raw_isa) noexcept {
    switch (raw_isa) {
        case 0u: /* OCELOT_ISA_AUTO */
        case 1u: /* OCELOT_ISA_SCALAR */
        case 2u: /* OCELOT_ISA_SSSE3 */
        case 3u: /* OCELOT_ISA_AVX2 */
        case 4u: /* OCELOT_ISA_AVX2_GFNI */
        case 5u: /* OCELOT_ISA_AVX512 */
        case 6u: /* OCELOT_ISA_AVX512_GFNI_VAES */
        case 7u: /* OCELOT_ISA_NEON_V80 */
        case 8u: /* OCELOT_ISA_NEON_PMULL */
        case 9u: /* OCELOT_ISA_WASM_SIMD128 */
            return true;
        default:
            return false;
    }
}

static ocelot_status_t v2_validate_config(const ocelot_sync_config_t* cfg) noexcept {
    if (!cfg) return OCELOT_INVALID_INPUT;
    if (cfg->struct_bytes != sizeof(ocelot_sync_config_t)) return OCELOT_INVALID_SIZE;
    if (cfg->api_version != OCELOT_API_VERSION) return OCELOT_INVALID_INPUT;
    if ((cfg->flags & ~kV2ValidFlagsMask) != 0u) return OCELOT_UNSUPPORTED_FLAGS;
    if (cfg->reserved0 != 0u) return OCELOT_RESERVED_NONZERO;
    for (size_t i = 0u; i < sizeof(cfg->reserved_pad); ++i) {
        if (cfg->reserved_pad[i] != 0u) return OCELOT_RESERVED_NONZERO;
    }
    if (cfg->exporter_bytes != 0u && cfg->exporter_bytes != 32u) return OCELOT_INVALID_SIZE;
    if (cfg->max_diff > OCELOT_SYNC_MAX_DIFF_10K) return OCELOT_INVALID_SIZE;

    switch (cfg->profile) {
        case OCELOT_SYNC_PROFILE_SLPB8:
        case OCELOT_SYNC_PROFILE_INDEXED46:
            if (cfg->key_bytes != 8u) return OCELOT_UNSUPPORTED_PROFILE;
            break;
        case OCELOT_SYNC_PROFILE_CYCLIC32:
        case OCELOT_SYNC_PROFILE_LOOKUP32:
            if (cfg->key_bytes != 32u) return OCELOT_UNSUPPORTED_PROFILE;
            break;
        default:
            return OCELOT_UNSUPPORTED_PROFILE;
    }

    /* Validate raw uint32_t selector BEFORE enum conversion (R1-P0-12) */
    if (!v2_is_known_isa_u32(cfg->isa_override)) return OCELOT_UNSUPPORTED_ISA;
    ocelot_status_t isa_st = OCELOT_OK;
    (void)ocelot::ocelot_resolve_kernels(static_cast<ocelot_isa_t>(cfg->isa_override), &isa_st);
    if (isa_st != OCELOT_OK) return isa_st;
    return OCELOT_OK;
}

static bool v2_spans_overlap(const void* a, size_t a_len, const void* b, size_t b_len) noexcept {
    if (a_len == 0u || b_len == 0u || !a || !b) return false;
    const uintptr_t pa = reinterpret_cast<uintptr_t>(a);
    const uintptr_t pb = reinterpret_cast<uintptr_t>(b);
    if (pa == pb) return true;
    return (pa < pb) ? ((pb - pa) < a_len) : ((pa - pb) < b_len);
}

struct V2ScopedBusy {
    uint32_t* depth_ptr;
    bool      acquired;

    explicit V2ScopedBusy(uint32_t& depth) noexcept : depth_ptr(&depth), acquired(false) {
        if (__atomic_exchange_n(depth_ptr, 1u, __ATOMIC_ACQ_REL) == 0u) {
            acquired = true;
        }
    }
    ~V2ScopedBusy() noexcept {
        if (acquired) {
            __atomic_store_n(depth_ptr, 0u, __ATOMIC_RELEASE);
        }
    }
};

static uint64_t v2_encoder_ingested_count(const ocelot_sync_encoder_t* enc) noexcept {
    if (enc->cfg.profile == OCELOT_SYNC_PROFILE_SLPB8) {
        return static_cast<uint64_t>(enc->slpb_small.vtc.cnt);
    }
    if (enc->cfg.profile == OCELOT_SYNC_PROFILE_INDEXED46) {
        return static_cast<uint64_t>(enc->t3_small.full_vtc64.cnt);
    }
    return static_cast<uint64_t>(enc->t5_small.full_vtc32.cnt);
}

static uint64_t v2_decoder_ingested_count(const ocelot_sync_decoder_t* dec) noexcept {
    if (dec->cfg.profile == OCELOT_SYNC_PROFILE_SLPB8) {
        return static_cast<uint64_t>(dec->slpb_small.vtc.cnt);
    }
    if (dec->cfg.profile == OCELOT_SYNC_PROFILE_INDEXED46) {
        return static_cast<uint64_t>(dec->t3_small.full_vtc64.cnt);
    }
    return static_cast<uint64_t>(dec->t5_small.full_vtc32.cnt);
}

static uint32_t v2_next_pow2_ht(uint32_t max_keys, bool& ok_out) noexcept {
    ok_out = true;
    if (max_keys == 0u) return 0u;
    if (max_keys > (1u << 26u)) { ok_out = false; return 0u; }
    const uint64_t min_cap = static_cast<uint64_t>(max_keys) * 2ULL;
    uint32_t cap = 64u;
    while (static_cast<uint64_t>(cap) < min_cap) {
        if (cap >= (1u << 27u)) { ok_out = false; return 0u; }
        cap <<= 1u;
    }
    return cap;
}

struct V2ArenaPlanner {
    uint8_t* base;
    size_t   cap;
    size_t   off;
    bool     sizing_only;
    bool     overflow;

    void init_sizing() noexcept { base = nullptr; cap = 0u; off = 0u; sizing_only = true; overflow = false; }
    void init_arena(void* p, size_t bytes) noexcept {
        base = static_cast<uint8_t*>(p);
        cap = bytes;
        off = 0u;
        sizing_only = false;
        overflow = false;
    }

    void* slice(size_t count, size_t elem_bytes, size_t align = 64u) noexcept {
        if (overflow) return nullptr;
        if (count == 0u || elem_bytes == 0u) return sizing_only ? nullptr : (base + off);
        if (count > (~static_cast<size_t>(0)) / elem_bytes) { overflow = true; return nullptr; }
        const size_t bytes = count * elem_bytes;
        const size_t mask = align - 1u;
        if (off > (~static_cast<size_t>(0)) - mask) { overflow = true; return nullptr; }
        const size_t aligned = (off + mask) & ~mask;
        if (aligned > (~static_cast<size_t>(0)) - bytes) { overflow = true; return nullptr; }
        const size_t next = aligned + bytes;
        if (!sizing_only && next > cap) { overflow = true; return nullptr; }
        off = next;
        if (sizing_only) return nullptr;
        void* ptr = base + aligned;
        memset(ptr, 0, bytes);
        return ptr;
    }
};

static void v2_plan_slpb8_sketch(V2ArenaPlanner& pl, ocelot::V2Slpb8Sketch* sk, bool mode_10k) noexcept {
    const uint32_t stride = mode_10k ? 4368u : 448u;
    uint8_t* cbins = static_cast<uint8_t*>(pl.slice(3u * stride, 1u, 64u));
    if (!mode_10k) {
        auto* s1 = reinterpret_cast<uint8_t (*)[32]>(pl.slice(256u, 32u, 64u));
        uint64_t* b9 = static_cast<uint64_t*>(pl.slice(1000u, sizeof(uint64_t), 64u));
        if (sk) {
            sk->mode_10k = false;
            sk->sign_sk.has_fine = false;
            sk->sign_sk.stride = stride;
            sk->sign_sk.c_bins = cbins;
            sk->s1_small = s1;
            sk->band996 = b9;
            sk->s1_10k = nullptr;
            sk->par_10k = nullptr;
            sk->band10k = nullptr;
            sk->heavy10k = nullptr;
            sk->cube10k = nullptr;
        }
    } else {
        auto* s1_10 = reinterpret_cast<uint8_t (*)[256][16]>(pl.slice(16u, 256u * 16u, 64u));
        auto* p10   = reinterpret_cast<uint64_t (*)[4]>(pl.slice(16u, 4u * sizeof(uint64_t), 64u));
        auto* b10   = reinterpret_cast<uint64_t (*)[1400]>(pl.slice(8u, 1400u * sizeof(uint64_t), 64u));
        auto* h10   = reinterpret_cast<uint64_t (*)[24]>(pl.slice(8u, 24u * sizeof(uint64_t), 64u));
        auto* c10   = reinterpret_cast<uint64_t (*)[24]>(pl.slice(8u, 24u * sizeof(uint64_t), 64u));
        if (sk) {
            sk->mode_10k = true;
            sk->sign_sk.has_fine = true;
            sk->sign_sk.stride = stride;
            sk->sign_sk.c_bins = cbins;
            sk->s1_small = nullptr;
            sk->band996 = nullptr;
            sk->s1_10k = s1_10;
            sk->par_10k = p10;
            sk->band10k = b10;
            sk->heavy10k = h10;
            sk->cube10k = c10;
        }
    }
}

static void v2_compute_t3_t5_dims(
    const ocelot_sync_config_t& cfg,
    bool mode_10k,
    uint32_t& out_R,
    int32_t& out_H) noexcept
{
    if (cfg.max_diff == 0u) {
        out_R = 0u;
        out_H = 0;
        return;
    }
    const bool two_fl = ((cfg.flags & OCELOT_SYNC_FLAG_TWO_FLIGHT) != 0u);
    /* Always compute all 24 Vandermonde heavy rows so every small-tier planner request is populated (R1-P1-05) */
    out_H = 24;
    if (!mode_10k) {
        if (two_fl) {
            out_R = 1024u;
        } else {
            uint32_t d_eff = (cfg.max_diff < OCELOT_SYNC_MAX_DIFF_SMALL) ? cfg.max_diff : OCELOT_SYNC_MAX_DIFF_SMALL;
            if (d_eff < 24u) d_eff = 24u;
            uint32_t r_s = 0u, h_s = 0u;
            ocelot::v2_t5_plan_exact_band(d_eff, 1024u, r_s, h_s);
            out_R = (r_s < 64u) ? 64u : r_s;
        }
    } else {
        out_R = 10800u;
    }
}

static bool v2_layout_encoder(
    V2ArenaPlanner& pl,
    const ocelot_sync_config_t& cfg,
    ocelot_sync_encoder_t* enc_opt) noexcept
{
    ocelot_sync_encoder_t* enc = static_cast<ocelot_sync_encoder_t*>(pl.slice(1u, sizeof(ocelot_sync_encoder_t), 64u));
    if (!pl.sizing_only && !enc) return false;

    const bool has_10k = (cfg.max_diff > OCELOT_SYNC_MAX_DIFF_SMALL);
    if (enc) {
        enc->has_10k = has_10k;
        enc->use_jr_flag = ((cfg.flags & OCELOT_SYNC_FLAG_JR_IRS) != 0u);
    }

    if (cfg.profile == OCELOT_SYNC_PROFILE_SLPB8) {
        v2_plan_slpb8_sketch(pl, enc ? &enc->slpb_small : nullptr, false);
        if (has_10k) v2_plan_slpb8_sketch(pl, enc ? &enc->slpb_10k : nullptr, true);
    } else if (cfg.profile == OCELOT_SYNC_PROFILE_INDEXED46) {
        v2_plan_slpb8_sketch(pl, enc ? &enc->t3_small.stage_a : nullptr, false);
        uint32_t rs = 0u; int32_t hs = 0;
        v2_compute_t3_t5_dims(cfg, false, rs, hs);
        uint32_t* pbs = (rs > 0u) ? static_cast<uint32_t*>(pl.slice(rs, sizeof(uint32_t), 64u)) : nullptr;
        if (enc) { enc->t3_small.R_pay = rs; enc->t3_small.H_pay = hs; enc->t3_small.pay_band = pbs; }
        if (has_10k) {
            v2_plan_slpb8_sketch(pl, enc ? &enc->t3_10k.stage_a : nullptr, true);
            uint32_t r10 = 0u; int32_t h10 = 0;
            v2_compute_t3_t5_dims(cfg, true, r10, h10);
            uint32_t* pb10 = (r10 > 0u) ? static_cast<uint32_t*>(pl.slice(r10, sizeof(uint32_t), 64u)) : nullptr;
            if (enc) { enc->t3_10k.R_pay = r10; enc->t3_10k.H_pay = h10; enc->t3_10k.pay_band = pb10; }
        }
    } else {
        const bool is_t5c = (cfg.profile == OCELOT_SYNC_PROFILE_LOOKUP32);
        v2_plan_slpb8_sketch(pl, enc ? &enc->t5_small.stage_a : nullptr, false);
        uint32_t rs = 0u; int32_t hs = 0;
        v2_compute_t3_t5_dims(cfg, false, rs, hs);
        ocelot::V2Pay24* bys = (rs > 0u) ? static_cast<ocelot::V2Pay24*>(pl.slice(rs, sizeof(ocelot::V2Pay24), 64u)) : nullptr;
        if (enc) { enc->t5_small.is_t5c = is_t5c; enc->t5_small.R_band = rs; enc->t5_small.H_rows = hs; enc->t5_small.band_y = bys; }
        if (has_10k) {
            v2_plan_slpb8_sketch(pl, enc ? &enc->t5_10k.stage_a : nullptr, true);
            uint32_t r10 = 0u; int32_t h10 = 0;
            v2_compute_t3_t5_dims(cfg, true, r10, h10);
            ocelot::V2Pay24* by10 = (r10 > 0u) ? static_cast<ocelot::V2Pay24*>(pl.slice(r10, sizeof(ocelot::V2Pay24), 64u)) : nullptr;
            if (enc) { enc->t5_10k.is_t5c = is_t5c; enc->t5_10k.R_band = r10; enc->t5_10k.H_rows = h10; enc->t5_10k.band_y = by10; }
        }
    }

    const size_t scr_bytes = has_10k ? 1048576u : 524288u;
    uint8_t* scr = static_cast<uint8_t*>(pl.slice(scr_bytes, 1u, 64u));
    if (enc) { enc->scratch_base = scr; enc->scratch_bytes = scr_bytes; }
    (void)enc_opt;
    return !pl.overflow;
}

static bool v2_layout_decoder(
    V2ArenaPlanner& pl,
    const ocelot_sync_config_t& cfg) noexcept
{
    ocelot_sync_decoder_t* dec = static_cast<ocelot_sync_decoder_t*>(pl.slice(1u, sizeof(ocelot_sync_decoder_t), 64u));
    if (!pl.sizing_only && !dec) return false;

    const bool has_10k = (cfg.max_diff > OCELOT_SYNC_MAX_DIFF_SMALL);
    if (dec) {
        dec->has_10k = has_10k;
        dec->use_jr_flag = ((cfg.flags & OCELOT_SYNC_FLAG_JR_IRS) != 0u);
        dec->max_out_cap = cfg.max_diff;
    }

    if (cfg.max_keys > 0u &&
        (cfg.profile == OCELOT_SYNC_PROFILE_INDEXED46 || cfg.profile == OCELOT_SYNC_PROFILE_LOOKUP32)) {
        bool ok_ht = false;
        const uint32_t cap = v2_next_pow2_ht(cfg.max_keys, ok_ht);
        if (!ok_ht) return false;
        uint64_t* tags  = static_cast<uint64_t*>(pl.slice(cap, sizeof(uint64_t), 64u));
        uint8_t*  vals  = static_cast<uint8_t*>(pl.slice(cap, cfg.key_bytes, 64u));
        uint32_t* phead = static_cast<uint32_t*>(pl.slice(cap, sizeof(uint32_t), 64u));
        uint32_t* pprev = static_cast<uint32_t*>(pl.slice(cap, sizeof(uint32_t), 64u));
        uint32_t* pnext = static_cast<uint32_t*>(pl.slice(cap, sizeof(uint32_t), 64u));
        if (dec) {
            dec->local_ht.cap         = cap;
            dec->local_ht.mask        = cap - 1u;
            dec->local_ht.count       = 0u;
            dec->local_ht.max_keys    = cfg.max_keys;
            dec->local_ht.key_bytes   = cfg.key_bytes;
            dec->local_ht.tags        = tags;
            dec->local_ht.vals        = vals;
            dec->local_ht.prefix_head = phead;
            dec->local_ht.prefix_prev = pprev;
            dec->local_ht.prefix_next = pnext;
        }
    }

    if (cfg.profile == OCELOT_SYNC_PROFILE_SLPB8) {
        v2_plan_slpb8_sketch(pl, dec ? &dec->slpb_small : nullptr, false);
        if (has_10k) v2_plan_slpb8_sketch(pl, dec ? &dec->slpb_10k : nullptr, true);
    } else if (cfg.profile == OCELOT_SYNC_PROFILE_INDEXED46) {
        v2_plan_slpb8_sketch(pl, dec ? &dec->t3_small.stage_a : nullptr, false);
        uint32_t rs = 0u; int32_t hs = 0;
        v2_compute_t3_t5_dims(cfg, false, rs, hs);
        uint32_t* pbs = (rs > 0u) ? static_cast<uint32_t*>(pl.slice(rs, sizeof(uint32_t), 64u)) : nullptr;
        if (dec) { dec->t3_small.R_pay = rs; dec->t3_small.H_pay = hs; dec->t3_small.pay_band = pbs; }
        if (has_10k) {
            v2_plan_slpb8_sketch(pl, dec ? &dec->t3_10k.stage_a : nullptr, true);
            uint32_t r10 = 0u; int32_t h10 = 0;
            v2_compute_t3_t5_dims(cfg, true, r10, h10);
            uint32_t* pb10 = (r10 > 0u) ? static_cast<uint32_t*>(pl.slice(r10, sizeof(uint32_t), 64u)) : nullptr;
            if (dec) { dec->t3_10k.R_pay = r10; dec->t3_10k.H_pay = h10; dec->t3_10k.pay_band = pb10; }
        }
    } else {
        const bool is_t5c = (cfg.profile == OCELOT_SYNC_PROFILE_LOOKUP32);
        v2_plan_slpb8_sketch(pl, dec ? &dec->t5_small.stage_a : nullptr, false);
        uint32_t rs = 0u; int32_t hs = 0;
        v2_compute_t3_t5_dims(cfg, false, rs, hs);
        ocelot::V2Pay24* bys = (rs > 0u) ? static_cast<ocelot::V2Pay24*>(pl.slice(rs, sizeof(ocelot::V2Pay24), 64u)) : nullptr;
        if (dec) { dec->t5_small.is_t5c = is_t5c; dec->t5_small.R_band = rs; dec->t5_small.H_rows = hs; dec->t5_small.band_y = bys; }
        if (has_10k) {
            v2_plan_slpb8_sketch(pl, dec ? &dec->t5_10k.stage_a : nullptr, true);
            uint32_t r10 = 0u; int32_t h10 = 0;
            v2_compute_t3_t5_dims(cfg, true, r10, h10);
            ocelot::V2Pay24* by10 = (r10 > 0u) ? static_cast<ocelot::V2Pay24*>(pl.slice(r10, sizeof(ocelot::V2Pay24), 64u)) : nullptr;
            if (dec) { dec->t5_10k.is_t5c = is_t5c; dec->t5_10k.R_band = r10; dec->t5_10k.H_rows = h10; dec->t5_10k.band_y = by10; }
        }
    }

    uint32_t* ol_sm = static_cast<uint32_t*>(pl.slice(2048u, sizeof(uint32_t), 64u));
    const size_t sa_cap = static_cast<size_t>(cfg.max_diff) + 16u;
    uint64_t* sa_r = static_cast<uint64_t*>(pl.slice(sa_cap, sizeof(uint64_t), 64u));
    uint64_t* sa_l = static_cast<uint64_t*>(pl.slice(sa_cap, sizeof(uint64_t), 64u));

    const size_t out_cap = (cfg.max_diff > 0u) ? cfg.max_diff : 1u;
    uint8_t* fr = static_cast<uint8_t*>(pl.slice(out_cap, cfg.key_bytes, 64u));
    uint8_t* fl = static_cast<uint8_t*>(pl.slice(out_cap, cfg.key_bytes, 64u));

    /* 20 MiB 10K scratch bounds worst-case dense Mod-4 sign fallback (R1-P2-03) */
    const size_t scr_bytes = has_10k ? 20971520u : 2097152u;
    uint8_t* scr = static_cast<uint8_t*>(pl.slice(scr_bytes, 1u, 64u));

    if (dec) {
        dec->fstate.odd_L_small = ol_sm;
        dec->fstate.stage_a_rem = sa_r;
        dec->fstate.stage_a_loc = sa_l;
        dec->final_remote       = fr;
        dec->final_local        = fl;
        dec->scratch_base       = scr;
        dec->scratch_bytes      = scr_bytes;
    }
    return !pl.overflow;
}

struct V2MtIngestCtx {
    const ocelot_sync_config_t* cfg;
    const uint8_t*            keys;
    size_t                    key_count;
    uint32_t                  eff_threads;
    uint8_t*                  worker_arenas;
    size_t                    per_worker_bytes;
    ocelot_sync_encoder_t**     worker_encs;
    uint32_t*                 started;
    uint32_t*                 completed;
    uint32_t                  bad_callback;
};

static void v2_mt_worker_cb(void* ctx_ptr, uint32_t tid, uint32_t tcount) noexcept {
    V2MtIngestCtx* ctx = static_cast<V2MtIngestCtx*>(ctx_ptr);
    if (!ctx || tid >= ctx->eff_threads || tcount != ctx->eff_threads) {
        if (ctx) __atomic_store_n(&ctx->bad_callback, 1u, __ATOMIC_RELEASE);
        return;
    }
    if (__atomic_exchange_n(&ctx->started[tid], 1u, __ATOMIC_ACQ_REL) != 0u) {
        __atomic_store_n(&ctx->bad_callback, 1u, __ATOMIC_RELEASE);
        return;
    }
    /* Overflow-free 32/64-bit quotient + remainder partition (R1-P0-04) */
    const size_t nt    = static_cast<size_t>(ctx->eff_threads);
    const size_t q     = ctx->key_count / nt;
    const size_t rem   = ctx->key_count % nt;
    const size_t t_sz  = static_cast<size_t>(tid);
    const size_t start = t_sz * q + ((t_sz < rem) ? t_sz : rem);
    const size_t len   = q + ((t_sz < rem) ? 1u : 0u);
    if (len > 0u) {
        const uint8_t* slice_keys = ctx->keys + start * ctx->cfg->key_bytes;
        if (ocelot_sync_encoder_ingest_batch(ctx->worker_encs[tid], slice_keys, len) != OCELOT_OK) {
            __atomic_store_n(&ctx->bad_callback, 1u, __ATOMIC_RELEASE);
            return;
        }
    }
    __atomic_store_n(&ctx->completed[tid], 1u, __ATOMIC_RELEASE);
}

static ocelot_status_t v2_encoder_init_impl(
    const ocelot_sync_config_t& cfg_copy,
    void* arena,
    size_t arena_bytes,
    ocelot_sync_encoder_t** encoder_out) noexcept
{
    if ((reinterpret_cast<uintptr_t>(arena) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) != 0u) {
        return OCELOT_UNALIGNED_ARENA;
    }
    size_t req = 0u;
    const ocelot_status_t st = ocelot_sync_encoder_workspace_bytes(&cfg_copy, &req);
    if (st != OCELOT_OK) return st;
    if (arena_bytes < req) return OCELOT_BUFFER_TOO_SMALL;

    ocelot_status_t isa_st = OCELOT_OK;
    const ocelot::OcelotKernelTable* kt =
        ocelot::ocelot_resolve_kernels(static_cast<ocelot_isa_t>(cfg_copy.isa_override), &isa_st);
    if (isa_st != OCELOT_OK || !kt) return OCELOT_UNSUPPORTED_ISA;

    V2ArenaPlanner pl{};
    pl.init_arena(arena, arena_bytes);
    if (!v2_layout_encoder(pl, cfg_copy, nullptr)) return OCELOT_BUFFER_TOO_SMALL;

    ocelot_sync_encoder_t* enc = static_cast<ocelot_sync_encoder_t*>(arena);
    enc->cfg = cfg_copy;
    enc->arena_bytes = arena_bytes;
    enc->kt = kt;
    enc->busy_depth = 0u;

    ocelot::ocelot_v2_prp_ctx_init(
        &enc->prp, &enc->kseed, cfg_copy.session_id,
        (cfg_copy.exporter_bytes == 32u) ? cfg_copy.channel_exporter : nullptr,
        cfg_copy.exporter_bytes);

    *encoder_out = enc;
    return OCELOT_OK;
}

static ocelot_status_t v2_decoder_init_impl(
    const ocelot_sync_config_t& cfg_copy,
    void* arena,
    size_t arena_bytes,
    ocelot_sync_decoder_t** decoder_out) noexcept
{
    if ((reinterpret_cast<uintptr_t>(arena) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) != 0u) {
        return OCELOT_UNALIGNED_ARENA;
    }
    size_t req = 0u;
    const ocelot_status_t st = ocelot_sync_decoder_workspace_bytes(&cfg_copy, &req);
    if (st != OCELOT_OK) return st;
    if (arena_bytes < req) return OCELOT_BUFFER_TOO_SMALL;

    ocelot_status_t isa_st = OCELOT_OK;
    const ocelot::OcelotKernelTable* kt =
        ocelot::ocelot_resolve_kernels(static_cast<ocelot_isa_t>(cfg_copy.isa_override), &isa_st);
    if (isa_st != OCELOT_OK || !kt) return OCELOT_UNSUPPORTED_ISA;

    V2ArenaPlanner pl{};
    pl.init_arena(arena, arena_bytes);
    if (!v2_layout_decoder(pl, cfg_copy)) return OCELOT_BUFFER_TOO_SMALL;

    ocelot_sync_decoder_t* dec = static_cast<ocelot_sync_decoder_t*>(arena);
    dec->cfg = cfg_copy;
    dec->arena_bytes = arena_bytes;
    dec->kt = kt;
    dec->lookup_fn = nullptr;
    dec->lookup_ctx = nullptr;
    dec->busy_depth = 0u;
    if (dec->local_ht.cap > 0u) {
        dec->local_ht.clear();
    }

    ocelot::ocelot_v2_prp_ctx_init(
        &dec->prp, &dec->kseed, cfg_copy.session_id,
        (cfg_copy.exporter_bytes == 32u) ? cfg_copy.channel_exporter : nullptr,
        cfg_copy.exporter_bytes);

    *decoder_out = dec;
    return OCELOT_OK;
}

} // namespace

extern "C" {

ocelot_status_t ocelot_sync_config_init(ocelot_sync_config_t* config_out, size_t struct_bytes) {
    if (!config_out) return OCELOT_INVALID_INPUT;
    if (struct_bytes != sizeof(ocelot_sync_config_t)) return OCELOT_INVALID_SIZE;
    memset(config_out, 0, sizeof(*config_out));
    config_out->struct_bytes = static_cast<uint32_t>(sizeof(ocelot_sync_config_t));
    config_out->api_version  = OCELOT_API_VERSION;
    config_out->profile      = OCELOT_SYNC_PROFILE_SLPB8;
    config_out->flags        = 0u;
    config_out->isa_override = OCELOT_ISA_AUTO;
    config_out->key_bytes    = 8u;
    config_out->max_keys     = 0u;
    config_out->max_diff     = OCELOT_SYNC_MAX_DIFF_SMALL;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_workspace_bytes(const ocelot_sync_config_t* config, size_t* bytes_out) {
    if (!bytes_out) return OCELOT_INVALID_INPUT;
    const ocelot_status_t st = v2_validate_config(config);
    if (st != OCELOT_OK) return st;
    V2ArenaPlanner pl{};
    pl.init_sizing();
    if (!v2_layout_encoder(pl, *config, nullptr)) return OCELOT_INVALID_SIZE;
    *bytes_out = (pl.off + 63u) & ~static_cast<size_t>(63u);
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_mt_scratch_bytes(
    const ocelot_sync_config_t* config,
    uint32_t num_threads,
    size_t* bytes_out)
{
    if (!bytes_out) return OCELOT_INVALID_INPUT;
    if (num_threads == 0u || num_threads > 1024u) return OCELOT_INVALID_SIZE;
    size_t enc_ws = 0u;
    const ocelot_status_t st = ocelot_sync_encoder_workspace_bytes(config, &enc_ws);
    if (st != OCELOT_OK) return st;
    if (num_threads == 1u) {
        *bytes_out = 64u;
        return OCELOT_OK;
    }
    V2ArenaPlanner pl{};
    pl.init_sizing();
    (void)pl.slice(num_threads, sizeof(ocelot_sync_encoder_t*), 64u);
    (void)pl.slice(num_threads, sizeof(uint32_t), 64u);
    (void)pl.slice(num_threads, sizeof(uint32_t), 64u);
    (void)pl.slice(num_threads, enc_ws, 64u);
    if (pl.overflow) return OCELOT_INVALID_SIZE;
    *bytes_out = (pl.off + 63u) & ~static_cast<size_t>(63u);
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_decoder_workspace_bytes(const ocelot_sync_config_t* config, size_t* bytes_out) {
    if (!bytes_out) return OCELOT_INVALID_INPUT;
    const ocelot_status_t st = v2_validate_config(config);
    if (st != OCELOT_OK) return st;
    V2ArenaPlanner pl{};
    pl.init_sizing();
    if (!v2_layout_decoder(pl, *config)) return OCELOT_INVALID_SIZE;
    *bytes_out = (pl.off + 63u) & ~static_cast<size_t>(63u);
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_frame_bytes_bound(const ocelot_sync_config_t* config, size_t* bytes_out) {
    if (!bytes_out) return OCELOT_INVALID_INPUT;
    const ocelot_status_t st = v2_validate_config(config);
    if (st != OCELOT_OK) return st;
    const bool has_10k = (config->max_diff > OCELOT_SYNC_MAX_DIFF_SMALL);
    size_t bound = 0u;
    if (config->profile == OCELOT_SYNC_PROFILE_SLPB8) {
        bound = has_10k ? 114688u : 12288u;
    } else if (config->profile == OCELOT_SYNC_PROFILE_INDEXED46) {
        bound = has_10k ? 163840u : 16384u;
    } else {
        bound = has_10k ? 458752u : 49152u;
    }
    *bytes_out = bound;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_init(
    const ocelot_sync_config_t* config,
    void* arena,
    size_t arena_bytes,
    ocelot_sync_encoder_t** encoder_out)
{
    if (!config || !arena || !encoder_out) return OCELOT_INVALID_INPUT;
    if (v2_spans_overlap(config, sizeof(*config), arena, arena_bytes) ||
        v2_spans_overlap(encoder_out, sizeof(*encoder_out), arena, arena_bytes) ||
        v2_spans_overlap(config, sizeof(*config), encoder_out, sizeof(*encoder_out))) {
        return OCELOT_INVALID_INPUT;
    }
    const ocelot_sync_config_t cfg_copy = *config;
    return v2_encoder_init_impl(cfg_copy, arena, arena_bytes, encoder_out);
}

ocelot_status_t ocelot_sync_encoder_reset(ocelot_sync_encoder_t* encoder, const ocelot_sync_config_t* config) {
    if (!encoder) return OCELOT_INVALID_INPUT;
    if (config && v2_spans_overlap(config, sizeof(*config), encoder, encoder->arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    V2ScopedBusy guard(encoder->busy_depth);
    if (!guard.acquired) return OCELOT_BAD_STATE;
    const ocelot_sync_config_t cfg_copy = config ? *config : encoder->cfg;
    ocelot_sync_encoder_t* out = nullptr;
    return v2_encoder_init_impl(cfg_copy, encoder, encoder->arena_bytes, &out);
}

ocelot_status_t ocelot_sync_encoder_ingest_batch(
    ocelot_sync_encoder_t* encoder,
    const void* keys,
    size_t key_count)
{
    if (!encoder) return OCELOT_INVALID_INPUT;
    V2ScopedBusy guard(encoder->busy_depth);
    if (!guard.acquired) return OCELOT_BAD_STATE;
    if (key_count == 0u) return OCELOT_OK;
    if (!keys) return OCELOT_INVALID_INPUT;
    if (key_count > (~static_cast<size_t>(0)) / encoder->cfg.key_bytes) return OCELOT_INVALID_SIZE;
    const size_t key_span = key_count * encoder->cfg.key_bytes;
    if (v2_spans_overlap(keys, key_span, encoder, encoder->arena_bytes)) return OCELOT_INVALID_INPUT;
    const uint64_t cur_cnt = v2_encoder_ingested_count(encoder);
    if (static_cast<uint64_t>(key_count) > kV2MaxSetCardinality || cur_cnt > kV2MaxSetCardinality - static_cast<uint64_t>(key_count)) {
        return OCELOT_CAPACITY;
    }

    ocelot::V2BumpArena arena{encoder->scratch_base, encoder->scratch_bytes, 0u};

    if (encoder->cfg.profile == OCELOT_SYNC_PROFILE_SLPB8) {
        static constexpr size_t kChunk = 256u;
        uint8_t*  y_raw = arena.alloc<uint8_t>(kChunk * 8u, 64u);
        uint64_t* y_buf = arena.alloc<uint64_t>(kChunk, 64u);
        if (!y_raw || !y_buf) return OCELOT_CAPACITY;
        const uint8_t* kp = static_cast<const uint8_t*>(keys);
        for (size_t base = 0u; base < key_count; base += kChunk) {
            const size_t n = (key_count - base < kChunk) ? (key_count - base) : kChunk;
            encoder->kt->v2_feistel_vtc_batch(
                &encoder->prp, kp + base * 8u, n, ocelot::OCELOT_V2_PRP_FWD8_VTC, y_raw,
                &encoder->slpb_small.vtc.lo, &encoder->slpb_small.vtc.hi, &encoder->slpb_small.vtc.g32, 1);
            for (size_t i = 0u; i < n; ++i) y_buf[i] = ocelot::core_load_le64(y_raw + i * 8u);
            encoder->slpb_small.vtc.cnt += static_cast<int64_t>(n);
            ocelot::ocelot_v2_slpb8_ingest_y_batch(encoder->kt, encoder->kseed, y_buf, n, encoder->slpb_small);
            if (encoder->has_10k) {
                encoder->slpb_10k.vtc = encoder->slpb_small.vtc;
                ocelot::ocelot_v2_slpb8_ingest_y_batch(encoder->kt, encoder->kseed, y_buf, n, encoder->slpb_10k);
            }
        }
        return OCELOT_OK;
    }

    if (encoder->cfg.profile == OCELOT_SYNC_PROFILE_INDEXED46) {
        const uint8_t* kp = static_cast<const uint8_t*>(keys);
        ocelot::v2_t3_ingest_batch(encoder->kt, &encoder->prp, encoder->kseed, kp, key_count,
                                   encoder->t3_small, nullptr, nullptr, arena);
        if (encoder->has_10k) {
            ocelot::v2_t3_ingest_batch(encoder->kt, &encoder->prp, encoder->kseed, kp, key_count,
                                       encoder->t3_10k, nullptr, nullptr, arena);
        }
        return OCELOT_OK;
    }

    const uint8_t* kp = static_cast<const uint8_t*>(keys);
    ocelot::v2_t5_ingest_batch(encoder->kt, &encoder->prp, encoder->kseed, kp, key_count,
                               encoder->t5_small, nullptr, nullptr, arena);
    if (encoder->has_10k) {
        ocelot::v2_t5_ingest_batch(encoder->kt, &encoder->prp, encoder->kseed, kp, key_count,
                                   encoder->t5_10k, nullptr, nullptr, arena);
    }
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_ingest_batch_mt(
    ocelot_sync_encoder_t* encoder,
    const void* keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void* pool_ctx,
    void* mt_scratch,
    size_t mt_scratch_bytes)
{
    if (!encoder) return OCELOT_INVALID_INPUT;
    if (__atomic_load_n(&encoder->busy_depth, __ATOMIC_ACQUIRE) != 0u) return OCELOT_BAD_STATE;
    if (num_threads == 0u || num_threads > 1024u) return OCELOT_INVALID_SIZE;
    if (key_count == 0u) return OCELOT_OK;
    if (!keys) return OCELOT_INVALID_INPUT;
    if (key_count > (~static_cast<size_t>(0)) / encoder->cfg.key_bytes) return OCELOT_INVALID_SIZE;
    const uint64_t cur_cnt = v2_encoder_ingested_count(encoder);
    if (static_cast<uint64_t>(key_count) > kV2MaxSetCardinality || cur_cnt > kV2MaxSetCardinality - static_cast<uint64_t>(key_count)) {
        return OCELOT_CAPACITY;
    }

    if (num_threads == 1u || !thread_fn || key_count < 2u) {
        return ocelot_sync_encoder_ingest_batch(encoder, keys, key_count);
    }

    uint32_t eff_threads = num_threads;
    if (static_cast<size_t>(eff_threads) > key_count) eff_threads = static_cast<uint32_t>(key_count);
    if (eff_threads <= 1u) return ocelot_sync_encoder_ingest_batch(encoder, keys, key_count);

    V2ScopedBusy guard(encoder->busy_depth);
    if (!guard.acquired) return OCELOT_BAD_STATE;

    if (!mt_scratch) return OCELOT_INVALID_INPUT;
    if ((reinterpret_cast<uintptr_t>(mt_scratch) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) != 0u) {
        return OCELOT_UNALIGNED_ARENA;
    }

    size_t enc_ws = 0u, req_scr = 0u;
    ocelot_status_t st = ocelot_sync_encoder_workspace_bytes(&encoder->cfg, &enc_ws);
    if (st != OCELOT_OK) return st;
    st = ocelot_sync_encoder_mt_scratch_bytes(&encoder->cfg, eff_threads, &req_scr);
    if (st != OCELOT_OK) return st;
    if (mt_scratch_bytes < req_scr) return OCELOT_BUFFER_TOO_SMALL;

    const size_t key_span = key_count * encoder->cfg.key_bytes;
    if (v2_spans_overlap(mt_scratch, mt_scratch_bytes, encoder, encoder->arena_bytes) ||
        v2_spans_overlap(mt_scratch, mt_scratch_bytes, keys, key_span) ||
        v2_spans_overlap(keys, key_span, encoder, encoder->arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }

    V2ArenaPlanner pl{};
    pl.init_arena(mt_scratch, mt_scratch_bytes);
    ocelot_sync_encoder_t** w_encs = static_cast<ocelot_sync_encoder_t**>(
        pl.slice(eff_threads, sizeof(ocelot_sync_encoder_t*), 64u));
    uint32_t* started   = static_cast<uint32_t*>(pl.slice(eff_threads, sizeof(uint32_t), 64u));
    uint32_t* completed = static_cast<uint32_t*>(pl.slice(eff_threads, sizeof(uint32_t), 64u));
    uint8_t* w_arenas   = static_cast<uint8_t*>(pl.slice(eff_threads, enc_ws, 64u));
    if (pl.overflow || !w_encs || !started || !completed || !w_arenas) return OCELOT_BUFFER_TOO_SMALL;

    for (uint32_t w = 0u; w < eff_threads; ++w) {
        const ocelot_status_t ist = v2_encoder_init_impl(
            encoder->cfg, w_arenas + static_cast<size_t>(w) * enc_ws, enc_ws, &w_encs[w]);
        if (ist != OCELOT_OK) return ist;
    }

    V2MtIngestCtx task{
        &encoder->cfg, static_cast<const uint8_t*>(keys), key_count, eff_threads,
        w_arenas, enc_ws, w_encs, started, completed, 0u
    };
    thread_fn(pool_ctx, eff_threads, v2_mt_worker_cb, &task);

    bool all_ok = (__atomic_load_n(&task.bad_callback, __ATOMIC_ACQUIRE) == 0u);
    for (uint32_t w = 0u; w < eff_threads && all_ok; ++w) {
        if (__atomic_load_n(&completed[w], __ATOMIC_ACQUIRE) != 1u) all_ok = false;
    }
    if (!all_ok) return OCELOT_BAD_STATE;

    for (uint32_t w = 0u; w < eff_threads; ++w) {
        if (encoder->cfg.profile == OCELOT_SYNC_PROFILE_SLPB8) {
            encoder->slpb_small.merge_from(w_encs[w]->slpb_small);
            if (encoder->has_10k && w_encs[w]->has_10k) encoder->slpb_10k.merge_from(w_encs[w]->slpb_10k);
        } else if (encoder->cfg.profile == OCELOT_SYNC_PROFILE_INDEXED46) {
            encoder->t3_small.merge_from(w_encs[w]->t3_small);
            if (encoder->has_10k && w_encs[w]->has_10k) encoder->t3_10k.merge_from(w_encs[w]->t3_10k);
        } else {
            encoder->t5_small.merge_from(w_encs[w]->t5_small);
            if (encoder->has_10k && w_encs[w]->has_10k) encoder->t5_10k.merge_from(w_encs[w]->t5_10k);
        }
    }
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_merge_partial(
    ocelot_sync_encoder_t* dst,
    const ocelot_sync_encoder_t* src)
{
    if (!dst || !src || dst == src) return OCELOT_INVALID_INPUT;
    if (v2_spans_overlap(dst, dst->arena_bytes, src, src->arena_bytes)) return OCELOT_INVALID_INPUT;
    V2ScopedBusy guard(dst->busy_depth);
    if (!guard.acquired) return OCELOT_BAD_STATE;
    if (__atomic_load_n(&src->busy_depth, __ATOMIC_ACQUIRE) != 0u) return OCELOT_BAD_STATE;

    if (dst->cfg.profile != src->cfg.profile ||
        dst->cfg.key_bytes != src->cfg.key_bytes ||
        dst->cfg.max_diff != src->cfg.max_diff ||
        ((dst->cfg.flags ^ src->cfg.flags) & OCELOT_SYNC_FLAG_TWO_FLIGHT) != 0u ||
        dst->cfg.exporter_bytes != src->cfg.exporter_bytes ||
        memcmp(dst->cfg.session_id, src->cfg.session_id, 16u) != 0 ||
        (dst->cfg.exporter_bytes == 32u &&
         memcmp(dst->cfg.channel_exporter, src->cfg.channel_exporter, 32u) != 0)) {
        return OCELOT_INVALID_INPUT;
    }

    const uint64_t dst_cnt = v2_encoder_ingested_count(dst);
    const uint64_t src_cnt = v2_encoder_ingested_count(src);
    if (src_cnt > kV2MaxSetCardinality || dst_cnt > kV2MaxSetCardinality - src_cnt) {
        return OCELOT_CAPACITY;
    }

    if (dst->cfg.profile == OCELOT_SYNC_PROFILE_SLPB8) {
        dst->slpb_small.merge_from(src->slpb_small);
        if (dst->has_10k && src->has_10k) dst->slpb_10k.merge_from(src->slpb_10k);
    } else if (dst->cfg.profile == OCELOT_SYNC_PROFILE_INDEXED46) {
        dst->t3_small.merge_from(src->t3_small);
        if (dst->has_10k && src->has_10k) dst->t3_10k.merge_from(src->t3_10k);
    } else {
        dst->t5_small.merge_from(src->t5_small);
        if (dst->has_10k && src->has_10k) dst->t5_10k.merge_from(src->t5_10k);
    }
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_encoder_emit_flight1(
    ocelot_sync_encoder_t* encoder,
    uint32_t tier_hint,
    void* dst,
    size_t dst_bytes,
    size_t* written_out)
{
    if (!encoder || !dst || !written_out) return OCELOT_INVALID_INPUT;
    if (v2_spans_overlap(dst, dst_bytes, encoder, encoder->arena_bytes) ||
        v2_spans_overlap(written_out, sizeof(*written_out), encoder, encoder->arena_bytes) ||
        v2_spans_overlap(written_out, sizeof(*written_out), dst, dst_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    V2ScopedBusy guard(encoder->busy_depth);
    if (!guard.acquired) return OCELOT_BAD_STATE;

    uint32_t tier_budget = (tier_hint == OCELOT_SYNC_TIER_AUTO) ? encoder->cfg.max_diff : tier_hint;
    if (tier_budget > encoder->cfg.max_diff) tier_budget = encoder->cfg.max_diff;

    ocelot::V2BumpArena arena{encoder->scratch_base, encoder->scratch_bytes, 0u};

    if (encoder->cfg.profile == OCELOT_SYNC_PROFILE_SLPB8) {
        const bool two_fl = ((encoder->cfg.flags & OCELOT_SYNC_FLAG_TWO_FLIGHT) != 0u);
        const uint8_t jrf = encoder->use_jr_flag ? OCELOT_SYNC_WIRE_FLAG_JR_IRS : 0u;
        uint8_t* tmp = arena.alloc<uint8_t>(106496u, 64u);
        if (!tmp) return OCELOT_CAPACITY;
        size_t len = 0u;
        if (two_fl) {
            len = ocelot::v2_slpb8_emit_f1(encoder->kt, &encoder->prp, encoder->slpb_small, tmp, arena, jrf);
        } else {
            const ocelot::V2Slpb8Sketch& sk =
                (tier_budget > OCELOT_SYNC_MAX_DIFF_SMALL && encoder->has_10k) ? encoder->slpb_10k : encoder->slpb_small;
            len = ocelot::v2_slpb8_encode_frame(
                encoder->kt, &encoder->prp, encoder->kseed, sk, tier_budget, tmp, arena, 0u, 0u, jrf);
        }
        if (len == 0u) return OCELOT_CAPACITY;
        if (dst_bytes < len) return OCELOT_BUFFER_TOO_SMALL;
        memcpy(dst, tmp, len);
        *written_out = len;
        return OCELOT_OK;
    }

    size_t wr = 0u;
    ocelot_status_t st = OCELOT_OK;
    if (encoder->cfg.profile == OCELOT_SYNC_PROFILE_INDEXED46) {
        st = ocelot::v2_t3_emit_flight1(encoder, tier_budget, static_cast<uint8_t*>(dst), dst_bytes, wr, arena);
    } else {
        st = ocelot::v2_t5_emit_flight1(encoder, tier_budget, static_cast<uint8_t*>(dst), dst_bytes, wr, arena);
    }
    if (st == OCELOT_OK) *written_out = wr;
    return st;
}

ocelot_status_t ocelot_sync_encoder_respond(
    ocelot_sync_encoder_t* encoder,
    const void* req_frame,
    size_t req_bytes,
    void* dst,
    size_t dst_bytes,
    size_t* written_out)
{
    if (!encoder || !req_frame || !dst || !written_out) return OCELOT_INVALID_INPUT;
    if (v2_spans_overlap(req_frame, req_bytes, encoder, encoder->arena_bytes) ||
        v2_spans_overlap(dst, dst_bytes, encoder, encoder->arena_bytes) ||
        v2_spans_overlap(req_frame, req_bytes, dst, dst_bytes) ||
        v2_spans_overlap(written_out, sizeof(*written_out), encoder, encoder->arena_bytes) ||
        v2_spans_overlap(written_out, sizeof(*written_out), req_frame, req_bytes) ||
        v2_spans_overlap(written_out, sizeof(*written_out), dst, dst_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    if ((encoder->cfg.flags & OCELOT_SYNC_FLAG_TWO_FLIGHT) == 0u) return OCELOT_BAD_STATE;
    V2ScopedBusy guard(encoder->busy_depth);
    if (!guard.acquired) return OCELOT_BAD_STATE;

    ocelot_sync_wire_req_t req{};
    const ocelot_status_t rst = ocelot::v2_unpack_and_auth_req(
        encoder->kt, &encoder->prp, static_cast<const uint8_t*>(req_frame), req_bytes,
        static_cast<uint8_t>(encoder->cfg.profile), req);
    if (rst != OCELOT_OK) return rst;

    ocelot::V2BumpArena arena{encoder->scratch_base, encoder->scratch_bytes, 0u};

    if (encoder->cfg.profile == OCELOT_SYNC_PROFILE_SLPB8) {
        uint8_t* tmp = arena.alloc<uint8_t>(106496u, 64u);
        if (!tmp) return OCELOT_CAPACITY;
        const uint8_t jrf = encoder->use_jr_flag ? OCELOT_SYNC_WIRE_FLAG_JR_IRS : 0u;
        const size_t len = ocelot::v2_slpb8_emit_f2(
            encoder->kt, &encoder->prp, encoder->slpb_small,
            encoder->has_10k ? &encoder->slpb_10k : nullptr, req, tmp, arena, jrf);
        if (len == 0u) return OCELOT_CORRUPT;
        if (dst_bytes < len) return OCELOT_BUFFER_TOO_SMALL;
        memcpy(dst, tmp, len);
        *written_out = len;
        return OCELOT_OK;
    }

    size_t wr = 0u;
    ocelot_status_t st = OCELOT_OK;
    if (encoder->cfg.profile == OCELOT_SYNC_PROFILE_INDEXED46) {
        st = ocelot::v2_t3_respond(encoder, req, static_cast<uint8_t*>(dst), dst_bytes, wr, arena);
    } else {
        st = ocelot::v2_t5_respond(encoder, req, static_cast<uint8_t*>(dst), dst_bytes, wr, arena);
    }
    if (st == OCELOT_OK) *written_out = wr;
    return st;
}

ocelot_status_t ocelot_sync_decoder_init(
    const ocelot_sync_config_t* config,
    void* arena,
    size_t arena_bytes,
    ocelot_sync_decoder_t** decoder_out)
{
    if (!config || !arena || !decoder_out) return OCELOT_INVALID_INPUT;
    if (v2_spans_overlap(config, sizeof(*config), arena, arena_bytes) ||
        v2_spans_overlap(decoder_out, sizeof(*decoder_out), arena, arena_bytes) ||
        v2_spans_overlap(config, sizeof(*config), decoder_out, sizeof(*decoder_out))) {
        return OCELOT_INVALID_INPUT;
    }
    const ocelot_sync_config_t cfg_copy = *config;
    return v2_decoder_init_impl(cfg_copy, arena, arena_bytes, decoder_out);
}

ocelot_status_t ocelot_sync_decoder_reset(ocelot_sync_decoder_t* decoder, const ocelot_sync_config_t* config) {
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (config && v2_spans_overlap(config, sizeof(*config), decoder, decoder->arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    V2ScopedBusy guard(decoder->busy_depth);
    if (!guard.acquired) return OCELOT_BAD_STATE;
    /* Copy config first; on validation/capacity error, existing decoder & lookup stay untouched.
     * On successful reset, lookup_fn and lookup_ctx are uniformly cleared (R1-P0-06). */
    const ocelot_sync_config_t cfg_copy = config ? *config : decoder->cfg;
    ocelot_sync_decoder_t* out = nullptr;
    return v2_decoder_init_impl(cfg_copy, decoder, decoder->arena_bytes, &out);
}

ocelot_status_t ocelot_sync_decoder_set_lookup(
    ocelot_sync_decoder_t* decoder,
    ocelot_sync_lookup_key_fn_t lookup_fn,
    void* lookup_ctx)
{
    if (!decoder) return OCELOT_INVALID_INPUT;
    V2ScopedBusy guard(decoder->busy_depth);
    if (!guard.acquired) return OCELOT_BAD_STATE;
    if (decoder->cfg.profile != OCELOT_SYNC_PROFILE_LOOKUP32) {
        return OCELOT_UNSUPPORTED_PROFILE;
    }
    decoder->lookup_fn  = lookup_fn;
    decoder->lookup_ctx = lookup_fn ? lookup_ctx : nullptr;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_decoder_ingest_local_batch(
    ocelot_sync_decoder_t* decoder,
    const void* keys,
    size_t key_count)
{
    if (!decoder) return OCELOT_INVALID_INPUT;
    V2ScopedBusy guard(decoder->busy_depth);
    if (!guard.acquired) return OCELOT_BAD_STATE;
    if (decoder->reconciled || decoder->fstate.phase != 0u) return OCELOT_BAD_STATE;
    if (key_count == 0u) return OCELOT_OK;
    if (!keys) return OCELOT_INVALID_INPUT;
    if (key_count > (~static_cast<size_t>(0)) / decoder->cfg.key_bytes) return OCELOT_INVALID_SIZE;
    const size_t key_span = key_count * decoder->cfg.key_bytes;
    if (v2_spans_overlap(keys, key_span, decoder, decoder->arena_bytes)) return OCELOT_INVALID_INPUT;

    const uint64_t cur_cnt = v2_decoder_ingested_count(decoder);
    if (static_cast<uint64_t>(key_count) > kV2MaxSetCardinality || cur_cnt > kV2MaxSetCardinality - static_cast<uint64_t>(key_count)) {
        return OCELOT_CAPACITY;
    }

    /* T3 requires an arena local index (`max_keys > 0`) whenever local keys are ingested (R1-P0-05) */
    if (decoder->cfg.profile == OCELOT_SYNC_PROFILE_INDEXED46 && decoder->local_ht.cap == 0u) {
        return OCELOT_CAPACITY;
    }

    ocelot::V2BumpArena arena{decoder->scratch_base, decoder->scratch_bytes, 0u};

    if (decoder->cfg.profile == OCELOT_SYNC_PROFILE_SLPB8) {
        static constexpr size_t kChunk = 256u;
        uint8_t*  y_raw = arena.alloc<uint8_t>(kChunk * 8u, 64u);
        uint64_t* y_buf = arena.alloc<uint64_t>(kChunk, 64u);
        if (!y_raw || !y_buf) return OCELOT_CAPACITY;
        const uint8_t* kp = static_cast<const uint8_t*>(keys);
        for (size_t base = 0u; base < key_count; base += kChunk) {
            const size_t n = (key_count - base < kChunk) ? (key_count - base) : kChunk;
            decoder->kt->v2_feistel_vtc_batch(
                &decoder->prp, kp + base * 8u, n, ocelot::OCELOT_V2_PRP_FWD8_VTC, y_raw,
                &decoder->slpb_small.vtc.lo, &decoder->slpb_small.vtc.hi, &decoder->slpb_small.vtc.g32, 1);
            for (size_t i = 0u; i < n; ++i) y_buf[i] = ocelot::core_load_le64(y_raw + i * 8u);
            decoder->slpb_small.vtc.cnt += static_cast<int64_t>(n);
            ocelot::ocelot_v2_slpb8_ingest_y_batch(decoder->kt, decoder->kseed, y_buf, n, decoder->slpb_small);
            if (decoder->has_10k) {
                decoder->slpb_10k.vtc = decoder->slpb_small.vtc;
                ocelot::ocelot_v2_slpb8_ingest_y_batch(decoder->kt, decoder->kseed, y_buf, n, decoder->slpb_10k);
            }
        }
        return OCELOT_OK;
    }

    /* O(N) zero-scratch transactional local_ht duplicate preflight (R2-P1-07, R2-P1-08) */
    const uint8_t* kp = static_cast<const uint8_t*>(keys);
    bool ht_preinserted = false;
    if (decoder->local_ht.cap > 0u) {
        ht_preinserted = true;
        if (decoder->cfg.profile == OCELOT_SYNC_PROFILE_INDEXED46) {
            auto key_to_loc46 = [&](uint64_t kv) noexcept -> uint64_t {
                uint32_t L = static_cast<uint32_t>(kv), R = static_cast<uint32_t>(kv >> 32u);
                for (unsigned r = 0u; r < 4u; ++r) {
                    const uint64_t rk = ocelot::v2_mix64(decoder->kseed + 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(r + 1u));
                    const uint32_t f  = static_cast<uint32_t>(ocelot::v2_mix64(static_cast<uint64_t>(R) ^ rk) >> 32u);
                    const uint32_t nR = L ^ f; L = R; R = nR;
                }
                const uint64_t y = (static_cast<uint64_t>(R) << 32u) | static_cast<uint64_t>(L);
                return ((y >> 18u) << 1u) | 1ULL;
            };
            auto batch_has_internal_dup_8b_o_n = [&]() noexcept -> bool {
                if (key_count < 2u) return false;
                const size_t hmark = arena.mark();
                const size_t avail = (arena.cap > hmark + 128u) ? (arena.cap - hmark - 128u) : 0u;
                size_t max_slots = avail / sizeof(size_t);
                size_t win_slots = 1024u;
                while (win_slots <= max_slots / 2u && (win_slots / 2u) < key_count) {
                    win_slots <<= 1u;
                }
                size_t* slots = (win_slots <= max_slots) ? arena.alloc<size_t>(win_slots, 64u) : nullptr;
                if (!slots) {
                    arena.rewind(hmark);
                    for (size_t a = 0u; a < key_count; ++a) {
                        for (size_t b = a + 1u; b < key_count; ++b) {
                            if (ocelot::core_load_le64(kp + a * 8u) == ocelot::core_load_le64(kp + b * 8u)) return true;
                        }
                    }
                    return false;
                }
                const size_t win_mask = win_slots - 1u;
                const size_t win_max_load = (win_slots / 16u) * 11u; /* ~68.75% max load */
                const size_t win_part_tgt = win_slots / 2u;
                auto hash128_rec8 = [&](size_t idx, uint64_t& out_hi, uint64_t& out_lo) noexcept {
                    const uint64_t v = ocelot::core_load_le64(kp + idx * 8u);
                    uint64_t z0 = v ^ decoder->kseed;
                    z0 = (z0 ^ (z0 >> 30u)) * 0xBF58476D1CE4E5B9ULL;
                    z0 = (z0 ^ (z0 >> 27u)) * 0x94D049BB133111EBULL;
                    out_hi = z0 ^ (z0 >> 31u);
                    uint64_t z1 = v ^ (decoder->kseed + 0x9E3779B97F4A7C15ULL);
                    z1 = (z1 ^ (z1 >> 29u)) * 0xFF51AFD7ED558CCDULL;
                    z1 = (z1 ^ (z1 >> 31u)) * 0xC4CEB9FE1A85EC53ULL;
                    out_lo = z1 ^ (z1 >> 32u);
                };
                uint32_t init_bits = 0u;
                while (init_bits < 62u && (win_part_tgt << init_bits) < key_count &&
                       (win_part_tgt << init_bits) >= win_part_tgt) {
                    ++init_bits;
                }
                struct PartTask { uint64_t p_hi; uint64_t p_lo; uint8_t bits; };
                auto match_part = [](uint64_t h_hi, uint64_t h_lo, const PartTask& t) noexcept -> bool {
                    if (t.bits == 0u) return true;
                    if (t.bits <= 64u) return (h_hi >> (64u - t.bits)) == t.p_hi;
                    if (h_hi != t.p_hi) return false;
                    const uint32_t rem = static_cast<uint32_t>(t.bits - 64u);
                    return (rem == 64u) ? (h_lo == t.p_lo) : ((h_lo >> (64u - rem)) == t.p_lo);
                };
                PartTask stack_tasks[160];
                const uint64_t n_init = 1ULL << init_bits;
                for (uint64_t root_pt = 0ULL; root_pt < n_init; ++root_pt) {
                    uint32_t sp = 0u;
                    stack_tasks[sp++] = PartTask{root_pt, 0ULL, static_cast<uint8_t>(init_bits)};
                    while (sp > 0u) {
                        const PartTask cur = stack_tasks[--sp];
                        memset(slots, 0xFF, win_slots * sizeof(size_t));
                        size_t used = 0u;
                        bool need_leaf_scan = false;
                        for (size_t idx = 0u; idx < key_count; ++idx) {
                            uint64_t h_hi = 0ULL, h_lo = 0ULL;
                            hash128_rec8(idx, h_hi, h_lo);
                            if (!match_part(h_hi, h_lo, cur)) continue;
                            if (used >= win_max_load) {
                                if (cur.bits < 128u && sp + 2u <= 160u) {
                                    const uint8_t nb = static_cast<uint8_t>(cur.bits + 1u);
                                    if (nb <= 64u) {
                                        stack_tasks[sp++] = PartTask{(cur.p_hi << 1u) | 1ULL, 0ULL, nb};
                                        stack_tasks[sp++] = PartTask{(cur.p_hi << 1u) | 0ULL, 0ULL, nb};
                                    } else {
                                        stack_tasks[sp++] = PartTask{cur.p_hi, (cur.p_lo << 1u) | 1ULL, nb};
                                        stack_tasks[sp++] = PartTask{cur.p_hi, (cur.p_lo << 1u) | 0ULL, nb};
                                    }
                                } else {
                                    need_leaf_scan = true;
                                }
                                break;
                            }
                            size_t pos = static_cast<size_t>((h_lo ^ (h_hi >> 17u) ^ h_hi) & win_mask);
                            bool placed = false;
                            for (size_t step = 0u; step < win_slots; ++step) {
                                const size_t cur_slot = slots[pos];
                                if (cur_slot == static_cast<size_t>(SIZE_MAX)) {
                                    slots[pos] = idx;
                                    ++used;
                                    placed = true;
                                    break;
                                }
                                if (ocelot::core_load_le64(kp + cur_slot * 8u) ==
                                    ocelot::core_load_le64(kp + idx * 8u)) {
                                    arena.rewind(hmark);
                                    return true;
                                }
                                pos = (pos + 1u) & win_mask;
                            }
                            if (!placed) { need_leaf_scan = true; break; }
                        }
                        if (need_leaf_scan) {
                            for (size_t a = 0u; a < key_count; ++a) {
                                uint64_t a_hi = 0ULL, a_lo = 0ULL;
                                hash128_rec8(a, a_hi, a_lo);
                                if (!match_part(a_hi, a_lo, cur)) continue;
                                const uint64_t va = ocelot::core_load_le64(kp + a * 8u);
                                for (size_t b = a + 1u; b < key_count; ++b) {
                                    if (ocelot::core_load_le64(kp + b * 8u) == va) {
                                        arena.rewind(hmark);
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                }
                arena.rewind(hmark);
                return false;
            };

            for (size_t i = 0u; i < key_count; ++i) {
                const uint64_t kv = ocelot::core_load_le64(kp + i * 8u);
                const uint64_t loc46 = key_to_loc46(kv);
                const ocelot::V2HtInsertStatus ist = decoder->local_ht.insert_8b(loc46, kv);
                if (ist != ocelot::V2HtInsertStatus::kInserted) {
                    for (size_t j = i; j-- > 0u;) {
                        const uint64_t pkv = ocelot::core_load_le64(kp + j * 8u);
                        (void)decoder->local_ht.remove_8b(key_to_loc46(pkv), pkv);
                    }
                    if (ist == ocelot::V2HtInsertStatus::kDuplicate) return OCELOT_DUPLICATE_KEY;
                    for (size_t m = i + 1u; m < key_count; ++m) {
                        const uint64_t mkv = ocelot::core_load_le64(kp + m * 8u);
                        if (decoder->local_ht.contains_8b(key_to_loc46(mkv), mkv)) return OCELOT_DUPLICATE_KEY;
                    }
                    return batch_has_internal_dup_8b_o_n() ? OCELOT_DUPLICATE_KEY : OCELOT_CAPACITY;
                }
            }
        } else {
            auto batch_has_internal_dup_32b_o_n = [&]() noexcept -> bool {
                if (key_count < 2u) return false;
                const size_t hmark = arena.mark();
                const size_t avail = (arena.cap > hmark + 128u) ? (arena.cap - hmark - 128u) : 0u;
                size_t max_slots = avail / sizeof(size_t);
                size_t win_slots = 1024u;
                while (win_slots <= max_slots / 2u && (win_slots / 2u) < key_count) {
                    win_slots <<= 1u;
                }
                size_t* slots = (win_slots <= max_slots) ? arena.alloc<size_t>(win_slots, 64u) : nullptr;
                if (!slots) {
                    arena.rewind(hmark);
                    for (size_t a = 0u; a < key_count; ++a) {
                        for (size_t b = a + 1u; b < key_count; ++b) {
                            if (memcmp(kp + a * 32u, kp + b * 32u, 32u) == 0) return true;
                        }
                    }
                    return false;
                }
                const size_t win_mask = win_slots - 1u;
                const size_t win_max_load = (win_slots / 16u) * 11u; /* ~68.75% max load */
                const size_t win_part_tgt = win_slots / 2u;
                auto hash128_rec32 = [&](size_t idx, uint64_t& out_hi, uint64_t& out_lo) noexcept {
                    const uint8_t* p = kp + idx * 32u;
                    const uint64_t w0 = ocelot::core_load_le64(p + 0u);
                    const uint64_t w1 = ocelot::core_load_le64(p + 8u);
                    const uint64_t w2 = ocelot::core_load_le64(p + 16u);
                    const uint64_t w3 = ocelot::core_load_le64(p + 24u);
                    uint64_t a = (w0 ^ decoder->kseed) * 0xBF58476D1CE4E5B9ULL;
                    uint64_t b = (w1 ^ 0x9E3779B97F4A7C15ULL) * 0x94D049BB133111EBULL;
                    uint64_t c = (w2 ^ 0xBF58476D1CE4E5B9ULL) * 0xFF51AFD7ED558CCDULL;
                    uint64_t d = (w3 ^ 0x94D049BB133111EBULL) * 0xC4CEB9FE1A85EC53ULL;
                    uint64_t z0 = a ^ ((b << 13u) | (b >> 51u)) ^ ((c << 29u) | (c >> 35u)) ^ ((d << 47u) | (d >> 17u));
                    z0 = (z0 ^ (z0 >> 33u)) * 0xFF51AFD7ED558CCDULL;
                    out_hi = z0 ^ (z0 >> 33u);
                    uint64_t z1 = (w0 + 0x517CC1B727220A95ULL) ^ (w1 * 0xC4CEB9FE1A85EC53ULL) ^
                                  (w2 * 0x9E3779B97F4A7C15ULL) ^ (w3 * 0xBF58476D1CE4E5B9ULL);
                    z1 = (z1 ^ (z1 >> 30u)) * 0x94D049BB133111EBULL;
                    out_lo = z1 ^ (z1 >> 31u);
                };
                uint32_t init_bits = 0u;
                while (init_bits < 62u && (win_part_tgt << init_bits) < key_count &&
                       (win_part_tgt << init_bits) >= win_part_tgt) {
                    ++init_bits;
                }
                struct PartTask { uint64_t p_hi; uint64_t p_lo; uint8_t bits; };
                auto match_part = [](uint64_t h_hi, uint64_t h_lo, const PartTask& t) noexcept -> bool {
                    if (t.bits == 0u) return true;
                    if (t.bits <= 64u) return (h_hi >> (64u - t.bits)) == t.p_hi;
                    if (h_hi != t.p_hi) return false;
                    const uint32_t rem = static_cast<uint32_t>(t.bits - 64u);
                    return (rem == 64u) ? (h_lo == t.p_lo) : ((h_lo >> (64u - rem)) == t.p_lo);
                };
                PartTask stack_tasks[160];
                const uint64_t n_init = 1ULL << init_bits;
                for (uint64_t root_pt = 0ULL; root_pt < n_init; ++root_pt) {
                    uint32_t sp = 0u;
                    stack_tasks[sp++] = PartTask{root_pt, 0ULL, static_cast<uint8_t>(init_bits)};
                    while (sp > 0u) {
                        const PartTask cur = stack_tasks[--sp];
                        memset(slots, 0xFF, win_slots * sizeof(size_t));
                        size_t used = 0u;
                        bool need_leaf_scan = false;
                        for (size_t idx = 0u; idx < key_count; ++idx) {
                            uint64_t h_hi = 0ULL, h_lo = 0ULL;
                            hash128_rec32(idx, h_hi, h_lo);
                            if (!match_part(h_hi, h_lo, cur)) continue;
                            if (used >= win_max_load) {
                                if (cur.bits < 128u && sp + 2u <= 160u) {
                                    const uint8_t nb = static_cast<uint8_t>(cur.bits + 1u);
                                    if (nb <= 64u) {
                                        stack_tasks[sp++] = PartTask{(cur.p_hi << 1u) | 1ULL, 0ULL, nb};
                                        stack_tasks[sp++] = PartTask{(cur.p_hi << 1u) | 0ULL, 0ULL, nb};
                                    } else {
                                        stack_tasks[sp++] = PartTask{cur.p_hi, (cur.p_lo << 1u) | 1ULL, nb};
                                        stack_tasks[sp++] = PartTask{cur.p_hi, (cur.p_lo << 1u) | 0ULL, nb};
                                    }
                                } else {
                                    need_leaf_scan = true;
                                }
                                break;
                            }
                            size_t pos = static_cast<size_t>((h_lo ^ (h_hi >> 17u) ^ h_hi) & win_mask);
                            bool placed = false;
                            for (size_t step = 0u; step < win_slots; ++step) {
                                const size_t cur_slot = slots[pos];
                                if (cur_slot == static_cast<size_t>(SIZE_MAX)) {
                                    slots[pos] = idx;
                                    ++used;
                                    placed = true;
                                    break;
                                }
                                if (memcmp(kp + cur_slot * 32u, kp + idx * 32u, 32u) == 0) {
                                    arena.rewind(hmark);
                                    return true;
                                }
                                pos = (pos + 1u) & win_mask;
                            }
                            if (!placed) { need_leaf_scan = true; break; }
                        }
                        if (need_leaf_scan) {
                            for (size_t a = 0u; a < key_count; ++a) {
                                uint64_t a_hi = 0ULL, a_lo = 0ULL;
                                hash128_rec32(a, a_hi, a_lo);
                                if (!match_part(a_hi, a_lo, cur)) continue;
                                for (size_t b = a + 1u; b < key_count; ++b) {
                                    if (memcmp(kp + a * 32u, kp + b * 32u, 32u) == 0) {
                                        arena.rewind(hmark);
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                }
                arena.rewind(hmark);
                return false;
            };

            for (size_t i = 0u; i < key_count; ++i) {
                const uint8_t* ki = kp + i * 32u;
                const uint64_t h0 = ocelot::core_load_le64(ki);
                const ocelot::V2HtInsertStatus ist = decoder->local_ht.insert_32b(h0, ki);
                if (ist != ocelot::V2HtInsertStatus::kInserted) {
                    for (size_t j = i; j-- > 0u;) {
                        const uint8_t* pk = kp + j * 32u;
                        (void)decoder->local_ht.remove_32b(ocelot::core_load_le64(pk), pk);
                    }
                    if (ist == ocelot::V2HtInsertStatus::kDuplicate) return OCELOT_DUPLICATE_KEY;
                    for (size_t m = i + 1u; m < key_count; ++m) {
                        const uint8_t* mk = kp + m * 32u;
                        if (decoder->local_ht.contains_32b(ocelot::core_load_le64(mk), mk)) return OCELOT_DUPLICATE_KEY;
                    }
                    return batch_has_internal_dup_32b_o_n() ? OCELOT_DUPLICATE_KEY : OCELOT_CAPACITY;
                }
            }
        }
    }

    ocelot::V2LocalKeyHt* ht = (!ht_preinserted && decoder->local_ht.cap > 0u) ? &decoder->local_ht : nullptr;
    if (decoder->cfg.profile == OCELOT_SYNC_PROFILE_INDEXED46) {
        ocelot::v2_t3_ingest_batch(decoder->kt, &decoder->prp, decoder->kseed, kp, key_count,
                                   decoder->t3_small, ht, &decoder->local_overflow, arena);
        if (decoder->has_10k) {
            ocelot::v2_t3_ingest_batch(decoder->kt, &decoder->prp, decoder->kseed, kp, key_count,
                                       decoder->t3_10k, nullptr, nullptr, arena);
        }
        return decoder->local_overflow ? OCELOT_CAPACITY : OCELOT_OK;
    }

    ocelot::v2_t5_ingest_batch(decoder->kt, &decoder->prp, decoder->kseed, kp, key_count,
                               decoder->t5_small, ht, &decoder->local_overflow, arena);
    if (decoder->has_10k) {
        ocelot::v2_t5_ingest_batch(decoder->kt, &decoder->prp, decoder->kseed, kp, key_count,
                                   decoder->t5_10k, nullptr, nullptr, arena);
    }
    return decoder->local_overflow ? OCELOT_CAPACITY : OCELOT_OK;
}

ocelot_status_t ocelot_sync_decoder_process_frame(
    ocelot_sync_decoder_t* decoder,
    const void* remote_frame,
    size_t remote_bytes,
    void* req_out,
    size_t req_capacity,
    size_t* req_written_out)
{
    if (!decoder || !remote_frame) return OCELOT_INVALID_INPUT;
    if (req_capacity > 0u && !req_out) return OCELOT_INVALID_INPUT;
    if (v2_spans_overlap(remote_frame, remote_bytes, decoder, decoder->arena_bytes) ||
        v2_spans_overlap(req_out, req_capacity, decoder, decoder->arena_bytes) ||
        v2_spans_overlap(remote_frame, remote_bytes, req_out, req_capacity) ||
        (req_written_out && (v2_spans_overlap(req_written_out, sizeof(*req_written_out), decoder, decoder->arena_bytes) ||
                             v2_spans_overlap(req_written_out, sizeof(*req_written_out), remote_frame, remote_bytes) ||
                             v2_spans_overlap(req_written_out, sizeof(*req_written_out), req_out, req_capacity)))) {
        return OCELOT_INVALID_INPUT;
    }
    V2ScopedBusy guard(decoder->busy_depth);
    if (!guard.acquired) return OCELOT_BAD_STATE;
    if (decoder->reconciled) return OCELOT_BAD_STATE;
    if (remote_bytes < OCELOT_SYNC_WIRE_HEADER_BYTES) return OCELOT_INCOMPLETE;

    ocelot::V2BumpArena arena{decoder->scratch_base, decoder->scratch_bytes, 0u};
    size_t req_wr = 0u;

    if (decoder->cfg.profile == OCELOT_SYNC_PROFILE_SLPB8) {
        const uint8_t* frm = static_cast<const uint8_t*>(remote_frame);
        const uint8_t fl = frm[7] & OCELOT_SYNC_FLIGHT_MASK;
        const size_t cap = (decoder->max_out_cap > 0u) ? decoder->max_out_cap : 1u;
        uint64_t* rem_u64 = arena.alloc<uint64_t>(cap, 64u);
        uint64_t* loc_u64 = arena.alloc<uint64_t>(cap, 64u);
        if (!rem_u64 || !loc_u64) return OCELOT_CAPACITY;

        size_t nr = 0u, nl = 0u;
        ocelot_status_t st = OCELOT_OK;
        if (fl == OCELOT_SYNC_FLIGHT_1RTT) {
            if ((decoder->cfg.flags & OCELOT_SYNC_FLAG_TWO_FLIGHT) != 0u) return OCELOT_CORRUPT;
            if (decoder->fstate.phase != 0u) return OCELOT_BAD_STATE;
            const bool w10 = ((frm[7] & OCELOT_SYNC_WIRE_FLAG_MODE_10K) != 0u);
            if (w10 && !decoder->has_10k) return OCELOT_CAPACITY;
            const ocelot::V2Slpb8Sketch& lb = w10 ? decoder->slpb_10k : decoder->slpb_small;
            st = ocelot::v2_slpb8_decode_frame_1rtt(
                decoder->kt, &decoder->prp, decoder->kseed, lb, frm, remote_bytes,
                rem_u64, nr, loc_u64, nl, decoder->max_out_cap, arena);
        } else {
            if ((decoder->cfg.flags & OCELOT_SYNC_FLAG_TWO_FLIGHT) == 0u) return OCELOT_CORRUPT;
            const uint8_t jrr = decoder->use_jr_flag ? OCELOT_SYNC_REQ_FLAG_JR_IRS : 0u;
            st = ocelot::v2_slpb8_process_2flight(
                decoder->kt, &decoder->prp, decoder->kseed, decoder->slpb_small,
                decoder->has_10k ? &decoder->slpb_10k : nullptr, decoder->fstate,
                frm, remote_bytes, static_cast<uint8_t*>(req_out), req_capacity, req_wr,
                rem_u64, nr, loc_u64, nl, decoder->max_out_cap, arena, jrr);
        }
        if (st == OCELOT_OK) {
            if (nr + nl > decoder->max_out_cap) return OCELOT_CAPACITY;
            for (size_t i = 0u; i < nr; ++i) ocelot::core_store_le64(decoder->final_remote + i * 8u, rem_u64[i]);
            for (size_t i = 0u; i < nl; ++i) ocelot::core_store_le64(decoder->final_local  + i * 8u, loc_u64[i]);
            ocelot::v2_sort_bytes_lex(decoder->final_remote, nr, 8u, arena);
            ocelot::v2_sort_bytes_lex(decoder->final_local,  nl, 8u, arena);
            decoder->final_remote_cnt = nr;
            decoder->final_local_cnt  = nl;
            decoder->reconciled = true;
            if (req_written_out) *req_written_out = 0u;
        } else if (st == OCELOT_NEED_MORE && req_wr > 0u) {
            if (req_written_out) *req_written_out = req_wr;
        }
        return st;
    }

    ocelot_status_t st = OCELOT_OK;
    if (decoder->cfg.profile == OCELOT_SYNC_PROFILE_INDEXED46) {
        st = ocelot::v2_t3_process_frame(
            decoder, static_cast<const uint8_t*>(remote_frame), remote_bytes,
            static_cast<uint8_t*>(req_out), req_capacity, req_wr, arena);
    } else {
        st = ocelot::v2_t5_process_frame(
            decoder, static_cast<const uint8_t*>(remote_frame), remote_bytes,
            static_cast<uint8_t*>(req_out), req_capacity, req_wr, arena);
    }
    if (req_written_out) {
        if (st == OCELOT_OK) *req_written_out = 0u;
        else if (st == OCELOT_NEED_MORE && req_wr > 0u) *req_written_out = req_wr;
    }
    return st;
}

ocelot_status_t ocelot_sync_decoder_diff_counts(
    const ocelot_sync_decoder_t* decoder,
    size_t* only_remote_count_out,
    size_t* only_local_count_out)
{
    if (!decoder || !only_remote_count_out || !only_local_count_out) return OCELOT_INVALID_INPUT;
    if (only_remote_count_out == only_local_count_out ||
        v2_spans_overlap(only_remote_count_out, sizeof(*only_remote_count_out), decoder, decoder->arena_bytes) ||
        v2_spans_overlap(only_local_count_out, sizeof(*only_local_count_out), decoder, decoder->arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    if (__atomic_load_n(&decoder->busy_depth, __ATOMIC_ACQUIRE) != 0u) return OCELOT_BAD_STATE;
    if (!decoder->reconciled) return OCELOT_BAD_STATE;
    *only_remote_count_out = decoder->final_remote_cnt;
    *only_local_count_out  = decoder->final_local_cnt;
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_decoder_extract_diff(
    const ocelot_sync_decoder_t* decoder,
    void* only_remote,
    size_t remote_capacity,
    void* only_local,
    size_t local_capacity)
{
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (__atomic_load_n(&decoder->busy_depth, __ATOMIC_ACQUIRE) != 0u) return OCELOT_BAD_STATE;
    if (!decoder->reconciled) return OCELOT_BAD_STATE;
    if (remote_capacity < decoder->final_remote_cnt || local_capacity < decoder->final_local_cnt) {
        return OCELOT_BUFFER_TOO_SMALL;
    }
    if (decoder->final_remote_cnt > 0u && !only_remote) return OCELOT_INVALID_INPUT;
    if (decoder->final_local_cnt > 0u && !only_local) return OCELOT_INVALID_INPUT;
    if (remote_capacity > (~static_cast<size_t>(0)) / decoder->cfg.key_bytes ||
        local_capacity  > (~static_cast<size_t>(0)) / decoder->cfg.key_bytes) {
        return OCELOT_INVALID_SIZE;
    }

    const size_t rcap_b = remote_capacity * decoder->cfg.key_bytes;
    const size_t lcap_b = local_capacity  * decoder->cfg.key_bytes;
    if ((only_remote && v2_spans_overlap(only_remote, rcap_b, decoder, decoder->arena_bytes)) ||
        (only_local  && v2_spans_overlap(only_local,  lcap_b, decoder, decoder->arena_bytes)) ||
        (only_remote && only_local && v2_spans_overlap(only_remote, rcap_b, only_local, lcap_b))) {
        return OCELOT_INVALID_INPUT;
    }

    const size_t rb = decoder->final_remote_cnt * decoder->cfg.key_bytes;
    const size_t lb = decoder->final_local_cnt  * decoder->cfg.key_bytes;
    if (rb > 0u) memcpy(only_remote, decoder->final_remote, rb);
    if (lb > 0u) memcpy(only_local,  decoder->final_local,  lb);
    return OCELOT_OK;
}

ocelot_status_t ocelot_sync_wire_header_decode(
    const void* src,
    size_t src_bytes,
    ocelot_sync_wire_header_t* header_out)
{
    if (!src || !header_out) return OCELOT_INVALID_INPUT;
    if (v2_spans_overlap(src, src_bytes, header_out, sizeof(*header_out))) return OCELOT_INVALID_INPUT;
    if (src_bytes < OCELOT_SYNC_WIRE_HEADER_BYTES) return OCELOT_INCOMPLETE;
    const uint8_t* p = static_cast<const uint8_t*>(src);
    ocelot_sync_wire_header_t h{};
    h.magic         = ocelot::core_load_le32(p + 0u);
    h.version_major = p[4];
    h.version_minor = p[5];
    h.profile_id    = p[6];
    h.flight_flags  = p[7];
    h.param_u32     = ocelot::core_load_le32(p + 8u);
    h.payload_bytes = ocelot::core_load_le32(p + 12u);
    h.sender_count  = ocelot::core_load_le64(p + 16u);
    h.g32           = ocelot::core_load_le32(p + 24u);
    h.session_tag32 = ocelot::core_load_le32(p + 28u);
    h.vtc_lo        = ocelot::core_load_le64(p + 32u);
    h.vtc_hi        = ocelot::core_load_le64(p + 40u);

    if (h.magic != OCELOT_SYNC_WIRE_MAGIC) return OCELOT_CORRUPT;
    if (h.version_major != OCELOT_SYNC_WIRE_MAJOR || h.version_minor != OCELOT_SYNC_WIRE_MINOR) {
        return OCELOT_UNSUPPORTED_VERSION;
    }
    if (h.profile_id != OCELOT_SYNC_PROFILE_SLPB8 &&
        h.profile_id != OCELOT_SYNC_PROFILE_INDEXED46 &&
        h.profile_id != OCELOT_SYNC_PROFILE_CYCLIC32 &&
        h.profile_id != OCELOT_SYNC_PROFILE_LOOKUP32) {
        return OCELOT_UNSUPPORTED_PROFILE;
    }
    if ((h.flight_flags & ~0x3Fu) != 0u) return OCELOT_CORRUPT;
    if (ocelot::v2_slpb8_param_resv(h.param_u32) != 0u) return OCELOT_CORRUPT;
    if (h.sender_count > kV2MaxSetCardinality) return OCELOT_CORRUPT;
    *header_out = h;
    return OCELOT_OK;
}

} // extern "C"
