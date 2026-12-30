/*
 * Ocelot v2.0 (`OCELOT_2.0`) Key-Value Map & Arbitrary-Multiplicity Multiset Engine
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Strictly zero floating-point, zero SIMD headers, zero STL containers, zero heap allocations.
 */

#include "ocelot_core_internal.hpp"
#include "../internal/ocelot_sync_kernels.hpp"

#if defined(OCELOT_SWIFTPM) && defined(__clang__)
#  if defined(__aarch64__) || defined(_M_ARM64)
#    pragma clang attribute push(__attribute__((target("general-regs-only"))), apply_to=function)
#  elif defined(__x86_64__) || defined(_M_X64)
#    pragma clang attribute push(__attribute__((target("no-mmx,no-sse,no-sse2"))), apply_to=function)
#  endif
#endif

#include "../internal/ocelot_swiftpm_baseline.hpp"
OCELOT_SWIFTPM_BASELINE_BEGIN

namespace ocelot {
namespace {

static constexpr uint64_t kKvFp61Prime = 0x1FFFFFFFFFFFFFFFULL; /* 2^61 - 1 */
static constexpr uint32_t kKvMaxThreads = 64u;
static constexpr int32_t  kKvSlotEmpty = -1;
static constexpr int32_t  kKvSlotTombstone = -2;

static inline int32_t kv_i32_wrap_add(int32_t a, int32_t b) noexcept {
    return static_cast<int32_t>(static_cast<uint32_t>(a) + static_cast<uint32_t>(b));
}

static inline int32_t kv_i32_wrap_sub(int32_t a, int32_t b) noexcept {
    return static_cast<int32_t>(static_cast<uint32_t>(a) - static_cast<uint32_t>(b));
}

static inline uint64_t kv_fp61_add(uint64_t a, uint64_t b) noexcept {
    return ocelot_fp61_add(a, b);
}

static inline uint64_t kv_fp61_sub(uint64_t a, uint64_t b) noexcept {
    return ocelot_fp61_sub(a, b);
}

static inline uint64_t kv_fp61_mul(uint64_t a, uint64_t b) noexcept {
    return ocelot_fp61_mul(a, b);
}

static inline uint64_t kv_fp61_from_i64(int64_t m) noexcept {
    if (m >= 0) {
        uint64_t u = static_cast<uint64_t>(m);
        u = (u & kKvFp61Prime) + (u >> 61u);
        if (u >= kKvFp61Prime) u -= kKvFp61Prime;
        return u;
    }
    uint64_t mag = static_cast<uint64_t>(-(m + 1)) + 1ULL;
    mag = (mag & kKvFp61Prime) + (mag >> 61u);
    if (mag >= kKvFp61Prime) mag -= kKvFp61Prime;
    return (mag == 0ULL) ? 0ULL : (kKvFp61Prime - mag);
}

/* Fermat inversion over Mersenne prime p = 2^61 - 1: a^(2^61 - 3) mod p */
static uint64_t kv_fp61_inv(uint64_t a) noexcept {
    if (a == 0ULL) return 0ULL;
    uint64_t res = 1ULL;
    uint64_t base = a;
    uint64_t exp = kKvFp61Prime - 2ULL;
    while (exp > 0ULL) {
        if ((exp & 1ULL) != 0ULL) res = kv_fp61_mul(res, base);
        base = kv_fp61_mul(base, base);
        exp >>= 1u;
    }
    return res;
}

/* Wrapping 128-bit multiply by signed int32 multiplicity + accumulate into (acc_lo, acc_hi) */
static inline void kv_vtc128_accum_scaled(
    uint64_t& acc_lo,
    uint64_t& acc_hi,
    uint64_t v_lo,
    uint64_t v_hi,
    int64_t mult) noexcept
{
    if (mult == 0) return;
    const int32_t sgn = (mult > 0) ? 1 : -1;
    const uint64_t mag = (mult > 0)
                             ? static_cast<uint64_t>(mult)
                             : (static_cast<uint64_t>(-(mult + 1)) + 1ULL);
    if (mag == 1ULL) {
        core_vtc128_accum(acc_lo, acc_hi, v_lo, v_hi, sgn);
        return;
    }
#if defined(__SIZEOF_INT128__)
    __extension__ typedef unsigned __int128 kv_u128_t;
    const kv_u128_t p_lo = static_cast<kv_u128_t>(v_lo) * static_cast<kv_u128_t>(mag);
    const uint64_t out_lo = static_cast<uint64_t>(p_lo);
    const uint64_t out_hi = static_cast<uint64_t>(p_lo >> 64u) + v_hi * mag;
#else
    const uint64_t a0 = static_cast<uint32_t>(v_lo), a1 = v_lo >> 32u;
    const uint64_t b0 = static_cast<uint32_t>(mag),  b1 = mag >> 32u;
    const uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    const uint64_t mid = (p00 >> 32u) + static_cast<uint32_t>(p01) + static_cast<uint32_t>(p10);
    const uint64_t out_lo = (p00 & 0xFFFFFFFFULL) | (mid << 32u);
    const uint64_t carry = p11 + (p01 >> 32u) + (p10 >> 32u) + (mid >> 32u);
    const uint64_t out_hi = carry + v_hi * mag;
#endif
    core_vtc128_accum(acc_lo, acc_hi, out_lo, out_hi, sgn);
}

/* Portable SipHash-2-4-128 for arbitrary-length value envelopes & salts */
static inline void kv_sipround(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
    ocelot_sipround(v0, v1, v2, v3);
}

static OCELOT_NOINLINE void kv_siphash24_128_stream(
    uint64_t k0,
    uint64_t k1,
    uint32_t dom_tag,
    const uint8_t* key_ptr,
    uint32_t key_bytes,
    uint32_t meta32,
    const uint8_t* data_ptr,
    uint32_t data_len,
    uint64_t& out_lo,
    uint64_t& out_hi) noexcept
{
    uint64_t v0 = k0 ^ 0x736f6d6570736575ULL;
    uint64_t v1 = k1 ^ (0x646f72616e646f6dULL ^ 0xeeULL);
    uint64_t v2 = k0 ^ 0x6c7967656e657261ULL;
    uint64_t v3 = k1 ^ 0x7465646279746573ULL;

    const uint64_t hdr = (static_cast<uint64_t>(meta32) << 32u) | static_cast<uint64_t>(dom_tag);
    v3 ^= hdr;
    kv_sipround(v0, v1, v2, v3);
    kv_sipround(v0, v1, v2, v3);
    v0 ^= hdr;

    if (key_bytes == 4u) {
        const uint64_t kw = static_cast<uint64_t>(core_load_le32(key_ptr));
        v3 ^= kw;
        kv_sipround(v0, v1, v2, v3);
        kv_sipround(v0, v1, v2, v3);
        v0 ^= kw;
    } else {
        for (uint32_t off = 0u; off < key_bytes; off += 8u) {
            const uint64_t kw = core_load_le64(key_ptr + off);
            v3 ^= kw;
            kv_sipround(v0, v1, v2, v3);
            kv_sipround(v0, v1, v2, v3);
            v0 ^= kw;
        }
    }

    uint32_t pos = 0u;
    while (pos + 8u <= data_len) {
        const uint64_t m = core_load_le64(data_ptr + pos);
        v3 ^= m;
        kv_sipround(v0, v1, v2, v3);
        kv_sipround(v0, v1, v2, v3);
        v0 ^= m;
        pos += 8u;
    }
    uint64_t tail = static_cast<uint64_t>(data_len & 0xFFu) << 56u;
    for (uint32_t rem = 0u; pos + rem < data_len; ++rem) {
        tail |= static_cast<uint64_t>(data_ptr[pos + rem]) << (rem * 8u);
    }
    v3 ^= tail;
    kv_sipround(v0, v1, v2, v3);
    kv_sipround(v0, v1, v2, v3);
    v0 ^= tail;

    v2 ^= 0xeeULL;
    for (unsigned r = 0u; r < 4u; ++r) kv_sipround(v0, v1, v2, v3);
    out_lo = v0 ^ v1 ^ v2 ^ v3;

    v1 ^= 0xddULL;
    for (unsigned r = 0u; r < 4u; ++r) kv_sipround(v0, v1, v2, v3);
    out_hi = v0 ^ v1 ^ v2 ^ v3;
}

static inline uint64_t kv_hash_key_salted(
    uint64_t salt_k0,
    uint64_t salt_k1,
    const uint8_t* kp,
    uint32_t kb) noexcept
{
    uint64_t lo = 0ULL, hi = 0ULL;
    kv_siphash24_128_stream(salt_k0, salt_k1, 0x4B564854u, kp, kb, kb, nullptr, 0u, lo, hi);
    return lo ^ hi;
}

struct KvResolvedConfig {
    uint32_t key_bytes;
    uint32_t mode;             /* 0 = MAP, 1 = MULTISET */
    uint32_t value_kind;       /* 0 = FIXED, 1 = VARLEN */
    uint32_t schedule;         /* 0..3 */
    uint32_t prf;              /* 0 = AES128_MMO, 1 = SIPHASH24 */
    uint32_t isa;
    uint32_t value_slot_bytes; /* 0..512 */
    uint32_t flags;
    uint32_t max_records;
    uint32_t max_cells;
    uint32_t max_diff;
    uint32_t map_limbs;        /* 1, 2, or 4 */
    uint32_t fp61_limbs;       /* 1, 2, 3, or 5 */
    uint32_t upper_wire_limbs; /* map_limbs-1 or fp61_limbs-1 */
    uint32_t wire_has_meta;    /* 1 in MAP+VARLEN, else 0 */
    uint32_t wire_val_bytes;   /* max(0, vsb - 8) in MAP, 0 in MULTISET */
    uint32_t poly_limbs;       /* ceil(vsb / 8) in MAP, 0 in MULTISET */
    uint32_t wire_cell_bytes;
    uint32_t ram_cell_stride;  /* 64 + align64(wire_val_bytes) */
    uint8_t  wire_mode_flags;
    uint8_t  has_exporter;
    uint8_t  has_remote_commit;
    uint8_t  track_commit;
    uint8_t  session_id[16];
    uint8_t  exporter[32];
    uint8_t  remote_commit[32];
};

static ocelot_status_t kv_validate_and_resolve(
    const ocelot_kv_config_t* pub,
    KvResolvedConfig& out,
    const OcelotKernelTable** out_kt) noexcept
{
    if (!pub) return OCELOT_INVALID_INPUT;
    if (pub->reserved_u16 != 0u) return OCELOT_RESERVED_NONZERO;

    bool sid_nonzero = false;
    for (uint32_t i = 0u; i < 16u; ++i) {
        if (pub->session_id[i] != 0u) sid_nonzero = true;
    }
    if (!sid_nonzero) return OCELOT_INVALID_INPUT;

    const uint32_t kb = (pub->key_bytes == 0u) ? 8u : static_cast<uint32_t>(pub->key_bytes);
    if (kb != 4u && kb != 8u && kb != 16u && kb != 32u) return OCELOT_INVALID_SIZE;

    if (pub->mode > static_cast<uint8_t>(OCELOT_KV_MODE_MULTISET)) return OCELOT_UNSUPPORTED_PROFILE;
    if (pub->value_kind > static_cast<uint8_t>(OCELOT_KV_VALUE_VARLEN)) return OCELOT_UNSUPPORTED_PROFILE;
    if (pub->schedule > static_cast<uint8_t>(OCELOT_SCHED_HARMONIC)) return OCELOT_UNSUPPORTED_PROFILE;
    if (pub->prf > static_cast<uint8_t>(OCELOT_PRF_SIPHASH24)) return OCELOT_UNSUPPORTED_FLAGS;

    const uint32_t valid_flags = OCELOT_KV_FLAG_PINSKETCH_D32 | OCELOT_KV_FLAG_PUBLIC_SESSION | OCELOT_KV_FLAG_COMMITMENT;
    if ((pub->flags & ~valid_flags) != 0u) return OCELOT_UNSUPPORTED_FLAGS;

    uint32_t vsb = pub->value_slot_bytes;
    if (pub->mode == static_cast<uint8_t>(OCELOT_KV_MODE_MULTISET)) {
        if (vsb != 0u || pub->value_kind != static_cast<uint8_t>(OCELOT_KV_VALUE_FIXED)) {
            return OCELOT_INVALID_INPUT;
        }
    } else {
        if (vsb == 0u && pub->value_kind == static_cast<uint8_t>(OCELOT_KV_VALUE_VARLEN)) {
            vsb = OCELOT_KV_DEFAULT_INLINE;
        }
        if (pub->value_kind == static_cast<uint8_t>(OCELOT_KV_VALUE_VARLEN) && vsb < 16u) {
            return OCELOT_INVALID_SIZE;
        }
        if (vsb > OCELOT_KV_MAX_INLINE_BYTES) return OCELOT_INVALID_SIZE;
    }

    if ((pub->flags & OCELOT_KV_FLAG_PINSKETCH_D32) != 0u) {
        if (pub->mode != static_cast<uint8_t>(OCELOT_KV_MODE_MAP) || kb > 8u || vsb != 0u) {
            return OCELOT_UNSUPPORTED_FLAGS;
        }
    }
    if (pub->exporter_32 == nullptr && (pub->flags & OCELOT_KV_FLAG_PUBLIC_SESSION) == 0u) {
        return OCELOT_INVALID_INPUT;
    }

    if (pub->max_records > 0x3FFFFFFFu) return OCELOT_INVALID_SIZE;
    if (pub->max_diff > OCELOT_KV_MAX_DIFF) return OCELOT_INVALID_SIZE;
    uint32_t mc = pub->max_cells;
    if (mc == 0u) {
        const uint32_t eff_d = (pub->max_diff > 0u) ? pub->max_diff : 64u;
        const uint64_t auto_c = (static_cast<uint64_t>(eff_d) * 27ULL + 19ULL) / 20ULL + 64ULL;
        mc = (auto_c > kMaxProvisionedCells) ? kMaxProvisionedCells : static_cast<uint32_t>(auto_c);
    }
    if (mc == 0u || mc > kMaxProvisionedCells) return OCELOT_INVALID_SIZE;

    if (!is_valid_isa_raw(pub->isa)) return OCELOT_UNSUPPORTED_ISA;
    ocelot_status_t isa_st = OCELOT_OK;
    const OcelotKernelTable* kt = ocelot_resolve_kernels(static_cast<ocelot_isa_t>(pub->isa), &isa_st);
    if (!kt) return isa_st;

    memset(&out, 0, sizeof(out));
    out.key_bytes        = kb;
    out.mode             = pub->mode;
    out.value_kind       = pub->value_kind;
    out.schedule         = pub->schedule;
    out.prf              = pub->prf;
    out.isa              = pub->isa;
    out.value_slot_bytes = vsb;
    out.flags            = pub->flags;
    out.max_records      = pub->max_records;
    out.max_cells        = mc;
    out.max_diff         = (pub->max_diff > 0u) ? pub->max_diff : ((mc < OCELOT_KV_MAX_DIFF) ? mc : OCELOT_KV_MAX_DIFF);

    out.map_limbs  = (kb <= 8u) ? 1u : (kb / 8u);
    out.fp61_limbs = (kb == 4u) ? 1u : ((kb == 8u) ? 2u : ((kb == 16u) ? 3u : 5u));
    out.upper_wire_limbs = (out.mode == 0u) ? (out.map_limbs - 1u) : (out.fp61_limbs - 1u);
    out.wire_has_meta    = (out.mode == 0u && out.value_kind == static_cast<uint32_t>(OCELOT_KV_VALUE_VARLEN)) ? 1u : 0u;
    out.wire_val_bytes   = (out.mode == 0u && vsb > 8u) ? (vsb - 8u) : 0u;
    out.poly_limbs       = (out.mode == 0u && vsb > 0u) ? ((vsb + 7u) / 8u) : 0u;
    out.wire_cell_bytes  = 4u + 24u + 8u * out.upper_wire_limbs + 4u * out.wire_has_meta + out.wire_val_bytes;
    out.ram_cell_stride  = 64u + ((out.wire_val_bytes + 63u) & ~63u);

    uint8_t mf = static_cast<uint8_t>(out.mode & 1u);
    if (out.value_kind != 0u) mf |= 0x02u;
    if ((out.flags & OCELOT_KV_FLAG_PINSKETCH_D32) != 0u) mf |= 0x04u;
    if (out.prf == static_cast<uint32_t>(OCELOT_PRF_AES128_MMO)) mf |= 0x08u;
    mf |= static_cast<uint8_t>((out.schedule & 3u) << 4u);
    out.wire_mode_flags = mf;

    memcpy(out.session_id, pub->session_id, 16u);
    if (pub->exporter_32 != nullptr) {
        out.has_exporter = 1u;
        memcpy(out.exporter, pub->exporter_32, 32u);
    }
    if (pub->remote_commitment_32 != nullptr) {
        out.has_remote_commit = 1u;
        memcpy(out.remote_commit, pub->remote_commitment_32, 32u);
    }
    if ((pub->flags & OCELOT_KV_FLAG_COMMITMENT) != 0u || pub->remote_commitment_32 != nullptr) {
        out.track_commit = 1u;
    }
    if (out_kt) *out_kt = kt;
    return OCELOT_OK;
}

static inline size_t kv_next_pow2_slots(uint32_t cap) noexcept {
    if (cap == 0u) return 0u;
    size_t need = static_cast<size_t>(cap) * 2u;
    if (need < 64u) need = 64u;
    size_t p = 64u;
    while (p < need && p <= (SIZE_MAX >> 1u)) p <<= 1u;
    return p;
}

struct KvStoredRecMeta {
    uint64_t weight;
    uint64_t vtc_lo;
    uint64_t vtc_hi;
    uint32_t meta32;       /* (ov << 31) | len31 */
    int32_t  multiplicity; /* +1 in MAP, non-zero signed int32 in MULTISET */
    uint8_t  digest16[16];
    uint8_t  active;
    uint8_t  peeled;
    uint8_t  pad[2];
    int32_t  next_free;
};
static_assert(sizeof(KvStoredRecMeta) == 56u, "KvStoredRecMeta size check");

struct KvMtWorkerSlice {
    uint8_t* cells;
    uint64_t vtc_lo;
    uint64_t vtc_hi;
    uint64_t pinsketch_odd[32];
    uint64_t commit_acc[4];
    uint32_t bad_err;
    uint32_t completed;
};

static inline uint32_t kv_resolve_sched_id(uint32_t sched_cfg) noexcept {
    if (sched_cfg == static_cast<uint32_t>(OCELOT_SCHED_BETA_120)) return kSchedBeta120;
    if (sched_cfg == static_cast<uint32_t>(OCELOT_SCHED_BETA_162)) return kSchedBeta162;
    if (sched_cfg == static_cast<uint32_t>(OCELOT_SCHED_HARMONIC)) return kSchedHarmonic;
    return kSchedBeta150;
}

static void kv_init_session_crypto(
    const KvResolvedConfig& cfg,
    OcelotPrfCtx& prf_loc,
    OcelotPrfCtx& prf_val,
    OcelotPrfCtx& prf_poly,
    uint64_t& alpha64,
    uint64_t& alpha_fp61) noexcept
{
    const uint32_t internal_prf = (cfg.prf == static_cast<uint32_t>(OCELOT_PRF_AES128_MMO)) ? 1u : 0u;
    ocelot_prf_ctx_init(
        &prf_loc, cfg.session_id,
        cfg.has_exporter ? cfg.exporter : nullptr,
        cfg.has_exporter ? 32u : 0u,
        internal_prf, cfg.key_bytes);

    uint8_t val_sid[16];
    uint8_t poly_sid[16];
    for (uint32_t i = 0u; i < 16u; ++i) {
        val_sid[i]  = static_cast<uint8_t>(cfg.session_id[i] ^ (0xA5u + static_cast<uint8_t>(i * 17u)));
        poly_sid[i] = static_cast<uint8_t>(cfg.session_id[i] ^ (0x5Au + static_cast<uint8_t>(i * 29u)));
    }
    ocelot_prf_ctx_init(
        &prf_val, val_sid,
        cfg.has_exporter ? cfg.exporter : nullptr,
        cfg.has_exporter ? 32u : 0u,
        internal_prf, cfg.key_bytes);
    ocelot_prf_ctx_init(
        &prf_poly, poly_sid,
        cfg.has_exporter ? cfg.exporter : nullptr,
        cfg.has_exporter ? 32u : 0u,
        internal_prf, cfg.key_bytes);

    uint64_t a0 = 0ULL, a1 = 0ULL;
    kv_siphash24_128_stream(
        prf_val.sip_mix_k0, prf_val.sip_mix_k1, 0x4B56414Cu,
        cfg.session_id, 16u, cfg.key_bytes, nullptr, 0u, a0, a1);
    alpha64 = (a0 != 0ULL) ? a0 : 2ULL;
    alpha_fp61 = (a1 % (kKvFp61Prime - 1ULL)) + 1ULL;
}

static inline uint64_t kv_load_repr_limb64(
    const uint8_t* repr,
    uint32_t eff_len,
    uint32_t limb_idx) noexcept
{
    const uint32_t off = limb_idx * 8u;
    if (off >= eff_len || repr == nullptr) return 0ULL;
    const uint32_t rem = eff_len - off;
    if (rem >= 8u) return core_load_le64(repr + off);
    uint64_t v = 0ULL;
    for (uint32_t b = 0u; b < rem; ++b) {
        v |= static_cast<uint64_t>(repr[off + b]) << (b * 8u);
    }
    return v;
}

/*
 * OC-ALG-R4-01 Invertible Polynomial Value Weight over GF(2^64) (0x1B):
 *   For key k with domain-separated PRF pair (c_k, a_k) where (a_k & 1) == 1 (a_k != 0):
 *     P_tail(meta32, v_1..v_{L-1}; a_k) = (\bigoplus_{i=1}^{L-1} v_i * a_k^i) ^ (mu * a_k^L)
 *     w_k(meta32, v) = c_k ^ ((v_0 ^ P_tail) * a_k)
 *   where mu = meta32 if wire_has_meta != 0 else 0, and L = ceil(vsb / 8).
 *   On peel, given s0 -> w_k, meta32, and wire tail (v_1..v_{L-1}), the first 8 value bytes
 *   invert uniquely in O(1) without transmitting v_0 on the wire:
 *     v_0 = ((w_k ^ c_k) * a_k^{-1}) ^ P_tail.
 */
static inline uint64_t kv_gf64_inv_fast(const OcelotKernelTable* kt, uint64_t a) noexcept {
    if (a == 0ULL) return 0ULL;
    if (kt != nullptr && kt->isa_id != OCELOT_ISA_SCALAR) {
        alignas(64) const uint64_t in8[8] = {a, 1ULL, 1ULL, 1ULL, 1ULL, 1ULL, 1ULL, 1ULL};
        alignas(64) uint64_t out8[8];
        kt->gf64_mul_batch(in8, nullptr, out8, 8u);
        return out8[0];
    }
    return gf64_inv(a);
}

static inline uint64_t kv_eval_poly_tail_from_ak(
    const KvResolvedConfig& cfg,
    const OcelotKernelTable* kt,
    uint64_t ak,
    uint32_t meta32,
    const uint8_t* tail_bytes) noexcept
{
    if (cfg.poly_limbs == 0u) return 0ULL;
    const uint32_t n_tail = cfg.poly_limbs - 1u;
    const uint32_t total_terms = n_tail + ((cfg.wire_has_meta != 0u) ? 1u : 0u);
    if (kt != nullptr && kt->isa_id != OCELOT_ISA_SCALAR && total_terms >= 4u) {
        const uint64_t ak1 = ak;
        const uint64_t ak2 = gf64_sq(ak1);
        const uint64_t ak4 = gf64_sq(ak2);
        const uint64_t ak8 = gf64_sq(ak4);
        alignas(64) uint64_t lhs2[2] = {ak1, ak1};
        alignas(64) uint64_t rhs2[2] = {ak2, ak4};
        alignas(64) uint64_t out2[2];
        kt->gf64_mul_batch(lhs2, rhs2, out2, 2u);
        const uint64_t ak3 = out2[0];
        const uint64_t ak5 = out2[1];
        const uint64_t ak6 = gf64_sq(ak3);
        uint64_t ak7 = 0ULL;
        kt->gf64_mul_batch(&ak3, &ak4, &ak7, 1u);

        alignas(64) const uint64_t ak_pow[8] = {ak1, ak2, ak3, ak4, ak5, ak6, ak7, ak8};
        alignas(64) uint64_t coeffs[8];
        alignas(64) uint64_t prods[8];

        uint64_t total_acc = 0ULL;
        uint32_t pos = total_terms;
        while (pos > 0u) {
            const uint32_t chunk = (pos > 8u) ? 8u : pos;
            const uint32_t base = pos - chunk;
            if (pos < total_terms) {
                uint64_t shifted_acc = 0ULL;
                const uint64_t shift_pow = (chunk == 8u) ? ak8 : ak_pow[chunk - 1u];
                kt->gf64_mul_batch(&total_acc, &shift_pow, &shifted_acc, 1u);
                total_acc = shifted_acc;
            }
            for (uint32_t i = 0u; i < chunk; ++i) {
                const uint32_t term_idx = base + i;
                coeffs[i] = (term_idx < n_tail)
                                ? kv_load_repr_limb64(tail_bytes, cfg.wire_val_bytes, term_idx)
                                : static_cast<uint64_t>(meta32);
            }
            kt->gf64_mul_batch(coeffs, ak_pow, prods, chunk);
            uint64_t block_xor = 0ULL;
            for (uint32_t i = 0u; i < chunk; ++i) block_xor ^= prods[i];
            total_acc ^= block_xor;
            pos = base;
        }
        return total_acc;
    }

    uint64_t acc = (cfg.wire_has_meta != 0u) ? static_cast<uint64_t>(meta32) : 0ULL;
    for (uint32_t l = cfg.poly_limbs; l > 1u; --l) {
        acc = gf64_mul(acc, ak) ^ kv_load_repr_limb64(tail_bytes, cfg.wire_val_bytes, l - 2u);
    }
    return gf64_mul(acc, ak);
}

static inline uint64_t kv_eval_poly_weight_one(
    const KvResolvedConfig& cfg,
    const OcelotKernelTable* kt,
    const OcelotPrfCtx& prf_poly,
    const uint8_t* key_ptr,
    uint32_t meta32,
    const uint8_t* repr) noexcept
{
    uint64_t ck = 0ULL, ak = 0ULL;
    kt->prf_eval_batch(&prf_poly, key_ptr, 1u, &ck, &ak, nullptr, nullptr, nullptr, nullptr, 0);
    const uint32_t vsb = cfg.value_slot_bytes;
    if (vsb == 0u) {
        return (ck != 0ULL) ? ck : 1ULL;
    }
    const uint8_t* const tail = (cfg.wire_val_bytes > 0u && repr != nullptr) ? (repr + 8u) : nullptr;
    const uint64_t p_tail = kv_eval_poly_tail_from_ak(cfg, kt, ak, meta32, tail);
    const uint64_t v0 = kv_load_repr_limb64(repr, vsb, 0u);
    if (kt != nullptr && kt->isa_id != OCELOT_ISA_SCALAR) {
        const uint64_t lhs = v0 ^ p_tail;
        uint64_t prod = 0ULL;
        kt->gf64_mul_batch(&lhs, &ak, &prod, 1u);
        return ck ^ prod;
    }
    return ck ^ gf64_mul(v0 ^ p_tail, ak);
}

static OCELOT_NOINLINE void kv_eval_poly_weights_batch(
    const KvResolvedConfig& cfg,
    const OcelotKernelTable* kt,
    const OcelotPrfCtx& prf_poly,
    const uint8_t* keys_packed,
    size_t n,
    const uint32_t* meta_tile,
    const uint8_t* const* eff_ptrs,
    const uint32_t* eff_lens,
    uint64_t* out_weights) noexcept
{
    if (n == 0u) return;
    alignas(64) uint64_t ck_tile[16];
    alignas(64) uint64_t ak_tile[16];
    kt->prf_eval_batch(&prf_poly, keys_packed, n, ck_tile, ak_tile, nullptr, nullptr, nullptr, nullptr, 0);

    if (cfg.value_slot_bytes == 0u) {
        for (size_t j = 0u; j < n; ++j) {
            out_weights[j] = (ck_tile[j] != 0ULL) ? ck_tile[j] : 1ULL;
        }
        return;
    }

    alignas(64) uint64_t acc_tile[16];
    alignas(64) uint64_t prod_tile[16];
    const uint32_t L = cfg.poly_limbs;

    if (cfg.wire_has_meta != 0u) {
        for (size_t j = 0u; j < n; ++j) {
            acc_tile[j] = static_cast<uint64_t>(meta_tile[j]);
        }
        for (uint32_t l = L; l > 0u; --l) {
            kt->gf64_mul_batch(acc_tile, ak_tile, prod_tile, n);
            for (size_t j = 0u; j < n; ++j) {
                acc_tile[j] = prod_tile[j] ^ kv_load_repr_limb64(eff_ptrs[j], eff_lens[j], l - 1u);
            }
        }
    } else {
        for (size_t j = 0u; j < n; ++j) {
            acc_tile[j] = kv_load_repr_limb64(eff_ptrs[j], eff_lens[j], L - 1u);
        }
        for (uint32_t l = L - 1u; l > 0u; --l) {
            kt->gf64_mul_batch(acc_tile, ak_tile, prod_tile, n);
            for (size_t j = 0u; j < n; ++j) {
                acc_tile[j] = prod_tile[j] ^ kv_load_repr_limb64(eff_ptrs[j], eff_lens[j], l - 1u);
            }
        }
    }
    kt->gf64_mul_batch(acc_tile, ak_tile, prod_tile, n);
    for (size_t j = 0u; j < n; ++j) {
        out_weights[j] = ck_tile[j] ^ prod_tile[j];
    }
}

/* Derive canonical value representation, 128b digest, field weight, and 128b VTC */
static OCELOT_NOINLINE ocelot_status_t kv_encode_value_envelope(
    const KvResolvedConfig& cfg,
    const OcelotKernelTable* kt,
    const OcelotPrfCtx& prf_val,
    const OcelotPrfCtx& prf_poly,
    const uint8_t* key_ptr,
    const uint8_t* raw_val,
    uint32_t val_len,
    uint32_t& out_meta32,
    uint8_t* out_repr,
    uint8_t out_digest16[16],
    uint64_t& out_weight,
    uint64_t& out_vtc_lo,
    uint64_t& out_vtc_hi,
    bool compute_map_weight = true) noexcept
{
    if (cfg.mode == static_cast<uint32_t>(OCELOT_KV_MODE_MULTISET)) {
        out_meta32 = 0u;
        memset(out_digest16, 0, 16u);
        uint64_t w_lo = 0ULL, w_hi = 0ULL;
        kv_siphash24_128_stream(
            prf_val.sip_mix_k0, prf_val.sip_mix_k1, 0x4B564D57u,
            key_ptr, cfg.key_bytes, 0u, nullptr, 0u, w_lo, w_hi);
        out_weight = (w_lo % (kKvFp61Prime - 1ULL)) + 1ULL;
        kv_siphash24_128_stream(
            prf_val.sip_vtc_k0, prf_val.sip_vtc_k1, 0x4B564D56u,
            key_ptr, cfg.key_bytes, 0u, nullptr, 0u, out_vtc_lo, out_vtc_hi);
        return OCELOT_OK;
    }

    if (val_len > 0x7FFFFFFFu) return OCELOT_INVALID_SIZE;
    if (val_len > 0u && raw_val == nullptr) return OCELOT_INVALID_INPUT;

    const uint32_t vsb = cfg.value_slot_bytes;
    uint32_t ov = 0u;
    if (cfg.value_kind == static_cast<uint32_t>(OCELOT_KV_VALUE_FIXED)) {
        if (val_len != vsb) return OCELOT_INVALID_SIZE;
        if (vsb > 0u && out_repr != raw_val) memcpy(out_repr, raw_val, vsb);
    } else {
        if (val_len <= vsb) {
            if (val_len > 0u && out_repr != raw_val) memcpy(out_repr, raw_val, val_len);
            if (vsb > val_len) memset(out_repr + val_len, 0, vsb - val_len);
        } else {
            if (vsb < 16u) return OCELOT_INVALID_SIZE;
            ov = 1u;
            uint64_t d0 = 0ULL, d1 = 0ULL;
            kv_siphash24_128_stream(
                prf_val.sip_item_k0, prf_val.sip_item_k1, 0x4B564F56u,
                key_ptr, cfg.key_bytes, val_len, raw_val, val_len, d0, d1);
            core_store_le64(out_repr + 0u, d0);
            core_store_le64(out_repr + 8u, d1);
            if (vsb > 16u) memset(out_repr + 16u, 0, vsb - 16u);
        }
    }

    out_meta32 = (ov << 31u) | val_len;
    if (ov != 0u) {
        memcpy(out_digest16, out_repr, 16u);
    } else {
        uint64_t d0 = 0ULL, d1 = 0ULL;
        kv_siphash24_128_stream(
            prf_val.sip_item_k0, prf_val.sip_item_k1, 0x4B564447u,
            key_ptr, cfg.key_bytes, out_meta32, out_repr, val_len, d0, d1);
        core_store_le64(out_digest16 + 0u, d0);
        core_store_le64(out_digest16 + 8u, d1);
    }

    if (compute_map_weight) {
        out_weight = kv_eval_poly_weight_one(
            cfg, kt, prf_poly, key_ptr, out_meta32, (vsb > 0u) ? out_repr : nullptr);
    } else {
        out_weight = 0ULL;
    }

    kv_siphash24_128_stream(
        prf_val.sip_vtc_k0, prf_val.sip_vtc_k1, 0x4B565654u,
        key_ptr, cfg.key_bytes, out_meta32, out_digest16, 16u, out_vtc_lo, out_vtc_hi);
    return OCELOT_OK;
}

/* Re-derive (digest16, vtc128, and optional poly weight) strictly from decoded (key, meta32, repr)! */
static OCELOT_NOINLINE bool kv_verify_and_derive_from_repr(
    const KvResolvedConfig& cfg,
    const OcelotPrfCtx& prf_val,
    const uint8_t* key_ptr,
    uint32_t meta32,
    const uint8_t* repr,
    uint8_t out_digest16[16],
    uint64_t& out_vtc_lo,
    uint64_t& out_vtc_hi,
    const OcelotKernelTable* opt_kt = nullptr,
    const OcelotPrfCtx* opt_prf_poly = nullptr,
    uint64_t* opt_out_weight = nullptr) noexcept
{
    const uint32_t vsb = cfg.value_slot_bytes;
    const uint32_t ov = meta32 >> 31u;
    const uint32_t vlen = meta32 & 0x7FFFFFFFu;

    if (cfg.value_kind == static_cast<uint32_t>(OCELOT_KV_VALUE_FIXED)) {
        if (ov != 0u || vlen != vsb) return false;
    } else {
        if (ov == 0u) {
            if (vlen > vsb) return false;
            for (uint32_t b = vlen; b < vsb; ++b) {
                if (repr[b] != 0u) return false;
            }
        } else {
            if (vsb < 16u || vlen <= vsb) return false;
            for (uint32_t b = 16u; b < vsb; ++b) {
                if (repr[b] != 0u) return false;
            }
        }
    }

    if (ov != 0u) {
        memcpy(out_digest16, repr, 16u);
    } else {
        uint64_t d0 = 0ULL, d1 = 0ULL;
        kv_siphash24_128_stream(
            prf_val.sip_item_k0, prf_val.sip_item_k1, 0x4B564447u,
            key_ptr, cfg.key_bytes, meta32, repr, vlen, d0, d1);
        core_store_le64(out_digest16 + 0u, d0);
        core_store_le64(out_digest16 + 8u, d1);
    }

    if (opt_out_weight != nullptr && opt_kt != nullptr && opt_prf_poly != nullptr) {
        *opt_out_weight = kv_eval_poly_weight_one(
            cfg, opt_kt, *opt_prf_poly, key_ptr, meta32, (vsb > 0u) ? repr : nullptr);
    }

    kv_siphash24_128_stream(
        prf_val.sip_vtc_k0, prf_val.sip_vtc_k1, 0x4B565654u,
        key_ptr, cfg.key_bytes, meta32, out_digest16, 16u, out_vtc_lo, out_vtc_hi);
    return true;
}

static inline void kv_unpack_key_map_limbs(const uint8_t* kp, uint32_t kb, uint64_t limbs_out[4]) noexcept {
    limbs_out[0] = 0ULL; limbs_out[1] = 0ULL; limbs_out[2] = 0ULL; limbs_out[3] = 0ULL;
    if (kb == 4u) {
        limbs_out[0] = static_cast<uint64_t>(core_load_le32(kp));
    } else {
        const uint32_t nl = kb / 8u;
        for (uint32_t l = 0u; l < nl; ++l) limbs_out[l] = core_load_le64(kp + l * 8u);
    }
}

static inline void kv_unpack_key_fp61_limbs(const uint8_t* kp, uint32_t kb, uint64_t limbs_out[5]) noexcept {
    limbs_out[0] = 0ULL; limbs_out[1] = 0ULL; limbs_out[2] = 0ULL; limbs_out[3] = 0ULL; limbs_out[4] = 0ULL;
    uint32_t pos = 0u;
    uint32_t l = 0u;
    while (pos < kb) {
        const uint32_t chunk = ((kb - pos) < 7u) ? (kb - pos) : 7u;
        uint64_t v = 0ULL;
        for (uint32_t b = 0u; b < chunk; ++b) {
            v |= static_cast<uint64_t>(kp[pos + b]) << (b * 8u);
        }
        limbs_out[l++] = v;
        pos += chunk;
    }
}

static inline bool kv_pack_key_fp61_limbs(const uint64_t limbs[5], uint32_t kb, uint8_t* kp_out) noexcept {
    uint32_t pos = 0u;
    uint32_t l = 0u;
    while (pos < kb) {
        const uint32_t chunk = ((kb - pos) < 7u) ? (kb - pos) : 7u;
        const uint64_t max_val = (chunk == 7u) ? (1ULL << 56u) : (1ULL << (chunk * 8u));
        if (limbs[l] >= max_val) return false;
        const uint64_t v = limbs[l++];
        for (uint32_t b = 0u; b < chunk; ++b) {
            kp_out[pos + b] = static_cast<uint8_t>(v >> (b * 8u));
        }
        pos += chunk;
    }
    return true;
}

static inline void kv_commit_accum_one(
    const OcelotPrfCtx& prf_val,
    const uint8_t* kp,
    uint32_t kb,
    uint32_t meta32,
    const uint8_t digest16[16],
    int64_t mult,
    uint64_t commit_acc[4]) noexcept
{
    uint64_t c0 = 0ULL, c1 = 0ULL, c2 = 0ULL, c3 = 0ULL;
    kv_siphash24_128_stream(
        prf_val.sip_item_k0 ^ 0x1122334455667788ULL,
        prf_val.sip_vtc_k1  ^ 0x99AABBCCDDEEFF00ULL,
        0x4B564330u, kp, kb, meta32, digest16, 16u, c0, c1);
    kv_siphash24_128_stream(
        prf_val.sip_vtc_k0  ^ 0x55AA55AA55AA55AAULL,
        prf_val.sip_mix_k1  ^ 0x33CC33CC33CC33CCULL,
        0x4B564331u, kp, kb, meta32, digest16, 16u, c2, c3);
    kv_vtc128_accum_scaled(commit_acc[0], commit_acc[1], c0, c1, mult);
    kv_vtc128_accum_scaled(commit_acc[2], commit_acc[3], c2, c3, mult);
}

/* Scatter a single prepared record into coded cells (+ optional PinSketch-32) */
static OCELOT_NOINLINE void kv_scatter_single_record(
    const KvResolvedConfig& cfg,
    const OcelotKernelTable* kt,
    uint32_t sched_id,
    uint64_t prng_lo,
    uint64_t prng_hi,
    uint64_t wx0,
    int32_t delta_cnt,
    uint32_t meta32,
    uint64_t s0_contrib,
    uint64_t s1_contrib,
    uint64_t s2_contrib,
    const uint64_t upper_contrib[4],
    const uint8_t* repr,
    uint8_t* cells,
    uint64_t* pinsketch_odd) noexcept
{
    if (delta_cnt == 0 && s0_contrib == 0ULL) return;
    if ((cfg.flags & OCELOT_KV_FLAG_PINSKETCH_D32) != 0u && pinsketch_odd != nullptr && (delta_cnt & 1) != 0) {
        kt->gf64_pinsketch_accum_d32(&wx0, 1u, pinsketch_odd);
    }

    const uint32_t max_c = cfg.max_cells;
    const uint32_t stride = cfg.ram_cell_stride;
    const uint32_t wvb = cfg.wire_val_bytes;
    uint64_t st = prng_lo;
    const uint64_t inc = prng_hi;
    uint32_t idx = 0u;

    if (cfg.mode == 0u) {
        while (idx < max_c) {
            uint8_t* const cp = cells + static_cast<size_t>(idx) * stride;
            OcelotKvCellRamHdr* const h = reinterpret_cast<OcelotKvCellRamHdr*>(cp);
            h->count = kv_i32_wrap_add(h->count, delta_cnt);
            h->meta32 ^= meta32;
            h->s0 ^= s0_contrib;
            h->s1 ^= s1_contrib;
            h->s2 ^= s2_contrib;
            for (uint32_t u = 0u; u < cfg.upper_wire_limbs; ++u) {
                h->upper[u] ^= upper_contrib[u];
            }
            if (wvb > 0u && repr != nullptr) {
                const uint8_t* const tp = repr + 8u;
                uint8_t* const rp = cp + 64u;
                uint32_t off = 0u;
                for (; off + 8u <= wvb; off += 8u) {
                    const uint64_t a = core_load_le64(rp + off);
                    const uint64_t b = core_load_le64(tp + off);
                    core_store_le64(rp + off, a ^ b);
                }
                for (; off < wvb; ++off) rp[off] ^= tp[off];
            }
            uint64_t rnd = 0ULL;
            kt->splitmix64_step_batch(&st, &inc, &rnd, 1u);
            idx = ocelot_next_cell(idx, rnd, sched_id);
        }
    } else {
        while (idx < max_c) {
            OcelotKvCellRamHdr* const h =
                reinterpret_cast<OcelotKvCellRamHdr*>(cells + static_cast<size_t>(idx) * stride);
            h->count = kv_i32_wrap_add(h->count, delta_cnt);
            h->s0 = kv_fp61_add(h->s0, s0_contrib);
            h->s1 = kv_fp61_add(h->s1, s1_contrib);
            h->s2 = kv_fp61_add(h->s2, s2_contrib);
            for (uint32_t u = 0u; u < cfg.upper_wire_limbs; ++u) {
                h->upper[u] = kv_fp61_add(h->upper[u], upper_contrib[u]);
            }
            uint64_t rnd = 0ULL;
            kt->splitmix64_step_batch(&st, &inc, &rnd, 1u);
            idx = ocelot_next_cell(idx, rnd, sched_id);
        }
    }
}

/* Prepare & scatter a single key+envelope with signed multiplicity `signed_mult` */
static OCELOT_NOINLINE void kv_apply_prepared_record(
    const KvResolvedConfig& cfg,
    const OcelotKernelTable* kt,
    const OcelotPrfCtx& prf_loc,
    const OcelotPrfCtx& prf_val,
    uint32_t sched_id,
    uint64_t alpha64,
    uint64_t alpha_fp61,
    const uint8_t* kp,
    uint32_t meta32,
    const uint8_t* repr,
    const uint8_t digest16[16],
    uint64_t weight,
    uint64_t rec_vtc_lo,
    uint64_t rec_vtc_hi,
    int32_t signed_mult,
    uint8_t* cells,
    uint64_t& io_vtc_lo,
    uint64_t& io_vtc_hi,
    uint64_t* io_pinsketch_odd,
    uint64_t* opt_commit_acc) noexcept
{
    if (signed_mult == 0) return;

    uint64_t plo = 0ULL, phi = 0ULL, wx0 = 0ULL, d_vlo = 0ULL, d_vhi = 0ULL;
    uint32_t d_tag = 0u;
    kt->prf_eval_batch(&prf_loc, kp, 1u, &plo, &phi, &d_tag, &wx0, &d_vlo, &d_vhi, 1);

    kv_vtc128_accum_scaled(io_vtc_lo, io_vtc_hi, rec_vtc_lo, rec_vtc_hi, signed_mult);
    if (opt_commit_acc != nullptr) {
        kv_commit_accum_one(prf_val, kp, cfg.key_bytes, meta32, digest16, signed_mult, opt_commit_acc);
    }

    uint64_t s0_c = 0ULL, s1_c = 0ULL, s2_c = 0ULL;
    uint64_t upper_c[4] = {0ULL, 0ULL, 0ULL, 0ULL};

    if (cfg.mode == 0u) {
        if ((signed_mult & 1) == 0) return;
        uint64_t klimbs[4];
        kv_unpack_key_map_limbs(kp, cfg.key_bytes, klimbs);
        s0_c = weight;
        kt->kv_moments_batch(&weight, klimbs, cfg.map_limbs, alpha64, 1u, &s1_c, &s2_c, upper_c);
        kv_scatter_single_record(
            cfg, kt, sched_id, plo, phi, wx0, signed_mult, meta32,
            s0_c, s1_c, s2_c, upper_c, repr, cells, io_pinsketch_odd);
    } else {
        uint64_t klimbs[5];
        kv_unpack_key_fp61_limbs(kp, cfg.key_bytes, klimbs);
        const uint64_t mu_fp = kv_fp61_from_i64(static_cast<int64_t>(signed_mult));
        s0_c = kv_fp61_mul(mu_fp, weight);
        uint64_t tau = klimbs[0];
        uint64_t ap = alpha_fp61;
        for (uint32_t l = 1u; l < cfg.fp61_limbs; ++l) {
            upper_c[l - 1u] = kv_fp61_mul(s0_c, klimbs[l]);
            tau = kv_fp61_add(tau, kv_fp61_mul(ap, klimbs[l]));
            ap = kv_fp61_mul(ap, alpha_fp61);
        }
        s1_c = kv_fp61_mul(s0_c, tau);
        s2_c = kv_fp61_mul(s1_c, tau);
        kv_scatter_single_record(
            cfg, kt, sched_id, plo, phi, wx0, signed_mult, 0u,
            s0_c, s1_c, s2_c, upper_c, nullptr, cells, nullptr);
    }
}

/* Vectorized 16-record tile ingestion calling `prf_eval_batch` + `kv_eval_poly_weights_batch` + `kv_moments_batch` */
static OCELOT_NOINLINE ocelot_status_t kv_accum_batch_range(
    const KvResolvedConfig& cfg,
    const OcelotKernelTable* kt,
    const OcelotPrfCtx& prf_loc,
    const OcelotPrfCtx& prf_val,
    const OcelotPrfCtx& prf_poly,
    uint32_t sched_id,
    uint64_t alpha64,
    uint64_t alpha_fp61,
    const ocelot_kv_batch_t& batch,
    size_t idx_begin,
    size_t idx_end,
    int32_t global_sign,
    uint8_t* cells,
    uint64_t& io_vtc_lo,
    uint64_t& io_vtc_hi,
    uint64_t* io_pinsketch_odd,
    uint64_t* opt_commit_acc,
    const KvStoredRecMeta* opt_staged_meta = nullptr,
    const uint8_t* opt_staged_repr = nullptr,
    uint32_t staged_base = 0u) noexcept
{
    const uint32_t kb = cfg.key_bytes;
    const uint32_t vsb = cfg.value_slot_bytes;
    const size_t val_stride = (batch.value_stride != 0u) ? batch.value_stride : static_cast<size_t>(vsb);
    const uint8_t* const keys_base = static_cast<const uint8_t*>(batch.keys);
    const uint8_t* const vals_base = static_cast<const uint8_t*>(batch.values);

    alignas(64) uint64_t plo_tile[16];
    alignas(64) uint64_t phi_tile[16];
    alignas(64) uint32_t tag_tile[16];
    alignas(64) uint64_t wx0_tile[16];
    alignas(64) uint64_t wt_tile[16];
    alignas(64) uint64_t klimb_tile[16 * 4];
    alignas(64) uint64_t s1_tile[16];
    alignas(64) uint64_t s2_tile[16];
    alignas(64) uint64_t upper_tile[16 * 3];
    alignas(64) uint8_t  repr_one[OCELOT_KV_MAX_INLINE_BYTES];

    size_t pos = idx_begin;
    while (pos < idx_end) {
        const size_t n = ((idx_end - pos) < 16u) ? (idx_end - pos) : 16u;
        uint64_t dummy_vlo = 0ULL, dummy_vhi = 0ULL;
        kt->prf_eval_batch(
            &prf_loc, keys_base + pos * kb, n,
            plo_tile, phi_tile, tag_tile, wx0_tile, &dummy_vlo, &dummy_vhi, 1);

        if (cfg.mode == 0u) {
            uint32_t meta_tile[16];
            int32_t  mult_tile[16];
            uint8_t  d16_tile[16][16];
            const uint8_t* eff_ptrs[16];
            uint32_t eff_lens[16];

            if (opt_staged_meta != nullptr) {
                for (size_t j = 0u; j < n; ++j) {
                    const size_t ridx = pos + j;
                    mult_tile[j] = (global_sign >= 0) ? 1 : -1;
                    const KvStoredRecMeta& sm = opt_staged_meta[staged_base + static_cast<uint32_t>(ridx)];
                    meta_tile[j] = sm.meta32;
                    wt_tile[j]   = sm.weight;
                    core_vtc128_accum(io_vtc_lo, io_vtc_hi, sm.vtc_lo, sm.vtc_hi, mult_tile[j]);
                    const uint8_t* const kptr = keys_base + ridx * kb;
                    if (opt_commit_acc != nullptr) {
                        kv_commit_accum_one(prf_val, kptr, kb, sm.meta32, sm.digest16, mult_tile[j], opt_commit_acc);
                    }
                    kv_unpack_key_map_limbs(kptr, kb, klimb_tile + j * cfg.map_limbs);
                }
            } else {
                for (size_t j = 0u; j < n; ++j) {
                    const size_t ridx = pos + j;
                    const int32_t raw_m = batch.multiplicities ? batch.multiplicities[ridx] : 1;
                    if (raw_m != 1) return OCELOT_INVALID_INPUT;
                    mult_tile[j] = (global_sign >= 0) ? 1 : -1;

                    const uint32_t vlen = (cfg.value_kind == static_cast<uint32_t>(OCELOT_KV_VALUE_VARLEN))
                                              ? batch.value_lengths[ridx]
                                              : vsb;
                    const size_t voff = batch.value_offsets
                                            ? static_cast<size_t>(batch.value_offsets[ridx])
                                            : (ridx * val_stride);
                    const uint8_t* const vptr = (vlen > 0u && vals_base != nullptr) ? (vals_base + voff) : nullptr;
                    const uint8_t* const kptr = keys_base + ridx * kb;

                    uint64_t vlo = 0ULL, vhi = 0ULL;
                    const ocelot_status_t est = kv_encode_value_envelope(
                        cfg, kt, prf_val, prf_poly, kptr, vptr, vlen,
                        meta_tile[j], repr_one, d16_tile[j], wt_tile[j], vlo, vhi, false);
                    if (est != OCELOT_OK) return est;

                    if (cfg.value_kind == static_cast<uint32_t>(OCELOT_KV_VALUE_FIXED)) {
                        eff_ptrs[j] = vptr;
                        eff_lens[j] = vsb;
                    } else if ((meta_tile[j] >> 31u) == 0u) {
                        eff_ptrs[j] = vptr;
                        eff_lens[j] = vlen;
                    } else {
                        eff_ptrs[j] = d16_tile[j];
                        eff_lens[j] = 16u;
                    }

                    core_vtc128_accum(io_vtc_lo, io_vtc_hi, vlo, vhi, mult_tile[j]);
                    if (opt_commit_acc != nullptr) {
                        kv_commit_accum_one(prf_val, kptr, kb, meta_tile[j], d16_tile[j], mult_tile[j], opt_commit_acc);
                    }
                    kv_unpack_key_map_limbs(kptr, kb, klimb_tile + j * cfg.map_limbs);
                }
                kv_eval_poly_weights_batch(
                    cfg, kt, prf_poly, keys_base + pos * kb, n, meta_tile, eff_ptrs, eff_lens, wt_tile);
            }

            kt->kv_moments_batch(
                wt_tile, klimb_tile, cfg.map_limbs, alpha64, n,
                s1_tile, s2_tile, (cfg.map_limbs > 1u) ? upper_tile : nullptr);

            for (size_t j = 0u; j < n; ++j) {
                const size_t ridx = pos + j;
                const uint8_t* repr_ptr = nullptr;
                if (cfg.wire_val_bytes > 0u) {
                    if (opt_staged_meta != nullptr && opt_staged_repr != nullptr) {
                        repr_ptr = opt_staged_repr + static_cast<size_t>(staged_base + static_cast<uint32_t>(ridx)) * vsb;
                    } else if (cfg.value_kind == static_cast<uint32_t>(OCELOT_KV_VALUE_FIXED)) {
                        repr_ptr = eff_ptrs[j];
                    } else if (eff_lens[j] > 8u) {
                        if (eff_lens[j] >= vsb) {
                            repr_ptr = eff_ptrs[j];
                        } else {
                            memcpy(repr_one, eff_ptrs[j], eff_lens[j]);
                            memset(repr_one + eff_lens[j], 0, vsb - eff_lens[j]);
                            repr_ptr = repr_one;
                        }
                    }
                }
                uint64_t u_one[4] = {0ULL, 0ULL, 0ULL, 0ULL};
                for (uint32_t u = 0u; u < cfg.upper_wire_limbs; ++u) {
                    u_one[u] = upper_tile[j * cfg.upper_wire_limbs + u];
                }
                const uint32_t wire_meta = (cfg.wire_has_meta != 0u) ? meta_tile[j] : 0u;
                kv_scatter_single_record(
                    cfg, kt, sched_id, plo_tile[j], phi_tile[j], wx0_tile[j],
                    mult_tile[j], wire_meta, wt_tile[j], s1_tile[j], s2_tile[j],
                    u_one, repr_ptr, cells, io_pinsketch_odd);
            }
        } else {
            for (size_t j = 0u; j < n; ++j) {
                const size_t ridx = pos + j;
                const int32_t raw_m = batch.multiplicities ? batch.multiplicities[ridx] : 1;
                if (raw_m == 0 || raw_m == INT32_MIN) return OCELOT_INVALID_INPUT;
                const int32_t sm = (global_sign >= 0) ? raw_m : -raw_m;
                const uint8_t* const kptr = keys_base + ridx * kb;

                uint32_t meta0 = 0u;
                uint8_t d16[16];
                uint64_t wt = 0ULL, vlo = 0ULL, vhi = 0ULL;
                (void)kv_encode_value_envelope(
                    cfg, kt, prf_val, prf_poly, kptr, nullptr, 0u, meta0, nullptr, d16, wt, vlo, vhi);
                kv_apply_prepared_record(
                    cfg, kt, prf_loc, prf_val, sched_id, alpha64, alpha_fp61,
                    kptr, 0u, nullptr, d16, wt, vlo, vhi, sm,
                    cells, io_vtc_lo, io_vtc_hi, nullptr, opt_commit_acc);
            }
        }
        pos += n;
    }
    return OCELOT_OK;
}

struct KvKeyIndex {
    int32_t* slots;
    size_t   slot_cap;
    uint8_t* keys;
    uint32_t max_records;
    uint32_t num_used;
    uint32_t active_count;
    uint32_t tomb_count;
    int32_t  free_head;
    uint32_t key_bytes;
    uint64_t salt_k0;
    uint64_t salt_k1;

    void clear_entries() noexcept {
        num_used = 0u;
        active_count = 0u;
        tomb_count = 0u;
        free_head = -1;
        if (slots && slot_cap > 0u) {
            for (size_t i = 0u; i < slot_cap; ++i) slots[i] = kKvSlotEmpty;
        }
    }

    bool reseed_and_clear(const OcelotPrfCtx* prf_fallback) noexcept {
        if (slot_cap == 0u) {
            num_used = 0u;
            active_count = 0u;
            tomb_count = 0u;
            free_head = -1;
            return true;
        }
        if (!ocelot_next_local_hash_salt(salt_k0, salt_k1, prf_fallback)) return false;
        clear_entries();
        return true;
    }

    int32_t find_slot(const uint8_t* kp, size_t* opt_insert_pos = nullptr) const noexcept {
        if (slot_cap == 0u || !slots) return -1;
        const size_t mask = slot_cap - 1u;
        size_t pos = static_cast<size_t>(kv_hash_key_salted(salt_k0, salt_k1, kp, key_bytes)) & mask;
        size_t first_tomb = SIZE_MAX;
        for (size_t step = 0u; step < slot_cap; ++step) {
            const int32_t v = slots[pos];
            if (v == kKvSlotEmpty) {
                if (opt_insert_pos) *opt_insert_pos = (first_tomb != SIZE_MAX) ? first_tomb : pos;
                return -1;
            }
            if (v == kKvSlotTombstone) {
                if (first_tomb == SIZE_MAX) first_tomb = pos;
            } else if (memcmp(keys + static_cast<size_t>(v) * key_bytes, kp, key_bytes) == 0) {
                if (opt_insert_pos) *opt_insert_pos = pos;
                return v;
            }
            pos = (pos + 1u) & mask;
        }
        if (opt_insert_pos) *opt_insert_pos = (first_tomb != SIZE_MAX) ? first_tomb : 0u;
        return -1;
    }

    void rebuild_active_slots(const KvStoredRecMeta* meta) noexcept {
        if (!slots || slot_cap == 0u) return;
        for (size_t i = 0u; i < slot_cap; ++i) slots[i] = kKvSlotEmpty;
        tomb_count = 0u;
        const size_t mask = slot_cap - 1u;
        for (uint32_t idx = 0u; idx < num_used; ++idx) {
            if (meta[idx].active == 1u) {
                const uint8_t* const kp = keys + static_cast<size_t>(idx) * key_bytes;
                size_t pos = static_cast<size_t>(kv_hash_key_salted(salt_k0, salt_k1, kp, key_bytes)) & mask;
                while (slots[pos] != kKvSlotEmpty) pos = (pos + 1u) & mask;
                slots[pos] = static_cast<int32_t>(idx);
            }
        }
    }

    uint32_t alloc_record_slot(size_t ins_pos, const uint8_t* kp, KvStoredRecMeta* meta) noexcept {
        if (slots[ins_pos] == kKvSlotTombstone && tomb_count > 0u) {
            --tomb_count;
        }
        uint32_t nidx = 0u;
        if (free_head >= 0) {
            nidx = static_cast<uint32_t>(free_head);
            free_head = meta[nidx].next_free;
        } else {
            nidx = num_used++;
        }
        ++active_count;
        memcpy(keys + static_cast<size_t>(nidx) * key_bytes, kp, key_bytes);
        slots[ins_pos] = static_cast<int32_t>(nidx);
        return nidx;
    }

    void maybe_compact_tombstones(const KvStoredRecMeta* meta) noexcept {
        if (tomb_count > 0u && (static_cast<size_t>(active_count) + tomb_count) * 4u >= slot_cap * 3u) {
            rebuild_active_slots(meta);
        }
    }

    void free_record_slot(size_t slot_pos, uint32_t rec_idx, KvStoredRecMeta* meta) noexcept {
        meta[rec_idx].active = 0u;
        meta[rec_idx].multiplicity = 0;
        meta[rec_idx].next_free = free_head;
        free_head = static_cast<int32_t>(rec_idx);
        slots[slot_pos] = kKvSlotTombstone;
        --active_count;
        ++tomb_count;
    }
};

static void kv_pack_cells_to_wire(
    const KvResolvedConfig& cfg,
    const uint8_t* cells,
    uint32_t cell_start,
    uint32_t cell_count,
    uint8_t* dst) noexcept
{
    const uint32_t stride = cfg.ram_cell_stride;
    const uint32_t wvb = cfg.wire_val_bytes;
    uint8_t* p = dst;
    for (uint32_t i = 0u; i < cell_count; ++i) {
        const uint8_t* const cp = cells + static_cast<size_t>(cell_start + i) * stride;
        const OcelotKvCellRamHdr* const h = reinterpret_cast<const OcelotKvCellRamHdr*>(cp);
        core_store_le32(p + 0u, static_cast<uint32_t>(h->count));
        core_store_le64(p + 4u, h->s0);
        core_store_le64(p + 12u, h->s1);
        core_store_le64(p + 20u, h->s2);
        p += 28u;
        for (uint32_t u = 0u; u < cfg.upper_wire_limbs; ++u) {
            core_store_le64(p, h->upper[u]);
            p += 8u;
        }
        if (cfg.wire_has_meta != 0u) {
            core_store_le32(p, h->meta32);
            p += 4u;
        }
        if (wvb > 0u) {
            memcpy(p, cp + 64u, wvb);
            p += wvb;
        }
    }
}

static bool kv_unpack_wire_cell_to_ram(
    const KvResolvedConfig& cfg,
    const uint8_t* src,
    uint8_t* dst_ram_cell) noexcept
{
    memset(dst_ram_cell, 0, cfg.ram_cell_stride);
    OcelotKvCellRamHdr* const h = reinterpret_cast<OcelotKvCellRamHdr*>(dst_ram_cell);
    h->count = static_cast<int32_t>(core_load_le32(src + 0u));
    h->s0    = core_load_le64(src + 4u);
    h->s1    = core_load_le64(src + 12u);
    h->s2    = core_load_le64(src + 20u);
    if (cfg.mode != 0u) {
        if (h->s0 >= kKvFp61Prime || h->s1 >= kKvFp61Prime || h->s2 >= kKvFp61Prime) {
            return false;
        }
    }
    const uint8_t* p = src + 28u;
    for (uint32_t u = 0u; u < cfg.upper_wire_limbs; ++u) {
        h->upper[u] = core_load_le64(p);
        if (cfg.mode != 0u && h->upper[u] >= kKvFp61Prime) return false;
        p += 8u;
    }
    if (cfg.wire_has_meta != 0u) {
        h->meta32 = core_load_le32(p);
        p += 4u;
    }
    if (cfg.wire_val_bytes > 0u) {
        memcpy(dst_ram_cell + 64u, p, cfg.wire_val_bytes);
    }
    return true;
}

static bool kv_cell_is_zero(const KvResolvedConfig& cfg, const uint8_t* cp) noexcept {
    const OcelotKvCellRamHdr* const h = reinterpret_cast<const OcelotKvCellRamHdr*>(cp);
    if (h->count != 0 || h->meta32 != 0u || h->s0 != 0ULL || h->s1 != 0ULL || h->s2 != 0ULL) {
        return false;
    }
    for (uint32_t u = 0u; u < cfg.upper_wire_limbs; ++u) {
        if (h->upper[u] != 0ULL) return false;
    }
    const uint32_t wvb = cfg.wire_val_bytes;
    if (wvb > 0u) {
        const uint8_t* const rp = cp + 64u;
        uint32_t off = 0u;
        for (; off + 8u <= wvb; off += 8u) {
            if (core_load_le64(rp + off) != 0ULL) return false;
        }
        for (; off < wvb; ++off) {
            if (rp[off] != 0u) return false;
        }
    }
    return true;
}

} // namespace
} // namespace ocelot

struct alignas(64) ocelot_kv_encoder_t {
    ocelot::KvResolvedConfig         cfg;
    ocelot_kv_plan_t                 plan;
    const ocelot::OcelotKernelTable* kt;
    ocelot::OcelotPrfCtx             prf_loc;
    ocelot::OcelotPrfCtx             prf_val;
    ocelot::OcelotPrfCtx             prf_poly;
    uint32_t                         sched_id;
    uint64_t                         alpha64;
    uint64_t                         alpha_fp61;

    uint64_t                         vtc_lo;
    uint64_t                         vtc_hi;
    uint64_t                         pinsketch_odd[32];
    uint64_t                         commit_acc[4];

    void*                            arena_base;
    size_t                           arena_capacity;
    uint8_t*                         cells;
    ocelot::KvKeyIndex               index;
    ocelot::KvStoredRecMeta*         rec_meta;
    uint8_t*                         rec_repr;

    ocelot_exec_t                    bound_exec;
    ocelot_allocator_t               owned_alloc;
    bool                             owns_arena;
    bool                             poisoned;
};

struct alignas(64) ocelot_kv_decoder_t {
    ocelot::KvResolvedConfig         cfg;
    ocelot_kv_plan_t                 plan;
    const ocelot::OcelotKernelTable* kt;
    ocelot::OcelotPrfCtx             prf_loc;
    ocelot::OcelotPrfCtx             prf_val;
    ocelot::OcelotPrfCtx             prf_poly;
    uint32_t                         sched_id;
    uint64_t                         alpha64;
    uint64_t                         alpha_fp61;

    uint64_t                         diff_vtc_lo;
    uint64_t                         diff_vtc_hi;
    uint64_t                         anchor_vtc_lo;
    uint64_t                         anchor_vtc_hi;
    uint64_t                         diff_pinsketch_odd[32];
    uint64_t                         local_commit[4];

    void*                            arena_base;
    size_t                           arena_capacity;
    uint8_t*                         diff_cells;
    uint8_t*                         rx_bitmap;
    uint8_t*                         in_q_bitmap;
    uint32_t*                        peel_queue;
    uint8_t*                         unpack_tile_cells;

    ocelot::KvKeyIndex               local_index;
    ocelot::KvStoredRecMeta*         local_meta;
    uint8_t*                         local_repr;

    ocelot::KvKeyIndex               peeled_index;
    ocelot_kv_diff_entry_t*          diff_entries;
    ocelot_kv_diff_entry_t*          sort_tmp_entries;
    uint8_t*                         diff_key_arena;
    uint8_t*                         diff_val_arena;
    size_t                           diff_val_used;
    size_t                           diff_val_cap;
    uint32_t                         diff_entry_cap;
    uint32_t                         peeled_count;

    uint32_t                         rx_cell_count;
    uint32_t                         max_rx_cell_plus1;
    uint32_t                         q_head;
    uint32_t                         q_tail;
    bool                             anchor_received;
    bool                             frame_ingested;
    bool                             reconciled;
    bool                             corrupt;
    bool                             capacity_exceeded;
    bool                             pinsketch_tried;

    ocelot_exec_t                    bound_exec;
    ocelot_allocator_t               owned_alloc;
    bool                             owns_arena;
};

namespace ocelot {
namespace {

static bool kv_slice_encoder_arena(
    const KvResolvedConfig& cfg,
    ArenaSlicer& s,
    ocelot_kv_encoder_t* enc) noexcept
{
    void* hdr = s.alloc(1u, sizeof(ocelot_kv_encoder_t));
    uint8_t* cells = static_cast<uint8_t*>(s.alloc(cfg.max_cells, cfg.ram_cell_stride));
    const size_t hcap = kv_next_pow2_slots(cfg.max_records);
    int32_t* slots = (hcap > 0u) ? static_cast<int32_t*>(s.alloc(hcap, sizeof(int32_t))) : nullptr;
    uint8_t* rkeys = (cfg.max_records > 0u) ? static_cast<uint8_t*>(s.alloc(cfg.max_records, cfg.key_bytes)) : nullptr;
    KvStoredRecMeta* rmeta = (cfg.max_records > 0u)
                                 ? static_cast<KvStoredRecMeta*>(s.alloc(cfg.max_records, sizeof(KvStoredRecMeta)))
                                 : nullptr;
    uint8_t* rrepr = (cfg.max_records > 0u && cfg.value_slot_bytes > 0u)
                         ? static_cast<uint8_t*>(s.alloc(cfg.max_records, cfg.value_slot_bytes))
                         : nullptr;
    if (s.overflow) return false;
    if (enc && hdr) {
        enc->cells             = cells;
        enc->index.slots       = slots;
        enc->index.slot_cap    = hcap;
        enc->index.keys        = rkeys;
        enc->index.max_records = cfg.max_records;
        enc->index.key_bytes   = cfg.key_bytes;
        enc->rec_meta          = rmeta;
        enc->rec_repr          = rrepr;
    }
    return true;
}

static bool kv_slice_decoder_arena(
    const KvResolvedConfig& cfg,
    ArenaSlicer& s,
    ocelot_kv_decoder_t* dec) noexcept
{
    void* hdr = s.alloc(1u, sizeof(ocelot_kv_decoder_t));
    uint8_t* cells = static_cast<uint8_t*>(s.alloc(cfg.max_cells, cfg.ram_cell_stride));
    const size_t bm_bytes = (static_cast<size_t>(cfg.max_cells) + 7u) / 8u;
    uint8_t* rxbm = static_cast<uint8_t*>(s.alloc(bm_bytes, 1u));
    uint8_t* qbm  = static_cast<uint8_t*>(s.alloc(bm_bytes, 1u));
    uint32_t* pq  = static_cast<uint32_t*>(s.alloc(static_cast<size_t>(cfg.max_cells) + 1u, sizeof(uint32_t)));
    uint8_t* utile = static_cast<uint8_t*>(s.alloc(1u, cfg.ram_cell_stride));

    const size_t lhcap = kv_next_pow2_slots(cfg.max_records);
    int32_t* lslots = (lhcap > 0u) ? static_cast<int32_t*>(s.alloc(lhcap, sizeof(int32_t))) : nullptr;
    uint8_t* lkeys  = (cfg.max_records > 0u) ? static_cast<uint8_t*>(s.alloc(cfg.max_records, cfg.key_bytes)) : nullptr;
    KvStoredRecMeta* lmeta = (cfg.max_records > 0u)
                                 ? static_cast<KvStoredRecMeta*>(s.alloc(cfg.max_records, sizeof(KvStoredRecMeta)))
                                 : nullptr;
    uint8_t* lrepr  = (cfg.max_records > 0u && cfg.value_slot_bytes > 0u)
                          ? static_cast<uint8_t*>(s.alloc(cfg.max_records, cfg.value_slot_bytes))
                          : nullptr;

    const uint32_t dcap = (cfg.max_diff > 32u) ? cfg.max_diff : 32u;
    const size_t phcap = kv_next_pow2_slots(dcap);
    int32_t* pslots = static_cast<int32_t*>(s.alloc(phcap, sizeof(int32_t)));
    ocelot_kv_diff_entry_t* dent = static_cast<ocelot_kv_diff_entry_t*>(s.alloc(dcap, sizeof(ocelot_kv_diff_entry_t)));
    ocelot_kv_diff_entry_t* stmp = static_cast<ocelot_kv_diff_entry_t*>(s.alloc(dcap, sizeof(ocelot_kv_diff_entry_t)));
    uint8_t* dk_arena = static_cast<uint8_t*>(s.alloc(dcap, cfg.key_bytes));
    size_t dv_cap = 0u;
    if (cfg.value_slot_bytes > 0u) {
        if (!ArenaSlicer::mul_checked(static_cast<size_t>(dcap), static_cast<size_t>(cfg.value_slot_bytes), dv_cap)) {
            return false;
        }
    }
    uint8_t* dv_arena = (dv_cap > 0u) ? static_cast<uint8_t*>(s.alloc(dv_cap, 1u)) : nullptr;
    if (s.overflow) return false;

    if (dec && hdr) {
        dec->diff_cells               = cells;
        dec->rx_bitmap                = rxbm;
        dec->in_q_bitmap              = qbm;
        dec->peel_queue               = pq;
        dec->unpack_tile_cells        = utile;
        dec->local_index.slots        = lslots;
        dec->local_index.slot_cap     = lhcap;
        dec->local_index.keys         = lkeys;
        dec->local_index.max_records  = cfg.max_records;
        dec->local_index.key_bytes    = cfg.key_bytes;
        dec->local_meta               = lmeta;
        dec->local_repr               = lrepr;
        dec->peeled_index.slots       = pslots;
        dec->peeled_index.slot_cap    = phcap;
        dec->peeled_index.keys        = dk_arena;
        dec->peeled_index.max_records = dcap;
        dec->peeled_index.key_bytes   = cfg.key_bytes;
        dec->diff_entries             = dent;
        dec->sort_tmp_entries         = stmp;
        dec->diff_key_arena           = dk_arena;
        dec->diff_val_arena           = dv_arena;
        dec->diff_val_cap             = dv_cap;
        dec->diff_entry_cap           = dcap;
    }
    return true;
}

static ocelot_status_t kv_validate_exec(
    const ocelot_exec_t* exec,
    size_t per_worker_bytes,
    const void* arena,
    size_t arena_bytes,
    ocelot_exec_t& out_exec) noexcept
{
    memset(&out_exec, 0, sizeof(out_exec));
    if (!exec || exec->num_threads <= 1u) {
        out_exec.num_threads = 1u;
        return OCELOT_OK;
    }
    if (exec->num_threads > kKvMaxThreads || !exec->thread_fn) return OCELOT_INVALID_INPUT;
    const uint32_t aux = exec->num_threads - 1u;
    size_t need = 0u;
    if (!ArenaSlicer::mul_checked(static_cast<size_t>(aux), per_worker_bytes, need)) return OCELOT_INVALID_SIZE;
    if (!exec->scratch || exec->scratch_bytes < need) return OCELOT_BUFFER_TOO_SMALL;
    if ((reinterpret_cast<uintptr_t>(exec->scratch) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) != 0u) {
        return OCELOT_UNALIGNED_ARENA;
    }
    if (arena && spans_overlap(arena, arena_bytes, exec->scratch, exec->scratch_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    out_exec = *exec;
    return OCELOT_OK;
}

struct KvMtIngestCtx {
    const KvResolvedConfig*  cfg;
    const OcelotKernelTable* kt;
    const OcelotPrfCtx*      prf_loc;
    const OcelotPrfCtx*      prf_val;
    const OcelotPrfCtx*      prf_poly;
    uint32_t                 sched_id;
    uint64_t                 alpha64;
    uint64_t                 alpha_fp61;
    const ocelot_kv_batch_t* batch;
    int32_t                  sign;
    const KvStoredRecMeta*   staged_meta;
    const uint8_t*           staged_repr;
    uint32_t                 staged_base;
    uint8_t*                 w0_cells;
    uint64_t                 w0_vtc_lo;
    uint64_t                 w0_vtc_hi;
    uint64_t                 w0_pin[32];
    uint64_t                 w0_commit[4];
    bool                     want_commit;
    KvMtWorkerSlice*         workers;
    uint32_t                 expected_nt;
    uint32_t                 w0_done;
    uint32_t                 w0_err;
    uint32_t                 bad_cb;
};

static void kv_mt_ingest_worker_cb(void* raw_ctx, uint32_t tid, uint32_t nt) noexcept {
    KvMtIngestCtx* c = static_cast<KvMtIngestCtx*>(raw_ctx);
    if (!c || nt != c->expected_nt || tid >= nt) {
        if (c) __atomic_store_n(&c->bad_cb, 1u, __ATOMIC_RELEASE);
        return;
    }
    const size_t total = c->batch->count;
    const size_t base = (total / nt) * tid + ((tid < (total % nt)) ? tid : (total % nt));
    const size_t cnt  = (total / nt) + ((tid < (total % nt)) ? 1u : 0u);

    if (tid == 0u) {
        uint32_t exp0 = 0u;
        if (!__atomic_compare_exchange_n(&c->w0_done, &exp0, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&c->bad_cb, 1u, __ATOMIC_RELEASE);
            return;
        }
        if (cnt > 0u) {
            const ocelot_status_t st = kv_accum_batch_range(
                *c->cfg, c->kt, *c->prf_loc, *c->prf_val, *c->prf_poly, c->sched_id, c->alpha64, c->alpha_fp61,
                *c->batch, base, base + cnt, c->sign, c->w0_cells,
                c->w0_vtc_lo, c->w0_vtc_hi, c->w0_pin, c->want_commit ? c->w0_commit : nullptr,
                c->staged_meta, c->staged_repr, c->staged_base);
            c->w0_err = static_cast<uint32_t>(st);
        }
        __atomic_store_n(&c->w0_done, 2u, __ATOMIC_RELEASE);
    } else {
        KvMtWorkerSlice& w = c->workers[tid - 1u];
        uint32_t exp0 = 0u;
        if (!__atomic_compare_exchange_n(&w.completed, &exp0, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&c->bad_cb, 1u, __ATOMIC_RELEASE);
            return;
        }
        w.vtc_lo = 0ULL;
        w.vtc_hi = 0ULL;
        memset(w.pinsketch_odd, 0, sizeof(w.pinsketch_odd));
        memset(w.commit_acc, 0, sizeof(w.commit_acc));
        memset(w.cells, 0, static_cast<size_t>(c->cfg->max_cells) * c->cfg->ram_cell_stride);
        if (cnt > 0u) {
            const ocelot_status_t st = kv_accum_batch_range(
                *c->cfg, c->kt, *c->prf_loc, *c->prf_val, *c->prf_poly, c->sched_id, c->alpha64, c->alpha_fp61,
                *c->batch, base, base + cnt, c->sign, w.cells,
                w.vtc_lo, w.vtc_hi, w.pinsketch_odd, c->want_commit ? w.commit_acc : nullptr,
                c->staged_meta, c->staged_repr, c->staged_base);
            w.bad_err = static_cast<uint32_t>(st);
        }
        __atomic_store_n(&w.completed, 2u, __ATOMIC_RELEASE);
    }
}

static inline void kv_bm_set(uint8_t* bm, uint32_t idx) noexcept {
    bm[idx >> 3u] |= static_cast<uint8_t>(1u << (idx & 7u));
}

static inline void kv_bm_clr(uint8_t* bm, uint32_t idx) noexcept {
    bm[idx >> 3u] &= static_cast<uint8_t>(~(1u << (idx & 7u)));
}

static inline bool kv_bm_get(const uint8_t* bm, uint32_t idx) noexcept {
    return ((bm[idx >> 3u] >> (idx & 7u)) & 1u) != 0u;
}

static inline void kv_enqueue_cell(ocelot_kv_decoder_t* dec, uint32_t c) noexcept {
    if (!kv_bm_get(dec->rx_bitmap, c)) return;
    if (kv_bm_get(dec->in_q_bitmap, c)) return;
    kv_bm_set(dec->in_q_bitmap, c);
    dec->peel_queue[dec->q_tail] = c;
    const uint32_t qcap = dec->cfg.max_cells + 1u;
    dec->q_tail = (dec->q_tail + 1u == qcap) ? 0u : (dec->q_tail + 1u);
}

static OCELOT_NOINLINE void kv_sort_diff_entries(ocelot_kv_decoder_t* dec) noexcept {
    const uint32_t n = dec->peeled_count;
    if (n <= 1u) return;
    const uint32_t kb = dec->cfg.key_bytes;
    const uint8_t* const ka = dec->diff_key_arena;
    ocelot_kv_diff_entry_t* src = dec->diff_entries;
    ocelot_kv_diff_entry_t* dst = dec->sort_tmp_entries;

    auto key_le = [ka, kb](uint32_t off_l, uint32_t off_r) noexcept -> bool {
        const uint8_t* kl = ka + off_l;
        const uint8_t* kr = ka + off_r;
        if (kb == 8u) {
            return __builtin_bswap64(core_load_le64(kl)) <= __builtin_bswap64(core_load_le64(kr));
        }
        if (kb == 4u) {
            return __builtin_bswap32(core_load_le32(kl)) <= __builtin_bswap32(core_load_le32(kr));
        }
        for (uint32_t b = 0u; b < kb; b += 8u) {
            const uint64_t wl = __builtin_bswap64(core_load_le64(kl + b));
            const uint64_t wr = __builtin_bswap64(core_load_le64(kr + b));
            if (wl != wr) return wl < wr;
        }
        return true;
    };

    for (uint32_t width = 1u; width < n; width <<= 1u) {
        for (uint32_t i = 0u; i < n; i += 2u * width) {
            const uint32_t mid = ((i + width) < n) ? (i + width) : n;
            const uint32_t end = ((i + 2u * width) < n) ? (i + 2u * width) : n;
            uint32_t l = i, r = mid, out = i;
            while (l < mid && r < end) {
                if (key_le(src[l].key_offset, src[r].key_offset)) dst[out++] = src[l++];
                else                                              dst[out++] = src[r++];
            }
            while (l < mid) dst[out++] = src[l++];
            while (r < end) dst[out++] = src[r++];
        }
        ocelot_kv_diff_entry_t* tmp = src;
        src = dst;
        dst = tmp;
    }
    if (src != dec->diff_entries) {
        memcpy(dec->diff_entries, src, static_cast<size_t>(n) * sizeof(ocelot_kv_diff_entry_t));
    }
}

static OCELOT_NOINLINE ocelot_status_t kv_try_verify_and_commit(ocelot_kv_decoder_t* dec) noexcept {
    if (dec->reconciled) return OCELOT_OK;
    if (dec->corrupt) return OCELOT_CORRUPT;
    if (!dec->anchor_received || dec->rx_cell_count == 0u) return OCELOT_NEED_MORE;

    for (uint32_t c = 0u; c < dec->max_rx_cell_plus1; ++c) {
        if (!kv_bm_get(dec->rx_bitmap, c)) continue;
        const uint8_t* const cp = dec->diff_cells + static_cast<size_t>(c) * dec->cfg.ram_cell_stride;
        if (!kv_cell_is_zero(dec->cfg, cp)) return OCELOT_NEED_MORE;
    }

    if ((dec->cfg.flags & OCELOT_KV_FLAG_PINSKETCH_D32) != 0u) {
        for (uint32_t j = 0u; j < 32u; ++j) {
            if (dec->diff_pinsketch_odd[j] != 0ULL) {
                dec->corrupt = true;
                return OCELOT_CORRUPT;
            }
        }
    }

    if (dec->diff_vtc_lo != 0ULL || dec->diff_vtc_hi != 0ULL) {
        dec->corrupt = true;
        return OCELOT_CORRUPT;
    }

    if (dec->cfg.has_remote_commit != 0u) {
        uint64_t recon[4] = {
            dec->local_commit[0], dec->local_commit[1], dec->local_commit[2], dec->local_commit[3]
        };
        const uint32_t kb = dec->cfg.key_bytes;
        for (uint32_t i = 0u; i < dec->peeled_count; ++i) {
            const ocelot_kv_diff_entry_t& e = dec->diff_entries[i];
            const uint8_t* const kp = dec->diff_key_arena + e.key_offset;
            if (dec->cfg.mode == 0u) {
                if (e.op == OCELOT_KV_OP_DELETE) {
                    if (e.local_index != UINT32_MAX && dec->local_meta != nullptr) {
                        const KvStoredRecMeta& lm = dec->local_meta[e.local_index];
                        kv_commit_accum_one(dec->prf_val, kp, kb, lm.meta32, lm.digest16, -1, recon);
                    } else {
                        uint32_t m0 = 0u;
                        uint8_t d16[16];
                        uint64_t wt = 0ULL, vlo = 0ULL, vhi = 0ULL;
                        (void)kv_encode_value_envelope(
                            dec->cfg, dec->kt, dec->prf_val, dec->prf_poly, kp, nullptr, 0u, m0, nullptr, d16, wt, vlo, vhi, false);
                        kv_commit_accum_one(dec->prf_val, kp, kb, m0, d16, -1, recon);
                    }
                } else if (e.op == OCELOT_KV_OP_INSERT || e.op == OCELOT_KV_OP_INSERT_OVERSIZE) {
                    const uint32_t ov = (e.op == OCELOT_KV_OP_INSERT_OVERSIZE) ? 1u : 0u;
                    const uint32_t m32 = (ov << 31u) | e.value_bytes;
                    kv_commit_accum_one(dec->prf_val, kp, kb, m32, e.remote_digest128, +1, recon);
                } else if (e.op == OCELOT_KV_OP_MUTATE || e.op == OCELOT_KV_OP_MUTATE_OVERSIZE) {
                    const KvStoredRecMeta& lm = dec->local_meta[e.local_index];
                    kv_commit_accum_one(dec->prf_val, kp, kb, lm.meta32, lm.digest16, -1, recon);
                    const uint32_t ov = (e.op == OCELOT_KV_OP_MUTATE_OVERSIZE) ? 1u : 0u;
                    const uint32_t m32 = (ov << 31u) | e.value_bytes;
                    kv_commit_accum_one(dec->prf_val, kp, kb, m32, e.remote_digest128, +1, recon);
                }
            } else {
                uint8_t zero16[16] = {};
                kv_commit_accum_one(dec->prf_val, kp, kb, 0u, zero16, e.delta_multiplicity, recon);
            }
        }
        uint8_t commit_out[32];
        for (uint32_t w = 0u; w < 4u; ++w) core_store_le64(commit_out + w * 8u, recon[w]);
        if (memcmp(commit_out, dec->cfg.remote_commit, 32u) != 0) {
            dec->corrupt = true;
            return OCELOT_CORRUPT;
        }
    }

    kv_sort_diff_entries(dec);
    dec->reconciled = true;
    return OCELOT_OK;
}

static OCELOT_NOINLINE void kv_cancel_peeled_delta(
    ocelot_kv_decoder_t* dec,
    uint64_t plo,
    uint64_t phi,
    uint64_t wx0,
    int32_t delta_cnt,
    uint32_t delta_meta32,
    uint64_t delta_s0,
    uint64_t delta_s1,
    uint64_t delta_s2,
    const uint64_t delta_upper[4],
    const uint8_t* delta_tail,
    int64_t vtc_sign1,
    uint64_t vtc1_lo,
    uint64_t vtc1_hi,
    int64_t vtc_sign2,
    uint64_t vtc2_lo,
    uint64_t vtc2_hi) noexcept
{
    kv_vtc128_accum_scaled(dec->diff_vtc_lo, dec->diff_vtc_hi, vtc1_lo, vtc1_hi, vtc_sign1);
    if (vtc_sign2 != 0) {
        kv_vtc128_accum_scaled(dec->diff_vtc_lo, dec->diff_vtc_hi, vtc2_lo, vtc2_hi, vtc_sign2);
    }
    if ((dec->cfg.flags & OCELOT_KV_FLAG_PINSKETCH_D32) != 0u && (delta_cnt & 1) != 0) {
        dec->kt->gf64_pinsketch_accum_d32(&wx0, 1u, dec->diff_pinsketch_odd);
        dec->pinsketch_tried = false;
    }

    const uint32_t max_c = dec->cfg.max_cells;
    const uint32_t stride = dec->cfg.ram_cell_stride;
    const uint32_t wvb = dec->cfg.wire_val_bytes;
    const uint32_t mode = dec->cfg.mode;
    const uint32_t sched = dec->sched_id;
    uint64_t st = plo;
    const uint64_t inc = phi | 1ULL;
    uint32_t idx = 0u;

    while (idx < max_c) {
        if (kv_bm_get(dec->rx_bitmap, idx)) {
            uint8_t* const cp = dec->diff_cells + static_cast<size_t>(idx) * stride;
            OcelotKvCellRamHdr* const h = reinterpret_cast<OcelotKvCellRamHdr*>(cp);
            bool maybe_pure = false;
            if (mode == 0u) {
                const int32_t nc = kv_i32_wrap_sub(h->count, delta_cnt);
                const uint64_t ns0 = h->s0 ^ delta_s0;
                h->count = nc;
                h->meta32 ^= delta_meta32;
                h->s0 = ns0;
                h->s1 ^= delta_s1;
                h->s2 ^= delta_s2;
                for (uint32_t u = 0u; u < dec->cfg.upper_wire_limbs; ++u) h->upper[u] ^= delta_upper[u];
                if (wvb > 0u && delta_tail != nullptr) {
                    uint8_t* const rp = cp + 64u;
                    uint32_t off = 0u;
                    for (; off + 8u <= wvb; off += 8u) {
                        core_store_le64(rp + off, core_load_le64(rp + off) ^ core_load_le64(delta_tail + off));
                    }
                    for (; off < wvb; ++off) rp[off] ^= delta_tail[off];
                }
                maybe_pure = (ns0 != 0ULL) && (static_cast<uint32_t>(nc) + 1u <= 2u);
            } else {
                const int32_t nc = kv_i32_wrap_sub(h->count, delta_cnt);
                const uint64_t ns0 = kv_fp61_sub(h->s0, delta_s0);
                h->count = nc;
                h->s0 = ns0;
                h->s1 = kv_fp61_sub(h->s1, delta_s1);
                h->s2 = kv_fp61_sub(h->s2, delta_s2);
                for (uint32_t u = 0u; u < dec->cfg.upper_wire_limbs; ++u) {
                    h->upper[u] = kv_fp61_sub(h->upper[u], delta_upper[u]);
                }
                maybe_pure = (nc != 0) && (ns0 != 0ULL);
            }
            if (maybe_pure &&
                dec->kt->kv_cells_xor_purity_scan(cp, nullptr, 1u, stride, mode, 1) != 0ULL) {
                kv_enqueue_cell(dec, idx);
            }
        }
        const uint64_t rnd = splitmix64_step_one(st, inc);
        idx = ocelot_next_cell(idx, rnd, sched);
    }
}

static OCELOT_NOINLINE ocelot_status_t kv_try_peel_cell(ocelot_kv_decoder_t* dec, uint32_t c) noexcept {
    if (!kv_bm_get(dec->rx_bitmap, c)) return OCELOT_NEED_MORE;
    const uint32_t stride = dec->cfg.ram_cell_stride;
    uint8_t* const cp = dec->diff_cells + static_cast<size_t>(c) * stride;
    const OcelotKvCellRamHdr* const h = reinterpret_cast<const OcelotKvCellRamHdr*>(cp);

    if (dec->kt->kv_cells_xor_purity_scan(cp, nullptr, 1u, stride, dec->cfg.mode, 1) == 0ULL) {
        return OCELOT_NEED_MORE;
    }

    const uint32_t kb = dec->cfg.key_bytes;
    const uint32_t vsb = dec->cfg.value_slot_bytes;
    uint8_t cand_key[32] = {};

    if (dec->cfg.mode == 0u) {
        const uint64_t s0 = h->s0;
        const uint64_t s0_inv = kv_gf64_inv_fast(dec->kt, s0);
        uint64_t hat_limbs[4] = {0ULL, 0ULL, 0ULL, 0ULL};
        uint64_t hat_tau = 0ULL;
        uint64_t k0 = 0ULL;
        if (dec->kt->isa_id != OCELOT_ISA_SCALAR) {
            const uint32_t mlimbs = dec->cfg.map_limbs;
            alignas(32) uint64_t m_lhs[4] = {h->s1, 0ULL, 0ULL, 0ULL};
            alignas(32) uint64_t m_rhs[4] = {s0_inv, s0_inv, s0_inv, s0_inv};
            alignas(32) uint64_t m_out[4] = {};
            for (uint32_t l = 1u; l < mlimbs; ++l) m_lhs[l] = h->upper[l - 1u];
            dec->kt->gf64_mul_batch(m_lhs, m_rhs, m_out, mlimbs);
            hat_tau = m_out[0];
            k0 = hat_tau;
            if (mlimbs > 1u) {
                alignas(32) uint64_t ap_arr[4] = {dec->alpha64, 0ULL, 0ULL, 0ULL};
                if (mlimbs >= 3u) ap_arr[1] = gf64_sq(dec->alpha64);
                if (mlimbs >= 4u) dec->kt->gf64_mul_batch(&ap_arr[1], &dec->alpha64, &ap_arr[2], 1u);
                alignas(32) uint64_t ap_prod[4] = {};
                dec->kt->gf64_mul_batch(ap_arr, m_out + 1u, ap_prod, mlimbs - 1u);
                for (uint32_t l = 1u; l < mlimbs; ++l) {
                    hat_limbs[l] = m_out[l];
                    k0 ^= ap_prod[l - 1u];
                }
            }
            hat_limbs[0] = k0;
        } else {
            hat_tau = gf64_mul(h->s1, s0_inv);
            k0 = hat_tau;
            uint64_t ap = dec->alpha64;
            for (uint32_t l = 1u; l < dec->cfg.map_limbs; ++l) {
                hat_limbs[l] = gf64_mul(h->upper[l - 1u], s0_inv);
                k0 ^= gf64_mul(ap, hat_limbs[l]);
                ap = gf64_mul(ap, dec->alpha64);
            }
            hat_limbs[0] = k0;
        }

        if (kb == 4u) {
            if ((k0 >> 32u) != 0ULL) return OCELOT_NEED_MORE;
            core_store_le32(cand_key, static_cast<uint32_t>(k0));
        } else {
            for (uint32_t l = 0u; l < dec->cfg.map_limbs; ++l) {
                core_store_le64(cand_key + l * 8u, hat_limbs[l]);
            }
        }

        uint64_t plo = 0ULL, phi = 0ULL, wx0 = 0ULL, dv0 = 0ULL, dv1 = 0ULL;
        uint32_t dtag = 0u;
        dec->kt->prf_eval_batch(&dec->prf_loc, cand_key, 1u, &plo, &phi, &dtag, &wx0, &dv0, &dv1, 1);
        if (!ocelot_item_hits_cell(plo, phi, c, dec->sched_id)) {
            return OCELOT_NEED_MORE;
        }

        size_t peel_ins_pos = 0u;
        if (dec->peeled_index.find_slot(cand_key, &peel_ins_pos) >= 0) {
            return OCELOT_NEED_MORE;
        }

        const int32_t cnt = h->count;
        const int32_t loc_idx = dec->local_index.find_slot(cand_key);
        const uint32_t wvb = dec->cfg.wire_val_bytes;
        const uint8_t* const cell_tail = cp + 64u;
        alignas(64) uint8_t repr_a[OCELOT_KV_MAX_INLINE_BYTES];
        alignas(64) uint8_t delta_tail[OCELOT_KV_MAX_INLINE_BYTES];
        uint8_t digest_a[16] = {};
        uint64_t vtc_a_lo = 0ULL, vtc_a_hi = 0ULL;
        uint32_t meta_a = 0u;
        uint8_t op = 0u;
        int64_t vtc_s1 = 0, vtc_s2 = 0;
        uint64_t v1_lo = 0ULL, v1_hi = 0ULL, v2_lo = 0ULL, v2_hi = 0ULL;

        auto recover_v0_into_repr = [&](uint64_t target_w_a, uint32_t m32, uint8_t* dst_repr) noexcept -> bool {
            uint64_t ck = 0ULL, ak = 0ULL;
            dec->kt->prf_eval_batch(&dec->prf_poly, cand_key, 1u, &ck, &ak, nullptr, nullptr, nullptr, nullptr, 0);
            if (vsb == 0u) {
                const uint64_t exp_w = (ck != 0ULL) ? ck : 1ULL;
                return exp_w == target_w_a;
            }
            const uint8_t* const tptr = (wvb > 0u) ? (dst_repr + 8u) : nullptr;
            const uint64_t p_tail = kv_eval_poly_tail_from_ak(dec->cfg, dec->kt, ak, m32, tptr);
            const uint64_t ak_inv = kv_gf64_inv_fast(dec->kt, ak);
            uint64_t scaled = 0ULL;
            if (dec->kt->isa_id != OCELOT_ISA_SCALAR) {
                const uint64_t diff_w = target_w_a ^ ck;
                dec->kt->gf64_mul_batch(&diff_w, &ak_inv, &scaled, 1u);
            } else {
                scaled = gf64_mul(target_w_a ^ ck, ak_inv);
            }
            const uint64_t v0 = scaled ^ p_tail;
            if (vsb < 8u) {
                if ((v0 >> (vsb * 8u)) != 0ULL) return false;
                for (uint32_t b = 0u; b < vsb; ++b) {
                    dst_repr[b] = static_cast<uint8_t>(v0 >> (b * 8u));
                }
            } else {
                core_store_le64(dst_repr, v0);
            }
            return true;
        };

        if (cnt == 1) {
            if (loc_idx >= 0 && dec->local_meta[loc_idx].active != 0u) return OCELOT_NEED_MORE;
            if (dec->cfg.wire_has_meta == 0u && h->meta32 != 0u) return OCELOT_NEED_MORE;
            meta_a = (dec->cfg.wire_has_meta != 0u) ? h->meta32 : vsb;
            if (wvb > 0u) {
                memcpy(repr_a + 8u, cell_tail, wvb);
                memcpy(delta_tail, cell_tail, wvb);
            }
            if (!recover_v0_into_repr(s0, meta_a, repr_a)) return OCELOT_NEED_MORE;
            if (!kv_verify_and_derive_from_repr(
                    dec->cfg, dec->prf_val, cand_key, meta_a, repr_a, digest_a, vtc_a_lo, vtc_a_hi)) {
                return OCELOT_NEED_MORE;
            }
            op = ((meta_a >> 31u) != 0u)
                     ? static_cast<uint8_t>(OCELOT_KV_OP_INSERT_OVERSIZE)
                     : static_cast<uint8_t>(OCELOT_KV_OP_INSERT);
            vtc_s1 = -1; v1_lo = vtc_a_lo; v1_hi = vtc_a_hi;
        } else if (cnt == -1) {
            if (dec->cfg.max_records == 0u) {
                if (vsb != 0u || dec->cfg.wire_has_meta != 0u || h->meta32 != 0u) {
                    return OCELOT_NEED_MORE;
                }
                uint32_t m0 = 0u;
                uint64_t w_a = 0ULL;
                (void)kv_encode_value_envelope(
                    dec->cfg, dec->kt, dec->prf_val, dec->prf_poly, cand_key, nullptr, 0u,
                    m0, nullptr, digest_a, w_a, vtc_a_lo, vtc_a_hi);
                if (w_a != s0) return OCELOT_NEED_MORE;
                op = static_cast<uint8_t>(OCELOT_KV_OP_DELETE);
                vtc_s1 = +1; v1_lo = vtc_a_lo; v1_hi = vtc_a_hi;
            } else {
                if (loc_idx < 0 || dec->local_meta[loc_idx].active == 0u || dec->local_meta[loc_idx].peeled != 0u) {
                    return OCELOT_NEED_MORE;
                }
                const KvStoredRecMeta& lm = dec->local_meta[loc_idx];
                const uint32_t exp_meta = (dec->cfg.wire_has_meta != 0u) ? lm.meta32 : 0u;
                if (lm.weight != s0 || h->meta32 != exp_meta) return OCELOT_NEED_MORE;
                if (wvb > 0u) {
                    const uint8_t* const lr_tail = dec->local_repr + static_cast<size_t>(loc_idx) * vsb + 8u;
                    if (memcmp(cell_tail, lr_tail, wvb) != 0) return OCELOT_NEED_MORE;
                    memcpy(delta_tail, lr_tail, wvb);
                }
                op = static_cast<uint8_t>(OCELOT_KV_OP_DELETE);
                vtc_s1 = +1; v1_lo = lm.vtc_lo; v1_hi = lm.vtc_hi;
            }
        } else {
            if (vsb == 0u || loc_idx < 0 || dec->local_meta[loc_idx].active == 0u || dec->local_meta[loc_idx].peeled != 0u) {
                return OCELOT_NEED_MORE;
            }
            if (dec->cfg.wire_has_meta == 0u && h->meta32 != 0u) return OCELOT_NEED_MORE;
            const KvStoredRecMeta& lm = dec->local_meta[loc_idx];
            meta_a = (dec->cfg.wire_has_meta != 0u) ? (h->meta32 ^ lm.meta32) : vsb;
            const uint8_t* const lr = dec->local_repr + static_cast<size_t>(loc_idx) * vsb;
            for (uint32_t b = 0u; b < wvb; ++b) {
                delta_tail[b] = cell_tail[b];
                repr_a[8u + b] = static_cast<uint8_t>(cell_tail[b] ^ lr[8u + b]);
            }
            if (!recover_v0_into_repr(s0 ^ lm.weight, meta_a, repr_a)) return OCELOT_NEED_MORE;
            if (meta_a == lm.meta32 && memcmp(repr_a, lr, vsb) == 0) {
                return OCELOT_NEED_MORE;
            }
            if (!kv_verify_and_derive_from_repr(
                    dec->cfg, dec->prf_val, cand_key, meta_a, repr_a, digest_a, vtc_a_lo, vtc_a_hi)) {
                return OCELOT_NEED_MORE;
            }
            op = ((meta_a >> 31u) != 0u)
                     ? static_cast<uint8_t>(OCELOT_KV_OP_MUTATE_OVERSIZE)
                     : static_cast<uint8_t>(OCELOT_KV_OP_MUTATE);
            vtc_s1 = -1; v1_lo = vtc_a_lo; v1_hi = vtc_a_hi;
            vtc_s2 = +1; v2_lo = lm.vtc_lo; v2_hi = lm.vtc_hi;
        }

        if (dec->peeled_count >= dec->cfg.max_diff || dec->peeled_count >= dec->diff_entry_cap) {
            dec->capacity_exceeded = true;
            return OCELOT_CAPACITY;
        }

        const uint32_t eidx = dec->peeled_count;
        const uint32_t koff = eidx * kb;
        memcpy(dec->diff_key_arena + koff, cand_key, kb);
        dec->peeled_index.slots[peel_ins_pos] = static_cast<int32_t>(eidx);
        dec->peeled_index.num_used = eidx + 1u;
        dec->peeled_index.active_count = eidx + 1u;
        if (loc_idx >= 0) dec->local_meta[loc_idx].peeled = 1u;

        uint32_t voff = 0u;
        const uint32_t vlen_a = (cnt == -1) ? 0u : (meta_a & 0x7FFFFFFFu);
        if ((op == static_cast<uint8_t>(OCELOT_KV_OP_INSERT) ||
             op == static_cast<uint8_t>(OCELOT_KV_OP_MUTATE)) && vlen_a > 0u) {
            if (dec->diff_val_used + vlen_a > dec->diff_val_cap) {
                dec->capacity_exceeded = true;
                return OCELOT_CAPACITY;
            }
            voff = static_cast<uint32_t>(dec->diff_val_used);
            memcpy(dec->diff_val_arena + voff, repr_a, vlen_a);
            dec->diff_val_used += vlen_a;
        }

        ocelot_kv_diff_entry_t& ent = dec->diff_entries[eidx];
        memset(&ent, 0, sizeof(ent));
        ent.key_offset         = koff;
        ent.value_offset       = voff;
        ent.value_bytes        = vlen_a;
        ent.delta_multiplicity = cnt;
        ent.local_index        = (loc_idx >= 0) ? static_cast<uint32_t>(loc_idx) : UINT32_MAX;
        ent.op                 = op;
        if (cnt != -1) memcpy(ent.remote_digest128, digest_a, 16u);
        dec->peeled_count = eidx + 1u;

        const uint32_t d_meta = h->meta32;
        const uint64_t d_s0 = h->s0, d_s1 = h->s1, d_s2 = h->s2;
        uint64_t d_up[4] = {h->upper[0], h->upper[1], h->upper[2], h->upper[3]};
        kv_cancel_peeled_delta(
            dec, plo, phi, wx0, cnt, d_meta, d_s0, d_s1, d_s2, d_up,
            (wvb > 0u) ? delta_tail : nullptr, vtc_s1, v1_lo, v1_hi, vtc_s2, v2_lo, v2_hi);
        return OCELOT_OK;
    } else {
        const uint64_t s0 = h->s0;
        if (s0 == 0ULL) return OCELOT_NEED_MORE;
        const uint64_t s0_inv = kv_fp61_inv(s0);
        const uint64_t hat_tau = kv_fp61_mul(h->s1, s0_inv);

        uint64_t hat_limbs[5] = {0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
        uint64_t c0 = hat_tau;
        uint64_t ap = dec->alpha_fp61;
        for (uint32_t l = 1u; l < dec->cfg.fp61_limbs; ++l) {
            hat_limbs[l] = kv_fp61_mul(h->upper[l - 1u], s0_inv);
            c0 = kv_fp61_sub(c0, kv_fp61_mul(ap, hat_limbs[l]));
            ap = kv_fp61_mul(ap, dec->alpha_fp61);
        }
        hat_limbs[0] = c0;

        if (!kv_pack_key_fp61_limbs(hat_limbs, kb, cand_key)) {
            return OCELOT_NEED_MORE;
        }

        uint64_t plo = 0ULL, phi = 0ULL, wx0 = 0ULL, dv0 = 0ULL, dv1 = 0ULL;
        uint32_t dtag = 0u;
        dec->kt->prf_eval_batch(&dec->prf_loc, cand_key, 1u, &plo, &phi, &dtag, &wx0, &dv0, &dv1, 1);
        if (!ocelot_item_hits_cell(plo, phi, c, dec->sched_id)) {
            return OCELOT_NEED_MORE;
        }

        size_t peel_ins_pos = 0u;
        if (dec->peeled_index.find_slot(cand_key, &peel_ins_pos) >= 0) {
            return OCELOT_NEED_MORE;
        }

        uint32_t meta0 = 0u;
        uint8_t d16[16];
        uint64_t wt = 0ULL, vlo = 0ULL, vhi = 0ULL;
        (void)kv_encode_value_envelope(
            dec->cfg, dec->kt, dec->prf_val, dec->prf_poly, cand_key, nullptr, 0u, meta0, nullptr, d16, wt, vlo, vhi);
        const uint64_t mu_fp = kv_fp61_mul(s0, kv_fp61_inv(wt));
        if (mu_fp == 0ULL) return OCELOT_NEED_MORE;
        const int64_t delta64 = (mu_fp <= (kKvFp61Prime >> 1u))
            ? static_cast<int64_t>(mu_fp)
            : -static_cast<int64_t>(kKvFp61Prime - mu_fp);
        if (delta64 == 0 ||
            static_cast<uint32_t>(static_cast<uint64_t>(delta64)) != static_cast<uint32_t>(h->count)) {
            return OCELOT_NEED_MORE;
        }
        if (delta64 < static_cast<int64_t>(INT32_MIN) + 1LL ||
            delta64 > static_cast<int64_t>(INT32_MAX)) {
            dec->capacity_exceeded = true;
            return OCELOT_CAPACITY;
        }
        const int32_t cnt = static_cast<int32_t>(delta64);

        if (dec->peeled_count >= dec->cfg.max_diff || dec->peeled_count >= dec->diff_entry_cap) {
            dec->capacity_exceeded = true;
            return OCELOT_CAPACITY;
        }

        const int32_t loc_idx = dec->local_index.find_slot(cand_key);
        const uint32_t eidx = dec->peeled_count;
        const uint32_t koff = eidx * kb;
        memcpy(dec->diff_key_arena + koff, cand_key, kb);
        dec->peeled_index.slots[peel_ins_pos] = static_cast<int32_t>(eidx);
        dec->peeled_index.num_used = eidx + 1u;
        dec->peeled_index.active_count = eidx + 1u;

        ocelot_kv_diff_entry_t& ent = dec->diff_entries[eidx];
        memset(&ent, 0, sizeof(ent));
        ent.key_offset         = koff;
        ent.value_offset       = 0u;
        ent.value_bytes        = 0u;
        ent.delta_multiplicity = cnt;
        ent.local_index        = (loc_idx >= 0) ? static_cast<uint32_t>(loc_idx) : UINT32_MAX;
        ent.op                 = static_cast<uint8_t>(OCELOT_KV_OP_MULTISET_DELTA);
        dec->peeled_count = eidx + 1u;

        const uint64_t d_s0 = h->s0, d_s1 = h->s1, d_s2 = h->s2;
        uint64_t d_up[4] = {h->upper[0], h->upper[1], h->upper[2], h->upper[3]};
        kv_cancel_peeled_delta(
            dec, plo, phi, wx0, cnt, 0u, d_s0, d_s1, d_s2, d_up,
            nullptr, -static_cast<int64_t>(cnt), vlo, vhi, 0, 0ULL, 0ULL);
        return OCELOT_OK;
    }
}

static OCELOT_NOINLINE bool kv_orient_stateless_pinsketch(
    const ocelot_kv_decoder_t* dec,
    uint32_t M,
    const uint64_t plo[32],
    const uint64_t phi[32],
    const uint64_t vlo[32],
    const uint64_t vhi[32],
    int32_t out_cnt[32]) noexcept
{
    if (M == 0u) return (dec->diff_vtc_lo == 0ULL && dec->diff_vtc_hi == 0ULL);

    const uint32_t max_c = (dec->max_rx_cell_plus1 < 64u) ? dec->max_rx_cell_plus1 : 64u;
    uint32_t hit_mask[64] = {};
    uint32_t c_idx[64] = {};
    int32_t  target_b[64] = {};
    uint32_t nrows = 0u;

    for (uint32_t c = 0u; c < max_c; ++c) {
        if (!kv_bm_get(dec->rx_bitmap, c)) continue;
        const OcelotKvCellRamHdr* const h =
            reinterpret_cast<const OcelotKvCellRamHdr*>(dec->diff_cells + static_cast<size_t>(c) * dec->cfg.ram_cell_stride);
        uint32_t hmask = 0u;
        int32_t hcnt = 0;
        for (uint32_t j = 0u; j < M; ++j) {
            if (ocelot_item_hits_cell(plo[j], phi[j], c, dec->sched_id)) {
                hmask |= (1u << j);
                ++hcnt;
            }
        }
        const int64_t num = static_cast<int64_t>(hcnt) - static_cast<int64_t>(h->count);
        if ((num & 1) != 0 || num < 0 || num > 2 * static_cast<int64_t>(hcnt)) return false;
        hit_mask[nrows] = hmask;
        c_idx[nrows] = c;
        target_b[nrows] = static_cast<int32_t>(num / 2);
        ++nrows;
    }

    uint64_t sum_vlo = 0ULL, sum_vhi = 0ULL;
    for (uint32_t j = 0u; j < M; ++j) {
        core_vtc128_accum(sum_vlo, sum_vhi, vlo[j], vhi[j], +1);
    }
    uint64_t w_lo = sum_vlo, w_hi = sum_vhi;
    core_vtc128_accum(w_lo, w_hi, dec->diff_vtc_lo, dec->diff_vtc_hi, -1);
    if ((w_lo & 1ULL) != 0ULL) return false;
    const uint64_t target_vlo63 = (w_lo >> 1u) & 0x7FFFFFFFFFFFFFFFULL;

    /* 1. Forced {0, 1} propagation from exact integer cell counts */
    int8_t fixed_b[32];
    for (uint32_t j = 0u; j < M; ++j) fixed_b[j] = -1;
    bool progress = true;
    while (progress) {
        progress = false;
        for (uint32_t r = 0u; r < nrows; ++r) {
            int32_t rem_t = target_b[r];
            int32_t unfixed = 0;
            for (uint32_t j = 0u; j < M; ++j) {
                if (((hit_mask[r] >> j) & 1u) == 0u) continue;
                if (fixed_b[j] >= 0) rem_t -= static_cast<int32_t>(fixed_b[j]);
                else ++unfixed;
            }
            if (rem_t < 0 || rem_t > unfixed) return false;
            if (unfixed > 0 && (rem_t == 0 || rem_t == unfixed)) {
                const int8_t val = (rem_t == 0) ? 0 : 1;
                for (uint32_t j = 0u; j < M; ++j) {
                    if (((hit_mask[r] >> j) & 1u) != 0u && fixed_b[j] < 0) fixed_b[j] = val;
                }
                progress = true;
            }
        }
    }

    auto verify_full_mask = [&](uint32_t bmask) noexcept -> bool {
        uint64_t tv_lo = dec->diff_vtc_lo, tv_hi = dec->diff_vtc_hi;
        for (uint32_t j = 0u; j < M; ++j) {
            const int32_t sgn = ((bmask >> j) & 1u) ? +1 : -1; /* cancel: -cnt_j = -(1 - 2*b_j) */
            core_vtc128_accum(tv_lo, tv_hi, vlo[j], vhi[j], sgn);
        }
        if (tv_lo != 0ULL || tv_hi != 0ULL) return false;
        for (uint32_t r = 0u; r < nrows; ++r) {
            const uint32_t sub = bmask & hit_mask[r];
            if (static_cast<int32_t>(__builtin_popcount(sub)) != target_b[r]) return false;
        }
        for (uint32_t j = 0u; j < M; ++j) {
            out_cnt[j] = ((bmask >> j) & 1u) ? -1 : +1;
        }
        return true;
    };

    /* 2. Partition unfixed variables into multi_cols (hit >= 1 cell c > 0) vs c0_cols (hit only cell 0) */
    uint32_t multi_cols[32], c0_cols[32];
    uint32_t n_multi = 0u, n_c0 = 0u;
    uint32_t fixed_mask = 0u;
    uint64_t fixed_vlo63 = 0ULL;
    for (uint32_t j = 0u; j < M; ++j) {
        if (fixed_b[j] >= 0) {
            if (fixed_b[j] == 1) {
                fixed_mask |= (1u << j);
                fixed_vlo63 = (fixed_vlo63 + vlo[j]) & 0x7FFFFFFFFFFFFFFFULL;
            }
            continue;
        }
        bool hits_pos = false;
        for (uint32_t r = 0u; r < nrows; ++r) {
            if (c_idx[r] > 0u && ((hit_mask[r] >> j) & 1u) != 0u) {
                hits_pos = true;
                break;
            }
        }
        if (hits_pos) multi_cols[n_multi++] = j;
        else          c0_cols[n_c0++] = j;
    }

    const uint32_t k_left = n_c0 / 2u;
    const uint32_t k_right = n_c0 - k_left;
    if (k_left > 8u || k_right > 8u) return false;

    /* 3. GF(2) RREF over multi_cols from cells c > 0 (plus VTC bit-1 parity when n_c0 == 0) */
    uint32_t gf2_mat[65] = {};
    uint8_t  gf2_rhs[65] = {};
    uint32_t neq = 0u;
    for (uint32_t r = 0u; r < nrows; ++r) {
        if (c_idx[r] == 0u && n_c0 > 0u) continue;
        int32_t rem_t = target_b[r] - static_cast<int32_t>(__builtin_popcount(fixed_mask & hit_mask[r]));
        if (rem_t < 0) return false;
        uint32_t row = 0u;
        for (uint32_t mc = 0u; mc < n_multi; ++mc) {
            if (((hit_mask[r] >> multi_cols[mc]) & 1u) != 0u) row |= (1u << mc);
        }
        gf2_mat[neq] = row;
        gf2_rhs[neq] = static_cast<uint8_t>(rem_t & 1);
        ++neq;
    }

    int32_t piv_row_for_col[32];
    for (uint32_t mc = 0u; mc < n_multi; ++mc) piv_row_for_col[mc] = -1;
    uint32_t rank = 0u;
    for (uint32_t mc = 0u; mc < n_multi; ++mc) {
        uint32_t sel = neq;
        for (uint32_t r = rank; r < neq; ++r) {
            if (((gf2_mat[r] >> mc) & 1u) != 0u) { sel = r; break; }
        }
        if (sel == neq) continue;
        if (sel != rank) {
            const uint32_t tr = gf2_mat[rank]; gf2_mat[rank] = gf2_mat[sel]; gf2_mat[sel] = tr;
            const uint8_t tb = gf2_rhs[rank]; gf2_rhs[rank] = gf2_rhs[sel]; gf2_rhs[sel] = tb;
        }
        for (uint32_t r = 0u; r < neq; ++r) {
            if (r != rank && ((gf2_mat[r] >> mc) & 1u) != 0u) {
                gf2_mat[r] ^= gf2_mat[rank];
                gf2_rhs[r] ^= gf2_rhs[rank];
            }
        }
        piv_row_for_col[mc] = static_cast<int32_t>(rank);
        ++rank;
    }
    for (uint32_t r = rank; r < neq; ++r) {
        if (gf2_mat[r] == 0u && gf2_rhs[r] != 0u) return false;
    }

    uint32_t free_cols[32];
    uint32_t n_free = 0u;
    for (uint32_t mc = 0u; mc < n_multi; ++mc) {
        if (piv_row_for_col[mc] < 0) free_cols[n_free++] = mc;
    }
    if (n_free > 12u) return false;

    uint32_t b0_multi = 0u;
    uint32_t basis_multi[12] = {};
    for (uint32_t mc = 0u; mc < n_multi; ++mc) {
        if (piv_row_for_col[mc] >= 0 && gf2_rhs[piv_row_for_col[mc]] != 0u) {
            b0_multi |= (1u << multi_cols[mc]);
        }
    }
    for (uint32_t f = 0u; f < n_free; ++f) {
        const uint32_t fc = free_cols[f];
        uint32_t vec = (1u << multi_cols[fc]);
        for (uint32_t mc = 0u; mc < n_multi; ++mc) {
            const int32_t pr = piv_row_for_col[mc];
            if (pr >= 0 && ((gf2_mat[pr] >> fc) & 1u) != 0u) {
                vec |= (1u << multi_cols[mc]);
            }
        }
        basis_multi[f] = vec;
    }

    /* Precompute Meet-in-the-Middle left half for c0_cols (<= 256 entries, 2 KiB stack) */
    const uint32_t n_left = 1u << k_left;
    const uint32_t n_right = 1u << k_right;
    uint64_t left_sum63[256];
    uint32_t left_bmask[256];
    for (uint32_t lm = 0u; lm < n_left; ++lm) {
        uint64_t s = 0ULL;
        uint32_t bm = 0u;
        for (uint32_t i = 0u; i < k_left; ++i) {
            if (((lm >> i) & 1u) != 0u) {
                const uint32_t col = c0_cols[i];
                s = (s + vlo[col]) & 0x7FFFFFFFFFFFFFFFULL;
                bm |= (1u << col);
            }
        }
        left_sum63[lm] = s;
        left_bmask[lm] = bm;
    }

    uint64_t right_sum63[256];
    uint32_t right_bmask[256];
    for (uint32_t rm = 0u; rm < n_right; ++rm) {
        uint64_t s = 0ULL;
        uint32_t bm = 0u;
        for (uint32_t i = 0u; i < k_right; ++i) {
            if (((rm >> i) & 1u) != 0u) {
                const uint32_t col = c0_cols[k_left + i];
                s = (s + vlo[col]) & 0x7FFFFFFFFFFFFFFFULL;
                bm |= (1u << col);
            }
        }
        right_sum63[rm] = s;
        right_bmask[rm] = bm;
    }

    const uint32_t n_aff = 1u << n_free;
    for (uint32_t am = 0u; am < n_aff; ++am) {
        uint32_t mmask = fixed_mask | b0_multi;
        for (uint32_t f = 0u; f < n_free; ++f) {
            if (((am >> f) & 1u) != 0u) mmask ^= basis_multi[f];
        }
        bool cells_ok = true;
        for (uint32_t r = 0u; r < nrows; ++r) {
            if (c_idx[r] == 0u) continue;
            if (static_cast<int32_t>(__builtin_popcount(mmask & hit_mask[r])) != target_b[r]) {
                cells_ok = false;
                break;
            }
        }
        if (!cells_ok) continue;

        if (n_c0 == 0u) {
            if (verify_full_mask(mmask)) return true;
            continue;
        }

        uint64_t mv63 = fixed_vlo63;
        for (uint32_t mc = 0u; mc < n_multi; ++mc) {
            const uint32_t col = multi_cols[mc];
            if (((mmask >> col) & 1u) != 0u) mv63 = (mv63 + vlo[col]) & 0x7FFFFFFFFFFFFFFFULL;
        }
        const uint64_t need_c0_63 = (target_vlo63 - mv63) & 0x7FFFFFFFFFFFFFFFULL;
        for (uint32_t rm = 0u; rm < n_right; ++rm) {
            const uint64_t want_l = (need_c0_63 - right_sum63[rm]) & 0x7FFFFFFFFFFFFFFFULL;
            for (uint32_t lm = 0u; lm < n_left; ++lm) {
                if (left_sum63[lm] == want_l) {
                    if (verify_full_mask(mmask | left_bmask[lm] | right_bmask[rm])) return true;
                }
            }
        }
    }
    return false;
}

static OCELOT_NOINLINE ocelot_status_t kv_try_pinsketch_closure(ocelot_kv_decoder_t* dec) noexcept {
    if ((dec->cfg.flags & OCELOT_KV_FLAG_PINSKETCH_D32) == 0u || dec->pinsketch_tried || !dec->anchor_received) {
        return OCELOT_NEED_MORE;
    }
    if (!kv_bm_get(dec->rx_bitmap, 0u)) return OCELOT_NEED_MORE;
    dec->pinsketch_tried = true;

    const OcelotKvCellRamHdr* const cell0 = reinterpret_cast<const OcelotKvCellRamHdr*>(dec->diff_cells);
    const int32_t expected_parity = static_cast<int32_t>(static_cast<uint32_t>(cell0->count) & 1u);

    uint64_t roots[32];
    uint32_t n_roots = 0u;
    if (!ocelot_pinsketch_solve_cap(dec->kt, dec->diff_pinsketch_odd, 32u, expected_parity, roots, n_roots)) {
        return OCELOT_NEED_MORE;
    }

    const uint32_t kb = dec->cfg.key_bytes;
    uint8_t  rem_keys[32][8] = {};
    uint64_t rem_root[32] = {};
    uint64_t rem_plo[32] = {}, rem_phi[32] = {}, rem_wx0[32] = {};
    uint64_t rem_wt[32] = {}, rem_vlo[32] = {}, rem_vhi[32] = {};
    uint8_t  rem_d16[32][16] = {};
    int32_t  rem_loc_idx[32] = {};
    int32_t  rem_cnt[32] = {};
    uint32_t M = 0u;

    for (uint32_t r = 0u; r < n_roots; ++r) {
        uint8_t rk[8] = {};
        if (kb == 4u) {
            if ((roots[r] >> 32u) != 0ULL) return OCELOT_NEED_MORE;
            core_store_le32(rk, static_cast<uint32_t>(roots[r]));
        } else {
            core_store_le64(rk, roots[r]);
        }
        if (dec->peeled_index.find_slot(rk) >= 0) continue;

        memcpy(rem_keys[M], rk, kb);
        rem_root[M] = roots[r];
        uint64_t dv0 = 0ULL, dv1 = 0ULL;
        uint32_t dtag = 0u;
        dec->kt->prf_eval_batch(&dec->prf_loc, rk, 1u, &rem_plo[M], &rem_phi[M], &dtag, &rem_wx0[M], &dv0, &dv1, 1);

        uint32_t meta0 = 0u;
        (void)kv_encode_value_envelope(
            dec->cfg, dec->kt, dec->prf_val, dec->prf_poly, rk, nullptr, 0u,
            meta0, nullptr, rem_d16[M], rem_wt[M], rem_vlo[M], rem_vhi[M]);
        rem_loc_idx[M] = -1;
        ++M;
    }

    if (dec->cfg.max_records > 0u) {
        int32_t sum_cnt = 0;
        uint64_t tv_lo = dec->diff_vtc_lo, tv_hi = dec->diff_vtc_hi;
        for (uint32_t j = 0u; j < M; ++j) {
            const int32_t lidx = dec->local_index.find_slot(rem_keys[j]);
            const bool in_loc = (lidx >= 0 && dec->local_meta[lidx].active != 0u && dec->local_meta[lidx].peeled == 0u);
            rem_loc_idx[j] = in_loc ? lidx : -1;
            rem_cnt[j] = in_loc ? -1 : +1;
            sum_cnt = kv_i32_wrap_add(sum_cnt, rem_cnt[j]);
            core_vtc128_accum(tv_lo, tv_hi, rem_vlo[j], rem_vhi[j], -static_cast<int64_t>(rem_cnt[j]));
        }
        if (sum_cnt != cell0->count || tv_lo != 0ULL || tv_hi != 0ULL) {
            return OCELOT_NEED_MORE;
        }
    } else {
        if (!kv_orient_stateless_pinsketch(dec, M, rem_plo, rem_phi, rem_vlo, rem_vhi, rem_cnt)) {
            return OCELOT_NEED_MORE;
        }
    }

    if (dec->peeled_count + M > dec->cfg.max_diff || dec->peeled_count + M > dec->diff_entry_cap) {
        dec->capacity_exceeded = true;
        return OCELOT_CAPACITY;
    }

    for (uint32_t j = 0u; j < M; ++j) {
        size_t peel_ins_pos = 0u;
        if (dec->peeled_index.find_slot(rem_keys[j], &peel_ins_pos) >= 0) continue;

        uint64_t klimbs[4] = {rem_root[j], 0ULL, 0ULL, 0ULL};
        uint64_t s1_c = 0ULL, s2_c = 0ULL, up_c[4] = {};
        dec->kt->kv_moments_batch(&rem_wt[j], klimbs, 1u, dec->alpha64, 1u, &s1_c, &s2_c, nullptr);

        const uint32_t eidx = dec->peeled_count;
        const uint32_t koff = eidx * kb;
        memcpy(dec->diff_key_arena + koff, rem_keys[j], kb);
        dec->peeled_index.slots[peel_ins_pos] = static_cast<int32_t>(eidx);
        dec->peeled_index.num_used = eidx + 1u;
        dec->peeled_index.active_count = eidx + 1u;

        const bool is_del = (rem_cnt[j] < 0);
        if (is_del && rem_loc_idx[j] >= 0) dec->local_meta[rem_loc_idx[j]].peeled = 1u;

        ocelot_kv_diff_entry_t& ent = dec->diff_entries[eidx];
        memset(&ent, 0, sizeof(ent));
        ent.key_offset         = koff;
        ent.delta_multiplicity = rem_cnt[j];
        ent.local_index        = (is_del && rem_loc_idx[j] >= 0) ? static_cast<uint32_t>(rem_loc_idx[j]) : UINT32_MAX;
        ent.op                 = is_del ? static_cast<uint8_t>(OCELOT_KV_OP_DELETE)
                                        : static_cast<uint8_t>(OCELOT_KV_OP_INSERT);
        if (!is_del) memcpy(ent.remote_digest128, rem_d16[j], 16u);
        dec->peeled_count = eidx + 1u;

        kv_cancel_peeled_delta(
            dec, rem_plo[j], rem_phi[j], rem_wx0[j], rem_cnt[j], 0u, rem_wt[j], s1_c, s2_c, up_c,
            nullptr, -static_cast<int64_t>(rem_cnt[j]), rem_vlo[j], rem_vhi[j], 0, 0ULL, 0ULL);
    }
    dec->pinsketch_tried = true;
    return kv_try_verify_and_commit(dec);
}

} // namespace
} // namespace ocelot

extern "C" {

ocelot_status_t ocelot_kv_plan(
    const ocelot_kv_config_t *config,
    uint32_t max_threads,
    ocelot_kv_plan_t *plan_out)
{
    if (!config || !plan_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), plan_out, sizeof(*plan_out)) ||
        (config->exporter_32 && ocelot::spans_overlap(config->exporter_32, 32u, plan_out, sizeof(*plan_out))) ||
        (config->remote_commitment_32 && ocelot::spans_overlap(config->remote_commitment_32, 32u, plan_out, sizeof(*plan_out)))) {
        return OCELOT_INVALID_INPUT;
    }
    if (max_threads > ocelot::kKvMaxThreads) return OCELOT_INVALID_INPUT;

    ocelot::KvResolvedConfig rcfg{};
    const ocelot::OcelotKernelTable* kt = nullptr;
    const ocelot_status_t st = ocelot::kv_validate_and_resolve(config, rcfg, &kt);
    if (st != OCELOT_OK) return st;

    ocelot::ArenaSlicer es{};
    es.init_sizing();
    size_t enc_bytes = 0u;
    if (!ocelot::kv_slice_encoder_arena(rcfg, es, nullptr) || !es.finish_bytes(enc_bytes)) {
        return OCELOT_INVALID_SIZE;
    }

    ocelot::ArenaSlicer ds{};
    ds.init_sizing();
    size_t dec_bytes = 0u;
    if (!ocelot::kv_slice_decoder_arena(rcfg, ds, nullptr) || !ds.finish_bytes(dec_bytes)) {
        return OCELOT_INVALID_SIZE;
    }

    ocelot::ArenaSlicer ws{};
    ws.init_sizing();
    (void)ws.alloc(1u, sizeof(ocelot::KvMtWorkerSlice));
    (void)ws.alloc(rcfg.max_cells, rcfg.ram_cell_stride);
    size_t worker_bytes = 0u;
    if (!ws.finish_bytes(worker_bytes)) return OCELOT_INVALID_SIZE;

    const uint32_t p0_cells = (rcfg.max_cells < OCELOT_KV_PACKET0_CELLS) ? rcfg.max_cells : OCELOT_KV_PACKET0_CELLS;
    const size_t pin_bytes = ((rcfg.flags & OCELOT_KV_FLAG_PINSKETCH_D32) != 0u) ? 256u : 0u;
    size_t p0_payload = 0u;
    if (!ocelot::ArenaSlicer::mul_checked(static_cast<size_t>(p0_cells), static_cast<size_t>(rcfg.wire_cell_bytes), p0_payload)) {
        return OCELOT_INVALID_SIZE;
    }

    ocelot_kv_plan_t out{};
    out.alignment                 = OCELOT_WORKSPACE_ALIGNMENT;
    out.encoder_arena_bytes       = enc_bytes;
    out.decoder_arena_bytes       = dec_bytes;
    out.mt_worker_scratch_bytes   = (max_threads > 1u) ? worker_bytes : 0u;
    out.anchor_frame_bytes        = OCELOT_KV_WIRE_HEADER_BYTES + pin_bytes + p0_payload;
    out.wire_cell_bytes           = rcfg.wire_cell_bytes;
    out.resolved_max_cells        = rcfg.max_cells;
    out.resolved_key_bytes        = rcfg.key_bytes;
    out.resolved_value_slot_bytes = rcfg.value_slot_bytes;
    out.active_isa                = kt->isa_id;
    *plan_out = out;
    return OCELOT_OK;
}

ocelot_status_t ocelot_kv_frame_bytes(
    const ocelot_kv_plan_t *plan,
    uint32_t use_pinsketch_d32,
    uint32_t cell_start,
    uint32_t cell_count,
    size_t *bytes_out)
{
    if (!plan || !bytes_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(plan, sizeof(*plan), bytes_out, sizeof(*bytes_out))) {
        return OCELOT_INVALID_INPUT;
    }
    if (cell_count == 0u || static_cast<uint64_t>(cell_start) + static_cast<uint64_t>(cell_count) > static_cast<uint64_t>(OCELOT_MAX_CELL) + 1ULL) {
        return OCELOT_INVALID_SIZE;
    }
    if (cell_start > 0u && cell_count > 65535u) return OCELOT_INVALID_SIZE;
    if (plan->wire_cell_bytes < 28u || plan->resolved_max_cells == 0u) return OCELOT_INVALID_INPUT;
    if (static_cast<uint64_t>(cell_start) + static_cast<uint64_t>(cell_count) > static_cast<uint64_t>(plan->resolved_max_cells)) {
        return OCELOT_INVALID_SIZE;
    }

    size_t payload = 0u;
    if (!ocelot::ArenaSlicer::mul_checked(static_cast<size_t>(cell_count), plan->wire_cell_bytes, payload)) {
        return OCELOT_INVALID_SIZE;
    }
    const size_t hdr = (cell_start == 0u)
                           ? (OCELOT_KV_WIRE_HEADER_BYTES + ((use_pinsketch_d32 != 0u) ? 256u : 0u))
                           : OCELOT_KV_WIRE_CONT_HEADER_BYTES;
    if (payload > SIZE_MAX - hdr) return OCELOT_INVALID_SIZE;
    *bytes_out = hdr + payload;
    return OCELOT_OK;
}

ocelot_status_t ocelot_kv_wire_header_decode(
    const void *src,
    size_t src_bytes,
    ocelot_kv_wire_header_t *header_out,
    size_t *header_bytes_out)
{
    if (!src || !header_out || !header_bytes_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(src, src_bytes, header_out, sizeof(*header_out)) ||
        ocelot::spans_overlap(src, src_bytes, header_bytes_out, sizeof(*header_bytes_out)) ||
        ocelot::spans_overlap(header_out, sizeof(*header_out), header_bytes_out, sizeof(*header_bytes_out))) {
        return OCELOT_INVALID_INPUT;
    }
    if (src_bytes < 4u) return OCELOT_INVALID_SIZE;

    const uint8_t* const p = static_cast<const uint8_t*>(src);
    const uint32_t magic = ocelot::core_load_le32(p + 0u);
    ocelot_kv_wire_header_t h{};
    h.magic = magic;

    if (magic == OCELOT_KV_WIRE_MAGIC_ANCHOR) {
        if (src_bytes < OCELOT_KV_WIRE_HEADER_BYTES) return OCELOT_INVALID_SIZE;
        const uint8_t ver = p[4];
        h.version_major = static_cast<uint8_t>(ver >> 4u);
        h.version_minor = static_cast<uint8_t>(ver & 0x0Fu);
        if (h.version_major != OCELOT_KV_WIRE_MAJOR || h.version_minor != OCELOT_KV_WIRE_MINOR) {
            return OCELOT_UNSUPPORTED_VERSION;
        }
        h.key_bytes = p[5];
        if (h.key_bytes != 4u && h.key_bytes != 8u && h.key_bytes != 16u && h.key_bytes != 32u) {
            return OCELOT_UNSUPPORTED_PROFILE;
        }
        h.mode_flags = p[6];
        if (p[7] != 0u || (h.mode_flags & 0xC0u) != 0u) return OCELOT_UNSUPPORTED_FLAGS;
        h.value_slot_bytes = static_cast<uint16_t>(p[8] | (static_cast<uint16_t>(p[9]) << 8u));
        h.reserved_u16     = static_cast<uint16_t>(p[10] | (static_cast<uint16_t>(p[11]) << 8u));
        if (h.reserved_u16 != 0u) return OCELOT_RESERVED_NONZERO;
        if (((h.mode_flags & 2u) != 0u && h.value_slot_bytes < 16u) ||
            h.value_slot_bytes > OCELOT_KV_MAX_INLINE_BYTES) {
            return OCELOT_CORRUPT;
        }
        if ((h.mode_flags & 1u) != 0u && (h.value_slot_bytes != 0u || (h.mode_flags & 2u) != 0u)) {
            return OCELOT_UNSUPPORTED_PROFILE;
        }
        if ((h.mode_flags & 4u) != 0u && ((h.mode_flags & 1u) != 0u || h.key_bytes > 8u || h.value_slot_bytes != 0u)) {
            return OCELOT_UNSUPPORTED_FLAGS;
        }
        h.cell_start = 0u;
        h.cell_count = ocelot::core_load_le32(p + 12u);
        if (h.cell_count == 0u || h.cell_count > ocelot::kMaxProvisionedCells) return OCELOT_CORRUPT;
        memcpy(h.session_id, p + 16u, 16u);
        memcpy(h.vtc_sum128, p + 32u, 16u);
        *header_out = h;
        *header_bytes_out = OCELOT_KV_WIRE_HEADER_BYTES;
        return OCELOT_OK;
    }

    if (magic == OCELOT_KV_WIRE_MAGIC_CONT) {
        if (src_bytes < OCELOT_KV_WIRE_CONT_HEADER_BYTES) return OCELOT_INVALID_SIZE;
        h.version_major = OCELOT_KV_WIRE_MAJOR;
        h.version_minor = OCELOT_KV_WIRE_MINOR;
        h.key_bytes     = p[4];
        h.mode_flags    = p[5];
        if (h.key_bytes != 4u && h.key_bytes != 8u && h.key_bytes != 16u && h.key_bytes != 32u) {
            return OCELOT_UNSUPPORTED_PROFILE;
        }
        if ((h.mode_flags & 0xC0u) != 0u) return OCELOT_UNSUPPORTED_FLAGS;
        h.cell_count = static_cast<uint32_t>(p[6] | (static_cast<uint32_t>(p[7]) << 8u));
        h.cell_start = ocelot::core_load_le32(p + 8u);
        if (h.cell_start == 0u || h.cell_count == 0u ||
            static_cast<uint64_t>(h.cell_start) + static_cast<uint64_t>(h.cell_count) > static_cast<uint64_t>(ocelot::kMaxProvisionedCells)) {
            return OCELOT_CORRUPT;
        }
        memcpy(h.session_id, p + 12u, 8u);
        *header_out = h;
        *header_bytes_out = OCELOT_KV_WIRE_CONT_HEADER_BYTES;
        return OCELOT_OK;
    }

    return OCELOT_CORRUPT;
}

ocelot_status_t ocelot_kv_encoder_init(
    const ocelot_kv_config_t *config,
    void *arena,
    size_t arena_bytes,
    const ocelot_exec_t *exec,
    ocelot_kv_encoder_t **encoder_out)
{
    if (!encoder_out) return OCELOT_INVALID_INPUT;
    if (arena && ocelot::spans_overlap(arena, arena_bytes, encoder_out, sizeof(*encoder_out))) {
        return OCELOT_INVALID_INPUT;
    }
    *encoder_out = nullptr;
    if (!config || !arena) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), encoder_out, sizeof(*encoder_out)) ||
        (exec && ocelot::spans_overlap(exec, sizeof(*exec), encoder_out, sizeof(*encoder_out)))) {
        return OCELOT_INVALID_INPUT;
    }
    if ((reinterpret_cast<uintptr_t>(arena) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) != 0u) {
        return OCELOT_UNALIGNED_ARENA;
    }

    const uint32_t req_nt = (exec && exec->num_threads > 1u) ? exec->num_threads : 1u;
    ocelot_kv_plan_t plan{};
    const ocelot_status_t pst = ocelot_kv_plan(config, req_nt, &plan);
    if (pst != OCELOT_OK) return pst;
    if (arena_bytes < plan.encoder_arena_bytes) return OCELOT_BUFFER_TOO_SMALL;
    if (ocelot::spans_overlap(arena, plan.encoder_arena_bytes, config, sizeof(*config)) ||
        ocelot::spans_overlap(arena, plan.encoder_arena_bytes, encoder_out, sizeof(*encoder_out)) ||
        (exec && ocelot::spans_overlap(arena, plan.encoder_arena_bytes, exec, sizeof(*exec))) ||
        (config->exporter_32 && ocelot::spans_overlap(arena, plan.encoder_arena_bytes, config->exporter_32, 32u)) ||
        (config->remote_commitment_32 && ocelot::spans_overlap(arena, plan.encoder_arena_bytes, config->remote_commitment_32, 32u))) {
        return OCELOT_INVALID_INPUT;
    }

    ocelot::KvResolvedConfig rcfg{};
    const ocelot::OcelotKernelTable* kt = nullptr;
    (void)ocelot::kv_validate_and_resolve(config, rcfg, &kt);

    ocelot_exec_t valid_exec{};
    const ocelot_status_t est = ocelot::kv_validate_exec(
        exec, plan.mt_worker_scratch_bytes, arena, plan.encoder_arena_bytes, valid_exec);
    if (est != OCELOT_OK) return est;

    ocelot::OcelotPrfCtx prf_loc{}, prf_val{}, prf_poly{};
    uint64_t a64 = 0ULL, afp = 0ULL;
    ocelot::kv_init_session_crypto(rcfg, prf_loc, prf_val, prf_poly, a64, afp);

    uint64_t sk0 = 0ULL, sk1 = 0ULL;
    if (rcfg.max_records > 0u && !ocelot::ocelot_next_local_hash_salt(sk0, sk1, &prf_loc)) {
        return OCELOT_BAD_STATE;
    }

    ocelot_kv_encoder_t* enc = static_cast<ocelot_kv_encoder_t*>(arena);
    memset(enc, 0, sizeof(*enc));
    ocelot::ArenaSlicer slicer{};
    slicer.init_arena(arena, arena_bytes);
    (void)ocelot::kv_slice_encoder_arena(rcfg, slicer, enc);

    enc->cfg            = rcfg;
    enc->plan           = plan;
    enc->kt             = kt;
    enc->prf_loc        = prf_loc;
    enc->prf_val        = prf_val;
    enc->prf_poly       = prf_poly;
    enc->sched_id       = ocelot::kv_resolve_sched_id(rcfg.schedule);
    enc->alpha64        = a64;
    enc->alpha_fp61     = afp;
    enc->arena_base     = arena;
    enc->arena_capacity = arena_bytes;
    enc->bound_exec     = valid_exec;
    enc->index.salt_k0  = sk0;
    enc->index.salt_k1  = sk1;
    enc->index.clear_entries();
    memset(enc->cells, 0, static_cast<size_t>(rcfg.max_cells) * rcfg.ram_cell_stride);
    if (rcfg.max_records > 0u && enc->rec_meta) {
        memset(enc->rec_meta, 0, static_cast<size_t>(rcfg.max_records) * sizeof(ocelot::KvStoredRecMeta));
    }

    *encoder_out = enc;
    return OCELOT_OK;
}

ocelot_status_t ocelot_kv_encoder_create(
    const ocelot_kv_config_t *config,
    const ocelot_allocator_t *alloc,
    const ocelot_exec_t *exec,
    ocelot_kv_encoder_t **encoder_out)
{
    if (!config || !alloc || !alloc->alloc || !alloc->free || !encoder_out) return OCELOT_INVALID_INPUT;
    *encoder_out = nullptr;
    const uint32_t req_nt = (exec && exec->num_threads > 1u) ? exec->num_threads : 1u;
    ocelot_kv_plan_t plan{};
    const ocelot_status_t pst = ocelot_kv_plan(config, req_nt, &plan);
    if (pst != OCELOT_OK) return pst;

    const ocelot_allocator_t acopy = *alloc;
    void* mem = (acopy.alloc)(acopy.ctx, plan.encoder_arena_bytes, OCELOT_WORKSPACE_ALIGNMENT);
    if (!mem) return OCELOT_CAPACITY;

    ocelot_kv_encoder_t* enc = nullptr;
    const ocelot_status_t ist = ocelot_kv_encoder_init(config, mem, plan.encoder_arena_bytes, exec, &enc);
    if (ist != OCELOT_OK) {
        (acopy.free)(acopy.ctx, mem);
        return ist;
    }
    enc->owned_alloc = acopy;
    enc->owns_arena  = true;
    *encoder_out = enc;
    return OCELOT_OK;
}

void ocelot_kv_encoder_destroy(ocelot_kv_encoder_t *encoder) {
    if (!encoder) return;
    if (encoder->owns_arena && encoder->owned_alloc.free) {
        const ocelot_allocator_t acopy = encoder->owned_alloc;
        void* base = encoder->arena_base;
        encoder->owns_arena = false;
        (acopy.free)(acopy.ctx, base);
    }
}

ocelot_status_t ocelot_kv_encoder_reset(
    ocelot_kv_encoder_t *encoder,
    const ocelot_kv_config_t *config,
    const ocelot_exec_t *exec,
    uint32_t keep_records)
{
    if (!encoder || keep_records > 1u) return OCELOT_INVALID_INPUT;
    if (keep_records != 0u && (encoder->cfg.max_records == 0u || encoder->poisoned)) {
        return (encoder->cfg.max_records == 0u) ? OCELOT_INVALID_INPUT : OCELOT_BAD_STATE;
    }

    if ((config && ocelot::spans_overlap(encoder->arena_base, encoder->arena_capacity, config, sizeof(*config))) ||
        (config && config->exporter_32 && ocelot::spans_overlap(encoder->arena_base, encoder->arena_capacity, config->exporter_32, 32u)) ||
        (config && config->remote_commitment_32 && ocelot::spans_overlap(encoder->arena_base, encoder->arena_capacity, config->remote_commitment_32, 32u)) ||
        (exec && ocelot::spans_overlap(encoder->arena_base, encoder->arena_capacity, exec, sizeof(*exec)))) {
        return OCELOT_INVALID_INPUT;
    }
    uint8_t saved_exp[32] = {};
    uint8_t saved_com[32] = {};
    ocelot_kv_config_t synth{};
    if (config) {
        synth = *config;
        if (config->exporter_32) {
            memcpy(saved_exp, config->exporter_32, 32u);
            synth.exporter_32 = saved_exp;
        }
        if (config->remote_commitment_32) {
            memcpy(saved_com, config->remote_commitment_32, 32u);
            synth.remote_commitment_32 = saved_com;
        }
    } else {
        if (encoder->cfg.has_exporter) memcpy(saved_exp, encoder->cfg.exporter, 32u);
        if (encoder->cfg.has_remote_commit) memcpy(saved_com, encoder->cfg.remote_commit, 32u);
        synth.key_bytes            = static_cast<uint8_t>(encoder->cfg.key_bytes);
        synth.mode                 = static_cast<uint8_t>(encoder->cfg.mode);
        synth.value_kind           = static_cast<uint8_t>(encoder->cfg.value_kind);
        synth.schedule             = static_cast<uint8_t>(encoder->cfg.schedule);
        synth.prf                  = static_cast<uint8_t>(encoder->cfg.prf);
        synth.isa                  = static_cast<uint8_t>(encoder->cfg.isa);
        synth.value_slot_bytes     = static_cast<uint16_t>(encoder->cfg.value_slot_bytes);
        synth.flags                = static_cast<uint16_t>(encoder->cfg.flags);
        synth.max_records          = encoder->cfg.max_records;
        synth.max_cells            = encoder->cfg.max_cells;
        synth.max_diff             = encoder->cfg.max_diff;
        memcpy(synth.session_id, encoder->cfg.session_id, 16u);
        synth.exporter_32          = encoder->cfg.has_exporter ? saved_exp : nullptr;
        synth.remote_commitment_32 = encoder->cfg.has_remote_commit ? saved_com : nullptr;
    }
    const ocelot_kv_config_t* eff_cfg = &synth;

    ocelot_exec_t saved_exec{};
    const ocelot_exec_t* eff_exec = nullptr;
    if (exec) {
        saved_exec = *exec;
        eff_exec = &saved_exec;
    }
    const uint32_t req_nt = (eff_exec && eff_exec->num_threads > 1u) ? eff_exec->num_threads : 1u;
    ocelot_kv_plan_t plan{};
    const ocelot_status_t pst = ocelot_kv_plan(eff_cfg, req_nt, &plan);
    if (pst != OCELOT_OK) return pst;
    if (encoder->arena_capacity < plan.encoder_arena_bytes) return OCELOT_BUFFER_TOO_SMALL;

    ocelot::KvResolvedConfig rcfg{};
    const ocelot::OcelotKernelTable* kt = nullptr;
    (void)ocelot::kv_validate_and_resolve(eff_cfg, rcfg, &kt);

    if (keep_records != 0u) {
        if (rcfg.key_bytes != encoder->cfg.key_bytes ||
            rcfg.mode != encoder->cfg.mode ||
            rcfg.value_kind != encoder->cfg.value_kind ||
            rcfg.value_slot_bytes != encoder->cfg.value_slot_bytes ||
            rcfg.max_records != encoder->cfg.max_records ||
            rcfg.max_cells != encoder->cfg.max_cells) {
            return OCELOT_INVALID_INPUT;
        }
    }

    ocelot_exec_t valid_exec{};
    const ocelot_status_t est = ocelot::kv_validate_exec(
        eff_exec, plan.mt_worker_scratch_bytes, encoder->arena_base, plan.encoder_arena_bytes, valid_exec);
    if (est != OCELOT_OK) return est;

    ocelot::OcelotPrfCtx prf_loc{}, prf_val{}, prf_poly{};
    uint64_t a64 = 0ULL, afp = 0ULL;
    ocelot::kv_init_session_crypto(rcfg, prf_loc, prf_val, prf_poly, a64, afp);

    if (keep_records == 0u) {
        const bool was_owned = encoder->owns_arena;
        const ocelot_allocator_t saved_alloc = encoder->owned_alloc;
        ocelot_kv_encoder_t* out_e = nullptr;
        const ocelot_status_t ist = ocelot_kv_encoder_init(
            eff_cfg, encoder->arena_base, encoder->arena_capacity, &valid_exec, &out_e);
        if (ist != OCELOT_OK) return ist;
        out_e->owns_arena  = was_owned;
        out_e->owned_alloc = saved_alloc;
        return OCELOT_OK;
    }

    for (uint32_t idx = 0u; idx < encoder->index.num_used; ++idx) {
        if (encoder->rec_meta[idx].active != 0u &&
            rcfg.mode == 0u && (encoder->rec_meta[idx].meta32 >> 31u) != 0u) {
            return OCELOT_BAD_STATE;
        }
    }

    encoder->cfg        = rcfg;
    encoder->plan       = plan;
    encoder->kt         = kt;
    encoder->prf_loc    = prf_loc;
    encoder->prf_val    = prf_val;
    encoder->prf_poly   = prf_poly;
    encoder->sched_id   = ocelot::kv_resolve_sched_id(rcfg.schedule);
    encoder->alpha64    = a64;
    encoder->alpha_fp61 = afp;
    encoder->bound_exec = valid_exec;
    encoder->poisoned   = false;
    encoder->vtc_lo     = 0ULL;
    encoder->vtc_hi     = 0ULL;
    memset(encoder->pinsketch_odd, 0, sizeof(encoder->pinsketch_odd));
    memset(encoder->commit_acc, 0, sizeof(encoder->commit_acc));
    memset(encoder->cells, 0, static_cast<size_t>(rcfg.max_cells) * rcfg.ram_cell_stride);

    const uint32_t kb = rcfg.key_bytes;
    const uint32_t vsb = rcfg.value_slot_bytes;
    for (uint32_t idx = 0u; idx < encoder->index.num_used; ++idx) {
        ocelot::KvStoredRecMeta& rm = encoder->rec_meta[idx];
        if (rm.active == 0u) continue;
        const uint8_t* const kp = encoder->index.keys + static_cast<size_t>(idx) * kb;
        const uint8_t* const rp = (vsb > 0u) ? (encoder->rec_repr + static_cast<size_t>(idx) * vsb) : nullptr;
        if (rcfg.mode == 0u) {
            const uint32_t vlen = rm.meta32 & 0x7FFFFFFFu;
            (void)ocelot::kv_encode_value_envelope(
                rcfg, kt, prf_val, prf_poly, kp, rp, vlen, rm.meta32,
                (vsb > 0u) ? (encoder->rec_repr + static_cast<size_t>(idx) * vsb) : nullptr,
                rm.digest16, rm.weight, rm.vtc_lo, rm.vtc_hi);
        } else {
            uint32_t m0 = 0u;
            (void)ocelot::kv_encode_value_envelope(
                rcfg, kt, prf_val, prf_poly, kp, nullptr, 0u, m0, nullptr, rm.digest16, rm.weight, rm.vtc_lo, rm.vtc_hi);
        }
        const uint32_t wire_meta = (rcfg.wire_has_meta != 0u) ? rm.meta32 : 0u;
        ocelot::kv_apply_prepared_record(
            rcfg, kt, prf_loc, prf_val, encoder->sched_id, a64, afp,
            kp, wire_meta, rp, rm.digest16, rm.weight, rm.vtc_lo, rm.vtc_hi, rm.multiplicity,
            encoder->cells, encoder->vtc_lo, encoder->vtc_hi, encoder->pinsketch_odd, nullptr);
        if (rcfg.track_commit != 0u) {
            ocelot::kv_commit_accum_one(
                prf_val, kp, kb, (rcfg.mode == 0u) ? rm.meta32 : 0u, rm.digest16, rm.multiplicity, encoder->commit_acc);
        }
    }
    return OCELOT_OK;
}

namespace ocelot {
namespace {

static ocelot_status_t kv_validate_batch_spans(
    const KvResolvedConfig& cfg,
    const ocelot_kv_batch_t* batch_ptr,
    const void* arena_base,
    size_t arena_bytes,
    const ocelot_exec_t& bound_exec) noexcept
{
    const void* const mt_base = (bound_exec.num_threads > 1u && bound_exec.thread_fn != nullptr)
                                    ? bound_exec.scratch
                                    : nullptr;
    const size_t mt_bytes = mt_base ? bound_exec.scratch_bytes : 0u;
    auto bad_overlap = [&](const void* p, size_t n) noexcept -> bool {
        return spans_overlap(p, n, arena_base, arena_bytes) ||
               (mt_base != nullptr && spans_overlap(p, n, mt_base, mt_bytes));
    };

    if (bad_overlap(batch_ptr, sizeof(*batch_ptr))) return OCELOT_INVALID_INPUT;
    const ocelot_kv_batch_t& batch = *batch_ptr;
    if (batch.count == 0u) return OCELOT_OK;
    if (!batch.keys) return OCELOT_INVALID_INPUT;

    const uint32_t kb = cfg.key_bytes;
    const uint32_t vsb = cfg.value_slot_bytes;
    const size_t vstride = (batch.value_stride != 0u) ? batch.value_stride : static_cast<size_t>(vsb);

    size_t keys_bytes = 0u;
    if (!ArenaSlicer::mul_checked(batch.count, static_cast<size_t>(kb), keys_bytes) ||
        reinterpret_cast<uintptr_t>(batch.keys) > UINTPTR_MAX - keys_bytes) {
        return OCELOT_INVALID_SIZE;
    }
    if (bad_overlap(batch.keys, keys_bytes)) return OCELOT_INVALID_INPUT;

    if (cfg.mode == 0u) {
        if (cfg.value_kind == static_cast<uint32_t>(OCELOT_KV_VALUE_VARLEN)) {
            if (!batch.value_lengths) return OCELOT_INVALID_INPUT;
        } else {
            if (batch.value_lengths != nullptr) return OCELOT_INVALID_INPUT;
            if (vsb > 0u && !batch.values) return OCELOT_INVALID_INPUT;
        }
    } else {
        if (batch.value_lengths != nullptr) return OCELOT_INVALID_INPUT;
    }

    size_t u32_bytes = 0u;
    if (batch.value_offsets || batch.value_lengths || batch.multiplicities) {
        if (!ArenaSlicer::mul_checked(batch.count, sizeof(uint32_t), u32_bytes)) {
            return OCELOT_INVALID_SIZE;
        }
        if (batch.value_offsets) {
            if (reinterpret_cast<uintptr_t>(batch.value_offsets) > UINTPTR_MAX - u32_bytes) return OCELOT_INVALID_SIZE;
            if (bad_overlap(batch.value_offsets, u32_bytes)) return OCELOT_INVALID_INPUT;
        }
        if (batch.value_lengths) {
            if (reinterpret_cast<uintptr_t>(batch.value_lengths) > UINTPTR_MAX - u32_bytes) return OCELOT_INVALID_SIZE;
            if (bad_overlap(batch.value_lengths, u32_bytes)) return OCELOT_INVALID_INPUT;
        }
        if (batch.multiplicities) {
            if (reinterpret_cast<uintptr_t>(batch.multiplicities) > UINTPTR_MAX - u32_bytes) return OCELOT_INVALID_SIZE;
            if (bad_overlap(batch.multiplicities, u32_bytes)) return OCELOT_INVALID_INPUT;
        }
    }

    const uint8_t* const vbase = static_cast<const uint8_t*>(batch.values);
    const uintptr_t vbase_addr = reinterpret_cast<uintptr_t>(vbase);
    size_t max_val_end = 0u;

    for (size_t i = 0u; i < batch.count; ++i) {
        const int32_t mu = batch.multiplicities ? batch.multiplicities[i] : 1;
        if (cfg.mode == 0u) {
            if (mu != 1) return OCELOT_INVALID_INPUT;
            const uint32_t vlen = (cfg.value_kind == static_cast<uint32_t>(OCELOT_KV_VALUE_VARLEN))
                                      ? batch.value_lengths[i]
                                      : vsb;
            if (vlen > 0x7FFFFFFFu) return OCELOT_INVALID_SIZE;
            if (cfg.value_kind == static_cast<uint32_t>(OCELOT_KV_VALUE_VARLEN) && vlen > vsb && vsb < 16u) {
                return OCELOT_INVALID_SIZE;
            }
            if (vlen > 0u) {
                if (vbase == nullptr) return OCELOT_INVALID_INPUT;
                size_t voff = 0u;
                if (batch.value_offsets) {
                    voff = static_cast<size_t>(batch.value_offsets[i]);
                } else if (!ArenaSlicer::mul_checked(i, vstride, voff)) {
                    return OCELOT_INVALID_SIZE;
                }
                if (static_cast<size_t>(vlen) > SIZE_MAX - voff) return OCELOT_INVALID_SIZE;
                const size_t vend = voff + static_cast<size_t>(vlen);
                if (vbase_addr > UINTPTR_MAX - vend) return OCELOT_INVALID_SIZE;
                if (vend > max_val_end) max_val_end = vend;
            }
        } else {
            if (mu == 0 || mu == INT32_MIN) return OCELOT_INVALID_INPUT;
        }
    }

    if (max_val_end > 0u && bad_overlap(vbase, max_val_end)) {
        /* Bounding box overlapped arena/scratch: verify each live record value slice exactly */
        for (size_t i = 0u; i < batch.count; ++i) {
            const uint32_t vlen = (cfg.value_kind == static_cast<uint32_t>(OCELOT_KV_VALUE_VARLEN))
                                      ? batch.value_lengths[i]
                                      : vsb;
            if (vlen == 0u) continue;
            const size_t voff = batch.value_offsets ? static_cast<size_t>(batch.value_offsets[i]) : (i * vstride);
            if (bad_overlap(vbase + voff, static_cast<size_t>(vlen))) {
                return OCELOT_INVALID_INPUT;
            }
        }
    }
    return OCELOT_OK;
}

/* Atomic pre-validation + reversible index staging for maintained (max_records > 0) & stateless batches */
static ocelot_status_t kv_prevalidate_and_stage_batch(
    const KvResolvedConfig& cfg,
    const OcelotKernelTable* kt,
    const OcelotPrfCtx& prf_val,
    const OcelotPrfCtx& prf_poly,
    const ocelot_kv_batch_t& batch,
    KvKeyIndex* opt_index,
    KvStoredRecMeta* opt_meta,
    uint8_t* opt_repr,
    uint64_t* opt_local_commit,
    bool* opt_out_contiguous = nullptr,
    uint32_t* opt_out_base = nullptr) noexcept
{
    if (opt_out_contiguous) *opt_out_contiguous = false;
    if (opt_out_base) *opt_out_base = 0u;
    if (!batch.keys) return OCELOT_INVALID_INPUT;
    const uint32_t kb = cfg.key_bytes;
    const uint32_t vsb = cfg.value_slot_bytes;
    const size_t vstride = (batch.value_stride != 0u) ? batch.value_stride : static_cast<size_t>(vsb);
    const uint8_t* const kbase = static_cast<const uint8_t*>(batch.keys);
    const uint8_t* const vbase = static_cast<const uint8_t*>(batch.values);

    if (cfg.mode == 0u) {
        if (cfg.value_kind == static_cast<uint32_t>(OCELOT_KV_VALUE_VARLEN)) {
            if (!batch.value_lengths) return OCELOT_INVALID_INPUT;
        } else {
            if (batch.value_lengths != nullptr) return OCELOT_INVALID_INPUT;
            if (vsb > 0u && !batch.values) return OCELOT_INVALID_INPUT;
        }
    } else {
        if (batch.value_lengths != nullptr) return OCELOT_INVALID_INPUT;
    }

    for (size_t i = 0u; i < batch.count; ++i) {
        const int32_t mu = batch.multiplicities ? batch.multiplicities[i] : 1;
        if (cfg.mode == 0u) {
            if (mu != 1) return OCELOT_INVALID_INPUT;
            const uint32_t vlen = (cfg.value_kind == static_cast<uint32_t>(OCELOT_KV_VALUE_VARLEN))
                                      ? batch.value_lengths[i]
                                      : vsb;
            if (vlen > 0x7FFFFFFFu) return OCELOT_INVALID_SIZE;
            if (cfg.value_kind == static_cast<uint32_t>(OCELOT_KV_VALUE_VARLEN) && vlen > vsb && vsb < 16u) {
                return OCELOT_INVALID_SIZE;
            }
            if (vlen > 0u && vbase == nullptr) return OCELOT_INVALID_INPUT;
        } else {
            if (mu == 0 || mu == INT32_MIN) return OCELOT_INVALID_INPUT;
        }
    }

    if (!opt_index || cfg.max_records == 0u) return OCELOT_OK;

    const uint32_t saved_num_used = opt_index->num_used;
    const uint32_t saved_active   = opt_index->active_count;
    const int32_t  saved_free     = opt_index->free_head;
    bool is_contiguous_append     = (cfg.mode == 0u && saved_free < 0);

    auto rollback_staged = [&]() noexcept {
        /* Restore any slots popped from free_head or appended past saved_num_used */
        for (uint32_t idx = 0u; idx < opt_index->num_used; ++idx) {
            if (opt_meta[idx].active == 2u) {
                opt_meta[idx].active = 0u;
                opt_meta[idx].multiplicity = 0;
            } else if (opt_meta[idx].active == 1u && opt_meta[idx].peeled == 2u) {
                opt_meta[idx].peeled = 0u;
                opt_meta[idx].next_free = -1;
            }
        }
        opt_index->num_used = saved_num_used;
        opt_index->active_count = saved_active;
        opt_index->free_head = saved_free;
        opt_index->rebuild_active_slots(opt_meta);
    };

    for (size_t i = 0u; i < batch.count; ++i) {
        const uint8_t* const kp = kbase + i * kb;
        const int32_t mu = batch.multiplicities ? batch.multiplicities[i] : 1;
        size_t ins_pos = 0u;
        const int32_t existing = opt_index->find_slot(kp, &ins_pos);

        if (cfg.mode == 0u) {
            if (existing >= 0 && opt_meta[existing].active != 0u) {
                rollback_staged();
                return OCELOT_DUPLICATE_KEY;
            }
            if (opt_index->active_count >= cfg.max_records) {
                rollback_staged();
                return OCELOT_CAPACITY;
            }
            const uint32_t nidx = opt_index->alloc_record_slot(ins_pos, kp, opt_meta);
            if (nidx != saved_num_used + static_cast<uint32_t>(i)) is_contiguous_append = false;
            KvStoredRecMeta& m = opt_meta[nidx];
            const int32_t prev_nf = m.next_free;
            memset(&m, 0, sizeof(m));
            m.next_free = prev_nf;
            m.active = 2u;
            m.multiplicity = 1;
        } else {
            if (existing >= 0 && opt_meta[existing].active != 0u) {
                KvStoredRecMeta& m = opt_meta[existing];
                const int64_t cur_mu = (m.active == 2u)
                    ? static_cast<int64_t>(m.multiplicity)
                    : (static_cast<int64_t>(m.multiplicity) + ((m.peeled == 2u) ? static_cast<int64_t>(m.next_free) : 0LL));
                const int64_t nmu = cur_mu + static_cast<int64_t>(mu);
                if (nmu < INT32_MIN + 1 || nmu > INT32_MAX) {
                    rollback_staged();
                    return OCELOT_INVALID_INPUT;
                }
                if (m.active == 2u) {
                    if (nmu == 0) {
                        opt_index->free_record_slot(ins_pos, static_cast<uint32_t>(existing), opt_meta);
                    } else {
                        m.multiplicity = static_cast<int32_t>(nmu);
                    }
                } else {
                    m.peeled = 2u;
                    m.next_free = static_cast<int32_t>(nmu - static_cast<int64_t>(m.multiplicity));
                }
            } else {
                if (opt_index->active_count >= cfg.max_records) {
                    rollback_staged();
                    return OCELOT_CAPACITY;
                }
                const uint32_t nidx = opt_index->alloc_record_slot(ins_pos, kp, opt_meta);
                KvStoredRecMeta& m = opt_meta[nidx];
                const int32_t prev_nf = m.next_free;
                memset(&m, 0, sizeof(m));
                m.next_free = prev_nf;
                m.active = 2u;
                m.multiplicity = mu;
            }
        }
    }

    /* Commit staged index updates & compute stored envelopes (0 errors possible after pre-validation!) */
    if (cfg.mode == 0u) {
        size_t pos = 0u;
        alignas(64) uint8_t repr_buf[OCELOT_KV_MAX_INLINE_BYTES];
        while (pos < batch.count) {
            const size_t n = ((batch.count - pos) < 16u) ? (batch.count - pos) : 16u;
            int32_t ridx_tile[16];
            uint32_t meta_tile[16];
            const uint8_t* eff_ptrs[16];
            uint32_t eff_lens[16];
            alignas(64) uint64_t wt_tile[16];

            for (size_t j = 0u; j < n; ++j) {
                const size_t i = pos + j;
                const uint8_t* const kp = kbase + i * kb;
                const int32_t ridx = is_contiguous_append
                                         ? static_cast<int32_t>(saved_num_used + static_cast<uint32_t>(i))
                                         : opt_index->find_slot(kp);
                ridx_tile[j] = ridx;
                KvStoredRecMeta& m = opt_meta[ridx];
                const uint32_t vlen = (cfg.value_kind == static_cast<uint32_t>(OCELOT_KV_VALUE_VARLEN))
                                          ? batch.value_lengths[i]
                                          : vsb;
                const size_t voff = batch.value_offsets ? static_cast<size_t>(batch.value_offsets[i]) : (i * vstride);
                const uint8_t* const vp = (vlen > 0u && vbase != nullptr) ? (vbase + voff) : nullptr;
                uint8_t* const dst_repr = (vsb > 0u && opt_repr != nullptr)
                                              ? (opt_repr + static_cast<size_t>(ridx) * vsb)
                                              : repr_buf;
                (void)kv_encode_value_envelope(
                    cfg, kt, prf_val, prf_poly, kp, vp, vlen,
                    m.meta32, dst_repr, m.digest16, m.weight, m.vtc_lo, m.vtc_hi, false);
                m.active = 1u;
                m.peeled = 0u;
                meta_tile[j] = m.meta32;
                eff_ptrs[j]  = (vsb > 0u) ? dst_repr : nullptr;
                eff_lens[j]  = vsb;
                if (opt_local_commit != nullptr) {
                    kv_commit_accum_one(prf_val, kp, kb, m.meta32, m.digest16, +1, opt_local_commit);
                }
            }
            kv_eval_poly_weights_batch(
                cfg, kt, prf_poly, kbase + pos * kb, n, meta_tile, eff_ptrs, eff_lens, wt_tile);
            for (size_t j = 0u; j < n; ++j) {
                opt_meta[ridx_tile[j]].weight = wt_tile[j];
            }
            pos += n;
        }
        if (is_contiguous_append) {
            if (opt_out_contiguous) *opt_out_contiguous = true;
            if (opt_out_base) *opt_out_base = saved_num_used;
        }
    } else {
        for (uint32_t idx = 0u; idx < opt_index->num_used; ++idx) {
            KvStoredRecMeta& m = opt_meta[idx];
            if (m.active == 2u) {
                const uint8_t* const kp = opt_index->keys + static_cast<size_t>(idx) * kb;
                uint32_t m0 = 0u;
                (void)kv_encode_value_envelope(
                    cfg, kt, prf_val, prf_poly, kp, nullptr, 0u, m0, nullptr, m.digest16, m.weight, m.vtc_lo, m.vtc_hi);
                m.active = 1u;
                m.peeled = 0u;
                if (opt_local_commit != nullptr) {
                    kv_commit_accum_one(prf_val, kp, kb, 0u, m.digest16, m.multiplicity, opt_local_commit);
                }
            } else if (m.active == 1u && m.peeled == 2u) {
                const int32_t delta = m.next_free;
                const int32_t nmu = static_cast<int32_t>(static_cast<int64_t>(m.multiplicity) + static_cast<int64_t>(delta));
                m.peeled = 0u;
                m.next_free = -1;
                const uint8_t* const kp = opt_index->keys + static_cast<size_t>(idx) * kb;
                if (opt_local_commit != nullptr && delta != 0) {
                    kv_commit_accum_one(prf_val, kp, kb, 0u, m.digest16, delta, opt_local_commit);
                }
                if (nmu == 0) {
                    size_t pos = 0u;
                    const int32_t found = opt_index->find_slot(kp, &pos);
                    if (found >= 0) opt_index->free_record_slot(pos, idx, opt_meta);
                } else {
                    m.multiplicity = nmu;
                }
            }
        }
    }
    opt_index->maybe_compact_tombstones(opt_meta);
    return OCELOT_OK;
}

} // namespace
} // namespace ocelot

ocelot_status_t ocelot_kv_encoder_upsert(
    ocelot_kv_encoder_t *encoder,
    const void *key,
    const void *value,
    uint32_t value_bytes,
    int32_t multiplicity)
{
    if (!encoder || !key) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(key, encoder->cfg.key_bytes, encoder->arena_base, encoder->plan.encoder_arena_bytes) ||
        (value && value_bytes > 0u && ocelot::spans_overlap(value, value_bytes, encoder->arena_base, encoder->plan.encoder_arena_bytes))) {
        return OCELOT_INVALID_INPUT;
    }
    if (encoder->poisoned || encoder->cfg.max_records == 0u) return OCELOT_BAD_STATE;
    if (multiplicity == INT32_MIN) return OCELOT_INVALID_INPUT;

    const uint8_t* const kp = static_cast<const uint8_t*>(key);
    const uint8_t* const vp = static_cast<const uint8_t*>(value);
    const uint32_t vsb = encoder->cfg.value_slot_bytes;
    uint64_t* const enc_cacc = (encoder->cfg.track_commit != 0u) ? encoder->commit_acc : nullptr;

    size_t ins_pos = 0u;
    const int32_t slot_idx = encoder->index.find_slot(kp, &ins_pos);

    if (encoder->cfg.mode == 0u) {
        if (multiplicity != 0 && multiplicity != 1) return OCELOT_INVALID_INPUT;
        if (multiplicity == 0) {
            if (slot_idx < 0 || encoder->rec_meta[slot_idx].active == 0u) return OCELOT_MISSING_KEY;
            ocelot::KvStoredRecMeta& old_m = encoder->rec_meta[slot_idx];
            const uint8_t* const old_r = (vsb > 0u) ? (encoder->rec_repr + static_cast<size_t>(slot_idx) * vsb) : nullptr;
            const uint32_t old_wmeta = (encoder->cfg.wire_has_meta != 0u) ? old_m.meta32 : 0u;
            ocelot::kv_apply_prepared_record(
                encoder->cfg, encoder->kt, encoder->prf_loc, encoder->prf_val,
                encoder->sched_id, encoder->alpha64, encoder->alpha_fp61,
                kp, old_wmeta, old_r, old_m.digest16, old_m.weight, old_m.vtc_lo, old_m.vtc_hi, -1,
                encoder->cells, encoder->vtc_lo, encoder->vtc_hi, encoder->pinsketch_odd, nullptr);
            if (enc_cacc) {
                ocelot::kv_commit_accum_one(encoder->prf_val, kp, encoder->cfg.key_bytes, old_m.meta32, old_m.digest16, -1, enc_cacc);
            }
            encoder->index.free_record_slot(ins_pos, static_cast<uint32_t>(slot_idx), encoder->rec_meta);
            return OCELOT_OK;
        }

        alignas(64) uint8_t new_repr[OCELOT_KV_MAX_INLINE_BYTES];
        uint32_t new_meta32 = 0u;
        uint8_t new_d16[16];
        uint64_t new_wt = 0ULL, new_vlo = 0ULL, new_vhi = 0ULL;
        const ocelot_status_t est = ocelot::kv_encode_value_envelope(
            encoder->cfg, encoder->kt, encoder->prf_val, encoder->prf_poly, kp, vp, value_bytes,
            new_meta32, new_repr, new_d16, new_wt, new_vlo, new_vhi);
        if (est != OCELOT_OK) return est;
        const uint32_t new_wmeta = (encoder->cfg.wire_has_meta != 0u) ? new_meta32 : 0u;

        if (slot_idx >= 0 && encoder->rec_meta[slot_idx].active != 0u) {
            ocelot::KvStoredRecMeta& old_m = encoder->rec_meta[slot_idx];
            uint8_t* const old_r = (vsb > 0u) ? (encoder->rec_repr + static_cast<size_t>(slot_idx) * vsb) : nullptr;
            const uint32_t old_wmeta = (encoder->cfg.wire_has_meta != 0u) ? old_m.meta32 : 0u;
            ocelot::kv_apply_prepared_record(
                encoder->cfg, encoder->kt, encoder->prf_loc, encoder->prf_val,
                encoder->sched_id, encoder->alpha64, encoder->alpha_fp61,
                kp, old_wmeta, old_r, old_m.digest16, old_m.weight, old_m.vtc_lo, old_m.vtc_hi, -1,
                encoder->cells, encoder->vtc_lo, encoder->vtc_hi, encoder->pinsketch_odd, nullptr);
            ocelot::kv_apply_prepared_record(
                encoder->cfg, encoder->kt, encoder->prf_loc, encoder->prf_val,
                encoder->sched_id, encoder->alpha64, encoder->alpha_fp61,
                kp, new_wmeta, new_repr, new_d16, new_wt, new_vlo, new_vhi, +1,
                encoder->cells, encoder->vtc_lo, encoder->vtc_hi, encoder->pinsketch_odd, nullptr);
            if (enc_cacc) {
                ocelot::kv_commit_accum_one(encoder->prf_val, kp, encoder->cfg.key_bytes, old_m.meta32, old_m.digest16, -1, enc_cacc);
                ocelot::kv_commit_accum_one(encoder->prf_val, kp, encoder->cfg.key_bytes, new_meta32, new_d16, +1, enc_cacc);
            }

            old_m.meta32 = new_meta32;
            old_m.weight = new_wt;
            old_m.vtc_lo = new_vlo;
            old_m.vtc_hi = new_vhi;
            memcpy(old_m.digest16, new_d16, 16u);
            if (vsb > 0u) memcpy(old_r, new_repr, vsb);
            return OCELOT_OK;
        }

        if (encoder->index.active_count >= encoder->cfg.max_records) return OCELOT_CAPACITY;
        const uint32_t nidx = encoder->index.alloc_record_slot(ins_pos, kp, encoder->rec_meta);
        ocelot::KvStoredRecMeta& nm = encoder->rec_meta[nidx];
        memset(&nm, 0, sizeof(nm));
        nm.weight       = new_wt;
        nm.vtc_lo       = new_vlo;
        nm.vtc_hi       = new_vhi;
        nm.meta32       = new_meta32;
        nm.multiplicity = 1;
        nm.active       = 1u;
        memcpy(nm.digest16, new_d16, 16u);
        if (vsb > 0u) memcpy(encoder->rec_repr + static_cast<size_t>(nidx) * vsb, new_repr, vsb);
        encoder->index.maybe_compact_tombstones(encoder->rec_meta);

        ocelot::kv_apply_prepared_record(
            encoder->cfg, encoder->kt, encoder->prf_loc, encoder->prf_val,
            encoder->sched_id, encoder->alpha64, encoder->alpha_fp61,
            kp, new_wmeta, new_repr, new_d16, new_wt, new_vlo, new_vhi, +1,
            encoder->cells, encoder->vtc_lo, encoder->vtc_hi, encoder->pinsketch_odd, nullptr);
        if (enc_cacc) {
            ocelot::kv_commit_accum_one(encoder->prf_val, kp, encoder->cfg.key_bytes, new_meta32, new_d16, +1, enc_cacc);
        }
        return OCELOT_OK;
    }

    if (multiplicity == 0 || value_bytes != 0u) return OCELOT_INVALID_INPUT;
    uint32_t m0 = 0u;
    uint8_t d16[16];
    uint64_t wt = 0ULL, vlo = 0ULL, vhi = 0ULL;
    (void)ocelot::kv_encode_value_envelope(
        encoder->cfg, encoder->kt, encoder->prf_val, encoder->prf_poly, kp, nullptr, 0u, m0, nullptr, d16, wt, vlo, vhi);

    if (slot_idx >= 0 && encoder->rec_meta[slot_idx].active != 0u) {
        ocelot::KvStoredRecMeta& rm = encoder->rec_meta[slot_idx];
        const int64_t next_mu = static_cast<int64_t>(rm.multiplicity) + static_cast<int64_t>(multiplicity);
        if (next_mu < INT32_MIN + 1 || next_mu > INT32_MAX) return OCELOT_INVALID_INPUT;
        ocelot::kv_apply_prepared_record(
            encoder->cfg, encoder->kt, encoder->prf_loc, encoder->prf_val,
            encoder->sched_id, encoder->alpha64, encoder->alpha_fp61,
            kp, 0u, nullptr, d16, wt, vlo, vhi, multiplicity,
            encoder->cells, encoder->vtc_lo, encoder->vtc_hi, nullptr, enc_cacc);
        if (next_mu == 0) {
            encoder->index.free_record_slot(ins_pos, static_cast<uint32_t>(slot_idx), encoder->rec_meta);
        } else {
            rm.multiplicity = static_cast<int32_t>(next_mu);
        }
        return OCELOT_OK;
    }

    if (encoder->index.active_count >= encoder->cfg.max_records) return OCELOT_CAPACITY;
    const uint32_t nidx = encoder->index.alloc_record_slot(ins_pos, kp, encoder->rec_meta);
    ocelot::KvStoredRecMeta& nm = encoder->rec_meta[nidx];
    memset(&nm, 0, sizeof(nm));
    nm.weight       = wt;
    nm.vtc_lo       = vlo;
    nm.vtc_hi       = vhi;
    nm.multiplicity = multiplicity;
    nm.active       = 1u;
    memcpy(nm.digest16, d16, 16u);
    encoder->index.maybe_compact_tombstones(encoder->rec_meta);
    ocelot::kv_apply_prepared_record(
        encoder->cfg, encoder->kt, encoder->prf_loc, encoder->prf_val,
        encoder->sched_id, encoder->alpha64, encoder->alpha_fp61,
        kp, 0u, nullptr, d16, wt, vlo, vhi, multiplicity,
        encoder->cells, encoder->vtc_lo, encoder->vtc_hi, nullptr, enc_cacc);
    return OCELOT_OK;
}

ocelot_status_t ocelot_kv_encoder_ingest_batch(
    ocelot_kv_encoder_t *encoder,
    const ocelot_kv_batch_t *batch)
{
    if (!encoder || !batch) return OCELOT_INVALID_INPUT;
    if (encoder->poisoned) return OCELOT_BAD_STATE;
    const ocelot_status_t bst = ocelot::kv_validate_batch_spans(
        encoder->cfg, batch, encoder->arena_base, encoder->plan.encoder_arena_bytes, encoder->bound_exec);
    if (bst != OCELOT_OK) return bst;
    if (batch->count == 0u) return OCELOT_OK;

    bool staged_contig = false;
    uint32_t staged_base = 0u;
    const ocelot_status_t pst = ocelot::kv_prevalidate_and_stage_batch(
        encoder->cfg, encoder->kt, encoder->prf_val, encoder->prf_poly, *batch,
        (encoder->cfg.max_records > 0u) ? &encoder->index : nullptr,
        encoder->rec_meta, encoder->rec_repr,
        (encoder->cfg.max_records > 0u && encoder->cfg.track_commit != 0u) ? encoder->commit_acc : nullptr,
        &staged_contig, &staged_base);
    if (pst != OCELOT_OK) return pst;
    const ocelot::KvStoredRecMeta* const smeta = staged_contig ? encoder->rec_meta : nullptr;
    const uint8_t* const srepr = staged_contig ? encoder->rec_repr : nullptr;

    const uint32_t nt = encoder->bound_exec.num_threads;
    if (nt > 1u && encoder->bound_exec.thread_fn && batch->count >= 64u) {
        const uint32_t aux = nt - 1u;
        ocelot::ArenaSlicer ws{};
        ws.init_arena(encoder->bound_exec.scratch, encoder->bound_exec.scratch_bytes);
        ocelot::KvMtWorkerSlice* workers = static_cast<ocelot::KvMtWorkerSlice*>(
            ws.alloc(aux, sizeof(ocelot::KvMtWorkerSlice)));
        for (uint32_t w = 0u; w < aux && workers && !ws.overflow; ++w) {
            workers[w].cells = static_cast<uint8_t*>(
                ws.alloc(encoder->cfg.max_cells, encoder->cfg.ram_cell_stride));
            workers[w].bad_err = 0u;
            workers[w].completed = 0u;
        }
        if (workers && !ws.overflow) {
            ocelot::KvMtIngestCtx ctx{};
            ctx.cfg         = &encoder->cfg;
            ctx.kt          = encoder->kt;
            ctx.prf_loc     = &encoder->prf_loc;
            ctx.prf_val     = &encoder->prf_val;
            ctx.prf_poly    = &encoder->prf_poly;
            ctx.sched_id    = encoder->sched_id;
            ctx.alpha64     = encoder->alpha64;
            ctx.alpha_fp61  = encoder->alpha_fp61;
            ctx.batch       = batch;
            ctx.sign        = +1;
            ctx.staged_meta = smeta;
            ctx.staged_repr = srepr;
            ctx.staged_base = staged_base;
            ctx.w0_cells    = encoder->cells;
            ctx.w0_vtc_lo   = encoder->vtc_lo;
            ctx.w0_vtc_hi   = encoder->vtc_hi;
            const bool want_stateless_commit = (encoder->cfg.max_records == 0u && encoder->cfg.track_commit != 0u);
            memcpy(ctx.w0_pin, encoder->pinsketch_odd, sizeof(ctx.w0_pin));
            memset(ctx.w0_commit, 0, sizeof(ctx.w0_commit));
            ctx.want_commit = want_stateless_commit;
            ctx.workers     = workers;
            ctx.expected_nt = nt;

            encoder->bound_exec.thread_fn(
                encoder->bound_exec.pool_ctx, nt, &ocelot::kv_mt_ingest_worker_cb, &ctx);

            if (__atomic_load_n(&ctx.bad_cb, __ATOMIC_ACQUIRE) != 0u ||
                __atomic_load_n(&ctx.w0_done, __ATOMIC_ACQUIRE) != 2u) {
                encoder->poisoned = true;
                return OCELOT_BAD_STATE;
            }
            if (ctx.w0_err != 0u) {
                encoder->poisoned = true;
                return static_cast<ocelot_status_t>(ctx.w0_err);
            }
            for (uint32_t w = 0u; w < aux; ++w) {
                if (__atomic_load_n(&workers[w].completed, __ATOMIC_ACQUIRE) != 2u) {
                    encoder->poisoned = true;
                    return OCELOT_BAD_STATE;
                }
                if (workers[w].bad_err != 0u) {
                    encoder->poisoned = true;
                    return static_cast<ocelot_status_t>(workers[w].bad_err);
                }
            }

            encoder->vtc_lo = ctx.w0_vtc_lo;
            encoder->vtc_hi = ctx.w0_vtc_hi;
            memcpy(encoder->pinsketch_odd, ctx.w0_pin, sizeof(encoder->pinsketch_odd));
            if (want_stateless_commit) {
                ocelot::core_vtc128_accum(encoder->commit_acc[0], encoder->commit_acc[1], ctx.w0_commit[0], ctx.w0_commit[1], +1);
                ocelot::core_vtc128_accum(encoder->commit_acc[2], encoder->commit_acc[3], ctx.w0_commit[2], ctx.w0_commit[3], +1);
            }

            for (uint32_t w = 0u; w < aux; ++w) {
                const ocelot::KvMtWorkerSlice& s = workers[w];
                uint32_t c0 = 0u;
                while (c0 < encoder->cfg.max_cells) {
                    const uint32_t chunk = ((encoder->cfg.max_cells - c0) < 64u) ? (encoder->cfg.max_cells - c0) : 64u;
                    (void)encoder->kt->kv_cells_xor_purity_scan(
                        encoder->cells + static_cast<size_t>(c0) * encoder->cfg.ram_cell_stride,
                        s.cells + static_cast<size_t>(c0) * encoder->cfg.ram_cell_stride,
                        chunk, encoder->cfg.ram_cell_stride, encoder->cfg.mode, +1);
                    c0 += chunk;
                }
                ocelot::core_vtc128_accum(encoder->vtc_lo, encoder->vtc_hi, s.vtc_lo, s.vtc_hi, +1);
                for (uint32_t j = 0u; j < 32u; ++j) encoder->pinsketch_odd[j] ^= s.pinsketch_odd[j];
                if (want_stateless_commit) {
                    ocelot::core_vtc128_accum(encoder->commit_acc[0], encoder->commit_acc[1], s.commit_acc[0], s.commit_acc[1], +1);
                    ocelot::core_vtc128_accum(encoder->commit_acc[2], encoder->commit_acc[3], s.commit_acc[2], s.commit_acc[3], +1);
                }
            }
            return OCELOT_OK;
        }
    }

    const bool want_stateless_commit_1t = (encoder->cfg.max_records == 0u && encoder->cfg.track_commit != 0u);
    return ocelot::kv_accum_batch_range(
        encoder->cfg, encoder->kt, encoder->prf_loc, encoder->prf_val, encoder->prf_poly,
        encoder->sched_id, encoder->alpha64, encoder->alpha_fp61,
        *batch, 0u, batch->count, +1, encoder->cells,
        encoder->vtc_lo, encoder->vtc_hi, encoder->pinsketch_odd,
        want_stateless_commit_1t ? encoder->commit_acc : nullptr,
        smeta, srepr, staged_base);
}

ocelot_status_t ocelot_kv_encoder_merge_partial(
    ocelot_kv_encoder_t *dst,
    const ocelot_kv_encoder_t *src)
{
    if (!dst || !src || dst == src) return OCELOT_INVALID_INPUT;
    if (dst->poisoned || src->poisoned) return OCELOT_BAD_STATE;
    if (dst->cfg.max_records > 0u || src->cfg.max_records > 0u) return OCELOT_BAD_STATE;
    if (dst->cfg.key_bytes != src->cfg.key_bytes ||
        dst->cfg.mode != src->cfg.mode ||
        dst->cfg.value_kind != src->cfg.value_kind ||
        dst->cfg.schedule != src->cfg.schedule ||
        dst->cfg.prf != src->cfg.prf ||
        dst->cfg.value_slot_bytes != src->cfg.value_slot_bytes ||
        (dst->cfg.flags & ~static_cast<uint32_t>(OCELOT_KV_FLAG_COMMITMENT)) !=
            (src->cfg.flags & ~static_cast<uint32_t>(OCELOT_KV_FLAG_COMMITMENT)) ||
        dst->cfg.track_commit != src->cfg.track_commit ||
        dst->cfg.max_cells != src->cfg.max_cells ||
        memcmp(dst->cfg.session_id, src->cfg.session_id, 16u) != 0 ||
        dst->cfg.has_exporter != src->cfg.has_exporter ||
        (dst->cfg.has_exporter && memcmp(dst->cfg.exporter, src->cfg.exporter, 32u) != 0)) {
        return OCELOT_SESSION_MISMATCH;
    }

    uint32_t c0 = 0u;
    while (c0 < dst->cfg.max_cells) {
        const uint32_t chunk = ((dst->cfg.max_cells - c0) < 64u) ? (dst->cfg.max_cells - c0) : 64u;
        (void)dst->kt->kv_cells_xor_purity_scan(
            dst->cells + static_cast<size_t>(c0) * dst->cfg.ram_cell_stride,
            src->cells + static_cast<size_t>(c0) * dst->cfg.ram_cell_stride,
            chunk, dst->cfg.ram_cell_stride, dst->cfg.mode, +1);
        c0 += chunk;
    }
    ocelot::core_vtc128_accum(dst->vtc_lo, dst->vtc_hi, src->vtc_lo, src->vtc_hi, +1);
    for (uint32_t j = 0u; j < 32u; ++j) dst->pinsketch_odd[j] ^= src->pinsketch_odd[j];
    if (dst->cfg.track_commit != 0u) {
        ocelot::core_vtc128_accum(dst->commit_acc[0], dst->commit_acc[1], src->commit_acc[0], src->commit_acc[1], +1);
        ocelot::core_vtc128_accum(dst->commit_acc[2], dst->commit_acc[3], src->commit_acc[2], src->commit_acc[3], +1);
    }
    return OCELOT_OK;
}

ocelot_status_t ocelot_kv_encoder_commitment(
    const ocelot_kv_encoder_t *encoder,
    uint8_t commitment_out[32])
{
    if (!encoder || !commitment_out) return OCELOT_INVALID_INPUT;
    if (encoder->poisoned) return OCELOT_BAD_STATE;
    if (ocelot::spans_overlap(encoder->arena_base, encoder->plan.encoder_arena_bytes, commitment_out, 32u)) {
        return OCELOT_INVALID_INPUT;
    }
    if (encoder->cfg.track_commit != 0u) {
        for (uint32_t w = 0u; w < 4u; ++w) {
            ocelot::core_store_le64(commitment_out + w * 8u, encoder->commit_acc[w]);
        }
        return OCELOT_OK;
    }
    if (encoder->cfg.max_records > 0u) {
        uint64_t acc[4] = {0ULL, 0ULL, 0ULL, 0ULL};
        const uint32_t kb = encoder->cfg.key_bytes;
        for (uint32_t idx = 0u; idx < encoder->index.num_used; ++idx) {
            const ocelot::KvStoredRecMeta& rm = encoder->rec_meta[idx];
            if (rm.active == 0u) continue;
            const uint8_t* const kp = encoder->index.keys + static_cast<size_t>(idx) * kb;
            const uint32_t m32 = (encoder->cfg.mode == 0u) ? rm.meta32 : 0u;
            ocelot::kv_commit_accum_one(
                encoder->prf_val, kp, kb, m32, rm.digest16, rm.multiplicity, acc);
        }
        for (uint32_t w = 0u; w < 4u; ++w) {
            ocelot::core_store_le64(commitment_out + w * 8u, acc[w]);
        }
        return OCELOT_OK;
    }
    return OCELOT_BAD_STATE;
}

ocelot_status_t ocelot_kv_encoder_emit_cells(
    ocelot_kv_encoder_t *encoder,
    uint32_t cell_start,
    uint32_t cell_count,
    void *dst,
    size_t dst_bytes,
    size_t *written_out)
{
    if (!encoder || !dst || !written_out) return OCELOT_INVALID_INPUT;
    if (encoder->poisoned) return OCELOT_BAD_STATE;
    if (ocelot::spans_overlap(encoder->arena_base, encoder->plan.encoder_arena_bytes, dst, dst_bytes) ||
        ocelot::spans_overlap(encoder->arena_base, encoder->plan.encoder_arena_bytes, written_out, sizeof(*written_out)) ||
        ocelot::spans_overlap(dst, dst_bytes, written_out, sizeof(*written_out))) {
        return OCELOT_INVALID_INPUT;
    }

    const uint32_t use_pin = ((encoder->cfg.flags & OCELOT_KV_FLAG_PINSKETCH_D32) != 0u) ? 1u : 0u;
    size_t need_bytes = 0u;
    const ocelot_status_t fst = ocelot_kv_frame_bytes(&encoder->plan, use_pin, cell_start, cell_count, &need_bytes);
    if (fst != OCELOT_OK) return fst;
    if (dst_bytes < need_bytes) return OCELOT_BUFFER_TOO_SMALL;

    uint8_t* p = static_cast<uint8_t*>(dst);
    if (cell_start == 0u) {
        ocelot::core_store_le32(p + 0u, OCELOT_KV_WIRE_MAGIC_ANCHOR);
        p[4] = static_cast<uint8_t>((OCELOT_KV_WIRE_MAJOR << 4u) | OCELOT_KV_WIRE_MINOR);
        p[5] = static_cast<uint8_t>(encoder->cfg.key_bytes);
        p[6] = encoder->cfg.wire_mode_flags;
        p[7] = 0u;
        ocelot::core_store_le16(p + 8u, static_cast<uint16_t>(encoder->cfg.value_slot_bytes));
        ocelot::core_store_le16(p + 10u, 0u);
        ocelot::core_store_le32(p + 12u, cell_count);
        memcpy(p + 16u, encoder->cfg.session_id, 16u);
        ocelot::core_store_le64(p + 32u, encoder->vtc_lo);
        ocelot::core_store_le64(p + 40u, encoder->vtc_hi);
        p += OCELOT_KV_WIRE_HEADER_BYTES;
        if (use_pin != 0u) {
            for (uint32_t j = 0u; j < 32u; ++j) {
                ocelot::core_store_le64(p + j * 8u, encoder->pinsketch_odd[j]);
            }
            p += 256u;
        }
    } else {
        ocelot::core_store_le32(p + 0u, OCELOT_KV_WIRE_MAGIC_CONT);
        p[4] = static_cast<uint8_t>(encoder->cfg.key_bytes);
        p[5] = encoder->cfg.wire_mode_flags;
        ocelot::core_store_le16(p + 6u, static_cast<uint16_t>(cell_count));
        ocelot::core_store_le32(p + 8u, cell_start);
        memcpy(p + 12u, encoder->cfg.session_id, 8u);
        p += OCELOT_KV_WIRE_CONT_HEADER_BYTES;
    }

    ocelot::kv_pack_cells_to_wire(encoder->cfg, encoder->cells, cell_start, cell_count, p);
    *written_out = need_bytes;
    return OCELOT_OK;
}

ocelot_status_t ocelot_kv_decoder_init(
    const ocelot_kv_config_t *config,
    void *arena,
    size_t arena_bytes,
    const ocelot_exec_t *exec,
    ocelot_kv_decoder_t **decoder_out)
{
    if (!decoder_out) return OCELOT_INVALID_INPUT;
    if (arena && ocelot::spans_overlap(arena, arena_bytes, decoder_out, sizeof(*decoder_out))) {
        return OCELOT_INVALID_INPUT;
    }
    *decoder_out = nullptr;
    if (!config || !arena) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), decoder_out, sizeof(*decoder_out)) ||
        (exec && ocelot::spans_overlap(exec, sizeof(*exec), decoder_out, sizeof(*decoder_out)))) {
        return OCELOT_INVALID_INPUT;
    }
    if ((reinterpret_cast<uintptr_t>(arena) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) != 0u) {
        return OCELOT_UNALIGNED_ARENA;
    }

    const uint32_t req_nt = (exec && exec->num_threads > 1u) ? exec->num_threads : 1u;
    ocelot_kv_plan_t plan{};
    const ocelot_status_t pst = ocelot_kv_plan(config, req_nt, &plan);
    if (pst != OCELOT_OK) return pst;
    if (arena_bytes < plan.decoder_arena_bytes) return OCELOT_BUFFER_TOO_SMALL;
    if (ocelot::spans_overlap(arena, plan.decoder_arena_bytes, config, sizeof(*config)) ||
        ocelot::spans_overlap(arena, plan.decoder_arena_bytes, decoder_out, sizeof(*decoder_out)) ||
        (exec && ocelot::spans_overlap(arena, plan.decoder_arena_bytes, exec, sizeof(*exec))) ||
        (config->exporter_32 && ocelot::spans_overlap(arena, plan.decoder_arena_bytes, config->exporter_32, 32u)) ||
        (config->remote_commitment_32 && ocelot::spans_overlap(arena, plan.decoder_arena_bytes, config->remote_commitment_32, 32u))) {
        return OCELOT_INVALID_INPUT;
    }

    ocelot::KvResolvedConfig rcfg{};
    const ocelot::OcelotKernelTable* kt = nullptr;
    (void)ocelot::kv_validate_and_resolve(config, rcfg, &kt);

    ocelot_exec_t valid_exec{};
    const ocelot_status_t est = ocelot::kv_validate_exec(
        exec, plan.mt_worker_scratch_bytes, arena, plan.decoder_arena_bytes, valid_exec);
    if (est != OCELOT_OK) return est;

    ocelot::OcelotPrfCtx prf_loc{}, prf_val{}, prf_poly{};
    uint64_t a64 = 0ULL, afp = 0ULL;
    ocelot::kv_init_session_crypto(rcfg, prf_loc, prf_val, prf_poly, a64, afp);

    uint64_t lk0 = 0ULL, lk1 = 0ULL, pk0 = 0ULL, pk1 = 0ULL;
    if (!ocelot::ocelot_next_local_hash_salt(pk0, pk1, &prf_loc)) return OCELOT_BAD_STATE;
    if (rcfg.max_records > 0u && !ocelot::ocelot_next_local_hash_salt(lk0, lk1, &prf_loc)) {
        return OCELOT_BAD_STATE;
    }

    ocelot_kv_decoder_t* dec = static_cast<ocelot_kv_decoder_t*>(arena);
    memset(dec, 0, sizeof(*dec));
    ocelot::ArenaSlicer slicer{};
    slicer.init_arena(arena, arena_bytes);
    (void)ocelot::kv_slice_decoder_arena(rcfg, slicer, dec);

    dec->cfg                  = rcfg;
    dec->plan                 = plan;
    dec->kt                   = kt;
    dec->prf_loc              = prf_loc;
    dec->prf_val              = prf_val;
    dec->prf_poly             = prf_poly;
    dec->sched_id             = ocelot::kv_resolve_sched_id(rcfg.schedule);
    dec->alpha64              = a64;
    dec->alpha_fp61           = afp;
    dec->arena_base           = arena;
    dec->arena_capacity       = arena_bytes;
    dec->bound_exec           = valid_exec;
    dec->local_index.salt_k0  = lk0;
    dec->local_index.salt_k1  = lk1;
    dec->local_index.clear_entries();
    dec->peeled_index.salt_k0 = pk0;
    dec->peeled_index.salt_k1 = pk1;
    dec->peeled_index.clear_entries();

    const size_t bm_bytes = (static_cast<size_t>(rcfg.max_cells) + 7u) / 8u;
    memset(dec->diff_cells, 0, static_cast<size_t>(rcfg.max_cells) * rcfg.ram_cell_stride);
    memset(dec->rx_bitmap, 0, bm_bytes);
    memset(dec->in_q_bitmap, 0, bm_bytes);
    if (rcfg.max_records > 0u && dec->local_meta) {
        memset(dec->local_meta, 0, static_cast<size_t>(rcfg.max_records) * sizeof(ocelot::KvStoredRecMeta));
    }

    *decoder_out = dec;
    return OCELOT_OK;
}

ocelot_status_t ocelot_kv_decoder_create(
    const ocelot_kv_config_t *config,
    const ocelot_allocator_t *alloc,
    const ocelot_exec_t *exec,
    ocelot_kv_decoder_t **decoder_out)
{
    if (!config || !alloc || !alloc->alloc || !alloc->free || !decoder_out) return OCELOT_INVALID_INPUT;
    *decoder_out = nullptr;
    const uint32_t req_nt = (exec && exec->num_threads > 1u) ? exec->num_threads : 1u;
    ocelot_kv_plan_t plan{};
    const ocelot_status_t pst = ocelot_kv_plan(config, req_nt, &plan);
    if (pst != OCELOT_OK) return pst;

    const ocelot_allocator_t acopy = *alloc;
    void* mem = (acopy.alloc)(acopy.ctx, plan.decoder_arena_bytes, OCELOT_WORKSPACE_ALIGNMENT);
    if (!mem) return OCELOT_CAPACITY;

    ocelot_kv_decoder_t* dec = nullptr;
    const ocelot_status_t ist = ocelot_kv_decoder_init(config, mem, plan.decoder_arena_bytes, exec, &dec);
    if (ist != OCELOT_OK) {
        (acopy.free)(acopy.ctx, mem);
        return ist;
    }
    dec->owned_alloc = acopy;
    dec->owns_arena  = true;
    *decoder_out = dec;
    return OCELOT_OK;
}

void ocelot_kv_decoder_destroy(ocelot_kv_decoder_t *decoder) {
    if (!decoder) return;
    if (decoder->owns_arena && decoder->owned_alloc.free) {
        const ocelot_allocator_t acopy = decoder->owned_alloc;
        void* base = decoder->arena_base;
        decoder->owns_arena = false;
        (acopy.free)(acopy.ctx, base);
    }
}

ocelot_status_t ocelot_kv_decoder_reset(
    ocelot_kv_decoder_t *decoder,
    const ocelot_kv_config_t *config,
    const ocelot_exec_t *exec,
    uint32_t keep_records)
{
    if (!decoder || keep_records > 1u) return OCELOT_INVALID_INPUT;
    if (keep_records != 0u && decoder->cfg.max_records == 0u) return OCELOT_INVALID_INPUT;

    if ((config && ocelot::spans_overlap(decoder->arena_base, decoder->arena_capacity, config, sizeof(*config))) ||
        (config && config->exporter_32 && ocelot::spans_overlap(decoder->arena_base, decoder->arena_capacity, config->exporter_32, 32u)) ||
        (config && config->remote_commitment_32 && ocelot::spans_overlap(decoder->arena_base, decoder->arena_capacity, config->remote_commitment_32, 32u)) ||
        (exec && ocelot::spans_overlap(decoder->arena_base, decoder->arena_capacity, exec, sizeof(*exec)))) {
        return OCELOT_INVALID_INPUT;
    }
    uint8_t saved_exp[32] = {};
    uint8_t saved_com[32] = {};
    ocelot_kv_config_t synth{};
    if (config) {
        synth = *config;
        if (config->exporter_32) {
            memcpy(saved_exp, config->exporter_32, 32u);
            synth.exporter_32 = saved_exp;
        }
        if (config->remote_commitment_32) {
            memcpy(saved_com, config->remote_commitment_32, 32u);
            synth.remote_commitment_32 = saved_com;
        }
    } else {
        if (decoder->cfg.has_exporter) memcpy(saved_exp, decoder->cfg.exporter, 32u);
        if (decoder->cfg.has_remote_commit) memcpy(saved_com, decoder->cfg.remote_commit, 32u);
        synth.key_bytes            = static_cast<uint8_t>(decoder->cfg.key_bytes);
        synth.mode                 = static_cast<uint8_t>(decoder->cfg.mode);
        synth.value_kind           = static_cast<uint8_t>(decoder->cfg.value_kind);
        synth.schedule             = static_cast<uint8_t>(decoder->cfg.schedule);
        synth.prf                  = static_cast<uint8_t>(decoder->cfg.prf);
        synth.isa                  = static_cast<uint8_t>(decoder->cfg.isa);
        synth.value_slot_bytes     = static_cast<uint16_t>(decoder->cfg.value_slot_bytes);
        synth.flags                = static_cast<uint16_t>(decoder->cfg.flags);
        synth.max_records          = decoder->cfg.max_records;
        synth.max_cells            = decoder->cfg.max_cells;
        synth.max_diff             = decoder->cfg.max_diff;
        memcpy(synth.session_id, decoder->cfg.session_id, 16u);
        synth.exporter_32          = decoder->cfg.has_exporter ? saved_exp : nullptr;
        synth.remote_commitment_32 = decoder->cfg.has_remote_commit ? saved_com : nullptr;
    }
    const ocelot_kv_config_t* eff_cfg = &synth;

    ocelot_exec_t saved_exec{};
    const ocelot_exec_t* eff_exec = nullptr;
    if (exec) {
        saved_exec = *exec;
        eff_exec = &saved_exec;
    }
    const uint32_t req_nt = (eff_exec && eff_exec->num_threads > 1u) ? eff_exec->num_threads : 1u;
    ocelot_kv_plan_t plan{};
    const ocelot_status_t pst = ocelot_kv_plan(eff_cfg, req_nt, &plan);
    if (pst != OCELOT_OK) return pst;
    if (decoder->arena_capacity < plan.decoder_arena_bytes) return OCELOT_BUFFER_TOO_SMALL;

    if (keep_records == 0u) {
        const bool was_owned = decoder->owns_arena;
        const ocelot_allocator_t saved_alloc = decoder->owned_alloc;
        ocelot_kv_decoder_t* out_d = nullptr;
        const ocelot_status_t ist = ocelot_kv_decoder_init(
            eff_cfg, decoder->arena_base, decoder->arena_capacity, eff_exec, &out_d);
        if (ist != OCELOT_OK) return ist;
        out_d->owns_arena  = was_owned;
        out_d->owned_alloc = saved_alloc;
        return OCELOT_OK;
    }

    ocelot::KvResolvedConfig rcfg{};
    const ocelot::OcelotKernelTable* kt = nullptr;
    (void)ocelot::kv_validate_and_resolve(eff_cfg, rcfg, &kt);
    if (rcfg.key_bytes != decoder->cfg.key_bytes ||
        rcfg.mode != decoder->cfg.mode ||
        rcfg.value_kind != decoder->cfg.value_kind ||
        rcfg.value_slot_bytes != decoder->cfg.value_slot_bytes ||
        rcfg.max_records != decoder->cfg.max_records ||
        rcfg.max_cells != decoder->cfg.max_cells ||
        rcfg.max_diff != decoder->cfg.max_diff) {
        return OCELOT_INVALID_INPUT;
    }

    for (uint32_t idx = 0u; idx < decoder->local_index.num_used; ++idx) {
        if (decoder->local_meta[idx].active != 0u &&
            rcfg.mode == 0u && (decoder->local_meta[idx].meta32 >> 31u) != 0u) {
            return OCELOT_BAD_STATE;
        }
    }

    ocelot_exec_t valid_exec{};
    const ocelot_status_t est = ocelot::kv_validate_exec(
        eff_exec, plan.mt_worker_scratch_bytes, decoder->arena_base, plan.decoder_arena_bytes, valid_exec);
    if (est != OCELOT_OK) return est;

    ocelot::OcelotPrfCtx prf_loc{}, prf_val{}, prf_poly{};
    uint64_t a64 = 0ULL, afp = 0ULL;
    ocelot::kv_init_session_crypto(rcfg, prf_loc, prf_val, prf_poly, a64, afp);
    if (!decoder->peeled_index.reseed_and_clear(&prf_loc)) return OCELOT_BAD_STATE;

    decoder->cfg               = rcfg;
    decoder->plan              = plan;
    decoder->kt                = kt;
    decoder->prf_loc           = prf_loc;
    decoder->prf_val           = prf_val;
    decoder->prf_poly          = prf_poly;
    decoder->sched_id          = ocelot::kv_resolve_sched_id(rcfg.schedule);
    decoder->alpha64           = a64;
    decoder->alpha_fp61        = afp;
    decoder->bound_exec        = valid_exec;
    decoder->diff_vtc_lo       = 0ULL;
    decoder->diff_vtc_hi       = 0ULL;
    decoder->anchor_vtc_lo     = 0ULL;
    decoder->anchor_vtc_hi     = 0ULL;
    memset(decoder->diff_pinsketch_odd, 0, sizeof(decoder->diff_pinsketch_odd));
    memset(decoder->local_commit, 0, sizeof(decoder->local_commit));
    decoder->diff_val_used     = 0u;
    decoder->peeled_count      = 0u;
    decoder->rx_cell_count     = 0u;
    decoder->max_rx_cell_plus1 = 0u;
    decoder->q_head            = 0u;
    decoder->q_tail            = 0u;
    decoder->anchor_received   = false;
    decoder->frame_ingested    = false;
    decoder->reconciled        = false;
    decoder->corrupt           = false;
    decoder->capacity_exceeded = false;
    decoder->pinsketch_tried   = false;

    const size_t bm_bytes = (static_cast<size_t>(rcfg.max_cells) + 7u) / 8u;
    memset(decoder->diff_cells, 0, static_cast<size_t>(rcfg.max_cells) * rcfg.ram_cell_stride);
    memset(decoder->rx_bitmap, 0, bm_bytes);
    memset(decoder->in_q_bitmap, 0, bm_bytes);

    const uint32_t kb = rcfg.key_bytes;
    const uint32_t vsb = rcfg.value_slot_bytes;
    for (uint32_t idx = 0u; idx < decoder->local_index.num_used; ++idx) {
        ocelot::KvStoredRecMeta& lm = decoder->local_meta[idx];
        if (lm.active == 0u) continue;
        lm.peeled = 0u;
        const uint8_t* const kp = decoder->local_index.keys + static_cast<size_t>(idx) * kb;
        const uint8_t* const rp = (vsb > 0u) ? (decoder->local_repr + static_cast<size_t>(idx) * vsb) : nullptr;
        if (rcfg.mode == 0u) {
            const uint32_t vlen = lm.meta32 & 0x7FFFFFFFu;
            (void)ocelot::kv_encode_value_envelope(
                rcfg, kt, prf_val, prf_poly, kp, rp, vlen, lm.meta32,
                (vsb > 0u) ? (decoder->local_repr + static_cast<size_t>(idx) * vsb) : nullptr,
                lm.digest16, lm.weight, lm.vtc_lo, lm.vtc_hi);
        } else {
            uint32_t m0 = 0u;
            (void)ocelot::kv_encode_value_envelope(
                rcfg, kt, prf_val, prf_poly, kp, nullptr, 0u, m0, nullptr, lm.digest16, lm.weight, lm.vtc_lo, lm.vtc_hi);
        }
        const uint32_t wire_meta = (rcfg.wire_has_meta != 0u) ? lm.meta32 : 0u;
        ocelot::kv_apply_prepared_record(
            rcfg, kt, prf_loc, prf_val, decoder->sched_id, a64, afp,
            kp, wire_meta, rp, lm.digest16, lm.weight, lm.vtc_lo, lm.vtc_hi, -lm.multiplicity,
            decoder->diff_cells, decoder->diff_vtc_lo, decoder->diff_vtc_hi,
            decoder->diff_pinsketch_odd, nullptr);
        if (rcfg.has_remote_commit != 0u) {
            ocelot::kv_commit_accum_one(prf_val, kp, kb, lm.meta32, lm.digest16, lm.multiplicity, decoder->local_commit);
        }
    }
    return OCELOT_OK;
}

ocelot_status_t ocelot_kv_decoder_ingest_local_batch(
    ocelot_kv_decoder_t *decoder,
    const ocelot_kv_batch_t *batch)
{
    if (!decoder || !batch) return OCELOT_INVALID_INPUT;
    if (decoder->corrupt) return OCELOT_CORRUPT;
    if (decoder->frame_ingested || decoder->reconciled) return OCELOT_BAD_STATE;
    const ocelot_status_t bst = ocelot::kv_validate_batch_spans(
        decoder->cfg, batch, decoder->arena_base, decoder->plan.decoder_arena_bytes, decoder->bound_exec);
    if (bst != OCELOT_OK) return bst;
    if (batch->count == 0u) return OCELOT_OK;
    if (decoder->cfg.mode == 0u && decoder->cfg.max_records == 0u &&
        (decoder->cfg.value_slot_bytes > 0u || decoder->cfg.wire_has_meta != 0u)) {
        return OCELOT_INVALID_INPUT;
    }

    bool staged_contig = false;
    uint32_t staged_base = 0u;
    const ocelot_status_t pst = ocelot::kv_prevalidate_and_stage_batch(
        decoder->cfg, decoder->kt, decoder->prf_val, decoder->prf_poly, *batch,
        (decoder->cfg.max_records > 0u) ? &decoder->local_index : nullptr,
        decoder->local_meta, decoder->local_repr,
        (decoder->cfg.max_records > 0u && decoder->cfg.has_remote_commit != 0u) ? decoder->local_commit : nullptr,
        &staged_contig, &staged_base);
    if (pst != OCELOT_OK) return pst;
    const ocelot::KvStoredRecMeta* const smeta = staged_contig ? decoder->local_meta : nullptr;
    const uint8_t* const srepr = staged_contig ? decoder->local_repr : nullptr;

    const uint32_t nt = decoder->bound_exec.num_threads;
    const bool want_stateless_commit = (decoder->cfg.max_records == 0u && decoder->cfg.has_remote_commit != 0u);
    if (nt > 1u && decoder->bound_exec.thread_fn && batch->count >= 64u) {
        const uint32_t aux = nt - 1u;
        ocelot::ArenaSlicer ws{};
        ws.init_arena(decoder->bound_exec.scratch, decoder->bound_exec.scratch_bytes);
        ocelot::KvMtWorkerSlice* workers = static_cast<ocelot::KvMtWorkerSlice*>(
            ws.alloc(aux, sizeof(ocelot::KvMtWorkerSlice)));
        for (uint32_t w = 0u; w < aux && workers && !ws.overflow; ++w) {
            workers[w].cells = static_cast<uint8_t*>(
                ws.alloc(decoder->cfg.max_cells, decoder->cfg.ram_cell_stride));
            workers[w].bad_err = 0u;
            workers[w].completed = 0u;
        }
        if (workers && !ws.overflow) {
            ocelot::KvMtIngestCtx ctx{};
            ctx.cfg         = &decoder->cfg;
            ctx.kt          = decoder->kt;
            ctx.prf_loc     = &decoder->prf_loc;
            ctx.prf_val     = &decoder->prf_val;
            ctx.prf_poly    = &decoder->prf_poly;
            ctx.sched_id    = decoder->sched_id;
            ctx.alpha64     = decoder->alpha64;
            ctx.alpha_fp61  = decoder->alpha_fp61;
            ctx.batch       = batch;
            ctx.sign        = -1;
            ctx.staged_meta = smeta;
            ctx.staged_repr = srepr;
            ctx.staged_base = staged_base;
            ctx.w0_cells    = decoder->diff_cells;
            ctx.w0_vtc_lo   = decoder->diff_vtc_lo;
            ctx.w0_vtc_hi   = decoder->diff_vtc_hi;
            memcpy(ctx.w0_pin, decoder->diff_pinsketch_odd, sizeof(ctx.w0_pin));
            memset(ctx.w0_commit, 0, sizeof(ctx.w0_commit));
            ctx.want_commit = want_stateless_commit;
            ctx.workers     = workers;
            ctx.expected_nt = nt;

            decoder->bound_exec.thread_fn(
                decoder->bound_exec.pool_ctx, nt, &ocelot::kv_mt_ingest_worker_cb, &ctx);

            if (__atomic_load_n(&ctx.bad_cb, __ATOMIC_ACQUIRE) != 0u ||
                __atomic_load_n(&ctx.w0_done, __ATOMIC_ACQUIRE) != 2u) {
                decoder->corrupt = true;
                return OCELOT_BAD_STATE;
            }
            if (ctx.w0_err != 0u) {
                decoder->corrupt = true;
                return static_cast<ocelot_status_t>(ctx.w0_err);
            }
            for (uint32_t w = 0u; w < aux; ++w) {
                if (__atomic_load_n(&workers[w].completed, __ATOMIC_ACQUIRE) != 2u) {
                    decoder->corrupt = true;
                    return OCELOT_BAD_STATE;
                }
                if (workers[w].bad_err != 0u) {
                    decoder->corrupt = true;
                    return static_cast<ocelot_status_t>(workers[w].bad_err);
                }
            }

            decoder->diff_vtc_lo = ctx.w0_vtc_lo;
            decoder->diff_vtc_hi = ctx.w0_vtc_hi;
            memcpy(decoder->diff_pinsketch_odd, ctx.w0_pin, sizeof(decoder->diff_pinsketch_odd));
            if (want_stateless_commit) {
                ocelot::core_vtc128_accum(decoder->local_commit[0], decoder->local_commit[1], ctx.w0_commit[0], ctx.w0_commit[1], -1);
                ocelot::core_vtc128_accum(decoder->local_commit[2], decoder->local_commit[3], ctx.w0_commit[2], ctx.w0_commit[3], -1);
            }

            for (uint32_t w = 0u; w < aux; ++w) {
                const ocelot::KvMtWorkerSlice& s = workers[w];
                uint32_t c0 = 0u;
                while (c0 < decoder->cfg.max_cells) {
                    const uint32_t chunk = ((decoder->cfg.max_cells - c0) < 64u) ? (decoder->cfg.max_cells - c0) : 64u;
                    (void)decoder->kt->kv_cells_xor_purity_scan(
                        decoder->diff_cells + static_cast<size_t>(c0) * decoder->cfg.ram_cell_stride,
                        s.cells + static_cast<size_t>(c0) * decoder->cfg.ram_cell_stride,
                        chunk, decoder->cfg.ram_cell_stride, decoder->cfg.mode, +1);
                    c0 += chunk;
                }
                ocelot::core_vtc128_accum(decoder->diff_vtc_lo, decoder->diff_vtc_hi, s.vtc_lo, s.vtc_hi, +1);
                for (uint32_t j = 0u; j < 32u; ++j) decoder->diff_pinsketch_odd[j] ^= s.pinsketch_odd[j];
                if (want_stateless_commit) {
                    ocelot::core_vtc128_accum(decoder->local_commit[0], decoder->local_commit[1], s.commit_acc[0], s.commit_acc[1], -1);
                    ocelot::core_vtc128_accum(decoder->local_commit[2], decoder->local_commit[3], s.commit_acc[2], s.commit_acc[3], -1);
                }
            }
            return OCELOT_OK;
        }
    }

    uint64_t neg_commit[4] = {};
    const ocelot_status_t ast = ocelot::kv_accum_batch_range(
        decoder->cfg, decoder->kt, decoder->prf_loc, decoder->prf_val, decoder->prf_poly,
        decoder->sched_id, decoder->alpha64, decoder->alpha_fp61,
        *batch, 0u, batch->count, -1, decoder->diff_cells,
        decoder->diff_vtc_lo, decoder->diff_vtc_hi, decoder->diff_pinsketch_odd,
        want_stateless_commit ? neg_commit : nullptr,
        smeta, srepr, staged_base);
    if (ast == OCELOT_OK && want_stateless_commit) {
        ocelot::core_vtc128_accum(decoder->local_commit[0], decoder->local_commit[1], neg_commit[0], neg_commit[1], -1);
        ocelot::core_vtc128_accum(decoder->local_commit[2], decoder->local_commit[3], neg_commit[2], neg_commit[3], -1);
    }
    return ast;
}

ocelot_status_t ocelot_kv_decoder_ingest_frame(
    ocelot_kv_decoder_t *decoder,
    const void *frame,
    size_t frame_bytes)
{
    if (!decoder || !frame) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(frame, frame_bytes, decoder->arena_base, decoder->plan.decoder_arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    if (decoder->corrupt) return OCELOT_CORRUPT;
    if (decoder->capacity_exceeded) return OCELOT_CAPACITY;
    if (decoder->reconciled) return OCELOT_OK;

    ocelot_kv_wire_header_t hdr{};
    size_t hbytes = 0u;
    const ocelot_status_t hst = ocelot_kv_wire_header_decode(frame, frame_bytes, &hdr, &hbytes);
    if (hst != OCELOT_OK) return hst;

    if (hdr.key_bytes != decoder->cfg.key_bytes || hdr.mode_flags != decoder->cfg.wire_mode_flags) {
        return OCELOT_UNSUPPORTED_PROFILE;
    }
    if (hdr.magic == OCELOT_KV_WIRE_MAGIC_ANCHOR) {
        if (hdr.value_slot_bytes != decoder->cfg.value_slot_bytes) return OCELOT_UNSUPPORTED_PROFILE;
        if (memcmp(hdr.session_id, decoder->cfg.session_id, 16u) != 0) return OCELOT_SESSION_MISMATCH;
    } else {
        if (memcmp(hdr.session_id, decoder->cfg.session_id, 8u) != 0) return OCELOT_SESSION_MISMATCH;
    }
    if (static_cast<uint64_t>(hdr.cell_start) + static_cast<uint64_t>(hdr.cell_count) > static_cast<uint64_t>(decoder->cfg.max_cells)) {
        return OCELOT_INVALID_SIZE;
    }

    const uint32_t use_pin = ((decoder->cfg.flags & OCELOT_KV_FLAG_PINSKETCH_D32) != 0u) ? 1u : 0u;
    size_t expected_bytes = 0u;
    const ocelot_status_t fst = ocelot_kv_frame_bytes(
        &decoder->plan, use_pin, hdr.cell_start, hdr.cell_count, &expected_bytes);
    if (fst != OCELOT_OK) return fst;
    if (frame_bytes < expected_bytes) return OCELOT_INVALID_SIZE;
    if (frame_bytes > expected_bytes) return OCELOT_INVALID_SIZE;

    const uint8_t* p = static_cast<const uint8_t*>(frame) + hbytes;
    uint64_t rx_pin[32] = {};
    uint64_t rx_vlo = 0ULL, rx_vhi = 0ULL;
    if (hdr.magic == OCELOT_KV_WIRE_MAGIC_ANCHOR) {
        rx_vlo = ocelot::core_load_le64(hdr.vtc_sum128 + 0u);
        rx_vhi = ocelot::core_load_le64(hdr.vtc_sum128 + 8u);
        if (decoder->anchor_received &&
            (rx_vlo != decoder->anchor_vtc_lo || rx_vhi != decoder->anchor_vtc_hi)) {
            decoder->corrupt = true;
            return OCELOT_CORRUPT;
        }
        if (use_pin != 0u) {
            for (uint32_t j = 0u; j < 32u; ++j) rx_pin[j] = ocelot::core_load_le64(p + j * 8u);
            p += 256u;
        }
    }

    const size_t wcb = decoder->cfg.wire_cell_bytes;
    if (decoder->cfg.mode != 0u) {
        for (uint32_t i = 0u; i < hdr.cell_count; ++i) {
            if (!ocelot::kv_unpack_wire_cell_to_ram(decoder->cfg, p + i * wcb, decoder->unpack_tile_cells)) {
                decoder->corrupt = true;
                return OCELOT_CORRUPT;
            }
        }
    }

    decoder->frame_ingested = true;
    if (hdr.magic == OCELOT_KV_WIRE_MAGIC_ANCHOR && !decoder->anchor_received) {
        decoder->anchor_received = true;
        decoder->anchor_vtc_lo   = rx_vlo;
        decoder->anchor_vtc_hi   = rx_vhi;
        ocelot::core_vtc128_accum(decoder->diff_vtc_lo, decoder->diff_vtc_hi, rx_vlo, rx_vhi, +1);
        if (use_pin != 0u) {
            for (uint32_t j = 0u; j < 32u; ++j) decoder->diff_pinsketch_odd[j] ^= rx_pin[j];
            decoder->pinsketch_tried = false;
        }
    }

    const uint32_t stride = decoder->cfg.ram_cell_stride;
    const uint32_t kb = decoder->cfg.key_bytes;
    const uint32_t vsb = decoder->cfg.value_slot_bytes;

    for (uint32_t i = 0u; i < hdr.cell_count; ++i) {
        const uint32_t cidx = hdr.cell_start + i;
        if (ocelot::kv_bm_get(decoder->rx_bitmap, cidx)) continue;

        uint8_t* const tile_cell = decoder->unpack_tile_cells;
        (void)ocelot::kv_unpack_wire_cell_to_ram(decoder->cfg, p + i * wcb, tile_cell);

        for (uint32_t pidx = 0u; pidx < decoder->peeled_count; ++pidx) {
            const ocelot_kv_diff_entry_t& e = decoder->diff_entries[pidx];
            const uint8_t* const kp = decoder->diff_key_arena + e.key_offset;
            uint64_t plo = 0ULL, phi = 0ULL, wx0 = 0ULL, dv0 = 0ULL, dv1 = 0ULL;
            uint32_t dtag = 0u;
            decoder->kt->prf_eval_batch(&decoder->prf_loc, kp, 1u, &plo, &phi, &dtag, &wx0, &dv0, &dv1, 1);
            if (!ocelot::ocelot_item_hits_cell(plo, phi, cidx, decoder->sched_id)) continue;

            ocelot::OcelotKvCellRamHdr* const th = reinterpret_cast<ocelot::OcelotKvCellRamHdr*>(tile_cell);
            if (decoder->cfg.mode == 0u) {
                uint32_t d_meta = 0u;
                uint64_t d_s0 = 0ULL;
                alignas(64) uint8_t d_repr[OCELOT_KV_MAX_INLINE_BYTES] = {};
                if (e.op == OCELOT_KV_OP_DELETE) {
                    if (e.local_index != UINT32_MAX && decoder->local_meta != nullptr) {
                        const ocelot::KvStoredRecMeta& lm = decoder->local_meta[e.local_index];
                        d_meta = (decoder->cfg.wire_has_meta != 0u) ? lm.meta32 : 0u;
                        d_s0 = lm.weight;
                        if (vsb > 0u) memcpy(d_repr, decoder->local_repr + static_cast<size_t>(e.local_index) * vsb, vsb);
                    } else {
                        uint32_t m0 = 0u;
                        uint8_t d16[16];
                        uint64_t vlo = 0ULL, vhi = 0ULL;
                        (void)ocelot::kv_encode_value_envelope(
                            decoder->cfg, decoder->kt, decoder->prf_val, decoder->prf_poly,
                            kp, nullptr, 0u, m0, nullptr, d16, d_s0, vlo, vhi);
                        d_meta = 0u;
                    }
                } else {
                    const uint32_t ov = (e.op == OCELOT_KV_OP_INSERT_OVERSIZE || e.op == OCELOT_KV_OP_MUTATE_OVERSIZE) ? 1u : 0u;
                    const uint32_t m_a = (ov << 31u) | e.value_bytes;
                    alignas(64) uint8_t r_a[OCELOT_KV_MAX_INLINE_BYTES] = {};
                    if (ov != 0u) memcpy(r_a, e.remote_digest128, 16u);
                    else if (e.value_bytes > 0u) memcpy(r_a, decoder->diff_val_arena + e.value_offset, e.value_bytes);
                    uint8_t d16[16];
                    uint64_t w_a = 0ULL, va0 = 0ULL, va1 = 0ULL;
                    (void)ocelot::kv_verify_and_derive_from_repr(
                        decoder->cfg, decoder->prf_val, kp, m_a, r_a, d16, va0, va1,
                        decoder->kt, &decoder->prf_poly, &w_a);
                    if (e.op == OCELOT_KV_OP_INSERT || e.op == OCELOT_KV_OP_INSERT_OVERSIZE) {
                        d_meta = (decoder->cfg.wire_has_meta != 0u) ? m_a : 0u;
                        d_s0 = w_a;
                        if (vsb > 0u) memcpy(d_repr, r_a, vsb);
                    } else {
                        const ocelot::KvStoredRecMeta& lm = decoder->local_meta[e.local_index];
                        d_meta = (decoder->cfg.wire_has_meta != 0u) ? (m_a ^ lm.meta32) : 0u;
                        d_s0 = w_a ^ lm.weight;
                        const uint8_t* const lr = (vsb > 0u) ? (decoder->local_repr + static_cast<size_t>(e.local_index) * vsb) : nullptr;
                        for (uint32_t b = 0u; b < vsb; ++b) d_repr[b] = static_cast<uint8_t>(r_a[b] ^ lr[b]);
                    }
                }
                uint64_t klimbs[4];
                ocelot::kv_unpack_key_map_limbs(kp, kb, klimbs);
                uint64_t d_s1 = 0ULL, d_s2 = 0ULL, d_up[4] = {};
                decoder->kt->kv_moments_batch(
                    &d_s0, klimbs, decoder->cfg.map_limbs, decoder->alpha64, 1u,
                    &d_s1, &d_s2, (decoder->cfg.map_limbs > 1u) ? d_up : nullptr);
                th->count = ocelot::kv_i32_wrap_sub(th->count, e.delta_multiplicity);
                th->meta32 ^= d_meta;
                th->s0 ^= d_s0;
                th->s1 ^= d_s1;
                th->s2 ^= d_s2;
                for (uint32_t u = 0u; u < decoder->cfg.upper_wire_limbs; ++u) th->upper[u] ^= d_up[u];
                const uint32_t wvb = decoder->cfg.wire_val_bytes;
                for (uint32_t b = 0u; b < wvb; ++b) tile_cell[64u + b] ^= d_repr[8u + b];
            } else {
                uint32_t m0 = 0u;
                uint8_t d16[16];
                uint64_t wt = 0ULL, vlo = 0ULL, vhi = 0ULL;
                (void)ocelot::kv_encode_value_envelope(
                    decoder->cfg, decoder->kt, decoder->prf_val, decoder->prf_poly,
                    kp, nullptr, 0u, m0, nullptr, d16, wt, vlo, vhi);
                uint64_t klimbs[5];
                ocelot::kv_unpack_key_fp61_limbs(kp, kb, klimbs);
                const uint64_t d_s0 = ocelot::kv_fp61_mul(ocelot::kv_fp61_from_i64(e.delta_multiplicity), wt);
                uint64_t tau = klimbs[0], ap = decoder->alpha_fp61;
                for (uint32_t l = 1u; l < decoder->cfg.fp61_limbs; ++l) {
                    th->upper[l - 1u] = ocelot::kv_fp61_sub(th->upper[l - 1u], ocelot::kv_fp61_mul(d_s0, klimbs[l]));
                    tau = ocelot::kv_fp61_add(tau, ocelot::kv_fp61_mul(ap, klimbs[l]));
                    ap = ocelot::kv_fp61_mul(ap, decoder->alpha_fp61);
                }
                const uint64_t d_s1 = ocelot::kv_fp61_mul(d_s0, tau);
                const uint64_t d_s2 = ocelot::kv_fp61_mul(d_s1, tau);
                th->count = ocelot::kv_i32_wrap_sub(th->count, e.delta_multiplicity);
                th->s0 = ocelot::kv_fp61_sub(th->s0, d_s0);
                th->s1 = ocelot::kv_fp61_sub(th->s1, d_s1);
                th->s2 = ocelot::kv_fp61_sub(th->s2, d_s2);
            }
        }

        ocelot::kv_bm_set(decoder->rx_bitmap, cidx);
        ++decoder->rx_cell_count;
        if (cidx + 1u > decoder->max_rx_cell_plus1) decoder->max_rx_cell_plus1 = cidx + 1u;

        uint8_t* const dst_cell = decoder->diff_cells + static_cast<size_t>(cidx) * stride;
        const uint64_t pmask = decoder->kt->kv_cells_xor_purity_scan(
            dst_cell, tile_cell, 1u, stride, decoder->cfg.mode, +1);
        if (pmask != 0ULL) {
            ocelot::kv_enqueue_cell(decoder, cidx);
        }
    }
    return OCELOT_OK;
}

ocelot_status_t ocelot_kv_decoder_poll(
    ocelot_kv_decoder_t *decoder,
    uint32_t work_budget,
    ocelot_progress_t *progress_out)
{
    if (!decoder || !progress_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(decoder->arena_base, decoder->plan.decoder_arena_bytes, progress_out, sizeof(*progress_out))) {
        return OCELOT_INVALID_INPUT;
    }
    memset(progress_out, 0, sizeof(*progress_out));
    if (decoder->corrupt) return OCELOT_CORRUPT;
    if (decoder->capacity_exceeded) return OCELOT_CAPACITY;

    auto fill_progress = [&](ocelot_progress_kind_t kind) noexcept {
        progress_out->kind = kind;
        if (kind == OCELOT_PROGRESS_VERIFIED) {
            uint32_t rem_cnt = 0u, loc_cnt = 0u;
            for (uint32_t i = 0u; i < decoder->peeled_count; ++i) {
                const ocelot_kv_diff_entry_t& e = decoder->diff_entries[i];
                if (decoder->cfg.mode == 0u) {
                    if (e.op == static_cast<uint8_t>(OCELOT_KV_OP_DELETE)) {
                        ++loc_cnt;
                    } else if (e.op == static_cast<uint8_t>(OCELOT_KV_OP_MUTATE) ||
                               e.op == static_cast<uint8_t>(OCELOT_KV_OP_MUTATE_OVERSIZE)) {
                        ++rem_cnt;
                        ++loc_cnt;
                    } else {
                        ++rem_cnt;
                    }
                } else {
                    if (e.delta_multiplicity > 0) ++rem_cnt;
                    else if (e.delta_multiplicity < 0) ++loc_cnt;
                }
            }
            progress_out->remote_count = rem_cnt;
            progress_out->local_count  = loc_cnt;
        } else {
            progress_out->remote_count = 0u;
            progress_out->local_count  = 0u;
        }
    };

    if (decoder->reconciled) {
        fill_progress(OCELOT_PROGRESS_VERIFIED);
        return OCELOT_OK;
    }

    auto has_pin_pending = [&]() noexcept -> bool {
        return ((decoder->cfg.flags & OCELOT_KV_FLAG_PINSKETCH_D32) != 0u &&
                decoder->anchor_received && !decoder->pinsketch_tried);
    };

    if (!has_pin_pending()) {
        const ocelot_status_t vst0 = ocelot::kv_try_verify_and_commit(decoder);
        if (vst0 == OCELOT_OK) {
            fill_progress(OCELOT_PROGRESS_VERIFIED);
            return OCELOT_OK;
        }
        if (vst0 == OCELOT_CORRUPT) return OCELOT_CORRUPT;
    }

    if (work_budget == 0u) {
        const bool has_work = (decoder->q_head != decoder->q_tail) || has_pin_pending();
        fill_progress(has_work ? OCELOT_PROGRESS_MORE_WORK : OCELOT_PROGRESS_NEED_INPUT);
        return OCELOT_OK;
    }

    const uint32_t qcap = decoder->cfg.max_cells + 1u;
    uint32_t steps = 0u;
    auto drain_peel_queue = [&]() noexcept -> ocelot_status_t {
        while (decoder->q_head != decoder->q_tail && steps < work_budget) {
            const uint32_t c = decoder->peel_queue[decoder->q_head];
            decoder->q_head = (decoder->q_head + 1u == qcap) ? 0u : (decoder->q_head + 1u);
            ocelot::kv_bm_clr(decoder->in_q_bitmap, c);
            ++steps;

            const ocelot_status_t pst = ocelot::kv_try_peel_cell(decoder, c);
            if (pst == OCELOT_CAPACITY || pst == OCELOT_CORRUPT) return pst;
        }
        return OCELOT_OK;
    };

    for (;;) {
        const ocelot_status_t dst = drain_peel_queue();
        if (dst != OCELOT_OK) return dst;

        if (decoder->q_head != decoder->q_tail) {
            fill_progress(OCELOT_PROGRESS_MORE_WORK);
            return OCELOT_OK;
        }

        if (!has_pin_pending()) break;
        if (steps >= work_budget) {
            fill_progress(OCELOT_PROGRESS_MORE_WORK);
            return OCELOT_OK;
        }
        ++steps;
        const ocelot_status_t p0_st = ocelot::kv_try_pinsketch_closure(decoder);
        if (p0_st == OCELOT_OK) {
            fill_progress(OCELOT_PROGRESS_VERIFIED);
            return OCELOT_OK;
        }
        if (p0_st == OCELOT_CAPACITY || p0_st == OCELOT_CORRUPT) return p0_st;
        if (decoder->q_head == decoder->q_tail) break;
    }

    const ocelot_status_t vst = ocelot::kv_try_verify_and_commit(decoder);
    if (vst == OCELOT_OK) {
        fill_progress(OCELOT_PROGRESS_VERIFIED);
        return OCELOT_OK;
    }
    if (vst == OCELOT_CORRUPT) return OCELOT_CORRUPT;

    if (decoder->anchor_received && decoder->rx_cell_count >= decoder->cfg.max_cells) {
        return OCELOT_EXHAUSTED;
    }
    fill_progress(OCELOT_PROGRESS_NEED_INPUT);
    return OCELOT_OK;
}

ocelot_status_t ocelot_kv_decoder_diff_view(
    const ocelot_kv_decoder_t *decoder,
    ocelot_kv_diff_view_t *view_out)
{
    if (!decoder || !view_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(view_out, sizeof(*view_out), decoder->arena_base, decoder->plan.decoder_arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    if (decoder->corrupt) return OCELOT_CORRUPT;
    if (decoder->capacity_exceeded) return OCELOT_CAPACITY;
    if (!decoder->reconciled) return OCELOT_NEED_MORE;

    ocelot_kv_diff_view_t v{};
    v.entries           = (decoder->peeled_count > 0u) ? decoder->diff_entries : nullptr;
    v.count             = decoder->peeled_count;
    v.key_arena         = (decoder->peeled_count > 0u) ? decoder->diff_key_arena : nullptr;
    v.key_stride        = decoder->cfg.key_bytes;
    v.value_arena       = (decoder->diff_val_used > 0u) ? decoder->diff_val_arena : nullptr;
    v.value_arena_bytes = decoder->diff_val_used;
    *view_out = v;
    return OCELOT_OK;
}

} // extern "C"

#if defined(OCELOT_SWIFTPM) && defined(__clang__)
#  if defined(__aarch64__) || defined(_M_ARM64) || defined(__x86_64__) || defined(_M_X64)
#    pragma clang attribute pop
#  endif
#endif

OCELOT_SWIFTPM_BASELINE_END
