/*
 * Ocelot v2.0 (`OCELOT_2.0`) 4/8/16 KiB SQLite & B-Tree Page Delta-Sync Engine (`ocelot_page_*`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Strictly zero floating-point, zero SIMD headers, zero STL containers, zero heap allocations,
 * zero external dependencies (`libsqlite3` is never linked into `libocelot`), and `.su <= 4 KiB`.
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

static constexpr uint32_t kPageMaxThreads      = 64u;
static constexpr uint32_t kPageMaxInlineSparse = 28u;
static constexpr int32_t  kPageSlotEmpty       = -1;

/* Patch entry opcodes inside `OCPD` wire payload */
static constexpr uint8_t kPatchOpDelete   = 1u;
static constexpr uint8_t kPatchOpSparse   = 2u;
static constexpr uint8_t kPatchOpFull     = 3u;
static constexpr uint8_t kPatchOpZeroPage = 4u;
static constexpr uint8_t kPatchOpSyndrome = 5u;

/* Primitive Reed-Solomon GF(2^8) polynomial 0x11D: x^8 + x^4 + x^3 + x^2 + 1 (generator alpha = 0x02) */
struct PageGf256Tables {
    uint8_t exp_tbl[512];
    uint8_t log_tbl[256];
};

static constexpr PageGf256Tables make_page_gf256_tables() noexcept {
    PageGf256Tables t{};
    uint32_t x = 1u;
    for (uint32_t i = 0u; i < 255u; ++i) {
        t.exp_tbl[i] = static_cast<uint8_t>(x);
        t.exp_tbl[i + 255u] = static_cast<uint8_t>(x);
        t.log_tbl[x] = static_cast<uint8_t>(i);
        x <<= 1u;
        if ((x & 0x100u) != 0u) x ^= 0x11Du;
    }
    t.exp_tbl[510] = 1u;
    t.exp_tbl[511] = 0u;
    t.log_tbl[0] = 0u;
    return t;
}

static constexpr PageGf256Tables kPageGf256 = make_page_gf256_tables();

static inline uint8_t page_gf256_mul(uint8_t a, uint8_t b) noexcept {
    if (a == 0u || b == 0u) return 0u;
    return kPageGf256.exp_tbl[static_cast<uint32_t>(kPageGf256.log_tbl[a]) +
                              static_cast<uint32_t>(kPageGf256.log_tbl[b])];
}

static inline uint8_t page_gf256_inv(uint8_t a) noexcept {
    if (a == 0u) return 0u;
    return kPageGf256.exp_tbl[255u - static_cast<uint32_t>(kPageGf256.log_tbl[a])];
}

static inline uint8_t page_gf256_alpha_pow(uint32_t exp_mod255) noexcept {
    return kPageGf256.exp_tbl[exp_mod255 % 255u];
}

static inline uint32_t page_popcount64(uint64_t x) noexcept {
    x = x - ((x >> 1u) & 0x5555555555555555ULL);
    x = (x & 0x3333333333333333ULL) + ((x >> 2u) & 0x3333333333333333ULL);
    return static_cast<uint32_t>((((x + (x >> 4u)) & 0x0F0F0F0F0F0F0F0FULL) * 0x0101010101010101ULL) >> 56u);
}

static inline void page_sipround(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
    ocelot_sipround(v0, v1, v2, v3);
}

static inline int32_t page_i32_wrap_add(int32_t a, int32_t b) noexcept {
    return static_cast<int32_t>(static_cast<uint32_t>(a) + static_cast<uint32_t>(b));
}

static inline int32_t page_i32_wrap_sub(int32_t a, int32_t b) noexcept {
    return static_cast<int32_t>(static_cast<uint32_t>(a) - static_cast<uint32_t>(b));
}

static inline int32_t page_i32_wrap_neg(int32_t a) noexcept {
    return static_cast<int32_t>(0u - static_cast<uint32_t>(a));
}

static inline void page_mem_xor(uint8_t* dst, const uint8_t* src, size_t n) noexcept {
    size_t off = 0u;
    while (off + 8u <= n) {
        core_store_le64(dst + off, core_load_le64(dst + off) ^ core_load_le64(src + off));
        off += 8u;
    }
    while (off < n) {
        dst[off] ^= src[off];
        ++off;
    }
}

static inline void page_mem_xor_to(uint8_t* dst, const uint8_t* a, const uint8_t* b, size_t n) noexcept {
    size_t off = 0u;
    while (off + 8u <= n) {
        core_store_le64(dst + off, core_load_le64(a + off) ^ core_load_le64(b + off));
        off += 8u;
    }
    while (off < n) {
        dst[off] = static_cast<uint8_t>(a[off] ^ b[off]);
        ++off;
    }
}

static inline bool page_mem_is_zero(const uint8_t* src, size_t n) noexcept {
    size_t off = 0u;
    uint64_t acc = 0ULL;
    while (off + 8u <= n) {
        acc |= core_load_le64(src + off);
        off += 8u;
    }
    while (off < n) {
        acc |= src[off];
        ++off;
    }
    return acc == 0ULL;
}

static OCELOT_NOINLINE void page_siphash24_128(
    uint64_t k0,
    uint64_t k1,
    uint32_t domain_tag,
    uint32_t page_no,
    const uint8_t* data,
    size_t len,
    uint64_t& out_lo,
    uint64_t& out_hi) noexcept
{
    uint64_t v0 = k0 ^ 0x736f6d6570736575ULL;
    uint64_t v1 = k1 ^ (0x646f72616e646f6dULL ^ 0xeeULL);
    uint64_t v2 = k0 ^ 0x6c7967656e657261ULL;
    uint64_t v3 = k1 ^ 0x7465646279746573ULL;

    const uint64_t hdr = (static_cast<uint64_t>(domain_tag) << 32u) | static_cast<uint64_t>(page_no);
    v3 ^= hdr;
    page_sipround(v0, v1, v2, v3);
    page_sipround(v0, v1, v2, v3);
    v0 ^= hdr;

    size_t off = 0u;
    while (off + 8u <= len) {
        const uint64_t m = core_load_le64(data + off);
        v3 ^= m;
        page_sipround(v0, v1, v2, v3);
        page_sipround(v0, v1, v2, v3);
        v0 ^= m;
        off += 8u;
    }
    uint64_t b = static_cast<uint64_t>(len & 0xFFu) << 56u;
    for (size_t rem = off; rem < len; ++rem) {
        b |= static_cast<uint64_t>(data[rem]) << (8u * (rem - off));
    }
    v3 ^= b;
    page_sipround(v0, v1, v2, v3);
    page_sipround(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xeeULL;
    for (unsigned r = 0u; r < 4u; ++r) page_sipround(v0, v1, v2, v3);
    out_lo = v0 ^ v1 ^ v2 ^ v3;

    v1 ^= 0xddULL;
    for (unsigned r = 0u; r < 4u; ++r) page_sipround(v0, v1, v2, v3);
    out_hi = v0 ^ v1 ^ v2 ^ v3;
}

struct PageResolvedConfig {
    uint32_t page_bytes;        /* 4096, 8192, or 16384 */
    uint32_t subblock_bytes;    /* 64, 128, or 256 */
    uint32_t mode;              /* 0 = PATCH_1RTT, 1 = ONEWAY_0RTT */
    uint32_t correct_t;         /* 1..2 in 1RTT, 1..8 in 0RTT */
    uint32_t syndrome_rows;     /* 2 * correct_t */
    uint32_t schedule;
    uint32_t prf;
    uint32_t isa;
    uint32_t flags;
    uint32_t max_pages;
    uint32_t max_dirty_pages;
    uint32_t max_cells;
    uint32_t repr_bytes;        /* 112 (or 16 digest-only) in 1RTT; 16 + 2*t*B_s in 0RTT */
    uint32_t wire_cell_bytes;   /* 28 + repr_bytes */
    uint32_t ram_cell_stride;   /* 64 + align64(repr_bytes) */
    uint8_t  wire_mode_flags;
    uint8_t  has_exporter;
    uint8_t  session_id[16];
    uint8_t  exporter[32];
};

static uint32_t page_sched_to_internal(uint32_t pub_sched) noexcept {
    switch (pub_sched) {
        case OCELOT_SCHED_BETA_120: return kSchedBeta120;
        case OCELOT_SCHED_BETA_162: return kSchedBeta162;
        case OCELOT_SCHED_HARMONIC: return kSchedHarmonic;
        default:                    return kSchedBeta150;
    }
}

static OCELOT_NOINLINE ocelot_status_t page_validate_and_resolve(
    const ocelot_page_config_t* pub,
    PageResolvedConfig& out,
    const OcelotKernelTable** out_kt) noexcept
{
    if (!pub) return OCELOT_INVALID_INPUT;
    if (pub->reserved_u32 != 0u) return OCELOT_RESERVED_NONZERO;

    bool sid_nz = false;
    for (uint32_t i = 0u; i < 16u; ++i) {
        if (pub->session_id[i] != 0u) sid_nz = true;
    }
    if (!sid_nz) return OCELOT_INVALID_INPUT;

    const uint32_t pb = (pub->page_bytes == 0u) ? 4096u : static_cast<uint32_t>(pub->page_bytes);
    if (pb != 4096u && pb != 8192u && pb != 16384u) return OCELOT_INVALID_SIZE;

    if (pub->mode > static_cast<uint8_t>(OCELOT_PAGE_MODE_ONEWAY_0RTT)) return OCELOT_UNSUPPORTED_PROFILE;
    if (pub->schedule > static_cast<uint8_t>(OCELOT_SCHED_HARMONIC)) return OCELOT_UNSUPPORTED_PROFILE;
    if (pub->prf > static_cast<uint8_t>(OCELOT_PRF_SIPHASH24)) return OCELOT_UNSUPPORTED_FLAGS;

    const uint32_t valid_flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION | OCELOT_PAGE_FLAG_DIGEST_ONLY;
    if ((pub->flags & ~valid_flags) != 0u) return OCELOT_UNSUPPORTED_FLAGS;
    if ((pub->flags & OCELOT_PAGE_FLAG_DIGEST_ONLY) != 0u &&
        pub->mode != static_cast<uint8_t>(OCELOT_PAGE_MODE_PATCH_1RTT)) {
        return OCELOT_UNSUPPORTED_FLAGS;
    }

    uint32_t ct = pub->subpage_correct_t;
    if (pub->mode == static_cast<uint8_t>(OCELOT_PAGE_MODE_PATCH_1RTT)) {
        if (ct == 0u) ct = 1u;
        if (ct != 1u && ct != 2u) return OCELOT_INVALID_SIZE;
    } else {
        if (ct == 0u) ct = 4u;
        if (ct != 1u && ct != 2u && ct != 4u && ct != 8u) return OCELOT_INVALID_SIZE;
    }

    if (pub->max_dirty_pages == 0u || pub->max_dirty_pages > OCELOT_PAGE_MAX_DIRTY_PAGES) {
        return OCELOT_INVALID_SIZE;
    }
    if (pub->exporter_32 == nullptr && (pub->flags & OCELOT_PAGE_FLAG_PUBLIC_SESSION) == 0u) {
        return OCELOT_INVALID_INPUT;
    }
    const uint32_t mp = (pub->max_pages == 0u) ? pub->max_dirty_pages : pub->max_pages;
    if (mp > kMaxProvisionedCells) return OCELOT_INVALID_SIZE;

    uint32_t mc = pub->max_cells;
    if (mc == 0u) {
        const uint64_t auto_c = (static_cast<uint64_t>(pub->max_dirty_pages) * 27ULL + 19ULL) / 20ULL + 64ULL;
        mc = (auto_c > kMaxProvisionedCells) ? kMaxProvisionedCells : static_cast<uint32_t>(auto_c);
        if (mc < 16u) mc = 16u;
    }
    if (mc == 0u || mc > kMaxProvisionedCells) return OCELOT_INVALID_SIZE;

    if (!is_valid_isa_raw(pub->isa)) return OCELOT_UNSUPPORTED_ISA;
    ocelot_status_t isa_st = OCELOT_OK;
    const OcelotKernelTable* kt = ocelot_resolve_kernels(static_cast<ocelot_isa_t>(pub->isa), &isa_st);
    if (!kt) return isa_st;

    const uint32_t sb = pb >> 6u;
    const uint32_t srows = 2u * ct;
    uint32_t rbytes = 0u;
    if (pub->mode == static_cast<uint8_t>(OCELOT_PAGE_MODE_PATCH_1RTT)) {
        rbytes = ((pub->flags & OCELOT_PAGE_FLAG_DIGEST_ONLY) != 0u) ? 16u : (16u + OCELOT_PAGE_TAGS_BYTES);
    } else {
        rbytes = 16u + srows * sb;
    }

    memset(&out, 0, sizeof(out));
    out.page_bytes      = pb;
    out.subblock_bytes  = sb;
    out.mode            = pub->mode;
    out.correct_t       = ct;
    out.syndrome_rows   = srows;
    out.schedule        = pub->schedule;
    out.prf             = pub->prf;
    out.isa             = pub->isa;
    out.flags           = pub->flags;
    out.max_pages       = mp;
    out.max_dirty_pages = pub->max_dirty_pages;
    out.max_cells       = mc;
    out.repr_bytes      = rbytes;
    out.wire_cell_bytes = 28u + rbytes;
    out.ram_cell_stride = 64u + ((rbytes + 63u) & ~63u);

    uint8_t mf = static_cast<uint8_t>(out.mode & 1u);
    if ((out.flags & OCELOT_PAGE_FLAG_DIGEST_ONLY) != 0u) mf |= 0x02u;
    if (out.prf == static_cast<uint32_t>(OCELOT_PRF_AES128_MMO)) mf |= 0x04u;
    mf |= static_cast<uint8_t>((out.schedule & 3u) << 4u);
    out.wire_mode_flags = mf;

    memcpy(out.session_id, pub->session_id, 16u);
    if (pub->exporter_32 != nullptr) {
        out.has_exporter = 1u;
        memcpy(out.exporter, pub->exporter_32, 32u);
    }
    if (out_kt) *out_kt = kt;
    return OCELOT_OK;
}

static inline bool page_add_checked(size_t a, size_t b, size_t& out) noexcept {
    if (b > SIZE_MAX - a) return false;
    out = a + b;
    return true;
}

/* Open-addressed uint32 page_no hash index */
struct PageHashIndex {
    int32_t*  slots;
    uint32_t* keys;
    size_t    cap_mask;
    uint64_t  salt_k0;
    uint64_t  salt_k1;
    uint32_t  active_count;

    static bool compute_cap(uint32_t max_items, size_t& out_cap) noexcept {
        if (max_items == 0u) {
            out_cap = 0u;
            return true;
        }
        size_t need = 0u;
        if (!ArenaSlicer::mul_checked(static_cast<size_t>(max_items), 2u, need)) return false;
        if (!page_add_checked(need, 16u, need)) return false;
        size_t cap = 64u;
        while (cap < need) {
            if (cap > (SIZE_MAX >> 1u)) return false;
            cap <<= 1u;
        }
        out_cap = cap;
        return true;
    }

    void reset_empty() noexcept {
        if (slots && cap_mask > 0u) {
            const size_t n = cap_mask + 1u;
            for (size_t i = 0u; i < n; ++i) slots[i] = kPageSlotEmpty;
        }
        active_count = 0u;
    }

    uint64_t hash_page(uint32_t page_no) const noexcept {
        uint64_t x = static_cast<uint64_t>(page_no) ^ salt_k0;
        x = (x ^ (x >> 30u)) * ((0xBF58476D1CE4E5B9ULL ^ salt_k1) | 1ULL);
        x = (x ^ (x >> 27u)) * 0x94D049BB133111EBULL;
        return x ^ (x >> 31u);
    }

    int32_t find_slot(uint32_t page_no, size_t* out_ins = nullptr) const noexcept {
        if (!slots || cap_mask == 0u) return -1;
        size_t pos = static_cast<size_t>(hash_page(page_no)) & cap_mask;
        const size_t cap = cap_mask + 1u;
        for (size_t step = 0u; step < cap; ++step) {
            const int32_t s = slots[pos];
            if (s == kPageSlotEmpty) {
                if (out_ins) *out_ins = pos;
                return -1;
            }
            if (s >= 0 && keys[static_cast<uint32_t>(s)] == page_no) {
                if (out_ins) *out_ins = pos;
                return s;
            }
            pos = (pos + 1u) & cap_mask;
        }
        return -1;
    }
};

struct PageStoredMeta {
    uint64_t weight;
    uint64_t vtc_lo;
    uint64_t vtc_hi;
    uint8_t  active;
    uint8_t  peeled;
    uint16_t pad16;
};

struct PagePeeledItem {
    uint32_t page_no;
    uint32_t local_idx; /* UINT32_MAX if absent locally */
    int32_t  delta_cnt; /* +1 sender-only, -1 receiver-only, 0 mutated */
    uint32_t repr_idx;  /* index into peeled_repr_arena */
};

static inline void page_derive_weight_and_vtc(
    const OcelotPrfCtx& prf_val,
    uint32_t page_no,
    const uint8_t* repr,
    uint32_t repr_bytes,
    uint64_t& out_weight,
    uint64_t& out_vtc_lo,
    uint64_t& out_vtc_hi) noexcept
{
    uint64_t w0 = 0ULL, w1 = 0ULL;
    page_siphash24_128(prf_val.sip_mix_k0, prf_val.sip_mix_k1, 0x50475754u, page_no, repr, repr_bytes, w0, w1);
    out_weight = (w0 != 0ULL) ? w0 : 1ULL;
    page_siphash24_128(prf_val.sip_vtc_k0, prf_val.sip_vtc_k1, 0x50475654u, page_no, repr, repr_bytes, out_vtc_lo, out_vtc_hi);
}

static inline void page_unpack_tags12(const uint8_t tags96[96], uint16_t out_tags[64]) noexcept {
    for (uint32_t p = 0u; p < 32u; ++p) {
        const uint32_t v = static_cast<uint32_t>(tags96[3u * p + 0u]) |
                           (static_cast<uint32_t>(tags96[3u * p + 1u]) << 8u) |
                           (static_cast<uint32_t>(tags96[3u * p + 2u]) << 16u);
        out_tags[2u * p + 0u] = static_cast<uint16_t>(v & 0x0FFFu);
        out_tags[2u * p + 1u] = static_cast<uint16_t>((v >> 12u) & 0x0FFFu);
    }
}

/*
 * Exact deterministic GF(256) (0x11D, alpha=0x02) sub-page Berlekamp-Massey + Chien + Vandermonde
 * + SIMD `kt->page_cauchy0x11d_apply_64b` solver across `sub_bytes` (64, 128, or 256 B) sub-blocks!
 *
 * `scratch_sub` must hold at least `(max_t + 2) * sub_bytes` bytes (allocated in workspace, 0 stack bloat!).
 */
static OCELOT_NOINLINE bool page_solve_subblocks_0x11d(
    const OcelotKernelTable* kt,
    const uint8_t* delta_synd,
    uint32_t synd_rows,
    uint32_t sub_bytes,
    uint8_t* scratch_sub,
    uint64_t& out_dirty_mask,
    uint8_t** out_delta_ptrs) noexcept
{
    out_dirty_mask = 0ULL;
    const uint32_t max_t = synd_rows >> 1u;
    if (max_t == 0u || max_t > 8u || (synd_rows & 1u) != 0u) return false;

    const size_t total_synd_bytes = static_cast<size_t>(synd_rows) * sub_bytes;
    if (page_mem_is_zero(delta_synd, total_synd_bytes)) return true;

    uint64_t union_mask = 0ULL;
    for (uint32_t b = 0u; b < sub_bytes; ++b) {
        uint8_t S[16];
        bool col_nz = false;
        for (uint32_t r = 0u; r < synd_rows; ++r) {
            S[r] = delta_synd[static_cast<size_t>(r) * sub_bytes + b];
            if (S[r] != 0u) col_nz = true;
        }
        if (!col_nz) continue;

        uint8_t C[17] = {};
        uint8_t B[17] = {};
        C[0] = 1u;
        B[0] = 1u;
        uint32_t L = 0u;
        uint32_t m = 1u;
        uint8_t b_prev = 1u;

        for (uint32_t n = 0u; n < synd_rows; ++n) {
            uint8_t d = S[n];
            for (uint32_t i = 1u; i <= L; ++i) {
                d ^= page_gf256_mul(C[i], S[n - i]);
            }
            if (d == 0u) {
                ++m;
            } else {
                uint8_t T[17];
                memcpy(T, C, sizeof(C));
                const uint8_t coef = page_gf256_mul(d, page_gf256_inv(b_prev));
                for (uint32_t i = 0u; i + m < 17u; ++i) {
                    if (B[i] != 0u) C[i + m] ^= page_gf256_mul(coef, B[i]);
                }
                if (2u * L <= n) {
                    L = n + 1u - L;
                    memcpy(B, T, sizeof(B));
                    b_prev = d;
                    m = 1u;
                } else {
                    ++m;
                }
            }
        }
        if (L == 0u || L > max_t) return false;

        /* Chien search over valid sub-block positions j in [0, 63]: z = alpha^{-j} = alpha^{(255 - j) % 255} */
        uint32_t roots_found = 0u;
        uint64_t col_mask = 0ULL;
        for (uint32_t j = 0u; j < 64u; ++j) {
            const uint32_t z_exp = (j == 0u) ? 0u : (255u - j);
            uint8_t acc = 1u;
            uint32_t p_exp = 0u;
            for (uint32_t i = 1u; i <= L; ++i) {
                p_exp += z_exp;
                if (p_exp >= 255u) p_exp -= 255u;
                if (C[i] != 0u) {
                    acc ^= page_gf256_mul(C[i], kPageGf256.exp_tbl[p_exp]);
                }
            }
            if (acc == 0u) {
                col_mask |= (1ULL << j);
                ++roots_found;
            }
        }
        if (roots_found != L) return false;
        union_mask |= col_mask;
        if (page_popcount64(union_mask) > max_t) return false;
    }

    const uint32_t u = page_popcount64(union_mask);
    if (u == 0u || u > max_t) return false;

    uint32_t locs[8];
    uint64_t tmp_m = union_mask;
    for (uint32_t k = 0u; k < u; ++k) {
        const uint32_t j = sync_ctz64(tmp_m);
        locs[k] = j;
        tmp_m &= (tmp_m - 1ULL);
    }

    /* Invert u x u generalized Vandermonde matrix M_{r, k} = alpha^{(r + 1) * locs[k]} over GF(256) 0x11D */
    uint8_t aug[8][16] = {};
    for (uint32_t r = 0u; r < u; ++r) {
        for (uint32_t k = 0u; k < u; ++k) {
            aug[r][k] = page_gf256_alpha_pow((r + 1u) * locs[k]);
        }
        aug[r][u + r] = 1u;
    }
    for (uint32_t col = 0u; col < u; ++col) {
        uint32_t piv = col;
        while (piv < u && aug[piv][col] == 0u) ++piv;
        if (piv >= u) return false;
        if (piv != col) {
            for (uint32_t c = 0u; c < 2u * u; ++c) {
                const uint8_t sw = aug[col][c];
                aug[col][c] = aug[piv][c];
                aug[piv][c] = sw;
            }
        }
        const uint8_t inv_p = page_gf256_inv(aug[col][col]);
        for (uint32_t c = 0u; c < 2u * u; ++c) {
            aug[col][c] = page_gf256_mul(aug[col][c], inv_p);
        }
        for (uint32_t r = 0u; r < u; ++r) {
            if (r == col || aug[r][col] == 0u) continue;
            const uint8_t f = aug[r][col];
            for (uint32_t c = 0u; c < 2u * u; ++c) {
                aug[r][c] ^= page_gf256_mul(f, aug[col][c]);
            }
        }
    }

    const uint8_t* synd_ptrs[8];
    for (uint32_t r = 0u; r < u; ++r) {
        synd_ptrs[r] = delta_synd + static_cast<size_t>(r) * sub_bytes;
    }

    for (uint32_t k = 0u; k < u; ++k) {
        uint8_t* const d_dst = scratch_sub + static_cast<size_t>(k) * sub_bytes;
        memset(d_dst, 0, sub_bytes);
        uint8_t inv_row[8];
        for (uint32_t r = 0u; r < u; ++r) inv_row[r] = aug[k][u + r];
        kt->page_cauchy0x11d_apply_64b(d_dst, synd_ptrs, inv_row, u, sub_bytes);
        out_delta_ptrs[k] = d_dst;
    }

    /* Verify remaining parity rows r = u .. synd_rows - 1 via SIMD `page_cauchy0x11d_apply_64b` */
    uint8_t* const chk_buf = scratch_sub + static_cast<size_t>(u) * sub_bytes;
    const uint8_t* c_delta_ptrs[8];
    for (uint32_t k = 0u; k < u; ++k) c_delta_ptrs[k] = out_delta_ptrs[k];
    for (uint32_t r = u; r < synd_rows; ++r) {
        memset(chk_buf, 0, sub_bytes);
        uint8_t fwd_row[8];
        for (uint32_t k = 0u; k < u; ++k) {
            fwd_row[k] = page_gf256_alpha_pow((r + 1u) * locs[k]);
        }
        kt->page_cauchy0x11d_apply_64b(chk_buf, c_delta_ptrs, fwd_row, u, sub_bytes);
        if (memcmp(chk_buf, delta_synd + static_cast<size_t>(r) * sub_bytes, sub_bytes) != 0) {
            return false;
        }
    }

    out_dirty_mask = union_mask;
    return true;
}

} // namespace
} // namespace ocelot

struct ocelot_page_sync_t {
    ocelot::PageResolvedConfig       cfg;
    ocelot_page_plan_t               plan;
    const ocelot::OcelotKernelTable* kt;
    ocelot::OcelotPrfCtx             prf_loc;
    ocelot::OcelotPrfCtx             prf_val;
    ocelot::OcelotPrfCtx             prf_content;
    uint32_t                         sched_id;

    void*                            arena_base;
    size_t                           arena_capacity;
    bool                             owns_arena;
    ocelot_allocator_t               owned_alloc;
    ocelot_exec_t                    bound_exec;

    /* Ingested local/source page state */
    ocelot::PageHashIndex            local_index;
    uint32_t*                        local_page_nos;
    ocelot::PageStoredMeta*          local_meta;
    uint8_t*                         local_repr;
    uint32_t                         local_used;

    uint8_t*                         enc_cells;
    uint64_t                         local_vtc_lo;
    uint64_t                         local_vtc_hi;

    /* Peeling / Sketch decoder state */
    uint8_t*                         diff_cells;
    uint64_t*                        rx_bitmap;
    uint64_t*                        in_queue_bm;
    uint32_t*                        work_queue;
    uint32_t                         wq_head;
    uint32_t                         wq_tail;
    uint32_t                         wq_cap;
    uint32_t                         rx_cell_count;
    uint32_t                         max_rx_cell_plus1;
    bool                             sketch_started;
    bool                             anchor_received;
    bool                             sketch_corrupt;
    bool                             sketch_capacity;
    bool                             sketch_verified;
    uint64_t                         diff_vtc_lo;
    uint64_t                         diff_vtc_hi;

    ocelot::PageHashIndex            peeled_index;
    uint32_t*                        peeled_page_nos;
    ocelot::PagePeeledItem*          peeled_items;
    uint8_t*                         peeled_repr_arena;
    uint32_t                         peeled_count;

    /* Result / healed-page staging arena & scratch pages (`0` stack bloat!) */
    ocelot_page_action_t*            actions;
    ocelot_page_action_t*            needs_fetch_actions;
    uint8_t*                         healed_arena;
    size_t                           healed_arena_cap;
    size_t                           action_count;
    size_t                           healed_count;
    size_t                           deleted_count;
    size_t                           needs_fetch_count;

    uint8_t*                         scratch_page0;   /* [page_bytes] */
    uint8_t*                         scratch_page1;   /* [page_bytes] */
    uint8_t*                         scratch_sub_buf; /* [16 * subblock_bytes] */
    uint8_t*                         scratch_repr0;   /* [ram_cell_stride] */
    uint8_t*                         scratch_repr1;   /* [ram_cell_stride] */
};

namespace ocelot {
namespace {

static inline void page_bm_set(uint64_t* bm, uint32_t idx) noexcept {
    bm[idx >> 6u] |= (1ULL << (idx & 63u));
}

static inline void page_bm_clr(uint64_t* bm, uint32_t idx) noexcept {
    bm[idx >> 6u] &= ~(1ULL << (idx & 63u));
}

static inline bool page_bm_get(const uint64_t* bm, uint32_t idx) noexcept {
    return ((bm[idx >> 6u] >> (idx & 63u)) & 1ULL) != 0ULL;
}

static bool page_layout_workspace(
    const PageResolvedConfig& cfg,
    ArenaSlicer& s,
    ocelot_page_sync_t* out_obj) noexcept
{
    auto* hdr = static_cast<ocelot_page_sync_t*>(s.alloc(1u, sizeof(ocelot_page_sync_t)));

    size_t loc_hash_cap = 0u;
    if (!PageHashIndex::compute_cap(cfg.max_pages, loc_hash_cap)) s.overflow = true;
    int32_t*  lslots = (loc_hash_cap > 0u) ? static_cast<int32_t*>(s.alloc(loc_hash_cap, sizeof(int32_t))) : nullptr;
    uint32_t* lpnos  = (cfg.max_pages > 0u) ? static_cast<uint32_t*>(s.alloc(cfg.max_pages, sizeof(uint32_t))) : nullptr;
    auto*     lmeta  = (cfg.max_pages > 0u) ? static_cast<PageStoredMeta*>(s.alloc(cfg.max_pages, sizeof(PageStoredMeta))) : nullptr;
    uint8_t*  lrepr  = (cfg.max_pages > 0u) ? static_cast<uint8_t*>(s.alloc(cfg.max_pages, cfg.repr_bytes)) : nullptr;

    uint8_t* ecells = static_cast<uint8_t*>(s.alloc(cfg.max_cells, cfg.ram_cell_stride));
    uint8_t* dcells = static_cast<uint8_t*>(s.alloc(cfg.max_cells, cfg.ram_cell_stride));

    const size_t bm_words = (static_cast<size_t>(cfg.max_cells) + 63u) >> 6u;
    uint64_t* rxbm = static_cast<uint64_t*>(s.alloc(bm_words, sizeof(uint64_t)));
    uint64_t* iqbm = static_cast<uint64_t*>(s.alloc(bm_words, sizeof(uint64_t)));
    const uint32_t wq_cap = cfg.max_cells + 1u;
    uint32_t* wq = static_cast<uint32_t*>(s.alloc(wq_cap, sizeof(uint32_t)));

    size_t peel_hash_cap = 0u;
    if (!PageHashIndex::compute_cap(cfg.max_dirty_pages, peel_hash_cap)) s.overflow = true;
    int32_t*  pslots = static_cast<int32_t*>(s.alloc(peel_hash_cap, sizeof(int32_t)));
    uint32_t* ppnos  = static_cast<uint32_t*>(s.alloc(cfg.max_dirty_pages, sizeof(uint32_t)));
    auto*     pitems = static_cast<PagePeeledItem*>(s.alloc(cfg.max_dirty_pages, sizeof(PagePeeledItem)));
    uint8_t*  prepr  = static_cast<uint8_t*>(s.alloc(cfg.max_dirty_pages, cfg.repr_bytes));

    auto* acts  = static_cast<ocelot_page_action_t*>(s.alloc(cfg.max_dirty_pages, sizeof(ocelot_page_action_t)));
    auto* nacts = static_cast<ocelot_page_action_t*>(s.alloc(cfg.max_dirty_pages, sizeof(ocelot_page_action_t)));
    uint8_t* harena = static_cast<uint8_t*>(s.alloc(cfg.max_dirty_pages, cfg.page_bytes));

    uint8_t* sp0  = static_cast<uint8_t*>(s.alloc(1u, cfg.page_bytes));
    uint8_t* sp1  = static_cast<uint8_t*>(s.alloc(1u, cfg.page_bytes));
    uint8_t* ssub = static_cast<uint8_t*>(s.alloc(18u, cfg.subblock_bytes));
    uint8_t* sr0  = static_cast<uint8_t*>(s.alloc(1u, cfg.ram_cell_stride));
    uint8_t* sr1  = static_cast<uint8_t*>(s.alloc(1u, cfg.ram_cell_stride));

    if (s.overflow) return false;
    if (out_obj) {
        out_obj->local_index.slots    = lslots;
        out_obj->local_index.keys     = lpnos;
        out_obj->local_index.cap_mask = (loc_hash_cap > 0u) ? (loc_hash_cap - 1u) : 0u;
        out_obj->local_page_nos       = lpnos;
        out_obj->local_meta           = lmeta;
        out_obj->local_repr           = lrepr;
        out_obj->enc_cells            = ecells;
        out_obj->diff_cells           = dcells;
        out_obj->rx_bitmap            = rxbm;
        out_obj->in_queue_bm          = iqbm;
        out_obj->work_queue           = wq;
        out_obj->wq_cap               = wq_cap;
        out_obj->peeled_index.slots    = pslots;
        out_obj->peeled_index.keys     = ppnos;
        out_obj->peeled_index.cap_mask = peel_hash_cap - 1u;
        out_obj->peeled_page_nos      = ppnos;
        out_obj->peeled_items         = pitems;
        out_obj->peeled_repr_arena    = prepr;
        out_obj->actions              = acts;
        out_obj->needs_fetch_actions  = nacts;
        out_obj->healed_arena         = harena;
        out_obj->healed_arena_cap     = static_cast<size_t>(cfg.max_dirty_pages) * cfg.page_bytes;
        out_obj->scratch_page0        = sp0;
        out_obj->scratch_page1        = sp1;
        out_obj->scratch_sub_buf      = ssub;
        out_obj->scratch_repr0        = sr0;
        out_obj->scratch_repr1        = sr1;
    }
    (void)hdr;
    return true;
}

static void page_init_crypto(
    const PageResolvedConfig& cfg,
    OcelotPrfCtx& prf_loc,
    OcelotPrfCtx& prf_val,
    OcelotPrfCtx& prf_content) noexcept
{
    const uint32_t internal_prf = (cfg.prf == static_cast<uint32_t>(OCELOT_PRF_AES128_MMO)) ? 1u : 0u;
    ocelot_prf_ctx_init(
        &prf_loc, cfg.session_id,
        cfg.has_exporter ? cfg.exporter : nullptr,
        cfg.has_exporter ? 32u : 0u,
        internal_prf, 4u);

    uint8_t val_sid[16];
    for (uint32_t i = 0u; i < 16u; ++i) val_sid[i] = static_cast<uint8_t>(cfg.session_id[i] ^ 0x9Du);
    ocelot_prf_ctx_init(
        &prf_val, val_sid,
        cfg.has_exporter ? cfg.exporter : nullptr,
        cfg.has_exporter ? 32u : 0u,
        internal_prf, 4u);

    /* Session-invariant content representation PRF (keyed on exporter + PRF mode) so `keep_pages=1`
     * retains valid `local_repr` digests/tags/syndromes across per-round `session_id` rotation. */
    static constexpr uint8_t kPageContentSid[16] = {
        'O', 'C', 'E', 'L', 'O', 'T', '_', 'P', 'G', '_', 'R', 'E', 'P', 'R', '2', '0'
    };
    ocelot_prf_ctx_init(
        &prf_content, kPageContentSid,
        cfg.has_exporter ? cfg.exporter : nullptr,
        cfg.has_exporter ? 32u : 0u,
        internal_prf, 4u);
}

static ocelot_status_t page_validate_exec(
    const ocelot_exec_t* exec,
    size_t per_worker_bytes,
    const void* ws,
    size_t ws_bytes,
    ocelot_exec_t& out_exec) noexcept
{
    memset(&out_exec, 0, sizeof(out_exec));
    if (!exec || exec->num_threads <= 1u) {
        out_exec.num_threads = 1u;
        return OCELOT_OK;
    }
    if (exec->num_threads > kPageMaxThreads || !exec->thread_fn) return OCELOT_INVALID_INPUT;
    const uint32_t aux = exec->num_threads - 1u;
    size_t need = 0u;
    if (!ArenaSlicer::mul_checked(static_cast<size_t>(aux), per_worker_bytes, need)) return OCELOT_INVALID_SIZE;
    if (!exec->scratch || exec->scratch_bytes < need) return OCELOT_BUFFER_TOO_SMALL;
    if ((reinterpret_cast<uintptr_t>(exec->scratch) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) != 0u) {
        return OCELOT_UNALIGNED_ARENA;
    }
    if (ws && spans_overlap(ws, ws_bytes, exec->scratch, exec->scratch_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    out_exec = *exec;
    return OCELOT_OK;
}

static void page_accum_cell_walk(
    const ocelot_page_sync_t* sync,
    uint8_t* cells_base,
    uint32_t page_no,
    uint64_t weight,
    const uint8_t* repr,
    int32_t sign) noexcept
{
    uint8_t k4[4];
    core_store_le32(k4, page_no);
    uint64_t plo = 0ULL, phi = 0ULL, wx0 = 0ULL, dv0 = 0ULL, dv1 = 0ULL;
    uint32_t dtag = 0u;
    sync->kt->prf_eval_batch(&sync->prf_loc, k4, 1u, &plo, &phi, &dtag, &wx0, &dv0, &dv1, 1);

    const uint64_t k_limb = static_cast<uint64_t>(page_no);
    uint64_t s1 = 0ULL, s2 = 0ULL;
    sync->kt->kv_moments_batch(&weight, &k_limb, 1u, 1ULL, 1u, &s1, &s2, nullptr);

    uint64_t st = plo;
    const uint64_t inc = phi;
    uint32_t c = 0u;
    const uint32_t mc = sync->cfg.max_cells;
    const uint32_t stride = sync->cfg.ram_cell_stride;
    const uint32_t rb = sync->cfg.repr_bytes;

    while (c < mc) {
        uint8_t* const cp = cells_base + static_cast<size_t>(c) * stride;
        auto* const h = reinterpret_cast<OcelotKvCellRamHdr*>(cp);
        h->count = page_i32_wrap_add(h->count, sign);
        h->s0 ^= weight;
        h->s1 ^= s1;
        h->s2 ^= s2;
        page_mem_xor(cp + 64u, repr, rb);

        uint64_t rnd = 0ULL;
        sync->kt->splitmix64_step_batch(&st, &inc, &rnd, 1u);
        c = ocelot_next_cell(c, rnd, sync->sched_id);
    }
}

static void page_compute_repr(
    const ocelot_page_sync_t* sync,
    uint32_t page_no,
    const uint8_t* page_data,
    uint8_t* out_repr) noexcept
{
    memset(out_repr, 0, sync->cfg.repr_bytes);
    if (sync->cfg.mode == static_cast<uint32_t>(OCELOT_PAGE_MODE_PATCH_1RTT)) {
        uint8_t* const tags_dst = ((sync->cfg.flags & OCELOT_PAGE_FLAG_DIGEST_ONLY) != 0u) ? nullptr : (out_repr + 16u);
        sync->kt->page_digest_tags_syndromes(
            &sync->prf_content, page_no, page_data, sync->cfg.page_bytes,
            0u, out_repr, tags_dst, nullptr);
    } else {
        sync->kt->page_digest_tags_syndromes(
            &sync->prf_content, page_no, page_data, sync->cfg.page_bytes,
            sync->cfg.syndrome_rows, out_repr, nullptr, out_repr + 16u);
    }
}

static void page_reset_sketch_decoder(ocelot_page_sync_t* sync) noexcept {
    const size_t bm_words = (static_cast<size_t>(sync->cfg.max_cells) + 63u) >> 6u;
    memset(sync->rx_bitmap, 0, bm_words * sizeof(uint64_t));
    memset(sync->in_queue_bm, 0, bm_words * sizeof(uint64_t));
    sync->wq_head = 0u;
    sync->wq_tail = 0u;
    sync->rx_cell_count = 0u;
    sync->max_rx_cell_plus1 = 0u;
    sync->sketch_started = false;
    sync->anchor_received = false;
    sync->sketch_corrupt = false;
    sync->sketch_capacity = false;
    sync->sketch_verified = false;
    sync->diff_vtc_lo = sync->local_vtc_lo;
    sync->diff_vtc_hi = sync->local_vtc_hi;
    sync->peeled_index.reset_empty();
    sync->peeled_count = 0u;
    for (uint32_t i = 0u; i < sync->local_used; ++i) {
        sync->local_meta[i].peeled = 0u;
    }
}

static inline void page_wq_push(ocelot_page_sync_t* sync, uint32_t c) noexcept {
    if (!page_bm_get(sync->in_queue_bm, c)) {
        page_bm_set(sync->in_queue_bm, c);
        sync->work_queue[sync->wq_tail] = c;
        sync->wq_tail = (sync->wq_tail + 1u == sync->wq_cap) ? 0u : (sync->wq_tail + 1u);
    }
}

static inline bool page_cell_is_zero(const ocelot_page_sync_t* sync, const uint8_t* cp) noexcept {
    const auto* const h = reinterpret_cast<const OcelotKvCellRamHdr*>(cp);
    if (h->count != 0 || h->s0 != 0ULL || h->s1 != 0ULL || h->s2 != 0ULL) return false;
    return page_mem_is_zero(cp + 64u, sync->cfg.repr_bytes);
}

static OCELOT_NOINLINE ocelot_status_t page_ingest_sketch_frame(
    ocelot_page_sync_t* sync,
    const uint8_t* frame,
    size_t frame_bytes) noexcept
{
    if (!frame || frame_bytes < 20u) return OCELOT_CORRUPT;
    const uint32_t magic = core_load_le32(frame);
    if (magic != OCELOT_PAGE_WIRE_MAGIC_SKETCH) return OCELOT_CORRUPT;

    const uint8_t v_maj = frame[4];
    uint32_t cell_start = 0u;
    uint32_t cell_count = 0u;
    size_t hdr_bytes = 0u;

    if (v_maj == OCELOT_PAGE_WIRE_MAJOR) {
        if (frame_bytes < 48u) return OCELOT_CORRUPT;
        if (frame[5] != OCELOT_PAGE_WIRE_MINOR) return OCELOT_UNSUPPORTED_VERSION;
        if (frame[6] != sync->cfg.wire_mode_flags || frame[7] != sync->cfg.correct_t) {
            return OCELOT_UNSUPPORTED_PROFILE;
        }
        const uint16_t wire_pb = static_cast<uint16_t>(frame[8] | (static_cast<uint16_t>(frame[9]) << 8u));
        const uint16_t wire_rsv = static_cast<uint16_t>(frame[10] | (static_cast<uint16_t>(frame[11]) << 8u));
        if (wire_rsv != 0u) return OCELOT_RESERVED_NONZERO;
        if (wire_pb != sync->cfg.page_bytes) return OCELOT_UNSUPPORTED_PROFILE;
        cell_start = 0u;
        cell_count = core_load_le32(frame + 12u);
        if (memcmp(frame + 16u, sync->cfg.session_id, 16u) != 0) return OCELOT_SESSION_MISMATCH;
        hdr_bytes = 48u;
    } else if (v_maj == 0x21u) {
        if (frame[5] != sync->cfg.wire_mode_flags || frame[6] != sync->cfg.correct_t ||
            static_cast<uint32_t>(frame[7]) * 1024u != sync->cfg.page_bytes) {
            return OCELOT_UNSUPPORTED_PROFILE;
        }
        cell_start = core_load_le32(frame + 8u);
        cell_count = core_load_le32(frame + 12u);
        if (cell_start == 0u) return OCELOT_CORRUPT;
        if (memcmp(frame + 16u, sync->cfg.session_id, 4u) != 0) return OCELOT_SESSION_MISMATCH;
        hdr_bytes = 20u;
    } else {
        return OCELOT_UNSUPPORTED_VERSION;
    }

    if (cell_count == 0u ||
        static_cast<uint64_t>(cell_start) + static_cast<uint64_t>(cell_count) > static_cast<uint64_t>(sync->cfg.max_cells)) {
        return OCELOT_INVALID_SIZE;
    }
    const size_t expected_bytes = hdr_bytes + static_cast<size_t>(cell_count) * sync->cfg.wire_cell_bytes;
    if (frame_bytes != expected_bytes) return OCELOT_CORRUPT;

    if (!sync->sketch_started) {
        page_reset_sketch_decoder(sync);
        sync->sketch_started = true;
    }
    if (sync->sketch_corrupt) return OCELOT_CORRUPT;
    if (sync->sketch_capacity) return OCELOT_CAPACITY;
    if (sync->sketch_verified) return OCELOT_OK;

    if (hdr_bytes == 48u && !sync->anchor_received) {
        const uint64_t r_lo = core_load_le64(frame + 32u);
        const uint64_t r_hi = core_load_le64(frame + 40u);
        core_vtc128_accum(sync->diff_vtc_lo, sync->diff_vtc_hi, r_lo, r_hi, -1);
        sync->anchor_received = true;
    }

    const uint32_t stride = sync->cfg.ram_cell_stride;
    const uint32_t wcb    = sync->cfg.wire_cell_bytes;
    const uint32_t rb     = sync->cfg.repr_bytes;
    const uint8_t* p      = frame + hdr_bytes;

    for (uint32_t i = 0u; i < cell_count; ++i) {
        const uint32_t cidx = cell_start + i;
        const uint8_t* const wp = p + static_cast<size_t>(i) * wcb;
        if (page_bm_get(sync->rx_bitmap, cidx)) continue;

        /* Start from negated local encoder cell: count = -local.count, XOR fields = local */
        uint8_t* const dst_cp = sync->diff_cells + static_cast<size_t>(cidx) * stride;
        const uint8_t* const loc_cp = sync->enc_cells + static_cast<size_t>(cidx) * stride;
        memcpy(dst_cp, loc_cp, stride);
        auto* const dh = reinterpret_cast<OcelotKvCellRamHdr*>(dst_cp);
        dh->count = page_i32_wrap_neg(dh->count);

        /* Add wire cell */
        uint8_t* const tmp_cp = sync->scratch_repr0;
        memset(tmp_cp, 0, stride);
        auto* const th = reinterpret_cast<OcelotKvCellRamHdr*>(tmp_cp);
        th->count = static_cast<int32_t>(core_load_le32(wp + 0u));
        th->s0    = core_load_le64(wp + 4u);
        th->s1    = core_load_le64(wp + 12u);
        th->s2    = core_load_le64(wp + 20u);
        memcpy(tmp_cp + 64u, wp + 28u, rb);

        const uint64_t pmask = sync->kt->kv_cells_xor_purity_scan(dst_cp, tmp_cp, 1u, stride, 0u, +1);
        bool is_pure = ((pmask & 1ULL) != 0ULL);

        /* Subtract any already-peeled items that hit `cidx` */
        if (sync->peeled_count > 0u) {
            bool touched = false;
            for (uint32_t pidx = 0u; pidx < sync->peeled_count; ++pidx) {
                const PagePeeledItem& pi = sync->peeled_items[pidx];
                uint8_t k4[4];
                core_store_le32(k4, pi.page_no);
                uint64_t plo = 0ULL, phi = 0ULL, wx0 = 0ULL, dv0 = 0ULL, dv1 = 0ULL;
                uint32_t dtag = 0u;
                sync->kt->prf_eval_batch(&sync->prf_loc, k4, 1u, &plo, &phi, &dtag, &wx0, &dv0, &dv1, 1);
                if (!ocelot_item_hits_cell(plo, phi, cidx, sync->sched_id)) continue;

                const uint8_t* const rem_r = sync->peeled_repr_arena + static_cast<size_t>(pi.repr_idx) * rb;
                uint64_t d_w = 0ULL, v0 = 0ULL, v1 = 0ULL;
                uint8_t* const d_r = sync->scratch_repr1;
                if (pi.delta_cnt == -1) {
                    const PageStoredMeta& lm = sync->local_meta[pi.local_idx];
                    d_w = lm.weight;
                    memcpy(d_r, sync->local_repr + static_cast<size_t>(pi.local_idx) * rb, rb);
                } else if (pi.delta_cnt == +1) {
                    page_derive_weight_and_vtc(sync->prf_val, pi.page_no, rem_r, rb, d_w, v0, v1);
                    memcpy(d_r, rem_r, rb);
                } else {
                    const PageStoredMeta& lm = sync->local_meta[pi.local_idx];
                    uint64_t w_a = 0ULL;
                    page_derive_weight_and_vtc(sync->prf_val, pi.page_no, rem_r, rb, w_a, v0, v1);
                    d_w = w_a ^ lm.weight;
                    const uint8_t* const lr = sync->local_repr + static_cast<size_t>(pi.local_idx) * rb;
                    page_mem_xor_to(d_r, rem_r, lr, rb);
                }
                const uint64_t kl = static_cast<uint64_t>(pi.page_no);
                uint64_t ds1 = 0ULL, ds2 = 0ULL;
                sync->kt->kv_moments_batch(&d_w, &kl, 1u, 1ULL, 1u, &ds1, &ds2, nullptr);
                dh->count = page_i32_wrap_sub(dh->count, pi.delta_cnt);
                dh->s0 ^= d_w;
                dh->s1 ^= ds1;
                dh->s2 ^= ds2;
                page_mem_xor(dst_cp + 64u, d_r, rb);
                touched = true;
            }
            if (touched) {
                is_pure = ((sync->kt->kv_cells_xor_purity_scan(dst_cp, nullptr, 1u, stride, 0u, 0) & 1ULL) != 0ULL);
            }
        }

        page_bm_set(sync->rx_bitmap, cidx);
        ++sync->rx_cell_count;
        if (cidx + 1u > sync->max_rx_cell_plus1) sync->max_rx_cell_plus1 = cidx + 1u;

        if (is_pure) {
            page_wq_push(sync, cidx);
        }
    }
    return OCELOT_OK;
}

static OCELOT_NOINLINE ocelot_status_t page_peel_and_verify(ocelot_page_sync_t* sync) noexcept {
    if (sync->sketch_corrupt) return OCELOT_CORRUPT;
    if (sync->sketch_capacity) return OCELOT_CAPACITY;
    if (sync->sketch_verified) return OCELOT_OK;
    if (!sync->sketch_started || sync->rx_cell_count == 0u) return OCELOT_NEED_MORE;

    const uint32_t stride = sync->cfg.ram_cell_stride;
    const uint32_t rb     = sync->cfg.repr_bytes;
    const uint32_t mc     = sync->cfg.max_cells;

    /* Seed worklist across received blocks */
    for (uint32_t base = 0u; base < sync->max_rx_cell_plus1; base += 64u) {
        const uint32_t blk = (sync->max_rx_cell_plus1 - base < 64u) ? (sync->max_rx_cell_plus1 - base) : 64u;
        const uint64_t rx_w = sync->rx_bitmap[base >> 6u];
        if (rx_w == 0ULL) continue;
        uint64_t pmask = sync->kt->kv_cells_xor_purity_scan(
            sync->diff_cells + static_cast<size_t>(base) * stride, nullptr, blk, stride, 0u, 0) & rx_w;
        while (pmask != 0ULL) {
            const uint32_t bit = sync_ctz64(pmask);
            page_wq_push(sync, base + bit);
            pmask &= (pmask - 1ULL);
        }
    }

    while (sync->wq_head != sync->wq_tail) {
        const uint32_t c = sync->work_queue[sync->wq_head];
        sync->wq_head = (sync->wq_head + 1u == sync->wq_cap) ? 0u : (sync->wq_head + 1u);
        page_bm_clr(sync->in_queue_bm, c);
        if (!page_bm_get(sync->rx_bitmap, c)) continue;

        uint8_t* const cp = sync->diff_cells + static_cast<size_t>(c) * stride;
        if ((sync->kt->kv_cells_xor_purity_scan(cp, nullptr, 1u, stride, 0u, 0) & 1ULL) == 0ULL) {
            continue;
        }
        const auto* const h = reinterpret_cast<const OcelotKvCellRamHdr*>(cp);
        const uint64_t s0 = h->s0;
        const uint64_t s0_inv = gf64_inv(s0);
        const uint64_t tau = gf64_mul(h->s1, s0_inv);
        if ((tau >> 32u) != 0ULL) continue; /* Gate 3 range check: page_no is uint32_t */
        const uint32_t cand_pno = static_cast<uint32_t>(tau);

        uint8_t k4[4];
        core_store_le32(k4, cand_pno);
        uint64_t plo = 0ULL, phi = 0ULL, wx0 = 0ULL, dv0 = 0ULL, dv1 = 0ULL;
        uint32_t dtag = 0u;
        sync->kt->prf_eval_batch(&sync->prf_loc, k4, 1u, &plo, &phi, &dtag, &wx0, &dv0, &dv1, 1);
        if (!ocelot_item_hits_cell(plo, phi, c, sync->sched_id)) continue;

        size_t peel_ins = 0u;
        if (sync->peeled_index.find_slot(cand_pno, &peel_ins) >= 0) continue;

        const int32_t cnt = h->count;
        const int32_t loc_idx = sync->local_index.find_slot(cand_pno);
        const uint8_t* const cell_repr = cp + 64u;
        uint8_t* const rem_repr = sync->scratch_repr0;
        uint8_t* const del_repr = sync->scratch_repr1;
        uint64_t w_rem = 0ULL, v_rem_lo = 0ULL, v_rem_hi = 0ULL;
        int64_t vtc_s1 = 0, vtc_s2 = 0;
        uint64_t v1_lo = 0ULL, v1_hi = 0ULL, v2_lo = 0ULL, v2_hi = 0ULL;

        if (cnt == +1) {
            if (loc_idx >= 0 && sync->local_meta[loc_idx].active != 0u) continue;
            memcpy(rem_repr, cell_repr, rb);
            page_derive_weight_and_vtc(sync->prf_val, cand_pno, rem_repr, rb, w_rem, v_rem_lo, v_rem_hi);
            if (w_rem != s0) continue;
            memcpy(del_repr, rem_repr, rb);
            vtc_s1 = +1; v1_lo = v_rem_lo; v1_hi = v_rem_hi;
        } else if (cnt == -1) {
            if (loc_idx < 0 || sync->local_meta[loc_idx].active == 0u || sync->local_meta[loc_idx].peeled != 0u) {
                continue;
            }
            const PageStoredMeta& lm = sync->local_meta[loc_idx];
            const uint8_t* const lr = sync->local_repr + static_cast<size_t>(loc_idx) * rb;
            if (lm.weight != s0 || memcmp(cell_repr, lr, rb) != 0) continue;
            memset(rem_repr, 0, rb);
            memcpy(del_repr, lr, rb);
            vtc_s1 = -1; v1_lo = lm.vtc_lo; v1_hi = lm.vtc_hi;
        } else {
            if (loc_idx < 0 || sync->local_meta[loc_idx].active == 0u || sync->local_meta[loc_idx].peeled != 0u) {
                continue;
            }
            const PageStoredMeta& lm = sync->local_meta[loc_idx];
            const uint8_t* const lr = sync->local_repr + static_cast<size_t>(loc_idx) * rb;
            memcpy(del_repr, cell_repr, rb);
            page_mem_xor_to(rem_repr, cell_repr, lr, rb);
            if (memcmp(rem_repr, lr, rb) == 0) continue;
            page_derive_weight_and_vtc(sync->prf_val, cand_pno, rem_repr, rb, w_rem, v_rem_lo, v_rem_hi);
            if ((w_rem ^ lm.weight) != s0) continue;
            vtc_s1 = +1; v1_lo = v_rem_lo; v1_hi = v_rem_hi;
            vtc_s2 = -1; v2_lo = lm.vtc_lo; v2_hi = lm.vtc_hi;
        }

        if (sync->peeled_count >= sync->cfg.max_dirty_pages) {
            sync->sketch_capacity = true;
            return OCELOT_CAPACITY;
        }

        const uint32_t pidx = sync->peeled_count;
        sync->peeled_page_nos[pidx] = cand_pno;
        sync->peeled_index.slots[peel_ins] = static_cast<int32_t>(pidx);
        sync->peeled_index.active_count = pidx + 1u;
        if (loc_idx >= 0) sync->local_meta[loc_idx].peeled = 1u;

        PagePeeledItem& pi = sync->peeled_items[pidx];
        pi.page_no   = cand_pno;
        pi.local_idx = (loc_idx >= 0) ? static_cast<uint32_t>(loc_idx) : UINT32_MAX;
        pi.delta_cnt = cnt;
        pi.repr_idx  = pidx;
        memcpy(sync->peeled_repr_arena + static_cast<size_t>(pidx) * rb, rem_repr, rb);
        sync->peeled_count = pidx + 1u;

        if (vtc_s1 != 0) core_vtc128_accum(sync->diff_vtc_lo, sync->diff_vtc_hi, v1_lo, v1_hi, static_cast<int>(vtc_s1));
        if (vtc_s2 != 0) core_vtc128_accum(sync->diff_vtc_lo, sync->diff_vtc_hi, v2_lo, v2_hi, static_cast<int>(vtc_s2));

        /* Peel out of all visited received cells */
        const uint64_t kl = static_cast<uint64_t>(cand_pno);
        uint64_t ds1 = 0ULL, ds2 = 0ULL;
        const uint64_t d_s0 = s0;
        sync->kt->kv_moments_batch(&d_s0, &kl, 1u, 1ULL, 1u, &ds1, &ds2, nullptr);

        uint64_t st = plo;
        const uint64_t inc = phi;
        uint32_t vc = 0u;
        while (vc < mc) {
            if (page_bm_get(sync->rx_bitmap, vc)) {
                uint8_t* const vcp = sync->diff_cells + static_cast<size_t>(vc) * stride;
                auto* const vh = reinterpret_cast<OcelotKvCellRamHdr*>(vcp);
                vh->count = page_i32_wrap_sub(vh->count, cnt);
                vh->s0 ^= d_s0;
                vh->s1 ^= ds1;
                vh->s2 ^= ds2;
                page_mem_xor(vcp + 64u, del_repr, rb);
                if ((sync->kt->kv_cells_xor_purity_scan(vcp, nullptr, 1u, stride, 0u, 0) & 1ULL) != 0ULL) {
                    page_wq_push(sync, vc);
                }
            }
            uint64_t rnd = 0ULL;
            sync->kt->splitmix64_step_batch(&st, &inc, &rnd, 1u);
            vc = ocelot_next_cell(vc, rnd, sync->sched_id);
        }
    }

    if (!sync->anchor_received) return OCELOT_NEED_MORE;
    for (uint32_t c = 0u; c < sync->max_rx_cell_plus1; ++c) {
        if (!page_bm_get(sync->rx_bitmap, c)) continue;
        if (!page_cell_is_zero(sync, sync->diff_cells + static_cast<size_t>(c) * stride)) {
            return (sync->rx_cell_count >= sync->cfg.max_cells) ? OCELOT_EXHAUSTED : OCELOT_NEED_MORE;
        }
    }
    if (sync->diff_vtc_lo != 0ULL || sync->diff_vtc_hi != 0ULL) {
        sync->sketch_corrupt = true;
        return OCELOT_CORRUPT;
    }

    /* Insertion/shell sort `peeled_items[0..peeled_count)` ascending by `page_no` */
    uint32_t gap = sync->peeled_count >> 1u;
    while (gap > 0u) {
        for (uint32_t i = gap; i < sync->peeled_count; ++i) {
            const PagePeeledItem tmp = sync->peeled_items[i];
            uint32_t j = i;
            while (j >= gap && sync->peeled_items[j - gap].page_no > tmp.page_no) {
                sync->peeled_items[j] = sync->peeled_items[j - gap];
                j -= gap;
            }
            sync->peeled_items[j] = tmp;
        }
        gap >>= 1u;
    }

    sync->sketch_verified = true;
    return OCELOT_OK;
}

#if defined(__wasm__) || defined(__wasm32__)
static constexpr uint32_t kWasmPageTableMagic = 0x4F435054u; /* "OCPT" */

struct WasmPageTableDesc {
    uint32_t magic;
    uint32_t count;
    uint32_t page_nos_ptr;
    uint32_t pages_ptr;
    uint32_t page_stride;
    uint32_t is_sorted;
};

static inline bool wasm_load_page_table_desc(const void* raw_ctx, WasmPageTableDesc& out) noexcept {
    if (!raw_ctx || (reinterpret_cast<uintptr_t>(raw_ctx) & 3u) != 0u) return false;
    memcpy(&out, raw_ctx, sizeof(out));
    return out.magic == kWasmPageTableMagic;
}

static ocelot_status_t wasm_builtin_page_lookup(
    void* raw_ctx,
    uint32_t page_no,
    const void** page_ptr_out) noexcept
{
    WasmPageTableDesc d{};
    if (!wasm_load_page_table_desc(raw_ctx, d) || !page_ptr_out) return OCELOT_INVALID_INPUT;
    if ((d.page_nos_ptr & 3u) != 0u) return OCELOT_INVALID_INPUT;
    const auto* const pnos = reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(d.page_nos_ptr));
    const auto* const base = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(d.pages_ptr));
    if (d.count > 0u && (!pnos || !base)) return OCELOT_INVALID_INPUT;
    if (d.is_sorted != 0u) {
        uint32_t lo = 0u, hi = d.count;
        while (lo < hi) {
            const uint32_t mid = lo + ((hi - lo) >> 1u);
            const uint32_t cur = pnos[mid];
            if (cur == page_no) {
                *page_ptr_out = base + static_cast<size_t>(mid) * d.page_stride;
                return OCELOT_OK;
            }
            if (cur < page_no) {
                lo = mid + 1u;
            } else {
                hi = mid;
            }
        }
    } else {
        for (uint32_t i = 0u; i < d.count; ++i) {
            if (pnos[i] == page_no) {
                *page_ptr_out = base + static_cast<size_t>(i) * d.page_stride;
                return OCELOT_OK;
            }
        }
    }
    *page_ptr_out = nullptr;
    return OCELOT_MISSING_KEY;
}
#endif

static void page_sort_actions(ocelot_page_action_t* arr, size_t n) noexcept {
    size_t gap = n >> 1u;
    while (gap > 0u) {
        for (size_t i = gap; i < n; ++i) {
            const ocelot_page_action_t tmp = arr[i];
            size_t j = i;
            while (j >= gap && arr[j - gap].page_no > tmp.page_no) {
                arr[j] = arr[j - gap];
                j -= gap;
            }
            arr[j] = tmp;
        }
        gap >>= 1u;
    }
}



} // namespace
} // namespace ocelot

extern "C" {

ocelot_status_t ocelot_page_plan(
    const ocelot_page_config_t *config,
    uint32_t max_threads,
    ocelot_page_plan_t *plan_out)
{
    if (!config || !plan_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), plan_out, sizeof(*plan_out)) ||
        (config->exporter_32 && ocelot::spans_overlap(config->exporter_32, 32u, plan_out, sizeof(*plan_out)))) {
        return OCELOT_INVALID_INPUT;
    }
    if (max_threads > ocelot::kPageMaxThreads) return OCELOT_INVALID_INPUT;

    ocelot::PageResolvedConfig rcfg{};
    const ocelot::OcelotKernelTable* kt = nullptr;
    const ocelot_status_t st = ocelot::page_validate_and_resolve(config, rcfg, &kt);
    if (st != OCELOT_OK) return st;

    ocelot::ArenaSlicer s{nullptr, SIZE_MAX, 0u, false};
    if (!ocelot::page_layout_workspace(rcfg, s, nullptr)) return OCELOT_INVALID_SIZE;

    /* Max patch bytes: 48 B OCPD header/MAC + max_dirty_pages * (24 B + page_bytes) */
    size_t per_patch = 0u, max_patch = 0u;
    if (!ocelot::page_add_checked(static_cast<size_t>(rcfg.page_bytes), 32u, per_patch) ||
        !ocelot::ArenaSlicer::mul_checked(per_patch, static_cast<size_t>(rcfg.max_dirty_pages), max_patch) ||
        !ocelot::page_add_checked(max_patch, 64u, max_patch)) {
        return OCELOT_INVALID_SIZE;
    }

    /* Per-worker MT batch tile (64 pages per chunk) */
    const size_t per_rec = 24u + static_cast<size_t>(rcfg.repr_bytes);
    const size_t worker_bytes = (64u * per_rec + 63u) & ~size_t(63u);

    const uint32_t anchor_cells = (rcfg.max_cells < 16u) ? rcfg.max_cells : 16u;

    ocelot_page_plan_t out{};
    out.alignment               = OCELOT_WORKSPACE_ALIGNMENT;
    out.workspace_bytes         = (s.offset + 63u) & ~size_t(63u);
    out.mt_worker_scratch_bytes = (max_threads > 1u) ? worker_bytes : 0u;
    out.sketch_cell_bytes       = rcfg.wire_cell_bytes;
    out.anchor_sketch_bytes     = 48u + static_cast<size_t>(anchor_cells) * rcfg.wire_cell_bytes;
    out.max_patch_bytes         = max_patch;
    out.resolved_page_bytes     = rcfg.page_bytes;
    out.resolved_subblock_bytes = rcfg.subblock_bytes;
    out.resolved_correct_t      = rcfg.correct_t;
    out.resolved_max_cells      = rcfg.max_cells;
    out.active_isa              = static_cast<ocelot_isa_t>(kt->isa_id);
    *plan_out = out;
    return OCELOT_OK;
}

ocelot_status_t ocelot_page_sync_init(
    const ocelot_page_config_t *config,
    void *workspace,
    size_t workspace_bytes,
    const ocelot_exec_t *exec,
    ocelot_page_sync_t **sync_out)
{
    if (!sync_out) return OCELOT_INVALID_INPUT;
    if (workspace && ocelot::spans_overlap(workspace, workspace_bytes, sync_out, sizeof(*sync_out))) {
        return OCELOT_INVALID_INPUT;
    }
    *sync_out = nullptr;
    if (!config || !workspace) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), sync_out, sizeof(*sync_out)) ||
        (exec && ocelot::spans_overlap(exec, sizeof(*exec), sync_out, sizeof(*sync_out)))) {
        return OCELOT_INVALID_INPUT;
    }
    if ((reinterpret_cast<uintptr_t>(workspace) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) != 0u) {
        return OCELOT_UNALIGNED_ARENA;
    }

    const uint32_t req_nt = (exec && exec->num_threads > 1u) ? exec->num_threads : 1u;
    ocelot_page_plan_t plan{};
    const ocelot_status_t pst = ocelot_page_plan(config, req_nt, &plan);
    if (pst != OCELOT_OK) return pst;
    if (workspace_bytes < plan.workspace_bytes) return OCELOT_BUFFER_TOO_SMALL;

    if (ocelot::spans_overlap(workspace, plan.workspace_bytes, config, sizeof(*config)) ||
        ocelot::spans_overlap(workspace, plan.workspace_bytes, sync_out, sizeof(*sync_out)) ||
        (exec && ocelot::spans_overlap(workspace, plan.workspace_bytes, exec, sizeof(*exec))) ||
        (config->exporter_32 && ocelot::spans_overlap(workspace, plan.workspace_bytes, config->exporter_32, 32u))) {
        return OCELOT_INVALID_INPUT;
    }

    ocelot::PageResolvedConfig rcfg{};
    const ocelot::OcelotKernelTable* kt = nullptr;
    (void)ocelot::page_validate_and_resolve(config, rcfg, &kt);

    ocelot_exec_t valid_exec{};
    const ocelot_status_t est = ocelot::page_validate_exec(
        exec, plan.mt_worker_scratch_bytes, workspace, plan.workspace_bytes, valid_exec);
    if (est != OCELOT_OK) return est;

    ocelot::OcelotPrfCtx prf_loc{}, prf_val{}, prf_content{};
    ocelot::page_init_crypto(rcfg, prf_loc, prf_val, prf_content);

    uint64_t lk0 = 0ULL, lk1 = 0ULL, pk0 = 0ULL, pk1 = 0ULL;
    if (!ocelot::ocelot_next_local_hash_salt(lk0, lk1, &prf_loc) ||
        !ocelot::ocelot_next_local_hash_salt(pk0, pk1, &prf_loc)) {
        return OCELOT_BAD_STATE;
    }

    memset(workspace, 0, plan.workspace_bytes);
    auto* sync = static_cast<ocelot_page_sync_t*>(workspace);
    ocelot::ArenaSlicer s{static_cast<uint8_t*>(workspace), plan.workspace_bytes, 0u, false};
    (void)ocelot::page_layout_workspace(rcfg, s, sync);

    sync->cfg            = rcfg;
    sync->plan           = plan;
    sync->kt             = kt;
    sync->prf_loc        = prf_loc;
    sync->prf_val        = prf_val;
    sync->prf_content    = prf_content;
    sync->sched_id       = ocelot::page_sched_to_internal(rcfg.schedule);
    sync->arena_base     = workspace;
    sync->arena_capacity = workspace_bytes;
    sync->owns_arena     = false;
    sync->bound_exec     = valid_exec;

    sync->local_index.salt_k0 = lk0;
    sync->local_index.salt_k1 = lk1;
    sync->local_index.reset_empty();

    sync->peeled_index.salt_k0 = pk0;
    sync->peeled_index.salt_k1 = pk1;
    sync->peeled_index.reset_empty();

    ocelot::page_reset_sketch_decoder(sync);
    *sync_out = sync;
    return OCELOT_OK;
}

ocelot_status_t ocelot_page_sync_create(
    const ocelot_page_config_t *config,
    const ocelot_allocator_t *alloc,
    const ocelot_exec_t *exec,
    ocelot_page_sync_t **sync_out)
{
    if (!sync_out) return OCELOT_INVALID_INPUT;
    if (!config || !alloc || !alloc->alloc || !alloc->free) {
        *sync_out = nullptr;
        return OCELOT_INVALID_INPUT;
    }
    if (ocelot::spans_overlap(config, sizeof(*config), sync_out, sizeof(*sync_out)) ||
        ocelot::spans_overlap(alloc, sizeof(*alloc), sync_out, sizeof(*sync_out)) ||
        (exec && ocelot::spans_overlap(exec, sizeof(*exec), sync_out, sizeof(*sync_out)))) {
        return OCELOT_INVALID_INPUT;
    }
    *sync_out = nullptr;

    const ocelot_allocator_t a_copy = *alloc;
    const uint32_t req_nt = (exec && exec->num_threads > 1u) ? exec->num_threads : 1u;
    ocelot_page_plan_t plan{};
    const ocelot_status_t pst = ocelot_page_plan(config, req_nt, &plan);
    if (pst != OCELOT_OK) return pst;

    void* mem = (a_copy.alloc)(a_copy.ctx, plan.workspace_bytes, OCELOT_WORKSPACE_ALIGNMENT);
    if (!mem) return OCELOT_CAPACITY;

    ocelot_page_sync_t* sync = nullptr;
    const ocelot_status_t ist = ocelot_page_sync_init(config, mem, plan.workspace_bytes, exec, &sync);
    if (ist != OCELOT_OK) {
        (a_copy.free)(a_copy.ctx, mem);
        return ist;
    }
    sync->owns_arena  = true;
    sync->owned_alloc = a_copy;
    *sync_out = sync;
    return OCELOT_OK;
}

void ocelot_page_sync_destroy(ocelot_page_sync_t *sync) {
    if (!sync || !sync->owns_arena) return;
    const ocelot_allocator_t a_copy = sync->owned_alloc;
    void* const mem = sync->arena_base;
    sync->owns_arena = false;
    if (a_copy.free) (a_copy.free)(a_copy.ctx, mem);
}

ocelot_status_t ocelot_page_sync_reset(
    ocelot_page_sync_t *sync,
    const ocelot_page_config_t *config,
    const ocelot_exec_t *exec,
    uint32_t keep_pages)
{
    if (!sync || keep_pages > 1u) return OCELOT_INVALID_INPUT;
    if ((config && ocelot::spans_overlap(sync->arena_base, sync->arena_capacity, config, sizeof(*config))) ||
        (config && config->exporter_32 && ocelot::spans_overlap(sync->arena_base, sync->arena_capacity, config->exporter_32, 32u)) ||
        (exec && ocelot::spans_overlap(sync->arena_base, sync->arena_capacity, exec, sizeof(*exec)))) {
        return OCELOT_INVALID_INPUT;
    }

    uint8_t saved_exp[32] = {};
    ocelot_page_config_t synth{};
    if (config) {
        synth = *config;
        if (config->exporter_32) {
            memcpy(saved_exp, config->exporter_32, 32u);
            synth.exporter_32 = saved_exp;
        }
    } else {
        if (sync->cfg.has_exporter) memcpy(saved_exp, sync->cfg.exporter, 32u);
        synth.page_bytes        = static_cast<uint16_t>(sync->cfg.page_bytes);
        synth.mode              = static_cast<uint8_t>(sync->cfg.mode);
        synth.subpage_correct_t = static_cast<uint8_t>(sync->cfg.correct_t);
        synth.schedule          = static_cast<uint8_t>(sync->cfg.schedule);
        synth.prf               = static_cast<uint8_t>(sync->cfg.prf);
        synth.isa               = static_cast<uint8_t>(sync->cfg.isa);
        synth.flags             = static_cast<uint8_t>(sync->cfg.flags);
        synth.max_pages         = sync->cfg.max_pages;
        synth.max_dirty_pages   = sync->cfg.max_dirty_pages;
        synth.max_cells         = sync->cfg.max_cells;
        memcpy(synth.session_id, sync->cfg.session_id, 16u);
        synth.exporter_32       = sync->cfg.has_exporter ? saved_exp : nullptr;
    }
    const ocelot_page_config_t* const eff_cfg = &synth;

    ocelot_exec_t saved_exec{};
    const ocelot_exec_t* eff_exec = nullptr;
    if (exec) {
        saved_exec = *exec;
        eff_exec = &saved_exec;
    }
    const uint32_t req_nt = (eff_exec && eff_exec->num_threads > 1u) ? eff_exec->num_threads : 1u;

    ocelot_page_plan_t plan{};
    const ocelot_status_t pst = ocelot_page_plan(eff_cfg, req_nt, &plan);
    if (pst != OCELOT_OK) return pst;
    if (sync->arena_capacity < plan.workspace_bytes) return OCELOT_BUFFER_TOO_SMALL;

    if (keep_pages == 0u) {
        const bool was_owned = sync->owns_arena;
        const ocelot_allocator_t saved_alloc = sync->owned_alloc;
        void* const mem = sync->arena_base;
        const size_t cap = sync->arena_capacity;
        ocelot_page_sync_t* out_s = nullptr;
        const ocelot_status_t ist = ocelot_page_sync_init(eff_cfg, mem, cap, eff_exec, &out_s);
        if (ist != OCELOT_OK) return ist;
        out_s->owns_arena  = was_owned;
        out_s->owned_alloc = saved_alloc;
        return OCELOT_OK;
    }

    ocelot::PageResolvedConfig rcfg{};
    const ocelot::OcelotKernelTable* kt = nullptr;
    (void)ocelot::page_validate_and_resolve(eff_cfg, rcfg, &kt);
    if (rcfg.page_bytes != sync->cfg.page_bytes ||
        rcfg.mode != sync->cfg.mode ||
        rcfg.correct_t != sync->cfg.correct_t ||
        (rcfg.flags & OCELOT_PAGE_FLAG_DIGEST_ONLY) != (sync->cfg.flags & OCELOT_PAGE_FLAG_DIGEST_ONLY) ||
        rcfg.prf != sync->cfg.prf ||
        rcfg.has_exporter != sync->cfg.has_exporter ||
        (rcfg.has_exporter != 0u && memcmp(rcfg.exporter, sync->cfg.exporter, 32u) != 0) ||
        rcfg.max_pages != sync->cfg.max_pages ||
        rcfg.max_dirty_pages != sync->cfg.max_dirty_pages ||
        rcfg.max_cells != sync->cfg.max_cells) {
        return OCELOT_INVALID_INPUT;
    }

    ocelot_exec_t valid_exec{};
    const ocelot_status_t est = ocelot::page_validate_exec(
        eff_exec, plan.mt_worker_scratch_bytes, sync->arena_base, plan.workspace_bytes, valid_exec);
    if (est != OCELOT_OK) return est;

    uint64_t pk0 = 0ULL, pk1 = 0ULL;
    ocelot::OcelotPrfCtx next_loc{}, next_val{}, next_content{};
    ocelot::page_init_crypto(rcfg, next_loc, next_val, next_content);
    if (!ocelot::ocelot_next_local_hash_salt(pk0, pk1, &next_loc)) {
        return OCELOT_BAD_STATE;
    }

    sync->cfg         = rcfg;
    sync->plan        = plan;
    sync->kt          = kt;
    sync->sched_id    = ocelot::page_sched_to_internal(rcfg.schedule);
    sync->bound_exec  = valid_exec;
    sync->prf_loc     = next_loc;
    sync->prf_val     = next_val;
    sync->prf_content = next_content;
    sync->peeled_index.salt_k0 = pk0;
    sync->peeled_index.salt_k1 = pk1;

    /* Re-build encoder cells and VTC over retained pages under the new session_id! */
    memset(sync->enc_cells, 0, static_cast<size_t>(rcfg.max_cells) * rcfg.ram_cell_stride);
    sync->local_vtc_lo = 0ULL;
    sync->local_vtc_hi = 0ULL;
    const uint32_t rb = rcfg.repr_bytes;
    for (uint32_t i = 0u; i < sync->local_used; ++i) {
        ocelot::PageStoredMeta& lm = sync->local_meta[i];
        if (lm.active == 0u) continue;
        const uint32_t pno = sync->local_page_nos[i];
        const uint8_t* const rp = sync->local_repr + static_cast<size_t>(i) * rb;
        ocelot::page_derive_weight_and_vtc(sync->prf_val, pno, rp, rb, lm.weight, lm.vtc_lo, lm.vtc_hi);
        ocelot::core_vtc128_accum(sync->local_vtc_lo, sync->local_vtc_hi, lm.vtc_lo, lm.vtc_hi, +1);
        ocelot::page_accum_cell_walk(sync, sync->enc_cells, pno, lm.weight, rp, +1);
    }

    ocelot::page_reset_sketch_decoder(sync);
    sync->action_count = 0u;
    sync->healed_count = 0u;
    sync->deleted_count = 0u;
    sync->needs_fetch_count = 0u;
    return OCELOT_OK;
}

ocelot_status_t ocelot_page_sync_ingest_pages(
    ocelot_page_sync_t *sync,
    const uint32_t *page_nos,
    const void *pages_contiguous,
    size_t page_stride,
    ocelot_page_lookup_fn_t lookup_fn,
    void *lookup_ctx,
    size_t count)
{
    if (!sync) return OCELOT_INVALID_INPUT;
    if (sync->sketch_started) return OCELOT_BAD_STATE;
    if (count == 0u) return OCELOT_OK;
    if (!page_nos) return OCELOT_INVALID_INPUT;
    if (!pages_contiguous && !lookup_fn) return OCELOT_INVALID_INPUT;

    const size_t eff_stride = (page_stride == 0u) ? sync->cfg.page_bytes : page_stride;
    if (pages_contiguous && eff_stride < sync->cfg.page_bytes) return OCELOT_INVALID_SIZE;

    const uint32_t rb = sync->cfg.repr_bytes;
    const uint32_t nt = sync->bound_exec.num_threads;

    /* Note: worker 0 uses `scratch_sub_buf`/`healed_arena` transiently during ingest (before decode!)
     * while workers 1..nt-1 use `bound_exec.scratch`! */
    const size_t per_rec = 24u + static_cast<size_t>(rb);
    const size_t worker_stride = (64u * per_rec + 63u) & ~size_t(63u);
    if (nt > 1u &&
        (sync->bound_exec.thread_fn == nullptr ||
         sync->bound_exec.scratch == nullptr ||
         (reinterpret_cast<uintptr_t>(sync->bound_exec.scratch) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) != 0u ||
         sync->bound_exec.scratch_bytes < static_cast<size_t>(nt - 1u) * worker_stride)) {
        return OCELOT_BAD_STATE;
    }
    const size_t mt_scratch_bytes = (nt > 1u) ? sync->bound_exec.scratch_bytes : 0u;

    size_t pnos_bytes = 0u;
    if (!ocelot::ArenaSlicer::mul_checked(count, sizeof(uint32_t), pnos_bytes)) {
        return OCELOT_INVALID_SIZE;
    }
    if (ocelot::spans_overlap(page_nos, pnos_bytes, sync->arena_base, sync->plan.workspace_bytes) ||
        (mt_scratch_bytes > 0u && ocelot::spans_overlap(page_nos, pnos_bytes, sync->bound_exec.scratch, mt_scratch_bytes))) {
        return OCELOT_INVALID_INPUT;
    }
    if (pages_contiguous) {
        size_t tail_off = 0u, pages_span = 0u;
        if (!ocelot::ArenaSlicer::mul_checked(count - 1u, eff_stride, tail_off) ||
            !ocelot::page_add_checked(tail_off, static_cast<size_t>(sync->cfg.page_bytes), pages_span) ||
            reinterpret_cast<uintptr_t>(pages_contiguous) > UINTPTR_MAX - pages_span) {
            return OCELOT_INVALID_SIZE;
        }
        if (ocelot::spans_overlap(pages_contiguous, pages_span, sync->arena_base, sync->plan.workspace_bytes) ||
            (mt_scratch_bytes > 0u && ocelot::spans_overlap(pages_contiguous, pages_span, sync->bound_exec.scratch, mt_scratch_bytes))) {
            return OCELOT_INVALID_INPUT;
        }
    }

    struct ScopedDiffVtcSync {
        ocelot_page_sync_t* s;
        ~ScopedDiffVtcSync() noexcept {
            s->diff_vtc_lo = s->local_vtc_lo;
            s->diff_vtc_hi = s->local_vtc_hi;
        }
    } vtc_guard{sync};

    const bool can_mt = (nt > 1u && count >= 32u && sync->healed_arena_cap >= worker_stride);

    size_t base = 0u;
    while (base < count) {
        const uint32_t chunk = (count - base > 64u) ? 64u : static_cast<uint32_t>(count - base);

        if (can_mt && chunk >= nt * 2u) {
            /* Run parallel digest + tags + 0x11D Cauchy syndrome computation across workers 1..nt-1 + main! */
            struct MtLocalCtx {
                const ocelot_page_sync_t* sync;
                const uint32_t*           pnos;
                const uint8_t*            pcontig;
                size_t                    pstride;
                ocelot_page_lookup_fn_t   lfn;
                void*                     lctx;
                uint32_t                  chunk;
                uint32_t                  nt;
                uint8_t*                  w0_buf;
                uint8_t*                  wn_buf;
                size_t                    wstride;
                uint32_t                  err;
                uint32_t                  bad_cb;
                uint8_t                   done[ocelot::kPageMaxThreads];
            } mctx{
                sync,
                page_nos + base,
                pages_contiguous ? (static_cast<const uint8_t*>(pages_contiguous) + base * eff_stride) : nullptr,
                eff_stride,
                lookup_fn,
                lookup_ctx,
                chunk,
                nt,
                sync->healed_arena,
                static_cast<uint8_t*>(sync->bound_exec.scratch),
                worker_stride,
                static_cast<uint32_t>(OCELOT_OK),
                0u,
                {}
            };

            auto tramp = [](void* raw, uint32_t tid, uint32_t n_t) noexcept {
                auto* const c = static_cast<MtLocalCtx*>(raw);
                if (!c || n_t != c->nt || tid >= n_t) {
                    if (c) __atomic_store_n(&c->bad_cb, 1u, __ATOMIC_RELEASE);
                    return;
                }
                uint8_t expected = 0u;
                if (!__atomic_compare_exchange_n(&c->done[tid], &expected, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                    __atomic_store_n(&c->bad_cb, 1u, __ATOMIC_RELEASE);
                    return;
                }
                const uint32_t beg = (c->chunk * tid) / n_t;
                const uint32_t end = (c->chunk * (tid + 1u)) / n_t;
                if (beg < end) {
                    uint8_t* const dst_base = (tid == 0u)
                                                  ? c->w0_buf
                                                  : (c->wn_buf + static_cast<size_t>(tid - 1u) * c->wstride);
                    const uint32_t r_b = c->sync->cfg.repr_bytes;
                    for (uint32_t i = beg; i < end; ++i) {
                        const uint32_t pno = c->pnos[i];
                        const void* pptr = nullptr;
                        if (c->pcontig) {
                            pptr = c->pcontig + static_cast<size_t>(i) * c->pstride;
                        } else {
                            const ocelot_status_t lst = c->lfn(c->lctx, pno, &pptr);
                            const bool alias_bad = (lst == OCELOT_OK && pptr != nullptr) &&
                                (ocelot::spans_overlap(pptr, c->sync->cfg.page_bytes, c->sync->arena_base, c->sync->plan.workspace_bytes) ||
                                 ocelot::spans_overlap(pptr, c->sync->cfg.page_bytes, c->sync->bound_exec.scratch, c->sync->bound_exec.scratch_bytes));
                            if (lst != OCELOT_OK || !pptr || alias_bad) {
                                uint32_t exp_err = static_cast<uint32_t>(OCELOT_OK);
                                const uint32_t code = static_cast<uint32_t>(lst != OCELOT_OK ? lst : OCELOT_INVALID_INPUT);
                                (void)__atomic_compare_exchange_n(&c->err, &exp_err, code, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
                                __atomic_store_n(&c->done[tid], 2u, __ATOMIC_RELEASE);
                                return;
                            }
                        }
                        uint8_t* const rec = dst_base + static_cast<size_t>(i - beg) * (24u + r_b);
                        ocelot::page_compute_repr(c->sync, pno, static_cast<const uint8_t*>(pptr), rec + 24u);
                        uint64_t wt = 0ULL, vlo = 0ULL, vhi = 0ULL;
                        ocelot::page_derive_weight_and_vtc(c->sync->prf_val, pno, rec + 24u, r_b, wt, vlo, vhi);
                        ocelot::core_store_le64(rec + 0u, wt);
                        ocelot::core_store_le64(rec + 8u, vlo);
                        ocelot::core_store_le64(rec + 16u, vhi);
                    }
                }
                __atomic_store_n(&c->done[tid], 2u, __ATOMIC_RELEASE);
            };

            sync->bound_exec.thread_fn(sync->bound_exec.pool_ctx, nt, tramp, &mctx);
            if (__atomic_load_n(&mctx.bad_cb, __ATOMIC_ACQUIRE) != 0u) {
                return OCELOT_BAD_STATE;
            }
            for (uint32_t tid = 0u; tid < nt; ++tid) {
                if (__atomic_load_n(&mctx.done[tid], __ATOMIC_ACQUIRE) != 2u) {
                    return OCELOT_BAD_STATE;
                }
            }
            const uint32_t err_code = __atomic_load_n(&mctx.err, __ATOMIC_ACQUIRE);
            if (err_code != static_cast<uint32_t>(OCELOT_OK)) {
                return static_cast<ocelot_status_t>(err_code);
            }

            /* Deterministically commit records in index order `0..chunk-1` (`1T == MT` bit-exact!) */
            for (uint32_t tid = 0u; tid < nt; ++tid) {
                const uint32_t beg = (chunk * tid) / nt;
                const uint32_t end = (chunk * (tid + 1u)) / nt;
                const uint8_t* const src_base = (tid == 0u)
                                                    ? sync->healed_arena
                                                    : (static_cast<const uint8_t*>(sync->bound_exec.scratch) + static_cast<size_t>(tid - 1u) * worker_stride);
                for (uint32_t i = beg; i < end; ++i) {
                    const uint32_t pno = page_nos[base + i];
                    const uint8_t* const rec = src_base + static_cast<size_t>(i - beg) * per_rec;
                    const uint64_t wt  = ocelot::core_load_le64(rec + 0u);
                    const uint64_t vlo = ocelot::core_load_le64(rec + 8u);
                    const uint64_t vhi = ocelot::core_load_le64(rec + 16u);
                    const uint8_t* const rp = rec + 24u;

                    size_t ins_pos = 0u;
                    const int32_t existing = sync->local_index.find_slot(pno, &ins_pos);
                    if (existing >= 0) {
                        ocelot::PageStoredMeta& lm = sync->local_meta[existing];
                        uint8_t* const old_r = sync->local_repr + static_cast<size_t>(existing) * rb;
                        ocelot::core_vtc128_accum(sync->local_vtc_lo, sync->local_vtc_hi, lm.vtc_lo, lm.vtc_hi, -1);
                        ocelot::page_accum_cell_walk(sync, sync->enc_cells, pno, lm.weight, old_r, -1);
                        lm.weight = wt;
                        lm.vtc_lo = vlo;
                        lm.vtc_hi = vhi;
                        memcpy(old_r, rp, rb);
                    } else {
                        if (sync->local_used >= sync->cfg.max_pages) return OCELOT_CAPACITY;
                        const uint32_t idx = sync->local_used++;
                        sync->local_page_nos[idx] = pno;
                        sync->local_index.slots[ins_pos] = static_cast<int32_t>(idx);
                        sync->local_index.active_count++;
                        ocelot::PageStoredMeta& lm = sync->local_meta[idx];
                        lm.weight = wt;
                        lm.vtc_lo = vlo;
                        lm.vtc_hi = vhi;
                        lm.active = 1u;
                        lm.peeled = 0u;
                        memcpy(sync->local_repr + static_cast<size_t>(idx) * rb, rp, rb);
                    }
                    ocelot::core_vtc128_accum(sync->local_vtc_lo, sync->local_vtc_hi, vlo, vhi, +1);
                    ocelot::page_accum_cell_walk(sync, sync->enc_cells, pno, wt, rp, +1);
                }
            }
        } else {
            for (uint32_t i = 0u; i < chunk; ++i) {
                const uint32_t pno = page_nos[base + i];
                const void* pptr = nullptr;
                if (pages_contiguous) {
                    pptr = static_cast<const uint8_t*>(pages_contiguous) + (base + i) * eff_stride;
                } else {
                    const ocelot_status_t lst = lookup_fn(lookup_ctx, pno, &pptr);
                    if (lst != OCELOT_OK) return lst;
                    if (!pptr) return OCELOT_INVALID_INPUT;
                    if (ocelot::spans_overlap(pptr, sync->cfg.page_bytes, sync->arena_base, sync->plan.workspace_bytes) ||
                        (mt_scratch_bytes > 0u && ocelot::spans_overlap(pptr, sync->cfg.page_bytes, sync->bound_exec.scratch, mt_scratch_bytes))) {
                        return OCELOT_INVALID_INPUT;
                    }
                }

                uint8_t* const rp = sync->scratch_repr0;
                ocelot::page_compute_repr(sync, pno, static_cast<const uint8_t*>(pptr), rp);
                uint64_t wt = 0ULL, vlo = 0ULL, vhi = 0ULL;
                ocelot::page_derive_weight_and_vtc(sync->prf_val, pno, rp, rb, wt, vlo, vhi);

                size_t ins_pos = 0u;
                const int32_t existing = sync->local_index.find_slot(pno, &ins_pos);
                if (existing >= 0) {
                    ocelot::PageStoredMeta& lm = sync->local_meta[existing];
                    uint8_t* const old_r = sync->local_repr + static_cast<size_t>(existing) * rb;
                    ocelot::core_vtc128_accum(sync->local_vtc_lo, sync->local_vtc_hi, lm.vtc_lo, lm.vtc_hi, -1);
                    ocelot::page_accum_cell_walk(sync, sync->enc_cells, pno, lm.weight, old_r, -1);
                    lm.weight = wt;
                    lm.vtc_lo = vlo;
                    lm.vtc_hi = vhi;
                    memcpy(old_r, rp, rb);
                } else {
                    if (sync->local_used >= sync->cfg.max_pages) return OCELOT_CAPACITY;
                    const uint32_t idx = sync->local_used++;
                    sync->local_page_nos[idx] = pno;
                    sync->local_index.slots[ins_pos] = static_cast<int32_t>(idx);
                    sync->local_index.active_count++;
                    ocelot::PageStoredMeta& lm = sync->local_meta[idx];
                    lm.weight = wt;
                    lm.vtc_lo = vlo;
                    lm.vtc_hi = vhi;
                    lm.active = 1u;
                    lm.peeled = 0u;
                    memcpy(sync->local_repr + static_cast<size_t>(idx) * rb, rp, rb);
                }
                ocelot::core_vtc128_accum(sync->local_vtc_lo, sync->local_vtc_hi, vlo, vhi, +1);
                ocelot::page_accum_cell_walk(sync, sync->enc_cells, pno, wt, rp, +1);
            }
        }
        base += chunk;
    }

    sync->diff_vtc_lo = sync->local_vtc_lo;
    sync->diff_vtc_hi = sync->local_vtc_hi;
    return OCELOT_OK;
}

ocelot_status_t ocelot_page_sync_emit_sketch(
    ocelot_page_sync_t *sync,
    uint32_t cell_start,
    uint32_t cell_count,
    void *dst,
    size_t dst_bytes,
    size_t *written_out)
{
    if (!sync || !dst || !written_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(sync->arena_base, sync->plan.workspace_bytes, dst, dst_bytes) ||
        ocelot::spans_overlap(sync->arena_base, sync->plan.workspace_bytes, written_out, sizeof(*written_out)) ||
        ocelot::spans_overlap(dst, dst_bytes, written_out, sizeof(*written_out))) {
        return OCELOT_INVALID_INPUT;
    }
    *written_out = 0u;
    if (cell_count == 0u ||
        static_cast<uint64_t>(cell_start) + static_cast<uint64_t>(cell_count) > static_cast<uint64_t>(sync->cfg.max_cells)) {
        return OCELOT_INVALID_SIZE;
    }

    const size_t hdr_bytes = (cell_start == 0u) ? 48u : 20u;
    const size_t need_bytes = hdr_bytes + static_cast<size_t>(cell_count) * sync->cfg.wire_cell_bytes;
    if (dst_bytes < need_bytes) return OCELOT_BUFFER_TOO_SMALL;

    uint8_t* p = static_cast<uint8_t*>(dst);
    if (cell_start == 0u) {
        ocelot::core_store_le32(p + 0u, OCELOT_PAGE_WIRE_MAGIC_SKETCH);
        p[4] = OCELOT_PAGE_WIRE_MAJOR;
        p[5] = OCELOT_PAGE_WIRE_MINOR;
        p[6] = sync->cfg.wire_mode_flags;
        p[7] = static_cast<uint8_t>(sync->cfg.correct_t);
        p[8] = static_cast<uint8_t>(sync->cfg.page_bytes & 0xFFu);
        p[9] = static_cast<uint8_t>((sync->cfg.page_bytes >> 8u) & 0xFFu);
        p[10] = 0u;
        p[11] = 0u;
        ocelot::core_store_le32(p + 12u, cell_count);
        memcpy(p + 16u, sync->cfg.session_id, 16u);
        ocelot::core_store_le64(p + 32u, sync->local_vtc_lo);
        ocelot::core_store_le64(p + 40u, sync->local_vtc_hi);
        p += 48u;
    } else {
        ocelot::core_store_le32(p + 0u, OCELOT_PAGE_WIRE_MAGIC_SKETCH);
        p[4] = 0x21u; /* Continuation v2.0 marker */
        p[5] = sync->cfg.wire_mode_flags;
        p[6] = static_cast<uint8_t>(sync->cfg.correct_t);
        p[7] = static_cast<uint8_t>(sync->cfg.page_bytes >> 10u);
        ocelot::core_store_le32(p + 8u, cell_start);
        ocelot::core_store_le32(p + 12u, cell_count);
        memcpy(p + 16u, sync->cfg.session_id, 4u);
        p += 20u;
    }

    const uint32_t stride = sync->cfg.ram_cell_stride;
    const uint32_t wcb    = sync->cfg.wire_cell_bytes;
    const uint32_t rb     = sync->cfg.repr_bytes;
    for (uint32_t i = 0u; i < cell_count; ++i) {
        const uint8_t* const cp = sync->enc_cells + static_cast<size_t>(cell_start + i) * stride;
        const auto* const h = reinterpret_cast<const ocelot::OcelotKvCellRamHdr*>(cp);
        uint8_t* const wp = p + static_cast<size_t>(i) * wcb;
        ocelot::core_store_le32(wp + 0u, static_cast<uint32_t>(h->count));
        ocelot::core_store_le64(wp + 4u, h->s0);
        ocelot::core_store_le64(wp + 12u, h->s1);
        ocelot::core_store_le64(wp + 20u, h->s2);
        memcpy(wp + 28u, cp + 64u, rb);
    }

    *written_out = need_bytes;
    return OCELOT_OK;
}

ocelot_status_t ocelot_page_sync_build_patch(
    ocelot_page_sync_t *primary_sync,
    const void *sketch_frames,
    const size_t *frame_lengths,
    size_t frame_count,
    ocelot_page_lookup_fn_t primary_lookup_fn,
    void *primary_lookup_ctx,
    void *patch_dst,
    size_t patch_dst_bytes,
    size_t *patch_written_out)
{
    if (!primary_sync || !patch_dst || !patch_written_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(primary_sync->arena_base, primary_sync->plan.workspace_bytes, patch_dst, patch_dst_bytes) ||
        ocelot::spans_overlap(primary_sync->arena_base, primary_sync->plan.workspace_bytes, patch_written_out, sizeof(*patch_written_out)) ||
        ocelot::spans_overlap(patch_dst, patch_dst_bytes, patch_written_out, sizeof(*patch_written_out))) {
        return OCELOT_INVALID_INPUT;
    }
    *patch_written_out = 0u;
    if (primary_sync->cfg.mode != static_cast<uint32_t>(OCELOT_PAGE_MODE_PATCH_1RTT)) {
        return OCELOT_BAD_STATE;
    }
#if defined(__wasm__) || defined(__wasm32__)
    if (!primary_lookup_fn) {
        ocelot::WasmPageTableDesc wdesc{};
        if (ocelot::wasm_load_page_table_desc(primary_lookup_ctx, wdesc)) {
            primary_lookup_fn = &ocelot::wasm_builtin_page_lookup;
        }
    }
#endif
    if (!primary_lookup_fn) return OCELOT_INVALID_INPUT;

    if (frame_count > 0u) {
        if (!sketch_frames || !frame_lengths) return OCELOT_INVALID_INPUT;
        size_t flens_bytes = 0u;
        if (!ocelot::ArenaSlicer::mul_checked(frame_count, sizeof(size_t), flens_bytes)) return OCELOT_INVALID_SIZE;
        if (ocelot::spans_overlap(frame_lengths, flens_bytes, patch_dst, patch_dst_bytes) ||
            ocelot::spans_overlap(frame_lengths, flens_bytes, primary_sync->arena_base, primary_sync->plan.workspace_bytes) ||
            ocelot::spans_overlap(frame_lengths, flens_bytes, patch_written_out, sizeof(*patch_written_out))) {
            return OCELOT_INVALID_INPUT;
        }
        size_t total_sketch = 0u;
        for (size_t f = 0u; f < frame_count; ++f) {
            const size_t flen = frame_lengths[f];
            if (flen == 0u) return OCELOT_INVALID_SIZE;
            if (!ocelot::page_add_checked(total_sketch, flen, total_sketch)) return OCELOT_INVALID_SIZE;
        }
        if (ocelot::spans_overlap(sketch_frames, total_sketch, patch_dst, patch_dst_bytes) ||
            ocelot::spans_overlap(sketch_frames, total_sketch, primary_sync->arena_base, primary_sync->plan.workspace_bytes) ||
            ocelot::spans_overlap(sketch_frames, total_sketch, patch_written_out, sizeof(*patch_written_out))) {
            return OCELOT_INVALID_INPUT;
        }
        const uint8_t* cur = static_cast<const uint8_t*>(sketch_frames);
        for (size_t f = 0u; f < frame_count; ++f) {
            const size_t flen = frame_lengths[f];
            const ocelot_status_t ist = ocelot::page_ingest_sketch_frame(primary_sync, cur, flen);
            if (ist != OCELOT_OK) return ist;
            cur += flen;
        }
    }

    const ocelot_status_t pst = ocelot::page_peel_and_verify(primary_sync);
    if (pst != OCELOT_OK) return pst;

    /* Serialize OCPD patch header (32 B) + entries + 16 B SipHash-2-4-128 integrity tag */
    if (patch_dst_bytes < 48u) return OCELOT_BUFFER_TOO_SMALL;

    /* B-BUG-P2-39: Preflight all primary page lookups before touching `patch_dst` */
    for (uint32_t i = 0u; i < primary_sync->peeled_count; ++i) {
        const ocelot::PagePeeledItem& pi = primary_sync->peeled_items[i];
        if (pi.delta_cnt == +1) continue;
        const void* chk_page_a = nullptr;
        const ocelot_status_t lst = primary_lookup_fn(primary_lookup_ctx, pi.page_no, &chk_page_a);
        if (lst != OCELOT_OK) return lst;
        if (!chk_page_a) return OCELOT_BAD_STATE;
        if (ocelot::spans_overlap(chk_page_a, primary_sync->cfg.page_bytes, primary_sync->arena_base, primary_sync->plan.workspace_bytes) ||
            ocelot::spans_overlap(chk_page_a, primary_sync->cfg.page_bytes, patch_dst, patch_dst_bytes)) {
            return OCELOT_INVALID_INPUT;
        }
    }

    uint8_t* const out_base = static_cast<uint8_t*>(patch_dst);
    size_t pos = 32u;

    const uint32_t pb = primary_sync->cfg.page_bytes;
    const uint32_t sb = primary_sync->cfg.subblock_bytes;
    const uint32_t srows = primary_sync->cfg.syndrome_rows; /* 2 * rescue_t */
    const uint32_t rb = primary_sync->cfg.repr_bytes;
    const bool digest_only = ((primary_sync->cfg.flags & OCELOT_PAGE_FLAG_DIGEST_ONLY) != 0u);

    uint32_t emitted_entries = 0u;

    for (uint32_t i = 0u; i < primary_sync->peeled_count; ++i) {
        const ocelot::PagePeeledItem& pi = primary_sync->peeled_items[i];
        const uint32_t pno = pi.page_no;

        if (pi.delta_cnt == +1) {
            /* Replica B had `pno`, Primary A does NOT -> DELETE on Replica B (8 B entry) */
            if (pos + 8u + 16u > patch_dst_bytes) return OCELOT_BUFFER_TOO_SMALL;
            ocelot::core_store_le32(out_base + pos + 0u, pno);
            out_base[pos + 4u] = ocelot::kPatchOpDelete;
            out_base[pos + 5u] = 0u;
            out_base[pos + 6u] = 0u;
            out_base[pos + 7u] = 0u;
            pos += 8u;
            ++emitted_entries;
            continue;
        }

        /* Primary A has `pno` (`cnt == -1` INSERT onto B, or `cnt == 0` MUTATE) */
        const void* raw_page_a = nullptr;
        const ocelot_status_t lst = primary_lookup_fn(primary_lookup_ctx, pno, &raw_page_a);
        if (lst != OCELOT_OK) return lst;
        if (!raw_page_a) return OCELOT_BAD_STATE;
        if (ocelot::spans_overlap(raw_page_a, pb, primary_sync->arena_base, primary_sync->plan.workspace_bytes) ||
            ocelot::spans_overlap(raw_page_a, pb, patch_dst, patch_dst_bytes)) {
            return OCELOT_INVALID_INPUT;
        }
        const uint8_t* const page_a = static_cast<const uint8_t*>(raw_page_a);

        if (pi.delta_cnt == -1) {
            /* New page INSERT: only 128-bit whole-page digest needed (`0` tags, `0` RS syndromes!) */
            uint8_t dig_a[16];
            primary_sync->kt->page_digest_tags_syndromes(
                &primary_sync->prf_content, pno, page_a, pb, 0u,
                dig_a, nullptr, nullptr);
            const bool all_z = ocelot::page_mem_is_zero(page_a, pb);
            if (all_z) {
                if (pos + 24u + 16u > patch_dst_bytes) return OCELOT_BUFFER_TOO_SMALL;
                ocelot::core_store_le32(out_base + pos + 0u, pno);
                out_base[pos + 4u] = ocelot::kPatchOpZeroPage;
                out_base[pos + 5u] = 0u; out_base[pos + 6u] = 0u; out_base[pos + 7u] = 0u;
                memcpy(out_base + pos + 8u, dig_a, 16u);
                pos += 24u;
            } else {
                if (pos + 24u + pb + 16u > patch_dst_bytes) return OCELOT_BUFFER_TOO_SMALL;
                ocelot::core_store_le32(out_base + pos + 0u, pno);
                out_base[pos + 4u] = ocelot::kPatchOpFull;
                out_base[pos + 5u] = 0u; out_base[pos + 6u] = 0u; out_base[pos + 7u] = 0u;
                memcpy(out_base + pos + 8u, dig_a, 16u);
                memcpy(out_base + pos + 24u, page_a, pb);
                pos += 24u + pb;
            }
            ++emitted_entries;
            continue;
        }

        /* Mutated page (`pi.delta_cnt == 0`) */
        uint8_t dig_a[16];
        uint8_t tags96_a[96];
        primary_sync->kt->page_digest_tags_syndromes(
            &primary_sync->prf_content, pno, page_a, pb, srows,
            dig_a, digest_only ? nullptr : tags96_a, primary_sync->scratch_sub_buf);

        const uint8_t* const rem_repr_b = primary_sync->peeled_repr_arena + static_cast<size_t>(pi.repr_idx) * rb;
        if (memcmp(dig_a, rem_repr_b, 16u) == 0) {
            /* Identical 128-bit whole-page digest -> 0 bytes emitted! */
            continue;
        }

        if (digest_only) {
            const size_t synd_bytes = static_cast<size_t>(srows) * sb;
            if (pos + 24u + synd_bytes + 16u > patch_dst_bytes) return OCELOT_BUFFER_TOO_SMALL;
            ocelot::core_store_le32(out_base + pos + 0u, pno);
            out_base[pos + 4u] = ocelot::kPatchOpSyndrome;
            out_base[pos + 5u] = static_cast<uint8_t>(srows);
            out_base[pos + 6u] = 0u; out_base[pos + 7u] = 0u;
            memcpy(out_base + pos + 8u, dig_a, 16u);
            memcpy(out_base + pos + 24u, primary_sync->scratch_sub_buf, synd_bytes);
            pos += 24u + synd_bytes;
            ++emitted_entries;
            continue;
        }

        uint16_t tags_a[64], tags_b[64];
        ocelot::page_unpack_tags12(tags96_a, tags_a);
        ocelot::page_unpack_tags12(rem_repr_b + 16u, tags_b);

        uint64_t dirty_mask = 0ULL;
        for (uint32_t j = 0u; j < 64u; ++j) {
            if (tags_a[j] != tags_b[j]) dirty_mask |= (1ULL << j);
        }
        const uint32_t e_cnt = ocelot::page_popcount64(dirty_mask);

        if (e_cnt <= ocelot::kPageMaxInlineSparse) {
            const size_t raw_bytes  = static_cast<size_t>(e_cnt) * sb;
            const size_t synd_bytes = static_cast<size_t>(srows) * sb;
            if (pos + 32u + raw_bytes + synd_bytes + 16u > patch_dst_bytes) return OCELOT_BUFFER_TOO_SMALL;

            ocelot::core_store_le32(out_base + pos + 0u, pno);
            out_base[pos + 4u] = ocelot::kPatchOpSparse;
            out_base[pos + 5u] = static_cast<uint8_t>(srows);
            out_base[pos + 6u] = static_cast<uint8_t>(e_cnt);
            out_base[pos + 7u] = 0u;
            ocelot::core_store_le64(out_base + pos + 8u, dirty_mask);
            memcpy(out_base + pos + 16u, dig_a, 16u);
            pos += 32u;

            uint64_t m = dirty_mask;
            while (m != 0ULL) {
                const uint32_t j = ocelot::sync_ctz64(m);
                memcpy(out_base + pos, page_a + static_cast<size_t>(j) * sb, sb);
                pos += sb;
                m &= (m - 1ULL);
            }
            memcpy(out_base + pos, primary_sync->scratch_sub_buf, synd_bytes);
            pos += synd_bytes;
        } else {
            /* Heavy B-tree page split (|E| > 28): send full page directly in 1.0 RTT! */
            if (pos + 24u + pb + 16u > patch_dst_bytes) return OCELOT_BUFFER_TOO_SMALL;
            ocelot::core_store_le32(out_base + pos + 0u, pno);
            out_base[pos + 4u] = ocelot::kPatchOpFull;
            out_base[pos + 5u] = 0u; out_base[pos + 6u] = 0u; out_base[pos + 7u] = 0u;
            memcpy(out_base + pos + 8u, dig_a, 16u);
            memcpy(out_base + pos + 24u, page_a, pb);
            pos += 24u + pb;
        }
        ++emitted_entries;
    }

    ocelot::core_store_le32(out_base + 0u, OCELOT_PAGE_WIRE_MAGIC_PATCH);
    out_base[4] = OCELOT_PAGE_WIRE_MAJOR;
    out_base[5] = OCELOT_PAGE_WIRE_MINOR;
    out_base[6] = primary_sync->cfg.wire_mode_flags;
    out_base[7] = static_cast<uint8_t>(primary_sync->cfg.correct_t);
    out_base[8] = static_cast<uint8_t>(pb & 0xFFu);
    out_base[9] = static_cast<uint8_t>((pb >> 8u) & 0xFFu);
    out_base[10] = 0u;
    out_base[11] = 0u;
    ocelot::core_store_le32(out_base + 12u, emitted_entries);
    memcpy(out_base + 16u, primary_sync->cfg.session_id, 16u);

    uint64_t mac_lo = 0ULL, mac_hi = 0ULL;
    ocelot::page_siphash24_128(
        primary_sync->prf_val.sip_vtc_k0, primary_sync->prf_val.sip_vtc_k1,
        0x4F435044u, emitted_entries, out_base, pos, mac_lo, mac_hi);
    ocelot::core_store_le64(out_base + pos + 0u, mac_lo);
    ocelot::core_store_le64(out_base + pos + 8u, mac_hi);
    pos += 16u;

    *patch_written_out = pos;
    return OCELOT_OK;
}

ocelot_status_t ocelot_page_sync_apply(
    ocelot_page_sync_t *replica_sync,
    const void *wire_data,
    size_t wire_bytes,
    ocelot_page_lookup_fn_t replica_lookup_fn,
    void *replica_lookup_ctx,
    ocelot_page_result_t *result_out)
{
    if (!replica_sync || !wire_data || !result_out) return OCELOT_INVALID_INPUT;
#if defined(__wasm__) || defined(__wasm32__)
    if (!replica_lookup_fn) {
        ocelot::WasmPageTableDesc wdesc{};
        if (ocelot::wasm_load_page_table_desc(replica_lookup_ctx, wdesc)) {
            replica_lookup_fn = &ocelot::wasm_builtin_page_lookup;
        }
    }
#endif
    if (ocelot::spans_overlap(replica_sync->arena_base, replica_sync->plan.workspace_bytes, result_out, sizeof(*result_out)) ||
        ocelot::spans_overlap(replica_sync->arena_base, replica_sync->plan.workspace_bytes, wire_data, wire_bytes) ||
        ocelot::spans_overlap(wire_data, wire_bytes, result_out, sizeof(*result_out))) {
        return OCELOT_INVALID_INPUT;
    }

    const uint32_t pb = replica_sync->cfg.page_bytes;
    const uint32_t sb = replica_sync->cfg.subblock_bytes;

    if (replica_sync->cfg.mode == static_cast<uint32_t>(OCELOT_PAGE_MODE_PATCH_1RTT)) {
        if (wire_bytes < 48u) return OCELOT_CORRUPT;
        const uint8_t* const buf = static_cast<const uint8_t*>(wire_data);
        if (ocelot::core_load_le32(buf) != OCELOT_PAGE_WIRE_MAGIC_PATCH) return OCELOT_CORRUPT;
        if (buf[4] != OCELOT_PAGE_WIRE_MAJOR || buf[5] != OCELOT_PAGE_WIRE_MINOR) return OCELOT_UNSUPPORTED_VERSION;
        if (buf[6] != replica_sync->cfg.wire_mode_flags || buf[7] != replica_sync->cfg.correct_t) {
            return OCELOT_UNSUPPORTED_PROFILE;
        }
        const uint16_t wire_pb  = static_cast<uint16_t>(buf[8] | (static_cast<uint16_t>(buf[9]) << 8u));
        const uint16_t wire_rsv = static_cast<uint16_t>(buf[10] | (static_cast<uint16_t>(buf[11]) << 8u));
        if (wire_rsv != 0u) return OCELOT_RESERVED_NONZERO;
        if (wire_pb != pb) return OCELOT_UNSUPPORTED_PROFILE;
        if (memcmp(buf + 16u, replica_sync->cfg.session_id, 16u) != 0) return OCELOT_SESSION_MISMATCH;

        const uint32_t entry_count = ocelot::core_load_le32(buf + 12u);
        if (entry_count > replica_sync->cfg.max_dirty_pages) return OCELOT_CAPACITY;

        const size_t body_end = wire_bytes - 16u;
        uint64_t exp_lo = 0ULL, exp_hi = 0ULL;
        ocelot::page_siphash24_128(
            replica_sync->prf_val.sip_vtc_k0, replica_sync->prf_val.sip_vtc_k1,
            0x4F435044u, entry_count, buf, body_end, exp_lo, exp_hi);
        if (exp_lo != ocelot::core_load_le64(buf + body_end) ||
            exp_hi != ocelot::core_load_le64(buf + body_end + 8u)) {
            return OCELOT_CORRUPT;
        }

        size_t pos = 32u;
        size_t act_cnt = 0u, heal_cnt = 0u, del_cnt = 0u, fetch_cnt = 0u;
        uint32_t prev_pno = 0u;

        for (uint32_t e = 0u; e < entry_count; ++e) {
            if (pos + 8u > body_end) return OCELOT_CORRUPT;
            const uint32_t pno = ocelot::core_load_le32(buf + pos + 0u);
            if (e > 0u && pno <= prev_pno) return OCELOT_CORRUPT;
            prev_pno = pno;
            const uint8_t  op  = buf[pos + 4u];

            ocelot_page_action_t& act = replica_sync->actions[act_cnt];
            memset(&act, 0, sizeof(act));
            act.page_no = pno;
            act.healed_offset = UINT32_MAX;

            if (op == ocelot::kPatchOpDelete) {
                if (buf[pos + 5u] != 0u || buf[pos + 6u] != 0u || buf[pos + 7u] != 0u) return OCELOT_CORRUPT;
                pos += 8u;
                act.op = static_cast<uint8_t>(OCELOT_PAGE_OP_DELETE);
                ++del_cnt;
                ++act_cnt;
                continue;
            }

            if (op == ocelot::kPatchOpFull || op == ocelot::kPatchOpZeroPage) {
                if (pos + 24u > body_end) return OCELOT_CORRUPT;
                const uint8_t* const target_dig = buf + pos + 8u;
                pos += 24u;

                uint8_t* const dst_page = replica_sync->healed_arena + heal_cnt * pb;
                if (op == ocelot::kPatchOpZeroPage) {
                    memset(dst_page, 0, pb);
                } else {
                    if (pos + pb > body_end) return OCELOT_CORRUPT;
                    memcpy(dst_page, buf + pos, pb);
                    pos += pb;
                }

                uint8_t chk_dig[16];
                replica_sync->kt->page_digest_tags_syndromes(
                    &replica_sync->prf_content, pno, dst_page, pb, 0u, chk_dig, nullptr, nullptr);
                if (memcmp(chk_dig, target_dig, 16u) != 0) return OCELOT_CORRUPT;

                act.op = static_cast<uint8_t>(OCELOT_PAGE_OP_HEALED);
                act.healed_offset = static_cast<uint32_t>(heal_cnt * pb);
                act.dirty_subblocks = 64u;
                memcpy(act.target_digest128, target_dig, 16u);
                ++heal_cnt;
                ++act_cnt;
                continue;
            }

            if (op == ocelot::kPatchOpSparse) {
                if (pos + 32u > body_end) return OCELOT_CORRUPT;
                const uint32_t srows = buf[pos + 5u];
                const uint32_t e_cnt = buf[pos + 6u];
                const uint64_t dmask = ocelot::core_load_le64(buf + pos + 8u);
                const uint8_t* const target_dig = buf + pos + 16u;
                if (buf[pos + 7u] != 0u || srows != replica_sync->cfg.syndrome_rows ||
                    e_cnt != ocelot::page_popcount64(dmask) || e_cnt > ocelot::kPageMaxInlineSparse) {
                    return OCELOT_CORRUPT;
                }
                pos += 32u;

                const size_t raw_bytes  = static_cast<size_t>(e_cnt) * sb;
                const size_t synd_bytes = static_cast<size_t>(srows) * sb;
                if (pos + raw_bytes + synd_bytes > body_end) return OCELOT_CORRUPT;

                if (!replica_lookup_fn) return OCELOT_INVALID_INPUT;
                const void* raw_loc = nullptr;
                const ocelot_status_t lst = replica_lookup_fn(replica_lookup_ctx, pno, &raw_loc);
                if (lst != OCELOT_OK) return lst;
                if (!raw_loc) return OCELOT_BAD_STATE;
                if (ocelot::spans_overlap(raw_loc, pb, replica_sync->arena_base, replica_sync->plan.workspace_bytes)) {
                    return OCELOT_INVALID_INPUT;
                }

                uint8_t* const dst_page = replica_sync->healed_arena + heal_cnt * pb;
                memcpy(dst_page, raw_loc, pb);

                uint64_t m = dmask;
                while (m != 0ULL) {
                    const uint32_t j = ocelot::sync_ctz64(m);
                    memcpy(dst_page + static_cast<size_t>(j) * sb, buf + pos, sb);
                    pos += sb;
                    m &= (m - 1ULL);
                }
                const uint8_t* const wire_synd = buf + pos;
                pos += synd_bytes;

                uint8_t chk_dig[16];
                uint8_t* const cur_synd = replica_sync->scratch_page0; /* >= 4096 B >= 4 * 256 B */
                replica_sync->kt->page_digest_tags_syndromes(
                    &replica_sync->prf_content, pno, dst_page, pb, srows, chk_dig, nullptr, cur_synd);

                bool sparse_ok = true;
                uint8_t coll_healed = 0u;
                if (memcmp(chk_dig, target_dig, 16u) != 0) {
                    /* Accidental 12-bit sub-block tag collision! Rescue via 2t GF(256) 0x11D Cauchy syndromes;
                     * if > t sub-blocks collided on this page, downgrade only this page to NEEDS_FULL_FETCH! */
                    uint8_t* const delta_synd = replica_sync->scratch_page1;
                    ocelot::page_mem_xor_to(delta_synd, wire_synd, cur_synd, synd_bytes);
                    uint64_t rescue_mask = 0ULL;
                    uint8_t* delta_ptrs[8] = {};
                    sparse_ok = ocelot::page_solve_subblocks_0x11d(
                        replica_sync->kt, delta_synd, srows, sb,
                        replica_sync->scratch_sub_buf, rescue_mask, delta_ptrs);
                    if (sparse_ok) {
                        uint64_t rm = rescue_mask;
                        uint32_t k = 0u;
                        while (rm != 0ULL) {
                            const uint32_t j = ocelot::sync_ctz64(rm);
                            uint8_t* const sb_dst = dst_page + static_cast<size_t>(j) * sb;
                            const uint8_t* const sb_del = delta_ptrs[k++];
                            ocelot::page_mem_xor(sb_dst, sb_del, sb);
                            rm &= (rm - 1ULL);
                        }
                        coll_healed = static_cast<uint8_t>(k);

                        replica_sync->kt->page_digest_tags_syndromes(
                            &replica_sync->prf_content, pno, dst_page, pb, 0u, chk_dig, nullptr, nullptr);
                        sparse_ok = (memcmp(chk_dig, target_dig, 16u) == 0);
                    }
                }

                if (sparse_ok) {
                    act.op = static_cast<uint8_t>(OCELOT_PAGE_OP_HEALED);
                    act.healed_offset = static_cast<uint32_t>(heal_cnt * pb);
                    act.dirty_subblocks = static_cast<uint8_t>(e_cnt + coll_healed);
                    act.collision_healed = coll_healed;
                    memcpy(act.target_digest128, target_dig, 16u);
                    ++heal_cnt;
                } else {
                    act.op = static_cast<uint8_t>(OCELOT_PAGE_OP_NEEDS_FULL_FETCH);
                    memcpy(act.target_digest128, target_dig, 16u);
                    replica_sync->needs_fetch_actions[fetch_cnt++] = act;
                }
                ++act_cnt;
                continue;
            }

            if (op == ocelot::kPatchOpSyndrome) {
                if (pos + 24u > body_end) return OCELOT_CORRUPT;
                const uint32_t srows = buf[pos + 5u];
                const uint8_t* const target_dig = buf + pos + 8u;
                if (srows != replica_sync->cfg.syndrome_rows) return OCELOT_CORRUPT;
                pos += 24u;
                const size_t synd_bytes = static_cast<size_t>(srows) * sb;
                if (pos + synd_bytes > body_end) return OCELOT_CORRUPT;
                const uint8_t* const wire_synd = buf + pos;
                pos += synd_bytes;

                if (!replica_lookup_fn) return OCELOT_INVALID_INPUT;
                const void* raw_loc = nullptr;
                const ocelot_status_t lst = replica_lookup_fn(replica_lookup_ctx, pno, &raw_loc);
                if (lst != OCELOT_OK) return lst;
                if (!raw_loc) return OCELOT_BAD_STATE;
                if (ocelot::spans_overlap(raw_loc, pb, replica_sync->arena_base, replica_sync->plan.workspace_bytes)) {
                    return OCELOT_INVALID_INPUT;
                }

                uint8_t* const dst_page = replica_sync->healed_arena + heal_cnt * pb;
                memcpy(dst_page, raw_loc, pb);

                uint8_t loc_dig[16];
                uint8_t* const cur_synd = replica_sync->scratch_page0;
                replica_sync->kt->page_digest_tags_syndromes(
                    &replica_sync->prf_content, pno, dst_page, pb, srows, loc_dig, nullptr, cur_synd);

                uint8_t* const delta_synd = replica_sync->scratch_page1;
                ocelot::page_mem_xor_to(delta_synd, wire_synd, cur_synd, synd_bytes);
                uint64_t rmask = 0ULL;
                uint8_t* delta_ptrs[8] = {};
                bool ok = ocelot::page_solve_subblocks_0x11d(
                    replica_sync->kt, delta_synd, srows, sb, replica_sync->scratch_sub_buf, rmask, delta_ptrs);
                if (ok) {
                    uint64_t rm = rmask;
                    uint32_t k = 0u;
                    while (rm != 0ULL) {
                        const uint32_t j = ocelot::sync_ctz64(rm);
                        uint8_t* const sb_dst = dst_page + static_cast<size_t>(j) * sb;
                        const uint8_t* const sb_del = delta_ptrs[k++];
                        ocelot::page_mem_xor(sb_dst, sb_del, sb);
                        rm &= (rm - 1ULL);
                    }
                    uint8_t chk_dig[16];
                    replica_sync->kt->page_digest_tags_syndromes(
                        &replica_sync->prf_content, pno, dst_page, pb, 0u, chk_dig, nullptr, nullptr);
                    ok = (memcmp(chk_dig, target_dig, 16u) == 0);
                }
                if (ok) {
                    act.op = static_cast<uint8_t>(OCELOT_PAGE_OP_HEALED);
                    act.healed_offset = static_cast<uint32_t>(heal_cnt * pb);
                    act.dirty_subblocks = static_cast<uint8_t>(ocelot::page_popcount64(rmask));
                    memcpy(act.target_digest128, target_dig, 16u);
                    ++heal_cnt;
                } else {
                    act.op = static_cast<uint8_t>(OCELOT_PAGE_OP_NEEDS_FULL_FETCH);
                    memcpy(act.target_digest128, target_dig, 16u);
                    replica_sync->needs_fetch_actions[fetch_cnt++] = act;
                }
                ++act_cnt;
                continue;
            }

            return OCELOT_CORRUPT;
        }

        if (pos != body_end) return OCELOT_CORRUPT;

        ocelot::page_sort_actions(replica_sync->actions, act_cnt);
        ocelot::page_sort_actions(replica_sync->needs_fetch_actions, fetch_cnt);
        replica_sync->action_count = act_cnt;
        replica_sync->healed_count = heal_cnt;
        replica_sync->deleted_count = del_cnt;
        replica_sync->needs_fetch_count = fetch_cnt;

        ocelot_page_result_t res{};
        res.actions                = replica_sync->actions;
        res.action_count           = act_cnt;
        res.healed_pages           = replica_sync->healed_arena;
        res.healed_count           = heal_cnt;
        res.deleted_count          = del_cnt;
        res.needs_full_fetch       = replica_sync->needs_fetch_actions;
        res.needs_full_fetch_count = fetch_cnt;
        *result_out = res;
        return OCELOT_OK;
    }

    /* `OCELOT_PAGE_MODE_ONEWAY_0RTT`: Ingest 0-RTT syndrome sketch frame & peel/heal inline! */
    const ocelot_status_t ist = ocelot::page_ingest_sketch_frame(
        replica_sync, static_cast<const uint8_t*>(wire_data), wire_bytes);
    if (ist != OCELOT_OK) return ist;

    const ocelot_status_t pst = ocelot::page_peel_and_verify(replica_sync);
    if (pst != OCELOT_OK) return pst;

    const uint32_t srows = replica_sync->cfg.syndrome_rows;
    const uint32_t rb    = replica_sync->cfg.repr_bytes;
    const size_t synd_bytes = static_cast<size_t>(srows) * sb;

    size_t act_cnt = 0u, heal_cnt = 0u, del_cnt = 0u, fetch_cnt = 0u;

    for (uint32_t i = 0u; i < replica_sync->peeled_count; ++i) {
        const ocelot::PagePeeledItem& pi = replica_sync->peeled_items[i];
        const uint32_t pno = pi.page_no;

        ocelot_page_action_t& act = replica_sync->actions[act_cnt];
        memset(&act, 0, sizeof(act));
        act.page_no = pno;
        act.healed_offset = UINT32_MAX;

        if (pi.delta_cnt == -1) {
            /* Present on Replica B, absent on Primary A -> DELETE */
            act.op = static_cast<uint8_t>(OCELOT_PAGE_OP_DELETE);
            ++del_cnt;
            ++act_cnt;
            continue;
        }

        const uint8_t* const rem_repr = replica_sync->peeled_repr_arena + static_cast<size_t>(pi.repr_idx) * rb;
        const uint8_t* const target_dig = rem_repr;
        const uint8_t* const synd_a     = rem_repr + 16u;

        if (pi.delta_cnt == +1) {
            /* Brand-new page INSERT: check if it has <= t non-zero sub-blocks relative to all-zero base! */
            uint8_t* const dst_page = replica_sync->healed_arena + heal_cnt * pb;
            memset(dst_page, 0, pb);

            uint64_t rmask = 0ULL;
            uint8_t* delta_ptrs[8] = {};
            bool healed_from_zero = ocelot::page_solve_subblocks_0x11d(
                replica_sync->kt, synd_a, srows, sb, replica_sync->scratch_sub_buf, rmask, delta_ptrs);
            if (healed_from_zero) {
                uint64_t rm = rmask;
                uint32_t k = 0u;
                while (rm != 0ULL) {
                    const uint32_t j = ocelot::sync_ctz64(rm);
                    memcpy(dst_page + static_cast<size_t>(j) * sb, delta_ptrs[k++], sb);
                    rm &= (rm - 1ULL);
                }
                uint8_t chk_dig[16];
                replica_sync->kt->page_digest_tags_syndromes(
                    &replica_sync->prf_content, pno, dst_page, pb, 0u, chk_dig, nullptr, nullptr);
                healed_from_zero = (memcmp(chk_dig, target_dig, 16u) == 0);
            }
            if (healed_from_zero) {
                act.op = static_cast<uint8_t>(OCELOT_PAGE_OP_HEALED);
                act.healed_offset = static_cast<uint32_t>(heal_cnt * pb);
                act.dirty_subblocks = static_cast<uint8_t>(ocelot::page_popcount64(rmask));
                memcpy(act.target_digest128, target_dig, 16u);
                ++heal_cnt;
            } else {
                act.op = static_cast<uint8_t>(OCELOT_PAGE_OP_NEEDS_FULL_FETCH);
                memcpy(act.target_digest128, target_dig, 16u);
                replica_sync->needs_fetch_actions[fetch_cnt++] = act;
            }
            ++act_cnt;
            continue;
        }

        /* `pi.delta_cnt == 0`: Mutated page (`X_A != X_B`). Note `local_repr` ALREADY holds `Y(X_B)`! */
        const uint8_t* const loc_repr = replica_sync->local_repr + static_cast<size_t>(pi.local_idx) * rb;
        if (memcmp(target_dig, loc_repr, 16u) == 0) {
            continue;
        }
        const uint8_t* const synd_b = loc_repr + 16u;
        uint8_t* const delta_synd = replica_sync->scratch_page1;
        ocelot::page_mem_xor_to(delta_synd, synd_a, synd_b, synd_bytes);

        uint64_t dirty_mask = 0ULL;
        uint8_t* delta_ptrs[8] = {};
        bool solved = ocelot::page_solve_subblocks_0x11d(
            replica_sync->kt, delta_synd, srows, sb, replica_sync->scratch_sub_buf, dirty_mask, delta_ptrs);

        if (solved) {
            if (!replica_lookup_fn) return OCELOT_INVALID_INPUT;
            const void* raw_loc = nullptr;
            const ocelot_status_t lst = replica_lookup_fn(replica_lookup_ctx, pno, &raw_loc);
            if (lst != OCELOT_OK) return lst;
            if (!raw_loc) return OCELOT_BAD_STATE;
            if (ocelot::spans_overlap(raw_loc, pb, replica_sync->arena_base, replica_sync->plan.workspace_bytes)) {
                return OCELOT_INVALID_INPUT;
            }

            uint8_t* const dst_page = replica_sync->healed_arena + heal_cnt * pb;
            memcpy(dst_page, raw_loc, pb);

            uint64_t dm = dirty_mask;
            uint32_t k = 0u;
            while (dm != 0ULL) {
                const uint32_t j = ocelot::sync_ctz64(dm);
                uint8_t* const sb_dst = dst_page + static_cast<size_t>(j) * sb;
                const uint8_t* const sb_del = delta_ptrs[k++];
                ocelot::page_mem_xor(sb_dst, sb_del, sb);
                dm &= (dm - 1ULL);
            }

            uint8_t chk_dig[16];
            replica_sync->kt->page_digest_tags_syndromes(
                &replica_sync->prf_content, pno, dst_page, pb, 0u, chk_dig, nullptr, nullptr);
            solved = (memcmp(chk_dig, target_dig, 16u) == 0);
        }

        if (solved) {
            act.op = static_cast<uint8_t>(OCELOT_PAGE_OP_HEALED);
            act.healed_offset = static_cast<uint32_t>(heal_cnt * pb);
            act.dirty_subblocks = static_cast<uint8_t>(ocelot::page_popcount64(dirty_mask));
            memcpy(act.target_digest128, target_dig, 16u);
            ++heal_cnt;
        } else {
            /* Zero-Stall Heavy-Split Theorem: `u > t` dirty sub-blocks already peeled cleanly
             * via raw `Y(X_A) ^ Y(X_B)` with 0 cascade stall -> report in `needs_full_fetch`! */
            act.op = static_cast<uint8_t>(OCELOT_PAGE_OP_NEEDS_FULL_FETCH);
            memcpy(act.target_digest128, target_dig, 16u);
            replica_sync->needs_fetch_actions[fetch_cnt++] = act;
        }
        ++act_cnt;
    }

    replica_sync->action_count = act_cnt;
    replica_sync->healed_count = heal_cnt;
    replica_sync->deleted_count = del_cnt;
    replica_sync->needs_fetch_count = fetch_cnt;

    ocelot_page_result_t res{};
    res.actions                = replica_sync->actions;
    res.action_count           = act_cnt;
    res.healed_pages           = replica_sync->healed_arena;
    res.healed_count           = heal_cnt;
    res.deleted_count          = del_cnt;
    res.needs_full_fetch       = replica_sync->needs_fetch_actions;
    res.needs_full_fetch_count = fetch_cnt;
    *result_out = res;
    return OCELOT_OK;
}

} /* extern "C" */

#if defined(OCELOT_SWIFTPM) && defined(__clang__)
#  if defined(__aarch64__) || defined(_M_ARM64) || defined(__x86_64__) || defined(_M_X64)
#    pragma clang attribute pop
#  endif
#endif

OCELOT_SWIFTPM_BASELINE_END
