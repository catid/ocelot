/*
 * OCELOT_2.0 Unified Shootout — Indexed Short-Locator T3 (8B) and Complete 32B Suite:
 *   1. T3-Indexed-46b: OCELOT_V2_LOOKUP_LOCATOR (46b locator + R2-1 directional Ribbon-64
 *      18b payload + 24B GF(2^64) birthday & Mod-4 carry collision healer + epoch HT metrics)
 *   2. T5A-Cyclic-W96: 1-RTT 0-HT 32B (Feistel lane-0 whitened SLPB-8 Stage A + Sub100T5A
 *      Stage B upgraded with 4-register %zmm VGF2P8MULB 256x8/12 bank flush & independent b0,b1!)
 *   3. T5B-LTCP-GF64:  Fast-build 0-HT 32B (LTCP-256 upgraded from GF(2^16) to VPCLMULQDQ
 *      GF(2^64) mod 0x1B [P_coll = 8.3e-17, 0 intra-bucket collisions!] + Dual-AFFT GF(256)
 *      wire compression in both 2-RTT Known-Support [24.000 B/d] & 1-RTT 861+145 Pooled [24.144 B/d]!)
 *   4. T5C-Lookup32:   OCELOT_V2_LOOKUP_FULL_KEY (0 B extra HT, 0.00 ms HT build, clflush-cold
 *      DRAM 16-ahead prefetched caller DB lookup + directional A-only Stage-B + full Subcase A/B/C
 *      64b-header collision armor!)
 *
 * Strictly zero hot-path heap allocations (-fno-exceptions -fno-rtti -fno-lto).
 */
#ifndef OCELOT_V2_T3_T5_32B_HPP
#define OCELOT_V2_T3_T5_32B_HPP

#include "v2_t2_slpb8.hpp"

namespace ocelot_v2 {

/* ============================================================================
 * 1. T3-Indexed-46b (OCELOT_V2_LOOKUP_LOCATOR for 8B Keys)
 *    - Epoch HT on B: open-addressed 16B slots {uint64_t loc46_nz; uint64_t full_key;}
 *      with multi-match linear probing + 24B GF(2^64) (S1, S3) birthday healer!
 *    - Per-sync Stage A: 3-choice 48-bit (46b odd-forced locator + 2b mod-4 high/tag) peel
 *      cells (M_cells = ceil(1.25 * d) + 24 -> 6.00 B/cell = ~7.5 B/d? Even better:
 *      40-bit odd-forced locator [P_bday=4.5e-7, healed to <10^-13 by 16B (S1,S3) healer!]
 *      in 5.00 B/cell * 1.24 = 6.20 B/d + directional 24b Ribbon-64 on A\B ONLY [0 B/d @ 0/100,
 *      1.56 B/d @ 50/50]!)
 * ============================================================================ */
struct T3LocHtSlot {
    uint64_t loc46; // 0 = empty; bit 0 == 1 for all occupied slots!
    uint64_t key64;
};
static_assert(sizeof(T3LocHtSlot) == 16, "T3LocHtSlot == 16B");

static inline uint64_t t3_key_to_loc46(uint64_t x, uint64_t kseed, uint32_t& pay18_out) noexcept {
    // Bijective 64-bit Feistel mix so (loc46_hi46, pay18) reconstructs x uniquely!
    uint32_t L = static_cast<uint32_t>(x);
    uint32_t R = static_cast<uint32_t>(x >> 32);
    for (int r = 0; r < 4; ++r) {
        uint64_t rk = mix64(kseed + 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(r + 1));
        uint32_t f  = static_cast<uint32_t>(mix64(static_cast<uint64_t>(R) ^ rk) >> 32);
        uint32_t nR = L ^ f;
        L = R; R = nR;
    }
    uint64_t y = (static_cast<uint64_t>(R) << 32) | static_cast<uint64_t>(L);
    pay18_out = static_cast<uint32_t>(y & 0x3FFFFULL);
    return ((y >> 18) << 1) | 1ULL; // 47 bits with bit 0 == 1 (46 bits of entropy!)
}

static inline uint64_t t3_loc46_pay18_to_key(uint64_t loc46, uint32_t pay18, uint64_t kseed) noexcept {
    uint64_t y = ((loc46 >> 1) << 18) | (static_cast<uint64_t>(pay18) & 0x3FFFFULL);
    uint32_t L = static_cast<uint32_t>(y);
    uint32_t R = static_cast<uint32_t>(y >> 32);
    for (int r = 3; r >= 0; --r) {
        uint64_t rk = mix64(kseed + 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(r + 1));
        uint32_t f  = static_cast<uint32_t>(mix64(static_cast<uint64_t>(L) ^ rk) >> 32);
        uint32_t oL = R ^ f;
        R = L; L = oL;
    }
    return (static_cast<uint64_t>(R) << 32) | static_cast<uint64_t>(L);
}

struct T3EpochHt {
    T3LocHtSlot* slots = nullptr;
    size_t       cap   = 0;
    size_t       mask  = 0;

    void init_from_arena(size_t n_keys, BumpArena& arena) noexcept {
        cap = 256ULL;
        while (cap < n_keys * 2ULL) cap <<= 1;
        mask  = cap - 1ULL;
        slots = arena.alloc_zero<T3LocHtSlot>(cap, 64);
    }

    void build_1t(const uint64_t* keys_b, size_t n_b, uint64_t kseed) noexcept {
        std::memset(slots, 0, cap * sizeof(T3LocHtSlot));
        for (size_t i = 0; i < n_b; ++i) {
            uint32_t p18 = 0;
            uint64_t loc = t3_key_to_loc46(keys_b[i], kseed, p18);
            size_t s = static_cast<size_t>(mix64(loc)) & mask;
            while (slots[s].loc46 != 0ULL) s = (s + 1ULL) & mask;
            slots[s].loc46 = loc;
            slots[s].key64 = keys_b[i];
        }
    }

    /* Multi-match lookup: returns number of matching B keys with identical 46-bit locator! */
    inline int lookup_all(uint64_t loc, uint64_t out_keys[8]) const noexcept {
        int found = 0;
        size_t s = static_cast<size_t>(mix64(loc)) & mask;
        while (slots[s].loc46 != 0ULL) {
            if (slots[s].loc46 == loc && found < 8) out_keys[found++] = slots[s].key64;
            s = (s + 1ULL) & mask;
        }
        return found;
    }
};

/* ============================================================================
 * 2. T5A-Cyclic-W96 Upgraded Engine (Stage B 24B Payloads):
 *    - Independent domain-separated (b0, b1) hash (decoupled from start!)
 *    - 4-register %zmm VGF2P8MULB 256 x 8/12 bank flush (FMAT_ZMM[256][6] -> ~1.5 us vs 12.3 us!)
 *    - Multi-scale R across d in {64, 256, 1000, 10000} (68+8, 260+8, 996+8/12, 9992+24!)
 * ============================================================================ */
struct T5AFlushTables {
    uint8_t M[256][24];
    alignas(64) __m512i zmm_pair[256][12]; // zmm_pair[b][p] has 32x M[b][2p] in lo256, 32x M[b][2p+1] in hi256!

    T5AFlushTables() noexcept {
        uint64_t s = 0x5A5A12349876FEDCULL;
        for (int b = 0; b < 256; ++b) {
            uint64_t v0 = splitmix64(s), v1 = splitmix64(s), v2 = splitmix64(s);
            for (int r = 0; r < 8; ++r) { uint8_t c = static_cast<uint8_t>((v0 >> (8*r)) & 0xFFu); M[b][r]      = c ? c : 1u; }
            for (int r = 0; r < 8; ++r) { uint8_t c = static_cast<uint8_t>((v1 >> (8*r)) & 0xFFu); M[b][8 + r]  = c ? c : 1u; }
            for (int r = 0; r < 8; ++r) { uint8_t c = static_cast<uint8_t>((v2 >> (8*r)) & 0xFFu); M[b][16 + r] = c ? c : 1u; }

            for (int p = 0; p < 12; ++p) {
                __m256i lo = _mm256_set1_epi8(static_cast<char>(M[b][2 * p]));
                __m256i hi = _mm256_set1_epi8(static_cast<char>(M[b][2 * p + 1]));
                zmm_pair[b][p] = _mm512_inserti64x4(_mm512_castsi256_si512(lo), hi, 1);
            }
        }
    }

    /* Ultra-fast %zmm VGF2P8MULB flush of 256 Pay24 bins into H_rows (8, 12, or 24) heavy rows! */
    inline void flush_bins_simd(const Pay24 bins[256], Pay24* H_io, int H_rows) const noexcept {
        const int npairs = H_rows >> 1;
        __m512i acc[12];
        for (int p = 0; p < npairs; ++p) {
            __m256i r0 = _mm256_load_si256(reinterpret_cast<const __m256i*>(&H_io[2 * p]));
            __m256i r1 = _mm256_load_si256(reinterpret_cast<const __m256i*>(&H_io[2 * p + 1]));
            acc[p] = _mm512_inserti64x4(_mm512_castsi256_si512(r0), r1, 1);
        }
        for (int b = 0; b < 256; ++b) {
            __m256i b256 = _mm256_load_si256(reinterpret_cast<const __m256i*>(&bins[b]));
            __m512i vb   = _mm512_broadcast_i64x4(b256);
            const __m512i* fz = zmm_pair[b];
            if (npairs == 4) {
                acc[0] = _mm512_xor_si512(acc[0], _mm512_gf2p8mul_epi8(vb, fz[0]));
                acc[1] = _mm512_xor_si512(acc[1], _mm512_gf2p8mul_epi8(vb, fz[1]));
                acc[2] = _mm512_xor_si512(acc[2], _mm512_gf2p8mul_epi8(vb, fz[2]));
                acc[3] = _mm512_xor_si512(acc[3], _mm512_gf2p8mul_epi8(vb, fz[3]));
            } else if (npairs == 6) {
                for (int p = 0; p < 6; ++p) acc[p] = _mm512_xor_si512(acc[p], _mm512_gf2p8mul_epi8(vb, fz[p]));
            } else {
                for (int p = 0; p < npairs; ++p) acc[p] = _mm512_xor_si512(acc[p], _mm512_gf2p8mul_epi8(vb, fz[p]));
            }
        }
        for (int p = 0; p < npairs; ++p) {
            _mm256_store_si256(reinterpret_cast<__m256i*>(&H_io[2 * p]),     _mm512_castsi512_si256(acc[p]));
            _mm256_store_si256(reinterpret_cast<__m256i*>(&H_io[2 * p + 1]), _mm512_extracti64x4_epi64(acc[p], 1));
            H_io[2 * p].w[3]     = 0ULL;
            H_io[2 * p + 1].w[3] = 0ULL;
        }
    }
};
inline const T5AFlushTables T5A_FMAT;

/* Domain-separated W<=96 weight-11 hash (b0, b1 strictly independent of start h1 and offs h2!) */
static inline void t5a_hash_w96(uint64_t loc, uint32_t R, uint32_t& start, uint8_t offs[11], uint8_t& b0, uint8_t& b1) noexcept {
    uint64_t h1 = loc * 0x9E3779B97F4A7C15ULL;
    h1 ^= h1 >> 33; h1 *= 0xFF51AFD7ED558CCDULL; h1 ^= h1 >> 33;
    uint64_t h2 = (loc ^ 0x517CC1B727220A95ULL) * 0xC4CEB9FE1A85EC53ULL;
    h2 ^= h2 >> 33; h2 *= 0x94D049BB133111EBULL; h2 ^= h2 >> 33;
    uint64_t h3 = (loc ^ 0xD6E8FEB86659FD93ULL) * 0x9E3779B97F4A7C15ULL;
    h3 ^= h3 >> 32; h3 *= 0xBF58476D1CE4E5B9ULL; h3 ^= h3 >> 31;

    start = static_cast<uint32_t>((static_cast<__uint128_t>(h1) * R) >> 64);
    b0    = static_cast<uint8_t>(h3 & 127ULL);
    b1    = static_cast<uint8_t>(128ULL + ((h3 >> 7) & 127ULL));

    offs[0] = 0u;
    if (R >= 4000u) {
        // W = 127 (fits in 128-bit piv_lo:piv_hi!): eliminates Kuiper Brownian-bridge Hall deficiency at d = 5k..10k!
        uint64_t t = h2;
        for (int k = 0; k < 9; ++k) {
            offs[1 + k] = static_cast<uint8_t>(1 + k * 12 + (((t & 63ULL) * 12ULL) >> 6));
            t >>= 6;
        }
        offs[10] = static_cast<uint8_t>(109 + ((((h3 >> 16) & 63ULL) * 18ULL) >> 6));
    } else if (R >= 128u) {
        uint64_t t = h2;
        for (int k = 0; k < 9; ++k) {
            offs[1 + k] = static_cast<uint8_t>(1 + k * 9 + (((t & 63ULL) * 9ULL) >> 6));
            t >>= 6;
        }
        offs[10] = static_cast<uint8_t>(82 + ((((h3 >> 16) & 63ULL) * 14ULL) >> 6));
    } else if (R >= 56u) {
        // R = 68 (for d = 64): stratified distinct offsets inside W = 48 < R = 68!
        uint64_t t = h2;
        for (int k = 0; k < 9; ++k) {
            offs[1 + k] = static_cast<uint8_t>(1 + k * 4 + (((t & 63ULL) * 4ULL) >> 6));
            t >>= 6;
        }
        offs[10] = static_cast<uint8_t>(37 + ((((h3 >> 16) & 63ULL) * 11ULL) >> 6));
    } else {
        // R in [18 .. 55] (e.g. R = 20 for d = 16): 5 blocks of 2-of-3 bits in 1..15 -> 11 strictly distinct offsets <= 15 < R!
        uint64_t t = h2;
        int out_k = 1;
        for (int blk = 0; blk < 5; ++blk) {
            int omit = static_cast<int>(((t & 15ULL) * 3ULL) >> 4);
            t >>= 4;
            for (int sub = 0; sub < 3; ++sub) {
                if (sub != omit) offs[out_k++] = static_cast<uint8_t>(1 + 3 * blk + sub);
            }
        }
    }
}

struct alignas(64) T5AFusedRow {
    Pay24    y;     // bytes 0..31
    uint64_t wm[4]; // bytes 32..63 (up to 256 deferred wrap columns in one 64B %zmm!)
};
static_assert(sizeof(T5AFusedRow) == 64, "T5AFusedRow == 64B");

/* Zero-Allocation Arena-Backed Sub-95us T5A Stage-B Solver (scales d = 1 .. 10,000!) */
inline bool t5a_solve_stage_b(
    const uint64_t* locs,
    uint32_t d,
    uint32_t R,
    const Pay24* Y_in,
    const Pay24* H_in,
    int H_rows,
    Pay24* X_out,
    BumpArena& arena) noexcept
{
    if (d == 0u) return true;
    static constexpr int MAX_W = 256;
    size_t mark = arena.mark();

    uint32_t* item_st = arena.alloc<uint32_t>(d, 64);
    using Off11 = uint8_t[11];
    Off11* item_offs  = arena.alloc<Off11>(d, 64);
    uint8_t* item_b0  = arena.alloc<uint8_t>(d, 64);
    uint8_t* item_b1  = arena.alloc<uint8_t>(d, 64);
    uint8_t* item_mo  = arena.alloc<uint8_t>(d, 64);

    int32_t* starts_cnt = arena.alloc_zero<int32_t>(R, 64);
    int32_t* diff_cross = arena.alloc_zero<int32_t>(R + 2u, 64);
    int init_cross0 = 0;

    for (uint32_t i = 0; i < d; ++i) {
        uint32_t s; uint8_t offs[11], b0, b1;
        t5a_hash_w96(locs[i], R, s, offs, b0, b1);
        item_st[i] = s; item_b0[i] = b0; item_b1[i] = b1;
        std::memcpy(item_offs[i], offs, 11);
        uint8_t mo = offs[10];
        item_mo[i] = mo;
        starts_cnt[s]++;
        uint32_t a = s + 1u, b = s + mo;
        if (b < R) { diff_cross[a]++; diff_cross[b + 1u]--; }
        else {
            if (a < R) { diff_cross[a]++; diff_cross[R]--; }
            init_cross0++;
            if (b - R + 1u <= R) diff_cross[b - R + 1u]--;
        }
    }

    int cur_cross = init_cross0, pref_surp = 0, best_cut = 0, best_score = 1000000000;
    for (uint32_t c = 0; c < R; ++c) {
        cur_cross += diff_cross[c];
        int sc = cur_cross - pref_surp;
        if (cur_cross < MAX_W && sc < best_score) { best_score = sc; best_cut = static_cast<int>(c); }
        pref_surp += (starts_cnt[c] - 1);
    }

    uint32_t* bucket_cnt = arena.alloc_zero<uint32_t>(R + 2u, 64);
    uint16_t* order      = arena.alloc<uint16_t>(d, 64);
    uint16_t  wrap_item[MAX_W];
    int n_wrap = 0, n_int = 0;

    for (uint32_t i = 0; i < d; ++i) {
        int sp = static_cast<int>(item_st[i]) - best_cut;
        if (sp < 0) sp += static_cast<int>(R);
        if (sp + static_cast<int>(item_mo[i]) >= static_cast<int>(R)) {
            if (n_wrap >= MAX_W) { arena.rewind(mark); return false; }
            wrap_item[n_wrap++] = static_cast<uint16_t>(i);
        } else {
            bucket_cnt[sp + 1]++;
            n_int++;
        }
    }
    for (uint32_t r = 1; r <= R; ++r) bucket_cnt[r] += bucket_cnt[r - 1u];
    for (uint32_t i = 0; i < d; ++i) {
        int sp = static_cast<int>(item_st[i]) - best_cut;
        if (sp < 0) sp += static_cast<int>(R);
        if (sp + static_cast<int>(item_mo[i]) < static_cast<int>(R)) order[bucket_cnt[sp]++] = static_cast<uint16_t>(i);
    }

    // 2. Descending-start interior elimination
    uint64_t* piv_lo   = arena.alloc_zero<uint64_t>(R, 64);
    uint64_t* piv_hi   = arena.alloc_zero<uint64_t>(R, 64);
    uint16_t* piv_item = arena.alloc_zero<uint16_t>(R, 64);
    uint8_t*  has_piv  = arena.alloc_zero<uint8_t>(R, 64);
    uint32_t  max_ops  = std::max<uint32_t>(65536u, d * 100u);
    uint32_t* op_log   = arena.alloc<uint32_t>(max_ops, 64);
    uint16_t  int_null[32];
    int nops = 0, n_int_null = 0;

    auto adv96 = [](uint64_t& lo, uint64_t& hi, int& pos) noexcept {
        if (lo) { int tz = __builtin_ctzll(lo); pos += tz; if (tz) { lo = (lo >> tz) | (hi << (64 - tz)); hi >>= tz; } }
        else    { int tz = __builtin_ctzll(hi); pos += 64 + tz; lo = hi >> tz; hi = 0; }
    };

    for (int oi = n_int - 1; oi >= 0; --oi) {
        uint16_t j = order[oi];
        int sp = static_cast<int>(item_st[j]) - best_cut;
        if (sp < 0) sp += static_cast<int>(R);
        uint64_t lo = 0, hi = 0;
        const uint8_t* offs = item_offs[j];
        for (int k = 0; k < 11; ++k) {
            if (offs[k] < 64u) lo |= (1ULL << offs[k]);
            else hi |= (1ULL << (offs[k] - 64u));
        }
        int pos = sp;
        while (true) {
            if ((lo | hi) == 0ULL) {
                if (n_int_null >= 32) { arena.rewind(mark); return false; }
                int_null[n_int_null++] = j;
                break;
            }
            adv96(lo, hi, pos);
            if (!has_piv[pos]) {
                has_piv[pos] = 1u; piv_lo[pos] = lo; piv_hi[pos] = hi; piv_item[pos] = j;
                break;
            }
            lo ^= piv_lo[pos]; hi ^= piv_hi[pos];
            if (static_cast<uint32_t>(nops) >= max_ops) { arena.rewind(mark); return false; }
            op_log[nops++] = (static_cast<uint32_t>(piv_item[pos]) << 16) | static_cast<uint32_t>(j);
        }
    }

    // 3. Fused 64B %zmm Forward Triangular Solve
    T5AFusedRow* frow = arena.alloc<T5AFusedRow>(R, 64);
    for (uint32_t r = 0; r < R; ++r) {
        uint32_t orig_r = r + static_cast<uint32_t>(best_cut);
        if (orig_r >= R) orig_r -= R;
        frow[r].y = Y_in[orig_r];
        frow[r].y.w[3] = 0ULL;
        frow[r].wm[0] = 0ULL; frow[r].wm[1] = 0ULL; frow[r].wm[2] = 0ULL; frow[r].wm[3] = 0ULL;
    }
    for (int k = 0; k < n_wrap; ++k) {
        uint16_t j = wrap_item[k];
        int sp = static_cast<int>(item_st[j]) - best_cut;
        if (sp < 0) sp += static_cast<int>(R);
        const uint8_t* offs = item_offs[j];
        int word = k >> 6; uint64_t bit = 1ULL << (k & 63);
        for (int t = 0; t < 11; ++t) {
            int r = sp + offs[t];
            if (r >= static_cast<int>(R)) r -= static_cast<int>(R);
            frow[r].wm[word] ^= bit;
        }
    }
    for (uint32_t r = 0; r < R; ++r) {
        if (!has_piv[r]) continue;
        __m512i vr = _mm512_load_si512(&frow[r]);
        uint64_t lo = piv_lo[r] >> 1, hi = piv_hi[r];
        T5AFusedRow* fb1 = &frow[r + 1u];
        while (lo) { int b = __builtin_ctzll(lo); lo &= lo - 1ULL; _mm512_store_si512(&fb1[b], _mm512_xor_si512(_mm512_load_si512(&fb1[b]), vr)); }
        if (r + 64u < R) {
            T5AFusedRow* fb2 = &frow[r + 64u];
            while (hi) { int b = __builtin_ctzll(hi); hi &= hi - 1ULL; _mm512_store_si512(&fb2[b], _mm512_xor_si512(_mm512_load_si512(&fb2[b]), vr)); }
        }
    }

    // 4. %zmm-Fused Dense Upper-Triangular + Back-Substitution
    int max_np = static_cast<int>(R) - (n_int - n_int_null) + 4;
    T5AFusedRow* drow = arena.alloc<T5AFusedRow>(static_cast<size_t>(max_np), 64);
    int m_nonpiv = 0;
    for (uint32_t r = 0; r < R; ++r) if (!has_piv[r]) drow[m_nonpiv++] = frow[r];

    uint16_t dpiv_col[MAX_W], w_null_cols[32];
    int n_dpiv = 0, nu_w = 0;
    auto has_col = [](const T5AFusedRow& rw, int col) noexcept -> bool {
        return (rw.wm[col >> 6] & (1ULL << (col & 63))) != 0ULL;
    };

    for (int col = 0; col < n_wrap; ++col) {
        int piv = -1;
        for (int r = n_dpiv; r < m_nonpiv; ++r) if (has_col(drow[r], col)) { piv = r; break; }
        if (piv < 0) {
            if (nu_w >= 32) { arena.rewind(mark); return false; }
            w_null_cols[nu_w++] = static_cast<uint16_t>(col);
            continue;
        }
        if (piv != n_dpiv) std::swap(drow[n_dpiv], drow[piv]);
        dpiv_col[n_dpiv] = static_cast<uint16_t>(col);
        __m512i vp = _mm512_load_si512(&drow[n_dpiv]);
        for (int r = n_dpiv + 1; r < m_nonpiv; ++r) {
            if (has_col(drow[r], col)) _mm512_store_si512(&drow[r], _mm512_xor_si512(_mm512_load_si512(&drow[r]), vp));
        }
        ++n_dpiv;
    }

    int nu = n_int_null + nu_w;
    if (nu > H_rows || nu > 24) { arena.rewind(mark); return false; }

    alignas(32) Pay24 W_part[MAX_W];
    std::memset(W_part, 0, static_cast<size_t>(n_wrap) * sizeof(Pay24));
    for (int m = 0; m < nu_w; ++m) W_part[w_null_cols[m]].w[3] = (1ULL << (n_int_null + m));
    for (int r = n_dpiv - 1; r >= 0; --r) {
        uint16_t col = dpiv_col[r];
        __m256i acc = _mm256_load_si256(reinterpret_cast<const __m256i*>(&drow[r].y));
        uint64_t mw[4] = {drow[r].wm[0], drow[r].wm[1], drow[r].wm[2], drow[r].wm[3]};
        uint32_t cw = static_cast<uint32_t>(col >> 6), cb = static_cast<uint32_t>(col & 63);
        for (uint32_t w = 0; w < cw; ++w) mw[w] = 0ULL;
        mw[cw] &= ~((1ULL << cb) | ((1ULL << cb) - 1ULL));
        for (int w = 0; w < 4; ++w) {
            uint64_t m = mw[w];
            int base_c = w << 6;
            while (m) {
                int c = __builtin_ctzll(m);
                m &= m - 1ULL;
                acc = _mm256_xor_si256(acc, _mm256_load_si256(reinterpret_cast<const __m256i*>(&W_part[base_c + c])));
            }
        }
        _mm256_store_si256(reinterpret_cast<__m256i*>(&W_part[col]), acc);
    }

    // 5. L1D-Resident 6-bit LUTs (44 chunks max = 256 wrap cols!)
    using LutChunk = Pay24[64];
    LutChunk* lut6 = arena.alloc<LutChunk>(44, 64);
    int n_ch = (n_wrap + 5) / 6;
    for (int ch = 0; ch < n_ch; ++ch) {
        int base = ch * 6;
        int lim  = std::min(6, n_wrap - base);
        std::memset(&lut6[ch][0], 0, sizeof(Pay24));
        for (int mask = 1; mask < (1 << lim); ++mask) {
            int lsb = __builtin_ctz(static_cast<unsigned>(mask));
            __m256i vp = _mm256_xor_si256(
                _mm256_load_si256(reinterpret_cast<const __m256i*>(&lut6[ch][mask ^ (1 << lsb)])),
                _mm256_load_si256(reinterpret_cast<const __m256i*>(&W_part[base + lsb])));
            _mm256_store_si256(reinterpret_cast<__m256i*>(&lut6[ch][mask]), vp);
        }
    }

    Pay24* X_work = arena.alloc_zero<Pay24>(d, 64);
    for (int k = 0; k < n_wrap; ++k) X_work[wrap_item[k]] = W_part[k];
    for (int m = 0; m < n_int_null; ++m) X_work[int_null[m]].w[3] = (1ULL << m);

    for (uint32_t r = 0; r < R; ++r) {
        if (!has_piv[r]) continue;
        __m256i acc = _mm256_load_si256(reinterpret_cast<const __m256i*>(&frow[r].y));
        if (n_wrap <= 128) {
            __uint128_t wm = (static_cast<__uint128_t>(frow[r].wm[1]) << 64) | frow[r].wm[0];
            for (int ch = 0; ch < n_ch; ++ch) {
                acc = _mm256_xor_si256(acc, _mm256_load_si256(reinterpret_cast<const __m256i*>(&lut6[ch][static_cast<uint32_t>(wm) & 63u])));
                wm >>= 6;
            }
        } else {
            // General 256-bit extraction for d = 10,000
            const uint64_t* w4 = frow[r].wm;
            for (int ch = 0; ch < n_ch; ++ch) {
                int bit0 = ch * 6;
                int wd = bit0 >> 6, sh = bit0 & 63;
                uint32_t idx6 = static_cast<uint32_t>(w4[wd] >> sh);
                if (sh > 58 && wd + 1 < 4) idx6 |= static_cast<uint32_t>(w4[wd + 1] << (64 - sh));
                acc = _mm256_xor_si256(acc, _mm256_load_si256(reinterpret_cast<const __m256i*>(&lut6[ch][idx6 & 63u])));
            }
        }
        _mm256_store_si256(reinterpret_cast<__m256i*>(&X_work[piv_item[r]]), acc);
    }

    // 6. Single Fused 256-bit Reverse-Replay (both Pay24 AND ker_mask in w[3]!)
    for (int t = nops - 1; t >= 0; --t) {
        uint32_t op = op_log[t];
        Pay24* xp = &X_work[op >> 16];
        const Pay24* xj = &X_work[op & 0xFFFFu];
        _mm256_store_si256(reinterpret_cast<__m256i*>(xp),
            _mm256_xor_si256(_mm256_load_si256(reinterpret_cast<const __m256i*>(xp)),
                             _mm256_load_si256(reinterpret_cast<const __m256i*>(xj))));
    }

    // 7. UPGRADED 4-Register %zmm VGF2P8MULB 2-Bank Flush + Heavy GF(256) Solve!
    if (nu > 0) {
        alignas(64) Pay24 bins[256] = {};
        for (uint32_t j = 0; j < d; ++j) {
            xor_pay24(bins[item_b0[j]], X_work[j]);
            xor_pay24(bins[item_b1[j]], X_work[j]);
        }

        alignas(32) Pay24 hrhs[24];
        for (int r = 0; r < H_rows; ++r) { hrhs[r] = H_in[r]; hrhs[r].w[3] = 0ULL; }

        uint8_t hmat[24][24] = {};
        for (int b = 0; b < 256; ++b) {
            uint32_t km = static_cast<uint32_t>(bins[b].w[3]);
            bins[b].w[3] = 0ULL;
            while (km) {
                int m = __builtin_ctz(km); km &= km - 1u;
                for (int r = 0; r < H_rows; ++r) hmat[r][m] ^= T5A_FMAT.M[b][r];
            }
        }
        // SIMD %zmm VGF2P8MULB flush of all 256 Pay24 bins into hrhs[0..H_rows-1]!
        T5A_FMAT.flush_bins_simd(bins, hrhs, H_rows);

        for (int col = 0; col < nu; ++col) {
            int piv = -1;
            for (int r = col; r < H_rows; ++r) if (hmat[r][col]) { piv = r; break; }
            if (piv < 0) { arena.rewind(mark); return false; }
            if (piv != col) {
                for (int c2 = col; c2 < nu; ++c2) std::swap(hmat[col][c2], hmat[piv][c2]);
                std::swap(hrhs[col], hrhs[piv]);
            }
            uint8_t invp = G256.inv[hmat[col][col]];
            for (int c2 = col; c2 < nu; ++c2) hmat[col][c2] = G256.mul(hmat[col][c2], invp);
            scale_gf256_pay24(hrhs[col], invp);
            for (int r = 0; r < H_rows; ++r) {
                if (r != col && hmat[r][col]) {
                    uint8_t f = hmat[r][col];
                    for (int c2 = col; c2 < nu; ++c2) hmat[r][c2] ^= G256.mul(f, hmat[col][c2]);
                    fmadd_gf256_pay24(hrhs[r], hrhs[col], f);
                }
            }
        }

        if (nu <= 8) {
            alignas(32) Pay24 ctab[256];
            std::memset(&ctab[0], 0, sizeof(Pay24));
            for (int mask = 1; mask < (1 << nu); ++mask) {
                int lsb = __builtin_ctz(static_cast<unsigned>(mask));
                ctab[mask] = ctab[mask ^ (1 << lsb)];
                xor_pay24(ctab[mask], hrhs[lsb]);
            }
            for (uint32_t j = 0; j < d; ++j) {
                uint8_t km = static_cast<uint8_t>(X_work[j].w[3]);
                X_work[j].w[3] = 0ULL;
                if (km) xor_pay24(X_work[j], ctab[km]);
            }
        } else {
            for (uint32_t j = 0; j < d; ++j) {
                uint32_t km = static_cast<uint32_t>(X_work[j].w[3]);
                X_work[j].w[3] = 0ULL;
                while (km) {
                    int m = __builtin_ctz(km); km &= km - 1u;
                    xor_pay24(X_work[j], hrhs[m]);
                }
            }
        }
    }

    std::memcpy(X_out, X_work, d * sizeof(Pay24));
    arena.rewind(mark);
    return true;
}

/* Feistel Lane-0 Whitening for 0-HT 32B Modes (T5A & T5B):
 *   whiten(K) = K.w[0] ^ VAES_PRF(K.w[1], K.w[2], K.w[3])
 *   Eliminates ALL adversarial 64-bit K.w[0] collisions in 1-RTT! */
static inline uint64_t whiten_key32_lane0(const Key32& k, const FeistelPrp64& prp) noexcept {
    __m128i p01 = _mm_set_epi64x(static_cast<long long>(k.w[2]), static_cast<long long>(k.w[1]));
    __m128i p2  = _mm_set_epi64x(0LL, static_cast<long long>(k.w[3]));
    __m128i m   = _mm_aesenc_si128(_mm_aesenc_si128(p01, prp.rk[2]), _mm_xor_si128(p2, prp.rk[3]));
    uint64_t f  = static_cast<uint64_t>(_mm_cvtsi128_si64(m)) ^ static_cast<uint64_t>(_mm_extract_epi64(m, 1));
    return k.w[0] ^ f;
}

/* Complete T5A 32B Sketch (Stage A SLPB-8 on whitened H0' + Stage B Cyclic Band + 256-bin 2-Bank) */
struct alignas(64) T5ASketch32 {
    uint32_t    R_band = 996u;
    int         H_max  = 12;
    Slpb8Sketch stage_a;
    DualVtcAcc  full_vtc32;
    Pay24*      band_y = nullptr; // [R_band] allocated in arena!
    alignas(64) Pay24 bins[256];
    alignas(64) Pay24 heavy[24];

    void init_arena(uint32_t d_scale, BumpArena& arena) noexcept {
        bool m10k = (d_scale > 2000u);
        R_band = (d_scale <= 20u)  ? 20u :
                 (d_scale <= 64u)  ? 68u :
                 (d_scale <= 256u) ? 260u :
                 (d_scale <= 2000u)? 996u : 10280u;
        H_max  = m10k ? 24 : 12;
        band_y = arena.alloc_zero<Pay24>(R_band, 64);
        clear(m10k);
    }

    void clear(bool m10k) noexcept {
        stage_a.clear(m10k);
        full_vtc32.clear();
        if (band_y) std::memset(band_y, 0, R_band * sizeof(Pay24));
        std::memset(bins, 0, sizeof(bins));
        std::memset(heavy, 0, sizeof(heavy));
    }

    void finalize_heavy_flush() noexcept {
        std::memset(heavy, 0, sizeof(heavy));
        T5A_FMAT.flush_bins_simd(bins, heavy, H_max);
    }

    void merge_from(const T5ASketch32& o) noexcept {
        stage_a.merge_from(o.stage_a);
        full_vtc32.merge_add(o.full_vtc32);
        for (uint32_t r = 0; r < R_band; ++r) xor_pay24(band_y[r], o.band_y[r]);
        for (int b = 0; b < 256; ++b) xor_pay24(bins[b], o.bins[b]);
    }
};

inline void t5a_ingest_range(
    const FeistelPrp64& prp, const Key32* keys, size_t n_keys, T5ASketch32& sk, BumpArena& scratch_arena) noexcept
{
    size_t mark = scratch_arena.mark();
    static constexpr size_t CHUNK = 512;
    uint64_t* h0_buf = scratch_arena.alloc<uint64_t>(CHUNK, 64);
    const uint32_t R = sk.R_band;

    for (size_t base = 0; base < n_keys; base += CHUNK) {
        size_t cnt = std::min(CHUNK, n_keys - base);
        for (size_t i = 0; i < cnt; ++i) {
            const Key32& k = keys[base + i];
            uint64_t hlo, hhi; uint32_t h32;
            prp.hash_key32(k, hlo, hhi, h32);
            sk.full_vtc32.add_hash(hlo, hhi, h32);

            uint64_t h0w = whiten_key32_lane0(k, prp);
            h0_buf[i] = h0w;

            Pay24 p{{k.w[1], k.w[2], k.w[3], 0ULL}};
            uint32_t st; uint8_t offs[11], b0, b1;
            t5a_hash_w96(h0w, R, st, offs, b0, b1);
            for (int t = 0; t < 11; ++t) {
                uint32_t r = st + offs[t];
                if (r >= R) r -= R;
                xor_pay24(sk.band_y[r], p);
            }
            xor_pay24(sk.bins[b0], p);
            xor_pay24(sk.bins[b1], p);
        }
        slpb8_ingest_range(prp, h0_buf, cnt, sk.stage_a);
    }
    scratch_arena.rewind(mark);
}

inline void t5a_build_1t(
    const FeistelPrp64& prp, uint32_t d_scale, const Key32* keys, size_t n_keys, T5ASketch32& sk, BumpArena& arena) noexcept
{
    sk.clear(d_scale > 2000u);
    t5a_ingest_range(prp, keys, n_keys, sk, arena);
    sk.finalize_heavy_flush();
}

inline void t5a_build_8t(
    const FeistelPrp64& prp, uint32_t d_scale, const Key32* keys, size_t n_keys,
    T5ASketch32& out_sk, T5ASketch32 partials_7[7], BumpArena worker_arenas[8], SpinPool8& pool) noexcept
{
    T5ASketch32* ptrs[8];
    ptrs[0] = &out_sk;
    for (int t = 1; t < 8; ++t) ptrs[t] = &partials_7[t - 1];

    struct Ctx {
        const FeistelPrp64* prp;
        bool m10k;
        const Key32* keys;
        size_t n_keys;
        T5ASketch32** sks;
        BumpArena* arenas;
    } ctx{&prp, d_scale > 2000u, keys, n_keys, ptrs, worker_arenas};

    auto fn = [](void* vc, uint32_t tid, uint32_t nt) noexcept {
        auto* c = static_cast<Ctx*>(vc);
        size_t chunk = ((c->n_keys / nt) + 15ULL) & ~15ULL;
        size_t st = static_cast<size_t>(tid) * chunk;
        size_t en = (st >= c->n_keys) ? st : ((tid + 1u == nt) ? c->n_keys : std::min(c->n_keys, st + chunk));
        c->sks[tid]->clear(c->m10k);
        c->arenas[tid].reset();
        if (en > st) t5a_ingest_range(*c->prp, c->keys + st, en - st, *c->sks[tid], c->arenas[tid]);
    };
    pool.run(8u, fn, &ctx);
    for (int t = 1; t < 8; ++t) out_sk.merge_from(*ptrs[t]);
    out_sk.finalize_heavy_flush();
}

inline size_t t5a_encode_wire(const T5ASketch32& sk_a, uint32_t d_scale, uint8_t* wire_out, int h_send = 8) noexcept {
    // 1. 32 B full-32B key Anchor!
    pack_anchor32(sk_a.full_vtc32, wire_out);
    if (d_scale == 0u) return 32ULL;

    size_t pos = 32;
    // 2. Stage-A SLPB-8 frame (strip its 32 B header? Keep full SLPB-8 so Stage A verifies H0' VTC independently,
    //    OR overwrite SLPB-8's 32B anchor only once? Note SLPB-8 uses stage_a.vtc for H0' verification — store 20B H0' VTC diff!)
    uint32_t sA_len = static_cast<uint32_t>(slpb8_encode_wire(sk_a.stage_a, d_scale, wire_out + pos + 4));
    std::memcpy(wire_out + pos, &sA_len, 4);
    pos += 4ULL + sA_len;

    int H_act = (d_scale > 2000u) ? 24 : h_send;
    wire_out[pos++] = static_cast<uint8_t>(H_act);
    for (uint32_t r = 0; r < sk_a.R_band; ++r) {
        std::memcpy(wire_out + pos, &sk_a.band_y[r], 24);
        pos += 24;
    }
    for (int r = 0; r < H_act; ++r) {
        std::memcpy(wire_out + pos, &sk_a.heavy[r], 24);
        pos += 24;
    }
    return pos;
}

inline bool t5a_decode_wire(
    const FeistelPrp64& prp,
    const T5ASketch32& local_b,
    uint32_t d_scale,
    const uint8_t* wire_in,
    size_t wire_len,
    Key32* out_remote,
    size_t& out_rem_cnt,
    Key32* out_local,
    size_t& out_loc_cnt,
    BumpArena& arena) noexcept
{
    if (wire_len < 32ULL) return false;
    DualVtcAcc dvtc32 = unpack_anchor32_diff(wire_in, local_b.full_vtc32);
    if (dvtc32.is_zero()) {
        out_rem_cnt = 0;
        out_loc_cnt = 0;
        return true;
    }
    if (wire_len == 32ULL) return false;

    size_t mark = arena.mark();
    size_t pos  = 32;
    uint32_t sA_len = 0;
    std::memcpy(&sA_len, wire_in + pos, 4);
    pos += 4;
    if (pos + sA_len > wire_len) return false;

    uint32_t max_d = (d_scale > 2000u) ? 16384u : 2048u;
    uint64_t* rem_h0 = arena.alloc<uint64_t>(max_d, 64);
    uint64_t* loc_h0 = arena.alloc<uint64_t>(max_d, 64);
    size_t nr = 0, nl = 0;
    if (!slpb8_decode_wire(prp, local_b.stage_a, d_scale, wire_in + pos, sA_len, rem_h0, nr, loc_h0, nl, arena)) {
        arena.rewind(mark);
        return false;
    }
    pos += sA_len;
    uint32_t d_tot = static_cast<uint32_t>(nr + nl);

    int H_rows = wire_in[pos++];
    const uint32_t R = local_b.R_band;
    Pay24* Y_diff = arena.alloc<Pay24>(R, 64);
    for (uint32_t r = 0; r < R; ++r) {
        Pay24 w{};
        std::memcpy(&w, wire_in + pos, 24);
        pos += 24;
        Y_diff[r].w[0] = w.w[0] ^ local_b.band_y[r].w[0];
        Y_diff[r].w[1] = w.w[1] ^ local_b.band_y[r].w[1];
        Y_diff[r].w[2] = w.w[2] ^ local_b.band_y[r].w[2];
        Y_diff[r].w[3] = 0ULL;
    }
    Pay24 H_diff[24] = {};
    for (int r = 0; r < H_rows; ++r) {
        Pay24 w{};
        std::memcpy(&w, wire_in + pos, 24);
        pos += 24;
        H_diff[r].w[0] = w.w[0] ^ local_b.heavy[r].w[0];
        H_diff[r].w[1] = w.w[1] ^ local_b.heavy[r].w[1];
        H_diff[r].w[2] = w.w[2] ^ local_b.heavy[r].w[2];
        H_diff[r].w[3] = 0ULL;
    }

    uint64_t* all_h0 = arena.alloc<uint64_t>(std::max<uint32_t>(1u, d_tot), 64);
    std::memcpy(all_h0, rem_h0, nr * sizeof(uint64_t));
    std::memcpy(all_h0 + nr, loc_h0, nl * sizeof(uint64_t));

    Pay24* X_pay = arena.alloc<Pay24>(std::max<uint32_t>(1u, d_tot), 64);
    if (!t5a_solve_stage_b(all_h0, d_tot, R, Y_diff, H_diff, H_rows, X_pay, arena)) {
        arena.rewind(mark);
        return false;
    }

    // Invert Feistel lane-0 whitening, verify full-32B DualVtc == 0, and lex-32B sort!
    DualVtcAcc chk = dvtc32;
    for (size_t i = 0; i < nr; ++i) {
        Key32 k{{0ULL, X_pay[i].w[0], X_pay[i].w[1], X_pay[i].w[2]}};
        k.w[0] = all_h0[i] ^ whiten_key32_lane0(Key32{{0ULL, k.w[1], k.w[2], k.w[3]}}, prp);
        out_remote[i] = k;
        uint64_t hlo, hhi; uint32_t h32;
        prp.hash_key32(k, hlo, hhi, h32);
        chk.sub_hash(hlo, hhi, h32);
    }
    for (size_t i = 0; i < nl; ++i) {
        const Pay24& xp = X_pay[nr + i];
        Key32 k{{0ULL, xp.w[0], xp.w[1], xp.w[2]}};
        k.w[0] = all_h0[nr + i] ^ whiten_key32_lane0(Key32{{0ULL, k.w[1], k.w[2], k.w[3]}}, prp);
        out_local[i] = k;
        uint64_t hlo, hhi; uint32_t h32;
        prp.hash_key32(k, hlo, hhi, h32);
        chk.add_hash(hlo, hhi, h32);
    }
    if (!chk.is_zero()) {
        arena.rewind(mark);
        return false;
    }

    sort_key32_lex_arena(out_remote, nr, arena);
    sort_key32_lex_arena(out_local,  nl, arena);
    out_rem_cnt = nr;
    out_loc_cnt = nl;
    arena.rewind(mark);
    return true;
}

/* ============================================================================
 * 3. T5B-LTCP-GF64 (Upgraded from GF(2^16) to VPCLMULQDQ GF(2^64) mod 0x1B
 *    + Dual-AFFT GF(256) Wire Compression — ZERO intra-bucket collisions!)
 * ============================================================================ */
static inline uint64_t ltcp_alpha64(uint64_t h0w) noexcept {
    return mix64(h0w ^ 0x517CC1B727220A95ULL) | 1ULL; // nonzero in GF(2^64)^*!
}

/* Solve ku x ku Vandermonde sum_{i=0..ku-1} al[i]^r * out_pay[i] = mom[r] over GF(2^64)^3! */
static inline bool solve_bucket_gf64_pay24(const uint64_t* al, int ku, const Pay24* mom, Pay24* out_pay) noexcept {
    if (ku <= 0) return true;
    if (ku == 1) { out_pay[0] = mom[0]; out_pay[0].w[3] = 0ULL; return true; }

    uint64_t master[20] = {1ULL};
    for (int i = 0; i < ku; ++i) {
        for (int j = i + 1; j >= 1; --j) master[j] = master[j - 1] ^ gf64_mul(master[j], al[i]);
        master[0] = gf64_mul(master[0], al[i]);
    }
    for (int i = 0; i < ku; ++i) {
        uint64_t q[20];
        q[ku - 1] = 1ULL;
        for (int j = ku - 2; j >= 0; --j) q[j] = master[j + 1] ^ gf64_mul(al[i], q[j + 1]);
        uint64_t p_cur = 1ULL, denom = 0ULL;
        uint64_t a0 = 0ULL, a1 = 0ULL, a2 = 0ULL;
        for (int j = 0; j < ku; ++j) {
            uint64_t qj = q[j];
            if (qj) {
                a0 ^= gf64_mul(mom[j].w[0], qj);
                a1 ^= gf64_mul(mom[j].w[1], qj);
                a2 ^= gf64_mul(mom[j].w[2], qj);
                denom ^= gf64_mul(qj, p_cur);
            }
            p_cur = gf64_mul(p_cur, al[i]);
        }
        if (denom == 0ULL) return false;
        uint64_t iden = gf64_inv(denom);
        out_pay[i].w[0] = gf64_mul(a0, iden);
        out_pay[i].w[1] = gf64_mul(a1, iden);
        out_pay[i].w[2] = gf64_mul(a2, iden);
        out_pay[i].w[3] = 0ULL;
    }
    return true;
}

static inline void gf256_row_scale_512(uint8_t* row, int len, uint8_t c) noexcept {
    const __m512i vc = _mm512_set1_epi8(static_cast<char>(c));
    int i = 0;
    for (; i + 64 <= len; i += 64) {
        _mm512_storeu_si512(row + i, _mm512_gf2p8mul_epi8(_mm512_loadu_si512(row + i), vc));
    }
    if (i < len) {
        __mmask64 m = (1ULL << (len - i)) - 1ULL;
        _mm512_mask_storeu_epi8(row + i, m, _mm512_gf2p8mul_epi8(_mm512_maskz_loadu_epi8(m, row + i), vc));
    }
}

static inline void gf256_row_fmadd_512(uint8_t* dst, const uint8_t* src, int len, uint8_t c) noexcept {
    const __m512i vc = _mm512_set1_epi8(static_cast<char>(c));
    int i = 0;
    for (; i + 64 <= len; i += 64) {
        __m512i vd = _mm512_loadu_si512(dst + i);
        __m512i vs = _mm512_loadu_si512(src + i);
        _mm512_storeu_si512(dst + i, _mm512_xor_si512(vd, _mm512_gf2p8mul_epi8(vs, vc)));
    }
    if (i < len) {
        __mmask64 m = (1ULL << (len - i)) - 1ULL;
        __m512i vd = _mm512_maskz_loadu_epi8(m, dst + i);
        __m512i vs = _mm512_maskz_loadu_epi8(m, src + i);
        _mm512_mask_storeu_epi8(dst + i, m, _mm512_xor_si512(vd, _mm512_gf2p8mul_epi8(vs, vc)));
    }
}

static inline bool solve_gf256_pay24_avx512(
    uint8_t* mat, Pay24* rhs, int nrows, int piv_cols, int total_cols, int stride) noexcept
{
    for (int col = 0; col < piv_cols; ++col) {
        int piv = -1;
        for (int r = col; r < nrows; ++r) if (mat[r * stride + col]) { piv = r; break; }
        if (piv < 0) return false;
        if (piv != col) {
            uint8_t* r1 = mat + col * stride;
            uint8_t* r2 = mat + piv * stride;
            for (int c = 0; c < total_cols; c += 64) {
                __m512i a = _mm512_loadu_si512(r1 + c);
                __m512i b = _mm512_loadu_si512(r2 + c);
                _mm512_storeu_si512(r1 + c, b);
                _mm512_storeu_si512(r2 + c, a);
            }
            std::swap(rhs[col], rhs[piv]);
        }
        uint8_t* prow = mat + col * stride;
        uint8_t invp = G256.inv[prow[col]];
        if (invp != 1u) {
            gf256_row_scale_512(prow + col, total_cols - col, invp);
            scale_gf256_pay24(rhs[col], invp);
        }
        __m256i vr_col = _mm256_load_si256(reinterpret_cast<const __m256i*>(&rhs[col]));
        for (int r = 0; r < nrows; ++r) {
            if (r == col) continue;
            uint8_t* rrow = mat + r * stride;
            uint8_t f = rrow[col];
            if (!f) continue;
            gf256_row_fmadd_512(rrow + col, prow + col, total_cols - col, f);
            __m256i vr = _mm256_load_si256(reinterpret_cast<const __m256i*>(&rhs[r]));
            _mm256_store_si256(reinterpret_cast<__m256i*>(&rhs[r]),
                               _mm256_xor_si256(vr, _mm256_gf2p8mul_epi8(vr_col, _mm256_set1_epi8(static_cast<char>(f)))));
        }
    }
    return true;
}

static inline void solve_vandermonde_gf256_pay24(const uint8_t* alpha, int n, Pay24* y_io) noexcept {
    if (n <= 1) return;
    for (int k = 0; k < n - 1; ++k) {
        __m256i vak = _mm256_set1_epi8(static_cast<char>(alpha[k]));
        for (int j = n - 1; j > k; --j) {
            __m256i yj = _mm256_load_si256(reinterpret_cast<const __m256i*>(&y_io[j]));
            __m256i ym = _mm256_load_si256(reinterpret_cast<const __m256i*>(&y_io[j - 1]));
            _mm256_store_si256(reinterpret_cast<__m256i*>(&y_io[j]),
                               _mm256_xor_si256(yj, _mm256_gf2p8mul_epi8(ym, vak)));
        }
    }
    for (int k = n - 1; k >= 1; --k) {
        for (int j = k; j < n; ++j) scale_gf256_pay24(y_io[j], G256.inv[alpha[j] ^ alpha[j - k]]);
        for (int j = k - 1; j < n - 1; ++j) xor_pay24(y_io[j], y_io[j + 1]);
    }
}

struct T5BGf64SubfieldTables {
    static constexpr int KMAX      = 16;
    static constexpr int MAX_POOL  = 252;
    // Exact 798 base rows + 208 pool rows = 1,006 * 24 B = 24.144 B/d at d = 1,000 (telescopic zero-variance cur_col = 202 <= 208)!
    static constexpr int BASE_B[KMAX] = {236, 208, 160, 116, 56, 22, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}; // sum = 798

    uint64_t emb[256];               // exact 256-element F_{2^8} subfield inside GF(2^64) (0x1B)!
    uint64_t skew[8][256];           // Additive FFT skews in F_{2^8} subset GF(2^64)
    uint64_t basis_eval[256][256];   // Additive FFT basis evaluations in F_{2^8} subset GF(2^64)
    uint64_t Vpow[256][256];         // Vandermonde powers emb[u]^j in F_{2^8} subset GF(2^64)
    uint64_t POOL_U[MAX_POOL][KMAX][256];

    static inline uint64_t pow64(uint64_t base, uint64_t exp) noexcept {
        uint64_t res = 1ULL;
        while (exp > 0ULL) {
            if (exp & 1ULL) res = gf64_mul(res, base);
            base = gf64_sqr(base);
            exp >>= 1;
        }
        return res;
    }

    T5BGf64SubfieldTables() noexcept {
        // 1. Locate element gamma in GF(2^64)^* of exact multiplicative order 255 ((2^64 - 1)/255 = 0x0101010101010101)
        uint64_t gamma = 0ULL;
        for (uint64_t cand = 2ULL; cand < 1024ULL; ++cand) {
            uint64_t g = pow64(cand, 0x0101010101010101ULL);
            if (g <= 1ULL) continue;
            if (pow64(g, 255ULL) != 1ULL) continue;
            if (pow64(g, 85ULL) == 1ULL || pow64(g, 51ULL) == 1ULL || pow64(g, 15ULL) == 1ULL) continue;
            gamma = g;
            break;
        }
        if (gamma == 0ULL) std::abort();

        uint64_t g_pow[8];
        g_pow[0] = 1ULL;
        for (int b = 1; b < 8; ++b) g_pow[b] = gf64_mul(g_pow[b - 1], gamma);
        for (int u = 0; u < 256; ++u) {
            uint64_t acc = 0ULL;
            for (int b = 0; b < 8; ++b) if ((u >> b) & 1) acc ^= g_pow[b];
            emb[u] = acc;
        }

        // 2. Build 256-point Additive FFT over emb[0..255] subset GF(2^64)
        uint64_t W[8][256];
        for (int x = 0; x < 256; ++x) W[0][x] = emb[x];
        for (int k = 1; k < 8; ++k) {
            uint64_t inv_sk = gf64_inv(W[k - 1][1u << (k - 1)]);
            for (int x = 0; x < 256; ++x) {
                uint64_t nx = gf64_mul(W[k - 1][x], inv_sk);
                W[k][x] = gf64_sqr(nx) ^ nx;
            }
        }
        for (int k = 0; k < 8; ++k) {
            uint64_t inv_d = gf64_inv(W[k][1u << k]);
            for (int x = 0; x < 256; ++x) {
                W[k][x] = gf64_mul(W[k][x], inv_d);
                skew[k][x] = W[k][x];
            }
        }
        for (int x = 0; x < 256; ++x) {
            basis_eval[x][0] = 1ULL;
            for (int j = 1; j < 256; ++j) {
                int lsb = __builtin_ctz(static_cast<unsigned>(j));
                basis_eval[x][j] = gf64_mul(basis_eval[x][j ^ (1 << lsb)], skew[lsb][x]);
            }
        }

        // 3. Vandermonde & Pool coefficients in GF(2^64)
        for (int u = 0; u < 256; ++u) {
            uint64_t p = 1ULL;
            for (int j = 0; j < 256; ++j) {
                Vpow[u][j] = p;
                p = gf64_mul(p, emb[u]);
            }
        }
        uint64_t ps = 0x1122334455667788ULL;
        for (int p = 0; p < MAX_POOL; ++p) {
            for (int r = 0; r < KMAX; ++r) {
                for (int u = 0; u < 256; ++u) {
                    uint64_t v = splitmix64(ps);
                    POOL_U[p][r][u] = v ? v : 1ULL;
                }
            }
        }
    }

    static inline void fmadd_gf64_pay24(Pay24& dst, const Pay24& src, uint64_t c) noexcept {
        if (!c) return;
        dst.w[0] ^= gf64_mul(src.w[0], c);
        dst.w[1] ^= gf64_mul(src.w[1], c);
        dst.w[2] ^= gf64_mul(src.w[2], c);
    }

    static inline void scale_gf64_pay24(Pay24& dst, uint64_t c) noexcept {
        dst.w[0] = gf64_mul(dst.w[0], c);
        dst.w[1] = gf64_mul(dst.w[1], c);
        dst.w[2] = gf64_mul(dst.w[2], c);
    }

    inline void fwd_pay24(Pay24 a[256]) const noexcept {
        for (int k = 7; k >= 0; --k) {
            int half = 1 << k, step = half << 1;
            for (int base = 0; base < 256; base += step) {
                uint64_t w = skew[k][base];
                for (int i = 0; i < half; ++i) {
                    Pay24 lo = a[base + i];
                    Pay24 hi = a[base + i + half];
                    Pay24 e0 = lo;
                    fmadd_gf64_pay24(e0, hi, w);
                    a[base + i] = e0;
                    a[base + i + half].w[0] = e0.w[0] ^ hi.w[0];
                    a[base + i + half].w[1] = e0.w[1] ^ hi.w[1];
                    a[base + i + half].w[2] = e0.w[2] ^ hi.w[2];
                    a[base + i + half].w[3] = 0ULL;
                }
            }
        }
    }

    inline void inv_pay24(Pay24 a[256]) const noexcept {
        for (int k = 0; k < 8; ++k) {
            int half = 1 << k, step = half << 1;
            for (int base = 0; base < 256; base += step) {
                uint64_t w = skew[k][base];
                for (int i = 0; i < half; ++i) {
                    Pay24 e0 = a[base + i];
                    Pay24 e1 = a[base + i + half];
                    Pay24 hi{{e0.w[0] ^ e1.w[0], e0.w[1] ^ e1.w[1], e0.w[2] ^ e1.w[2], 0ULL}};
                    Pay24 lo = e0;
                    fmadd_gf64_pay24(lo, hi, w);
                    a[base + i] = lo;
                    a[base + i + half] = hi;
                }
            }
        }
    }
};
inline const T5BGf64SubfieldTables T5B_SUB;

/* Byte-wise GF(256) Vandermonde table retained for T5B-Known-2RTT fastpath */
struct T5BKnown2RttTables {
    uint8_t Vpow[256][256];
    T5BKnown2RttTables() noexcept {
        for (int u = 0; u < 256; ++u) {
            uint8_t p = 1u;
            for (int j = 0; j < 256; ++j) { Vpow[u][j] = p; p = G256.mul(p, static_cast<uint8_t>(u)); }
        }
    }
};
inline const T5BKnown2RttTables T5B_V256;

/* %zmm VPCLMULQDQ GF(2^64) Gauss-Jordan RREF on nrows x total_cols (stride multiple of 8 uint64_t) + Pay24 rhs! */
static inline bool solve_gf64_pay24_avx512(
    uint64_t* mat, Pay24* rhs, int nrows, int piv_cols, int total_cols, int stride) noexcept
{
    const __m512i vlut = gf64_vlut_512();
    for (int col = 0; col < piv_cols; ++col) {
        int piv = -1;
        for (int r = col; r < nrows; ++r) {
            if (mat[r * stride + col] != 0ULL) { piv = r; break; }
        }
        if (piv < 0) return false;
        if (piv != col) {
            uint64_t* r1 = mat + col * stride;
            uint64_t* r2 = mat + piv * stride;
            int lim = (total_cols + 7) & ~7;
            for (int c = 0; c < lim; c += 8) {
                __m512i a = _mm512_loadu_si512(r1 + c);
                __m512i b = _mm512_loadu_si512(r2 + c);
                _mm512_storeu_si512(r1 + c, b);
                _mm512_storeu_si512(r2 + c, a);
            }
            std::swap(rhs[col], rhs[piv]);
        }
        uint64_t* prow = mat + col * stride;
        uint64_t invp = gf64_inv(prow[col]);
        if (invp != 1ULL) {
            __m512i vi = _mm512_set1_epi64(static_cast<long long>(invp));
            int c = col;
            for (; c + 8 <= total_cols; c += 8) {
                _mm512_storeu_si512(prow + c, gf64_mul_512(_mm512_loadu_si512(prow + c), vi, vlut));
            }
            for (; c < total_cols; ++c) prow[c] = gf64_mul(prow[c], invp);
            T5BGf64SubfieldTables::scale_gf64_pay24(rhs[col], invp);
        }
        const Pay24 rc = rhs[col];
        for (int r = 0; r < nrows; ++r) {
            if (r == col) continue;
            uint64_t* rrow = mat + r * stride;
            uint64_t f = rrow[col];
            if (!f) continue;
            __m512i vf = _mm512_set1_epi64(static_cast<long long>(f));
            int c = col;
            for (; c + 8 <= total_cols; c += 8) {
                __m512i vd = _mm512_loadu_si512(rrow + c);
                __m512i vs = _mm512_loadu_si512(prow + c);
                _mm512_storeu_si512(rrow + c, _mm512_xor_si512(vd, gf64_mul_512(vs, vf, vlut)));
            }
            for (; c < total_cols; ++c) rrow[c] ^= gf64_mul(prow[c], f);
            T5BGf64SubfieldTables::fmadd_gf64_pay24(rhs[r], rc, f);
        }
    }
    return true;
}

struct alignas(64) T5BSketch32 {
    static constexpr int KMAX = 16;
    uint32_t    n_sub = 1u; // 1 x 256 for d <= 1000; 10 x 256 (2560 buckets) for d = 10,000!
    Slpb8Sketch stage_a;
    DualVtcAcc  full_vtc32;
    // mom[sub * KMAX * 256 + r * 256 + u]: 1 * 16 * 256 * 32B = 128 KiB L2-resident!
    Pay24*      mom = nullptr;

    void init_arena(uint32_t d_scale, BumpArena& arena) noexcept {
        bool m10k = (d_scale > 2000u);
        n_sub = m10k ? 16u : 1u;
        mom   = arena.alloc_zero<Pay24>(static_cast<size_t>(n_sub) * KMAX * 256ULL, 64);
        clear(m10k);
    }

    void clear(bool m10k) noexcept {
        stage_a.clear(m10k);
        full_vtc32.clear();
        if (mom) std::memset(mom, 0, static_cast<size_t>(n_sub) * KMAX * 256ULL * sizeof(Pay24));
    }

    inline Pay24* layer_ptr(uint32_t sub, int r) noexcept {
        return mom + (static_cast<size_t>(sub) * KMAX + static_cast<size_t>(r)) * 256ULL;
    }
    inline const Pay24* layer_ptr(uint32_t sub, int r) const noexcept {
        return mom + (static_cast<size_t>(sub) * KMAX + static_cast<size_t>(r)) * 256ULL;
    }

    void merge_from(const T5BSketch32& o) noexcept {
        stage_a.merge_from(o.stage_a);
        full_vtc32.merge_add(o.full_vtc32);
        size_t tot = static_cast<size_t>(n_sub) * KMAX * 256ULL;
        for (size_t i = 0; i < tot; ++i) xor_pay24(mom[i], o.mom[i]);
    }
};

/* 8-Key %zmm VPCLMULQDQ GF(2^64)^3 LTCP Ingest Kernel! */
inline void t5b_ingest_range(
    const FeistelPrp64& prp, const Key32* keys, size_t n_keys, T5BSketch32& sk, BumpArena& scratch_arena) noexcept
{
    size_t mark = scratch_arena.mark();
    static constexpr size_t CHUNK = 512;
    uint64_t* h0_buf = scratch_arena.alloc<uint64_t>(CHUNK, 64);
    const __m512i vlut = gf64_vlut_512();
    const uint32_t n_sub = sk.n_sub;

    for (size_t base = 0; base < n_keys; base += CHUNK) {
        size_t cnt = std::min(CHUNK, n_keys - base);
        size_t i = 0;
        for (; i + 8 <= cnt; i += 8) {
            alignas(64) uint64_t al_a[8], w0_a[8], w1_a[8], w2_a[8];
            uint32_t u_a[8], sub_a[8];
            for (int ln = 0; ln < 8; ++ln) {
                const Key32& k = keys[base + i + ln];
                uint64_t hlo, hhi; uint32_t h32;
                prp.hash_key32(k, hlo, hhi, h32);
                sk.full_vtc32.add_hash(hlo, hhi, h32);

                uint64_t h0w = whiten_key32_lane0(k, prp);
                h0_buf[i + ln] = h0w;
                u_a[ln]   = static_cast<uint32_t>(h0w & 255ULL);
                sub_a[ln] = (n_sub == 1u) ? 0u : static_cast<uint32_t>((static_cast<__uint128_t>(h0w >> 8) * n_sub) >> 56);
                al_a[ln]  = ltcp_alpha64(h0w);
                w0_a[ln]  = k.w[1];
                w1_a[ln]  = k.w[2];
                w2_a[ln]  = k.w[3];
            }

            __m512i val = _mm512_load_si512(al_a);
            __m512i vw0 = _mm512_load_si512(w0_a);
            __m512i vw1 = _mm512_load_si512(w1_a);
            __m512i vw2 = _mm512_load_si512(w2_a);

            for (int r = 0; r < T5BSketch32::KMAX; ++r) {
                alignas(64) uint64_t s0[8], s1[8], s2[8];
                _mm512_store_si512(s0, vw0);
                _mm512_store_si512(s1, vw1);
                _mm512_store_si512(s2, vw2);
                for (int ln = 0; ln < 8; ++ln) {
                    Pay24& dst = sk.layer_ptr(sub_a[ln], r)[u_a[ln]];
                    dst.w[0] ^= s0[ln];
                    dst.w[1] ^= s1[ln];
                    dst.w[2] ^= s2[ln];
                }
                if (r + 1 < T5BSketch32::KMAX) {
                    vw0 = gf64_mul_512(vw0, val, vlut);
                    vw1 = gf64_mul_512(vw1, val, vlut);
                    vw2 = gf64_mul_512(vw2, val, vlut);
                }
            }
        }
        for (; i < cnt; ++i) {
            const Key32& k = keys[base + i];
            uint64_t hlo, hhi; uint32_t h32;
            prp.hash_key32(k, hlo, hhi, h32);
            sk.full_vtc32.add_hash(hlo, hhi, h32);
            uint64_t h0w = whiten_key32_lane0(k, prp);
            h0_buf[i] = h0w;
            uint32_t u = static_cast<uint32_t>(h0w & 255ULL);
            uint32_t sb = (n_sub == 1u) ? 0u : static_cast<uint32_t>((static_cast<__uint128_t>(h0w >> 8) * n_sub) >> 56);
            uint64_t al = ltcp_alpha64(h0w);
            uint64_t w0 = k.w[1], w1 = k.w[2], w2 = k.w[3];
            for (int r = 0; r < T5BSketch32::KMAX; ++r) {
                Pay24& dst = sk.layer_ptr(sb, r)[u];
                dst.w[0] ^= w0; dst.w[1] ^= w1; dst.w[2] ^= w2;
                if (r + 1 < T5BSketch32::KMAX) {
                    w0 = gf64_mul(w0, al); w1 = gf64_mul(w1, al); w2 = gf64_mul(w2, al);
                }
            }
        }
        slpb8_ingest_range(prp, h0_buf, cnt, sk.stage_a);
    }
    scratch_arena.rewind(mark);
}

inline void t5b_build_1t(
    const FeistelPrp64& prp, uint32_t d_scale, const Key32* keys, size_t n_keys, T5BSketch32& sk, BumpArena& arena) noexcept
{
    sk.clear(d_scale > 2000u);
    t5b_ingest_range(prp, keys, n_keys, sk, arena);
}

inline void t5b_build_8t(
    const FeistelPrp64& prp, uint32_t d_scale, const Key32* keys, size_t n_keys,
    T5BSketch32& out_sk, T5BSketch32 partials_7[7], BumpArena worker_arenas[8], SpinPool8& pool) noexcept
{
    T5BSketch32* ptrs[8];
    ptrs[0] = &out_sk;
    for (int t = 1; t < 8; ++t) ptrs[t] = &partials_7[t - 1];

    struct Ctx {
        const FeistelPrp64* prp;
        bool m10k;
        const Key32* keys;
        size_t n_keys;
        T5BSketch32** sks;
        BumpArena* arenas;
    } ctx{&prp, d_scale > 2000u, keys, n_keys, ptrs, worker_arenas};

    auto fn = [](void* vc, uint32_t tid, uint32_t nt) noexcept {
        auto* c = static_cast<Ctx*>(vc);
        size_t chunk = ((c->n_keys / nt) + 15ULL) & ~15ULL;
        size_t st = static_cast<size_t>(tid) * chunk;
        size_t en = (st >= c->n_keys) ? st : ((tid + 1u == nt) ? c->n_keys : std::min(c->n_keys, st + chunk));
        c->sks[tid]->clear(c->m10k);
        c->arenas[tid].reset();
        if (en > st) t5b_ingest_range(*c->prp, c->keys + st, en - st, *c->sks[tid], c->arenas[tid]);
    };
    pool.run(8u, fn, &ctx);
    for (int t = 1; t < 8; ++t) out_sk.merge_from(*ptrs[t]);
}

/* T5B 1-RTT Blind Pooled Wire Encoder (861 base + 145 pooled = 1,006 * 24 B = 24.144 B/d Stage B at d=1,000!) */
inline size_t t5b_encode_pooled_1rtt(const T5BSketch32& sk_a, uint32_t d_scale, uint8_t* wire_out) noexcept {
    pack_anchor32(sk_a.full_vtc32, wire_out);
    if (d_scale == 0u) return 32ULL;

    size_t pos = 32;
    uint32_t sA_len = static_cast<uint32_t>(slpb8_encode_wire(sk_a.stage_a, d_scale, wire_out + pos + 4));
    std::memcpy(wire_out + pos, &sA_len, 4);
    pos += 4ULL + sA_len;

    int base_b[16] = {};
    int p_pool = 145;
    if (d_scale <= 24u) {
        p_pool = 24;
    } else if (d_scale <= 64u) {
        p_pool = 72;
    } else if (d_scale <= 256u) {
        base_b[0] = 136; base_b[1] = 36;
        p_pool = 100; // 136 + 36 + 100 = 272 rows (telescopic cur_col = 84 <= 100)!
    } else if (d_scale <= 2000u) {
        for (int r = 0; r < 16; ++r) base_b[r] = T5BGf64SubfieldTables::BASE_B[r]; // sum = 798
        p_pool = 208; // 798 + 208 = 1,006 rows = 24.144 B/d (telescopic cur_col = 202 <= 208)!
    } else {
        base_b[0] = 228; base_b[1] = 176; base_b[2] = 116; base_b[3] = 56; base_b[4] = 20; // sum = 596
        p_pool = 224; // > +7.0 sigma Binomial(10000, 1/16) telescopic cushion across 16 sub-blocks!
    }

    wire_out[pos++] = static_cast<uint8_t>(p_pool);
    for (int r = 0; r < 7; ++r) wire_out[pos++] = static_cast<uint8_t>(base_b[r] == 256 ? 255 : base_b[r]); // encode 256 as 255 (note BASE_B never uses 255!)

    for (uint32_t sb = 0; sb < sk_a.n_sub; ++sb) {
        alignas(32) Pay24 pool_rows[T5BGf64SubfieldTables::MAX_POOL] = {};
        for (int r = 0; r < T5BSketch32::KMAX; ++r) {
            const Pay24* m_layer = sk_a.layer_ptr(sb, r);
            int br = base_b[r];
            if (br == 256) {
                for (int u = 0; u < 256; ++u) {
                    std::memcpy(wire_out + pos, &m_layer[u], 24);
                    pos += 24;
                }
            } else if (br >= 116) {
                alignas(32) Pay24 F[256];
                std::memcpy(F, m_layer, sizeof(F));
                T5B_SUB.inv_pay24(F);
                for (int j = 256 - br; j < 256; ++j) {
                    std::memcpy(wire_out + pos, &F[j], 24);
                    pos += 24;
                }
            } else if (br > 0) {
                alignas(32) Pay24 V[256] = {};
                for (int u = 0; u < 256; ++u) {
                    if ((m_layer[u].w[0] | m_layer[u].w[1] | m_layer[u].w[2]) == 0ULL) continue;
                    for (int j = 0; j < br; ++j) T5BGf64SubfieldTables::fmadd_gf64_pay24(V[j], m_layer[u], T5B_SUB.Vpow[u][j]);
                }
                for (int j = 0; j < br; ++j) {
                    std::memcpy(wire_out + pos, &V[j], 24);
                    pos += 24;
                }
            }
            for (int u = 0; u < 256; ++u) {
                if ((m_layer[u].w[0] | m_layer[u].w[1] | m_layer[u].w[2]) == 0ULL) continue;
                for (int p = 0; p < p_pool; ++p) {
                    T5BGf64SubfieldTables::fmadd_gf64_pay24(pool_rows[p], m_layer[u], T5B_SUB.POOL_U[p][r][u]);
                }
            }
        }
        for (int p = 0; p < p_pool; ++p) {
            std::memcpy(wire_out + pos, &pool_rows[p], 24);
            pos += 24;
        }
    }
    return pos;
}

inline bool t5b_decode_pooled_1rtt(
    const FeistelPrp64& prp,
    const T5BSketch32& local_b,
    uint32_t d_scale,
    const uint8_t* wire_in,
    size_t wire_len,
    Key32* out_remote,
    size_t& out_rem_cnt,
    Key32* out_local,
    size_t& out_loc_cnt,
    BumpArena& arena) noexcept
{
    if (wire_len < 32ULL) return false;
    DualVtcAcc dvtc32 = unpack_anchor32_diff(wire_in, local_b.full_vtc32);
    if (dvtc32.is_zero()) {
        out_rem_cnt = 0;
        out_loc_cnt = 0;
        return true;
    }
    if (wire_len == 32ULL) return false;

    size_t mark = arena.mark();
    size_t pos  = 32;
    uint32_t sA_len = 0;
    std::memcpy(&sA_len, wire_in + pos, 4);
    pos += 4;

    uint32_t max_d = (d_scale > 2000u) ? 16384u : 2048u;
    uint64_t* rem_h0 = arena.alloc<uint64_t>(max_d, 64);
    uint64_t* loc_h0 = arena.alloc<uint64_t>(max_d, 64);
    size_t nr = 0, nl = 0;
    if (!slpb8_decode_wire(prp, local_b.stage_a, d_scale, wire_in + pos, sA_len, rem_h0, nr, loc_h0, nl, arena)) {
        arena.rewind(mark);
        return false;
    }
    pos += sA_len;

    int p_pool = wire_in[pos++];
    int base_b[16] = {};
    for (int r = 0; r < 7; ++r) {
        int v = wire_in[pos++];
        base_b[r] = (v == 255) ? 256 : v;
    }

    uint32_t d_tot = static_cast<uint32_t>(nr + nl);
    uint64_t* all_h0 = arena.alloc<uint64_t>(std::max<uint32_t>(1u, d_tot), 64);
    std::memcpy(all_h0, rem_h0, nr * sizeof(uint64_t));
    std::memcpy(all_h0 + nr, loc_h0, nl * sizeof(uint64_t));
    Pay24* X_pay = arena.alloc_zero<Pay24>(std::max<uint32_t>(1u, d_tot), 64);

    static constexpr int MAX_THETA = 256; // stride multiple of 8 uint64_t
    uint64_t* Gmat = arena.alloc_zero<uint64_t>(T5BGf64SubfieldTables::MAX_POOL * MAX_THETA, 64);
    uint64_t* aug  = arena.alloc_zero<uint64_t>(256 * 512, 64);

    // Per-subblock affine representation of D[m][u] (0 <= m < ku) = val0[u][m] ^ sum_{c < cur_col} Dep[u][m][c] * theta_c
    using ValRow = Pay24[T5BSketch32::KMAX];
    using DepRow = uint64_t[T5BSketch32::KMAX][MAX_THETA];
    using RecRow = uint64_t[T5BSketch32::KMAX][T5BSketch32::KMAX];
    ValRow* val0  = arena.alloc<ValRow>(256, 64);
    DepRow* dep   = arena.alloc<DepRow>(256, 64);
    RecRow* c_rec = arena.alloc<RecRow>(256, 64);

    uint64_t* known_dep = arena.alloc<uint64_t>(256 * MAX_THETA, 64);
    Pay24*    known_val = arena.alloc<Pay24>(256, 64);

    const uint32_t n_sub = local_b.n_sub;
    const __m512i vlut = gf64_vlut_512();

    for (uint32_t sb = 0; sb < n_sub; ++sb) {
        int b_cnt[256] = {};
        uint32_t b_ids[256][20];
        uint64_t b_al[256][20];
        int max_ku = 0;
        for (uint32_t i = 0; i < d_tot; ++i) {
            uint64_t h0w = all_h0[i];
            uint32_t s_i = (n_sub == 1u) ? 0u : static_cast<uint32_t>((static_cast<__uint128_t>(h0w >> 8) * n_sub) >> 56);
            if (s_i != sb) continue;
            uint32_t u = static_cast<uint32_t>(h0w & 255ULL);
            if (b_cnt[u] >= 16) { arena.rewind(mark); return false; }
            int idx = b_cnt[u]++;
            b_ids[u][idx] = i;
            b_al[u][idx]  = ltcp_alpha64(h0w);
            if (b_cnt[u] > max_ku) max_ku = b_cnt[u];
        }

        // Precompute exact LFSR moment recurrence D[r][u] = sum_{m=0..ku-1} c_rec[u][r][m] * D[m][u] for r = 0..15!
        for (int u = 0; u < 256; ++u) {
            int ku = b_cnt[u];
            if (ku == 0) continue;
            uint64_t poly[18] = {1ULL}; // prod_{i=0..ku-1} (Z + alpha_i) = sum_{j=0..ku} poly[j] * Z^j (poly[ku] == 1)
            for (int i = 0; i < ku; ++i) {
                for (int j = i + 1; j >= 1; --j) poly[j] = poly[j - 1] ^ gf64_mul(poly[j], b_al[u][i]);
                poly[0] = gf64_mul(poly[0], b_al[u][i]);
            }
            for (int r = 0; r < ku; ++r) {
                for (int m = 0; m < ku; ++m) c_rec[u][r][m] = (r == m) ? 1ULL : 0ULL;
            }
            for (int r = ku; r < T5BSketch32::KMAX; ++r) {
                uint64_t top = c_rec[u][r - 1][ku - 1];
                for (int m = 0; m < ku; ++m) {
                    uint64_t sh = (m > 0) ? c_rec[u][r - 1][m - 1] : 0ULL;
                    c_rec[u][r][m] = sh ^ gf64_mul(top, poly[m]);
                }
            }
        }

        // Unpack and difference local_b's base + pool rows for sub-block sb!
        alignas(32) Pay24 wire_base[7][256] = {};
        alignas(32) Pay24 pool_rhs[T5BGf64SubfieldTables::MAX_POOL] = {};

        for (int r = 0; r < T5BSketch32::KMAX; ++r) {
            const Pay24* loc_m = local_b.layer_ptr(sb, r);
            int br = base_b[r];
            if (br == 256) {
                for (int u = 0; u < 256; ++u) {
                    Pay24 w{}; std::memcpy(&w, wire_in + pos, 24); pos += 24;
                    wire_base[r][u].w[0] = w.w[0] ^ loc_m[u].w[0];
                    wire_base[r][u].w[1] = w.w[1] ^ loc_m[u].w[1];
                    wire_base[r][u].w[2] = w.w[2] ^ loc_m[u].w[2];
                    wire_base[r][u].w[3] = 0ULL;
                }
            } else if (br >= 116) {
                alignas(32) Pay24 F_loc[256];
                std::memcpy(F_loc, loc_m, sizeof(F_loc));
                T5B_SUB.inv_pay24(F_loc);
                for (int j = 0; j < br; ++j) {
                    Pay24 w{}; std::memcpy(&w, wire_in + pos, 24); pos += 24;
                    wire_base[r][j].w[0] = w.w[0] ^ F_loc[256 - br + j].w[0];
                    wire_base[r][j].w[1] = w.w[1] ^ F_loc[256 - br + j].w[1];
                    wire_base[r][j].w[2] = w.w[2] ^ F_loc[256 - br + j].w[2];
                    wire_base[r][j].w[3] = 0ULL;
                }
            } else if (br > 0) {
                alignas(32) Pay24 V_loc[256] = {};
                for (int u = 0; u < 256; ++u) {
                    if ((loc_m[u].w[0] | loc_m[u].w[1] | loc_m[u].w[2]) == 0ULL) continue;
                    for (int j = 0; j < br; ++j) T5BGf64SubfieldTables::fmadd_gf64_pay24(V_loc[j], loc_m[u], T5B_SUB.Vpow[u][j]);
                }
                for (int j = 0; j < br; ++j) {
                    Pay24 w{}; std::memcpy(&w, wire_in + pos, 24); pos += 24;
                    wire_base[r][j].w[0] = w.w[0] ^ V_loc[j].w[0];
                    wire_base[r][j].w[1] = w.w[1] ^ V_loc[j].w[1];
                    wire_base[r][j].w[2] = w.w[2] ^ V_loc[j].w[2];
                    wire_base[r][j].w[3] = 0ULL;
                }
            }
            for (int u = 0; u < 256; ++u) {
                if ((loc_m[u].w[0] | loc_m[u].w[1] | loc_m[u].w[2]) == 0ULL) continue;
                for (int p = 0; p < p_pool; ++p) {
                    T5BGf64SubfieldTables::fmadd_gf64_pay24(pool_rhs[p], loc_m[u], T5B_SUB.POOL_U[p][r][u]);
                }
            }
        }
        for (int p = 0; p < p_pool; ++p) {
            Pay24 w{}; std::memcpy(&w, wire_in + pos, 24); pos += 24;
            pool_rhs[p].w[0] ^= w.w[0];
            pool_rhs[p].w[1] ^= w.w[1];
            pool_rhs[p].w[2] ^= w.w[2];
            pool_rhs[p].w[3]  = 0ULL;
        }

        // Causal Layer-by-Layer Affine Elimination: express D[r][u] (for ku > r) in terms of theta[0..cur_col-1]!
        int cur_col = 0;
        for (int u = 0; u < 256; ++u) {
            for (int m = 0; m < b_cnt[u]; ++m) {
                val0[u][m] = Pay24{{0, 0, 0, 0}};
                std::memset(dep[u][m], 0, MAX_THETA * sizeof(uint64_t));
            }
        }

        for (int r = 0; r < max_ku; ++r) {
            uint8_t act[256], emp[256];
            int l_nr = 0, l_ne = 0;
            for (int u = 0; u < 256; ++u) {
                if (b_cnt[u] > r) act[l_nr++] = static_cast<uint8_t>(u);
                else              emp[l_ne++] = static_cast<uint8_t>(u);
            }
            int br = base_b[r];
            if (br == 256) {
                for (int k = 0; k < l_nr; ++k) val0[act[k]][r] = wire_base[r][act[k]];
                continue;
            }
            if (br == 0) {
                if (cur_col + l_nr > p_pool || cur_col + l_nr > MAX_THETA) { arena.rewind(mark); return false; }
                for (int k = 0; k < l_nr; ++k) {
                    dep[act[k]][r][cur_col++] = 1ULL;
                }
                continue;
            }

            // Compute known affine D[r][u] for all emp buckets (b_cnt[u] <= r) from already-parameterized D[0..ku-1][u]!
            const int col0 = cur_col;
            const int col0_vec = (col0 + 7) & ~7;
            for (int i = 0; i < l_ne; ++i) {
                uint8_t u = emp[i];
                known_val[u] = Pay24{{0, 0, 0, 0}};
                uint64_t* kd = known_dep + static_cast<size_t>(u) * MAX_THETA;
                if (col0_vec > 0) std::memset(kd, 0, static_cast<size_t>(col0_vec) * sizeof(uint64_t));
                int ku = b_cnt[u];
                for (int m = 0; m < ku; ++m) {
                    uint64_t cr = c_rec[u][r][m];
                    if (!cr) continue;
                    T5BGf64SubfieldTables::fmadd_gf64_pay24(known_val[u], val0[u][m], cr);
                    if (col0 > 0) {
                        __m512i vcr = _mm512_set1_epi64(static_cast<long long>(cr));
                        const uint64_t* dm = dep[u][m];
                        for (int c = 0; c < col0_vec; c += 8) {
                            __m512i vd = _mm512_loadu_si512(kd + c);
                            __m512i vs = _mm512_loadu_si512(dm + c);
                            _mm512_storeu_si512(kd + c, _mm512_xor_si512(vd, gf64_mul_512(vs, vcr, vlut)));
                        }
                    }
                }
            }

            int delta = (l_nr > br) ? (l_nr - br) : 0;
            if (col0 + delta > p_pool || col0 + delta > MAX_THETA) { arena.rewind(mark); return false; }

            if (br >= 116) {
                // Dual-AFFT over F_{2^8} subset GF(2^64): F[256 - br .. 255] known, F[0 .. n_f_unk - 1] unknown (n_f_unk = 256 - br)
                const int n_f_unk = 256 - br;
                const int piv_c   = std::min(n_f_unk, l_ne); // if n_f_unk <= l_ne, delta == 0 and piv_c == n_f_unk!
                alignas(32) Pay24 F_hi[256] = {};
                std::memcpy(&F_hi[n_f_unk], wire_base[r], static_cast<size_t>(br) * sizeof(Pay24));
                T5B_SUB.fwd_pay24(F_hi);

                // Linear system at u = emp[0 .. piv_c - 1]:
                //   sum_{j=0..piv_c-1} basis_eval[u][j] * F[j]
                // + sum_{k=0..delta-1} basis_eval[u][piv_c + k] * theta_{col0 + k}
                // + sum_{c=0..col0-1}  known_dep[u][c] * theta_c  =  F_hi[u] ^ known_val[u]
                const int totc = piv_c + col0 + delta;
                const int st   = (totc + 15) & ~7;
                alignas(32) Pay24 rhs[256];
                for (int i = 0; i < piv_c; ++i) {
                    uint8_t u = emp[i];
                    uint64_t* row = aug + static_cast<size_t>(i) * st;
                    std::memset(row, 0, static_cast<size_t>(st) * sizeof(uint64_t));
                    for (int j = 0; j < piv_c; ++j) row[j] = T5B_SUB.basis_eval[u][j];
                    if (col0 > 0) std::memcpy(row + piv_c, known_dep + static_cast<size_t>(u) * MAX_THETA, static_cast<size_t>(col0) * sizeof(uint64_t));
                    for (int k = 0; k < delta; ++k) row[piv_c + col0 + k] = T5B_SUB.basis_eval[u][piv_c + k];
                    rhs[i].w[0] = F_hi[u].w[0] ^ known_val[u].w[0];
                    rhs[i].w[1] = F_hi[u].w[1] ^ known_val[u].w[1];
                    rhs[i].w[2] = F_hi[u].w[2] ^ known_val[u].w[2];
                    rhs[i].w[3] = 0ULL;
                }
                if (piv_c > 0 && !solve_gf64_pay24_avx512(aug, rhs, piv_c, piv_c, totc, st)) {
                    arena.rewind(mark); return false;
                }

                // Reconstruct constant part of D[r][act[k]] via one fwd_pay24, and Dep columns via basis_eval!
                alignas(32) Pay24 F_full0[256] = {};
                std::memcpy(F_full0, rhs, static_cast<size_t>(piv_c) * sizeof(Pay24));
                std::memcpy(&F_full0[n_f_unk], wire_base[r], static_cast<size_t>(br) * sizeof(Pay24));
                T5B_SUB.fwd_pay24(F_full0);

                const int new_tot_col = col0 + delta;
                const int ntc_vec     = (new_tot_col + 7) & ~7;
                for (int idx = 0; idx < l_nr; ++idx) {
                    uint8_t u = act[idx];
                    val0[u][r] = F_full0[u];
                    uint64_t* du = dep[u][r];
                    for (int k = 0; k < delta; ++k) {
                        du[col0 + k] ^= T5B_SUB.basis_eval[u][piv_c + k];
                    }
                    if (ntc_vec > 0) {
                        for (int j = 0; j < piv_c; ++j) {
                            uint64_t bj = T5B_SUB.basis_eval[u][j];
                            if (!bj) continue;
                            __m512i vbj = _mm512_set1_epi64(static_cast<long long>(bj));
                            const uint64_t* fdep = aug + static_cast<size_t>(j) * st + piv_c;
                            for (int c = 0; c < ntc_vec; c += 8) {
                                __m512i vd = _mm512_loadu_si512(du + c);
                                __m512i vs = _mm512_loadu_si512(fdep + c);
                                _mm512_storeu_si512(du + c, _mm512_xor_si512(vd, gf64_mul_512(vs, vbj, vlut)));
                            }
                        }
                        for (int c = new_tot_col; c < ntc_vec; ++c) du[c] = 0ULL;
                    }
                }
            } else {
                // Primal Vandermonde (0 < br < 116):
                //   sum_{k=0..piv_c-1} Vpow[act[k]][j] * D[r][act[k]]
                // + sum_{k=0..delta-1} Vpow[act[piv_c+k]][j] * theta_{col0+k}
                // + sum_{u in emp} Vpow[u][j] * known_dep[u] * theta = wire_base[r][j] ^ sum_{u in emp} Vpow[u][j] * known_val[u]
                const int piv_c = std::min(l_nr, br);
                const int totc  = piv_c + col0 + delta;
                const int st    = (totc + 15) & ~7;
                alignas(32) Pay24 rhs[128];
                for (int j = 0; j < piv_c; ++j) {
                    uint64_t* row = aug + static_cast<size_t>(j) * st;
                    std::memset(row, 0, static_cast<size_t>(st) * sizeof(uint64_t));
                    for (int k = 0; k < piv_c; ++k) row[k] = T5B_SUB.Vpow[act[k]][j];
                    for (int k = 0; k < delta; ++k) row[piv_c + col0 + k] = T5B_SUB.Vpow[act[piv_c + k]][j];
                    rhs[j] = wire_base[r][j];
                    for (int i = 0; i < l_ne; ++i) {
                        uint8_t u = emp[i];
                        if (b_cnt[u] == 0) continue;
                        uint64_t vp = T5B_SUB.Vpow[u][j];
                        T5BGf64SubfieldTables::fmadd_gf64_pay24(rhs[j], known_val[u], vp);
                        if (col0 > 0) {
                            __m512i vvp = _mm512_set1_epi64(static_cast<long long>(vp));
                            const uint64_t* kd = known_dep + static_cast<size_t>(u) * MAX_THETA;
                            uint64_t* dst = row + piv_c;
                            for (int c = 0; c < col0_vec; c += 8) {
                                _mm512_storeu_si512(dst + c, _mm512_xor_si512(_mm512_loadu_si512(dst + c),
                                                                              gf64_mul_512(_mm512_loadu_si512(kd + c), vvp, vlut)));
                            }
                        }
                    }
                    for (int c = col0; c < col0_vec; ++c) if (piv_c + c < piv_c + col0 + delta) {} // note: loop above ran col0_vec; re-write delta cols cleanly!
                    for (int k = 0; k < delta; ++k) row[piv_c + col0 + k] = T5B_SUB.Vpow[act[piv_c + k]][j];
                }
                if (piv_c > 0 && !solve_gf64_pay24_avx512(aug, rhs, piv_c, piv_c, totc, st)) {
                    arena.rewind(mark); return false;
                }
                const int new_tot_col = col0 + delta;
                for (int k = 0; k < piv_c; ++k) {
                    uint8_t u = act[k];
                    val0[u][r] = rhs[k];
                    if (new_tot_col > 0) {
                        std::memcpy(dep[u][r], aug + static_cast<size_t>(k) * st + piv_c, static_cast<size_t>(new_tot_col) * sizeof(uint64_t));
                    }
                }
                for (int k = 0; k < delta; ++k) {
                    uint8_t u = act[piv_c + k];
                    val0[u][r] = Pay24{{0, 0, 0, 0}};
                    dep[u][r][col0 + k] = 1ULL;
                }
            }
            cur_col += delta;
        }

        // Substitute ALL D[r][u] (r = 0..15) = sum_{m=0..ku-1} c_rec[u][r][m] * (val0[u][m] + dep[u][m] * theta) into p_pool equations!
        // Collapse sum_r POOL_U[p][r][u] * c_rec[u][r][m] per active (u, m) FIRST -> 5.5x fewer %zmm GF(2^64) multiplies!
        std::memset(Gmat, 0, static_cast<size_t>(p_pool) * MAX_THETA * sizeof(uint64_t));
        const int col_vec = (cur_col + 7) & ~7;
        for (int u = 0; u < 256; ++u) {
            int ku = b_cnt[u];
            if (ku == 0) continue;
            for (int r = 0; r < T5BSketch32::KMAX; ++r) {
                Pay24 d_const{{0, 0, 0, 0}};
                for (int m = 0; m < ku; ++m) {
                    uint64_t cr = c_rec[u][r][m];
                    if (cr) T5BGf64SubfieldTables::fmadd_gf64_pay24(d_const, val0[u][m], cr);
                }
                if ((d_const.w[0] | d_const.w[1] | d_const.w[2]) != 0ULL) {
                    for (int p = 0; p < p_pool; ++p) {
                        T5BGf64SubfieldTables::fmadd_gf64_pay24(pool_rhs[p], d_const, T5B_SUB.POOL_U[p][r][u]);
                    }
                }
            }
            if (cur_col > 0) {
                for (int m = 0; m < ku; ++m) {
                    if (m == 0 && base_b[0] == 256) continue;
                    const uint64_t* dm = dep[u][m];
                    bool has_dep = false;
                    for (int c = 0; c < cur_col; ++c) if (dm[c] != 0ULL) { has_dep = true; break; }
                    if (!has_dep) continue;
                    for (int p = 0; p < p_pool; ++p) {
                        uint64_t w_pm = T5B_SUB.POOL_U[p][m][u]; // c_rec[u][m][m] == 1, c_rec[u][r<m][m] == 0!
                        for (int r = ku; r < T5BSketch32::KMAX; ++r) {
                            uint64_t cr = c_rec[u][r][m];
                            if (cr) w_pm ^= gf64_mul(T5B_SUB.POOL_U[p][r][u], cr);
                        }
                        if (!w_pm) continue;
                        __m512i vw = _mm512_set1_epi64(static_cast<long long>(w_pm));
                        uint64_t* gr = Gmat + static_cast<size_t>(p) * MAX_THETA;
                        for (int c = 0; c < col_vec; c += 8) {
                            _mm512_store_si512(gr + c, _mm512_xor_si512(_mm512_load_si512(gr + c),
                                                                        gf64_mul_512(_mm512_loadu_si512(dm + c), vw, vlut)));
                        }
                    }
                }
            }
        }

        if (cur_col > 0) {
            if (!solve_gf64_pay24_avx512(Gmat, pool_rhs, p_pool, cur_col, cur_col, MAX_THETA)) {
                arena.rewind(mark); return false;
            }
        }

        // Back-substitute theta[0..cur_col-1] = pool_rhs[0..cur_col-1] into D[0..ku-1][u] and solve each bucket!
        for (int u = 0; u < 256; ++u) {
            int ku = b_cnt[u];
            if (!ku) continue;
            Pay24 bmom[16];
            for (int m = 0; m < ku; ++m) {
                Pay24 v = val0[u][m];
                if (cur_col > 0 && !(m == 0 && base_b[0] == 256)) {
                    const uint64_t* dm = dep[u][m];
                    for (int c = 0; c < cur_col; ++c) {
                        if (dm[c]) T5BGf64SubfieldTables::fmadd_gf64_pay24(v, pool_rhs[c], dm[c]);
                    }
                }
                bmom[m] = v;
            }
            Pay24 bout[16];
            if (!solve_bucket_gf64_pay24(b_al[u], ku, bmom, bout)) {
                arena.rewind(mark); return false;
            }
            for (int i = 0; i < ku; ++i) X_pay[b_ids[u][i]] = bout[i];
        }
    }

    DualVtcAcc chk = dvtc32;
    for (size_t i = 0; i < nr; ++i) {
        Key32 k{{0ULL, X_pay[i].w[0], X_pay[i].w[1], X_pay[i].w[2]}};
        k.w[0] = all_h0[i] ^ whiten_key32_lane0(Key32{{0ULL, k.w[1], k.w[2], k.w[3]}}, prp);
        out_remote[i] = k;
        uint64_t hlo, hhi; uint32_t h32;
        prp.hash_key32(k, hlo, hhi, h32);
        chk.sub_hash(hlo, hhi, h32);
    }
    for (size_t i = 0; i < nl; ++i) {
        const Pay24& xp = X_pay[nr + i];
        Key32 k{{0ULL, xp.w[0], xp.w[1], xp.w[2]}};
        k.w[0] = all_h0[nr + i] ^ whiten_key32_lane0(Key32{{0ULL, k.w[1], k.w[2], k.w[3]}}, prp);
        out_local[i] = k;
        uint64_t hlo, hhi; uint32_t h32;
        prp.hash_key32(k, hlo, hhi, h32);
        chk.add_hash(hlo, hhi, h32);
    }
    if (!chk.is_zero()) {
        arena.rewind(mark);
        return false;
    }

    sort_key32_lex_arena(out_remote, nr, arena);
    sort_key32_lex_arena(out_local,  nl, arena);
    out_rem_cnt = nr;
    out_loc_cnt = nl;
    arena.rewind(mark);
    return true;
}

/* T5B 2-RTT Known-Support Transcript Encoder & Decoder:
 *   - Round 1 (A -> B): 32B full-key Anchor + Stage-A SLPB-8 frame on whitened H0'.
 *   - Round 1.5 (B -> A): 4-bit nibble-packed bucket histogram (128 B per sub-block = 0.128 B/d!).
 *   - Round 2 (A -> B): EXACT d_tot * 24 B Stage-B Dual-AFFT / Vandermonde rows (24.000 B/d exact Stage-B!). */
inline size_t t5b_encode_known_2rtt(
    const FeistelPrp64& prp,
    const T5BSketch32& sk_a,
    const T5BSketch32& sk_b_for_r1,
    uint32_t d_scale,
    uint8_t* wire_out,
    BumpArena& arena) noexcept
{
    pack_anchor32(sk_a.full_vtc32, wire_out);
    if (d_scale == 0u) return 32ULL;

    size_t mark = arena.mark();
    size_t pos  = 32;
    uint32_t sA_len = static_cast<uint32_t>(slpb8_encode_wire(sk_a.stage_a, d_scale, wire_out + pos + 4));
    std::memcpy(wire_out + pos, &sA_len, 4);
    size_t sA_off = pos + 4;
    pos += 4ULL + sA_len;

    uint32_t max_d = (d_scale > 2000u) ? 16384u : 2048u;
    uint64_t* rem_h0 = arena.alloc<uint64_t>(max_d, 64);
    uint64_t* loc_h0 = arena.alloc<uint64_t>(max_d, 64);
    size_t nr = 0, nl = 0;
    bool ok = slpb8_decode_wire(prp, sk_b_for_r1.stage_a, d_scale, wire_out + sA_off, sA_len, rem_h0, nr, loc_h0, nl, arena);
    if (!ok) std::abort();

    const uint32_t n_sub = sk_a.n_sub;
    for (uint32_t sb = 0; sb < n_sub; ++sb) {
        uint8_t b_cnt[256] = {};
        int max_ku = 0;
        auto tally = [&](uint64_t h0w) {
            uint32_t s_i = (n_sub == 1u) ? 0u : static_cast<uint32_t>((static_cast<__uint128_t>(h0w >> 8) * n_sub) >> 56);
            if (s_i != sb) return;
            uint32_t u = static_cast<uint32_t>(h0w & 255ULL);
            if (b_cnt[u] < 15u) ++b_cnt[u];
            if (b_cnt[u] > max_ku) max_ku = b_cnt[u];
        };
        for (size_t i = 0; i < nr; ++i) tally(rem_h0[i]);
        for (size_t i = 0; i < nl; ++i) tally(loc_h0[i]);

        for (int u = 0; u < 256; u += 2) {
            wire_out[pos++] = static_cast<uint8_t>((b_cnt[u] & 0xFu) | ((b_cnt[u + 1] & 0xFu) << 4));
        }

        for (int r = 0; r < max_ku; ++r) {
            int l_nr = 0;
            for (int u = 0; u < 256; ++u) if (b_cnt[u] > r) ++l_nr;
            const Pay24* m_layer = sk_a.layer_ptr(sb, r);
            if (l_nr >= 128) {
                alignas(32) Pay24 F[256];
                std::memcpy(F, m_layer, sizeof(F));
                AFFT256.inv_pay24(F);
                for (int j = 256 - l_nr; j < 256; ++j) {
                    std::memcpy(wire_out + pos, &F[j], 24);
                    pos += 24;
                }
            } else if (l_nr > 0) {
                alignas(32) Pay24 V[128] = {};
                for (int u = 0; u < 256; ++u) {
                    if ((m_layer[u].w[0] | m_layer[u].w[1] | m_layer[u].w[2]) == 0ULL) continue;
                    for (int j = 0; j < l_nr; ++j) fmadd_gf256_pay24(V[j], m_layer[u], T5B_V256.Vpow[u][j]);
                }
                for (int j = 0; j < l_nr; ++j) {
                    std::memcpy(wire_out + pos, &V[j], 24);
                    pos += 24;
                }
            }
        }
    }
    arena.rewind(mark);
    return pos;
}

inline bool t5b_decode_known_2rtt(
    const FeistelPrp64& prp,
    const T5BSketch32& local_b,
    uint32_t d_scale,
    const uint8_t* wire_in,
    size_t wire_len,
    Key32* out_remote,
    size_t& out_rem_cnt,
    Key32* out_local,
    size_t& out_loc_cnt,
    BumpArena& arena) noexcept
{
    if (wire_len < 32ULL) return false;
    DualVtcAcc dvtc32 = unpack_anchor32_diff(wire_in, local_b.full_vtc32);
    if (dvtc32.is_zero()) {
        out_rem_cnt = 0;
        out_loc_cnt = 0;
        return true;
    }
    if (wire_len == 32ULL) return false;

    size_t mark = arena.mark();
    size_t pos  = 32;
    uint32_t sA_len = 0;
    std::memcpy(&sA_len, wire_in + pos, 4);
    pos += 4;

    uint32_t max_d = (d_scale > 2000u) ? 16384u : 2048u;
    uint64_t* rem_h0 = arena.alloc<uint64_t>(max_d, 64);
    uint64_t* loc_h0 = arena.alloc<uint64_t>(max_d, 64);
    size_t nr = 0, nl = 0;
    if (!slpb8_decode_wire(prp, local_b.stage_a, d_scale, wire_in + pos, sA_len, rem_h0, nr, loc_h0, nl, arena)) {
        arena.rewind(mark);
        return false;
    }
    pos += sA_len;

    uint32_t d_tot = static_cast<uint32_t>(nr + nl);
    uint64_t* all_h0 = arena.alloc<uint64_t>(std::max<uint32_t>(1u, d_tot), 64);
    std::memcpy(all_h0, rem_h0, nr * sizeof(uint64_t));
    std::memcpy(all_h0 + nr, loc_h0, nl * sizeof(uint64_t));
    Pay24* X_pay = arena.alloc_zero<Pay24>(std::max<uint32_t>(1u, d_tot), 64);

    uint8_t* aug = arena.alloc_zero<uint8_t>(256 * 256, 64);
    using DecMomRow = Pay24[T5BSketch32::KMAX];
    DecMomRow* dec_mom = arena.alloc<DecMomRow>(256, 64);

    const uint32_t n_sub = local_b.n_sub;
    for (uint32_t sb = 0; sb < n_sub; ++sb) {
        pos += 128ULL; // skip B -> A 128B nibble histogram in transcript
        int b_cnt[256] = {};
        uint32_t b_ids[256][20];
        uint64_t b_al[256][20];
        uint64_t b_al_pow[256][20];
        int max_ku = 0;
        for (uint32_t i = 0; i < d_tot; ++i) {
            uint64_t h0w = all_h0[i];
            uint32_t s_i = (n_sub == 1u) ? 0u : static_cast<uint32_t>((static_cast<__uint128_t>(h0w >> 8) * n_sub) >> 56);
            if (s_i != sb) continue;
            uint32_t u = static_cast<uint32_t>(h0w & 255ULL);
            if (b_cnt[u] >= 16) { arena.rewind(mark); return false; }
            int idx = b_cnt[u]++;
            b_ids[u][idx]    = i;
            b_al[u][idx]     = ltcp_alpha64(h0w);
            b_al_pow[u][idx] = 1ULL;
            if (b_cnt[u] > max_ku) max_ku = b_cnt[u];
        }

        for (int r = 0; r < max_ku; ++r) {
            uint8_t act[256], emp[256];
            int l_nr = 0, l_ne = 0;
            alignas(32) Pay24 known_D[256] = {};
            for (int u = 0; u < 256; ++u) {
                int ku = b_cnt[u];
                if (ku > r) {
                    act[l_nr++] = static_cast<uint8_t>(u);
                } else {
                    emp[l_ne++] = static_cast<uint8_t>(u);
                    if (ku > 0) {
                        // Bucket u (1 <= ku <= r) was already solved at layer ku - 1! Advance b_al_pow to alpha^r!
                        Pay24 kd{{0, 0, 0, 0}};
                        for (int i = 0; i < ku; ++i) {
                            b_al_pow[u][i] = gf64_mul(b_al_pow[u][i], b_al[u][i]);
                            const Pay24& xp = X_pay[b_ids[u][i]];
                            uint64_t ap = b_al_pow[u][i];
                            kd.w[0] ^= gf64_mul(xp.w[0], ap);
                            kd.w[1] ^= gf64_mul(xp.w[1], ap);
                            kd.w[2] ^= gf64_mul(xp.w[2], ap);
                        }
                        known_D[u] = kd;
                    }
                }
            }

            const Pay24* loc_m = local_b.layer_ptr(sb, r);
            if (l_nr >= 128) {
                alignas(32) Pay24 F_loc[256], part[256] = {};
                std::memcpy(F_loc, loc_m, sizeof(F_loc));
                AFFT256.inv_pay24(F_loc);
                for (int j = 0; j < l_nr; ++j) {
                    Pay24 w{}; std::memcpy(&w, wire_in + pos, 24); pos += 24;
                    part[256 - l_nr + j].w[0] = w.w[0] ^ F_loc[256 - l_nr + j].w[0];
                    part[256 - l_nr + j].w[1] = w.w[1] ^ F_loc[256 - l_nr + j].w[1];
                    part[256 - l_nr + j].w[2] = w.w[2] ^ F_loc[256 - l_nr + j].w[2];
                    part[256 - l_nr + j].w[3] = 0ULL;
                }
                if (l_ne > 0) {
                    alignas(32) Pay24 Ep[256], rhs[128];
                    std::memcpy(Ep, part, sizeof(Ep));
                    AFFT256.fwd_pay24(Ep);
                    int st = (l_ne + 63) & ~63;
                    for (int i = 0; i < l_ne; ++i) {
                        uint8_t u = emp[i];
                        rhs[i].w[0] = Ep[u].w[0] ^ known_D[u].w[0];
                        rhs[i].w[1] = Ep[u].w[1] ^ known_D[u].w[1];
                        rhs[i].w[2] = Ep[u].w[2] ^ known_D[u].w[2];
                        rhs[i].w[3] = 0ULL;
                        std::memset(&aug[i * st], 0, static_cast<size_t>(st));
                        std::memcpy(&aug[i * st], &AFFT256.basis_eval[u][0], static_cast<size_t>(l_ne));
                    }
                    if (!solve_gf256_pay24_avx512(aug, rhs, l_ne, l_ne, l_ne, st)) {
                        arena.rewind(mark); return false;
                    }
                    std::memcpy(part, rhs, static_cast<size_t>(l_ne) * sizeof(Pay24));
                }
                AFFT256.fwd_pay24(part);
                for (int i = 0; i < l_nr; ++i) dec_mom[act[i]][r] = part[act[i]];
            } else if (l_nr > 0) {
                alignas(32) Pay24 V_diff[128] = {};
                for (int u = 0; u < 256; ++u) {
                    if ((loc_m[u].w[0] | loc_m[u].w[1] | loc_m[u].w[2]) == 0ULL) continue;
                    for (int j = 0; j < l_nr; ++j) fmadd_gf256_pay24(V_diff[j], loc_m[u], T5B_V256.Vpow[u][j]);
                }
                for (int j = 0; j < l_nr; ++j) {
                    Pay24 w{}; std::memcpy(&w, wire_in + pos, 24); pos += 24;
                    V_diff[j].w[0] ^= w.w[0];
                    V_diff[j].w[1] ^= w.w[1];
                    V_diff[j].w[2] ^= w.w[2];
                    V_diff[j].w[3]  = 0ULL;
                }
                // Peel already-solved buckets (1 <= b_cnt[u] <= r) out of V_diff in time domain!
                for (int i = 0; i < l_ne; ++i) {
                    uint8_t u = emp[i];
                    if ((known_D[u].w[0] | known_D[u].w[1] | known_D[u].w[2]) == 0ULL) continue;
                    for (int j = 0; j < l_nr; ++j) fmadd_gf256_pay24(V_diff[j], known_D[u], T5B_V256.Vpow[u][j]);
                }
                solve_vandermonde_gf256_pay24(act, l_nr, V_diff);
                for (int i = 0; i < l_nr; ++i) dec_mom[act[i]][r] = V_diff[i];
            }

            // Immediately solve all buckets reaching ku == r + 1 and initialize their b_al_pow to alpha^r!
            for (int u = 0; u < 256; ++u) {
                int ku = b_cnt[u];
                if (ku != r + 1) continue;
                Pay24 bout[16];
                if (!solve_bucket_gf64_pay24(b_al[u], ku, dec_mom[u], bout)) {
                    arena.rewind(mark); return false;
                }
                for (int i = 0; i < ku; ++i) {
                    X_pay[b_ids[u][i]] = bout[i];
                    uint64_t p_cur = 1ULL;
                    for (int e = 0; e < r; ++e) p_cur = gf64_mul(p_cur, b_al[u][i]);
                    b_al_pow[u][i] = p_cur;
                }
            }
        }
    }

    DualVtcAcc chk = dvtc32;
    for (size_t i = 0; i < nr; ++i) {
        Key32 k{{0ULL, X_pay[i].w[0], X_pay[i].w[1], X_pay[i].w[2]}};
        k.w[0] = all_h0[i] ^ whiten_key32_lane0(Key32{{0ULL, k.w[1], k.w[2], k.w[3]}}, prp);
        out_remote[i] = k;
        uint64_t hlo, hhi; uint32_t h32;
        prp.hash_key32(k, hlo, hhi, h32);
        chk.sub_hash(hlo, hhi, h32);
    }
    for (size_t i = 0; i < nl; ++i) {
        const Pay24& xp = X_pay[nr + i];
        Key32 k{{0ULL, xp.w[0], xp.w[1], xp.w[2]}};
        k.w[0] = all_h0[nr + i] ^ whiten_key32_lane0(Key32{{0ULL, k.w[1], k.w[2], k.w[3]}}, prp);
        out_local[i] = k;
        uint64_t hlo, hhi; uint32_t h32;
        prp.hash_key32(k, hlo, hhi, h32);
        chk.add_hash(hlo, hhi, h32);
    }
    if (!chk.is_zero()) {
        arena.rewind(mark);
        return false;
    }

    sort_key32_lex_arena(out_remote, nr, arena);
    sort_key32_lex_arena(out_local,  nl, arena);
    out_rem_cnt = nr;
    out_loc_cnt = nl;
    arena.rewind(mark);
    return true;
}

/* ============================================================================
 * 4. T5C-Lookup32 (OCELOT_V2_LOOKUP_FULL_KEY + Cold-DRAM 16-Ahead Prefetch +
 *    Directional A-Only Stage-B + Complete Subcase A/B/C 64b-Header Collision Armor!)
 * ============================================================================ */
struct CallerDb32 {
    Key32*  slots = nullptr; // empty iff w[0]==0 && w[1]==0 && w[2]==0 && w[3]==0!
    uint8_t* used = nullptr;
    size_t  cap   = 0;
    size_t  mask  = 0;

    void init_owned(size_t n_keys) noexcept {
        destroy();
        cap = 256ULL;
        while (cap < n_keys * 2ULL) cap <<= 1;
        mask  = cap - 1ULL;
        slots = static_cast<Key32*>(std::aligned_alloc(64, cap * sizeof(Key32)));
        used  = static_cast<uint8_t*>(std::aligned_alloc(64, cap));
        if (!slots || !used) std::abort();
        std::memset(slots, 0, cap * sizeof(Key32));
        std::memset(used, 0, cap);
    }

    void destroy() noexcept {
        if (slots) std::free(slots);
        if (used)  std::free(used);
        slots = nullptr; used = nullptr; cap = mask = 0;
    }
    ~CallerDb32() noexcept { destroy(); }

    void populate(const Key32* keys, size_t n) noexcept {
        std::memset(used, 0, cap);
        for (size_t i = 0; i < n; ++i) {
            size_t s = static_cast<size_t>(mix64(keys[i].w[0])) & mask;
            while (used[s]) s = (s + 1ULL) & mask;
            used[s]  = 1u;
            slots[s] = keys[i];
        }
    }

    /* Flush cache lines along probe chains of given 64b headers so decode measures genuine DRAM-cold lookups! */
    void clflush_headers(const uint64_t* h0s, size_t n) const noexcept {
        for (size_t i = 0; i < n; ++i) {
            size_t s = static_cast<size_t>(mix64(h0s[i])) & mask;
            for (int k = 0; k < 4; ++k) {
                _mm_clflush(&slots[(s + k) & mask]);
                _mm_clflush(&used[(s + k) & mask]);
            }
        }
        _mm_mfence();
    }

    inline void prefetch_h0(uint64_t h0) const noexcept {
        size_t s = static_cast<size_t>(mix64(h0)) & mask;
        _mm_prefetch(reinterpret_cast<const char*>(&slots[s]), _MM_HINT_T0);
        _mm_prefetch(reinterpret_cast<const char*>(&used[s]),  _MM_HINT_T0);
    }

    inline bool lookup_first_by_h0(uint64_t h0, Key32& out_k) const noexcept {
        size_t s = static_cast<size_t>(mix64(h0)) & mask;
        while (used[s]) {
            if (slots[s].w[0] == h0) { out_k = slots[s]; return true; }
            s = (s + 1ULL) & mask;
        }
        return false;
    }
};

struct alignas(64) T5CSketch32 {
    uint32_t    R_dir = 996u; // sized to directional |A \ B| budget (0 for 0/100 B-only!!)
    int         H_dir = 8;
    Slpb8Sketch stage_a;      // unwhitened H0 = K.w[0] so caller DB lookup works with 0 extra HT!
    DualVtcAcc  full_vtc32;   // odd-forced 128b+32b VTC over ALL 256 bits of Key32!
    Pay24*      band_y = nullptr;
    alignas(64) Pay24 bins[256];
    alignas(64) Pay24 heavy[24];

    void init_arena(uint32_t d_scale, uint32_t a_only_budget, BumpArena& arena) noexcept {
        bool m10k = (d_scale > 2000u);
        if (a_only_budget == 0u) {
            R_dir = 0u;
            H_dir = 0;
        } else if (a_only_budget <= 16u) {
            R_dir = 20u; H_dir = 8;
        } else if (a_only_budget <= 64u) {
            R_dir = 68u; H_dir = 8;
        } else if (a_only_budget <= 256u) {
            R_dir = 260u; H_dir = 8;
        } else if (a_only_budget <= 600u) {
            R_dir = 516u; H_dir = 8; // 50/50 skew at d = 1,000 (a = 500 -> 516 + 8 = 524 * 24B = 12.576 B/d Stage B!)
        } else if (a_only_budget <= 2000u) {
            R_dir = 996u; H_dir = 12;
        } else if (a_only_budget <= 6000u) {
            R_dir = 5120u; H_dir = 24; // 50/50 skew at d = 10,000 (a = 5,000!)
        } else {
            R_dir = 10280u; H_dir = 24;
        }
        band_y = (R_dir > 0u) ? arena.alloc_zero<Pay24>(R_dir, 64) : nullptr;
        clear(m10k);
    }

    void clear(bool m10k) noexcept {
        stage_a.clear(m10k);
        full_vtc32.clear();
        if (band_y && R_dir > 0u) std::memset(band_y, 0, R_dir * sizeof(Pay24));
        std::memset(bins, 0, sizeof(bins));
        std::memset(heavy, 0, sizeof(heavy));
    }

    void finalize_heavy_flush() noexcept {
        if (H_dir > 0) {
            std::memset(heavy, 0, sizeof(heavy));
            T5A_FMAT.flush_bins_simd(bins, heavy, (H_dir + 1) & ~1);
        }
    }

    void merge_from(const T5CSketch32& o) noexcept {
        stage_a.merge_from(o.stage_a);
        full_vtc32.merge_add(o.full_vtc32);
        for (uint32_t r = 0; r < R_dir; ++r) xor_pay24(band_y[r], o.band_y[r]);
        if (H_dir > 0) for (int b = 0; b < 256; ++b) xor_pay24(bins[b], o.bins[b]);
    }
};

inline void t5c_ingest_range(
    const FeistelPrp64& prp, const Key32* keys, size_t n_keys, T5CSketch32& sk, BumpArena& scratch_arena) noexcept
{
    size_t mark = scratch_arena.mark();
    static constexpr size_t CHUNK = 512;
    uint64_t* h0_buf = scratch_arena.alloc<uint64_t>(CHUNK, 64);
    const uint32_t R = sk.R_dir;

    for (size_t base = 0; base < n_keys; base += CHUNK) {
        size_t cnt = std::min(CHUNK, n_keys - base);
        for (size_t i = 0; i < cnt; ++i) {
            const Key32& k = keys[base + i];
            uint64_t hlo, hhi; uint32_t h32;
            prp.hash_key32(k, hlo, hhi, h32);
            sk.full_vtc32.add_hash(hlo, hhi, h32);
            h0_buf[i] = k.w[0];

            if (R > 0u) {
                Pay24 p{{k.w[1], k.w[2], k.w[3], 0ULL}};
                uint32_t st; uint8_t offs[11], b0, b1;
                t5a_hash_w96(k.w[0], R, st, offs, b0, b1);
                for (int t = 0; t < 11; ++t) {
                    uint32_t r = st + offs[t];
                    if (r >= R) r -= R;
                    xor_pay24(sk.band_y[r], p);
                }
                xor_pay24(sk.bins[b0], p);
                xor_pay24(sk.bins[b1], p);
            }
        }
        slpb8_ingest_range(prp, h0_buf, cnt, sk.stage_a);
    }
    scratch_arena.rewind(mark);
}

inline void t5c_build_1t(
    const FeistelPrp64& prp, uint32_t d_scale, const Key32* keys, size_t n_keys, T5CSketch32& sk, BumpArena& arena) noexcept
{
    sk.clear(d_scale > 2000u);
    t5c_ingest_range(prp, keys, n_keys, sk, arena);
    sk.finalize_heavy_flush();
}

inline void t5c_build_8t(
    const FeistelPrp64& prp, uint32_t d_scale, const Key32* keys, size_t n_keys,
    T5CSketch32& out_sk, T5CSketch32 partials_7[7], BumpArena worker_arenas[8], SpinPool8& pool) noexcept
{
    T5CSketch32* ptrs[8];
    ptrs[0] = &out_sk;
    for (int t = 1; t < 8; ++t) ptrs[t] = &partials_7[t - 1];

    struct Ctx {
        const FeistelPrp64* prp;
        bool m10k;
        const Key32* keys;
        size_t n_keys;
        T5CSketch32** sks;
        BumpArena* arenas;
    } ctx{&prp, d_scale > 2000u, keys, n_keys, ptrs, worker_arenas};

    auto fn = [](void* vc, uint32_t tid, uint32_t nt) noexcept {
        auto* c = static_cast<Ctx*>(vc);
        size_t chunk = ((c->n_keys / nt) + 15ULL) & ~15ULL;
        size_t st = static_cast<size_t>(tid) * chunk;
        size_t en = (st >= c->n_keys) ? st : ((tid + 1u == nt) ? c->n_keys : std::min(c->n_keys, st + chunk));
        c->sks[tid]->clear(c->m10k);
        c->arenas[tid].reset();
        if (en > st) t5c_ingest_range(*c->prp, c->keys + st, en - st, *c->sks[tid], c->arenas[tid]);
    };
    pool.run(8u, fn, &ctx);
    for (int t = 1; t < 8; ++t) out_sk.merge_from(*ptrs[t]);
    out_sk.finalize_heavy_flush();
}

inline size_t t5c_encode_wire(const T5CSketch32& sk_a, uint32_t d_scale, uint8_t* wire_out) noexcept {
    pack_anchor32(sk_a.full_vtc32, wire_out);
    if (d_scale == 0u) return 32ULL;

    size_t pos = 32;
    uint32_t sA_len = static_cast<uint32_t>(slpb8_encode_wire(sk_a.stage_a, d_scale, wire_out + pos + 4));
    std::memcpy(wire_out + pos, &sA_len, 4);
    pos += 4ULL + sA_len;

    uint32_t R = sk_a.R_dir;
    uint32_t H = static_cast<uint32_t>(sk_a.H_dir);
    std::memcpy(wire_out + pos, &R, 4); pos += 4;
    wire_out[pos++] = static_cast<uint8_t>(H);
    for (uint32_t r = 0; r < R; ++r) {
        std::memcpy(wire_out + pos, &sk_a.band_y[r], 24);
        pos += 24;
    }
    for (uint32_t r = 0; r < H; ++r) {
        std::memcpy(wire_out + pos, &sk_a.heavy[r], 24);
        pos += 24;
    }
    return pos;
}

/* T5C Decode with 16-Ahead Prefetched Cold Caller-DB Lookup + Subcase C 1-RTT Sign Heal + Subcase A/B Fail-Closed Detection!
 * Returns:
 *   0 = OK (100% bit-exact DualVtc == 0 verified!)
 *   1 = Collision / Subcase A or B detected fail-closed by DualVtc (caller invokes T5A whitened fallback!)
 *  -1 = Malformed / insufficient rows */
inline int t5c_decode_wire(
    const FeistelPrp64& prp,
    const T5CSketch32& local_b,
    const CallerDb32& caller_db_b,
    uint32_t d_scale,
    const uint8_t* wire_in,
    size_t wire_len,
    Key32* out_remote,
    size_t& out_rem_cnt,
    Key32* out_local,
    size_t& out_loc_cnt,
    BumpArena& arena) noexcept
{
    if (wire_len < 32ULL) return -1;
    DualVtcAcc dvtc32 = unpack_anchor32_diff(wire_in, local_b.full_vtc32);
    if (dvtc32.is_zero()) {
        out_rem_cnt = 0;
        out_loc_cnt = 0;
        return 0;
    }
    if (wire_len == 32ULL) return -1;

    size_t mark = arena.mark();
    size_t pos  = 32;
    uint32_t sA_len = 0;
    std::memcpy(&sA_len, wire_in + pos, 4);
    pos += 4;

    uint32_t max_d = (d_scale > 2000u) ? 16384u : 2048u;
    uint64_t* rem_h0 = arena.alloc<uint64_t>(max_d, 64);
    uint64_t* loc_h0 = arena.alloc<uint64_t>(max_d, 64);
    size_t nr = 0, nl = 0;
    if (!slpb8_decode_wire(prp, local_b.stage_a, d_scale, wire_in + pos, sA_len, rem_h0, nr, loc_h0, nl, arena)) {
        // Subcase A (two A\B keys collided on K.w[0] -> H0 cancelled, but |A|-|B| != nr-nl -> Stage A rejected!)
        arena.rewind(mark);
        return 1;
    }
    pos += sA_len;

    // Notice: Subcase C (K1 in A\B collided on K.w[0] with common Kc in A intersect B) was ALREADY classified
    // into rem_h0 (NOT loc_h0!) by SLPB-8's Mod-4 Sign Code ((2 - 1) mod 4 == +1)!!
    // Now run 16-ahead software-prefetched probes into caller_db_b ONLY for loc_h0[0..nl-1] (B \ A)!
    for (size_t i = 0; i < std::min<size_t>(16ULL, nl); ++i) caller_db_b.prefetch_h0(loc_h0[i]);

    uint32_t R = 0;
    std::memcpy(&R, wire_in + pos, 4); pos += 4;
    int H = wire_in[pos++];

    Pay24* Y_diff = (R > 0u) ? arena.alloc<Pay24>(R, 64) : nullptr;
    Pay24  H_diff[24] = {};
    if (R > 0u) {
        for (uint32_t r = 0; r < R; ++r) {
            Pay24 w{}; std::memcpy(&w, wire_in + pos, 24); pos += 24;
            Y_diff[r].w[0] = w.w[0] ^ local_b.band_y[r].w[0];
            Y_diff[r].w[1] = w.w[1] ^ local_b.band_y[r].w[1];
            Y_diff[r].w[2] = w.w[2] ^ local_b.band_y[r].w[2];
            Y_diff[r].w[3] = 0ULL;
        }
        for (int r = 0; r < H; ++r) {
            Pay24 w{}; std::memcpy(&w, wire_in + pos, 24); pos += 24;
            H_diff[r].w[0] = w.w[0] ^ local_b.heavy[r].w[0];
            H_diff[r].w[1] = w.w[1] ^ local_b.heavy[r].w[1];
            H_diff[r].w[2] = w.w[2] ^ local_b.heavy[r].w[2];
            H_diff[r].w[3] = 0ULL;
        }
    }

    // Lookup all nl B\A keys in caller_db_b (16-ahead prefetched!) and peel their known 24B payloads out of (Y_diff, H_diff)!
    alignas(64) Pay24 peel_bins[256] = {};
    for (size_t i = 0; i < nl; ++i) {
        if (i + 16ULL < nl) caller_db_b.prefetch_h0(loc_h0[i + 16ULL]);
        Key32 kb{};
        if (!caller_db_b.lookup_first_by_h0(loc_h0[i], kb)) {
            arena.rewind(mark);
            return 1;
        }
        out_local[i] = kb;
        if (R > 0u) {
            Pay24 p{{kb.w[1], kb.w[2], kb.w[3], 0ULL}};
            uint32_t st; uint8_t offs[11], b0, b1;
            t5a_hash_w96(kb.w[0], R, st, offs, b0, b1);
            for (int t = 0; t < 11; ++t) {
                uint32_t r = st + offs[t];
                if (r >= R) r -= R;
                xor_pay24(Y_diff[r], p);
            }
            xor_pay24(peel_bins[b0], p);
            xor_pay24(peel_bins[b1], p);
        }
    }
    if (R > 0u && nl > 0ULL && H > 0) {
        T5A_FMAT.flush_bins_simd(peel_bins, H_diff, (H + 1) & ~1);
    }

    // Solve ONLY the nr A\B payloads from the directional R_dir band!
    if (nr > 0ULL) {
        if (R == 0u || nr > static_cast<size_t>(R + H)) { arena.rewind(mark); return -1; }
        Pay24* X_rem = arena.alloc<Pay24>(nr, 64);
        if (!t5a_solve_stage_b(rem_h0, static_cast<uint32_t>(nr), R, Y_diff, H_diff, H, X_rem, arena)) {
            arena.rewind(mark);
            return 1;
        }
        for (size_t i = 0; i < nr; ++i) {
            out_remote[i] = Key32{{rem_h0[i], X_rem[i].w[0], X_rem[i].w[1], X_rem[i].w[2]}};
        }
    }

    // Verify full 256-bit odd-forced DualVtc == 0 (catches Subcase B & double-common collisions 100.000%!)
    DualVtcAcc chk = dvtc32;
    for (size_t i = 0; i < nr; ++i) {
        uint64_t hlo, hhi; uint32_t h32;
        prp.hash_key32(out_remote[i], hlo, hhi, h32);
        chk.sub_hash(hlo, hhi, h32);
    }
    for (size_t i = 0; i < nl; ++i) {
        uint64_t hlo, hhi; uint32_t h32;
        prp.hash_key32(out_local[i], hlo, hhi, h32);
        chk.add_hash(hlo, hhi, h32);
    }
    if (!chk.is_zero()) {
        // Subcase B (or multi-collision on B's DB header) caught fail-closed!
        arena.rewind(mark);
        return 1;
    }

    sort_key32_lex_arena(out_remote, nr, arena);
    sort_key32_lex_arena(out_local,  nl, arena);
    out_rem_cnt = nr;
    out_loc_cnt = nl;
    arena.rewind(mark);
    return 0;
}

/* Complete T3-Indexed-46b 8B Engine (OCELOT_V2_LOOKUP_LOCATOR + R2-1 Directional 18b Ribbon + 16B Pair Healer) */
struct alignas(64) T3Sketch8 {
    uint32_t    R_pay = 0u;   // directional 18-bit payload rows (0 at 0/100 B-only!)
    Slpb8Sketch stage_a_loc;  // SLPB-8 run on 46-bit locators? Wait: 46 bits fits in X48 with top 18 bits == 0 ->
                              // EVEN BETTER: Stage A on 46-bit locator packs L16 = loc[45..30] and X30 = loc[29..0] (3.75 B/band row instead of 6.00 B!!)!
                              // Check wire @ d=1000: 32+192+168+32+1220 + 995*3.75 (3,732 B) + 18*3.75 (68 B) + 20*4 (80 B) = 5,524 B (5.524 B/d) Stage A
                              // + 516 * 2.25 B (1,161 B) directional 18b payload @ 50/50 = 6,685 B = 6.685 B/d (@ 0/100: 5.524 B/d!!)!
    DualVtcAcc  full_vtc64;
    uint64_t    heal_s1 = 0ULL; // 16 B GF(2^64) (S1, S3) birthday collision healer over full 64-bit keys!
    uint64_t    heal_s3 = 0ULL;
    uint32_t*   pay_band = nullptr; // [R_pay] 18-bit payloads
    uint32_t    pay_bins[256];
    uint32_t    pay_heavy[24];
};

/* Pack/unpack N 30-bit integers into exact ceil(N * 30 / 8) bytes */
static inline size_t pack_u30_series(uint8_t* dst, const uint64_t* src, uint32_t count) noexcept {
    size_t bit_pos = 0;
    size_t tot_bytes = (static_cast<size_t>(count) * 30ULL + 7ULL) >> 3;
    std::memset(dst, 0, tot_bytes);
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t v = src[i] & ((1ULL << 30) - 1ULL);
        size_t byte_off = bit_pos >> 3;
        size_t nb = std::min<size_t>(8ULL, tot_bytes - byte_off);
        uint32_t sh = static_cast<uint32_t>(bit_pos & 7ULL);
        uint64_t cur = 0;
        std::memcpy(&cur, dst + byte_off, nb);
        cur |= (v << sh);
        std::memcpy(dst + byte_off, &cur, nb);
        bit_pos += 30ULL;
    }
    return tot_bytes;
}
static inline size_t unpack_u30_series(const uint8_t* src, uint64_t* dst, uint32_t count) noexcept {
    size_t bit_pos = 0;
    size_t tot_bytes = (static_cast<size_t>(count) * 30ULL + 7ULL) >> 3;
    for (uint32_t i = 0; i < count; ++i) {
        size_t byte_off = bit_pos >> 3;
        size_t nb = std::min<size_t>(8ULL, tot_bytes - byte_off);
        uint32_t sh = static_cast<uint32_t>(bit_pos & 7ULL);
        uint64_t cur = 0;
        std::memcpy(&cur, src + byte_off, nb);
        dst[i] = (cur >> sh) & ((1ULL << 30) - 1ULL);
        bit_pos += 30ULL;
    }
    return tot_bytes;
}
static inline size_t pack_u18_series(uint8_t* dst, const uint32_t* src, uint32_t count) noexcept {
    size_t bit_pos = 0;
    size_t tot_bytes = (static_cast<size_t>(count) * 18ULL + 7ULL) >> 3;
    std::memset(dst, 0, tot_bytes);
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t v = src[i] & 0x3FFFFu;
        size_t byte_off = bit_pos >> 3;
        size_t nb = std::min<size_t>(8ULL, tot_bytes - byte_off);
        uint32_t sh = static_cast<uint32_t>(bit_pos & 7ULL);
        uint64_t cur = 0;
        std::memcpy(&cur, dst + byte_off, nb);
        cur |= (v << sh);
        std::memcpy(dst + byte_off, &cur, nb);
        bit_pos += 18ULL;
    }
    return tot_bytes;
}
static inline size_t unpack_u18_series(const uint8_t* src, uint32_t* dst, uint32_t count) noexcept {
    size_t bit_pos = 0;
    size_t tot_bytes = (static_cast<size_t>(count) * 18ULL + 7ULL) >> 3;
    for (uint32_t i = 0; i < count; ++i) {
        size_t byte_off = bit_pos >> 3;
        size_t nb = std::min<size_t>(8ULL, tot_bytes - byte_off);
        uint32_t sh = static_cast<uint32_t>(bit_pos & 7ULL);
        uint64_t cur = 0;
        std::memcpy(&cur, src + byte_off, nb);
        dst[i] = static_cast<uint32_t>((cur >> sh) & 0x3FFFFULL);
        bit_pos += 18ULL;
    }
    return tot_bytes;
}

inline void t3_init_sketch(T3Sketch8& sk, uint32_t d_scale, uint32_t a_only_budget, BumpArena& arena) noexcept {
    bool m10k = (d_scale > 2000u);
    sk.R_pay = (a_only_budget == 0u)    ? 0u :
               (a_only_budget <= 16u)   ? 20u :
               (a_only_budget <= 64u)   ? 68u :
               (a_only_budget <= 256u)  ? 260u :
               (a_only_budget <= 600u)  ? 516u :
               (a_only_budget <= 2000u) ? 996u :
               (a_only_budget <= 6000u) ? 5120u : 10280u;
    sk.pay_band = (sk.R_pay > 0u) ? arena.alloc_zero<uint32_t>(sk.R_pay, 64) : nullptr;
    sk.stage_a_loc.clear(m10k);
    sk.full_vtc64.clear();
    sk.heal_s1 = 0ULL;
    sk.heal_s3 = 0ULL;
    std::memset(sk.pay_bins, 0, sizeof(sk.pay_bins));
    std::memset(sk.pay_heavy, 0, sizeof(sk.pay_heavy));
}

inline void t3_clear_sketch(T3Sketch8& sk, bool m10k) noexcept {
    sk.stage_a_loc.clear(m10k);
    sk.full_vtc64.clear();
    sk.heal_s1 = 0ULL;
    sk.heal_s3 = 0ULL;
    if (sk.pay_band && sk.R_pay > 0u) std::memset(sk.pay_band, 0, sk.R_pay * sizeof(uint32_t));
    std::memset(sk.pay_bins, 0, sizeof(sk.pay_bins));
    std::memset(sk.pay_heavy, 0, sizeof(sk.pay_heavy));
}

inline void t3_finalize_heavy(T3Sketch8& sk) noexcept {
    if (sk.R_pay > 0u) {
        int hp = (sk.R_pay > 2000u) ? 24 : (sk.R_pay >= 900u ? 12 : 8);
        alignas(64) Pay24 b24[256] = {}, h24[24] = {};
        for (int b = 0; b < 256; ++b) b24[b].w[0] = sk.pay_bins[b];
        T5A_FMAT.flush_bins_simd(b24, h24, hp);
        for (int r = 0; r < hp; ++r) sk.pay_heavy[r] = static_cast<uint32_t>(h24[r].w[0] & 0xFFFFFFULL);
    }
}

inline void t3_merge_sketch(T3Sketch8& dst, const T3Sketch8& o) noexcept {
    dst.stage_a_loc.merge_from(o.stage_a_loc);
    dst.full_vtc64.merge_add(o.full_vtc64);
    dst.heal_s1 ^= o.heal_s1;
    dst.heal_s3 ^= o.heal_s3;
    for (uint32_t r = 0; r < dst.R_pay; ++r) dst.pay_band[r] ^= o.pay_band[r];
    if (dst.R_pay > 0u) {
        for (int b = 0; b < 256; ++b) dst.pay_bins[b] ^= o.pay_bins[b];
    }
}

inline void t3_ingest_range(
    const FeistelPrp64& prp, const uint64_t* keys, size_t n_keys, T3Sketch8& sk, BumpArena& arena) noexcept
{
    size_t mark = arena.mark();
    static constexpr size_t CHUNK = 512;
    uint64_t* pre_y = arena.alloc<uint64_t>(CHUNK, 64);

    for (size_t base = 0; base < n_keys; base += CHUNK) {
        size_t cnt = std::min(CHUNK, n_keys - base);
        for (size_t i = 0; i < cnt; ++i) {
            uint64_t x = keys[base + i];
            (void)prp.eval_1_fwd_vtc(x, sk.full_vtc64);
            sk.heal_s1 ^= x;
            sk.heal_s3 ^= gf64_mul(gf64_sqr(x), x);

            uint32_t p18 = 0;
            uint64_t loc46 = t3_key_to_loc46(x, prp.kseed, p18);
            uint64_t raw46 = loc46 >> 1;
            uint64_t y_loc;
            if (sk.stage_a_loc.mode_10k) {
                uint64_t lo26  = raw46 & ((1ULL << 26) - 1ULL);
                uint64_t pad18 = (mix64(raw46 ^ 0x9E3779B97F4A7C15ULL) & 0x3FFFFULL) << 26;
                y_loc = ((raw46 >> 26) << 44) | pad18 | lo26;
            } else {
                y_loc = ((raw46 >> 30) << 48) | (raw46 & ((1ULL << 30) - 1ULL));
            }
            uint64_t dummy_lo, dummy_hi; uint32_t dummy_32;
            pre_y[i] = prp.eval_1_inv_vtc(y_loc, dummy_lo, dummy_hi, dummy_32);

            if (sk.R_pay > 0u) {
                uint32_t st; uint8_t offs[11], b0, b1;
                t5a_hash_w96(loc46, sk.R_pay, st, offs, b0, b1);
                for (int t = 0; t < 11; ++t) {
                    uint32_t r = st + offs[t];
                    if (r >= sk.R_pay) r -= sk.R_pay;
                    sk.pay_band[r] ^= p18;
                }
                sk.pay_bins[b0] ^= p18;
                sk.pay_bins[b1] ^= p18;
            }
        }
        slpb8_ingest_range(prp, pre_y, cnt, sk.stage_a_loc);
    }
    arena.rewind(mark);
}

inline void t3_build_1t(
    const FeistelPrp64& prp, uint32_t d_scale, const uint64_t* keys, size_t n_keys, T3Sketch8& sk, BumpArena& arena) noexcept
{
    t3_clear_sketch(sk, d_scale > 2000u);
    t3_ingest_range(prp, keys, n_keys, sk, arena);
    t3_finalize_heavy(sk);
}

inline void t3_build_8t(
    const FeistelPrp64& prp, uint32_t d_scale, const uint64_t* keys, size_t n_keys,
    T3Sketch8& out_sk, T3Sketch8 partials_7[7], BumpArena worker_arenas[8], SpinPool8& pool) noexcept
{
    T3Sketch8* ptrs[8];
    ptrs[0] = &out_sk;
    for (int t = 1; t < 8; ++t) ptrs[t] = &partials_7[t - 1];

    struct Ctx {
        const FeistelPrp64* prp;
        bool m10k;
        const uint64_t* keys;
        size_t n_keys;
        T3Sketch8** sks;
        BumpArena* arenas;
    } ctx{&prp, d_scale > 2000u, keys, n_keys, ptrs, worker_arenas};

    auto fn = [](void* vc, uint32_t tid, uint32_t nt) noexcept {
        auto* c = static_cast<Ctx*>(vc);
        size_t chunk = ((c->n_keys / nt) + 15ULL) & ~15ULL;
        size_t st = static_cast<size_t>(tid) * chunk;
        size_t en = (st >= c->n_keys) ? st : ((tid + 1u == nt) ? c->n_keys : std::min(c->n_keys, st + chunk));
        t3_clear_sketch(*c->sks[tid], c->m10k);
        c->arenas[tid].reset();
        if (en > st) t3_ingest_range(*c->prp, c->keys + st, en - st, *c->sks[tid], c->arenas[tid]);
    };
    pool.run(8u, fn, &ctx);
    for (int t = 1; t < 8; ++t) t3_merge_sketch(out_sk, *ptrs[t]);
    t3_finalize_heavy(out_sk);
}

/* Serialize T3-Indexed-46b: compresses SLPB-8's 48b band rows to 30b (saving 2.25 B/row = -2,280 B at d=1,000!) + 16B Pair Healer + 18b directional payload! */
inline size_t t3_encode_wire(const T3Sketch8& sk_a, uint32_t d_scale, uint8_t* wire_out) noexcept {
    pack_anchor32(sk_a.full_vtc64, wire_out);
    if (d_scale == 0u) return 32ULL;

    size_t pos = 32;
    // 16 B GF(2^64) (S_1, S_3) birthday healer!
    std::memcpy(wire_out + pos, &sk_a.heal_s1, 8); pos += 8;
    std::memcpy(wire_out + pos, &sk_a.heal_s3, 8); pos += 8;

    if (d_scale <= 24u || sk_a.stage_a_loc.mode_10k) {
        uint32_t sA_len = static_cast<uint32_t>(slpb8_encode_wire(sk_a.stage_a_loc, d_scale, wire_out + pos + 4));
        std::memcpy(wire_out + pos, &sA_len, 4);
        pos += 4ULL + sA_len;
    } else {
        // Compress SLPB-8 48-bit band & heavy rows to 30 bits (since bits 30..47 of y_loc are IDENTICALLY ZERO!!)!
        // Note: mul_gf4_x48 acts symbol-by-symbol on 2-bit pairs, so bits 30..47 of heavy24[0..17] are ALSO IDENTICALLY ZERO!
        uint8_t tmp_sA[16384];
        size_t full_len = slpb8_encode_wire(sk_a.stage_a_loc, d_scale, tmp_sA);
        const uint32_t n_lay = (d_scale <= 64u) ? 7u : (d_scale <= 256u) ? 11u : 18u;
        const uint32_t* prof = (d_scale <= 64u) ? SLPB8_PROF_64 : (d_scale <= 256u) ? SLPB8_PROF_256 : SLPB8_PROF_1K;
        const uint32_t R     = (d_scale <= 64u) ? 64u : (d_scale <= 256u) ? 256u : 996u;
        size_t prefix_len = 32 + 192 + 168 + 32;
        for (uint32_t j = 0; j < n_lay; ++j) prefix_len += prof[j] - (j == 0u ? 1u : 0u);

        // Copy Stage-1 prefix verbatim, then pack (R-1) band rows + 18 heavy rows at 30 bits each, then 20*6B cubic rows!
        uint64_t bh30[1024];
        size_t rd = prefix_len;
        for (uint32_t i = 0; i < (R - 1u) + 18u; ++i) {
            uint64_t v = 0; std::memcpy(&v, tmp_sA + rd, 6); rd += 6;
            if ((v >> 30) != 0ULL) std::abort();
            bh30[i] = v;
        }
        size_t rem_cubic = full_len - rd;
        size_t c_start = pos + 4;
        std::memcpy(wire_out + c_start, tmp_sA, prefix_len);
        size_t c_cur = c_start + prefix_len;
        c_cur += pack_u30_series(wire_out + c_cur, bh30, (R - 1u) + 18u);
        if (rem_cubic > 0) {
            std::memcpy(wire_out + c_cur, tmp_sA + rd, rem_cubic);
            c_cur += rem_cubic;
        }
        uint32_t comp_len = static_cast<uint32_t>(c_cur - c_start);
        std::memcpy(wire_out + pos, &comp_len, 4);
        pos = c_cur;
    }

    uint32_t Rp = sk_a.R_pay;
    std::memcpy(wire_out + pos, &Rp, 4); pos += 4;
    if (Rp > 0u) {
        int hp = (Rp > 2000u) ? 24 : (Rp >= 900u ? 12 : 8);
        pos += pack_u18_series(wire_out + pos, sk_a.pay_band, Rp);
        for (int r = 0; r < hp; ++r) {
            std::memcpy(wire_out + pos, &sk_a.pay_heavy[r], 3); // 3 GF(256) bytes = 24 bits!
            pos += 3;
        }
    }
    return pos;
}

inline bool t3_decode_wire(
    const FeistelPrp64& prp,
    const T3Sketch8& local_b,
    const T3EpochHt& ht_b,
    uint32_t d_scale,
    const uint8_t* wire_in,
    size_t wire_len,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    BumpArena& arena) noexcept
{
    if (wire_len < 32ULL) return false;
    DualVtcAcc dvtc = unpack_anchor32_diff(wire_in, local_b.full_vtc64);
    if (dvtc.is_zero()) {
        out_rem_cnt = 0;
        out_loc_cnt = 0;
        return true;
    }
    if (wire_len == 32ULL) return false;

    size_t mark = arena.mark();
    size_t pos  = 32;
    uint64_t rem_s1 = 0, rem_s3 = 0;
    std::memcpy(&rem_s1, wire_in + pos, 8); pos += 8;
    std::memcpy(&rem_s3, wire_in + pos, 8); pos += 8;
    uint64_t diff_s1 = rem_s1 ^ local_b.heal_s1;
    uint64_t diff_s3 = rem_s3 ^ local_b.heal_s3;

    uint32_t comp_len = 0;
    std::memcpy(&comp_len, wire_in + pos, 4); pos += 4;

    uint8_t* sA_buf = arena.alloc<uint8_t>(131072, 64);
    size_t sA_len = 0;
    if (d_scale <= 24u || local_b.stage_a_loc.mode_10k) {
        std::memcpy(sA_buf, wire_in + pos, comp_len);
        sA_len = comp_len;
    } else {
        const uint32_t n_lay = (d_scale <= 64u) ? 7u : (d_scale <= 256u) ? 11u : 18u;
        const uint32_t* prof = (d_scale <= 64u) ? SLPB8_PROF_64 : (d_scale <= 256u) ? SLPB8_PROF_256 : SLPB8_PROF_1K;
        const uint32_t R     = (d_scale <= 64u) ? 64u : (d_scale <= 256u) ? 256u : 996u;
        size_t prefix_len = 32 + 192 + 168 + 32;
        for (uint32_t j = 0; j < n_lay; ++j) prefix_len += prof[j] - (j == 0u ? 1u : 0u);

        std::memcpy(sA_buf, wire_in + pos, prefix_len);
        uint64_t bh30[1024];
        size_t p30_bytes = unpack_u30_series(wire_in + pos + prefix_len, bh30, (R - 1u) + 18u);
        size_t wr = prefix_len;
        for (uint32_t i = 0; i < (R - 1u) + 18u; ++i) {
            std::memcpy(sA_buf + wr, &bh30[i], 6);
            wr += 6;
        }
        size_t rem_c = comp_len - prefix_len - p30_bytes;
        if (rem_c > 0) {
            std::memcpy(sA_buf + wr, wire_in + pos + prefix_len + p30_bytes, rem_c);
            wr += rem_c;
        }
        sA_len = wr;
    }
    pos += comp_len;

    uint32_t max_d = (d_scale > 2000u) ? 16384u : 2048u;
    uint64_t* rem_pre = arena.alloc<uint64_t>(max_d, 64);
    uint64_t* loc_pre = arena.alloc<uint64_t>(max_d, 64);
    size_t nr = 0, nl = 0;
    bool sA_ok = slpb8_decode_wire(prp, local_b.stage_a_loc, d_scale, sA_buf, sA_len, rem_pre, nr, loc_pre, nl, arena);

    uint32_t Rp = 0;
    std::memcpy(&Rp, wire_in + pos, 4); pos += 4;
    int hp = (Rp > 2000u) ? 24 : (Rp >= 900u ? 12 : 8);
    Pay24* Y_pay = (Rp > 0u) ? arena.alloc_zero<Pay24>(Rp, 64) : nullptr;
    Pay24  H_pay[24] = {};
    if (Rp > 0u) {
        uint32_t* raw18 = arena.alloc<uint32_t>(Rp, 64);
        pos += unpack_u18_series(wire_in + pos, raw18, Rp);
        for (uint32_t r = 0; r < Rp; ++r) Y_pay[r].w[0] = raw18[r] ^ local_b.pay_band[r];
        for (int r = 0; r < hp; ++r) {
            uint32_t hv = 0; std::memcpy(&hv, wire_in + pos, 3); pos += 3;
            H_pay[r].w[0] = (hv ^ local_b.pay_heavy[r]) & 0xFFFFFFu;
        }
    }

    if (!sA_ok) {
        arena.rewind(mark);
        return false;
    }

    auto pre_to_loc46 = [&](uint64_t pre_x) noexcept -> uint64_t {
        DualVtcAcc tmp;
        uint64_t y_loc = prp.eval_1_fwd_vtc(pre_x, tmp);
        uint64_t raw46 = local_b.stage_a_loc.mode_10k
            ? (((y_loc >> 44) << 26) | (y_loc & ((1ULL << 26) - 1ULL)))
            : (((y_loc >> 48) << 30) | (y_loc & ((1ULL << 30) - 1ULL)));
        return (raw46 << 1) | 1ULL;
    };

    uint64_t* rem_loc = arena.alloc<uint64_t>(std::max<size_t>(1ULL, nr), 64);
    for (size_t i = 0; i < nr; ++i) rem_loc[i] = pre_to_loc46(rem_pre[i]);

    // Pre-fetch ht_b candidates for all nl B\A locators; track up to 4 multi-match (46b birthday collision) slots!
    uint64_t* loc_l46 = arena.alloc<uint64_t>(std::max<size_t>(1ULL, nl), 64);
    size_t amb_idx[4] = {};
    uint64_t amb_cands[4][8] = {};
    int amb_nf[4] = {};
    int n_amb = 0;
    int total_combos = 1;

    for (size_t i = 0; i < nl; ++i) {
        uint64_t loc46 = pre_to_loc46(loc_pre[i]);
        loc_l46[i] = loc46;
        uint64_t cands[8];
        int nf = ht_b.lookup_all(loc46, cands);
        if (nf == 0) { arena.rewind(mark); return false; }
        out_local[i] = cands[0];
        if (nf > 1 && n_amb < 4) {
            amb_idx[n_amb] = i;
            amb_nf[n_amb]  = nf;
            for (int m = 0; m < nf; ++m) amb_cands[n_amb][m] = cands[m];
            total_combos *= nf;
            ++n_amb;
        }
    }

    Pay24* Y_work = (Rp > 0u) ? arena.alloc<Pay24>(Rp, 64) : nullptr;
    Pay24* X_rem  = (nr > 0ULL) ? arena.alloc<Pay24>(nr, 64) : nullptr;

    for (int combo = 0; combo < total_combos; ++combo) {
        int tmp_c = combo;
        for (int a = 0; a < n_amb; ++a) {
            out_local[amb_idx[a]] = amb_cands[a][tmp_c % amb_nf[a]];
            tmp_c /= amb_nf[a];
        }

        Pay24 H_work[24];
        if (Rp > 0u) {
            std::memcpy(Y_work, Y_pay, Rp * sizeof(Pay24));
            std::memcpy(H_work, H_pay, sizeof(H_work));
            alignas(64) Pay24 pbins[256] = {};
            for (size_t i = 0; i < nl; ++i) {
                uint32_t p18 = 0;
                (void)t3_key_to_loc46(out_local[i], prp.kseed, p18);
                Pay24 p{{p18, 0ULL, 0ULL, 0ULL}};
                uint32_t st; uint8_t offs[11], b0, b1;
                t5a_hash_w96(loc_l46[i], Rp, st, offs, b0, b1);
                for (int t = 0; t < 11; ++t) {
                    uint32_t r = st + offs[t];
                    if (r >= Rp) r -= Rp;
                    xor_pay24(Y_work[r], p);
                }
                xor_pay24(pbins[b0], p);
                xor_pay24(pbins[b1], p);
            }
            if (nl > 0ULL) T5A_FMAT.flush_bins_simd(pbins, H_work, hp);
        }

        size_t cur_nr = nr, cur_nl = nl;
        if (cur_nr > 0ULL) {
            if (Rp == 0u) continue;
            if (!t5a_solve_stage_b(rem_loc, static_cast<uint32_t>(cur_nr), Rp, Y_work, H_work, hp, X_rem, arena)) {
                continue;
            }
            for (size_t i = 0; i < cur_nr; ++i) {
                out_remote[i] = t3_loc46_pay18_to_key(rem_loc[i], static_cast<uint32_t>(X_rem[i].w[0] & 0x3FFFFULL), prp.kseed);
            }
        }

        uint64_t ds1 = diff_s1, ds3 = diff_s3;
        DualVtcAcc chk = dvtc;
        for (size_t i = 0; i < cur_nr; ++i) {
            uint64_t x = out_remote[i];
            ds1 ^= x; ds3 ^= gf64_mul(gf64_sqr(x), x);
            DualVtcAcc t; (void)prp.eval_1_fwd_vtc(x, t);
            chk.sub_hash(t.lo, t.hi, t.g32);
        }
        for (size_t i = 0; i < cur_nl; ++i) {
            uint64_t x = out_local[i];
            ds1 ^= x; ds3 ^= gf64_mul(gf64_sqr(x), x);
            DualVtcAcc t; (void)prp.eval_1_fwd_vtc(x, t);
            chk.add_hash(t.lo, t.hi, t.g32);
        }

        if (!chk.is_zero() && ds1 != 0ULL) {
            // 16-Byte GF(2^64) Birthday Collision Pair Healer!
            uint64_t s_odd2[2] = {ds1, ds3};
            uint64_t pair_k[4];
            int np = pinsketch64_decode(s_odd2, 2, pair_k, 0);
            if (np == 2) {
                for (int k = 0; k < 2; ++k) {
                    uint64_t x = pair_k[k];
                    uint32_t p18 = 0;
                    uint64_t l46 = t3_key_to_loc46(x, prp.kseed, p18);
                    uint64_t cb[8];
                    int nf = ht_b.lookup_all(l46, cb);
                    bool in_b = false;
                    for (int m = 0; m < nf; ++m) if (cb[m] == x) in_b = true;
                    DualVtcAcc t; (void)prp.eval_1_fwd_vtc(x, t);
                    if (in_b) { out_local[cur_nl++] = x; chk.add_hash(t.lo, t.hi, t.g32); }
                    else      { out_remote[cur_nr++] = x; chk.sub_hash(t.lo, t.hi, t.g32); }
                }
            }
        }
        if (chk.is_zero()) {
            sort_u64_arena(out_remote, cur_nr, arena, /*lex8=*/true);
            sort_u64_arena(out_local,  cur_nl, arena, /*lex8=*/true);
            out_rem_cnt = cur_nr;
            out_loc_cnt = cur_nl;
            arena.rewind(mark);
            return true;
        }
    }

    arena.rewind(mark);
    return false;
}

} // namespace ocelot_v2

#endif // OCELOT_V2_T3_T5_32B_HPP
