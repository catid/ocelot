/*
 * Ocelot Streaming Resumable Peel Decoder (Degree-1 + 3-Core Degree-2 PAIR3 + PinSketch + VTC)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Strictly zero SIMD intrinsics, zero floating-point, zero heap allocations.
 * Stack usage per function strictly <= 10.5 KiB (<= 12,288 B .su cap).
 * Zero speculative caller-output mutation prior to full 6-step Verify-Then-Commit pass.
 */

#include "ocelot_core_internal.hpp"

#include "../internal/ocelot_swiftpm_baseline.hpp"
OCELOT_SWIFTPM_BASELINE_BEGIN

namespace ocelot {
namespace {

static inline bool bitmap_get(const uint8_t* bm, uint32_t idx) noexcept {
    return ((bm[idx >> 3] >> (idx & 7u)) & 1u) != 0u;
}

static inline void bitmap_set(uint8_t* bm, uint32_t idx) noexcept {
    bm[idx >> 3] |= static_cast<uint8_t>(1u << (idx & 7u));
}

static inline void bitmap_clear(uint8_t* bm, uint32_t idx) noexcept {
    bm[idx >> 3] &= static_cast<uint8_t>(~(1u << (idx & 7u)));
}

static inline uint32_t next_pow2_u32(uint32_t n) noexcept {
    uint32_t p = 16u;
    while (p < n) {
        if (p > 0x40000000u) return 0u;
        p <<= 1;
    }
    return p;
}

static inline int32_t cell_effective_count(const ProfileSpec& spec, const uint8_t* cell) noexcept {
    int32_t raw = 0;
    memcpy(&raw, cell + spec.ram_cell_stride - 4u, sizeof(int32_t));
    if (spec.is_cnt8) {
        return static_cast<int32_t>(static_cast<int8_t>(static_cast<uint8_t>(raw & 0xFF)));
    }
    return raw;
}

static inline uint32_t cell_tag32(const ProfileSpec& spec, const uint8_t* cell) noexcept {
    uint32_t raw = 0u;
    memcpy(&raw, cell + spec.ram_cell_stride - 8u, sizeof(uint32_t));
    return raw & spec.tag_mask;
}

static inline uint64_t cell_word(const uint8_t* cell, uint32_t w) noexcept {
    uint64_t v = 0ULL;
    memcpy(&v, cell + w * 8u, sizeof(uint64_t));
    return v;
}

static inline bool cell_is_zero(const ProfileSpec& spec, const uint8_t* cell) noexcept {
    if (cell_effective_count(spec, cell) != 0) return false;
    if (cell_tag32(spec, cell) != 0u) return false;
    const uint32_t num_val_words = 1u + spec.upper_limbs;
    const uint32_t num_xor_words = 2u * num_val_words;
    for (uint32_t w = 0; w < num_xor_words; ++w) {
        if (cell_word(cell, w) != 0ULL) return false;
    }
    return true;
}

static inline void enqueue_cell_if_candidate(ocelot_stream_decoder_t* dec, uint32_t idx) noexcept {
    if (!bitmap_get(dec->rx_bitmap, idx)) return;
    const uint8_t* cell = dec->diff_cells + static_cast<size_t>(idx) * dec->spec.ram_cell_stride;
    const int32_t cnt = cell_effective_count(dec->spec, cell);
    if (cnt == 1 || cnt == -1) {
        if (!bitmap_get(dec->in_queue_bitmap, idx)) {
            bitmap_set(dec->in_queue_bitmap, idx);
            dec->peel_queue[dec->q_tail] = idx;
            dec->q_tail = (dec->q_tail + 1u) & (dec->q_cap - 1u);
        }
    } else if (idx != dec->banned_pair_cell &&
               (cnt == 2 || cnt == -2 || cnt == 0) && cell_word(cell, 0u) != 0ULL) {
        if (!bitmap_get(dec->in_pair_bitmap, idx)) {
            bitmap_set(dec->in_pair_bitmap, idx);
            if (cnt != 0) {
                /* Prioritize definite-sign cnt == +-2 pairs ahead of cnt == 0 cells */
                dec->pq_head = (dec->pq_head - 1u) & (dec->q_cap - 1u);
                dec->pair_queue[dec->pq_head] = idx;
            } else {
                dec->pair_queue[dec->pq_tail] = idx;
                dec->pq_tail = (dec->pq_tail + 1u) & (dec->q_cap - 1u);
            }
        }
    }
}

#if (defined(__GNUC__) || defined(__clang__)) && \
    ((defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)) || \
     defined(__x86_64__) || defined(__i386__) || defined(__aarch64__) || defined(__wasm__))
static OCELOT_PORTABLE_FORCE_INLINE uint32_t peel_rd_le32(const uint8_t* p) noexcept {
    uint32_t v = 0u;
    __builtin_memcpy(&v, p, sizeof(uint32_t));
    return v;
}

static OCELOT_PORTABLE_FORCE_INLINE uint64_t peel_rd_le64(const uint8_t* p) noexcept {
    uint64_t v = 0ULL;
    __builtin_memcpy(&v, p, sizeof(uint64_t));
    return v;
}

static OCELOT_PORTABLE_FORCE_INLINE void peel_wr_le32(uint8_t* p, uint32_t v) noexcept {
    __builtin_memcpy(p, &v, sizeof(uint32_t));
}

static OCELOT_PORTABLE_FORCE_INLINE void peel_wr_le64(uint8_t* p, uint64_t v) noexcept {
    __builtin_memcpy(p, &v, sizeof(uint64_t));
}

static inline uint32_t core_load_be32(const uint8_t* p) noexcept {
    return __builtin_bswap32(peel_rd_le32(p));
}

static inline void core_store_be32(uint8_t* p, uint32_t v) noexcept {
    peel_wr_le32(p, __builtin_bswap32(v));
}

static inline uint64_t core_load_be64(const uint8_t* p) noexcept {
    return __builtin_bswap64(peel_rd_le64(p));
}

static inline void core_store_be64(uint8_t* p, uint64_t v) noexcept {
    peel_wr_le64(p, __builtin_bswap64(v));
}
#else
static OCELOT_PORTABLE_FORCE_INLINE uint32_t peel_rd_le32(const uint8_t* p) noexcept { return core_load_le32(p); }
static OCELOT_PORTABLE_FORCE_INLINE uint64_t peel_rd_le64(const uint8_t* p) noexcept { return core_load_le64(p); }
static OCELOT_PORTABLE_FORCE_INLINE void peel_wr_le32(uint8_t* p, uint32_t v) noexcept { core_store_le32(p, v); }
static OCELOT_PORTABLE_FORCE_INLINE void peel_wr_le64(uint8_t* p, uint64_t v) noexcept { core_store_le64(p, v); }

static inline uint32_t core_load_be32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

static inline void core_store_be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

static inline uint64_t core_load_be64(const uint8_t* p) noexcept {
    return (static_cast<uint64_t>(core_load_be32(p)) << 32) |
           static_cast<uint64_t>(core_load_be32(p + 4u));
}

static inline void core_store_be64(uint8_t* p, uint64_t v) noexcept {
    core_store_be32(p, static_cast<uint32_t>(v >> 32));
    core_store_be32(p + 4u, static_cast<uint32_t>(v));
}
#endif

/* Non-recursive O(N log N) register-specialized heapsort fallback for degenerate slices */
OCELOT_NOINLINE static void heapsort_keys_fallback(uint8_t* arr, uint32_t n, uint32_t kb) noexcept {
    if (n <= 1u) return;

    if (kb == 8u) {
        auto rd = [arr](uint32_t i) noexcept -> uint64_t {
            uint64_t v = 0ULL;
            memcpy(&v, arr + static_cast<size_t>(i) * 8u, sizeof(uint64_t));
            return v;
        };
        auto wr = [arr](uint32_t i, uint64_t v) noexcept {
            memcpy(arr + static_cast<size_t>(i) * 8u, &v, sizeof(uint64_t));
        };
        for (uint32_t i = 0; i < n; ++i) {
            wr(i, core_load_be64(arr + static_cast<size_t>(i) * 8u));
        }
        auto sift = [&](uint32_t start, uint32_t end) noexcept {
            uint32_t root = start;
            const uint64_t rv = rd(root);
            for (;;) {
                uint32_t child = 2u * root + 1u;
                if (child >= end) break;
                uint64_t cv = rd(child);
                if (child + 1u < end) {
                    const uint64_t cv1 = rd(child + 1u);
                    if (cv < cv1) {
                        ++child;
                        cv = cv1;
                    }
                }
                if (!(rv < cv)) break;
                wr(root, cv);
                root = child;
            }
            wr(root, rv);
        };
        for (uint32_t idx = n / 2u; idx > 0u; --idx) sift(idx - 1u, n);
        for (uint32_t end = n - 1u; end > 0u; --end) {
            const uint64_t top = rd(0u);
            wr(0u, rd(end));
            wr(end, top);
            sift(0u, end);
        }
        for (uint32_t i = 0; i < n; ++i) {
            core_store_be64(arr + static_cast<size_t>(i) * 8u, rd(i));
        }
        return;
    }

    if (kb == 4u) {
        auto rd = [arr](uint32_t i) noexcept -> uint32_t {
            uint32_t v = 0u;
            memcpy(&v, arr + static_cast<size_t>(i) * 4u, sizeof(uint32_t));
            return v;
        };
        auto wr = [arr](uint32_t i, uint32_t v) noexcept {
            memcpy(arr + static_cast<size_t>(i) * 4u, &v, sizeof(uint32_t));
        };
        for (uint32_t i = 0; i < n; ++i) {
            wr(i, core_load_be32(arr + static_cast<size_t>(i) * 4u));
        }
        auto sift = [&](uint32_t start, uint32_t end) noexcept {
            uint32_t root = start;
            const uint32_t rv = rd(root);
            for (;;) {
                uint32_t child = 2u * root + 1u;
                if (child >= end) break;
                uint32_t cv = rd(child);
                if (child + 1u < end) {
                    const uint32_t cv1 = rd(child + 1u);
                    if (cv < cv1) {
                        ++child;
                        cv = cv1;
                    }
                }
                if (!(rv < cv)) break;
                wr(root, cv);
                root = child;
            }
            wr(root, rv);
        };
        for (uint32_t idx = n / 2u; idx > 0u; --idx) sift(idx - 1u, n);
        for (uint32_t end = n - 1u; end > 0u; --end) {
            const uint32_t top = rd(0u);
            wr(0u, rd(end));
            wr(end, top);
            sift(0u, end);
        }
        for (uint32_t i = 0; i < n; ++i) {
            core_store_be32(arr + static_cast<size_t>(i) * 4u, rd(i));
        }
        return;
    }

    if (kb == 32u) {
        struct Key32 {
            uint64_t w0, w1, w2, w3;
        };
        auto rd = [arr](uint32_t i) noexcept -> Key32 {
            Key32 v{};
            memcpy(&v, arr + static_cast<size_t>(i) * 32u, sizeof(Key32));
            return v;
        };
        auto wr = [arr](uint32_t i, const Key32& v) noexcept {
            memcpy(arr + static_cast<size_t>(i) * 32u, &v, sizeof(Key32));
        };
        auto less32 = [](const Key32& a, const Key32& b) noexcept -> bool {
            if (a.w0 != b.w0) return a.w0 < b.w0;
            if (a.w1 != b.w1) return a.w1 < b.w1;
            if (a.w2 != b.w2) return a.w2 < b.w2;
            return a.w3 < b.w3;
        };
        for (uint32_t i = 0; i < n; ++i) {
            const uint8_t* p = arr + static_cast<size_t>(i) * 32u;
            wr(i, Key32{core_load_be64(p), core_load_be64(p + 8u), core_load_be64(p + 16u), core_load_be64(p + 24u)});
        }
        auto sift = [&](uint32_t start, uint32_t end) noexcept {
            uint32_t root = start;
            const Key32 rv = rd(root);
            for (;;) {
                uint32_t child = 2u * root + 1u;
                if (child >= end) break;
                Key32 cv = rd(child);
                if (child + 1u < end) {
                    const Key32 cv1 = rd(child + 1u);
                    if (less32(cv, cv1)) {
                        ++child;
                        cv = cv1;
                    }
                }
                if (!less32(rv, cv)) break;
                wr(root, cv);
                root = child;
            }
            wr(root, rv);
        };
        for (uint32_t idx = n / 2u; idx > 0u; --idx) sift(idx - 1u, n);
        for (uint32_t end = n - 1u; end > 0u; --end) {
            const Key32 top = rd(0u);
            wr(0u, rd(end));
            wr(end, top);
            sift(0u, end);
        }
        for (uint32_t i = 0; i < n; ++i) {
            const Key32 k = rd(i);
            uint8_t* p = arr + static_cast<size_t>(i) * 32u;
            core_store_be64(p, k.w0);
            core_store_be64(p + 8u, k.w1);
            core_store_be64(p + 16u, k.w2);
            core_store_be64(p + 24u, k.w3);
        }
        return;
    }

    if (kb == 16u) {
        struct Key16 {
            uint64_t w0, w1;
        };
        auto rd = [arr](uint32_t i) noexcept -> Key16 {
            Key16 v{};
            memcpy(&v, arr + static_cast<size_t>(i) * 16u, sizeof(Key16));
            return v;
        };
        auto wr = [arr](uint32_t i, const Key16& v) noexcept {
            memcpy(arr + static_cast<size_t>(i) * 16u, &v, sizeof(Key16));
        };
        auto less16 = [](const Key16& a, const Key16& b) noexcept -> bool {
            if (a.w0 != b.w0) return a.w0 < b.w0;
            return a.w1 < b.w1;
        };
        for (uint32_t i = 0; i < n; ++i) {
            const uint8_t* p = arr + static_cast<size_t>(i) * 16u;
            wr(i, Key16{core_load_be64(p), core_load_be64(p + 8u)});
        }
        auto sift = [&](uint32_t start, uint32_t end) noexcept {
            uint32_t root = start;
            const Key16 rv = rd(root);
            for (;;) {
                uint32_t child = 2u * root + 1u;
                if (child >= end) break;
                Key16 cv = rd(child);
                if (child + 1u < end) {
                    const Key16 cv1 = rd(child + 1u);
                    if (less16(cv, cv1)) {
                        ++child;
                        cv = cv1;
                    }
                }
                if (!less16(rv, cv)) break;
                wr(root, cv);
                root = child;
            }
            wr(root, rv);
        };
        for (uint32_t idx = n / 2u; idx > 0u; --idx) sift(idx - 1u, n);
        for (uint32_t end = n - 1u; end > 0u; --end) {
            const Key16 top = rd(0u);
            wr(0u, rd(end));
            wr(end, top);
            sift(0u, end);
        }
        for (uint32_t i = 0; i < n; ++i) {
            const Key16 k = rd(i);
            uint8_t* p = arr + static_cast<size_t>(i) * 16u;
            core_store_be64(p, k.w0);
            core_store_be64(p + 8u, k.w1);
        }
        return;
    }

    uint8_t tmp[32];
    auto less_lex = [kb](const uint8_t* a, const uint8_t* b) noexcept -> bool {
        for (uint32_t off = 0u; off < kb; off += 8u) {
            const uint64_t wa = core_load_be64(a + off);
            const uint64_t wb = core_load_be64(b + off);
            if (wa != wb) return wa < wb;
        }
        return false;
    };

    auto swap_idx = [&](uint32_t i, uint32_t j) noexcept {
        uint8_t* pi = arr + static_cast<size_t>(i) * kb;
        uint8_t* pj = arr + static_cast<size_t>(j) * kb;
        memcpy(tmp, pi, kb);
        memcpy(pi, pj, kb);
        memcpy(pj, tmp, kb);
    };

    auto sift_down = [&](uint32_t start, uint32_t end) noexcept {
        uint32_t root = start;
        for (;;) {
            uint32_t child = 2u * root + 1u;
            if (child >= end) break;
            uint32_t best = root;
            if (less_lex(arr + static_cast<size_t>(best) * kb,
                         arr + static_cast<size_t>(child) * kb)) {
                best = child;
            }
            if (child + 1u < end &&
                less_lex(arr + static_cast<size_t>(best) * kb,
                         arr + static_cast<size_t>(child + 1u) * kb)) {
                best = child + 1u;
            }
            if (best == root) break;
            swap_idx(root, best);
            root = best;
        }
    };

    for (uint32_t idx = n / 2u; idx > 0u; --idx) {
        sift_down(idx - 1u, n);
    }
    for (uint32_t end = n - 1u; end > 0u; --end) {
        swap_idx(0u, end);
        sift_down(0u, end);
    }
}

/* Fast small-slice register insertion sort (`n <= 24`) in unsigned memcmp order */
static inline void insertion_sort_keys_lex(uint8_t* arr, uint32_t n, uint32_t kb) noexcept {
    if (n <= 1u) return;
    if (kb == 8u) {
        uint64_t buf[24];
        for (uint32_t i = 0; i < n; ++i) buf[i] = core_load_be64(arr + static_cast<size_t>(i) * 8u);
        for (uint32_t i = 1u; i < n; ++i) {
            const uint64_t v = buf[i];
            uint32_t j = i;
            while (j > 0u && v < buf[j - 1u]) {
                buf[j] = buf[j - 1u];
                --j;
            }
            buf[j] = v;
        }
        for (uint32_t i = 0; i < n; ++i) core_store_be64(arr + static_cast<size_t>(i) * 8u, buf[i]);
        return;
    }
    if (kb == 4u) {
        uint32_t buf[24];
        for (uint32_t i = 0; i < n; ++i) buf[i] = core_load_be32(arr + static_cast<size_t>(i) * 4u);
        for (uint32_t i = 1u; i < n; ++i) {
            const uint32_t v = buf[i];
            uint32_t j = i;
            while (j > 0u && v < buf[j - 1u]) {
                buf[j] = buf[j - 1u];
                --j;
            }
            buf[j] = v;
        }
        for (uint32_t i = 0; i < n; ++i) core_store_be32(arr + static_cast<size_t>(i) * 4u, buf[i]);
        return;
    }
    if (kb == 32u) {
        struct Key32 { uint64_t w0, w1, w2, w3; };
        auto less32 = [](const Key32& a, const Key32& b) noexcept -> bool {
            if (a.w0 != b.w0) return a.w0 < b.w0;
            if (a.w1 != b.w1) return a.w1 < b.w1;
            if (a.w2 != b.w2) return a.w2 < b.w2;
            return a.w3 < b.w3;
        };
        Key32 buf[24];
        for (uint32_t i = 0; i < n; ++i) {
            const uint8_t* p = arr + static_cast<size_t>(i) * 32u;
            buf[i] = Key32{core_load_be64(p), core_load_be64(p + 8u), core_load_be64(p + 16u), core_load_be64(p + 24u)};
        }
        for (uint32_t i = 1u; i < n; ++i) {
            const Key32 v = buf[i];
            uint32_t j = i;
            while (j > 0u && less32(v, buf[j - 1u])) {
                buf[j] = buf[j - 1u];
                --j;
            }
            buf[j] = v;
        }
        for (uint32_t i = 0; i < n; ++i) {
            uint8_t* p = arr + static_cast<size_t>(i) * 32u;
            core_store_be64(p, buf[i].w0);
            core_store_be64(p + 8u, buf[i].w1);
            core_store_be64(p + 16u, buf[i].w2);
            core_store_be64(p + 24u, buf[i].w3);
        }
        return;
    }
    if (kb == 16u) {
        struct Key16 { uint64_t w0, w1; };
        auto less16 = [](const Key16& a, const Key16& b) noexcept -> bool {
            if (a.w0 != b.w0) return a.w0 < b.w0;
            return a.w1 < b.w1;
        };
        Key16 buf[24];
        for (uint32_t i = 0; i < n; ++i) {
            const uint8_t* p = arr + static_cast<size_t>(i) * 16u;
            buf[i] = Key16{core_load_be64(p), core_load_be64(p + 8u)};
        }
        for (uint32_t i = 1u; i < n; ++i) {
            const Key16 v = buf[i];
            uint32_t j = i;
            while (j > 0u && less16(v, buf[j - 1u])) {
                buf[j] = buf[j - 1u];
                --j;
            }
            buf[j] = v;
        }
        for (uint32_t i = 0; i < n; ++i) {
            uint8_t* p = arr + static_cast<size_t>(i) * 16u;
            core_store_be64(p, buf[i].w0);
            core_store_be64(p + 8u, buf[i].w1);
        }
        return;
    }
    heapsort_keys_fallback(arr, n, kb);
}

OCELOT_NOINLINE static void batcher_sort_small_keys_lex(uint8_t* arr, uint32_t n, uint32_t kb) noexcept;

/*
 * Zero-allocation in-place 8-bit MSB American-Flag Radix + Batcher/Insertion Sort,
 * with explicit 32-frame stack and `O(N log N)` heapsort fallback at depth >= 6 (<= 2.6 KiB .su).
 */
OCELOT_NOINLINE static void heapsort_keys_lex(uint8_t* arr, uint32_t n, uint32_t kb) noexcept {
    if (n <= 1u) return;
    if (n <= 24u) {
        insertion_sort_keys_lex(arr, n, kb);
        return;
    }
    if ((kb == 4u || kb == 8u) && n <= 64u) {
        batcher_sort_small_keys_lex(arr, n, kb);
        return;
    }
    if (kb != 4u && kb != 8u && kb != 16u && kb != 32u) {
        heapsort_keys_fallback(arr, n, kb);
        return;
    }
    if (n <= 96u) {
        heapsort_keys_fallback(arr, n, kb);
        return;
    }

    struct RadixSlice {
        uint32_t off;
        uint32_t len;
        uint32_t depth;
    };
    RadixSlice stk[32];
    uint32_t sp = 0u;
    stk[sp++] = RadixSlice{0u, n, 0u};

    uint32_t b_cur[256];
    uint32_t b_end[256];

    while (sp > 0u) {
        RadixSlice sl = stk[--sp];
        while (sl.len > 24u) {
            if (sl.depth >= kb) break;
            if (sl.depth >= 6u) {
                heapsort_keys_fallback(arr + static_cast<size_t>(sl.off) * kb, sl.len, kb);
                break;
            }
            memset(b_end, 0, sizeof(b_end));
            const uint8_t* slice_ptr = arr + static_cast<size_t>(sl.off) * kb + sl.depth;
            for (uint32_t i = 0; i < sl.len; ++i) {
                ++b_end[slice_ptr[static_cast<size_t>(i) * kb]];
            }
            const uint32_t first_b = slice_ptr[0];
            if (b_end[first_b] == sl.len) {
                ++sl.depth;
                continue;
            }

            uint32_t sum = sl.off;
            for (uint32_t b = 0; b < 256u; ++b) {
                b_cur[b] = sum;
                sum += b_end[b];
                b_end[b] = sum;
            }

            for (uint32_t b = 0; b < 256u; ++b) {
                while (b_cur[b] < b_end[b]) {
                    const uint32_t cur_idx = b_cur[b];
                    uint8_t* const cur_ptr = arr + static_cast<size_t>(cur_idx) * kb;
                    const uint32_t target_b = cur_ptr[sl.depth];
                    if (target_b == b) {
                        ++b_cur[b];
                        continue;
                    }
                    uint8_t tmp[32];
                    memcpy(tmp, cur_ptr, kb);
                    uint32_t tb = target_b;
                    while (tb != b) {
                        const uint32_t dst_idx = b_cur[tb]++;
                        uint8_t* const dst_ptr = arr + static_cast<size_t>(dst_idx) * kb;
                        const uint32_t next_tb = dst_ptr[sl.depth];
                        uint8_t next_tmp[32];
                        memcpy(next_tmp, dst_ptr, kb);
                        memcpy(dst_ptr, tmp, kb);
                        memcpy(tmp, next_tmp, kb);
                        tb = next_tb;
                    }
                    memcpy(cur_ptr, tmp, kb);
                    ++b_cur[b];
                }
            }

            if (sl.depth + 1u < kb) {
                for (uint32_t b = 0; b < 256u; ++b) {
                    const uint32_t b_start = (b == 0u) ? sl.off : b_end[b - 1u];
                    const uint32_t b_len   = b_end[b] - b_start;
                    if (b_len <= 1u) continue;
                    if (b_len <= 24u) {
                        insertion_sort_keys_lex(arr + static_cast<size_t>(b_start) * kb, b_len, kb);
                    } else if (sl.depth + 1u < 6u && sp < 32u) {
                        stk[sp++] = RadixSlice{b_start, b_len, sl.depth + 1u};
                    } else {
                        heapsort_keys_fallback(arr + static_cast<size_t>(b_start) * kb, b_len, kb);
                    }
                }
            }
            sl.len = 0u;
            break;
        }
        if (sl.len > 1u && sl.len <= 24u && sl.depth < kb) {
            insertion_sort_keys_lex(arr + static_cast<size_t>(sl.off) * kb, sl.len, kb);
        }
    }
}

/* Reconstruct raw key bytes from whitened wx0 + upper limbs (returns false if 4B key overflows 32b) */
static bool reconstruct_raw_key(
    const ocelot_stream_decoder_t* dec,
    uint64_t wx0,
    const uint64_t* upper_limbs,
    uint8_t out_key[32]) noexcept {
    const uint32_t kb = dec->cfg.key_bytes;
    if (kb == 4u) {
        if ((wx0 >> 32) != 0ULL) return false;
        core_store_le32(out_key, static_cast<uint32_t>(wx0));
        return true;
    }
    if (kb == 8u) {
        core_store_le64(out_key, wx0);
        return true;
    }
    /* 16B or 32B: compute Feistel lane-0 mask via kt->prf_eval_batch with zeroed lane 0 */
    uint8_t zero_l0[32];
    memset(zero_l0, 0, sizeof(zero_l0));
    for (uint32_t l = 0; l < dec->spec.upper_limbs; ++l) {
        core_store_le64(zero_l0 + 8u * (1u + l), upper_limbs[l]);
        core_store_le64(out_key + 8u * (1u + l), upper_limbs[l]);
    }
    uint64_t mask = 0ULL;
    dec->kt->prf_eval_batch(
        &dec->prf_ctx, zero_l0, 1u, nullptr, nullptr, nullptr, &mask, nullptr, nullptr, 0);
    core_store_le64(out_key, wx0 ^ mask);
    return true;
}

/* Subtract a verified peeled key `(raw_key, sign)` (`+1` = A\B, `-1` = B\A) across diff sketch */
static void scatter_preinserted_key(
    ocelot_stream_decoder_t* dec,
    const uint8_t* raw_key,
    int32_t item_sign,
    uint64_t prng_lo,
    uint64_t prng_hi,
    uint32_t tag32,
    uint64_t wx0,
    uint64_t vtc_delta_lo,
    uint64_t vtc_delta_hi) noexcept {

    /* Subtract `item_sign` from diff_vtc -> apply `-item_sign` */
    core_vtc128_accum(dec->diff_vtc_lo, dec->diff_vtc_hi, vtc_delta_lo, vtc_delta_hi, -item_sign);

    const ProfileSpec& spec = dec->spec;
    const uint32_t stride = spec.ram_cell_stride;
    const uint32_t num_val_words = 1u + spec.upper_limbs;
    const uint32_t num_xor_words = 2u * num_val_words;

    uint64_t words[8];
    words[0] = wx0;
    for (uint32_t l = 0; l < spec.upper_limbs; ++l) {
        words[1u + l] = core_load_le64(raw_key + 8u * (1u + l));
    }
    uint64_t wx0_cube = 0ULL;
    dec->kt->gf64_cube_batch(&wx0, &wx0_cube, 1u);
    words[num_val_words] = wx0_cube;
    for (uint32_t l = 0; l < spec.upper_limbs; ++l) {
        words[num_val_words + 1u + l] = gf64_mul(wx0, words[1u + l]);
    }
    if ((dec->cfg.flags & ocelot::kStreamWireFlagPinsketchD32) != 0u) {
        dec->kt->gf64_pinsketch_accum_d32(&wx0, 1u, dec->diff_pinsketch_odd);
    }
    dec->stateful_pinsketch_tried = false;
    dec->stateless_pinsketch_tried = false;

    /* Subtract `item_sign`: if item_sign == +1, add -1 (sub tag, cnt - 1); if -1, add +1 */
    const uint32_t sub_tag = (item_sign > 0) ? (0u - tag32) : tag32;
    const uint32_t sub_cnt = (item_sign > 0) ? UINT32_C(0xFFFFFFFF) : 1u;

    uint64_t st = prng_lo;
    const uint64_t inc = prng_hi;
    uint32_t idx = 0u;
    const uint32_t max_c = dec->cfg.max_cells;
    while (idx < max_c) {
        uint8_t* cell = dec->diff_cells + static_cast<size_t>(idx) * stride;
        for (uint32_t w = 0; w < num_xor_words; ++w) {
            uint64_t cur = 0ULL;
            memcpy(&cur, cell + w * 8u, sizeof(uint64_t));
            cur ^= words[w];
            memcpy(cell + w * 8u, &cur, sizeof(uint64_t));
        }
        uint32_t ctag = 0u, ccnt = 0u;
        memcpy(&ctag, cell + stride - 8u, sizeof(uint32_t));
        memcpy(&ccnt, cell + stride - 4u, sizeof(uint32_t));
        ctag += sub_tag;
        ccnt += sub_cnt;
        memcpy(cell + stride - 8u, &ctag, sizeof(uint32_t));
        memcpy(cell + stride - 4u, &ccnt, sizeof(uint32_t));

        enqueue_cell_if_candidate(dec, idx);

        const uint64_t u = splitmix64_step_one(st, inc);
        idx = ocelot_next_cell(idx, u, dec->sched_id);
    }
}

/*
 * 5-Step Zero-Mutation Verify-Then-Commit (VTC) Barrier:
 *   1. Anchor Frame 0 must have arrived (`anchor_received == true`).
 *   2. Every received coded cell `c` (`rx_bitmap[c] == 1`) must have 0 XOR words, 0 tag, 0 count.
 *   3. Global PinSketch odd syndromes (when enabled) must be 0.
 *   4. 128-bit wrapping Z/2^128Z `diff_vtc` must equal `(0, 0)` (rejects F_2-kernel false solves!).
 *   5. Optional 256-bit `remote_commitment[32]` must match reconstructed Commit(A).
 * Returns (strictly non-committing verification only; output population and setting
 * `reconciled = true` belong exclusively to `try_vtc_and_commit` [R6-Nit-02]):
 *   - OCELOT_OK: all received cells, PinSketch, VTC, and optional commitment verified!
 *   - OCELOT_CORRUPT: all received cells vanished (0 residual), YET PinSketch, `diff_vtc`, or `remote_commitment` mismatched!
 *   - OCELOT_NEED_MORE: non-zero residual cells remain (more frames / peeling needed).
 */
static ocelot_status_t check_vtc_barrier_no_commit(
    const ocelot_stream_decoder_t* dec,
    bool* opt_commit_mismatch = nullptr) noexcept {
    if (opt_commit_mismatch) *opt_commit_mismatch = false;
    if (dec->reconciled) return OCELOT_OK;
    if (!dec->anchor_received || dec->rx_cell_count == 0u) return OCELOT_NEED_MORE;

    for (uint32_t c = 0; c < dec->max_rx_cell_plus1; ++c) {
        if (!bitmap_get(dec->rx_bitmap, c)) continue;
        const uint8_t* cell = dec->diff_cells + static_cast<size_t>(c) * dec->spec.ram_cell_stride;
        if (!cell_is_zero(dec->spec, cell)) return OCELOT_NEED_MORE;
    }

    if ((dec->cfg.flags & ocelot::kStreamWireFlagPinsketchD32) != 0u) {
        for (uint32_t j = 0; j < 32u; ++j) {
            if (dec->diff_pinsketch_odd[j] != 0ULL) {
                return OCELOT_CORRUPT;
            }
        }
    }

    if (dec->diff_vtc_lo != 0ULL || dec->diff_vtc_hi != 0ULL) {
        return OCELOT_CORRUPT;
    }

    if (dec->cfg.commitment_bytes == 32u) {
        const uint32_t kb = dec->cfg.key_bytes;
        const uint32_t n_peeled = dec->peeled_set.num_keys;
        uint64_t recon_commit[4] = {
            dec->local_commit[0], dec->local_commit[1], dec->local_commit[2], dec->local_commit[3]
        };
        for (uint32_t i = 0; i < n_peeled; ++i) {
            const uint8_t* kp = dec->peeled_set.key_store + static_cast<size_t>(i) * kb;
            const int8_t sgn = dec->peeled_signs[i];
            ocelot_commitment_accum_batch(kp, 1u, kb, static_cast<int32_t>(sgn), recon_commit);
        }
        uint8_t commit_bytes[32];
        for (uint32_t w = 0; w < 4u; ++w) {
            core_store_le64(commit_bytes + w * 8u, recon_commit[w]);
        }
        if (memcmp(commit_bytes, dec->cfg.remote_commitment, 32u) != 0) {
            if (opt_commit_mismatch) *opt_commit_mismatch = true;
            return OCELOT_CORRUPT;
        }
    }
    return OCELOT_OK;
}

static ocelot_status_t try_vtc_and_commit(ocelot_stream_decoder_t* dec) noexcept {
    dec->last_vtc_commit_mismatch = false;
    if (dec->reconciled) return OCELOT_OK;
    bool commit_mismatch = false;
    const ocelot_status_t bst = check_vtc_barrier_no_commit(dec, &commit_mismatch);
    if (bst != OCELOT_OK) {
        if (commit_mismatch) {
            dec->final_remote_count = 0u;
            dec->final_local_count = 0u;
            dec->last_vtc_commit_mismatch = true;
            dec->saw_unverified_vanish = true;
        }
        return bst;
    }

    const uint32_t kb = dec->cfg.key_bytes;
    const uint32_t n_peeled = dec->peeled_set.num_keys;
    const uint8_t* __restrict const ks = dec->peeled_set.key_store;
    const int8_t* __restrict const signs = dec->peeled_signs;
    uint8_t* __restrict const rem = dec->final_only_remote;
    uint8_t* __restrict const loc = dec->final_only_local;
    uint32_t n_rem = 0u;
    uint32_t n_loc = 0u;
    if (kb == 4u) {
        for (uint32_t i = 0u; i < n_peeled; ++i) {
            const uint32_t is_pos = static_cast<uint32_t>(signs[i] > 0);
            uint8_t* const dst = is_pos ? (rem + static_cast<size_t>(n_rem) * 4u)
                                        : (loc + static_cast<size_t>(n_loc) * 4u);
            peel_wr_le32(dst, peel_rd_le32(ks + static_cast<size_t>(i) * 4u));
            n_rem += is_pos;
            n_loc += 1u - is_pos;
        }
    } else if (kb == 8u) {
        for (uint32_t i = 0u; i < n_peeled; ++i) {
            const uint32_t is_pos = static_cast<uint32_t>(signs[i] > 0);
            uint8_t* const dst = is_pos ? (rem + static_cast<size_t>(n_rem) * 8u)
                                        : (loc + static_cast<size_t>(n_loc) * 8u);
            peel_wr_le64(dst, peel_rd_le64(ks + static_cast<size_t>(i) * 8u));
            n_rem += is_pos;
            n_loc += 1u - is_pos;
        }
    } else if (kb == 32u) {
        for (uint32_t i = 0u; i < n_peeled; ++i) {
            const uint8_t* const kp = ks + static_cast<size_t>(i) * 32u;
            const uint32_t is_pos = static_cast<uint32_t>(signs[i] > 0);
            uint8_t* const dst = is_pos ? (rem + static_cast<size_t>(n_rem) * 32u)
                                        : (loc + static_cast<size_t>(n_loc) * 32u);
            peel_wr_le64(dst +  0u, peel_rd_le64(kp +  0u));
            peel_wr_le64(dst +  8u, peel_rd_le64(kp +  8u));
            peel_wr_le64(dst + 16u, peel_rd_le64(kp + 16u));
            peel_wr_le64(dst + 24u, peel_rd_le64(kp + 24u));
            n_rem += is_pos;
            n_loc += 1u - is_pos;
        }
    } else if (kb == 16u) {
        for (uint32_t i = 0u; i < n_peeled; ++i) {
            const uint8_t* const kp = ks + static_cast<size_t>(i) * 16u;
            const uint32_t is_pos = static_cast<uint32_t>(signs[i] > 0);
            uint8_t* const dst = is_pos ? (rem + static_cast<size_t>(n_rem) * 16u)
                                        : (loc + static_cast<size_t>(n_loc) * 16u);
            peel_wr_le64(dst + 0u, peel_rd_le64(kp + 0u));
            peel_wr_le64(dst + 8u, peel_rd_le64(kp + 8u));
            n_rem += is_pos;
            n_loc += 1u - is_pos;
        }
    } else {
        for (uint32_t i = 0u; i < n_peeled; ++i) {
            const uint8_t* kp = ks + static_cast<size_t>(i) * kb;
            if (signs[i] > 0) {
                memcpy(rem + static_cast<size_t>(n_rem++) * kb, kp, kb);
            } else {
                memcpy(loc + static_cast<size_t>(n_loc++) * kb, kp, kb);
            }
        }
    }

    heapsort_keys_lex(dec->final_only_remote, n_rem, kb);
    heapsort_keys_lex(dec->final_only_local, n_loc, kb);
    dec->final_remote_count = n_rem;
    dec->final_local_count = n_loc;
    dec->saw_unverified_vanish = false;
    dec->saw_tentative_vanish = false;
    dec->reconciled = true;
    return OCELOT_OK;
}

static bool first_pair_could_be_phantom(
    const ocelot_stream_decoder_t* dec,
    int32_t cell_cnt,
    uint32_t p_pure) noexcept {
    /* Packed `cnt8` cells wrap modulo 256 (conservative half-modulus 128); 32-bit `cnt32` (`!is_cnt8`) never wraps [R4-P2-01]. */
    if (dec->spec.is_cnt8 && dec->cfg.max_diff >= 128u) return true;
    /* Classify using strictly proven pre-pair keys `0 .. p_pure - 1`, never counting the 2 speculative pair keys [R3-P1-02]! */
    const uint32_t rem_budget = (dec->cfg.max_diff > p_pure) ? (dec->cfg.max_diff - p_pure) : 0u;
    if (rem_budget < 4u) return false;
    uint32_t p_neg = 0u;
    for (uint32_t i = 0u; i < p_pure; ++i) {
        if (dec->peeled_signs[i] < 0) ++p_neg;
    }
    const uint64_t rem_local =
        (dec->local_keys_ingested > p_neg) ? (dec->local_keys_ingested - p_neg) : 0ULL;
    const uint64_t need_local = (cell_cnt == 2) ? 1ULL : ((cell_cnt == 0) ? 2ULL : 3ULL);
    return rem_local >= need_local;
}

static bool is_vanish_tentative_phantom(const ocelot_stream_decoder_t* dec) noexcept {
    if (dec->pair_peels_applied == 0u) return false;
    if (dec->last_vtc_commit_mismatch) return false;
    if (!dec->first_pair_may_be_phantom) return false;
    if ((dec->cfg.flags & ocelot::kStreamWireFlagPinsketchD32) != 0u) {
        /* When PinSketch odd power sums remain nonzero after a speculative PAIR3 phantom vanish,
         * even at full receipt (e.g. max_cells == 1), allow PinSketch to run on the restored checkpoint
         * before classifying terminal corruption [R5-P1-04]! */
        for (uint32_t j = 0u; j < 32u; ++j) {
            if (dec->diff_pinsketch_odd[j] != 0ULL) {
                return true;
            }
        }
        return false;
    }
    if (dec->rx_cell_count >= dec->cfg.max_cells) return false;
    return true;
}

static bool has_untried_nonzero_pinsketch(const ocelot_stream_decoder_t* dec) noexcept {
    if ((dec->cfg.flags & ocelot::kStreamWireFlagPinsketchD32) == 0u) return false;
    if (!dec->anchor_received) return false;
    if (dec->last_vtc_commit_mismatch) return false;
    const bool already_tried = (dec->cfg.max_keys == 0u)
                                   ? dec->stateless_pinsketch_tried
                                   : dec->stateful_pinsketch_tried;
    if (already_tried) return false;
    for (uint32_t j = 0u; j < 32u; ++j) {
        if (dec->diff_pinsketch_odd[j] != 0ULL) return true;
    }
    return false;
}

/*
 * Stateless PinSketch sign orienter when `dec->cfg.max_keys == 0` (0 local hash table!) [C2, R2-P2-04]:
 *   1. Runs coded-cell peeling (`ocelot_stream_decoder_step_peel`) on received Packet-0 cells first.
 *   2. Filters the `n_roots` PinSketch roots (+ optional `key == 0`) down to `M <= 33` remaining
 *      unpeeled candidates, applies iterative forced `{0, 1}` cell-count propagation across all received
 *      Packet-0 cells `0..min(15, max_cells - 1)` (including cell `0`), and separates remaining unfixed
 *      items hitting only cell `0` (`c0_cols`, `k_0 <= 16`) from positive-cell items (`multi_cols`).
 *   3. Solves up to `30` positive-cell GF(2) parity rows (`b_sum mod 2` + 2-adic `(tag >> 1) & 1` across
 *      cells `1..min(15, max_cells - 1)`) via 64-bit bitmask RREF (`n_free <= 8` overload cap), and runs
 *      a 512-slot stack Meet-in-the-Middle table (`<= 8` bits per half, `k_0 <= 16`) verified against
 *      full 128-bit Z/2^128Z `diff_vtc` + cell-0 tag/count.
 */
static ocelot_status_t step_peel_bounded_impl(
    ocelot_stream_decoder_t* decoder,
    uint32_t pop_budget,
    uint32_t* opt_pops_used = nullptr) noexcept;

__attribute__((noinline)) static ocelot_status_t try_pinsketch_stateless_orient(
    ocelot_stream_decoder_t* dec,
    const uint64_t roots[32],
    uint32_t n_roots,
    uint32_t& io_pop_budget) noexcept {
    /* Peel up to io_pop_budget Packet-0 coded cells first; if pop_budget pauses peeling or conservative PAIR3
     * checkpoint recovery (`OCELOT_MORE_WORK`), return immediately so orientation never runs against speculative state [R5-P1-05]! */
    uint32_t used_pre = 0u;
    const ocelot_status_t pre_pst = step_peel_bounded_impl(dec, io_pop_budget, &used_pre);
    io_pop_budget = (used_pre < io_pop_budget) ? (io_pop_budget - used_pre) : 0u;
    if (pre_pst == OCELOT_OK || pre_pst == OCELOT_CORRUPT || pre_pst == OCELOT_CAPACITY ||
        (pre_pst == OCELOT_MORE_WORK &&
         (dec->recovery_phase != 0u || (dec->pair_peels_applied > 0u && dec->first_pair_may_be_phantom)))) {
        return pre_pst;
    }
    const auto fallback_status = [&]() noexcept -> ocelot_status_t {
        if (pre_pst == OCELOT_STALLED || pre_pst == OCELOT_EXHAUSTED || pre_pst == OCELOT_MORE_WORK) return pre_pst;
        return OCELOT_NEED_MORE;
    };

    uint64_t fresh_roots[32];
    const uint64_t* eff_roots = roots;
    uint32_t eff_n_roots = n_roots;
    if (used_pre > 0u) {
        uint32_t nr_fresh = 0u;
        if (!ocelot_pinsketch_solve_d32(dec->kt, dec->diff_pinsketch_odd, fresh_roots, nr_fresh)) {
            if (dec->recovery_phase == 0u && dec->saw_tentative_vanish && dec->rx_cell_count >= dec->cfg.max_cells) {
                dec->saw_unverified_vanish = true;
                return OCELOT_CORRUPT;
            }
            return fallback_status();
        }
        eff_roots = fresh_roots;
        eff_n_roots = nr_fresh;
    }

    uint8_t rem_keys[33][32];
    uint64_t rem_plo[33] = {}, rem_phi[33] = {}, rem_wx0[33] = {}, rem_vlo[33] = {}, rem_vhi[33] = {};
    uint32_t rem_tag[33] = {};
    uint32_t R = 0u;

    for (uint32_t i = 0; i < eff_n_roots; ++i) {
        uint8_t rk[32];
        if (!reconstruct_raw_key(dec, eff_roots[i], nullptr, rk)) {
            if (dec->recovery_phase == 0u && dec->saw_tentative_vanish && dec->rx_cell_count >= dec->cfg.max_cells) {
                dec->saw_unverified_vanish = true;
                return OCELOT_CORRUPT;
            }
            return fallback_status();
        }
        if (dec->peeled_set.contains(rk)) continue;
        memcpy(rem_keys[R], rk, dec->cfg.key_bytes);
        dec->kt->prf_eval_batch(
            &dec->prf_ctx, rk, 1u,
            &rem_plo[R], &rem_phi[R], &rem_tag[R], &rem_wx0[R], &rem_vlo[R], &rem_vhi[R], +1);
        ++R;
    }

    uint8_t zkey[32];
    memset(zkey, 0, sizeof(zkey));
    const bool z_can_try = !dec->peeled_set.contains(zkey) && (R < 33u);

    auto parity64 = [](uint64_t x) noexcept -> uint8_t {
        x ^= x >> 32;
        x ^= x >> 16;
        x ^= x >> 8;
        x ^= x >> 4;
        x ^= x >> 2;
        x ^= x >> 1;
        return static_cast<uint8_t>(x & 1ULL);
    };

    const uint32_t n_cells = (dec->max_rx_cell_plus1 < 16u) ? dec->max_rx_cell_plus1 : 16u;
    const uint32_t tmask = dec->spec.tag_mask;
    bool hit_orient_limit = false;

    for (int z_try = 0; z_try <= (z_can_try ? 1 : 0); ++z_try) {
        uint32_t M = R;
        if (z_try == 1) {
            rem_vlo[M] = 0ULL; rem_vhi[M] = 0ULL;
            memcpy(rem_keys[M], zkey, dec->cfg.key_bytes);
            dec->kt->prf_eval_batch(
                &dec->prf_ctx, zkey, 1u,
                &rem_plo[M], &rem_phi[M], &rem_tag[M], &rem_wx0[M], &rem_vlo[M], &rem_vhi[M], +1);
            ++M;
        }

        if (M == 0u) {
            if (dec->diff_vtc_lo == 0ULL && dec->diff_vtc_hi == 0ULL) {
                const ocelot_status_t pvst = try_vtc_and_commit(dec);
                if (pvst == OCELOT_CORRUPT) dec->saw_unverified_vanish = true;
                return (pvst == OCELOT_NEED_MORE) ? fallback_status() : pvst;
            }
            continue;
        }

        /* 1. Build exact integer cell-count & 2-adic odd-tag equations across received Packet-0 cells */
        uint8_t raw_hits[16][33];
        uint32_t raw_cidx[16];
        int32_t raw_target[16];
        uint32_t raw_ctag[16];
        uint32_t raw_qtag[16];
        memset(raw_hits, 0, sizeof(raw_hits));
        uint32_t nrows = 0u;
        bool bad_parity = false;

        for (uint32_t c = 0; c < n_cells; ++c) {
            if (!bitmap_get(dec->rx_bitmap, c)) continue;
            const uint8_t* cell = dec->diff_cells + static_cast<size_t>(c) * dec->spec.ram_cell_stride;
            const int32_t cnt = cell_effective_count(dec->spec, cell);
            const uint32_t ctag = cell_tag32(dec->spec, cell) & tmask;
            int32_t hit_cnt = 0;
            uint32_t sum_tags = 0u;
            for (uint32_t j = 0; j < M; ++j) {
                if (ocelot_item_hits_cell(rem_plo[j], rem_phi[j], c, dec->sched_id)) {
                    raw_hits[nrows][j] = 1u;
                    ++hit_cnt;
                    sum_tags += rem_tag[j];
                }
            }
            const int64_t num = static_cast<int64_t>(hit_cnt) - static_cast<int64_t>(cnt);
            if ((num & 1) != 0 || num < 0 || num > 2 * static_cast<int64_t>(hit_cnt)) {
                bad_parity = true;
                break;
            }
            const uint32_t kc = static_cast<uint32_t>(num / 2);
            /* Since tag_j = 1 + 2*u_j, sum_{j in S_c} (1 - 2*b_j)*tag_j == sum_tags - 2*kc - 4*sum u_j*b_j */
            const uint32_t dtag = (sum_tags - 2u * kc - ctag) & tmask;
            if ((dtag & 3u) != 0u) {
                bad_parity = true;
                break;
            }
            raw_cidx[nrows] = c;
            raw_target[nrows] = static_cast<int32_t>(kc);
            raw_ctag[nrows] = ctag;
            raw_qtag[nrows] = dtag >> 2;
            ++nrows;
        }
        if (bad_parity) continue;

        /* Check VTC low-bit parity: 2 * sum b_j * v_j == (sum v_j - diff_vtc) mod 2^128 */
        uint64_t sum_vlo = 0ULL;
        for (uint32_t j = 0; j < M; ++j) sum_vlo += rem_vlo[j];
        const uint64_t W_lo = sum_vlo - dec->diff_vtc_lo;
        if ((W_lo & 1ULL) != 0ULL) continue;

        /* 2. Propagate forced {0, 1} assignments (target == 0 => all 0; target == rem_hits => all 1) */
        int8_t fixed_b[33];
        for (uint32_t j = 0; j < M; ++j) fixed_b[j] = -1;
        bool progress = true;
        while (progress && !bad_parity) {
            progress = false;
            for (uint32_t r = 0; r < nrows; ++r) {
                int32_t rem_target = raw_target[r];
                int32_t unfixed_hits = 0;
                for (uint32_t j = 0; j < M; ++j) {
                    if (!raw_hits[r][j]) continue;
                    if (fixed_b[j] >= 0) {
                        rem_target -= static_cast<int32_t>(fixed_b[j]);
                    } else {
                        ++unfixed_hits;
                    }
                }
                if (rem_target < 0 || rem_target > unfixed_hits) {
                    bad_parity = true;
                    break;
                }
                if (unfixed_hits > 0 && (rem_target == 0 || rem_target == unfixed_hits)) {
                    const int8_t val = (rem_target == 0) ? 0 : 1;
                    for (uint32_t j = 0; j < M; ++j) {
                        if (raw_hits[r][j] && fixed_b[j] < 0) {
                            fixed_b[j] = val;
                        }
                    }
                    progress = true;
                }
            }
        }
        if (bad_parity) continue;

        /* 3. Separate unfixed keys into multi-cell keys (hit cells[1..15]) vs cell-0-only keys */
        uint32_t multi_cols[33], c0_cols[33];
        uint32_t n_multi = 0u, n_c0 = 0u;
        for (uint32_t j = 0; j < M; ++j) {
            if (fixed_b[j] >= 0) continue;
            bool hits_pos = false;
            for (uint32_t r = 0; r < nrows; ++r) {
                if (raw_cidx[r] > 0u && raw_hits[r][j]) {
                    hits_pos = true;
                    break;
                }
            }
            if (hits_pos) {
                multi_cols[n_multi++] = j;
            } else {
                c0_cols[n_c0++] = j;
            }
        }

        /* Bound each cell-0 Meet-in-the-Middle half strictly to <= 8 bits (<= 256 subsets) [C2] */
        const uint32_t k_left = n_c0 / 2u;
        const uint32_t k_right = n_c0 - k_left;
        if (k_left > 8u || k_right > 8u) { hit_orient_limit = true; continue; }

        /* 4. Build <= 30 GF(2) bitmask equations (cnt parity + tag bit-2 parity) on multi_cols */
        uint64_t gf2_rows[32];
        uint32_t n_gf2 = 0u;
        for (uint32_t r = 0; r < nrows; ++r) {
            if (raw_cidx[r] == 0u) continue;
            int32_t rem_kc = raw_target[r];
            uint32_t rem_qt = raw_qtag[r];
            for (uint32_t j = 0; j < M; ++j) {
                if (!raw_hits[r][j] || fixed_b[j] < 0) continue;
                if (fixed_b[j] == 1) {
                    rem_kc -= 1;
                    rem_qt -= (rem_tag[j] >> 1);
                }
            }
            if (rem_kc < 0) { bad_parity = true; break; }

            uint64_t row_cnt = (static_cast<uint64_t>(rem_kc & 1) << n_multi);
            uint64_t row_tag = (static_cast<uint64_t>(rem_qt & 1u) << n_multi);
            for (uint32_t m = 0; m < n_multi; ++m) {
                const uint32_t j = multi_cols[m];
                if (raw_hits[r][j]) {
                    row_cnt |= (1ULL << m);
                    if (((rem_tag[j] >> 1) & 1u) != 0u) {
                        row_tag |= (1ULL << m);
                    }
                }
            }
            gf2_rows[n_gf2++] = row_cnt;
            gf2_rows[n_gf2++] = row_tag;
        }
        if (bad_parity) continue;

        /* RREF over GF(2) on multi_cols[0 .. n_multi - 1] */
        uint32_t piv_m[33];
        bool is_piv[33];
        memset(is_piv, 0, sizeof(is_piv));
        uint32_t rank = 0u;
        for (uint32_t col = 0; col < n_multi && rank < n_gf2; ++col) {
            uint32_t sel = n_gf2;
            for (uint32_t r = rank; r < n_gf2; ++r) {
                if ((gf2_rows[r] >> col) & 1ULL) { sel = r; break; }
            }
            if (sel == n_gf2) continue;
            if (sel != rank) {
                const uint64_t tmp = gf2_rows[rank];
                gf2_rows[rank] = gf2_rows[sel];
                gf2_rows[sel] = tmp;
            }
            const uint64_t prow = gf2_rows[rank];
            for (uint32_t r = 0; r < n_gf2; ++r) {
                if (r != rank && ((gf2_rows[r] >> col) & 1ULL)) {
                    gf2_rows[r] ^= prow;
                }
            }
            piv_m[rank] = col;
            is_piv[col] = true;
            ++rank;
        }

        const uint64_t var_mask = (n_multi == 0u) ? 0ULL : ((1ULL << n_multi) - 1ULL);
        bool inconsistent = false;
        for (uint32_t r = rank; r < n_gf2; ++r) {
            if ((gf2_rows[r] & var_mask) == 0ULL && ((gf2_rows[r] >> n_multi) & 1ULL) != 0ULL) {
                inconsistent = true;
                break;
            }
        }
        if (inconsistent) continue;

        uint32_t free_m[33];
        uint32_t n_free = 0u;
        for (uint32_t col = 0; col < n_multi; ++col) {
            if (!is_piv[col]) free_m[n_free++] = col;
        }
        if (n_free > 8u) { hit_orient_limit = true; continue; } /* Overload safety cap: <= 256 multi-cell combinations [C2] */

        /* 5. Precompute 2*vlo and 512-slot stack hash table for right half of c0_cols (<= 256 entries) */
        uint64_t w_lo[33];
        for (uint32_t j = 0; j < M; ++j) w_lo[j] = rem_vlo[j] << 1;

        uint64_t ht_wlo[512];
        int16_t ht_rmask[512];
        for (uint32_t s = 0; s < 512u; ++s) ht_rmask[s] = -1;

        const uint32_t r_combos = 1u << k_right;
        for (uint32_t rmask = 0u; rmask < r_combos; ++rmask) {
            uint64_t rw = 0ULL;
            for (uint32_t t = 0; t < k_right; ++t) {
                if ((rmask >> t) & 1u) rw += w_lo[c0_cols[k_left + t]];
            }
            uint32_t slot = static_cast<uint32_t>(((rw * 0x9E3779B97F4A7C15ULL) >> 55) & 511ULL);
            while (ht_rmask[slot] >= 0) slot = (slot + 1u) & 511u;
            ht_wlo[slot] = rw;
            ht_rmask[slot] = static_cast<int16_t>(rmask);
        }

        const uint32_t combos = 1u << n_free;
        const uint32_t l_combos = 1u << k_left;
        int32_t solved_signs[33];
        bool matched_vtc = false;

        for (uint32_t mask = 0u; mask < combos && !matched_vtc; ++mask) {
            uint8_t b_val[33];
            for (uint32_t j = 0; j < M; ++j) {
                b_val[j] = (fixed_b[j] >= 0) ? static_cast<uint8_t>(fixed_b[j]) : 0u;
            }
            uint64_t m_assignment = 0ULL;
            for (uint32_t f = 0; f < n_free; ++f) {
                if ((mask >> f) & 1u) {
                    const uint32_t mc = free_m[f];
                    b_val[multi_cols[mc]] = 1u;
                    m_assignment |= (1ULL << mc);
                }
            }
            for (uint32_t r = 0; r < rank; ++r) {
                const uint8_t rhs_bit = static_cast<uint8_t>((gf2_rows[r] >> n_multi) & 1ULL);
                const uint8_t dep_bit = parity64(gf2_rows[r] & m_assignment);
                const uint8_t pb = rhs_bit ^ dep_bit;
                b_val[multi_cols[piv_m[r]]] = pb;
            }

            /* Filter multi-cell assignment immediately against exact integer counts & full tags on cells[1..15] */
            bool pos_cells_ok = true;
            for (uint32_t r = 0; r < nrows; ++r) {
                if (raw_cidx[r] == 0u) continue;
                int32_t b_sum = 0;
                uint32_t stag_sum = 0u;
                for (uint32_t j = 0; j < M; ++j) {
                    if (!raw_hits[r][j]) continue;
                    if (b_val[j]) {
                        ++b_sum;
                        stag_sum -= rem_tag[j];
                    } else {
                        stag_sum += rem_tag[j];
                    }
                }
                if (b_sum != raw_target[r] || ((stag_sum ^ raw_ctag[r]) & tmask) != 0u) {
                    pos_cells_ok = false;
                    break;
                }
            }
            if (!pos_cells_ok) continue;

            /* Compute remaining 64-bit VTC sum needed from c0_cols */
            uint64_t fixed_and_multi_wlo = 0ULL;
            for (uint32_t j = 0; j < M; ++j) {
                if (fixed_b[j] >= 0 && b_val[j]) fixed_and_multi_wlo += w_lo[j];
            }
            for (uint32_t m = 0; m < n_multi; ++m) {
                const uint32_t j = multi_cols[m];
                if (b_val[j]) fixed_and_multi_wlo += w_lo[j];
            }
            const uint64_t need_c0_wlo = W_lo - fixed_and_multi_wlo;

            /* Probe left half (<= 256 subsets) against right-half stack hash table */
            for (uint32_t lmask = 0u; lmask < l_combos && !matched_vtc; ++lmask) {
                uint64_t lw = 0ULL;
                for (uint32_t t = 0; t < k_left; ++t) {
                    if ((lmask >> t) & 1u) lw += w_lo[c0_cols[t]];
                }
                const uint64_t want_rw = need_c0_wlo - lw;
                uint32_t slot = static_cast<uint32_t>(((want_rw * 0x9E3779B97F4A7C15ULL) >> 55) & 511ULL);
                while (ht_rmask[slot] >= 0) {
                    if (ht_wlo[slot] == want_rw) {
                        const uint32_t rmask = static_cast<uint32_t>(ht_rmask[slot]);
                        for (uint32_t t = 0; t < k_left; ++t) {
                            b_val[c0_cols[t]] = static_cast<uint8_t>((lmask >> t) & 1u);
                        }
                        for (uint32_t t = 0; t < k_right; ++t) {
                            b_val[c0_cols[k_left + t]] = static_cast<uint8_t>((rmask >> t) & 1u);
                        }
                        /* Verify full 128-bit VTC sum + cell 0 count & tag */
                        uint64_t t_lo = dec->diff_vtc_lo;
                        uint64_t t_hi = dec->diff_vtc_hi;
                        for (uint32_t j = 0; j < M; ++j) {
                            const int32_t sgn = b_val[j] ? -1 : +1;
                            core_vtc128_accum(t_lo, t_hi, rem_vlo[j], rem_vhi[j], -sgn);
                        }
                        if (t_lo == 0ULL && t_hi == 0ULL) {
                            bool c0_ok = true;
                            for (uint32_t r = 0; r < nrows; ++r) {
                                if (raw_cidx[r] != 0u) continue;
                                int32_t b_sum = 0;
                                uint32_t stag_sum = 0u;
                                for (uint32_t j = 0; j < M; ++j) {
                                    if (!raw_hits[r][j]) continue;
                                    if (b_val[j]) { ++b_sum; stag_sum -= rem_tag[j]; }
                                    else          {          stag_sum += rem_tag[j]; }
                                }
                                if (b_sum != raw_target[r] || ((stag_sum ^ raw_ctag[r]) & tmask) != 0u) {
                                    c0_ok = false;
                                }
                            }
                            if (c0_ok) {
                                for (uint32_t j = 0; j < M; ++j) solved_signs[j] = b_val[j] ? -1 : +1;
                                matched_vtc = true;
                                break;
                            }
                        }
                    }
                    slot = (slot + 1u) & 511u;
                }
            }
        }

        if (matched_vtc) {
            if (dec->peeled_set.num_keys > dec->cfg.max_diff ||
                M > dec->cfg.max_diff - dec->peeled_set.num_keys) {
                dec->capacity_exceeded = true;
                return OCELOT_CAPACITY;
            }
            dec->peel_started = true;
            dec->gate_awake = true;
            const uint32_t prev_num = dec->peeled_set.num_keys;
            for (uint32_t j = 0; j < M; ++j) {
                uint32_t p_idx = 0u;
                const ocelot_status_t ins = dec->peeled_set.insert(rem_keys[j], &p_idx);
                if (ins != OCELOT_OK) {
                    dec->peeled_set.num_keys = prev_num;
                    const bool r_ok = dec->peeled_set.reindex_retained();
                    if (ins == OCELOT_CAPACITY) { dec->capacity_exceeded = true; return OCELOT_CAPACITY; }
                    return r_ok ? ins : OCELOT_CORRUPT;
                }
                dec->peeled_signs[p_idx] = static_cast<int8_t>(solved_signs[j]);
            }
            for (uint32_t j = 0; j < M; ++j) {
                scatter_preinserted_key(
                    dec, rem_keys[j], solved_signs[j],
                    rem_plo[j], rem_phi[j], rem_tag[j], rem_wx0[j], rem_vlo[j], rem_vhi[j]);
            }
            const ocelot_status_t pvst = try_vtc_and_commit(dec);
            if (pvst == OCELOT_CORRUPT) dec->saw_unverified_vanish = true;
            if (pvst == OCELOT_NEED_MORE) {
                uint32_t used_post = 0u;
                const ocelot_status_t post_pst = step_peel_bounded_impl(dec, io_pop_budget, &used_post);
                io_pop_budget = (used_post < io_pop_budget) ? (io_pop_budget - used_post) : 0u;
                return (post_pst == OCELOT_NEED_MORE) ? fallback_status() : post_pst;
            }
            return pvst;
        }
    }

    /* [R6-P1-01] Full-receipt PAIR3 tentative vanish + definitive PinSketch orientation/VTC failure
     * (without hitting an orientation search cap) classifies as exact OCELOT_CORRUPT! */
    if (!hit_orient_limit && dec->recovery_phase == 0u &&
        dec->saw_tentative_vanish && dec->rx_cell_count >= dec->cfg.max_cells) {
        dec->saw_unverified_vanish = true;
        return OCELOT_CORRUPT;
    }
    return fallback_status();
}

__attribute__((noinline)) static ocelot_status_t try_pinsketch_stateful_solve(
    ocelot_stream_decoder_t* decoder,
    const uint64_t roots[32],
    uint32_t n_roots,
    bool& out_definitive_fail,
    uint32_t& io_pop_budget,
    bool allow_recursive_peel = true) noexcept {
    out_definitive_fail = false;
    uint8_t cand_keys[33 * 32];
    int32_t cand_signs[33];
    uint32_t n_cand = 0u;
    bool roots_valid = true;

    uint64_t rem_vtc_lo = decoder->diff_vtc_lo;
    uint64_t rem_vtc_hi = decoder->diff_vtc_hi;

    for (uint32_t i = 0; i < n_roots; ++i) {
        uint8_t rk[32];
        if (!reconstruct_raw_key(decoder, roots[i], nullptr, rk) ||
            decoder->peeled_set.contains(rk)) {
            roots_valid = false;
            break;
        }
        const int32_t sgn = decoder->local_set.contains(rk) ? -1 : +1;
        uint64_t vlo = 0ULL, vhi = 0ULL;
        decoder->kt->prf_eval_batch(
            &decoder->prf_ctx, rk, 1u, nullptr, nullptr, nullptr, nullptr, &vlo, &vhi, +1);
        core_vtc128_accum(rem_vtc_lo, rem_vtc_hi, vlo, vhi, -sgn);

        memcpy(cand_keys + static_cast<size_t>(n_cand) * decoder->cfg.key_bytes,
               rk, decoder->cfg.key_bytes);
        cand_signs[n_cand++] = sgn;
    }

    /* Check whether key == 0 (invisible to positive power sums!) is also in residual A \triangle B */
    uint8_t zkey[32];
    memset(zkey, 0, sizeof(zkey));
    if (roots_valid && (rem_vtc_lo != 0ULL || rem_vtc_hi != 0ULL) &&
        n_roots <= 32u && !decoder->peeled_set.contains(zkey)) {
        const int32_t zsgn = decoder->local_set.contains(zkey) ? -1 : +1;
        uint64_t zv_lo = 0ULL, zv_hi = 0ULL;
        decoder->kt->prf_eval_batch(
            &decoder->prf_ctx, zkey, 1u, nullptr, nullptr, nullptr, nullptr, &zv_lo, &zv_hi, +1);
        uint64_t test_lo = rem_vtc_lo, test_hi = rem_vtc_hi;
        core_vtc128_accum(test_lo, test_hi, zv_lo, zv_hi, -zsgn);
        if (test_lo == 0ULL && test_hi == 0ULL) {
            rem_vtc_lo = 0ULL;
            rem_vtc_hi = 0ULL;
            memcpy(cand_keys + static_cast<size_t>(n_cand) * decoder->cfg.key_bytes,
                   zkey, decoder->cfg.key_bytes);
            cand_signs[n_cand++] = zsgn;
        }
    }

    if (roots_valid && rem_vtc_lo == 0ULL && rem_vtc_hi == 0ULL) {
        if (decoder->peeled_set.num_keys > decoder->cfg.max_diff ||
            n_cand > decoder->cfg.max_diff - decoder->peeled_set.num_keys) {
            decoder->capacity_exceeded = true;
            return OCELOT_CAPACITY;
        }
        /* R4-P1-05: Latch peel_started & gate_awake BEFORE mutating peeled_set / diff_cells! */
        decoder->peel_started = true;
        decoder->gate_awake = true;
        const uint32_t prev_num = decoder->peeled_set.num_keys;
        for (uint32_t i = 0; i < n_cand; ++i) {
            const uint8_t* kp = cand_keys + static_cast<size_t>(i) * decoder->cfg.key_bytes;
            uint32_t p_idx = 0u;
            const ocelot_status_t ins = decoder->peeled_set.insert(kp, &p_idx);
            if (ins != OCELOT_OK) {
                decoder->peeled_set.num_keys = prev_num;
                const bool r_ok = decoder->peeled_set.reindex_retained();
                if (ins == OCELOT_CAPACITY) { decoder->capacity_exceeded = true; return OCELOT_CAPACITY; }
                return r_ok ? ins : OCELOT_CORRUPT;
            }
            decoder->peeled_signs[p_idx] = static_cast<int8_t>(cand_signs[i]);
        }
        for (uint32_t i = 0; i < n_cand; ++i) {
            const uint8_t* kp = cand_keys + static_cast<size_t>(i) * decoder->cfg.key_bytes;
            uint64_t plo = 0ULL, phi = 0ULL, wx0 = 0ULL, vlo = 0ULL, vhi = 0ULL;
            uint32_t t32 = 0u;
            decoder->kt->prf_eval_batch(
                &decoder->prf_ctx, kp, 1u, &plo, &phi, &t32, &wx0, &vlo, &vhi, +1);
            scatter_preinserted_key(
                decoder, kp, cand_signs[i], plo, phi, t32, wx0, vlo, vhi);
        }
        const ocelot_status_t pvst = try_vtc_and_commit(decoder);
        if (pvst == OCELOT_CORRUPT) decoder->saw_unverified_vanish = true;
        if (pvst == OCELOT_NEED_MORE && allow_recursive_peel) {
            uint32_t used_post = 0u;
            const ocelot_status_t post_pst = step_peel_bounded_impl(decoder, io_pop_budget, &used_post);
            io_pop_budget = (used_post < io_pop_budget) ? (io_pop_budget - used_post) : 0u;
            return post_pst;
        }
        return pvst;
    }

    out_definitive_fail = true;
    return OCELOT_NEED_MORE;
}




/*
 * CB-5 Zero-Wire Turbo Peeling Engine:
 *   1. Single-walk `VisitedWalk` cache (eliminates redundant SplitMix64 + clz64 re-walk on pure keys).
 *   2. 16-wide SIMD batch key reconstruction (unmasks 16B/32B Feistel lane 0 in 1 kt->prf_eval_batch call).
 *   3. Specialized cell scatter `<Stride, NumXorWords, IsPair3, IsCnt8>` with in-register candidate enqueue.
 *   4. 16-wide batched singleton solver (`try_peel_singleton_batch`) + 24-pair / 48-key batched PAIR3 solver
 *      (`try_peel_pair3_batch`) without discarding solved pairs on first peel.
 *   5. Deferred 16-way SIMD VTC + PinSketch flush at end of `ocelot_stream_decoder_step_peel`.
 */
struct VisitedWalk {
    uint32_t cells[28];
    uint32_t n_vis;
    uint32_t tail_idx;
    uint64_t tail_st;
};

/*
 * 8-lane SIMD-parallel Montgomery + Itoh-Tsujii batch inversion for count <= 64
 * dispatching strictly through kt->gf64_mul_batch (zero SIMD intrinsics in core TU).
 */
__attribute__((noinline)) static void gf64_batch_inv_simd64(
    const OcelotKernelTable* kt,
    const uint64_t* in,
    uint64_t* out,
    uint32_t count) noexcept {
    if (count == 0u) return;
    if (count == 1u || kt->isa_id == OCELOT_ISA_SCALAR) {
        uint64_t scratch[64];
        gf64_batch_inv(in, out, scratch, count);
        return;
    }

    const uint32_t nb = (count + 7u) >> 3;
    if (nb == 0u || nb > 8u) return;
    alignas(64) uint64_t v[8][8] = {};
    alignas(64) uint64_t pref[8][8] = {};

    for (uint32_t b = 0; b < nb; ++b) {
        for (uint32_t k = 0; k < 8u; ++k) {
            const uint32_t idx = b * 8u + k;
            const uint64_t val = (idx < count) ? in[idx] : 1ULL;
            v[b][k] = (val != 0ULL) ? val : 1ULL;
        }
    }

    for (uint32_t k = 0; k < 8u; ++k) pref[0][k] = v[0][k];
    for (uint32_t b = 1u; b < nb; ++b) {
        kt->gf64_mul_batch(pref[b - 1u], v[b], pref[b], 8u);
    }

    alignas(64) uint64_t inv_acc[8];
    kt->gf64_mul_batch(pref[nb - 1u], nullptr, inv_acc, 8u);

    for (int b = static_cast<int>(nb) - 1; b >= 1; --b) {
        alignas(64) uint64_t blk_inv[8], next_inv[8];
        kt->gf64_mul_batch(inv_acc, pref[b - 1], blk_inv, 8u);
        kt->gf64_mul_batch(inv_acc, v[b], next_inv, 8u);
        for (uint32_t k = 0; k < 8u; ++k) {
            inv_acc[k] = next_inv[k];
            const uint32_t idx = static_cast<uint32_t>(b) * 8u + k;
            if (idx < count) {
                out[idx] = (in[idx] == 0ULL) ? 0ULL : blk_inv[k];
            }
        }
    }
    for (uint32_t k = 0; k < 8u; ++k) {
        if (k < count) {
            out[k] = (in[k] == 0ULL) ? 0ULL : inv_acc[k];
        }
    }
}

template <uint32_t SchedId>
static OCELOT_PORTABLE_FORCE_INLINE uint32_t step_next_cell_fast(uint32_t idx, uint64_t u_rand) noexcept {
#if defined(__aarch64__) || defined(_M_ARM64) || defined(__x86_64__) || defined(_M_X64)
    if constexpr (SchedId <= kSchedBeta162) {
        return next_cell_q24_small(idx, u_rand, q24_sched_spec(SchedId));
    }
#endif
    return ocelot_next_cell(idx, u_rand, SchedId);
}

template <uint32_t SchedId>
static bool walk_and_check_hit_sched(
    uint64_t prng_lo,
    uint64_t prng_hi_odd,
    uint32_t target_c,
    uint32_t max_cells,
    VisitedWalk& out_w) noexcept {
    if (target_c >= max_cells) return false;
    uint64_t st = prng_lo;
    const uint64_t inc = prng_hi_odd | 1ULL;
    uint32_t idx = 0u;
    uint32_t nv = 0u;
    bool tail_saved = false;

    for (;;) {
        if (nv < 28u) {
            out_w.cells[nv++] = idx;
        } else if (!tail_saved) {
            out_w.tail_idx = idx;
            out_w.tail_st = st;
            tail_saved = true;
        }
        if (idx == target_c) {
            if (!tail_saved) {
                const uint64_t u = splitmix64_step_one(st, inc);
                out_w.tail_idx = step_next_cell_fast<SchedId>(idx, u);
                out_w.tail_st = st;
            }
            out_w.n_vis = nv;
            return true;
        }
        const uint64_t u = splitmix64_step_one(st, inc);
        idx = step_next_cell_fast<SchedId>(idx, u);
        if (idx > target_c) {
            return false;
        }
    }
}

static inline bool walk_and_check_hit(
    uint64_t prng_lo,
    uint64_t prng_hi_odd,
    uint32_t target_c,
    uint32_t max_cells,
    uint32_t sched_id,
    VisitedWalk& out_w) noexcept {
    switch (sched_id) {
        case kSchedBeta150:
            return walk_and_check_hit_sched<kSchedBeta150>(prng_lo, prng_hi_odd, target_c, max_cells, out_w);
        case kSchedBeta162:
            return walk_and_check_hit_sched<kSchedBeta162>(prng_lo, prng_hi_odd, target_c, max_cells, out_w);
        case kSchedBeta120:
            return walk_and_check_hit_sched<kSchedBeta120>(prng_lo, prng_hi_odd, target_c, max_cells, out_w);
        default:
            return walk_and_check_hit_sched<kSchedHarmonic>(prng_lo, prng_hi_odd, target_c, max_cells, out_w);
    }
}

static void reconstruct_raw_keys_batch(
    const ocelot_stream_decoder_t* dec,
    const uint64_t* wx0_arr,
    const uint64_t (*upper_arr)[3],
    uint32_t count,
    uint8_t* out_packed_keys,
    uint8_t* out_ok) noexcept {
    const uint32_t kb = dec->cfg.key_bytes;
    if (kb == 8u) {
        for (uint32_t i = 0; i < count; ++i) {
            core_store_le64(out_packed_keys + static_cast<size_t>(i) * 8u, wx0_arr[i]);
            out_ok[i] = 1u;
        }
        return;
    }
    if (kb == 4u) {
        for (uint32_t i = 0; i < count; ++i) {
            if ((wx0_arr[i] >> 32) != 0ULL) {
                core_store_le32(out_packed_keys + static_cast<size_t>(i) * 4u, 0u);
                out_ok[i] = 0u;
            } else {
                core_store_le32(out_packed_keys + static_cast<size_t>(i) * 4u, static_cast<uint32_t>(wx0_arr[i]));
                out_ok[i] = 1u;
            }
        }
        return;
    }

    /* 16B or 32B: pack [0, upper_1..3] and compute all `count` Feistel lane-0 masks in 1 SIMD PRF call! */
    const uint32_t n_up = dec->spec.upper_limbs;
    for (uint32_t i = 0; i < count; ++i) {
        uint8_t* dst = out_packed_keys + static_cast<size_t>(i) * kb;
        core_store_le64(dst, 0ULL);
        for (uint32_t l = 0; l < n_up; ++l) {
            core_store_le64(dst + 8u * (1u + l), upper_arr[i][l]);
        }
        out_ok[i] = 1u;
    }
    uint64_t masks[64];
    dec->kt->prf_eval_batch(
        &dec->prf_ctx, out_packed_keys, count, nullptr, nullptr, nullptr, masks, nullptr, nullptr, 0);
    for (uint32_t i = 0; i < count; ++i) {
        core_store_le64(out_packed_keys + static_cast<size_t>(i) * kb, wx0_arr[i] ^ masks[i]);
    }
}

template <uint32_t Stride, uint32_t NumXorWords, bool IsCnt8>
static OCELOT_PORTABLE_FORCE_INLINE void apply_scatter_cell_reg(
    uint8_t* __restrict cells_base,
    const uint8_t* __restrict rx_bm,
    uint8_t* __restrict in_q_bm,
    uint8_t* __restrict in_p_bm,
    uint32_t* __restrict peel_q,
    uint32_t* __restrict pair_q,
    uint32_t q_mask,
    uint32_t max_rx,
    uint32_t banned,
    uint32_t& q_tail,
    uint32_t& pq_head,
    uint32_t& pq_tail,
    uint32_t idx,
    uint64_t wr0, uint64_t wr1, uint64_t wr2, uint64_t wr3,
    uint64_t wr4, uint64_t wr5, uint64_t wr6, uint64_t wr7,
    uint32_t sub_tag,
    uint32_t sub_cnt) noexcept {
    uint8_t* __restrict const cell = cells_base + static_cast<size_t>(idx) * Stride;
    const uint64_t w0 = peel_rd_le64(cell) ^ wr0;
    peel_wr_le64(cell, w0);
    peel_wr_le64(cell + 8u, peel_rd_le64(cell + 8u) ^ wr1);
    if constexpr (NumXorWords >= 4u) {
        peel_wr_le64(cell + 16u, peel_rd_le64(cell + 16u) ^ wr2);
        peel_wr_le64(cell + 24u, peel_rd_le64(cell + 24u) ^ wr3);
    } else {
        (void)wr2; (void)wr3;
    }
    if constexpr (NumXorWords >= 8u) {
        peel_wr_le64(cell + 32u, peel_rd_le64(cell + 32u) ^ wr4);
        peel_wr_le64(cell + 40u, peel_rd_le64(cell + 40u) ^ wr5);
        peel_wr_le64(cell + 48u, peel_rd_le64(cell + 48u) ^ wr6);
        peel_wr_le64(cell + 56u, peel_rd_le64(cell + 56u) ^ wr7);
    } else {
        (void)wr4; (void)wr5; (void)wr6; (void)wr7;
    }
    const uint32_t ctag = peel_rd_le32(cell + Stride - 8u) + sub_tag;
    const uint32_t ccnt = peel_rd_le32(cell + Stride - 4u) + sub_cnt;
    peel_wr_le32(cell + Stride - 8u, ctag);
    peel_wr_le32(cell + Stride - 4u, ccnt);

    if (idx >= max_rx || !bitmap_get(rx_bm, idx)) return;

    const int32_t cnt = IsCnt8
                            ? static_cast<int32_t>(static_cast<int8_t>(static_cast<uint8_t>(ccnt & 0xFFu)))
                            : static_cast<int32_t>(ccnt);
    if (static_cast<uint32_t>(cnt) + 2u <= 4u) {
        if (cnt == 1 || cnt == -1) {
            if (!bitmap_get(in_q_bm, idx)) {
                bitmap_set(in_q_bm, idx);
                peel_q[q_tail] = idx;
                q_tail = (q_tail + 1u) & q_mask;
            }
        } else if (w0 != 0ULL && idx != banned) {
            if (!bitmap_get(in_p_bm, idx)) {
                bitmap_set(in_p_bm, idx);
                if (cnt != 0) {
                    pq_head = (pq_head - 1u) & q_mask;
                    pair_q[pq_head] = idx;
                } else {
                    pair_q[pq_tail] = idx;
                    pq_tail = (pq_tail + 1u) & q_mask;
                }
            }
        }
    }
}

template <uint32_t Stride, uint32_t NumXorWords, bool IsCnt8, uint32_t SchedId>
static void scatter_walk_specialized(
    ocelot_stream_decoder_t* __restrict dec,
    const uint64_t words[8],
    uint32_t sub_tag,
    uint32_t sub_cnt,
    uint64_t prng_hi_odd,
    const VisitedWalk& walk) noexcept {
    uint8_t* __restrict const cells_base = dec->diff_cells;
    const uint8_t* __restrict const rx_bm = dec->rx_bitmap;
    uint8_t* __restrict const in_q_bm = dec->in_queue_bitmap;
    uint8_t* __restrict const in_p_bm = dec->in_pair_bitmap;
    uint32_t* __restrict const peel_q = dec->peel_queue;
    uint32_t* __restrict const pair_q = dec->pair_queue;
    const uint32_t q_mask = dec->q_cap - 1u;
    const uint32_t max_rx = dec->max_rx_cell_plus1;
    const uint32_t max_c  = dec->cfg.max_cells;
    const uint32_t banned = dec->banned_pair_cell;
    uint32_t q_tail  = dec->q_tail;
    uint32_t pq_head = dec->pq_head;
    uint32_t pq_tail = dec->pq_tail;

    const uint64_t wr0 = words[0];
    const uint64_t wr1 = words[1];
    const uint64_t wr2 = (NumXorWords > 2u) ? words[2] : 0ULL;
    const uint64_t wr3 = (NumXorWords > 2u) ? words[3] : 0ULL;
    const uint64_t wr4 = (NumXorWords > 4u) ? words[4] : 0ULL;
    const uint64_t wr5 = (NumXorWords > 4u) ? words[5] : 0ULL;
    const uint64_t wr6 = (NumXorWords > 4u) ? words[6] : 0ULL;
    const uint64_t wr7 = (NumXorWords > 4u) ? words[7] : 0ULL;

    const uint32_t nv = walk.n_vis;
    for (uint32_t j = 0u; j < nv; ++j) {
        apply_scatter_cell_reg<Stride, NumXorWords, IsCnt8>(
            cells_base, rx_bm, in_q_bm, in_p_bm, peel_q, pair_q,
            q_mask, max_rx, banned, q_tail, pq_head, pq_tail,
            walk.cells[j], wr0, wr1, wr2, wr3, wr4, wr5, wr6, wr7, sub_tag, sub_cnt);
    }
    uint64_t st = walk.tail_st;
    const uint64_t inc = prng_hi_odd | 1ULL;
    uint32_t idx = walk.tail_idx;
    while (idx < max_c) {
        apply_scatter_cell_reg<Stride, NumXorWords, IsCnt8>(
            cells_base, rx_bm, in_q_bm, in_p_bm, peel_q, pair_q,
            q_mask, max_rx, banned, q_tail, pq_head, pq_tail,
            idx, wr0, wr1, wr2, wr3, wr4, wr5, wr6, wr7, sub_tag, sub_cnt);
        const uint64_t u = splitmix64_step_one(st, inc);
        idx = step_next_cell_fast<SchedId>(idx, u);
    }

    dec->q_tail  = q_tail;
    dec->pq_head = pq_head;
    dec->pq_tail = pq_tail;
}

template <uint32_t Stride, uint32_t NumXorWords, bool IsCnt8>
static inline void scatter_walk_by_sched(
    ocelot_stream_decoder_t* dec,
    const uint64_t words[8],
    uint32_t sub_tag,
    uint32_t sub_cnt,
    uint64_t prng_hi_odd,
    const VisitedWalk& walk) noexcept {
    switch (dec->sched_id) {
        case kSchedBeta150:
            scatter_walk_specialized<Stride, NumXorWords, IsCnt8, kSchedBeta150>(
                dec, words, sub_tag, sub_cnt, prng_hi_odd, walk);
            break;
        case kSchedBeta162:
            scatter_walk_specialized<Stride, NumXorWords, IsCnt8, kSchedBeta162>(
                dec, words, sub_tag, sub_cnt, prng_hi_odd, walk);
            break;
        case kSchedBeta120:
            scatter_walk_specialized<Stride, NumXorWords, IsCnt8, kSchedBeta120>(
                dec, words, sub_tag, sub_cnt, prng_hi_odd, walk);
            break;
        default:
            scatter_walk_specialized<Stride, NumXorWords, IsCnt8, kSchedHarmonic>(
                dec, words, sub_tag, sub_cnt, prng_hi_odd, walk);
            break;
    }
}

static void scatter_peeled_key_from_walk(
    ocelot_stream_decoder_t* dec,
    const uint64_t words[8],
    int32_t item_sign,
    uint64_t prng_hi_odd,
    uint32_t tag32,
    const VisitedWalk& walk) noexcept {
    const uint32_t sub_tag = (item_sign > 0) ? (0u - tag32) : tag32;
    const uint32_t sub_cnt = (item_sign > 0) ? UINT32_C(0xFFFFFFFF) : 1u;
    const ProfileSpec& spec = dec->spec;

    if (spec.ram_cell_stride == 32u) {
        if (spec.is_cnt8) scatter_walk_by_sched<32u, 2u, true>(dec, words, sub_tag, sub_cnt, prng_hi_odd, walk);
        else              scatter_walk_by_sched<32u, 2u, false>(dec, words, sub_tag, sub_cnt, prng_hi_odd, walk);
        return;
    }
    if (spec.ram_cell_stride == 80u) {
        if (spec.is_cnt8) scatter_walk_by_sched<80u, 8u, true>(dec, words, sub_tag, sub_cnt, prng_hi_odd, walk);
        else              scatter_walk_by_sched<80u, 8u, false>(dec, words, sub_tag, sub_cnt, prng_hi_odd, walk);
        return;
    }
    if (spec.is_cnt8) scatter_walk_by_sched<48u, 4u, true>(dec, words, sub_tag, sub_cnt, prng_hi_odd, walk);
    else              scatter_walk_by_sched<48u, 4u, false>(dec, words, sub_tag, sub_cnt, prng_hi_odd, walk);
}

/* Flush deferred Z/2^128Z VTC and optional PinSketch syndromes for newly peeled keys [start_idx .. num_keys) in 16-lane SIMD */
__attribute__((noinline)) static void flush_deferred_vtc_and_pinsketch(
    ocelot_stream_decoder_t* dec,
    uint32_t start_idx) noexcept {
    const uint32_t end_idx = dec->peeled_set.num_keys;
    if (start_idx >= end_idx) return;
    /* R2-P1-2 & R2-P1-3: Batched peeling mutated the residual; re-enable stateful PinSketch & S3 escape. */
    dec->stateful_pinsketch_tried = false;
    dec->stateless_pinsketch_tried = false;

    const uint32_t kb = dec->cfg.key_bytes;
    const bool want_pin = (dec->cfg.flags & ocelot::kStreamWireFlagPinsketchD32) != 0u;
    uint8_t plus_buf[16 * 32];
    uint8_t minus_buf[16 * 32];
    uint64_t wx0_buf[16];
    uint32_t n_plus = 0u;
    uint32_t n_minus = 0u;

    auto flush_plus = [&]() noexcept {
        dec->kt->prf_eval_batch(
            &dec->prf_ctx, plus_buf, n_plus,
            nullptr, nullptr, nullptr, want_pin ? wx0_buf : nullptr,
            &dec->diff_vtc_lo, &dec->diff_vtc_hi, -1);
        if (want_pin) {
            dec->kt->gf64_pinsketch_accum_d32(wx0_buf, n_plus, dec->diff_pinsketch_odd);
        }
        n_plus = 0u;
    };

    auto flush_minus = [&]() noexcept {
        dec->kt->prf_eval_batch(
            &dec->prf_ctx, minus_buf, n_minus,
            nullptr, nullptr, nullptr, want_pin ? wx0_buf : nullptr,
            &dec->diff_vtc_lo, &dec->diff_vtc_hi, +1);
        if (want_pin) {
            dec->kt->gf64_pinsketch_accum_d32(wx0_buf, n_minus, dec->diff_pinsketch_odd);
        }
        n_minus = 0u;
    };

    const uint8_t* __restrict const ks = dec->peeled_set.key_store;
    const int8_t* __restrict const signs = dec->peeled_signs;
    const uint32_t batch_cap = want_pin ? 16u : (sizeof(plus_buf) / kb);
    const uint32_t span = end_idx - start_idx;
    if (kb == 4u) {
        if (span <= batch_cap) {
            for (uint32_t idx = start_idx; idx < end_idx; ++idx) {
                const uint32_t is_pos = static_cast<uint32_t>(signs[idx] > 0);
                uint8_t* const dst = is_pos ? (plus_buf + static_cast<size_t>(n_plus) * 4u)
                                            : (minus_buf + static_cast<size_t>(n_minus) * 4u);
                peel_wr_le32(dst, peel_rd_le32(ks + static_cast<size_t>(idx) * 4u));
                n_plus  += is_pos;
                n_minus += 1u - is_pos;
            }
        } else {
            for (uint32_t idx = start_idx; idx < end_idx; ++idx) {
                const uint32_t v = peel_rd_le32(ks + static_cast<size_t>(idx) * 4u);
                if (signs[idx] > 0) {
                    peel_wr_le32(plus_buf + static_cast<size_t>(n_plus) * 4u, v);
                    if (++n_plus == batch_cap) flush_plus();
                } else {
                    peel_wr_le32(minus_buf + static_cast<size_t>(n_minus) * 4u, v);
                    if (++n_minus == batch_cap) flush_minus();
                }
            }
        }
    } else if (kb == 8u) {
        if (span <= batch_cap) {
            for (uint32_t idx = start_idx; idx < end_idx; ++idx) {
                const uint32_t is_pos = static_cast<uint32_t>(signs[idx] > 0);
                uint8_t* const dst = is_pos ? (plus_buf + static_cast<size_t>(n_plus) * 8u)
                                            : (minus_buf + static_cast<size_t>(n_minus) * 8u);
                peel_wr_le64(dst, peel_rd_le64(ks + static_cast<size_t>(idx) * 8u));
                n_plus  += is_pos;
                n_minus += 1u - is_pos;
            }
        } else {
            for (uint32_t idx = start_idx; idx < end_idx; ++idx) {
                const uint64_t v = peel_rd_le64(ks + static_cast<size_t>(idx) * 8u);
                if (signs[idx] > 0) {
                    peel_wr_le64(plus_buf + static_cast<size_t>(n_plus) * 8u, v);
                    if (++n_plus == batch_cap) flush_plus();
                } else {
                    peel_wr_le64(minus_buf + static_cast<size_t>(n_minus) * 8u, v);
                    if (++n_minus == batch_cap) flush_minus();
                }
            }
        }
    } else if (kb == 32u) {
        for (uint32_t idx = start_idx; idx < end_idx; ++idx) {
            const uint8_t* const kp = ks + static_cast<size_t>(idx) * 32u;
            uint8_t* const dst = (signs[idx] > 0) ? (plus_buf + static_cast<size_t>(n_plus) * 32u)
                                                  : (minus_buf + static_cast<size_t>(n_minus) * 32u);
            peel_wr_le64(dst +  0u, peel_rd_le64(kp +  0u));
            peel_wr_le64(dst +  8u, peel_rd_le64(kp +  8u));
            peel_wr_le64(dst + 16u, peel_rd_le64(kp + 16u));
            peel_wr_le64(dst + 24u, peel_rd_le64(kp + 24u));
            if (signs[idx] > 0) {
                if (++n_plus == 16u) flush_plus();
            } else {
                if (++n_minus == 16u) flush_minus();
            }
        }
    } else if (kb == 16u) {
        if (span <= batch_cap) {
            for (uint32_t idx = start_idx; idx < end_idx; ++idx) {
                const uint8_t* const kp = ks + static_cast<size_t>(idx) * 16u;
                const uint32_t is_pos = static_cast<uint32_t>(signs[idx] > 0);
                uint8_t* const dst = is_pos ? (plus_buf + static_cast<size_t>(n_plus) * 16u)
                                            : (minus_buf + static_cast<size_t>(n_minus) * 16u);
                peel_wr_le64(dst + 0u, peel_rd_le64(kp + 0u));
                peel_wr_le64(dst + 8u, peel_rd_le64(kp + 8u));
                n_plus  += is_pos;
                n_minus += 1u - is_pos;
            }
        } else {
            for (uint32_t idx = start_idx; idx < end_idx; ++idx) {
                const uint8_t* const kp = ks + static_cast<size_t>(idx) * 16u;
                uint8_t* const dst = (signs[idx] > 0) ? (plus_buf + static_cast<size_t>(n_plus) * 16u)
                                                      : (minus_buf + static_cast<size_t>(n_minus) * 16u);
                peel_wr_le64(dst + 0u, peel_rd_le64(kp + 0u));
                peel_wr_le64(dst + 8u, peel_rd_le64(kp + 8u));
                if (signs[idx] > 0) {
                    if (++n_plus == batch_cap) flush_plus();
                } else {
                    if (++n_minus == batch_cap) flush_minus();
                }
            }
        }
    } else {
        for (uint32_t idx = start_idx; idx < end_idx; ++idx) {
            const uint8_t* kp = ks + static_cast<size_t>(idx) * kb;
            if (signs[idx] > 0) {
                memcpy(plus_buf + static_cast<size_t>(n_plus) * kb, kp, kb);
                if (++n_plus == 16u) flush_plus();
            } else {
                memcpy(minus_buf + static_cast<size_t>(n_minus) * kb, kp, kb);
                if (++n_minus == 16u) flush_minus();
            }
        }
    }
    if (n_plus > 0u) flush_plus();
    if (n_minus > 0u) flush_minus();
}

/* Batch-solve up to 16 degree-1 singleton candidates via 16-way SIMD cube + Feistel + PRF + VisitedWalk! */
__attribute__((noinline)) static ocelot_status_t try_peel_singleton_batch(
    ocelot_stream_decoder_t* dec,
    const uint32_t* cell_ids,
    uint32_t n_cand) noexcept {
    const ProfileSpec& spec = dec->spec;
    const uint32_t kb = dec->cfg.key_bytes;
    const uint32_t n_up = spec.upper_limbs;
    const uint32_t num_val_words = 1u + n_up;

    uint32_t valid_c[16];
    int32_t  valid_cnt[16];
    uint32_t valid_ctag[16];
    uint64_t wx0_arr[16];
    uint64_t upper_arr[16][3];
    uint64_t s3_arr[16];
    uint64_t mom_arr[16][3];
    uint32_t m = 0u;

    for (uint32_t i = 0; i < n_cand; ++i) {
        const uint32_t c = cell_ids[i];
        if (!bitmap_get(dec->rx_bitmap, c)) continue;
        const uint8_t* cell = dec->diff_cells + static_cast<size_t>(c) * spec.ram_cell_stride;
        const int32_t cnt = cell_effective_count(spec, cell);
        if (cnt != 1 && cnt != -1) continue;

        valid_c[m] = c;
        valid_cnt[m] = cnt;
        valid_ctag[m] = cell_tag32(spec, cell);
        wx0_arr[m] = cell_word(cell, 0u);
        for (uint32_t l = 0; l < n_up; ++l) {
            upper_arr[m][l] = cell_word(cell, 1u + l);
        }
        s3_arr[m] = cell_word(cell, num_val_words);
        for (uint32_t l = 0; l < n_up; ++l) {
            mom_arr[m][l] = cell_word(cell, num_val_words + 1u + l);
        }
        ++m;
    }
    if (m == 0u) return OCELOT_OK;

    {
        uint64_t cube_chk[16];
        uint8_t alg_ok[16];
        dec->kt->gf64_cube_batch(wx0_arr, cube_chk, m);
        for (uint32_t j = 0; j < m; ++j) {
            alg_ok[j] = (cube_chk[j] == s3_arr[j]) ? 1u : 0u;
        }
        for (uint32_t l = 0; l < n_up; ++l) {
            uint64_t up_col[16], prod_col[16];
            for (uint32_t j = 0; j < m; ++j) up_col[j] = upper_arr[j][l];
            dec->kt->gf64_mul_batch(wx0_arr, up_col, prod_col, m);
            for (uint32_t j = 0; j < m; ++j) {
                if (prod_col[j] != mom_arr[j][l]) alg_ok[j] = 0u;
            }
        }
        uint32_t w = 0u;
        for (uint32_t j = 0; j < m; ++j) {
            if (!alg_ok[j]) continue;
            if (w != j) {
                valid_c[w] = valid_c[j];
                valid_cnt[w] = valid_cnt[j];
                valid_ctag[w] = valid_ctag[j];
                wx0_arr[w] = wx0_arr[j];
                s3_arr[w] = s3_arr[j];
                for (uint32_t l = 0; l < n_up; ++l) {
                    upper_arr[w][l] = upper_arr[j][l];
                    mom_arr[w][l] = mom_arr[j][l];
                }
            }
            ++w;
        }
        m = w;
        if (m == 0u) return OCELOT_OK;
    }

    uint8_t packed_keys[16 * 32];
    uint8_t key_ok[16];
    reconstruct_raw_keys_batch(dec, wx0_arr, upper_arr, m, packed_keys, key_ok);

    uint64_t key_hashes[16];
    uint32_t batch_epoch = dec->peeled_set.salt_epoch;
    uint32_t w = 0u;
    for (uint32_t j = 0; j < m; ++j) {
        if (!key_ok[j]) continue;
        const uint8_t* kp = packed_keys + static_cast<size_t>(j) * kb;
        const uint64_t kh = dec->peeled_set.hash_of(kp);
        if (dec->peeled_set.contains_with_hash(kp, kh)) continue;
        if (dec->cfg.max_keys > 0u) {
            const int32_t exp_sgn = dec->local_set.contains(kp) ? -1 : +1;
            if (exp_sgn != valid_cnt[j]) continue;
        }
        key_hashes[w] = kh;
        if (w != j) {
            memcpy(packed_keys + static_cast<size_t>(w) * kb, kp, kb);
            valid_c[w] = valid_c[j];
            valid_cnt[w] = valid_cnt[j];
            valid_ctag[w] = valid_ctag[j];
            wx0_arr[w] = wx0_arr[j];
            s3_arr[w] = s3_arr[j];
            for (uint32_t l = 0; l < n_up; ++l) {
                upper_arr[w][l] = upper_arr[j][l];
                mom_arr[w][l] = mom_arr[j][l];
            }
        }
        ++w;
    }
    m = w;
    if (m == 0u) return OCELOT_OK;

    uint64_t plo[16], phi[16];
    uint32_t t32[16];
    dec->kt->prf_eval_batch(&dec->prf_ctx, packed_keys, m, plo, phi, t32, nullptr, nullptr, nullptr, 0);

    for (uint32_t j = 0; j < m; ++j) {
        const uint32_t c = valid_c[j];
        const int32_t sgn = valid_cnt[j];
        const uint8_t* cell = dec->diff_cells + static_cast<size_t>(c) * spec.ram_cell_stride;
        bool stale = (cell_effective_count(spec, cell) != sgn) ||
                     (cell_tag32(spec, cell) != valid_ctag[j]) ||
                     (cell_word(cell, 0u) != wx0_arr[j]) ||
                     (cell_word(cell, num_val_words) != s3_arr[j]);
        for (uint32_t l = 0; l < n_up && !stale; ++l) {
            if (cell_word(cell, 1u + l) != upper_arr[j][l] ||
                cell_word(cell, num_val_words + 1u + l) != mom_arr[j][l]) {
                stale = true;
            }
        }
        if (stale) {
            enqueue_cell_if_candidate(dec, c);
            continue;
        }
        const uint32_t stag = (sgn > 0) ? t32[j] : (0u - t32[j]);
        if (((stag ^ valid_ctag[j]) & spec.tag_mask) != 0u) continue;

        const uint8_t* kp = packed_keys + static_cast<size_t>(j) * kb;
        if (dec->peeled_set.salt_epoch != batch_epoch) {
            for (uint32_t rem = j; rem < m; ++rem) {
                key_hashes[rem] = dec->peeled_set.hash_of(packed_keys + static_cast<size_t>(rem) * kb);
            }
            batch_epoch = dec->peeled_set.salt_epoch;
        }
        if (j > 0u && dec->peeled_set.contains_with_hash(kp, key_hashes[j])) continue;

        VisitedWalk walk;
        if (!walk_and_check_hit(plo[j], phi[j], c, dec->cfg.max_cells, dec->sched_id, walk)) continue;

        if (dec->peeled_set.num_keys >= dec->cfg.max_diff) {
            dec->capacity_exceeded = true;
            return OCELOT_CAPACITY;
        }
        uint32_t p_idx = 0u;
        const ocelot_status_t ins = dec->peeled_set.insert_with_hash(kp, key_hashes[j], &p_idx);
        if (ins != OCELOT_OK) {
            if (ins == OCELOT_CAPACITY) dec->capacity_exceeded = true;
            return ins;
        }
        dec->peeled_signs[p_idx] = static_cast<int8_t>(sgn);

        uint64_t words[8] = {};
        words[0] = wx0_arr[j];
        for (uint32_t l = 0; l < n_up; ++l) words[1u + l] = upper_arr[j][l];
        words[num_val_words] = s3_arr[j];
        for (uint32_t l = 0; l < n_up; ++l) words[num_val_words + 1u + l] = mom_arr[j][l];

        scatter_peeled_key_from_walk(dec, words, sgn, phi[j], t32[j], walk);
    }

    return OCELOT_OK;
}

/*
 * PAIR3 Degree-2 Artin-Schreier Purity & Anti-Address-Inversion Security Invariant:
 *
 *   Cell c (|cnt| in {0, 2}, s1 != 0)
 *     |
 *     +---> x0 ^ y0 = s1,  x0^3 ^ y0^3 = s3  over GF(2^64) (0x1B)
 *     |     Substitute x0 = s1 * u  ==>  u^2 ^ u = 1 ^ (s3 * s1^{-3}) = h
 *     |     Collided degree >= 3 cell satisfies Tr(h) == 0 with Pr = 1/2,
 *     |     emitting two uniformly pseudo-random roots (x0, y0 = x0 ^ s1).
 *     v
 *   Full Uninverted Key Reconstruction & Joint 2k-Cell Walk Purity Gate:
 *     +-----------------------+       +-----------------------+
 *     | Root A -> full key kA |       | Root B -> full key kB |
 *     | SplitMix64 skip walk: |       | SplitMix64 skip walk: |
 *     |   cA[0], ..., cA[k-1] |       |   cB[0], ..., cB[k-1] |
 *     +-----------+-----------+       +-----------+-----------+
 *                 |                               |
 *                 +---------------+---------------+
 *                                 v
 *        BOTH walks must hit target cell c (cA contains c AND cB contains c)
 *        and pass signed tag32 + local-membership + upper-limb moment consistency,
 *        certified globally by the VTC-128 commit barrier & conservative recovery unwind.
 *
 *   WHY ADDRESS INVERSION IS BANNED:
 *     If m bits of cell index c were inverted back into key bits instead of
 *     hashing the full uninverted key across all k visited cells, both roots
 *     would hit cell c by construction -- losing m independent check bits per
 *     root (2m bits across the pair) and amplifying false peels by 2^{2m}!
 *
 * Batch-solve up to 24 degree-2 PAIR3 candidate cells (48 keys = 3x16 SIMD!) without discarding remaining pairs!
 */
__attribute__((noinline)) static ocelot_status_t try_peel_pair3_batch(
    ocelot_stream_decoder_t* dec,
    const uint32_t* cell_ids,
    uint32_t n_cand) noexcept {
    const ProfileSpec& spec = dec->spec;
    const uint32_t kb = dec->cfg.key_bytes;
    const uint32_t n_up = spec.upper_limbs;
    const uint32_t num_val_words = 1u + n_up;

    uint32_t valid_c[24];
    int32_t  valid_cnt[24];
    uint32_t valid_ctag[24];
    uint64_t s1_arr[24];
    uint64_t s3_arr[24];
    uint64_t orig_up[24][3];
    uint64_t orig_mom[24][3];
    uint32_t m = 0u;

    for (uint32_t i = 0; i < n_cand; ++i) {
        const uint32_t c = cell_ids[i];
        if (c == dec->banned_pair_cell) continue;
        if (!bitmap_get(dec->rx_bitmap, c)) continue;
        const uint8_t* cell = dec->diff_cells + static_cast<size_t>(c) * spec.ram_cell_stride;
        const int32_t cnt = cell_effective_count(spec, cell);
        if (cnt != 2 && cnt != -2 && cnt != 0) continue;
        const uint64_t s1 = cell_word(cell, 0u);
        if (s1 == 0ULL) continue;
        valid_c[m] = c;
        valid_cnt[m] = cnt;
        valid_ctag[m] = cell_tag32(spec, cell);
        s1_arr[m] = s1;
        s3_arr[m] = cell_word(cell, num_val_words);
        ++m;
    }
    if (m == 0u) return OCELOT_OK;

    uint64_t tmp_vec[24];
    uint32_t pair_j[24];
    uint64_t pair_s1_inv[24];
    uint64_t cand_wx0[48];
    uint64_t cand_upper[48][3];
    uint32_t np = 0u;

    if (m == 1u) {
        if (!gf64_solve_pair3_lane0(dec->kt, s1_arr[0], s3_arr[0], cand_wx0[0], cand_wx0[1], pair_s1_inv[0])) {
            return OCELOT_OK;
        }
        pair_j[0] = 0u;
        np = 1u;
    } else {
        uint64_t s1_inv[24], h_arr[24], u_arr[24], a0_arr[24];
        uint8_t  as_valid[24];
        gf64_batch_inv_simd64(dec->kt, s1_arr, s1_inv, m);
        dec->kt->gf64_cube_batch(s1_inv, tmp_vec, m);
        dec->kt->gf64_mul_batch(s3_arr, tmp_vec, h_arr, m);
        for (uint32_t j = 0; j < m; ++j) h_arr[j] ^= 1ULL;
        dec->kt->gf64_artin_schreier_batch(h_arr, u_arr, as_valid, m);
        dec->kt->gf64_mul_batch(s1_arr, u_arr, a0_arr, m);

        for (uint32_t j = 0; j < m; ++j) {
            if (!as_valid[j]) continue;
            const uint64_t a0 = a0_arr[j];
            const uint64_t b0 = a0 ^ s1_arr[j];
            if (a0 == b0) continue;
            pair_j[np] = j;
            pair_s1_inv[np] = s1_inv[j];
            cand_wx0[2u * np]      = (a0 < b0) ? a0 : b0;
            cand_wx0[2u * np + 1u] = (a0 < b0) ? b0 : a0;
            ++np;
        }
        if (np == 0u) return OCELOT_OK;
    }

    if (n_up > 0u) {
        for (uint32_t p = 0; p < np; ++p) {
            const uint32_t j = pair_j[p];
            const uint8_t* cell = dec->diff_cells + static_cast<size_t>(valid_c[j]) * spec.ram_cell_stride;
            for (uint32_t l = 0; l < n_up; ++l) {
                orig_up[j][l]  = cell_word(cell, 1u + l);
                orig_mom[j][l] = cell_word(cell, num_val_words + 1u + l);
            }
        }
        if (np == 1u || dec->kt->isa_id == OCELOT_ISA_SCALAR) {
            for (uint32_t p = 0; p < np; ++p) {
                const uint32_t j = pair_j[p];
                gf64_recover_upper_limbs(
                    pair_s1_inv[p], cand_wx0[2u * p], cand_wx0[2u * p + 1u],
                    orig_up[j], orig_mom[j], n_up, cand_upper[2u * p], cand_upper[2u * p + 1u]);
            }
        } else {
            uint64_t wxb_col[24], delta_col[24], mom_col[24], al_col[24];
            for (uint32_t p = 0; p < np; ++p) wxb_col[p] = cand_wx0[2u * p + 1u];
            for (uint32_t l = 0; l < n_up; ++l) {
                for (uint32_t p = 0; p < np; ++p) {
                    const uint32_t j = pair_j[p];
                    delta_col[p] = orig_up[j][l];
                    mom_col[p]   = orig_mom[j][l];
                }
                dec->kt->gf64_mul_batch(wxb_col, delta_col, tmp_vec, np);
                for (uint32_t p = 0; p < np; ++p) tmp_vec[p] ^= mom_col[p];
                dec->kt->gf64_mul_batch(tmp_vec, pair_s1_inv, al_col, np);
                for (uint32_t p = 0; p < np; ++p) {
                    cand_upper[2u * p][l]      = al_col[p];
                    cand_upper[2u * p + 1u][l] = al_col[p] ^ delta_col[p];
                }
            }
        }
    }

    uint8_t cand_raw[48 * 32];
    uint8_t raw_ok[48];
    reconstruct_raw_keys_batch(dec, cand_wx0, cand_upper, 2u * np, cand_raw, raw_ok);

    /* Filter out invalid / duplicate / already-peeled pairs in-place before running 48-key SIMD verification PRF */
    uint64_t cand_hash[48];
    int8_t   cand_sign[48];
    uint32_t batch_epoch = dec->peeled_set.salt_epoch;
    uint32_t np2 = 0u;
    for (uint32_t p = 0; p < np; ++p) {
        if (!raw_ok[2u * p] || !raw_ok[2u * p + 1u]) continue;
        const uint8_t* ra = cand_raw + static_cast<size_t>(2u * p) * kb;
        const uint8_t* rb = cand_raw + static_cast<size_t>(2u * p + 1u) * kb;
        if (memcmp(ra, rb, kb) == 0) continue;
        const uint64_t ha = dec->peeled_set.hash_of(ra);
        const uint64_t hb = dec->peeled_set.hash_of(rb);
        if (dec->peeled_set.contains_with_hash(ra, ha) || dec->peeled_set.contains_with_hash(rb, hb)) continue;
        int8_t sa = 0, sb = 0;
        if (dec->cfg.max_keys > 0u) {
            sa = dec->local_set.contains(ra) ? int8_t(-1) : int8_t(+1);
            sb = dec->local_set.contains(rb) ? int8_t(-1) : int8_t(+1);
            if (static_cast<int32_t>(sa) + static_cast<int32_t>(sb) != valid_cnt[pair_j[p]]) continue;
        }
        cand_hash[2u * np2]      = ha;
        cand_hash[2u * np2 + 1u] = hb;
        cand_sign[2u * np2]      = sa;
        cand_sign[2u * np2 + 1u] = sb;
        if (np2 != p) {
            pair_j[np2] = pair_j[p];
            cand_wx0[2u * np2]      = cand_wx0[2u * p];
            cand_wx0[2u * np2 + 1u] = cand_wx0[2u * p + 1u];
            for (uint32_t l = 0; l < n_up; ++l) {
                cand_upper[2u * np2][l]      = cand_upper[2u * p][l];
                cand_upper[2u * np2 + 1u][l] = cand_upper[2u * p + 1u][l];
            }
            memcpy(cand_raw + static_cast<size_t>(2u * np2) * kb, ra, kb);
            memcpy(cand_raw + static_cast<size_t>(2u * np2 + 1u) * kb, rb, kb);
        }
        ++np2;
    }
    if (np2 == 0u) return OCELOT_OK;

    uint64_t plo[48], phi[48];
    uint32_t t32[48];
    dec->kt->prf_eval_batch(&dec->prf_ctx, cand_raw, 2u * np2, plo, phi, t32, nullptr, nullptr, nullptr, 0);

    /* Filter by O(1) signed tag32 equation BEFORE running GF(2^64) cube + mixed-moment multiplies! */
    uint8_t  tag_slot[24];
    uint32_t tag_p_list[24];
    uint32_t np3 = 0u;
    for (uint32_t p = 0; p < np2; ++p) {
        const uint32_t j = pair_j[p];
        const int32_t cnt = valid_cnt[j];
        const uint32_t ctag = valid_ctag[j];
        const uint32_t ta = t32[2u * p];
        const uint32_t tb = t32[2u * p + 1u];
        bool tok = false;
        if (dec->cfg.max_keys > 0u) {
            const int32_t sa = static_cast<int32_t>(cand_sign[2u * p]);
            const int32_t sb = static_cast<int32_t>(cand_sign[2u * p + 1u]);
            const uint32_t stag_a = (sa > 0) ? ta : (0u - ta);
            const uint32_t stag_b = (sb > 0) ? tb : (0u - tb);
            tok = ((((stag_a + stag_b) ^ ctag) & spec.tag_mask) == 0u);
        } else if (cnt == 2) {
            cand_sign[2u * p] = +1;
            cand_sign[2u * p + 1u] = +1;
            tok = ((((ta + tb) ^ ctag) & spec.tag_mask) == 0u);
        } else if (cnt == -2) {
            cand_sign[2u * p] = -1;
            cand_sign[2u * p + 1u] = -1;
            tok = (((((0u - ta) + (0u - tb)) ^ ctag) & spec.tag_mask) == 0u);
        } else {
            const uint32_t dab = (ta - tb) & spec.tag_mask;
            const uint32_t dba = (tb - ta) & spec.tag_mask;
            if (dab == ctag && dba != ctag) {
                cand_sign[2u * p] = +1;
                cand_sign[2u * p + 1u] = -1;
                tok = true;
            } else if (dba == ctag && dab != ctag) {
                cand_sign[2u * p] = -1;
                cand_sign[2u * p + 1u] = +1;
                tok = true;
            }
        }
        if (tok) {
            tag_slot[p] = static_cast<uint8_t>(np3);
            tag_p_list[np3++] = p;
        } else {
            tag_slot[p] = 0xFFu;
        }
    }

    uint64_t cube_a_col[24];
    uint64_t mom_a_col[3][24];
    if (np3 > 0u) {
        uint64_t wxa_col[24];
        for (uint32_t s = 0; s < np3; ++s) wxa_col[s] = cand_wx0[2u * tag_p_list[s]];
        dec->kt->gf64_cube_batch(wxa_col, cube_a_col, np3);
        for (uint32_t l = 0; l < n_up; ++l) {
            uint64_t upa_col[24];
            for (uint32_t s = 0; s < np3; ++s) upa_col[s] = cand_upper[2u * tag_p_list[s]][l];
            dec->kt->gf64_mul_batch(wxa_col, upa_col, mom_a_col[l], np3);
        }
    }

    auto refresh_remaining_pair_hashes = [&](uint32_t start_pair) noexcept {
        for (uint32_t rem = start_pair; rem < np2; ++rem) {
            cand_hash[2u * rem]      = dec->peeled_set.hash_of(cand_raw + static_cast<size_t>(2u * rem) * kb);
            cand_hash[2u * rem + 1u] = dec->peeled_set.hash_of(cand_raw + static_cast<size_t>(2u * rem + 1u) * kb);
        }
        batch_epoch = dec->peeled_set.salt_epoch;
    };

    for (uint32_t p = 0; p < np2; ++p) {
        const uint32_t j = pair_j[p];
        const uint32_t c = valid_c[j];
        const uint8_t* cell = dec->diff_cells + static_cast<size_t>(c) * spec.ram_cell_stride;

        /* Re-check ALL cell fields (count, tag, s1, s3, upper limbs, mixed moments) are unchanged [P1-04]! */
        bool stale = (cell_effective_count(spec, cell) != valid_cnt[j]) ||
                     (cell_tag32(spec, cell) != valid_ctag[j]) ||
                     (cell_word(cell, 0u) != s1_arr[j]) ||
                     (cell_word(cell, num_val_words) != s3_arr[j]);
        for (uint32_t l = 0; l < n_up && !stale; ++l) {
            if (cell_word(cell, 1u + l) != orig_up[j][l] ||
                cell_word(cell, num_val_words + 1u + l) != orig_mom[j][l]) {
                stale = true;
            }
        }
        if (stale) {
            enqueue_cell_if_candidate(dec, c);
            continue;
        }
        const uint8_t tslot = tag_slot[p];
        if (tslot == 0xFFu) continue;

        const uint64_t wx0_a = cand_wx0[2u * p];
        const uint64_t wx0_b = cand_wx0[2u * p + 1u];
        const uint8_t* raw_a = cand_raw + static_cast<size_t>(2u * p) * kb;
        const uint8_t* raw_b = cand_raw + static_cast<size_t>(2u * p + 1u) * kb;
        if (dec->peeled_set.salt_epoch != batch_epoch) {
            refresh_remaining_pair_hashes(p);
        }
        if (p > 0u && (dec->peeled_set.contains_with_hash(raw_a, cand_hash[2u * p]) ||
                       dec->peeled_set.contains_with_hash(raw_b, cand_hash[2u * p + 1u]))) continue;

        const int32_t cnt = valid_cnt[j];
        const uint32_t ta = t32[2u * p];
        const uint32_t tb = t32[2u * p + 1u];
        const int32_t sign_a = static_cast<int32_t>(cand_sign[2u * p]);
        const int32_t sign_b = static_cast<int32_t>(cand_sign[2u * p + 1u]);

        VisitedWalk walk_a, walk_b;
        if (!walk_and_check_hit(plo[2u * p],      phi[2u * p],      c, dec->cfg.max_cells, dec->sched_id, walk_a)) continue;
        if (!walk_and_check_hit(plo[2u * p + 1u], phi[2u * p + 1u], c, dec->cfg.max_cells, dec->sched_id, walk_b)) continue;

        if (dec->cfg.max_diff < 2u || dec->peeled_set.num_keys > dec->cfg.max_diff - 2u) {
            dec->capacity_exceeded = true;
            return OCELOT_CAPACITY;
        }

        const uint32_t prev_num = dec->peeled_set.num_keys;
        uint32_t idx_a = 0u, idx_b = 0u;
        const ocelot_status_t ins_a = dec->peeled_set.insert_with_hash(raw_a, cand_hash[2u * p], &idx_a);
        if (ins_a != OCELOT_OK) {
            if (ins_a == OCELOT_CAPACITY) dec->capacity_exceeded = true;
            return ins_a;
        }
        if (dec->peeled_set.salt_epoch != batch_epoch) {
            cand_hash[2u * p + 1u] = dec->peeled_set.hash_of(raw_b);
            refresh_remaining_pair_hashes(p + 1u);
        }
        const ocelot_status_t ins_b = dec->peeled_set.insert_with_hash(raw_b, cand_hash[2u * p + 1u], &idx_b);
        if (ins_b != OCELOT_OK) {
            dec->peeled_set.num_keys = prev_num;
            const bool r_ok = dec->peeled_set.reindex_retained();
            if (ins_b == OCELOT_CAPACITY) { dec->capacity_exceeded = true; return OCELOT_CAPACITY; }
            return r_ok ? ins_b : OCELOT_CORRUPT;
        }

        dec->peeled_signs[idx_a] = static_cast<int8_t>(sign_a);
        dec->peeled_signs[idx_b] = static_cast<int8_t>(sign_b);
        if (dec->pair_peels_applied == 0u) {
            dec->first_pair_cell = c;
            dec->first_pair_may_be_phantom = first_pair_could_be_phantom(dec, cnt, prev_num);
        }
        ++dec->pair_peels_applied;

        uint64_t words_a[8] = {}, words_b[8] = {};
        words_a[0] = wx0_a;
        words_b[0] = wx0_b;
        words_a[num_val_words] = cube_a_col[tslot];
        words_b[num_val_words] = cube_a_col[tslot] ^ s3_arr[j];
        for (uint32_t l = 0; l < n_up; ++l) {
            words_a[1u + l] = cand_upper[2u * p][l];
            words_b[1u + l] = cand_upper[2u * p + 1u][l];
            words_a[num_val_words + 1u + l] = mom_a_col[l][tslot];
            words_b[num_val_words + 1u + l] = mom_a_col[l][tslot] ^ orig_mom[j][l];
        }

        scatter_peeled_key_from_walk(dec, words_a, sign_a, phi[2u * p],      ta, walk_a);
        scatter_peeled_key_from_walk(dec, words_b, sign_b, phi[2u * p + 1u], tb, walk_b);
    }

    return OCELOT_OK;
}

static inline void update_decoder_progress(ocelot_stream_decoder_t* dec) noexcept {
    if (dec->peeled_set.num_keys > dec->max_peeled_seen) {
        dec->max_peeled_seen = dec->peeled_set.num_keys;
        dec->frames_since_progress = 0u;
    }
}

/*
 * Rewind up to 32 tail peeled keys [max(target_count, num_keys - 32) .. num_keys) back into diff sketch
 * in 1 pop_budget unit, keeping `diff_sketch + peeled_set == Remote_Rx - Local` exact at every step!
 */
__attribute__((noinline)) static bool rewind_peeled_tail_chunk(
    ocelot_stream_decoder_t* dec,
    uint32_t target_count) noexcept {
    const uint32_t cur_n = dec->peeled_set.num_keys;
    if (cur_n <= target_count) return true;
    const uint32_t chunk = ((cur_n - target_count) > 32u) ? 32u : (cur_n - target_count);
    const uint32_t start = cur_n - chunk;
    const uint32_t kb = dec->cfg.key_bytes;

    uint8_t plus_buf[32 * 32];
    uint8_t minus_buf[32 * 32];
    uint32_t n_plus = 0u;
    uint32_t n_minus = 0u;

    for (uint32_t i = start; i < cur_n; ++i) {
        const uint8_t* kp = dec->peeled_set.key_store + static_cast<size_t>(i) * kb;
        if (dec->peeled_signs[i] > 0) {
            memcpy(plus_buf + static_cast<size_t>(n_plus++) * kb, kp, kb);
        } else {
            memcpy(minus_buf + static_cast<size_t>(n_minus++) * kb, kp, kb);
        }
    }
    if (n_plus > 0u) {
        ocelot_accum_keys_into_sketch(
            &dec->prf_ctx, dec->kt, dec->spec, dec->cfg.flags, dec->sched_id, dec->cfg.max_cells,
            plus_buf, n_plus, +1, dec->diff_cells, dec->diff_vtc_lo, dec->diff_vtc_hi,
            dec->diff_pinsketch_odd, nullptr, 0u, dec->cursor_scratch);
    }
    if (n_minus > 0u) {
        ocelot_accum_keys_into_sketch(
            &dec->prf_ctx, dec->kt, dec->spec, dec->cfg.flags, dec->sched_id, dec->cfg.max_cells,
            minus_buf, n_minus, -1, dec->diff_cells, dec->diff_vtc_lo, dec->diff_vtc_hi,
            dec->diff_pinsketch_odd, nullptr, 0u, dec->cursor_scratch);
    }
    dec->stateful_pinsketch_tried = false;
    dec->stateless_pinsketch_tried = false;
    /* O(chunk) per-key tail erase instead of full-table reindex [Fable N1, R2-P2-01] */
    return dec->peeled_set.pop_back_tail(start, /*reached_final_target=*/(start == target_count));
}

static inline void clear_both_decoder_queues(ocelot_stream_decoder_t* dec) noexcept {
    const size_t bm_bytes = (static_cast<size_t>(dec->cfg.max_cells) + 7u) / 8u;
    memset(dec->in_queue_bitmap, 0, bm_bytes);
    memset(dec->in_pair_bitmap, 0, bm_bytes);
    dec->q_head = 0u;
    dec->q_tail = 0u;
    dec->pq_head = 0u;
    dec->pq_tail = 0u;
}

/*
 * Resumable, `pop_budget`-Bounded Zero-Allocation Conservative Recovery State Machine [C4, P0-01, P1-03, P2-05]:
 *   Phase 1: Unwind peeled keys in <= 32-key chunks, then scan received cells for pure degree-1 singletons.
 *   Phase 2: Drain pure degree-1 singletons; prepare high-to-low PAIR3 scan skipping `recovery_bad_cell` and cell 0.
 *   Phase 3: Scan/drain high-to-low PAIR3 (1 pair per pop, draining unlocked singletons immediately before next pair).
 *   Phase 4: Try cell 0 PAIR3 last (when `recovery_bad_cell != 0`), draining unlocked singletons.
 *   Phase 5: If `recovery_bad_cell != 0` and excluding it did not solve, rewind back to `recovery_pure_singletons`.
 *   Phase 6: Replay high-to-low PAIR3 INCLUDING `recovery_bad_cell` while deferring impure cell 0 (recovers when
 *            `first_pair_cell != 0` was actually valid and cell 0 in the same batch was the phantom pair!).
 *   Phase 7: Finalize recovery: preserve definitive `OCELOT_CORRUPT` [P1-03], or if `rx_cell_count < max_cells`,
 *            rewind speculative pairs to `recovery_pure_singletons` and arm `needs_requeue_on_rx = true` [P0-01]!
 */
__attribute__((noinline)) static ocelot_status_t step_recovery_bounded(
    ocelot_stream_decoder_t* dec,
    uint32_t& pops,
    uint32_t pop_budget) noexcept {
    const size_t bm_bytes = (static_cast<size_t>(dec->cfg.max_cells) + 7u) / 8u;

    auto abort_recovery = [&](ocelot_status_t st) noexcept -> ocelot_status_t {
        dec->recovery_phase = 0u;
        dec->banned_pair_cell = UINT32_MAX;
        if (st == OCELOT_CAPACITY) dec->capacity_exceeded = true;
        return st;
    };

    auto peel_singletons_bounded = [&]() noexcept -> ocelot_status_t {
        while (dec->q_head != dec->q_tail && pops < pop_budget) {
            const uint32_t vtc_start = dec->peeled_set.num_keys;
            uint32_t batch_s[16];
            uint32_t ns = 0u;
            const uint32_t max_s = ((pop_budget - pops) < 16u) ? (pop_budget - pops) : 16u;
            while (dec->q_head != dec->q_tail && ns < max_s) {
                const uint32_t c = dec->peel_queue[dec->q_head];
                dec->q_head = (dec->q_head + 1u) & (dec->q_cap - 1u);
                bitmap_clear(dec->in_queue_bitmap, c);
                batch_s[ns++] = c;
            }
            pops += ns;
            const ocelot_status_t pst = try_peel_singleton_batch(dec, batch_s, ns);
            flush_deferred_vtc_and_pinsketch(dec, vtc_start);
            if (pst != OCELOT_OK) return pst;
        }
        return OCELOT_OK;
    };

    while (dec->recovery_phase != 0u) {
        if (dec->recovery_phase == 1u) {
            while (dec->peeled_set.num_keys > 0u) {
                if (pops >= pop_budget) return OCELOT_MORE_WORK;
                ++pops;
                if (!rewind_peeled_tail_chunk(dec, 0u)) return abort_recovery(OCELOT_CORRUPT);
                if (dec->peeled_set.num_keys == 0u) {
                    clear_both_decoder_queues(dec);
                    dec->pair_peels_applied = 0u;
                    dec->first_pair_cell = UINT32_MAX;
                    dec->first_pair_may_be_phantom = false;
                    dec->banned_pair_cell = UINT32_MAX;
                    dec->recovery_cursor = 0u;
                }
            }
            while (dec->recovery_cursor < dec->max_rx_cell_plus1) {
                if (pops >= pop_budget) return OCELOT_MORE_WORK;
                const uint32_t end_c = ((dec->max_rx_cell_plus1 - dec->recovery_cursor) > 256u)
                                           ? (dec->recovery_cursor + 256u)
                                           : dec->max_rx_cell_plus1;
                for (uint32_t c = dec->recovery_cursor; c < end_c; ++c) {
                    if (!bitmap_get(dec->rx_bitmap, c)) continue;
                    const uint8_t* cell = dec->diff_cells + static_cast<size_t>(c) * dec->spec.ram_cell_stride;
                    const int32_t cnt = cell_effective_count(dec->spec, cell);
                    if ((cnt == 1 || cnt == -1) && !bitmap_get(dec->in_queue_bitmap, c)) {
                        bitmap_set(dec->in_queue_bitmap, c);
                        dec->peel_queue[dec->q_tail] = c;
                        dec->q_tail = (dec->q_tail + 1u) & (dec->q_cap - 1u);
                    }
                }
                dec->recovery_cursor = end_c;
                ++pops;
            }
            dec->recovery_phase = 2u;
        } else if (dec->recovery_phase == 2u) {
            const ocelot_status_t dst = peel_singletons_bounded();
            if (dst != OCELOT_OK) return abort_recovery(dst);
            if (dec->q_head != dec->q_tail) return OCELOT_MORE_WORK;

            dec->recovery_pure_singletons = dec->peeled_set.num_keys;
            const ocelot_status_t vst = try_vtc_and_commit(dec);
            if (vst == OCELOT_OK) return abort_recovery(OCELOT_OK);
            if (dec->last_vtc_commit_mismatch) return abort_recovery(OCELOT_CORRUPT);
            if (vst == OCELOT_CORRUPT) { dec->recovery_saw_corrupt = true; dec->saw_unverified_vanish = true; }

            memset(dec->in_pair_bitmap, 0, bm_bytes);
            dec->pq_head = 0u;
            dec->pq_tail = 0u;
            dec->banned_pair_cell = dec->recovery_bad_cell;
            dec->recovery_cursor = dec->max_rx_cell_plus1;
            dec->recovery_phase = 3u;
        } else if (dec->recovery_phase == 3u) {
            dec->banned_pair_cell = dec->recovery_bad_cell;
            while (dec->recovery_cursor > 1u) {
                if (pops >= pop_budget) return OCELOT_MORE_WORK;
                const uint32_t step_n = ((dec->recovery_cursor - 1u) > 256u) ? 256u : (dec->recovery_cursor - 1u);
                for (uint32_t k = 0u; k < step_n; ++k) {
                    const uint32_t c = dec->recovery_cursor - 1u - k;
                    if (c == dec->recovery_bad_cell || !bitmap_get(dec->rx_bitmap, c)) continue;
                    const uint8_t* cell = dec->diff_cells + static_cast<size_t>(c) * dec->spec.ram_cell_stride;
                    const int32_t cnt = cell_effective_count(dec->spec, cell);
                    if ((cnt == 2 || cnt == -2 || cnt == 0) && cell_word(cell, 0u) != 0ULL &&
                        !bitmap_get(dec->in_pair_bitmap, c)) {
                        bitmap_set(dec->in_pair_bitmap, c);
                        dec->pair_queue[dec->pq_tail] = c;
                        dec->pq_tail = (dec->pq_tail + 1u) & (dec->q_cap - 1u);
                    }
                }
                dec->recovery_cursor -= step_n;
                ++pops;
            }
            bool phase3_spec_cap = false;
            while (dec->q_head != dec->q_tail || dec->pq_head != dec->pq_tail) {
                if (pops >= pop_budget) return OCELOT_MORE_WORK;
                if (dec->q_head != dec->q_tail) {
                    const ocelot_status_t dst = peel_singletons_bounded();
                    if (dst == OCELOT_CAPACITY) {
                        dec->capacity_exceeded = false;
                        dec->recovery_saw_capacity = true;
                        phase3_spec_cap = true;
                        break;
                    }
                    if (dst != OCELOT_OK) return abort_recovery(dst);
                } else {
                    const uint32_t c = dec->pair_queue[dec->pq_head];
                    dec->pq_head = (dec->pq_head + 1u) & (dec->q_cap - 1u);
                    bitmap_clear(dec->in_pair_bitmap, c);
                    ++pops;
                    if (c == 0u || c == dec->recovery_bad_cell) continue;
                    const uint32_t vtc_start = dec->peeled_set.num_keys;
                    const ocelot_status_t pst = try_peel_pair3_batch(dec, &c, 1u);
                    flush_deferred_vtc_and_pinsketch(dec, vtc_start);
                    if (pst == OCELOT_CAPACITY) {
                        dec->capacity_exceeded = false;
                        dec->recovery_saw_capacity = true;
                        phase3_spec_cap = true;
                        break;
                    }
                    if (pst != OCELOT_OK) return abort_recovery(pst);
                }
            }
            dec->banned_pair_cell = UINT32_MAX;
            if (phase3_spec_cap) {
                /* Do not latch speculative overflow [R3-P1-03]: unwind back to pure singletons via Phase 5/7 */
                dec->recovery_phase = (dec->recovery_bad_cell != 0u) ? 5u : 7u;
                continue;
            }
            const ocelot_status_t vst = try_vtc_and_commit(dec);
            if (vst == OCELOT_OK) return abort_recovery(OCELOT_OK);
            if (dec->last_vtc_commit_mismatch) return abort_recovery(OCELOT_CORRUPT);
            if (vst == OCELOT_CORRUPT) {
                if (!is_vanish_tentative_phantom(dec)) {
                    dec->recovery_saw_corrupt = true;
                    dec->saw_unverified_vanish = true;
                } else if (dec->rx_cell_count >= dec->cfg.max_cells) {
                    dec->saw_tentative_vanish = true;
                }
            }

            if (dec->recovery_bad_cell != 0u && bitmap_get(dec->rx_bitmap, 0u)) {
                dec->banned_pair_cell = dec->recovery_bad_cell;
                enqueue_cell_if_candidate(dec, 0u);
                dec->recovery_phase = 4u;
            } else {
                dec->recovery_phase = 7u;
            }
        } else if (dec->recovery_phase == 4u) {
            dec->banned_pair_cell = dec->recovery_bad_cell;
            bool phase4_spec_cap = false;
            while (dec->q_head != dec->q_tail || dec->pq_head != dec->pq_tail) {
                if (pops >= pop_budget) return OCELOT_MORE_WORK;
                if (dec->q_head != dec->q_tail) {
                    const ocelot_status_t dst = peel_singletons_bounded();
                    if (dst == OCELOT_CAPACITY) {
                        dec->capacity_exceeded = false;
                        dec->recovery_saw_capacity = true;
                        phase4_spec_cap = true;
                        break;
                    }
                    if (dst != OCELOT_OK) return abort_recovery(dst);
                } else {
                    const uint32_t c = dec->pair_queue[dec->pq_head];
                    dec->pq_head = (dec->pq_head + 1u) & (dec->q_cap - 1u);
                    bitmap_clear(dec->in_pair_bitmap, c);
                    ++pops;
                    if (c == dec->recovery_bad_cell) continue;
                    const uint32_t vtc_start = dec->peeled_set.num_keys;
                    const ocelot_status_t pst = try_peel_pair3_batch(dec, &c, 1u);
                    flush_deferred_vtc_and_pinsketch(dec, vtc_start);
                    if (pst == OCELOT_CAPACITY) {
                        dec->capacity_exceeded = false;
                        dec->recovery_saw_capacity = true;
                        phase4_spec_cap = true;
                        break;
                    }
                    if (pst != OCELOT_OK) return abort_recovery(pst);
                }
            }
            dec->banned_pair_cell = UINT32_MAX;
            if (phase4_spec_cap) {
                dec->recovery_phase = 5u;
                continue;
            }
            const ocelot_status_t vst = try_vtc_and_commit(dec);
            if (vst == OCELOT_OK) return abort_recovery(OCELOT_OK);
            if (dec->last_vtc_commit_mismatch) return abort_recovery(OCELOT_CORRUPT);
            if (vst == OCELOT_CORRUPT) {
                if (!is_vanish_tentative_phantom(dec)) {
                    dec->recovery_saw_corrupt = true;
                    dec->saw_unverified_vanish = true;
                } else if (dec->rx_cell_count >= dec->cfg.max_cells) {
                    dec->saw_tentative_vanish = true;
                }
            }

            dec->recovery_phase = 5u;
        } else if (dec->recovery_phase == 5u) {
            while (dec->peeled_set.num_keys > dec->recovery_pure_singletons) {
                if (pops >= pop_budget) return OCELOT_MORE_WORK;
                ++pops;
                if (!rewind_peeled_tail_chunk(dec, dec->recovery_pure_singletons)) return abort_recovery(OCELOT_CORRUPT);
            }
            clear_both_decoder_queues(dec);
            dec->pair_peels_applied = 0u;
            dec->first_pair_cell = UINT32_MAX;
            dec->first_pair_may_be_phantom = false;
            dec->banned_pair_cell = 0u; /* Allow `recovery_bad_cell != 0` while deferring impure cell 0! */
            dec->recovery_cursor = dec->max_rx_cell_plus1;
            dec->recovery_phase = 6u;
        } else if (dec->recovery_phase == 6u) {
            dec->banned_pair_cell = 0u;
            while (dec->recovery_cursor > 1u) {
                if (pops >= pop_budget) return OCELOT_MORE_WORK;
                const uint32_t step_n = ((dec->recovery_cursor - 1u) > 256u) ? 256u : (dec->recovery_cursor - 1u);
                for (uint32_t k = 0u; k < step_n; ++k) {
                    const uint32_t c = dec->recovery_cursor - 1u - k;
                    if (!bitmap_get(dec->rx_bitmap, c)) continue;
                    const uint8_t* cell = dec->diff_cells + static_cast<size_t>(c) * dec->spec.ram_cell_stride;
                    const int32_t cnt = cell_effective_count(dec->spec, cell);
                    if ((cnt == 2 || cnt == -2 || cnt == 0) && cell_word(cell, 0u) != 0ULL &&
                        !bitmap_get(dec->in_pair_bitmap, c)) {
                        bitmap_set(dec->in_pair_bitmap, c);
                        dec->pair_queue[dec->pq_tail] = c;
                        dec->pq_tail = (dec->pq_tail + 1u) & (dec->q_cap - 1u);
                    }
                }
                dec->recovery_cursor -= step_n;
                ++pops;
            }
            bool phase6_spec_cap = false;
            while (dec->q_head != dec->q_tail || dec->pq_head != dec->pq_tail) {
                if (pops >= pop_budget) return OCELOT_MORE_WORK;
                if (dec->q_head != dec->q_tail) {
                    const ocelot_status_t dst = peel_singletons_bounded();
                    if (dst == OCELOT_CAPACITY) {
                        dec->capacity_exceeded = false;
                        dec->recovery_saw_capacity = true;
                        phase6_spec_cap = true;
                        break;
                    }
                    if (dst != OCELOT_OK) return abort_recovery(dst);
                } else {
                    const uint32_t c = dec->pair_queue[dec->pq_head];
                    dec->pq_head = (dec->pq_head + 1u) & (dec->q_cap - 1u);
                    bitmap_clear(dec->in_pair_bitmap, c);
                    ++pops;
                    if (c == 0u) continue;
                    const uint32_t vtc_start = dec->peeled_set.num_keys;
                    const ocelot_status_t pst = try_peel_pair3_batch(dec, &c, 1u);
                    flush_deferred_vtc_and_pinsketch(dec, vtc_start);
                    if (pst == OCELOT_CAPACITY) {
                        dec->capacity_exceeded = false;
                        dec->recovery_saw_capacity = true;
                        phase6_spec_cap = true;
                        break;
                    }
                    if (pst != OCELOT_OK) return abort_recovery(pst);
                }
            }
            dec->banned_pair_cell = UINT32_MAX;
            if (phase6_spec_cap) {
                dec->recovery_phase = 7u;
                continue;
            }
            const ocelot_status_t vst = try_vtc_and_commit(dec);
            if (vst == OCELOT_OK) return abort_recovery(OCELOT_OK);
            if (dec->last_vtc_commit_mismatch) return abort_recovery(OCELOT_CORRUPT);
            if (vst == OCELOT_CORRUPT) {
                if (!is_vanish_tentative_phantom(dec)) {
                    dec->recovery_saw_corrupt = true;
                    dec->saw_unverified_vanish = true;
                } else if (dec->rx_cell_count >= dec->cfg.max_cells) {
                    dec->saw_tentative_vanish = true;
                }
            }

            dec->recovery_phase = 7u;
        } else {
            /* Phase 7: Restore pure-singleton checkpoint & finalize unresolved conservative recovery [P0-01, R2-P1-03, R3-P1-03] */
            dec->banned_pair_cell = UINT32_MAX;
            while (dec->peeled_set.num_keys > dec->recovery_pure_singletons) {
                if (pops >= pop_budget) return OCELOT_MORE_WORK;
                ++pops;
                if (!rewind_peeled_tail_chunk(dec, dec->recovery_pure_singletons)) return abort_recovery(OCELOT_CORRUPT);
            }
            clear_both_decoder_queues(dec);
            dec->pair_peels_applied = 0u;
            dec->first_pair_cell = UINT32_MAX;
            dec->first_pair_may_be_phantom = false;
            if (dec->rx_cell_count < dec->cfg.max_cells) {
                dec->needs_requeue_on_rx = true;
            }
            dec->recovery_phase = 0u;
            /* Never promote speculative phantom overflow (`recovery_saw_capacity`) to sticky `capacity_exceeded`
             * at full receipt [R4-P1-02]; Phase 2 already latches proven pure-singleton overflow, and full
             * receipt with unresolved PAIR3 candidates reports terminal EXHAUSTED / STALLED in `step_peel`! */
            if (dec->recovery_saw_corrupt ||
                dec->saw_unverified_vanish ||
                (dec->recovery_pre_corrupt && dec->rx_cell_count >= dec->cfg.max_cells)) {
                dec->saw_unverified_vanish = true;
                return abort_recovery(OCELOT_CORRUPT);
            }
            return OCELOT_NEED_MORE;
        }
    }
    return OCELOT_NEED_MORE;
}

static bool layout_decoder_arena(
    const InternalStreamConfig* cfg,
    const ProfileSpec& spec,
    ArenaSlicer& slicer,
    ocelot_stream_decoder_t*& out_dec) noexcept {
    out_dec = static_cast<ocelot_stream_decoder_t*>(slicer.alloc(1u, sizeof(ocelot_stream_decoder_t)));
    uint8_t* diff_cells = static_cast<uint8_t*>(slicer.alloc(cfg->max_cells, spec.ram_cell_stride));
    const size_t bm_bytes = (static_cast<size_t>(cfg->max_cells) + 7u) / 8u;
    uint8_t* rx_bm = static_cast<uint8_t*>(slicer.alloc(bm_bytes, 1u));
    uint8_t* inq_bm = static_cast<uint8_t*>(slicer.alloc(bm_bytes, 1u));
    uint8_t* inp_bm = static_cast<uint8_t*>(slicer.alloc(bm_bytes, 1u));

    const uint32_t q_cap = next_pow2_u32(cfg->max_cells + 1u);
    if (q_cap == 0u) {
        slicer.overflow = true;
        return false;
    }
    uint32_t* pqueue = static_cast<uint32_t*>(slicer.alloc(q_cap, sizeof(uint32_t)));
    uint32_t* prqueue = static_cast<uint32_t*>(slicer.alloc(q_cap, sizeof(uint32_t)));
    SlabCursor* cursors = static_cast<SlabCursor*>(slicer.alloc(64u, sizeof(SlabCursor)));

    const size_t loc_ht_cap = ht_capacity_for(cfg->max_keys);
    if (cfg->max_keys > 0u && loc_ht_cap == 0u) {
        slicer.overflow = true;
        return false;
    }
    uint8_t* loc_kstore = (cfg->max_keys > 0u)
                              ? static_cast<uint8_t*>(slicer.alloc(cfg->max_keys, cfg->key_bytes))
                              : nullptr;
    int32_t* loc_slots = (loc_ht_cap > 0u)
                             ? static_cast<int32_t*>(slicer.alloc(loc_ht_cap, sizeof(int32_t)))
                             : nullptr;

    const uint32_t peel_cap = (cfg->max_diff > 0u) ? cfg->max_diff : 1u;
    const size_t peel_ht_cap = ht_capacity_for(peel_cap);
    if (peel_ht_cap == 0u) {
        slicer.overflow = true;
        return false;
    }
    uint8_t* peel_kstore = static_cast<uint8_t*>(slicer.alloc(peel_cap, cfg->key_bytes));
    int32_t* peel_slots = static_cast<int32_t*>(slicer.alloc(peel_ht_cap, sizeof(int32_t)));
    int8_t* peel_signs = static_cast<int8_t*>(slicer.alloc(peel_cap, sizeof(int8_t)));
    uint8_t* fin_rem = static_cast<uint8_t*>(slicer.alloc(peel_cap, cfg->key_bytes));
    uint8_t* fin_loc = static_cast<uint8_t*>(slicer.alloc(peel_cap, cfg->key_bytes));

    if (slicer.overflow) return false;
    if (out_dec) {
        out_dec->diff_cells = diff_cells;
        out_dec->rx_bitmap = rx_bm;
        out_dec->in_queue_bitmap = inq_bm;
        out_dec->in_pair_bitmap = inp_bm;
        out_dec->peel_queue = pqueue;
        out_dec->pair_queue = prqueue;
        out_dec->q_cap = q_cap;
        out_dec->cursor_scratch = cursors;

        out_dec->local_set.key_store = loc_kstore;
        out_dec->local_set.slots = loc_slots;
        out_dec->local_set.max_keys = cfg->max_keys;
        out_dec->local_set.key_bytes = cfg->key_bytes;
        out_dec->local_set.slot_mask = (loc_ht_cap > 0u) ? (loc_ht_cap - 1u) : 0u;
        out_dec->local_set.reset_metadata_zero(); /* [R2-P1-01] initialize salt_epoch = 0 before first bump */

        out_dec->peeled_set.key_store = peel_kstore;
        out_dec->peeled_set.slots = peel_slots;
        out_dec->peeled_set.max_keys = cfg->max_diff;
        out_dec->peeled_set.key_bytes = cfg->key_bytes;
        out_dec->peeled_set.slot_mask = peel_ht_cap - 1u;
        out_dec->peeled_set.reset_metadata_zero(); /* [R2-P1-01] initialize salt_epoch = 0 before first bump */
        out_dec->peeled_signs = peel_signs;

        out_dec->final_only_remote = fin_rem;
        out_dec->final_only_local = fin_loc;
    }
    return true;
}

static void zero_decoder_session_state(ocelot_stream_decoder_t* dec) noexcept {
    dec->diff_vtc_lo = 0ULL;
    dec->diff_vtc_hi = 0ULL;
    memset(dec->diff_pinsketch_odd, 0, sizeof(dec->diff_pinsketch_odd));
    memset(dec->local_commit, 0, sizeof(dec->local_commit));
    memset(dec->diff_cells, 0, static_cast<size_t>(dec->cfg.max_cells) * dec->spec.ram_cell_stride);
    const size_t bm_bytes = (static_cast<size_t>(dec->cfg.max_cells) + 7u) / 8u;
    memset(dec->rx_bitmap, 0, bm_bytes);
    memset(dec->in_queue_bitmap, 0, bm_bytes);
    memset(dec->in_pair_bitmap, 0, bm_bytes);
    dec->q_head = 0u;
    dec->q_tail = 0u;
    dec->pq_head = 0u;
    dec->pq_tail = 0u;
    dec->rx_cell_count = 0u;
    dec->max_rx_cell_plus1 = 0u;
    dec->peeled_set.clear();
    dec->final_remote_count = 0u;
    dec->final_local_count = 0u;
    dec->pair_peels_applied = 0u;
    dec->first_pair_cell = UINT32_MAX;
                    dec->first_pair_may_be_phantom = false;
    dec->banned_pair_cell = UINT32_MAX;
    dec->last_undo_rx_cells = 0u;
    dec->max_peeled_seen = 0u;
    dec->frames_since_progress = 0u;
    dec->recovery_bad_cell = UINT32_MAX;
    dec->recovery_pure_singletons = 0u;
    dec->recovery_cursor = 0u;
    dec->recovery_phase = 0u;
    dec->recovery_pre_corrupt = false;
    dec->recovery_saw_corrupt = false;
    dec->recovery_saw_capacity = false;
    dec->needs_requeue_on_rx = false;
    dec->last_vtc_commit_mismatch = false;
    dec->saw_unverified_vanish = false;
    dec->saw_tentative_vanish = false;
    dec->gate_threshold_x100 = dec->cfg.peel_gate_x100;
    dec->gate_awake = (dec->cfg.peel_gate_x100 == 0u);
    dec->stateful_pinsketch_tried = false;
    dec->stateless_pinsketch_tried = false;
    dec->gate_adj_cursor = 65u;
    dec->anchor_remote_vtc_lo = 0ULL;
    dec->anchor_remote_vtc_hi = 0ULL;
    dec->gate_adj_energy_lo = 0ULL;
    dec->gate_adj_energy_hi = 0ULL;
    dec->anchor_received = false;
    dec->peel_started = false;
    dec->reconciled = false;
    dec->capacity_exceeded = false;
}

} // namespace
} // namespace ocelot


static ocelot_status_t stream_decoder_step_peel_gated_impl(
    ocelot_stream_decoder_t *decoder, uint32_t pop_budget, uint32_t force_final_peel) noexcept;
static ocelot_status_t stream_decoder_ingest_local_batch_serial(
    ocelot_stream_decoder_t *decoder, const void *keys, size_t key_count) noexcept;
static ocelot_status_t stream_decoder_ingest_local_batch_mt_impl(
    ocelot_stream_decoder_t *decoder,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *mt_scratch,
    size_t mt_scratch_bytes) noexcept;
static ocelot_status_t stream_decoder_reaccum_retained_mt(
    ocelot_stream_decoder_t *decoder,
    size_t n_ret,
    uint32_t eff_threads,
    bool &ran_mt) noexcept;

namespace ocelot {

static constexpr size_t kMtStatefulStageBytes = 57344u;

ocelot_status_t stream_compute_decoder_sizes(
    const InternalStreamConfig& icfg,
    const ProfileSpec& spec,
    uint32_t max_threads,
    size_t& ws_out,
    size_t& sc_out) noexcept
{
    if (max_threads == 0u || max_threads > OCELOT_SYNC_MAX_THREADS) return OCELOT_INVALID_SIZE;
    ArenaSlicer slicer{};
    slicer.init_sizing();
    ocelot_stream_decoder_t* dummy = nullptr;
    if (!layout_decoder_arena(&icfg, spec, slicer, dummy) || !slicer.finish_bytes(ws_out)) {
        return OCELOT_INVALID_SIZE;
    }
    if (max_threads <= 1u) {
        sc_out = 0u;
        return OCELOT_OK;
    }
    const size_t aux_workers = static_cast<size_t>(max_threads - 1u);
    ArenaSlicer s1{};
    s1.init_sizing();
    (void)s1.alloc(1u, sizeof(MtWorkerSlice));
    (void)s1.alloc(icfg.max_cells, spec.ram_cell_stride);
    (void)s1.alloc(64u, sizeof(SlabCursor));
    size_t unit_bytes = 0u;
    if (!s1.finish_bytes(unit_bytes)) return OCELOT_INVALID_SIZE;
    if (unit_bytes > 0u && aux_workers > (SIZE_MAX / unit_bytes)) return OCELOT_INVALID_SIZE;
    size_t total_sc = unit_bytes * aux_workers;
    if (icfg.max_keys != 0u) {
        if (total_sc > SIZE_MAX - kMtStatefulStageBytes) return OCELOT_INVALID_SIZE;
        total_sc += kMtStatefulStageBytes;
    }
    sc_out = total_sc;
    return OCELOT_OK;
}

static ocelot_status_t validate_and_copy_dec_exec(
    const ocelot_exec_t* exec,
    size_t req_scratch_for_exec,
    const void* arena_base,
    size_t arena_bytes,
    ocelot_exec_t& out_exec) noexcept
{
    memset(&out_exec, 0, sizeof(out_exec));
    if (!exec || exec->num_threads <= 1u) {
        out_exec.num_threads = 1u;
        return OCELOT_OK;
    }
    if (exec->num_threads > OCELOT_SYNC_MAX_THREADS) return OCELOT_INVALID_SIZE;
    if (!exec->thread_fn || !exec->scratch) return OCELOT_INVALID_INPUT;
    if ((reinterpret_cast<uintptr_t>(exec->scratch) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) != 0u) {
        return OCELOT_UNALIGNED_ARENA;
    }
    if (exec->scratch_bytes < req_scratch_for_exec) return OCELOT_BUFFER_TOO_SMALL;
    if (spans_overlap(exec->scratch, req_scratch_for_exec, arena_base, arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    out_exec = *exec;
    return OCELOT_OK;
}

} // namespace ocelot

extern "C" {

ocelot_status_t ocelot_stream_decoder_init(
    const ocelot_stream_config_t *config,
    void *arena,
    size_t arena_bytes,
    const ocelot_exec_t *exec,
    ocelot_stream_decoder_t **decoder_out)
{
    if (!config || !arena || !decoder_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), decoder_out, sizeof(*decoder_out)) ||
        ocelot::spans_overlap(arena, arena_bytes, decoder_out, sizeof(*decoder_out)) ||
        (exec && ocelot::spans_overlap(exec, sizeof(*exec), decoder_out, sizeof(*decoder_out)))) {
        return OCELOT_INVALID_INPUT;
    }
    if ((reinterpret_cast<uintptr_t>(arena) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) != 0u) {
        *decoder_out = nullptr;
        return OCELOT_UNALIGNED_ARENA;
    }

    ocelot::InternalStreamConfig icfg{};
    ocelot::ProfileSpec spec{};
    const ocelot::OcelotKernelTable* kt = nullptr;
    const ocelot_status_t st = ocelot::resolve_public_stream_config(config, icfg, &spec, &kt);
    if (st != OCELOT_OK) {
        *decoder_out = nullptr;
        return st;
    }

    const uint32_t req_nt = (exec && exec->num_threads > 1u) ? exec->num_threads : 1u;
    size_t need = 0u, req_sc = 0u;
    const ocelot_status_t sz_st = ocelot::stream_compute_decoder_sizes(icfg, spec, req_nt, need, req_sc);
    if (sz_st != OCELOT_OK) {
        *decoder_out = nullptr;
        return sz_st;
    }
    if (arena_bytes < need) {
        *decoder_out = nullptr;
        return OCELOT_BUFFER_TOO_SMALL;
    }
    if (ocelot::spans_overlap(arena, need, config, sizeof(*config)) ||
        (exec && ocelot::spans_overlap(arena, need, exec, sizeof(*exec))) ||
        (config->exporter_32 && ocelot::spans_overlap(arena, need, config->exporter_32, 32u)) ||
        (config->remote_commitment_32 && ocelot::spans_overlap(arena, need, config->remote_commitment_32, 32u))) {
        *decoder_out = nullptr;
        return OCELOT_INVALID_INPUT;
    }

    ocelot_exec_t valid_exec{};
    const ocelot_status_t est = ocelot::validate_and_copy_dec_exec(exec, req_sc, arena, need, valid_exec);
    if (est != OCELOT_OK) {
        *decoder_out = nullptr;
        return est;
    }
    *decoder_out = nullptr;

    ocelot::OcelotPrfCtx tmp_prf{};
    ocelot::ocelot_prf_ctx_init(
        &tmp_prf,
        icfg.session_id,
        icfg.channel_exporter,
        icfg.exporter_bytes,
        (icfg.flags & ocelot::kStreamWireFlagPrfAes128Mmo) ? 1u : 0u,
        icfg.key_bytes);
    uint64_t loc_k0 = 0ULL, loc_k1 = 0ULL, peel_k0 = 0ULL, peel_k1 = 0ULL;
    if (!ocelot::ocelot_next_local_hash_salt(loc_k0, loc_k1, &tmp_prf) ||
        !ocelot::ocelot_next_local_hash_salt(peel_k0, peel_k1, &tmp_prf)) {
        return OCELOT_BAD_STATE;
    }

    const ocelot_stream_config_t pub_copy = *config;
    ocelot::ArenaSlicer slicer{};
    slicer.init_arena(arena, arena_bytes);
    ocelot_stream_decoder_t* dec = nullptr;
    if (!ocelot::layout_decoder_arena(&icfg, spec, slicer, dec) || !dec) {
        return OCELOT_BUFFER_TOO_SMALL;
    }

    dec->cfg                   = icfg;
    dec->pub_cfg               = pub_copy;
    dec->pub_cfg.exporter_32   = (icfg.exporter_bytes == 32u) ? dec->cfg.channel_exporter : nullptr;
    dec->pub_cfg.remote_commitment_32 = (icfg.commitment_bytes == 32u) ? dec->cfg.remote_commitment : nullptr;
    dec->bound_exec            = valid_exec;
    memset(&dec->owned_alloc, 0, sizeof(dec->owned_alloc));
    dec->owns_arena            = false;
    dec->prf_ctx               = tmp_prf;
    dec->kt                    = kt;
    dec->spec                  = spec;
    dec->init_max_cells        = icfg.max_cells;
    dec->init_max_diff         = icfg.max_diff;
    dec->init_arena_bytes      = need;
    dec->init_cell_arena_bytes = static_cast<size_t>(icfg.max_cells) * spec.ram_cell_stride;
    dec->sched_id              = ocelot::ocelot_resolve_schedule(
        static_cast<ocelot::ocelot_stream_profile_t>(icfg.profile), icfg.flags);

    dec->local_set.apply_salt(loc_k0, loc_k1);
    dec->peeled_set.apply_salt(peel_k0, peel_k1);
    dec->local_set.clear();
    dec->local_keys_ingested = 0ULL;
    ocelot::zero_decoder_session_state(dec);
    *decoder_out = dec;
    return OCELOT_OK;
}

ocelot_status_t ocelot_stream_decoder_create(
    const ocelot_stream_config_t *config,
    const ocelot_allocator_t *alloc,
    const ocelot_exec_t *exec,
    ocelot_stream_decoder_t **decoder_out)
{
    if (!config || !alloc || !alloc->alloc || !alloc->free || !decoder_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), decoder_out, sizeof(*decoder_out)) ||
        ocelot::spans_overlap(alloc, sizeof(*alloc), decoder_out, sizeof(*decoder_out)) ||
        (exec && ocelot::spans_overlap(exec, sizeof(*exec), decoder_out, sizeof(*decoder_out)))) {
        return OCELOT_INVALID_INPUT;
    }

    ocelot_stream_plan_t plan{};
    const uint32_t req_nt = (exec && exec->num_threads > 1u) ? exec->num_threads : 1u;
    const ocelot_status_t pst = ocelot_stream_plan(config, req_nt, &plan);
    if (pst != OCELOT_OK) {
        *decoder_out = nullptr;
        return pst;
    }
    const ocelot_allocator_t alloc_copy = *alloc;
    void* mem = (alloc_copy.alloc)(alloc_copy.ctx, plan.decoder_workspace_bytes, OCELOT_WORKSPACE_ALIGNMENT);
    if (!mem) {
        *decoder_out = nullptr;
        return OCELOT_CAPACITY;
    }
    ocelot_stream_decoder_t* dec = nullptr;
    const ocelot_status_t ist = ocelot_stream_decoder_init(
        config, mem, plan.decoder_workspace_bytes, exec, &dec);
    if (ist != OCELOT_OK) {
        (alloc_copy.free)(alloc_copy.ctx, mem);
        *decoder_out = nullptr;
        return ist;
    }
    dec->owned_alloc = alloc_copy;
    dec->owns_arena  = true;
    *decoder_out     = dec;
    return OCELOT_OK;
}

void ocelot_stream_decoder_destroy(ocelot_stream_decoder_t *decoder) {
    if (!decoder || !decoder->owns_arena) return;
    const ocelot_allocator_t alloc_copy = decoder->owned_alloc;
    decoder->owns_arena = false;
    if (alloc_copy.free) {
        (alloc_copy.free)(alloc_copy.ctx, decoder);
    }
}

ocelot_status_t ocelot_stream_decoder_reset(
    ocelot_stream_decoder_t *decoder,
    const ocelot_stream_config_t *config,
    const ocelot_exec_t *exec,
    uint32_t keep_keys)
{
    if (!decoder || keep_keys > 1u) return OCELOT_INVALID_INPUT;
    if (keep_keys != 0u && decoder->cfg.max_keys == 0u) return OCELOT_INVALID_INPUT;
    if (config && config != &decoder->pub_cfg &&
        (ocelot::spans_overlap(config, sizeof(*config), decoder, decoder->init_arena_bytes) ||
         (config->exporter_32 && ocelot::spans_overlap(config->exporter_32, 32u, decoder, decoder->init_arena_bytes)) ||
         (config->remote_commitment_32 && ocelot::spans_overlap(config->remote_commitment_32, 32u, decoder, decoder->init_arena_bytes)))) {
        return OCELOT_INVALID_INPUT;
    }
    if (exec && ocelot::spans_overlap(exec, sizeof(*exec), decoder, decoder->init_arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }

    const ocelot_stream_config_t pub_src = config ? *config : decoder->pub_cfg;
    ocelot::InternalStreamConfig new_cfg{};
    ocelot::ProfileSpec new_spec{};
    const ocelot::OcelotKernelTable* new_kt = nullptr;
    const ocelot_status_t st = ocelot::resolve_public_stream_config(&pub_src, new_cfg, &new_spec, &new_kt);
    if (st != OCELOT_OK) return st;

    if (new_cfg.max_keys != decoder->cfg.max_keys ||
        new_cfg.key_bytes != decoder->cfg.key_bytes ||
        new_cfg.max_diff > decoder->init_max_diff ||
        new_cfg.max_cells > decoder->init_max_cells ||
        static_cast<size_t>(new_cfg.max_cells) * new_spec.ram_cell_stride > decoder->init_cell_arena_bytes) {
        return OCELOT_INVALID_SIZE;
    }

    const uint32_t req_nt = (exec && exec->num_threads > 1u) ? exec->num_threads : 1u;
    size_t dummy_ws = 0u, req_sc = 0u;
    const ocelot_status_t sz_st = ocelot::stream_compute_decoder_sizes(new_cfg, new_spec, req_nt, dummy_ws, req_sc);
    if (sz_st != OCELOT_OK) return sz_st;

    ocelot_exec_t valid_exec{};
    const ocelot_status_t est = ocelot::validate_and_copy_dec_exec(
        exec, req_sc, decoder, decoder->init_arena_bytes, valid_exec);
    if (est != OCELOT_OK) return est;

    ocelot::OcelotPrfCtx new_prf{};
    ocelot::ocelot_prf_ctx_init(
        &new_prf,
        new_cfg.session_id,
        new_cfg.channel_exporter,
        new_cfg.exporter_bytes,
        (new_cfg.flags & ocelot::kStreamWireFlagPrfAes128Mmo) ? 1u : 0u,
        new_cfg.key_bytes);
    uint64_t new_loc_k0 = 0ULL, new_loc_k1 = 0ULL, new_peel_k0 = 0ULL, new_peel_k1 = 0ULL;
    if (!ocelot::ocelot_next_local_hash_salt(new_peel_k0, new_peel_k1, &new_prf)) {
        return OCELOT_BAD_STATE;
    }
    if (keep_keys == 0u) {
        if (!ocelot::ocelot_next_local_hash_salt(new_loc_k0, new_loc_k1, &new_prf)) {
            return OCELOT_BAD_STATE;
        }
    } else if (decoder->local_set.tombstones > 0u) {
        if (!decoder->local_set.reindex_retained()) {
            return OCELOT_CORRUPT;
        }
    }

    const ocelot::InternalStreamConfig prev_cfg = decoder->cfg;
    const ocelot_stream_config_t prev_pub_cfg = decoder->pub_cfg;
    const ocelot_exec_t prev_exec = decoder->bound_exec;
    const ocelot::OcelotPrfCtx prev_prf = decoder->prf_ctx;
    const ocelot::OcelotKernelTable* const prev_kt = decoder->kt;
    const ocelot::ProfileSpec prev_spec = decoder->spec;
    const uint32_t prev_sched = decoder->sched_id;

    decoder->cfg      = new_cfg;
    decoder->pub_cfg  = pub_src;
    decoder->pub_cfg.exporter_32 = (new_cfg.exporter_bytes == 32u) ? decoder->cfg.channel_exporter : nullptr;
    decoder->pub_cfg.remote_commitment_32 = (new_cfg.commitment_bytes == 32u) ? decoder->cfg.remote_commitment : nullptr;
    decoder->bound_exec = valid_exec;
    decoder->prf_ctx  = new_prf;
    decoder->kt       = new_kt;
    decoder->spec     = new_spec;
    decoder->peeled_set.max_keys = new_cfg.max_diff;
    decoder->sched_id = ocelot::ocelot_resolve_schedule(
        static_cast<ocelot::ocelot_stream_profile_t>(new_cfg.profile), new_cfg.flags);

    decoder->peeled_set.apply_salt(new_peel_k0, new_peel_k1);
    ocelot::zero_decoder_session_state(decoder);
    if (keep_keys == 0u) {
        decoder->local_set.apply_salt(new_loc_k0, new_loc_k1);
        decoder->local_set.clear();
        decoder->local_keys_ingested = 0ULL;
        return OCELOT_OK;
    }
    decoder->local_keys_ingested = decoder->local_set.num_keys;
    if (decoder->local_set.num_keys > 0u) {
        const size_t n_ret = decoder->local_set.num_keys;
        uint32_t eff_threads = decoder->bound_exec.num_threads;
        if (static_cast<size_t>(eff_threads) > n_ret) eff_threads = static_cast<uint32_t>(n_ret);
        bool ran_mt = false;
        if (eff_threads > 1u && decoder->bound_exec.thread_fn && decoder->bound_exec.scratch) {
            const ocelot_status_t mst = stream_decoder_reaccum_retained_mt(decoder, n_ret, eff_threads, ran_mt);
            if (mst != OCELOT_OK) {
                decoder->cfg = prev_cfg;
                decoder->pub_cfg = prev_pub_cfg;
                decoder->pub_cfg.exporter_32 = (prev_cfg.exporter_bytes == 32u) ? decoder->cfg.channel_exporter : nullptr;
                decoder->pub_cfg.remote_commitment_32 = (prev_cfg.commitment_bytes == 32u) ? decoder->cfg.remote_commitment : nullptr;
                decoder->bound_exec = prev_exec;
                decoder->prf_ctx = prev_prf;
                decoder->kt = prev_kt;
                decoder->spec = prev_spec;
                decoder->peeled_set.max_keys = prev_cfg.max_diff;
                decoder->sched_id = prev_sched;
                ocelot::zero_decoder_session_state(decoder);
                ocelot::ocelot_accum_keys_into_sketch(
                    &decoder->prf_ctx, decoder->kt, decoder->spec, decoder->cfg.flags, decoder->sched_id,
                    decoder->cfg.max_cells, decoder->local_set.key_store, decoder->local_set.num_keys, -1,
                    decoder->diff_cells, decoder->diff_vtc_lo, decoder->diff_vtc_hi, decoder->diff_pinsketch_odd,
                    nullptr, 0u, decoder->cursor_scratch);
                if (decoder->cfg.commitment_bytes == 32u) {
                    ocelot::ocelot_commitment_accum_batch(
                        decoder->local_set.key_store, decoder->local_set.num_keys, decoder->cfg.key_bytes, +1, decoder->local_commit);
                }
                return mst;
            }
        }
        if (!ran_mt) {
            ocelot::ocelot_accum_keys_into_sketch(
                &decoder->prf_ctx,
                decoder->kt,
                decoder->spec,
                decoder->cfg.flags,
                decoder->sched_id,
                decoder->cfg.max_cells,
                decoder->local_set.key_store,
                decoder->local_set.num_keys,
                -1,
                decoder->diff_cells,
                decoder->diff_vtc_lo,
                decoder->diff_vtc_hi,
                decoder->diff_pinsketch_odd,
                nullptr,
                0u,
                decoder->cursor_scratch);
            if (decoder->cfg.commitment_bytes == 32u) {
                ocelot::ocelot_commitment_accum_batch(
                    decoder->local_set.key_store,
                    decoder->local_set.num_keys,
                    decoder->cfg.key_bytes,
                    +1,
                    decoder->local_commit);
            }
        }
    }
    return OCELOT_OK;
}

ocelot_status_t ocelot_stream_decoder_ingest_local_batch(
    ocelot_stream_decoder_t *decoder,
    const void *keys,
    size_t key_count)
{
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (decoder->bound_exec.num_threads > 1u && decoder->bound_exec.thread_fn != nullptr) {
        return stream_decoder_ingest_local_batch_mt_impl(
            decoder,
            keys,
            key_count,
            decoder->bound_exec.num_threads,
            decoder->bound_exec.thread_fn,
            decoder->bound_exec.pool_ctx,
            decoder->bound_exec.scratch,
            decoder->bound_exec.scratch_bytes);
    }
    return stream_decoder_ingest_local_batch_serial(decoder, keys, key_count);
}

static inline bool bitmap_any_set_range(
    const uint8_t* bm,
    uint32_t beg,
    uint32_t end) noexcept
{
    uint32_t b = beg >> 3u;
    const uint32_t last_b = (end - 1u) >> 3u;
    if (b == last_b) {
        const uint32_t mask = ((1u << (end - beg)) - 1u) << (beg & 7u);
        return (bm[b] & static_cast<uint8_t>(mask)) != 0u;
    }
    if ((beg & 7u) != 0u) {
        if ((bm[b] & static_cast<uint8_t>(0xFFu << (beg & 7u))) != 0u) return true;
        ++b;
    }
    const uint32_t b_end = end >> 3u;
    uint64_t acc = 0ULL;
    while (b + 8u <= b_end) {
        uint64_t w = 0ULL;
        memcpy(&w, bm + b, 8u);
        acc |= w;
        b += 8u;
    }
    while (b < b_end) {
        acc |= bm[b++];
    }
    if (acc != 0ULL) return true;
    if ((end & 7u) != 0u) {
        const uint8_t tm = static_cast<uint8_t>((1u << (end & 7u)) - 1u);
        if ((bm[b_end] & tm) != 0u) return true;
    }
    return false;
}

static inline void bitmap_set_range(
    uint8_t* bm,
    uint32_t beg,
    uint32_t end) noexcept
{
    uint32_t b = beg >> 3u;
    const uint32_t last_b = (end - 1u) >> 3u;
    if (b == last_b) {
        const uint32_t mask = ((1u << (end - beg)) - 1u) << (beg & 7u);
        bm[b] |= static_cast<uint8_t>(mask);
        return;
    }
    if ((beg & 7u) != 0u) {
        bm[b] |= static_cast<uint8_t>(0xFFu << (beg & 7u));
        ++b;
    }
    const uint32_t b_end = end >> 3u;
    if (b < b_end) {
        memset(bm + b, 0xFF, static_cast<size_t>(b_end - b));
    }
    if ((end & 7u) != 0u) {
        bm[b_end] |= static_cast<uint8_t>((1u << (end & 7u)) - 1u);
    }
}

} // extern "C"

namespace ocelot {
namespace {

enum IngestWireTailKind : uint32_t {
    kIngestTailTag24Cnt8  = 0u,
    kIngestTailTag32Cnt8  = 1u,
    kIngestTailTag32Cnt32 = 2u
};

template <uint32_t XorWords, uint32_t Stride, uint32_t WireBytes, IngestWireTailKind TailKind>
static void unpack_and_enqueue_cells_fast(
    ocelot_stream_decoder_t* __restrict dec,
    const uint8_t* __restrict in,
    uint32_t cell_start,
    uint32_t end_cell,
    uint8_t* __restrict cell) noexcept
{
    constexpr uint32_t kXorBytes = XorWords * 8u;
    uint8_t* __restrict const in_q_bm = dec->in_queue_bitmap;
    uint8_t* __restrict const in_p_bm = dec->in_pair_bitmap;
    uint32_t* __restrict const peel_q = dec->peel_queue;
    uint32_t* __restrict const pair_q = dec->pair_queue;
    const uint32_t q_mask = dec->q_cap - 1u;
    const uint32_t banned = dec->banned_pair_cell;
    uint32_t q_tail  = dec->q_tail;
    uint32_t pq_head = dec->pq_head;
    uint32_t pq_tail = dec->pq_tail;

    for (uint32_t c = cell_start; c < end_cell; ++c, in += WireBytes, cell += Stride) {
        const uint64_t w0 = peel_rd_le64(cell) ^ peel_rd_le64(in);
        peel_wr_le64(cell, w0);
        peel_wr_le64(cell + 8u, peel_rd_le64(cell + 8u) ^ peel_rd_le64(in + 8u));
        if constexpr (XorWords >= 4u) {
            peel_wr_le64(cell + 16u, peel_rd_le64(cell + 16u) ^ peel_rd_le64(in + 16u));
            peel_wr_le64(cell + 24u, peel_rd_le64(cell + 24u) ^ peel_rd_le64(in + 24u));
        }
        if constexpr (XorWords >= 8u) {
            peel_wr_le64(cell + 32u, peel_rd_le64(cell + 32u) ^ peel_rd_le64(in + 32u));
            peel_wr_le64(cell + 40u, peel_rd_le64(cell + 40u) ^ peel_rd_le64(in + 40u));
            peel_wr_le64(cell + 48u, peel_rd_le64(cell + 48u) ^ peel_rd_le64(in + 48u));
            peel_wr_le64(cell + 56u, peel_rd_le64(cell + 56u) ^ peel_rd_le64(in + 56u));
        }

        uint32_t add_tag = 0u;
        uint32_t add_cnt = 0u;
        if constexpr (TailKind == kIngestTailTag24Cnt8) {
            const uint32_t raw_tail = peel_rd_le32(in + kXorBytes);
            add_tag = raw_tail & 0x00FFFFFFu;
            add_cnt = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(raw_tail >> 24u)));
        } else if constexpr (TailKind == kIngestTailTag32Cnt8) {
            add_tag = peel_rd_le32(in + kXorBytes);
            add_cnt = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(in[kXorBytes + 4u])));
        } else {
            add_tag = peel_rd_le32(in + kXorBytes);
            add_cnt = peel_rd_le32(in + kXorBytes + 4u);
        }

        const uint32_t cur_tag = peel_rd_le32(cell + Stride - 8u) + add_tag;
        const uint32_t cur_cnt = peel_rd_le32(cell + Stride - 4u) + add_cnt;
        peel_wr_le32(cell + Stride - 8u, cur_tag);
        peel_wr_le32(cell + Stride - 4u, cur_cnt);

        int32_t eff_cnt = static_cast<int32_t>(cur_cnt);
        if constexpr (TailKind != kIngestTailTag32Cnt32) {
            eff_cnt = static_cast<int32_t>(static_cast<int8_t>(static_cast<uint8_t>(cur_cnt & 0xFFu)));
        }

        if (static_cast<uint32_t>(eff_cnt) + 2u <= 4u) {
            if (eff_cnt == 1 || eff_cnt == -1) {
                if (!bitmap_get(in_q_bm, c)) {
                    bitmap_set(in_q_bm, c);
                    peel_q[q_tail] = c;
                    q_tail = (q_tail + 1u) & q_mask;
                }
            } else if (w0 != 0ULL && c != banned) {
                if (!bitmap_get(in_p_bm, c)) {
                    bitmap_set(in_p_bm, c);
                    if (eff_cnt != 0) {
                        pq_head = (pq_head - 1u) & q_mask;
                        pair_q[pq_head] = c;
                    } else {
                        pair_q[pq_tail] = c;
                        pq_tail = (pq_tail + 1u) & q_mask;
                    }
                }
            }
        }
    }

    dec->q_tail  = q_tail;
    dec->pq_head = pq_head;
    dec->pq_tail = pq_tail;
}

} // namespace
} // namespace ocelot

extern "C" {

ocelot_status_t ocelot_stream_decoder_ingest_frame(
    ocelot_stream_decoder_t *decoder,
    const void *frame,
    size_t frame_bytes)
{
    if (!decoder || !frame) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(frame, frame_bytes, decoder, decoder->init_arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    if (frame_bytes < 4u) return OCELOT_INCOMPLETE;

    const uint8_t* in = static_cast<const uint8_t*>(frame);
    const uint32_t magic = ocelot::core_load_le32(in + 0);
    const uint8_t exp_prof  = static_cast<uint8_t>(decoder->cfg.profile);
    const uint8_t exp_flags = static_cast<uint8_t>(decoder->cfg.flags & OCELOT_STREAM_WIRE_FLAGS_VALID_MASK);

    uint32_t cell_start = 0u;
    uint32_t cell_count = 0u;
    size_t hdr_bytes = 0u;
    uint64_t rv_lo = 0ULL, rv_hi = 0ULL;

    if (magic == OCELOT_STREAM_WIRE_MAGIC_CONT) {
        if (frame_bytes < OCELOT_STREAM_WIRE_CONT_HEADER_BYTES) return OCELOT_INCOMPLETE;
        const uint8_t prof  = in[4];
        const uint8_t flags = in[5];
        cell_count = static_cast<uint32_t>(in[6]) | (static_cast<uint32_t>(in[7]) << 8u);
        cell_start = ocelot::core_load_le32(in + 8);
        if (cell_start == 0u) return OCELOT_CORRUPT;
        if (prof != exp_prof || flags != exp_flags) {
            /* Cold path: preserve exact wire-header validation error precedence vs SESSION_MISMATCH */
            ocelot_stream_wire_header_t hdr{};
            const ocelot_status_t hst = ocelot_stream_wire_header_decode(frame, frame_bytes, &hdr, &hdr_bytes);
            if (hst != OCELOT_OK) return hst;
            return OCELOT_SESSION_MISMATCH;
        }
        if (cell_count == 0u || cell_start > OCELOT_MAX_CELL ||
            static_cast<uint64_t>(cell_start) + static_cast<uint64_t>(cell_count) - 1ULL > OCELOT_MAX_CELL) {
            return OCELOT_CORRUPT;
        }
        if (memcmp(in + 12, decoder->cfg.session_id, 8) != 0) {
            return OCELOT_SESSION_MISMATCH;
        }
        hdr_bytes = OCELOT_STREAM_WIRE_CONT_HEADER_BYTES;
    } else if (magic == OCELOT_STREAM_WIRE_MAGIC_ANCHOR) {
        if (frame_bytes < OCELOT_STREAM_WIRE_HEADER_BYTES) return OCELOT_INCOMPLETE;
        if (in[4] != OCELOT_STREAM_WIRE_MAJOR || in[5] != OCELOT_STREAM_WIRE_MINOR) {
            return OCELOT_UNSUPPORTED_VERSION;
        }
        const uint8_t prof  = in[6];
        const uint8_t flags = in[7];
        cell_start = ocelot::core_load_le32(in + 8);
        cell_count = ocelot::core_load_le32(in + 12);
        if (cell_start != 0u) return OCELOT_CORRUPT;
        if (prof != exp_prof || flags != exp_flags) {
            ocelot_stream_wire_header_t hdr{};
            const ocelot_status_t hst = ocelot_stream_wire_header_decode(frame, frame_bytes, &hdr, &hdr_bytes);
            if (hst != OCELOT_OK) return hst;
            return OCELOT_SESSION_MISMATCH;
        }
        if (cell_count == 0u ||
            static_cast<uint64_t>(cell_count) - 1ULL > OCELOT_MAX_CELL) {
            return OCELOT_CORRUPT;
        }
        if (memcmp(in + 16, decoder->cfg.session_id, 16) != 0) {
            return OCELOT_SESSION_MISMATCH;
        }
        rv_lo = ocelot::core_load_le64(in + 32);
        rv_hi = ocelot::core_load_le64(in + 40);
        hdr_bytes = OCELOT_STREAM_WIRE_HEADER_BYTES;
    } else {
        return OCELOT_CORRUPT;
    }

    const uint64_t trailer_bytes =
        (cell_start == 0u && (exp_flags & ocelot::kStreamWireFlagPinsketchD32) != 0u)
            ? static_cast<uint64_t>(OCELOT_STREAM_PINSKETCH_BYTES)
            : 0ULL;
    const uint64_t exp_u64 =
        static_cast<uint64_t>(hdr_bytes) + trailer_bytes +
        static_cast<uint64_t>(cell_count) * static_cast<uint64_t>(decoder->spec.wire_cell_bytes);
    if (exp_u64 > static_cast<uint64_t>(SIZE_MAX)) return OCELOT_INVALID_SIZE;
    const size_t expected_bytes = static_cast<size_t>(exp_u64);
    if (frame_bytes < expected_bytes) return OCELOT_INCOMPLETE;
    if (frame_bytes != expected_bytes) return OCELOT_CORRUPT;

    if (cell_start >= decoder->cfg.max_cells ||
        cell_count > decoder->cfg.max_cells - cell_start) {
        return OCELOT_CAPACITY;
    }

    const uint32_t end_cell = cell_start + cell_count;
    if (__builtin_expect(bitmap_any_set_range(decoder->rx_bitmap, cell_start, end_cell) ||
                         (cell_start == 0u && decoder->anchor_received), 0)) {
        uint32_t seen_cnt = 0u;
        for (uint32_t c = cell_start; c < end_cell; ++c) {
            if (ocelot::bitmap_get(decoder->rx_bitmap, c)) ++seen_cnt;
        }
        if (seen_cnt == cell_count && (cell_start != 0u || decoder->anchor_received)) {
            if (cell_start == 0u) {
                if (rv_lo != decoder->anchor_remote_vtc_lo || rv_hi != decoder->anchor_remote_vtc_hi) {
                    return OCELOT_CORRUPT;
                }
            }
            return OCELOT_OK; /* Benign duplicate datagram retransmission (0 state mutation) */
        }
        return OCELOT_OUT_OF_ORDER;
    }
    if (decoder->reconciled) return OCELOT_BAD_STATE;

    if (decoder->recovery_phase != 0u) {
        const uint32_t keep_pure =
            (decoder->recovery_phase <= 1u) ? 0u : decoder->recovery_pure_singletons;
        while (decoder->peeled_set.num_keys > keep_pure) {
            if (!ocelot::rewind_peeled_tail_chunk(decoder, keep_pure)) {
                return OCELOT_CORRUPT;
            }
        }
        decoder->pair_peels_applied = 0u;
        decoder->first_pair_cell = UINT32_MAX;
        decoder->first_pair_may_be_phantom = false;
        decoder->banned_pair_cell = UINT32_MAX;
        decoder->recovery_phase = 0u;
        decoder->needs_requeue_on_rx = true;
    }

    size_t pos = hdr_bytes;
    if (cell_start == 0u) {
        decoder->anchor_remote_vtc_lo = rv_lo;
        decoder->anchor_remote_vtc_hi = rv_hi;
        ocelot::core_vtc128_accum(decoder->diff_vtc_lo, decoder->diff_vtc_hi, rv_lo, rv_hi, +1);

        if ((exp_flags & ocelot::kStreamWireFlagPinsketchD32) != 0u) {
            for (uint32_t j = 0; j < 32u; ++j) {
                decoder->diff_pinsketch_odd[j] ^= ocelot::core_load_le64(in + pos + j * 8u);
            }
            pos += OCELOT_STREAM_PINSKETCH_BYTES;
        }

        decoder->anchor_received = true;
        decoder->stateful_pinsketch_tried = false;
    }

    uint8_t* dst_cells = decoder->diff_cells +
                         static_cast<size_t>(cell_start) * decoder->spec.ram_cell_stride;
    if (end_cell > decoder->max_rx_cell_plus1) {
        decoder->max_rx_cell_plus1 = end_cell;
    }
    decoder->rx_cell_count += cell_count;
    ++decoder->frames_since_progress;
    bitmap_set_range(decoder->rx_bitmap, cell_start, end_cell);

    if (decoder->recovery_phase != 0u || decoder->needs_requeue_on_rx) {
        ocelot::ocelot_unpack_and_accum_wire_cells(decoder->spec, in + pos, cell_count, dst_cells);
        if (decoder->peeled_set.num_keys == 0u) {
            decoder->pair_peels_applied = 0u;
            decoder->first_pair_cell = UINT32_MAX;
            decoder->first_pair_may_be_phantom = false;
        }
        decoder->recovery_phase = 0u;
        decoder->banned_pair_cell = UINT32_MAX;
        decoder->needs_requeue_on_rx = false;
        ocelot::clear_both_decoder_queues(decoder);
        for (uint32_t c = 0u; c < decoder->max_rx_cell_plus1; ++c) {
            ocelot::enqueue_cell_if_candidate(decoder, c);
        }
    } else {
        switch (decoder->spec.wire_cell_bytes) {
            case 21u:
                ocelot::unpack_and_enqueue_cells_fast<2u, 32u, 21u, ocelot::kIngestTailTag32Cnt8>(
                    decoder, in + pos, cell_start, end_cell, dst_cells);
                break;
            case 20u:
                ocelot::unpack_and_enqueue_cells_fast<2u, 32u, 20u, ocelot::kIngestTailTag24Cnt8>(
                    decoder, in + pos, cell_start, end_cell, dst_cells);
                break;
            case 24u:
                ocelot::unpack_and_enqueue_cells_fast<2u, 32u, 24u, ocelot::kIngestTailTag32Cnt32>(
                    decoder, in + pos, cell_start, end_cell, dst_cells);
                break;
            case 37u:
                ocelot::unpack_and_enqueue_cells_fast<4u, 48u, 37u, ocelot::kIngestTailTag32Cnt8>(
                    decoder, in + pos, cell_start, end_cell, dst_cells);
                break;
            case 69u:
                ocelot::unpack_and_enqueue_cells_fast<8u, 80u, 69u, ocelot::kIngestTailTag32Cnt8>(
                    decoder, in + pos, cell_start, end_cell, dst_cells);
                break;
            default:
                ocelot::ocelot_unpack_and_accum_wire_cells(decoder->spec, in + pos, cell_count, dst_cells);
                for (uint32_t c = cell_start; c < end_cell; ++c) {
                    ocelot::enqueue_cell_if_candidate(decoder, c);
                }
                break;
        }
    }
    return OCELOT_OK;
}

} // extern "C"

static ocelot_status_t stream_decoder_ingest_local_batch_serial(
    ocelot_stream_decoder_t *decoder,
    const void *keys,
    size_t key_count) noexcept
{
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (decoder->peel_started || decoder->reconciled) return OCELOT_BAD_STATE;
    if (key_count == 0u) return OCELOT_OK;
    if (!keys) return OCELOT_INVALID_INPUT;
    const uint32_t kb = decoder->cfg.key_bytes;
    size_t key_span_bytes = 0u;
    if (!ocelot::ArenaSlicer::mul_checked(key_count, kb, key_span_bytes)) {
        return OCELOT_INVALID_SIZE;
    }
    if (ocelot::spans_overlap(keys, key_span_bytes, decoder, decoder->init_arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    const void* accum_src = keys;
    if (decoder->cfg.max_keys > 0u) {
        if (key_count > decoder->cfg.max_keys - decoder->local_set.num_keys) {
            return OCELOT_CAPACITY;
        }
        const uint8_t* ptr = static_cast<const uint8_t*>(keys);
        const uint32_t prev_num = decoder->local_set.num_keys;
        for (size_t i = 0; i < key_count; ++i) {
            const ocelot_status_t ins = decoder->local_set.insert(ptr + i * kb);
            if (ins != OCELOT_OK) {
                decoder->local_set.num_keys = prev_num;
                const bool r_ok = decoder->local_set.reindex_retained();
                if (!r_ok && ins != OCELOT_CAPACITY) return OCELOT_CORRUPT;
                return ins;
            }
        }
        accum_src = decoder->local_set.key_store + static_cast<size_t>(prev_num) * kb;
    }

    ocelot::ocelot_accum_keys_into_sketch(
        &decoder->prf_ctx,
        decoder->kt,
        decoder->spec,
        decoder->cfg.flags,
        decoder->sched_id,
        decoder->cfg.max_cells,
        accum_src,
        key_count,
        -1,
        decoder->diff_cells,
        decoder->diff_vtc_lo,
        decoder->diff_vtc_hi,
        decoder->diff_pinsketch_odd,
        nullptr,
        0u,
        decoder->cursor_scratch);

    decoder->stateful_pinsketch_tried = false;
    if (decoder->cfg.max_keys > 0u) {
        decoder->local_keys_ingested = decoder->local_set.num_keys;
    } else {
        decoder->local_keys_ingested =
            (UINT64_MAX - decoder->local_keys_ingested < key_count)
                ? UINT64_MAX
                : (decoder->local_keys_ingested + static_cast<uint64_t>(key_count));
    }

    if (decoder->cfg.commitment_bytes == 32u) {
        ocelot::ocelot_commitment_accum_batch(accum_src, key_count, kb, +1, decoder->local_commit);
    }

    if (!decoder->gate_awake) {
        decoder->gate_adj_energy_lo = 0ULL;
        decoder->gate_adj_energy_hi = 0ULL;
        decoder->gate_adj_cursor = 65u;
    }

    if (decoder->rx_cell_count > 0u) {
        for (uint32_t c = 0; c < decoder->max_rx_cell_plus1; ++c) {
            ocelot::enqueue_cell_if_candidate(decoder, c);
        }
    }
    return OCELOT_OK;
}

namespace ocelot {
namespace {
static ocelot_status_t classify_noncommitting_quiescent_status(
    const ocelot_stream_decoder_t *decoder) noexcept {
    /* Never downgrade sticky definitive corruption / unverified completed-candidate vanish [R2-P1-03, R7-P1-06] */
    if (decoder->last_vtc_commit_mismatch || decoder->saw_unverified_vanish) {
        return OCELOT_CORRUPT;
    }
    if (decoder->anchor_received) {
        const uint64_t eff_max_d = (decoder->cfg.max_diff > 8u)
                                       ? static_cast<uint64_t>(decoder->cfg.max_diff)
                                       : 8ULL;
        const uint64_t stall_cells = (2ULL * eff_max_d) + 64ULL;
        const uint64_t rx_c = static_cast<uint64_t>(decoder->rx_cell_count);
        const bool at_stall_boundary =
            (rx_c >= stall_cells) &&
            (decoder->frames_since_progress >= 2u || rx_c >= 4ULL * eff_max_d + 64ULL);
        /* Preserve live OCELOT_STALLED vs OCELOT_EXHAUSTED classification on non-committing calls [C3, R7-P2-03] */
        if (at_stall_boundary && decoder->rx_cell_count < decoder->cfg.max_cells) {
            return OCELOT_STALLED;
        }
        if (decoder->rx_cell_count >= decoder->cfg.max_cells) {
            return (rx_c >= stall_cells) ? OCELOT_STALLED : OCELOT_EXHAUSTED;
        }
    }
    return OCELOT_NEED_MORE;
}

static ocelot_status_t step_peel_bounded_impl(
    ocelot_stream_decoder_t *decoder,
    uint32_t pop_budget,
    uint32_t *opt_pops_used) noexcept {
    if (opt_pops_used) *opt_pops_used = 0u;
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (decoder->reconciled) return OCELOT_OK;
    if (decoder->capacity_exceeded) return OCELOT_CAPACITY;
    decoder->peel_started = true;
    decoder->gate_awake = true;

    uint32_t pops = 0u;
    struct PopsOutGuard {
        uint32_t* dst;
        uint32_t& src;
        ~PopsOutGuard() noexcept { if (dst) *dst = src; }
    } pops_guard{opt_pops_used, pops};

    bool hit_speculative_capacity = false;
    /* Resume an in-progress bounded conservative recovery attempt if one was paused on pop_budget [P2-05] */
    if (decoder->recovery_phase != 0u) {
        if (pop_budget == 0u) return OCELOT_MORE_WORK;
        const ocelot_status_t rst = ocelot::step_recovery_bounded(decoder, pops, pop_budget);
        ocelot::update_decoder_progress(decoder);
        if (rst != OCELOT_NEED_MORE) return rst;
    } else {
        const uint32_t vtc_start_idx = decoder->peeled_set.num_keys;
        while (pops < pop_budget) {
            if (decoder->q_head != decoder->q_tail) {
                /* Priority 0: Batch up to 16 degree-1 singletons through 16-way SIMD PRF & VisitedWalk! */
                uint32_t batch_s[16];
                uint32_t ns = 0u;
                const uint32_t max_s = ((pop_budget - pops) < 16u) ? (pop_budget - pops) : 16u;
                while (decoder->q_head != decoder->q_tail && ns < max_s) {
                    const uint32_t c = decoder->peel_queue[decoder->q_head];
                    decoder->q_head = (decoder->q_head + 1u) & (decoder->q_cap - 1u);
                    ocelot::bitmap_clear(decoder->in_queue_bitmap, c);
                    batch_s[ns++] = c;
                }
                pops += ns;
                const ocelot_status_t pst = ocelot::try_peel_singleton_batch(decoder, batch_s, ns);
                if (pst != OCELOT_OK) {
                    if (pst == OCELOT_CAPACITY &&
                        decoder->anchor_received && decoder->pair_peels_applied > 0u &&
                        decoder->rx_cell_count > decoder->last_undo_rx_cells) {
                        decoder->capacity_exceeded = false;
                        hit_speculative_capacity = true;
                        break;
                    }
                    ocelot::flush_deferred_vtc_and_pinsketch(decoder, vtc_start_idx);
                    if (pst == OCELOT_CAPACITY) decoder->capacity_exceeded = true;
                    return pst;
                }
            } else if (decoder->pq_head != decoder->pq_tail) {
                /* Priority 1: Batch up to 24 degree-2 PAIR3 candidates (48 keys) through 8-lane SIMD Montgomery + 16-lane PRF! */
                uint32_t batch_c[24];
                uint32_t nb = 0u;
                const uint32_t max_b = ((pop_budget - pops) < 24u) ? (pop_budget - pops) : 24u;
                while (decoder->pq_head != decoder->pq_tail && nb < max_b) {
                    const uint32_t c = decoder->pair_queue[decoder->pq_head];
                    decoder->pq_head = (decoder->pq_head + 1u) & (decoder->q_cap - 1u);
                    ocelot::bitmap_clear(decoder->in_pair_bitmap, c);
                    batch_c[nb++] = c;
                }
                pops += nb;
                const ocelot_status_t pst = ocelot::try_peel_pair3_batch(decoder, batch_c, nb);
                if (pst != OCELOT_OK) {
                    if (pst == OCELOT_CAPACITY &&
                        decoder->anchor_received && decoder->pair_peels_applied > 0u &&
                        decoder->rx_cell_count > decoder->last_undo_rx_cells) {
                        decoder->capacity_exceeded = false;
                        hit_speculative_capacity = true;
                        break;
                    }
                    ocelot::flush_deferred_vtc_and_pinsketch(decoder, vtc_start_idx);
                    if (pst == OCELOT_CAPACITY) decoder->capacity_exceeded = true;
                    return pst;
                }
            } else {
                break;
            }
        }

        ocelot::flush_deferred_vtc_and_pinsketch(decoder, vtc_start_idx);
        ocelot::update_decoder_progress(decoder);

        if (!hit_speculative_capacity &&
            (decoder->q_head != decoder->q_tail || decoder->pq_head != decoder->pq_tail)) {
            return OCELOT_MORE_WORK;
        }
    }

    /* R6-P1-05, R7-P1-06 & R7-P2-03: Zero-budget calls must never commit reconciliation or close
     * subsequent remote ingestion, while preserving sticky definitive OCELOT_CORRUPT and OCELOT_STALLED! */
    if (pop_budget == 0u) {
        bool commit_mismatch = false;
        const ocelot_status_t vst0 = ocelot::check_vtc_barrier_no_commit(decoder, &commit_mismatch);
        if (vst0 == OCELOT_OK) {
            return OCELOT_MORE_WORK;
        }
        if (vst0 == OCELOT_CORRUPT) {
            if (commit_mismatch) {
                decoder->last_vtc_commit_mismatch = true;
                decoder->saw_unverified_vanish = true;
                return OCELOT_CORRUPT;
            }
            if (decoder->saw_unverified_vanish || !ocelot::is_vanish_tentative_phantom(decoder)) {
                decoder->saw_unverified_vanish = true;
                return OCELOT_CORRUPT;
            }
            return OCELOT_MORE_WORK;
        }
        return ocelot::classify_noncommitting_quiescent_status(decoder);
    }

    /* Queue drained: check 6-step VTC barrier; never unwind a definitive remote_commitment mismatch [P1-03]! */
    ocelot_status_t vst = ocelot::try_vtc_and_commit(decoder);
    if (vst == OCELOT_OK) return OCELOT_OK;
    if (decoder->last_vtc_commit_mismatch) {
        decoder->saw_unverified_vanish = true;
        return OCELOT_CORRUPT;
    }
    if (vst == OCELOT_CORRUPT) {
        if (!ocelot::is_vanish_tentative_phantom(decoder)) {
            decoder->saw_unverified_vanish = true;
        } else if (decoder->rx_cell_count >= decoder->cfg.max_cells) {
            decoder->saw_tentative_vanish = true;
        }
    }

    const uint64_t eff_max_d = (decoder->cfg.max_diff > 8u)
                                   ? static_cast<uint64_t>(decoder->cfg.max_diff)
                                   : 8ULL;
    const uint64_t stall_cells = (2ULL * eff_max_d) + 64ULL;
    const uint64_t rx_c = static_cast<uint64_t>(decoder->rx_cell_count);
    const bool at_stall_boundary =
        (rx_c >= stall_cells) &&
        (decoder->frames_since_progress >= 2u || rx_c >= 4ULL * eff_max_d + 64ULL);

    /* R7-P1-1: Before destructive PAIR3 rollback at a terminal/stall boundary, attempt verified stateful PinSketch D32
     * on the quiescent residual so genuine PAIR3 peels that reduced d to <= 32 are solved rather than rewound! */
    if (decoder->anchor_received &&
        decoder->pair_peels_applied > 0u &&
        vst != OCELOT_CORRUPT && !hit_speculative_capacity &&
        (decoder->rx_cell_count >= decoder->cfg.max_cells || at_stall_boundary) &&
        decoder->cfg.max_keys > 0u && !decoder->stateful_pinsketch_tried &&
        (decoder->cfg.flags & ocelot::kStreamWireFlagPinsketchD32) != 0u &&
        pop_budget > 0u) {
        if (pops >= pop_budget) return OCELOT_MORE_WORK;
        uint64_t roots[32];
        uint32_t n_roots = 0u;
        /* R8-P1-1: Latch tried BEFORE calling try_pinsketch_stateful_solve and disable recursive peel
         * so n_roots==0 with nonzero residual cell never re-enters step_peel_bounded_impl infinitely! */
        decoder->stateful_pinsketch_tried = true;
        if (ocelot::ocelot_pinsketch_solve_d32(
                decoder->kt, decoder->diff_pinsketch_odd, roots, n_roots)) {
            uint32_t pin_budget = pop_budget - pops;
            const uint32_t pin_budget_before = pin_budget;
            bool def_fail = false;
            const ocelot_status_t sst = ocelot::try_pinsketch_stateful_solve(
                decoder, roots, n_roots, def_fail, pin_budget, /*allow_recursive_peel=*/false);
            pops += (pin_budget_before - pin_budget);
            decoder->stateful_pinsketch_tried = (sst != OCELOT_MORE_WORK);
            if (sst == OCELOT_OK || sst == OCELOT_CORRUPT ||
                sst == OCELOT_CAPACITY || sst == OCELOT_MORE_WORK) {
                return sst;
            }
        }
    }

    /* Trigger conservative undo ONLY on VTC/PinSketch corruption vanish or stall/termination boundary [P0-01]! */
    if (decoder->anchor_received &&
        decoder->pair_peels_applied > 0u &&
        decoder->rx_cell_count > decoder->last_undo_rx_cells &&
        (vst == OCELOT_CORRUPT ||
         hit_speculative_capacity ||
         decoder->rx_cell_count >= decoder->cfg.max_cells ||
         at_stall_boundary)) {
        decoder->last_undo_rx_cells = decoder->rx_cell_count;
        decoder->recovery_bad_cell = decoder->first_pair_cell;
        decoder->recovery_pre_corrupt =
            (vst == OCELOT_CORRUPT && !ocelot::is_vanish_tentative_phantom(decoder));
        decoder->recovery_saw_corrupt = false;
        decoder->recovery_saw_capacity = hit_speculative_capacity;
        decoder->recovery_pure_singletons = 0u;
        decoder->recovery_cursor = 0u;
        decoder->recovery_phase = 1u;

        if (pops >= pop_budget) return OCELOT_MORE_WORK;
        const ocelot_status_t rst = ocelot::step_recovery_bounded(decoder, pops, pop_budget);
        ocelot::update_decoder_progress(decoder);
        if (rst != OCELOT_NEED_MORE) return rst;
        vst = ocelot::try_vtc_and_commit(decoder);
        if (vst == OCELOT_CORRUPT && !ocelot::has_untried_nonzero_pinsketch(decoder)) {
            decoder->saw_unverified_vanish = true;
            return OCELOT_CORRUPT;
        }
        if (vst == OCELOT_OK || decoder->last_vtc_commit_mismatch) return vst;
    }

    if (vst == OCELOT_OK) return OCELOT_OK;
    if (vst == OCELOT_CORRUPT) {
        if (ocelot::has_untried_nonzero_pinsketch(decoder)) {
            decoder->saw_tentative_vanish = true;
        } else {
            decoder->saw_unverified_vanish = true;
            return OCELOT_CORRUPT;
        }
    }

    /* Never downgrade an unverified completed-candidate vanish to STALLED/EXHAUSTED/NEED_MORE [R2-P1-03] */
    if (decoder->saw_unverified_vanish) {
        return OCELOT_CORRUPT;
    }

    /* Report live OCELOT_STALLED or OCELOT_EXHAUSTED when peeling envelope / cell budget is spent [C3] */
    if (decoder->anchor_received) {
        if (at_stall_boundary && decoder->rx_cell_count < decoder->cfg.max_cells) {
            return OCELOT_STALLED;
        }
        if (decoder->rx_cell_count >= decoder->cfg.max_cells) {
            return (rx_c >= stall_cells) ? OCELOT_STALLED : OCELOT_EXHAUSTED;
        }
    }

    return OCELOT_NEED_MORE;
}
} // namespace
} // namespace ocelot

namespace ocelot {
__attribute__((noinline)) int32_t arena_keyset_find_with_hash_sharded(
    const int32_t* slots,
    const uint8_t* key_store,
    uint32_t key_bytes,
    size_t slot_mask,
    size_t max_probe_seen,
    const uint8_t* key,
    uint64_t h) noexcept
{
    const size_t smask = slot_mask >> 5u;
    const size_t sbase = static_cast<size_t>(h >> 59u) * (smask + 1u);
    size_t pos = sbase | (static_cast<size_t>(h) & smask);
    const size_t limit = (max_probe_seen < smask) ? max_probe_seen : smask;
    for (size_t probes = 0u; probes <= limit; ++probes) {
        const int32_t v = slots[pos];
        if (v == -1) return -1;
        if (v >= 0) {
            const uint8_t* cand = key_store + static_cast<size_t>(v) * key_bytes;
            if (memcmp(cand, key, key_bytes) == 0) return v;
        }
        pos = sbase | ((pos + 1u) & smask);
    }
    return -1;
}

ocelot_status_t stream_decoder_step_peel_internal(
    ocelot_stream_decoder_t *decoder, uint32_t pop_budget) noexcept
{
    return step_peel_bounded_impl(decoder, pop_budget, nullptr);
}
} // namespace ocelot

extern "C" {

ocelot_status_t ocelot_stream_decoder_poll(
    ocelot_stream_decoder_t *decoder,
    uint32_t work_budget,
    uint32_t force_attempt,
    ocelot_progress_t *progress_out)
{
    if (!decoder || !progress_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(progress_out, sizeof(*progress_out), decoder, decoder->init_arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    const ocelot_status_t st =
        (decoder->gate_awake && work_budget > 0u &&
         !decoder->reconciled && !decoder->capacity_exceeded &&
         !decoder->saw_unverified_vanish && !decoder->last_vtc_commit_mismatch &&
         decoder->anchor_received &&
         ((decoder->cfg.flags & ocelot::kStreamWireFlagPinsketchD32) == 0u))
            ? ocelot::step_peel_bounded_impl(decoder, work_budget, nullptr)
            : stream_decoder_step_peel_gated_impl(decoder, work_budget, force_attempt);
    if (st == OCELOT_OK) {
        progress_out->kind         = OCELOT_PROGRESS_VERIFIED;
        progress_out->remote_count = decoder->final_remote_count;
        progress_out->local_count  = decoder->final_local_count;
        return OCELOT_OK;
    }
    if (st == OCELOT_NEED_MORE) {
        progress_out->kind         = OCELOT_PROGRESS_NEED_INPUT;
        progress_out->remote_count = 0u;
        progress_out->local_count  = 0u;
        return OCELOT_OK;
    }
    if (st == OCELOT_MORE_WORK) {
        progress_out->kind         = OCELOT_PROGRESS_MORE_WORK;
        progress_out->remote_count = 0u;
        progress_out->local_count  = 0u;
        return OCELOT_OK;
    }
    return st;
}

ocelot_status_t ocelot_stream_decoder_diff_view(
    const ocelot_stream_decoder_t *decoder,
    ocelot_diff_view_t *view_out)
{
    if (!decoder || !view_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(view_out, sizeof(*view_out), decoder, decoder->init_arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }
    if (!decoder->reconciled) return OCELOT_BAD_STATE;

    ocelot_diff_view_t v{};
    v.remote_only.data      = (decoder->final_remote_count > 0u) ? decoder->final_only_remote : nullptr;
    v.remote_only.count     = decoder->final_remote_count;
    v.remote_only.key_bytes = decoder->cfg.key_bytes;
    v.local_only.data       = (decoder->final_local_count > 0u) ? decoder->final_only_local : nullptr;
    v.local_only.count      = decoder->final_local_count;
    v.local_only.key_bytes  = decoder->cfg.key_bytes;
    *view_out = v;
    return OCELOT_OK;
}

ocelot_status_t ocelot_stream_decoder_extract_diff(
    const ocelot_stream_decoder_t *decoder,
    void *only_remote,
    size_t remote_capacity,
    void *only_local,
    size_t local_capacity,
    size_t *remote_count_out,
    size_t *local_count_out)
{
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (remote_count_out && local_count_out &&
        ocelot::spans_overlap(remote_count_out, sizeof(*remote_count_out), local_count_out, sizeof(*local_count_out))) {
        return OCELOT_INVALID_INPUT;
    }
    if ((remote_count_out && ocelot::spans_overlap(remote_count_out, sizeof(*remote_count_out), decoder, decoder->init_arena_bytes)) ||
        (local_count_out && ocelot::spans_overlap(local_count_out, sizeof(*local_count_out), decoder, decoder->init_arena_bytes))) {
        return OCELOT_INVALID_INPUT;
    }
    if (!decoder->reconciled) return OCELOT_BAD_STATE;

    const size_t nr = decoder->final_remote_count;
    const size_t nl = decoder->final_local_count;
    if (remote_capacity < nr || local_capacity < nl) {
        return OCELOT_BUFFER_TOO_SMALL;
    }
    if ((nr > 0u && !only_remote) || (nl > 0u && !only_local)) {
        return OCELOT_INVALID_INPUT;
    }

    const uint32_t kb = decoder->cfg.key_bytes;
    const size_t rem_bytes = nr * kb;
    const size_t loc_bytes = nl * kb;
    if (ocelot::spans_overlap(only_remote, rem_bytes, only_local, loc_bytes) ||
        ocelot::spans_overlap(only_remote, rem_bytes, decoder, decoder->init_arena_bytes) ||
        ocelot::spans_overlap(only_local, loc_bytes, decoder, decoder->init_arena_bytes) ||
        (remote_count_out && ocelot::spans_overlap(remote_count_out, sizeof(*remote_count_out), only_remote, rem_bytes)) ||
        (remote_count_out && ocelot::spans_overlap(remote_count_out, sizeof(*remote_count_out), only_local, loc_bytes)) ||
        (local_count_out && ocelot::spans_overlap(local_count_out, sizeof(*local_count_out), only_remote, rem_bytes)) ||
        (local_count_out && ocelot::spans_overlap(local_count_out, sizeof(*local_count_out), only_local, loc_bytes))) {
        return OCELOT_INVALID_INPUT;
    }
    if (rem_bytes > 0u) memcpy(only_remote, decoder->final_only_remote, rem_bytes);
    if (loc_bytes > 0u) memcpy(only_local, decoder->final_only_local, loc_bytes);
    if (remote_count_out) *remote_count_out = nr;
    if (local_count_out) *local_count_out = nl;
    return OCELOT_OK;
}

} // extern "C"


namespace ocelot {

static constexpr size_t kMinMtDecoderKeys = 131072u;
static constexpr size_t kMinMtStatefulDecoderKeys = 8192u;

struct MtStreamKsChunkCtx {
    ShardedArenaKeySet* ks;
    const uint8_t* src_keys;
    uint32_t       base_idx;
    uint32_t       chunk_cnt;
    size_t         max_steps;
    uint64_t*      hashes;        /* [4096] */
    uint32_t*      placed_slots;  /* [4096] */
    uint8_t*       shard_ids;     /* [4096] */
    uint32_t       expected_nw;
    uint32_t       bad_cb;
    uint32_t       done[32];
    uint32_t       err[32];       /* 0=ok, 1=dup, 2=probe_cap */
    size_t         max_probe[32];
};

static void mt_stream_ks_hash_cb(void* raw, uint32_t tid, uint32_t tcount) noexcept {
    MtStreamKsChunkCtx* const c = static_cast<MtStreamKsChunkCtx*>(raw);
    if (!c || tcount != c->expected_nw || tid >= tcount) {
        if (c) __atomic_store_n(&c->bad_cb, 1u, __ATOMIC_RELEASE);
        return;
    }
    if (__atomic_exchange_n(&c->done[tid], 1u, __ATOMIC_ACQ_REL) != 0u) {
        __atomic_store_n(&c->bad_cb, 1u, __ATOMIC_RELEASE);
        return;
    }
    const uint32_t beg = (c->chunk_cnt * tid) / tcount;
    const uint32_t end = (c->chunk_cnt * (tid + 1u)) / tcount;
    const uint32_t kb  = c->ks->key_bytes;
    uint8_t* const kstore = c->ks->key_store + static_cast<size_t>(c->base_idx) * kb;
    for (uint32_t i = beg; i < end; ++i) {
        uint8_t* const dst = kstore + static_cast<size_t>(i) * kb;
        memcpy(dst, c->src_keys + static_cast<size_t>(i) * kb, kb);
        const uint64_t h  = c->ks->hash_of(dst);
        c->hashes[i]      = h;
        c->shard_ids[i]   = static_cast<uint8_t>(h >> 59u);
        c->placed_slots[i]= UINT32_MAX;
    }
    __atomic_store_n(&c->done[tid], 2u, __ATOMIC_RELEASE);
}

static void mt_stream_ks_insert_cb(void* raw, uint32_t tid, uint32_t tcount) noexcept {
    MtStreamKsChunkCtx* const c = static_cast<MtStreamKsChunkCtx*>(raw);
    if (!c || tcount != c->expected_nw || tid >= tcount) {
        if (c) __atomic_store_n(&c->bad_cb, 1u, __ATOMIC_RELEASE);
        return;
    }
    if (__atomic_exchange_n(&c->done[tid], 1u, __ATOMIC_ACQ_REL) != 0u) {
        __atomic_store_n(&c->bad_cb, 1u, __ATOMIC_RELEASE);
        return;
    }
    c->err[tid]       = 0u;
    c->max_probe[tid] = 0u;
    const uint32_t s_beg = (32u * tid) / tcount;
    const uint32_t s_end = (32u * (tid + 1u)) / tcount;
    if (s_beg >= s_end) {
        __atomic_store_n(&c->done[tid], 2u, __ATOMIC_RELEASE);
        return;
    }

    ShardedArenaKeySet& ks = *c->ks;
    const size_t smask     = ks.slot_mask >> 5u;
    const size_t scap      = smask + 1u;
    const size_t kb        = ks.key_bytes;
    const size_t max_steps = c->max_steps;
    const size_t prev_maxp = ks.max_probe_seen;
    size_t local_maxp      = 0u;

    for (uint32_t i = 0u; i < c->chunk_cnt; ++i) {
        const uint32_t sh = c->shard_ids[i];
        if (sh < s_beg || sh >= s_end) continue;

        const uint32_t idx  = c->base_idx + i;
        const uint8_t* kptr = ks.key_store + static_cast<size_t>(idx) * kb;
        const size_t sbase  = static_cast<size_t>(sh) * scap;
        size_t pos          = sbase | (static_cast<size_t>(c->hashes[i]) & smask);
        bool placed         = false;
        for (size_t probes = 0u;; ++probes) {
            const int32_t v = ks.slots[pos];
            if (v == -1) {
                ks.slots[pos]       = static_cast<int32_t>(idx);
                c->placed_slots[i]  = static_cast<uint32_t>(pos);
                if (probes > local_maxp) local_maxp = probes;
                placed = true;
                break;
            }
            if (v >= 0) {
                const uint8_t* cand = ks.key_store + static_cast<size_t>(v) * kb;
                if (memcmp(cand, kptr, kb) == 0) {
                    c->err[tid] = 1u;
                    __atomic_store_n(&c->done[tid], 2u, __ATOMIC_RELEASE);
                    return;
                }
            }
            if (probes >= max_steps) {
                break;
            }
            pos = sbase | ((pos + 1u) & smask);
        }
        if (!placed) {
            /* Check beyond max_steps up to max(prev_maxp, local_maxp) for duplicates before requesting resalt! */
            const size_t dmax = (prev_maxp > local_maxp) ? prev_maxp : local_maxp;
            if (dmax > max_steps) {
                size_t dpos = sbase | ((pos + 1u) & smask);
                const size_t dlim = (dmax < smask) ? dmax : smask;
                for (size_t probes = max_steps + 1u; probes <= dlim; ++probes) {
                    const int32_t v = ks.slots[dpos];
                    if (v == -1) break;
                    if (v >= 0 && memcmp(ks.key_store + static_cast<size_t>(v) * kb, kptr, kb) == 0) {
                        c->err[tid] = 1u;
                        __atomic_store_n(&c->done[tid], 2u, __ATOMIC_RELEASE);
                        return;
                    }
                    dpos = sbase | ((dpos + 1u) & smask);
                }
            }
            c->err[tid] = 2u;
            __atomic_store_n(&c->done[tid], 2u, __ATOMIC_RELEASE);
            return;
        }
    }
    c->max_probe[tid] = local_maxp;
    __atomic_store_n(&c->done[tid], 2u, __ATOMIC_RELEASE);
}



struct MtDecIngestTaskCtx {
    ocelot_stream_decoder_t* dec;
    const uint8_t*    keys;
    size_t            key_count;
    MtWorkerSlice*    workers;
    uint32_t          expected_threads;
    uint32_t          worker0_completed;
    size_t            worker0_start;
    size_t            worker0_cnt;
    uint32_t          bad_callback;
};

static void mt_dec_ingest_worker_cb(void* raw_ctx, uint32_t tid, uint32_t tcount) noexcept {
    MtDecIngestTaskCtx* ctx = static_cast<MtDecIngestTaskCtx*>(raw_ctx);
    if (!ctx || tcount != ctx->expected_threads || tid >= tcount) {
        if (ctx) __atomic_store_n(&ctx->bad_callback, 1u, __ATOMIC_RELEASE);
        return;
    }
    ocelot_stream_decoder_t* dec = ctx->dec;
    size_t start = 0u, slice_cnt = 0u;
    mt_partition_slice(ctx->key_count, tid, tcount, start, slice_cnt);
    const uint32_t kb = dec->cfg.key_bytes;
    const uint8_t* slice_keys = ctx->keys + start * kb;

    if (tid == 0u) {
        uint32_t exp0 = 0u;
        if (!__atomic_compare_exchange_n(&ctx->worker0_completed, &exp0, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&ctx->bad_callback, 1u, __ATOMIC_RELEASE);
            return;
        }
        ctx->worker0_start = start;
        ctx->worker0_cnt = slice_cnt;
        if (slice_cnt > 0u) {
            ocelot_accum_keys_into_sketch(
                &dec->prf_ctx,
                dec->kt,
                dec->spec,
                dec->cfg.flags,
                dec->sched_id,
                dec->cfg.max_cells,
                slice_keys,
                slice_cnt,
                -1,
                dec->diff_cells,
                dec->diff_vtc_lo,
                dec->diff_vtc_hi,
                dec->diff_pinsketch_odd,
                nullptr,
                0u,
                dec->cursor_scratch);
            if (dec->cfg.commitment_bytes == 32u) {
                ocelot_commitment_accum_batch(slice_keys, slice_cnt, kb, +1, dec->local_commit);
            }
        }
        __atomic_store_n(&ctx->worker0_completed, 2u, __ATOMIC_RELEASE);
    } else {
        MtWorkerSlice& w = ctx->workers[tid - 1u];
        uint32_t exp0 = 0u;
        if (!__atomic_compare_exchange_n(&w.completed, &exp0, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&ctx->bad_callback, 1u, __ATOMIC_RELEASE);
            return;
        }
        w.vtc_lo = 0ULL;
        w.vtc_hi = 0ULL;
        memset(w.pinsketch_odd, 0, sizeof(w.pinsketch_odd));
        memset(w.commit_acc, 0, sizeof(w.commit_acc));
        memset(w.cells, 0, static_cast<size_t>(dec->cfg.max_cells) * dec->spec.ram_cell_stride);
        if (slice_cnt > 0u) {
            ocelot_accum_keys_into_sketch(
                &dec->prf_ctx,
                dec->kt,
                dec->spec,
                dec->cfg.flags,
                dec->sched_id,
                dec->cfg.max_cells,
                slice_keys,
                slice_cnt,
                +1,
                w.cells,
                w.vtc_lo,
                w.vtc_hi,
                w.pinsketch_odd,
                w.commit_acc,
                dec->cfg.commitment_bytes,
                w.cursors);
        }
        __atomic_store_n(&w.completed, 2u, __ATOMIC_RELEASE);
    }
}

} // namespace ocelot

static ocelot_status_t stream_decoder_reaccum_retained_mt(
    ocelot_stream_decoder_t *decoder,
    size_t n_ret,
    uint32_t eff_threads,
    bool &ran_mt) noexcept {
    const uint32_t aux_w = eff_threads - 1u;
    ocelot::ArenaSlicer slicer{};
    slicer.init_arena(decoder->bound_exec.scratch, decoder->bound_exec.scratch_bytes);
    ocelot::MtWorkerSlice* workers = static_cast<ocelot::MtWorkerSlice*>(
        slicer.alloc(aux_w, sizeof(ocelot::MtWorkerSlice)));
    for (uint32_t w = 0; w < aux_w && workers && !slicer.overflow; ++w) {
        workers[w].cells = static_cast<uint8_t*>(
            slicer.alloc(decoder->cfg.max_cells, decoder->spec.ram_cell_stride));
        workers[w].cursors = static_cast<ocelot::SlabCursor*>(
            slicer.alloc(64u, sizeof(ocelot::SlabCursor)));
        workers[w].completed = 0u;
    }
    if (!workers || slicer.overflow) return OCELOT_OK;
    ocelot::MtDecIngestTaskCtx task{
        decoder, decoder->local_set.key_store, n_ret, workers, eff_threads, 0u, 0u, 0u, 0u};
    decoder->bound_exec.thread_fn(
        decoder->bound_exec.pool_ctx, eff_threads, ocelot::mt_dec_ingest_worker_cb, &task);
    bool all_ok = (__atomic_load_n(&task.bad_callback, __ATOMIC_ACQUIRE) == 0u) &&
                  (__atomic_load_n(&task.worker0_completed, __ATOMIC_ACQUIRE) == 2u);
    for (uint32_t w = 0; w < aux_w && all_ok; ++w) {
        if (__atomic_load_n(&workers[w].completed, __ATOMIC_ACQUIRE) != 2u) all_ok = false;
    }
    if (!all_ok) {
        ocelot::zero_decoder_session_state(decoder);
        return OCELOT_BAD_STATE;
    }
    for (uint32_t w = 0; w < aux_w; ++w) {
        const ocelot::MtWorkerSlice& ws = workers[w];
        decoder->kt->cells_combine_homomorphic(
            decoder->diff_cells, ws.cells, decoder->cfg.max_cells, decoder->spec.ram_cell_stride, -1);
        ocelot::core_vtc128_accum(decoder->diff_vtc_lo, decoder->diff_vtc_hi, ws.vtc_lo, ws.vtc_hi, -1);
        for (uint32_t p_idx = 0; p_idx < 32u; ++p_idx) {
            decoder->diff_pinsketch_odd[p_idx] ^= ws.pinsketch_odd[p_idx];
        }
        if (decoder->cfg.commitment_bytes == 32u) {
            ocelot::core_vtc128_accum(
                decoder->local_commit[0], decoder->local_commit[1], ws.commit_acc[0], ws.commit_acc[1], +1);
            ocelot::core_vtc128_accum(
                decoder->local_commit[2], decoder->local_commit[3], ws.commit_acc[2], ws.commit_acc[3], +1);
        }
    }
    ran_mt = true;
    return OCELOT_OK;
}

extern "C" {

uint32_t ocelot_stream_burst_interleave32_frame(uint32_t slot_idx) {
    if (slot_idx == 0u || slot_idx > 32u) return slot_idx;
    const uint32_t z = slot_idx - 1u;
    return 1u + ((z & 3u) * 8u) + (z >> 2);
}

uint32_t ocelot_stream_schedule_tx_frame(
    uint32_t tx_slot,
    uint32_t anchor_dup_slot,
    uint32_t use_interleave32) {
    if (tx_slot == 0u) return 0u;
    if (anchor_dup_slot > 0u) {
        if (tx_slot == anchor_dup_slot) return 0u;
        const uint32_t logical = (tx_slot > anchor_dup_slot) ? (tx_slot - 1u) : tx_slot;
        return use_interleave32 ? ocelot_stream_burst_interleave32_frame(logical) : logical;
    }
    return use_interleave32 ? ocelot_stream_burst_interleave32_frame(tx_slot) : tx_slot;
}

uint32_t ocelot_stream_decoder_has_anchor(const ocelot_stream_decoder_t *decoder) {
    if (!decoder) return 0u;
    return (decoder->anchor_received && ocelot::bitmap_get(decoder->rx_bitmap, 0u)) ? 1u : 0u;
}

uint32_t ocelot_stream_decoder_contiguous_prefix_cells(const ocelot_stream_decoder_t *decoder) {
    if (!decoder || decoder->rx_cell_count == 0u) return 0u;
    if (decoder->rx_cell_count == decoder->max_rx_cell_plus1) {
        return decoder->rx_cell_count;
    }
    uint32_t n = 0u;
    while (n < decoder->max_rx_cell_plus1 && ocelot::bitmap_get(decoder->rx_bitmap, n)) {
        ++n;
    }
    return n;
}

} // extern "C"

static ocelot_status_t stream_decoder_ingest_local_batch_mt_impl(
    ocelot_stream_decoder_t *decoder,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *mt_scratch,
    size_t mt_scratch_bytes) noexcept {
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (decoder->peel_started || decoder->reconciled) return OCELOT_BAD_STATE;
    if (num_threads == 0u) return OCELOT_INVALID_SIZE;
    if (key_count == 0u) return OCELOT_OK;
    if (!keys) return OCELOT_INVALID_INPUT;

    const uint8_t* ptr = static_cast<const uint8_t*>(keys);
    const uint32_t kb = decoder->cfg.key_bytes;
    size_t key_span_bytes = 0u;
    if (!ocelot::ArenaSlicer::mul_checked(key_count, kb, key_span_bytes)) {
        return OCELOT_INVALID_SIZE;
    }
    if (ocelot::spans_overlap(keys, key_span_bytes, decoder, decoder->init_arena_bytes)) {
        return OCELOT_INVALID_INPUT;
    }

    if (num_threads == 1u || !thread_fn || key_count < 2u) {
        return stream_decoder_ingest_local_batch_serial(decoder, keys, key_count);
    }

    uint32_t eff_threads = num_threads;
    if (static_cast<size_t>(eff_threads) > key_count) {
        eff_threads = static_cast<uint32_t>(key_count);
    }
    if (eff_threads <= 1u) {
        return stream_decoder_ingest_local_batch_serial(decoder, keys, key_count);
    }

    if (!mt_scratch) return OCELOT_INVALID_INPUT;
    if ((reinterpret_cast<uintptr_t>(mt_scratch) & (OCELOT_WORKSPACE_ALIGNMENT - 1u)) != 0u) {
        return OCELOT_UNALIGNED_ARENA;
    }
    const uint32_t aux_workers = eff_threads - 1u;
    ocelot::ArenaSlicer sz_slicer{};
    sz_slicer.init_sizing();
    (void)sz_slicer.alloc(aux_workers, sizeof(ocelot::MtWorkerSlice));
    for (uint32_t w = 0; w < aux_workers; ++w) {
        (void)sz_slicer.alloc(decoder->cfg.max_cells, decoder->spec.ram_cell_stride);
        (void)sz_slicer.alloc(64u, sizeof(ocelot::SlabCursor));
    }
    if (decoder->cfg.max_keys != 0u) {
        (void)sz_slicer.alloc(ocelot::kMtStatefulStageBytes, 1u);
    }
    size_t used_scratch_bytes = 0u;
    if (!sz_slicer.finish_bytes(used_scratch_bytes)) return OCELOT_INVALID_SIZE;
    if (mt_scratch_bytes < used_scratch_bytes) return OCELOT_BUFFER_TOO_SMALL;
    if (ocelot::spans_overlap(mt_scratch, used_scratch_bytes, decoder, decoder->init_arena_bytes) ||
        ocelot::spans_overlap(mt_scratch, used_scratch_bytes, keys, key_span_bytes)) {
        return OCELOT_INVALID_INPUT;
    }

    const size_t min_mt_keys = (decoder->cfg.max_keys != 0u)
                                   ? ocelot::kMinMtStatefulDecoderKeys
                                   : ocelot::kMinMtDecoderKeys;
    if (key_count < min_mt_keys ||
        (decoder->cfg.max_keys != 0u && decoder->local_set.slot_mask < ocelot::ArenaKeySet::kShardedMaskMin)) {
        return stream_decoder_ingest_local_batch_serial(decoder, keys, key_count);
    }

    ocelot::ArenaSlicer slicer{};
    slicer.init_arena(mt_scratch, mt_scratch_bytes);
    ocelot::MtWorkerSlice* workers = static_cast<ocelot::MtWorkerSlice*>(
        slicer.alloc(aux_workers, sizeof(ocelot::MtWorkerSlice)));
    if (slicer.overflow || !workers) return OCELOT_BUFFER_TOO_SMALL;
    for (uint32_t w = 0; w < aux_workers; ++w) {
        workers[w].cells = static_cast<uint8_t*>(
            slicer.alloc(decoder->cfg.max_cells, decoder->spec.ram_cell_stride));
        workers[w].cursors = static_cast<ocelot::SlabCursor*>(
            slicer.alloc(64u, sizeof(ocelot::SlabCursor)));
        workers[w].completed = 0u;
        if (slicer.overflow) return OCELOT_BUFFER_TOO_SMALL;
    }

    const uint32_t saved_local_num = decoder->local_set.num_keys;
    if (decoder->cfg.max_keys != 0u) {
        if (key_count > decoder->cfg.max_keys - saved_local_num) {
            return OCELOT_CAPACITY;
        }
        uint8_t* const stage_raw = static_cast<uint8_t*>(slicer.alloc(ocelot::kMtStatefulStageBytes, 1u));
        if (slicer.overflow || !stage_raw) return OCELOT_BUFFER_TOO_SMALL;

        if (decoder->local_set.tombstones > 0u) {
            if (!decoder->local_set.reindex_retained()) return OCELOT_CORRUPT;
        }

        const uint32_t ks_nw = (eff_threads > 32u) ? 32u : eff_threads;
        uint64_t* const st_hashes = reinterpret_cast<uint64_t*>(stage_raw);
        uint32_t* const st_placed = reinterpret_cast<uint32_t*>(st_hashes + 4096u);
        uint8_t* const  st_shards = reinterpret_cast<uint8_t*>(st_placed + 4096u);
        const size_t saved_max_probe = decoder->local_set.max_probe_seen;

        auto rollback_ks_all = [&]() noexcept -> bool {
            decoder->local_set.num_keys = saved_local_num;
            decoder->local_set.max_probe_seen = saved_max_probe;
            if (saved_local_num == 0u) {
                decoder->local_set.clear();
                return true;
            }
            return decoder->local_set.reindex_retained();
        };

        size_t off = 0u;
        while (off < key_count) {
            const uint32_t take = (key_count - off > 4096u) ? 4096u : static_cast<uint32_t>(key_count - off);
            ocelot::MtStreamKsChunkCtx kctx{};
            kctx.ks           = &decoder->local_set;
            kctx.src_keys     = ptr + off * kb;
            kctx.base_idx     = saved_local_num + static_cast<uint32_t>(off);
            kctx.chunk_cnt    = take;
            kctx.max_steps    = decoder->local_set.effective_probe_limit();
            kctx.hashes       = st_hashes;
            kctx.placed_slots = st_placed;
            kctx.shard_ids    = st_shards;
            kctx.expected_nw  = ks_nw;

            thread_fn(pool_ctx, ks_nw, ocelot::mt_stream_ks_hash_cb, &kctx);
            bool cb_ok = (__atomic_load_n(&kctx.bad_cb, __ATOMIC_ACQUIRE) == 0u);
            for (uint32_t w = 0u; w < ks_nw && cb_ok; ++w) {
                if (__atomic_load_n(&kctx.done[w], __ATOMIC_ACQUIRE) != 2u) cb_ok = false;
                kctx.done[w] = 0u;
            }
            if (!cb_ok) {
                (void)rollback_ks_all();
                return OCELOT_BAD_STATE;
            }

            thread_fn(pool_ctx, ks_nw, ocelot::mt_stream_ks_insert_cb, &kctx);
            cb_ok = (__atomic_load_n(&kctx.bad_cb, __ATOMIC_ACQUIRE) == 0u);
            for (uint32_t w = 0u; w < ks_nw && cb_ok; ++w) {
                if (__atomic_load_n(&kctx.done[w], __ATOMIC_ACQUIRE) != 2u) cb_ok = false;
            }
            if (!cb_ok) {
                (void)rollback_ks_all();
                return OCELOT_BAD_STATE;
            }

            bool saw_dup = false, saw_probe_cap = false;
            size_t chunk_maxp = decoder->local_set.max_probe_seen;
            for (uint32_t w = 0u; w < ks_nw; ++w) {
                if (kctx.err[w] == 1u) saw_dup = true;
                else if (kctx.err[w] == 2u) saw_probe_cap = true;
                if (kctx.max_probe[w] > chunk_maxp) chunk_maxp = kctx.max_probe[w];
            }
            if (saw_dup) {
                if (off == 0u) {
                    for (uint32_t i = 0u; i < take; ++i) {
                        if (st_placed[i] != UINT32_MAX) decoder->local_set.slots[st_placed[i]] = -1;
                    }
                    decoder->local_set.num_keys = saved_local_num;
                    decoder->local_set.max_probe_seen = saved_max_probe;
                } else {
                    if (!rollback_ks_all()) return OCELOT_CORRUPT;
                }
                return OCELOT_DUPLICATE_KEY;
            }
            if (saw_probe_cap) {
                for (uint32_t i = 0u; i < take; ++i) {
                    if (st_placed[i] != UINT32_MAX) decoder->local_set.slots[st_placed[i]] = -1;
                }
                decoder->local_set.num_keys = kctx.base_idx;
                for (uint32_t i = 0u; i < take; ++i) {
                    const ocelot_status_t ist = decoder->local_set.insert(ptr + (off + i) * kb);
                    if (ist != OCELOT_OK) {
                        const bool rok = rollback_ks_all();
                        if (!rok && ist != OCELOT_CAPACITY) return OCELOT_CORRUPT;
                        return ist;
                    }
                }
            } else {
                decoder->local_set.num_keys = kctx.base_idx + take;
                decoder->local_set.max_probe_seen = chunk_maxp;
            }
            off += take;
        }
        ptr = decoder->local_set.key_store + static_cast<size_t>(saved_local_num) * kb;
    }

    ocelot::MtDecIngestTaskCtx task{decoder, ptr, key_count, workers, eff_threads, 0u, 0u, 0u, 0u};
    thread_fn(pool_ctx, eff_threads, ocelot::mt_dec_ingest_worker_cb, &task);

    bool all_ok = (__atomic_load_n(&task.bad_callback, __ATOMIC_ACQUIRE) == 0u) &&
                  (__atomic_load_n(&task.worker0_completed, __ATOMIC_ACQUIRE) == 2u);
    for (uint32_t w = 0; w < aux_workers && all_ok; ++w) {
        if (__atomic_load_n(&workers[w].completed, __ATOMIC_ACQUIRE) != 2u) {
            all_ok = false;
        }
    }
    if (!all_ok) {
        if (__atomic_load_n(&task.worker0_completed, __ATOMIC_ACQUIRE) == 2u && task.worker0_cnt > 0u) {
            const uint8_t* w0_ptr = ptr + task.worker0_start * kb;
            ocelot::ocelot_accum_keys_into_sketch(
                &decoder->prf_ctx,
                decoder->kt,
                decoder->spec,
                decoder->cfg.flags,
                decoder->sched_id,
                decoder->cfg.max_cells,
                w0_ptr,
                task.worker0_cnt,
                +1,
                decoder->diff_cells,
                decoder->diff_vtc_lo,
                decoder->diff_vtc_hi,
                decoder->diff_pinsketch_odd,
                nullptr,
                0u,
                decoder->cursor_scratch);
            if (decoder->cfg.commitment_bytes == 32u) {
                ocelot::ocelot_commitment_accum_batch(w0_ptr, task.worker0_cnt, kb, -1, decoder->local_commit);
            }
        }
        if (decoder->cfg.max_keys != 0u) {
            decoder->local_set.num_keys = saved_local_num;
            if (saved_local_num == 0u) decoder->local_set.clear();
            else (void)decoder->local_set.reindex_retained();
        }
        return OCELOT_BAD_STATE;
    }

    for (uint32_t w = 0; w < aux_workers; ++w) {
        const ocelot::MtWorkerSlice& ws = workers[w];
        decoder->kt->cells_combine_homomorphic(
            decoder->diff_cells,
            ws.cells,
            decoder->cfg.max_cells,
            decoder->spec.ram_cell_stride,
            -1);
        ocelot::core_vtc128_accum(decoder->diff_vtc_lo, decoder->diff_vtc_hi, ws.vtc_lo, ws.vtc_hi, -1);
        for (uint32_t p_idx = 0; p_idx < 32u; ++p_idx) decoder->diff_pinsketch_odd[p_idx] ^= ws.pinsketch_odd[p_idx];
        if (decoder->cfg.commitment_bytes == 32u) {
            ocelot::core_vtc128_accum(
                decoder->local_commit[0], decoder->local_commit[1], ws.commit_acc[0], ws.commit_acc[1], +1);
            ocelot::core_vtc128_accum(
                decoder->local_commit[2], decoder->local_commit[3], ws.commit_acc[2], ws.commit_acc[3], +1);
        }
    }

    decoder->stateful_pinsketch_tried = false;
    decoder->local_keys_ingested =
        (UINT64_MAX - decoder->local_keys_ingested < key_count)
            ? UINT64_MAX
            : (decoder->local_keys_ingested + static_cast<uint64_t>(key_count));

    if (!decoder->gate_awake) {
        decoder->gate_adj_energy_lo = 0ULL;
        decoder->gate_adj_energy_hi = 0ULL;
        decoder->gate_adj_cursor = 65u;
    }

    if (decoder->rx_cell_count > 0u) {
        ocelot::clear_both_decoder_queues(decoder);
        for (uint32_t c = 0; c < decoder->max_rx_cell_plus1; ++c) {
            ocelot::enqueue_cell_if_candidate(decoder, c);
        }
    }
    return OCELOT_OK;
}

__attribute__((noinline)) static ocelot_status_t stream_decoder_step_peel_gated_impl(
    ocelot_stream_decoder_t *decoder,
    uint32_t pop_budget,
    uint32_t force_final_peel) noexcept {
    if (!decoder) return OCELOT_INVALID_INPUT;
    if (decoder->reconciled) return OCELOT_OK;
    if (decoder->capacity_exceeded) return OCELOT_CAPACITY;
    if (!decoder->anchor_received || !ocelot::bitmap_get(decoder->rx_bitmap, 0u)) {
        return OCELOT_NEED_MORE;
    }

    uint32_t rem_budget = pop_budget;
    auto check_zero_budget_no_commit = [&]() noexcept -> ocelot_status_t {
        /* R6-P1-05, R7-P1-06 & R7-P2-03: Non-committing zero-budget check across sleeping, awake, forced,
         * and energy-woken paths, preserving sticky definitive OCELOT_CORRUPT and OCELOT_STALLED! */
        if (decoder->last_vtc_commit_mismatch || decoder->saw_unverified_vanish) {
            decoder->gate_awake = true;
            return OCELOT_CORRUPT;
        }
        bool commit_mismatch = false;
        const ocelot_status_t vst0 =
            ocelot::check_vtc_barrier_no_commit(decoder, &commit_mismatch);
        const bool pinsketch_pending =
            !decoder->peel_started &&
            (decoder->cfg.flags & ocelot::kStreamWireFlagPinsketchD32) != 0u &&
            decoder->anchor_received &&
            ((decoder->cfg.max_keys == 0u)
                 ? !decoder->stateless_pinsketch_tried
                 : !decoder->stateful_pinsketch_tried);
        if (vst0 == OCELOT_CORRUPT &&
            (commit_mismatch ||
             (!ocelot::is_vanish_tentative_phantom(decoder) && !ocelot::has_untried_nonzero_pinsketch(decoder)))) {
            if (commit_mismatch) decoder->last_vtc_commit_mismatch = true;
            decoder->saw_unverified_vanish = true;
            decoder->gate_awake = true;
            return OCELOT_CORRUPT;
        }
        /* R2-P1-4: VTC readiness is independent of rx_cell_count <= 16 and PinSketch eligibility */
        const bool sleeping_vtc_ready =
            decoder->anchor_received &&
            (vst0 == OCELOT_OK || vst0 == OCELOT_CORRUPT);
        if (sleeping_vtc_ready || pinsketch_pending) {
            return OCELOT_MORE_WORK;
        }
        if (!decoder->gate_awake) {
            return OCELOT_NEED_MORE;
        }
        if (vst0 == OCELOT_OK || vst0 == OCELOT_CORRUPT) {
            return OCELOT_MORE_WORK;
        }
        if (decoder->q_head != decoder->q_tail ||
            decoder->pq_head != decoder->pq_tail ||
            decoder->recovery_phase != 0u) {
            return OCELOT_MORE_WORK;
        }
        const ocelot_status_t qst = ocelot::classify_noncommitting_quiescent_status(decoder);
        if (decoder->peel_started &&
            (decoder->cfg.flags & ocelot::kStreamWireFlagPinsketchD32) != 0u &&
            decoder->anchor_received &&
            ((decoder->cfg.max_keys == 0u) ? !decoder->stateless_pinsketch_tried : !decoder->stateful_pinsketch_tried) &&
            (decoder->rx_cell_count <= OCELOT_STREAM_PACKET0_CELLS ||
             force_final_peel != 0u ||
             qst == OCELOT_EXHAUSTED ||
             qst == OCELOT_STALLED)) {
            return OCELOT_MORE_WORK;
        }
        return qst;
    };
    auto try_packet0_algebraic_only = [&](bool sleeping_suppress_more_work) noexcept -> ocelot_status_t {
        /* R4-P1-06 + O2-02: Run 0-pop VTC check, deferring premature vanish-corrupt until untried PinSketch runs */
        const ocelot_status_t vst = ocelot::try_vtc_and_commit(decoder);
        if (vst == OCELOT_OK) {
            decoder->gate_awake = true;
            decoder->peel_started = true;
            return OCELOT_OK;
        }
        const bool defer_pin = (vst == OCELOT_CORRUPT && ocelot::has_untried_nonzero_pinsketch(decoder));
        if (vst == OCELOT_CORRUPT && !defer_pin && !ocelot::is_vanish_tentative_phantom(decoder)) {
            decoder->saw_unverified_vanish = true;
            decoder->gate_awake = true;
            return OCELOT_CORRUPT;
        }
        /* R4-P2-03: Run PinSketch + nested bounded peel strictly within rem_budget (never when rem_budget == 0) */
        if (rem_budget > 0u && (decoder->cfg.flags & ocelot::kStreamWireFlagPinsketchD32) != 0u) {
            uint64_t roots[32];
            uint32_t n_roots = 0u;
            if (ocelot::ocelot_pinsketch_solve_d32(
                    decoder->kt, decoder->diff_pinsketch_odd, roots, n_roots)) {
                if (decoder->cfg.max_keys == 0u) {
                    const ocelot_status_t sst =
                        ocelot::try_pinsketch_stateless_orient(decoder, roots, n_roots, rem_budget);
                    if (sst != OCELOT_MORE_WORK && decoder->anchor_received) {
                        decoder->stateless_pinsketch_tried = true;
                    }
                    if (sst == OCELOT_CAPACITY) decoder->capacity_exceeded = true;
                    if (sst == OCELOT_OK || sst == OCELOT_CORRUPT || sst == OCELOT_CAPACITY) {
                        decoder->gate_awake = true;
                        if (sst == OCELOT_OK) decoder->peel_started = true;
                        return sst;
                    }
                    if (defer_pin) {
                        decoder->saw_unverified_vanish = true;
                        decoder->gate_awake = true;
                        return OCELOT_CORRUPT;
                    }
                    if (!sleeping_suppress_more_work &&
                        (sst == OCELOT_MORE_WORK || sst == OCELOT_STALLED || sst == OCELOT_EXHAUSTED)) {
                        return sst;
                    }
                } else {
                    bool def_fail = false;
                    const ocelot_status_t sst = ocelot::try_pinsketch_stateful_solve(
                        decoder, roots, n_roots, def_fail, rem_budget);
                    if (sst != OCELOT_MORE_WORK) {
                        decoder->stateful_pinsketch_tried = true;
                    }
                    if (sst == OCELOT_OK || sst == OCELOT_CORRUPT || sst == OCELOT_CAPACITY) {
                        decoder->gate_awake = true;
                        if (sst == OCELOT_OK) decoder->peel_started = true;
                        return sst;
                    }
                    if (defer_pin) {
                        decoder->saw_unverified_vanish = true;
                        decoder->gate_awake = true;
                        return OCELOT_CORRUPT;
                    }
                    if (sst == OCELOT_MORE_WORK || sst == OCELOT_STALLED || sst == OCELOT_EXHAUSTED) {
                        return sst;
                    }
                }
            } else {
                if (decoder->anchor_received) {
                    if (decoder->cfg.max_keys == 0u) decoder->stateless_pinsketch_tried = true;
                    else                             decoder->stateful_pinsketch_tried = true;
                }
                if (defer_pin) {
                    decoder->saw_unverified_vanish = true;
                    decoder->gate_awake = true;
                    return OCELOT_CORRUPT;
                }
            }
        }
        return OCELOT_NEED_MORE;
    };

    auto run_awake_peel_and_algebraic = [&]() noexcept -> ocelot_status_t {
        /* Wake permanently before any mutating peel so incremental energy is never read against mutated cells */
        decoder->gate_awake = true;
        if (rem_budget == 0u) {
            return check_zero_budget_no_commit();
        }
        bool p0_tried_alg = false;
        if (!decoder->peel_started && decoder->anchor_received &&
            ((decoder->cfg.max_keys == 0u)
                 ? !decoder->stateless_pinsketch_tried
                 : !decoder->stateful_pinsketch_tried)) {
            p0_tried_alg = true;
            const ocelot_status_t p0_st = try_packet0_algebraic_only(/*sleeping_suppress_more_work=*/false);
            if (p0_st != OCELOT_NEED_MORE) {
                return p0_st;
            }
        }
        const uint32_t peeled_before_main = decoder->peeled_set.num_keys;
        uint32_t used_main = 0u;
        const ocelot_status_t pst = ocelot::step_peel_bounded_impl(decoder, rem_budget, &used_main);
        rem_budget = (used_main < rem_budget) ? (rem_budget - used_main) : 0u;
        if (pst == OCELOT_OK || pst == OCELOT_CORRUPT ||
            pst == OCELOT_CAPACITY || pst == OCELOT_MORE_WORK) {
            return pst;
        }
        /* R5-P1-05 + R2-P1-2: Resume PinSketch algebraic solve once peeling pauses/finishes ONLY when:
         *  (a) still within Packet-0 AND either PinSketch was not yet attempted this poll or peeling mutated the residual;
         *  (b) stateful decoder hit a terminal/forced boundary (EXHAUSTED/STALLED/max_cells/force) after residual mutated; or
         *  (c) full-receipt tentative-vanish recovery requires definitive PinSketch verification.
         * Never re-run degree-32 GF(2^64) PinSketch on every intermediate continuation frame during active peeling. */
        const bool peeled_mutated = (decoder->peeled_set.num_keys != peeled_before_main);
        const bool pin_untried = (decoder->cfg.max_keys == 0u)
                                     ? !decoder->stateless_pinsketch_tried
                                     : !decoder->stateful_pinsketch_tried;
        const bool allow_post_p0 =
            decoder->anchor_received &&
            (decoder->rx_cell_count <= OCELOT_STREAM_PACKET0_CELLS) &&
            (!p0_tried_alg || peeled_mutated) &&
            pin_untried;
        const bool allow_post_terminal =
            (decoder->anchor_received && pin_untried) &&
            (pst == OCELOT_EXHAUSTED || pst == OCELOT_STALLED ||
             force_final_peel != 0u || decoder->rx_cell_count >= decoder->cfg.max_cells);
        const bool allow_post_vanish =
            (decoder->saw_tentative_vanish && (decoder->rx_cell_count >= decoder->cfg.max_cells || pin_untried));
        if (pop_budget > 0u && (decoder->cfg.flags & ocelot::kStreamWireFlagPinsketchD32) != 0u &&
            (allow_post_p0 || allow_post_terminal || allow_post_vanish)) {
            uint64_t roots[32];
            uint32_t n_roots = 0u;
            if (ocelot::ocelot_pinsketch_solve_d32(
                    decoder->kt, decoder->diff_pinsketch_odd, roots, n_roots)) {
                if (decoder->cfg.max_keys == 0u) {
                    const ocelot_status_t sst =
                        ocelot::try_pinsketch_stateless_orient(decoder, roots, n_roots, rem_budget);
                    if (sst != OCELOT_MORE_WORK && decoder->anchor_received) {
                        decoder->stateless_pinsketch_tried = true;
                    }
                    if (sst == OCELOT_CAPACITY) decoder->capacity_exceeded = true;
                    if (sst == OCELOT_OK || sst == OCELOT_CORRUPT ||
                        sst == OCELOT_CAPACITY || sst == OCELOT_MORE_WORK) {
                        return sst;
                    }
                    if (decoder->saw_tentative_vanish &&
                        decoder->rx_cell_count >= decoder->cfg.max_cells) {
                        decoder->saw_unverified_vanish = true;
                        return OCELOT_CORRUPT;
                    }
                } else {
                    bool def_fail = false;
                    const ocelot_status_t sst =
                        ocelot::try_pinsketch_stateful_solve(decoder, roots, n_roots, def_fail, rem_budget);
                    if (sst != OCELOT_MORE_WORK) {
                        decoder->stateful_pinsketch_tried = true;
                    }
                    if (sst == OCELOT_OK || sst == OCELOT_CORRUPT ||
                        sst == OCELOT_CAPACITY || sst == OCELOT_MORE_WORK) {
                        return sst;
                    }
                    if (def_fail && decoder->saw_tentative_vanish &&
                        decoder->rx_cell_count >= decoder->cfg.max_cells) {
                        decoder->saw_unverified_vanish = true;
                        return OCELOT_CORRUPT;
                    }
                }
            } else {
                if (decoder->anchor_received) {
                    if (decoder->cfg.max_keys == 0u) decoder->stateless_pinsketch_tried = true;
                    else                             decoder->stateful_pinsketch_tried = true;
                }
                if (decoder->saw_tentative_vanish &&
                    decoder->rx_cell_count >= decoder->cfg.max_cells) {
                    decoder->saw_unverified_vanish = true;
                    return OCELOT_CORRUPT;
                }
            }
        }
        return pst;
    };

    if (decoder->peel_started ||
        decoder->gate_threshold_x100 == 0u ||
        decoder->gate_awake ||
        force_final_peel != 0u ||
        decoder->rx_cell_count >= decoder->cfg.max_cells ||
        decoder->rx_cell_count != decoder->max_rx_cell_plus1) {
        return run_awake_peel_and_algebraic();
    }

    auto try_sleeping_direct_work = [&]() noexcept -> ocelot_status_t {
        if (decoder->anchor_received) {
            /* R2-P1-4: Always run 0-pop VTC check independent of rx_cell_count <= 16 and PinSketch eligibility */
            const ocelot_status_t vst = ocelot::try_vtc_and_commit(decoder);
            if (vst == OCELOT_OK) {
                decoder->gate_awake = true;
                decoder->peel_started = true;
                return OCELOT_OK;
            }
            const bool defer_sleep_pin = (vst == OCELOT_CORRUPT && ocelot::has_untried_nonzero_pinsketch(decoder));
            if (vst == OCELOT_CORRUPT && !defer_sleep_pin && !ocelot::is_vanish_tentative_phantom(decoder)) {
                decoder->saw_unverified_vanish = true;
                decoder->gate_awake = true;
                return OCELOT_CORRUPT;
            }
            const bool allow_p0_alg =
                !decoder->peel_started &&
                (decoder->cfg.flags & ocelot::kStreamWireFlagPinsketchD32) != 0u &&
                ((decoder->cfg.max_keys == 0u)
                     ? !decoder->stateless_pinsketch_tried
                     : !decoder->stateful_pinsketch_tried);
            if (allow_p0_alg) {
                const ocelot_status_t p0_st = try_packet0_algebraic_only(/*sleeping_suppress_more_work=*/false);
                if (p0_st != OCELOT_NEED_MORE) {
                    return p0_st;
                }
            }
        }
        return OCELOT_NEED_MORE;
    };

    const uint32_t n = decoder->rx_cell_count;
    if (pop_budget > 0u) {
        const ocelot_status_t ds = try_sleeping_direct_work();
        if (ds != OCELOT_NEED_MORE) {
            return ds;
        }
    }
    if (n <= 65u) {
        if (pop_budget == 0u) {
            return check_zero_budget_no_commit();
        }
        return OCELOT_NEED_MORE;
    }

    const uint32_t stride = decoder->spec.ram_cell_stride;
    uint32_t u = (decoder->gate_adj_cursor < 65u) ? 65u : decoder->gate_adj_cursor;
    while (u < n) {
        const uint8_t* cu = decoder->diff_cells + static_cast<size_t>(u) * stride;
        const uint8_t* cp = cu - stride;
        const int32_t c_cur = ocelot::cell_effective_count(decoder->spec, cu);
        const int32_t c_prv = ocelot::cell_effective_count(decoder->spec, cp);
        /* 8-bit profiles wrap mod 256; 32-bit profiles subtract in int64_t (0 UB, dc2 <= (2^32-1)^2 < 2^64) */
        int64_t dc = 0;
        if (decoder->spec.is_cnt8) {
            const uint8_t diff_u8 = static_cast<uint8_t>(
                static_cast<uint32_t>(c_cur) - static_cast<uint32_t>(c_prv));
            dc = static_cast<int64_t>(static_cast<int8_t>(diff_u8));
        } else {
            dc = static_cast<int64_t>(c_cur) - static_cast<int64_t>(c_prv);
        }
        const uint64_t abs_dc = (dc < 0) ? (0ULL - static_cast<uint64_t>(dc)) : static_cast<uint64_t>(dc);
        const uint64_t dc2 = abs_dc * abs_dc; /* <= (2^32 - 1)^2 < 2^64 */
        uint64_t term_hi = 0ULL, term_lo = 0ULL;
        ocelot::mul64x64_128(dc2, static_cast<uint64_t>(u), term_hi, term_lo);
        const uint64_t new_lo = decoder->gate_adj_energy_lo + term_lo;
        const uint64_t carry  = (new_lo < decoder->gate_adj_energy_lo) ? 1ULL : 0ULL;
        decoder->gate_adj_energy_lo = new_lo;
        decoder->gate_adj_energy_hi += term_hi + carry;
        ++u;
    }
    decoder->gate_adj_cursor = u;

    /* 128-bit comparison: 100 * E <= 2 * T * (n - 65) * n (zero overflow up to T = UINT32_MAX, n = 2^24) */
    uint64_t lhs_lo_hi = 0ULL, lhs_lo = 0ULL;
    ocelot::mul64x64_128(decoder->gate_adj_energy_lo, 100ULL, lhs_lo_hi, lhs_lo);
    uint64_t lhs_hi_hi = 0ULL, lhs_hi_lo = 0ULL;
    ocelot::mul64x64_128(decoder->gate_adj_energy_hi, 100ULL, lhs_hi_hi, lhs_hi_lo);
    const uint64_t lhs_hi = lhs_lo_hi + lhs_hi_lo;
    const bool lhs_overflow128 = (lhs_hi_hi != 0ULL) || (lhs_hi < lhs_lo_hi);

    const uint64_t two_T = 2ULL * static_cast<uint64_t>(decoder->gate_threshold_x100); /* <= 2^33 - 2 */
    const uint64_t n_span = static_cast<uint64_t>(n - 65u) * static_cast<uint64_t>(n); /* <= 2^48 */
    uint64_t rhs_hi = 0ULL, rhs_lo = 0ULL;
    ocelot::mul64x64_128(two_T, n_span, rhs_hi, rhs_lo);

    if (!lhs_overflow128 && (lhs_hi < rhs_hi || (lhs_hi == rhs_hi && lhs_lo <= rhs_lo))) {
        return run_awake_peel_and_algebraic();
    }
    if (pop_budget == 0u) {
        return check_zero_budget_no_commit();
    }
    return OCELOT_NEED_MORE;
}



namespace ocelot {
namespace {

/*
 * Outlined branchless Batcher Odd-Even Mergesort (`N = 32, 64`, <= 576 B .su) for medium-`n`
 * 4B/8B key slices (`25 <= n <= 64`). Placed at TU end to preserve hot-path BTB/Op-Cache alignment.
 */
template <typename UInt, uint32_t N>
static inline void batcher_sort_pow2(UInt a[N]) noexcept {
    static_assert((N & (N - 1u)) == 0u && N >= 4u, "N must be a power of two");
    for (uint32_t p = N >> 1u; p > 0u; p >>= 1u) {
        uint32_t q = N >> 1u;
        uint32_t r = 0u;
        uint32_t d = p;
        for (;;) {
            const uint32_t limit = N - d;
            const uint32_t step  = p << 1u;
            for (uint32_t base = r; base < limit; base += step) {
                const uint32_t rem = limit - base;
                const uint32_t cnt = (rem < p) ? rem : p;
                for (uint32_t j = 0u; j < cnt; ++j) {
                    const uint32_t idx = base + j;
                    const UInt x  = a[idx];
                    const UInt y  = a[idx + d];
                    const UInt lo = (x < y) ? x : y;
                    const UInt hi = (x ^ y) ^ lo;
                    a[idx]        = lo;
                    a[idx + d]    = hi;
                }
            }
            if (q == p) break;
            d = q - p;
            q >>= 1u;
            r = p;
        }
    }
}

OCELOT_NOINLINE static void batcher_sort_small_keys_lex(uint8_t* arr, uint32_t n, uint32_t kb) noexcept {
    if (kb == 4u) {
        if (n <= 32u) {
            uint32_t buf[32];
            for (uint32_t i = 0u; i < n; ++i) buf[i] = core_load_be32(arr + static_cast<size_t>(i) * 4u);
            for (uint32_t i = n; i < 32u; ++i) buf[i] = ~uint32_t(0);
            batcher_sort_pow2<uint32_t, 32u>(buf);
            for (uint32_t i = 0u; i < n; ++i) core_store_be32(arr + static_cast<size_t>(i) * 4u, buf[i]);
            return;
        }
        uint32_t buf[64];
        for (uint32_t i = 0u; i < n; ++i) buf[i] = core_load_be32(arr + static_cast<size_t>(i) * 4u);
        for (uint32_t i = n; i < 64u; ++i) buf[i] = ~uint32_t(0);
        batcher_sort_pow2<uint32_t, 64u>(buf);
        for (uint32_t i = 0u; i < n; ++i) core_store_be32(arr + static_cast<size_t>(i) * 4u, buf[i]);
        return;
    }
    if (n <= 32u) {
        uint64_t buf[32];
        for (uint32_t i = 0u; i < n; ++i) buf[i] = core_load_be64(arr + static_cast<size_t>(i) * 8u);
        for (uint32_t i = n; i < 32u; ++i) buf[i] = ~uint64_t(0);
        batcher_sort_pow2<uint64_t, 32u>(buf);
        for (uint32_t i = 0u; i < n; ++i) core_store_be64(arr + static_cast<size_t>(i) * 8u, buf[i]);
        return;
    }
    uint64_t buf[64];
    for (uint32_t i = 0u; i < n; ++i) buf[i] = core_load_be64(arr + static_cast<size_t>(i) * 8u);
    for (uint32_t i = n; i < 64u; ++i) buf[i] = ~uint64_t(0);
    batcher_sort_pow2<uint64_t, 64u>(buf);
    for (uint32_t i = 0u; i < n; ++i) core_store_be64(arr + static_cast<size_t>(i) * 8u, buf[i]);
}

} // namespace
} // namespace ocelot

OCELOT_SWIFTPM_BASELINE_END
