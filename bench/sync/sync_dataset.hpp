/*
 * Deterministic Set-Reconciliation Workload Generator for Wave 2 (`ocelot_sync_*`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef OCELOT_BENCH_SYNC_DATASET_HPP
#define OCELOT_BENCH_SYNC_DATASET_HPP

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace ocelot_bench_sync {

static inline uint64_t splitmix64_step(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31u);
}

struct SyncWorkload {
    uint32_t key_bytes = 8u;
    uint32_t n_shared  = 0u;
    uint32_t d_remote  = 0u;
    uint32_t d_local   = 0u;
    std::vector<uint8_t> remote_keys;
    std::vector<uint8_t> local_keys;        /* unsorted or shuffled */
    std::vector<uint8_t> local_keys_sorted; /* sorted ascending for BORROW_SORTED */
    std::vector<uint8_t> exp_remote_only;   /* sorted ascending */
    std::vector<uint8_t> exp_local_only;    /* sorted ascending */
};

static inline void sort_records(uint8_t* base, size_t count, uint32_t kb) {
    if (count <= 1u) return;
    if (kb == 8u) {
        std::vector<uint64_t> tmp(count);
        for (size_t i = 0u; i < count; ++i) {
            uint64_t v = 0ULL;
            std::memcpy(&v, base + i * 8u, 8u);
            /* Byte-swap to big-endian so integer sort == lexicographic memcmp sort! */
            tmp[i] = __builtin_bswap64(v);
        }
        std::sort(tmp.begin(), tmp.end());
        for (size_t i = 0u; i < count; ++i) {
            const uint64_t v = __builtin_bswap64(tmp[i]);
            std::memcpy(base + i * 8u, &v, 8u);
        }
        return;
    }
    std::vector<uint32_t> ord(count);
    for (size_t i = 0u; i < count; ++i) ord[i] = static_cast<uint32_t>(i);
    std::sort(ord.begin(), ord.end(), [base, kb](uint32_t a, uint32_t b) {
        return std::memcmp(base + static_cast<size_t>(a) * kb,
                           base + static_cast<size_t>(b) * kb, kb) < 0;
    });
    std::vector<uint8_t> out(count * kb);
    for (size_t i = 0u; i < count; ++i) {
        std::memcpy(out.data() + i * kb, base + static_cast<size_t>(ord[i]) * kb, kb);
    }
    std::memcpy(base, out.data(), out.size());
}

static inline SyncWorkload generate_workload(
    uint64_t seed,
    uint32_t key_bytes,
    uint32_t n_base,
    uint32_t d_total,
    uint32_t remote_pct /* 0..100 */)
{
    SyncWorkload wl;
    wl.key_bytes = key_bytes;
    wl.d_remote  = static_cast<uint32_t>((static_cast<uint64_t>(d_total) * remote_pct + 50ULL) / 100ULL);
    if (wl.d_remote > d_total) wl.d_remote = d_total;
    wl.d_local   = d_total - wl.d_remote;
    const uint32_t max_side = (wl.d_remote > wl.d_local) ? wl.d_remote : wl.d_local;
    wl.n_shared  = (n_base > max_side) ? (n_base - max_side) : 0u;

    const size_t n_rem = static_cast<size_t>(wl.n_shared) + wl.d_remote;
    const size_t n_loc = static_cast<size_t>(wl.n_shared) + wl.d_local;
    wl.remote_keys.resize(n_rem * key_bytes);
    wl.local_keys.resize(n_loc * key_bytes);
    wl.exp_remote_only.resize(static_cast<size_t>(wl.d_remote) * key_bytes);
    wl.exp_local_only.resize(static_cast<size_t>(wl.d_local) * key_bytes);

    uint64_t st = seed ^ (static_cast<uint64_t>(key_bytes) << 40u) ^ (static_cast<uint64_t>(d_total) << 12u);
    auto write_rec = [&](uint8_t* dst, uint64_t domain, uint32_t idx) {
        /* Embed 2-bit domain + 30-bit index into bijective SplitMix64 preimage so all keys across A U B are 100% collision-free */
        uint64_t pre = (domain << 60u) | static_cast<uint64_t>(idx + 1u) | ((seed & 0x0FFFFFFFULL) << 32u);
        uint64_t w0 = splitmix64_step(pre);
        std::memcpy(dst, &w0, 8u);
        for (uint32_t w = 1u; w * 8u < key_bytes; ++w) {
            uint64_t wn = splitmix64_step(st);
            std::memcpy(dst + w * 8u, &wn, 8u);
        }
    };

    for (uint32_t i = 0u; i < wl.n_shared; ++i) {
        write_rec(wl.remote_keys.data() + static_cast<size_t>(i) * key_bytes, 1ULL, i);
        std::memcpy(wl.local_keys.data() + static_cast<size_t>(i) * key_bytes,
                    wl.remote_keys.data() + static_cast<size_t>(i) * key_bytes, key_bytes);
    }
    for (uint32_t i = 0u; i < wl.d_remote; ++i) {
        uint8_t* dst = wl.remote_keys.data() + static_cast<size_t>(wl.n_shared + i) * key_bytes;
        write_rec(dst, 2ULL, i);
        std::memcpy(wl.exp_remote_only.data() + static_cast<size_t>(i) * key_bytes, dst, key_bytes);
    }
    for (uint32_t i = 0u; i < wl.d_local; ++i) {
        uint8_t* dst = wl.local_keys.data() + static_cast<size_t>(wl.n_shared + i) * key_bytes;
        write_rec(dst, 3ULL, i);
        std::memcpy(wl.exp_local_only.data() + static_cast<size_t>(i) * key_bytes, dst, key_bytes);
    }

    sort_records(wl.exp_remote_only.data(), wl.d_remote, key_bytes);
    sort_records(wl.exp_local_only.data(), wl.d_local, key_bytes);
    wl.local_keys_sorted = wl.local_keys;
    sort_records(wl.local_keys_sorted.data(), n_loc, key_bytes);
    return wl;
}

} // namespace ocelot_bench_sync

#endif /* OCELOT_BENCH_SYNC_DATASET_HPP */
