/*
 * WebAssembly SIMD128 Haar tree operations. Included in the WASM kernel TU.
 * Copyright (c) 2026 Christopher A. Taylor. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

void wasm_scatter_p1(SyncSketch& sk, const OcelotSyncIngestTile& tile, uint32_t n) noexcept {
    const uint32_t shift = 48u - sk.plan.p1_depth;
    for (uint32_t i = 0; i < n; ++i) {
        const v128_t tail = wasm_u64x2_make(tile.u5[i], tile.chk[i]);
        for (unsigned t = 0; t < 2; ++t) {
            const uint64_t u = t ? tile.ut[i] : tile.u48[i];
            SyncP1LeafNode& leaf = sk.p1_leaves[t][u >> shift];
            const v128_t head = wasm_u64x2_make(u, tile.u3[i]);
            wasm_v128_store(&leaf.s1_t, wasm_v128_xor(wasm_v128_load(&leaf.s1_t), head));
            wasm_v128_store(&leaf.s5, wasm_v128_xor(wasm_v128_load(&leaf.s5), tail));
        }
    }
}

// Each worker owns a contiguous subtree. Read both children before the
// in-place butterfly, including the left child that aliases parent zero.
void wasm_rollup_p1(SyncSketch& sk, uint32_t tree, uint32_t sub, uint32_t top) noexcept {
    const uint32_t depth = sk.plan.p1_depth;
    SyncP1LeafNode* a = sk.p1_leaves[tree] + (sub << (depth - top));
    for (uint32_t h = depth; h > top; --h) {
        const uint32_t parents = 1u << (h - top - 1u);
        const uint32_t base = (1u << (h - 1u)) + sub * parents;
        const v128_t mask = wasm_u64x2_make((1ULL << (48u - h)) - 1, kSyncGf48Mask);
        for (uint32_t j = 0; j < parents; ++j) {
            const auto& l = a[2 * j];
            const auto& r = a[2 * j + 1];
            const v128_t x = wasm_v128_load(&l.s1_t), y = wasm_v128_load(&l.s5);
            const v128_t px = wasm_v128_xor(x, wasm_v128_load(&r.s1_t));
            const v128_t py = wasm_v128_xor(y, wasm_v128_load(&r.s5));
            const uint32_t index = 2 * (base + j) - 2 + tree;
            if (index < sk.plan.S) {
                uint8_t* dst = sk.split_log + 19u * index;
                // Pack three 48-bit fields and a masked check byte, exactly 19 bytes.
                wasm_v128_store(dst, wasm_i8x16_shuffle(wasm_v128_and(x, mask), y,
                    0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13, 16, 17, 18, 19));
                wasm_v128_store16_lane(dst + 16, y, 2);
                dst[18] = wasm_u8x16_extract_lane(y, 8) & sync_split_chk_mask(h);
            }
            wasm_v128_store(&a[j].s1_t, px);
            wasm_v128_store(&a[j].s5, py);
        }
    }
}

// Plane 2 stores packed payloads but pads tree nodes to 16 or 32 bytes.
// Load exactly 10 or 26 bytes once per dirty slot. Zero vector padding
// keeps the separate mod-4 counter intact across repeated bucket hits.
template<unsigned P>
static void wasm_glob_buckets_wide(const SyncSketch& sk, uint32_t tbl, uint32_t count,
                                   uint32_t shift, size_t tree_bytes, uint8_t* leaves) noexcept {
    constexpr unsigned stride = P == 10 ? 16 : 32;
    for (uint32_t g = 0; g < kSyncP2Groups; ++g) {
        const size_t base = (g * kSyncP2Tables + tbl) * kSyncP2Slots;
        for (uint32_t w = 0; w < kSyncP2Slots; w += 64) {
            uint64_t mask = sk.p2_dirty[(base + w) >> 6];
            while (mask) {
                const uint32_t slot = w + sync_ctz64(mask);
                mask &= mask - 1;
                const uint8_t* p = sk.p2_slots + (base + slot) * P;
                const v128_t tail = wasm_v128_load16_lane(p + P - 2, wasm_v128_load64_zero(p + P - 10), 4);
                const v128_t head = P == 26 ? wasm_v128_load(p) : tail;
                const uint8_t c = sk.plan.s ? sk.p2_cnt4[base + slot] : 0;
                for (uint32_t d = 0; d < 3; ++d) {
                    const uint64_t triple = sync_p2_glob_triple(g, tbl, slot, d);
                    for (uint32_t i = 0; i < count; ++i) {
                        const uint32_t idx = (triple >> (i * kSyncGlobDepth)) & (kSyncGlobLeaves - 1u);
                        uint8_t* dst = leaves + i * tree_bytes + (idx >> shift) * stride;
                        wasm_v128_store(dst, wasm_v128_xor(wasm_v128_load(dst), head));
                        if constexpr (P == 26)
                            wasm_v128_store(dst + 16, wasm_v128_xor(wasm_v128_load(dst + 16), tail));
                        if (sk.plan.s) dst[P] = (dst[P] + c) & 3u;
                    }
                }
            }
        }
    }
}

void wasm_glob_buckets(const SyncSketch& sk, uint32_t tbl, uint32_t count,
                       uint32_t shift, size_t tree_bytes, uint8_t* leaves) noexcept {
    if (sk.plan.P == 10) wasm_glob_buckets_wide<10>(sk, tbl, count, shift, tree_bytes, leaves);
    else wasm_glob_buckets_wide<26>(sk, tbl, count, shift, tree_bytes, leaves);
}
