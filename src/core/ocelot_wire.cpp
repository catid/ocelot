/*
 * Ocelot Wire Cell Serialization & Frame Packing Across All 9 Coded-Cell Profiles
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Strictly zero SIMD intrinsics, zero floating-point, zero heap allocations.
 */

#include "ocelot_core_internal.hpp"

namespace ocelot {

static inline void pack_le24(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
}

static inline uint32_t unpack_le24(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16);
}

/*
 * RAM cell layout invariant (`spec.ram_cell_stride` in {16, 32, 48, 80}):
 *   - SINGLETON_13B / 16B (`stride = 16`): [0:wx0] [8:tag32] [12:cnt32]
 *   - PAIR3_21B / 20B / 24B (`stride = 32`): [0:wx0] [8:s3] [16:pad0] [24:tag32] [28:cnt32]
 *   - KEY128_24B (`stride = 32`): [0:wx0] [8:x1] [16:pad0] [24:tag32] [28:cnt32]
 *   - KEY128_PAIR3 (`stride = 48`): [0:wx0] [8:x1] [16:s3] [24:m1] [32:pad0] [40:tag32] [44:cnt32]
 *   - KEY256_40B (`stride = 48`): [0:wx0] [8:x1] [16:x2] [24:x3] [32:pad0] [40:tag32] [44:cnt32]
 *   - KEY256_PAIR3 (`stride = 80`): [0..56: wx0,x1,x2,x3,s3,m1,m2,m3] [64:pad0] [72:tag32] [76:cnt32]
 */
namespace {

enum WireTailKind : uint32_t {
    kWireTailTag24Cnt8  = 0u,
    kWireTailTag32Cnt8  = 1u,
    kWireTailTag32Cnt32 = 2u
};

template <uint32_t XorWords, uint32_t Stride, uint32_t WireBytes, WireTailKind TailKind>
static void pack_cells_fast(
    const uint8_t* __restrict cell,
    uint32_t cell_count,
    uint8_t* __restrict out) noexcept {
    constexpr uint32_t kXorBytes = XorWords * 8u;
    for (uint32_t i = 0; i < cell_count; ++i, cell += Stride, out += WireBytes) {
        for (uint32_t w = 0; w < XorWords; ++w) {
            uint64_t val = 0ULL;
            memcpy(&val, cell + w * 8u, sizeof(uint64_t));
            core_store_le64(out + w * 8u, val);
        }
        uint32_t tag = 0u;
        int32_t cnt = 0;
        memcpy(&tag, cell + Stride - 8u, sizeof(uint32_t));
        memcpy(&cnt, cell + Stride - 4u, sizeof(int32_t));

        if constexpr (TailKind == kWireTailTag24Cnt8) {
            pack_le24(out + kXorBytes, tag);
            out[kXorBytes + 3u] = static_cast<uint8_t>(static_cast<uint32_t>(cnt) & 0xFFu);
        } else if constexpr (TailKind == kWireTailTag32Cnt8) {
            core_store_le32(out + kXorBytes, tag);
            out[kXorBytes + 4u] = static_cast<uint8_t>(static_cast<uint32_t>(cnt) & 0xFFu);
        } else {
            core_store_le32(out + kXorBytes, tag);
            core_store_le32(out + kXorBytes + 4u, static_cast<uint32_t>(cnt));
        }
    }
}

template <uint32_t XorWords, uint32_t Stride, uint32_t WireBytes, WireTailKind TailKind>
static void unpack_cells_fast(
    const uint8_t* __restrict in,
    uint32_t cell_count,
    uint8_t* __restrict cell) noexcept {
    constexpr uint32_t kXorBytes = XorWords * 8u;
    for (uint32_t i = 0; i < cell_count; ++i, in += WireBytes, cell += Stride) {
        for (uint32_t w = 0; w < XorWords; ++w) {
            uint64_t cur = 0ULL;
            memcpy(&cur, cell + w * 8u, sizeof(uint64_t));
            cur ^= core_load_le64(in + w * 8u);
            memcpy(cell + w * 8u, &cur, sizeof(uint64_t));
        }
        uint32_t cur_tag = 0u;
        uint32_t cur_cnt = 0u;
        memcpy(&cur_tag, cell + Stride - 8u, sizeof(uint32_t));
        memcpy(&cur_cnt, cell + Stride - 4u, sizeof(uint32_t));

        uint32_t add_tag = 0u;
        uint32_t add_cnt = 0u;
        if constexpr (TailKind == kWireTailTag24Cnt8) {
            add_tag = unpack_le24(in + kXorBytes);
            add_cnt = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(in[kXorBytes + 3u])));
        } else if constexpr (TailKind == kWireTailTag32Cnt8) {
            add_tag = core_load_le32(in + kXorBytes);
            add_cnt = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(in[kXorBytes + 4u])));
        } else {
            add_tag = core_load_le32(in + kXorBytes);
            add_cnt = core_load_le32(in + kXorBytes + 4u);
        }

        cur_tag += add_tag;
        cur_cnt += add_cnt;
        memcpy(cell + Stride - 8u, &cur_tag, sizeof(uint32_t));
        memcpy(cell + Stride - 4u, &cur_cnt, sizeof(uint32_t));
    }
}

} // namespace

void ocelot_pack_cells_to_wire(
    const ProfileSpec& spec,
    const uint8_t* src_ram_cells,
    uint32_t cell_count,
    uint8_t* dst_wire) noexcept {
    switch (spec.wire_cell_bytes) {
        case 21u: pack_cells_fast<2u, 32u, 21u, kWireTailTag32Cnt8>(src_ram_cells, cell_count, dst_wire); return;
        case 20u: pack_cells_fast<2u, 32u, 20u, kWireTailTag24Cnt8>(src_ram_cells, cell_count, dst_wire); return;
        case 24u: pack_cells_fast<2u, 32u, 24u, kWireTailTag32Cnt32>(src_ram_cells, cell_count, dst_wire); return;
        case 13u: pack_cells_fast<1u, 16u, 13u, kWireTailTag32Cnt8>(src_ram_cells, cell_count, dst_wire); return;
        case 16u: pack_cells_fast<1u, 16u, 16u, kWireTailTag32Cnt32>(src_ram_cells, cell_count, dst_wire); return;
        case 37u: pack_cells_fast<4u, 48u, 37u, kWireTailTag32Cnt8>(src_ram_cells, cell_count, dst_wire); return;
        case 40u: pack_cells_fast<4u, 48u, 40u, kWireTailTag32Cnt32>(src_ram_cells, cell_count, dst_wire); return;
        case 69u: pack_cells_fast<8u, 80u, 69u, kWireTailTag32Cnt8>(src_ram_cells, cell_count, dst_wire); return;
        default: break;
    }
    const uint32_t stride = spec.ram_cell_stride;
    const uint32_t wb = spec.wire_cell_bytes;
    const uint32_t xor_words = (wb >= 69u) ? 8u :
                               (wb >= 37u) ? 4u :
                               (wb >= 20u) ? 2u : 1u;
    const uint32_t xor_bytes = xor_words * 8u;

    for (uint32_t i = 0; i < cell_count; ++i) {
        const uint8_t* cell = src_ram_cells + static_cast<size_t>(i) * stride;
        uint8_t* out = dst_wire + static_cast<size_t>(i) * wb;

        for (uint32_t w = 0; w < xor_words; ++w) {
            uint64_t val = 0ULL;
            memcpy(&val, cell + w * 8u, sizeof(uint64_t));
            core_store_le64(out + w * 8u, val);
        }

        uint32_t tag = 0u;
        int32_t cnt = 0;
        memcpy(&tag, cell + stride - 8u, sizeof(uint32_t));
        memcpy(&cnt, cell + stride - 4u, sizeof(int32_t));

        if (spec.tag_mask == 0x00FFFFFFu) {
            pack_le24(out + xor_bytes, tag);
            out[xor_bytes + 3u] = static_cast<uint8_t>(static_cast<uint32_t>(cnt) & 0xFFu);
        } else if (spec.is_cnt8) {
            core_store_le32(out + xor_bytes, tag);
            out[xor_bytes + 4u] = static_cast<uint8_t>(static_cast<uint32_t>(cnt) & 0xFFu);
        } else {
            core_store_le32(out + xor_bytes, tag);
            core_store_le32(out + xor_bytes + 4u, static_cast<uint32_t>(cnt));
        }
    }
}

void ocelot_unpack_and_accum_wire_cells(
    const ProfileSpec& spec,
    const uint8_t* src_wire,
    uint32_t cell_count,
    uint8_t* io_ram_cells) noexcept {
    switch (spec.wire_cell_bytes) {
        case 21u: unpack_cells_fast<2u, 32u, 21u, kWireTailTag32Cnt8>(src_wire, cell_count, io_ram_cells); return;
        case 20u: unpack_cells_fast<2u, 32u, 20u, kWireTailTag24Cnt8>(src_wire, cell_count, io_ram_cells); return;
        case 24u: unpack_cells_fast<2u, 32u, 24u, kWireTailTag32Cnt32>(src_wire, cell_count, io_ram_cells); return;
        case 13u: unpack_cells_fast<1u, 16u, 13u, kWireTailTag32Cnt8>(src_wire, cell_count, io_ram_cells); return;
        case 16u: unpack_cells_fast<1u, 16u, 16u, kWireTailTag32Cnt32>(src_wire, cell_count, io_ram_cells); return;
        case 37u: unpack_cells_fast<4u, 48u, 37u, kWireTailTag32Cnt8>(src_wire, cell_count, io_ram_cells); return;
        case 40u: unpack_cells_fast<4u, 48u, 40u, kWireTailTag32Cnt32>(src_wire, cell_count, io_ram_cells); return;
        case 69u: unpack_cells_fast<8u, 80u, 69u, kWireTailTag32Cnt8>(src_wire, cell_count, io_ram_cells); return;
        default: break;
    }
    const uint32_t stride = spec.ram_cell_stride;
    const uint32_t wb = spec.wire_cell_bytes;
    const uint32_t xor_words = (wb >= 69u) ? 8u :
                               (wb >= 37u) ? 4u :
                               (wb >= 20u) ? 2u : 1u;
    const uint32_t xor_bytes = xor_words * 8u;

    for (uint32_t i = 0; i < cell_count; ++i) {
        const uint8_t* in = src_wire + static_cast<size_t>(i) * wb;
        uint8_t* cell = io_ram_cells + static_cast<size_t>(i) * stride;

        for (uint32_t w = 0; w < xor_words; ++w) {
            uint64_t cur = 0ULL;
            memcpy(&cur, cell + w * 8u, sizeof(uint64_t));
            cur ^= core_load_le64(in + w * 8u);
            memcpy(cell + w * 8u, &cur, sizeof(uint64_t));
        }

        uint32_t cur_tag = 0u;
        uint32_t cur_cnt = 0u;
        memcpy(&cur_tag, cell + stride - 8u, sizeof(uint32_t));
        memcpy(&cur_cnt, cell + stride - 4u, sizeof(uint32_t));

        uint32_t add_tag = 0u;
        uint32_t add_cnt = 0u;
        if (spec.tag_mask == 0x00FFFFFFu) {
            add_tag = unpack_le24(in + xor_bytes);
            add_cnt = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(in[xor_bytes + 3u])));
        } else if (spec.is_cnt8) {
            add_tag = core_load_le32(in + xor_bytes);
            add_cnt = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(in[xor_bytes + 4u])));
        } else {
            add_tag = core_load_le32(in + xor_bytes);
            add_cnt = core_load_le32(in + xor_bytes + 4u);
        }

        cur_tag += add_tag;
        cur_cnt += add_cnt;
        memcpy(cell + stride - 8u, &cur_tag, sizeof(uint32_t));
        memcpy(cell + stride - 4u, &cur_cnt, sizeof(uint32_t));
    }
}

} // namespace ocelot
