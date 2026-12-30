/*
 * Ocelot Wave 2 (`OCSY` 1.0) Unified Per-ISA 6-Slot Kernel Entry Points (`Slots 10..15`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot_sync_aes_impl.hpp"
#include "ocelot_sync_gf48_impl.hpp"
#include "ocelot_sync_m4ri_impl.hpp"

#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX2_GFNI)
OCELOT_NOINLINE static void sync_gfni_dense11_key8_batch(
    const uint8_t* dc_arr, const uint64_t* w8_arr, unsigned n_keys, uint64_t* arena_acc32) noexcept
{
    __m256i acc256 = _mm256_load_si256(reinterpret_cast<const __m256i*>(arena_acc32));
    for (unsigned j = 0u; j < n_keys; ++j) {
        const uint8_t* const dc = dc_arr + j * 11u;
        const uint64_t d_lo = sync_rd_le64(dc);
        const uint32_t d_hi = static_cast<uint32_t>(dc[8]) |
                              (static_cast<uint32_t>(dc[9]) << 8u) |
                              (static_cast<uint32_t>(dc[10]) << 16u);
        const __m128i vdc  = _mm_set_epi64x(static_cast<long long>(d_hi), static_cast<long long>(d_lo));
        const __m256i vc22 = _mm256_set_m128i(_mm_unpackhi_epi8(vdc, vdc), _mm_unpacklo_epi8(vdc, vdc));
        const __m256i vp22 = _mm256_set1_epi16(static_cast<short>(w8_arr[j] >> 48u));
        acc256 = _mm256_xor_si256(acc256, _mm256_gf2p8mul_epi8(vc22, vp22));
    }
    _mm256_store_si256(reinterpret_cast<__m256i*>(arena_acc32), acc256);
}

static inline void sync_gfni_dense11_key8_flush(const uint64_t* arena_acc32, OcelotSyncAccumulators* accum) noexcept {
    OCELOT_SYNC_NO_AUTOVEC
    for (unsigned r = 0u; r < 11u; ++r) {
        const uint16_t acc16 = static_cast<uint16_t>((arena_acc32[r >> 2u] >> ((r & 3u) * 16u)) & 0xFFFFULL);
        uint16_t cur = 0u;
        memcpy(&cur, accum->dense_val[r].b, 2u);
        cur ^= acc16;
        memcpy(accum->dense_val[r].b, &cur, 2u);
    }
}
#endif

OCELOT_NOINLINE static void tu_sync_ingest_tile(
    const OcelotSyncPrpCtx* prp,
    const uint8_t* keys,
    uint32_t count,
    OcelotSyncIngestTile* tile,
    OcelotSyncAccumulators* accum) noexcept
{
    if (count == 0u) return;
    const uint32_t kb        = prp->key_bytes;
    const uint32_t pv        = prp->pv_bytes;
    const uint32_t g_head    = prp->g_head;
    const uint32_t stateless = accum->stateless;
    const uint32_t sub_vtc   = accum->subtract_vtc;

    uint64_t mod4_lo0 = 0ULL, mod4_hi0 = 0ULL;
    uint32_t mod4_lo1 = 0u,   mod4_hi1 = 0u;
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX2_GFNI)
    if (kb == 8u) memset(tile->sb_tmp[7], 0, 32u);
#endif

    uint64_t vtc0 = accum->vtc0;
    uint64_t vtc1 = accum->vtc1;
    uint32_t i = 0u;

#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES)
    if (kb == 8u) {
        uint8_t* const dc8 = reinterpret_cast<uint8_t*>(&tile->sb_tmp);
        for (; i + 8u <= count; i += 8u) {
            const uint8_t* const rptr = keys + static_cast<size_t>(i) * 8u;
            sync_vaes512_whiten_key8_x8(rptr, prp, tile->w8 + i);
            uint64_t sh0 = 0ULL, sh1 = 0ULL;
            sync_vaes512_vtc_key8_x8_sum(rptr, prp, sh0, sh1);
            if (sub_vtc) { vtc0 -= sh0; vtc1 -= sh1; }
            else         { vtc0 += sh0; vtc1 += sh1; }
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+r"(vtc0), "+r"(vtc1));
#endif
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 8u; ++j) {
                const uint64_t u48 = tile->w8[i + j] & kSyncGf48Mask;
                tile->u48[i + j] = u48;
                const uint8_t chk = sync_nonlinear_chk3(u48);
                tile->chk[i + j] = chk;
                accum->root_parity ^= 1u;
                accum->root_chk3   ^= chk;
            }
            sync_vaes512_locator_x8(tile->u48 + i, prp, tile->p2h + i, dc8);
            if (stateless) {
                OCELOT_SYNC_NO_AUTOVEC
                for (unsigned j = 0u; j < 8u; ++j) {
                    sync_stateless_mod4_step(dc8 + j * 11u, mod4_lo0, mod4_hi0, mod4_lo1, mod4_hi1);
                }
            }
            sync_gfni_dense11_key8_batch(dc8, tile->w8 + i, 8u, tile->sb_tmp[7]);
        }
    } else if (kb == 16u) {
        uint8_t* const dc8 = reinterpret_cast<uint8_t*>(&tile->sb_tmp);
        for (; i + 8u <= count; i += 8u) {
            const SyncU128Pair sh = sync_vaes512_whiten_vtc_key16_x8_sum(
                keys + static_cast<size_t>(i) * 16u, prp, tile->wbuf + static_cast<size_t>(i) * 32u);
            if (sub_vtc) { vtc0 -= sh.h0; vtc1 -= sh.h1; }
            else         { vtc0 += sh.h0; vtc1 += sh.h1; }
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+r"(vtc0), "+r"(vtc1));
#endif
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 8u; ++j) {
                const uint64_t u48 = sync_rd_le48(tile->wbuf + static_cast<size_t>(i + j) * 32u);
                tile->u48[i + j] = u48;
                const uint8_t chk = sync_nonlinear_chk3(u48);
                tile->chk[i + j] = chk;
                accum->root_parity ^= 1u;
                accum->root_chk3   ^= chk;
            }
            sync_vaes512_locator_x8(tile->u48 + i, prp, tile->p2h + i, dc8);
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 8u; ++j) {
                if (stateless) sync_stateless_mod4_step(dc8 + j * 11u, mod4_lo0, mod4_hi0, mod4_lo1, mod4_hi1);
                sync_dense11_accum_one(dc8 + j * 11u, tile->wbuf + static_cast<size_t>(i + j) * 32u + 6u, pv, 0u, accum);
            }
        }
    } else if (kb == 32u) {
        uint8_t* const dc8 = reinterpret_cast<uint8_t*>(&tile->sb_tmp);
        for (; i + 8u <= count; i += 8u) {
            uint64_t sh0a = 0ULL, sh1a = 0ULL, sh0b = 0ULL, sh1b = 0ULL;
            sync_vaes512_whiten_vtc_key32_x4_sum(keys + static_cast<size_t>(i) * 32u,      prp, tile->wbuf + static_cast<size_t>(i) * 32u,      sh0a, sh1a);
            sync_vaes512_whiten_vtc_key32_x4_sum(keys + static_cast<size_t>(i + 4u) * 32u, prp, tile->wbuf + static_cast<size_t>(i + 4u) * 32u, sh0b, sh1b);
            if (sub_vtc) { vtc0 -= (sh0a + sh0b); vtc1 -= (sh1a + sh1b); }
            else         { vtc0 += (sh0a + sh0b); vtc1 += (sh1a + sh1b); }
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+r"(vtc0), "+r"(vtc1));
#endif
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 8u; ++j) {
                const uint64_t u48 = sync_rd_le48(tile->wbuf + static_cast<size_t>(i + j) * 32u);
                tile->u48[i + j] = u48;
                const uint8_t chk = sync_nonlinear_chk3(u48);
                tile->chk[i + j] = chk;
                accum->root_parity ^= 1u;
                accum->root_chk3   ^= chk;
            }
            sync_vaes512_locator_x8(tile->u48 + i, prp, tile->p2h + i, dc8);
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 8u; ++j) {
                if (stateless) sync_stateless_mod4_step(dc8 + j * 11u, mod4_lo0, mod4_hi0, mod4_lo1, mod4_hi1);
                sync_dense11_accum_one(dc8 + j * 11u, tile->wbuf + static_cast<size_t>(i + j) * 32u + 6u, pv, 0u, accum);
            }
        }
    }
#elif defined(OCELOT_SYNC_HAS_BATCH4)
    if (kb == 8u) {
        uint8_t* const dc4 = reinterpret_cast<uint8_t*>(&tile->sb_tmp);
        for (; i + 4u <= count; i += 4u) {
            const SyncU128Pair sh = sync_v128_whiten_vtc_key8_x4(keys + static_cast<size_t>(i) * 8u, prp, tile->w8 + i);
            if (sub_vtc) { vtc0 -= sh.h0; vtc1 -= sh.h1; }
            else         { vtc0 += sh.h0; vtc1 += sh.h1; }
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+r"(vtc0), "+r"(vtc1));
#endif
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 4u; ++j) {
                const uint64_t u48 = tile->w8[i + j] & kSyncGf48Mask;
                tile->u48[i + j] = u48;
                const uint8_t chk = sync_nonlinear_chk3(u48);
                tile->chk[i + j] = chk;
                accum->root_parity ^= 1u;
                accum->root_chk3   ^= chk;
            }
            sync_v128_locator_x4(tile->u48 + i, prp, tile->p2h + i, dc4);
#if defined(OCELOT_SYNC_ISA_AVX2_GFNI)
            if (stateless) {
                OCELOT_SYNC_NO_AUTOVEC
                for (unsigned j = 0u; j < 4u; ++j) {
                    sync_stateless_mod4_step(dc4 + j * 11u, mod4_lo0, mod4_hi0, mod4_lo1, mod4_hi1);
                }
            }
            sync_gfni_dense11_key8_batch(dc4, tile->w8 + i, 4u, tile->sb_tmp[7]);
#else
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 4u; ++j) {
                if (stateless) sync_stateless_mod4_step(dc4 + j * 11u, mod4_lo0, mod4_hi0, mod4_lo1, mod4_hi1);
                uint8_t* const pay2 = reinterpret_cast<uint8_t*>(tile->sb_tmp[2]);
                const uint16_t v16 = static_cast<uint16_t>(tile->w8[i + j] >> 48u);
                memcpy(pay2, &v16, 2u);
                sync_dense11_accum_one(dc4 + j * 11u, pay2, 2u, 0u, accum);
            }
#endif
        }
    } else if (kb == 16u) {
        uint8_t* const dc4 = reinterpret_cast<uint8_t*>(&tile->sb_tmp);
        for (; i + 4u <= count; i += 4u) {
            const SyncU128Pair sh = sync_v128_whiten_vtc_key16_x4(keys + static_cast<size_t>(i) * 16u, prp, tile->wbuf + static_cast<size_t>(i) * 32u);
            if (sub_vtc) { vtc0 -= sh.h0; vtc1 -= sh.h1; }
            else         { vtc0 += sh.h0; vtc1 += sh.h1; }
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+r"(vtc0), "+r"(vtc1));
#endif
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 4u; ++j) {
                const uint64_t u48 = sync_rd_le48(tile->wbuf + static_cast<size_t>(i + j) * 32u);
                tile->u48[i + j] = u48;
                const uint8_t chk = sync_nonlinear_chk3(u48);
                tile->chk[i + j] = chk;
                accum->root_parity ^= 1u;
                accum->root_chk3   ^= chk;
            }
            sync_v128_locator_x4(tile->u48 + i, prp, tile->p2h + i, dc4);
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 4u; ++j) {
                if (stateless) sync_stateless_mod4_step(dc4 + j * 11u, mod4_lo0, mod4_hi0, mod4_lo1, mod4_hi1);
                sync_dense11_accum_one(dc4 + j * 11u, tile->wbuf + static_cast<size_t>(i + j) * 32u + 6u, pv, 0u, accum);
            }
        }
    } else if (kb == 32u) {
        uint8_t* const dc4 = reinterpret_cast<uint8_t*>(&tile->sb_tmp);
        for (; i + 4u <= count; i += 4u) {
#if defined(OCELOT_SYNC_ISA_NEON_V80)
            const uint8_t* raw = keys + static_cast<size_t>(i) * 32u;
            uint8_t* dst = tile->wbuf + static_cast<size_t>(i) * 32u;
            const SyncU128Pair sha = sync_v80_vtc32_x2(raw, prp, nullptr, nullptr);
            const SyncU128Pair shb = sync_v80_vtc32_x2(raw + 64, prp, nullptr, nullptr);
            memcpy(dst, raw, 128);
            sync_v80_feistel32_x4(dst, prp, false);
#else
            const SyncU128Pair sha = sync_v128_whiten_vtc_key32_x2(keys + static_cast<size_t>(i) * 32u,      prp, tile->wbuf + static_cast<size_t>(i) * 32u);
            const SyncU128Pair shb = sync_v128_whiten_vtc_key32_x2(keys + static_cast<size_t>(i + 2u) * 32u, prp, tile->wbuf + static_cast<size_t>(i + 2u) * 32u);
#endif
            if (sub_vtc) { vtc0 -= (sha.h0 + shb.h0); vtc1 -= (sha.h1 + shb.h1); }
            else         { vtc0 += (sha.h0 + shb.h0); vtc1 += (sha.h1 + shb.h1); }
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+r"(vtc0), "+r"(vtc1));
#endif
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 4u; ++j) {
                const uint64_t u48 = sync_rd_le48(tile->wbuf + static_cast<size_t>(i + j) * 32u);
                tile->u48[i + j] = u48;
                const uint8_t chk = sync_nonlinear_chk3(u48);
                tile->chk[i + j] = chk;
                accum->root_parity ^= 1u;
                accum->root_chk3   ^= chk;
            }
            sync_v128_locator_x4(tile->u48 + i, prp, tile->p2h + i, dc4);
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 4u; ++j) {
                if (stateless) sync_stateless_mod4_step(dc4 + j * 11u, mod4_lo0, mod4_hi0, mod4_lo1, mod4_hi1);
                sync_dense11_accum_one(dc4 + j * 11u, tile->wbuf + static_cast<size_t>(i + j) * 32u + 6u, pv, 0u, accum);
            }
        }
    }
#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    if (kb == 8u) {
        const OcelotSyncRodataTables& tbl = g_sync_tbl;
        const v128_t z0  = wasm_i8x16_const_splat(0);
        const v128_t m0f = wasm_i8x16_const_splat(0x0F);
        v128_t acc_p0 = z0, acc_p1 = z0;
        v128_t mod4_vlo = z0, mod4_vhi = z0;

        for (; i + 32u <= count; i += 32u) {
            const uint8_t* const rptr = keys + static_cast<size_t>(i) * 8u;
            sync_wasm_whiten_key8_x32(rptr, prp, tile->w8 + i);
            for (unsigned sub = 0u; sub < 32u; sub += 8u) {
                v128_t vv[8];
                sync_wasm_vtc_key8_x8(rptr + sub * 8u, prp, vv);
                uint64_t sh0 = 0ULL, sh1 = 0ULL;
                for (unsigned j = 0u; j < 8u; ++j) {
                    sh0 += wasm_u64x2_extract_lane(vv[j], 0) | 1ULL;
                    sh1 += wasm_u64x2_extract_lane(vv[j], 1) | 1ULL;
                    const uint64_t u48 = tile->w8[i + sub + j] & kSyncGf48Mask;
                    tile->u48[i + sub + j] = u48;
                    const uint8_t chk = sync_nonlinear_chk3(u48);
                    tile->chk[i + sub + j] = chk;
                    accum->root_parity ^= 1u;
                    accum->root_chk3   ^= chk;
                }
                if (sub_vtc) { vtc0 -= sh0; vtc1 -= sh1; }
                else         { vtc0 += sh0; vtc1 += sh1; }

                v128_t vdc[8];
                sync_wasm_locator_x8_vec(tile->u48 + i + sub, prp, tile->p2h + i + sub, vdc);
                for (unsigned j = 0u; j < 8u; ++j) {
                    if (stateless) {
                        mod4_vhi = wasm_v128_xor(mod4_vhi, wasm_v128_and(mod4_vlo, vdc[j]));
                        mod4_vlo = wasm_v128_xor(mod4_vlo, vdc[j]);
                    }
                    const uint64_t w  = tile->w8[i + sub + j];
                    const uint8_t  p0 = static_cast<uint8_t>((w >> 48u) & 0xFFu);
                    const uint8_t  p1 = static_cast<uint8_t>((w >> 56u) & 0xFFu);
                    const v128_t dlo  = wasm_v128_and(vdc[j], m0f);
                    const v128_t dhi  = wasm_u8x16_shr(vdc[j], 4);
                    acc_p0 = wasm_v128_xor(acc_p0, wasm_v128_xor(
                        OCELOT_WASM_SWIZZLE(wasm_v128_load(tbl.gf256_mul_lo[p0]), dlo),
                        OCELOT_WASM_SWIZZLE(wasm_v128_load(tbl.gf256_mul_hi[p0]), dhi)));
                    acc_p1 = wasm_v128_xor(acc_p1, wasm_v128_xor(
                        OCELOT_WASM_SWIZZLE(wasm_v128_load(tbl.gf256_mul_lo[p1]), dlo),
                        OCELOT_WASM_SWIZZLE(wasm_v128_load(tbl.gf256_mul_hi[p1]), dhi)));
                }
            }
        }
        for (; i + 4u <= count; i += 4u) {
            const uint8_t* const rptr = keys + static_cast<size_t>(i) * 8u;
            v128_t vv0, vv1, vv2, vv3;
            sync_wasm_vtc_key8_x2(sync_rd_le64(rptr +  0u), sync_rd_le64(rptr +  8u), prp, vv0, vv1);
            sync_wasm_vtc_key8_x2(sync_rd_le64(rptr + 16u), sync_rd_le64(rptr + 24u), prp, vv2, vv3);
            const uint64_t sh0 = (wasm_u64x2_extract_lane(vv0, 0) | 1ULL) + (wasm_u64x2_extract_lane(vv1, 0) | 1ULL) +
                                 (wasm_u64x2_extract_lane(vv2, 0) | 1ULL) + (wasm_u64x2_extract_lane(vv3, 0) | 1ULL);
            const uint64_t sh1 = (wasm_u64x2_extract_lane(vv0, 1) | 1ULL) + (wasm_u64x2_extract_lane(vv1, 1) | 1ULL) +
                                 (wasm_u64x2_extract_lane(vv2, 1) | 1ULL) + (wasm_u64x2_extract_lane(vv3, 1) | 1ULL);
            if (sub_vtc) { vtc0 -= sh0; vtc1 -= sh1; }
            else         { vtc0 += sh0; vtc1 += sh1; }

            sync_wasm_whiten_key8_x4(rptr, prp, tile->w8 + i);
            for (unsigned j = 0u; j < 4u; ++j) {
                const uint64_t u48 = tile->w8[i + j] & kSyncGf48Mask;
                tile->u48[i + j] = u48;
                const uint8_t chk = sync_nonlinear_chk3(u48);
                tile->chk[i + j] = chk;
                accum->root_parity ^= 1u;
                accum->root_chk3   ^= chk;
            }

            v128_t vdc[4];
            sync_wasm_locator_x2_vec(tile->u48[i + 0u], tile->u48[i + 1u], prp, tile->p2h + i + 0u, &vdc[0], &vdc[1]);
            sync_wasm_locator_x2_vec(tile->u48[i + 2u], tile->u48[i + 3u], prp, tile->p2h + i + 2u, &vdc[2], &vdc[3]);

            /* Commutative 4-swizzle GF(256) (0x11B) 11-row dense accumulator: p * dc[0..10] in-register! */
            for (unsigned j = 0u; j < 4u; ++j) {
                if (stateless) {
                    mod4_vhi = wasm_v128_xor(mod4_vhi, wasm_v128_and(mod4_vlo, vdc[j]));
                    mod4_vlo = wasm_v128_xor(mod4_vlo, vdc[j]);
                }
                const uint64_t w  = tile->w8[i + j];
                const uint8_t  p0 = static_cast<uint8_t>((w >> 48u) & 0xFFu);
                const uint8_t  p1 = static_cast<uint8_t>((w >> 56u) & 0xFFu);
                const v128_t dlo  = wasm_v128_and(vdc[j], m0f);
                const v128_t dhi  = wasm_u8x16_shr(vdc[j], 4);
                acc_p0 = wasm_v128_xor(acc_p0, wasm_v128_xor(
                    OCELOT_WASM_SWIZZLE(wasm_v128_load(tbl.gf256_mul_lo[p0]), dlo),
                    OCELOT_WASM_SWIZZLE(wasm_v128_load(tbl.gf256_mul_hi[p0]), dhi)));
                acc_p1 = wasm_v128_xor(acc_p1, wasm_v128_xor(
                    OCELOT_WASM_SWIZZLE(wasm_v128_load(tbl.gf256_mul_lo[p1]), dlo),
                    OCELOT_WASM_SWIZZLE(wasm_v128_load(tbl.gf256_mul_hi[p1]), dhi)));
            }
        }

        alignas(16) uint8_t b_p0[16], b_p1[16];
        wasm_v128_store(b_p0, acc_p0);
        wasm_v128_store(b_p1, acc_p1);
        for (unsigned r = 0u; r < 11u; ++r) {
            accum->dense_val[r].b[0] ^= b_p0[r];
            accum->dense_val[r].b[1] ^= b_p1[r];
        }
        if (stateless) {
            mod4_lo0 = wasm_u64x2_extract_lane(mod4_vlo, 0);
            mod4_hi0 = wasm_u64x2_extract_lane(mod4_vhi, 0);
            mod4_lo1 = wasm_u32x4_extract_lane(mod4_vlo, 2) & 0x00FFFFFFu;
            mod4_hi1 = wasm_u32x4_extract_lane(mod4_vhi, 2) & 0x00FFFFFFu;
        }
    } else if (kb == 16u) {
        uint8_t* const dc2 = reinterpret_cast<uint8_t*>(&tile->sb_tmp);
        for (; i + 2u <= count; i += 2u) {
            const SyncU128Pair sh = sync_wasm_whiten_vtc_key16_x2(
                keys + static_cast<size_t>(i) * 16u, prp, tile->wbuf + static_cast<size_t>(i) * 32u);
            if (sub_vtc) { vtc0 -= sh.h0; vtc1 -= sh.h1; }
            else         { vtc0 += sh.h0; vtc1 += sh.h1; }
            for (unsigned j = 0u; j < 2u; ++j) {
                const uint64_t u48 = sync_rd_le48(tile->wbuf + static_cast<size_t>(i + j) * 32u);
                tile->u48[i + j] = u48;
                const uint8_t chk = sync_nonlinear_chk3(u48);
                tile->chk[i + j] = chk;
                accum->root_parity ^= 1u;
                accum->root_chk3   ^= chk;
            }
            v128_t vdc0, vdc1;
            sync_wasm_locator_x2_vec(tile->u48[i], tile->u48[i + 1u], prp, tile->p2h + i, &vdc0, &vdc1);
            sync_wasm_store_dc11(vdc0, dc2 + 0u);
            sync_wasm_store_dc11(vdc1, dc2 + 11u);
            for (unsigned j = 0u; j < 2u; ++j) {
                if (stateless) sync_stateless_mod4_step(dc2 + j * 11u, mod4_lo0, mod4_hi0, mod4_lo1, mod4_hi1);
                sync_dense11_accum_one(dc2 + j * 11u, tile->wbuf + static_cast<size_t>(i + j) * 32u + 6u, pv, 0u, accum);
            }
        }
    } else if (kb == 32u) {
        uint8_t* const dc2 = reinterpret_cast<uint8_t*>(&tile->sb_tmp);
        for (; i + 8u <= count; i += 8u) {
            const SyncU128Pair sh = sync_wasm_whiten_vtc_key32_x8(
                keys + static_cast<size_t>(i) * 32u, prp, tile->wbuf + static_cast<size_t>(i) * 32u);
            if (sub_vtc) { vtc0 -= sh.h0; vtc1 -= sh.h1; }
            else         { vtc0 += sh.h0; vtc1 += sh.h1; }
            for (unsigned j = 0u; j < 8u; ++j) {
                const uint64_t u48 = sync_rd_le48(tile->wbuf + static_cast<size_t>(i + j) * 32u);
                tile->u48[i + j] = u48;
                const uint8_t chk = sync_nonlinear_chk3(u48);
                tile->chk[i + j] = chk;
                accum->root_parity ^= 1u;
                accum->root_chk3   ^= chk;
            }
            v128_t vdc[8];
            sync_wasm_locator_x8_vec(tile->u48 + i, prp, tile->p2h + i, vdc);
            for (unsigned j = 0u; j < 8u; ++j) {
                sync_wasm_store_dc11(vdc[j], dc2 + j * 11u);
                if (stateless) sync_stateless_mod4_step(dc2 + j * 11u, mod4_lo0, mod4_hi0, mod4_lo1, mod4_hi1);
                sync_dense11_accum_one(dc2 + j * 11u, tile->wbuf + static_cast<size_t>(i + j) * 32u + 6u, pv, 0u, accum);
            }
        }
        for (; i + 2u <= count; i += 2u) {
            const SyncU128Pair sh = sync_wasm_whiten_vtc_key32_x2(
                keys + static_cast<size_t>(i) * 32u, prp, tile->wbuf + static_cast<size_t>(i) * 32u);
            if (sub_vtc) { vtc0 -= sh.h0; vtc1 -= sh.h1; }
            else         { vtc0 += sh.h0; vtc1 += sh.h1; }
            for (unsigned j = 0u; j < 2u; ++j) {
                const uint64_t u48 = sync_rd_le48(tile->wbuf + static_cast<size_t>(i + j) * 32u);
                tile->u48[i + j] = u48;
                const uint8_t chk = sync_nonlinear_chk3(u48);
                tile->chk[i + j] = chk;
                accum->root_parity ^= 1u;
                accum->root_chk3   ^= chk;
            }
            v128_t vdc0, vdc1;
            sync_wasm_locator_x2_vec(tile->u48[i], tile->u48[i + 1u], prp, tile->p2h + i, &vdc0, &vdc1);
            sync_wasm_store_dc11(vdc0, dc2 + 0u);
            sync_wasm_store_dc11(vdc1, dc2 + 11u);
            for (unsigned j = 0u; j < 2u; ++j) {
                if (stateless) sync_stateless_mod4_step(dc2 + j * 11u, mod4_lo0, mod4_hi0, mod4_lo1, mod4_hi1);
                sync_dense11_accum_one(dc2 + j * 11u, tile->wbuf + static_cast<size_t>(i + j) * 32u + 6u, pv, 0u, accum);
            }
        }
    }
#endif

    OCELOT_SYNC_NO_AUTOVEC
    for (; i < count; ++i) {
        const uint8_t* const kptr = keys + static_cast<size_t>(i) * kb;
        const SyncU128Pair hv = sync_vtc128_one(kptr, kb, prp);
        if (sub_vtc) { vtc0 -= hv.h0; vtc1 -= hv.h1; }
        else         { vtc0 += hv.h0; vtc1 += hv.h1; }
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(vtc0), "+r"(vtc1));
#endif

        uint64_t u48 = 0ULL;
        uint8_t* const dc  = reinterpret_cast<uint8_t*>(&tile->sb_tmp);
        if (kb == 8u) {
            const uint64_t w = sync_whiten_key8_one(sync_rd_le64(kptr), prp);
            tile->w8[i] = w;
            u48 = w & kSyncGf48Mask;
            tile->u48[i] = u48;
            sync_locator_hashes_one(u48, prp, &tile->p2h[i], dc);
            if (stateless) sync_stateless_mod4_step(dc, mod4_lo0, mod4_hi0, mod4_lo1, mod4_hi1);
            uint8_t* const pay2 = reinterpret_cast<uint8_t*>(tile->sb_tmp[2]);
            const uint16_t v16 = static_cast<uint16_t>(w >> 48u);
            memcpy(pay2, &v16, 2u);
            sync_dense11_accum_one(dc, pay2, 2u, 0u, accum);
        } else {
            uint8_t* const wdst = tile->wbuf + static_cast<size_t>(i) * 32u;
            sync_whiten_wide_one(kptr, kb, prp, wdst);
            u48 = sync_rd_le48(wdst);
            tile->u48[i] = u48;
            sync_locator_hashes_one(u48, prp, &tile->p2h[i], dc);
            if (stateless) sync_stateless_mod4_step(dc, mod4_lo0, mod4_hi0, mod4_lo1, mod4_hi1);
            sync_dense11_accum_one(dc, wdst + 6u, pv, 0u, accum);
        }
        const uint8_t chk = sync_nonlinear_chk3(u48);
        tile->chk[i] = chk;
        accum->root_parity ^= 1u;
        accum->root_chk3   ^= chk;
    }

    accum->vtc0 = vtc0;
    accum->vtc1 = vtc1;
    if (stateless) {
        sync_stateless_mod4_flush(mod4_lo0, mod4_hi0, mod4_lo1, mod4_hi1, accum);
    }
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX2_GFNI)
    if (kb == 8u) {
        sync_gfni_dense11_key8_flush(tile->sb_tmp[7], accum);
    }
#endif

#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512)
    sync_stage_b_zmm(tile, count, g_head, accum);
#else
    sync_stage_b_generic(tile, count, g_head, accum);
#endif
}

OCELOT_NOINLINE static void tu_sync_locator_batch(
    const OcelotSyncPrpCtx* prp,
    const uint64_t* locators,
    uint32_t count,
    uint64_t* coords,
    uint8_t* coeff11) noexcept
{
    uint32_t i = 0u;
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES)
    for (; i + 8u <= count; i += 8u) {
        sync_vaes512_locator_x8(
            locators + i,
            prp,
            coords ? (coords + i) : nullptr,
            coeff11 ? (coeff11 + static_cast<size_t>(i) * 11u) : nullptr);
    }
#elif defined(OCELOT_SYNC_HAS_BATCH4)
    for (; i + 4u <= count; i += 4u) {
        sync_v128_locator_x4(
            locators + i,
            prp,
            coords ? (coords + i) : nullptr,
            coeff11 ? (coeff11 + static_cast<size_t>(i) * 11u) : nullptr);
    }
#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    for (; i + 8u <= count; i += 8u) {
        v128_t vdc[8];
        sync_wasm_locator_x8_vec(
            locators + i, prp,
            coords ? (coords + i) : nullptr,
            coeff11 ? vdc : nullptr);
        if (coeff11) {
            for (unsigned j = 0u; j < 8u; ++j) {
                sync_wasm_store_dc11(vdc[j], coeff11 + static_cast<size_t>(i + j) * 11u);
            }
        }
    }
    for (; i + 2u <= count; i += 2u) {
        v128_t vdc0, vdc1;
        sync_wasm_locator_x2_vec(
            locators[i], locators[i + 1u], prp,
            coords ? (coords + i) : nullptr,
            coeff11 ? &vdc0 : nullptr,
            coeff11 ? &vdc1 : nullptr);
        if (coeff11) {
            sync_wasm_store_dc11(vdc0, coeff11 + static_cast<size_t>(i) * 11u);
            sync_wasm_store_dc11(vdc1, coeff11 + static_cast<size_t>(i + 1u) * 11u);
        }
    }
#endif
    for (; i < count; ++i) {
        sync_locator_hashes_one(
            locators[i],
            prp,
            coords ? &coords[i] : nullptr,
            coeff11 ? (coeff11 + static_cast<size_t>(i) * 11u) : nullptr);
    }
}

OCELOT_NOINLINE static void tu_sync_recover_tile(
    const OcelotSyncPrpCtx* prp,
    const uint64_t* locators,
    const uint8_t* payload,
    uint32_t payload_stride,
    uint32_t count,
    uint8_t* raw_keys,
    uint64_t* hash0,
    uint64_t* hash1) noexcept
{
    const uint32_t kb = prp->key_bytes;
    const uint32_t pv = prp->pv_bytes;
    uint32_t i = 0u;

#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES)
    if (kb == 8u) {
        for (; i + 8u <= count; i += 8u) {
            uint64_t wk8[8], rk8[8];
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 8u; ++j) {
                const uint8_t* const p = payload + static_cast<size_t>(i + j) * payload_stride;
                const uint16_t v16 = static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8u);
                wk8[j] = (locators[i + j] & kSyncGf48Mask) | (static_cast<uint64_t>(v16) << 48u);
            }
            sync_vaes512_unwhiten_key8_x8(wk8, prp, rk8);
            memcpy(raw_keys + static_cast<size_t>(i) * 8u, rk8, 64u);
            sync_vaes512_vtc_key8_x8(rk8, prp, hash0 + i, hash1 + i);
        }
    } else if (kb == 16u) {
        for (; i + 8u <= count; i += 8u) {
            uint8_t* const dst = raw_keys + static_cast<size_t>(i) * 16u;
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 8u; ++j) {
                sync_wr_le48(dst + j * 16u, locators[i + j] & kSyncGf48Mask);
                memcpy(dst + j * 16u + 6u, payload + static_cast<size_t>(i + j) * payload_stride, 10u);
            }
            sync_vaes512_unwhiten_vtc_key16_x8(dst, prp, dst, hash0 + i, hash1 + i);
        }
    } else if (kb == 32u) {
        for (; i + 4u <= count; i += 4u) {
            uint8_t* const dst = raw_keys + static_cast<size_t>(i) * 32u;
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 4u; ++j) {
                sync_wr_le48(dst + j * 32u, locators[i + j] & kSyncGf48Mask);
                memcpy(dst + j * 32u + 6u, payload + static_cast<size_t>(i + j) * payload_stride, 26u);
            }
            sync_vaes512_unwhiten_vtc_key32_x4(dst, prp, dst, hash0 + i, hash1 + i);
        }
    }
#elif defined(OCELOT_SYNC_HAS_BATCH4)
    if (kb == 8u) {
        for (; i + 4u <= count; i += 4u) {
            uint8_t* const dst = raw_keys + static_cast<size_t>(i) * 8u;
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 4u; ++j) {
                const uint8_t* const p = payload + static_cast<size_t>(i + j) * payload_stride;
                const uint16_t v16 = static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8u);
                sync_wr_le64(dst + j * 8u, (locators[i + j] & kSyncGf48Mask) | (static_cast<uint64_t>(v16) << 48u));
            }
            sync_v128_unwhiten_vtc_key8_x4(dst, prp, dst, hash0 + i, hash1 + i);
        }
    } else if (kb == 16u) {
        for (; i + 4u <= count; i += 4u) {
            uint8_t* const dst = raw_keys + static_cast<size_t>(i) * 16u;
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 4u; ++j) {
                sync_wr_le48(dst + j * 16u, locators[i + j] & kSyncGf48Mask);
                memcpy(dst + j * 16u + 6u, payload + static_cast<size_t>(i + j) * payload_stride, 10u);
            }
            sync_v128_unwhiten_vtc_key16_x4(dst, prp, dst, hash0 + i, hash1 + i);
        }
    } else if (kb == 32u) {
#if defined(OCELOT_SYNC_ISA_NEON_V80)
        constexpr unsigned width = 4;
#else
        constexpr unsigned width = 2;
#endif
        for (; i + width <= count; i += width) {
            uint8_t* const dst = raw_keys + static_cast<size_t>(i) * 32u;
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < width; ++j) {
                sync_wr_le48(dst + j * 32u, locators[i + j] & kSyncGf48Mask);
                memcpy(dst + j * 32u + 6u, payload + static_cast<size_t>(i + j) * payload_stride, 26u);
            }
#if defined(OCELOT_SYNC_ISA_NEON_V80)
            sync_v80_feistel32_x4(dst, prp, true);
            sync_v80_vtc32_x2(dst, prp, hash0 + i, hash1 + i);
            sync_v80_vtc32_x2(dst + 64, prp, hash0 + i + 2, hash1 + i + 2);
#else
            sync_v128_unwhiten_vtc_key32_x2(dst, prp, dst, hash0 + i, hash1 + i);
#endif
        }
    }
#elif defined(OCELOT_SYNC_ISA_WASM_SIMD128)
    if (kb == 8u) {
        for (; i + 32u <= count; i += 32u) {
            uint8_t* const dst = raw_keys + static_cast<size_t>(i) * 8u;
            for (unsigned j = 0u; j < 32u; ++j) {
                const uint8_t* const p = payload + static_cast<size_t>(i + j) * payload_stride;
                const uint16_t v16 = static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8u);
                sync_wr_le64(dst + j * 8u, (locators[i + j] & kSyncGf48Mask) | (static_cast<uint64_t>(v16) << 48u));
            }
            sync_wasm_unwhiten_key8_x32(dst, prp, dst);
            for (unsigned sub = 0u; sub < 32u; sub += 8u) {
                v128_t vv[8];
                sync_wasm_vtc_key8_x8(dst + sub * 8u, prp, vv);
                for (unsigned j = 0u; j < 8u; ++j) {
                    hash0[i + sub + j] = wasm_u64x2_extract_lane(vv[j], 0) | 1ULL;
                    hash1[i + sub + j] = wasm_u64x2_extract_lane(vv[j], 1) | 1ULL;
                }
            }
        }
        for (; i + 4u <= count; i += 4u) {
            uint8_t* const dst = raw_keys + static_cast<size_t>(i) * 8u;
            for (unsigned j = 0u; j < 4u; ++j) {
                const uint8_t* const p = payload + static_cast<size_t>(i + j) * payload_stride;
                const uint16_t v16 = static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8u);
                sync_wr_le64(dst + j * 8u, (locators[i + j] & kSyncGf48Mask) | (static_cast<uint64_t>(v16) << 48u));
            }
            sync_wasm_unwhiten_key8_x4(dst, prp, dst);
            v128_t vv0, vv1, vv2, vv3;
            sync_wasm_vtc_key8_x2(sync_rd_le64(dst +  0u), sync_rd_le64(dst +  8u), prp, vv0, vv1);
            sync_wasm_vtc_key8_x2(sync_rd_le64(dst + 16u), sync_rd_le64(dst + 24u), prp, vv2, vv3);
            hash0[i + 0u] = wasm_u64x2_extract_lane(vv0, 0) | 1ULL; hash1[i + 0u] = wasm_u64x2_extract_lane(vv0, 1) | 1ULL;
            hash0[i + 1u] = wasm_u64x2_extract_lane(vv1, 0) | 1ULL; hash1[i + 1u] = wasm_u64x2_extract_lane(vv1, 1) | 1ULL;
            hash0[i + 2u] = wasm_u64x2_extract_lane(vv2, 0) | 1ULL; hash1[i + 2u] = wasm_u64x2_extract_lane(vv2, 1) | 1ULL;
            hash0[i + 3u] = wasm_u64x2_extract_lane(vv3, 0) | 1ULL; hash1[i + 3u] = wasm_u64x2_extract_lane(vv3, 1) | 1ULL;
        }
    } else if (kb == 16u) {
        for (; i + 2u <= count; i += 2u) {
            uint8_t* const dst = raw_keys + static_cast<size_t>(i) * 16u;
            for (unsigned j = 0u; j < 2u; ++j) {
                sync_wr_le48(dst + j * 16u, locators[i + j] & kSyncGf48Mask);
                memcpy(dst + j * 16u + 6u, payload + static_cast<size_t>(i + j) * payload_stride, 10u);
            }
            sync_wasm_unwhiten_vtc_key16_x2(dst, prp, dst, hash0 + i, hash1 + i);
        }
    } else if (kb == 32u) {
        for (; i + 8u <= count; i += 8u) {
            uint8_t* const dst = raw_keys + static_cast<size_t>(i) * 32u;
            for (unsigned j = 0u; j < 8u; ++j) {
                sync_wr_le48(dst + j * 32u, locators[i + j] & kSyncGf48Mask);
                memcpy(dst + j * 32u + 6u, payload + static_cast<size_t>(i + j) * payload_stride, 26u);
            }
            sync_wasm_unwhiten_vtc_key32_x8(dst, prp, dst, hash0 + i, hash1 + i);
        }
        for (; i + 2u <= count; i += 2u) {
            uint8_t* const dst = raw_keys + static_cast<size_t>(i) * 32u;
            for (unsigned j = 0u; j < 2u; ++j) {
                sync_wr_le48(dst + j * 32u, locators[i + j] & kSyncGf48Mask);
                memcpy(dst + j * 32u + 6u, payload + static_cast<size_t>(i + j) * payload_stride, 26u);
            }
            sync_wasm_unwhiten_vtc_key32_x2(dst, prp, dst, hash0 + i, hash1 + i);
        }
    }
#endif

    OCELOT_SYNC_NO_AUTOVEC
    for (; i < count; ++i) {
        const uint64_t u48 = locators[i] & kSyncGf48Mask;
        const uint8_t* const p = payload + static_cast<size_t>(i) * payload_stride;
        uint8_t* const rdst = raw_keys + static_cast<size_t>(i) * kb;
        if (kb == 8u) {
            const uint16_t v16 = static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8u);
            const uint64_t rk  = sync_unwhiten_key8_one(u48 | (static_cast<uint64_t>(v16) << 48u), prp);
            sync_wr_le64(rdst, rk);
        } else {
            sync_wr_le48(rdst, u48);
            memcpy(rdst + 6u, p, pv);
            sync_unwhiten_wide_one(rdst, kb, prp, rdst);
        }
        const SyncU128Pair hv = sync_vtc128_one(rdst, kb, prp);
        hash0[i] = hv.h0;
        hash1[i] = hv.h1;
    }
}

#include "ocelot_v2_kernels_impl.hpp"
