/*
 * Ocelot Wave 2 (`OCSY` 1.0) Unified Per-ISA 6-Slot Kernel Entry Points (`Slots 10..15`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot_sync_aes_impl.hpp"
#include "ocelot_sync_gf48_impl.hpp"
#include "ocelot_sync_m4ri_impl.hpp"

/* ==========================================================================
 * Slot 10: `tu_sync_ingest_tile` (Stage A + Stage B + 11-Row GF(256) 0x11B Dense MAC)
 * ========================================================================== */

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

    uint32_t i = 0u;

#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES)
    if (kb == 8u) {
        uint8_t dc8[8 * 11];
        for (; i + 8u <= count; i += 8u) {
            const uint8_t* const rptr = keys + static_cast<size_t>(i) * 8u;
            sync_vaes512_whiten_key8_x8(rptr, prp, tile->w8 + i);
            uint64_t sh0 = 0ULL, sh1 = 0ULL;
            sync_vaes512_vtc_key8_x8_sum(rptr, prp, sh0, sh1);
            if (sub_vtc) { accum->vtc0 -= sh0; accum->vtc1 -= sh1; }
            else         { accum->vtc0 += sh0; accum->vtc1 += sh1; }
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
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 8u; ++j) {
                uint8_t pay2[2];
                const uint16_t v16 = static_cast<uint16_t>(tile->w8[i + j] >> 48u);
                memcpy(pay2, &v16, 2u);
                sync_dense11_accum_one(dc8 + j * 11u, pay2, 2u, stateless, accum);
            }
        }
    } else if (kb == 32u) {
        uint8_t dc8[8 * 11];
        for (; i + 8u <= count; i += 8u) {
            uint64_t sh0a = 0ULL, sh1a = 0ULL, sh0b = 0ULL, sh1b = 0ULL;
            sync_vaes512_whiten_vtc_key32_x4_sum(keys + static_cast<size_t>(i) * 32u,      prp, tile->wbuf + static_cast<size_t>(i) * 32u,      sh0a, sh1a);
            sync_vaes512_whiten_vtc_key32_x4_sum(keys + static_cast<size_t>(i + 4u) * 32u, prp, tile->wbuf + static_cast<size_t>(i + 4u) * 32u, sh0b, sh1b);
            if (sub_vtc) { accum->vtc0 -= (sh0a + sh0b); accum->vtc1 -= (sh1a + sh1b); }
            else         { accum->vtc0 += (sh0a + sh0b); accum->vtc1 += (sh1a + sh1b); }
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
                sync_dense11_accum_one(dc8 + j * 11u, tile->wbuf + static_cast<size_t>(i + j) * 32u + 6u, pv, stateless, accum);
            }
        }
    }
#elif defined(OCELOT_SYNC_ISA_AVX2_GFNI)
    if (kb == 8u) {
        for (; i + 4u <= count; i += 4u) {
            sync_vaes256_whiten_key8_x4(keys + static_cast<size_t>(i) * 8u, prp, tile->w8 + i);
            OCELOT_SYNC_NO_AUTOVEC
            for (unsigned j = 0u; j < 4u; ++j) {
                const SyncU128Pair hv = sync_vtc128_one(keys + static_cast<size_t>(i + j) * 8u, 8u, prp);
                if (sub_vtc) { accum->vtc0 -= hv.h0; accum->vtc1 -= hv.h1; }
                else         { accum->vtc0 += hv.h0; accum->vtc1 += hv.h1; }
                const uint64_t u48 = tile->w8[i + j] & kSyncGf48Mask;
                tile->u48[i + j] = u48;
                const uint8_t chk = sync_nonlinear_chk3(u48);
                tile->chk[i + j] = chk;
                accum->root_parity ^= 1u;
                accum->root_chk3   ^= chk;
                uint8_t dc[11];
                sync_locator_hashes_one(u48, prp, &tile->p2h[i + j], dc);
                uint8_t pay2[2];
                const uint16_t v16 = static_cast<uint16_t>(tile->w8[i + j] >> 48u);
                memcpy(pay2, &v16, 2u);
                sync_dense11_accum_one(dc, pay2, 2u, stateless, accum);
            }
        }
    }
#endif

    /* Canonical Stage-A cleanup / general path for remaining keys */
    uint64_t vtc0 = accum->vtc0;
    uint64_t vtc1 = accum->vtc1;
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
        uint8_t dc[11];
        if (kb == 8u) {
            const uint64_t w = sync_whiten_key8_one(sync_rd_le64(kptr), prp);
            tile->w8[i] = w;
            u48 = w & kSyncGf48Mask;
            tile->u48[i] = u48;
            sync_locator_hashes_one(u48, prp, &tile->p2h[i], dc);
            uint8_t pay2[2];
            const uint16_t v16 = static_cast<uint16_t>(w >> 48u);
            memcpy(pay2, &v16, 2u);
            sync_dense11_accum_one(dc, pay2, 2u, stateless, accum);
        } else {
            uint8_t* const wdst = tile->wbuf + static_cast<size_t>(i) * 32u;
            sync_whiten_wide_one(kptr, kb, prp, wdst);
            u48 = sync_rd_le48(wdst);
            tile->u48[i] = u48;
            sync_locator_hashes_one(u48, prp, &tile->p2h[i], dc);
            sync_dense11_accum_one(dc, wdst + 6u, pv, stateless, accum);
        }
        const uint8_t chk = sync_nonlinear_chk3(u48);
        tile->chk[i] = chk;
        accum->root_parity ^= 1u;
        accum->root_chk3   ^= chk;
    }

    accum->vtc0 = vtc0;
    accum->vtc1 = vtc1;

    /* Stage B: GF(2^48) (0x2D) G12 / G24 odd-moment power chain + Tree-1 ut */
#if defined(OCELOT_SYNC_ISA_AVX512_GFNI_VAES) || defined(OCELOT_SYNC_ISA_AVX512)
    sync_stage_b_zmm(tile, count, g_head, accum);
#else
    sync_stage_b_generic(tile, count, g_head, accum);
#endif
}

/* ==========================================================================
 * Slot 11: `tu_sync_locator_batch` (Plane-2 Coordinates & 11-Row GF(256) Coeffs)
 * ========================================================================== */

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
#endif
    for (; i < count; ++i) {
        sync_locator_hashes_one(
            locators[i],
            prp,
            coords ? &coords[i] : nullptr,
            coeff11 ? (coeff11 + static_cast<size_t>(i) * 11u) : nullptr);
    }
}

/* ==========================================================================
 * Slot 15: `tu_sync_recover_tile` (Inverse Feistel Unwhiten + Odd-Forced DualVtc128)
 * ========================================================================== */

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
