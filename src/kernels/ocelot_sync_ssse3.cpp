/*
 * Ocelot Wave 2 (`OCSY` 1.0) Isolated Pure-SSSE3 Synchronization Kernel TU
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Scoped flags: -mssse3 -mno-pclmul -mno-aes -mno-sse4.1 -mno-sse4.2
 *               -mno-avx -mno-avx2 -mno-avx512f -mno-gfni -mno-vaes -mno-vpclmulqdq
 *               -mno-bmi -mno-bmi2 -mno-lzcnt -mno-popcnt
 * Strictly 0 PCLMULQDQ, 0 AES-NI, 0 SSE4, 0 VEX/EVEX.
 */

#if !defined(OCELOT_SWIFTPM) && (defined(__PCLMUL__) || defined(__AES__) || defined(__SSE4_1__) || defined(__AVX__) || defined(__GFNI__))
#  error "Pure-SSSE3 synchronization TU compiled with forbidden PCLMUL/AES/SSE4/AVX/GFNI flags!"
#endif

#include "../internal/ocelot_kernels.hpp"
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#include "../internal/ocelot_sync_tables.hpp"
#include <tmmintrin.h>
#include <string.h>

#if defined(__clang__)
#  pragma clang attribute push(__attribute__((target("ssse3,no-pclmul,no-aes,no-sse4.1,no-sse4.2,no-avx,no-avx2,no-avx512f,no-gfni,no-vaes,no-vpclmulqdq,no-bmi,no-bmi2,no-lzcnt,no-popcnt"))), apply_to=function)
#endif

namespace ocelot {
namespace {
namespace sync_ssse3_pure {

static inline void tu_v2_gf64_mul_batch(const uint64_t* a, const uint64_t* b, uint64_t* out, size_t n) noexcept { ocelot_get_kernels_scalar()->gf64_mul_batch(a, b, out, n); }
#define OCELOT_SYNC_ISA_SSSE3_PURE 1
#include "ocelot_sync_generic_impl.hpp"
#undef OCELOT_SYNC_ISA_SSSE3_PURE

static void sync_ssse3_scalar_prf_eval_batch(
    const OcelotPrfCtx* ctx, const void* keys, size_t count,
    uint64_t* out_prng_lo, uint64_t* out_prng_hi, uint32_t* out_tag32_odd,
    uint64_t* out_whitened_x0, uint64_t* io_vtc_lo, uint64_t* io_vtc_hi,
    int32_t vtc_sign) noexcept {
    ocelot_get_kernels_scalar()->prf_eval_batch(
        ctx, keys, count, out_prng_lo, out_prng_hi, out_tag32_odd,
        out_whitened_x0, io_vtc_lo, io_vtc_hi, vtc_sign);
}

static void sync_ssse3_scalar_splitmix64_step_batch(
    uint64_t* io_state, const uint64_t* inc_odd, uint64_t* out_rand, size_t count) noexcept {
    ocelot_get_kernels_scalar()->splitmix64_step_batch(io_state, inc_odd, out_rand, count);
}

static void sync_ssse3_scalar_gf64_mul_batch(
    const uint64_t* a, const uint64_t* b, uint64_t* out, size_t count) noexcept {
    ocelot_get_kernels_scalar()->gf64_mul_batch(a, b, out, count);
}

static void sync_ssse3_scalar_gf64_cube_batch(
    const uint64_t* x, uint64_t* out_x3, size_t count) noexcept {
    ocelot_get_kernels_scalar()->gf64_cube_batch(x, out_x3, count);
}

static void sync_ssse3_scalar_gf64_artin_schreier_batch(
    const uint64_t* h, uint64_t* out_u, uint8_t* out_valid, size_t count) noexcept {
    ocelot_get_kernels_scalar()->gf64_artin_schreier_batch(h, out_u, out_valid, count);
}

static void sync_ssse3_scalar_gf64_pinsketch_accum_d32(
    const uint64_t* x, size_t count, uint64_t syndromes_odd[32]) noexcept {
    ocelot_get_kernels_scalar()->gf64_pinsketch_accum_d32(x, count, syndromes_odd);
}

static void sync_ssse3_scalar_gf64_mul_scalar_xor_batch(
    uint64_t scalar_c, const uint64_t* src, uint64_t* io_dst, size_t count) noexcept {
    ocelot_get_kernels_scalar()->gf64_mul_scalar_xor_batch(scalar_c, src, io_dst, count);
}

static void sync_ssse3_scalar_cells_combine_homomorphic(
    void* dst_cells, const void* src_cells, size_t cell_count,
    uint32_t cell_stride_bytes, int32_t sign) noexcept {
    ocelot_get_kernels_scalar()->cells_combine_homomorphic(
        dst_cells, src_cells, cell_count, cell_stride_bytes, sign);
}

static void sync_ssse3_scalar_ingest_q24_stream(
    const OcelotPrfCtx* prf_ctx, const void* keys, size_t key_count, int32_t sign,
    uint32_t sched_id, uint32_t max_cells, uint32_t cell_stride_bytes,
    uint32_t upper_limbs, uint32_t want_pinsketch,
    uint8_t* io_cells, uint64_t* io_vtc_lo, uint64_t* io_vtc_hi,
    uint64_t* io_pinsketch_odd) noexcept {
    ocelot_get_kernels_scalar()->ingest_q24_stream(
        prf_ctx, keys, key_count, sign, sched_id, max_cells, cell_stride_bytes,
        upper_limbs, want_pinsketch,
        io_cells, io_vtc_lo, io_vtc_hi, io_pinsketch_odd);
}

static void sync_ssse3_ingest_tile_dispatch(
    const OcelotSyncPrpCtx* prp, const uint8_t* keys, uint32_t count,
    OcelotSyncIngestTile* tile, OcelotSyncAccumulators* accum) noexcept {
    if (prp && prp->key_bytes == 8u) {
        ocelot_get_kernels_scalar()->sync_ingest_tile(prp, keys, count, tile, accum);
        return;
    }
    tu_sync_ingest_tile(prp, keys, count, tile, accum);
}

} // namespace sync_ssse3_pure
} // namespace

static constexpr OcelotKernelTable kSyncSsse3PureKernels = {
    OCELOT_ISA_SSSE3,
    "SSSE3",
    &sync_ssse3_pure::sync_ssse3_scalar_prf_eval_batch,
    &sync_ssse3_pure::sync_ssse3_scalar_splitmix64_step_batch,
    &sync_ssse3_pure::sync_ssse3_scalar_gf64_mul_batch,
    &sync_ssse3_pure::sync_ssse3_scalar_gf64_cube_batch,
    &sync_ssse3_pure::sync_ssse3_scalar_gf64_artin_schreier_batch,
    &sync_ssse3_pure::sync_ssse3_scalar_gf64_pinsketch_accum_d32,
    &sync_ssse3_pure::sync_ssse3_scalar_gf64_mul_scalar_xor_batch,
    &sync_ssse3_pure::sync_ssse3_scalar_cells_combine_homomorphic,
    &sync_ssse3_pure::sync_ssse3_scalar_ingest_q24_stream,
    &sync_ssse3_pure::sync_ssse3_ingest_tile_dispatch,
    &sync_ssse3_pure::tu_sync_locator_batch,
    &sync_ssse3_pure::tu_sync_bch3_batch,
    &sync_ssse3_pure::tu_sync_binary_factor,
    &sync_ssse3_pure::tu_sync_binary_backsub,
    &sync_ssse3_pure::tu_sync_recover_tile,
    &sync_ssse3_pure::tu_kv_moments_batch,
    &sync_ssse3_pure::tu_kv_cells_xor_purity_scan,
    &sync_ssse3_pure::tu_page_digest_tags_syndromes,
    &sync_ssse3_pure::tu_page_cauchy0x11d_apply_64b,
};
static_assert(ocelot_kernel_table_complete(kSyncSsse3PureKernels), "kSyncSsse3PureKernels must populate all 19 kernel slots");

const OcelotKernelTable* ocelot_get_sync_kernels_ssse3_pure() noexcept {
    return &kSyncSsse3PureKernels;
}

} // namespace ocelot

#if defined(__clang__)
#  pragma clang attribute pop
#endif
#endif /* defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86) */
