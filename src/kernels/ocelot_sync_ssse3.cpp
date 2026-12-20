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

#if defined(__PCLMUL__) || defined(__AES__) || defined(__SSE4_1__) || defined(__AVX__) || defined(__GFNI__)
#  error "Pure-SSSE3 synchronization TU compiled with forbidden PCLMUL/AES/SSE4/AVX/GFNI flags!"
#endif

#include "../internal/ocelot_kernels.hpp"
#include "../internal/ocelot_sync_tables.hpp"
#include <tmmintrin.h>
#include <string.h>

namespace ocelot {
namespace {
namespace sync_ssse3_pure {

#define OCELOT_SYNC_ISA_SSSE3_PURE 1
#include "ocelot_sync_generic_impl.hpp"
#undef OCELOT_SYNC_ISA_SSSE3_PURE

} // namespace sync_ssse3_pure
} // namespace

static const OcelotKernelTable kSyncSsse3PureKernels = {
    OCELOT_ISA_SSSE3,
    "SSSE3",
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    &sync_ssse3_pure::tu_sync_ingest_tile,
    &sync_ssse3_pure::tu_sync_locator_batch,
    &sync_ssse3_pure::tu_sync_bch3_batch,
    &sync_ssse3_pure::tu_sync_binary_factor,
    &sync_ssse3_pure::tu_sync_binary_backsub,
    &sync_ssse3_pure::tu_sync_recover_tile,
};

const OcelotKernelTable* ocelot_get_sync_kernels_ssse3_pure() noexcept {
    return &kSyncSsse3PureKernels;
}

} // namespace ocelot
