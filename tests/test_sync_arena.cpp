/*
 * Wave 2 Arena Memory Budget (< 16 MiB through d=100,000 & 8T), Alignment & Zero-Heap-Alloc Suite
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot.h"
#include "internal/ocelot_sync_internal.hpp"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <vector>

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::exit(1); \
    } \
} while (0)

static std::atomic<bool> g_trap_alloc{false};
static std::atomic<uint64_t> g_alloc_violations{0};

void* operator new(std::size_t sz) {
    if (g_trap_alloc.load(std::memory_order_acquire)) {
        g_alloc_violations.fetch_add(1u, std::memory_order_relaxed);
    }
    void* p = std::malloc(sz ? sz : 1u);
    if (!p) std::abort();
    return p;
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }

int main() {
    using namespace ocelot;

    /* 1. Verify Blueprint Section 3.5 strict < 16 MiB (16,777,216 B) 8-worker total decoder memory
     *    through d = 100,000 across 8B, 16B, and 32B in both borrowed-sorted stateful and stateless modes! */
    const uint32_t kbs[3] = {8u, 16u, 32u};
    for (uint32_t ki = 0u; ki < 3u; ++ki) {
        const uint32_t kb = kbs[ki];
        for (uint32_t stateless = 0u; stateless < 2u; ++stateless) {
            ocelot_sync_config_t cfg{};
            CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.key_bytes = kb;
            cfg.max_diff = 100000u;
            if (stateless) {
                cfg.max_keys = 0u;
                cfg.flags = 0u;
            } else {
                cfg.max_keys = 1000000u;
                cfg.flags = OCELOT_SYNC_FLAG_BORROW_SORTED;
            }
            size_t ews = 0u, dws = 0u, emt8 = 0u, dmt8 = 0u;
            CHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
            CHECK(ocelot_sync_encoder_mt_scratch_bytes(&cfg, 8u, &emt8) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_mt_scratch_bytes(&cfg, 8u, &dmt8) == OCELOT_OK);
            CHECK((ews % 64u) == 0u && (dws % 64u) == 0u);
            CHECK(emt8 == 7u * 131072u);
            CHECK(dmt8 == 7u * 262144u);
            /* Total 8-worker bounded decode working memory D8 = dec_ws + 7 * 256 KiB < 16 MiB! */
            const size_t d8_total = dws + dmt8;
            std::printf("  [d=100k %2uB %s] enc_ws=%.2f MiB, dec_ws=%.2f MiB, dec_8T_total=%.2f MiB (%zu B)\n",
                        kb, stateless ? "stateless" : "borrowed ",
                        static_cast<double>(ews) / 1048576.0,
                        static_cast<double>(dws) / 1048576.0,
                        static_cast<double>(d8_total) / 1048576.0,
                        d8_total);
            CHECK(d8_total < 16777216u);
        }
    }

    /* 2. Alignment & undersized buffer rejection + zero-heap-allocation hot-path verification */
    {
        ocelot_sync_config_t cfg{};
        CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.key_bytes = 32u;
        cfg.max_keys = 128u;
        cfg.max_diff = 64u;
        size_t ews = 0u, dws = 0u, emt2 = 0u, dmt2 = 0u;
        CHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_mt_scratch_bytes(&cfg, 2u, &emt2) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_mt_scratch_bytes(&cfg, 2u, &dmt2) == OCELOT_OK);

        void* eraw = std::malloc(ews + 128u);
        void* draw = std::malloc(dws + 128u);
        void* emraw = std::malloc(emt2 + 128u);
        void* dmraw = std::malloc(dmt2 + 128u);
        CHECK(eraw && draw && emraw && dmraw);
        uint8_t* ea = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(eraw) + 63u) & ~uintptr_t(63u));
        uint8_t* da = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(draw) + 63u) & ~uintptr_t(63u));
        uint8_t* ema = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(emraw) + 63u) & ~uintptr_t(63u));
        uint8_t* dma = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(dmraw) + 63u) & ~uintptr_t(63u));

        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        /* Misaligned & undersized workspaces MUST fail closed */
        CHECK(ocelot_sync_encoder_init(&cfg, ea + 1u, ews, &enc) == OCELOT_UNALIGNED_ARENA);
        CHECK(ocelot_sync_decoder_init(&cfg, da + 32u, dws, &dec) == OCELOT_UNALIGNED_ARENA);
        CHECK(ocelot_sync_encoder_init(&cfg, ea, ews - 1u, &enc) == OCELOT_BUFFER_TOO_SMALL);
        CHECK(ocelot_sync_decoder_init(&cfg, da, dws - 1u, &dec) == OCELOT_BUFFER_TOO_SMALL);

        uint8_t rem_k[16 * 32]{}, loc_k[14 * 32]{}, out_r[8 * 32]{}, out_l[8 * 32]{}, frame[1408]{};
        for (uint32_t i = 0u; i < 10u; ++i) {
            rem_k[i * 32u] = static_cast<uint8_t>(i + 1u);
            loc_k[i * 32u] = static_cast<uint8_t>(i + 1u);
        }
        for (uint32_t i = 0u; i < 6u; ++i) rem_k[(10u + i) * 32u] = static_cast<uint8_t>(100u + i);
        for (uint32_t i = 0u; i < 4u; ++i) loc_k[(10u + i) * 32u] = static_cast<uint8_t>(200u + i);

        auto inline_pool = [](void*, uint32_t nt, ocelot_task_fn_t fn, void* ctx) {
            for (uint32_t t = 0u; t < nt; ++t) fn(ctx, t, nt);
        };

        g_trap_alloc.store(true, std::memory_order_release);
        CHECK(ocelot_sync_encoder_init(&cfg, ea, ews, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da, dws, &dec) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch_mt(enc, rem_k, 16u, 2u, inline_pool, nullptr, ema, emt2) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch_mt(dec, loc_k, 14u, 2u, inline_pool, nullptr, dma, dmt2) == OCELOT_OK);
        ocelot_status_t st = OCELOT_NEED_MORE;
        for (uint32_t f = 0u; f < 32u && st == OCELOT_NEED_MORE; ++f) {
            size_t flen = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
            st = ocelot_sync_decoder_decode_mt(dec, nullptr, 0u, 2u, inline_pool, nullptr, dma, dmt2);
        }
        size_t rn = 0u, ln = 0u;
        CHECK(st == OCELOT_OK);
        CHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == 6u && ln == 4u);
        CHECK(ocelot_sync_decoder_extract_diff(dec, out_r, rn, out_l, ln) == OCELOT_OK);
        g_trap_alloc.store(false, std::memory_order_release);
        CHECK(g_alloc_violations.load(std::memory_order_relaxed) == 0ULL);

        std::free(eraw);
        std::free(draw);
        std::free(emraw);
        std::free(dmraw);
    }

    /* O-5 & O-11: Corrupted full SyncLocalKeyIndex terminates boundedly with OCELOT_CORRUPT (zero infinite loops),
     * and async non-blocking thread_fn fails closed instead of reading popped stack context. */
    {
        ocelot_sync_config_t cfg{};
        CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.key_bytes = 8u;
        cfg.max_keys  = 16u;
        cfg.max_diff  = 16u;
        cfg.mtu_bytes = 512u;
        size_t dws = 0u;
        CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        void* draw = std::malloc(dws + 128u);
        CHECK(draw != nullptr);
        uint8_t* da = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(draw) + 63u) & ~uintptr_t(63u));
        ocelot_sync_decoder_t* dec = nullptr;
        CHECK(ocelot_sync_decoder_init(&cfg, da, dws, &dec) == OCELOT_OK);
        /* Corrupt all owned_index.occupied[] slots to 1u: contains() and insert_batch_transactional() must terminate in <= cap+1 probes */
        auto* impl = reinterpret_cast<ocelot::SyncDecoder*>(dec);
        CHECK(impl->owned_index.occupied != nullptr && impl->owned_index.cap_mask > 0u);
        std::memset(impl->owned_index.occupied, 1, impl->owned_index.cap_mask + 1u);
        uint8_t probe_k[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        CHECK(!impl->owned_index.contains(probe_k));
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec, probe_k, 1u) == OCELOT_CORRUPT);

        /* Verify broken non-joining thread_fn (runs 0 of 2 workers before returning) fails closed with OCELOT_BAD_STATE */
        ocelot_sync_config_t ecfg = cfg;
        ecfg.max_keys = 0u;
        size_t ews = 0u, emt2 = 0u;
        CHECK(ocelot_sync_encoder_workspace_bytes(&ecfg, &ews) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_mt_scratch_bytes(&ecfg, 2u, &emt2) == OCELOT_OK);
        void* eraw = std::malloc(ews + 128u);
        void* emraw = std::malloc(emt2 + 128u);
        CHECK(eraw && emraw);
        uint8_t* ea = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(eraw) + 63u) & ~uintptr_t(63u));
        uint8_t* ema = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(emraw) + 63u) & ~uintptr_t(63u));
        ocelot_sync_encoder_t* enc = nullptr;
        CHECK(ocelot_sync_encoder_init(&ecfg, ea, ews, &enc) == OCELOT_OK);
        auto broken_async_pool = [](void*, uint32_t, ocelot_task_fn_t, void*) {};
        uint8_t* many_k = static_cast<uint8_t*>(std::calloc(4096u, 8u));
        CHECK(many_k != nullptr);
        for (uint32_t i = 0u; i < 4096u; ++i) std::memcpy(many_k + i * 8u, &i, 4u);
        CHECK(ocelot_sync_encoder_ingest_batch_mt(enc, many_k, 4096u, 2u, broken_async_pool, nullptr, ema, emt2) == OCELOT_BAD_STATE);
        std::free(many_k);
        std::free(eraw);
        std::free(emraw);
        std::free(draw);
    }

    std::puts("PASS: test_sync_arena (D8 < 16 MiB @ d=100k, 64B alignment/undersize guards, O-5/O-11 hardening & 0 hot-path heap allocs)");
    return 0;
}
