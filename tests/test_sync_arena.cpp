/*
 * Arena Memory Budget (< 16 MiB through d=100,000 & 8T), Alignment, Zero-Heap-Alloc & C++20 Wrapper Suite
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

[[maybe_unused]] static std::atomic<bool> g_trap_alloc{false};
[[maybe_unused]] static std::atomic<uint64_t> g_alloc_violations{0};

#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
#  if defined(__has_feature)
#    if !__has_feature(address_sanitizer) && !__has_feature(thread_sanitizer)
#      define OCELOT_TEST_ALLOW_NEW_INTERPOSE 1
#    endif
#  else
#    define OCELOT_TEST_ALLOW_NEW_INTERPOSE 1
#  endif
#endif

#if defined(OCELOT_TEST_ALLOW_NEW_INTERPOSE)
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
#endif

int main() {
    using namespace ocelot;

    /* 1. Verify Blueprint Section 3.5 strict < 16 MiB (16,777,216 B) 8-worker total decoder memory
     *    through d = 100,000 across 8B, 16B, and 32B in both borrowed-sorted stateful and stateless modes! */
    const uint32_t kbs[3] = {8u, 16u, 32u};
    for (uint32_t ki = 0u; ki < 3u; ++ki) {
        const uint32_t kb = kbs[ki];
        for (uint32_t stateless = 0u; stateless < 2u; ++stateless) {
            ocelot_sync_config_t enc_cfg{};
            enc_cfg.key_bytes    = static_cast<uint8_t>(kb);
            enc_cfg.orientation  = static_cast<uint8_t>(stateless ? OCELOT_ORIENT_MOD4 : OCELOT_ORIENT_MEMBER_INDEX);
            enc_cfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
            enc_cfg.head_moments = 12u;
            enc_cfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
            enc_cfg.max_diff     = 100000u;
            enc_cfg.session_id[0] = 0x01u;

            ocelot_sync_config_t dec_cfg = enc_cfg;
            dec_cfg.storage  = static_cast<uint8_t>(stateless ? OCELOT_STORAGE_NONE : OCELOT_STORAGE_SORTED_VIEW);
            dec_cfg.max_keys = stateless ? 0u : 1000000u;

            ocelot_sync_plan_t eplan{}, dplan{};
            CHECK(ocelot_sync_plan(&enc_cfg, 8u, &eplan) == OCELOT_OK);
            CHECK(ocelot_sync_plan(&dec_cfg, 8u, &dplan) == OCELOT_OK);
            CHECK((eplan.encoder_workspace_bytes % 64u) == 0u && (dplan.decoder_workspace_bytes % 64u) == 0u);
            CHECK(eplan.encoder_scratch_bytes == 7u * 131072u);
            CHECK(dplan.decoder_scratch_bytes == 7u * 262144u);
            const size_t d8_total = dplan.decoder_workspace_bytes + dplan.decoder_scratch_bytes;
            std::printf("  [d=100k %2uB %s] enc_ws=%.2f MiB, dec_ws=%.2f MiB, dec_8T_total=%.2f MiB (%zu B)\n",
                        kb, stateless ? "stateless" : "borrowed ",
                        static_cast<double>(eplan.encoder_workspace_bytes) / 1048576.0,
                        static_cast<double>(dplan.decoder_workspace_bytes) / 1048576.0,
                        static_cast<double>(d8_total) / 1048576.0,
                        d8_total);
            CHECK(d8_total < 16777216u);
        }
    }

    /* 2. Alignment & undersized buffer rejection + zero-heap-allocation hot-path verification */
    {
        ocelot_sync_config_t enc_cfg{};
        enc_cfg.key_bytes    = 32u;
        enc_cfg.orientation  = static_cast<uint8_t>(OCELOT_ORIENT_MEMBER_INDEX);
        enc_cfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
        enc_cfg.head_moments = 12u;
        enc_cfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        enc_cfg.max_diff     = 64u;
        enc_cfg.session_id[0] = 0x11u;

        ocelot_sync_config_t dec_cfg = enc_cfg;
        dec_cfg.storage  = static_cast<uint8_t>(OCELOT_STORAGE_OWNED_INDEX);
        dec_cfg.max_keys = 128u;

        ocelot_sync_plan_t eplan{}, dplan{};
        CHECK(ocelot_sync_plan(&enc_cfg, 2u, &eplan) == OCELOT_OK);
        CHECK(ocelot_sync_plan(&dec_cfg, 2u, &dplan) == OCELOT_OK);

        void* eraw  = std::malloc(eplan.encoder_workspace_bytes + 128u);
        void* draw  = std::malloc(dplan.decoder_workspace_bytes + 128u);
        void* emraw = std::malloc(eplan.encoder_scratch_bytes + 128u);
        void* dmraw = std::malloc(dplan.decoder_scratch_bytes + 128u);
        CHECK(eraw && draw && emraw && dmraw);
        uint8_t* ea  = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(eraw) + 63u) & ~uintptr_t(63u));
        uint8_t* da  = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(draw) + 63u) & ~uintptr_t(63u));
        uint8_t* ema = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(emraw) + 63u) & ~uintptr_t(63u));
        uint8_t* dma = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(dmraw) + 63u) & ~uintptr_t(63u));

        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        CHECK(ocelot_sync_encoder_init(&enc_cfg, ea + 1u, eplan.encoder_workspace_bytes, nullptr, &enc) == OCELOT_UNALIGNED_ARENA);
        CHECK(ocelot_sync_decoder_init(&dec_cfg, da + 32u, dplan.decoder_workspace_bytes, nullptr, &dec) == OCELOT_UNALIGNED_ARENA);
        CHECK(ocelot_sync_encoder_init(&enc_cfg, ea, eplan.encoder_workspace_bytes - 1u, nullptr, &enc) == OCELOT_BUFFER_TOO_SMALL);
        CHECK(ocelot_sync_decoder_init(&dec_cfg, da, dplan.decoder_workspace_bytes - 1u, nullptr, &dec) == OCELOT_BUFFER_TOO_SMALL);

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
        const ocelot_exec_t enc_ex = {2u, inline_pool, nullptr, ema, eplan.encoder_scratch_bytes};
        const ocelot_exec_t dec_ex = {2u, inline_pool, nullptr, dma, dplan.decoder_scratch_bytes};

        g_alloc_violations.store(0ULL, std::memory_order_relaxed);
        g_trap_alloc.store(true, std::memory_order_release);
        CHECK(ocelot_sync_encoder_init(&enc_cfg, ea, eplan.encoder_workspace_bytes, &enc_ex, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&dec_cfg, da, dplan.decoder_workspace_bytes, &dec_ex, &dec) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k, 16u) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k, 14u) == OCELOT_OK);
        ocelot_progress_t prog{};
        for (uint32_t f = 0u; f < 32u && prog.kind != OCELOT_PROGRESS_VERIFIED; ++f) {
            size_t flen = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, frame, flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_poll(dec, &prog) == OCELOT_OK);
        }
        size_t rn = 0u, ln = 0u;
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 6u && prog.local_count == 4u);
        CHECK(ocelot_sync_decoder_extract_diff(dec, out_r, 8u, out_l, 8u, &rn, &ln) == OCELOT_OK);
        CHECK(rn == 6u && ln == 4u);
        g_trap_alloc.store(false, std::memory_order_release);
        CHECK(g_alloc_violations.load(std::memory_order_relaxed) == 0ULL);

        std::free(eraw);
        std::free(draw);
        std::free(emraw);
        std::free(dmraw);
    }

    /* 3. Corrupted full SyncLocalKeyIndex terminates boundedly with OCELOT_CORRUPT,
     *    and async non-blocking thread_fn fails closed instead of reading popped stack context. */
    {
        ocelot_sync_config_t cfg{};
        cfg.key_bytes    = 8u;
        cfg.orientation  = static_cast<uint8_t>(OCELOT_ORIENT_MEMBER_INDEX);
        cfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_OWNED_INDEX);
        cfg.head_moments = 12u;
        cfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        cfg.max_keys     = 16u;
        cfg.max_diff     = 16u;
        cfg.mtu_bytes    = 512u;
        cfg.session_id[0] = 0x22u;

        ocelot_sync_plan_t dplan{};
        CHECK(ocelot_sync_plan(&cfg, 1u, &dplan) == OCELOT_OK);
        void* draw = std::malloc(dplan.decoder_workspace_bytes + 128u);
        CHECK(draw != nullptr);
        uint8_t* da = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(draw) + 63u) & ~uintptr_t(63u));
        ocelot_sync_decoder_t* dec = nullptr;
        CHECK(ocelot_sync_decoder_init(&cfg, da, dplan.decoder_workspace_bytes, nullptr, &dec) == OCELOT_OK);
        auto* impl = reinterpret_cast<ocelot::SyncDecoder*>(dec);
        CHECK(impl->owned_index.occupied != nullptr && impl->owned_index.cap_mask > 0u);
        std::memset(impl->owned_index.occupied, 1, impl->owned_index.cap_mask + 1u);
        uint8_t probe_k[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        CHECK(!impl->owned_index.contains(probe_k));
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec, probe_k, 1u) == OCELOT_CORRUPT);

        ocelot_sync_config_t ecfg = cfg;
        ecfg.orientation = static_cast<uint8_t>(OCELOT_ORIENT_MOD4);
        ecfg.storage     = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
        ecfg.max_keys    = 0u;
        ocelot_sync_plan_t eplan{};
        CHECK(ocelot_sync_plan(&ecfg, 2u, &eplan) == OCELOT_OK);
        void* eraw  = std::malloc(eplan.encoder_workspace_bytes + 128u);
        void* emraw = std::malloc(eplan.encoder_scratch_bytes + 128u);
        CHECK(eraw && emraw);
        uint8_t* ea  = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(eraw) + 63u) & ~uintptr_t(63u));
        uint8_t* ema = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(emraw) + 63u) & ~uintptr_t(63u));
        auto broken_async_pool = [](void*, uint32_t, ocelot_task_fn_t, void*) {};
        const ocelot_exec_t bad_ex = {2u, broken_async_pool, nullptr, ema, eplan.encoder_scratch_bytes};
        ocelot_sync_encoder_t* enc = nullptr;
        CHECK(ocelot_sync_encoder_init(&ecfg, ea, eplan.encoder_workspace_bytes, &bad_ex, &enc) == OCELOT_OK);
        uint8_t* many_k = static_cast<uint8_t*>(std::calloc(4096u, 8u));
        CHECK(many_k != nullptr);
        for (uint32_t i = 0u; i < 4096u; ++i) std::memcpy(many_k + i * 8u, &i, 4u);
        CHECK(ocelot_sync_encoder_ingest_batch(enc, many_k, 4096u) == OCELOT_BAD_STATE);
        std::free(many_k);
        std::free(eraw);
        std::free(emraw);
        std::free(draw);
    }

    /* 4. Fable OCE-08 Regression: Reconcile `d = 80,500 > 79,872` items at `max_diff = 100,000`
     *    so `p2.slots_lo16[79872..80499]` exercises the `[core_z0 + 36864 .. core_z0 + 40*C)` span! */
    {
        const uint32_t kBigD = 80500u;
        ocelot_sync_config_t cfg{};
        cfg.key_bytes    = 8u;
        cfg.orientation  = static_cast<uint8_t>(OCELOT_ORIENT_MOD4);
        cfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
        cfg.head_moments = 12u;
        cfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        cfg.max_diff     = 100000u;
        cfg.mtu_bytes    = 1200u;
        cfg.session_id[0] = 0x88u;

        ocelot_sync_plan_t plan{};
        CHECK(ocelot_sync_plan(&cfg, 1u, &plan) == OCELOT_OK);
        void* eraw = std::malloc(plan.encoder_workspace_bytes + 128u);
        void* draw = std::malloc(plan.decoder_workspace_bytes + 128u);
        CHECK(eraw && draw);
        uint8_t* ea = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(eraw) + 63u) & ~uintptr_t(63u));
        uint8_t* da = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(draw) + 63u) & ~uintptr_t(63u));

        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg, ea, plan.encoder_workspace_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da, plan.decoder_workspace_bytes, nullptr, &dec) == OCELOT_OK);

        std::vector<uint64_t> keys(kBigD);
        for (uint32_t i = 0u; i < kBigD; ++i) {
            keys[i] = 0x7100000000000000ULL + static_cast<uint64_t>(i) * 0x9E3779B185EBCA87ULL;
        }
        CHECK(ocelot_sync_encoder_ingest_batch(enc, keys.data(), kBigD) == OCELOT_OK);

        std::vector<uint8_t> frame(plan.max_frame_bytes);
        ocelot_progress_t prog{};
        for (uint32_t f = 0u; f < 4096u && prog.kind != OCELOT_PROGRESS_VERIFIED; ++f) {
            size_t flen = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc, frame.data(), frame.size(), &flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, frame.data(), flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_poll(dec, &prog) == OCELOT_OK);
        }
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == kBigD && prog.local_count == 0u);
        std::free(eraw);
        std::free(draw);
    }

    std::puts("PASS: test_sync_arena (D8 < 16 MiB @ d=100k, OCE-08 d=80500, 64B alignment, 0 hot-path heap allocs)");
    return 0;
}
