/*
 * Ocelot v2.0 (`OCELOT_2.0`) Adversarial Wire & API Fuzzer for `ocelot_kv_*` & `ocelot_page_*`
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {

static void* fuzz_aligned_alloc(void*, size_t sz, size_t al) {
    const size_t eff = (al < 64u) ? 64u : al;
    uint8_t* raw = static_cast<uint8_t*>(std::malloc(sz + eff + sizeof(void*)));
    if (!raw) return nullptr;
    const uintptr_t aligned = (reinterpret_cast<uintptr_t>(raw + sizeof(void*)) + (eff - 1u)) & ~uintptr_t(eff - 1u);
    reinterpret_cast<void**>(aligned)[-1] = raw;
    return reinterpret_cast<void*>(aligned);
}
static void fuzz_aligned_free(void*, void* p) {
    if (p) std::free(reinterpret_cast<void**>(p)[-1]);
}
static const ocelot_allocator_t kFuzzAlloc = {fuzz_aligned_alloc, fuzz_aligned_free, nullptr};

static ocelot_status_t fuzz_dummy_lookup(void* ctx, uint32_t page_no, const void** out_ptr) {
    const uint8_t* const page = static_cast<const uint8_t*>(ctx);
    if ((page_no & 3u) == 0u) {
        *out_ptr = page;
        return OCELOT_OK;
    }
    *out_ptr = nullptr;
    return OCELOT_BAD_STATE;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data || size < 8u) return 0;

    const uint8_t sel = data[0];
    const uint8_t* payload = data + 4u;
    const size_t plen = size - 4u;

    if ((sel & 1u) == 0u) {
        /* Fuzz `ocelot_kv_*` wire header decode, frame ingest, and peeling under hostile frames */
        static constexpr uint8_t kKbs[4] = {4u, 8u, 16u, 32u};
        ocelot_kv_config_t cfg{};
        cfg.key_bytes = kKbs[(sel >> 1u) & 3u];
        cfg.mode = ((sel & 0x10u) != 0u) ? OCELOT_KV_MODE_MULTISET : OCELOT_KV_MODE_MAP;
        cfg.value_kind = (cfg.mode == OCELOT_KV_MODE_MAP && (sel & 0x20u) != 0u)
                             ? OCELOT_KV_VALUE_VARLEN : OCELOT_KV_VALUE_FIXED;
        cfg.value_slot_bytes = (cfg.mode == OCELOT_KV_MODE_MULTISET) ? 0u : ((cfg.value_kind == OCELOT_KV_VALUE_VARLEN) ? 32u : 16u);
        cfg.max_records = 16u;
        cfg.max_cells = 32u;
        cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        cfg.max_diff = 16u;
        cfg.session_id[0] = 0xF1u;

        ocelot_kv_wire_header_t wh{};
        size_t wh_bytes = 0u;
        (void)ocelot_kv_wire_header_decode(payload, plen, &wh, &wh_bytes);

        ocelot_kv_decoder_t* dec = nullptr;
        if (ocelot_kv_decoder_create(&cfg, &kFuzzAlloc, nullptr, &dec) == OCELOT_OK && dec) {
            uint8_t local_keys[4u * 32u] = {};
            uint8_t local_vals[4u * 32u] = {};
            uint32_t local_lens[4] = {4u, 8u, 16u, 0u};
            for (uint32_t i = 0u; i < 4u; ++i) local_keys[i * cfg.key_bytes] = static_cast<uint8_t>(i + 1u);
            ocelot_kv_batch_t lb{};
            lb.keys = local_keys;
            lb.values = (cfg.value_slot_bytes > 0u) ? local_vals : nullptr;
            lb.value_lengths = (cfg.value_kind == OCELOT_KV_VALUE_VARLEN) ? local_lens : nullptr;
            lb.count = 4u;
            lb.value_stride = (cfg.value_slot_bytes > 0u) ? cfg.value_slot_bytes : 1u;
            (void)ocelot_kv_decoder_ingest_local_batch(dec, &lb);

            (void)ocelot_kv_decoder_ingest_frame(dec, payload, plen);
            ocelot_progress_t prog{};
            (void)ocelot_kv_decoder_poll(dec, 64u, &prog);
            ocelot_kv_diff_view_t view{};
            (void)ocelot_kv_decoder_diff_view(dec, &view);
            ocelot_kv_decoder_destroy(dec);
        }
    } else {
        /* Fuzz `ocelot_page_*` hostile `OCPG` sketch & `OCPD` patch parsing / Cauchy solver */
        ocelot_page_config_t cfg{};
        cfg.page_bytes = 4096u;
        cfg.mode = ((sel & 2u) != 0u) ? OCELOT_PAGE_MODE_ONEWAY_0RTT : OCELOT_PAGE_MODE_PATCH_1RTT;
        cfg.subpage_correct_t = (cfg.mode == OCELOT_PAGE_MODE_ONEWAY_0RTT) ? 2u : 1u;
        cfg.max_pages = 8u;
        cfg.max_dirty_pages = 8u;
        cfg.flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION;
        cfg.max_cells = 16u;
        cfg.session_id[0] = 0xF2u;

        alignas(64) static uint8_t dummy_page[4096] = {0x42u};
        ocelot_page_sync_t* ps = nullptr;
        if (ocelot_page_sync_create(&cfg, &kFuzzAlloc, nullptr, &ps) == OCELOT_OK && ps) {
            const uint32_t pnos[2] = {0u, 4u};
            (void)ocelot_page_sync_ingest_pages(ps, pnos, nullptr, 0u, fuzz_dummy_lookup, dummy_page, 2u);
            if (cfg.mode == OCELOT_PAGE_MODE_PATCH_1RTT && (sel & 4u) != 0u) {
                uint8_t patch_buf[8192];
                size_t pw = 0u;
                (void)ocelot_page_sync_build_patch(
                    ps, payload, &plen, 1u, fuzz_dummy_lookup, dummy_page, patch_buf, sizeof(patch_buf), &pw);
            } else {
                ocelot_page_result_t res{};
                (void)ocelot_page_sync_apply(ps, payload, plen, fuzz_dummy_lookup, dummy_page, &res);
            }
            ocelot_page_sync_destroy(ps);
        }
    }
    return 0;
}
