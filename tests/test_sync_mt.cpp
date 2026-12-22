/*
 * Multi-Threaded (1T..16T) Determinism, Parallel Finalize, Merge-Partial, Malformed-Pool & Concurrent Session Suite
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot.h"
#include "internal/ocelot_sync_internal.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <vector>

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::exit(1); \
    } \
} while (0)

namespace {

struct AlignedBuf {
    void* raw = nullptr;
    uint8_t* ptr = nullptr;
    explicit AlignedBuf(size_t n) {
        raw = std::malloc((n ? n : 64u) + 64u);
        CHECK(raw != nullptr);
        ptr = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(raw) + 63u) & ~uintptr_t(63u));
    }
    ~AlignedBuf() { std::free(raw); }
};

struct MtPoolTrace {
    std::atomic<uint32_t> worker_mask{0u};
    std::atomic<uint32_t> dispatches{0u};
};

static void real_thread_pool(void* ctx, uint32_t num_threads, ocelot_task_fn_t task_fn, void* task_ctx) {
    MtPoolTrace* trace = static_cast<MtPoolTrace*>(ctx);
    if (trace) trace->dispatches.fetch_add(1u, std::memory_order_relaxed);
#if (defined(__EMSCRIPTEN__) && !defined(__EMSCRIPTEN_PTHREADS__)) || (defined(__wasi__) && !defined(_REENTRANT))
    for (uint32_t t = 0u; t < num_threads; ++t) {
        if (trace && t < 32u) trace->worker_mask.fetch_or(1u << t, std::memory_order_relaxed);
        task_fn(task_ctx, t, num_threads);
    }
#else
    std::vector<std::thread> workers;
    workers.reserve(num_threads);
    for (uint32_t t = 1u; t < num_threads; ++t) {
        workers.emplace_back([=]() {
            if (trace && t < 32u) trace->worker_mask.fetch_or(1u << t, std::memory_order_relaxed);
            task_fn(task_ctx, t, num_threads);
        });
    }
    if (trace) trace->worker_mask.fetch_or(1u, std::memory_order_relaxed);
    task_fn(task_ctx, 0u, num_threads);
    for (auto& w : workers) w.join();
#endif
}

static void buggy_skip_pool(void* /*ctx*/, uint32_t num_threads, ocelot_task_fn_t task_fn, void* task_ctx) {
    for (uint32_t t = 0u; t + 1u < num_threads; ++t) {
        task_fn(task_ctx, t, num_threads);
    }
}

static void buggy_dup_pool(void* /*ctx*/, uint32_t num_threads, ocelot_task_fn_t task_fn, void* task_ctx) {
    task_fn(task_ctx, 0u, num_threads);
    for (uint32_t t = 0u; t + 1u < num_threads; ++t) {
        task_fn(task_ctx, (t == 0u) ? 0u : (t + 1u), num_threads);
    }
}

} // namespace

int main() {
    using namespace ocelot;

    /* 1. Byte-identical wire emission (parallel ingest + parallel sync_finalize_sketch) across 1T, 2T, 4T, 8T, 16T,
     *    and 3-way merge_partial + 8T parallel poll */
    {
        const uint32_t kb = 16u;
        const uint32_t n_sh = 4096u, d_r = 320u, d_l = 240u;
        const uint32_t n_rem = n_sh + d_r, n_loc = n_sh + d_l;
        std::vector<uint8_t> rem_k(static_cast<size_t>(n_rem) * kb);
        std::vector<uint8_t> loc_k(static_cast<size_t>(n_loc) * kb);
        for (uint32_t i = 0u; i < n_sh; ++i) {
            const uint64_t a = sync_core_splitmix64(0x10000ULL + i);
            const uint64_t b = sync_core_splitmix64(0x20000ULL + i);
            std::memcpy(rem_k.data() + i * kb, &a, 8u);
            std::memcpy(rem_k.data() + i * kb + 8u, &b, 8u);
            std::memcpy(loc_k.data() + i * kb, rem_k.data() + i * kb, kb);
        }
        for (uint32_t i = 0u; i < d_r; ++i) {
            const uint64_t a = sync_core_splitmix64(0x50000ULL + i);
            const uint64_t b = sync_core_splitmix64(0x60000ULL + i);
            std::memcpy(rem_k.data() + (n_sh + i) * kb, &a, 8u);
            std::memcpy(rem_k.data() + (n_sh + i) * kb + 8u, &b, 8u);
        }
        for (uint32_t i = 0u; i < d_l; ++i) {
            const uint64_t a = sync_core_splitmix64(0x90000ULL + i);
            const uint64_t b = sync_core_splitmix64(0xA0000ULL + i);
            std::memcpy(loc_k.data() + (n_sh + i) * kb, &a, 8u);
            std::memcpy(loc_k.data() + (n_sh + i) * kb + 8u, &b, 8u);
        }

        ocelot_sync_config_t cfg{};
        cfg.key_bytes    = static_cast<uint8_t>(kb);
        cfg.orientation  = static_cast<uint8_t>(OCELOT_ORIENT_MOD4);
        cfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
        cfg.head_moments = 12u;
        cfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        cfg.max_diff     = 1024u;
        cfg.mtu_bytes    = 1408u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0x77u + i);

        ocelot_sync_plan_t plan16{};
        CHECK(ocelot_sync_plan(&cfg, 16u, &plan16) == OCELOT_OK);
        const size_t ews = plan16.encoder_workspace_bytes;
        const size_t dws = plan16.decoder_workspace_bytes;

        AlignedBuf ea1(ews), ea_mt(ews), ea_s0(ews), ea_s1(ews), ea_s2(ews);
        AlignedBuf da(dws), em_buf(plan16.encoder_scratch_bytes), dm_buf(plan16.decoder_scratch_bytes);

        /* Reference 1T encoder transcript */
        ocelot_sync_encoder_t* enc1 = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg, ea1.ptr, ews, nullptr, &enc1) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc1, rem_k.data(), n_rem) == OCELOT_OK);
        std::vector<std::vector<uint8_t>> ref_frames;
        for (uint32_t f = 0u; f < 16u; ++f) {
            std::vector<uint8_t> fr(1408u);
            size_t flen = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc1, fr.data(), fr.size(), &flen) == OCELOT_OK);
            fr.resize(flen);
            ref_frames.push_back(std::move(fr));
        }

        /* 2T, 4T, 8T, and 16T parallel ingest + parallel sync_finalize_sketch MUST match 1T byte-for-byte */
        const uint32_t nts[4] = {2u, 4u, 8u, 16u};
        for (uint32_t ti = 0u; ti < 4u; ++ti) {
            const uint32_t nt = nts[ti];
            ocelot_sync_plan_t pl_nt{};
            CHECK(ocelot_sync_plan(&cfg, nt, &pl_nt) == OCELOT_OK);
            const ocelot_exec_t enc_ex = {nt, real_thread_pool, nullptr, em_buf.ptr, pl_nt.encoder_scratch_bytes};
            ocelot_sync_encoder_t* enc_mt = nullptr;
            CHECK(ocelot_sync_encoder_init(&cfg, ea_mt.ptr, ews, &enc_ex, &enc_mt) == OCELOT_OK);
            CHECK(ocelot_sync_encoder_ingest_batch(enc_mt, rem_k.data(), n_rem) == OCELOT_OK);
            for (uint32_t f = 0u; f < 16u; ++f) {
                std::vector<uint8_t> fr(1408u);
                size_t flen = 0u;
                CHECK(ocelot_sync_encoder_emit_frame(enc_mt, fr.data(), fr.size(), &flen) == OCELOT_OK);
                fr.resize(flen);
                CHECK(fr == ref_frames[f]);
            }
        }

        /* 3-way merge_partial (1T + 4T + 1T) MUST match 1T byte-for-byte */
        ocelot_sync_plan_t pl4{};
        CHECK(ocelot_sync_plan(&cfg, 4u, &pl4) == OCELOT_OK);
        const ocelot_exec_t ex4 = {4u, real_thread_pool, nullptr, em_buf.ptr, pl4.encoder_scratch_bytes};
        ocelot_sync_encoder_t *s0 = nullptr, *s1 = nullptr, *s2 = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg, ea_s0.ptr, ews, nullptr, &s0) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_init(&cfg, ea_s1.ptr, ews, &ex4, &s1) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_init(&cfg, ea_s2.ptr, ews, nullptr, &s2) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(s0, rem_k.data(), 1000u) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(s1, rem_k.data() + 1000u * kb, 2048u) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(s2, rem_k.data() + 3048u * kb, n_rem - 3048u) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_merge_partial(s0, s1) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_merge_partial(s0, s2) == OCELOT_OK);
        for (uint32_t f = 0u; f < 16u; ++f) {
            std::vector<uint8_t> fr(1408u);
            size_t flen = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(s0, fr.data(), fr.size(), &flen) == OCELOT_OK);
            fr.resize(flen);
            CHECK(fr == ref_frames[f]);
        }

        /* Malformed thread-pool callbacks MUST fail closed! */
        ocelot_sync_decoder_t* dec = nullptr;
        const ocelot_exec_t bad_skip = {4u, buggy_skip_pool, nullptr, dm_buf.ptr, plan16.decoder_scratch_bytes};
        const ocelot_exec_t bad_dup  = {4u, buggy_dup_pool,  nullptr, dm_buf.ptr, plan16.decoder_scratch_bytes};
        CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, &bad_skip, &dec) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), n_loc) != OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, &bad_dup, &dec) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), n_loc) != OCELOT_OK);

        /* Valid 8T local ingestion + 8T parallel poll */
        ocelot_sync_plan_t pl8{};
        CHECK(ocelot_sync_plan(&cfg, 8u, &pl8) == OCELOT_OK);
        const ocelot_exec_t enc_ex8 = {8u, real_thread_pool, nullptr, em_buf.ptr, pl8.encoder_scratch_bytes};
        const ocelot_exec_t dec_ex8 = {8u, real_thread_pool, nullptr, dm_buf.ptr, pl8.decoder_scratch_bytes};
        CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, &dec_ex8, &dec) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), n_loc) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_reset(enc1, &cfg, &enc_ex8) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc1, rem_k.data(), n_rem) == OCELOT_OK);

        ocelot_progress_t prog{};
        uint8_t fr[1408];
        for (uint32_t f = 0u; f < 64u && prog.kind != OCELOT_PROGRESS_VERIFIED; ++f) {
            size_t flen = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc1, fr, sizeof(fr), &flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, fr, flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_poll(dec, &prog) == OCELOT_OK);
        }
        size_t rn = 0u, ln = 0u;
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == d_r && prog.local_count == d_l);
        std::vector<uint8_t> mt_rem(d_r * kb), mt_loc(d_l * kb);
        CHECK(ocelot_sync_decoder_extract_diff(dec, mt_rem.data(), d_r, mt_loc.data(), d_l, &rn, &ln) == OCELOT_OK);
        CHECK(rn == d_r && ln == d_l);

        /* Verify serial 1T reference decoder produces byte-identical directional diffs */
        ocelot_sync_decoder_t* dec_ref = nullptr;
        AlignedBuf da_ref(dws);
        CHECK(ocelot_sync_decoder_init(&cfg, da_ref.ptr, dws, nullptr, &dec_ref) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec_ref, loc_k.data(), n_loc) == OCELOT_OK);
        ocelot_progress_t prog_ref{};
        for (uint32_t f = 0u; f < 16u && prog_ref.kind != OCELOT_PROGRESS_VERIFIED; ++f) {
            CHECK(ocelot_sync_decoder_ingest_frame(dec_ref, ref_frames[f].data(), ref_frames[f].size()) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_poll(dec_ref, &prog_ref) == OCELOT_OK);
        }
        CHECK(prog_ref.kind == OCELOT_PROGRESS_VERIFIED);
        std::vector<uint8_t> ref_rem(d_r * kb), ref_loc(d_l * kb);
        CHECK(ocelot_sync_decoder_extract_diff(dec_ref, ref_rem.data(), d_r, ref_loc.data(), d_l, &rn, &ln) == OCELOT_OK);
        CHECK(mt_rem == ref_rem && mt_loc == ref_loc);
    }

    /* 2. P2-18: 32 concurrent independent sessions across 4 OS threads (8 iters/thread, 0 cross-talk) */
    {
        auto run_session_worker = [](uint32_t tid) {
            for (uint32_t iter = 0u; iter < 8u; ++iter) {
                const uint32_t sid = tid * 8u + iter;
                const uint32_t kb = ((sid & 1u) != 0u) ? 32u : (((sid & 2u) != 0u) ? 16u : 8u);
                uint8_t exporter[32];
                for (uint32_t i = 0u; i < 32u; ++i) exporter[i] = static_cast<uint8_t>(sid * 53u + i);

                ocelot_sync_config_t enc_cfg{};
                enc_cfg.key_bytes    = static_cast<uint8_t>(kb);
                enc_cfg.orientation  = static_cast<uint8_t>(OCELOT_ORIENT_MEMBER_INDEX);
                enc_cfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
                enc_cfg.head_moments = ((iter & 1u) != 0u) ? 24u : 12u;
                enc_cfg.max_diff     = 64u;
                enc_cfg.exporter_32  = ((sid & 4u) != 0u) ? exporter : nullptr;
                enc_cfg.flags        = ((sid & 4u) != 0u) ? 0u : OCELOT_SYNC_FLAG_PUBLIC_SESSION;
                for (uint32_t i = 0u; i < 16u; ++i) enc_cfg.session_id[i] = static_cast<uint8_t>(sid * 37u + i + 1u);

                ocelot_sync_config_t dec_cfg = enc_cfg;
                dec_cfg.storage  = static_cast<uint8_t>(OCELOT_STORAGE_OWNED_INDEX);
                dec_cfg.max_keys = 128u;

                ocelot_sync_plan_t ep{}, dp{};
                CHECK(ocelot_sync_plan(&enc_cfg, 1u, &ep) == OCELOT_OK);
                CHECK(ocelot_sync_plan(&dec_cfg, 1u, &dp) == OCELOT_OK);
                AlignedBuf ea(ep.encoder_workspace_bytes), da(dp.decoder_workspace_bytes);
                ocelot_sync_encoder_t* enc = nullptr;
                ocelot_sync_decoder_t* dec = nullptr;
                CHECK(ocelot_sync_encoder_init(&enc_cfg, ea.ptr, ep.encoder_workspace_bytes, nullptr, &enc) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_init(&dec_cfg, da.ptr, dp.decoder_workspace_bytes, nullptr, &dec) == OCELOT_OK);

                std::vector<uint8_t> rk(40u * kb, 0u), lk(36u * kb, 0u);
                for (uint32_t i = 0u; i < 30u; ++i) {
                    const uint64_t v = sync_core_splitmix64((static_cast<uint64_t>(sid) << 32u) | i);
                    std::memcpy(rk.data() + i * kb, &v, 8u);
                    std::memcpy(lk.data() + i * kb, &v, 8u);
                }
                for (uint32_t i = 0u; i < 10u; ++i) {
                    const uint64_t v = sync_core_splitmix64((static_cast<uint64_t>(sid) << 32u) | (0x1000u + i));
                    std::memcpy(rk.data() + (30u + i) * kb, &v, 8u);
                }
                for (uint32_t i = 0u; i < 6u; ++i) {
                    const uint64_t v = sync_core_splitmix64((static_cast<uint64_t>(sid) << 32u) | (0x2000u + i));
                    std::memcpy(lk.data() + (30u + i) * kb, &v, 8u);
                }
                CHECK(ocelot_sync_encoder_ingest_batch(enc, rk.data(), 40u) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_ingest_local_batch(dec, lk.data(), 36u) == OCELOT_OK);

                ocelot_progress_t prog{};
                uint8_t fr[1408];
                for (uint32_t f = 0u; f < 32u && prog.kind != OCELOT_PROGRESS_VERIFIED; ++f) {
                    size_t flen = 0u;
                    CHECK(ocelot_sync_encoder_emit_frame(enc, fr, sizeof(fr), &flen) == OCELOT_OK);
                    CHECK(ocelot_sync_decoder_ingest_frame(dec, fr, flen) == OCELOT_OK);
                    CHECK(ocelot_sync_decoder_poll(dec, &prog) == OCELOT_OK);
                }
                CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 10u && prog.local_count == 6u);
            }
        };
#if (defined(__EMSCRIPTEN__) && !defined(__EMSCRIPTEN_PTHREADS__)) || (defined(__wasi__) && !defined(_REENTRANT))
        for (uint32_t t = 0u; t < 4u; ++t) run_session_worker(t);
#else
        std::vector<std::thread> ths;
        for (uint32_t t = 0u; t < 4u; ++t) ths.emplace_back(run_session_worker, t);
        for (auto& th : ths) th.join();
#endif
    }

    /* 3. Large OWNED_INDEX (>= 2,048 keys, multi-chunk parallel 32-shard insertion, duplicate rollback & session poison) */
    {
        ocelot_sync_config_t enc_cfg{};
        enc_cfg.key_bytes    = 16u;
        enc_cfg.orientation  = static_cast<uint8_t>(OCELOT_ORIENT_MEMBER_INDEX);
        enc_cfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
        enc_cfg.head_moments = 12u;
        enc_cfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        enc_cfg.max_diff     = 512u;
        enc_cfg.mtu_bytes    = 1408u;
        for (uint32_t i = 0u; i < 16u; ++i) enc_cfg.session_id[i] = static_cast<uint8_t>(0xA5u ^ i);

        ocelot_sync_config_t dec_cfg = enc_cfg;
        dec_cfg.storage  = static_cast<uint8_t>(OCELOT_STORAGE_OWNED_INDEX);
        dec_cfg.max_keys = 20000u;

        ocelot_sync_plan_t ep{}, dp{};
        CHECK(ocelot_sync_plan(&enc_cfg, 8u, &ep) == OCELOT_OK);
        CHECK(ocelot_sync_plan(&dec_cfg, 8u, &dp) == OCELOT_OK);
        AlignedBuf ea(ep.encoder_workspace_bytes), da1(dp.decoder_workspace_bytes), da8(dp.decoder_workspace_bytes);
        AlignedBuf esc(ep.encoder_scratch_bytes), dsc(dp.decoder_scratch_bytes);

        const uint32_t n_loc = 18000u, n_rem = 18050u;
        std::vector<uint8_t> loc_keys(static_cast<size_t>(n_loc) * 16u);
        std::vector<uint8_t> rem_keys(static_cast<size_t>(n_rem) * 16u);
        for (uint32_t i = 0u; i < 17900u; ++i) {
            const uint64_t lo = sync_core_splitmix64(0x11110000ULL + i);
            const uint64_t hi = sync_core_splitmix64(0x22220000ULL + i);
            std::memcpy(loc_keys.data() + static_cast<size_t>(i) * 16u, &lo, 8u);
            std::memcpy(loc_keys.data() + static_cast<size_t>(i) * 16u + 8u, &hi, 8u);
            std::memcpy(rem_keys.data() + static_cast<size_t>(i) * 16u, &lo, 8u);
            std::memcpy(rem_keys.data() + static_cast<size_t>(i) * 16u + 8u, &hi, 8u);
        }
        for (uint32_t i = 17900u; i < n_loc; ++i) {
            const uint64_t lo = sync_core_splitmix64(0x33330000ULL + i);
            const uint64_t hi = sync_core_splitmix64(0x44440000ULL + i);
            std::memcpy(loc_keys.data() + static_cast<size_t>(i) * 16u, &lo, 8u);
            std::memcpy(loc_keys.data() + static_cast<size_t>(i) * 16u + 8u, &hi, 8u);
        }
        for (uint32_t i = 17900u; i < n_rem; ++i) {
            const uint64_t lo = sync_core_splitmix64(0x55550000ULL + i);
            const uint64_t hi = sync_core_splitmix64(0x66660000ULL + i);
            std::memcpy(rem_keys.data() + static_cast<size_t>(i) * 16u, &lo, 8u);
            std::memcpy(rem_keys.data() + static_cast<size_t>(i) * 16u + 8u, &hi, 8u);
        }

        auto skip_last_pool = [](void* /*ctx*/, uint32_t nt, ocelot_task_fn_t fn, void* tctx) {
            for (uint32_t t = 0u; t + 1u < nt; ++t) fn(tctx, t, nt);
        };

        /* P1-25e + R2-P1-21: Record real worker participation mask and shard coverage on 18k 8T OWNED_INDEX test */
        MtPoolTrace enc_trace{}, dec_trace{};
        const ocelot_exec_t enc_ex8  = {8u, real_thread_pool, &enc_trace, esc.ptr, ep.encoder_scratch_bytes};
        const ocelot_exec_t dec_ex8  = {8u, real_thread_pool, &dec_trace, dsc.ptr, dp.decoder_scratch_bytes};
        const ocelot_exec_t skip_ex8 = {8u, skip_last_pool, nullptr, dsc.ptr, dp.decoder_scratch_bytes};

        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t *dec1 = nullptr, *dec8 = nullptr;
        CHECK(ocelot_sync_encoder_init(&enc_cfg, ea.ptr, ep.encoder_workspace_bytes, &enc_ex8, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&dec_cfg, da1.ptr, dp.decoder_workspace_bytes, nullptr, &dec1) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&dec_cfg, da8.ptr, dp.decoder_workspace_bytes, &skip_ex8, &dec8) == OCELOT_OK);

        enc_trace.worker_mask.store(0u, std::memory_order_relaxed);
        enc_trace.dispatches.store(0u, std::memory_order_relaxed);
        CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_keys.data(), n_rem) == OCELOT_OK);
        /* R3-P1-13: Verify all 8 workers participated directly inside encoder MT ingestion */
        CHECK(enc_trace.dispatches.load(std::memory_order_relaxed) > 0u);
        CHECK(enc_trace.worker_mask.load(std::memory_order_relaxed) == ((1u << 8u) - 1u));
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec1, loc_keys.data(), n_loc) == OCELOT_OK);

        /* Bad pool callback must fail closed & poison session; subsequent ops MUST stay OCELOT_BAD_STATE until re-init */
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec8, loc_keys.data(), 10000u) == OCELOT_BAD_STATE);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec8, loc_keys.data(), 16u) == OCELOT_BAD_STATE);
        {
            ocelot_progress_t p_poison{};
            uint8_t dummy_f[16] = {};
            CHECK(ocelot_sync_decoder_ingest_frame(dec8, dummy_f, sizeof(dummy_f)) == OCELOT_BAD_STATE);
            CHECK(ocelot_sync_decoder_poll(dec8, &p_poison) == OCELOT_BAD_STATE);
        }
        CHECK(ocelot_sync_decoder_init(&dec_cfg, da8.ptr, dp.decoder_workspace_bytes, &dec_ex8, &dec8) == OCELOT_OK);

        /* Intra-batch duplicate at index 5000 must roll back cleanly */
        std::vector<uint8_t> dup_batch(loc_keys.begin(), loc_keys.begin() + 6000u * 16u);
        std::memcpy(dup_batch.data() + 5000u * 16u, dup_batch.data() + 17u * 16u, 16u);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec8, dup_batch.data(), 6000u) == OCELOT_DUPLICATE_KEY);

        /* Valid two-batch incremental MT ingestion (10,000 + 8,000) + cross-batch duplicate rejection.
         * R3-P1-13: Reset & assert full 8-worker participation around EACH successful MT ingestion call separately! */
        dec_trace.worker_mask.store(0u, std::memory_order_relaxed);
        dec_trace.dispatches.store(0u, std::memory_order_relaxed);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec8, loc_keys.data(), 10000u) == OCELOT_OK);
        CHECK(dec_trace.dispatches.load(std::memory_order_relaxed) > 0u);
        CHECK(dec_trace.worker_mask.load(std::memory_order_relaxed) == ((1u << 8u) - 1u));

        std::vector<uint8_t> cross_dup(loc_keys.begin() + 10000u * 16u, loc_keys.end());
        std::memcpy(cross_dup.data() + 4500u * 16u, loc_keys.data() + 42u * 16u, 16u);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec8, cross_dup.data(), 8000u) == OCELOT_DUPLICATE_KEY);

        dec_trace.worker_mask.store(0u, std::memory_order_relaxed);
        dec_trace.dispatches.store(0u, std::memory_order_relaxed);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec8, loc_keys.data() + 10000u * 16u, 8000u) == OCELOT_OK);
        CHECK(dec_trace.dispatches.load(std::memory_order_relaxed) > 0u);
        CHECK(dec_trace.worker_mask.load(std::memory_order_relaxed) == ((1u << 8u) - 1u));
        {
            const SyncLocalKeyIndex& idx = dec8->impl.owned_index;
            CHECK(idx.cap_mask >= SyncLocalKeyIndex::kShardedMaskMin);
            const size_t shard_len = (idx.cap_mask >> 5u) + 1u;
            uint32_t nonempty_shards = 0u;
            for (uint32_t sh = 0u; sh < 32u; ++sh) {
                const size_t base = static_cast<size_t>(sh) * shard_len;
                bool any_occ = false;
                for (size_t j = 0u; j < shard_len; ++j) {
                    if (idx.occupied[base + j] != 0u) { any_occ = true; break; }
                }
                if (any_occ) ++nonempty_shards;
            }
            CHECK(nonempty_shards == 32u);
        }

        uint8_t fr[1408];
        ocelot_progress_t p1{}, p8{};
        for (uint32_t f = 0u; f < 64u && (p1.kind != OCELOT_PROGRESS_VERIFIED || p8.kind != OCELOT_PROGRESS_VERIFIED); ++f) {
            size_t fl = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc, fr, sizeof(fr), &fl) == OCELOT_OK);
            if (p1.kind != OCELOT_PROGRESS_VERIFIED) {
                CHECK(ocelot_sync_decoder_ingest_frame(dec1, fr, fl) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_poll(dec1, &p1) == OCELOT_OK);
            }
            if (p8.kind != OCELOT_PROGRESS_VERIFIED) {
                CHECK(ocelot_sync_decoder_ingest_frame(dec8, fr, fl) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_poll(dec8, &p8) == OCELOT_OK);
            }
        }
        CHECK(p1.kind == OCELOT_PROGRESS_VERIFIED && p8.kind == OCELOT_PROGRESS_VERIFIED);
        CHECK(p1.remote_count == 150u && p1.local_count == 100u && p8.remote_count == 150u && p8.local_count == 100u);
        std::vector<uint8_t> r1(150u * 16u), l1(100u * 16u), r8(150u * 16u), l8(100u * 16u);
        size_t rn1 = 0u, ln1 = 0u, rn8 = 0u, ln8 = 0u;
        CHECK(ocelot_sync_decoder_extract_diff(dec1, r1.data(), 150u, l1.data(), 100u, &rn1, &ln1) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_extract_diff(dec8, r8.data(), 150u, l8.data(), 100u, &rn8, &ln8) == OCELOT_OK);
        CHECK(rn1 == 150u && ln1 == 100u && rn8 == 150u && ln8 == 100u);
        /* R2-P1-21: Verify all 8 workers participated in both encoder & decoder MT dispatches and all 32 shards populated */
        CHECK(enc_trace.dispatches.load(std::memory_order_relaxed) > 0u);
        CHECK(dec_trace.dispatches.load(std::memory_order_relaxed) > 0u);
        CHECK(enc_trace.worker_mask.load(std::memory_order_relaxed) == ((1u << 8u) - 1u));
        CHECK(dec_trace.worker_mask.load(std::memory_order_relaxed) == ((1u << 8u) - 1u));
        {
            const SyncLocalKeyIndex& idx = dec8->impl.owned_index;
            CHECK(idx.cap_mask >= SyncLocalKeyIndex::kShardedMaskMin);
            const size_t shard_len = (idx.cap_mask >> 5u) + 1u;
            uint32_t nonempty_shards = 0u;
            for (uint32_t sh = 0u; sh < 32u; ++sh) {
                const size_t base = static_cast<size_t>(sh) * shard_len;
                bool any_occ = false;
                for (size_t j = 0u; j < shard_len; ++j) {
                    if (idx.occupied[base + j] != 0u) { any_occ = true; break; }
                }
                if (any_occ) ++nonempty_shards;
            }
            CHECK(nonempty_shards == 32u);
        }
        /* R2-P2-12: Compare BOTH 1T and 8T diffs against independently sorted ground-truth expected keys */
        {
            std::vector<std::array<uint8_t, 16>> exp_r(150u), exp_l(100u);
            for (uint32_t i = 0u; i < 150u; ++i) {
                std::memcpy(exp_r[i].data(), rem_keys.data() + static_cast<size_t>(17900u + i) * 16u, 16u);
            }
            for (uint32_t i = 0u; i < 100u; ++i) {
                std::memcpy(exp_l[i].data(), loc_keys.data() + static_cast<size_t>(17900u + i) * 16u, 16u);
            }
            std::sort(exp_r.begin(), exp_r.end());
            std::sort(exp_l.begin(), exp_l.end());
            std::vector<uint8_t> want_r(150u * 16u), want_l(100u * 16u);
            for (uint32_t i = 0u; i < 150u; ++i) std::memcpy(want_r.data() + static_cast<size_t>(i) * 16u, exp_r[i].data(), 16u);
            for (uint32_t i = 0u; i < 100u; ++i) std::memcpy(want_l.data() + static_cast<size_t>(i) * 16u, exp_l[i].data(), 16u);
            CHECK(r1 == want_r && l1 == want_l);
            CHECK(r8 == want_r && l8 == want_l);
        }
    }

    /* 4. P1-1 regression: serial multi-batch OWNED_INDEX ingestion must reach exact max_keys (64/64) without double-counting */
    {
        ocelot_sync_config_t ec{};
        ec.key_bytes = 8u; ec.orientation = static_cast<uint8_t>(OCELOT_ORIENT_MEMBER_INDEX);
        ec.storage = static_cast<uint8_t>(OCELOT_STORAGE_NONE); ec.head_moments = 12u;
        ec.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION; ec.max_diff = 32u;
        for (uint32_t i = 0u; i < 16u; ++i) ec.session_id[i] = static_cast<uint8_t>(0xD1u + i);
        ocelot_sync_config_t dc = ec;
        dc.storage = static_cast<uint8_t>(OCELOT_STORAGE_OWNED_INDEX); dc.max_keys = 64u;
        ocelot_sync_plan_t ep{}, dp{};
        CHECK(ocelot_sync_plan(&ec, 1u, &ep) == OCELOT_OK);
        CHECK(ocelot_sync_plan(&dc, 1u, &dp) == OCELOT_OK);
        AlignedBuf ea(ep.encoder_workspace_bytes), da(dp.decoder_workspace_bytes);
        ocelot_sync_encoder_t* enc = nullptr; ocelot_sync_decoder_t* dec = nullptr;
        CHECK(ocelot_sync_encoder_init(&ec, ea.ptr, ep.encoder_workspace_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&dc, da.ptr, dp.decoder_workspace_bytes, nullptr, &dec) == OCELOT_OK);
        std::vector<uint64_t> lk(65u), rk(66u);
        for (uint32_t i = 0u; i < 64u; ++i) { lk[i] = sync_core_splitmix64(0xB100ULL + i); rk[i] = lk[i]; }
        lk[64u] = sync_core_splitmix64(0xB200ULL);
        rk[64u] = sync_core_splitmix64(0xB300ULL); rk[65u] = sync_core_splitmix64(0xB301ULL);
        for (uint32_t b = 0u; b < 8u; ++b) {
            CHECK(ocelot_sync_decoder_ingest_local_batch(dec, lk.data() + b * 8u, 8u) == OCELOT_OK);
        }
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec, &lk[64u], 1u) == OCELOT_CAPACITY);
        CHECK(ocelot_sync_encoder_ingest_batch(enc, rk.data(), 66u) == OCELOT_OK);
        uint8_t fr[1408]; ocelot_progress_t prog{};
        for (uint32_t f = 0u; f < 16u && prog.kind != OCELOT_PROGRESS_VERIFIED; ++f) {
            size_t fl = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc, fr, sizeof(fr), &fl) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, fr, fl) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_poll(dec, &prog) == OCELOT_OK);
        }
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 2u && prog.local_count == 0u);
    }

    std::puts("PASS: test_sync_mt (1T..16T parallel ingest & finalize wire parity, 3-way merge_partial, 8T poll & 18k OWNED_INDEX)");
    return 0;
}
