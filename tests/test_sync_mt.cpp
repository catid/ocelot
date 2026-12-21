/*
 * Wave 2 Multi-Threaded (1T..8T) Determinism, Merge-Partial, Malformed-Pool & Concurrent Session Suite
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot.h"
#include "internal/ocelot_sync_internal.hpp"

#include <algorithm>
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
        raw = std::malloc(n + 64u);
        CHECK(raw != nullptr);
        ptr = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(raw) + 63u) & ~uintptr_t(63u));
    }
    ~AlignedBuf() { std::free(raw); }
};

static void real_thread_pool(void* /*ctx*/, uint32_t num_threads, ocelot_task_fn_t task_fn, void* task_ctx) {
#if defined(__EMSCRIPTEN__) && !defined(__EMSCRIPTEN_PTHREADS__)
    for (uint32_t t = 0u; t < num_threads; ++t) {
        task_fn(task_ctx, t, num_threads);
    }
#else
    std::vector<std::thread> workers;
    workers.reserve(num_threads);
    for (uint32_t t = 1u; t < num_threads; ++t) {
        workers.emplace_back([=]() { task_fn(task_ctx, t, num_threads); });
    }
    task_fn(task_ctx, 0u, num_threads);
    for (auto& w : workers) w.join();
#endif
}

static void buggy_skip_pool(void* /*ctx*/, uint32_t num_threads, ocelot_task_fn_t task_fn, void* task_ctx) {
    /* Deliberately skips worker num_threads - 1 */
    for (uint32_t t = 0u; t + 1u < num_threads; ++t) {
        task_fn(task_ctx, t, num_threads);
    }
}

static void buggy_dup_pool(void* /*ctx*/, uint32_t num_threads, ocelot_task_fn_t task_fn, void* task_ctx) {
    /* Deliberately invokes worker 0 twice instead of worker 1 */
    task_fn(task_ctx, 0u, num_threads);
    for (uint32_t t = 0u; t + 1u < num_threads; ++t) {
        task_fn(task_ctx, (t == 0u) ? 0u : (t + 1u), num_threads);
    }
}

} // namespace

int main() {
    using namespace ocelot;

    /* 1. Byte-identical wire emission across 1T, 2T, 4T, 8T, and 3-way merge_partial + 8T decode_mt */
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
        CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.key_bytes = kb;
        cfg.max_keys = 0u; /* stateless so ingest_local_batch_mt & merge_partial all exercise full state */
        cfg.max_diff = 1024u;
        cfg.mtu_bytes = 1408u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0x77u + i);

        size_t ews = 0u, dws = 0u, emt8 = 0u, dmt8 = 0u;
        CHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_mt_scratch_bytes(&cfg, 8u, &emt8) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_mt_scratch_bytes(&cfg, 8u, &dmt8) == OCELOT_OK);

        AlignedBuf ea1(ews), ea_mt(ews), ea_s0(ews), ea_s1(ews), ea_s2(ews);
        AlignedBuf da(dws), em_buf(emt8), dm_buf(dmt8);

        /* Reference 1T encoder transcript */
        ocelot_sync_encoder_t* enc1 = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg, ea1.ptr, ews, &enc1) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(enc1, rem_k.data(), n_rem) == OCELOT_OK);
        std::vector<std::vector<uint8_t>> ref_frames;
        for (uint32_t f = 0u; f < 16u; ++f) {
            std::vector<uint8_t> fr(1408u);
            size_t flen = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc1, fr.data(), fr.size(), &flen) == OCELOT_OK);
            fr.resize(flen);
            ref_frames.push_back(fr);
        }

        /* Compare 2T, 4T, 8T encoder transcripts byte-for-byte against 1T! */
        const uint32_t thr_list[3] = {2u, 4u, 8u};
        for (uint32_t ti = 0u; ti < 3u; ++ti) {
            const uint32_t nt = thr_list[ti];
            size_t emt = 0u;
            CHECK(ocelot_sync_encoder_mt_scratch_bytes(&cfg, nt, &emt) == OCELOT_OK);
            ocelot_sync_encoder_t* enc_mt = nullptr;
            CHECK(ocelot_sync_encoder_init(&cfg, ea_mt.ptr, ews, &enc_mt) == OCELOT_OK);
            CHECK(ocelot_sync_encoder_ingest_batch_mt(enc_mt, rem_k.data(), n_rem, nt, real_thread_pool, nullptr, em_buf.ptr, emt) == OCELOT_OK);
            for (uint32_t f = 0u; f < 16u; ++f) {
                std::vector<uint8_t> fr(1408u);
                size_t flen = 0u;
                CHECK(ocelot_sync_encoder_emit_frame(enc_mt, fr.data(), fr.size(), &flen) == OCELOT_OK);
                fr.resize(flen);
                CHECK(fr == ref_frames[f]);
            }
        }

        /* Compare 3-shard merge_partial transcript byte-for-byte against 1T! */
        ocelot_sync_encoder_t *s0 = nullptr, *s1 = nullptr, *s2 = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg, ea_s0.ptr, ews, &s0) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_init(&cfg, ea_s1.ptr, ews, &s1) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_init(&cfg, ea_s2.ptr, ews, &s2) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch(s0, rem_k.data(), 1000u) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch_mt(s1, rem_k.data() + 1000u * kb, 2048u, 4u, real_thread_pool, nullptr, em_buf.ptr, emt8) == OCELOT_OK);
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
        CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, &dec) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch_mt(dec, loc_k.data(), n_loc, 4u, buggy_skip_pool, nullptr, dm_buf.ptr, dmt8) != OCELOT_OK);
        CHECK(ocelot_sync_decoder_reset(dec, &cfg) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch_mt(dec, loc_k.data(), n_loc, 4u, buggy_dup_pool, nullptr, dm_buf.ptr, dmt8) != OCELOT_OK);

        /* Valid 8T local ingestion + 8T decode_mt */
        CHECK(ocelot_sync_decoder_reset(dec, &cfg) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch_mt(dec, loc_k.data(), n_loc, 8u, real_thread_pool, nullptr, dm_buf.ptr, dmt8) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_reset(enc1, &cfg) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_ingest_batch_mt(enc1, rem_k.data(), n_rem, 8u, real_thread_pool, nullptr, em_buf.ptr, emt8) == OCELOT_OK);

        ocelot_status_t st = OCELOT_NEED_MORE;
        uint8_t fr[1408];
        for (uint32_t f = 0u; f < 64u && st == OCELOT_NEED_MORE; ++f) {
            size_t flen = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc1, fr, sizeof(fr), &flen) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(dec, fr, flen) == OCELOT_OK);
            st = ocelot_sync_decoder_decode_mt(dec, nullptr, 0u, 8u, real_thread_pool, nullptr, dm_buf.ptr, dmt8);
        }
        size_t rn = 0u, ln = 0u;
        CHECK(st == OCELOT_OK);
        CHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == d_r && ln == d_l);
        std::vector<uint8_t> mt_rem(rn * kb), mt_loc(ln * kb);
        CHECK(ocelot_sync_decoder_extract_diff(dec, mt_rem.data(), rn, mt_loc.data(), ln) == OCELOT_OK);

        /* Verify serial 1T reference decoder produces byte-identical directional diffs! */
        ocelot_sync_decoder_t* dec_ref = nullptr;
        AlignedBuf da_ref(dws);
        CHECK(ocelot_sync_decoder_init(&cfg, da_ref.ptr, dws, &dec_ref) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec_ref, loc_k.data(), n_loc) == OCELOT_OK);
        ocelot_status_t st_ref = OCELOT_NEED_MORE;
        for (uint32_t f = 0u; f < 16u && st_ref == OCELOT_NEED_MORE; ++f) {
            CHECK(ocelot_sync_decoder_ingest_frame(dec_ref, ref_frames[f].data(), ref_frames[f].size()) == OCELOT_OK);
            st_ref = ocelot_sync_decoder_decode(dec_ref, nullptr, 0u);
        }
        CHECK(st_ref == OCELOT_OK);
        std::vector<uint8_t> ref_rem(rn * kb), ref_loc(ln * kb);
        CHECK(ocelot_sync_decoder_extract_diff(dec_ref, ref_rem.data(), rn, ref_loc.data(), ln) == OCELOT_OK);
        CHECK(mt_rem == ref_rem && mt_loc == ref_loc);
    }

    /* 2. Concurrent independent sessions across 4 OS threads (0 TLS/static session cross-talk, Blueprint Risk #1) */
    {
        auto run_session_worker = [](uint32_t tid) {
                const uint32_t kb = (tid & 1u) ? 32u : 8u;
                ocelot_sync_config_t cfg{};
                CHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.key_bytes = kb;
                cfg.max_keys = 128u;
                cfg.max_diff = 64u;
                cfg.exporter_bytes = (tid & 2u) ? 32u : 0u;
                for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(tid * 37u + i);
                for (uint32_t i = 0u; i < 32u; ++i) cfg.channel_exporter[i] = static_cast<uint8_t>(tid * 53u + i);

                size_t ews = 0u, dws = 0u;
                CHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                AlignedBuf ea(ews), da(dws);

                for (uint32_t iter = 0u; iter < 8u; ++iter) {
                    cfg.session_id[0] = static_cast<uint8_t>(tid * 37u + iter);
                    ocelot_sync_encoder_t* enc = nullptr;
                    ocelot_sync_decoder_t* dec = nullptr;
                    CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ews, &enc) == OCELOT_OK);
                    CHECK(ocelot_sync_decoder_init(&cfg, da.ptr, dws, &dec) == OCELOT_OK);

                    std::vector<uint8_t> rem_k(20u * kb, 0u), loc_k(15u * kb, 0u);
                    for (uint32_t i = 0u; i < 12u; ++i) {
                        const uint64_t z = sync_core_splitmix64((static_cast<uint64_t>(tid) << 32u) ^ (iter << 16u) ^ i);
                        std::memcpy(rem_k.data() + i * kb, &z, 8u);
                        std::memcpy(loc_k.data() + i * kb, &z, 8u);
                    }
                    for (uint32_t i = 0u; i < 8u; ++i) {
                        const uint64_t z = sync_core_splitmix64(0xAA000000ULL ^ (tid << 16u) ^ (iter << 8u) ^ i);
                        std::memcpy(rem_k.data() + (12u + i) * kb, &z, 8u);
                    }
                    for (uint32_t i = 0u; i < 3u; ++i) {
                        const uint64_t z = sync_core_splitmix64(0x55000000ULL ^ (tid << 16u) ^ (iter << 8u) ^ i);
                        std::memcpy(loc_k.data() + (12u + i) * kb, &z, 8u);
                    }
                    CHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), 20u) == OCELOT_OK);
                    CHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), 15u) == OCELOT_OK);

                    uint8_t fr[512];
                    ocelot_status_t st = OCELOT_NEED_MORE;
                    for (uint32_t f = 0u; f < 64u && st == OCELOT_NEED_MORE; ++f) {
                        size_t fl = 0u;
                        CHECK(ocelot_sync_encoder_emit_frame(enc, fr, sizeof(fr), &fl) == OCELOT_OK);
                        CHECK(ocelot_sync_decoder_ingest_frame(dec, fr, fl) == OCELOT_OK);
                        st = ocelot_sync_decoder_decode(dec, nullptr, 0u);
                    }
                    size_t rn = 0u, ln = 0u;
                    CHECK(st == OCELOT_OK);
                    CHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == 8u && ln == 3u);
                }
        };
#if defined(__EMSCRIPTEN__) && !defined(__EMSCRIPTEN_PTHREADS__)
        for (uint32_t tid = 0u; tid < 4u; ++tid) run_session_worker(tid);
#else
        std::vector<std::thread> sess_threads;
        for (uint32_t tid = 0u; tid < 4u; ++tid) sess_threads.emplace_back(run_session_worker, tid);
        for (auto& t : sess_threads) t.join();
#endif
    }

    /* Sharded OWNED local-index 8T parallel ingestion, multi-batch commit & atomic rollback */
    {
        const uint32_t n_loc = 18000u;
        const uint32_t n_rem = 18050u;
        ocelot_sync_config_t cfg{};
        ocelot_sync_config_init(&cfg, sizeof(cfg));
        cfg.profile      = OCELOT_SYNC_PROFILE_GOLD;
        cfg.key_bytes    = 16u;
        cfg.max_keys     = 20000u;
        cfg.max_diff     = 512u;
        cfg.session_id[0] = 0x91u;

        size_t ews = 0u, dws = 0u, emt = 0u, dmt = 0u;
        CHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        CHECK(ocelot_sync_encoder_mt_scratch_bytes(&cfg, 8u, &emt) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_mt_scratch_bytes(&cfg, 8u, &dmt) == OCELOT_OK);
        AlignedBuf ea(ews), da1(dws), da8(dws), esc(emt), dsc(dmt);

        std::vector<uint8_t> loc_keys(static_cast<size_t>(n_loc) * 16u, 0u);
        std::vector<uint8_t> rem_keys(static_cast<size_t>(n_rem) * 16u, 0u);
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

        auto good_pool = [](void* /*ctx*/, uint32_t nt, ocelot_task_fn_t fn, void* tctx) {
            for (uint32_t t = 0u; t < nt; ++t) fn(tctx, t, nt);
        };
        auto skip_last_pool = [](void* /*ctx*/, uint32_t nt, ocelot_task_fn_t fn, void* tctx) {
            for (uint32_t t = 0u; t + 1u < nt; ++t) fn(tctx, t, nt);
        };

        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t *dec1 = nullptr, *dec8 = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ews, &enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da1.ptr, dws, &dec1) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg, da8.ptr, dws, &dec8) == OCELOT_OK);

        CHECK(ocelot_sync_encoder_ingest_batch_mt(enc, rem_keys.data(), n_rem, 8u, good_pool, nullptr, esc.ptr, emt) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_ingest_local_batch(dec1, loc_keys.data(), n_loc) == OCELOT_OK);

        /* Bad pool callback must fail closed & poison session; fresh init recovers cleanly */
        CHECK(ocelot_sync_decoder_ingest_local_batch_mt(dec8, loc_keys.data(), 10000u, 8u, skip_last_pool, nullptr, dsc.ptr, dmt) == OCELOT_BAD_STATE);
        CHECK(ocelot_sync_decoder_init(&cfg, da8.ptr, dws, &dec8) == OCELOT_OK);
        /* Intra-batch duplicate at index 5000 (chunk 1) must roll back cleanly */
        std::vector<uint8_t> dup_batch(loc_keys.begin(), loc_keys.begin() + 6000u * 16u);
        std::memcpy(dup_batch.data() + 5000u * 16u, dup_batch.data() + 17u * 16u, 16u);
        CHECK(ocelot_sync_decoder_ingest_local_batch_mt(dec8, dup_batch.data(), 6000u, 8u, good_pool, nullptr, dsc.ptr, dmt) == OCELOT_DUPLICATE_KEY);

        /* Valid two-batch incremental MT ingestion (10,000 + 8,000) + cross-batch duplicate rejection */
        CHECK(ocelot_sync_decoder_ingest_local_batch_mt(dec8, loc_keys.data(), 10000u, 8u, good_pool, nullptr, dsc.ptr, dmt) == OCELOT_OK);
        std::vector<uint8_t> cross_dup(loc_keys.begin() + 10000u * 16u, loc_keys.end());
        std::memcpy(cross_dup.data() + 4500u * 16u, loc_keys.data() + 42u * 16u, 16u);
        CHECK(ocelot_sync_decoder_ingest_local_batch_mt(dec8, cross_dup.data(), 8000u, 8u, good_pool, nullptr, dsc.ptr, dmt) == OCELOT_DUPLICATE_KEY);
        CHECK(ocelot_sync_decoder_ingest_local_batch_mt(dec8, loc_keys.data() + 10000u * 16u, 8000u, 8u, good_pool, nullptr, dsc.ptr, dmt) == OCELOT_OK);

        uint8_t fr[1408];
        ocelot_status_t st1 = OCELOT_NEED_MORE, st8 = OCELOT_NEED_MORE;
        for (uint32_t f = 0u; f < 64u && (st1 == OCELOT_NEED_MORE || st8 == OCELOT_NEED_MORE); ++f) {
            size_t fl = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(enc, fr, sizeof(fr), &fl) == OCELOT_OK);
            if (st1 == OCELOT_NEED_MORE) {
                CHECK(ocelot_sync_decoder_ingest_frame(dec1, fr, fl) == OCELOT_OK);
                st1 = ocelot_sync_decoder_decode(dec1, nullptr, 0u);
            }
            if (st8 == OCELOT_NEED_MORE) {
                CHECK(ocelot_sync_decoder_ingest_frame(dec8, fr, fl) == OCELOT_OK);
                st8 = ocelot_sync_decoder_decode_mt(dec8, nullptr, 0u, 8u, good_pool, nullptr, dsc.ptr, dmt);
            }
        }
        CHECK(st1 == OCELOT_OK && st8 == OCELOT_OK);
        size_t r1 = 0u, l1 = 0u, r8 = 0u, l8 = 0u;
        CHECK(ocelot_sync_decoder_diff_counts(dec1, &r1, &l1) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_diff_counts(dec8, &r8, &l8) == OCELOT_OK);
        CHECK(r1 == 150u && l1 == 100u && r8 == 150u && l8 == 100u);
    }

    std::puts("PASS: test_sync_mt (1T==2T==4T==8T==merge_partial wire parity, 8T decode_mt, malformed pool & concurrent sessions)");
    return 0;
}
