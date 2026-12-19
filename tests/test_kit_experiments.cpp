/*
 * Ocelot 2.0 Additive Streaming Helpers, Stateless MT Receiver & Gated Peeling Suite
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot.h"
#include "core/ocelot_core_internal.hpp"
#include "core/ocelot_v2_internal.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <vector>

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);       \
            std::abort();                                                                \
        }                                                                                \
    } while (0)

namespace {

/* 100% portable 64B-aligned RAII buffer (MSVC + 32-bit/64-bit POSIX/CRT, 0 posix_memalign dependency) */
struct AlignedBuf {
    void*  raw = nullptr;
    void*  ptr = nullptr;
    size_t cap = 0;

    explicit AlignedBuf(size_t n = 0) { resize(n); }
    ~AlignedBuf() { std::free(raw); }
    AlignedBuf(const AlignedBuf&) = delete;
    AlignedBuf& operator=(const AlignedBuf&) = delete;

    void resize(size_t n) {
        std::free(raw);
        raw = nullptr;
        ptr = nullptr;
        cap = (n + 63u) & ~size_t(63u);
        if (cap == 0u) cap = 64u;
        raw = std::malloc(cap + 64u);
        if (!raw) std::abort();
        const uintptr_t aligned = (reinterpret_cast<uintptr_t>(raw) + 63u) & ~uintptr_t(63u);
        ptr = reinterpret_cast<void*>(aligned);
        std::memset(ptr, 0xA5, cap);
    }
    uint8_t* bytes() { return static_cast<uint8_t*>(ptr); }
};

struct PoolTrace {
    std::atomic<uint32_t> pool_invocations{0u};
    std::atomic<uint32_t> worker_invocations{0u};
};

static void real_thread_pool_cb(void* ctx, uint32_t num_threads, ocelot_task_fn_t fn, void* task_ctx) {
    if (ctx) static_cast<PoolTrace*>(ctx)->pool_invocations.fetch_add(1u, std::memory_order_relaxed);
#if defined(__EMSCRIPTEN__) && !defined(__EMSCRIPTEN_PTHREADS__)
    for (uint32_t t = 0u; t < num_threads; ++t) {
        if (ctx) static_cast<PoolTrace*>(ctx)->worker_invocations.fetch_add(1u, std::memory_order_relaxed);
        fn(task_ctx, t, num_threads);
    }
#else
    std::vector<std::thread> threads;
    threads.reserve(num_threads > 1u ? (num_threads - 1u) : 0u);
    for (uint32_t t = 1u; t < num_threads; ++t) {
        threads.emplace_back([ctx, fn, task_ctx, t, num_threads]() {
            if (ctx) static_cast<PoolTrace*>(ctx)->worker_invocations.fetch_add(1u, std::memory_order_relaxed);
            fn(task_ctx, t, num_threads);
        });
    }
    if (ctx) static_cast<PoolTrace*>(ctx)->worker_invocations.fetch_add(1u, std::memory_order_relaxed);
    fn(task_ctx, 0u, num_threads);
    for (auto& th : threads) th.join();
#endif
}

static void bad_missing_worker_cb(void* /*ctx*/, uint32_t num_threads, ocelot_task_fn_t fn, void* task_ctx) {
    for (uint32_t t = 0u; t + 1u < num_threads; ++t) {
        fn(task_ctx, t, num_threads);
    }
}

static void bad_dup_worker_cb(void* /*ctx*/, uint32_t num_threads, ocelot_task_fn_t fn, void* task_ctx) {
    for (uint32_t t = 0u; t < num_threads; ++t) {
        fn(task_ctx, t, num_threads);
    }
    fn(task_ctx, 1u, num_threads);
}

static uint64_t next_u64(uint64_t& s) {
    s += 0x9E3779B97F4A7C15ULL;
    uint64_t z = (s ^ (s >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void test_decoder_layout_and_interleave_anchor() {
#if INTPTR_MAX == INT64_MAX
    CHECK(sizeof(ocelot_decoder_t) == 1536u);
#endif
    CHECK(ocelot_burst_interleave32_frame(0u) == 0u);
    CHECK(ocelot_burst_interleave32_frame(1u) == 1u);
    CHECK(ocelot_burst_interleave32_frame(2u) == 9u);
    CHECK(ocelot_burst_interleave32_frame(3u) == 17u);
    CHECK(ocelot_burst_interleave32_frame(4u) == 25u);
    CHECK(ocelot_burst_interleave32_frame(5u) == 2u);
    CHECK(ocelot_burst_interleave32_frame(32u) == 32u);
    CHECK(ocelot_burst_interleave32_frame(33u) == 33u);

    uint32_t seen_mask = 0u;
    for (uint32_t s = 1u; s <= 32u; ++s) {
        const uint32_t f = ocelot_burst_interleave32_frame(s);
        CHECK(f >= 1u && f <= 32u);
        seen_mask |= (1u << (f - 1u));
    }
    CHECK(seen_mask == 0xFFFFFFFFu);

    uint64_t rng = 0x123456789ABCDEF0ULL;
    const size_t n_common = 256u, n_rem = 200u, n_loc = 200u;
    std::vector<uint64_t> a_keys, b_keys, want_rem, want_loc;
    for (size_t i = 0; i < n_common; ++i) {
        const uint64_t k = (i + 1ULL) * 100003ULL ^ next_u64(rng);
        a_keys.push_back(k);
        b_keys.push_back(k);
    }
    for (size_t i = 0; i < n_rem; ++i) {
        const uint64_t k = 0x1000000000000000ULL + i * 17ULL;
        a_keys.push_back(k);
        want_rem.push_back(k);
    }
    for (size_t i = 0; i < n_loc; ++i) {
        const uint64_t k = 0x2000000000000000ULL + i * 19ULL;
        b_keys.push_back(k);
        want_loc.push_back(k);
    }

    ocelot_config_t cfg{};
    CHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
    cfg.profile = OCELOT_PROFILE_PAIR3_21B;
    cfg.flags = OCELOT_FLAG_PRF_AES128_MMO;
    cfg.key_bytes = 8u;
    cfg.max_keys = 0u;
    cfg.max_cells = 1024u;
    cfg.max_diff = 1024u;
    cfg.session_id[0] = 0x42u;

    size_t e_ws = 0u, d_ws = 0u;
    CHECK(ocelot_encoder_workspace_bytes(&cfg, &e_ws) == OCELOT_OK);
    CHECK(ocelot_decoder_workspace_bytes(&cfg, &d_ws) == OCELOT_OK);
    AlignedBuf ea(e_ws), da_unprot(d_ws), da_prot(d_ws);
    ocelot_encoder_t* enc = nullptr;
    ocelot_decoder_t* dec_u = nullptr;
    ocelot_decoder_t* dec_p = nullptr;
    CHECK(ocelot_encoder_init(&cfg, ea.ptr, ea.cap, &enc) == OCELOT_OK);
    CHECK(ocelot_decoder_init(&cfg, da_unprot.ptr, da_unprot.cap, &dec_u) == OCELOT_OK);
    CHECK(ocelot_decoder_init(&cfg, da_prot.ptr, da_prot.cap, &dec_p) == OCELOT_OK);
    CHECK(ocelot_encoder_ingest_batch(enc, a_keys.data(), a_keys.size()) == OCELOT_OK);
    CHECK(ocelot_decoder_ingest_local_batch(dec_u, b_keys.data(), b_keys.size()) == OCELOT_OK);
    CHECK(ocelot_decoder_ingest_local_batch(dec_p, b_keys.data(), b_keys.size()) == OCELOT_OK);

    uint8_t fbuf[1024];
    bool solved_u = false, solved_p = false;
    for (uint32_t slot = 0u; slot < 64u; ++slot) {
        const bool drop = (slot < 4u);
        if (!solved_u) {
            const uint32_t fu = ocelot_schedule_tx_frame(slot, /*anchor_dup_slot=*/0u, /*interleave=*/1u);
            if (fu * 16u < cfg.max_cells && !drop) {
                size_t len = 0u;
                CHECK(ocelot_encoder_emit_cells(enc, fu * 16u, 16u, fbuf, sizeof(fbuf), &len) == OCELOT_OK);
                if (ocelot_decoder_ingest_remote_frame(dec_u, fbuf, len) == OCELOT_OK &&
                    ocelot_decoder_step_peel(dec_u, UINT32_MAX) == OCELOT_OK) {
                    solved_u = true;
                }
            }
        }
        if (!solved_p) {
            const uint32_t fp = ocelot_schedule_tx_frame(slot, /*anchor_dup_slot=*/8u, /*interleave=*/1u);
            if (fp * 16u < cfg.max_cells && !drop) {
                size_t len = 0u;
                CHECK(ocelot_encoder_emit_cells(enc, fp * 16u, 16u, fbuf, sizeof(fbuf), &len) == OCELOT_OK);
                const ocelot_status_t ist = ocelot_decoder_ingest_remote_frame(dec_p, fbuf, len);
                CHECK(ist == OCELOT_OK || ist == OCELOT_OUT_OF_ORDER);
                if (ocelot_decoder_has_anchor(dec_p) &&
                    ocelot_decoder_step_peel(dec_p, UINT32_MAX) == OCELOT_OK) {
                    solved_p = true;
                }
            }
        }
    }
    CHECK(!solved_u && ocelot_decoder_has_anchor(dec_u) == 0u);
    CHECK(solved_p && ocelot_decoder_has_anchor(dec_p) == 1u);

    size_t nr = 0u, nl = 0u;
    CHECK(ocelot_decoder_diff_counts(dec_p, &nr, &nl) == OCELOT_OK);
    CHECK(nr == n_rem && nl == n_loc);
    std::vector<uint64_t> got_r(nr), got_l(nl);
    CHECK(ocelot_decoder_extract_diff(dec_p, got_r.data(), nr, got_l.data(), nl) == OCELOT_OK);
    std::sort(got_r.begin(), got_r.end());
    std::sort(got_l.begin(), got_l.end());
    std::sort(want_rem.begin(), want_rem.end());
    std::sort(want_loc.begin(), want_loc.end());
    CHECK(got_r == want_rem);
    CHECK(got_l == want_loc);
}

static void test_mt_receiver_guard_and_large_parallel_directional() {
    uint64_t rng = 0xCAFEBABE12345678ULL;

    /* Part A: Sub-threshold (< 131,072 keys) validates mt_scratch fail-closed, then delegates to serial 1T (0 pool wakeups!) */
    {
        const size_t n_common = 4000u, n_rem = 150u, n_loc = 170u;
        std::vector<uint64_t> a_keys, b_keys, want_rem, want_loc;
        for (size_t i = 0; i < n_common; ++i) {
            const uint64_t k = next_u64(rng) ^ (0xAA00ULL + i);
            a_keys.push_back(k);
            b_keys.push_back(k);
        }
        for (size_t i = 0; i < n_rem; ++i) {
            const uint64_t k = 0x1100000000000000ULL + i * 31ULL;
            a_keys.push_back(k);
            want_rem.push_back(k);
        }
        for (size_t i = 0; i < n_loc; ++i) {
            const uint64_t k = 0x2200000000000000ULL + i * 37ULL;
            b_keys.push_back(k);
            want_loc.push_back(k);
        }

        ocelot_config_t cfg{};
        CHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_PROFILE_PAIR3_21B;
        cfg.flags = OCELOT_FLAG_PRF_AES128_MMO | OCELOT_FLAG_PINSKETCH_D32;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u;
        cfg.max_cells = 1024u;
        cfg.max_diff = 1024u;

        size_t e_ws = 0u, d_ws = 0u, mt_bytes = 0u;
        CHECK(ocelot_encoder_workspace_bytes(&cfg, &e_ws) == OCELOT_OK);
        CHECK(ocelot_decoder_workspace_bytes(&cfg, &d_ws) == OCELOT_OK);
        CHECK(ocelot_decoder_mt_scratch_bytes(&cfg, 4u, &mt_bytes) == OCELOT_OK);
        CHECK(mt_bytes > 0u);

        AlignedBuf ea(e_ws), da(d_ws), scr(mt_bytes + 64u);
        ocelot_encoder_t* enc = nullptr;
        ocelot_decoder_t* dec = nullptr;
        CHECK(ocelot_encoder_init(&cfg, ea.ptr, ea.cap, &enc) == OCELOT_OK);
        CHECK(ocelot_decoder_init(&cfg, da.ptr, da.cap, &dec) == OCELOT_OK);

        /* Misaligned and short scratch MUST still fail closed below 131,072 keys */
        PoolTrace trace{};
        CHECK(ocelot_decoder_ingest_local_batch_mt(
                  dec, b_keys.data(), b_keys.size(), 4u,
                  real_thread_pool_cb, &trace, scr.bytes() + 1u, mt_bytes) == OCELOT_UNALIGNED_ARENA);
        CHECK(ocelot_decoder_ingest_local_batch_mt(
                  dec, b_keys.data(), b_keys.size(), 4u,
                  real_thread_pool_cb, &trace, scr.bytes(), mt_bytes - 1u) == OCELOT_BUFFER_TOO_SMALL);
        CHECK(trace.pool_invocations.load() == 0u);

        /* Valid call below 131,072 keys delegates to 1T without waking worker pool */
        CHECK(ocelot_decoder_ingest_local_batch_mt(
                  dec, b_keys.data(), b_keys.size(), 4u,
                  real_thread_pool_cb, &trace, scr.bytes(), mt_bytes) == OCELOT_OK);
        CHECK(trace.pool_invocations.load() == 0u);

        CHECK(ocelot_encoder_ingest_batch(enc, a_keys.data(), a_keys.size()) == OCELOT_OK);
        size_t fb = 0u, wlen = 0u;
        CHECK(ocelot_frame_bytes_bound(static_cast<ocelot_profile_t>(cfg.profile), cfg.flags, 0u, cfg.max_cells, &fb) == OCELOT_OK);
        std::vector<uint8_t> wire(fb);
        CHECK(ocelot_encoder_emit_cells(enc, 0u, cfg.max_cells, wire.data(), wire.size(), &wlen) == OCELOT_OK);
        CHECK(ocelot_decoder_ingest_remote_frame(dec, wire.data(), wlen) == OCELOT_OK);
        CHECK(ocelot_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);

        size_t nr = 0u, nl = 0u;
        CHECK(ocelot_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
        CHECK(nr == n_rem && nl == n_loc);
        std::vector<uint64_t> got_r(nr), got_l(nl);
        CHECK(ocelot_decoder_extract_diff(dec, got_r.data(), nr, got_l.data(), nl) == OCELOT_OK);
        std::sort(got_r.begin(), got_r.end());
        std::sort(got_l.begin(), got_l.end());
        std::sort(want_rem.begin(), want_rem.end());
        std::sort(want_loc.begin(), want_loc.end());
        CHECK(got_r == want_rem && got_l == want_loc);
    }

    /* Part B: Above-threshold (N >= 131,072 keys) exercises real multi-worker execution, rollback & full directional oracle (A03) */
    {
        const size_t n_common = 132000u, n_rem = 180u, n_loc = 220u;
        std::vector<uint64_t> a_keys, b_keys, want_rem, want_loc;
        a_keys.reserve(n_common + n_rem);
        b_keys.reserve(n_common + n_loc);
        for (size_t i = 0; i < n_common; ++i) {
            const uint64_t k = next_u64(rng) ^ (0x5500000000000000ULL + i * 13ULL);
            a_keys.push_back(k);
            b_keys.push_back(k);
        }
        for (size_t i = 0; i < n_rem; ++i) {
            const uint64_t k = 0x7100000000000000ULL + i * 41ULL;
            a_keys.push_back(k);
            want_rem.push_back(k);
        }
        for (size_t i = 0; i < n_loc; ++i) {
            const uint64_t k = 0x8200000000000000ULL + i * 43ULL;
            b_keys.push_back(k);
            want_loc.push_back(k);
        }
        std::sort(want_rem.begin(), want_rem.end());
        std::sort(want_loc.begin(), want_loc.end());

        ocelot_config_t cfg{};
        CHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_PROFILE_PAIR3_21B;
        cfg.flags = OCELOT_FLAG_PRF_AES128_MMO | OCELOT_FLAG_PINSKETCH_D32;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u;
        cfg.max_cells = 1024u;
        cfg.max_diff = 1024u;
        cfg.commitment_bytes = 32u;
        cfg.session_id[3] = 0x9Du;

        size_t e_ws = 0u, d_ws = 0u, enc_mt_ws = 0u, dec_mt_ws = 0u, fb = 0u, wlen = 0u;
        CHECK(ocelot_encoder_workspace_bytes(&cfg, &e_ws) == OCELOT_OK);
        CHECK(ocelot_decoder_workspace_bytes(&cfg, &d_ws) == OCELOT_OK);
        CHECK(ocelot_encoder_mt_scratch_bytes(&cfg, 4u, &enc_mt_ws) == OCELOT_OK);
        CHECK(ocelot_decoder_mt_scratch_bytes(&cfg, 4u, &dec_mt_ws) == OCELOT_OK);
        CHECK(ocelot_frame_bytes_bound(static_cast<ocelot_profile_t>(cfg.profile), cfg.flags, 0u, cfg.max_cells, &fb) == OCELOT_OK);

        AlignedBuf ea(e_ws), da_ref(d_ws), da_mt(d_ws), enc_scr(enc_mt_ws), dec_scr(dec_mt_ws);
        ocelot_encoder_t* enc = nullptr;
        ocelot_decoder_t* dec_ref = nullptr;
        ocelot_decoder_t* dec_mt = nullptr;
        CHECK(ocelot_encoder_init(&cfg, ea.ptr, ea.cap, &enc) == OCELOT_OK);
        CHECK(ocelot_decoder_init(&cfg, da_ref.ptr, da_ref.cap, &dec_ref) == OCELOT_OK);
        CHECK(ocelot_decoder_init(&cfg, da_mt.ptr, da_mt.cap, &dec_mt) == OCELOT_OK);

        CHECK(ocelot_encoder_ingest_batch_mt(
                  enc, a_keys.data(), a_keys.size(), 4u,
                  real_thread_pool_cb, nullptr, enc_scr.ptr, enc_mt_ws) == OCELOT_OK);
        CHECK(ocelot_decoder_ingest_local_batch(dec_ref, b_keys.data(), b_keys.size()) == OCELOT_OK);

        /* Copy ground-truth encoder set commitment into both decoders so commitment verification also succeeds end-to-end */
        for (uint32_t cw = 0u; cw < 4u; ++cw) {
            ocelot::core_store_le64(cfg.remote_commitment + cw * 8u, enc->commit_acc[cw]);
        }
        CHECK(ocelot_decoder_reset(dec_ref, &cfg, 0) == OCELOT_OK);
        CHECK(ocelot_decoder_reset(dec_mt, &cfg, 0) == OCELOT_OK);
        CHECK(ocelot_decoder_ingest_local_batch(dec_ref, b_keys.data(), b_keys.size()) == OCELOT_OK);

        /* Malformed worker callbacks at N >= 131,072 MUST rollback worker 0 cleanly (including local_commit[4]!) */
        CHECK(ocelot_decoder_ingest_local_batch_mt(
                  dec_mt, b_keys.data(), b_keys.size(), 4u,
                  bad_missing_worker_cb, nullptr, dec_scr.ptr, dec_mt_ws) == OCELOT_BAD_STATE);
        CHECK(dec_mt->diff_vtc_lo == 0ULL && dec_mt->diff_vtc_hi == 0ULL);
        CHECK(dec_mt->local_commit[0] == 0ULL && dec_mt->local_commit[1] == 0ULL &&
              dec_mt->local_commit[2] == 0ULL && dec_mt->local_commit[3] == 0ULL);
        CHECK(ocelot_decoder_ingest_local_batch_mt(
                  dec_mt, b_keys.data(), b_keys.size(), 4u,
                  bad_dup_worker_cb, nullptr, dec_scr.ptr, dec_mt_ws) == OCELOT_BAD_STATE);
        CHECK(dec_mt->diff_vtc_lo == 0ULL && dec_mt->diff_vtc_hi == 0ULL);
        CHECK(dec_mt->local_commit[0] == 0ULL && dec_mt->local_commit[1] == 0ULL &&
              dec_mt->local_commit[2] == 0ULL && dec_mt->local_commit[3] == 0ULL);

        /* Real 4-worker parallel ingestion at N = 132,220 >= 131,072 */
        PoolTrace trace{};
        CHECK(ocelot_decoder_ingest_local_batch_mt(
                  dec_mt, b_keys.data(), b_keys.size(), 4u,
                  real_thread_pool_cb, &trace, dec_scr.ptr, dec_mt_ws) == OCELOT_OK);
        CHECK(trace.pool_invocations.load() == 1u && trace.worker_invocations.load() == 4u);

        const size_t cell_bytes = static_cast<size_t>(cfg.max_cells) * dec_ref->spec.ram_cell_stride;
        CHECK(dec_mt->diff_vtc_lo == dec_ref->diff_vtc_lo && dec_mt->diff_vtc_hi == dec_ref->diff_vtc_hi);
        CHECK(std::memcmp(dec_mt->local_commit, dec_ref->local_commit, sizeof(dec_ref->local_commit)) == 0);
        CHECK(std::memcmp(dec_mt->diff_s3, dec_ref->diff_s3, sizeof(dec_ref->diff_s3)) == 0);
        CHECK(std::memcmp(dec_mt->diff_pinsketch_odd, dec_ref->diff_pinsketch_odd, sizeof(dec_ref->diff_pinsketch_odd)) == 0);
        CHECK(std::memcmp(dec_mt->diff_cells, dec_ref->diff_cells, cell_bytes) == 0);

        std::vector<uint8_t> wire(fb);
        CHECK(ocelot_encoder_emit_cells(enc, 0u, cfg.max_cells, wire.data(), wire.size(), &wlen) == OCELOT_OK);
        CHECK(ocelot_decoder_ingest_remote_frame(dec_mt, wire.data(), wlen) == OCELOT_OK);
        CHECK(ocelot_decoder_step_peel(dec_mt, UINT32_MAX) == OCELOT_OK);

        size_t nr = 0u, nl = 0u;
        CHECK(ocelot_decoder_diff_counts(dec_mt, &nr, &nl) == OCELOT_OK);
        CHECK(nr == n_rem && nl == n_loc);
        std::vector<uint64_t> got_r(nr), got_l(nl);
        CHECK(ocelot_decoder_extract_diff(dec_mt, got_r.data(), nr, got_l.data(), nl) == OCELOT_OK);
        std::sort(got_r.begin(), got_r.end());
        std::sort(got_l.begin(), got_l.end());
        CHECK(got_r == want_rem && got_l == want_loc);
    }
}

static void test_peel_gate_128bit_and_newton_pinsketch_parity() {
    uint64_t rng = 0x55AA55AA11223344ULL;
    const size_t n_common = 4096u, n_rem = 500u, n_loc = 500u;
    std::vector<uint64_t> a_keys, b_keys, want_rem, want_loc;
    for (size_t i = 0; i < n_common; ++i) {
        const uint64_t k = next_u64(rng);
        a_keys.push_back(k);
        b_keys.push_back(k);
    }
    for (size_t i = 0; i < n_rem; ++i) {
        const uint64_t k = 0x4000000000000000ULL + i * 23ULL;
        a_keys.push_back(k);
        want_rem.push_back(k);
    }
    for (size_t i = 0; i < n_loc; ++i) {
        const uint64_t k = 0x8000000000000000ULL + i * 29ULL;
        b_keys.push_back(k);
        want_loc.push_back(k);
    }
    std::sort(want_rem.begin(), want_rem.end());
    std::sort(want_loc.begin(), want_loc.end());

    ocelot_config_t cfg{};
    CHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
    cfg.profile = OCELOT_PROFILE_PAIR3_24B; /* 32-bit signed cell counts for extreme count-wrap safety! */
    cfg.flags = OCELOT_FLAG_PRF_AES128_MMO;
    cfg.key_bytes = 8u;
    cfg.max_keys = 0u;
    cfg.max_cells = 1024u;
    cfg.max_diff = 2048u;

    size_t e_ws = 0u, d_ws = 0u;
    CHECK(ocelot_encoder_workspace_bytes(&cfg, &e_ws) == OCELOT_OK);
    CHECK(ocelot_decoder_workspace_bytes(&cfg, &d_ws) == OCELOT_OK);
    AlignedBuf ea(e_ws), da_gate(d_ws), da_gap(d_ws);
    ocelot_encoder_t* enc = nullptr;
    ocelot_decoder_t* dec_gate = nullptr;
    ocelot_decoder_t* dec_gap = nullptr;
    CHECK(ocelot_encoder_init(&cfg, ea.ptr, ea.cap, &enc) == OCELOT_OK);
    CHECK(ocelot_decoder_init(&cfg, da_gate.ptr, da_gate.cap, &dec_gate) == OCELOT_OK);
    CHECK(ocelot_decoder_init(&cfg, da_gap.ptr, da_gap.cap, &dec_gap) == OCELOT_OK);
    CHECK(ocelot_encoder_ingest_batch(enc, a_keys.data(), a_keys.size()) == OCELOT_OK);
    /* Split local ingest across pre-remote and mid-sleeping-gate batches to verify energy cursor reset! */
    const size_t half_b = b_keys.size() / 2u;
    CHECK(ocelot_decoder_ingest_local_batch(dec_gate, b_keys.data(), half_b) == OCELOT_OK);
    CHECK(ocelot_decoder_ingest_local_batch(dec_gap, b_keys.data(), b_keys.size()) == OCELOT_OK);

    CHECK(ocelot_decoder_set_peel_gate(dec_gate, 1u) == OCELOT_OK);
    CHECK(ocelot_decoder_set_peel_gate(dec_gap, 300u) == OCELOT_OK);

    uint8_t fbuf[1024];
    for (uint32_t c = 0u; c < 768u; c += 16u) {
        size_t fl = 0u;
        CHECK(ocelot_encoder_emit_cells(enc, c, 16u, fbuf, sizeof(fbuf), &fl) == OCELOT_OK);
        CHECK(ocelot_decoder_ingest_remote_frame(dec_gate, fbuf, fl) == OCELOT_OK);
        if (c == 128u) {
            /* Second local batch arrives while gate is sleeping at cursor=144 -> must reset energy cursor cleanly! */
            CHECK(!dec_gate->gate_awake && dec_gate->gate_adj_cursor > 65u);
            CHECK(ocelot_decoder_ingest_local_batch(dec_gate, b_keys.data() + half_b, b_keys.size() - half_b) == OCELOT_OK);
            CHECK(dec_gate->gate_adj_cursor == 65u && dec_gate->gate_adj_energy_lo == 0ULL && dec_gate->gate_adj_energy_hi == 0ULL);
        }
        const bool is_end = (c + 16u == 768u);
        const ocelot_status_t gst = ocelot_decoder_step_peel_gated(dec_gate, UINT32_MAX, is_end ? 1u : 0u);
        CHECK(is_end ? (gst == OCELOT_OK) : (gst == OCELOT_NEED_MORE));

        if (!dec_gap->reconciled && c != 32u) {
            CHECK(ocelot_decoder_ingest_remote_frame(dec_gap, fbuf, fl) == OCELOT_OK);
            if (c > 32u) {
                CHECK(ocelot_decoder_contiguous_prefix_cells(dec_gap) == 32u);
            }
            (void)ocelot_decoder_step_peel_gated(dec_gap, UINT32_MAX, 0u);
            if (c > 32u) {
                /* Gap bypass MUST wake gate permanently before mutating peel! */
                CHECK(dec_gap->gate_awake);
            }
        }
    }
    CHECK(dec_gap->reconciled);

    size_t nr = 0u, nl = 0u;
    CHECK(ocelot_decoder_diff_counts(dec_gate, &nr, &nl) == OCELOT_OK);
    CHECK(nr == n_rem && nl == n_loc);
    std::vector<uint64_t> got_r(nr), got_l(nl);
    CHECK(ocelot_decoder_extract_diff(dec_gate, got_r.data(), nr, got_l.data(), nl) == OCELOT_OK);
    std::sort(got_r.begin(), got_r.end());
    std::sort(got_l.begin(), got_l.end());
    CHECK(got_r == want_rem && got_l == want_loc);

    /* Verify 128-bit RHS (T = UINT32_MAX) and 32-bit int32 count difference (INT32_MAX vs INT32_MIN) never overflow/UB */
    {
        ocelot_config_t cfg32 = cfg;
        cfg32.profile = OCELOT_PROFILE_PAIR3_24B; /* 32-bit count cell (!is_cnt8) */
        size_t d32_ws = 0u;
        CHECK(ocelot_decoder_workspace_bytes(&cfg32, &d32_ws) == OCELOT_OK);
        AlignedBuf da32(d32_ws);
        ocelot_decoder_t* dec_ovf = nullptr;
        CHECK(ocelot_decoder_init(&cfg32, da32.ptr, da32.cap, &dec_ovf) == OCELOT_OK);
        CHECK(ocelot_decoder_set_peel_gate(dec_ovf, UINT32_MAX) == OCELOT_OK);
        dec_ovf->anchor_received = true;
        for (uint32_t c = 0u; c < 80u; ++c) {
            dec_ovf->rx_bitmap[c >> 3] |= static_cast<uint8_t>(1u << (c & 7u));
        }
        dec_ovf->rx_cell_count = 65u;
        dec_ovf->max_rx_cell_plus1 = 65u;
        /* At n == 65 (0 energy samples), sleeping gate MUST stay asleep and return OCELOT_NEED_MORE! */
        CHECK(ocelot_decoder_step_peel_gated(dec_ovf, 16u, 0u) == OCELOT_NEED_MORE);
        CHECK(!dec_ovf->gate_awake);

        /* Craft INT32_MIN vs INT32_MAX adjacent cell counts at u = 65..66 (difference 2^32 - 1) */
        dec_ovf->rx_cell_count = 67u;
        dec_ovf->max_rx_cell_plus1 = 67u;
        const int32_t c64_v = INT32_MIN;
        const int32_t c65_v = INT32_MAX;
        const uint32_t stride32 = dec_ovf->spec.ram_cell_stride;
        std::memcpy(dec_ovf->diff_cells + 64u * stride32 + (stride32 - 4u), &c64_v, 4u);
        std::memcpy(dec_ovf->diff_cells + 65u * stride32 + (stride32 - 4u), &c65_v, 4u);
        /* dc^2 = (2^32 - 1)^2, u*dc^2 > 65 * 2^64 -> exercises 128-bit gate_adj_energy_hi > 0 cleanly with 0 UB! */
        CHECK(ocelot_decoder_step_peel_gated(dec_ovf, 0u, 0u) == OCELOT_NEED_MORE);
        CHECK(dec_ovf->gate_adj_energy_hi > 0ULL);
    }

    /* Verify O3 PinSketch Newton fast path handles PS24 (cap=24), cap=1..2, and {0, 1} even-parity root 0! */
    {
        const ocelot::OcelotKernelTable* kt = ocelot::ocelot_resolve_kernels(OCELOT_ISA_AUTO);
        uint64_t syn32[32] = {};
        const uint64_t roots_01[2] = {0ULL, 1ULL};
        kt->gf64_pinsketch_accum_d32(roots_01, 2u, syn32);
        uint64_t ps24_padded[32] = {};
        std::memcpy(ps24_padded, syn32, 24u * sizeof(uint64_t));

        uint64_t out_roots[32] = {};
        uint32_t out_cnt = 0u;
        /* {0, 1} with expected_parity = 0 (even) MUST return both {0, 1}! */
        CHECK(ocelot::ocelot_v2_pinsketch_solve_cap(kt, ps24_padded, 24u, 0, out_roots, out_cnt));
        CHECK(out_cnt == 2u && out_roots[0] == 0ULL && out_roots[1] == 1ULL);

        /* {1} with expected_parity = 1 (odd) and zero-padded PS24 MUST succeed via Newton d=1 fast path! */
        const uint64_t single_nz = 0x123456789ABCDEF1ULL;
        std::memset(syn32, 0, sizeof(syn32));
        kt->gf64_pinsketch_accum_d32(&single_nz, 1u, syn32);
        std::memset(ps24_padded, 0, sizeof(ps24_padded));
        std::memcpy(ps24_padded, syn32, 24u * sizeof(uint64_t));
        CHECK(ocelot::ocelot_v2_pinsketch_solve_cap(kt, ps24_padded, 24u, 1, out_roots, out_cnt));
        CHECK(out_cnt == 1u && out_roots[0] == single_nz);

        /* cap = 1 and cap = 2 boundary calls MUST NOT read past cap (R3-Nit-05) */
        CHECK(ocelot::ocelot_v2_pinsketch_solve_cap(kt, &single_nz, 1u, 1, out_roots, out_cnt));
        CHECK(out_cnt == 1u && out_roots[0] == single_nz);
        /* {0, single_nz} at cap = 1 exceeds capacity -> must reject! */
        CHECK(!ocelot::ocelot_v2_pinsketch_solve_cap(kt, &single_nz, 1u, 0, out_roots, out_cnt));

        /* Explicit cap = 2 tests: d=1, d=2 ({0,a} & {a,b}), and d=3 rejection on exact 2-word buffer */
        uint64_t syn2_bad[2] = {single_nz, 0ULL};
        CHECK(!ocelot::ocelot_v2_pinsketch_solve_cap(kt, syn2_bad, 2u, 1, out_roots, out_cnt));
        uint64_t syn2[2] = {syn32[0], syn32[1]};
        CHECK(ocelot::ocelot_v2_pinsketch_solve_cap(kt, syn2, 2u, 1, out_roots, out_cnt));
        CHECK(out_cnt == 1u && out_roots[0] == single_nz);
        CHECK(ocelot::ocelot_v2_pinsketch_solve_cap(kt, syn2, 2u, 0, out_roots, out_cnt));
        CHECK(out_cnt == 2u && out_roots[0] == 0ULL && out_roots[1] == single_nz);

        const uint64_t roots_ab[2] = {0x13579BDF2468ACE1ULL, 0xFEDCBA9876543213ULL};
        std::memset(syn32, 0, sizeof(syn32));
        kt->gf64_pinsketch_accum_d32(roots_ab, 2u, syn32);
        syn2[0] = syn32[0];
        syn2[1] = syn32[1];
        CHECK(ocelot::ocelot_v2_pinsketch_solve_cap(kt, syn2, 2u, 0, out_roots, out_cnt));
        CHECK(out_cnt == 2u && out_roots[0] == roots_ab[0] && out_roots[1] == roots_ab[1]);

        /* 3-root {0, a, b} (expected_parity = 1): rejected at cap = 2, solved at cap = 24 via d=2 + 0-root Newton branch! */
        CHECK(!ocelot::ocelot_v2_pinsketch_solve_cap(kt, syn2, 2u, 1, out_roots, out_cnt));
        std::memset(ps24_padded, 0, sizeof(ps24_padded));
        std::memcpy(ps24_padded, syn32, 24u * sizeof(uint64_t));
        CHECK(ocelot::ocelot_v2_pinsketch_solve_cap(kt, ps24_padded, 24u, 1, out_roots, out_cnt));
        CHECK(out_cnt == 3u && out_roots[0] == 0ULL && out_roots[1] == roots_ab[0] && out_roots[2] == roots_ab[1]);

        const uint64_t roots_abc[3] = {0x1111ULL, 0x2222ULL, 0x4444ULL};
        std::memset(syn32, 0, sizeof(syn32));
        kt->gf64_pinsketch_accum_d32(roots_abc, 3u, syn32);
        syn2[0] = syn32[0];
        syn2[1] = syn32[1];
        CHECK(!ocelot::ocelot_v2_pinsketch_solve_cap(kt, syn2, 2u, 1, out_roots, out_cnt));

        /* Exhaustively verify Win #1 v2_gf48_mul_short18_batch_hw across all 48 x 18 = 864 basis pairs + boundary 2^17! */
        std::vector<uint64_t> a_vec, b_vec, ref_out(864u), fast_out(864u);
        a_vec.reserve(864u);
        b_vec.reserve(864u);
        for (unsigned bi = 0u; bi < 48u; ++bi) {
            for (unsigned bj = 0u; bj < 18u; ++bj) {
                a_vec.push_back(1ULL << bi);
                b_vec.push_back(1ULL << bj);
            }
        }
        ocelot::v2_gf48_mul_batch_hw(kt, a_vec.data(), b_vec.data(), ref_out.data(), 864u);
        /* Test both out-of-place and in-place (out == a) */
        ocelot::v2_gf48_mul_short18_batch_hw(kt, a_vec.data(), b_vec.data(), fast_out.data(), 864u);
        CHECK(fast_out == ref_out);
        std::vector<uint64_t> inplace_a = a_vec;
        ocelot::v2_gf48_mul_short18_batch_hw(kt, inplace_a.data(), b_vec.data(), inplace_a.data(), 864u);
        CHECK(inplace_a == ref_out);
    }

    /* R3-Nit-04: Closed-form 64-bit RHS wrap discriminator on 100 * E <= 2 * T * (n - 65) * n:
     * At n = 65601, n_span = (n - 65) * n = 2^16 * (2^16 + 65) = 2^32 + 65 * 2^16.
     * With T = 2^31 (0x80000000u -> 2*T = 2^32), exact 128-bit RHS = 2^64 + 65 * 2^48 (rhs_hi = 1, rhs_lo = 18295873486192640).
     * Setting c[64] = 20000000, c[65..n-1] = 0 yields E = 65 * (2e7)^2 = 2.6e16 -> lhs = 100 * E = 2.6e18 (lhs_hi = 0).
     * Since lhs_lo (2.6e18) > rhs_lo (1.83e16), a 64-bit RHS wrap bug would keep gate asleep, whereas exact 128-bit
     * (0, 2.6e18) <= (1, 1.83e16) MUST wake the gate! */
    {
        ocelot_config_t cfg_rhs{};
        CHECK(ocelot_config_init(&cfg_rhs, sizeof(cfg_rhs)) == OCELOT_OK);
        cfg_rhs.profile = OCELOT_PROFILE_PAIR3_24B;
        cfg_rhs.key_bytes = 8u;
        cfg_rhs.max_keys = 0u;
        cfg_rhs.max_cells = 65664u;
        cfg_rhs.max_diff = 128u;
        size_t d_rhs_ws = 0u;
        CHECK(ocelot_decoder_workspace_bytes(&cfg_rhs, &d_rhs_ws) == OCELOT_OK);
        AlignedBuf da_rhs(d_rhs_ws);
        ocelot_decoder_t* dec_rhs = nullptr;
        CHECK(ocelot_decoder_init(&cfg_rhs, da_rhs.ptr, da_rhs.cap, &dec_rhs) == OCELOT_OK);
        CHECK(ocelot_decoder_set_peel_gate(dec_rhs, 0x80000000u) == OCELOT_OK);
        dec_rhs->anchor_received = true;
        std::memset(dec_rhs->rx_bitmap, 0xFF, 65600u / 8u);
        dec_rhs->rx_bitmap[65600u >> 3] = 0x01u;
        dec_rhs->rx_cell_count = 65601u;
        dec_rhs->max_rx_cell_plus1 = 65601u;
        const int32_t big_cnt = 20000000;
        const uint32_t st_rhs = dec_rhs->spec.ram_cell_stride;
        std::memcpy(dec_rhs->diff_cells + 64u * st_rhs + (st_rhs - 4u), &big_cnt, 4u);
        (void)ocelot_decoder_step_peel_gated(dec_rhs, 0u, 0u);
        CHECK(dec_rhs->gate_awake && dec_rhs->gate_adj_energy_lo == 26000000000000000ULL && dec_rhs->gate_adj_energy_hi == 0ULL);
    }

    /* R3-P1-06, R3-P1-07 & R3-P2-05:
     * 1) Mixed step_peel -> set_peel_gate (OCELOT_BAD_STATE) -> step_peel_gated (never suppresses mid-peel!)
     * 2) Sleeping Packet-0 (n = 16 <= 65) honors pop_budget == 0 && force_final_peel == 0 (R3-P2-05)
     * 3) Sleeping Packet-0 propagates definitive OCELOT_CORRUPT (tampered remote_commitment) and OCELOT_CAPACITY (R3-P1-07) */
    {
        ocelot_config_t cfg_p0{};
        CHECK(ocelot_config_init(&cfg_p0, sizeof(cfg_p0)) == OCELOT_OK);
        cfg_p0.profile = OCELOT_PROFILE_PAIR3_21B;
        cfg_p0.flags = OCELOT_FLAG_PRF_AES128_MMO | OCELOT_FLAG_PINSKETCH_D32;
        cfg_p0.key_bytes = 8u;
        cfg_p0.max_keys = 0u;
        cfg_p0.max_cells = 128u;
        cfg_p0.max_diff = 16u;
        cfg_p0.commitment_bytes = 32u;

        size_t ep_ws = 0u, dp_ws = 0u, p0_fb = 0u, p0_len = 0u, f96_len = 0u;
        CHECK(ocelot_encoder_workspace_bytes(&cfg_p0, &ep_ws) == OCELOT_OK);
        CHECK(ocelot_decoder_workspace_bytes(&cfg_p0, &dp_ws) == OCELOT_OK);
        CHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_21B, cfg_p0.flags, 0u, 96u, &p0_fb) == OCELOT_OK);
        AlignedBuf ea_p0(ep_ws), da_p0(dp_ws);
        ocelot_encoder_t* enc_p0 = nullptr;
        ocelot_decoder_t* dec_p0 = nullptr;
        CHECK(ocelot_encoder_init(&cfg_p0, ea_p0.ptr, ea_p0.cap, &enc_p0) == OCELOT_OK);
        const uint64_t two_keys[2] = {0xA11CE001ULL, 0xA11CE002ULL};
        CHECK(ocelot_encoder_ingest_batch(enc_p0, two_keys, 2u) == OCELOT_OK);
        for (uint32_t cw = 0u; cw < 4u; ++cw) {
            ocelot::core_store_le64(cfg_p0.remote_commitment + cw * 8u, enc_p0->commit_acc[cw]);
        }
        std::vector<uint8_t> frm16(p0_fb), frm96(p0_fb);
        CHECK(ocelot_encoder_emit_cells(enc_p0, 0u, 16u, frm16.data(), frm16.size(), &p0_len) == OCELOT_OK);
        CHECK(ocelot_encoder_emit_cells(enc_p0, 0u, 96u, frm96.data(), frm96.size(), &f96_len) == OCELOT_OK);

        /* (a) R3-P2-05: Solvable n=16 sleeping gate with pop_budget=0, force_final_peel=0 MUST NOT peel/commit */
        CHECK(ocelot_decoder_init(&cfg_p0, da_p0.ptr, da_p0.cap, &dec_p0) == OCELOT_OK);
        CHECK(ocelot_decoder_set_peel_gate(dec_p0, 300u) == OCELOT_OK);
        CHECK(ocelot_decoder_ingest_remote_frame(dec_p0, frm16.data(), p0_len) == OCELOT_OK);
        CHECK(ocelot_decoder_step_peel_gated(dec_p0, 0u, 0u) == OCELOT_NEED_MORE);
        CHECK(!dec_p0->reconciled && !dec_p0->gate_awake);
        /* With budget >= 1, Packet-0 PinSketch solves and reconciles cleanly */
        CHECK(ocelot_decoder_step_peel_gated(dec_p0, 1u, 0u) == OCELOT_OK);
        CHECK(dec_p0->reconciled);
        /* R3-P1-06: set_peel_gate after reconciled MUST reject with OCELOT_BAD_STATE */
        CHECK(ocelot_decoder_set_peel_gate(dec_p0, 100u) == OCELOT_BAD_STATE);

        /* (b) R3-P1-07: Sleeping n=16 gate with tampered remote_commitment MUST return OCELOT_CORRUPT (never NEED_MORE!) */
        ocelot_config_t bad_cmt_cfg = cfg_p0;
        bad_cmt_cfg.remote_commitment[0] ^= 0xFFu;
        CHECK(ocelot_decoder_reset(dec_p0, &bad_cmt_cfg, 0) == OCELOT_OK);
        CHECK(ocelot_decoder_set_peel_gate(dec_p0, 300u) == OCELOT_OK);
        CHECK(ocelot_decoder_ingest_remote_frame(dec_p0, frm16.data(), p0_len) == OCELOT_OK);
        CHECK(ocelot_decoder_step_peel_gated(dec_p0, 16u, 0u) == OCELOT_CORRUPT);

        /* (c) R3-P1-07: Sleeping n=16 gate exceeding max_diff=1 MUST return OCELOT_CAPACITY (never NEED_MORE!) */
        ocelot_config_t cap_cfg = cfg_p0;
        cap_cfg.max_diff = 1u;
        CHECK(ocelot_decoder_reset(dec_p0, &cap_cfg, 0) == OCELOT_OK);
        CHECK(ocelot_decoder_set_peel_gate(dec_p0, 300u) == OCELOT_OK);
        CHECK(ocelot_decoder_ingest_remote_frame(dec_p0, frm16.data(), p0_len) == OCELOT_OK);
        CHECK(ocelot_decoder_step_peel_gated(dec_p0, 16u, 0u) == OCELOT_CAPACITY);

        /* (d) R3-P1-06: Mixed step_peel(1) -> set_peel_gate (OCELOT_BAD_STATE) -> step_peel_gated continues to OCELOT_OK */
        ocelot_config_t mix_cfg = cfg_p0;
        mix_cfg.flags = OCELOT_FLAG_PRF_AES128_MMO; /* no PinSketch Packet-0 shortcut, pure peel */
        CHECK(ocelot_encoder_reset(enc_p0, &mix_cfg, 0) == OCELOT_OK);
        const uint64_t four_keys[4] = {0xB001ULL, 0xB002ULL, 0xB003ULL, 0xB004ULL};
        CHECK(ocelot_encoder_ingest_batch(enc_p0, four_keys, 4u) == OCELOT_OK);
        for (uint32_t cw = 0u; cw < 4u; ++cw) {
            ocelot::core_store_le64(mix_cfg.remote_commitment + cw * 8u, enc_p0->commit_acc[cw]);
        }
        CHECK(ocelot_encoder_emit_cells(enc_p0, 0u, 96u, frm96.data(), frm96.size(), &f96_len) == OCELOT_OK);
        CHECK(ocelot_decoder_reset(dec_p0, &mix_cfg, 0) == OCELOT_OK);
        /* Huge gate threshold that would stay asleep if step_peel did not permanently wake the gate */
        CHECK(ocelot_decoder_set_peel_gate(dec_p0, UINT32_MAX) == OCELOT_OK);
        CHECK(ocelot_decoder_ingest_remote_frame(dec_p0, frm96.data(), f96_len) == OCELOT_OK);
        CHECK(ocelot_decoder_step_peel(dec_p0, 1u) == OCELOT_MORE_WORK);
        CHECK(dec_p0->peel_started && dec_p0->gate_awake);
        CHECK(ocelot_decoder_set_peel_gate(dec_p0, 150u) == OCELOT_BAD_STATE);
        CHECK(ocelot_decoder_step_peel_gated(dec_p0, UINT32_MAX, 0u) == OCELOT_OK);

        /* (e) R3-P2-05: Awake gated Packet-0 (n=16, threshold=0, pure peel without PinSketch) strictly obeys pop_budget=0 and pop_budget=1! */
        CHECK(ocelot_encoder_emit_cells(enc_p0, 0u, 16u, frm16.data(), frm16.size(), &p0_len) == OCELOT_OK);
        CHECK(ocelot_decoder_reset(dec_p0, &mix_cfg, 0) == OCELOT_OK);
        CHECK(ocelot_decoder_ingest_remote_frame(dec_p0, frm16.data(), p0_len) == OCELOT_OK);
        const ocelot_status_t b0_st = ocelot_decoder_step_peel_gated(dec_p0, 0u, 0u);
        CHECK((b0_st == OCELOT_MORE_WORK || b0_st == OCELOT_NEED_MORE) && !dec_p0->reconciled);
        const ocelot_status_t b1_st = ocelot_decoder_step_peel_gated(dec_p0, 1u, 0u);
        CHECK(b1_st != OCELOT_OK && !dec_p0->reconciled);
    }
}

} // namespace

int main() {
    test_decoder_layout_and_interleave_anchor();
    test_mt_receiver_guard_and_large_parallel_directional();
    test_peel_gate_128bit_and_newton_pinsketch_parity();
    std::printf("PASS: test_kit_experiments (1536B layout, interleave32/anchor, <131072 1T-guard + >=131072 MT directional oracle, 128b peel gate, PS24/{0,1} Newton & GF48x18b mul)\n");
    return 0;
}
