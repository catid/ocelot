/*
 * Ocelot 2.0 Additive Streaming Helpers, Stateless MT Receiver & Gated Peeling Suite
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot.h"
#include "core/ocelot_core_internal.hpp"
#include "internal/ocelot_sync_internal.hpp"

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


static void kit_set_profile(ocelot_stream_config_t& c, ocelot::ocelot_stream_profile_t p) {
    using namespace ocelot;
    switch (p) {
        case OCELOT_STREAM_PROFILE_PAIR3_21B:
            c.cell_kind = OCELOT_CELL_PAIR3; c.count_width = OCELOT_COUNT_PACKED8; break;
        case OCELOT_STREAM_PROFILE_PAIR3_20B:
            c.cell_kind = OCELOT_CELL_PAIR3; c.count_width = OCELOT_COUNT_PACKED8_TAG24; break;
        case OCELOT_STREAM_PROFILE_PAIR3_24B:
            c.cell_kind = OCELOT_CELL_PAIR3; c.count_width = OCELOT_COUNT_ALIGNED32; break;
        case OCELOT_STREAM_PROFILE_SINGLETON_16B:
            c.cell_kind = OCELOT_CELL_SINGLETON; c.count_width = OCELOT_COUNT_ALIGNED32;
            c.flags |= OCELOT_STREAM_FLAG_NO_S3_ESCAPE; break;
        default:
            c.cell_kind = OCELOT_CELL_PAIR3; c.count_width = OCELOT_COUNT_PACKED8; break;
    }
}

static ocelot_status_t kit_enc_ws(const ocelot_stream_config_t* c, size_t* out) {
    ocelot_stream_plan_t pl{};
    const ocelot_status_t st = ocelot_stream_plan(c, 1u, &pl);
    if (st == OCELOT_OK) *out = pl.encoder_workspace_bytes;
    return st;
}

static ocelot_status_t kit_dec_ws(const ocelot_stream_config_t* c, size_t* out) {
    ocelot_stream_plan_t pl{};
    const ocelot_status_t st = ocelot_stream_plan(c, 1u, &pl);
    if (st == OCELOT_OK) *out = pl.decoder_workspace_bytes;
    return st;
}

static ocelot_status_t kit_enc_mt_ws(const ocelot_stream_config_t* c, uint32_t nt, size_t* out) {
    ocelot_stream_plan_t pl{};
    const ocelot_status_t st = ocelot_stream_plan(c, nt, &pl);
    if (st == OCELOT_OK) *out = pl.encoder_scratch_bytes;
    return st;
}

static ocelot_status_t kit_dec_mt_ws(const ocelot_stream_config_t* c, uint32_t nt, size_t* out) {
    ocelot_stream_plan_t pl{};
    const ocelot_status_t st = ocelot_stream_plan(c, nt, &pl);
    if (st == OCELOT_OK) *out = pl.decoder_scratch_bytes;
    return st;
}

static ocelot_status_t kit_frame_bound(ocelot::ocelot_stream_profile_t p, uint32_t flags, uint32_t start, uint32_t cnt, size_t* out) {
    uint32_t wf = ocelot::kStreamWireFlagPrfAes128Mmo;
    if ((flags & OCELOT_STREAM_FLAG_PINSKETCH_D32) != 0u) wf |= ocelot::kStreamWireFlagPinsketchD32;
    ocelot::ProfileSpec sp{};
    if (ocelot::get_profile_spec_raw(static_cast<uint32_t>(p), sp) && !sp.is_pair3 &&
        (flags & OCELOT_STREAM_FLAG_NO_S3_ESCAPE) == 0u) {
        wf |= ocelot::kStreamWireFlagS3Escape;
    }
    return ocelot::stream_frame_bytes_internal(static_cast<uint32_t>(p), wf, start, cnt, out);
}

static ocelot_status_t kit_poll_stream(ocelot_stream_decoder_t* dec, uint32_t budget, uint32_t force) {
    ocelot_progress_t prog{};
    const ocelot_status_t st = ocelot_stream_decoder_poll(dec, budget, force, &prog);
    if (st != OCELOT_OK) return st;
    if (prog.kind == OCELOT_PROGRESS_VERIFIED) return OCELOT_OK;
    if (prog.kind == OCELOT_PROGRESS_MORE_WORK) return OCELOT_MORE_WORK;
    return OCELOT_NEED_MORE;
}

static ocelot_status_t kit_step_peel_plain(ocelot_stream_decoder_t* dec, uint32_t budget) {
    return ocelot::stream_decoder_step_peel_internal(dec, budget);
}

static ocelot_status_t kit_set_peel_gate(ocelot_stream_decoder_t* dec, uint32_t thresh_x100) {
    if (!dec) return OCELOT_INVALID_INPUT;
    if (dec->peel_started || dec->reconciled || dec->capacity_exceeded) return OCELOT_BAD_STATE;
    dec->gate_threshold_x100 = thresh_x100;
    dec->gate_awake       = (thresh_x100 == 0u);
    dec->gate_adj_cursor  = 65u;
    dec->gate_adj_energy_lo = 0ULL;
    dec->gate_adj_energy_hi = 0ULL;
    return OCELOT_OK;
}

static ocelot_status_t kit_ingest_enc_mt(
    ocelot_stream_encoder_t* enc, const void* keys, size_t count,
    uint32_t nt, ocelot_thread_fn_t fn, void* pctx, void* scr, size_t scr_b)
{
    if (!enc) return OCELOT_INVALID_INPUT;
    if (nt > 1u) {
        if (!fn || !scr) return OCELOT_INVALID_INPUT;
        if ((reinterpret_cast<uintptr_t>(scr) & 63u) != 0u) return OCELOT_UNALIGNED_ARENA;
    }
    const ocelot_exec_t prev = enc->bound_exec;
    enc->bound_exec = {nt, fn, pctx, scr, scr_b};
    const ocelot_status_t st = ocelot_stream_encoder_ingest_batch(enc, keys, count);
    enc->bound_exec = prev;
    return st;
}

static ocelot_status_t kit_ingest_dec_mt(
    ocelot_stream_decoder_t* dec, const void* keys, size_t count,
    uint32_t nt, ocelot_thread_fn_t fn, void* pctx, void* scr, size_t scr_b)
{
    if (!dec) return OCELOT_INVALID_INPUT;
    if (nt > 1u) {
        if (!fn || !scr) return OCELOT_INVALID_INPUT;
        if ((reinterpret_cast<uintptr_t>(scr) & 63u) != 0u) return OCELOT_UNALIGNED_ARENA;
        size_t ws = 0u, req_sc = 0u;
        (void)ocelot::stream_compute_decoder_sizes(dec->cfg, dec->spec, nt, ws, req_sc);
        if (scr_b < req_sc) return OCELOT_BUFFER_TOO_SMALL;
    }
    const ocelot_exec_t prev = dec->bound_exec;
    dec->bound_exec = {nt, fn, pctx, scr, scr_b};
    const ocelot_status_t st = ocelot_stream_decoder_ingest_local_batch(dec, keys, count);
    dec->bound_exec = prev;
    return st;
}

static ocelot_status_t kit_diff_counts(const ocelot_stream_decoder_t* dec, size_t* nr, size_t* nl) {
    ocelot_diff_view_t dv{};
    const ocelot_status_t st = ocelot_stream_decoder_diff_view(dec, &dv);
    if (st != OCELOT_OK) return st;
    *nr = dv.remote_only.count;
    *nl = dv.local_only.count;
    return OCELOT_OK;
}

static uint64_t next_u64(uint64_t& s) {
    s += 0x9E3779B97F4A7C15ULL;
    uint64_t z = (s ^ (s >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void test_decoder_layout_and_interleave_anchor() {
#if INTPTR_MAX == INT64_MAX
    CHECK(sizeof(ocelot_stream_decoder_t) == 1728u && (sizeof(ocelot_stream_decoder_t) % 64u) == 0u);
#endif
    CHECK(ocelot_stream_burst_interleave32_frame(0u) == 0u);
    CHECK(ocelot_stream_burst_interleave32_frame(1u) == 1u);
    CHECK(ocelot_stream_burst_interleave32_frame(2u) == 9u);
    CHECK(ocelot_stream_burst_interleave32_frame(3u) == 17u);
    CHECK(ocelot_stream_burst_interleave32_frame(4u) == 25u);
    CHECK(ocelot_stream_burst_interleave32_frame(5u) == 2u);
    CHECK(ocelot_stream_burst_interleave32_frame(32u) == 32u);
    CHECK(ocelot_stream_burst_interleave32_frame(33u) == 33u);

    uint32_t seen_mask = 0u;
    for (uint32_t s = 1u; s <= 32u; ++s) {
        const uint32_t f = ocelot_stream_burst_interleave32_frame(s);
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

    ocelot_stream_config_t cfg{};
    cfg.prf = OCELOT_PRF_AES128_MMO;
    kit_set_profile(cfg, ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B);
    cfg.prf = OCELOT_PRF_AES128_MMO;
    cfg.key_bytes = 8u;
    cfg.max_keys = 0u;
    cfg.max_cells = 1024u;
    cfg.max_diff = 1024u;
    cfg.session_id[0] = 0x42u;

    size_t e_ws = 0u, d_ws = 0u;
    CHECK(kit_enc_ws(&cfg, &e_ws) == OCELOT_OK);
    CHECK(kit_dec_ws(&cfg, &d_ws) == OCELOT_OK);
    AlignedBuf ea(e_ws), da_unprot(d_ws), da_prot(d_ws);
    ocelot_stream_encoder_t* enc = nullptr;
    ocelot_stream_decoder_t* dec_u = nullptr;
    ocelot_stream_decoder_t* dec_p = nullptr;
    CHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.cap, nullptr, &enc) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_init(&cfg, da_unprot.ptr, da_unprot.cap, nullptr, &dec_u) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_init(&cfg, da_prot.ptr, da_prot.cap, nullptr, &dec_p) == OCELOT_OK);
    CHECK(ocelot_stream_encoder_ingest_batch(enc, a_keys.data(), a_keys.size()) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_ingest_local_batch(dec_u, b_keys.data(), b_keys.size()) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_ingest_local_batch(dec_p, b_keys.data(), b_keys.size()) == OCELOT_OK);

    uint8_t fbuf[1024];
    bool solved_u = false, solved_p = false;
    for (uint32_t slot = 0u; slot < 64u; ++slot) {
        const bool drop = (slot < 4u);
        if (!solved_u) {
            const uint32_t fu = ocelot_stream_schedule_tx_frame(slot, /*anchor_dup_slot=*/0u, /*interleave=*/1u);
            if (fu * 16u < cfg.max_cells && !drop) {
                size_t len = 0u;
                CHECK(ocelot_stream_encoder_emit_cells(enc, fu * 16u, 16u, fbuf, sizeof(fbuf), &len) == OCELOT_OK);
                if (ocelot_stream_decoder_ingest_frame(dec_u, fbuf, len) == OCELOT_OK &&
                    kit_step_peel_plain(dec_u, UINT32_MAX) == OCELOT_OK) {
                    solved_u = true;
                }
            }
        }
        if (!solved_p) {
            const uint32_t fp = ocelot_stream_schedule_tx_frame(slot, /*anchor_dup_slot=*/8u, /*interleave=*/1u);
            if (fp * 16u < cfg.max_cells && !drop) {
                size_t len = 0u;
                CHECK(ocelot_stream_encoder_emit_cells(enc, fp * 16u, 16u, fbuf, sizeof(fbuf), &len) == OCELOT_OK);
                const ocelot_status_t ist = ocelot_stream_decoder_ingest_frame(dec_p, fbuf, len);
                CHECK(ist == OCELOT_OK || ist == OCELOT_OUT_OF_ORDER);
                if (ocelot_stream_decoder_has_anchor(dec_p) &&
                    kit_step_peel_plain(dec_p, UINT32_MAX) == OCELOT_OK) {
                    solved_p = true;
                }
            }
        }
    }
    CHECK(!solved_u && ocelot_stream_decoder_has_anchor(dec_u) == 0u);
    CHECK(solved_p && ocelot_stream_decoder_has_anchor(dec_p) == 1u);

    size_t nr = 0u, nl = 0u;
    CHECK(kit_diff_counts(dec_p, &nr, &nl) == OCELOT_OK);
    CHECK(nr == n_rem && nl == n_loc);
    std::vector<uint64_t> got_r(nr), got_l(nl);
    CHECK(ocelot_stream_decoder_extract_diff(dec_p, got_r.data(), nr, got_l.data(), nl, nullptr, nullptr) == OCELOT_OK);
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

        ocelot_stream_config_t cfg{};
        cfg.prf = OCELOT_PRF_AES128_MMO;
        kit_set_profile(cfg, ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B);
        cfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u;
        cfg.max_cells = 1024u;
        cfg.max_diff = 1024u;

        size_t e_ws = 0u, d_ws = 0u, mt_bytes = 0u;
        CHECK(kit_enc_ws(&cfg, &e_ws) == OCELOT_OK);
        CHECK(kit_dec_ws(&cfg, &d_ws) == OCELOT_OK);
        CHECK(kit_dec_mt_ws(&cfg, 4u, &mt_bytes) == OCELOT_OK);
        CHECK(mt_bytes > 0u);

        AlignedBuf ea(e_ws), da(d_ws), scr(mt_bytes + 64u);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        CHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.cap, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.cap, nullptr, &dec) == OCELOT_OK);

        /* P1-25d: Misaligned and short scratch MUST fail closed directly through production ocelot_stream_decoder_init */
        PoolTrace trace{};
        {
            AlignedBuf da_bad(d_ws);
            ocelot_stream_decoder_t* bad_dec = nullptr;
            const ocelot_exec_t unaligned_ex = {4u, real_thread_pool_cb, &trace, scr.bytes() + 1u, mt_bytes};
            const ocelot_exec_t short_ex     = {4u, real_thread_pool_cb, &trace, scr.bytes(), mt_bytes - 1u};
            CHECK(ocelot_stream_decoder_init(&cfg, da_bad.ptr, da_bad.cap, &unaligned_ex, &bad_dec) == OCELOT_UNALIGNED_ARENA);
            CHECK(ocelot_stream_decoder_init(&cfg, da_bad.ptr, da_bad.cap, &short_ex, &bad_dec) == OCELOT_BUFFER_TOO_SMALL);
            CHECK(bad_dec == nullptr);
            CHECK(trace.pool_invocations.load() == 0u);
        }

        /* Valid bound 4T exec below 131,072 keys delegates to 1T directly in production ingest without waking worker pool */
        const ocelot_exec_t valid_ex = {4u, real_thread_pool_cb, &trace, scr.bytes(), mt_bytes};
        CHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.cap, &valid_ex, &dec) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_local_batch(dec, b_keys.data(), b_keys.size()) == OCELOT_OK);
        CHECK(trace.pool_invocations.load() == 0u);

        CHECK(ocelot_stream_encoder_ingest_batch(enc, a_keys.data(), a_keys.size()) == OCELOT_OK);
        size_t fb = 0u, wlen = 0u;
        CHECK(kit_frame_bound(ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, cfg.max_cells, &fb) == OCELOT_OK);
        std::vector<uint8_t> wire(fb);
        CHECK(ocelot_stream_encoder_emit_cells(enc, 0u, cfg.max_cells, wire.data(), wire.size(), &wlen) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(dec, wire.data(), wlen) == OCELOT_OK);
        CHECK(kit_step_peel_plain(dec, UINT32_MAX) == OCELOT_OK);

        size_t nr = 0u, nl = 0u;
        CHECK(kit_diff_counts(dec, &nr, &nl) == OCELOT_OK);
        CHECK(nr == n_rem && nl == n_loc);
        std::vector<uint64_t> got_r(nr), got_l(nl);
        CHECK(ocelot_stream_decoder_extract_diff(dec, got_r.data(), nr, got_l.data(), nl, nullptr, nullptr) == OCELOT_OK);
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

        ocelot_stream_config_t cfg{};
        cfg.prf = OCELOT_PRF_AES128_MMO;
        kit_set_profile(cfg, ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B);
        cfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u;
        cfg.max_cells = 1024u;
        cfg.max_diff = 1024u;
        uint8_t rem_commit_buf[32]{}; cfg.remote_commitment_32 = rem_commit_buf;
        cfg.session_id[3] = 0x9Du;

        size_t e_ws = 0u, d_ws = 0u, enc_mt_ws = 0u, dec_mt_ws = 0u, fb = 0u, wlen = 0u;
        CHECK(kit_enc_ws(&cfg, &e_ws) == OCELOT_OK);
        CHECK(kit_dec_ws(&cfg, &d_ws) == OCELOT_OK);
        CHECK(kit_enc_mt_ws(&cfg, 4u, &enc_mt_ws) == OCELOT_OK);
        CHECK(kit_dec_mt_ws(&cfg, 4u, &dec_mt_ws) == OCELOT_OK);
        CHECK(kit_frame_bound(ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, cfg.max_cells, &fb) == OCELOT_OK);

        AlignedBuf ea(e_ws), da_ref(d_ws), da_mt(d_ws), enc_scr(enc_mt_ws), dec_scr(dec_mt_ws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec_ref = nullptr;
        ocelot_stream_decoder_t* dec_mt = nullptr;
        CHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.cap, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_init(&cfg, da_ref.ptr, da_ref.cap, nullptr, &dec_ref) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_init(&cfg, da_mt.ptr, da_mt.cap, nullptr, &dec_mt) == OCELOT_OK);

        CHECK(kit_ingest_enc_mt(
                  enc, a_keys.data(), a_keys.size(), 4u,
                  real_thread_pool_cb, nullptr, enc_scr.ptr, enc_mt_ws) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_local_batch(dec_ref, b_keys.data(), b_keys.size()) == OCELOT_OK);

        /* Copy ground-truth encoder set commitment into both decoders so commitment verification also succeeds end-to-end */
        for (uint32_t cw = 0u; cw < 4u; ++cw) {
            ocelot::core_store_le64(rem_commit_buf + cw * 8u, enc->commit_acc[cw]);
        }
        CHECK(ocelot_stream_decoder_reset(dec_ref, &cfg, nullptr, 0) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_reset(dec_mt, &cfg, nullptr, 0) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_local_batch(dec_ref, b_keys.data(), b_keys.size()) == OCELOT_OK);

        /* Malformed worker callbacks at N >= 131,072 MUST rollback worker 0 cleanly (including local_commit[4]!) */
        CHECK(kit_ingest_dec_mt(
                  dec_mt, b_keys.data(), b_keys.size(), 4u,
                  bad_missing_worker_cb, nullptr, dec_scr.ptr, dec_mt_ws) == OCELOT_BAD_STATE);
        CHECK(dec_mt->diff_vtc_lo == 0ULL && dec_mt->diff_vtc_hi == 0ULL);
        CHECK(dec_mt->local_commit[0] == 0ULL && dec_mt->local_commit[1] == 0ULL &&
              dec_mt->local_commit[2] == 0ULL && dec_mt->local_commit[3] == 0ULL);
        CHECK(kit_ingest_dec_mt(
                  dec_mt, b_keys.data(), b_keys.size(), 4u,
                  bad_dup_worker_cb, nullptr, dec_scr.ptr, dec_mt_ws) == OCELOT_BAD_STATE);
        CHECK(dec_mt->diff_vtc_lo == 0ULL && dec_mt->diff_vtc_hi == 0ULL);
        CHECK(dec_mt->local_commit[0] == 0ULL && dec_mt->local_commit[1] == 0ULL &&
              dec_mt->local_commit[2] == 0ULL && dec_mt->local_commit[3] == 0ULL);

        /* Real 4-worker parallel ingestion at N = 132,220 >= 131,072 */
        PoolTrace trace{};
        CHECK(kit_ingest_dec_mt(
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
        CHECK(ocelot_stream_encoder_emit_cells(enc, 0u, cfg.max_cells, wire.data(), wire.size(), &wlen) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(dec_mt, wire.data(), wlen) == OCELOT_OK);
        CHECK(kit_step_peel_plain(dec_mt, UINT32_MAX) == OCELOT_OK);

        size_t nr = 0u, nl = 0u;
        CHECK(kit_diff_counts(dec_mt, &nr, &nl) == OCELOT_OK);
        CHECK(nr == n_rem && nl == n_loc);
        std::vector<uint64_t> got_r(nr), got_l(nl);
        CHECK(ocelot_stream_decoder_extract_diff(dec_mt, got_r.data(), nr, got_l.data(), nl, nullptr, nullptr) == OCELOT_OK);
        std::sort(got_r.begin(), got_r.end());
        std::sort(got_l.begin(), got_l.end());
        CHECK(got_r == want_rem && got_l == want_loc);
    }

    /* Part C: Stateful (max_keys >= 16,384) 32-shard ArenaKeySet parallel MT ingestion, multi-batch & rollback */
    {
        const size_t n_common = 20000u, n_rem = 120u, n_loc = 140u;
        std::vector<uint64_t> a_keys, b_keys, want_rem, want_loc;
        a_keys.reserve(n_common + n_rem);
        b_keys.reserve(n_common + n_loc);
        for (size_t i = 0; i < n_common; ++i) {
            const uint64_t k = next_u64(rng) ^ (0x9900000000000000ULL + i * 29ULL);
            a_keys.push_back(k);
            b_keys.push_back(k);
        }
        for (size_t i = 0; i < n_rem; ++i) {
            const uint64_t k = 0xA100000000000000ULL + i * 47ULL;
            a_keys.push_back(k);
            want_rem.push_back(k);
        }
        for (size_t i = 0; i < n_loc; ++i) {
            const uint64_t k = 0xB200000000000000ULL + i * 53ULL;
            b_keys.push_back(k);
            want_loc.push_back(k);
        }
        std::sort(want_rem.begin(), want_rem.end());
        std::sort(want_loc.begin(), want_loc.end());

        ocelot_stream_config_t cfg{};
        cfg.prf = OCELOT_PRF_AES128_MMO;
        kit_set_profile(cfg, ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B);
        cfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32;
        cfg.key_bytes = 8u;
        cfg.max_keys = 24000u;
        cfg.max_cells = 1024u;
        cfg.max_diff = 1024u;
        uint8_t rem_commit_buf[32]{}; cfg.remote_commitment_32 = rem_commit_buf;
        cfg.session_id[4] = 0x71u;

        size_t e_ws = 0u, d_ws = 0u, enc_mt_ws = 0u, dec_mt_ws = 0u, fb = 0u, wlen = 0u;
        CHECK(kit_enc_ws(&cfg, &e_ws) == OCELOT_OK);
        CHECK(kit_dec_ws(&cfg, &d_ws) == OCELOT_OK);
        CHECK(kit_enc_mt_ws(&cfg, 4u, &enc_mt_ws) == OCELOT_OK);
        CHECK(kit_dec_mt_ws(&cfg, 4u, &dec_mt_ws) == OCELOT_OK);
        CHECK(kit_frame_bound(ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, cfg.max_cells, &fb) == OCELOT_OK);

        AlignedBuf ea(e_ws), da_ref(d_ws), da_mt(d_ws), enc_scr(enc_mt_ws), dec_scr(dec_mt_ws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec_ref = nullptr;
        ocelot_stream_decoder_t* dec_mt = nullptr;
        CHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.cap, nullptr, &enc) == OCELOT_OK);
        CHECK(kit_ingest_enc_mt(
                  enc, a_keys.data(), a_keys.size(), 4u,
                  real_thread_pool_cb, nullptr, enc_scr.ptr, enc_mt_ws) == OCELOT_OK);
        for (uint32_t cw = 0u; cw < 4u; ++cw) {
            ocelot::core_store_le64(rem_commit_buf + cw * 8u, enc->commit_acc[cw]);
        }
        CHECK(ocelot_stream_decoder_init(&cfg, da_ref.ptr, da_ref.cap, nullptr, &dec_ref) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_init(&cfg, da_mt.ptr, da_mt.cap, nullptr, &dec_mt) == OCELOT_OK);

        CHECK(ocelot_stream_decoder_ingest_local_batch(dec_ref, b_keys.data(), b_keys.size()) == OCELOT_OK);

        /* Bad worker callback & intra-batch duplicate in chunk 1 must roll back ArenaKeySet cleanly */
        CHECK(kit_ingest_dec_mt(
                  dec_mt, b_keys.data(), b_keys.size(), 4u,
                  bad_missing_worker_cb, nullptr, dec_scr.ptr, dec_mt_ws) == OCELOT_BAD_STATE);
        CHECK(dec_mt->local_set.num_keys == 0u);

        std::vector<uint64_t> dup_b(b_keys.begin(), b_keys.begin() + 18000u);
        dup_b[5100] = dup_b[19];
        CHECK(kit_ingest_dec_mt(
                  dec_mt, dup_b.data(), dup_b.size(), 4u,
                  real_thread_pool_cb, nullptr, dec_scr.ptr, dec_mt_ws) == OCELOT_DUPLICATE_KEY);
        CHECK(dec_mt->local_set.num_keys == 0u);

        /* Valid two-batch stateful MT ingestion (17,000 + remainder) + cross-batch duplicate rollback */
        PoolTrace trace{};
        CHECK(kit_ingest_dec_mt(
                  dec_mt, b_keys.data(), 17000u, 4u,
                  real_thread_pool_cb, &trace, dec_scr.ptr, dec_mt_ws) == OCELOT_OK);
        CHECK(trace.pool_invocations.load() > 1u && dec_mt->local_set.num_keys == 17000u);

        std::vector<uint64_t> tail_dup(b_keys.begin() + 17000u, b_keys.end());
        tail_dup[2000] = b_keys[77];
        CHECK(kit_ingest_dec_mt(
                  dec_mt, tail_dup.data(), tail_dup.size(), 4u,
                  real_thread_pool_cb, nullptr, dec_scr.ptr, dec_mt_ws) == OCELOT_DUPLICATE_KEY);
        CHECK(dec_mt->local_set.num_keys == 17000u);

        CHECK(kit_ingest_dec_mt(
                  dec_mt, b_keys.data() + 17000u, b_keys.size() - 17000u, 4u,
                  real_thread_pool_cb, nullptr, dec_scr.ptr, dec_mt_ws) == OCELOT_OK);
        CHECK(dec_mt->local_set.num_keys == b_keys.size());

        const size_t cell_bytes = static_cast<size_t>(cfg.max_cells) * dec_ref->spec.ram_cell_stride;
        CHECK(dec_mt->diff_vtc_lo == dec_ref->diff_vtc_lo && dec_mt->diff_vtc_hi == dec_ref->diff_vtc_hi);
        CHECK(std::memcmp(dec_mt->local_commit, dec_ref->local_commit, sizeof(dec_ref->local_commit)) == 0);
        CHECK(std::memcmp(dec_mt->diff_cells, dec_ref->diff_cells, cell_bytes) == 0);

        std::vector<uint8_t> wire(fb);
        CHECK(ocelot_stream_encoder_emit_cells(enc, 0u, cfg.max_cells, wire.data(), wire.size(), &wlen) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(dec_mt, wire.data(), wlen) == OCELOT_OK);
        CHECK(kit_step_peel_plain(dec_mt, UINT32_MAX) == OCELOT_OK);

        size_t nr = 0u, nl = 0u;
        CHECK(kit_diff_counts(dec_mt, &nr, &nl) == OCELOT_OK);
        CHECK(nr == n_rem && nl == n_loc);
        std::vector<uint64_t> got_r(nr), got_l(nl);
        CHECK(ocelot_stream_decoder_extract_diff(dec_mt, got_r.data(), nr, got_l.data(), nl, nullptr, nullptr) == OCELOT_OK);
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

    ocelot_stream_config_t cfg{};
    cfg.prf = OCELOT_PRF_AES128_MMO;
    kit_set_profile(cfg, ocelot::OCELOT_STREAM_PROFILE_PAIR3_24B); /* 32-bit signed cell counts for extreme count-wrap safety! */
    cfg.prf = OCELOT_PRF_AES128_MMO;
    cfg.key_bytes = 8u;
    cfg.max_keys = 0u;
    cfg.max_cells = 1024u;
    cfg.max_diff = 2048u;

    size_t e_ws = 0u, d_ws = 0u;
    CHECK(kit_enc_ws(&cfg, &e_ws) == OCELOT_OK);
    CHECK(kit_dec_ws(&cfg, &d_ws) == OCELOT_OK);
    AlignedBuf ea(e_ws), da_gate(d_ws), da_gap(d_ws);
    ocelot_stream_encoder_t* enc = nullptr;
    ocelot_stream_decoder_t* dec_gate = nullptr;
    ocelot_stream_decoder_t* dec_gap = nullptr;
    CHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.cap, nullptr, &enc) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_init(&cfg, da_gate.ptr, da_gate.cap, nullptr, &dec_gate) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_init(&cfg, da_gap.ptr, da_gap.cap, nullptr, &dec_gap) == OCELOT_OK);
    CHECK(ocelot_stream_encoder_ingest_batch(enc, a_keys.data(), a_keys.size()) == OCELOT_OK);
    /* Split local ingest across pre-remote and mid-sleeping-gate batches to verify energy cursor reset! */
    const size_t half_b = b_keys.size() / 2u;
    CHECK(ocelot_stream_decoder_ingest_local_batch(dec_gate, b_keys.data(), half_b) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_ingest_local_batch(dec_gap, b_keys.data(), b_keys.size()) == OCELOT_OK);

    CHECK(kit_set_peel_gate(dec_gate, 1u) == OCELOT_OK);
    CHECK(kit_set_peel_gate(dec_gap, 300u) == OCELOT_OK);

    uint8_t fbuf[1024];
    for (uint32_t c = 0u; c < 768u; c += 16u) {
        size_t fl = 0u;
        CHECK(ocelot_stream_encoder_emit_cells(enc, c, 16u, fbuf, sizeof(fbuf), &fl) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(dec_gate, fbuf, fl) == OCELOT_OK);
        if (c == 128u) {
            /* Second local batch arrives while gate is sleeping at cursor=144 -> must reset energy cursor cleanly! */
            CHECK(!dec_gate->gate_awake && dec_gate->gate_adj_cursor > 65u);
            CHECK(ocelot_stream_decoder_ingest_local_batch(dec_gate, b_keys.data() + half_b, b_keys.size() - half_b) == OCELOT_OK);
            CHECK(dec_gate->gate_adj_cursor == 65u && dec_gate->gate_adj_energy_lo == 0ULL && dec_gate->gate_adj_energy_hi == 0ULL);
        }
        const bool is_end = (c + 16u == 768u);
        const ocelot_status_t gst = kit_poll_stream(dec_gate, UINT32_MAX, is_end ? 1u : 0u);
        CHECK(is_end ? (gst == OCELOT_OK) : (gst == OCELOT_NEED_MORE));

        if (!dec_gap->reconciled && c != 32u) {
            CHECK(ocelot_stream_decoder_ingest_frame(dec_gap, fbuf, fl) == OCELOT_OK);
            if (c > 32u) {
                CHECK(ocelot_stream_decoder_contiguous_prefix_cells(dec_gap) == 32u);
            }
            (void)kit_poll_stream(dec_gap, UINT32_MAX, 0u);
            if (c > 32u) {
                /* Gap bypass MUST wake gate permanently before mutating peel! */
                CHECK(dec_gap->gate_awake);
            }
        }
    }
    CHECK(dec_gap->reconciled);

    size_t nr = 0u, nl = 0u;
    CHECK(kit_diff_counts(dec_gate, &nr, &nl) == OCELOT_OK);
    CHECK(nr == n_rem && nl == n_loc);
    std::vector<uint64_t> got_r(nr), got_l(nl);
    CHECK(ocelot_stream_decoder_extract_diff(dec_gate, got_r.data(), nr, got_l.data(), nl, nullptr, nullptr) == OCELOT_OK);
    std::sort(got_r.begin(), got_r.end());
    std::sort(got_l.begin(), got_l.end());
    CHECK(got_r == want_rem && got_l == want_loc);

    /* Verify 128-bit RHS (T = UINT32_MAX) and 32-bit int32 count difference (INT32_MAX vs INT32_MIN) never overflow/UB */
    {
        ocelot_stream_config_t cfg32 = cfg;
        kit_set_profile(cfg32, ocelot::OCELOT_STREAM_PROFILE_PAIR3_24B); /* 32-bit count cell (!is_cnt8) */
        size_t d32_ws = 0u;
        CHECK(kit_dec_ws(&cfg32, &d32_ws) == OCELOT_OK);
        AlignedBuf da32(d32_ws);
        ocelot_stream_decoder_t* dec_ovf = nullptr;
        CHECK(ocelot_stream_decoder_init(&cfg32, da32.ptr, da32.cap, nullptr, &dec_ovf) == OCELOT_OK);
        CHECK(kit_set_peel_gate(dec_ovf, UINT32_MAX) == OCELOT_OK);
        dec_ovf->anchor_received = true;
        {
            /* Non-zero unresolved cell 0 (< 64) so 0/0 VTC barrier does not treat this synthetic sketch as empty */
            const int32_t c0_v = 1;
            std::memcpy(dec_ovf->diff_cells + (dec_ovf->spec.ram_cell_stride - 4u), &c0_v, 4u);
        }
        for (uint32_t c = 0u; c < 80u; ++c) {
            dec_ovf->rx_bitmap[c >> 3] |= static_cast<uint8_t>(1u << (c & 7u));
        }
        dec_ovf->rx_cell_count = 65u;
        dec_ovf->max_rx_cell_plus1 = 65u;
        /* At n == 65 (0 energy samples), sleeping gate MUST stay asleep and return OCELOT_NEED_MORE! */
        CHECK(kit_poll_stream(dec_ovf, 16u, 0u) == OCELOT_NEED_MORE);
        CHECK(!dec_ovf->gate_awake);

        /* R2-P1-4 regression: identical-sets PAIR3 with >16 cells, PinSketch disabled, nonzero gate
         * MUST report OCELOT_MORE_WORK on 0-budget poll and commit OCELOT_OK on positive-budget poll. */
        {
            ocelot_stream_config_t cfg_r2 = cfg32;
            cfg_r2.flags &= ~ocelot::kStreamWireFlagPinsketchD32;
            size_t r2_ws = 0u;
            CHECK(kit_dec_ws(&cfg_r2, &r2_ws) == OCELOT_OK);
            AlignedBuf r2a(r2_ws);
            ocelot_stream_decoder_t* dec_r2 = nullptr;
            CHECK(ocelot_stream_decoder_init(&cfg_r2, r2a.ptr, r2a.cap, nullptr, &dec_r2) == OCELOT_OK);
            CHECK(kit_set_peel_gate(dec_r2, 250u) == OCELOT_OK);
            dec_r2->anchor_received = true;
            for (uint32_t c = 0u; c < 17u; ++c) {
                dec_r2->rx_bitmap[c >> 3] |= static_cast<uint8_t>(1u << (c & 7u));
            }
            dec_r2->rx_cell_count = 17u;
            dec_r2->max_rx_cell_plus1 = 17u;
            CHECK(kit_poll_stream(dec_r2, 0u, 0u) == OCELOT_MORE_WORK);
            CHECK(!dec_r2->reconciled);
            CHECK(kit_poll_stream(dec_r2, 1u, 0u) == OCELOT_OK);
            CHECK(dec_r2->reconciled);
        }

        /* Craft INT32_MIN vs INT32_MAX adjacent cell counts at u = 65..66 (difference 2^32 - 1) */
        dec_ovf->rx_cell_count = 67u;
        dec_ovf->max_rx_cell_plus1 = 67u;
        const int32_t c64_v = INT32_MIN;
        const int32_t c65_v = INT32_MAX;
        const uint32_t stride32 = dec_ovf->spec.ram_cell_stride;
        std::memcpy(dec_ovf->diff_cells + 64u * stride32 + (stride32 - 4u), &c64_v, 4u);
        std::memcpy(dec_ovf->diff_cells + 65u * stride32 + (stride32 - 4u), &c65_v, 4u);
        /* dc^2 = (2^32 - 1)^2, u*dc^2 > 65 * 2^64 -> exercises 128-bit gate_adj_energy_hi > 0 cleanly with 0 UB! */
        CHECK(kit_poll_stream(dec_ovf, 0u, 0u) == OCELOT_NEED_MORE);
        CHECK(dec_ovf->gate_adj_energy_hi > 0ULL);
    }

    /* Verify Wave 2 GF(2^48) (0x2D) G12/G24 BCH head solver handles {0, 1}, {1}, {0, a, b}, and capacity boundaries! */
    {
        auto accum_odd_moments = [](const uint64_t* roots, uint32_t n_roots, uint32_t m_odd, uint64_t* S_odd) {
            std::memset(S_odd, 0, m_odd * sizeof(uint64_t));
            for (uint32_t ri = 0u; ri < n_roots; ++ri) {
                const uint64_t u = roots[ri] & ocelot::kSyncGf48Mask;
                if (u == 0ULL) continue;
                const uint64_t u2 = ocelot::sync_core_gf48_sqr(u);
                uint64_t cur = u;
                for (uint32_t k = 0u; k < m_odd; ++k) {
                    S_odd[k] ^= cur;
                    cur = ocelot::sync_core_gf48_mul(cur, u2);
                }
            }
        };

        uint64_t S24[24] = {};
        uint64_t out_roots[32] = {};
        uint32_t out_cnt = 0u;

        /* {0, 1} with parity = 0 (even) MUST return both {0, 1}! */
        const uint64_t roots_01[2] = {0ULL, 1ULL};
        accum_odd_moments(roots_01, 2u, 12u, S24);
        CHECK(ocelot::sync_core_solve_bch_head(S24, 12u, 0u, 12u, out_roots, out_cnt));
        std::sort(out_roots, out_roots + out_cnt);
        CHECK(out_cnt == 2u && out_roots[0] == 0ULL && out_roots[1] == 1ULL);

        /* {single_nz} with parity = 1 (odd) */
        const uint64_t single_nz = 0x123456789ABFULL;
        accum_odd_moments(&single_nz, 1u, 12u, S24);
        CHECK(ocelot::sync_core_solve_bch_head(S24, 12u, 1u, 12u, out_roots, out_cnt));
        CHECK(out_cnt == 1u && out_roots[0] == single_nz);
        /* {0, single_nz} at max_t = 1 exceeds capacity -> must reject! */
        CHECK(!ocelot::sync_core_solve_bch_head(S24, 1u, 0u, 1u, out_roots, out_cnt));

        /* 3-root {0, a, b} (parity = 1): rejected at max_t = 2, solved at G12 (max_t = 12) */
        const uint64_t roots_0ab[3] = {0ULL, 0x13579BDF2468ULL, 0x0EDCBA987653ULL};
        accum_odd_moments(roots_0ab, 3u, 12u, S24);
        CHECK(!ocelot::sync_core_solve_bch_head(S24, 2u, 1u, 2u, out_roots, out_cnt));
        CHECK(ocelot::sync_core_solve_bch_head(S24, 12u, 1u, 12u, out_roots, out_cnt));
        std::sort(out_roots, out_roots + out_cnt);
        CHECK(out_cnt == 3u && out_roots[0] == 0ULL && out_roots[1] == roots_0ab[2] && out_roots[2] == roots_0ab[1]);

        /* 15 distinct roots: exceeds G12 (max_t=12), succeeds at G24 (max_t=24) */
        uint64_t roots_15[15];
        for (uint32_t i = 0u; i < 15u; ++i) {
            roots_15[i] = (static_cast<uint64_t>(i + 1u) * 0x01030507090BULL) & ocelot::kSyncGf48Mask;
        }
        accum_odd_moments(roots_15, 15u, 24u, S24);
        CHECK(!ocelot::sync_core_solve_bch_head(S24, 12u, 1u, 12u, out_roots, out_cnt));
        CHECK(ocelot::sync_core_solve_bch_head(S24, 24u, 1u, 24u, out_roots, out_cnt));
        CHECK(out_cnt == 15u);

        /* Exhaustively verify GF(2^48) 0x2D multiplication & inversion across all 48 x 18 = 864 basis pairs */
        for (unsigned bi = 0u; bi < 48u; ++bi) {
            const uint64_t a = 1ULL << bi;
            const uint64_t a_inv = ocelot::sync_core_gf48_inv(a);
            CHECK(ocelot::sync_core_gf48_mul(a, a_inv) == 1ULL);
            for (unsigned bj = 0u; bj < 18u; ++bj) {
                const uint64_t b = 1ULL << bj;
                const uint64_t ab = ocelot::sync_core_gf48_mul(a, b);
                const uint64_t ba = ocelot::sync_core_gf48_mul(b, a);
                CHECK(ab == ba && ab != 0ULL);
            }
        }
    }

    /* R3-Nit-04: Closed-form 64-bit RHS wrap discriminator on 100 * E <= 2 * T * (n - 65) * n:
     * At n = 65601, n_span = (n - 65) * n = 2^16 * (2^16 + 65) = 2^32 + 65 * 2^16.
     * With T = 2^31 (0x80000000u -> 2*T = 2^32), exact 128-bit RHS = 2^64 + 65 * 2^48 (rhs_hi = 1, rhs_lo = 18295873486192640).
     * Setting c[64] = 20000000, c[65..n-1] = 0 yields E = 65 * (2e7)^2 = 2.6e16 -> lhs = 100 * E = 2.6e18 (lhs_hi = 0).
     * Since lhs_lo (2.6e18) > rhs_lo (1.83e16), a 64-bit RHS wrap bug would keep gate asleep, whereas exact 128-bit
     * (0, 2.6e18) <= (1, 1.83e16) MUST wake the gate! */
    {
        ocelot_stream_config_t cfg_rhs{};
        cfg_rhs.prf = OCELOT_PRF_AES128_MMO;
        kit_set_profile(cfg_rhs, ocelot::OCELOT_STREAM_PROFILE_PAIR3_24B);
        cfg_rhs.key_bytes = 8u;
        cfg_rhs.max_keys = 0u;
        cfg_rhs.max_cells = 65664u;
        cfg_rhs.max_diff = 128u;
        size_t d_rhs_ws = 0u;
        CHECK(kit_dec_ws(&cfg_rhs, &d_rhs_ws) == OCELOT_OK);
        AlignedBuf da_rhs(d_rhs_ws);
        ocelot_stream_decoder_t* dec_rhs = nullptr;
        CHECK(ocelot_stream_decoder_init(&cfg_rhs, da_rhs.ptr, da_rhs.cap, nullptr, &dec_rhs) == OCELOT_OK);
        CHECK(kit_set_peel_gate(dec_rhs, 0x80000000u) == OCELOT_OK);
        dec_rhs->anchor_received = true;
        std::memset(dec_rhs->rx_bitmap, 0xFF, 65600u / 8u);
        dec_rhs->rx_bitmap[65600u >> 3] = 0x01u;
        dec_rhs->rx_cell_count = 65601u;
        dec_rhs->max_rx_cell_plus1 = 65601u;
        const int32_t big_cnt = 20000000;
        const uint32_t st_rhs = dec_rhs->spec.ram_cell_stride;
        std::memcpy(dec_rhs->diff_cells + 64u * st_rhs + (st_rhs - 4u), &big_cnt, 4u);
        (void)kit_poll_stream(dec_rhs, 0u, 0u);
        CHECK(dec_rhs->gate_awake && dec_rhs->gate_adj_energy_lo == 26000000000000000ULL && dec_rhs->gate_adj_energy_hi == 0ULL);
    }

    /* R3-P1-06, R3-P1-07 & R3-P2-05:
     * 1) Mixed step_peel -> set_peel_gate (OCELOT_BAD_STATE) -> step_peel_gated (never suppresses mid-peel!)
     * 2) Sleeping Packet-0 (n = 16 <= 65) honors pop_budget == 0 && force_final_peel == 0 (R3-P2-05)
     * 3) Sleeping Packet-0 propagates definitive OCELOT_CORRUPT (tampered remote_commitment) and OCELOT_CAPACITY (R3-P1-07) */
    {
        ocelot_stream_config_t cfg_p0{};
        cfg_p0.prf = OCELOT_PRF_AES128_MMO;
        kit_set_profile(cfg_p0, ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B);
        cfg_p0.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32;
        cfg_p0.key_bytes = 8u;
        cfg_p0.max_keys = 0u;
        cfg_p0.max_cells = 128u;
        cfg_p0.max_diff = 16u;
        uint8_t cmt_p0[32]{};
        cfg_p0.remote_commitment_32 = cmt_p0;

        size_t ep_ws = 0u, dp_ws = 0u, p0_fb = 0u, p0_len = 0u, f96_len = 0u;
        CHECK(kit_enc_ws(&cfg_p0, &ep_ws) == OCELOT_OK);
        CHECK(kit_dec_ws(&cfg_p0, &dp_ws) == OCELOT_OK);
        CHECK(kit_frame_bound(ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B, cfg_p0.flags, 0u, 96u, &p0_fb) == OCELOT_OK);
        AlignedBuf ea_p0(ep_ws), da_p0(dp_ws);
        ocelot_stream_encoder_t* enc_p0 = nullptr;
        ocelot_stream_decoder_t* dec_p0 = nullptr;
        CHECK(ocelot_stream_encoder_init(&cfg_p0, ea_p0.ptr, ea_p0.cap, nullptr, &enc_p0) == OCELOT_OK);
        const uint64_t two_keys[2] = {0xA11CE001ULL, 0xA11CE002ULL};
        CHECK(ocelot_stream_encoder_ingest_batch(enc_p0, two_keys, 2u) == OCELOT_OK);
        for (uint32_t cw = 0u; cw < 4u; ++cw) {
            ocelot::core_store_le64(cmt_p0 + cw * 8u, enc_p0->commit_acc[cw]);
        }
        std::vector<uint8_t> frm16(p0_fb), frm96(p0_fb);
        CHECK(ocelot_stream_encoder_emit_cells(enc_p0, 0u, 16u, frm16.data(), frm16.size(), &p0_len) == OCELOT_OK);
        CHECK(ocelot_stream_encoder_emit_cells(enc_p0, 0u, 96u, frm96.data(), frm96.size(), &f96_len) == OCELOT_OK);

        /* (a) R3-P2-05 + Wave 4 P1-9: Solvable n=16 sleeping gate with pop_budget=0, force_final_peel=0
         * MUST NOT peel/commit, and MUST report OCELOT_MORE_WORK because ready Packet-0 PinSketch work exists! */
        CHECK(ocelot_stream_decoder_init(&cfg_p0, da_p0.ptr, da_p0.cap, nullptr, &dec_p0) == OCELOT_OK);
        CHECK(kit_set_peel_gate(dec_p0, 300u) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(dec_p0, frm16.data(), p0_len) == OCELOT_OK);
        CHECK(kit_poll_stream(dec_p0, 0u, 0u) == OCELOT_MORE_WORK);
        CHECK(!dec_p0->reconciled && !dec_p0->gate_awake);
        /* With budget >= 1, Packet-0 PinSketch solves and reconciles cleanly */
        CHECK(kit_poll_stream(dec_p0, 1u, 0u) == OCELOT_OK);
        CHECK(dec_p0->reconciled);
        /* R3-P1-06: set_peel_gate after reconciled MUST reject with OCELOT_BAD_STATE */
        CHECK(kit_set_peel_gate(dec_p0, 100u) == OCELOT_BAD_STATE);

        /* (a2) R5-P1-04: Identical-set (A == B) sleeping n=16 gate with pop_budget=0, force_final_peel=0 MUST NOT commit! */
        {
            size_t cont_len = 0u;
            std::vector<uint8_t> frm_cont(p0_fb);
            CHECK(ocelot_stream_encoder_emit_cells(enc_p0, 16u, 16u, frm_cont.data(), frm_cont.size(), &cont_len) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_reset(dec_p0, &cfg_p0, nullptr, 0) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_ingest_local_batch(dec_p0, two_keys, 2u) == OCELOT_OK);
            CHECK(kit_set_peel_gate(dec_p0, 300u) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_ingest_frame(dec_p0, frm16.data(), p0_len) == OCELOT_OK);
            CHECK(kit_poll_stream(dec_p0, 0u, 0u) == OCELOT_MORE_WORK);
            CHECK(!dec_p0->reconciled && !dec_p0->gate_awake && !dec_p0->peel_started);
            size_t sr = 0x55AAu, sl = 0xAA55u;
            uint64_t cr = 0xDEADBEEFCAFEBABEULL, cl = 0x0123456789ABCDEFULL;
            CHECK(kit_diff_counts(dec_p0, &sr, &sl) == OCELOT_BAD_STATE && sr == 0x55AAu && sl == 0xAA55u);
            CHECK(ocelot_stream_decoder_extract_diff(dec_p0, &cr, 1u, &cl, 1u, nullptr, nullptr) == OCELOT_BAD_STATE &&
                  cr == 0xDEADBEEFCAFEBABEULL && cl == 0x0123456789ABCDEFULL);
            /* Continued remote frame ingestion MUST remain open (OCELOT_OK, NOT OCELOT_BAD_STATE)!
             * R2-P1-4: Even at rx_cell_count = 32 > 16 with sleeping gate, ready 0/0 VTC work MUST still report
             * OCELOT_MORE_WORK on 0-budget poll (without committing) and commit OCELOT_OK on positive-budget poll! */
            CHECK(ocelot_stream_decoder_ingest_frame(dec_p0, frm_cont.data(), cont_len) == OCELOT_OK);
            CHECK(kit_poll_stream(dec_p0, 0u, 0u) == OCELOT_MORE_WORK);
            CHECK(!dec_p0->reconciled && !dec_p0->gate_awake);
            /* Positive-budget poll commits identical sets cleanly to (0, 0) without needing force_final_peel! */
            CHECK(kit_poll_stream(dec_p0, 1u, 0u) == OCELOT_OK);
            CHECK(dec_p0->reconciled);
            CHECK(kit_diff_counts(dec_p0, &sr, &sl) == OCELOT_OK && sr == 0u && sl == 0u);
        }

        /* (b) R3-P1-07: Sleeping n=16 gate with tampered remote_commitment MUST return OCELOT_CORRUPT (never NEED_MORE!) */
        ocelot_stream_config_t bad_cmt_cfg = cfg_p0;
        uint8_t bad_cmt_buf[32]{};
        std::memcpy(bad_cmt_buf, cmt_p0, 32u);
        bad_cmt_buf[0] ^= 0xFFu;
        bad_cmt_cfg.remote_commitment_32 = bad_cmt_buf;
        CHECK(ocelot_stream_decoder_reset(dec_p0, &bad_cmt_cfg, nullptr, 0) == OCELOT_OK);
        CHECK(kit_set_peel_gate(dec_p0, 300u) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(dec_p0, frm16.data(), p0_len) == OCELOT_OK);
        CHECK(kit_poll_stream(dec_p0, 16u, 0u) == OCELOT_CORRUPT);

        /* (c) R3-P1-07: Sleeping n=16 gate exceeding max_diff=1 MUST return OCELOT_CAPACITY (never NEED_MORE!) */
        ocelot_stream_config_t cap_cfg = cfg_p0;
        cap_cfg.max_diff = 1u;
        CHECK(ocelot_stream_decoder_reset(dec_p0, &cap_cfg, nullptr, 0) == OCELOT_OK);
        CHECK(kit_set_peel_gate(dec_p0, 300u) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(dec_p0, frm16.data(), p0_len) == OCELOT_OK);
        CHECK(kit_poll_stream(dec_p0, 16u, 0u) == OCELOT_CAPACITY);

        /* (d) R3-P1-06: Mixed step_peel(1) -> set_peel_gate (OCELOT_BAD_STATE) -> step_peel_gated continues to OCELOT_OK */
        ocelot_stream_config_t mix_cfg = cfg_p0;
        uint8_t mix_cmt_buf[32]{};
        mix_cfg.remote_commitment_32 = mix_cmt_buf;
        mix_cfg.prf = OCELOT_PRF_AES128_MMO; mix_cfg.flags = 0u; /* no PinSketch Packet-0 shortcut, pure peel */
        CHECK(ocelot_stream_encoder_reset(enc_p0, &mix_cfg, nullptr, 0) == OCELOT_OK);
        const uint64_t four_keys[4] = {0xB001ULL, 0xB002ULL, 0xB003ULL, 0xB004ULL};
        CHECK(ocelot_stream_encoder_ingest_batch(enc_p0, four_keys, 4u) == OCELOT_OK);
        for (uint32_t cw = 0u; cw < 4u; ++cw) {
            ocelot::core_store_le64(mix_cmt_buf + cw * 8u, enc_p0->commit_acc[cw]);
        }
        CHECK(ocelot_stream_encoder_emit_cells(enc_p0, 0u, 96u, frm96.data(), frm96.size(), &f96_len) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_reset(dec_p0, &mix_cfg, nullptr, 0) == OCELOT_OK);
        /* Huge gate threshold that would stay asleep if step_peel did not permanently wake the gate */
        CHECK(kit_set_peel_gate(dec_p0, UINT32_MAX) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(dec_p0, frm96.data(), f96_len) == OCELOT_OK);
        CHECK(kit_step_peel_plain(dec_p0, 1u) == OCELOT_MORE_WORK);
        CHECK(dec_p0->peel_started && dec_p0->gate_awake);
        CHECK(kit_set_peel_gate(dec_p0, 150u) == OCELOT_BAD_STATE);
        CHECK(kit_poll_stream(dec_p0, UINT32_MAX, 0u) == OCELOT_OK);

        /* (e) R3-P2-05: Awake gated Packet-0 (n=16, threshold=0, pure peel without PinSketch) strictly obeys pop_budget=0 and pop_budget=1! */
        CHECK(ocelot_stream_encoder_emit_cells(enc_p0, 0u, 16u, frm16.data(), frm16.size(), &p0_len) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_reset(dec_p0, &mix_cfg, nullptr, 0) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(dec_p0, frm16.data(), p0_len) == OCELOT_OK);
        const ocelot_status_t b0_st = kit_poll_stream(dec_p0, 0u, 0u);
        CHECK((b0_st == OCELOT_MORE_WORK || b0_st == OCELOT_NEED_MORE) && !dec_p0->reconciled);
        const ocelot_status_t b1_st = kit_poll_stream(dec_p0, 1u, 0u);
        CHECK(b1_st != OCELOT_OK && !dec_p0->reconciled);
    }
}

struct SyncBch3SpyState {
    const ocelot::OcelotKernelTable* base = nullptr;
    uint32_t bch3_calls = 0u;
    uint32_t max_batch_count = 0u;
    uint32_t max_cubic_in_single_batch = 0u;
};

static SyncBch3SpyState g_bch3_spy{};

static void spy_sync_bch3_batch(
    const ocelot::OcelotSyncBch3Input* input,
    ocelot::OcelotSyncBch3Result* output,
    uint32_t count,
    ocelot::OcelotSyncKernelScratch* scratch) noexcept
{
    ++g_bch3_spy.bch3_calls;
    if (count > g_bch3_spy.max_batch_count) g_bch3_spy.max_batch_count = count;
    g_bch3_spy.base->sync_bch3_batch(input, output, count, scratch);
    uint32_t cubic_cnt = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        if (output[i].valid != 0u && output[i].degree == 3u) ++cubic_cnt;
    }
    if (cubic_cnt > g_bch3_spy.max_cubic_in_single_batch) {
        g_bch3_spy.max_cubic_in_single_batch = cubic_cnt;
    }
}

static void test_r5_peel_gate_newton_and_mt_boundaries() {
    const ocelot::OcelotKernelTable* kt = ocelot::ocelot_resolve_sync_kernels(OCELOT_ISA_AUTO);

    /* 1. Behavioral execution proof for 4-way Montgomery sync_bch3_batch across d=1, d=2, d=3 & zero-root cells */
    {
        ocelot::OcelotKernelTable spy_kt = *kt;
        g_bch3_spy.base = kt;
        g_bch3_spy.bch3_calls = 0u;
        spy_kt.sync_bch3_batch = &spy_sync_bch3_batch;

        alignas(64) static uint8_t gray_mat[45056];
        alignas(64) static uint8_t gray_rhs[22528];
        alignas(64) static uint64_t orig_w0[1024];
        alignas(64) static uint64_t cur_w0[1024];
        alignas(64) static uint64_t row_aux[3072];
        alignas(64) static uint16_t nz_r[3072];
        ocelot::OcelotSyncKernelScratch kscr{gray_mat, gray_rhs, orig_w0, cur_w0, row_aux, nz_r};

        auto make_inp = [](const uint64_t* r, uint32_t n) {
            ocelot::OcelotSyncBch3Input in{};
            in.parity = static_cast<uint8_t>(n & 1u);
            for (uint32_t i = 0u; i < n; ++i) {
                const uint64_t u = r[i];
                const uint64_t u2 = ocelot::sync_core_gf48_sqr(u);
                const uint64_t u3 = ocelot::sync_core_gf48_mul(u2, u);
                const uint64_t u5 = ocelot::sync_core_gf48_mul(u3, u2);
                in.s1 ^= u;
                in.s3 ^= u3;
                in.s5 ^= u5;
            }
            return in;
        };

        const uint64_t c0[1] = {0x13579BDF2461ULL};
        const uint64_t c1[2] = {0ULL, 0x13579BDF2461ULL};
        const uint64_t c2[2] = {0x13579BDF2461ULL, 0x2468ACE01357ULL};
        const uint64_t c3[3] = {0x111122223333ULL, 0x444455556666ULL, 0x777788889999ULL};
        const uint64_t c4[3] = {0ULL, 0x111122223333ULL, 0x444455556666ULL};
        ocelot::OcelotSyncBch3Input ins[5] = {
            make_inp(c0, 1u), make_inp(c1, 2u), make_inp(c2, 2u), make_inp(c3, 3u), make_inp(c4, 3u)
        };
        ocelot::OcelotSyncBch3Result outs[5]{};
        spy_kt.sync_bch3_batch(ins, outs, 5u, &kscr);
        CHECK(g_bch3_spy.bch3_calls == 1u);
        CHECK(outs[0].valid == 1u && outs[0].degree == 1u && outs[0].roots[0] == c0[0]);
        CHECK(outs[1].valid == 1u && outs[1].degree == 2u);
        CHECK(outs[2].valid == 1u && outs[2].degree == 2u);
        CHECK(outs[3].valid == 1u && outs[3].degree == 3u);
        CHECK(outs[4].valid == 1u && outs[4].degree == 3u);
        for (uint32_t ci = 0u; ci < 5u; ++ci) {
            uint64_t ref_r[3]{};
            uint8_t ref_deg = 0u;
            CHECK(ocelot::sync_core_solve_bch3_cell(ins[ci].parity, ins[ci].s1, ins[ci].s3, ins[ci].s5, ref_r, ref_deg));
            CHECK(ref_deg == outs[ci].degree);
            std::sort(ref_r, ref_r + ref_deg);
            std::sort(outs[ci].roots, outs[ci].roots + outs[ci].degree);
            for (uint8_t k = 0u; k < ref_deg; ++k) {
                CHECK(ref_r[k] == outs[ci].roots[k]);
            }
        }

        /* SB-P2-03: Also drive the REAL Plane-1 deferred degree-3 peel queue (`sync_drain_peel`) on a live
         * `SyncDecoder` session (`d = 600`) and verify >= 4 simultaneous cubic candidates execute in one batch! */
        g_bch3_spy.bch3_calls = 0u;
        g_bch3_spy.max_batch_count = 0u;
        g_bch3_spy.max_cubic_in_single_batch = 0u;

        ocelot_sync_config_t cfg_q{};
        cfg_q.key_bytes    = 8u;
        cfg_q.orientation  = static_cast<uint8_t>(OCELOT_ORIENT_MOD4);
        cfg_q.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
        cfg_q.head_moments = 12u;
        cfg_q.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        cfg_q.max_diff     = 768u;
        cfg_q.mtu_bytes    = 1408u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg_q.session_id[i] = static_cast<uint8_t>(0x33u + i);

        ocelot_sync_plan_t q_pl{};
        CHECK(ocelot_sync_plan(&cfg_q, 1u, &q_pl) == OCELOT_OK);
        AlignedBuf q_ea(q_pl.encoder_workspace_bytes), q_da(q_pl.decoder_workspace_bytes);
        ocelot_sync_encoder_t* q_enc = nullptr;
        ocelot_sync_decoder_t* q_dec = nullptr;
        CHECK(ocelot_sync_encoder_init(&cfg_q, q_ea.ptr, q_pl.encoder_workspace_bytes, nullptr, &q_enc) == OCELOT_OK);
        CHECK(ocelot_sync_decoder_init(&cfg_q, q_da.ptr, q_pl.decoder_workspace_bytes, nullptr, &q_dec) == OCELOT_OK);
        reinterpret_cast<ocelot::SyncDecoder*>(q_dec)->sketch.kt = &spy_kt;

        std::vector<uint64_t> q_keys(600u);
        for (uint32_t i = 0u; i < 600u; ++i) q_keys[i] = ocelot::sync_core_splitmix64(0x99887700ULL + i);
        CHECK(ocelot_sync_encoder_ingest_batch(q_enc, q_keys.data(), q_keys.size()) == OCELOT_OK);

        uint8_t q_frame[1408];
        ocelot_progress_t q_prog{};
        for (uint32_t f = 0u; f < 64u && q_prog.kind != OCELOT_PROGRESS_VERIFIED; ++f) {
            size_t fl = 0u;
            CHECK(ocelot_sync_encoder_emit_frame(q_enc, q_frame, sizeof(q_frame), &fl) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_ingest_frame(q_dec, q_frame, fl) == OCELOT_OK);
            CHECK(ocelot_sync_decoder_poll(q_dec, &q_prog) == OCELOT_OK);
        }
        CHECK(q_prog.kind == OCELOT_PROGRESS_VERIFIED);
        CHECK(g_bch3_spy.bch3_calls >= 1u && g_bch3_spy.max_cubic_in_single_batch >= 4u);
    }

    /* 2. R4-P1-05: Stateful (max_keys > 0) gated Packet-0 PinSketch failure MUST latch peel_started & reject set_peel_gate! */
    {
        ocelot_stream_config_t cfg{};
        cfg.prf = OCELOT_PRF_AES128_MMO;
        kit_set_profile(cfg, ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B);
        cfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32;
        cfg.key_bytes = 8u;
        cfg.max_keys = 64u; /* stateful! */
        cfg.max_cells = 64u;
        cfg.max_diff = 16u;
        uint8_t rem_commit_buf[32]{}; cfg.remote_commitment_32 = rem_commit_buf;

        size_t ews = 0u, dws = 0u, fb = 0u, flen = 0u;
        CHECK(kit_enc_ws(&cfg, &ews) == OCELOT_OK);
        CHECK(kit_dec_ws(&cfg, &dws) == OCELOT_OK);
        CHECK(kit_frame_bound(ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        CHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.cap, nullptr, &enc) == OCELOT_OK);
        const uint64_t rkeys[2] = {0x9101ULL, 0x9102ULL};
        const uint64_t lkeys[1] = {0x9201ULL};
        CHECK(ocelot_stream_encoder_ingest_batch(enc, rkeys, 2u) == OCELOT_OK);
        for (uint32_t cw = 0u; cw < 4u; ++cw) {
            ocelot::core_store_le64(rem_commit_buf + cw * 8u, enc->commit_acc[cw]);
        }
        rem_commit_buf[0] ^= 0x5Au; /* tamper commitment so stateful PinSketch solve aborts after peeling! */
        std::vector<uint8_t> frm(fb);
        CHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, frm.data(), frm.size(), &flen) == OCELOT_OK);

        CHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.cap, nullptr, &dec) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_local_batch(dec, lkeys, 1u) == OCELOT_OK);
        CHECK(kit_set_peel_gate(dec, 300u) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(dec, frm.data(), flen) == OCELOT_OK);
        CHECK(kit_poll_stream(dec, 8u, 0u) == OCELOT_CORRUPT);
        CHECK(dec->peel_started && dec->gate_awake);
        CHECK(kit_set_peel_gate(dec, 100u) == OCELOT_BAD_STATE);
    }

    /* 3. R4-P1-06: Vanished Packet-0 cells + nonzero diff_vtc WITHOUT PinSketch MUST return OCELOT_CORRUPT everywhere! */
    {
        ocelot_stream_config_t cfg{};
        cfg.prf = OCELOT_PRF_AES128_MMO;
        kit_set_profile(cfg, ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B);
        cfg.prf = OCELOT_PRF_AES128_MMO; /* PinSketch DISABLED! */
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u;
        cfg.max_cells = 64u;
        cfg.max_diff = 16u;

        size_t ews = 0u, dws = 0u, fb = 0u, flen = 0u;
        CHECK(kit_enc_ws(&cfg, &ews) == OCELOT_OK);
        CHECK(kit_dec_ws(&cfg, &dws) == OCELOT_OK);
        CHECK(kit_frame_bound(ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        CHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.cap, nullptr, &enc) == OCELOT_OK);
        std::vector<uint8_t> frm(fb);
        CHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, frm.data(), frm.size(), &flen) == OCELOT_OK);
        /* Tamper vtc_sum128 in 48 B OCL1 header (bytes 32..47) while all 16 coded cells remain zero! */
        frm[32u] ^= 0x01u;

        CHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.cap, nullptr, &dec) == OCELOT_OK);
        const struct { uint32_t thr; uint32_t bud; uint32_t force; } cases[4] = {
            {300u, 0u, 0u}, /* sleeping, budget = 0 */
            {300u, 8u, 0u}, /* sleeping, budget > 0 */
            {0u,   0u, 0u}, /* awake, budget = 0 */
            {300u, 0u, 1u}, /* forced wake, budget = 0 */
        };
        for (const auto& tc : cases) {
            CHECK(ocelot_stream_decoder_reset(dec, &cfg, nullptr, 0) == OCELOT_OK);
            CHECK(kit_set_peel_gate(dec, tc.thr) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_ingest_frame(dec, frm.data(), flen) == OCELOT_OK);
            CHECK(kit_poll_stream(dec, tc.bud, tc.force) == OCELOT_CORRUPT);
        }
    }

    /* 4. R5-P2-04 & R5-P1-05: Unspliced valid Packet-0 PinSketch + residual queue pops below full receipt
     *    (rx_cell_count = 16 < max_cells = 64) AND finite pop_budget = 1 PAIR3 phantom-vanish rollback parity! */
    {
        for (uint32_t max_k : {0u, 64u}) {
            ocelot_stream_config_t cfg{};
            cfg.prf = OCELOT_PRF_AES128_MMO;
            kit_set_profile(cfg, ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B);
            cfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32;
            cfg.key_bytes = 8u;
            cfg.max_keys = max_k;
            cfg.max_cells = 64u; /* rx_cell_count = 16 < 64 so full receipt cannot mask forced wake! */
            cfg.max_diff = 40u;

            size_t ews = 0u, dws = 0u, fb = 0u, len4 = 0u, len35 = 0u;
            ocelot_stream_config_t enc_cfg = cfg;
            enc_cfg.max_keys = 64u;
            CHECK(kit_enc_ws(&enc_cfg, &ews) == OCELOT_OK);
            CHECK(kit_dec_ws(&cfg, &dws) == OCELOT_OK);
            CHECK(kit_frame_bound(ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
            AlignedBuf ea(ews), da(dws);
            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            CHECK(ocelot_stream_encoder_init(&enc_cfg, ea.ptr, ea.cap, nullptr, &enc) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.cap, nullptr, &dec) == OCELOT_OK);

            /* (4a) Matching valid 4-key session below full receipt (16 < 64):
             *   - Awake pop_budget=0, force=0 does 0 mutations;
             *   - Sleeping pop_budget=0, force=0 stays asleep;
             *   - Sleeping pop_budget=0, force=1 wakes gate below full receipt with 0 insertions/pops;
             *   - Subsequent pop_budget=1 inserts all 4 keys algebraically via PinSketch -> OCELOT_OK! */
            const uint64_t k4[4] = {0x11001ULL, 0x22003ULL, 0x33007ULL, 0x4400FULL};
            CHECK(ocelot_stream_encoder_ingest_batch(enc, k4, 4u) == OCELOT_OK);
            std::vector<uint8_t> frm4(fb), frm35(fb);
            CHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, frm4.data(), frm4.size(), &len4) == OCELOT_OK);

            CHECK(ocelot_stream_decoder_ingest_frame(dec, frm4.data(), len4) == OCELOT_OK);
            CHECK(dec->rx_cell_count == 16u && dec->rx_cell_count < dec->cfg.max_cells);
            const uint64_t ps4_before = dec->diff_pinsketch_odd[0];
            CHECK(ps4_before != 0ULL);
            CHECK(kit_poll_stream(dec, 0u, 0u) == OCELOT_MORE_WORK);
            CHECK(!dec->peel_started && dec->diff_pinsketch_odd[0] == ps4_before && dec->peeled_set.num_keys == 0u);

            CHECK(ocelot_stream_decoder_reset(dec, &cfg, nullptr, 0) == OCELOT_OK);
            CHECK(kit_set_peel_gate(dec, 300u) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_ingest_frame(dec, frm4.data(), len4) == OCELOT_OK);
            /* Wave 4 P1-9: sleeping gate MUST still report MORE_WORK when Packet-0/PinSketch work is ready
             * (without waking the peel gate or mutating state on pop_budget=0). */
            CHECK(kit_poll_stream(dec, 0u, 0u) == OCELOT_MORE_WORK);
            CHECK(!dec->gate_awake && !dec->peel_started);
            CHECK(kit_poll_stream(dec, 0u, 1u) == OCELOT_MORE_WORK);
            CHECK(dec->gate_awake && !dec->peel_started &&
                  dec->diff_pinsketch_odd[0] == ps4_before && dec->peeled_set.num_keys == 0u);
            CHECK(kit_poll_stream(dec, 1u, 0u) == OCELOT_OK);
            CHECK(dec->reconciled && dec->peeled_set.num_keys == 4u);

            /* (4b) Matching valid 35-key session (d = 35 > 32, unspliced!) below full receipt (16 < 64)
             *      with >= 3 queued coded-cell peels in cells 0..15 so pop_budget = 1 observes coded-cell queue
             *      pops FIRST (OCELOT_MORE_WORK with 0 < num_keys < 35) and algebraic PinSketch finish SEPARATELY! */
            std::vector<uint64_t> k35(35u);
            bool found_35 = false;
            for (uint64_t seed_off = 0ULL; seed_off < 64ULL && !found_35; ++seed_off) {
                for (uint32_t i = 0u; i < 35u; ++i) {
                    k35[i] = 0x550000ULL + seed_off * 4096ULL + static_cast<uint64_t>(i) * 37ULL;
                }
                CHECK(ocelot_stream_encoder_reset(enc, &enc_cfg, nullptr, 0) == OCELOT_OK);
                CHECK(ocelot_stream_encoder_ingest_batch(enc, k35.data(), 35u) == OCELOT_OK);
                CHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, frm35.data(), frm35.size(), &len35) == OCELOT_OK);
                CHECK(ocelot_stream_decoder_reset(dec, &cfg, nullptr, 0) == OCELOT_OK);
                CHECK(kit_set_peel_gate(dec, 300u) == OCELOT_OK);
                CHECK(ocelot_stream_decoder_ingest_frame(dec, frm35.data(), len35) == OCELOT_OK);
                /* Confirm sleeping forced wake below full receipt (16 < 64) wakes gate with 0 pops */
                const uint64_t ps35_before = dec->diff_pinsketch_odd[0];
                CHECK(kit_poll_stream(dec, 0u, 1u) == OCELOT_MORE_WORK);
                CHECK(dec->gate_awake && !dec->peel_started &&
                      dec->diff_pinsketch_odd[0] == ps35_before && dec->peeled_set.num_keys == 0u);

                /* Step with pop_budget = 1: observe intermediate queue-peeled progress BEFORE algebraic PinSketch commits all 35! */
                bool saw_partial_queue_peel = false;
                ocelot_status_t st_step = OCELOT_MORE_WORK;
                for (uint32_t step = 0u; step < 24u; ++step) {
                    st_step = kit_poll_stream(dec, 1u, 0u);
                    if (st_step == OCELOT_MORE_WORK && dec->peeled_set.num_keys > 0u && dec->peeled_set.num_keys < 35u) {
                        saw_partial_queue_peel = true;
                    }
                    if (st_step != OCELOT_MORE_WORK) break;
                }
                if (st_step == OCELOT_OK && saw_partial_queue_peel) {
                    size_t nr = 0u, nl = 0u;
                    uint64_t out35[35] = {};
                    CHECK(kit_diff_counts(dec, &nr, &nl) == OCELOT_OK && nr == 35u && nl == 0u);
                    CHECK(ocelot_stream_decoder_extract_diff(dec, out35, 35u, nullptr, 0u, nullptr, nullptr) == OCELOT_OK);
                    std::vector<uint64_t> exp35 = k35;
                    std::sort(exp35.begin(), exp35.end(), [](uint64_t a, uint64_t b) {
                        return std::memcmp(&a, &b, 8u) < 0;
                    });
                    CHECK(std::memcmp(out35, exp35.data(), sizeof(out35)) == 0);
                    found_35 = true;
                }
            }
            CHECK(found_35);
        }

        /* (4b-2) R6-P1-05: Zero-budget (`pop_budget == 0`) strictly non-committing contract on identical sets (`A == B`)
         *        across sleeping 16-cell, awake 16-cell, forced 16-cell, sleeping 96-cell zero-energy wake, AND
         *        direct ordinary `kit_step_peel_plain(dec, 0u)`:
         *        - `reconciled` stays false, sentinel output counts/buffers remain untouched,
         *        - subsequent remote frame ingestion (`cells 16..31` / `96..111`) remains open (`OCELOT_OK`), and
         *        - a subsequent positive-budget (`pop_budget == 1`) call commits `OCELOT_OK` (`0, 0`)! */
        {
            for (uint32_t max_k : {0u, 64u}) {
                ocelot_stream_config_t cfg_z{};
                cfg_z.prf = OCELOT_PRF_AES128_MMO;
                kit_set_profile(cfg_z, ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B);
                cfg_z.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32;
                cfg_z.key_bytes = 8u;
                cfg_z.max_keys = max_k;
                cfg_z.max_cells = 160u;
                cfg_z.max_diff = 32u;

                ocelot_stream_config_t ecfg_z = cfg_z;
                ecfg_z.max_keys = 64u;
                size_t ews_z = 0u, dws_z = 0u, fb16 = 0u, fb96 = 0u, len0_16 = 0u, len16_16 = 0u, len0_96 = 0u, len96_16 = 0u;
                CHECK(kit_enc_ws(&ecfg_z, &ews_z) == OCELOT_OK);
                CHECK(kit_dec_ws(&cfg_z, &dws_z) == OCELOT_OK);
                CHECK(kit_frame_bound(ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B, cfg_z.flags, 0u, 16u, &fb16) == OCELOT_OK);
                CHECK(kit_frame_bound(ocelot::OCELOT_STREAM_PROFILE_PAIR3_21B, cfg_z.flags, 0u, 96u, &fb96) == OCELOT_OK);
                AlignedBuf eaz(ews_z), daz(dws_z);
                ocelot_stream_encoder_t* enc_z = nullptr;
                ocelot_stream_decoder_t* dec_z = nullptr;
                CHECK(ocelot_stream_encoder_init(&ecfg_z, eaz.ptr, eaz.cap, nullptr, &enc_z) == OCELOT_OK);
                CHECK(ocelot_stream_decoder_init(&cfg_z, daz.ptr, daz.cap, nullptr, &dec_z) == OCELOT_OK);

                const uint64_t shared8[8] = {
                    0x10101ULL, 0x20203ULL, 0x30307ULL, 0x4040FULL,
                    0x5051FULL, 0x6063FULL, 0x7077FULL, 0x808FFULL,
                };
                CHECK(ocelot_stream_encoder_ingest_batch(enc_z, shared8, 8u) == OCELOT_OK);
                std::vector<uint8_t> f0_16(fb16), f16_16(fb16), f0_96(fb96), f96_16(fb16);
                CHECK(ocelot_stream_encoder_emit_cells(enc_z, 0u,  16u, f0_16.data(),  f0_16.size(),  &len0_16) == OCELOT_OK);
                CHECK(ocelot_stream_encoder_emit_cells(enc_z, 16u, 16u, f16_16.data(), f16_16.size(), &len16_16) == OCELOT_OK);
                CHECK(ocelot_stream_encoder_emit_cells(enc_z, 0u,  96u, f0_96.data(),  f0_96.size(),  &len0_96) == OCELOT_OK);
                CHECK(ocelot_stream_encoder_emit_cells(enc_z, 96u, 16u, f96_16.data(), f96_16.size(), &len96_16) == OCELOT_OK);

                /* Modes: 0=sleeping16, 1=awake16, 2=forced16, 3=sleeping96_energy_wake, 4=ordinary_step_peel96 */
                for (int mode = 0; mode < 5; ++mode) {
                    CHECK(ocelot_stream_decoder_reset(dec_z, &cfg_z, nullptr, 0) == OCELOT_OK);
                    CHECK(ocelot_stream_decoder_ingest_local_batch(dec_z, shared8, 8u) == OCELOT_OK);
                    if (mode == 0 || mode == 2 || mode == 3) {
                        CHECK(kit_set_peel_gate(dec_z, 300u) == OCELOT_OK);
                    }
                    /* Pre-poison internal output sentinels to prove 0-budget touches zero output memory */
                    dec_z->final_remote_count = 0xDEADu;
                    dec_z->final_local_count = 0xBEEFu;
                    std::memset(dec_z->final_only_remote, 0xA5, 8u);
                    std::memset(dec_z->final_only_local,  0x5A, 8u);

                    if (mode <= 2) {
                        CHECK(ocelot_stream_decoder_ingest_frame(dec_z, f0_16.data(), len0_16) == OCELOT_OK);
                        const ocelot_status_t st0 = kit_poll_stream(
                            dec_z, 0u, (mode == 2) ? 1u : 0u);
                        /* Wave 4 P1-9: mode 0 (sleeping n=16 with ready VTC/Packet-0) MUST also report MORE_WORK
                         * while staying asleep (gate_awake == false) and touching zero output memory. */
                        CHECK(st0 == OCELOT_MORE_WORK);
                        CHECK(!dec_z->reconciled && !dec_z->peel_started);
                        CHECK(dec_z->gate_awake == (mode != 0));
                    } else if (mode == 3) {
                        CHECK(ocelot_stream_decoder_ingest_frame(dec_z, f0_96.data(), len0_96) == OCELOT_OK);
                        const ocelot_status_t st0 = kit_poll_stream(dec_z, 0u, 0u);
                        CHECK(st0 == OCELOT_MORE_WORK);
                        CHECK(dec_z->gate_awake && !dec_z->peel_started && !dec_z->reconciled);
                    } else {
                        CHECK(ocelot_stream_decoder_ingest_frame(dec_z, f0_96.data(), len0_96) == OCELOT_OK);
                        const ocelot_status_t st0 = kit_step_peel_plain(dec_z, 0u);
                        CHECK(st0 == OCELOT_MORE_WORK);
                        CHECK(!dec_z->reconciled);
                    }

                    /* Outputs untouched, diff_counts rejected with BAD_STATE, and remote ingestion STILL OPEN! */
                    CHECK(dec_z->final_remote_count == 0xDEADu && dec_z->final_local_count == 0xBEEFu);
                    CHECK(dec_z->final_only_remote[0] == 0xA5u && dec_z->final_only_local[0] == 0x5Au);
                    size_t sr = 777u, sl = 888u;
                    CHECK(kit_diff_counts(dec_z, &sr, &sl) == OCELOT_BAD_STATE);
                    CHECK(sr == 777u && sl == 888u);

                    if (mode <= 2) {
                        CHECK(ocelot_stream_decoder_ingest_frame(dec_z, f16_16.data(), len16_16) == OCELOT_OK);
                    } else {
                        CHECK(ocelot_stream_decoder_ingest_frame(dec_z, f96_16.data(), len96_16) == OCELOT_OK);
                    }
                    const ocelot_status_t st1 = (mode == 4)
                        ? kit_step_peel_plain(dec_z, 1u)
                        : kit_poll_stream(dec_z, 1u, (mode == 0) ? 1u : 0u);
                    CHECK(st1 == OCELOT_OK && dec_z->reconciled);
                    CHECK(kit_diff_counts(dec_z, &sr, &sl) == OCELOT_OK && sr == 0u && sl == 0u);
                }
            }
        }

        /* (4b-3) R6-P2-03: Observable post-PinSketch-insertion residual queue budget (`ocelot_peel_decoder.cpp:993-999`
         *        stateless AND `1099-1105` stateful):
         *        - Pick 4 PinSketch keys `k_pin[0..3]` and 4 partner keys `s_extra[0..3]` whose ONLY hits across cells
         *          `1..23` are `{17}`, `{19}`, `{21}`, `{23}` respectively (missing `1..15` completely!).
         *        - Frame 0 (`8` cells `0..7`) carries matched PinSketch/VTC for `k_pin[0..3]` (`count == 4` in cell 0, `0` in 1..7);
         *        - Continuation Frame 1 (`8` cells `16..23`, so `rx_cell_count == 16 <= OCELOT_STREAM_PACKET0_CELLS`) carries
         *          `k_pin[0..3] + s_extra[0..3]` (`count == 2` in `{17, 19, 21, 23}`), leaving `0` initial singletons
         *          (`q_head == q_tail`) before PinSketch!
         *        - Step 1 (`pop_budget == 1`): PinSketch inserts all 4 `k_pin` keys (`0` pre-pops), `try_vtc_and_commit`
         *          returns `OCELOT_NEED_MORE`, and nested `step_peel_bounded_impl(io_pop_budget == 1)` consumes AT MOST 1
         *          residual queue pop (`num_keys == 5`, pausing with `OCELOT_MORE_WORK` and `q_head != q_tail`)!
         *        - Subsequent `pop_budget == 1` steps consume 1 residual pop per call (`num_keys == 6, 7, 8`) and resume
         *          to the exact same quiescent status & 8-key peeled set as `pop_budget == UINT32_MAX`! */
        {
            ocelot_stream_config_t bcfg{};
            bcfg.prf = OCELOT_PRF_AES128_MMO;
            kit_set_profile(bcfg, ocelot::OCELOT_STREAM_PROFILE_SINGLETON_16B);
            bcfg.flags |= OCELOT_STREAM_FLAG_PINSKETCH_D32;
            bcfg.key_bytes = 8u;
            bcfg.max_keys = 64u;
            bcfg.max_cells = 128u;
            bcfg.max_diff = 32u;

            size_t bews = 0u, bdws = 0u, bfb8 = 0u, bfb24 = 0u;
            CHECK(kit_enc_ws(&bcfg, &bews) == OCELOT_OK);
            CHECK(kit_dec_ws(&bcfg, &bdws) == OCELOT_OK);
            CHECK(kit_frame_bound(ocelot::OCELOT_STREAM_PROFILE_SINGLETON_16B, bcfg.flags, 0u, 8u, &bfb8) == OCELOT_OK);
            CHECK(kit_frame_bound(ocelot::OCELOT_STREAM_PROFILE_SINGLETON_16B, bcfg.flags, 0u, 24u, &bfb24) == OCELOT_OK);
            AlignedBuf bea1(bews), bea2(bews), bda(bdws);
            ocelot_stream_encoder_t* benc1 = nullptr;
            ocelot_stream_encoder_t* benc2 = nullptr;
            ocelot_stream_decoder_t* bdec_probe = nullptr;
            CHECK(ocelot_stream_encoder_init(&bcfg, bea1.ptr, bea1.cap, nullptr, &benc1) == OCELOT_OK);
            CHECK(ocelot_stream_encoder_init(&bcfg, bea2.ptr, bea2.cap, nullptr, &benc2) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_init(&bcfg, bda.ptr, bda.cap, nullptr, &bdec_probe) == OCELOT_OK);

            std::vector<uint8_t> f24_single(bfb24);
            auto cell_hits_in_1_23 = [&](uint64_t kv, std::vector<uint32_t>& out_c) {
                out_c.clear();
                size_t ls = 0u;
                CHECK(ocelot_stream_encoder_reset(benc2, &bcfg, nullptr, 0) == OCELOT_OK);
                CHECK(ocelot_stream_encoder_ingest_batch(benc2, &kv, 1u) == OCELOT_OK);
                CHECK(ocelot_stream_encoder_emit_cells(benc2, 0u, 24u, f24_single.data(), f24_single.size(), &ls) == OCELOT_OK);
                CHECK(ocelot_stream_decoder_reset(bdec_probe, &bcfg, nullptr, 0) == OCELOT_OK);
                CHECK(ocelot_stream_decoder_ingest_frame(bdec_probe, f24_single.data(), ls) == OCELOT_OK);
                const uint32_t strd = bdec_probe->spec.ram_cell_stride;
                for (uint32_t c = 1u; c < 24u; ++c) {
                    const uint8_t* cp = bdec_probe->diff_cells + static_cast<size_t>(c) * strd;
                    bool nz = false;
                    for (uint32_t b = 0u; b < strd; ++b) {
                        if (cp[b] != 0u) nz = true;
                    }
                    if (nz) out_c.push_back(c);
                }
            };

            const uint32_t targets4[4] = {17u, 19u, 21u, 23u};
            std::vector<uint64_t> k_pin(4u), s_extra(4u);
            std::vector<uint32_t> tmp_hits;
            uint64_t cand_cursor = 0xCC00000000ULL;
            for (uint32_t ti = 0u; ti < 4u; ++ti) {
                uint32_t found_cnt = 0u;
                while (found_cnt < 2u) {
                    const uint64_t ck = cand_cursor++;
                    cell_hits_in_1_23(ck, tmp_hits);
                    if (tmp_hits.size() == 1u && tmp_hits[0] == targets4[ti]) {
                        if (found_cnt == 0u) k_pin[ti] = ck;
                        else                 s_extra[ti] = ck;
                        ++found_cnt;
                    }
                }
            }

            std::vector<uint8_t> f0_pin(bfb8), f1_combined(bfb8);
            size_t l0_pin = 0u, l1_comb = 0u;
            CHECK(ocelot_stream_encoder_reset(benc1, &bcfg, nullptr, 0) == OCELOT_OK);
            CHECK(ocelot_stream_encoder_ingest_batch(benc1, k_pin.data(), 4u) == OCELOT_OK);
            CHECK(ocelot_stream_encoder_emit_cells(benc1, 0u, 8u, f0_pin.data(), f0_pin.size(), &l0_pin) == OCELOT_OK);

            std::vector<uint64_t> tail_all = k_pin;
            tail_all.insert(tail_all.end(), s_extra.begin(), s_extra.end());
            CHECK(ocelot_stream_encoder_reset(benc2, &bcfg, nullptr, 0) == OCELOT_OK);
            CHECK(ocelot_stream_encoder_ingest_batch(benc2, tail_all.data(), tail_all.size()) == OCELOT_OK);
            CHECK(ocelot_stream_encoder_emit_cells(benc2, 16u, 8u, f1_combined.data(), f1_combined.size(), &l1_comb) == OCELOT_OK);

            for (uint32_t mk_mode : {0u, 64u}) {
                ocelot_stream_config_t dcfg_m = bcfg;
                dcfg_m.max_keys = mk_mode;
                size_t dws_m = 0u;
                CHECK(kit_dec_ws(&dcfg_m, &dws_m) == OCELOT_OK);
                AlignedBuf da_fin(dws_m), da_inf(dws_m);
                ocelot_stream_decoder_t* dec_fin = nullptr;
                ocelot_stream_decoder_t* dec_inf = nullptr;
                CHECK(ocelot_stream_decoder_init(&dcfg_m, da_fin.ptr, da_fin.cap, nullptr, &dec_fin) == OCELOT_OK);
                CHECK(ocelot_stream_decoder_init(&dcfg_m, da_inf.ptr, da_inf.cap, nullptr, &dec_inf) == OCELOT_OK);

                for (ocelot_stream_decoder_t* dx : {dec_fin, dec_inf}) {
                    CHECK(ocelot_stream_decoder_ingest_frame(dx, f0_pin.data(),      l0_pin)  == OCELOT_OK);
                    CHECK(ocelot_stream_decoder_ingest_frame(dx, f1_combined.data(), l1_comb) == OCELOT_OK);
                    CHECK(dx->rx_cell_count == 16u && dx->q_head == dx->q_tail);
                }

                const ocelot_status_t st_inf = kit_poll_stream(dec_inf, UINT32_MAX, 0u);
                /* R7-P2-04: Require quiescent unbounded reference status and empty queues! */
                CHECK(st_inf != OCELOT_MORE_WORK);
                CHECK(st_inf == OCELOT_OK || st_inf == OCELOT_NEED_MORE);
                CHECK(dec_inf->q_head == dec_inf->q_tail && dec_inf->pq_head == dec_inf->pq_tail && dec_inf->recovery_phase == 0u);
                CHECK(dec_inf->peeled_set.num_keys == 8u);

                /* Step 1 (`pop_budget == 1`): 4 PinSketch keys inserted (0 queue pops) + AT MOST 1 residual queue pop (`q_head` advances by 1)! */
                const uint32_t q_mask = dec_fin->q_cap - 1u;
                const uint32_t pre_qh1 = dec_fin->q_head;
                const ocelot_status_t st_step1 = kit_poll_stream(dec_fin, 1u, 0u);
                const uint32_t qh_adv1 = (dec_fin->q_head - pre_qh1) & q_mask;
                CHECK(st_step1 == OCELOT_MORE_WORK);
                CHECK(qh_adv1 == 1u);
                CHECK(dec_fin->peeled_set.num_keys == 5u && dec_fin->q_head != dec_fin->q_tail);

                /* Inject a stale (already-zeroed cell 1) entry at the tail of `peel_queue` so budget-1 stepping
                 * also directly verifies `q_head` modular advance `<= 1` across stale entries (0 new keys, 1 pop)! */
                dec_fin->in_queue_bitmap[0] |= static_cast<uint8_t>(1u << 1u);
                dec_fin->peel_queue[dec_fin->q_tail] = 1u;
                dec_fin->q_tail = (dec_fin->q_tail + 1u) & q_mask;

                /* Subsequent `pop_budget == 1` steps advance modular `q_head` by AT MOST 1 per call (including stale entries),
                 * hitting intermediate `num_keys == 6` and `7` under `OCELOT_MORE_WORK` and converging to quiescent `st_inf`! */
                bool saw_nk6 = false, saw_nk7 = false, saw_stale_pop = false;
                ocelot_status_t st_cur = st_step1;
                for (uint32_t guard = 0u; guard < 16u && st_cur == OCELOT_MORE_WORK; ++guard) {
                    const uint32_t prev_nk = dec_fin->peeled_set.num_keys;
                    const uint32_t prev_qh = dec_fin->q_head;
                    const bool had_queued = (dec_fin->q_head != dec_fin->q_tail);
                    st_cur = kit_poll_stream(dec_fin, 1u, 0u);
                    const uint32_t qh_adv = (dec_fin->q_head - prev_qh) & q_mask;
                    CHECK(qh_adv <= 1u);
                    if (had_queued) CHECK(qh_adv == 1u);
                    CHECK(dec_fin->peeled_set.num_keys >= prev_nk && dec_fin->peeled_set.num_keys <= prev_nk + 1u);
                    if (qh_adv == 1u && dec_fin->peeled_set.num_keys == prev_nk) saw_stale_pop = true;
                    if (st_cur == OCELOT_MORE_WORK && dec_fin->peeled_set.num_keys == 6u) saw_nk6 = true;
                    if (st_cur == OCELOT_MORE_WORK && dec_fin->peeled_set.num_keys == 7u) saw_nk7 = true;
                }
                CHECK(saw_nk6 && saw_nk7 && saw_stale_pop);
                CHECK(st_cur == st_inf);
                CHECK(dec_fin->q_head == dec_fin->q_tail && dec_fin->pq_head == dec_fin->pq_tail);
                CHECK(dec_fin->peeled_set.num_keys == 8u);
                CHECK(dec_fin->diff_vtc_lo == dec_inf->diff_vtc_lo && dec_fin->diff_vtc_hi == dec_inf->diff_vtc_hi);
                for (uint32_t ki = 0u; ki < 8u; ++ki) {
                    const uint8_t* kp = dec_inf->peeled_set.key_store + static_cast<size_t>(ki) * 8u;
                    CHECK(dec_fin->peeled_set.contains(kp));
                }
            }
        }

        /* (4c) R5-P1-05: Full-receipt stateless (max_keys=0) & stateful (max_keys=16) PAIR3 + PINSKETCH_D32
         *      tentative-phantom vanish witness stepped at pop_budget = 1 vs pop_budget = UINT32_MAX:
         *      - Valid session MUST pause with OCELOT_MORE_WORK during rollback (never premature OCELOT_CORRUPT!),
         *        restore the checkpoint, and reconcile to OCELOT_OK matching unbounded recovery!
         *      - Genuinely corrupted VTC session MUST pause during rollback, restore checkpoint, and report OCELOT_CORRUPT! */
        const uint64_t rem_A[3] = {
            0x0000000000354977ULL, 0x497f7d7109cc811eULL, 0xc79455d1d3c7b9c0ULL
        };
        const uint64_t loc_B[1] = {0x8eeb28a0da0d429aULL};
        for (uint32_t max_k : {0u, 16u}) {
            ocelot_stream_config_t pcfg{};
            pcfg.prf = OCELOT_PRF_AES128_MMO;
            kit_set_profile(pcfg, ocelot::OCELOT_STREAM_PROFILE_PAIR3_20B);
            pcfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32;
            pcfg.key_bytes = 8u;
            pcfg.max_keys = max_k;
            pcfg.max_cells = 1u;
            pcfg.max_diff = 4u;
            for (uint32_t i = 0u; i < 16u; ++i) pcfg.session_id[i] = static_cast<uint8_t>(0xA0u + i);

            ocelot_stream_config_t ecfg = pcfg;
            ecfg.max_keys = 16u;
            size_t pews = 0u, pdws = 0u, pfb = 0u, pw0 = 0u;
            CHECK(kit_enc_ws(&ecfg, &pews) == OCELOT_OK);
            CHECK(kit_dec_ws(&pcfg, &pdws) == OCELOT_OK);
            CHECK(kit_frame_bound(ocelot::OCELOT_STREAM_PROFILE_PAIR3_20B, pcfg.flags, 0u, 1u, &pfb) == OCELOT_OK);
            AlignedBuf pea(pews), pda_1(pdws), pda_u(pdws);
            ocelot_stream_encoder_t* penc = nullptr;
            ocelot_stream_decoder_t* pdec_1 = nullptr;
            ocelot_stream_decoder_t* pdec_u = nullptr;
            CHECK(ocelot_stream_encoder_init(&ecfg, pea.ptr, pea.cap, nullptr, &penc) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_init(&pcfg, pda_1.ptr, pda_1.cap, nullptr, &pdec_1) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_init(&pcfg, pda_u.ptr, pda_u.cap, nullptr, &pdec_u) == OCELOT_OK);
            CHECK(ocelot_stream_encoder_ingest_batch(penc, rem_A, 3u) == OCELOT_OK);
            std::vector<uint8_t> pf0(pfb);
            CHECK(ocelot_stream_encoder_emit_cells(penc, 0u, 1u, pf0.data(), pf0.size(), &pw0) == OCELOT_OK);

            for (uint32_t tamper : {0u, 1u}) {
                std::vector<uint8_t> wire = pf0;
                if (tamper) wire[32u] ^= 0x01u; /* corrupt VTC while preserving phantom cell 0 */

                CHECK(ocelot_stream_decoder_reset(pdec_u, &pcfg, nullptr, 0) == OCELOT_OK);
                CHECK(ocelot_stream_decoder_ingest_local_batch(pdec_u, loc_B, 1u) == OCELOT_OK);
                CHECK(ocelot_stream_decoder_ingest_frame(pdec_u, wire.data(), pw0) == OCELOT_OK);
                /* 2 single-pop steps peel phantom cell 0 (step 1) and enter active recovery_phase != 0 (step 2)! */
                CHECK(kit_step_peel_plain(pdec_u, 1u) == OCELOT_MORE_WORK);
                CHECK(pdec_u->recovery_phase == 0u && pdec_u->pair_peels_applied == 1u);
                CHECK(kit_step_peel_plain(pdec_u, 1u) == OCELOT_MORE_WORK);
                CHECK(pdec_u->recovery_phase != 0u);
                const ocelot_status_t st_unb = kit_poll_stream(pdec_u, UINT32_MAX, 1u);
                CHECK(st_unb == (tamper ? OCELOT_CORRUPT : OCELOT_OK));

                /* Test finite step_peel_gated(pop_budget = 1) from fresh ingest (0), pre-recovery phantom (1), AND active recovery_phase != 0 (2)! */
                for (uint32_t pre_steps : {0u, 1u, 2u}) {
                    CHECK(ocelot_stream_decoder_reset(pdec_1, &pcfg, nullptr, 0) == OCELOT_OK);
                    CHECK(ocelot_stream_decoder_ingest_local_batch(pdec_1, loc_B, 1u) == OCELOT_OK);
                    CHECK(ocelot_stream_decoder_ingest_frame(pdec_1, wire.data(), pw0) == OCELOT_OK);
                    for (uint32_t s = 0u; s < pre_steps; ++s) {
                        CHECK(kit_step_peel_plain(pdec_1, 1u) == OCELOT_MORE_WORK);
                    }
                    if (pre_steps == 1u) CHECK(pdec_1->recovery_phase == 0u && pdec_1->pair_peels_applied == 1u);
                    if (pre_steps == 2u) CHECK(pdec_1->recovery_phase != 0u);
                    ocelot_status_t st_fin = OCELOT_MORE_WORK;
                    uint32_t pauses = 0u;
                    for (uint32_t step = 0u; step < 32u; ++step) {
                        st_fin = kit_poll_stream(pdec_1, 1u, 1u);
                        if (st_fin == OCELOT_MORE_WORK) {
                            ++pauses;
                            continue;
                        }
                        break;
                    }
                    if (max_k == 0u || pre_steps > 0u) {
                        CHECK(pauses >= 1u); /* stateless orient & paused recovery MUST pause cleanly on pop_budget = 1! */
                    }
                    CHECK(st_fin == st_unb);
                    if (!tamper) {
                        uint64_t gr[3] = {}, gl[1] = {};
                        CHECK(ocelot_stream_decoder_extract_diff(pdec_1, gr, 3u, gl, 1u, nullptr, nullptr) == OCELOT_OK);
                        std::sort(gr, gr + 3);
                        CHECK(std::memcmp(gr, rem_A, sizeof(rem_A)) == 0 && gl[0] == loc_B[0]);
                    }
                }
            }
        }
    }

    /* 5. R4-Nit-03: Exact 131,071 / 131,072 / 131,073 MT worker dispatch boundary + MT sleeping-gate cursor reset + n=65,569 T=UINT32_MAX */
    {
        uint64_t rng = 0x778899AABBCCDDEEULL;
        std::vector<uint64_t> keys(131073u);
        for (size_t i = 0u; i < keys.size(); ++i) {
            keys[i] = next_u64(rng) ^ (static_cast<uint64_t>(i + 1u) << 17u);
        }

        ocelot_stream_config_t cfg{};
        cfg.prf = OCELOT_PRF_AES128_MMO;
        kit_set_profile(cfg, ocelot::OCELOT_STREAM_PROFILE_PAIR3_24B);
        cfg.prf = OCELOT_PRF_AES128_MMO;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u;
        cfg.max_cells = 256u;
        cfg.max_diff = 32u;

        size_t ews = 0u, dws = 0u, mtws = 0u, fb = 0u;
        CHECK(kit_enc_ws(&cfg, &ews) == OCELOT_OK);
        CHECK(kit_dec_ws(&cfg, &dws) == OCELOT_OK);
        CHECK(kit_dec_mt_ws(&cfg, 4u, &mtws) == OCELOT_OK);
        CHECK(kit_frame_bound(ocelot::OCELOT_STREAM_PROFILE_PAIR3_24B, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws), scr(mtws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        CHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.cap, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.cap, nullptr, &dec) == OCELOT_OK);

        const struct { size_t n; uint32_t exp_pool; uint32_t exp_workers; } bnd[3] = {
            {131071u, 0u, 0u},
            {131072u, 1u, 4u},
            {131073u, 1u, 4u},
        };
        for (const auto& b : bnd) {
            CHECK(ocelot_stream_decoder_reset(dec, &cfg, nullptr, 0) == OCELOT_OK);
            PoolTrace tr{};
            CHECK(kit_ingest_dec_mt(
                      dec, keys.data(), b.n, 4u, real_thread_pool_cb, &tr, scr.ptr, mtws) == OCELOT_OK);
            CHECK(tr.pool_invocations.load() == b.exp_pool && tr.worker_invocations.load() == b.exp_workers);
        }

        /* Sleeping-gate energy cursor reset via actual parallel ocelot_stream_decoder_ingest_local_batch_mt (>= 131,072 keys) after reset! */
        CHECK(ocelot_stream_encoder_ingest_batch(enc, keys.data(), 131073u) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_reset(dec, &cfg, nullptr, 0) == OCELOT_OK);
        CHECK(kit_set_peel_gate(dec, 300u) == OCELOT_OK);
        std::vector<uint8_t> f16(fb);
        for (uint32_t c = 0u; c < 144u; c += 16u) {
            size_t fl = 0u;
            CHECK(ocelot_stream_encoder_emit_cells(enc, c, 16u, f16.data(), f16.size(), &fl) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_ingest_frame(dec, f16.data(), fl) == OCELOT_OK);
        }
        CHECK(kit_poll_stream(dec, 0u, 0u) == OCELOT_NEED_MORE);
        CHECK(!dec->gate_awake && dec->gate_adj_cursor == 144u);
        PoolTrace tr_gate{};
        CHECK(kit_ingest_dec_mt(
                  dec, keys.data(), 131072u, 4u, real_thread_pool_cb, &tr_gate, scr.ptr, mtws) == OCELOT_OK);
        CHECK(tr_gate.pool_invocations.load() == 1u);
        CHECK(dec->gate_adj_cursor == 65u && dec->gate_adj_energy_lo == 0ULL && dec->gate_adj_energy_hi == 0ULL);
        for (uint32_t c = 144u; c < 256u; c += 16u) {
            size_t fl = 0u;
            CHECK(ocelot_stream_encoder_emit_cells(enc, c, 16u, f16.data(), f16.size(), &fl) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_ingest_frame(dec, f16.data(), fl) == OCELOT_OK);
        }
        CHECK(kit_poll_stream(dec, UINT32_MAX, 1u) == OCELOT_OK);
        size_t nr = 0u, nl = 0u;
        uint64_t got_k = 0ULL;
        CHECK(kit_diff_counts(dec, &nr, &nl) == OCELOT_OK && nr == 1u && nl == 0u);
        CHECK(ocelot_stream_decoder_extract_diff(dec, &got_k, 1u, nullptr, 0u, nullptr, nullptr) == OCELOT_OK && got_k == keys[131072u]);

        /* Historical n = 65,569, T = UINT32_MAX 128-bit RHS boundary (R5-Nit-05):
         *   two_T  = 2 * UINT32_MAX = 0x1_FFFF_FFFE
         *   n_span = (65,569 - 65) * 65,569 = 65,504 * 65,569 = 0x1_0000_FBE0
         *   rhs    = two_T * n_span = 0x2_0001_F7BD_FFFE_0840 (rhs_hi == 2, rhs_lo == 0x0001_F7BD_FFFE_0840)!
         *   Case A:  alternating INT32_MIN/INT32_MAX steps at u = 64..259 give lhs_hi >> 2 > rhs_hi == 2 -> stays asleep!
         *   Case B1: constant c_26 = 2^26 on u = 65..65568 produces a single dc = 2^26 step at u = 65:
         *            100 * E = 6500 * 2^52 = 0x1_9640_0000_0000_0000 (lhs_hi == 1 < rhs_hi == 2, while lhs_lo > rhs_lo
         *            so 64-bit truncated rhs_lo would stay asleep!) -> wakes!
         *   Case B2: single spike c_21 = 2^21 at u = 41,943 (steps at 41,943 & 41,944):
         *            100 * E = 8,388,700 * 2^42 = 0x2_0001_7000_0000_0000 (lhs_hi == rhs_hi == 2 && lhs_lo < rhs_lo) -> wakes!
         *   Case B3: single spike c_21 = 2^21 at u = 41,945 (steps at 41,945 & 41,946):
         *            100 * E = 8,389,100 * 2^42 = 0x2_0007_B000_0000_0000 (lhs_hi == rhs_hi == 2 && lhs_lo > rhs_lo) -> stays asleep! */
        uint64_t chk_rhs_hi = 0ULL, chk_rhs_lo = 0ULL;
        ocelot::mul64x64_128(2ULL * static_cast<uint64_t>(UINT32_MAX), 65504ULL * 65569ULL, chk_rhs_hi, chk_rhs_lo);
        CHECK(chk_rhs_hi == 2ULL && chk_rhs_lo == 0x0001F7BDFFFE0840ULL);

        ocelot_stream_config_t cfg65k = cfg;
        cfg65k.max_cells = 65600u;
        size_t d65_ws = 0u;
        CHECK(kit_dec_ws(&cfg65k, &d65_ws) == OCELOT_OK);
        AlignedBuf da65(d65_ws);
        ocelot_stream_decoder_t* dec65 = nullptr;
        const int32_t c_min = INT32_MIN, c_max = INT32_MAX;

        /* Case A: lhs_hi > rhs_hi == 2 -> stays asleep */
        CHECK(ocelot_stream_decoder_init(&cfg65k, da65.ptr, da65.cap, nullptr, &dec65) == OCELOT_OK);
        const uint32_t st32 = dec65->spec.ram_cell_stride;
        CHECK(kit_set_peel_gate(dec65, UINT32_MAX) == OCELOT_OK);
        dec65->anchor_received = true;
        std::memset(dec65->rx_bitmap, 0xFF, 65569u / 8u + 2u);
        dec65->rx_cell_count = 65569u;
        dec65->max_rx_cell_plus1 = 65569u;
        dec65->diff_vtc_lo = 1ULL;
        for (uint32_t u = 64u; u < 260u; ++u) {
            const int32_t cv = (u & 1u) ? c_max : c_min;
            std::memcpy(dec65->diff_cells + static_cast<size_t>(u) * st32 + (st32 - 4u), &cv, 4u);
        }
        CHECK(kit_poll_stream(dec65, 0u, 0u) == OCELOT_NEED_MORE);
        CHECK(!dec65->gate_awake && dec65->gate_adj_cursor == 65569u && dec65->gate_adj_energy_hi > 0ULL);

        /* Case B1: lhs = 0x1_9640_0000_0000_0000 (lhs_hi == 1 < rhs_hi == 2, lhs_lo > rhs_lo) -> wakes */
        CHECK(ocelot_stream_decoder_reset(dec65, &cfg65k, nullptr, 0) == OCELOT_OK);
        CHECK(kit_set_peel_gate(dec65, UINT32_MAX) == OCELOT_OK);
        dec65->anchor_received = true;
        std::memset(dec65->rx_bitmap, 0xFF, 65569u / 8u + 2u);
        dec65->rx_cell_count = 65569u;
        dec65->max_rx_cell_plus1 = 65569u;
        dec65->diff_vtc_lo = 1ULL;
        const int32_t c_26 = (1 << 26);
        for (uint32_t u = 65u; u < 65569u; ++u) {
            std::memcpy(dec65->diff_cells + static_cast<size_t>(u) * st32 + (st32 - 4u), &c_26, 4u);
        }
        (void)kit_poll_stream(dec65, 0u, 0u);
        CHECK(dec65->gate_awake);

        /* Case B2 & B3: exact rhs_hi == 2 tie-break (u = 41,943 wakes vs u = 41,945 stays asleep) */
        const int32_t c_21 = (1 << 21);
        for (uint32_t spike_u : {41943u, 41945u}) {
            CHECK(ocelot_stream_decoder_reset(dec65, &cfg65k, nullptr, 0) == OCELOT_OK);
            CHECK(kit_set_peel_gate(dec65, UINT32_MAX) == OCELOT_OK);
            dec65->anchor_received = true;
            std::memset(dec65->rx_bitmap, 0xFF, 65569u / 8u + 2u);
            dec65->rx_cell_count = 65569u;
            dec65->max_rx_cell_plus1 = 65569u;
            dec65->diff_vtc_lo = 1ULL;
            std::memcpy(dec65->diff_cells + static_cast<size_t>(spike_u) * st32 + (st32 - 4u), &c_21, 4u);
            (void)kit_poll_stream(dec65, 0u, 0u);
            CHECK(dec65->gate_awake == (spike_u == 41943u));
        }
    }
}


static void test_duplicate_datagrams_and_cont_tag64() {
    ocelot_stream_config_t cfg{};
    cfg.key_bytes  = 8u;
    cfg.cell_kind  = OCELOT_CELL_PAIR3;
    cfg.prf        = OCELOT_PRF_AES128_MMO;
    cfg.max_keys   = 64u;
    cfg.max_cells  = 64u;
    cfg.max_diff   = 16u;
    for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0x30u + i);

    ocelot_stream_plan_t pl{};
    CHECK(ocelot_stream_plan(&cfg, 1u, &pl) == OCELOT_OK);
    AlignedBuf ea(pl.encoder_workspace_bytes), da(pl.decoder_workspace_bytes);
    ocelot_stream_encoder_t* enc = nullptr;
    ocelot_stream_decoder_t* dec = nullptr;
    CHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.cap, nullptr, &enc) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.cap, nullptr, &dec) == OCELOT_OK);

    const uint64_t rkeys[5] = {11ULL, 22ULL, 33ULL, 44ULL, 55ULL};
    const uint64_t lkeys[3] = {11ULL, 22ULL, 99ULL};
    CHECK(ocelot_stream_encoder_ingest_batch(enc, rkeys, 5u) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_ingest_local_batch(dec, lkeys, 3u) == OCELOT_OK);

    uint8_t f0[1024], f1[1024];
    size_t l0 = 0u, l1 = 0u;
    CHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, f0, sizeof(f0), &l0) == OCELOT_OK);
    CHECK(ocelot_stream_encoder_emit_cells(enc, 16u, 16u, f1, sizeof(f1), &l1) == OCELOT_OK);
    CHECK(l1 == 20u + 16u * 21u);

    uint8_t f1_bad_tag[1024];
    std::memcpy(f1_bad_tag, f1, l1);
    f1_bad_tag[19u] ^= 0x01u;
    CHECK(ocelot_stream_decoder_ingest_frame(dec, f1_bad_tag, l1) == OCELOT_SESSION_MISMATCH);

    CHECK(ocelot_stream_decoder_ingest_frame(dec, f1, l1) == OCELOT_OK);
    const uint64_t vtc_lo_pre = dec->diff_vtc_lo;
    std::vector<uint8_t> cells_snap(static_cast<size_t>(cfg.max_cells) * dec->spec.ram_cell_stride);
    std::memcpy(cells_snap.data(), dec->diff_cells, cells_snap.size());
    CHECK(ocelot_stream_decoder_ingest_frame(dec, f1, l1) == OCELOT_OK);
    CHECK(dec->diff_vtc_lo == vtc_lo_pre && std::memcmp(cells_snap.data(), dec->diff_cells, cells_snap.size()) == 0);

    CHECK(ocelot_stream_decoder_ingest_frame(dec, f0, l0) == OCELOT_OK);
    const uint64_t vtc_lo_anc = dec->diff_vtc_lo;
    std::memcpy(cells_snap.data(), dec->diff_cells, cells_snap.size());
    CHECK(ocelot_stream_decoder_ingest_frame(dec, f0, l0) == OCELOT_OK);
    CHECK(dec->diff_vtc_lo == vtc_lo_anc && std::memcmp(cells_snap.data(), dec->diff_cells, cells_snap.size()) == 0);

    uint8_t f0_bad_vtc[1024];
    std::memcpy(f0_bad_vtc, f0, l0);
    f0_bad_vtc[32u] ^= 0x01u;
    CHECK(ocelot_stream_decoder_ingest_frame(dec, f0_bad_vtc, l0) == OCELOT_CORRUPT);

    ocelot_progress_t prog{};
    CHECK(ocelot_stream_decoder_poll(dec, UINT32_MAX, 0u, &prog) == OCELOT_OK);
    CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 3u && prog.local_count == 1u);
    CHECK(ocelot_stream_decoder_ingest_frame(dec, f0, l0) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_ingest_frame(dec, f1, l1) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_ingest_frame(dec, f0_bad_vtc, l0) == OCELOT_CORRUPT);
}

static void test_r2_pinsketch_invalidation_and_s3_cache() {
    /* P1-8: stateful_pinsketch_tried MUST invalidate when local batch shrinks diff from >32 to <=32 */
    {
        ocelot_stream_config_t cfg{};
        cfg.key_bytes = 8u;
        cfg.cell_kind = static_cast<uint8_t>(OCELOT_CELL_PAIR3);
        cfg.flags     = OCELOT_STREAM_FLAG_PINSKETCH_D32;
        cfg.max_keys       = 64u;
        cfg.max_cells      = 64u;
        cfg.max_diff       = 64u;
        cfg.peel_gate_x100 = 115u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0x41u + i);

        ocelot_stream_plan_t pl{};
        CHECK(ocelot_stream_plan(&cfg, 1u, &pl) == OCELOT_OK);
        AlignedBuf ea(pl.encoder_workspace_bytes), da(pl.decoder_workspace_bytes);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        CHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.cap, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.cap, nullptr, &dec) == OCELOT_OK);

        uint64_t rng = 0x51515151ULL;
        std::vector<uint64_t> rkeys(40u);
        for (uint32_t i = 0u; i < 40u; ++i) rkeys[i] = next_u64(rng);
        CHECK(ocelot_stream_encoder_ingest_batch(enc, rkeys.data(), 40u) == OCELOT_OK);

        std::vector<uint8_t> f0(pl.packet0_frame_bytes);
        size_t l0 = 0u;
        CHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, f0.data(), f0.size(), &l0) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(dec, f0.data(), l0) == OCELOT_OK);

        ocelot_progress_t prog{};
        CHECK(ocelot_stream_decoder_poll(dec, UINT32_MAX, 0u, &prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_NEED_INPUT);
        CHECK(dec->stateful_pinsketch_tried == 1u && !dec->peel_started);

        /* Now ingest 20 overlapping local keys -> true diff shrinks from 40 to 20 (<= 32) */
        CHECK(ocelot_stream_decoder_ingest_local_batch(dec, rkeys.data(), 20u) == OCELOT_OK);
        CHECK(dec->stateful_pinsketch_tried == 0u);
        CHECK(ocelot_stream_decoder_poll(dec, UINT32_MAX, 0u, &prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 20u && prog.local_count == 0u);
    }

    /* P2-6: Cached failed S3 escape prevents poll(0, 0) from falsely claiming MORE_WORK forever */
    {
        ocelot_stream_config_t cfg{};
        cfg.key_bytes = 8u;
        cfg.cell_kind = static_cast<uint8_t>(OCELOT_CELL_PAIR3);
        cfg.flags     = 0u;
        cfg.max_keys  = 64u;
        cfg.max_cells = 64u;
        cfg.max_diff  = 64u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0x61u + i);

        ocelot_stream_plan_t pl{};
        CHECK(ocelot_stream_plan(&cfg, 1u, &pl) == OCELOT_OK);
        AlignedBuf ea(pl.encoder_workspace_bytes), da(pl.decoder_workspace_bytes);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        CHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.cap, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.cap, nullptr, &dec) == OCELOT_OK);

        uint64_t rng = 0x71717171ULL;
        std::vector<uint64_t> rkeys(30u);
        for (uint32_t i = 0u; i < 30u; ++i) rkeys[i] = next_u64(rng);
        CHECK(ocelot_stream_encoder_ingest_batch(enc, rkeys.data(), 30u) == OCELOT_OK);

        /* Feed only 16 cells (far too dense for 30 diffs -> peel stalls & S3 fails) */
        std::vector<uint8_t> f0(pl.packet0_frame_bytes);
        size_t l0 = 0u;
        CHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, f0.data(), f0.size(), &l0) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(dec, f0.data(), l0) == OCELOT_OK);

        ocelot_progress_t prog{};
        CHECK(ocelot_stream_decoder_poll(dec, UINT32_MAX, 1u, &prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_NEED_INPUT);
        /* Dry-run poll(0, 0) MUST now report NEED_INPUT (not spin on MORE_WORK) */
        CHECK(ocelot_stream_decoder_poll(dec, 0u, 0u, &prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_NEED_INPUT);
    }

    /* R7: Stateful PinSketch does NOT re-fire on intermediate continuation polls during active peeling,
     * yet still rescues a residual reduced to <= 32 when hitting force_attempt=1 or max_cells! */
    {
        ocelot_stream_config_t cfg{};
        cfg.key_bytes = 4u;
        cfg.cell_kind = static_cast<uint8_t>(OCELOT_CELL_PAIR3);
        cfg.prf       = OCELOT_PRF_AES128_MMO;
        cfg.flags     = OCELOT_STREAM_FLAG_PINSKETCH_D32;
        cfg.max_keys  = 128u;
        cfg.max_cells = 128u;
        cfg.max_diff  = 128u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0x81u + i);

        ocelot_stream_plan_t pl{};
        CHECK(ocelot_stream_plan(&cfg, 1u, &pl) == OCELOT_OK);
        AlignedBuf ea(pl.encoder_workspace_bytes), da(pl.decoder_workspace_bytes);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        CHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.cap, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.cap, nullptr, &dec) == OCELOT_OK);

        /* Use d = 64 (> 32) so Packet-0 (16 cells) cleanly latches stateful_pinsketch_tried = 1 */
        uint64_t rng = 0x91919191ULL;
        std::vector<uint32_t> rkeys(64u);
        for (uint32_t i = 0u; i < 64u; ++i) rkeys[i] = static_cast<uint32_t>(next_u64(rng) | 1ULL);
        CHECK(ocelot_stream_encoder_ingest_batch(enc, rkeys.data(), 64u) == OCELOT_OK);

        std::vector<uint8_t> frame(pl.packet0_frame_bytes + 4096u);
        size_t flen = 0u;
        CHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, frame.data(), frame.size(), &flen) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(dec, frame.data(), flen) == OCELOT_OK);
        ocelot_progress_t prog{};
        CHECK(ocelot_stream_decoder_poll(dec, UINT32_MAX, 0u, &prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_NEED_INPUT && dec->stateful_pinsketch_tried == 1u);

        /* Stream 1 cell at a time: once peeling reduces residual to <= 32 (peeled >= 32) while still NEED_INPUT,
         * poll(0, 0) must stay NEED_INPUT (no intermediate PinSketch re-fire), poll(0, 1) reports MORE_WORK,
         * and poll(UINT32_MAX, 1) rescues all 64 keys via stateful PinSketch! */
        uint32_t sent = 16u;
        bool saw_forced_rescue = false;
        while (sent < cfg.max_cells && prog.kind != OCELOT_PROGRESS_VERIFIED) {
            CHECK(ocelot_stream_encoder_emit_cells(enc, sent, 1u, frame.data(), frame.size(), &flen) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_ingest_frame(dec, frame.data(), flen) == OCELOT_OK);
            sent += 1u;
            CHECK(ocelot_stream_decoder_poll(dec, UINT32_MAX, 0u, &prog) == OCELOT_OK);
            if (prog.kind == OCELOT_PROGRESS_NEED_INPUT && dec->peeled_set.num_keys >= 32u) {
                CHECK(dec->stateful_pinsketch_tried == 0u);
                ocelot_progress_t p0{};
                CHECK(ocelot_stream_decoder_poll(dec, 0u, 0u, &p0) == OCELOT_OK);
                CHECK(p0.kind == OCELOT_PROGRESS_NEED_INPUT);
                CHECK(ocelot_stream_decoder_poll(dec, 0u, 1u, &p0) == OCELOT_OK);
                CHECK(p0.kind == OCELOT_PROGRESS_MORE_WORK);
                CHECK(ocelot_stream_decoder_poll(dec, UINT32_MAX, 1u, &prog) == OCELOT_OK);
                CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 64u && prog.local_count == 0u);
                saw_forced_rescue = true;
                break;
            }
        }
        CHECK(saw_forced_rescue);
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 64u && prog.local_count == 0u);

        /* Also verify failed terminal PinSketch (residual > 32 at rx == max_cells) latches stateful_pinsketch_tried=1
         * so subsequent poll(0, 0) returns EXHAUSTED instead of spinning on MORE_WORK! */
        ocelot_stream_config_t cfg_ex = cfg;
        cfg_ex.max_keys  = 96u;
        cfg_ex.max_cells = 24u;
        cfg_ex.max_diff  = 96u;
        ocelot_stream_plan_t pl_ex{};
        CHECK(ocelot_stream_plan(&cfg_ex, 1u, &pl_ex) == OCELOT_OK);
        AlignedBuf ea_ex(pl_ex.encoder_workspace_bytes), da_ex(pl_ex.decoder_workspace_bytes);
        ocelot_stream_encoder_t* enc_ex = nullptr;
        ocelot_stream_decoder_t* dec_ex = nullptr;
        CHECK(ocelot_stream_encoder_init(&cfg_ex, ea_ex.ptr, ea_ex.cap, nullptr, &enc_ex) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_init(&cfg_ex, da_ex.ptr, da_ex.cap, nullptr, &dec_ex) == OCELOT_OK);
        std::vector<uint32_t> rkeys60(60u);
        for (uint32_t i = 0u; i < 60u; ++i) rkeys60[i] = static_cast<uint32_t>(next_u64(rng) | 1ULL);
        CHECK(ocelot_stream_encoder_ingest_batch(enc_ex, rkeys60.data(), 60u) == OCELOT_OK);
        std::vector<uint8_t> fex(pl_ex.packet0_frame_bytes + 4096u);
        size_t lex = 0u;
        CHECK(ocelot_stream_encoder_emit_cells(enc_ex, 0u, 16u, fex.data(), fex.size(), &lex) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(dec_ex, fex.data(), lex) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_poll(dec_ex, UINT32_MAX, 0u, &prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_NEED_INPUT && dec_ex->stateful_pinsketch_tried == 1u);
        CHECK(ocelot_stream_encoder_emit_cells(enc_ex, 16u, 8u, fex.data(), fex.size(), &lex) == OCELOT_OK);
        CHECK(ocelot_stream_decoder_ingest_frame(dec_ex, fex.data(), lex) == OCELOT_OK);
        dec_ex->stateful_pinsketch_tried = false;
        CHECK(ocelot_stream_decoder_poll(dec_ex, UINT32_MAX, 0u, &prog) == OCELOT_EXHAUSTED);
        CHECK(dec_ex->stateful_pinsketch_tried == 1u);
        CHECK(ocelot_stream_decoder_poll(dec_ex, 0u, 0u, &prog) == OCELOT_EXHAUSTED);

        /* R7-P1-1 / R7-P2-2: Stateful PAIR3 with d=34 and tight max_cells where genuine PAIR3 peel
         * reduces residual to <= 32 on the final cell MUST solve via terminal D32 BEFORE destructive rollback! */
        bool verified_terminal_pair3_d32 = false;
        for (uint32_t seed_try = 0u; seed_try < 64u && !verified_terminal_pair3_d32; ++seed_try) {
            ocelot_stream_config_t c34 = cfg;
            c34.max_keys  = 64u;
            c34.max_cells = 22u;
            c34.max_diff  = 64u;
            c34.session_id[0] = static_cast<uint8_t>(0xA0u + seed_try);

            ocelot_stream_plan_t p34{};
            CHECK(ocelot_stream_plan(&c34, 1u, &p34) == OCELOT_OK);
            AlignedBuf ea34(p34.encoder_workspace_bytes), da34(p34.decoder_workspace_bytes);
            ocelot_stream_encoder_t* e34 = nullptr;
            ocelot_stream_decoder_t* d34 = nullptr;
            CHECK(ocelot_stream_encoder_init(&c34, ea34.ptr, ea34.cap, nullptr, &e34) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_init(&c34, da34.ptr, da34.cap, nullptr, &d34) == OCELOT_OK);

            uint64_t sr = 0x34340000ULL + static_cast<uint64_t>(seed_try) * 0x9E3779B97F4A7C15ULL;
            std::vector<uint32_t> k34(34u);
            for (uint32_t i = 0u; i < 34u; ++i) k34[i] = static_cast<uint32_t>(next_u64(sr) | 1ULL);
            CHECK(ocelot_stream_encoder_ingest_batch(e34, k34.data(), 34u) == OCELOT_OK);

            std::vector<uint8_t> f34(p34.packet0_frame_bytes + 4096u);
            size_t l34 = 0u;
            CHECK(ocelot_stream_encoder_emit_cells(e34, 0u, 16u, f34.data(), f34.size(), &l34) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_ingest_frame(d34, f34.data(), l34) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_poll(d34, UINT32_MAX, 0u, &prog) == OCELOT_OK);
            if (prog.kind != OCELOT_PROGRESS_NEED_INPUT || d34->peeled_set.num_keys != 0u) {
                continue;
            }
            /* Feed remaining 6 cells one by one; find a seed where PAIR3 peels >= 2 keys leaving > 0 residual
             * and hits rx_cell_count == max_cells so pre-rollback terminal D32 solves it without rewinding! */
            uint32_t s34 = 16u;
            while (s34 < c34.max_cells - 1u && prog.kind == OCELOT_PROGRESS_NEED_INPUT) {
                CHECK(ocelot_stream_encoder_emit_cells(e34, s34, 1u, f34.data(), f34.size(), &l34) == OCELOT_OK);
                CHECK(ocelot_stream_decoder_ingest_frame(d34, f34.data(), l34) == OCELOT_OK);
                s34 += 1u;
                CHECK(ocelot_stream_decoder_poll(d34, UINT32_MAX, 0u, &prog) == OCELOT_OK);
            }
            if (prog.kind == OCELOT_PROGRESS_NEED_INPUT &&
                d34->pair_peels_applied > 0u &&
                d34->peeled_set.num_keys >= 2u &&
                d34->peeled_set.num_keys < 34u) {
                const uint32_t pre_peels = d34->pair_peels_applied;
                CHECK(d34->stateful_pinsketch_tried == 0u);
                CHECK(ocelot_stream_encoder_emit_cells(e34, s34, 1u, f34.data(), f34.size(), &l34) == OCELOT_OK);
                CHECK(ocelot_stream_decoder_ingest_frame(d34, f34.data(), l34) == OCELOT_OK);
                CHECK(d34->rx_cell_count == c34.max_cells);
                /* At terminal rx_cell_count == max_cells, poll MUST solve all 34 keys BEFORE destructive rollback! */
                CHECK(ocelot_stream_decoder_poll(d34, UINT32_MAX, 0u, &prog) == OCELOT_OK);
                CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 34u && prog.local_count == 0u);
                CHECK(d34->pair_peels_applied >= pre_peels && d34->last_undo_rx_cells == 0u);
                if (d34->stateful_pinsketch_tried) {
                    verified_terminal_pair3_d32 = true;
                }
            }
        }
        CHECK(verified_terminal_pair3_d32);

        /* R8-P1-1: Zero odd syndromes & zero VTC with nonzero residual cell at terminal PAIR3 boundary
         * MUST NOT recurse infinitely via try_pinsketch_stateful_solve(n_roots == 0)! */
        {
            ocelot_stream_config_t cz = cfg;
            cz.max_keys  = 64u;
            cz.max_cells = 18u;
            cz.max_diff  = 64u;
            cz.session_id[0] = 0xE7u;
            ocelot_stream_plan_t pz{};
            CHECK(ocelot_stream_plan(&cz, 1u, &pz) == OCELOT_OK);
            AlignedBuf eaz(pz.encoder_workspace_bytes), daz(pz.decoder_workspace_bytes);
            ocelot_stream_encoder_t* ez = nullptr;
            ocelot_stream_decoder_t* dz = nullptr;
            CHECK(ocelot_stream_encoder_init(&cz, eaz.ptr, eaz.cap, nullptr, &ez) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_init(&cz, daz.ptr, daz.cap, nullptr, &dz) == OCELOT_OK);
            std::vector<uint8_t> fz(pz.packet0_frame_bytes + 4096u);
            size_t lz = 0u;
            CHECK(ocelot_stream_encoder_emit_cells(ez, 0u, 18u, fz.data(), fz.size(), &lz) == OCELOT_OK);
            CHECK(ocelot_stream_decoder_ingest_frame(dz, fz.data(), lz) == OCELOT_OK);
            /* Synthesize quiescent terminal state with zero syndromes/VTC, pair_peels_applied>0, and 1 nonzero cell */
            dz->pair_peels_applied = 1u;
            dz->first_pair_cell = 0u;
            dz->stateful_pinsketch_tried = false;
            dz->diff_cells[0] ^= 0x01u;
            ocelot_progress_t p_nr{};
            const ocelot_status_t zst = ocelot_stream_decoder_poll(dz, UINT32_MAX, 0u, &p_nr);
            CHECK(zst == OCELOT_EXHAUSTED || zst == OCELOT_CORRUPT || zst == OCELOT_OK);
            CHECK(dz->stateful_pinsketch_tried == 1u);
        }
    }
}

} // namespace

int main() {
    test_duplicate_datagrams_and_cont_tag64();
    test_decoder_layout_and_interleave_anchor();
    test_mt_receiver_guard_and_large_parallel_directional();
    test_peel_gate_128bit_and_newton_pinsketch_parity();
    test_r5_peel_gate_newton_and_mt_boundaries();
    test_r2_pinsketch_invalidation_and_s3_cache();
    std::printf("PASS: test_kit_experiments (1728B layout, interleave32/anchor, <131072 1T-guard + >=131072 MT directional oracle, 128b peel gate, PS24/{0,1} Newton, P1-8/P2-6 & GF48x18b mul)\n");
    return 0;
}
