/*
 * Public C++20 Zero-Exception Header-Only Interface Verification (`include/ocelot/ocelot.hpp`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <ocelot.hpp>
#include <ocelot/ocelot.hpp>

#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <vector>

#if !defined(_WIN32) && (!defined(__EMSCRIPTEN__) || defined(__EMSCRIPTEN_PTHREADS__)) && (!defined(__wasi__) || defined(_REENTRANT))
#include <pthread.h>
#define TEST_CPP20_HAS_PTHREADS 1
#else
#define TEST_CPP20_HAS_PTHREADS 0
#endif

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::exit(1); \
    } \
} while (0)

/* Compile-time verification that rvalue borrowing accessors are deleted (P1-11) */
template <typename T>
concept HasRvalueSpan = requires(T t) { std::move(t).span(); };
template <typename T>
concept HasRvalueBind = requires(T p, ocelot::AlignedBuffer& s) { std::move(p).bind(s); };
template <typename T>
concept HasRvalueDiffView = requires(T d) { std::move(d).diff_view(); };

template <typename T>
concept HasRvalueData = requires(T t) { std::move(t).data(); };
template <typename T>
concept HasRvalueRaw = requires(T t) { std::move(t).raw(); };
static_assert(!HasRvalueSpan<ocelot::AlignedBuffer>, "AlignedBuffer::span()&& must be deleted");
static_assert(!HasRvalueData<ocelot::AlignedBuffer>, "AlignedBuffer::data()&& must be deleted");
static_assert(!HasRvalueBind<ocelot::ThreadPool>, "ThreadPool::bind()&& must be deleted");
static_assert(!HasRvalueDiffView<ocelot::StreamDecoder>, "StreamDecoder::diff_view()&& must be deleted");
static_assert(!HasRvalueDiffView<ocelot::SyncDecoder>, "SyncDecoder::diff_view()&& must be deleted");
static_assert(!HasRvalueRaw<ocelot::StreamEncoder>, "StreamEncoder::raw()&& must be deleted");
static_assert(!HasRvalueRaw<ocelot::StreamDecoder>, "StreamDecoder::raw()&& must be deleted");
static_assert(!HasRvalueRaw<ocelot::SyncEncoder>, "SyncEncoder::raw()&& must be deleted");
static_assert(!HasRvalueRaw<ocelot::SyncDecoder>, "SyncDecoder::raw()&& must be deleted");

#if TEST_CPP20_HAS_PTHREADS
struct SharedPoolJob {
    ocelot::ThreadPool* pool;
    uint8_t             session_seed;
    bool                ok;
};

static void* shared_pool_worker_entry(void* raw) {
    SharedPoolJob* job = static_cast<SharedPoolJob*>(raw);
    job->ok = false;

    uint8_t exporter[32]{};
    for (uint32_t i = 0u; i < 32u; ++i) exporter[i] = static_cast<uint8_t>(job->session_seed ^ i);
    ocelot_sync_config_t cfg{};
    cfg.key_bytes    = 8u;
    cfg.orientation  = OCELOT_ORIENT_MOD4;
    cfg.storage      = OCELOT_STORAGE_NONE;
    cfg.head_moments = 12u;
    cfg.mtu_bytes    = 512u;
    cfg.max_diff     = 64u;
    cfg.exporter_32  = exporter;
    cfg.session_id[0] = job->session_seed;

    auto pl = ocelot::sync_plan(cfg, 4u);
    if (!pl.ok()) return nullptr;
    auto escr = ocelot::AlignedBuffer::allocate(pl.value.encoder_scratch_bytes);
    auto dscr = ocelot::AlignedBuffer::allocate(pl.value.decoder_scratch_bytes);
    if (!escr.ok() || !dscr.ok()) return nullptr;

    const ocelot_exec_t eex = job->pool->bind(escr.value, 4u);
    const ocelot_exec_t dex = job->pool->bind(dscr.value, 4u);
    auto enc_r = ocelot::SyncEncoder::create(cfg, &eex);
    auto dec_r = ocelot::SyncDecoder::create(cfg, &dex);
    if (!enc_r.ok() || !dec_r.ok()) return nullptr;

    std::vector<uint64_t> a_keys(1024u), b_keys(1024u);
    for (uint32_t i = 0u; i < 1024u; ++i) {
        const uint64_t base = (static_cast<uint64_t>(job->session_seed) << 40u) | (static_cast<uint64_t>(i) + 1u);
        a_keys[i] = base;
        b_keys[i] = base;
    }
    a_keys[0] ^= 0x9999ULL;
    a_keys[1] ^= 0x8888ULL;
    b_keys[2] ^= 0x7777ULL;

    for (uint32_t round = 0u; round < 6u; ++round) {
        cfg.session_id[1] = static_cast<uint8_t>(round + 1u);
        if (enc_r.value.reset(cfg, &eex) != OCELOT_OK) return nullptr;
        if (dec_r.value.reset(cfg, &dex) != OCELOT_OK) return nullptr;
        if (enc_r.value.ingest_batch(a_keys.data(), a_keys.size()) != OCELOT_OK) return nullptr;
        if (dec_r.value.ingest_local_batch(b_keys.data(), b_keys.size()) != OCELOT_OK) return nullptr;

        uint8_t frame[512]{};
        ocelot_progress_kind_t kind = OCELOT_PROGRESS_NEED_INPUT;
        while (kind != OCELOT_PROGRESS_VERIFIED) {
            auto fr = enc_r.value.emit_frame(frame);
            if (!fr.ok()) return nullptr;
            if (dec_r.value.ingest_frame(std::span<const uint8_t>(frame, fr.value)) != OCELOT_OK) return nullptr;
            auto pr = dec_r.value.poll();
            if (!pr.ok()) return nullptr;
            kind = pr.value.kind;
        }
        auto dv = dec_r.value.diff_view();
        if (!dv.ok() || dv.value.remote_only.count != 3u || dv.value.local_only.count != 3u) return nullptr;
    }
    job->ok = true;
    return nullptr;
}

struct NestedDispatchCtx {
    ocelot_exec_t          ex_a;
    ocelot_exec_t          ex_b;
    std::atomic<uint32_t>  outer_hits{0u};
    std::atomic<uint32_t>  mid_hits{0u};
    std::atomic<uint32_t>  inner_hits{0u};
};

static void inner_task(void* ctx, uint32_t, uint32_t) {
    static_cast<NestedDispatchCtx*>(ctx)->inner_hits.fetch_add(1u, std::memory_order_relaxed);
}

static void mid_task_to_a(void* ctx, uint32_t, uint32_t) {
    NestedDispatchCtx* n = static_cast<NestedDispatchCtx*>(ctx);
    n->mid_hits.fetch_add(1u, std::memory_order_relaxed);
    /* R2-P0-5: Cross-pool reentrancy (Pool A -> Pool B -> Pool A) MUST run inline without deadlocking */
    n->ex_a.thread_fn(n->ex_a.pool_ctx, n->ex_a.num_threads, &inner_task, n);
}

static void outer_task(void* ctx, uint32_t, uint32_t) {
    NestedDispatchCtx* n = static_cast<NestedDispatchCtx*>(ctx);
    n->outer_hits.fetch_add(1u, std::memory_order_relaxed);
    n->ex_b.thread_fn(n->ex_b.pool_ctx, n->ex_b.num_threads, &mid_task_to_a, n);
}
#endif

static void test_cpp20_wrapper_api() {
    /* 1. AlignedBuffer & ThreadPool move semantics + bind() clamping + serial fallback */
    auto b_res = ocelot::AlignedBuffer::allocate(256u);
    CHECK(b_res.ok() && b_res.value.size() == 256u && b_res.value.data() != nullptr);
    for (uint8_t byte : b_res.value.span()) CHECK(byte == 0u);
    b_res.value.span()[0] = 0x5Au;

    ocelot::AlignedBuffer b_moved(std::move(b_res.value));
    CHECK(b_res.value.data() == nullptr && b_res.value.size() == 0u);
    CHECK(b_moved.size() == 256u && b_moved.span()[0] == 0x5Au);
    ocelot::AlignedBuffer b_assigned;
    b_assigned = std::move(b_moved);
    CHECK(b_moved.data() == nullptr && b_assigned.span()[0] == 0x5Au);

    auto p1 = ocelot::ThreadPool::create(1u);
    CHECK(p1.ok() && p1.value.max_threads() == 1u);
    const ocelot_exec_t clamped_ex = p1.value.bind(b_assigned, 4u);
    CHECK(clamped_ex.num_threads == 1u && clamped_ex.thread_fn == nullptr && clamped_ex.pool_ctx == nullptr);
    CHECK(ocelot::ThreadPool::create(0u).status == OCELOT_INVALID_INPUT);

#if TEST_CPP20_HAS_PTHREADS
    auto p_res = ocelot::ThreadPool::create(4u);
    CHECK(p_res.ok() && p_res.value.max_threads() == 4u);
    ocelot::ThreadPool pool(std::move(p_res.value));
    CHECK(p_res.value.max_threads() == 1u && pool.max_threads() == 4u);
    const uint32_t test_threads = 4u;
#else
    /* Non-pthread WASM / Windows: >1 thread pool fails closed with CAPACITY; 1-thread serial pool works cleanly */
    CHECK(ocelot::ThreadPool::create(4u).status == OCELOT_CAPACITY);
    ocelot::ThreadPool pool(std::move(p1.value));
    CHECK(pool.max_threads() == 1u);
    const uint32_t test_threads = 1u;
#endif

    /* 2. StreamEncoder (init_in_arena lifetime safety + create) & StreamDecoder round-trip */
    {
        uint8_t exporter[32]{};
        for (uint32_t i = 0u; i < 32u; ++i) exporter[i] = static_cast<uint8_t>(0x11u + i);
        ocelot_stream_config_t scfg{};
        scfg.key_bytes   = 8u;
        scfg.max_keys    = 64u;
        scfg.max_cells   = 64u;
        scfg.max_diff    = 16u;
        scfg.exporter_32 = exporter;
        scfg.session_id[0] = 0x42u;

        auto pl = ocelot::stream_plan(scfg, test_threads);
        CHECK(pl.ok());
        auto enc_arena = ocelot::AlignedBuffer::allocate(pl.value.encoder_workspace_bytes);
        auto enc_scr   = ocelot::AlignedBuffer::allocate(pl.value.encoder_scratch_bytes);
        auto dec_scr   = ocelot::AlignedBuffer::allocate(pl.value.decoder_scratch_bytes);
        CHECK(enc_arena.ok() && enc_scr.ok() && dec_scr.ok());

        const ocelot_exec_t enc_ex = pool.bind(enc_scr.value, test_threads);
        const ocelot_exec_t dec_ex = pool.bind(dec_scr.value, test_threads);

        auto enc_r = ocelot::StreamEncoder::init_in_arena(scfg, enc_arena.value.span(), &enc_ex);
        auto dec_r = ocelot::StreamDecoder::create(scfg, &dec_ex);
        CHECK(enc_r.ok() && dec_r.ok());

        ocelot::StreamEncoder enc(std::move(enc_r.value));
        ocelot::StreamDecoder dec(std::move(dec_r.value));
        CHECK(enc_r.value.raw() == nullptr && dec_r.value.raw() == nullptr);

        const uint64_t rk[5] = {10ULL, 20ULL, 30ULL, 40ULL, 50ULL};
        const uint64_t lk[4] = {10ULL, 20ULL, 30ULL, 99ULL};
        CHECK(enc.ingest_batch(rk, 5u) == OCELOT_OK);
        CHECK(dec.ingest_local_batch(lk, 4u) == OCELOT_OK);

        uint8_t frame[1024]{};
        auto emit_r = enc.emit_cells(0u, 16u, frame);
        CHECK(emit_r.ok() && emit_r.value > 0u);
        CHECK(dec.ingest_frame(std::span<const uint8_t>(frame, emit_r.value)) == OCELOT_OK);

        auto poll_r = dec.poll();
        CHECK(poll_r.ok() && poll_r.value.kind == OCELOT_PROGRESS_VERIFIED);
        CHECK(poll_r.value.remote_count == 2u && poll_r.value.local_count == 1u);

        auto dv = dec.diff_view();
        CHECK(dv.ok() && dv.value.remote_only.count == 2u && dv.value.local_only.count == 1u);
        uint64_t out_r[4]{}, out_l[4]{};
        auto ec = dec.extract_diff(out_r, 4u, out_l, 4u);
        CHECK(ec.ok() && ec.value.remote_count == 2u && ec.value.local_count == 1u && out_l[0] == 99ULL);

        /* Verify init_in_arena destructor never dereferences freed arena */
        enc_arena.value.reset();
    }

    /* 3. SyncEncoder (STORAGE_NONE stateless sender with MEMBER_INDEX) -> SyncDecoder (SORTED_VIEW) */
    {
        using Key16 = std::array<uint8_t, 16>;
        std::vector<Key16> rem_vec(18);
        std::vector<Key16> loc_vec(16);
        for (uint32_t i = 0u; i < 12u; ++i) {
            rem_vec[i].fill(0u);
            rem_vec[i][0] = static_cast<uint8_t>(i + 1u);
            loc_vec[i] = rem_vec[i];
        }
        for (uint32_t i = 0u; i < 6u; ++i) {
            rem_vec[12u + i].fill(0u);
            rem_vec[12u + i][0] = static_cast<uint8_t>(100u + i);
        }
        for (uint32_t i = 0u; i < 4u; ++i) {
            loc_vec[12u + i].fill(0u);
            loc_vec[12u + i][0] = static_cast<uint8_t>(200u + i);
        }

        uint8_t exporter[32]{};
        for (uint32_t i = 0u; i < 32u; ++i) exporter[i] = static_cast<uint8_t>(0x90u ^ i);
        ocelot_sync_config_t ecfg{};
        ecfg.key_bytes    = 16u;
        ecfg.orientation  = OCELOT_ORIENT_MEMBER_INDEX;
        ecfg.storage      = OCELOT_STORAGE_NONE;
        ecfg.head_moments = 12u;
        ecfg.mtu_bytes    = 512u;
        ecfg.max_diff     = 64u;
        ecfg.exporter_32  = exporter;
        ecfg.session_id[0] = 0x77u;

        ocelot_sync_config_t dcfg = ecfg;
        dcfg.storage  = OCELOT_STORAGE_SORTED_VIEW;
        dcfg.max_diff = 2048u; /* heterogeneous max_diff */

        auto ep = ocelot::sync_plan(ecfg, test_threads);
        auto dp = ocelot::sync_plan(dcfg, test_threads);
        CHECK(ep.ok() && dp.ok());
        auto escr = ocelot::AlignedBuffer::allocate(ep.value.encoder_scratch_bytes);
        auto dscr = ocelot::AlignedBuffer::allocate(dp.value.decoder_scratch_bytes);
        CHECK(escr.ok() && dscr.ok());

        const ocelot_exec_t eex = pool.bind(escr.value, test_threads);
        const ocelot_exec_t dex = pool.bind(dscr.value, test_threads);

        /* Declared AFTER loc_vec so dec_r is destroyed BEFORE borrowed loc_vec */
        auto enc_r = ocelot::SyncEncoder::create(ecfg, &eex);
        auto dec_r = ocelot::SyncDecoder::create(dcfg, &dex);
        CHECK(enc_r.ok() && dec_r.ok());

        /* Mismatched element width span (sizeof == 8 != key_bytes == 16) MUST fail closed */
        const std::array<uint64_t, 2> wrong_width = {1ULL, 2ULL};
        CHECK(dec_r.value.set_sorted_local(std::span<const uint64_t>(wrong_width)) == OCELOT_INVALID_SIZE);

        /* Borrowed span of fixed-width Key16 elements succeeds */
        CHECK(enc_r.value.ingest_batch(rem_vec.data(), rem_vec.size()) == OCELOT_OK);
        CHECK(dec_r.value.set_sorted_local(std::span<const Key16>(loc_vec)) == OCELOT_OK);

        uint8_t frame[512]{};
        ocelot_progress_kind_t kind = OCELOT_PROGRESS_NEED_INPUT;
        while (kind != OCELOT_PROGRESS_VERIFIED) {
            auto fr = enc_r.value.emit_frame(frame);
            CHECK(fr.ok());
            CHECK(dec_r.value.ingest_frame(std::span<const uint8_t>(frame, fr.value)) == OCELOT_OK);
            auto pr = dec_r.value.poll();
            CHECK(pr.ok());
            kind = pr.value.kind;
        }
        auto dv = dec_r.value.diff_view();
        CHECK(dv.ok() && dv.value.remote_only.count == 6u && dv.value.local_only.count == 4u);
        CHECK(dv.value.remote_only.key(0)[0] == 100u && dv.value.local_only.key(0)[0] == 200u);
    }

#if TEST_CPP20_HAS_PTHREADS
    /* 4. P0-7: Concurrent 2-handle shared-pool dispatch + nested reentrant dispatch */
    {
        SharedPoolJob j1{&pool, 0x31u, false};
        SharedPoolJob j2{&pool, 0x52u, false};
        pthread_t t1{}, t2{};
        CHECK(::pthread_create(&t1, nullptr, &shared_pool_worker_entry, &j1) == 0);
        CHECK(::pthread_create(&t2, nullptr, &shared_pool_worker_entry, &j2) == 0);
        CHECK(::pthread_join(t1, nullptr) == 0);
        CHECK(::pthread_join(t2, nullptr) == 0);
        CHECK(j1.ok && j2.ok);

        auto pool_b_r = ocelot::ThreadPool::create(4u);
        CHECK(pool_b_r.ok());
        NestedDispatchCtx nctx{};
        nctx.ex_a = pool.bind(b_assigned, 4u);
        nctx.ex_b = pool_b_r.value.bind(b_assigned, 4u);
        CHECK(nctx.ex_a.thread_fn != nullptr && nctx.ex_b.thread_fn != nullptr);
        nctx.ex_a.thread_fn(nctx.ex_a.pool_ctx, nctx.ex_a.num_threads, &outer_task, &nctx);
        CHECK(nctx.outer_hits.load() == 4u && nctx.mid_hits.load() == 16u && nctx.inner_hits.load() == 64u);
    }
#endif
}


struct Cpp20PageStore {
    const uint8_t* pages{nullptr};
    const uint32_t* nos{nullptr};
    size_t count{0};
    size_t pb{4096};
};

static ocelot_status_t cpp20_page_lookup(void* ctx, uint32_t pno, const void** out) noexcept {
    const auto* st = static_cast<const Cpp20PageStore*>(ctx);
    for (size_t i = 0u; i < st->count; ++i) {
        if (st->nos[i] == pno) {
            *out = st->pages + i * st->pb;
            return OCELOT_OK;
        }
    }
    *out = nullptr;
    return OCELOT_MISSING_KEY;
}

static void test_cpp20_kv_and_page_api() {
    uint8_t exporter[32]{};
    for (uint32_t i = 0u; i < 32u; ++i) exporter[i] = static_cast<uint8_t>(0xA5u ^ i);

    /* 5. KvEncoder / KvDecoder RAII + move semantics (INSERT + MUTATE + OVERSIZE) */
    {
        ocelot_kv_config_t kcfg{};
        kcfg.key_bytes        = 8u;
        kcfg.mode             = OCELOT_KV_MODE_MAP;
        kcfg.value_kind       = OCELOT_KV_VALUE_VARLEN;
        kcfg.value_slot_bytes = 64u;
        kcfg.max_records      = 64u;
        kcfg.max_diff         = 16u;
        kcfg.exporter_32      = exporter;
        kcfg.session_id[0]    = 0x42u;

        auto kp = ocelot::v2::kv_plan(kcfg, 1u);
        CHECK(kp.ok() && kp.value.resolved_value_slot_bytes == 64u);

        auto kenc_r = ocelot::KvEncoder::create(kcfg);
        auto kdec_r = ocelot::KvDecoder::create(kcfg);
        CHECK(kenc_r.ok() && kdec_r.ok());

        ocelot::KvEncoder kenc = std::move(kenc_r.value);
        ocelot::KvDecoder kdec = std::move(kdec_r.value);
        CHECK(kenc_r.value.raw() == nullptr && kdec_r.value.raw() == nullptr);

        const uint64_t keys_a[3] = {10ULL, 20ULL, 30ULL};
        uint8_t val_big[128]{};
        for (size_t i = 0u; i < 128u; ++i) val_big[i] = static_cast<uint8_t>(i + 1u);
        const char* v10_a = "same_v10";
        const char* v20_a = "mutated_v20_remote";
        const char* v20_b = "old_v20_local";

        CHECK(kenc.upsert(&keys_a[0], v10_a, 8u, 1) == OCELOT_OK);
        CHECK(kenc.upsert(&keys_a[1], v20_a, 18u, 1) == OCELOT_OK);
        CHECK(kenc.upsert(&keys_a[2], val_big, 128u, 1) == OCELOT_OK);

        const uint64_t keys_b[2] = {10ULL, 20ULL};
        uint8_t blob_b[32]{};
        std::memcpy(blob_b, v10_a, 8u);
        std::memcpy(blob_b + 8u, v20_b, 13u);
        const uint32_t offs_b[2] = {0u, 8u};
        const uint32_t lens_b[2] = {8u, 13u};
        ocelot_kv_batch_t b_batch{};
        b_batch.keys          = keys_b;
        b_batch.values        = blob_b;
        b_batch.value_offsets = offs_b;
        b_batch.value_lengths = lens_b;
        b_batch.count         = 2u;
        CHECK(kdec.ingest_local_batch(b_batch) == OCELOT_OK);

        std::vector<uint8_t> frame(kp.value.anchor_frame_bytes + 32u * kp.value.wire_cell_bytes);
        auto em = kenc.emit_cells(0u, 32u, frame);
        CHECK(em.ok() && em.value > 0u);
        CHECK(kdec.ingest_frame(std::span<const uint8_t>(frame.data(), em.value)) == OCELOT_OK);
        auto pr = kdec.poll();
        CHECK(pr.ok() && pr.value.kind == OCELOT_PROGRESS_VERIFIED);

        auto dv = kdec.diff_view();
        CHECK(dv.ok() && dv.value.entries.size() == 2u);
        bool saw_mut = false, saw_over = false;
        for (const auto& e : dv.value.entries) {
            uint64_t k = 0;
            std::memcpy(&k, dv.value.key_of(e).data(), 8u);
            if (k == 20ULL) {
                auto iv = dv.value.inline_value_of(e);
                CHECK(e.op == OCELOT_KV_OP_MUTATE && iv.size() == 18u &&
                      std::memcmp(iv.data(), v20_a, 18u) == 0);
                saw_mut = true;
            } else if (k == 30ULL) {
                CHECK(e.op == OCELOT_KV_OP_INSERT_OVERSIZE && e.value_bytes == 128u &&
                      dv.value.inline_value_of(e).empty());
                saw_over = true;
            }
        }
        CHECK(saw_mut && saw_over);
    }

    /* 6. PageSync RAII + move semantics (4 KiB PATCH_1RTT heal + delete) */
    {
        ocelot_page_config_t pcfg{};
        pcfg.page_bytes        = 4096u;
        pcfg.mode              = OCELOT_PAGE_MODE_PATCH_1RTT;
        pcfg.subpage_correct_t = 1u;
        pcfg.max_pages         = 16u;
        pcfg.max_dirty_pages   = 8u;
        pcfg.exporter_32       = exporter;
        pcfg.session_id[0]     = 0x99u;

        auto pp = ocelot::page_plan(pcfg, 1u);
        CHECK(pp.ok() && pp.value.resolved_page_bytes == 4096u);

        auto pri_r = ocelot::PageSync::create(pcfg);
        auto rep_r = ocelot::PageSync::create(pcfg);
        CHECK(pri_r.ok() && rep_r.ok());
        ocelot::PageSync pri = std::move(pri_r.value);
        ocelot::PageSync rep = std::move(rep_r.value);

        std::vector<uint8_t> pages_a(2u * 4096u, 0x11u);
        std::vector<uint8_t> pages_b(2u * 4096u, 0x11u);
        /* Mutate 2 cachelines on page 1 in Primary A; page 2 only on A, page 3 only on B */
        pages_a[128] ^= 0x5Au;
        pages_a[1024] ^= 0xC3u;
        for (size_t i = 0u; i < 4096u; ++i) {
            pages_a[4096u + i] = static_cast<uint8_t>(i & 0xFFu);
            pages_b[4096u + i] = static_cast<uint8_t>((i * 7u) & 0xFFu);
        }
        const uint32_t nos_a[2] = {1u, 2u};
        const uint32_t nos_b[2] = {1u, 3u};
        CHECK(pri.ingest_pages(nos_a, pages_a.data(), 4096u, 2u) == OCELOT_OK);
        CHECK(rep.ingest_pages(nos_b, pages_b.data(), 4096u, 2u) == OCELOT_OK);

        std::vector<uint8_t> sketch(pp.value.anchor_sketch_bytes + 32u * pp.value.sketch_cell_bytes);
        auto sk_w = rep.emit_sketch(0u, 32u, sketch);
        CHECK(sk_w.ok() && sk_w.value > 0u);

        Cpp20PageStore st_a{pages_a.data(), nos_a, 2u, 4096u};
        Cpp20PageStore st_b{pages_b.data(), nos_b, 2u, 4096u};
        std::vector<uint8_t> patch(pp.value.max_patch_bytes);
        auto pw = pri.build_patch(
            std::span<const uint8_t>(sketch.data(), sk_w.value),
            &cpp20_page_lookup, &st_a, patch);
        CHECK(pw.ok() && pw.value > 0u && pw.value < 2u * 4096u);

        auto ar = rep.apply(
            std::span<const uint8_t>(patch.data(), pw.value),
            &cpp20_page_lookup, &st_b);
        CHECK(ar.ok() && ar.value.healed_count == 2u && ar.value.deleted_count == 1u);
        for (const auto& act : ar.value.actions) {
            if (act.page_no == 1u) {
                auto hp = ar.value.healed_page_of(act);
                CHECK(hp.size() == 4096u && std::memcmp(hp.data(), pages_a.data(), 4096u) == 0);
            } else if (act.page_no == 2u) {
                auto hp = ar.value.healed_page_of(act);
                CHECK(hp.size() == 4096u && std::memcmp(hp.data(), pages_a.data() + 4096u, 4096u) == 0);
            } else if (act.page_no == 3u) {
                CHECK(act.op == OCELOT_PAGE_OP_DELETE);
            }
        }
    }

    /* 7. Round-5 C++20 additions: stream_auto_max_cells, max_cells==0, StreamEncoder::commitment,
     *    KvEncoder::commitment, and multi-frame PageSync::build_patch overloads */
    {
        CHECK(ocelot::stream_auto_max_cells(16u, OCELOT_SCHED_AUTO) == 86u);
        CHECK(ocelot::stream_auto_max_cells(16u, OCELOT_SCHED_BETA_120) == 156u);

        ocelot_stream_config_t scfg{};
        scfg.key_bytes     = 8u;
        scfg.max_keys      = 32u;
        scfg.max_cells     = 0u; /* auto-sized */
        scfg.max_diff      = 16u;
        scfg.exporter_32   = exporter;
        scfg.session_id[0] = 0xB1u;

        auto senc_r = ocelot::StreamEncoder::create(scfg);
        CHECK(senc_r.ok());
        const uint64_t rk[3] = {1ULL, 2ULL, 3ULL};
        const uint64_t lk[2] = {1ULL, 9ULL};
        CHECK(senc_r.value.ingest_batch(rk, 3u) == OCELOT_OK);
        auto scmt = senc_r.value.commitment();
        CHECK(scmt.ok());

        ocelot_stream_config_t sdcfg = scfg;
        sdcfg.remote_commitment_32 = scmt.value.data();
        auto sdec_r = ocelot::StreamDecoder::create(sdcfg);
        CHECK(sdec_r.ok());
        CHECK(sdec_r.value.ingest_local_batch(lk, 2u) == OCELOT_OK);

        uint8_t sframe[1024]{};
        auto sem = senc_r.value.emit_cells(0u, 16u, sframe);
        CHECK(sem.ok());
        CHECK(sdec_r.value.ingest_frame(std::span<const uint8_t>(sframe, sem.value)) == OCELOT_OK);
        auto spr = sdec_r.value.poll();
        CHECK(spr.ok() && spr.value.kind == OCELOT_PROGRESS_VERIFIED &&
              spr.value.remote_count == 2u && spr.value.local_count == 1u);

        /* KvEncoder::commitment() + PUBLIC_SESSION fail-closed check */
        ocelot_kv_config_t kcfg{};
        kcfg.key_bytes        = 8u;
        kcfg.mode             = OCELOT_KV_MODE_MAP;
        kcfg.value_kind       = OCELOT_KV_VALUE_FIXED;
        kcfg.value_slot_bytes = 16u;
        kcfg.max_records      = 32u;
        kcfg.max_diff         = 16u;
        kcfg.session_id[0]    = 0xB2u;
        CHECK(ocelot::v2::kv_plan(kcfg, 1u).status == OCELOT_INVALID_INPUT);
        kcfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;

        auto kenc_r = ocelot::KvEncoder::create(kcfg);
        CHECK(kenc_r.ok());
        const uint8_t kv16[16] = {0x11, 0x22, 0x33};
        CHECK(kenc_r.value.upsert(&rk[0], kv16, 16u, 1) == OCELOT_OK);
        auto kcmt = kenc_r.value.commitment();
        CHECK(kcmt.ok());

        ocelot_kv_config_t kdcfg = kcfg;
        kdcfg.remote_commitment_32 = kcmt.value.data();
        auto kdec_r = ocelot::KvDecoder::create(kdcfg);
        CHECK(kdec_r.ok());
        auto kp = ocelot::v2::kv_plan(kcfg, 1u);
        CHECK(kp.ok());
        std::vector<uint8_t> kframe(kp.value.anchor_frame_bytes + 16u * kp.value.wire_cell_bytes);
        auto kem = kenc_r.value.emit_cells(0u, 16u, kframe);
        CHECK(kem.ok());
        CHECK(kdec_r.value.ingest_frame(std::span<const uint8_t>(kframe.data(), kem.value)) == OCELOT_OK);
        auto kpr = kdec_r.value.poll();
        CHECK(kpr.ok() && kpr.value.kind == OCELOT_PROGRESS_VERIFIED && kpr.value.remote_count == 1u);

        /* Multi-frame PageSync::build_patch overloads (both concat+lengths and span-of-spans, out-of-order!) */
        ocelot_page_config_t pcfg{};
        pcfg.page_bytes        = 4096u;
        pcfg.mode              = OCELOT_PAGE_MODE_PATCH_1RTT;
        pcfg.subpage_correct_t = 1u;
        pcfg.max_pages         = 16u;
        pcfg.max_dirty_pages   = 8u;
        pcfg.max_cells         = 32u;
        pcfg.session_id[0]     = 0xB3u;
        CHECK(ocelot::page_plan(pcfg, 1u).status == OCELOT_INVALID_INPUT);
        pcfg.flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION;

        auto pp = ocelot::page_plan(pcfg, 1u);
        CHECK(pp.ok());
        auto pri = ocelot::PageSync::create(pcfg);
        auto rep = ocelot::PageSync::create(pcfg);
        CHECK(pri.ok() && rep.ok());

        std::vector<uint8_t> pages_a(4096u, 0x33u), pages_b(4096u, 0x33u);
        pages_a[64] ^= 0xFFu;
        const uint32_t pno1 = 1u;
        CHECK(pri.value.ingest_pages(&pno1, pages_a.data(), 4096u, 1u) == OCELOT_OK);
        CHECK(rep.value.ingest_pages(&pno1, pages_b.data(), 4096u, 1u) == OCELOT_OK);

        std::vector<uint8_t> f0(pp.value.anchor_sketch_bytes);
        std::vector<uint8_t> f1(20u + 16u * pp.value.sketch_cell_bytes);
        auto w0 = rep.value.emit_sketch(0u, 16u, f0);
        auto w1 = rep.value.emit_sketch(16u, 16u, f1);
        CHECK(w0.ok() && w1.ok());

        /* Out-of-order: continuation [16, 32) first, then anchor [0, 16)! */
        std::vector<uint8_t> concat;
        concat.insert(concat.end(), f1.begin(), f1.begin() + static_cast<ptrdiff_t>(w1.value));
        concat.insert(concat.end(), f0.begin(), f0.begin() + static_cast<ptrdiff_t>(w0.value));
        const size_t lens[2] = {w1.value, w0.value};

        Cpp20PageStore st_a{pages_a.data(), &pno1, 1u, 4096u};
        Cpp20PageStore st_b{pages_b.data(), &pno1, 1u, 4096u};
        std::vector<uint8_t> patch1(pp.value.max_patch_bytes), patch2(pp.value.max_patch_bytes);

        auto pw1 = pri.value.build_patch(
            std::span<const uint8_t>(concat),
            std::span<const size_t>(lens, 2u),
            &cpp20_page_lookup, &st_a, patch1);
        CHECK(pw1.ok() && pw1.value > 0u);

        const std::span<const uint8_t> spans[2] = {
            std::span<const uint8_t>(f1.data(), w1.value),
            std::span<const uint8_t>(f0.data(), w0.value)
        };
        auto pw2 = pri.value.build_patch(
            std::span<const std::span<const uint8_t>>(spans, 2u),
            &cpp20_page_lookup, &st_a, patch2);
        CHECK(pw2.ok() && pw2.value == pw1.value);
        CHECK(std::memcmp(patch1.data(), patch2.data(), pw1.value) == 0);

        auto ar = rep.value.apply(
            std::span<const uint8_t>(patch2.data(), pw2.value),
            &cpp20_page_lookup, &st_b);
        CHECK(ar.ok() && ar.value.healed_count == 1u);
        auto hp = ar.value.healed_page_of(ar.value.actions[0]);
        CHECK(hp.size() == 4096u && std::memcmp(hp.data(), pages_a.data(), 4096u) == 0);
    }
}

static void test_cpp20_round6_adversarial_regressions() {
    /* 1. Safe OOB bounds-checking on noexcept C++20 view helpers (`KeysView`, `KvDiffView`, `PageResultView`) */
    const uint8_t buf16[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    ocelot::KeysView kv{std::span<const uint8_t>(buf16, 16u), 2u, 8u};
    CHECK(kv.key(0u).size() == 8u);
    CHECK(kv.key(1u).size() == 8u);
    CHECK(kv.key(2u).empty());
    CHECK(kv.key(SIZE_MAX).empty());
    ocelot::KeysView kv_zero{std::span<const uint8_t>(buf16, 16u), 2u, 0u};
    CHECK(kv_zero.key(0u).empty());

    ocelot::KvDiffView dv{
        {}, std::span<const uint8_t>(buf16, 16u), 8u, std::span<const uint8_t>(buf16, 16u)
    };
    ocelot_kv_diff_entry_t bad_e{};
    bad_e.op = OCELOT_KV_OP_INSERT;
    bad_e.key_offset = 12u;
    bad_e.value_offset = 10u;
    bad_e.value_bytes = 8u;
    CHECK(dv.key_of(bad_e).empty());
    CHECK(dv.inline_value_of(bad_e).empty());
    bad_e.key_offset = UINT32_MAX;
    bad_e.value_offset = UINT32_MAX;
    CHECK(dv.key_of(bad_e).empty());
    CHECK(dv.inline_value_of(bad_e).empty());

    ocelot::PageResultView pv{};
    pv.healed_pages = std::span<const uint8_t>(buf16, 16u);
    pv.page_bytes = 4096u;
    ocelot_page_action_t bad_a{};
    bad_a.op = OCELOT_PAGE_OP_HEALED;
    bad_a.healed_offset = 0u;
    CHECK(pv.healed_page_of(bad_a).empty());

    /* 2. Empty `std::span` consistency on `PageSync::build_patch` (default empty vs sliced empty -> `OCELOT_INVALID_SIZE`) */
    ocelot_page_config_t pcfg{};
    pcfg.page_bytes = 4096u;
    pcfg.mode = OCELOT_PAGE_MODE_PATCH_1RTT;
    pcfg.subpage_correct_t = 1u;
    pcfg.flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION;
    pcfg.max_pages = 4u;
    pcfg.max_dirty_pages = 4u;
    pcfg.session_id[0] = 0xC6u;
    auto ps = ocelot::PageSync::create(pcfg);
    CHECK(ps.ok());
    uint8_t patch_out[128] = {};
    uint32_t dummy_pno = 1u;
    uint8_t dummy_pg[4096] = {};
    Cpp20PageStore st{dummy_pg, &dummy_pno, 1u, 4096u};
    auto r_def = ps.value.build_patch(std::span<const uint8_t>{}, &cpp20_page_lookup, &st, patch_out);
    auto r_slc = ps.value.build_patch(std::span<const uint8_t>(buf16, 16u).subspan(0u, 0u), &cpp20_page_lookup, &st, patch_out);
    CHECK(r_def.status == OCELOT_INVALID_SIZE && r_slc.status == OCELOT_INVALID_SIZE);

    /* 3. `ocelot_stream_encoder_reset` & `ocelot_stream_decoder_reset` reject `exporter_32` / `remote_commitment_32` aliasing arena */
    ocelot_stream_config_t scfg{};
    scfg.key_bytes = 8u;
    scfg.flags = 0u;
    scfg.max_diff = 8u;
    scfg.max_cells = 32u;
    scfg.session_id[0] = 0xD6u;
    ocelot_stream_plan_t splan{};
    CHECK(ocelot_stream_plan(&scfg, 1u, &splan) == OCELOT_OK);

    void* e_raw = std::malloc(splan.encoder_workspace_bytes + 128u);
    void* d_raw = std::malloc(splan.decoder_workspace_bytes + 128u);
    CHECK(e_raw != nullptr && d_raw != nullptr);
    auto* e_ws = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(e_raw) + 63u) & ~uintptr_t(63u));
    auto* d_ws = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(d_raw) + 63u) & ~uintptr_t(63u));

    ocelot_stream_encoder_t* senc = nullptr;
    ocelot_stream_decoder_t* sdec = nullptr;
    CHECK(ocelot_stream_encoder_init(&scfg, e_ws, splan.encoder_workspace_bytes, nullptr, &senc) == OCELOT_OK);
    CHECK(ocelot_stream_decoder_init(&scfg, d_ws, splan.decoder_workspace_bytes, nullptr, &sdec) == OCELOT_OK);

    ocelot_stream_config_t bad_ecfg = scfg;
    bad_ecfg.exporter_32 = e_ws + 64u;
    CHECK(ocelot_stream_encoder_reset(senc, &bad_ecfg, nullptr, 0u) == OCELOT_INVALID_INPUT);
    bad_ecfg = scfg;
    bad_ecfg.remote_commitment_32 = e_ws + 64u;
    CHECK(ocelot_stream_encoder_reset(senc, &bad_ecfg, nullptr, 0u) == OCELOT_INVALID_INPUT);

    ocelot_stream_config_t bad_dcfg = scfg;
    bad_dcfg.exporter_32 = d_ws + 64u;
    CHECK(ocelot_stream_decoder_reset(sdec, &bad_dcfg, nullptr, 0u) == OCELOT_INVALID_INPUT);
    bad_dcfg = scfg;
    bad_dcfg.remote_commitment_32 = d_ws + 64u;
    CHECK(ocelot_stream_decoder_reset(sdec, &bad_dcfg, nullptr, 0u) == OCELOT_INVALID_INPUT);

    std::free(e_raw);
    std::free(d_raw);
}

int main() {
    test_cpp20_wrapper_api();
    test_cpp20_kv_and_page_api();
    test_cpp20_round6_adversarial_regressions();
    std::puts("PASS: test_cpp20_api (zero-exception C++20 ocelot.hpp RAII, move semantics, ThreadPool concurrency/reentrancy & set_sorted_local)");
    return 0;
}
