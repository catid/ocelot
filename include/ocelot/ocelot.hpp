/*
 * Ocelot (OCELOT_2.0) — Header-Only Zero-Exception C++20 Interface
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Compiles cleanly with `-std=c++20 -fno-exceptions -fno-rtti -Wall -Wextra -Wpedantic -Werror`
 * and preserves identical ABI/ODR layouts whether exceptions are enabled or disabled.
 */

#ifndef OCELOT_HPP
#define OCELOT_HPP

#include "../ocelot.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>
#include <ranges>
#include <span>
#include <type_traits>
#include <utility>

#if defined(_WIN32)
#  include <malloc.h>
#  define OCELOT_HPP_HAS_PTHREADS 0
#elif (!defined(__wasm__) && !defined(__wasm32__) && !defined(__wasm64__) && !defined(__wasi__) && !defined(__EMSCRIPTEN__)) || \
      defined(__EMSCRIPTEN_PTHREADS__) || (defined(__wasi__) && defined(_REENTRANT))
#  include <pthread.h>
#  define OCELOT_HPP_HAS_PTHREADS 1
#else
#  define OCELOT_HPP_HAS_PTHREADS 0
#endif

namespace ocelot {
inline namespace v1 {

template <typename T>
struct Result {
    T               value{};
    ocelot_status_t status{OCELOT_INVALID_INPUT};

    constexpr explicit operator bool() const noexcept { return status == OCELOT_OK; }
    constexpr bool ok() const noexcept { return status == OCELOT_OK; }
};

struct DiffCounts {
    size_t remote_count{0};
    size_t local_count{0};
};

struct KeysView {
    std::span<const uint8_t> bytes{};
    size_t                   count{0};
    uint32_t                 key_bytes{0};

    constexpr std::span<const uint8_t> key(size_t idx) const noexcept {
        const size_t kb = static_cast<size_t>(key_bytes);
        if (kb == 0u || idx >= count || idx > bytes.size() / kb || kb > bytes.size() - idx * kb) {
            return {};
        }
        return bytes.subspan(idx * kb, kb);
    }
};

struct DiffView {
    KeysView remote_only{};
    KeysView local_only{};
};

constexpr uint32_t stream_auto_max_cells(
    uint32_t max_diff,
    ocelot_schedule_t schedule = OCELOT_SCHED_AUTO) noexcept
{
    return OCELOT_STREAM_AUTO_MAX_CELLS(max_diff, schedule);
}

inline Result<ocelot_stream_plan_t> stream_plan(
    const ocelot_stream_config_t& cfg,
    uint32_t max_threads = 1u) noexcept
{
    ocelot_stream_plan_t pl{};
    const ocelot_status_t st = ocelot_stream_plan(&cfg, max_threads, &pl);
    return {pl, st};
}

inline Result<ocelot_sync_plan_t> sync_plan(
    const ocelot_sync_config_t& cfg,
    uint32_t max_threads = 1u) noexcept
{
    ocelot_sync_plan_t pl{};
    const ocelot_status_t st = ocelot_sync_plan(&cfg, max_threads, &pl);
    return {pl, st};
}

inline Result<ocelot_kv_plan_t> kv_plan(
    const ocelot_kv_config_t& cfg,
    uint32_t max_threads = 1u) noexcept
{
    ocelot_kv_plan_t pl{};
    const ocelot_status_t st = ocelot_kv_plan(&cfg, max_threads, &pl);
    return {pl, st};
}

inline Result<ocelot_page_plan_t> page_plan(
    const ocelot_page_config_t& cfg,
    uint32_t max_threads = 1u) noexcept
{
    ocelot_page_plan_t pl{};
    const ocelot_status_t st = ocelot_page_plan(&cfg, max_threads, &pl);
    return {pl, st};
}

namespace detail {

inline void* sys_aligned_alloc(void* /*ctx*/, size_t size, size_t align) noexcept {
    if (align < OCELOT_WORKSPACE_ALIGNMENT) align = OCELOT_WORKSPACE_ALIGNMENT;
    if ((align & (align - 1u)) != 0u) return nullptr;
    const size_t alloc_sz = (size == 0u) ? align : size;
    if (alloc_sz > SIZE_MAX - align) return nullptr;
#if defined(_WIN32)
    void* p = _aligned_malloc(alloc_sz, align);
    if (p) std::memset(p, 0, alloc_sz);
    return p;
#else
    void* p = nullptr;
    if (::posix_memalign(&p, align, alloc_sz) != 0 || !p) return nullptr;
    std::memset(p, 0, alloc_sz);
    return p;
#endif
}

inline void sys_aligned_free(void* /*ctx*/, void* ptr) noexcept {
    if (!ptr) return;
#if defined(_WIN32)
    _aligned_free(ptr);
#else
    std::free(ptr);
#endif
}

} // namespace detail

inline ocelot_allocator_t system_allocator() noexcept {
    ocelot_allocator_t a{};
    a.alloc = &detail::sys_aligned_alloc;
    a.free  = &detail::sys_aligned_free;
    a.ctx   = nullptr;
    return a;
}

/* Pure 16-byte 64 B-aligned RAII buffer (zero-initialized on allocation/growth). */
class AlignedBuffer {
public:
    constexpr AlignedBuffer() noexcept = default;

    ~AlignedBuffer() noexcept { reset(); }

    AlignedBuffer(const AlignedBuffer&) = delete;
    AlignedBuffer& operator=(const AlignedBuffer&) = delete;

    AlignedBuffer(AlignedBuffer&& other) noexcept
        : ptr_(std::exchange(other.ptr_, nullptr)),
          size_(std::exchange(other.size_, 0u)) {}

    AlignedBuffer& operator=(AlignedBuffer&& other) noexcept {
        if (this != &other) {
            reset();
            ptr_  = std::exchange(other.ptr_, nullptr);
            size_ = std::exchange(other.size_, 0u);
        }
        return *this;
    }

    static Result<AlignedBuffer> allocate(size_t bytes) noexcept {
        if (bytes == 0u) return {AlignedBuffer{}, OCELOT_OK};
        void* p = detail::sys_aligned_alloc(nullptr, bytes, OCELOT_WORKSPACE_ALIGNMENT);
        if (!p) return {AlignedBuffer{}, OCELOT_CAPACITY};
        return {AlignedBuffer(static_cast<uint8_t*>(p), bytes), OCELOT_OK};
    }

    void reset() noexcept {
        if (ptr_) {
            detail::sys_aligned_free(nullptr, ptr_);
            ptr_  = nullptr;
            size_ = 0u;
        }
    }

    uint8_t*       data() & noexcept { return ptr_; }
    const uint8_t* data() const & noexcept { return ptr_; }
    uint8_t*       data() && = delete;
    const uint8_t* data() const && = delete;
    size_t         size() const noexcept { return size_; }
    bool           empty() const noexcept { return size_ == 0u; }

    std::span<uint8_t>       span() & noexcept { return {ptr_, size_}; }
    std::span<const uint8_t> span() const & noexcept { return {ptr_, size_}; }
    std::span<uint8_t>       span() && = delete;
    std::span<const uint8_t> span() const && = delete;

private:
    constexpr AlignedBuffer(uint8_t* p, size_t n) noexcept : ptr_(p), size_(n) {}

    uint8_t* ptr_{nullptr};
    size_t   size_{0u};
};
static_assert(sizeof(AlignedBuffer) == 2u * sizeof(void*), "AlignedBuffer must remain 2 words");

/* Zero-exception synchronous worker pool (`OCELOT_CAPACITY` on partial OS thread spawn failure). */
class ThreadPool {
public:
    constexpr ThreadPool() noexcept = default;
    ~ThreadPool() noexcept { reset(); }

    ThreadPool(const ThreadPool&) = delete;
    ThreadPool& operator=(const ThreadPool&) = delete;

    ThreadPool(ThreadPool&& other) noexcept
        : state_(std::exchange(other.state_, nullptr)) {}

    ThreadPool& operator=(ThreadPool&& other) noexcept {
        if (this != &other) {
            reset();
            state_ = std::exchange(other.state_, nullptr);
        }
        return *this;
    }

    static Result<ThreadPool> create(uint32_t num_threads) noexcept {
        if (num_threads == 0u || num_threads > OCELOT_SYNC_MAX_THREADS) {
            return {ThreadPool{}, OCELOT_INVALID_INPUT};
        }
        if (num_threads == 1u) {
            return {ThreadPool{}, OCELOT_OK};
        }
#if OCELOT_HPP_HAS_PTHREADS
        State* st = static_cast<State*>(detail::sys_aligned_alloc(nullptr, sizeof(State), 64u));
        if (!st) return {ThreadPool{}, OCELOT_CAPACITY};
        new (st) State();
        st->num_threads = num_threads;

        pthread_mutexattr_t sattr{};
        if (::pthread_mutexattr_init(&sattr) != 0) {
            detail::sys_aligned_free(nullptr, st);
            return {ThreadPool{}, OCELOT_CAPACITY};
        }
        const bool sattr_ok = (::pthread_mutexattr_settype(&sattr, PTHREAD_MUTEX_RECURSIVE) == 0);
        const bool smu_ok   = sattr_ok && (::pthread_mutex_init(&st->submit_mu, &sattr) == 0);
        ::pthread_mutexattr_destroy(&sattr);
        if (!smu_ok) {
            detail::sys_aligned_free(nullptr, st);
            return {ThreadPool{}, OCELOT_CAPACITY};
        }
        if (::pthread_mutex_init(&st->mu, nullptr) != 0) {
            ::pthread_mutex_destroy(&st->submit_mu);
            detail::sys_aligned_free(nullptr, st);
            return {ThreadPool{}, OCELOT_CAPACITY};
        }
        if (::pthread_cond_init(&st->cv_done, nullptr) != 0) {
            ::pthread_mutex_destroy(&st->mu);
            ::pthread_mutex_destroy(&st->submit_mu);
            detail::sys_aligned_free(nullptr, st);
            return {ThreadPool{}, OCELOT_CAPACITY};
        }
        uint32_t cv_inited = 0u;
        for (; cv_inited < num_threads - 1u; ++cv_inited) {
            if (::pthread_cond_init(&st->cv_worker[cv_inited], nullptr) != 0) break;
        }
        if (cv_inited < num_threads - 1u) {
            for (uint32_t j = 0u; j < cv_inited; ++j) ::pthread_cond_destroy(&st->cv_worker[j]);
            ::pthread_cond_destroy(&st->cv_done);
            ::pthread_mutex_destroy(&st->mu);
            ::pthread_mutex_destroy(&st->submit_mu);
            detail::sys_aligned_free(nullptr, st);
            return {ThreadPool{}, OCELOT_CAPACITY};
        }

        uint32_t spawned = 0u;
        for (; spawned < num_threads - 1u; ++spawned) {
            st->args[spawned] = {st, spawned + 1u};
            if (::pthread_create(&st->threads[spawned], nullptr, &State::worker_main, &st->args[spawned]) != 0) {
                break;
            }
        }
        if (spawned < num_threads - 1u) {
            ::pthread_mutex_lock(&st->mu);
            st->stop = true;
            for (uint32_t j = 0u; j < spawned; ++j) ::pthread_cond_signal(&st->cv_worker[j]);
            ::pthread_mutex_unlock(&st->mu);
            for (uint32_t j = 0u; j < spawned; ++j) ::pthread_join(st->threads[j], nullptr);
            for (uint32_t j = 0u; j < num_threads - 1u; ++j) ::pthread_cond_destroy(&st->cv_worker[j]);
            ::pthread_cond_destroy(&st->cv_done);
            ::pthread_mutex_destroy(&st->mu);
            ::pthread_mutex_destroy(&st->submit_mu);
            detail::sys_aligned_free(nullptr, st);
            return {ThreadPool{}, OCELOT_CAPACITY};
        }
        return {ThreadPool(st), OCELOT_OK};
#else
        return {ThreadPool{}, OCELOT_CAPACITY};
#endif
    }

    /*
     * Strict quiescence contract: callers MUST ensure no threads or bound handles are
     * concurrently submitting new work (and MUST NOT call `reset()`/`~ThreadPool()` from
     * inside an active pool task callback) before resetting, move-assigning, or destroying.
     */
    void reset() noexcept {
#if OCELOT_HPP_HAS_PTHREADS
        if (!state_) return;
        State* st = state_;
        state_ = nullptr;
        /* Drain any in-flight submitter when invoked outside a task callback. */
        const bool drain = (tl_dispatch_depth == 0u);
        if (drain) ::pthread_mutex_lock(&st->submit_mu);
        ::pthread_mutex_lock(&st->mu);
        st->stop = true;
        for (uint32_t j = 0u; j < st->num_threads - 1u; ++j) {
            ::pthread_cond_signal(&st->cv_worker[j]);
        }
        ::pthread_mutex_unlock(&st->mu);
        for (uint32_t j = 0u; j < st->num_threads - 1u; ++j) {
            ::pthread_join(st->threads[j], nullptr);
            ::pthread_cond_destroy(&st->cv_worker[j]);
        }
        if (drain) ::pthread_mutex_unlock(&st->submit_mu);
        ::pthread_cond_destroy(&st->cv_done);
        ::pthread_mutex_destroy(&st->mu);
        ::pthread_mutex_destroy(&st->submit_mu);
        detail::sys_aligned_free(nullptr, st);
#else
        state_ = nullptr;
#endif
    }

    uint32_t max_threads() const noexcept {
#if OCELOT_HPP_HAS_PTHREADS
        return state_ ? state_->num_threads : 1u;
#else
        return 1u;
#endif
    }

    ocelot_exec_t bind(AlignedBuffer& scratch, uint32_t active_threads = 0u) & noexcept {
        ocelot_exec_t ex{};
        const uint32_t cap = max_threads();
        uint32_t nt = (active_threads == 0u || active_threads > cap) ? cap : active_threads;
        if (nt <= 1u) nt = 1u;
        ex.num_threads   = nt;
#if OCELOT_HPP_HAS_PTHREADS
        ex.thread_fn     = (ex.num_threads > 1u && state_) ? &ThreadPool::c_trampoline : nullptr;
        ex.pool_ctx      = (ex.thread_fn != nullptr) ? state_ : nullptr;
#else
        ex.thread_fn     = nullptr;
        ex.pool_ctx      = nullptr;
#endif
        ex.scratch       = scratch.data();
        ex.scratch_bytes = scratch.size();
        return ex;
    }
    ocelot_exec_t bind(AlignedBuffer&, uint32_t = 0u) && = delete;
    ocelot_exec_t bind(AlignedBuffer&&, uint32_t = 0u) & = delete;
    ocelot_exec_t bind(AlignedBuffer&&, uint32_t = 0u) && = delete;

private:
#if OCELOT_HPP_HAS_PTHREADS
    struct State {
        struct WorkerArg {
            State*   self;
            uint32_t slot; /* 1 .. num_threads - 1 */
        };
        pthread_mutex_t  submit_mu{};
        pthread_mutex_t  mu{};
        pthread_cond_t   cv_done{};
        pthread_cond_t   cv_worker[OCELOT_SYNC_MAX_THREADS - 1u]{};
        pthread_t        threads[OCELOT_SYNC_MAX_THREADS - 1u]{};
        WorkerArg        args[OCELOT_SYNC_MAX_THREADS - 1u]{};
        uint64_t         gen[OCELOT_SYNC_MAX_THREADS - 1u]{};
        ocelot_task_fn_t task_fn{nullptr};
        void*            task_ctx{nullptr};
        uint32_t         num_threads{1u};
        uint32_t         active_nt{1u};
        uint32_t         helper_span{0u};
        uint32_t         remaining{0u};
        uint32_t         dispatch_depth{0u};
        bool             stop{false};

        static void* worker_main(void* raw) noexcept {
            WorkerArg* wa = static_cast<WorkerArg*>(raw);
            State* self = wa->self;
            const uint32_t slot = wa->slot;
            const uint32_t idx  = slot - 1u;
            uint64_t seen = 0ULL;

            ::pthread_mutex_lock(&self->mu);
            for (;;) {
                while (!self->stop && self->gen[idx] == seen) {
                    ::pthread_cond_wait(&self->cv_worker[idx], &self->mu);
                }
                if (self->stop) {
                    ::pthread_mutex_unlock(&self->mu);
                    return nullptr;
                }
                seen = self->gen[idx];
                const ocelot_task_fn_t fn = self->task_fn;
                void* const ctx           = self->task_ctx;
                const uint32_t tot        = self->active_nt;
                const uint32_t stride     = self->num_threads;
                ::pthread_mutex_unlock(&self->mu);

                ++tl_dispatch_depth;
                for (uint32_t id = slot; id < tot; id += stride) {
                    fn(ctx, id, tot);
                }
                --tl_dispatch_depth;

                ::pthread_mutex_lock(&self->mu);
                if (--self->remaining == 0u) {
                    ::pthread_cond_signal(&self->cv_done);
                }
            }
        }
    };

    explicit constexpr ThreadPool(State* s) noexcept : state_(s) {}

    /* R2-P0-5: Shared TLS depth ensures any same-pool OR cross-pool nested dispatch executes inline. */
    inline static thread_local uint32_t tl_dispatch_depth = 0u;

    static void c_trampoline(void* pool_ctx, uint32_t nt, ocelot_task_fn_t fn, void* tctx) noexcept {
        if (nt <= 1u || !pool_ctx || tl_dispatch_depth > 0u) {
            ++tl_dispatch_depth;
            for (uint32_t i = 0u; i < nt; ++i) fn(tctx, i, nt);
            --tl_dispatch_depth;
            return;
        }
        State* self = static_cast<State*>(pool_ctx);
        /* Serialize concurrent submissions from handles sharing this pool */
        ::pthread_mutex_lock(&self->submit_mu);
        const uint32_t helpers = ((nt - 1u) < (self->num_threads - 1u))
                                     ? (nt - 1u)
                                     : (self->num_threads - 1u);
        ::pthread_mutex_lock(&self->mu);
        self->task_fn     = fn;
        self->task_ctx    = tctx;
        self->active_nt   = nt;
        self->helper_span = helpers;
        self->remaining   = helpers;
        for (uint32_t j = 0u; j < helpers; ++j) {
            ++self->gen[j];
            ::pthread_cond_signal(&self->cv_worker[j]);
        }
        ::pthread_mutex_unlock(&self->mu);

        ++tl_dispatch_depth;
        for (uint32_t id = 0u; id < nt; id += self->num_threads) {
            fn(tctx, id, nt);
        }
        --tl_dispatch_depth;

        ::pthread_mutex_lock(&self->mu);
        while (self->remaining != 0u) {
            ::pthread_cond_wait(&self->cv_done, &self->mu);
        }
        self->task_fn   = nullptr;
        self->task_ctx  = nullptr;
        self->active_nt = 1u;
        ::pthread_mutex_unlock(&self->mu);
        ::pthread_mutex_unlock(&self->submit_mu);
    }

    State* state_{nullptr};
#else
    void* state_{nullptr};
#endif
};

class StreamEncoder {
public:
    constexpr StreamEncoder() noexcept = default;
    ~StreamEncoder() noexcept { reset_handle(); }

    StreamEncoder(const StreamEncoder&) = delete;
    StreamEncoder& operator=(const StreamEncoder&) = delete;

    StreamEncoder(StreamEncoder&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)),
          owned_(std::exchange(other.owned_, false)) {}

    StreamEncoder& operator=(StreamEncoder&& other) noexcept {
        if (this != &other) {
            reset_handle();
            handle_ = std::exchange(other.handle_, nullptr);
            owned_  = std::exchange(other.owned_, false);
        }
        return *this;
    }

    static Result<StreamEncoder> create(
        const ocelot_stream_config_t& cfg,
        const ocelot_exec_t* exec = nullptr) noexcept
    {
        static const ocelot_allocator_t alloc = system_allocator();
        ocelot_stream_encoder_t* h = nullptr;
        const ocelot_status_t st = ocelot_stream_encoder_create(&cfg, &alloc, exec, &h);
        return {StreamEncoder(h, st == OCELOT_OK && h != nullptr), st};
    }

    static Result<StreamEncoder> init_in_arena(
        const ocelot_stream_config_t& cfg,
        std::span<uint8_t> arena,
        const ocelot_exec_t* exec = nullptr) noexcept
    {
        ocelot_stream_encoder_t* h = nullptr;
        const ocelot_status_t st = ocelot_stream_encoder_init(&cfg, arena.data(), arena.size(), exec, &h);
        return {StreamEncoder(h, false), st};
    }

    ocelot_status_t reset(
        const ocelot_stream_config_t* cfg = nullptr,
        const ocelot_exec_t* exec = nullptr,
        bool keep_keys = false) noexcept
    {
        return ocelot_stream_encoder_reset(handle_, cfg, exec, keep_keys ? 1u : 0u);
    }

    ocelot_status_t ingest_batch(const void* keys, size_t count) noexcept {
        return ocelot_stream_encoder_ingest_batch(handle_, keys, count);
    }

    ocelot_status_t add_key(const void* key) noexcept {
        return ocelot_stream_encoder_add_key(handle_, key);
    }

    ocelot_status_t remove_key(const void* key) noexcept {
        return ocelot_stream_encoder_remove_key(handle_, key);
    }

    ocelot_status_t merge_partial(const StreamEncoder& src) noexcept {
        return ocelot_stream_encoder_merge_partial(handle_, src.handle_);
    }

    Result<size_t> emit_cells(uint32_t cell_start, uint32_t cell_count, std::span<uint8_t> dst) noexcept {
        size_t written = 0u;
        const ocelot_status_t st = ocelot_stream_encoder_emit_cells(
            handle_, cell_start, cell_count, dst.data(), dst.size(), &written);
        return {written, st};
    }

    Result<std::array<uint8_t, 32>> commitment() const noexcept {
        std::array<uint8_t, 32> out{};
        const ocelot_status_t st = ocelot_stream_encoder_commitment(handle_, out.data());
        return {out, st};
    }

    ocelot_status_t commitment(std::span<uint8_t, 32> out) const noexcept {
        return ocelot_stream_encoder_commitment(handle_, out.data());
    }

    ocelot_stream_encoder_t*       raw() & noexcept { return handle_; }
    const ocelot_stream_encoder_t* raw() const & noexcept { return handle_; }
    ocelot_stream_encoder_t*       raw() && = delete;
    const ocelot_stream_encoder_t* raw() const && = delete;

private:
    explicit constexpr StreamEncoder(ocelot_stream_encoder_t* h, bool owned) noexcept
        : handle_(h), owned_(owned) {}
    void reset_handle() noexcept {
        if (handle_ && owned_) {
            ocelot_stream_encoder_destroy(handle_);
        }
        handle_ = nullptr;
        owned_  = false;
    }
    ocelot_stream_encoder_t* handle_{nullptr};
    bool                     owned_{false};
};

class StreamDecoder {
public:
    constexpr StreamDecoder() noexcept = default;
    ~StreamDecoder() noexcept { reset_handle(); }

    StreamDecoder(const StreamDecoder&) = delete;
    StreamDecoder& operator=(const StreamDecoder&) = delete;

    StreamDecoder(StreamDecoder&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)),
          owned_(std::exchange(other.owned_, false)) {}

    StreamDecoder& operator=(StreamDecoder&& other) noexcept {
        if (this != &other) {
            reset_handle();
            handle_ = std::exchange(other.handle_, nullptr);
            owned_  = std::exchange(other.owned_, false);
        }
        return *this;
    }

    static Result<StreamDecoder> create(
        const ocelot_stream_config_t& cfg,
        const ocelot_exec_t* exec = nullptr) noexcept
    {
        static const ocelot_allocator_t alloc = system_allocator();
        ocelot_stream_decoder_t* h = nullptr;
        const ocelot_status_t st = ocelot_stream_decoder_create(&cfg, &alloc, exec, &h);
        return {StreamDecoder(h, st == OCELOT_OK && h != nullptr), st};
    }

    static Result<StreamDecoder> init_in_arena(
        const ocelot_stream_config_t& cfg,
        std::span<uint8_t> arena,
        const ocelot_exec_t* exec = nullptr) noexcept
    {
        ocelot_stream_decoder_t* h = nullptr;
        const ocelot_status_t st = ocelot_stream_decoder_init(&cfg, arena.data(), arena.size(), exec, &h);
        return {StreamDecoder(h, false), st};
    }

    ocelot_status_t reset(
        const ocelot_stream_config_t* cfg = nullptr,
        const ocelot_exec_t* exec = nullptr,
        bool keep_keys = false) noexcept
    {
        return ocelot_stream_decoder_reset(handle_, cfg, exec, keep_keys ? 1u : 0u);
    }

    ocelot_status_t ingest_local_batch(const void* keys, size_t count) noexcept {
        return ocelot_stream_decoder_ingest_local_batch(handle_, keys, count);
    }

    ocelot_status_t ingest_frame(std::span<const uint8_t> frame) noexcept {
        return ocelot_stream_decoder_ingest_frame(handle_, frame.data(), frame.size());
    }

    uint32_t has_anchor() const noexcept {
        return ocelot_stream_decoder_has_anchor(handle_);
    }

    uint32_t contiguous_prefix_cells() const noexcept {
        return ocelot_stream_decoder_contiguous_prefix_cells(handle_);
    }

    Result<ocelot_progress_t> poll(uint32_t work_budget = UINT32_MAX, bool force_attempt = false) noexcept {
        ocelot_progress_t prog{};
        const ocelot_status_t st = ocelot_stream_decoder_poll(
            handle_, work_budget, force_attempt ? 1u : 0u, &prog);
        return {prog, st};
    }

    Result<DiffView> diff_view() const & noexcept {
        ocelot_diff_view_t raw_v{};
        const ocelot_status_t st = ocelot_stream_decoder_diff_view(handle_, &raw_v);
        if (st != OCELOT_OK) return {DiffView{}, st};
        DiffView out{};
        out.remote_only = {
            std::span<const uint8_t>(static_cast<const uint8_t*>(raw_v.remote_only.data),
                                     raw_v.remote_only.count * raw_v.remote_only.key_bytes),
            raw_v.remote_only.count,
            raw_v.remote_only.key_bytes};
        out.local_only = {
            std::span<const uint8_t>(static_cast<const uint8_t*>(raw_v.local_only.data),
                                     raw_v.local_only.count * raw_v.local_only.key_bytes),
            raw_v.local_only.count,
            raw_v.local_only.key_bytes};
        return {out, OCELOT_OK};
    }
    Result<DiffView> diff_view() const && = delete;

    Result<DiffCounts> extract_diff(
        void* remote_only, size_t remote_cap,
        void* local_only, size_t local_cap) const noexcept
    {
        DiffCounts cnt{};
        const ocelot_status_t st = ocelot_stream_decoder_extract_diff(
            handle_, remote_only, remote_cap, local_only, local_cap, &cnt.remote_count, &cnt.local_count);
        return {cnt, st};
    }

    ocelot_stream_decoder_t*       raw() & noexcept { return handle_; }
    const ocelot_stream_decoder_t* raw() const & noexcept { return handle_; }
    ocelot_stream_decoder_t*       raw() && = delete;
    const ocelot_stream_decoder_t* raw() const && = delete;

private:
    explicit constexpr StreamDecoder(ocelot_stream_decoder_t* h, bool owned) noexcept
        : handle_(h), owned_(owned) {}
    void reset_handle() noexcept {
        if (handle_ && owned_) {
            ocelot_stream_decoder_destroy(handle_);
        }
        handle_ = nullptr;
        owned_  = false;
    }
    ocelot_stream_decoder_t* handle_{nullptr};
    bool                     owned_{false};
};

class SyncEncoder {
public:
    constexpr SyncEncoder() noexcept = default;
    ~SyncEncoder() noexcept { reset_handle(); }

    SyncEncoder(const SyncEncoder&) = delete;
    SyncEncoder& operator=(const SyncEncoder&) = delete;

    SyncEncoder(SyncEncoder&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)),
          owned_(std::exchange(other.owned_, false)) {}

    SyncEncoder& operator=(SyncEncoder&& other) noexcept {
        if (this != &other) {
            reset_handle();
            handle_ = std::exchange(other.handle_, nullptr);
            owned_  = std::exchange(other.owned_, false);
        }
        return *this;
    }

    static Result<SyncEncoder> create(
        const ocelot_sync_config_t& cfg,
        const ocelot_exec_t* exec = nullptr) noexcept
    {
        static const ocelot_allocator_t alloc = system_allocator();
        ocelot_sync_encoder_t* h = nullptr;
        const ocelot_status_t st = ocelot_sync_encoder_create(&cfg, &alloc, exec, &h);
        return {SyncEncoder(h, st == OCELOT_OK && h != nullptr), st};
    }

    static Result<SyncEncoder> init_in_arena(
        const ocelot_sync_config_t& cfg,
        std::span<uint8_t> workspace,
        const ocelot_exec_t* exec = nullptr) noexcept
    {
        ocelot_sync_encoder_t* h = nullptr;
        const ocelot_status_t st = ocelot_sync_encoder_init(
            &cfg, workspace.data(), workspace.size(), exec, &h);
        return {SyncEncoder(h, false), st};
    }

    ocelot_status_t reset(const ocelot_sync_config_t& cfg, const ocelot_exec_t* exec = nullptr) noexcept {
        return ocelot_sync_encoder_reset(handle_, &cfg, exec);
    }

    ocelot_status_t ingest_batch(const void* keys, size_t count) noexcept {
        return ocelot_sync_encoder_ingest_batch(handle_, keys, count);
    }

    ocelot_status_t merge_partial(const SyncEncoder& src) noexcept {
        return ocelot_sync_encoder_merge_partial(handle_, src.handle_);
    }

    Result<size_t> emit_frame(std::span<uint8_t> dst) noexcept {
        size_t written = 0u;
        const ocelot_status_t st = ocelot_sync_encoder_emit_frame(
            handle_, dst.data(), dst.size(), &written);
        return {written, st};
    }

    ocelot_sync_encoder_t*       raw() & noexcept { return handle_; }
    const ocelot_sync_encoder_t* raw() const & noexcept { return handle_; }
    ocelot_sync_encoder_t*       raw() && = delete;
    const ocelot_sync_encoder_t* raw() const && = delete;

private:
    explicit constexpr SyncEncoder(ocelot_sync_encoder_t* h, bool owned) noexcept
        : handle_(h), owned_(owned) {}
    void reset_handle() noexcept {
        if (handle_ && owned_) {
            ocelot_sync_encoder_destroy(handle_);
        }
        handle_ = nullptr;
        owned_  = false;
    }
    ocelot_sync_encoder_t* handle_{nullptr};
    bool                   owned_{false};
};

class SyncDecoder {
public:
    constexpr SyncDecoder() noexcept = default;
    ~SyncDecoder() noexcept { reset_handle(); }

    SyncDecoder(const SyncDecoder&) = delete;
    SyncDecoder& operator=(const SyncDecoder&) = delete;

    SyncDecoder(SyncDecoder&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)),
          key_bytes_(std::exchange(other.key_bytes_, 8u)),
          owned_(std::exchange(other.owned_, false)) {}

    SyncDecoder& operator=(SyncDecoder&& other) noexcept {
        if (this != &other) {
            reset_handle();
            handle_    = std::exchange(other.handle_, nullptr);
            key_bytes_ = std::exchange(other.key_bytes_, 8u);
            owned_     = std::exchange(other.owned_, false);
        }
        return *this;
    }

    static Result<SyncDecoder> create(
        const ocelot_sync_config_t& cfg,
        const ocelot_exec_t* exec = nullptr) noexcept
    {
        static const ocelot_allocator_t alloc = system_allocator();
        ocelot_sync_decoder_t* h = nullptr;
        const ocelot_status_t st = ocelot_sync_decoder_create(&cfg, &alloc, exec, &h);
        const uint32_t kb = (cfg.key_bytes == 0u) ? 8u : cfg.key_bytes;
        return {SyncDecoder(h, kb, st == OCELOT_OK && h != nullptr), st};
    }

    static Result<SyncDecoder> init_in_arena(
        const ocelot_sync_config_t& cfg,
        std::span<uint8_t> workspace,
        const ocelot_exec_t* exec = nullptr) noexcept
    {
        ocelot_sync_decoder_t* h = nullptr;
        const ocelot_status_t st = ocelot_sync_decoder_init(
            &cfg, workspace.data(), workspace.size(), exec, &h);
        const uint32_t kb = (cfg.key_bytes == 0u) ? 8u : cfg.key_bytes;
        return {SyncDecoder(h, kb, false), st};
    }

    ocelot_status_t reset(const ocelot_sync_config_t& cfg, const ocelot_exec_t* exec = nullptr) noexcept {
        const ocelot_status_t st = ocelot_sync_decoder_reset(handle_, &cfg, exec);
        if (st == OCELOT_OK) {
            key_bytes_ = (cfg.key_bytes == 0u) ? 8u : cfg.key_bytes;
        }
        return st;
    }

    ocelot_status_t ingest_local_batch(const void* keys, size_t count) noexcept {
        return ocelot_sync_decoder_ingest_local_batch(handle_, keys, count);
    }

    /*
     * Bind an immutable borrowed range of sorted keys (rejects temporary non-borrowed rvalue containers).
     * Accepts either fixed-width key elements (`sizeof(V) == key_bytes`) or a flattened byte span
     * (`sizeof(V) == 1` with `size % key_bytes == 0`).
     */
    template <std::ranges::contiguous_range R>
        requires (std::ranges::sized_range<R> &&
                  std::ranges::borrowed_range<R> &&
                  std::is_trivially_copyable_v<std::ranges::range_value_t<R>>)
    ocelot_status_t set_sorted_local(R&& sorted_keys) noexcept {
        using V = std::remove_cv_t<std::ranges::range_value_t<R>>;
        if (!handle_ || key_bytes_ == 0u) return OCELOT_INVALID_INPUT;
        const size_t elem_count = std::ranges::size(sorted_keys);
        if constexpr (sizeof(V) == 1u) {
            if ((elem_count % static_cast<size_t>(key_bytes_)) != 0u) return OCELOT_INVALID_SIZE;
            const size_t key_cnt = elem_count / static_cast<size_t>(key_bytes_);
            return ocelot_sync_decoder_set_sorted_local(
                handle_, (key_cnt > 0u) ? std::ranges::data(sorted_keys) : nullptr, key_cnt);
        } else {
            if (sizeof(V) != static_cast<size_t>(key_bytes_)) return OCELOT_INVALID_SIZE;
            return ocelot_sync_decoder_set_sorted_local(
                handle_, (elem_count > 0u) ? std::ranges::data(sorted_keys) : nullptr, elem_count);
        }
    }

    template <std::ranges::contiguous_range R>
        requires (!std::ranges::borrowed_range<R>)
    ocelot_status_t set_sorted_local(R&&) = delete;

    ocelot_status_t set_sorted_local_raw(const void* sorted_keys, size_t count) noexcept {
        return ocelot_sync_decoder_set_sorted_local(handle_, sorted_keys, count);
    }

    ocelot_status_t ingest_frame(std::span<const uint8_t> frame) noexcept {
        return ocelot_sync_decoder_ingest_frame(handle_, frame.data(), frame.size());
    }

    Result<ocelot_progress_t> poll() noexcept {
        ocelot_progress_t prog{};
        const ocelot_status_t st = ocelot_sync_decoder_poll(handle_, &prog);
        return {prog, st};
    }

    Result<DiffView> diff_view() const & noexcept {
        ocelot_diff_view_t raw_v{};
        const ocelot_status_t st = ocelot_sync_decoder_diff_view(handle_, &raw_v);
        if (st != OCELOT_OK) return {DiffView{}, st};
        DiffView out{};
        out.remote_only = {
            std::span<const uint8_t>(static_cast<const uint8_t*>(raw_v.remote_only.data),
                                     raw_v.remote_only.count * raw_v.remote_only.key_bytes),
            raw_v.remote_only.count,
            raw_v.remote_only.key_bytes};
        out.local_only = {
            std::span<const uint8_t>(static_cast<const uint8_t*>(raw_v.local_only.data),
                                     raw_v.local_only.count * raw_v.local_only.key_bytes),
            raw_v.local_only.count,
            raw_v.local_only.key_bytes};
        return {out, OCELOT_OK};
    }
    Result<DiffView> diff_view() const && = delete;

    Result<DiffCounts> extract_diff(
        void* remote_only, size_t remote_cap,
        void* local_only, size_t local_cap) const noexcept
    {
        DiffCounts cnt{};
        const ocelot_status_t st = ocelot_sync_decoder_extract_diff(
            handle_, remote_only, remote_cap, local_only, local_cap, &cnt.remote_count, &cnt.local_count);
        return {cnt, st};
    }

    ocelot_sync_decoder_t*       raw() & noexcept { return handle_; }
    const ocelot_sync_decoder_t* raw() const & noexcept { return handle_; }
    ocelot_sync_decoder_t*       raw() && = delete;
    const ocelot_sync_decoder_t* raw() const && = delete;

private:
    explicit constexpr SyncDecoder(ocelot_sync_decoder_t* h, uint32_t kb, bool owned) noexcept
        : handle_(h), key_bytes_(kb), owned_(owned) {}
    void reset_handle() noexcept {
        if (handle_ && owned_) {
            ocelot_sync_decoder_destroy(handle_);
        }
        handle_    = nullptr;
        key_bytes_ = 8u;
        owned_     = false;
    }
    ocelot_sync_decoder_t* handle_{nullptr};
    uint32_t               key_bytes_{8u};
    bool                   owned_{false};
};


/* ==========================================================================
 * OCELOT_2.0: Zero-Exception C++20 KV-Map/Multiset & Page-Sync RAII Wrappers
 * ========================================================================== */

struct KvDiffView {
    std::span<const ocelot_kv_diff_entry_t> entries{};
    std::span<const uint8_t>                key_arena{};
    size_t                                  key_stride{0};
    std::span<const uint8_t>                value_arena{};

    constexpr std::span<const uint8_t> key_of(const ocelot_kv_diff_entry_t& e) const noexcept {
        if (key_stride == 0u || e.key_offset > key_arena.size() || key_stride > key_arena.size() - e.key_offset) {
            return {};
        }
        return key_arena.subspan(e.key_offset, key_stride);
    }

    constexpr std::span<const uint8_t> inline_value_of(const ocelot_kv_diff_entry_t& e) const noexcept {
        if (e.op == OCELOT_KV_OP_DELETE ||
            e.op == OCELOT_KV_OP_INSERT_OVERSIZE ||
            e.op == OCELOT_KV_OP_MUTATE_OVERSIZE ||
            e.op == OCELOT_KV_OP_MULTISET_DELTA ||
            e.value_bytes == 0u ||
            e.value_offset > value_arena.size() ||
            e.value_bytes > value_arena.size() - e.value_offset) {
            return {};
        }
        return value_arena.subspan(e.value_offset, e.value_bytes);
    }
};

class KvEncoder {
public:
    constexpr KvEncoder() noexcept = default;
    ~KvEncoder() noexcept { reset_handle(); }

    KvEncoder(const KvEncoder&) = delete;
    KvEncoder& operator=(const KvEncoder&) = delete;

    KvEncoder(KvEncoder&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)),
          owned_(std::exchange(other.owned_, false)) {}

    KvEncoder& operator=(KvEncoder&& other) noexcept {
        if (this != &other) {
            reset_handle();
            handle_ = std::exchange(other.handle_, nullptr);
            owned_  = std::exchange(other.owned_, false);
        }
        return *this;
    }

    static Result<KvEncoder> create(
        const ocelot_kv_config_t& cfg,
        const ocelot_exec_t* exec = nullptr) noexcept
    {
        static const ocelot_allocator_t alloc = system_allocator();
        ocelot_kv_encoder_t* h = nullptr;
        const ocelot_status_t st = ocelot_kv_encoder_create(&cfg, &alloc, exec, &h);
        return {KvEncoder(h, st == OCELOT_OK && h != nullptr), st};
    }

    static Result<KvEncoder> init_in_arena(
        const ocelot_kv_config_t& cfg,
        std::span<uint8_t> arena,
        const ocelot_exec_t* exec = nullptr) noexcept
    {
        ocelot_kv_encoder_t* h = nullptr;
        const ocelot_status_t st = ocelot_kv_encoder_init(
            &cfg, arena.data(), arena.size(), exec, &h);
        return {KvEncoder(h, false), st};
    }

    ocelot_status_t reset(
        const ocelot_kv_config_t* cfg = nullptr,
        const ocelot_exec_t* exec = nullptr,
        bool keep_records = false) noexcept
    {
        return ocelot_kv_encoder_reset(handle_, cfg, exec, keep_records ? 1u : 0u);
    }

    ocelot_status_t ingest_batch(const ocelot_kv_batch_t& batch) noexcept {
        return ocelot_kv_encoder_ingest_batch(handle_, &batch);
    }

    ocelot_status_t upsert(
        const void* key,
        const void* value,
        uint32_t value_bytes,
        int32_t multiplicity = 1) noexcept
    {
        return ocelot_kv_encoder_upsert(handle_, key, value, value_bytes, multiplicity);
    }

    ocelot_status_t merge_partial(const KvEncoder& src) noexcept {
        return ocelot_kv_encoder_merge_partial(handle_, src.handle_);
    }

    Result<size_t> emit_cells(
        uint32_t cell_start,
        uint32_t cell_count,
        std::span<uint8_t> dst) noexcept
    {
        size_t written = 0u;
        const ocelot_status_t st = ocelot_kv_encoder_emit_cells(
            handle_, cell_start, cell_count, dst.data(), dst.size(), &written);
        return {written, st};
    }

    Result<std::array<uint8_t, 32>> commitment() const noexcept {
        std::array<uint8_t, 32> out{};
        const ocelot_status_t st = ocelot_kv_encoder_commitment(handle_, out.data());
        return {out, st};
    }

    ocelot_status_t commitment(std::span<uint8_t, 32> out) const noexcept {
        return ocelot_kv_encoder_commitment(handle_, out.data());
    }

    ocelot_kv_encoder_t*       raw() & noexcept { return handle_; }
    const ocelot_kv_encoder_t* raw() const & noexcept { return handle_; }
    ocelot_kv_encoder_t*       raw() && = delete;
    const ocelot_kv_encoder_t* raw() const && = delete;

private:
    explicit constexpr KvEncoder(ocelot_kv_encoder_t* h, bool owned) noexcept
        : handle_(h), owned_(owned) {}
    void reset_handle() noexcept {
        if (handle_ && owned_) {
            ocelot_kv_encoder_destroy(handle_);
        }
        handle_ = nullptr;
        owned_  = false;
    }
    ocelot_kv_encoder_t* handle_{nullptr};
    bool                 owned_{false};
};

class KvDecoder {
public:
    constexpr KvDecoder() noexcept = default;
    ~KvDecoder() noexcept { reset_handle(); }

    KvDecoder(const KvDecoder&) = delete;
    KvDecoder& operator=(const KvDecoder&) = delete;

    KvDecoder(KvDecoder&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)),
          owned_(std::exchange(other.owned_, false)) {}

    KvDecoder& operator=(KvDecoder&& other) noexcept {
        if (this != &other) {
            reset_handle();
            handle_ = std::exchange(other.handle_, nullptr);
            owned_  = std::exchange(other.owned_, false);
        }
        return *this;
    }

    static Result<KvDecoder> create(
        const ocelot_kv_config_t& cfg,
        const ocelot_exec_t* exec = nullptr) noexcept
    {
        static const ocelot_allocator_t alloc = system_allocator();
        ocelot_kv_decoder_t* h = nullptr;
        const ocelot_status_t st = ocelot_kv_decoder_create(&cfg, &alloc, exec, &h);
        return {KvDecoder(h, st == OCELOT_OK && h != nullptr), st};
    }

    static Result<KvDecoder> init_in_arena(
        const ocelot_kv_config_t& cfg,
        std::span<uint8_t> arena,
        const ocelot_exec_t* exec = nullptr) noexcept
    {
        ocelot_kv_decoder_t* h = nullptr;
        const ocelot_status_t st = ocelot_kv_decoder_init(
            &cfg, arena.data(), arena.size(), exec, &h);
        return {KvDecoder(h, false), st};
    }

    ocelot_status_t reset(
        const ocelot_kv_config_t* cfg = nullptr,
        const ocelot_exec_t* exec = nullptr,
        bool keep_records = false) noexcept
    {
        return ocelot_kv_decoder_reset(handle_, cfg, exec, keep_records ? 1u : 0u);
    }

    ocelot_status_t ingest_local_batch(const ocelot_kv_batch_t& batch) noexcept {
        return ocelot_kv_decoder_ingest_local_batch(handle_, &batch);
    }

    ocelot_status_t ingest_frame(std::span<const uint8_t> frame) noexcept {
        return ocelot_kv_decoder_ingest_frame(handle_, frame.data(), frame.size());
    }

    Result<ocelot_progress_t> poll(uint32_t work_budget = 0xFFFFFFFFu) noexcept {
        ocelot_progress_t prog{};
        const ocelot_status_t st = ocelot_kv_decoder_poll(handle_, work_budget, &prog);
        return {prog, st};
    }

    Result<KvDiffView> diff_view() const & noexcept {
        ocelot_kv_diff_view_t raw_v{};
        const ocelot_status_t st = ocelot_kv_decoder_diff_view(handle_, &raw_v);
        if (st != OCELOT_OK) return {KvDiffView{}, st};
        KvDiffView out{};
        out.entries = {raw_v.entries, raw_v.count};
        out.key_arena = {raw_v.key_arena, raw_v.count * raw_v.key_stride};
        out.key_stride = raw_v.key_stride;
        out.value_arena = {raw_v.value_arena, raw_v.value_arena_bytes};
        return {out, OCELOT_OK};
    }
    Result<KvDiffView> diff_view() const && = delete;

    ocelot_kv_decoder_t*       raw() & noexcept { return handle_; }
    const ocelot_kv_decoder_t* raw() const & noexcept { return handle_; }
    ocelot_kv_decoder_t*       raw() && = delete;
    const ocelot_kv_decoder_t* raw() const && = delete;

private:
    explicit constexpr KvDecoder(ocelot_kv_decoder_t* h, bool owned) noexcept
        : handle_(h), owned_(owned) {}
    void reset_handle() noexcept {
        if (handle_ && owned_) {
            ocelot_kv_decoder_destroy(handle_);
        }
        handle_ = nullptr;
        owned_  = false;
    }
    ocelot_kv_decoder_t* handle_{nullptr};
    bool                 owned_{false};
};

struct PageResultView {
    std::span<const ocelot_page_action_t> actions{};
    std::span<const uint8_t>              healed_pages{};
    size_t                                healed_count{0};
    size_t                                deleted_count{0};
    std::span<const ocelot_page_action_t> needs_full_fetch{};
    uint32_t                              page_bytes{4096u};

    constexpr std::span<const uint8_t> healed_page_of(const ocelot_page_action_t& a) const noexcept {
        if (a.op != OCELOT_PAGE_OP_HEALED || a.healed_offset == 0xFFFFFFFFu ||
            page_bytes == 0u || a.healed_offset > healed_pages.size() ||
            page_bytes > healed_pages.size() - a.healed_offset) {
            return {};
        }
        return healed_pages.subspan(a.healed_offset, page_bytes);
    }
};

class PageSync {
public:
    constexpr PageSync() noexcept = default;
    ~PageSync() noexcept { reset_handle(); }

    PageSync(const PageSync&) = delete;
    PageSync& operator=(const PageSync&) = delete;

    PageSync(PageSync&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)),
          page_bytes_(std::exchange(other.page_bytes_, 4096u)),
          owned_(std::exchange(other.owned_, false)) {}

    PageSync& operator=(PageSync&& other) noexcept {
        if (this != &other) {
            reset_handle();
            handle_     = std::exchange(other.handle_, nullptr);
            page_bytes_ = std::exchange(other.page_bytes_, 4096u);
            owned_      = std::exchange(other.owned_, false);
        }
        return *this;
    }

    static Result<PageSync> create(
        const ocelot_page_config_t& cfg,
        const ocelot_exec_t* exec = nullptr) noexcept
    {
        static const ocelot_allocator_t alloc = system_allocator();
        ocelot_page_sync_t* h = nullptr;
        const ocelot_status_t st = ocelot_page_sync_create(&cfg, &alloc, exec, &h);
        const uint32_t pb = (cfg.page_bytes == 0u) ? 4096u : cfg.page_bytes;
        return {PageSync(h, pb, st == OCELOT_OK && h != nullptr), st};
    }

    static Result<PageSync> init_in_arena(
        const ocelot_page_config_t& cfg,
        std::span<uint8_t> workspace,
        const ocelot_exec_t* exec = nullptr) noexcept
    {
        ocelot_page_sync_t* h = nullptr;
        const ocelot_status_t st = ocelot_page_sync_init(
            &cfg, workspace.data(), workspace.size(), exec, &h);
        const uint32_t pb = (cfg.page_bytes == 0u) ? 4096u : cfg.page_bytes;
        return {PageSync(h, pb, false), st};
    }

    ocelot_status_t reset(
        const ocelot_page_config_t* cfg = nullptr,
        const ocelot_exec_t* exec = nullptr,
        bool keep_pages = false) noexcept
    {
        const ocelot_status_t st = ocelot_page_sync_reset(handle_, cfg, exec, keep_pages ? 1u : 0u);
        if (st == OCELOT_OK && cfg != nullptr) {
            page_bytes_ = (cfg->page_bytes == 0u) ? 4096u : cfg->page_bytes;
        }
        return st;
    }

    ocelot_status_t ingest_pages(
        const uint32_t* page_nos,
        const void* pages_contiguous,
        size_t page_stride,
        size_t count) noexcept
    {
        return ocelot_page_sync_ingest_pages(
            handle_, page_nos, pages_contiguous, page_stride, nullptr, nullptr, count);
    }

    ocelot_status_t ingest_pages_callback(
        const uint32_t* page_nos,
        ocelot_page_lookup_fn_t lookup_fn,
        void* lookup_ctx,
        size_t count) noexcept
    {
        return ocelot_page_sync_ingest_pages(
            handle_, page_nos, nullptr, 0u, lookup_fn, lookup_ctx, count);
    }

    Result<size_t> emit_sketch(
        uint32_t cell_start,
        uint32_t cell_count,
        std::span<uint8_t> dst) noexcept
    {
        size_t written = 0u;
        const ocelot_status_t st = ocelot_page_sync_emit_sketch(
            handle_, cell_start, cell_count, dst.data(), dst.size(), &written);
        return {written, st};
    }

    Result<size_t> build_patch(
        std::span<const uint8_t> sketch_frame,
        ocelot_page_lookup_fn_t primary_lookup_fn,
        void* primary_lookup_ctx,
        std::span<uint8_t> patch_dst) noexcept
    {
        static constexpr uint8_t kEmptyFrameSentinel = 0u;
        const size_t flen = sketch_frame.size();
        const void* const fptr = sketch_frame.empty()
                                     ? static_cast<const void*>(&kEmptyFrameSentinel)
                                     : static_cast<const void*>(sketch_frame.data());
        size_t written = 0u;
        const ocelot_status_t st = ocelot_page_sync_build_patch(
            handle_, fptr, &flen, 1u,
            primary_lookup_fn, primary_lookup_ctx,
            patch_dst.data(), patch_dst.size(), &written);
        return {written, st};
    }

    Result<size_t> build_patch(
        std::span<const uint8_t> sketch_frames_concat,
        std::span<const size_t> frame_lengths,
        ocelot_page_lookup_fn_t primary_lookup_fn,
        void* primary_lookup_ctx,
        std::span<uint8_t> patch_dst) noexcept
    {
        size_t total = 0u;
        for (size_t flen : frame_lengths) {
            if (flen == 0u || flen > sketch_frames_concat.size() - total) {
                return {0u, OCELOT_INVALID_SIZE};
            }
            total += flen;
        }
        size_t written = 0u;
        const ocelot_status_t st = ocelot_page_sync_build_patch(
            handle_,
            frame_lengths.empty() ? nullptr : sketch_frames_concat.data(),
            frame_lengths.empty() ? nullptr : frame_lengths.data(),
            frame_lengths.size(),
            primary_lookup_fn, primary_lookup_ctx,
            patch_dst.data(), patch_dst.size(), &written);
        return {written, st};
    }

    Result<size_t> build_patch(
        std::span<const std::span<const uint8_t>> sketch_frames,
        ocelot_page_lookup_fn_t primary_lookup_fn,
        void* primary_lookup_ctx,
        std::span<uint8_t> patch_dst) noexcept
    {
        if (sketch_frames.empty()) {
            size_t written = 0u;
            const ocelot_status_t st = ocelot_page_sync_build_patch(
                handle_, nullptr, nullptr, 0u,
                primary_lookup_fn, primary_lookup_ctx,
                patch_dst.data(), patch_dst.size(), &written);
            return {written, st};
        }
        if (sketch_frames.size() == 1u) {
            return build_patch(sketch_frames[0], primary_lookup_fn, primary_lookup_ctx, patch_dst);
        }
        size_t total_bytes = 0u;
        for (const auto& f : sketch_frames) {
            if (f.empty() || f.size() > SIZE_MAX - total_bytes) {
                return {0u, OCELOT_INVALID_SIZE};
            }
            total_bytes += f.size();
        }
        if (sketch_frames.size() > SIZE_MAX / sizeof(size_t)) {
            return {0u, OCELOT_INVALID_SIZE};
        }
        const size_t lens_bytes = sketch_frames.size() * sizeof(size_t);
        if (total_bytes > SIZE_MAX - lens_bytes) {
            return {0u, OCELOT_INVALID_SIZE};
        }
        const ocelot_allocator_t alloc = system_allocator();
        void* raw_scratch = alloc.alloc(alloc.ctx, lens_bytes + total_bytes, alignof(size_t));
        if (!raw_scratch) return {0u, OCELOT_CAPACITY};
        size_t* flens = static_cast<size_t*>(raw_scratch);
        uint8_t* concat = reinterpret_cast<uint8_t*>(flens + sketch_frames.size());
        size_t pos = 0u;
        for (size_t i = 0u; i < sketch_frames.size(); ++i) {
            flens[i] = sketch_frames[i].size();
            std::memcpy(concat + pos, sketch_frames[i].data(), flens[i]);
            pos += flens[i];
        }
        size_t written = 0u;
        const ocelot_status_t st = ocelot_page_sync_build_patch(
            handle_, concat, flens, sketch_frames.size(),
            primary_lookup_fn, primary_lookup_ctx,
            patch_dst.data(), patch_dst.size(), &written);
        alloc.free(alloc.ctx, raw_scratch);
        return {written, st};
    }

    Result<PageResultView> apply(
        std::span<const uint8_t> wire_data,
        ocelot_page_lookup_fn_t replica_lookup_fn,
        void* replica_lookup_ctx) & noexcept
    {
        ocelot_page_result_t raw_r{};
        const ocelot_status_t st = ocelot_page_sync_apply(
            handle_, wire_data.data(), wire_data.size(),
            replica_lookup_fn, replica_lookup_ctx, &raw_r);
        if (st != OCELOT_OK) return {PageResultView{}, st};
        PageResultView out{};
        out.actions = {raw_r.actions, raw_r.action_count};
        out.healed_pages = {
            raw_r.healed_pages,
            raw_r.healed_pages ? (raw_r.healed_count * static_cast<size_t>(page_bytes_)) : 0u
        };
        out.healed_count = raw_r.healed_count;
        out.deleted_count = raw_r.deleted_count;
        out.needs_full_fetch = {raw_r.needs_full_fetch, raw_r.needs_full_fetch_count};
        out.page_bytes = page_bytes_;
        return {out, OCELOT_OK};
    }
    Result<PageResultView> apply(std::span<const uint8_t>, ocelot_page_lookup_fn_t, void*) && = delete;

    ocelot_page_sync_t*       raw() & noexcept { return handle_; }
    const ocelot_page_sync_t* raw() const & noexcept { return handle_; }
    ocelot_page_sync_t*       raw() && = delete;
    const ocelot_page_sync_t* raw() const && = delete;

private:
    explicit constexpr PageSync(ocelot_page_sync_t* h, uint32_t pb, bool owned) noexcept
        : handle_(h), page_bytes_(pb), owned_(owned) {}
    void reset_handle() noexcept {
        if (handle_ && owned_) {
            ocelot_page_sync_destroy(handle_);
        }
        handle_     = nullptr;
        page_bytes_ = 4096u;
        owned_      = false;
    }
    ocelot_page_sync_t* handle_{nullptr};
    uint32_t            page_bytes_{4096u};
    bool                owned_{false};
};

} // namespace v1
namespace v2 = v1;
} // namespace ocelot

#endif /* OCELOT_HPP */
