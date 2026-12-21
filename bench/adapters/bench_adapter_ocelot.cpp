/*
 * Ocelot Native Zero-FFI Benchmark Adapter (`bench/adapters/bench_adapter_ocelot.cpp`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Consumes canonical `OCELOT01` binary workloads and emits unified schema-v1 JSONL records
 * (`validate_results.py` clean) across all 4 production profiles + Phase-0 ablations:
 *   - `pair3_aes`             : 3-core degree-2 PAIR3 (21B/37B/69B), AES-128-MMO, beta=1.50 (unknown-d streaming)
 *   - `pair3_sip`             : 3-core degree-2 PAIR3, SipHash-2-4-128, beta=1.50 (unknown-d streaming)
 *   - `pair3_20b_aes`         : 3-core degree-2 PAIR3_20B (20B packed tag24 on 4B/8B), AES-128-MMO
 *   - `pair3_pkt0_aes`        : Packet-0 256B PinSketch (d<=32 1-RTT) + PAIR3 rateless escalation, AES-128-MMO
 *   - `pair3_pkt0_sip`        : Packet-0 256B PinSketch + PAIR3 rateless escalation, SipHash-2-4-128
 *   - `pair3_beta120_aes`     : PAIR3 with beta=1.20 Q24 skip schedule, AES-128-MMO
 *   - `pair3_beta162_aes`     : PAIR3 with beta=1.62 Q24 skip schedule, AES-128-MMO
 *   - `pair3_harmonic_aes`    : PAIR3 with beta=2.00 exact Yang isqrt schedule, AES-128-MMO
 *   - `singleton_s3_aes`      : 2-core SINGLETON (13B/24B/40B) + global S_3 2-key escape, AES-128-MMO, beta=1.62
 *   - `singleton_s3_sip`      : 2-core SINGLETON + global S_3 2-key escape, SipHash-2-4-128, beta=1.62
 *   - `singleton_nos3_aes`    : 2-core SINGLETON without S_3 escape, AES-128-MMO, beta=1.62
 *   - `singleton_harmonic_sip`: 2-core SINGLETON with beta=2.00 Yang harmonic schedule, SipHash-2-4-128
 *   - `pair3_prefix_aes`      : Matched fixed-prefix PAIR3 1-frame sketch (apples-to-apples vs riblt_go/sketch)
 *   - `singleton_prefix_aes`  : Matched fixed-prefix SINGLETON+S3 1-frame sketch
 *   Append `@scalar`, `@ssse3`, `@avx2`, `@avx2_gfni`, `@avx512`, or `@avx512_gfni_vaes` to force ISA!
 */

#include "../common/measurement.h"
#include "../common/workload.h"
#include "ocelot.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <new>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace ocelot_bench;

/* Hot-path zero-allocation tracker */
static thread_local int g_bench_hot_guard = 0;
static std::atomic<uint64_t> g_bench_hot_allocs{0};

struct BenchHotGuard {
    BenchHotGuard() noexcept { ++g_bench_hot_guard; }
    ~BenchHotGuard() noexcept { --g_bench_hot_guard; }
};

#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_BENCH_ALLOC_NOINLINE __attribute__((noinline))
#else
#  define OCELOT_BENCH_ALLOC_NOINLINE
#endif

OCELOT_BENCH_ALLOC_NOINLINE void* operator new(std::size_t sz) {
    if (g_bench_hot_guard > 0) g_bench_hot_allocs.fetch_add(1, std::memory_order_relaxed);
    void* p = std::malloc(sz ? sz : 1u);
    if (!p) throw std::bad_alloc();
    return p;
}
OCELOT_BENCH_ALLOC_NOINLINE void* operator new[](std::size_t sz) {
    if (g_bench_hot_guard > 0) g_bench_hot_allocs.fetch_add(1, std::memory_order_relaxed);
    void* p = std::malloc(sz ? sz : 1u);
    if (!p) throw std::bad_alloc();
    return p;
}
OCELOT_BENCH_ALLOC_NOINLINE void operator delete(void* p) noexcept { std::free(p); }
OCELOT_BENCH_ALLOC_NOINLINE void operator delete[](void* p) noexcept { std::free(p); }
OCELOT_BENCH_ALLOC_NOINLINE void operator delete(void* p, std::size_t) noexcept { std::free(p); }
OCELOT_BENCH_ALLOC_NOINLINE void operator delete[](void* p, std::size_t) noexcept { std::free(p); }

namespace {

struct AlignedArena {
    void*  ptr = nullptr;
    size_t bytes = 0;

    void ensure(size_t need) {
        const size_t aligned_need = (need + 63u) & ~size_t(63u);
        if (aligned_need <= bytes && ptr) return;
        std::free(ptr);
        ptr = nullptr;
        bytes = aligned_need ? aligned_need : 64u;
        if (posix_memalign(&ptr, 64u, bytes) != 0 || !ptr) {
            throw std::bad_alloc();
        }
    }
    ~AlignedArena() { std::free(ptr); }
};

/* Persistent low-overhead std::thread pool for `--threads > 1` (bound `ocelot_exec_t` executor) */
class PersistentThreadPool {
public:
    explicit PersistentThreadPool(uint32_t n_threads) : n_threads_(n_threads) {
        if (n_threads_ <= 1u) return;
        workers_.reserve(n_threads_ - 1u);
        for (uint32_t t = 1u; t < n_threads_; ++t) {
            workers_.emplace_back([this, t]() { worker_loop(t); });
        }
        /* R2-P1-13 + R3-P1-1 negative control: dispatch across all n_threads_ workers so every worker
         * acknowledges the probe epoch cleanly; stop & join workers before throwing on failure. */
        const uint64_t saved = g_bench_hot_allocs.exchange(0u, std::memory_order_acq_rel);
        {
            BenchHotGuard probe_hg;
            run(n_threads_, [](void*, uint32_t tid, uint32_t) noexcept {
                if (tid == 1u) {
                    char* volatile p = new char[16];
                    delete[] p;
                }
            }, nullptr);
        }
        const uint64_t detected = g_bench_hot_allocs.exchange(saved, std::memory_order_acq_rel);
        if (detected == 0u) {
            stop_.store(true, std::memory_order_release);
            epoch_.fetch_add(1u, std::memory_order_acq_rel);
            for (auto& w : workers_) {
                if (w.joinable()) w.join();
            }
            throw std::runtime_error("BenchHotGuard worker-thread allocation negative control failed");
        }
    }
    ~PersistentThreadPool() {
        if (n_threads_ <= 1u) return;
        stop_.store(true, std::memory_order_release);
        epoch_.fetch_add(1u, std::memory_order_acq_rel);
        for (auto& w : workers_) w.join();
    }

    static void dispatch_cb(void* raw_pool, uint32_t num_threads, ocelot_task_fn_t fn, void* ctx) {
        static_cast<PersistentThreadPool*>(raw_pool)->run(num_threads, fn, ctx);
    }

    void run(uint32_t num_threads, ocelot_task_fn_t fn, void* ctx) {
        const uint32_t eff = std::min(num_threads, n_threads_);
        if (eff <= 1u) {
            fn(ctx, 0u, 1u);
            return;
        }
        task_fn_ = fn;
        task_ctx_ = ctx;
        active_threads_ = eff;
        task_hot_guard_ = (g_bench_hot_guard > 0);
        done_count_.store(0u, std::memory_order_relaxed);
        epoch_.fetch_add(1u, std::memory_order_acq_rel);

        fn(ctx, 0u, eff);

        /* R3-P1-1: Wait for ALL (n_threads_ - 1) workers to acknowledge this epoch before
         * returning and permitting the next dispatch to overwrite task_fn_/task_ctx_/active_threads_. */
        while (done_count_.load(std::memory_order_acquire) < (n_threads_ - 1u)) {
            std::this_thread::yield();
        }
    }

private:
    void worker_loop(uint32_t tid) {
        uint64_t seen = 0u;
        for (;;) {
            uint64_t cur = epoch_.load(std::memory_order_acquire);
            while (cur == seen) {
                std::this_thread::yield();
                cur = epoch_.load(std::memory_order_acquire);
            }
            seen = cur;
            if (stop_.load(std::memory_order_acquire)) return;
            if (tid < active_threads_) {
                if (task_hot_guard_) {
                    BenchHotGuard whg;
                    task_fn_(task_ctx_, tid, active_threads_);
                } else {
                    task_fn_(task_ctx_, tid, active_threads_);
                }
            }
            done_count_.fetch_add(1u, std::memory_order_release);
        }
    }

    uint32_t n_threads_ = 1u;
    std::vector<std::thread> workers_;
    std::atomic<uint64_t> epoch_{0};
    std::atomic<uint32_t> done_count_{0};
    std::atomic<bool> stop_{false};
    ocelot_task_fn_t task_fn_ = nullptr;
    void* task_ctx_ = nullptr;
    uint32_t active_threads_ = 1u;
    bool task_hot_guard_ = false;
};

struct ModeSpec {
    ocelot_cell_kind_t   cell_kind;
    ocelot_count_width_t count_width;
    ocelot_schedule_t    schedule;
    ocelot_prf_t         prf;
    uint16_t             flags;
    ocelot_isa_t         isa;
    bool                 fixed_prefix;
    bool                 pair3;
};

static ocelot_isa_t parse_isa_suffix(const std::string& s) {
    if (s == "auto") return OCELOT_ISA_AUTO;
    if (s == "scalar") return OCELOT_ISA_SCALAR;
    if (s == "ssse3") return OCELOT_ISA_SSSE3;
    if (s == "avx2") return OCELOT_ISA_AVX2;
    if (s == "avx2_gfni") return OCELOT_ISA_AVX2_GFNI;
    if (s == "avx512") return OCELOT_ISA_AVX512;
    if (s == "avx512_gfni_vaes" || s == "avx512_gfni") return OCELOT_ISA_AVX512_GFNI_VAES;
    if (s == "neon_v80" || s == "neon") return OCELOT_ISA_NEON_V80;
    if (s == "neon_pmull") return OCELOT_ISA_NEON_PMULL;
    if (s == "wasm_simd128" || s == "wasm") return OCELOT_ISA_WASM_SIMD128;
    throw std::invalid_argument("unknown Ocelot ISA override: " + s);
}

static ModeSpec resolve_mode(const std::string& raw_mode, uint32_t kb) {
    std::string base = raw_mode;
    ocelot_isa_t isa = OCELOT_ISA_AUTO;
    const size_t at = raw_mode.find('@');
    if (at != std::string::npos) {
        base = raw_mode.substr(0, at);
        isa = parse_isa_suffix(raw_mode.substr(at + 1));
    }

    const uint16_t pkt0_bit = (kb <= 8u) ? OCELOT_STREAM_FLAG_PINSKETCH_D32 : 0u;
    const ocelot_count_width_t tag24_cw = (kb <= 8u) ? OCELOT_COUNT_PACKED8_TAG24 : OCELOT_COUNT_PACKED8;

    if (base == "pair3_aes" || base == "default") {
        return {OCELOT_CELL_PAIR3, OCELOT_COUNT_PACKED8, OCELOT_SCHED_AUTO, OCELOT_PRF_AES128_MMO, 0u, isa, false, true};
    }
    if (base == "pair3_sip") {
        return {OCELOT_CELL_PAIR3, OCELOT_COUNT_PACKED8, OCELOT_SCHED_AUTO, OCELOT_PRF_SIPHASH24, 0u, isa, false, true};
    }
    if (base == "pair3_20b_aes") {
        return {OCELOT_CELL_PAIR3, tag24_cw, OCELOT_SCHED_AUTO, OCELOT_PRF_AES128_MMO, 0u, isa, false, true};
    }
    if (base == "pair3_pkt0_aes") {
        return {OCELOT_CELL_PAIR3, OCELOT_COUNT_PACKED8, OCELOT_SCHED_AUTO, OCELOT_PRF_AES128_MMO, pkt0_bit, isa, false, true};
    }
    if (base == "pair3_pkt0_sip") {
        return {OCELOT_CELL_PAIR3, OCELOT_COUNT_PACKED8, OCELOT_SCHED_AUTO, OCELOT_PRF_SIPHASH24, pkt0_bit, isa, false, true};
    }
    if (base == "pair3_beta120_aes") {
        return {OCELOT_CELL_PAIR3, OCELOT_COUNT_PACKED8, OCELOT_SCHED_BETA_120, OCELOT_PRF_AES128_MMO, 0u, isa, false, true};
    }
    if (base == "pair3_beta162_aes") {
        return {OCELOT_CELL_PAIR3, OCELOT_COUNT_PACKED8, OCELOT_SCHED_BETA_162, OCELOT_PRF_AES128_MMO, 0u, isa, false, true};
    }
    if (base == "pair3_harmonic_aes") {
        return {OCELOT_CELL_PAIR3, OCELOT_COUNT_PACKED8, OCELOT_SCHED_HARMONIC, OCELOT_PRF_AES128_MMO, 0u, isa, false, true};
    }
    if (base == "singleton_s3_aes") {
        return {OCELOT_CELL_SINGLETON, OCELOT_COUNT_PACKED8, OCELOT_SCHED_AUTO, OCELOT_PRF_AES128_MMO, 0u, isa, false, false};
    }
    if (base == "singleton_s3_sip") {
        return {OCELOT_CELL_SINGLETON, OCELOT_COUNT_PACKED8, OCELOT_SCHED_AUTO, OCELOT_PRF_SIPHASH24, 0u, isa, false, false};
    }
    if (base == "singleton_nos3_aes") {
        return {OCELOT_CELL_SINGLETON, OCELOT_COUNT_PACKED8, OCELOT_SCHED_AUTO, OCELOT_PRF_AES128_MMO, OCELOT_STREAM_FLAG_NO_S3_ESCAPE, isa, false, false};
    }
    if (base == "singleton_harmonic_aes") {
        return {OCELOT_CELL_SINGLETON, OCELOT_COUNT_PACKED8, OCELOT_SCHED_HARMONIC, OCELOT_PRF_AES128_MMO, 0u, isa, false, false};
    }
    if (base == "singleton_harmonic_sip") {
        return {OCELOT_CELL_SINGLETON, OCELOT_COUNT_PACKED8, OCELOT_SCHED_HARMONIC, OCELOT_PRF_SIPHASH24, 0u, isa, false, false};
    }
    if (base == "pair3_prefix_aes") {
        return {OCELOT_CELL_PAIR3, OCELOT_COUNT_PACKED8, OCELOT_SCHED_AUTO, OCELOT_PRF_AES128_MMO, 0u, isa, true, true};
    }
    if (base == "singleton_prefix_aes") {
        return {OCELOT_CELL_SINGLETON, OCELOT_COUNT_PACKED8, OCELOT_SCHED_AUTO, OCELOT_PRF_AES128_MMO, 0u, isa, true, false};
    }
    throw std::invalid_argument("unknown ocelot mode: " + raw_mode);
}

} // namespace

int main(int argc, char** argv) {
    try {
        const CliArgs args = parse_cli(argc, argv, "pair3_aes");
        const Workload w = read_workload(args.workload_path);
        const auto [want_a_only, want_b_only] = compute_ground_truth_diff(w);
        const uint32_t kb = w.header.key_bytes;
        const ModeSpec ms = resolve_mode(args.mode, kb);

        ocelot_isa_t resolved_isa = OCELOT_ISA_SCALAR;
        if (ocelot_active_isa(ms.isa, &resolved_isa) != OCELOT_OK) {
            throw std::runtime_error("requested ISA override is not supported on this CPU");
        }

        /* Pack contiguous raw key buffers OUTSIDE timed region (same as riblt_go aSyms/bSyms) */
        std::vector<uint8_t> raw_a(w.a.size() * kb);
        std::vector<uint8_t> raw_b(w.b.size() * kb);
        for (size_t i = 0; i < w.a.size(); ++i) {
            std::memcpy(raw_a.data() + i * kb, w.a[i].key.bytes.data(), kb);
        }
        for (size_t i = 0; i < w.b.size(); ++i) {
            std::memcpy(raw_b.data() + i * kb, w.b[i].key.bytes.data(), kb);
        }

        PersistentThreadPool tpool(std::max<uint32_t>(1u, args.threads));
        AlignedArena enc_arena, dec_arena, mt_arena;
        std::vector<uint8_t> wire_buf;
        std::vector<uint8_t> out_rem_buf;
        std::vector<uint8_t> out_loc_buf;
        std::vector<uint8_t> rx_hist_buf;
        std::vector<size_t>  rx_hist_offs;
        std::vector<size_t>  rx_hist_lens;

        std::vector<JsonlRecord> records;
        const uint32_t total_iters = args.warmup + args.repetitions;

        for (uint32_t iter = 0; iter < total_iters; ++iter) {
            JsonlRecord rec{};
            rec.run_id = args.run_id;
            rec.implementation = "ocelot";
            rec.revision = "OCELOT_1.0";
            rec.mode = args.mode;
            rec.profile = args.profile;
            rec.host = current_hostname();
            rec.architecture = current_arch();
            rec.threads = std::max<uint32_t>(1u, args.threads);
            rec.trial = args.trial;
            rec.repetition = (iter >= args.warmup) ? (iter - args.warmup) : 0u;
            rec.seed = w.header.trial_seed;
            rec.workload_sha256 = w.sha256_hex;
            rec.distribution = distribution_name(w.header.distribution_id);
            rec.n_a = w.a.size();
            rec.n_b = w.b.size();
            rec.d = want_a_only.size() + want_b_only.size();
            rec.key_bytes = kb;
            rec.short_id_bits = kb * 8u;

            /*
             * Unknown-d rateless mode starts with a fixed 2,048-cell L2-resident prefix (ZERO oracle d!)
             * and only extends (`m *= 4`) if unknown d exceeds ~3,000 (PAIR3) / ~1,500 (SINGLETON).
             * Fixed-prefix mode matches riblt_go/sketch & riblet/fixed_prefix sizing.
             */
            uint32_t m_cells = 2048u;
            if (ms.fixed_prefix) {
                const double mult = ms.pair3 ? 0.74 : 1.42;
                const uint64_t d_ref = std::max<uint64_t>(1u, rec.d);
                m_cells = static_cast<uint32_t>(std::max<uint64_t>(
                    16u, static_cast<uint64_t>(std::ceil(mult * static_cast<double>(d_ref))) + 12u));
            } else {
                const uint64_t n_max = std::max<uint64_t>(w.a.size(), w.b.size());
                if (n_max <= 512u) m_cells = 512u;
            }

            g_bench_hot_allocs.store(0ULL, std::memory_order_relaxed);
            bool solved = false;
            std::vector<Key> got_a_only, got_b_only;
            uint32_t prev_sent = 0u;
            size_t rx_hist_bytes = 0u;
            size_t rx_hist_count = 0u;

            for (int attempt = 0; attempt < 6; ++attempt) {
                if (attempt > 0) {
                    rec.extensions += 1;
                    rec.bytes_b_to_a += 8;
                    m_cells *= (ms.fixed_prefix ? 2u : 4u);
                }

                ocelot_stream_config_t cfg{};
                cfg.key_bytes   = static_cast<uint8_t>(kb);
                cfg.cell_kind   = static_cast<uint8_t>(ms.cell_kind);
                cfg.count_width = static_cast<uint8_t>(ms.count_width);
                cfg.schedule    = static_cast<uint8_t>(ms.schedule);
                cfg.prf         = static_cast<uint8_t>(ms.prf);
                cfg.isa         = static_cast<uint8_t>(ms.isa);
                cfg.flags       = ms.flags;
                const bool small_pkt0 = ((ms.flags & OCELOT_STREAM_FLAG_PINSKETCH_D32) != 0u) && (w.b.size() <= 16384u);
                cfg.max_keys    = 0u;
                cfg.max_cells   = m_cells;
                cfg.max_diff    = std::max<uint32_t>(m_cells * 2u, 64u);
                std::memcpy(cfg.session_id, &w.header.trial_seed, 8u);
                const uint64_t attempt_tag = ms.fixed_prefix ? static_cast<uint64_t>(attempt) : 0ULL;
                std::memcpy(cfg.session_id + 8u, &attempt_tag, 8u);

                ocelot_stream_config_t dec_sz_cfg = cfg;
                if (small_pkt0) dec_sz_cfg.max_keys = static_cast<uint32_t>(w.b.size() + 8u);

                ocelot_stream_plan_t eplan{}, dplan{};
                size_t frame_bound = 0u;
                if (ocelot_stream_plan(&cfg, rec.threads, &eplan) != OCELOT_OK ||
                    ocelot_stream_plan(&dec_sz_cfg, 1u, &dplan) != OCELOT_OK ||
                    ocelot_stream_frame_bytes(&eplan, 0u, m_cells, &frame_bound) != OCELOT_OK) {
                    throw std::runtime_error("ocelot workspace sizing failed");
                }
                const size_t enc_ws = eplan.encoder_workspace_bytes;
                const size_t dec_ws = dplan.decoder_workspace_bytes;
                const size_t enc_mt = eplan.encoder_scratch_bytes;

                enc_arena.ensure(enc_ws);
                dec_arena.ensure(dec_ws);
                if (rec.threads > 1u) {
                    mt_arena.ensure(enc_mt ? enc_mt : 64u);
                }
                wire_buf.resize(frame_bound);
                out_rem_buf.resize(static_cast<size_t>(cfg.max_diff) * kb);
                out_loc_buf.resize(static_cast<size_t>(cfg.max_diff) * kb);
                if (!ms.fixed_prefix) {
                    const size_t max_frames_cap = static_cast<size_t>(m_cells / 8u) + 32u;
                    const size_t max_hist_bytes = frame_bound + max_frames_cap * 32u;
                    if (rx_hist_buf.size() < max_hist_bytes) rx_hist_buf.resize(max_hist_bytes);
                    if (rx_hist_offs.size() < max_frames_cap) rx_hist_offs.resize(max_frames_cap);
                    if (rx_hist_lens.size() < max_frames_cap) rx_hist_lens.resize(max_frames_cap);
                }
                rec.allocator_peak_bytes = enc_ws + dec_ws + ((rec.threads > 1u) ? enc_mt : 0u);

                const bool use_enc_mt = (rec.threads > 1u && w.a.size() >= 64u);
                const ocelot_exec_t enc_exec = {
                    rec.threads, PersistentThreadPool::dispatch_cb, &tpool, mt_arena.ptr, mt_arena.bytes
                };

                ocelot_stream_encoder_t* enc = nullptr;
                ocelot_stream_decoder_t* dec = nullptr;

                {
                    BenchHotGuard hg;

                    const int64_t t0 = now_ns();
                    if (ocelot_stream_encoder_init(&cfg, enc_arena.ptr, enc_arena.bytes,
                                                   use_enc_mt ? &enc_exec : nullptr, &enc) != OCELOT_OK) {
                        throw std::runtime_error("ocelot_stream_encoder_init failed");
                    }
                    if (ocelot_stream_encoder_ingest_batch(
                            enc, raw_a.empty() ? nullptr : raw_a.data(), w.a.size()) != OCELOT_OK) {
                        throw std::runtime_error("ocelot_stream_encoder_ingest_batch failed");
                    }
                    const int64_t t1 = now_ns();

                    ocelot_stream_config_t dec_cfg = cfg;
                    if (small_pkt0) dec_cfg.max_keys = static_cast<uint32_t>(w.b.size() + 8u);
                    if (ocelot_stream_decoder_init(&dec_cfg, dec_arena.ptr, dec_arena.bytes, nullptr, &dec) != OCELOT_OK) {
                        throw std::runtime_error("ocelot_stream_decoder_init failed");
                    }
                    if (ocelot_stream_decoder_ingest_local_batch(
                            dec, raw_b.empty() ? nullptr : raw_b.data(), w.b.size()) != OCELOT_OK) {
                        throw std::runtime_error("ocelot_stream_decoder_ingest_local_batch failed");
                    }
                    const int64_t t2 = now_ns();

                    rec.build_a_ns += (t1 - t0);
                    rec.build_b_ns += (t2 - t1);
                    rec.cells_generated += m_cells;

                    auto poll_stream = [&](ocelot_stream_decoder_t* d) -> ocelot_status_t {
                        ocelot_progress_t prog{};
                        const ocelot_status_t st = ocelot_stream_decoder_poll(d, UINT32_MAX, 0u, &prog);
                        if (st == OCELOT_EXHAUSTED || st == OCELOT_STALLED) return st;
                        if (st != OCELOT_OK) {
                            throw std::runtime_error(std::string("ocelot_stream_decoder_poll failed: ") + ocelot_status_string(st));
                        }
                        return (prog.kind == OCELOT_PROGRESS_VERIFIED) ? OCELOT_OK : OCELOT_NEED_MORE;
                    };

                    if (ms.fixed_prefix) {
                        size_t written = 0u;
                        const int64_t ts0 = now_ns();
                        if (ocelot_stream_encoder_emit_cells(enc, 0u, m_cells, wire_buf.data(), wire_buf.size(), &written) != OCELOT_OK) {
                            throw std::runtime_error("ocelot_stream_encoder_emit_cells failed");
                        }
                        const int64_t ts1 = now_ns();

                        if (ocelot_stream_decoder_ingest_frame(dec, wire_buf.data(), written) != OCELOT_OK) {
                            throw std::runtime_error("ocelot_stream_decoder_ingest_frame failed");
                        }
                        const int64_t td1 = now_ns();

                        const ocelot_status_t pst = poll_stream(dec);
                        const int64_t tp1 = now_ns();

                        rec.serialize_ns += (ts1 - ts0);
                        rec.deserialize_ns += (td1 - ts1);
                        rec.decode_ns += (tp1 - td1);
                        rec.cells_transmitted += m_cells;
                        rec.cells_consumed += m_cells;
                        rec.bytes_a_to_b += written;
                        rec.round_trips += 1;

                        if (pst == OCELOT_OK) solved = true;
                    } else {
                        const uint32_t cont_batch = (kb == 4u) ? 8u : 16u;
                        const uint32_t p0_cells = std::min<uint32_t>(OCELOT_STREAM_PACKET0_CELLS, m_cells);
                        uint32_t sent = prev_sent;
                        size_t written = 0u;
                        ocelot_status_t pst = OCELOT_NEED_MORE;

                        if (sent == 0u) {
                            const int64_t ts0 = now_ns();
                            if (ocelot_stream_encoder_emit_cells(enc, 0u, p0_cells, wire_buf.data(), wire_buf.size(), &written) != OCELOT_OK) {
                                throw std::runtime_error("emit packet0 failed");
                            }
                            const int64_t ts1 = now_ns();
                            if (ocelot_stream_decoder_ingest_frame(dec, wire_buf.data(), written) != OCELOT_OK) {
                                throw std::runtime_error("ingest packet0 failed");
                            }
                            const int64_t td1 = now_ns();
                            pst = poll_stream(dec);
                            const int64_t tp1 = now_ns();

                            std::memcpy(rx_hist_buf.data() + rx_hist_bytes, wire_buf.data(), written);
                            rx_hist_offs[rx_hist_count] = rx_hist_bytes;
                            rx_hist_lens[rx_hist_count] = written;
                            rx_hist_bytes += written;
                            ++rx_hist_count;

                            rec.serialize_ns += (ts1 - ts0);
                            rec.deserialize_ns += (td1 - ts1);
                            rec.decode_ns += (tp1 - td1);
                            rec.cells_transmitted += p0_cells;
                            rec.cells_consumed += p0_cells;
                            rec.bytes_a_to_b += written;
                            sent = p0_cells;
                        } else {
                            const int64_t tr0 = now_ns();
                            for (size_t fi = 0u; fi < rx_hist_count; ++fi) {
                                if (ocelot_stream_decoder_ingest_frame(
                                        dec, rx_hist_buf.data() + rx_hist_offs[fi], rx_hist_lens[fi]) != OCELOT_OK) {
                                    throw std::runtime_error("replay prefix frame failed");
                                }
                            }
                            const int64_t tr1 = now_ns();
                            rec.deserialize_ns += (tr1 - tr0);
                        }

                        while (pst == OCELOT_NEED_MORE && sent < m_cells) {
                            const uint32_t batch = std::min<uint32_t>(cont_batch, m_cells - sent);
                            const int64_t cs0 = now_ns();
                            if (ocelot_stream_encoder_emit_cells(enc, sent, batch, wire_buf.data(), wire_buf.size(), &written) != OCELOT_OK) {
                                throw std::runtime_error("emit cont failed");
                            }
                            const int64_t cs1 = now_ns();
                            if (ocelot_stream_decoder_ingest_frame(dec, wire_buf.data(), written) != OCELOT_OK) {
                                throw std::runtime_error("ingest cont failed");
                            }
                            const int64_t cd1 = now_ns();
                            pst = poll_stream(dec);
                            const int64_t cp1 = now_ns();

                            std::memcpy(rx_hist_buf.data() + rx_hist_bytes, wire_buf.data(), written);
                            rx_hist_offs[rx_hist_count] = rx_hist_bytes;
                            rx_hist_lens[rx_hist_count] = written;
                            rx_hist_bytes += written;
                            ++rx_hist_count;

                            rec.serialize_ns += (cs1 - cs0);
                            rec.deserialize_ns += (cd1 - cs1);
                            rec.decode_ns += (cp1 - cd1);
                            rec.cells_transmitted += batch;
                            rec.cells_consumed += batch;
                            rec.bytes_a_to_b += written;
                            sent += batch;
                        }
                        prev_sent = sent;
                        rec.round_trips += 1;
                        if (pst == OCELOT_OK) {
                            if (sent > p0_cells) rec.bytes_b_to_a += 8;
                            solved = true;
                        }
                    }

                    if (solved) {
                        const int64_t tv0 = now_ns();
                        size_t nr = 0u, nl = 0u;
                        if (ocelot_stream_decoder_extract_diff(
                                dec, out_rem_buf.data(), cfg.max_diff, out_loc_buf.data(), cfg.max_diff, &nr, &nl) != OCELOT_OK) {
                            throw std::runtime_error("ocelot_stream_decoder_extract_diff failed");
                        }
                        rec.verify_ns += (now_ns() - tv0);

                        if (!w.churn.empty()) {
                            int64_t ins_ns = 0, del_ns = 0;
                            uint64_t ins_c = 0, del_c = 0;
                            for (const auto& op : w.churn) {
                                if (op.operation == 0) {
                                    const int64_t c0 = now_ns();
                                    if (ocelot_stream_encoder_add_key(enc, op.key.bytes.data()) != OCELOT_OK) {
                                        throw std::runtime_error("ocelot_stream_encoder_add_key failed");
                                    }
                                    ins_ns += (now_ns() - c0);
                                    ++ins_c;
                                } else {
                                    const int64_t c0 = now_ns();
                                    if (ocelot_stream_encoder_remove_key(enc, op.key.bytes.data()) != OCELOT_OK) {
                                        throw std::runtime_error("ocelot_stream_encoder_remove_key failed");
                                    }
                                    del_ns += (now_ns() - c0);
                                    ++del_c;
                                }
                            }
                            rec.insert_ns = ins_ns;
                            rec.delete_ns = del_ns;
                            rec.insert_count = ins_c; rec.delete_count = del_c;
                        }
                    }
                } /* end BenchHotGuard */

                if (solved) {
                    ocelot_diff_view_t dv{};
                    if (ocelot_stream_decoder_diff_view(dec, &dv) != OCELOT_OK) {
                        throw std::runtime_error("ocelot_stream_decoder_diff_view failed");
                    }
                    const size_t nr = dv.remote_only.count;
                    const size_t nl = dv.local_only.count;
                    got_a_only.resize(nr);
                    got_b_only.resize(nl);
                    for (size_t i = 0; i < nr; ++i) {
                        got_a_only[i].len = static_cast<uint8_t>(kb);
                        std::memcpy(got_a_only[i].bytes.data(), out_rem_buf.data() + i * kb, kb);
                    }
                    for (size_t i = 0; i < nl; ++i) {
                        got_b_only[i].len = static_cast<uint8_t>(kb);
                        std::memcpy(got_b_only[i].bytes.data(), out_loc_buf.data() + i * kb, kb);
                    }
                    break;
                }
            }

            rec.hot_allocations = g_bench_hot_allocs.load(std::memory_order_relaxed);
            rec.application_bytes = (got_a_only.size() + got_b_only.size()) * kb;

            if (solved && rec.hot_allocations.value_or(1) == 0ULL &&
                verify_exact_diff(got_a_only, got_b_only, want_a_only, want_b_only)) {
                rec.status = "ok";
                rec.verification = "exact_match";
            } else if (!solved) {
                rec.status = "decode_failed";
                rec.verification = "failed";
            } else {
                rec.status = "silent_mismatch";
                rec.verification = "mismatch";
            }
            rec.peak_rss_bytes = peak_rss_bytes();
            if (iter >= args.warmup) records.push_back(rec);
        }

        emit_jsonl(args.output_path, records);
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "ocelot adapter error: " << e.what() << "\n";
        return 1;
    }
}
