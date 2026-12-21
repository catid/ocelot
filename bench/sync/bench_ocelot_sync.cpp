/*
 * Ocelot One-Way Rateless Sync (`ocelot_sync_*`, `OCSY` 1.0) Performance, Wire & Memory Benchmark
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Reports separated memory boundaries (engine decoder arena, local sketch/encoder arena,
 * owned membership index, and external MT worker scratch) and separated wire metrics
 * (transmitted datagram bytes, useful consumed-prefix bytes, final-frame padding, consumed bits).
 */

#include "ocelot.h"
#include "sync_dataset.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

namespace {

struct AlignedArena {
    void* raw = nullptr;
    uint8_t* ptr = nullptr;
    size_t cap = 0u;

    void resize(size_t bytes) {
        if (bytes <= cap && ptr != nullptr) return;
        std::free(raw);
        cap = bytes;
        raw = std::malloc(bytes + 64u);
        if (!raw) std::abort();
        ptr = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(raw) + 63u) & ~uintptr_t(63u));
    }
    ~AlignedArena() { std::free(raw); }
};

class PersistentBenchPool {
public:
    explicit PersistentBenchPool(uint32_t max_workers) : n_workers_(max_workers > 1u ? max_workers - 1u : 0u) {
        workers_.reserve(n_workers_);
        for (uint32_t i = 0u; i < n_workers_; ++i) {
            workers_.emplace_back([this, wid = i + 1u]() { worker_loop(wid); });
        }
    }

    ~PersistentBenchPool() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
            ++epoch_;
        }
        cv_start_.notify_all();
        for (auto& t : workers_) t.join();
    }

    static void dispatch_cb(void* ctx, uint32_t num_threads, ocelot_task_fn_t fn, void* task_ctx) {
        static_cast<PersistentBenchPool*>(ctx)->run(num_threads, fn, task_ctx);
    }

private:
    void run(uint32_t num_threads, ocelot_task_fn_t fn, void* task_ctx) {
        if (num_threads <= 1u) {
            fn(task_ctx, 0u, 1u);
            return;
        }
        const uint32_t helpers = num_threads - 1u;
        {
            std::lock_guard<std::mutex> lk(mu_);
            fn_ = fn;
            task_ctx_ = task_ctx;
            active_threads_ = num_threads;
            rem_.store(helpers, std::memory_order_release);
            ++epoch_;
        }
        cv_start_.notify_all();
        fn(task_ctx, 0u, num_threads);
        if (rem_.load(std::memory_order_acquire) != 0u) {
            std::unique_lock<std::mutex> lk(mu_done_);
            cv_done_.wait(lk, [this]() { return rem_.load(std::memory_order_acquire) == 0u; });
        }
    }

    void worker_loop(uint32_t wid) {
        uint64_t seen = 0ULL;
        for (;;) {
            ocelot_task_fn_t fn = nullptr;
            void* tctx = nullptr;
            uint32_t nt = 1u;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_start_.wait(lk, [&]() { return epoch_ != seen; });
                seen = epoch_;
                if (stop_) return;
                if (wid >= active_threads_) continue;
                fn = fn_;
                tctx = task_ctx_;
                nt = active_threads_;
            }
            fn(tctx, wid, nt);
            if (rem_.fetch_sub(1u, std::memory_order_acq_rel) == 1u) {
                std::lock_guard<std::mutex> lk(mu_done_);
                cv_done_.notify_one();
            }
        }
    }

    uint32_t n_workers_ = 0u;
    std::vector<std::thread> workers_;
    std::mutex mu_;
    std::mutex mu_done_;
    std::condition_variable cv_start_;
    std::condition_variable cv_done_;
    uint64_t epoch_ = 0ULL;
    bool stop_ = false;
    uint32_t active_threads_ = 1u;
    ocelot_task_fn_t fn_ = nullptr;
    void* task_ctx_ = nullptr;
    std::atomic<uint32_t> rem_{0u};
};

static const char* isa_label(ocelot_isa_t isa) {
    switch (isa) {
        case OCELOT_ISA_SCALAR:           return "SCALAR";
        case OCELOT_ISA_SSSE3:            return "SSSE3";
        case OCELOT_ISA_AVX2:             return "AVX2";
        case OCELOT_ISA_AVX2_GFNI:        return "AVX2_GFNI";
        case OCELOT_ISA_AVX512:           return "AVX512";
        case OCELOT_ISA_AVX512_GFNI_VAES: return "AVX512_GFNI_VAES";
        case OCELOT_ISA_NEON_V80:         return "NEON_V80";
        case OCELOT_ISA_NEON_PMULL:       return "NEON_PMULL";
        case OCELOT_ISA_WASM_SIMD128:     return "WASM_SIMD128";
        default:                          return "AUTO";
    }
}

static bool parse_u32_strict(const char* s, uint32_t& out) {
    if (!s || *s == '\0' || *s == '-' || *s == '+') return false;
    errno = 0;
    char* end = nullptr;
    const unsigned long v = std::strtoul(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v > UINT32_MAX) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

static bool sync_isa_supported(ocelot_isa_t cand) {
    ocelot_sync_config_t probe{};
    probe.key_bytes    = 8u;
    probe.orientation  = static_cast<uint8_t>(OCELOT_ORIENT_MOD4);
    probe.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
    probe.head_moments = 12u;
    probe.isa          = static_cast<uint8_t>(cand);
    probe.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
    probe.mtu_bytes    = OCELOT_SYNC_DEFAULT_MTU;
    probe.max_diff     = 16u;
    probe.session_id[0] = 0x01u;
    ocelot_sync_plan_t pl{};
    return ocelot_sync_plan(&probe, 1u, &pl) == OCELOT_OK;
}

static bool resolve_sync_active_isa(ocelot_isa_t requested, ocelot_isa_t& active_out) {
    if (requested != OCELOT_ISA_AUTO) {
        if (!sync_isa_supported(requested)) return false;
        active_out = requested;
        return true;
    }
    const char* env_force = std::getenv("OCELOT_FORCE_ISA");
    if (env_force && env_force[0] != '\0') {
        char* end = nullptr;
        const long v = std::strtol(env_force, &end, 10);
        if (end && *end == '\0' && v >= 1L && v <= 9L) {
            const ocelot_isa_t forced = static_cast<ocelot_isa_t>(v);
            if (!sync_isa_supported(forced)) return false;
            active_out = forced;
            return true;
        }
    }
    static const ocelot_isa_t kOrder[] = {
        OCELOT_ISA_AVX512_GFNI_VAES,
        OCELOT_ISA_AVX512,
        OCELOT_ISA_AVX2_GFNI,
        OCELOT_ISA_AVX2,
        OCELOT_ISA_SSSE3,
        OCELOT_ISA_NEON_PMULL,
        OCELOT_ISA_NEON_V80,
        OCELOT_ISA_WASM_SIMD128,
        OCELOT_ISA_SCALAR
    };
    for (ocelot_isa_t cand : kOrder) {
        if (sync_isa_supported(cand)) {
            active_out = cand;
            return true;
        }
    }
    return false;
}

} // namespace

int main(int argc, char** argv) {
    uint32_t n_base = 100000u;
    uint32_t key_bytes = 8u;
    uint32_t threads = 1u;
    uint32_t reps = 5u;
    uint32_t mtu_bytes = 1408u;
    uint32_t remote_pct = 50u;
    uint32_t max_diff_cli = OCELOT_SYNC_MAX_DIFF;
    bool stateless = false;
    bool owned = false;
    bool g24 = false;
    bool quick = false;
    bool oracle_schedule = false;
    bool has_only_d = false;
    uint32_t only_d = 0u;
    ocelot_isa_t isa_override = OCELOT_ISA_AUTO;
    const char* out_jsonl = nullptr;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--n") == 0) {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], n_base)) {
                std::fprintf(stderr, "Invalid --n value\n");
                return 2;
            }
        } else if (std::strcmp(argv[i], "--key-bytes") == 0) {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], key_bytes)) {
                std::fprintf(stderr, "Invalid --key-bytes value\n");
                return 2;
            }
        } else if (std::strcmp(argv[i], "--threads") == 0) {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], threads)) {
                std::fprintf(stderr, "Invalid --threads value\n");
                return 2;
            }
        } else if (std::strcmp(argv[i], "--reps") == 0) {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], reps)) {
                std::fprintf(stderr, "Invalid --reps value\n");
                return 2;
            }
        } else if (std::strcmp(argv[i], "--mtu") == 0) {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], mtu_bytes)) {
                std::fprintf(stderr, "Invalid --mtu value\n");
                return 2;
            }
        } else if (std::strcmp(argv[i], "--remote-pct") == 0) {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], remote_pct)) {
                std::fprintf(stderr, "Invalid --remote-pct value\n");
                return 2;
            }
        } else if (std::strcmp(argv[i], "--max-diff") == 0) {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], max_diff_cli)) {
                std::fprintf(stderr, "Invalid --max-diff value\n");
                return 2;
            }
        } else if (std::strcmp(argv[i], "--stateless") == 0) {
            stateless = true;
        } else if (std::strcmp(argv[i], "--owned") == 0) {
            owned = true;
        } else if (std::strcmp(argv[i], "--g24") == 0) {
            g24 = true;
        } else if (std::strcmp(argv[i], "--quick") == 0) {
            quick = true;
        } else if (std::strcmp(argv[i], "--only-d") == 0) {
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], only_d)) {
                std::fprintf(stderr, "Invalid --only-d value\n");
                return 2;
            }
            has_only_d = true;
        } else if (std::strcmp(argv[i], "--oracle-schedule") == 0) {
            oracle_schedule = true;
        } else if (std::strcmp(argv[i], "--isa") == 0) {
            uint32_t isa_u = 0u;
            if (i + 1 >= argc || !parse_u32_strict(argv[++i], isa_u) || isa_u > OCELOT_ISA_WASM_SIMD128) {
                std::fprintf(stderr, "Invalid --isa value (expected 0..9)\n");
                return 2;
            }
            isa_override = static_cast<ocelot_isa_t>(isa_u);
        } else if (std::strcmp(argv[i], "--output") == 0) {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "Missing --output path\n");
                return 2;
            }
            out_jsonl = argv[++i];
        } else {
            std::fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    if (key_bytes != 8u && key_bytes != 16u && key_bytes != 32u) {
        std::fprintf(stderr, "Unsupported --key-bytes=%u (expected 8, 16, or 32)\n", key_bytes);
        return 2;
    }
    if (n_base == 0u || n_base > 0x3FFFFFFFu) {
        std::fprintf(stderr, "Unsupported --n=%u (expected 1..1073741823)\n", n_base);
        return 2;
    }
    if (threads < 1u || threads > OCELOT_SYNC_MAX_THREADS) {
        std::fprintf(stderr, "Unsupported --threads=%u (expected 1..%u)\n", threads, OCELOT_SYNC_MAX_THREADS);
        return 2;
    }
    if (reps < 1u || reps > 10000u) {
        std::fprintf(stderr, "Unsupported --reps=%u (expected 1..10000)\n", reps);
        return 2;
    }
    if (mtu_bytes < OCELOT_SYNC_MIN_MTU || mtu_bytes > OCELOT_SYNC_MAX_MTU) {
        std::fprintf(stderr, "Unsupported --mtu=%u (expected %u..%u)\n",
                     mtu_bytes, OCELOT_SYNC_MIN_MTU, OCELOT_SYNC_MAX_MTU);
        return 2;
    }
    if (remote_pct > 100u) {
        std::fprintf(stderr, "Unsupported --remote-pct=%u (expected 0..100)\n", remote_pct);
        return 2;
    }
    if (max_diff_cli < 1u || max_diff_cli > OCELOT_SYNC_MAX_DIFF) {
        std::fprintf(stderr, "Unsupported --max-diff=%u (expected 1..%u)\n", max_diff_cli, OCELOT_SYNC_MAX_DIFF);
        return 2;
    }
    if (stateless && owned) {
        std::fprintf(stderr, "--stateless and --owned are mutually exclusive\n");
        return 2;
    }

    ocelot_isa_t active = OCELOT_ISA_AUTO;
    if (!resolve_sync_active_isa(isa_override, active)) {
        std::fprintf(stderr, "Requested ISA override %d not supported for ocelot_sync_* on this CPU\n",
                     static_cast<int>(isa_override));
        return 1;
    }

    static const uint32_t kFullGrid[] = {
        0u, 1u, 2u, 3u, 10u, 11u, 12u, 13u, 22u, 24u, 25u,
        100u, 350u, 700u, 1000u, 1500u, 2048u, 2186u, 2400u, 3000u, 4096u,
        10000u, 36721u, 50000u, 75000u, 100000u
    };
    static const uint32_t kQuickGrid[] = {0u, 10u, 100u, 1000u, 10000u, 100000u};
    auto calc_directional_d = [&](uint32_t d_val, uint32_t& out_rem, uint32_t& out_loc) noexcept {
        uint64_t r = (static_cast<uint64_t>(d_val) * static_cast<uint64_t>(remote_pct) + 50ULL) / 100ULL;
        if (r > d_val) r = d_val;
        out_rem = static_cast<uint32_t>(r);
        out_loc = d_val - out_rem;
    };
    if (has_only_d && !oracle_schedule && only_d > max_diff_cli) {
        std::fprintf(stderr, "--only-d=%u exceeds --max-diff=%u\n", only_d, max_diff_cli);
        return 2;
    }
    if (has_only_d) {
        uint32_t only_rem = 0u, only_loc = 0u;
        calc_directional_d(only_d, only_rem, only_loc);
        if (static_cast<uint64_t>(only_d) > 2ULL * static_cast<uint64_t>(n_base) ||
            only_rem > n_base || only_loc > n_base) {
            std::fprintf(stderr,
                         "--only-d=%u (--remote-pct=%u -> d_remote=%u, d_local=%u) exceeds side cardinality --n=%u\n",
                         only_d, remote_pct, only_rem, only_loc, n_base);
            return 2;
        }
    }
    const uint32_t* grid = has_only_d ? &only_d : (quick ? kQuickGrid : kFullGrid);
    const size_t grid_n  = has_only_d ? 1u : (quick ? (sizeof(kQuickGrid) / sizeof(kQuickGrid[0]))
                                                    : (sizeof(kFullGrid) / sizeof(kFullGrid[0])));

    FILE* jf = nullptr;
    if (out_jsonl) {
        jf = std::fopen(out_jsonl, "a");
        if (!jf) {
            std::perror("fopen");
            return 1;
        }
    }

    PersistentBenchPool pool(threads);
    AlignedArena enc_arena, dec_arena, enc_mt_arena, dec_mt_arena;

    const char* mode_name = stateless ? "stateless" : (owned ? "stateful_owned" : "stateful_borrowed");
    const char* sched_name = oracle_schedule ? "oracle_d" : "blind_geom16";
    std::printf("# Ocelot ocelot_sync_* (OCSY 1.0) Benchmark: ISA=%s K=%uB mode=%s head=%s N=%u max_diff=%u sched=%s T=%u MTU=%u\n",
                isa_label(active), key_bytes, mode_name, g24 ? "G24" : "G12",
                n_base, max_diff_cli, sched_name, threads, mtu_bytes);
    std::printf("%-7s %-9s %-9s %-9s %-10s %-10s %-8s %-11s %-10s\n",
                "d", "enc_ms", "loc_ms", "dec_ms", "dgram_B", "payload_B", "B/diff", "dec_mem_MiB", "idx_MiB");

    size_t ran_cells = 0u;
    for (size_t gi = 0u; gi < grid_n; ++gi) {
        const uint32_t d = grid[gi];
        if (!oracle_schedule && d > max_diff_cli) continue;
        uint32_t d_rem_chk = 0u, d_loc_chk = 0u;
        calc_directional_d(d, d_rem_chk, d_loc_chk);
        if (static_cast<uint64_t>(d) > 2ULL * static_cast<uint64_t>(n_base) ||
            d_rem_chk > n_base || d_loc_chk > n_base) {
            continue;
        }

        const auto wl = ocelot_bench_sync::generate_workload(0x6A09E667F3BCC909ULL + d, key_bytes, n_base, d, remote_pct);
        const uint32_t n_rem = wl.n_shared + wl.d_remote;
        const uint32_t n_loc = wl.n_shared + wl.d_local;
        const uint32_t max_side_keys = n_base + max_diff_cli + 64u;
        const uint32_t max_diff_cfg = oracle_schedule
            ? ((d == 0u) ? 64u : std::min<uint32_t>(OCELOT_SYNC_MAX_DIFF, d + std::max<uint32_t>(128u, d / 4u)))
            : max_diff_cli;

        ocelot_sync_config_t enc_cfg{};
        enc_cfg.key_bytes    = static_cast<uint8_t>(key_bytes);
        enc_cfg.orientation  = static_cast<uint8_t>(stateless ? OCELOT_ORIENT_MOD4 : OCELOT_ORIENT_MEMBER_INDEX);
        enc_cfg.storage      = static_cast<uint8_t>(OCELOT_STORAGE_NONE);
        enc_cfg.head_moments = g24 ? 24u : 12u;
        enc_cfg.isa          = static_cast<uint8_t>(isa_override);
        enc_cfg.flags        = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        enc_cfg.mtu_bytes    = static_cast<uint16_t>(mtu_bytes);
        enc_cfg.max_diff     = max_diff_cfg;
        for (uint32_t si = 0u; si < 16u; ++si) enc_cfg.session_id[si] = static_cast<uint8_t>(0x20u + si);

        ocelot_sync_config_t dec_cfg = enc_cfg;
        dec_cfg.storage  = static_cast<uint8_t>(
            stateless ? OCELOT_STORAGE_NONE : (owned ? OCELOT_STORAGE_OWNED_INDEX : OCELOT_STORAGE_SORTED_VIEW));
        dec_cfg.max_keys = (owned && !stateless) ? max_side_keys : 0u;

        ocelot_sync_config_t borrow_cfg = dec_cfg;
        if (!stateless) {
            borrow_cfg.storage  = static_cast<uint8_t>(OCELOT_STORAGE_SORTED_VIEW);
            borrow_cfg.max_keys = 0u;
        }
        ocelot_sync_plan_t eplan{}, dplan{}, bplan{};
        if (ocelot_sync_plan(&enc_cfg, threads, &eplan) != OCELOT_OK ||
            ocelot_sync_plan(&dec_cfg, threads, &dplan) != OCELOT_OK ||
            ocelot_sync_plan(&borrow_cfg, threads, &bplan) != OCELOT_OK) {
            std::fprintf(stderr, "Sizing failed at d=%u\n", d);
            return 1;
        }
        const size_t ews        = eplan.encoder_workspace_bytes;
        const size_t dws        = dplan.decoder_workspace_bytes;
        const size_t dws_engine = bplan.decoder_workspace_bytes;
        const size_t emt        = eplan.encoder_scratch_bytes;
        const size_t dmt        = dplan.decoder_scratch_bytes;
        const size_t idx_bytes  = (dws > dws_engine) ? (dws - dws_engine) : 0u;

        enc_arena.resize(ews);
        dec_arena.resize(dws);
        enc_mt_arena.resize(emt ? emt : 64u);
        dec_mt_arena.resize(dmt ? dmt : 64u);

        const ocelot_exec_t enc_exec = {
            threads,
            (threads > 1u) ? &PersistentBenchPool::dispatch_cb : nullptr,
            (threads > 1u) ? static_cast<void*>(&pool) : nullptr,
            (threads > 1u) ? static_cast<void*>(enc_mt_arena.ptr) : nullptr,
            emt
        };
        const ocelot_exec_t dec_exec = {
            threads,
            (threads > 1u) ? &PersistentBenchPool::dispatch_cb : nullptr,
            (threads > 1u) ? static_cast<void*>(&pool) : nullptr,
            (threads > 1u) ? static_cast<void*>(dec_mt_arena.ptr) : nullptr,
            dmt
        };
        const ocelot_exec_t* const enc_exec_p = (threads > 1u) ? &enc_exec : nullptr;
        const ocelot_exec_t* const dec_exec_p = (threads > 1u) ? &dec_exec : nullptr;

        std::vector<uint64_t> enc_samples, loc_samples, dec_samples;
        size_t datagram_bytes = 0u, payload_bytes = 0u, pad_bits = 0u;
        uint64_t consumed_bits = 0ULL;
        uint32_t frames_used = 0u;

        std::vector<uint8_t> out_r(static_cast<size_t>(wl.d_remote + 1u) * key_bytes);
        std::vector<uint8_t> out_l(static_cast<size_t>(wl.d_local + 1u) * key_bytes);
        std::vector<uint8_t> frame(mtu_bytes);

        for (uint32_t rep = 0u; rep < reps; ++rep) {
            ocelot_sync_encoder_t* enc = nullptr;
            ocelot_sync_decoder_t* dec = nullptr;

            const auto t0 = std::chrono::steady_clock::now();
            if (ocelot_sync_encoder_init(&enc_cfg, enc_arena.ptr, ews, enc_exec_p, &enc) != OCELOT_OK) return 1;
            if (ocelot_sync_encoder_ingest_batch(enc, wl.remote_keys.data(), n_rem) != OCELOT_OK) return 1;
            const auto t1 = std::chrono::steady_clock::now();

            if (ocelot_sync_decoder_init(&dec_cfg, dec_arena.ptr, dws, dec_exec_p, &dec) != OCELOT_OK) return 1;
            const ocelot_status_t dst_ing = (!stateless && !owned)
                ? ocelot_sync_decoder_set_sorted_local(dec, wl.local_keys_sorted.data(), n_loc)
                : ocelot_sync_decoder_ingest_local_batch(dec, wl.local_keys.data(), n_loc);
            if (dst_ing != OCELOT_OK) return 1;
            const auto t2 = std::chrono::steady_clock::now();

            size_t cur_dgram = 0u, cur_pay = 0u, cur_pad_bits = 0u;
            uint64_t cur_bits = 0ULL;
            uint32_t cur_frames = 0u;
            uint64_t dec_ns_acc = 0ULL;
            uint64_t emit_ns_acc = 0ULL;

            uint64_t next_try_pay = oracle_schedule
                ? ((d == 0u) ? 0ULL : (static_cast<uint64_t>(d) * key_bytes + (static_cast<uint64_t>(d) * 7ULL) / 10ULL))
                : 0ULL;
            bool unattempted_rx = false;
            ocelot_progress_t prog{};
            ocelot_status_t st = OCELOT_OK;
            while (prog.kind != OCELOT_PROGRESS_VERIFIED) {
                size_t flen = 0u;
                const auto te0 = std::chrono::steady_clock::now();
                const ocelot_status_t fe = ocelot_sync_encoder_emit_frame(enc, frame.data(), frame.size(), &flen);
                const auto te1 = std::chrono::steady_clock::now();
                if (fe == OCELOT_OK) {
                    emit_ns_acc += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(te1 - te0).count());
                } else if (fe == OCELOT_EXHAUSTED && unattempted_rx) {
                    const auto td0 = std::chrono::steady_clock::now();
                    st = ocelot_sync_decoder_poll(dec, &prog);
                    const auto td1 = std::chrono::steady_clock::now();
                    dec_ns_acc += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(td1 - td0).count());
                    unattempted_rx = false;
                    if (st == OCELOT_OK && prog.kind == OCELOT_PROGRESS_VERIFIED) break;
                }
                if (fe != OCELOT_OK) {
                    std::fprintf(stderr, "Encoder exhausted before solve at d=%u (status=%d)\n", d, static_cast<int>(st));
                    return 1;
                }
                ocelot_sync_wire_header_t wh{};
                (void)ocelot_sync_wire_header_decode(frame.data(), flen, &wh);
                const size_t hf = (cur_frames == 0u) ? 32u : 16u;
                cur_dgram += flen;
                cur_pay   += (flen - hf);
                cur_bits  += wh.bit_len;
                cur_pad_bits = ((flen - hf) * 8u) - wh.bit_len;
                ++cur_frames;

                const auto td0 = std::chrono::steady_clock::now();
                if (ocelot_sync_decoder_ingest_frame(dec, frame.data(), flen) != OCELOT_OK) return 1;
                unattempted_rx = true;
                if (cur_pay >= next_try_pay || (oracle_schedule && cur_frames == 1u && d == 0u)) {
                    st = ocelot_sync_decoder_poll(dec, &prog);
                    unattempted_rx = false;
                    if (st != OCELOT_OK) {
                        std::fprintf(stderr, "Poll error %d at d=%u\n", static_cast<int>(st), d);
                        return 1;
                    }
                    if (prog.kind == OCELOT_PROGRESS_NEED_INPUT) {
                        const uint64_t div_step = oracle_schedule ? 32ULL : 16ULL;
                        const uint64_t step = std::max<uint64_t>(mtu_bytes - 16u, cur_pay / div_step);
                        next_try_pay = cur_pay + step;
                    }
                }
                const auto td1 = std::chrono::steady_clock::now();
                dec_ns_acc += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(td1 - td0).count());
            }

            size_t rn = 0u, ln = 0u;
            if (ocelot_sync_decoder_extract_diff(dec, out_r.data(), wl.d_remote + 1u, out_l.data(), wl.d_local + 1u, &rn, &ln) != OCELOT_OK ||
                rn != wl.d_remote || ln != wl.d_local) {
                std::fprintf(stderr, "Verification count mismatch at d=%u\n", d);
                return 1;
            }
            if ((rn > 0u && std::memcmp(out_r.data(), wl.exp_remote_only.data(), rn * key_bytes) != 0) ||
                (ln > 0u && std::memcmp(out_l.data(), wl.exp_local_only.data(), ln * key_bytes) != 0)) {
                std::fprintf(stderr, "SILENT MISMATCH at d=%u!\n", d);
                return 1;
            }

            enc_samples.push_back(static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()) + emit_ns_acc);
            loc_samples.push_back(static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t2 - t1).count()));
            dec_samples.push_back(dec_ns_acc);
            datagram_bytes = cur_dgram;
            payload_bytes  = cur_pay;
            pad_bits       = cur_pad_bits;
            consumed_bits  = cur_bits;
            frames_used    = cur_frames;
        }

        std::sort(enc_samples.begin(), enc_samples.end());
        std::sort(loc_samples.begin(), loc_samples.end());
        std::sort(dec_samples.begin(), dec_samples.end());
        const uint64_t med_enc = enc_samples[reps / 2u];
        const uint64_t med_loc = loc_samples[reps / 2u];
        const uint64_t med_dec = dec_samples[reps / 2u];
        const double b_per_d   = (d > 0u) ? (static_cast<double>(payload_bytes) / static_cast<double>(d)) : 0.0;
        const size_t dec_engine_and_mt = dws_engine + dmt;

        std::printf("%-7u %-9.3f %-9.3f %-9.3f %-10zu %-10zu %-8.3f %-11.2f %-10.2f\n",
                    d,
                    static_cast<double>(med_enc) / 1e6,
                    static_cast<double>(med_loc) / 1e6,
                    static_cast<double>(med_dec) / 1e6,
                    datagram_bytes,
                    payload_bytes,
                    b_per_d,
                    static_cast<double>(dec_engine_and_mt) / 1048576.0,
                    static_cast<double>(idx_bytes) / 1048576.0);

        ++ran_cells;
        if (jf) {
            std::fprintf(
                jf,
                "{\"schema\":\"ocelot_sync_v1\",\"isa\":\"%s\",\"mode\":\"%s\",\"head\":\"%s\","
                "\"threads\":%u,\"key_bytes\":%u,\"n_shared\":%u,\"d\":%u,\"d_remote\":%u,\"d_local\":%u,"
                "\"max_diff\":%u,\"schedule_policy\":\"%s\","
                "\"mtu_bytes\":%u,\"frames\":%u,\"datagram_bytes\":%zu,\"payload_bytes\":%zu,"
                "\"consumed_bits\":%llu,\"final_pad_bits\":%zu,"
                "\"encode_median_ns\":%llu,\"local_ingest_median_ns\":%llu,\"decode_median_ns\":%llu,"
                "\"enc_workspace_bytes\":%zu,\"dec_engine_bytes\":%zu,\"dec_index_bytes\":%zu,"
                "\"enc_mt_scratch_bytes\":%zu,\"dec_mt_scratch_bytes\":%zu,"
                "\"status\":\"ok\",\"verification\":\"exact_match\"}\n",
                isa_label(active), mode_name, g24 ? "G24" : "G12",
                threads, key_bytes, wl.n_shared, d, wl.d_remote, wl.d_local,
                max_diff_cfg, sched_name,
                mtu_bytes, frames_used, datagram_bytes, payload_bytes,
                static_cast<unsigned long long>(consumed_bits), pad_bits,
                static_cast<unsigned long long>(med_enc),
                static_cast<unsigned long long>(med_loc),
                static_cast<unsigned long long>(med_dec),
                ews, dws_engine, idx_bytes, emt, dmt);
            std::fflush(jf);
        }
    }

    if (jf) std::fclose(jf);
    if (ran_cells == 0u) {
        std::fprintf(stderr, "ERROR: benchmark produced 0 feasible difference points\n");
        return 2;
    }
    return 0;
}
