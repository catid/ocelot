/*
 * Wave 2 (`ocelot_sync_*`, `OCSY` 1.0) Pinned-Core Performance, Wire & Memory Benchmark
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
#include <chrono>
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

} // namespace

int main(int argc, char** argv) {
    uint32_t n_base = 100000u;
    uint32_t key_bytes = 8u;
    uint32_t threads = 1u;
    uint32_t reps = 5u;
    uint32_t mtu_bytes = 1408u;
    uint32_t remote_pct = 50u;
    bool stateless = false;
    bool owned = false;
    bool g24 = false;
    bool quick = false;
    ocelot_isa_t isa_override = OCELOT_ISA_AUTO;
    const char* out_jsonl = nullptr;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--n") == 0 && i + 1 < argc) {
            n_base = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--key-bytes") == 0 && i + 1 < argc) {
            key_bytes = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            threads = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--reps") == 0 && i + 1 < argc) {
            reps = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--mtu") == 0 && i + 1 < argc) {
            mtu_bytes = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--remote-pct") == 0 && i + 1 < argc) {
            remote_pct = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--stateless") == 0) {
            stateless = true;
        } else if (std::strcmp(argv[i], "--owned") == 0) {
            owned = true;
        } else if (std::strcmp(argv[i], "--g24") == 0) {
            g24 = true;
        } else if (std::strcmp(argv[i], "--quick") == 0) {
            quick = true;
        } else if (std::strcmp(argv[i], "--isa") == 0 && i + 1 < argc) {
            isa_override = static_cast<ocelot_isa_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--output") == 0 && i + 1 < argc) {
            out_jsonl = argv[++i];
        }
    }
    if (threads == 0u) threads = 1u;
    if (threads > OCELOT_SYNC_MAX_THREADS) threads = OCELOT_SYNC_MAX_THREADS;
    if (reps == 0u) reps = 1u;

    ocelot_isa_t active = OCELOT_ISA_AUTO;
    if (ocelot_active_isa(isa_override, &active) != OCELOT_OK) {
        std::fprintf(stderr, "Requested ISA override %d not supported on this CPU\n", static_cast<int>(isa_override));
        return 1;
    }

    static const uint32_t kFullGrid[] = {
        0u, 1u, 2u, 3u, 10u, 11u, 12u, 13u, 22u, 24u, 25u,
        100u, 350u, 700u, 1000u, 1500u, 2048u, 2186u, 2400u, 3000u, 4096u,
        10000u, 36721u, 50000u, 75000u, 100000u
    };
    static const uint32_t kQuickGrid[] = {0u, 10u, 100u, 1000u, 10000u, 100000u};
    const uint32_t* grid = quick ? kQuickGrid : kFullGrid;
    const size_t grid_n  = quick ? (sizeof(kQuickGrid) / sizeof(kQuickGrid[0]))
                                 : (sizeof(kFullGrid) / sizeof(kFullGrid[0]));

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
    std::printf("# Wave 2 ocelot_sync_* Benchmark: ISA=%s K=%uB mode=%s head=%s N=%u T=%u MTU=%u\n",
                isa_label(active), key_bytes, mode_name, g24 ? "G24" : "G12", n_base, threads, mtu_bytes);
    std::printf("%-7s %-9s %-9s %-9s %-10s %-10s %-8s %-10s %-10s\n",
                "d", "enc_ms", "loc_ms", "dec_ms", "dgram_B", "payload_B", "B/diff", "dec_8T_MiB", "idx_MiB");

    for (size_t gi = 0u; gi < grid_n; ++gi) {
        const uint32_t d = grid[gi];
        const auto wl = ocelot_bench_sync::generate_workload(0x6A09E667F3BCC909ULL + d, key_bytes, n_base, d, remote_pct);
        const uint32_t n_rem = wl.n_shared + wl.d_remote;
        const uint32_t n_loc = wl.n_shared + wl.d_local;
        const uint32_t max_side_keys = std::max(n_rem, n_loc) + 64u;
        const uint32_t max_diff_cfg = (d == 0u) ? 64u : std::min<uint32_t>(OCELOT_SYNC_MAX_DIFF, d + std::max<uint32_t>(128u, d / 4u));

        ocelot_sync_config_t cfg{};
        (void)ocelot_sync_config_init(&cfg, sizeof(cfg));
        cfg.isa_override = isa_override;
        cfg.key_bytes = key_bytes;
        cfg.max_keys = stateless ? 0u : max_side_keys;
        cfg.max_diff = max_diff_cfg;
        cfg.mtu_bytes = mtu_bytes;
        cfg.flags = (g24 ? OCELOT_SYNC_FLAG_G24 : 0u) |
                    ((!stateless && !owned) ? OCELOT_SYNC_FLAG_BORROW_SORTED : 0u);
        for (uint32_t si = 0u; si < 16u; ++si) cfg.session_id[si] = static_cast<uint8_t>(0x20u + si);

        /* Separate engine memory vs owned-index memory by comparing BORROW_SORTED vs OWNED */
        ocelot_sync_config_t borrow_cfg = cfg;
        if (!stateless) {
            borrow_cfg.flags = (g24 ? OCELOT_SYNC_FLAG_G24 : 0u) | OCELOT_SYNC_FLAG_BORROW_SORTED;
        }
        size_t ews = 0u, dws = 0u, dws_engine = 0u, emt = 0u, dmt = 0u;
        if (ocelot_sync_encoder_workspace_bytes(&cfg, &ews) != OCELOT_OK ||
            ocelot_sync_decoder_workspace_bytes(&cfg, &dws) != OCELOT_OK ||
            ocelot_sync_decoder_workspace_bytes(&borrow_cfg, &dws_engine) != OCELOT_OK ||
            ocelot_sync_encoder_mt_scratch_bytes(&cfg, threads, &emt) != OCELOT_OK ||
            ocelot_sync_decoder_mt_scratch_bytes(&cfg, threads, &dmt) != OCELOT_OK) {
            std::fprintf(stderr, "Sizing failed at d=%u\n", d);
            return 1;
        }
        const size_t idx_bytes = (dws > dws_engine) ? (dws - dws_engine) : 0u;

        enc_arena.resize(ews);
        dec_arena.resize(dws);
        enc_mt_arena.resize(emt ? emt : 64u);
        dec_mt_arena.resize(dmt ? dmt : 64u);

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
            if (ocelot_sync_encoder_init(&cfg, enc_arena.ptr, ews, &enc) != OCELOT_OK) return 1;
            const ocelot_status_t est_ing = (threads > 1u)
                ? ocelot_sync_encoder_ingest_batch_mt(enc, wl.remote_keys.data(), n_rem, threads, PersistentBenchPool::dispatch_cb, &pool, enc_mt_arena.ptr, emt)
                : ocelot_sync_encoder_ingest_batch(enc, wl.remote_keys.data(), n_rem);
            if (est_ing != OCELOT_OK) return 1;
            const auto t1 = std::chrono::steady_clock::now();

            if (ocelot_sync_decoder_init(&cfg, dec_arena.ptr, dws, &dec) != OCELOT_OK) return 1;
            const uint8_t* loc_in = (!stateless && !owned) ? wl.local_keys_sorted.data() : wl.local_keys.data();
            const ocelot_status_t dst_ing = (threads > 1u && stateless)
                ? ocelot_sync_decoder_ingest_local_batch_mt(dec, loc_in, n_loc, threads, PersistentBenchPool::dispatch_cb, &pool, dec_mt_arena.ptr, dmt)
                : ocelot_sync_decoder_ingest_local_batch(dec, loc_in, n_loc);
            if (dst_ing != OCELOT_OK) return 1;
            const auto t2 = std::chrono::steady_clock::now();

            /* Pre-emit progressive frames up to solve, timing pure receiver ingest_frame + decode separately */
            size_t cur_dgram = 0u, cur_pay = 0u, cur_pad_bits = 0u;
            uint64_t cur_bits = 0ULL;
            uint32_t cur_frames = 0u;
            uint64_t dec_ns_acc = 0ULL;
            uint64_t emit_ns_acc = 0ULL;

            /* Realistic rateless check cadence: first try at information-theoretic floor (~d*(key_bytes+0.7)),
             * then advance check threshold by +3% (or 1 frame for small d) so large-d transfers don't re-solve on every MTU! */
            uint64_t next_try_pay = (d == 0u) ? 0ULL : (static_cast<uint64_t>(d) * key_bytes + (static_cast<uint64_t>(d) * 7ULL) / 10ULL);
            ocelot_status_t st = OCELOT_NEED_MORE;
            while (st == OCELOT_NEED_MORE) {
                size_t flen = 0u;
                const auto te0 = std::chrono::steady_clock::now();
                const ocelot_status_t fe = ocelot_sync_encoder_emit_frame(enc, frame.data(), frame.size(), &flen);
                const auto te1 = std::chrono::steady_clock::now();
                emit_ns_acc += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(te1 - te0).count());
                if (fe != OCELOT_OK) {
                    std::fprintf(stderr, "Encoder exhausted before solve at d=%u\n", d);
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
                if (cur_pay >= next_try_pay || (cur_frames == 1u && d == 0u)) {
                    const void* slk = (!stateless && !owned) ? wl.local_keys_sorted.data() : nullptr;
                    const size_t sln = (!stateless && !owned) ? n_loc : 0u;
                    st = (threads > 1u)
                        ? ocelot_sync_decoder_decode_mt(dec, slk, sln, threads, PersistentBenchPool::dispatch_cb, &pool, dec_mt_arena.ptr, dmt)
                        : ocelot_sync_decoder_decode(dec, slk, sln);
                    if (st == OCELOT_NEED_MORE) {
                        const uint64_t step = std::max<uint64_t>(mtu_bytes - 16u, cur_pay / 32ULL);
                        next_try_pay = cur_pay + step;
                    }
                }
                const auto td1 = std::chrono::steady_clock::now();
                dec_ns_acc += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(td1 - td0).count());
            }

            size_t rn = 0u, ln = 0u;
            if (ocelot_sync_decoder_diff_counts(dec, &rn, &ln) != OCELOT_OK ||
                rn != wl.d_remote || ln != wl.d_local ||
                ocelot_sync_decoder_extract_diff(dec, out_r.data(), rn, out_l.data(), ln) != OCELOT_OK) {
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

        std::printf("%-7u %-9.3f %-9.3f %-9.3f %-10zu %-10zu %-8.3f %-10.2f %-10.2f\n",
                    d,
                    static_cast<double>(med_enc) / 1e6,
                    static_cast<double>(med_loc) / 1e6,
                    static_cast<double>(med_dec) / 1e6,
                    datagram_bytes,
                    payload_bytes,
                    b_per_d,
                    static_cast<double>(dec_engine_and_mt) / 1048576.0,
                    static_cast<double>(idx_bytes) / 1048576.0);

        if (jf) {
            std::fprintf(
                jf,
                "{\"schema\":\"ocelot_sync_v1\",\"isa\":\"%s\",\"mode\":\"%s\",\"head\":\"%s\","
                "\"threads\":%u,\"key_bytes\":%u,\"n_shared\":%u,\"d\":%u,\"d_remote\":%u,\"d_local\":%u,"
                "\"mtu_bytes\":%u,\"frames\":%u,\"datagram_bytes\":%zu,\"payload_bytes\":%zu,"
                "\"consumed_bits\":%llu,\"final_pad_bits\":%zu,"
                "\"encode_median_ns\":%llu,\"local_ingest_median_ns\":%llu,\"decode_median_ns\":%llu,"
                "\"enc_workspace_bytes\":%zu,\"dec_engine_bytes\":%zu,\"dec_index_bytes\":%zu,"
                "\"enc_mt_scratch_bytes\":%zu,\"dec_mt_scratch_bytes\":%zu,"
                "\"status\":\"ok\",\"verification\":\"exact_match\"}\n",
                isa_label(active), mode_name, g24 ? "G24" : "G12",
                threads, key_bytes, wl.n_shared, d, wl.d_remote, wl.d_local,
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
    return 0;
}
