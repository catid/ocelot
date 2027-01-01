/*
 * Reproducible 1-Thread One-Way 0-RTT Page-Repair Benchmark (`ocelot_page_sync_apply`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Measures single-core receiver page verification and GF(256) 0x11D shared-locator
 * sub-block repair across 4 KiB, 8 KiB, and 16 KiB pages for t = 0, 1, 2, 4, 8
 * corrupted sub-blocks per page.
 *
 * Build & run (from repository root after building libocelot_static.a):
 *   c++ -O3 -DNDEBUG -std=c++20 -Wall -Wextra -Werror -Iinclude \
 *     bench/page/bench_ocelot_page_repair.cpp build/libocelot_static.a -pthread \
 *     -o build/bench_ocelot_page_repair
 *   ./build/bench_ocelot_page_repair --host zen5_9980x \
 *     --cpu "AMD Ryzen Threadripper 9980X" --output results/ocelot_page_repair.csv
 */

#include <ocelot.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <numeric>
#include <string>
#include <vector>

#define BENCH_REQUIRE(cond)                                                          \
    do {                                                                             \
        if (!(cond)) {                                                               \
            std::fprintf(stderr, "BENCH_REQUIRE failed at %s:%d: %s\n", __FILE__,    \
                         __LINE__, #cond);                                           \
            std::exit(1);                                                            \
        }                                                                            \
    } while (0)

namespace {

struct AlignedArena {
    void*    raw = nullptr;
    uint8_t* ptr = nullptr;
    size_t   cap = 0u;

    explicit AlignedArena(size_t bytes) {
        cap = ((bytes + 63u) / 64u) * 64u;
        raw = std::malloc(cap + 128u);
        BENCH_REQUIRE(raw != nullptr);
        const uintptr_t aligned = (reinterpret_cast<uintptr_t>(raw) + 63u) & ~uintptr_t(63u);
        ptr = reinterpret_cast<uint8_t*>(aligned);
        std::memset(ptr, 0, cap);
    }

    ~AlignedArena() { std::free(raw); }
    AlignedArena(const AlignedArena&) = delete;
    AlignedArena& operator=(const AlignedArena&) = delete;
};

struct PageStore {
    uint32_t             page_bytes = 0u;
    uint32_t             num_pages  = 0u;
    std::vector<uint8_t> bytes;

    static ocelot_status_t lookup(void* ctx, uint32_t page_no, const void** out_ptr) noexcept {
        const auto* store = static_cast<const PageStore*>(ctx);
        if (!store || page_no < 1u || page_no > store->num_pages) {
            return OCELOT_MISSING_KEY;
        }
        *out_ptr = store->bytes.data() + static_cast<size_t>(page_no - 1u) * store->page_bytes;
        return OCELOT_OK;
    }
};

static uint64_t splitmix64(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31u);
}

static void fill_bytes(uint8_t* dst, size_t len, uint64_t& rng) noexcept {
    size_t off = 0u;
    while (off + 8u <= len) {
        const uint64_t w = splitmix64(rng);
        std::memcpy(dst + off, &w, 8u);
        off += 8u;
    }
    if (off < len) {
        const uint64_t w = splitmix64(rng);
        std::memcpy(dst + off, &w, len - off);
    }
}

static uint64_t fnv1a64(const uint8_t* data, size_t len, uint64_t h = 14695981039346656037ULL) noexcept {
    for (size_t i = 0u; i < len; ++i) {
        h ^= static_cast<uint64_t>(data[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

static double percentile_sorted(const std::vector<double>& sorted_vals, double q) noexcept {
    BENCH_REQUIRE(!sorted_vals.empty());
    const size_t idx = static_cast<size_t>(static_cast<double>(sorted_vals.size() - 1u) * q + 0.5);
    return sorted_vals[std::min(idx, sorted_vals.size() - 1u)];
}

static const char* isa_name(ocelot_isa_t isa) noexcept {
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

static ocelot_isa_t parse_isa(const std::string& s) {
    if (s == "auto" || s == "AUTO") return OCELOT_ISA_AUTO;
    if (s == "scalar" || s == "SCALAR") return OCELOT_ISA_SCALAR;
    if (s == "ssse3" || s == "SSSE3") return OCELOT_ISA_SSSE3;
    if (s == "avx2" || s == "AVX2") return OCELOT_ISA_AVX2;
    if (s == "avx2_gfni" || s == "AVX2_GFNI") return OCELOT_ISA_AVX2_GFNI;
    if (s == "avx512" || s == "AVX512") return OCELOT_ISA_AVX512;
    if (s == "avx512_gfni_vaes" || s == "AVX512_GFNI_VAES") return OCELOT_ISA_AVX512_GFNI_VAES;
    if (s == "neon_v80" || s == "NEON_V80") return OCELOT_ISA_NEON_V80;
    if (s == "neon_pmull" || s == "NEON_PMULL") return OCELOT_ISA_NEON_PMULL;
    std::fprintf(stderr, "Unknown --isa value: %s\n", s.c_str());
    std::exit(1);
}

struct FrameSlice {
    size_t   offset = 0u;
    size_t   length = 0u;
    uint32_t cells  = 0u;
};

static void run_cell(
    std::FILE* out,
    const std::string& host_tag,
    const std::string& arch_tag,
    const std::string& cpu_label,
    ocelot_isa_t req_isa,
    uint32_t page_bytes,
    uint32_t corrupted_subblocks,
    uint32_t num_pages,
    uint32_t step_cells,
    int warmup_trials,
    int measured_trials)
{
    const uint32_t subblock_bytes = page_bytes / OCELOT_PAGE_SUBBLOCKS;
    const uint8_t correct_t = static_cast<uint8_t>(corrupted_subblocks == 0u ? 1u : corrupted_subblocks);

    ocelot_page_config_t cfg{};
    cfg.page_bytes        = static_cast<uint16_t>(page_bytes);
    cfg.mode              = OCELOT_PAGE_MODE_ONEWAY_0RTT;
    cfg.subpage_correct_t = correct_t;
    cfg.isa               = static_cast<uint8_t>(req_isa);
    cfg.flags             = OCELOT_PAGE_FLAG_PUBLIC_SESSION;
    cfg.max_pages         = num_pages;
    cfg.max_dirty_pages   = num_pages;
    cfg.max_cells         = 0u;
    cfg.session_id[0]     = 1u;

    ocelot_page_plan_t plan{};
    BENCH_REQUIRE(ocelot_page_plan(&cfg, 1u, &plan) == OCELOT_OK);

    AlignedArena ws_primary(plan.workspace_bytes);
    AlignedArena ws_replica(plan.workspace_bytes);

    std::vector<uint32_t> page_ids(num_pages);
    std::iota(page_ids.begin(), page_ids.end(), 1u);

    PageStore primary{page_bytes, num_pages, std::vector<uint8_t>(static_cast<size_t>(page_bytes) * num_pages)};
    PageStore replica{page_bytes, num_pages, std::vector<uint8_t>(static_cast<size_t>(page_bytes) * num_pages)};

    const uint32_t max_cells = plan.resolved_max_cells;
    /* Progressive streaming frames: 16-cell anchor + step_cells continuation chunks */
    std::vector<uint8_t> wire_arena(static_cast<size_t>(max_cells) * (plan.sketch_cell_bytes + 64u));
    std::vector<FrameSlice> frames;
    frames.reserve((max_cells + step_cells - 1u) / step_cells + 2u);

    uint64_t rng = 0x0CE10722ULL ^ (static_cast<uint64_t>(page_bytes) << 16u) ^
                   (static_cast<uint64_t>(corrupted_subblocks) * 0x9E3779B9ULL) ^
                   static_cast<uint64_t>(num_pages);

    uint32_t perm[OCELOT_PAGE_SUBBLOCKS];
    std::iota(perm, perm + OCELOT_PAGE_SUBBLOCKS, 0u);

    std::vector<double> us_per_page_samples;
    std::vector<double> wire_bytes_per_page_samples;
    std::vector<uint32_t> cells_used_samples;
    us_per_page_samples.reserve(static_cast<size_t>(measured_trials));
    wire_bytes_per_page_samples.reserve(static_cast<size_t>(measured_trials));
    cells_used_samples.reserve(static_cast<size_t>(measured_trials));

    uint64_t wire_fnv0 = 0ULL;

    for (int trial = -warmup_trials; trial < measured_trials; ++trial) {
        fill_bytes(primary.bytes.data(), primary.bytes.size(), rng);
        replica.bytes = primary.bytes;

        if (corrupted_subblocks > 0u) {
            for (uint32_t p = 0u; p < num_pages; ++p) {
                for (uint32_t i = OCELOT_PAGE_SUBBLOCKS - 1u; i > 0u; --i) {
                    const uint32_t j = static_cast<uint32_t>(splitmix64(rng) % (i + 1u));
                    std::swap(perm[i], perm[j]);
                }
                uint8_t* page_ptr = replica.bytes.data() + static_cast<size_t>(p) * page_bytes;
                for (uint32_t k = 0u; k < corrupted_subblocks; ++k) {
                    uint8_t* sb_ptr = page_ptr + static_cast<size_t>(perm[k]) * subblock_bytes;
                    for (uint32_t b = 0u; b < subblock_bytes; ++b) {
                        const uint8_t delta = static_cast<uint8_t>(1u + (splitmix64(rng) % 255u));
                        sb_ptr[b] ^= delta;
                    }
                }
            }
        }

        double total_apply_us = 0.0;
        size_t total_wire_consumed = 0u;
        uint32_t total_cells_consumed = 0u;
        uint64_t trial_fnv = 14695981039346656037ULL;
        ocelot_page_result_t res{};
        ocelot_status_t st = OCELOT_EXHAUSTED;

        /* Per docs/USAGE.md, rare Beta-1.50 table exhaustion retries with a fresh session ID. */
        for (uint32_t attempt = 0u; attempt < 6u; ++attempt) {
            const uint32_t sid_word0 = static_cast<uint32_t>(trial + 1000);
            const uint32_t sid_word1 = page_bytes ^ (corrupted_subblocks << 8u);
            const uint32_t sid_word2 = attempt + 1u;
            std::memset(cfg.session_id, 0, sizeof(cfg.session_id));
            std::memcpy(cfg.session_id + 0u, &sid_word0, sizeof(sid_word0));
            std::memcpy(cfg.session_id + 4u, &sid_word1, sizeof(sid_word1));
            std::memcpy(cfg.session_id + 8u, &sid_word2, sizeof(sid_word2));

            ocelot_page_sync_t* ps_primary = nullptr;
            BENCH_REQUIRE(ocelot_page_sync_init(&cfg, ws_primary.ptr, plan.workspace_bytes, nullptr, &ps_primary) == OCELOT_OK);
            BENCH_REQUIRE(ocelot_page_sync_ingest_pages(
                ps_primary, page_ids.data(), primary.bytes.data(), page_bytes, nullptr, nullptr, num_pages) == OCELOT_OK);

            frames.clear();
            size_t arena_pos = 0u;
            uint32_t cursor = 0u;
            while (cursor < max_cells) {
                const uint32_t cnt = (cursor == 0u)
                    ? std::min<uint32_t>(16u, max_cells)
                    : std::min<uint32_t>(step_cells, max_cells - cursor);
                size_t written = 0u;
                BENCH_REQUIRE(ocelot_page_sync_emit_sketch(
                    ps_primary, cursor, cnt, wire_arena.data() + arena_pos,
                    wire_arena.size() - arena_pos, &written) == OCELOT_OK);
                cursor += cnt;
                frames.push_back(FrameSlice{arena_pos, written, cnt});
                arena_pos += written;
            }
            ocelot_page_sync_destroy(ps_primary);

            ocelot_page_sync_t* ps_replica = nullptr;
            BENCH_REQUIRE(ocelot_page_sync_init(&cfg, ws_replica.ptr, plan.workspace_bytes, nullptr, &ps_replica) == OCELOT_OK);
            BENCH_REQUIRE(ocelot_page_sync_ingest_pages(
                ps_replica, page_ids.data(), replica.bytes.data(), page_bytes, nullptr, nullptr, num_pages) == OCELOT_OK);

            const auto t0 = std::chrono::steady_clock::now();
            for (const FrameSlice& fr : frames) {
                total_wire_consumed += fr.length;
                total_cells_consumed += fr.cells;
                if (trial == 0) {
                    trial_fnv = fnv1a64(wire_arena.data() + fr.offset, fr.length, trial_fnv);
                }
                st = ocelot_page_sync_apply(
                    ps_replica, wire_arena.data() + fr.offset, fr.length,
                    PageStore::lookup, &replica, &res);
                if (st != OCELOT_NEED_MORE) {
                    break;
                }
            }
            const auto t1 = std::chrono::steady_clock::now();
            total_apply_us += std::chrono::duration<double, std::micro>(t1 - t0).count();

            if (st == OCELOT_OK) {
                if (corrupted_subblocks == 0u) {
                    BENCH_REQUIRE(res.action_count == 0u && res.healed_count == 0u && res.needs_full_fetch_count == 0u);
                } else {
                    BENCH_REQUIRE(res.action_count == num_pages && res.healed_count == num_pages && res.needs_full_fetch_count == 0u);
                    for (size_t i = 0u; i < res.action_count; ++i) {
                        const ocelot_page_action_t& act = res.actions[i];
                        BENCH_REQUIRE(act.op == OCELOT_PAGE_OP_HEALED);
                        BENCH_REQUIRE(act.dirty_subblocks == corrupted_subblocks);
                        const uint8_t* expected = primary.bytes.data() + static_cast<size_t>(act.page_no - 1u) * page_bytes;
                        BENCH_REQUIRE(std::memcmp(res.healed_pages + act.healed_offset, expected, page_bytes) == 0);
                    }
                }
                ocelot_page_sync_destroy(ps_replica);
                break;
            }
            ocelot_page_sync_destroy(ps_replica);
            BENCH_REQUIRE(st == OCELOT_EXHAUSTED);
        }
        BENCH_REQUIRE(st == OCELOT_OK);

        if (trial == 0) {
            wire_fnv0 = trial_fnv;
        }
        if (trial >= 0) {
            us_per_page_samples.push_back(total_apply_us / static_cast<double>(num_pages));
            wire_bytes_per_page_samples.push_back(static_cast<double>(total_wire_consumed) / static_cast<double>(num_pages));
            cells_used_samples.push_back(total_cells_consumed);
        }
    }

    std::sort(us_per_page_samples.begin(), us_per_page_samples.end());
    std::sort(wire_bytes_per_page_samples.begin(), wire_bytes_per_page_samples.end());
    std::sort(cells_used_samples.begin(), cells_used_samples.end());

    const double median_us       = percentile_sorted(us_per_page_samples, 0.50);
    const double p95_us          = percentile_sorted(us_per_page_samples, 0.95);
    const double p99_us          = percentile_sorted(us_per_page_samples, 0.99);
    const double gbps            = (static_cast<double>(page_bytes) / 1e9) / (median_us * 1e-6);
    const double kpages_s        = 1000.0 / median_us;
    const double median_wire_bpp = percentile_sorted(wire_bytes_per_page_samples, 0.50);
    const uint32_t median_cells  = cells_used_samples[cells_used_samples.size() / 2u];

    std::fprintf(
        out,
        "%s,%s,\"%s\",%s,1,%u,%u,%u,%u,%u,%u,%zu,%u,%.2f,%016llx,%d,%.3f,%.3f,%.3f,%.3f,%.2f\n",
        host_tag.c_str(),
        arch_tag.c_str(),
        cpu_label.c_str(),
        isa_name(plan.active_isa),
        page_bytes,
        subblock_bytes,
        corrupted_subblocks,
        static_cast<uint32_t>(correct_t),
        num_pages,
        static_cast<uint32_t>(plan.sketch_cell_bytes),
        plan.workspace_bytes,
        median_cells,
        median_wire_bpp,
        static_cast<unsigned long long>(wire_fnv0),
        measured_trials,
        median_us,
        p95_us,
        p99_us,
        gbps,
        kpages_s);
    std::fflush(out);
}

static std::string detect_arch() {
#if defined(__aarch64__) || defined(_M_ARM64)
    return "aarch64";
#elif defined(__x86_64__) || defined(_M_X64)
    return "x86_64";
#else
    return "unknown";
#endif
}

} // namespace

int main(int argc, char** argv) {
    std::string host_tag  = "local";
    std::string arch_tag  = detect_arch();
    std::string cpu_label = "Local CPU";
    std::string isa_str   = "auto";
    std::string out_path;
    bool append_mode      = false;
    uint32_t num_pages    = 16u;
    uint32_t step_cells   = 4u;
    int warmup_trials     = 8;
    int measured_trials   = 201;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto need_val = [&](const char* flag) -> std::string {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "Missing value after %s\n", flag);
                std::exit(1);
            }
            return argv[++i];
        };
        if (arg == "--host") {
            host_tag = need_val("--host");
        } else if (arg == "--arch") {
            arch_tag = need_val("--arch");
        } else if (arg == "--cpu") {
            cpu_label = need_val("--cpu");
        } else if (arg == "--isa") {
            isa_str = need_val("--isa");
        } else if (arg == "--pages") {
            num_pages = static_cast<uint32_t>(std::stoul(need_val("--pages")));
        } else if (arg == "--step-cells") {
            step_cells = static_cast<uint32_t>(std::stoul(need_val("--step-cells")));
        } else if (arg == "--warmup") {
            warmup_trials = std::stoi(need_val("--warmup"));
        } else if (arg == "--trials") {
            measured_trials = std::stoi(need_val("--trials"));
        } else if (arg == "--output") {
            out_path = need_val("--output");
        } else if (arg == "--append") {
            append_mode = true;
        } else {
            std::fprintf(stderr, "Unknown argument: %s\n", arg.c_str());
            return 1;
        }
    }

    BENCH_REQUIRE(num_pages >= 1u && num_pages <= 4096u);
    BENCH_REQUIRE(step_cells >= 1u && step_cells <= 256u);
    BENCH_REQUIRE(warmup_trials >= 0 && measured_trials >= 3);

    const ocelot_isa_t req_isa = parse_isa(isa_str);

    std::FILE* out = stdout;
    bool write_header = !append_mode;
    if (!out_path.empty()) {
        if (append_mode) {
            std::FILE* probe = std::fopen(out_path.c_str(), "rb");
            if (probe) {
                std::fseek(probe, 0, SEEK_END);
                write_header = (std::ftell(probe) == 0);
                std::fclose(probe);
            } else {
                write_header = true;
            }
        }
        out = std::fopen(out_path.c_str(), append_mode ? "ab" : "wb");
        BENCH_REQUIRE(out != nullptr);
    }

    if (write_header) {
        std::fputs(
            "host,arch,cpu_model,active_isa,threads,page_bytes,subblock_bytes,"
            "corrupted_subblocks,correct_t,pages_per_batch,sketch_cell_bytes,"
            "workspace_bytes,median_cells_per_batch,wire_sketch_bytes_per_page,"
            "wire_fnv1a64,trials,median_us_per_page,p95_us_per_page,p99_us_per_page,"
            "effective_gbps,kpages_per_sec\n",
            out);
    }

    for (uint32_t pb : {4096u, 8192u, 16384u}) {
        for (uint32_t corr : {0u, 1u, 2u, 4u, 8u}) {
            run_cell(
                out, host_tag, arch_tag, cpu_label, req_isa,
                pb, corr, num_pages, step_cells, warmup_trials, measured_trials);
        }
    }

    if (out != stdout) {
        std::fclose(out);
    }
    return 0;
}
