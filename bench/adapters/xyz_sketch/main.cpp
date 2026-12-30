#include "measurement.h"
#include "splitmix64.h"
#include "workload.h"

#include "src/XYZSketch.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <variant>
#include <vector>

using namespace ocelot_bench;

namespace {

constexpr int kCfgK = 2;
constexpr int kCfgEll = 6;
constexpr double kCalA = 0.7243668166820519;
constexpr double kCalGamma = 0.9;

uint64_t cell_bits() {
    return 30ULL * kCfgEll + static_cast<uint64_t>(64 - __builtin_clzll(2ULL * kCfgEll));
}

inline unsigned rev_byte(unsigned x) {
    x = ((x & 0x55U) << 1) | ((x >> 1) & 0x55U);
    x = ((x & 0x33U) << 2) | ((x >> 2) & 0x33U);
    return ((x & 0x0fU) << 4) | ((x >> 4) & 0x0fU);
}

void write_field(std::vector<unsigned char>& bytes, size_t& bit, unsigned x, int width) {
    while (width) {
        int off = static_cast<int>(bit % 8);
        int take = std::min(width, 8 - off);
        bytes[bit / 8] |= static_cast<unsigned char>(rev_byte(x & ((1U << take) - 1U)) >> off);
        x >>= take;
        bit += static_cast<size_t>(take);
        width -= take;
    }
}

unsigned read_field(const std::vector<unsigned char>& bytes, size_t& bit, int width) {
    unsigned res = 0;
    int used = 0;
    while (width) {
        int off = static_cast<int>(bit % 8);
        int take = std::min(width, 8 - off);
        unsigned x = (bytes[bit / 8] >> (8 - off - take)) & ((1U << take) - 1U);
        res |= (rev_byte(x) >> (8 - take)) << used;
        bit += static_cast<size_t>(take);
        used += take;
        width -= take;
    }
    return res;
}

std::vector<unsigned char> pack_sketch(const XYZSketch& sketch) {
    const uint64_t cb = cell_bits();
    std::vector<unsigned char> bytes((sketch.B.size() * cb + 7) / 8, 0);
    size_t pos = 0;
    const int counter_bits = static_cast<int>(cb - 30ULL * kCfgEll);
    for (const auto& cell : sketch.B) {
        write_field(bytes, pos, static_cast<unsigned>(cell.c), counter_bits);
        for (int j = 0; j < kCfgEll; ++j) {
            write_field(bytes, pos, static_cast<unsigned>(cell.p.v(j)), 30);
        }
    }
    return bytes;
}

XYZSketch parse_sketch(const std::vector<unsigned char>& bytes, int cells) {
    const uint64_t cb = cell_bits();
    XYZSketch sketch;
    sketch.init();
    size_t pos = 0;
    const int counter_bits = static_cast<int>(cb - 30ULL * kCfgEll);
    for (auto& cell : sketch.B) {
        unsigned count = read_field(bytes, pos, counter_bits);
        cell.c = static_cast<char>(count);
        for (int j = 0; j < kCfgEll; ++j) {
            cell.p[j] = static_cast<int>(read_field(bytes, pos, 30));
        }
    }
    return sketch;
}

int compute_z(int cells) {
    int z = static_cast<int>(std::floor(kCalGamma * std::cbrt((1.0 - kCalA) * (1.0 - kCalA) * static_cast<double>(cells)) + 0.5));
    if (z < 1) z = 1;
    if (z >= cells) z = std::max(1, cells - 1);
    return z;
}

void configure_xyz(int cells) {
    k = kCfgK;
    l = kCfgEll;
    M = cells;
    Hashing::SetHashMode(Hashing::CIRCULAR);
    Hashing::SetCircularA(kCalA);
    Hashing::SetDedupHashes(true);
    Hashing::HashingInit(compute_z(cells));
}

int project_gf230(const Key& key, bool direct30, uint64_t salt0, uint64_t salt1) {
    if (direct30) {
        uint32_t v = static_cast<uint32_t>(key.to_u64_le()) & XYZ_FIELD_MASK;
        return static_cast<int>(v == 0 ? 1u : v);
    }
    uint64_t h = siphash24(key.bytes.data(), key.len, salt0, salt1);
    uint32_t v = static_cast<uint32_t>(h % (XYZ_FIELD_SIZE - 1U)) + 1U;
    return static_cast<int>(v);
}

}  // namespace

int main(int argc, char** argv) {
    try {
        const CliArgs args = parse_cli(argc, argv, "circular_ell6");
        const Workload w = read_workload(args.workload_path);
        const auto [want_a_only, want_b_only] = compute_ground_truth_diff(w);

        tool::init(std::max(64, 16 * kCfgEll));
        tool::Pinit(std::max(64, 16 * kCfgEll));

        const bool direct30 = (w.header.key_bytes == 4) && ((w.header.flags & kFlagMax30BitKey) != 0);
        const uint64_t salt0 = mix64(w.header.trial_seed ^ UINT64_C(0x3333333333333333));
        const uint64_t salt1 = mix64(w.header.trial_seed ^ UINT64_C(0x4444444444444444));

        std::vector<int> vals_a, vals_b;
        vals_a.reserve(w.a.size());
        vals_b.reserve(w.b.size());
        std::unordered_map<int, Key> map_a, map_b;
        map_a.reserve(w.a.size() * 2 + 16);
        map_b.reserve(w.b.size() * 2 + 16);

        bool collision = false;
        for (const auto& r : w.a) {
            int v = project_gf230(r.key, direct30, salt0, salt1);
            vals_a.push_back(v);
            auto [it, ins] = map_a.emplace(v, r.key);
            if (!ins && !(it->second == r.key)) collision = true;
        }
        for (const auto& r : w.b) {
            int v = project_gf230(r.key, direct30, salt0, salt1);
            vals_b.push_back(v);
            auto [it, ins] = map_b.emplace(v, r.key);
            if (!ins && !(it->second == r.key)) collision = true;
            auto ita = map_a.find(v);
            if (ita != map_a.end() && !(ita->second == r.key)) collision = true;
        }

        std::vector<JsonlRecord> records;
        const uint32_t total_iters = args.warmup + args.repetitions;
        for (uint32_t iter = 0; iter < total_iters; ++iter) {
            JsonlRecord rec{};
            rec.run_id = args.run_id;
            rec.implementation = "xyz_sketch";
            rec.revision = "0a963d6af435d996aab7d824eb51fb1def7e19e1";
            rec.mode = args.mode;
            rec.profile = args.profile;
            rec.host = current_hostname();
            rec.architecture = current_arch();
            rec.threads = 1;
            rec.trial = args.trial;
            rec.repetition = iter >= args.warmup ? (iter - args.warmup) : 0;
            rec.seed = w.header.trial_seed;
            rec.workload_sha256 = w.sha256_hex;
            rec.distribution = distribution_name(w.header.distribution_id);
            rec.n_a = w.a.size();
            rec.n_b = w.b.size();
            rec.d = want_a_only.size() + want_b_only.size();
            rec.key_bytes = w.header.key_bytes;
            rec.short_id_bits = 30;

            if (collision) {
                rec.status = "collision_detected";
                rec.verification = "failed";
                rec.peak_rss_bytes = peak_rss_bytes();
                if (iter >= args.warmup) records.push_back(rec);
                continue;
            }

            const size_t d_true = want_a_only.size() + want_b_only.size();
            int cells = 0;
            if (args.mode == "circular_ell6") {
                // Calibrated spatial-coupled density (d/M ~ 4.5..5.55 for large d; safe floor for tiny d)
                cells = std::max(8, static_cast<int>(std::ceil(static_cast<double>(d_true) / 4.2)) + 4);
            } else if (args.mode == "doubling") {
                cells = 16;
            } else {
                throw std::invalid_argument("unknown xyz_sketch mode: " + args.mode);
            }

            std::vector<Key> got_a_only, got_b_only;
            bool ok = false;
            for (int attempt = 0; attempt < 12; ++attempt) {
                if (attempt > 0) {
                    rec.extensions += 1;
                    rec.bytes_b_to_a += 8;
                    cells = (args.mode == "doubling") ? (cells * 2) : static_cast<int>(std::ceil(cells * 1.35)) + 4;
                }
                configure_xyz(cells);
                std::seed_seq seq{
                    static_cast<uint32_t>((w.header.trial_seed + attempt) >> 32),
                    static_cast<uint32_t>(w.header.trial_seed + attempt)
                };
                rng.seed(seq);

                const int64_t t0 = now_ns();
                XYZSketch sa;
                sa.init();
                for (int v : vals_a) sa.Update(v);
                const int64_t t1 = now_ns();

                XYZSketch sb;
                sb.init();
                for (int v : vals_b) sb.Update(v);
                const int64_t t2 = now_ns();

                std::vector<unsigned char> wire = pack_sketch(sa);
                const int64_t t3 = now_ns();

                XYZSketch rx = parse_sketch(wire, cells);
                const int64_t t4 = now_ns();

                auto diff = (rx - sb).Decode(false);
                const int64_t t5 = now_ns();

                rec.build_a_ns += (t1 - t0);
                rec.build_b_ns += (t2 - t1);
                rec.serialize_ns += (t3 - t2);
                rec.deserialize_ns += (t4 - t3);
                rec.decode_ns += (t5 - t4);
                rec.cells_generated += static_cast<uint64_t>(cells);
                rec.cell_updates += static_cast<uint64_t>(kCfgK) * (vals_a.size() + vals_b.size());
                rec.cells_transmitted += static_cast<uint64_t>(cells);
                rec.cells_consumed += static_cast<uint64_t>(cells);
                rec.bytes_a_to_b += wire.size();
                rec.round_trips += 1;

                if (diff.index() == 0) {
                    const int64_t tv0 = now_ns();
                    const auto& pair_out = std::get<0>(diff);
                    got_a_only.clear();
                    got_b_only.clear();
                    bool mapped = true;
                    for (int v : pair_out.first) {
                        auto it = map_a.find(v);
                        if (it == map_a.end()) { mapped = false; break; }
                        got_a_only.push_back(it->second);
                    }
                    if (mapped) {
                        for (int v : pair_out.second) {
                            auto it = map_b.find(v);
                            if (it == map_b.end()) { mapped = false; break; }
                            got_b_only.push_back(it->second);
                        }
                    }
                    rec.verify_ns += (now_ns() - tv0);
                    if (mapped) {
                        ok = true;
                        break;
                    }
                }
            }

            if (ok && verify_exact_diff(got_a_only, got_b_only, want_a_only, want_b_only)) {
                rec.status = "ok";
                rec.verification = "exact_match";
            } else if (!ok) {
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
        std::cerr << "xyz_sketch adapter error: " << e.what() << "\n";
        return 1;
    }
}
