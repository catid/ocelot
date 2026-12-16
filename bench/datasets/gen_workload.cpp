#include "splitmix64.h"
#include "workload.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <vector>

using namespace ocelot_bench;

namespace {

struct GenOptions {
    std::string out_path;
    std::string profile = "custom";
    std::string distribution = "uniform";
    uint64_t n = 1000;
    uint64_t d = 16;
    uint32_t key_bytes = 8;
    uint64_t trial_id = 0;
    uint64_t churn_ops = 0;
    double a_only_ratio = 0.5;
    bool allow_zero = false;
    bool max_30bit = false;
};

uint8_t parse_dist(const std::string& name) {
    if (name == "uniform") return kDistUniform;
    if (name == "recent_tail") return kDistRecentTail;
    if (name == "10_hist_holes") return kDist10HistHoles;
    if (name == "one_sided") return kDistOneSided;
    if (name == "bimodal") return kDistBimodal;
    if (name == "10_writer_bursts") return kDist10WriterBurst;
    if (name == "churn") return kDistChurn;
    throw std::invalid_argument("unknown distribution: " + name);
}

Key gen_unique_key(
    uint64_t& key_state,
    uint8_t key_bytes,
    bool allow_zero,
    bool max_30bit,
    std::unordered_set<Key, KeyHash>& seen
) {
    for (;;) {
        Key k{};
        k.len = key_bytes;
        const size_t words = (key_bytes + 7) / 8;
        size_t pos = 0;
        for (size_t w = 0; w < words; ++w) {
            uint64_t v = splitmix64(key_state);
            for (size_t b = 0; b < 8 && pos < key_bytes; ++b, ++pos) {
                k.bytes[pos] = static_cast<uint8_t>((v >> (8 * b)) & 0xffu);
            }
        }
        if (max_30bit && key_bytes == 4) {
            k.bytes[3] &= 0x3fu;  // strictly < 2^30
        }
        bool is_zero = true;
        for (uint8_t i = 0; i < key_bytes; ++i) {
            if (k.bytes[i] != 0) {
                is_zero = false;
                break;
            }
        }
        if (!allow_zero && is_zero) continue;
        if (seen.insert(k).second) return k;
    }
}

void fisher_yates(std::vector<Record>& vec, uint64_t& state) {
    for (size_t i = vec.size(); i > 1; --i) {
        const size_t j = static_cast<size_t>(bounded_u64(state, i));
        std::swap(vec[i - 1], vec[j]);
    }
}

// Bimodal unknown-d prior for Profile D (CRDT): 20% 0, 60% 2..10, 10% 1000, 8% 10000, 2% 100000
uint64_t sample_bimodal_d(uint64_t& diff_state, uint64_t n) {
    const uint64_t r = bounded_u64(diff_state, 100);
    uint64_t d = 0;
    if (r < 20) d = 0;
    else if (r < 80) d = 2 + bounded_u64(diff_state, 9);
    else if (r < 90) d = 1000;
    else if (r < 98) d = 10000;
    else d = 100000;
    return std::min<uint64_t>(d, n);
}

void apply_profile_defaults(GenOptions& opt, bool has_n, bool has_d, bool has_kb, bool has_dist, bool has_churn) {
    if (opt.profile == "profile_a_erlay") {
        if (!has_n) opt.n = 210;
        if (!has_d) opt.d = 16;
        if (!has_kb) opt.key_bytes = 4;
        if (!has_dist) opt.distribution = "uniform";
    } else if (opt.profile == "profile_b_nostr") {
        if (!has_n) opt.n = 100000;
        if (!has_d) opt.d = 1000;
        if (!has_kb) opt.key_bytes = 32;
        if (!has_dist) opt.distribution = "recent_tail";
    } else if (opt.profile == "profile_c_mempool") {
        if (!has_n) opt.n = 250000;
        if (!has_d) opt.d = 2000;
        if (!has_kb) opt.key_bytes = 8;
        if (!has_dist) opt.distribution = "churn";
        if (!has_churn) opt.churn_ops = 20000;
    } else if (opt.profile == "profile_d_crdt") {
        if (!has_n) opt.n = 100000;
        if (!has_kb) opt.key_bytes = 32;
        if (!has_dist) opt.distribution = "10_writer_bursts";
        if (!has_d) opt.d = 1000;
    }
}

}  // namespace

int main(int argc, char** argv) {
    try {
        verify_splitmix64_golden();

        GenOptions opt{};
        bool has_n = false, has_d = false, has_kb = false, has_dist = false, has_churn = false;
        for (int i = 1; i < argc; ++i) {
            std::string a = argv[i];
            auto need = [&](const char* f) -> std::string {
                if (i + 1 >= argc) throw std::invalid_argument(std::string("missing arg for ") + f);
                return argv[++i];
            };
            if (a == "--out") opt.out_path = need("--out");
            else if (a == "--profile") opt.profile = need("--profile");
            else if (a == "--distribution") { opt.distribution = need("--distribution"); has_dist = true; }
            else if (a == "--n") { opt.n = std::stoull(need("--n")); has_n = true; }
            else if (a == "--d") { opt.d = std::stoull(need("--d")); has_d = true; }
            else if (a == "--key-bytes") { opt.key_bytes = static_cast<uint32_t>(std::stoul(need("--key-bytes"))); has_kb = true; }
            else if (a == "--trial") opt.trial_id = std::stoull(need("--trial"));
            else if (a == "--churn-ops") { opt.churn_ops = std::stoull(need("--churn-ops")); has_churn = true; }
            else if (a == "--a-only-ratio") opt.a_only_ratio = std::stod(need("--a-only-ratio"));
            else if (a == "--allow-zero") opt.allow_zero = true;
            else if (a == "--max-30bit") opt.max_30bit = true;
            else throw std::invalid_argument("unknown flag: " + a);
        }
        if (opt.out_path.empty()) {
            throw std::invalid_argument("--out <path.bin> is required");
        }
        apply_profile_defaults(opt, has_n, has_d, has_kb, has_dist, has_churn);

        const uint8_t dist_id = parse_dist(opt.distribution);
        const uint64_t seed_base = domain_seed(kAuditDomainTag, derive_trial_seed(opt.trial_id));
        uint64_t key_state   = mix64(seed_base ^ 1ULL);
        uint64_t time_state  = mix64(seed_base ^ 2ULL);
        uint64_t diff_state  = mix64(seed_base ^ 3ULL);
        uint64_t order_state = mix64(seed_base ^ 4ULL);
        uint64_t churn_state = mix64(seed_base ^ 5ULL);

        uint64_t d = opt.d;
        if (dist_id == kDistBimodal && !has_d) {
            d = sample_bimodal_d(diff_state, opt.n);
        }
        if (d > 2 * opt.n) {
            throw std::invalid_argument("infeasible workload: d > 2 * N");
        }

        uint64_t a_only_cnt = 0;
        uint64_t b_only_cnt = 0;
        if (dist_id == kDistOneSided) {
            a_only_cnt = std::min<uint64_t>(d, opt.n);
            b_only_cnt = d - a_only_cnt;
        } else {
            a_only_cnt = static_cast<uint64_t>(std::min<double>(
                static_cast<double>(opt.n),
                std::ceil(static_cast<double>(d) * opt.a_only_ratio)));
            b_only_cnt = d - a_only_cnt;
            if (b_only_cnt > opt.n) {
                b_only_cnt = opt.n;
                a_only_cnt = d - b_only_cnt;
            }
        }
        const uint64_t shared_cnt = opt.n - std::max(a_only_cnt, b_only_cnt);
        const uint64_t total_unique = shared_cnt + a_only_cnt + b_only_cnt;

        std::unordered_set<Key, KeyHash> seen;
        seen.reserve(static_cast<size_t>(total_unique * 1.4 + opt.churn_ops + 64));

        // Base timeline (Unix epoch 2026-01-01 + monotonic steps so timestamps are realistic for Negentropy)
        constexpr uint64_t kBaseTs = UINT64_C(1767225600);
        constexpr uint64_t kHorizon = UINT64_C(86400 * 30);  // 30 days in seconds

        std::vector<Record> shared(shared_cnt);
        std::vector<Record> a_only(a_only_cnt);
        std::vector<Record> b_only(b_only_cnt);

        auto assign_ts_uniform = [&](uint64_t& st) -> uint64_t {
            return kBaseTs + bounded_u64(st, kHorizon);
        };

        for (auto& r : shared) {
            r.key = gen_unique_key(key_state, static_cast<uint8_t>(opt.key_bytes), opt.allow_zero, opt.max_30bit, seen);
            r.timestamp = assign_ts_uniform(time_state);
        }

        // Assign exclusive timestamps according to distribution
        const uint64_t recent_span = std::max<uint64_t>(1, kHorizon / 100);  // newest 1% of timeline
        const uint64_t recent_start = kBaseTs + kHorizon - recent_span;
        std::array<uint64_t, 10> hole_centers{};
        for (size_t i = 0; i < 10; ++i) {
            hole_centers[i] = kBaseTs + bounded_u64(diff_state, kHorizon - 600);
        }

        auto assign_exclusive_ts = [&](size_t idx) -> uint64_t {
            if (dist_id == kDistRecentTail) {
                // 90% in newest 1% window, 10% geometrically decaying older tail
                if (bounded_u64(diff_state, 100) < 90) {
                    return recent_start + bounded_u64(time_state, recent_span);
                }
                const uint64_t bucket = bounded_u64(diff_state, 10);
                const uint64_t age = std::min<uint64_t>(kHorizon - 1, recent_span * (1ULL << std::min<uint64_t>(bucket, 6)));
                return kBaseTs + kHorizon - 1 - bounded_u64(time_state, age + 1);
            }
            if (dist_id == kDist10HistHoles) {
                const uint64_t c = hole_centers[idx % 10];
                return c + bounded_u64(time_state, 300);
            }
            if (dist_id == kDist10WriterBurst) {
                // 10 offline writers emitting contiguous causal burst windows
                const uint64_t writer = idx % 10;
                const uint64_t burst_base = recent_start + (writer * recent_span) / 10;
                return burst_base + bounded_u64(time_state, std::max<uint64_t>(1, recent_span / 20));
            }
            return assign_ts_uniform(time_state);
        };

        for (size_t i = 0; i < a_only.size(); ++i) {
            a_only[i].key = gen_unique_key(key_state, static_cast<uint8_t>(opt.key_bytes), opt.allow_zero, opt.max_30bit, seen);
            a_only[i].timestamp = assign_exclusive_ts(i);
        }
        for (size_t i = 0; i < b_only.size(); ++i) {
            b_only[i].key = gen_unique_key(key_state, static_cast<uint8_t>(opt.key_bytes), opt.allow_zero, opt.max_30bit, seen);
            b_only[i].timestamp = assign_exclusive_ts(i + a_only.size());
        }

        Workload w{};
        w.header.format_version = 1;
        w.header.distribution_id = dist_id;
        w.header.key_bytes = static_cast<uint8_t>(opt.key_bytes);
        w.header.flags = (opt.allow_zero ? kFlagAllowZeroKey : 0u) | (opt.max_30bit ? kFlagMax30BitKey : 0u);
        w.header.trial_seed = seed_base;
        w.header.ground_truth_d = a_only.size() + b_only.size();

        w.a.reserve(shared.size() + a_only.size());
        w.a.insert(w.a.end(), shared.begin(), shared.end());
        w.a.insert(w.a.end(), a_only.begin(), a_only.end());

        w.b.reserve(shared.size() + b_only.size());
        w.b.insert(w.b.end(), shared.begin(), shared.end());
        w.b.insert(w.b.end(), b_only.begin(), b_only.end());

        fisher_yates(w.a, order_state);
        fisher_yates(w.b, order_state);

        // Optional sliding-window churn stream (50:50 insert/delete on live pool)
        if (opt.churn_ops > 0) {
            std::vector<Record> live_a = w.a;
            w.churn.reserve(opt.churn_ops);
            for (uint64_t t = 0; t < opt.churn_ops; ++t) {
                ChurnOp op{};
                op.logical_time = t + 1;
                op.endpoint = static_cast<uint8_t>(bounded_u64(churn_state, 2));
                const bool do_delete = (t & 1ULL) == 1ULL && !live_a.empty();
                if (!do_delete) {
                    op.operation = 0;  // insert
                    op.timestamp = kBaseTs + kHorizon + t;
                    op.key = gen_unique_key(key_state, static_cast<uint8_t>(opt.key_bytes), opt.allow_zero, opt.max_30bit, seen);
                    live_a.push_back(Record{op.timestamp, op.key});
                } else {
                    op.operation = 1;  // delete
                    const size_t idx = static_cast<size_t>(bounded_u64(churn_state, live_a.size()));
                    op.timestamp = live_a[idx].timestamp;
                    op.key = live_a[idx].key;
                    live_a[idx] = live_a.back();
                    live_a.pop_back();
                }
                w.churn.push_back(op);
            }
        }

        const std::string sha = write_workload(opt.out_path, w);
        std::cout << "{\"out\":" << "\"" << opt.out_path << "\""
                  << ",\"profile\":\"" << opt.profile << "\""
                  << ",\"distribution\":\"" << distribution_name(dist_id) << "\""
                  << ",\"n_a\":" << w.a.size()
                  << ",\"n_b\":" << w.b.size()
                  << ",\"d\":" << w.header.ground_truth_d
                  << ",\"a_only\":" << a_only.size()
                  << ",\"b_only\":" << b_only.size()
                  << ",\"key_bytes\":" << opt.key_bytes
                  << ",\"churn_ops\":" << w.churn.size()
                  << ",\"sha256\":\"" << sha << "\"}\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "gen_workload error: " << e.what() << "\n";
        return 1;
    }
}
