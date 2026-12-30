#include "measurement.h"
#include "splitmix64.h"
#include "workload.h"

#include <minisketch.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace ocelot_bench;

namespace {

using SketchPtr = std::unique_ptr<minisketch, decltype(&minisketch_destroy)>;

uint32_t best_impl(uint32_t bits) {
    uint32_t best = 0;
    const uint32_t mx = minisketch_implementation_max();
    for (uint32_t i = 0; i <= mx; ++i) {
        if (minisketch_implementation_supported(bits, i)) best = i;
    }
    return best;
}

uint64_t project_key(const Key& k, uint32_t bits, uint64_t salt0, uint64_t salt1) {
    if (k.len == 4 && bits == 32) {
        uint64_t v = k.to_u64_le() & 0xffffffffULL;
        return v == 0 ? 1ULL : v;
    }
    if (k.len == 8 && bits == 64) {
        uint64_t v = k.to_u64_le();
        return v == 0 ? 1ULL : v;
    }
    uint64_t h = siphash24(k.bytes.data(), k.len, salt0, salt1);
    if (bits == 32) h &= 0xffffffffULL;
    return h == 0 ? 1ULL : h;
}

SketchPtr build_ms(const std::vector<uint64_t>& ids, uint32_t bits, uint32_t impl, size_t cap, uint64_t seed) {
    SketchPtr s(minisketch_create(bits, impl, cap), minisketch_destroy);
    if (!s) throw std::runtime_error("minisketch_create failed");
    minisketch_set_seed(s.get(), seed);
    for (uint64_t id : ids) minisketch_add_uint64(s.get(), id);
    return s;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        const CliArgs args = parse_cli(argc, argv, "oracle");
        const Workload w = read_workload(args.workload_path);
        const auto [want_a_only, want_b_only] = compute_ground_truth_diff(w);
        const uint32_t bits = (w.header.key_bytes == 4) ? 32u : 64u;
        const uint32_t impl = best_impl(bits);
        const uint64_t salt0 = mix64(w.header.trial_seed ^ UINT64_C(0x1111111111111111));
        const uint64_t salt1 = mix64(w.header.trial_seed ^ UINT64_C(0x2222222222222222));

        // Project keys and build local reverse lookup maps outside timed section
        std::vector<uint64_t> ids_a;
        std::vector<uint64_t> ids_b;
        ids_a.reserve(w.a.size());
        ids_b.reserve(w.b.size());
        std::unordered_map<uint64_t, Key> map_a, map_b;
        map_a.reserve(w.a.size() * 2 + 16);
        map_b.reserve(w.b.size() * 2 + 16);

        bool collision = false;
        for (const auto& r : w.a) {
            uint64_t id = project_key(r.key, bits, salt0, salt1);
            ids_a.push_back(id);
            auto [it, ins] = map_a.emplace(id, r.key);
            if (!ins && !(it->second == r.key)) collision = true;
        }
        for (const auto& r : w.b) {
            uint64_t id = project_key(r.key, bits, salt0, salt1);
            ids_b.push_back(id);
            auto [it, ins] = map_b.emplace(id, r.key);
            if (!ins && !(it->second == r.key)) collision = true;
            auto ita = map_a.find(id);
            if (ita != map_a.end() && !(ita->second == r.key)) collision = true;
        }

        std::vector<JsonlRecord> records;
        const uint32_t total_iters = args.warmup + args.repetitions;
        for (uint32_t iter = 0; iter < total_iters; ++iter) {
            JsonlRecord rec{};
            rec.run_id = args.run_id;
            rec.implementation = "minisketch";
            rec.revision = "d44dca4e3f64a8db6335e444fdbb6da2d15a028b";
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
            rec.short_id_bits = bits;

            if (collision) {
                rec.status = "collision_detected";
                rec.verification = "failed";
                rec.peak_rss_bytes = peak_rss_bytes();
                if (iter >= args.warmup) records.push_back(rec);
                continue;
            }

            std::vector<Key> got_a_only, got_b_only;
            bool ok = false;
            const uint64_t ms_seed = w.header.trial_seed;

            auto try_cap = [&](size_t cap, size_t prev_sent_bytes, std::vector<uint64_t>& out_diff) -> bool {
                const int64_t t0 = now_ns();
                auto sa = build_ms(ids_a, bits, impl, cap, ms_seed);
                const int64_t t1 = now_ns();
                auto sb = build_ms(ids_b, bits, impl, cap, ms_seed);
                const int64_t t2 = now_ns();

                std::vector<unsigned char> wire(minisketch_serialized_size(sa.get()));
                minisketch_serialize(sa.get(), wire.data());
                const int64_t t3 = now_ns();

                SketchPtr rx(minisketch_create(bits, impl, cap), minisketch_destroy);
                minisketch_set_seed(rx.get(), ms_seed);
                minisketch_deserialize(rx.get(), wire.data());
                const int64_t t4 = now_ns();

                minisketch_merge(sb.get(), rx.get());
                out_diff.assign(cap, 0);
                ssize_t dec_n = minisketch_decode(sb.get(), out_diff.size(), out_diff.data());
                const int64_t t5 = now_ns();

                rec.build_a_ns += (t1 - t0);
                rec.build_b_ns += (t2 - t1);
                rec.serialize_ns += (t3 - t2);
                rec.deserialize_ns += (t4 - t3);
                rec.decode_ns += (t5 - t4);
                rec.cells_generated = cap;
                rec.cells_transmitted = cap;
                rec.cells_consumed = cap;
                // Incremental extension sends only additional syndrome bytes beyond prev_sent_bytes
                const size_t incremental = wire.size() > prev_sent_bytes ? (wire.size() - prev_sent_bytes) : wire.size();
                rec.bytes_a_to_b += incremental;
                rec.round_trips += 1;

                if (dec_n < 0) return false;
                out_diff.resize(static_cast<size_t>(dec_n));
                return true;
            };

            std::vector<uint64_t> recovered_ids;
            if (args.mode == "oracle") {
                const size_t cap = std::max<size_t>(1, want_a_only.size() + want_b_only.size());
                ok = try_cap(cap, 0, recovered_ids);
            } else if (args.mode == "bip330_ext") {
                const uint64_t nmin = std::min(w.a.size(), w.b.size());
                const uint64_t ndiff = w.a.size() > w.b.size() ? (w.a.size() - w.b.size()) : (w.b.size() - w.a.size());
                const size_t c0 = std::max<size_t>(4, static_cast<size_t>(ndiff + std::ceil(0.01 * static_cast<double>(nmin)) + 1));
                size_t sent0 = 0;
                ok = try_cap(c0, 0, recovered_ids);
                if (!ok) {
                    sent0 = rec.bytes_a_to_b;
                    rec.extensions += 1;
                    rec.bytes_b_to_a += 8;  // reqsketchext control message
                    ok = try_cap(c0 * 4, sent0, recovered_ids);
                }
                if (!ok) {
                    // Explicit full-exchange fallback
                    rec.fallbacks += 1;
                    rec.round_trips += 1;
                    rec.bytes_b_to_a += 8;
                    rec.bytes_a_to_b += 8 + w.a.size() * w.header.key_bytes;
                    const int64_t tf0 = now_ns();
                    for (const auto& r : w.a) {
                        uint64_t id = project_key(r.key, bits, salt0, salt1);
                        if (map_b.find(id) == map_b.end()) got_a_only.push_back(r.key);
                    }
                    for (const auto& r : w.b) {
                        uint64_t id = project_key(r.key, bits, salt0, salt1);
                        if (map_a.find(id) == map_a.end()) got_b_only.push_back(r.key);
                    }
                    rec.decode_ns += (now_ns() - tf0);
                    ok = true;
                }
            } else if (args.mode == "doubling") {
                size_t cap = 8;
                size_t prev_sent = 0;
                const size_t max_cap = std::min<size_t>(65536, std::max<size_t>(64, (w.a.size() + w.b.size())));
                while (cap <= max_cap) {
                    if (rec.round_trips > 0) {
                        rec.extensions += 1;
                        rec.bytes_b_to_a += 8;
                    }
                    if (try_cap(cap, prev_sent, recovered_ids)) {
                        ok = true;
                        break;
                    }
                    prev_sent = rec.bytes_a_to_b;
                    cap *= 2;
                }
            } else {
                throw std::invalid_argument("unknown minisketch mode: " + args.mode);
            }

            if (ok && rec.fallbacks == 0) {
                const int64_t tv0 = now_ns();
                for (uint64_t id : recovered_ids) {
                    auto itb = map_b.find(id);
                    auto ita = map_a.find(id);
                    if (itb != map_b.end() && ita == map_a.end()) {
                        got_b_only.push_back(itb->second);
                    } else if (ita != map_a.end() && itb == map_b.end()) {
                        got_a_only.push_back(ita->second);
                    } else {
                        ok = false;
                        break;
                    }
                }
                rec.verify_ns = now_ns() - tv0;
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
        std::cerr << "minisketch adapter error: " << e.what() << "\n";
        return 1;
    }
}
