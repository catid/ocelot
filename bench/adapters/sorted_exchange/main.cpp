#include "measurement.h"
#include "workload.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace ocelot_bench;

int main(int argc, char** argv) {
    try {
        const CliArgs args = parse_cli(argc, argv, "cold_bulk");
        const Workload w = read_workload(args.workload_path);
        const auto [want_a_only, want_b_only] = compute_ground_truth_diff(w);
        const uint8_t kb = w.header.key_bytes;

        std::vector<Key> raw_a, raw_b;
        raw_a.reserve(w.a.size());
        raw_b.reserve(w.b.size());
        for (const auto& r : w.a) raw_a.push_back(r.key);
        for (const auto& r : w.b) raw_b.push_back(r.key);

        std::vector<Key> presorted_a = raw_a;
        std::vector<Key> presorted_b = raw_b;
        std::sort(presorted_a.begin(), presorted_a.end());
        std::sort(presorted_b.begin(), presorted_b.end());

        std::vector<JsonlRecord> records;
        const uint32_t total_iters = args.warmup + args.repetitions;
        for (uint32_t iter = 0; iter < total_iters; ++iter) {
            JsonlRecord rec{};
            rec.run_id = args.run_id;
            rec.implementation = "sorted_exchange";
            rec.revision = "suite-owned";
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
            rec.key_bytes = kb;
            rec.short_id_bits = kb * 8u;

            std::vector<Key> ka, kb_vec;
            if (args.mode == "cold_bulk") {
                const int64_t t0 = now_ns();
                ka = raw_a;
                std::sort(ka.begin(), ka.end());
                const int64_t t1 = now_ns();
                kb_vec = raw_b;
                std::sort(kb_vec.begin(), kb_vec.end());
                const int64_t t2 = now_ns();
                rec.build_a_ns = t1 - t0;
                rec.build_b_ns = t2 - t1;
            } else if (args.mode == "maintained_index") {
                ka = presorted_a;
                kb_vec = presorted_b;
            } else {
                throw std::invalid_argument("unknown sorted_exchange mode: " + args.mode);
            }

            const int64_t ts0 = now_ns();
            std::vector<uint8_t> wire(8 + ka.size() * kb);
            const uint64_t cnt = ka.size();
            for (int i = 0; i < 8; ++i) wire[i] = static_cast<uint8_t>((cnt >> (8 * i)) & 0xffu);
            for (size_t i = 0; i < ka.size(); ++i) {
                std::memcpy(wire.data() + 8 + i * kb, ka[i].bytes.data(), kb);
            }
            const int64_t ts1 = now_ns();

            std::vector<Key> rx(cnt);
            for (size_t i = 0; i < cnt; ++i) {
                rx[i].len = kb;
                std::memcpy(rx[i].bytes.data(), wire.data() + 8 + i * kb, kb);
            }
            const int64_t ts2 = now_ns();

            std::vector<Key> got_a_only, got_b_only;
            size_t ia = 0, ib = 0;
            while (ia < rx.size() && ib < kb_vec.size()) {
                if (rx[ia] < kb_vec[ib]) got_a_only.push_back(rx[ia++]);
                else if (kb_vec[ib] < rx[ia]) got_b_only.push_back(kb_vec[ib++]);
                else { ++ia; ++ib; }
            }
            while (ia < rx.size()) got_a_only.push_back(rx[ia++]);
            while (ib < kb_vec.size()) got_b_only.push_back(kb_vec[ib++]);
            const int64_t ts3 = now_ns();

            rec.serialize_ns = ts1 - ts0;
            rec.deserialize_ns = ts2 - ts1;
            rec.decode_ns = ts3 - ts2;
            rec.bytes_a_to_b = wire.size();
            rec.bytes_b_to_a = 8 + got_b_only.size() * kb;  // B notifies A of B-only keys
            rec.round_trips = 1;

            if (verify_exact_diff(got_a_only, got_b_only, want_a_only, want_b_only)) {
                rec.status = "ok";
                rec.verification = "exact_match";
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
        std::cerr << "sorted_exchange adapter error: " << e.what() << "\n";
        return 1;
    }
}
