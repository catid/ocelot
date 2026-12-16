#include "measurement.h"
#include "workload.h"

#include "negentropy.h"
#include "negentropy/storage/BTreeMem.h"
#include "negentropy/storage/Vector.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

using namespace ocelot_bench;

namespace {

std::string key_to_id32(const Key& k) {
    std::string id(32, '\0');
    std::memcpy(id.data(), k.bytes.data(), k.len);
    return id;
}

Key id32_to_key(const std::string& id32, uint8_t key_bytes) {
    Key k{};
    k.len = key_bytes;
    std::memcpy(k.bytes.data(), id32.data(), key_bytes);
    return k;
}

template <typename Storage>
void run_reconcile(
    Storage& storage_a,
    Storage& storage_b,
    uint64_t frame_limit,
    uint8_t key_bytes,
    JsonlRecord& rec,
    std::vector<Key>& got_a_only,
    std::vector<Key>& got_b_only
) {
    negentropy::Negentropy<Storage> client(storage_a, frame_limit);
    negentropy::Negentropy<Storage> server(storage_b, frame_limit);

    const int64_t ti0 = now_ns();
    std::string req = client.initiate();
    rec.encode_ns += (now_ns() - ti0);

    std::unordered_set<Key, KeyHash> have_set, need_set;

    for (;;) {
        rec.bytes_a_to_b += req.size();
        const int64_t ts0 = now_ns();
        std::string resp = server.reconcile(req);
        rec.encode_ns += (now_ns() - ts0);
        rec.bytes_b_to_a += resp.size();
        rec.round_trips += 1;

        std::vector<std::string> have, need;
        const int64_t tc0 = now_ns();
        auto next = client.reconcile(resp, have, need);
        rec.decode_ns += (now_ns() - tc0);

        for (const auto& s : have) have_set.insert(id32_to_key(s, key_bytes));
        for (const auto& s : need) need_set.insert(id32_to_key(s, key_bytes));

        if (!next) break;
        req = std::move(*next);
    }

    got_a_only.assign(have_set.begin(), have_set.end());
    got_b_only.assign(need_set.begin(), need_set.end());
}

}  // namespace

int main(int argc, char** argv) {
    try {
        const CliArgs args = parse_cli(argc, argv, "btree_mem");
        const Workload w = read_workload(args.workload_path);
        const auto [want_a_only, want_b_only] = compute_ground_truth_diff(w);
        const uint8_t kb = w.header.key_bytes;

        // Pre-embed 32-byte IDs outside timed loops
        std::vector<std::pair<uint64_t, std::string>> items_a, items_b;
        items_a.reserve(w.a.size());
        items_b.reserve(w.b.size());
        for (const auto& r : w.a) items_a.emplace_back(r.timestamp, key_to_id32(r.key));
        for (const auto& r : w.b) items_b.emplace_back(r.timestamp, key_to_id32(r.key));

        std::vector<JsonlRecord> records;
        const uint32_t total_iters = args.warmup + args.repetitions;
        for (uint32_t iter = 0; iter < total_iters; ++iter) {
            JsonlRecord rec{};
            rec.run_id = args.run_id;
            rec.implementation = "negentropy";
            rec.revision = "fe0bb8ad4d636776e2e16c4f2369c4eae47f1b34";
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
            rec.short_id_bits = 256;

            std::vector<Key> got_a_only, got_b_only;

            if (args.mode == "btree_mem") {
                const int64_t t0 = now_ns();
                negentropy::storage::BTreeMem sa;
                for (const auto& [ts, id] : items_a) sa.insert(ts, id);
                const int64_t t1 = now_ns();
                negentropy::storage::BTreeMem sb;
                for (const auto& [ts, id] : items_b) sb.insert(ts, id);
                const int64_t t2 = now_ns();
                rec.build_a_ns = t1 - t0;
                rec.build_b_ns = t2 - t1;

                run_reconcile(sa, sb, args.frame_limit, kb, rec, got_a_only, got_b_only);

                // Measure incremental maintenance on churn stream if present
                if (!w.churn.empty()) {
                    int64_t ins_ns = 0, del_ns = 0;
                    uint64_t ins_c = 0, del_c = 0;
                    for (const auto& op : w.churn) {
                        const std::string id = key_to_id32(op.key);
                        if (op.operation == 0) {
                            const int64_t c0 = now_ns();
                            sa.insert(op.timestamp, id);
                            ins_ns += (now_ns() - c0);
                            ++ins_c;
                        } else {
                            const int64_t c0 = now_ns();
                            sa.erase(op.timestamp, id);
                            del_ns += (now_ns() - c0);
                            ++del_c;
                        }
                    }
                    rec.insert_ns = ins_ns;
                    rec.delete_ns = del_ns;
                    rec.insert_count = ins_c;
                    rec.delete_count = del_c;
                }
            } else if (args.mode == "vector_unsorted") {
                const int64_t t0 = now_ns();
                negentropy::storage::Vector sa;
                for (const auto& [ts, id] : items_a) sa.insert(ts, id);
                sa.seal();
                const int64_t t1 = now_ns();
                negentropy::storage::Vector sb;
                for (const auto& [ts, id] : items_b) sb.insert(ts, id);
                sb.seal();
                const int64_t t2 = now_ns();
                rec.build_a_ns = t1 - t0;
                rec.build_b_ns = t2 - t1;

                run_reconcile(sa, sb, args.frame_limit, kb, rec, got_a_only, got_b_only);
            } else {
                throw std::invalid_argument("unknown negentropy mode: " + args.mode);
            }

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
        std::cerr << "negentropy adapter error: " << e.what() << "\n";
        return 1;
    }
}
