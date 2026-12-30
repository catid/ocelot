#include "measurement.h"
#include "splitmix64.h"
#include "workload.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace ocelot_bench;

namespace {

// Exact published salts from Astra §5.13
constexpr std::array<uint64_t, 3> kSalts = {
    UINT64_C(0x243f6a8885a308d3),
    UINT64_C(0x13198a2e03707344),
    UINT64_C(0xa4093822299f31d0),
};
constexpr uint64_t kChkSalt = UINT64_C(0x9e3779b97f4a7c15);

inline uint64_t key_hash64(const Key& k) noexcept {
    uint64_t h = UINT64_C(0x6a09e667f3bcc909) ^ k.len;
    size_t i = 0;
    for (; i + 8 <= k.len; i += 8) {
        h = mix64(h ^ load_le64(k.bytes.data() + i));
    }
    if (i < k.len) {
        uint64_t tail = 0;
        for (size_t b = 0; i + b < k.len; ++b) {
            tail |= static_cast<uint64_t>(k.bytes[i + b]) << (8 * b);
        }
        h = mix64(h ^ tail);
    }
    return h;
}

inline uint64_t key_checksum(uint64_t h) noexcept {
    return mix64(h ^ kChkSalt);
}

struct Cell {
    int32_t count = 0;
    uint64_t checksum = 0;
    std::array<uint8_t, 32> key_xor{};

    bool is_zero(uint8_t kb) const noexcept {
        if (count != 0 || checksum != 0) return false;
        for (uint8_t i = 0; i < kb; ++i) {
            if (key_xor[i] != 0) return false;
        }
        return true;
    }
};

struct FixedIBLT {
    uint8_t kb = 8;
    size_t part_len = 0;
    std::vector<Cell> cells;

    FixedIBLT(uint8_t key_bytes, size_t total_cells) : kb(key_bytes) {
        part_len = std::max<size_t>(1, (total_cells + 2) / 3);
        cells.resize(part_len * 3);
    }

    size_t num_cells() const noexcept { return cells.size(); }

    void apply(const Key& k, int32_t delta) noexcept {
        const uint64_t h = key_hash64(k);
        const uint64_t chk = key_checksum(h);
        for (size_t j = 0; j < 3; ++j) {
            const size_t idx = j * part_len + static_cast<size_t>(mix64(h ^ kSalts[j]) % part_len);
            Cell& c = cells[idx];
            c.count += delta;
            c.checksum ^= chk;
            for (uint8_t b = 0; b < kb; ++b) c.key_xor[b] ^= k.bytes[b];
        }
    }

    std::vector<uint8_t> serialize() const {
        const size_t cell_sz = static_cast<size_t>(kb) + 12;
        std::vector<uint8_t> out(cells.size() * cell_sz);
        size_t off = 0;
        for (const auto& c : cells) {
            std::memcpy(out.data() + off, c.key_xor.data(), kb);
            off += kb;
            uint64_t chk = c.checksum;
            for (int i = 0; i < 8; ++i) out[off++] = static_cast<uint8_t>((chk >> (8 * i)) & 0xffu);
            uint32_t cnt = static_cast<uint32_t>(c.count);
            for (int i = 0; i < 4; ++i) out[off++] = static_cast<uint8_t>((cnt >> (8 * i)) & 0xffu);
        }
        return out;
    }

    static FixedIBLT deserialize(uint8_t kb, const std::vector<uint8_t>& wire) {
        const size_t cell_sz = static_cast<size_t>(kb) + 12;
        const size_t n = wire.size() / cell_sz;
        FixedIBLT t(kb, n);
        size_t off = 0;
        for (auto& c : t.cells) {
            std::memcpy(c.key_xor.data(), wire.data() + off, kb);
            off += kb;
            uint64_t chk = 0;
            for (int i = 0; i < 8; ++i) chk |= static_cast<uint64_t>(wire[off++]) << (8 * i);
            c.checksum = chk;
            uint32_t cnt = 0;
            for (int i = 0; i < 4; ++i) cnt |= static_cast<uint32_t>(wire[off++]) << (8 * i);
            c.count = static_cast<int32_t>(cnt);
        }
        return t;
    }

    void subtract(const FixedIBLT& o) noexcept {
        for (size_t i = 0; i < cells.size(); ++i) {
            cells[i].count -= o.cells[i].count;
            cells[i].checksum ^= o.cells[i].checksum;
            for (uint8_t b = 0; b < kb; ++b) cells[i].key_xor[b] ^= o.cells[i].key_xor[b];
        }
    }

    bool is_pure(size_t idx, Key& out_key) const noexcept {
        const Cell& c = cells[idx];
        if (c.count != 1 && c.count != -1) return false;
        out_key.len = kb;
        std::memcpy(out_key.bytes.data(), c.key_xor.data(), kb);
        return key_checksum(key_hash64(out_key)) == c.checksum;
    }

    bool peel(std::vector<Key>& a_only, std::vector<Key>& b_only) {
        std::vector<size_t> q;
        q.reserve(cells.size());
        Key tmp{};
        for (size_t i = 0; i < cells.size(); ++i) {
            if (is_pure(i, tmp)) q.push_back(i);
        }
        for (size_t head = 0; head < q.size(); ++head) {
            const size_t idx = q[head];
            if (!is_pure(idx, tmp)) continue;
            const int32_t side = cells[idx].count;
            if (side == 1) a_only.push_back(tmp);
            else b_only.push_back(tmp);

            const uint64_t h = key_hash64(tmp);
            const uint64_t chk = key_checksum(h);
            for (size_t j = 0; j < 3; ++j) {
                const size_t pos = j * part_len + static_cast<size_t>(mix64(h ^ kSalts[j]) % part_len);
                Cell& c = cells[pos];
                c.count -= side;
                c.checksum ^= chk;
                for (uint8_t b = 0; b < kb; ++b) c.key_xor[b] ^= tmp.bytes[b];
                Key check{};
                if (is_pure(pos, check)) q.push_back(pos);
            }
        }
        for (const auto& c : cells) {
            if (!c.is_zero(kb)) return false;
        }
        return true;
    }
};

}  // namespace

int main(int argc, char** argv) {
    try {
        const CliArgs args = parse_cli(argc, argv, "oracle_150");
        const Workload w = read_workload(args.workload_path);
        const auto [want_a_only, want_b_only] = compute_ground_truth_diff(w);
        const uint8_t kb = w.header.key_bytes;

        std::vector<JsonlRecord> records;
        const uint32_t total_iters = args.warmup + args.repetitions;
        for (uint32_t iter = 0; iter < total_iters; ++iter) {
            JsonlRecord rec{};
            rec.run_id = args.run_id;
            rec.implementation = "fixed_iblt";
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

            size_t m = 24;
            int max_attempts = 1;
            if (args.mode == "oracle_135") {
                m = std::max<size_t>(9, static_cast<size_t>(std::ceil(1.35 * static_cast<double>(std::max<uint64_t>(1, rec.d)))));
                max_attempts = 4;
            } else if (args.mode == "oracle_150") {
                m = std::max<size_t>(9, static_cast<size_t>(std::ceil(1.50 * static_cast<double>(std::max<uint64_t>(1, rec.d)))));
                max_attempts = 4;
            } else if (args.mode == "oracle_200") {
                m = std::max<size_t>(12, static_cast<size_t>(std::ceil(2.00 * static_cast<double>(std::max<uint64_t>(1, rec.d)))));
                max_attempts = 4;
            } else if (args.mode == "doubling") {
                m = 24;
                max_attempts = 16;
            } else {
                throw std::invalid_argument("unknown fixed_iblt mode: " + args.mode);
            }

            std::vector<Key> got_a_only, got_b_only;
            bool ok = false;
            for (int attempt = 0; attempt < max_attempts; ++attempt) {
                if (attempt > 0) {
                    rec.extensions += 1;
                    rec.bytes_b_to_a += 8;
                    m *= 2;
                }
                const int64_t t0 = now_ns();
                FixedIBLT ta(kb, m);
                for (const auto& r : w.a) ta.apply(r.key, 1);
                const int64_t t1 = now_ns();

                FixedIBLT tb(kb, m);
                for (const auto& r : w.b) tb.apply(r.key, 1);
                const int64_t t2 = now_ns();

                auto wire = ta.serialize();
                const int64_t t3 = now_ns();

                FixedIBLT rx = FixedIBLT::deserialize(kb, wire);
                const int64_t t4 = now_ns();

                rx.subtract(tb);
                got_a_only.clear();
                got_b_only.clear();
                bool peeled = rx.peel(got_a_only, got_b_only);
                const int64_t t5 = now_ns();

                rec.build_a_ns += (t1 - t0);
                rec.build_b_ns += (t2 - t1);
                rec.serialize_ns += (t3 - t2);
                rec.deserialize_ns += (t4 - t3);
                rec.decode_ns += (t5 - t4);
                rec.cells_generated += ta.num_cells();
                rec.cell_updates += 3ULL * (w.a.size() + w.b.size());
                rec.cells_transmitted += ta.num_cells();
                rec.cells_consumed += ta.num_cells();
                rec.bytes_a_to_b += wire.size();
                rec.round_trips += 1;

                if (peeled) {
                    ok = true;
                    // Churn measurement on final succeeded table if churn present
                    if (!w.churn.empty()) {
                        int64_t ins_ns = 0, del_ns = 0;
                        uint64_t ins_c = 0, del_c = 0;
                        for (const auto& op : w.churn) {
                            if (op.operation == 0) {
                                const int64_t c0 = now_ns();
                                ta.apply(op.key, 1);
                                ins_ns += (now_ns() - c0);
                                ++ins_c;
                            } else {
                                const int64_t c0 = now_ns();
                                ta.apply(op.key, -1);
                                del_ns += (now_ns() - c0);
                                ++del_c;
                            }
                        }
                        rec.insert_ns = ins_ns;
                        rec.delete_ns = del_ns;
                        rec.insert_count = ins_c;
                        rec.delete_count = del_c;
                    }
                    break;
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
        std::cerr << "fixed_iblt adapter error: " << e.what() << "\n";
        return 1;
    }
}
