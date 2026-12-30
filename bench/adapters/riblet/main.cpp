#include "measurement.h"
#include "workload.h"

#include "RIBLT.h"
#include "ParseUtils.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using namespace ocelot_bench;

namespace {

// Exact in-memory RIBLT0 serializer/deserializer matching hoytech/riblet src/FileFormat.h
struct MemRiblet0Writer {
    std::string buf;
    int64_t prev_count = 0;

    void write_header() {
        buf += "RIBLT0";
        buf += encodeUint32LE(0);
    }

    void write_symbol(const riblet::CodedSymbol& sym) {
        if (sym.isZero()) {
            buf += encodeUint32LE(0);
            return;
        }
        int64_t delta = sym.count - prev_count;
        prev_count = sym.count;
        std::string enc;
        enc += encodeVarIntZ(delta);
        enc += sym.getHashSV();
        enc += sym.val;
        buf += encodeUint32LE(static_cast<uint32_t>(enc.size()));
        buf += enc;
    }
};


static inline uint32_t safe_u32_le(std::string_view& sv) {
    if (sv.size() < 4) throw std::runtime_error("truncated u32 in RIBLT0");
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(static_cast<uint8_t>(sv[i])) << (8 * i);
    sv.remove_prefix(4);
    return v;
}

struct MemRiblet0Reader {
    int64_t curr_count = 0;
    bool header_read = false;

    std::vector<riblet::CodedSymbol> read_chunk(std::string_view sv) {
        if (!header_read) {
            if (sv.size() < 10 || sv.substr(0, 6) != "RIBLT0") {
                throw std::runtime_error("invalid RIBLT0 header");
            }
            sv.remove_prefix(6);
            uint32_t hdr_len = safe_u32_le(sv);
            sv.remove_prefix(hdr_len);
            header_read = true;
        }
        std::vector<riblet::CodedSymbol> out;
        while (!sv.empty()) {
            uint32_t sym_len = safe_u32_le(sv);
            if (sym_len == 0) {
                out.emplace_back();
                continue;
            }
            if (sv.size() < sym_len) throw std::runtime_error("truncated RIBLT0 symbol");
            std::string_view rec = sv.substr(0, sym_len);
            sv.remove_prefix(sym_len);
            int64_t delta = decodeVarIntZ(rec);
            if (rec.size() < 16) throw std::runtime_error("truncated RIBLT0 hash");
            std::string_view hash_sv = rec.substr(0, 16);
            rec.remove_prefix(16);
            curr_count += delta;
            out.emplace_back(rec, riblet::Hash::raw(hash_sv), curr_count);
        }
        return out;
    }
};

Key sv_to_key(std::string_view sv, uint8_t key_bytes) {
    Key k{};
    k.len = key_bytes;
    if (sv.size() != key_bytes) throw std::runtime_error("unexpected decoded key size");
    std::memcpy(k.bytes.data(), sv.data(), key_bytes);
    return k;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        const CliArgs args = parse_cli(argc, argv, "streaming");
        const Workload w = read_workload(args.workload_path);
        const auto [want_a_only, want_b_only] = compute_ground_truth_diff(w);
        const uint8_t kb = w.header.key_bytes;

        std::vector<JsonlRecord> records;
        const uint32_t total_iters = args.warmup + args.repetitions;
        for (uint32_t iter = 0; iter < total_iters; ++iter) {
            JsonlRecord rec{};
            rec.run_id = args.run_id;
            rec.implementation = "riblet";
            rec.revision = "bfdb52a4727a8fdfcb59ce2e03d2118e73a329a2";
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

            std::vector<Key> got_a_only, got_b_only;
            bool ok = false;

            if (args.mode == "streaming" || args.mode == "riblt0") {
                const int64_t t0 = now_ns();
                riblet::RIBLT enc_a;
                for (const auto& r : w.a) {
                    enc_a.add(riblet::CodedSymbol(std::string_view(reinterpret_cast<const char*>(r.key.bytes.data()), kb)));
                }
                const int64_t t1 = now_ns();
                riblet::RIBLT enc_b;
                for (const auto& r : w.b) {
                    enc_b.add(riblet::CodedSymbol(std::string_view(reinterpret_cast<const char*>(r.key.bytes.data()), kb)));
                }
                const int64_t t2 = now_ns();
                rec.build_a_ns = t1 - t0;
                rec.build_b_ns = t2 - t1;

                riblet::RIBLT dec;
                MemRiblet0Writer writer;
                MemRiblet0Reader reader;
                writer.write_header();

                const size_t batch = 32;
                const size_t max_cells = std::max<size_t>(256, 8 * std::max<size_t>(1, rec.d) + 256);
                size_t produced = 0;

                while (produced < max_cells) {
                    const int64_t te0 = now_ns();
                    enc_a.expand(batch);
                    enc_b.expand(batch);
                    const int64_t te1 = now_ns();
                    rec.encode_ns += (te1 - te0);

                    const size_t wire_start = writer.buf.size();
                    const int64_t ts0 = now_ns();
                    for (size_t i = produced; i < produced + batch; ++i) {
                        writer.write_symbol(enc_a.codedSymbols[i]);
                    }
                    const int64_t ts1 = now_ns();
                    rec.serialize_ns += (ts1 - ts0);

                    const size_t slice_off = (produced == 0) ? 0 : wire_start;
                    const int64_t td0 = now_ns();
                    auto rx_syms = reader.read_chunk(std::string_view(writer.buf).substr(slice_off));
                    const int64_t td1 = now_ns();
                    rec.deserialize_ns += (td1 - td0);

                    const int64_t tp0 = now_ns();
                    for (size_t j = 0; j < rx_syms.size(); ++j) {
                        auto diff_sym = rx_syms[j];
                        diff_sym.sub(enc_b.codedSymbols[produced + j]);
                        dec.push(diff_sym);
                        dec.peel([&](const riblet::CodedSymbol& s) {
                            Key k = sv_to_key(s.getVal(), kb);
                            if (s.count > 0) got_a_only.push_back(k);
                            else got_b_only.push_back(k);
                        });
                        if (dec.isBalanced()) {
                            ok = true;
                            produced += j + 1;
                            break;
                        }
                    }
                    const int64_t tp1 = now_ns();
                    rec.decode_ns += (tp1 - tp0);

                    if (ok) break;
                    produced += batch;
                }
                rec.cells_generated = enc_a.codedSymbols.size();
                rec.cells_transmitted = enc_a.codedSymbols.size();
                rec.cells_consumed = produced;
                rec.bytes_a_to_b = writer.buf.size();
                rec.bytes_b_to_a = 8;
                rec.round_trips = 1;
            } else if (args.mode == "fixed_prefix") {
                size_t m = std::max<size_t>(16, static_cast<size_t>(std::ceil(1.8 * static_cast<double>(std::max<uint64_t>(1, rec.d)))) + 16);
                for (int attempt = 0; attempt < 6; ++attempt) {
                    if (attempt > 0) {
                        rec.extensions += 1;
                        rec.bytes_b_to_a += 8;
                        m *= 2;
                    }
                    const int64_t t0 = now_ns();
                    riblet::RIBLT enc_a;
                    enc_a.expand(m);
                    enc_a.setDoneExpanding();
                    for (const auto& r : w.a) {
                        enc_a.add(riblet::CodedSymbol(std::string_view(reinterpret_cast<const char*>(r.key.bytes.data()), kb)));
                    }
                    const int64_t t1 = now_ns();
                    riblet::RIBLT enc_b;
                    enc_b.expand(m);
                    enc_b.setDoneExpanding();
                    for (const auto& r : w.b) {
                        enc_b.add(riblet::CodedSymbol(std::string_view(reinterpret_cast<const char*>(r.key.bytes.data()), kb)));
                    }
                    const int64_t t2 = now_ns();

                    MemRiblet0Writer writer;
                    writer.write_header();
                    for (size_t i = 0; i < m; ++i) writer.write_symbol(enc_a.codedSymbols[i]);
                    const int64_t t3 = now_ns();

                    MemRiblet0Reader reader;
                    auto rx_syms = reader.read_chunk(writer.buf);
                    const int64_t t4 = now_ns();

                    riblet::RIBLT dec;
                    got_a_only.clear();
                    got_b_only.clear();
                    for (size_t i = 0; i < m; ++i) {
                        auto diff_sym = rx_syms[i];
                        diff_sym.sub(enc_b.codedSymbols[i]);
                        dec.push(diff_sym);
                    }
                    dec.peel([&](const riblet::CodedSymbol& s) {
                        Key k = sv_to_key(s.getVal(), kb);
                        if (s.count > 0) got_a_only.push_back(k);
                        else got_b_only.push_back(k);
                    });
                    const int64_t t5 = now_ns();

                    rec.build_a_ns += (t1 - t0);
                    rec.build_b_ns += (t2 - t1);
                    rec.serialize_ns += (t3 - t2);
                    rec.deserialize_ns += (t4 - t3);
                    rec.decode_ns += (t5 - t4);
                    rec.cells_generated += m;
                    rec.cells_transmitted += m;
                    rec.cells_consumed += m;
                    rec.bytes_a_to_b += writer.buf.size();
                    rec.round_trips += 1;

                    if (dec.isBalanced()) {
                        ok = true;
                        break;
                    }
                }
            } else {
                throw std::invalid_argument("unknown riblet mode: " + args.mode);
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
        std::cerr << "riblet adapter error: " << e.what() << "\n";
        return 1;
    }
}
