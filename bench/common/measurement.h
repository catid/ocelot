#pragma once

#include <sys/resource.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace ocelot_bench {

struct CliArgs {
    std::string workload_path;
    std::string mode;
    std::string profile = "custom";
    std::string run_id = "phase0-selfcheck";
    std::string output_path = "-";
    std::string transcript_path;
    uint32_t threads = 1;
    uint32_t warmup = 1;
    uint32_t repetitions = 1;
    uint64_t trial = 0;
    uint64_t frame_limit = 0;
};

inline CliArgs parse_cli(int argc, char** argv, const std::string& default_mode) {
    CliArgs args{};
    args.mode = default_mode;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto need = [&](const char* name) -> std::string {
            if (i + 1 >= argc) throw std::invalid_argument(std::string("missing value for ") + name);
            return argv[++i];
        };
        if (a == "--workload") args.workload_path = need("--workload");
        else if (a == "--mode") args.mode = need("--mode");
        else if (a == "--profile") args.profile = need("--profile");
        else if (a == "--run-id") args.run_id = need("--run-id");
        else if (a == "--output") args.output_path = need("--output");
        else if (a == "--transcript") args.transcript_path = need("--transcript");
        else if (a == "--threads") args.threads = static_cast<uint32_t>(std::stoul(need("--threads")));
        else if (a == "--warmup") args.warmup = static_cast<uint32_t>(std::stoul(need("--warmup")));
        else if (a == "--repetitions") args.repetitions = static_cast<uint32_t>(std::stoul(need("--repetitions")));
        else if (a == "--trial" || a == "--trial-start") args.trial = std::stoull(need("--trial"));
        else if (a == "--trial-count") (void)need("--trial-count");
        else if (a == "--frame-limit") args.frame_limit = std::stoull(need("--frame-limit"));
        else throw std::invalid_argument("unknown flag: " + a);
    }
    if (args.workload_path.empty()) {
        throw std::invalid_argument("--workload <path> is required");
    }
    return args;
}

inline int64_t now_ns() noexcept {
    using clock = std::chrono::steady_clock;
    return std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now().time_since_epoch()).count();
}

inline uint64_t peak_rss_bytes() noexcept {
    struct rusage ru{};
    if (getrusage(RUSAGE_SELF, &ru) != 0) return 0;
#ifdef __APPLE__
    return static_cast<uint64_t>(ru.ru_maxrss);
#else
    return static_cast<uint64_t>(ru.ru_maxrss) * 1024ULL;
#endif
}

inline std::string current_hostname() {
    char buf[256] = {};
    if (gethostname(buf, sizeof(buf) - 1) == 0) return std::string(buf);
    return "unknown";
}

inline std::string current_arch() {
#if defined(__x86_64__) || defined(_M_X64)
    return "x86_64";
#elif defined(__aarch64__) || defined(_M_ARM64)
    return "aarch64";
#else
    return "unknown";
#endif
}

inline std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (unsigned char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else out.push_back(static_cast<char>(c));
    }
    out.push_back('"');
    return out;
}

inline std::string hex_u64(uint64_t v) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::setfill('0') << std::setw(16) << v;
    return oss.str();
}

struct JsonlRecord {
    int schema = 1;
    std::string run_id;
    std::string implementation;
    std::string revision;
    std::string mode;
    std::string profile;
    std::string host;
    std::string architecture;
    uint32_t threads = 1;
    uint64_t trial = 0;
    uint32_t repetition = 0;
    uint64_t seed = 0;
    std::string workload_sha256;
    std::string distribution;
    uint64_t n_a = 0;
    uint64_t n_b = 0;
    uint64_t d = 0;
    uint32_t key_bytes = 0;
    uint32_t short_id_bits = 0;

    int64_t build_a_ns = 0;
    int64_t build_b_ns = 0;
    int64_t encode_ns = 0;
    int64_t serialize_ns = 0;
    int64_t deserialize_ns = 0;
    int64_t decode_ns = 0;
    int64_t verify_ns = 0;
    std::optional<int64_t> insert_ns;
    std::optional<int64_t> delete_ns;
    uint64_t insert_count = 0;
    uint64_t delete_count = 0;

    uint64_t cells_generated = 0;
    uint64_t cell_updates = 0;
    uint64_t cells_transmitted = 0;
    uint64_t cells_consumed = 0;
    uint64_t bytes_a_to_b = 0;
    uint64_t bytes_b_to_a = 0;
    uint64_t application_bytes = 0;
    uint64_t round_trips = 0;
    uint64_t extensions = 0;
    uint64_t fallbacks = 0;
    uint64_t peak_rss_bytes = 0;
    std::optional<uint64_t> allocator_peak_bytes;
    std::optional<uint64_t> hot_allocations;
    std::string status = "ok";
    std::string verification = "exact_match";
    std::optional<std::string> transcript_id;

    std::string to_json_line() const {
        auto opt_i64 = [](const std::optional<int64_t>& v) -> std::string {
            return v ? std::to_string(*v) : "null";
        };
        auto opt_u64 = [](const std::optional<uint64_t>& v) -> std::string {
            return v ? std::to_string(*v) : "null";
        };
        auto opt_str = [](const std::optional<std::string>& v) -> std::string {
            return v ? json_escape(*v) : "null";
        };
        std::ostringstream o;
        o << "{"
          << "\"schema\":" << schema
          << ",\"run_id\":" << json_escape(run_id)
          << ",\"implementation\":" << json_escape(implementation)
          << ",\"revision\":" << json_escape(revision)
          << ",\"mode\":" << json_escape(mode)
          << ",\"profile\":" << json_escape(profile)
          << ",\"host\":" << json_escape(host)
          << ",\"architecture\":" << json_escape(architecture)
          << ",\"threads\":" << threads
          << ",\"trial\":" << trial
          << ",\"repetition\":" << repetition
          << ",\"seed_hex\":" << json_escape(hex_u64(seed))
          << ",\"workload_sha256\":" << json_escape(workload_sha256)
          << ",\"distribution\":" << json_escape(distribution)
          << ",\"n_a\":" << n_a
          << ",\"n_b\":" << n_b
          << ",\"d\":" << d
          << ",\"key_bytes\":" << key_bytes
          << ",\"short_id_bits\":" << short_id_bits
          << ",\"build_a_ns\":" << build_a_ns
          << ",\"build_b_ns\":" << build_b_ns
          << ",\"encode_ns\":" << encode_ns
          << ",\"serialize_ns\":" << serialize_ns
          << ",\"deserialize_ns\":" << deserialize_ns
          << ",\"decode_ns\":" << decode_ns
          << ",\"verify_ns\":" << verify_ns
          << ",\"insert_ns\":" << opt_i64(insert_ns)
          << ",\"delete_ns\":" << opt_i64(delete_ns)
          << ",\"insert_count\":" << insert_count
          << ",\"delete_count\":" << delete_count
          << ",\"cells_generated\":" << cells_generated
          << ",\"cell_updates\":" << cell_updates
          << ",\"cells_transmitted\":" << cells_transmitted
          << ",\"cells_consumed\":" << cells_consumed
          << ",\"bytes_a_to_b\":" << bytes_a_to_b
          << ",\"bytes_b_to_a\":" << bytes_b_to_a
          << ",\"application_bytes\":" << application_bytes
          << ",\"round_trips\":" << round_trips
          << ",\"extensions\":" << extensions
          << ",\"fallbacks\":" << fallbacks
          << ",\"peak_rss_bytes\":" << peak_rss_bytes
          << ",\"allocator_peak_bytes\":" << opt_u64(allocator_peak_bytes)
          << ",\"hot_allocations\":" << opt_u64(hot_allocations)
          << ",\"status\":" << json_escape(status)
          << ",\"verification\":" << json_escape(verification)
          << ",\"transcript_id\":" << opt_str(transcript_id)
          << "}";
        return o.str();
    }
};

inline void emit_jsonl(const std::string& output_path, const std::vector<JsonlRecord>& recs) {
    if (output_path == "-" || output_path.empty()) {
        for (const auto& r : recs) std::cout << r.to_json_line() << '\n';
        return;
    }
    std::ofstream ofs(output_path, std::ios::out | std::ios::app);
    if (!ofs) throw std::runtime_error("failed to open jsonl output: " + output_path);
    for (const auto& r : recs) ofs << r.to_json_line() << '\n';
}

}  // namespace ocelot_bench
