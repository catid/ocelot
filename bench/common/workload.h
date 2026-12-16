#pragma once

#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace ocelot_bench {

inline constexpr uint8_t kDistUniform       = 1;
inline constexpr uint8_t kDistRecentTail    = 2;
inline constexpr uint8_t kDist10HistHoles   = 3;
inline constexpr uint8_t kDistOneSided      = 4;
inline constexpr uint8_t kDistBimodal       = 5;
inline constexpr uint8_t kDist10WriterBurst = 6;
inline constexpr uint8_t kDistChurn         = 7;

inline constexpr uint32_t kFlagAllowZeroKey = 0x0001u;
inline constexpr uint32_t kFlagMax30BitKey  = 0x0002u;

inline std::string distribution_name(uint8_t dist_id) {
    switch (dist_id) {
        case kDistUniform:       return "uniform";
        case kDistRecentTail:    return "recent_tail";
        case kDist10HistHoles:   return "10_hist_holes";
        case kDistOneSided:      return "one_sided";
        case kDistBimodal:       return "bimodal";
        case kDist10WriterBurst: return "10_writer_bursts";
        case kDistChurn:         return "churn";
        default:                 return "unknown";
    }
}

struct Key {
    uint8_t len = 0;
    std::array<uint8_t, 32> bytes{};

    bool operator==(const Key& o) const noexcept {
        return len == o.len && std::memcmp(bytes.data(), o.bytes.data(), len) == 0;
    }
    bool operator<(const Key& o) const noexcept {
        if (len != o.len) return len < o.len;
        return std::memcmp(bytes.data(), o.bytes.data(), len) < 0;
    }
    uint64_t to_u64_le() const noexcept {
        uint64_t v = 0;
        const size_t n = len < 8 ? len : 8;
        for (size_t i = 0; i < n; ++i) {
            v |= static_cast<uint64_t>(bytes[i]) << (8 * i);
        }
        return v;
    }
    static Key from_u64_le(uint64_t v, uint8_t key_len) noexcept {
        Key k{};
        k.len = key_len;
        const size_t n = key_len < 8 ? key_len : 8;
        for (size_t i = 0; i < n; ++i) {
            k.bytes[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xffu);
        }
        return k;
    }
};

struct KeyHash {
    size_t operator()(const Key& k) const noexcept {
        uint64_t h = UINT64_C(0x9e3779b97f4a7c15) ^ k.len;
        for (uint8_t i = 0; i < k.len; ++i) {
            h ^= k.bytes[i];
            h *= UINT64_C(0xbf58476d1ce4e5b9);
            h ^= h >> 27;
        }
        return static_cast<size_t>(h);
    }
};

struct Record {
    uint64_t timestamp = 0;
    Key key{};
};

struct ChurnOp {
    uint64_t logical_time = 0;
    uint8_t endpoint = 0;   // 0 = A, 1 = B
    uint8_t operation = 0;  // 0 = insert, 1 = delete
    uint64_t timestamp = 0;
    Key key{};
};

struct WorkloadHeader {
    char magic[8] = {'O','C','E','L','O','T','0','1'};
    uint16_t format_version = 1;
    uint8_t distribution_id = kDistUniform;
    uint8_t key_bytes = 8;
    uint32_t flags = 0;
    uint64_t trial_seed = 0;
    uint64_t count_a = 0;
    uint64_t count_b = 0;
    uint64_t ground_truth_d = 0;
    uint64_t churn_count = 0;
    uint64_t reserved = 0;
};

struct Workload {
    WorkloadHeader header{};
    std::string sha256_hex;
    std::vector<Record> a;
    std::vector<Record> b;
    std::vector<ChurnOp> churn;
};

namespace detail {
inline void put_u16_le(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xffu));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xffu));
}
inline void put_u32_le(std::vector<uint8_t>& buf, uint32_t v) {
    for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xffu));
}
inline void put_u64_le(std::vector<uint8_t>& buf, uint64_t v) {
    for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xffu));
}
inline uint16_t get_u16_le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}
inline uint32_t get_u32_le(const uint8_t* p) {
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(p[i]) << (8 * i);
    return v;
}
inline uint64_t get_u64_le(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}
}  // namespace detail

inline std::string sha256_hex_bytes(const uint8_t* data, size_t len) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(data, len, digest);
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (unsigned char c : digest) oss << std::setw(2) << static_cast<unsigned>(c);
    return oss.str();
}

inline std::string write_workload(const std::string& path, const Workload& w) {
    if (w.header.key_bytes != 4 && w.header.key_bytes != 8 &&
        w.header.key_bytes != 16 && w.header.key_bytes != 32) {
        throw std::invalid_argument("key_bytes must be 4, 8, 16, or 32");
    }
    const size_t k = w.header.key_bytes;
    const size_t total_bytes =
        64 + (w.a.size() + w.b.size()) * (8 + k) + w.churn.size() * (18 + k);
    std::vector<uint8_t> buf;
    buf.reserve(total_bytes);

    buf.insert(buf.end(), w.header.magic, w.header.magic + 8);
    detail::put_u16_le(buf, w.header.format_version);
    buf.push_back(w.header.distribution_id);
    buf.push_back(w.header.key_bytes);
    detail::put_u32_le(buf, w.header.flags);
    detail::put_u64_le(buf, w.header.trial_seed);
    detail::put_u64_le(buf, w.a.size());
    detail::put_u64_le(buf, w.b.size());
    detail::put_u64_le(buf, w.header.ground_truth_d);
    detail::put_u64_le(buf, w.churn.size());
    detail::put_u64_le(buf, w.header.reserved);

    for (const auto& r : w.a) {
        detail::put_u64_le(buf, r.timestamp);
        buf.insert(buf.end(), r.key.bytes.data(), r.key.bytes.data() + k);
    }
    for (const auto& r : w.b) {
        detail::put_u64_le(buf, r.timestamp);
        buf.insert(buf.end(), r.key.bytes.data(), r.key.bytes.data() + k);
    }
    for (const auto& c : w.churn) {
        detail::put_u64_le(buf, c.logical_time);
        buf.push_back(c.endpoint);
        buf.push_back(c.operation);
        detail::put_u64_le(buf, c.timestamp);
        buf.insert(buf.end(), c.key.bytes.data(), c.key.bytes.data() + k);
    }

    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) throw std::runtime_error("failed to open workload output: " + path);
    ofs.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
    if (!ofs) throw std::runtime_error("failed writing workload: " + path);
    return sha256_hex_bytes(buf.data(), buf.size());
}

inline Workload read_workload(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs) throw std::runtime_error("failed to open workload: " + path);
    const std::streamsize sz = ifs.tellg();
    if (sz < 64) throw std::runtime_error("workload file too small: " + path);
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (!ifs.read(reinterpret_cast<char*>(buf.data()), sz)) {
        throw std::runtime_error("failed reading workload: " + path);
    }

    Workload w{};
    w.sha256_hex = sha256_hex_bytes(buf.data(), buf.size());
    if (std::memcmp(buf.data(), "OCELOT01", 8) != 0) {
        throw std::runtime_error("invalid workload magic (expected OCELOT01)");
    }
    std::memcpy(w.header.magic, buf.data(), 8);
    w.header.format_version = detail::get_u16_le(buf.data() + 8);
    w.header.distribution_id = buf[10];
    w.header.key_bytes = buf[11];
    w.header.flags = detail::get_u32_le(buf.data() + 12);
    w.header.trial_seed = detail::get_u64_le(buf.data() + 16);
    w.header.count_a = detail::get_u64_le(buf.data() + 24);
    w.header.count_b = detail::get_u64_le(buf.data() + 32);
    w.header.ground_truth_d = detail::get_u64_le(buf.data() + 40);
    w.header.churn_count = detail::get_u64_le(buf.data() + 48);
    w.header.reserved = detail::get_u64_le(buf.data() + 56);

    const size_t k = w.header.key_bytes;
    if (k != 4 && k != 8 && k != 16 && k != 32) {
        throw std::runtime_error("unsupported key_bytes in workload");
    }
    const size_t expected =
        64 + (w.header.count_a + w.header.count_b) * (8 + k) + w.header.churn_count * (18 + k);
    if (buf.size() != expected) {
        throw std::runtime_error("workload byte length mismatch");
    }

    size_t off = 64;
    w.a.resize(static_cast<size_t>(w.header.count_a));
    for (auto& r : w.a) {
        r.timestamp = detail::get_u64_le(buf.data() + off);
        off += 8;
        r.key.len = w.header.key_bytes;
        std::memcpy(r.key.bytes.data(), buf.data() + off, k);
        off += k;
    }
    w.b.resize(static_cast<size_t>(w.header.count_b));
    for (auto& r : w.b) {
        r.timestamp = detail::get_u64_le(buf.data() + off);
        off += 8;
        r.key.len = w.header.key_bytes;
        std::memcpy(r.key.bytes.data(), buf.data() + off, k);
        off += k;
    }
    w.churn.resize(static_cast<size_t>(w.header.churn_count));
    for (auto& c : w.churn) {
        c.logical_time = detail::get_u64_le(buf.data() + off);
        off += 8;
        c.endpoint = buf[off++];
        c.operation = buf[off++];
        c.timestamp = detail::get_u64_le(buf.data() + off);
        off += 8;
        c.key.len = w.header.key_bytes;
        std::memcpy(c.key.bytes.data(), buf.data() + off, k);
        off += k;
    }
    return w;
}

// Compute exact ground-truth directional symmetric differences OUTSIDE timed regions.
inline std::pair<std::vector<Key>, std::vector<Key>> compute_ground_truth_diff(const Workload& w) {
    std::vector<Key> ka;
    ka.reserve(w.a.size());
    for (const auto& r : w.a) ka.push_back(r.key);
    std::sort(ka.begin(), ka.end());

    std::vector<Key> kb;
    kb.reserve(w.b.size());
    for (const auto& r : w.b) kb.push_back(r.key);
    std::sort(kb.begin(), kb.end());

    std::vector<Key> a_only, b_only;
    std::set_difference(ka.begin(), ka.end(), kb.begin(), kb.end(), std::back_inserter(a_only));
    std::set_difference(kb.begin(), kb.end(), ka.begin(), ka.end(), std::back_inserter(b_only));
    return {std::move(a_only), std::move(b_only)};
}

inline bool verify_exact_diff(
    std::vector<Key> got_a_only,
    std::vector<Key> got_b_only,
    const std::vector<Key>& want_a_only,
    const std::vector<Key>& want_b_only
) {
    std::sort(got_a_only.begin(), got_a_only.end());
    got_a_only.erase(std::unique(got_a_only.begin(), got_a_only.end()), got_a_only.end());
    std::sort(got_b_only.begin(), got_b_only.end());
    got_b_only.erase(std::unique(got_b_only.begin(), got_b_only.end()), got_b_only.end());
    return got_a_only == want_a_only && got_b_only == want_b_only;
}

}  // namespace ocelot_bench
