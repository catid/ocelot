/*
 * Ocelot Track-1 Comprehensive Unit, Differential, Zero-Alloc & 100,000-Trial Adversarial Test Suite
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot.h"
#include "core/ocelot_core_internal.hpp"

#include <atomic>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <new>
#include <thread>
#include <vector>
#include <algorithm>

/* --------------------------------------------------------------------------
 * Thread-Local Hot-Path Zero-Allocation Guard
 * -------------------------------------------------------------------------- */
static thread_local int g_forbid_heap_depth = 0;
static std::atomic<uint64_t> g_hot_heap_violations{0};

struct HotAllocGuard {
    HotAllocGuard() noexcept { ++g_forbid_heap_depth; }
    ~HotAllocGuard() noexcept { --g_forbid_heap_depth; }
};

#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
#  if defined(__has_feature)
#    if !__has_feature(address_sanitizer) && !__has_feature(thread_sanitizer)
#      define OCELOT_ALLOW_NEW_INTERPOSE 1
#    endif
#  else
#    define OCELOT_ALLOW_NEW_INTERPOSE 1
#  endif
#endif

#if defined(OCELOT_ALLOW_NEW_INTERPOSE)
__attribute__((noinline)) void* operator new(std::size_t sz) {
    if (g_forbid_heap_depth > 0) {
        g_hot_heap_violations.fetch_add(1, std::memory_order_relaxed);
    }
    void* p = std::malloc(sz ? sz : 1u);
    if (!p) std::abort();
    return p;
}
__attribute__((noinline)) void* operator new[](std::size_t sz) {
    if (g_forbid_heap_depth > 0) {
        g_hot_heap_violations.fetch_add(1, std::memory_order_relaxed);
    }
    void* p = std::malloc(sz ? sz : 1u);
    if (!p) std::abort();
    return p;
}
__attribute__((noinline)) void operator delete(void* p) noexcept { std::free(p); }
__attribute__((noinline)) void operator delete[](void* p) noexcept { std::free(p); }
__attribute__((noinline)) void operator delete(void* p, std::size_t) noexcept { std::free(p); }
__attribute__((noinline)) void operator delete[](void* p, std::size_t) noexcept { std::free(p); }
#endif

#if defined(__GLIBC__) && defined(OCELOT_ALLOW_NEW_INTERPOSE)
#  define OCELOT_INTERPOSE_GLIBC_MALLOC 1
#endif

#if defined(OCELOT_INTERPOSE_GLIBC_MALLOC)
extern "C" void* __libc_malloc(size_t size);
extern "C" void* __libc_calloc(size_t nmemb, size_t size);
extern "C" void* __libc_realloc(void* ptr, size_t size);

extern "C" void* malloc(size_t size) {
    if (g_forbid_heap_depth > 0) {
        g_hot_heap_violations.fetch_add(1, std::memory_order_relaxed);
    }
    return __libc_malloc(size);
}
extern "C" void* calloc(size_t nmemb, size_t size) {
    if (g_forbid_heap_depth > 0) {
        g_hot_heap_violations.fetch_add(1, std::memory_order_relaxed);
    }
    return __libc_calloc(nmemb, size);
}
extern "C" void* realloc(void* ptr, size_t size) {
    if (g_forbid_heap_depth > 0) {
        g_hot_heap_violations.fetch_add(1, std::memory_order_relaxed);
    }
    return __libc_realloc(ptr, size);
}
#endif

#define TCHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::exit(1); \
    } \
} while (0)

namespace {

struct AlignedBuf {
    void*  ptr = nullptr;
    size_t len = 0;

    explicit AlignedBuf(size_t bytes) {
        len = ((bytes + 63u) & ~size_t(63u));
        if (len == 0) len = 64u;
        if (posix_memalign(&ptr, 64u, len) != 0 || !ptr) std::abort();
        std::memset(ptr, 0, len);
    }
    ~AlignedBuf() { std::free(ptr); }
    AlignedBuf(const AlignedBuf&) = delete;
    AlignedBuf& operator=(const AlignedBuf&) = delete;
};

struct TestRng {
    uint64_t s;
    explicit TestRng(uint64_t seed) : s(seed) {}
    uint64_t next_u64() noexcept {
        s += 0x9E3779B97F4A7C15ULL;
        uint64_t z = (s ^ (s >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    uint32_t next_u32(uint32_t bound) noexcept {
        return static_cast<uint32_t>(next_u64() % bound);
    }
};

struct KeyRec {
    uint8_t b[32];
    uint32_t len;
    bool operator<(const KeyRec& o) const noexcept {
        return std::memcmp(b, o.b, len) < 0;
    }
    bool operator==(const KeyRec& o) const noexcept {
        return len == o.len && std::memcmp(b, o.b, len) == 0;
    }
};

static KeyRec make_key(TestRng& rng, uint32_t kb) noexcept {
    KeyRec k{};
    k.len = kb;
    for (uint32_t off = 0; off < kb; off += 8u) {
        uint64_t v = rng.next_u64();
        std::memcpy(k.b + off, &v, (kb - off < 8u) ? (kb - off) : 8u);
    }
    return k;
}

static void pack_key_vec(const std::vector<KeyRec>& v, uint32_t kb, std::vector<uint8_t>& out) {
    out.resize(v.size() * kb);
    for (size_t i = 0; i < v.size(); ++i) {
        std::memcpy(out.data() + i * kb, v[i].b, kb);
    }
}

/* Generate sets A and B with exact common count, exact |A\B| = n_rem, exact |B\A| = n_loc */
static void make_set_pair(
    TestRng& rng,
    uint32_t kb,
    uint32_t n_common,
    uint32_t n_rem,
    uint32_t n_loc,
    std::vector<KeyRec>& out_A,
    std::vector<KeyRec>& out_B,
    std::vector<KeyRec>& exp_rem,
    std::vector<KeyRec>& exp_loc,
    bool force_zero_in_rem = false,
    bool force_zero_in_loc = false,
    bool force_shared_low_limbs = false) {
    const uint32_t total = n_common + n_rem + n_loc;
    std::vector<KeyRec> pool;
    pool.reserve(total + 16u);

    if (force_zero_in_rem || force_zero_in_loc) {
        KeyRec zk{};
        zk.len = kb;
        pool.push_back(zk);
    }
    uint64_t shared_lo0 = rng.next_u64();
    uint64_t shared_lo1 = rng.next_u64();
    uint64_t shared_lo2 = rng.next_u64();

    while (pool.size() < total) {
        pool.clear();
        if (force_zero_in_rem || force_zero_in_loc) {
            KeyRec zk{};
            zk.len = kb;
            pool.push_back(zk);
        }
        for (uint32_t i = static_cast<uint32_t>(pool.size()); i < total + 16u; ++i) {
            KeyRec k = make_key(rng, kb);
            if (force_shared_low_limbs && kb >= 16u && (i % 3u != 0u)) {
                /* Force identical lower 64b (16B) or 192b (32B) to exercise Feistel lane-0 whitening! */
                std::memcpy(k.b, &shared_lo0, 8u);
                if (kb == 32u) {
                    std::memcpy(k.b + 8u, &shared_lo1, 8u);
                    std::memcpy(k.b + 16u, &shared_lo2, 8u);
                }
            }
            pool.push_back(k);
        }
        std::sort(pool.begin(), pool.end());
        pool.erase(std::unique(pool.begin(), pool.end()), pool.end());
    }
    pool.resize(total);

    /* Deterministic Fisher-Yates shuffle if zero isn't pinned at index 0 */
    const size_t start_shuf = (force_zero_in_rem || force_zero_in_loc) ? 1u : 0u;
    for (size_t i = pool.size(); i > start_shuf + 1u; --i) {
        const size_t j = start_shuf + (rng.next_u64() % (i - start_shuf));
        std::swap(pool[i - 1u], pool[j]);
    }

    out_A.clear();
    out_B.clear();
    exp_rem.clear();
    exp_loc.clear();

    size_t cursor = 0u;
    if (force_zero_in_rem && n_rem > 0u) {
        out_A.push_back(pool[0]);
        exp_rem.push_back(pool[0]);
        cursor = 1u;
    } else if (force_zero_in_loc && n_loc > 0u) {
        out_B.push_back(pool[0]);
        exp_loc.push_back(pool[0]);
        cursor = 1u;
    }

    while (exp_rem.size() < n_rem) {
        out_A.push_back(pool[cursor]);
        exp_rem.push_back(pool[cursor]);
        ++cursor;
    }
    while (exp_loc.size() < n_loc) {
        out_B.push_back(pool[cursor]);
        exp_loc.push_back(pool[cursor]);
        ++cursor;
    }
    for (uint32_t c = 0; c < n_common; ++c) {
        out_A.push_back(pool[cursor]);
        out_B.push_back(pool[cursor]);
        ++cursor;
    }

    /* Shuffle A and B independently so inputs are genuinely unordered! */
    for (size_t i = out_A.size(); i > 1u; --i) {
        std::swap(out_A[i - 1u], out_A[rng.next_u64() % i]);
    }
    for (size_t i = out_B.size(); i > 1u; --i) {
        std::swap(out_B[i - 1u], out_B[rng.next_u64() % i]);
    }

    std::sort(exp_rem.begin(), exp_rem.end());
    std::sort(exp_loc.begin(), exp_loc.end());
}

/* 1. GF(2^64) 0x1B Algebraic Unit Tests */
static void test_gf64_algebra() {
    TestRng rng(0x123456789ABCDEF0ULL);
    const ocelot::OcelotKernelTable* kt = ocelot::ocelot_get_kernels_scalar();

    TCHECK(ocelot::gf64_inv(0ULL) == 0ULL);
    TCHECK(ocelot::gf64_inv(1ULL) == 1ULL);

    std::vector<uint64_t> vals(257), invs(257), scratch(257);
    for (size_t i = 0; i < 257; ++i) {
        vals[i] = (i % 17 == 0) ? 0ULL : (rng.next_u64() | 1ULL);
        const uint64_t inv = ocelot::gf64_inv(vals[i]);
        if (vals[i] == 0ULL) {
            TCHECK(inv == 0ULL);
        } else {
            TCHECK(ocelot::gf64_mul(vals[i], inv) == 1ULL);
        }
    }
    ocelot::gf64_batch_inv(vals.data(), invs.data(), scratch.data(), vals.size());
    for (size_t i = 0; i < vals.size(); ++i) {
        TCHECK(invs[i] == ocelot::gf64_inv(vals[i]));
    }

    /* Test 5,000 random PAIR3 lane-0 + multi-limb systems (including a == 0!) */
    for (int t = 0; t < 5000; ++t) {
        const uint64_t a = (t % 25 == 0) ? 0ULL : rng.next_u64();
        uint64_t b = rng.next_u64();
        if (a == b) b ^= 1ULL;
        const uint64_t s1 = a ^ b;
        const uint64_t s3 = ocelot::gf64_cube(a) ^ ocelot::gf64_cube(b);
        uint64_t ra = 0ULL, rb = 0ULL, s1_inv = 0ULL;
        TCHECK(ocelot::gf64_solve_pair3_lane0(kt, s1, s3, ra, rb, s1_inv));
        const uint64_t lo = (a < b) ? a : b;
        const uint64_t hi = (a < b) ? b : a;
        TCHECK(ra == lo && rb == hi);

        uint64_t ua[3] = {rng.next_u64(), rng.next_u64(), rng.next_u64()};
        uint64_t ub[3] = {rng.next_u64(), rng.next_u64(), rng.next_u64()};
        uint64_t delta[3], mom[3], out_a[3], out_b[3];
        for (int l = 0; l < 3; ++l) {
            delta[l] = ua[l] ^ ub[l];
            mom[l] = ocelot::gf64_mul(a, ua[l]) ^ ocelot::gf64_mul(b, ub[l]);
        }
        ocelot::gf64_recover_upper_limbs(s1_inv, ra, rb, delta, mom, 3u, out_a, out_b);
        for (int l = 0; l < 3; ++l) {
            if (ra == a) {
                TCHECK(out_a[l] == ua[l] && out_b[l] == ub[l]);
            } else {
                TCHECK(out_a[l] == ub[l] && out_b[l] == ua[l]);
            }
        }
    }
    std::printf("[PASS] test_gf64_algebra (Itoh-Tsujii inv, Montgomery batch inv, PAIR3 H_AS & 256b limbs)\n");
}

/* Helper: Run one full end-to-end zero-alloc encode -> frame stream -> decode reconciliation */
static void run_reconcile_roundtrip(
    ocelot_profile_t profile,
    uint32_t flags,
    uint32_t kb,
    const std::vector<KeyRec>& A,
    const std::vector<KeyRec>& B,
    const std::vector<KeyRec>& exp_rem,
    const std::vector<KeyRec>& exp_loc,
    uint32_t max_cells,
    uint32_t chunk_cells,
    bool reverse_cont_frames = false,
    uint32_t pop_budget = UINT32_MAX,
    bool use_exporter = false,
    bool use_commitment = false,
    uint32_t* out_cells_used = nullptr,
    size_t* out_wire_bytes = nullptr) {
    const uint32_t d_tot = static_cast<uint32_t>(exp_rem.size() + exp_loc.size());
    ocelot_config_t cfg{};
    TCHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
    cfg.profile = profile;
    cfg.flags = flags;
    cfg.isa_override = OCELOT_ISA_AUTO;
    cfg.key_bytes = kb;
    cfg.max_keys = static_cast<uint32_t>(std::max(A.size(), B.size()) + 8u);
    cfg.max_cells = max_cells;
    cfg.max_diff = std::max<uint32_t>(d_tot + 8u, 64u);
    for (uint32_t i = 0; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0xA0u + i);
    if (use_exporter) {
        cfg.exporter_bytes = 32u;
        for (uint32_t i = 0; i < 32u; ++i) cfg.channel_exporter[i] = static_cast<uint8_t>(0x55u ^ i);
    }

    std::vector<uint8_t> raw_A, raw_B;
    pack_key_vec(A, kb, raw_A);
    pack_key_vec(B, kb, raw_B);

    if (use_commitment) {
        cfg.commitment_bytes = 32u;
        uint64_t comm[4] = {0, 0, 0, 0};
        if (!raw_A.empty()) {
            ocelot::ocelot_commitment_accum_batch(raw_A.data(), A.size(), kb, +1, comm);
        }
        for (uint32_t w = 0; w < 4u; ++w) {
            ocelot::core_store_le64(cfg.remote_commitment + w * 8u, comm[w]);
        }
    }

    size_t enc_ws = 0u, dec_ws = 0u;
    TCHECK(ocelot_encoder_workspace_bytes(&cfg, &enc_ws) == OCELOT_OK);
    TCHECK(ocelot_decoder_workspace_bytes(&cfg, &dec_ws) == OCELOT_OK);
    AlignedBuf enc_arena(enc_ws);
    AlignedBuf dec_arena(dec_ws);

    size_t max_frame_b = 0u;
    TCHECK(ocelot_frame_bytes_bound(profile, flags, 0u, max_cells, &max_frame_b) == OCELOT_OK);
    std::vector<uint8_t> frame_buf(max_frame_b);
    std::vector<uint8_t> out_rem(static_cast<size_t>(cfg.max_diff) * kb, 0xA5u);
    std::vector<uint8_t> out_loc(static_cast<size_t>(cfg.max_diff) * kb, 0x5Au);

    {
        /* STRICT HOT-PATH ZERO-ALLOCATION SCOPE! */
        HotAllocGuard zero_alloc_scope;

        ocelot_encoder_t* enc = nullptr;
        ocelot_decoder_t* dec = nullptr;
        TCHECK(ocelot_encoder_init(&cfg, enc_arena.ptr, enc_arena.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, &dec) == OCELOT_OK);

        TCHECK(ocelot_encoder_ingest_batch(enc, raw_A.empty() ? nullptr : raw_A.data(), A.size()) == OCELOT_OK);
        TCHECK(ocelot_decoder_ingest_local_batch(dec, raw_B.empty() ? nullptr : raw_B.data(), B.size()) == OCELOT_OK);

        size_t total_wire = 0u;
        uint32_t cells_sent = 0u;
        ocelot_status_t st = OCELOT_NEED_MORE;

        if (!reverse_cont_frames) {
            /* Standard streaming Packet-0 -> rateless continuation escalation */
            size_t written = 0u;
            const uint32_t first_c = std::min<uint32_t>(chunk_cells, max_cells);
            if (first_c == OCELOT_PACKET0_CELLS) {
                TCHECK(ocelot_encoder_emit_packet0(enc, frame_buf.data(), frame_buf.size(), &written) == OCELOT_OK);
            } else {
                TCHECK(ocelot_encoder_emit_cells(enc, 0u, first_c, frame_buf.data(), frame_buf.size(), &written) == OCELOT_OK);
            }
            total_wire += written;
            cells_sent = first_c;
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, frame_buf.data(), written) == OCELOT_OK);
            st = ocelot_decoder_try_packet0(dec);

            while (st == OCELOT_NEED_MORE && cells_sent < max_cells) {
                const uint32_t c_cnt = std::min<uint32_t>(chunk_cells, max_cells - cells_sent);
                TCHECK(ocelot_encoder_emit_cells(enc, cells_sent, c_cnt, frame_buf.data(), frame_buf.size(), &written) == OCELOT_OK);
                total_wire += written;
                cells_sent += c_cnt;
                TCHECK(ocelot_decoder_ingest_remote_frame(dec, frame_buf.data(), written) == OCELOT_OK);
                do {
                    st = ocelot_decoder_step_peel(dec, pop_budget);
                } while (st == OCELOT_MORE_WORK);
            }
        } else {
            /* Out-of-order QUIC arrival: send continuation frames FIRST in reverse, Frame 0 LAST! */
            uint32_t n_chunks = (max_cells + chunk_cells - 1u) / chunk_cells;
            for (uint32_t ci = n_chunks; ci > 0u; --ci) {
                const uint32_t c_start = (ci - 1u) * chunk_cells;
                const uint32_t c_cnt = std::min<uint32_t>(chunk_cells, max_cells - c_start);
                size_t written = 0u;
                TCHECK(ocelot_encoder_emit_cells(enc, c_start, c_cnt, frame_buf.data(), frame_buf.size(), &written) == OCELOT_OK);
                total_wire += written;
                cells_sent += c_cnt;
                TCHECK(ocelot_decoder_ingest_remote_frame(dec, frame_buf.data(), written) == OCELOT_OK);
                do {
                    st = ocelot_decoder_step_peel(dec, pop_budget);
                } while (st == OCELOT_MORE_WORK);
                if (c_start > 0u) {
                    /* Must NEVER commit before Frame 0 (vtc_sum128) arrives! */
                    TCHECK(st == OCELOT_NEED_MORE);
                }
            }
        }

        TCHECK(st == OCELOT_OK);
        if (out_cells_used) *out_cells_used = cells_sent;
        if (out_wire_bytes) *out_wire_bytes = total_wire;

        size_t got_rem_n = 0u, got_loc_n = 0u;
        TCHECK(ocelot_decoder_diff_counts(dec, &got_rem_n, &got_loc_n) == OCELOT_OK);
        TCHECK(got_rem_n == exp_rem.size());
        TCHECK(got_loc_n == exp_loc.size());

        TCHECK(ocelot_decoder_extract_diff(
                   dec,
                   out_rem.data(),
                   got_rem_n,
                   out_loc.data(),
                   got_loc_n) == OCELOT_OK);

        for (size_t i = 0; i < got_rem_n; ++i) {
            TCHECK(std::memcmp(out_rem.data() + i * kb, exp_rem[i].b, kb) == 0);
        }
        for (size_t i = 0; i < got_loc_n; ++i) {
            TCHECK(std::memcmp(out_loc.data() + i * kb, exp_loc[i].b, kb) == 0);
        }
    }
    TCHECK(g_hot_heap_violations.load() == 0ULL);
}

/* 2. Matrix Sweep Across All 9 Profiles, 4 Key Widths, 2 PRFs, 4 Schedules & d = 0..10,000 */
static void test_all_profiles_schedules_and_scales() {
    TestRng rng(0xCAFEBABE11223344ULL);

    struct ProfCase {
        ocelot_profile_t prof;
        uint32_t         kb;
        const char*      name;
    };
    static const ProfCase kCases[] = {
        {OCELOT_PROFILE_PAIR3_21B,     4u,  "PAIR3_21B_4B"},
        {OCELOT_PROFILE_PAIR3_21B,     8u,  "PAIR3_21B_8B"},
        {OCELOT_PROFILE_PAIR3_20B,     8u,  "PAIR3_20B_8B"},
        {OCELOT_PROFILE_PAIR3_24B,     8u,  "PAIR3_24B_8B"},
        {OCELOT_PROFILE_SINGLETON_13B, 4u,  "SINGLETON_13B_4B"},
        {OCELOT_PROFILE_SINGLETON_13B, 8u,  "SINGLETON_13B_8B"},
        {OCELOT_PROFILE_SINGLETON_16B, 8u,  "SINGLETON_16B_8B"},
        {OCELOT_PROFILE_KEY128_24B,    16u, "KEY128_24B_16B"},
        {OCELOT_PROFILE_KEY128_PAIR3,  16u, "KEY128_PAIR3_16B"},
        {OCELOT_PROFILE_KEY256_40B,    32u, "KEY256_40B_32B"},
        {OCELOT_PROFILE_KEY256_PAIR3,  32u, "KEY256_PAIR3_32B"},
    };
    static const uint32_t kScheds[4] = {
        OCELOT_SCHED_AUTO, OCELOT_SCHED_BETA_120, OCELOT_SCHED_BETA_162, OCELOT_SCHED_HARMONIC
    };
    static const uint32_t kPrfs[2] = {0u, OCELOT_FLAG_PRF_AES128_MMO};

    for (const auto& pc : kCases) {
        for (uint32_t prf : kPrfs) {
            for (uint32_t sch : kScheds) {
                const uint32_t flags = OCELOT_FLAG_S3_ESCAPE | prf | sch;
                for (uint32_t d : {0u, 1u, 2u, 3u, 8u, 25u, 100u}) {
                    const uint32_t n_rem = d / 2u;
                    const uint32_t n_loc = d - n_rem;
                    std::vector<KeyRec> A, B, er, el;
                    make_set_pair(rng, pc.kb, 60u, n_rem, n_loc, A, B, er, el,
                                  /*zero_rem=*/(d == 3u), /*zero_loc=*/(d == 8u),
                                  /*shared_low=*/(pc.kb >= 16u));
                    run_reconcile_roundtrip(
                        pc.prof, flags, pc.kb, A, B, er, el,
                        /*max_cells=*/512u, /*chunk_cells=*/16u,
                        /*reverse=*/(d == 25u), /*pop_budget=*/(d == 25u ? 3u : UINT32_MAX),
                        /*use_exporter=*/(d == 8u), /*use_commitment=*/(d == 25u));
                }
            }
        }
    }

    /* High-cardinality cnt8 modular wrapping test (|A|=6000, |B|=6000 -> wraps int8_t 46x!) + d = 10,000! */
    {
        std::vector<KeyRec> A, B, er, el;
        make_set_pair(rng, 8u, 6000u, 5000u, 5000u, A, B, er, el);
        uint32_t cells_p3 = 0u, cells_s1 = 0u;
        size_t bytes_p3 = 0u, bytes_s1 = 0u;
        run_reconcile_roundtrip(
            OCELOT_PROFILE_PAIR3_21B, OCELOT_FLAG_PRF_AES128_MMO, 8u,
            A, B, er, el, 10000u, 256u, false, UINT32_MAX, false, false, &cells_p3, &bytes_p3);
        run_reconcile_roundtrip(
            OCELOT_PROFILE_SINGLETON_13B, OCELOT_FLAG_S3_ESCAPE | OCELOT_FLAG_PRF_AES128_MMO, 8u,
            A, B, er, el, 16000u, 256u, false, UINT32_MAX, false, false, &cells_s1, &bytes_s1);
        std::printf("[PASS] d = 10,000 + cnt8 wrap: PAIR3_21B=%u cells (%.2f B/diff), SINGLETON_13B=%u cells (%.2f B/diff)\n",
                    cells_p3, double(bytes_p3) / 10000.0, cells_s1, double(bytes_s1) / 10000.0);
    }

    /* Empirical 100-trial d = 1,000 efficiency audit (fine 8-cell continuation steps) */
    {
        uint64_t sum_p3_cells = 0, sum_s1_cells = 0;
        uint64_t sum_p3_bytes = 0, sum_s1_bytes = 0;
        for (int t = 0; t < 100; ++t) {
            std::vector<KeyRec> A, B, er, el;
            make_set_pair(rng, 8u, 500u, 500u, 500u, A, B, er, el);
            uint32_t cp3 = 0, cs1 = 0;
            size_t bp3 = 0, bs1 = 0;
            run_reconcile_roundtrip(
                OCELOT_PROFILE_PAIR3_21B, OCELOT_SCHED_AUTO, 8u,
                A, B, er, el, 1200u, 8u, false, UINT32_MAX, false, false, &cp3, &bp3);
            run_reconcile_roundtrip(
                OCELOT_PROFILE_SINGLETON_13B, OCELOT_FLAG_S3_ESCAPE | OCELOT_SCHED_AUTO, 8u,
                A, B, er, el, 2000u, 8u, false, UINT32_MAX, false, false, &cs1, &bs1);
            sum_p3_cells += cp3;
            sum_s1_cells += cs1;
            sum_p3_bytes += bp3;
            sum_s1_bytes += bs1;
        }
        const double mean_p3_c = double(sum_p3_cells) / (100.0 * 1000.0);
        const double mean_s1_c = double(sum_s1_cells) / (100.0 * 1000.0);
        const double mean_p3_b = double(sum_p3_bytes) / (100.0 * 1000.0);
        const double mean_s1_b = double(sum_s1_bytes) / (100.0 * 1000.0);
        std::printf("[PASS] 100-trial d = 1,000 shootout: PAIR3_21B=%.4f cells/diff (%.2f B/diff) vs SINGLETON_13B+S3=%.4f cells/diff (%.2f B/diff)\n",
                    mean_p3_c, mean_p3_b, mean_s1_c, mean_s1_b);
        TCHECK(mean_p3_c <= 0.68);
        TCHECK(mean_p3_b < mean_s1_b);
    }
}

/* 3. Packet-0 PinSketch (d = 0..32 1-RTT solve incl. key == 0) + Seamless Escalation (d = 33..96) */
static void test_pinsketch_and_escalation() {
    TestRng rng(0x5152535455565758ULL);
    for (uint32_t kb : {4u, 8u}) {
        for (uint32_t d = 0u; d <= 32u; ++d) {
            for (int zmode = 0; zmode < 3; ++zmode) {
                const uint32_t n_rem = d / 2u;
                const uint32_t n_loc = d - n_rem;
                std::vector<KeyRec> A, B, er, el;
                make_set_pair(rng, kb, 40u, n_rem, n_loc, A, B, er, el,
                              /*zero_rem=*/(zmode == 1 && n_rem > 0u),
                              /*zero_loc=*/(zmode == 2 && n_loc > 0u));
                uint32_t cells_used = 0u;
                run_reconcile_roundtrip(
                    OCELOT_PROFILE_PAIR3_21B,
                    OCELOT_FLAG_PINSKETCH_D32 | OCELOT_FLAG_PRF_AES128_MMO,
                    kb, A, B, er, el, 256u, OCELOT_PACKET0_CELLS,
                    false, UINT32_MAX, false, false, &cells_used);
                /* Every d <= 32 trial MUST finish in Packet 0 (16 cells, 1 frame)! */
                TCHECK(cells_used == OCELOT_PACKET0_CELLS);
            }
        }
        /* (a) d = 33 with key == 0 included (32 nonzero + key == 0) solves in 1-RTT Packet 0! */
        {
            std::vector<KeyRec> A0, B0, er0, el0;
            make_set_pair(rng, kb, 50u, 17u, 16u, A0, B0, er0, el0, /*zero_rem=*/true, /*zero_loc=*/false);
            uint32_t cells_used0 = 0u;
            run_reconcile_roundtrip(
                OCELOT_PROFILE_PAIR3_21B,
                OCELOT_FLAG_PINSKETCH_D32,
                kb, A0, B0, er0, el0, 256u, OCELOT_PACKET0_CELLS,
                false, UINT32_MAX, false, false, &cells_used0);
            TCHECK(cells_used0 == OCELOT_PACKET0_CELLS);
        }
        /* (b) True d > 32 nonzero overload (33, 48, 96 strictly NON-ZERO keys): Packet 0 rejects -> PAIR3 escalates! */
        for (uint32_t d : {33u, 48u, 96u}) {
            std::vector<KeyRec> A, B, er, el;
            make_set_pair(rng, kb, 50u, d / 2u, d - d / 2u, A, B, er, el, /*zero_rem=*/false, /*zero_loc=*/false);
            if (d == 33u) {
                /* Explicitly assert try_packet0 returns NEED_MORE and leaves count/output canaries untouched! */
                std::vector<uint8_t> rawA, rawB;
                pack_key_vec(A, kb, rawA);
                pack_key_vec(B, kb, rawB);
                ocelot_config_t cfg{};
                TCHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.profile = OCELOT_PROFILE_PAIR3_21B;
                cfg.flags = OCELOT_FLAG_PINSKETCH_D32;
                cfg.key_bytes = kb;
                cfg.max_keys = 128u;
                cfg.max_cells = 256u;
                cfg.max_diff = 128u;
                size_t ews = 0u, dws = 0u, fb = 0u, w = 0u;
                TCHECK(ocelot_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                TCHECK(ocelot_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_21B, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
                AlignedBuf ea(ews), da(dws);
                std::vector<uint8_t> pkt0(fb);
                ocelot_encoder_t* enc = nullptr;
                ocelot_decoder_t* dec = nullptr;
                TCHECK(ocelot_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
                TCHECK(ocelot_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
                TCHECK(ocelot_encoder_ingest_batch(enc, rawA.data(), A.size()) == OCELOT_OK);
                TCHECK(ocelot_decoder_ingest_local_batch(dec, rawB.data(), B.size()) == OCELOT_OK);
                TCHECK(ocelot_encoder_emit_packet0(enc, pkt0.data(), pkt0.size(), &w) == OCELOT_OK);
                TCHECK(ocelot_decoder_ingest_remote_frame(dec, pkt0.data(), w) == OCELOT_OK);
                TCHECK(ocelot_decoder_try_packet0(dec) == OCELOT_NEED_MORE);
                size_t cr = 0xDEADBEEFu, cl = 0xCAFEBABEu;
                uint8_t out_can[64];
                std::memset(out_can, 0x5A, sizeof(out_can));
                TCHECK(ocelot_decoder_diff_counts(dec, &cr, &cl) == OCELOT_BAD_STATE);
                TCHECK(cr == 0xDEADBEEFu && cl == 0xCAFEBABEu);
                TCHECK(ocelot_decoder_extract_diff(dec, out_can, 4u, out_can + 32u, 4u) == OCELOT_BAD_STATE);
                for (uint8_t b : out_can) TCHECK(b == 0x5Au);
            }
            uint32_t cells_used = 0u;
            run_reconcile_roundtrip(
                OCELOT_PROFILE_PAIR3_21B,
                OCELOT_FLAG_PINSKETCH_D32,
                kb, A, B, er, el, 256u, OCELOT_PACKET0_CELLS,
                false, UINT32_MAX, false, false, &cells_used);
            TCHECK(cells_used > OCELOT_PACKET0_CELLS);
        }
    }
    std::printf("[PASS] test_pinsketch_and_escalation (d = 0..32 1-RTT incl. key==0 + d = 33..96 seamless escalation)\n");
}

/* 4. Multi-Threaded Bit-Exact Parity (1T == 4T == 8T), Live Churn (add/remove), merge_partial & reset(keep_keys=1) */
static void std_thread_runner(void*, uint32_t num_threads, ocelot_task_fn_t fn, void* task_ctx) {
    std::vector<std::thread> pool;
    pool.reserve(num_threads - 1u);
    for (uint32_t t = 1u; t < num_threads; ++t) {
        pool.emplace_back([=]() { fn(task_ctx, t, num_threads); });
    }
    fn(task_ctx, 0u, num_threads);
    for (auto& th : pool) th.join();
}

static void test_mt_churn_merge_and_reset() {
    TestRng rng(0x9988776655443322ULL);
    std::vector<KeyRec> A, B, er, el;
    make_set_pair(rng, 32u, 1200u, 150u, 150u, A, B, er, el, false, false, true);
    std::vector<uint8_t> raw_A, raw_B;
    pack_key_vec(A, 32u, raw_A);
    pack_key_vec(B, 32u, raw_B);

    ocelot_config_t cfg{};
    TCHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
    cfg.profile = OCELOT_PROFILE_KEY256_PAIR3;
    cfg.flags = OCELOT_FLAG_PRF_AES128_MMO;
    cfg.key_bytes = 32u;
    cfg.max_keys = 2048u;
    cfg.max_cells = 1024u;
    cfg.max_diff = 512u;
    cfg.session_id[0] = 0x77u;

    size_t enc_ws = 0u;
    TCHECK(ocelot_encoder_workspace_bytes(&cfg, &enc_ws) == OCELOT_OK);
    AlignedBuf arena_1t(enc_ws), arena_4t(enc_ws), arena_8t(enc_ws), arena_sh0(enc_ws), arena_sh1(enc_ws);
    AlignedBuf mt_scratch(enc_ws * 8u);

    ocelot_encoder_t *e1 = nullptr, *e4 = nullptr, *e8 = nullptr, *es0 = nullptr, *es1 = nullptr;
    TCHECK(ocelot_encoder_init(&cfg, arena_1t.ptr, arena_1t.len, &e1) == OCELOT_OK);
    TCHECK(ocelot_encoder_init(&cfg, arena_4t.ptr, arena_4t.len, &e4) == OCELOT_OK);
    TCHECK(ocelot_encoder_init(&cfg, arena_8t.ptr, arena_8t.len, &e8) == OCELOT_OK);
    TCHECK(ocelot_encoder_init(&cfg, arena_sh0.ptr, arena_sh0.len, &es0) == OCELOT_OK);
    TCHECK(ocelot_encoder_init(&cfg, arena_sh1.ptr, arena_sh1.len, &es1) == OCELOT_OK);

    {
        HotAllocGuard g;
        TCHECK(ocelot_encoder_ingest_batch(e1, raw_A.data(), A.size()) == OCELOT_OK);
    }
    TCHECK(g_hot_heap_violations.load() == 0ULL);

    TCHECK(ocelot_encoder_ingest_batch_mt(
               e4, raw_A.data(), A.size(), 4u, std_thread_runner, nullptr,
               mt_scratch.ptr, mt_scratch.len) == OCELOT_OK);
    TCHECK(ocelot_encoder_ingest_batch_mt(
               e8, raw_A.data(), A.size(), 8u, std_thread_runner, nullptr,
               mt_scratch.ptr, mt_scratch.len) == OCELOT_OK);

    /* Partial shard merge: split A into two halves and merge_partial(es0, es1) */
    const size_t half = A.size() / 2u;
    TCHECK(ocelot_encoder_ingest_batch(es0, raw_A.data(), half) == OCELOT_OK);
    TCHECK(ocelot_encoder_ingest_batch(es1, raw_A.data() + half * 32u, A.size() - half) == OCELOT_OK);
    TCHECK(ocelot_encoder_merge_partial(es0, es1) == OCELOT_OK);

    size_t fb = 0u;
    TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_KEY256_PAIR3, cfg.flags, 0u, 1024u, &fb) == OCELOT_OK);
    std::vector<uint8_t> f1(fb), f4(fb), f8(fb), fm(fb);
    size_t w1 = 0, w4 = 0, w8 = 0, wm = 0;
    TCHECK(ocelot_encoder_emit_cells(e1, 0u, 1024u, f1.data(), fb, &w1) == OCELOT_OK);
    TCHECK(ocelot_encoder_emit_cells(e4, 0u, 1024u, f4.data(), fb, &w4) == OCELOT_OK);
    TCHECK(ocelot_encoder_emit_cells(e8, 0u, 1024u, f8.data(), fb, &w8) == OCELOT_OK);
    TCHECK(ocelot_encoder_emit_cells(es0, 0u, 1024u, fm.data(), fb, &wm) == OCELOT_OK);
    TCHECK(w1 == w4 && w1 == w8 && w1 == wm);
    TCHECK(std::memcmp(f1.data(), f4.data(), w1) == 0);
    TCHECK(std::memcmp(f1.data(), f8.data(), w1) == 0);
    TCHECK(std::memcmp(f1.data(), fm.data(), w1) == 0);

    /* Live add_key + remove_key cancellation + duplicate/missing error checks */
    KeyRec extra = make_key(rng, 32u);
    TCHECK(ocelot_encoder_add_key(e1, raw_A.data()) == OCELOT_DUPLICATE_KEY);
    TCHECK(ocelot_encoder_remove_key(e1, extra.b) == OCELOT_MISSING_KEY);
    {
        HotAllocGuard g;
        TCHECK(ocelot_encoder_add_key(e1, extra.b) == OCELOT_OK);
        TCHECK(ocelot_encoder_remove_key(e1, extra.b) == OCELOT_OK);
    }
    std::vector<uint8_t> fa(fb);
    size_t w_after = 0;
    TCHECK(ocelot_encoder_emit_cells(e1, 0u, 1024u, fa.data(), fb, &w_after) == OCELOT_OK);
    TCHECK(std::memcmp(f1.data(), fa.data(), w1) == 0);

    /* Epoch rotation with keep_keys == 1 */
    cfg.session_id[0] = 0x99u;
    size_t dec_ws = 0u;
    TCHECK(ocelot_decoder_workspace_bytes(&cfg, &dec_ws) == OCELOT_OK);
    AlignedBuf dec_arena(dec_ws);
    ocelot_decoder_t* dec = nullptr;
    TCHECK(ocelot_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, &dec) == OCELOT_OK);
    TCHECK(ocelot_decoder_ingest_local_batch(dec, raw_B.data(), B.size()) == OCELOT_OK);

    cfg.session_id[0] = 0xABu;
    {
        HotAllocGuard g;
        TCHECK(ocelot_encoder_reset(e1, &cfg, /*keep_keys=*/1u) == OCELOT_OK);
        TCHECK(ocelot_decoder_reset(dec, &cfg, /*keep_keys=*/1u) == OCELOT_OK);
        TCHECK(ocelot_encoder_emit_cells(e1, 0u, 300u, fa.data(), fb, &w_after) == OCELOT_OK);
        TCHECK(ocelot_decoder_ingest_remote_frame(dec, fa.data(), w_after) == OCELOT_OK);
        TCHECK(ocelot_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);
    }
    size_t nr = 0, nl = 0;
    TCHECK(ocelot_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
    TCHECK(nr == er.size() && nl == el.size());
    TCHECK(g_hot_heap_violations.load() == 0ULL);
    std::printf("[PASS] test_mt_churn_merge_and_reset (1T==4T==8T==merge bit-exact, live add/remove, keep_keys=1)\n");
}

/* 5. >= 100,000 Randomized & Crafted Adversarial Trials (0 / 100,000 Silent False Reconciliations!) */
static void test_100k_adversarial_soundness() {
    TestRng rng(0xFEEDFACECAFEBEEFULL);

    ocelot_config_t base_cfg{};
    TCHECK(ocelot_config_init(&base_cfg, sizeof(base_cfg)) == OCELOT_OK);
    base_cfg.profile = OCELOT_PROFILE_PAIR3_21B;
    base_cfg.flags = OCELOT_FLAG_S3_ESCAPE;
    base_cfg.key_bytes = 8u;
    base_cfg.max_keys = 64u;
    base_cfg.max_cells = 64u;
    base_cfg.max_diff = 64u;

    size_t enc_ws = 0u, dec_ws = 0u, max_fb = 0u;
    TCHECK(ocelot_encoder_workspace_bytes(&base_cfg, &enc_ws) == OCELOT_OK);
    TCHECK(ocelot_decoder_workspace_bytes(&base_cfg, &dec_ws) == OCELOT_OK);
    TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_24B, OCELOT_FLAG_PINSKETCH_D32 | OCELOT_FLAG_S3_ESCAPE, 0u, 64u, &max_fb) == OCELOT_OK);

    AlignedBuf enc_arena(enc_ws * 2u);
    AlignedBuf dec_arena(dec_ws * 2u);
    std::vector<uint8_t> frame(max_fb);
    std::vector<uint8_t> frameB(max_fb);
    uint8_t out_rem[64 * 8];
    uint8_t out_loc[64 * 8];
    uint8_t canary_rem[64 * 8];
    uint8_t canary_loc[64 * 8];
    std::memset(canary_rem, 0xCC, sizeof(canary_rem));
    std::memset(canary_loc, 0x33, sizeof(canary_loc));

    uint64_t silent_false_recon = 0ULL;
    uint64_t solved_trials = 0ULL;
    uint64_t rejected_trials = 0ULL;

    /* Part A: 50,000 randomized under-provisioned / boundary prefix trials across profiles */
    static const ocelot_profile_t kProfs[4] = {
        OCELOT_PROFILE_PAIR3_21B,
        OCELOT_PROFILE_PAIR3_20B,
        OCELOT_PROFILE_SINGLETON_13B,
        OCELOT_PROFILE_SINGLETON_16B
    };

    for (uint32_t trial = 0; trial < 50000u; ++trial) {
        ocelot_config_t cfg = base_cfg;
        cfg.profile = kProfs[trial & 3u];
        cfg.flags = ((trial & 4u) ? OCELOT_FLAG_PRF_AES128_MMO : 0u) |
                    ((trial & 8u) ? OCELOT_FLAG_S3_ESCAPE : 0u);
        const uint64_t sid0 = rng.next_u64();
        const uint64_t sid1 = rng.next_u64();
        std::memcpy(cfg.session_id + 0, &sid0, 8u);
        std::memcpy(cfg.session_id + 8, &sid1, 8u);

        const uint32_t d = 1u + rng.next_u32(20u);
        const uint32_t n_rem = rng.next_u32(d + 1u);
        const uint32_t n_loc = d - n_rem;

        uint64_t keys_A[28], keys_B[28];
        uint64_t exp_r[24], exp_l[24];
        /* Fast unique key draw */
        uint64_t base_v = rng.next_u64();
        for (uint32_t i = 0; i < n_rem; ++i) {
            const uint64_t v = (i == 0 && (trial % 19u == 0u)) ? 0ULL : (base_v + (i + 1u) * 0x9E3779B97F4A7C15ULL);
            keys_A[i] = v;
            exp_r[i] = v;
        }
        for (uint32_t i = 0; i < n_loc; ++i) {
            const uint64_t v = base_v + (n_rem + i + 1u) * 0x9E3779B97F4A7C15ULL;
            keys_B[i] = v;
            exp_l[i] = v;
        }
        for (uint32_t c = 0; c < 4u; ++c) {
            const uint64_t v = base_v + (d + c + 1u) * 0x9E3779B97F4A7C15ULL;
            keys_A[n_rem + c] = v;
            keys_B[n_loc + c] = v;
        }

        /* Deliberately test BOTH severely under-provisioned prefixes (1..d/2 cells) AND full prefixes! */
        const uint32_t emit_c = 1u + rng.next_u32(d + 8u);

        ocelot_encoder_t* enc = nullptr;
        ocelot_decoder_t* dec = nullptr;
        ocelot_status_t st = OCELOT_BAD_STATE;
        {
            HotAllocGuard g;
            TCHECK(ocelot_encoder_init(&cfg, enc_arena.ptr, enc_arena.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, &dec) == OCELOT_OK);
            TCHECK(ocelot_encoder_ingest_batch(enc, keys_A, n_rem + 4u) == OCELOT_OK);
            TCHECK(ocelot_decoder_ingest_local_batch(dec, keys_B, n_loc + 4u) == OCELOT_OK);

            size_t written = 0u;
            TCHECK(ocelot_encoder_emit_cells(enc, 0u, emit_c, frame.data(), frame.size(), &written) == OCELOT_OK);
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, frame.data(), written) == OCELOT_OK);
            st = ocelot_decoder_step_peel(dec, UINT32_MAX);
        }

        if (st == OCELOT_OK) {
            ++solved_trials;
            size_t gr = 0u, gl = 0u;
            {
                HotAllocGuard g;
                TCHECK(ocelot_decoder_diff_counts(dec, &gr, &gl) == OCELOT_OK);
            }
            if (gr != n_rem || gl != n_loc) {
                ++silent_false_recon;
            } else {
                {
                    HotAllocGuard g;
                    TCHECK(ocelot_decoder_extract_diff(dec, out_rem, gr, out_loc, gl) == OCELOT_OK);
                }
                /* Sort expected in memcmp byte order to verify 100% exact set equality */
                std::vector<KeyRec> vr(n_rem), vl(n_loc);
                for (uint32_t i = 0; i < n_rem; ++i) { vr[i].len = 8u; std::memcpy(vr[i].b, &exp_r[i], 8u); }
                for (uint32_t i = 0; i < n_loc; ++i) { vl[i].len = 8u; std::memcpy(vl[i].b, &exp_l[i], 8u); }
                std::sort(vr.begin(), vr.end());
                std::sort(vl.begin(), vl.end());
                for (uint32_t i = 0; i < n_rem; ++i) {
                    if (std::memcmp(out_rem + i * 8u, vr[i].b, 8u) != 0) ++silent_false_recon;
                }
                for (uint32_t i = 0; i < n_loc; ++i) {
                    if (std::memcmp(out_loc + i * 8u, vl[i].b, 8u) != 0) ++silent_false_recon;
                }
            }
        } else {
            TCHECK(st == OCELOT_NEED_MORE);
            ++rejected_trials;
        }
    }

    /* Part B: 25,000 Crafted yangl1996/riblt#3 F_2-Kernel & All-Zero-Cell Forgery Trials! */
    for (uint32_t trial = 0; trial < 25000u; ++trial) {
        ocelot_config_t cfg = base_cfg;
        cfg.profile = OCELOT_PROFILE_SINGLETON_13B;
        cfg.flags = (trial & 1u) ? OCELOT_FLAG_PRF_AES128_MMO : 0u;
        const uint64_t sid0 = rng.next_u64();
        std::memcpy(cfg.session_id, &sid0, 8u);

        /* Construct 4 distinct non-zero keys x1, x2, x3, x4 = x1 ^ x2 ^ x3 (F_2 XOR sum == 0!) */
        uint64_t x1 = (rng.next_u64() & ~7ULL) | 1ULL;
        uint64_t x2 = (rng.next_u64() & ~7ULL) | 2ULL;
        uint64_t x3 = (rng.next_u64() & ~7ULL) | 4ULL;
        uint64_t x4 = x1 ^ x2 ^ x3; /* Distinct from x1, x2, x3 because low 3 bits = 1^2^4 = 7! */
        const uint64_t setA[2] = {x1, x2};
        const uint64_t setB[2] = {x3, x4}; /* A != B, yet XOR(A) ^ XOR(B) == 0 and |A| - |B| == 0! */

        HotAllocGuard g;
        ocelot_encoder_t *encA = nullptr, *encB = nullptr;
        ocelot_decoder_t *dec = nullptr;
        TCHECK(ocelot_encoder_init(&cfg, enc_arena.ptr, enc_ws, &encA) == OCELOT_OK);
        TCHECK(ocelot_encoder_init(&cfg, static_cast<uint8_t*>(enc_arena.ptr) + enc_ws, enc_ws, &encB) == OCELOT_OK);
        TCHECK(ocelot_decoder_init(&cfg, dec_arena.ptr, dec_ws, &dec) == OCELOT_OK);

        TCHECK(ocelot_encoder_ingest_batch(encA, setA, 2u) == OCELOT_OK);
        TCHECK(ocelot_encoder_ingest_batch(encB, setB, 2u) == OCELOT_OK);
        TCHECK(ocelot_decoder_ingest_local_batch(dec, setB, 2u) == OCELOT_OK);

        if ((trial & 1u) == 0u) {
            /* Subcase B1: Honest 1-cell emission (cell[0] has key_xor == 0 and count == 0!) */
            size_t w = 0u;
            TCHECK(ocelot_encoder_emit_cells(encA, 0u, 1u, frame.data(), frame.size(), &w) == OCELOT_OK);
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_OK);
            const ocelot_status_t st = ocelot_decoder_try_packet0(dec);
            if (st == OCELOT_OK) ++silent_false_recon;
        } else {
            /* Subcase B2: Worst-case algebraic kernel collision where ALL cells match B, EXCEPT A's VTC sum! */
            size_t wA = 0u, wB = 0u;
            TCHECK(ocelot_encoder_emit_cells(encA, 0u, 8u, frame.data(), frame.size(), &wA) == OCELOT_OK);
            TCHECK(ocelot_encoder_emit_cells(encB, 0u, 8u, frameB.data(), frameB.size(), &wB) == OCELOT_OK);
            /* Forge B's exact cells with A's vtc_sum128 -> simulates full cell-level F_2-kernel collision! */
            std::memcpy(frameB.data() + 32u, frame.data() + 32u, 16u);
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, frameB.data(), wB) == OCELOT_OK);
            const ocelot_status_t st = ocelot_decoder_try_packet0(dec);
            /* Z/2^128Z G_vtc MUST catch the silent false empty-diff solve with OCELOT_CORRUPT! */
            TCHECK(st == OCELOT_CORRUPT);
            /* Verify zero caller-output mutation & extraction blocked! */
            std::memcpy(out_rem, canary_rem, 64u);
            std::memcpy(out_loc, canary_loc, 64u);
            TCHECK(ocelot_decoder_extract_diff(dec, out_rem, 8u, out_loc, 8u) == OCELOT_BAD_STATE);
            TCHECK(std::memcmp(out_rem, canary_rem, 64u) == 0);
            TCHECK(std::memcmp(out_loc, canary_loc, 64u) == 0);
        }
        ++rejected_trials;
    }

    /* Part C: 25,000 Bit-Flip / Truncation / Session-Mismatch / Bad-Commitment Tamper Trials! */
    for (uint32_t trial = 0; trial < 25000u; ++trial) {
        ocelot_config_t cfg = base_cfg;
        cfg.profile = OCELOT_PROFILE_PAIR3_21B;
        cfg.flags = OCELOT_FLAG_PINSKETCH_D32;
        const uint64_t sid0 = rng.next_u64();
        std::memcpy(cfg.session_id, &sid0, 8u);

        const uint64_t setA[3] = {rng.next_u64() | 1ULL, rng.next_u64() | 2ULL, rng.next_u64() | 4ULL};
        const uint64_t setB[2] = {setA[0], rng.next_u64() | 8ULL};

        if (trial % 5u == 4u) {
            /* Bad remote_commitment[32] must reject with OCELOT_CORRUPT even when all cells & VTC match! */
            cfg.commitment_bytes = 32u;
            cfg.remote_commitment[0] = 0xFFu;
        }

        HotAllocGuard g;
        ocelot_encoder_t* enc = nullptr;
        ocelot_decoder_t* dec = nullptr;
        TCHECK(ocelot_encoder_init(&cfg, enc_arena.ptr, enc_ws, &enc) == OCELOT_OK);
        TCHECK(ocelot_decoder_init(&cfg, dec_arena.ptr, dec_ws, &dec) == OCELOT_OK);
        TCHECK(ocelot_encoder_ingest_batch(enc, setA, 3u) == OCELOT_OK);
        TCHECK(ocelot_decoder_ingest_local_batch(dec, setB, 2u) == OCELOT_OK);

        size_t w = 0u;
        TCHECK(ocelot_encoder_emit_packet0(enc, frame.data(), frame.size(), &w) == OCELOT_OK);

        if (trial % 5u == 0u) {
            /* Truncated frame */
            const size_t trunc = rng.next_u32(static_cast<uint32_t>(w));
            const ocelot_status_t ist = ocelot_decoder_ingest_remote_frame(dec, frame.data(), trunc);
            TCHECK(ist == OCELOT_INCOMPLETE || ist == OCELOT_CORRUPT);
        } else if (trial % 5u == 1u) {
            /* Corrupted session_id */
            frame[16u + (trial & 15u)] ^= 0x01u;
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_SESSION_MISMATCH);
        } else if (trial % 5u == 2u) {
            /* Corrupted VTC / PinSketch / cell payload byte */
            const size_t pos = 32u + rng.next_u32(static_cast<uint32_t>(w - 32u));
            frame[pos] ^= static_cast<uint8_t>(1u << (trial & 7u));
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_OK);
            const ocelot_status_t pst = ocelot_decoder_try_packet0(dec);
            if (pst == OCELOT_OK) ++silent_false_recon;
        } else if (trial % 5u == 3u) {
            /* Duplicate Frame 0 rejection */
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_OK);
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_OUT_OF_ORDER);
        } else {
            /* Tampered remote_commitment[32] rejection */
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_OK);
            TCHECK(ocelot_decoder_try_packet0(dec) == OCELOT_CORRUPT);
        }
        ++rejected_trials;
    }

    TCHECK(silent_false_recon == 0ULL);
    TCHECK(g_hot_heap_violations.load() == 0ULL);
    std::printf("[PASS] test_100k_adversarial_soundness: 100,000/100,000 trials -> 0 silent false reconciliations "
                "(solved=%llu, safely_rejected=%llu, hot_heap_allocs=%llu)\n",
                static_cast<unsigned long long>(solved_trials),
                static_cast<unsigned long long>(rejected_trials),
                static_cast<unsigned long long>(g_hot_heap_violations.load()));
}

} // namespace


static void test_sampler_fastpath_and_stateless_om_mode() {
    TestRng rng(0x777788889999AAAAULL);
    /* 1a. Exhaustive all-16,384 (e, m) bucket global inverse-CDF monotonicity & strict forward progress ([P0-1]) */
    static const uint32_t kTestIdxs[7] = {0u, 1u, 511u, 4096u, 0x7FFFFFFFu, 0xFFFFFFFDu, 0xFFFFFFFEu};
    for (uint32_t sched : {static_cast<uint32_t>(ocelot::kSchedBeta150),
                           static_cast<uint32_t>(ocelot::kSchedBeta120),
                           static_cast<uint32_t>(ocelot::kSchedBeta162)}) {
        const uint32_t j_u4 = ocelot::ocelot_next_cell(0u, 4ULL, sched);
        const uint32_t j_u3 = ocelot::ocelot_next_cell(0u, 3ULL, sched);
        TCHECK(j_u3 >= j_u4);
        for (uint32_t idx : kTestIdxs) {
            uint32_t prev_next = 0u;
            for (uint32_t e = 0u; e < 64u; ++e) {
                for (int m = 255; m >= 0; --m) {
                    uint64_t u = 0ULL;
                    if (e <= 55u) {
                        u = ((1ULL << 8) | static_cast<uint64_t>(m)) << (55u - e);
                    } else {
                        const uint32_t sh = e - 55u;
                        const uint64_t raw = ((1ULL << 8) | static_cast<uint64_t>(m)) >> sh;
                        if (raw == 0ULL || ocelot::clz64_gpr(raw) != e) continue;
                        u = raw;
                    }
                    const uint32_t nxt = ocelot::ocelot_next_cell(idx, u, sched);
                    if (idx >= OCELOT_MAX_CELL) {
                        TCHECK(nxt == OCELOT_CELL_END);
                    } else {
                        TCHECK(nxt > idx);
                        TCHECK(nxt >= prev_next);
                    }
                    prev_next = nxt;
                }
            }
            TCHECK(ocelot::ocelot_next_cell(idx, 0ULL, sched) == OCELOT_CELL_END);
        }
    }

    /* 1b. Independent 128-bit oracle cross-check for HARMONIC incl. idx=0xFFFFFFFD, u=UINT64_MAX -> 0xFFFFFFFE ([P1-2]) */
    TCHECK(ocelot::ocelot_next_cell(0xFFFFFFFDu, ~uint64_t(0), ocelot::kSchedHarmonic) == 0xFFFFFFFEu);
    TCHECK(ocelot::ocelot_next_cell(0xFFFFFFFEu, ~uint64_t(0), ocelot::kSchedHarmonic) == OCELOT_CELL_END);
    for (uint32_t i = 0; i < 100000u; ++i) {
        const uint32_t idx = (i < 4100u) ? i : ((i % 19u == 0u) ? (0xFFFFFFFAu + (i % 5u)) : rng.next_u32(65536u));
        uint64_t u = rng.next_u64();
        if (i % 97u == 0u) u = 0ULL;
        if (i % 97u == 1u) u = ~uint64_t(0);
        const uint32_t got = ocelot::ocelot_next_cell(idx, u, ocelot::kSchedHarmonic);
        uint32_t exp = OCELOT_CELL_END;
        if (idx < OCELOT_MAX_CELL && u != 0ULL) {
            const __uint128_t fi = static_cast<__uint128_t>(idx + 1ULL) * static_cast<__uint128_t>(idx + 2ULL);
            const __uint128_t target = (fi << 64) - 1u;
            const __uint128_t f_max = static_cast<__uint128_t>(OCELOT_MAX_CELL + 1ULL) *
                                      static_cast<__uint128_t>(OCELOT_MAX_CELL + 2ULL);
            if (static_cast<__uint128_t>(u) >= fi && target < static_cast<__uint128_t>(u) * f_max) {
                const uint64_t q = static_cast<uint64_t>(target / static_cast<__uint128_t>(u));
                uint64_t lo = static_cast<uint64_t>(idx) + 1ULL, hi = OCELOT_MAX_CELL;
                while (lo < hi) {
                    const uint64_t mid = lo + ((hi - lo + 1ULL) >> 1);
                    if (static_cast<__uint128_t>(mid) * static_cast<__uint128_t>(mid + 1ULL) <= q) {
                        lo = mid;
                    } else {
                        hi = mid - 1ULL;
                    }
                }
                exp = static_cast<uint32_t>(lo);
            }
        }
        TCHECK(got == exp);
    }

    /* 2. Verify stateless O(m)-RAM mode (cfg.max_keys == 0) across PAIR3, SINGLETON+S3, and PinSketch! */
    for (ocelot_profile_t prof : {OCELOT_PROFILE_PAIR3_21B, OCELOT_PROFILE_SINGLETON_13B}) {
        for (uint32_t pkt0 : {0u, OCELOT_FLAG_PINSKETCH_D32}) {
            for (uint32_t d : {0u, 1u, 2u, 16u, 32u, 64u}) {
                std::vector<KeyRec> A, B, er, el;
                make_set_pair(rng, 8u, 500u, d / 2u, d - d / 2u, A, B, er, el, (d == 16u), (d == 32u));
                std::vector<uint8_t> rawA, rawB;
                pack_key_vec(A, 8u, rawA);
                pack_key_vec(B, 8u, rawB);

                ocelot_config_t cfg{};
                TCHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.profile = prof;
                cfg.flags = OCELOT_FLAG_S3_ESCAPE | OCELOT_FLAG_PRF_AES128_MMO | pkt0;
                cfg.key_bytes = 8u;
                cfg.max_keys = 0u; /* Stateless O(m) mode! */
                cfg.max_cells = 256u;
                cfg.max_diff = 128u;
                cfg.session_id[0] = static_cast<uint8_t>(d + 1u);

                size_t ews = 0u, dws = 0u, fb = 0u;
                TCHECK(ocelot_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                TCHECK(ocelot_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                /* Confirm O(m) footprint (< 64 KiB even though |A|=|B|>500!) */
                TCHECK(ews < 65536u && dws < 65536u);
                TCHECK(ocelot_frame_bytes_bound(prof, cfg.flags, 0u, 256u, &fb) == OCELOT_OK);

                AlignedBuf ea(ews), da(dws);
                std::vector<uint8_t> frame(fb), out_r(128 * 8), out_l(128 * 8);
                {
                    HotAllocGuard g;
                    ocelot_encoder_t* enc = nullptr;
                    ocelot_decoder_t* dec = nullptr;
                    TCHECK(ocelot_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
                    TCHECK(ocelot_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
                    TCHECK(ocelot_encoder_ingest_batch(enc, rawA.data(), A.size()) == OCELOT_OK);
                    TCHECK(ocelot_decoder_ingest_local_batch(dec, rawB.data(), B.size()) == OCELOT_OK);

                    size_t w = 0u;
                    TCHECK(ocelot_encoder_emit_packet0(enc, frame.data(), frame.size(), &w) == OCELOT_OK);
                    TCHECK(ocelot_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_OK);
                    ocelot_status_t st = ocelot_decoder_try_packet0(dec);
                    if (pkt0 && d <= 32u) {
                        TCHECK(st == OCELOT_OK);
                    }
                    uint32_t sent = OCELOT_PACKET0_CELLS;
                    while (st == OCELOT_NEED_MORE && sent < 256u) {
                        TCHECK(ocelot_encoder_emit_cells(enc, sent, 16u, frame.data(), frame.size(), &w) == OCELOT_OK);
                        sent += 16u;
                        TCHECK(ocelot_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_OK);
                        st = ocelot_decoder_step_peel(dec, UINT32_MAX);
                    }
                    TCHECK(st == OCELOT_OK);
                    size_t nr = 0u, nl = 0u;
                    TCHECK(ocelot_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
                    TCHECK(nr == er.size() && nl == el.size());
                    TCHECK(ocelot_decoder_extract_diff(dec, out_r.data(), nr, out_l.data(), nl) == OCELOT_OK);
                }
                for (size_t i = 0; i < er.size(); ++i) TCHECK(std::memcmp(out_r.data() + i * 8u, er[i].b, 8u) == 0);
                for (size_t i = 0; i < el.size(); ++i) TCHECK(std::memcmp(out_l.data() + i * 8u, el[i].b, 8u) == 0);
            }
        }
    }
    TCHECK(g_hot_heap_violations.load() == 0ULL);
    std::printf("[PASS] test_sampler_fastpath_and_stateless_om_mode (16384-bucket Q24*Q15 monotonicity, 100k HARMONIC 128b exact-div & O(m) max_keys==0)\n");
}

static void incomplete_thread_runner(void*, uint32_t num_threads, ocelot_task_fn_t fn, void* task_ctx) {
    for (uint32_t t = 0u; t + 1u < num_threads; ++t) {
        fn(task_ctx, t, num_threads);
    }
}

static void duplicate_thread_runner(void*, uint32_t num_threads, ocelot_task_fn_t fn, void* task_ctx) {
    for (uint32_t t = 0u; t < num_threads; ++t) {
        fn(task_ctx, t, num_threads);
    }
    fn(task_ctx, 0u, num_threads);
}

static void test_613_edge_case_regressions() {
    /* 1. [P0-5] Stateless (max_keys == 0) reset(keep_keys=1) MUST fail closed without wiping local state */
    {
        ocelot_config_t cfg{};
        TCHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_PROFILE_PAIR3_21B;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u;
        cfg.max_cells = 32u;
        cfg.max_diff = 16u;
        size_t ews = 0u, dws = 0u, fb = 0u, w_before = 0u, w_after = 0u, w_empty = 0u;
        TCHECK(ocelot_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_21B, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), ea_empty(ews), da(dws);
        std::vector<uint8_t> f_before(fb), f_after(fb), f_empty(fb);
        ocelot_encoder_t *enc = nullptr, *enc_empty = nullptr;
        ocelot_decoder_t *dec = nullptr;
        TCHECK(ocelot_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_encoder_init(&cfg, ea_empty.ptr, ea_empty.len, &enc_empty) == OCELOT_OK);
        TCHECK(ocelot_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);

        const uint64_t k7 = 7ULL;
        TCHECK(ocelot_encoder_ingest_batch(enc, &k7, 1u) == OCELOT_OK);
        TCHECK(ocelot_decoder_ingest_local_batch(dec, &k7, 1u) == OCELOT_OK);
        TCHECK(ocelot_encoder_emit_cells(enc, 0u, 16u, f_before.data(), fb, &w_before) == OCELOT_OK);

        TCHECK(ocelot_encoder_reset(enc, nullptr, /*keep_keys=*/1u) == OCELOT_INVALID_INPUT);
        TCHECK(ocelot_decoder_reset(dec, nullptr, /*keep_keys=*/1u) == OCELOT_INVALID_INPUT);
        TCHECK(ocelot_encoder_emit_cells(enc, 0u, 16u, f_after.data(), fb, &w_after) == OCELOT_OK);
        TCHECK(w_before == w_after && std::memcmp(f_before.data(), f_after.data(), w_before) == 0);

        TCHECK(ocelot_encoder_emit_cells(enc_empty, 0u, 16u, f_empty.data(), fb, &w_empty) == OCELOT_OK);
        TCHECK(ocelot_decoder_ingest_remote_frame(dec, f_empty.data(), w_empty) == OCELOT_OK);
        TCHECK(ocelot_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);
        size_t nr = 99u, nl = 99u;
        uint64_t got_loc = 0ULL;
        TCHECK(ocelot_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
        TCHECK(nr == 0u && nl == 1u);
        TCHECK(ocelot_decoder_extract_diff(dec, nullptr, 0u, &got_loc, 1u) == OCELOT_OK);
        TCHECK(got_loc == 7ULL);
    }

    /* 2. [P0-6], [P1-4], [P1-5] Overflow-free MT partition, incomplete/duplicate callback rollback & merge_partial commitment check */
    {
        const uint32_t big_n32 = 67108864u, n_workers = 64u;
        uint64_t total_cov = 0ULL;
        uint32_t prev_end = 0u;
        for (uint32_t tid = 0u; tid < n_workers; ++tid) {
            const uint32_t base = big_n32 / n_workers;
            const uint32_t rem = big_n32 % n_workers;
            const uint32_t extra = (tid < rem) ? tid : rem;
            const uint32_t st = tid * base + extra;
            const uint32_t cnt = base + ((tid < rem) ? 1u : 0u);
            TCHECK(st == prev_end && cnt == 1048576u);
            prev_end = st + cnt;
            total_cov += cnt;
        }
        TCHECK(total_cov == big_n32);

        ocelot_config_t cfg{};
        TCHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.key_bytes = 8u;
        cfg.max_keys = 64u;
        cfg.max_cells = 64u;
        cfg.max_diff = 32u;
        size_t ews = 0u, fb = 0u, w_empty = 0u, w_after = 0u;
        TCHECK(ocelot_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_21B, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), ea2(ews), scratch(ews * 4u);
        std::vector<uint8_t> f_empty(fb), f_after(fb);
        ocelot_encoder_t *enc = nullptr, *enc2 = nullptr;
        TCHECK(ocelot_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_encoder_emit_cells(enc, 0u, 16u, f_empty.data(), fb, &w_empty) == OCELOT_OK);

        uint64_t keys16[16];
        for (uint32_t i = 0; i < 16u; ++i) keys16[i] = 1000ULL + i;
        TCHECK(ocelot_encoder_ingest_batch_mt(enc, keys16, 16u, 4u, incomplete_thread_runner, nullptr,
                                              scratch.ptr, scratch.len) == OCELOT_BAD_STATE);
        TCHECK(ocelot_encoder_ingest_batch_mt(enc, keys16, 16u, 4u, duplicate_thread_runner, nullptr,
                                              scratch.ptr, scratch.len) == OCELOT_BAD_STATE);
        TCHECK(ocelot_encoder_emit_cells(enc, 0u, 16u, f_after.data(), fb, &w_after) == OCELOT_OK);
        TCHECK(w_empty == w_after && std::memcmp(f_empty.data(), f_after.data(), w_empty) == 0);
        TCHECK(ocelot_encoder_ingest_batch(enc, keys16, 16u) == OCELOT_OK);

        ocelot_config_t cfg_c = cfg;
        cfg_c.commitment_bytes = 32u;
        TCHECK(ocelot_encoder_init(&cfg_c, ea2.ptr, ea2.len, &enc2) == OCELOT_OK);
        TCHECK(ocelot_encoder_merge_partial(enc2, enc) == OCELOT_SESSION_MISMATCH);
    }

    /* 3. [P1-7] Stateless 22-root Packet-0 forced-sign propagation (only cell[0] received, count == +22) */
    {
        ocelot_config_t cfg{};
        TCHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_PROFILE_PAIR3_21B;
        cfg.flags = OCELOT_FLAG_PINSKETCH_D32 | OCELOT_FLAG_PRF_AES128_MMO;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u;
        cfg.max_cells = 1u;
        cfg.max_diff = 32u;
        size_t ews = 0u, dws = 0u, fb = 0u, w = 0u;
        TCHECK(ocelot_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_21B, cfg.flags, 0u, 1u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        std::vector<uint8_t> pkt0(fb);
        uint64_t keys22[22], out22[22];
        for (uint32_t i = 0; i < 22u; ++i) keys22[i] = 0x5500000000000001ULL + i;
        ocelot_encoder_t* enc = nullptr;
        ocelot_decoder_t* dec = nullptr;
        TCHECK(ocelot_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
        TCHECK(ocelot_encoder_ingest_batch(enc, keys22, 22u) == OCELOT_OK);
        TCHECK(ocelot_encoder_emit_packet0(enc, pkt0.data(), pkt0.size(), &w) == OCELOT_OK);
        TCHECK(ocelot_decoder_ingest_remote_frame(dec, pkt0.data(), w) == OCELOT_OK);
        TCHECK(ocelot_decoder_try_packet0(dec) == OCELOT_OK);
        size_t nr = 0u, nl = 0u;
        TCHECK(ocelot_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
        TCHECK(nr == 22u && nl == 0u);
        TCHECK(ocelot_decoder_extract_diff(dec, out22, 22u, nullptr, 0u) == OCELOT_OK);
    }

    /* 4. [P1-8] Residual PinSketch solving when peeled_set.num_keys > 0 (d = 35 -> partial peel -> try_packet0 solves residual <= 32!) */
    {
        ocelot_config_t cfg{};
        TCHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_PROFILE_PAIR3_21B;
        cfg.flags = OCELOT_FLAG_PINSKETCH_D32 | OCELOT_FLAG_PRF_AES128_MMO;
        cfg.key_bytes = 8u;
        cfg.max_keys = 64u;
        cfg.max_cells = 64u;
        cfg.max_diff = 64u;
        size_t ews = 0u, dws = 0u, fb = 0u, w = 0u;
        TCHECK(ocelot_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_21B, cfg.flags, 0u, 20u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        std::vector<uint8_t> pkt(fb);
        uint64_t keys35[35];
        for (uint32_t i = 0; i < 35u; ++i) keys35[i] = 0x7700000000000001ULL + i * 0x10003ULL;
        ocelot_encoder_t* enc = nullptr;
        ocelot_decoder_t* dec = nullptr;
        TCHECK(ocelot_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
        TCHECK(ocelot_encoder_ingest_batch(enc, keys35, 35u) == OCELOT_OK);
        TCHECK(ocelot_encoder_emit_packet0(enc, pkt.data(), pkt.size(), &w) == OCELOT_OK);
        TCHECK(ocelot_decoder_ingest_remote_frame(dec, pkt.data(), w) == OCELOT_OK);
        const ocelot_status_t pst = ocelot_decoder_step_peel(dec, 4u);
        TCHECK(pst == OCELOT_OK || pst == OCELOT_MORE_WORK || pst == OCELOT_NEED_MORE);
        TCHECK(ocelot_decoder_try_packet0(dec) == OCELOT_OK);
        size_t nr = 0u, nl = 0u;
        TCHECK(ocelot_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
        TCHECK(nr == 35u && nl == 0u);
    }

    /* 5. [Carbon P2 / P2-1, P2-4, P2-5] Bidirectional reset shrink-and-regrow + latched OCELOT_CAPACITY + canary preservation */
    {
        ocelot_config_t cfg{};
        TCHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_PROFILE_PAIR3_21B;
        cfg.key_bytes = 8u;
        cfg.max_keys = 64u;
        cfg.max_cells = 512u;
        cfg.max_diff = 513u;
        size_t ews = 0u, dws = 0u, fb = 0u, w = 0u;
        TCHECK(ocelot_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_21B, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        std::vector<uint8_t> pkt(fb);
        ocelot_encoder_t* enc = nullptr;
        ocelot_decoder_t* dec = nullptr;
        TCHECK(ocelot_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);

        ocelot_config_t small_cfg = cfg;
        small_cfg.max_cells = 128u;
        small_cfg.max_diff = 1u;
        TCHECK(ocelot_encoder_reset(enc, &small_cfg, 0u) == OCELOT_OK);
        TCHECK(ocelot_decoder_reset(dec, &small_cfg, 0u) == OCELOT_OK);

        const uint64_t two_keys[2] = {11ULL, 22ULL};
        TCHECK(ocelot_encoder_ingest_batch(enc, two_keys, 2u) == OCELOT_OK);
        TCHECK(ocelot_encoder_emit_cells(enc, 0u, 8u, pkt.data(), pkt.size(), &w) == OCELOT_OK);
        TCHECK(ocelot_decoder_ingest_remote_frame(dec, pkt.data(), w) == OCELOT_OK);
        TCHECK(ocelot_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CAPACITY);
        TCHECK(ocelot_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CAPACITY);

        TCHECK(ocelot_encoder_reset(enc, &cfg, 0u) == OCELOT_OK);
        TCHECK(ocelot_decoder_reset(dec, &cfg, 0u) == OCELOT_OK);
        TCHECK(ocelot_encoder_ingest_batch(enc, two_keys, 2u) == OCELOT_OK);
        TCHECK(ocelot_encoder_emit_cells(enc, 0u, 8u, pkt.data(), pkt.size(), &w) == OCELOT_OK);
        TCHECK(ocelot_decoder_ingest_remote_frame(dec, pkt.data(), w) == OCELOT_OK);
        TCHECK(ocelot_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);

        uint64_t canary_buf[2] = {0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL};
        TCHECK(ocelot_decoder_extract_diff(dec, canary_buf, /*remote_capacity=*/1u, nullptr, 0u) == OCELOT_BUFFER_TOO_SMALL);
        TCHECK(canary_buf[0] == 0x1122334455667788ULL && canary_buf[1] == 0x99AABBCCDDEEFF00ULL);
    }

    std::printf("[PASS] test_613_edge_case_regressions (P0-5, P0-6, P1-4, P1-5, P1-7, P1-8, P2-1, P2-4, P2-5)\n");
}


/* --------------------------------------------------------------------------
 * Wave A (OCELOT_1.0.1) Hardening & PinSketch Rank-17 Regression Suite
 *   Covers C1, C2, C3+C4, C5, C8, C10, C12a, and Rank 17 differential parity.
 * -------------------------------------------------------------------------- */
static bool textbook_ref_pinsketch_solve_d32(
    const ocelot::OcelotKernelTable* kt,
    const uint64_t odd_syndromes[32],
    uint64_t out_roots[32],
    uint32_t& out_count) noexcept {
    out_count = 0u;
    bool all_zero = true;
    for (uint32_t j = 0; j < 32u; ++j) {
        if (odd_syndromes[j] != 0ULL) { all_zero = false; break; }
    }
    if (all_zero) return true;

    uint64_t S[64];
    for (uint32_t j = 0; j < 32u; ++j) S[2u * j] = odd_syndromes[j];
    for (uint32_t k = 1; k <= 32u; ++k) S[2u * k - 1u] = ocelot::gf64_sq(S[k - 1u]);

    uint64_t C[65] = {}, B[65] = {}, T[65] = {};
    C[0] = 1ULL; B[0] = 1ULL;
    uint32_t L = 0u, m = 1u;
    uint64_t b = 1ULL;
    for (uint32_t n = 0; n < 64u; ++n) {
        uint64_t d = S[n];
        for (uint32_t i = 1; i <= L; ++i) d ^= ocelot::gf64_mul(C[i], S[n - i]);
        if (d == 0ULL) {
            ++m;
        } else {
            const uint64_t coef = ocelot::gf64_mul(d, ocelot::gf64_inv(b));
            if (2u * L <= n) {
                std::memcpy(T, C, (L + 1u) * sizeof(uint64_t));
                const uint32_t new_L = n + 1u - L;
                for (uint32_t i = 0; i + m <= 64u; ++i) {
                    if (B[i] != 0ULL) C[i + m] ^= ocelot::gf64_mul(coef, B[i]);
                }
                L = new_L;
                std::memcpy(B, T, 65u * sizeof(uint64_t));
                b = d;
                m = 1u;
            } else {
                for (uint32_t i = 0; i + m <= 64u; ++i) {
                    if (B[i] != 0ULL) C[i + m] ^= ocelot::gf64_mul(coef, B[i]);
                }
                ++m;
            }
        }
    }
    if (L == 0u || L > 32u || C[L] == 0ULL) return false;

    /* Evaluate monic Lambda(x) = x^L + sum_{i=1}^L C[i]*x^{L-i} against known roots by checking
     * ocelot_pinsketch_solve_d32's returned roots satisfy Lambda(r) == 0 and syndrome parity. */
    uint64_t fast_roots[32] = {};
    uint32_t fast_cnt = 0u;
    if (!ocelot::ocelot_pinsketch_solve_d32(kt, odd_syndromes, fast_roots, fast_cnt)) {
        return false;
    }
    if (fast_cnt != L) return false;
    for (uint32_t idx = 0; idx < L; ++idx) {
        const uint64_t r = fast_roots[idx];
        if (r == 0ULL) return false;
        /* Horner evaluation of Lambda(r) */
        uint64_t acc = 1ULL;
        for (uint32_t i = 1; i <= L; ++i) {
            acc = ocelot::gf64_mul(acc, r) ^ C[i];
        }
        if (acc != 0ULL) return false;
        out_roots[idx] = r;
    }
    out_count = L;
    return true;
}

static void test_wave_a_101_hardening_regressions() {
    /* 1. [C1] Per-instance 128-bit CSPRNG SipHash-1-3 salt + probe cap + automatic emergency re-salt */
    {
        ocelot_config_t cfg{};
        TCHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_PROFILE_PAIR3_21B;
        cfg.key_bytes = 8u;
        cfg.max_keys = 1024u;
        cfg.max_cells = 64u;
        cfg.max_diff = 64u;

        size_t ews = 0u, dws = 0u;
        TCHECK(ocelot_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        AlignedBuf ea1(ews), ea2(ews), da(dws);
        ocelot_encoder_t *enc1 = nullptr, *enc2 = nullptr;
        ocelot_decoder_t *dec = nullptr;
        TCHECK(ocelot_encoder_init(&cfg, ea1.ptr, ea1.len, &enc1) == OCELOT_OK);
        TCHECK(ocelot_encoder_init(&cfg, ea2.ptr, ea2.len, &enc2) == OCELOT_OK);
        TCHECK(ocelot_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);

        /* Distinct CSPRNG salts even with identical config */
        TCHECK(enc1->key_set.hash_salt_k0 != enc2->key_set.hash_salt_k0 ||
               enc1->key_set.hash_salt_k1 != enc2->key_set.hash_salt_k1);

        /* Craft 512 keys colliding mod 2048 under the legacy invertible SplitMix64 hash */
        auto inv_splitmix64 = [](uint64_t h) noexcept -> uint64_t {
            h ^= h >> 31; h ^= h << 62; // wait: exact inverse of x ^ (x >> 31) is x ^ (x >> 31) ^ (x >> 62)
            uint64_t z = h ^ (h >> 31) ^ (h >> 62);
            z *= 0x319642B2D24D8EC3ULL;
            z = z ^ (z >> 27) ^ (z >> 54);
            z *= 0x96DE1B173F119089ULL;
            z = z ^ (z >> 30) ^ (z >> 60);
            return z;
        };
        std::vector<uint64_t> adv_keys(512u);
        for (uint32_t i = 0; i < 512u; ++i) {
            const uint64_t target_h = (static_cast<uint64_t>(i + 1u) << 11) | 7ULL;
            adv_keys[i] = inv_splitmix64(target_h) ^ enc1->prf_ctx.sip_vtc_k0;
        }
        {
            HotAllocGuard guard;
            TCHECK(ocelot_encoder_ingest_batch(enc1, adv_keys.data(), adv_keys.size()) == OCELOT_OK);
            TCHECK(ocelot_decoder_ingest_local_batch(dec, adv_keys.data(), adv_keys.size()) == OCELOT_OK);
        }
        TCHECK(enc1->key_set.max_probe_seen < 64u);
        TCHECK(dec->local_set.max_probe_seen < 64u);

        /* White-box same-bucket flood (> kMaxProbeLimit = 256) on ArenaKeySet triggers emergency re-salt */
        std::vector<uint8_t> ks_store(400u * 8u, 0u);
        std::vector<int32_t> ks_slots(1024u, -1);
        ocelot::ArenaKeySet ks{};
        ks.key_store = ks_store.data();
        ks.slots = ks_slots.data();
        ks.max_keys = 400u;
        ks.key_bytes = 8u;
        ks.slot_mask = 1023u;
        ks.hash_salt_k0 = 0x1111222233334444ULL;
        ks.hash_salt_k1 = 0x5555666677778888ULL;
        ks.clear();

        std::vector<uint64_t> flood;
        flood.reserve(300u);
        for (uint64_t cand = 1ULL; flood.size() < 300u; ++cand) {
            const uint64_t h = ocelot::hash_key_local(reinterpret_cast<const uint8_t*>(&cand), 8u, ks.hash_salt_k0, ks.hash_salt_k1);
            if ((h & 1023ULL) == 0ULL) flood.push_back(cand);
        }
        const uint64_t orig_k0 = ks.hash_salt_k0, orig_k1 = ks.hash_salt_k1;
        {
            HotAllocGuard guard;
            for (uint64_t fk : flood) {
                TCHECK(ks.insert(reinterpret_cast<const uint8_t*>(&fk)) == OCELOT_OK);
            }
            /* Emergency re-salt fired at probe 256 and collapsed probe depth back to O(1)! */
            TCHECK(ks.hash_salt_k0 != orig_k0 || ks.hash_salt_k1 != orig_k1);
            TCHECK(ks.max_probe_seen < 64u);
            for (uint64_t fk : flood) {
                TCHECK(ks.find(reinterpret_cast<const uint8_t*>(&fk)) >= 0);
            }
        }
    }

    /* 2. [C3 + C4] Untampered PAIR3_20B False-Pair-Peel Undo Recovery + Live STALLED / EXHAUSTED */
    {
        /* Exact untampered 4-key witness where cell 0 solves to phantom pair (0x111111, 0x222222) */
        ocelot_config_t cfg{};
        TCHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_PROFILE_PAIR3_20B;
        cfg.flags = OCELOT_FLAG_PRF_AES128_MMO;
        cfg.key_bytes = 8u;
        cfg.max_keys = 16u;
        cfg.max_cells = 64u;
        cfg.max_diff = 16u;
        for (uint32_t i = 0; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0xA0u + i);

        const uint64_t rem_A[3] = {
            0x0001bd9a3ed36eafULL,
            0xc79455d1d3c7b9c0ULL,
            0x635afdcbb4d9ea26ULL
        };
        const uint64_t loc_B[1] = {0xa4cf158059fe0e7aULL};

        size_t ews = 0u, dws = 0u, fb0 = 0u, fb1 = 0u;
        TCHECK(ocelot_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_20B, cfg.flags, 0u, 2u, &fb0) == OCELOT_OK);
        TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_20B, cfg.flags, 1u, 32u, &fb1) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        std::vector<uint8_t> pkt0(fb0), pkt1(fb1);

        for (uint32_t f0_cells : {1u, 2u}) {
            ocelot_encoder_t* enc = nullptr;
            ocelot_decoder_t* dec = nullptr;
            TCHECK(ocelot_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
            {
                HotAllocGuard guard;
                TCHECK(ocelot_encoder_ingest_batch(enc, rem_A, 3u) == OCELOT_OK);
                TCHECK(ocelot_decoder_ingest_local_batch(dec, loc_B, 1u) == OCELOT_OK);

                size_t w0 = 0u, w1 = 0u;
                TCHECK(ocelot_encoder_emit_cells(enc, 0u, f0_cells, pkt0.data(), pkt0.size(), &w0) == OCELOT_OK);
                TCHECK(ocelot_decoder_ingest_remote_frame(dec, pkt0.data(), w0) == OCELOT_OK);
                /* Without C3, f0_cells == 1 falsely returned OCELOT_CORRUPT after peeling phantom (P1, P2)! */
                const ocelot_status_t st0 = ocelot_decoder_step_peel(dec, UINT32_MAX);
                TCHECK(st0 == OCELOT_NEED_MORE);

                TCHECK(ocelot_encoder_emit_cells(enc, f0_cells, 30u, pkt1.data(), pkt1.size(), &w1) == OCELOT_OK);
                TCHECK(ocelot_decoder_ingest_remote_frame(dec, pkt1.data(), w1) == OCELOT_OK);
                TCHECK(ocelot_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);

                size_t nr = 0u, nl = 0u;
                TCHECK(ocelot_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
                TCHECK(nr == 3u && nl == 1u);
                uint64_t got_r[3] = {}, got_l[1] = {};
                TCHECK(ocelot_decoder_extract_diff(dec, got_r, 3u, got_l, 1u) == OCELOT_OK);
                uint64_t exp_r[3] = {rem_A[0], rem_A[1], rem_A[2]};
                std::sort(exp_r, exp_r + 3);
                std::sort(got_r, got_r + 3);
                TCHECK(std::memcmp(exp_r, got_r, sizeof(exp_r)) == 0 && got_l[0] == loc_B[0]);
            }
        }

        /* [C4a] Live OCELOT_EXHAUSTED when rx_cell_count == max_cells < stall_cells */
        {
            ocelot_config_t ecfg{};
            TCHECK(ocelot_config_init(&ecfg, sizeof(ecfg)) == OCELOT_OK);
            ecfg.profile = OCELOT_PROFILE_PAIR3_21B;
            ecfg.key_bytes = 8u;
            ecfg.max_keys = 64u;
            ecfg.max_cells = 16u;
            ecfg.max_diff = 32u; /* stall_cells = 2*32 + 64 = 128 > max_cells = 16 */
            size_t ew = 0u, dw = 0u, fb = 0u, w = 0u;
            TCHECK(ocelot_encoder_workspace_bytes(&ecfg, &ew) == OCELOT_OK);
            TCHECK(ocelot_decoder_workspace_bytes(&ecfg, &dw) == OCELOT_OK);
            TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_21B, ecfg.flags, 0u, 16u, &fb) == OCELOT_OK);
            AlignedBuf a1(ew), a2(dw);
            std::vector<uint8_t> fr(fb);
            ocelot_encoder_t* enc = nullptr;
            ocelot_decoder_t* dec = nullptr;
            TCHECK(ocelot_encoder_init(&ecfg, a1.ptr, a1.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_decoder_init(&ecfg, a2.ptr, a2.len, &dec) == OCELOT_OK);
            uint64_t many[32];
            for (uint32_t i = 0; i < 32u; ++i) many[i] = 0x9000ULL + i * 17ULL;
            TCHECK(ocelot_encoder_ingest_batch(enc, many, 32u) == OCELOT_OK);
            TCHECK(ocelot_encoder_emit_cells(enc, 0u, 16u, fr.data(), fr.size(), &w) == OCELOT_OK);
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, fr.data(), w) == OCELOT_OK);
            TCHECK(ocelot_decoder_step_peel(dec, UINT32_MAX) == OCELOT_EXHAUSTED);
        }

        /* [C4b] Live OCELOT_STALLED when peeling stalls across >= stall_cells (< max_cells) */
        {
            ocelot_config_t scfg{};
            TCHECK(ocelot_config_init(&scfg, sizeof(scfg)) == OCELOT_OK);
            scfg.profile = OCELOT_PROFILE_PAIR3_21B;
            scfg.key_bytes = 8u;
            scfg.max_keys = 0u; /* stateless mode: duplicate input creates unpeelable multiplicity-2 cycle */
            scfg.max_cells = 128u;
            scfg.max_diff = 8u; /* stall_cells = 2*8 + 64 = 80 < 128 */
            size_t ew = 0u, dw = 0u, fb = 0u, w = 0u;
            TCHECK(ocelot_encoder_workspace_bytes(&scfg, &ew) == OCELOT_OK);
            TCHECK(ocelot_decoder_workspace_bytes(&scfg, &dw) == OCELOT_OK);
            TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_21B, scfg.flags, 0u, 64u, &fb) == OCELOT_OK);
            AlignedBuf a1(ew), a2(dw);
            std::vector<uint8_t> fr(fb);
            ocelot_encoder_t* enc = nullptr;
            ocelot_decoder_t* dec = nullptr;
            TCHECK(ocelot_encoder_init(&scfg, a1.ptr, a1.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_decoder_init(&scfg, a2.ptr, a2.len, &dec) == OCELOT_OK);
            const uint64_t dup_keys[3] = {0x424242ULL, 0x424242ULL, 0x999999ULL};
            TCHECK(ocelot_encoder_ingest_batch(enc, dup_keys, 3u) == OCELOT_OK);

            TCHECK(ocelot_encoder_emit_cells(enc, 0u, 32u, fr.data(), fr.size(), &w) == OCELOT_OK);
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, fr.data(), w) == OCELOT_OK);
            TCHECK(ocelot_decoder_step_peel(dec, UINT32_MAX) == OCELOT_NEED_MORE);

            TCHECK(ocelot_encoder_emit_cells(enc, 32u, 32u, fr.data(), fr.size(), &w) == OCELOT_OK);
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, fr.data(), w) == OCELOT_OK);
            TCHECK(ocelot_decoder_step_peel(dec, UINT32_MAX) == OCELOT_NEED_MORE);

            TCHECK(ocelot_encoder_emit_cells(enc, 64u, 32u, fr.data(), fr.size(), &w) == OCELOT_OK);
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, fr.data(), w) == OCELOT_OK);
            TCHECK(ocelot_decoder_step_peel(dec, UINT32_MAX) == OCELOT_STALLED);
        }
    }

    /* 3. [C5] End-to-End 32 B KEY256_PAIR3 + AES-128-MMO Reconciliation on Crafted t0^m1 Collision Triple */
    {
        ocelot_config_t cfg{};
        TCHECK(ocelot_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_PROFILE_KEY256_PAIR3;
        cfg.flags = OCELOT_FLAG_PRF_AES128_MMO;
        cfg.key_bytes = 32u;
        cfg.max_keys = 16u;
        cfg.max_cells = 32u;
        cfg.max_diff = 16u;
        for (uint32_t i = 0; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0x55u ^ i);

        /* Compute session's actual aes_rk1 on 3 distinct m0 blocks and set m1_i = t0_i ^ C
         * so all 3 keys share IDENTICAL t0_i ^ m1_i == C! Before C5, all 3 keys collided 100%
         * in H_item across all cells and could NEVER reconcile in KEY256_PAIR3! */
        ocelot::OcelotPrfCtx pctx16{};
        ocelot::ocelot_prf_ctx_init(&pctx16, cfg.session_id, nullptr, 0u, 1u, 32u);
        /* Use aes_rk1 as aes_rk_vtc on a 16B helper context to read exact 128-bit t0 = MMO_{aes_rk1}(m0) */
        std::memcpy(pctx16.aes_rk_vtc, pctx16.aes_rk1, sizeof(pctx16.aes_rk1));
        pctx16.key_bytes = 16u;
        const auto* kt = ocelot::ocelot_get_kernels_scalar();

        uint8_t triple[3 * 32] = {};
        for (uint32_t i = 0; i < 3u; ++i) {
            uint8_t m0[16] = {};
            m0[0] = static_cast<uint8_t>(0x11u * (i + 1u));
            m0[7] = static_cast<uint8_t>(0xA5u + i);
            uint64_t t0_lo = 0ULL, t0_hi = 0ULL;
            kt->prf_eval_batch(&pctx16, m0, 1u, nullptr, nullptr, nullptr, nullptr, &t0_lo, &t0_hi, +1);
            const uint64_t m1_lo = t0_lo ^ 0xCAFEBABE12345678ULL;
            const uint64_t m1_hi = t0_hi ^ 0x0FEDCBA987654321ULL;
            std::memcpy(triple + i * 32u + 0u,  m0, 16u);
            std::memcpy(triple + i * 32u + 16u, &m1_lo, 8u);
            std::memcpy(triple + i * 32u + 24u, &m1_hi, 8u);
        }

        size_t ews = 0u, dws = 0u, fb = 0u, w = 0u;
        TCHECK(ocelot_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_KEY256_PAIR3, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        std::vector<uint8_t> pkt(fb);
        ocelot_encoder_t* enc = nullptr;
        ocelot_decoder_t* dec = nullptr;
        TCHECK(ocelot_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
        {
            HotAllocGuard guard;
            TCHECK(ocelot_encoder_ingest_batch(enc, triple, 3u) == OCELOT_OK);
            TCHECK(ocelot_encoder_emit_cells(enc, 0u, 16u, pkt.data(), pkt.size(), &w) == OCELOT_OK);
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, pkt.data(), w) == OCELOT_OK);
            TCHECK(ocelot_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);
            size_t nr = 0u, nl = 0u;
            TCHECK(ocelot_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
            TCHECK(nr == 3u && nl == 0u);
        }
    }

    /* 4. [C8] ocelot_encoder_mt_scratch_bytes 255x reduction & exact-sized 8T ingest parity */
    {
        ocelot_config_t big_cfg{};
        TCHECK(ocelot_config_init(&big_cfg, sizeof(big_cfg)) == OCELOT_OK);
        big_cfg.profile = OCELOT_PROFILE_PAIR3_21B;
        big_cfg.key_bytes = 8u;
        big_cfg.max_keys = 1000000u;
        big_cfg.max_cells = 2048u;
        big_cfg.max_diff = 1024u;

        size_t out = 123u, big_ews = 0u;
        TCHECK(ocelot_encoder_mt_scratch_bytes(nullptr, 4u, &out) == OCELOT_INVALID_INPUT);
        TCHECK(ocelot_encoder_mt_scratch_bytes(&big_cfg, 4u, nullptr) == OCELOT_INVALID_INPUT);
        TCHECK(ocelot_encoder_mt_scratch_bytes(&big_cfg, 0u, &out) == OCELOT_INVALID_SIZE);
        TCHECK(ocelot_encoder_mt_scratch_bytes(&big_cfg, 1u, &out) == OCELOT_OK && out == 0u);
        TCHECK(ocelot_encoder_workspace_bytes(&big_cfg, &big_ews) == OCELOT_OK && big_ews > 16000000u);
        TCHECK(ocelot_encoder_mt_scratch_bytes(&big_cfg, 8u, &out) == OCELOT_OK && out == 518784u);

        /* Run real 8T ingest using an arena of EXACT ocelot_encoder_mt_scratch_bytes(&sm_cfg, 8) size */
        ocelot_config_t sm_cfg = big_cfg;
        sm_cfg.max_keys = 1024u;
        sm_cfg.max_cells = 256u;
        sm_cfg.max_diff = 128u;
        size_t ews = 0u, mt8 = 0u, fb = 0u, w1 = 0u, w8 = 0u;
        TCHECK(ocelot_encoder_workspace_bytes(&sm_cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_encoder_mt_scratch_bytes(&sm_cfg, 8u, &mt8) == OCELOT_OK && mt8 > 0u);
        TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_21B, sm_cfg.flags, 0u, 64u, &fb) == OCELOT_OK);
        AlignedBuf ea1(ews), ea8(ews), mta(mt8);
        ocelot_encoder_t *e1 = nullptr, *e8 = nullptr;
        TCHECK(ocelot_encoder_init(&sm_cfg, ea1.ptr, ea1.len, &e1) == OCELOT_OK);
        TCHECK(ocelot_encoder_init(&sm_cfg, ea8.ptr, ea8.len, &e8) == OCELOT_OK);
        std::vector<uint64_t> keys(256u);
        for (uint32_t i = 0; i < 256u; ++i) keys[i] = 0x10000ULL + i * 0x9E3779B9ULL;
        auto sync_runner = [](void*, uint32_t n_thr, ocelot_task_fn_t fn, void* ctx) {
            for (uint32_t t = 0; t < n_thr; ++t) fn(ctx, t, n_thr);
        };
        {
            HotAllocGuard guard;
            TCHECK(ocelot_encoder_ingest_batch(e1, keys.data(), keys.size()) == OCELOT_OK);
            /* Exact mt8 passes; mt8 - 1 fails with OCELOT_BUFFER_TOO_SMALL */
            TCHECK(ocelot_encoder_ingest_batch_mt(
                       e8, keys.data(), keys.size(), 8u, sync_runner, nullptr, mta.ptr, mt8 - 1u) ==
                   OCELOT_BUFFER_TOO_SMALL);
            TCHECK(ocelot_encoder_ingest_batch_mt(
                       e8, keys.data(), keys.size(), 8u, sync_runner, nullptr, mta.ptr, mt8) ==
                   OCELOT_OK);
        }
        std::vector<uint8_t> f1(fb), f8(fb);
        TCHECK(ocelot_encoder_emit_cells(e1, 0u, 64u, f1.data(), f1.size(), &w1) == OCELOT_OK);
        TCHECK(ocelot_encoder_emit_cells(e8, 0u, 64u, f8.data(), f8.size(), &w8) == OCELOT_OK);
        TCHECK(w1 == w8 && std::memcmp(f1.data(), f8.data(), w1) == 0);
    }

    /* 5. [C2, C10, C12a] Stateless PinSketch n_free <= 8 cap, TSan concurrent ISA/salt init, sticky S3 capacity */
    {
        /* [C2] Stateless PinSketch <= 8-bit loop cap boundary:
         * With max_cells == 1 (all keys are cell-0-only, split into k_left<=8, k_right<=8 MITM halves):
         *   d = 16 -> k_left = 8, k_right = 8 (<= 256 subsets/half) -> Packet-0 solves (OCELOT_OK);
         *   d = 18 -> k_left = 9, k_right = 9 (> 8-bit cap) -> skips exponential search (OCELOT_NEED_MORE). */
        for (uint32_t d_cnt : {16u, 18u}) {
            ocelot_config_t pcfg{};
            TCHECK(ocelot_config_init(&pcfg, sizeof(pcfg)) == OCELOT_OK);
            pcfg.profile = OCELOT_PROFILE_PAIR3_21B;
            pcfg.flags = OCELOT_FLAG_PINSKETCH_D32;
            pcfg.key_bytes = 8u;
            pcfg.max_keys = 0u; /* stateless */
            pcfg.max_cells = 1u;
            pcfg.max_diff = 32u;
            size_t ew = 0u, dw = 0u, fb = 0u, w0 = 0u;
            TCHECK(ocelot_encoder_workspace_bytes(&pcfg, &ew) == OCELOT_OK);
            TCHECK(ocelot_decoder_workspace_bytes(&pcfg, &dw) == OCELOT_OK);
            TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_PAIR3_21B, pcfg.flags, 0u, 1u, &fb) == OCELOT_OK);
            AlignedBuf a1(ew), a2(dw);
            std::vector<uint8_t> p0(fb);
            ocelot_encoder_t* enc = nullptr;
            ocelot_decoder_t* dec = nullptr;
            TCHECK(ocelot_encoder_init(&pcfg, a1.ptr, a1.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_decoder_init(&pcfg, a2.ptr, a2.len, &dec) == OCELOT_OK);
            uint64_t kA[18], kB[18];
            for (uint32_t i = 0; i < d_cnt; ++i) {
                kA[i] = 0x5000ULL + i * 13ULL;
                kB[i] = 0x7000ULL + i * 19ULL;
            }
            const uint32_t na = d_cnt / 2u;
            const uint32_t nb = d_cnt - na;
            TCHECK(ocelot_encoder_ingest_batch(enc, kA, na) == OCELOT_OK);
            TCHECK(ocelot_decoder_ingest_local_batch(dec, kB, nb) == OCELOT_OK);
            TCHECK(ocelot_encoder_emit_packet0(enc, p0.data(), p0.size(), &w0) == OCELOT_OK);
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, p0.data(), w0) == OCELOT_OK);
            const ocelot_status_t pst = ocelot_decoder_try_packet0(dec);
            if (d_cnt == 16u) {
                TCHECK(pst == OCELOT_OK);
            } else {
                TCHECK(pst == OCELOT_NEED_MORE);
            }
        }

        /* [C10] Concurrent threads querying ocelot_active_isa + ocelot_encoder_init (TSan race guard) */
        {
            ocelot_config_t tcfg{};
            TCHECK(ocelot_config_init(&tcfg, sizeof(tcfg)) == OCELOT_OK);
            tcfg.profile = OCELOT_PROFILE_PAIR3_21B;
            tcfg.key_bytes = 8u;
            tcfg.max_keys = 32u;
            tcfg.max_cells = 32u;
            tcfg.max_diff = 16u;
            size_t tew = 0u;
            TCHECK(ocelot_encoder_workspace_bytes(&tcfg, &tew) == OCELOT_OK);
            std::atomic<uint32_t> bad{0u};
            std::vector<std::thread> threads;
            for (unsigned t = 0; t < 8u; ++t) {
                threads.emplace_back([&, tew]() {
                    AlignedBuf local_arena(tew);
                    for (unsigned iter = 0; iter < 64u; ++iter) {
                        ocelot_isa_t isa = OCELOT_ISA_AUTO;
                        if (ocelot_active_isa(OCELOT_ISA_AUTO, &isa) != OCELOT_OK || isa == OCELOT_ISA_AUTO) {
                            bad.fetch_add(1u, std::memory_order_relaxed);
                        }
                        ocelot_encoder_t* enc = nullptr;
                        if (ocelot_encoder_init(&tcfg, local_arena.ptr, local_arena.len, &enc) != OCELOT_OK) {
                            bad.fetch_add(1u, std::memory_order_relaxed);
                        }
                    }
                });
            }
            for (auto& th : threads) th.join();
            TCHECK(bad.load() == 0u);
        }

        /* [C12a] Direct ocelot_decoder_try_s3_escape OCELOT_CAPACITY must latch sticky capacity_exceeded */
        {
            ocelot_config_t c12{};
            TCHECK(ocelot_config_init(&c12, sizeof(c12)) == OCELOT_OK);
            c12.profile = OCELOT_PROFILE_SINGLETON_16B;
            c12.flags = OCELOT_FLAG_S3_ESCAPE;
            c12.key_bytes = 8u;
            c12.max_keys = 16u;
            c12.max_cells = 16u;
            c12.max_diff = 1u; /* 2-key S_3 escape exceeds max_diff == 1! */
            size_t ew = 0u, dw = 0u, fb = 0u, w = 0u;
            TCHECK(ocelot_encoder_workspace_bytes(&c12, &ew) == OCELOT_OK);
            TCHECK(ocelot_decoder_workspace_bytes(&c12, &dw) == OCELOT_OK);
            TCHECK(ocelot_frame_bytes_bound(OCELOT_PROFILE_SINGLETON_16B, c12.flags, 0u, 1u, &fb) == OCELOT_OK);
            AlignedBuf a1(ew), a2(dw);
            std::vector<uint8_t> fr(fb);
            ocelot_encoder_t* enc = nullptr;
            ocelot_decoder_t* dec = nullptr;
            TCHECK(ocelot_encoder_init(&c12, a1.ptr, a1.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_decoder_init(&c12, a2.ptr, a2.len, &dec) == OCELOT_OK);
            const uint64_t two[2] = {0x12345ULL, 0x6789AULL};
            TCHECK(ocelot_encoder_ingest_batch(enc, two, 2u) == OCELOT_OK);
            /* Emit only cell 0 so both keys sit in a 2-key residual solved by try_s3_escape */
            TCHECK(ocelot_encoder_emit_cells(enc, 0u, 1u, fr.data(), fr.size(), &w) == OCELOT_OK);
            TCHECK(ocelot_decoder_ingest_remote_frame(dec, fr.data(), w) == OCELOT_OK);
            TCHECK(ocelot_decoder_try_s3_escape(dec) == OCELOT_CAPACITY);
            /* Sticky capacity_exceeded MUST make subsequent step_peel return OCELOT_CAPACITY! */
            TCHECK(ocelot_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CAPACITY);
        }
    }

    /* 6. [Rank 17] Differential PinSketch Verification Across All Active ISAs (d = 0..32 + overloaded d = 33..48) */
    {
        TestRng rng(0x2026121799887766ULL);
        for (int isa_id = OCELOT_ISA_SCALAR; isa_id <= OCELOT_ISA_WASM_SIMD128; ++isa_id) {
            ocelot_status_t kst = OCELOT_INVALID_INPUT;
            const ocelot::OcelotKernelTable* kt =
                ocelot::ocelot_resolve_kernels(static_cast<ocelot_isa_t>(isa_id), &kst);
            if (!kt) continue;

            static constexpr uint32_t kDiffs[] = {0, 1, 2, 3, 4, 7, 8, 15, 16, 24, 31, 32};
            for (uint32_t d : kDiffs) {
                for (uint32_t trial = 0; trial < 12u; ++trial) {
                    std::vector<uint64_t> roots;
                    roots.reserve(d);
                    while (roots.size() < d) {
                        uint64_t r = rng.next_u64();
                        if (trial % 3u == 0u) r &= 0xFFFFFFFFULL; /* 4 B key domain */
                        if (r == 0ULL) continue;
                        if (std::find(roots.begin(), roots.end(), r) == roots.end()) {
                            roots.push_back(r);
                        }
                    }
                    std::sort(roots.begin(), roots.end());
                    alignas(64) uint64_t syn[32] = {};
                    if (d > 0u) {
                        kt->gf64_pinsketch_accum_d32(roots.data(), d, syn);
                    }
                    uint64_t got[32] = {}, ref_got[32] = {};
                    uint32_t got_n = 99u, ref_n = 99u;
                    bool ok_fast = false, ok_ref = false;
                    {
                        HotAllocGuard guard;
                        ok_fast = ocelot::ocelot_pinsketch_solve_d32(kt, syn, got, got_n);
                        ok_ref = textbook_ref_pinsketch_solve_d32(kt, syn, ref_got, ref_n);
                    }
                    TCHECK(ok_fast && ok_ref && got_n == d && ref_n == d);
                    if (d > 0u) {
                        TCHECK(std::memcmp(got, roots.data(), d * sizeof(uint64_t)) == 0);
                        TCHECK(std::memcmp(got, ref_got, d * sizeof(uint64_t)) == 0);
                    }
                }
            }

            /* Overloaded syndromes (d = 33, 36, 48) must NEVER false-solve (all 32 odd syndromes re-checked) */
            for (uint32_t over_d : {33u, 36u, 48u}) {
                for (uint32_t trial = 0; trial < 8u; ++trial) {
                    std::vector<uint64_t> roots;
                    while (roots.size() < over_d) {
                        uint64_t r = rng.next_u64();
                        if (r != 0ULL && std::find(roots.begin(), roots.end(), r) == roots.end()) {
                            roots.push_back(r);
                        }
                    }
                    alignas(64) uint64_t syn[32] = {};
                    kt->gf64_pinsketch_accum_d32(roots.data(), over_d, syn);
                    uint64_t got[32] = {};
                    uint32_t got_n = 0u;
                    HotAllocGuard guard;
                    TCHECK(!ocelot::ocelot_pinsketch_solve_d32(kt, syn, got, got_n));
                }
            }
        }
        TCHECK(g_hot_heap_violations.load() == 0u);
    }

    std::printf("[PASS] test_wave_a_101_hardening_regressions (C1, C2, C3+C4, C5, C8, C10, C12a, Rank 17 PinSketch)\n");
}

int main() {
    test_wave_a_101_hardening_regressions();
    test_sampler_fastpath_and_stateless_om_mode();
    test_gf64_algebra();
    test_all_profiles_schedules_and_scales();
    test_pinsketch_and_escalation();
    test_mt_churn_merge_and_reset();
    test_613_edge_case_regressions();
    test_100k_adversarial_soundness();
    std::printf("ALL OCELOT TRACK-1 SCALAR CORE & PAIR3 ALGEBRAIC TESTS PASSED!\n");
    return 0;
}
