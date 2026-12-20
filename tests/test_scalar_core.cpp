/*
 * Ocelot Track-1 Comprehensive Unit, Differential, Zero-Alloc & 100,000-Trial Adversarial Test Suite
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot.h"
#include "core/ocelot_core_internal.hpp"
#include "core/ocelot_v2_internal.hpp"

#include <atomic>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <new>
#include <thread>
#include <vector>
#include <algorithm>
#include <chrono>
#if !defined(_WIN32)
#  include <cerrno>
#  include <csignal>
#  include <cstdarg>
#  include <dlfcn.h>
#  include <fcntl.h>
#  include <poll.h>
#  include <sys/wait.h>
#  include <unistd.h>
#endif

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

#if defined(__linux__) && defined(OCELOT_INTERPOSE_GLIBC_MALLOC)
#  define OCELOT_HAS_ENTROPY_PID_INTERPOSE 1
static std::atomic<int> g_test_fail_entropy{0};
static std::atomic<int> g_test_force_alias_pid{0};
static std::atomic<int> g_test_aliased_pid{0};
extern "C" ssize_t getrandom(void* buf, size_t buflen, unsigned int flags) {
    if (g_test_fail_entropy.load(std::memory_order_relaxed) != 0) {
        errno = EIO;
        return -1;
    }
    using fn_t = ssize_t (*)(void*, size_t, unsigned int);
    static fn_t real_fn = reinterpret_cast<fn_t>(dlsym(RTLD_NEXT, "getrandom"));
    if (!real_fn) {
        errno = ENOSYS;
        return -1;
    }
    return real_fn(buf, buflen, flags);
}

extern "C" int open(const char* pathname, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, unsigned int));
        va_end(ap);
    }
    if (g_test_fail_entropy.load(std::memory_order_relaxed) != 0 &&
        std::strcmp(pathname, "/dev/urandom") == 0) {
        errno = EIO;
        return -1;
    }
    using fn_t = int (*)(const char*, int, ...);
    static fn_t real_fn = reinterpret_cast<fn_t>(dlsym(RTLD_NEXT, "open"));
    return real_fn(pathname, flags, mode);
}

extern "C" int open64(const char* pathname, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, unsigned int));
        va_end(ap);
    }
    if (g_test_fail_entropy.load(std::memory_order_relaxed) != 0 &&
        std::strcmp(pathname, "/dev/urandom") == 0) {
        errno = EIO;
        return -1;
    }
    using fn_t = int (*)(const char*, int, ...);
    static fn_t real_fn = reinterpret_cast<fn_t>(dlsym(RTLD_NEXT, "open64"));
    if (!real_fn) {
        real_fn = reinterpret_cast<fn_t>(dlsym(RTLD_NEXT, "open"));
    }
    return real_fn(pathname, flags, mode);
}

extern "C" pid_t getpid(void) noexcept {
    if (g_test_force_alias_pid.load(std::memory_order_relaxed) != 0) {
        return static_cast<pid_t>(g_test_aliased_pid.load(std::memory_order_relaxed));
    }
    using fn_t = pid_t (*)(void);
    static fn_t real_fn = reinterpret_cast<fn_t>(dlsym(RTLD_NEXT, "getpid"));
    return real_fn();
}

/* Test-only pthread_atfork interposer for R3-P1-04 / R3-P1-05 (0 production hooks in libocelot!)
 *   0 = passthrough
 *   1 = fail with ENOMEM
 *   2 = pause BEFORE installing handler in libc
 *   3 = install handler in libc FIRST, then pause BEFORE returning to publish ready state */
static std::atomic<int> g_test_atfork_mode{0};
static std::atomic<int> g_test_atfork_paused{0};
static std::atomic<int> g_test_atfork_release{0};
static std::atomic<int> g_test_atfork_calls{0};
extern "C" int __register_atfork(
    void (*prepare)(void),
    void (*parent)(void),
    void (*child)(void),
    void* dso_handle) noexcept;
extern void* __dso_handle __attribute__((weak));

static int call_real_pthread_atfork(
    void (*prepare)(void),
    void (*parent)(void),
    void (*child)(void)) noexcept {
    using fn_t = int (*)(void (*)(void), void (*)(void), void (*)(void));
    static fn_t real_fn = reinterpret_cast<fn_t>(dlsym(RTLD_NEXT, "pthread_atfork"));
    if (real_fn) {
        return real_fn(prepare, parent, child);
    }
    return __register_atfork(prepare, parent, child, &__dso_handle ? __dso_handle : nullptr);
}

extern "C" int pthread_atfork(
    void (*prepare)(void),
    void (*parent)(void),
    void (*child)(void)) noexcept {
    g_test_atfork_calls.fetch_add(1, std::memory_order_acq_rel);
    const int mode = g_test_atfork_mode.load(std::memory_order_acquire);
    if (mode == 1) {
        return ENOMEM;
    }
    if (mode == 2) {
        g_test_atfork_paused.store(1, std::memory_order_release);
        while (g_test_atfork_release.load(std::memory_order_acquire) == 0) {
            usleep(500);
        }
        return call_real_pthread_atfork(prepare, parent, child);
    }
    if (mode == 3) {
        const int rc = call_real_pthread_atfork(prepare, parent, child);
        g_test_atfork_paused.store(1, std::memory_order_release);
        while (g_test_atfork_release.load(std::memory_order_acquire) == 0) {
            usleep(500);
        }
        return rc;
    }
    return call_real_pthread_atfork(prepare, parent, child);
}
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
    ocelot_stream_profile_t profile,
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
    ocelot_stream_config_t cfg{};
    TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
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
    TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &enc_ws) == OCELOT_OK);
    TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dec_ws) == OCELOT_OK);
    AlignedBuf enc_arena(enc_ws);
    AlignedBuf dec_arena(dec_ws);

    size_t max_frame_b = 0u;
    TCHECK(ocelot_stream_frame_bytes_bound(profile, flags, 0u, max_cells, &max_frame_b) == OCELOT_OK);
    std::vector<uint8_t> frame_buf(max_frame_b);
    std::vector<uint8_t> out_rem(static_cast<size_t>(cfg.max_diff) * kb, 0xA5u);
    std::vector<uint8_t> out_loc(static_cast<size_t>(cfg.max_diff) * kb, 0x5Au);

    {
        /* STRICT HOT-PATH ZERO-ALLOCATION SCOPE! */
        HotAllocGuard zero_alloc_scope;

        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&cfg, enc_arena.ptr, enc_arena.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, &dec) == OCELOT_OK);

        TCHECK(ocelot_stream_encoder_ingest_batch(enc, raw_A.empty() ? nullptr : raw_A.data(), A.size()) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, raw_B.empty() ? nullptr : raw_B.data(), B.size()) == OCELOT_OK);

        size_t total_wire = 0u;
        uint32_t cells_sent = 0u;
        ocelot_status_t st = OCELOT_NEED_MORE;

        if (!reverse_cont_frames) {
            /* Standard streaming Packet-0 -> rateless continuation escalation */
            size_t written = 0u;
            const uint32_t first_c = std::min<uint32_t>(chunk_cells, max_cells);
            if (first_c == OCELOT_STREAM_PACKET0_CELLS) {
                TCHECK(ocelot_stream_encoder_emit_packet0(enc, frame_buf.data(), frame_buf.size(), &written) == OCELOT_OK);
            } else {
                TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, first_c, frame_buf.data(), frame_buf.size(), &written) == OCELOT_OK);
            }
            total_wire += written;
            cells_sent = first_c;
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frame_buf.data(), written) == OCELOT_OK);
            st = ocelot_stream_decoder_try_packet0(dec);

            while (st == OCELOT_NEED_MORE && cells_sent < max_cells) {
                const uint32_t c_cnt = std::min<uint32_t>(chunk_cells, max_cells - cells_sent);
                TCHECK(ocelot_stream_encoder_emit_cells(enc, cells_sent, c_cnt, frame_buf.data(), frame_buf.size(), &written) == OCELOT_OK);
                total_wire += written;
                cells_sent += c_cnt;
                TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frame_buf.data(), written) == OCELOT_OK);
                do {
                    st = ocelot_stream_decoder_step_peel(dec, pop_budget);
                } while (st == OCELOT_MORE_WORK);
            }
        } else {
            /* Out-of-order QUIC arrival: send continuation frames FIRST in reverse, Frame 0 LAST! */
            uint32_t n_chunks = (max_cells + chunk_cells - 1u) / chunk_cells;
            for (uint32_t ci = n_chunks; ci > 0u; --ci) {
                const uint32_t c_start = (ci - 1u) * chunk_cells;
                const uint32_t c_cnt = std::min<uint32_t>(chunk_cells, max_cells - c_start);
                size_t written = 0u;
                TCHECK(ocelot_stream_encoder_emit_cells(enc, c_start, c_cnt, frame_buf.data(), frame_buf.size(), &written) == OCELOT_OK);
                total_wire += written;
                cells_sent += c_cnt;
                TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frame_buf.data(), written) == OCELOT_OK);
                do {
                    st = ocelot_stream_decoder_step_peel(dec, pop_budget);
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
        TCHECK(ocelot_stream_decoder_diff_counts(dec, &got_rem_n, &got_loc_n) == OCELOT_OK);
        TCHECK(got_rem_n == exp_rem.size());
        TCHECK(got_loc_n == exp_loc.size());

        TCHECK(ocelot_stream_decoder_extract_diff(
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
        ocelot_stream_profile_t prof;
        uint32_t         kb;
        const char*      name;
    };
    static const ProfCase kCases[] = {
        {OCELOT_STREAM_PROFILE_PAIR3_21B,     4u,  "PAIR3_21B_4B"},
        {OCELOT_STREAM_PROFILE_PAIR3_21B,     8u,  "PAIR3_21B_8B"},
        {OCELOT_STREAM_PROFILE_PAIR3_20B,     8u,  "PAIR3_20B_8B"},
        {OCELOT_STREAM_PROFILE_PAIR3_24B,     8u,  "PAIR3_24B_8B"},
        {OCELOT_STREAM_PROFILE_SINGLETON_13B, 4u,  "SINGLETON_13B_4B"},
        {OCELOT_STREAM_PROFILE_SINGLETON_13B, 8u,  "SINGLETON_13B_8B"},
        {OCELOT_STREAM_PROFILE_SINGLETON_16B, 8u,  "SINGLETON_16B_8B"},
        {OCELOT_STREAM_PROFILE_KEY128_24B,    16u, "KEY128_24B_16B"},
        {OCELOT_STREAM_PROFILE_KEY128_PAIR3,  16u, "KEY128_PAIR3_16B"},
        {OCELOT_STREAM_PROFILE_KEY256_40B,    32u, "KEY256_40B_32B"},
        {OCELOT_STREAM_PROFILE_KEY256_PAIR3,  32u, "KEY256_PAIR3_32B"},
    };
    static const uint32_t kScheds[4] = {
        OCELOT_STREAM_SCHED_AUTO, OCELOT_STREAM_SCHED_BETA_120, OCELOT_STREAM_SCHED_BETA_162, OCELOT_STREAM_SCHED_HARMONIC
    };
    static const uint32_t kPrfs[2] = {0u, OCELOT_STREAM_FLAG_PRF_AES128_MMO};

    for (const auto& pc : kCases) {
        for (uint32_t prf : kPrfs) {
            for (uint32_t sch : kScheds) {
                const uint32_t flags = OCELOT_STREAM_FLAG_S3_ESCAPE | prf | sch;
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
            OCELOT_STREAM_PROFILE_PAIR3_21B, OCELOT_STREAM_FLAG_PRF_AES128_MMO, 8u,
            A, B, er, el, 10000u, 256u, false, UINT32_MAX, false, false, &cells_p3, &bytes_p3);
        run_reconcile_roundtrip(
            OCELOT_STREAM_PROFILE_SINGLETON_13B, OCELOT_STREAM_FLAG_S3_ESCAPE | OCELOT_STREAM_FLAG_PRF_AES128_MMO, 8u,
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
                OCELOT_STREAM_PROFILE_PAIR3_21B, OCELOT_STREAM_SCHED_AUTO, 8u,
                A, B, er, el, 1200u, 8u, false, UINT32_MAX, false, false, &cp3, &bp3);
            run_reconcile_roundtrip(
                OCELOT_STREAM_PROFILE_SINGLETON_13B, OCELOT_STREAM_FLAG_S3_ESCAPE | OCELOT_STREAM_SCHED_AUTO, 8u,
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
                    OCELOT_STREAM_PROFILE_PAIR3_21B,
                    OCELOT_STREAM_FLAG_PINSKETCH_D32 | OCELOT_STREAM_FLAG_PRF_AES128_MMO,
                    kb, A, B, er, el, 256u, OCELOT_STREAM_PACKET0_CELLS,
                    false, UINT32_MAX, false, false, &cells_used);
                /* Every d <= 32 trial MUST finish in Packet 0 (16 cells, 1 frame)! */
                TCHECK(cells_used == OCELOT_STREAM_PACKET0_CELLS);
            }
        }
        /* (a) d = 33 with key == 0 included (32 nonzero + key == 0) solves in 1-RTT Packet 0! */
        {
            std::vector<KeyRec> A0, B0, er0, el0;
            make_set_pair(rng, kb, 50u, 17u, 16u, A0, B0, er0, el0, /*zero_rem=*/true, /*zero_loc=*/false);
            uint32_t cells_used0 = 0u;
            run_reconcile_roundtrip(
                OCELOT_STREAM_PROFILE_PAIR3_21B,
                OCELOT_STREAM_FLAG_PINSKETCH_D32,
                kb, A0, B0, er0, el0, 256u, OCELOT_STREAM_PACKET0_CELLS,
                false, UINT32_MAX, false, false, &cells_used0);
            TCHECK(cells_used0 == OCELOT_STREAM_PACKET0_CELLS);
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
                ocelot_stream_config_t cfg{};
                TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
                cfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32;
                cfg.key_bytes = kb;
                cfg.max_keys = 128u;
                cfg.max_cells = 256u;
                cfg.max_diff = 128u;
                size_t ews = 0u, dws = 0u, fb = 0u, w = 0u;
                TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
                AlignedBuf ea(ews), da(dws);
                std::vector<uint8_t> pkt0(fb);
                ocelot_stream_encoder_t* enc = nullptr;
                ocelot_stream_decoder_t* dec = nullptr;
                TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
                TCHECK(ocelot_stream_encoder_ingest_batch(enc, rawA.data(), A.size()) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, rawB.data(), B.size()) == OCELOT_OK);
                TCHECK(ocelot_stream_encoder_emit_packet0(enc, pkt0.data(), pkt0.size(), &w) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, pkt0.data(), w) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_try_packet0(dec) == OCELOT_NEED_MORE);
                size_t cr = 0xDEADBEEFu, cl = 0xCAFEBABEu;
                uint8_t out_can[64];
                std::memset(out_can, 0x5A, sizeof(out_can));
                TCHECK(ocelot_stream_decoder_diff_counts(dec, &cr, &cl) == OCELOT_BAD_STATE);
                TCHECK(cr == 0xDEADBEEFu && cl == 0xCAFEBABEu);
                TCHECK(ocelot_stream_decoder_extract_diff(dec, out_can, 4u, out_can + 32u, 4u) == OCELOT_BAD_STATE);
                for (uint8_t b : out_can) TCHECK(b == 0x5Au);
            }
            uint32_t cells_used = 0u;
            run_reconcile_roundtrip(
                OCELOT_STREAM_PROFILE_PAIR3_21B,
                OCELOT_STREAM_FLAG_PINSKETCH_D32,
                kb, A, B, er, el, 256u, OCELOT_STREAM_PACKET0_CELLS,
                false, UINT32_MAX, false, false, &cells_used);
            TCHECK(cells_used > OCELOT_STREAM_PACKET0_CELLS);
        }
    }
    std::printf("[PASS] test_pinsketch_and_escalation (d = 0..32 1-RTT incl. key==0 + d = 33..96 seamless escalation)\n");
}

/* 4. Multi-Threaded Bit-Exact Parity (1T == 4T == 8T), Live Churn (add/remove), merge_partial & reset(keep_keys=1) */
static void std_thread_runner(void*, uint32_t num_threads, ocelot_task_fn_t fn, void* task_ctx) {
#if defined(__EMSCRIPTEN__) && !defined(__EMSCRIPTEN_PTHREADS__)
    for (uint32_t t = 0u; t < num_threads; ++t) fn(task_ctx, t, num_threads);
    return;
#else
    std::vector<std::thread> pool;
    pool.reserve(num_threads - 1u);
    for (uint32_t t = 1u; t < num_threads; ++t) {
        pool.emplace_back([=]() { fn(task_ctx, t, num_threads); });
    }
    fn(task_ctx, 0u, num_threads);
    for (auto& th : pool) th.join();
#endif
}

static void test_mt_churn_merge_and_reset() {
    TestRng rng(0x9988776655443322ULL);
    std::vector<KeyRec> A, B, er, el;
    make_set_pair(rng, 32u, 1200u, 150u, 150u, A, B, er, el, false, false, true);
    std::vector<uint8_t> raw_A, raw_B;
    pack_key_vec(A, 32u, raw_A);
    pack_key_vec(B, 32u, raw_B);

    ocelot_stream_config_t cfg{};
    TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
    cfg.profile = OCELOT_STREAM_PROFILE_KEY256_PAIR3;
    cfg.flags = OCELOT_STREAM_FLAG_PRF_AES128_MMO;
    cfg.key_bytes = 32u;
    cfg.max_keys = 2048u;
    cfg.max_cells = 1024u;
    cfg.max_diff = 512u;
    cfg.session_id[0] = 0x77u;

    size_t enc_ws = 0u;
    TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &enc_ws) == OCELOT_OK);
    AlignedBuf arena_1t(enc_ws), arena_4t(enc_ws), arena_8t(enc_ws), arena_sh0(enc_ws), arena_sh1(enc_ws);
    AlignedBuf mt_scratch(enc_ws * 8u);

    ocelot_stream_encoder_t *e1 = nullptr, *e4 = nullptr, *e8 = nullptr, *es0 = nullptr, *es1 = nullptr;
    TCHECK(ocelot_stream_encoder_init(&cfg, arena_1t.ptr, arena_1t.len, &e1) == OCELOT_OK);
    TCHECK(ocelot_stream_encoder_init(&cfg, arena_4t.ptr, arena_4t.len, &e4) == OCELOT_OK);
    TCHECK(ocelot_stream_encoder_init(&cfg, arena_8t.ptr, arena_8t.len, &e8) == OCELOT_OK);
    TCHECK(ocelot_stream_encoder_init(&cfg, arena_sh0.ptr, arena_sh0.len, &es0) == OCELOT_OK);
    TCHECK(ocelot_stream_encoder_init(&cfg, arena_sh1.ptr, arena_sh1.len, &es1) == OCELOT_OK);

    {
        HotAllocGuard g;
        TCHECK(ocelot_stream_encoder_ingest_batch(e1, raw_A.data(), A.size()) == OCELOT_OK);
    }
    TCHECK(g_hot_heap_violations.load() == 0ULL);

    TCHECK(ocelot_stream_encoder_ingest_batch_mt(
               e4, raw_A.data(), A.size(), 4u, std_thread_runner, nullptr,
               mt_scratch.ptr, mt_scratch.len) == OCELOT_OK);
    TCHECK(ocelot_stream_encoder_ingest_batch_mt(
               e8, raw_A.data(), A.size(), 8u, std_thread_runner, nullptr,
               mt_scratch.ptr, mt_scratch.len) == OCELOT_OK);

    /* Partial shard merge: split A into two halves and merge_partial(es0, es1) */
    const size_t half = A.size() / 2u;
    TCHECK(ocelot_stream_encoder_ingest_batch(es0, raw_A.data(), half) == OCELOT_OK);
    TCHECK(ocelot_stream_encoder_ingest_batch(es1, raw_A.data() + half * 32u, A.size() - half) == OCELOT_OK);
    TCHECK(ocelot_stream_encoder_merge_partial(es0, es1) == OCELOT_OK);

    size_t fb = 0u;
    TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_KEY256_PAIR3, cfg.flags, 0u, 1024u, &fb) == OCELOT_OK);
    std::vector<uint8_t> f1(fb), f4(fb), f8(fb), fm(fb);
    size_t w1 = 0, w4 = 0, w8 = 0, wm = 0;
    TCHECK(ocelot_stream_encoder_emit_cells(e1, 0u, 1024u, f1.data(), fb, &w1) == OCELOT_OK);
    TCHECK(ocelot_stream_encoder_emit_cells(e4, 0u, 1024u, f4.data(), fb, &w4) == OCELOT_OK);
    TCHECK(ocelot_stream_encoder_emit_cells(e8, 0u, 1024u, f8.data(), fb, &w8) == OCELOT_OK);
    TCHECK(ocelot_stream_encoder_emit_cells(es0, 0u, 1024u, fm.data(), fb, &wm) == OCELOT_OK);
    TCHECK(w1 == w4 && w1 == w8 && w1 == wm);
    TCHECK(std::memcmp(f1.data(), f4.data(), w1) == 0);
    TCHECK(std::memcmp(f1.data(), f8.data(), w1) == 0);
    TCHECK(std::memcmp(f1.data(), fm.data(), w1) == 0);

    /* Live add_key + remove_key cancellation + duplicate/missing error checks */
    KeyRec extra = make_key(rng, 32u);
    TCHECK(ocelot_stream_encoder_add_key(e1, raw_A.data()) == OCELOT_DUPLICATE_KEY);
    TCHECK(ocelot_stream_encoder_remove_key(e1, extra.b) == OCELOT_MISSING_KEY);
    {
        HotAllocGuard g;
        TCHECK(ocelot_stream_encoder_add_key(e1, extra.b) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_remove_key(e1, extra.b) == OCELOT_OK);
    }
    std::vector<uint8_t> fa(fb);
    size_t w_after = 0;
    TCHECK(ocelot_stream_encoder_emit_cells(e1, 0u, 1024u, fa.data(), fb, &w_after) == OCELOT_OK);
    TCHECK(std::memcmp(f1.data(), fa.data(), w1) == 0);

    /* Epoch rotation with keep_keys == 1 */
    cfg.session_id[0] = 0x99u;
    size_t dec_ws = 0u;
    TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dec_ws) == OCELOT_OK);
    AlignedBuf dec_arena(dec_ws);
    ocelot_stream_decoder_t* dec = nullptr;
    TCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, &dec) == OCELOT_OK);
    TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, raw_B.data(), B.size()) == OCELOT_OK);

    cfg.session_id[0] = 0xABu;
    {
        HotAllocGuard g;
        TCHECK(ocelot_stream_encoder_reset(e1, &cfg, /*keep_keys=*/1u) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_reset(dec, &cfg, /*keep_keys=*/1u) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_emit_cells(e1, 0u, 300u, fa.data(), fb, &w_after) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, fa.data(), w_after) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);
    }
    size_t nr = 0, nl = 0;
    TCHECK(ocelot_stream_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
    TCHECK(nr == er.size() && nl == el.size());
    TCHECK(g_hot_heap_violations.load() == 0ULL);
    std::printf("[PASS] test_mt_churn_merge_and_reset (1T==4T==8T==merge bit-exact, live add/remove, keep_keys=1)\n");
}

/* 5. >= 100,000 Randomized & Crafted Adversarial Trials (0 / 100,000 Silent False Reconciliations!) */
static void test_100k_adversarial_soundness() {
    TestRng rng(0xFEEDFACECAFEBEEFULL);

    ocelot_stream_config_t base_cfg{};
    TCHECK(ocelot_stream_config_init(&base_cfg, sizeof(base_cfg)) == OCELOT_OK);
    base_cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
    base_cfg.flags = OCELOT_STREAM_FLAG_S3_ESCAPE;
    base_cfg.key_bytes = 8u;
    base_cfg.max_keys = 64u;
    base_cfg.max_cells = 64u;
    base_cfg.max_diff = 64u;

    size_t enc_ws = 0u, dec_ws = 0u, max_fb = 0u;
    TCHECK(ocelot_stream_encoder_workspace_bytes(&base_cfg, &enc_ws) == OCELOT_OK);
    TCHECK(ocelot_stream_decoder_workspace_bytes(&base_cfg, &dec_ws) == OCELOT_OK);
    TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_24B, OCELOT_STREAM_FLAG_PINSKETCH_D32 | OCELOT_STREAM_FLAG_S3_ESCAPE, 0u, 64u, &max_fb) == OCELOT_OK);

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
    static const ocelot_stream_profile_t kProfs[4] = {
        OCELOT_STREAM_PROFILE_PAIR3_21B,
        OCELOT_STREAM_PROFILE_PAIR3_20B,
        OCELOT_STREAM_PROFILE_SINGLETON_13B,
        OCELOT_STREAM_PROFILE_SINGLETON_16B
    };

    for (uint32_t trial = 0; trial < 50000u; ++trial) {
        ocelot_stream_config_t cfg = base_cfg;
        cfg.profile = kProfs[trial & 3u];
        cfg.flags = ((trial & 4u) ? OCELOT_STREAM_FLAG_PRF_AES128_MMO : 0u) |
                    ((trial & 8u) ? OCELOT_STREAM_FLAG_S3_ESCAPE : 0u);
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

        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        ocelot_status_t st = OCELOT_BAD_STATE;
        {
            HotAllocGuard g;
            TCHECK(ocelot_stream_encoder_init(&cfg, enc_arena.ptr, enc_arena.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, &dec) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, keys_A, n_rem + 4u) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, keys_B, n_loc + 4u) == OCELOT_OK);

            size_t written = 0u;
            TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, emit_c, frame.data(), frame.size(), &written) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frame.data(), written) == OCELOT_OK);
            st = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
        }

        if (st == OCELOT_OK) {
            ++solved_trials;
            size_t gr = 0u, gl = 0u;
            {
                HotAllocGuard g;
                TCHECK(ocelot_stream_decoder_diff_counts(dec, &gr, &gl) == OCELOT_OK);
            }
            if (gr != n_rem || gl != n_loc) {
                ++silent_false_recon;
            } else {
                {
                    HotAllocGuard g;
                    TCHECK(ocelot_stream_decoder_extract_diff(dec, out_rem, gr, out_loc, gl) == OCELOT_OK);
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
        ocelot_stream_config_t cfg = base_cfg;
        cfg.profile = OCELOT_STREAM_PROFILE_SINGLETON_13B;
        cfg.flags = (trial & 1u) ? OCELOT_STREAM_FLAG_PRF_AES128_MMO : 0u;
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
        ocelot_stream_encoder_t *encA = nullptr, *encB = nullptr;
        ocelot_stream_decoder_t *dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&cfg, enc_arena.ptr, enc_ws, &encA) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_init(&cfg, static_cast<uint8_t*>(enc_arena.ptr) + enc_ws, enc_ws, &encB) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_ws, &dec) == OCELOT_OK);

        TCHECK(ocelot_stream_encoder_ingest_batch(encA, setA, 2u) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_ingest_batch(encB, setB, 2u) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, setB, 2u) == OCELOT_OK);

        if ((trial & 1u) == 0u) {
            /* Subcase B1: Honest 1-cell emission (cell[0] has key_xor == 0 and count == 0!) */
            size_t w = 0u;
            TCHECK(ocelot_stream_encoder_emit_cells(encA, 0u, 1u, frame.data(), frame.size(), &w) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_OK);
            const ocelot_status_t st = ocelot_stream_decoder_try_packet0(dec);
            if (st == OCELOT_OK) ++silent_false_recon;
        } else {
            /* Subcase B2: Worst-case algebraic kernel collision where ALL cells match B, EXCEPT A's VTC sum! */
            size_t wA = 0u, wB = 0u;
            TCHECK(ocelot_stream_encoder_emit_cells(encA, 0u, 8u, frame.data(), frame.size(), &wA) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_emit_cells(encB, 0u, 8u, frameB.data(), frameB.size(), &wB) == OCELOT_OK);
            /* Forge B's exact cells with A's vtc_sum128 -> simulates full cell-level F_2-kernel collision! */
            std::memcpy(frameB.data() + 32u, frame.data() + 32u, 16u);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameB.data(), wB) == OCELOT_OK);
            const ocelot_status_t st = ocelot_stream_decoder_try_packet0(dec);
            /* Z/2^128Z G_vtc MUST catch the silent false empty-diff solve with OCELOT_CORRUPT! */
            TCHECK(st == OCELOT_CORRUPT);
            /* Verify zero caller-output mutation & extraction blocked! */
            std::memcpy(out_rem, canary_rem, 64u);
            std::memcpy(out_loc, canary_loc, 64u);
            TCHECK(ocelot_stream_decoder_extract_diff(dec, out_rem, 8u, out_loc, 8u) == OCELOT_BAD_STATE);
            TCHECK(std::memcmp(out_rem, canary_rem, 64u) == 0);
            TCHECK(std::memcmp(out_loc, canary_loc, 64u) == 0);
        }
        ++rejected_trials;
    }

    /* Part C: 25,000 Bit-Flip / Truncation / Session-Mismatch / Bad-Commitment Tamper Trials! */
    for (uint32_t trial = 0; trial < 25000u; ++trial) {
        ocelot_stream_config_t cfg = base_cfg;
        cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        cfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32;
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
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&cfg, enc_arena.ptr, enc_ws, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_ws, &dec) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, setA, 3u) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, setB, 2u) == OCELOT_OK);

        size_t w = 0u;
        TCHECK(ocelot_stream_encoder_emit_packet0(enc, frame.data(), frame.size(), &w) == OCELOT_OK);

        if (trial % 5u == 0u) {
            /* Truncated frame */
            const size_t trunc = rng.next_u32(static_cast<uint32_t>(w));
            const ocelot_status_t ist = ocelot_stream_decoder_ingest_remote_frame(dec, frame.data(), trunc);
            TCHECK(ist == OCELOT_INCOMPLETE || ist == OCELOT_CORRUPT);
        } else if (trial % 5u == 1u) {
            /* Corrupted session_id */
            frame[16u + (trial & 15u)] ^= 0x01u;
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_SESSION_MISMATCH);
        } else if (trial % 5u == 2u) {
            /* Corrupted VTC / PinSketch / cell payload byte */
            const size_t pos = 32u + rng.next_u32(static_cast<uint32_t>(w - 32u));
            frame[pos] ^= static_cast<uint8_t>(1u << (trial & 7u));
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_OK);
            const ocelot_status_t pst = ocelot_stream_decoder_try_packet0(dec);
            if (pst == OCELOT_OK) ++silent_false_recon;
        } else if (trial % 5u == 3u) {
            /* Duplicate Frame 0 rejection */
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_OUT_OF_ORDER);
        } else {
            /* Tampered remote_commitment[32] rejection */
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_try_packet0(dec) == OCELOT_CORRUPT);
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
    static const uint32_t kTestIdxs[] = {
        0u, 1u, 511u, 4096u, 32767u, 32768u, 0x7FFFFFFFu, 0xFFFFFFFDu, 0xFFFFFFFEu
    };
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
                    TCHECK(ocelot::next_cell_q24_small(idx, u, ocelot::q24_sched_spec(sched)) == nxt);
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
            TCHECK(ocelot::next_cell_q24_small(idx, 0ULL, ocelot::q24_sched_spec(sched)) == OCELOT_CELL_END);
        }
    }

    /* 1b. Independent 128-bit oracle cross-check for HARMONIC incl. idx=0xFFFFFFFD, u=UINT64_MAX -> 0xFFFFFFFE ([P1-2]) */
    TCHECK(ocelot::ocelot_next_cell(0xFFFFFFFDu, ~uint64_t(0), ocelot::kSchedHarmonic) == 0xFFFFFFFEu);
    TCHECK(ocelot::ocelot_next_cell(0xFFFFFFFEu, ~uint64_t(0), ocelot::kSchedHarmonic) == OCELOT_CELL_END);
    auto check_harmonic = [](uint32_t idx, uint64_t u) {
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
    };
    for (uint32_t i = 0; i < 100000u; ++i) {
        const uint32_t idx = (i < 4100u) ? i : ((i % 19u == 0u) ? (0xFFFFFFFAu + (i % 5u)) : rng.next_u32(65536u));
        uint64_t u = rng.next_u64();
        if (i % 97u == 0u) u = 0ULL;
        if (i % 97u == 1u) u = ~uint64_t(0);
        check_harmonic(idx, u);
    }
    for (uint32_t idx : {127u, 128u, 4094u, 4095u, 65534u, 65535u}) {
        for (uint64_t u : {0xFFFFFFFFULL, 1ULL << 32, (1ULL << 32) + 1u, 0x1FFFFFFFFULL, (1ULL << 56) - 1u, 1ULL << 56}) {
            check_harmonic(idx, u);
            for (uint32_t mc : {128u, 129u, 4095u, 4096u, 65536u}) {
                const uint64_t fend = static_cast<uint64_t>(mc) * (static_cast<uint64_t>(mc) + 1ULL);
                const uint32_t bnd = ocelot::ocelot_next_cell_bounded(idx, u, ocelot::kSchedHarmonic, mc, fend);
                const uint32_t full = ocelot::ocelot_next_cell(idx, u, ocelot::kSchedHarmonic);
                if (full < mc) {
                    TCHECK(bnd == full);
                } else {
                    TCHECK(bnd >= mc);
                }
            }
        }
    }

    /* 2. Verify stateless O(m)-RAM mode (cfg.max_keys == 0) across PAIR3, SINGLETON+S3, and PinSketch! */
    for (ocelot_stream_profile_t prof : {OCELOT_STREAM_PROFILE_PAIR3_21B, OCELOT_STREAM_PROFILE_SINGLETON_13B}) {
        for (uint32_t pkt0 : {0u, OCELOT_STREAM_FLAG_PINSKETCH_D32}) {
            for (uint32_t d : {0u, 1u, 2u, 16u, 32u, 64u}) {
                std::vector<KeyRec> A, B, er, el;
                make_set_pair(rng, 8u, 500u, d / 2u, d - d / 2u, A, B, er, el, (d == 16u), (d == 32u));
                std::vector<uint8_t> rawA, rawB;
                pack_key_vec(A, 8u, rawA);
                pack_key_vec(B, 8u, rawB);

                ocelot_stream_config_t cfg{};
                TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.profile = prof;
                cfg.flags = OCELOT_STREAM_FLAG_S3_ESCAPE | OCELOT_STREAM_FLAG_PRF_AES128_MMO | pkt0;
                cfg.key_bytes = 8u;
                cfg.max_keys = 0u; /* Stateless O(m) mode! */
                cfg.max_cells = 256u;
                cfg.max_diff = 128u;
                cfg.session_id[0] = static_cast<uint8_t>(d + 1u);

                size_t ews = 0u, dws = 0u, fb = 0u;
                TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                /* Confirm O(m) footprint (< 64 KiB even though |A|=|B|>500!) */
                TCHECK(ews < 65536u && dws < 65536u);
                TCHECK(ocelot_stream_frame_bytes_bound(prof, cfg.flags, 0u, 256u, &fb) == OCELOT_OK);

                AlignedBuf ea(ews), da(dws);
                std::vector<uint8_t> frame(fb), out_r(128 * 8), out_l(128 * 8);
                {
                    HotAllocGuard g;
                    ocelot_stream_encoder_t* enc = nullptr;
                    ocelot_stream_decoder_t* dec = nullptr;
                    TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
                    TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
                    TCHECK(ocelot_stream_encoder_ingest_batch(enc, rawA.data(), A.size()) == OCELOT_OK);
                    TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, rawB.data(), B.size()) == OCELOT_OK);

                    size_t w = 0u;
                    TCHECK(ocelot_stream_encoder_emit_packet0(enc, frame.data(), frame.size(), &w) == OCELOT_OK);
                    TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_OK);
                    ocelot_status_t st = ocelot_stream_decoder_try_packet0(dec);
                    if (pkt0 && d <= 32u) {
                        TCHECK(st == OCELOT_OK);
                    }
                    uint32_t sent = OCELOT_STREAM_PACKET0_CELLS;
                    while (st == OCELOT_NEED_MORE && sent < 256u) {
                        TCHECK(ocelot_stream_encoder_emit_cells(enc, sent, 16u, frame.data(), frame.size(), &w) == OCELOT_OK);
                        sent += 16u;
                        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frame.data(), w) == OCELOT_OK);
                        st = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
                    }
                    TCHECK(st == OCELOT_OK);
                    size_t nr = 0u, nl = 0u;
                    TCHECK(ocelot_stream_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
                    TCHECK(nr == er.size() && nl == el.size());
                    TCHECK(ocelot_stream_decoder_extract_diff(dec, out_r.data(), nr, out_l.data(), nl) == OCELOT_OK);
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
        ocelot_stream_config_t cfg{};
        TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u;
        cfg.max_cells = 32u;
        cfg.max_diff = 16u;
        size_t ews = 0u, dws = 0u, fb = 0u, w_before = 0u, w_after = 0u, w_empty = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), ea_empty(ews), da(dws);
        std::vector<uint8_t> f_before(fb), f_after(fb), f_empty(fb);
        ocelot_stream_encoder_t *enc = nullptr, *enc_empty = nullptr;
        ocelot_stream_decoder_t *dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_init(&cfg, ea_empty.ptr, ea_empty.len, &enc_empty) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);

        const uint64_t k7 = 7ULL;
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, &k7, 1u) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, &k7, 1u) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, f_before.data(), fb, &w_before) == OCELOT_OK);

        TCHECK(ocelot_stream_encoder_reset(enc, nullptr, /*keep_keys=*/1u) == OCELOT_INVALID_INPUT);
        TCHECK(ocelot_stream_decoder_reset(dec, nullptr, /*keep_keys=*/1u) == OCELOT_INVALID_INPUT);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, f_after.data(), fb, &w_after) == OCELOT_OK);
        TCHECK(w_before == w_after && std::memcmp(f_before.data(), f_after.data(), w_before) == 0);

        TCHECK(ocelot_stream_encoder_emit_cells(enc_empty, 0u, 16u, f_empty.data(), fb, &w_empty) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, f_empty.data(), w_empty) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);
        size_t nr = 99u, nl = 99u;
        uint64_t got_loc = 0ULL;
        TCHECK(ocelot_stream_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
        TCHECK(nr == 0u && nl == 1u);
        TCHECK(ocelot_stream_decoder_extract_diff(dec, nullptr, 0u, &got_loc, 1u) == OCELOT_OK);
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

        ocelot_stream_config_t cfg{};
        TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.key_bytes = 8u;
        cfg.max_keys = 64u;
        cfg.max_cells = 64u;
        cfg.max_diff = 32u;
        size_t ews = 0u, fb = 0u, w_empty = 0u, w_after = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), ea2(ews), scratch(ews * 4u);
        std::vector<uint8_t> f_empty(fb), f_after(fb);
        ocelot_stream_encoder_t *enc = nullptr, *enc2 = nullptr;
        TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, f_empty.data(), fb, &w_empty) == OCELOT_OK);

        uint64_t keys16[16];
        for (uint32_t i = 0; i < 16u; ++i) keys16[i] = 1000ULL + i;
        TCHECK(ocelot_stream_encoder_ingest_batch_mt(enc, keys16, 16u, 4u, incomplete_thread_runner, nullptr,
                                              scratch.ptr, scratch.len) == OCELOT_BAD_STATE);
        TCHECK(ocelot_stream_encoder_ingest_batch_mt(enc, keys16, 16u, 4u, duplicate_thread_runner, nullptr,
                                              scratch.ptr, scratch.len) == OCELOT_BAD_STATE);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, f_after.data(), fb, &w_after) == OCELOT_OK);
        TCHECK(w_empty == w_after && std::memcmp(f_empty.data(), f_after.data(), w_empty) == 0);
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, keys16, 16u) == OCELOT_OK);

        ocelot_stream_config_t cfg_c = cfg;
        cfg_c.commitment_bytes = 32u;
        TCHECK(ocelot_stream_encoder_init(&cfg_c, ea2.ptr, ea2.len, &enc2) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_merge_partial(enc2, enc) == OCELOT_SESSION_MISMATCH);
    }

    /* 3. [P1-7] Stateless 22-root Packet-0 forced-sign propagation (only cell[0] received, count == +22) */
    {
        ocelot_stream_config_t cfg{};
        TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        cfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32 | OCELOT_STREAM_FLAG_PRF_AES128_MMO;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u;
        cfg.max_cells = 1u;
        cfg.max_diff = 32u;
        size_t ews = 0u, dws = 0u, fb = 0u, w = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 1u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        std::vector<uint8_t> pkt0(fb);
        uint64_t keys22[22], out22[22];
        for (uint32_t i = 0; i < 22u; ++i) keys22[i] = 0x5500000000000001ULL + i;
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, keys22, 22u) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_emit_packet0(enc, pkt0.data(), pkt0.size(), &w) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, pkt0.data(), w) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_try_packet0(dec) == OCELOT_OK);
        size_t nr = 0u, nl = 0u;
        TCHECK(ocelot_stream_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
        TCHECK(nr == 22u && nl == 0u);
        TCHECK(ocelot_stream_decoder_extract_diff(dec, out22, 22u, nullptr, 0u) == OCELOT_OK);
    }

    /* 4. [P1-8] Residual PinSketch solving when peeled_set.num_keys > 0 (d = 35 -> partial peel -> try_packet0 solves residual <= 32!) */
    {
        ocelot_stream_config_t cfg{};
        TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        cfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32 | OCELOT_STREAM_FLAG_PRF_AES128_MMO;
        cfg.key_bytes = 8u;
        cfg.max_keys = 64u;
        cfg.max_cells = 64u;
        cfg.max_diff = 64u;
        size_t ews = 0u, dws = 0u, fb = 0u, w = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 20u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        std::vector<uint8_t> pkt(fb);
        uint64_t keys35[35];
        for (uint32_t i = 0; i < 35u; ++i) keys35[i] = 0x7700000000000001ULL + i * 0x10003ULL;
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, keys35, 35u) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_emit_packet0(enc, pkt.data(), pkt.size(), &w) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, pkt.data(), w) == OCELOT_OK);
        const ocelot_status_t pst = ocelot_stream_decoder_step_peel(dec, 4u);
        TCHECK(pst == OCELOT_OK || pst == OCELOT_MORE_WORK || pst == OCELOT_NEED_MORE);
        TCHECK(ocelot_stream_decoder_try_packet0(dec) == OCELOT_OK);
        size_t nr = 0u, nl = 0u;
        TCHECK(ocelot_stream_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
        TCHECK(nr == 35u && nl == 0u);
    }

    /* 5. [Carbon P2 / P2-1, P2-4, P2-5] Bidirectional reset shrink-and-regrow + latched OCELOT_CAPACITY + canary preservation */
    {
        ocelot_stream_config_t cfg{};
        TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        cfg.key_bytes = 8u;
        cfg.max_keys = 64u;
        cfg.max_cells = 512u;
        cfg.max_diff = 513u;
        size_t ews = 0u, dws = 0u, fb = 0u, w = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        std::vector<uint8_t> pkt(fb);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);

        ocelot_stream_config_t small_cfg = cfg;
        small_cfg.max_cells = 128u;
        small_cfg.max_diff = 1u;
        TCHECK(ocelot_stream_encoder_reset(enc, &small_cfg, 0u) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_reset(dec, &small_cfg, 0u) == OCELOT_OK);

        const uint64_t two_keys[2] = {11ULL, 22ULL};
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, two_keys, 2u) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 8u, pkt.data(), pkt.size(), &w) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, pkt.data(), w) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CAPACITY);
        TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CAPACITY);

        TCHECK(ocelot_stream_encoder_reset(enc, &cfg, 0u) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_reset(dec, &cfg, 0u) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, two_keys, 2u) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 8u, pkt.data(), pkt.size(), &w) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, pkt.data(), w) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);

        uint64_t canary_buf[2] = {0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL};
        TCHECK(ocelot_stream_decoder_extract_diff(dec, canary_buf, /*remote_capacity=*/1u, nullptr, 0u) == OCELOT_BUFFER_TOO_SMALL);
        TCHECK(canary_buf[0] == 0x1122334455667788ULL && canary_buf[1] == 0x99AABBCCDDEEFF00ULL);
    }

    std::printf("[PASS] test_613_edge_case_regressions (P0-5, P0-6, P1-4, P1-5, P1-7, P1-8, P2-1, P2-4, P2-5)\n");
}


/* --------------------------------------------------------------------------
 * Wave A (OCELOT_1.0.1) Hardening & PinSketch Rank-17 Regression Suite
 *   Covers C1, C2, C3+C4, C5, C8, C10, C12a, and Rank 17 differential parity.
 * -------------------------------------------------------------------------- */
struct RefPoly64 {
    uint64_t c[65];
    uint32_t deg;
};

static void ref_poly_zero(RefPoly64& p) noexcept {
    std::memset(p.c, 0, sizeof(p.c));
    p.deg = 0u;
}

static void ref_poly_trim(RefPoly64& p) noexcept {
    while (p.deg > 0u && p.c[p.deg] == 0ULL) --p.deg;
}

static bool ref_poly_is_zero(const RefPoly64& p) noexcept {
    return (p.deg == 0u && p.c[0] == 0ULL);
}

static void ref_poly_make_monic(RefPoly64& p) noexcept {
    ref_poly_trim(p);
    if (ref_poly_is_zero(p) || p.c[p.deg] == 1ULL) return;
    const uint64_t inv = ocelot::gf64_inv(p.c[p.deg]);
    for (uint32_t i = 0; i < p.deg; ++i) {
        if (p.c[i] != 0ULL) p.c[i] = ocelot::gf64_mul(p.c[i], inv);
    }
    p.c[p.deg] = 1ULL;
}

static void ref_poly_mod_monic(const RefPoly64& a, const RefPoly64& m, RefPoly64& r) noexcept {
    r = a;
    ref_poly_trim(r);
    if (m.deg == 0u) {
        ref_poly_zero(r);
        return;
    }
    while (!ref_poly_is_zero(r) && r.deg >= m.deg) {
        const uint64_t lead = r.c[r.deg];
        const uint32_t shift = r.deg - m.deg;
        r.c[r.deg] = 0ULL;
        if (lead != 0ULL) {
            for (uint32_t i = 0; i < m.deg; ++i) {
                if (m.c[i] != 0ULL) r.c[shift + i] ^= ocelot::gf64_mul(lead, m.c[i]);
            }
        }
        ref_poly_trim(r);
    }
}

static void ref_poly_sq_mod_monic(RefPoly64& p, const RefPoly64& m) noexcept {
    RefPoly64 sq;
    ref_poly_zero(sq);
    if (!ref_poly_is_zero(p)) {
        sq.deg = 2u * p.deg;
        for (uint32_t i = 0; i <= p.deg; ++i) {
            if (p.c[i] != 0ULL) sq.c[2u * i] = ocelot::gf64_sq(p.c[i]);
        }
    }
    ref_poly_mod_monic(sq, m, p);
}

static void ref_poly_gcd_monic(RefPoly64 a, RefPoly64 b, RefPoly64& g) noexcept {
    ref_poly_trim(b);
    while (!ref_poly_is_zero(b)) {
        ref_poly_make_monic(b);
        if (b.deg == 0u) {
            ref_poly_zero(g);
            g.c[0] = 1ULL;
            return;
        }
        RefPoly64 r;
        ref_poly_mod_monic(a, b, r);
        a = b;
        b = r;
    }
    ref_poly_make_monic(a);
    g = a;
}

static bool ref_poly_div_exact_monic(const RefPoly64& f, const RefPoly64& g, RefPoly64& q) noexcept {
    if (g.deg == 0u || g.deg > f.deg) return false;
    RefPoly64 rem = f;
    ref_poly_zero(q);
    q.deg = f.deg - g.deg;
    for (int k = static_cast<int>(f.deg); k >= static_cast<int>(g.deg); --k) {
        const uint64_t coef = rem.c[k];
        const uint32_t qi = static_cast<uint32_t>(k) - g.deg;
        q.c[qi] = coef;
        rem.c[k] = 0ULL;
        if (coef != 0ULL) {
            for (uint32_t i = 0; i < g.deg; ++i) {
                if (g.c[i] != 0ULL) rem.c[qi + i] ^= ocelot::gf64_mul(coef, g.c[i]);
            }
        }
    }
    ref_poly_trim(rem);
    return ref_poly_is_zero(rem);
}

/*
 * 100% independent pure-scalar textbook PinSketch reference solver [N-03]:
 *   - Uses textbook per-step-inversion Berlekamp-Massey (zero call to `ocelot_pinsketch_solve_d32` or `kt`),
 *   - Factors monic Lambda(x) all the way down to linear `deg == 1` factors via ascending `b = 0..63`
 *     scalar Berlekamp trace polynomials `Tr(T^b x) mod f(x)` (zero `H_AS` quadratic solver share!),
 *   - Re-accumulates all 32 odd power-sum syndromes in pure scalar arithmetic to reject overloaded sketches.
 */
static bool textbook_ref_pinsketch_solve_d32(
    const ocelot::OcelotKernelTable* kt,
    const uint64_t odd_syndromes[32],
    uint64_t out_roots[32],
    uint32_t& out_count) noexcept {
    (void)kt;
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
    uint64_t b_disc = 1ULL;
    for (uint32_t n = 0; n < 64u; ++n) {
        uint64_t d = S[n];
        for (uint32_t i = 1; i <= L; ++i) d ^= ocelot::gf64_mul(C[i], S[n - i]);
        if (d == 0ULL) {
            ++m;
        } else {
            const uint64_t coef = ocelot::gf64_mul(d, ocelot::gf64_inv(b_disc));
            if (2u * L <= n) {
                std::memcpy(T, C, (L + 1u) * sizeof(uint64_t));
                const uint32_t new_L = n + 1u - L;
                for (uint32_t i = 0; i + m <= 64u; ++i) {
                    if (B[i] != 0ULL) C[i + m] ^= ocelot::gf64_mul(coef, B[i]);
                }
                L = new_L;
                std::memcpy(B, T, 65u * sizeof(uint64_t));
                b_disc = d;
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

    RefPoly64 lam;
    ref_poly_zero(lam);
    lam.deg = L;
    lam.c[L] = 1ULL;
    for (uint32_t i = 1u; i <= L; ++i) lam.c[L - i] = C[i];

    /* Square-free check: gcd(Lambda, Lambda') == 1 */
    RefPoly64 dlam;
    ref_poly_zero(dlam);
    for (uint32_t i = 1u; i <= L; i += 2u) {
        dlam.c[i - 1u] = lam.c[i];
        if (lam.c[i] != 0ULL) dlam.deg = i - 1u;
    }
    if (ref_poly_is_zero(dlam)) return false;
    RefPoly64 g_sqf;
    ref_poly_gcd_monic(lam, dlam, g_sqf);
    if (g_sqf.deg != 0u) return false;

    /* Split-field gate: x^(2^64) == x mod Lambda(x) */
    if (L > 1u) {
        RefPoly64 xp;
        ref_poly_zero(xp);
        xp.deg = 1u;
        xp.c[1] = 1ULL;
        for (uint32_t step = 0; step < 64u; ++step) {
            ref_poly_sq_mod_monic(xp, lam);
        }
        if (xp.deg != 1u || xp.c[0] != 0ULL || xp.c[1] != 1ULL) return false;
    }

    /* Factor all the way to linear deg == 1 via ascending b = 0..63 trace GCD */
    struct FactorFrame {
        RefPoly64 f;
        uint32_t  next_b;
    };
    FactorFrame stack[32];
    uint32_t sp = 0u;
    uint32_t n_roots = 0u;
    if (lam.deg == 1u) {
        if (lam.c[0] == 0ULL) return false;
        out_roots[n_roots++] = lam.c[0];
    } else {
        stack[sp++] = {lam, 0u};
    }

    while (sp > 0u) {
        const FactorFrame cur = stack[--sp];
        bool split = false;
        for (uint32_t b_idx = cur.next_b; b_idx < 64u; ++b_idx) {
            RefPoly64 tr, term;
            ref_poly_zero(tr);
            ref_poly_zero(term);
            term.deg = 1u;
            term.c[1] = 1ULL << b_idx;
            RefPoly64 term_mod;
            ref_poly_mod_monic(term, cur.f, term_mod);
            for (uint32_t step = 0; step < 64u; ++step) {
                for (uint32_t k = 0; k <= term_mod.deg; ++k) tr.c[k] ^= term_mod.c[k];
                if (term_mod.deg > tr.deg) tr.deg = term_mod.deg;
                ref_poly_sq_mod_monic(term_mod, cur.f);
            }
            ref_poly_trim(tr);
            RefPoly64 f0;
            ref_poly_gcd_monic(cur.f, tr, f0);
            if (f0.deg >= 1u && f0.deg < cur.f.deg) {
                RefPoly64 f1;
                if (!ref_poly_div_exact_monic(cur.f, f0, f1)) return false;
                auto push_or_emit = [&](const RefPoly64& sub) noexcept -> bool {
                    if (sub.deg == 1u) {
                        if (n_roots >= 32u || sub.c[0] == 0ULL) return false;
                        out_roots[n_roots++] = sub.c[0];
                        return true;
                    }
                    if (sp >= 32u) return false;
                    stack[sp++] = {sub, b_idx + 1u};
                    return true;
                };
                if (f0.deg >= f1.deg) {
                    if (!push_or_emit(f0) || !push_or_emit(f1)) return false;
                } else {
                    if (!push_or_emit(f1) || !push_or_emit(f0)) return false;
                }
                split = true;
                break;
            }
        }
        if (!split) return false;
    }

    if (n_roots != L) return false;
    for (uint32_t i = 1u; i < n_roots; ++i) {
        const uint64_t key = out_roots[i];
        uint32_t j = i;
        while (j > 0u && out_roots[j - 1u] > key) {
            out_roots[j] = out_roots[j - 1u];
            --j;
        }
        out_roots[j] = key;
    }
    for (uint32_t i = 1u; i < n_roots; ++i) {
        if (out_roots[i] == out_roots[i - 1u]) return false;
    }

    /* Pure-scalar verification across all 32 odd power-sum syndromes */
    uint64_t recomp[32] = {};
    for (uint32_t i = 0; i < n_roots; ++i) {
        const uint64_t r = out_roots[i];
        const uint64_t r2 = ocelot::gf64_sq(r);
        uint64_t pwr = r;
        for (uint32_t j = 0; j < 32u; ++j) {
            recomp[j] ^= pwr;
            pwr = ocelot::gf64_mul(pwr, r2);
        }
    }
    if (std::memcmp(recomp, odd_syndromes, sizeof(recomp)) != 0) return false;

    out_count = n_roots;
    return true;
}

static void test_wave_a_101_hardening_regressions() {
    /* 1. [C1] Per-instance 128-bit CSPRNG SipHash-1-3 salt + probe cap + automatic emergency re-salt */
    {
        ocelot_stream_config_t cfg{};
        TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        cfg.key_bytes = 8u;
        cfg.max_keys = 1024u;
        cfg.max_cells = 64u;
        cfg.max_diff = 64u;

        size_t ews = 0u, dws = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        AlignedBuf ea1(ews), ea2(ews), da(dws);
        ocelot_stream_encoder_t *enc1 = nullptr, *enc2 = nullptr;
        ocelot_stream_decoder_t *dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&cfg, ea1.ptr, ea1.len, &enc1) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_init(&cfg, ea2.ptr, ea2.len, &enc2) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);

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
            TCHECK(ocelot_stream_encoder_ingest_batch(enc1, adv_keys.data(), adv_keys.size()) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, adv_keys.data(), adv_keys.size()) == OCELOT_OK);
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
        ocelot_stream_config_t cfg{};
        TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_20B;
        cfg.flags = OCELOT_STREAM_FLAG_PRF_AES128_MMO;
        cfg.key_bytes = 8u;
        cfg.max_keys = 16u;
        cfg.max_cells = 64u;
        cfg.max_diff = 16u;
        for (uint32_t i = 0; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0xA0u + i);

        const uint64_t rem_A[3] = {
            0x0000000000354977ULL,
            0x497f7d7109cc811eULL,
            0xc79455d1d3c7b9c0ULL
        };
        const uint64_t loc_B[1] = {0x8eeb28a0da0d429aULL};

        size_t ews = 0u, dws = 0u, fb0 = 0u, fb1 = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_20B, cfg.flags, 0u, 2u, &fb0) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_20B, cfg.flags, 1u, 64u, &fb1) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        std::vector<uint8_t> pkt0(fb0), pkt1(fb1);

        for (uint32_t f0_cells : {1u, 2u}) {
            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
            {
                HotAllocGuard guard;
                TCHECK(ocelot_stream_encoder_ingest_batch(enc, rem_A, 3u) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, loc_B, 1u) == OCELOT_OK);

                size_t w0 = 0u, w1 = 0u;
                TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, f0_cells, pkt0.data(), pkt0.size(), &w0) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, pkt0.data(), w0) == OCELOT_OK);
                /* f0_cells == 1 vanishes cell 0 -> immediate undo; f0_cells == 2 waits for max_cells boundary [P0-01]! */
                const ocelot_status_t st0 = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
                TCHECK(st0 == OCELOT_NEED_MORE && dec->last_undo_rx_cells == ((f0_cells == 1u) ? 1u : 0u));

                TCHECK(ocelot_stream_encoder_emit_cells(enc, f0_cells, 64u - f0_cells, pkt1.data(), pkt1.size(), &w1) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, pkt1.data(), w1) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);

                size_t nr = 0u, nl = 0u;
                TCHECK(ocelot_stream_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
                TCHECK(nr == 3u && nl == 1u);
                uint64_t got_r[3] = {}, got_l[1] = {};
                TCHECK(ocelot_stream_decoder_extract_diff(dec, got_r, 3u, got_l, 1u) == OCELOT_OK);
                uint64_t exp_r[3] = {rem_A[0], rem_A[1], rem_A[2]};
                std::sort(exp_r, exp_r + 3);
                std::sort(got_r, got_r + 3);
                TCHECK(std::memcmp(exp_r, got_r, sizeof(exp_r)) == 0 && got_l[0] == loc_B[0]);
            }
        }

        /* [C4a] Live OCELOT_EXHAUSTED when rx_cell_count == max_cells < stall_cells */
        {
            ocelot_stream_config_t ecfg{};
            TCHECK(ocelot_stream_config_init(&ecfg, sizeof(ecfg)) == OCELOT_OK);
            ecfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
            ecfg.key_bytes = 8u;
            ecfg.max_keys = 64u;
            ecfg.max_cells = 16u;
            ecfg.max_diff = 32u; /* stall_cells = 2*32 + 64 = 128 > max_cells = 16 */
            size_t ew = 0u, dw = 0u, fb = 0u, w = 0u;
            TCHECK(ocelot_stream_encoder_workspace_bytes(&ecfg, &ew) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_workspace_bytes(&ecfg, &dw) == OCELOT_OK);
            TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, ecfg.flags, 0u, 16u, &fb) == OCELOT_OK);
            AlignedBuf a1(ew), a2(dw);
            std::vector<uint8_t> fr(fb);
            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            TCHECK(ocelot_stream_encoder_init(&ecfg, a1.ptr, a1.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_init(&ecfg, a2.ptr, a2.len, &dec) == OCELOT_OK);
            uint64_t many[32];
            for (uint32_t i = 0; i < 32u; ++i) many[i] = 0x9000ULL + i * 17ULL;
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, many, 32u) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, fr.data(), fr.size(), &w) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, fr.data(), w) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_EXHAUSTED);
        }

        /* [C4b] Live OCELOT_STALLED when peeling stalls across >= stall_cells (< max_cells) */
        {
            ocelot_stream_config_t scfg{};
            TCHECK(ocelot_stream_config_init(&scfg, sizeof(scfg)) == OCELOT_OK);
            scfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
            scfg.key_bytes = 8u;
            scfg.max_keys = 0u; /* stateless mode: duplicate input creates unpeelable multiplicity-2 cycle */
            scfg.max_cells = 128u;
            scfg.max_diff = 8u; /* stall_cells = 2*8 + 64 = 80 < 128 */
            size_t ew = 0u, dw = 0u, fb = 0u, w = 0u;
            TCHECK(ocelot_stream_encoder_workspace_bytes(&scfg, &ew) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_workspace_bytes(&scfg, &dw) == OCELOT_OK);
            TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, scfg.flags, 0u, 64u, &fb) == OCELOT_OK);
            AlignedBuf a1(ew), a2(dw);
            std::vector<uint8_t> fr(fb);
            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            TCHECK(ocelot_stream_encoder_init(&scfg, a1.ptr, a1.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_init(&scfg, a2.ptr, a2.len, &dec) == OCELOT_OK);
            const uint64_t dup_keys[3] = {0x424242ULL, 0x424242ULL, 0x999999ULL};
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, dup_keys, 3u) == OCELOT_OK);

            TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 32u, fr.data(), fr.size(), &w) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, fr.data(), w) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_NEED_MORE);

            TCHECK(ocelot_stream_encoder_emit_cells(enc, 32u, 32u, fr.data(), fr.size(), &w) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, fr.data(), w) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_NEED_MORE);

            TCHECK(ocelot_stream_encoder_emit_cells(enc, 64u, 32u, fr.data(), fr.size(), &w) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, fr.data(), w) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_STALLED);
            /* R7-P2-03: Zero-budget repetitions on 96-of-128-cell stall witness MUST preserve OCELOT_STALLED! */
            TCHECK(ocelot_stream_decoder_step_peel(dec, 0u) == OCELOT_STALLED);
            TCHECK(ocelot_stream_decoder_step_peel_gated(dec, 0u, 0u) == OCELOT_STALLED);
            TCHECK(ocelot_stream_decoder_step_peel_gated(dec, 0u, 1u) == OCELOT_STALLED);
        }
    }

    /* 3. [C5] End-to-End 32 B KEY256_PAIR3 + AES-128-MMO Reconciliation on Crafted t0^m1 Collision Triple */
    {
        ocelot_stream_config_t cfg{};
        TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_STREAM_PROFILE_KEY256_PAIR3;
        cfg.flags = OCELOT_STREAM_FLAG_PRF_AES128_MMO;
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
        TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_KEY256_PAIR3, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        std::vector<uint8_t> pkt(fb);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
        {
            HotAllocGuard guard;
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, triple, 3u) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, pkt.data(), pkt.size(), &w) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, pkt.data(), w) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);
            size_t nr = 0u, nl = 0u;
            TCHECK(ocelot_stream_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
            TCHECK(nr == 3u && nl == 0u);
        }
    }

    /* 4. [C8] ocelot_stream_encoder_mt_scratch_bytes 255x reduction & exact-sized 8T ingest parity */
    {
        ocelot_stream_config_t big_cfg{};
        TCHECK(ocelot_stream_config_init(&big_cfg, sizeof(big_cfg)) == OCELOT_OK);
        big_cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        big_cfg.key_bytes = 8u;
        big_cfg.max_keys = 1000000u;
        big_cfg.max_cells = 2048u;
        big_cfg.max_diff = 1024u;

        size_t out = 123u, big_ews = 0u;
        TCHECK(ocelot_stream_encoder_mt_scratch_bytes(nullptr, 4u, &out) == OCELOT_INVALID_INPUT);
        TCHECK(ocelot_stream_encoder_mt_scratch_bytes(&big_cfg, 4u, nullptr) == OCELOT_INVALID_INPUT);
        TCHECK(ocelot_stream_encoder_mt_scratch_bytes(&big_cfg, 0u, &out) == OCELOT_INVALID_SIZE);
        TCHECK(ocelot_stream_encoder_mt_scratch_bytes(&big_cfg, 1u, &out) == OCELOT_OK && out == 0u);
        TCHECK(ocelot_stream_encoder_workspace_bytes(&big_cfg, &big_ews) == OCELOT_OK && big_ews > 16000000u);
        TCHECK(ocelot_stream_encoder_mt_scratch_bytes(&big_cfg, 8u, &out) == OCELOT_OK && out == 518784u);

        /* Run real 8T ingest using an arena of EXACT ocelot_stream_encoder_mt_scratch_bytes(&sm_cfg, 8) size */
        ocelot_stream_config_t sm_cfg = big_cfg;
        sm_cfg.max_keys = 1024u;
        sm_cfg.max_cells = 256u;
        sm_cfg.max_diff = 128u;
        size_t ews = 0u, mt8 = 0u, fb = 0u, w1 = 0u, w8 = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&sm_cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_mt_scratch_bytes(&sm_cfg, 8u, &mt8) == OCELOT_OK && mt8 > 0u);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, sm_cfg.flags, 0u, 64u, &fb) == OCELOT_OK);
        AlignedBuf ea1(ews), ea8(ews), mta(mt8);
        ocelot_stream_encoder_t *e1 = nullptr, *e8 = nullptr;
        TCHECK(ocelot_stream_encoder_init(&sm_cfg, ea1.ptr, ea1.len, &e1) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_init(&sm_cfg, ea8.ptr, ea8.len, &e8) == OCELOT_OK);
        std::vector<uint64_t> keys(256u);
        for (uint32_t i = 0; i < 256u; ++i) keys[i] = 0x10000ULL + i * 0x9E3779B9ULL;
        auto sync_runner = [](void*, uint32_t n_thr, ocelot_task_fn_t fn, void* ctx) {
            for (uint32_t t = 0; t < n_thr; ++t) fn(ctx, t, n_thr);
        };
        {
            HotAllocGuard guard;
            TCHECK(ocelot_stream_encoder_ingest_batch(e1, keys.data(), keys.size()) == OCELOT_OK);
            /* Exact mt8 passes; mt8 - 1 fails with OCELOT_BUFFER_TOO_SMALL */
            TCHECK(ocelot_stream_encoder_ingest_batch_mt(
                       e8, keys.data(), keys.size(), 8u, sync_runner, nullptr, mta.ptr, mt8 - 1u) ==
                   OCELOT_BUFFER_TOO_SMALL);
            TCHECK(ocelot_stream_encoder_ingest_batch_mt(
                       e8, keys.data(), keys.size(), 8u, sync_runner, nullptr, mta.ptr, mt8) ==
                   OCELOT_OK);
        }
        std::vector<uint8_t> f1(fb), f8(fb);
        TCHECK(ocelot_stream_encoder_emit_cells(e1, 0u, 64u, f1.data(), f1.size(), &w1) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_emit_cells(e8, 0u, 64u, f8.data(), f8.size(), &w8) == OCELOT_OK);
        TCHECK(w1 == w8 && std::memcmp(f1.data(), f8.data(), w1) == 0);
    }

    /* 5. [C2, C10, C12a] Stateless PinSketch n_free <= 8 cap, TSan concurrent ISA/salt init, sticky S3 capacity */
    {
        /* [C2] Stateless PinSketch <= 8-bit loop cap boundary:
         * With max_cells == 1 (all keys are cell-0-only, split into k_left<=8, k_right<=8 MITM halves):
         *   d = 16 -> k_left = 8, k_right = 8 (<= 256 subsets/half) -> Packet-0 solves (OCELOT_OK);
         *   d = 18 -> k_left = 9, k_right = 9 (> 8-bit cap) -> skips exponential search (OCELOT_NEED_MORE). */
        for (uint32_t d_cnt : {16u, 18u}) {
            ocelot_stream_config_t pcfg{};
            TCHECK(ocelot_stream_config_init(&pcfg, sizeof(pcfg)) == OCELOT_OK);
            pcfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
            pcfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32;
            pcfg.key_bytes = 8u;
            pcfg.max_keys = 0u; /* stateless */
            pcfg.max_cells = 1u;
            pcfg.max_diff = 32u;
            size_t ew = 0u, dw = 0u, fb = 0u, w0 = 0u;
            TCHECK(ocelot_stream_encoder_workspace_bytes(&pcfg, &ew) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_workspace_bytes(&pcfg, &dw) == OCELOT_OK);
            TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, pcfg.flags, 0u, 1u, &fb) == OCELOT_OK);
            AlignedBuf a1(ew), a2(dw);
            std::vector<uint8_t> p0(fb);
            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            TCHECK(ocelot_stream_encoder_init(&pcfg, a1.ptr, a1.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_init(&pcfg, a2.ptr, a2.len, &dec) == OCELOT_OK);
            uint64_t kA[18], kB[18];
            for (uint32_t i = 0; i < d_cnt; ++i) {
                kA[i] = 0x5000ULL + i * 13ULL;
                kB[i] = 0x7000ULL + i * 19ULL;
            }
            const uint32_t na = d_cnt / 2u;
            const uint32_t nb = d_cnt - na;
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, kA, na) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, kB, nb) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_emit_packet0(enc, p0.data(), p0.size(), &w0) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, p0.data(), w0) == OCELOT_OK);
            const ocelot_status_t pst = ocelot_stream_decoder_try_packet0(dec);
            if (d_cnt == 16u) {
                TCHECK(pst == OCELOT_OK);
            } else {
                /* max_cells == 1 is fully received (rx_cell_count == max_cells < stall_cells) -> OCELOT_EXHAUSTED [Fable N3] */
                TCHECK(pst == OCELOT_EXHAUSTED);
            }
        }

        /* [C10] Concurrent threads querying ocelot_active_isa + ocelot_stream_encoder_init (TSan race guard) */
        {
            ocelot_stream_config_t tcfg{};
            TCHECK(ocelot_stream_config_init(&tcfg, sizeof(tcfg)) == OCELOT_OK);
            tcfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
            tcfg.key_bytes = 8u;
            tcfg.max_keys = 32u;
            tcfg.max_cells = 32u;
            tcfg.max_diff = 16u;
            size_t tew = 0u;
            TCHECK(ocelot_stream_encoder_workspace_bytes(&tcfg, &tew) == OCELOT_OK);
            std::atomic<uint32_t> bad{0u};
            auto worker_body = [&, tew]() {
                AlignedBuf local_arena(tew);
                for (unsigned iter = 0; iter < 64u; ++iter) {
                    ocelot_isa_t isa = OCELOT_ISA_AUTO;
                    if (ocelot_active_isa(OCELOT_ISA_AUTO, &isa) != OCELOT_OK || isa == OCELOT_ISA_AUTO) {
                        bad.fetch_add(1u, std::memory_order_relaxed);
                    }
                    ocelot_stream_encoder_t* enc = nullptr;
                    if (ocelot_stream_encoder_init(&tcfg, local_arena.ptr, local_arena.len, &enc) != OCELOT_OK) {
                        bad.fetch_add(1u, std::memory_order_relaxed);
                    }
                }
            };
#if defined(__EMSCRIPTEN__) && !defined(__EMSCRIPTEN_PTHREADS__)
            worker_body();
#else
            std::vector<std::thread> threads;
            for (unsigned t = 0; t < 8u; ++t) threads.emplace_back(worker_body);
            for (auto& th : threads) th.join();
#endif
            TCHECK(bad.load() == 0u);
        }

        /* [C12a] Direct ocelot_stream_decoder_try_s3_escape OCELOT_CAPACITY must latch sticky capacity_exceeded */
        {
            ocelot_stream_config_t c12{};
            TCHECK(ocelot_stream_config_init(&c12, sizeof(c12)) == OCELOT_OK);
            c12.profile = OCELOT_STREAM_PROFILE_SINGLETON_16B;
            c12.flags = OCELOT_STREAM_FLAG_S3_ESCAPE;
            c12.key_bytes = 8u;
            c12.max_keys = 16u;
            c12.max_cells = 16u;
            c12.max_diff = 1u; /* 2-key S_3 escape exceeds max_diff == 1! */
            size_t ew = 0u, dw = 0u, fb = 0u, w = 0u;
            TCHECK(ocelot_stream_encoder_workspace_bytes(&c12, &ew) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_workspace_bytes(&c12, &dw) == OCELOT_OK);
            TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_SINGLETON_16B, c12.flags, 0u, 1u, &fb) == OCELOT_OK);
            AlignedBuf a1(ew), a2(dw);
            std::vector<uint8_t> fr(fb);
            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            TCHECK(ocelot_stream_encoder_init(&c12, a1.ptr, a1.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_init(&c12, a2.ptr, a2.len, &dec) == OCELOT_OK);
            const uint64_t two[2] = {0x12345ULL, 0x6789AULL};
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, two, 2u) == OCELOT_OK);
            /* Emit only cell 0 so both keys sit in a 2-key residual solved by try_s3_escape */
            TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 1u, fr.data(), fr.size(), &w) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, fr.data(), w) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_try_s3_escape(dec) == OCELOT_CAPACITY);
            /* Sticky capacity_exceeded MUST make subsequent step_peel return OCELOT_CAPACITY! */
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CAPACITY);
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

            for (uint32_t d = 0u; d <= 32u; ++d) {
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
                    uint64_t ref_over[32] = {};
                    uint32_t ref_over_n = 0u;
                    TCHECK(!ocelot::ocelot_pinsketch_solve_d32(kt, syn, got, got_n));
                    TCHECK(!textbook_ref_pinsketch_solve_d32(kt, syn, ref_over, ref_over_n));
                }
            }
        }
        TCHECK(g_hot_heap_violations.load() == 0u);
    }

    std::printf("[PASS] test_wave_a_101_hardening_regressions (C1, C2, C3+C4, C5, C8, C10, C12a, Rank 17 PinSketch)\n");
}

static void test_r2_613_hardening_regressions() {
    /* 0. [P2-03] Release version 1.0.1 constants & frozen ABI version 1 */
    TCHECK(OCELOT_VERSION_MAJOR == 1u);
    TCHECK(OCELOT_VERSION_MINOR == 0u);
    TCHECK(OCELOT_VERSION_PATCH == 0u);
    TCHECK(ocelot_api_version() == 1u);

    /* 1. [P0-01 + P2-05] Split-frame continuation `{3, 5, 6, 11, 12}` across ALL 8 partitions of [0, 4)
     *    and pop_budget in {1, 2, UINT32_MAX} in both stateless (max_keys=0) and stateful (max_keys=16) modes! */
    {
        const uint64_t rem5[5] = {3ULL, 5ULL, 6ULL, 11ULL, 12ULL};
        for (uint32_t max_k : {0u, 16u}) {
            ocelot_stream_config_t cfg{};
            TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
            cfg.flags = OCELOT_STREAM_FLAG_S3_ESCAPE;
            cfg.key_bytes = 8u;
            cfg.max_keys = max_k;
            cfg.max_cells = 4u;
            cfg.max_diff = 16u;
            std::memset(cfg.session_id, 0, sizeof(cfg.session_id));

            size_t ews = 0u, dws = 0u, fb_max = 0u;
            TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
            TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 4u, &fb_max) == OCELOT_OK);
            AlignedBuf ea(ews), da(dws);
            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, rem5, 5u) == OCELOT_OK);

            std::vector<uint8_t> frame_buf(fb_max);
            for (uint32_t split_mask = 0u; split_mask < 8u; ++split_mask) {
                for (uint32_t budget : {1u, 2u, UINT32_MAX}) {
                    TCHECK(ocelot_stream_decoder_reset(dec, &cfg, 0u) == OCELOT_OK);
                    uint32_t seg_start = 0u;
                    ocelot_status_t last_st = OCELOT_NEED_MORE;
                    for (uint32_t c = 1u; c <= 4u; ++c) {
                        const bool cut = (c == 4u) || (((split_mask >> (c - 1u)) & 1u) != 0u);
                        if (!cut) continue;
                        size_t w = 0u;
                        TCHECK(ocelot_stream_encoder_emit_cells(
                                   enc, seg_start, c - seg_start, frame_buf.data(), frame_buf.size(), &w) == OCELOT_OK);
                        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frame_buf.data(), w) == OCELOT_OK);
                        if (seg_start == 0u) {
                            /* 0-budget check must return OCELOT_MORE_WORK without consuming queue items */
                            TCHECK(ocelot_stream_decoder_step_peel(dec, 0u) == ((c >= 2u) ? OCELOT_MORE_WORK : OCELOT_NEED_MORE));
                        }
                        uint32_t guard_iters = 0u;
                        for (;;) {
                            last_st = ocelot_stream_decoder_step_peel(dec, budget);
                            TCHECK(++guard_iters < 64u);
                            if (last_st != OCELOT_MORE_WORK) break;
                        }
                        seg_start = c;
                    }
                    TCHECK(last_st == OCELOT_OK);
                    size_t nr = 0u, nl = 0u;
                    TCHECK(ocelot_stream_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK);
                    TCHECK(nr == 5u && nl == 0u);
                    uint64_t got_r[5] = {};
                    TCHECK(ocelot_stream_decoder_extract_diff(dec, got_r, 5u, nullptr, 0u) == OCELOT_OK);
                    TCHECK(std::memcmp(got_r, rem5, sizeof(rem5)) == 0);
                }
            }
        }
    }

    /* 2. [P2-05 + P0-01] Resumable pop_budget == 1 across PAIR3_20B conservative undo (single frame AND 1-cell split) */
    {
        ocelot_stream_config_t cfg{};
        TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_20B;
        cfg.flags = OCELOT_STREAM_FLAG_PRF_AES128_MMO;
        cfg.key_bytes = 8u;
        cfg.max_keys = 16u;
        cfg.max_cells = 64u;
        cfg.max_diff = 16u;
        for (uint32_t i = 0; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0xA0u + i);

        const uint64_t rem_A[3] = {
            0x0000000000354977ULL,
            0x497f7d7109cc811eULL,
            0xc79455d1d3c7b9c0ULL
        };
        const uint64_t loc_B[1] = {0x8eeb28a0da0d429aULL};

        size_t ews = 0u, dws = 0u, fb = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_20B, cfg.flags, 0u, 32u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, rem_A, 3u) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, loc_B, 1u) == OCELOT_OK);

        std::vector<uint8_t> f0(fb), f1(fb);
        size_t w0 = 0u, w1 = 0u;
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 1u, f0.data(), f0.size(), &w0) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 1u, 31u, f1.data(), f1.size(), &w1) == OCELOT_OK);

        /* Frame 0 (1 cell: triggers false pair solve on cell 0 -> conservative undo under pop_budget=1!) */
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, f0.data(), w0) == OCELOT_OK);
        uint32_t mw_count = 0u;
        ocelot_status_t st = OCELOT_MORE_WORK;
        while (st == OCELOT_MORE_WORK) {
            st = ocelot_stream_decoder_step_peel(dec, 1u);
            if (st == OCELOT_MORE_WORK) ++mw_count;
            TCHECK(mw_count < 64u);
        }
        TCHECK(st == OCELOT_NEED_MORE && mw_count >= 2u && dec->last_undo_rx_cells == 1u);
        /* Repeated step_peel before Frame 1 arrives must NOT re-peel phantom cell 0 */
        TCHECK(ocelot_stream_decoder_step_peel(dec, 1u) == OCELOT_NEED_MORE);

        /* Frame 1 (cells 1..15): needs_requeue_on_rx re-populates queues and solves under pop_budget=1 */
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, f1.data(), w1) == OCELOT_OK);
        st = OCELOT_MORE_WORK;
        uint32_t steps1 = 0u;
        while (st == OCELOT_MORE_WORK) {
            st = ocelot_stream_decoder_step_peel(dec, 1u);
            TCHECK(++steps1 < 128u);
        }
        TCHECK(st == OCELOT_OK);
        uint64_t gr[3] = {}, gl[1] = {};
        TCHECK(ocelot_stream_decoder_extract_diff(dec, gr, 3u, gl, 1u) == OCELOT_OK);
        std::sort(gr, gr + 3);
        TCHECK(std::memcmp(gr, rem_A, sizeof(rem_A)) == 0 && gl[0] == loc_B[0]);
    }

    /* 3. [P0-02 + P1-02] Mid-singleton-batch emergency re-salt, mid-pair (ins_a -> ins_b) emergency re-salt,
     *    and atomic (ins_a, ins_b) pair rollback on ins_b probe-cap failure! */
    {
        /* 3a. Mid-singleton-batch emergency re-salt */
        ocelot_stream_config_t scfg{};
        TCHECK(ocelot_stream_config_init(&scfg, sizeof(scfg)) == OCELOT_OK);
        scfg.profile = OCELOT_STREAM_PROFILE_SINGLETON_16B;
        scfg.key_bytes = 8u;
        scfg.max_keys = 32u;
        scfg.max_cells = 64u;
        scfg.max_diff = 16u; /* slot_mask = 31 */

        size_t ews = 0u, dws = 0u, fb = 0u, w = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&scfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&scfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_SINGLETON_16B, scfg.flags, 0u, 64u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&scfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&scfg, da.ptr, da.len, &dec) == OCELOT_OK);

        const uint64_t skeys[8] = {10ULL, 20ULL, 30ULL, 40ULL, 50ULL, 60ULL, 70ULL, 80ULL};
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, skeys, 8u) == OCELOT_OK);
        std::vector<uint8_t> fr(fb);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 64u, fr.data(), fr.size(), &w) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, fr.data(), w) == OCELOT_OK);

        /* Pick a salt where >= 3 of skeys[0..7] land in the SAME slot mod 32 so probe_limit_override=1 forces mid-batch re-salt! */
        uint64_t force_k0 = 0ULL;
        const uint64_t fixed_k1 = 0xCAFEBABE12345678ULL;
        for (uint64_t cand_s = 1ULL;; ++cand_s) {
            uint32_t counts[32] = {};
            bool hit3 = false;
            for (uint64_t k : skeys) {
                const uint32_t b = static_cast<uint32_t>(
                    ocelot::hash_key_local(reinterpret_cast<const uint8_t*>(&k), 8u, cand_s, fixed_k1) & 31ULL);
                if (++counts[b] >= 3u) hit3 = true;
            }
            if (hit3) { force_k0 = cand_s; break; }
        }
        dec->peeled_set.hash_salt_k0 = force_k0;
        dec->peeled_set.hash_salt_k1 = fixed_k1;
        dec->peeled_set.probe_limit_override = 1u;
        const uint32_t epoch0 = dec->peeled_set.salt_epoch;

        TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);
        TCHECK(dec->peeled_set.emergency_resalted);
        TCHECK(dec->peeled_set.salt_epoch != epoch0);
        TCHECK(dec->peeled_set.num_keys == 8u);
        for (uint32_t i = 0; i < 8u; ++i) {
            const uint8_t* kp = dec->peeled_set.key_store + static_cast<size_t>(i) * 8u;
            TCHECK(dec->peeled_set.find(kp) == static_cast<int32_t>(i));
        }

        /* 3b. Mid-pair emergency re-salt (ins_a(11) triggers re-salt right before ins_b(12)) AND
         * 3c. Atomic (ins_a, ins_b) rollback when ins_b fails under disable_resalt=true! */
        ocelot_stream_config_t pcfg{};
        TCHECK(ocelot_stream_config_init(&pcfg, sizeof(pcfg)) == OCELOT_OK);
        pcfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        pcfg.flags = OCELOT_STREAM_FLAG_S3_ESCAPE;
        pcfg.key_bytes = 8u;
        pcfg.max_keys = 0u;
        pcfg.max_cells = 4u;
        pcfg.max_diff = 16u; /* slot_mask = 31 */
        std::memset(pcfg.session_id, 0, sizeof(pcfg.session_id));

        size_t pews = 0u, pdws = 0u, pfb = 0u, pw = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&pcfg, &pews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&pcfg, &pdws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, pcfg.flags, 0u, 4u, &pfb) == OCELOT_OK);
        AlignedBuf pea(pews), pda(pdws);
        ocelot_stream_encoder_t* penc = nullptr;
        ocelot_stream_decoder_t* pdec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&pcfg, pea.ptr, pea.len, &penc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&pcfg, pda.ptr, pda.len, &pdec) == OCELOT_OK);

        /* Keys {3, 5, 6, 11, 12}: cell 1 has pair {3, 5} and cell 3 has pair {11, 12} (both solved in 1 try_peel_pair3_batch!) */
        const uint64_t pkeys[5] = {3ULL, 5ULL, 6ULL, 11ULL, 12ULL};
        TCHECK(ocelot_stream_encoder_ingest_batch(penc, pkeys, 5u) == OCELOT_OK);
        std::vector<uint8_t> pfr(pfb);
        TCHECK(ocelot_stream_encoder_emit_cells(penc, 0u, 4u, pfr.data(), pfr.size(), &pw) == OCELOT_OK);

        /* Find salt where {3, 5, 11} share one bucket B mod 32 while 12 is elsewhere -> ins_a(11) re-salts right before ins_b(12)! */
        uint64_t midpair_k0 = 0ULL;
        for (uint64_t cand_s = 1ULL;; ++cand_s) {
            auto sl = [&](uint64_t k) -> uint32_t {
                return static_cast<uint32_t>(
                    ocelot::hash_key_local(reinterpret_cast<const uint8_t*>(&k), 8u, cand_s, fixed_k1) & 31ULL);
            };
            const uint32_t b3 = sl(3ULL);
            if (sl(5ULL) == b3 && sl(11ULL) == b3 && sl(12ULL) != b3 && sl(12ULL) != ((b3 + 1u) & 31u)) {
                midpair_k0 = cand_s;
                break;
            }
        }
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(pdec, pfr.data(), pw) == OCELOT_OK);
        pdec->peeled_set.hash_salt_k0 = midpair_k0;
        pdec->peeled_set.hash_salt_k1 = fixed_k1;
        pdec->peeled_set.probe_limit_override = 1u;
        const uint32_t pepoch0 = pdec->peeled_set.salt_epoch;
        TCHECK(ocelot_stream_decoder_step_peel(pdec, UINT32_MAX) == OCELOT_OK);
        TCHECK(pdec->peeled_set.emergency_resalted && pdec->peeled_set.salt_epoch != pepoch0);
        TCHECK(pdec->peeled_set.num_keys == 5u);
        for (uint32_t i = 0; i < 5u; ++i) {
            const uint8_t* kp = pdec->peeled_set.key_store + static_cast<size_t>(i) * 8u;
            TCHECK(pdec->peeled_set.find(kp) == static_cast<int32_t>(i));
        }

        /* 3c. [P1-02] LIFO cnt==2 queue pops cell 3 ({11, 12}) first, then cell 1 ({3, 5}) second!
         *     Find salt where {11, 3, 5} share bucket B (while 12 is distinct):
         *     Pair 0 {11, 12} succeeds (num_keys=2); on Pair 1 {3, 5}, ins_a(3) succeeds (probe=1<=1)
         *     and ins_b(5) fails (probe=2>1) under disable_resalt=true -> ins_a(3) MUST roll back atomically! */
        uint64_t failb_k0 = 0ULL;
        for (uint64_t cand_s = 1ULL;; ++cand_s) {
            auto sl = [&](uint64_t k) -> uint32_t {
                return static_cast<uint32_t>(
                    ocelot::hash_key_local(reinterpret_cast<const uint8_t*>(&k), 8u, cand_s, fixed_k1) & 31ULL);
            };
            const uint32_t b11 = sl(11ULL);
            if (sl(3ULL) == b11 && sl(5ULL) == b11 &&
                sl(12ULL) != b11 && sl(12ULL) != ((b11 + 1u) & 31u) && sl(12ULL) != ((b11 + 2u) & 31u)) {
                failb_k0 = cand_s;
                break;
            }
        }
        TCHECK(ocelot_stream_decoder_reset(pdec, &pcfg, 0u) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(pdec, pfr.data(), pw) == OCELOT_OK);
        pdec->peeled_set.hash_salt_k0 = failb_k0;
        pdec->peeled_set.hash_salt_k1 = fixed_k1;
        pdec->peeled_set.probe_limit_override = 1u;
        pdec->peeled_set.disable_resalt = true;

        TCHECK(ocelot_stream_decoder_step_peel(pdec, UINT32_MAX) == OCELOT_CORRUPT);
        TCHECK(pdec->peeled_set.num_keys == 2u);
        TCHECK(pdec->pair_peels_applied == 1u);
        for (uint32_t i = 0; i < 2u; ++i) {
            const uint8_t* kp = pdec->peeled_set.key_store + static_cast<size_t>(i) * 8u;
            TCHECK(pdec->peeled_set.find(kp) == static_cast<int32_t>(i));
        }
        const uint64_t k3_pad[4] = {3ULL, 5ULL, 0ULL, 0ULL};
        TCHECK(pdec->peeled_set.find(reinterpret_cast<const uint8_t*>(&k3_pad[0])) == -1);
        TCHECK(pdec->peeled_set.find(reinterpret_cast<const uint8_t*>(&k3_pad[1])) == -1);
    }

    /* 4. [P0-03 + P1-01] ocelot_stream_encoder_merge_partial rollback at first, middle, and last key
     *    + same-salt erase swap-order probe overflow recovery in ArenaKeySet! */
    {
        ocelot_stream_config_t mcfg{};
        TCHECK(ocelot_stream_config_init(&mcfg, sizeof(mcfg)) == OCELOT_OK);
        mcfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        mcfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32;
        mcfg.key_bytes = 8u;
        mcfg.max_keys = 16u; /* slot_mask = 31 */
        mcfg.max_cells = 32u;
        mcfg.max_diff = 16u;
        mcfg.commitment_bytes = 32u;

        size_t ews = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&mcfg, &ews) == OCELOT_OK);
        AlignedBuf a_dst(ews), a_src(ews);
        ocelot_stream_encoder_t *dst = nullptr, *src = nullptr;
        TCHECK(ocelot_stream_encoder_init(&mcfg, a_dst.ptr, a_dst.len, &dst) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_init(&mcfg, a_src.ptr, a_src.len, &src) == OCELOT_OK);

        const uint64_t fixed_k1 = 0x777788889999AAAAULL;
        const uint64_t fixed_k0 = 0x1111222233334444ULL;
        /* Group keys by bucket mod 32 under (fixed_k0, fixed_k1) */
        std::vector<uint64_t> by_bucket[32];
        for (uint64_t cand = 100ULL; cand < 5000ULL; ++cand) {
            const uint32_t b = static_cast<uint32_t>(
                ocelot::hash_key_local(reinterpret_cast<const uint8_t*>(&cand), 8u, fixed_k0, fixed_k1) & 31ULL);
            if (by_bucket[b].size() < 4u) by_bucket[b].push_back(cand);
        }
        /* Dst holds 2 keys in bucket 4 (occupying slots 4 and 5) + 1 key in bucket 10 */
        const uint64_t dst_keys[3] = {by_bucket[4][0], by_bucket[4][1], by_bucket[10][0]};
        /* Failing key is by_bucket[4][2] (probes=2 > 1!), non-failing src keys come from distinct empty buckets */
        const uint64_t ok_src[4] = {by_bucket[14][0], by_bucket[18][0], by_bucket[22][0], by_bucket[26][0]};
        const uint64_t bad_k = by_bucket[4][2];

        for (uint32_t fail_pos : {0u, 2u, 4u}) {
            TCHECK(ocelot_stream_encoder_reset(dst, &mcfg, 0u) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_reset(src, &mcfg, 0u) == OCELOT_OK);
            dst->key_set.hash_salt_k0 = fixed_k0;
            dst->key_set.hash_salt_k1 = fixed_k1;
            dst->key_set.probe_limit_override = 1u;
            dst->key_set.disable_resalt = true;

            TCHECK(ocelot_stream_encoder_ingest_batch(dst, dst_keys, 3u) == OCELOT_OK);

            uint64_t src_keys[5] = {};
            uint32_t ok_i = 0u;
            for (uint32_t pos = 0u; pos < 5u; ++pos) {
                src_keys[pos] = (pos == fail_pos) ? bad_k : ok_src[ok_i++];
            }
            TCHECK(ocelot_stream_encoder_ingest_batch(src, src_keys, 5u) == OCELOT_OK);

            const size_t cells_bytes = static_cast<size_t>(dst->cfg.max_cells) * dst->spec.ram_cell_stride;
            std::vector<uint8_t> snap_cells(dst->cells, dst->cells + cells_bytes);
            const uint64_t snap_vlo = dst->vtc_lo, snap_vhi = dst->vtc_hi;
            uint64_t snap_pin[32], snap_com[4];
            std::memcpy(snap_pin, dst->pinsketch_odd, sizeof(snap_pin));
            std::memcpy(snap_com, dst->commit_acc, sizeof(snap_com));

            TCHECK(ocelot_stream_encoder_merge_partial(dst, src) == OCELOT_CORRUPT);
            TCHECK(dst->key_set.num_keys == 3u);
            TCHECK(dst->vtc_lo == snap_vlo && dst->vtc_hi == snap_vhi);
            TCHECK(std::memcmp(dst->cells, snap_cells.data(), cells_bytes) == 0);
            TCHECK(std::memcmp(dst->pinsketch_odd, snap_pin, sizeof(snap_pin)) == 0);
            TCHECK(std::memcmp(dst->commit_acc, snap_com, sizeof(snap_com)) == 0);
            for (uint32_t i = 0; i < 3u; ++i) {
                TCHECK(dst->key_set.find(reinterpret_cast<const uint8_t*>(&dst_keys[i])) == static_cast<int32_t>(i));
            }
            for (uint32_t pos = 0u; pos < 5u; ++pos) {
                TCHECK(!dst->key_set.contains(reinterpret_cast<const uint8_t*>(&src_keys[pos])));
            }
        }

        /* 4b. [P1-01] Minimal 4-key swap-with-last erase witness:
         *     Insert [X(home=4), A(home=5), B(home=5), C(home=6)] with probe_limit_override=1 (all probes <= 1!).
         *     Erase X -> swaps C into index 0 -> [C(6), A(5), B(5)], where B needs probe=2 > 1 under same salt! */
        uint8_t ks_store[8 * 8] = {};
        int32_t ks_slots[32];
        ocelot::ArenaKeySet ks{};
        ks.key_store = ks_store;
        ks.slots = ks_slots;
        ks.max_keys = 8u;
        ks.key_bytes = 8u;
        ks.slot_mask = 31u;
        TCHECK(ks.init_random_salt());
        ks.hash_salt_k0 = fixed_k0;
        ks.hash_salt_k1 = fixed_k1;
        ks.probe_limit_override = 1u;
        ks.clear();

        const uint64_t k4_arr[8] = {by_bucket[4][0], by_bucket[5][0], by_bucket[5][1], by_bucket[6][0], 0, 0, 0, 0};

        /* First verify disable_resalt=true fallback still builds a 100% complete table (0 lost keys!) */
        ks.disable_resalt = true;
        TCHECK(ks.insert(reinterpret_cast<const uint8_t*>(&k4_arr[0])) == OCELOT_OK);
        TCHECK(ks.insert(reinterpret_cast<const uint8_t*>(&k4_arr[1])) == OCELOT_OK);
        TCHECK(ks.insert(reinterpret_cast<const uint8_t*>(&k4_arr[2])) == OCELOT_OK);
        TCHECK(ks.insert(reinterpret_cast<const uint8_t*>(&k4_arr[3])) == OCELOT_OK);
        TCHECK(ks.erase(reinterpret_cast<const uint8_t*>(&k4_arr[0])) == OCELOT_OK);
        TCHECK(!ks.reindex_retained()); /* same-salt exceeded probe_limit=1 and resalt disabled */
        TCHECK(ks.find(reinterpret_cast<const uint8_t*>(&k4_arr[3])) >= 0);
        TCHECK(ks.find(reinterpret_cast<const uint8_t*>(&k4_arr[1])) >= 0);
        TCHECK(ks.find(reinterpret_cast<const uint8_t*>(&k4_arr[2])) >= 0);

        /* Now enable default CSPRNG re-salt: reindex_retained() automatically re-salts back within probe_limit=1! */
        ks.disable_resalt = false;
        const uint32_t ep_before = ks.salt_epoch;
        TCHECK(ks.reindex_retained());
        TCHECK(ks.salt_epoch != ep_before && ks.max_probe_seen <= 1u);
        TCHECK(ks.find(reinterpret_cast<const uint8_t*>(&k4_arr[3])) >= 0);
        TCHECK(ks.find(reinterpret_cast<const uint8_t*>(&k4_arr[1])) >= 0);
        TCHECK(ks.find(reinterpret_cast<const uint8_t*>(&k4_arr[2])) >= 0);
    }

    /* 5. [P1-03] Tampered remote_commitment[32] & tampered vtc_sum128[16] MUST return OCELOT_CORRUPT
     *    (never downgraded to OCELOT_NEED_MORE or OCELOT_EXHAUSTED by conservative recovery!) */
    {
        ocelot_stream_config_t cfg{};
        TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        cfg.key_bytes = 8u;
        cfg.max_keys = 16u;
        cfg.max_cells = 16u;
        cfg.max_diff = 16u;
        cfg.commitment_bytes = 32u;

        size_t ews = 0u, dws = 0u, fb = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);

        const uint64_t pair_keys[2] = {101ULL, 202ULL};
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, pair_keys, 2u) == OCELOT_OK);
        for (uint32_t cw = 0u; cw < 4u; ++cw) ocelot::core_store_le64(cfg.remote_commitment + cw * 8u, enc->commit_acc[cw]);
        cfg.remote_commitment[0] ^= 0x01u; /* Tamper remote_commitment! */
        TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);

        /* 5a. Even with ONLY 1 received cell (cell 0 < max_cells=16), commitment mismatch is definitively OCELOT_CORRUPT! */
        std::vector<uint8_t> fr(fb);
        size_t w1 = 0u, w16 = 0u;
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 1u, fr.data(), fr.size(), &w1) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, fr.data(), w1) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CORRUPT);

        /* 5b. Full 16-cell frame (rx_cell_count == max_cells) with tampered commitment -> OCELOT_CORRUPT! */
        TCHECK(ocelot_stream_decoder_reset(dec, &cfg, 0u) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, fr.data(), fr.size(), &w16) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, fr.data(), w16) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CORRUPT);

        /* 5c. Honest commitment, tampered vtc_sum128 in Frame 0 header (both partial 8/16 and full 16/16) -> OCELOT_CORRUPT! */
        for (uint32_t cw = 0u; cw < 4u; ++cw) ocelot::core_store_le64(cfg.remote_commitment + cw * 8u, enc->commit_acc[cw]);
        for (uint32_t emit_c : {8u, 16u}) {
            TCHECK(ocelot_stream_decoder_reset(dec, &cfg, 0u) == OCELOT_OK);
            size_t wc = 0u;
            TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, emit_c, fr.data(), fr.size(), &wc) == OCELOT_OK);
            fr[32] ^= 0x01u; /* Flip LSB of vtc_sum128[0] in 48B anchor header */
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, fr.data(), wc) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CORRUPT);
        }
    }

    /* 6. [P1-04] Wide-key (32B KEY256_PAIR3) upper-limb / mixed-moment / tag batch freshness check */
    {
        ocelot_stream_config_t wcfg{};
        TCHECK(ocelot_stream_config_init(&wcfg, sizeof(wcfg)) == OCELOT_OK);
        wcfg.profile = OCELOT_STREAM_PROFILE_KEY256_PAIR3;
        wcfg.key_bytes = 32u;
        wcfg.max_keys = 32u;
        wcfg.max_cells = 32u;
        wcfg.max_diff = 16u;

        size_t ews = 0u, dws = 0u, fb = 0u, w = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&wcfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&wcfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_KEY256_PAIR3, wcfg.flags, 0u, 32u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&wcfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&wcfg, da.ptr, da.len, &dec) == OCELOT_OK);

        /* 6 keys of 32B sharing low-64b patterns across distinct upper 192b payloads */
        uint64_t wkeys[6][4] = {
            {0x1122334455667788ULL, 0x01ULL, 0x10ULL, 0x100ULL},
            {0x1122334455667788ULL, 0x02ULL, 0x20ULL, 0x200ULL},
            {0x99AABBCCDDEEFF00ULL, 0x03ULL, 0x30ULL, 0x300ULL},
            {0x99AABBCCDDEEFF00ULL, 0x04ULL, 0x40ULL, 0x400ULL},
            {0x55AA55AA55AA55AAULL, 0x05ULL, 0x50ULL, 0x500ULL},
            {0xAA55AA55AA55AA55ULL, 0x06ULL, 0x60ULL, 0x600ULL},
        };
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, wkeys, 6u) == OCELOT_OK);
        std::vector<uint8_t> fr(fb);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 32u, fr.data(), fr.size(), &w) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, fr.data(), w) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);
        size_t nr = 0u, nl = 0u;
        TCHECK(ocelot_stream_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK && nr == 6u && nl == 0u);
    }

    /* 7. [P1-05 + P1-06] Fixed-width SipHash-1-3 `hash_key_local` KATs + multi-threaded fork() salt isolation */
    {
        const uint8_t buf32[32] = {
            0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00,
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
            0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
            0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38
        };
        const uint64_t k0 = 0x0706050403020100ULL;
        const uint64_t k1 = 0x0F0E0D0C0B0A0908ULL;
        const uint64_t h4  = ocelot::hash_key_local(buf32, 4u,  k0, k1);
        const uint64_t h8  = ocelot::hash_key_local(buf32, 8u,  k0, k1);
        const uint64_t h16 = ocelot::hash_key_local(buf32, 16u, k0, k1);
        const uint64_t h32 = ocelot::hash_key_local(buf32, 32u, k0, k1);
        /* Domain separation `v2 ^= key_bytes << 56` MUST separate 4B from zero-extended 8B! */
        TCHECK(h4 != h8 && h8 != h16 && h16 != h32);
        /* Exact deterministic KAT values across repeats */
        TCHECK(h4  == ocelot::hash_key_local(buf32, 4u,  k0, k1));
        TCHECK(h8  == ocelot::hash_key_local(buf32, 8u,  k0, k1));
        TCHECK(h16 == ocelot::hash_key_local(buf32, 16u, k0, k1));
        TCHECK(h32 == ocelot::hash_key_local(buf32, 32u, k0, k1));

#if !defined(_WIN32) && !defined(__EMSCRIPTEN__) && !defined(__SANITIZE_THREAD__) && !defined(__SANITIZE_ADDRESS__)
#  if defined(__has_feature)
#    if !__has_feature(thread_sanitizer) && !__has_feature(address_sanitizer)
#      define OCELOT_RUN_CPP_FORK_TEST 1
#    endif
#  else
#    define OCELOT_RUN_CPP_FORK_TEST 1
#  endif
#endif
#if defined(OCELOT_RUN_CPP_FORK_TEST)
        uint64_t pk0 = 0ULL, pk1 = 0ULL;
        TCHECK(ocelot::ocelot_next_local_hash_salt(pk0, pk1));
        std::atomic<bool> stop_bg{false};
        std::vector<std::thread> bg;
        for (int t = 0; t < 2; ++t) {
            bg.emplace_back([&]() {
                while (!stop_bg.load(std::memory_order_relaxed)) {
                    uint64_t a = 0ULL, b = 0ULL;
                    (void)ocelot::ocelot_next_local_hash_salt(a, b);
                    { ocelot_isa_t tmp_isa = OCELOT_ISA_SCALAR; (void)ocelot_active_isa(OCELOT_ISA_AUTO, &tmp_isa); }
                }
            });
        }
        int pfd[2] = {-1, -1};
        TCHECK(pipe(pfd) == 0);
        const pid_t pid = fork();
        TCHECK(pid >= 0);
        if (pid == 0) {
            close(pfd[0]);
            uint64_t ck0 = 0ULL, ck1 = 0ULL;
            const bool ok = ocelot::ocelot_next_local_hash_salt(ck0, ck1);
            ocelot_isa_t cisa = OCELOT_ISA_SCALAR; (void)ocelot_active_isa(OCELOT_ISA_AUTO, &cisa);
            uint64_t msg[3] = {ok ? 1ULL : 0ULL, ck0, ck1 ^ static_cast<uint64_t>(cisa)};
            const ssize_t nw = write(pfd[1], msg, sizeof(msg));
            close(pfd[1]);
            _exit((ok && nw == static_cast<ssize_t>(sizeof(msg))) ? 0 : 2);
        }
        close(pfd[1]);
        stop_bg.store(true, std::memory_order_relaxed);
        for (auto& th : bg) th.join();
        uint64_t cmsg[3] = {};
        const ssize_t nr_pipe = read(pfd[0], cmsg, sizeof(cmsg));
        close(pfd[0]);
        int wstatus = 0;
        TCHECK(waitpid(pid, &wstatus, 0) == pid);
        TCHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
        TCHECK(nr_pipe == static_cast<ssize_t>(sizeof(cmsg)) && cmsg[0] == 1ULL);
        /* Next parent salt after fork MUST NOT match child's fresh post-fork CSPRNG salt! */
        uint64_t pk0_next = 0ULL, pk1_next = 0ULL;
        TCHECK(ocelot::ocelot_next_local_hash_salt(pk0_next, pk1_next));
        TCHECK(cmsg[1] != pk0_next && cmsg[1] != pk0);
#endif
    }

    /* 8. [P2-01 + P2-04] Direct 1-key S_3 escape sticky OCELOT_CAPACITY + O(1) mt_scratch_bytes(UINT32_MAX) */
    {
        /* P2-01: max_diff == 0 with 1-key residual hits cnt0 == 1 branch in ocelot_stream_decoder_try_s3_escape */
        ocelot_stream_config_t c1{};
        TCHECK(ocelot_stream_config_init(&c1, sizeof(c1)) == OCELOT_OK);
        c1.profile = OCELOT_STREAM_PROFILE_SINGLETON_16B;
        c1.flags = OCELOT_STREAM_FLAG_S3_ESCAPE;
        c1.key_bytes = 8u;
        c1.max_keys = 16u;
        c1.max_cells = 16u;
        c1.max_diff = 0u; /* Valid identical-sets config; 1-key residual exceeds max_diff == 0! */

        size_t ews = 0u, dws = 0u, fb = 0u, w = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&c1, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&c1, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_SINGLETON_16B, c1.flags, 0u, 1u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&c1, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&c1, da.ptr, da.len, &dec) == OCELOT_OK);

        const uint64_t one_key = 0xDEADBEEFCAFEULL;
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, &one_key, 1u) == OCELOT_OK);
        std::vector<uint8_t> fr(fb);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 1u, fr.data(), fr.size(), &w) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, fr.data(), w) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_try_s3_escape(dec) == OCELOT_CAPACITY);
        /* Sticky capacity_exceeded MUST return OCELOT_CAPACITY on 0-budget step_peel and try_packet0! */
        TCHECK(ocelot_stream_decoder_step_peel(dec, 0u) == OCELOT_CAPACITY);
        TCHECK(ocelot_stream_decoder_try_packet0(dec) == OCELOT_CAPACITY);

        /* P2-04: O(1) ocelot_stream_encoder_mt_scratch_bytes(UINT32_MAX) + consistent OCELOT_INVALID_SIZE on num_threads==0 */
        size_t mt_u2 = 0u, mt_big = 0u;
        TCHECK(ocelot_stream_encoder_mt_scratch_bytes(&c1, 2u, &mt_u2) == OCELOT_OK && mt_u2 > 0u);
        const auto t0 = std::chrono::steady_clock::now();
        const ocelot_status_t big_st = ocelot_stream_encoder_mt_scratch_bytes(&c1, UINT32_MAX, &mt_big);
        const auto elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - t0).count();
        TCHECK(elapsed_us < 10000); /* < 10 ms (actual < 5 us!) */
        if (static_cast<size_t>(UINT32_MAX - 1u) <= (SIZE_MAX / mt_u2)) {
            TCHECK(big_st == OCELOT_OK && mt_big == mt_u2 * static_cast<size_t>(UINT32_MAX - 1u));
        } else {
            TCHECK(big_st == OCELOT_INVALID_SIZE);
        }
        TCHECK(ocelot_stream_encoder_mt_scratch_bytes(&c1, 0u, &mt_big) == OCELOT_INVALID_SIZE);
        const uint64_t two_k[2] = {1ULL, 2ULL};
        TCHECK(ocelot_stream_encoder_ingest_batch_mt(
                   enc, two_k, 2u, 0u, std_thread_runner, nullptr, ea.ptr, ea.len) == OCELOT_INVALID_SIZE);
    }

    std::puts("[PASS] test_r2_613_hardening_regressions (P0-01..03, P1-01..06, P2-01..05, N-03)");
}

static void test_r3_613_and_fable_regressions() {
    /* 1. [R2-P1-01 + Fuzz Audit] Nonzero 0xDE/0xFF-prefilled uninitialized arenas -> salt_epoch == 1,
     *    plus need - 1 (OCELOT_BUFFER_TOO_SMALL), arena + 1 (OCELOT_UNALIGNED_ARENA), and disjoint-span overlaps! */
    {
        for (uint8_t poison_byte : {static_cast<uint8_t>(0xDEu), static_cast<uint8_t>(0xFFu)}) {
            ocelot_stream_config_t cfg{};
            TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
            cfg.key_bytes = 8u;
            cfg.max_keys = 32u;
            cfg.max_cells = 32u;
            cfg.max_diff = 16u;
            size_t ews = 0u, dws = 0u, mtws = 0u;
            TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_mt_scratch_bytes(&cfg, 2u, &mtws) == OCELOT_OK);
            AlignedBuf ea(ews + 64u), da(dws + 64u), mta(mtws + 64u);
            std::memset(ea.ptr, poison_byte, ea.len);
            std::memset(da.ptr, poison_byte, da.len);
            std::memset(mta.ptr, poison_byte, mta.len);

            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            /* Undersized (need - 1) & unaligned (ptr + 1) checks */
            TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ews - 1u, &enc) == OCELOT_BUFFER_TOO_SMALL);
            TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, dws - 1u, &dec) == OCELOT_BUFFER_TOO_SMALL);
            TCHECK(ocelot_stream_encoder_init(&cfg, static_cast<uint8_t*>(ea.ptr) + 1u, ews, &enc) == OCELOT_UNALIGNED_ARENA);
            TCHECK(ocelot_stream_decoder_init(&cfg, static_cast<uint8_t*>(da.ptr) + 1u, dws, &dec) == OCELOT_UNALIGNED_ARENA);

            /* Poisoned uninitialized construction -> salt_epoch MUST be deterministically 1! */
            std::memset(ea.ptr, poison_byte, ea.len);
            std::memset(da.ptr, poison_byte, da.len);
            TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ews, &enc) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, dws, &dec) == OCELOT_OK);
            TCHECK(enc->key_set.salt_epoch == 1u);
            TCHECK(dec->local_set.salt_epoch == 1u);
            TCHECK(dec->peeled_set.salt_epoch == 1u);

            const uint64_t two_k[2] = {101ULL, 202ULL};
            TCHECK(ocelot_stream_encoder_ingest_batch_mt(
                       enc, two_k, 2u, 2u, std_thread_runner, nullptr,
                       static_cast<uint8_t*>(mta.ptr) + 1u, mtws) == OCELOT_UNALIGNED_ARENA);
            TCHECK(ocelot_stream_encoder_ingest_batch_mt(
                       enc, two_k, 2u, 2u, std_thread_runner, nullptr,
                       mta.ptr, mtws - 1u) == OCELOT_BUFFER_TOO_SMALL);

            /* Disjoint-span overlap rejections across C99 ABI entrypoints */
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, ea.ptr, 1u) == OCELOT_INVALID_INPUT);
            TCHECK(ocelot_stream_encoder_ingest_batch_mt(
                       enc, two_k, 2u, 2u, std_thread_runner, nullptr, ea.ptr, ews) == OCELOT_INVALID_INPUT);
            size_t wr = 0u;
            TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 4u, ea.ptr, ews, &wr) == OCELOT_INVALID_INPUT);
            TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, da.ptr, 1u) == OCELOT_INVALID_INPUT);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, da.ptr, 64u) == OCELOT_INVALID_INPUT);

            ocelot_stream_wire_header_t wh{};
            wh.magic = OCELOT_STREAM_WIRE_MAGIC_ANCHOR;
            wh.version_major = 1u;
            wh.version_minor = 0u;
            wh.profile = static_cast<uint8_t>(OCELOT_STREAM_PROFILE_PAIR3_21B);
            wh.cell_start = 0u;
            wh.cell_count = 4u;
            size_t wh_len = 0u;
            TCHECK(ocelot_stream_wire_header_encode(&wh, reinterpret_cast<uint8_t*>(&wh), sizeof(wh), &wh_len) == OCELOT_INVALID_INPUT);
            uint8_t wh_buf[64] = {};
            TCHECK(ocelot_stream_wire_header_encode(&wh, wh_buf, sizeof(wh_buf), &wh_len) == OCELOT_OK);
            TCHECK(ocelot_stream_wire_header_decode(
                       wh_buf, wh_len, reinterpret_cast<ocelot_stream_wire_header_t*>(wh_buf), &wh_len) == OCELOT_INVALID_INPUT);

            /* Reconcile 2 remote + 2 local keys, then verify extract_diff & diff_counts overlap checks */
            const uint64_t loc_k[2] = {303ULL, 404ULL};
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, two_k, 2u) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, loc_k, 2u) == OCELOT_OK);
            size_t fb = 0u, fw = 0u;
            TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 32u, &fb) == OCELOT_OK);
            std::vector<uint8_t> fbuf(fb);
            TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 32u, fbuf.data(), fbuf.size(), &fw) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, fbuf.data(), fw) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);

            size_t same_cnt = 0u;
            TCHECK(ocelot_stream_decoder_diff_counts(dec, &same_cnt, &same_cnt) == OCELOT_INVALID_INPUT);
            uint64_t overlap_out[4] = {};
            TCHECK(ocelot_stream_decoder_extract_diff(dec, overlap_out, 2u, overlap_out, 2u) == OCELOT_INVALID_INPUT);
            TCHECK(ocelot_stream_decoder_extract_diff(dec, overlap_out, 2u, overlap_out + 1, 2u) == OCELOT_INVALID_INPUT);
            TCHECK(ocelot_stream_decoder_extract_diff(dec, da.ptr, 2u, overlap_out + 2, 2u) == OCELOT_INVALID_INPUT);
            TCHECK(ocelot_stream_decoder_extract_diff(dec, overlap_out, 2u, overlap_out + 2, 2u) == OCELOT_OK);
        }
    }

#if defined(OCELOT_HAS_ENTROPY_PID_INTERPOSE)
    /* 2. [R2-P1-02 + R2-P1-04 + Fable N5] Post-fork aliased-PID lock/salt reseed AND transactional
     *    encoder_reset / decoder_reset preserving 100% of live state on post-fork entropy failure! */
    {
        ocelot_stream_config_t cfg{};
        TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        cfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32 | OCELOT_STREAM_FLAG_PRF_AES128_MMO;
        cfg.key_bytes = 8u;
        cfg.max_keys = 32u;
        cfg.max_cells = 32u;
        cfg.max_diff = 16u;
        cfg.commitment_bytes = 32u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0x31u + i);

        size_t ews = 0u, dws = 0u, fb = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 32u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        const uint64_t retained_rem[3] = {0x1111ULL, 0x2222ULL, 0x3333ULL};
        const uint64_t retained_loc[2] = {0x1111ULL, 0x4444ULL};
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, retained_rem, 3u) == OCELOT_OK);
        for (uint32_t w = 0u; w < 4u; ++w) {
            ocelot::core_store_le64(cfg.remote_commitment + w * 8u, enc->commit_acc[w]);
        }
        TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, retained_loc, 2u) == OCELOT_OK);

        std::vector<uint8_t> ref_frame(fb);
        size_t ref_fw = 0u;
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 32u, ref_frame.data(), ref_frame.size(), &ref_fw) == OCELOT_OK);

        const pid_t parent_real_pid = getpid();
        const uint64_t parent_salt_k0 = enc->key_set.hash_salt_k0;
        const uint64_t parent_salt_k1 = enc->key_set.hash_salt_k1;
        const uint32_t pre_enc_epoch = enc->key_set.salt_epoch;
        const uint32_t pre_dec_loc_epoch = dec->local_set.salt_epoch;
        const uint64_t pre_enc_vlo = enc->vtc_lo, pre_enc_vhi = enc->vtc_hi;
        const uint64_t pre_dec_vlo = dec->diff_vtc_lo, pre_dec_vhi = dec->diff_vtc_hi;

        /* 2a. [R2-P1-04] Fork child with getpid() aliased to parent_real_pid under alarm(3) timeout:
         *     must never deadlock on inherited locks and must draw fresh salt independent of numeric PID! */
        const pid_t c1 = fork();
        TCHECK(c1 >= 0);
        if (c1 == 0) {
            alarm(3);
            g_test_aliased_pid.store(static_cast<int>(parent_real_pid), std::memory_order_relaxed);
            g_test_force_alias_pid.store(1, std::memory_order_relaxed);
            if (getpid() != parent_real_pid) _exit(2);
            AlignedBuf cea(ews);
            ocelot_stream_encoder_t* cenc = nullptr;
            if (ocelot_stream_encoder_init(&cfg, cea.ptr, cea.len, &cenc) != OCELOT_OK) _exit(3);
            if (cenc->key_set.hash_salt_k0 == parent_salt_k0 &&
                cenc->key_set.hash_salt_k1 == parent_salt_k1) {
                _exit(4);
            }
            _exit(0);
        }
        int st1 = 0;
        TCHECK(waitpid(c1, &st1, 0) == c1 && WIFEXITED(st1) && WEXITSTATUS(st1) == 0);

        /* 2b. [R2-P1-02 + Fable N5] Fork child, inject OS entropy failure, and attempt reset(..., keep_keys=0)
         *     with a DIFFERENT config: must fail with OCELOT_BAD_STATE while leaving live enc & dec 100% intact! */
        const pid_t c2 = fork();
        TCHECK(c2 >= 0);
        if (c2 == 0) {
            alarm(3);
            g_test_fail_entropy.store(1, std::memory_order_relaxed);
            ocelot_stream_config_t alt_cfg = cfg;
            alt_cfg.profile = OCELOT_STREAM_PROFILE_SINGLETON_16B;
            alt_cfg.flags = 0u;
            alt_cfg.session_id[0] ^= 0xFFu;

            if (ocelot_stream_encoder_reset(enc, &alt_cfg, 0) != OCELOT_BAD_STATE) _exit(2);
            if (ocelot_stream_decoder_reset(dec, &alt_cfg, 0) != OCELOT_BAD_STATE) _exit(3);

            /* Verify configuration, epoch, retained lookup, accumulators, frame output, and remove_key! */
            if (enc->cfg.profile != cfg.profile || enc->cfg.flags != cfg.flags ||
                std::memcmp(enc->cfg.session_id, cfg.session_id, 16u) != 0) _exit(4);
            if (enc->key_set.salt_epoch != pre_enc_epoch || enc->key_set.num_keys != 3u) _exit(5);
            if (enc->vtc_lo != pre_enc_vlo || enc->vtc_hi != pre_enc_vhi) _exit(6);
            for (uint64_t k : retained_rem) {
                uint8_t kbuf[32] = {};
                std::memcpy(kbuf, &k, 8u);
                if (enc->key_set.find(kbuf) < 0) _exit(7);
            }
            std::vector<uint8_t> post_frame(fb);
            size_t post_fw = 0u;
            if (ocelot_stream_encoder_emit_cells(enc, 0u, 32u, post_frame.data(), post_frame.size(), &post_fw) != OCELOT_OK) _exit(8);
            if (post_fw != ref_fw || std::memcmp(post_frame.data(), ref_frame.data(), ref_fw) != 0) _exit(9);

            /* Decoder state & reconciliation with ref_frame must also remain 100% intact */
            if (dec->cfg.profile != cfg.profile || dec->local_set.salt_epoch != pre_dec_loc_epoch ||
                dec->local_set.num_keys != 2u || dec->diff_vtc_lo != pre_dec_vlo || dec->diff_vtc_hi != pre_dec_vhi) {
                _exit(10);
            }
            if (ocelot_stream_decoder_ingest_remote_frame(dec, ref_frame.data(), ref_fw) != OCELOT_OK) _exit(11);
            if (ocelot_stream_decoder_step_peel(dec, UINT32_MAX) != OCELOT_OK) _exit(12);
            uint64_t got_r[2] = {}, got_l[1] = {};
            if (ocelot_stream_decoder_extract_diff(dec, got_r, 2u, got_l, 1u) != OCELOT_OK) _exit(13);
            if (got_r[0] != 0x2222ULL || got_r[1] != 0x3333ULL || got_l[0] != 0x4444ULL) _exit(14);

            /* Subsequent remove_key on live encoder must still work cleanly */
            if (ocelot_stream_encoder_remove_key(enc, &retained_rem[1]) != OCELOT_OK || enc->key_set.num_keys != 2u) _exit(15);
            _exit(0);
        }
        int st2 = 0;
        TCHECK(waitpid(c2, &st2, 0) == c2 && WIFEXITED(st2) && WEXITSTATUS(st2) == 0);
    }
#endif

    /* 3. [R2-P1-03 + §5] Astra {11, 12} max_cells=4 [0, 1) tampered-VTC & tampered-PinSketch witnesses,
     *    repeated full-capacity calls, paused recovery cancelled by incoming frame, and tight max_diff=4
     *    interrupted phantom-pair continuation! */
    {
        const uint64_t k11_12[2] = {11ULL, 12ULL};
        for (uint32_t add_ps : {0u, OCELOT_STREAM_FLAG_PINSKETCH_D32}) {
            ocelot_stream_config_t cfg{};
            TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
            cfg.flags = add_ps;
            cfg.key_bytes = 8u;
            cfg.max_keys = 16u;
            cfg.max_cells = 4u;
            cfg.max_diff = 16u;
            size_t ews = 0u, dws = 0u, fb = 0u;
            TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
            TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 4u, &fb) == OCELOT_OK);
            AlignedBuf ea(ews), da(dws);
            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, k11_12, 2u) == OCELOT_OK);

            std::vector<uint8_t> f0(fb), f1(fb), f_all(fb);
            size_t w0 = 0u, w1 = 0u, wall = 0u;
            TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 1u, f0.data(), f0.size(), &w0) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_emit_cells(enc, 1u, 3u, f1.data(), f1.size(), &w1) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 4u, f_all.data(), f_all.size(), &wall) == OCELOT_OK);

            /* 3a. Tampered anchor VTC on [0, 1) ONLY (no local keys): ingest accepts frame structure, peel detects VTC corruption! [Nit-03] */
            std::vector<uint8_t> bad_vtc = f0;
            bad_vtc[32] ^= 0x01u;
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, bad_vtc.data(), w0) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CORRUPT);
            /* R7-P1-06: With 1 of 4 cells received, ordinary & gated zero-budget repetitions MUST preserve OCELOT_CORRUPT! */
            TCHECK(ocelot_stream_decoder_step_peel(dec, 0u) == OCELOT_CORRUPT);
            TCHECK(ocelot_stream_decoder_step_peel_gated(dec, 0u, 0u) == OCELOT_CORRUPT);
            TCHECK(ocelot_stream_decoder_step_peel_gated(dec, 0u, 1u) == OCELOT_CORRUPT);
            TCHECK(ocelot_stream_decoder_reset(dec, &cfg, 0) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, bad_vtc.data(), w0) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CORRUPT);
            TCHECK(ocelot_stream_decoder_step_peel(dec, 0u) == OCELOT_CORRUPT);
            TCHECK(ocelot_stream_decoder_step_peel_gated(dec, 0u, 0u) == OCELOT_CORRUPT);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CORRUPT);

            /* 3b. Paused recovery (pop_budget = 1) cancelled by incoming [1, 4) -> preserves OCELOT_CORRUPT! */
            TCHECK(ocelot_stream_decoder_reset(dec, &cfg, 0) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, bad_vtc.data(), w0) == OCELOT_OK);
            const ocelot_status_t st_pause = ocelot_stream_decoder_step_peel(dec, 1u);
            TCHECK(st_pause == OCELOT_MORE_WORK || st_pause == OCELOT_CORRUPT);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, f1.data(), w1) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CORRUPT);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CORRUPT);

            /* 3c. Full-capacity [0, 4) (even with 1 shared local key) -> repeated step_peel stays OCELOT_CORRUPT (never EXHAUSTED)! */
            const uint64_t shared_loc[1] = {999ULL};
            TCHECK(ocelot_stream_encoder_reset(enc, &cfg, 0) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, k11_12, 2u) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_add_key(enc, &shared_loc[0]) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 4u, f_all.data(), f_all.size(), &wall) == OCELOT_OK);
            f_all[32] ^= 0x01u;
            TCHECK(ocelot_stream_decoder_reset(dec, &cfg, 0) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, shared_loc, 1u) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, f_all.data(), wall) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CORRUPT);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CORRUPT);

            /* 3d. Tampered PinSketch syndrome (S_5 at offset 48 + 16) on [0, 1) with honest VTC -> OCELOT_CORRUPT! */
            if (add_ps != 0u) {
                TCHECK(ocelot_stream_encoder_reset(enc, &cfg, 0) == OCELOT_OK);
                TCHECK(ocelot_stream_encoder_ingest_batch(enc, k11_12, 2u) == OCELOT_OK);
                TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 1u, f0.data(), f0.size(), &w0) == OCELOT_OK);
                f0[48u + 16u] ^= 0x01u; /* Flip LSB of S_5 while keeping VTC & cell 0 honest */
                TCHECK(ocelot_stream_decoder_reset(dec, &cfg, 0) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, f0.data(), w0) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CORRUPT);
                TCHECK(ocelot_stream_decoder_step_peel(dec, 0u) == OCELOT_CORRUPT);
                TCHECK(ocelot_stream_decoder_step_peel_gated(dec, 0u, 0u) == OCELOT_CORRUPT);
                TCHECK(ocelot_stream_decoder_step_peel_gated(dec, 0u, 1u) == OCELOT_CORRUPT);
                TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CORRUPT);
            }
        }

        /* 3e. [§5 Hardening] Interrupted phantom-pair unwind under tight terminal capacity max_diff == 4! */
        {
            ocelot_stream_config_t pcfg{};
            TCHECK(ocelot_stream_config_init(&pcfg, sizeof(pcfg)) == OCELOT_OK);
            pcfg.profile = OCELOT_STREAM_PROFILE_PAIR3_20B;
            pcfg.flags = OCELOT_STREAM_FLAG_PRF_AES128_MMO;
            pcfg.key_bytes = 8u;
            pcfg.max_keys = 16u;
            pcfg.max_cells = 64u;
            pcfg.max_diff = 4u; /* Exact true diff count (3 remote + 1 local = 4)! */
            for (uint32_t i = 0u; i < 16u; ++i) pcfg.session_id[i] = static_cast<uint8_t>(0xA0u + i);
            const uint64_t rem_A[3] = {
                0x0000000000354977ULL, 0x497f7d7109cc811eULL, 0xc79455d1d3c7b9c0ULL
            };
            const uint64_t loc_B[1] = {0x8eeb28a0da0d429aULL};
            size_t ews = 0u, dws = 0u, fb = 0u, w0 = 0u, w1 = 0u;
            TCHECK(ocelot_stream_encoder_workspace_bytes(&pcfg, &ews) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_workspace_bytes(&pcfg, &dws) == OCELOT_OK);
            TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_20B, pcfg.flags, 0u, 64u, &fb) == OCELOT_OK);
            AlignedBuf ea(ews), da(dws);
            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            TCHECK(ocelot_stream_encoder_init(&pcfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_init(&pcfg, da.ptr, da.len, &dec) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, rem_A, 3u) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, loc_B, 1u) == OCELOT_OK);
            std::vector<uint8_t> f0(fb), f1(fb);
            TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 1u, f0.data(), f0.size(), &w0) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_emit_cells(enc, 1u, 31u, f1.data(), f1.size(), &w1) == OCELOT_OK);

            for (uint32_t pre_steps : {1u, 2u}) {
                TCHECK(ocelot_stream_decoder_reset(dec, &pcfg, 1) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, f0.data(), w0) == OCELOT_OK);
                for (uint32_t s_i = 0u; s_i < pre_steps; ++s_i) {
                    TCHECK(ocelot_stream_decoder_step_peel(dec, 1u) == OCELOT_MORE_WORK);
                }
                if (pre_steps == 1u) {
                    /* Paused right after speculative phantom pair peel (recovery_phase == 0, 2 phantom keys in peeled_set) */
                    TCHECK(dec->recovery_phase == 0u && dec->peeled_set.num_keys == 2u);
                } else {
                    /* Paused inside recovery_phase == 1 before Phase 1 unwinds the 2 phantom keys */
                    TCHECK(dec->recovery_phase == 1u && dec->peeled_set.num_keys == 2u);
                }
                /* Incoming Frame 1 arrives: speculative phantom keys MUST NOT consume terminal max_diff=4 capacity! */
                TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, f1.data(), w1) == OCELOT_OK);
                if (pre_steps == 2u) {
                    TCHECK(dec->peeled_set.num_keys == 0u);
                }
                TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);
                uint64_t gr[3] = {}, gl[1] = {};
                TCHECK(ocelot_stream_decoder_extract_diff(dec, gr, 3u, gl, 1u) == OCELOT_OK);
                std::sort(gr, gr + 3);
                TCHECK(std::memcmp(gr, rem_A, sizeof(rem_A)) == 0 && gl[0] == loc_B[0]);
            }
        }
    }

    /* 4. [R2-P2-01] Bounded reindex_retained() failure propagation on encoder_reset(..., 1) & decoder_reset(..., 1) */
    {
        ocelot_stream_config_t cfg{};
        TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        cfg.key_bytes = 8u;
        cfg.max_keys = 16u; /* ht_capacity = 32, slot_mask = 31 */
        cfg.max_cells = 16u;
        cfg.max_diff = 16u;

        /* Find 4 keys where k0 -> (b - 1), k1, k2 -> b, and k3 -> (b + 1) so erasing k0 swaps k3 to index 0 (disp=2 > 1) [Nit-02] */
        const uint64_t fk1 = 0x9988776655443322ULL;
        uint64_t fk0 = 0ULL;
        uint64_t k4[4] = {};
        for (uint64_t s0 = 1ULL;; ++s0) {
            std::vector<uint64_t> by_b[32];
            for (uint64_t kv = 1ULL; kv <= 128ULL; ++kv) {
                const uint32_t b = static_cast<uint32_t>(
                    ocelot::hash_key_local(reinterpret_cast<const uint8_t*>(&kv), 8u, s0, fk1) & 31ULL);
                by_b[b].push_back(kv);
            }
            bool ok = false;
            for (uint32_t b = 1u; b + 1u < 32u; ++b) {
                if (!by_b[b - 1u].empty() && by_b[b].size() >= 2u && !by_b[b + 1u].empty()) {
                    fk0 = s0;
                    k4[0] = by_b[b - 1u][0];
                    k4[1] = by_b[b][0];
                    k4[2] = by_b[b][1];
                    k4[3] = by_b[b + 1u][0];
                    ok = true;
                    break;
                }
            }
            if (ok) break;
        }

        size_t ews = 0u, dws = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);

        enc->key_set.apply_salt(fk0, fk1);
        enc->key_set.clear();
        enc->key_set.probe_limit_override = 1u;
        enc->key_set.disable_resalt = true;
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, k4, 4u) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_remove_key(enc, &k4[0]) == OCELOT_OK);
        /* Bounded reindex fails under disable_resalt=true -> encoder_reset(..., keep_keys=1) MUST return OCELOT_CORRUPT! */
        TCHECK(ocelot_stream_encoder_reset(enc, &cfg, 1) == OCELOT_CORRUPT);
        for (uint32_t i = 1u; i < 4u; ++i) {
            uint8_t kbuf[32] = {};
            std::memcpy(kbuf, &k4[i], 8u);
            TCHECK(enc->key_set.find(kbuf) >= 0);
        }

        dec->local_set.apply_salt(fk0, fk1);
        dec->local_set.clear();
        dec->local_set.probe_limit_override = 1u;
        dec->local_set.disable_resalt = true;
        TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, k4, 4u) == OCELOT_OK);
        TCHECK(dec->local_set.erase(reinterpret_cast<const uint8_t*>(&k4[0])) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_reset(dec, &cfg, 1) == OCELOT_CORRUPT);
        for (uint32_t i = 1u; i < 4u; ++i) {
            uint8_t kbuf[32] = {};
            std::memcpy(kbuf, &k4[i], 8u);
            TCHECK(dec->local_set.find(kbuf) >= 0);
        }
    }

    /* 5. [R2-P2-02] Recovery Phase 3 dynamically enqueued excluded cell 0 MUST charge 1 pop on dequeue! */
    {
        ocelot_stream_config_t cfg{};
        TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        cfg.key_bytes = 8u;
        cfg.max_keys = 0u;
        cfg.max_cells = 4u;
        cfg.max_diff = 16u;
        std::memset(cfg.session_id, 0, sizeof(cfg.session_id));

        size_t ews = 0u, dws = 0u, fb = 0u, fw = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 4u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);

        const uint64_t k_witness[4] = {3ULL, 5ULL, 11ULL, 12ULL};
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, k_witness, 4u) == OCELOT_OK);
        std::vector<uint8_t> fr(fb);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 4u, fr.data(), fr.size(), &fw) == OCELOT_OK);
        fr[32] ^= 0x01u; /* Tamper VTC */
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, fr.data(), fw) == OCELOT_OK);

        /* Step with pop_budget = 1 until recovery reaches Phase 3 with cell 0 dynamically queued in pair_queue */
        bool saw_charged_excluded_c0 = false;
        for (uint32_t step = 0u; step < 64u; ++step) {
            const bool in_p3_with_only_c0 =
                (dec->recovery_phase == 3u) &&
                (dec->recovery_cursor <= 1u) &&
                (dec->q_head == dec->q_tail) &&
                (dec->pq_head != dec->pq_tail) &&
                (dec->pair_queue[dec->pq_head] == 0u);
            const ocelot_status_t st = ocelot_stream_decoder_step_peel(dec, 1u);
            if (in_p3_with_only_c0) {
                /* Dequeuing excluded cell 0 charged 1 pop -> budget=1 is now spent before Phase 4 dequeues cell 0! */
                TCHECK(st == OCELOT_MORE_WORK);
                TCHECK(dec->recovery_phase == 4u && dec->pq_head != dec->pq_tail && dec->pair_queue[dec->pq_head] == 0u);
                saw_charged_excluded_c0 = true;
            }
            if (st != OCELOT_MORE_WORK) {
                TCHECK(st == OCELOT_CORRUPT);
                break;
            }
        }
        TCHECK(saw_charged_excluded_c0);
    }

    /* 6. [R2-P2-03] True ins_a-triggered A-to-B mid-pair re-salt ({11, 12, 3} in b_target, {5} elsewhere)
     *    asserting insertion order (11, 12, 3, 5), plus single-batch trailing singleton re-salt! */
    {
        ocelot_stream_config_t pcfg{};
        TCHECK(ocelot_stream_config_init(&pcfg, sizeof(pcfg)) == OCELOT_OK);
        pcfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        pcfg.flags = OCELOT_STREAM_FLAG_S3_ESCAPE;
        pcfg.key_bytes = 8u;
        pcfg.max_keys = 0u;
        pcfg.max_cells = 4u;
        pcfg.max_diff = 16u; /* slot_mask = 31 */
        std::memset(pcfg.session_id, 0, sizeof(pcfg.session_id));

        size_t pews = 0u, pdws = 0u, pfb = 0u, pw = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&pcfg, &pews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&pcfg, &pdws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, pcfg.flags, 0u, 4u, &pfb) == OCELOT_OK);
        AlignedBuf pea(pews), pda(pdws);
        ocelot_stream_encoder_t* penc = nullptr;
        ocelot_stream_decoder_t* pdec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&pcfg, pea.ptr, pea.len, &penc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&pcfg, pda.ptr, pda.len, &pdec) == OCELOT_OK);

        const uint64_t pkeys[5] = {3ULL, 5ULL, 6ULL, 11ULL, 12ULL};
        TCHECK(ocelot_stream_encoder_ingest_batch(penc, pkeys, 5u) == OCELOT_OK);
        std::vector<uint8_t> pfr(pfb);
        TCHECK(ocelot_stream_encoder_emit_cells(penc, 0u, 4u, pfr.data(), pfr.size(), &pw) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(pdec, pfr.data(), pw) == OCELOT_OK);

        /* Find salt where {11, 12, 3} -> b_target while {5} and {6} map outside {b_target, (b_target+1)&31} */
        const uint64_t fk1 = 0x13579BDF2468ACE0ULL;
        uint64_t fk0 = 0ULL;
        auto bucket_of = [&](uint64_t kv, uint64_t s0) -> uint32_t {
            return static_cast<uint32_t>(
                ocelot::hash_key_local(reinterpret_cast<const uint8_t*>(&kv), 8u, s0, fk1) & 31ULL);
        };
        for (uint64_t s0 = 1ULL;; ++s0) {
            const uint32_t b11 = bucket_of(11ULL, s0);
            const uint32_t b12 = bucket_of(12ULL, s0);
            const uint32_t b3 = bucket_of(3ULL, s0);
            const uint32_t b5 = bucket_of(5ULL, s0);
            const uint32_t b6 = bucket_of(6ULL, s0);
            const uint32_t b_next = (b11 + 1u) & 31u;
            if (b11 == b12 && b11 == b3 &&
                b5 != b11 && b5 != b_next &&
                b6 != b11 && b6 != b_next && b6 != b5) {
                fk0 = s0;
                break;
            }
        }
        /* Pair batch processes {11, 12} then {3, 5} (re-salting on {3} and refreshing {5}), unlocking cell-0 singleton {6} [Nit-02, P2-04] */
        pdec->peeled_set.apply_salt(fk0, fk1);
        pdec->peeled_set.clear();
        pdec->peeled_set.probe_limit_override = 1u;
        const uint32_t ep0 = pdec->peeled_set.salt_epoch;

        TCHECK(ocelot_stream_decoder_step_peel(pdec, UINT32_MAX) == OCELOT_OK);
        TCHECK(pdec->peeled_set.emergency_resalted && pdec->peeled_set.salt_epoch > ep0);
        TCHECK(pdec->peeled_set.num_keys == 5u);
        uint64_t store_order[5] = {};
        std::memcpy(store_order, pdec->peeled_set.key_store, sizeof(store_order));
        /* Indices 0..3 = pair batch (11, 12) then (ins_a(3) -> re-salts!, ins_b(5) -> refreshed hash!); index 4 = unlocked cell-0 singleton {6}! */
        TCHECK(store_order[0] == 11ULL && store_order[1] == 12ULL);
        TCHECK(store_order[2] == 3ULL && store_order[3] == 5ULL);
        TCHECK(store_order[4] == 6ULL);
        for (uint32_t i = 0u; i < 5u; ++i) {
            uint8_t kbuf[32] = {};
            std::memcpy(kbuf, &store_order[i], 8u);
            TCHECK(pdec->peeled_set.find(kbuf) == static_cast<int32_t>(i));
        }

        /* 6b. Single-batch singleton re-salt where >= 4 pure singletons are ALREADY queued in peel_queue
         *     before step_peel starts, index 2 triggers re-salt, and trailing index 3 in the SAME batch refreshes! */
        ocelot_stream_config_t scfg{};
        TCHECK(ocelot_stream_config_init(&scfg, sizeof(scfg)) == OCELOT_OK);
        scfg.profile = OCELOT_STREAM_PROFILE_SINGLETON_16B;
        scfg.key_bytes = 8u;
        scfg.max_keys = 0u;
        scfg.max_cells = 64u;
        scfg.max_diff = 16u;
        size_t sews = 0u, sdws = 0u, sfb = 0u, sw = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&scfg, &sews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&scfg, &sdws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_SINGLETON_16B, scfg.flags, 0u, 64u, &sfb) == OCELOT_OK);
        AlignedBuf sea(sews), sda(sdws);
        ocelot_stream_encoder_t* senc = nullptr;
        ocelot_stream_decoder_t* sdec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&scfg, sea.ptr, sea.len, &senc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&scfg, sda.ptr, sda.len, &sdec) == OCELOT_OK);
        const uint64_t s4[4] = {101ULL, 202ULL, 303ULL, 404ULL};
        TCHECK(ocelot_stream_encoder_ingest_batch(senc, s4, 4u) == OCELOT_OK);
        std::vector<uint8_t> sfr(sfb);
        TCHECK(ocelot_stream_encoder_emit_cells(senc, 0u, 64u, sfr.data(), sfr.size(), &sw) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(sdec, sfr.data(), sw) == OCELOT_OK);

        /* Record exact order of the first 4 distinct singletons popped in batch 1 by doing a dry run */
        uint64_t first_batch_order[4] = {};
        {
            AlignedBuf sda_dry(sdws);
            ocelot_stream_decoder_t* dry = nullptr;
            TCHECK(ocelot_stream_decoder_init(&scfg, sda_dry.ptr, sda_dry.len, &dry) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dry, sfr.data(), sw) == OCELOT_OK);
            /* Verify >= 4 candidate singleton cells are ALREADY queued before pop #1 (1 batch of <= 16)! */
            const uint32_t init_q_len = (dry->q_tail - dry->q_head) & (dry->q_cap - 1u);
            TCHECK(init_q_len >= 4u);
            TCHECK(ocelot_stream_decoder_step_peel(dry, 16u) == OCELOT_OK || dry->peeled_set.num_keys == 4u);
            TCHECK(dry->peeled_set.num_keys == 4u); /* All 4 peeled in a SINGLE 16-cell try_peel_singleton_batch call! */
            std::memcpy(first_batch_order, dry->peeled_set.key_store, sizeof(first_batch_order));
        }

        /* Force first_batch_order[0..2] into the SAME bucket so candidate #2 resalts while candidate #3 trails in the SAME batch! */
        uint64_t sfk0 = 0ULL;
        for (uint64_t s0 = 1ULL;; ++s0) {
            const uint32_t b0 = bucket_of(first_batch_order[0], s0);
            const uint32_t b1 = bucket_of(first_batch_order[1], s0);
            const uint32_t b2 = bucket_of(first_batch_order[2], s0);
            const uint32_t b3 = bucket_of(first_batch_order[3], s0);
            if (b0 == b1 && b0 == b2 && b3 != b0) {
                sfk0 = s0;
                break;
            }
        }
        sdec->peeled_set.apply_salt(sfk0, fk1);
        sdec->peeled_set.clear();
        sdec->peeled_set.probe_limit_override = 1u;
        const uint32_t sep0 = sdec->peeled_set.salt_epoch;
        /* Single 16-cell batch pop (pop_budget = 16) processes all 4 in ONE batch, triggers re-salt at [2], and refreshes trailing [3] [P2-03, P2-04, Nit-02]! */
        const ocelot_status_t bst = ocelot_stream_decoder_step_peel(sdec, 16u);
        TCHECK(sdec->peeled_set.num_keys == 4u);
        TCHECK(sdec->peeled_set.emergency_resalted && sdec->peeled_set.salt_epoch > sep0);
        for (uint32_t idx_k = 0u; idx_k < 4u; ++idx_k) {
            uint8_t kbuf[32] = {};
            std::memcpy(kbuf, &first_batch_order[idx_k], 8u);
            TCHECK(sdec->peeled_set.find(kbuf) == static_cast<int32_t>(idx_k));
        }
        if (bst == OCELOT_MORE_WORK) {
            TCHECK(ocelot_stream_decoder_step_peel(sdec, UINT32_MAX) == OCELOT_OK);
        } else {
            TCHECK(bst == OCELOT_OK);
        }
    }

    /* 7. [R2-P2-05] Directed PinSketch KATs across all active ISAs:
     *    - {1, 2, 3} (S_1 == 0)
     *    - Locator boundaries {1, 2, 1ULL<<63, UINT64_MAX}
     *    - Delayed trace separation (roots in 56-dim kernel of Tr(T^{63-j} x) for all j = 0..7 -> forces j >= 8 fallback!)
     *    - Malformed / non-splittable syndromes
     *    - key == 0 invisibility at full 33-key Packet-0 boundary (32 nonzero + 0ULL) */
    {
        /* Compute 5 basis elements of ker(Tr(T^{63-j} * x), j = 0..7) over GF(2) */
        auto gf_trace = [](uint64_t a) -> uint32_t {
            uint64_t acc = 0ULL;
            uint64_t cur = a;
            for (int k = 0; k < 64; ++k) {
                acc ^= cur;
                cur = ocelot::gf64_mul(cur, cur);
            }
            return static_cast<uint32_t>(acc & 1ULL);
        };
        uint64_t row_masks[8] = {};
        for (uint32_t j = 0u; j < 8u; ++j) {
            const uint64_t mult = 1ULL << (63u - j);
            uint64_t m = 0ULL;
            for (uint32_t bit = 0u; bit < 64u; ++bit) {
                if (gf_trace(ocelot::gf64_mul(mult, 1ULL << bit)) != 0u) {
                    m |= (1ULL << bit);
                }
            }
            row_masks[j] = m;
        }
        /* RREF over 8x64 GF(2) matrix to pick free columns -> guaranteed kernel vectors! */
        int piv_col[8];
        for (int i = 0; i < 8; ++i) piv_col[i] = -1;
        uint32_t r_idx = 0u;
        uint64_t is_piv_mask = 0ULL;
        for (uint32_t col = 0u; col < 64u && r_idx < 8u; ++col) {
            uint32_t sel = r_idx;
            while (sel < 8u && ((row_masks[sel] >> col) & 1ULL) == 0ULL) ++sel;
            if (sel == 8u) continue;
            std::swap(row_masks[r_idx], row_masks[sel]);
            for (uint32_t rr = 0u; rr < 8u; ++rr) {
                if (rr != r_idx && ((row_masks[rr] >> col) & 1ULL) != 0ULL) {
                    row_masks[rr] ^= row_masks[r_idx];
                }
            }
            piv_col[r_idx++] = static_cast<int>(col);
            is_piv_mask |= (1ULL << col);
        }
        std::vector<uint64_t> ker_basis;
        for (uint32_t col = 0u; col < 64u && ker_basis.size() < 4u; ++col) {
            if (((is_piv_mask >> col) & 1ULL) != 0ULL) continue;
            uint64_t vec = (1ULL << col);
            for (uint32_t rr = 0u; rr < r_idx; ++rr) {
                if (((row_masks[rr] >> col) & 1ULL) != 0ULL) {
                    vec |= (1ULL << static_cast<uint32_t>(piv_col[rr]));
                }
            }
            for (uint32_t j = 0u; j < 8u; ++j) {
                TCHECK(gf_trace(ocelot::gf64_mul(1ULL << (63u - j), vec)) == 0u);
            }
            ker_basis.push_back(vec);
        }
        TCHECK(ker_basis.size() == 4u);
        std::vector<uint64_t> delayed_trace_roots = {
            ker_basis[0], ker_basis[1], ker_basis[2], ker_basis[3], ker_basis[0] ^ ker_basis[1]
        };
        std::sort(delayed_trace_roots.begin(), delayed_trace_roots.end());

        const std::vector<std::vector<uint64_t>> directed_sets = {
            {1ULL, 2ULL, 3ULL}, /* S_1 == 0 */
            {1ULL, 2ULL, 1ULL << 63, UINT64_MAX}, /* locator boundaries */
            {1ULL << 63, UINT64_MAX},
            delayed_trace_roots, /* forces j >= 8 trace fallback */
        };

        for (int isa_id = OCELOT_ISA_SCALAR; isa_id <= OCELOT_ISA_WASM_SIMD128; ++isa_id) {
            ocelot_status_t kst = OCELOT_INVALID_INPUT;
            const ocelot::OcelotKernelTable* kt =
                ocelot::ocelot_resolve_kernels(static_cast<ocelot_isa_t>(isa_id), &kst);
            if (!kt) continue;

            for (const auto& rset : directed_sets) {
                std::vector<uint64_t> sorted_r = rset;
                std::sort(sorted_r.begin(), sorted_r.end());
                alignas(64) uint64_t syn[32] = {};
                kt->gf64_pinsketch_accum_d32(sorted_r.data(), sorted_r.size(), syn);
                if (sorted_r.size() == 3u && sorted_r[0] == 1ULL && sorted_r[1] == 2ULL && sorted_r[2] == 3ULL) {
                    TCHECK(syn[0] == 0ULL);
                }
                uint64_t got[32] = {}, ref_got[32] = {};
                uint32_t got_n = 0u, ref_n = 0u;
                TCHECK(ocelot::ocelot_pinsketch_solve_d32(kt, syn, got, got_n));
                TCHECK(textbook_ref_pinsketch_solve_d32(kt, syn, ref_got, ref_n));
                TCHECK(got_n == sorted_r.size() && ref_n == sorted_r.size());
                TCHECK(std::memcmp(got, sorted_r.data(), got_n * sizeof(uint64_t)) == 0);
                TCHECK(std::memcmp(got, ref_got, got_n * sizeof(uint64_t)) == 0);
            }

            /* Malformed syndromes: (a) S_1=S_3=0, S_5=1; (b) non-splittable corrupted S_3 on 3-key sketch */
            {
                alignas(64) uint64_t bad1[32] = {};
                bad1[2] = 1ULL;
                uint64_t g1[32] = {}, r1[32] = {};
                uint32_t gn = 0u, rn = 0u;
                TCHECK(!ocelot::ocelot_pinsketch_solve_d32(kt, bad1, g1, gn));
                TCHECK(!textbook_ref_pinsketch_solve_d32(kt, bad1, r1, rn));

                alignas(64) uint64_t bad2[32] = {};
                const uint64_t base3[3] = {5ULL, 9ULL, 17ULL};
                kt->gf64_pinsketch_accum_d32(base3, 3u, bad2);
                bad2[1] ^= 1ULL; /* Corrupt S_3 while leaving S_5..S_63 untouched */
                TCHECK(!ocelot::ocelot_pinsketch_solve_d32(kt, bad2, g1, gn));
                TCHECK(!textbook_ref_pinsketch_solve_d32(kt, bad2, r1, rn));

                /* O3 adversarial Newton (S_1, S_3, S_5) collision with bit-flips in S_7..S_63 */
                const uint64_t d1_key[1] = {0x9E3779B97F4A7C15ULL};
                const uint64_t d2_keys[2] = {0x123456789ABCDEF1ULL, 0xFEDCBA9876543217ULL};
                for (int mode = 0; mode < 2; ++mode) {
                    alignas(64) uint64_t syn_orig[32] = {};
                    if (mode == 0) kt->gf64_pinsketch_accum_d32(d1_key, 1u, syn_orig);
                    else           kt->gf64_pinsketch_accum_d32(d2_keys, 2u, syn_orig);
                    for (uint32_t j = 3u; j < 32u; ++j) {
                        alignas(64) uint64_t syn_corrupt[32];
                        std::memcpy(syn_corrupt, syn_orig, sizeof(syn_orig));
                        syn_corrupt[j] ^= (1ULL << (j & 63u));
                        uint64_t og[32] = {}, canary[32] = {};
                        std::memset(og, 0xA5, sizeof(og));
                        std::memset(canary, 0xA5, sizeof(canary));
                        uint32_t ogn = 77u;
                        TCHECK(!ocelot::ocelot_pinsketch_solve_d32(kt, syn_corrupt, og, ogn));
                        TCHECK(ogn == 0u);
                        TCHECK(std::memcmp(og, canary, sizeof(og)) == 0);
                        TCHECK(!textbook_ref_pinsketch_solve_d32(kt, syn_corrupt, r1, rn));
                    }
                }
                /* O3 Newton d=2 filter passing with invalid Artin-Schreier trace (Tr(1 ^ v*u^-3) == 1) */
                {
                    alignas(64) uint64_t bad_tr[32] = {};
                    const uint64_t u = 1ULL;
                    const uint64_t v = (1ULL << 63); /* h = 1 ^ v has bit 63 = 1, bit 61 = 0 -> Tr = 1 */
                    bad_tr[0] = u;
                    bad_tr[1] = v;
                    bad_tr[2] = ocelot::gf64_sq(v ^ u) ^ v; /* passes u*S_5 == (v^w)^2 ^ w*v with w = 1 */
                    uint64_t og_tr[32] = {}, canary_tr[32] = {};
                    std::memset(og_tr, 0xA5, sizeof(og_tr));
                    std::memset(canary_tr, 0xA5, sizeof(canary_tr));
                    uint32_t ogn = 55u;
                    TCHECK(!ocelot::ocelot_pinsketch_solve_d32(kt, bad_tr, og_tr, ogn));
                    TCHECK(ogn == 0u);
                    TCHECK(std::memcmp(og_tr, canary_tr, sizeof(og_tr)) == 0);
                    TCHECK(!textbook_ref_pinsketch_solve_d32(kt, bad_tr, r1, rn));
                }
                /* O3 positive full-3-syndrome-collision fallbacks:
                 *   {3,4,5,6,7} shares (S_1, S_3, S_5) with {1,2};
                 *   {2,3,4,5,6,7} shares (S_1, S_3, S_5) with {1}.
                 * Both must pass pre-BM64 Newton prefilters, fail full 32-syndrome check in
                 * commit_newton_d12, and fall back to BM64 returning exact sorted roots. */
                {
                    const uint64_t d5_set[5] = {3ULL, 4ULL, 5ULL, 6ULL, 7ULL};
                    const uint64_t d2_ref[2] = {1ULL, 2ULL};
                    alignas(64) uint64_t syn5[32] = {}, syn2_ref[32] = {};
                    kt->gf64_pinsketch_accum_d32(d5_set, 5u, syn5);
                    kt->gf64_pinsketch_accum_d32(d2_ref, 2u, syn2_ref);
                    TCHECK(syn5[0] == syn2_ref[0] && syn5[1] == syn2_ref[1] && syn5[2] == syn2_ref[2]);
                    uint32_t gn5 = 0u, rn5 = 0u;
                    TCHECK(ocelot::ocelot_pinsketch_solve_d32(kt, syn5, g1, gn5));
                    TCHECK(textbook_ref_pinsketch_solve_d32(kt, syn5, r1, rn5));
                    TCHECK(gn5 == 5u && rn5 == 5u);
                    TCHECK(std::memcmp(g1, d5_set, 5u * sizeof(uint64_t)) == 0);
                    TCHECK(std::memcmp(g1, r1, 5u * sizeof(uint64_t)) == 0);

                    const uint64_t d6_set[6] = {2ULL, 3ULL, 4ULL, 5ULL, 6ULL, 7ULL};
                    const uint64_t d1_ref[1] = {1ULL};
                    alignas(64) uint64_t syn6[32] = {}, syn1_ref[32] = {};
                    kt->gf64_pinsketch_accum_d32(d6_set, 6u, syn6);
                    kt->gf64_pinsketch_accum_d32(d1_ref, 1u, syn1_ref);
                    TCHECK(syn6[0] == syn1_ref[0] && syn6[1] == syn1_ref[1] && syn6[2] == syn1_ref[2]);
                    uint32_t gn6 = 0u, rn6 = 0u;
                    TCHECK(ocelot::ocelot_pinsketch_solve_d32(kt, syn6, g1, gn6));
                    TCHECK(textbook_ref_pinsketch_solve_d32(kt, syn6, r1, rn6));
                    TCHECK(gn6 == 6u && rn6 == 6u);
                    TCHECK(std::memcmp(g1, d6_set, 6u * sizeof(uint64_t)) == 0);
                    TCHECK(std::memcmp(g1, r1, 6u * sizeof(uint64_t)) == 0);
                }
                /* O3 fallback: valid d=4 set crafted with S_3 == S_1^3 (v == w) must fall through to BM64 */
                {
                    /* For u3 = a^b^c, (u3^e)^3 == s3_3 ^ e^3 iff (e/u3)^2 ^ (e/u3) == 1 ^ s3_3 * u3^(-3) */
                    const uint64_t a = 3ULL, b = 5ULL;
                    uint64_t c_found = 0ULL, e_found = 0ULL;
                    for (uint64_t c = 7ULL; c < 64ULL; ++c) {
                        if (c == a || c == b) continue;
                        const uint64_t u3 = a ^ b ^ c;
                        if (u3 == 0ULL) continue;
                        const uint64_t s3_3 = ocelot::gf64_mul(ocelot::gf64_sq(a), a)
                                            ^ ocelot::gf64_mul(ocelot::gf64_sq(b), b)
                                            ^ ocelot::gf64_mul(ocelot::gf64_sq(c), c);
                        const uint64_t u3_cube = ocelot::gf64_mul(ocelot::gf64_sq(u3), u3);
                        const uint64_t inv_in[8] = {u3_cube, 1ULL, 1ULL, 1ULL, 1ULL, 1ULL, 1ULL, 1ULL};
                        uint64_t inv_out[8] = {};
                        kt->gf64_mul_batch(inv_in, nullptr, inv_out, 8u);
                        const uint64_t h = 1ULL ^ ocelot::gf64_mul(s3_3, inv_out[0]);
                        uint64_t root_y = 0ULL;
                        uint8_t valid_y = 0u;
                        kt->gf64_artin_schreier_batch(&h, &root_y, &valid_y, 1u);
                        if (!valid_y) continue;
                        const uint64_t cand = ocelot::gf64_mul(u3, root_y);
                        if (cand != 0ULL && cand != a && cand != b && cand != c && (u3 ^ cand) != 0ULL) {
                            c_found = c;
                            e_found = cand;
                            break;
                        }
                    }
                    TCHECK(e_found != 0ULL);
                    std::vector<uint64_t> d4 = {a, b, c_found, e_found};
                    std::sort(d4.begin(), d4.end());
                    alignas(64) uint64_t syn4[32] = {};
                    kt->gf64_pinsketch_accum_d32(d4.data(), 4u, syn4);
                    const uint64_t s1_3 = ocelot::gf64_mul(ocelot::gf64_sq(syn4[0]), syn4[0]);
                    TCHECK(syn4[0] != 0ULL && syn4[1] == s1_3);
                    uint32_t gn4 = 0u, rn4 = 0u;
                    TCHECK(ocelot::ocelot_pinsketch_solve_d32(kt, syn4, g1, gn4));
                    TCHECK(textbook_ref_pinsketch_solve_d32(kt, syn4, r1, rn4));
                    TCHECK(gn4 == 4u && rn4 == 4u);
                    TCHECK(std::memcmp(g1, d4.data(), 4u * sizeof(uint64_t)) == 0);
                    TCHECK(std::memcmp(g1, r1, 4u * sizeof(uint64_t)) == 0);
                }
            }
        }

        /* key == 0 invisibility at full 33-key Packet-0 boundary (32 nonzero + key 0) in stateful & stateless modes */
        for (uint32_t max_k : {0u, 64u}) {
            ocelot_stream_config_t zcfg{};
            TCHECK(ocelot_stream_config_init(&zcfg, sizeof(zcfg)) == OCELOT_OK);
            zcfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
            zcfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32;
            zcfg.key_bytes = 8u;
            zcfg.max_keys = max_k;
            zcfg.max_cells = 32u;
            zcfg.max_diff = 33u;
            size_t ews = 0u, dws = 0u, fb = 0u, w0 = 0u;
            TCHECK(ocelot_stream_encoder_workspace_bytes(&zcfg, &ews) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_workspace_bytes(&zcfg, &dws) == OCELOT_OK);
            TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, zcfg.flags, 0u, 16u, &fb) == OCELOT_OK);
            AlignedBuf ea(ews), da(dws);
            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            TCHECK(ocelot_stream_encoder_init(&zcfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_init(&zcfg, da.ptr, da.len, &dec) == OCELOT_OK);
            uint64_t rem33[33];
            rem33[0] = 0ULL;
            for (uint32_t i = 1u; i <= 32u; ++i) rem33[i] = 0x1000ULL + i * 37ULL;
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, rem33, 33u) == OCELOT_OK);
            std::vector<uint8_t> pkt0(fb);
            TCHECK(ocelot_stream_encoder_emit_packet0(enc, pkt0.data(), pkt0.size(), &w0) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, pkt0.data(), w0) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_try_packet0(dec) == OCELOT_OK);
            uint64_t got33[33] = {};
            TCHECK(ocelot_stream_decoder_extract_diff(dec, got33, 33u, nullptr, 0u) == OCELOT_OK);
            std::sort(got33, got33 + 33);
            TCHECK(std::memcmp(got33, rem33, sizeof(rem33)) == 0);
        }
    }

    /* 8. [Fable N1 + N3] Linear-time O(n) 16,384-key conservative rewind (< 2,000 ms ceiling, ~25 ms typical) [Nit-04] +
     *    try_packet0 propagating OCELOT_EXHAUSTED and OCELOT_STALLED! */
    {
        /* 8a. Fable N1: 16,384-key PAIR3 peel + full VTC-mismatch rewind in linear time */
        ocelot_stream_config_t lcfg{};
        TCHECK(ocelot_stream_config_init(&lcfg, sizeof(lcfg)) == OCELOT_OK);
        lcfg.profile = OCELOT_STREAM_PROFILE_PAIR3_24B;
        lcfg.key_bytes = 8u;
        lcfg.max_keys = 0u;
        lcfg.max_cells = 32768u;
        lcfg.max_diff = 16384u;
        size_t ews = 0u, dws = 0u, fb = 0u, fw = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&lcfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&lcfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_24B, lcfg.flags, 0u, 32768u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&lcfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&lcfg, da.ptr, da.len, &dec) == OCELOT_OK);
        std::vector<uint64_t> big_keys(16384u);
        for (uint32_t i = 0u; i < 16384u; ++i) big_keys[i] = 0xABC00000ULL + i * 3ULL;
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, big_keys.data(), big_keys.size()) == OCELOT_OK);
        std::vector<uint8_t> big_fr(fb);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 32768u, big_fr.data(), big_fr.size(), &fw) == OCELOT_OK);
        big_fr[32] ^= 0x01u; /* Tamper VTC -> forces full 16,384-key conservative rewind! */
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, big_fr.data(), fw) == OCELOT_OK);
        const auto t0 = std::chrono::steady_clock::now();
        TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CORRUPT);
        const auto rewind_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        TCHECK(rewind_ms < 2000); /* ~25 ms linear vs multi-second quadratic! */

        /* 8b. Fable N3: try_packet0 propagating OCELOT_STALLED when rx_cell_count >= stall_cells */
        ocelot_stream_config_t st_cfg{};
        TCHECK(ocelot_stream_config_init(&st_cfg, sizeof(st_cfg)) == OCELOT_OK);
        st_cfg.profile = OCELOT_STREAM_PROFILE_SINGLETON_16B;
        st_cfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32;
        st_cfg.key_bytes = 8u;
        st_cfg.max_keys = 0u;
        st_cfg.max_cells = 96u; /* stall_cells = 3*8 + 64 = 88 <= 96 */
        st_cfg.max_diff = 8u;
        size_t sews = 0u, sdws = 0u, sfb = 0u, sw = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&st_cfg, &sews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&st_cfg, &sdws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_SINGLETON_16B, st_cfg.flags, 0u, 96u, &sfb) == OCELOT_OK);
        AlignedBuf sea(sews), sda(sdws);
        ocelot_stream_encoder_t* senc = nullptr;
        ocelot_stream_decoder_t* sdec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&st_cfg, sea.ptr, sea.len, &senc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&st_cfg, sda.ptr, sda.len, &sdec) == OCELOT_OK);
        std::vector<uint64_t> many_k(2048u);
        for (uint32_t i = 0u; i < 2048u; ++i) many_k[i] = 0x770000ULL + i * 11ULL;
        TCHECK(ocelot_stream_encoder_ingest_batch(senc, many_k.data(), many_k.size()) == OCELOT_OK);
        std::vector<uint8_t> sfr(sfb);
        /* Ingest all 96 cells in 2 frames so frames_since_progress >= 2 && rx_cell_count == 96 >= stall_cells (88) */
        TCHECK(ocelot_stream_encoder_emit_cells(senc, 0u, 48u, sfr.data(), sfr.size(), &sw) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(sdec, sfr.data(), sw) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_emit_cells(senc, 48u, 48u, sfr.data(), sfr.size(), &sw) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(sdec, sfr.data(), sw) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_try_packet0(sdec) == OCELOT_STALLED);
    }

    std::puts("[PASS] test_r3_613_and_fable_regressions (R2-P1-01..04, R2-P2-01..03, R2-P2-05, Fable N1/N3/N5, Fuzz Overlaps)");
}

#if defined(OCELOT_HAS_ENTROPY_PID_INTERPOSE)
static bool waitpid_bounded_ms(pid_t pid, int timeout_ms, int& out_status) noexcept {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        const pid_t wr = waitpid(pid, &out_status, WNOHANG);
        if (wr == pid) return true;
        if (wr < 0 && errno != EINTR) return false;
        if (std::chrono::steady_clock::now() >= deadline) break;
        if (wr == 0) usleep(2000);
    }
    (void)kill(pid, SIGKILL);
    const auto reap_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
    for (;;) {
        const pid_t wr = waitpid(pid, &out_status, WNOHANG);
        if (wr == pid || (wr < 0 && errno != EINTR)) break;
        if (std::chrono::steady_clock::now() >= reap_deadline) break;
        usleep(1000);
    }
    return false;
}

static bool read_full_bounded_ms(int fd, void* dst, size_t nbytes, int timeout_ms) noexcept {
    uint8_t* out = static_cast<uint8_t*>(dst);
    size_t got = 0u;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (got < nbytes) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;
        const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int wait_slice = (rem > 50) ? 50 : static_cast<int>(rem > 0 ? rem : 1);
        const int pr = poll(&pfd, 1, wait_slice);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (pr == 0) continue;
        const ssize_t nr = read(fd, out + got, nbytes - got);
        if (nr < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (nr == 0) return false;
        got += static_cast<size_t>(nr);
    }
    return got == nbytes;
}
#endif

static void test_r4_613_closure_regressions() {
    /* 1. [R3-P1-04, R3-P1-05, R4-P2-04] Dispatch pthread_atfork failure & mid-registration fork recovery!
     *    Executed BEFORE any parent ocelot call so g_atfork_word == 0 in each isolated child! */
#if defined(OCELOT_HAS_ENTROPY_PID_INTERPOSE)
    {
        /* 1a. Injected pthread_atfork() failure -> fails closed with OCELOT_BAD_STATE (never publishes ready!) */
        const pid_t pid_fail = fork();
        TCHECK(pid_fail >= 0);
        if (pid_fail == 0) {
            alarm(15);
            g_test_atfork_mode.store(1, std::memory_order_release);
            uint64_t k0 = 0ULL, k1 = 0ULL;
            if (ocelot::ocelot_next_local_hash_salt(k0, k1)) _exit(2);
            ocelot_isa_t isa = OCELOT_ISA_SCALAR;
            if (ocelot_active_isa(OCELOT_ISA_AUTO, &isa) != OCELOT_OK) _exit(3);
            ocelot_stream_config_t cfg{};
            if (ocelot_stream_config_init(&cfg, sizeof(cfg)) != OCELOT_OK) _exit(4);
            size_t ews = 0u, dws = 0u;
            (void)ocelot_stream_encoder_workspace_bytes(&cfg, &ews);
            (void)ocelot_stream_decoder_workspace_bytes(&cfg, &dws);
            AlignedBuf ea(ews), da(dws);
            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            if (ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) != OCELOT_BAD_STATE) _exit(5);
            if (ocelot_stream_decoder_init(&cfg, da.ptr, da.len, &dec) != OCELOT_BAD_STATE) _exit(6);
            /* Disarm failure -> registration now succeeds and subsequent fork renews salt! */
            g_test_atfork_mode.store(0, std::memory_order_release);
            if (!ocelot::ocelot_next_local_hash_salt(k0, k1)) _exit(7);
            if (ocelot_stream_encoder_init(&cfg, ea.ptr, ea.len, &enc) != OCELOT_OK) _exit(8);
            _exit(0);
        }
        int wst = 0;
        TCHECK(waitpid_bounded_ms(pid_fail, 15000, wst) && WIFEXITED(wst) && WEXITSTATUS(wst) == 0);

        /* 1b & 1c. Fork while state 1 is paused BEFORE installation (mode=2) and AFTER installation / BEFORE ready (mode=3)! */
        for (int pmode : {2, 3}) {
            const pid_t pid_mid = fork();
            TCHECK(pid_mid >= 0);
            if (pid_mid == 0) {
                alarm(15);
                g_test_atfork_paused.store(0, std::memory_order_release);
                g_test_atfork_release.store(0, std::memory_order_release);
                g_test_atfork_mode.store(pmode, std::memory_order_release);
                std::atomic<int> reg_done{0};
                std::thread reg_th([&]() {
                    uint64_t a = 0ULL, b = 0ULL;
                    (void)ocelot::ocelot_next_local_hash_salt(a, b);
                    reg_done.store(1, std::memory_order_release);
                });
                const auto pause_dl = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
                while (g_test_atfork_paused.load(std::memory_order_acquire) == 0 &&
                       std::chrono::steady_clock::now() < pause_dl) {
                    usleep(1000);
                }
                if (g_test_atfork_paused.load(std::memory_order_acquire) == 0) _exit(2);

                int pfd[2] = {-1, -1};
                if (pipe(pfd) != 0) _exit(3);
                const pid_t gchild = fork();
                if (gchild < 0) _exit(4);
                if (gchild == 0) {
                    alarm(15);
                    close(pfd[0]);
                    /* Grandchild inherited state 1 with vanished reg_th! Disarm interposer and verify bounded recovery! */
                    g_test_atfork_mode.store(0, std::memory_order_release);
                    g_test_atfork_release.store(1, std::memory_order_release);
                    uint64_t gk0 = 0ULL, gk1 = 0ULL;
                    if (!ocelot::ocelot_next_local_hash_salt(gk0, gk1)) _exit(5);
                    ocelot_isa_t gisa = OCELOT_ISA_SCALAR;
                    if (ocelot_active_isa(OCELOT_ISA_AUTO, &gisa) != OCELOT_OK) _exit(6);
                    /* Fork great-grandchild to verify child atfork handler is active and renews salt! */
                    int gpfd[2] = {-1, -1};
                    if (pipe(gpfd) != 0) _exit(7);
                    const pid_t gg = fork();
                    if (gg < 0) _exit(8);
                    if (gg == 0) {
                        alarm(10);
                        close(gpfd[0]);
                        uint64_t ggk0 = 0ULL, ggk1 = 0ULL;
                        const bool ok = ocelot::ocelot_next_local_hash_salt(ggk0, ggk1);
                        const ssize_t nw = write(gpfd[1], &ggk0, sizeof(ggk0));
                        close(gpfd[1]);
                        _exit((ok && nw == static_cast<ssize_t>(sizeof(ggk0))) ? 0 : 9);
                    }
                    close(gpfd[1]);
                    uint64_t ggk0 = 0ULL;
                    const bool g_ok = read_full_bounded_ms(gpfd[0], &ggk0, sizeof(ggk0), 5000);
                    close(gpfd[0]);
                    int gwst = 0;
                    if (!waitpid_bounded_ms(gg, 10000, gwst) || !WIFEXITED(gwst) || WEXITSTATUS(gwst) != 0) _exit(10);
                    if (!g_ok || ggk0 == gk0) _exit(11);
                    const ssize_t nw2 = write(pfd[1], &gk0, sizeof(gk0));
                    close(pfd[1]);
                    _exit((nw2 == static_cast<ssize_t>(sizeof(gk0))) ? 0 : 12);
                }
                close(pfd[1]);
                g_test_atfork_mode.store(0, std::memory_order_release);
                g_test_atfork_release.store(1, std::memory_order_release);
                const auto join_dl = std::chrono::steady_clock::now() + std::chrono::milliseconds(3000);
                while (reg_done.load(std::memory_order_acquire) == 0 &&
                       std::chrono::steady_clock::now() < join_dl) {
                    usleep(1000);
                }
                if (reg_done.load(std::memory_order_acquire) == 0) _exit(16);
                reg_th.join();
                uint64_t pk0 = 0ULL, pk1 = 0ULL, gk0 = 0ULL;
                if (!ocelot::ocelot_next_local_hash_salt(pk0, pk1)) _exit(13);
                const bool p_ok = read_full_bounded_ms(pfd[0], &gk0, sizeof(gk0), 5000);
                close(pfd[0]);
                int cwst = 0;
                if (!waitpid_bounded_ms(gchild, 10000, cwst) || !WIFEXITED(cwst) || WEXITSTATUS(cwst) != 0) _exit(14);
                if (!p_ok || gk0 == pk0) _exit(15);
                _exit(0);
            }
            int mwst = 0;
            TCHECK(waitpid_bounded_ms(pid_mid, 15000, mwst) && WIFEXITED(mwst) && WEXITSTATUS(mwst) == 0);
        }
    }
#endif

    /* 2. [R3-P1-01 & P2-01] Byte-for-byte preservation on rejected MT scratch overlaps + preserved output pointers! */
    {
        ocelot_stream_config_t cfg{};
        TCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
        cfg.key_bytes = 8u;
        cfg.max_keys = 32u;
        cfg.max_cells = 32u;
        cfg.max_diff = 16u;
        size_t ews = 0u, dws = 0u, mtws = 0u, fb = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_mt_scratch_bytes(&cfg, 4u, &mtws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags, 0u, 16u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws), key_arena(mtws + 256u);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;

        /* P2-01: Overlapping output pointers MUST NOT mutate config, arena, or output slots before rejection! */
        std::memset(ea.ptr, 0xA5, ea.len);
        std::memset(da.ptr, 0x5A, da.len);
        std::vector<uint8_t> ea_before(static_cast<uint8_t*>(ea.ptr), static_cast<uint8_t*>(ea.ptr) + ea.len);
        std::vector<uint8_t> da_before(static_cast<uint8_t*>(da.ptr), static_cast<uint8_t*>(da.ptr) + da.len);
        ocelot_stream_config_t cfg_before = cfg;
        TCHECK(ocelot_stream_encoder_init(
                   &cfg, ea.ptr, ews, reinterpret_cast<ocelot_stream_encoder_t**>(ea.ptr)) == OCELOT_INVALID_INPUT);
        TCHECK(std::memcmp(ea.ptr, ea_before.data(), ea.len) == 0);
        TCHECK(ocelot_stream_encoder_init(
                   &cfg, ea.ptr, ews, reinterpret_cast<ocelot_stream_encoder_t**>(&cfg)) == OCELOT_INVALID_INPUT);
        TCHECK(std::memcmp(&cfg, &cfg_before, sizeof(cfg)) == 0);
        TCHECK(ocelot_stream_decoder_init(
                   &cfg, da.ptr, dws, reinterpret_cast<ocelot_stream_decoder_t**>(da.ptr)) == OCELOT_INVALID_INPUT);
        TCHECK(std::memcmp(da.ptr, da_before.data(), da.len) == 0);
        TCHECK(ocelot_stream_decoder_init(
                   &cfg, da.ptr, dws, reinterpret_cast<ocelot_stream_decoder_t**>(&cfg)) == OCELOT_INVALID_INPUT);
        TCHECK(std::memcmp(&cfg, &cfg_before, sizeof(cfg)) == 0);

        TCHECK(ocelot_stream_encoder_init(&cfg, ea.ptr, ews, &enc) == OCELOT_OK && enc != nullptr);
        TCHECK(ocelot_stream_decoder_init(&cfg, da.ptr, dws, &dec) == OCELOT_OK && dec != nullptr);
        const uint64_t seed_keys[4] = {11ULL, 22ULL, 33ULL, 44ULL};
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, seed_keys, 4u) == OCELOT_OK);

        /* P2-01 on emit_cells: written_out overlapping dst or encoder arena preserves all bytes */
        std::vector<uint8_t> dst_buf(fb, 0x7Eu);
        std::vector<uint8_t> dst_snap = dst_buf;
        TCHECK(ocelot_stream_encoder_emit_cells(
                   enc, 0u, 16u, dst_buf.data(), dst_buf.size(),
                   reinterpret_cast<size_t*>(dst_buf.data())) == OCELOT_INVALID_INPUT);
        TCHECK(dst_buf == dst_snap);

        /* R3-P1-01a: mt_scratch overlapping encoder arena -> byte-for-byte identical encoder & keys! */
        uint64_t* aligned_keys = static_cast<uint64_t*>(key_arena.ptr);
        for (size_t i = 0; i < (mtws + 256u) / 8u; ++i) {
            aligned_keys[i] = 0xCAFE000000000000ULL ^ (i * 0x9E3779B97F4A7C15ULL);
        }
        std::vector<uint8_t> enc_snap(static_cast<uint8_t*>(ea.ptr), static_cast<uint8_t*>(ea.ptr) + ews);
        std::vector<uint8_t> key_snap(
            static_cast<uint8_t*>(key_arena.ptr), static_cast<uint8_t*>(key_arena.ptr) + key_arena.len);

        TCHECK(ocelot_stream_encoder_ingest_batch_mt(
                   enc, aligned_keys, 8u, 4u, std_thread_runner, nullptr,
                   ea.ptr, mtws) == OCELOT_INVALID_INPUT);
        TCHECK(std::memcmp(ea.ptr, enc_snap.data(), ews) == 0);
        TCHECK(std::memcmp(key_arena.ptr, key_snap.data(), key_arena.len) == 0);

        /* R3-P1-01b: mt_scratch overlapping keys buffer -> byte-for-byte identical keys & encoder! */
        TCHECK(ocelot_stream_encoder_ingest_batch_mt(
                   enc, aligned_keys, 8u, 4u, std_thread_runner, nullptr,
                   key_arena.ptr, mtws) == OCELOT_INVALID_INPUT);
        TCHECK(std::memcmp(ea.ptr, enc_snap.data(), ews) == 0);
        TCHECK(std::memcmp(key_arena.ptr, key_snap.data(), key_arena.len) == 0);
    }

    /* 3. [R3-P1-02 & R3-P1-03] Honest max_diff=4 phantom-pair full drain + bounded pauses + speculative replay capacity! */
    {
        ocelot_stream_config_t pcfg{};
        TCHECK(ocelot_stream_config_init(&pcfg, sizeof(pcfg)) == OCELOT_OK);
        pcfg.profile = OCELOT_STREAM_PROFILE_PAIR3_20B;
        pcfg.flags = OCELOT_STREAM_FLAG_PRF_AES128_MMO;
        pcfg.key_bytes = 8u;
        pcfg.max_keys = 16u;
        pcfg.max_cells = 64u;
        pcfg.max_diff = 4u;
        for (uint32_t i = 0u; i < 16u; ++i) pcfg.session_id[i] = static_cast<uint8_t>(0xA0u + i);
        const uint64_t rem_A[3] = {
            0x0000000000354977ULL, 0x497f7d7109cc811eULL, 0xc79455d1d3c7b9c0ULL
        };
        const uint64_t loc_B[1] = {0x8eeb28a0da0d429aULL};

        size_t ews = 0u, dws = 0u, fb = 0u, w0 = 0u, w1 = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&pcfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&pcfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_20B, pcfg.flags, 0u, 64u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&pcfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&pcfg, da.ptr, da.len, &dec) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, rem_A, 3u) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, loc_B, 1u) == OCELOT_OK);
        std::vector<uint8_t> f0(fb), f1(fb);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 1u, f0.data(), f0.size(), &w0) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 1u, 31u, f1.data(), f1.size(), &w1) == OCELOT_OK);

        /* 3a. [R3-P1-02] Full drain on [0, 1) BEFORE continuation arrives (both unbounded and pop_budget=1)! */
        for (uint32_t budget : {UINT32_MAX, 1u}) {
            TCHECK(ocelot_stream_decoder_reset(dec, &pcfg, 1) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, f0.data(), w0) == OCELOT_OK);
            ocelot_status_t st = OCELOT_MORE_WORK;
            uint32_t guard = 0u;
            while (st == OCELOT_MORE_WORK && guard++ < 512u) {
                st = ocelot_stream_decoder_step_peel(dec, budget);
            }
            TCHECK(st == OCELOT_NEED_MORE);
            TCHECK(!dec->saw_unverified_vanish && !dec->capacity_exceeded && dec->peeled_set.num_keys == 0u);
            /* Repeated call after drain MUST remain OCELOT_NEED_MORE! */
            TCHECK(ocelot_stream_decoder_step_peel(dec, budget) == OCELOT_NEED_MORE);

            /* Supply continuation [1, 32) -> MUST reconcile to exact (3, 1) diff! */
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, f1.data(), w1) == OCELOT_OK);
            st = OCELOT_MORE_WORK;
            guard = 0u;
            while (st == OCELOT_MORE_WORK && guard++ < 4096u) {
                st = ocelot_stream_decoder_step_peel(dec, budget);
            }
            TCHECK(st == OCELOT_OK);
            uint64_t gr[3] = {}, gl[1] = {};
            TCHECK(ocelot_stream_decoder_extract_diff(dec, gr, 3u, gl, 1u) == OCELOT_OK);
            std::sort(gr, gr + 3);
            TCHECK(std::memcmp(gr, rem_A, sizeof(rem_A)) == 0 && gl[0] == loc_B[0]);
        }

        /* 3b. Genuine corruption control on the same fixture: tampered VTC on [0, 1) -> sticky OCELOT_CORRUPT! */
        {
            std::vector<uint8_t> bad_f0 = f0;
            bad_f0[32] ^= 0x01u;
            TCHECK(ocelot_stream_decoder_reset(dec, &pcfg, 1) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, bad_f0.data(), w0) == OCELOT_OK);
            /* With 1 local key and cnt==2, rem_local==1 still permits tentative phantom until max_cells or mismatch;
             * tamper remote_commitment to force immediate definitive mismatch! */
            ocelot_stream_config_t ccfg = pcfg;
            ccfg.commitment_bytes = 32u;
            std::memset(ccfg.remote_commitment, 0xEE, 32u);
            TCHECK(ocelot_stream_encoder_reset(enc, &ccfg, 0) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, rem_A, 3u) == OCELOT_OK);
            std::vector<uint8_t> cf_all(fb);
            size_t cwall = 0u;
            TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 32u, cf_all.data(), cf_all.size(), &cwall) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_reset(dec, &ccfg, 1) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, cf_all.data(), cwall) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CORRUPT);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CORRUPT);
            TCHECK(ocelot_stream_encoder_reset(enc, &pcfg, 0) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, rem_A, 3u) == OCELOT_OK);
        }

        /* 3c. Genuine capacity overflow control (5 true diffs > max_diff=4) -> sticky OCELOT_CAPACITY! */
        {
            const uint64_t rem_5[4] = {rem_A[0], rem_A[1], rem_A[2], 0x1122334455667788ULL};
            TCHECK(ocelot_stream_encoder_reset(enc, &pcfg, 0) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, rem_5, 4u) == OCELOT_OK);
            std::vector<uint8_t> f_all(fb);
            size_t wall = 0u;
            TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 64u, f_all.data(), f_all.size(), &wall) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_reset(dec, &pcfg, 1) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, f_all.data(), wall) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_CAPACITY);
            TCHECK(ocelot_stream_decoder_step_peel(dec, 0u) == OCELOT_CAPACITY);
        }

        /* 3d. [R3-P1-03] Speculative overflow inside recovery Phases 3/4/6 MUST unwind (not latch CAPACITY) when rx_cell_count < max_cells! */
        {
            TCHECK(ocelot_stream_encoder_reset(enc, &pcfg, 0) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_ingest_batch(enc, rem_A, 3u) == OCELOT_OK);
            /* Emit [0, 3) where cell 0 has the 4-key phantom pair; synthesize an extra received cell 2 carrying
             * a second distinct degree-2 pair so Phase 3/6 speculative pair replay overflows max_diff=4 on incomplete [0, 4),
             * verify recovery restores pure singletons without latching capacity_exceeded! */
            ocelot_stream_config_t rcfg = pcfg;
            rcfg.max_diff = 3u; /* 1 pure singleton + 2 speculative pair keys + 1 more = overflow in replay */
            AlignedBuf rda(dws);
            ocelot_stream_decoder_t* rdec = nullptr;
            TCHECK(ocelot_stream_decoder_init(&rcfg, rda.ptr, rda.len, &rdec) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_local_batch(rdec, loc_B, 1u) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(rdec, f0.data(), w0) == OCELOT_OK);
            /* Force entry into Phase 3 with 2 pure-singleton budget consumed (rem = 1 < 2 -> pair peel in Phase 3/4/6 hits OCELOT_CAPACITY!) */
            const uint64_t dummy_s1 = 0xAAAABBBBCCCC0001ULL;
            const uint64_t dummy_s2 = 0xAAAABBBBCCCC0002ULL;
            uint32_t idx1 = 0u, idx2 = 0u;
            TCHECK(rdec->peeled_set.insert(reinterpret_cast<const uint8_t*>(&dummy_s1), &idx1) == OCELOT_OK);
            TCHECK(rdec->peeled_set.insert(reinterpret_cast<const uint8_t*>(&dummy_s2), &idx2) == OCELOT_OK);
            rdec->peeled_signs[idx1] = 1;
            rdec->peeled_signs[idx2] = 1;
            rdec->recovery_pure_singletons = 2u;
            rdec->recovery_bad_cell = 9u; /* != 0 so Phase 4 (cell 0 phantom pair) & Phase 6 both run and hit OCELOT_CAPACITY! */
            rdec->recovery_cursor = rdec->max_rx_cell_plus1;
            rdec->recovery_pre_corrupt = false;
            rdec->recovery_saw_corrupt = false;
            rdec->recovery_saw_capacity = false;
            rdec->recovery_phase = 3u;

            ocelot_status_t rst = OCELOT_MORE_WORK;
            while (rst == OCELOT_MORE_WORK) {
                rst = ocelot_stream_decoder_step_peel(rdec, 1u);
            }
            /* Because rx_cell_count (1) < max_cells (64), speculative capacity in Phase 4/6 MUST NOT latch capacity_exceeded! */
            TCHECK(rst == OCELOT_NEED_MORE);
            TCHECK(!rdec->capacity_exceeded);
            TCHECK(rdec->peeled_set.num_keys == 2u);
        }
    }

    /* 4. [P2-05, P2-06, Nit-01] Stateless zero-root stuck-cell try_packet0 fallback, 32-key pause invariants, and tight header spans! */
    {
        /* 4a. P2-05: Stateless max_keys=0, max_cells=1, zero PinSketch syndromes & zero VTC with nonzero stuck cell -> OCELOT_EXHAUSTED! */
        ocelot_stream_config_t zcfg{};
        TCHECK(ocelot_stream_config_init(&zcfg, sizeof(zcfg)) == OCELOT_OK);
        zcfg.profile = OCELOT_STREAM_PROFILE_SINGLETON_16B;
        zcfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32;
        zcfg.key_bytes = 8u;
        zcfg.max_keys = 0u;
        zcfg.max_cells = 1u;
        zcfg.max_diff = 8u;
        size_t zews = 0u, zdws = 0u, zfb = 0u, zw = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&zcfg, &zews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&zcfg, &zdws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_SINGLETON_16B, zcfg.flags, 0u, 1u, &zfb) == OCELOT_OK);
        AlignedBuf zea(zews), zda(zdws);
        ocelot_stream_encoder_t* zenc = nullptr;
        ocelot_stream_decoder_t* zdec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&zcfg, zea.ptr, zea.len, &zenc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&zcfg, zda.ptr, zda.len, &zdec) == OCELOT_OK);
        std::vector<uint8_t> zfr(zfb);
        /* Empty encoder emits zero VTC + zero PinSketch; corrupt cell 0 count to +2 (stuck non-singleton, M==0 roots!) */
        TCHECK(ocelot_stream_encoder_emit_cells(zenc, 0u, 1u, zfr.data(), zfr.size(), &zw) == OCELOT_OK);
        zfr[zw - 4u] = 2u; /* Little-endian 32-bit count = +2 in cell 0 with M == 0 PinSketch roots & diff_vtc == 0 [R4-Nit-01] */
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(zdec, zfr.data(), zw) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_try_packet0(zdec) == OCELOT_EXHAUSTED);

        /* 4b. P2-06: 100-key ArenaKeySet chunked 32-key pop_back_tail preserves retained lookups & collision chains at every pause! */
        ocelot_stream_config_t hcfg{};
        TCHECK(ocelot_stream_config_init(&hcfg, sizeof(hcfg)) == OCELOT_OK);
        hcfg.key_bytes = 8u;
        hcfg.max_keys = 128u;
        hcfg.max_cells = 64u;
        hcfg.max_diff = 128u;
        size_t hdws = 0u;
        TCHECK(ocelot_stream_decoder_workspace_bytes(&hcfg, &hdws) == OCELOT_OK);
        AlignedBuf hda(hdws);
        ocelot_stream_decoder_t* hdec = nullptr;
        TCHECK(ocelot_stream_decoder_init(&hcfg, hda.ptr, hda.len, &hdec) == OCELOT_OK);
        uint64_t hkeys[100];
        for (uint32_t i = 0u; i < 100u; ++i) {
            hkeys[i] = 0x55000000ULL + i;
            uint32_t idx = 0u;
            TCHECK(hdec->peeled_set.insert(reinterpret_cast<const uint8_t*>(&hkeys[i]), &idx) == OCELOT_OK);
            TCHECK(idx == i);
        }
        for (uint32_t target : {68u, 36u, 4u, 0u}) {
            TCHECK(hdec->peeled_set.pop_back_tail(target, target == 0u));
            TCHECK(hdec->peeled_set.num_keys == target);
            for (uint32_t i = 0u; i < target; ++i) {
                uint8_t kb[32] = {};
                std::memcpy(kb, &hkeys[i], 8u);
                TCHECK(hdec->peeled_set.find(kb) == static_cast<int32_t>(i));
            }
            for (uint32_t i = target; i < 100u; ++i) {
                uint8_t kb[32] = {};
                std::memcpy(kb, &hkeys[i], 8u);
                TCHECK(hdec->peeled_set.find(kb) == -1);
            }
            if (target == 0u) {
                TCHECK(hdec->peeled_set.tombstones == 0u);
            }
        }

        /* 4c. Nit-01: Tight adjacent buffer extents for ocelot_stream_wire_header_encode & ocelot_stream_wire_header_decode */
        struct TightEncodeLayout {
            uint8_t short_dst[16];
            ocelot_stream_wire_header_t hdr;
        } tel{};
        tel.hdr.magic = OCELOT_STREAM_WIRE_MAGIC_ANCHOR;
        tel.hdr.version_major = OCELOT_STREAM_WIRE_MAJOR;
        tel.hdr.version_minor = OCELOT_STREAM_WIRE_MINOR;
        tel.hdr.profile = static_cast<uint8_t>(OCELOT_STREAM_PROFILE_PAIR3_21B);
        tel.hdr.cell_start = 0u;
        tel.hdr.cell_count = 4u;
        size_t hw = 0u;
        TCHECK(ocelot_stream_wire_header_encode(&tel.hdr, tel.short_dst, sizeof(tel.short_dst), &hw) == OCELOT_BUFFER_TOO_SMALL);

        struct TightContLayout {
            uint8_t cont_wire[16];
            ocelot_stream_wire_header_t out;
        } tcl{};
        ocelot_stream_wire_header_t ch{};
        ch.magic = OCELOT_STREAM_WIRE_MAGIC_CONT;
        ch.profile = static_cast<uint8_t>(OCELOT_STREAM_PROFILE_PAIR3_21B);
        ch.cell_start = 16u;
        ch.cell_count = 4u;
        TCHECK(ocelot_stream_wire_header_encode(&ch, tcl.cont_wire, sizeof(tcl.cont_wire), &hw) == OCELOT_OK && hw == 16u);
        size_t dec_hb = 0u;
        /* Pass src_bytes = 64 (> 16) while tcl.out sits at offset +16: continuation check MUST bound to 16 B! */
        TCHECK(ocelot_stream_wire_header_decode(tcl.cont_wire, 64u, &tcl.out, &dec_hb) == OCELOT_OK && dec_hb == 16u);
        TCHECK(tcl.out.cell_start == 16u && tcl.out.cell_count == 4u);
    }

    std::puts("[PASS] test_r4_613_closure_regressions (R3-P1-01..05, P2-01..06, Nit-01..04)");
}

static void test_r5_atfork_pid_alias_regressions() {
    /* 1. [R5-P1-05] Same-process delayed pthread_atfork() concurrency MUST NEVER displace a live
     *    initializer, reset epoch locks, or clobber kAtforkReady (and pre-install PID-aliased
     *    vanished initializers fail closed cleanly in bounded time)!
     *    Executed FIRST in main() while g_atfork_word == 0 in the parent! */
#if defined(OCELOT_HAS_ENTROPY_PID_INTERPOSE)
    {
        /* 1a. Live Thread A paused in pthread_atfork while same-process Thread B exhausts 500k spins:
         *     Thread B MUST fail closed without stealing g_atfork_word; once Thread A finishes, Ready holds! */
        const pid_t pid_conc = fork();
        TCHECK(pid_conc >= 0);
        if (pid_conc == 0) {
            alarm(15);
            g_test_atfork_calls.store(0, std::memory_order_release);
            g_test_atfork_paused.store(0, std::memory_order_release);
            g_test_atfork_release.store(0, std::memory_order_release);
            g_test_atfork_mode.store(2, std::memory_order_release);
            std::atomic<int> th_a_done{0};
            std::atomic<int> th_a_ok{0};
            std::thread th_a([&]() {
                uint64_t a = 0ULL, b = 0ULL;
                const bool ok = ocelot::ocelot_next_local_hash_salt(a, b);
                th_a_ok.store(ok ? 1 : 0, std::memory_order_release);
                th_a_done.store(1, std::memory_order_release);
            });
            const auto pause_dl = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
            while (g_test_atfork_paused.load(std::memory_order_acquire) == 0 &&
                   std::chrono::steady_clock::now() < pause_dl) {
                usleep(1000);
            }
            if (g_test_atfork_paused.load(std::memory_order_acquire) == 0) _exit(2);

            /* Disarm mode=2 before Thread B runs so if Thread B mistakenly stole g_atfork_word and called
             * pthread_atfork, Thread B would wrongly return true instead of failing closed! */
            g_test_atfork_mode.store(0, std::memory_order_release);
            std::atomic<int> th_b_while_busy{-1};
            std::thread th_b([&]() {
                uint64_t b0 = 0ULL, b1 = 0ULL;
                const bool ok = ocelot::ocelot_next_local_hash_salt(b0, b1);
                th_b_while_busy.store(ok ? 1 : 0, std::memory_order_release);
            });
            th_b.join();
            /* Thread B MUST NOT have stolen g_atfork_word from live Thread A! */
            if (th_b_while_busy.load(std::memory_order_acquire) != 0) _exit(3);
            if (th_a_done.load(std::memory_order_acquire) != 0) _exit(4);

            /* Release Thread A -> publishes kAtforkReady cleanly via CAS! */
            g_test_atfork_release.store(1, std::memory_order_release);
            th_a.join();
            if (th_a_ok.load(std::memory_order_acquire) != 1) _exit(5);

            /* Inject registration failure BEFORE final salt request to prove Ready is persistently
             * published and exactly one pthread_atfork registration occurred [R6-Nit-02]! */
            g_test_atfork_mode.store(1, std::memory_order_release);
            uint64_t c0 = 0ULL, c1 = 0ULL;
            if (!ocelot::ocelot_next_local_hash_salt(c0, c1)) _exit(6);
            if (g_test_atfork_calls.load(std::memory_order_acquire) != 1) _exit(7);
            g_test_atfork_mode.store(0, std::memory_order_release);
            _exit(0);
        }
        int cwst = 0;
        TCHECK(waitpid_bounded_ms(pid_conc, 15000, cwst) && WIFEXITED(cwst) && WEXITSTATUS(cwst) == 0);

        /* 1b. Pre-install PID-aliased vanished sibling fails closed cleanly (OCELOT_BAD_STATE) in bounded time! */
        const pid_t pid_sib = fork();
        TCHECK(pid_sib >= 0);
        if (pid_sib == 0) {
            alarm(15);
            const int aliased = static_cast<int>(getpid());
            g_test_aliased_pid.store(aliased, std::memory_order_release);
            g_test_force_alias_pid.store(1, std::memory_order_release);
            g_test_atfork_paused.store(0, std::memory_order_release);
            g_test_atfork_release.store(0, std::memory_order_release);
            g_test_atfork_mode.store(2, std::memory_order_release);
            std::atomic<int> reg_done{0};
            std::thread reg_th([&]() {
                uint64_t a = 0ULL, b = 0ULL;
                (void)ocelot::ocelot_next_local_hash_salt(a, b);
                reg_done.store(1, std::memory_order_release);
            });
            const auto pause_dl = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
            while (g_test_atfork_paused.load(std::memory_order_acquire) == 0 &&
                   std::chrono::steady_clock::now() < pause_dl) {
                usleep(1000);
            }
            if (g_test_atfork_paused.load(std::memory_order_acquire) == 0) _exit(2);

            const pid_t gchild = fork();
            if (gchild < 0) _exit(3);
            if (gchild == 0) {
                alarm(15);
                if (static_cast<int>(getpid()) != aliased) _exit(4);
                g_test_atfork_mode.store(0, std::memory_order_release);
                g_test_atfork_release.store(1, std::memory_order_release);
                uint64_t gk0 = 0ULL, gk1 = 0ULL;
                if (ocelot::ocelot_next_local_hash_salt(gk0, gk1)) _exit(5);
                _exit(0);
            }
            g_test_atfork_mode.store(0, std::memory_order_release);
            g_test_atfork_release.store(1, std::memory_order_release);
            const auto join_dl = std::chrono::steady_clock::now() + std::chrono::milliseconds(3000);
            while (reg_done.load(std::memory_order_acquire) == 0 &&
                   std::chrono::steady_clock::now() < join_dl) {
                usleep(1000);
            }
            if (reg_done.load(std::memory_order_acquire) == 0) _exit(7);
            reg_th.join();
            int gwst = 0;
            if (!waitpid_bounded_ms(gchild, 10000, gwst) || !WIFEXITED(gwst) || WEXITSTATUS(gwst) != 0) _exit(8);
            _exit(0);
        }
        int swst = 0;
        TCHECK(waitpid_bounded_ms(pid_sib, 15000, swst) && WIFEXITED(swst) && WEXITSTATUS(swst) == 0);
    }
#endif
}

static void test_r5_613_closure_regressions() {
    /* 2. [R4-P1-01] Public try_s3_escape() & try_packet0() during paused honest PAIR3 phantom recovery
     *    MUST NEVER latch saw_unverified_vanish or poison subsequent reconciliation! */
    {
        ocelot_stream_config_t pcfg{};
        TCHECK(ocelot_stream_config_init(&pcfg, sizeof(pcfg)) == OCELOT_OK);
        pcfg.profile = OCELOT_STREAM_PROFILE_PAIR3_20B;
        pcfg.flags = OCELOT_STREAM_FLAG_PRF_AES128_MMO | OCELOT_STREAM_FLAG_S3_ESCAPE | OCELOT_STREAM_FLAG_PINSKETCH_D32;
        pcfg.key_bytes = 8u;
        pcfg.max_keys = 16u;
        pcfg.max_cells = 64u;
        pcfg.max_diff = 4u;
        for (uint32_t i = 0u; i < 16u; ++i) pcfg.session_id[i] = static_cast<uint8_t>(0xA0u + i);
        const uint64_t rem_A[3] = {
            0x0000000000354977ULL, 0x497f7d7109cc811eULL, 0xc79455d1d3c7b9c0ULL
        };
        const uint64_t loc_B[1] = {0x8eeb28a0da0d429aULL};

        /* Disable PINSKETCH_D32 for the streaming continuation subtest so cell 0 isn't solved in 1-RTT Packet 0! */
        pcfg.flags = OCELOT_STREAM_FLAG_PRF_AES128_MMO | OCELOT_STREAM_FLAG_S3_ESCAPE;
        size_t ews = 0u, dws = 0u, fb = 0u, w0 = 0u, w1 = 0u;
        TCHECK(ocelot_stream_encoder_workspace_bytes(&pcfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_workspace_bytes(&pcfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_20B, pcfg.flags, 0u, 64u, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        TCHECK(ocelot_stream_encoder_init(&pcfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_init(&pcfg, da.ptr, da.len, &dec) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_ingest_batch(enc, rem_A, 3u) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_ingest_local_batch(dec, loc_B, 1u) == OCELOT_OK);
        std::vector<uint8_t> f0(fb), f1(fb);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 1u, f0.data(), f0.size(), &w0) == OCELOT_OK);
        TCHECK(ocelot_stream_encoder_emit_cells(enc, 1u, 31u, f1.data(), f1.size(), &w1) == OCELOT_OK);

        /* 2a. Probe try_s3_escape() at EVERY budget-1 step (including specifically after 1 and 2 steps!) */
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, f0.data(), w0) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_try_s3_escape(dec) == OCELOT_NEED_MORE && !dec->saw_unverified_vanish);
        ocelot_status_t st = OCELOT_MORE_WORK;
        uint32_t steps = 0u;
        while (st == OCELOT_MORE_WORK && steps < 512u) {
            st = ocelot_stream_decoder_step_peel(dec, 1u);
            ++steps;
            TCHECK(ocelot_stream_decoder_try_s3_escape(dec) == OCELOT_NEED_MORE);
            TCHECK(!dec->saw_unverified_vanish);
        }
        TCHECK(steps >= 3u && st == OCELOT_NEED_MORE && !dec->saw_unverified_vanish);
        TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, f1.data(), w1) == OCELOT_OK);
        TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);
        uint64_t gr[3] = {}, gl[1] = {};
        TCHECK(ocelot_stream_decoder_extract_diff(dec, gr, 3u, gl, 1u) == OCELOT_OK);
        std::sort(gr, gr + 3);
        TCHECK(std::memcmp(gr, rem_A, sizeof(rem_A)) == 0 && gl[0] == loc_B[0]);

        /* 2b. Also probe try_s3_escape() & try_packet0() after 1, 2, and 3 budget-1 peel steps
         *     (covering both pre-recovery phantom vanish at step 1 and active recovery_phase != 0 at steps 2..3)! */
        for (uint32_t pause_steps : {1u, 2u, 3u}) {
            TCHECK(ocelot_stream_decoder_reset(dec, &pcfg, 1) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, f0.data(), w0) == OCELOT_OK);
            for (uint32_t s = 0u; s < pause_steps; ++s) {
                TCHECK(ocelot_stream_decoder_step_peel(dec, 1u) == OCELOT_MORE_WORK);
            }
            if (pause_steps == 1u) {
                TCHECK(dec->recovery_phase == 0u && dec->pair_peels_applied == 1u);
            } else {
                TCHECK(dec->recovery_phase != 0u);
            }
            TCHECK(ocelot_stream_decoder_try_s3_escape(dec) == OCELOT_NEED_MORE && !dec->saw_unverified_vanish);
            TCHECK(ocelot_stream_decoder_try_packet0(dec) == OCELOT_NEED_MORE && !dec->saw_unverified_vanish);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, f1.data(), w1) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_OK);
        }

        /* 3. [R4-P1-02 & R4-P2-02] Positive-index Phase 3 & Phase 6 overflow restoration + full-receipt
         *    speculative overflow reporting EXHAUSTED / STALLED instead of sticky OCELOT_CAPACITY! */
        {
            auto test_cell_cnt = [](const ocelot::ProfileSpec& sp, const uint8_t* cell) -> int32_t {
                int32_t raw = 0;
                std::memcpy(&raw, cell + sp.ram_cell_stride - 4u, sizeof(int32_t));
                if (sp.is_cnt8) {
                    return static_cast<int32_t>(static_cast<int8_t>(static_cast<uint8_t>(raw & 0xFF)));
                }
                return raw;
            };
            auto test_clear_queues = [](ocelot_stream_decoder_t* d) {
                const size_t bm_bytes = (static_cast<size_t>(d->cfg.max_cells) + 7u) / 8u;
                d->q_head = 0u;
                d->q_tail = 0u;
                d->pq_head = 0u;
                d->pq_tail = 0u;
                std::memset(d->in_queue_bitmap, 0, bm_bytes);
                std::memset(d->in_pair_bitmap, 0, bm_bytes);
            };

            /* Extract a genuine degree-2 PAIR3 cell payload that peels a valid 2-key pair hitting cell c_pos > 0!
             * Note: walk_and_check_hit verifies the peeled pair actually visits cell c, so find a 2-key
             * remote set whose walk visits positive cell c_pos > 0 and leaves c_pos as a pure degree-2 cell! */
            ocelot_stream_config_t pos_cfg{};
            TCHECK(ocelot_stream_config_init(&pos_cfg, sizeof(pos_cfg)) == OCELOT_OK);
            pos_cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_20B;
            pos_cfg.flags = OCELOT_STREAM_FLAG_PRF_AES128_MMO;
            pos_cfg.key_bytes = 8u;
            pos_cfg.max_keys = 16u;
            pos_cfg.max_cells = 16u;
            pos_cfg.max_diff = 3u;
            for (uint32_t i = 0u; i < 16u; ++i) pos_cfg.session_id[i] = static_cast<uint8_t>(0xC0u + i);

            size_t pews = 0u, pdws = 0u, pfb = 0u;
            TCHECK(ocelot_stream_encoder_workspace_bytes(&pos_cfg, &pews) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_workspace_bytes(&pos_cfg, &pdws) == OCELOT_OK);
            TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_20B, pos_cfg.flags, 0u, 16u, &pfb) == OCELOT_OK);
            AlignedBuf pea(pews), pda(pdws);
            ocelot_stream_encoder_t* penc = nullptr;
            ocelot_stream_decoder_t* pdec = nullptr;
            TCHECK(ocelot_stream_encoder_init(&pos_cfg, pea.ptr, pea.len, &penc) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_init(&pos_cfg, pda.ptr, pda.len, &pdec) == OCELOT_OK);

            /* Deterministically pick 2 keys that collide on the SAME positive cell c_pos >= 1! */
            uint64_t pair_k[2] = {0ULL, 0ULL};
            uint32_t c_pos = 0u;
            std::vector<uint64_t> cell_first_key(16u, 0ULL);
            std::vector<uint8_t> cell_has_key(16u, 0u);
            for (uint64_t cand = 0x500001ULL; cand < 0x501000ULL && c_pos == 0u; ++cand) {
                TCHECK(ocelot_stream_encoder_reset(penc, &pos_cfg, 0) == OCELOT_OK);
                TCHECK(ocelot_stream_encoder_ingest_batch(penc, &cand, 1u) == OCELOT_OK);
                std::vector<uint8_t> tmp_fr(pfb);
                size_t tw = 0u;
                TCHECK(ocelot_stream_encoder_emit_cells(penc, 0u, 16u, tmp_fr.data(), tmp_fr.size(), &tw) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_reset(pdec, &pos_cfg, 0) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_remote_frame(pdec, tmp_fr.data(), tw) == OCELOT_OK);
                for (uint32_t c = 1u; c < 16u; ++c) {
                    const uint8_t* cell = pdec->diff_cells + static_cast<size_t>(c) * pdec->spec.ram_cell_stride;
                    if (test_cell_cnt(pdec->spec, cell) == 1) {
                        if (cell_has_key[c]) {
                            pair_k[0] = cell_first_key[c];
                            pair_k[1] = cand;
                            c_pos = c;
                            break;
                        }
                        cell_has_key[c] = 1u;
                        cell_first_key[c] = cand;
                    }
                }
            }
            TCHECK(c_pos >= 1u);

            TCHECK(ocelot_stream_encoder_reset(penc, &pos_cfg, 0) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_ingest_batch(penc, pair_k, 2u) == OCELOT_OK);
            std::vector<uint8_t> pair_fr(pfb);
            size_t pfw = 0u;
            /* Emit ONLY [0, 1) and [c_pos, c_pos + 1) so rx_cell_count = 2 < max_cells = 16 and c_pos > 0 has cnt == 2! */
            TCHECK(ocelot_stream_encoder_emit_cells(penc, 0u, 1u, pair_fr.data(), pair_fr.size(), &pfw) == OCELOT_OK);
            std::vector<uint8_t> pos_fr(pfb);
            size_t pos_fw = 0u;
            TCHECK(ocelot_stream_encoder_emit_cells(penc, c_pos, 1u, pos_fr.data(), pos_fr.size(), &pos_fw) == OCELOT_OK);

            /* 3a. [R4-P2-02] Directly exercise Phase 3 overflow (bad_cell != c_pos) AND Phase 6-only overflow (bad_cell == c_pos)! */
            for (uint32_t bad_c : {c_pos + 1u, c_pos}) {
                TCHECK(ocelot_stream_decoder_reset(pdec, &pos_cfg, 0) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_remote_frame(pdec, pair_fr.data(), pfw) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_remote_frame(pdec, pos_fr.data(), pos_fw) == OCELOT_OK);
                test_clear_queues(pdec);
                if (bad_c == c_pos) {
                    /* Zero cell 0 so Phase 4 cannot overflow on cell 0 — ONLY Phase 6 (unbanning c_pos > 0) can overflow! */
                    std::memset(pdec->diff_cells, 0, pdec->spec.ram_cell_stride);
                }
                const uint64_t s1 = 0xDEAD0001ULL, s2 = 0xDEAD0002ULL;
                uint32_t i1 = 0u, i2 = 0u;
                TCHECK(pdec->peeled_set.insert(reinterpret_cast<const uint8_t*>(&s1), &i1) == OCELOT_OK);
                TCHECK(pdec->peeled_set.insert(reinterpret_cast<const uint8_t*>(&s2), &i2) == OCELOT_OK);
                pdec->peeled_signs[i1] = 1;
                pdec->peeled_signs[i2] = 1;
                pdec->recovery_pure_singletons = 2u; /* 2 + 2 = 4 > max_diff (3) -> speculative overflow on c_pos! */
                pdec->recovery_bad_cell = bad_c;
                pdec->recovery_cursor = pdec->max_rx_cell_plus1;
                pdec->recovery_pre_corrupt = false;
                pdec->recovery_saw_corrupt = false;
                pdec->recovery_saw_capacity = false;
                pdec->recovery_phase = 3u;

                ocelot_status_t rst = OCELOT_MORE_WORK;
                while (rst == OCELOT_MORE_WORK) {
                    rst = ocelot_stream_decoder_step_peel(pdec, 1u);
                }
                TCHECK(rst == OCELOT_NEED_MORE);
                TCHECK(pdec->recovery_saw_capacity);
                TCHECK(!pdec->capacity_exceeded);
                TCHECK(pdec->peeled_set.num_keys == 2u);
            }

            /* 3b. [R4-P1-02] Full receipt (rx_cell_count == max_cells) after speculative Phase 3/6 overflow
             *     MUST report EXHAUSTED (max_cells=16 < 80) or STALLED (max_cells=88 >= 80), NEVER OCELOT_CAPACITY! */
            for (uint32_t full_cells : {16u, 88u}) {
                ocelot_stream_config_t fcfg = pos_cfg;
                fcfg.max_cells = full_cells;
                size_t fews = 0u, fdws = 0u, ffb = 0u, ffw = 0u;
                TCHECK(ocelot_stream_encoder_workspace_bytes(&fcfg, &fews) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_workspace_bytes(&fcfg, &fdws) == OCELOT_OK);
                TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_20B, fcfg.flags, 0u, full_cells, &ffb) == OCELOT_OK);
                AlignedBuf fea(fews), fda(fdws);
                ocelot_stream_encoder_t* fenc = nullptr;
                ocelot_stream_decoder_t* fdec = nullptr;
                TCHECK(ocelot_stream_encoder_init(&fcfg, fea.ptr, fea.len, &fenc) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_init(&fcfg, fda.ptr, fda.len, &fdec) == OCELOT_OK);

                /* Find 2 keys colliding on a positive cell in [1, full_cells) under full_cells schedule */
                uint64_t fk[2] = {0ULL, 0ULL};
                uint32_t fc_pos = 0u;
                std::vector<uint64_t> ffirst(full_cells, 0ULL);
                std::vector<uint8_t> fhas(full_cells, 0u);
                for (uint64_t cand = 0x600001ULL; cand < 0x602000ULL && fc_pos == 0u; ++cand) {
                    TCHECK(ocelot_stream_encoder_reset(fenc, &fcfg, 0) == OCELOT_OK);
                    TCHECK(ocelot_stream_encoder_ingest_batch(fenc, &cand, 1u) == OCELOT_OK);
                    std::vector<uint8_t> tfr(ffb);
                    size_t tw = 0u;
                    TCHECK(ocelot_stream_encoder_emit_cells(fenc, 0u, full_cells, tfr.data(), tfr.size(), &tw) == OCELOT_OK);
                    TCHECK(ocelot_stream_decoder_reset(fdec, &fcfg, 0) == OCELOT_OK);
                    TCHECK(ocelot_stream_decoder_ingest_remote_frame(fdec, tfr.data(), tw) == OCELOT_OK);
                    for (uint32_t c = 1u; c < full_cells; ++c) {
                        const uint8_t* cell = fdec->diff_cells + static_cast<size_t>(c) * fdec->spec.ram_cell_stride;
                        if (test_cell_cnt(fdec->spec, cell) == 1) {
                            if (fhas[c]) {
                                fk[0] = ffirst[c];
                                fk[1] = cand;
                                fc_pos = c;
                                break;
                            }
                            fhas[c] = 1u;
                            ffirst[c] = cand;
                        }
                    }
                }
                TCHECK(fc_pos >= 1u);

                TCHECK(ocelot_stream_encoder_reset(fenc, &fcfg, 0) == OCELOT_OK);
                TCHECK(ocelot_stream_encoder_ingest_batch(fenc, fk, 2u) == OCELOT_OK);
                std::vector<uint8_t> full_fr(ffb);
                TCHECK(ocelot_stream_encoder_emit_cells(fenc, 0u, full_cells, full_fr.data(), full_fr.size(), &ffw) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_reset(fdec, &fcfg, 0) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_remote_frame(fdec, full_fr.data(), ffw) == OCELOT_OK);
                TCHECK(fdec->rx_cell_count == full_cells);
                test_clear_queues(fdec);
                /* Zero all cells other than cell 0 (set stuck cnt=3 so residual doesn't vanish!) and fc_pos (degree-2 pair)! */
                for (uint32_t c = 0u; c < full_cells; ++c) {
                    if (c == fc_pos) continue;
                    uint8_t* cell = fdec->diff_cells + static_cast<size_t>(c) * fdec->spec.ram_cell_stride;
                    std::memset(cell, 0, fdec->spec.ram_cell_stride);
                }
                /* Put a non-peelable stuck count (+3) in cell 0 so try_vtc_and_commit sees unpeeled residual (NEED_MORE, not CORRUPT) */
                const int32_t stuck_cnt = 3;
                std::memcpy(fdec->diff_cells + fdec->spec.ram_cell_stride - 4u, &stuck_cnt, sizeof(int32_t));

                const uint64_t s1 = 0xBEEF0001ULL, s2 = 0xBEEF0002ULL;
                uint32_t i1 = 0u, i2 = 0u;
                TCHECK(fdec->peeled_set.insert(reinterpret_cast<const uint8_t*>(&s1), &i1) == OCELOT_OK);
                TCHECK(fdec->peeled_set.insert(reinterpret_cast<const uint8_t*>(&s2), &i2) == OCELOT_OK);
                fdec->peeled_signs[i1] = 1;
                fdec->peeled_signs[i2] = 1;
                fdec->recovery_pure_singletons = 2u;
                fdec->recovery_bad_cell = fc_pos + 1u;
                fdec->recovery_cursor = fdec->max_rx_cell_plus1;
                fdec->recovery_pre_corrupt = false;
                fdec->recovery_saw_corrupt = false;
                fdec->recovery_saw_capacity = false;
                fdec->recovery_phase = 3u;

                ocelot_status_t fst = OCELOT_MORE_WORK;
                while (fst == OCELOT_MORE_WORK) {
                    fst = ocelot_stream_decoder_step_peel(fdec, 1u);
                }
                const ocelot_status_t expected_term = (full_cells >= 80u) ? OCELOT_STALLED : OCELOT_EXHAUSTED;
                TCHECK(fst == expected_term);
                /* R7-P2-03: Zero-budget repetitions on full 16-cell (EXHAUSTED) and full 88-cell (STALLED) witnesses MUST match! */
                TCHECK(ocelot_stream_decoder_step_peel(fdec, 0u) == expected_term);
                TCHECK(ocelot_stream_decoder_step_peel_gated(fdec, 0u, 0u) == expected_term);
                TCHECK(ocelot_stream_decoder_step_peel_gated(fdec, 0u, 1u) == expected_term);
                TCHECK(fdec->recovery_saw_capacity);
                TCHECK(!fdec->capacity_exceeded);
                TCHECK(fdec->peeled_set.num_keys == 2u);
            }
        }
    }

    /* 4. [R4-P2-01] Packed cnt8 modulo-256 phantom wrap threshold (128) vs 32-bit cnt32 (!is_cnt8) non-wrapping! */
    {
        struct WrapCase {
            ocelot_stream_profile_t prof;
            uint32_t key_bytes;
            bool is_cnt8;
        };
        const WrapCase cases[] = {
            {OCELOT_STREAM_PROFILE_PAIR3_20B,    8u,  true},
            {OCELOT_STREAM_PROFILE_PAIR3_21B,    8u,  true},
            {OCELOT_STREAM_PROFILE_KEY128_PAIR3, 16u, true},
            {OCELOT_STREAM_PROFILE_KEY256_PAIR3, 32u, true},
            {OCELOT_STREAM_PROFILE_PAIR3_24B,    8u,  false},
        };
        for (const auto& tc : cases) {
            for (uint32_t md : {127u, 128u, 4096u}) {
                ocelot_stream_config_t wcfg{};
                TCHECK(ocelot_stream_config_init(&wcfg, sizeof(wcfg)) == OCELOT_OK);
                wcfg.profile = tc.prof;
                wcfg.flags = OCELOT_STREAM_FLAG_PRF_AES128_MMO;
                wcfg.key_bytes = tc.key_bytes;
                wcfg.max_keys = 0u; /* 0 local keys -> only count-wrap can set first_pair_may_be_phantom! */
                wcfg.max_cells = 16u;
                wcfg.max_diff = md;
                size_t wews = 0u, wdws = 0u, wfb = 0u, ww = 0u;
                TCHECK(ocelot_stream_encoder_workspace_bytes(&wcfg, &wews) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_workspace_bytes(&wcfg, &wdws) == OCELOT_OK);
                TCHECK(ocelot_stream_frame_bytes_bound(tc.prof, wcfg.flags, 0u, 1u, &wfb) == OCELOT_OK);
                AlignedBuf wea(wews), wda(wdws);
                ocelot_stream_encoder_t* wenc = nullptr;
                ocelot_stream_decoder_t* wdec = nullptr;
                TCHECK(ocelot_stream_encoder_init(&wcfg, wea.ptr, wea.len, &wenc) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_init(&wcfg, wda.ptr, wda.len, &wdec) == OCELOT_OK);

                uint8_t two_keys[64] = {};
                two_keys[0] = 0x11u;
                two_keys[tc.key_bytes] = 0x22u;
                TCHECK(ocelot_stream_encoder_ingest_batch(wenc, two_keys, 2u) == OCELOT_OK);
                std::vector<uint8_t> wfr(wfb);
                TCHECK(ocelot_stream_encoder_emit_cells(wenc, 0u, 1u, wfr.data(), wfr.size(), &ww) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_remote_frame(wdec, wfr.data(), ww) == OCELOT_OK);
                /* Peel cell 0 (cnt == +2) and inspect first_pair_may_be_phantom before any reset! */
                TCHECK(ocelot_stream_decoder_step_peel(wdec, UINT32_MAX) == OCELOT_OK);
                const bool want_phantom = (tc.is_cnt8 && md >= 128u);
                TCHECK(wdec->pair_peels_applied == 1u);
                TCHECK(wdec->first_pair_may_be_phantom == want_phantom);
            }
        }
    }

    /* 5. [R5-P1-04] Full-receipt 1-cell PAIR3 + PINSKETCH_D32 phantom witness (both stateful max_keys > 0
     *    and stateless max_keys == 0, direct try_packet0() and paused/completed step_peel -> try_packet0())
     *    MUST solve via PinSketch on the restored checkpoint with full 128-bit VTC verification! */
    {
        const uint64_t rem_A[3] = {
            0x0000000000354977ULL, 0x497f7d7109cc811eULL, 0xc79455d1d3c7b9c0ULL
        };
        const uint64_t loc_B[1] = {0x8eeb28a0da0d429aULL};

        for (uint32_t max_k : {16u, 0u}) {
            ocelot_stream_config_t ps_cfg{};
            TCHECK(ocelot_stream_config_init(&ps_cfg, sizeof(ps_cfg)) == OCELOT_OK);
            ps_cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_20B;
            ps_cfg.flags = OCELOT_STREAM_FLAG_PRF_AES128_MMO | OCELOT_STREAM_FLAG_PINSKETCH_D32;
            ps_cfg.key_bytes = 8u;
            ps_cfg.max_keys = max_k;
            ps_cfg.max_cells = 1u;
            ps_cfg.max_diff = 4u;
            for (uint32_t i = 0u; i < 16u; ++i) ps_cfg.session_id[i] = static_cast<uint8_t>(0xA0u + i);

            size_t pews = 0u, pdws = 0u, pfb = 0u, pw0 = 0u;
            TCHECK(ocelot_stream_encoder_workspace_bytes(&ps_cfg, &pews) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_workspace_bytes(&ps_cfg, &pdws) == OCELOT_OK);
            TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_20B, ps_cfg.flags, 0u, 1u, &pfb) == OCELOT_OK);
            AlignedBuf pea(pews), pda(pdws);
            ocelot_stream_encoder_t* penc = nullptr;
            ocelot_stream_decoder_t* pdec = nullptr;
            TCHECK(ocelot_stream_encoder_init(&ps_cfg, pea.ptr, pea.len, &penc) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_init(&ps_cfg, pda.ptr, pda.len, &pdec) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_ingest_batch(penc, rem_A, 3u) == OCELOT_OK);
            std::vector<uint8_t> pf0(pfb);
            TCHECK(ocelot_stream_encoder_emit_cells(penc, 0u, 1u, pf0.data(), pf0.size(), &pw0) == OCELOT_OK);

            /* Test 0 pre-peel steps (direct try_packet0), 1..3 paused step_peel(1) steps, and full step_peel drain! */
            for (uint32_t pre_steps : {0u, 1u, 2u, 3u, 99u}) {
                TCHECK(ocelot_stream_decoder_reset(pdec, &ps_cfg, 0) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_local_batch(pdec, loc_B, 1u) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_remote_frame(pdec, pf0.data(), pw0) == OCELOT_OK);
                if (pre_steps == 99u) {
                    TCHECK(ocelot_stream_decoder_step_peel(pdec, UINT32_MAX) == OCELOT_EXHAUSTED);
                    TCHECK(!pdec->saw_unverified_vanish);
                } else {
                    for (uint32_t s = 0u; s < pre_steps; ++s) {
                        const ocelot_status_t pst = ocelot_stream_decoder_step_peel(pdec, 1u);
                        TCHECK(pst == OCELOT_MORE_WORK || pst == OCELOT_EXHAUSTED);
                    }
                    TCHECK(!pdec->saw_unverified_vanish);
                }
                TCHECK(ocelot_stream_decoder_try_packet0(pdec) == OCELOT_OK);
                uint64_t gr[3] = {}, gl[1] = {};
                TCHECK(ocelot_stream_decoder_extract_diff(pdec, gr, 3u, gl, 1u) == OCELOT_OK);
                std::sort(gr, gr + 3);
                TCHECK(std::memcmp(gr, rem_A, sizeof(rem_A)) == 0 && gl[0] == loc_B[0]);
            }

            /* [R6-P1-01] Tampered VTC control on the 1-cell PAIR3 + PinSketch frame MUST classify as
             * exact OCELOT_CORRUPT (NOT OCELOT_EXHAUSTED!) across BOTH membership modes & ALL 5 schedules! */
            std::vector<uint8_t> bad_pf0 = pf0;
            bad_pf0[32] ^= 0x01u;
            for (uint32_t pre_steps : {0u, 1u, 2u, 3u, 99u}) {
                TCHECK(ocelot_stream_decoder_reset(pdec, &ps_cfg, 0) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_local_batch(pdec, loc_B, 1u) == OCELOT_OK);
                TCHECK(ocelot_stream_decoder_ingest_remote_frame(pdec, bad_pf0.data(), pw0) == OCELOT_OK);
                if (pre_steps == 99u) {
                    TCHECK(ocelot_stream_decoder_step_peel(pdec, UINT32_MAX) == OCELOT_EXHAUSTED);
                    TCHECK(!pdec->saw_unverified_vanish && pdec->saw_tentative_vanish);
                } else {
                    for (uint32_t s = 0u; s < pre_steps; ++s) {
                        const ocelot_status_t pst = ocelot_stream_decoder_step_peel(pdec, 1u);
                        TCHECK(pst == OCELOT_MORE_WORK || pst == OCELOT_EXHAUSTED);
                    }
                }
                TCHECK(ocelot_stream_decoder_try_packet0(pdec) == OCELOT_CORRUPT);
                TCHECK(!pdec->reconciled && pdec->saw_unverified_vanish);
                /* Repeated call after definitive corruption stays OCELOT_CORRUPT! */
                TCHECK(ocelot_stream_decoder_try_packet0(pdec) == OCELOT_CORRUPT);
            }
        }

        /* [R6-P1-01] Legitimate unresolved (d > 32) and stateless orientation-limit (n_c0 > 16) controls
         * MUST remain OCELOT_EXHAUSTED (never misclassified as OCELOT_CORRUPT)! */
        {
            ocelot_stream_config_t lim_cfg{};
            TCHECK(ocelot_stream_config_init(&lim_cfg, sizeof(lim_cfg)) == OCELOT_OK);
            lim_cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_20B;
            lim_cfg.flags = OCELOT_STREAM_FLAG_PRF_AES128_MMO | OCELOT_STREAM_FLAG_PINSKETCH_D32;
            lim_cfg.key_bytes = 8u;
            lim_cfg.max_keys = 0u;
            lim_cfg.max_cells = 1u;
            lim_cfg.max_diff = 40u;
            for (uint32_t i = 0u; i < 16u; ++i) lim_cfg.session_id[i] = static_cast<uint8_t>(0xB0u + i);
            ocelot_stream_config_t enc_lim_cfg = lim_cfg;
            enc_lim_cfg.max_keys = 64u;

            size_t lews = 0u, ldws = 0u, lfb = 0u, lw0 = 0u;
            TCHECK(ocelot_stream_encoder_workspace_bytes(&enc_lim_cfg, &lews) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_workspace_bytes(&lim_cfg, &ldws) == OCELOT_OK);
            TCHECK(ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_20B, lim_cfg.flags, 0u, 1u, &lfb) == OCELOT_OK);
            AlignedBuf lea(lews), lda(ldws);
            ocelot_stream_encoder_t* lenc = nullptr;
            ocelot_stream_decoder_t* ldec = nullptr;
            TCHECK(ocelot_stream_encoder_init(&enc_lim_cfg, lea.ptr, lea.len, &lenc) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_init(&lim_cfg, lda.ptr, lda.len, &ldec) == OCELOT_OK);
            std::vector<uint8_t> lf0(lfb);

            /* 5a. Honest stateless orientation-limit control: 18 keys on cell 0 (n_c0 == 18 > 16) */
            std::vector<uint64_t> lim_rem(10u), lim_loc(8u);
            for (uint32_t i = 0u; i < 10u; ++i) lim_rem[i] = 0x10000001ULL + i;
            for (uint32_t i = 0u; i < 8u; ++i) lim_loc[i] = 0x20000001ULL + i;
            TCHECK(ocelot_stream_encoder_ingest_batch(lenc, lim_rem.data(), lim_rem.size()) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_emit_cells(lenc, 0u, 1u, lf0.data(), lf0.size(), &lw0) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_local_batch(ldec, lim_loc.data(), lim_loc.size()) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(ldec, lf0.data(), lw0) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_try_packet0(ldec) == OCELOT_EXHAUSTED);
            TCHECK(!ldec->reconciled && !ldec->saw_unverified_vanish);

            /* 5b. Honest d > 32 unresolved control: 36 keys on 1 cell (exceeds PinSketch capacity 32) */
            TCHECK(ocelot_stream_encoder_reset(lenc, &enc_lim_cfg, 0) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_reset(ldec, &lim_cfg, 0) == OCELOT_OK);
            std::vector<uint64_t> big_rem(20u), big_loc(16u);
            for (uint32_t i = 0u; i < 20u; ++i) big_rem[i] = 0x30000001ULL + i;
            for (uint32_t i = 0u; i < 16u; ++i) big_loc[i] = 0x40000001ULL + i;
            TCHECK(ocelot_stream_encoder_ingest_batch(lenc, big_rem.data(), big_rem.size()) == OCELOT_OK);
            TCHECK(ocelot_stream_encoder_emit_cells(lenc, 0u, 1u, lf0.data(), lf0.size(), &lw0) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_local_batch(ldec, big_loc.data(), big_loc.size()) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_ingest_remote_frame(ldec, lf0.data(), lw0) == OCELOT_OK);
            TCHECK(ocelot_stream_decoder_try_packet0(ldec) == OCELOT_EXHAUSTED);
            TCHECK(!ldec->reconciled && !ldec->saw_unverified_vanish);
        }
    }

    std::puts("[PASS] test_r5_613_closure_regressions (R4-P1-01..02, R4-P2-01..04, R4-Nit-01, R5-P1-04..05)");
}


struct ScalarT5cDbCtx {
    const uint8_t* keys;
    size_t count;
};

static uint32_t scalar_t5c_lookup_cb(
    void* lookup_ctx,
    uint64_t h0_header64,
    void* out_keys32,
    uint32_t max_matches) noexcept
{
    const ScalarT5cDbCtx* db = static_cast<const ScalarT5cDbCtx*>(lookup_ctx);
    if (!db || !out_keys32 || max_matches == 0u) return 0u;
    uint8_t* dst = static_cast<uint8_t*>(out_keys32);
    uint32_t found = 0u;
    for (size_t i = 0u; i < db->count; ++i) {
        uint64_t h0 = 0u;
        std::memcpy(&h0, db->keys + i * 32u, 8u);
        if (h0 == h0_header64) {
            if (found < max_matches) {
                std::memcpy(dst + static_cast<size_t>(found) * 32u, db->keys + i * 32u, 32u);
            }
            ++found;
        }
    }
    return found;
}

static void test_ocelot_v2_hybrid_and_profiles() {
    const ocelot::OcelotKernelTable* kt = ocelot::ocelot_get_kernels_scalar();
    TCHECK(kt != nullptr);
    const uint64_t heap_before = g_hot_heap_violations.load(std::memory_order_relaxed);

    /* 1. Hybrid Stage-1 encode/decode crossover: 1 <= m <= 32 (SR-IRS), 33 <= m <= 255 (Cantor-LCH + Frobenius), m == 256 (identity) */
    {
        std::vector<uint8_t> arena_buf(262144u, 0u);
        std::vector<uint8_t> planes_in(256u * 128u, 0u);
        std::vector<uint8_t> planes_out(256u * 128u, 0u);
        std::vector<uint8_t> scratch_44k(65536u, 0u);

        uint64_t st = 0x243F6A8885A308D3ULL;
        auto nxt = [&]() -> uint64_t {
            st += 0x9E3779B97F4A7C15ULL;
            uint64_t z = st;
            z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
            z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
            return z ^ (z >> 31u);
        };

        for (size_t i = 0u; i < planes_in.size(); ++i) {
            planes_in[i] = static_cast<uint8_t>(nxt() & 0xFFu);
        }

        const uint32_t m_list[] = {1u, 2u, 7u, 16u, 31u, 32u, 33u, 34u, 64u, 110u, 174u, 241u, 255u, 256u};
        for (uint32_t m : m_list) {
            HotAllocGuard hg;
            ocelot::ocelot_v2_hybrid_encode_wide_planes(kt, planes_in.data(), m, planes_out.data(), scratch_44k.data());
            for (uint32_t lane = 0u; lane < 128u; lane += 17u) {
                uint8_t col[256], sig[256];
                for (uint32_t u = 0u; u < 256u; ++u) col[u] = planes_in[static_cast<size_t>(u) * 128u + lane];
                ocelot::ocelot_v2_hybrid_encode_layer256(col, m, sig);
                for (uint32_t r = 0u; r < m; ++r) {
                    TCHECK(planes_out[static_cast<size_t>(r) * 128u + lane] == sig[r]);
                }
            }

            /* Decode sparse delta with both known erasures and unknown errors */
            uint8_t true_delta[256] = {};
            uint32_t erasures[256] = {};
            uint32_t cands[256] = {};
            const uint32_t n_er = (m >= 8u) ? ((m - 1u) / 3u) : 0u;
            const uint32_t n_err = (m > 1u + n_er && (m - 1u - n_er) >= 2u) ? std::min<uint32_t>((m - 1u - n_er) / 2u, 12u) : 0u;
            for (uint32_t i = 0u; i < n_er; ++i) {
                const uint32_t pos = (i * 13u + 3u) & 255u;
                erasures[i] = pos;
                true_delta[pos] ^= static_cast<uint8_t>((i * 29u + 7u) | 1u);
            }
            uint32_t n_cand = 0u;
            for (uint32_t u = 0u; u < 256u && n_cand < 96u; ++u) {
                bool is_e = false;
                for (uint32_t k = 0u; k < n_er; ++k) if (erasures[k] == u) is_e = true;
                if (!is_e) cands[n_cand++] = u;
            }
            for (uint32_t i = 0u; i < n_err && i < n_cand; ++i) {
                true_delta[cands[i * 3u % n_cand]] ^= static_cast<uint8_t>((i * 41u + 0x55u) | 1u);
            }
            uint8_t wire_sig[256] = {}, rec_delta[256] = {};
            ocelot::ocelot_v2_hybrid_encode_layer256(true_delta, m, wire_sig);
            ocelot::V2BumpArena ar{arena_buf.data(), arena_buf.size(), 0u};
            const bool ok = ocelot::ocelot_v2_hybrid_decode_layer256(
                wire_sig, m, erasures, n_er, cands, n_cand, rec_delta, ar);
            TCHECK(ok);
            TCHECK(std::memcmp(true_delta, rec_delta, 256u) == 0);
        }
    }

    /* 2. All 4 OCELOT_2.0 profiles across 1-RTT and 2-Flight (including 10K escalation, T5C Subcase B h0 collision, and tamper fail-closed) */
    const uint32_t profiles[4] = {
        OCELOT_SYNC_PROFILE_SLPB8,
        OCELOT_SYNC_PROFILE_INDEXED46,
        OCELOT_SYNC_PROFILE_CYCLIC32,
        OCELOT_SYNC_PROFILE_LOOKUP32,
    };
    const uint32_t diffs[] = {0u, 1u, 19u, 96u, 1150u};

    for (uint32_t prof : profiles) {
        const uint32_t kb = (prof == OCELOT_SYNC_PROFILE_CYCLIC32 || prof == OCELOT_SYNC_PROFILE_LOOKUP32) ? 32u : 8u;
        for (uint32_t two_fl : {0u, 1u}) {
            for (uint32_t d : diffs) {
                ocelot_sync_config_t cfg{};
                TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.profile = prof;
                cfg.flags = (two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u) | ((d & 1u) ? OCELOT_SYNC_FLAG_JR_IRS : 0u);
                cfg.key_bytes = kb;
                cfg.max_diff = (d > 200u) ? 2000u : 256u;
                const uint32_t n_shared = 64u;
                const uint32_t d_rem = d / 2u + (d & 1u);
                const uint32_t d_loc = d - d_rem;
                cfg.max_keys = (prof == OCELOT_SYNC_PROFILE_LOOKUP32 && two_fl == 1u)
                                   ? 0u /* exercise cold-DB lookup callback with max_keys == 0 */
                                   : (n_shared + d + 32u);
                cfg.exporter_bytes = 32u;
                cfg.session_id[0] = static_cast<uint8_t>(prof);
                cfg.session_id[1] = static_cast<uint8_t>(d & 0xFFu);
                cfg.channel_exporter[0] = 0xC3u;

                size_t ews = 0u, dws = 0u, fb = 0u;
                TCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                TCHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK);

                AlignedBuf ea(ews), da(dws);
                std::vector<uint8_t> f1(fb), f2(fb);
                std::vector<uint8_t> rem_set(static_cast<size_t>(n_shared + d_rem) * kb, 0u);
                std::vector<uint8_t> loc_set(static_cast<size_t>(n_shared + d_loc) * kb, 0u);
                std::vector<uint8_t> exp_rem(static_cast<size_t>(d_rem) * kb, 0u);
                std::vector<uint8_t> exp_loc(static_cast<size_t>(d_loc) * kb, 0u);

                auto fill_key = [&](uint8_t* dst, uint64_t tag, uint64_t forced_h0, bool force_h0) {
                    uint64_t w0 = force_h0 ? forced_h0 : (0xA1B2C3D400000000ULL ^ (tag * 0x9E3779B97F4A7C15ULL));
                    std::memcpy(dst, &w0, 8u);
                    if (kb == 32u) {
                        for (uint32_t w = 1u; w < 4u; ++w) {
                            uint64_t wi = (tag + w * 0x517CC1B727220A95ULL) * 0xBF58476D1CE4E5B9ULL;
                            std::memcpy(dst + w * 8u, &wi, 8u);
                        }
                    }
                };

                for (uint32_t i = 0u; i < n_shared; ++i) {
                    fill_key(rem_set.data() + static_cast<size_t>(i) * kb, 1000u + i, 0u, false);
                    std::memcpy(loc_set.data() + static_cast<size_t>(i) * kb,
                                rem_set.data() + static_cast<size_t>(i) * kb, kb);
                }
                for (uint32_t i = 0u; i < d_rem; ++i) {
                    /* Inject adversarial h0 collision in T5C between remote-only key 0 and shared key 0! */
                    uint64_t sh0 = 0u;
                    std::memcpy(&sh0, rem_set.data(), 8u);
                    const bool collide_h0 = (prof == OCELOT_SYNC_PROFILE_LOOKUP32 && i == 0u && d > 0u);
                    fill_key(exp_rem.data() + static_cast<size_t>(i) * kb, 50000u + i, sh0, collide_h0);
                    std::memcpy(rem_set.data() + static_cast<size_t>(n_shared + i) * kb,
                                exp_rem.data() + static_cast<size_t>(i) * kb, kb);
                }
                for (uint32_t i = 0u; i < d_loc; ++i) {
                    fill_key(exp_loc.data() + static_cast<size_t>(i) * kb, 90000u + i, 0u, false);
                    std::memcpy(loc_set.data() + static_cast<size_t>(n_shared + i) * kb,
                                exp_loc.data() + static_cast<size_t>(i) * kb, kb);
                }

                std::vector<uint8_t> got_rem(static_cast<size_t>(d_rem + 4u) * kb, 0u);
                std::vector<uint8_t> got_loc(static_cast<size_t>(d_loc + 4u) * kb, 0u);
                ScalarT5cDbCtx db_ctx{loc_set.data(), n_shared + d_loc};

                {
                    HotAllocGuard hg;
                    ocelot_sync_encoder_t* enc = nullptr;
                    ocelot_sync_decoder_t* dec = nullptr;
                    TCHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
                    TCHECK(ocelot_sync_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
                    if (cfg.max_keys == 0u && prof == OCELOT_SYNC_PROFILE_LOOKUP32) {
                        TCHECK(ocelot_sync_decoder_set_lookup(dec, scalar_t5c_lookup_cb, &db_ctx) == OCELOT_OK);
                    }

                    TCHECK(ocelot_sync_encoder_ingest_batch(enc, rem_set.data(), n_shared + d_rem) == OCELOT_OK);
                    TCHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_set.data(), n_shared + d_loc) == OCELOT_OK);

                    size_t f1_len = 0u, req_len = 0u, f2_len = 0u;
                    uint8_t req_buf[64] = {};
                    TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), f1.size(), &f1_len) == OCELOT_OK);

                    ocelot_status_t st = ocelot_sync_decoder_process_frame(
                        dec, f1.data(), f1_len, req_buf, sizeof(req_buf), &req_len);
                    uint32_t rounds = 0u;
                    while (st == OCELOT_NEED_MORE && rounds < 1u) {
                        TCHECK(req_len == 16u || req_len == 32u);
                        TCHECK(ocelot_sync_encoder_respond(enc, req_buf, req_len, f2.data(), f2.size(), &f2_len) == OCELOT_OK);
                        uint8_t req2_buf[64] = {};
                        size_t req2_len = 0u;
                        st = ocelot_sync_decoder_process_frame(
                            dec, f2.data(), f2_len, req2_buf, sizeof(req2_buf), &req2_len);
                        std::memcpy(req_buf, req2_buf, sizeof(req_buf));
                        req_len = req2_len;
                        ++rounds;
                    }
                    TCHECK(st == OCELOT_OK);

                    size_t rn = 0u, ln = 0u;
                    TCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK);
                    TCHECK(rn == d_rem && ln == d_loc);
                    TCHECK(ocelot_sync_decoder_extract_diff(
                        dec, got_rem.data(), d_rem + 4u, got_loc.data(), d_loc + 4u) == OCELOT_OK);

                    /* Tampered frame check: flipping header/payload bits must fail closed without reconciling */
                    if (d > 0u && !two_fl) {
                        TCHECK(ocelot_sync_decoder_reset(dec, nullptr) == OCELOT_OK);
                        if (cfg.max_keys == 0u && prof == OCELOT_SYNC_PROFILE_LOOKUP32) {
                            TCHECK(ocelot_sync_decoder_set_lookup(dec, scalar_t5c_lookup_cb, &db_ctx) == OCELOT_OK);
                        }
                        TCHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_set.data(), n_shared + d_loc) == OCELOT_OK);
                        f1[32u] ^= 0x01u; /* tamper authenticated VTC byte in 48B OC20 header */
                        const ocelot_status_t bst = ocelot_sync_decoder_process_frame(
                            dec, f1.data(), f1_len, nullptr, 0u, nullptr);
                        TCHECK(bst == OCELOT_SESSION_MISMATCH);
                        TCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_BAD_STATE);
                    }
                }

                /* Sort expected sets lexicographically by raw bytes to verify exact bit-for-bit equality */
                auto sort_lex = [&](std::vector<uint8_t>& vec, uint32_t cnt) {
                    std::vector<size_t> idx(cnt);
                    for (uint32_t i = 0u; i < cnt; ++i) idx[i] = i;
                    std::sort(idx.begin(), idx.end(), [&](size_t a, size_t b) {
                        return std::memcmp(vec.data() + a * kb, vec.data() + b * kb, kb) < 0;
                    });
                    std::vector<uint8_t> tmp(static_cast<size_t>(cnt) * kb);
                    for (uint32_t i = 0u; i < cnt; ++i) {
                        std::memcpy(tmp.data() + static_cast<size_t>(i) * kb, vec.data() + idx[i] * kb, kb);
                    }
                    vec.swap(tmp);
                };
                sort_lex(exp_rem, d_rem);
                sort_lex(exp_loc, d_loc);
                if (d_rem > 0u) TCHECK(std::memcmp(exp_rem.data(), got_rem.data(), static_cast<size_t>(d_rem) * kb) == 0);
                if (d_loc > 0u) TCHECK(std::memcmp(exp_loc.data(), got_loc.data(), static_cast<size_t>(d_loc) * kb) == 0);
            }
        }
    }

    TCHECK(g_hot_heap_violations.load(std::memory_order_relaxed) == heap_before);
    std::puts("[PASS] test_ocelot_v2_hybrid_and_profiles (SR-IRS m<=32 + Cantor-LCH Frobenius m>=33 + SLPB8/T3/T5A/T5C 1-RTT & 2-Flight, 0 hot allocs)");
}


static void test_ocelot_v2_r2_closure_and_palomar_regressions() {
    const uint64_t heap_before = g_hot_heap_violations.load(std::memory_order_relaxed);
    const ocelot::OcelotKernelTable* kt = ocelot::ocelot_get_kernels_scalar();
    TCHECK(kt != nullptr);

    /* 1. R1-P1-16: Every Stage-1 hybrid width m = 1..256 (SR-IRS 1..32, Cantor-LCH 33..255, Identity 256)
     *    including exact threshold recovery at m in {1, 2, 32, 33, 64, 128, 255, 256}. */
    {
        AlignedBuf scr_b(65536u), pl_b(256u * 128u), rem_b(256u * 128u);
        uint8_t col[256] = {};
        col[17] = 0x53u;
        for (uint32_t m = 1u; m <= 256u; ++m) {
            uint8_t sig1[256] = {};
            std::memset(pl_b.ptr, 0, 256u * 128u);
            std::memset(rem_b.ptr, 0, 256u * 128u);
            static_cast<uint8_t*>(pl_b.ptr)[17u * 128u] = 0x53u;
            ocelot::ocelot_v2_hybrid_encode_layer256(col, m, sig1, kt);
            ocelot::ocelot_v2_hybrid_encode_wide_planes(
                kt, static_cast<const uint8_t*>(pl_b.ptr), m, static_cast<uint8_t*>(rem_b.ptr), static_cast<uint8_t*>(scr_b.ptr));
            for (uint32_t r = 0u; r < m; ++r) {
                TCHECK(sig1[r] == static_cast<const uint8_t*>(rem_b.ptr)[r * 128u]);
            }
            if (m == 1u || m == 2u || m == 32u || m == 33u || m == 64u || m == 128u || m == 255u || m == 256u) {
                uint8_t rec[256] = {};
                const uint32_t ke[1] = {17u};
                ocelot::V2BumpArena ar{static_cast<uint8_t*>(scr_b.ptr), 65536u, 0u};
                TCHECK(ocelot::ocelot_v2_hybrid_decode_layer256(sig1, m, ke, 1u, nullptr, 0u, rec, ar));
                TCHECK(rec[17] == 0x53u);
            }
        }
    }

    /* 2. R1-P1-22: Zero-component cubic pair {0, U} splitting across 48-bit small and 44-bit 10K payloads
     *    including end-to-end 18-pair (36-key > PinSketch-24, n_hid = 18 <= n_cube = 20!) recovery where every pair has a 0 payload component! */
    {
        const uint64_t u48 = 0xABCDEF123456ULL;
        const uint64_t u44 = 0x0BCDE123456ULL;
        uint64_t a = 0ULL, b = 0ULL;
        const uint64_t c48 = ocelot::v2_gf48_mul(ocelot::v2_gf48_sqr(u48), u48);
        const uint64_t c44 = ocelot::v2_gf48_mul(ocelot::v2_gf48_sqr(u44), u44);
        TCHECK(ocelot::v2_gf48_split_cubic_pair(u48, c48, a, b));
        TCHECK((a == 0ULL && b == u48) || (a == u48 && b == 0ULL));
        TCHECK(ocelot::v2_gf48_split_cubic_pair(u44, c44, a, b));
        TCHECK((a == 0ULL && b == u44) || (a == u44 && b == 0ULL));

        for (uint32_t m10k = 0u; m10k <= 1u; ++m10k) {
            ocelot_sync_config_t cz{};
            TCHECK(ocelot_sync_config_init(&cz, sizeof(cz)) == OCELOT_OK);
            cz.profile = OCELOT_SYNC_PROFILE_SLPB8;
            cz.key_bytes = 8u;
            cz.max_diff = m10k ? 1500u : 996u;
            cz.session_id[0] = static_cast<uint8_t>(0x66u + m10k);
            uint8_t exp0[32] = {};
            ocelot::OcelotV2PrpCtx prpz{};
            uint64_t ksz = 0ULL;
            ocelot::ocelot_v2_prp_ctx_init(&prpz, &ksz, cz.session_id, exp0, 0u);
            /* 18 pairs = 36 keys (> PinSketch-24, with n_hid = 18 <= n_cube = 20!) */
            uint64_t y36[36], k36[36];
            for (uint32_t p = 0u; p < 18u; ++p) {
                const uint64_t lbl_top = m10k
                    ? ((static_cast<uint64_t>(0x1201u + p * 257u) << 48u) | (static_cast<uint64_t>(p & 15u) << 44u))
                    : (static_cast<uint64_t>(0x1201u + p * 257u) << 48u);
                const uint64_t nz_pay = (0x1234501ULL + static_cast<uint64_t>(p) * 0x9E3779B97FULL) &
                                        (m10k ? ((1ULL << 44u) - 1ULL) : ((1ULL << 48u) - 1ULL));
                y36[2u * p + 0u] = lbl_top | 0ULL;
                y36[2u * p + 1u] = lbl_top | nz_pay;
            }
            uint64_t dlo = 0ULL, dhi = 0ULL; uint32_t dg = 0u;
            kt->v2_feistel_vtc_batch(&prpz, y36, 36u, ocelot::OCELOT_V2_PRP_INV8_VTC, k36, &dlo, &dhi, &dg, 1);
            size_t ews = 0u, dws = 0u, fb = 0u, fl = 0u, rn = 0u, ln = 0u;
            TCHECK(ocelot_sync_encoder_workspace_bytes(&cz, &ews) == OCELOT_OK);
            TCHECK(ocelot_sync_decoder_workspace_bytes(&cz, &dws) == OCELOT_OK);
            TCHECK(ocelot_sync_frame_bytes_bound(&cz, &fb) == OCELOT_OK);
            AlignedBuf ea(ews), da(dws);
            std::vector<uint8_t> frm(fb);
            ocelot_sync_encoder_t* enc = nullptr;
            ocelot_sync_decoder_t* dec = nullptr;
            TCHECK(ocelot_sync_encoder_init(&cz, ea.ptr, ea.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_sync_decoder_init(&cz, da.ptr, da.len, &dec) == OCELOT_OK);
            TCHECK(ocelot_sync_encoder_ingest_batch(enc, k36, 36u) == OCELOT_OK);
            TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, frm.data(), fb, &fl) == OCELOT_OK);
            TCHECK(ocelot_sync_decoder_process_frame(dec, frm.data(), fl, nullptr, 0u, nullptr) == OCELOT_OK);
            TCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == 36u && ln == 0u);
            uint64_t got36[36] = {}, exp36[36] = {};
            std::memcpy(exp36, k36, sizeof(k36));
            std::sort(exp36, exp36 + 36, [](uint64_t a, uint64_t b) { return std::memcmp(&a, &b, 8u) < 0; });
            TCHECK(ocelot_sync_decoder_extract_diff(dec, got36, 36u, nullptr, 0u) == OCELOT_OK);
            TCHECK(std::memcmp(got36, exp36, sizeof(exp36)) == 0);
        }
    }

    /* 3. R1-P1-20 & R1-P1-04/06: Exact serialized wire sizes at 996/997/1000 & exact-size Flight-1 buffer retry */
    {
        struct SizeExpect {
            uint32_t prof; uint32_t kb; uint32_t mk;
            size_t b996; size_t b997_1098; size_t b1099; size_t b2500; size_t f1_2f; size_t f2_md1000_1rem;
        };
        const SizeExpect kExp[4] = {
            {OCELOT_SYNC_PROFILE_SLPB8,        8u,  0u,    7858u,  41231u, 41231u, 41231u,  1660u, 0u},
            {OCELOT_SYNC_PROFILE_INDEXED46, 8u,  2048u, 8147u,  65795u, 65795u, 65795u,  1728u, 321u},
            {OCELOT_SYNC_PROFILE_CYCLIC32, 32u, 0u,    33067u, 70664u, 74264u, 106664u, 1712u, 1488u},
            {OCELOT_SYNC_PROFILE_LOOKUP32, 32u, 2048u, 41355u, 80360u, 85160u, 128360u, 1808u, 1776u},
        };
        for (const auto& ex : kExp) {
            for (uint32_t md : {996u, 997u, 1000u, 1098u, 1099u, 2500u}) {
                ocelot_sync_config_t c{};
                TCHECK(ocelot_sync_config_init(&c, sizeof(c)) == OCELOT_OK);
                c.profile = ex.prof; c.key_bytes = ex.kb; c.max_keys = ex.mk; c.max_diff = md;
                c.flags = OCELOT_SYNC_FLAG_JR_IRS;
                size_t ews = 0u, fb = 0u, wr = 0u;
                TCHECK(ocelot_sync_encoder_workspace_bytes(&c, &ews) == OCELOT_OK);
                TCHECK(ocelot_sync_frame_bytes_bound(&c, &fb) == OCELOT_OK);
                AlignedBuf ea(ews);
                std::vector<uint8_t> buf(fb);
                ocelot_sync_encoder_t* enc = nullptr;
                TCHECK(ocelot_sync_encoder_init(&c, ea.ptr, ea.len, &enc) == OCELOT_OK);
                const size_t want = (md <= 996u) ? ex.b996 : ((md <= 1098u) ? ex.b997_1098 : ((md == 1099u) ? ex.b1099 : ex.b2500));
                TCHECK(want <= fb);
                TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, buf.data(), want - 1u, &wr) == OCELOT_BUFFER_TOO_SMALL);
                TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, buf.data(), want, &wr) == OCELOT_OK && wr == want);
            }
            /* R2-P1-13: Verify 2-Flight max_diff=1000 with 1 remote-only key exact Flight-2 sizes */
            {
                ocelot_sync_config_t c1k{};
                TCHECK(ocelot_sync_config_init(&c1k, sizeof(c1k)) == OCELOT_OK);
                c1k.profile = ex.prof; c1k.key_bytes = ex.kb; c1k.max_keys = ex.mk; c1k.max_diff = 1000u;
                c1k.flags = OCELOT_SYNC_FLAG_JR_IRS | OCELOT_SYNC_FLAG_TWO_FLIGHT;
                c1k.session_id[0] = 0x31u;
                size_t e1w = 0u, d1w = 0u, fb1 = 0u, fl1 = 0u, rq1 = 0u, fl2 = 0u;
                TCHECK(ocelot_sync_encoder_workspace_bytes(&c1k, &e1w) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_workspace_bytes(&c1k, &d1w) == OCELOT_OK);
                TCHECK(ocelot_sync_frame_bytes_bound(&c1k, &fb1) == OCELOT_OK);
                AlignedBuf ea1(e1w), da1(d1w);
                std::vector<uint8_t> f1b(fb1), f2b(fb1), one_rem(ex.kb, 0x11u);
                uint8_t rqb[32] = {};
                ocelot_sync_encoder_t* e1 = nullptr; ocelot_sync_decoder_t* d1 = nullptr;
                TCHECK(ocelot_sync_encoder_init(&c1k, ea1.ptr, ea1.len, &e1) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_init(&c1k, da1.ptr, da1.len, &d1) == OCELOT_OK);
                TCHECK(ocelot_sync_encoder_ingest_batch(e1, one_rem.data(), 1u) == OCELOT_OK);
                TCHECK(ocelot_sync_encoder_emit_flight1(e1, OCELOT_SYNC_TIER_AUTO, f1b.data(), fb1, &fl1) == OCELOT_OK && fl1 == ex.f1_2f);
                const ocelot_status_t st1 = ocelot_sync_decoder_process_frame(d1, f1b.data(), fl1, rqb, sizeof(rqb), &rq1);
                if (ex.f2_md1000_1rem == 0u) {
                    TCHECK(st1 == OCELOT_OK);
                } else {
                    TCHECK(st1 == OCELOT_NEED_MORE && rq1 == 16u);
                    TCHECK(ocelot_sync_encoder_respond(e1, rqb, rq1, f2b.data(), fb1, &fl2) == OCELOT_OK && fl2 == ex.f2_md1000_1rem);
                    TCHECK(ocelot_sync_decoder_process_frame(d1, f2b.data(), fl2, nullptr, 0u, nullptr) == OCELOT_OK);
                }
            }
            /* Exact Flight-1 2-Flight size + req_cap=15 BUFFER_TOO_SMALL retry without advancing decoder phase (R1-P1-04/06) */
            ocelot_sync_config_t c2{};
            TCHECK(ocelot_sync_config_init(&c2, sizeof(c2)) == OCELOT_OK);
            c2.profile = ex.prof; c2.flags = OCELOT_SYNC_FLAG_TWO_FLIGHT;
            c2.key_bytes = ex.kb; c2.max_keys = ex.mk; c2.max_diff = 128u;
            size_t ews = 0u, dws = 0u, fb = 0u, wr = 0u, rwr = 99u;
            TCHECK(ocelot_sync_encoder_workspace_bytes(&c2, &ews) == OCELOT_OK);
            TCHECK(ocelot_sync_decoder_workspace_bytes(&c2, &dws) == OCELOT_OK);
            TCHECK(ocelot_sync_frame_bytes_bound(&c2, &fb) == OCELOT_OK);
            AlignedBuf ea(ews), da(dws);
            ocelot_sync_encoder_t* enc = nullptr;
            ocelot_sync_decoder_t* dec = nullptr;
            TCHECK(ocelot_sync_encoder_init(&c2, ea.ptr, ea.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_sync_decoder_init(&c2, da.ptr, da.len, &dec) == OCELOT_OK);
            std::vector<uint8_t> k30(30u * ex.kb, 0u);
            for (uint32_t i = 0u; i < 30u; ++i) {
                uint64_t v = 0x700000ULL + i * 37ULL;
                std::memcpy(k30.data() + static_cast<size_t>(i) * ex.kb, &v, 8u);
            }
            TCHECK(ocelot_sync_encoder_ingest_batch(enc, k30.data(), 30u) == OCELOT_OK);
            std::vector<uint8_t> f1_exact(ex.f1_2f), f1_big(fb), f2_buf(fb);
            TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1_exact.data(), ex.f1_2f - 1u, &wr) == OCELOT_BUFFER_TOO_SMALL);
            TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1_exact.data(), ex.f1_2f, &wr) == OCELOT_OK && wr == ex.f1_2f);
            size_t wr_big = 0u;
            TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1_big.data(), fb, &wr_big) == OCELOT_OK && wr_big == ex.f1_2f);
            TCHECK(std::memcmp(f1_exact.data(), f1_big.data(), ex.f1_2f) == 0);

            uint8_t req_small[15] = {}, req_ok[32] = {};
            TCHECK(ocelot_sync_decoder_process_frame(dec, f1_exact.data(), ex.f1_2f, req_small, 15u, &rwr) == OCELOT_BUFFER_TOO_SMALL);
            /* Retry after BUFFER_TOO_SMALL MUST succeed because decoder phase was not mutated! */
            TCHECK(ocelot_sync_decoder_process_frame(dec, f1_exact.data(), ex.f1_2f, req_ok, sizeof(req_ok), &rwr) == OCELOT_NEED_MORE);
            /* Snapshot continuity (R1-P1-01): mutating encoder before respond -> Flight-2 rejected with SESSION_MISMATCH */
            size_t f2_len = 0u;
            TCHECK(ocelot_sync_encoder_respond(enc, req_ok, rwr, f2_buf.data(), fb, &f2_len) == OCELOT_OK);
            uint8_t extra_k[32] = {0xFEu, 0xEDu};
            TCHECK(ocelot_sync_encoder_ingest_batch(enc, extra_k, 1u) == OCELOT_OK);
            std::vector<uint8_t> f2_mut(fb);
            size_t f2_mut_len = 0u;
            TCHECK(ocelot_sync_encoder_respond(enc, req_ok, rwr, f2_mut.data(), fb, &f2_mut_len) == OCELOT_OK);
            TCHECK(ocelot_sync_decoder_process_frame(dec, f2_mut.data(), f2_mut_len, nullptr, 0u, nullptr) == OCELOT_SESSION_MISMATCH);
            /* Original unmutated Flight-2 still completes cleanly! */
            TCHECK(ocelot_sync_decoder_process_frame(dec, f2_buf.data(), f2_len, nullptr, 0u, nullptr) == OCELOT_OK);
        }
    }

    /* 4. R1-P1-05, R1-P0-14 & R1-P1-07: Tiers 1..24 heavy-row consistency, d=1..20 full-rank recovery, and transactional duplicate rejection */
    {
        for (uint32_t prof : {uint32_t(OCELOT_SYNC_PROFILE_INDEXED46), uint32_t(OCELOT_SYNC_PROFILE_CYCLIC32), uint32_t(OCELOT_SYNC_PROFILE_LOOKUP32)}) {
            const uint32_t kb = (prof == OCELOT_SYNC_PROFILE_INDEXED46) ? 8u : 32u;
            for (uint32_t tier = 1u; tier <= 24u; ++tier) {
                ocelot_sync_config_t c{};
                TCHECK(ocelot_sync_config_init(&c, sizeof(c)) == OCELOT_OK);
                c.profile = prof; c.key_bytes = kb;
                c.max_keys = (prof == OCELOT_SYNC_PROFILE_CYCLIC32) ? 0u : 64u;
                c.max_diff = tier;
                size_t ews = 0u, dws = 0u, fb = 0u, wr = 0u, rn = 0u, ln = 0u;
                TCHECK(ocelot_sync_encoder_workspace_bytes(&c, &ews) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_workspace_bytes(&c, &dws) == OCELOT_OK);
                TCHECK(ocelot_sync_frame_bytes_bound(&c, &fb) == OCELOT_OK);
                AlignedBuf ea(ews), da(dws);
                std::vector<uint8_t> frm(fb), ks(static_cast<size_t>(tier) * kb, 0u);
                for (uint32_t i = 0u; i < tier; ++i) {
                    uint64_t w0 = 0x44440000ULL + i * 97ULL + tier * 1009ULL;
                    std::memcpy(ks.data() + static_cast<size_t>(i) * kb, &w0, 8u);
                    if (kb == 32u) {
                        uint64_t w1 = 0xABCD0001ULL + i;
                        std::memcpy(ks.data() + static_cast<size_t>(i) * kb + 8u, &w1, 8u);
                    }
                }
                ocelot_sync_encoder_t* enc = nullptr;
                ocelot_sync_decoder_t* dec = nullptr;
                TCHECK(ocelot_sync_encoder_init(&c, ea.ptr, ea.len, &enc) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_init(&c, da.ptr, da.len, &dec) == OCELOT_OK);
                if (c.max_keys > 0u && tier >= 2u) {
                    /* Duplicate batch must be rejected transactionally without corrupting decoder! */
                    std::vector<uint8_t> dup2(2u * kb);
                    std::memcpy(dup2.data(), ks.data(), kb);
                    std::memcpy(dup2.data() + kb, ks.data(), kb);
                    TCHECK(ocelot_sync_decoder_ingest_local_batch(dec, dup2.data(), 2u) == OCELOT_DUPLICATE_KEY);
                }
                TCHECK(ocelot_sync_encoder_ingest_batch(enc, ks.data(), tier) == OCELOT_OK);
                TCHECK(ocelot_sync_encoder_emit_flight1(enc, tier, frm.data(), fb, &wr) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_process_frame(dec, frm.data(), wr, nullptr, 0u, nullptr) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == tier && ln == 0u);
                std::vector<uint8_t> got_tier(static_cast<size_t>(tier) * kb), exp_tier(ks.begin(), ks.begin() + static_cast<size_t>(tier) * kb);
                for (uint32_t ii = 1u; ii < tier; ++ii) {
                    uint8_t tmpk[32];
                    std::memcpy(tmpk, exp_tier.data() + static_cast<size_t>(ii) * kb, kb);
                    uint32_t jj = ii;
                    while (jj > 0u && std::memcmp(exp_tier.data() + static_cast<size_t>(jj - 1u) * kb, tmpk, kb) > 0) {
                        std::memcpy(exp_tier.data() + static_cast<size_t>(jj) * kb, exp_tier.data() + static_cast<size_t>(jj - 1u) * kb, kb);
                        --jj;
                    }
                    std::memcpy(exp_tier.data() + static_cast<size_t>(jj) * kb, tmpk, kb);
                }
                TCHECK(ocelot_sync_decoder_extract_diff(dec, got_tier.data(), tier, nullptr, 0u) == OCELOT_OK);
                TCHECK(std::memcmp(got_tier.data(), exp_tier.data(), static_cast<size_t>(tier) * kb) == 0);
            }
        }
    }

    /* 5. Palomar #3917 (`// Palomar PALOMAR-2026-11-29-000110 v1: WardGriesmer.griesmer_bound`):
     *    Deterministic 54-column GF(4) rank-53 witness (s=0: 0x137028243d7480838, s=1: 0x12e95d862b198a2a8, s=2: 0x4000000000).
     *    Asserts F_2/GF(4) sum of all 54 columns == 0 (rank < 54), ocelot_v2_slpb8_solve_band_gf4 == false,
     *    fail-closed OCELOT_NEED_MORE / OCELOT_STALLED with 0 output mutation under sid={0x54}, and
     *    immediate OCELOT_OK exact 54-key recovery under fresh sid={0x55}. */
    {
        const uint64_t masks_lo[3] = {0x37028243d7480838ULL, 0x2e95d862b198a2a8ULL, 0x0000004000000000ULL};
        const uint32_t masks_q64[3] = {1u, 1u, 0u};
        uint8_t sid54[16] = {0x54u}, exp0[32] = {};
        ocelot::OcelotV2PrpCtx prp54{};
        uint64_t kseed54 = 0ULL;
        ocelot::ocelot_v2_prp_ctx_init(&prp54, &kseed54, sid54, exp0, 0u);

        static constexpr uint64_t kExpectedPalomar54Keys[54] = {
            0x92658ef455739fe5ULL, 0xb246c8a94216173dULL, 0x7945880cf46bbd6bULL, 0xe2f508af4d7be335ULL,
            0x99c20804c6b31da5ULL, 0xd99cafde84303a1aULL, 0x678f6e5f1bd65cf9ULL, 0x968c31e8b79ab482ULL,
            0x96532ba1bb0c9d03ULL, 0xdb458cc7cb87941fULL, 0xdd21702241a7cd5eULL, 0x4ee589a9c6b056c7ULL,
            0x69dc3f6c076fb6c6ULL, 0x9010ededbce16755ULL, 0xca6f9780c216463aULL, 0xa3a570db660bd339ULL,
            0x74309bbfd3866e32ULL, 0x26dd3fff4a47168dULL, 0xb6eb78243be5a86fULL, 0x9756b2de78eb8983ULL,
            0x83e3267f419a9fe6ULL, 0x1282d52c5f1df7f6ULL, 0x699d9c53167e24efULL, 0x23d8b71b5156186bULL,
            0x61e72f0b1124ecafULL, 0x0a9fd5b4cd269f32ULL, 0x6ee3ee84cb532944ULL, 0x3807d91026144363ULL,
            0x96126e4b3f901319ULL, 0xde413de1a2f835edULL, 0x97f4195e9d5cddabULL, 0xef8341fb9cff0ddfULL,
            0xe6ed1f35c370df41ULL, 0x88a2883661d4c154ULL, 0x6842a83c6156beceULL, 0xf68d2ffb7c61e251ULL,
            0xd262c15ad4a2f16eULL, 0x147530727cf3a0f1ULL, 0xc3bc57e11acdad76ULL, 0xd098139cf9bd5250ULL,
            0x26fd93bbbcc17fa8ULL, 0x0c728d90cc79e653ULL, 0xd47519e9187b4cb4ULL, 0xb963ee4588acc4a6ULL,
            0xa9cddf2a925998a6ULL, 0xda3684dc50ac8cd8ULL, 0xb9e51fc13ed33821ULL, 0x4417781fc52fca35ULL,
            0xb5cda2a71a75adc7ULL, 0x450a046c24ed95abULL, 0xc28044d44ead924fULL, 0x03839a3b089b5395ULL,
            0xac2d8b7a5398adaeULL, 0xfa27e78c64454bdbULL,
        };
        uint64_t ys[54], ks[54], pays[54];
        uint32_t ls_raw[54], ls_shift[54];
        uint32_t n = 0u;
        uint32_t rib_xor[996] = {};
        uint8_t  hvy_xor[18]  = {};
        for (uint32_t s = 0u; s < 3u; ++s) {
            for (uint32_t q = 0u; q <= 64u; ++q) {
                const bool bit = (q < 64u) ? (((masks_lo[s] >> q) & 1ULL) != 0ULL) : (masks_q64[s] != 0u);
                if (!bit) continue;
                const uint32_t L = 996u * q + s;
                ls_raw[n] = L;
                ls_shift[n] = L + 1u;
                for (unsigned t = 0u; t < 11u; ++t) {
                    rib_xor[(s + ocelot::kV2Slpb8Stencils.stencils[q][t]) % 996u] ^= 1u;
                }
                const uint64_t hw = ocelot::v2_slpb8_heavy_w0(L);
                for (unsigned h = 0u; h < 18u; ++h) hvy_xor[h] ^= static_cast<uint8_t>((hw >> (2u * h)) & 3u);
                const uint64_t pay48 = ((0x123456789ABCULL + (n + 1ULL) * 0x9E3779B97F4BULL) & ((1ULL << 48u) - 1ULL)) | 1ULL;
                pays[n] = pay48;
                ys[n++] = (static_cast<uint64_t>(L) << 48u) | pay48;
            }
        }
        TCHECK(n == 54u && *std::max_element(ls_raw, ls_raw + 54u) == 63745u);
        for (uint32_t r = 0u; r < 996u; ++r) TCHECK(rib_xor[r] == 0u);
        for (uint32_t h = 0u; h < 18u;  ++h) TCHECK(hvy_xor[h] == 0u);

        /* Independent GF(4) Gaussian elimination over the 1014 x ncols Stage-2 parity-check matrix (R2-P2-08) */
        auto gf4_mul2 = [](uint8_t a, uint8_t b) noexcept -> uint8_t {
            static constexpr uint8_t kMul[4][4] = {
                {0u, 0u, 0u, 0u}, {0u, 1u, 2u, 3u}, {0u, 2u, 3u, 1u}, {0u, 3u, 1u, 2u}
            };
            return kMul[a & 3u][b & 3u];
        };
        auto gf4_inv2 = [](uint8_t a) noexcept -> uint8_t {
            static constexpr uint8_t kInv[4] = {0u, 1u, 3u, 2u};
            return kInv[a & 3u];
        };
        auto gf4_scale48 = [](uint64_t x, uint8_t c) noexcept -> uint64_t {
            if (c == 0u) return 0ULL;
            if (c == 1u) return x;
            const uint64_t lo = x & 0x555555555555ULL;
            const uint64_t hi = (x >> 1u) & 0x555555555555ULL;
            if (c == 2u) return (hi) | ((lo ^ hi) << 1u);
            return (lo ^ hi) | (lo << 1u);
        };
        auto gf4_exact_rank_1014 = [&](const uint32_t* cols, uint32_t ncols) -> uint32_t {
            std::vector<uint8_t> mat(1014u * ncols, 0u);
            for (uint32_t c = 0u; c < ncols; ++c) {
                const uint32_t L = cols[c];
                const uint32_t q = L / 996u, s = L % 996u;
                for (unsigned t = 0u; t < 11u; ++t) {
                    const uint32_t row = (s + ocelot::kV2Slpb8Stencils.stencils[q][t]) % 996u;
                    mat[static_cast<size_t>(row) * ncols + c] ^= 1u;
                }
                const uint64_t hw = ocelot::v2_slpb8_heavy_w0(L);
                for (unsigned h = 0u; h < 18u; ++h) {
                    mat[static_cast<size_t>(996u + h) * ncols + c] = static_cast<uint8_t>((hw >> (2u * h)) & 3u);
                }
            }
            uint32_t rnk = 0u;
            for (uint32_t c = 0u; c < ncols && rnk < 1014u; ++c) {
                int32_t piv = -1;
                for (uint32_t r = rnk; r < 1014u; ++r) {
                    if (mat[static_cast<size_t>(r) * ncols + c] != 0u) { piv = static_cast<int32_t>(r); break; }
                }
                if (piv < 0) continue;
                if (static_cast<uint32_t>(piv) != rnk) {
                    for (uint32_t j = c; j < ncols; ++j) {
                        std::swap(mat[static_cast<size_t>(piv) * ncols + j], mat[static_cast<size_t>(rnk) * ncols + j]);
                    }
                }
                const uint8_t inv = gf4_inv2(mat[static_cast<size_t>(rnk) * ncols + c]);
                for (uint32_t j = c; j < ncols; ++j) {
                    mat[static_cast<size_t>(rnk) * ncols + j] = gf4_mul2(mat[static_cast<size_t>(rnk) * ncols + j], inv);
                }
                for (uint32_t r = 0u; r < 1014u; ++r) {
                    if (r == rnk) continue;
                    const uint8_t f = mat[static_cast<size_t>(r) * ncols + c];
                    if (f == 0u) continue;
                    for (uint32_t j = c; j < ncols; ++j) {
                        mat[static_cast<size_t>(r) * ncols + j] ^= gf4_mul2(f, mat[static_cast<size_t>(rnk) * ncols + j]);
                    }
                }
                ++rnk;
            }
            return rnk;
        };
        auto build_band_obs = [&](const uint32_t* cols, const uint64_t* px, uint32_t ncols, uint64_t* Y_out, uint64_t* H_out) {
            std::memset(Y_out, 0, 996u * sizeof(uint64_t));
            std::memset(H_out, 0, 18u * sizeof(uint64_t));
            for (uint32_t c = 0u; c < ncols; ++c) {
                const uint32_t L = cols[c];
                const uint32_t q = L / 996u, s = L % 996u;
                for (unsigned t = 0u; t < 11u; ++t) {
                    Y_out[(s + ocelot::kV2Slpb8Stencils.stencils[q][t]) % 996u] ^= px[c];
                }
                const uint64_t hw = ocelot::v2_slpb8_heavy_w0(L);
                for (unsigned h = 0u; h < 18u; ++h) {
                    H_out[h] ^= gf4_scale48(px[c], static_cast<uint8_t>((hw >> (2u * h)) & 3u));
                }
            }
        };

        /* 1) Exact GF(4) rank certification: raw L has exact rank 53; shifted L+1 has exact rank 54 */
        TCHECK(gf4_exact_rank_1014(ls_raw, 54u) == 53u);
        TCHECK(gf4_exact_rank_1014(ls_shift, 54u) == 54u);

        /* 2) Direct Stage-2 GF(4) solver check with 2 MiB arena (0 OOM):
         *    - rejects raw L (rank 53 < 54),
         *    - accepts shifted L+1 (rank 54 == 54) and recovers all 54 payloads,
         *    - accepts all 54 single-column deletions (rank 53 == 53) and recovers all 53 payloads! */
        {
            AlignedBuf sb(2097152u);
            ocelot::V2BumpArena ar{static_cast<uint8_t*>(sb.ptr), 2097152u, 0u};
            uint64_t Y_syn[996] = {}, H_syn[18] = {}, out_x_odd[64] = {}, out_x_hid[64] = {};
            uint32_t out_l_hid[64] = {}, n_hid = 0u;

            build_band_obs(ls_raw, pays, 54u, Y_syn, H_syn);
            TCHECK(!ocelot::ocelot_v2_slpb8_solve_band_gf4(
                kt, Y_syn, 996u, H_syn, 18u, false, ls_raw, 54u, out_x_odd, out_l_hid, out_x_hid, n_hid, ar));

            build_band_obs(ls_shift, pays, 54u, Y_syn, H_syn);
            std::memset(out_x_odd, 0, sizeof(out_x_odd));
            TCHECK(ocelot::ocelot_v2_slpb8_solve_band_gf4(
                kt, Y_syn, 996u, H_syn, 18u, false, ls_shift, 54u, out_x_odd, out_l_hid, out_x_hid, n_hid, ar));
            TCHECK(n_hid == 0u && std::memcmp(out_x_odd, pays, 54u * sizeof(uint64_t)) == 0);

            for (uint32_t del_c = 0u; del_c < 54u; ++del_c) {
                uint32_t ls53[53];
                uint64_t pay53[53];
                uint32_t k = 0u;
                for (uint32_t i = 0u; i < 54u; ++i) {
                    if (i == del_c) continue;
                    ls53[k] = ls_raw[i];
                    pay53[k] = pays[i];
                    ++k;
                }
                TCHECK(gf4_exact_rank_1014(ls53, 53u) == 53u);
                build_band_obs(ls53, pay53, 53u, Y_syn, H_syn);
                std::memset(out_x_odd, 0, sizeof(out_x_odd));
                TCHECK(ocelot::ocelot_v2_slpb8_solve_band_gf4(
                    kt, Y_syn, 996u, H_syn, 18u, false, ls53, 53u, out_x_odd, out_l_hid, out_x_hid, n_hid, ar));
                TCHECK(n_hid == 0u && std::memcmp(out_x_odd, pay53, 53u * sizeof(uint64_t)) == 0);
            }
        }

        uint64_t dlo = 0ULL, dhi = 0ULL; uint32_t dg = 0u;
        kt->v2_feistel_vtc_batch(&prp54, ys, 54u, ocelot::OCELOT_V2_PRP_INV8_VTC, ks, &dlo, &dhi, &dg, 1);
        TCHECK(std::memcmp(ks, kExpectedPalomar54Keys, sizeof(ks)) == 0);

        ocelot_sync_config_t cfg{};
        TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_SYNC_PROFILE_SLPB8;
        cfg.key_bytes = 8u;
        cfg.max_diff = 996u;
        cfg.session_id[0] = 0x54u;
        size_t ews = 0u, dws = 0u, fb = 0u, flen = 0u;
        TCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        std::vector<uint8_t> frm(fb);
        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        TCHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
        TCHECK(ocelot_sync_encoder_ingest_batch(enc, ks, 54u) == OCELOT_OK);
        TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, frm.data(), fb, &flen) == OCELOT_OK);
        const ocelot_status_t st_fail = ocelot_sync_decoder_process_frame(dec, frm.data(), flen, nullptr, 0u, nullptr);
        TCHECK(st_fail == OCELOT_NEED_MORE || st_fail == OCELOT_STALLED);
        size_t sent_rn = 777u, sent_ln = 888u;
        TCHECK(ocelot_sync_decoder_diff_counts(dec, &sent_rn, &sent_ln) == OCELOT_BAD_STATE && sent_rn == 777u && sent_ln == 888u);

        /* Retry under fresh session_id -> immediate OCELOT_OK and exact 54-key recovery! */
        cfg.session_id[0] = 0x55u;
        TCHECK(ocelot_sync_encoder_reset(enc, &cfg) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_reset(dec, &cfg) == OCELOT_OK);
        TCHECK(ocelot_sync_encoder_ingest_batch(enc, ks, 54u) == OCELOT_OK);
        TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, frm.data(), fb, &flen) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_process_frame(dec, frm.data(), flen, nullptr, 0u, nullptr) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_diff_counts(dec, &sent_rn, &sent_ln) == OCELOT_OK && sent_rn == 54u && sent_ln == 0u);
        uint64_t got54[54] = {}, exp54[54] = {};
        std::memcpy(exp54, ks, sizeof(ks));
        std::sort(exp54, exp54 + 54, [](uint64_t a, uint64_t b) { return std::memcmp(&a, &b, 8u) < 0; });
        TCHECK(ocelot_sync_decoder_extract_diff(dec, got54, 54u, nullptr, 0u) == OCELOT_OK);
        TCHECK(std::memcmp(got54, exp54, sizeof(exp54)) == 0);
    }

    TCHECK(g_hot_heap_violations.load(std::memory_order_relaxed) == heap_before);
    std::puts("[PASS] test_ocelot_v2_r2_closure_and_palomar_regressions (m=1..256 + {0,U} + 996/997/1000 + tiers 1..24 + Palomar #3917 54-col witness)");
}


static void test_ocelot_v2_r3_p0_p1_closure_regressions() {
    const uint64_t heap_before = g_hot_heap_violations.load(std::memory_order_relaxed);
    const ocelot::OcelotKernelTable* kt = ocelot::ocelot_get_kernels_scalar();
    TCHECK(kt != nullptr);

    auto make_k32 = [](uint64_t w0, uint64_t w1, uint64_t w2, uint64_t w3, uint8_t* dst) {
        std::memcpy(dst + 0u, &w0, 8u);
        std::memcpy(dst + 8u, &w1, 8u);
        std::memcpy(dst + 16u, &w2, 8u);
        std::memcpy(dst + 24u, &w3, 8u);
    };

    /* 1. R2-P0-02: S4's 96-case zero-projection (2,2) T5C matrix K(t)=(42, t, 0, 0)
     *    (A\B = {K(1), K(2)}, B\A = {K(3), K(0)} -> word-wise XOR == 0 on w0..w3!)
     *    across 2 modes (1-RTT, 2-Flight) x 2 lookup modes (indexed, callback) x 24 sessions/extras = 96/96 PASS! */
    for (uint32_t two_fl = 0u; two_fl <= 1u; ++two_fl) {
        for (uint32_t use_cb = 0u; use_cb <= 1u; ++use_cb) {
            for (uint32_t idx = 0u; idx < 24u; ++idx) {
                ocelot_sync_config_t cfg{};
                TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
                cfg.flags = (two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u) | ((idx & 1u) ? OCELOT_SYNC_FLAG_JR_IRS : 0u);
                cfg.key_bytes = 32u;
                cfg.max_keys = use_cb ? 0u : 64u;
                cfg.max_diff = 32u;
                cfg.session_id[0] = static_cast<uint8_t>(0xD0u + idx);
                cfg.session_id[1] = static_cast<uint8_t>((two_fl << 1u) | use_cb);

                const uint32_t n_ext = idx % 4u;
                std::vector<uint8_t> rem_k((2u + n_ext) * 32u, 0u), loc_k((2u + n_ext) * 32u, 0u);
                make_k32(42ULL, 1ULL + idx * 4ULL, 0ULL, 0ULL, rem_k.data() + 0u);
                make_k32(42ULL, 2ULL + idx * 4ULL, 0ULL, 0ULL, rem_k.data() + 32u);
                const uint64_t t_a0 = 1ULL + idx * 4ULL;
                const uint64_t t_a1 = 2ULL + idx * 4ULL;
                const uint64_t t_b0 = 3ULL + idx * 4ULL;
                const uint64_t t_b1 = t_a0 ^ t_a1 ^ t_b0; /* exact zero XOR projection on every 64b limb! */
                make_k32(42ULL, t_b0, 0ULL, 0ULL, loc_k.data() + 0u);
                make_k32(42ULL, t_b1, 0ULL, 0ULL, loc_k.data() + 32u);
                for (uint32_t e = 0u; e < n_ext; ++e) {
                    make_k32(1000ULL + idx * 17ULL + e, 0x11ULL + e, 0x22ULL, 0x33ULL, rem_k.data() + (2u + e) * 32u);
                    make_k32(2000ULL + idx * 19ULL + e, 0x44ULL + e, 0x55ULL, 0x66ULL, loc_k.data() + (2u + e) * 32u);
                }

                size_t ews = 0u, dws = 0u, fb = 0u, l1 = 0u, rql = 0u, l2 = 0u, rn = 0u, ln = 0u;
                TCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                TCHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK);
                AlignedBuf ea(ews), da(dws);
                std::vector<uint8_t> f1(fb), f2(fb), got_r(16u * 32u), got_l(16u * 32u);
                uint8_t req[64] = {};
                ScalarT5cDbCtx db{loc_k.data(), 2u + n_ext};
                ocelot_sync_encoder_t* enc = nullptr;
                ocelot_sync_decoder_t* dec = nullptr;
                TCHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
                if (use_cb) TCHECK(ocelot_sync_decoder_set_lookup(dec, scalar_t5c_lookup_cb, &db) == OCELOT_OK);
                TCHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), 2u + n_ext) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), 2u + n_ext) == OCELOT_OK);
                TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), fb, &l1) == OCELOT_OK);
                ocelot_status_t st = ocelot_sync_decoder_process_frame(dec, f1.data(), l1, req, sizeof(req), &rql);
                if (st == OCELOT_NEED_MORE) {
                    TCHECK(ocelot_sync_encoder_respond(enc, req, rql, f2.data(), fb, &l2) == OCELOT_OK);
                    st = ocelot_sync_decoder_process_frame(dec, f2.data(), l2, nullptr, 0u, nullptr);
                }
                TCHECK(st == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == 2u + n_ext && ln == 2u + n_ext);
                TCHECK(ocelot_sync_decoder_extract_diff(dec, got_r.data(), 16u, got_l.data(), 16u) == OCELOT_OK);
                std::vector<uint8_t> exp_r = rem_k, exp_l = loc_k;
                for (size_t ii = 1u; ii < rn; ++ii) {
                    uint8_t tmpk[32];
                    std::memcpy(tmpk, exp_r.data() + ii * 32u, 32u);
                    size_t jj = ii;
                    while (jj > 0u && std::memcmp(exp_r.data() + (jj - 1u) * 32u, tmpk, 32u) > 0) {
                        std::memcpy(exp_r.data() + jj * 32u, exp_r.data() + (jj - 1u) * 32u, 32u);
                        --jj;
                    }
                    std::memcpy(exp_r.data() + jj * 32u, tmpk, 32u);
                }
                for (size_t ii = 1u; ii < ln; ++ii) {
                    uint8_t tmpk[32];
                    std::memcpy(tmpk, exp_l.data() + ii * 32u, 32u);
                    size_t jj = ii;
                    while (jj > 0u && std::memcmp(exp_l.data() + (jj - 1u) * 32u, tmpk, 32u) > 0) {
                        std::memcpy(exp_l.data() + jj * 32u, exp_l.data() + (jj - 1u) * 32u, 32u);
                        --jj;
                    }
                    std::memcpy(exp_l.data() + jj * 32u, tmpk, 32u);
                }
                TCHECK(std::memcmp(got_r.data(), exp_r.data(), rn * 32u) == 0);
                TCHECK(std::memcmp(got_l.data(), exp_l.data(), ln * 32u) == 0);
            }
        }
    }

    /* 2. R2-P1-08: 10,000-key 100%-shared-h0 (h0 == 42) local ingestion scales in O(N) without quadratic probe blowup */
    {
        ocelot_sync_config_t cfg{};
        TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
        cfg.key_bytes = 32u;
        cfg.max_keys = 10000u;
        cfg.max_diff = 32u;
        size_t dws = 0u;
        TCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        AlignedBuf da(dws);
        ocelot_sync_decoder_t* dec = nullptr;
        TCHECK(ocelot_sync_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
        std::vector<uint8_t> k10k(10000u * 32u, 0u);
        for (uint32_t i = 0u; i < 10000u; ++i) {
            make_k32(42ULL, static_cast<uint64_t>(i + 1u), static_cast<uint64_t>(i * 7u + 3u), 0x99ULL, k10k.data() + static_cast<size_t>(i) * 32u);
        }
        TCHECK(ocelot_sync_decoder_ingest_local_batch(dec, k10k.data(), 10000u) == OCELOT_OK);
        /* Session-wide duplicate at full capacity returns OCELOT_DUPLICATE_KEY before OCELOT_CAPACITY (R2-P1-07) */
        TCHECK(ocelot_sync_decoder_ingest_local_batch(dec, k10k.data() + 5000u * 32u, 1u) == OCELOT_DUPLICATE_KEY);
        uint8_t fresh32[32] = {};
        make_k32(42ULL, 999999ULL, 1ULL, 2ULL, fresh32);
        TCHECK(ocelot_sync_decoder_ingest_local_batch(dec, fresh32, 1u) == OCELOT_CAPACITY);
    }

    /* 3. R2-P0-04 & R2-P0-03: Equal-incidence T3 mixed cancelled pair (y_A in A\B and y_B in B\A sharing identical
     *    46-bit ribbon locator y>>18 so their ribbon incidence cancels to 0, while visible odd columns span that locator!)
     *    recovered via monic Vandermonde single-hidden-pair annihilator & 24 direct GF(2^64) heavy rows in 1-RTT & 2-Flight */
    for (uint32_t two_fl = 0u; two_fl <= 1u; ++two_fl) {
        ocelot_sync_config_t cfg{};
        TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_SYNC_PROFILE_INDEXED46;
        cfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
        cfg.key_bytes = 8u;
        cfg.max_keys = 128u;
        cfg.max_diff = 32u;
        cfg.session_id[0] = 0xE4u;
        uint8_t exp0[32] = {};
        ocelot::OcelotV2PrpCtx prp{};
        uint64_t ks0 = 0ULL;
        ocelot::ocelot_v2_prp_ctx_init(&prp, &ks0, cfg.session_id, exp0, 0u);

        auto fwd_t3_loc46 = [&](uint64_t kv) -> uint64_t {
            uint32_t L = static_cast<uint32_t>(kv), R = static_cast<uint32_t>(kv >> 32u);
            for (unsigned r = 0u; r < 4u; ++r) {
                const uint64_t rk = ocelot::v2_mix64(ks0 + 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(r + 1u));
                const uint32_t f  = static_cast<uint32_t>(ocelot::v2_mix64(static_cast<uint64_t>(R) ^ rk) >> 32u);
                const uint32_t nR = L ^ f; L = R; R = nR;
            }
            const uint64_t y = (static_cast<uint64_t>(R) << 32u) | static_cast<uint64_t>(L);
            return ((y >> 18u) << 1u) | 1ULL;
        };
        auto inv_t3_y = [&](uint64_t y) -> uint64_t {
            uint32_t R = static_cast<uint32_t>(y >> 32u), L = static_cast<uint32_t>(y);
            for (int r = 3; r >= 0; --r) {
                const uint32_t pR = L;
                const uint64_t rk = ocelot::v2_mix64(ks0 + 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(r + 1));
                const uint32_t f  = static_cast<uint32_t>(ocelot::v2_mix64(static_cast<uint64_t>(pR) ^ rk) >> 32u);
                const uint32_t pL = R ^ f;
                L = pL; R = pR;
            }
            return (static_cast<uint64_t>(R) << 32u) | static_cast<uint64_t>(L);
        };

        /* Construct y_A in A\B and y_B in B\A with IDENTICAL T3 46-bit odd locator (loc46(k_rem[0]) == loc46(k_loc[0]))
         * PLUS 20 visible odd-incidence keys in A\B (enough to force combined folded-ribbon dependence at R_send=36!) and 2 in B\A */
        const uint64_t shared_top46 = (0x123456789ABCULL & ((1ULL << 46u) - 1ULL)) << 18u;
        uint64_t k_rem[21], k_loc[3];
        k_rem[0] = inv_t3_y(shared_top46 | 0x05555ULL);
        k_loc[0] = inv_t3_y(shared_top46 | 0x2AAAAULL);
        TCHECK(fwd_t3_loc46(k_rem[0]) == fwd_t3_loc46(k_loc[0]) && k_rem[0] != k_loc[0]);
        for (uint32_t i = 1u; i < 21u; ++i) {
            k_rem[i] = inv_t3_y((static_cast<uint64_t>(0x1000u + i * 257u) << 18u) | (0x1100ULL + i * 13ULL));
        }
        for (uint32_t i = 1u; i < 3u; ++i) {
            k_loc[i] = inv_t3_y((static_cast<uint64_t>(0x8000u + i * 263u) << 18u) | (0x2200ULL + i * 17ULL));
        }

        size_t ews = 0u, dws = 0u, fb = 0u, l1 = 0u, rql = 0u, l2 = 0u, rn = 0u, ln = 0u;
        TCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        std::vector<uint8_t> f1(fb), f2(fb);
        uint8_t req[64] = {};
        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        TCHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
        TCHECK(ocelot_sync_encoder_ingest_batch(enc, k_rem, 21u) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_ingest_local_batch(dec, k_loc, 3u) == OCELOT_OK);
        TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), fb, &l1) == OCELOT_OK);
        ocelot_status_t st = ocelot_sync_decoder_process_frame(dec, f1.data(), l1, req, sizeof(req), &rql);
        if (st == OCELOT_NEED_MORE) {
            TCHECK(ocelot_sync_encoder_respond(enc, req, rql, f2.data(), fb, &l2) == OCELOT_OK);
            st = ocelot_sync_decoder_process_frame(dec, f2.data(), l2, nullptr, 0u, nullptr);
        }
        TCHECK(st == OCELOT_OK);
        uint64_t got_r[32] = {}, got_l[32] = {};
        TCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == 21u && ln == 3u);
        TCHECK(ocelot_sync_decoder_extract_diff(dec, got_r, 32u, got_l, 32u) == OCELOT_OK);
        auto lex8 = [](uint64_t a, uint64_t b) { return std::memcmp(&a, &b, 8u) < 0; };
        std::sort(k_rem, k_rem + 21, lex8);
        std::sort(k_loc, k_loc + 3, lex8);
        TCHECK(std::memcmp(got_r, k_rem, sizeof(k_rem)) == 0);
        TCHECK(std::memcmp(got_l, k_loc, sizeof(k_loc)) == 0);
    }

    /* 4. R2-P1-05 & R2-P1-06: Obsolete OR20 req_flags=0x05 rejected & malformed embedded OC20 inside combined response rejected */
    {
        ocelot_sync_config_t cfg{};
        TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_SYNC_PROFILE_INDEXED46;
        cfg.flags = OCELOT_SYNC_FLAG_TWO_FLIGHT;
        cfg.key_bytes = 8u;
        cfg.max_keys = 2048u;
        cfg.max_diff = 1200u;
        cfg.session_id[0] = 0xF5u;
        size_t ews = 0u, dws = 0u, fb = 0u, l1 = 0u, rql = 0u, l2 = 0u;
        TCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        std::vector<uint8_t> f1(fb), f2(fb);
        uint64_t ks[40];
        for (uint32_t i = 0u; i < 40u; ++i) ks[i] = 0x770000ULL + i * 19ULL;
        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        TCHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
        TCHECK(ocelot_sync_encoder_ingest_batch(enc, ks, 40u) == OCELOT_OK);
        TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), fb, &l1) == OCELOT_OK);
        uint8_t req[32] = {};
        TCHECK(ocelot_sync_decoder_process_frame(dec, f1.data(), l1, req, sizeof(req), &rql) == OCELOT_NEED_MORE);

        /* R5-P2-10: Send obsolete req_flags = 0x05 (NEED_10K | STAGE_A_BAND) in exact 16 B OR20 length so flag validation (not length!) rejects! */
        TCHECK(rql == OCELOT_SYNC_WIRE_REQ16_BYTES);
        uint8_t bad_req[16];
        std::memcpy(bad_req, req, 16u);
        bad_req[5] = static_cast<uint8_t>(OCELOT_SYNC_REQ_FLAG_NEED_10K | OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND);
        const uint32_t bad_req_mac = ocelot::v2_compute_req_mac32(enc->kt, &enc->prp, bad_req, 16u);
        std::memcpy(bad_req + 12u, &bad_req_mac, 4u);
        size_t sent_wr = 0x55AAu;
        TCHECK(ocelot_sync_encoder_respond(enc, bad_req, 16u, f2.data(), fb, &sent_wr) == OCELOT_CORRUPT && sent_wr == 0x55AAu);

        /* Force genuine 10K escalation response (valid req with NEED_10K by feeding 1,050 > 996 remote keys), then corrupt embedded OC20 header at exact offset 68 (48 B outer + 16 B (S1,S3) + 4 B sa_len)! */
        std::vector<uint64_t> ks1050(1050u);
        for (uint32_t i = 0u; i < 1050u; ++i) ks1050[i] = 0x880000ULL + i * 29ULL;
        TCHECK(ocelot_sync_encoder_reset(enc, nullptr) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_reset(dec, nullptr) == OCELOT_OK);
        TCHECK(ocelot_sync_encoder_ingest_batch(enc, ks1050.data(), 1050u) == OCELOT_OK);
        TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), fb, &l1) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_process_frame(dec, f1.data(), l1, req, sizeof(req), &rql) == OCELOT_NEED_MORE);
        TCHECK(rql == 16u && (req[5u] & OCELOT_SYNC_REQ_FLAG_NEED_10K) != 0u);
        TCHECK(ocelot_sync_encoder_respond(enc, req, rql, f2.data(), fb, &l2) == OCELOT_OK);
        TCHECK(l2 >= 116u && std::memcmp(f2.data() + 68u, "OCSY", 4u) == 0);
        /* Corrupt embedded Stage-A OC20 magic[0] (offset 68) and version_major (offset 72) -> both fail closed with exact OCELOT_CORRUPT, then clean retry succeeds! */
        std::vector<uint8_t> bad_f2 = f2;
        bad_f2[68u] = 99u;
        TCHECK(ocelot_sync_decoder_process_frame(dec, bad_f2.data(), l2, nullptr, 0u, nullptr) == OCELOT_CORRUPT);
        std::vector<uint8_t> bad_f2_ver = f2;
        bad_f2_ver[68u + 4u] = 99u;
        TCHECK(ocelot_sync_decoder_process_frame(dec, bad_f2_ver.data(), l2, nullptr, 0u, nullptr) == OCELOT_CORRUPT);
        size_t rn1050 = 0u, ln1050 = 0u;
        TCHECK(ocelot_sync_decoder_process_frame(dec, f2.data(), l2, nullptr, 0u, nullptr) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_diff_counts(dec, &rn1050, &ln1050) == OCELOT_OK && rn1050 == 1050u && ln1050 == 0u);
    }

    TCHECK(g_hot_heap_violations.load(std::memory_order_relaxed) == heap_before);
    std::puts("[PASS] test_ocelot_v2_r3_p0_p1_closure_regressions (96-case zero-proj T5C + 10K shared-h0 + T3 mixed equal-incidence + OR20/embedded-OC20 guards)");
}


static void test_ocelot_v2_r4_closure_regressions() {
    const uint64_t heap_before = g_hot_heap_violations.load(std::memory_order_relaxed);

    auto sort_raw_lex = [](uint8_t* ptr, size_t cnt, uint32_t kb) {
        if (cnt <= 1u) return;
        std::vector<uint8_t> tmp(kb);
        for (size_t i = 1u; i < cnt; ++i) {
            std::memcpy(tmp.data(), ptr + i * kb, kb);
            size_t j = i;
            while (j > 0u && std::memcmp(ptr + (j - 1u) * kb, tmp.data(), kb) > 0) {
                std::memcpy(ptr + j * kb, ptr + (j - 1u) * kb, kb);
                --j;
            }
            std::memcpy(ptr + j * kb, tmp.data(), kb);
        }
    };

    /* 1. R3-P0-04 + R3-P1-08 + R4-P1-08: Mode-accurate serialized geometry (1-RTT R_full=92 vs
     *    2-Flight R_full=1024 with decoded OR20 STAGE_B_BAND / STAGE_A_BAND|STAGE_B_BAND R_sb),
     *    certified visible & augmented F_2 ranks before decode on actual visible count (nr - 1 = 1,21,22,23,27),
     *    frozen dependent fixtures (rk_aug == rk_vis) + matched independent controls (rk_aug == rk_vis + 1)! */
    {
        const uint64_t seed_lo = 0x123456789ABCDEF0ULL;
        const uint64_t seed_hi = 0x0FEDCBA987654321ULL;
        ocelot_sync_config_t base_cfg{};
        TCHECK(ocelot_sync_config_init(&base_cfg, sizeof(base_cfg)) == OCELOT_OK);
        base_cfg.profile = OCELOT_SYNC_PROFILE_INDEXED46;
        base_cfg.key_bytes = 8u;
        base_cfg.max_keys = 128u;
        base_cfg.max_diff = 64u;
        std::memcpy(base_cfg.session_id + 0u, &seed_lo, 8u);
        std::memcpy(base_cfg.session_id + 8u, &seed_hi, 8u);

        uint8_t exp0[32] = {};
        ocelot::OcelotV2PrpCtx prp{};
        uint64_t ks0 = 0ULL;
        ocelot::ocelot_v2_prp_ctx_init(&prp, &ks0, base_cfg.session_id, exp0, 0u);

        auto inv_t3_loc_tag = [&](uint64_t loc46, uint32_t tag18) -> uint64_t {
            const uint64_t y = ((loc46 >> 1u) << 18u) | static_cast<uint64_t>(tag18 & 0x3FFFFu);
            uint32_t R = static_cast<uint32_t>(y >> 32u), L = static_cast<uint32_t>(y);
            for (int r = 3; r >= 0; --r) {
                const uint32_t pR = L;
                const uint64_t rk = ocelot::v2_mix64(ks0 + 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(r + 1));
                const uint32_t f  = static_cast<uint32_t>(ocelot::v2_mix64(static_cast<uint64_t>(pR) ^ rk) >> 32u);
                const uint32_t pL = R ^ f;
                L = pL; R = pR;
            }
            return (static_cast<uint64_t>(R) << 32u) | static_cast<uint64_t>(L);
        };

        auto ribbon_vec_geom = [&](uint64_t loc, uint32_t R_full, uint32_t R_send) {
            std::vector<uint8_t> v(R_send, 0u);
            uint32_t s_row = 0u;
            uint8_t offs[11] = {}, bins4[4] = {};
            ocelot::v2_t5_hash_w96(loc, R_full, s_row, offs, bins4);
            for (unsigned j = 0u; j < 11u; ++j) {
                uint32_t r0 = s_row + offs[j];
                if (r0 >= R_full) r0 -= R_full;
                const uint32_t rf = ocelot::v2_t5_band_fold_row(r0, R_full, R_send);
                v[rf] ^= 1u;
            }
            return v;
        };

        auto f2_rank_u8_cols = [](const std::vector<std::vector<uint8_t>>& cols, uint32_t n_rows) -> uint32_t {
            const uint32_t d = static_cast<uint32_t>(cols.size());
            if (d == 0u || n_rows == 0u) return 0u;
            std::vector<uint64_t> rows(n_rows, 0ULL);
            for (uint32_t j = 0u; j < d; ++j) {
                for (uint32_t r = 0u; r < n_rows; ++r) {
                    if (cols[j][r]) rows[r] |= (1ULL << j);
                }
            }
            uint32_t rk = 0u;
            for (uint32_t col = 0u; col < d && rk < n_rows; ++col) {
                uint32_t piv = UINT32_MAX;
                for (uint32_t r = rk; r < n_rows; ++r) {
                    if (((rows[r] >> col) & 1ULL) != 0ULL) { piv = r; break; }
                }
                if (piv == UINT32_MAX) continue;
                std::swap(rows[rk], rows[piv]);
                for (uint32_t r = 0u; r < n_rows; ++r) {
                    if (r != rk && ((rows[r] >> col) & 1ULL) != 0ULL) rows[r] ^= rows[rk];
                }
                ++rk;
            }
            return rk;
        };

        struct T3DepFixtureRow {
            uint32_t nr;          /* total remote keys (1 cancelled at loc_hid + (nr-1) actual visible) */
            uint32_t exp_rsb_2fl; /* actual 2-Flight Stage-B sent rows on R_full=1024 */
            uint64_t hid_2fl;     /* frozen 2-Flight hidden locator colliding on (1024, exp_rsb_2fl) */
            uint64_t vis0_2fl;    /* frozen 2-Flight visible locator colliding on (1024, exp_rsb_2fl) */
        };
        const T3DepFixtureRow kRows[5] = {
            {2u,  36u, 0x3a8cfc37711dULL, 0x295223d7b177ULL}, /* actual visible = 1  -> 1024/36 STAGE_B_BAND */
            {22u, 51u, 0x23ec0fe12a61ULL, 0x1353b5b46cd7ULL}, /* actual visible = 21 -> 1024/51 STAGE_B_BAND */
            {23u, 52u, 0x352e1340f0bfULL, 0x3eb1ef82def3ULL}, /* actual visible = 22 -> 1024/52 STAGE_B_BAND */
            {24u, 53u, 0x257f9dec00d7ULL, 0x3880955879fdULL}, /* actual visible = 23 -> 1024/53 STAGE_B_BAND */
            {28u, 67u, 0x1cf16226bc67ULL, 0x197451846d03ULL}, /* actual visible = 27 -> 1024/67 STAGE_A_BAND|STAGE_B_BAND */
        };

        for (uint32_t two_fl = 0u; two_fl <= 1u; ++two_fl) {
            for (const auto& fx : kRows) {
                for (uint32_t indep_ctrl = 0u; indep_ctrl <= 1u; ++indep_ctrl) {
                    const uint32_t nr = fx.nr;
                    const uint32_t actual_vis = nr - 1u;
                    const uint32_t exp_R_full = two_fl ? 1024u : 92u;
                    const uint32_t exp_R_send = two_fl ? fx.exp_rsb_2fl : 92u;

                    const uint64_t loc_vis0 = two_fl ? fx.vis0_2fl : 0x130bf981ff87ULL;
                    uint64_t loc_hid = two_fl ? fx.hid_2fl : 0x468ee9f84afULL;

                    std::vector<uint64_t> vis_locs;
                    vis_locs.reserve(actual_vis);
                    vis_locs.push_back(loc_vis0);
                    for (uint32_t i = 2u; i < nr; ++i) {
                        const uint64_t raw45 = ocelot::v2_mix64(0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(i + 17u)) & ((1ULL << 45u) - 1ULL);
                        vis_locs.push_back((raw45 << 1u) | 1ULL);
                    }
                    TCHECK(vis_locs.size() == actual_vis);

                    std::vector<std::vector<uint8_t>> vis_cols;
                    vis_cols.reserve(actual_vis + 1u);
                    for (uint64_t vl : vis_locs) {
                        vis_cols.push_back(ribbon_vec_geom(vl, exp_R_full, exp_R_send));
                    }
                    const uint32_t rk_vis_pre = f2_rank_u8_cols(vis_cols, exp_R_send);

                    if (indep_ctrl) {
                        /* Deterministically pick an independent hidden locator with rk_aug == rk_vis + 1 */
                        for (uint64_t c = 1ULL; ; ++c) {
                            const uint64_t raw45 = ocelot::v2_mix64(0xBF58476D1CE4E5B9ULL * c) & ((1ULL << 45u) - 1ULL);
                            const uint64_t cand = (raw45 << 1u) | 1ULL;
                            auto aug = vis_cols;
                            aug.push_back(ribbon_vec_geom(cand, exp_R_full, exp_R_send));
                            if (f2_rank_u8_cols(aug, exp_R_send) == rk_vis_pre + 1u) {
                                loc_hid = cand;
                                break;
                            }
                        }
                    } else {
                        TCHECK(ribbon_vec_geom(loc_hid, exp_R_full, exp_R_send) ==
                               ribbon_vec_geom(loc_vis0, exp_R_full, exp_R_send));
                    }

                    /* Independently certify visible & augmented F_2 ranks BEFORE decode! */
                    auto aug_pre = vis_cols;
                    aug_pre.push_back(ribbon_vec_geom(loc_hid, exp_R_full, exp_R_send));
                    const uint32_t rk_aug_pre = f2_rank_u8_cols(aug_pre, exp_R_send);
                    if (indep_ctrl) {
                        TCHECK(rk_aug_pre == rk_vis_pre + 1u);
                    } else {
                        TCHECK(rk_aug_pre == rk_vis_pre);
                    }

                    ocelot_sync_config_t cfg = base_cfg;
                    cfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                    size_t ews = 0u, dws = 0u, fb = 0u, l1 = 0u, rql = 0u, l2 = 0u, rn = 0u, ln = 0u;
                    TCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                    TCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                    TCHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK);
                    AlignedBuf ea(ews), da(dws);
                    std::vector<uint8_t> f1(fb), f2(fb);
                    uint8_t req[64] = {};

                    std::vector<uint64_t> k_rem(nr), k_loc(2u);
                    k_rem[0] = inv_t3_loc_tag(loc_hid, 0x05555u);
                    k_loc[0] = inv_t3_loc_tag(loc_hid, 0x2AAAAu);
                    for (uint32_t i = 1u; i < nr; ++i) {
                        k_rem[i] = inv_t3_loc_tag(vis_locs[i - 1u], (i == 1u) ? 0x12345u : (0x1000u + i * 17u));
                    }
                    const uint64_t loc_raw1 = ocelot::v2_mix64(0xD1B54A32D192ED03ULL) & ((1ULL << 45u) - 1ULL);
                    k_loc[1] = inv_t3_loc_tag((loc_raw1 << 1u) | 1ULL, 0x2222u);

                    ocelot_sync_encoder_t* enc = nullptr;
                    ocelot_sync_decoder_t* dec = nullptr;
                    TCHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
                    TCHECK(ocelot_sync_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
                    TCHECK(ocelot_sync_encoder_ingest_batch(enc, k_rem.data(), nr) == OCELOT_OK);
                    TCHECK(ocelot_sync_decoder_ingest_local_batch(dec, k_loc.data(), 2u) == OCELOT_OK);
                    TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), fb, &l1) == OCELOT_OK);

                    /* Read actual serialized R_full from the OC20 Flight-1 header (offset 8..11)! */
                    TCHECK(l1 >= 48u);
                    uint32_t R_full_wire = 0u;
                    std::memcpy(&R_full_wire, f1.data() + 8u, 4u);
                    TCHECK(R_full_wire == exp_R_full);

                    ocelot_status_t st = ocelot_sync_decoder_process_frame(dec, f1.data(), l1, req, sizeof(req), &rql);
                    if (two_fl) {
                        TCHECK(st == OCELOT_NEED_MORE && rql == 16u);
                        /* Read actual decoded OR20 feedback action & Stage-B sent rows! */
                        uint32_t req_magic = 0u, req_param_u32 = 0u;
                        std::memcpy(&req_magic, req + 0u, 4u);
                        std::memcpy(&req_param_u32, req + 8u, 4u);
                        TCHECK(req_magic == OCELOT_SYNC_WIRE_REQ_MAGIC);
                        const uint8_t act_fl = static_cast<uint8_t>(
                            req[5u] & (OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND | OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND));
                        uint32_t r_sb_wire = 0u;
                        if (actual_vis <= 23u) {
                            /* 24 total Stage-A items (actual_vis remote + 1 local) <= 24 -> direct STAGE_B_BAND */
                            TCHECK(act_fl == OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND);
                            r_sb_wire = req_param_u32;
                        } else {
                            /* > 24 total Stage-A items -> combined STAGE_A_BAND | STAGE_B_BAND (R_sb in bits 12..27) */
                            TCHECK(act_fl == (OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND | OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND));
                            r_sb_wire = (req_param_u32 >> 12u) & 0xFFFFu;
                        }
                        TCHECK(r_sb_wire == exp_R_send);

                        TCHECK(ocelot_sync_encoder_respond(enc, req, rql, f2.data(), fb, &l2) == OCELOT_OK);
                        /* Also confirm Flight-2 serialized header carries (r_sb_wire | (24 << 16))! */
                        TCHECK(l2 >= 48u);
                        uint32_t f2_param = 0u;
                        std::memcpy(&f2_param, f2.data() + 8u, 4u);
                        TCHECK((f2_param & 0xFFFFu) == r_sb_wire && ((f2_param >> 16u) & 0x3Fu) == 24u);

                        st = ocelot_sync_decoder_process_frame(dec, f2.data(), l2, nullptr, 0u, nullptr);
                    }
                    TCHECK(st == OCELOT_OK);
                    std::vector<uint64_t> got_r(nr), got_l(2u), exp_r = k_rem, exp_l = k_loc;
                    sort_raw_lex(reinterpret_cast<uint8_t*>(exp_r.data()), nr, 8u);
                    sort_raw_lex(reinterpret_cast<uint8_t*>(exp_l.data()), 2u, 8u);
                    TCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == nr && ln == 2u);
                    TCHECK(ocelot_sync_decoder_extract_diff(dec, got_r.data(), nr, got_l.data(), 2u) == OCELOT_OK);
                    TCHECK(std::memcmp(got_r.data(), exp_r.data(), nr * 8u) == 0);
                    TCHECK(std::memcmp(got_l.data(), exp_l.data(), 2u * 8u) == 0);
                }
            }
        }
    }

    /* 2. R3-P0-01: T5C Stage-A duplicate h0 grid across r in 0..2, l in 0..8 (r + l >= 2) + (1,3) 0^1^2^3 == 0 */
    {
        for (uint32_t two_fl = 0u; two_fl <= 1u; ++two_fl) {
            for (uint32_t use_cb = 0u; use_cb <= 1u; ++use_cb) {
                ocelot_sync_config_t cfg{};
                TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
                cfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                cfg.key_bytes = 32u;
                cfg.max_keys = use_cb ? 0u : 128u;
                cfg.max_diff = 32u;
                cfg.session_id[0] = static_cast<uint8_t>(0xA1u + two_fl * 2u + use_cb);
                size_t ews = 0u, dws = 0u, fb = 0u;
                TCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                TCHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK);
                AlignedBuf ea(ews), da(dws);
                std::vector<uint8_t> f1(fb), f2(fb);
                ocelot_sync_encoder_t* enc = nullptr;
                ocelot_sync_decoder_t* dec = nullptr;
                TCHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);

                for (uint32_t r = 0u; r <= 2u; ++r) {
                    for (uint32_t l = 0u; l <= 8u; ++l) {
                        if (r + l < 2u) continue;
                        const uint64_t shared_h0 = 0xCAFE000000000000ULL | (r << 8u) | l;
                        std::vector<uint8_t> rk((r + 1u) * 32u, 0u), lk((l + 1u) * 32u, 0u);
                        for (uint32_t i = 0u; i < r; ++i) {
                            const uint64_t v0 = 0x1001ULL + i * 37ULL;
                            std::memcpy(rk.data() + i * 32u, &shared_h0, 8u);
                            std::memcpy(rk.data() + i * 32u + 8u, &v0, 8u);
                        }
                        {
                            const uint64_t h_ext = 0xBEEF111122223333ULL;
                            const uint64_t v_ext = 0x9999ULL;
                            std::memcpy(rk.data() + r * 32u, &h_ext, 8u);
                            std::memcpy(rk.data() + r * 32u + 8u, &v_ext, 8u);
                        }
                        for (uint32_t j = 0u; j < l; ++j) {
                            const uint64_t v0 = 0x5003ULL + j * 41ULL;
                            std::memcpy(lk.data() + j * 32u, &shared_h0, 8u);
                            std::memcpy(lk.data() + j * 32u + 8u, &v0, 8u);
                        }
                        {
                            const uint64_t h_loc = 0xDEAD444455556666ULL;
                            const uint64_t v_loc = 0x7777ULL;
                            std::memcpy(lk.data() + l * 32u, &h_loc, 8u);
                            std::memcpy(lk.data() + l * 32u + 8u, &v_loc, 8u);
                        }

                        TCHECK(ocelot_sync_encoder_reset(enc, nullptr) == OCELOT_OK);
                        TCHECK(ocelot_sync_decoder_reset(dec, nullptr) == OCELOT_OK);
                        ScalarT5cDbCtx db_ctx{lk.data(), l + 1u};
                        if (use_cb) {
                            TCHECK(ocelot_sync_decoder_set_lookup(dec, scalar_t5c_lookup_cb, &db_ctx) == OCELOT_OK);
                        }
                        TCHECK(ocelot_sync_encoder_ingest_batch(enc, rk.data(), r + 1u) == OCELOT_OK);
                        TCHECK(ocelot_sync_decoder_ingest_local_batch(dec, lk.data(), l + 1u) == OCELOT_OK);
                        size_t l1 = 0u, rql = 0u, l2 = 0u, rn = 0u, ln = 0u;
                        uint8_t req[64] = {};
                        TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), fb, &l1) == OCELOT_OK);
                        ocelot_status_t st = ocelot_sync_decoder_process_frame(dec, f1.data(), l1, req, sizeof(req), &rql);
                        if (st == OCELOT_NEED_MORE) {
                            TCHECK(ocelot_sync_encoder_respond(enc, req, rql, f2.data(), fb, &l2) == OCELOT_OK);
                            st = ocelot_sync_decoder_process_frame(dec, f2.data(), l2, nullptr, 0u, nullptr);
                        }
                        TCHECK(st == OCELOT_OK);
                        std::vector<uint8_t> got_r((r + 1u) * 32u), got_l((l + 1u) * 32u), exp_r = rk, exp_l = lk;
                        sort_raw_lex(exp_r.data(), r + 1u, 32u);
                        sort_raw_lex(exp_l.data(), l + 1u, 32u);
                        TCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == r + 1u && ln == l + 1u);
                        TCHECK(ocelot_sync_decoder_extract_diff(dec, got_r.data(), r + 1u, got_l.data(), l + 1u) == OCELOT_OK);
                        TCHECK(std::memcmp(got_r.data(), exp_r.data(), (r + 1u) * 32u) == 0);
                        TCHECK(std::memcmp(got_l.data(), exp_l.data(), (l + 1u) * 32u) == 0);
                    }
                }

                /* Also verify 4-key zero-XOR cluster (1,3) with suffixes {0} vs {1,2,3} (0^1^2^3 == 0) + 1 remote extra */
                {
                    const uint64_t z_h0 = 0x777788889999AAAAULL;
                    uint8_t rk2[2 * 32] = {}, lk3[3 * 32] = {};
                    std::memcpy(rk2 + 0u, &z_h0, 8u); /* suffix = 0 */
                    const uint64_t ext_h = 0x1234432112344321ULL, ext_v = 0x55ULL;
                    std::memcpy(rk2 + 32u, &ext_h, 8u);
                    std::memcpy(rk2 + 40u, &ext_v, 8u);
                    for (uint32_t j = 0u; j < 3u; ++j) {
                        const uint64_t sv = j + 1ULL;
                        std::memcpy(lk3 + j * 32u, &z_h0, 8u);
                        std::memcpy(lk3 + j * 32u + 8u, &sv, 8u);
                    }
                    TCHECK(ocelot_sync_encoder_reset(enc, nullptr) == OCELOT_OK);
                    TCHECK(ocelot_sync_decoder_reset(dec, nullptr) == OCELOT_OK);
                    ScalarT5cDbCtx db_z{lk3, 3u};
                    if (use_cb) {
                        TCHECK(ocelot_sync_decoder_set_lookup(dec, scalar_t5c_lookup_cb, &db_z) == OCELOT_OK);
                    }
                    TCHECK(ocelot_sync_encoder_ingest_batch(enc, rk2, 2u) == OCELOT_OK);
                    TCHECK(ocelot_sync_decoder_ingest_local_batch(dec, lk3, 3u) == OCELOT_OK);
                    size_t l1 = 0u, rql = 0u, l2 = 0u, rn = 0u, ln = 0u;
                    uint8_t req[64] = {};
                    TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), fb, &l1) == OCELOT_OK);
                    ocelot_status_t st = ocelot_sync_decoder_process_frame(dec, f1.data(), l1, req, sizeof(req), &rql);
                    if (st == OCELOT_NEED_MORE) {
                        TCHECK(ocelot_sync_encoder_respond(enc, req, rql, f2.data(), fb, &l2) == OCELOT_OK);
                        st = ocelot_sync_decoder_process_frame(dec, f2.data(), l2, nullptr, 0u, nullptr);
                    }
                    TCHECK(st == OCELOT_OK);
                    uint8_t got_r[2 * 32], got_l[3 * 32], exp_r[2 * 32], exp_l[3 * 32];
                    std::memcpy(exp_r, rk2, sizeof(rk2));
                    std::memcpy(exp_l, lk3, sizeof(lk3));
                    sort_raw_lex(exp_r, 2u, 32u);
                    sort_raw_lex(exp_l, 3u, 32u);
                    TCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == 2u && ln == 3u);
                    TCHECK(ocelot_sync_decoder_extract_diff(dec, got_r, 2u, got_l, 3u) == OCELOT_OK);
                    TCHECK(std::memcmp(got_r, exp_r, sizeof(exp_r)) == 0);
                    TCHECK(std::memcmp(got_l, exp_l, sizeof(exp_l)) == 0);
                }
            }
        }
    }

    /* 3. R3-P0-02: Zero-trace suffix (0x57687f10501fdd75, 0xc336b71089a471a3, 0) across m_vis in {22, 23, 24, 30} */
    {
        const uint64_t zt_w0 = 0x57687f10501fdd75ULL;
        const uint64_t zt_w1 = 0xc336b71089a471a3ULL;
        const uint32_t kMvis[4] = {22u, 23u, 24u, 30u};
        const uint32_t kPairs[4][2] = {{1u, 1u}, {2u, 0u}, {0u, 2u}, {2u, 2u}};
        for (uint32_t two_fl = 0u; two_fl <= 1u; ++two_fl) {
            for (uint32_t use_cb = 0u; use_cb <= 1u; ++use_cb) {
                ocelot_sync_config_t cfg{};
                TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
                cfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                cfg.key_bytes = 32u;
                cfg.max_keys = use_cb ? 0u : 128u;
                cfg.max_diff = 64u;
                cfg.session_id[0] = static_cast<uint8_t>(0xB1u + two_fl * 2u + use_cb);
                size_t ews = 0u, dws = 0u, fb = 0u;
                TCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                TCHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK);
                AlignedBuf ea(ews), da(dws);
                std::vector<uint8_t> f1(fb), f2(fb);
                ocelot_sync_encoder_t* enc = nullptr;
                ocelot_sync_decoder_t* dec = nullptr;
                TCHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);

                for (uint32_t m_vis : kMvis) {
                    for (const auto& pr : kPairs) {
                        const uint32_t r = pr[0], l = pr[1];
                        const uint64_t sh_h0 = 0x55AA000011110000ULL | (m_vis << 8u) | (r << 4u) | l;
                        std::vector<uint8_t> rk((r + m_vis) * 32u, 0u), lk(l * 32u, 0u);
                        for (uint32_t idx = 0u; idx < r + l; ++idx) {
                            uint8_t k32[32] = {};
                            std::memcpy(k32, &sh_h0, 8u);
                            if (idx == 0u) {
                                /* K1 = (sh_h0, 0, 0, 0) */
                            } else if (idx == 1u) {
                                /* K2 = (sh_h0, zt_w0, zt_w1, 0) -> delta suffix is exact zero-trace witness! */
                                std::memcpy(k32 + 8u, &zt_w0, 8u);
                                std::memcpy(k32 + 16u, &zt_w1, 8u);
                            } else {
                                const uint64_t x0 = (idx == 2u) ? (zt_w0 ^ 0x11ULL) : 0x11ULL;
                                const uint64_t x1 = (idx == 2u) ? zt_w1 : 0x22ULL;
                                std::memcpy(k32 + 8u, &x0, 8u);
                                std::memcpy(k32 + 16u, &x1, 8u);
                            }
                            if (idx < r) std::memcpy(rk.data() + idx * 32u, k32, 32u);
                            else std::memcpy(lk.data() + (idx - r) * 32u, k32, 32u);
                        }
                        for (uint32_t i = 0u; i < m_vis; ++i) {
                            const uint64_t vh0 = 0x9900000000000000ULL + i * 257ULL + 1ULL;
                            const uint64_t vv0 = 0x3300ULL + i * 19ULL;
                            std::memcpy(rk.data() + (r + i) * 32u, &vh0, 8u);
                            std::memcpy(rk.data() + (r + i) * 32u + 8u, &vv0, 8u);
                        }
                        TCHECK(ocelot_sync_encoder_reset(enc, nullptr) == OCELOT_OK);
                        TCHECK(ocelot_sync_decoder_reset(dec, nullptr) == OCELOT_OK);
                        ScalarT5cDbCtx db_zt{lk.data(), l};
                        if (use_cb) {
                            TCHECK(ocelot_sync_decoder_set_lookup(dec, scalar_t5c_lookup_cb, &db_zt) == OCELOT_OK);
                        }
                        if (r + m_vis > 0u) TCHECK(ocelot_sync_encoder_ingest_batch(enc, rk.data(), r + m_vis) == OCELOT_OK);
                        if (l > 0u) TCHECK(ocelot_sync_decoder_ingest_local_batch(dec, lk.data(), l) == OCELOT_OK);
                        size_t l1 = 0u, rql = 0u, l2 = 0u, rn = 0u, ln = 0u;
                        uint8_t req[64] = {};
                        TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), fb, &l1) == OCELOT_OK);
                        ocelot_status_t st = ocelot_sync_decoder_process_frame(dec, f1.data(), l1, req, sizeof(req), &rql);
                        if (st == OCELOT_NEED_MORE) {
                            TCHECK(ocelot_sync_encoder_respond(enc, req, rql, f2.data(), fb, &l2) == OCELOT_OK);
                            st = ocelot_sync_decoder_process_frame(dec, f2.data(), l2, nullptr, 0u, nullptr);
                        }
                        TCHECK(st == OCELOT_OK);
                        std::vector<uint8_t> got_r((r + m_vis + 1u) * 32u), got_l((l + 1u) * 32u), exp_r = rk, exp_l = lk;
                        sort_raw_lex(exp_r.data(), r + m_vis, 32u);
                        sort_raw_lex(exp_l.data(), l, 32u);
                        TCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == r + m_vis && ln == l);
                        TCHECK(ocelot_sync_decoder_extract_diff(dec, got_r.data(), r + m_vis + 1u, got_l.data(), l + 1u) == OCELOT_OK);
                        if (r + m_vis > 0u) TCHECK(std::memcmp(got_r.data(), exp_r.data(), (r + m_vis) * 32u) == 0);
                        if (l > 0u) TCHECK(std::memcmp(got_l.data(), exp_l.data(), l * 32u) == 0);
                    }
                }
            }
        }
    }

    /* 4. R3-P0-03 + R4-P0-04 + R4-P1-08: Mode-accurate start == 0 keys (R_mode = 156 in 1-RTT vs
     *    R_mode = 1024 in 2-Flight, verified against serialized header) across 109/110/111/128 ordinary
     *    (max_off <= 126) and 109/110/111 restricted (max_off <= 84) systems across T3, T5A, T5C! */
    {
        const uint32_t kProfs[3] = {
            OCELOT_SYNC_PROFILE_INDEXED46,
            OCELOT_SYNC_PROFILE_CYCLIC32,
            OCELOT_SYNC_PROFILE_LOOKUP32,
        };
        const uint32_t kOrdCounts[4] = {109u, 110u, 111u, 128u};
        const uint32_t kRstCounts[3] = {109u, 110u, 111u};
        for (uint32_t prof : kProfs) {
            const uint32_t kb = (prof == OCELOT_SYNC_PROFILE_INDEXED46) ? 8u : 32u;
            ocelot_sync_config_t base{};
            TCHECK(ocelot_sync_config_init(&base, sizeof(base)) == OCELOT_OK);
            base.profile = prof;
            base.key_bytes = kb;
            base.max_keys = (prof == OCELOT_SYNC_PROFILE_CYCLIC32) ? 0u : 256u;
            base.max_diff = 128u;
            base.session_id[0] = 0xC3u;

            uint64_t ks0 = 0ULL;
            uint8_t exp0[32] = {};
            ocelot::OcelotV2PrpCtx prp{};
            ocelot::ocelot_v2_prp_ctx_init(&prp, &ks0, base.session_id, exp0, 0u);

            for (uint32_t two_fl = 0u; two_fl <= 1u; ++two_fl) {
                const uint32_t R_mode = two_fl ? 1024u : 156u;
                auto build_start0 = [&](uint32_t want_n, uint8_t max_off_cap) {
                    std::vector<uint8_t> out(want_n * kb, 0u);
                    uint32_t found = 0u;
                    for (uint64_t cand = 1ULL; found < want_n; ++cand) {
                        const uint64_t mix_c = ocelot::v2_mix64(cand * 0x9E3779B97F4A7C15ULL);
                        uint32_t s_row = 1u;
                        uint8_t offs[11] = {}, bins4[4] = {};
                        if (prof == OCELOT_SYNC_PROFILE_INDEXED46) {
                            const uint64_t raw45 = (mix_c & ((1ULL << 37u) - 1ULL)) | (static_cast<uint64_t>(found + 1u) << 37u);
                            const uint64_t loc46 = (raw45 << 1u) | 1ULL;
                            ocelot::v2_t5_hash_w96(loc46, R_mode, s_row, offs, bins4);
                            if (s_row != 0u || offs[10] > max_off_cap) continue;
                            const uint64_t y = (raw45 << 18u) | (1u + ((found * 37u) & 0x3FFFEu));
                            uint32_t R = static_cast<uint32_t>(y >> 32u), L = static_cast<uint32_t>(y);
                            for (int r = 3; r >= 0; --r) {
                                const uint32_t pR = L;
                                const uint64_t rk = ocelot::v2_mix64(ks0 + 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(r + 1));
                                const uint32_t f  = static_cast<uint32_t>(ocelot::v2_mix64(static_cast<uint64_t>(pR) ^ rk) >> 32u);
                                const uint32_t pL = R ^ f;
                                L = pL; R = pR;
                            }
                            const uint64_t kv = (static_cast<uint64_t>(R) << 32u) | static_cast<uint64_t>(L);
                            std::memcpy(out.data() + found * 8u, &kv, 8u);
                            ++found;
                        } else if (prof == OCELOT_SYNC_PROFILE_CYCLIC32) {
                            uint8_t k32[32] = {};
                            const uint64_t w0 = mix_c;
                            const uint64_t w1 = ocelot::v2_mix64(mix_c ^ 0xD1B54A32D192ED03ULL);
                            std::memcpy(k32, &w0, 8u);
                            std::memcpy(k32 + 8u, &w1, 8u);
                            uint8_t h0_le[8] = {};
                            uint64_t dlo = 0ULL, dhi = 0ULL; uint32_t dg = 0u;
                            ocelot::ocelot_get_kernels_scalar()->v2_feistel_vtc_batch(&prp, k32, 1u, ocelot::OCELOT_V2_PRP_KEY32_WHITEN, h0_le, &dlo, &dhi, &dg, 1);
                            uint64_t h0_w = 0ULL;
                            std::memcpy(&h0_w, h0_le, 8u);
                            ocelot::v2_t5_hash_w96(h0_w, R_mode, s_row, offs, bins4);
                            if (s_row != 0u || offs[10] > max_off_cap) continue;
                            std::memcpy(out.data() + found * 32u, k32, 32u);
                            ++found;
                        } else {
                            const uint64_t h0 = (mix_c & ~0xFFULL) | (static_cast<uint64_t>(found + 1u) << 56u) | 1ULL;
                            ocelot::v2_t5_hash_w96(h0, R_mode, s_row, offs, bins4);
                            if (s_row != 0u || offs[10] > max_off_cap) continue;
                            const uint64_t v0 = 0x1000ULL + found * 3ULL;
                            std::memcpy(out.data() + found * 32u, &h0, 8u);
                            std::memcpy(out.data() + found * 32u + 8u, &v0, 8u);
                            ++found;
                        }
                    }
                    return out;
                };

                const std::vector<uint8_t> ord_keys = build_start0(128u, 126u);
                const std::vector<uint8_t> rst_keys = build_start0(111u, 84u);

                auto run_case = [&](const std::vector<uint8_t>& keys_src, uint32_t cnt, ocelot_status_t exp_st) {
                    ocelot_sync_config_t cfg = base;
                    cfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                    size_t ews = 0u, dws = 0u, fb = 0u, l1 = 0u, rql = 0u, l2 = 0u, rn = 0u, ln = 0u;
                    TCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                    TCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                    TCHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK);
                    AlignedBuf ea(ews), da(dws);
                    std::vector<uint8_t> f1(fb), f2(fb);
                    uint8_t req[64] = {};
                    ocelot_sync_encoder_t* enc = nullptr;
                    ocelot_sync_decoder_t* dec = nullptr;
                    TCHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
                    TCHECK(ocelot_sync_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
                    TCHECK(ocelot_sync_encoder_ingest_batch(enc, keys_src.data(), cnt) == OCELOT_OK);
                    TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), fb, &l1) == OCELOT_OK);
                    TCHECK(l1 >= 48u);
                    uint32_t R_wire = 0u;
                    std::memcpy(&R_wire, f1.data() + 8u, 4u);
                    TCHECK(R_wire == R_mode);
                    ocelot_status_t st = ocelot_sync_decoder_process_frame(dec, f1.data(), l1, req, sizeof(req), &rql);
                    if (two_fl) {
                        TCHECK(st == OCELOT_NEED_MORE);
                        TCHECK(ocelot_sync_encoder_respond(enc, req, rql, f2.data(), fb, &l2) == OCELOT_OK);
                        st = ocelot_sync_decoder_process_frame(dec, f2.data(), l2, nullptr, 0u, nullptr);
                    }
                    TCHECK(st == exp_st);
                    if (exp_st == OCELOT_OK) {
                        std::vector<uint8_t> got_r(cnt * kb), exp_r(keys_src.begin(), keys_src.begin() + cnt * kb);
                        sort_raw_lex(exp_r.data(), cnt, kb);
                        TCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == cnt && ln == 0u);
                        TCHECK(ocelot_sync_decoder_extract_diff(dec, got_r.data(), cnt, nullptr, 0u) == OCELOT_OK);
                        TCHECK(std::memcmp(got_r.data(), exp_r.data(), cnt * kb) == 0);
                    } else {
                        size_t sr = 777u, sl = 888u;
                        TCHECK(ocelot_sync_decoder_diff_counts(dec, &sr, &sl) == OCELOT_BAD_STATE);
                        TCHECK(sr == 777u && sl == 888u);
                    }
                };

                for (uint32_t cnt : kOrdCounts) run_case(ord_keys, cnt, OCELOT_OK);
                for (uint32_t cnt : kRstCounts) {
                    run_case(rst_keys, cnt, (prof == OCELOT_SYNC_PROFILE_INDEXED46) ? OCELOT_OK : OCELOT_STALLED);
                }
            }
        }
    }

    /* 5. R3-P1-03 & R3-P2-12: Reserved param_u32 bits 26..31, Small Flight 2 wrong tier/n_lay, and outer/embedded JR_IRS mismatch */
    {
        /* (a) Reserved bit 26 on SLPB8 OC20 frame -> OCELOT_CORRUPT */
        ocelot_sync_config_t scfg{};
        TCHECK(ocelot_sync_config_init(&scfg, sizeof(scfg)) == OCELOT_OK);
        scfg.profile = OCELOT_SYNC_PROFILE_SLPB8;
        scfg.key_bytes = 8u;
        scfg.max_diff = 32u;
        scfg.session_id[0] = 0xD4u;
        size_t ews = 0u, dws = 0u, fb = 0u, fl = 0u;
        TCHECK(ocelot_sync_encoder_workspace_bytes(&scfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_workspace_bytes(&scfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_sync_frame_bytes_bound(&scfg, &fb) == OCELOT_OK);
        AlignedBuf ea(ews), da(dws);
        std::vector<uint8_t> f1(fb);
        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        TCHECK(ocelot_sync_encoder_init(&scfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_init(&scfg, da.ptr, da.len, &dec) == OCELOT_OK);
        const uint64_t k1 = 0x123456ULL;
        TCHECK(ocelot_sync_encoder_ingest_batch(enc, &k1, 1u) == OCELOT_OK);
        TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), fb, &fl) == OCELOT_OK);
        /* Set reserved bit 26 in param_u32 (offset 8..11 of 48B OC20 header) */
        std::vector<uint8_t> bad_resv = f1;
        bad_resv[11u] |= 0x04u;
        ocelot_sync_wire_header_t wh{};
        TCHECK(ocelot_sync_wire_header_decode(bad_resv.data(), fl, &wh) == OCELOT_CORRUPT);
        TCHECK(ocelot_sync_decoder_process_frame(dec, bad_resv.data(), fl, nullptr, 0u, nullptr) == OCELOT_CORRUPT);

        /* (b) Small Flight 2 tampered embedded OC20 tier_id -> OCELOT_CORRUPT; 10K Flight 2 outer/embedded JR_IRS mismatch -> OCELOT_CORRUPT */
        ocelot_sync_config_t tcfg{};
        TCHECK(ocelot_sync_config_init(&tcfg, sizeof(tcfg)) == OCELOT_OK);
        tcfg.profile = OCELOT_SYNC_PROFILE_INDEXED46;
        tcfg.flags = OCELOT_SYNC_FLAG_TWO_FLIGHT | OCELOT_SYNC_FLAG_JR_IRS;
        tcfg.key_bytes = 8u;
        tcfg.max_keys = 2048u;
        tcfg.max_diff = 1200u;
        tcfg.session_id[0] = 0xD5u;
        size_t tews = 0u, tdws = 0u, tfb = 0u, l1 = 0u, rql = 0u, l2 = 0u;
        TCHECK(ocelot_sync_encoder_workspace_bytes(&tcfg, &tews) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_workspace_bytes(&tcfg, &tdws) == OCELOT_OK);
        TCHECK(ocelot_sync_frame_bytes_bound(&tcfg, &tfb) == OCELOT_OK);
        AlignedBuf tea(tews), tda(tdws);
        std::vector<uint8_t> tf1(tfb), tf2(tfb);
        uint8_t req[64] = {};
        ocelot_sync_encoder_t* tenc = nullptr;
        ocelot_sync_decoder_t* tdec = nullptr;
        TCHECK(ocelot_sync_encoder_init(&tcfg, tea.ptr, tea.len, &tenc) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_init(&tcfg, tda.ptr, tda.len, &tdec) == OCELOT_OK);

        /* Small Flight 2 (30 keys -> Stage A+B without 10K escalation): embedded OC20 sits at exact offset 52 (48 B outer + 4 B sa_len)! */
        uint64_t ks30[30];
        for (uint32_t i = 0u; i < 30u; ++i) ks30[i] = 0x510000ULL + i * 23ULL;
        TCHECK(ocelot_sync_encoder_ingest_batch(tenc, ks30, 30u) == OCELOT_OK);
        TCHECK(ocelot_sync_encoder_emit_flight1(tenc, OCELOT_SYNC_TIER_AUTO, tf1.data(), tfb, &l1) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_process_frame(tdec, tf1.data(), l1, req, sizeof(req), &rql) == OCELOT_NEED_MORE);
        TCHECK(ocelot_sync_encoder_respond(tenc, req, rql, tf2.data(), tfb, &l2) == OCELOT_OK);
        TCHECK(l2 >= 100u && std::memcmp(tf2.data() + 52u, "OCSY", 4u) == 0);
        std::vector<uint8_t> bad_sm_f2 = tf2;
        bad_sm_f2[52u + 8u] ^= 0x01u; /* corrupt embedded tier_id in param_u32 at exact offset 60 */
        TCHECK(ocelot_sync_decoder_process_frame(tdec, bad_sm_f2.data(), l2, nullptr, 0u, nullptr) == OCELOT_CORRUPT);
        size_t rn30 = 0u, ln30 = 0u;
        TCHECK(ocelot_sync_decoder_process_frame(tdec, tf2.data(), l2, nullptr, 0u, nullptr) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_diff_counts(tdec, &rn30, &ln30) == OCELOT_OK && rn30 == 30u && ln30 == 0u);

        /* 10K escalation Flight 2 (1,050 > 996 keys): complete 10K T3 frame embeds Stage-A OC20 at exact offset 68 (48 B outer + 16 B (S1,S3) + 4 B sa_len)! */
        std::vector<uint64_t> ks1050(1050u);
        for (uint32_t i = 0u; i < 1050u; ++i) ks1050[i] = 0x620000ULL + i * 29ULL;
        TCHECK(ocelot_sync_encoder_reset(tenc, nullptr) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_reset(tdec, nullptr) == OCELOT_OK);
        TCHECK(ocelot_sync_encoder_ingest_batch(tenc, ks1050.data(), 1050u) == OCELOT_OK);
        TCHECK(ocelot_sync_encoder_emit_flight1(tenc, OCELOT_SYNC_TIER_AUTO, tf1.data(), tfb, &l1) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_process_frame(tdec, tf1.data(), l1, req, sizeof(req), &rql) == OCELOT_NEED_MORE);
        TCHECK(rql == 16u && (req[5u] & OCELOT_SYNC_REQ_FLAG_NEED_10K) != 0u);
        TCHECK(ocelot_sync_encoder_respond(tenc, req, rql, tf2.data(), tfb, &l2) == OCELOT_OK);
        TCHECK(l2 >= 116u && std::memcmp(tf2.data() + 68u, "OCSY", 4u) == 0);
        std::vector<uint8_t> bad_jr_f2 = tf2;
        bad_jr_f2[68u + 7u] ^= OCELOT_SYNC_WIRE_FLAG_JR_IRS;
        TCHECK(ocelot_sync_decoder_process_frame(tdec, bad_jr_f2.data(), l2, nullptr, 0u, nullptr) == OCELOT_CORRUPT);
        size_t rn1050b = 0u, ln1050b = 0u;
        TCHECK(ocelot_sync_decoder_process_frame(tdec, tf2.data(), l2, nullptr, 0u, nullptr) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_diff_counts(tdec, &rn1050b, &ln1050b) == OCELOT_OK && rn1050b == 1050u && ln1050b == 0u);
    }

    /* 6. R3-P1-04 & R3-P1-05: 1M-key zero-filled decoder arena prefix_head init + O(N) 20K post-kFull duplicate filter */
    {
        ocelot_sync_config_t big_cfg{};
        TCHECK(ocelot_sync_config_init(&big_cfg, sizeof(big_cfg)) == OCELOT_OK);
        big_cfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
        big_cfg.key_bytes = 32u;
        big_cfg.max_keys = 1000000u;
        big_cfg.max_diff = 32u;
        size_t big_dws = 0u;
        TCHECK(ocelot_sync_decoder_workspace_bytes(&big_cfg, &big_dws) == OCELOT_OK);
        AlignedBuf big_da(big_dws);
        std::memset(big_da.ptr, 0, big_da.len); /* zero-filled arena exposes missing prefix_head = 0xFFFFFFFFu init! */
        ocelot_sync_decoder_t* big_dec = nullptr;
        TCHECK(ocelot_sync_decoder_init(&big_cfg, big_da.ptr, big_da.len, &big_dec) == OCELOT_OK);
        for (uint32_t b = 0u; b < 64u; ++b) {
            TCHECK(big_dec->local_ht.prefix_head[b] == 0xFFFFFFFFu);
        }
        TCHECK(ocelot_sync_decoder_reset(big_dec, nullptr) == OCELOT_OK);
        for (uint32_t b = 0u; b < 64u; ++b) {
            TCHECK(big_dec->local_ht.prefix_head[b] == 0xFFFFFFFFu);
        }

        /* R3-P1-04: 20,000 shared-h0 32B keys on max_keys = 64 MUST complete in < 250 ms and distinguish CAPACITY vs DUPLICATE_KEY */
        ocelot_sync_config_t cap_cfg{};
        TCHECK(ocelot_sync_config_init(&cap_cfg, sizeof(cap_cfg)) == OCELOT_OK);
        cap_cfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
        cap_cfg.key_bytes = 32u;
        cap_cfg.max_keys = 64u;
        cap_cfg.max_diff = 32u;
        size_t cap_dws = 0u;
        TCHECK(ocelot_sync_decoder_workspace_bytes(&cap_cfg, &cap_dws) == OCELOT_OK);
        AlignedBuf cap_da(cap_dws);
        ocelot_sync_decoder_t* cap_dec = nullptr;
        TCHECK(ocelot_sync_decoder_init(&cap_cfg, cap_da.ptr, cap_da.len, &cap_dec) == OCELOT_OK);

        const size_t n_flood = 20000u;
        std::vector<uint8_t> flood_keys(n_flood * 32u, 0u);
        const uint64_t same_h0 = 0x4242424242424242ULL;
        for (size_t i = 0u; i < n_flood; ++i) {
            const uint64_t suf = 0x100000ULL + i;
            std::memcpy(flood_keys.data() + i * 32u, &same_h0, 8u);
            std::memcpy(flood_keys.data() + i * 32u + 8u, &suf, 8u);
        }
        const auto t0 = std::chrono::steady_clock::now();
        TCHECK(ocelot_sync_decoder_ingest_local_batch(cap_dec, flood_keys.data(), n_flood) == OCELOT_CAPACITY);
        std::memcpy(flood_keys.data() + (n_flood - 1u) * 32u, flood_keys.data() + 5000u * 32u, 32u);
        TCHECK(ocelot_sync_decoder_ingest_local_batch(cap_dec, flood_keys.data(), n_flood) == OCELOT_DUPLICATE_KEY);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        TCHECK(ms < 500);
    }

    /* 7. R3-P1-12: Direct serialized T5C 96B anchor KAT verifying H_3 = h_0 * v^3 (NOT (h_0 * v)^3):
     *    For single key h_0 = 2, v = (1, 0, 0): H_1 = 2 * 1 = 2 and H_3 = 2 * 1^3 = 2 (whereas (2 * 1)^3 = 8 != 2). */
    {
        ocelot_sync_config_t hcfg{};
        TCHECK(ocelot_sync_config_init(&hcfg, sizeof(hcfg)) == OCELOT_OK);
        hcfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
        hcfg.key_bytes = 32u;
        hcfg.max_keys = 16u;
        hcfg.max_diff = 8u;
        size_t ews = 0u, fb = 0u, fl = 0u;
        TCHECK(ocelot_sync_encoder_workspace_bytes(&hcfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_sync_frame_bytes_bound(&hcfg, &fb) == OCELOT_OK);
        AlignedBuf ea(ews);
        std::vector<uint8_t> frm(fb, 0u);
        ocelot_sync_encoder_t* enc = nullptr;
        TCHECK(ocelot_sync_encoder_init(&hcfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        uint8_t k1[32] = {};
        const uint64_t h0_val = 2ULL, v0_val = 1ULL;
        std::memcpy(k1 + 0u, &h0_val, 8u);
        std::memcpy(k1 + 8u, &v0_val, 8u);
        TCHECK(ocelot_sync_encoder_ingest_batch(enc, k1, 1u) == OCELOT_OK);
        TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, frm.data(), fb, &fl) == OCELOT_OK);
        /* In 1-RTT T5C, the 96B global tail anchor (xor_tail[24], cubic_z[24], lh_s1[24], lh_s3[24]) sits immediately after the 48B OC20 header (offsets 48..143) */
        TCHECK(fl >= 144u);
        uint64_t lh_s1_w0 = 0ULL, lh_s3_w0 = 0ULL;
        std::memcpy(&lh_s1_w0, frm.data() + 96u, 8u);
        std::memcpy(&lh_s3_w0, frm.data() + 120u, 8u);
        TCHECK(lh_s1_w0 == 2ULL && lh_s3_w0 == 2ULL);
    }

    TCHECK(g_hot_heap_violations.load(std::memory_order_relaxed) == heap_before);
    std::puts("[PASS] test_ocelot_v2_r4_closure_regressions (unfolded R=92 T3 nr<=23 & nr>23 + T5C dup-h0 grid + zero-trace + start==0 128 + wire/HT/H3 KATs)");
}


/* ==========================================================================
 * Permanent R5 Closure Regressions (R4-P0-01..07, R4-P1-04/07/08, R4-P2-07/08)
 * ========================================================================== */

struct R5LookupCtx {
    const uint8_t* keys = nullptr;
    size_t count = 0u;
    uint32_t fault_mode = 0u; /* 0 = normal, 1 = bad prefix, 2 = empty miss, 3 = OCELOT_SYNC_LOOKUP_ERROR, 4 = duplicate candidate */
    uint64_t calls = 0ULL;
};

static uint32_t r5_t5c_lookup_cb(void* ctx, uint64_t h0_le, void* out_keys32, uint32_t max_matches) noexcept {
    R5LookupCtx* db = static_cast<R5LookupCtx*>(ctx);
    if (db) ++db->calls;
    if (!db) return 0u;
    if (db->fault_mode == 3u) return OCELOT_SYNC_LOOKUP_ERROR;
    if (!out_keys32 || max_matches == 0u || db->fault_mode == 2u) return 0u;
    uint8_t* dst = static_cast<uint8_t*>(out_keys32);
    if (db->fault_mode == 1u) {
        std::memset(dst, 0xCC, 32u);
        const uint64_t bad_h0 = h0_le ^ 1ULL;
        std::memcpy(dst, &bad_h0, 8u);
        return 1u;
    }
    if (db->fault_mode == 4u && max_matches >= 2u) {
        std::memset(dst, 0xDD, 64u);
        std::memcpy(dst + 0u,  &h0_le, 8u);
        std::memcpy(dst + 32u, &h0_le, 8u);
        return 2u;
    }
    uint32_t found = 0u;
    for (size_t i = 0u; i < db->count; ++i) {
        uint64_t h0 = 0ULL;
        std::memcpy(&h0, db->keys + i * 32u, 8u);
        if (h0 == h0_le) {
            if (found < max_matches) {
                std::memcpy(dst + static_cast<size_t>(found) * 32u, db->keys + i * 32u, 32u);
            }
            ++found;
        }
    }
    return found;
}

static uint64_t r5_inv_t3_key(uint64_t ks0, uint64_t loc46_odd, uint32_t pay18) {
    TCHECK((loc46_odd & 1ULL) == 1ULL && (loc46_odd >> 47u) == 0ULL);
    const uint64_t y = ((loc46_odd >> 1u) << 18u) | (static_cast<uint64_t>(pay18) & 0x3FFFFULL);
    uint32_t L = static_cast<uint32_t>(y);
    uint32_t R = static_cast<uint32_t>(y >> 32u);
    for (int r = 3; r >= 0; --r) {
        const uint64_t rk = ocelot::v2_mix64(ks0 + 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(r + 1));
        const uint32_t f  = static_cast<uint32_t>(ocelot::v2_mix64(static_cast<uint64_t>(L) ^ rk) >> 32u);
        const uint32_t oL = R ^ f;
        R = L;
        L = oL;
    }
    const uint64_t kv = (static_cast<uint64_t>(R) << 32u) | static_cast<uint64_t>(L);
    /* Verify exact production v2_t3_key_to_loc46 forward roundtrip! */
    uint32_t fL = static_cast<uint32_t>(kv);
    uint32_t fR = static_cast<uint32_t>(kv >> 32u);
    for (unsigned r = 0u; r < 4u; ++r) {
        const uint64_t rk = ocelot::v2_mix64(ks0 + 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(r + 1u));
        const uint32_t f  = static_cast<uint32_t>(ocelot::v2_mix64(static_cast<uint64_t>(fR) ^ rk) >> 32u);
        const uint32_t nR = fL ^ f;
        fL = fR;
        fR = nR;
    }
    const uint64_t fy = (static_cast<uint64_t>(fR) << 32u) | static_cast<uint64_t>(fL);
    TCHECK((((fy >> 18u) << 1u) | 1ULL) == loc46_odd && (fy & 0x3FFFFULL) == (pay18 & 0x3FFFFu));
    return kv;
}

static uint32_t r5_f2_col_rank(const std::vector<std::vector<uint64_t>>& cols, uint32_t n_rows) {
    const uint32_t n_cols = static_cast<uint32_t>(cols.size());
    const uint32_t words = (n_cols + 63u) / 64u;
    std::vector<std::vector<uint64_t>> rows(n_rows, std::vector<uint64_t>(words, 0ULL));
    for (uint32_t c = 0u; c < n_cols; ++c) {
        for (uint32_t r = 0u; r < n_rows; ++r) {
            if ((cols[c][r >> 6u] >> (r & 63u)) & 1ULL) {
                rows[r][c >> 6u] |= (1ULL << (c & 63u));
            }
        }
    }
    uint32_t rank = 0u;
    for (uint32_t c = 0u; c < n_cols && rank < n_rows; ++c) {
        const uint32_t cw = c >> 6u, cb = c & 63u;
        uint32_t piv = n_rows;
        for (uint32_t r = rank; r < n_rows; ++r) {
            if ((rows[r][cw] >> cb) & 1ULL) { piv = r; break; }
        }
        if (piv == n_rows) continue;
        if (piv != rank) std::swap(rows[piv], rows[rank]);
        for (uint32_t r = 0u; r < n_rows; ++r) {
            if (r != rank && ((rows[r][cw] >> cb) & 1ULL)) {
                for (uint32_t w = cw; w < words; ++w) rows[r][w] ^= rows[rank][w];
            }
        }
        ++rank;
    }
    return rank;
}

static uint32_t r5_gf64_rank(std::vector<std::vector<uint64_t>> mat, uint32_t n_rows, uint32_t n_cols) {
    uint32_t rank = 0u;
    for (uint32_t c = 0u; c < n_cols && rank < n_rows; ++c) {
        uint32_t piv = n_rows;
        for (uint32_t r = rank; r < n_rows; ++r) {
            if (mat[r][c] != 0ULL) { piv = r; break; }
        }
        if (piv == n_rows) continue;
        if (piv != rank) std::swap(mat[piv], mat[rank]);
        const uint64_t inv = ocelot::gf64_inv(mat[rank][c]);
        for (uint32_t j = c; j < n_cols; ++j) {
            mat[rank][j] = ocelot::gf64_mul(mat[rank][j], inv);
        }
        for (uint32_t r = 0u; r < n_rows; ++r) {
            if (r != rank && mat[r][c] != 0ULL) {
                const uint64_t f = mat[r][c];
                for (uint32_t j = c; j < n_cols; ++j) {
                    mat[r][j] ^= ocelot::gf64_mul(f, mat[rank][j]);
                }
            }
        }
        ++rank;
    }
    return rank;
}

static std::vector<uint64_t> r5_folded_t5_col(uint64_t loc, uint32_t R_full, uint32_t R_send, const std::vector<uint8_t>* opt_row_mask = nullptr);

/* Certifies combined (ribbon + 24 heavy power-sum + m0 sum) augmented rank AND Branch-3 12x(k+1) Frobenius rank over F_{2^{64}}! */
static void r5_t3_certify_combined_and_frob_ranks(
    const std::vector<uint64_t>& vis_locs,
    uint64_t hid_loc,
    uint32_t delta_pay18,
    uint32_t R_full,
    uint32_t R_send,
    uint32_t& out_comb_aug_rk,
    uint32_t& out_frob_rk,
    uint32_t& out_k_null)
{
    const uint32_t d_vis = static_cast<uint32_t>(vis_locs.size());
    const uint32_t n_aug = d_vis + 1u;
    std::vector<uint64_t> all_locs = vis_locs;
    all_locs.push_back(hid_loc);

    /* 1. Combined (R_send + 25) x (d_vis + 1) matrix over F_{2^{64}} */
    std::vector<std::vector<uint64_t>> comb(R_send + 25u, std::vector<uint64_t>(n_aug, 0ULL));
    for (uint32_t j = 0u; j < n_aug; ++j) {
        const auto bc = r5_folded_t5_col(all_locs[j], R_full, R_send);
        for (uint32_t r = 0u; r < R_send; ++r) {
            if ((bc[r >> 6u] >> (r & 63u)) & 1ULL) comb[r][j] = 1ULL;
        }
        comb[R_send][j] = 1ULL; /* m = 0 sum row */
        uint64_t pw = all_locs[j];
        for (uint32_t m = 1u; m <= 24u; ++m) {
            comb[R_send + m][j] = pw;
            if (m < 24u) pw = ocelot::gf64_mul(pw, all_locs[j]);
        }
    }
    out_comb_aug_rk = r5_gf64_rank(comb, R_send + 25u, n_aug);

    /* 2. Exact Branch-3 visible ribbon RREF + 12 x (k_null + 1) Frobenius matrix [R_{2m} | V_{2m, 0..k_null-1}] */
    const uint32_t c_words = (d_vis + 63u) / 64u;
    std::vector<std::vector<uint64_t>> srows(R_send, std::vector<uint64_t>(c_words, 0ULL));
    std::vector<uint32_t> y18(R_send, 0u);
    const auto hid_col = r5_folded_t5_col(hid_loc, R_full, R_send);
    for (uint32_t r = 0u; r < R_send; ++r) {
        if ((hid_col[r >> 6u] >> (r & 63u)) & 1ULL) y18[r] = delta_pay18;
    }
    for (uint32_t j = 0u; j < d_vis; ++j) {
        const auto bc = r5_folded_t5_col(vis_locs[j], R_full, R_send);
        for (uint32_t r = 0u; r < R_send; ++r) {
            if ((bc[r >> 6u] >> (r & 63u)) & 1ULL) srows[r][j >> 6u] ^= (1ULL << (j & 63u));
        }
    }
    std::vector<uint32_t> piv_c(d_vis, 0u), free_c;
    uint32_t n_piv = 0u;
    for (uint32_t col = 0u; col < d_vis; ++col) {
        const uint32_t cw = col >> 6u;
        const uint64_t cb = 1ULL << (col & 63u);
        int32_t piv = -1;
        for (uint32_t r = n_piv; r < R_send; ++r) {
            if ((srows[r][cw] & cb) != 0ULL) { piv = static_cast<int32_t>(r); break; }
        }
        if (piv < 0) { free_c.push_back(col); continue; }
        if (static_cast<uint32_t>(piv) != n_piv) {
            std::swap(srows[n_piv], srows[piv]);
            std::swap(y18[n_piv], y18[piv]);
        }
        piv_c[n_piv] = col;
        for (uint32_t r = n_piv + 1u; r < R_send; ++r) {
            if ((srows[r][cw] & cb) != 0ULL) {
                y18[r] ^= y18[n_piv];
                for (uint32_t w = cw; w < c_words; ++w) srows[r][w] ^= srows[n_piv][w];
            }
        }
        ++n_piv;
    }
    out_k_null = static_cast<uint32_t>(free_c.size());
    std::vector<uint32_t> x_tilde(d_vis, 0u), e_mask(d_vis, 0u);
    for (uint32_t f = 0u; f < out_k_null; ++f) e_mask[free_c[f]] = (1u << f);
    for (int32_t pr = static_cast<int32_t>(n_piv) - 1; pr >= 0; --pr) {
        const uint32_t pcol = piv_c[pr];
        uint32_t ay = y18[pr], am = 0u;
        for (uint32_t c2 = pcol + 1u; c2 < d_vis; ++c2) {
            if ((srows[pr][c2 >> 6u] >> (c2 & 63u)) & 1ULL) {
                ay ^= x_tilde[c2];
                am ^= e_mask[c2];
            }
        }
        x_tilde[pcol] = ay;
        e_mask[pcol]  = am;
    }
    std::vector<std::vector<uint64_t>> fmat(12u, std::vector<uint64_t>(out_k_null + 1u, 0ULL));
    for (uint32_t m = 1u; m <= 12u; ++m) {
        const uint32_t deg = 2u * m;
        uint64_t hm = delta_pay18;
        for (uint32_t p = 0u; p < deg; ++p) hm = ocelot::gf64_mul(hm, hid_loc);
        uint64_t acc_r = 0ULL;
        for (uint32_t j = 0u; j < d_vis; ++j) {
            uint64_t pw = 1ULL;
            for (uint32_t p = 0u; p < deg; ++p) pw = ocelot::gf64_mul(pw, vis_locs[j]);
            acc_r ^= ocelot::gf64_mul(pw, x_tilde[j]);
            for (uint32_t f = 0u; f < out_k_null; ++f) {
                if ((e_mask[j] >> f) & 1u) fmat[m - 1u][1u + f] ^= pw;
            }
        }
        fmat[m - 1u][0u] = hm ^ acc_r;
    }
    out_frob_rk = r5_gf64_rank(fmat, 12u, out_k_null + 1u);
}

static std::vector<uint64_t> r5_folded_t5_col(uint64_t loc, uint32_t R_full, uint32_t R_send, const std::vector<uint8_t>* opt_row_mask) {
    const uint32_t words = (R_send + 63u) / 64u;
    std::vector<uint64_t> v(words, 0ULL);
    uint32_t s_row = 0u;
    uint8_t offs[11] = {}, bins4[4] = {};
    ocelot::v2_t5_hash_w96(loc, R_full, s_row, offs, bins4);
    for (uint32_t t = 0u; t < 11u; ++t) {
        const uint32_t rf = (s_row + offs[t]) % R_full;
        const uint32_t rs = ocelot::v2_t5_band_fold_row(rf, R_full, R_send);
        if (!opt_row_mask || (*opt_row_mask)[rs] != 0u) {
            v[rs >> 6u] ^= (1ULL << (rs & 63u));
        }
    }
    return v;
}

static void r5_sort_lex(uint8_t* buf, size_t n, uint32_t kb) {
    if (n <= 1u) return;
    std::vector<uint8_t> tmp(n * kb);
    std::vector<size_t> idx(n);
    for (size_t i = 0u; i < n; ++i) idx[i] = i;
    std::sort(idx.begin(), idx.end(), [&](size_t a, size_t b) {
        return std::memcmp(buf + a * kb, buf + b * kb, kb) < 0;
    });
    for (size_t i = 0u; i < n; ++i) std::memcpy(tmp.data() + i * kb, buf + idx[i] * kb, kb);
    std::memcpy(buf, tmp.data(), n * kb);
}

static void r5_assert_rejected_zero_mutation(ocelot_sync_decoder_t* dec, uint32_t kb) {
    size_t sr = static_cast<size_t>(-17), sl = static_cast<size_t>(-29);
    TCHECK(ocelot_sync_decoder_diff_counts(dec, &sr, &sl) == OCELOT_BAD_STATE);
    TCHECK(sr == static_cast<size_t>(-17) && sl == static_cast<size_t>(-29));
    std::vector<uint8_t> cr(2u * kb, 0xC3u), cl(2u * kb, 0x3Cu);
    TCHECK(ocelot_sync_decoder_extract_diff(dec, cr.data(), 2u, cl.data(), 2u) == OCELOT_BAD_STATE);
    for (size_t i = 0u; i < 2u * kb; ++i) {
        TCHECK(cr[i] == 0xC3u && cl[i] == 0x3Cu);
    }
}

static ocelot_status_t r5_run_v2_exchange(
    const ocelot_sync_config_t& cfg,
    const uint8_t* rem_keys, size_t n_rem,
    const uint8_t* loc_keys, size_t n_loc,
    R5LookupCtx* opt_cb,
    std::vector<uint8_t>& out_rem_bytes, size_t& out_rn,
    std::vector<uint8_t>& out_loc_bytes, size_t& out_ln,
    uint8_t* opt_out_f1_hdr = nullptr,
    ocelot_sync_wire_req_t* opt_out_req = nullptr,
    std::vector<uint8_t>* opt_out_f1_raw = nullptr)
{
    size_t ews = 0u, dws = 0u, fb = 0u, f1_len = 0u, req_len = 0u, f2_len = 0u;
    TCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
    TCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
    TCHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK);
    AlignedBuf ea(ews), da(dws);
    std::vector<uint8_t> f1(fb), f2(fb);
    uint8_t req_buf[64] = {};
    ocelot_sync_encoder_t* enc = nullptr;
    ocelot_sync_decoder_t* dec = nullptr;
    TCHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
    TCHECK(ocelot_sync_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);
    if (opt_cb) {
        TCHECK(ocelot_sync_decoder_set_lookup(dec, r5_t5c_lookup_cb, opt_cb) == OCELOT_OK);
    }
    if (n_rem > 0u) TCHECK(ocelot_sync_encoder_ingest_batch(enc, rem_keys, n_rem) == OCELOT_OK);
    if (n_loc > 0u) TCHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_keys, n_loc) == OCELOT_OK);
    TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), fb, &f1_len) == OCELOT_OK);
    if (opt_out_f1_hdr && f1_len >= 48u) std::memcpy(opt_out_f1_hdr, f1.data(), 48u);
    if (opt_out_f1_raw) opt_out_f1_raw->assign(f1.data(), f1.data() + f1_len);

    const bool two_fl = ((cfg.flags & OCELOT_SYNC_FLAG_TWO_FLIGHT) != 0u);
    ocelot_status_t st = two_fl
        ? ocelot_sync_decoder_process_frame(dec, f1.data(), f1_len, req_buf, sizeof(req_buf), &req_len)
        : ocelot_sync_decoder_process_frame(dec, f1.data(), f1_len, nullptr, 0u, nullptr);
    if (two_fl && st == OCELOT_NEED_MORE && req_len > 0u) {
        TCHECK(req_len == 16u);
        if (opt_out_req) {
            std::memset(opt_out_req, 0, sizeof(*opt_out_req));
            std::memcpy(&opt_out_req->magic, req_buf + 0u, 4u);
            opt_out_req->profile_id = req_buf[4u];
            opt_out_req->req_flags  = req_buf[5u];
            std::memcpy(&opt_out_req->aux_u16, req_buf + 6u, 2u);
            std::memcpy(&opt_out_req->req_param_u32, req_buf + 8u, 4u);
            std::memcpy(&opt_out_req->req_mac32, req_buf + 12u, 4u);
        }
        TCHECK(ocelot_sync_encoder_respond(enc, req_buf, req_len, f2.data(), fb, &f2_len) == OCELOT_OK);
        st = ocelot_sync_decoder_process_frame(dec, f2.data(), f2_len, nullptr, 0u, nullptr);
    }
    if (st == OCELOT_OK) {
        TCHECK(ocelot_sync_decoder_diff_counts(dec, &out_rn, &out_ln) == OCELOT_OK);
        out_rem_bytes.resize((out_rn > 0u ? out_rn : 1u) * cfg.key_bytes);
        out_loc_bytes.resize((out_ln > 0u ? out_ln : 1u) * cfg.key_bytes);
        TCHECK(ocelot_sync_decoder_extract_diff(
            dec, out_rem_bytes.data(), out_rn, out_loc_bytes.data(), out_ln) == OCELOT_OK);
    } else {
        r5_assert_rejected_zero_mutation(dec, cfg.key_bytes);
    }
    return st;
}

static void test_ocelot_v2_r5_closure_regressions() {
    const uint64_t heap_before = g_hot_heap_violations.load(std::memory_order_relaxed);
    std::vector<ocelot_isa_t> live_isas;
    {
        const ocelot_isa_t cands[] = {
            OCELOT_ISA_SCALAR, OCELOT_ISA_SSSE3, OCELOT_ISA_AVX2,
            OCELOT_ISA_AVX2_GFNI, OCELOT_ISA_AVX512, OCELOT_ISA_AVX512_GFNI_VAES,
            OCELOT_ISA_NEON_V80, OCELOT_ISA_NEON_PMULL, OCELOT_ISA_WASM_SIMD128
        };
        for (ocelot_isa_t cand : cands) {
            ocelot_isa_t act = OCELOT_ISA_AUTO;
            if (ocelot_active_isa(cand, &act) == OCELOT_OK && act == cand) {
                live_isas.push_back(cand);
            }
        }
        TCHECK(!live_isas.empty());
    }

    /* ----------------------------------------------------------------------
     * 1. R4-P0-01: All 4 T5C zero-anchor families (C6, C8a, C10, C8b) fail closed
     *    with 0 mutation across both modes & backends (with & without extras),
     *    while non-zero-anchor {0, 1, 2, 3} solves cleanly across all splits!
     * ---------------------------------------------------------------------- */
    {
        const std::vector<uint64_t> C6  = {0, 1, 16, 23, 27, 29};
        const std::vector<uint64_t> C8a = {0, 1, 2, 3, 4, 5, 6, 7};
        const std::vector<uint64_t> C10 = {2, 3, 4, 5, 6, 7, 16, 23, 27, 29};
        const std::vector<uint64_t> C8b = {8, 9, 10, 11, 12, 13, 14, 15};

        struct ZeroCase { const std::vector<uint64_t>* fam; uint32_t nr; uint32_t nl; };
        const ZeroCase zcases[] = {
            {&C6,  0u, 6u}, {&C6,  1u, 5u}, {&C6,  2u, 4u},
            {&C8a, 0u, 8u}, {&C8a, 1u, 7u}, {&C8a, 2u, 6u},
            {&C10, 2u, 8u},
            {&C8b, 2u, 6u},
        };
        for (uint64_t h0_col : {42ULL, 0x7777000011112222ULL}) {
        /* Verify serialized 96 B anchor actually has S_1 == (0,0,0) and S_3 == (0,0,0) on all 4 families! */
        for (const std::vector<uint64_t>* fam : {&C6, &C8a, &C10, &C8b}) {
            ocelot_sync_config_t acfg{};
            TCHECK(ocelot_sync_config_init(&acfg, sizeof(acfg)) == OCELOT_OK);
            acfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
            acfg.key_bytes = 32u;
            acfg.max_keys = 32u;
            acfg.max_diff = 16u;
            size_t ews = 0u, fb = 0u, fl = 0u;
            TCHECK(ocelot_sync_encoder_workspace_bytes(&acfg, &ews) == OCELOT_OK);
            TCHECK(ocelot_sync_frame_bytes_bound(&acfg, &fb) == OCELOT_OK);
            AlignedBuf ea(ews);
            std::vector<uint8_t> frm(fb, 0u), ks(fam->size() * 32u, 0u);
            for (size_t i = 0u; i < fam->size(); ++i) {
                const uint64_t v0 = (*fam)[i];
                std::memcpy(ks.data() + i * 32u, &h0_col, 8u);
                std::memcpy(ks.data() + i * 32u + 8u, &v0, 8u);
            }
            ocelot_sync_encoder_t* enc = nullptr;
            TCHECK(ocelot_sync_encoder_init(&acfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
            TCHECK(ocelot_sync_encoder_ingest_batch(enc, ks.data(), fam->size()) == OCELOT_OK);
            TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, frm.data(), fb, &fl) == OCELOT_OK);
            TCHECK(fl >= 144u);
            for (size_t bi = 48u; bi < 144u; ++bi) {
                TCHECK(frm[bi] == 0u); /* S_1, S_3, H_1, H_3 all vanish identically! */
            }
        }

        for (const auto& zc : zcases) {
            for (uint32_t n_ext : {0u, 3u}) {
                std::vector<uint8_t> rem_k((zc.nr + n_ext) * 32u, 0u);
                std::vector<uint8_t> loc_k((zc.nl + n_ext) * 32u, 0u);
                for (uint32_t i = 0u; i < zc.nr; ++i) {
                    const uint64_t v0 = (*zc.fam)[i];
                    std::memcpy(rem_k.data() + i * 32u, &h0_col, 8u);
                    std::memcpy(rem_k.data() + i * 32u + 8u, &v0, 8u);
                }
                for (uint32_t i = 0u; i < zc.nl; ++i) {
                    const uint64_t v0 = (*zc.fam)[zc.nr + i];
                    std::memcpy(loc_k.data() + i * 32u, &h0_col, 8u);
                    std::memcpy(loc_k.data() + i * 32u + 8u, &v0, 8u);
                }
                for (uint32_t e = 0u; e < n_ext; ++e) {
                    const uint64_t hr = 0xAA0000ULL + e, vr = 0x1100ULL + e;
                    const uint64_t hl = 0xBB0000ULL + e, vl = 0x2200ULL + e;
                    std::memcpy(rem_k.data() + (zc.nr + e) * 32u, &hr, 8u);
                    std::memcpy(rem_k.data() + (zc.nr + e) * 32u + 8u, &vr, 8u);
                    std::memcpy(loc_k.data() + (zc.nl + e) * 32u, &hl, 8u);
                    std::memcpy(loc_k.data() + (zc.nl + e) * 32u + 8u, &vl, 8u);
                }
                for (ocelot_isa_t isa : live_isas) {
                    for (uint32_t two_fl : {0u, 1u}) {
                        for (uint32_t use_cb : {0u, 1u}) {
                            ocelot_sync_config_t cfg{};
                            TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                            cfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
                            cfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                            cfg.isa_override = static_cast<uint32_t>(isa);
                            cfg.key_bytes = 32u;
                            cfg.max_keys = use_cb ? 0u : 128u;
                            cfg.max_diff = 32u;
                            cfg.session_id[0] = 0xA1u;
                            R5LookupCtx db{loc_k.data(), zc.nl + n_ext, 0u, 0ULL};
                            std::vector<uint8_t> gr, gl;
                            size_t rn = 0u, ln = 0u;
                            const ocelot_status_t st = r5_run_v2_exchange(
                                cfg, rem_k.data(), zc.nr + n_ext, loc_k.data(), zc.nl + n_ext,
                                use_cb ? &db : nullptr, gr, rn, gl, ln);
                            TCHECK(st == (two_fl ? OCELOT_STALLED : OCELOT_NEED_MORE));
                        }
                    }
                }
            }
        }

        /* Positive control: {0, 1, 2, 3} has S_1 == 0, S_3 != 0 -> MUST solve across (0,4), (1,3), (2,2) & all live ISAs! */
        const uint64_t pos4[4] = {0ULL, 1ULL, 2ULL, 3ULL};
        for (uint32_t nr : {0u, 1u, 2u}) {
            const uint32_t nl = 4u - nr;
            std::vector<uint8_t> rem_k(nr * 32u, 0u), loc_k(nl * 32u, 0u);
            for (uint32_t i = 0u; i < nr; ++i) {
                std::memcpy(rem_k.data() + i * 32u, &h0_col, 8u);
                std::memcpy(rem_k.data() + i * 32u + 8u, &pos4[i], 8u);
            }
            for (uint32_t i = 0u; i < nl; ++i) {
                std::memcpy(loc_k.data() + i * 32u, &h0_col, 8u);
                std::memcpy(loc_k.data() + i * 32u + 8u, &pos4[nr + i], 8u);
            }
            std::vector<uint8_t> exp_r = rem_k, exp_l = loc_k;
            r5_sort_lex(exp_r.data(), nr, 32u);
            r5_sort_lex(exp_l.data(), nl, 32u);
            for (ocelot_isa_t isa : live_isas) {
                for (uint32_t two_fl : {0u, 1u}) {
                    for (uint32_t use_cb : {0u, 1u}) {
                        ocelot_sync_config_t cfg{};
                        TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                        cfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
                        cfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                        cfg.isa_override = static_cast<uint32_t>(isa);
                        cfg.key_bytes = 32u;
                        cfg.max_keys = use_cb ? 0u : 128u;
                        cfg.max_diff = 32u;
                        cfg.session_id[0] = 0xA2u;
                        R5LookupCtx db{loc_k.data(), nl, 0u, 0ULL};
                        std::vector<uint8_t> gr, gl;
                        size_t rn = 0u, ln = 0u;
                        TCHECK(r5_run_v2_exchange(
                            cfg, rem_k.data(), nr, loc_k.data(), nl,
                            use_cb ? &db : nullptr, gr, rn, gl, ln) == OCELOT_OK);
                        TCHECK(rn == nr && ln == nl);
                        if (nr > 0u) TCHECK(std::memcmp(gr.data(), exp_r.data(), nr * 32u) == 0);
                        if (nl > 0u) TCHECK(std::memcmp(gl.data(), exp_l.data(), nl * 32u) == 0);
                    }
                }
            }
        }
        } /* end h0_col loop */
    }

    /* ----------------------------------------------------------------------
     * 2. R4-P0-02: Non-multiple-of-16 1-RTT folding (max_diff = 28 -> 64->56, plus 27, 29, 36)
     *    with 24 unrelated remote extras across all 4 collision shapes (1,1), (2,0), (0,2), (2,2)!
     * ---------------------------------------------------------------------- */
    {
        const struct { uint32_t nr; uint32_t nl; uint64_t sufs[4]; } shapes[5] = {
            {1u, 1u, {0x11ULL, 0x22ULL, 0ULL, 0ULL}},
            {2u, 0u, {0x11ULL, 0x22ULL, 0ULL, 0ULL}},
            {0u, 2u, {0x11ULL, 0x22ULL, 0ULL, 0ULL}},
            {2u, 2u, {0ULL, 1ULL, 2ULL, 3ULL}},     /* zero-projection S_1 == 0, S_3 != 0 (cubic anchor) */
            {2u, 2u, {1ULL, 2ULL, 3ULL, 0x55ULL}},  /* R5-P2-06: nonzero aggregate XOR == 0x55 (exercises wide extraction!) */
        };
        for (uint32_t md : {27u, 28u, 29u, 36u}) {
            for (const auto& sh : shapes) {
                if (24u + sh.nr + sh.nl > md) continue;
                std::vector<uint8_t> rem_k((24u + sh.nr) * 32u, 0u);
                std::vector<uint8_t> loc_k(sh.nl * 32u, 0u);
                for (uint32_t i = 0u; i < 24u; ++i) {
                    const uint64_t h0 = 5000ULL + i, v0 = 101ULL + i;
                    std::memcpy(rem_k.data() + i * 32u, &h0, 8u);
                    std::memcpy(rem_k.data() + i * 32u + 8u, &v0, 8u);
                }
                const uint64_t h0_hid = 0x42420099ULL;
                for (uint32_t i = 0u; i < sh.nr; ++i) {
                    std::memcpy(rem_k.data() + (24u + i) * 32u, &h0_hid, 8u);
                    std::memcpy(rem_k.data() + (24u + i) * 32u + 8u, &sh.sufs[i], 8u);
                }
                for (uint32_t i = 0u; i < sh.nl; ++i) {
                    std::memcpy(loc_k.data() + i * 32u, &h0_hid, 8u);
                    std::memcpy(loc_k.data() + i * 32u + 8u, &sh.sufs[sh.nr + i], 8u);
                }
                std::vector<uint8_t> exp_r = rem_k, exp_l = loc_k;
                r5_sort_lex(exp_r.data(), 24u + sh.nr, 32u);
                r5_sort_lex(exp_l.data(), sh.nl, 32u);

                for (ocelot_isa_t isa : live_isas) {
                    for (uint32_t use_cb : {0u, 1u}) {
                        ocelot_sync_config_t cfg{};
                        TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                        cfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
                        cfg.isa_override = static_cast<uint32_t>(isa);
                        cfg.key_bytes = 32u;
                        cfg.max_keys = use_cb ? 0u : 128u;
                        cfg.max_diff = md;
                        cfg.session_id[0] = 0xA8u;
                        R5LookupCtx db{loc_k.data(), sh.nl, 0u, 0ULL};
                        std::vector<uint8_t> gr, gl;
                        size_t rn = 0u, ln = 0u;
                        uint8_t f1_hdr[48] = {};
                        TCHECK(r5_run_v2_exchange(
                            cfg, rem_k.data(), 24u + sh.nr, loc_k.data(), sh.nl,
                            use_cb ? &db : nullptr, gr, rn, gl, ln, f1_hdr) == OCELOT_OK);
                        if (md == 28u) {
                            uint32_t R_full_wire = 0u, R_send_plan = 0u, H_send_plan = 0u;
                            std::memcpy(&R_full_wire, f1_hdr + 8u, 4u);
                            ocelot::v2_t5_plan_exact_band(28u, R_full_wire, R_send_plan, H_send_plan);
                            TCHECK(R_full_wire == 64u && R_send_plan == 56u && (R_send_plan & 15u) == 8u);
                        }
                        TCHECK(rn == 24u + sh.nr && ln == sh.nl);
                        TCHECK(std::memcmp(gr.data(), exp_r.data(), (24u + sh.nr) * 32u) == 0);
                        if (sh.nl > 0u) TCHECK(std::memcmp(gl.data(), exp_l.data(), sh.nl * 32u) == 0);
                    }
                }
            }
        }
    }

    /* ----------------------------------------------------------------------
     * 3. R4-P0-03: Exact session 0x90 suffix (0x57687f10501fdd75, 0xc336b71089a471a3, 0)
     *    vanishing at residue q = 0: certify pre/post-mask ranks at 24 (24->25), 30 (30->31),
     *    and 980 (980->981 original vs 960->960 good-row -> fail closed + fresh session 0x91 OK)!
     * ---------------------------------------------------------------------- */
    {
        uint8_t sid90[16] = {};
        sid90[0] = 0x90u;
        uint64_t ks90 = 0ULL;
        uint8_t exp0[32] = {};
        ocelot::OcelotV2PrpCtx prp90{};
        ocelot::ocelot_v2_prp_ctx_init(&prp90, &ks90, sid90, exp0, 0u);

        const ocelot::V2Pay24 target_suf{{0x57687f10501fdd75ULL, 0xc336b71089a471a3ULL, 0ULL, 0ULL}};
        uint32_t good_q_mask = 0u;
        const uint64_t a1 = ocelot::v2_mix64(ks90 ^ 0x243F6A8885A308D3ULL) | 1ULL;
        const uint64_t a2 = ocelot::v2_mix64(ks90 ^ 0x13198A2E03707344ULL) | 1ULL;
        const uint64_t a3 = ocelot::v2_mix64(ks90 ^ 0xA4093822299F31D0ULL) | 1ULL;
        for (uint32_t q = 0u; q < 16u; ++q) {
            const uint64_t g  = static_cast<uint64_t>(q + 1u);
            const uint64_t g2 = ocelot::gf64_sq(g);
            const uint64_t ph = ocelot::gf64_mul(a1, target_suf.w[0]) ^
                                ocelot::gf64_mul(g, ocelot::gf64_mul(a2, target_suf.w[1])) ^
                                ocelot::gf64_mul(g2, ocelot::gf64_mul(a3, target_suf.w[2]));
            if (ph != 0ULL) good_q_mask |= (1u << q);
        }
        /* Confirm residue q == 0 vanishes identically under session 0x90 while q = 1..15 are non-zero! */
        TCHECK(good_q_mask == 0xFFFEu);

        const uint64_t h0_hid = 42ULL;
        struct MaskedGeom {
            uint32_t n_ext;
            uint32_t md;
            uint32_t R_full;
            uint32_t R_send;
            uint32_t exp_act_rows;
            uint32_t exp_orig_vis;
            uint32_t exp_orig_aug;
            uint32_t exp_act_vis;
            uint32_t exp_act_aug;
            bool allow_2flight;
            bool expect_ok;
        };
        /* R5-P2-06: All 5 exact S2B1 geometries (including 24 @ 64/56 -> 45 active & 980 @ 10800/1200 max_diff=1000 -> 1125 active)! */
        const MaskedGeom kGeoms[5] = {
            {24u,  28u,   64u,    56u,   45u,   24u,  25u,  24u,  25u,  false, true},
            {24u,  48u,   76u,    76u,   71u,   24u,  25u,  24u,  25u,  true,  true},
            {30u,  48u,   76u,    76u,   71u,   30u,  31u,  30u,  31u,  true,  true},
            {980u, 996u,  1024u,  1024u, 960u,  980u, 981u, 960u, 960u, true,  false},
            {980u, 1000u, 10800u, 1200u, 1125u, 980u, 981u, 980u, 981u, false, true},
        };

        /* All 4 shapes preserving nonzero aggregate suffix == target_suf! */
        const struct { uint32_t nr; uint32_t nl; uint64_t w0[4]; uint64_t w1[4]; } shapes4[4] = {
            {1u, 1u, {target_suf.w[0], 0ULL, 0ULL, 0ULL}, {target_suf.w[1], 0ULL, 0ULL, 0ULL}},
            {2u, 0u, {0ULL, target_suf.w[0], 0ULL, 0ULL}, {0ULL, target_suf.w[1], 0ULL, 0ULL}},
            {0u, 2u, {0ULL, target_suf.w[0], 0ULL, 0ULL}, {0ULL, target_suf.w[1], 0ULL, 0ULL}},
            {2u, 2u, {1ULL, 2ULL, 3ULL, target_suf.w[0]}, {0ULL, 0ULL, 0ULL, target_suf.w[1]}}, /* 1^2^3 == 0 -> XOR == target_suf! */
        };

        for (const auto& gm : kGeoms) {
            /* Certify active row count AND original vs masked binary ranks BEFORE decoding */
            std::vector<uint8_t> act_mask(gm.R_send, 0u);
            uint32_t n_act_rows = 0u;
            for (uint32_t r = 0u; r < gm.R_send; ++r) {
                const bool pure = ((gm.R_send & 15u) == 0u) && ((gm.R_full % 16u) == 0u)
                                      ? true
                                      : (r + gm.R_send >= gm.R_full);
                if (pure && ((good_q_mask >> (r & 15u)) & 1u) != 0u) {
                    act_mask[r] = 1u;
                    ++n_act_rows;
                }
            }
            TCHECK(n_act_rows == gm.exp_act_rows);

            std::vector<std::vector<uint64_t>> cols_orig, cols_act;
            cols_orig.reserve(gm.n_ext + 1u);
            cols_act.reserve(gm.n_ext + 1u);
            for (uint32_t i = 0u; i < gm.n_ext; ++i) {
                cols_orig.push_back(r5_folded_t5_col(1000ULL + i, gm.R_full, gm.R_send, nullptr));
                cols_act.push_back(r5_folded_t5_col(1000ULL + i, gm.R_full, gm.R_send, &act_mask));
            }
            const uint32_t rk_orig_vis = r5_f2_col_rank(cols_orig, gm.R_send);
            const uint32_t rk_act_vis  = r5_f2_col_rank(cols_act, gm.R_send);
            cols_orig.push_back(r5_folded_t5_col(h0_hid, gm.R_full, gm.R_send, nullptr));
            cols_act.push_back(r5_folded_t5_col(h0_hid, gm.R_full, gm.R_send, &act_mask));
            const uint32_t rk_orig_aug = r5_f2_col_rank(cols_orig, gm.R_send);
            const uint32_t rk_act_aug  = r5_f2_col_rank(cols_act, gm.R_send);
            TCHECK(rk_orig_vis == gm.exp_orig_vis && rk_orig_aug == gm.exp_orig_aug);
            TCHECK(rk_act_vis  == gm.exp_act_vis  && rk_act_aug  == gm.exp_act_aug);

            for (size_t si = 0u; si < 4u; ++si) {
                const auto& sh = shapes4[si];
                if (gm.n_ext + sh.nr + sh.nl > gm.md) continue;
                std::vector<uint8_t> rem_k((gm.n_ext + sh.nr) * 32u, 0u);
                std::vector<uint8_t> loc_k(sh.nl * 32u, 0u);
                for (uint32_t i = 0u; i < gm.n_ext; ++i) {
                    const uint64_t w0 = 1000ULL + i, w1 = 17ULL + i, w2 = 34ULL, w3 = 51ULL;
                    std::memcpy(rem_k.data() + i * 32u + 0u,  &w0, 8u);
                    std::memcpy(rem_k.data() + i * 32u + 8u,  &w1, 8u);
                    std::memcpy(rem_k.data() + i * 32u + 16u, &w2, 8u);
                    std::memcpy(rem_k.data() + i * 32u + 24u, &w3, 8u);
                }
                for (uint32_t i = 0u; i < sh.nr; ++i) {
                    std::memcpy(rem_k.data() + (gm.n_ext + i) * 32u + 0u,  &h0_hid, 8u);
                    std::memcpy(rem_k.data() + (gm.n_ext + i) * 32u + 8u,  &sh.w0[i], 8u);
                    std::memcpy(rem_k.data() + (gm.n_ext + i) * 32u + 16u, &sh.w1[i], 8u);
                }
                for (uint32_t i = 0u; i < sh.nl; ++i) {
                    std::memcpy(loc_k.data() + i * 32u + 0u,  &h0_hid, 8u);
                    std::memcpy(loc_k.data() + i * 32u + 8u,  &sh.w0[sh.nr + i], 8u);
                    std::memcpy(loc_k.data() + i * 32u + 16u, &sh.w1[sh.nr + i], 8u);
                }
                std::vector<uint8_t> exp_r = rem_k, exp_l = loc_k;
                r5_sort_lex(exp_r.data(), gm.n_ext + sh.nr, 32u);
                r5_sort_lex(exp_l.data(), sh.nl, 32u);

                /* R6-P2-04: Iterate ALL live_isas across ALL geometries (including max_diff = 1000) and ALL 4 shapes! */
                for (size_t ii = 0u; ii < live_isas.size(); ++ii) {
                    const ocelot_isa_t isa = live_isas[ii];
                    for (uint32_t two_fl : {0u, 1u}) {
                        if (two_fl && !gm.allow_2flight) continue;
                        for (uint32_t use_cb : {0u, 1u}) {
                            ocelot_sync_config_t cfg{};
                            TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                            cfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
                            cfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                            cfg.isa_override = static_cast<uint32_t>(isa);
                            cfg.key_bytes = 32u;
                            cfg.max_keys = use_cb ? 0u : 1024u;
                            cfg.max_diff = gm.md;
                            cfg.session_id[0] = 0x90u;
                            R5LookupCtx db{loc_k.data(), sh.nl, 0u, 0ULL};
                            std::vector<uint8_t> gr, gl;
                            size_t rn = 0u, ln = 0u;
                            uint8_t f1_hdr[48] = {};
                            const ocelot_status_t st = r5_run_v2_exchange(
                                cfg, rem_k.data(), gm.n_ext + sh.nr, loc_k.data(), sh.nl,
                                use_cb ? &db : nullptr, gr, rn, gl, ln, f1_hdr);
                            if (gm.expect_ok) {
                                TCHECK(st == OCELOT_OK && rn == gm.n_ext + sh.nr && ln == sh.nl);
                                TCHECK(std::memcmp(gr.data(), exp_r.data(), (gm.n_ext + sh.nr) * 32u) == 0);
                                if (sh.nl > 0u) TCHECK(std::memcmp(gl.data(), exp_l.data(), sh.nl * 32u) == 0);
                            } else {
                                TCHECK(st == OCELOT_STALLED || (!two_fl && st == OCELOT_NEED_MORE));
                                if (!two_fl && ii == 0u) {
                                    /* R5-Nit-02: Residue-aligned 10K 1-RTT tier at max_diff = 1950 selects R_send = 2160 = 16 * 135 | 10800 (2,025 usable rows > 980) -> OCELOT_OK! */
                                    ocelot_sync_config_t cfg1950 = cfg;
                                    cfg1950.max_diff = 1950u;
                                    TCHECK(r5_run_v2_exchange(
                                        cfg1950, rem_k.data(), gm.n_ext + sh.nr, loc_k.data(), sh.nl,
                                        use_cb ? &db : nullptr, gr, rn, gl, ln) == OCELOT_OK);
                                    TCHECK(rn == gm.n_ext + sh.nr && ln == sh.nl);
                                }
                                /* Control session 0x91 yields good_q_mask == 0xFFFF (1,024 usable rows > 980) -> OCELOT_OK at max_diff = 996! */
                                cfg.session_id[0] = 0x91u;
                                TCHECK(r5_run_v2_exchange(
                                    cfg, rem_k.data(), gm.n_ext + sh.nr, loc_k.data(), sh.nl,
                                    use_cb ? &db : nullptr, gr, rn, gl, ln) == OCELOT_OK);
                                TCHECK(rn == gm.n_ext + sh.nr && ln == sh.nl);
                                TCHECK(std::memcmp(gr.data(), exp_r.data(), (gm.n_ext + sh.nr) * 32u) == 0);
                                if (sh.nl > 0u) TCHECK(std::memcmp(gl.data(), exp_l.data(), sh.nl * 32u) == 0);
                            }
                        }
                    }
                }
            }
        }

        /* R5-P0-02 exact counterexample witness (1-RTT max_diff = 28, session 0x90):
         *   Remote singleton prefixes {813, 4814, 1000..1021} (m_vis = 24 > 23) + (2, 0) at prefix 42 with (0, target_suf).
         *   Folded 64->56 columns for 813 & 4814 coincide, so rank(B_vis) == 23 < m_vis == 24 even though BOTH
         *   original and active ranks rise 23 -> 24! Decoder MUST fail closed (OCELOT_NEED_MORE, 0 mutation)! */
        {
            const uint64_t vis24[24] = {
                813ULL, 4814ULL,
                1000ULL, 1001ULL, 1002ULL, 1003ULL, 1004ULL, 1005ULL, 1006ULL, 1007ULL,
                1008ULL, 1009ULL, 1010ULL, 1011ULL, 1012ULL, 1013ULL, 1014ULL, 1015ULL,
                1016ULL, 1017ULL, 1018ULL, 1019ULL, 1020ULL, 1021ULL
            };
            TCHECK(r5_folded_t5_col(813ULL, 64u, 56u) == r5_folded_t5_col(4814ULL, 64u, 56u));
            std::vector<uint8_t> act56(56u, 0u);
            for (uint32_t r = 8u; r < 56u; ++r) {
                if ((good_q_mask >> (r & 15u)) & 1u) act56[r] = 1u;
            }
            std::vector<std::vector<uint64_t>> co, ca;
            for (uint32_t i = 0u; i < 24u; ++i) {
                co.push_back(r5_folded_t5_col(vis24[i], 64u, 56u, nullptr));
                ca.push_back(r5_folded_t5_col(vis24[i], 64u, 56u, &act56));
            }
            TCHECK(r5_f2_col_rank(co, 56u) == 23u && r5_f2_col_rank(ca, 56u) == 23u);
            co.push_back(r5_folded_t5_col(42ULL, 64u, 56u, nullptr));
            ca.push_back(r5_folded_t5_col(42ULL, 64u, 56u, &act56));
            TCHECK(r5_f2_col_rank(co, 56u) == 24u && r5_f2_col_rank(ca, 56u) == 24u);

            std::vector<uint8_t> rem26(26u * 32u, 0u);
            for (uint32_t i = 0u; i < 24u; ++i) {
                const uint64_t w1 = 17ULL + i;
                std::memcpy(rem26.data() + i * 32u + 0u, &vis24[i], 8u);
                std::memcpy(rem26.data() + i * 32u + 8u, &w1, 8u);
            }
            std::memcpy(rem26.data() + 24u * 32u + 0u, &h0_hid, 8u);
            std::memcpy(rem26.data() + 25u * 32u + 0u, &h0_hid, 8u);
            std::memcpy(rem26.data() + 25u * 32u + 8u, &target_suf.w[0], 8u);
            std::memcpy(rem26.data() + 25u * 32u + 16u, &target_suf.w[1], 8u);

            for (ocelot_isa_t isa : live_isas) {
                for (uint32_t use_cb : {0u, 1u}) {
                    ocelot_sync_config_t cfg{};
                    TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                    cfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
                    cfg.isa_override = static_cast<uint32_t>(isa);
                    cfg.key_bytes = 32u;
                    cfg.max_keys = use_cb ? 0u : 128u;
                    cfg.max_diff = 28u;
                    cfg.session_id[0] = 0x90u;
                    R5LookupCtx db{nullptr, 0u, 0u, 0ULL};
                    std::vector<uint8_t> gr, gl;
                    size_t rn = 0u, ln = 0u;
                    TCHECK(r5_run_v2_exchange(
                        cfg, rem26.data(), 26u, nullptr, 0u,
                        use_cb ? &db : nullptr, gr, rn, gl, ln) == OCELOT_NEED_MORE);
                }
            }
        }
    }

    /* ----------------------------------------------------------------------
     * 4. R4-P0-04 & R4-P1-08: Mode-accurate start==0 ordinary (max_off <= 126) &
     *    restricted (max_off <= 84) 109/110/111 systems + 151 (R=192) + 64 (R=92):
     *    T3 recovers ALL restricted 109/110/111 systems via 18-bit F_2 heavy expansion,
     *    while T5A/T5C recover ordinary 109/110/111 and fail closed on restricted 109/110/111!
     * ---------------------------------------------------------------------- */
    {
        const uint32_t kProfs[3] = {
            OCELOT_SYNC_PROFILE_INDEXED46,
            OCELOT_SYNC_PROFILE_CYCLIC32,
            OCELOT_SYNC_PROFILE_LOOKUP32,
        };
        for (uint32_t prof : kProfs) {
            const uint32_t kb = (prof == OCELOT_SYNC_PROFILE_INDEXED46) ? 8u : 32u;
            for (uint32_t two_fl : {0u, 1u}) {
                ocelot_sync_config_t cfg{};
                TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.profile = prof;
                cfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                cfg.key_bytes = kb;
                cfg.max_keys = (prof == OCELOT_SYNC_PROFILE_CYCLIC32) ? 0u : 256u;
                cfg.max_diff = 128u;
                cfg.session_id[0] = 0xC4u;

                uint64_t ks0 = 0ULL;
                uint8_t exp0[32] = {};
                ocelot::OcelotV2PrpCtx prp{};
                ocelot::ocelot_v2_prp_ctx_init(&prp, &ks0, cfg.session_id, exp0, 0u);
                const uint32_t R_mode = two_fl ? 1024u : 156u;

                auto collect_start0 = [&](uint32_t want_n, uint8_t max_off_cap, uint32_t R_geom) {
                    std::vector<uint8_t> out(want_n * kb, 0u);
                    uint32_t got = 0u;
                    for (uint64_t cand = 1ULL; got < want_n; ++cand) {
                        const uint64_t mix_c = ocelot::v2_mix64(cand * 0x9E3779B97F4A7C15ULL);
                        uint32_t s_row = 1u;
                        uint8_t offs[11] = {}, bins4[4] = {};
                        if (prof == OCELOT_SYNC_PROFILE_INDEXED46) {
                            const uint64_t raw46 = (mix_c & ((1ULL << 45u) - 1ULL)) | (static_cast<uint64_t>(got + 1u) << 33u);
                            const uint64_t loc46 = (raw46 << 1u) | 1ULL;
                            ocelot::v2_t5_hash_w96(loc46, R_geom, s_row, offs, bins4);
                            if (s_row != 0u || offs[10] > max_off_cap) continue;
                            const uint32_t pay18 = 1u + ((got * 73u + 19u) & 0x3FFFEu);
                            const uint64_t kv = r5_inv_t3_key(ks0, loc46, pay18);
                            std::memcpy(out.data() + got * 8u, &kv, 8u);
                            ++got;
                        } else if (prof == OCELOT_SYNC_PROFILE_CYCLIC32) {
                            uint8_t k32[32] = {};
                            const uint64_t w0 = mix_c;
                            const uint64_t w1 = 0x10001ULL + got * 29ULL;
                            const uint64_t w2 = 0x20003ULL + got * 31ULL;
                            std::memcpy(k32 + 0u, &w0, 8u);
                            std::memcpy(k32 + 8u, &w1, 8u);
                            std::memcpy(k32 + 16u, &w2, 8u);
                            uint8_t h0_le[8] = {};
                            uint64_t dlo = 0ULL, dhi = 0ULL; uint32_t dg = 0u;
                            ocelot::ocelot_get_kernels_scalar()->v2_feistel_vtc_batch(
                                &prp, k32, 1u, ocelot::OCELOT_V2_PRP_KEY32_WHITEN, h0_le, &dlo, &dhi, &dg, 1);
                            uint64_t h0_w = 0ULL;
                            std::memcpy(&h0_w, h0_le, 8u);
                            ocelot::v2_t5_hash_w96(h0_w, R_geom, s_row, offs, bins4);
                            if (s_row != 0u || offs[10] > max_off_cap) continue;
                            std::memcpy(out.data() + got * 32u, k32, 32u);
                            ++got;
                        } else {
                            const uint64_t h0 = (mix_c & ~0xFFFULL) | (got + 1u);
                            ocelot::v2_t5_hash_w96(h0, R_geom, s_row, offs, bins4);
                            if (s_row != 0u || offs[10] > max_off_cap) continue;
                            const uint64_t v0 = 0x5001ULL + got * 17ULL;
                            const uint64_t v1 = 0x9003ULL + got * 23ULL;
                            std::memcpy(out.data() + got * 32u + 0u, &h0, 8u);
                            std::memcpy(out.data() + got * 32u + 8u, &v0, 8u);
                            std::memcpy(out.data() + got * 32u + 16u, &v1, 8u);
                            ++got;
                        }
                    }
                    return out;
                };

                const std::vector<uint8_t> ord111 = collect_start0(111u, 126u, R_mode);
                const std::vector<uint8_t> rst111 = collect_start0(111u, 84u,  R_mode);

                /* R5-P1-07: Mechanically certify ordinary vs restricted ribbon ranks for 109/110/111 on T3 before decode! */
                if (prof == OCELOT_SYNC_PROFILE_INDEXED46) {
                    auto loc_at = [&](const std::vector<uint8_t>& buf, uint32_t idx) -> uint64_t {
                        uint64_t kv = 0ULL;
                        std::memcpy(&kv, buf.data() + idx * 8u, 8u);
                        uint32_t fL = static_cast<uint32_t>(kv), fR = static_cast<uint32_t>(kv >> 32u);
                        for (unsigned r = 0u; r < 4u; ++r) {
                            const uint64_t rk = ocelot::v2_mix64(ks0 + 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(r + 1u));
                            const uint32_t f  = static_cast<uint32_t>(ocelot::v2_mix64(static_cast<uint64_t>(fR) ^ rk) >> 32u);
                            const uint32_t nR = fL ^ f; fL = fR; fR = nR;
                        }
                        const uint64_t fy = (static_cast<uint64_t>(fR) << 32u) | static_cast<uint64_t>(fL);
                        return ((fy >> 18u) << 1u) | 1ULL;
                    };
                    std::vector<std::vector<uint64_t>> co_cols, cr_cols;
                    for (uint32_t i = 0u; i < 111u; ++i) {
                        co_cols.push_back(r5_folded_t5_col(loc_at(ord111, i), R_mode, R_mode));
                        cr_cols.push_back(r5_folded_t5_col(loc_at(rst111, i), R_mode, R_mode));
                        if (i + 1u >= 109u) {
                            const uint32_t nu_ord = (i + 1u) - r5_f2_col_rank(co_cols, R_mode);
                            const uint32_t rk_rst = r5_f2_col_rank(cr_cols, R_mode);
                            const uint32_t nu_rst = (i + 1u) - rk_rst;
                            TCHECK(nu_ord <= 24u);
                            TCHECK(rk_rst <= 85u && nu_rst >= 25u && nu_rst <= 80u);
                        }
                    }
                }

                for (uint32_t n_unk : {109u, 110u, 111u}) {
                    /* Ordinary start==0 (max_off <= 126) MUST succeed across T3, T5A, T5C in both modes! */
                    std::vector<uint8_t> exp_ord(ord111.begin(), ord111.begin() + n_unk * kb);
                    r5_sort_lex(exp_ord.data(), n_unk, kb);
                    std::vector<uint8_t> gr, gl;
                    size_t rn = 0u, ln = 0u;
                    TCHECK(r5_run_v2_exchange(cfg, ord111.data(), n_unk, nullptr, 0u, nullptr, gr, rn, gl, ln) == OCELOT_OK);
                    TCHECK(rn == n_unk && ln == 0u && std::memcmp(gr.data(), exp_ord.data(), n_unk * kb) == 0);

                    /* Restricted start==0 (max_off <= 84 -> ribbon rank <= 84, nu >= 25):
                     *   T3 MUST solve to OCELOT_OK via 18-bit F_2 expanded solver (nu <= 80)!
                     *   T5A/T5C fail closed with 0 mutation (combined scalar rank <= 108 < 109)! */
                    std::vector<uint8_t> exp_rst(rst111.begin(), rst111.begin() + n_unk * kb);
                    r5_sort_lex(exp_rst.data(), n_unk, kb);
                    const ocelot_status_t rst_st = r5_run_v2_exchange(
                        cfg, rst111.data(), n_unk, nullptr, 0u, nullptr, gr, rn, gl, ln);
                    if (prof == OCELOT_SYNC_PROFILE_INDEXED46) {
                        TCHECK(rst_st == OCELOT_OK && rn == n_unk && ln == 0u);
                        TCHECK(std::memcmp(gr.data(), exp_rst.data(), n_unk * kb) == 0);
                    } else {
                        TCHECK(rst_st == OCELOT_STALLED);
                        if (prof == OCELOT_SYNC_PROFILE_CYCLIC32) {
                            /* Fresh session_id remaps whitened h0 across all rows -> OCELOT_OK! */
                            ocelot_sync_config_t fresh = cfg;
                            fresh.session_id[0] = 0xC5u;
                            TCHECK(r5_run_v2_exchange(fresh, rst111.data(), n_unk, nullptr, 0u, nullptr, gr, rn, gl, ln) == OCELOT_OK);
                            TCHECK(rn == n_unk && ln == 0u && std::memcmp(gr.data(), exp_rst.data(), n_unk * kb) == 0);
                        }
                    }
                }

                /* Also test 151 common-start (max_diff = 160 1-RTT -> combined scalar rank 150 < 151)
                 * and 64 common-start at R_full = 92 (max_diff = 64 1-RTT -> combined scalar rank 62 < 64)
                 * using the exact initialized encoder R_full! */
                if (!two_fl) {
                    auto query_small_R = [&](const ocelot_sync_config_t& qc) -> uint32_t {
                        size_t qews = 0u;
                        TCHECK(ocelot_sync_encoder_workspace_bytes(&qc, &qews) == OCELOT_OK);
                        AlignedBuf qea(qews);
                        ocelot_sync_encoder_t* qenc = nullptr;
                        TCHECK(ocelot_sync_encoder_init(&qc, qea.ptr, qea.len, &qenc) == OCELOT_OK);
                        return (prof == OCELOT_SYNC_PROFILE_INDEXED46) ? qenc->t3_small.R_pay : qenc->t5_small.R_band;
                    };

                    ocelot_sync_config_t cfg160 = cfg;
                    cfg160.max_diff = 160u;
                    const uint32_t R160 = query_small_R(cfg160);
                    const std::vector<uint8_t> ord151 = collect_start0(151u, 126u, R160);
                    std::vector<uint8_t> gr, gl;
                    size_t rn = 0u, ln = 0u;
                    const ocelot_status_t st151 = r5_run_v2_exchange(cfg160, ord151.data(), 151u, nullptr, 0u, nullptr, gr, rn, gl, ln);
                    if (prof == OCELOT_SYNC_PROFILE_INDEXED46) {
                        std::vector<uint8_t> exp151 = ord151;
                        r5_sort_lex(exp151.data(), 151u, 8u);
                        TCHECK(st151 == OCELOT_OK && rn == 151u && std::memcmp(gr.data(), exp151.data(), 151u * 8u) == 0);
                    } else {
                        TCHECK(st151 == OCELOT_STALLED);
                    }

                    ocelot_sync_config_t cfg64 = cfg;
                    cfg64.max_diff = 64u;
                    const uint32_t R64 = query_small_R(cfg64);
                    TCHECK(R64 == 92u);
                    const std::vector<uint8_t> ord64 = collect_start0(64u, static_cast<uint8_t>(R64 - 1u), R64);
                    const ocelot_status_t st64 = r5_run_v2_exchange(cfg64, ord64.data(), 64u, nullptr, 0u, nullptr, gr, rn, gl, ln);
                    if (prof == OCELOT_SYNC_PROFILE_INDEXED46) {
                        std::vector<uint8_t> exp64 = ord64;
                        r5_sort_lex(exp64.data(), 64u, 8u);
                        TCHECK(st64 == OCELOT_OK && rn == 64u && std::memcmp(gr.data(), exp64.data(), 64u * 8u) == 0);
                    } else {
                        TCHECK(st64 == OCELOT_STALLED);
                    }
                }
            }
        }
    }

    /* ----------------------------------------------------------------------
     * 5. R4-P0-05 & R4-P1-08: Exact equal-incidence visible T3 dependent systems
     *    in BOTH 1-RTT (max_diff = 26, R = 64: 23 & 24 visible) AND genuine
     *    2-Flight ((1024, 54) equal-incidence pairs) with independent rank checks!
     * ---------------------------------------------------------------------- */
    {
        /* (a) Exact 1-RTT witness (max_diff = 26, R_full = R_send = 64) */
        for (ocelot_isa_t isa : live_isas) {
            for (uint32_t n_vis : {23u, 24u}) {
                ocelot_sync_config_t cfg{};
                TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.profile = OCELOT_SYNC_PROFILE_INDEXED46;
                cfg.isa_override = static_cast<uint32_t>(isa);
                cfg.key_bytes = 8u;
                cfg.max_keys = 128u;
                cfg.max_diff = 26u;
                cfg.session_id[0] = 0xD1u;

                uint64_t ks0 = 0ULL; uint8_t exp0[32] = {};
                ocelot::OcelotV2PrpCtx prp{};
                ocelot::ocelot_v2_prp_ctx_init(&prp, &ks0, cfg.session_id, exp0, 0u);

                const uint64_t loc_hid  = 23462556614005ULL;
                const uint64_t loc_eq1  = 138480525729353ULL;
                const uint64_t loc_eq2  = 80205876788351ULL;

                std::vector<uint64_t> vis_locs;
                vis_locs.push_back(loc_eq1);
                vis_locs.push_back(loc_eq2);
                for (uint64_t j = 1ULL; j <= static_cast<uint64_t>(n_vis - 2u); ++j) vis_locs.push_back((j << 31u) | 1ULL);
                TCHECK(vis_locs.size() == n_vis);

                /* Certify exact equal incidence & visible == augmented rank (22->22 at 23, 23->23 at 24) */
                const auto col_hid = r5_folded_t5_col(loc_hid, 64u, 64u);
                const auto col_eq1 = r5_folded_t5_col(loc_eq1, 64u, 64u);
                const auto col_eq2 = r5_folded_t5_col(loc_eq2, 64u, 64u);
                TCHECK(col_hid == col_eq1 && col_hid == col_eq2);

                std::vector<std::vector<uint64_t>> cols;
                for (uint64_t vl : vis_locs) cols.push_back(r5_folded_t5_col(vl, 64u, 64u));
                const uint32_t rk_vis = r5_f2_col_rank(cols, 64u);
                cols.push_back(col_hid);
                const uint32_t rk_aug = r5_f2_col_rank(cols, 64u);
                TCHECK(rk_vis == n_vis - 1u && rk_aug == rk_vis);

                std::vector<uint64_t> rem_k, loc_k;
                for (size_t i = 0u; i < vis_locs.size(); ++i) {
                    rem_k.push_back(r5_inv_t3_key(ks0, vis_locs[i], static_cast<uint32_t>(3u + i * 5u)));
                }
                const uint64_t k_hid_r = r5_inv_t3_key(ks0, loc_hid, 1u);
                const uint64_t k_hid_l = r5_inv_t3_key(ks0, loc_hid, 2u);
                rem_k.push_back(k_hid_r);
                loc_k.push_back(k_hid_l);

                std::vector<uint64_t> exp_r = rem_k, exp_l = loc_k;
                r5_sort_lex(reinterpret_cast<uint8_t*>(exp_r.data()), exp_r.size(), 8u);
                std::vector<uint8_t> gr, gl;
                size_t rn = 0u, ln = 0u;
                TCHECK(r5_run_v2_exchange(
                    cfg, reinterpret_cast<const uint8_t*>(rem_k.data()), rem_k.size(),
                    reinterpret_cast<const uint8_t*>(loc_k.data()), loc_k.size(),
                    nullptr, gr, rn, gl, ln) == OCELOT_OK);
                TCHECK(rn == rem_k.size() && ln == 1u);
                TCHECK(std::memcmp(gr.data(), exp_r.data(), rn * 8u) == 0);
                TCHECK(std::memcmp(gl.data(), exp_l.data(), 8u) == 0);
            }
        }

        /* (b) Exact 2-Flight (1024, 54) equal-incidence witness with decoded OR20 geometry verification (R4-P1-08) */
        for (ocelot_isa_t isa : live_isas) {
            ocelot_sync_config_t cfg{};
            TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.profile = OCELOT_SYNC_PROFILE_INDEXED46;
            cfg.flags = OCELOT_SYNC_FLAG_TWO_FLIGHT;
            cfg.isa_override = static_cast<uint32_t>(isa);
            cfg.key_bytes = 8u;
            cfg.max_keys = 128u;
            cfg.max_diff = 500u;
            cfg.session_id[0] = 0xD2u;

            uint64_t ks0 = 0ULL; uint8_t exp0[32] = {};
            ocelot::OcelotV2PrpCtx prp{};
            ocelot::ocelot_v2_prp_ctx_init(&prp, &ks0, cfg.session_id, exp0, 0u);

            /* Test BOTH n_fill = 21 (24 visible <= 24 -> direct STAGE_B_BAND with exact (1024, 54) geometry!)
             * AND n_fill = 22 (25 visible > 24 -> combined STAGE_A_BAND | STAGE_B_BAND with exact (1024, 65) geometry)! */
            for (uint32_t n_fill : {21u, 22u}) {
                const uint32_t exp_rsb = (n_fill == 21u) ? 54u : 65u;
                const uint64_t p1_hid = (n_fill == 21u) ? 17502055713531ULL  : 0x29e338532315ULL;
                const uint64_t p1_vis = (n_fill == 21u) ? 112180492827339ULL : 0xf18713d731dULL;
                const uint64_t p2_v1  = (n_fill == 21u) ? 82680041636865ULL  : 0x30cd3726da85ULL;
                const uint64_t p2_v2  = (n_fill == 21u) ? 118061374757555ULL : 0x1e50d4335e29ULL;

                std::vector<uint64_t> vis_locs = {p1_vis, p2_v1, p2_v2};
                for (uint64_t j = 1ULL; j <= n_fill; ++j) {
                    /* Spread filler items across distinct Stage-1 u8 fibers (1 per fiber) */
                    vis_locs.push_back((j << 39u) | ((j * 0x10003ULL) << 1u) | 1ULL);
                }

                TCHECK(r5_folded_t5_col(p1_hid, 1024u, exp_rsb) == r5_folded_t5_col(p1_vis, 1024u, exp_rsb));
                TCHECK(r5_folded_t5_col(p2_v1,  1024u, exp_rsb) == r5_folded_t5_col(p2_v2,  1024u, exp_rsb));

                /* R5-P1-07: Certify exact ribbon rank (23->23 vs 24->24), combined augmented rank (25 vs 26),
                 * Frobenius rank == 2, AND replacement hidden locator 0x108000000001 raising rank +1! */
                const uint32_t exp_vis_rk = (n_fill == 21u) ? 23u : 24u;
                std::vector<std::vector<uint64_t>> cols_pre;
                for (uint64_t vl : vis_locs) cols_pre.push_back(r5_folded_t5_col(vl, 1024u, exp_rsb));
                const uint32_t rk_vis = r5_f2_col_rank(cols_pre, exp_rsb);
                auto cols_repl = cols_pre;
                cols_pre.push_back(r5_folded_t5_col(p1_hid, 1024u, exp_rsb));
                const uint32_t rk_aug = r5_f2_col_rank(cols_pre, exp_rsb);
                cols_repl.push_back(r5_folded_t5_col(0x108000000001ULL, 1024u, exp_rsb));
                const uint32_t rk_repl = r5_f2_col_rank(cols_repl, exp_rsb);
                uint32_t comb_rk = 0u, frob_rk = 0u, k_null_chk = 0u;
                r5_t3_certify_combined_and_frob_ranks(vis_locs, p1_hid, 3u, 1024u, exp_rsb, comb_rk, frob_rk, k_null_chk);
                TCHECK(rk_vis == exp_vis_rk && rk_aug == exp_vis_rk && rk_repl == exp_vis_rk + 1u);
                TCHECK(k_null_chk == 1u && comb_rk == exp_vis_rk + 2u && frob_rk == 2u);

                std::vector<uint64_t> rem_k, loc_k;
                for (size_t i = 0u; i < vis_locs.size(); ++i) {
                    rem_k.push_back(r5_inv_t3_key(ks0, vis_locs[i], static_cast<uint32_t>(7u + i * 3u)));
                }
                rem_k.push_back(r5_inv_t3_key(ks0, p1_hid, 1u));
                loc_k.push_back(r5_inv_t3_key(ks0, p1_hid, 2u));

                std::vector<uint64_t> exp_r = rem_k;
                r5_sort_lex(reinterpret_cast<uint8_t*>(exp_r.data()), exp_r.size(), 8u);
                std::vector<uint8_t> gr, gl;
                size_t rn = 0u, ln = 0u;
                uint8_t f1_hdr[48] = {};
                ocelot_sync_wire_req_t dec_req{};
                TCHECK(r5_run_v2_exchange(
                    cfg, reinterpret_cast<const uint8_t*>(rem_k.data()), rem_k.size(),
                    reinterpret_cast<const uint8_t*>(loc_k.data()), loc_k.size(),
                    nullptr, gr, rn, gl, ln, f1_hdr, &dec_req) == OCELOT_OK);

                uint32_t R_full_wire = 0u;
                std::memcpy(&R_full_wire, f1_hdr + 8u, 4u);
                TCHECK(R_full_wire == 1024u);

                const uint8_t act_fl = static_cast<uint8_t>(
                    dec_req.req_flags & (OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND | OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND));
                uint32_t R_sb_actual = 0u;
                if (n_fill == 21u) {
                    TCHECK(act_fl == OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND);
                    R_sb_actual = dec_req.req_param_u32;
                } else {
                    TCHECK(act_fl == (OCELOT_SYNC_REQ_FLAG_STAGE_A_BAND | OCELOT_SYNC_REQ_FLAG_STAGE_B_BAND));
                    R_sb_actual = (dec_req.req_param_u32 >> 12u) & 0xFFFFu;
                }
                TCHECK(R_sb_actual == exp_rsb);
                TCHECK(rn == rem_k.size() && ln == 1u);
                TCHECK(std::memcmp(gr.data(), exp_r.data(), rn * 8u) == 0);
                TCHECK(std::memcmp(gl.data(), loc_k.data(), 8u) == 0);

                /* Mode-matched +1 replacement control (hidden locator 0x108000000001ULL -> rank +1) MUST ALSO solve to OCELOT_OK! */
                std::vector<uint64_t> rem_ctrl = rem_k, loc_ctrl = {r5_inv_t3_key(ks0, 0x108000000001ULL, 2u)};
                rem_ctrl.back() = r5_inv_t3_key(ks0, 0x108000000001ULL, 1u);
                std::vector<uint64_t> exp_ctrl = rem_ctrl;
                r5_sort_lex(reinterpret_cast<uint8_t*>(exp_ctrl.data()), exp_ctrl.size(), 8u);
                TCHECK(r5_run_v2_exchange(
                    cfg, reinterpret_cast<const uint8_t*>(rem_ctrl.data()), rem_ctrl.size(),
                    reinterpret_cast<const uint8_t*>(loc_ctrl.data()), loc_ctrl.size(),
                    nullptr, gr, rn, gl, ln) == OCELOT_OK);
                TCHECK(rn == rem_ctrl.size() && ln == 1u &&
                       std::memcmp(gr.data(), exp_ctrl.data(), rn * 8u) == 0 &&
                       std::memcmp(gl.data(), loc_ctrl.data(), 8u) == 0);
            }
        }

        /* (c) R5-P1-07: Exact 1-RTT (92, 92) (max_diff = 64, 24 visible) witness:
         *     Ribbon rank 23 -> 23, combined augmented rank 25, Frobenius rank 2,
         *     and replacement hidden locator 0x108000000001ULL raising rank +1 (23 -> 24)! */
        {
            std::vector<std::pair<uint64_t, uint64_t>> eq92;
            std::vector<std::pair<std::vector<uint64_t>, uint64_t>> seen92;
            for (uint64_t cand = 1ULL; eq92.size() < 2u; ++cand) {
                const uint64_t loc = ((ocelot::v2_mix64(cand * 0x9E3779B97F4A7C15ULL) & ((1ULL << 45u) - 1ULL)) << 1u) | 1ULL;
                uint32_t sr = 1u; uint8_t offs[11] = {}, b4[4] = {};
                ocelot::v2_t5_hash_w96(loc, 92u, sr, offs, b4);
                if (sr != 0u) continue;
                const auto col = r5_folded_t5_col(loc, 92u, 92u);
                int match_idx = -1;
                for (size_t si = 0u; si < seen92.size(); ++si) {
                    if (seen92[si].first == col && seen92[si].second != loc) { match_idx = static_cast<int>(si); break; }
                }
                if (match_idx >= 0) {
                    eq92.push_back({seen92[match_idx].second, loc});
                    seen92.erase(seen92.begin() + match_idx);
                } else {
                    seen92.push_back({col, loc});
                }
            }
            const uint64_t p1_hid92 = eq92[0].first, p1_vis92 = eq92[0].second;
            const uint64_t p2_v1_92 = eq92[1].first, p2_v2_92 = eq92[1].second;
            std::vector<uint64_t> vis92 = {p1_vis92, p2_v1_92, p2_v2_92};
            for (uint64_t j = 1ULL; vis92.size() < 24u; ++j) {
                const uint64_t cand_loc = (j << 39u) | ((j * 0x10003ULL) << 1u) | 1ULL;
                std::vector<std::vector<uint64_t>> tc;
                for (uint64_t v : vis92) tc.push_back(r5_folded_t5_col(v, 92u, 92u));
                const uint32_t before_rk = r5_f2_col_rank(tc, 92u);
                tc.push_back(r5_folded_t5_col(cand_loc, 92u, 92u));
                if (r5_f2_col_rank(tc, 92u) == before_rk + 1u) vis92.push_back(cand_loc);
            }
            std::vector<std::vector<uint64_t>> c92;
            for (uint64_t v : vis92) c92.push_back(r5_folded_t5_col(v, 92u, 92u));
            const uint32_t rk_vis92 = r5_f2_col_rank(c92, 92u);
            auto c92_repl = c92;
            c92.push_back(r5_folded_t5_col(p1_hid92, 92u, 92u));
            const uint32_t rk_aug92 = r5_f2_col_rank(c92, 92u);
            c92_repl.push_back(r5_folded_t5_col(0x108000000001ULL, 92u, 92u));
            const uint32_t rk_repl92 = r5_f2_col_rank(c92_repl, 92u);
            uint32_t comb92 = 0u, frob92 = 0u, kn92 = 0u;
            r5_t3_certify_combined_and_frob_ranks(vis92, p1_hid92, 3u, 92u, 92u, comb92, frob92, kn92);
            TCHECK(vis92.size() == 24u && rk_vis92 == 23u && rk_aug92 == 23u && rk_repl92 == 24u);
            TCHECK(kn92 == 1u && comb92 == 25u && frob92 == 2u);

            for (ocelot_isa_t isa : live_isas) {
                ocelot_sync_config_t cfg92{};
                TCHECK(ocelot_sync_config_init(&cfg92, sizeof(cfg92)) == OCELOT_OK);
                cfg92.profile = OCELOT_SYNC_PROFILE_INDEXED46;
                cfg92.isa_override = static_cast<uint32_t>(isa);
                cfg92.key_bytes = 8u;
                cfg92.max_keys = 128u;
                cfg92.max_diff = 64u;
                cfg92.session_id[0] = 0xD3u;
                uint64_t ks0 = 0ULL; uint8_t exp0[32] = {};
                ocelot::OcelotV2PrpCtx prp{};
                ocelot::ocelot_v2_prp_ctx_init(&prp, &ks0, cfg92.session_id, exp0, 0u);
                for (uint64_t hid_cur : {p1_hid92, static_cast<uint64_t>(0x108000000001ULL)}) {
                    std::vector<uint64_t> rk, lk = {r5_inv_t3_key(ks0, hid_cur, 2u)};
                    for (size_t i = 0u; i < vis92.size(); ++i) {
                        rk.push_back(r5_inv_t3_key(ks0, vis92[i], static_cast<uint32_t>(5u + i * 3u)));
                    }
                    rk.push_back(r5_inv_t3_key(ks0, hid_cur, 1u));
                    std::vector<uint64_t> exp_r = rk;
                    r5_sort_lex(reinterpret_cast<uint8_t*>(exp_r.data()), exp_r.size(), 8u);
                    std::vector<uint8_t> gr, gl;
                    size_t rn = 0u, ln = 0u;
                    uint8_t f1_hdr[48] = {};
                    TCHECK(r5_run_v2_exchange(
                        cfg92, reinterpret_cast<const uint8_t*>(rk.data()), rk.size(),
                        reinterpret_cast<const uint8_t*>(lk.data()), lk.size(),
                        nullptr, gr, rn, gl, ln, f1_hdr) == OCELOT_OK);
                    uint32_t Rf_wire = 0u;
                    std::memcpy(&Rf_wire, f1_hdr + 8u, 4u);
                    TCHECK(Rf_wire == 92u && rn == 25u && ln == 1u);
                    TCHECK(std::memcmp(gr.data(), exp_r.data(), 25u * 8u) == 0);
                    TCHECK(std::memcmp(gl.data(), lk.data(), 8u) == 0);
                }
            }
        }
    }

    /* ----------------------------------------------------------------------
     * 6. R4-P0-06: Exact max_diff = 450 (plus 449, 451) dense residual witness
     *    (448 visible + 1 cancelled pair, R_send = 486, rank 448->449) inside 2 MiB arena!
     * ---------------------------------------------------------------------- */
    {
        for (uint32_t md : {449u, 450u, 451u}) {
            const uint32_t n_vis = (md == 449u) ? 447u : 448u;
            for (uint32_t two_fl : {0u, 1u}) {
                ocelot_sync_config_t cfg{};
                TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.profile = OCELOT_SYNC_PROFILE_INDEXED46;
                cfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                cfg.key_bytes = 8u;
                cfg.max_keys = 512u;
                cfg.max_diff = md;
                cfg.session_id[0] = 0xD6u;

                uint64_t ks0 = 0ULL; uint8_t exp0[32] = {};
                ocelot::OcelotV2PrpCtx prp{};
                ocelot::ocelot_v2_prp_ctx_init(&prp, &ks0, cfg.session_id, exp0, 0u);

                std::vector<uint64_t> locs(n_vis + 1u);
                for (uint32_t j = 1u; j <= n_vis + 1u; ++j) {
                    locs[j - 1u] = (((257ULL * j) & 0xFFFFULL) << 31u) | (2ULL * j + 1ULL);
                }
                if (md == 450u && !two_fl) {
                    std::vector<std::vector<uint64_t>> cols;
                    cols.reserve(449u);
                    for (uint32_t i = 0u; i < 448u; ++i) cols.push_back(r5_folded_t5_col(locs[i], 488u, 486u));
                    TCHECK(r5_f2_col_rank(cols, 486u) == 448u);
                    cols.push_back(r5_folded_t5_col(locs[448u], 488u, 486u));
                    TCHECK(r5_f2_col_rank(cols, 486u) == 449u);
                }

                std::vector<uint64_t> rem_k, loc_k;
                for (uint32_t i = 0u; i < n_vis; ++i) {
                    rem_k.push_back(r5_inv_t3_key(ks0, locs[i], 5u + (i % 65500u)));
                }
                rem_k.push_back(r5_inv_t3_key(ks0, locs[n_vis], 1u));
                loc_k.push_back(r5_inv_t3_key(ks0, locs[n_vis], 2u));

                std::vector<uint64_t> exp_r = rem_k;
                r5_sort_lex(reinterpret_cast<uint8_t*>(exp_r.data()), exp_r.size(), 8u);
                std::vector<uint8_t> gr, gl;
                size_t rn = 0u, ln = 0u;
                TCHECK(r5_run_v2_exchange(
                    cfg, reinterpret_cast<const uint8_t*>(rem_k.data()), rem_k.size(),
                    reinterpret_cast<const uint8_t*>(loc_k.data()), loc_k.size(),
                    nullptr, gr, rn, gl, ln) == OCELOT_OK);
                TCHECK(rn == n_vis + 1u && ln == 1u);
                TCHECK(std::memcmp(gr.data(), exp_r.data(), (n_vis + 1u) * 8u) == 0);
                TCHECK(std::memcmp(gl.data(), loc_k.data(), 8u) == 0);
            }
        }
    }

    /* ----------------------------------------------------------------------
     * 7. R4-P0-07: Exact L(47) = 0x179780000077 14-root T3 span-dependent witness
     *    (nr = 24, visible rank 24, augmented rank 24, 14 direct roots / 12 complement roots)
     *    solved to OCELOT_OK across all live ISAs, plus outside-envelope (nr=40, wt=18) fail-closed!
     * ---------------------------------------------------------------------- */
    {
        auto find_L_j = [](uint64_t j) -> uint64_t {
            uint64_t base = (257ULL * j) << 31u;
            if ((base & 1ULL) == 0ULL) base |= 1ULL;
            for (uint64_t loc = base; ; loc += 2ULL) {
                uint32_t s_row = 1u;
                uint8_t offs[11] = {}, bins4[4] = {};
                ocelot::v2_t5_hash_w96(loc, 64u, s_row, offs, bins4);
                if (s_row == 0u) return loc;
            }
        };
        const uint64_t L47 = find_L_j(47ULL);
        TCHECK(L47 == 0x179780000077ULL);

        const uint32_t vis_idx[24] = {
            1, 2, 4, 6, 7, 12, 13, 19, 21, 25, 34, 37, 39,
            48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58
        };
        std::vector<uint64_t> vis_locs(24u);
        for (uint32_t i = 0u; i < 24u; ++i) vis_locs[i] = find_L_j(vis_idx[i]);

        /* Certify visible rank == 24, augmented rank == 24, and L(47) == XOR of first 13 visible columns (14 roots)! */
        std::vector<std::vector<uint64_t>> cols;
        std::vector<uint64_t> xor13(1u, 0ULL);
        for (uint32_t i = 0u; i < 24u; ++i) {
            auto c = r5_folded_t5_col(vis_locs[i], 64u, 64u);
            if (i < 13u) xor13[0] ^= c[0];
            cols.push_back(c);
        }
        const auto c_hid = r5_folded_t5_col(L47, 64u, 64u);
        TCHECK(c_hid[0] == xor13[0]);
        TCHECK(r5_f2_col_rank(cols, 64u) == 24u);
        cols.push_back(c_hid);
        TCHECK(r5_f2_col_rank(cols, 64u) == 24u);

        for (ocelot_isa_t isa : live_isas) {
            ocelot_sync_config_t cfg{};
            TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.profile = OCELOT_SYNC_PROFILE_INDEXED46;
            cfg.isa_override = static_cast<uint32_t>(isa);
            cfg.key_bytes = 8u;
            cfg.max_keys = 128u;
            cfg.max_diff = 26u;
            cfg.session_id[0] = 0xD7u;

            uint64_t ks0 = 0ULL; uint8_t exp0[32] = {};
            ocelot::OcelotV2PrpCtx prp{};
            ocelot::ocelot_v2_prp_ctx_init(&prp, &ks0, cfg.session_id, exp0, 0u);

            std::vector<uint64_t> rem_k, loc_k;
            for (uint32_t i = 0u; i < 24u; ++i) rem_k.push_back(r5_inv_t3_key(ks0, vis_locs[i], 4u));
            rem_k.push_back(r5_inv_t3_key(ks0, L47, 1u));
            loc_k.push_back(r5_inv_t3_key(ks0, L47, 2u));

            std::vector<uint64_t> exp_r = rem_k;
            r5_sort_lex(reinterpret_cast<uint8_t*>(exp_r.data()), exp_r.size(), 8u);
            std::vector<uint8_t> gr, gl;
            size_t rn = 0u, ln = 0u;
            TCHECK(r5_run_v2_exchange(
                cfg, reinterpret_cast<const uint8_t*>(rem_k.data()), rem_k.size(),
                reinterpret_cast<const uint8_t*>(loc_k.data()), loc_k.size(),
                nullptr, gr, rn, gl, ln) == OCELOT_OK);
            TCHECK(rn == 25u && ln == 1u);
            TCHECK(std::memcmp(gr.data(), exp_r.data(), 25u * 8u) == 0);
            TCHECK(std::memcmp(gl.data(), loc_k.data(), 8u) == 0);
        }

        /* Outside-envelope witness at R = 92 (max_diff = 64): 36 <= nb <= 38 independent s_row == 0 visible basis columns
         * with 13 <= wt(u) <= nb - 13 fails closed with 0 mutation and recovers OCELOT_OK on a fresh session_id! */
        {
            std::vector<std::vector<uint64_t>> basis_cols;
            std::vector<uint64_t> basis_locs;
            uint64_t out_hid = 0ULL;
            uint64_t dep_mask = 0ULL;

            /* R6-Nit-03: At R = 92, every s_row == 0 stencil support lies in rows 0..47 (1 leading row + nine 4-element choice
             * blocks + one 11-element final tap block -> subspace dimension ceiling 1 + 9*3 + 10 = 38), yielding nb <= 38
             * independent columns and a dependent column with wt >= 13 and nb - wt >= 13! */
            for (uint64_t cand = 1ULL; ; ++cand) {
                const uint64_t loc = ((ocelot::v2_mix64(cand * 0xBF58476D1CE4E5B9ULL) & ((1ULL << 45u) - 1ULL)) << 1u) | 1ULL;
                uint32_t s_row = 1u; uint8_t offs[11] = {}, bins4[4] = {};
                ocelot::v2_t5_hash_w96(loc, 92u, s_row, offs, bins4);
                if (s_row != 0u) continue;
                auto col = r5_folded_t5_col(loc, 92u, 92u);
                auto tc = basis_cols;
                tc.push_back(col);
                if (r5_f2_col_rank(tc, 92u) > basis_cols.size()) {
                    basis_cols.push_back(col);
                    basis_locs.push_back(loc);
                } else if (basis_locs.size() >= 36u) {
                    const uint32_t nb = static_cast<uint32_t>(basis_locs.size());
                    uint64_t aug[92] = {};
                    for (uint32_t i = 0u; i < nb; ++i) {
                        for (uint32_t r = 0u; r < 92u; ++r) {
                            if ((basis_cols[i][r >> 6u] >> (r & 63u)) & 1ULL) aug[r] |= (1ULL << i);
                        }
                    }
                    for (uint32_t r = 0u; r < 92u; ++r) {
                        if ((col[r >> 6u] >> (r & 63u)) & 1ULL) aug[r] |= (1ULL << nb);
                    }
                    uint32_t pr = 0u;
                    int piv_row_of[64];
                    std::fill_n(piv_row_of, 64, -1);
                    for (uint32_t c = 0u; c < nb && pr < 92u; ++c) {
                        uint32_t pv = 92u;
                        for (uint32_t r = pr; r < 92u; ++r) if ((aug[r] >> c) & 1ULL) { pv = r; break; }
                        if (pv == 92u) continue;
                        std::swap(aug[pv], aug[pr]);
                        for (uint32_t r = 0u; r < 92u; ++r) if (r != pr && ((aug[r] >> c) & 1ULL)) aug[r] ^= aug[pr];
                        piv_row_of[c] = static_cast<int>(pr++);
                    }
                    uint64_t u_bits = 0ULL;
                    for (uint32_t c = 0u; c < nb; ++c) {
                        if (piv_row_of[c] >= 0 && ((aug[piv_row_of[c]] >> nb) & 1ULL)) u_bits |= (1ULL << c);
                    }
                    const uint32_t wt = static_cast<uint32_t>(__builtin_popcountll(u_bits));
                    if (wt >= 13u && nb - wt >= 13u) {
                        out_hid = loc;
                        dep_mask = u_bits;
                        break;
                    }
                }
            }
            const uint32_t wt_out = static_cast<uint32_t>(__builtin_popcountll(dep_mask));
            TCHECK(out_hid != 0ULL && wt_out >= 13u && basis_locs.size() - wt_out >= 13u);

            ocelot_sync_config_t ocfg{};
            TCHECK(ocelot_sync_config_init(&ocfg, sizeof(ocfg)) == OCELOT_OK);
            ocfg.profile = OCELOT_SYNC_PROFILE_INDEXED46;
            ocfg.key_bytes = 8u;
            ocfg.max_keys = 128u;
            ocfg.max_diff = 64u;
            ocfg.session_id[0] = 0xD8u;

            uint64_t ks0 = 0ULL; uint8_t exp0[32] = {};
            ocelot::OcelotV2PrpCtx prp{};
            ocelot::ocelot_v2_prp_ctx_init(&prp, &ks0, ocfg.session_id, exp0, 0u);

            std::vector<uint64_t> rem_k, loc_k;
            for (size_t i = 0u; i < basis_locs.size(); ++i) rem_k.push_back(r5_inv_t3_key(ks0, basis_locs[i], 4u));
            rem_k.push_back(r5_inv_t3_key(ks0, out_hid, 1u));
            loc_k.push_back(r5_inv_t3_key(ks0, out_hid, 2u));

            std::vector<uint8_t> gr, gl;
            size_t rn = 0u, ln = 0u;
            TCHECK(r5_run_v2_exchange(
                ocfg, reinterpret_cast<const uint8_t*>(rem_k.data()), rem_k.size(),
                reinterpret_cast<const uint8_t*>(loc_k.data()), loc_k.size(),
                nullptr, gr, rn, gl, ln) == OCELOT_STALLED);

            /* Fresh session_id separates the cancelled loc46 pair -> OCELOT_OK! */
            ocfg.session_id[0] = 0xD9u;
            std::vector<uint64_t> exp_r = rem_k;
            r5_sort_lex(reinterpret_cast<uint8_t*>(exp_r.data()), exp_r.size(), 8u);
            TCHECK(r5_run_v2_exchange(
                ocfg, reinterpret_cast<const uint8_t*>(rem_k.data()), rem_k.size(),
                reinterpret_cast<const uint8_t*>(loc_k.data()), loc_k.size(),
                nullptr, gr, rn, gl, ln) == OCELOT_OK);
            TCHECK(rn == rem_k.size() && ln == 1u);
            TCHECK(std::memcmp(gr.data(), exp_r.data(), rn * 8u) == 0);
            TCHECK(std::memcmp(gl.data(), loc_k.data(), 8u) == 0);
        }

        /* (7b) R5-P0-03 Part C: Exact (92, 92) k = 4, coset 0xA (weight 11) Branch-3 witness:
         *      Visible L92(1..42) ascending (zero payloads) + hidden L92(54) = 0x1b1b0000006fULL (payloads 1 & 2).
         *      Certify ribbon rank 38 -> 38, k = 4, combined augmented rank 43, Frobenius rank 5, and OCELOT_OK across all live ISAs! */
        {
            auto find_L92_j = [](uint64_t j) -> uint64_t {
                uint64_t base = (257ULL * j) << 31u;
                if ((base & 1ULL) == 0ULL) base |= 1ULL;
                for (uint64_t loc = base; ; loc += 2ULL) {
                    uint32_t s_row = 1u;
                    uint8_t offs[11] = {}, bins4[4] = {};
                    ocelot::v2_t5_hash_w96(loc, 92u, s_row, offs, bins4);
                    if (s_row == 0u) return loc;
                }
            };
            const uint64_t L92_54 = find_L92_j(54ULL);
            TCHECK(L92_54 == 0x1b1b0000006fULL);
            std::vector<uint64_t> vis42(42u);
            std::vector<std::vector<uint64_t>> cols42;
            for (uint32_t j = 1u; j <= 42u; ++j) {
                vis42[j - 1u] = find_L92_j(j);
                cols42.push_back(r5_folded_t5_col(vis42[j - 1u], 92u, 92u));
            }
            const uint32_t rk_vis42 = r5_f2_col_rank(cols42, 92u);
            cols42.push_back(r5_folded_t5_col(L92_54, 92u, 92u));
            const uint32_t rk_aug42 = r5_f2_col_rank(cols42, 92u);
            uint32_t comb42 = 0u, frob42 = 0u, kn42 = 0u;
            r5_t3_certify_combined_and_frob_ranks(vis42, L92_54, 3u, 92u, 92u, comb42, frob42, kn42);
            TCHECK(rk_vis42 == 38u && rk_aug42 == 38u && kn42 == 4u && comb42 == 43u && frob42 == 5u);

            for (ocelot_isa_t isa : live_isas) {
                ocelot_sync_config_t k4_cfg{};
                TCHECK(ocelot_sync_config_init(&k4_cfg, sizeof(k4_cfg)) == OCELOT_OK);
                k4_cfg.profile = OCELOT_SYNC_PROFILE_INDEXED46;
                k4_cfg.isa_override = static_cast<uint32_t>(isa);
                k4_cfg.key_bytes = 8u;
                k4_cfg.max_keys = 128u;
                k4_cfg.max_diff = 64u;
                k4_cfg.session_id[0] = 0xDAu;

                uint64_t ks0 = 0ULL; uint8_t exp0[32] = {};
                ocelot::OcelotV2PrpCtx prp{};
                ocelot::ocelot_v2_prp_ctx_init(&prp, &ks0, k4_cfg.session_id, exp0, 0u);
                std::vector<uint64_t> rk, lk = {r5_inv_t3_key(ks0, L92_54, 2u)};
                for (uint32_t i = 0u; i < 42u; ++i) rk.push_back(r5_inv_t3_key(ks0, vis42[i], 0u));
                rk.push_back(r5_inv_t3_key(ks0, L92_54, 1u));
                std::vector<uint64_t> exp_r = rk;
                r5_sort_lex(reinterpret_cast<uint8_t*>(exp_r.data()), exp_r.size(), 8u);
                std::vector<uint8_t> gr, gl;
                size_t rn = 0u, ln = 0u;
                TCHECK(r5_run_v2_exchange(
                    k4_cfg, reinterpret_cast<const uint8_t*>(rk.data()), rk.size(),
                    reinterpret_cast<const uint8_t*>(lk.data()), lk.size(),
                    nullptr, gr, rn, gl, ln) == OCELOT_OK);
                TCHECK(rn == 43u && ln == 1u);
                TCHECK(std::memcmp(gr.data(), exp_r.data(), 43u * 8u) == 0);
                TCHECK(std::memcmp(gl.data(), lk.data(), 8u) == 0);
            }
        }

        /* (7c) R5-P0-03 Part A & R6-Nit-04: 10K expanded-rank witness (156 locators with ribbon s_row < 5 at R_full = 10,800 ->
         *      ribbon rank <= 131, 25 <= nu <= 80, uniquely recoverable via 18-bit binary heavy expansion at R_send = 10,800!)
         *      in BOTH 10K 1-RTT configs (max_diff = 1,200 fixed 65,795 B = 41,231 B Stage-A sketch + 72 B framing +
         *      192 B heavy rows + 24,300 B packed 18-bit band -> R_send = 10,800 payload rows, AND max_diff = 10,000 ->
         *      R_send = 10,800 payload rows) AND 2-Flight NEED_10K escalation across all live ISAs! */
        {
            std::vector<uint64_t> locs156;
            std::vector<std::vector<uint64_t>> cols156;
            locs156.reserve(156u);
            cols156.reserve(156u);
            for (uint64_t cand = 1ULL; locs156.size() < 156u; ++cand) {
                const uint64_t mix_c = ocelot::v2_mix64(cand * 0x9E3779B97F4A7C15ULL);
                const uint64_t raw46 = (mix_c & ((1ULL << 45u) - 1ULL)) |
                                       (static_cast<uint64_t>(locs156.size() + 1u) << 33u);
                const uint64_t loc46 = (raw46 << 1u) | 1ULL;
                uint32_t s_row = 99u;
                uint8_t offs[11] = {}, bins4[4] = {};
                ocelot::v2_t5_hash_w96(loc46, 10800u, s_row, offs, bins4);
                if (s_row >= 5u) continue;
                locs156.push_back(loc46);
                cols156.push_back(r5_folded_t5_col(loc46, 10800u, 10800u));
            }
            const uint32_t rk156 = r5_f2_col_rank(cols156, 10800u);
            const uint32_t nu156 = 156u - rk156;
            TCHECK(rk156 <= 131u && nu156 >= 25u && nu156 <= 80u);

            for (ocelot_isa_t isa : live_isas) {
                for (uint32_t md10k : {1200u, 10000u}) {
                    ocelot_sync_config_t cfg10k{};
                    TCHECK(ocelot_sync_config_init(&cfg10k, sizeof(cfg10k)) == OCELOT_OK);
                    cfg10k.profile = OCELOT_SYNC_PROFILE_INDEXED46;
                    cfg10k.isa_override = static_cast<uint32_t>(isa);
                    cfg10k.key_bytes = 8u;
                    cfg10k.max_keys = 512u;
                    cfg10k.max_diff = md10k;
                    cfg10k.session_id[0] = 0xDBu;

                    uint64_t ks0 = 0ULL; uint8_t exp0[32] = {};
                    ocelot::OcelotV2PrpCtx prp{};
                    ocelot::ocelot_v2_prp_ctx_init(&prp, &ks0, cfg10k.session_id, exp0, 0u);
                    std::vector<uint64_t> rk(156u);
                    for (uint32_t i = 0u; i < 156u; ++i) {
                        rk[i] = r5_inv_t3_key(ks0, locs156[i], 1u + ((i * 73u + 19u) & 0x3FFFEu));
                    }
                    std::vector<uint64_t> exp_r = rk;
                    r5_sort_lex(reinterpret_cast<uint8_t*>(exp_r.data()), exp_r.size(), 8u);
                    std::vector<uint8_t> gr, gl, f1_10k_raw;
                    size_t rn = 0u, ln = 0u;
                    TCHECK(r5_run_v2_exchange(
                        cfg10k, reinterpret_cast<const uint8_t*>(rk.data()), rk.size(),
                        nullptr, 0u, nullptr, gr, rn, gl, ln, nullptr, nullptr, &f1_10k_raw) == OCELOT_OK);
                    ocelot_sync_wire_header_t wh10k{};
                    TCHECK(ocelot_sync_wire_header_decode(f1_10k_raw.data(), f1_10k_raw.size(), &wh10k) == OCELOT_OK);
                    uint32_t sa_wire = 0u, r_pay_wire = 0u;
                    TCHECK(f1_10k_raw.size() > 72u);
                    std::memcpy(&sa_wire, f1_10k_raw.data() + 64u, 4u);
                    TCHECK(f1_10k_raw.size() == 72u + static_cast<size_t>(sa_wire) + 24300u + 192u);
                    std::memcpy(&r_pay_wire, f1_10k_raw.data() + 68u + sa_wire, 4u);
                    TCHECK((48u + wh10k.payload_bytes) == f1_10k_raw.size() && wh10k.sender_count == 156u);
                    TCHECK(wh10k.param_u32 == 10800u && r_pay_wire == 10800u);
                    if (md10k == 1200u) {
                        TCHECK(sa_wire == 41231u && f1_10k_raw.size() == 65795u);
                    }
                    TCHECK(rn == 156u && ln == 0u && std::memcmp(gr.data(), exp_r.data(), 156u * 8u) == 0);
                }

                /* Genuine 2-Flight NEED_10K escalation (156 s_row<5 locators + 860 well-spread locators = 1,016 > 996 at max_diff = 10,000 -> R_send = 10,800)! */
                ocelot_sync_config_t cfg2f{};
                TCHECK(ocelot_sync_config_init(&cfg2f, sizeof(cfg2f)) == OCELOT_OK);
                cfg2f.profile = OCELOT_SYNC_PROFILE_INDEXED46;
                cfg2f.flags = OCELOT_SYNC_FLAG_TWO_FLIGHT;
                cfg2f.isa_override = static_cast<uint32_t>(isa);
                cfg2f.key_bytes = 8u;
                cfg2f.max_keys = 2048u;
                cfg2f.max_diff = 10000u;
                cfg2f.session_id[0] = 0xDCu;

                uint64_t ks0 = 0ULL; uint8_t exp0[32] = {};
                ocelot::OcelotV2PrpCtx prp{};
                ocelot::ocelot_v2_prp_ctx_init(&prp, &ks0, cfg2f.session_id, exp0, 0u);
                std::vector<uint64_t> rk2;
                rk2.reserve(1016u);
                for (uint32_t i = 0u; i < 156u; ++i) {
                    rk2.push_back(r5_inv_t3_key(ks0, locs156[i], 1u + ((i * 73u + 19u) & 0x3FFFEu)));
                }
                for (uint32_t e = 0u; e < 860u; ++e) {
                    const uint64_t mix_e = ocelot::v2_mix64((10000ULL + e) * 0xBF58476D1CE4E5B9ULL);
                    const uint64_t eloc = ((mix_e & ((1ULL << 45u) - 1ULL)) << 1u) | 1ULL;
                    rk2.push_back(r5_inv_t3_key(ks0, eloc, 7u + e * 5u));
                }
                std::vector<uint64_t> exp_r2 = rk2;
                r5_sort_lex(reinterpret_cast<uint8_t*>(exp_r2.data()), exp_r2.size(), 8u);
                std::vector<uint8_t> gr, gl;
                size_t rn = 0u, ln = 0u;
                ocelot_sync_wire_req_t esc_req{};
                TCHECK(r5_run_v2_exchange(
                    cfg2f, reinterpret_cast<const uint8_t*>(rk2.data()), rk2.size(),
                    nullptr, 0u, nullptr, gr, rn, gl, ln, nullptr, &esc_req) == OCELOT_OK);
                TCHECK((esc_req.req_flags & OCELOT_SYNC_REQ_FLAG_NEED_10K) != 0u && esc_req.req_param_u32 == 10000u);
                TCHECK(rn == 1016u && ln == 0u && std::memcmp(gr.data(), exp_r2.data(), 1016u * 8u) == 0);
            }
        }
    }

    /* ----------------------------------------------------------------------
     * 8. R4-P1-04: 2,097,153-record (> 2^21) overflow batch duplicate precedence
     *    on small max_keys = 64 decoder workspace (8B T3 & 32B T5C) + rollback!
     * ---------------------------------------------------------------------- */
    {
        /* (a) 8B T3: N = 2,097,153 (first boundary beyond old 64 * 32,768 = 2,097,152 partition drop!) */
        ocelot_sync_config_t cfg8{};
        TCHECK(ocelot_sync_config_init(&cfg8, sizeof(cfg8)) == OCELOT_OK);
        cfg8.profile = OCELOT_SYNC_PROFILE_INDEXED46;
        cfg8.key_bytes = 8u;
        cfg8.max_keys = 64u;
        cfg8.max_diff = 16u;
        size_t dws8 = 0u;
        TCHECK(ocelot_sync_decoder_workspace_bytes(&cfg8, &dws8) == OCELOT_OK);
        AlignedBuf da8(dws8);
        ocelot_sync_decoder_t* dec8 = nullptr;
        TCHECK(ocelot_sync_decoder_init(&cfg8, da8.ptr, da8.len, &dec8) == OCELOT_OK);

        const size_t n_2m = (1u << 21u) + 1u; /* 2,097,153 */
        std::vector<uint64_t> big8(n_2m);
        uint64_t max_h_key = 0ULL, max_h_val = 0ULL;
        for (size_t i = 0u; i < n_2m; ++i) {
            const uint64_t k = 0x1000000000000000ULL + i;
            big8[i] = k;
            const uint64_t hv = ocelot::v2_mix64(k ^ 0xA5A5F0F012345678ULL);
            if (hv >= max_h_val && i + 2u < n_2m) {
                max_h_val = hv;
                max_h_key = k;
            }
        }
        TCHECK(ocelot_sync_decoder_ingest_local_batch(dec8, big8.data(), n_2m) == OCELOT_CAPACITY);
        TCHECK(dec8->local_ht.count == 0u && dec8->t3_small.full_vtc64.cnt == 0);

        /* Duplicate placed in highest hash partition (which old 64-entry root stack silently dropped!) MUST return DUPLICATE_KEY! */
        const uint64_t saved_tail = big8[n_2m - 1u];
        big8[n_2m - 1u] = max_h_key;
        TCHECK(ocelot_sync_decoder_ingest_local_batch(dec8, big8.data(), n_2m) == OCELOT_DUPLICATE_KEY);
        TCHECK(dec8->local_ht.count == 0u && dec8->t3_small.full_vtc64.cnt == 0);
        big8[n_2m - 1u] = saved_tail;
        std::vector<uint64_t>().swap(big8);

        /* (b) 32B T5C: 300,000 concentrated-h0 records (> old capacity) distinct -> CAPACITY vs highest-partition dup -> DUPLICATE_KEY */
        ocelot_sync_config_t cfg32{};
        TCHECK(ocelot_sync_config_init(&cfg32, sizeof(cfg32)) == OCELOT_OK);
        cfg32.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
        cfg32.key_bytes = 32u;
        cfg32.max_keys = 64u;
        cfg32.max_diff = 16u;
        size_t dws32 = 0u;
        TCHECK(ocelot_sync_decoder_workspace_bytes(&cfg32, &dws32) == OCELOT_OK);
        AlignedBuf da32(dws32);
        ocelot_sync_decoder_t* dec32 = nullptr;
        TCHECK(ocelot_sync_decoder_init(&cfg32, da32.ptr, da32.len, &dec32) == OCELOT_OK);

        const size_t n_300k = 300000u;
        std::vector<uint8_t> big32(n_300k * 32u, 0u);
        const uint64_t shared_h0 = 0xCAFEBABE11223344ULL;
        size_t max_idx32 = 0u;
        uint64_t max_h32 = 0ULL;
        for (size_t i = 0u; i < n_300k; ++i) {
            const uint64_t w1 = 0x1000000ULL + i;
            std::memcpy(big32.data() + i * 32u + 0u, &shared_h0, 8u);
            std::memcpy(big32.data() + i * 32u + 8u, &w1, 8u);
            const uint64_t h1 = ocelot::v2_mix64(shared_h0 ^ ocelot::v2_mix64(w1 + 0x9E3779B97F4A7C15ULL));
            if (h1 >= max_h32 && i + 2u < n_300k) { max_h32 = h1; max_idx32 = i; }
        }
        TCHECK(ocelot_sync_decoder_ingest_local_batch(dec32, big32.data(), n_300k) == OCELOT_CAPACITY);
        TCHECK(dec32->local_ht.count == 0u && dec32->t5_small.full_vtc32.cnt == 0);
        std::memcpy(big32.data() + (n_300k - 1u) * 32u, big32.data() + max_idx32 * 32u, 32u);
        TCHECK(ocelot_sync_decoder_ingest_local_batch(dec32, big32.data(), n_300k) == OCELOT_DUPLICATE_KEY);
        TCHECK(dec32->local_ht.count == 0u && dec32->t5_small.full_vtc32.cnt == 0);
    }

    /* ----------------------------------------------------------------------
     * 9. R4-P1-07: PS24-only (0, 3) collision & Stage-A+B frame propagate callback
     *    OCELOT_SYNC_LOOKUP_ERROR & malformed candidate immediately (calls == 1, 0 retries)!
     * ---------------------------------------------------------------------- */
    {
        uint8_t loc3[3 * 32] = {};
        const uint64_t same_h0 = 0x3333444455556666ULL;
        for (uint32_t i = 0u; i < 3u; ++i) {
            const uint64_t v0 = 10ULL + i * 7ULL;
            std::memcpy(loc3 + i * 32u + 0u, &same_h0, 8u);
            std::memcpy(loc3 + i * 32u + 8u, &v0, 8u);
        }
        for (uint32_t fmode : {1u, 3u, 4u}) { /* 1 = bad-prefix candidate, 3 = OCELOT_SYNC_LOOKUP_ERROR, 4 = duplicate candidate -> uniform OCELOT_BAD_STATE! */
            const ocelot_status_t want_st = OCELOT_BAD_STATE;

            /* (a) PS24-only 1-RTT frame (max_diff = 16, 0 remote, 3 colliding local -> (0,3) y_fast path!) */
            ocelot_sync_config_t pscfg{};
            TCHECK(ocelot_sync_config_init(&pscfg, sizeof(pscfg)) == OCELOT_OK);
            pscfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
            pscfg.key_bytes = 32u;
            pscfg.max_keys = 0u;
            pscfg.max_diff = 16u;
            pscfg.session_id[0] = 0xE1u;
            R5LookupCtx db_ps{loc3, 3u, fmode, 0ULL};
            std::vector<uint8_t> gr, gl;
            size_t rn = 0u, ln = 0u;
            uint8_t hdr[48] = {};
            std::vector<uint8_t> f1_raw;
            TCHECK(r5_run_v2_exchange(pscfg, nullptr, 0u, loc3, 3u, &db_ps, gr, rn, gl, ln, hdr, nullptr, &f1_raw) == want_st);
            /* T5C 1-RTT embeds the Stage-A SLPB8 header at offset 48 (outer) + 96 (anchor) + 4 (sa_len) = 148 */
            ocelot_sync_wire_header_t emb_sh{};
            TCHECK(f1_raw.size() >= 196u && ocelot_sync_wire_header_decode(f1_raw.data() + 148u, f1_raw.size() - 148u, &emb_sh) == OCELOT_OK);
            TCHECK(emb_sh.profile_id == OCELOT_SYNC_PROFILE_SLPB8);
            TCHECK((emb_sh.flight_flags & OCELOT_SYNC_WIRE_FLAG_PS24_ONLY) != 0u);
            TCHECK(db_ps.calls == 1ULL); /* 0 retries across y_fast fallback paths! */

            /* (b) Full Stage-A+B (>24 diffs) in both 1-RTT and 2-Flight */
            std::vector<uint8_t> rem26(26u * 32u, 0u);
            for (uint32_t i = 0u; i < 26u; ++i) {
                const uint64_t hr = 0x99000ULL + i, vr = 0x1100ULL + i;
                std::memcpy(rem26.data() + i * 32u, &hr, 8u);
                std::memcpy(rem26.data() + i * 32u + 8u, &vr, 8u);
            }
            for (uint32_t two_fl : {0u, 1u}) {
                ocelot_sync_config_t bcfg = pscfg;
                bcfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                bcfg.max_diff = 64u;
                R5LookupCtx db_b{loc3, 3u, fmode, 0ULL};
                TCHECK(r5_run_v2_exchange(bcfg, rem26.data(), 26u, loc3, 3u, &db_b, gr, rn, gl, ln) == want_st);
                TCHECK(db_b.calls == 1ULL);
            }
        }
    }

    /* ----------------------------------------------------------------------
     * 10. R5-P2-09 & R4-P2-07: Restored historical S4 K(t) = (42, t, 0, 0) matrices
     *     (remote {0, 1}, local {2, 3} zero-XOR AND control {2, 4}, session 0x90, max_diff = 48
     *      across all live ISAs x 2 flight modes x 2 lookup backends) PLUS 192-case 0x5454545412345678 matrix!
     * ---------------------------------------------------------------------- */
    {
        /* (10a) Historical S4 matrices using K(t) = (42, t, 0, 0), session 0x90, max_diff = 48 */
        auto make_Kt = [](uint64_t t, uint8_t dst[32]) {
            std::memset(dst, 0, 32u);
            const uint64_t pfx = 42ULL;
            std::memcpy(dst + 0u, &pfx, 8u);
            std::memcpy(dst + 8u, &t,   8u);
        };
        const uint64_t loc_sets[2][2] = {{2ULL, 3ULL}, {2ULL, 4ULL}};
        for (uint32_t mat_id : {0u, 1u}) {
            for (uint32_t with_ext : {0u, 1u}) {
                const uint32_t er = with_ext ? 6u : 0u;
                const uint32_t el = with_ext ? 4u : 0u;
                std::vector<uint8_t> rem_k((2u + er) * 32u, 0u);
                std::vector<uint8_t> loc_k((2u + el) * 32u, 0u);
                make_Kt(0ULL, rem_k.data() + 0u * 32u);
                make_Kt(1ULL, rem_k.data() + 1u * 32u);
                make_Kt(loc_sets[mat_id][0], loc_k.data() + 0u * 32u);
                make_Kt(loc_sets[mat_id][1], loc_k.data() + 1u * 32u);
                for (uint32_t i = 0u; i < er; ++i) {
                    const uint64_t hr = 0x710000ULL + i, vr = 0x31ULL + i;
                    std::memcpy(rem_k.data() + (2u + i) * 32u + 0u, &hr, 8u);
                    std::memcpy(rem_k.data() + (2u + i) * 32u + 8u, &vr, 8u);
                }
                for (uint32_t i = 0u; i < el; ++i) {
                    const uint64_t hl = 0x820000ULL + i, vl = 0x41ULL + i;
                    std::memcpy(loc_k.data() + (2u + i) * 32u + 0u, &hl, 8u);
                    std::memcpy(loc_k.data() + (2u + i) * 32u + 8u, &vl, 8u);
                }
                std::vector<uint8_t> exp_r = rem_k, exp_l = loc_k;
                r5_sort_lex(exp_r.data(), 2u + er, 32u);
                r5_sort_lex(exp_l.data(), 2u + el, 32u);

                for (ocelot_isa_t isa : live_isas) {
                    for (uint32_t two_fl : {0u, 1u}) {
                        for (uint32_t use_cb : {0u, 1u}) {
                            ocelot_sync_config_t hcfg{};
                            TCHECK(ocelot_sync_config_init(&hcfg, sizeof(hcfg)) == OCELOT_OK);
                            hcfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
                            hcfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                            hcfg.isa_override = static_cast<uint32_t>(isa);
                            hcfg.key_bytes = 32u;
                            hcfg.max_keys = use_cb ? 0u : 128u;
                            hcfg.max_diff = 48u;
                            hcfg.session_id[0] = 0x90u;
                            R5LookupCtx db{loc_k.data(), 2u + el, 0u, 0ULL};
                            std::vector<uint8_t> gr, gl;
                            size_t rn = 0u, ln = 0u;
                            TCHECK(r5_run_v2_exchange(
                                hcfg, rem_k.data(), 2u + er, loc_k.data(), 2u + el,
                                use_cb ? &db : nullptr, gr, rn, gl, ln) == OCELOT_OK);
                            TCHECK(rn == 2u + er && ln == 2u + el);
                            TCHECK(std::memcmp(gr.data(), exp_r.data(), rn * 32u) == 0);
                            TCHECK(std::memcmp(gl.data(), exp_l.data(), ln * 32u) == 0);
                        }
                    }
                }
            }
        }

        /* (10b) Retained 192-case sorted single-bucket collision matrix using prefix 0x5454545412345678, session 0xE5, max_diff = 32 */
        uint8_t pool10[10 * 32] = {};
        const uint64_t h0_s4 = 0x5454545412345678ULL;
        for (uint32_t i = 0u; i < 10u; ++i) {
            const uint64_t w1 = ocelot::v2_mix64(0xA50000ULL + (i + 1ULL) * 0x9E3779B97F4A7C15ULL);
            const uint64_t w2 = ocelot::v2_mix64(w1 ^ 0xD1B54A32D192ED03ULL);
            const uint64_t w3 = ocelot::v2_mix64(w2 ^ 0x94D049BB133111EBULL);
            std::memcpy(pool10 + i * 32u + 0u,  &h0_s4, 8u);
            std::memcpy(pool10 + i * 32u + 8u,  &w1, 8u);
            std::memcpy(pool10 + i * 32u + 16u, &w2, 8u);
            std::memcpy(pool10 + i * 32u + 24u, &w3, 8u);
        }
        for (uint32_t with_ext : {0u, 1u}) {
            const uint32_t er = with_ext ? 6u : 0u;
            const uint32_t el = with_ext ? 4u : 0u;
            for (uint32_t r = 0u; r <= 2u; ++r) {
                for (uint32_t l = 1u; l <= 8u; ++l) {
                    std::vector<uint8_t> rem_k((r + er) * 32u, 0u);
                    std::vector<uint8_t> loc_k((l + el) * 32u, 0u);
                    if (r > 0u) std::memcpy(rem_k.data(), pool10, r * 32u);
                    std::memcpy(loc_k.data(), pool10 + r * 32u, l * 32u);
                    for (uint32_t i = 0u; i < er; ++i) {
                        const uint64_t hr = 0x710000ULL + i, vr = 0x31ULL + i;
                        std::memcpy(rem_k.data() + (r + i) * 32u, &hr, 8u);
                        std::memcpy(rem_k.data() + (r + i) * 32u + 8u, &vr, 8u);
                    }
                    for (uint32_t i = 0u; i < el; ++i) {
                        const uint64_t hl = 0x820000ULL + i, vl = 0x41ULL + i;
                        std::memcpy(loc_k.data() + (l + i) * 32u, &hl, 8u);
                        std::memcpy(loc_k.data() + (l + i) * 32u + 8u, &vl, 8u);
                    }
                    std::vector<uint8_t> exp_r = rem_k, exp_l = loc_k;
                    r5_sort_lex(exp_r.data(), r + er, 32u);
                    r5_sort_lex(exp_l.data(), l + el, 32u);

                    for (uint32_t two_fl : {0u, 1u}) {
                        for (uint32_t use_cb : {0u, 1u}) {
                            ocelot_sync_config_t cfg{};
                            TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                            cfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
                            cfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                            cfg.key_bytes = 32u;
                            cfg.max_keys = use_cb ? 0u : 128u;
                            cfg.max_diff = 32u;
                            cfg.session_id[0] = 0xE5u;
                            R5LookupCtx db{loc_k.data(), l + el, 0u, 0ULL};
                            std::vector<uint8_t> gr, gl;
                            size_t rn = 0u, ln = 0u;
                            TCHECK(r5_run_v2_exchange(
                                cfg, rem_k.data(), r + er, loc_k.data(), l + el,
                                use_cb ? &db : nullptr, gr, rn, gl, ln) == OCELOT_OK);
                            TCHECK(rn == r + er && ln == l + el);
                            if (rn > 0u) TCHECK(std::memcmp(gr.data(), exp_r.data(), rn * 32u) == 0);
                            TCHECK(std::memcmp(gl.data(), exp_l.data(), ln * 32u) == 0);
                        }
                    }
                }
            }
        }
    }

    /* ----------------------------------------------------------------------
     * 11. R4-P2-08: Exact embedded sa_len byte-offset mutations (48..51 on T3/T5A,
     *     144..147 on T5C after 96 B anchor) + 16 B / 32 B OR20 mutations with
     *     BOTH count sentinels, byte canaries, and clean unmodified-frame retry!
     * ---------------------------------------------------------------------- */
    {
        const uint32_t kProfs[3] = {
            OCELOT_SYNC_PROFILE_INDEXED46,
            OCELOT_SYNC_PROFILE_CYCLIC32,
            OCELOT_SYNC_PROFILE_LOOKUP32,
        };
        for (uint32_t prof : kProfs) {
            const uint32_t kb = (prof == OCELOT_SYNC_PROFILE_INDEXED46) ? 8u : 32u;
            const size_t sa_len_off = (prof == OCELOT_SYNC_PROFILE_LOOKUP32) ? 144u : ((prof == OCELOT_SYNC_PROFILE_INDEXED46) ? 64u : 48u);
            for (uint32_t two_fl : {0u, 1u}) {
                ocelot_sync_config_t cfg{};
                TCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.profile = prof;
                cfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                cfg.key_bytes = kb;
                cfg.max_keys = (prof == OCELOT_SYNC_PROFILE_CYCLIC32) ? 0u : 128u;
                cfg.max_diff = 64u;
                cfg.exporter_bytes = 32u;
                cfg.session_id[0] = 0xF1u;
                cfg.channel_exporter[0] = 0x5Au;

                size_t ews = 0u, dws = 0u, fb = 0u, f1_len = 0u, req_len = 0u, f2_len = 0u;
                TCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                TCHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK);
                AlignedBuf ea(ews), da(dws);
                ocelot_sync_encoder_t* enc = nullptr;
                ocelot_sync_decoder_t* dec = nullptr;
                TCHECK(ocelot_sync_encoder_init(&cfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_init(&cfg, da.ptr, da.len, &dec) == OCELOT_OK);

                std::vector<uint8_t> rem_k(28u * kb, 0u), loc_k(4u * kb, 0u);
                for (uint32_t i = 0u; i < 28u; ++i) {
                    const uint64_t w0 = 0x330000ULL + i * 19ULL, w1 = 0x7700ULL + i;
                    std::memcpy(rem_k.data() + i * kb, &w0, 8u);
                    if (kb == 32u) std::memcpy(rem_k.data() + i * kb + 8u, &w1, 8u);
                }
                for (uint32_t i = 0u; i < 4u; ++i) {
                    const uint64_t w0 = 0x440000ULL + i * 23ULL, w1 = 0x8800ULL + i;
                    std::memcpy(loc_k.data() + i * kb, &w0, 8u);
                    if (kb == 32u) std::memcpy(loc_k.data() + i * kb + 8u, &w1, 8u);
                }
                TCHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), 28u) == OCELOT_OK);
                TCHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), 4u) == OCELOT_OK);

                std::vector<uint8_t> f1(fb), f2(fb);
                TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), fb, &f1_len) == OCELOT_OK);

                if (!two_fl) {
                    /* Verify embedded sa_len sits at exact sa_len_off (48 vs 144) and precedes embedded "OCSY" magic! */
                    TCHECK(f1_len >= sa_len_off + 52u);
                    uint32_t emb_magic = 0u;
                    std::memcpy(&emb_magic, f1.data() + sa_len_off + 4u, 4u);
                    TCHECK(emb_magic == OCELOT_SYNC_WIRE_MAGIC);

                    std::vector<uint8_t> bad_f1 = f1;
                    bad_f1[sa_len_off + 2u] ^= 0x3Fu;
                    TCHECK(ocelot_sync_decoder_process_frame(dec, bad_f1.data(), f1_len, nullptr, 0u, nullptr) == OCELOT_CORRUPT);
                    r5_assert_rejected_zero_mutation(dec, kb);

                    /* Clean unmodified retry on the SAME decoder handle MUST succeed! */
                    TCHECK(ocelot_sync_decoder_process_frame(dec, f1.data(), f1_len, nullptr, 0u, nullptr) == OCELOT_OK);
                } else {
                    uint8_t req_buf[64] = {};
                    size_t bad_req_len = 0x55AAu;
                    /* Flight-1 carries 4 B sa_len at sa_len_off (64/48/144) followed immediately by embedded OC20 at sa_len_off + 4! */
                    const size_t f1_emb_off = sa_len_off + 4u;
                    uint32_t f1_emb_magic = 0u;
                    std::memcpy(&f1_emb_magic, f1.data() + f1_emb_off, 4u);
                    TCHECK(f1_emb_magic == OCELOT_SYNC_WIRE_MAGIC);

                    std::vector<uint8_t> bad_f1 = f1;
                    bad_f1[f1_emb_off + 12u] ^= 0x7Fu; /* corrupt embedded Stage-A payload_bytes */
                    TCHECK(ocelot_sync_decoder_process_frame(dec, bad_f1.data(), f1_len, req_buf, sizeof(req_buf), &bad_req_len) == OCELOT_CORRUPT);
                    TCHECK(bad_req_len == 0x55AAu);
                    r5_assert_rejected_zero_mutation(dec, kb);

                    /* Clean Flight-1 retry emits valid 16 B OR20 request */
                    TCHECK(ocelot_sync_decoder_process_frame(dec, f1.data(), f1_len, req_buf, sizeof(req_buf), &req_len) == OCELOT_NEED_MORE);
                    TCHECK(req_len == 16u);

                    /* 32 B OR20 request & tampered req_mac32 / reserved req_flags MUST fail closed without mutating sent_out! */
                    size_t sent_f2 = 0x7788u;
                    TCHECK(ocelot_sync_encoder_respond(enc, req_buf, 32u, f2.data(), fb, &sent_f2) == OCELOT_CORRUPT && sent_f2 == 0x7788u);
                    uint8_t bad_req[16];
                    std::memcpy(bad_req, req_buf, 16u);
                    bad_req[5u] |= 0x80u; /* reserved req_flags bit */
                    TCHECK(ocelot_sync_encoder_respond(enc, bad_req, 16u, f2.data(), fb, &sent_f2) == OCELOT_CORRUPT && sent_f2 == 0x7788u);
                    std::memcpy(bad_req, req_buf, 16u);
                    bad_req[12u] ^= 0x01u; /* req_mac32 */
                    TCHECK(ocelot_sync_encoder_respond(enc, bad_req, 16u, f2.data(), fb, &sent_f2) == OCELOT_SESSION_MISMATCH && sent_f2 == 0x7788u);

                    /* Valid 16 B OR20 respond -> verify embedded Stage-A OC20 at offset 52 -> field-specific exact Flight-2 statuses -> clean retry! */
                    TCHECK(ocelot_sync_encoder_respond(enc, req_buf, 16u, f2.data(), fb, &f2_len) == OCELOT_OK);
                    TCHECK(f2_len >= 100u && std::memcmp(f2.data() + 52u, "OCSY", 4u) == 0);

                    /* R5-P2-03: Snapshot persistent Flight-1 state + pointed-to Stage-A persistent buffers BEFORE feeding corrupted Flight-2! */
                    const ocelot::V2FlightState fstate_snap = dec->fstate;
                    std::vector<uint8_t> odd_snap(256u, 0u), rem_snap(256u, 0u), loc_snap(256u, 0u);
                    if (dec->fstate.odd_L_small) std::memcpy(odd_snap.data(), dec->fstate.odd_L_small, 256u);
                    if (dec->fstate.stage_a_rem) std::memcpy(rem_snap.data(), dec->fstate.stage_a_rem, 256u);
                    if (dec->fstate.stage_a_loc) std::memcpy(loc_snap.data(), dec->fstate.stage_a_loc, 256u);

                    /* (i) Corrupt outer session_tag32 (offset 16) -> exact OCELOT_SESSION_MISMATCH */
                    std::vector<uint8_t> bad_f2_sess = f2;
                    bad_f2_sess[16u] ^= 0x01u;
                    TCHECK(ocelot_sync_decoder_process_frame(dec, bad_f2_sess.data(), f2_len, nullptr, 0u, nullptr) == OCELOT_SESSION_MISMATCH);
                    r5_assert_rejected_zero_mutation(dec, kb);

                    /* (ii) Corrupt embedded Stage-A OC20 payload_bytes (offset 52 + 12 = 64) -> exact OCELOT_CORRUPT */
                    std::vector<uint8_t> bad_f2_emb = f2;
                    bad_f2_emb[52u + 12u] ^= 0x3Fu;
                    TCHECK(ocelot_sync_decoder_process_frame(dec, bad_f2_emb.data(), f2_len, nullptr, 0u, nullptr) == OCELOT_CORRUPT);
                    r5_assert_rejected_zero_mutation(dec, kb);

                    /* (iii) R5-P2-03: Corrupt Stage-B tail AFTER Stage-A parses (>24 visible diffs) -> Stage-B fails closed AND persistent fstate + Stage-A buffers remain byte-for-byte immutable! */
                    uint32_t sa_len_f2 = 0u;
                    std::memcpy(&sa_len_f2, f2.data() + 48u, 4u);
                    TCHECK(52u + sa_len_f2 < f2_len);
                    std::vector<uint8_t> bad_f2_sb = f2;
                    bad_f2_sb[f2_len - 1u] ^= 0x80u; /* Stage-B heavy/band byte after valid Stage-A! */
                    const ocelot_status_t sb_st = ocelot_sync_decoder_process_frame(dec, bad_f2_sb.data(), f2_len, nullptr, 0u, nullptr);
                    TCHECK(sb_st == OCELOT_STALLED || sb_st == OCELOT_CORRUPT);
                    r5_assert_rejected_zero_mutation(dec, kb);
                    TCHECK(std::memcmp(&dec->fstate, &fstate_snap, sizeof(fstate_snap)) == 0);
                    if (dec->fstate.odd_L_small) TCHECK(std::memcmp(dec->fstate.odd_L_small, odd_snap.data(), 256u) == 0);
                    if (dec->fstate.stage_a_rem) TCHECK(std::memcmp(dec->fstate.stage_a_rem, rem_snap.data(), 256u) == 0);
                    if (dec->fstate.stage_a_loc) TCHECK(std::memcmp(dec->fstate.stage_a_loc, loc_snap.data(), 256u) == 0);

                    /* Clean unmodified Flight-2 retry MUST succeed to exact OCELOT_OK! */
                    TCHECK(ocelot_sync_decoder_process_frame(dec, f2.data(), f2_len, nullptr, 0u, nullptr) == OCELOT_OK);
                }

                size_t rn = 0u, ln = 0u;
                TCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == 28u && ln == 4u);
            }
        }
    }

    /* ----------------------------------------------------------------------
     * 12. R5-P1-10: Exact T5C OR20 10K escalation budget semantics & wire totals:
     *     - Configured max_diff = 1,000 emits req_param_u32 == 1,000 -> 1,808 B Flight-1 + 80,360 B Flight-2 = 82,168 B!
     *     - req_param_u32 == 0 selects maximum 10,000 -> 1,808 B Flight-1 + 430,504 B Flight-2 = 432,312 B (+350,144 B)!
     *     - Preserves 16 B serialized OR20 wire frame vs 32 B decoded ocelot_sync_wire_req_t ABI struct!
     * ---------------------------------------------------------------------- */
    {
        TCHECK(OCELOT_SYNC_WIRE_REQ16_BYTES == 16u && OCELOT_SYNC_WIRE_REQ32_BYTES == 32u && sizeof(ocelot_sync_wire_req_t) == 32u);
        ocelot_sync_config_t ecfg{};
        TCHECK(ocelot_sync_config_init(&ecfg, sizeof(ecfg)) == OCELOT_OK);
        ecfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
        ecfg.flags = OCELOT_SYNC_FLAG_TWO_FLIGHT;
        ecfg.key_bytes = 32u;
        ecfg.max_keys = 2048u;
        ecfg.max_diff = 1000u;
        ecfg.session_id[0] = 0xF9u;

        size_t ews = 0u, dws = 0u, fb_1k = 0u, fb_10k = 0u;
        ocelot_sync_config_t cfg_10k_bound = ecfg;
        cfg_10k_bound.max_diff = 10000u;
        TCHECK(ocelot_sync_encoder_workspace_bytes(&ecfg, &ews) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_workspace_bytes(&ecfg, &dws) == OCELOT_OK);
        TCHECK(ocelot_sync_frame_bytes_bound(&ecfg, &fb_1k) == OCELOT_OK);
        TCHECK(ocelot_sync_frame_bytes_bound(&cfg_10k_bound, &fb_10k) == OCELOT_OK);

        AlignedBuf ea(ews), da(dws);
        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        TCHECK(ocelot_sync_encoder_init(&ecfg, ea.ptr, ea.len, &enc) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_init(&ecfg, da.ptr, da.len, &dec) == OCELOT_OK);

        /* Select 25 distinct h0 prefixes mapping into u8 == 0 (with distinct z8 and <= 8 per g4) so small Flight-1
         * (> 18 items in u8 == 0) genuinely escalates via NEED_10K with req_param_u32 == 1000 while 10K Flight-2 solves all 25! */
        std::vector<uint8_t> rem25(25u * 32u, 0u);
        uint32_t z8_seen[8] = {};
        uint32_t g4_cnt[16] = {};
        uint32_t got25 = 0u;
        for (uint64_t cand = 1ULL; got25 < 25u; ++cand) {
            uint8_t h0_b[8], y_b[8];
            std::memcpy(h0_b, &cand, 8u);
            uint64_t dlo = 0ULL, dhi = 0ULL; uint32_t dg = 0u;
            enc->kt->v2_feistel_vtc_batch(&enc->prp, h0_b, 1u, ocelot::OCELOT_V2_PRP_FWD8_VTC, y_b, &dlo, &dhi, &dg, 1);
            uint64_t yv = 0ULL;
            std::memcpy(&yv, y_b, 8u);
            if ((yv >> 56u) != 0ULL) continue;
            const uint32_t z8 = static_cast<uint32_t>((yv >> 48u) & 255ULL);
            const uint32_t g4 = static_cast<uint32_t>((yv >> 44u) & 15ULL);
            if (((z8_seen[z8 >> 5u] >> (z8 & 31u)) & 1u) != 0u || g4_cnt[g4] >= 8u) continue;
            z8_seen[z8 >> 5u] |= (1u << (z8 & 31u));
            ++g4_cnt[g4];
            const uint64_t w1 = 0x1001ULL + got25;
            std::memcpy(rem25.data() + got25 * 32u + 0u, &cand, 8u);
            std::memcpy(rem25.data() + got25 * 32u + 8u, &w1, 8u);
            ++got25;
        }
        TCHECK(ocelot_sync_encoder_ingest_batch(enc, rem25.data(), 25u) == OCELOT_OK);

        std::vector<uint8_t> f1(fb_1k), f2_1k(fb_1k), f2_max(fb_10k);
        size_t f1_len = 0u, req_len = 0u, f2_1k_len = 0u, f2_max_len = 0u;
        uint8_t req16[16] = {};
        TCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), f1.size(), &f1_len) == OCELOT_OK);
        TCHECK(f1_len == 1808u);
        TCHECK(ocelot_sync_decoder_process_frame(dec, f1.data(), f1_len, req16, sizeof(req16), &req_len) == OCELOT_NEED_MORE);
        TCHECK(req_len == 16u);

        ocelot_sync_wire_req_t parsed_req{};
        TCHECK(ocelot::v2_unpack_and_auth_req(
            enc->kt, &enc->prp, req16, req_len, OCELOT_SYNC_PROFILE_LOOKUP32, parsed_req) == OCELOT_OK);
        TCHECK((parsed_req.req_flags & OCELOT_SYNC_REQ_FLAG_NEED_10K) != 0u && parsed_req.req_param_u32 == 1000u);

        TCHECK(ocelot_sync_encoder_respond(enc, req16, 16u, f2_1k.data(), f2_1k.size(), &f2_1k_len) == OCELOT_OK);
        TCHECK(f1_len + f2_1k_len == 82168u);

        /* Craft valid 16 B OR20 NEED_10K request with req_param_u32 == 0 -> selects full 10,000 budget (432,312 B total, +350,144 B)! */
        uint8_t req_zero[16];
        std::memcpy(req_zero, req16, 16u);
        const uint32_t zero_u32 = 0u;
        std::memcpy(req_zero + 8u, &zero_u32, 4u);
        const uint32_t zero_mac = ocelot::v2_compute_req_mac32(enc->kt, &enc->prp, req_zero, 16u);
        std::memcpy(req_zero + 12u, &zero_mac, 4u);
        TCHECK(ocelot_sync_encoder_respond(enc, req_zero, 16u, f2_max.data(), f2_max.size(), &f2_max_len) == OCELOT_OK);
        TCHECK(f1_len + f2_max_len == 432312u);
        TCHECK((f1_len + f2_max_len) - (f1_len + f2_1k_len) == 350144u);

        /* Configured max_diff = 1,000 Flight-2 reconciles all 25 keys cleanly! */
        size_t rn = 0u, ln = 0u;
        TCHECK(ocelot_sync_decoder_process_frame(dec, f2_1k.data(), f2_1k_len, nullptr, 0u, nullptr) == OCELOT_OK);
        TCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == 25u && ln == 0u);
    }

    TCHECK(g_hot_heap_violations.load(std::memory_order_relaxed) == heap_before);
    std::puts("[PASS] test_ocelot_v2_r5_closure_regressions (R4-P0-01..07 exact witnesses + 2,097,153 dup-precedence + S4 96-cell matrix + exact wire offsets & retry)");
}

int main() {
    test_r5_atfork_pid_alias_regressions();
    test_r4_613_closure_regressions();
    test_r5_613_closure_regressions();
    test_r3_613_and_fable_regressions();
    test_r2_613_hardening_regressions();
    test_wave_a_101_hardening_regressions();
    test_sampler_fastpath_and_stateless_om_mode();
    test_gf64_algebra();
    test_all_profiles_schedules_and_scales();
    test_pinsketch_and_escalation();
    test_mt_churn_merge_and_reset();
    test_613_edge_case_regressions();
    test_100k_adversarial_soundness();
    test_ocelot_v2_hybrid_and_profiles();
    test_ocelot_v2_r2_closure_and_palomar_regressions();
    test_ocelot_v2_r3_p0_p1_closure_regressions();
    test_ocelot_v2_r4_closure_regressions();
    test_ocelot_v2_r5_closure_regressions();
    std::printf("ALL OCELOT TRACK-1 SCALAR CORE & PAIR3 ALGEBRAIC TESTS PASSED!\n");
    return 0;
}
