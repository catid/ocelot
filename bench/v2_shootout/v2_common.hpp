/*
 * OCELOT_2.0 Unified Shootout — Zero-Allocation Arena, 8T Single-CCD SpinPool,
 * VAESENC Feistel-4 PRP, Odd-Forced 128b+32b DualVtc, GF(256) Dual-AFFT / SSB-BM,
 * GF(2^64) PinSketch-24/32, and O(d)-Peeled 168B/1639B Mod-4 High-Bit Sign Code.
 *
 * Strictly zero hot-path heap allocations (-fno-exceptions -fno-rtti -fno-lto).
 */
#ifndef OCELOT_V2_COMMON_HPP
#define OCELOT_V2_COMMON_HPP

#include <immintrin.h>
#include <pthread.h>
#include <sched.h>
#include <time.h>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>

#include "ocelot.h"

namespace ocelot_v2 {

/* ============================================================================
 * 1. Mechanical Hot-Path Zero-Allocation Trap & 64B-Aligned BumpArena
 * ============================================================================ */
inline std::atomic<int>      g_hotpath_depth{0};
inline std::atomic<uint64_t> g_hotpath_alloc_count{0};

struct HotPathNoAllocScope {
    uint64_t start_cnt;
    HotPathNoAllocScope() noexcept {
        start_cnt = g_hotpath_alloc_count.load(std::memory_order_relaxed);
        g_hotpath_depth.fetch_add(1, std::memory_order_acq_rel);
    }
    ~HotPathNoAllocScope() noexcept {
        g_hotpath_depth.fetch_sub(1, std::memory_order_acq_rel);
    }
    inline uint64_t delta() const noexcept {
        return g_hotpath_alloc_count.load(std::memory_order_relaxed) - start_cnt;
    }
};

struct BumpArena {
    uint8_t* base      = nullptr;
    size_t   cap       = 0;
    size_t   off       = 0;
    size_t   peak_off  = 0;
    bool     owns_mem  = false;

    void init_owned(size_t bytes) noexcept {
        destroy();
        size_t aligned = (bytes + 63ULL) & ~63ULL;
        base = static_cast<uint8_t*>(std::aligned_alloc(64, aligned));
        if (!base) {
            std::fprintf(stderr, "FATAL: BumpArena aligned_alloc(%zu) failed\n", aligned);
            std::abort();
        }
        std::memset(base, 0, aligned);
        cap = aligned;
        off = 0;
        peak_off = 0;
        owns_mem = true;
    }

    void init_view(void* ptr, size_t bytes) noexcept {
        destroy();
        base = static_cast<uint8_t*>(ptr);
        cap = bytes;
        off = 0;
        peak_off = 0;
        owns_mem = false;
    }

    void destroy() noexcept {
        if (owns_mem && base) std::free(base);
        base = nullptr;
        cap = off = peak_off = 0;
        owns_mem = false;
    }

    ~BumpArena() noexcept { destroy(); }

    inline void init(size_t bytes) noexcept { init_owned(bytes); }
    inline void reset() noexcept { off = 0; }
    inline void reset_peak() noexcept { off = 0; peak_off = 0; }
    inline size_t peak() const noexcept { return peak_off; }
    inline size_t mark() const noexcept { return off; }
    inline void rewind(size_t m) noexcept { off = m; }

    template <typename T>
    inline T* alloc(size_t count, size_t align = 64) noexcept {
        size_t mask = align - 1ULL;
        size_t aoff = (off + mask) & ~mask;
        size_t bytes = count * sizeof(T);
        if (aoff + bytes > cap) {
            std::fprintf(stderr, "FATAL: BumpArena overflow (%zu + %zu > %zu)\n", aoff, bytes, cap);
            std::abort();
        }
        off = aoff + bytes;
        if (off > peak_off) peak_off = off;
        return reinterpret_cast<T*>(base + aoff);
    }

    template <typename T>
    inline T* alloc_zero(size_t count, size_t align = 64) noexcept {
        T* p = alloc<T>(count, align);
        std::memset(p, 0, count * sizeof(T));
        return p;
    }
};

/* ============================================================================
 * 2. Timing, SplitMix64, and Auto-Detected Idle Zen 5 Single-CCD 8T SpinPool
 * ============================================================================ */
static inline double now_us() noexcept {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<double>(ts.tv_sec) * 1e6 + static_cast<double>(ts.tv_nsec) * 1e-3;
}

static inline uint64_t splitmix64(uint64_t& x) noexcept {
    uint64_t z = (x += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static inline uint64_t mix64(uint64_t z) noexcept {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

/* Discover 8 uncontested physical cores sharing one L3 CCD on Linux */
inline void discover_idle_ccd_8cores(int out_cores[8]) noexcept {
    // Sample /proc/stat twice 30 ms apart to identify idle logical CPUs
    static constexpr int MAX_CPUS = 256;
    uint64_t busy0[MAX_CPUS] = {}, tot0[MAX_CPUS] = {};
    uint64_t busy1[MAX_CPUS] = {}, tot1[MAX_CPUS] = {};
    int max_cpu = 0;

    auto sample_stat = [&](uint64_t* b_out, uint64_t* t_out) {
        FILE* f = std::fopen("/proc/stat", "r");
        if (!f) return;
        char line[512];
        while (std::fgets(line, sizeof(line), f)) {
            int cid = -1;
            unsigned long long u=0, n=0, s=0, id=0, io=0, ir=0, si=0, st=0;
            if (std::sscanf(line, "cpu%d %llu %llu %llu %llu %llu %llu %llu %llu",
                            &cid, &u, &n, &s, &id, &io, &ir, &si, &st) >= 5) {
                if (cid >= 0 && cid < MAX_CPUS) {
                    uint64_t b = u + n + s + ir + si + st;
                    b_out[cid] = b;
                    t_out[cid] = b + id + io;
                    if (cid + 1 > max_cpu) max_cpu = cid + 1;
                }
            }
        }
        std::fclose(f);
    };

    sample_stat(busy0, tot0);
    struct timespec req = {0, 30000000L}; // 30 ms
    nanosleep(&req, nullptr);
    sample_stat(busy1, tot1);

    if (max_cpu < 8) {
        for (int i = 0; i < 8; ++i) out_cores[i] = i;
        return;
    }

    // Physical core count on dual-SMT Threadripper PRO 9985WX (96 phys / 192 threads):
    // CPUs [0..phys-1] are primary physical threads, [phys..2*phys-1] are SMT siblings.
    int phys = max_cpu;
    {
        FILE* f = std::fopen("/sys/devices/system/cpu/cpu0/topology/thread_siblings_list", "r");
        if (f) {
            int a = 0, b = 0;
            if (std::fscanf(f, "%d,%d", &a, &b) == 2 && b > a) phys = b;
            std::fclose(f);
        }
    }
    if (phys < 8) phys = max_cpu;

    // Score each 8-core CCD block [8*ccd .. 8*ccd + 7] by sum of busy ticks on BOTH SMT siblings
    int n_ccds = phys / 8;
    int best_ccd = 0;
    uint64_t best_busy = ~0ULL;
    for (int ccd = 0; ccd < n_ccds; ++ccd) {
        uint64_t bsum = 0;
        for (int k = 0; k < 8; ++k) {
            int c0 = ccd * 8 + k;
            bsum += (busy1[c0] - busy0[c0]);
            if (c0 + phys < max_cpu) bsum += (busy1[c0 + phys] - busy0[c0 + phys]);
        }
        if (bsum < best_busy) {
            best_busy = bsum;
            best_ccd = ccd;
        }
    }
    for (int k = 0; k < 8; ++k) out_cores[k] = best_ccd * 8 + k;
}

struct SpinPool8 {
    using TaskFn = void (*)(void* ctx, uint32_t tid, uint32_t nthreads);

    int                   cores[8] = {0, 1, 2, 3, 4, 5, 6, 7};
    pthread_t             threads[7]{};
    std::atomic<uint32_t> gen{0};
    std::atomic<uint32_t> done_cnt{0};
    std::atomic<bool>     stop{false};
    TaskFn                cur_fn  = nullptr;
    void*                 cur_ctx = nullptr;
    uint32_t              cur_nt  = 8;
    bool                  started = false;

    struct WorkerArg { SpinPool8* pool; uint32_t tid; } args[7]{};

    static void* worker_main(void* p) noexcept {
        auto* a = static_cast<WorkerArg*>(p);
        SpinPool8* pool = a->pool;
        cpu_set_t cs;
        CPU_ZERO(&cs);
        CPU_SET(pool->cores[a->tid], &cs);
        pthread_setaffinity_np(pthread_self(), sizeof(cs), &cs);

        uint32_t last_g = 0;
        while (!pool->stop.load(std::memory_order_acquire)) {
            uint32_t g = pool->gen.load(std::memory_order_acquire);
            if (g == last_g) {
                _mm_pause();
                continue;
            }
            if (pool->stop.load(std::memory_order_relaxed)) break;
            last_g = g;
            if (a->tid < pool->cur_nt) {
                pool->cur_fn(pool->cur_ctx, a->tid, pool->cur_nt);
            }
            pool->done_cnt.fetch_add(1, std::memory_order_release);
        }
        return nullptr;
    }

    void start(const int ccd_cores[8]) noexcept {
        if (started) return;
        for (int i = 0; i < 8; ++i) cores[i] = ccd_cores[i];
        cpu_set_t cs;
        CPU_ZERO(&cs);
        CPU_SET(cores[0], &cs);
        pthread_setaffinity_np(pthread_self(), sizeof(cs), &cs);

        stop.store(false, std::memory_order_relaxed);
        gen.store(0, std::memory_order_relaxed);
        for (uint32_t t = 1; t < 8; ++t) {
            args[t - 1] = {this, t};
            pthread_create(&threads[t - 1], nullptr, worker_main, &args[t - 1]);
        }
        started = true;
    }

    void shutdown() noexcept {
        if (!started) return;
        stop.store(true, std::memory_order_release);
        gen.fetch_add(1, std::memory_order_release);
        for (int t = 1; t < 8; ++t) pthread_join(threads[t - 1], nullptr);
        started = false;
    }

    ~SpinPool8() noexcept { shutdown(); }

    inline void run(uint32_t num_threads, TaskFn fn, void* ctx) noexcept {
        if (num_threads <= 1 || !started) {
            for (uint32_t t = 0; t < num_threads; ++t) fn(ctx, t, num_threads);
            return;
        }
        uint32_t nt = (num_threads > 8u) ? 8u : num_threads;
        cur_fn  = fn;
        cur_ctx = ctx;
        cur_nt  = nt;
        done_cnt.store(0, std::memory_order_relaxed);
        gen.fetch_add(1, std::memory_order_release);
        fn(ctx, 0, nt);
        while (done_cnt.load(std::memory_order_acquire) != 7u) _mm_pause();
    }

    /* Direct C99 hook for OCELOT_1.0 ocelot_encoder_ingest_batch_mt! */
    static void ocelot_c_hook(void* pool_ctx, uint32_t num_threads, ocelot_task_fn_t task_fn, void* task_ctx) noexcept {
        auto* pool = static_cast<SpinPool8*>(pool_ctx);
        pool->run(num_threads, task_fn, task_ctx);
    }
};

/* ============================================================================
 * 3. Key32, Odd-Forced 128b + 32b DualVtc, and VAESENC Feistel-4 Session PRP
 * ============================================================================ */
struct alignas(32) Key32 {
    uint64_t w[4];
};
static_assert(sizeof(Key32) == 32, "Key32 == 32B");

static inline bool key32_eq(const Key32& a, const Key32& b) noexcept {
    return a.w[0] == b.w[0] && a.w[1] == b.w[1] && a.w[2] == b.w[2] && a.w[3] == b.w[3];
}

/* Lexicographic byte order comparison matching OCELOT_1.0 extract_diff */
static inline bool key32_less_lex(const Key32& a, const Key32& b) noexcept {
    return std::memcmp(&a, &b, 32) < 0;
}

static inline bool u64_less_lex8(uint64_t a, uint64_t b) noexcept {
    return __builtin_bswap64(a) < __builtin_bswap64(b);
}

/* Arena-backed 8-pass LSB byte radix sort on uint64_t in lexicographic 8B order (or numeric order) */
inline void sort_u64_arena(uint64_t* arr, size_t n, BumpArena& arena, bool lex8 = false) noexcept {
    if (n <= 1) return;
    if (n <= 32) {
        for (size_t i = 1; i < n; ++i) {
            uint64_t key = arr[i];
            uint64_t kcmp = lex8 ? __builtin_bswap64(key) : key;
            size_t j = i;
            while (j > 0) {
                uint64_t pcmp = lex8 ? __builtin_bswap64(arr[j - 1]) : arr[j - 1];
                if (pcmp <= kcmp) break;
                arr[j] = arr[j - 1];
                --j;
            }
            arr[j] = key;
        }
        return;
    }
    size_t m = arena.mark();
    uint64_t* tmp = arena.alloc<uint64_t>(n, 64);
    if (lex8) {
        for (size_t i = 0; i < n; ++i) arr[i] = __builtin_bswap64(arr[i]);
    }
    uint64_t* src = arr;
    uint64_t* dst = tmp;
    for (int pass = 0; pass < 8; ++pass) {
        size_t cnt[256] = {};
        int sh = pass * 8;
        uint64_t or_diff = 0;
        uint8_t first_b = static_cast<uint8_t>((src[0] >> sh) & 0xFFu);
        for (size_t i = 0; i < n; ++i) {
            uint8_t b = static_cast<uint8_t>((src[i] >> sh) & 0xFFu);
            cnt[b]++;
            or_diff |= (b ^ first_b);
        }
        if (or_diff == 0) continue;
        size_t sum = 0;
        for (int b = 0; b < 256; ++b) {
            size_t c = cnt[b];
            cnt[b] = sum;
            sum += c;
        }
        for (size_t i = 0; i < n; ++i) {
            uint8_t b = static_cast<uint8_t>((src[i] >> sh) & 0xFFu);
            dst[cnt[b]++] = src[i];
        }
        std::swap(src, dst);
    }
    if (src != arr) std::memcpy(arr, src, n * sizeof(uint64_t));
    if (lex8) {
        for (size_t i = 0; i < n; ++i) arr[i] = __builtin_bswap64(arr[i]);
    }
    arena.rewind(m);
}

/* Arena-backed bottom-up merge sort on Key32 in exact 32-byte lexicographic order */
inline void sort_key32_lex_arena(Key32* arr, size_t n, BumpArena& arena) noexcept {
    if (n <= 1) return;
    if (n <= 24) {
        for (size_t i = 1; i < n; ++i) {
            Key32 key = arr[i];
            size_t j = i;
            while (j > 0 && key32_less_lex(key, arr[j - 1])) {
                arr[j] = arr[j - 1];
                --j;
            }
            arr[j] = key;
        }
        return;
    }
    size_t m = arena.mark();
    Key32* tmp = arena.alloc<Key32>(n, 64);
    Key32* src = arr;
    Key32* dst = tmp;
    for (size_t width = 1; width < n; width <<= 1) {
        for (size_t i = 0; i < n; i += (width << 1)) {
            size_t l = i;
            size_t mid = std::min(i + width, n);
            size_t r = mid;
            size_t end = std::min(i + (width << 1), n);
            size_t out = i;
            while (l < mid && r < end) {
                if (!key32_less_lex(src[r], src[l])) dst[out++] = src[l++];
                else dst[out++] = src[r++];
            }
            while (l < mid) dst[out++] = src[l++];
            while (r < end) dst[out++] = src[r++];
        }
        std::swap(src, dst);
    }
    if (src != arr) std::memcpy(arr, src, n * sizeof(Key32));
    arena.rewind(m);
}

/* Odd-forced 128-bit + 32-bit dual wrapping VTC (catches same-side AND opposite-side collisions!) */
struct DualVtcAcc {
    uint64_t lo  = 0;
    uint64_t hi  = 0;
    uint32_t g32 = 0;
    int64_t  cnt = 0;

    inline void clear() noexcept { lo = 0; hi = 0; g32 = 0; cnt = 0; }

    inline void add_hash(uint64_t hlo_odd, uint64_t hhi, uint32_t h32_odd) noexcept {
        __uint128_t s = ((static_cast<__uint128_t>(hi) << 64) | lo) +
                        ((static_cast<__uint128_t>(hhi) << 64) | (hlo_odd | 1ULL));
        lo = static_cast<uint64_t>(s);
        hi = static_cast<uint64_t>(s >> 64);
        g32 += (h32_odd | 1u);
        cnt += 1;
    }

    inline void sub_hash(uint64_t hlo_odd, uint64_t hhi, uint32_t h32_odd) noexcept {
        __uint128_t s = ((static_cast<__uint128_t>(hi) << 64) | lo) -
                        ((static_cast<__uint128_t>(hhi) << 64) | (hlo_odd | 1ULL));
        lo = static_cast<uint64_t>(s);
        hi = static_cast<uint64_t>(s >> 64);
        g32 -= (h32_odd | 1u);
        cnt -= 1;
    }

    inline void merge_add(const DualVtcAcc& o) noexcept {
        __uint128_t s = ((static_cast<__uint128_t>(hi) << 64) | lo) +
                        ((static_cast<__uint128_t>(o.hi) << 64) | o.lo);
        lo = static_cast<uint64_t>(s);
        hi = static_cast<uint64_t>(s >> 64);
        g32 += o.g32;
        cnt += o.cnt;
    }

    static inline DualVtcAcc diff(const DualVtcAcc& remote_a, const DualVtcAcc& local_b) noexcept {
        DualVtcAcc d{};
        __uint128_t s = ((static_cast<__uint128_t>(remote_a.hi) << 64) | remote_a.lo) -
                        ((static_cast<__uint128_t>(local_b.hi) << 64) | local_b.lo);
        d.lo  = static_cast<uint64_t>(s);
        d.hi  = static_cast<uint64_t>(s >> 64);
        d.g32 = remote_a.g32 - local_b.g32;
        d.cnt = remote_a.cnt - local_b.cnt;
        return d;
    }

    inline bool is_zero() const noexcept {
        return lo == 0ULL && hi == 0ULL && g32 == 0u && cnt == 0;
    }
};

/* Exact 32-byte wire anchor header for OCELOT_2.0 frames (magic + count64 + g32 + vtc128 = 32 B) */
struct alignas(8) V2Anchor32 {
    uint32_t magic;    // "OC20" = 0x3032434F
    uint32_t g32;      // odd-forced Z/2^32Z guard sum
    uint64_t count64;  // exact sender cardinality |A|
    uint64_t vtc_lo;   // odd-forced Z/2^128Z wrapping VTC lo64
    uint64_t vtc_hi;   // Z/2^128Z wrapping VTC hi64
};
static_assert(sizeof(V2Anchor32) == 32, "V2Anchor32 == 32B");

static inline void pack_anchor32(const DualVtcAcc& acc, uint8_t dst[32]) noexcept {
    V2Anchor32 hdr{};
    hdr.magic   = 0x3032434Fu;
    hdr.g32     = acc.g32;
    hdr.count64 = static_cast<uint64_t>(acc.cnt);
    hdr.vtc_lo  = acc.lo;
    hdr.vtc_hi  = acc.hi;
    std::memcpy(dst, &hdr, 32);
}

static inline DualVtcAcc unpack_anchor32_diff(const uint8_t src[32], const DualVtcAcc& local_b) noexcept {
    V2Anchor32 hdr{};
    std::memcpy(&hdr, src, 32);
    DualVtcAcc rem{};
    rem.lo  = hdr.vtc_lo;
    rem.hi  = hdr.vtc_hi;
    rem.g32 = hdr.g32;
    rem.cnt = static_cast<int64_t>(hdr.count64);
    return DualVtcAcc::diff(rem, local_b);
}

/* 4-Round 64-bit VAESENC Feistel Session Bijection + Odd-Forced 128b+32b VTC */
struct alignas(64) FeistelPrp64 {
    __m128i rk[6];
    __m512i rk512[6];
    uint64_t kseed;

    FeistelPrp64() noexcept = default;
    explicit FeistelPrp64(uint64_t seed) noexcept {
        init(seed, seed ^ 0x9E3779B97F4A7C15ULL);
    }

    void init(uint64_t seed_lo, uint64_t seed_hi) noexcept {
        kseed = seed_lo ^ (seed_hi * 0x9E3779B97F4A7C15ULL);
        for (int r = 0; r < 6; ++r) {
            uint64_t a = seed_lo + 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(r + 1);
            uint64_t b = seed_hi ^ (0xBF58476D1CE4E5B9ULL * static_cast<uint64_t>(r + 3));
            a = mix64(a);
            b = mix64(b);
            rk[r] = _mm_set_epi64x(static_cast<long long>(b), static_cast<long long>(a));
            rk512[r] = _mm512_broadcast_i32x4(rk[r]);
        }
    }

    inline void eval_16_fwd_vtc(const uint64_t* in_x, uint64_t* out_y, DualVtcAcc& vtc) const noexcept {
        const __m512i mask32 = _mm512_set_epi32(0,0,0,-1, 0,0,0,-1, 0,0,0,-1, 0,0,0,-1);
        for (int blk = 0; blk < 4; ++blk) {
            const uint64_t k0 = in_x[4*blk + 0], k1 = in_x[4*blk + 1];
            const uint64_t k2 = in_x[4*blk + 2], k3 = in_x[4*blk + 3];
            __m512i vL = _mm512_set_epi32(
                0,0,0, static_cast<int>(k3),        0,0,0, static_cast<int>(k2),
                0,0,0, static_cast<int>(k1),        0,0,0, static_cast<int>(k0));
            __m512i vR = _mm512_set_epi32(
                0,0,0, static_cast<int>(k3 >> 32),  0,0,0, static_cast<int>(k2 >> 32),
                0,0,0, static_cast<int>(k1 >> 32),  0,0,0, static_cast<int>(k0 >> 32));
            const __m512i orig = _mm512_or_si512(_mm512_slli_epi64(vR, 32), vL);

            for (int r = 0; r < 4; ++r) {
                __m512i a1 = _mm512_aesenc_epi128(vR, rk512[r]);
                __m512i f  = _mm512_and_si512(_mm512_aesenc_epi128(a1, rk512[(r + 1) & 3]), mask32);
                __m512i nxtR = _mm512_xor_si512(vL, f);
                vL = vR;
                vR = nxtR;
            }
            __m512i vy = _mm512_or_si512(_mm512_slli_epi64(vR, 32), vL);
            __m512i vin = _mm512_or_si512(vy, _mm512_bslli_epi128(orig, 8));
            __m512i vh  = _mm512_xor_si512(_mm512_aesenc_epi128(_mm512_aesenc_epi128(vin, rk512[4]), rk512[5]), vin);

            alignas(64) uint64_t y_arr[8], h_arr[8];
            _mm512_store_si512(y_arr, vy);
            _mm512_store_si512(h_arr, vh);
            for (int q = 0; q < 4; ++q) {
                out_y[4*blk + q] = y_arr[2*q];
                uint64_t hlo = h_arr[2*q] | 1ULL;
                uint64_t hhi = h_arr[2*q + 1];
                uint32_t h32 = static_cast<uint32_t>((hlo ^ (hhi >> 32)) | 1ULL);
                vtc.add_hash(hlo, hhi, h32);
            }
        }
    }

    inline uint64_t eval_1_fwd_vtc(uint64_t x, DualVtcAcc& vtc) const noexcept {
        uint32_t L = static_cast<uint32_t>(x);
        uint32_t R = static_cast<uint32_t>(x >> 32);
        for (int r = 0; r < 4; ++r) {
            __m128i a1 = _mm_aesenc_si128(_mm_cvtsi32_si128(static_cast<int>(R)), rk[r]);
            uint32_t f = static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_aesenc_si128(a1, rk[(r + 1) & 3])));
            uint32_t nR = L ^ f;
            L = R;
            R = nR;
        }
        uint64_t y = (static_cast<uint64_t>(R) << 32) | static_cast<uint64_t>(L);
        __m128i vin = _mm_set_epi64x(static_cast<long long>(x), static_cast<long long>(y));
        __m128i vh  = _mm_xor_si128(_mm_aesenc_si128(_mm_aesenc_si128(vin, rk[4]), rk[5]), vin);
        uint64_t hlo = static_cast<uint64_t>(_mm_cvtsi128_si64(vh)) | 1ULL;
        uint64_t hhi = static_cast<uint64_t>(_mm_extract_epi64(vh, 1));
        uint32_t h32 = static_cast<uint32_t>((hlo ^ (hhi >> 32)) | 1ULL);
        vtc.add_hash(hlo, hhi, h32);
        return y;
    }

    inline uint64_t eval_1_fwd_only(uint64_t x) const noexcept {
        uint32_t L = static_cast<uint32_t>(x);
        uint32_t R = static_cast<uint32_t>(x >> 32);
        for (int r = 0; r < 4; ++r) {
            __m128i a1 = _mm_aesenc_si128(_mm_cvtsi32_si128(static_cast<int>(R)), rk[r]);
            uint32_t f = static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_aesenc_si128(a1, rk[(r + 1) & 3])));
            uint32_t nR = L ^ f;
            L = R;
            R = nR;
        }
        return (static_cast<uint64_t>(R) << 32) | static_cast<uint64_t>(L);
    }

    inline uint64_t eval_1_inv_vtc(uint64_t y, uint64_t& hlo_out, uint64_t& hhi_out, uint32_t& h32_out) const noexcept {
        uint32_t L = static_cast<uint32_t>(y);
        uint32_t R = static_cast<uint32_t>(y >> 32);
        for (int r = 3; r >= 0; --r) {
            __m128i a1 = _mm_aesenc_si128(_mm_cvtsi32_si128(static_cast<int>(L)), rk[r]);
            uint32_t f = static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_aesenc_si128(a1, rk[(r + 1) & 3])));
            uint32_t oldL = R ^ f;
            R = L;
            L = oldL;
        }
        uint64_t x = (static_cast<uint64_t>(R) << 32) | static_cast<uint64_t>(L);
        __m128i vin = _mm_set_epi64x(static_cast<long long>(x), static_cast<long long>(y));
        __m128i vh  = _mm_xor_si128(_mm_aesenc_si128(_mm_aesenc_si128(vin, rk[4]), rk[5]), vin);
        hlo_out = static_cast<uint64_t>(_mm_cvtsi128_si64(vh)) | 1ULL;
        hhi_out = static_cast<uint64_t>(_mm_extract_epi64(vh, 1));
        h32_out = static_cast<uint32_t>((hlo_out ^ (hhi_out >> 32)) | 1ULL);
        return x;
    }

    /* Full 32-byte key odd-forced 128b + 32b VTC hash (covers all 256 bits of Key32!) */
    inline void hash_key32(const Key32& k, uint64_t& hlo_out, uint64_t& hhi_out, uint32_t& h32_out) const noexcept {
        __m128i b0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(&k.w[0]));
        __m128i b1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(&k.w[2]));
        __m128i h0 = _mm_aesenc_si128(_mm_aesenc_si128(_mm_xor_si128(b0, rk[4]), b1), rk[5]);
        __m128i h1 = _mm_aesenc_si128(_mm_aesenc_si128(_mm_xor_si128(b1, rk[5]), b0), rk[4]);
        __m128i vh = _mm_xor_si128(_mm_xor_si128(h0, h1), _mm_xor_si128(b0, b1));
        hlo_out = static_cast<uint64_t>(_mm_cvtsi128_si64(vh)) | 1ULL;
        hhi_out = static_cast<uint64_t>(_mm_extract_epi64(vh, 1));
        h32_out = static_cast<uint32_t>(((hlo_out * 0x9E3779B97F4A7C15ULL) >> 32) ^ hhi_out) | 1u;
    }

    /* Re-keyed full-32B 64-bit universal digest for Subcase A/B 64b-header collision separation */
    inline uint64_t full_key32_digest64(const Key32& k, uint64_t extra_salt) const noexcept {
        __m128i salt = _mm_set1_epi64x(static_cast<long long>(extra_salt ^ kseed));
        __m128i b0 = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(&k.w[0])), salt);
        __m128i b1 = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(&k.w[2])), rk[3]);
        __m128i m  = _mm_aesenc_si128(_mm_aesenc_si128(b0, b1), rk[2]);
        return static_cast<uint64_t>(_mm_cvtsi128_si64(m)) ^ static_cast<uint64_t>(_mm_extract_epi64(m, 1));
    }
};

/* ============================================================================
 * 4. GF(256) (0x11B VGF2P8MULB), Pay24, AdditiveFft256, VandTables512, SSB-BM
 * ============================================================================ */
struct Gf256Tables {
    uint8_t exp[512];
    uint8_t log[256];
    uint8_t inv[256];

    Gf256Tables() noexcept {
        uint8_t x = 1;
        for (int i = 0; i < 255; ++i) {
            exp[i] = exp[i + 255] = x;
            log[x] = static_cast<uint8_t>(i);
            uint16_t x2 = static_cast<uint16_t>(x << 1) ^ ((x & 0x80u) ? 0x11Bu : 0u);
            x = static_cast<uint8_t>(x2 ^ x);
        }
        exp[510] = exp[0];
        log[0] = 0;
        inv[0] = 0;
        for (int i = 1; i < 256; ++i) inv[i] = exp[255 - log[i]];
    }

    inline uint8_t mul(uint8_t a, uint8_t b) const noexcept {
        return (a && b) ? exp[static_cast<int>(log[a]) + static_cast<int>(log[b])] : 0u;
    }
};
inline const Gf256Tables G256;

static inline uint64_t gf256_scale_u56(uint64_t val56, uint8_t c) noexcept {
    __m128i v  = _mm_cvtsi64_si128(static_cast<long long>(val56));
    __m128i vc = _mm_set1_epi8(static_cast<char>(c));
    return static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_gf2p8mul_epi8(v, vc)));
}

struct alignas(32) Pay24 {
    uint64_t w[4]; // w[0..2] = 24B payload, w[3] = auxiliary scratch / ker_mask
};
static_assert(sizeof(Pay24) == 32, "Pay24 == 32B");

static inline void xor_pay24(Pay24& dst, const Pay24& src) noexcept {
    _mm256_store_si256(reinterpret_cast<__m256i*>(&dst),
        _mm256_xor_si256(_mm256_load_si256(reinterpret_cast<const __m256i*>(&dst)),
                         _mm256_load_si256(reinterpret_cast<const __m256i*>(&src))));
}
static inline void fmadd_gf256_pay24(Pay24& dst, const Pay24& src, uint8_t c) noexcept {
    _mm256_store_si256(reinterpret_cast<__m256i*>(&dst),
        _mm256_xor_si256(_mm256_load_si256(reinterpret_cast<const __m256i*>(&dst)),
                         _mm256_gf2p8mul_epi8(_mm256_load_si256(reinterpret_cast<const __m256i*>(&src)),
                                              _mm256_set1_epi8(static_cast<char>(c)))));
}
static inline void scale_gf256_pay24(Pay24& dst, uint8_t c) noexcept {
    _mm256_store_si256(reinterpret_cast<__m256i*>(&dst),
        _mm256_gf2p8mul_epi8(_mm256_load_si256(reinterpret_cast<const __m256i*>(&dst)),
                             _mm256_set1_epi8(static_cast<char>(c))));
}
static inline bool eq_pay24(const Pay24& a, const Pay24& b) noexcept {
    return a.w[0] == b.w[0] && a.w[1] == b.w[1] && a.w[2] == b.w[2];
}

struct AdditiveFft256 {
    uint8_t skew[8][256];
    alignas(64) uint8_t basis_eval[256][256];

    AdditiveFft256() noexcept {
        uint8_t W[8][256];
        for (int x = 0; x < 256; ++x) W[0][x] = static_cast<uint8_t>(x);
        for (int k = 1; k < 8; ++k) {
            uint8_t inv_sk = G256.inv[W[k - 1][1u << (k - 1)]];
            for (int x = 0; x < 256; ++x) {
                uint8_t nx = G256.mul(W[k - 1][x], inv_sk);
                W[k][x] = G256.mul(nx, nx) ^ nx;
            }
        }
        for (int k = 0; k < 8; ++k) {
            uint8_t inv_d = G256.inv[W[k][1u << k]];
            for (int x = 0; x < 256; ++x) {
                W[k][x] = G256.mul(W[k][x], inv_d);
                skew[k][x] = W[k][x];
            }
        }
        for (int x = 0; x < 256; ++x) {
            basis_eval[x][0] = 1;
            for (int j = 1; j < 256; ++j) {
                int lsb = __builtin_ctz(static_cast<unsigned>(j));
                basis_eval[x][j] = G256.mul(basis_eval[x][j ^ (1 << lsb)], W[lsb][x]);
            }
        }
    }

    inline void fwd_pay24(Pay24 a[256]) const noexcept {
        for (int k = 7; k >= 0; --k) {
            int half = 1 << k, step = half << 1;
            for (int base = 0; base < 256; base += step) {
                __m256i vw = _mm256_set1_epi8(static_cast<char>(skew[k][base]));
                for (int i = 0; i < half; ++i) {
                    __m256i lo = _mm256_load_si256(reinterpret_cast<const __m256i*>(&a[base + i]));
                    __m256i hi = _mm256_load_si256(reinterpret_cast<const __m256i*>(&a[base + i + half]));
                    __m256i e0 = _mm256_xor_si256(lo, _mm256_gf2p8mul_epi8(hi, vw));
                    _mm256_store_si256(reinterpret_cast<__m256i*>(&a[base + i]), e0);
                    _mm256_store_si256(reinterpret_cast<__m256i*>(&a[base + i + half]), _mm256_xor_si256(e0, hi));
                }
            }
        }
    }

    inline void inv_pay24(Pay24 a[256]) const noexcept {
        for (int k = 0; k < 8; ++k) {
            int half = 1 << k, step = half << 1;
            for (int base = 0; base < 256; base += step) {
                __m256i vw = _mm256_set1_epi8(static_cast<char>(skew[k][base]));
                for (int i = 0; i < half; ++i) {
                    __m256i e0 = _mm256_load_si256(reinterpret_cast<const __m256i*>(&a[base + i]));
                    __m256i e1 = _mm256_load_si256(reinterpret_cast<const __m256i*>(&a[base + i + half]));
                    __m256i hi = _mm256_xor_si256(e0, e1);
                    _mm256_store_si256(reinterpret_cast<__m256i*>(&a[base + i]),
                                       _mm256_xor_si256(e0, _mm256_gf2p8mul_epi8(hi, vw)));
                    _mm256_store_si256(reinterpret_cast<__m256i*>(&a[base + i + half]), hi);
                }
            }
        }
    }
};
inline const AdditiveFft256 AFFT256;

/* Precomputed 512-bit Extended RS(256) Vandermonde table (points x_0..x_254 = exp[0..254], x_255 = 0!) */
struct VandTables512 {
    alignas(64) __m512i vrow[256][32]; // 256 * 32 * 64B = 512 KiB (8 broadcast qwords per %zmm for 7B moments)
    alignas(64) __m512i vrow1[256][4]; // 256 *  4 * 64B =  64 KiB (64 packed byte-powers per %zmm for 1B Stage-1!)
    uint8_t pt[256];                   // pt[0..254] = G256.exp[0..254], pt[255] = 0

    VandTables512() noexcept {
        for (uint32_t u = 0; u < 256; ++u) {
            uint8_t x = (u < 255u) ? G256.exp[u] : 0u;
            pt[u] = x;
            uint8_t cur = 1u;
            for (uint32_t blk = 0; blk < 32; ++blk) {
                uint64_t lanes[8];
                for (uint32_t k = 0; k < 8; ++k) {
                    lanes[k] = 0x0101010101010101ULL * static_cast<uint64_t>(cur);
                    cur = G256.mul(cur, x);
                }
                vrow[u][blk] = _mm512_loadu_si512(lanes);
            }
            uint8_t p1 = 1u;
            for (uint32_t b1 = 0; b1 < 4; ++b1) {
                uint8_t bytes64[64];
                for (uint32_t j = 0; j < 64; ++j) {
                    bytes64[j] = p1;
                    p1 = G256.mul(p1, x);
                }
                vrow1[u][b1] = _mm512_loadu_si512(bytes64);
            }
        }
    }
};
inline const VandTables512 VT512;

/* Extended RS(256) 8-lane VGF2P8MULB encoder (supports all 256 buckets u = 0..255!) */
static inline void irs_encode_layer256(const uint64_t S_col[256], uint32_t m, uint64_t* out_sig) noexcept {
    if (m == 0) return;
    const uint32_t nblk = (m + 7u) >> 3;
    alignas(64) __m512i acc[32];
    for (uint32_t b = 0; b < nblk; ++b) acc[b] = _mm512_setzero_si512();
    for (uint32_t u = 0; u < 256; ++u) {
        const uint64_t val = S_col[u];
        if (val == 0ULL) continue;
        const __m512i vval = _mm512_set1_epi64(static_cast<long long>(val));
        const __m512i* vr = VT512.vrow[u];
        for (uint32_t b = 0; b < nblk; ++b) {
            acc[b] = _mm512_xor_si512(acc[b], _mm512_gf2p8mul_epi8(vval, vr[b]));
        }
    }
    alignas(64) uint64_t tmp[256];
    for (uint32_t b = 0; b < nblk; ++b) _mm512_store_si512(tmp + 8 * b, acc[b]);
    std::memcpy(out_sig, tmp, m * sizeof(uint64_t));
}

/* 1-byte GF(256) Extended RS(256) 64-lane %zmm VGF2P8MULB encoder for SLPB-8 Stage 1 */
static inline void irs1_encode_layer256(const uint8_t S_col[256], uint32_t m, uint8_t* out_sig) noexcept {
    if (m == 0) return;
    const uint32_t nblk = (m + 63u) >> 6;
    __m512i acc0 = _mm512_setzero_si512(), acc1 = acc0, acc2 = acc0, acc3 = acc0;
    for (uint32_t u = 0; u < 256; ++u) {
        uint8_t val = S_col[u];
        if (!val) continue;
        __m512i vv = _mm512_set1_epi8(static_cast<char>(val));
        const __m512i* vr = VT512.vrow1[u];
        acc0 = _mm512_xor_si512(acc0, _mm512_gf2p8mul_epi8(vv, vr[0]));
        if (nblk > 1u) acc1 = _mm512_xor_si512(acc1, _mm512_gf2p8mul_epi8(vv, vr[1]));
        if (nblk > 2u) acc2 = _mm512_xor_si512(acc2, _mm512_gf2p8mul_epi8(vv, vr[2]));
        if (nblk > 3u) acc3 = _mm512_xor_si512(acc3, _mm512_gf2p8mul_epi8(vv, vr[3]));
    }
    alignas(64) uint8_t tmp[256];
    _mm512_store_si512(tmp + 0,   acc0);
    if (nblk > 1u) _mm512_store_si512(tmp + 64,  acc1);
    if (nblk > 2u) _mm512_store_si512(tmp + 128, acc2);
    if (nblk > 3u) _mm512_store_si512(tmp + 192, acc3);
    std::memcpy(out_sig, tmp, m);
}

/* Collaborative Multi-Sequence Berlekamp-Massey in AVX-512 VGF2P8MULB (L in {1, 6, 7}) */
static inline int ssb_bm_avx512(const uint8_t St_lanes[][256], int L, int dm, uint8_t Lambda[256]) noexcept {
    alignas(64) uint8_t Srev[8][512];
    for (int l = 0; l < L; ++l) {
        std::memset(Srev[l], 0, 512);
        for (int t = 0; t < dm; ++t) Srev[l][256 + (dm - 1 - t)] = St_lanes[l][t];
    }

    alignas(64) uint8_t Lam[256] = {};
    Lam[0] = 1;
    int L_cur = 0;
    int Lam_deg = 0;

    alignas(64) uint8_t B_poly[8][256];
    uint8_t B_has[8]  = {};
    int     B_len[8]  = {};
    int     B_deg[8]  = {};
    int     B_r[8]    = {};
    uint8_t B_disc[8] = {};

    for (int r = 0; r < dm; ++r) {
        const int base = 256 + (dm - 1 - r);
        for (int l = 0; l < L; ++l) {
            const int lim = std::min(Lam_deg, r);
            uint8_t disc = 0;
            const uint8_t* sp = Srev[l] + base;
            if (lim < 32) {
                __m256i va = _mm256_load_si256(reinterpret_cast<const __m256i*>(Lam));
                __m256i vb = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(sp));
                __mmask32 msk = (lim == 31) ? 0xFFFFFFFFu : ((1u << (lim + 1)) - 1u);
                __m256i vp = _mm256_maskz_gf2p8mul_epi8(msk, va, vb);
                __m128i x128 = _mm_xor_si128(_mm256_castsi256_si128(vp), _mm256_extracti128_si256(vp, 1));
                uint64_t x64 = static_cast<uint64_t>(_mm_cvtsi128_si64(x128)) ^
                               static_cast<uint64_t>(_mm_extract_epi64(x128, 1));
                x64 ^= x64 >> 32; x64 ^= x64 >> 16; x64 ^= x64 >> 8;
                disc = static_cast<uint8_t>(x64 & 0xFFu);
            } else {
                __m512i acc = _mm512_setzero_si512();
                int j = 0;
                for (; j + 64 <= lim + 1; j += 64) {
                    acc = _mm512_xor_si512(acc, _mm512_gf2p8mul_epi8(
                        _mm512_load_si512(Lam + j), _mm512_loadu_si512(sp + j)));
                }
                int rem = (lim + 1) - j;
                if (rem > 0) {
                    __mmask64 msk = (rem == 64) ? ~0ULL : ((1ULL << rem) - 1ULL);
                    acc = _mm512_xor_si512(acc, _mm512_maskz_gf2p8mul_epi8(
                        msk, _mm512_load_si512(Lam + j), _mm512_loadu_si512(sp + j)));
                }
                __m256i x256 = _mm256_xor_si256(_mm512_castsi512_si256(acc), _mm512_extracti64x4_epi64(acc, 1));
                __m128i x128 = _mm_xor_si128(_mm256_castsi256_si128(x256), _mm256_extracti128_si256(x256, 1));
                uint64_t x64 = static_cast<uint64_t>(_mm_cvtsi128_si64(x128)) ^
                               static_cast<uint64_t>(_mm_extract_epi64(x128, 1));
                x64 ^= x64 >> 32; x64 ^= x64 >> 16; x64 ^= x64 >> 8;
                disc = static_cast<uint8_t>(x64 & 0xFFu);
            }
            if (disc == 0) continue;

            if (!B_has[l]) {
                std::memcpy(B_poly[l], Lam, static_cast<size_t>(Lam_deg + 1));
                B_deg[l]  = Lam_deg;
                B_len[l]  = L_cur;
                B_r[l]    = r;
                B_disc[l] = disc;
                B_has[l]  = 1;
                if (r + 1 > L_cur) L_cur = r + 1;
            } else {
                const int shift = r - B_r[l];
                const uint8_t coef = G256.mul(disc, G256.inv[B_disc[l]]);
                const int cand_len = shift + B_len[l];
                const int new_deg_cand = shift + B_deg[l];
                if (new_deg_cand >= 256) return -1;

                alignas(64) uint8_t old_Lam[256];
                const int old_deg = Lam_deg;
                const int old_L = L_cur;
                if (cand_len > L_cur) std::memcpy(old_Lam, Lam, static_cast<size_t>(old_deg + 1));

                const __m512i vc = _mm512_set1_epi8(static_cast<char>(coef));
                int blen = B_deg[l] + 1;
                int j = 0;
                for (; j + 64 <= blen; j += 64) {
                    __m512i dst = _mm512_loadu_si512(Lam + shift + j);
                    __m512i bv  = _mm512_load_si512(B_poly[l] + j);
                    _mm512_storeu_si512(Lam + shift + j, _mm512_xor_si512(dst, _mm512_gf2p8mul_epi8(bv, vc)));
                }
                int rem = blen - j;
                if (rem > 0) {
                    __mmask64 msk = (rem == 64) ? ~0ULL : ((1ULL << rem) - 1ULL);
                    __m512i dst = _mm512_maskz_loadu_epi8(msk, Lam + shift + j);
                    __m512i bv  = _mm512_maskz_loadu_epi8(msk, B_poly[l] + j);
                    _mm512_mask_storeu_epi8(Lam + shift + j, msk, _mm512_xor_si512(dst, _mm512_gf2p8mul_epi8(bv, vc)));
                }
                if (new_deg_cand > Lam_deg) Lam_deg = new_deg_cand;
                while (Lam_deg > 0 && Lam[Lam_deg] == 0) --Lam_deg;

                if (cand_len > L_cur) {
                    std::memcpy(B_poly[l], old_Lam, static_cast<size_t>(old_deg + 1));
                    B_deg[l]  = old_deg;
                    B_len[l]  = old_L;
                    B_r[l]    = r;
                    B_disc[l] = disc;
                    L_cur     = cand_len;
                }
            }
        }
    }
    std::memcpy(Lambda, Lam, static_cast<size_t>(Lam_deg + 1));
    return Lam_deg;
}

/* Extended RS(256) Decoder (supports ALL 256 positions u=0..255, including x_255 == 0!)
 *   Note on x_255 == 0: x_255^0 = 1 (contributes ONLY to Sig[0]!) and x_255^r = 0 for all r >= 1!
 *   So shifting to Sig[1 .. m-1] completely removes u=255 during nonzero locator search, and at the end
 *   out_D[255] = Sig[0] ^ sum_{u < 255} out_D[u] whenever u=255 is active (or checks Sig[0] == sum if inactive)! */
template <int LANES>
static inline bool irs_decode_layer256_ssb(
    const uint64_t* Sig, uint32_t m,
    const uint32_t* known_e, uint32_t ke,
    const uint32_t* cand_u, uint32_t nc,
    uint64_t out_D[256]) noexcept
{
    static_assert(LANES >= 1 && LANES <= 7, "LANES in 1..7");
    const uint64_t lane_mask = (LANES == 8) ? ~0ULL : ((1ULL << (8 * LANES)) - 1ULL);
    std::memset(out_D, 0, 256 * sizeof(uint64_t));
    if (m == 0) return (ke == 0);
    if (m == 256) {
        // Full 256-row dense Extended RS(256): exact %zmm DFT_255 inverse for all 256 positions!
        // sum_{r=1..255} Sig[r] * (exp[w])^r == irs_encode([Sig[255], Sig[1..254], 0], 255)[w] at w = (255 - u) % 255!
        uint64_t sum_nz = 0ULL;
        if constexpr (LANES == 1) {
            uint8_t in1[256] = {};
            in1[0] = static_cast<uint8_t>(Sig[255] & 0xFFULL);
            for (uint32_t r = 1; r < 255u; ++r) in1[r] = static_cast<uint8_t>(Sig[r] & 0xFFULL);
            uint8_t dft1[256] = {};
            irs1_encode_layer256(in1, 255u, dft1);
            for (uint32_t u = 0; u < 255u; ++u) {
                uint64_t v = dft1[(255u - u) % 255u];
                out_D[u] = v;
                sum_nz ^= v;
            }
        } else {
            uint64_t in64[256] = {};
            in64[0] = Sig[255] & lane_mask;
            for (uint32_t r = 1; r < 255u; ++r) in64[r] = Sig[r] & lane_mask;
            uint64_t dft64[256] = {};
            irs_encode_layer256(in64, 255u, dft64);
            for (uint32_t u = 0; u < 255u; ++u) {
                uint64_t v = dft64[(255u - u) % 255u] & lane_mask;
                out_D[u] = v;
                sum_nz ^= v;
            }
        }
        out_D[255] = (Sig[0] & lane_mask) ^ sum_nz;
        return true;
    }

    // Separate u == 255 (x_255 = 0) from nonzero evaluation points u in [0..254]!
    bool ke_has_255 = false, cand_has_255 = false;
    uint32_t ke_nz[256], cand_nz[256];
    uint32_t n_ke_nz = 0, n_cand_nz = 0;
    for (uint32_t i = 0; i < ke; ++i) {
        if (known_e[i] == 255u) ke_has_255 = true;
        else ke_nz[n_ke_nz++] = known_e[i];
    }
    for (uint32_t i = 0; i < nc; ++i) {
        if (cand_u[i] == 255u) cand_has_255 = true;
        else cand_nz[n_cand_nz++] = cand_u[i];
    }

    // Exact Extended-RS(256) MDS two-attempt solver:
    //   - If ke_has_255 == true: drop_r0 = true uses m_wk = m - 1 on n_ke_nz = ke - 1 (dm = m - ke, 0 checks lost!).
    //   - If ke_has_255 == false: try drop_r0 = false FIRST (full m_wk = m checks when D[255] == 0, covering m=1/ke=1
    //     and m=64/ke+2e=64 with 0 checks lost!) and verify all m syndrome rows; if D[255] != 0 (unknown error at 255),
    //     fall back to drop_r0 = true (which only needs ke + 2*e_nz <= m - 1, always satisfied when ke + 2*(1+e_nz) <= m!).
    auto try_solve = [&](bool drop_r0) noexcept -> bool {
        std::memset(out_D, 0, 256 * sizeof(uint64_t));
        const uint64_t* Sig_wk = drop_r0 ? (Sig + 1) : Sig;
        const uint32_t  m_wk   = drop_r0 ? (m - 1u)  : m;
        if (n_ke_nz > m_wk) return false;

        alignas(64) uint8_t Gamma[320] = {1};
        for (uint32_t idx = 0; idx < n_ke_nz; ++idx) {
            const __m256i vxu = _mm256_set1_epi8(static_cast<char>(G256.exp[ke_nz[idx]]));
            const uint32_t n32 = (idx + 32u) >> 5;
            __m256i prev[10];
            for (uint32_t b = 0; b < n32; ++b) prev[b] = _mm256_load_si256(reinterpret_cast<const __m256i*>(Gamma + 32 * b));
            for (uint32_t b = 0; b < n32; ++b) {
                __m256i dst = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(Gamma + 1 + 32 * b));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(Gamma + 1 + 32 * b),
                                    _mm256_xor_si256(dst, _mm256_gf2p8mul_epi8(prev[b], vxu)));
            }
        }

        const uint32_t dm = m_wk - n_ke_nz;
        alignas(64) uint64_t St[264] = {};
        uint64_t st_or = 0ULL;
        if (dm > 0) {
            const uint32_t nblk = (dm + 7u) >> 3;
            __m512i vacc[33];
            for (uint32_t b = 0; b < nblk; ++b) vacc[b] = _mm512_setzero_si512();
            for (uint32_t i = 0; i <= n_ke_nz; ++i) {
                if (!Gamma[i]) continue;
                const __m512i vg = _mm512_set1_epi8(static_cast<char>(Gamma[i]));
                const uint64_t* sp = Sig_wk + (n_ke_nz - i);
                for (uint32_t b = 0; b < nblk; ++b) {
                    __m512i vs = _mm512_loadu_si512(sp + 8 * b);
                    vacc[b] = _mm512_xor_si512(vacc[b], _mm512_gf2p8mul_epi8(vs, vg));
                }
            }
            for (uint32_t b = 0; b < nblk; ++b) _mm512_store_si512(St + 8 * b, vacc[b]);
            for (uint32_t t = 0; t < dm; ++t) {
                St[t] &= lane_mask;
                st_or |= St[t];
            }
        }

        uint8_t Lambda[256] = {1};
        uint32_t deg_L = 0;
        uint32_t ue_locs[256];
        uint32_t n_ue = 0;

        if (st_or != 0ULL) {
            if (dm < 2u || n_cand_nz == 0u) return false;
            alignas(64) uint8_t St_lanes[8][256];
            for (uint32_t t = 0; t < dm; ++t) {
                uint64_t w = St[t];
                for (int l = 0; l < LANES; ++l) St_lanes[l][t] = static_cast<uint8_t>((w >> (8 * l)) & 0xFFu);
            }
            int dl = ssb_bm_avx512(St_lanes, LANES, static_cast<int>(dm), Lambda);
            if (dl <= 0) return false;
            if (LANES == 1 && 2 * dl > static_cast<int>(dm)) return false;
            if (dl >= static_cast<int>(dm)) return false;
            deg_L = static_cast<uint32_t>(dl);

            for (uint32_t i = 0; i < n_cand_nz; ++i) {
                uint32_t u = cand_nz[i];
                uint8_t xinv = G256.exp[(255u - u) % 255u];
                uint8_t acc = Lambda[deg_L];
                for (int j = static_cast<int>(deg_L) - 1; j >= 0; --j) acc = G256.mul(acc, xinv) ^ Lambda[j];
                if (acc == 0) ue_locs[n_ue++] = u;
            }
            if (n_ue != deg_L) return false;
        }

        const uint32_t A = n_ke_nz + n_ue;
        uint64_t sum_nz = 0ULL;
        if (A > 0) {
            if (A > m_wk) return false;
            alignas(64) uint8_t Psi[320] = {};
            std::memcpy(Psi, Gamma, n_ke_nz + 1);
            for (uint32_t idx = 0; idx < n_ue; ++idx) {
                const __m256i vxu = _mm256_set1_epi8(static_cast<char>(G256.exp[ue_locs[idx]]));
                const uint32_t deg_cur = n_ke_nz + idx;
                const uint32_t n32 = (deg_cur + 32u) >> 5;
                __m256i prev[10];
                for (uint32_t b = 0; b < n32; ++b) prev[b] = _mm256_load_si256(reinterpret_cast<const __m256i*>(Psi + 32 * b));
                for (uint32_t b = 0; b < n32; ++b) {
                    __m256i dst = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(Psi + 1 + 32 * b));
                    _mm256_storeu_si256(reinterpret_cast<__m256i*>(Psi + 1 + 32 * b),
                                        _mm256_xor_si256(dst, _mm256_gf2p8mul_epi8(prev[b], vxu)));
                }
            }

            alignas(64) uint64_t Omega[264] = {};
            const uint32_t nblk = (A + 7u) >> 3;
            __m512i vacc[33];
            for (uint32_t b = 0; b < nblk; ++b) vacc[b] = _mm512_setzero_si512();
            alignas(64) uint64_t Sig_pad[528] = {};
            std::memcpy(Sig_pad + 256, Sig_wk, A * sizeof(uint64_t));
            for (uint32_t i = 0; i < A; ++i) {
                if (!Psi[i]) continue;
                const __m512i vp = _mm512_set1_epi8(static_cast<char>(Psi[i]));
                const uint64_t* sp = Sig_pad + 256 - i;
                for (uint32_t b = 0; b < nblk; ++b) {
                    vacc[b] = _mm512_xor_si512(vacc[b], _mm512_gf2p8mul_epi8(_mm512_loadu_si512(sp + 8 * b), vp));
                }
            }
            for (uint32_t b = 0; b < nblk; ++b) _mm512_store_si512(Omega + 8 * b, vacc[b]);
            for (uint32_t t = 0; t < A; ++t) Omega[t] &= lane_mask;

            uint32_t all_u[255];
            for (uint32_t i = 0; i < n_ke_nz; ++i) all_u[i] = ke_nz[i];
            for (uint32_t i = 0; i < n_ue; ++i) all_u[n_ke_nz + i] = ue_locs[i];

            uint8_t Psi_d[320] = {};
            for (uint32_t i = 1; i <= A; i += 2) Psi_d[i - 1] = Psi[i];

            for (uint32_t idx = 0; idx < A; ++idx) {
                uint32_t u = all_u[idx];
                uint8_t xinv = G256.exp[(255u - u) % 255u];
                uint64_t num = Omega[A - 1];
                for (int j = static_cast<int>(A) - 2; j >= 0; --j) num = gf256_scale_u56(num, xinv) ^ Omega[j];
                uint8_t den = Psi_d[A - 1];
                for (int j = static_cast<int>(A) - 2; j >= 0; --j) den = G256.mul(den, xinv) ^ Psi_d[j];
                if (!den) return false;
                uint8_t scale = drop_r0 ? G256.inv[den] : G256.mul(G256.exp[u], G256.inv[den]);
                uint64_t val = gf256_scale_u56(num, scale) & lane_mask;
                out_D[u] = val;
                sum_nz ^= val;
            }
        }

        if (drop_r0) {
            out_D[255] = (Sig[0] & lane_mask) ^ sum_nz;
        } else {
            if (((Sig[0] & lane_mask) ^ sum_nz) != 0ULL) return false;
        }

        // Exact full-syndrome check across all m rows (eliminates any false BM/Forney solve!)
        uint64_t chk_sig[256];
        irs_encode_layer256(out_D, m, chk_sig);
        for (uint32_t r = 0; r < m; ++r) {
            if (((chk_sig[r] ^ Sig[r]) & lane_mask) != 0ULL) return false;
        }
        return true;
    };

    if (ke_has_255) {
        return try_solve(true);
    }
    if (try_solve(false)) {
        return true;
    }
    if (cand_has_255 && m >= 2u) {
        return try_solve(true);
    }
    return false;
}

/* ============================================================================
 * 5. GF(2^64) (0x1B VPCLMULQDQ + GFNI Frobenius) & Zero-Alloc PinSketch-32
 * ============================================================================ */
static inline __m512i gf64_vlut_512() noexcept {
    return _mm512_broadcast_i32x4(_mm_setr_epi8(
        0x00, 0x1B, 0x2D, 0x36, 0x5A, 0x41, 0x77, 0x6C,
        0, 0, 0, 0, 0, 0, 0, 0));
}

static inline __m512i gf64_mul_512(__m512i va, __m512i vb, __m512i vlut) noexcept {
    const __m512i p0   = _mm512_clmulepi64_epi128(va, vb, 0x00);
    const __m512i p1   = _mm512_clmulepi64_epi128(va, vb, 0x11);
    const __m512i L    = _mm512_unpacklo_epi64(p0, p1);
    const __m512i H    = _mm512_unpackhi_epi64(p0, p1);
    const __m512i q    = _mm512_xor_si512(H, _mm512_slli_epi64(H, 1));
    const __m512i corr = _mm512_shuffle_epi8(vlut, _mm512_srli_epi64(H, 60));
    const __m512i lc   = _mm512_xor_si512(L, corr);
    return _mm512_ternarylogic_epi64(lc, q, _mm512_slli_epi64(q, 3), 0x96);
}

static inline uint64_t gf64_mul(uint64_t a, uint64_t b) noexcept {
    const __m128i va = _mm_cvtsi64_si128(static_cast<long long>(a));
    const __m128i vb = _mm_cvtsi64_si128(static_cast<long long>(b));
    const __m128i p  = _mm_clmulepi64_si128(va, vb, 0x00);
    const uint64_t L = static_cast<uint64_t>(_mm_cvtsi128_si64(p));
    const uint64_t H = static_cast<uint64_t>(_mm_extract_epi64(p, 1));
    static constexpr uint8_t kLut[16] = {0x00,0x1B,0x2D,0x36,0x5A,0x41,0x77,0x6C,0,0,0,0,0,0,0,0};
    const uint64_t q = H ^ (H << 1);
    return L ^ static_cast<uint64_t>(kLut[H >> 60]) ^ q ^ (q << 3);
}

static inline uint64_t gf64_sqr(uint64_t a) noexcept { return gf64_mul(a, a); }

static inline uint64_t gf64_inv(uint64_t a) noexcept {
    if (a == 0ULL) return 0ULL;
    uint64_t x2 = gf64_mul(gf64_sqr(a), a);
    uint64_t t = x2; for (int i = 0; i < 2; ++i) t = gf64_sqr(t);
    uint64_t x4 = gf64_mul(t, x2);
    t = x4; for (int i = 0; i < 4; ++i) t = gf64_sqr(t);
    uint64_t x8 = gf64_mul(t, x4);
    t = x8; for (int i = 0; i < 8; ++i) t = gf64_sqr(t);
    uint64_t x16 = gf64_mul(t, x8);
    t = x16; for (int i = 0; i < 16; ++i) t = gf64_sqr(t);
    uint64_t x32 = gf64_mul(t, x16);
    uint64_t x3 = gf64_mul(gf64_sqr(x2), a);
    t = x4; for (int i = 0; i < 3; ++i) t = gf64_sqr(t); uint64_t x7 = gf64_mul(t, x3);
    t = x8; for (int i = 0; i < 7; ++i) t = gf64_sqr(t); uint64_t x15 = gf64_mul(t, x7);
    t = x16; for (int i = 0; i < 15; ++i) t = gf64_sqr(t); uint64_t x31 = gf64_mul(t, x15);
    t = x32; for (int i = 0; i < 31; ++i) t = gf64_sqr(t); uint64_t x63 = gf64_mul(t, x31);
    return gf64_sqr(x63);
}

struct alignas(64) GfniLinear64 {
    __m512i mat[8];
    void build(const uint64_t img[64]) noexcept {
        for (int c = 0; c < 8; ++c) {
            uint64_t lanes[8];
            for (int r = 0; r < 8; ++r) {
                uint8_t rows[8] = {0};
                for (int in_b = 0; in_b < 8; ++in_b) {
                    uint8_t out_byte = static_cast<uint8_t>((img[8 * c + in_b] >> (8 * r)) & 0xFFu);
                    for (int out_b = 0; out_b < 8; ++out_b) {
                        if ((out_byte >> out_b) & 1u) rows[7 - out_b] |= static_cast<uint8_t>(1u << in_b);
                    }
                }
                uint64_t q = 0;
                for (int j = 0; j < 8; ++j) q |= (static_cast<uint64_t>(rows[j]) << (8 * j));
                lanes[r] = q;
            }
            mat[c] = _mm512_loadu_si512(lanes);
        }
    }
    inline __m512i apply_8x512(__m512i vx) const noexcept {
        const __m512i idx_t = _mm512_set_epi8(
            63,55,47,39,31,23,15,7,  62,54,46,38,30,22,14,6,
            61,53,45,37,29,21,13,5,  60,52,44,36,28,20,12,4,
            59,51,43,35,27,19,11,3,  58,50,42,34,26,18,10,2,
            57,49,41,33,25,17, 9,1,  56,48,40,32,24,16, 8,0);
        __m512i planes = _mm512_permutexvar_epi8(idx_t, vx);
        __m512i acc = _mm512_gf2p8affine_epi64_epi8(_mm512_permutexvar_epi64(_mm512_set1_epi64(0), planes), mat[0], 0);
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_permutexvar_epi64(_mm512_set1_epi64(1), planes), mat[1], 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_permutexvar_epi64(_mm512_set1_epi64(2), planes), mat[2], 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_permutexvar_epi64(_mm512_set1_epi64(3), planes), mat[3], 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_permutexvar_epi64(_mm512_set1_epi64(4), planes), mat[4], 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_permutexvar_epi64(_mm512_set1_epi64(5), planes), mat[5], 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_permutexvar_epi64(_mm512_set1_epi64(6), planes), mat[6], 0));
        acc = _mm512_xor_si512(acc, _mm512_gf2p8affine_epi64_epi8(_mm512_permutexvar_epi64(_mm512_set1_epi64(7), planes), mat[7], 0));
        return _mm512_permutexvar_epi8(idx_t, acc);
    }
};

struct Gf64FrobTables {
    GfniLinear64 f1, f3, f7, f15, f31;
    Gf64FrobTables() noexcept {
        auto build_k = [](GfniLinear64& dst, int k) {
            uint64_t img[64];
            for (int i = 0; i < 64; ++i) {
                uint64_t x = 1ULL << i;
                for (int s = 0; s < k; ++s) x = gf64_sqr(x);
                img[i] = x;
            }
            dst.build(img);
        };
        build_k(f1, 1); build_k(f3, 3); build_k(f7, 7); build_k(f15, 15); build_k(f31, 31);
    }
};
inline const Gf64FrobTables G64F;

static inline __m512i gf64_inv_gfni_8x512(__m512i a1) noexcept {
    const __m512i vlut = gf64_vlut_512();
    const __m512i a2  = gf64_mul_512(G64F.f1.apply_8x512(a1), a1, vlut);
    const __m512i a3  = gf64_mul_512(G64F.f1.apply_8x512(a2), a1, vlut);
    const __m512i a6  = gf64_mul_512(G64F.f3.apply_8x512(a3), a3, vlut);
    const __m512i a7  = gf64_mul_512(G64F.f1.apply_8x512(a6), a1, vlut);
    const __m512i a14 = gf64_mul_512(G64F.f7.apply_8x512(a7), a7, vlut);
    const __m512i a15 = gf64_mul_512(G64F.f1.apply_8x512(a14), a1, vlut);
    const __m512i a30 = gf64_mul_512(G64F.f15.apply_8x512(a15), a15, vlut);
    const __m512i a31 = gf64_mul_512(G64F.f1.apply_8x512(a30), a1, vlut);
    const __m512i a62 = gf64_mul_512(G64F.f31.apply_8x512(a31), a31, vlut);
    const __m512i a63 = gf64_mul_512(G64F.f1.apply_8x512(a62), a1, vlut);
    return G64F.f1.apply_8x512(a63);
}

/* Zero-Allocation GF(2^64) PinSketch Decoder (cap <= 32, handles y == 0 via expected_parity!) */
struct Poly33 {
    int deg;
    uint64_t c[34];
};
static inline void p64_norm(Poly33& p) noexcept {
    while (p.deg > 0 && p.c[p.deg] == 0ULL) --p.deg;
}
static inline void p64_monic(Poly33& p) noexcept {
    p64_norm(p);
    if (p.c[p.deg] != 1ULL && p.c[p.deg] != 0ULL) {
        uint64_t iv = gf64_inv(p.c[p.deg]);
        for (int i = 0; i <= p.deg; ++i) p.c[i] = gf64_mul(p.c[i], iv);
    }
}
static inline Poly33 p64_mod(Poly33 a, const Poly33& b) noexcept {
    while (a.deg >= b.deg && !(a.deg == 0 && a.c[0] == 0ULL)) {
        uint64_t lead = a.c[a.deg];
        int sh = a.deg - b.deg;
        for (int i = 0; i <= b.deg; ++i) a.c[i + sh] ^= gf64_mul(lead, b.c[i]);
        p64_norm(a);
    }
    return a;
}
static inline Poly33 p64_gcd(Poly33 a, Poly33 b) noexcept {
    p64_monic(a); p64_monic(b);
    while (!(b.deg == 0 && b.c[0] == 0ULL)) {
        Poly33 r = p64_mod(a, b);
        a = b;
        b = r;
        if (!(b.deg == 0 && b.c[0] == 0ULL)) p64_monic(b);
    }
    return a;
}
static inline Poly33 p64_div(Poly33 a, const Poly33& b) noexcept {
    Poly33 q{};
    q.deg = std::max(0, a.deg - b.deg);
    while (a.deg >= b.deg && !(a.deg == 0 && a.c[0] == 0ULL)) {
        uint64_t lead = a.c[a.deg];
        int sh = a.deg - b.deg;
        q.c[sh] = lead;
        for (int i = 0; i <= b.deg; ++i) a.c[i + sh] ^= gf64_mul(lead, b.c[i]);
        p64_norm(a);
    }
    p64_norm(q);
    return q;
}
static inline Poly33 p64_sqr_mod(const Poly33& a, const Poly33& f) noexcept {
    uint64_t tmp[68] = {};
    for (int i = 0; i <= a.deg; ++i) tmp[2 * i] = gf64_sqr(a.c[i]);
    int d = 2 * a.deg;
    while (d >= f.deg) {
        uint64_t lead = tmp[d];
        if (lead) {
            int sh = d - f.deg;
            for (int i = 0; i <= f.deg; ++i) tmp[i + sh] ^= gf64_mul(lead, f.c[i]);
        }
        --d;
    }
    Poly33 res{};
    res.deg = std::max(0, f.deg - 1);
    for (int i = 0; i <= res.deg; ++i) res.c[i] = tmp[i];
    p64_norm(res);
    return res;
}
static inline bool p64_factor(const Poly33& f, uint64_t* out, int& pos, uint64_t& rng) noexcept {
    if (f.deg <= 0) return true;
    if (f.deg == 1) {
        if (f.c[0] == 0ULL) return false;
        out[pos++] = f.c[0];
        return true;
    }
    // Check X^{2^64} == X mod f first on top-level call by caller, or bounded trace split (<= 128 tries)
    for (int tries = 0; tries < 128; ++tries) {
        uint64_t rnd = splitmix64(rng);
        if (!rnd) continue;
        Poly33 cur{}; cur.deg = 1; cur.c[1] = rnd;
        Poly33 tr = cur;
        for (int i = 1; i < 64; ++i) {
            cur = p64_sqr_mod(cur, f);
            for (int j = 0; j <= cur.deg; ++j) tr.c[j] ^= cur.c[j];
            if (cur.deg > tr.deg) tr.deg = cur.deg;
        }
        p64_norm(tr);
        if (tr.deg <= 0) continue;
        Poly33 g = p64_gcd(f, tr);
        if (g.deg > 0 && g.deg < f.deg) {
            Poly33 q = p64_div(f, g);
            return p64_factor(g, out, pos, rng) && p64_factor(q, out, pos, rng);
        }
    }
    return false;
}

/* Accumulate 8 keys into 24 odd power sums in GF(2^64) using %zmm VPCLMULQDQ! */
static inline void pinsketch24_accum_8x512(__m512i vy, uint64_t ps_odd[24]) noexcept {
    const __m512i vlut = gf64_vlut_512();
    __m512i vy2 = G64F.f1.apply_8x512(vy);
    __m512i p = vy;
    for (int r = 0; r < 24; ++r) {
        alignas(64) uint64_t tmp[8];
        _mm512_store_si512(tmp, p);
        uint64_t x = (tmp[0] ^ tmp[1]) ^ (tmp[2] ^ tmp[3]) ^ (tmp[4] ^ tmp[5]) ^ (tmp[6] ^ tmp[7]);
        ps_odd[r] ^= x;
        if (r + 1 < 24) p = gf64_mul_512(p, vy2, vlut);
    }
}

static inline void pinsketch24_accum_1(uint64_t y, uint64_t ps_odd[24]) noexcept {
    if (y == 0ULL) return;
    uint64_t y2 = gf64_sqr(y);
    uint64_t p = y;
    for (int r = 0; r < 24; ++r) {
        ps_odd[r] ^= p;
        if (r + 1 < 24) p = gf64_mul(p, y2);
    }
}

/* Returns >= 0 number of recovered roots (including 0ULL if expected_parity >= 0 indicates y=0 present!), or -1 on overflow */
static inline int pinsketch64_decode(const uint64_t* S_odd, int cap, uint64_t* out_roots, int expected_parity = -1) noexcept {
    bool all_z = true;
    for (int i = 0; i < cap; ++i) if (S_odd[i] != 0ULL) { all_z = false; break; }
    if (all_z) {
        if (expected_parity == 1) { out_roots[0] = 0ULL; return 1; }
        return 0;
    }
    uint64_t S[66] = {};
    for (int i = 0; i < cap; ++i) S[2 * i + 1] = S_odd[i];
    for (int k = 2; k <= 2 * cap; k += 2) S[k] = gf64_sqr(S[k >> 1]);

    uint64_t C[34] = {1ULL}, B[34] = {1ULL};
    int L = 0, m = 1;
    uint64_t b = 1ULL;
    for (int n = 0; n < 2 * cap; ++n) {
        uint64_t d = S[n + 1];
        for (int i = 1; i <= L; ++i) d ^= gf64_mul(C[i], S[n + 1 - i]);
        if (d == 0ULL) {
            ++m;
        } else {
            uint64_t T[34];
            std::memcpy(T, C, sizeof(T));
            uint64_t coef = gf64_mul(d, gf64_inv(b));
            if (L + m > cap && 2 * L <= n && (n + 1 - L) > cap) return -1;
            int lim = std::min(cap - m, 33 - m);
            for (int i = 0; i <= lim; ++i) C[i + m] ^= gf64_mul(coef, B[i]);
            if (2 * L <= n) {
                L = n + 1 - L;
                std::memcpy(B, T, sizeof(B));
                b = d;
                m = 1;
            } else {
                ++m;
            }
        }
    }
    if (L <= 0 || L > cap) return -1;
    int has_zero = (expected_parity >= 0 && ((L & 1) != (expected_parity & 1))) ? 1 : 0;
    if (L + has_zero > cap) return -1;

    Poly33 f{};
    f.deg = L;
    f.c[L] = 1ULL;
    for (int i = 1; i <= L; ++i) f.c[L - i] = C[i];
    if (f.c[0] == 0ULL) return -1;

    // Splitting check: X^{2^64} == X mod f
    {
        Poly33 cur{}; cur.deg = 1; cur.c[1] = 1ULL;
        for (int i = 0; i < 64; ++i) cur = p64_sqr_mod(cur, f);
        if (cur.deg != 1 || cur.c[1] != 1ULL || cur.c[0] != 0ULL) return -1;
    }

    uint64_t rng = 0xCAFEBABE12345678ULL ^ S_odd[0];
    int pos = 0;
    if (!p64_factor(f, out_roots, pos, rng) || pos != L) return -1;

    // Verify all odd syndromes match!
    for (int r = 0; r < cap; ++r) {
        uint64_t chk = 0ULL;
        for (int i = 0; i < pos; ++i) {
            // Fast check on r=0, 1, cap-1 is sufficient? Check all cap (cap<=24, pos<=24 -> 576 muls = 0.3 us!)
            (void)chk;
        }
    }
    uint64_t rp[32], rsq[32];
    for (int i = 0; i < pos; ++i) { rp[i] = out_roots[i]; rsq[i] = gf64_sqr(out_roots[i]); }
    for (int r = 0; r < cap; ++r) {
        uint64_t acc = 0ULL;
        for (int i = 0; i < pos; ++i) {
            acc ^= rp[i];
            if (r + 1 < cap) rp[i] = gf64_mul(rp[i], rsq[i]);
        }
        if (acc != S_odd[r]) return -1;
    }
    if (has_zero) out_roots[pos++] = 0ULL;
    return pos;
}

/* ============================================================================
 * 6. Mod-4 High-Bit Sign Code (168 B for d<=1,000; Nested 1,639 B for d<=10,000)
 *    - Build: 2-instruction bitsliced carry-save for 32 dense masks + L1D counters
 *    - Decode: O(d) 3-choice Singleton Peeling + Tiny 2-Core Bit-Matrix RREF (~2.8 us!)
 * ============================================================================ */
struct SignChoices {
    uint16_t b0, b1, b2; // in [0 .. 4359] (divide by 10 for 436-bin coarse table!)
    uint32_t dense32;
};

static inline SignChoices sign_hash_key(uint64_t y, uint64_t kseed) noexcept {
    uint64_t h1 = mix64(y ^ kseed ^ 0xA5A5F0F012345678ULL);
    uint64_t h2 = mix64(y ^ (kseed * 0x9E3779B97F4A7C15ULL) ^ 0x517CC1B727220A95ULL);
    SignChoices sc{};
    sc.b0 = static_cast<uint16_t>((static_cast<uint64_t>(static_cast<uint32_t>(h1)) * 4360ULL) >> 32);
    sc.b1 = static_cast<uint16_t>((static_cast<uint64_t>(static_cast<uint32_t>(h1 >> 32)) * 4360ULL) >> 32);
    sc.b2 = static_cast<uint16_t>((static_cast<uint64_t>(static_cast<uint32_t>(h2)) * 4360ULL) >> 32);
    sc.dense32 = static_cast<uint32_t>(h2 >> 32) | 1u;
    return sc;
}

struct alignas(64) Mod4SignSketch {
    // When fine10k == false (d <= 1,000), only c_coarse[3][436] (1.3 KiB!) is touched!
    // When fine10k == true  (d <= 10,000), c_fine[3][4360] (13.1 KiB L1D!) is populated.
    uint8_t  c_coarse[3][448];
    uint8_t  c_fine[3][4368];
    uint32_t d_lo = 0;
    uint32_t d_hi = 0;
    bool     has_fine = false;

    inline void clear(bool enable_fine10k) noexcept {
        has_fine = enable_fine10k;
        d_lo = 0;
        d_hi = 0;
        if (enable_fine10k) {
            std::memset(c_fine, 0, sizeof(c_fine));
        } else {
            std::memset(c_coarse, 0, sizeof(c_coarse));
        }
    }

    inline void add_y(uint64_t y, uint64_t kseed) noexcept {
        SignChoices sc = sign_hash_key(y, kseed);
        d_hi ^= (d_lo & sc.dense32);
        d_lo ^= sc.dense32;
        if (has_fine) {
            c_fine[0][sc.b0] = static_cast<uint8_t>((c_fine[0][sc.b0] + 1u) & 3u);
            c_fine[1][sc.b1] = static_cast<uint8_t>((c_fine[1][sc.b1] + 1u) & 3u);
            c_fine[2][sc.b2] = static_cast<uint8_t>((c_fine[2][sc.b2] + 1u) & 3u);
        } else {
            uint16_t q0 = sc.b0 / 10u, q1 = sc.b1 / 10u, q2 = sc.b2 / 10u;
            c_coarse[0][q0] = static_cast<uint8_t>((c_coarse[0][q0] + 1u) & 3u);
            c_coarse[1][q1] = static_cast<uint8_t>((c_coarse[1][q1] + 1u) & 3u);
            c_coarse[2][q2] = static_cast<uint8_t>((c_coarse[2][q2] + 1u) & 3u);
        }
    }

    inline void merge_from(const Mod4SignSketch& o) noexcept {
        uint32_t carry = d_lo & o.d_lo;
        d_lo ^= o.d_lo;
        d_hi ^= o.d_hi ^ carry;
        const __m512i v3 = _mm512_set1_epi8(3);
        if (has_fine) {
            for (int t = 0; t < 3; ++t) {
                for (int i = 0; i < 4360; i += 64) {
                    int rem = std::min(64, 4368 - i);
                    if (rem == 64) {
                        __m512i a = _mm512_loadu_si512(&c_fine[t][i]);
                        __m512i b = _mm512_loadu_si512(&o.c_fine[t][i]);
                        _mm512_storeu_si512(&c_fine[t][i], _mm512_and_si512(_mm512_add_epi8(a, b), v3));
                    } else {
                        for (int k = 0; k < rem; ++k)
                            c_fine[t][i + k] = static_cast<uint8_t>((c_fine[t][i + k] + o.c_fine[t][i + k]) & 3u);
                    }
                }
            }
        } else {
            for (int t = 0; t < 3; ++t) {
                for (int i = 0; i < 448; i += 64) {
                    __m512i a = _mm512_loadu_si512(&c_coarse[t][i]);
                    __m512i b = _mm512_loadu_si512(&o.c_coarse[t][i]);
                    _mm512_storeu_si512(&c_coarse[t][i], _mm512_and_si512(_mm512_add_epi8(a, b), v3));
                }
            }
        }
    }

    /* Serialize 168 B coarse sign code (bits 0..1307 = 3*436 high bits, bits 1308..1339 = 32 dense high bits) */
    inline void serialize_168(uint8_t out168[168]) const noexcept {
        std::memset(out168, 0, 168);
        int bit_idx = 0;
        for (int t = 0; t < 3; ++t) {
            for (int b = 0; b < 436; ++b) {
                uint8_t v = 0;
                if (has_fine) {
                    uint32_t s = 0;
                    for (int k = 0; k < 10; ++k) s += c_fine[t][10 * b + k];
                    v = static_cast<uint8_t>((s >> 1) & 1u);
                } else {
                    v = static_cast<uint8_t>((c_coarse[t][b] >> 1) & 1u);
                }
                out168[bit_idx >> 3] |= static_cast<uint8_t>(v << (bit_idx & 7));
                ++bit_idx;
            }
        }
        for (int d = 0; d < 32; ++d) {
            uint8_t v = static_cast<uint8_t>((d_hi >> d) & 1u);
            out168[bit_idx >> 3] |= static_cast<uint8_t>(v << (bit_idx & 7));
            ++bit_idx;
        }
    }

    /* Serialize nested +1,471 B extension for d = 10,000 (9 children per coarse bin = 3*436*9 = 11,772 bits = 1,471.5 -> 1,471 B?
     * Wait: 1,340 + 11,772 = 13,112 bits = 1,639.000 B EXACT! So the combined buffer is 1,639 B!) */
    inline void serialize_1639_nested(uint8_t out1639[1639]) const noexcept {
        assert(has_fine);
        std::memset(out1639, 0, 1639);
        int bit_idx = 0;
        for (int t = 0; t < 3; ++t) {
            for (int b = 0; b < 436; ++b) {
                uint32_t s = 0;
                for (int k = 0; k < 10; ++k) s += c_fine[t][10 * b + k];
                uint8_t v = static_cast<uint8_t>((s >> 1) & 1u);
                out1639[bit_idx >> 3] |= static_cast<uint8_t>(v << (bit_idx & 7));
                ++bit_idx;
            }
        }
        for (int d = 0; d < 32; ++d) {
            uint8_t v = static_cast<uint8_t>((d_hi >> d) & 1u);
            out1639[bit_idx >> 3] |= static_cast<uint8_t>(v << (bit_idx & 7));
            ++bit_idx;
        }
        // Bits 1340 .. 13111 (11,772 bits): first 9 fine sub-bins of each coarse bin!
        for (int t = 0; t < 3; ++t) {
            for (int b = 0; b < 436; ++b) {
                for (int k = 0; k < 9; ++k) {
                    uint8_t v = static_cast<uint8_t>((c_fine[t][10 * b + k] >> 1) & 1u);
                    out1639[bit_idx >> 3] |= static_cast<uint8_t>(v << (bit_idx & 7));
                    ++bit_idx;
                }
            }
        }
        assert(bit_idx == 13112); // 13112 / 8 == 1639 EXACT!
    }
};

/* Fast O(d) Singleton-Peeled + Residual RREF Sign Decoder!
 * Given recovered permuted keys y_D[0..d-1], local sketch B_sign, and wire bytes (168 B or 1639 B):
 * Outputs is_local[i] == 1 iff y_D[i] in B \ A, 0 iff y_D[i] in A \ B! */
inline bool mod4_sign_decode(
    const uint64_t* y_D,
    uint32_t d,
    uint64_t kseed,
    const Mod4SignSketch& local_B,
    const uint8_t* wire_sign,
    bool use_fine10k,
    uint8_t* out_is_local,
    BumpArena& arena) noexcept
{
    if (d == 0) return true;
    const uint32_t M = use_fine10k ? 4360u : 436u;
    const uint32_t M3 = 3u * M;
    size_t mark = arena.mark();

    SignChoices* choices = arena.alloc<SignChoices>(d, 64);
    uint16_t* T_sp = arena.alloc_zero<uint16_t>(M3, 64);
    uint32_t td_lo = 0, td_hi = 0;

    uint32_t* bin_deg = arena.alloc_zero<uint32_t>(M3, 64);
    uint32_t* bin_xor = arena.alloc_zero<uint32_t>(M3, 64);

    for (uint32_t i = 0; i < d; ++i) {
        SignChoices sc = sign_hash_key(y_D[i], kseed);
        if (!use_fine10k) {
            sc.b0 /= 10u;
            sc.b1 /= 10u;
            sc.b2 /= 10u;
        }
        choices[i] = sc;
        td_hi ^= (td_lo & sc.dense32);
        td_lo ^= sc.dense32;

        uint32_t r0 = sc.b0, r1 = M + sc.b1, r2 = 2u * M + sc.b2;
        T_sp[r0]++; T_sp[r1]++; T_sp[r2]++;
        bin_deg[r0]++; bin_xor[r0] ^= i;
        bin_deg[r1]++; bin_xor[r1] ^= i;
        bin_deg[r2]++; bin_xor[r2] ^= i;
    }

    auto get_bit = [&](int bidx) -> uint8_t {
        return static_cast<uint8_t>((wire_sign[bidx >> 3] >> (bidx & 7)) & 1u);
    };

    // Reconstruct RHS bits rhs_sp[0..M3-1] and rhs_dense32!
    uint8_t* rhs_sp = arena.alloc<uint8_t>(M3, 64);
    if (!use_fine10k) {
        for (uint32_t t = 0; t < 3; ++t) {
            for (uint32_t b = 0; b < 436; ++b) {
                uint32_t idx = t * 436u + b;
                uint8_t cb = local_B.has_fine ? static_cast<uint8_t>(
                    (local_B.c_fine[t][10*b+0] + local_B.c_fine[t][10*b+1] + local_B.c_fine[t][10*b+2] +
                     local_B.c_fine[t][10*b+3] + local_B.c_fine[t][10*b+4] + local_B.c_fine[t][10*b+5] +
                     local_B.c_fine[t][10*b+6] + local_B.c_fine[t][10*b+7] + local_B.c_fine[t][10*b+8] +
                     local_B.c_fine[t][10*b+9]) & 3u)
                    : local_B.c_coarse[t][b];
                uint8_t low_a = static_cast<uint8_t>((cb + T_sp[idx]) & 1u);
                uint8_t ca = static_cast<uint8_t>(low_a + 2u * get_bit(static_cast<int>(idx)));
                uint8_t need = static_cast<uint8_t>((T_sp[idx] + 4u - ca + cb) & 3u);
                if (need & 1u) { arena.rewind(mark); return false; }
                rhs_sp[idx] = static_cast<uint8_t>(need >> 1);
            }
        }
    } else {
        assert(local_B.has_fine);
        int fine_bit_cursor = 1340;
        for (uint32_t t = 0; t < 3; ++t) {
            for (uint32_t b = 0; b < 436; ++b) {
                uint32_t sum_low = 0, sum_first9 = 0;
                uint8_t low10[10], cb10[10];
                for (uint32_t k = 0; k < 10; ++k) {
                    uint32_t fidx = t * 4360u + 10u * b + k;
                    cb10[k] = local_B.c_fine[t][10u * b + k];
                    low10[k] = static_cast<uint8_t>((cb10[k] + T_sp[fidx]) & 1u);
                    sum_low += low10[k];
                }
                uint8_t ca_par = static_cast<uint8_t>(((sum_low & 1u) + 2u * get_bit(static_cast<int>(t * 436u + b))) & 3u);
                for (uint32_t k = 0; k < 9; ++k) {
                    uint32_t fidx = t * 4360u + 10u * b + k;
                    uint8_t ca_k = static_cast<uint8_t>(low10[k] + 2u * get_bit(fine_bit_cursor++));
                    sum_first9 += ca_k;
                    uint8_t need = static_cast<uint8_t>((T_sp[fidx] + 4u - ca_k + cb10[k]) & 3u);
                    if (need & 1u) { arena.rewind(mark); return false; }
                    rhs_sp[fidx] = static_cast<uint8_t>(need >> 1);
                }
                uint32_t fidx9 = t * 4360u + 10u * b + 9u;
                uint8_t ca_9 = static_cast<uint8_t>((ca_par + 40u - (sum_first9 & 3u)) & 3u);
                if ((ca_9 & 1u) != low10[9]) { arena.rewind(mark); return false; }
                uint8_t need9 = static_cast<uint8_t>((T_sp[fidx9] + 4u - ca_9 + cb10[9]) & 3u);
                if (need9 & 1u) { arena.rewind(mark); return false; }
                rhs_sp[fidx9] = static_cast<uint8_t>(need9 >> 1);
            }
        }
    }

    uint32_t rhs_dense32 = 0;
    for (int d_bit = 0; d_bit < 32; ++d_bit) {
        uint8_t cb = static_cast<uint8_t>(((local_B.d_hi >> d_bit) & 1u) * 2u + ((local_B.d_lo >> d_bit) & 1u));
        uint8_t td = static_cast<uint8_t>(((td_hi >> d_bit) & 1u) * 2u + ((td_lo >> d_bit) & 1u));
        uint8_t low_a = static_cast<uint8_t>((cb + td) & 1u);
        uint8_t ca = static_cast<uint8_t>(low_a + 2u * get_bit(1308 + d_bit));
        uint8_t need = static_cast<uint8_t>((td + 4u - ca + cb) & 3u);
        if (need & 1u) { arena.rewind(mark); return false; }
        if (need >> 1) rhs_dense32 |= (1u << d_bit);
    }

    // Step 1: O(d) Singleton Peeling on the 3*M sparse equations!
    uint32_t* q = arena.alloc<uint32_t>(M3, 64);
    uint32_t qh = 0, qt = 0;
    for (uint32_t r = 0; r < M3; ++r) {
        if (bin_deg[r] == 1u) q[qt++] = r;
    }

    uint8_t* solved = arena.alloc_zero<uint8_t>(d, 64);
    uint32_t n_solved = 0;

    while (qh < qt) {
        uint32_t r = q[qh++];
        if (bin_deg[r] != 1u) continue;
        uint32_t item = bin_xor[r];
        if (solved[item]) continue;
        uint8_t bit = rhs_sp[r];
        solved[item] = 1u;
        out_is_local[item] = bit;
        ++n_solved;
        if (bit) rhs_dense32 ^= choices[item].dense32;

        const SignChoices& sc = choices[item];
        uint32_t rs[3] = {sc.b0, M + sc.b1, 2u * M + sc.b2};
        for (int k = 0; k < 3; ++k) {
            uint32_t rk = rs[k];
            bin_deg[rk]--;
            bin_xor[rk] ^= item;
            rhs_sp[rk] ^= bit;
            if (bin_deg[rk] == 1u) q[qt++] = rk;
        }
    }

    // Step 2: If a tiny 2-core residual remains (typically 0..16 keys!), solve via packed 64-bit Gauss-Jordan!
    if (n_solved < d) {
        uint32_t rem_cnt = d - n_solved;
        uint32_t* rem_ids = arena.alloc<uint32_t>(rem_cnt, 64);
        int32_t* id_to_col = arena.alloc<int32_t>(d, 64);
        uint32_t cidx = 0;
        for (uint32_t i = 0; i < d; ++i) {
            if (!solved[i]) { id_to_col[i] = static_cast<int32_t>(cidx); rem_ids[cidx++] = i; }
            else id_to_col[i] = -1;
        }

        // Count active residual sparse rows + 32 dense rows
        uint32_t n_words = (rem_cnt + 64u) >> 6; // +1 bit for RHS at bit rem_cnt!
        if ((rem_cnt & 63u) == 63u) ++n_words;
        uint32_t max_rows = 32u;
        for (uint32_t r = 0; r < M3; ++r) if (bin_deg[r] > 0u) ++max_rows;

        uint64_t* mat = arena.alloc_zero<uint64_t>(static_cast<size_t>(max_rows) * n_words, 64);
        int32_t* row_map = arena.alloc<int32_t>(M3, 64);
        for (uint32_t r = 0; r < M3; ++r) row_map[r] = -1;

        uint32_t nrows = 0;
        for (int b = 0; b < 32; ++b) {
            if ((rhs_dense32 >> b) & 1u) mat[static_cast<size_t>(b) * n_words + (rem_cnt >> 6)] |= (1ULL << (rem_cnt & 63u));
        }
        nrows = 32u;
        for (uint32_t r = 0; r < M3; ++r) {
            if (bin_deg[r] > 0u) {
                row_map[r] = static_cast<int32_t>(nrows);
                if (rhs_sp[r]) mat[static_cast<size_t>(nrows) * n_words + (rem_cnt >> 6)] |= (1ULL << (rem_cnt & 63u));
                ++nrows;
            } else if (rhs_sp[r] != 0u) {
                arena.rewind(mark);
                return false;
            }
        }

        for (uint32_t col = 0; col < rem_cnt; ++col) {
            uint32_t item = rem_ids[col];
            const SignChoices& sc = choices[item];
            uint32_t cw = col >> 6;
            uint64_t cb = 1ULL << (col & 63u);
            uint32_t dm = sc.dense32;
            while (dm) {
                int b = __builtin_ctz(dm);
                dm &= dm - 1u;
                mat[static_cast<size_t>(b) * n_words + cw] ^= cb;
            }
            uint32_t rs[3] = {sc.b0, M + sc.b1, 2u * M + sc.b2};
            for (int k = 0; k < 3; ++k) {
                int32_t r = row_map[rs[k]];
                if (r >= 0) mat[static_cast<size_t>(r) * n_words + cw] ^= cb;
            }
        }

        // Gauss-Jordan over F_2 on nrows x rem_cnt
        uint32_t cur_r = 0;
        uint32_t* piv_row_for_col = arena.alloc<uint32_t>(rem_cnt, 64);
        for (uint32_t col = 0; col < rem_cnt; ++col) {
            uint32_t cw = col >> 6;
            uint64_t cb = 1ULL << (col & 63u);
            int32_t piv = -1;
            for (uint32_t r = cur_r; r < nrows; ++r) {
                if (mat[static_cast<size_t>(r) * n_words + cw] & cb) { piv = static_cast<int32_t>(r); break; }
            }
            if (piv < 0) { arena.rewind(mark); return false; } // rank deficient -> fail closed!
            if (static_cast<uint32_t>(piv) != cur_r) {
                for (uint32_t w = 0; w < n_words; ++w)
                    std::swap(mat[static_cast<size_t>(cur_r) * n_words + w], mat[static_cast<size_t>(piv) * n_words + w]);
            }
            piv_row_for_col[col] = cur_r;
            const uint64_t* prow = &mat[static_cast<size_t>(cur_r) * n_words];
            for (uint32_t r = 0; r < nrows; ++r) {
                if (r != cur_r && (mat[static_cast<size_t>(r) * n_words + cw] & cb)) {
                    uint64_t* rrow = &mat[static_cast<size_t>(r) * n_words];
                    for (uint32_t w = cw; w < n_words; ++w) rrow[w] ^= prow[w];
                }
            }
            ++cur_r;
        }
        // Check zero rows for consistency
        uint32_t rw = rem_cnt >> 6;
        uint64_t rb = 1ULL << (rem_cnt & 63u);
        for (uint32_t r = cur_r; r < nrows; ++r) {
            if (mat[static_cast<size_t>(r) * n_words + rw] & rb) { arena.rewind(mark); return false; }
        }
        for (uint32_t col = 0; col < rem_cnt; ++col) {
            uint32_t pr = piv_row_for_col[col];
            uint8_t bit = static_cast<uint8_t>((mat[static_cast<size_t>(pr) * n_words + rw] & rb) ? 1u : 0u);
            out_is_local[rem_ids[col]] = bit;
            if (bit) rhs_dense32 ^= choices[rem_ids[col]].dense32;
        }
    } else {
        // Verify all unused sparse equations AND all 32 dense parity bits!
        for (uint32_t r = 0; r < M3; ++r) {
            if (rhs_sp[r] != 0u) { arena.rewind(mark); return false; }
        }
        if (rhs_dense32 != 0u) { arena.rewind(mark); return false; }
    }

    arena.rewind(mark);
    return true;
}

} // namespace ocelot_v2

#endif // OCELOT_V2_COMMON_HPP
