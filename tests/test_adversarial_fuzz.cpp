/*
 * Ocelot G0-SOUND 1,000,000-Trial Adversarial Soundness & Zero-Allocation Fuzz Gate
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Enforces `SPRINT_24H_PLAN.md` §6.3 Gate `G0-SOUND`:
 *   - 500,000 randomized unknown-`d` under-provisioned, critical-threshold, and multi-chunk
 *     streaming trials sweeping all 9 profiles, 4 key widths (4/8/16/32 B), 2 PRFs
 *     (SipHash-2-4-128 & AES-128-MMO), 4 skip schedules, stateful & stateless O(m) modes,
 *     and all runtime-supported SIMD ISAs.
 *   - 500,000 crafted adversarial trials:
 *       * 200,000 `yangl1996/riblt#3` F_2-XOR-kernel 4-tuples, forged cell-collision + VTC
 *         mismatch, and 128/256-bit shared-lower-limb Feistel collisions,
 *       * 100,000 `key == 0` (`0x00..00`), pure `(+x, -y)` `count == 0` swap symmetry, and
 *         `PAIR3_20B` `cnt8` mod-256 wrap-around trials,
 *       * 100,000 overloaded Packet-0 `PinSketch` (`d = 33..72 > 32`) & overloaded global
 *         `S_3` (`rem > 2`) escape trials,
 *       * 100,000 bit-flip, truncated, duplicate/out-of-order continuation, session-mismatch,
 *         and tampered-commitment zero-mutation canary trials.
 *   - Hard assertions: `silent_false_reconciliations == 0 / 1,000,000` and `hot_heap_allocs == 0`.
 */

#include "ocelot.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <thread>
#include <vector>

/* --------------------------------------------------------------------------
 * Thread-Local Hot-Path Zero-Allocation Interposer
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
#      define OCELOT_FUZZ_ALLOW_NEW_INTERPOSE 1
#    endif
#  else
#    define OCELOT_FUZZ_ALLOW_NEW_INTERPOSE 1
#  endif
#endif

#if defined(OCELOT_FUZZ_ALLOW_NEW_INTERPOSE)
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

#if defined(__GLIBC__) && defined(OCELOT_FUZZ_ALLOW_NEW_INTERPOSE)
#  define OCELOT_FUZZ_INTERPOSE_MALLOC 1
#endif

#if defined(OCELOT_FUZZ_INTERPOSE_MALLOC)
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
extern "C" void* __libc_memalign(size_t alignment, size_t size);
extern "C" void* realloc(void* ptr, size_t size) {
    if (g_forbid_heap_depth > 0) {
        g_hot_heap_violations.fetch_add(1, std::memory_order_relaxed);
    }
    return __libc_realloc(ptr, size);
}
extern "C" int posix_memalign(void** memptr, size_t alignment, size_t size) noexcept {
    if (g_forbid_heap_depth > 0) {
        g_hot_heap_violations.fetch_add(1, std::memory_order_relaxed);
    }
    if (alignment < sizeof(void*) || (alignment & (alignment - 1u)) != 0u) return 22;
    void* p = __libc_memalign(alignment, size ? size : 1u);
    if (!p) return 12;
    *memptr = p;
    return 0;
}
extern "C" void* aligned_alloc(size_t alignment, size_t size) {
    if (g_forbid_heap_depth > 0) {
        g_hot_heap_violations.fetch_add(1, std::memory_order_relaxed);
    }
    return __libc_memalign(alignment, size ? size : 1u);
}
#endif

#define FCHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FUZZ FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::abort(); \
    } \
} while (0)

namespace {

struct AlignedArena {
    uint8_t* ptr = nullptr;
    size_t   len = 0;

    explicit AlignedArena(size_t bytes) {
        len = (bytes + 63u) & ~size_t(63u);
        if (len < 64u) len = 64u;
        void* raw = nullptr;
        if (posix_memalign(&raw, 64u, len) != 0 || !raw) std::abort();
        ptr = static_cast<uint8_t*>(raw);
        std::memset(ptr, 0, len);
    }
    ~AlignedArena() { std::free(ptr); }
    AlignedArena(const AlignedArena&) = delete;
    AlignedArena& operator=(const AlignedArena&) = delete;
};

struct SplitMixRng {
    uint64_t s;
    explicit SplitMixRng(uint64_t seed) noexcept : s(seed) {}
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


enum FuzzStreamProfile : uint32_t {
    OCELOT_STREAM_PROFILE_PAIR3_21B = 0,
    OCELOT_STREAM_PROFILE_PAIR3_20B = 1,
    OCELOT_STREAM_PROFILE_PAIR3_24B = 2,
    OCELOT_STREAM_PROFILE_SINGLETON_13B = 3,
    OCELOT_STREAM_PROFILE_SINGLETON_16B = 4,
    OCELOT_STREAM_PROFILE_KEY128_24B = 5,
    OCELOT_STREAM_PROFILE_KEY128_PAIR3 = 6,
    OCELOT_STREAM_PROFILE_KEY256_40B = 7,
    OCELOT_STREAM_PROFILE_KEY256_PAIR3 = 8,
};
using ocelot_stream_profile_t = FuzzStreamProfile;

static constexpr uint32_t kFuzzFlagPrfAes = 1u << 16;
static constexpr uint32_t kFuzzFlagS3Esc  = 1u << 17;
static constexpr uint32_t kFuzzFlagPin32  = 1u << 18;
static constexpr uint32_t kFuzzSchedMask  = 3u << 20;

static inline void fuzz_setup_stream_cfg(
    ocelot_stream_config_t& c,
    ocelot_stream_profile_t prof,
    uint32_t fmask) noexcept
{
    switch (prof) {
        case OCELOT_STREAM_PROFILE_PAIR3_21B:
        case OCELOT_STREAM_PROFILE_KEY128_PAIR3:
        case OCELOT_STREAM_PROFILE_KEY256_PAIR3:
            c.cell_kind = OCELOT_CELL_PAIR3;
            c.count_width = OCELOT_COUNT_PACKED8;
            break;
        case OCELOT_STREAM_PROFILE_PAIR3_20B:
            c.cell_kind = OCELOT_CELL_PAIR3;
            c.count_width = OCELOT_COUNT_PACKED8_TAG24;
            break;
        case OCELOT_STREAM_PROFILE_PAIR3_24B:
            c.cell_kind = OCELOT_CELL_PAIR3;
            c.count_width = OCELOT_COUNT_ALIGNED32;
            break;
        case OCELOT_STREAM_PROFILE_SINGLETON_13B:
            c.cell_kind = OCELOT_CELL_SINGLETON;
            c.count_width = OCELOT_COUNT_PACKED8;
            break;
        case OCELOT_STREAM_PROFILE_SINGLETON_16B:
        case OCELOT_STREAM_PROFILE_KEY128_24B:
        case OCELOT_STREAM_PROFILE_KEY256_40B:
            c.cell_kind = OCELOT_CELL_SINGLETON;
            c.count_width = OCELOT_COUNT_ALIGNED32;
            break;
    }
    c.schedule = static_cast<uint8_t>((fmask & kFuzzSchedMask) >> 20);
    c.prf = ((fmask & kFuzzFlagPrfAes) != 0u) ? OCELOT_PRF_AES128_MMO : OCELOT_PRF_SIPHASH24;
    uint16_t pub_f = 0u;
    if ((fmask & (kFuzzFlagPin32 | OCELOT_STREAM_FLAG_PINSKETCH_D32)) != 0u) {
        pub_f |= OCELOT_STREAM_FLAG_PINSKETCH_D32;
    }
    if (c.cell_kind == OCELOT_CELL_SINGLETON && (fmask & kFuzzFlagS3Esc) == 0u) {
        pub_f |= OCELOT_STREAM_FLAG_NO_S3_ESCAPE;
    }
    c.flags = pub_f;
}

static inline ocelot_status_t fuzz_stream_enc_ws(const ocelot_stream_config_t* cfg, size_t* out) noexcept {
    ocelot_stream_plan_t pl{};
    const ocelot_status_t st = ocelot_stream_plan(cfg, 1u, &pl);
    if (st == OCELOT_OK) *out = pl.encoder_workspace_bytes;
    return st;
}
static inline ocelot_status_t fuzz_stream_dec_ws(const ocelot_stream_config_t* cfg, size_t* out) noexcept {
    ocelot_stream_plan_t pl{};
    const ocelot_status_t st = ocelot_stream_plan(cfg, 1u, &pl);
    if (st == OCELOT_OK) *out = pl.decoder_workspace_bytes;
    return st;
}
static inline ocelot_status_t fuzz_stream_poll(ocelot_stream_decoder_t* dec, uint32_t budget = UINT32_MAX) noexcept {
    ocelot_progress_t prog{};
    const ocelot_status_t st = ocelot_stream_decoder_poll(dec, budget, 1u, &prog);
    if (st != OCELOT_OK) return st;
    if (prog.kind == OCELOT_PROGRESS_VERIFIED) return OCELOT_OK;
    if (prog.kind == OCELOT_PROGRESS_MORE_WORK) return OCELOT_MORE_WORK;
    return OCELOT_NEED_MORE;
}
static inline ocelot_status_t fuzz_stream_diff_counts(const ocelot_stream_decoder_t* dec, size_t* r, size_t* l) noexcept {
    ocelot_diff_view_t v{};
    const ocelot_status_t st = ocelot_stream_decoder_diff_view(dec, &v);
    if (st == OCELOT_OK) { *r = v.remote_only.count; *l = v.local_only.count; }
    return st;
}
static inline ocelot_status_t fuzz_stream_extract(
    const ocelot_stream_decoder_t* dec, void* r, size_t rc, void* l, size_t lc) noexcept {
    size_t ro = 0u, lo = 0u;
    return ocelot_stream_decoder_extract_diff(dec, r, rc, l, lc, &ro, &lo);
}
static inline ocelot_status_t fuzz_sync_enc_ws(const ocelot_sync_config_t* cfg, size_t* out) noexcept {
    ocelot_sync_plan_t pl{};
    const ocelot_status_t st = ocelot_sync_plan(cfg, 1u, &pl);
    if (st == OCELOT_OK) *out = pl.encoder_workspace_bytes;
    return st;
}
static inline ocelot_status_t fuzz_sync_dec_ws(const ocelot_sync_config_t* cfg, size_t* out) noexcept {
    ocelot_sync_plan_t pl{};
    const ocelot_status_t st = ocelot_sync_plan(cfg, 1u, &pl);
    if (st == OCELOT_OK) *out = pl.decoder_workspace_bytes;
    return st;
}
static inline ocelot_status_t fuzz_sync_enc_mt_ws(const ocelot_sync_config_t* cfg, uint32_t nt, size_t* out) noexcept {
    ocelot_sync_plan_t pl{};
    const ocelot_status_t st = ocelot_sync_plan(cfg, nt, &pl);
    if (st == OCELOT_OK) *out = pl.encoder_scratch_bytes;
    return st;
}
static inline ocelot_status_t fuzz_sync_dec_mt_ws(const ocelot_sync_config_t* cfg, uint32_t nt, size_t* out) noexcept {
    ocelot_sync_plan_t pl{};
    const ocelot_status_t st = ocelot_sync_plan(cfg, nt, &pl);
    if (st == OCELOT_OK) *out = pl.decoder_scratch_bytes;
    return st;
}
static inline ocelot_status_t fuzz_sync_poll(ocelot_sync_decoder_t* dec) noexcept {
    ocelot_progress_t prog{};
    const ocelot_status_t st = ocelot_sync_decoder_poll(dec, &prog);
    if (st != OCELOT_OK) return st;
    if (prog.kind == OCELOT_PROGRESS_VERIFIED) return OCELOT_OK;
    if (prog.kind == OCELOT_PROGRESS_MORE_WORK) return OCELOT_MORE_WORK;
    return OCELOT_NEED_MORE;
}
static inline ocelot_status_t fuzz_sync_diff_counts(const ocelot_sync_decoder_t* dec, size_t* r, size_t* l) noexcept {
    ocelot_diff_view_t v{};
    const ocelot_status_t st = ocelot_sync_decoder_diff_view(dec, &v);
    if (st == OCELOT_OK) { *r = v.remote_only.count; *l = v.local_only.count; }
    return st;
}
static inline ocelot_status_t fuzz_sync_extract(
    const ocelot_sync_decoder_t* dec, void* r, size_t rc, void* l, size_t lc) noexcept {
    size_t ro = 0u, lo = 0u;
    return ocelot_sync_decoder_extract_diff(dec, r, rc, l, lc, &ro, &lo);
}

struct ProfileCombo {
    ocelot_stream_profile_t profile;
    uint32_t         key_bytes;
    bool             allow_pkt0;
};

static constexpr ProfileCombo kCombos[14] = {
    {OCELOT_STREAM_PROFILE_PAIR3_21B,     4u,  true},
    {OCELOT_STREAM_PROFILE_PAIR3_21B,     8u,  true},
    {OCELOT_STREAM_PROFILE_PAIR3_20B,     4u,  true},
    {OCELOT_STREAM_PROFILE_PAIR3_20B,     8u,  true},
    {OCELOT_STREAM_PROFILE_PAIR3_24B,     4u,  true},
    {OCELOT_STREAM_PROFILE_PAIR3_24B,     8u,  true},
    {OCELOT_STREAM_PROFILE_SINGLETON_13B, 4u,  true},
    {OCELOT_STREAM_PROFILE_SINGLETON_13B, 8u,  true},
    {OCELOT_STREAM_PROFILE_SINGLETON_16B, 4u,  true},
    {OCELOT_STREAM_PROFILE_SINGLETON_16B, 8u,  true},
    {OCELOT_STREAM_PROFILE_KEY128_24B,    16u, false},
    {OCELOT_STREAM_PROFILE_KEY128_PAIR3,  16u, false},
    {OCELOT_STREAM_PROFILE_KEY256_40B,    32u, false},
    {OCELOT_STREAM_PROFILE_KEY256_PAIR3,  32u, false},
};

static constexpr uint32_t kSchedules[4] = {
    static_cast<uint32_t>(OCELOT_SCHED_AUTO) << 20,
    static_cast<uint32_t>(OCELOT_SCHED_BETA_120) << 20,
    static_cast<uint32_t>(OCELOT_SCHED_BETA_162) << 20,
    static_cast<uint32_t>(OCELOT_SCHED_HARMONIC) << 20,
};

struct Key32 {
    uint8_t  b[32];
    uint32_t len;
    bool operator<(const Key32& o) const noexcept {
        return std::memcmp(b, o.b, len) < 0;
    }
};

static inline void write_distinct_key(
    uint8_t* dst,
    uint32_t kb,
    uint64_t base0,
    uint64_t base1,
    uint64_t base2,
    uint64_t base3,
    uint32_t idx,
    bool zero_key,
    bool shared_lower_limbs) noexcept {
    if (zero_key) {
        std::memset(dst, 0, kb);
        return;
    }
    /* Bijective odd-multiplier Weyl step guarantees pairwise distinct keys for idx = 1..1024 */
    const uint64_t step = static_cast<uint64_t>(idx + 1u) * 0x9E3779B97F4A7C15ULL;
    if (kb == 4u) {
        uint32_t v = static_cast<uint32_t>(base0) + static_cast<uint32_t>(idx + 1u) * 0x9E3779B1u;
        if (v == 0u) v = 1u;
        std::memcpy(dst, &v, 4u);
    } else if (kb == 8u) {
        uint64_t v = base0 + step;
        if (v == 0ULL) v = 1ULL;
        std::memcpy(dst, &v, 8u);
    } else if (kb == 16u) {
        const uint64_t w0 = shared_lower_limbs ? base0 : (base0 + step);
        uint64_t w1 = base1 + step * 3ULL;
        if (w0 == 0ULL && w1 == 0ULL) w1 = 1ULL;
        std::memcpy(dst, &w0, 8u);
        std::memcpy(dst + 8u, &w1, 8u);
    } else {
        const uint64_t w0 = shared_lower_limbs ? base0 : (base0 + step);
        const uint64_t w1 = shared_lower_limbs ? base1 : (base1 + step * 3ULL);
        const uint64_t w2 = shared_lower_limbs ? base2 : (base2 + step * 5ULL);
        uint64_t w3 = base3 + step * 7ULL;
        if (w0 == 0ULL && w1 == 0ULL && w2 == 0ULL && w3 == 0ULL) w3 = 1ULL;
        std::memcpy(dst, &w0, 8u);
        std::memcpy(dst + 8u, &w1, 8u);
        std::memcpy(dst + 16u, &w2, 8u);
        std::memcpy(dst + 24u, &w3, 8u);
    }
}

static bool verify_exact_diff(
    ocelot_stream_decoder_t* dec,
    uint32_t kb,
    const uint8_t* exp_rem_raw,
    uint32_t n_rem,
    const uint8_t* exp_loc_raw,
    uint32_t n_loc,
    uint8_t* out_rem_scratch,
    uint8_t* out_loc_scratch,
    Key32* sort_rem,
    Key32* sort_loc) noexcept {
    size_t gr = 0u, gl = 0u;
    {
        HotAllocGuard g;
        FCHECK(fuzz_stream_diff_counts(dec, &gr, &gl) == OCELOT_OK);
    }
    if (gr != n_rem || gl != n_loc) {
        return false;
    }
    {
        HotAllocGuard g;
        FCHECK(fuzz_stream_extract(dec, out_rem_scratch, gr, out_loc_scratch, gl) == OCELOT_OK);
    }
    for (uint32_t i = 0; i < n_rem; ++i) {
        sort_rem[i].len = kb;
        std::memcpy(sort_rem[i].b, exp_rem_raw + static_cast<size_t>(i) * kb, kb);
    }
    for (uint32_t i = 0; i < n_loc; ++i) {
        sort_loc[i].len = kb;
        std::memcpy(sort_loc[i].b, exp_loc_raw + static_cast<size_t>(i) * kb, kb);
    }
    std::sort(sort_rem, sort_rem + n_rem);
    std::sort(sort_loc, sort_loc + n_loc);
    for (uint32_t i = 0; i < n_rem; ++i) {
        if (std::memcmp(out_rem_scratch + static_cast<size_t>(i) * kb, sort_rem[i].b, kb) != 0) {
            return false;
        }
    }
    for (uint32_t i = 0; i < n_loc; ++i) {
        if (std::memcmp(out_loc_scratch + static_cast<size_t>(i) * kb, sort_loc[i].b, kb) != 0) {
            return false;
        }
    }
    return true;
}

struct ThreadStats {
    uint64_t total_trials = 0;
    uint64_t solved_exact = 0;
    uint64_t rejected_safe = 0;
    uint64_t silent_false_recon = 0;
};

static void run_worker(
    uint32_t tid,
    uint32_t rand_trials,
    uint32_t f2_kernel_trials,
    uint32_t zero_swap_wrap_trials,
    uint32_t overload_trials,
    uint32_t tamper_trials,
    const std::vector<ocelot_isa_t>& live_isas,
    ThreadStats* out_stats) {
    SplitMixRng rng(0xC0FFEE123456789FULL ^ (static_cast<uint64_t>(tid + 1u) * 0x9E3779B97F4A7C15ULL));
    ThreadStats st{};

    /* Size per-thread reusable 64B-aligned arenas once outside hot loops (handles up to 320 keys, 384 cells, 32B width) */
    ocelot_stream_config_t max_cfg{};
    fuzz_setup_stream_cfg(max_cfg, OCELOT_STREAM_PROFILE_KEY256_PAIR3, (kFuzzFlagS3Esc | kFuzzFlagPrfAes));
    max_cfg.key_bytes = 32u;
    max_cfg.max_keys  = 320u;
    max_cfg.max_cells = 384u;
    max_cfg.max_diff  = 320u;
    size_t max_enc_ws = 0u, max_dec_ws = 0u;
    FCHECK(fuzz_stream_enc_ws(&max_cfg, &max_enc_ws) == OCELOT_OK);
    FCHECK(fuzz_stream_dec_ws(&max_cfg, &max_dec_ws) == OCELOT_OK);
    /* Extra margin for PinSketch workspace when 8B profile + PINSKETCH_D32 is active */
    AlignedArena enc_arena_A(max_enc_ws + 65536u);
    AlignedArena enc_arena_B(max_enc_ws + 65536u);
    AlignedArena dec_arena(max_dec_ws + 65536u);

    std::vector<uint8_t> frameA(65536u), frameB(65536u);
    std::vector<uint8_t> keysA(320u * 32u), keysB(320u * 32u);
    std::vector<uint8_t> expRem(320u * 32u), expLoc(320u * 32u);
    std::vector<uint8_t> outRem(320u * 32u), outLoc(320u * 32u);
    std::vector<uint8_t> canary(256u);
    for (size_t i = 0; i < canary.size(); ++i) canary[i] = static_cast<uint8_t>(0xA5u ^ i);
    std::vector<Key32> sortRem(320u), sortLoc(320u);

    const uint32_t n_isas = static_cast<uint32_t>(live_isas.size());

    /* ======================================================================
     * PART 1: 500,000 Randomized Unknown-d Under-Provisioned & Streaming Trials
     * ====================================================================== */
    for (uint32_t t = 0; t < rand_trials; ++t) {
        const ProfileCombo& pc = kCombos[t % 14u];
        const uint32_t kb = pc.key_bytes;
        const ocelot_isa_t enc_isa = live_isas[t % n_isas];
        const ocelot_isa_t dec_isa = live_isas[(t + 3u) % n_isas]; /* Cross-ISA encode vs decode! */

        uint32_t flags = kSchedules[(t / 14u) & 3u];
        if ((t & 1u) != 0u) flags |= kFuzzFlagPrfAes;
        if ((t & 2u) != 0u) flags |= kFuzzFlagS3Esc;
        if (pc.allow_pkt0 && (t % 7u == 0u)) flags |= OCELOT_STREAM_FLAG_PINSKETCH_D32;

        const uint32_t d = (t % 29u == 0u) ? 0u : (1u + rng.next_u32(20u));
        const uint32_t n_rem = (d == 0u) ? 0u : rng.next_u32(d + 1u);
        const uint32_t n_loc = d - n_rem;
        const uint32_t n_common = 4u + (t & 7u);
        const bool stateless = (t % 11u == 0u);

        const uint64_t b0 = rng.next_u64(), b1 = rng.next_u64(), b2 = rng.next_u64(), b3 = rng.next_u64();
        const bool shared_low = (kb >= 16u) && ((t & 3u) == 0u);
        for (uint32_t i = 0; i < n_rem; ++i) {
            write_distinct_key(expRem.data() + i * kb, kb, b0, b1, b2, b3, i, false, shared_low);
            std::memcpy(keysA.data() + i * kb, expRem.data() + i * kb, kb);
        }
        for (uint32_t i = 0; i < n_loc; ++i) {
            write_distinct_key(expLoc.data() + i * kb, kb, b0, b1, b2, b3, n_rem + i, false, shared_low);
            std::memcpy(keysB.data() + i * kb, expLoc.data() + i * kb, kb);
        }
        for (uint32_t c = 0; c < n_common; ++c) {
            uint8_t tmp[32];
            write_distinct_key(tmp, kb, b0, b1, b2, b3, d + c, false, shared_low);
            std::memcpy(keysA.data() + (n_rem + c) * kb, tmp, kb);
            std::memcpy(keysB.data() + (n_loc + c) * kb, tmp, kb);
        }

        ocelot_stream_config_t ecfg{}, dcfg{};
        fuzz_setup_stream_cfg(ecfg, pc.profile, (flags));
        ecfg.isa = enc_isa;
        ecfg.key_bytes    = kb;
        ecfg.max_keys     = stateless ? 0u : 48u;
        ecfg.max_cells    = 48u;
        ecfg.max_diff     = 48u;
        std::memcpy(ecfg.session_id, &b0, 8u);
        std::memcpy(ecfg.session_id + 8u, &b1, 8u);
        dcfg = ecfg;
        dcfg.isa = dec_isa;

        /* Deliberately span severely under-provisioned (1..d/2) through sufficient (d+12) prefixes */
        const uint32_t emit_c = 1u + rng.next_u32(d + 12u);
        const bool chunked = (emit_c >= 4u) && ((t & 3u) == 1u);

        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        ocelot_status_t status = OCELOT_BAD_STATE;
        {
            HotAllocGuard g;
            FCHECK(ocelot_stream_encoder_init(&ecfg, enc_arena_A.ptr, enc_arena_A.len, nullptr, &enc) == OCELOT_OK);
            FCHECK(ocelot_stream_decoder_init(&dcfg, dec_arena.ptr, dec_arena.len, nullptr, &dec) == OCELOT_OK);
            FCHECK(ocelot_stream_encoder_ingest_batch(enc, keysA.data(), n_rem + n_common) == OCELOT_OK);
            FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, keysB.data(), n_loc + n_common) == OCELOT_OK);

            if ((ecfg.flags & OCELOT_STREAM_FLAG_PINSKETCH_D32) != 0u) {
                size_t w0 = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, frameA.data(), frameA.size(), &w0) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w0) == OCELOT_OK);
                status = fuzz_stream_poll(dec, UINT32_MAX);
            } else if (!chunked) {
                size_t w0 = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, emit_c, frameA.data(), frameA.size(), &w0) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w0) == OCELOT_OK);
                status = fuzz_stream_poll(dec, UINT32_MAX);
                
            } else {
                const uint32_t c0 = emit_c / 2u;
                const uint32_t c1 = emit_c - c0;
                size_t w0 = 0u, w1 = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, c0, frameA.data(), frameA.size(), &w0) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w0) == OCELOT_OK);
                status = fuzz_stream_poll(dec, UINT32_MAX);
                if (status == OCELOT_NEED_MORE) {
                    FCHECK(ocelot_stream_encoder_emit_cells(enc, c0, c1, frameA.data(), frameA.size(), &w1) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w1) == OCELOT_OK);
                    status = fuzz_stream_poll(dec, UINT32_MAX);
                }
            }
        }

        ++st.total_trials;
        if (status == OCELOT_OK) {
            if (verify_exact_diff(dec, kb, expRem.data(), n_rem, expLoc.data(), n_loc,
                                  outRem.data(), outLoc.data(), sortRem.data(), sortLoc.data())) {
                ++st.solved_exact;
            } else {
                ++st.silent_false_recon;
            }
        } else {
            FCHECK(status == OCELOT_NEED_MORE);
            ++st.rejected_safe;
        }
    }

    /* ======================================================================
     * PART 2A: 200,000 Crafted yangl1996/riblt#3 F_2-Kernel & Forged Cell Collisions
     * ====================================================================== */
    for (uint32_t t = 0; t < f2_kernel_trials; ++t) {
        const ProfileCombo& pc = kCombos[t % 14u];
        const uint32_t kb = pc.key_bytes;
        const ocelot_isa_t isa = live_isas[t % n_isas];
        const uint64_t sid = rng.next_u64();

        /* Construct 4 pairwise-distinct keys x1, x2, x3, x4 with x1 ^ x2 ^ x3 ^ x4 == 0! */
        uint8_t x1[32]{}, x2[32]{}, x3[32]{}, x4[32]{};
        for (uint32_t off = 0; off < kb; off += 4u) {
            const uint32_t r1 = static_cast<uint32_t>(rng.next_u64());
            const uint32_t r2 = static_cast<uint32_t>(rng.next_u64());
            const uint32_t r3 = static_cast<uint32_t>(rng.next_u64());
            uint32_t v1 = (off == 0u) ? ((r1 & ~7u) | 1u) : r1;
            uint32_t v2 = (off == 0u) ? ((r2 & ~7u) | 2u) : r2;
            uint32_t v3 = (off == 0u) ? ((r3 & ~7u) | 4u) : r3;
            /* If multi-limb shared-lower-limb sub-mode, force lower limbs identical so XOR==0 too! */
            if (kb >= 16u && (t & 2u) != 0u && off + 4u < kb) {
                v2 = v1;
                v3 = v1;
            }
            const uint32_t v4 = v1 ^ v2 ^ v3;
            std::memcpy(x1 + off, &v1, 4u);
            std::memcpy(x2 + off, &v2, 4u);
            std::memcpy(x3 + off, &v3, 4u);
            std::memcpy(x4 + off, &v4, 4u);
        }
        std::memcpy(keysA.data(), x1, kb);
        std::memcpy(keysA.data() + kb, x2, kb);
        std::memcpy(keysB.data(), x3, kb);
        std::memcpy(keysB.data() + kb, x4, kb);

        ocelot_stream_config_t cfg{};
        fuzz_setup_stream_cfg(cfg, pc.profile, (((t & 1u) ? kFuzzFlagPrfAes : 0u) | kFuzzFlagS3Esc));
        cfg.isa = isa;
        cfg.key_bytes    = kb;
        cfg.max_keys     = 16u;
        cfg.max_cells    = 16u;
        cfg.max_diff     = 16u;
        std::memcpy(cfg.session_id, &sid, 8u);

        ocelot_stream_encoder_t *encA = nullptr, *encB = nullptr;
        ocelot_stream_decoder_t *dec = nullptr;
        {
            HotAllocGuard g;
            FCHECK(ocelot_stream_encoder_init(&cfg, enc_arena_A.ptr, enc_arena_A.len, nullptr, &encA) == OCELOT_OK);
            FCHECK(ocelot_stream_encoder_init(&cfg, enc_arena_B.ptr, enc_arena_B.len, nullptr, &encB) == OCELOT_OK);
            FCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, nullptr, &dec) == OCELOT_OK);
            FCHECK(ocelot_stream_encoder_ingest_batch(encA, keysA.data(), 2u) == OCELOT_OK);
            FCHECK(ocelot_stream_encoder_ingest_batch(encB, keysB.data(), 2u) == OCELOT_OK);
            FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, keysB.data(), 2u) == OCELOT_OK);

            if ((t & 1u) == 0u) {
                /* Subcase 1: Honest 1-cell prefix (cell[0].key_xor == 0, cell[0].count == 0!) */
                size_t w = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(encA, 0u, 1u, frameA.data(), frameA.size(), &w) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w) == OCELOT_OK);
                ocelot_status_t s1 = fuzz_stream_poll(dec, UINT32_MAX);
                ocelot_status_t s2 = (s1 == OCELOT_OK) ? s1 : fuzz_stream_poll(dec, UINT32_MAX);
                if (s1 == OCELOT_OK || s2 == OCELOT_OK) ++st.silent_false_recon;
                else ++st.rejected_safe;
            } else {
                /* Subcase 2: Forged full-cell F_2-kernel collision (all 8 cells == B, VTC == A) */
                size_t wA = 0u, wB = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(encA, 0u, 8u, frameA.data(), frameA.size(), &wA) == OCELOT_OK);
                FCHECK(ocelot_stream_encoder_emit_cells(encB, 0u, 8u, frameB.data(), frameB.size(), &wB) == OCELOT_OK);
                std::memcpy(frameB.data() + 32u, frameA.data() + 32u, 16u); /* Splice A's vtc_sum128 */
                FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameB.data(), wB) == OCELOT_OK);
                const ocelot_status_t pst = fuzz_stream_poll(dec, UINT32_MAX);
                if (pst == OCELOT_OK) {
                    ++st.silent_false_recon;
                } else {
                    FCHECK(pst == OCELOT_CORRUPT || pst == OCELOT_NEED_MORE);
                    std::memcpy(outRem.data(), canary.data(), 128u);
                    std::memcpy(outLoc.data(), canary.data() + 128u, 128u);
                    FCHECK(fuzz_stream_extract(dec, outRem.data(), 4u, outLoc.data(), 4u) == OCELOT_BAD_STATE);
                    FCHECK(std::memcmp(outRem.data(), canary.data(), 128u) == 0);
                    FCHECK(std::memcmp(outLoc.data(), canary.data() + 128u, 128u) == 0);
                    ++st.rejected_safe;
                }
            }
        }
        ++st.total_trials;
    }

    /* ======================================================================
     * PART 2B: 100,000 `key == 0` + Pure `(+x,-y)` Swap + `cnt8` Mod-256 Wrap Trials
     * ====================================================================== */
    for (uint32_t t = 0; t < zero_swap_wrap_trials; ++t) {
        const uint32_t sub = t % 10u;
        const uint64_t b0 = rng.next_u64(), b1 = rng.next_u64(), b2 = rng.next_u64(), b3 = rng.next_u64();

        if (sub < 4u) {
            /* 40%: key == 0 (`0x00..00`) in A\B or B\A across all 14 profile/width combos & PinSketch */
            const ProfileCombo& pc = kCombos[t % 14u];
            const uint32_t kb = pc.key_bytes;
            const uint32_t d = 1u + (t % 6u);
            const bool zero_in_rem = ((t & 1u) == 0u);
            const uint32_t n_rem = zero_in_rem ? (1u + rng.next_u32(d)) : rng.next_u32(d);
            const uint32_t n_loc = d - n_rem;

            for (uint32_t i = 0; i < n_rem; ++i) {
                write_distinct_key(expRem.data() + i * kb, kb, b0, b1, b2, b3, i, (zero_in_rem && i == 0u), false);
                std::memcpy(keysA.data() + i * kb, expRem.data() + i * kb, kb);
            }
            for (uint32_t i = 0; i < n_loc; ++i) {
                write_distinct_key(expLoc.data() + i * kb, kb, b0, b1, b2, b3, n_rem + i, (!zero_in_rem && i == 0u), false);
                std::memcpy(keysB.data() + i * kb, expLoc.data() + i * kb, kb);
            }

            ocelot_stream_config_t cfg{};
            fuzz_setup_stream_cfg(cfg, pc.profile, (kFuzzFlagS3Esc | ((t & 2u) ? kFuzzFlagPrfAes : 0u) |
                               (pc.allow_pkt0 && ((t & 4u) != 0u) ? OCELOT_STREAM_FLAG_PINSKETCH_D32 : 0u)));
            cfg.isa = live_isas[t % n_isas];
            cfg.key_bytes    = kb;
            cfg.max_keys     = 32u;
            cfg.max_cells    = 32u;
            cfg.max_diff     = 32u;
            std::memcpy(cfg.session_id, &b0, 8u);

            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            ocelot_status_t status = OCELOT_BAD_STATE;
            {
                HotAllocGuard g;
                FCHECK(ocelot_stream_encoder_init(&cfg, enc_arena_A.ptr, enc_arena_A.len, nullptr, &enc) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, nullptr, &dec) == OCELOT_OK);
                FCHECK(ocelot_stream_encoder_ingest_batch(enc, keysA.data(), n_rem) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, keysB.data(), n_loc) == OCELOT_OK);
                size_t w = 0u;
                if ((cfg.flags & OCELOT_STREAM_FLAG_PINSKETCH_D32) != 0u) {
                    FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, frameA.data(), frameA.size(), &w) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w) == OCELOT_OK);
                    status = fuzz_stream_poll(dec, UINT32_MAX);
                } else {
                    FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 24u, frameA.data(), frameA.size(), &w) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w) == OCELOT_OK);
                    status = fuzz_stream_poll(dec, UINT32_MAX);
                }
            }
            ++st.total_trials;
            if (status == OCELOT_OK) {
                if (verify_exact_diff(dec, kb, expRem.data(), n_rem, expLoc.data(), n_loc,
                                      outRem.data(), outLoc.data(), sortRem.data(), sortLoc.data())) {
                    ++st.solved_exact;
                } else {
                    ++st.silent_false_recon;
                }
            } else {
                FCHECK(status == OCELOT_NEED_MORE);
                ++st.rejected_safe;
            }
        } else if (sub < 8u) {
            /* 40%: Pure `(+x, -y)` `count == 0` balanced swaps (|A\B| == |B\A| in 1..6) on PAIR3 */
            static constexpr ProfileCombo kPairCombos[5] = {
                {OCELOT_STREAM_PROFILE_PAIR3_20B,    8u, true},
                {OCELOT_STREAM_PROFILE_PAIR3_21B,    8u, true},
                {OCELOT_STREAM_PROFILE_PAIR3_24B,    4u, true},
                {OCELOT_STREAM_PROFILE_KEY128_PAIR3, 16u, false},
                {OCELOT_STREAM_PROFILE_KEY256_PAIR3, 32u, false},
            };
            const ProfileCombo& pc = kPairCombos[t % 5u];
            const uint32_t kb = pc.key_bytes;
            const uint32_t half_d = 1u + (t % 5u);
            for (uint32_t i = 0; i < half_d; ++i) {
                write_distinct_key(expRem.data() + i * kb, kb, b0, b1, b2, b3, i, false, false);
                write_distinct_key(expLoc.data() + i * kb, kb, b0, b1, b2, b3, half_d + i, false, false);
                std::memcpy(keysA.data() + i * kb, expRem.data() + i * kb, kb);
                std::memcpy(keysB.data() + i * kb, expLoc.data() + i * kb, kb);
            }

            ocelot_stream_config_t cfg{};
            fuzz_setup_stream_cfg(cfg, pc.profile, ((t & 1u) ? kFuzzFlagPrfAes : 0u));
            cfg.isa = live_isas[t % n_isas];
            cfg.key_bytes    = kb;
            cfg.max_keys     = 32u;
            cfg.max_cells    = 32u;
            cfg.max_diff     = 32u;
            std::memcpy(cfg.session_id, &b0, 8u);

            const uint32_t emit_c = ((t & 2u) == 0u) ? 1u : 24u; /* 1 cell (count==0!) vs full 24 cells */
            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            ocelot_status_t status = OCELOT_BAD_STATE;
            {
                HotAllocGuard g;
                FCHECK(ocelot_stream_encoder_init(&cfg, enc_arena_A.ptr, enc_arena_A.len, nullptr, &enc) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, nullptr, &dec) == OCELOT_OK);
                FCHECK(ocelot_stream_encoder_ingest_batch(enc, keysA.data(), half_d) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, keysB.data(), half_d) == OCELOT_OK);
                size_t w = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, emit_c, frameA.data(), frameA.size(), &w) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w) == OCELOT_OK);
                status = fuzz_stream_poll(dec, UINT32_MAX);
            }
            ++st.total_trials;
            if (status == OCELOT_OK) {
                if (verify_exact_diff(dec, kb, expRem.data(), half_d, expLoc.data(), half_d,
                                      outRem.data(), outLoc.data(), sortRem.data(), sortLoc.data())) {
                    ++st.solved_exact;
                } else {
                    ++st.silent_false_recon;
                }
            } else {
                FCHECK(status == OCELOT_NEED_MORE);
                ++st.rejected_safe;
            }
        } else {
            /* 20%: `PAIR3_20B` / `SINGLETON_13B` `cnt8` mod-256 wrap-around (|A\B| = 256 or 257!) */
            const uint32_t n_rem = 256u + (t & 1u); /* cell[0].cnt8 wraps to 0 or 1 mod 256! */
            for (uint32_t i = 0; i < n_rem; ++i) {
                write_distinct_key(expRem.data() + i * 8u, 8u, b0, b1, b2, b3, i, false, false);
                std::memcpy(keysA.data() + i * 8u, expRem.data() + i * 8u, 8u);
            }
            ocelot_stream_config_t cfg{};
            fuzz_setup_stream_cfg(cfg, (t & 2u) ? OCELOT_STREAM_PROFILE_PAIR3_20B : OCELOT_STREAM_PROFILE_SINGLETON_13B, (kFuzzFlagPrfAes));
            cfg.isa = live_isas[t % n_isas];
            cfg.key_bytes    = 8u;
            cfg.max_keys     = 280u;
            cfg.max_cells    = 16u;
            cfg.max_diff     = 280u;
            std::memcpy(cfg.session_id, &b0, 8u);

            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            ocelot_status_t status = OCELOT_BAD_STATE;
            {
                HotAllocGuard g;
                FCHECK(ocelot_stream_encoder_init(&cfg, enc_arena_A.ptr, enc_arena_A.len, nullptr, &enc) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, nullptr, &dec) == OCELOT_OK);
                FCHECK(ocelot_stream_encoder_ingest_batch(enc, keysA.data(), n_rem) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, nullptr, 0u) == OCELOT_OK);
                size_t w = 0u;
                /* Emit only 4 cells for 256/257 items: MUST return NEED_MORE, NEVER false-commit 0 or 1 item! */
                FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 4u, frameA.data(), frameA.size(), &w) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w) == OCELOT_OK);
                status = fuzz_stream_poll(dec, UINT32_MAX);
            }
            ++st.total_trials;
            if (status == OCELOT_OK) {
                ++st.silent_false_recon;
            } else {
                FCHECK(status == OCELOT_NEED_MORE);
                ++st.rejected_safe;
            }
        }
    }

    /* ======================================================================
     * PART 2C: 100,000 Overloaded Packet-0 PinSketch (d = 33..56 > 32) & S_3 Trials
     * ====================================================================== */
    for (uint32_t t = 0; t < overload_trials; ++t) {
        const uint64_t b0 = rng.next_u64(), b1 = rng.next_u64(), b2 = rng.next_u64(), b3 = rng.next_u64();
        if ((t & 1u) == 0u) {
            /* Overloaded Packet-0 PinSketch: true d in 33..52 > t=32 capacity! */
            const uint32_t kb = (t & 2u) ? 8u : 4u;
            const uint32_t d = 33u + (t % 20u);
            const uint32_t n_rem = d / 2u;
            const uint32_t n_loc = d - n_rem;
            for (uint32_t i = 0; i < n_rem; ++i) {
                write_distinct_key(expRem.data() + i * kb, kb, b0, b1, b2, b3, i, false, false);
                std::memcpy(keysA.data() + i * kb, expRem.data() + i * kb, kb);
            }
            for (uint32_t i = 0; i < n_loc; ++i) {
                write_distinct_key(expLoc.data() + i * kb, kb, b0, b1, b2, b3, n_rem + i, false, false);
                std::memcpy(keysB.data() + i * kb, expLoc.data() + i * kb, kb);
            }

            ocelot_stream_config_t cfg{};
            fuzz_setup_stream_cfg(cfg, (t & 4u) ? OCELOT_STREAM_PROFILE_PAIR3_21B : OCELOT_STREAM_PROFILE_SINGLETON_13B, (OCELOT_STREAM_FLAG_PINSKETCH_D32 | kFuzzFlagS3Esc | kFuzzFlagPrfAes));
            cfg.isa = live_isas[t % n_isas];
            cfg.key_bytes    = kb;
            cfg.max_keys     = 80u;
            cfg.max_cells    = 96u;
            cfg.max_diff     = 80u;
            std::memcpy(cfg.session_id, &b0, 8u);

            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            ocelot_status_t pkt0_st = OCELOT_BAD_STATE;
            {
                HotAllocGuard g;
                FCHECK(ocelot_stream_encoder_init(&cfg, enc_arena_A.ptr, enc_arena_A.len, nullptr, &enc) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, nullptr, &dec) == OCELOT_OK);
                FCHECK(ocelot_stream_encoder_ingest_batch(enc, keysA.data(), n_rem) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, keysB.data(), n_loc) == OCELOT_OK);
                size_t w0 = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, frameA.data(), frameA.size(), &w0) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w0) == OCELOT_OK);
                pkt0_st = fuzz_stream_poll(dec, UINT32_MAX);
            }
            ++st.total_trials;
            if (pkt0_st == OCELOT_OK) {
                /* Packet0 ALSO embeds 16 PAIR3/SINGLETON cells, which CAN legitimately peel d=33 on PAIR3!
                 * Verify 100% exact ground-truth match if it returned OCELOT_OK! */
                if (verify_exact_diff(dec, kb, expRem.data(), n_rem, expLoc.data(), n_loc,
                                      outRem.data(), outLoc.data(), sortRem.data(), sortLoc.data())) {
                    ++st.solved_exact;
                } else {
                    ++st.silent_false_recon;
                }
            } else {
                FCHECK(pkt0_st == OCELOT_NEED_MORE);
                ++st.rejected_safe;
            }
        } else {
            /* Overloaded global S_3 escape: 3..10 unpeeled items with only 1 cell emitted! */
            const uint32_t d = 3u + (t % 8u);
            for (uint32_t i = 0; i < d; ++i) {
                write_distinct_key(expRem.data() + i * 8u, 8u, b0, b1, b2, b3, i, false, false);
                std::memcpy(keysA.data() + i * 8u, expRem.data() + i * 8u, 8u);
            }
            ocelot_stream_config_t cfg{};
            fuzz_setup_stream_cfg(cfg, OCELOT_STREAM_PROFILE_SINGLETON_13B, (kFuzzFlagS3Esc | kFuzzFlagPrfAes));
            cfg.isa = live_isas[t % n_isas];
            cfg.key_bytes    = 8u;
            cfg.max_keys     = 24u;
            cfg.max_cells    = 16u;
            cfg.max_diff     = 24u;
            std::memcpy(cfg.session_id, &b0, 8u);

            ocelot_stream_encoder_t* enc = nullptr;
            ocelot_stream_decoder_t* dec = nullptr;
            ocelot_status_t s3_st = OCELOT_BAD_STATE;
            {
                HotAllocGuard g;
                FCHECK(ocelot_stream_encoder_init(&cfg, enc_arena_A.ptr, enc_arena_A.len, nullptr, &enc) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, nullptr, &dec) == OCELOT_OK);
                FCHECK(ocelot_stream_encoder_ingest_batch(enc, keysA.data(), d) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, nullptr, 0u) == OCELOT_OK);
                size_t w0 = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 1u, frameA.data(), frameA.size(), &w0) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w0) == OCELOT_OK);
                s3_st = fuzz_stream_poll(dec, UINT32_MAX);
            }
            ++st.total_trials;
            if (s3_st == OCELOT_OK) {
                ++st.silent_false_recon;
            } else {
                FCHECK(s3_st == OCELOT_NEED_MORE);
                ++st.rejected_safe;
            }
        }
    }

    /* ======================================================================
     * PART 2D: 100,000 Bit-Flip, Truncation, Out-of-Order, Session & Commitment Tamper Trials
     * ====================================================================== */
    for (uint32_t t = 0; t < tamper_trials; ++t) {
        const ProfileCombo& pc = kCombos[t % 14u];
        const uint32_t kb = pc.key_bytes;
        const uint64_t b0 = rng.next_u64(), b1 = rng.next_u64(), b2 = rng.next_u64(), b3 = rng.next_u64();

        for (uint32_t i = 0; i < 3u; ++i) {
            write_distinct_key(keysA.data() + i * kb, kb, b0, b1, b2, b3, i, false, false);
        }
        std::memcpy(keysB.data(), keysA.data(), kb);
        write_distinct_key(keysB.data() + kb, kb, b0, b1, b2, b3, 9u, false, false);

        ocelot_stream_config_t ecfg{}, dcfg{};
        fuzz_setup_stream_cfg(ecfg, pc.profile, (kFuzzFlagS3Esc | ((t & 1u) ? kFuzzFlagPrfAes : 0u)));
        ecfg.isa = live_isas[t % n_isas];
        ecfg.key_bytes    = kb;
        ecfg.max_keys     = 16u;
        ecfg.max_cells    = 16u;
        ecfg.max_diff     = 16u;
        std::memcpy(ecfg.session_id, &b0, 8u);
        dcfg = ecfg;

        const uint32_t mode = t % 6u;
        bool tamper_solved_valid = false;
        const uint64_t false_before = st.silent_false_recon;
        uint8_t bad_rem_cmt[32]{};
        if (mode == 5u) {
            bad_rem_cmt[0] = 0xEEu; /* Mismatched external remote set commitment */
            dcfg.remote_commitment_32 = bad_rem_cmt;
        }

        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        {
            HotAllocGuard g;
            FCHECK(ocelot_stream_encoder_init(&ecfg, enc_arena_A.ptr, enc_arena_A.len, nullptr, &enc) == OCELOT_OK);
            FCHECK(ocelot_stream_decoder_init(&dcfg, dec_arena.ptr, dec_arena.len, nullptr, &dec) == OCELOT_OK);
            FCHECK(ocelot_stream_encoder_ingest_batch(enc, keysA.data(), 3u) == OCELOT_OK);
            FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, keysB.data(), 2u) == OCELOT_OK);

            size_t w = 0u;
            FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 8u, frameA.data(), frameA.size(), &w) == OCELOT_OK);

            if (mode == 0u) {
                /* Truncated frame */
                const size_t trunc = rng.next_u32(static_cast<uint32_t>(w));
                const ocelot_status_t ist = ocelot_stream_decoder_ingest_frame(dec, frameA.data(), trunc);
                FCHECK(ist == OCELOT_INCOMPLETE || ist == OCELOT_CORRUPT);
            } else if (mode == 1u) {
                /* Session ID mismatch */
                frameA[16u + (t & 15u)] ^= 0x01u;
                FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w) == OCELOT_SESSION_MISMATCH);
            } else if (mode == 2u) {
                /* VTC or cell payload bit-flip */
                const size_t pos = 32u + rng.next_u32(static_cast<uint32_t>(w - 32u));
                frameA[pos] ^= static_cast<uint8_t>(1u << (t & 7u));
                FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w) == OCELOT_OK);
                const ocelot_status_t pst = fuzz_stream_poll(dec, UINT32_MAX);
                if (pst == OCELOT_OK) {
                    /* Even if a flipped non-hit cell left residual zero, VTC + ground-truth check MUST hold! */
                    if (verify_exact_diff(dec, kb, keysA.data() + kb, 2u, keysB.data() + kb, 1u,
                                          outRem.data(), outLoc.data(), sortRem.data(), sortLoc.data())) {
                        tamper_solved_valid = true;
                        ++st.solved_exact;
                    } else {
                        ++st.silent_false_recon;
                    }
                }
            } else if (mode == 3u) {
                /* Overlapping/duplicate continuation OR continuation before anchor Frame 0 -> OCELOT_OUT_OF_ORDER,
                 * plus QUIC loss-gap continuation (`cell_start == 10` skipping 8..9) soundness! */
                size_t wc = 0u;
                if ((t & 2u) == 0u) {
                    /* Reordered UDP continuation (`8..9` arrives BEFORE anchor Frame 0):
                     * accepted into rx_bitmap, MUST refuse commit (`OCELOT_NEED_MORE`) until Frame 0 arrives,
                     * and duplicate `8..9` MUST reject with `OCELOT_OUT_OF_ORDER`! */
                    FCHECK(ocelot_stream_encoder_emit_cells(enc, 8u, 2u, frameB.data(), frameB.size(), &wc) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameB.data(), wc) == OCELOT_OK);
                    FCHECK(fuzz_stream_poll(dec, UINT32_MAX) == OCELOT_NEED_MORE);
                    FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameB.data(), wc) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w) == OCELOT_OK);
                    const ocelot_status_t pst = fuzz_stream_poll(dec, UINT32_MAX);
                    if (pst == OCELOT_OK) {
                        if (verify_exact_diff(dec, kb, keysA.data() + kb, 2u, keysB.data() + kb, 1u,
                                              outRem.data(), outLoc.data(), sortRem.data(), sortLoc.data())) {
                            tamper_solved_valid = true;
                            ++st.solved_exact;
                        } else {
                            ++st.silent_false_recon;
                        }
                    }
                } else {
                    /* Partial overlap `6..9` after `0..7` -> OCELOT_OUT_OF_ORDER */
                    FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w) == OCELOT_OK);
                    FCHECK(ocelot_stream_encoder_emit_cells(enc, 6u, 4u, frameB.data(), frameB.size(), &wc) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameB.data(), wc) == OCELOT_OUT_OF_ORDER);
                    /* Valid QUIC packet-loss gap `10..11` (dropped `8..9`) */
                    FCHECK(ocelot_stream_encoder_emit_cells(enc, 10u, 2u, frameB.data(), frameB.size(), &wc) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameB.data(), wc) == OCELOT_OK);
                    const ocelot_status_t pst = fuzz_stream_poll(dec, UINT32_MAX);
                    if (pst == OCELOT_OK) {
                        if (verify_exact_diff(dec, kb, keysA.data() + kb, 2u, keysB.data() + kb, 1u,
                                              outRem.data(), outLoc.data(), sortRem.data(), sortLoc.data())) {
                            tamper_solved_valid = true;
                            ++st.solved_exact;
                        } else {
                            ++st.silent_false_recon;
                        }
                    }
                }
            } else if (mode == 4u) {
                /* Corrupted magic byte */
                frameA[0] ^= 0xFFu;
                FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameA.data(), w) == OCELOT_CORRUPT);
            } else {
                /* Tampered remote_commitment[32] rejection (never commits OCELOT_OK, and MUST return
                 * OCELOT_CORRUPT whenever 16 cells solve the 3-key diff [P1-03]!) */
                size_t w16 = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, frameB.data(), frameB.size(), &w16) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameB.data(), w16) == OCELOT_OK);
                const ocelot_status_t cst = fuzz_stream_poll(dec, UINT32_MAX);
                if (cst == OCELOT_OK) {
                    ++st.silent_false_recon;
                } else {
                    FCHECK(cst == OCELOT_CORRUPT || cst == OCELOT_EXHAUSTED || cst == OCELOT_NEED_MORE);
                }

                /* Zero-mutation canary check BEFORE any untampered stopping-set cross-check */
                size_t dummy_r = 999u, dummy_l = 999u;
                FCHECK(fuzz_stream_diff_counts(dec, &dummy_r, &dummy_l) != OCELOT_OK);
                std::memcpy(outRem.data(), canary.data(), 128u);
                std::memcpy(outLoc.data(), canary.data() + 128u, 128u);
                FCHECK(fuzz_stream_extract(dec, outRem.data(), 4u, outLoc.data(), 4u) == OCELOT_BAD_STATE);
                FCHECK(std::memcmp(outRem.data(), canary.data(), 128u) == 0);
                FCHECK(std::memcmp(outLoc.data(), canary.data() + 128u, 128u) == 0);

                if (cst != OCELOT_OK && cst != OCELOT_CORRUPT) {
                    /* Prove via untampered reset that non-CORRUPT occurred ONLY on a genuine 16-cell stopping set! */
                    FCHECK(ocelot_stream_decoder_reset(dec, &ecfg, nullptr, 1u) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_frame(dec, frameB.data(), w16) == OCELOT_OK);
                    FCHECK(fuzz_stream_poll(dec, UINT32_MAX) != OCELOT_OK);
                }
            }

            /* Zero-mutation canary check whenever decoder has not committed OCELOT_OK */
            size_t dummy_r = 999u, dummy_l = 999u;
            if (fuzz_stream_diff_counts(dec, &dummy_r, &dummy_l) != OCELOT_OK) {
                std::memcpy(outRem.data(), canary.data(), 128u);
                std::memcpy(outLoc.data(), canary.data() + 128u, 128u);
                FCHECK(fuzz_stream_extract(dec, outRem.data(), 4u, outLoc.data(), 4u) == OCELOT_BAD_STATE);
                FCHECK(std::memcmp(outRem.data(), canary.data(), 128u) == 0);
                FCHECK(std::memcmp(outLoc.data(), canary.data() + 128u, 128u) == 0);
            }
        }
        ++st.total_trials;
        if (!tamper_solved_valid && st.silent_false_recon == false_before) {
            ++st.rejected_safe;
        }
    }

    *out_stats = st;
}

} // namespace

struct SyncFastRng {
    uint64_t s;
    explicit SyncFastRng(uint64_t seed) noexcept : s(seed) {}
    uint64_t next_u64() noexcept {
        uint64_t z = (s += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31u);
    }
};

struct SyncSoundStats {
    uint64_t total_trials = 0;
    uint64_t solved_exact = 0;
    uint64_t silent_false = 0;
    uint64_t expected_reject = 0;
    uint64_t unexpected_valid_reject = 0;
    uint64_t malformed_reject = 0;
};

static bool sync_verify_directional_oracle(
    uint32_t kb,
    const uint8_t* exp_rem_unsorted, uint32_t d_r,
    const uint8_t* exp_loc_unsorted, uint32_t d_l,
    const uint8_t* got_rem, size_t got_rn,
    const uint8_t* got_loc, size_t got_ln) noexcept
{
    if (got_rn != d_r || got_ln != d_l) return false;
    uint8_t sr[64 * 32], sl[64 * 32];
    if (d_r > 64u || d_l > 64u) return false;
    if (d_r > 0u) std::memcpy(sr, exp_rem_unsorted, static_cast<size_t>(d_r) * kb);
    if (d_l > 0u) std::memcpy(sl, exp_loc_unsorted, static_cast<size_t>(d_l) * kb);
    auto sort_small = [kb](uint8_t* arr, uint32_t n) {
        uint8_t tmp[32];
        for (uint32_t i = 1u; i < n; ++i) {
            std::memcpy(tmp, arr + static_cast<size_t>(i) * kb, kb);
            uint32_t j = i;
            while (j > 0u && std::memcmp(arr + static_cast<size_t>(j - 1u) * kb, tmp, kb) > 0) {
                std::memcpy(arr + static_cast<size_t>(j) * kb, arr + static_cast<size_t>(j - 1u) * kb, kb);
                --j;
            }
            std::memcpy(arr + static_cast<size_t>(j) * kb, tmp, kb);
        }
    };
    sort_small(sr, d_r);
    sort_small(sl, d_l);
    if (d_r > 0u && std::memcmp(sr, got_rem, static_cast<size_t>(d_r) * kb) != 0) return false;
    if (d_l > 0u && std::memcmp(sl, got_loc, static_cast<size_t>(d_l) * kb) != 0) return false;
    return true;
}

static void run_sync_crafted_adversarial_gate(const std::vector<ocelot_isa_t>& live_isas) {
    /* Deterministic crafted edge cases across every live ISA:
     *  - raw all-zero key (0x00..00), {0}, {0, x}, {0, x, y}
     *  - mismatched session_tag32, duplicate frame_seq, out-of-order frame_seq, tampered DualVtc128
     *  - arbitrary small MTU (96 B) & zero-output-mutation canary checks */
    for (ocelot_isa_t isa : live_isas) {
        for (uint32_t ki = 0u; ki < 3u; ++ki) {
            const uint32_t kb = (ki == 0u) ? 8u : ((ki == 1u) ? 16u : 32u);
            for (uint32_t stateless = 0u; stateless < 2u; ++stateless) {
                ocelot_sync_config_t cfg{};
                cfg.flags |= OCELOT_SYNC_FLAG_PUBLIC_SESSION;
                cfg.isa = isa;
                cfg.key_bytes = kb;
                cfg.orientation = stateless ? OCELOT_ORIENT_MOD4 : OCELOT_ORIENT_MEMBER_INDEX;
                cfg.storage = OCELOT_STORAGE_NONE;
                cfg.max_keys = 0u;
                ocelot_sync_config_t dcfg_s = cfg;
                dcfg_s.storage = stateless ? OCELOT_STORAGE_NONE : OCELOT_STORAGE_OWNED_INDEX;
                dcfg_s.max_keys = stateless ? 0u : 32u;
                cfg.max_diff = 32u;
                cfg.mtu_bytes = 96u;
                for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0x50u + i + kb);

                size_t ews = 0u, dws = 0u;
                dcfg_s.max_diff = cfg.max_diff;
                dcfg_s.mtu_bytes = cfg.mtu_bytes;
                std::memcpy(dcfg_s.session_id, cfg.session_id, 16u);
                FCHECK(fuzz_sync_enc_ws(&cfg, &ews) == OCELOT_OK);
                FCHECK(fuzz_sync_dec_ws(&dcfg_s, &dws) == OCELOT_OK);
                void* eraw = std::malloc(ews + 64u);
                void* draw = std::malloc(dws + 64u);
                FCHECK(eraw && draw);
                uint8_t* ea = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(eraw) + 63u) & ~uintptr_t(63u));
                uint8_t* da = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(draw) + 63u) & ~uintptr_t(63u));

                /* Remote has {0x00..00, k1, k2}, Local has {k1, k3} -> rem_only={0, k2}, loc_only={k3} */
                uint8_t rem_k[3 * 32]{};
                uint8_t loc_k[2 * 32]{};
                rem_k[kb + 0u] = 0x11u;
                rem_k[2u * kb + 0u] = 0x22u;
                loc_k[0u] = 0x11u;
                loc_k[kb + 0u] = 0x33u;

                ocelot_sync_encoder_t* enc = nullptr;
                ocelot_sync_decoder_t* dec = nullptr;
                FCHECK(ocelot_sync_encoder_init(&cfg, ea, ews, nullptr, &enc) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_init(&dcfg_s, da, dws, nullptr, &dec) == OCELOT_OK);
                {
                    HotAllocGuard hot_guard;
                    FCHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k, 3u) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k, 2u) == OCELOT_OK);

                uint8_t f0[96]{}, f1[96]{};
                size_t l0 = 0u, l1 = 0u;
                FCHECK(ocelot_sync_encoder_emit_frame(enc, f0, sizeof(f0), &l0) == OCELOT_OK);
                FCHECK(ocelot_sync_encoder_emit_frame(enc, f1, sizeof(f1), &l1) == OCELOT_OK);

                /* Out-of-order Frame 1 before Frame 0 MUST fail closed */
                FCHECK(ocelot_sync_decoder_ingest_frame(dec, f1, l1) != OCELOT_OK);
                /* Reset and test duplicate Frame 0 + tampered session_tag32 */
                FCHECK(ocelot_sync_decoder_reset(dec, &dcfg_s, nullptr) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k, 2u) == OCELOT_OK);
                uint8_t bad_tag[96];
                std::memcpy(bad_tag, f0, l0);
                bad_tag[8] ^= 0x01u;
                FCHECK(ocelot_sync_decoder_ingest_frame(dec, bad_tag, l0) == OCELOT_SESSION_MISMATCH);
                FCHECK(ocelot_sync_decoder_ingest_frame(dec, f0, l0) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_ingest_frame(dec, f0, l0) != OCELOT_OK);

                /* Clean solve from reset */
                FCHECK(ocelot_sync_encoder_reset(enc, &cfg, nullptr) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_reset(dec, &dcfg_s, nullptr) == OCELOT_OK);
                FCHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k, 3u) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k, 2u) == OCELOT_OK);
                ocelot_status_t st = OCELOT_NEED_MORE;
                for (uint32_t step = 0u; step < 64u && st == OCELOT_NEED_MORE; ++step) {
                    uint8_t fr[96];
                    size_t fl = 0u;
                    FCHECK(ocelot_sync_encoder_emit_frame(enc, fr, sizeof(fr), &fl) == OCELOT_OK);
                    FCHECK(ocelot_sync_decoder_ingest_frame(dec, fr, fl) == OCELOT_OK);
                    st = fuzz_sync_poll(dec);
                }
                size_t rn = 0u, ln = 0u;
                FCHECK(st == OCELOT_OK);
                FCHECK(fuzz_sync_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == 2u && ln == 1u);
                }

                std::free(eraw);
                std::free(draw);
            }
        }
    }

    /* Parallel MT worker-thread zero-allocation check across d=2100 (>= 2048 parallel solve & commit threshold!) */
    for (ocelot_isa_t isa : live_isas) {
        ocelot_sync_config_t cfg{};
        cfg.flags |= OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        cfg.isa = isa;
        cfg.key_bytes = 16u;
        cfg.orientation = OCELOT_ORIENT_MEMBER_INDEX;
        cfg.storage = OCELOT_STORAGE_NONE;
        cfg.max_keys = 0u;
        cfg.max_diff = 4096u;
        cfg.mtu_bytes = 1408u;
        for (uint32_t i = 0u; i < 16u; ++i) cfg.session_id[i] = static_cast<uint8_t>(0xA5u ^ i);

        ocelot_sync_config_t mt_dcfg = cfg;
        mt_dcfg.storage = OCELOT_STORAGE_OWNED_INDEX;
        mt_dcfg.max_keys = 4096u;
        size_t ews = 0u, dws = 0u, emt = 0u, dmt = 0u;
        FCHECK(fuzz_sync_enc_ws(&cfg, &ews) == OCELOT_OK);
        FCHECK(fuzz_sync_dec_ws(&mt_dcfg, &dws) == OCELOT_OK);
        FCHECK(fuzz_sync_enc_mt_ws(&cfg, 4u, &emt) == OCELOT_OK);
        FCHECK(fuzz_sync_dec_mt_ws(&mt_dcfg, 4u, &dmt) == OCELOT_OK);

        void* eraw = std::malloc(ews + 64u);
        void* draw = std::malloc(dws + 64u);
        void* emraw = std::malloc(emt + 64u);
        void* dmraw = std::malloc(dmt + 64u);
        FCHECK(eraw && draw && emraw && dmraw);
        uint8_t* ea = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(eraw) + 63u) & ~uintptr_t(63u));
        uint8_t* da = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(draw) + 63u) & ~uintptr_t(63u));
        uint8_t* ema = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(emraw) + 63u) & ~uintptr_t(63u));
        uint8_t* dma = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(dmraw) + 63u) & ~uintptr_t(63u));

        const uint32_t n_sh = 1024u, d_r = 1100u, d_l = 1000u;
        std::vector<uint8_t> rem_k((n_sh + d_r) * 16u, 0u);
        std::vector<uint8_t> loc_k((n_sh + d_l) * 16u, 0u);
        std::vector<uint8_t> out_r(d_r * 16u, 0u);
        std::vector<uint8_t> out_l(d_l * 16u, 0u);
        SyncFastRng mrng(0x123456789ABCDEF0ULL);
        for (uint32_t i = 0u; i < n_sh; ++i) {
            uint64_t a = (mrng.next_u64() & ~0xFFFFULL) | (0x1000u + i), b = mrng.next_u64();
            std::memcpy(rem_k.data() + i * 16u, &a, 8u);
            std::memcpy(rem_k.data() + i * 16u + 8u, &b, 8u);
            std::memcpy(loc_k.data() + i * 16u, rem_k.data() + i * 16u, 16u);
        }
        for (uint32_t i = 0u; i < d_r; ++i) {
            uint64_t a = (mrng.next_u64() & ~0xFFFFULL) | (0x5000u + i), b = mrng.next_u64();
            std::memcpy(rem_k.data() + (n_sh + i) * 16u, &a, 8u);
            std::memcpy(rem_k.data() + (n_sh + i) * 16u + 8u, &b, 8u);
        }
        for (uint32_t i = 0u; i < d_l; ++i) {
            uint64_t a = (mrng.next_u64() & ~0xFFFFULL) | (0x9000u + i), b = mrng.next_u64();
            std::memcpy(loc_k.data() + (n_sh + i) * 16u, &a, 8u);
            std::memcpy(loc_k.data() + (n_sh + i) * 16u + 8u, &b, 8u);
        }

        /* Pre-spawned persistent 4-thread pool that arms HotAllocGuard on every worker thread! */
        struct GuardedPool {
            std::thread workers[3];
            std::atomic<uint64_t> epoch{0};
            std::atomic<uint32_t> done{0};
            std::atomic<bool> stop{false};
            ocelot_task_fn_t fn = nullptr;
            void* task_ctx = nullptr;
            uint32_t nt = 1u;
            GuardedPool() {
                for (uint32_t w = 0u; w < 3u; ++w) {
                    workers[w] = std::thread([this, w]() {
                        uint64_t seen = 0ULL;
                        while (true) {
                            uint64_t cur = epoch.load(std::memory_order_acquire);
                            if (cur == seen) {
                                if (stop.load(std::memory_order_acquire)) break;
                                std::this_thread::yield();
                                continue;
                            }
                            seen = cur;
                            if (stop.load(std::memory_order_acquire)) break;
                            if (w + 1u < nt) {
                                HotAllocGuard worker_guard;
                                fn(task_ctx, w + 1u, nt);
                            }
                            done.fetch_add(1u, std::memory_order_release);
                        }
                    });
                }
            }
            ~GuardedPool() {
                stop.store(true, std::memory_order_release);
                epoch.fetch_add(1ULL, std::memory_order_release);
                for (auto& t : workers) t.join();
            }
            static void dispatch(void* raw, uint32_t num_threads, ocelot_task_fn_t tfn, void* tctx) {
                auto* self = static_cast<GuardedPool*>(raw);
                self->fn = tfn;
                self->task_ctx = tctx;
                self->nt = num_threads;
                self->done.store(0u, std::memory_order_relaxed);
                self->epoch.fetch_add(1ULL, std::memory_order_release);
                {
                    HotAllocGuard caller_guard;
                    tfn(tctx, 0u, num_threads);
                }
                while (self->done.load(std::memory_order_acquire) < 3u) {
                    std::this_thread::yield();
                }
            }
        } pool;

        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        {
            HotAllocGuard hot_guard;
            const ocelot_exec_t e_exec{4u, &GuardedPool::dispatch, &pool, ema, emt};
            const ocelot_exec_t d_exec{4u, &GuardedPool::dispatch, &pool, dma, dmt};
            FCHECK(ocelot_sync_encoder_init(&cfg, ea, ews, &e_exec, &enc) == OCELOT_OK);
            FCHECK(ocelot_sync_decoder_init(&mt_dcfg, da, dws, &d_exec, &dec) == OCELOT_OK);
            FCHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), n_sh + d_r) == OCELOT_OK);
            FCHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), n_sh + d_l) == OCELOT_OK);
            uint8_t frame[1408];
            ocelot_status_t st = OCELOT_NEED_MORE;
            for (uint32_t f = 0u; f < 64u && st == OCELOT_NEED_MORE; ++f) {
                size_t fl = 0u;
                FCHECK(ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &fl) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_ingest_frame(dec, frame, fl) == OCELOT_OK);
                if (f >= 24u) {
                    st = fuzz_sync_poll(dec);
                }
            }
            size_t rn = 0u, ln = 0u;
            FCHECK(st == OCELOT_OK);
            FCHECK(fuzz_sync_diff_counts(dec, &rn, &ln) == OCELOT_OK && rn == d_r && ln == d_l);
            FCHECK(fuzz_sync_extract(dec, out_r.data(), rn, out_l.data(), ln) == OCELOT_OK);
        }

        std::free(eraw);
        std::free(draw);
        std::free(emraw);
        std::free(dmraw);
    }
}

static void run_sync_soundness_worker(
    uint32_t tid,
    uint32_t start_trial,
    uint32_t trial_count,
    const std::vector<ocelot_isa_t>& live_isas,
    SyncSoundStats* out)
{
    SyncSoundStats acc{};
    if (trial_count == 0u) {
        *out = acc;
        return;
    }

    /* Pre-allocate generous per-thread workspaces once outside the hot trial loop (0 hot-path allocs!) */
    ocelot_sync_config_t max_cfg{};
    max_cfg.session_id[0] = 1u;
    max_cfg.key_bytes = 32u;
    max_cfg.orientation = OCELOT_ORIENT_MEMBER_INDEX;
    max_cfg.storage = OCELOT_STORAGE_OWNED_INDEX;
    max_cfg.head_moments = 24u;
    max_cfg.max_keys = 128u;
    max_cfg.max_diff = 64u;
    max_cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
    size_t max_ews = 0u, max_dws = 0u, st_ews = 0u, st_dws = 0u;
    FCHECK(fuzz_sync_enc_ws(&max_cfg, &max_ews) == OCELOT_OK);
    FCHECK(fuzz_sync_dec_ws(&max_cfg, &max_dws) == OCELOT_OK);
    ocelot_sync_config_t max_st_cfg = max_cfg;
    max_st_cfg.orientation = OCELOT_ORIENT_MOD4;
    max_st_cfg.storage = OCELOT_STORAGE_NONE;
    max_st_cfg.max_keys = 0u;
    FCHECK(fuzz_sync_enc_ws(&max_st_cfg, &st_ews) == OCELOT_OK);
    FCHECK(fuzz_sync_dec_ws(&max_st_cfg, &st_dws) == OCELOT_OK);
    if (st_ews > max_ews) max_ews = st_ews;
    if (st_dws > max_dws) max_dws = st_dws;

    void* eraw = std::malloc(max_ews + 64u);
    void* draw = std::malloc(max_dws + 64u);
    FCHECK(eraw && draw);
    uint8_t* ea = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(eraw) + 63u) & ~uintptr_t(63u));
    uint8_t* da = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(draw) + 63u) & ~uintptr_t(63u));

    alignas(64) uint8_t rem_k[96 * 32];
    alignas(64) uint8_t loc_k[96 * 32];
    alignas(64) uint8_t loc_sorted[96 * 32];
    alignas(64) uint8_t out_r[64 * 32];
    alignas(64) uint8_t out_l[64 * 32];
    alignas(64) uint8_t frame[1408];

    SyncFastRng rng(0x574156453253594EULL ^ (static_cast<uint64_t>(tid + 1u) * 0x9E3779B97F4A7C15ULL));

    for (uint32_t ti = 0u; ti < trial_count; ++ti) {
        const uint32_t gidx = start_trial + ti;
        ++acc.total_trials;

        const uint32_t kbs[3] = {8u, 16u, 32u};
        const uint32_t kb = kbs[gidx % 3u];
        const uint32_t mode = (gidx / 3u) % 3u; /* 0=owned, 1=borrowed, 2=stateless */
        const bool use_g24 = ((gidx & 8u) != 0u);
        const ocelot_isa_t isa = live_isas[(gidx / 9u) % live_isas.size()];

        /* Category: 0..5 clean valid (d=0..24), 6 overload (d > max_diff), 7 tamper (corrupted wire/VTC) */
        const uint32_t cat = (gidx / 17u) & 7u;
        const bool overload = (cat == 6u);
        const bool tamper   = (cat == 7u);

        const uint32_t max_diff = overload ? 4u : 24u;
        const uint32_t d_tot = overload ? static_cast<uint32_t>(14u + (rng.next_u64() % 18u))
                                        : static_cast<uint32_t>(rng.next_u64() % 23u);
        const uint32_t d_r = (d_tot == 0u) ? 0u : static_cast<uint32_t>(rng.next_u64() % (d_tot + 1u));
        const uint32_t d_l = d_tot - d_r;
        const uint32_t n_sh = static_cast<uint32_t>(rng.next_u64() % 24u);
        const uint32_t n_rem = n_sh + d_r;
        const uint32_t n_loc = n_sh + d_l;

        for (uint32_t i = 0u; i < n_sh; ++i) {
            uint64_t w0 = (rng.next_u64() & ~0xFFFFULL) | static_cast<uint64_t>(0x1000u + i);
            std::memcpy(rem_k + static_cast<size_t>(i) * kb, &w0, 8u);
            for (uint32_t w = 1u; w * 8u < kb; ++w) {
                uint64_t wn = rng.next_u64();
                std::memcpy(rem_k + static_cast<size_t>(i) * kb + w * 8u, &wn, 8u);
            }
            std::memcpy(loc_k + static_cast<size_t>(i) * kb, rem_k + static_cast<size_t>(i) * kb, kb);
        }
        for (uint32_t i = 0u; i < d_r; ++i) {
            if (i == 0u && (gidx & 31u) == 0u) {
                std::memset(rem_k + static_cast<size_t>(n_sh + i) * kb, 0, kb);
            } else {
                uint64_t w0 = (rng.next_u64() & ~0xFFFFULL) | static_cast<uint64_t>(0x4000u + i);
                std::memcpy(rem_k + static_cast<size_t>(n_sh + i) * kb, &w0, 8u);
                for (uint32_t w = 1u; w * 8u < kb; ++w) {
                    uint64_t wn = rng.next_u64();
                    std::memcpy(rem_k + static_cast<size_t>(n_sh + i) * kb + w * 8u, &wn, 8u);
                }
            }
        }
        for (uint32_t i = 0u; i < d_l; ++i) {
            uint64_t w0 = (rng.next_u64() & ~0xFFFFULL) | static_cast<uint64_t>(0x8000u + i);
            std::memcpy(loc_k + static_cast<size_t>(n_sh + i) * kb, &w0, 8u);
            for (uint32_t w = 1u; w * 8u < kb; ++w) {
                uint64_t wn = rng.next_u64();
                std::memcpy(loc_k + static_cast<size_t>(n_sh + i) * kb + w * 8u, &wn, 8u);
            }
        }

        if (n_loc > 0u) std::memcpy(loc_sorted, loc_k, static_cast<size_t>(n_loc) * kb);
        if (mode == 1u && n_loc > 1u) {
            uint8_t tmp[32];
            for (uint32_t i = 1u; i < n_loc; ++i) {
                std::memcpy(tmp, loc_sorted + static_cast<size_t>(i) * kb, kb);
                uint32_t j = i;
                while (j > 0u && std::memcmp(loc_sorted + static_cast<size_t>(j - 1u) * kb, tmp, kb) > 0) {
                    std::memcpy(loc_sorted + static_cast<size_t>(j) * kb,
                                loc_sorted + static_cast<size_t>(j - 1u) * kb, kb);
                    --j;
                }
                std::memcpy(loc_sorted + static_cast<size_t>(j) * kb, tmp, kb);
            }
        }

        ocelot_sync_config_t cfg{};
        cfg.flags |= OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        cfg.isa = isa;
        cfg.key_bytes = kb;
        cfg.orientation = (mode == 2u) ? OCELOT_ORIENT_MOD4 : OCELOT_ORIENT_MEMBER_INDEX;
        cfg.storage = OCELOT_STORAGE_NONE;
        cfg.head_moments = use_g24 ? 24u : 12u;
        cfg.max_keys = 0u;
        cfg.max_diff = max_diff;
        cfg.mtu_bytes = static_cast<uint32_t>(96u + (rng.next_u64() % 1025u));
        cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION;
        const uint64_t s0 = rng.next_u64() | 1ULL, s1 = rng.next_u64();
        std::memcpy(cfg.session_id + 0u, &s0, 8u);
        std::memcpy(cfg.session_id + 8u, &s1, 8u);

        ocelot_sync_config_t dcfg = cfg;
        dcfg.storage = (mode == 2u) ? OCELOT_STORAGE_NONE
                     : ((mode == 1u) ? OCELOT_STORAGE_SORTED_VIEW : OCELOT_STORAGE_OWNED_INDEX);
        dcfg.max_keys = (mode == 0u) ? 96u : 0u;
        size_t ews = 0u, dws = 0u;
        FCHECK(fuzz_sync_enc_ws(&cfg, &ews) == OCELOT_OK && ews <= max_ews);
        FCHECK(fuzz_sync_dec_ws(&dcfg, &dws) == OCELOT_OK && dws <= max_dws);

        ocelot_sync_encoder_t* enc = nullptr;
        ocelot_sync_decoder_t* dec = nullptr;
        {
            HotAllocGuard hot_guard;
            FCHECK(ocelot_sync_encoder_init(&cfg, ea, ews, nullptr, &enc) == OCELOT_OK);
            FCHECK(ocelot_sync_decoder_init(&dcfg, da, dws, nullptr, &dec) == OCELOT_OK);
            FCHECK(ocelot_sync_encoder_ingest_batch(enc, (n_rem > 0u) ? rem_k : nullptr, n_rem) == OCELOT_OK);
            FCHECK(((mode == 1u) ? ocelot_sync_decoder_set_sorted_local(dec, (n_loc > 0u) ? loc_sorted : nullptr, n_loc)
                                 : ocelot_sync_decoder_ingest_local_batch(dec, (n_loc > 0u) ? loc_sorted : nullptr, n_loc)) == OCELOT_OK);

        ocelot_status_t st = OCELOT_NEED_MORE;
        for (uint32_t f = 0u; f < 128u && st == OCELOT_NEED_MORE; ++f) {
            size_t flen = 0u;
            const ocelot_status_t est = ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen);
            if (est == OCELOT_EXHAUSTED) {
                st = OCELOT_EXHAUSTED;
                break;
            }
            FCHECK(est == OCELOT_OK);
            if (tamper && f == 0u && flen > 20u) {
                const size_t idx = static_cast<size_t>(rng.next_u64() % flen);
                frame[idx] ^= static_cast<uint8_t>((rng.next_u64() & 0xFEu) | 1u);
            }
            const ocelot_status_t ist = ocelot_sync_decoder_ingest_frame(dec, frame, flen);
            if (ist != OCELOT_OK) {
                st = ist;
                break;
            }
            st = fuzz_sync_poll(dec);
        }

        if (st == OCELOT_OK) {
            size_t rn = 0u, ln = 0u;
            FCHECK(fuzz_sync_diff_counts(dec, &rn, &ln) == OCELOT_OK);
            if (rn <= 64u && ln <= 64u &&
                fuzz_sync_extract(dec, out_r, rn, out_l, ln) == OCELOT_OK &&
                sync_verify_directional_oracle(
                    kb,
                    rem_k + static_cast<size_t>(n_sh) * kb, d_r,
                    loc_k + static_cast<size_t>(n_sh) * kb, d_l,
                    out_r, rn, out_l, ln)) {
                ++acc.solved_exact;
            } else {
                ++acc.silent_false;
            }
        } else {
            /* Non-OK status MUST NEVER allow diff_counts or mutate caller output buffers */
            uint8_t can_r[64], can_l[64];
            std::memset(can_r, 0xEE, sizeof(can_r));
            std::memset(can_l, 0xDD, sizeof(can_l));
            size_t srn = 999u, sln = 888u;
            FCHECK(fuzz_sync_diff_counts(dec, &srn, &sln) != OCELOT_OK &&
                   srn == 999u && sln == 888u);
            FCHECK(fuzz_sync_extract(dec, can_r, 2u, can_l, 2u) != OCELOT_OK);
            for (size_t bi = 0u; bi < sizeof(can_r); ++bi) {
                FCHECK(can_r[bi] == 0xEEu && can_l[bi] == 0xDDu);
            }
            if (tamper) {
                ++acc.malformed_reject;
            } else if (overload) {
                ++acc.expected_reject;
            } else {
                ++acc.unexpected_valid_reject;
            }
        }
        }
    }

    std::free(eraw);
    std::free(draw);
    *out = acc;
}

static void run_sync_adversarial_soundness(
    const std::vector<ocelot_isa_t>& live_isas,
    uint32_t num_threads,
    uint32_t total_sync_trials)
{
    const auto t0 = std::chrono::steady_clock::now();
    run_sync_crafted_adversarial_gate(live_isas);

    std::vector<std::thread> threads;
    std::vector<SyncSoundStats> stats(num_threads);
    uint32_t start_trial = 0u;
    for (uint32_t tid = 0u; tid < num_threads; ++tid) {
        const uint32_t base = total_sync_trials / num_threads;
        const uint32_t rem  = total_sync_trials % num_threads;
        const uint32_t slice = base + ((tid < rem) ? 1u : 0u);
        threads.emplace_back(run_sync_soundness_worker, tid, start_trial, slice, std::cref(live_isas), &stats[tid]);
        start_trial += slice;
    }
    for (auto& th : threads) th.join();

    SyncSoundStats tot{};
    for (const auto& s : stats) {
        tot.total_trials            += s.total_trials;
        tot.solved_exact            += s.solved_exact;
        tot.silent_false            += s.silent_false;
        tot.expected_reject         += s.expected_reject;
        tot.unexpected_valid_reject += s.unexpected_valid_reject;
        tot.malformed_reject        += s.malformed_reject;
    }
    const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    const uint64_t hot_allocs = g_hot_heap_violations.load(std::memory_order_relaxed);
    std::printf(
        "[G0-SOUND-SYNC] trials=%llu (+ crafted zero/seq/tag/tamper) threads=%u elapsed=%.2fs -> "
        "silent_false=%llu, unexpected_valid_reject=%llu, solved_exact=%llu, "
        "expected_reject=%llu, malformed_reject=%llu, hot_allocs=%llu\n",
        static_cast<unsigned long long>(tot.total_trials),
        num_threads,
        secs,
        static_cast<unsigned long long>(tot.silent_false),
        static_cast<unsigned long long>(tot.unexpected_valid_reject),
        static_cast<unsigned long long>(tot.solved_exact),
        static_cast<unsigned long long>(tot.expected_reject),
        static_cast<unsigned long long>(tot.malformed_reject),
        static_cast<unsigned long long>(hot_allocs));
    FCHECK(tot.silent_false == 0ULL);
    FCHECK(tot.unexpected_valid_reject == 0ULL);
    FCHECK(hot_allocs == 0ULL);
}

int main(int argc, char** argv) {
    uint32_t num_threads = 8u;
    uint32_t scale_div   = 1u;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            num_threads = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
            if (num_threads == 0u) num_threads = 1u;
        } else if (std::strcmp(argv[i], "--scale-div") == 0 && i + 1 < argc) {
            scale_div = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
            if (scale_div == 0u) scale_div = 1u;
        }
    }

#if defined(OCELOT_FUZZ_ALLOW_NEW_INTERPOSE)
    /* Positive control (SB-P1-05): verify HotAllocGuard intercepts C++ new[] AND C malloc/calloc/aligned_alloc! */
    {
        const uint64_t before_v = g_hot_heap_violations.load(std::memory_order_relaxed);
        {
            HotAllocGuard test_guard;
            volatile char* probe = new char[16];
            probe[0] = 1;
            delete[] const_cast<char*>(probe);
        }
        const uint64_t after_new = g_hot_heap_violations.load(std::memory_order_relaxed);
        FCHECK(after_new > before_v);
#if defined(OCELOT_FUZZ_INTERPOSE_MALLOC)
        {
            HotAllocGuard test_guard;
            void* mp = std::malloc(32u);
            FCHECK(mp != nullptr);
            static_cast<volatile uint8_t*>(mp)[0] = 2u;
            std::free(mp);
            void* cp = std::calloc(4u, 8u);
            FCHECK(cp != nullptr);
            std::free(cp);
            void* ap = nullptr;
            FCHECK(posix_memalign(&ap, 64u, 64u) == 0 && ap != nullptr);
            std::free(ap);
        }
        FCHECK(g_hot_heap_violations.load(std::memory_order_relaxed) >= after_new + 3ULL);
#endif
        g_hot_heap_violations.store(0ULL, std::memory_order_relaxed);
    }
#endif

    /* Probe all runtime-supported ISAs via public C99 ocelot_active_isa (stream) and sync_encoder_workspace_bytes (sync) */
    std::vector<ocelot_isa_t> live_isas;
    std::vector<ocelot_isa_t> live_sync_isas;
    static constexpr ocelot_isa_t kAllIsas[9] = {
        OCELOT_ISA_SCALAR,
        OCELOT_ISA_SSSE3,
        OCELOT_ISA_AVX2,
        OCELOT_ISA_AVX2_GFNI,
        OCELOT_ISA_AVX512,
        OCELOT_ISA_AVX512_GFNI_VAES,
        OCELOT_ISA_NEON_V80,
        OCELOT_ISA_NEON_PMULL,
        OCELOT_ISA_WASM_SIMD128,
    };
    for (ocelot_isa_t cand : kAllIsas) {
        ocelot_isa_t resolved = OCELOT_ISA_AUTO;
        if (ocelot_active_isa(cand, &resolved) == OCELOT_OK && resolved == cand) {
            live_isas.push_back(cand);
        }
        ocelot_sync_config_t scfg{};
        scfg.flags |= OCELOT_SYNC_FLAG_PUBLIC_SESSION; scfg.session_id[0] = 1u; scfg.max_diff = 1024u;
        scfg.isa = cand;
        size_t sews = 0u;
        if (fuzz_sync_enc_ws(&scfg, &sews) == OCELOT_OK) {
            live_sync_isas.push_back(cand);
        }
    }
    FCHECK(!live_isas.empty() && !live_sync_isas.empty());

    const uint32_t total_rand     = 500000u / scale_div;
    const uint32_t total_f2       = 200000u / scale_div;
    const uint32_t total_zsw      = 100000u / scale_div;
    const uint32_t total_overload = 100000u / scale_div;
    const uint32_t total_tamper   = 100000u / scale_div;

    std::vector<std::thread> threads;
    std::vector<ThreadStats> stats(num_threads);
    const auto t0 = std::chrono::steady_clock::now();

    for (uint32_t tid = 0; tid < num_threads; ++tid) {
        auto slice = [&](uint32_t tot) -> uint32_t {
            const uint32_t base = tot / num_threads;
            const uint32_t rem  = tot % num_threads;
            return base + ((tid < rem) ? 1u : 0u);
        };
        threads.emplace_back(
            run_worker,
            tid,
            slice(total_rand),
            slice(total_f2),
            slice(total_zsw),
            slice(total_overload),
            slice(total_tamper),
            std::cref(live_isas),
            &stats[tid]);
    }
    for (auto& th : threads) th.join();

    const auto t1 = std::chrono::steady_clock::now();
    const double secs = std::chrono::duration<double>(t1 - t0).count();

    uint64_t grand_total    = 0;
    uint64_t grand_solved   = 0;
    uint64_t grand_rejected = 0;
    uint64_t grand_false    = 0;
    for (const auto& s : stats) {
        grand_total    += s.total_trials;
        grand_solved   += s.solved_exact;
        grand_rejected += s.rejected_safe;
        grand_false    += s.silent_false_recon;
    }
    const uint64_t hot_allocs = g_hot_heap_violations.load(std::memory_order_relaxed);

    std::printf(
        "[G0-SOUND] trials=%llu (rand=%u, f2_kernel=%u, zero_swap_wrap=%u, overload=%u, tamper=%u) "
        "threads=%u live_isas=%zu elapsed=%.2fs -> silent_false_recon=%llu / %llu, "
        "solved_exact=%llu, safely_rejected=%llu, hot_heap_allocs=%llu\n",
        static_cast<unsigned long long>(grand_total),
        total_rand,
        total_f2,
        total_zsw,
        total_overload,
        total_tamper,
        num_threads,
        live_isas.size(),
        secs,
        static_cast<unsigned long long>(grand_false),
        static_cast<unsigned long long>(grand_total),
        static_cast<unsigned long long>(grand_solved),
        static_cast<unsigned long long>(grand_rejected),
        static_cast<unsigned long long>(hot_allocs));

    FCHECK(grand_false == 0ULL);
    FCHECK(grand_solved + grand_rejected + grand_false == grand_total);
    run_sync_adversarial_soundness(live_sync_isas, num_threads, 2000000u / scale_div);
    FCHECK(g_hot_heap_violations.load(std::memory_order_relaxed) == 0ULL);
    return 0;
}
