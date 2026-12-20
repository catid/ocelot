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
extern "C" void* realloc(void* ptr, size_t size) {
    if (g_forbid_heap_depth > 0) {
        g_hot_heap_violations.fetch_add(1, std::memory_order_relaxed);
    }
    return __libc_realloc(ptr, size);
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
    OCELOT_STREAM_SCHED_AUTO,
    OCELOT_STREAM_SCHED_BETA_120,
    OCELOT_STREAM_SCHED_BETA_162,
    OCELOT_STREAM_SCHED_HARMONIC,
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
        FCHECK(ocelot_stream_decoder_diff_counts(dec, &gr, &gl) == OCELOT_OK);
    }
    if (gr != n_rem || gl != n_loc) {
        return false;
    }
    {
        HotAllocGuard g;
        FCHECK(ocelot_stream_decoder_extract_diff(dec, out_rem_scratch, gr, out_loc_scratch, gl) == OCELOT_OK);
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
    FCHECK(ocelot_stream_config_init(&max_cfg, sizeof(max_cfg)) == OCELOT_OK);
    max_cfg.profile   = OCELOT_STREAM_PROFILE_KEY256_PAIR3;
    max_cfg.flags     = OCELOT_STREAM_FLAG_S3_ESCAPE | OCELOT_STREAM_FLAG_PRF_AES128_MMO;
    max_cfg.key_bytes = 32u;
    max_cfg.max_keys  = 320u;
    max_cfg.max_cells = 384u;
    max_cfg.max_diff  = 320u;
    size_t max_enc_ws = 0u, max_dec_ws = 0u;
    FCHECK(ocelot_stream_encoder_workspace_bytes(&max_cfg, &max_enc_ws) == OCELOT_OK);
    FCHECK(ocelot_stream_decoder_workspace_bytes(&max_cfg, &max_dec_ws) == OCELOT_OK);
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
        if ((t & 1u) != 0u) flags |= OCELOT_STREAM_FLAG_PRF_AES128_MMO;
        if ((t & 2u) != 0u) flags |= OCELOT_STREAM_FLAG_S3_ESCAPE;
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
        FCHECK(ocelot_stream_config_init(&ecfg, sizeof(ecfg)) == OCELOT_OK);
        ecfg.profile      = pc.profile;
        ecfg.flags        = flags;
        ecfg.isa_override = enc_isa;
        ecfg.key_bytes    = kb;
        ecfg.max_keys     = stateless ? 0u : 48u;
        ecfg.max_cells    = 48u;
        ecfg.max_diff     = 48u;
        std::memcpy(ecfg.session_id, &b0, 8u);
        std::memcpy(ecfg.session_id + 8u, &b1, 8u);
        dcfg = ecfg;
        dcfg.isa_override = dec_isa;

        /* Deliberately span severely under-provisioned (1..d/2) through sufficient (d+12) prefixes */
        const uint32_t emit_c = 1u + rng.next_u32(d + 12u);
        const bool chunked = (emit_c >= 4u) && ((t & 3u) == 1u);

        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        ocelot_status_t status = OCELOT_BAD_STATE;
        {
            HotAllocGuard g;
            FCHECK(ocelot_stream_encoder_init(&ecfg, enc_arena_A.ptr, enc_arena_A.len, &enc) == OCELOT_OK);
            FCHECK(ocelot_stream_decoder_init(&dcfg, dec_arena.ptr, dec_arena.len, &dec) == OCELOT_OK);
            FCHECK(ocelot_stream_encoder_ingest_batch(enc, keysA.data(), n_rem + n_common) == OCELOT_OK);
            FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, keysB.data(), n_loc + n_common) == OCELOT_OK);

            if ((flags & OCELOT_STREAM_FLAG_PINSKETCH_D32) != 0u) {
                size_t w0 = 0u;
                FCHECK(ocelot_stream_encoder_emit_packet0(enc, frameA.data(), frameA.size(), &w0) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w0) == OCELOT_OK);
                status = ocelot_stream_decoder_try_packet0(dec);
            } else if (!chunked) {
                size_t w0 = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, emit_c, frameA.data(), frameA.size(), &w0) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w0) == OCELOT_OK);
                status = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
                if (status == OCELOT_NEED_MORE && (flags & OCELOT_STREAM_FLAG_S3_ESCAPE) != 0u) {
                    status = ocelot_stream_decoder_try_s3_escape(dec);
                }
            } else {
                const uint32_t c0 = emit_c / 2u;
                const uint32_t c1 = emit_c - c0;
                size_t w0 = 0u, w1 = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, c0, frameA.data(), frameA.size(), &w0) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w0) == OCELOT_OK);
                status = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
                if (status == OCELOT_NEED_MORE) {
                    FCHECK(ocelot_stream_encoder_emit_cells(enc, c0, c1, frameA.data(), frameA.size(), &w1) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w1) == OCELOT_OK);
                    status = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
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
        FCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile      = pc.profile;
        cfg.flags        = ((t & 1u) ? OCELOT_STREAM_FLAG_PRF_AES128_MMO : 0u) | OCELOT_STREAM_FLAG_S3_ESCAPE;
        cfg.isa_override = isa;
        cfg.key_bytes    = kb;
        cfg.max_keys     = 16u;
        cfg.max_cells    = 16u;
        cfg.max_diff     = 16u;
        std::memcpy(cfg.session_id, &sid, 8u);

        ocelot_stream_encoder_t *encA = nullptr, *encB = nullptr;
        ocelot_stream_decoder_t *dec = nullptr;
        {
            HotAllocGuard g;
            FCHECK(ocelot_stream_encoder_init(&cfg, enc_arena_A.ptr, enc_arena_A.len, &encA) == OCELOT_OK);
            FCHECK(ocelot_stream_encoder_init(&cfg, enc_arena_B.ptr, enc_arena_B.len, &encB) == OCELOT_OK);
            FCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, &dec) == OCELOT_OK);
            FCHECK(ocelot_stream_encoder_ingest_batch(encA, keysA.data(), 2u) == OCELOT_OK);
            FCHECK(ocelot_stream_encoder_ingest_batch(encB, keysB.data(), 2u) == OCELOT_OK);
            FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, keysB.data(), 2u) == OCELOT_OK);

            if ((t & 1u) == 0u) {
                /* Subcase 1: Honest 1-cell prefix (cell[0].key_xor == 0, cell[0].count == 0!) */
                size_t w = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(encA, 0u, 1u, frameA.data(), frameA.size(), &w) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w) == OCELOT_OK);
                ocelot_status_t s1 = ocelot_stream_decoder_try_packet0(dec);
                ocelot_status_t s2 = (s1 == OCELOT_OK) ? s1 : ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
                if (s1 == OCELOT_OK || s2 == OCELOT_OK) ++st.silent_false_recon;
                else ++st.rejected_safe;
            } else {
                /* Subcase 2: Forged full-cell F_2-kernel collision (all 8 cells == B, VTC == A) */
                size_t wA = 0u, wB = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(encA, 0u, 8u, frameA.data(), frameA.size(), &wA) == OCELOT_OK);
                FCHECK(ocelot_stream_encoder_emit_cells(encB, 0u, 8u, frameB.data(), frameB.size(), &wB) == OCELOT_OK);
                std::memcpy(frameB.data() + 32u, frameA.data() + 32u, 16u); /* Splice A's vtc_sum128 */
                FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameB.data(), wB) == OCELOT_OK);
                const ocelot_status_t pst = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
                if (pst == OCELOT_OK) {
                    ++st.silent_false_recon;
                } else {
                    FCHECK(pst == OCELOT_CORRUPT || pst == OCELOT_NEED_MORE);
                    std::memcpy(outRem.data(), canary.data(), 128u);
                    std::memcpy(outLoc.data(), canary.data() + 128u, 128u);
                    FCHECK(ocelot_stream_decoder_extract_diff(dec, outRem.data(), 4u, outLoc.data(), 4u) == OCELOT_BAD_STATE);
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
            FCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.profile      = pc.profile;
            cfg.flags        = OCELOT_STREAM_FLAG_S3_ESCAPE | ((t & 2u) ? OCELOT_STREAM_FLAG_PRF_AES128_MMO : 0u) |
                               (pc.allow_pkt0 && ((t & 4u) != 0u) ? OCELOT_STREAM_FLAG_PINSKETCH_D32 : 0u);
            cfg.isa_override = live_isas[t % n_isas];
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
                FCHECK(ocelot_stream_encoder_init(&cfg, enc_arena_A.ptr, enc_arena_A.len, &enc) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, &dec) == OCELOT_OK);
                FCHECK(ocelot_stream_encoder_ingest_batch(enc, keysA.data(), n_rem) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, keysB.data(), n_loc) == OCELOT_OK);
                size_t w = 0u;
                if ((cfg.flags & OCELOT_STREAM_FLAG_PINSKETCH_D32) != 0u) {
                    FCHECK(ocelot_stream_encoder_emit_packet0(enc, frameA.data(), frameA.size(), &w) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w) == OCELOT_OK);
                    status = ocelot_stream_decoder_try_packet0(dec);
                } else {
                    FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 24u, frameA.data(), frameA.size(), &w) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w) == OCELOT_OK);
                    status = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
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
            FCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.profile      = pc.profile;
            cfg.flags        = (t & 1u) ? OCELOT_STREAM_FLAG_PRF_AES128_MMO : 0u;
            cfg.isa_override = live_isas[t % n_isas];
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
                FCHECK(ocelot_stream_encoder_init(&cfg, enc_arena_A.ptr, enc_arena_A.len, &enc) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, &dec) == OCELOT_OK);
                FCHECK(ocelot_stream_encoder_ingest_batch(enc, keysA.data(), half_d) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, keysB.data(), half_d) == OCELOT_OK);
                size_t w = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, emit_c, frameA.data(), frameA.size(), &w) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w) == OCELOT_OK);
                status = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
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
            FCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.profile      = (t & 2u) ? OCELOT_STREAM_PROFILE_PAIR3_20B : OCELOT_STREAM_PROFILE_SINGLETON_13B;
            cfg.flags        = OCELOT_STREAM_FLAG_PRF_AES128_MMO;
            cfg.isa_override = live_isas[t % n_isas];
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
                FCHECK(ocelot_stream_encoder_init(&cfg, enc_arena_A.ptr, enc_arena_A.len, &enc) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, &dec) == OCELOT_OK);
                FCHECK(ocelot_stream_encoder_ingest_batch(enc, keysA.data(), n_rem) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, nullptr, 0u) == OCELOT_OK);
                size_t w = 0u;
                /* Emit only 4 cells for 256/257 items: MUST return NEED_MORE, NEVER false-commit 0 or 1 item! */
                FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 4u, frameA.data(), frameA.size(), &w) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w) == OCELOT_OK);
                status = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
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
            FCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.profile      = (t & 4u) ? OCELOT_STREAM_PROFILE_PAIR3_21B : OCELOT_STREAM_PROFILE_SINGLETON_13B;
            cfg.flags        = OCELOT_STREAM_FLAG_PINSKETCH_D32 | OCELOT_STREAM_FLAG_S3_ESCAPE | OCELOT_STREAM_FLAG_PRF_AES128_MMO;
            cfg.isa_override = live_isas[t % n_isas];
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
                FCHECK(ocelot_stream_encoder_init(&cfg, enc_arena_A.ptr, enc_arena_A.len, &enc) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, &dec) == OCELOT_OK);
                FCHECK(ocelot_stream_encoder_ingest_batch(enc, keysA.data(), n_rem) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, keysB.data(), n_loc) == OCELOT_OK);
                size_t w0 = 0u;
                FCHECK(ocelot_stream_encoder_emit_packet0(enc, frameA.data(), frameA.size(), &w0) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w0) == OCELOT_OK);
                pkt0_st = ocelot_stream_decoder_try_packet0(dec);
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
            FCHECK(ocelot_stream_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
            cfg.profile      = OCELOT_STREAM_PROFILE_SINGLETON_13B;
            cfg.flags        = OCELOT_STREAM_FLAG_S3_ESCAPE | OCELOT_STREAM_FLAG_PRF_AES128_MMO;
            cfg.isa_override = live_isas[t % n_isas];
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
                FCHECK(ocelot_stream_encoder_init(&cfg, enc_arena_A.ptr, enc_arena_A.len, &enc) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_init(&cfg, dec_arena.ptr, dec_arena.len, &dec) == OCELOT_OK);
                FCHECK(ocelot_stream_encoder_ingest_batch(enc, keysA.data(), d) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, nullptr, 0u) == OCELOT_OK);
                size_t w0 = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 1u, frameA.data(), frameA.size(), &w0) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w0) == OCELOT_OK);
                s3_st = ocelot_stream_decoder_try_s3_escape(dec);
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
        FCHECK(ocelot_stream_config_init(&ecfg, sizeof(ecfg)) == OCELOT_OK);
        ecfg.profile      = pc.profile;
        ecfg.flags        = OCELOT_STREAM_FLAG_S3_ESCAPE | ((t & 1u) ? OCELOT_STREAM_FLAG_PRF_AES128_MMO : 0u);
        ecfg.isa_override = live_isas[t % n_isas];
        ecfg.key_bytes    = kb;
        ecfg.max_keys     = 16u;
        ecfg.max_cells    = 16u;
        ecfg.max_diff     = 16u;
        std::memcpy(ecfg.session_id, &b0, 8u);
        dcfg = ecfg;

        const uint32_t mode = t % 6u;
        bool tamper_solved_valid = false;
        const uint64_t false_before = st.silent_false_recon;
        if (mode == 5u) {
            dcfg.commitment_bytes = 32u;
            dcfg.remote_commitment[0] = 0xEEu; /* Mismatched external remote set commitment */
        }

        ocelot_stream_encoder_t* enc = nullptr;
        ocelot_stream_decoder_t* dec = nullptr;
        {
            HotAllocGuard g;
            FCHECK(ocelot_stream_encoder_init(&ecfg, enc_arena_A.ptr, enc_arena_A.len, &enc) == OCELOT_OK);
            FCHECK(ocelot_stream_decoder_init(&dcfg, dec_arena.ptr, dec_arena.len, &dec) == OCELOT_OK);
            FCHECK(ocelot_stream_encoder_ingest_batch(enc, keysA.data(), 3u) == OCELOT_OK);
            FCHECK(ocelot_stream_decoder_ingest_local_batch(dec, keysB.data(), 2u) == OCELOT_OK);

            size_t w = 0u;
            FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 8u, frameA.data(), frameA.size(), &w) == OCELOT_OK);

            if (mode == 0u) {
                /* Truncated frame */
                const size_t trunc = rng.next_u32(static_cast<uint32_t>(w));
                const ocelot_status_t ist = ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), trunc);
                FCHECK(ist == OCELOT_INCOMPLETE || ist == OCELOT_CORRUPT);
            } else if (mode == 1u) {
                /* Session ID mismatch */
                frameA[16u + (t & 15u)] ^= 0x01u;
                FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w) == OCELOT_SESSION_MISMATCH);
            } else if (mode == 2u) {
                /* VTC or cell payload bit-flip */
                const size_t pos = 32u + rng.next_u32(static_cast<uint32_t>(w - 32u));
                frameA[pos] ^= static_cast<uint8_t>(1u << (t & 7u));
                FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w) == OCELOT_OK);
                const ocelot_status_t pst = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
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
                    FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameB.data(), wc) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) == OCELOT_NEED_MORE);
                    FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameB.data(), wc) == OCELOT_OUT_OF_ORDER);
                    FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w) == OCELOT_OUT_OF_ORDER);
                    const ocelot_status_t pst = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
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
                    /* Overlapping cell range `6..7` after `0..7` -> OCELOT_OUT_OF_ORDER */
                    FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w) == OCELOT_OK);
                    FCHECK(ocelot_stream_encoder_emit_cells(enc, 6u, 2u, frameB.data(), frameB.size(), &wc) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameB.data(), wc) == OCELOT_OUT_OF_ORDER);
                    /* Valid QUIC packet-loss gap `10..11` (dropped `8..9`) */
                    FCHECK(ocelot_stream_encoder_emit_cells(enc, 10u, 2u, frameB.data(), frameB.size(), &wc) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameB.data(), wc) == OCELOT_OK);
                    const ocelot_status_t pst = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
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
                FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameA.data(), w) == OCELOT_CORRUPT);
            } else {
                /* Tampered remote_commitment[32] rejection (never commits OCELOT_OK, and MUST return
                 * OCELOT_CORRUPT whenever 16 cells solve the 3-key diff [P1-03]!) */
                size_t w16 = 0u;
                FCHECK(ocelot_stream_encoder_emit_cells(enc, 0u, 16u, frameB.data(), frameB.size(), &w16) == OCELOT_OK);
                FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameB.data(), w16) == OCELOT_OK);
                const ocelot_status_t cst = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
                if (cst == OCELOT_OK) {
                    ++st.silent_false_recon;
                } else {
                    FCHECK(cst == OCELOT_CORRUPT || cst == OCELOT_EXHAUSTED || cst == OCELOT_NEED_MORE);
                }

                /* Zero-mutation canary check BEFORE any untampered stopping-set cross-check */
                size_t dummy_r = 999u, dummy_l = 999u;
                FCHECK(ocelot_stream_decoder_diff_counts(dec, &dummy_r, &dummy_l) != OCELOT_OK);
                std::memcpy(outRem.data(), canary.data(), 128u);
                std::memcpy(outLoc.data(), canary.data() + 128u, 128u);
                FCHECK(ocelot_stream_decoder_extract_diff(dec, outRem.data(), 4u, outLoc.data(), 4u) == OCELOT_BAD_STATE);
                FCHECK(std::memcmp(outRem.data(), canary.data(), 128u) == 0);
                FCHECK(std::memcmp(outLoc.data(), canary.data() + 128u, 128u) == 0);

                if (cst != OCELOT_OK && cst != OCELOT_CORRUPT) {
                    /* Prove via untampered reset that non-CORRUPT occurred ONLY on a genuine 16-cell stopping set! */
                    FCHECK(ocelot_stream_decoder_reset(dec, &ecfg, 1u) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_ingest_remote_frame(dec, frameB.data(), w16) == OCELOT_OK);
                    FCHECK(ocelot_stream_decoder_step_peel(dec, UINT32_MAX) != OCELOT_OK);
                }
            }

            /* Zero-mutation canary check whenever decoder has not committed OCELOT_OK */
            size_t dummy_r = 999u, dummy_l = 999u;
            if (ocelot_stream_decoder_diff_counts(dec, &dummy_r, &dummy_l) != OCELOT_OK) {
                std::memcpy(outRem.data(), canary.data(), 128u);
                std::memcpy(outLoc.data(), canary.data() + 128u, 128u);
                FCHECK(ocelot_stream_decoder_extract_diff(dec, outRem.data(), 4u, outLoc.data(), 4u) == OCELOT_BAD_STATE);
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


struct V2SoundStats {
    uint64_t total_trials = 0;
    uint64_t solved_exact = 0;
    uint64_t silent_false = 0;
    uint64_t expected_reject = 0;
    uint64_t unexpected_valid_reject = 0;
    uint64_t malformed_reject = 0;
    uint64_t workspace_exhausted = 0;
    uint64_t cell_hits[4][2][8] = {};
    uint64_t cb_fault_hits[2][3] = {};
};

struct V2FuzzLookupDb {
    const uint8_t* keys;
    uint32_t count;
    uint32_t fault_mode; /* 0 = valid, 1 = bad prefix, 2 = empty miss, 3 = OCELOT_SYNC_LOOKUP_ERROR */
    uint64_t invoked_count = 0ULL;
};

static uint32_t v2_fuzz_lookup_cb(
    void* ctx,
    uint64_t h0_le,
    void* out_keys32,
    uint32_t max_matches) noexcept
{
    V2FuzzLookupDb* db = static_cast<V2FuzzLookupDb*>(ctx);
    if (db) ++db->invoked_count;
    if (db && db->fault_mode == 3u) return OCELOT_SYNC_LOOKUP_ERROR;
    if (!db || !out_keys32 || max_matches == 0u || db->fault_mode == 2u) return 0u;
    uint8_t* dst = static_cast<uint8_t*>(out_keys32);
    if (db->fault_mode == 1u) {
        std::memset(dst, 0xCC, 32u);
        const uint64_t bad_h0 = h0_le ^ 1ULL;
        std::memcpy(dst, &bad_h0, 8u);
        return 1u;
    }
    uint32_t found = 0u;
    for (uint32_t i = 0u; i < db->count; ++i) {
        uint64_t h0 = 0ULL;
        std::memcpy(&h0, db->keys + static_cast<size_t>(i) * 32u, 8u);
        if (h0 == h0_le) {
            if (found < max_matches) {
                std::memcpy(dst + static_cast<size_t>(found) * 32u, db->keys + static_cast<size_t>(i) * 32u, 32u);
            }
            ++found;
        }
    }
    return found;
}

static bool v2_verify_directional_set_oracle(
    uint32_t kb,
    const uint8_t* exp_rem_in,
    size_t d_r,
    const uint8_t* exp_loc_in,
    size_t d_l,
    const uint8_t* got_rem,
    size_t rn,
    const uint8_t* got_loc,
    size_t ln)
{
    if (rn != d_r || ln != d_l) return false;
    /* Verify output lists are strictly sorted (hence duplicate-free) and mutually disjoint */
    for (size_t i = 1u; i < rn; ++i) {
        if (std::memcmp(got_rem + (i - 1u) * kb, got_rem + i * kb, kb) >= 0) return false;
    }
    for (size_t i = 1u; i < ln; ++i) {
        if (std::memcmp(got_loc + (i - 1u) * kb, got_loc + i * kb, kb) >= 0) return false;
    }
    size_t ir = 0u, il = 0u;
    while (ir < rn && il < ln) {
        const int cmp = std::memcmp(got_rem + ir * kb, got_loc + il * kb, kb);
        if (cmp == 0) return false;
        if (cmp < 0) ++ir; else ++il;
    }
    auto sort_copy = [&](const uint8_t* src, size_t cnt) {
        std::vector<uint8_t> out(cnt * kb);
        if (cnt == 0u) return out;
        std::vector<size_t> idx(cnt);
        for (size_t i = 0u; i < cnt; ++i) idx[i] = i;
        std::sort(idx.begin(), idx.end(), [&](size_t a, size_t b) {
            return std::memcmp(src + a * kb, src + b * kb, kb) < 0;
        });
        for (size_t i = 0u; i < cnt; ++i) {
            std::memcpy(out.data() + i * kb, src + idx[i] * kb, kb);
        }
        return out;
    };
    const std::vector<uint8_t> sr = sort_copy(exp_rem_in, d_r);
    const std::vector<uint8_t> sl = sort_copy(exp_loc_in, d_l);
    if (d_r > 0u && std::memcmp(sr.data(), got_rem, d_r * kb) != 0) return false;
    if (d_l > 0u && std::memcmp(sl.data(), got_loc, d_l * kb) != 0) return false;
    return true;
}

/* Permanent deterministic v2 crafted-collision, 10K-scale & Palomar #3917 regression gate */
static void run_v2_deterministic_crafted_and_palomar_gate(const std::vector<ocelot_isa_t>& live_isas) {
    /* 1. Palomar #3917 (`// Palomar PALOMAR-2026-11-29-000110 v1: WardGriesmer.griesmer_bound`):
     *    54-key GF(4) rank-53 witness inverted under session_id = {0x54, 0...}:
     *    Must fail closed with 0 output mutation under {0x54} and recover 54/54 under {0x55} across all live ISAs! */
    static constexpr uint64_t kPalomar54Keys[54] = {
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
    for (ocelot_isa_t isa : live_isas) {
        ocelot_sync_config_t cfg{};
        FCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
        cfg.profile = OCELOT_SYNC_PROFILE_SLPB8;
        cfg.isa_override = static_cast<uint32_t>(isa);
        cfg.key_bytes = 8u;
        cfg.max_diff = 996u;
        cfg.session_id[0] = 0x54u;
        size_t ews = 0u, dws = 0u, fb = 0u, flen = 0u;
        FCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        FCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        FCHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK);
        void* eraw = std::malloc(ews + 128u);
        void* draw = std::malloc(dws + 128u);
        FCHECK(eraw && draw);
        void* ea = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(eraw) + 63u) & ~static_cast<uintptr_t>(63u));
        void* da = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(draw) + 63u) & ~static_cast<uintptr_t>(63u));
        std::vector<uint8_t> frm(fb), got_r(64u * 8u, 0xA5u), got_l(64u * 8u, 0x5Au);
        {
            HotAllocGuard hg;
            ocelot_sync_encoder_t* enc = nullptr;
            ocelot_sync_decoder_t* dec = nullptr;
            FCHECK(ocelot_sync_encoder_init(&cfg, ea, ews, &enc) == OCELOT_OK);
            FCHECK(ocelot_sync_decoder_init(&cfg, da, dws, &dec) == OCELOT_OK);
            FCHECK(ocelot_sync_encoder_ingest_batch(enc, kPalomar54Keys, 54u) == OCELOT_OK);
            FCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, frm.data(), fb, &flen) == OCELOT_OK);
            const ocelot_status_t st54 = ocelot_sync_decoder_process_frame(dec, frm.data(), flen, nullptr, 0u, nullptr);
            FCHECK(st54 == OCELOT_NEED_MORE || st54 == OCELOT_STALLED);
            FCHECK(ocelot_sync_decoder_extract_diff(dec, got_r.data(), 64u, got_l.data(), 64u) == OCELOT_BAD_STATE);
            for (uint8_t b : got_r) FCHECK(b == 0xA5u);
            for (uint8_t b : got_l) FCHECK(b == 0x5Au);

            cfg.session_id[0] = 0x55u;
            FCHECK(ocelot_sync_encoder_reset(enc, &cfg) == OCELOT_OK);
            FCHECK(ocelot_sync_decoder_reset(dec, &cfg) == OCELOT_OK);
            FCHECK(ocelot_sync_encoder_ingest_batch(enc, kPalomar54Keys, 54u) == OCELOT_OK);
            FCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, frm.data(), fb, &flen) == OCELOT_OK);
            FCHECK(ocelot_sync_decoder_process_frame(dec, frm.data(), flen, nullptr, 0u, nullptr) == OCELOT_OK);
            size_t rn = 0u, ln = 0u;
            FCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK);
            FCHECK(ocelot_sync_decoder_extract_diff(dec, got_r.data(), 64u, got_l.data(), 64u) == OCELOT_OK);
            FCHECK(rn == 54u && ln == 0u);
        }
        FCHECK(v2_verify_directional_set_oracle(
            8u, reinterpret_cast<const uint8_t*>(kPalomar54Keys), 54u, nullptr, 0u, got_r.data(), 54u, got_l.data(), 0u));
        std::free(eraw);
        std::free(draw);
    }

    /* 2. R1-P0-02 & R1-P0-18: Crafted T3 same-loc46 local-bucket ambiguity (both orders) + mixed cancelled pair */
    {
        static constexpr uint64_t kT3SameLoc[6] = {
            0xf2b64666b62f242aULL, 0x428cbda32a2b9e4cULL, 0x59046e5c2ac12ddcULL,
            0xa1b9a771c3944ca9ULL, 0xd4c4e3073b5da686ULL, 0xbe29eb0932664216ULL,
        };
        for (uint32_t two_fl = 0u; two_fl <= 1u; ++two_fl) {
            for (uint32_t rev_order = 0u; rev_order <= 1u; ++rev_order) {
                ocelot_sync_config_t cfg{};
                FCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.profile = OCELOT_SYNC_PROFILE_INDEXED46;
                cfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                cfg.key_bytes = 8u;
                cfg.max_keys = 128u;
                cfg.max_diff = 64u;
                cfg.session_id[0] = 0x33u;
                size_t ews = 0u, dws = 0u, fb = 0u;
                FCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                FCHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK);
                void* eraw = std::malloc(ews + 128u);
                void* draw = std::malloc(dws + 128u);
                FCHECK(eraw && draw);
                void* ea = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(eraw) + 63u) & ~static_cast<uintptr_t>(63u));
                void* da = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(draw) + 63u) & ~static_cast<uintptr_t>(63u));
                std::vector<uint8_t> f1(fb), f2(fb);

                /* Shared key kT3SameLoc[0]; cancelled pair (kT3SameLoc[3] in A\B, kT3SameLoc[4] in B\A);
                 * local ambiguous kT3SameLoc[1] in B\A sharing locA with shared kT3SameLoc[0]; plus 8 A\B & 6 B\A extras! */
                std::vector<uint64_t> rem_all, loc_all, exp_r, exp_l;
                rem_all.push_back(kT3SameLoc[0]);
                rem_all.push_back(kT3SameLoc[3]);
                exp_r.push_back(kT3SameLoc[3]);
                for (uint32_t i = 0u; i < 8u; ++i) {
                    const uint64_t kv = 0x7100000000ULL + i * 257ULL;
                    rem_all.push_back(kv);
                    exp_r.push_back(kv);
                }
                if (rev_order == 0u) {
                    loc_all.push_back(kT3SameLoc[0]);
                    loc_all.push_back(kT3SameLoc[1]);
                } else {
                    loc_all.push_back(kT3SameLoc[1]);
                    loc_all.push_back(kT3SameLoc[0]);
                }
                exp_l.push_back(kT3SameLoc[1]);
                loc_all.push_back(kT3SameLoc[4]);
                exp_l.push_back(kT3SameLoc[4]);
                for (uint32_t i = 0u; i < 6u; ++i) {
                    const uint64_t kv = 0x8200000000ULL + i * 263ULL;
                    loc_all.push_back(kv);
                    exp_l.push_back(kv);
                }

                ocelot_sync_encoder_t* enc = nullptr;
                ocelot_sync_decoder_t* dec = nullptr;
                FCHECK(ocelot_sync_encoder_init(&cfg, ea, ews, &enc) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_init(&cfg, da, dws, &dec) == OCELOT_OK);
                FCHECK(ocelot_sync_encoder_ingest_batch(enc, rem_all.data(), rem_all.size()) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_all.data(), loc_all.size()) == OCELOT_OK);
                size_t l1 = 0u, rql = 0u, l2 = 0u, rn = 0u, ln = 0u;
                uint8_t req[64] = {};
                FCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), fb, &l1) == OCELOT_OK);
                ocelot_status_t st = ocelot_sync_decoder_process_frame(dec, f1.data(), l1, req, sizeof(req), &rql);
                if (st == OCELOT_NEED_MORE) {
                    FCHECK(ocelot_sync_encoder_respond(enc, req, rql, f2.data(), fb, &l2) == OCELOT_OK);
                    st = ocelot_sync_decoder_process_frame(dec, f2.data(), l2, nullptr, 0u, nullptr);
                }
                FCHECK(st == OCELOT_OK);
                uint64_t got_r[32] = {}, got_l[32] = {};
                FCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_extract_diff(dec, got_r, 32u, got_l, 32u) == OCELOT_OK);
                FCHECK(v2_verify_directional_set_oracle(
                    8u, reinterpret_cast<const uint8_t*>(exp_r.data()), exp_r.size(),
                    reinterpret_cast<const uint8_t*>(exp_l.data()), exp_l.size(),
                    reinterpret_cast<const uint8_t*>(got_r), rn, reinterpret_cast<const uint8_t*>(got_l), ln));
                std::free(eraw);
                std::free(draw);
            }
        }
    }

    /* 3. R1-P0-13: 48x (1,1) + 48x (2,2) T5C opposite-side prefix collisions across arena & callback in 1-RTT & 2-Flight (96/96 exchanges) */
    {
        for (uint32_t multi22 = 0u; multi22 <= 1u; ++multi22) {
            for (uint32_t trial = 0u; trial < 48u; ++trial) {
                const bool two_fl = ((trial & 1u) != 0u);
                const bool use_cb = ((trial & 2u) != 0u);
                ocelot_sync_config_t cfg{};
                FCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
                cfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                cfg.key_bytes = 32u;
                cfg.max_keys = use_cb ? 0u : 64u;
                cfg.max_diff = 48u;
                cfg.session_id[0] = static_cast<uint8_t>(0x90u + trial);
                size_t ews = 0u, dws = 0u, fb = 0u;
                FCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                FCHECK(ocelot_sync_frame_bytes_bound(&cfg, &fb) == OCELOT_OK);
                void* eraw = std::malloc(ews + 128u);
                void* draw = std::malloc(dws + 128u);
                FCHECK(eraw && draw);
                void* ea = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(eraw) + 63u) & ~static_cast<uintptr_t>(63u));
                void* da = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(draw) + 63u) & ~static_cast<uintptr_t>(63u));
                std::vector<uint8_t> f1(fb), f2(fb);

                const uint32_t k_col = multi22 ? 2u : 1u;
                const uint32_t n_ext = trial % 5u;
                const uint64_t h0_shared = 0xCAFE000000000000ULL ^ (static_cast<uint64_t>(trial) * 0x9E3779B97F4A7C15ULL);
                std::vector<uint8_t> rem_k((k_col + n_ext) * 32u, 0u), loc_k((k_col + n_ext) * 32u, 0u);
                auto put32 = [](uint8_t* p, uint64_t w0, uint64_t w1, uint64_t w2, uint64_t w3) {
                    std::memcpy(p + 0u, &w0, 8u); std::memcpy(p + 8u, &w1, 8u);
                    std::memcpy(p + 16u, &w2, 8u); std::memcpy(p + 24u, &w3, 8u);
                };
                for (uint32_t c = 0u; c < k_col; ++c) {
                    put32(rem_k.data() + c * 32u, h0_shared, 0x1111ULL + trial * 17u + c, 0x2222ULL + c, 0x3333ULL + trial);
                    put32(loc_k.data() + c * 32u, h0_shared, 0x8888ULL + trial * 29u + c, 0x9999ULL + c, 0xAAAAULL + trial);
                }
                for (uint32_t e = 0u; e < n_ext; ++e) {
                    put32(rem_k.data() + (k_col + e) * 32u, 0x1000000ULL + trial * 31u + e, 10u + e, 20u + e, 30u + e);
                    put32(loc_k.data() + (k_col + e) * 32u, 0x9000000ULL + trial * 37u + e, 40u + e, 50u + e, 60u + e);
                }

                ocelot_sync_encoder_t* enc = nullptr;
                ocelot_sync_decoder_t* dec = nullptr;
                FCHECK(ocelot_sync_encoder_init(&cfg, ea, ews, &enc) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_init(&cfg, da, dws, &dec) == OCELOT_OK);
                V2FuzzLookupDb db{loc_k.data(), k_col + n_ext, 0u};
                if (use_cb) {
                    FCHECK(ocelot_sync_decoder_set_lookup(dec, v2_fuzz_lookup_cb, &db) == OCELOT_OK);
                }
                FCHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), k_col + n_ext) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), k_col + n_ext) == OCELOT_OK);
                size_t l1 = 0u, rql = 0u, l2 = 0u, rn = 0u, ln = 0u;
                uint8_t req[64] = {};
                FCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), fb, &l1) == OCELOT_OK);
                ocelot_status_t st = ocelot_sync_decoder_process_frame(dec, f1.data(), l1, req, sizeof(req), &rql);
                if (st == OCELOT_NEED_MORE) {
                    FCHECK(ocelot_sync_encoder_respond(enc, req, rql, f2.data(), fb, &l2) == OCELOT_OK);
                    st = ocelot_sync_decoder_process_frame(dec, f2.data(), l2, nullptr, 0u, nullptr);
                }
                FCHECK(st == OCELOT_OK);
                std::vector<uint8_t> got_r(16u * 32u), got_l(16u * 32u);
                FCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_extract_diff(dec, got_r.data(), 16u, got_l.data(), 16u) == OCELOT_OK);
                FCHECK(v2_verify_directional_set_oracle(
                    32u, rem_k.data(), k_col + n_ext, loc_k.data(), k_col + n_ext, got_r.data(), rn, got_l.data(), ln));
                std::free(eraw);
                std::free(draw);
            }
        }
    }

    /* 4. 10K-scale & tier-boundary ladder (including full d = 10,000 across ALL 4 profiles) in 1-RTT & 2-Flight (<= 2 sender frames) */
    {
        const uint32_t kLadder[] = {0u, 1u, 24u, 25u, 256u, 995u, 996u, 997u, 1000u, 2500u, 5000u, 10000u};
        ocelot_sync_config_t max_c{};
        FCHECK(ocelot_sync_config_init(&max_c, sizeof(max_c)) == OCELOT_OK);
        max_c.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
        max_c.flags = OCELOT_SYNC_FLAG_TWO_FLIGHT;
        max_c.key_bytes = 32u;
        max_c.max_keys = 12000u;
        max_c.max_diff = 10000u;
        size_t max_ews = 0u, max_dws = 0u, max_fb = 0u;
        FCHECK(ocelot_sync_encoder_workspace_bytes(&max_c, &max_ews) == OCELOT_OK);
        FCHECK(ocelot_sync_decoder_workspace_bytes(&max_c, &max_dws) == OCELOT_OK);
        FCHECK(ocelot_sync_frame_bytes_bound(&max_c, &max_fb) == OCELOT_OK);
        void* eraw = std::malloc(max_ews + 128u);
        void* draw = std::malloc(max_dws + 128u);
        FCHECK(eraw && draw);
        void* ea = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(eraw) + 63u) & ~static_cast<uintptr_t>(63u));
        void* da = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(draw) + 63u) & ~static_cast<uintptr_t>(63u));
        std::vector<uint8_t> f1(max_fb), f2(max_fb);

        for (uint32_t idx = 0u; idx < sizeof(kLadder) / sizeof(kLadder[0]); ++idx) {
            const uint32_t d = kLadder[idx];
            const uint32_t profs4[4] = {
                OCELOT_SYNC_PROFILE_SLPB8, OCELOT_SYNC_PROFILE_INDEXED46,
                OCELOT_SYNC_PROFILE_CYCLIC32, OCELOT_SYNC_PROFILE_LOOKUP32
            };
            const uint32_t p_start = (d == 10000u) ? 0u : (idx & 3u);
            const uint32_t p_end   = (d == 10000u) ? 4u : (p_start + 1u);
            for (uint32_t p_i = p_start; p_i < p_end; ++p_i) {
            const uint32_t prof = profs4[p_i];
            const uint32_t kb = (prof == OCELOT_SYNC_PROFILE_CYCLIC32 || prof == OCELOT_SYNC_PROFILE_LOOKUP32) ? 32u : 8u;
            for (uint32_t two_fl = 0u; two_fl <= 1u; ++two_fl) {
                ocelot_sync_config_t cfg{};
                FCHECK(ocelot_sync_config_init(&cfg, sizeof(cfg)) == OCELOT_OK);
                cfg.profile = prof;
                cfg.flags = two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u;
                cfg.isa_override = static_cast<uint32_t>(live_isas[(idx + two_fl) % live_isas.size()]);
                cfg.key_bytes = kb;
                cfg.max_diff = (d <= 996u && (idx & 1u) == 0u) ? 996u : 10000u;
                cfg.max_keys = (prof == OCELOT_SYNC_PROFILE_SLPB8 || prof == OCELOT_SYNC_PROFILE_CYCLIC32) ? 0u : (d + 128u);
                cfg.session_id[0] = static_cast<uint8_t>(0xA0u + idx);
                cfg.session_id[1] = static_cast<uint8_t>(two_fl);

                const uint32_t d_r = (idx % 3u == 1u) ? d : ((idx % 3u == 2u) ? 0u : (d / 2u));
                const uint32_t d_l = d - d_r;
                std::vector<uint8_t> rem_k(static_cast<size_t>(d_r + 1u) * kb), loc_k(static_cast<size_t>(d_l + 1u) * kb);
                for (uint32_t i = 0u; i < d_r; ++i) {
                    uint64_t w0 = 0x123400000000ULL + static_cast<uint64_t>(i) * 0x9E3779B97F4BULL;
                    std::memcpy(rem_k.data() + static_cast<size_t>(i) * kb, &w0, 8u);
                    if (kb == 32u) {
                        uint64_t w1 = i + 1ULL, w2 = (i + 1ULL) * 7ULL, w3 = (i + 1ULL) * 13ULL;
                        std::memcpy(rem_k.data() + static_cast<size_t>(i) * kb + 8u, &w1, 8u);
                        std::memcpy(rem_k.data() + static_cast<size_t>(i) * kb + 16u, &w2, 8u);
                        std::memcpy(rem_k.data() + static_cast<size_t>(i) * kb + 24u, &w3, 8u);
                    }
                }
                for (uint32_t i = 0u; i < d_l; ++i) {
                    uint64_t w0 = 0x987600000000ULL + static_cast<uint64_t>(i) * 0xBF58476D1CE5ULL;
                    std::memcpy(loc_k.data() + static_cast<size_t>(i) * kb, &w0, 8u);
                    if (kb == 32u) {
                        uint64_t w1 = 0x50000ULL + i, w2 = 0x60000ULL + i, w3 = 0x70000ULL + i;
                        std::memcpy(loc_k.data() + static_cast<size_t>(i) * kb + 8u, &w1, 8u);
                        std::memcpy(loc_k.data() + static_cast<size_t>(i) * kb + 16u, &w2, 8u);
                        std::memcpy(loc_k.data() + static_cast<size_t>(i) * kb + 24u, &w3, 8u);
                    }
                }

                size_t ews = 0u, dws = 0u;
                FCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
                ocelot_sync_encoder_t* enc = nullptr;
                ocelot_sync_decoder_t* dec = nullptr;
                FCHECK(ocelot_sync_encoder_init(&cfg, ea, ews, &enc) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_init(&cfg, da, dws, &dec) == OCELOT_OK);
                if (d_r > 0u) FCHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), d_r) == OCELOT_OK);
                if (d_l > 0u) FCHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), d_l) == OCELOT_OK);
                size_t l1 = 0u, rql = 0u, l2 = 0u, rn = 0u, ln = 0u;
                uint8_t req[64] = {};
                FCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), max_fb, &l1) == OCELOT_OK);
                ocelot_status_t st = ocelot_sync_decoder_process_frame(dec, f1.data(), l1, req, sizeof(req), &rql);
                if (st == OCELOT_NEED_MORE) {
                    FCHECK(two_fl == 1u);
                    FCHECK(ocelot_sync_encoder_respond(enc, req, rql, f2.data(), max_fb, &l2) == OCELOT_OK);
                    /* Guaranteed <= 2 sender frames (R1-P0-15)! */
                    st = ocelot_sync_decoder_process_frame(dec, f2.data(), l2, nullptr, 0u, nullptr);
                }
                FCHECK(st == OCELOT_OK);
                std::vector<uint8_t> got_r(static_cast<size_t>(d_r + 1u) * kb), got_l(static_cast<size_t>(d_l + 1u) * kb);
                FCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_extract_diff(dec, got_r.data(), d_r + 1u, got_l.data(), d_l + 1u) == OCELOT_OK);
                FCHECK(v2_verify_directional_set_oracle(kb, rem_k.data(), d_r, loc_k.data(), d_l, got_r.data(), rn, got_l.data(), ln));
            }
            }
        }
        std::free(eraw);
        std::free(draw);
    }
}

static void run_v2_soundness_worker(
    uint32_t tid,
    uint32_t start_trial,
    uint32_t trials,
    const std::vector<ocelot_isa_t>& live_isas,
    V2SoundStats* out)
{
    const uint32_t profs[4] = {
        OCELOT_SYNC_PROFILE_SLPB8,
        OCELOT_SYNC_PROFILE_INDEXED46,
        OCELOT_SYNC_PROFILE_CYCLIC32,
        OCELOT_SYNC_PROFILE_LOOKUP32,
    };
    uint64_t rng = 0x9E3779B97F4A7C15ULL ^ (static_cast<uint64_t>(tid + 1u) * 0xBF58476D1CE4E5B9ULL);
    auto nxt = [&]() -> uint64_t {
        rng += 0x9E3779B97F4A7C15ULL;
        uint64_t z = rng;
        z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31u);
    };

    ocelot_sync_config_t max_cfg{};
    FCHECK(ocelot_sync_config_init(&max_cfg, sizeof(max_cfg)) == OCELOT_OK);
    max_cfg.profile = OCELOT_SYNC_PROFILE_LOOKUP32;
    max_cfg.flags = OCELOT_SYNC_FLAG_TWO_FLIGHT | OCELOT_SYNC_FLAG_JR_IRS;
    max_cfg.key_bytes = 32u;
    max_cfg.max_keys = 256u;
    max_cfg.max_diff = 128u;
    size_t max_ews = 0u, max_dws = 0u, max_fb = 0u;
    FCHECK(ocelot_sync_encoder_workspace_bytes(&max_cfg, &max_ews) == OCELOT_OK);
    FCHECK(ocelot_sync_decoder_workspace_bytes(&max_cfg, &max_dws) == OCELOT_OK);
    FCHECK(ocelot_sync_frame_bytes_bound(&max_cfg, &max_fb) == OCELOT_OK);

    void* eraw = std::malloc(max_ews + 128u);
    void* draw = std::malloc(max_dws + 128u);
    FCHECK(eraw != nullptr && draw != nullptr);
    void* ea = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(eraw) + 63u) & ~static_cast<uintptr_t>(63u));
    void* da = reinterpret_cast<void*>((reinterpret_cast<uintptr_t>(draw) + 63u) & ~static_cast<uintptr_t>(63u));
    std::vector<uint8_t> f1(max_fb), f2(max_fb);
    std::vector<uint8_t> rem_k(192u * 32u), loc_k(192u * 32u), out_r(192u * 32u), out_l(192u * 32u);

    V2SoundStats st_acc{};
    for (uint32_t t = 0u; t < trials; ++t) {
        ++st_acc.total_trials;
        /* R2-P1-12 + R3-P2-06: Global trial index gt across workers so multi-thread scaled runs cover all 512 cells! */
        const uint32_t gt = start_trial + t;
        const uint32_t prof_idx = gt % 4u;
        const uint32_t prof = profs[prof_idx];
        const uint32_t kb = (prof == OCELOT_SYNC_PROFILE_CYCLIC32 || prof == OCELOT_SYNC_PROFILE_LOOKUP32) ? 32u : 8u;
        const uint32_t mode_idx = (gt / 4u) % 2u;
        const bool two_fl = (mode_idx != 0u);
        const uint32_t cat = (gt / 8u) % 8u;
        const bool use_cb = (prof == OCELOT_SYNC_PROFILE_LOOKUP32 && (((gt / 64u) % 2u) != 0u));

        /* Trial categories:
         *  0..4: valid inputs (d in 0..max_diff, including heavy+ribbon d=1..20, PinSketch-24 d<=24, Stage-2 d=25..64, T5C (1,1) h0 collisions)
         *  5:    workspace exhaustion (arena_bytes - 64)
         *  6:    overloaded d > max_diff (or callback fault modes 1, 2, 3)
         *  7:    tampered / truncated wire bytes */
        const bool ws_short = (cat == 5u);
        const bool overload = (cat == 6u);
        const bool tamper   = (cat == 7u);
        const uint32_t cb_fault = (use_cb && overload) ? (((gt / 128u) % 3u) + 1u) : 0u;
        ++st_acc.cell_hits[prof_idx][mode_idx][cat];

        ocelot_sync_config_t cfg{};
        (void)ocelot_sync_config_init(&cfg, sizeof(cfg));
        cfg.profile = prof;
        cfg.flags = (two_fl ? OCELOT_SYNC_FLAG_TWO_FLIGHT : 0u) | ((gt & 8u) ? OCELOT_SYNC_FLAG_JR_IRS : 0u);
        cfg.isa_override = static_cast<uint32_t>(live_isas[(gt + tid) % live_isas.size()]);
        cfg.key_bytes = kb;
        cfg.max_diff = (cat <= 1u) ? 24u : 64u;
        cfg.max_keys = (prof == OCELOT_SYNC_PROFILE_SLPB8 || prof == OCELOT_SYNC_PROFILE_CYCLIC32 || use_cb) ? 0u : 256u;
        cfg.exporter_bytes = ((gt & 64u) != 0u) ? 32u : 0u;
        const uint64_t s0 = nxt(), s1 = nxt();
        std::memcpy(cfg.session_id + 0u, &s0, 8u);
        std::memcpy(cfg.session_id + 8u, &s1, 8u);
        if (cfg.exporter_bytes == 32u) {
            std::memcpy(cfg.channel_exporter + 0u, &s1, 8u);
            std::memcpy(cfg.channel_exporter + 8u, &s0, 8u);
        }

        size_t ews = 0u, dws = 0u;
        FCHECK(ocelot_sync_encoder_workspace_bytes(&cfg, &ews) == OCELOT_OK);
        FCHECK(ocelot_sync_decoder_workspace_bytes(&cfg, &dws) == OCELOT_OK);
        FCHECK(ews <= max_ews && dws <= max_dws);

        if (ws_short) {
            ocelot_sync_decoder_t* bad_dec = nullptr;
            const ocelot_status_t wst = ocelot_sync_decoder_init(&cfg, da, dws - 64u, &bad_dec);
            FCHECK(wst == OCELOT_BUFFER_TOO_SMALL && bad_dec == nullptr);
            ++st_acc.workspace_exhausted;
            continue;
        }

        const uint32_t n_sh = static_cast<uint32_t>(nxt() % 16u);
        uint32_t d_r = 0u, d_l = 0u;
        if (overload && cb_fault == 0u) {
            const uint32_t d_ov = cfg.max_diff + 12u + static_cast<uint32_t>(nxt() % 24u);
            d_r = d_ov / 2u;
            d_l = d_ov - d_r;
        } else if (cb_fault != 0u) {
            d_r = 4u;
            d_l = 4u;
        } else {
            const uint32_t d_tot = static_cast<uint32_t>(nxt() % (cfg.max_diff + 1u));
            const uint32_t skew = static_cast<uint32_t>(nxt() & 3u);
            if (skew == 0u) { d_r = d_tot; d_l = 0u; }
            else if (skew == 1u) { d_r = 0u; d_l = d_tot; }
            else { d_r = d_tot / 2u; d_l = d_tot - d_r; }
        }

        /* Generate guaranteed-unique distinct keys using counter-salted SplitMix */
        const uint64_t base_tag = ((static_cast<uint64_t>(tid) << 40u) | (static_cast<uint64_t>(t) << 12u));
        auto gen_key = [&](uint8_t* dst, uint32_t idx_k, uint64_t domain) {
            const uint64_t w0 = ((nxt() & ~0xFFFFFULL) | ((base_tag + idx_k) & 0xFFFFFULL)) ^ domain;
            std::memcpy(dst, &w0, 8u);
            for (uint32_t w = 1u; w < kb / 8u; ++w) {
                uint64_t wi = nxt() ^ (static_cast<uint64_t>(idx_k + 1u) * (w + 3ULL));
                std::memcpy(dst + w * 8u, &wi, 8u);
            }
        };
        for (uint32_t i = 0u; i < n_sh; ++i) {
            gen_key(rem_k.data() + static_cast<size_t>(i) * kb, i, 0x100000ULL);
            std::memcpy(loc_k.data() + static_cast<size_t>(i) * kb, rem_k.data() + static_cast<size_t>(i) * kb, kb);
        }
        for (uint32_t i = 0u; i < d_r; ++i) {
            gen_key(rem_k.data() + static_cast<size_t>(n_sh + i) * kb, 100u + i, 0x200000ULL);
        }
        for (uint32_t i = 0u; i < d_l; ++i) {
            gen_key(loc_k.data() + static_cast<size_t>(n_sh + i) * kb, 300u + i, 0x300000ULL);
        }
        /* Inject periodic opposite-side (1,1) h0 prefix cancellation in valid T5C trials! */
        if (!overload && !tamper && prof == OCELOT_SYNC_PROFILE_LOOKUP32 && d_r >= 1u && d_l >= 1u && ((gt & 128u) != 0u)) {
            std::memcpy(loc_k.data() + static_cast<size_t>(n_sh) * 32u, rem_k.data() + static_cast<size_t>(n_sh) * 32u, 8u);
            /* Ensure suffix differs */
            loc_k[static_cast<size_t>(n_sh) * 32u + 8u] ^= 0x55u;
        }

        ocelot_status_t st = OCELOT_OK;
        size_t rn = 0u, ln = 0u;
        uint8_t can_r[64], can_l[64];
        std::memset(can_r, 0xEEu, sizeof(can_r));
        std::memset(can_l, 0xDDu, sizeof(can_l));
        {
            HotAllocGuard hg;
            ocelot_sync_encoder_t* enc = nullptr;
            ocelot_sync_decoder_t* dec = nullptr;
            FCHECK(ocelot_sync_encoder_init(&cfg, ea, ews, &enc) == OCELOT_OK);
            FCHECK(ocelot_sync_decoder_init(&cfg, da, dws, &dec) == OCELOT_OK);
            V2FuzzLookupDb db{loc_k.data(), n_sh + d_l, cb_fault, 0ULL};
            if (use_cb) {
                FCHECK(ocelot_sync_decoder_set_lookup(dec, v2_fuzz_lookup_cb, &db) == OCELOT_OK);
            }
            if (n_sh + d_r > 0u) FCHECK(ocelot_sync_encoder_ingest_batch(enc, rem_k.data(), n_sh + d_r) == OCELOT_OK);
            if (n_sh + d_l > 0u) FCHECK(ocelot_sync_decoder_ingest_local_batch(dec, loc_k.data(), n_sh + d_l) == OCELOT_OK);

            size_t f1_len = 0u, req_len = 0u, f2_len = 0u;
            uint8_t req_buf[64] = {};
            FCHECK(ocelot_sync_encoder_emit_flight1(enc, OCELOT_SYNC_TIER_AUTO, f1.data(), f1.size(), &f1_len) == OCELOT_OK);
            if (tamper && f1_len > 0u) {
                if ((gt & 256u) != 0u && f1_len > 8u) {
                    f1_len = static_cast<size_t>(nxt()) % f1_len; /* truncation */
                } else {
                    f1[static_cast<size_t>(nxt()) % f1_len] ^= static_cast<uint8_t>((nxt() & 0xFFu) | 1u);
                }
            }
            if (two_fl) {
                st = ocelot_sync_decoder_process_frame(dec, f1.data(), f1_len, req_buf, sizeof(req_buf), &req_len);
                if (st == OCELOT_NEED_MORE && req_len > 0u) {
                    const ocelot_status_t rst = ocelot_sync_encoder_respond(
                        enc, req_buf, req_len, f2.data(), f2.size(), &f2_len);
                    if (rst != OCELOT_OK) {
                        st = rst;
                    } else {
                        if (tamper && f2_len > 0u) {
                            f2[static_cast<size_t>(nxt()) % f2_len] ^= static_cast<uint8_t>((nxt() & 0xFFu) | 1u);
                        }
                        st = ocelot_sync_decoder_process_frame(dec, f2.data(), f2_len, nullptr, 0u, nullptr);
                    }
                }
            } else {
                st = ocelot_sync_decoder_process_frame(dec, f1.data(), f1_len, nullptr, 0u, nullptr);
            }
            if (cb_fault >= 1u && cb_fault <= 3u) {
                FCHECK(db.invoked_count > 0ULL);
                if (cb_fault == 1u) {
                    FCHECK(st == OCELOT_BAD_STATE && db.invoked_count == 1ULL);
                } else if (cb_fault == 2u) {
                    FCHECK(st == OCELOT_MISSING_KEY);
                } else {
                    FCHECK(st == OCELOT_BAD_STATE && db.invoked_count == 1ULL);
                }
                ++st_acc.cb_fault_hits[mode_idx][cb_fault - 1u];
            }
            if (st == OCELOT_OK) {
                FCHECK(ocelot_sync_decoder_diff_counts(dec, &rn, &ln) == OCELOT_OK);
                FCHECK(ocelot_sync_decoder_extract_diff(dec, out_r.data(), 192u, out_l.data(), 192u) == OCELOT_OK);
            } else {
                size_t cr = 999u, cl = 888u;
                FCHECK(ocelot_sync_decoder_diff_counts(dec, &cr, &cl) == OCELOT_BAD_STATE && cr == 999u && cl == 888u);
                FCHECK(ocelot_sync_decoder_extract_diff(dec, can_r, 2u, can_l, 2u) == OCELOT_BAD_STATE);
                for (size_t bi = 0u; bi < sizeof(can_r); ++bi) {
                    FCHECK(can_r[bi] == 0xEEu && can_l[bi] == 0xDDu);
                }
            }
        }

        if (st == OCELOT_OK) {
            if (v2_verify_directional_set_oracle(
                    kb,
                    rem_k.data() + static_cast<size_t>(n_sh) * kb, d_r,
                    loc_k.data() + static_cast<size_t>(n_sh) * kb, d_l,
                    out_r.data(), rn, out_l.data(), ln)) {
                ++st_acc.solved_exact;
            } else {
                ++st_acc.silent_false;
            }
        } else if (tamper) {
            ++st_acc.malformed_reject;
        } else if (overload) {
            ++st_acc.expected_reject;
        } else {
            ++st_acc.unexpected_valid_reject;
        }
    }

    std::free(eraw);
    std::free(draw);
    *out = st_acc;
}

static void run_v2_adversarial_soundness(
    const std::vector<ocelot_isa_t>& live_isas,
    uint32_t num_threads,
    uint32_t total_v2_trials)
{
    const auto t0 = std::chrono::steady_clock::now();
    run_v2_deterministic_crafted_and_palomar_gate(live_isas);

    std::vector<std::thread> threads;
    std::vector<V2SoundStats> stats(num_threads);
    uint32_t start_trial = 0u;
    for (uint32_t tid = 0u; tid < num_threads; ++tid) {
        const uint32_t base = total_v2_trials / num_threads;
        const uint32_t rem  = total_v2_trials % num_threads;
        const uint32_t slice = base + ((tid < rem) ? 1u : 0u);
        threads.emplace_back(run_v2_soundness_worker, tid, start_trial, slice, std::cref(live_isas), &stats[tid]);
        start_trial += slice;
    }
    for (auto& th : threads) th.join();

    V2SoundStats tot{};
    for (const auto& s : stats) {
        tot.total_trials            += s.total_trials;
        tot.solved_exact            += s.solved_exact;
        tot.silent_false            += s.silent_false;
        tot.expected_reject         += s.expected_reject;
        tot.unexpected_valid_reject += s.unexpected_valid_reject;
        tot.malformed_reject        += s.malformed_reject;
        tot.workspace_exhausted     += s.workspace_exhausted;
        for (uint32_t p = 0u; p < 4u; ++p)
            for (uint32_t m = 0u; m < 2u; ++m)
                for (uint32_t c = 0u; c < 8u; ++c)
                    tot.cell_hits[p][m][c] += s.cell_hits[p][m][c];
        for (uint32_t m = 0u; m < 2u; ++m)
            for (uint32_t f = 0u; f < 3u; ++f)
                tot.cb_fault_hits[m][f] += s.cb_fault_hits[m][f];
    }
    if (total_v2_trials >= 512u) {
        for (uint32_t p = 0u; p < 4u; ++p)
            for (uint32_t m = 0u; m < 2u; ++m)
                for (uint32_t c = 0u; c < 8u; ++c)
                    FCHECK(tot.cell_hits[p][m][c] > 0ULL);
        for (uint32_t m = 0u; m < 2u; ++m)
            for (uint32_t f = 0u; f < 3u; ++f)
                FCHECK(tot.cb_fault_hits[m][f] > 0ULL);
    }
    const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    const uint64_t hot_allocs = g_hot_heap_violations.load(std::memory_order_relaxed);
    std::printf(
        "[G0-SOUND-V2] trials=%llu (+ crafted Palomar54/T3/T5C/10K) threads=%u elapsed=%.2fs -> "
        "silent_false=%llu, unexpected_valid_reject=%llu, solved_exact=%llu, "
        "expected_reject=%llu, malformed_reject=%llu, workspace_exhausted=%llu, hot_allocs=%llu\n",
        static_cast<unsigned long long>(tot.total_trials),
        num_threads,
        secs,
        static_cast<unsigned long long>(tot.silent_false),
        static_cast<unsigned long long>(tot.unexpected_valid_reject),
        static_cast<unsigned long long>(tot.solved_exact),
        static_cast<unsigned long long>(tot.expected_reject),
        static_cast<unsigned long long>(tot.malformed_reject),
        static_cast<unsigned long long>(tot.workspace_exhausted),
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

    /* Probe all runtime-supported ISAs via public C99 ocelot_active_isa */
    std::vector<ocelot_isa_t> live_isas;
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
    }
    FCHECK(!live_isas.empty());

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
    run_v2_adversarial_soundness(live_isas, num_threads, 1000000u / scale_div);
    FCHECK(g_hot_heap_violations.load(std::memory_order_relaxed) == 0ULL);
    return 0;
}
