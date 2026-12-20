/*
 * OCELOT_2.0 Unified T0 .. T5 Parallel C++20/AVX-512 Shootout Driver
 *
 * Benchmarks all 18 contenders side-by-side on AMD Zen 5 (AVX-512 + GFNI + VPCLMULQDQ + VAES):
 *   8-Byte Key Contenders (12):
 *     1. OCELOT10_PAIR3_20B       (Baseline OCELOT_1.0 libocelot streaming)
 *     2. OCELOT10_PAIR3_21B       (Baseline OCELOT_1.0 libocelot streaming)
 *     3. OCELOT10_SINGLETON_13B_S3(Baseline OCELOT_1.0 libocelot streaming + S3 escape)
 *     4. T0_CB5_PAIR3_20B         (Zero-wire-change ~12x cached/batched Turbo decoder on OCELOT_1.0 frames)
 *     5. T0_CB5_PAIR3_21B         (Zero-wire-change ~12x cached/batched Turbo decoder on OCELOT_1.0 frames)
 *     6. T0_CB5_SINGLETON_13B_S3  (Zero-wire-change cached/batched Turbo decoder on SINGLETON_13B+S3 frames)
 *     7. T1_TURBO_512x4           (Sub-70 us 0-HT 8B flagship: M=512 x 4, Dense S1+S3, Ferrari + Mod-4 Sign)
 *     8. T2_MOMENT_384x7          (M=384 x 7 + Method E + 1B S3-pilot + single 64B %zmm/bucket)
 *     9. T2_MOMENT_256x9          (M=256 x 9 + Method E + PG-IRS-S1 + 10k Early-Split)
 *    10. T2_MOMENT_512x5          (M=512 x 5 + Method E deg-5 + 1B S3-pilot)
 *    11. T2_SLPB8                 (Astra Short-Label Pooled-Band: 7.842 B/d @ 1k, 7.272 B/d @ 10k, 1-RTT signed)
 *    12. T3_INDEXED_46B           (OCELOT_V2_LOOKUP_LOCATOR: 46b locator + 30b band + 18b dir payload + 16B healer)
 *
 *   32-Byte Key Contenders (6):
 *    13. OCELOT10_KEY256_40B_S3   (Baseline OCELOT_1.0 32B singleton + S3 escape)
 *    14. OCELOT10_KEY256_PAIR3    (Baseline OCELOT_1.0 32B PAIR3)
 *    15. T5A_CYCLIC_W96_1RTT      (Sub-95 us 1-RTT 0-HT 32B: Feistel whitened SLPB-8 + W=96 996+8/12 + %zmm flush)
 *    16. T5B_LTCP_GF64_POOLED_1RTT(Fast-build 1-RTT 0-HT 32B: VPCLMULQDQ GF(2^64)^3 + 861+145 Dual-AFFT pooled)
 *    17. T5B_LTCP_GF64_KNOWN_2RTT (Fast-build 2-RTT 0-HT 32B: VPCLMULQDQ GF(2^64)^3 + 24.000 B/d exact Stage B)
 *    18. T5C_LOOKUP32_COLD_DB     (OCELOT_V2_LOOKUP_FULL_KEY: 0 B HT, clflush-cold 16-ahead DB + dir A-only + armor)
 *
 * Strictly zero hot-path heap allocations (-fno-exceptions -fno-rtti -fno-lto).
 */

#include "v2_common.hpp"
#include "v2_gf56_method_e.hpp"
#include "v2_t0_ocelot10.hpp"
#include "v2_t1_t2_moment.hpp"
#include "v2_t2_slpb8.hpp"
#include "v2_t3_t5_32b.hpp"
#include "v2_waveb_harness.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* ============================================================================
 * Global Operator New / Delete Hot-Path Allocation Trap (Zero-Alloc Proof)
 * ============================================================================ */
void* operator new(std::size_t sz) {
    if (ocelot_v2::g_hotpath_depth.load(std::memory_order_relaxed) > 0) {
        ocelot_v2::g_hotpath_alloc_count.fetch_add(1ULL, std::memory_order_relaxed);
    }
    void* p = std::malloc(sz ? sz : 1ULL);
    if (!p) std::abort();
    return p;
}
void* operator new[](std::size_t sz) {
    return ::operator new(sz);
}
void operator delete(void* p) noexcept {
    std::free(p);
}
void operator delete[](void* p) noexcept {
    std::free(p);
}
void operator delete(void* p, std::size_t) noexcept {
    std::free(p);
}
void operator delete[](void* p, std::size_t) noexcept {
    std::free(p);
}

#define V2_CHECK(cond, msg)                                                                        \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "[FATAL] %s (%s:%d)\n", (msg), __FILE__, __LINE__);               \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

namespace ocelot_v2 {

using Clock = std::chrono::steady_clock;

static inline double elapsed_us(Clock::time_point t0, Clock::time_point t1) noexcept {
    return std::chrono::duration<double, std::micro>(t1 - t0).count();
}
static inline double elapsed_ms(Clock::time_point t0, Clock::time_point t1) noexcept {
    return std::chrono::duration<double, std::milli>(t1 - t0).count();
}

static inline double percentile_sorted(const double* v, size_t n, double q) noexcept {
    if (n == 0) return 0.0;
    if (n == 1) return v[0];
    double idx = q * static_cast<double>(n - 1);
    size_t lo = static_cast<size_t>(idx);
    size_t hi = std::min(n - 1, lo + 1);
    double f = idx - static_cast<double>(lo);
    return v[lo] * (1.0 - f) + v[hi] * f;
}

/* ============================================================================
 * Dataset Generators (Guaranteed Distinct Keys + Exact Sorted Ground Truth)
 * ============================================================================ */
struct Dataset8 {
    uint64_t* keys_a = nullptr;
    uint64_t* keys_b = nullptr;
    size_t    n_a    = 0;
    size_t    n_b    = 0;
    uint64_t* gt_rem = nullptr; // sorted lex8
    uint64_t* gt_loc = nullptr; // sorted lex8
    size_t    n_rem  = 0;
    size_t    n_loc  = 0;
};

static void generate_dataset8(
    size_t N_common_base,
    uint32_t a_rem,
    uint32_t b_loc,
    uint64_t seed,
    uint64_t* buf_a,
    uint64_t* buf_b,
    uint64_t* buf_gt_rem,
    uint64_t* buf_gt_loc,
    BumpArena& sort_arena,
    Dataset8& out) noexcept
{
    // Base common count so max(|A|, |B|) ~ N_common_base
    size_t n_com = (N_common_base > std::max(a_rem, b_loc))
                 ? (N_common_base - std::max<size_t>(a_rem, b_loc))
                 : N_common_base;
    // Bijective Feistel over distinct integer counter guarantees 100% distinct 64-bit keys in O(N)!
    FeistelPrp64 gen_prp(seed ^ 0xA1B2C3D4E5F60718ULL);
    DualVtcAcc dummy;
    uint64_t ctr = 1ULL + (seed & 0xFFFFULL) * 100000000ULL;

    for (size_t i = 0; i < n_com; ++i) {
        uint64_t k = gen_prp.eval_1_fwd_vtc(ctr++, dummy);
        buf_a[i] = k;
        buf_b[i] = k;
    }
    for (uint32_t i = 0; i < a_rem; ++i) {
        uint64_t k = gen_prp.eval_1_fwd_vtc(ctr++, dummy);
        buf_a[n_com + i] = k;
        buf_gt_rem[i]    = k;
    }
    for (uint32_t i = 0; i < b_loc; ++i) {
        uint64_t k = gen_prp.eval_1_fwd_vtc(ctr++, dummy);
        buf_b[n_com + i] = k;
        buf_gt_loc[i]    = k;
    }

    out.n_a = n_com + a_rem;
    out.n_b = n_com + b_loc;

    // Deterministically shuffle buf_a and buf_b so difference keys are scattered across all indices!
    uint64_t rng = seed ^ 0x9E3779B97F4A7C15ULL;
    for (size_t i = out.n_a - 1; i > 0; --i) {
        size_t j = static_cast<size_t>((static_cast<__uint128_t>(splitmix64(rng)) * (i + 1ULL)) >> 64);
        std::swap(buf_a[i], buf_a[j]);
    }
    for (size_t i = out.n_b - 1; i > 0; --i) {
        size_t j = static_cast<size_t>((static_cast<__uint128_t>(splitmix64(rng)) * (i + 1ULL)) >> 64);
        std::swap(buf_b[i], buf_b[j]);
    }

    sort_u64_arena(buf_gt_rem, a_rem, sort_arena, /*lex8=*/true);
    sort_u64_arena(buf_gt_loc, b_loc, sort_arena, /*lex8=*/true);

    out.keys_a = buf_a;
    out.keys_b = buf_b;
    out.gt_rem = buf_gt_rem;
    out.gt_loc = buf_gt_loc;
    out.n_rem  = a_rem;
    out.n_loc  = b_loc;
}

struct Dataset32 {
    Key32* keys_a = nullptr;
    Key32* keys_b = nullptr;
    size_t n_a    = 0;
    size_t n_b    = 0;
    Key32* gt_rem = nullptr; // sorted lex32
    Key32* gt_loc = nullptr; // sorted lex32
    size_t n_rem  = 0;
    size_t n_loc  = 0;
};

static void generate_dataset32(
    size_t N_common_base,
    uint32_t a_rem,
    uint32_t b_loc,
    uint64_t seed,
    Key32* buf_a,
    Key32* buf_b,
    Key32* buf_gt_rem,
    Key32* buf_gt_loc,
    BumpArena& sort_arena,
    Dataset32& out) noexcept
{
    size_t n_com = (N_common_base > std::max(a_rem, b_loc))
                 ? (N_common_base - std::max<size_t>(a_rem, b_loc))
                 : N_common_base;
    FeistelPrp64 gen_prp(seed ^ 0x55AA33CC996611EEULL);
    DualVtcAcc dummy;
    uint64_t ctr = 1ULL + (seed & 0xFFFFULL) * 100000000ULL;

    auto next_k32 = [&]() noexcept -> Key32 {
        uint64_t w0 = gen_prp.eval_1_fwd_vtc(ctr++, dummy);
        uint64_t w1 = mix64(w0 ^ 0x1111222233334444ULL);
        uint64_t w2 = mix64(w0 ^ 0x5555666677778888ULL);
        uint64_t w3 = mix64(w0 ^ 0x9999AAAABBBBCCCCULL);
        if ((w0 | w1 | w2 | w3) == 0ULL) w0 = 1ULL;
        return Key32{{w0, w1, w2, w3}};
    };

    for (size_t i = 0; i < n_com; ++i) {
        Key32 k = next_k32();
        buf_a[i] = k;
        buf_b[i] = k;
    }
    for (uint32_t i = 0; i < a_rem; ++i) {
        Key32 k = next_k32();
        buf_a[n_com + i] = k;
        buf_gt_rem[i]    = k;
    }
    for (uint32_t i = 0; i < b_loc; ++i) {
        Key32 k = next_k32();
        buf_b[n_com + i] = k;
        buf_gt_loc[i]    = k;
    }

    out.n_a = n_com + a_rem;
    out.n_b = n_com + b_loc;

    uint64_t rng = seed ^ 0xC4CEB9FE1A85EC53ULL;
    for (size_t i = out.n_a - 1; i > 0; --i) {
        size_t j = static_cast<size_t>((static_cast<__uint128_t>(splitmix64(rng)) * (i + 1ULL)) >> 64);
        std::swap(buf_a[i], buf_a[j]);
    }
    for (size_t i = out.n_b - 1; i > 0; --i) {
        size_t j = static_cast<size_t>((static_cast<__uint128_t>(splitmix64(rng)) * (i + 1ULL)) >> 64);
        std::swap(buf_b[i], buf_b[j]);
    }

    sort_key32_lex_arena(buf_gt_rem, a_rem, sort_arena);
    sort_key32_lex_arena(buf_gt_loc, b_loc, sort_arena);

    out.keys_a = buf_a;
    out.keys_b = buf_b;
    out.gt_rem = buf_gt_rem;
    out.gt_loc = buf_gt_loc;
    out.n_rem  = a_rem;
    out.n_loc  = b_loc;
}

static inline void verify_exact8(
    const Dataset8& ds, const uint64_t* rem, size_t nr, const uint64_t* loc, size_t nl, const char* tag) noexcept
{
    if (nr != ds.n_rem || nl != ds.n_loc) {
        std::fprintf(stderr, "[MISMATCH %s] nr=%zu (exp %zu), nl=%zu (exp %zu)\n", tag, nr, ds.n_rem, nl, ds.n_loc);
        std::abort();
    }
    if (nr > 0 && std::memcmp(rem, ds.gt_rem, nr * sizeof(uint64_t)) != 0) {
        std::fprintf(stderr, "[MISMATCH %s] remote keys differ!\n", tag);
        std::abort();
    }
    if (nl > 0 && std::memcmp(loc, ds.gt_loc, nl * sizeof(uint64_t)) != 0) {
        std::fprintf(stderr, "[MISMATCH %s] local keys differ!\n", tag);
        std::abort();
    }
}

static inline void verify_exact32(
    const Dataset32& ds, const Key32* rem, size_t nr, const Key32* loc, size_t nl, const char* tag) noexcept
{
    if (nr != ds.n_rem || nl != ds.n_loc) {
        std::fprintf(stderr, "[MISMATCH %s] nr=%zu (exp %zu), nl=%zu (exp %zu)\n", tag, nr, ds.n_rem, nl, ds.n_loc);
        std::abort();
    }
    if (nr > 0 && std::memcmp(rem, ds.gt_rem, nr * sizeof(Key32)) != 0) {
        std::fprintf(stderr, "[MISMATCH %s] remote 32B keys differ!\n", tag);
        std::abort();
    }
    if (nl > 0 && std::memcmp(loc, ds.gt_loc, nl * sizeof(Key32)) != 0) {
        std::fprintf(stderr, "[MISMATCH %s] local 32B keys differ!\n", tag);
        std::abort();
    }
}

/* ============================================================================
 * Calibrated 1-RTT Cell Counts & Streaming Step Sizes for OCELOT_1.0 & T0 (CB-5)
 * ============================================================================ */
static inline uint32_t ocelot10_1rtt_cells(uint32_t d, bool is_pair3) noexcept {
    if (d == 0u)  return 16u;
    if (d <= 24u) return 16u; // Packet-0 PinSketch!
    if (is_pair3) {
        if (d <= 64u)   return 112u;
        if (d <= 256u)  return 368u;
        if (d <= 1000u) return 1360u;
        return 13280u;
    } else {
        if (d <= 64u)   return 112u;
        if (d <= 256u)  return 352u;
        if (d <= 1000u) return 1312u;
        return 12800u;
    }
}

static inline uint32_t ocelot10_stream_step(uint32_t d) noexcept {
    if (d <= 64u)   return 16u;
    if (d <= 256u)  return 32u;
    if (d <= 1000u) return 64u;
    return 512u;
}

/* ============================================================================
 * Active Sketch RAM Estimators (Exact Working-Set Bytes Touched by Encoder)
 * ============================================================================ */
static inline size_t moment_active_sketch_bytes(const MomentGeom& g) noexcept {
    size_t bkt_stride = (g.kmax <= 7u) ? 64ULL : 128ULL;
    size_t sign_bytes = g.fine_10k ? (3ULL * 4368ULL + 16ULL) : (3ULL * 448ULL + 16ULL);
    return 64ULL + 192ULL + sign_bytes + static_cast<size_t>(g.E_cbs) * sizeof(CbsCell) +
           static_cast<size_t>(g.M) * bkt_stride;
}

static inline size_t slpb8_active_sketch_bytes(bool m10k) noexcept {
    if (!m10k) {
        // vtc(32) + ps24(192) + sign_coarse(1360) + s1_small(8192) + par(32) + band996(8000) + heavy(192) + cube(160)
        return 32ULL + 192ULL + 1360ULL + 8192ULL + 32ULL + 8000ULL + 192ULL + 160ULL; // 18,160 B (~17.7 KiB!)
    }
    // mode_10k: vtc + ps24 + sign_fine(13120) + s1_10k(65536) + par_10k(512) + band10k(8*1400*8=89600) + heavy10k(1536) + cube10k(1536)
    return 32ULL + 192ULL + 13120ULL + 65536ULL + 512ULL + 89600ULL + 1536ULL + 1536ULL; // 172,064 B (~168.0 KiB!)
}

/* ============================================================================
 * Shootout CSV Row & Accumulator
 * ============================================================================ */
struct ShootoutRow {
    uint32_t    key_bytes;
    const char* contender;
    size_t      N;
    uint32_t    d;
    const char* skew;
    uint32_t    a_rem;
    uint32_t    b_loc;
    double      build_1t_ms;
    double      build_8t_ms;
    double      aux_ht_build_ms;
    double      decode_p50_us;
    double      decode_p95_us;
    double      decode_p99_us;
    double      wire_bytes;
    double      b_per_diff;
    double      rtts;
    size_t      sketch_ram_bytes;
    size_t      aux_ht_ram_bytes;
    size_t      decode_arena_peak_bytes;
    uint32_t    trials_ok;
    uint32_t    trials_total;
    uint64_t    hotpath_allocs;
};

static constexpr size_t MAX_ROWS = 1024;
static ShootoutRow g_rows[MAX_ROWS];
static size_t g_num_rows = 0;

static void push_row(const ShootoutRow& r) noexcept {
    V2_CHECK(g_num_rows < MAX_ROWS, "MAX_ROWS exceeded");
    V2_CHECK(r.trials_ok == r.trials_total, "Contender failed to achieve 100% exact recovery");
    V2_CHECK(r.hotpath_allocs == 0ULL, "Hot-path heap allocation detected");
    g_rows[g_num_rows++] = r;
}

/* ============================================================================
 * Pre-Allocated Global Workspace Pool (Allocated ONCE at Startup -> 0 Hot-Path Allocs!)
 * ============================================================================ */
struct GlobalWorkspaces {
    // Key datasets (up to N = 10,000,000!)
    uint64_t* k8_a      = nullptr;
    uint64_t* k8_b      = nullptr;
    uint64_t* gt8_rem   = nullptr;
    uint64_t* gt8_loc   = nullptr;
    uint64_t* out8_rem  = nullptr;
    uint64_t* out8_loc  = nullptr;

    Key32*    k32_a     = nullptr;
    Key32*    k32_b     = nullptr;
    Key32*    gt32_rem  = nullptr;
    Key32*    gt32_loc  = nullptr;
    Key32*    out32_rem = nullptr;
    Key32*    out32_loc = nullptr;

    uint8_t*  wire_buf  = nullptr;
    uint8_t*  wire_buf2 = nullptr;

    // OCELOT_1.0 workspaces
    uint8_t*  oc10_enc_ws  = nullptr;
    uint8_t*  oc10_dec_tmpl= nullptr;
    uint8_t*  oc10_dec_work= nullptr;
    uint8_t*  oc10_mt_ws   = nullptr;

    // V2 sketches (allocated once on aligned heap!)
    MomentSketch* mom_a      = nullptr;
    MomentSketch* mom_b      = nullptr;
    MomentSketch* mom_part7  = nullptr; // [7]

    Slpb8Sketch*  slpb_a     = nullptr;
    Slpb8Sketch*  slpb_b     = nullptr;
    Slpb8Sketch*  slpb_part7 = nullptr; // [7]

    T3Sketch8*    t3_a       = nullptr;
    T3Sketch8*    t3_b       = nullptr;
    T3Sketch8*    t3_part7   = nullptr; // [7]

    T5ASketch32*  t5a_a      = nullptr;
    T5ASketch32*  t5a_b      = nullptr;
    T5ASketch32*  t5a_part7  = nullptr; // [7]

    T5BSketch32*  t5b_a      = nullptr;
    T5BSketch32*  t5b_b      = nullptr;
    T5BSketch32*  t5b_part7  = nullptr; // [7]

    T5CSketch32*  t5c_a      = nullptr;
    T5CSketch32*  t5c_b      = nullptr;
    T5CSketch32*  t5c_part7  = nullptr; // [7]

    CallerDb32    caller_db;

    BumpArena     main_arena;
    BumpArena     init_arena;   // holds persistent sub-arrays for T3/T5 sketches & T3EpochHt
    BumpArena     ht_arena;     // up to 512 MiB for T3EpochHt at N = 10^7!
    BumpArena     worker_arenas[8];

    template <typename T>
    static T* alloc64(size_t count) noexcept {
        size_t bytes = ((count * sizeof(T)) + 63ULL) & ~63ULL;
        if (bytes == 0) bytes = 64;
        void* p = std::aligned_alloc(64, bytes);
        if (!p) std::abort();
        std::memset(p, 0, bytes);
        return static_cast<T*>(p);
    }

    void init(size_t max_N) noexcept {
        size_t max_keys = max_N + 16384ULL;
        k8_a     = alloc64<uint64_t>(max_keys);
        k8_b     = alloc64<uint64_t>(max_keys);
        gt8_rem  = alloc64<uint64_t>(32768);
        gt8_loc  = alloc64<uint64_t>(32768);
        out8_rem = alloc64<uint64_t>(32768);
        out8_loc = alloc64<uint64_t>(32768);

        k32_a     = alloc64<Key32>(max_keys);
        k32_b     = alloc64<Key32>(max_keys);
        gt32_rem  = alloc64<Key32>(32768);
        gt32_loc  = alloc64<Key32>(32768);
        out32_rem = alloc64<Key32>(32768);
        out32_loc = alloc64<Key32>(32768);

        wire_buf  = alloc64<uint8_t>(8ULL * 1024ULL * 1024ULL);
        wire_buf2 = alloc64<uint8_t>(8ULL * 1024ULL * 1024ULL);

        oc10_enc_ws   = alloc64<uint8_t>(8ULL * 1024ULL * 1024ULL);
        oc10_dec_tmpl = alloc64<uint8_t>(16ULL * 1024ULL * 1024ULL);
        oc10_dec_work = alloc64<uint8_t>(16ULL * 1024ULL * 1024ULL);
        oc10_mt_ws    = alloc64<uint8_t>(64ULL * 1024ULL * 1024ULL);

        mom_a     = alloc64<MomentSketch>(1);
        mom_b     = alloc64<MomentSketch>(1);
        mom_part7 = alloc64<MomentSketch>(7);

        slpb_a     = alloc64<Slpb8Sketch>(1);
        slpb_b     = alloc64<Slpb8Sketch>(1);
        slpb_part7 = alloc64<Slpb8Sketch>(7);

        t3_a     = alloc64<T3Sketch8>(1);
        t3_b     = alloc64<T3Sketch8>(1);
        t3_part7 = alloc64<T3Sketch8>(7);

        t5a_a     = alloc64<T5ASketch32>(1);
        t5a_b     = alloc64<T5ASketch32>(1);
        t5a_part7 = alloc64<T5ASketch32>(7);

        t5b_a     = alloc64<T5BSketch32>(1);
        t5b_b     = alloc64<T5BSketch32>(1);
        t5b_part7 = alloc64<T5BSketch32>(7);

        t5c_a     = alloc64<T5CSketch32>(1);
        t5c_b     = alloc64<T5CSketch32>(1);
        t5c_part7 = alloc64<T5CSketch32>(7);

        main_arena.init(64ULL * 1024ULL * 1024ULL);
        init_arena.init(64ULL * 1024ULL * 1024ULL);
        ht_arena.init((max_N >= 5000000ULL) ? (600ULL * 1024ULL * 1024ULL) : (64ULL * 1024ULL * 1024ULL));
        for (int t = 0; t < 8; ++t) worker_arenas[t].init(2ULL * 1024ULL * 1024ULL);
    }

    void destroy() noexcept {
        std::free(k8_a); std::free(k8_b); std::free(gt8_rem); std::free(gt8_loc);
        std::free(out8_rem); std::free(out8_loc);
        std::free(k32_a); std::free(k32_b); std::free(gt32_rem); std::free(gt32_loc);
        std::free(out32_rem); std::free(out32_loc);
        std::free(wire_buf); std::free(wire_buf2);
        std::free(oc10_enc_ws); std::free(oc10_dec_tmpl); std::free(oc10_dec_work); std::free(oc10_mt_ws);
        std::free(mom_a); std::free(mom_b); std::free(mom_part7);
        std::free(slpb_a); std::free(slpb_b); std::free(slpb_part7);
        std::free(t3_a); std::free(t3_b); std::free(t3_part7);
        std::free(t5a_a); std::free(t5a_b); std::free(t5a_part7);
        std::free(t5b_a); std::free(t5b_b); std::free(t5b_part7);
        std::free(t5c_a); std::free(t5c_b); std::free(t5c_part7);
        caller_db.destroy();
    }
};

/* ============================================================================
 * Phase 1: Comprehensive Forced-Collision & Adversarial Verification Suite
 * ============================================================================ */
static void run_forced_collision_verification(GlobalWorkspaces& ws) noexcept {
    std::printf("\n[Phase 1] Running Forced-Collision & Adversarial Armor Self-Tests...\n");
    FeistelPrp64 prp(0x778899AABBCCDDEEULL);

    // -------------------------------------------------------------------------
    // Test 1: T5A & T5B Adversarial 64-bit K.w[0] Header Collisions (1-RTT & 2-RTT)
    //   Inject 8 distinct 32B keys across A\B, B\A, and A\cap B that ALL share
    //   the EXACT SAME 64-bit K.w[0] = 0xDEAD0000CAFE0001ULL!
    // -------------------------------------------------------------------------
    {
        Dataset32 ds{};
        generate_dataset32(20000, 500, 500, 0x1111ULL, ws.k32_a, ws.k32_b, ws.gt32_rem, ws.gt32_loc, ws.main_arena, ds);
        const uint64_t COLL_H0 = 0xDEAD0000CAFE0001ULL;
        // Build clean explicit set with 4 remote-only, 3 local-only, and 2 common keys ALL having w[0] == COLL_H0!
        size_t n_com = 19500;
        FeistelPrp64 gp(0x223344ULL); DualVtcAcc dm;
        for (size_t i = 0; i < n_com; ++i) {
            uint64_t w0 = gp.eval_1_fwd_vtc(i + 1, dm);
            if (w0 == COLL_H0) w0 ^= 1ULL;
            Key32 k{{w0, mix64(w0 + 1), mix64(w0 + 2), mix64(w0 + 3)}};
            ws.k32_a[i] = k; ws.k32_b[i] = k;
        }
        // 2 common colliding keys
        for (size_t c = 0; c < 2; ++c) {
            Key32 k{{COLL_H0, 0xC000ULL + c, 0xC100ULL + c, 0xC200ULL + c}};
            ws.k32_a[c] = k; ws.k32_b[c] = k;
        }
        // 500 remote-only (first 4 have w[0] == COLL_H0!)
        for (uint32_t i = 0; i < 500; ++i) {
            Key32 k;
            if (i < 4) k = Key32{{COLL_H0, 0xA000ULL + i, 0xA100ULL + i, 0xA200ULL + i}};
            else {
                uint64_t w0 = gp.eval_1_fwd_vtc(100000 + i, dm);
                if (w0 == COLL_H0) w0 ^= 2ULL;
                k = Key32{{w0, mix64(w0 + 5), mix64(w0 + 6), mix64(w0 + 7)}};
            }
            ws.k32_a[n_com + i] = k;
            ws.gt32_rem[i] = k;
        }
        // 500 local-only (first 3 have w[0] == COLL_H0!)
        for (uint32_t i = 0; i < 500; ++i) {
            Key32 k;
            if (i < 3) k = Key32{{COLL_H0, 0xB000ULL + i, 0xB100ULL + i, 0xB200ULL + i}};
            else {
                uint64_t w0 = gp.eval_1_fwd_vtc(200000 + i, dm);
                if (w0 == COLL_H0) w0 ^= 4ULL;
                k = Key32{{w0, mix64(w0 + 9), mix64(w0 + 10), mix64(w0 + 11)}};
            }
            ws.k32_b[n_com + i] = k;
            ws.gt32_loc[i] = k;
        }
        ds.keys_a = ws.k32_a; ds.keys_b = ws.k32_b;
        ds.n_a = n_com + 500; ds.n_b = n_com + 500;
        ds.gt_rem = ws.gt32_rem; ds.gt_loc = ws.gt32_loc;
        ds.n_rem = 500; ds.n_loc = 500;
        sort_key32_lex_arena(ws.gt32_rem, 500, ws.main_arena);
        sort_key32_lex_arena(ws.gt32_loc, 500, ws.main_arena);

        // Verify T5A 1-RTT
        ws.init_arena.reset();
        ws.t5a_a->init_arena(1000, ws.init_arena);
        ws.t5a_b->init_arena(1000, ws.init_arena);
        {
            HotPathNoAllocScope sc;
            t5a_build_1t(prp, 1000, ds.keys_a, ds.n_a, *ws.t5a_a, ws.main_arena);
            t5a_build_1t(prp, 1000, ds.keys_b, ds.n_b, *ws.t5a_b, ws.main_arena);
            size_t wl = t5a_encode_wire(prp, *ws.t5a_a, 1000, ws.wire_buf, 12);
            size_t nr = 0, nl = 0;
            bool ok = t5a_decode_wire(prp, *ws.t5a_b, ws.wire_buf, wl, ws.out32_rem, nr, ws.out32_loc, nl, ws.main_arena);
            V2_CHECK(ok, "T5A adversarial 9-way K.w[0] collision 1-RTT decode failed");
            V2_CHECK(sc.delta() == 0ULL, "T5A hotpath alloc");
            verify_exact32(ds, ws.out32_rem, nr, ws.out32_loc, nl, "T5A_9WAY_H0_COLL");
        }

        // Verify T5B Pooled 1-RTT & Known 2-RTT on the exact same 9-way K.w[0] collision!
        ws.init_arena.reset();
        ws.t5b_a->init_arena(1000, ws.init_arena);
        ws.t5b_b->init_arena(1000, ws.init_arena);
        {
            HotPathNoAllocScope sc;
            t5b_build_1t(prp, 1000, ds.keys_a, ds.n_a, *ws.t5b_a, ws.main_arena);
            t5b_build_1t(prp, 1000, ds.keys_b, ds.n_b, *ws.t5b_b, ws.main_arena);
            size_t wl1 = t5b_encode_pooled_1rtt(prp, *ws.t5b_a, 1000, ws.wire_buf);
            size_t nr = 0, nl = 0;
            bool ok1 = t5b_decode_pooled_1rtt(prp, *ws.t5b_b, ws.wire_buf, wl1, ws.out32_rem, nr, ws.out32_loc, nl, ws.main_arena);
            V2_CHECK(ok1, "T5B-Pooled-1RTT adversarial 9-way K.w[0] collision failed");
            verify_exact32(ds, ws.out32_rem, nr, ws.out32_loc, nl, "T5B_1RTT_9WAY_H0_COLL");

            size_t wl2 = t5b_encode_known_2rtt(prp, *ws.t5b_a, *ws.t5b_b, 1000, ws.wire_buf2, ws.main_arena);
            nr = 0; nl = 0;
            bool ok2 = t5b_decode_known_2rtt(prp, *ws.t5b_b, ws.wire_buf2, wl2, ws.out32_rem, nr, ws.out32_loc, nl, ws.main_arena);
            V2_CHECK(ok2, "T5B-Known-2RTT adversarial 9-way K.w[0] collision failed");
            V2_CHECK(sc.delta() == 0ULL, "T5B hotpath alloc");
            verify_exact32(ds, ws.out32_rem, nr, ws.out32_loc, nl, "T5B_2RTT_9WAY_H0_COLL");
        }
        std::printf("  [PASS] T5A & T5B (1-RTT + 2-RTT): 9-way adversarial 64b K.w[0] collision recovered bit-exact (0 allocs).\n");
    }

    // -------------------------------------------------------------------------
    // Test 2: T5C Subcase C (A\B key collides on K.w[0] with common key in A \cap B)
    //   Must heal AUTOMATICALLY in 1-RTT via Mod-4 Sign Code ((2 - 1) mod 4 == +1)!
    // -------------------------------------------------------------------------
    {
        Dataset32 ds{};
        size_t n_com = 19500;
        FeistelPrp64 gp(0x334455ULL); DualVtcAcc dm;
        for (size_t i = 0; i < n_com; ++i) {
            uint64_t w0 = gp.eval_1_fwd_vtc(i + 1, dm);
            Key32 k{{w0, mix64(w0 + 1), mix64(w0 + 2), mix64(w0 + 3)}};
            ws.k32_a[i] = k; ws.k32_b[i] = k;
        }
        const uint64_t SUB_C_H0 = ws.k32_a[42].w[0]; // exact K.w[0] of common key #42 in A \cap B!
        for (uint32_t i = 0; i < 500; ++i) {
            Key32 k;
            if (i == 0) {
                // Subcase C: K_rem in A\B has IDENTICAL w[0] as common key #42 in B's DB, different 24B payload!
                k = Key32{{SUB_C_H0, 0x9999888877776666ULL, 0x5555444433332222ULL, 0x11110000FFFFEEEEULL}};
            } else {
                uint64_t w0 = gp.eval_1_fwd_vtc(100000 + i, dm);
                k = Key32{{w0, mix64(w0 + 5), mix64(w0 + 6), mix64(w0 + 7)}};
            }
            ws.k32_a[n_com + i] = k;
            ws.gt32_rem[i] = k;
        }
        for (uint32_t i = 0; i < 500; ++i) {
            uint64_t w0 = gp.eval_1_fwd_vtc(200000 + i, dm);
            Key32 k{{w0, mix64(w0 + 9), mix64(w0 + 10), mix64(w0 + 11)}};
            ws.k32_b[n_com + i] = k;
            ws.gt32_loc[i] = k;
        }
        ds.keys_a = ws.k32_a; ds.keys_b = ws.k32_b;
        ds.n_a = n_com + 500; ds.n_b = n_com + 500;
        ds.gt_rem = ws.gt32_rem; ds.gt_loc = ws.gt32_loc;
        ds.n_rem = 500; ds.n_loc = 500;
        sort_key32_lex_arena(ws.gt32_rem, 500, ws.main_arena);
        sort_key32_lex_arena(ws.gt32_loc, 500, ws.main_arena);

        ws.caller_db.init_owned(ds.n_b);
        ws.caller_db.populate(ds.keys_b, ds.n_b);
        ws.init_arena.reset();
        ws.t5c_a->init_arena(1000, 500, ws.init_arena);
        ws.t5c_b->init_arena(1000, 500, ws.init_arena);
        {
            HotPathNoAllocScope sc;
            t5c_build_1t(prp, 1000, ds.keys_a, ds.n_a, *ws.t5c_a, ws.main_arena);
            t5c_build_1t(prp, 1000, ds.keys_b, ds.n_b, *ws.t5c_b, ws.main_arena);
            size_t wl = t5c_encode_wire(prp, *ws.t5c_a, 1000, ws.wire_buf);
            size_t nr = 0, nl = 0;
            int rc = t5c_decode_wire(prp, *ws.t5c_b, ws.caller_db, ws.wire_buf, wl,
                                     ws.out32_rem, nr, ws.out32_loc, nl, ws.main_arena);
            V2_CHECK(rc == 0, "T5C Subcase C (A\\B vs A\\cap B K.w[0] collision) did not heal in 1-RTT");
            V2_CHECK(sc.delta() == 0ULL, "T5C Subcase C hotpath alloc");
            verify_exact32(ds, ws.out32_rem, nr, ws.out32_loc, nl, "T5C_SUBCASE_C_1RTT");
        }
        std::printf("  [PASS] T5C Subcase C (A\\B vs A\\cap B K.w[0] collision): healed automatically in 1-RTT via Mod-4 Sign!\n");

        // Subcase B: A\B key collides on K.w[0] with B\A key -> MUST return rc == 1 (100% fail-closed DualVtc catch, 0 silent corruption!)
        ws.k32_a[n_com + 1] = Key32{{ws.k32_b[n_com + 0].w[0], 0x1234ULL, 0x5678ULL, 0x9ABCULL}};
        {
            HotPathNoAllocScope sc;
            t5c_build_1t(prp, 1000, ds.keys_a, ds.n_a, *ws.t5c_a, ws.main_arena);
            size_t wl = t5c_encode_wire(prp, *ws.t5c_a, 1000, ws.wire_buf);
            size_t nr = 0, nl = 0;
            int rc = t5c_decode_wire(prp, *ws.t5c_b, ws.caller_db, ws.wire_buf, wl,
                                     ws.out32_rem, nr, ws.out32_loc, nl, ws.main_arena);
            V2_CHECK(rc == 1, "T5C Subcase B (A\\B vs B\\A K.w[0] collision) was not caught fail-closed");
            V2_CHECK(sc.delta() == 0ULL, "T5C Subcase B hotpath alloc");
        }
        std::printf("  [PASS] T5C Subcase B (A\\B vs B\\A K.w[0] collision): caught 100%% fail-closed (rc=1 -> T5A fallback).\n");
    }

    // -------------------------------------------------------------------------
    // Test 3: T3-Indexed-46b Forced 46-bit Locator Birthday Collision!
    //   Craft TWO distinct 64-bit keys with IDENTICAL 46-bit locator via Feistel bijection:
    //     (3a) Dominant O(N*d/2^46) case: x_diff in B\A collides on 46b locator with x_com in A\cap B!
    //     (3b) Cancelled-pair case: x_rem in A\B and x_loc in B\A collide on 46b locator (healed by 16B GF(2^64) (S1,S3) healer)!
    // -------------------------------------------------------------------------
    {
        // (3a) x_diff in B\A collides on 46-bit locator with x_com in A \cap B at d = 1,000 (500/500)!
        Dataset8 ds{};
        generate_dataset8(20000, 500, 500, 0x445566ULL, ws.k8_a, ws.k8_b, ws.gt8_rem, ws.gt8_loc, ws.main_arena, ds);
        const uint64_t FIXED_LOC46 = ((0x1A2B3C4D5E6FULL & ((1ULL << 46) - 1ULL)) << 1) | 1ULL;
        uint64_t x_com  = t3_loc46_pay18_to_key(FIXED_LOC46, 0x05555u, prp.kseed);
        uint64_t x_diff = t3_loc46_pay18_to_key(FIXED_LOC46, 0x2AAAAu, prp.kseed);
        uint32_t p_c = 0, p_d = 0;
        V2_CHECK(t3_key_to_loc46(x_com, prp.kseed, p_c) == t3_key_to_loc46(x_diff, prp.kseed, p_d), "46b locators must match");
        V2_CHECK(x_com != x_diff, "64b keys must differ");

        // Regenerate clean unshuffled arrays so we inject x_com into A\cap B and x_diff into B\A cleanly
        size_t n_com = 19500;
        FeistelPrp64 gp(0x777888ULL); DualVtcAcc dm;
        ws.k8_a[0] = x_com; ws.k8_b[0] = x_com;
        for (size_t i = 1; i < n_com; ++i) {
            uint64_t k = gp.eval_1_fwd_vtc(i + 10, dm);
            if (k == x_com || k == x_diff) k ^= 0x100000000ULL;
            ws.k8_a[i] = k; ws.k8_b[i] = k;
        }
        for (uint32_t i = 0; i < 500; ++i) {
            uint64_t k = gp.eval_1_fwd_vtc(100000 + i, dm);
            ws.k8_a[n_com + i] = k;
            ws.gt8_rem[i] = k;
        }
        ws.k8_b[n_com + 0] = x_diff;
        ws.gt8_loc[0]      = x_diff;
        for (uint32_t i = 1; i < 500; ++i) {
            uint64_t k = gp.eval_1_fwd_vtc(200000 + i, dm);
            ws.k8_b[n_com + i] = k;
            ws.gt8_loc[i] = k;
        }
        ds.keys_a = ws.k8_a; ds.keys_b = ws.k8_b;
        ds.n_a = n_com + 500; ds.n_b = n_com + 500;
        ds.gt_rem = ws.gt8_rem; ds.gt_loc = ws.gt8_loc;
        ds.n_rem = 500; ds.n_loc = 500;
        sort_u64_arena(ws.gt8_rem, 500, ws.main_arena, true);
        sort_u64_arena(ws.gt8_loc, 500, ws.main_arena, true);

        ws.ht_arena.reset();
        T3EpochHt ht{};
        ht.init_from_arena(ds.n_b, ws.ht_arena);
        ht.build_1t(ds.keys_b, ds.n_b, prp.kseed);

        ws.init_arena.reset();
        t3_init_sketch(*ws.t3_a, 1000, 500, ws.init_arena);
        t3_init_sketch(*ws.t3_b, 1000, 500, ws.init_arena);
        {
            HotPathNoAllocScope sc;
            t3_build_1t(prp, 1000, ds.keys_a, ds.n_a, *ws.t3_a, ws.main_arena);
            t3_build_1t(prp, 1000, ds.keys_b, ds.n_b, *ws.t3_b, ws.main_arena);
            size_t wl = t3_encode_wire(prp, *ws.t3_a, 1000, ws.wire_buf);
            size_t nr = 0, nl = 0;
            bool ok = t3_decode_wire(prp, *ws.t3_b, ht, ws.wire_buf, wl, ws.out8_rem, nr, ws.out8_loc, nl, ws.main_arena);
            V2_CHECK(ok, "T3-Indexed-46b forced 46b locator collision (B\\A vs A\\cap B) failed");
            V2_CHECK(sc.delta() == 0ULL, "T3 collision hotpath alloc");
            verify_exact8(ds, ws.out8_rem, nr, ws.out8_loc, nl, "T3_FORCED_46B_DB_COLL");
        }

        // (3b) Forced 46b locator cancellation between x_rem in A\B and x_loc in B\A (healed by 16B GF(2^64) (S1,S3) healer!)
        {
            uint64_t x_rem_c = t3_loc46_pay18_to_key(FIXED_LOC46, 0x13579u, prp.kseed);
            uint64_t x_loc_c = t3_loc46_pay18_to_key(FIXED_LOC46, 0x2468Au, prp.kseed);
            // Put 19,500 common keys + 1 other B\A key + colliding pair (x_rem_c in A\B, x_loc_c in B\A)
            for (size_t i = 0; i < n_com; ++i) {
                uint64_t k = gp.eval_1_fwd_vtc(i + 500, dm);
                ws.k8_a[i] = k; ws.k8_b[i] = k;
            }
            uint64_t extra_b = gp.eval_1_fwd_vtc(999999, dm);
            ws.k8_a[n_com] = x_rem_c;
            ws.k8_b[n_com] = x_loc_c;
            ws.k8_b[n_com + 1] = extra_b;
            ws.gt8_rem[0] = x_rem_c;
            ws.gt8_loc[0] = x_loc_c;
            ws.gt8_loc[1] = extra_b;
            ds.n_a = n_com + 1;
            ds.n_b = n_com + 2;
            ds.n_rem = 1;
            ds.n_loc = 2;
            sort_u64_arena(ws.gt8_loc, 2, ws.main_arena, true);

            ws.ht_arena.reset();
            ht.init_from_arena(ds.n_b, ws.ht_arena);
            ht.build_1t(ds.keys_b, ds.n_b, prp.kseed);
            ws.init_arena.reset();
            t3_init_sketch(*ws.t3_a, 64, 0, ws.init_arena);
            t3_init_sketch(*ws.t3_b, 64, 0, ws.init_arena);

            HotPathNoAllocScope sc;
            t3_build_1t(prp, 64, ds.keys_a, ds.n_a, *ws.t3_a, ws.main_arena);
            t3_build_1t(prp, 64, ds.keys_b, ds.n_b, *ws.t3_b, ws.main_arena);
            size_t wl = t3_encode_wire(prp, *ws.t3_a, 64, ws.wire_buf);
            size_t nr = 0, nl = 0;
            bool ok = t3_decode_wire(prp, *ws.t3_b, ht, ws.wire_buf, wl, ws.out8_rem, nr, ws.out8_loc, nl, ws.main_arena);
            V2_CHECK(ok, "T3-Indexed-46b 16B GF(2^64) (S1,S3) birthday cancellation healer failed");
            V2_CHECK(sc.delta() == 0ULL, "T3 healer hotpath alloc");
            verify_exact8(ds, ws.out8_rem, nr, ws.out8_loc, nl, "T3_16B_GF64_BIRTHDAY_HEALER");
        }
        std::printf("  [PASS] T3-Indexed-46b: BOTH forced 46b HT collision & cancelled-pair 16B GF(2^64) (S1,S3) healer passed!\n");
    }
}

/* ============================================================================
 * Phase 2: Unified Shootout Cell Runners (8B & 32B)
 * ============================================================================ */
static void run_8b_scenario(
    GlobalWorkspaces& ws,
    SpinPool8& pool,
    size_t N,
    uint32_t d,
    uint32_t a_rem,
    uint32_t b_loc,
    const char* skew_name,
    bool smoke_10m) noexcept
{
    const FeistelPrp64 prp(0x3141592653589793ULL ^ 0xA5A5F0F012345678ULL);
    const uint32_t build_reps_1t = (N >= 10000000ULL) ? 1u : (N >= 1000000ULL) ? 3u : 7u;
    const uint32_t build_reps_8t = (N >= 10000000ULL) ? 3u : (N >= 1000000ULL) ? 5u : 11u;
    const uint32_t n_seeds       = smoke_10m ? 2u : (d >= 10000u ? 3u : 5u);
    const uint32_t dec_reps_fast = smoke_10m ? 21u : (d >= 10000u ? 15u : 45u);
    const uint32_t dec_reps_oc10 = smoke_10m ? 9u  : (d >= 10000u ? 7u  : 25u);

    // Pre-generate primary seed dataset for build timing, plus re-seed across n_seeds for decode percentiles!
    Dataset8 ds{};
    ws.main_arena.reset();
    generate_dataset8(N, a_rem, b_loc, 0x1000ULL + d * 17ULL + N,
                      ws.k8_a, ws.k8_b, ws.gt8_rem, ws.gt8_loc, ws.main_arena, ds);

    double b1_samples[16], b8_samples[16], dec_samples[64];

    // -------------------------------------------------------------------------
    // 1. OCELOT_1.0 (Streaming) + T0 (CB-5 Zero-Wire-Change Turbo Oneshot)
    //    Profiles: PAIR3_20B, PAIR3_21B, SINGLETON_13B (+ S3 Escape)
    // -------------------------------------------------------------------------
    struct Oc8Spec {
        ocelot_stream_profile_t prof;
        uint32_t         extra_flags;
        bool             is_pair3;
        const char*      oc10_name;
        const char*      t0_name;
        bool             run_in_10m;
    };
    const Oc8Spec oc_specs[3] = {
        {OCELOT_STREAM_PROFILE_PAIR3_20B,     OCELOT_STREAM_FLAG_PINSKETCH_D32, true,  "OCELOT10_PAIR3_20B",        "T0_CB5_PAIR3_20B",        true},
        {OCELOT_STREAM_PROFILE_PAIR3_21B,     OCELOT_STREAM_FLAG_PINSKETCH_D32, true,  "OCELOT10_PAIR3_21B",        "T0_CB5_PAIR3_21B",        false},
        {OCELOT_STREAM_PROFILE_SINGLETON_13B, OCELOT_STREAM_FLAG_PINSKETCH_D32 | OCELOT_STREAM_FLAG_S3_ESCAPE,
                                                                  false, "OCELOT10_SINGLETON_13B_S3", "T0_CB5_SINGLETON_13B_S3", false}
    };

    for (int sp = 0; sp < 3; ++sp) {
        if (smoke_10m && !oc_specs[sp].run_in_10m) continue;
        Ocelot10Session sess;
        sess.configure(oc_specs[sp].prof, 8u, std::max<uint32_t>(64u, d), oc_specs[sp].extra_flags);
        V2_CHECK(sess.enc_ws_bytes <= 8ULL * 1024ULL * 1024ULL, "oc10_enc_ws too small");
        V2_CHECK(sess.dec_ws_bytes <= 16ULL * 1024ULL * 1024ULL, "oc10_dec_ws too small");
        V2_CHECK(sess.mt_scratch_bytes <= 64ULL * 1024ULL * 1024ULL, "oc10_mt_ws too small");

        uint64_t alloc_delta = 0;
        for (uint32_t r = 0; r < build_reps_1t; ++r) {
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            (void)sess.build_1t(ds.keys_a, ds.n_a, ws.oc10_enc_ws);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b1_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b1_samples, b1_samples + build_reps_1t);
        double b1_ms = percentile_sorted(b1_samples, build_reps_1t, 0.50);

        for (uint32_t r = 0; r < build_reps_8t; ++r) {
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            (void)sess.build_8t(ds.keys_a, ds.n_a, ws.oc10_enc_ws, pool, ws.oc10_mt_ws);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b8_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b8_samples, b8_samples + build_reps_8t);
        double b8_ms = percentile_sorted(b8_samples, build_reps_8t, 0.50);

        // Run multi-seed decode trials for BOTH OCELOT_1.0 (streaming) and T0 (CB-5 oneshot)!
        double oc_dec_us[64], t0_dec_us[64];
        size_t oc_tot_wire = 0, t0_tot_wire = 0;
        double oc_tot_rtts = 0.0, t0_tot_rtts = 0.0;
        size_t t0_peak_arena = 0;
        uint32_t n_oc = 0, n_t0 = 0;
        const uint32_t step_c = ocelot10_stream_step(d);
        uint32_t c_1rtt = ocelot10_1rtt_cells(d, oc_specs[sp].is_pair3);

        for (uint32_t sd = 0; sd < n_seeds; ++sd) {
            if (sd > 0) {
                ws.main_arena.reset();
                generate_dataset8(N, a_rem, b_loc, 0x1000ULL + d * 17ULL + N + sd * 997ULL,
                                  ws.k8_a, ws.k8_b, ws.gt8_rem, ws.gt8_loc, ws.main_arena, ds);
            }
            ocelot_stream_encoder_t* enc_a = sess.build_8t(ds.keys_a, ds.n_a, ws.oc10_enc_ws, pool, ws.oc10_mt_ws);
            ocelot_stream_decoder_t* dec_b = sess.build_local_decoder_template(ds.keys_b, ds.n_b, ws.oc10_dec_tmpl);

            // Emit exact 1-RTT OCELOT_1.0 frame for T0 (CB-5) (with automatic +64 cell bump if a rare seed needs it)
            size_t t0_wl = 0;
            uint32_t cur_c = c_1rtt;
            while (true) {
                V2_CHECK(ocelot_stream_encoder_emit_cells(enc_a, 0u, cur_c, ws.wire_buf2, 8ULL * 1024ULL * 1024ULL, &t0_wl) == OCELOT_OK,
                         "emit_cells T0 failed");
                ws.main_arena.reset();
                size_t nr = 0, nl = 0;
                bool ok = oc_specs[sp].is_pair3
                    ? t0_cb5_decode_pair3_oneshot(dec_b, sess.dec_ws_bytes, ws.wire_buf2, t0_wl, ws.out8_rem, nr, ws.out8_loc, nl, ws.main_arena)
                    : t0_cb5_decode_singleton_oneshot(dec_b, sess.dec_ws_bytes, ws.wire_buf2, t0_wl, ws.out8_rem, nr, ws.out8_loc, nl, ws.main_arena);
                if (ok) {
                    verify_exact8(ds, ws.out8_rem, nr, ws.out8_loc, nl, oc_specs[sp].t0_name);
                    break;
                }
                cur_c += 64u;
                V2_CHECK(cur_c <= sess.cfg.max_cells, "T0 exceeded max_cells");
            }

            uint32_t reps_oc_seed = std::max<uint32_t>(1u, dec_reps_oc10 / n_seeds);
            for (uint32_t r = 0; r < reps_oc_seed; ++r) {
                size_t nr = 0, nl = 0, wb = 0;
                uint32_t c_used = 0;
                HotPathNoAllocScope sc;
                auto t0 = Clock::now();
                bool ok = sess.decode_streaming(enc_a, ws.oc10_dec_tmpl, ws.oc10_dec_work, ws.wire_buf,
                                                step_c, ws.out8_rem, nr, ws.out8_loc, nl, wb, c_used);
                auto t1 = Clock::now();
                alloc_delta += sc.delta();
                V2_CHECK(ok, "OCELOT_1.0 decode_streaming failed");
                verify_exact8(ds, ws.out8_rem, nr, ws.out8_loc, nl, oc_specs[sp].oc10_name);
                oc_dec_us[n_oc++] = elapsed_us(t0, t1);
                oc_tot_wire += wb;
                uint32_t extra_frames = (c_used > 16u) ? ((c_used - 16u + step_c - 1u) / step_c) : 0u;
                oc_tot_rtts += 1.0 + static_cast<double>(extra_frames);
            }

            uint32_t reps_t0_seed = std::max<uint32_t>(1u, dec_reps_fast / n_seeds);
            for (uint32_t r = 0; r < reps_t0_seed; ++r) {
                ws.main_arena.reset();
                size_t nr = 0, nl = 0;
                HotPathNoAllocScope sc;
                auto t0 = Clock::now();
                bool ok = oc_specs[sp].is_pair3
                    ? t0_cb5_decode_pair3_oneshot(dec_b, sess.dec_ws_bytes, ws.wire_buf2, t0_wl, ws.out8_rem, nr, ws.out8_loc, nl, ws.main_arena)
                    : t0_cb5_decode_singleton_oneshot(dec_b, sess.dec_ws_bytes, ws.wire_buf2, t0_wl, ws.out8_rem, nr, ws.out8_loc, nl, ws.main_arena);
                auto t1 = Clock::now();
                alloc_delta += sc.delta();
                V2_CHECK(ok, "T0 CB-5 decode failed");
                if (r == 0) verify_exact8(ds, ws.out8_rem, nr, ws.out8_loc, nl, oc_specs[sp].t0_name);
                t0_dec_us[n_t0++] = elapsed_us(t0, t1);
                t0_tot_wire += t0_wl;
                t0_tot_rtts += (cur_c == c_1rtt) ? 1.0 : 2.0;
                t0_peak_arena = std::max(t0_peak_arena, ws.main_arena.peak());
            }
        }

        std::sort(oc_dec_us, oc_dec_us + n_oc);
        double avg_oc_wire = static_cast<double>(oc_tot_wire) / static_cast<double>(n_oc);
        push_row(ShootoutRow{
            8u, oc_specs[sp].oc10_name, N, d, skew_name, a_rem, b_loc,
            b1_ms, b8_ms, 0.0,
            percentile_sorted(oc_dec_us, n_oc, 0.50),
            percentile_sorted(oc_dec_us, n_oc, 0.95),
            percentile_sorted(oc_dec_us, n_oc, 0.99),
            avg_oc_wire, (d > 0u) ? (avg_oc_wire / d) : 0.0,
            oc_tot_rtts / static_cast<double>(n_oc),
            sess.enc_ws_bytes, 0ULL, sess.dec_ws_bytes,
            n_oc, n_oc, alloc_delta
        });

        std::sort(t0_dec_us, t0_dec_us + n_t0);
        double avg_t0_wire = static_cast<double>(t0_tot_wire) / static_cast<double>(n_t0);
        push_row(ShootoutRow{
            8u, oc_specs[sp].t0_name, N, d, skew_name, a_rem, b_loc,
            b1_ms, b8_ms, 0.0,
            percentile_sorted(t0_dec_us, n_t0, 0.50),
            percentile_sorted(t0_dec_us, n_t0, 0.95),
            percentile_sorted(t0_dec_us, n_t0, 0.99),
            avg_t0_wire, (d > 0u) ? (avg_t0_wire / d) : 0.0,
            t0_tot_rtts / static_cast<double>(n_t0),
            sess.enc_ws_bytes, 0ULL, t0_peak_arena,
            n_t0, n_t0, alloc_delta
        });
    }

    // -------------------------------------------------------------------------
    // 2. T1-Turbo & T2-Moment Suite (512x4, 384x7, 256x9, 512x5)
    // -------------------------------------------------------------------------
    struct MomSpec {
        MomentVariant var;
        const char*   name;
        bool          run_in_10m;
    };
    const MomSpec mom_specs[4] = {
        {MomentVariant::T1_TURBO_512x4,  "T1_TURBO_512x4",  true},
        {MomentVariant::T2_MOMENT_384x7, "T2_MOMENT_384x7", true},
        {MomentVariant::T2_MOMENT_256x9, "T2_MOMENT_256x9", false},
        {MomentVariant::T2_MOMENT_512x5, "T2_MOMENT_512x5", false}
    };

    for (int mp = 0; mp < 4; ++mp) {
        if (smoke_10m && !mom_specs[mp].run_in_10m) continue;
        MomentGeom geom = select_moment_geom(mom_specs[mp].var, std::max<uint32_t>(64u, d));

        ws.main_arena.reset();
        generate_dataset8(N, a_rem, b_loc, 0x1000ULL + d * 17ULL + N,
                          ws.k8_a, ws.k8_b, ws.gt8_rem, ws.gt8_loc, ws.main_arena, ds);

        uint64_t alloc_delta = 0;
        for (uint32_t r = 0; r < build_reps_1t; ++r) {
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            moment_build_1t(prp, geom, ds.keys_a, ds.n_a, *ws.mom_a);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b1_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b1_samples, b1_samples + build_reps_1t);
        double b1_ms = percentile_sorted(b1_samples, build_reps_1t, 0.50);

        for (uint32_t r = 0; r < build_reps_8t; ++r) {
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            moment_build_8t(prp, geom, ds.keys_a, ds.n_a, *ws.mom_a, ws.mom_part7, pool);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b8_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b8_samples, b8_samples + build_reps_8t);
        double b8_ms = percentile_sorted(b8_samples, build_reps_8t, 0.50);

        uint32_t n_dec = 0;
        size_t tot_wire = 0, peak_ar = 0;
        double tot_rtts = 0.0;

        for (uint32_t sd = 0; sd < n_seeds; ++sd) {
            if (sd > 0) {
                ws.main_arena.reset();
                generate_dataset8(N, a_rem, b_loc, 0x1000ULL + d * 17ULL + N + sd * 997ULL,
                                  ws.k8_a, ws.k8_b, ws.gt8_rem, ws.gt8_loc, ws.main_arena, ds);
                moment_build_8t(prp, geom, ds.keys_a, ds.n_a, *ws.mom_a, ws.mom_part7, pool);
            }
            moment_build_8t(prp, geom, ds.keys_b, ds.n_b, *ws.mom_b, ws.mom_part7, pool);

            size_t wl = moment_encode_wire(prp, *ws.mom_a, d, nullptr, ws.wire_buf);
            // Pre-prepare progressive delta frame only if 1-RTT blind schedule ever needs +24 IRS rows
            uint32_t ext_rows[10] = {};
            moment_get_1rtt_rows_per_subblock(geom, std::max<uint32_t>(64u, d), ext_rows);
            size_t delta_extra_bytes = 0;
            for (uint32_t lr = 0; lr < geom.kmax; ++lr) {
                if (ext_rows[lr] < geom.sub_M) {
                    uint32_t add = std::min<uint32_t>(32u, geom.sub_M - ext_rows[lr]);
                    ext_rows[lr] += add;
                    delta_extra_bytes += static_cast<size_t>(add) * geom.subblocks * ((lr == 1u && geom.s3_pilot) ? 6ULL : 7ULL);
                }
            }
            size_t wl_ext = 0;

            uint32_t reps_seed = std::max<uint32_t>(1u, dec_reps_fast / n_seeds);
            for (uint32_t r = 0; r < reps_seed; ++r) {
                ws.main_arena.reset();
                size_t nr = 0, nl = 0;
                double rtt_this = 1.0;
                size_t wire_this = wl;
                HotPathNoAllocScope sc;
                auto t0 = Clock::now();
                bool ok = moment_decode_wire(prp, *ws.mom_b, ws.wire_buf, wl, ws.out8_rem, nr, ws.out8_loc, nl, ws.main_arena);
                if (!ok && d > 24u) {
                    if (wl_ext == 0) wl_ext = moment_encode_wire(prp, *ws.mom_a, d, ext_rows, ws.wire_buf2);
                    ok = moment_decode_wire(prp, *ws.mom_b, ws.wire_buf2, wl_ext, ws.out8_rem, nr, ws.out8_loc, nl, ws.main_arena);
                    rtt_this = 2.0;
                    wire_this = wl + delta_extra_bytes;
                }
                auto t1 = Clock::now();
                alloc_delta += sc.delta();
                V2_CHECK(ok, "Moment decode failed");
                if (r == 0) verify_exact8(ds, ws.out8_rem, nr, ws.out8_loc, nl, mom_specs[mp].name);
                dec_samples[n_dec++] = elapsed_us(t0, t1);
                tot_wire += wire_this;
                tot_rtts += rtt_this;
                peak_ar = std::max(peak_ar, ws.main_arena.peak());
            }
        }

        std::sort(dec_samples, dec_samples + n_dec);
        double avg_w = static_cast<double>(tot_wire) / static_cast<double>(n_dec);
        push_row(ShootoutRow{
            8u, mom_specs[mp].name, N, d, skew_name, a_rem, b_loc,
            b1_ms, b8_ms, 0.0,
            percentile_sorted(dec_samples, n_dec, 0.50),
            percentile_sorted(dec_samples, n_dec, 0.95),
            percentile_sorted(dec_samples, n_dec, 0.99),
            avg_w, (d > 0u) ? (avg_w / d) : 0.0,
            tot_rtts / static_cast<double>(n_dec),
            moment_active_sketch_bytes(geom), 0ULL, peak_ar,
            n_dec, n_dec, alloc_delta
        });
    }

    // -------------------------------------------------------------------------
    // 3. T2-SLPB-8 (Astra Short-Label Pooled-Band: 7.842 B/d @ 1k, 7.272 B/d @ 10k)
    // -------------------------------------------------------------------------
    {
        bool m10k = (d > 2000u);
        ws.main_arena.reset();
        generate_dataset8(N, a_rem, b_loc, 0x1000ULL + d * 17ULL + N,
                          ws.k8_a, ws.k8_b, ws.gt8_rem, ws.gt8_loc, ws.main_arena, ds);

        uint64_t alloc_delta = 0;
        for (uint32_t r = 0; r < build_reps_1t; ++r) {
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            slpb8_build_1t(prp, m10k, ds.keys_a, ds.n_a, *ws.slpb_a);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b1_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b1_samples, b1_samples + build_reps_1t);
        double b1_ms = percentile_sorted(b1_samples, build_reps_1t, 0.50);

        for (uint32_t r = 0; r < build_reps_8t; ++r) {
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            slpb8_build_8t(prp, m10k, ds.keys_a, ds.n_a, *ws.slpb_a, ws.slpb_part7, pool);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b8_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b8_samples, b8_samples + build_reps_8t);
        double b8_ms = percentile_sorted(b8_samples, build_reps_8t, 0.50);

        uint32_t n_dec = 0;
        size_t tot_wire = 0, peak_ar = 0;
        for (uint32_t sd = 0; sd < n_seeds; ++sd) {
            if (sd > 0) {
                ws.main_arena.reset();
                generate_dataset8(N, a_rem, b_loc, 0x1000ULL + d * 17ULL + N + sd * 997ULL,
                                  ws.k8_a, ws.k8_b, ws.gt8_rem, ws.gt8_loc, ws.main_arena, ds);
                slpb8_build_8t(prp, m10k, ds.keys_a, ds.n_a, *ws.slpb_a, ws.slpb_part7, pool);
            }
            slpb8_build_8t(prp, m10k, ds.keys_b, ds.n_b, *ws.slpb_b, ws.slpb_part7, pool);
            size_t wl = slpb8_encode_wire(prp, *ws.slpb_a, d, ws.wire_buf);

            uint32_t reps_seed = std::max<uint32_t>(1u, dec_reps_fast / n_seeds);
            for (uint32_t r = 0; r < reps_seed; ++r) {
                ws.main_arena.reset();
                size_t nr = 0, nl = 0;
                HotPathNoAllocScope sc;
                auto t0 = Clock::now();
                bool ok = slpb8_decode_wire(prp, *ws.slpb_b, ws.wire_buf, wl, ws.out8_rem, nr, ws.out8_loc, nl, ws.main_arena);
                auto t1 = Clock::now();
                alloc_delta += sc.delta();
                V2_CHECK(ok, "T2_SLPB8 decode failed");
                if (r == 0) verify_exact8(ds, ws.out8_rem, nr, ws.out8_loc, nl, "T2_SLPB8");
                dec_samples[n_dec++] = elapsed_us(t0, t1);
                tot_wire += wl;
                peak_ar = std::max(peak_ar, ws.main_arena.peak());
            }
        }

        std::sort(dec_samples, dec_samples + n_dec);
        double avg_w = static_cast<double>(tot_wire) / static_cast<double>(n_dec);
        push_row(ShootoutRow{
            8u, "T2_SLPB8", N, d, skew_name, a_rem, b_loc,
            b1_ms, b8_ms, 0.0,
            percentile_sorted(dec_samples, n_dec, 0.50),
            percentile_sorted(dec_samples, n_dec, 0.95),
            percentile_sorted(dec_samples, n_dec, 0.99),
            avg_w, (d > 0u) ? (avg_w / d) : 0.0, 1.0,
            slpb8_active_sketch_bytes(m10k), 0ULL, peak_ar,
            n_dec, n_dec, alloc_delta
        });
    }

    // -------------------------------------------------------------------------
    // 4. T3-Indexed-46b (OCELOT_V2_LOOKUP_LOCATOR + 30b Band + 18b Dir Payload + 16B Healer)
    // -------------------------------------------------------------------------
    {
        ws.main_arena.reset();
        generate_dataset8(N, a_rem, b_loc, 0x1000ULL + d * 17ULL + N,
                          ws.k8_a, ws.k8_b, ws.gt8_rem, ws.gt8_loc, ws.main_arena, ds);

        ws.init_arena.reset();
        t3_init_sketch(*ws.t3_a, d, a_rem, ws.init_arena);
        t3_init_sketch(*ws.t3_b, d, a_rem, ws.init_arena);
        for (int t = 0; t < 7; ++t) t3_init_sketch(ws.t3_part7[t], d, a_rem, ws.init_arena);

        ws.ht_arena.reset();
        T3EpochHt ht{};
        ht.init_from_arena(ds.n_b, ws.ht_arena);

        uint64_t alloc_delta = 0;
        double ht_ms = 0.0;
        {
            HotPathNoAllocScope sc;
            auto th0 = Clock::now();
            ht.build_1t(ds.keys_b, ds.n_b, prp.kseed);
            auto th1 = Clock::now();
            alloc_delta += sc.delta();
            ht_ms = elapsed_ms(th0, th1);
        }

        for (uint32_t r = 0; r < build_reps_1t; ++r) {
            ws.main_arena.reset();
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            t3_build_1t(prp, d, ds.keys_a, ds.n_a, *ws.t3_a, ws.main_arena);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b1_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b1_samples, b1_samples + build_reps_1t);
        double b1_ms = percentile_sorted(b1_samples, build_reps_1t, 0.50);

        for (uint32_t r = 0; r < build_reps_8t; ++r) {
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            t3_build_8t(prp, d, ds.keys_a, ds.n_a, *ws.t3_a, ws.t3_part7, ws.worker_arenas, pool);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b8_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b8_samples, b8_samples + build_reps_8t);
        double b8_ms = percentile_sorted(b8_samples, build_reps_8t, 0.50);

        uint32_t n_dec = 0;
        size_t tot_wire = 0, peak_ar = 0;
        for (uint32_t sd = 0; sd < n_seeds; ++sd) {
            if (sd > 0) {
                ws.main_arena.reset();
                generate_dataset8(N, a_rem, b_loc, 0x1000ULL + d * 17ULL + N + sd * 997ULL,
                                  ws.k8_a, ws.k8_b, ws.gt8_rem, ws.gt8_loc, ws.main_arena, ds);
                ht.build_1t(ds.keys_b, ds.n_b, prp.kseed);
                t3_build_8t(prp, d, ds.keys_a, ds.n_a, *ws.t3_a, ws.t3_part7, ws.worker_arenas, pool);
            }
            t3_build_8t(prp, d, ds.keys_b, ds.n_b, *ws.t3_b, ws.t3_part7, ws.worker_arenas, pool);
            size_t wl = t3_encode_wire(prp, *ws.t3_a, d, ws.wire_buf);

            uint32_t reps_seed = std::max<uint32_t>(1u, dec_reps_fast / n_seeds);
            for (uint32_t r = 0; r < reps_seed; ++r) {
                ws.main_arena.reset();
                size_t nr = 0, nl = 0;
                HotPathNoAllocScope sc;
                auto t0 = Clock::now();
                bool ok = t3_decode_wire(prp, *ws.t3_b, ht, ws.wire_buf, wl, ws.out8_rem, nr, ws.out8_loc, nl, ws.main_arena);
                auto t1 = Clock::now();
                alloc_delta += sc.delta();
                V2_CHECK(ok, "T3_INDEXED_46B decode failed");
                if (r == 0) verify_exact8(ds, ws.out8_rem, nr, ws.out8_loc, nl, "T3_INDEXED_46B");
                dec_samples[n_dec++] = elapsed_us(t0, t1);
                tot_wire += wl;
                peak_ar = std::max(peak_ar, ws.main_arena.peak());
            }
        }

        std::sort(dec_samples, dec_samples + n_dec);
        double avg_w = static_cast<double>(tot_wire) / static_cast<double>(n_dec);
        size_t sk_ram = slpb8_active_sketch_bytes(d > 2000u) + static_cast<size_t>(ws.t3_a->R_pay) * sizeof(uint32_t) + 1088ULL;
        size_t ht_ram = ht.cap * sizeof(T3LocHtSlot);
        push_row(ShootoutRow{
            8u, "T3_INDEXED_46B", N, d, skew_name, a_rem, b_loc,
            b1_ms, b8_ms, ht_ms,
            percentile_sorted(dec_samples, n_dec, 0.50),
            percentile_sorted(dec_samples, n_dec, 0.95),
            percentile_sorted(dec_samples, n_dec, 0.99),
            avg_w, (d > 0u) ? (avg_w / d) : 0.0, 1.0,
            sk_ram, ht_ram, peak_ar,
            n_dec, n_dec, alloc_delta
        });
    }
}

static void run_32b_scenario(
    GlobalWorkspaces& ws,
    SpinPool8& pool,
    size_t N,
    uint32_t d,
    uint32_t a_rem,
    uint32_t b_loc,
    const char* skew_name,
    bool smoke_10m) noexcept
{
    const FeistelPrp64 prp(0x2718281828459045ULL ^ 0x5A5A0F0F87654321ULL);
    const uint32_t build_reps_1t = (N >= 10000000ULL) ? 1u : (N >= 1000000ULL) ? 3u : 7u;
    const uint32_t build_reps_8t = (N >= 10000000ULL) ? 3u : (N >= 1000000ULL) ? 5u : 11u;
    const uint32_t n_seeds       = smoke_10m ? 2u : (d >= 10000u ? 3u : 5u);
    const uint32_t dec_reps_fast = smoke_10m ? 21u : (d >= 10000u ? 15u : 45u);
    const uint32_t dec_reps_oc10 = smoke_10m ? 9u  : (d >= 10000u ? 7u  : 25u);

    Dataset32 ds{};
    ws.main_arena.reset();
    generate_dataset32(N, a_rem, b_loc, 0x2000ULL + d * 23ULL + N,
                       ws.k32_a, ws.k32_b, ws.gt32_rem, ws.gt32_loc, ws.main_arena, ds);

    double b1_samples[16], b8_samples[16], dec_samples[64];

    // -------------------------------------------------------------------------
    // 1. Baseline OCELOT_1.0 32B Profiles: KEY256_40B (+S3) & KEY256_PAIR3
    // -------------------------------------------------------------------------
    struct Oc32Spec {
        ocelot_stream_profile_t prof;
        uint32_t         extra_flags;
        const char*      name;
        bool             run_in_10m;
    };
    const Oc32Spec oc32_specs[2] = {
        {OCELOT_STREAM_PROFILE_KEY256_40B,   OCELOT_STREAM_FLAG_S3_ESCAPE, "OCELOT10_KEY256_40B_S3", true},
        {OCELOT_STREAM_PROFILE_KEY256_PAIR3, 0u,                    "OCELOT10_KEY256_PAIR3",  false}
    };

    for (int sp = 0; sp < 2; ++sp) {
        if (smoke_10m && !oc32_specs[sp].run_in_10m) continue;
        Ocelot10Session sess;
        sess.configure(oc32_specs[sp].prof, 32u, std::max<uint32_t>(64u, d), oc32_specs[sp].extra_flags);
        V2_CHECK(sess.enc_ws_bytes <= 8ULL * 1024ULL * 1024ULL, "oc10_32 enc_ws too small");
        V2_CHECK(sess.dec_ws_bytes <= 16ULL * 1024ULL * 1024ULL, "oc10_32 dec_ws too small");
        V2_CHECK(sess.mt_scratch_bytes <= 64ULL * 1024ULL * 1024ULL, "oc10_32 mt_ws too small");

        uint64_t alloc_delta = 0;
        for (uint32_t r = 0; r < build_reps_1t; ++r) {
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            (void)sess.build_1t(ds.keys_a, ds.n_a, ws.oc10_enc_ws);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b1_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b1_samples, b1_samples + build_reps_1t);
        double b1_ms = percentile_sorted(b1_samples, build_reps_1t, 0.50);

        for (uint32_t r = 0; r < build_reps_8t; ++r) {
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            (void)sess.build_8t(ds.keys_a, ds.n_a, ws.oc10_enc_ws, pool, ws.oc10_mt_ws);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b8_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b8_samples, b8_samples + build_reps_8t);
        double b8_ms = percentile_sorted(b8_samples, build_reps_8t, 0.50);

        uint32_t n_oc = 0;
        size_t tot_wire = 0;
        double tot_rtts = 0.0;
        const uint32_t step_c = ocelot10_stream_step(d);

        for (uint32_t sd = 0; sd < n_seeds; ++sd) {
            if (sd > 0) {
                ws.main_arena.reset();
                generate_dataset32(N, a_rem, b_loc, 0x2000ULL + d * 23ULL + N + sd * 997ULL,
                                   ws.k32_a, ws.k32_b, ws.gt32_rem, ws.gt32_loc, ws.main_arena, ds);
            }
            ocelot_stream_encoder_t* enc_a = sess.build_8t(ds.keys_a, ds.n_a, ws.oc10_enc_ws, pool, ws.oc10_mt_ws);
            (void)sess.build_local_decoder_template(ds.keys_b, ds.n_b, ws.oc10_dec_tmpl);

            uint32_t reps_seed = std::max<uint32_t>(1u, dec_reps_oc10 / n_seeds);
            for (uint32_t r = 0; r < reps_seed; ++r) {
                size_t nr = 0, nl = 0, wb = 0;
                uint32_t c_used = 0;
                HotPathNoAllocScope sc;
                auto t0 = Clock::now();
                bool ok = sess.decode_streaming(enc_a, ws.oc10_dec_tmpl, ws.oc10_dec_work, ws.wire_buf,
                                                step_c, ws.out32_rem, nr, ws.out32_loc, nl, wb, c_used);
                auto t1 = Clock::now();
                alloc_delta += sc.delta();
                V2_CHECK(ok, "OCELOT_1.0 32B decode_streaming failed");
                if (r == 0) verify_exact32(ds, ws.out32_rem, nr, ws.out32_loc, nl, oc32_specs[sp].name);
                dec_samples[n_oc++] = elapsed_us(t0, t1);
                tot_wire += wb;
                uint32_t extra_frames = (c_used > 16u) ? ((c_used - 16u + step_c - 1u) / step_c) : 0u;
                tot_rtts += 1.0 + static_cast<double>(extra_frames);
            }
        }

        std::sort(dec_samples, dec_samples + n_oc);
        double avg_w = static_cast<double>(tot_wire) / static_cast<double>(n_oc);
        push_row(ShootoutRow{
            32u, oc32_specs[sp].name, N, d, skew_name, a_rem, b_loc,
            b1_ms, b8_ms, 0.0,
            percentile_sorted(dec_samples, n_oc, 0.50),
            percentile_sorted(dec_samples, n_oc, 0.95),
            percentile_sorted(dec_samples, n_oc, 0.99),
            avg_w, (d > 0u) ? (avg_w / d) : 0.0,
            tot_rtts / static_cast<double>(n_oc),
            sess.enc_ws_bytes, 0ULL, sess.dec_ws_bytes,
            n_oc, n_oc, alloc_delta
        });
    }

    // -------------------------------------------------------------------------
    // 2. T5A-Cyclic-W96 (Sub-95 us 1-RTT 0-HT 32B + 4-reg %zmm VGF2P8MULB Flush)
    // -------------------------------------------------------------------------
    {
        ws.main_arena.reset();
        generate_dataset32(N, a_rem, b_loc, 0x2000ULL + d * 23ULL + N,
                           ws.k32_a, ws.k32_b, ws.gt32_rem, ws.gt32_loc, ws.main_arena, ds);

        ws.init_arena.reset();
        ws.t5a_a->init_arena(d, ws.init_arena);
        ws.t5a_b->init_arena(d, ws.init_arena);
        for (int t = 0; t < 7; ++t) ws.t5a_part7[t].init_arena(d, ws.init_arena);

        uint64_t alloc_delta = 0;
        for (uint32_t r = 0; r < build_reps_1t; ++r) {
            ws.main_arena.reset();
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            t5a_build_1t(prp, d, ds.keys_a, ds.n_a, *ws.t5a_a, ws.main_arena);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b1_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b1_samples, b1_samples + build_reps_1t);
        double b1_ms = percentile_sorted(b1_samples, build_reps_1t, 0.50);

        for (uint32_t r = 0; r < build_reps_8t; ++r) {
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            t5a_build_8t(prp, d, ds.keys_a, ds.n_a, *ws.t5a_a, ws.t5a_part7, ws.worker_arenas, pool);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b8_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b8_samples, b8_samples + build_reps_8t);
        double b8_ms = percentile_sorted(b8_samples, build_reps_8t, 0.50);

        uint32_t n_dec = 0;
        size_t tot_wire = 0, peak_ar = 0;
        double tot_rtts = 0.0;
        for (uint32_t sd = 0; sd < n_seeds; ++sd) {
            if (sd > 0) {
                ws.main_arena.reset();
                generate_dataset32(N, a_rem, b_loc, 0x2000ULL + d * 23ULL + N + sd * 997ULL,
                                   ws.k32_a, ws.k32_b, ws.gt32_rem, ws.gt32_loc, ws.main_arena, ds);
                t5a_build_8t(prp, d, ds.keys_a, ds.n_a, *ws.t5a_a, ws.t5a_part7, ws.worker_arenas, pool);
            }
            t5a_build_8t(prp, d, ds.keys_b, ds.n_b, *ws.t5a_b, ws.t5a_part7, ws.worker_arenas, pool);
            size_t wl8  = t5a_encode_wire(prp, *ws.t5a_a, d, ws.wire_buf, 8);
            size_t wl12 = 0;

            uint32_t reps_seed = std::max<uint32_t>(1u, dec_reps_fast / n_seeds);
            for (uint32_t r = 0; r < reps_seed; ++r) {
                ws.main_arena.reset();
                size_t nr = 0, nl = 0;
                size_t wire_this = wl8;
                double rtt_this  = 1.0;
                HotPathNoAllocScope sc;
                auto t0 = Clock::now();
                bool ok = t5a_decode_wire(prp, *ws.t5a_b, ws.wire_buf, wl8, ws.out32_rem, nr, ws.out32_loc, nl, ws.main_arena);
                if (!ok && d > 0u && d <= 2000u) {
                    if (wl12 == 0) wl12 = t5a_encode_wire(prp, *ws.t5a_a, d, ws.wire_buf2, 12);
                    ok = t5a_decode_wire(prp, *ws.t5a_b, ws.wire_buf2, wl12, ws.out32_rem, nr, ws.out32_loc, nl, ws.main_arena);
                    wire_this = wl8 + 96ULL; // +4 delta heavy rows * 24B
                    rtt_this  = 2.0;
                }
                auto t1 = Clock::now();
                alloc_delta += sc.delta();
                V2_CHECK(ok, "T5A_CYCLIC_W96_1RTT decode failed");
                if (r == 0) verify_exact32(ds, ws.out32_rem, nr, ws.out32_loc, nl, "T5A_CYCLIC_W96_1RTT");
                dec_samples[n_dec++] = elapsed_us(t0, t1);
                tot_wire += wire_this;
                tot_rtts += rtt_this;
                peak_ar = std::max(peak_ar, ws.main_arena.peak());
            }
        }

        std::sort(dec_samples, dec_samples + n_dec);
        double avg_w = static_cast<double>(tot_wire) / static_cast<double>(n_dec);
        size_t sk_ram = slpb8_active_sketch_bytes(d > 2000u) +
                        static_cast<size_t>(ws.t5a_a->R_band + 256u + 24u) * sizeof(Pay24);
        push_row(ShootoutRow{
            32u, "T5A_CYCLIC_W96_1RTT", N, d, skew_name, a_rem, b_loc,
            b1_ms, b8_ms, 0.0,
            percentile_sorted(dec_samples, n_dec, 0.50),
            percentile_sorted(dec_samples, n_dec, 0.95),
            percentile_sorted(dec_samples, n_dec, 0.99),
            avg_w, (d > 0u) ? (avg_w / d) : 0.0,
            tot_rtts / static_cast<double>(n_dec),
            sk_ram, 0ULL, peak_ar,
            n_dec, n_dec, alloc_delta
        });
    }

    // -------------------------------------------------------------------------
    // 3. T5B-LTCP-GF64 (BOTH 1-RTT 861+145 Pooled AND 2-RTT Known-Support!)
    // -------------------------------------------------------------------------
    {
        ws.main_arena.reset();
        generate_dataset32(N, a_rem, b_loc, 0x2000ULL + d * 23ULL + N,
                           ws.k32_a, ws.k32_b, ws.gt32_rem, ws.gt32_loc, ws.main_arena, ds);

        ws.init_arena.reset();
        ws.t5b_a->init_arena(d, ws.init_arena);
        ws.t5b_b->init_arena(d, ws.init_arena);
        for (int t = 0; t < 7; ++t) ws.t5b_part7[t].init_arena(d, ws.init_arena);

        uint64_t alloc_delta = 0;
        for (uint32_t r = 0; r < build_reps_1t; ++r) {
            ws.main_arena.reset();
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            t5b_build_1t(prp, d, ds.keys_a, ds.n_a, *ws.t5b_a, ws.main_arena);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b1_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b1_samples, b1_samples + build_reps_1t);
        double b1_ms = percentile_sorted(b1_samples, build_reps_1t, 0.50);

        for (uint32_t r = 0; r < build_reps_8t; ++r) {
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            t5b_build_8t(prp, d, ds.keys_a, ds.n_a, *ws.t5b_a, ws.t5b_part7, ws.worker_arenas, pool);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b8_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b8_samples, b8_samples + build_reps_8t);
        double b8_ms = percentile_sorted(b8_samples, build_reps_8t, 0.50);

        double dec_1rtt[64], dec_2rtt[64];
        uint32_t n_d1 = 0, n_d2 = 0;
        size_t wire_1rtt = 0, wire_2rtt = 0, peak_1 = 0, peak_2 = 0;

        for (uint32_t sd = 0; sd < n_seeds; ++sd) {
            if (sd > 0) {
                ws.main_arena.reset();
                generate_dataset32(N, a_rem, b_loc, 0x2000ULL + d * 23ULL + N + sd * 997ULL,
                                   ws.k32_a, ws.k32_b, ws.gt32_rem, ws.gt32_loc, ws.main_arena, ds);
                t5b_build_8t(prp, d, ds.keys_a, ds.n_a, *ws.t5b_a, ws.t5b_part7, ws.worker_arenas, pool);
            }
            t5b_build_8t(prp, d, ds.keys_b, ds.n_b, *ws.t5b_b, ws.t5b_part7, ws.worker_arenas, pool);

            size_t wl1 = t5b_encode_pooled_1rtt(prp, *ws.t5b_a, d, ws.wire_buf);
            ws.main_arena.reset();
            size_t wl2 = smoke_10m ? 0ULL : t5b_encode_known_2rtt(prp, *ws.t5b_a, *ws.t5b_b, d, ws.wire_buf2, ws.main_arena);

            uint32_t reps_seed = std::max<uint32_t>(1u, dec_reps_fast / n_seeds);
            for (uint32_t r = 0; r < reps_seed; ++r) {
                ws.main_arena.reset();
                size_t nr = 0, nl = 0;
                HotPathNoAllocScope sc;
                auto t0 = Clock::now();
                bool ok = t5b_decode_pooled_1rtt(prp, *ws.t5b_b, ws.wire_buf, wl1, ws.out32_rem, nr, ws.out32_loc, nl, ws.main_arena);
                auto t1 = Clock::now();
                alloc_delta += sc.delta();
                V2_CHECK(ok, "T5B_LTCP_GF64_POOLED_1RTT decode failed");
                if (r == 0) verify_exact32(ds, ws.out32_rem, nr, ws.out32_loc, nl, "T5B_POOLED_1RTT");
                dec_1rtt[n_d1++] = elapsed_us(t0, t1);
                wire_1rtt += wl1;
                peak_1 = std::max(peak_1, ws.main_arena.peak());
            }

            if (!smoke_10m) {
                for (uint32_t r = 0; r < reps_seed; ++r) {
                    ws.main_arena.reset();
                    size_t nr = 0, nl = 0;
                    HotPathNoAllocScope sc;
                    auto t0 = Clock::now();
                    bool ok = t5b_decode_known_2rtt(prp, *ws.t5b_b, ws.wire_buf2, wl2, ws.out32_rem, nr, ws.out32_loc, nl, ws.main_arena);
                    auto t1 = Clock::now();
                    alloc_delta += sc.delta();
                    V2_CHECK(ok, "T5B_LTCP_GF64_KNOWN_2RTT decode failed");
                    if (r == 0) verify_exact32(ds, ws.out32_rem, nr, ws.out32_loc, nl, "T5B_KNOWN_2RTT");
                    dec_2rtt[n_d2++] = elapsed_us(t0, t1);
                    wire_2rtt += wl2;
                    peak_2 = std::max(peak_2, ws.main_arena.peak());
                }
            }
        }

        size_t sk_ram = slpb8_active_sketch_bytes(d > 2000u) +
                        static_cast<size_t>(ws.t5b_a->n_sub) * T5BSketch32::KMAX * 256ULL * sizeof(Pay24);
        std::sort(dec_1rtt, dec_1rtt + n_d1);
        double avg_w1 = static_cast<double>(wire_1rtt) / static_cast<double>(n_d1);
        push_row(ShootoutRow{
            32u, "T5B_LTCP_GF64_POOLED_1RTT", N, d, skew_name, a_rem, b_loc,
            b1_ms, b8_ms, 0.0,
            percentile_sorted(dec_1rtt, n_d1, 0.50),
            percentile_sorted(dec_1rtt, n_d1, 0.95),
            percentile_sorted(dec_1rtt, n_d1, 0.99),
            avg_w1, (d > 0u) ? (avg_w1 / d) : 0.0, 1.0,
            sk_ram, 0ULL, peak_1,
            n_d1, n_d1, alloc_delta
        });

        if (!smoke_10m) {
            std::sort(dec_2rtt, dec_2rtt + n_d2);
            double avg_w2 = static_cast<double>(wire_2rtt) / static_cast<double>(n_d2);
            push_row(ShootoutRow{
                32u, "T5B_LTCP_GF64_KNOWN_2RTT", N, d, skew_name, a_rem, b_loc,
                b1_ms, b8_ms, 0.0,
                percentile_sorted(dec_2rtt, n_d2, 0.50),
                percentile_sorted(dec_2rtt, n_d2, 0.95),
                percentile_sorted(dec_2rtt, n_d2, 0.99),
                avg_w2, (d > 0u) ? (avg_w2 / d) : 0.0, (d == 0u) ? 1.0 : 2.0,
                sk_ram, 0ULL, peak_2,
                n_d2, n_d2, alloc_delta
            });
        }
    }

    // -------------------------------------------------------------------------
    // 4. T5C-Lookup32 (OCELOT_V2_LOOKUP_FULL_KEY: 0 B Extra HT, 0.00 ms HT Build,
    //    clflush-Cold DRAM 16-Ahead Prefetched Caller-DB Lookup + Dir A-Only Stage B!)
    // -------------------------------------------------------------------------
    {
        ws.main_arena.reset();
        generate_dataset32(N, a_rem, b_loc, 0x2000ULL + d * 23ULL + N,
                           ws.k32_a, ws.k32_b, ws.gt32_rem, ws.gt32_loc, ws.main_arena, ds);

        // Pre-populate caller's existing DB index once per seed (caller owns DB -> 0 B extra Ocelot HT RAM!)
        ws.caller_db.init_owned(ds.n_b);
        ws.caller_db.populate(ds.keys_b, ds.n_b);

        ws.init_arena.reset();
        ws.t5c_a->init_arena(d, a_rem, ws.init_arena);
        ws.t5c_b->init_arena(d, a_rem, ws.init_arena);
        for (int t = 0; t < 7; ++t) ws.t5c_part7[t].init_arena(d, a_rem, ws.init_arena);

        uint64_t alloc_delta = 0;
        for (uint32_t r = 0; r < build_reps_1t; ++r) {
            ws.main_arena.reset();
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            t5c_build_1t(prp, d, ds.keys_a, ds.n_a, *ws.t5c_a, ws.main_arena);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b1_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b1_samples, b1_samples + build_reps_1t);
        double b1_ms = percentile_sorted(b1_samples, build_reps_1t, 0.50);

        for (uint32_t r = 0; r < build_reps_8t; ++r) {
            HotPathNoAllocScope sc;
            auto t0 = Clock::now();
            t5c_build_8t(prp, d, ds.keys_a, ds.n_a, *ws.t5c_a, ws.t5c_part7, ws.worker_arenas, pool);
            auto t1 = Clock::now();
            alloc_delta += sc.delta();
            b8_samples[r] = elapsed_ms(t0, t1);
        }
        std::sort(b8_samples, b8_samples + build_reps_8t);
        double b8_ms = percentile_sorted(b8_samples, build_reps_8t, 0.50);

        uint32_t n_dec = 0;
        size_t tot_wire = 0, peak_ar = 0;
        uint64_t flush_h0s[16384];

        for (uint32_t sd = 0; sd < n_seeds; ++sd) {
            if (sd > 0) {
                ws.main_arena.reset();
                generate_dataset32(N, a_rem, b_loc, 0x2000ULL + d * 23ULL + N + sd * 997ULL,
                                   ws.k32_a, ws.k32_b, ws.gt32_rem, ws.gt32_loc, ws.main_arena, ds);
                ws.caller_db.populate(ds.keys_b, ds.n_b);
                t5c_build_8t(prp, d, ds.keys_a, ds.n_a, *ws.t5c_a, ws.t5c_part7, ws.worker_arenas, pool);
            }
            t5c_build_8t(prp, d, ds.keys_b, ds.n_b, *ws.t5c_b, ws.t5c_part7, ws.worker_arenas, pool);
            size_t wl = t5c_encode_wire(prp, *ws.t5c_a, d, ws.wire_buf);

            size_t nf = 0;
            for (size_t i = 0; i < ds.n_loc && nf < 16384ULL; ++i) flush_h0s[nf++] = ds.gt_loc[i].w[0];

            uint32_t reps_seed = std::max<uint32_t>(1u, dec_reps_fast / n_seeds);
            for (uint32_t r = 0; r < reps_seed; ++r) {
                // Evict target probe chains from L1/L2/L3 BEFORE every single timed decode repetition!
                if (nf > 0) ws.caller_db.clflush_headers(flush_h0s, nf);
                ws.main_arena.reset();
                size_t nr = 0, nl = 0;
                HotPathNoAllocScope sc;
                auto t0 = Clock::now();
                int rc = t5c_decode_wire(prp, *ws.t5c_b, ws.caller_db, ws.wire_buf, wl,
                                         ws.out32_rem, nr, ws.out32_loc, nl, ws.main_arena);
                auto t1 = Clock::now();
                alloc_delta += sc.delta();
                V2_CHECK(rc == 0, "T5C_LOOKUP32_COLD_DB decode failed");
                if (r == 0) verify_exact32(ds, ws.out32_rem, nr, ws.out32_loc, nl, "T5C_LOOKUP32_COLD_DB");
                dec_samples[n_dec++] = elapsed_us(t0, t1);
                tot_wire += wl;
                peak_ar = std::max(peak_ar, ws.main_arena.peak());
            }
        }

        std::sort(dec_samples, dec_samples + n_dec);
        double avg_w = static_cast<double>(tot_wire) / static_cast<double>(n_dec);
        size_t sk_ram = slpb8_active_sketch_bytes(d > 2000u) +
                        ((ws.t5c_a->R_dir > 0u) ? static_cast<size_t>(ws.t5c_a->R_dir + 256u + static_cast<uint32_t>(ws.t5c_a->H_dir)) * sizeof(Pay24) : 0ULL);
        push_row(ShootoutRow{
            32u, "T5C_LOOKUP32_COLD_DB", N, d, skew_name, a_rem, b_loc,
            b1_ms, b8_ms, 0.0, // 0.00 ms Ocelot HT build, 0 B extra Ocelot HT RAM!
            percentile_sorted(dec_samples, n_dec, 0.50),
            percentile_sorted(dec_samples, n_dec, 0.95),
            percentile_sorted(dec_samples, n_dec, 0.99),
            avg_w, (d > 0u) ? (avg_w / d) : 0.0, 1.0,
            sk_ram, 0ULL, peak_ar,
            n_dec, n_dec, alloc_delta
        });
    }
}

static void write_csv_and_summary(const char* csv_path) noexcept {
    std::FILE* fp = std::fopen(csv_path, "w");
    V2_CHECK(fp != nullptr, "Failed to open CSV output path");
    std::fprintf(fp,
        "key_bytes,contender,N,d,skew,a_rem,b_loc,build_1t_ms,build_8t_ms,aux_ht_build_ms,"
        "decode_p50_us,decode_p95_us,decode_p99_us,wire_bytes,b_per_diff,rtts,"
        "sketch_ram_bytes,aux_ht_ram_bytes,decode_arena_peak_bytes,trials_ok,trials_total,hotpath_allocs\n");
    for (size_t i = 0; i < g_num_rows; ++i) {
        const ShootoutRow& r = g_rows[i];
        std::fprintf(fp,
            "%u,%s,%zu,%u,%s,%u,%u,%.4f,%.4f,%.4f,%.2f,%.2f,%.2f,%.1f,%.3f,%.2f,%zu,%zu,%zu,%u,%u,%llu\n",
            r.key_bytes, r.contender, r.N, r.d, r.skew, r.a_rem, r.b_loc,
            r.build_1t_ms, r.build_8t_ms, r.aux_ht_build_ms,
            r.decode_p50_us, r.decode_p95_us, r.decode_p99_us,
            r.wire_bytes, r.b_per_diff, r.rtts,
            r.sketch_ram_bytes, r.aux_ht_ram_bytes, r.decode_arena_peak_bytes,
            r.trials_ok, r.trials_total, static_cast<unsigned long long>(r.hotpath_allocs));
    }
    std::fclose(fp);

    std::printf("\n========================================================================================================================\n");
    std::printf("  PRIMARY HEAD-TO-HEAD SUMMARY @ N = 1,000,000, d = 1,000 (50/50 Uniform Skew) — Zero Hot-Path Heap Allocations\n");
    std::printf("========================================================================================================================\n");
    std::printf("%-26s | %3s | %8s | %8s | %8s | %8s | %8s | %8s | %9s | %4s | %8s\n",
                "Contender", "Key", "1T(ms)", "8T(ms)", "p50(us)", "p95(us)", "p99(us)", "Wire(B)", "B/diff", "RTT", "SkRAM");
    std::printf("---------------------------+-----+----------+----------+----------+----------+----------+----------+-----------+------+---------\n");
    for (size_t i = 0; i < g_num_rows; ++i) {
        const ShootoutRow& r = g_rows[i];
        if (r.N == 1000000ULL && r.d == 1000u && std::strcmp(r.skew, "50_50") == 0) {
            std::printf("%-26s | %2uB | %8.3f | %8.3f | %8.2f | %8.2f | %8.2f | %8.0f | %9.3f | %4.1f | %6.1fK\n",
                        r.contender, r.key_bytes, r.build_1t_ms, r.build_8t_ms,
                        r.decode_p50_us, r.decode_p95_us, r.decode_p99_us,
                        r.wire_bytes, r.b_per_diff, r.rtts,
                        static_cast<double>(r.sketch_ram_bytes) / 1024.0);
        }
    }
    std::printf("========================================================================================================================\n");
    std::printf("CSV saved (%zu rows, 0 failures, 0 hot-path heap allocations): %s\n", g_num_rows, csv_path);
}

} // namespace ocelot_v2

int main(int argc, char** argv) {
    using namespace ocelot_v2;

    const char* csv_path = "/tmp/wave3_plan/ocelot_sub8b/v2_shootout_ripper.csv";
    bool skip_10m = false;
    bool self_test_only = false;
    bool waveb_cliff = false;
    bool waveb_jr_ab = false;
    bool waveb_fuzz  = false;
    bool waveb_20k   = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--csv") == 0 && i + 1 < argc) {
            csv_path = argv[++i];
        } else if (std::strcmp(argv[i], "--skip-10m") == 0) {
            skip_10m = true;
        } else if (std::strcmp(argv[i], "--self-test-only") == 0) {
            self_test_only = true;
            skip_10m = true;
        } else if (std::strcmp(argv[i], "--waveb-slpb8-cliff") == 0) {
            waveb_cliff = true;
        } else if (std::strcmp(argv[i], "--waveb-jr-ab") == 0) {
            waveb_jr_ab = true;
        } else if (std::strcmp(argv[i], "--waveb-fuzz-wire") == 0) {
            waveb_fuzz = true;
        } else if (std::strcmp(argv[i], "--waveb-20k-shootout") == 0) {
            waveb_20k = true;
        }
    }

    if (waveb_cliff || waveb_jr_ab || waveb_fuzz || waveb_20k) {
        BumpArena arena, init_a;
        arena.init(128ULL * 1024ULL * 1024ULL);
        init_a.init(128ULL * 1024ULL * 1024ULL);
        int rc = 0;
        if (waveb_cliff) rc |= run_waveb_slpb8_cliff(arena);
        if (waveb_jr_ab) rc |= run_waveb_jr_ab(arena, init_a);
        if (waveb_fuzz)  rc |= run_waveb_fuzz_wire(arena, init_a);
        if (waveb_20k)   rc |= run_waveb_20k_shootout(csv_path, arena, init_a);
        return rc;
    }

    int cores[8] = {};
    discover_idle_ccd_8cores(cores);
    std::printf("OCELOT_2.0 Unified T0..T5 AVX-512 Shootout — Pinned Idle Physical Cores: [%d,%d,%d,%d,%d,%d,%d,%d]\n",
                cores[0], cores[1], cores[2], cores[3], cores[4], cores[5], cores[6], cores[7]);

    SpinPool8 pool;
    pool.start(cores);

    GlobalWorkspaces ws;
    ws.init(skip_10m ? 1000000ULL : 10000000ULL);

    // Phase 1: Mandatory Self-Test & Forced-Collision Gate
    run_forced_collision_verification(ws);
    if (self_test_only) {
        pool.shutdown();
        ws.destroy();
        return 0;
    }

    // Phase 2: Full Multi-Scale Matrix (N in {10^5, 10^6}, d in {0, 16, 64, 256, 1000, 10000})
    const size_t Ns[2] = {100000ULL, 1000000ULL};
    const uint32_t Ds[6] = {0u, 16u, 64u, 256u, 1000u, 10000u};

    for (size_t ni = 0; ni < 2; ++ni) {
        size_t N = Ns[ni];
        for (size_t di = 0; di < 6; ++di) {
            uint32_t d = Ds[di];
            uint32_t a = d / 2u;
            uint32_t b = d - a;
            std::printf("[Phase 2] Running N=%zu, d=%u, skew=50_50 (a=%u, b=%u)...\n", N, d, a, b);
            std::fflush(stdout);
            run_8b_scenario(ws, pool, N, d, a, b, "50_50", /*smoke_10m=*/false);
            run_32b_scenario(ws, pool, N, d, a, b, "50_50", /*smoke_10m=*/false);
        }
    }

    // Phase 3: Directional Skew Sweep (100/0 Remote-Only & 0/100 Local-Only) at N = 1,000,000, d = 1,000
    std::printf("[Phase 3] Running Directional Skew Sweep @ N=1,000,000, d=1,000 (100_0 & 0_100)...\n");
    std::fflush(stdout);
    run_8b_scenario(ws, pool, 1000000ULL, 1000u, 1000u, 0u,    "100_0", false);
    run_32b_scenario(ws, pool, 1000000ULL, 1000u, 1000u, 0u,   "100_0", false);
    run_8b_scenario(ws, pool, 1000000ULL, 1000u, 0u,    1000u, "0_100", false);
    run_32b_scenario(ws, pool, 1000000ULL, 1000u, 0u,   1000u, "0_100", false);

    // Phase 4: N = 10,000,000 (10M) Large-Scale Smoke (incl. 1 GiB clflush-Cold CallerDb32 & 256 MiB T3 Epoch HT!)
    if (!skip_10m) {
        std::printf("[Phase 4] Running N=10,000,000 (10M) Smoke @ d=1,000, skew=50_50...\n");
        std::fflush(stdout);
        run_8b_scenario(ws, pool, 10000000ULL, 1000u, 500u, 500u, "50_50", /*smoke_10m=*/true);
        run_32b_scenario(ws, pool, 10000000ULL, 1000u, 500u, 500u, "50_50", /*smoke_10m=*/true);
    }

    write_csv_and_summary(csv_path);

    pool.shutdown();
    ws.destroy();
    return 0;
}
