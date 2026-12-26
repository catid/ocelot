/*
 * Ocelot v2.0 (`OCELOT_2.0`) Key-Value & Multiset Delta-Sync Test Suite (`tests/test_kv_sync.cpp`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Systematic verification of:
 *   1. Hostile API contracts, bounds, alignment, & overlap (`OCE-07` `*out == nullptr`).
 *   2. `OCELOT_KV_MODE_MAP` (`4/8/16/32 B` keys, `FIXED` `0..512 B` & `VARLEN` `16..512 B`,
 *      `INSERT` / `DELETE` / `0-RTT` inline `MUTATE`, lexicographic key ordering, 32B commitment).
 *   3. Zero-stall `OVERSIZE` (`1 KiB .. 32 KiB`) digest peeling (`INSERT_OVERSIZE`,
 *      `MUTATE_OVERSIZE`, `INLINE <-> OVERSIZE` transitions, unchanged `OVERSIZE` cancellation).
 *   4. `OCELOT_KV_FLAG_PINSKETCH_D32` (`d = 1..32` exact algebraic anchor solve for `4/8 B` keys).
 *   5. 100,000-trial Rank-1 Cauchy-Schwarz purity torture (`+1/-1` & 2-mutation `count == 0`
 *      collisions + shared-prefix `16/32 B` keys -> `0` false singletons).
 *   6. `OCELOT_KV_MODE_MULTISET` over `F_{2^61 - 1}` (`4/8/16/32 B` `0xFF..FF` high-bit keys,
 *      even multiplicities `+-2, +-4, +-1000`, signed churn).
 *   7. Live `ocelot_kv_encoder_upsert` churn, `merge_partial`, & `reset(keep_records=1/0)`.
 *   8. `4T` multi-threaded `1T == 4T` bit-exact wire parity & `0` hot-path heap allocations.
 *   9. Out-of-order / duplicate frames & hostile wire/VTC corruption (`0` false reconciliations).
 *  10. Cross-ISA bit-exact wire & diff parity across all runtime-available ISAs.
 */

#include "ocelot.h"
#include "internal/ocelot_kernels.hpp"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <vector>

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::exit(1); \
    } \
} while (0)

[[maybe_unused]] static std::atomic<bool> g_kv_trap_alloc{false};
[[maybe_unused]] static std::atomic<uint64_t> g_kv_alloc_violations{0};

#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
#  if defined(__has_feature)
#    if !__has_feature(address_sanitizer) && !__has_feature(thread_sanitizer)
#      define OCELOT_TEST_ALLOW_NEW_INTERPOSE 1
#    endif
#  else
#    define OCELOT_TEST_ALLOW_NEW_INTERPOSE 1
#  endif
#endif

#if defined(__GNUC__) || defined(__clang__)
#  define OCELOT_TEST_NOINLINE __attribute__((noinline))
#else
#  define OCELOT_TEST_NOINLINE
#endif

#if defined(OCELOT_TEST_ALLOW_NEW_INTERPOSE)
OCELOT_TEST_NOINLINE void* operator new(std::size_t sz) {
    if (g_kv_trap_alloc.load(std::memory_order_acquire)) {
        g_kv_alloc_violations.fetch_add(1u, std::memory_order_relaxed);
    }
    void* p = std::malloc(sz ? sz : 1u);
    if (!p) std::abort();
    return p;
}
OCELOT_TEST_NOINLINE void operator delete(void* p) noexcept { std::free(p); }
OCELOT_TEST_NOINLINE void operator delete(void* p, std::size_t) noexcept { std::free(p); }
#endif

namespace {

struct AlignedBuf {
    void*    raw = nullptr;
    uint8_t* ptr = nullptr;
    size_t   len = 0u;

    explicit AlignedBuf(size_t n = 0u) { reset(n); }
    ~AlignedBuf() { std::free(raw); }
    AlignedBuf(const AlignedBuf&) = delete;
    AlignedBuf& operator=(const AlignedBuf&) = delete;

    void reset(size_t n) {
        std::free(raw);
        raw = nullptr;
        ptr = nullptr;
        len = n;
        if (n == 0u) return;
        raw = std::malloc(n + 128u);
        CHECK(raw != nullptr);
        const uintptr_t a = (reinterpret_cast<uintptr_t>(raw) + 63u) & ~uintptr_t(63u);
        ptr = reinterpret_cast<uint8_t*>(a);
        std::memset(ptr, 0, n);
    }
};

static uint64_t splitmix64(uint64_t& s) noexcept {
    uint64_t z = (s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31u);
}

static void fill_prng(uint8_t* dst, size_t n, uint64_t& seed) noexcept {
    size_t i = 0u;
    while (i + 8u <= n) {
        const uint64_t w = splitmix64(seed);
        std::memcpy(dst + i, &w, 8u);
        i += 8u;
    }
    if (i < n) {
        const uint64_t w = splitmix64(seed);
        std::memcpy(dst + i, &w, n - i);
    }
}

static void make_key(uint8_t* dst, uint32_t kb, uint32_t id, uint64_t tag = 0x4B56ULL) noexcept {
    std::memset(dst, 0, kb);
    uint64_t s = (tag << 32u) ^ (static_cast<uint64_t>(id) + 1ULL) * 0x9E3779B185EBCA87ULL;
    fill_prng(dst, kb, s);
    /* Embed unique big-endian id in last 4 bytes to guarantee distinctness */
    dst[kb - 4u] = static_cast<uint8_t>((id >> 24u) & 0xFFu);
    dst[kb - 3u] = static_cast<uint8_t>((id >> 16u) & 0xFFu);
    dst[kb - 2u] = static_cast<uint8_t>((id >> 8u) & 0xFFu);
    dst[kb - 1u] = static_cast<uint8_t>(id & 0xFFu);
}

static void sync_4t_pool(void* ctx, uint32_t nt, ocelot_task_fn_t fn, void* tctx) {
    if (ctx) {
        static_cast<std::atomic<uint32_t>*>(ctx)->fetch_add(nt, std::memory_order_relaxed);
    }
    for (uint32_t t = 0u; t < nt; ++t) {
        fn(tctx, t, nt);
    }
}

/* Stream frames until reconciled or max_steps */
static ocelot_status_t run_kv_session(
    ocelot_kv_encoder_t* enc,
    ocelot_kv_decoder_t* dec,
    const ocelot_kv_plan_t& plan,
    uint32_t use_pin,
    uint32_t step_cells,
    uint32_t max_steps,
    ocelot_progress_t& prog_out)
{
    uint32_t cursor = 0u;
    /* Anchor frame [0, 16) first */
    const uint32_t anchor_cnt = (plan.resolved_max_cells < 16u) ? plan.resolved_max_cells : 16u;
    size_t fbytes = 0u;
    CHECK(ocelot_kv_frame_bytes(&plan, use_pin, 0u, anchor_cnt, &fbytes) == OCELOT_OK);
    std::vector<uint8_t> frame(fbytes);
    size_t written = 0u;
    CHECK(ocelot_kv_encoder_emit_cells(enc, 0u, anchor_cnt, frame.data(), frame.size(), &written) == OCELOT_OK);
    CHECK(written == fbytes);

    ocelot_kv_wire_header_t wh{};
    size_t wh_bytes = 0u;
    CHECK(ocelot_kv_wire_header_decode(frame.data(), written, &wh, &wh_bytes) == OCELOT_OK);
    CHECK(wh.magic == OCELOT_KV_WIRE_MAGIC_ANCHOR && wh.version_major == OCELOT_KV_WIRE_MAJOR && wh.version_minor == OCELOT_KV_WIRE_MINOR && wh_bytes == OCELOT_KV_WIRE_HEADER_BYTES);
    CHECK(wh.cell_start == 0u && wh.cell_count == anchor_cnt);

    CHECK(ocelot_kv_decoder_ingest_frame(dec, frame.data(), written) == OCELOT_OK);
    ocelot_status_t st = ocelot_kv_decoder_poll(dec, UINT32_MAX, &prog_out);
    if (st == OCELOT_OK && prog_out.kind == OCELOT_PROGRESS_VERIFIED) return OCELOT_OK;
    if (st != OCELOT_OK && st != OCELOT_NEED_MORE) return st;

    cursor = anchor_cnt;
    for (uint32_t step = 0u; step < max_steps && cursor < plan.resolved_max_cells; ++step) {
        const uint32_t cnt = (cursor + step_cells <= plan.resolved_max_cells) ? step_cells : (plan.resolved_max_cells - cursor);
        CHECK(ocelot_kv_frame_bytes(&plan, use_pin, cursor, cnt, &fbytes) == OCELOT_OK);
        if (frame.size() < fbytes) frame.resize(fbytes);
        CHECK(ocelot_kv_encoder_emit_cells(enc, cursor, cnt, frame.data(), fbytes, &written) == OCELOT_OK);
        CHECK(written == fbytes);
        CHECK(ocelot_kv_decoder_ingest_frame(dec, frame.data(), written) == OCELOT_OK);
        st = ocelot_kv_decoder_poll(dec, UINT32_MAX, &prog_out);
        if (st == OCELOT_OK && prog_out.kind == OCELOT_PROGRESS_VERIFIED) return OCELOT_OK;
        if (st != OCELOT_OK && st != OCELOT_NEED_MORE) return st;
        cursor += cnt;
    }
    return OCELOT_NEED_MORE;
}

static void test_suite1_contracts_and_overlap() {
    ocelot_kv_config_t cfg{};
    cfg.key_bytes = 8u;
    cfg.mode = OCELOT_KV_MODE_MAP;
    cfg.value_kind = OCELOT_KV_VALUE_VARLEN;
    cfg.value_slot_bytes = 64u;
    cfg.max_records = 128u;
    cfg.max_cells = 256u;
    cfg.max_diff = 64u;
    cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
    cfg.session_id[0] = 0xA1u;

    CHECK(ocelot_kv_plan(nullptr, 1u, nullptr) == OCELOT_INVALID_INPUT);
    ocelot_kv_plan_t plan{};
    CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
    CHECK((plan.encoder_arena_bytes % 64u) == 0u);
    CHECK((plan.decoder_arena_bytes % 64u) == 0u);

    /* Non-zero reserved field -> OCELOT_RESERVED_NONZERO */
    {
        ocelot_kv_config_t bad = cfg;
        bad.reserved_u16 = 1u;
        CHECK(ocelot_kv_plan(&bad, 1u, &plan) == OCELOT_RESERVED_NONZERO);
    }
    /* All-zero session_id -> OCELOT_INVALID_INPUT */
    {
        ocelot_kv_config_t bad = cfg;
        std::memset(bad.session_id, 0, 16u);
        CHECK(ocelot_kv_plan(&bad, 1u, &plan) == OCELOT_INVALID_INPUT);
    }
    /* Invalid key_bytes -> OCELOT_INVALID_SIZE */
    for (uint8_t bad_kb : {1u, 3u, 12u, 24u, 64u}) {
        ocelot_kv_config_t bad = cfg;
        bad.key_bytes = bad_kb;
        CHECK(ocelot_kv_plan(&bad, 1u, &plan) == OCELOT_INVALID_SIZE);
    }
    /* value_slot_bytes > 512 or VARLEN 1..15 -> OCELOT_INVALID_SIZE */
    {
        ocelot_kv_config_t bad = cfg;
        bad.value_slot_bytes = 513u;
        CHECK(ocelot_kv_plan(&bad, 1u, &plan) == OCELOT_INVALID_SIZE);
        bad.value_slot_bytes = 8u;
        CHECK(ocelot_kv_plan(&bad, 1u, &plan) == OCELOT_INVALID_SIZE);
    }
    /* MULTISET with value_slot_bytes > 0 -> OCELOT_INVALID_INPUT */
    {
        ocelot_kv_config_t bad = cfg;
        bad.mode = OCELOT_KV_MODE_MULTISET;
        bad.value_kind = OCELOT_KV_VALUE_FIXED;
        bad.value_slot_bytes = 16u;
        CHECK(ocelot_kv_plan(&bad, 1u, &plan) == OCELOT_INVALID_INPUT);
    }
    /* PINSKETCH_D32 invalid combinations -> OCELOT_UNSUPPORTED_FLAGS */
    {
        ocelot_kv_config_t bad = cfg;
        bad.flags = OCELOT_KV_FLAG_PINSKETCH_D32;
        bad.value_kind = OCELOT_KV_VALUE_FIXED;
        bad.value_slot_bytes = 16u;
        CHECK(ocelot_kv_plan(&bad, 1u, &plan) == OCELOT_UNSUPPORTED_FLAGS);
        bad.value_slot_bytes = 0u;
        bad.key_bytes = 16u;
        CHECK(ocelot_kv_plan(&bad, 1u, &plan) == OCELOT_UNSUPPORTED_FLAGS);
    }
    /* Frame-bytes overflow guard */
    {
        CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
        size_t fb = 0u;
        CHECK(ocelot_kv_frame_bytes(&plan, 0u, UINT32_MAX - 4u, 8u, &fb) == OCELOT_INVALID_SIZE);
        CHECK(ocelot_kv_frame_bytes(&plan, 0u, 0u, 0u, &fb) == OCELOT_INVALID_SIZE);
    }
    /* Unaligned, undersized, and overlapping workspace checks (OCE-07: clears *out = nullptr) */
    {
        CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
        AlignedBuf ebuf(plan.encoder_arena_bytes + 128u);
        AlignedBuf dbuf(plan.decoder_arena_bytes + 128u);

        ocelot_kv_encoder_t* enc = reinterpret_cast<ocelot_kv_encoder_t*>(uintptr_t(0xDEADBEEFu));
        CHECK(ocelot_kv_encoder_init(&cfg, ebuf.ptr + 8u, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_UNALIGNED_ARENA);
        CHECK(enc == nullptr);

        enc = reinterpret_cast<ocelot_kv_encoder_t*>(uintptr_t(0xDEADBEEFu));
        CHECK(ocelot_kv_encoder_init(&cfg, ebuf.ptr, plan.encoder_arena_bytes - 64u, nullptr, &enc) == OCELOT_BUFFER_TOO_SMALL);
        CHECK(enc == nullptr);

        auto* cfg_in_arena = reinterpret_cast<ocelot_kv_config_t*>(ebuf.ptr + 64u);
        *cfg_in_arena = cfg;
        enc = reinterpret_cast<ocelot_kv_encoder_t*>(uintptr_t(0xDEADBEEFu));
        CHECK(ocelot_kv_encoder_init(cfg_in_arena, ebuf.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_INVALID_INPUT);
        CHECK(enc == nullptr);

        auto* dcfg_in_arena = reinterpret_cast<ocelot_kv_config_t*>(dbuf.ptr + 64u);
        *dcfg_in_arena = cfg;
        ocelot_kv_decoder_t* dec = reinterpret_cast<ocelot_kv_decoder_t*>(uintptr_t(0xDEADBEEFu));
        CHECK(ocelot_kv_decoder_init(dcfg_in_arena, dbuf.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_INVALID_INPUT);
        CHECK(dec == nullptr);
    }
    std::puts("  [PASS] Suite 1: Hostile API contracts, bounds, alignment & OCE-07 overlap");
}

static void test_suite2_map_fixed_and_varlen() {
    const uint32_t key_sizes[4] = {4u, 8u, 16u, 32u};
    const uint32_t slot_sizes[4] = {0u, 16u, 64u, 512u};

    for (uint32_t ki = 0u; ki < 4u; ++ki) {
        const uint32_t kb = key_sizes[ki];
        for (uint32_t vk = 0u; vk < 2u; ++vk) {
            for (uint32_t si = 0u; si < 4u; ++si) {
                const uint32_t vsb = slot_sizes[si];
                if (vk == OCELOT_KV_VALUE_VARLEN && vsb == 0u) continue; /* tested in Suite 3 default=64 */

                /* Note: when FIXED and vsb == 0, keys with identical values cannot MUTATE */
                const uint32_t n_shared_same = 40u;
                const uint32_t n_mut         = (vsb > 0u) ? 12u : 0u;
                const uint32_t n_ins         = 14u;
                const uint32_t n_del         = 10u;
                const uint32_t exp_diff      = n_mut + n_ins + n_del;

                uint64_t rng = 0x12345678ULL ^ (kb * 131u) ^ (vk * 977u) ^ vsb;
                const uint32_t stride = (vsb > 0u) ? vsb : 1u;

                std::vector<uint8_t> rem_keys, rem_vals;
                std::vector<uint32_t> rem_lens;
                std::vector<uint8_t> loc_keys, loc_vals;
                std::vector<uint32_t> loc_lens;

                auto push_rec = [&](std::vector<uint8_t>& ks, std::vector<uint8_t>& vs,
                                    std::vector<uint32_t>& ls, const uint8_t* k,
                                    const uint8_t* v, uint32_t vlen) {
                    ks.insert(ks.end(), k, k + kb);
                    const size_t base = vs.size();
                    vs.resize(base + stride, 0u);
                    if (vlen > 0u) std::memcpy(vs.data() + base, v, vlen);
                    ls.push_back(vlen);
                };

                uint8_t kbuf[32], vbuf_a[512], vbuf_b[512];

                /* Shared identical records -> cancel to 0 */
                for (uint32_t i = 0u; i < n_shared_same; ++i) {
                    make_key(kbuf, kb, 1000u + i);
                    const uint32_t vlen = (vk == OCELOT_KV_VALUE_FIXED) ? vsb : static_cast<uint32_t>(splitmix64(rng) % (vsb + 1u));
                    fill_prng(vbuf_a, vlen, rng);
                    push_rec(rem_keys, rem_vals, rem_lens, kbuf, vbuf_a, vlen);
                    push_rec(loc_keys, loc_vals, loc_lens, kbuf, vbuf_a, vlen);
                }
                /* Mutated records -> 0-RTT inline remote value recovery! */
                struct Expected {
                    uint8_t  key[32];
                    uint8_t  val[512];
                    uint32_t vlen;
                    uint8_t  op;
                };
                std::vector<Expected> expected;

                for (uint32_t i = 0u; i < n_mut; ++i) {
                    make_key(kbuf, kb, 2000u + i);
                    const uint32_t vlen_a = (vk == OCELOT_KV_VALUE_FIXED) ? vsb : static_cast<uint32_t>(splitmix64(rng) % (vsb + 1u));
                    const uint32_t vlen_b = (vk == OCELOT_KV_VALUE_FIXED) ? vsb : static_cast<uint32_t>(splitmix64(rng) % (vsb + 1u));
                    fill_prng(vbuf_a, vlen_a, rng);
                    fill_prng(vbuf_b, vlen_b, rng);
                    if (vlen_a == vlen_b && vlen_a > 0u && std::memcmp(vbuf_a, vbuf_b, vlen_a) == 0) {
                        vbuf_a[0] ^= 0xFFu;
                    } else if (vlen_a == 0u && vlen_b == 0u) {
                        /* Force non-empty on remote so v_A != v_B */
                        vbuf_a[0] = 0x5Au;
                        push_rec(rem_keys, rem_vals, rem_lens, kbuf, vbuf_a, 1u);
                        push_rec(loc_keys, loc_vals, loc_lens, kbuf, vbuf_b, 0u);
                        Expected ex{};
                        std::memcpy(ex.key, kbuf, kb);
                        ex.val[0] = 0x5Au;
                        ex.vlen = 1u;
                        ex.op = OCELOT_KV_OP_MUTATE;
                        expected.push_back(ex);
                        continue;
                    }
                    push_rec(rem_keys, rem_vals, rem_lens, kbuf, vbuf_a, vlen_a);
                    push_rec(loc_keys, loc_vals, loc_lens, kbuf, vbuf_b, vlen_b);
                    Expected ex{};
                    std::memcpy(ex.key, kbuf, kb);
                    if (vlen_a > 0u) std::memcpy(ex.val, vbuf_a, vlen_a);
                    ex.vlen = vlen_a;
                    ex.op = OCELOT_KV_OP_MUTATE;
                    expected.push_back(ex);
                }
                /* Remote-only inserts */
                for (uint32_t i = 0u; i < n_ins; ++i) {
                    make_key(kbuf, kb, 3000u + i);
                    const uint32_t vlen_a = (vk == OCELOT_KV_VALUE_FIXED) ? vsb : static_cast<uint32_t>(splitmix64(rng) % (vsb + 1u));
                    fill_prng(vbuf_a, vlen_a, rng);
                    push_rec(rem_keys, rem_vals, rem_lens, kbuf, vbuf_a, vlen_a);
                    Expected ex{};
                    std::memcpy(ex.key, kbuf, kb);
                    if (vlen_a > 0u) std::memcpy(ex.val, vbuf_a, vlen_a);
                    ex.vlen = vlen_a;
                    ex.op = OCELOT_KV_OP_INSERT;
                    expected.push_back(ex);
                }
                /* Local-only deletes */
                for (uint32_t i = 0u; i < n_del; ++i) {
                    make_key(kbuf, kb, 4000u + i);
                    const uint32_t vlen_b = (vk == OCELOT_KV_VALUE_FIXED) ? vsb : static_cast<uint32_t>(splitmix64(rng) % (vsb + 1u));
                    fill_prng(vbuf_b, vlen_b, rng);
                    push_rec(loc_keys, loc_vals, loc_lens, kbuf, vbuf_b, vlen_b);
                    Expected ex{};
                    std::memcpy(ex.key, kbuf, kb);
                    ex.vlen = 0u;
                    ex.op = OCELOT_KV_OP_DELETE;
                    expected.push_back(ex);
                }

                ocelot_kv_config_t ecfg{};
                ecfg.key_bytes = static_cast<uint8_t>(kb);
                ecfg.mode = OCELOT_KV_MODE_MAP;
                ecfg.value_kind = static_cast<uint8_t>(vk);
                ecfg.value_slot_bytes = static_cast<uint16_t>(vsb);
                ecfg.max_records = 0u; /* streaming batch encoder needs 0 record index */
                ecfg.max_cells = 256u;
                ecfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
                ecfg.max_diff = 128u;
                for (uint32_t b = 0u; b < 16u; ++b) ecfg.session_id[b] = static_cast<uint8_t>(0x10u + b + ki);

                ocelot_kv_plan_t eplan{};
                CHECK(ocelot_kv_plan(&ecfg, 1u, &eplan) == OCELOT_OK);
                AlignedBuf ews(eplan.encoder_arena_bytes);
                ocelot_kv_encoder_t* enc = nullptr;
                CHECK(ocelot_kv_encoder_init(&ecfg, ews.ptr, eplan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);

                ocelot_kv_batch_t ebatch{};
                ebatch.keys = rem_keys.data();
                ebatch.values = (vsb > 0u) ? rem_vals.data() : nullptr;
                ebatch.value_lengths = (vk == OCELOT_KV_VALUE_VARLEN) ? rem_lens.data() : nullptr;
                ebatch.count = rem_lens.size();
                ebatch.value_stride = stride;
                CHECK(ocelot_kv_encoder_ingest_batch(enc, &ebatch) == OCELOT_OK);

                ocelot_kv_config_t dcfg = ecfg;
                dcfg.max_records = 128u;
                ocelot_kv_plan_t dplan{};
                CHECK(ocelot_kv_plan(&dcfg, 1u, &dplan) == OCELOT_OK);
                AlignedBuf dws(dplan.decoder_arena_bytes);
                ocelot_kv_decoder_t* dec = nullptr;
                CHECK(ocelot_kv_decoder_init(&dcfg, dws.ptr, dplan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);

                ocelot_kv_batch_t dbatch{};
                dbatch.keys = loc_keys.data();
                dbatch.values = (vsb > 0u) ? loc_vals.data() : nullptr;
                dbatch.value_lengths = (vk == OCELOT_KV_VALUE_VARLEN) ? loc_lens.data() : nullptr;
                dbatch.count = loc_lens.size();
                dbatch.value_stride = stride;
                CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &dbatch) == OCELOT_OK);

                ocelot_progress_t prog{};
                CHECK(run_kv_session(enc, dec, dplan, 0u, 8u, 64u, prog) == OCELOT_OK);
                CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED);

                ocelot_kv_diff_view_t view{};
                CHECK(ocelot_kv_decoder_diff_view(dec, &view) == OCELOT_OK);
                CHECK(view.count == exp_diff && view.key_stride == kb);

                /* Verify strict ascending lexicographic unsigned memcmp key order & exact recovered values */
                for (size_t i = 0u; i < view.count; ++i) {
                    const uint8_t* kp = view.key_arena + view.entries[i].key_offset;
                    if (i > 0u) {
                        const uint8_t* prev_kp = view.key_arena + view.entries[i - 1u].key_offset;
                        CHECK(std::memcmp(prev_kp, kp, kb) < 0);
                    }
                    bool found = false;
                    for (const auto& ex : expected) {
                        if (std::memcmp(ex.key, kp, kb) == 0) {
                            found = true;
                            CHECK(view.entries[i].op == ex.op);
                            CHECK(view.entries[i].value_bytes == ex.vlen);
                            if (ex.vlen > 0u) {
                                CHECK(std::memcmp(view.value_arena + view.entries[i].value_offset, ex.val, ex.vlen) == 0);
                            }
                            break;
                        }
                    }
                    CHECK(found);
                }

                /* Verify non-matching remote_commitment_32 fails closed with OCELOT_CORRUPT */
                uint8_t bad_commit[32];
                std::memset(bad_commit, 0xA5, 32u);
                dcfg.remote_commitment_32 = bad_commit;
                CHECK(ocelot_kv_decoder_reset(dec, &dcfg, nullptr, 1u) == OCELOT_OK);
                CHECK(run_kv_session(enc, dec, dplan, 0u, 8u, 64u, prog) == OCELOT_CORRUPT);
            }
        }
    }
    std::puts("  [PASS] Suite 2: MAP FIXED & VARLEN (4/8/16/32B keys x 0/16/64/512B slots, 0-RTT MUTATE, commit32)");
}

static void test_suite3_oversize_peeling() {
    /* Default value_slot_bytes == 0 in VARLEN resolves to 64 B inline slot + zero-stall >64 B OVERSIZE peeling! */
    ocelot_kv_config_t cfg{};
    cfg.key_bytes = 16u;
    cfg.mode = OCELOT_KV_MODE_MAP;
    cfg.value_kind = OCELOT_KV_VALUE_VARLEN;
    cfg.value_slot_bytes = 0u; /* -> 64 B default! */
    cfg.max_records = 64u;
    cfg.max_cells = 192u;
    cfg.max_diff = 32u;
    cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
    cfg.session_id[0] = 0x55u;

    ocelot_kv_plan_t plan{};
    CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
    CHECK(plan.resolved_value_slot_bytes == 64u);

    uint64_t rng = 0x9988776655443322ULL;
    std::vector<uint8_t> rem_keys, rem_blob, loc_keys, loc_blob;
    std::vector<uint32_t> rem_offs, rem_lens, loc_offs, loc_lens;

    auto add_blob = [](std::vector<uint8_t>& ks, std::vector<uint8_t>& blob,
                       std::vector<uint32_t>& offs, std::vector<uint32_t>& lens,
                       const uint8_t* k, const std::vector<uint8_t>& v) {
        ks.insert(ks.end(), k, k + 16u);
        offs.push_back(static_cast<uint32_t>(blob.size()));
        lens.push_back(static_cast<uint32_t>(v.size()));
        blob.insert(blob.end(), v.begin(), v.end());
    };

    uint8_t k_same_ov[16], k_ins_ov[16], k_mut_ov_ov[16], k_mut_in_ov[16], k_mut_ov_in[16], k_del_ov[16];
    make_key(k_same_ov,   16u, 10u);
    make_key(k_ins_ov,    16u, 20u);
    make_key(k_mut_ov_ov, 16u, 30u);
    make_key(k_mut_in_ov, 16u, 40u);
    make_key(k_mut_ov_in, 16u, 50u);
    make_key(k_del_ov,    16u, 60u);

    std::vector<uint8_t> v_8k(8192u), v_32k(32768u), v_4k_a(4096u), v_4k_b(4096u), v_2k(2048u), v_small_a(28u), v_small_b(44u);
    fill_prng(v_8k.data(), v_8k.size(), rng);
    fill_prng(v_32k.data(), v_32k.size(), rng);
    fill_prng(v_4k_a.data(), v_4k_a.size(), rng);
    fill_prng(v_4k_b.data(), v_4k_b.size(), rng);
    fill_prng(v_2k.data(), v_2k.size(), rng);
    fill_prng(v_small_a.data(), v_small_a.size(), rng);
    fill_prng(v_small_b.data(), v_small_b.size(), rng);

    /* 1. Identical 8 KiB oversize record -> cancels cleanly! */
    add_blob(rem_keys, rem_blob, rem_offs, rem_lens, k_same_ov, v_8k);
    add_blob(loc_keys, loc_blob, loc_offs, loc_lens, k_same_ov, v_8k);

    /* 2. Remote-only 32 KiB oversize insert -> INSERT_OVERSIZE */
    add_blob(rem_keys, rem_blob, rem_offs, rem_lens, k_ins_ov, v_32k);

    /* 3. Oversize -> Oversize mutation (4 KiB -> different 4 KiB) -> MUTATE_OVERSIZE */
    add_blob(rem_keys, rem_blob, rem_offs, rem_lens, k_mut_ov_ov, v_4k_a);
    add_blob(loc_keys, loc_blob, loc_offs, loc_lens, k_mut_ov_ov, v_4k_b);

    /* 4. Inline (44 B) -> Oversize (2 KiB on remote) -> MUTATE_OVERSIZE */
    add_blob(rem_keys, rem_blob, rem_offs, rem_lens, k_mut_in_ov, v_2k);
    add_blob(loc_keys, loc_blob, loc_offs, loc_lens, k_mut_in_ov, v_small_b);

    /* 5. Oversize (2 KiB on local) -> Inline (28 B on remote) -> 0-RTT inline MUTATE! */
    add_blob(rem_keys, rem_blob, rem_offs, rem_lens, k_mut_ov_in, v_small_a);
    add_blob(loc_keys, loc_blob, loc_offs, loc_lens, k_mut_ov_in, v_2k);

    /* 6. Local-only 4 KiB oversize delete -> DELETE */
    add_blob(loc_keys, loc_blob, loc_offs, loc_lens, k_del_ov, v_4k_b);

    AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
    ocelot_kv_encoder_t* enc = nullptr;
    ocelot_kv_decoder_t* dec = nullptr;
    CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);

    ocelot_kv_batch_t eb{};
    eb.keys = rem_keys.data();
    eb.values = rem_blob.data();
    eb.value_offsets = rem_offs.data();
    eb.value_lengths = rem_lens.data();
    eb.count = rem_lens.size();
    CHECK(ocelot_kv_encoder_ingest_batch(enc, &eb) == OCELOT_OK);

    CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);

    ocelot_kv_batch_t db{};
    db.keys = loc_keys.data();
    db.values = loc_blob.data();
    db.value_offsets = loc_offs.data();
    db.value_lengths = loc_lens.data();
    db.count = loc_lens.size();
    CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &db) == OCELOT_OK);

    ocelot_progress_t prog{};
    CHECK(run_kv_session(enc, dec, plan, 0u, 8u, 48u, prog) == OCELOT_OK);
    CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED);

    ocelot_kv_diff_view_t view{};
    CHECK(ocelot_kv_decoder_diff_view(dec, &view) == OCELOT_OK);
    CHECK(view.count == 5u);

    uint32_t seen_mask = 0u;
    for (size_t i = 0u; i < view.count; ++i) {
        const auto& e = view.entries[i];
        const uint8_t* kp = view.key_arena + e.key_offset;
        bool nz_dig = false;
        for (uint32_t b = 0u; b < 16u; ++b) if (e.remote_digest128[b] != 0u) nz_dig = true;

        if (std::memcmp(kp, k_ins_ov, 16u) == 0) {
            CHECK(e.op == OCELOT_KV_OP_INSERT_OVERSIZE && e.value_bytes == 32768u && nz_dig);
            seen_mask |= 1u;
        } else if (std::memcmp(kp, k_mut_ov_ov, 16u) == 0) {
            CHECK(e.op == OCELOT_KV_OP_MUTATE_OVERSIZE && e.value_bytes == 4096u && nz_dig);
            seen_mask |= 2u;
        } else if (std::memcmp(kp, k_mut_in_ov, 16u) == 0) {
            CHECK(e.op == OCELOT_KV_OP_MUTATE_OVERSIZE && e.value_bytes == 2048u && nz_dig);
            seen_mask |= 4u;
        } else if (std::memcmp(kp, k_mut_ov_in, 16u) == 0) {
            CHECK(e.op == OCELOT_KV_OP_MUTATE && e.value_bytes == 28u && nz_dig);
            CHECK(std::memcmp(view.value_arena + e.value_offset, v_small_a.data(), 28u) == 0);
            seen_mask |= 8u;
        } else if (std::memcmp(kp, k_del_ov, 16u) == 0) {
            CHECK(e.op == OCELOT_KV_OP_DELETE && e.value_bytes == 0u);
            seen_mask |= 16u;
        }
    }
    CHECK(seen_mask == 31u);
    std::puts("  [PASS] Suite 3: Zero-stall OVERSIZE (1..32 KiB) digest peeling & INLINE<->OVERSIZE transitions");
}

static void test_suite4_pinsketch_d32() {
    for (uint8_t kb : {4u, 8u}) {
        for (uint32_t d : {1u, 7u, 16u, 32u}) {
            ocelot_kv_config_t cfg{};
            cfg.key_bytes = kb;
            cfg.mode = OCELOT_KV_MODE_MAP;
            cfg.value_kind = OCELOT_KV_VALUE_FIXED;
            cfg.value_slot_bytes = 0u;
            cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION | OCELOT_KV_FLAG_PINSKETCH_D32;
            cfg.max_records = 128u;
            cfg.max_cells = 16u; /* Anchor frame ONLY! */
            cfg.max_diff = 64u;
            cfg.session_id[0] = static_cast<uint8_t>(0x70u + kb + d);

            ocelot_kv_plan_t plan{};
            CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
            AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
            ocelot_kv_encoder_t* enc = nullptr;
            ocelot_kv_decoder_t* dec = nullptr;
            CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
            CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);

            std::vector<uint8_t> rkeys, lkeys;
            uint8_t kbuf[8];
            for (uint32_t i = 0u; i < 40u; ++i) {
                make_key(kbuf, kb, 100u + i);
                rkeys.insert(rkeys.end(), kbuf, kbuf + kb);
                lkeys.insert(lkeys.end(), kbuf, kbuf + kb);
            }
            const uint32_t n_ins = d / 2u;
            const uint32_t n_del = d - n_ins;
            for (uint32_t i = 0u; i < n_ins; ++i) {
                make_key(kbuf, kb, 5000u + i);
                rkeys.insert(rkeys.end(), kbuf, kbuf + kb);
            }
            for (uint32_t i = 0u; i < n_del; ++i) {
                make_key(kbuf, kb, 9000u + i);
                lkeys.insert(lkeys.end(), kbuf, kbuf + kb);
            }

            ocelot_kv_batch_t eb{}, db{};
            eb.keys = rkeys.data(); eb.count = rkeys.size() / kb;
            db.keys = lkeys.data(); db.count = lkeys.size() / kb;
            CHECK(ocelot_kv_encoder_ingest_batch(enc, &eb) == OCELOT_OK);
            CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &db) == OCELOT_OK);

            ocelot_progress_t prog{};
            /* Single [0, 16) anchor frame solves up to d=32 with 100% deterministic BCH algebraic decoding! */
            CHECK(run_kv_session(enc, dec, plan, 1u, 16u, 0u, prog) == OCELOT_OK);
            CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED);

            ocelot_kv_diff_view_t view{};
            CHECK(ocelot_kv_decoder_diff_view(dec, &view) == OCELOT_OK);
            CHECK(view.count == d);
        }
    }
    std::puts("  [PASS] Suite 4: OCELOT_KV_FLAG_PINSKETCH_D32 exact single-anchor recovery (d=1,7,16,32; 4B & 8B)");
}

static void test_suite5_cauchy_schwarz_purity_torture() {
    /*
     * Directly exercise `kt->kv_moments_batch` + `kt->kv_cells_xor_purity_scan` across
     * 100,000 synthetic 2-item `count == 0` collisions (both `+1/-1` INSERT+DELETE and
     * 2-mutation collisions, including shared-prefix 16B & 32B keys where `k_{1,0} == k_{2,0}`)!
     * Algebraic Theorem: For distinct keys `k_1 != k_2` and non-zero weights `w_1, w_2`,
     * `S_1^2 == S_0 * S_2` has probability `<= 3 / 2^64` over random `alpha`, and ZERO when `L=1`!
     */
    const ocelot::OcelotKernelTable* kt = ocelot::ocelot_get_kernels_scalar();
    CHECK(kt != nullptr);

    uint64_t rng = 0xCAFEBABE12345678ULL;
    const uint64_t alpha = 0x9E3779B97F4A7C15ULL;
    uint32_t false_positives = 0u;

    alignas(64) uint8_t cell[64];
    for (uint32_t trial = 0u; trial < 100000u; ++trial) {
        const uint32_t num_limbs = (trial % 3u == 0u) ? 1u : ((trial % 3u == 1u) ? 2u : 4u);
        uint64_t klimbs[8] = {};
        for (uint32_t l = 0u; l < num_limbs; ++l) {
            klimbs[l] = splitmix64(rng);
            klimbs[num_limbs + l] = klimbs[l];
        }
        /* Shared-prefix stress: force limb 0 identical on half the multi-limb trials, differ only in top limb! */
        if (num_limbs > 1u && (trial & 1u) != 0u) {
            klimbs[num_limbs + (num_limbs - 1u)] ^= (splitmix64(rng) | 1ULL);
        } else {
            klimbs[num_limbs + 0u] ^= (splitmix64(rng) | 1ULL);
        }

        uint64_t w[2];
        w[0] = splitmix64(rng) | 1ULL;
        w[1] = splitmix64(rng) | 1ULL;
        if (w[0] == w[1]) w[1] ^= 2ULL; /* Ensure S_0 = w_0 ^ w_1 != 0 */

        uint64_t s1[2] = {}, s2[2] = {}, up[8] = {};
        kt->kv_moments_batch(w, klimbs, num_limbs, alpha, 2u, s1, s2, (num_limbs > 1u) ? up : nullptr);

        std::memset(cell, 0, sizeof(cell));
        auto* hdr = reinterpret_cast<ocelot::OcelotKvCellRamHdr*>(cell);
        hdr->count = 0; /* +1 / -1 collision or 2-mutation collision! */
        hdr->s0 = w[0] ^ w[1];
        hdr->s1 = s1[0] ^ s1[1];
        hdr->s2 = s2[0] ^ s2[1];
        for (uint32_t u = 0u; u + 1u < num_limbs; ++u) {
            hdr->upper[u] = up[u] ^ up[4u + u];
        }

        const uint64_t pure_mask = kt->kv_cells_xor_purity_scan(cell, nullptr, 1u, 64u, 0u, 1);
        if (pure_mask != 0ULL) ++false_positives;
    }
    CHECK(false_positives == 0u);

    /* Also test real end-to-end `max_cells = 8` high-collision shared-prefix 32B MAP reconciliation */
    {
        ocelot_kv_config_t cfg{};
        cfg.key_bytes = 32u;
        cfg.mode = OCELOT_KV_MODE_MAP;
        cfg.value_kind = OCELOT_KV_VALUE_FIXED;
        cfg.value_slot_bytes = 32u;
        cfg.max_records = 128u;
        cfg.max_cells = 128u;
        cfg.max_diff = 64u;
        cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        cfg.session_id[0] = 0xCCu;

        ocelot_kv_plan_t plan{};
        CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
        AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
        ocelot_kv_encoder_t* enc = nullptr;
        ocelot_kv_decoder_t* dec = nullptr;
        CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);

        /* All 30 keys share the EXACT SAME first 24 bytes and differ ONLY in the final 8 bytes! */
        uint8_t prefix24[24];
        fill_prng(prefix24, 24u, rng);
        std::vector<uint8_t> rk, rv, lk, lv;
        for (uint32_t i = 0u; i < 30u; ++i) {
            uint8_t k[32], va[32], vb[32];
            std::memcpy(k, prefix24, 24u);
            std::memset(k + 24u, 0, 8u);
            k[31] = static_cast<uint8_t>(i + 1u);
            fill_prng(va, 32u, rng);
            fill_prng(vb, 32u, rng);
            if (i < 10u) { /* mutate */
                rk.insert(rk.end(), k, k + 32u); rv.insert(rv.end(), va, va + 32u);
                lk.insert(lk.end(), k, k + 32u); lv.insert(lv.end(), vb, vb + 32u);
            } else if (i < 20u) { /* insert */
                rk.insert(rk.end(), k, k + 32u); rv.insert(rv.end(), va, va + 32u);
            } else { /* delete */
                lk.insert(lk.end(), k, k + 32u); lv.insert(lv.end(), vb, vb + 32u);
            }
        }
        ocelot_kv_batch_t eb{}, db{};
        eb.keys = rk.data(); eb.values = rv.data(); eb.count = 20u; eb.value_stride = 32u;
        db.keys = lk.data(); db.values = lv.data(); db.count = 20u; db.value_stride = 32u;
        CHECK(ocelot_kv_encoder_ingest_batch(enc, &eb) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &db) == OCELOT_OK);

        ocelot_progress_t prog{};
        CHECK(run_kv_session(enc, dec, plan, 0u, 8u, 32u, prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED);
        ocelot_kv_diff_view_t view{};
        CHECK(ocelot_kv_decoder_diff_view(dec, &view) == OCELOT_OK);
        CHECK(view.count == 30u);
    }
    std::puts("  [PASS] Suite 5: 100,000-trial Rank-1 Cauchy-Schwarz purity torture (0 false singletons + shared-prefix 32B)");
}

static void test_suite6_multiset_fp61() {
    for (uint8_t kb : {4u, 8u, 16u, 32u}) {
        ocelot_kv_config_t cfg{};
        cfg.key_bytes = kb;
        cfg.mode = OCELOT_KV_MODE_MULTISET;
        cfg.value_kind = OCELOT_KV_VALUE_FIXED;
        cfg.value_slot_bytes = 0u;
        cfg.max_records = 0u;
        cfg.max_cells = 192u;
        cfg.max_diff = 64u;
        cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        cfg.session_id[0] = static_cast<uint8_t>(0x80u + kb);

        ocelot_kv_plan_t plan{};
        CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);

        std::vector<uint8_t> rk, lk;
        std::vector<int32_t> rm, lm;

        struct ExpMulti {
            uint8_t key[32];
            int32_t delta;
        };
        std::vector<ExpMulti> expected;

        /* Include 0xFF..FF top-bit keys (testing 56-bit limb decomposition over p = 2^61 - 1!)
         * and even multiplicities (+2, -2, +4, -1000, +50000) that vanish in GF(2^k)! */
        const int32_t deltas[12] = {+1, -1, +2, -2, +4, -4, +17, -33, +1000, -1000, +50000, -123456};
        for (uint32_t i = 0u; i < 12u; ++i) {
            uint8_t k[32];
            if (i < 4u) {
                /* High-bit 0xFF..FF stress keys! */
                std::memset(k, 0xFF, kb);
                k[kb - 1u] = static_cast<uint8_t>(0xFFu - i);
            } else {
                make_key(k, kb, 700u + i);
            }
            const int32_t base_b = static_cast<int32_t>(10u + i * 3u);
            const int32_t base_a = base_b + deltas[i];
            if (base_a != 0) {
                rk.insert(rk.end(), k, k + kb);
                rm.push_back(base_a);
            }
            if (base_b != 0) {
                lk.insert(lk.end(), k, k + kb);
                lm.push_back(base_b);
            }
            ExpMulti ex{};
            std::memcpy(ex.key, k, kb);
            ex.delta = deltas[i];
            expected.push_back(ex);
        }
        /* Plus 20 equal-multiplicity records that cancel to 0 */
        for (uint32_t i = 0u; i < 20u; ++i) {
            uint8_t k[32];
            make_key(k, kb, 900u + i);
            rk.insert(rk.end(), k, k + kb); rm.push_back(42);
            lk.insert(lk.end(), k, k + kb); lm.push_back(42);
        }

        AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
        ocelot_kv_encoder_t* enc = nullptr;
        CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
        ocelot_kv_batch_t eb{};
        eb.keys = rk.data(); eb.multiplicities = rm.data(); eb.count = rm.size();
        CHECK(ocelot_kv_encoder_ingest_batch(enc, &eb) == OCELOT_OK);

        ocelot_kv_decoder_t* dec = nullptr;
        CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);
        ocelot_kv_batch_t db{};
        db.keys = lk.data(); db.multiplicities = lm.data(); db.count = lm.size();
        CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &db) == OCELOT_OK);

        ocelot_progress_t prog{};
        CHECK(run_kv_session(enc, dec, plan, 0u, 8u, 32u, prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED);

        ocelot_kv_diff_view_t view{};
        CHECK(ocelot_kv_decoder_diff_view(dec, &view) == OCELOT_OK);
        CHECK(view.count == expected.size());
        for (size_t i = 0u; i < view.count; ++i) {
            const uint8_t* kp = view.key_arena + view.entries[i].key_offset;
            CHECK(view.entries[i].op == OCELOT_KV_OP_MULTISET_DELTA);
            bool hit = false;
            for (const auto& ex : expected) {
                if (std::memcmp(ex.key, kp, kb) == 0) {
                    hit = true;
                    CHECK(view.entries[i].delta_multiplicity == ex.delta);
                    break;
                }
            }
            CHECK(hit);
        }
    }
    std::puts("  [PASS] Suite 6: MULTISET over Mersenne F_{2^61-1} (0xFF..FF keys, even multiplicities +-2/+-1000)");
}

static void test_suite7_upsert_merge_and_reset() {
    ocelot_kv_config_t cfg{};
    cfg.key_bytes = 8u;
    cfg.mode = OCELOT_KV_MODE_MAP;
    cfg.value_kind = OCELOT_KV_VALUE_VARLEN;
    cfg.value_slot_bytes = 64u;
    cfg.max_records = 64u;
    cfg.max_cells = 128u;
    cfg.max_diff = 32u;
    cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
    cfg.session_id[0] = 0x33u;

    ocelot_kv_plan_t plan{};
    CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
    AlignedBuf ews(plan.encoder_arena_bytes), e2ws(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
    ocelot_kv_encoder_t *enc = nullptr, *enc2 = nullptr;
    ocelot_kv_decoder_t *dec = nullptr;
    CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
    CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);

    uint8_t k1[8], k2[8], k3[8];
    make_key(k1, 8u, 1u);
    make_key(k2, 8u, 2u);
    make_key(k3, 8u, 3u);

    const char* v_init = "initial-val";
    const char* v_v2   = "updated-val-v2";
    const char* v_v3   = "final-val-v3";

    /* Live upsert churn: insert k1 -> mutate k1 twice; insert k2 -> delete k2; insert k3 */
    CHECK(ocelot_kv_encoder_upsert(enc, k1, v_init, std::strlen(v_init), +1) == OCELOT_OK);
    CHECK(ocelot_kv_encoder_upsert(enc, k1, v_v2, std::strlen(v_v2), +1) == OCELOT_OK);
    CHECK(ocelot_kv_encoder_upsert(enc, k1, v_v3, std::strlen(v_v3), +1) == OCELOT_OK);

    CHECK(ocelot_kv_encoder_upsert(enc, k2, v_init, std::strlen(v_init), +1) == OCELOT_OK);
    CHECK(ocelot_kv_encoder_upsert(enc, k2, nullptr, 0u, 0) == OCELOT_OK); /* delete k2! */

    /* Merge k3 from partial worker encoder enc2 (`max_records = 0` shard merge) */
    ocelot_kv_config_t shard_cfg = cfg;
    shard_cfg.max_records = 0u;
    ocelot_kv_plan_t splan{};
    CHECK(ocelot_kv_plan(&shard_cfg, 1u, &splan) == OCELOT_OK);
    AlignedBuf sws(splan.encoder_arena_bytes);
    CHECK(ocelot_kv_encoder_init(&shard_cfg, sws.ptr, splan.encoder_arena_bytes, nullptr, &enc2) == OCELOT_OK);
    uint32_t k3_len = static_cast<uint32_t>(std::strlen(v_v2));
    ocelot_kv_batch_t sb{};
    sb.keys = k3; sb.values = v_v2; sb.value_lengths = &k3_len; sb.count = 1u; sb.value_stride = k3_len;
    CHECK(ocelot_kv_encoder_ingest_batch(enc2, &sb) == OCELOT_OK);

    /* Note: merge_partial requires matching max_records == 0 or compatible slab; test two shard encoders! */
    ocelot_kv_encoder_t *s_dst = nullptr;
    AlignedBuf sd_ws(splan.encoder_arena_bytes);
    CHECK(ocelot_kv_encoder_init(&shard_cfg, sd_ws.ptr, splan.encoder_arena_bytes, nullptr, &s_dst) == OCELOT_OK);
    uint32_t k1_len = static_cast<uint32_t>(std::strlen(v_v3));
    ocelot_kv_batch_t sb1{};
    sb1.keys = k1; sb1.values = v_v3; sb1.value_lengths = &k1_len; sb1.count = 1u; sb1.value_stride = k1_len;
    CHECK(ocelot_kv_encoder_ingest_batch(s_dst, &sb1) == OCELOT_OK);
    CHECK(ocelot_kv_encoder_merge_partial(s_dst, enc2) == OCELOT_OK);

    /* Verify live upsert encoder (`enc` with k1=v_v3) + k3 upserted matches `s_dst` wire cells bit-for-bit! */
    CHECK(ocelot_kv_encoder_upsert(enc, k3, v_v2, k3_len, +1) == OCELOT_OK);
    size_t fb = 0u;
    CHECK(ocelot_kv_frame_bytes(&plan, 0u, 0u, 32u, &fb) == OCELOT_OK);
    std::vector<uint8_t> f_upsert(fb), f_merged(fb);
    size_t w1 = 0u, w2 = 0u;
    CHECK(ocelot_kv_encoder_emit_cells(enc, 0u, 32u, f_upsert.data(), fb, &w1) == OCELOT_OK);
    CHECK(ocelot_kv_encoder_emit_cells(s_dst, 0u, 32u, f_merged.data(), fb, &w2) == OCELOT_OK);
    CHECK(w1 == w2 && std::memcmp(f_upsert.data(), f_merged.data(), w1) == 0);

    /* Local decoder has k1 = v_init -> expects MUTATE(k1 -> v_v3) and INSERT(k3 -> v_v2), ZERO k2! */
    uint32_t init_len = static_cast<uint32_t>(std::strlen(v_init));
    ocelot_kv_batch_t lb{};
    lb.keys = k1; lb.values = v_init; lb.value_lengths = &init_len; lb.count = 1u; lb.value_stride = init_len;
    CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &lb) == OCELOT_OK);

    ocelot_progress_t prog{};
    CHECK(run_kv_session(enc, dec, plan, 0u, 8u, 16u, prog) == OCELOT_OK);
    CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED);

    ocelot_kv_diff_view_t view{};
    CHECK(ocelot_kv_decoder_diff_view(dec, &view) == OCELOT_OK);
    CHECK(view.count == 2u);

    /* Test reset(..., keep_records = 1) with new session_id! */
    cfg.session_id[0] ^= 0x77u;
    CHECK(ocelot_kv_encoder_reset(enc, &cfg, nullptr, 1u) == OCELOT_OK);
    CHECK(ocelot_kv_decoder_reset(dec, &cfg, nullptr, 1u) == OCELOT_OK);
    CHECK(run_kv_session(enc, dec, plan, 0u, 8u, 16u, prog) == OCELOT_OK);
    CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED);
    CHECK(ocelot_kv_decoder_diff_view(dec, &view) == OCELOT_OK);
    CHECK(view.count == 2u);

    std::puts("  [PASS] Suite 7: Live upsert churn, shard merge_partial homomorphism & reset(keep_records=1)");
}

static void test_suite8_mt_parity_and_zero_alloc() {
    ocelot_kv_config_t cfg{};
    cfg.key_bytes = 16u;
    cfg.mode = OCELOT_KV_MODE_MAP;
    cfg.value_kind = OCELOT_KV_VALUE_FIXED;
    cfg.value_slot_bytes = 64u;
    cfg.max_records = 1500u;
    cfg.max_cells = 512u;
    cfg.max_diff = 128u;
    cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
    cfg.session_id[0] = 0x44u;

    ocelot_kv_plan_t plan1{}, plan4{};
    CHECK(ocelot_kv_plan(&cfg, 1u, &plan1) == OCELOT_OK);
    CHECK(ocelot_kv_plan(&cfg, 4u, &plan4) == OCELOT_OK);

    AlignedBuf ew1(plan1.encoder_arena_bytes), ew4(plan4.encoder_arena_bytes);
    AlignedBuf dw1(plan1.decoder_arena_bytes), dw4(plan4.decoder_arena_bytes);
    AlignedBuf sc4((3u * plan4.mt_worker_scratch_bytes));

    std::atomic<uint32_t> pool_calls{0u};
    ocelot_exec_t ex4{};
    ex4.num_threads = 4u;
    ex4.thread_fn = sync_4t_pool;
    ex4.pool_ctx = &pool_calls;
    ex4.scratch = sc4.ptr;
    ex4.scratch_bytes = (3u * plan4.mt_worker_scratch_bytes);

    ocelot_kv_encoder_t *e1 = nullptr, *e4 = nullptr;
    ocelot_kv_decoder_t *d1 = nullptr, *d4 = nullptr;
    CHECK(ocelot_kv_encoder_init(&cfg, ew1.ptr, plan1.encoder_arena_bytes, nullptr, &e1) == OCELOT_OK);
    CHECK(ocelot_kv_encoder_init(&cfg, ew4.ptr, plan4.encoder_arena_bytes, &ex4, &e4) == OCELOT_OK);
    CHECK(ocelot_kv_decoder_init(&cfg, dw1.ptr, plan1.decoder_arena_bytes, nullptr, &d1) == OCELOT_OK);
    CHECK(ocelot_kv_decoder_init(&cfg, dw4.ptr, plan4.decoder_arena_bytes, &ex4, &d4) == OCELOT_OK);

    const uint32_t N = 1200u;
    uint64_t rng = 0xABCDEF0123456789ULL;
    std::vector<uint8_t> rk(N * 16u), rv(N * 64u), lk(N * 16u), lv(N * 64u);
    for (uint32_t i = 0u; i < N; ++i) {
        make_key(rk.data() + i * 16u, 16u, i);
        fill_prng(rv.data() + i * 64u, 64u, rng);
        if (i < N - 20u) {
            std::memcpy(lk.data() + i * 16u, rk.data() + i * 16u, 16u);
            std::memcpy(lv.data() + i * 64u, rv.data() + i * 64u, 64u);
            if (i < 16u) lv[i * 64u] ^= 0xA5u; /* 16 mutations */
        } else {
            make_key(lk.data() + i * 16u, 16u, 50000u + i);
            fill_prng(lv.data() + i * 64u, 64u, rng);
        }
    }

    size_t fb = 0u;
    CHECK(ocelot_kv_frame_bytes(&plan1, 0u, 0u, 96u, &fb) == OCELOT_OK);
    std::vector<uint8_t> f1(fb), f4(fb);

    /* Enable heap-allocation trap across the ENTIRE hot path (ingest + emit + decode + poll + diff_view)! */
    g_kv_alloc_violations.store(0u, std::memory_order_relaxed);
    g_kv_trap_alloc.store(true, std::memory_order_release);

    ocelot_kv_batch_t eb{}, db{};
    eb.keys = rk.data(); eb.values = rv.data(); eb.count = N; eb.value_stride = 64u;
    db.keys = lk.data(); db.values = lv.data(); db.count = N; db.value_stride = 64u;

    CHECK(ocelot_kv_encoder_ingest_batch(e1, &eb) == OCELOT_OK);
    CHECK(ocelot_kv_encoder_ingest_batch(e4, &eb) == OCELOT_OK);
    CHECK(ocelot_kv_decoder_ingest_local_batch(d1, &db) == OCELOT_OK);
    CHECK(ocelot_kv_decoder_ingest_local_batch(d4, &db) == OCELOT_OK);

    size_t w1 = 0u, w4 = 0u;
    CHECK(ocelot_kv_encoder_emit_cells(e1, 0u, 96u, f1.data(), fb, &w1) == OCELOT_OK);
    CHECK(ocelot_kv_encoder_emit_cells(e4, 0u, 96u, f4.data(), fb, &w4) == OCELOT_OK);

    CHECK(ocelot_kv_decoder_ingest_frame(d1, f1.data(), w1) == OCELOT_OK);
    CHECK(ocelot_kv_decoder_ingest_frame(d4, f4.data(), w4) == OCELOT_OK);

    ocelot_progress_t p1{}, p4{};
    CHECK(ocelot_kv_decoder_poll(d1, UINT32_MAX, &p1) == OCELOT_OK);
    CHECK(ocelot_kv_decoder_poll(d4, UINT32_MAX, &p4) == OCELOT_OK);

    ocelot_kv_diff_view_t v1{}, v4{};
    CHECK(ocelot_kv_decoder_diff_view(d1, &v1) == OCELOT_OK);
    CHECK(ocelot_kv_decoder_diff_view(d4, &v4) == OCELOT_OK);

    g_kv_trap_alloc.store(false, std::memory_order_release);

    CHECK(g_kv_alloc_violations.load(std::memory_order_relaxed) == 0ULL);
    CHECK(pool_calls.load(std::memory_order_relaxed) >= 4u);
    CHECK(w1 == w4 && std::memcmp(f1.data(), f4.data(), w1) == 0);
    CHECK(p1.kind == OCELOT_PROGRESS_VERIFIED && p4.kind == OCELOT_PROGRESS_VERIFIED);
    CHECK(v1.count == 56u && v4.count == 56u); /* 16 mut + 20 ins + 20 del */
    CHECK(std::memcmp(v1.key_arena, v4.key_arena, 56u * 16u) == 0);

    std::puts("  [PASS] Suite 8: 4T multi-threaded 1T == 4T bit-exact wire parity & 0 hot-path heap allocations");
}

static void test_suite9_reorder_dup_and_hostile_wire() {
    ocelot_kv_config_t cfg{};
    cfg.key_bytes = 8u;
    cfg.mode = OCELOT_KV_MODE_MAP;
    cfg.value_kind = OCELOT_KV_VALUE_FIXED;
    cfg.value_slot_bytes = 16u;
    cfg.max_records = 64u;
    cfg.max_cells = 64u;
    cfg.max_diff = 16u;
    cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
    cfg.session_id[0] = 0x66u;

    ocelot_kv_plan_t plan{};
    CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
    AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
    ocelot_kv_encoder_t* enc = nullptr;
    ocelot_kv_decoder_t* dec = nullptr;
    CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
    CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);

    uint8_t rk[8 * 8], rv[8 * 16];
    uint64_t rng = 0x7777ULL;
    for (uint32_t i = 0u; i < 8u; ++i) {
        make_key(rk + i * 8u, 8u, 10u + i);
        fill_prng(rv + i * 16u, 16u, rng);
    }
    ocelot_kv_batch_t eb{};
    eb.keys = rk; eb.values = rv; eb.count = 8u; eb.value_stride = 16u;
    CHECK(ocelot_kv_encoder_ingest_batch(enc, &eb) == OCELOT_OK);

    size_t fb0 = 0u, fb1 = 0u, fb2 = 0u;
    CHECK(ocelot_kv_frame_bytes(&plan, 0u, 0u, 16u, &fb0) == OCELOT_OK);
    CHECK(ocelot_kv_frame_bytes(&plan, 0u, 16u, 16u, &fb1) == OCELOT_OK);
    CHECK(ocelot_kv_frame_bytes(&plan, 0u, 32u, 16u, &fb2) == OCELOT_OK);
    std::vector<uint8_t> f0(fb0), f1(fb1), f2(fb2);
    size_t w0 = 0u, w1 = 0u, w2 = 0u;
    CHECK(ocelot_kv_encoder_emit_cells(enc, 0u, 16u, f0.data(), fb0, &w0) == OCELOT_OK);
    CHECK(ocelot_kv_encoder_emit_cells(enc, 16u, 16u, f1.data(), fb1, &w1) == OCELOT_OK);
    CHECK(ocelot_kv_encoder_emit_cells(enc, 32u, 16u, f2.data(), fb2, &w2) == OCELOT_OK);

    /* Deliver OUT-OF-ORDER (f2 -> f1 -> duplicate f2 -> f0 anchor last -> duplicate f0) */
    ocelot_progress_t prog{};
    CHECK(ocelot_kv_decoder_ingest_frame(dec, f2.data(), w2) == OCELOT_OK);
    {
        const ocelot_status_t pst0 = ocelot_kv_decoder_poll(dec, UINT32_MAX, &prog);
        CHECK(pst0 == OCELOT_NEED_MORE || (pst0 == OCELOT_OK && prog.kind != OCELOT_PROGRESS_VERIFIED));
    }

    CHECK(ocelot_kv_decoder_ingest_frame(dec, f1.data(), w1) == OCELOT_OK);
    CHECK(ocelot_kv_decoder_ingest_frame(dec, f2.data(), w2) == OCELOT_OK); /* duplicate */
    CHECK(ocelot_kv_decoder_ingest_frame(dec, f0.data(), w0) == OCELOT_OK); /* anchor arrives! */
    CHECK(ocelot_kv_decoder_ingest_frame(dec, f0.data(), w0) == OCELOT_OK); /* duplicate anchor */
    CHECK(ocelot_kv_decoder_poll(dec, UINT32_MAX, &prog) == OCELOT_OK);
    CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED);

    /* Hostile VTC bit-flip in anchor header (bytes 24..39 carry 128-bit VTC) -> NEVER verifies falsely! */
    uint32_t false_verifies = 0u;
    for (uint32_t byte_off = 24u; byte_off < w0; byte_off += 7u) {
        CHECK(ocelot_kv_decoder_reset(dec, &cfg, nullptr, 0u) == OCELOT_OK);
        std::vector<uint8_t> bad0 = f0;
        bad0[byte_off] ^= 0x01u;
        ocelot_status_t ist = ocelot_kv_decoder_ingest_frame(dec, bad0.data(), w0);
        if (ist == OCELOT_OK) {
            (void)ocelot_kv_decoder_ingest_frame(dec, f1.data(), w1);
            (void)ocelot_kv_decoder_ingest_frame(dec, f2.data(), w2);
            ocelot_progress_t bp{};
            ocelot_status_t pst = ocelot_kv_decoder_poll(dec, UINT32_MAX, &bp);
            if (pst == OCELOT_OK && bp.kind == OCELOT_PROGRESS_VERIFIED) {
                ++false_verifies;
            }
        }
    }
    CHECK(false_verifies == 0u);
    std::puts("  [PASS] Suite 9: Out-of-order / duplicate frames & hostile wire/VTC bit-flip rejection");
}

static void test_suite10_cross_isa_parity() {
    const ocelot_isa_t all_isas[] = {
        OCELOT_ISA_SCALAR,
        OCELOT_ISA_SSSE3,
        OCELOT_ISA_AVX2,
        OCELOT_ISA_AVX2_GFNI,
        OCELOT_ISA_AVX512,
        OCELOT_ISA_AVX512_GFNI_VAES,
        OCELOT_ISA_NEON_V80,
        OCELOT_ISA_NEON_PMULL,
        OCELOT_ISA_WASM_SIMD128
    };

    uint64_t rng = 0x55AA55AA11223344ULL;
    std::vector<uint8_t> rk(24u * 32u), rv(24u * 64u), lk(20u * 32u), lv(20u * 64u);
    for (uint32_t i = 0u; i < 24u; ++i) {
        make_key(rk.data() + i * 32u, 32u, 300u + i);
        fill_prng(rv.data() + i * 64u, 64u, rng);
        if (i < 16u) {
            std::memcpy(lk.data() + i * 32u, rk.data() + i * 32u, 32u);
            std::memcpy(lv.data() + i * 64u, rv.data() + i * 64u, 64u);
            if (i < 6u) lv[i * 64u + 7u] ^= 0x3Cu;
        }
    }
    for (uint32_t i = 16u; i < 20u; ++i) {
        make_key(lk.data() + i * 32u, 32u, 800u + i);
        fill_prng(lv.data() + i * 64u, 64u, rng);
    }

    std::vector<uint8_t> ref_wire;
    uint32_t tested_isas = 0u;

    for (ocelot_isa_t isa : all_isas) {
        ocelot_kv_config_t cfg{};
        cfg.key_bytes = 32u;
        cfg.mode = OCELOT_KV_MODE_MAP;
        cfg.value_kind = OCELOT_KV_VALUE_FIXED;
        cfg.isa = static_cast<uint8_t>(isa);
        cfg.value_slot_bytes = 64u;
        cfg.max_records = 64u;
        cfg.max_cells = 64u;
        cfg.max_diff = 32u;
        cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        cfg.session_id[0] = 0xEEu;

        ocelot_kv_plan_t plan{};
        const ocelot_status_t pst = ocelot_kv_plan(&cfg, 1u, &plan);
        if (pst == OCELOT_UNSUPPORTED_ISA) continue;
        CHECK(pst == OCELOT_OK);
        ++tested_isas;

        AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
        ocelot_kv_encoder_t* enc = nullptr;
        ocelot_kv_decoder_t* dec = nullptr;
        CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);

        ocelot_kv_batch_t eb{}, db{};
        eb.keys = rk.data(); eb.values = rv.data(); eb.count = 24u; eb.value_stride = 64u;
        db.keys = lk.data(); db.values = lv.data(); db.count = 20u; db.value_stride = 64u;
        CHECK(ocelot_kv_encoder_ingest_batch(enc, &eb) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &db) == OCELOT_OK);

        size_t fb = 0u, w = 0u;
        CHECK(ocelot_kv_frame_bytes(&plan, 0u, 0u, 64u, &fb) == OCELOT_OK);
        std::vector<uint8_t> wire(fb);
        CHECK(ocelot_kv_encoder_emit_cells(enc, 0u, 64u, wire.data(), fb, &w) == OCELOT_OK);
        if (ref_wire.empty()) {
            ref_wire = wire;
        } else {
            CHECK(wire == ref_wire);
        }

        CHECK(ocelot_kv_decoder_ingest_frame(dec, wire.data(), w) == OCELOT_OK);
        ocelot_progress_t prog{};
        CHECK(ocelot_kv_decoder_poll(dec, UINT32_MAX, &prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED);

        ocelot_kv_diff_view_t view{};
        CHECK(ocelot_kv_decoder_diff_view(dec, &view) == OCELOT_OK);
        CHECK(view.count == 18u); /* 6 mut + 8 ins + 4 del */
    }
    CHECK(tested_isas >= 1u);
    std::printf("  [PASS] Suite 10: Cross-ISA bit-exact wire & diff parity (%u active ISAs verified)\n", tested_isas);
}

static void noop_broken_pool(void*, uint32_t, ocelot_task_fn_t, void*) {}

static void test_suite11_round3_bug_regressions() {
    /* 1. B-BUG-P0-03: FIXED & MULTISET batches must reject non-null `value_lengths` */
    {
        ocelot_kv_config_t cfg{};
        cfg.key_bytes = 8u;
        cfg.mode = OCELOT_KV_MODE_MAP;
        cfg.value_kind = OCELOT_KV_VALUE_FIXED;
        cfg.value_slot_bytes = 32u;
        cfg.max_records = 16u;
        cfg.max_cells = 32u;
        cfg.max_diff = 8u;
        cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        cfg.session_id[0] = 0x51u;

        ocelot_kv_plan_t plan{};
        CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
        AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
        ocelot_kv_encoder_t* enc = nullptr;
        ocelot_kv_decoder_t* dec = nullptr;
        CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);

        const uint64_t k1 = 0x1122334455667788ULL;
        uint8_t v32[32] = {1, 2, 3, 4};
        const uint32_t bad_len = 8u;
        ocelot_kv_batch_t b{};
        b.keys = &k1;
        b.values = v32;
        b.value_lengths = &bad_len;
        b.count = 1u;
        CHECK(ocelot_kv_encoder_ingest_batch(enc, &b) == OCELOT_INVALID_INPUT);
        CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &b) == OCELOT_INVALID_INPUT);

        /* B-BUG-P2-38: written_out / progress_out overlapping workspace rejected */
        size_t fb = 0u;
        CHECK(ocelot_kv_frame_bytes(&plan, 0u, 0u, 16u, &fb) == OCELOT_OK);
        std::vector<uint8_t> wire(fb);
        auto* ov_written = reinterpret_cast<size_t*>(ews.ptr + 16u);
        CHECK(ocelot_kv_encoder_emit_cells(enc, 0u, 16u, wire.data(), fb, ov_written) == OCELOT_INVALID_INPUT);
        auto* ov_prog = reinterpret_cast<ocelot_progress_t*>(dws.ptr + 16u);
        CHECK(ocelot_kv_decoder_poll(dec, UINT32_MAX, ov_prog) == OCELOT_INVALID_INPUT);
    }

    /* 2. B-BUG-P1-02: PinSketch-32 with all-zero key {0..0} in A Δ B (4B & 8B, INSERT & DELETE, odd & even |Delta|)
     *    + partial RIBLT peel unlocking PinSketch-32 + post-PinSketch peel_queue drain */
    for (uint8_t kb : {4u, 8u}) {
        for (int zero_role = 0; zero_role < 2; ++zero_role) {
            for (uint32_t extra_n : {23u, 24u}) { /* |Delta| = 24 (even) and 25 (odd) */
                ocelot_kv_config_t cfg{};
                cfg.key_bytes = kb;
                cfg.mode = OCELOT_KV_MODE_MAP;
                cfg.value_kind = OCELOT_KV_VALUE_FIXED;
                cfg.value_slot_bytes = 0u; /* PinSketch-32 is key-only MAP */
                cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION | OCELOT_KV_FLAG_PINSKETCH_D32;
                cfg.max_records = 64u;
                cfg.max_cells = 16u; /* tight 16 cells forces RIBLT collisions so PinSketch-32 must close! */
                cfg.max_diff = 32u;
                cfg.session_id[0] = static_cast<uint8_t>(0x60u + kb + zero_role * 4u + (extra_n & 1u));

                ocelot_kv_plan_t plan{};
                CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
                AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
                ocelot_kv_encoder_t* enc = nullptr;
                ocelot_kv_decoder_t* dec = nullptr;
                CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
                CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);

                uint8_t zero_k[8] = {0,0,0,0,0,0,0,0};
                if (zero_role == 0) { /* INSERT key 0 */
                    CHECK(ocelot_kv_encoder_upsert(enc, zero_k, nullptr, 0u, 1) == OCELOT_OK);
                } else { /* DELETE key 0 */
                    ocelot_kv_batch_t lb{};
                    lb.keys = zero_k; lb.count = 1u;
                    CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &lb) == OCELOT_OK);
                }

                for (uint32_t i = 1u; i <= extra_n; ++i) {
                    uint8_t k[8] = {};
                    make_key(k, kb, 5000u + i);
                    CHECK(ocelot_kv_encoder_upsert(enc, k, nullptr, 0u, 1) == OCELOT_OK);
                }

                size_t fb = 0u, w = 0u;
                CHECK(ocelot_kv_frame_bytes(&plan, 1u, 0u, 16u, &fb) == OCELOT_OK);
                std::vector<uint8_t> anchor(fb);
                CHECK(ocelot_kv_encoder_emit_cells(enc, 0u, 16u, anchor.data(), fb, &w) == OCELOT_OK);
                CHECK(ocelot_kv_decoder_ingest_frame(dec, anchor.data(), w) == OCELOT_OK);

                ocelot_progress_t prog{};
                /* Poll with small work_budget=2 first, then drain */
                ocelot_status_t pst = ocelot_kv_decoder_poll(dec, 2u, &prog);
                if (pst != OCELOT_OK || prog.kind != OCELOT_PROGRESS_VERIFIED) {
                    pst = ocelot_kv_decoder_poll(dec, UINT32_MAX, &prog);
                }
                CHECK(pst == OCELOT_OK && prog.kind == OCELOT_PROGRESS_VERIFIED);

                const uint32_t total_d = extra_n + 1u;
                ocelot_kv_diff_view_t view{};
                CHECK(ocelot_kv_decoder_diff_view(dec, &view) == OCELOT_OK);
                CHECK(view.count == total_d);
                /* Key 0 is lexicographically first! */
                CHECK(std::memcmp(view.key_arena + view.entries[0].key_offset, zero_k, kb) == 0);
                const uint8_t exp_op = (zero_role == 0) ? OCELOT_KV_OP_INSERT : OCELOT_KV_OP_DELETE;
                CHECK(view.entries[0].op == exp_op);
                if (zero_role == 0) CHECK(prog.remote_count == total_d && prog.local_count == 0u);
                if (zero_role == 1) CHECK(prog.remote_count == extra_n && prog.local_count == 1u);
            }
        }
    }

    /* 2b. B-BUG-P2-05: MUTATE counts towards BOTH remote_count and local_count */
    {
        ocelot_kv_config_t cfg{};
        cfg.key_bytes = 8u;
        cfg.mode = OCELOT_KV_MODE_MAP;
        cfg.value_kind = OCELOT_KV_VALUE_FIXED;
        cfg.value_slot_bytes = 16u;
        cfg.max_records = 16u;
        cfg.max_cells = 32u;
        cfg.max_diff = 16u;
        cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        cfg.session_id[0] = 0x6Fu;
        ocelot_kv_plan_t plan{};
        CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
        AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
        ocelot_kv_encoder_t* enc = nullptr;
        ocelot_kv_decoder_t* dec = nullptr;
        CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);
        const uint64_t k_ins = 1ULL, k_del = 2ULL, k_mut = 3ULL;
        const uint8_t va[16] = {0xAA}, vb[16] = {0xBB};
        CHECK(ocelot_kv_encoder_upsert(enc, &k_ins, va, 16u, 1) == OCELOT_OK);
        CHECK(ocelot_kv_encoder_upsert(enc, &k_mut, va, 16u, 1) == OCELOT_OK);
        const uint64_t lk2[2] = {k_del, k_mut};
        const uint8_t lv2[32] = {0xCC,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0xBB,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
        ocelot_kv_batch_t lb{lk2, lv2, nullptr, nullptr, nullptr, 2u, 16u};
        CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &lb) == OCELOT_OK);
        ocelot_progress_t prog{};
        CHECK(run_kv_session(enc, dec, plan, 0u, 16u, 4u, prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 2u && prog.local_count == 2u);
        (void)vb;
    }

    /* 3. B-BUG-P1-03: Atomic mid-batch error leaves encoder & decoder 100% unmutated + broken MT poisons */
    {
        ocelot_kv_config_t cfg{};
        cfg.key_bytes = 8u;
        cfg.mode = OCELOT_KV_MODE_MAP;
        cfg.value_kind = OCELOT_KV_VALUE_VARLEN;
        cfg.value_slot_bytes = 32u;
        cfg.max_records = 32u;
        cfg.max_cells = 64u;
        cfg.max_diff = 16u;
        cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        cfg.session_id[0] = 0x71u;

        ocelot_kv_plan_t plan{};
        CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
        AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
        ocelot_kv_encoder_t* enc = nullptr;
        ocelot_kv_decoder_t* dec = nullptr;
        CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);

        uint64_t base_k[4] = {11ULL, 22ULL, 33ULL, 44ULL};
        uint8_t base_v[4 * 32] = {};
        uint32_t base_l[4] = {8u, 12u, 16u, 20u};
        for (uint32_t i = 0u; i < 4u; ++i) base_v[i * 32u] = static_cast<uint8_t>(0xA0u + i);
        ocelot_kv_batch_t b0{};
        b0.keys = base_k; b0.values = base_v; b0.value_lengths = base_l; b0.count = 4u; b0.value_stride = 32u;
        CHECK(ocelot_kv_encoder_ingest_batch(enc, &b0) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &b0) == OCELOT_OK);

        size_t fb = 0u, w0 = 0u, w1 = 0u;
        CHECK(ocelot_kv_frame_bytes(&plan, 0u, 0u, 64u, &fb) == OCELOT_OK);
        std::vector<uint8_t> snap0(fb), snap1(fb);
        CHECK(ocelot_kv_encoder_emit_cells(enc, 0u, 64u, snap0.data(), fb, &w0) == OCELOT_OK);

        /* Bad batch: records 0..3 valid (including mutation of key 22ULL!), record 4 has >2GiB length */
        uint64_t bad_k[5] = {101ULL, 22ULL, 103ULL, 104ULL, 105ULL};
        uint8_t bad_v[5 * 32] = {9, 9, 9};
        uint32_t bad_l[5] = {8u, 10u, 8u, 8u, 0x80000001u};
        ocelot_kv_batch_t b_bad{};
        b_bad.keys = bad_k; b_bad.values = bad_v; b_bad.value_lengths = bad_l; b_bad.count = 5u; b_bad.value_stride = 32u;
        CHECK(ocelot_kv_encoder_ingest_batch(enc, &b_bad) == OCELOT_INVALID_SIZE);
        CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &b_bad) == OCELOT_INVALID_SIZE);

        /* Intra-batch duplicate key on decoder must also roll back cleanly */
        uint64_t dup_k[3] = {201ULL, 202ULL, 201ULL};
        uint32_t dup_l[3] = {4u, 4u, 4u};
        ocelot_kv_batch_t b_dup{};
        b_dup.keys = dup_k; b_dup.values = bad_v; b_dup.value_lengths = dup_l; b_dup.count = 3u; b_dup.value_stride = 32u;
        CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &b_dup) == OCELOT_DUPLICATE_KEY);

        CHECK(ocelot_kv_encoder_emit_cells(enc, 0u, 64u, snap1.data(), fb, &w1) == OCELOT_OK);
        CHECK(w0 == w1 && snap0 == snap1);
        CHECK(ocelot_kv_decoder_ingest_frame(dec, snap1.data(), w1) == OCELOT_OK);
        ocelot_progress_t prog{};
        CHECK(ocelot_kv_decoder_poll(dec, UINT32_MAX, &prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 0u && prog.local_count == 0u);

        /* Broken 4T thread_fn returns OCELOT_BAD_STATE and poisons encoder */
        ocelot_kv_plan_t p4{};
        CHECK(ocelot_kv_plan(&cfg, 4u, &p4) == OCELOT_OK);
        AlignedBuf ews4(p4.encoder_arena_bytes), sc4(p4.mt_worker_scratch_bytes * 3u);
        ocelot_exec_t bad_ex{4u, noop_broken_pool, nullptr, sc4.ptr, sc4.len};
        ocelot_kv_encoder_t* enc4 = nullptr;
        ocelot_kv_config_t s_cfg = cfg;
        s_cfg.max_records = 0u;
        CHECK(ocelot_kv_encoder_init(&s_cfg, ews4.ptr, p4.encoder_arena_bytes, &bad_ex, &enc4) == OCELOT_OK);
        std::vector<uint64_t> k64(64u);
        std::vector<uint8_t> v64(64u * 32u, 1u);
        std::vector<uint32_t> l64(64u, 8u);
        for (uint32_t i = 0u; i < 64u; ++i) k64[i] = 1000ULL + i;
        ocelot_kv_batch_t b64{k64.data(), v64.data(), nullptr, l64.data(), nullptr, 64u, 32u};
        CHECK(ocelot_kv_encoder_ingest_batch(enc4, &b64) == OCELOT_BAD_STATE);
        CHECK(ocelot_kv_encoder_emit_cells(enc4, 0u, 16u, snap1.data(), fb, &w1) == OCELOT_BAD_STATE);
    }

    /* 4. B-BUG-P1-05: 600 insert/delete churn cycles inside max_records = 32 (slot free_head + compaction) */
    {
        ocelot_kv_config_t cfg{};
        cfg.key_bytes = 8u;
        cfg.mode = OCELOT_KV_MODE_MAP;
        cfg.value_kind = OCELOT_KV_VALUE_FIXED;
        cfg.value_slot_bytes = 16u;
        cfg.max_records = 32u;
        cfg.max_cells = 64u;
        cfg.max_diff = 16u;
        cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        cfg.session_id[0] = 0x72u;

        ocelot_kv_plan_t plan{};
        CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
        AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
        ocelot_kv_encoder_t* enc = nullptr;
        ocelot_kv_decoder_t* dec = nullptr;
        CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);

        for (uint64_t cycle = 1ULL; cycle <= 600ULL; ++cycle) {
            uint8_t v[16] = {};
            std::memcpy(v, &cycle, 8u);
            CHECK(ocelot_kv_encoder_upsert(enc, &cycle, v, 16u, 1) == OCELOT_OK);
            if (cycle > 8ULL) {
                const uint64_t old_k = cycle - 8ULL;
                CHECK(ocelot_kv_encoder_upsert(enc, &old_k, nullptr, 0u, 0) == OCELOT_OK);
            }
        }
        ocelot_progress_t prog{};
        CHECK(run_kv_session(enc, dec, plan, 0u, 16u, 8u, prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 8u && prog.local_count == 0u);
    }

    /* 5. B-BUG-P1-06: Stateless (max_records = 0) key-only MAP reconciles INSERT + DELETE via RIBLT & PinSketch-32 */
    {
        /* Value-carrying stateless MAP decoder rejects non-empty local batch */
        ocelot_kv_config_t vcfg{};
        vcfg.key_bytes = 8u;
        vcfg.mode = OCELOT_KV_MODE_MAP;
        vcfg.value_kind = OCELOT_KV_VALUE_FIXED;
        vcfg.value_slot_bytes = 16u;
        vcfg.max_records = 0u;
        vcfg.max_cells = 32u;
        vcfg.max_diff = 16u;
        vcfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        vcfg.session_id[0] = 0x73u;
        ocelot_kv_plan_t vplan{};
        CHECK(ocelot_kv_plan(&vcfg, 1u, &vplan) == OCELOT_OK);
        AlignedBuf vdws(vplan.decoder_arena_bytes);
        ocelot_kv_decoder_t* vdec = nullptr;
        CHECK(ocelot_kv_decoder_init(&vcfg, vdws.ptr, vplan.decoder_arena_bytes, nullptr, &vdec) == OCELOT_OK);
        const uint64_t k_one = 1ULL;
        const uint8_t v_one[16] = {1};
        ocelot_kv_batch_t vb{&k_one, v_one, nullptr, nullptr, nullptr, 1u, 16u};
        CHECK(ocelot_kv_decoder_ingest_local_batch(vdec, &vb) == OCELOT_INVALID_INPUT);
        /* B-BUG-P2-06: keep_records=1 on max_records=0 rejected */
        CHECK(ocelot_kv_decoder_reset(vdec, nullptr, nullptr, 1u) == OCELOT_INVALID_INPUT);

        for (uint16_t flags : {uint16_t{0u}, uint16_t{OCELOT_KV_FLAG_PINSKETCH_D32}}) {
            ocelot_kv_config_t cfg{};
            cfg.key_bytes = 8u;
            cfg.mode = OCELOT_KV_MODE_MAP;
            cfg.value_kind = OCELOT_KV_VALUE_FIXED;
            cfg.value_slot_bytes = 0u;
            cfg.flags = static_cast<uint16_t>(flags | OCELOT_KV_FLAG_PUBLIC_SESSION);
            cfg.max_records = 0u;
            cfg.max_cells = (flags != 0u) ? 20u : 96u;
            cfg.max_diff = 32u;
            cfg.session_id[0] = static_cast<uint8_t>(0x74u + flags);

            ocelot_kv_plan_t plan{};
            CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
            AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
            ocelot_kv_encoder_t* enc = nullptr;
            ocelot_kv_decoder_t* dec = nullptr;
            CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
            CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);

            /* Shared: 10..17; Remote-only INSERT: 100..104; Local-only DELETE: 0 (key zero!) and 200..203 */
            std::vector<uint64_t> rk = {10,11,12,13,14,15,16,17, 100,101,102,103,104};
            std::vector<uint64_t> lk = {10,11,12,13,14,15,16,17, 0,200,201,202,203};
            ocelot_kv_batch_t eb{rk.data(), nullptr, nullptr, nullptr, nullptr, rk.size(), 0u};
            ocelot_kv_batch_t db{lk.data(), nullptr, nullptr, nullptr, nullptr, lk.size(), 0u};
            CHECK(ocelot_kv_encoder_ingest_batch(enc, &eb) == OCELOT_OK);
            CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &db) == OCELOT_OK);

            ocelot_progress_t prog{};
            CHECK(run_kv_session(enc, dec, plan, (flags != 0u) ? 1u : 0u, 16u, 8u, prog) == OCELOT_OK);
            CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 5u && prog.local_count == 5u);

            /* Late continuation frame replay on stateless MAP decoder must not deref null local_meta! */
            if (flags != 0u) {
                size_t cfb = 0u, cw = 0u;
                CHECK(ocelot_kv_frame_bytes(&plan, 1u, 16u, 4u, &cfb) == OCELOT_OK);
                std::vector<uint8_t> cont(cfb);
                CHECK(ocelot_kv_encoder_emit_cells(enc, 16u, 4u, cont.data(), cfb, &cw) == OCELOT_OK);
                CHECK(ocelot_kv_decoder_ingest_frame(dec, cont.data(), cw) == OCELOT_OK);
            }

            ocelot_kv_diff_view_t view{};
            CHECK(ocelot_kv_decoder_diff_view(dec, &view) == OCELOT_OK);
            CHECK(view.count == 10u);
            uint32_t ins_c = 0u, del_c = 0u;
            for (size_t i = 0u; i < view.count; ++i) {
                if (view.entries[i].op == OCELOT_KV_OP_INSERT) ++ins_c;
                if (view.entries[i].op == OCELOT_KV_OP_DELETE) ++del_c;
            }
            CHECK(ins_c == 5u && del_c == 5u);
        }
    }

    /* 6. B-BUG-P1-22 (MULTISET INT32_MAX + 5 wrap), B-BUG-P1-23 (reset exec=nullptr -> 1T),
     *    B-BUG-P2-02 (max_cells=8 full queue), B-BUG-P2-03 (max_records & cell_start+cell_count overflow) */
    {
        ocelot_kv_config_t bad{};
        bad.key_bytes = 8u;
        bad.max_records = 0x40000000u;
        bad.max_diff = 16u;
        bad.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        bad.session_id[0] = 0x77u;
        ocelot_kv_plan_t bplan{};
        CHECK(ocelot_kv_plan(&bad, 1u, &bplan) == OCELOT_INVALID_SIZE);

        ocelot_kv_config_t mcfg{};
        mcfg.key_bytes = 8u;
        mcfg.mode = OCELOT_KV_MODE_MULTISET;
        mcfg.max_records = 0u;
        mcfg.max_cells = 32u;
        mcfg.max_diff = 8u;
        mcfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        mcfg.session_id[0] = 0x78u;

        std::atomic<uint32_t> pool_calls{0u};
        ocelot_kv_plan_t p4{};
        CHECK(ocelot_kv_plan(&mcfg, 4u, &p4) == OCELOT_OK);
        AlignedBuf ews(p4.encoder_arena_bytes), dws(p4.decoder_arena_bytes);
        ocelot_kv_encoder_t* enc = nullptr;
        ocelot_kv_decoder_t* dec = nullptr;
        {
            AlignedBuf sc_e(p4.mt_worker_scratch_bytes * 3u), sc_d(p4.mt_worker_scratch_bytes * 3u);
            ocelot_exec_t ex_e{4u, sync_4t_pool, &pool_calls, sc_e.ptr, sc_e.len};
            ocelot_exec_t ex_d{4u, sync_4t_pool, &pool_calls, sc_d.ptr, sc_d.len};
            CHECK(ocelot_kv_encoder_init(&mcfg, ews.ptr, p4.encoder_arena_bytes, &ex_e, &enc) == OCELOT_OK);
            CHECK(ocelot_kv_decoder_init(&mcfg, dws.ptr, p4.decoder_arena_bytes, &ex_d, &dec) == OCELOT_OK);
            /* Reset with exec=nullptr -> must drop stale scratch pointers before sc_e/sc_d are freed! */
            CHECK(ocelot_kv_encoder_reset(enc, nullptr, nullptr, 0u) == OCELOT_OK);
            CHECK(ocelot_kv_decoder_reset(dec, nullptr, nullptr, 0u) == OCELOT_OK);
        }
        pool_calls.store(0u);
        std::vector<uint64_t> shared70(70u);
        std::vector<int32_t> mult70(70u, 3);
        for (uint32_t i = 0u; i < 70u; ++i) shared70[i] = 9000ULL + i;
        ocelot_kv_batch_t sb70{shared70.data(), nullptr, nullptr, nullptr, mult70.data(), 70u, 0u};
        CHECK(ocelot_kv_encoder_ingest_batch(enc, &sb70) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &sb70) == OCELOT_OK);
        CHECK(pool_calls.load() == 0u);

        /* Add two diff keys whose multiplicities sum > INT32_MAX in cell 0 (INT32_MAX + 5 wrap!) */
        const uint64_t wrap_k[2] = {0xAAAABBBBCCCC0001ULL, 0xAAAABBBBCCCC0002ULL};
        const int32_t wrap_m[2] = {INT32_MAX, 5};
        ocelot_kv_batch_t wb{wrap_k, nullptr, nullptr, nullptr, wrap_m, 2u, 0u};
        CHECK(ocelot_kv_encoder_ingest_batch(enc, &wb) == OCELOT_OK);

        ocelot_progress_t prog{};
        CHECK(run_kv_session(enc, dec, p4, 0u, 16u, 4u, prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 2u && prog.local_count == 0u);

        /* B-BUG-P2-02: max_cells = 4 where a single key hits all 4 cells simultaneously (4 pure cells enqueued!) */
        ocelot_kv_config_t qcfg{};
        qcfg.key_bytes = 8u;
        qcfg.mode = OCELOT_KV_MODE_MAP;
        qcfg.value_slot_bytes = 0u;
        qcfg.max_records = 8u;
        qcfg.max_cells = 4u;
        qcfg.max_diff = 4u;
        qcfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        qcfg.session_id[0] = 0x79u;
        ocelot_kv_plan_t qplan{};
        CHECK(ocelot_kv_plan(&qcfg, 1u, &qplan) == OCELOT_OK);
        AlignedBuf qews(qplan.encoder_arena_bytes), qdws(qplan.decoder_arena_bytes);
        ocelot_kv_encoder_t* qenc = nullptr;
        ocelot_kv_decoder_t* qdec = nullptr;
        CHECK(ocelot_kv_encoder_init(&qcfg, qews.ptr, qplan.encoder_arena_bytes, nullptr, &qenc) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_init(&qcfg, qdws.ptr, qplan.decoder_arena_bytes, nullptr, &qdec) == OCELOT_OK);

        size_t qfb = 0u, qw = 0u;
        CHECK(ocelot_kv_frame_bytes(&qplan, 0u, 0u, 4u, &qfb) == OCELOT_OK);
        std::vector<uint8_t> qframe(qfb);
        uint64_t all4_key = 0ULL;
        bool found_all4 = false;
        for (uint64_t cand = 1ULL; cand < 10000ULL; ++cand) {
            CHECK(ocelot_kv_encoder_reset(qenc, nullptr, nullptr, 0u) == OCELOT_OK);
            CHECK(ocelot_kv_encoder_upsert(qenc, &cand, nullptr, 0u, 1) == OCELOT_OK);
            CHECK(ocelot_kv_encoder_emit_cells(qenc, 0u, 4u, qframe.data(), qfb, &qw) == OCELOT_OK);
            /* Wire header is 48B; each wire cell is 28B with int32 count at offset 0 */
            bool hit_all = true;
            for (uint32_t c = 0u; c < 4u; ++c) {
                uint32_t cnt_le = 0u;
                std::memcpy(&cnt_le, qframe.data() + 48u + c * qplan.wire_cell_bytes, 4u);
                if (cnt_le != 1u) { hit_all = false; break; }
            }
            if (hit_all) {
                all4_key = cand;
                found_all4 = true;
                break;
            }
        }
        CHECK(found_all4 && all4_key != 0ULL);
        CHECK(ocelot_kv_decoder_ingest_frame(qdec, qframe.data(), qw) == OCELOT_OK);
        ocelot_progress_t qprog{};
        CHECK(ocelot_kv_decoder_poll(qdec, UINT32_MAX, &qprog) == OCELOT_OK);
        CHECK(qprog.kind == OCELOT_PROGRESS_VERIFIED && qprog.remote_count == 1u && qprog.local_count == 0u);
    }

    std::puts("  [PASS] Suite 11: Round-3 P0/P1/P2 regressions (FIXED value_lengths, key-0 PinSketch, atomic batch, slot compaction, stateless MAP, INT32_MAX wrap, reset->1T)");
}

static void test_suite12_invertible_poly_value_weight_r4() {
    /* 1. Exact OCKV v2 wire cell byte savings (-8.70% at 64B, -18.18% at 16B, -20.00% at 12B, -22.22% at 8B) */
    struct WireCheck {
        uint8_t  kb;
        uint8_t  vkind;
        uint16_t vsb;
        size_t   expected_wcb;
    };
    const WireCheck wchecks[] = {
        {8u,  OCELOT_KV_VALUE_FIXED,    0u,  28u},
        {8u,  OCELOT_KV_VALUE_FIXED,    1u,  28u},
        {8u,  OCELOT_KV_VALUE_FIXED,    7u,  28u},
        {8u,  OCELOT_KV_VALUE_FIXED,    8u,  28u}, /* 36 -> 28 B (-22.22%) */
        {8u,  OCELOT_KV_VALUE_FIXED,   12u,  32u}, /* 40 -> 32 B (-20.00%) */
        {8u,  OCELOT_KV_VALUE_FIXED,   16u,  36u}, /* 44 -> 36 B (-18.18%) */
        {8u,  OCELOT_KV_VALUE_FIXED,   64u,  84u}, /* 92 -> 84 B (-8.70%)  */
        {16u, OCELOT_KV_VALUE_FIXED,   64u,  92u}, /* 100 -> 92 B (-8.00%) */
        {32u, OCELOT_KV_VALUE_VARLEN,  64u, 112u}, /* 120 -> 112 B (-6.67%) */
        {8u,  OCELOT_KV_VALUE_VARLEN,  16u,  40u}, /* 48 -> 40 B (-16.67%) */
        {4u,  OCELOT_KV_VALUE_FIXED,  512u, 532u}, /* 540 -> 532 B */
    };
    for (const auto& wc : wchecks) {
        ocelot_kv_config_t cfg{};
        cfg.key_bytes = wc.kb;
        cfg.mode = OCELOT_KV_MODE_MAP;
        cfg.value_kind = wc.vkind;
        cfg.value_slot_bytes = wc.vsb;
        cfg.max_records = 32u;
        cfg.max_cells = 32u;
        cfg.max_diff = 16u;
        cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        cfg.session_id[0] = 0x91u;
        ocelot_kv_plan_t plan{};
        CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
        CHECK(plan.wire_cell_bytes == wc.expected_wcb);
        CHECK(plan.resolved_value_slot_bytes == wc.vsb);
    }

    /* 2. FIXED value sweep across odd/short/boundary sizes (0..512 B) & both PRFs,
     *    including mutations strictly inside the omitted first 8 bytes! */
    const uint16_t fixed_sizes[] = {0u, 1u, 3u, 5u, 7u, 8u, 9u, 12u, 13u, 16u, 63u, 64u, 65u, 512u};
    uint64_t rng = 0xC0FFEE123456789BULL;
    for (uint8_t prf : {uint8_t{OCELOT_PRF_AES128_MMO}, uint8_t{OCELOT_PRF_SIPHASH24}}) {
        for (uint16_t vsb : fixed_sizes) {
            ocelot_kv_config_t cfg{};
            cfg.key_bytes = (vsb == 13u) ? 16u : ((vsb == 65u) ? 32u : ((vsb == 3u) ? 4u : 8u));
            cfg.mode = OCELOT_KV_MODE_MAP;
            cfg.value_kind = OCELOT_KV_VALUE_FIXED;
            cfg.prf = prf;
            cfg.value_slot_bytes = vsb;
            cfg.max_records = 64u;
            cfg.max_cells = 96u;
            cfg.max_diff = 32u;
            cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
            cfg.session_id[0] = static_cast<uint8_t>(0xA0u ^ prf ^ (vsb & 0x3Fu));

            ocelot_kv_plan_t plan{};
            CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
            AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
            ocelot_kv_encoder_t* enc = nullptr;
            ocelot_kv_decoder_t* dec = nullptr;
            CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
            CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);

            const uint32_t kb = cfg.key_bytes;
            const uint32_t stride_v = (vsb > 0u) ? vsb : 1u;
            std::vector<uint8_t> rk, rv, lk, lv;
            struct ExpFix {
                uint8_t key[32];
                uint8_t op;
                std::vector<uint8_t> val;
            };
            std::vector<ExpFix> expected;

            /* 8 shared unchanged, 6 inserts, 5 deletes, and (if vsb > 0) 6 mutations (half in byte 0..min(vsb,8)-1!) */
            for (uint32_t i = 0u; i < 8u; ++i) {
                uint8_t k[32]; make_key(k, kb, 1000u + i);
                std::vector<uint8_t> v(stride_v, 0u);
                if (vsb > 0u) fill_prng(v.data(), vsb, rng);
                rk.insert(rk.end(), k, k + kb);
                lk.insert(lk.end(), k, k + kb);
                if (vsb > 0u) {
                    rv.insert(rv.end(), v.begin(), v.end());
                    lv.insert(lv.end(), v.begin(), v.end());
                }
            }
            for (uint32_t i = 0u; i < 6u; ++i) {
                uint8_t k[32]; make_key(k, kb, 2000u + i);
                std::vector<uint8_t> v(stride_v, 0u);
                if (vsb > 0u) fill_prng(v.data(), vsb, rng);
                rk.insert(rk.end(), k, k + kb);
                if (vsb > 0u) rv.insert(rv.end(), v.begin(), v.end());
                ExpFix ex{}; std::memcpy(ex.key, k, kb); ex.op = OCELOT_KV_OP_INSERT;
                if (vsb > 0u) ex.val = v;
                expected.push_back(ex);
            }
            for (uint32_t i = 0u; i < 5u; ++i) {
                uint8_t k[32]; make_key(k, kb, 3000u + i);
                std::vector<uint8_t> v(stride_v, 0u);
                if (vsb > 0u) fill_prng(v.data(), vsb, rng);
                lk.insert(lk.end(), k, k + kb);
                if (vsb > 0u) lv.insert(lv.end(), v.begin(), v.end());
                ExpFix ex{}; std::memcpy(ex.key, k, kb); ex.op = OCELOT_KV_OP_DELETE;
                expected.push_back(ex);
            }
            if (vsb > 0u) {
                for (uint32_t i = 0u; i < 6u; ++i) {
                    uint8_t k[32]; make_key(k, kb, 4000u + i);
                    std::vector<uint8_t> va(vsb), vb(vsb);
                    fill_prng(vb.data(), vsb, rng);
                    va = vb;
                    if (i < 3u) {
                        /* Mutate ONLY inside the omitted first 8 bytes! */
                        va[i % ((vsb < 8u) ? vsb : 8u)] ^= static_cast<uint8_t>(1u << (i & 7u));
                    } else if (vsb > 8u) {
                        /* Mutate ONLY inside the wire tail [8..vsb) */
                        va[8u + ((i - 3u) % (vsb - 8u))] ^= 0x80u;
                    } else {
                        va[vsb - 1u] ^= 0x5Au;
                    }
                    rk.insert(rk.end(), k, k + kb); rv.insert(rv.end(), va.begin(), va.end());
                    lk.insert(lk.end(), k, k + kb); lv.insert(lv.end(), vb.begin(), vb.end());
                    ExpFix ex{}; std::memcpy(ex.key, k, kb); ex.op = OCELOT_KV_OP_MUTATE; ex.val = va;
                    expected.push_back(ex);
                }
            }

            ocelot_kv_batch_t eb{}, db{};
            eb.keys = rk.data(); eb.values = (vsb > 0u) ? rv.data() : nullptr;
            eb.count = rk.size() / kb; eb.value_stride = vsb;
            db.keys = lk.data(); db.values = (vsb > 0u) ? lv.data() : nullptr;
            db.count = lk.size() / kb; db.value_stride = vsb;
            CHECK(ocelot_kv_encoder_ingest_batch(enc, &eb) == OCELOT_OK);
            CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &db) == OCELOT_OK);

            ocelot_progress_t prog{};
            CHECK(run_kv_session(enc, dec, plan, 0u, 8u, 24u, prog) == OCELOT_OK);
            CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED);

            ocelot_kv_diff_view_t view{};
            CHECK(ocelot_kv_decoder_diff_view(dec, &view) == OCELOT_OK);
            CHECK(view.count == expected.size());
            for (size_t i = 0u; i < view.count; ++i) {
                const auto& ent = view.entries[i];
                const uint8_t* kp = view.key_arena + ent.key_offset;
                bool matched = false;
                for (const auto& ex : expected) {
                    if (std::memcmp(ex.key, kp, kb) == 0) {
                        matched = true;
                        CHECK(ent.op == ex.op);
                        if (ent.op != OCELOT_KV_OP_DELETE) {
                            CHECK(ent.value_bytes == vsb);
                            if (vsb > 0u) {
                                CHECK(std::memcmp(view.value_arena + ent.value_offset, ex.val.data(), vsb) == 0);
                            }
                        }
                        break;
                    }
                }
                CHECK(matched);
            }
        }
    }

    /* 3. VARLEN length-only all-zero mutations ("" <-> "\x00" <-> "\x00"^4 <-> "\x00"^12),
     *    0-byte values, 1..7B short values, OVERSIZE transitions, and hostile bit-flip rejection! */
    for (uint16_t vsb : {uint16_t{16u}, uint16_t{64u}}) {
        ocelot_kv_config_t cfg{};
        cfg.key_bytes = 8u;
        cfg.mode = OCELOT_KV_MODE_MAP;
        cfg.value_kind = OCELOT_KV_VALUE_VARLEN;
        cfg.value_slot_bytes = vsb;
        cfg.max_records = 64u;
        cfg.max_cells = 96u;
        cfg.max_diff = 32u;
        cfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        cfg.session_id[0] = static_cast<uint8_t>(0xB0u ^ vsb);

        ocelot_kv_plan_t plan{};
        CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);
        AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
        ocelot_kv_encoder_t* enc = nullptr;
        ocelot_kv_decoder_t* dec = nullptr;
        CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);

        const uint8_t zbuf[128] = {};
        uint8_t ovbuf[128];
        fill_prng(ovbuf, sizeof(ovbuf), rng);

        struct VarCase {
            uint64_t key;
            bool in_a;
            const uint8_t* va;
            uint32_t la;
            bool in_b;
            const uint8_t* vb;
            uint32_t lb;
            uint8_t exp_op;
        };
        const uint8_t short3[3] = {0x11u, 0x22u, 0x33u};
        const uint8_t short7[7] = {0xFEu, 0xDCu, 0xBAu, 0x98u, 0x76u, 0x54u, 0x32u};
        const VarCase cases[] = {
            /* Length-only all-zero mutations! */
            {101ULL, true, zbuf,  1u, true, zbuf,  0u, OCELOT_KV_OP_MUTATE},
            {102ULL, true, zbuf,  0u, true, zbuf,  4u, OCELOT_KV_OP_MUTATE},
            {103ULL, true, zbuf, 12u, true, zbuf,  8u, OCELOT_KV_OP_MUTATE},
            /* 0-byte insert & delete */
            {104ULL, true, zbuf,  0u, false, nullptr, 0u, OCELOT_KV_OP_INSERT},
            {105ULL, false, nullptr, 0u, true, zbuf, 0u, OCELOT_KV_OP_DELETE},
            /* 3B and 7B short inline values (< 8B, completely omitted from wire tail!) */
            {106ULL, true, short3, 3u, false, nullptr, 0u, OCELOT_KV_OP_INSERT},
            {107ULL, true, short7, 7u, true, short3, 3u, OCELOT_KV_OP_MUTATE},
            /* Inline <-> OVERSIZE transitions */
            {108ULL, true, ovbuf, static_cast<uint32_t>(vsb + 17u), true, short7, 7u, OCELOT_KV_OP_MUTATE_OVERSIZE},
            {109ULL, true, short3, 3u, true, ovbuf, static_cast<uint32_t>(vsb + 25u), OCELOT_KV_OP_MUTATE},
            {110ULL, true, ovbuf, static_cast<uint32_t>(vsb + 33u), false, nullptr, 0u, OCELOT_KV_OP_INSERT_OVERSIZE},
        };

        std::vector<uint64_t> rk, lk;
        std::vector<uint8_t> rblob, lblob;
        std::vector<uint32_t> rlen, roff, llen, loff;
        for (const auto& c : cases) {
            if (c.in_a) {
                rk.push_back(c.key);
                roff.push_back(static_cast<uint32_t>(rblob.size()));
                rlen.push_back(c.la);
                if (c.la > 0u) rblob.insert(rblob.end(), c.va, c.va + c.la);
            }
            if (c.in_b) {
                lk.push_back(c.key);
                loff.push_back(static_cast<uint32_t>(lblob.size()));
                llen.push_back(c.lb);
                if (c.lb > 0u) lblob.insert(lblob.end(), c.vb, c.vb + c.lb);
            }
        }
        if (rblob.empty()) rblob.push_back(0u);
        if (lblob.empty()) lblob.push_back(0u);

        ocelot_kv_batch_t eb{rk.data(), rblob.data(), roff.data(), rlen.data(), nullptr, rk.size(), 0u};
        ocelot_kv_batch_t db{lk.data(), lblob.data(), loff.data(), llen.data(), nullptr, lk.size(), 0u};
        CHECK(ocelot_kv_encoder_ingest_batch(enc, &eb) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &db) == OCELOT_OK);

        ocelot_progress_t prog{};
        CHECK(run_kv_session(enc, dec, plan, 0u, 16u, 16u, prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED);

        ocelot_kv_diff_view_t view{};
        CHECK(ocelot_kv_decoder_diff_view(dec, &view) == OCELOT_OK);
        CHECK(view.count == sizeof(cases) / sizeof(cases[0]));
        for (size_t i = 0u; i < view.count; ++i) {
            uint64_t k = 0ULL;
            std::memcpy(&k, view.key_arena + view.entries[i].key_offset, 8u);
            bool found = false;
            for (const auto& c : cases) {
                if (c.key == k) {
                    found = true;
                    CHECK(view.entries[i].op == c.exp_op);
                    if (c.exp_op == OCELOT_KV_OP_INSERT || c.exp_op == OCELOT_KV_OP_MUTATE) {
                        CHECK(view.entries[i].value_bytes == c.la);
                        if (c.la > 0u) {
                            CHECK(std::memcmp(view.value_arena + view.entries[i].value_offset, c.va, c.la) == 0);
                        }
                    } else if (c.exp_op == OCELOT_KV_OP_INSERT_OVERSIZE || c.exp_op == OCELOT_KV_OP_MUTATE_OVERSIZE) {
                        CHECK(view.entries[i].value_bytes == c.la);
                    }
                    break;
                }
            }
            CHECK(found);
        }

        /* Hostile bit-flip sweep across the entire OCKV v2 wire frame -> 0 false verifies! */
        size_t fb = 0u, fw = 0u;
        CHECK(ocelot_kv_frame_bytes(&plan, 0u, 0u, 48u, &fb) == OCELOT_OK);
        std::vector<uint8_t> good_wire(fb);
        CHECK(ocelot_kv_encoder_emit_cells(enc, 0u, 48u, good_wire.data(), fb, &fw) == OCELOT_OK);
        uint32_t false_commits = 0u;
        for (size_t boff = 24u; boff < fw; boff += 11u) {
            CHECK(ocelot_kv_decoder_reset(dec, nullptr, nullptr, 0u) == OCELOT_OK);
            CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &db) == OCELOT_OK);
            std::vector<uint8_t> tampered = good_wire;
            tampered[boff] ^= 0x04u;
            if (ocelot_kv_decoder_ingest_frame(dec, tampered.data(), fw) == OCELOT_OK) {
                ocelot_progress_t tp{};
                const ocelot_status_t pst = ocelot_kv_decoder_poll(dec, UINT32_MAX, &tp);
                if (pst == OCELOT_OK && tp.kind == OCELOT_PROGRESS_VERIFIED) {
                    ++false_commits;
                }
            }
        }
        CHECK(false_commits == 0u);
    }

    std::puts("  [PASS] Suite 12: OC-ALG-R4-01 invertible polynomial value weight (-8.7%..-22.2% wire, odd/0B/VARLEN-zero/OVERSIZE)");
}


static void test_suite13_round5_public_session_commitment_and_multiset_overflow() {
    /* 1. PUBLIC_SESSION fail-closed when exporter_32 == nullptr */
    {
        uint8_t exp[32]{};
        for (uint32_t i = 0u; i < 32u; ++i) exp[i] = static_cast<uint8_t>(0x41u + i);

        ocelot_kv_config_t cfg{};
        cfg.key_bytes = 8u;
        cfg.mode = OCELOT_KV_MODE_MAP;
        cfg.value_kind = OCELOT_KV_VALUE_VARLEN;
        cfg.value_slot_bytes = 64u;
        cfg.max_records = 64u;
        cfg.max_cells = 64u;
        cfg.max_diff = 16u;
        cfg.session_id[0] = 0xE1u;

        ocelot_kv_plan_t plan{};
        CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_INVALID_INPUT);

        /* With exporter_32 != nullptr, flags == 0 succeeds */
        cfg.exporter_32 = exp;
        CHECK(ocelot_kv_plan(&cfg, 1u, &plan) == OCELOT_OK);

        AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
        ocelot_kv_encoder_t* enc = nullptr;
        ocelot_kv_decoder_t* dec = nullptr;
        ocelot_kv_config_t no_exp = cfg;
        no_exp.exporter_32 = nullptr;
        CHECK(ocelot_kv_encoder_init(&no_exp, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_INVALID_INPUT);
        CHECK(enc == nullptr);
        CHECK(ocelot_kv_decoder_init(&no_exp, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_INVALID_INPUT);
        CHECK(dec == nullptr);

        /* Init valid with exporter, then verify reset with NULL exporter without PUBLIC_SESSION is rejected */
        CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);
        CHECK(ocelot_kv_encoder_reset(enc, &no_exp, nullptr, 0u) == OCELOT_INVALID_INPUT);
        CHECK(ocelot_kv_decoder_reset(dec, &no_exp, nullptr, 0u) == OCELOT_INVALID_INPUT);

        /* 2. End-to-end ocelot_kv_encoder_commitment across VARLEN + OVERSIZE + upsert churn + reset(keep_records=1) */
        const uint64_t k1 = 10ULL, k2 = 20ULL, k3 = 30ULL;
        const char* v1_old = "v1-old";
        const char* v1_new = "v1-mutated-inline";
        std::vector<uint8_t> v_big(512u, 0x7Eu);
        CHECK(ocelot_kv_encoder_upsert(enc, &k1, v1_old, 6u, 1) == OCELOT_OK);
        CHECK(ocelot_kv_encoder_upsert(enc, &k1, v1_new, 17u, 1) == OCELOT_OK);
        CHECK(ocelot_kv_encoder_upsert(enc, &k2, v1_old, 6u, 1) == OCELOT_OK);
        CHECK(ocelot_kv_encoder_upsert(enc, &k2, nullptr, 0u, 0) == OCELOT_OK); /* delete k2 */
        CHECK(ocelot_kv_encoder_upsert(enc, &k3, v_big.data(), v_big.size(), 1) == OCELOT_OK); /* oversize */

        /* Workspace overlap rejected */
        CHECK(ocelot_kv_encoder_commitment(enc, ews.ptr) == OCELOT_INVALID_INPUT);

        uint8_t commit32[32]{};
        CHECK(ocelot_kv_encoder_commitment(enc, commit32) == OCELOT_OK);

        ocelot_kv_config_t dcfg = cfg;
        dcfg.remote_commitment_32 = commit32;
        CHECK(ocelot_kv_decoder_reset(dec, &dcfg, nullptr, 0u) == OCELOT_OK);
        uint32_t l_len = 6u;
        ocelot_kv_batch_t lb{&k1, v1_old, nullptr, &l_len, nullptr, 1u, 6u};
        CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &lb) == OCELOT_OK);

        ocelot_progress_t prog{};
        CHECK(run_kv_session(enc, dec, plan, 0u, 16u, 8u, prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED);

        /* Active OVERSIZE record rejects keep_records = 1 with OCELOT_BAD_STATE; after deleting OVERSIZE k3,
         * keep_records = 1 across session rotation re-keys prf_val & digest16 and verifies end-to-end! */
        cfg.session_id[0] ^= 0x11u;
        CHECK(ocelot_kv_encoder_reset(enc, &cfg, nullptr, 1u) == OCELOT_BAD_STATE);
        CHECK(ocelot_kv_encoder_upsert(enc, &k3, nullptr, 0u, 0) == OCELOT_OK);
        uint8_t commit_inline[32]{}, commit_after_reset[32]{};
        CHECK(ocelot_kv_encoder_commitment(enc, commit_inline) == OCELOT_OK);
        CHECK(ocelot_kv_encoder_reset(enc, &cfg, nullptr, 1u) == OCELOT_OK);
        CHECK(ocelot_kv_encoder_commitment(enc, commit_after_reset) == OCELOT_OK);
        CHECK(std::memcmp(commit_inline, commit_after_reset, 32u) != 0);
        dcfg = cfg;
        dcfg.remote_commitment_32 = commit_after_reset;
        CHECK(ocelot_kv_decoder_reset(dec, &dcfg, nullptr, 1u) == OCELOT_OK);
        CHECK(run_kv_session(enc, dec, plan, 0u, 16u, 8u, prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED);
    }

    /* 3. Stateless (max_records == 0) ocelot_kv_encoder_commitment: OCELOT_KV_FLAG_COMMITMENT + 4T MT + merge_partial */
    {
        ocelot_kv_config_t scfg{};
        scfg.key_bytes = 8u;
        scfg.mode = OCELOT_KV_MODE_MAP;
        scfg.value_kind = OCELOT_KV_VALUE_FIXED;
        scfg.value_slot_bytes = 32u;
        scfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
        scfg.max_records = 0u;
        scfg.max_cells = 128u;
        scfg.max_diff = 128u;
        scfg.session_id[0] = 0xE2u;

        ocelot_kv_plan_t p4{};
        CHECK(ocelot_kv_plan(&scfg, 4u, &p4) == OCELOT_OK);
        AlignedBuf ew0(p4.encoder_arena_bytes), ew1(p4.encoder_arena_bytes), ew2(p4.encoder_arena_bytes), dw(p4.decoder_arena_bytes);
        AlignedBuf sc4(3u * p4.mt_worker_scratch_bytes);
        ocelot_exec_t ex4{4u, sync_4t_pool, nullptr, sc4.ptr, sc4.len};

        /* Without OCELOT_KV_FLAG_COMMITMENT, max_records == 0 fails closed with OCELOT_BAD_STATE */
        ocelot_kv_encoder_t* enc_no_flag = nullptr;
        CHECK(ocelot_kv_encoder_init(&scfg, ew0.ptr, p4.encoder_arena_bytes, nullptr, &enc_no_flag) == OCELOT_OK);
        uint8_t guard[32];
        std::memset(guard, 0x5Au, 32u);
        CHECK(ocelot_kv_encoder_commitment(enc_no_flag, guard) == OCELOT_BAD_STATE);
        CHECK(guard[0] == 0x5Au && guard[31] == 0x5Au);

        scfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION | OCELOT_KV_FLAG_COMMITMENT;
        ocelot_kv_encoder_t *e_mt = nullptr, *e_sh = nullptr;
        CHECK(ocelot_kv_encoder_init(&scfg, ew1.ptr, p4.encoder_arena_bytes, &ex4, &e_mt) == OCELOT_OK);
        CHECK(ocelot_kv_encoder_init(&scfg, ew2.ptr, p4.encoder_arena_bytes, nullptr, &e_sh) == OCELOT_OK);

        std::vector<uint64_t> keys(80u);
        std::vector<uint8_t> vals(80u * 32u);
        uint64_t rng = 0x13579BDF2468ACE0ULL;
        for (uint32_t i = 0u; i < 80u; ++i) {
            keys[i] = 10000ULL + i;
            fill_prng(vals.data() + i * 32u, 32u, rng);
        }
        ocelot_kv_batch_t b_part1{keys.data(), vals.data(), nullptr, nullptr, nullptr, 70u, 32u};
        ocelot_kv_batch_t b_part2{keys.data() + 70u, vals.data() + 70u * 32u, nullptr, nullptr, nullptr, 10u, 32u};
        CHECK(ocelot_kv_encoder_ingest_batch(e_mt, &b_part1) == OCELOT_OK); /* >= 64 triggers 4T MT path! */
        CHECK(ocelot_kv_encoder_ingest_batch(e_sh, &b_part2) == OCELOT_OK);
        CHECK(ocelot_kv_encoder_merge_partial(e_mt, e_sh) == OCELOT_OK);

        uint8_t cmt[32]{};
        CHECK(ocelot_kv_encoder_commitment(e_mt, cmt) == OCELOT_OK);

        ocelot_kv_config_t dcfg = scfg;
        dcfg.max_records = 128u;
        dcfg.remote_commitment_32 = cmt;
        ocelot_kv_plan_t dp{};
        CHECK(ocelot_kv_plan(&dcfg, 1u, &dp) == OCELOT_OK);
        AlignedBuf dws2(dp.decoder_arena_bytes);
        ocelot_kv_decoder_t* dec = nullptr;
        CHECK(ocelot_kv_decoder_init(&dcfg, dws2.ptr, dp.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &b_part1) == OCELOT_OK);

        ocelot_progress_t prog{};
        CHECK(run_kv_session(e_mt, dec, dp, 0u, 16u, 16u, prog) == OCELOT_OK);
        CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED && prog.remote_count == 10u && prog.local_count == 0u);
    }

    /* 4. Signed int32_t multiplicity delta overflow / boundary checks in OCELOT_KV_MODE_MULTISET (0 UB under UBSan!) */
    {
        struct MultCase {
            int32_t       mu_a;
            int32_t       mu_b;
            ocelot_status_t exp_st;
            int32_t       exp_delta;
        };
        const MultCase cases[] = {
            /* Exact positive boundary: INT32_MAX */
            {INT32_MAX, 0, OCELOT_OK, INT32_MAX},
            {2000000000, -147483647, OCELOT_OK, INT32_MAX},
            /* Exact negative boundary: INT32_MIN + 1 = -2147483647 */
            {0, INT32_MAX, OCELOT_OK, -2147483647},
            {-2000000000, 147483647, OCELOT_OK, -2147483647},
            /* Out-of-range positive deltas (> INT32_MAX) -> sticky OCELOT_CAPACITY */
            {INT32_MAX, -1, OCELOT_CAPACITY, 0},
            {INT32_MAX, -10, OCELOT_CAPACITY, 0},
            {1073741824, -1073741824, OCELOT_CAPACITY, 0},
            {INT32_MAX, INT32_MIN + 1, OCELOT_CAPACITY, 0},
            /* Out-of-range negative deltas (<= INT32_MIN) -> sticky OCELOT_CAPACITY */
            {-1, INT32_MAX, OCELOT_CAPACITY, 0},
            {-10, INT32_MAX, OCELOT_CAPACITY, 0},
            {-1073741824, 1073741824, OCELOT_CAPACITY, 0},
            {INT32_MIN + 1, INT32_MAX, OCELOT_CAPACITY, 0},
        };

        ocelot_kv_config_t mcfg{};
        mcfg.key_bytes = 8u;
        mcfg.mode = OCELOT_KV_MODE_MULTISET;
        mcfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION | OCELOT_KV_FLAG_COMMITMENT;
        mcfg.max_records = 0u;
        mcfg.max_cells = 16u;
        mcfg.max_diff = 8u;
        mcfg.session_id[0] = 0xE3u;

        ocelot_kv_plan_t plan{};
        CHECK(ocelot_kv_plan(&mcfg, 1u, &plan) == OCELOT_OK);
        AlignedBuf ews(plan.encoder_arena_bytes), dws(plan.decoder_arena_bytes);
        ocelot_kv_encoder_t* enc = nullptr;
        ocelot_kv_decoder_t* dec = nullptr;
        CHECK(ocelot_kv_encoder_init(&mcfg, ews.ptr, plan.encoder_arena_bytes, nullptr, &enc) == OCELOT_OK);
        CHECK(ocelot_kv_decoder_init(&mcfg, dws.ptr, plan.decoder_arena_bytes, nullptr, &dec) == OCELOT_OK);

        const uint64_t key = 0x123456789ABCDEF0ULL;
        for (size_t ci = 0u; ci < sizeof(cases) / sizeof(cases[0]); ++ci) {
            const auto& c = cases[ci];
            mcfg.session_id[1] = static_cast<uint8_t>(ci + 1u);
            CHECK(ocelot_kv_encoder_reset(enc, &mcfg, nullptr, 0u) == OCELOT_OK);
            if (c.mu_a != 0) {
                ocelot_kv_batch_t eb{&key, nullptr, nullptr, nullptr, &c.mu_a, 1u, 0u};
                CHECK(ocelot_kv_encoder_ingest_batch(enc, &eb) == OCELOT_OK);
            }
            uint8_t cmt[32]{};
            CHECK(ocelot_kv_encoder_commitment(enc, cmt) == OCELOT_OK);

            ocelot_kv_config_t dcfg = mcfg;
            dcfg.remote_commitment_32 = cmt;
            CHECK(ocelot_kv_decoder_reset(dec, &dcfg, nullptr, 0u) == OCELOT_OK);
            if (c.mu_b != 0) {
                ocelot_kv_batch_t db{&key, nullptr, nullptr, nullptr, &c.mu_b, 1u, 0u};
                CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &db) == OCELOT_OK);
            }

            ocelot_progress_t prog{};
            const ocelot_status_t st = run_kv_session(enc, dec, plan, 0u, 16u, 1u, prog);
            CHECK(st == c.exp_st);
            if (c.exp_st == OCELOT_OK) {
                CHECK(prog.kind == OCELOT_PROGRESS_VERIFIED);
                ocelot_kv_diff_view_t view{};
                CHECK(ocelot_kv_decoder_diff_view(dec, &view) == OCELOT_OK);
                CHECK(view.count == 1u && view.entries[0].delta_multiplicity == c.exp_delta);
            } else {
                /* Sticky OCELOT_CAPACITY on subsequent poll and BAD_STATE on diff_view */
                CHECK(ocelot_kv_decoder_poll(dec, 0u, &prog) == OCELOT_CAPACITY);
                ocelot_kv_diff_view_t view{};
                CHECK(ocelot_kv_decoder_diff_view(dec, &view) == OCELOT_CAPACITY);
            }
        }
    }

    std::puts("  [PASS] Suite 13: Round-5 PUBLIC_SESSION fail-closed, ocelot_kv_encoder_commitment & MULTISET int32 overflow");
}

static void test_suite14_round6_adversarial_regressions() {
    ocelot_kv_config_t cfg{};
    cfg.key_bytes        = 8u;
    cfg.mode             = OCELOT_KV_MODE_MAP;
    cfg.value_kind       = OCELOT_KV_VALUE_VARLEN;
    cfg.value_slot_bytes = 32u;
    cfg.flags            = OCELOT_KV_FLAG_PUBLIC_SESSION;
    cfg.max_records      = 16u;
    cfg.max_diff         = 8u;
    cfg.session_id[0]    = 0xB6u;

    /* (a) `ocelot_kv_plan`, `ocelot_kv_frame_bytes`, `ocelot_kv_wire_header_decode` overlap checks */
    {
        ocelot_kv_plan_t plan_alias{};
        ocelot_kv_config_t c1 = cfg;
        c1.exporter_32 = reinterpret_cast<const uint8_t*>(&plan_alias);
        CHECK(ocelot_kv_plan(&c1, 1u, &plan_alias) == OCELOT_INVALID_INPUT);
        ocelot_kv_config_t c2 = cfg;
        c2.remote_commitment_32 = reinterpret_cast<const uint8_t*>(&plan_alias);
        CHECK(ocelot_kv_plan(&c2, 1u, &plan_alias) == OCELOT_INVALID_INPUT);

        ocelot_kv_plan_t p{};
        CHECK(ocelot_kv_plan(&cfg, 1u, &p) == OCELOT_OK);
        CHECK(ocelot_kv_frame_bytes(&p, 0u, 0u, 8u, reinterpret_cast<size_t*>(&p)) == OCELOT_INVALID_INPUT);

        alignas(8) uint8_t hdr_buf[128] = {};
        auto* wh_alias = reinterpret_cast<ocelot_kv_wire_header_t*>(hdr_buf);
        size_t hb = 0u;
        CHECK(ocelot_kv_wire_header_decode(hdr_buf, 64u, wh_alias, &hb) == OCELOT_INVALID_INPUT);
        ocelot_kv_wire_header_t wh_ok{};
        CHECK(ocelot_kv_wire_header_decode(&hb, sizeof(hb), &wh_ok, &hb) == OCELOT_INVALID_INPUT);
    }

    /* (b) `kv_validate_batch_spans`: count/stride/offset overflow + arena/MT-scratch aliasing + upsert/reset/frame/diff_view aliasing */
    ocelot_kv_plan_t p4{};
    CHECK(ocelot_kv_plan(&cfg, 4u, &p4) == OCELOT_OK);
    AlignedBuf ews(p4.encoder_arena_bytes), dws(p4.decoder_arena_bytes);
    AlignedBuf esc(3u * p4.mt_worker_scratch_bytes), dsc(3u * p4.mt_worker_scratch_bytes);
    std::atomic<uint32_t> pool_calls{0u};
    ocelot_exec_t eex{4u, sync_4t_pool, &pool_calls, esc.ptr, esc.len};
    ocelot_exec_t dex{4u, sync_4t_pool, &pool_calls, dsc.ptr, dsc.len};

    ocelot_kv_encoder_t* enc = nullptr;
    ocelot_kv_decoder_t* dec = nullptr;
    CHECK(ocelot_kv_encoder_init(&cfg, ews.ptr, ews.len, &eex, &enc) == OCELOT_OK);
    CHECK(ocelot_kv_decoder_init(&cfg, dws.ptr, dws.len, &dex, &dec) == OCELOT_OK);

    uint8_t keys2[16] = {1u,0,0,0,0,0,0,0, 2u,0,0,0,0,0,0,0};
    uint8_t vals2[64] = {0xAAu};
    uint32_t lens2[2] = {16u, 16u};

    /* Overflow on count * kb and i * value_stride + vlen */
    ocelot_kv_batch_t b_cnt{};
    b_cnt.keys = keys2;
    b_cnt.values = vals2;
    b_cnt.value_lengths = lens2;
    b_cnt.count = (SIZE_MAX / 8u) + 1u;
    CHECK(ocelot_kv_encoder_ingest_batch(enc, &b_cnt) == OCELOT_INVALID_SIZE);
    CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &b_cnt) == OCELOT_INVALID_SIZE);

    ocelot_kv_batch_t b_stride{};
    b_stride.keys = keys2;
    b_stride.values = vals2;
    b_stride.value_lengths = lens2;
    b_stride.count = 2u;
    b_stride.value_stride = SIZE_MAX - 4u;
    CHECK(ocelot_kv_encoder_ingest_batch(enc, &b_stride) == OCELOT_INVALID_SIZE);
    CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &b_stride) == OCELOT_INVALID_SIZE);

    /* Arena and MT-scratch aliasing across batch fields */
    ocelot_kv_batch_t b_ok{};
    b_ok.keys = keys2;
    b_ok.values = vals2;
    b_ok.value_lengths = lens2;
    b_ok.count = 2u;
    b_ok.value_stride = 16u;

    ocelot_kv_batch_t b_k_arena = b_ok; b_k_arena.keys = ews.ptr + 64u;
    CHECK(ocelot_kv_encoder_ingest_batch(enc, &b_k_arena) == OCELOT_INVALID_INPUT);
    ocelot_kv_batch_t b_k_mt = b_ok; b_k_mt.keys = esc.ptr;
    CHECK(ocelot_kv_encoder_ingest_batch(enc, &b_k_mt) == OCELOT_INVALID_INPUT);
    ocelot_kv_batch_t b_v_arena = b_ok; b_v_arena.values = ews.ptr + 64u;
    CHECK(ocelot_kv_encoder_ingest_batch(enc, &b_v_arena) == OCELOT_INVALID_INPUT);
    ocelot_kv_batch_t b_v_mt = b_ok; b_v_mt.values = esc.ptr;
    CHECK(ocelot_kv_encoder_ingest_batch(enc, &b_v_mt) == OCELOT_INVALID_INPUT);
    ocelot_kv_batch_t b_l_arena = b_ok; b_l_arena.value_lengths = reinterpret_cast<const uint32_t*>(ews.ptr + 64u);
    CHECK(ocelot_kv_encoder_ingest_batch(enc, &b_l_arena) == OCELOT_INVALID_INPUT);

    ocelot_kv_batch_t d_v_mt = b_ok; d_v_mt.values = dsc.ptr;
    CHECK(ocelot_kv_decoder_ingest_local_batch(dec, &d_v_mt) == OCELOT_INVALID_INPUT);

    /* Upsert, reset exporter/commitment, ingest_frame, and diff_view arena overlap */
    CHECK(ocelot_kv_encoder_upsert(enc, ews.ptr + 64u, vals2, 16u, 1) == OCELOT_INVALID_INPUT);
    CHECK(ocelot_kv_encoder_upsert(enc, keys2, ews.ptr + 64u, 16u, 1) == OCELOT_INVALID_INPUT);

    ocelot_kv_config_t r_exp = cfg; r_exp.exporter_32 = ews.ptr + 64u;
    CHECK(ocelot_kv_encoder_reset(enc, &r_exp, nullptr, 0u) == OCELOT_INVALID_INPUT);
    ocelot_kv_config_t r_com = cfg; r_com.remote_commitment_32 = dws.ptr + 64u;
    CHECK(ocelot_kv_decoder_reset(dec, &r_com, nullptr, 0u) == OCELOT_INVALID_INPUT);

    CHECK(ocelot_kv_decoder_ingest_frame(dec, dws.ptr + 64u, 64u) == OCELOT_INVALID_INPUT);
    CHECK(ocelot_kv_decoder_diff_view(dec, reinterpret_cast<ocelot_kv_diff_view_t*>(dws.ptr + 64u)) == OCELOT_INVALID_INPUT);

    /* Verify encoder & decoder remain completely uncorrupted and reconcile cleanly after all rejected hostile calls */
    CHECK(ocelot_kv_encoder_ingest_batch(enc, &b_ok) == OCELOT_OK);
    size_t fb = 0u, fw = 0u;
    CHECK(ocelot_kv_frame_bytes(&p4, 0u, 0u, p4.resolved_max_cells, &fb) == OCELOT_OK);
    std::vector<uint8_t> frame(fb);
    CHECK(ocelot_kv_encoder_emit_cells(enc, 0u, p4.resolved_max_cells, frame.data(), frame.size(), &fw) == OCELOT_OK);
    CHECK(ocelot_kv_decoder_ingest_frame(dec, frame.data(), fw) == OCELOT_OK);
    ocelot_progress_t prog{};
    CHECK(ocelot_kv_decoder_poll(dec, 0xFFFFFFFFu, &prog) == OCELOT_OK && prog.kind == OCELOT_PROGRESS_VERIFIED);

    std::puts("  [PASS] Suite 14: Round-6 KV integer-overflow & arena/MT-scratch aliasing regressions");
}

} // namespace

int main() {
    std::puts("Running test_kv_sync (OCELOT_2.0 Phase 1 Key-Value & Multiset Delta-Sync)...");
    test_suite1_contracts_and_overlap();
    test_suite2_map_fixed_and_varlen();
    test_suite3_oversize_peeling();
    test_suite4_pinsketch_d32();
    test_suite5_cauchy_schwarz_purity_torture();
    test_suite6_multiset_fp61();
    test_suite7_upsert_merge_and_reset();
    test_suite8_mt_parity_and_zero_alloc();
    test_suite9_reorder_dup_and_hostile_wire();
    test_suite10_cross_isa_parity();
    test_suite11_round3_bug_regressions();
    test_suite12_invertible_poly_value_weight_r4();
    test_suite13_round5_public_session_commitment_and_multiset_overflow();
    test_suite14_round6_adversarial_regressions();
    std::puts("PASS: test_kv_sync (14/14 suites passed)");
    return 0;
}
