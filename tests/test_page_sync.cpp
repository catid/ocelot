/*
 * Ocelot v2.0 (`OCELOT_2.0`) 4/8/16 KiB SQLite & B-Tree Page Delta-Sync Test Suite (`tests/test_page_sync.cpp`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot.h"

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

[[maybe_unused]] static std::atomic<bool> g_page_trap_alloc{false};
[[maybe_unused]] static std::atomic<uint64_t> g_page_alloc_violations{0};

#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
#  if defined(__has_feature)
#    if !__has_feature(address_sanitizer) && !__has_feature(thread_sanitizer)
#      define OCELOT_TEST_ALLOW_NEW_INTERPOSE 1
#    endif
#  else
#    define OCELOT_TEST_ALLOW_NEW_INTERPOSE 1
#  endif
#endif

#if defined(OCELOT_TEST_ALLOW_NEW_INTERPOSE)
void* operator new(std::size_t sz) {
    if (g_page_trap_alloc.load(std::memory_order_acquire)) {
        g_page_alloc_violations.fetch_add(1u, std::memory_order_relaxed);
    }
    void* p = std::malloc(sz ? sz : 1u);
    if (!p) std::abort();
    return p;
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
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

struct MockDb {
    uint32_t              page_bytes = 4096u;
    std::vector<uint32_t> page_nos;
    std::vector<uint8_t>  pages;

    void put(uint32_t pno, const uint8_t* data) {
        for (size_t i = 0u; i < page_nos.size(); ++i) {
            if (page_nos[i] == pno) {
                std::memcpy(pages.data() + i * page_bytes, data, page_bytes);
                return;
            }
        }
        page_nos.push_back(pno);
        pages.insert(pages.end(), data, data + page_bytes);
    }

    const uint8_t* find(uint32_t pno) const noexcept {
        for (size_t i = 0u; i < page_nos.size(); ++i) {
            if (page_nos[i] == pno) return pages.data() + i * page_bytes;
        }
        return nullptr;
    }

    static ocelot_status_t lookup_cb(void* ctx, uint32_t page_no, const void** out_ptr) {
        const auto* db = static_cast<const MockDb*>(ctx);
        *out_ptr = db->find(page_no);
        return (*out_ptr != nullptr) ? OCELOT_OK : OCELOT_BAD_STATE;
    }
};

static void sync_4t_pool(void* ctx, uint32_t nt, ocelot_task_fn_t fn, void* tctx) {
    if (ctx) {
        static_cast<std::atomic<uint32_t>*>(ctx)->fetch_add(nt, std::memory_order_relaxed);
    }
    for (uint32_t t = 0u; t < nt; ++t) {
        fn(tctx, t, nt);
    }
}

static void test_suite1_contracts_and_overlap() {
    ocelot_page_config_t cfg{};
    cfg.page_bytes = 0u; /* -> 4096 default */
    cfg.mode = OCELOT_PAGE_MODE_PATCH_1RTT;
    cfg.subpage_correct_t = 0u; /* -> 1 default */
    cfg.max_pages = 256u;
    cfg.max_dirty_pages = 64u;
    cfg.flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION;
    cfg.session_id[0] = 0x11u;

    ocelot_page_plan_t plan{};
    CHECK(ocelot_page_plan(nullptr, 1u, nullptr) == OCELOT_INVALID_INPUT);
    CHECK(ocelot_page_plan(&cfg, 1u, &plan) == OCELOT_OK);
    CHECK(plan.resolved_page_bytes == 4096u && plan.resolved_subblock_bytes == 64u && plan.resolved_correct_t == 1u);
    CHECK((plan.workspace_bytes % 64u) == 0u);

    for (uint16_t bad_pb : {512u, 1024u, 2048u, 6144u, 32768u}) {
        ocelot_page_config_t bad = cfg;
        bad.page_bytes = bad_pb;
        CHECK(ocelot_page_plan(&bad, 1u, &plan) == OCELOT_INVALID_SIZE);
    }
    {
        ocelot_page_config_t bad = cfg;
        bad.subpage_correct_t = 3u;
        CHECK(ocelot_page_plan(&bad, 1u, &plan) == OCELOT_INVALID_SIZE);
        bad.mode = OCELOT_PAGE_MODE_ONEWAY_0RTT;
        bad.subpage_correct_t = 3u;
        CHECK(ocelot_page_plan(&bad, 1u, &plan) == OCELOT_INVALID_SIZE);
        bad.subpage_correct_t = 4u;
        bad.flags = OCELOT_PAGE_FLAG_DIGEST_ONLY; /* DIGEST_ONLY invalid in 0-RTT */
        CHECK(ocelot_page_plan(&bad, 1u, &plan) == OCELOT_UNSUPPORTED_FLAGS);
    }
    {
        ocelot_page_config_t bad = cfg;
        std::memset(bad.session_id, 0, 16u);
        CHECK(ocelot_page_plan(&bad, 1u, &plan) == OCELOT_INVALID_INPUT);
    }

    CHECK(ocelot_page_plan(&cfg, 1u, &plan) == OCELOT_OK);
    AlignedBuf ws(plan.workspace_bytes + 128u);
    ocelot_page_sync_t* ps = reinterpret_cast<ocelot_page_sync_t*>(uintptr_t(0xCAFEu));
    CHECK(ocelot_page_sync_init(&cfg, ws.ptr + 8u, plan.workspace_bytes, nullptr, &ps) == OCELOT_UNALIGNED_ARENA);
    CHECK(ps == nullptr);

    ps = reinterpret_cast<ocelot_page_sync_t*>(uintptr_t(0xCAFEu));
    CHECK(ocelot_page_sync_init(&cfg, ws.ptr, plan.workspace_bytes - 64u, nullptr, &ps) == OCELOT_BUFFER_TOO_SMALL);
    CHECK(ps == nullptr);

    auto* ov_cfg = reinterpret_cast<ocelot_page_config_t*>(ws.ptr + 64u);
    *ov_cfg = cfg;
    ps = reinterpret_cast<ocelot_page_sync_t*>(uintptr_t(0xCAFEu));
    CHECK(ocelot_page_sync_init(ov_cfg, ws.ptr, plan.workspace_bytes, nullptr, &ps) == OCELOT_INVALID_INPUT);
    CHECK(ps == nullptr);

    std::puts("  [PASS] Suite 1: Hostile contracts, bounds, alignment & OCE-07 workspace overlap");
}

static void test_suite2_patch_1rtt_all_page_sizes() {
    for (uint16_t pb : {4096u, 8192u, 16384u}) {
        for (uint8_t rescue_t : {1u, 2u}) {
            const uint32_t sb = pb >> 6u;
            uint64_t rng = 0x517E0000ULL ^ (pb * 17u) ^ rescue_t;

            MockDb primary, replica;
            primary.page_bytes = pb;
            replica.page_bytes = pb;

            std::vector<uint8_t> pbuf_a(pb), pbuf_b(pb);

            /* 100 unchanged pages */
            for (uint32_t i = 1u; i <= 100u; ++i) {
                fill_prng(pbuf_a.data(), pb, rng);
                primary.put(i, pbuf_a.data());
                replica.put(i, pbuf_a.data());
            }
            /* 15 sparse leaf edits (1..5 dirty sub-blocks) */
            for (uint32_t i = 101u; i <= 115u; ++i) {
                fill_prng(pbuf_b.data(), pb, rng);
                pbuf_a = pbuf_b;
                const uint32_t n_dirty = 1u + (i % 5u);
                for (uint32_t d = 0u; d < n_dirty; ++d) {
                    const uint32_t j = (i * 11u + d * 19u) & 63u;
                    pbuf_a[j * sb + (d % sb)] ^= static_cast<uint8_t>(0x81u + d);
                }
                primary.put(i, pbuf_a.data());
                replica.put(i, pbuf_b.data());
            }
            /* 5 medium edits (18..28 dirty sub-blocks) */
            for (uint32_t i = 116u; i <= 120u; ++i) {
                fill_prng(pbuf_b.data(), pb, rng);
                pbuf_a = pbuf_b;
                const uint32_t n_dirty = 18u + (i - 116u) * 2u;
                for (uint32_t d = 0u; d < n_dirty; ++d) {
                    pbuf_a[((d * 7u + i) & 63u) * sb + 3u] ^= 0x55u;
                }
                primary.put(i, pbuf_a.data());
                replica.put(i, pbuf_b.data());
            }
            /* 5 heavy B-tree page splits (40..64 dirty sub-blocks -> 1.0-RTT full-page fallback!) */
            for (uint32_t i = 121u; i <= 125u; ++i) {
                fill_prng(pbuf_a.data(), pb, rng);
                fill_prng(pbuf_b.data(), pb, rng);
                primary.put(i, pbuf_a.data());
                replica.put(i, pbuf_b.data());
            }
            /* 6 brand-new primary pages (including 2 all-zero pages!) */
            for (uint32_t i = 200u; i <= 205u; ++i) {
                if (i <= 201u) std::memset(pbuf_a.data(), 0, pb);
                else fill_prng(pbuf_a.data(), pb, rng);
                primary.put(i, pbuf_a.data());
            }
            /* 4 deleted pages (present on replica only) */
            for (uint32_t i = 300u; i <= 303u; ++i) {
                fill_prng(pbuf_b.data(), pb, rng);
                replica.put(i, pbuf_b.data());
            }

            ocelot_page_config_t cfg{};
            cfg.page_bytes = pb;
            cfg.mode = OCELOT_PAGE_MODE_PATCH_1RTT;
            cfg.subpage_correct_t = rescue_t;
            cfg.max_pages = 256u;
            cfg.max_dirty_pages = 64u;
            cfg.flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION;
            cfg.session_id[0] = static_cast<uint8_t>(0x20u + rescue_t);
            cfg.session_id[1] = static_cast<uint8_t>(pb >> 8u);

            ocelot_page_plan_t plan{};
            CHECK(ocelot_page_plan(&cfg, 1u, &plan) == OCELOT_OK);
            AlignedBuf pws(plan.workspace_bytes), rws(plan.workspace_bytes);
            ocelot_page_sync_t *psync = nullptr, *rsync = nullptr;
            CHECK(ocelot_page_sync_init(&cfg, pws.ptr, plan.workspace_bytes, nullptr, &psync) == OCELOT_OK);
            CHECK(ocelot_page_sync_init(&cfg, rws.ptr, plan.workspace_bytes, nullptr, &rsync) == OCELOT_OK);

            CHECK(ocelot_page_sync_ingest_pages(
                psync, primary.page_nos.data(), primary.pages.data(), pb, nullptr, nullptr, primary.page_nos.size()) == OCELOT_OK);
            CHECK(ocelot_page_sync_ingest_pages(
                rsync, replica.page_nos.data(), nullptr, 0u, MockDb::lookup_cb, &replica, replica.page_nos.size()) == OCELOT_OK);

            /* Step 1: Replica emits sketch */
            const uint32_t mc = plan.resolved_max_cells;
            const size_t max_sketch = 48u + static_cast<size_t>(mc) * plan.sketch_cell_bytes;
            std::vector<uint8_t> sketch(max_sketch);
            size_t sketch_len = 0u;
            CHECK(ocelot_page_sync_emit_sketch(rsync, 0u, mc, sketch.data(), sketch.size(), &sketch_len) == OCELOT_OK);

            /* Step 2: Primary builds 1.0-RTT patch */
            std::vector<uint8_t> patch(plan.max_patch_bytes);
            size_t patch_len = 0u;
            CHECK(ocelot_page_sync_build_patch(
                psync, sketch.data(), &sketch_len, 1u, MockDb::lookup_cb, &primary,
                patch.data(), patch.size(), &patch_len) == OCELOT_OK);

            /* Verify bandwidth win: 31 healed/inserted pages * pb would be 31*pb, patch is much smaller! */
            CHECK(patch_len < 16u * pb);

            /* Step 3: Replica applies patch -> 100% bit-exact database parity in 1.0 RTT! */
            ocelot_page_result_t res{};
            CHECK(ocelot_page_sync_apply(rsync, patch.data(), patch_len, MockDb::lookup_cb, &replica, &res) == OCELOT_OK);
            CHECK(res.action_count == 35u); /* 15 sparse + 5 medium + 5 split + 6 insert + 4 delete */
            CHECK(res.healed_count == 31u);
            CHECK(res.deleted_count == 4u);
            CHECK(res.needs_full_fetch_count == 0u);

            for (size_t i = 0u; i < res.action_count; ++i) {
                const auto& a = res.actions[i];
                if (i > 0u) CHECK(res.actions[i - 1u].page_no < a.page_no);
                if (a.op == OCELOT_PAGE_OP_DELETE) {
                    CHECK(primary.find(a.page_no) == nullptr);
                } else {
                    CHECK(a.op == OCELOT_PAGE_OP_HEALED);
                    const uint8_t* exp_p = primary.find(a.page_no);
                    CHECK(exp_p != nullptr);
                    CHECK(std::memcmp(res.healed_pages + a.healed_offset, exp_p, pb) == 0);
                }
            }
        }
    }
    std::puts("  [PASS] Suite 2: PATCH_1RTT 4/8/16 KiB B-tree sync (sparse + splits + zero-page + insert/delete in 1.0 RTT)");
}

static void test_suite3_forced_tag12_collision_rescue() {
    /*
     * Mine REAL 12-bit sub-block tag collisions (`tags_A[j] == tags_B[j]` with `X_{A,j} != X_{B,j}`)
     * for BOTH `rescue_t = 1` (1 colliding sub-block + 3 non-colliding dirty sub-blocks) and
     * `rescue_t = 2` (2 colliding sub-blocks + 2 non-colliding dirty sub-blocks), and verify
     * `ocelot_page_sync_apply` deterministically locates and heals every collided sub-block via
     * GF(256) `0x11D` Cauchy syndromes (`action.collision_healed == rescue_t`)!
     */
    for (uint8_t rescue_t : {1u, 2u}) {
        ocelot_page_config_t cfg{};
        cfg.page_bytes = 4096u;
        cfg.mode = OCELOT_PAGE_MODE_PATCH_1RTT;
        cfg.subpage_correct_t = rescue_t;
        cfg.max_pages = 16u;
        cfg.max_dirty_pages = 8u;
        cfg.flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION;
        cfg.session_id[0] = static_cast<uint8_t>(0xC0u + rescue_t);

        ocelot_page_plan_t plan{};
        CHECK(ocelot_page_plan(&cfg, 1u, &plan) == OCELOT_OK);

        uint64_t rng = 0x7A6C011ULL + rescue_t;
        std::vector<uint8_t> base_page(4096u);
        fill_prng(base_page.data(), 4096u, rng);

        /* Emit a 1-cell sketch for `base_page` at page_no = 7 to extract its packed 96 B tags! */
        auto get_tag12 = [&](const std::vector<uint8_t>& pg, uint32_t sub_idx) -> uint16_t {
            AlignedBuf ws(plan.workspace_bytes);
            ocelot_page_sync_t* s = nullptr;
            CHECK(ocelot_page_sync_init(&cfg, ws.ptr, plan.workspace_bytes, nullptr, &s) == OCELOT_OK);
            const uint32_t pno = 7u;
            CHECK(ocelot_page_sync_ingest_pages(s, &pno, pg.data(), 4096u, nullptr, nullptr, 1u) == OCELOT_OK);
            std::vector<uint8_t> sk(plan.anchor_sketch_bytes);
            size_t w = 0u;
            CHECK(ocelot_page_sync_emit_sketch(s, 0u, 1u, sk.data(), sk.size(), &w) == OCELOT_OK);
            /* Cell 0 starts at offset 48; repr starts at 48 + 28 = 76; tags96 starts at 76 + 16 = 92 */
            const uint8_t* tags96 = sk.data() + 92u;
            const uint32_t p = sub_idx >> 1u;
            const uint32_t v = static_cast<uint32_t>(tags96[3u * p + 0u]) |
                               (static_cast<uint32_t>(tags96[3u * p + 1u]) << 8u) |
                               (static_cast<uint32_t>(tags96[3u * p + 2u]) << 16u);
            return static_cast<uint16_t>(((sub_idx & 1u) == 0u) ? (v & 0x0FFFu) : ((v >> 12u) & 0x0FFFu));
        };

        std::vector<uint8_t> mod_page = base_page;
        /* Mine `rescue_t` colliding sub-blocks at indices 5 and 29! */
        const uint32_t coll_subs[2] = {5u, 29u};
        for (uint32_t c = 0u; c < rescue_t; ++c) {
            const uint32_t j = coll_subs[c];
            const uint16_t target_tag = get_tag12(base_page, j);
            bool found = false;
            for (uint32_t attempt = 1u; attempt < 100000u; ++attempt) {
                std::memcpy(mod_page.data() + j * 64u, &attempt, 4u);
                mod_page[j * 64u + 63u] ^= 0x3Cu;
                if (std::memcmp(mod_page.data() + j * 64u, base_page.data() + j * 64u, 64u) != 0 &&
                    get_tag12(mod_page, j) == target_tag) {
                    found = true;
                    break;
                }
            }
            CHECK(found);
        }
        /* Plus 2 normal non-colliding dirty sub-blocks at indices 11 and 47 */
        mod_page[11u * 64u + 2u] ^= 0xFFu;
        mod_page[47u * 64u + 9u] ^= 0xAAu;

        MockDb primary, replica;
        primary.put(7u, mod_page.data());
        replica.put(7u, base_page.data());

        AlignedBuf pws(plan.workspace_bytes), rws(plan.workspace_bytes);
        ocelot_page_sync_t *psync = nullptr, *rsync = nullptr;
        CHECK(ocelot_page_sync_init(&cfg, pws.ptr, plan.workspace_bytes, nullptr, &psync) == OCELOT_OK);
        CHECK(ocelot_page_sync_init(&cfg, rws.ptr, plan.workspace_bytes, nullptr, &rsync) == OCELOT_OK);

        const uint32_t pno = 7u;
        CHECK(ocelot_page_sync_ingest_pages(psync, &pno, mod_page.data(), 4096u, nullptr, nullptr, 1u) == OCELOT_OK);
        CHECK(ocelot_page_sync_ingest_pages(rsync, &pno, base_page.data(), 4096u, nullptr, nullptr, 1u) == OCELOT_OK);

        const uint32_t mc = plan.resolved_max_cells;
        std::vector<uint8_t> sketch(48u + mc * plan.sketch_cell_bytes);
        size_t sk_len = 0u;
        CHECK(ocelot_page_sync_emit_sketch(rsync, 0u, mc, sketch.data(), sketch.size(), &sk_len) == OCELOT_OK);

        std::vector<uint8_t> patch(plan.max_patch_bytes);
        size_t patch_len = 0u;
        CHECK(ocelot_page_sync_build_patch(
            psync, sketch.data(), &sk_len, 1u, MockDb::lookup_cb, &primary,
            patch.data(), patch.size(), &patch_len) == OCELOT_OK);

        ocelot_page_result_t res{};
        CHECK(ocelot_page_sync_apply(rsync, patch.data(), patch_len, MockDb::lookup_cb, &replica, &res) == OCELOT_OK);
        CHECK(res.action_count == 1u && res.healed_count == 1u);
        CHECK(res.actions[0].collision_healed == rescue_t);
        CHECK(std::memcmp(res.healed_pages + res.actions[0].healed_offset, mod_page.data(), 4096u) == 0);
    }
    std::puts("  [PASS] Suite 3: Forced 12-bit sub-block tag collisions deterministically healed via 0x11D Cauchy rescue (t=1, 2)");
}

static void test_suite4_oneway_0rtt_and_zero_stall_splits() {
    for (uint16_t pb : {4096u, 8192u, 16384u}) {
        for (uint8_t t : {1u, 2u, 4u, 8u}) {
            const uint32_t sb = pb >> 6u;
            uint64_t rng = 0x900D0000ULL ^ (pb * 31u) ^ t;

            MockDb primary, replica;
            primary.page_bytes = pb;
            replica.page_bytes = pb;

            std::vector<uint8_t> pa(pb), pb_buf(pb);

            /* 30 unchanged pages */
            for (uint32_t i = 1u; i <= 30u; ++i) {
                fill_prng(pa.data(), pb, rng);
                primary.put(i, pa.data());
                replica.put(i, pa.data());
            }
            /* 10 sparse mutations with u = 1..t dirty sub-blocks (including disjoint single-byte edits!) */
            for (uint32_t i = 31u; i <= 40u; ++i) {
                fill_prng(pb_buf.data(), pb, rng);
                pa = pb_buf;
                const uint32_t u = 1u + ((i - 31u) % t);
                for (uint32_t k = 0u; k < u; ++k) {
                    const uint32_t j = (i * 7u + k * 13u) & 63u;
                    /* Disjoint single-byte column edit: sub-block k touches ONLY byte offset k! */
                    pa[j * sb + k] ^= static_cast<uint8_t>(0x37u + k * 11u);
                }
                primary.put(i, pa.data());
                replica.put(i, pb_buf.data());
            }
            /* Dense lanes at every weight through the configured radius. */
            for (uint32_t e = 1u; e <= t; ++e) {
                fill_prng(pb_buf.data(), pb, rng);
                pa = pb_buf;
                for (uint32_t k = 0u; k < e; ++k) {
                    for (uint32_t b = 0u; b < sb; ++b) {
                        pa[(63u - k * 7u) * sb + b] ^= static_cast<uint8_t>(1u + splitmix64(rng) % 255u);
                    }
                }
                primary.put(70u + e, pa.data());
                replica.put(70u + e, pb_buf.data());
            }
            /* 6 heavy 64/64-cacheline B-tree page splits (u = 64 > t) -> MUST peel with ZERO stall into needs_full_fetch! */
            for (uint32_t i = 41u; i <= 46u; ++i) {
                fill_prng(pa.data(), pb, rng);
                fill_prng(pb_buf.data(), pb, rng);
                primary.put(i, pa.data());
                replica.put(i, pb_buf.data());
            }
            /* 2 sparse new-page INSERTs (<= t non-zero sub-blocks -> healed in 0-RTT!) + 2 dense new-page INSERTs (-> needs_full_fetch) */
            for (uint32_t i = 50u; i <= 51u; ++i) {
                std::memset(pa.data(), 0, pb);
                pa[((i * 5u) & 63u) * sb + 0u] = 0xDEu;
                primary.put(i, pa.data());
            }
            for (uint32_t i = 52u; i <= 53u; ++i) {
                fill_prng(pa.data(), pb, rng);
                primary.put(i, pa.data());
            }
            /* 3 deleted pages */
            for (uint32_t i = 60u; i <= 62u; ++i) {
                fill_prng(pb_buf.data(), pb, rng);
                replica.put(i, pb_buf.data());
            }

            ocelot_page_config_t cfg{};
            cfg.page_bytes = pb;
            cfg.mode = OCELOT_PAGE_MODE_ONEWAY_0RTT;
            cfg.subpage_correct_t = t;
            cfg.max_pages = 128u;
            cfg.max_dirty_pages = 64u;
            cfg.flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION;
            cfg.session_id[0] = static_cast<uint8_t>(0x50u + t);
            cfg.session_id[1] = static_cast<uint8_t>(pb >> 8u);

            ocelot_page_plan_t plan{};
            CHECK(ocelot_page_plan(&cfg, 1u, &plan) == OCELOT_OK);
            AlignedBuf pws(plan.workspace_bytes), rws(plan.workspace_bytes);
            ocelot_page_sync_t *psync = nullptr, *rsync = nullptr;
            CHECK(ocelot_page_sync_init(&cfg, pws.ptr, plan.workspace_bytes, nullptr, &psync) == OCELOT_OK);
            CHECK(ocelot_page_sync_init(&cfg, rws.ptr, plan.workspace_bytes, nullptr, &rsync) == OCELOT_OK);

            CHECK(ocelot_page_sync_ingest_pages(
                psync, primary.page_nos.data(), primary.pages.data(), pb, nullptr, nullptr, primary.page_nos.size()) == OCELOT_OK);
            CHECK(ocelot_page_sync_ingest_pages(
                rsync, replica.page_nos.data(), replica.pages.data(), pb, nullptr, nullptr, replica.page_nos.size()) == OCELOT_OK);

            /* Primary pushes 0-RTT syndrome sketch in 2 streaming frames (anchor [0,16) + continuation [16, mc)) */
            const uint32_t mc = plan.resolved_max_cells;
            std::vector<uint8_t> f0(plan.anchor_sketch_bytes);
            size_t w0 = 0u;
            CHECK(ocelot_page_sync_emit_sketch(psync, 0u, 16u, f0.data(), f0.size(), &w0) == OCELOT_OK);

            ocelot_page_result_t res{};
            const ocelot_status_t st0 = ocelot_page_sync_apply(rsync, f0.data(), w0, MockDb::lookup_cb, &replica, &res);
            if (st0 == OCELOT_NEED_MORE) {
                std::vector<uint8_t> f1(20u + (mc - 16u) * plan.sketch_cell_bytes);
                size_t w1 = 0u;
                CHECK(ocelot_page_sync_emit_sketch(psync, 16u, mc - 16u, f1.data(), f1.size(), &w1) == OCELOT_OK);
                CHECK(ocelot_page_sync_apply(rsync, f1.data(), w1, MockDb::lookup_cb, &replica, &res) == OCELOT_OK);
            } else {
                CHECK(st0 == OCELOT_OK);
            }

            CHECK(res.action_count == 23u + t);
            CHECK(res.healed_count == 12u + t);
            CHECK(res.deleted_count == 3u);
            CHECK(res.needs_full_fetch_count == 8u); /* 6 heavy splits + 2 dense inserts peeled with 0 stall! */

            for (size_t i = 0u; i < res.action_count; ++i) {
                const auto& a = res.actions[i];
                if (a.op == OCELOT_PAGE_OP_HEALED) {
                    const uint8_t* exp_p = primary.find(a.page_no);
                    CHECK(exp_p != nullptr);
                    CHECK(std::memcmp(res.healed_pages + a.healed_offset, exp_p, pb) == 0);
                }
            }
        }
    }
    std::puts("  [PASS] Suite 4: ONEWAY_0RTT (4/8/16 KiB x t=1,2,4,8, disjoint byte columns & 0-stall heavy-split peeling)");
}

static uint32_t check_page_repair_isas(MockDb& primary, MockDb& replica, uint8_t t) {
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

    std::vector<uint8_t> ref_sketch;
    uint32_t tested_isas = 0u;
    for (ocelot_isa_t isa : all_isas) {
        ocelot_page_config_t cfg{};
        cfg.page_bytes = 4096u;
        cfg.mode = OCELOT_PAGE_MODE_ONEWAY_0RTT;
        cfg.subpage_correct_t = t;
        cfg.isa = static_cast<uint8_t>(isa);
        cfg.max_pages = 128u;
        cfg.max_dirty_pages = 32u;
        cfg.flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION;
        cfg.session_id[0] = 0xA9u;

        ocelot_page_plan_t plan{};
        const ocelot_status_t pst = ocelot_page_plan(&cfg, 1u, &plan);
        if (pst == OCELOT_UNSUPPORTED_ISA) continue;
        CHECK(pst == OCELOT_OK);
        ++tested_isas;

        AlignedBuf pws(plan.workspace_bytes), rws(plan.workspace_bytes);
        ocelot_page_sync_t *ps = nullptr, *rs = nullptr;
        CHECK(ocelot_page_sync_init(&cfg, pws.ptr, plan.workspace_bytes, nullptr, &ps) == OCELOT_OK);
        CHECK(ocelot_page_sync_init(&cfg, rws.ptr, plan.workspace_bytes, nullptr, &rs) == OCELOT_OK);

        CHECK(ocelot_page_sync_ingest_pages(ps, primary.page_nos.data(), primary.pages.data(), 4096u, nullptr, nullptr, 80u) == OCELOT_OK);
        CHECK(ocelot_page_sync_ingest_pages(rs, replica.page_nos.data(), replica.pages.data(), 4096u, nullptr, nullptr, 80u) == OCELOT_OK);

        const uint32_t mc = plan.resolved_max_cells;
        std::vector<uint8_t> sk(48u + mc * plan.sketch_cell_bytes);
        size_t w = 0u;
        CHECK(ocelot_page_sync_emit_sketch(ps, 0u, mc, sk.data(), sk.size(), &w) == OCELOT_OK);
        if (ref_sketch.empty()) ref_sketch = sk;
        else CHECK(sk == ref_sketch);

        ocelot_page_result_t res{};
        CHECK(ocelot_page_sync_apply(rs, sk.data(), w, MockDb::lookup_cb, &replica, &res) == OCELOT_OK);
        CHECK(res.action_count == 23u);
        for (size_t k = 0u; k < res.action_count; ++k) {
            const auto& a = res.actions[k];
            CHECK(a.page_no >= 1u && a.page_no <= 23u);
            const uint32_t errors = a.page_no <= 13u ? 2u : (a.page_no == 14u ? 8u : a.page_no - 14u);
            if (errors > t) {
                CHECK(a.op == OCELOT_PAGE_OP_NEEDS_FULL_FETCH);
            } else {
                CHECK(a.op == OCELOT_PAGE_OP_HEALED);
                CHECK(a.dirty_subblocks == errors);
                CHECK(std::memcmp(res.healed_pages + a.healed_offset, primary.find(a.page_no), 4096u) == 0);
            }
        }
    }
    CHECK(tested_isas >= 1u);
    return tested_isas;
}

static void test_suite5_mt_zero_alloc_hostile_and_cross_isa() {
    uint64_t rng = 0x1234FEDC5678BA98ULL;
    MockDb primary, replica;
    std::vector<uint8_t> pa(4096u), pb(4096u);
    for (uint32_t i = 1u; i <= 80u; ++i) {
        fill_prng(pb.data(), 4096u, rng);
        pa = pb;
        if (i <= 12u) {
            pa[(i & 63u) * 64u + 5u] ^= 0x77u;
            pa[((i + 17u) & 63u) * 64u + 61u] ^= 0xCCu;
        }
        primary.put(i, pa.data());
        replica.put(i, pb.data());
    }

    /* 1. 1T vs 4T bit-exact parity & 0 hot-path heap allocations */
    {
        ocelot_page_config_t cfg{};
        cfg.page_bytes = 4096u;
        cfg.mode = OCELOT_PAGE_MODE_ONEWAY_0RTT;
        cfg.subpage_correct_t = 4u;
        cfg.max_pages = 128u;
        cfg.max_dirty_pages = 32u;
        cfg.flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION;
        cfg.session_id[0] = 0x91u;

        ocelot_page_plan_t p1{}, p4{};
        CHECK(ocelot_page_plan(&cfg, 1u, &p1) == OCELOT_OK);
        CHECK(ocelot_page_plan(&cfg, 4u, &p4) == OCELOT_OK);
        AlignedBuf ws1(p1.workspace_bytes), ws4(p4.workspace_bytes), rws(p1.workspace_bytes);
        AlignedBuf sc4(3u * p4.mt_worker_scratch_bytes);

        std::atomic<uint32_t> pool_calls{0u};
        ocelot_exec_t ex4{};
        ex4.num_threads = 4u;
        ex4.thread_fn = sync_4t_pool;
        ex4.pool_ctx = &pool_calls;
        ex4.scratch = sc4.ptr;
        ex4.scratch_bytes = 3u * p4.mt_worker_scratch_bytes;

        ocelot_page_sync_t *s1 = nullptr, *s4 = nullptr, *rs = nullptr;
        CHECK(ocelot_page_sync_init(&cfg, ws1.ptr, p1.workspace_bytes, nullptr, &s1) == OCELOT_OK);
        CHECK(ocelot_page_sync_init(&cfg, ws4.ptr, p4.workspace_bytes, &ex4, &s4) == OCELOT_OK);
        CHECK(ocelot_page_sync_init(&cfg, rws.ptr, p1.workspace_bytes, nullptr, &rs) == OCELOT_OK);

        const uint32_t mc = p1.resolved_max_cells;
        std::vector<uint8_t> sk1(48u + mc * p1.sketch_cell_bytes), sk4(48u + mc * p1.sketch_cell_bytes);

        g_page_alloc_violations.store(0u, std::memory_order_relaxed);
        g_page_trap_alloc.store(true, std::memory_order_release);

        CHECK(ocelot_page_sync_ingest_pages(s1, primary.page_nos.data(), primary.pages.data(), 4096u, nullptr, nullptr, 80u) == OCELOT_OK);
        CHECK(ocelot_page_sync_ingest_pages(s4, primary.page_nos.data(), primary.pages.data(), 4096u, nullptr, nullptr, 80u) == OCELOT_OK);
        CHECK(ocelot_page_sync_ingest_pages(rs, replica.page_nos.data(), replica.pages.data(), 4096u, nullptr, nullptr, 80u) == OCELOT_OK);

        size_t w1 = 0u, w4 = 0u;
        CHECK(ocelot_page_sync_emit_sketch(s1, 0u, mc, sk1.data(), sk1.size(), &w1) == OCELOT_OK);
        CHECK(ocelot_page_sync_emit_sketch(s4, 0u, mc, sk4.data(), sk4.size(), &w4) == OCELOT_OK);

        ocelot_page_result_t res{};
        CHECK(ocelot_page_sync_apply(rs, sk4.data(), w4, MockDb::lookup_cb, &replica, &res) == OCELOT_OK);

        g_page_trap_alloc.store(false, std::memory_order_release);

        CHECK(g_page_alloc_violations.load(std::memory_order_relaxed) == 0ULL);
        CHECK(pool_calls.load(std::memory_order_relaxed) >= 4u);
        CHECK(w1 == w4 && sk1 == sk4);
        CHECK(res.healed_count == 12u);

        /* Test reset(keep_pages = 1) + hostile 1-bit sketch corruption rejection */
        cfg.session_id[0] ^= 0x33u;
        CHECK(ocelot_page_sync_reset(s1, &cfg, nullptr, 1u) == OCELOT_OK);
        CHECK(ocelot_page_sync_reset(rs, &cfg, nullptr, 1u) == OCELOT_OK);
        CHECK(ocelot_page_sync_emit_sketch(s1, 0u, mc, sk1.data(), sk1.size(), &w1) == OCELOT_OK);
        sk1[35] ^= 0x01u; /* Flip 1 bit in DualVtc128 */
        CHECK(ocelot_page_sync_apply(rs, sk1.data(), w1, MockDb::lookup_cb, &replica, &res) == OCELOT_CORRUPT);
    }

    /* Two changes cancel in row zero (power one): 1*2 XOR 2*1 = 0.
     * The next page discovers eight disjoint one-byte errors in reverse
     * mask order. The last page exceeds the radius by one. */
    for (uint32_t i = 13u; i <= 23u; ++i) {
        std::memcpy(pa.data(), replica.find(i), pa.size());
        if (i == 13u) {
            pa[63u] ^= 2u;
            pa[64u + 63u] ^= 1u;
        } else if (i == 14u) {
            for (uint32_t k = 0u; k < 8u; ++k) pa[(63u - k * 9u) * 64u + k] ^= 1u;
        } else {
            for (uint32_t k = 0u; k < i - 14u; ++k) {
                for (uint32_t b = 0u; b < 64u; ++b) {
                    pa[k * 64u + b] ^= static_cast<uint8_t>(1u + splitmix64(rng) % 255u);
                }
            }
        }
        primary.put(i, pa.data());
    }

    const uint32_t tested_isas = check_page_repair_isas(primary, replica, 1u);
    for (uint8_t t : {2u, 4u, 8u}) CHECK(check_page_repair_isas(primary, replica, t) == tested_isas);
    std::printf("  [PASS] Suite 5: 4T 1T==4T parity, 0 heap allocs, hostile VTC rejection & Cross-ISA parity (%u ISAs)\n", tested_isas);
}

static void noop_page_broken_pool(void*, uint32_t, ocelot_task_fn_t, void*) {}

static ocelot_status_t fail_second_page_lookup(void* ctx, uint32_t page_no, const void** out_ptr) {
    auto* count = static_cast<uint32_t*>(ctx);
    ++(*count);
    if (*count >= 2u) {
        *out_ptr = nullptr;
        return OCELOT_MISSING_KEY;
    }
    static const uint8_t dummy_zero[4096] = {};
    (void)page_no;
    *out_ptr = dummy_zero;
    return OCELOT_OK;
}

static void test_suite6_round3_bug_regressions() {
    static constexpr uint8_t kExp[32] = {
        0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01,
        0x12,0x23,0x34,0x45,0x56,0x67,0x78,0x89,0x9a,0xab,0xbc,0xcd,0xde,0xef,0xf0,0x02
    };

    /* 1. B-BUG-P1-04: reset(keep_pages=1) with new session_id reconciled against fresh peer at new session_id */
    for (uint8_t mode : {uint8_t{OCELOT_PAGE_MODE_PATCH_1RTT}, uint8_t{OCELOT_PAGE_MODE_ONEWAY_0RTT}}) {
        for (uint8_t prf : {uint8_t{OCELOT_PRF_AES128_MMO}, uint8_t{OCELOT_PRF_SIPHASH24}}) {
            uint64_t rng = 0x5152535455565758ULL ^ (mode * 17u) ^ prf;
            MockDb db_a, db_b;
            std::vector<uint8_t> pg(4096u);
            for (uint32_t pno = 1u; pno <= 64u; ++pno) {
                fill_prng(pg.data(), 4096u, rng);
                db_a.put(pno, pg.data());
                db_b.put(pno, pg.data());
            }

            ocelot_page_config_t cfg_s1{};
            cfg_s1.page_bytes = 4096u;
            cfg_s1.mode = mode;
            cfg_s1.subpage_correct_t = (mode == OCELOT_PAGE_MODE_PATCH_1RTT) ? 1u : 2u;
            cfg_s1.prf = prf;
            cfg_s1.max_pages = 128u;
            cfg_s1.max_dirty_pages = 16u;
            cfg_s1.session_id[0] = 0x01u;
            cfg_s1.exporter_32 = kExp;

            ocelot_page_plan_t plan{};
            CHECK(ocelot_page_plan(&cfg_s1, 1u, &plan) == OCELOT_OK);
            AlignedBuf ws_a(plan.workspace_bytes), ws_b(plan.workspace_bytes);
            ocelot_page_sync_t *sa = nullptr, *sb = nullptr;
            CHECK(ocelot_page_sync_init(&cfg_s1, ws_a.ptr, plan.workspace_bytes, nullptr, &sa) == OCELOT_OK);
            CHECK(ocelot_page_sync_ingest_pages(sa, db_a.page_nos.data(), db_a.pages.data(), 4096u, nullptr, nullptr, 64u) == OCELOT_OK);

            /* Rotate session_id S1 -> S2 on A with keep_pages = 1 */
            ocelot_page_config_t cfg_s2 = cfg_s1;
            cfg_s2.session_id[0] = 0x02u;
            cfg_s2.session_id[7] = 0x99u;
            CHECK(ocelot_page_sync_reset(sa, &cfg_s2, nullptr, 1u) == OCELOT_OK);

            /* Changing PRF or exporter with keep_pages = 1 must be rejected */
            ocelot_page_config_t bad_prf = cfg_s2;
            bad_prf.prf = static_cast<uint8_t>(prf ^ 1u);
            CHECK(ocelot_page_sync_reset(sa, &bad_prf, nullptr, 1u) == OCELOT_INVALID_INPUT);

            /* Mutate ONLY page 17 on A under session S2 */
            std::vector<uint8_t> mod17(db_a.find(17u), db_a.find(17u) + 4096u);
            mod17[3u * 64u + 5u] ^= 0x5Au;
            db_a.put(17u, mod17.data());
            const uint32_t p17 = 17u;
            CHECK(ocelot_page_sync_ingest_pages(sa, &p17, mod17.data(), 4096u, nullptr, nullptr, 1u) == OCELOT_OK);

            /* Fresh replica B initialized directly at session S2! */
            CHECK(ocelot_page_sync_init(&cfg_s2, ws_b.ptr, plan.workspace_bytes, nullptr, &sb) == OCELOT_OK);
            CHECK(ocelot_page_sync_ingest_pages(sb, db_b.page_nos.data(), db_b.pages.data(), 4096u, nullptr, nullptr, 64u) == OCELOT_OK);

            const uint32_t mc = plan.resolved_max_cells;
            std::vector<uint8_t> sk(48u + mc * plan.sketch_cell_bytes);
            size_t sk_len = 0u;
            ocelot_page_result_t res{};
            if (mode == OCELOT_PAGE_MODE_PATCH_1RTT) {
                CHECK(ocelot_page_sync_emit_sketch(sb, 0u, mc, sk.data(), sk.size(), &sk_len) == OCELOT_OK);
                std::vector<uint8_t> patch(plan.max_patch_bytes);
                size_t plen = 0u;
                CHECK(ocelot_page_sync_build_patch(sa, sk.data(), &sk_len, 1u, MockDb::lookup_cb, &db_a, patch.data(), patch.size(), &plen) == OCELOT_OK);
                CHECK(ocelot_page_sync_apply(sb, patch.data(), plen, MockDb::lookup_cb, &db_b, &res) == OCELOT_OK);
            } else {
                CHECK(ocelot_page_sync_emit_sketch(sa, 0u, mc, sk.data(), sk.size(), &sk_len) == OCELOT_OK);
                CHECK(ocelot_page_sync_apply(sb, sk.data(), sk_len, MockDb::lookup_cb, &db_b, &res) == OCELOT_OK);
            }
            CHECK(res.action_count == 1u && res.healed_count == 1u);
            CHECK(res.actions[0].page_no == 17u);
            CHECK(std::memcmp(res.healed_pages + res.actions[0].healed_offset, mod17.data(), 4096u) == 0);
        }
    }

    /* 2. B-BUG-P2-04: PATCH_1RTT unrecoverable (> t) 12-bit tag collision on 1 page downgrades ONLY that page
     *    to NEEDS_FULL_FETCH while healing other dirty pages in the same patch! */
    {
        ocelot_page_config_t cfg{};
        cfg.page_bytes = 4096u;
        cfg.mode = OCELOT_PAGE_MODE_PATCH_1RTT;
        cfg.subpage_correct_t = 1u; /* rescue_t = 1 -> 2 colliding sub-blocks exceed t! */
        cfg.max_pages = 32u;
        cfg.max_dirty_pages = 8u;
        cfg.flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION;
        cfg.session_id[0] = 0x84u;

        ocelot_page_plan_t plan{};
        CHECK(ocelot_page_plan(&cfg, 1u, &plan) == OCELOT_OK);

        auto get_tag12 = [&](uint32_t pno, const std::vector<uint8_t>& pg, uint32_t sub_idx) -> uint16_t {
            AlignedBuf tws(plan.workspace_bytes);
            ocelot_page_sync_t* ts = nullptr;
            CHECK(ocelot_page_sync_init(&cfg, tws.ptr, plan.workspace_bytes, nullptr, &ts) == OCELOT_OK);
            CHECK(ocelot_page_sync_ingest_pages(ts, &pno, pg.data(), 4096u, nullptr, nullptr, 1u) == OCELOT_OK);
            std::vector<uint8_t> sk(plan.anchor_sketch_bytes);
            size_t w = 0u;
            CHECK(ocelot_page_sync_emit_sketch(ts, 0u, 1u, sk.data(), sk.size(), &w) == OCELOT_OK);
            const uint8_t* tags96 = sk.data() + 92u;
            const uint32_t p = sub_idx >> 1u;
            const uint32_t v = static_cast<uint32_t>(tags96[3u * p + 0u]) |
                               (static_cast<uint32_t>(tags96[3u * p + 1u]) << 8u) |
                               (static_cast<uint32_t>(tags96[3u * p + 2u]) << 16u);
            return static_cast<uint16_t>(((sub_idx & 1u) == 0u) ? (v & 0x0FFFu) : ((v >> 12u) & 0x0FFFu));
        };

        uint64_t rng = 0xCAFEBABE12345678ULL;
        std::vector<uint8_t> p1_b(4096u), p2_b(4096u);
        fill_prng(p1_b.data(), 4096u, rng);
        fill_prng(p2_b.data(), 4096u, rng);
        std::vector<uint8_t> p1_a = p1_b, p2_a = p2_b;
        p1_a[4u * 64u + 1u] ^= 0x77u; /* normal 1-subblock mutation on page 1 */

        /* Mine 2 > t colliding sub-blocks (indices 3 and 19) + 1 normal dirty sub-block (index 40) on page 2 */
        for (uint32_t j : {3u, 19u}) {
            const uint16_t tgt = get_tag12(2u, p2_b, j);
            bool found = false;
            for (uint32_t att = 1u; att < 100000u; ++att) {
                std::memcpy(p2_a.data() + j * 64u, &att, 4u);
                p2_a[j * 64u + 63u] ^= 0x51u;
                if (std::memcmp(p2_a.data() + j * 64u, p2_b.data() + j * 64u, 64u) != 0 &&
                    get_tag12(2u, p2_a, j) == tgt) {
                    found = true;
                    break;
                }
            }
            CHECK(found);
        }
        p2_a[40u * 64u + 2u] ^= 0x33u;

        MockDb prim, rep;
        prim.put(1u, p1_a.data()); prim.put(2u, p2_a.data());
        rep.put(1u, p1_b.data());  rep.put(2u, p2_b.data());

        AlignedBuf pws(plan.workspace_bytes), rws(plan.workspace_bytes);
        ocelot_page_sync_t *ps = nullptr, *rs = nullptr;
        CHECK(ocelot_page_sync_init(&cfg, pws.ptr, plan.workspace_bytes, nullptr, &ps) == OCELOT_OK);
        CHECK(ocelot_page_sync_init(&cfg, rws.ptr, plan.workspace_bytes, nullptr, &rs) == OCELOT_OK);
        CHECK(ocelot_page_sync_ingest_pages(ps, prim.page_nos.data(), prim.pages.data(), 4096u, nullptr, nullptr, 2u) == OCELOT_OK);
        CHECK(ocelot_page_sync_ingest_pages(rs, rep.page_nos.data(), rep.pages.data(), 4096u, nullptr, nullptr, 2u) == OCELOT_OK);

        const uint32_t mc = plan.resolved_max_cells;
        std::vector<uint8_t> sk(48u + mc * plan.sketch_cell_bytes);
        size_t sk_len = 0u;
        CHECK(ocelot_page_sync_emit_sketch(rs, 0u, mc, sk.data(), sk.size(), &sk_len) == OCELOT_OK);

        /* B-BUG-P2-39: failing primary_lookup_fn on 2nd dirty page leaves patch_dst untouched and written_out == 0 */
        std::vector<uint8_t> patch(plan.max_patch_bytes, 0xAAu);
        size_t plen = 999u;
        uint32_t cb_cnt = 0u;
        CHECK(ocelot_page_sync_build_patch(ps, sk.data(), &sk_len, 1u, fail_second_page_lookup, &cb_cnt, patch.data(), patch.size(), &plen) == OCELOT_MISSING_KEY);
        CHECK(plen == 0u && patch[0] == 0xAAu && patch[32] == 0xAAu);

        CHECK(ocelot_page_sync_build_patch(ps, nullptr, nullptr, 0u, MockDb::lookup_cb, &prim, patch.data(), patch.size(), &plen) == OCELOT_OK);
        ocelot_page_result_t res{};
        CHECK(ocelot_page_sync_apply(rs, patch.data(), plen, MockDb::lookup_cb, &rep, &res) == OCELOT_OK);
        CHECK(res.action_count == 2u && res.healed_count == 1u && res.needs_full_fetch_count == 1u);
        CHECK(res.actions[0].page_no == 1u && res.actions[0].op == OCELOT_PAGE_OP_HEALED);
        CHECK(std::memcmp(res.healed_pages + res.actions[0].healed_offset, p1_a.data(), 4096u) == 0);
        CHECK(res.actions[1].page_no == 2u && res.actions[1].op == OCELOT_PAGE_OP_NEEDS_FULL_FETCH);
        CHECK(res.needs_full_fetch[0].page_no == 2u);
    }

    /* 3. B-BUG-P1-23 (reset exec=nullptr -> 1T), B-BUG-P2-07 (broken MT thread_fn -> BAD_STATE),
     *    B-BUG-P2-03 (overflowing cell_start+cell_count), B-BUG-P2-08 (overloaded max_cells -> EXHAUSTED) */
    {
        ocelot_page_config_t cfg{};
        cfg.page_bytes = 4096u;
        cfg.mode = OCELOT_PAGE_MODE_ONEWAY_0RTT;
        cfg.subpage_correct_t = 1u;
        cfg.max_pages = 64u;
        cfg.max_dirty_pages = 32u;
        cfg.max_cells = 16u;
        cfg.flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION;
        cfg.session_id[0] = 0x85u;

        ocelot_page_plan_t p4{};
        CHECK(ocelot_page_plan(&cfg, 4u, &p4) == OCELOT_OK);
        AlignedBuf ws(p4.workspace_bytes), sc_bad(p4.mt_worker_scratch_bytes * 3u);
        ocelot_exec_t bad_ex{4u, noop_page_broken_pool, nullptr, sc_bad.ptr, sc_bad.len};
        ocelot_page_sync_t* ps = nullptr;
        CHECK(ocelot_page_sync_init(&cfg, ws.ptr, p4.workspace_bytes, &bad_ex, &ps) == OCELOT_OK);

        std::vector<uint32_t> pnos(40u);
        std::vector<uint8_t> pgs(40u * 4096u, 0x42u);
        for (uint32_t i = 0u; i < 40u; ++i) {
            pnos[i] = i + 1u;
            pgs[i * 4096u] = static_cast<uint8_t>(i + 1u);
        }
        /* Broken 4T thread_fn must fail closed with OCELOT_BAD_STATE */
        CHECK(ocelot_page_sync_ingest_pages(ps, pnos.data(), pgs.data(), 4096u, nullptr, nullptr, 40u) == OCELOT_BAD_STATE);

        /* Reset with exec=nullptr drops broken 4T exec back to serial 1T! */
        CHECK(ocelot_page_sync_reset(ps, nullptr, nullptr, 0u) == OCELOT_OK);
        CHECK(ocelot_page_sync_ingest_pages(ps, pnos.data(), pgs.data(), 4096u, nullptr, nullptr, 28u) == OCELOT_OK);

        AlignedBuf rws(p4.workspace_bytes);
        ocelot_page_sync_t* rs = nullptr;
        CHECK(ocelot_page_sync_init(&cfg, rws.ptr, p4.workspace_bytes, nullptr, &rs) == OCELOT_OK);

        std::vector<uint8_t> sk(48u + 16u * p4.sketch_cell_bytes);
        size_t sk_len = 0u;
        CHECK(ocelot_page_sync_emit_sketch(ps, 0u, 16u, sk.data(), sk.size(), &sk_len) == OCELOT_OK);
        ocelot_page_result_t res{};
        /* 28 dirty pages into all 16 provisioned cells -> cannot peel, all cells exhausted -> OCELOT_EXHAUSTED! */
        CHECK(ocelot_page_sync_apply(rs, sk.data(), sk_len, nullptr, nullptr, &res) == OCELOT_EXHAUSTED);

        /* Crafted 0x21 continuation frame with cell_start = 0xFFFFFFFF, cell_count = 2 -> OCELOT_INVALID_SIZE */
        CHECK(ocelot_page_sync_reset(rs, nullptr, nullptr, 0u) == OCELOT_OK);
        uint8_t bad_cont[20 + 2 * 256] = {};
        const uint32_t magic = OCELOT_PAGE_WIRE_MAGIC_SKETCH;
        std::memcpy(bad_cont + 0u, &magic, 4u);
        bad_cont[4] = 0x21u;
        bad_cont[5] = sk[6];
        bad_cont[6] = sk[7];
        bad_cont[7] = 4u; /* 4 KiB */
        const uint32_t cs_ov = 0xFFFFFFFFu, cc_ov = 2u;
        std::memcpy(bad_cont + 8u, &cs_ov, 4u);
        std::memcpy(bad_cont + 12u, &cc_ov, 4u);
        std::memcpy(bad_cont + 16u, cfg.session_id, 4u);
        CHECK(ocelot_page_sync_apply(rs, bad_cont, 20u + 2u * p4.sketch_cell_bytes, nullptr, nullptr, &res) == OCELOT_INVALID_SIZE);
    }

    std::puts("  [PASS] Suite 6: Round-3 P1/P2 regressions (keep_pages=1 session rotation, >t sparse collision NEEDS_FULL_FETCH, preflight lookup, broken MT pool, EXHAUSTED)");
}


static void test_suite7_round5_public_session_and_digest_only() {
    /* 1. PUBLIC_SESSION fail-closed when exporter_32 == nullptr */
    {
        uint8_t exp[32]{};
        for (uint32_t i = 0u; i < 32u; ++i) exp[i] = static_cast<uint8_t>(0x88u ^ i);

        ocelot_page_config_t cfg{};
        cfg.page_bytes = 4096u;
        cfg.mode = OCELOT_PAGE_MODE_PATCH_1RTT;
        cfg.max_pages = 32u;
        cfg.max_dirty_pages = 8u;
        cfg.session_id[0] = 0x99u;

        ocelot_page_plan_t plan{};
        CHECK(ocelot_page_plan(&cfg, 1u, &plan) == OCELOT_INVALID_INPUT);

        cfg.exporter_32 = exp;
        CHECK(ocelot_page_plan(&cfg, 1u, &plan) == OCELOT_OK);

        AlignedBuf ws(plan.workspace_bytes);
        ocelot_page_sync_t* ps = nullptr;
        ocelot_page_config_t no_exp = cfg;
        no_exp.exporter_32 = nullptr;
        CHECK(ocelot_page_sync_init(&no_exp, ws.ptr, plan.workspace_bytes, nullptr, &ps) == OCELOT_INVALID_INPUT);
        CHECK(ps == nullptr);

        CHECK(ocelot_page_sync_init(&cfg, ws.ptr, plan.workspace_bytes, nullptr, &ps) == OCELOT_OK);
        CHECK(ocelot_page_sync_reset(ps, &no_exp, nullptr, 0u) == OCELOT_INVALID_INPUT);
    }

    /* 2. OCELOT_PAGE_FLAG_DIGEST_ONLY end-to-end PATCH_1RTT reconciliation across 4/8/16 KiB pages */
    for (uint16_t pb : {4096u, 8192u, 16384u}) {
        uint64_t rng = 0xD16E5700ULL ^ pb;
        MockDb primary, replica;
        primary.page_bytes = pb;
        replica.page_bytes = pb;

        std::vector<uint8_t> pa(pb), pb_buf(pb);
        for (uint32_t i = 1u; i <= 20u; ++i) {
            fill_prng(pa.data(), pb, rng);
            primary.put(i, pa.data());
            replica.put(i, pa.data());
        }
        /* 4 modified pages + 2 inserted pages + 2 deleted pages */
        for (uint32_t i = 21u; i <= 24u; ++i) {
            fill_prng(pb_buf.data(), pb, rng);
            pa = pb_buf;
            pa[17u] ^= 0x5Au;
            primary.put(i, pa.data());
            replica.put(i, pb_buf.data());
        }
        for (uint32_t i = 30u; i <= 31u; ++i) {
            fill_prng(pa.data(), pb, rng);
            primary.put(i, pa.data());
        }
        for (uint32_t i = 40u; i <= 41u; ++i) {
            fill_prng(pb_buf.data(), pb, rng);
            replica.put(i, pb_buf.data());
        }

        ocelot_page_config_t cfg{};
        cfg.page_bytes = pb;
        cfg.mode = OCELOT_PAGE_MODE_PATCH_1RTT;
        cfg.flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION | OCELOT_PAGE_FLAG_DIGEST_ONLY;
        cfg.max_pages = 64u;
        cfg.max_dirty_pages = 16u;
        cfg.session_id[0] = 0xD1u;
        cfg.session_id[1] = static_cast<uint8_t>(pb >> 8u);

        ocelot_page_plan_t plan{};
        CHECK(ocelot_page_plan(&cfg, 1u, &plan) == OCELOT_OK);
        CHECK(plan.sketch_cell_bytes == 44u);

        AlignedBuf pws(plan.workspace_bytes), rws(plan.workspace_bytes);
        ocelot_page_sync_t *ps = nullptr, *rs = nullptr;
        CHECK(ocelot_page_sync_init(&cfg, pws.ptr, plan.workspace_bytes, nullptr, &ps) == OCELOT_OK);
        CHECK(ocelot_page_sync_init(&cfg, rws.ptr, plan.workspace_bytes, nullptr, &rs) == OCELOT_OK);

        CHECK(ocelot_page_sync_ingest_pages(ps, primary.page_nos.data(), primary.pages.data(), pb, nullptr, nullptr, primary.page_nos.size()) == OCELOT_OK);
        CHECK(ocelot_page_sync_ingest_pages(rs, replica.page_nos.data(), replica.pages.data(), pb, nullptr, nullptr, replica.page_nos.size()) == OCELOT_OK);

        const uint32_t mc = plan.resolved_max_cells;
        std::vector<uint8_t> sk(48u + mc * plan.sketch_cell_bytes);
        size_t sk_len = 0u;
        CHECK(ocelot_page_sync_emit_sketch(rs, 0u, mc, sk.data(), sk.size(), &sk_len) == OCELOT_OK);

        std::vector<uint8_t> patch(plan.max_patch_bytes);
        size_t plen = 0u;
        CHECK(ocelot_page_sync_build_patch(ps, sk.data(), &sk_len, 1u, MockDb::lookup_cb, &primary, patch.data(), patch.size(), &plen) == OCELOT_OK);

        ocelot_page_result_t res{};
        CHECK(ocelot_page_sync_apply(rs, patch.data(), plen, MockDb::lookup_cb, &replica, &res) == OCELOT_OK);
        CHECK(res.action_count == 8u && res.healed_count == 6u && res.deleted_count == 2u && res.needs_full_fetch_count == 0u);
        for (size_t i = 0u; i < res.action_count; ++i) {
            const auto& a = res.actions[i];
            if (a.op == OCELOT_PAGE_OP_HEALED) {
                CHECK(std::memcmp(res.healed_pages + a.healed_offset, primary.find(a.page_no), pb) == 0);
            }
        }
    }
    std::puts("  [PASS] Suite 7: Round-5 PUBLIC_SESSION fail-closed & OCELOT_PAGE_FLAG_DIGEST_ONLY (44 B cells, 4/8/16 KiB)");
}

static inline uint64_t r6_rotl64(uint64_t x, unsigned b) noexcept {
    return (x << b) | (x >> (64u - b));
}
static inline void r6_sipround(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
    v0 += v1; v1 = r6_rotl64(v1, 13u); v1 ^= v0; v0 = r6_rotl64(v0, 32u);
    v2 += v3; v3 = r6_rotl64(v3, 16u); v3 ^= v2;
    v0 += v3; v3 = r6_rotl64(v3, 21u); v3 ^= v0;
    v2 += v1; v1 = r6_rotl64(v1, 17u); v1 ^= v2; v2 = r6_rotl64(v2, 32u);
}
static void r6_sign_public_ocpd(const uint8_t sid[16], uint32_t entry_count, uint8_t* buf, size_t body_len) noexcept {
    auto ld64 = [](const uint8_t* p) noexcept -> uint64_t { uint64_t v = 0; std::memcpy(&v, p, 8u); return v; };
    auto st32 = [](uint8_t* p, uint32_t v) noexcept { std::memcpy(p, &v, 4u); };
    auto st64 = [](uint8_t* p, uint64_t v) noexcept { std::memcpy(p, &v, 8u); };
    uint8_t val_sid[16];
    for (uint32_t i = 0u; i < 16u; ++i) val_sid[i] = static_cast<uint8_t>(sid[i] ^ 0x9Du);
    const uint64_t mk0 = ld64(val_sid) ^ 0x4F43454C4F543031ULL;
    const uint64_t mk1 = ld64(val_sid + 8u) ^ 0x56315F4B44465F30ULL;
    uint8_t kdf[24] = {};
    std::memcpy(kdf, val_sid, 16u);
    st32(kdf + 16u, 4u);
    st32(kdf + 20u, 0x31435456u);
    uint64_t v0 = 0x736f6d6570736575ULL ^ mk0, v1 = 0x646f72616e646f6dULL ^ mk1 ^ 0xEEULL;
    uint64_t v2 = 0x6c7967656e657261ULL ^ mk0, v3 = 0x7465646279746573ULL ^ mk1;
    for (size_t off = 0u; off < 24u; off += 8u) {
        const uint64_t m = ld64(kdf + off);
        v3 ^= m; r6_sipround(v0, v1, v2, v3); r6_sipround(v0, v1, v2, v3); v0 ^= m;
    }
    const uint64_t bk = uint64_t(24u) << 56u;
    v3 ^= bk; r6_sipround(v0, v1, v2, v3); r6_sipround(v0, v1, v2, v3); v0 ^= bk;
    v2 ^= 0xEEULL;
    for (unsigned r = 0u; r < 4u; ++r) r6_sipround(v0, v1, v2, v3);
    const uint64_t vk0 = v0 ^ v1 ^ v2 ^ v3;
    v1 ^= 0xDDULL;
    for (unsigned r = 0u; r < 4u; ++r) r6_sipround(v0, v1, v2, v3);
    const uint64_t vk1 = v0 ^ v1 ^ v2 ^ v3;

    v0 = vk0 ^ 0x736f6d6570736575ULL; v1 = vk1 ^ (0x646f72616e646f6dULL ^ 0xEEULL);
    v2 = vk0 ^ 0x6c7967656e657261ULL; v3 = vk1 ^ 0x7465646279746573ULL;
    const uint64_t hdr = (uint64_t(0x4F435044u) << 32u) | static_cast<uint64_t>(entry_count);
    v3 ^= hdr; r6_sipround(v0, v1, v2, v3); r6_sipround(v0, v1, v2, v3); v0 ^= hdr;
    size_t off = 0u;
    while (off + 8u <= body_len) {
        const uint64_t m = ld64(buf + off);
        v3 ^= m; r6_sipround(v0, v1, v2, v3); r6_sipround(v0, v1, v2, v3); v0 ^= m;
        off += 8u;
    }
    uint64_t b = static_cast<uint64_t>(body_len & 0xFFu) << 56u;
    for (size_t rem = off; rem < body_len; ++rem) b |= static_cast<uint64_t>(buf[rem]) << (8u * (rem - off));
    v3 ^= b; r6_sipround(v0, v1, v2, v3); r6_sipround(v0, v1, v2, v3); v0 ^= b;
    v2 ^= 0xEEULL;
    for (unsigned r = 0u; r < 4u; ++r) r6_sipround(v0, v1, v2, v3);
    st64(buf + body_len + 0u, v0 ^ v1 ^ v2 ^ v3);
    v1 ^= 0xDDULL;
    for (unsigned r = 0u; r < 4u; ++r) r6_sipround(v0, v1, v2, v3);
    st64(buf + body_len + 8u, v0 ^ v1 ^ v2 ^ v3);
}

static void test_suite8_round6_adversarial_regressions() {
    ocelot_page_config_t cfg{};
    cfg.page_bytes        = 4096u;
    cfg.mode              = OCELOT_PAGE_MODE_PATCH_1RTT;
    cfg.subpage_correct_t = 1u;
    cfg.flags             = OCELOT_PAGE_FLAG_PUBLIC_SESSION;
    cfg.max_pages         = 4u;
    cfg.max_dirty_pages   = 4u;
    cfg.session_id[0]     = 0xA6u;

    /* (a) `ocelot_page_plan` exporter_32 aliasing `plan_out` */
    {
        ocelot_page_plan_t plan_alias{};
        ocelot_page_config_t c_alias = cfg;
        c_alias.exporter_32 = reinterpret_cast<const uint8_t*>(&plan_alias);
        CHECK(ocelot_page_plan(&c_alias, 1u, &plan_alias) == OCELOT_INVALID_INPUT);
    }

    ocelot_page_plan_t p4{};
    CHECK(ocelot_page_plan(&cfg, 4u, &p4) == OCELOT_OK);
    AlignedBuf ws(p4.workspace_bytes), ws_rep(p4.workspace_bytes), sc4(3u * p4.mt_worker_scratch_bytes);
    std::atomic<uint32_t> pool_calls{0u};
    ocelot_exec_t ex4{4u, sync_4t_pool, &pool_calls, sc4.ptr, sc4.len};

    ocelot_page_sync_t *ps = nullptr, *rs = nullptr;
    CHECK(ocelot_page_sync_init(&cfg, ws.ptr, ws.len, &ex4, &ps) == OCELOT_OK);
    CHECK(ocelot_page_sync_init(&cfg, ws_rep.ptr, ws_rep.len, nullptr, &rs) == OCELOT_OK);

    /* (b) `ocelot_page_sync_ingest_pages` count/stride size_t overflow + arena & MT-scratch aliasing */
    std::vector<uint32_t> pnos2 = {1u, 2u};
    std::vector<uint8_t> pgs2(2u * 4096u, 0x33u);
    CHECK(ocelot_page_sync_ingest_pages(ps, pnos2.data(), pgs2.data(), 4096u, nullptr, nullptr, (SIZE_MAX / 4u) + 1u) == OCELOT_INVALID_SIZE);
    CHECK(ocelot_page_sync_ingest_pages(ps, pnos2.data(), pgs2.data(), SIZE_MAX - 1024u, nullptr, nullptr, 2u) == OCELOT_INVALID_SIZE);
    CHECK(ocelot_page_sync_ingest_pages(ps, reinterpret_cast<const uint32_t*>(ws.ptr + 64u), pgs2.data(), 4096u, nullptr, nullptr, 2u) == OCELOT_INVALID_INPUT);
    CHECK(ocelot_page_sync_ingest_pages(ps, pnos2.data(), ws.ptr + 64u, 4096u, nullptr, nullptr, 1u) == OCELOT_INVALID_INPUT);
    CHECK(ocelot_page_sync_ingest_pages(ps, reinterpret_cast<const uint32_t*>(sc4.ptr), pgs2.data(), 4096u, nullptr, nullptr, 2u) == OCELOT_INVALID_INPUT);
    CHECK(ocelot_page_sync_ingest_pages(ps, pnos2.data(), sc4.ptr, 4096u, nullptr, nullptr, 1u) == OCELOT_INVALID_INPUT);

    auto alias_lookup = [](void* ctx, uint32_t, const void** out) -> ocelot_status_t {
        *out = ctx;
        return OCELOT_OK;
    };
    CHECK(ocelot_page_sync_ingest_pages(ps, pnos2.data(), nullptr, 0u, alias_lookup, ws.ptr + 64u, 1u) == OCELOT_INVALID_INPUT);
    CHECK(ocelot_page_sync_ingest_pages(ps, pnos2.data(), nullptr, 0u, alias_lookup, sc4.ptr, 1u) == OCELOT_INVALID_INPUT);

    /* (c) Partial-ingest `OCELOT_CAPACITY` rollback / VTC synchronization:
     *     `max_pages == 4`, ingest 5 pages -> first 4 succeed, 5th returns `OCELOT_CAPACITY`,
     *     and `diff_vtc` MUST remain synchronized with `local_vtc` so subsequent `build_patch` succeeds! */
    std::vector<uint32_t> pnos5 = {10u, 20u, 30u, 40u, 50u};
    std::vector<uint8_t> pgs5(5u * 4096u, 0x51u);
    for (uint32_t i = 0u; i < 5u; ++i) pgs5[i * 4096u] = static_cast<uint8_t>(i + 1u);
    CHECK(ocelot_page_sync_ingest_pages(ps, pnos5.data(), pgs5.data(), 4096u, nullptr, nullptr, 5u) == OCELOT_CAPACITY);
    CHECK(ocelot_page_sync_ingest_pages(rs, pnos5.data(), pgs5.data(), 4096u, nullptr, nullptr, 3u) == OCELOT_OK);

    std::vector<uint8_t> sk(48u + p4.resolved_max_cells * p4.sketch_cell_bytes);
    size_t sk_len = 0u;
    CHECK(ocelot_page_sync_emit_sketch(rs, 0u, p4.resolved_max_cells, sk.data(), sk.size(), &sk_len) == OCELOT_OK);

    MockDb prim_db{}, rep_db{};
    for (uint32_t i = 0u; i < 4u; ++i) prim_db.put(pnos5[i], pgs5.data() + i * 4096u);
    for (uint32_t i = 0u; i < 3u; ++i) rep_db.put(pnos5[i], pgs5.data() + i * 4096u);

    std::vector<uint8_t> patch(p4.max_patch_bytes);
    size_t pw = 0u;
    /* Also verify `build_patch` rejects `primary_lookup_fn` returning an arena-aliasing pointer */
    CHECK(ocelot_page_sync_build_patch(ps, sk.data(), &sk_len, 1u, alias_lookup, ws.ptr + 64u, patch.data(), patch.size(), &pw) == OCELOT_INVALID_INPUT);

    /* Re-reset `ps`sketch decoder via fresh `ps2` with the exact same partial-capacity ingest to verify `diff_vtc == local_vtc` */
    AlignedBuf ws2(p4.workspace_bytes);
    ocelot_page_sync_t* ps2 = nullptr;
    CHECK(ocelot_page_sync_init(&cfg, ws2.ptr, ws2.len, nullptr, &ps2) == OCELOT_OK);
    CHECK(ocelot_page_sync_ingest_pages(ps2, pnos5.data(), pgs5.data(), 4096u, nullptr, nullptr, 5u) == OCELOT_CAPACITY);
    CHECK(ocelot_page_sync_build_patch(ps2, sk.data(), &sk_len, 1u, MockDb::lookup_cb, &prim_db, patch.data(), patch.size(), &pw) == OCELOT_OK);

    ocelot_page_result_t res{};
    CHECK(ocelot_page_sync_apply(rs, patch.data(), pw, MockDb::lookup_cb, &rep_db, &res) == OCELOT_OK);
    CHECK(res.healed_count == 1u && res.actions[0].page_no == 40u);

    /* (d) `ocelot_page_sync_apply` rejects `replica_lookup_fn` returning `healed_arena`/`arena_base` pointer (`memcpy` overlap UB) */
    {
        ocelot_page_config_t mut_cfg = cfg;
        mut_cfg.session_id[0] = 0xA7u;
        AlignedBuf m_p(p4.workspace_bytes), m_r(p4.workspace_bytes);
        ocelot_page_sync_t *mp = nullptr, *mr = nullptr;
        CHECK(ocelot_page_sync_init(&mut_cfg, m_p.ptr, m_p.len, nullptr, &mp) == OCELOT_OK);
        CHECK(ocelot_page_sync_init(&mut_cfg, m_r.ptr, m_r.len, nullptr, &mr) == OCELOT_OK);
        uint32_t p1 = 1u;
        std::vector<uint8_t> pa(4096u, 0x11u), pb(4096u, 0x11u);
        pa[0] ^= 0xFFu;
        CHECK(ocelot_page_sync_ingest_pages(mp, &p1, pa.data(), 4096u, nullptr, nullptr, 1u) == OCELOT_OK);
        CHECK(ocelot_page_sync_ingest_pages(mr, &p1, pb.data(), 4096u, nullptr, nullptr, 1u) == OCELOT_OK);
        size_t sl = 0u, ml = 0u;
        CHECK(ocelot_page_sync_emit_sketch(mr, 0u, p4.resolved_max_cells, sk.data(), sk.size(), &sl) == OCELOT_OK);
        MockDb db_a{};
        db_a.put(1u, pa.data());
        CHECK(ocelot_page_sync_build_patch(mp, sk.data(), &sl, 1u, MockDb::lookup_cb, &db_a, patch.data(), patch.size(), &ml) == OCELOT_OK);
        ocelot_page_result_t bad_res{};
        CHECK(ocelot_page_sync_apply(mr, patch.data(), ml, alias_lookup, m_r.ptr + 128u, &bad_res) == OCELOT_INVALID_INPUT);
    }

    /* (e) Forged valid-MAC `PUBLIC_SESSION` `OCPD` duplicate/unsorted `page_no` injection -> `OCELOT_CORRUPT` */
    {
        ocelot_page_config_t f_cfg = cfg;
        f_cfg.session_id[0] = 0xA8u;
        AlignedBuf f_ws(p4.workspace_bytes);
        ocelot_page_sync_t* fr = nullptr;
        CHECK(ocelot_page_sync_init(&f_cfg, f_ws.ptr, f_ws.len, nullptr, &fr) == OCELOT_OK);

        auto build_2delete_ocpd = [&](uint32_t pno0, uint32_t pno1, std::vector<uint8_t>& out) {
            out.assign(32u + 16u + 16u, 0u);
            const uint32_t magic = OCELOT_PAGE_WIRE_MAGIC_PATCH;
            const uint32_t ecnt = 2u;
            std::memcpy(out.data() + 0u, &magic, 4u);
            out[4] = OCELOT_PAGE_WIRE_MAJOR;
            out[5] = OCELOT_PAGE_WIRE_MINOR;
            out[6] = 0x04u; /* PATCH_1RTT + AES128_MMO */
            out[7] = 1u;
            out[8] = 0x00u; out[9] = 0x10u; /* 4096 */
            std::memcpy(out.data() + 12u, &ecnt, 4u);
            std::memcpy(out.data() + 16u, f_cfg.session_id, 16u);
            std::memcpy(out.data() + 32u, &pno0, 4u); out[36] = 1u; /* DELETE */
            std::memcpy(out.data() + 40u, &pno1, 4u); out[44] = 1u; /* DELETE */
            r6_sign_public_ocpd(f_cfg.session_id, ecnt, out.data(), 48u);
        };

        std::vector<uint8_t> valid_sorted, dup_pno, unsorted_pno;
        build_2delete_ocpd(1u, 2u, valid_sorted);
        build_2delete_ocpd(1u, 1u, dup_pno);
        build_2delete_ocpd(2u, 1u, unsorted_pno);

        ocelot_page_result_t r_ok{}, r_dup{}, r_uns{};
        CHECK(ocelot_page_sync_apply(fr, valid_sorted.data(), valid_sorted.size(), nullptr, nullptr, &r_ok) == OCELOT_OK);
        CHECK(r_ok.deleted_count == 2u);
        CHECK(ocelot_page_sync_apply(fr, dup_pno.data(), dup_pno.size(), nullptr, nullptr, &r_dup) == OCELOT_CORRUPT);
        CHECK(ocelot_page_sync_apply(fr, unsorted_pno.data(), unsorted_pno.size(), nullptr, nullptr, &r_uns) == OCELOT_CORRUPT);
    }

    std::puts("  [PASS] Suite 8: Round-6 integer-overflow, arena/MT-scratch aliasing, partial-ingest VTC sync & forged PUBLIC_SESSION OCPD regressions");
}

} // namespace

int main() {
    std::puts("Running test_page_sync (OCELOT_2.0 Phase 2 SQLite / B-Tree Page Delta-Sync)...");
    test_suite1_contracts_and_overlap();
    test_suite2_patch_1rtt_all_page_sizes();
    test_suite3_forced_tag12_collision_rescue();
    test_suite4_oneway_0rtt_and_zero_stall_splits();
    test_suite5_mt_zero_alloc_hostile_and_cross_isa();
    test_suite6_round3_bug_regressions();
    test_suite7_round5_public_session_and_digest_only();
    test_suite8_round6_adversarial_regressions();
    std::puts("PASS: test_page_sync (8/8 suites passed)");
    return 0;
}
