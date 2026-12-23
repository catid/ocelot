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

static std::atomic<bool> g_page_trap_alloc{false};
static std::atomic<uint64_t> g_page_alloc_violations{0};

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
            if (pb == 16384u && t == 2u) continue; /* keep runtime snappy while covering extremes */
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

            CHECK(res.action_count == 23u);          /* 10 sparse + 6 heavy split + 4 insert + 3 delete */
            CHECK(res.healed_count == 12u);          /* 10 sparse mut + 2 sparse insert healed in 0-RTT! */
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

static void test_suite5_mt_zero_alloc_hostile_and_cross_isa() {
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

    /* 2. Cross-ISA bit-exact sketch & patch parity */
    std::vector<uint8_t> ref_sketch;
    uint32_t tested_isas = 0u;
    for (ocelot_isa_t isa : all_isas) {
        ocelot_page_config_t cfg{};
        cfg.page_bytes = 4096u;
        cfg.mode = OCELOT_PAGE_MODE_ONEWAY_0RTT;
        cfg.subpage_correct_t = 2u;
        cfg.isa = static_cast<uint8_t>(isa);
        cfg.max_pages = 128u;
        cfg.max_dirty_pages = 32u;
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
        CHECK(res.healed_count == 12u);
    }
    CHECK(tested_isas >= 1u);
    std::printf("  [PASS] Suite 5: 4T 1T==4T parity, 0 heap allocs, hostile VTC rejection & Cross-ISA parity (%u ISAs)\n", tested_isas);
}

} // namespace

int main() {
    std::puts("Running test_page_sync (OCELOT_2.0 Phase 2 SQLite / B-Tree Page Delta-Sync)...");
    test_suite1_contracts_and_overlap();
    test_suite2_patch_1rtt_all_page_sizes();
    test_suite3_forced_tag12_collision_rescue();
    test_suite4_oneway_0rtt_and_zero_stall_splits();
    test_suite5_mt_zero_alloc_hostile_and_cross_isa();
    std::puts("PASS: test_page_sync (5/5 suites passed)");
    return 0;
}
