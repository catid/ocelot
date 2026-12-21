/*
 * Public C++20 Zero-Exception Header-Only Interface Verification (`include/ocelot/ocelot.hpp`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <ocelot.hpp>
#include <ocelot/ocelot.hpp>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <vector>

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::exit(1); \
    } \
} while (0)

static void test_cpp20_wrapper_api() {
    /* 1. AlignedBuffer & ThreadPool move semantics (std::exchange) */
    auto b_res = ocelot::AlignedBuffer::allocate(256u);
    CHECK(b_res.ok() && b_res.value.size() == 256u && b_res.value.data() != nullptr);
    for (uint8_t byte : b_res.value.span()) CHECK(byte == 0u);
    b_res.value.span()[0] = 0x5Au;

    ocelot::AlignedBuffer b_moved(std::move(b_res.value));
    CHECK(b_res.value.data() == nullptr && b_res.value.size() == 0u);
    CHECK(b_moved.size() == 256u && b_moved.span()[0] == 0x5Au);
    ocelot::AlignedBuffer b_assigned;
    b_assigned = std::move(b_moved);
    CHECK(b_moved.data() == nullptr && b_assigned.span()[0] == 0x5Au);

    auto p_res = ocelot::ThreadPool::create(4u);
    CHECK(p_res.ok() && p_res.value.max_threads() == 4u);
    ocelot::ThreadPool pool(std::move(p_res.value));
    CHECK(p_res.value.max_threads() == 1u && pool.max_threads() == 4u);

    /* 2. StreamEncoder (init_in_arena lifetime safety + create) & StreamDecoder round-trip */
    {
        uint8_t exporter[32]{};
        for (uint32_t i = 0u; i < 32u; ++i) exporter[i] = static_cast<uint8_t>(0x11u + i);
        ocelot_stream_config_t scfg{};
        scfg.key_bytes   = 8u;
        scfg.cell_kind   = OCELOT_CELL_PAIR3;
        scfg.max_keys    = 64u;
        scfg.max_cells   = 64u;
        scfg.max_diff    = 16u;
        scfg.exporter_32 = exporter;
        scfg.session_id[0] = 0x42u;

        auto pl = ocelot::stream_plan(scfg, 4u);
        CHECK(pl.ok());
        auto enc_arena = ocelot::AlignedBuffer::allocate(pl.value.encoder_workspace_bytes);
        auto enc_scr   = ocelot::AlignedBuffer::allocate(pl.value.encoder_scratch_bytes);
        auto dec_scr   = ocelot::AlignedBuffer::allocate(pl.value.decoder_scratch_bytes);
        CHECK(enc_arena.ok() && enc_scr.ok() && dec_scr.ok());

        const ocelot_exec_t enc_ex = pool.bind(enc_scr.value, 4u);
        const ocelot_exec_t dec_ex = pool.bind(dec_scr.value, 4u);

        auto enc_r = ocelot::StreamEncoder::init_in_arena(scfg, enc_arena.value.span(), &enc_ex);
        auto dec_r = ocelot::StreamDecoder::create(scfg, &dec_ex);
        CHECK(enc_r.ok() && dec_r.ok());

        ocelot::StreamEncoder enc(std::move(enc_r.value));
        ocelot::StreamDecoder dec(std::move(dec_r.value));
        CHECK(enc_r.value.raw() == nullptr && dec_r.value.raw() == nullptr);

        const uint64_t rk[5] = {10ULL, 20ULL, 30ULL, 40ULL, 50ULL};
        const uint64_t lk[4] = {10ULL, 20ULL, 30ULL, 99ULL};
        CHECK(enc.ingest_batch(rk, 5u) == OCELOT_OK);
        CHECK(dec.ingest_local_batch(lk, 4u) == OCELOT_OK);

        uint8_t frame[1024]{};
        auto emit_r = enc.emit_cells(0u, 16u, frame);
        CHECK(emit_r.ok() && emit_r.value > 0u);
        CHECK(dec.ingest_frame(std::span<const uint8_t>(frame, emit_r.value)) == OCELOT_OK);

        auto poll_r = dec.poll();
        CHECK(poll_r.ok() && poll_r.value.kind == OCELOT_PROGRESS_VERIFIED);
        CHECK(poll_r.value.remote_count == 2u && poll_r.value.local_count == 1u);

        auto dv = dec.diff_view();
        CHECK(dv.ok() && dv.value.remote_only.count == 2u && dv.value.local_only.count == 1u);
        uint64_t out_r[4]{}, out_l[4]{};
        auto ec = dec.extract_diff(out_r, 4u, out_l, 4u);
        CHECK(ec.ok() && ec.value.remote_count == 2u && ec.value.local_count == 1u && out_l[0] == 99ULL);

        /* Verify init_in_arena destructor never dereferences freed arena */
        enc_arena.value.reset();
    }

    /* 3. SyncEncoder (STORAGE_NONE stateless sender with MEMBER_INDEX) -> SyncDecoder (SORTED_VIEW) */
    {
        uint8_t exporter[32]{};
        for (uint32_t i = 0u; i < 32u; ++i) exporter[i] = static_cast<uint8_t>(0x90u ^ i);
        ocelot_sync_config_t ecfg{};
        ecfg.key_bytes    = 16u;
        ecfg.orientation  = OCELOT_ORIENT_MEMBER_INDEX;
        ecfg.storage      = OCELOT_STORAGE_NONE;
        ecfg.head_moments = 12u;
        ecfg.mtu_bytes    = 512u;
        ecfg.max_diff     = 64u;
        ecfg.exporter_32  = exporter;
        ecfg.session_id[0] = 0x77u;

        ocelot_sync_config_t dcfg = ecfg;
        dcfg.storage  = OCELOT_STORAGE_SORTED_VIEW;
        dcfg.max_diff = 2048u; /* heterogeneous max_diff */

        auto ep = ocelot::sync_plan(ecfg, 4u);
        auto dp = ocelot::sync_plan(dcfg, 4u);
        CHECK(ep.ok() && dp.ok());
        auto escr = ocelot::AlignedBuffer::allocate(ep.value.encoder_scratch_bytes);
        auto dscr = ocelot::AlignedBuffer::allocate(dp.value.decoder_scratch_bytes);
        CHECK(escr.ok() && dscr.ok());

        const ocelot_exec_t eex = pool.bind(escr.value, 4u);
        const ocelot_exec_t dex = pool.bind(dscr.value, 4u);

        auto enc_r = ocelot::SyncEncoder::create(ecfg, &eex);
        auto dec_r = ocelot::SyncDecoder::create(dcfg, &dex);
        CHECK(enc_r.ok() && dec_r.ok());

        using Key16 = std::array<uint8_t, 16>;
        std::vector<Key16> rem_vec(18);
        std::vector<Key16> loc_vec(16);
        for (uint32_t i = 0u; i < 12u; ++i) {
            rem_vec[i].fill(0u);
            rem_vec[i][0] = static_cast<uint8_t>(i + 1u);
            loc_vec[i] = rem_vec[i];
        }
        for (uint32_t i = 0u; i < 6u; ++i) {
            rem_vec[12u + i].fill(0u);
            rem_vec[12u + i][0] = static_cast<uint8_t>(100u + i);
        }
        for (uint32_t i = 0u; i < 4u; ++i) {
            loc_vec[12u + i].fill(0u);
            loc_vec[12u + i][0] = static_cast<uint8_t>(200u + i);
        }

        /* Mismatched element width span (sizeof == 8 != key_bytes == 16) MUST fail closed */
        const std::array<uint64_t, 2> wrong_width = {1ULL, 2ULL};
        CHECK(dec_r.value.set_sorted_local(std::span<const uint64_t>(wrong_width)) == OCELOT_INVALID_SIZE);

        /* Borrowed span of fixed-width Key16 elements succeeds */
        CHECK(enc_r.value.ingest_batch(rem_vec.data(), rem_vec.size()) == OCELOT_OK);
        CHECK(dec_r.value.set_sorted_local(std::span<const Key16>(loc_vec)) == OCELOT_OK);

        uint8_t frame[512]{};
        ocelot_progress_kind_t kind = OCELOT_PROGRESS_NEED_INPUT;
        while (kind != OCELOT_PROGRESS_VERIFIED) {
            auto fr = enc_r.value.emit_frame(frame);
            CHECK(fr.ok());
            CHECK(dec_r.value.ingest_frame(std::span<const uint8_t>(frame, fr.value)) == OCELOT_OK);
            auto pr = dec_r.value.poll();
            CHECK(pr.ok());
            kind = pr.value.kind;
        }
        auto dv = dec_r.value.diff_view();
        CHECK(dv.ok() && dv.value.remote_only.count == 6u && dv.value.local_only.count == 4u);
        CHECK(dv.value.remote_only.key(0)[0] == 100u && dv.value.local_only.key(0)[0] == 200u);
    }
}

int main() {
    test_cpp20_wrapper_api();
    std::puts("PASS: test_cpp20_api (zero-exception C++20 ocelot.hpp RAII, move semantics, ThreadPool & set_sorted_local)");
    return 0;
}
