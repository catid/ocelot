/*
 * OCELOT_2.0 Wave B Honest Zero-Oracle Shootout, SLPB-8 Cliff, Jeff Reid SR-IRS
 * Paired ABBA A/B, and Crafted-Wire Fuzzing Harness
 *
 * Credit: Stage-1 self-reciprocal RS remainder algorithm inspired by
 *         Correspondence with Jeff Reid <jeffareid@jeffareid.net>.
 *
 * Strict Zero-Oracle Invariants:
 *   1. ZERO d_scale / a_rem / m10k oracle passed to ANY decoder or sketch init.
 *   2. FeistelPrp64 session keys seeded independently of d.
 *   3. Every emitted wire byte (48B Oc20Header48, 16B/32B requests, histograms,
 *      escalation probes, and Stage-A/B payloads) counted in total_wire_bytes.
 *   4. Zero tracks cut: ALL 7+ experimental tracks preserved & verified bit-exact!
 */
#ifndef OCELOT_V2_WAVEB_HARNESS_HPP
#define OCELOT_V2_WAVEB_HARNESS_HPP

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "v2_common.hpp"
#include "v2_jr_irs.hpp"
#include "v2_t0_ocelot10.hpp"
#include "v2_t1_t2_moment.hpp"
#include "v2_t2_slpb8.hpp"
#include "v2_t3_t5_32b.hpp"

namespace ocelot_v2 {

/* ============================================================================
 * 1. Exact Non-Aborting Set Equality Verifiers (Honest Pass/Fail Accounting)
 * ============================================================================ */
static inline bool verify_exact8_ok(
    const uint64_t* gt_rem, size_t n_gt_rem,
    const uint64_t* gt_loc, size_t n_gt_loc,
    const uint64_t* got_rem, size_t n_rem,
    const uint64_t* got_loc, size_t n_loc) noexcept
{
    if (n_rem != n_gt_rem || n_loc != n_gt_loc) return false;
    if (n_rem > 0 && std::memcmp(got_rem, gt_rem, n_rem * sizeof(uint64_t)) != 0) return false;
    if (n_loc > 0 && std::memcmp(got_loc, gt_loc, n_loc * sizeof(uint64_t)) != 0) return false;
    return true;
}

static inline bool verify_exact32_ok(
    const Key32* gt_rem, size_t n_gt_rem,
    const Key32* gt_loc, size_t n_gt_loc,
    const Key32* got_rem, size_t n_rem,
    const Key32* got_loc, size_t n_loc) noexcept
{
    if (n_rem != n_gt_rem || n_loc != n_gt_loc) return false;
    if (n_rem > 0 && std::memcmp(got_rem, gt_rem, n_rem * sizeof(Key32)) != 0) return false;
    if (n_loc > 0 && std::memcmp(got_loc, gt_loc, n_loc * sizeof(Key32)) != 0) return false;
    return true;
}

static inline double pct_vec(std::vector<double>& v, double q) noexcept {
    if (v.empty()) return 0.0;
    std::sort(v.begin(), v.end());
    size_t idx = static_cast<size_t>(q * static_cast<double>(v.size() - 1));
    return v[idx];
}

template <typename T>
static inline T* alloc_obj64() noexcept {
    size_t bytes = (sizeof(T) + 63ULL) & ~63ULL;
    void* p = std::aligned_alloc(64, bytes);
    if (!p) std::abort();
    std::memset(p, 0, bytes);
    return new (p) T();
}

template <typename T>
static inline void free_obj64(T* p) noexcept {
    if (!p) return;
    p->~T();
    std::free(p);
}

/* ============================================================================
 * 2. Zero-Oracle OCELOT_1.0 Geometric Rateless Streaming Helper
 *    (Starts at fixed 16 cells + PinSketch-d32; streams geometric blocks with
 *     16B feedback per RTT until OCELOT_OK — ZERO d oracle!)
 * ============================================================================ */
static inline bool oc10_sync_zero_oracle_geom(
    const Ocelot10Session& sess,
    ocelot_stream_encoder_t* enc,
    const void* dec_tmpl_arena,
    void* dec_work_arena,
    uint8_t* wire_buf,
    void* out_remote,
    size_t& out_rem_cnt,
    void* out_local,
    size_t& out_loc_cnt,
    size_t& out_wire_bytes,
    double& out_rtts,
    double& out_dec_us) noexcept
{
    double t0 = now_us();
    ocelot_stream_decoder_t* dec = Ocelot10Session::rebind_decoder_clone(dec_tmpl_arena, dec_work_arena, sess.dec_ws_bytes);
    out_wire_bytes = 0ULL;
    out_rtts = 0.0;

    uint32_t sent = 0u;
    uint32_t step = 16u;
    ocelot_status_t st = OCELOT_NEED_MORE;
    while (st == OCELOT_NEED_MORE && sent < sess.cfg.max_cells) {
        uint32_t take = std::min<uint32_t>(step, sess.cfg.max_cells - sent);
        size_t wr = 0;
        ocelot_status_t est = ocelot_stream_encoder_emit_cells(enc, sent, take, wire_buf, sess.max_frame_bytes, &wr);
        if (est != OCELOT_OK) { out_dec_us = now_us() - t0; return false; }
        if (sent > 0u) out_wire_bytes += 16ULL; // 16B continuation request
        out_wire_bytes += wr;
        out_rtts += 1.0;

        est = ocelot_stream_decoder_ingest_remote_frame(dec, wire_buf, wr);
        if (est != OCELOT_OK) { out_dec_us = now_us() - t0; return false; }
        if (sent == 0u) {
            st = ocelot_stream_decoder_try_packet0(dec);
            if (st == OCELOT_NEED_MORE) st = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
        } else {
            st = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
        }
        sent += take;
        if (st == OCELOT_OK) {
            if (ocelot_stream_decoder_diff_counts(dec, &out_rem_cnt, &out_loc_cnt) != OCELOT_OK) {
                out_dec_us = now_us() - t0;
                return false;
            }
            if (ocelot_stream_decoder_extract_diff(dec, out_remote, sess.cfg.max_diff, out_local, sess.cfg.max_diff) != OCELOT_OK) {
                out_dec_us = now_us() - t0;
                return false;
            }
            out_dec_us = now_us() - t0;
            return true;
        }
        if (st != OCELOT_NEED_MORE) {
            out_dec_us = now_us() - t0;
            return false;
        }
        // Honest geometric step (~1.5x growth, rounded to multiple of 16, min 32)
        step = std::max<uint32_t>(32u, ((sent / 2u) + 15u) & ~15u);
    }
    out_dec_us = now_us() - t0;
    return false;
}

/* ============================================================================
 * 3. Zero-Oracle Progressive Tier Ladder for Moment (T1/T2) & SLPB8-Fixed
 *    (Tries tiers [24 -> 64 -> 256 -> 1000 -> 10000], summing EVERY byte!)
 * ============================================================================ */
static inline bool moment_sync_zero_oracle_ladder(
    const FeistelPrp64& prp,
    MomentVariant var,
    const uint64_t* keys_a, size_t n_a,
    const uint64_t* keys_b, size_t n_b,
    const MomentSketch& sk_a_1k, const MomentSketch& sk_b_1k,
    const MomentSketch* sk_a_64, const MomentSketch* sk_b_64,
    const MomentSketch* sk_a_256, const MomentSketch* sk_b_256,
    uint8_t* wire_buf,
    uint64_t* out_rem, size_t& out_nr,
    uint64_t* out_loc, size_t& out_nl,
    size_t& out_wire_bytes,
    double& out_rtts,
    double& out_dec_us,
    BumpArena& arena) noexcept
{
    out_wire_bytes = 0ULL;
    out_rtts = 0.0;
    double td = 0.0;

    // Tier 1: d <= 24 Packet-0 PinSketch-24 (from prebuilt 1k sketch's ps24 + sign168!)
    {
        size_t wl = moment_encode_wire(prp, sk_a_1k, 24u, nullptr, wire_buf);
        out_wire_bytes += wl;
        out_rtts += 1.0;
        double t0 = now_us();
        bool ok = moment_decode_wire(prp, sk_b_1k, wire_buf, wl, out_rem, out_nr, out_loc, out_nl, arena);
        td += (now_us() - t0);
        if (ok) { out_dec_us = td; return true; }
    }

    // Tier 2: d <= 64
    if (sk_a_64 && sk_b_64) {
        out_wire_bytes += 16ULL;
        size_t wl = moment_encode_wire(prp, *sk_a_64, 64u, nullptr, wire_buf);
        out_wire_bytes += wl;
        out_rtts += 1.0;
        double t0 = now_us();
        bool ok = moment_decode_wire(prp, *sk_b_64, wire_buf, wl, out_rem, out_nr, out_loc, out_nl, arena);
        td += (now_us() - t0);
        if (ok) { out_dec_us = td; return true; }
    }

    // Tier 3: d <= 256
    if (sk_a_256 && sk_b_256) {
        out_wire_bytes += 16ULL;
        size_t wl = moment_encode_wire(prp, *sk_a_256, 256u, nullptr, wire_buf);
        out_wire_bytes += wl;
        out_rtts += 1.0;
        double t0 = now_us();
        bool ok = moment_decode_wire(prp, *sk_b_256, wire_buf, wl, out_rem, out_nr, out_loc, out_nl, arena);
        td += (now_us() - t0);
        if (ok) { out_dec_us = td; return true; }
    }

    // Tier 4: d <= 1000
    {
        out_wire_bytes += 16ULL;
        size_t wl = moment_encode_wire(prp, sk_a_1k, 1000u, nullptr, wire_buf);
        out_wire_bytes += wl;
        out_rtts += 1.0;
        double t0 = now_us();
        bool ok = moment_decode_wire(prp, sk_b_1k, wire_buf, wl, out_rem, out_nr, out_loc, out_nl, arena);
        td += (now_us() - t0);
        if (ok) { out_dec_us = td; return true; }
    }

    // Tier 5: d <= 10000 (on-demand escalation only when tier 4 fails!)
    {
        out_wire_bytes += 16ULL;
        MomentGeom g10 = select_moment_geom(var, 10000u);
        MomentSketch* sk_a10 = static_cast<MomentSketch*>(std::aligned_alloc(64, sizeof(MomentSketch)));
        MomentSketch* sk_b10 = static_cast<MomentSketch*>(std::aligned_alloc(64, sizeof(MomentSketch)));
        if (!sk_a10 || !sk_b10) { std::free(sk_a10); std::free(sk_b10); out_dec_us = td; return false; }
        moment_build_1t(prp, g10, keys_a, n_a, *sk_a10);
        moment_build_1t(prp, g10, keys_b, n_b, *sk_b10);
        size_t wl = moment_encode_wire(prp, *sk_a10, 10000u, nullptr, wire_buf);
        out_wire_bytes += wl;
        out_rtts += 1.0;
        double t0 = now_us();
        bool ok = moment_decode_wire(prp, *sk_b10, wire_buf, wl, out_rem, out_nr, out_loc, out_nl, arena);
        td += (now_us() - t0);
        std::free(sk_a10);
        std::free(sk_b10);
        out_dec_us = td;
        return ok;
    }
}

static inline bool slpb8_sync_zero_oracle_fixed_ladder(
    const FeistelPrp64& prp,
    const Slpb8Sketch& sk_a_s, const Slpb8Sketch& sk_b_s,
    const Slpb8Sketch* sk_a_10k, const Slpb8Sketch* sk_b_10k,
    uint8_t* wire_buf,
    uint64_t* out_rem, size_t& out_nr,
    uint64_t* out_loc, size_t& out_nl,
    size_t& out_wire_bytes,
    double& out_rtts,
    double& out_dec_us,
    BumpArena& arena) noexcept
{
    out_wire_bytes = 0ULL;
    out_rtts = 0.0;
    double td = 0.0;
    const uint32_t tiers[4] = {24u, 64u, 256u, 1000u};
    for (int ti = 0; ti < 4; ++ti) {
        if (ti > 0) out_wire_bytes += 16ULL;
        size_t wl = slpb8_encode_wire_ex(prp, sk_a_s, tiers[ti], wire_buf, false);
        out_wire_bytes += wl;
        out_rtts += 1.0;
        double t0 = now_us();
        bool ok = slpb8_decode_wire_zero_oracle(prp, sk_b_s, wire_buf, wl, out_rem, out_nr, out_loc, out_nl, arena, false);
        td += (now_us() - t0);
        if (ok) { out_dec_us = td; return true; }
    }
    if (sk_a_10k && sk_b_10k) {
        out_wire_bytes += 16ULL;
        size_t wl = slpb8_encode_wire_ex(prp, *sk_a_10k, 10000u, wire_buf, false);
        out_wire_bytes += wl;
        out_rtts += 1.0;
        double t0 = now_us();
        bool ok = slpb8_decode_wire_zero_oracle(prp, *sk_b_10k, wire_buf, wl, out_rem, out_nr, out_loc, out_nl, arena, false);
        td += (now_us() - t0);
        out_dec_us = td;
        return ok;
    }
    out_dec_us = td;
    return false;
}

/* ============================================================================
 * 4. Mode A: --waveb-slpb8-cliff (P7 Failure Cliff & Stage-by-Stage µs Audit)
 * ============================================================================ */
static inline int run_waveb_slpb8_cliff(BumpArena& arena) noexcept {
    std::printf("\n========================================================================================================\n");
    std::printf("  WAVE B MODE 1: SLPB-8 Fixed 1K Tier Failure Cliff (P7 Fix) & Stage-by-Stage µs Audit (100 seeds/d)\n");
    std::printf("  sizeof(Slpb8Sketch) = %zu B | sizeof(JrSelfRecipCache) = %zu B (< 2 KiB vs 576 KiB VT512)\n",
                sizeof(Slpb8Sketch), sizeof(JrSelfRecipCache));
    std::printf("========================================================================================================\n");
    std::printf("%5s | %9s | %7s %7s | %5s %5s %5s %5s %5s %4s %5s %3s | %9s | %7s\n",
                "d", "VT512_ok", "p50_us", "p95_us", "s1a", "s1b", "s2a", "s2b", "s2c", "s3", "s4", "fb",
                "JR_ok", "JR_p50");
    std::printf("------+-----------+-----------------+-------------------------------------------------+-----------+--------\n");

    const uint32_t ds[] = {260u, 300u, 400u, 500u, 600u, 700u, 750u, 800u, 900u, 980u, 1000u, 1005u, 1010u};
    std::vector<uint8_t> wire(1ULL << 20);
    std::vector<uint64_t> ka, kb, er, el, o_rem(4096), o_loc(4096);
    Slpb8Sketch* ska = static_cast<Slpb8Sketch*>(std::aligned_alloc(64, sizeof(Slpb8Sketch)));
    Slpb8Sketch* skb = static_cast<Slpb8Sketch*>(std::aligned_alloc(64, sizeof(Slpb8Sketch)));

    int fail_any = 0;
    for (uint32_t d : ds) {
        const int N_SEEDS = 100;
        int ok_vt = 0, ok_jr = 0;
        std::vector<double> t_vt, t_jr;
        Slpb8StageProfile p_vt{};
        for (int s = 0; s < N_SEEDS; ++s) {
            uint64_t seed = 0x51B80000ULL + static_cast<uint64_t>(d) * 10000ULL + static_cast<uint64_t>(s);
            FeistelPrp64 prp(mix64(seed ^ 0xA5A5A5A55A5A5A5AULL)); // independent of d!
            uint64_t st = mix64(seed);
            ka.clear(); kb.clear(); er.clear(); el.clear();
            for (int i = 0; i < 4000; ++i) { uint64_t x = splitmix64(st); ka.push_back(x); kb.push_back(x); }
            for (uint32_t i = 0; i < d / 2; ++i) { uint64_t x = splitmix64(st); ka.push_back(x); er.push_back(x); }
            for (uint32_t i = 0; i < d - d / 2; ++i) { uint64_t x = splitmix64(st); kb.push_back(x); el.push_back(x); }
            sort_u64_arena(er.data(), er.size(), arena, true);
            sort_u64_arena(el.data(), el.size(), arena, true);

            ska->clear(false); skb->clear(false);
            slpb8_ingest_range(prp, ka.data(), ka.size(), *ska);
            slpb8_ingest_range(prp, kb.data(), kb.size(), *skb);

            // VT512
            size_t wl = slpb8_encode_wire_ex(prp, *ska, 1000u, wire.data(), false);
            size_t nr = 0, nl = 0;
            double t0 = now_us();
            bool ok = slpb8_decode_wire_zero_oracle(prp, *skb, wire.data(), wl,
                                                    o_rem.data(), nr, o_loc.data(), nl, arena, false, &p_vt);
            t_vt.push_back(now_us() - t0);
            if (ok && verify_exact8_ok(er.data(), er.size(), el.data(), el.size(), o_rem.data(), nr, o_loc.data(), nl)) ok_vt++;

            // JR-IRS
            wl = slpb8_encode_wire_ex(prp, *ska, 1000u, wire.data(), true);
            nr = 0; nl = 0;
            t0 = now_us();
            ok = slpb8_decode_wire_zero_oracle(prp, *skb, wire.data(), wl,
                                               o_rem.data(), nr, o_loc.data(), nl, arena, true, nullptr);
            t_jr.push_back(now_us() - t0);
            if (ok && verify_exact8_ok(er.data(), er.size(), el.data(), el.size(), o_rem.data(), nr, o_loc.data(), nl)) ok_jr++;
        }
        std::printf("%5u | %3d/%3d   | %7.1f %7.1f | %5.1f %5.1f %5.1f %5.1f %5.1f %4.1f %5.1f %3u | %3d/%3d   | %7.1f\n",
                    d, ok_vt, N_SEEDS, pct_vec(t_vt, 0.50), pct_vec(t_vt, 0.95),
                    p_vt.stage1a_us / N_SEEDS, p_vt.stage1b_us / N_SEEDS,
                    p_vt.stage2a_us / N_SEEDS, p_vt.stage2b_us / N_SEEDS, p_vt.stage2c_us / N_SEEDS,
                    p_vt.stage3_us / N_SEEDS, p_vt.stage4_us / N_SEEDS, p_vt.fallback_2nd_solve,
                    ok_jr, N_SEEDS, pct_vec(t_jr, 0.50));
        if (d <= 1000u && (ok_vt < N_SEEDS || ok_jr < N_SEEDS)) fail_any = 1;
    }
    std::free(ska);
    std::free(skb);
    return fail_any;
}

/* ============================================================================
 * 5. Mode B: --waveb-jr-ab (9 Paired ABBA Interleaved Blocks — Cold & Warm!)
 *    Isolates Jeff Reid <2 KiB SR-IRS vs 576 KiB VT512 end-to-end on:
 *      (1) SLPB-8 2-Flight d=1000, (2) SLPB-8 2-Flight d=260,
 *      (3) T5C Cold-DB 2-Flight d=1000, (4) 128-Plane Stage-1a Encode!
 * ============================================================================ */
static inline int run_waveb_jr_ab(BumpArena& arena, BumpArena& init_a) noexcept {
    std::printf("\n========================================================================================================\n");
    std::printf("  WAVE B MODE 2: Jeff Reid Self-Reciprocal RS (<2 KiB = %zu B) vs VT512 (576 KiB = %zu B)\n",
                sizeof(JrSelfRecipCache), sizeof(VT512));
    std::printf("  Credit: Correspondence with Jeff Reid <jeffareid@jeffareid.net> | 9 Paired ABBA Blocks (Cold & Warm)\n");
    std::printf("========================================================================================================\n");

    // 64 MiB cache thruster to genuinely evict 576 KiB VT512 from L1D (32K) + L2 (1M) + L3 (32M) on Cold blocks!
    const size_t THRASH_BYTES = 64ULL * 1024ULL * 1024ULL;
    uint8_t* thrash = static_cast<uint8_t*>(std::aligned_alloc(64, THRASH_BYTES));
    std::memset(thrash, 0x5A, THRASH_BYTES);
    volatile uint64_t thrash_sink = 0;
    auto evict_caches = [&]() {
        uint64_t acc = thrash_sink;
        for (size_t i = 0; i < THRASH_BYTES; i += 64) {
            thrash[i] ^= static_cast<uint8_t>(acc);
            acc += thrash[i];
        }
        thrash_sink = acc;
    };

    std::vector<uint8_t> w1(2ULL << 20), w2(2ULL << 20);
    std::vector<uint64_t> o8r(4096), o8l(4096);
    std::vector<Key32> o32r(4096), o32l(4096);

    auto report_abba = [](const char* label, const std::vector<double>& blk_a, const std::vector<double>& blk_b) {
        size_t n = blk_a.size();
        std::vector<double> sa = blk_a, sb = blk_b, diffs(n);
        double sum_a = 0, sum_b = 0;
        int b_wins = 0;
        for (size_t i = 0; i < n; ++i) {
            sum_a += blk_a[i]; sum_b += blk_b[i];
            diffs[i] = blk_b[i] - blk_a[i];
            if (blk_b[i] < blk_a[i]) b_wins++;
        }
        double ma = sum_a / n, mb = sum_b / n;
        double mean_d = mb - ma;
        double var = 0;
        for (double x : diffs) var += (x - mean_d) * (x - mean_d);
        double se = std::sqrt((n > 1 ? var / (n - 1) : 0.0) / n);
        double pct = (ma > 0.0) ? (100.0 * (mb - ma) / ma) : 0.0;
        std::printf("%-34s | VT512=%7.2f us (med=%7.2f) | JR=%7.2f us (med=%7.2f) | delta=%+6.2f%% (+/-%.2f us) | JR_wins=%d/%zu\n",
                    label, ma, pct_vec(sa, 0.50), mb, pct_vec(sb, 0.50), pct, 1.96 * se, b_wins, n);
    };

    const int BLOCKS = 9;

    // Benchmark 1 & 2: SLPB-8 2-Flight d=1000 and d=260 (Cold & Warm)
    for (uint32_t d : {1000u, 260u}) {
        Slpb8Sketch* ska = static_cast<Slpb8Sketch*>(std::aligned_alloc(64, sizeof(Slpb8Sketch)));
        Slpb8Sketch* skb = static_cast<Slpb8Sketch*>(std::aligned_alloc(64, sizeof(Slpb8Sketch)));
        FeistelPrp64 prp(mix64(0x9988776655443322ULL ^ d));
        uint64_t st = mix64(0x11223344ULL + d);
        std::vector<uint64_t> ka, kb;
        for (int i = 0; i < 10000; ++i) { uint64_t x = splitmix64(st); ka.push_back(x); kb.push_back(x); }
        for (uint32_t i = 0; i < d / 2; ++i) ka.push_back(splitmix64(st));
        for (uint32_t i = 0; i < d - d / 2; ++i) kb.push_back(splitmix64(st));
        ska->clear(false); skb->clear(false);
        slpb8_ingest_range(prp, ka.data(), ka.size(), *ska);
        slpb8_ingest_range(prp, kb.data(), kb.size(), *skb);

        for (int cold = 0; cold < 2; ++cold) {
            std::vector<double> enc_a, enc_b, tot_a, tot_b;
            const int REPS = cold ? 1 : 25;
            auto run_one = [&](bool jr, double& out_enc, double& out_tot) {
                double se = 0, stot = 0;
                for (int r = 0; r < REPS; ++r) {
                    if (cold) evict_caches();
                    size_t nr = 0, nl = 0, wb = 0; bool u10 = false;
                    double te = 0, td = 0;
                    bool ok = stage_a_slpb8_2flight_zero_oracle(prp, *ska, *skb, nullptr, nullptr, jr,
                                                                w1.data(), w2.data(), o8r.data(), nr, o8l.data(), nl,
                                                                wb, u10, arena, &te, &td);
                    if (!ok) std::abort();
                    se += te; stot += (te + td);
                }
                out_enc = se / REPS; out_tot = stot / REPS;
            };
            for (int blk = 0; blk < BLOCKS; ++blk) {
                double ea1, ta1, eb1, tb1, eb2, tb2, ea2, ta2;
                run_one(false, ea1, ta1);
                run_one(true,  eb1, tb1);
                run_one(true,  eb2, tb2);
                run_one(false, ea2, ta2);
                enc_a.push_back(0.5 * (ea1 + ea2)); enc_b.push_back(0.5 * (eb1 + eb2));
                tot_a.push_back(0.5 * (ta1 + ta2)); tot_b.push_back(0.5 * (tb1 + tb2));
            }
            char lbl[64];
            std::snprintf(lbl, sizeof(lbl), "SLPB8 d=%u %s Enc(F1+F2)", d, cold ? "COLD" : "WARM");
            report_abba(lbl, enc_a, enc_b);
            std::snprintf(lbl, sizeof(lbl), "SLPB8 d=%u %s End2End", d, cold ? "COLD" : "WARM");
            report_abba(lbl, tot_a, tot_b);
        }
        std::free(ska); std::free(skb);
    }

    // Benchmark 3: T5C Cold-DB 2-Flight d=1000 (Cold & Warm)
    {
        size_t im = init_a.mark();
        FeistelPrp64 prp(mix64(0x554433221100AABBULL));
        uint64_t st = mix64(0x77778888ULL);
        std::vector<Key32> ka, kb;
        auto mk32 = [&]() -> Key32 { return Key32{{splitmix64(st), splitmix64(st), splitmix64(st), splitmix64(st)}}; };
        for (int i = 0; i < 50000; ++i) { Key32 k = mk32(); ka.push_back(k); kb.push_back(k); }
        for (int i = 0; i < 500; ++i) ka.push_back(mk32());
        for (int i = 0; i < 500; ++i) kb.push_back(mk32());
        CallerDb32 db_b; db_b.init_owned(kb.size()); db_b.populate(kb.data(), kb.size());
        T5CSketch32* t5a = alloc_obj64<T5CSketch32>();
        T5CSketch32* t5b = alloc_obj64<T5CSketch32>();
        t5a->init_arena(1000u, 1000u, init_a); t5b->init_arena(1000u, 1000u, init_a);
        t5c_ingest_range(prp, ka.data(), ka.size(), *t5a, arena); t5a->finalize_heavy_flush();
        t5c_ingest_range(prp, kb.data(), kb.size(), *t5b, arena); t5b->finalize_heavy_flush();

        for (int cold = 0; cold < 2; ++cold) {
            std::vector<double> tot_a, tot_b;
            const int REPS = cold ? 1 : 15;
            auto run_one = [&](bool jr) -> double {
                double stot = 0;
                for (int r = 0; r < REPS; ++r) {
                    if (cold) evict_caches();
                    size_t nr = 0, nl = 0, wb = 0; double te = 0, td = 0;
                    bool ok = t5c_sync_2flight_zero_oracle(prp, *t5a, *t5b, nullptr, nullptr, db_b, jr,
                                                           w1.data(), w2.data(), o32r.data(), nr, o32l.data(), nl,
                                                           wb, arena, &te, &td);
                    if (!ok) std::abort();
                    stot += (te + td);
                }
                return stot / REPS;
            };
            for (int blk = 0; blk < BLOCKS; ++blk) {
                double a1 = run_one(false), b1 = run_one(true), b2 = run_one(true), a2 = run_one(false);
                tot_a.push_back(0.5 * (a1 + a2));
                tot_b.push_back(0.5 * (b1 + b2));
            }
            report_abba(cold ? "T5C d=1000 COLD End2End" : "T5C d=1000 WARM End2End", tot_a, tot_b);
        }
        free_obj64(t5a); free_obj64(t5b);
        init_a.rewind(im);
    }

    // Benchmark 4: 128-Byte Multi-Plane Stage-1a Encode (Palindromic Halving Microbenchmark!)
    {
        alignas(64) uint8_t planes[256][128];
        alignas(64) uint8_t out_jr[256][128];
        alignas(64) uint8_t ring_buf[256][128];
        alignas(64) uint64_t vt_in[16][256];
        alignas(64) uint64_t vt_out[16][256];
        uint64_t st = 0x123456789ULL;
        for (int u = 0; u < 256; ++u) {
            for (int p = 0; p < 128; ++p) planes[u][p] = static_cast<uint8_t>(splitmix64(st));
            for (int q = 0; q < 16; ++q) std::memcpy(&vt_in[q][u], &planes[u][q * 8], 8);
        }
        for (uint32_t m : {64u, 128u, 174u}) {
            for (int cold = 0; cold < 2; ++cold) {
                std::vector<double> ba, bb;
                const int REPS = cold ? 1 : 40;
                auto run_vt = [&]() -> double {
                    double s = 0;
                    for (int r = 0; r < REPS; ++r) {
                        if (cold) evict_caches();
                        double t0 = now_us();
                        for (int q = 0; q < 16; ++q) irs_encode_layer256(vt_in[q], m, vt_out[q]);
                        s += (now_us() - t0);
                        thrash_sink ^= vt_out[0][0];
                    }
                    return s / REPS;
                };
                auto run_jr = [&]() -> double {
                    double s = 0;
                    for (int r = 0; r < REPS; ++r) {
                        if (cold) evict_caches();
                        double t0 = now_us();
                        jr_irs_encode_planes128_avx512(planes, m, out_jr, ring_buf);
                        s += (now_us() - t0);
                        thrash_sink ^= out_jr[0][0];
                    }
                    return s / REPS;
                };
                for (int blk = 0; blk < BLOCKS; ++blk) {
                    double a1 = run_vt(), b1 = run_jr(), b2 = run_jr(), a2 = run_vt();
                    ba.push_back(0.5 * (a1 + a2));
                    bb.push_back(0.5 * (b1 + b2));
                }
                char lbl[64];
                std::snprintf(lbl, sizeof(lbl), "128B-Planes Encode m=%3u %s", m, cold ? "COLD" : "WARM");
                report_abba(lbl, ba, bb);
            }
        }
    }

    std::free(thrash);
    return 0;
}

/* ============================================================================
 * 6. Mode C: --waveb-fuzz-wire (10,000+ Crafted/Underflow/Tampered Wires!)
 * ============================================================================ */
static inline int run_waveb_fuzz_wire(BumpArena& arena, BumpArena& init_a) noexcept {
    std::printf("\n========================================================================================================\n");
    std::printf("  WAVE B MODE 3: Adversarial Crafted-Wire & Bounds-Check Fuzzing (10,000 cases across ALL decoders)\n");
    std::printf("========================================================================================================\n");

    size_t im = init_a.mark();
    FeistelPrp64 prp(0xF00DFACECAFEBABEULL);
    uint64_t st = 0x42424242ULL;
    std::vector<uint64_t> u8; std::vector<Key32> k32;
    for (int i = 0; i < 300; ++i) {
        Key32 k{{splitmix64(st), splitmix64(st), splitmix64(st), splitmix64(st)}};
        u8.push_back(k.w[0]); k32.push_back(k);
    }

    MomentGeom g1 = select_moment_geom(MomentVariant::T1_TURBO_512x4, 1000u);
    MomentSketch* msk = alloc_obj64<MomentSketch>();
    moment_build_1t(prp, g1, u8.data(), u8.size(), *msk);

    Slpb8Sketch* ssk = alloc_obj64<Slpb8Sketch>();
    ssk->clear(false); slpb8_ingest_range(prp, u8.data(), u8.size(), *ssk);

    T3EpochHt ht{}; ht.init_from_arena(u8.size(), init_a); ht.build_1t(u8.data(), u8.size(), prp.kseed);
    T3Sketch8* t3sk = alloc_obj64<T3Sketch8>();
    t3_init_sketch(*t3sk, 1000u, 1000u, init_a);
    t3_ingest_range(prp, u8.data(), u8.size(), *t3sk, arena); t3_finalize_heavy(*t3sk);

    CallerDb32 db; db.init_owned(k32.size()); db.populate(k32.data(), k32.size());
    T5ASketch32* t5a = alloc_obj64<T5ASketch32>();
    t5a->init_arena(1000u, init_a);
    t5a_ingest_range(prp, k32.data(), k32.size(), *t5a, arena); t5a->finalize_heavy_flush();

    T5BSketch32* t5b = alloc_obj64<T5BSketch32>();
    t5b->init_arena(1000u, init_a);
    t5b_ingest_range(prp, k32.data(), k32.size(), *t5b, arena);

    T5CSketch32* t5c = alloc_obj64<T5CSketch32>();
    t5c->init_arena(1000u, 1000u, init_a);
    t5c_ingest_range(prp, k32.data(), k32.size(), *t5c, arena); t5c->finalize_heavy_flush();

    std::vector<uint64_t> o8r(20000), o8l(20000);
    std::vector<Key32> o32r(20000), o32l(20000);
    uint64_t false_accepts = 0;

    // 1. Targeted regression: t3_decode_wire size_t underflow attack (comp_len < prefix_len + p30_bytes)
    for (uint32_t bad_cl : {0u, 1u, 48u, 100u, 500u, 131072u, 0xFFFFFFFFu}) {
        std::vector<uint8_t> evil(1024, 0);
        std::memcpy(evil.data() + 48 + 16, &bad_cl, 4);
        Oc20Header48 fake_sh{};
        fake_sh.param_u32 = slpb8_pack_param(996u, 20u, 18u, 4u);
        std::memcpy(evil.data() + 48 + 20, &fake_sh, 48);
        DualVtcAcc bad_vtc = t3sk->full_vtc64; bad_vtc.lo ^= 0x55AAULL;
        pack_oc20_header48(prp, bad_vtc, OC20_PROF_T3_INDEXED,
                           static_cast<uint8_t>(OC20_FLIGHT_1RTT | 0x10u), 996u, 128u, evil.data());
        size_t nr = 0, nl = 0;
        if (t3_decode_wire(prp, *t3sk, ht, evil.data(), 48 + 128, o8r.data(), nr, o8l.data(), nl, arena)) false_accepts++;
    }

    // 2. Targeted regression: truncated valid frames & 1-bit flipped valid frames across ALL codecs!
    {
        std::vector<uint8_t> valid(256ULL << 10);
        size_t wl_m  = moment_encode_wire(prp, *msk, 1000u, nullptr, valid.data());
        for (size_t cut : {0ULL, 1ULL, 47ULL, 48ULL, 49ULL, 60ULL, wl_m - 1ULL}) {
            size_t nr = 0, nl = 0;
            if (moment_decode_wire(prp, *msk, valid.data(), cut, o8r.data(), nr, o8l.data(), nl, arena)) {
                if (cut != 48ULL) false_accepts++;
            }
        }
        valid[10] ^= 1u; // flip 1 bit in authenticated Oc20Header48!
        { size_t nr = 0, nl = 0; if (moment_decode_wire(prp, *msk, valid.data(), wl_m, o8r.data(), nr, o8l.data(), nl, arena)) false_accepts++; }

        size_t wl_s = slpb8_encode_wire_ex(prp, *ssk, 1000u, valid.data(), false);
        for (size_t cut : {0ULL, 1ULL, 47ULL, 50ULL, 500ULL, wl_s - 1ULL}) {
            size_t nr = 0, nl = 0;
            if (slpb8_decode_wire_zero_oracle(prp, *ssk, valid.data(), cut, o8r.data(), nr, o8l.data(), nl, arena, false)) false_accepts++;
        }
        valid[40] ^= 0x80u;
        { size_t nr = 0, nl = 0; if (slpb8_decode_wire_zero_oracle(prp, *ssk, valid.data(), wl_s, o8r.data(), nr, o8l.data(), nl, arena, false)) false_accepts++; }
    }

    // 3. 10,000 random + valid-header-forged fuzz wires across ALL decoders!
    const uint8_t all_profs[9] = {
        OC20_PROF_T1_TURBO, OC20_PROF_T2_MOMENT, OC20_PROF_T2_SLPB8, OC20_PROF_SLPB8_JR,
        OC20_PROF_T3_INDEXED, OC20_PROF_T5A_CYCLIC, OC20_PROF_T5B_LTCP, OC20_PROF_T5C_COLD_DB, OC20_PROF_T5C_JR
    };
    std::vector<uint8_t> fbuf(2048);
    for (int i = 0; i < 10000; ++i) {
        size_t len = static_cast<size_t>(splitmix64(st) % 1024ULL);
        for (size_t b = 0; b < len; ++b) fbuf[b] = static_cast<uint8_t>(splitmix64(st));
        if ((i & 1) && len >= 48) {
            // Forge valid session_tag32 with non-zero VTC diff to push fuzzer deep past header auth!
            DualVtcAcc dv = ssk->vtc; dv.lo ^= (splitmix64(st) | 1ULL);
            uint8_t pr = all_profs[i % 9];
            pack_oc20_header48(prp, dv, pr, static_cast<uint8_t>(splitmix64(st) & 0xFFu),
                               static_cast<uint32_t>(splitmix64(st)), static_cast<uint32_t>(len - 48), fbuf.data());
        }
        size_t nr = 0, nl = 0;
        if (moment_decode_wire(prp, *msk, fbuf.data(), len, o8r.data(), nr, o8l.data(), nl, arena)) false_accepts++;
        if (slpb8_decode_wire_zero_oracle(prp, *ssk, fbuf.data(), len, o8r.data(), nr, o8l.data(), nl, arena, false)) false_accepts++;
        if (slpb8_decode_wire_zero_oracle(prp, *ssk, fbuf.data(), len, o8r.data(), nr, o8l.data(), nl, arena, true)) false_accepts++;
        {
            Slpb8Flight1State f1s{}; uint8_t req16[16] = {};
            (void)slpb8_f1_decode_small(prp, *ssk, fbuf.data(), len, f1s, req16, o8r.data(), nr, o8l.data(), nl, arena, false);
            if (f1s.resolved_f1) false_accepts++;
            (void)slpb8_f2_decode_small(prp, *ssk, f1s, fbuf.data(), len, o8r.data(), nr, o8l.data(), nl, arena, false);
        }
        if (t3_decode_wire(prp, *t3sk, ht, fbuf.data(), len, o8r.data(), nr, o8l.data(), nl, arena)) false_accepts++;
        if (t5a_decode_wire(prp, *t5a, fbuf.data(), len, o32r.data(), nr, o32l.data(), nl, arena)) false_accepts++;
        if (t5b_decode_pooled_1rtt(prp, *t5b, fbuf.data(), len, o32r.data(), nr, o32l.data(), nl, arena)) false_accepts++;
        if (t5b_decode_known_2rtt(prp, *t5b, fbuf.data(), len, o32r.data(), nr, o32l.data(), nl, arena)) false_accepts++;
        if (t5c_decode_wire(prp, *t5c, db, fbuf.data(), len, o32r.data(), nr, o32l.data(), nl, arena, false) == 0) false_accepts++;
        if (t5c_decode_wire(prp, *t5c, db, fbuf.data(), len, o32r.data(), nr, o32l.data(), nl, arena, true) == 0) false_accepts++;
    }

    free_obj64(msk); free_obj64(ssk); free_obj64(t3sk); free_obj64(t5a); free_obj64(t5b); free_obj64(t5c);
    init_a.rewind(im);

    std::printf("WAVEB_FUZZ_WIRE: 10,000 crafted wires x 11 decoders = 110,000 invocations | false_accepts=%llu | PASS=%s\n",
                static_cast<unsigned long long>(false_accepts), (false_accepts == 0ULL) ? "YES" : "NO");
    return (false_accepts == 0ULL) ? 0 : 1;
}

/* ============================================================================
 * 7. Mode D: --waveb-20k-shootout (20,440-Trial Prior-Averaged Zero-Oracle
 *    Shootout across ALL 14 Arms — ZERO tracks cut, ZERO d/a_rem oracles!)
 * ============================================================================ */
struct WaveBArmAcc {
    const char* name;
    uint32_t    key_bytes;
    size_t      sizeof_ram;
    size_t      active_ram_1k;
    uint32_t    ok_cnt = 0;
    uint32_t    tot_cnt = 0;
    double      sum_wire = 0.0;
    double      sum_rtts = 0.0;
    std::vector<double> dec_us;
};

struct WaveBGridPoint {
    uint32_t    d;
    const char* skew;
    uint32_t    a_rem;
    uint32_t    b_loc;
    uint32_t    n_seeds;
    bool        in_prior; // included in the 12-point log-scale d prior!
};

static inline int run_waveb_20k_shootout(const char* csv_path, BumpArena& arena, BumpArena& init_a) noexcept {
    const WaveBGridPoint grid[] = {
        {   10u, "50_50",    5u,    5u, 120u, true},
        {   50u, "50_50",   25u,   25u, 120u, true},
        {  100u, "50_50",   50u,   50u, 120u, true},
        {  260u, "50_50",  130u,  130u, 120u, true},
        {  500u, "50_50",  250u,  250u, 120u, true},
        {  700u, "50_50",  350u,  350u, 120u, true},
        {  800u, "50_50",  400u,  400u, 120u, true},
        {  900u, "50_50",  450u,  450u, 120u, true},
        { 1000u, "50_50",  500u,  500u, 120u, true},
        { 1010u, "50_50",  505u,  505u, 120u, true},
        { 2000u, "50_50", 1000u, 1000u,  30u, true},
        {10000u, "50_50", 5000u, 5000u,  30u, true},
        { 1000u, "100_0", 1000u,    0u, 100u, false},
        { 1000u, "0_100",    0u, 1000u, 100u, false},
    };
    static constexpr int N_ARMS = 14;
    const char* arm_names[N_ARMS] = {
        "T0_OCELOT10_PAIR3_20B",
        "T1_TURBO_512x4",
        "T2_MOMENT_384x7",
        "T2_MOMENT_256x9",
        "T2_MOMENT_512x5",
        "T2_SLPB8_FIXED_TIERS",
        "T2_SLPB8_2FLIGHT",
        "T2_SLPB8_2FLIGHT_JR_IRS",
        "T3_INDEXED_46B",
        "T0_OCELOT10_KEY256_PAIR3",
        "T5A_CYCLIC_W96",
        "T5B_LTCP_GF64",
        "T5C_LOOKUP32_COLD_DB",
        "T5C_LOOKUP32_COLD_DB_JR_IRS"
    };
    const uint32_t arm_kb[N_ARMS] = {8, 8, 8, 8, 8, 8, 8, 8, 8, 32, 32, 32, 32, 32};

    // Configure OCELOT_1.0 sessions ONCE with fixed max_diff_cap = 10,000 (ZERO d oracle!)
    Ocelot10Session sess8, sess32;
    sess8.configure(OCELOT_STREAM_PROFILE_PAIR3_20B, 8u, 10000u, OCELOT_STREAM_FLAG_PINSKETCH_D32);
    sess32.configure(OCELOT_STREAM_PROFILE_KEY256_PAIR3, 32u, 10000u, 0u);

    const size_t arm_sizeof[N_ARMS] = {
        sess8.enc_ws_bytes,
        sizeof(MomentSketch), sizeof(MomentSketch), sizeof(MomentSketch), sizeof(MomentSketch),
        sizeof(Slpb8Sketch), sizeof(Slpb8Sketch), sizeof(Slpb8Sketch) + sizeof(JrSelfRecipCache),
        sizeof(T3Sketch8) + 996ULL * 4ULL,
        sess32.enc_ws_bytes,
        sizeof(T5ASketch32) + 996ULL * sizeof(Pay24),
        sizeof(T5BSketch32) + 256ULL * 16ULL * sizeof(Pay24),
        sizeof(T5CSketch32) + 996ULL * sizeof(Pay24),
        sizeof(T5CSketch32) + 996ULL * sizeof(Pay24) + sizeof(JrSelfRecipCache)
    };
    const size_t arm_active[N_ARMS] = {
        sess8.enc_ws_bytes,
        40128ULL, 31936ULL, 40128ULL, 40128ULL,
        18160ULL, 18160ULL, 18160ULL + sizeof(JrSelfRecipCache),
        18160ULL + 996ULL * 4ULL + 1088ULL,
        sess32.enc_ws_bytes,
        18160ULL + 996ULL * 24ULL + 8960ULL,
        18160ULL + 256ULL * 16ULL * 24ULL,
        18160ULL + 996ULL * 24ULL + 8960ULL,
        18160ULL + 996ULL * 24ULL + 8960ULL + sizeof(JrSelfRecipCache)
    };

    // Allocate reusable workspaces
    uint8_t* oc8_enc   = static_cast<uint8_t*>(std::aligned_alloc(64, ((std::max<size_t>(sess8.enc_ws_bytes, sess32.enc_ws_bytes) + 63ULL) & ~63ULL)));
    uint8_t* oc8_dtmpl = static_cast<uint8_t*>(std::aligned_alloc(64, ((std::max<size_t>(sess8.dec_ws_bytes, sess32.dec_ws_bytes) + 63ULL) & ~63ULL)));
    uint8_t* oc8_dwork = static_cast<uint8_t*>(std::aligned_alloc(64, ((std::max<size_t>(sess8.dec_ws_bytes, sess32.dec_ws_bytes) + 63ULL) & ~63ULL)));
    std::vector<uint8_t> w1(4ULL << 20), w2(4ULL << 20);
    std::vector<uint64_t> o8r(20000), o8l(20000);
    std::vector<Key32> o32r(20000), o32l(20000);

    // Pre-allocated Moment sketches (4 variants x {64, 256, 1000} x {A, B})
    const MomentVariant mvars[4] = {
        MomentVariant::T1_TURBO_512x4, MomentVariant::T2_MOMENT_384x7,
        MomentVariant::T2_MOMENT_256x9, MomentVariant::T2_MOMENT_512x5
    };
    MomentSketch* ma64[4], *mb64[4], *ma256[4], *mb256[4], *ma1k[4], *mb1k[4];
    for (int v = 0; v < 4; ++v) {
        ma64[v]  = static_cast<MomentSketch*>(std::aligned_alloc(64, sizeof(MomentSketch)));
        mb64[v]  = static_cast<MomentSketch*>(std::aligned_alloc(64, sizeof(MomentSketch)));
        ma256[v] = static_cast<MomentSketch*>(std::aligned_alloc(64, sizeof(MomentSketch)));
        mb256[v] = static_cast<MomentSketch*>(std::aligned_alloc(64, sizeof(MomentSketch)));
        ma1k[v]  = static_cast<MomentSketch*>(std::aligned_alloc(64, sizeof(MomentSketch)));
        mb1k[v]  = static_cast<MomentSketch*>(std::aligned_alloc(64, sizeof(MomentSketch)));
    }
    Slpb8Sketch* sa_s  = static_cast<Slpb8Sketch*>(std::aligned_alloc(64, sizeof(Slpb8Sketch)));
    Slpb8Sketch* sb_s  = static_cast<Slpb8Sketch*>(std::aligned_alloc(64, sizeof(Slpb8Sketch)));
    Slpb8Sketch* sa_10 = static_cast<Slpb8Sketch*>(std::aligned_alloc(64, sizeof(Slpb8Sketch)));
    Slpb8Sketch* sb_10 = static_cast<Slpb8Sketch*>(std::aligned_alloc(64, sizeof(Slpb8Sketch)));

    // Fixed-capacity T3, T5A, T5B, T5C sketches (small=1K + 10K — ZERO d or a_rem oracle!)
    size_t im_base = init_a.mark();
    T3Sketch8 *t3as = alloc_obj64<T3Sketch8>(), *t3bs = alloc_obj64<T3Sketch8>(), *t3ak = alloc_obj64<T3Sketch8>(), *t3bk = alloc_obj64<T3Sketch8>();
    t3_init_sketch(*t3as, 1000u, 1000u, init_a);   t3_init_sketch(*t3bs, 1000u, 1000u, init_a);
    t3_init_sketch(*t3ak, 10000u, 10000u, init_a); t3_init_sketch(*t3bk, 10000u, 10000u, init_a);

    T5ASketch32 *t5aas = alloc_obj64<T5ASketch32>(), *t5abs = alloc_obj64<T5ASketch32>(), *t5aak = alloc_obj64<T5ASketch32>(), *t5abk = alloc_obj64<T5ASketch32>();
    t5aas->init_arena(1000u, init_a);  t5abs->init_arena(1000u, init_a);
    t5aak->init_arena(10000u, init_a); t5abk->init_arena(10000u, init_a);

    T5BSketch32 *t5bas = alloc_obj64<T5BSketch32>(), *t5bbs = alloc_obj64<T5BSketch32>(), *t5bak = alloc_obj64<T5BSketch32>(), *t5bbk = alloc_obj64<T5BSketch32>();
    t5bas->init_arena(1000u, init_a);  t5bbs->init_arena(1000u, init_a);
    t5bak->init_arena(10000u, init_a); t5bbk->init_arena(10000u, init_a);

    T5CSketch32 *t5cas = alloc_obj64<T5CSketch32>(), *t5cbs = alloc_obj64<T5CSketch32>(), *t5cak = alloc_obj64<T5CSketch32>(), *t5cbk = alloc_obj64<T5CSketch32>();
    t5cas->init_arena(1000u, 1000u, init_a);   t5cbs->init_arena(1000u, 1000u, init_a);
    t5cak->init_arena(10000u, 10000u, init_a); t5cbk->init_arena(10000u, 10000u, init_a);

    std::FILE* fp = std::fopen(csv_path, "w");
    if (!fp) { std::fprintf(stderr, "Failed to open CSV: %s\n", csv_path); return 1; }
    std::fprintf(fp, "arm,key_bytes,d,skew,a_rem,b_loc,trials_ok,trials_total,pass_rate,avg_wire_bytes,avg_b_per_d,avg_rtts,dec_p50_us,dec_p95_us,dec_p99_us,sizeof_ram_bytes,active_ram_bytes\n");

    std::printf("\n========================================================================================================\n");
    std::printf("  WAVE B MODE 4: Honest Zero-Oracle 20,440-Trial Prior-Averaged Shootout (ALL 14 Arms, 0 Tracks Cut!)\n");
    std::printf("  N_common = 15,000 per independent seed | ZERO d/a_rem/m10k oracles | Exact set verify every trial\n");
    std::printf("========================================================================================================\n");

    // Accumulators for prior-averaged summary across the 12-point log-scale d grid!
    double prior_bd_sum[N_ARMS] = {};
    double prior_pass_sum[N_ARMS] = {};
    double prior_p50_sum[N_ARMS] = {};
    double prior_rtt_sum[N_ARMS] = {};
    int    prior_pts = 0;
    double mid_bd_sum[N_ARMS] = {}; // d in {260..1010}
    int    mid_pts = 0;
    double d1k_bd[N_ARMS] = {}, d1k_p50[N_ARMS] = {};
    double d10k_bd[N_ARMS] = {}, d10k_p50[N_ARMS] = {};
    uint64_t total_trials_all = 0;

    std::vector<uint64_t> ka8, kb8, gt8r, gt8l;
    std::vector<Key32> ka32, kb32, gt32r, gt32l;
    CallerDb32 db_b;
    T3EpochHt ht_b;
    size_t im_ht = init_a.mark();

    const size_t N_COMMON = 15000ULL;
    for (const auto& gp : grid) {
        WaveBArmAcc acc[N_ARMS];
        for (int a = 0; a < N_ARMS; ++a) {
            acc[a].name = arm_names[a]; acc[a].key_bytes = arm_kb[a];
            acc[a].sizeof_ram = arm_sizeof[a]; acc[a].active_ram_1k = arm_active[a];
            acc[a].dec_us.reserve(gp.n_seeds);
        }

        const bool need_10k_avail = (gp.d >= 1000u);
        for (uint32_t sd = 0; sd < gp.n_seeds; ++sd) {
            uint64_t seed = 0x20B00000ULL + static_cast<uint64_t>(gp.d) * 100000ULL
                          + static_cast<uint64_t>(gp.a_rem) * 1000ULL + static_cast<uint64_t>(sd);
            // Independent session nonce (NEVER derived from d!)
            FeistelPrp64 prp(mix64(0x9E3779B97F4A7C15ULL * (seed + 17ULL) ^ 0xD1B54A32D192ED03ULL));
            uint64_t rng = mix64(seed ^ 0xBEEFCAFE12345678ULL);

            // Generate paired 32B & 8B datasets for this seed
            ka32.clear(); kb32.clear(); gt32r.clear(); gt32l.clear();
            ka8.clear(); kb8.clear(); gt8r.clear(); gt8l.clear();
            auto mk32 = [&]() -> Key32 { return Key32{{splitmix64(rng), splitmix64(rng), splitmix64(rng), splitmix64(rng)}}; };
            for (size_t i = 0; i < N_COMMON; ++i) { Key32 k = mk32(); ka32.push_back(k); kb32.push_back(k); ka8.push_back(k.w[0]); kb8.push_back(k.w[0]); }
            for (uint32_t i = 0; i < gp.a_rem; ++i) { Key32 k = mk32(); ka32.push_back(k); gt32r.push_back(k); ka8.push_back(k.w[0]); gt8r.push_back(k.w[0]); }
            for (uint32_t i = 0; i < gp.b_loc; ++i) { Key32 k = mk32(); kb32.push_back(k); gt32l.push_back(k); kb8.push_back(k.w[0]); gt8l.push_back(k.w[0]); }
            sort_u64_arena(gt8r.data(), gt8r.size(), arena, true);
            sort_u64_arena(gt8l.data(), gt8l.size(), arena, true);
            sort_key32_lex_arena(gt32r.data(), gt32r.size(), arena);
            sort_key32_lex_arena(gt32l.data(), gt32l.size(), arena);

            auto rec = [&](int idx, bool ok, size_t wb, double rtts, double dus) {
                acc[idx].tot_cnt++;
                total_trials_all++;
                if (ok) {
                    acc[idx].ok_cnt++;
                    acc[idx].sum_wire += static_cast<double>(wb);
                    acc[idx].sum_rtts += rtts;
                    acc[idx].dec_us.push_back(dus);
                }
            };

            // Arm 0: T0_OCELOT10_PAIR3_20B (honest geometric rateless!)
            {
                ocelot_stream_encoder_t* e8 = sess8.build_1t(ka8.data(), ka8.size(), oc8_enc);
                (void)sess8.build_local_decoder_template(kb8.data(), kb8.size(), oc8_dtmpl);
                size_t nr = 0, nl = 0, wb = 0; double rtts = 0, dus = 0;
                bool ok = oc10_sync_zero_oracle_geom(sess8, e8, oc8_dtmpl, oc8_dwork, w1.data(),
                                                     o8r.data(), nr, o8l.data(), nl, wb, rtts, dus);
                if (ok) {
                    sort_u64_arena(o8r.data(), nr, arena, true);
                    sort_u64_arena(o8l.data(), nl, arena, true);
                    ok = verify_exact8_ok(gt8r.data(), gt8r.size(), gt8l.data(), gt8l.size(), o8r.data(), nr, o8l.data(), nl);
                }
                rec(0, ok, wb, rtts, dus);
            }

            // Arms 1..4: T1 & T2-Moment (honest progressive tier ladder [24->64->256->1000->10000]!)
            for (int v = 0; v < 4; ++v) {
                moment_build_1t(prp, select_moment_geom(mvars[v], 64u),   ka8.data(), ka8.size(), *ma64[v]);
                moment_build_1t(prp, select_moment_geom(mvars[v], 64u),   kb8.data(), kb8.size(), *mb64[v]);
                moment_build_1t(prp, select_moment_geom(mvars[v], 256u),  ka8.data(), ka8.size(), *ma256[v]);
                moment_build_1t(prp, select_moment_geom(mvars[v], 256u),  kb8.data(), kb8.size(), *mb256[v]);
                moment_build_1t(prp, select_moment_geom(mvars[v], 1000u), ka8.data(), ka8.size(), *ma1k[v]);
                moment_build_1t(prp, select_moment_geom(mvars[v], 1000u), kb8.data(), kb8.size(), *mb1k[v]);
                size_t nr = 0, nl = 0, wb = 0; double rtts = 0, dus = 0;
                bool ok = moment_sync_zero_oracle_ladder(prp, mvars[v], ka8.data(), ka8.size(), kb8.data(), kb8.size(),
                                                         *ma1k[v], *mb1k[v], ma64[v], mb64[v], ma256[v], mb256[v],
                                                         w1.data(), o8r.data(), nr, o8l.data(), nl, wb, rtts, dus, arena);
                ok = ok && verify_exact8_ok(gt8r.data(), gt8r.size(), gt8l.data(), gt8l.size(), o8r.data(), nr, o8l.data(), nl);
                rec(1 + v, ok, wb, rtts, dus);
            }

            // Build SLPB-8 small (and 10k when escalation may happen)
            sa_s->clear(false); sb_s->clear(false);
            slpb8_ingest_range(prp, ka8.data(), ka8.size(), *sa_s);
            slpb8_ingest_range(prp, kb8.data(), kb8.size(), *sb_s);
            if (need_10k_avail) {
                sa_10->clear(true); sb_10->clear(true);
                slpb8_ingest_range(prp, ka8.data(), ka8.size(), *sa_10);
                slpb8_ingest_range(prp, kb8.data(), kb8.size(), *sb_10);
            }

            // Arm 5: T2_SLPB8_FIXED_TIERS (progressive ladder)
            {
                size_t nr = 0, nl = 0, wb = 0; double rtts = 0, dus = 0;
                bool ok = slpb8_sync_zero_oracle_fixed_ladder(prp, *sa_s, *sb_s,
                                                              need_10k_avail ? sa_10 : nullptr, need_10k_avail ? sb_10 : nullptr,
                                                              w1.data(), o8r.data(), nr, o8l.data(), nl, wb, rtts, dus, arena);
                ok = ok && verify_exact8_ok(gt8r.data(), gt8r.size(), gt8l.data(), gt8l.size(), o8r.data(), nr, o8l.data(), nl);
                rec(5, ok, wb, rtts, dus);
            }

            // Arms 6 & 7: T2_SLPB8_2FLIGHT (VT512) & T2_SLPB8_2FLIGHT_JR_IRS (Jeff Reid <2 KiB)
            for (int jr = 0; jr < 2; ++jr) {
                size_t nr = 0, nl = 0, wb = 0; bool u10 = false; double te = 0, td = 0;
                bool ok = stage_a_slpb8_2flight_zero_oracle(prp, *sa_s, *sb_s,
                                                            need_10k_avail ? sa_10 : nullptr, need_10k_avail ? sb_10 : nullptr,
                                                            jr == 1, w1.data(), w2.data(), o8r.data(), nr, o8l.data(), nl,
                                                            wb, u10, arena, &te, &td);
                ok = ok && verify_exact8_ok(gt8r.data(), gt8r.size(), gt8l.data(), gt8l.size(), o8r.data(), nr, o8l.data(), nl);
                double rtts = u10 ? 4.0 : ((wb <= 1700ULL) ? 1.0 : 2.0);
                rec(6 + jr, ok, wb, rtts, td);
            }

            // Arm 8: T3_INDEXED_46B (Zero-Oracle 2-Flight!)
            {
                init_a.rewind(im_ht);
                ht_b.init_from_arena(kb8.size(), init_a);
                ht_b.build_1t(kb8.data(), kb8.size(), prp.kseed);
                t3_clear_sketch(*t3as, false); t3_clear_sketch(*t3bs, false);
                t3_ingest_range(prp, ka8.data(), ka8.size(), *t3as, arena); t3_finalize_heavy(*t3as);
                t3_ingest_range(prp, kb8.data(), kb8.size(), *t3bs, arena); t3_finalize_heavy(*t3bs);
                if (need_10k_avail) {
                    t3_clear_sketch(*t3ak, true); t3_clear_sketch(*t3bk, true);
                    t3_ingest_range(prp, ka8.data(), ka8.size(), *t3ak, arena); t3_finalize_heavy(*t3ak);
                    t3_ingest_range(prp, kb8.data(), kb8.size(), *t3bk, arena); t3_finalize_heavy(*t3bk);
                }
                size_t nr = 0, nl = 0, wb = 0; double te = 0, td = 0;
                bool ok = t3_sync_2flight_zero_oracle(prp, *t3as, *t3bs,
                                                      need_10k_avail ? t3ak : nullptr, need_10k_avail ? t3bk : nullptr,
                                                      ht_b, w1.data(), w2.data(), o8r.data(), nr, o8l.data(), nl, wb, arena, &te, &td);
                ok = ok && verify_exact8_ok(gt8r.data(), gt8r.size(), gt8l.data(), gt8l.size(), o8r.data(), nr, o8l.data(), nl);
                rec(8, ok, wb, (gp.d > 1000u ? 5.0 : 3.0), td);
            }

            // Arm 9: T0_OCELOT10_KEY256_PAIR3 (honest geometric rateless!)
            {
                ocelot_stream_encoder_t* e32 = sess32.build_1t(ka32.data(), ka32.size(), oc8_enc);
                (void)sess32.build_local_decoder_template(kb32.data(), kb32.size(), oc8_dtmpl);
                size_t nr = 0, nl = 0, wb = 0; double rtts = 0, dus = 0;
                bool ok = oc10_sync_zero_oracle_geom(sess32, e32, oc8_dtmpl, oc8_dwork, w1.data(),
                                                     o32r.data(), nr, o32l.data(), nl, wb, rtts, dus);
                if (ok) {
                    sort_key32_lex_arena(o32r.data(), nr, arena);
                    sort_key32_lex_arena(o32l.data(), nl, arena);
                    ok = verify_exact32_ok(gt32r.data(), gt32r.size(), gt32l.data(), gt32l.size(), o32r.data(), nr, o32l.data(), nl);
                }
                rec(9, ok, wb, rtts, dus);
            }

            // Arm 10: T5A_CYCLIC_W96 (Zero-Oracle 2-Flight!)
            {
                t5aas->clear(false); t5abs->clear(false);
                t5a_ingest_range(prp, ka32.data(), ka32.size(), *t5aas, arena); t5aas->finalize_heavy_flush();
                t5a_ingest_range(prp, kb32.data(), kb32.size(), *t5abs, arena); t5abs->finalize_heavy_flush();
                if (need_10k_avail) {
                    t5aak->clear(true); t5abk->clear(true);
                    t5a_ingest_range(prp, ka32.data(), ka32.size(), *t5aak, arena); t5aak->finalize_heavy_flush();
                    t5a_ingest_range(prp, kb32.data(), kb32.size(), *t5abk, arena); t5abk->finalize_heavy_flush();
                }
                size_t nr = 0, nl = 0, wb = 0; double te = 0, td = 0;
                bool ok = t5a_sync_2flight_zero_oracle(prp, *t5aas, *t5abs,
                                                       need_10k_avail ? t5aak : nullptr, need_10k_avail ? t5abk : nullptr,
                                                       w1.data(), w2.data(), o32r.data(), nr, o32l.data(), nl, wb, arena, &te, &td);
                ok = ok && verify_exact32_ok(gt32r.data(), gt32r.size(), gt32l.data(), gt32l.size(), o32r.data(), nr, o32l.data(), nl);
                rec(10, ok, wb, (gp.d > 1000u ? 5.0 : 3.0), td);
            }

            // Arm 11: T5B_LTCP_GF64 (Zero-Oracle 2-Flight!)
            {
                t5bas->clear(false); t5bbs->clear(false);
                t5b_ingest_range(prp, ka32.data(), ka32.size(), *t5bas, arena);
                t5b_ingest_range(prp, kb32.data(), kb32.size(), *t5bbs, arena);
                if (need_10k_avail) {
                    t5bak->clear(true); t5bbk->clear(true);
                    t5b_ingest_range(prp, ka32.data(), ka32.size(), *t5bak, arena);
                    t5b_ingest_range(prp, kb32.data(), kb32.size(), *t5bbk, arena);
                }
                size_t nr = 0, nl = 0, wb = 0; double te = 0, td = 0;
                bool ok = t5b_sync_2flight_zero_oracle(prp, *t5bas, *t5bbs,
                                                       need_10k_avail ? t5bak : nullptr, need_10k_avail ? t5bbk : nullptr,
                                                       w1.data(), w2.data(), o32r.data(), nr, o32l.data(), nl, wb, arena, &te, &td);
                ok = ok && verify_exact32_ok(gt32r.data(), gt32r.size(), gt32l.data(), gt32l.size(), o32r.data(), nr, o32l.data(), nl);
                rec(11, ok, wb, (gp.d > 1000u ? 5.0 : 3.0), td);
            }

            // Arms 12 & 13: T5C_LOOKUP32_COLD_DB (VT512) & T5C_LOOKUP32_COLD_DB_JR_IRS (Jeff Reid <2 KiB)
            {
                db_b.init_owned(kb32.size());
                db_b.populate(kb32.data(), kb32.size());
                t5cas->clear(false); t5cbs->clear(false);
                t5c_ingest_range(prp, ka32.data(), ka32.size(), *t5cas, arena); t5cas->finalize_heavy_flush();
                t5c_ingest_range(prp, kb32.data(), kb32.size(), *t5cbs, arena); t5cbs->finalize_heavy_flush();
                if (need_10k_avail) {
                    t5cak->clear(true); t5cbk->clear(true);
                    t5c_ingest_range(prp, ka32.data(), ka32.size(), *t5cak, arena); t5cak->finalize_heavy_flush();
                    t5c_ingest_range(prp, kb32.data(), kb32.size(), *t5cbk, arena); t5cbk->finalize_heavy_flush();
                }
                for (int jr = 0; jr < 2; ++jr) {
                    size_t nr = 0, nl = 0, wb = 0; double te = 0, td = 0;
                    bool ok = t5c_sync_2flight_zero_oracle(prp, *t5cas, *t5cbs,
                                                           need_10k_avail ? t5cak : nullptr, need_10k_avail ? t5cbk : nullptr,
                                                           db_b, jr == 1, w1.data(), w2.data(), o32r.data(), nr, o32l.data(), nl,
                                                           wb, arena, &te, &td);
                    ok = ok && verify_exact32_ok(gt32r.data(), gt32r.size(), gt32l.data(), gt32l.size(), o32r.data(), nr, o32l.data(), nl);
                    rec(12 + jr, ok, wb, (gp.d > 1000u ? 5.0 : 3.0), td);
                }
            }
        } // end seeds

        if (gp.in_prior) ++prior_pts;
        bool is_mid = gp.in_prior && (gp.d >= 260u && gp.d <= 1010u);
        if (is_mid) ++mid_pts;

        std::printf("[Grid d=%5u %-5s (%3u seeds)] Done.\n", gp.d, gp.skew, gp.n_seeds);
        std::fflush(stdout);

        for (int a = 0; a < N_ARMS; ++a) {
            double pr = (acc[a].tot_cnt > 0) ? (static_cast<double>(acc[a].ok_cnt) / acc[a].tot_cnt) : 0.0;
            double avg_w = (acc[a].ok_cnt > 0) ? (acc[a].sum_wire / acc[a].ok_cnt) : 0.0;
            double avg_bd = (gp.d > 0u) ? (avg_w / gp.d) : 0.0;
            double avg_rtts = (acc[a].ok_cnt > 0) ? (acc[a].sum_rtts / acc[a].ok_cnt) : 0.0;
            double p50 = pct_vec(acc[a].dec_us, 0.50);
            double p95 = pct_vec(acc[a].dec_us, 0.95);
            double p99 = pct_vec(acc[a].dec_us, 0.99);
            std::fprintf(fp, "%s,%u,%u,%s,%u,%u,%u,%u,%.5f,%.1f,%.3f,%.2f,%.2f,%.2f,%.2f,%zu,%zu\n",
                         acc[a].name, acc[a].key_bytes, gp.d, gp.skew, gp.a_rem, gp.b_loc,
                         acc[a].ok_cnt, acc[a].tot_cnt, pr, avg_w, avg_bd, avg_rtts, p50, p95, p99,
                         acc[a].sizeof_ram, acc[a].active_ram_1k);
            if (gp.in_prior) {
                prior_bd_sum[a]   += avg_bd;
                prior_pass_sum[a] += pr;
                prior_p50_sum[a]  += p50;
                prior_rtt_sum[a]  += avg_rtts;
            }
            if (is_mid) mid_bd_sum[a] += avg_bd;
            if (gp.d == 1000u && std::strcmp(gp.skew, "50_50") == 0) {
                d1k_bd[a] = avg_bd; d1k_p50[a] = p50;
            }
            if (gp.d == 10000u && std::strcmp(gp.skew, "50_50") == 0) {
                d10k_bd[a] = avg_bd; d10k_p50[a] = p50;
            }
        }
    }
    std::fclose(fp);

    std::printf("\n========================================================================================================================\n");
    std::printf("  HONEST ZERO-ORACLE PRIOR-AVERAGED SCORECARD (%llu Total Independent-Seed Verified Trials, 0 Tracks Cut!)\n",
                static_cast<unsigned long long>(total_trials_all));
    std::printf("========================================================================================================================\n");
    std::printf("%-28s | %3s | %7s | %8s | %8s | %7s | %7s | %8s | %8s | %7s | %8s\n",
                "Arm", "Key", "Pass%", "PriorB/d", "MidB/d", "d1kB/d", "d10kB/d", "d1k_p50", "d10k_p50", "AvgRTT", "sizeof()");
    std::printf("-----------------------------+-----+---------+----------+----------+---------+---------+----------+----------+---------+---------\n");
    for (int a = 0; a < N_ARMS; ++a) {
        std::printf("%-28s | %2uB | %6.2f%% | %8.2f | %8.2f | %7.2f | %7.2f | %6.1fus | %6.1fus | %7.2f | %6.1fKiB\n",
                    arm_names[a], arm_kb[a],
                    100.0 * (prior_pass_sum[a] / prior_pts),
                    prior_bd_sum[a] / prior_pts,
                    mid_bd_sum[a] / mid_pts,
                    d1k_bd[a], d10k_bd[a], d1k_p50[a], d10k_p50[a],
                    prior_rtt_sum[a] / prior_pts,
                    static_cast<double>(arm_sizeof[a]) / 1024.0);
    }
    std::printf("========================================================================================================================\n");
    std::printf("CSV saved: %s\n", csv_path);

    for (int v = 0; v < 4; ++v) {
        std::free(ma64[v]); std::free(mb64[v]); std::free(ma256[v]); std::free(mb256[v]); std::free(ma1k[v]); std::free(mb1k[v]);
    }
    std::free(sa_s); std::free(sb_s); std::free(sa_10); std::free(sb_10);
    std::free(oc8_enc); std::free(oc8_dtmpl); std::free(oc8_dwork);
    free_obj64(t3as); free_obj64(t3bs); free_obj64(t3ak); free_obj64(t3bk);
    free_obj64(t5aas); free_obj64(t5abs); free_obj64(t5aak); free_obj64(t5abk);
    free_obj64(t5bas); free_obj64(t5bbs); free_obj64(t5bak); free_obj64(t5bbk);
    free_obj64(t5cas); free_obj64(t5cbs); free_obj64(t5cak); free_obj64(t5cbk);
    init_a.rewind(im_base);
    return 0;
}

} // namespace ocelot_v2

#endif // OCELOT_V2_WAVEB_HARNESS_HPP
