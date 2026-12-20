/*
 * OCELOT_2.0 Unified Shootout — Baseline OCELOT_1.0 Runner (8B & 32B Profiles)
 * and T0 (CB-5) Zero-Wire-Change 12x Cached/Batched Turbo Decoder on Exact
 * OCELOT_1.0 Wire Frames (PAIR3_20B, PAIR3_21B, SINGLETON_13B+S3).
 *
 * Strictly zero hot-path heap allocations (-fno-exceptions -fno-rtti -fno-lto).
 */
#ifndef OCELOT_V2_T0_OCELOT10_HPP
#define OCELOT_V2_T0_OCELOT10_HPP

#include "v2_common.hpp"
#include "core/ocelot_core_internal.hpp"
#include "core/ocelot_gf64.hpp"
#include "core/ocelot_sampler.hpp"

namespace ocelot_v2 {

/* ============================================================================
 * 1. Baseline OCELOT_1.0 Harness Wrapper (8B & 32B Profiles, 1T & 8T Build)
 * ============================================================================ */
struct Ocelot10Session {
    ocelot_stream_config_t cfg{};
    size_t enc_ws_bytes = 0;
    size_t dec_ws_bytes = 0;
    size_t mt_scratch_bytes = 0;
    size_t max_frame_bytes = 0;

    void configure(ocelot_stream_profile_t prof, uint32_t key_bytes, uint32_t max_diff_cap, uint32_t extra_flags = 0) noexcept {
        ocelot_stream_config_init(&cfg, sizeof(cfg));
        cfg.profile      = static_cast<uint32_t>(prof);
        cfg.flags        = OCELOT_STREAM_FLAG_PRF_AES128_MMO | OCELOT_STREAM_SCHED_AUTO | extra_flags;
        cfg.isa_override = OCELOT_ISA_AUTO;
        cfg.key_bytes    = key_bytes;
        cfg.max_keys     = 0u; // stateless O(m) mode
        // Provision generous cell bound so d=10,000 never exhausts
        uint32_t mc = std::max<uint32_t>(512u, max_diff_cap * 3u + 256u);
        mc = (mc + 63u) & ~63u;
        cfg.max_cells    = mc;
        cfg.max_diff     = std::max<uint32_t>(64u, max_diff_cap + 64u);
        for (int i = 0; i < 16; ++i) cfg.session_id[i] = static_cast<uint8_t>(0x30 + i * 7);

        ocelot_stream_encoder_workspace_bytes(&cfg, &enc_ws_bytes);
        ocelot_stream_decoder_workspace_bytes(&cfg, &dec_ws_bytes);
        mt_scratch_bytes = enc_ws_bytes * 8ULL + 4096ULL;
        ocelot_stream_frame_bytes_bound(prof, cfg.flags, 0, cfg.max_cells, &max_frame_bytes);
    }

    inline ocelot_stream_encoder_t* build_1t(const void* keys, size_t n_keys, void* enc_arena) const noexcept {
        ocelot_stream_encoder_t* enc = nullptr;
        if (ocelot_stream_encoder_init(&cfg, enc_arena, enc_ws_bytes, &enc) != OCELOT_OK) std::abort();
        if (ocelot_stream_encoder_ingest_batch(enc, keys, n_keys) != OCELOT_OK) std::abort();
        return enc;
    }

    inline ocelot_stream_encoder_t* build_8t(
        const void* keys, size_t n_keys, void* enc_arena, SpinPool8& pool, void* mt_scratch) const noexcept
    {
        ocelot_stream_encoder_t* enc = nullptr;
        if (ocelot_stream_encoder_init(&cfg, enc_arena, enc_ws_bytes, &enc) != OCELOT_OK) std::abort();
        if (ocelot_stream_encoder_ingest_batch_mt(
                enc, keys, n_keys, 8u, &SpinPool8::ocelot_c_hook, &pool, mt_scratch, mt_scratch_bytes) != OCELOT_OK) {
            std::abort();
        }
        return enc;
    }

    inline ocelot_stream_decoder_t* build_local_decoder_template(
        const void* keys_b, size_t n_b, void* dec_arena) const noexcept
    {
        ocelot_stream_decoder_t* dec = nullptr;
        if (ocelot_stream_decoder_init(&cfg, dec_arena, dec_ws_bytes, &dec) != OCELOT_OK) std::abort();
        if (ocelot_stream_decoder_ingest_local_batch(dec, keys_b, n_b) != OCELOT_OK) std::abort();
        return dec;
    }

    static inline ocelot_stream_decoder_t* rebind_decoder_clone(
        const void* dec_tmpl_arena, void* dec_work_arena, size_t ws_bytes) noexcept
    {
        std::memcpy(dec_work_arena, dec_tmpl_arena, ws_bytes);
        auto* dec = reinterpret_cast<ocelot_stream_decoder_t*>(dec_work_arena);
        ptrdiff_t delta = static_cast<uint8_t*>(dec_work_arena) - static_cast<const uint8_t*>(dec_tmpl_arena);
        auto shift_ptr = [delta](auto*& p) {
            if (p) p = reinterpret_cast<std::remove_reference_t<decltype(p)>>(reinterpret_cast<uint8_t*>(p) + delta);
        };
        shift_ptr(dec->diff_cells);
        shift_ptr(dec->rx_bitmap);
        shift_ptr(dec->in_queue_bitmap);
        shift_ptr(dec->in_pair_bitmap);
        shift_ptr(dec->peel_queue);
        shift_ptr(dec->pair_queue);
        shift_ptr(dec->cursor_scratch);
        shift_ptr(dec->local_set.key_store);
        shift_ptr(dec->local_set.slots);
        shift_ptr(dec->peeled_set.key_store);
        shift_ptr(dec->peeled_set.slots);
        shift_ptr(dec->peeled_signs);
        shift_ptr(dec->final_only_remote);
        shift_ptr(dec->final_only_local);
        return dec;
    }

    /* Streaming OCELOT_1.0 decode from pre-built local decoder snapshot (`dec_work` copied from `dec_tmpl`)
     * Emits `step_cells`-cell frames until OCELOT_OK; returns exact total wire bytes sent! */
    inline bool decode_streaming(
        ocelot_stream_encoder_t* enc,
        const void* dec_tmpl_arena,
        void* dec_work_arena,
        uint8_t* wire_buf,
        uint32_t step_cells,
        void* out_remote,
        size_t& out_rem_cnt,
        void* out_local,
        size_t& out_loc_cnt,
        size_t& out_wire_bytes,
        uint32_t& out_cells_used) const noexcept
    {
        ocelot_stream_decoder_t* dec = rebind_decoder_clone(dec_tmpl_arena, dec_work_arena, dec_ws_bytes);

        out_wire_bytes = 0;
        size_t wr = 0;
        uint32_t c0 = std::min<uint32_t>(16u, cfg.max_cells);
        ocelot_status_t st = ocelot_stream_encoder_emit_cells(enc, 0u, c0, wire_buf, max_frame_bytes, &wr);
        if (st != OCELOT_OK) return false;
        out_wire_bytes += wr;

        st = ocelot_stream_decoder_ingest_remote_frame(dec, wire_buf, wr);
        if (st != OCELOT_OK) return false;
        st = ocelot_stream_decoder_try_packet0(dec);
        uint32_t sent = c0;
        if (st == OCELOT_NEED_MORE) {
            st = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
            if (st == OCELOT_NEED_MORE && (cfg.flags & OCELOT_STREAM_FLAG_S3_ESCAPE)) {
                st = ocelot_stream_decoder_try_s3_escape(dec);
            }
        }
        while (st == OCELOT_NEED_MORE && sent < cfg.max_cells) {
            uint32_t chunk = std::min<uint32_t>(step_cells, cfg.max_cells - sent);
            ocelot_status_t est = ocelot_stream_encoder_emit_cells(enc, sent, chunk, wire_buf, max_frame_bytes, &wr);
            if (est != OCELOT_OK) return false;
            out_wire_bytes += wr;
            est = ocelot_stream_decoder_ingest_remote_frame(dec, wire_buf, wr);
            if (est != OCELOT_OK) return false;
            sent += chunk;
            st = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
            if (st == OCELOT_NEED_MORE && (cfg.flags & OCELOT_STREAM_FLAG_S3_ESCAPE)) {
                st = ocelot_stream_decoder_try_s3_escape(dec);
            }
        }
        if (st != OCELOT_OK) return false;
        out_cells_used = sent;
        if (ocelot_stream_decoder_diff_counts(dec, &out_rem_cnt, &out_loc_cnt) != OCELOT_OK) return false;
        if (ocelot_stream_decoder_extract_diff(dec, out_remote, cfg.max_diff, out_local, cfg.max_diff) != OCELOT_OK) return false;
        return true;
    }

    /* Single-frame OCELOT_1.0 decode given `target_cells` wire frame */
    inline bool decode_oneshot(
        const void* dec_tmpl_arena,
        void* dec_work_arena,
        const uint8_t* wire_frame,
        size_t wire_frame_bytes,
        void* out_remote,
        size_t& out_rem_cnt,
        void* out_local,
        size_t& out_loc_cnt) const noexcept
    {
        ocelot_stream_decoder_t* dec = rebind_decoder_clone(dec_tmpl_arena, dec_work_arena, dec_ws_bytes);

        if (ocelot_stream_decoder_ingest_remote_frame(dec, wire_frame, wire_frame_bytes) != OCELOT_OK) return false;
        ocelot_status_t st = ocelot_stream_decoder_try_packet0(dec);
        if (st == OCELOT_NEED_MORE) {
            st = ocelot_stream_decoder_step_peel(dec, UINT32_MAX);
            if (st == OCELOT_NEED_MORE && (cfg.flags & OCELOT_STREAM_FLAG_S3_ESCAPE)) {
                st = ocelot_stream_decoder_try_s3_escape(dec);
            }
        }
        if (st != OCELOT_OK) return false;
        if (ocelot_stream_decoder_diff_counts(dec, &out_rem_cnt, &out_loc_cnt) != OCELOT_OK) return false;
        if (ocelot_stream_decoder_extract_diff(dec, out_remote, cfg.max_diff, out_local, cfg.max_diff) != OCELOT_OK) return false;
        return true;
    }
};

/* ============================================================================
 * 2. T0 (CB-5) Zero-Wire-Change Turbo Decoders (PAIR3_20B/21B & SINGLETON_13B)
 *    - 100% BumpArena-backed (scales across d = 0 .. 10,000 with 0 heap allocs!)
 *    - Exact OCELOT_1.0 wire frame unpacking + Packet-0 PinSketch fastpath
 *    - 64-wide Montgomery batched GFNI/VPCLMULQDQ h = 1 ^ (s3 * s1^{-3})
 *    - Single-walk 64-entry VisitedWalk cache with exact overflow cursor continuation
 *    - Full 128-bit VTC verification + Arena LSB radix sort in 8B lex order
 * ============================================================================ */
static inline void t0_gf64_inv_h_mont64_avx512(
    const uint64_t* s1, const uint64_t* s3, uint64_t* h_out, uint32_t m) noexcept
{
    const __m512i vlut = gf64_vlut_512();
    const __m512i ones = _mm512_set1_epi64(1LL);
    const uint32_t nb  = (m + 7u) >> 3;
    __m512i v1[8] = {}, v3[8] = {}, pref[8] = {};
    for (uint32_t b = 0; b < nb; ++b) {
        alignas(64) uint64_t l1[8] = {1,1,1,1,1,1,1,1}, l3[8] = {};
        uint32_t cnt = std::min<uint32_t>(8u, m - 8u * b);
        for (uint32_t k = 0; k < cnt; ++k) {
            l1[k] = s1[8u * b + k] ? s1[8u * b + k] : 1ULL;
            l3[k] = s3[8u * b + k];
        }
        v1[b] = _mm512_load_si512(l1);
        v3[b] = _mm512_load_si512(l3);
    }
    pref[0] = v1[0];
    for (uint32_t b = 1; b < nb; ++b) pref[b] = gf64_mul_512(pref[b - 1], v1[b], vlut);
    __m512i inv_acc = gf64_inv_gfni_8x512(pref[nb - 1]);
    for (int b = static_cast<int>(nb) - 1; b >= 1; --b) {
        __m512i inv  = gf64_mul_512(inv_acc, pref[b - 1], vlut);
        inv_acc      = gf64_mul_512(inv_acc, v1[b], vlut);
        __m512i inv2 = G64F.f1.apply_8x512(inv);
        __m512i inv3 = gf64_mul_512(inv2, inv, vlut);
        _mm512_storeu_si512(h_out + 8 * b, _mm512_xor_si512(ones, gf64_mul_512(v3[b], inv3, vlut)));
    }
    __m512i inv2 = G64F.f1.apply_8x512(inv_acc);
    __m512i inv3 = gf64_mul_512(inv2, inv_acc, vlut);
    _mm512_storeu_si512(h_out, _mm512_xor_si512(ones, gf64_mul_512(v3[0], inv3, vlut)));
}

struct alignas(32) T0RawCell32 {
    uint64_t s1;
    uint64_t s3;
    uint64_t pad;
    uint32_t tag;
    uint32_t cnt;
};
static_assert(sizeof(T0RawCell32) == 32, "T0RawCell32 == 32B");

struct alignas(16) T0RawCell16 {
    uint64_t s1;
    uint32_t tag;
    uint32_t cnt;
};
static_assert(sizeof(T0RawCell16) == 16, "T0RawCell16 == 16B");

static inline int32_t t0_eff_cnt8(uint32_t raw) noexcept {
    return static_cast<int32_t>(static_cast<int8_t>(static_cast<uint8_t>(raw & 0xFFu)));
}

static inline bool t0_cell32_nz(const T0RawCell32& cl, uint32_t tag_mask) noexcept {
    return (cl.s1 | cl.s3 | static_cast<uint64_t>(cl.tag & tag_mask) | static_cast<uint64_t>(cl.cnt & 0xFFu)) != 0ULL;
}

static inline bool t0_cell16_nz(const T0RawCell16& cl) noexcept {
    return (cl.s1 | static_cast<uint64_t>(cl.tag) | static_cast<uint64_t>(cl.cnt & 0xFFu)) != 0ULL;
}

struct T0VisitedWalk {
    uint16_t cells[64];
    uint16_t n_vis;
    uint32_t tail_idx;
    uint64_t tail_st;
};

static inline bool t0_walk_and_check_hit(
    uint64_t plo, uint64_t phi_raw, uint32_t target_c, uint32_t rx_cells, uint8_t sched_id, T0VisitedWalk& out_w) noexcept
{
    uint64_t sm_st = plo;
    const uint64_t inc = phi_raw | 1ULL;
    uint32_t idx = 0u;
    uint16_t nv = 0;
    bool hit = false;
    bool tail_saved = false;

    while (idx < rx_cells) {
        if (idx == target_c) hit = true;
        else if (!hit && idx > target_c) return false;
        if (nv < 64u) {
            out_w.cells[nv++] = static_cast<uint16_t>(idx);
        } else if (!tail_saved) {
            out_w.tail_idx = idx;
            out_w.tail_st  = sm_st;
            tail_saved = true;
            if (hit) break; // already confirmed hit and cache full; resume from tail_idx in apply!
        }
        idx = ocelot::ocelot_next_cell(idx, ocelot::splitmix64_step_one(sm_st, inc), sched_id);
    }
    out_w.n_vis = nv;
    if (!tail_saved) {
        out_w.tail_idx = idx;
        out_w.tail_st  = sm_st;
    }
    return hit;
}

/* T0 (CB-5) Single-Frame Zero-Wire-Change PAIR3_20B / PAIR3_21B Decoder */
inline bool t0_cb5_decode_pair3_oneshot(
    const ocelot_stream_decoder_t* dec_tmpl,
    size_t dec_ws_bytes,
    const uint8_t* wire_frame,
    size_t wire_bytes,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    BumpArena& arena) noexcept
{
    ocelot_stream_wire_header_t hdr{};
    size_t hdr_bytes = 0;
    if (ocelot_stream_wire_header_decode(wire_frame, wire_bytes, &hdr, &hdr_bytes) != OCELOT_OK) return false;
    if (hdr.cell_start != 0u) return false;

    uint64_t rem_vlo = ocelot::core_load_le64(hdr.vtc_sum128 + 0);
    uint64_t rem_vhi = ocelot::core_load_le64(hdr.vtc_sum128 + 8);
    // Note: dec_tmpl ingested local keys B with sign=-1, so dec_tmpl->diff_vtc holds (-VTC_B) mod 2^128!
    __uint128_t dv = ((static_cast<__uint128_t>(dec_tmpl->diff_vtc_hi) << 64) | dec_tmpl->diff_vtc_lo) +
                     ((static_cast<__uint128_t>(rem_vhi) << 64) | rem_vlo);
    uint64_t vlo = static_cast<uint64_t>(dv);
    uint64_t vhi = static_cast<uint64_t>(dv >> 64);

    if (vlo == 0ULL && vhi == 0ULL) {
        out_rem_cnt = 0;
        out_loc_cnt = 0;
        return true;
    }

    const ocelot::OcelotKernelTable* kt = dec_tmpl->kt;
    const ocelot::OcelotPrfCtx* prf_ctx = &dec_tmpl->prf_ctx;
    const ocelot::ProfileSpec& spec     = dec_tmpl->spec;
    const uint32_t tag_mask             = spec.tag_mask;
    const uint8_t  sched_id             = static_cast<uint8_t>(dec_tmpl->sched_id);
    const uint32_t cell_cnt             = hdr.cell_count;

    // Anchor Frame 0 layout in OCELOT_1.0: [Header(48B) | opt PinSketch(256B) | opt S3(8B) | CodedCells]
    size_t pos = hdr_bytes;
    if ((hdr.flags & OCELOT_STREAM_FLAG_PINSKETCH_D32) && (pos + OCELOT_STREAM_PINSKETCH_BYTES <= wire_bytes)) {
        uint64_t syn[32];
        for (uint32_t i = 0; i < 32u; ++i) {
            syn[i] = dec_tmpl->diff_pinsketch_odd[i] ^ ocelot::core_load_le64(wire_frame + pos + 8ULL * i);
        }
        pos += OCELOT_STREAM_PINSKETCH_BYTES;
        uint64_t roots[32];
        uint32_t n_roots = 0;
        if (ocelot::ocelot_pinsketch_solve_d32(kt, syn, roots, n_roots) && n_roots <= 32u) {
            size_t pmark = arena.mark();
            uint8_t* work = arena.alloc<uint8_t>(dec_ws_bytes, 64);
            ocelot_stream_decoder_t* dclone = Ocelot10Session::rebind_decoder_clone(dec_tmpl, work, dec_ws_bytes);
            if (ocelot_stream_decoder_ingest_remote_frame(dclone, wire_frame, wire_bytes) == OCELOT_OK &&
                ocelot_stream_decoder_try_packet0(dclone) == OCELOT_OK &&
                ocelot_stream_decoder_diff_counts(dclone, &out_rem_cnt, &out_loc_cnt) == OCELOT_OK &&
                ocelot_stream_decoder_extract_diff(dclone, out_remote, dclone->cfg.max_diff, out_local, dclone->cfg.max_diff) == OCELOT_OK)
            {
                arena.rewind(pmark);
                return true;
            }
            arena.rewind(pmark);
        }
    }
    pos += ocelot::get_s3_trailer_bytes(spec, hdr.flags);

    size_t mark = arena.mark();
    T0RawCell32* cells = arena.alloc<T0RawCell32>(cell_cnt, 64);
    std::memcpy(cells, dec_tmpl->diff_cells, static_cast<size_t>(cell_cnt) * sizeof(T0RawCell32));
    ocelot::ocelot_unpack_and_accum_wire_cells(
        spec, wire_frame + pos, cell_cnt, reinterpret_cast<uint8_t*>(cells));

    uint32_t max_d = dec_tmpl->cfg.max_diff;
    uint32_t ht_cap = 256u;
    while (ht_cap < max_d * 2u) ht_cap <<= 1;
    const uint32_t ht_mask = ht_cap - 1u;

    uint32_t* q1      = arena.alloc<uint32_t>(cell_cnt, 64);
    uint32_t* q2_def  = arena.alloc<uint32_t>(cell_cnt, 64);
    uint32_t* q2_zero = arena.alloc<uint32_t>(cell_cnt, 64);
    uint8_t*  in_q    = arena.alloc_zero<uint8_t>(cell_cnt, 64);

    uint64_t* seen_tbl  = arena.alloc<uint64_t>(ht_cap, 64);
    uint8_t*  seen_used = arena.alloc_zero<uint8_t>(ht_cap, 64);

    uint64_t* peeled_k = arena.alloc<uint64_t>(max_d, 64);
    int8_t*   peeled_s = arena.alloc<int8_t>(max_d, 64);
    uint32_t  n_out = 0;

    uint32_t n_q1 = 0, n_q2d = 0, n_q2z = 0, nz_cells = 0;

    auto push_cand = [&](uint32_t c) noexcept {
        if (in_q[c]) return;
        const int32_t cnt = t0_eff_cnt8(cells[c].cnt);
        if (cells[c].s1 == 0ULL) return;
        if (cnt == 1 || cnt == -1)      { in_q[c] = 1; q1[n_q1++] = c; }
        else if (cnt == 2 || cnt == -2) { in_q[c] = 2; q2_def[n_q2d++] = c; }
        else if (cnt == 0)              { in_q[c] = 3; q2_zero[n_q2z++] = c; }
    };

    for (uint32_t c = 0; c < cell_cnt; ++c) {
        if (t0_cell32_nz(cells[c], tag_mask)) {
            ++nz_cells;
            push_cand(c);
        }
    }

    auto seen_has = [&](uint64_t k) noexcept -> bool {
        uint32_t h = static_cast<uint32_t>((k * 0x9E3779B97F4A7C15ULL) >> 32) & ht_mask;
        while (seen_used[h]) {
            if (seen_tbl[h] == k) return true;
            h = (h + 1u) & ht_mask;
        }
        return false;
    };
    auto seen_add = [&](uint64_t k) noexcept -> bool {
        uint32_t h = static_cast<uint32_t>((k * 0x9E3779B97F4A7C15ULL) >> 32) & ht_mask;
        while (seen_used[h]) {
            if (seen_tbl[h] == k) return false;
            h = (h + 1u) & ht_mask;
        }
        seen_used[h] = 1u;
        seen_tbl[h]  = k;
        return true;
    };

    auto apply_cell_xor = [&](uint32_t idx, uint64_t k, uint64_t cb_i, uint32_t sub_tag, uint32_t sub_cnt) noexcept {
        T0RawCell32& cl = cells[idx];
        const bool was_nz = t0_cell32_nz(cl, tag_mask);
        cl.s1  ^= k;
        cl.s3  ^= cb_i;
        cl.tag += sub_tag;
        cl.cnt += sub_cnt;
        const bool now_nz = t0_cell32_nz(cl, tag_mask);
        if (was_nz && !now_nz) --nz_cells;
        else if (!was_nz && now_nz) ++nz_cells;
        in_q[idx] = 0;
        push_cand(idx);
    };

    auto apply_verified_batch = [&](const uint64_t* keys, const int32_t* signs,
                                    const uint64_t* phi, const uint32_t* t32,
                                    const T0VisitedWalk* walks, uint32_t count) noexcept {
        if (count == 0) return;
        uint64_t cb[128];
        for (uint32_t base = 0; base < count; base += 16u) {
            kt->gf64_cube_batch(keys + base, cb + base, nullptr, std::min<uint32_t>(16u, count - base));
        }
        for (uint32_t i = 0; i < count; ++i) {
            const uint64_t k = keys[i];
            const int32_t sgn = signs[i];
            const uint32_t sub_tag = (sgn > 0) ? (0u - t32[i]) : t32[i];
            const uint32_t sub_cnt = (sgn > 0) ? UINT32_C(0xFFFFFFFF) : 1u;
            const T0VisitedWalk& w = walks[i];
            for (uint16_t j = 0; j < w.n_vis; ++j) {
                apply_cell_xor(w.cells[j], k, cb[i], sub_tag, sub_cnt);
            }
            uint64_t sm_st = w.tail_st;
            const uint64_t sm_inc = phi[i] | 1ULL;
            uint32_t idx = w.tail_idx;
            while (idx < cell_cnt) {
                apply_cell_xor(idx, k, cb[i], sub_tag, sub_cnt);
                idx = ocelot::ocelot_next_cell(idx, ocelot::splitmix64_step_one(sm_st, sm_inc), sched_id);
            }
        }
    };

    while (n_q1 > 0 || n_q2d > 0 || n_q2z > 0) {
        while (n_q1 > 0) {
            uint64_t k_b[16]; int32_t s_b[16]; uint32_t c_b[16], t_b[16];
            uint32_t m = 0;
            while (n_q1 > 0 && m < 16u) {
                uint32_t c = q1[--n_q1];
                in_q[c] = 0;
                const T0RawCell32& cl = cells[c];
                const int32_t cnt = t0_eff_cnt8(cl.cnt);
                if ((cnt == 1 || cnt == -1) && cl.s1 != 0ULL &&
                    (cl.s3 == gf64_mul(gf64_sqr(cl.s1), cl.s1))) {
                    if (!seen_has(cl.s1)) {
                        k_b[m] = cl.s1; s_b[m] = cnt; c_b[m] = c; t_b[m] = cl.tag & tag_mask;
                        ++m;
                    }
                }
            }
            if (m == 0) continue;
            uint64_t plo[16], phi[16], wx[16]; uint32_t t32[16];
            kt->prf_eval_batch(prf_ctx, reinterpret_cast<const uint8_t*>(k_b), m,
                               plo, phi, t32, wx, nullptr, nullptr, 0);
            uint64_t vk[16], vphi[16]; int32_t vs[16]; uint32_t vt32[16]; T0VisitedWalk vwalks[16];
            uint32_t nv = 0;
            for (uint32_t i = 0; i < m; ++i) {
                const int32_t sgn = s_b[i];
                const uint32_t exp_t = ((sgn > 0) ? t32[i] : (0u - t32[i])) & tag_mask;
                if (exp_t != t_b[i]) continue;
                if (!t0_walk_and_check_hit(plo[i], phi[i], c_b[i], cell_cnt, sched_id, vwalks[nv])) continue;
                if (n_out >= max_d || !seen_add(k_b[i])) continue;
                peeled_k[n_out] = k_b[i];
                peeled_s[n_out] = static_cast<int8_t>(sgn);
                ++n_out;
                vk[nv] = k_b[i]; vs[nv] = sgn; vphi[nv] = phi[i]; vt32[nv] = t32[i];
                ++nv;
            }
            apply_verified_batch(vk, vs, vphi, vt32, vwalks, nv);
        }
        if (nz_cells == 0) break;

        uint32_t valid_c[64]; int32_t valid_cnt[64]; uint32_t valid_tag[64];
        alignas(64) uint64_t s1_arr[64] = {}, s3_arr[64] = {};
        uint32_t m = 0;
        while (n_q2d > 0 && m < 64u) {
            uint32_t c = q2_def[--n_q2d];
            in_q[c] = 0;
            const T0RawCell32& cl = cells[c];
            const int32_t cnt = t0_eff_cnt8(cl.cnt);
            if (cl.s1 != 0ULL && (cnt == 2 || cnt == -2)) {
                valid_c[m] = c; valid_cnt[m] = cnt; valid_tag[m] = cl.tag & tag_mask;
                s1_arr[m] = cl.s1; s3_arr[m] = cl.s3; ++m;
            }
        }
        while (n_q2z > 0 && m < 64u) {
            uint32_t c = q2_zero[--n_q2z];
            in_q[c] = 0;
            const T0RawCell32& cl = cells[c];
            const int32_t cnt = t0_eff_cnt8(cl.cnt);
            if (cl.s1 != 0ULL && cnt == 0) {
                valid_c[m] = c; valid_cnt[m] = 0; valid_tag[m] = cl.tag & tag_mask;
                s1_arr[m] = cl.s1; s3_arr[m] = cl.s3; ++m;
            }
        }
        if (m == 0) break;

        alignas(64) uint64_t h_arr[64], u_arr[64];
        uint8_t as_ok[64];
        t0_gf64_inv_h_mont64_avx512(s1_arr, s3_arr, h_arr, m);
        for (uint32_t b = 0; b < m; b += 16u) {
            kt->gf64_artin_schreier_batch(h_arr + b, u_arr + b, as_ok + b, std::min<uint32_t>(16u, m - b));
        }

        uint64_t cand_keys[128]; uint32_t cand_slot[64];
        uint32_t nk = 0;
        for (uint32_t j = 0; j < m; ++j) {
            if (!as_ok[j]) continue;
            const uint64_t a0 = gf64_mul(s1_arr[j], u_arr[j]);
            const uint64_t b0 = a0 ^ s1_arr[j];
            if (a0 == b0) continue;
            const uint64_t ka = (a0 < b0) ? a0 : b0;
            const uint64_t kb = (a0 < b0) ? b0 : a0;
            if (seen_has(ka) || seen_has(kb)) continue;
            cand_slot[nk >> 1] = j;
            cand_keys[nk++] = ka;
            cand_keys[nk++] = kb;
        }
        if (nk == 0) continue;

        uint64_t plo[128], phi[128], wx[128]; uint32_t t32[128];
        for (uint32_t base = 0; base < nk; base += 16u) {
            kt->prf_eval_batch(prf_ctx, reinterpret_cast<const uint8_t*>(cand_keys + base),
                               std::min<uint32_t>(16u, nk - base),
                               plo + base, phi + base, t32 + base, wx + base, nullptr, nullptr, 0);
        }

        uint64_t vk[128], vphi[128]; int32_t vs[128]; uint32_t vt32[128]; T0VisitedWalk vwalks[128];
        uint32_t nv = 0;
        const uint32_t npairs = nk >> 1;
        for (uint32_t p = 0; p < npairs; ++p) {
            const uint32_t j = cand_slot[p], c = valid_c[j], ctag = valid_tag[j];
            const int32_t cnt = valid_cnt[j];
            const uint32_t ta = t32[2*p], tb = t32[2*p + 1];
            int32_t sa = 0, sb = 0;
            if (cnt == 2) {
                if (((ta + tb) & tag_mask) != ctag) continue;
                sa = 1; sb = 1;
            } else if (cnt == -2) {
                if ((((0u - ta) + (0u - tb)) & tag_mask) != ctag) continue;
                sa = -1; sb = -1;
            } else {
                const uint32_t dab = (ta - tb) & tag_mask, dba = (tb - ta) & tag_mask;
                if (dab == ctag && dba != ctag)      { sa = 1;  sb = -1; }
                else if (dba == ctag && dab != ctag) { sa = -1; sb = 1;  }
                else continue;
            }
            const uint64_t ka = cand_keys[2*p], kb = cand_keys[2*p + 1];
            if (seen_has(ka) || seen_has(kb)) continue;
            if (!t0_walk_and_check_hit(plo[2*p],     phi[2*p],     c, cell_cnt, sched_id, vwalks[nv])) continue;
            if (!t0_walk_and_check_hit(plo[2*p + 1], phi[2*p + 1], c, cell_cnt, sched_id, vwalks[nv + 1])) continue;
            if (n_out + 2u > max_d) continue;
            seen_add(ka); seen_add(kb);
            peeled_k[n_out] = ka; peeled_s[n_out] = static_cast<int8_t>(sa); ++n_out;
            peeled_k[n_out] = kb; peeled_s[n_out] = static_cast<int8_t>(sb); ++n_out;
            vk[nv] = ka; vs[nv] = sa; vphi[nv] = phi[2*p];     vt32[nv] = ta; ++nv;
            vk[nv] = kb; vs[nv] = sb; vphi[nv] = phi[2*p + 1]; vt32[nv] = tb; ++nv;
        }
        apply_verified_batch(vk, vs, vphi, vt32, vwalks, nv);
    }

    if (nz_cells != 0u) {
        arena.rewind(mark);
        return false;
    }

    // Verify 128-bit VTC == 0 and partition + lex-8B sort!
    size_t nr = 0, nl = 0;
    uint64_t plus_k[16], minus_k[16];
    uint32_t np = 0, nm = 0;
    for (uint32_t i = 0; i < n_out; ++i) {
        if (peeled_s[i] > 0) {
            out_remote[nr++] = peeled_k[i];
            plus_k[np++] = peeled_k[i];
            if (np == 16u) {
                kt->prf_eval_batch(prf_ctx, reinterpret_cast<const uint8_t*>(plus_k), 16u,
                                   nullptr, nullptr, nullptr, nullptr, &vlo, &vhi, -1);
                np = 0;
            }
        } else {
            out_local[nl++] = peeled_k[i];
            minus_k[nm++] = peeled_k[i];
            if (nm == 16u) {
                kt->prf_eval_batch(prf_ctx, reinterpret_cast<const uint8_t*>(minus_k), 16u,
                                   nullptr, nullptr, nullptr, nullptr, &vlo, &vhi, +1);
                nm = 0;
            }
        }
    }
    if (np > 0) kt->prf_eval_batch(prf_ctx, reinterpret_cast<const uint8_t*>(plus_k), np,
                                   nullptr, nullptr, nullptr, nullptr, &vlo, &vhi, -1);
    if (nm > 0) kt->prf_eval_batch(prf_ctx, reinterpret_cast<const uint8_t*>(minus_k), nm,
                                   nullptr, nullptr, nullptr, nullptr, &vlo, &vhi, +1);
    if (vlo != 0ULL || vhi != 0ULL) {
        arena.rewind(mark);
        return false;
    }

    sort_u64_arena(out_remote, nr, arena, /*lex8=*/true);
    sort_u64_arena(out_local,  nl, arena, /*lex8=*/true);
    out_rem_cnt = nr;
    out_loc_cnt = nl;
    arena.rewind(mark);
    return true;
}

/* T0 (CB-5) Zero-Wire-Change SINGLETON_13B (+ S3 Escape) Decoder */
inline bool t0_cb5_decode_singleton_oneshot(
    const ocelot_stream_decoder_t* dec_tmpl,
    size_t dec_ws_bytes,
    const uint8_t* wire_frame,
    size_t wire_bytes,
    uint64_t* out_remote,
    size_t& out_rem_cnt,
    uint64_t* out_local,
    size_t& out_loc_cnt,
    BumpArena& arena) noexcept
{
    ocelot_stream_wire_header_t hdr{};
    size_t hdr_bytes = 0;
    if (ocelot_stream_wire_header_decode(wire_frame, wire_bytes, &hdr, &hdr_bytes) != OCELOT_OK) return false;
    if (hdr.cell_start != 0u) return false;

    uint64_t rem_vlo = ocelot::core_load_le64(hdr.vtc_sum128 + 0);
    uint64_t rem_vhi = ocelot::core_load_le64(hdr.vtc_sum128 + 8);
    __uint128_t dv = ((static_cast<__uint128_t>(dec_tmpl->diff_vtc_hi) << 64) | dec_tmpl->diff_vtc_lo) +
                     ((static_cast<__uint128_t>(rem_vhi) << 64) | rem_vlo);
    uint64_t vlo = static_cast<uint64_t>(dv);
    uint64_t vhi = static_cast<uint64_t>(dv >> 64);

    if (vlo == 0ULL && vhi == 0ULL) {
        out_rem_cnt = 0;
        out_loc_cnt = 0;
        return true;
    }

    const ocelot::OcelotKernelTable* kt = dec_tmpl->kt;
    const ocelot::OcelotPrfCtx* prf_ctx = &dec_tmpl->prf_ctx;
    const ocelot::ProfileSpec& spec     = dec_tmpl->spec;
    const uint8_t  sched_id             = static_cast<uint8_t>(dec_tmpl->sched_id);
    const uint32_t cell_cnt             = hdr.cell_count;

    uint64_t diff_s3 = dec_tmpl->diff_s3[0];
    size_t pos = hdr_bytes;
    if ((hdr.flags & OCELOT_STREAM_FLAG_PINSKETCH_D32) && (pos + OCELOT_STREAM_PINSKETCH_BYTES <= wire_bytes)) {
        uint64_t syn[32];
        for (uint32_t i = 0; i < 32u; ++i) {
            syn[i] = dec_tmpl->diff_pinsketch_odd[i] ^ ocelot::core_load_le64(wire_frame + pos + 8ULL * i);
        }
        pos += OCELOT_STREAM_PINSKETCH_BYTES;
        uint64_t roots[32];
        uint32_t n_roots = 0;
        if (ocelot::ocelot_pinsketch_solve_d32(kt, syn, roots, n_roots) && n_roots <= 32u) {
            size_t pmark = arena.mark();
            uint8_t* work = arena.alloc<uint8_t>(dec_ws_bytes, 64);
            ocelot_stream_decoder_t* dclone = Ocelot10Session::rebind_decoder_clone(dec_tmpl, work, dec_ws_bytes);
            if (ocelot_stream_decoder_ingest_remote_frame(dclone, wire_frame, wire_bytes) == OCELOT_OK &&
                ocelot_stream_decoder_try_packet0(dclone) == OCELOT_OK &&
                ocelot_stream_decoder_diff_counts(dclone, &out_rem_cnt, &out_loc_cnt) == OCELOT_OK &&
                ocelot_stream_decoder_extract_diff(dclone, out_remote, dclone->cfg.max_diff, out_local, dclone->cfg.max_diff) == OCELOT_OK)
            {
                arena.rewind(pmark);
                return true;
            }
            arena.rewind(pmark);
        }
    }
    const uint32_t s3_bytes = ocelot::get_s3_trailer_bytes(spec, hdr.flags);
    if (s3_bytes >= 8u && (pos + s3_bytes <= wire_bytes)) {
        diff_s3 ^= ocelot::core_load_le64(wire_frame + pos);
        pos += s3_bytes;
    }

    size_t mark = arena.mark();
    T0RawCell16* cells = arena.alloc<T0RawCell16>(cell_cnt, 64);
    std::memcpy(cells, dec_tmpl->diff_cells, static_cast<size_t>(cell_cnt) * sizeof(T0RawCell16));
    ocelot::ocelot_unpack_and_accum_wire_cells(
        spec, wire_frame + pos, cell_cnt, reinterpret_cast<uint8_t*>(cells));

    uint32_t max_d = dec_tmpl->cfg.max_diff;
    uint32_t ht_cap = 256u;
    while (ht_cap < max_d * 2u) ht_cap <<= 1;
    const uint32_t ht_mask = ht_cap - 1u;

    uint32_t* q1        = arena.alloc<uint32_t>(cell_cnt, 64);
    uint8_t*  in_q      = arena.alloc_zero<uint8_t>(cell_cnt, 64);
    uint64_t* seen_tbl  = arena.alloc<uint64_t>(ht_cap, 64);
    uint8_t*  seen_used = arena.alloc_zero<uint8_t>(ht_cap, 64);
    uint64_t* peeled_k  = arena.alloc<uint64_t>(max_d, 64);
    int8_t*   peeled_s  = arena.alloc<int8_t>(max_d, 64);

    uint32_t n_q1 = 0, nz_cells = 0, n_out = 0;
    for (uint32_t c = 0; c < cell_cnt; ++c) {
        if (t0_cell16_nz(cells[c])) {
            ++nz_cells;
            int32_t cnt = t0_eff_cnt8(cells[c].cnt);
            if ((cnt == 1 || cnt == -1) && cells[c].s1 != 0ULL) {
                in_q[c] = 1u;
                q1[n_q1++] = c;
            }
        }
    }

    auto seen_has = [&](uint64_t k) noexcept -> bool {
        uint32_t h = static_cast<uint32_t>((k * 0x9E3779B97F4A7C15ULL) >> 32) & ht_mask;
        while (seen_used[h]) { if (seen_tbl[h] == k) return true; h = (h + 1u) & ht_mask; }
        return false;
    };
    auto seen_add = [&](uint64_t k) noexcept -> bool {
        uint32_t h = static_cast<uint32_t>((k * 0x9E3779B97F4A7C15ULL) >> 32) & ht_mask;
        while (seen_used[h]) { if (seen_tbl[h] == k) return false; h = (h + 1u) & ht_mask; }
        seen_used[h] = 1u; seen_tbl[h] = k; return true;
    };

    auto apply_one = [&](uint64_t k, int32_t sgn, uint32_t t32_val, uint64_t phi_val, const T0VisitedWalk& w) noexcept {
        diff_s3 ^= gf64_mul(gf64_sqr(k), k);
        const uint32_t sub_tag = (sgn > 0) ? (0u - t32_val) : t32_val;
        const uint32_t sub_cnt = (sgn > 0) ? UINT32_C(0xFFFFFFFF) : 1u;
        auto touch = [&](uint32_t idx) {
            T0RawCell16& cl = cells[idx];
            const bool was_nz = t0_cell16_nz(cl);
            cl.s1 ^= k; cl.tag += sub_tag; cl.cnt += sub_cnt;
            const bool now_nz = t0_cell16_nz(cl);
            if (was_nz && !now_nz) --nz_cells;
            else if (!was_nz && now_nz) ++nz_cells;
            int32_t ncnt = t0_eff_cnt8(cl.cnt);
            if (!in_q[idx] && (ncnt == 1 || ncnt == -1) && cl.s1 != 0ULL) {
                in_q[idx] = 1u; q1[n_q1++] = idx;
            }
        };
        for (uint16_t s = 0; s < w.n_vis; ++s) touch(w.cells[s]);
        uint64_t sm_st = w.tail_st;
        const uint64_t sm_inc = phi_val | 1ULL;
        uint32_t idx = w.tail_idx;
        while (idx < cell_cnt) {
            touch(idx);
            idx = ocelot::ocelot_next_cell(idx, ocelot::splitmix64_step_one(sm_st, sm_inc), sched_id);
        }
    };

    while (true) {
        while (n_q1 > 0) {
            uint64_t k_b[16]; int32_t s_b[16]; uint32_t c_b[16], t_b[16];
            uint32_t m = 0;
            while (n_q1 > 0 && m < 16u) {
                uint32_t c = q1[--n_q1];
                in_q[c] = 0;
                const T0RawCell16& cl = cells[c];
                const int32_t cnt = t0_eff_cnt8(cl.cnt);
                if ((cnt == 1 || cnt == -1) && cl.s1 != 0ULL && !seen_has(cl.s1)) {
                    k_b[m] = cl.s1; s_b[m] = cnt; c_b[m] = c; t_b[m] = cl.tag; ++m;
                }
            }
            if (m == 0) continue;
            uint64_t plo[16], phi[16], wx[16]; uint32_t t32[16];
            kt->prf_eval_batch(prf_ctx, reinterpret_cast<const uint8_t*>(k_b), m,
                               plo, phi, t32, wx, nullptr, nullptr, 0);
            for (uint32_t i = 0; i < m; ++i) {
                const int32_t sgn = s_b[i];
                const uint32_t exp_t = (sgn > 0) ? t32[i] : (0u - t32[i]);
                if (exp_t != t_b[i]) continue;
                T0VisitedWalk w;
                if (!t0_walk_and_check_hit(plo[i], phi[i], c_b[i], cell_cnt, sched_id, w)) continue;
                if (n_out >= max_d || !seen_add(k_b[i])) continue;
                peeled_k[n_out] = k_b[i]; peeled_s[n_out] = static_cast<int8_t>(sgn); ++n_out;
                apply_one(k_b[i], sgn, t32[i], phi[i], w);
            }
        }
        if (nz_cells == 0u) break;

        // S_3 degree-2 stopping-set escape! Find a nonzero cell with s1 != 0 and try quadratic split with diff_s3!
        bool escaped = false;
        if ((hdr.flags & OCELOT_STREAM_FLAG_S3_ESCAPE) && diff_s3 != 0ULL) {
            for (uint32_t c = 0; c < cell_cnt; ++c) {
                if (!t0_cell16_nz(cells[c]) || cells[c].s1 == 0ULL) continue;
                int32_t cnt = t0_eff_cnt8(cells[c].cnt);
                if (cnt != 2 && cnt != -2 && cnt != 0) continue;
                uint64_t s1 = cells[c].s1;
                uint64_t s1_inv = gf64_inv(s1);
                uint64_t h = 1ULL ^ gf64_mul(diff_s3, gf64_mul(gf64_sqr(s1_inv), s1_inv));
                uint64_t u = 0; uint8_t ok = 0;
                kt->gf64_artin_schreier_batch(&h, &u, &ok, 1u);
                if (!ok) continue;
                uint64_t ka = gf64_mul(s1, u), kb = ka ^ s1;
                if (ka == kb || seen_has(ka) || seen_has(kb)) continue;
                uint64_t ck[2] = {ka, kb}, plo[2], phi[2], wx[2]; uint32_t t32[2];
                kt->prf_eval_batch(prf_ctx, reinterpret_cast<const uint8_t*>(ck), 2u,
                                   plo, phi, t32, wx, nullptr, nullptr, 0);
                int32_t sa = 0, sb = 0;
                uint32_t ctag = cells[c].tag;
                if (cnt == 2 && (t32[0] + t32[1]) == ctag) { sa = 1; sb = 1; }
                else if (cnt == -2 && ((0u - t32[0]) + (0u - t32[1])) == ctag) { sa = -1; sb = -1; }
                else if (cnt == 0) {
                    if ((t32[0] - t32[1]) == ctag) { sa = 1; sb = -1; }
                    else if ((t32[1] - t32[0]) == ctag) { sa = -1; sb = 1; }
                }
                if (sa == 0) continue;
                T0VisitedWalk wa, wb;
                if (!t0_walk_and_check_hit(plo[0], phi[0], c, cell_cnt, sched_id, wa)) continue;
                if (!t0_walk_and_check_hit(plo[1], phi[1], c, cell_cnt, sched_id, wb)) continue;
                if (n_out + 2u > max_d) break;
                seen_add(ka); seen_add(kb);
                peeled_k[n_out] = ka; peeled_s[n_out] = static_cast<int8_t>(sa); ++n_out;
                peeled_k[n_out] = kb; peeled_s[n_out] = static_cast<int8_t>(sb); ++n_out;
                apply_one(ka, sa, t32[0], phi[0], wa);
                apply_one(kb, sb, t32[1], phi[1], wb);
                escaped = true;
                break;
            }
        }
        if (!escaped) break;
    }

    if (nz_cells != 0u) {
        arena.rewind(mark);
        return false;
    }

    size_t nr = 0, nl = 0;
    uint64_t plus_k[16], minus_k[16];
    uint32_t np = 0, nm = 0;
    for (uint32_t i = 0; i < n_out; ++i) {
        if (peeled_s[i] > 0) {
            out_remote[nr++] = peeled_k[i];
            plus_k[np++] = peeled_k[i];
            if (np == 16u) {
                kt->prf_eval_batch(prf_ctx, reinterpret_cast<const uint8_t*>(plus_k), 16u,
                                   nullptr, nullptr, nullptr, nullptr, &vlo, &vhi, -1);
                np = 0;
            }
        } else {
            out_local[nl++] = peeled_k[i];
            minus_k[nm++] = peeled_k[i];
            if (nm == 16u) {
                kt->prf_eval_batch(prf_ctx, reinterpret_cast<const uint8_t*>(minus_k), 16u,
                                   nullptr, nullptr, nullptr, nullptr, &vlo, &vhi, +1);
                nm = 0;
            }
        }
    }
    if (np > 0) kt->prf_eval_batch(prf_ctx, reinterpret_cast<const uint8_t*>(plus_k), np,
                                   nullptr, nullptr, nullptr, nullptr, &vlo, &vhi, -1);
    if (nm > 0) kt->prf_eval_batch(prf_ctx, reinterpret_cast<const uint8_t*>(minus_k), nm,
                                   nullptr, nullptr, nullptr, nullptr, &vlo, &vhi, +1);
    if (vlo != 0ULL || vhi != 0ULL) {
        arena.rewind(mark);
        return false;
    }

    sort_u64_arena(out_remote, nr, arena, /*lex8=*/true);
    sort_u64_arena(out_local,  nl, arena, /*lex8=*/true);
    out_rem_cnt = nr;
    out_loc_cnt = nl;
    arena.rewind(mark);
    return true;
}

} // namespace ocelot_v2

#endif // OCELOT_V2_T0_OCELOT10_HPP
