/*
 * Ocelot Wave 2 (`OCSY` 1.0) Checked Arena Sizing, Phase Overlays, Key Index & Parallel Runner
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot_core_internal.hpp"
#include "../internal/ocelot_sync_internal.hpp"

#include "../internal/ocelot_swiftpm_baseline.hpp"
OCELOT_SWIFTPM_BASELINE_BEGIN


namespace ocelot {

ocelot_status_t sync_validate_config(
    const ::ocelot_sync_config_t* cfg,
    const OcelotKernelTable** kt_out) noexcept
{
    if (!cfg) return OCELOT_INVALID_INPUT;

    const uint32_t kb = (cfg->key_bytes == 0u) ? 8u : static_cast<uint32_t>(cfg->key_bytes);
    if (kb != 8u && kb != 16u && kb != 32u) return OCELOT_INVALID_SIZE;

    if (cfg->orientation > static_cast<uint8_t>(OCELOT_ORIENT_MOD4)) return OCELOT_INVALID_INPUT;
    if (cfg->storage > static_cast<uint8_t>(OCELOT_STORAGE_SORTED_VIEW)) return OCELOT_INVALID_INPUT;

    const uint32_t hm = (cfg->head_moments == 0u) ? 12u : static_cast<uint32_t>(cfg->head_moments);
    if (hm != 12u && hm != 24u) return OCELOT_INVALID_INPUT;

    if ((cfg->flags & ~OCELOT_SYNC_FLAG_PUBLIC_SESSION) != 0u) return OCELOT_UNSUPPORTED_FLAGS;
    if (cfg->exporter_32 == nullptr && (cfg->flags & OCELOT_SYNC_FLAG_PUBLIC_SESSION) == 0u) {
        return OCELOT_INVALID_INPUT;
    }

    uint8_t sid_or = 0u;
    for (size_t i = 0u; i < 16u; ++i) sid_or |= cfg->session_id[i];
    if (sid_or == 0u) return OCELOT_INVALID_INPUT;

    if (cfg->storage == static_cast<uint8_t>(OCELOT_STORAGE_OWNED_INDEX) && cfg->max_keys == 0u) {
        return OCELOT_INVALID_SIZE;
    }
    if (cfg->max_diff == 0u || cfg->max_diff > OCELOT_SYNC_MAX_DIFF) {
        return OCELOT_INVALID_SIZE;
    }

    const uint32_t mtu = (cfg->mtu_bytes == 0u) ? OCELOT_SYNC_DEFAULT_MTU : static_cast<uint32_t>(cfg->mtu_bytes);
    if (mtu < OCELOT_SYNC_MIN_MTU || mtu > OCELOT_SYNC_MAX_MTU) {
        return OCELOT_INVALID_SIZE;
    }

    if (!is_valid_isa_raw(cfg->isa)) return OCELOT_UNSUPPORTED_ISA;
    ocelot_status_t isa_st = OCELOT_OK;
    const OcelotKernelTable* kt = ocelot_resolve_sync_kernels(
        static_cast<ocelot_isa_t>(cfg->isa), &isa_st);
    if (!kt) return isa_st;

    if (kt_out) *kt_out = kt;
    return OCELOT_OK;
}

bool sync_compute_arena_plan(
    const ::ocelot_sync_config_t& cfg,
    SyncArenaPlan& p) noexcept
{
    memset(&p, 0, sizeof(p));
    const uint32_t kb = (cfg.key_bytes == 0u) ? 8u : static_cast<uint32_t>(cfg.key_bytes);
    p.D  = sync_quantize_diff_tier(cfg.max_diff, p.d_tier);
    p.P  = kb - 6u;
    p.s  = (cfg.orientation == static_cast<uint8_t>(OCELOT_ORIENT_MOD4)) ? 1u : 0u;
    p.ps = p.P + p.s;
    p.B  = p.D + 640u;
    p.R  = p.B + kSyncP2DenseRows;

    const uint32_t half_s = (p.D / 4u) + 512u;
    const uint32_t s_per_tree = (half_s < 32767u) ? half_s : 32767u;
    p.S = 2u * s_per_tree;
    uint32_t p1_d = 1u;
    while (p1_d < kSyncP1Depth && (1u << p1_d) <= s_per_tree) {
        ++p1_d;
    }
    p.p1_depth = p1_d;
    p.M = sync_p2_global_budget(p.B);
    p.C = 512u * ((p.M + 11u + 511u) / 512u);

    size_t tmp = 0u, tmp2 = 0u;
    if (!sync_mul_checked(19u, p.S, tmp) || !sync_align64_checked(tmp, p.L_bytes)) return false;
    if (!sync_mul_checked(p.ps, p.R, tmp) || !sync_align64_checked(tmp, p.X_bytes)) return false;

    p.F_head = (p.X_bytes > kSyncP1LeafOverlayMin) ? p.X_bytes : kSyncP1LeafOverlayMin;
    if (!sync_mul_checked(kSyncP2TotalSlots, p.ps, tmp)) return false;
    if (!sync_add_checked(tmp, 49152u, p.F_slots)) return false;
    if (!sync_add_checked(p.F_head, p.F_slots, p.F_bytes)) return false;

    if (!sync_mul_checked(8u, static_cast<size_t>(p.D) + 64u, tmp) ||
        !sync_align64_checked(tmp, p.Loc_bytes)) return false;

    /* J = A(80 * (S + 2) + 48 * (D + 64)) */
    if (!sync_mul_checked(80u, static_cast<size_t>(p.S) + 2u, tmp)) return false;
    if (!sync_mul_checked(48u, static_cast<size_t>(p.D) + 64u, tmp2)) return false;
    if (!sync_add_checked(tmp, tmp2, tmp) || !sync_align64_checked(tmp, p.J_bytes)) return false;

    /* Q2 = A((P + s) * D) + 16 * A(D) + 262144 + A(M * (C / 8)) + 96 * C */
    if (!sync_mul_checked(p.ps, p.D, tmp) || !sync_align64_checked(tmp, p.Q2_v0)) return false;
    size_t ad = 0u;
    if (!sync_align64_checked(p.D, ad) || !sync_mul_checked(16u, ad, p.Q2_ng2)) return false;
    if (!sync_mul_checked(p.M, p.C / 8u, tmp) || !sync_align64_checked(tmp, p.Q2_core_mat)) return false;
    if (!sync_mul_checked(96u, p.C, p.Q2_core_aux)) return false;
    /* OCE-08: Verify transient `slots_lo16[D + 64]` overlay inside `[core_z0 + 36864 .. core_z0 + 40*C)`
     * (`core_z0` 32*C + `core_orig_w0` 8*C = 40*C bytes; phase-disjoint before `core_orig_w0` factor). */
    if (36864u + 2u * (static_cast<size_t>(p.D) + 64u) > 40u * static_cast<size_t>(p.C)) return false;

    p.Q2_bytes = 0u;
    if (!sync_add_checked(p.Q2_v0, p.Q2_ng2, p.Q2_bytes)) return false;
    if (!sync_add_checked(p.Q2_bytes, kSyncNgHiPoolBytes, p.Q2_bytes)) return false;
    if (!sync_add_checked(p.Q2_bytes, p.Q2_core_mat, p.Q2_bytes)) return false;
    if (!sync_add_checked(p.Q2_bytes, p.Q2_core_aux, p.Q2_bytes)) return false;

    /* Owned stateful membership index (allocated on decoder when storage == OCELOT_STORAGE_OWNED_INDEX) */
    if (cfg.storage == static_cast<uint8_t>(OCELOT_STORAGE_OWNED_INDEX)) {
        size_t need = 0u;
        if (!sync_mul_checked(2u, cfg.max_keys, need) || !sync_add_checked(need, 16u, need)) return false;
        if (need < 64u) need = 64u;
        size_t cap = 64u;
        while (cap < need) {
            if (cap > (SIZE_MAX >> 1u)) return false;
            cap <<= 1u;
        }
        p.idx_cap = cap;
        if (!sync_align64_checked(cap, p.idx_occ)) return false;
        if (!sync_mul_checked(cap, kb, tmp) || !sync_align64_checked(tmp, p.idx_keys)) return false;
        if (!sync_add_checked(p.idx_occ, p.idx_keys, p.idx_bytes)) return false;
    }

    /* EncoderArena = H + L + F + 131072 */
    p.enc_ws = 0u;
    if (!sync_add_checked(kSyncHeaderArenaBytes, p.L_bytes, p.enc_ws)) return false;
    if (!sync_add_checked(p.enc_ws, p.F_bytes, p.enc_ws)) return false;
    if (!sync_add_checked(p.enc_ws, kSyncEncWorkerBytes, p.enc_ws)) return false;

    /* DecoderArena = H + L + max(F, X + Loc + max(J, Q2)) + 262144 + idx_bytes */
    const size_t max_jq2 = (p.J_bytes > p.Q2_bytes) ? p.J_bytes : p.Q2_bytes;
    size_t solve_ov = 0u;
    if (!sync_add_checked(p.X_bytes, p.Loc_bytes, solve_ov)) return false;
    if (!sync_add_checked(solve_ov, max_jq2, solve_ov)) return false;
    p.dec_overlay = (p.F_bytes > solve_ov) ? p.F_bytes : solve_ov;

    p.dec_ws = 0u;
    if (!sync_add_checked(kSyncHeaderArenaBytes, p.L_bytes, p.dec_ws)) return false;
    if (!sync_add_checked(p.dec_ws, p.dec_overlay, p.dec_ws)) return false;
    if (!sync_add_checked(p.dec_ws, kSyncDecWorkerBytes, p.dec_ws)) return false;
    if (!sync_add_checked(p.dec_ws, p.idx_bytes, p.dec_ws)) return false;
    return true;
}

static void bind_sketch_f_overlay(SyncSketch& sk, uint8_t* split_base, uint8_t* overlay_base, void* w0) noexcept {
    const SyncArenaPlan& p = sk.plan;
    sk.split_log        = split_base;
    sk.row_table        = overlay_base;
    const size_t n_p1_lf = static_cast<size_t>(1u) << p.p1_depth;
    sk.p1_leaves[0]     = reinterpret_cast<SyncP1LeafNode*>(overlay_base);
    sk.p1_leaves[1]     = sk.p1_leaves[0] + n_p1_lf;
    uint8_t* const f_sl = overlay_base + p.F_head;
    sk.p2_slots         = f_sl;
    sk.p2_cnt4          = (p.s != 0u) ? (f_sl + static_cast<size_t>(kSyncP2TotalSlots) * p.P) : nullptr;
    sk.p2_dirty         = reinterpret_cast<uint64_t*>(f_sl + static_cast<size_t>(kSyncP2TotalSlots) * p.ps);
    sk.worker0_scratch  = w0;

    /* Zero accumulators, active Plane-1 leaves, and the lazy Plane-2 dirty bitmap (`p2_slots`/`p2_cnt4` initialize on first touch) */
    memset(&sk.accum, 0, sizeof(sk.accum));
    sk.accum.subtract_vtc = sk.is_decoder ? 1u : 0u;
    sk.accum.stateless    = p.s;
    memset(sk.p1_leaves[0], 0, 2u * n_p1_lf * sizeof(SyncP1LeafNode));
    memset(sk.p2_dirty, 0, static_cast<size_t>(kSyncP2DirtyWords) * sizeof(uint64_t));
    sk.ingested_keys     = 0u;
    sk.finalized         = 0u;
    sk.finalize_bad_pool = 0u;
}

void sync_bind_encoder_arena(SyncEncoder& enc) noexcept {
    const SyncArenaPlan& p = enc.sketch.plan;
    uint8_t* const base    = enc.workspace_base;
    uint8_t* const l_base  = base + kSyncHeaderArenaBytes;
    uint8_t* const ov_base = l_base + p.L_bytes;
    uint8_t* const w0_base = ov_base + p.F_bytes;

    enc.sketch.is_decoder     = 0u;
    enc.sketch.wire_flags     = static_cast<uint8_t>(sync_wire_mode_flags(enc.cfg) | (p.d_tier << OCELOT_SYNC_WIRE_TIER_SHIFT));
    enc.sketch.exec_threads   = (enc.bound_exec.num_threads > 1u) ? enc.bound_exec.num_threads : 1u;
    enc.sketch.exec_thread_fn = (enc.bound_exec.num_threads > 1u) ? enc.bound_exec.thread_fn   : nullptr;
    enc.sketch.exec_pool_ctx  = (enc.bound_exec.num_threads > 1u) ? enc.bound_exec.pool_ctx    : nullptr;
    enc.sketch.ext_workers    = (enc.bound_exec.num_threads > 1u) ? enc.bound_exec.scratch     : nullptr;
    enc.sketch.session_tag32 = sync_core_load_le32(enc.sketch.prp.session_tag);
    bind_sketch_f_overlay(enc.sketch, l_base, ov_base, w0_base);

    enc.state               = SyncEncState::kBuilding;
    enc.frame_seq           = 0u;
    enc.total_stream_bits   = sync_compute_total_stream_bits(
        enc.sketch.prp.g_head, p.P, p.s, p.R, p.S);
    enc.emitted_stream_bits = 0ULL;
    enc.bit_cur.clear();
    enc.gen_phase_a_k       = 0u;
    enc.gen_p2_r            = 0u;
    enc.gen_p1_split        = 0u;
    enc.gen_bres_acc        = 0u;
    enc.last_emitted_bytes  = 0u;
}

bool sync_bind_decoder_arena(SyncDecoder& dec, uint64_t sk0, uint64_t sk1) noexcept {
    const SyncArenaPlan& p = dec.sketch.plan;
    uint8_t* const base    = dec.workspace_base;
    uint8_t* const l_base  = base + kSyncHeaderArenaBytes;
    uint8_t* const ov_base = l_base + p.L_bytes;
    uint8_t* const w0_base = ov_base + p.dec_overlay;
    uint8_t* const ix_base = w0_base + kSyncDecWorkerBytes;

    dec.overlay_base         = ov_base;
    dec.worker0              = reinterpret_cast<SyncDecWorkerScratch*>(w0_base);
    dec.ext_workers          = nullptr;
    dec.active_threads       = 1u;
    dec.active_thread_fn     = nullptr;
    dec.active_pool_ctx      = nullptr;

    dec.sketch.is_decoder     = 1u;
    dec.sketch.wire_flags     = static_cast<uint8_t>(sync_wire_mode_flags(dec.cfg) | (p.d_tier << OCELOT_SYNC_WIRE_TIER_SHIFT));
    dec.sketch.exec_threads   = (dec.bound_exec.num_threads > 1u) ? dec.bound_exec.num_threads : 1u;
    dec.sketch.exec_thread_fn = (dec.bound_exec.num_threads > 1u) ? dec.bound_exec.thread_fn   : nullptr;
    dec.sketch.exec_pool_ctx  = (dec.bound_exec.num_threads > 1u) ? dec.bound_exec.pool_ctx    : nullptr;
    dec.sketch.ext_workers    = (dec.bound_exec.num_threads > 1u) ? dec.bound_exec.scratch     : nullptr;
    dec.sketch.session_tag32 = sync_core_load_le32(dec.sketch.prp.session_tag);
    bind_sketch_f_overlay(dec.sketch, l_base, ov_base, w0_base);

    if (p.idx_cap > 0u) {
        dec.owned_index.init(ix_base, ix_base + p.idx_occ, p.idx_cap, dec.cfg.key_bytes, dec.cfg.max_keys, sk0, sk1);
    } else {
        dec.owned_index.init(nullptr, nullptr, 0u, dec.cfg.key_bytes, dec.cfg.max_keys, 0ULL, 0ULL);
    }
    dec.session_rollbacks_used = 0u;

    dec.state                = SyncDecState::kLocalBuilding;
    dec.expected_seq         = 0u;
    dec.max_stream_bits      = sync_compute_total_stream_bits(
        dec.sketch.prp.g_head, p.P, p.s, p.R, p.S);
    dec.rx_bits_total        = 0ULL;
    dec.sender_vtc0          = 0ULL;
    dec.sender_vtc1          = 0ULL;
    memset(dec.rx_dense_a_hi, 0, sizeof(dec.rx_dense_a_hi));

    dec.bit_cur.clear();
    dec.parse_phase_a_k      = 0u;
    dec.parse_phase_a_sub    = 0u;
    dec.parse_phase_b_sub    = 0u;
    dec.p1_initialized       = 0u;
    dec.parse_p2_r           = 0u;
    dec.parse_p1_split       = 0u;
    dec.wire_p2_r            = 0u;
    dec.wire_p1_split        = 0u;
    dec.sender_D             = p.D;
    dec.sender_R             = p.R;
    dec.sender_S             = p.S;
    dec.rx_frame0_flags      = 0u;
    dec.parse_bres_acc       = 0u;
    dec.ingested_p1_split    = 0u;
    dec.sorted_local_bound   = 0u;
    dec.min_useful_p2_r      = 0u;
    dec.last_fail_nullity_cap = 0u;
    dec.last_fail_commit_corrupt = 0u;

    memset(dec.wire_head_S, 0, sizeof(dec.wire_head_S));
    dec.wire_head_rx         = 0u;
    dec.wire_root_parity     = 0u;
    dec.wire_root_chk3       = 0u;
    dec.active_overlay       = 0u;
    dec.have_cached_locs     = 0u;
    dec.cached_loc_count     = 0u;
    dec.last_p2_try_r        = UINT32_MAX;
    dec.last_p1_fail_splits  = UINT32_MAX;
    dec.last_p1_fail_hm      = UINT32_MAX;

    dec.locators             = reinterpret_cast<uint64_t*>(ov_base + p.X_bytes);
    dec.borrowed_sorted_keys = nullptr;
    dec.borrowed_sorted_count= 0u;
    dec.validated_sorted_keys = nullptr;
    dec.validated_sorted_count= 0u;
    dec.validated_thread_fn   = nullptr;
    dec.validated_pool_ctx    = nullptr;
    dec.validated_num_threads = 0u;
    dec.verified_remote_keys = nullptr;
    dec.verified_local_keys  = nullptr;
    dec.verified_remote_count= 0u;
    dec.verified_local_count = 0u;
    return true;
}

void sync_bind_plane1_overlay(SyncDecoder& dec) noexcept {
    const SyncArenaPlan& p = dec.sketch.plan;
    uint8_t* cur = dec.overlay_base + p.X_bytes + p.Loc_bytes;

    const uint32_t nodes = p.S + 2u;
    const uint32_t q_cap = 2u * nodes;
    const uint32_t icap  = p.D + 64u;

    SyncPlane1State& p1   = dec.p1;
    p1.max_nodes_per_tree = nodes;
    p1.max_cap_items      = icap;
    p1.q_cap              = q_cap;

    p1.cells[0] = reinterpret_cast<SyncPlane1Cell*>(cur); cur += static_cast<size_t>(nodes) * 32u;
    p1.cells[1] = reinterpret_cast<SyncPlane1Cell*>(cur); cur += static_cast<size_t>(nodes) * 32u;
    p1.q_buf    = reinterpret_cast<uint32_t*>(cur);       cur += static_cast<size_t>(q_cap) * 4u;
    p1.q_deg3   = reinterpret_cast<uint32_t*>(cur);       cur += static_cast<size_t>(q_cap) * 4u;

    /* 80*(S+2) ends at multiple of 16 >= 8; place 8B-aligned SoA arrays first, then 4B-aligned arrays! */
    p1.item_u48_meta = reinterpret_cast<uint64_t*>(cur);  cur += static_cast<size_t>(icap) * 8u;
    p1.item_ut       = reinterpret_cast<uint64_t*>(cur);  cur += static_cast<size_t>(icap) * 8u;
    p1.events        = reinterpret_cast<SyncPeelEvent*>(cur); cur += static_cast<size_t>(icap) * 20u;
    p1.item_ev_tok   = reinterpret_cast<int32_t*>(cur);   cur += static_cast<size_t>(icap) * 4u;
    p1.item_next0    = reinterpret_cast<int32_t*>(cur);   cur += static_cast<size_t>(icap) * 4u;
    p1.item_next1    = reinterpret_cast<int32_t*>(cur);   cur += static_cast<size_t>(icap) * 4u;

    dec.active_overlay = 1u;
}

void sync_bind_plane2_overlay(SyncDecoder& dec) noexcept {
    const SyncArenaPlan& p = dec.sketch.plan;
    uint8_t* cur = dec.overlay_base + p.X_bytes + p.Loc_bytes;

    SyncPlane2State& p2 = dec.p2;
    p2.compact_v0 = cur;                               cur += p.Q2_v0;
    p2.item_ng2   = reinterpret_cast<uint64_t*>(cur);  cur += p.Q2_ng2;
    p2.item_ng_hi = reinterpret_cast<uint64_t*>(cur);  cur += kSyncNgHiPoolBytes;
    p2.core_mat   = reinterpret_cast<uint64_t*>(cur);  cur += p.Q2_core_mat;

    /* 96 * C exact breakdown (C is a multiple of 512, so every pointer below is 64 B aligned!) */
    const size_t C = p.C;
    p2.core_rhs      = reinterpret_cast<OcelotSyncRhs256*>(cur); cur += C * 32u;
    /* OCE-08: Bind `slots_lo16` directly from outer `uint8_t* cur` (`40 * C` span covering
     * `core_z0` + `core_orig_w0`) so indexing `0 .. d-1` up to `D=100,000` never crosses a
     * typed `core_z0` sub-array pointer; `slots_lo16` lifetime ends at `sync_build_gt_worker`
     * join barrier before `core_orig_w0` is first touched by `invoke_sync_binary_factor`. */
    p2.slots_lo16    = reinterpret_cast<uint16_t*>(cur + 36864u);
    p2.core_z0       = reinterpret_cast<OcelotSyncRhs256*>(cur); cur += C * 32u;
    p2.core_orig_w0  = reinterpret_cast<uint64_t*>(cur);         cur += C * 8u;
    p2.core_cur_w0   = reinterpret_cast<uint64_t*>(cur);         cur += C * 8u;
    p2.core_piv_cols = reinterpret_cast<uint32_t*>(cur);         cur += C * 4u;
    p2.s2b_gbids     = reinterpret_cast<uint32_t*>(cur);         cur += C * 4u;
    p2.free_cols     = reinterpret_cast<uint32_t*>(cur);         cur += C * 4u;
    p2.core_zmask    = reinterpret_cast<uint16_t*>(cur);         cur += C * 2u;
    p2.core_nz_r     = reinterpret_cast<uint16_t*>(cur);         cur += C * 2u;

    dec.active_overlay = 2u;
}

/* ==========================================================================
 * Salted Open-Addressed Local Key Index (Transactional Batch Probe & Insert)
 * ========================================================================== */

void SyncLocalKeyIndex::init(
    uint8_t* occ_buf, uint8_t* key_buf, size_t cap_pow2,
    uint32_t kb, uint32_t mk, uint64_t sk0, uint64_t sk1) noexcept
{
    occupied  = occ_buf;
    keys      = key_buf;
    cap_mask  = (cap_pow2 > 0u) ? (cap_pow2 - 1u) : 0u;
    key_bytes = kb;
    max_keys  = mk;
    salt_k0   = sk0;
    salt_k1   = sk1;
    clear();
}

void SyncLocalKeyIndex::clear() noexcept {
    if (occupied && cap_mask > 0u) {
        memset(occupied, 0, cap_mask + 1u);
    }
}

namespace {

static inline uint64_t sync_rotl64(uint64_t x, unsigned b) noexcept {
    return (x << b) | (x >> (64u - b));
}

static inline void sync_sipround(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
    v0 += v1; v1 = sync_rotl64(v1, 13u); v1 ^= v0; v0 = sync_rotl64(v0, 32u);
    v2 += v3; v3 = sync_rotl64(v3, 16u); v3 ^= v2;
    v0 += v3; v3 = sync_rotl64(v3, 21u); v3 ^= v0;
    v2 += v1; v1 = sync_rotl64(v1, 17u); v1 ^= v2; v2 = sync_rotl64(v2, 32u);
}

} // namespace

/* Keyed SipHash-1-3 over 8/16/32 B keys (O-5 hardening matching ArenaKeySet) */
uint64_t SyncLocalKeyIndex::hash_key(const uint8_t* kptr) const noexcept {
    uint64_t v0 = salt_k0 ^ 0x736f6d6570736575ULL;
    uint64_t v1 = salt_k1 ^ 0x646f72616e646f6dULL;
    uint64_t v2 = salt_k0 ^ 0x6c7967656e657261ULL;
    uint64_t v3 = salt_k1 ^ 0x7465646279746573ULL;

    for (uint32_t off = 0u; off < key_bytes; off += 8u) {
        const uint64_t m = sync_core_load_le64(kptr + off);
        v3 ^= m;
        sync_sipround(v0, v1, v2, v3);
        v0 ^= m;
    }
    const uint64_t b = static_cast<uint64_t>(key_bytes) << 56u;
    v3 ^= b;
    sync_sipround(v0, v1, v2, v3);
    v0 ^= b;
    v2 ^= 0xFFULL;
    sync_sipround(v0, v1, v2, v3);
    sync_sipround(v0, v1, v2, v3);
    sync_sipround(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

bool SyncLocalKeyIndex::contains(const uint8_t* kptr) const noexcept {
    if (!occupied || cap_mask == 0u) return false;
    const size_t   kb = key_bytes;
    const uint64_t h  = hash_key(kptr);
    size_t sbase = 0u, smask = 0u;
    shard_bounds(h, sbase, smask);
    const size_t max_steps = smask + 1u;
    size_t slot            = sbase | (static_cast<size_t>(h) & smask);
    for (size_t step = 0u; step < max_steps; ++step) {
        const uint8_t st = occupied[slot];
        if (st == 0u) return false;
        if (memcmp(keys + slot * kb, kptr, kb) == 0) return true;
        slot = sbase | ((slot + 1u) & smask);
    }
    return false;
}

bool SyncLocalKeyIndex::resalt_and_reindex() noexcept {
    if (!occupied || cap_mask == 0u) return false;
    const size_t cap = cap_mask + 1u;
    const size_t kb  = key_bytes;
    uint8_t tmp_k[32];
    uint8_t cur_k[32];

    for (uint32_t attempt = 0u; attempt < kMaxResaltAttempts; ++attempt) {
        uint64_t nk0 = 0ULL, nk1 = 0ULL;
        if (!ocelot_next_local_hash_salt(nk0, nk1, nullptr)) {
            return false;
        }
        salt_k0 = nk0;
        salt_k1 = nk1;

        for (size_t s = 0u; s < cap; ++s) {
            if (occupied[s] == 1u) occupied[s] = 3u;
        }

        size_t max_probe_seen = 0u;
        bool corrupt_full = false;
        for (size_t s = 0u; s < cap && !corrupt_full; ++s) {
            if (occupied[s] != 3u) continue;
            memcpy(cur_k, keys + s * kb, kb);
            occupied[s] = 0u;
            for (;;) {
                const uint64_t h = hash_key(cur_k);
                size_t sbase = 0u, smask = 0u;
                shard_bounds(h, sbase, smask);
                const size_t scap = smask + 1u;
                size_t dst = sbase | (static_cast<size_t>(h) & smask);
                size_t probes = 0u;
                bool placed = false;
                for (; probes < scap; ++probes) {
                    const uint8_t dst_st = occupied[dst];
                    if (dst_st == 0u) {
                        occupied[dst] = 1u;
                        memcpy(keys + dst * kb, cur_k, kb);
                        if (probes > max_probe_seen) max_probe_seen = probes;
                        placed = true;
                        break;
                    }
                    if (dst_st == 3u) {
                        memcpy(tmp_k, keys + dst * kb, kb);
                        occupied[dst] = 1u;
                        memcpy(keys + dst * kb, cur_k, kb);
                        memcpy(cur_k, tmp_k, kb);
                        if (probes > max_probe_seen) max_probe_seen = probes;
                        placed = false;
                        break;
                    }
                    dst = sbase | ((dst + 1u) & smask);
                }
                if (probes >= scap) {
                    corrupt_full = true;
                    break;
                }
                if (placed) break;
            }
        }
        if (corrupt_full) return false;
        if (max_probe_seen < kMaxProbeLimit || attempt + 1u == kMaxResaltAttempts) {
            return true;
        }
    }
    return true;
}

ocelot_status_t SyncLocalKeyIndex::insert_batch_transactional(
    const uint8_t* batch_keys, size_t count, size_t cur_total) noexcept
{
    if (count > static_cast<size_t>(max_keys) || cur_total > static_cast<size_t>(max_keys) - count) {
        return OCELOT_CAPACITY;
    }
    if (count == 0u || !occupied) return OCELOT_OK;
    if (cap_mask == 0u) return OCELOT_CORRUPT;

    const size_t  kb     = key_bytes;
    const size_t  cap    = cap_mask + 1u;
    const uint8_t marker = (cur_total == 0u) ? 1u : 2u;
    bool need_resalt     = false;

    auto rollback_tentative = [&]() noexcept {
        if (cur_total == 0u) {
            memset(occupied, 0, cap);
            return;
        }
        for (size_t s = 0u; s < cap; ++s) {
            if (occupied[s] == 2u) occupied[s] = 0u;
        }
    };

    for (size_t i = 0u; i < count; ++i) {
        const uint8_t* const kptr = batch_keys + i * kb;
        const uint64_t h = hash_key(kptr);
        size_t sbase = 0u, smask = 0u;
        shard_bounds(h, sbase, smask);
        const size_t max_steps = smask + 1u;
        size_t slot  = sbase | (static_cast<size_t>(h) & smask);
        bool placed  = false;
        for (size_t step = 0u; step < max_steps; ++step) {
            const uint8_t st = occupied[slot];
            if (st == 0u) {
                occupied[slot] = marker;
                memcpy(keys + slot * kb, kptr, kb);
                if (step >= kMaxProbeLimit) need_resalt = true;
                placed = true;
                break;
            }
            if (memcmp(keys + slot * kb, kptr, kb) == 0) {
                rollback_tentative();
                return OCELOT_DUPLICATE_KEY;
            }
            slot = sbase | ((slot + 1u) & smask);
        }
        if (!placed) {
            rollback_tentative();
            return OCELOT_CORRUPT;
        }
    }

    if (marker == 2u) {
        for (size_t s = 0u; s < cap; ++s) {
            if (occupied[s] == 2u) occupied[s] = 1u;
        }
    }

    if (need_resalt) {
        if (!resalt_and_reindex()) return OCELOT_CORRUPT;
    }
    return OCELOT_OK;
}

namespace {

struct SyncMtIndexChunkCtx {
    SyncLocalKeyIndex* idx;
    const uint8_t*     chunk_keys;
    uint32_t           chunk_cnt;
    uint8_t            marker;
    uint64_t*          hashes;
    uint8_t*           shard_ids;
    uint32_t           worker_err[OCELOT_SYNC_MAX_THREADS];
};

static void sync_mt_idx_hash_stage(void* raw, uint32_t wid, uint32_t nw) noexcept {
    SyncMtIndexChunkCtx* const c = static_cast<SyncMtIndexChunkCtx*>(raw);
    const uint32_t beg = (c->chunk_cnt * wid) / nw;
    const uint32_t end = (c->chunk_cnt * (wid + 1u)) / nw;
    const uint32_t kb  = c->idx->key_bytes;
    for (uint32_t i = beg; i < end; ++i) {
        const uint64_t h = c->idx->hash_key(c->chunk_keys + static_cast<size_t>(i) * kb);
        c->hashes[i]    = h;
        c->shard_ids[i] = static_cast<uint8_t>(h >> 59u);
    }
}

static void sync_mt_idx_insert_stage(void* raw, uint32_t wid, uint32_t nw) noexcept {
    SyncMtIndexChunkCtx* const c = static_cast<SyncMtIndexChunkCtx*>(raw);
    c->worker_err[wid] = 0u;
    const uint32_t s_beg = (32u * wid) / nw;
    const uint32_t s_end = (32u * (wid + 1u)) / nw;
    if (s_beg >= s_end) return;

    SyncLocalKeyIndex& idx = *c->idx;
    const size_t smask     = idx.cap_mask >> 5u;
    const size_t scap      = smask + 1u;
    const size_t kb        = idx.key_bytes;
    const uint8_t marker   = c->marker;
    uint32_t local_err     = 0u;

    for (uint32_t i = 0u; i < c->chunk_cnt; ++i) {
        const uint32_t sh = c->shard_ids[i];
        if (sh < s_beg || sh >= s_end) continue;

        const uint8_t* const kptr = c->chunk_keys + static_cast<size_t>(i) * kb;
        const size_t sbase = static_cast<size_t>(sh) * scap;
        size_t slot        = sbase | (static_cast<size_t>(c->hashes[i]) & smask);
        bool placed        = false;
        for (size_t step = 0u; step < scap; ++step) {
            const uint8_t st = idx.occupied[slot];
            if (st == 0u) {
                idx.occupied[slot] = marker;
                memcpy(idx.keys + slot * kb, kptr, kb);
                if (step >= SyncLocalKeyIndex::kMaxProbeLimit && local_err == 0u) {
                    local_err = 2u;
                }
                placed = true;
                break;
            }
            if (memcmp(idx.keys + slot * kb, kptr, kb) == 0) {
                c->worker_err[wid] = 1u;
                return;
            }
            slot = sbase | ((slot + 1u) & smask);
        }
        if (!placed) {
            c->worker_err[wid] = 3u;
            return;
        }
    }
    c->worker_err[wid] = local_err;
}

struct SyncMtOccSweepCtx {
    uint8_t* occupied;
    size_t   cap;
    uint8_t  from_val;
    uint8_t  to_val;
};

static void sync_mt_occ_sweep_stage(void* raw, uint32_t wid, uint32_t nw) noexcept {
    const SyncMtOccSweepCtx* const c = static_cast<const SyncMtOccSweepCtx*>(raw);
    const size_t q   = c->cap / nw;
    const size_t r   = c->cap % nw;
    const size_t beg = q * wid + (r * wid) / nw;
    const size_t end = q * (wid + 1u) + (r * (wid + 1u)) / nw;
    uint8_t* const occ = c->occupied;
    if (c->from_val == 0xFFu) {
        memset(occ + beg, 0, end - beg);
    } else {
        const uint8_t fv = c->from_val, tv = c->to_val;
        for (size_t s = beg; s < end; ++s) {
            if (occ[s] == fv) occ[s] = tv;
        }
    }
}

} // namespace

namespace {

extern "C" void ocelot_sync_par_trampoline_c(void* raw_ctx, uint32_t worker_idx, uint32_t thread_count);
extern "C" void ocelot_sync_par_trampoline_c(void* raw_ctx, uint32_t worker_idx, uint32_t thread_count) {
    SyncParLaunchCtx* const ctx = static_cast<SyncParLaunchCtx*>(raw_ctx);
    if (!ctx) return;

    /* Dekker SEQ_CST StoreLoad pair with caller seal (`active_epoch=0` then load `in_flight`) */
    __atomic_fetch_add(&ctx->in_flight, 1u, __ATOMIC_SEQ_CST);
    const uint64_t cur_ep = __atomic_load_n(&ctx->active_epoch, __ATOMIC_SEQ_CST);
    if (cur_ep == 0ULL || cur_ep != __atomic_load_n(&ctx->epoch_seq, __ATOMIC_ACQUIRE)) {
        /* Asynchronous caller `thread_fn` already returned: never dereference `body_ctx`! */
        __atomic_store_n(&ctx->bad_call, 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&ctx->async_poisoned, 1u, __ATOMIC_RELEASE);
        __atomic_fetch_sub(&ctx->in_flight, 1u, __ATOMIC_SEQ_CST);
        return;
    }
    if (worker_idx >= ctx->num_workers || thread_count != ctx->num_workers || worker_idx >= kSyncMaxParWorkers) {
        __atomic_store_n(&ctx->bad_call, 1u, __ATOMIC_RELEASE);
        __atomic_fetch_sub(&ctx->in_flight, 1u, __ATOMIC_ACQ_REL);
        return;
    }
    const uint64_t bit  = uint64_t{1} << worker_idx;
    const uint64_t prev = __atomic_fetch_or(&ctx->claim_mask, bit, __ATOMIC_ACQ_REL);
    if ((prev & bit) != 0ULL) {
        /* Duplicate worker index claim: reject before touching worker scratch! */
        __atomic_store_n(&ctx->worker_status[worker_idx], 2u, __ATOMIC_RELEASE);
        __atomic_store_n(&ctx->bad_call, 1u, __ATOMIC_RELEASE);
        __atomic_fetch_sub(&ctx->in_flight, 1u, __ATOMIC_ACQ_REL);
        return;
    }
    ctx->body_fn(ctx->body_ctx, worker_idx, ctx->num_workers);
    uint32_t exp_zero = 0u;
    (void)__atomic_compare_exchange_n(
        &ctx->worker_status[worker_idx], &exp_zero, 1u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    __atomic_fetch_or(&ctx->done_mask, bit, __ATOMIC_RELEASE);
    __atomic_fetch_sub(&ctx->in_flight, 1u, __ATOMIC_ACQ_REL);
}

} // namespace

ocelot_status_t sync_run_parallel(
    SyncParLaunchCtx& lctx,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void* pool_ctx,
    SyncWorkerBodyFn body_fn,
    void* body_ctx) noexcept
{
    if (num_threads == 0u || num_threads > OCELOT_SYNC_MAX_THREADS || num_threads > kSyncMaxParWorkers) {
        return OCELOT_INVALID_INPUT;
    }
    if (__atomic_load_n(&lctx.async_poisoned, __ATOMIC_ACQUIRE) != 0u ||
        __atomic_load_n(&lctx.in_flight, __ATOMIC_ACQUIRE) != 0u) {
        return OCELOT_BAD_STATE;
    }
    if (num_threads == 1u) {
        body_fn(body_ctx, 0u, 1u);
        return OCELOT_OK;
    }
    if (!thread_fn) return OCELOT_INVALID_INPUT;

    uint64_t next_ep = __atomic_load_n(&lctx.epoch_seq, __ATOMIC_RELAXED) + 1ULL;
    if (next_ep == 0ULL) next_ep = 1ULL;
    __atomic_store_n(&lctx.epoch_seq, next_ep, __ATOMIC_RELEASE);
    lctx.body_fn     = body_fn;
    lctx.body_ctx    = body_ctx;
    lctx.num_workers = num_threads;
    __atomic_store_n(&lctx.claim_mask, 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&lctx.done_mask,  0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&lctx.bad_call,   0u,   __ATOMIC_RELAXED);
    for (uint32_t w = 0u; w < num_threads; ++w) {
        lctx.worker_status[w] = 0u;
    }
    __atomic_store_n(&lctx.active_epoch, next_ep, __ATOMIC_SEQ_CST);

    thread_fn(pool_ctx, num_threads, &ocelot_sync_par_trampoline_c, &lctx);

    /* Dekker SEQ_CST seal before unwinding stack `body_ctx`; if a buggy async `thread_fn`
     * returned while an admitted worker is still mid-flight, poison and drain `in_flight`! */
    __atomic_store_n(&lctx.active_epoch, 0ULL, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&lctx.in_flight, __ATOMIC_SEQ_CST) != 0u) {
        __atomic_store_n(&lctx.async_poisoned, 1u, __ATOMIC_RELEASE);
        while (__atomic_load_n(&lctx.in_flight, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#elif defined(__aarch64__)
            __asm__ volatile("yield" ::: "memory");
#endif
        }
        return OCELOT_BAD_STATE;
    }

    const uint64_t exp_mask = (num_threads == 64u) ? ~uint64_t{0} : ((uint64_t{1} << num_threads) - 1ULL);
    const uint32_t bad      = __atomic_load_n(&lctx.bad_call, __ATOMIC_ACQUIRE);
    const uint64_t claimed  = __atomic_load_n(&lctx.claim_mask, __ATOMIC_ACQUIRE);
    const uint64_t done     = __atomic_load_n(&lctx.done_mask, __ATOMIC_ACQUIRE);
    if (bad != 0u || claimed != exp_mask || done != exp_mask) {
        return OCELOT_BAD_STATE;
    }
    for (uint32_t w = 0u; w < num_threads; ++w) {
        if (__atomic_load_n(&lctx.worker_status[w], __ATOMIC_ACQUIRE) != 1u) {
            return OCELOT_BAD_STATE;
        }
    }
    return OCELOT_OK;
}


ocelot_status_t SyncLocalKeyIndex::insert_batch_transactional_mt(
    const uint8_t* batch_keys,
    size_t count,
    size_t cur_total,
    SyncParLaunchCtx& par_ctx,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void* pool_ctx,
    void* staging_64k) noexcept
{
    if (count > static_cast<size_t>(max_keys) || cur_total > static_cast<size_t>(max_keys) - count) {
        return OCELOT_CAPACITY;
    }
    if (count == 0u || !occupied) return OCELOT_OK;
    if (cap_mask == 0u) return OCELOT_CORRUPT;

    if (num_threads <= 1u || !thread_fn || !staging_64k || cap_mask < kShardedMaskMin || count < 2048u) {
        return insert_batch_transactional(batch_keys, count, cur_total);
    }

    const uint32_t eff_nw = (num_threads > 32u) ? 32u : num_threads;
    const size_t   cap    = cap_mask + 1u;
    const size_t   kb     = key_bytes;
    const uint8_t  marker = (cur_total == 0u) ? 1u : 2u;

    uint64_t* const hashes    = static_cast<uint64_t*>(staging_64k);
    uint8_t* const  shard_ids = reinterpret_cast<uint8_t*>(hashes + 4096u);

    auto sweep_rollback = [&]() noexcept {
        SyncMtOccSweepCtx sc{occupied, cap, (cur_total == 0u) ? uint8_t{0xFFu} : uint8_t{2u}, 0u};
        if (sync_run_parallel(par_ctx, eff_nw, thread_fn, pool_ctx, &sync_mt_occ_sweep_stage, &sc) != OCELOT_OK) {
            sync_mt_occ_sweep_stage(&sc, 0u, 1u);
        }
    };

    bool need_resalt = false;
    size_t off = 0u;
    while (off < count) {
        const uint32_t take = (count - off > 4096u) ? 4096u : static_cast<uint32_t>(count - off);
        SyncMtIndexChunkCtx cctx{this, batch_keys + off * kb, take, marker, hashes, shard_ids, {0}};

        ocelot_status_t pst = sync_run_parallel(par_ctx, eff_nw, thread_fn, pool_ctx, &sync_mt_idx_hash_stage, &cctx);
        if (pst != OCELOT_OK) {
            sweep_rollback();
            return pst;
        }
        pst = sync_run_parallel(par_ctx, eff_nw, thread_fn, pool_ctx, &sync_mt_idx_insert_stage, &cctx);
        if (pst != OCELOT_OK) {
            sweep_rollback();
            return pst;
        }

        bool saw_dup = false, saw_corrupt = false;
        for (uint32_t w = 0u; w < eff_nw; ++w) {
            if (cctx.worker_err[w] == 1u) saw_dup = true;
            else if (cctx.worker_err[w] == 3u) saw_corrupt = true;
            else if (cctx.worker_err[w] == 2u) need_resalt = true;
        }
        if (saw_corrupt || saw_dup) {
            sweep_rollback();
            return saw_corrupt ? OCELOT_CORRUPT : OCELOT_DUPLICATE_KEY;
        }
        off += take;
    }

    if (marker == 2u) {
        SyncMtOccSweepCtx sc{occupied, cap, 2u, 1u};
        const ocelot_status_t pst = sync_run_parallel(par_ctx, eff_nw, thread_fn, pool_ctx, &sync_mt_occ_sweep_stage, &sc);
        if (pst != OCELOT_OK) {
            sync_mt_occ_sweep_stage(&sc, 0u, 1u);
            return pst;
        }
    }
    if (need_resalt) {
        if (!resalt_and_reindex()) return OCELOT_CORRUPT;
    }
    return OCELOT_OK;
}

} // namespace ocelot

OCELOT_SWIFTPM_BASELINE_END
