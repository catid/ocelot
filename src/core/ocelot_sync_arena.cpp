/*
 * Ocelot Wave 2 (`OCSY` 1.0) Checked Arena Sizing, Phase Overlays, Key Index & Parallel Runner
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot_core_internal.hpp"
#include "../internal/ocelot_sync_internal.hpp"

namespace ocelot {

ocelot_status_t sync_validate_config(
    const ::ocelot_sync_config_t* cfg,
    const OcelotKernelTable** kt_out) noexcept
{
    if (!cfg) return OCELOT_INVALID_INPUT;
    if (cfg->struct_bytes != sizeof(::ocelot_sync_config_t)) return OCELOT_INVALID_SIZE;
    if (cfg->api_version != OCELOT_API_VERSION) return OCELOT_UNSUPPORTED_VERSION;
    if (cfg->profile != static_cast<uint32_t>(OCELOT_SYNC_PROFILE_GOLD)) return OCELOT_UNSUPPORTED_PROFILE;

    for (size_t i = 0u; i < sizeof(cfg->reserved); ++i) {
        if (cfg->reserved[i] != 0u) return OCELOT_RESERVED_NONZERO;
    }

    const uint32_t valid_flags = OCELOT_SYNC_FLAG_G24 | OCELOT_SYNC_FLAG_BORROW_SORTED;
    if ((cfg->flags & ~valid_flags) != 0u) return OCELOT_UNSUPPORTED_FLAGS;
    if (cfg->max_keys == 0u && (cfg->flags & OCELOT_SYNC_FLAG_BORROW_SORTED) != 0u) {
        return OCELOT_UNSUPPORTED_FLAGS;
    }

    if (cfg->key_bytes != 8u && cfg->key_bytes != 16u && cfg->key_bytes != 32u) {
        return OCELOT_INVALID_SIZE;
    }
    if (cfg->max_diff == 0u || cfg->max_diff > OCELOT_SYNC_MAX_DIFF) {
        return OCELOT_INVALID_SIZE;
    }
    if (cfg->exporter_bytes != 0u && cfg->exporter_bytes != 32u) {
        return OCELOT_INVALID_SIZE;
    }
    if (cfg->mtu_bytes < OCELOT_SYNC_MIN_MTU || cfg->mtu_bytes > OCELOT_SYNC_MAX_MTU) {
        return OCELOT_INVALID_SIZE;
    }

    if (!is_valid_isa_raw(cfg->isa_override)) return OCELOT_UNSUPPORTED_ISA;
    ocelot_status_t isa_st = OCELOT_OK;
    const OcelotKernelTable* kt = ocelot_resolve_sync_kernels(
        static_cast<ocelot_isa_t>(cfg->isa_override), &isa_st);
    if (!kt) return isa_st;

    if (kt_out) *kt_out = kt;
    return OCELOT_OK;
}

bool sync_compute_arena_plan(
    const ::ocelot_sync_config_t& cfg,
    SyncArenaPlan& p) noexcept
{
    memset(&p, 0, sizeof(p));
    p.D  = (cfg.max_diff < 1024u) ? 1024u : cfg.max_diff;
    p.P  = cfg.key_bytes - 6u;
    p.s  = (cfg.max_keys == 0u) ? 1u : 0u;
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

    p.Q2_bytes = 0u;
    if (!sync_add_checked(p.Q2_v0, p.Q2_ng2, p.Q2_bytes)) return false;
    if (!sync_add_checked(p.Q2_bytes, kSyncNgHiPoolBytes, p.Q2_bytes)) return false;
    if (!sync_add_checked(p.Q2_bytes, p.Q2_core_mat, p.Q2_bytes)) return false;
    if (!sync_add_checked(p.Q2_bytes, p.Q2_core_aux, p.Q2_bytes)) return false;

    /* Owned stateful membership index (only when max_keys > 0 && !(flags & BORROW_SORTED)) */
    if (cfg.max_keys > 0u && (cfg.flags & OCELOT_SYNC_FLAG_BORROW_SORTED) == 0u) {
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
        if (!sync_mul_checked(cap, cfg.key_bytes, tmp) || !sync_align64_checked(tmp, p.idx_keys)) return false;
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
    sk.ingested_keys = 0u;
    sk.finalized     = 0u;
}

void sync_bind_encoder_arena(SyncEncoder& enc) noexcept {
    const SyncArenaPlan& p = enc.sketch.plan;
    uint8_t* const base    = enc.workspace_base;
    uint8_t* const l_base  = base + kSyncHeaderArenaBytes;
    uint8_t* const ov_base = l_base + p.L_bytes;
    uint8_t* const w0_base = ov_base + p.F_bytes;

    enc.sketch.is_decoder    = 0u;
    enc.sketch.wire_flags    = sync_wire_flags_from_config(enc.cfg);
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

void sync_bind_decoder_arena(SyncDecoder& dec) noexcept {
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

    dec.sketch.is_decoder    = 1u;
    dec.sketch.wire_flags    = sync_wire_flags_from_config(dec.cfg);
    dec.sketch.session_tag32 = sync_core_load_le32(dec.sketch.prp.session_tag);
    bind_sketch_f_overlay(dec.sketch, l_base, ov_base, w0_base);

    if (p.idx_cap > 0u) {
        uint64_t sk0 = 0ULL, sk1 = 0ULL;
        if (!ocelot_next_local_hash_salt(sk0, sk1, nullptr)) {
            sk0 = sync_core_load_le64(dec.sketch.prp.session_tag + 0u) ^ 0x6A09E667F3BCC908ULL;
            sk1 = sync_core_load_le64(dec.sketch.prp.session_tag + 8u) ^ 0xBB67AE8584CAA73BULL;
        }
        dec.owned_index.init(ix_base, ix_base + p.idx_occ, p.idx_cap, dec.cfg.key_bytes, dec.cfg.max_keys, sk0, sk1);
    } else {
        dec.owned_index.init(nullptr, nullptr, 0u, dec.cfg.key_bytes, dec.cfg.max_keys, 0ULL, 0ULL);
    }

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
    dec.parse_bres_acc       = 0u;
    dec.ingested_p1_split    = 0u;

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
    dec.verified_remote_keys = nullptr;
    dec.verified_local_keys  = nullptr;
    dec.verified_remote_count= 0u;
    dec.verified_local_count = 0u;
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

uint64_t SyncLocalKeyIndex::hash_key(const uint8_t* kptr) const noexcept {
    uint64_t h = salt_k0;
    if (key_bytes == 8u) {
        h ^= sync_core_load_le64(kptr);
        return sync_core_mix64(h ^ salt_k1, kSyncMixA, kSyncMixB);
    }
    for (uint32_t off = 0u; off < key_bytes; off += 8u) {
        h = sync_core_mix64(h ^ sync_core_load_le64(kptr + off), kSyncMixA, kSyncMixB);
    }
    return sync_core_mix64(h ^ salt_k1, kSyncMixB, kSyncMixA);
}

bool SyncLocalKeyIndex::contains(const uint8_t* kptr) const noexcept {
    if (!occupied || cap_mask == 0u) return false;
    size_t slot = static_cast<size_t>(hash_key(kptr)) & cap_mask;
    for (;;) {
        const uint8_t st = occupied[slot];
        if (st == 0u) return false;
        if (memcmp(keys + slot * key_bytes, kptr, key_bytes) == 0) return true;
        slot = (slot + 1u) & cap_mask;
    }
}

ocelot_status_t SyncLocalKeyIndex::insert_batch_transactional(
    const uint8_t* batch_keys, size_t count, size_t cur_total) noexcept
{
    if (count > max_keys || cur_total > max_keys - count) return OCELOT_CAPACITY;
    if (count == 0u || !occupied) return OCELOT_OK;

    const size_t kb = key_bytes;
    for (size_t i = 0u; i < count; ++i) {
        const uint8_t* const kptr = batch_keys + i * kb;
        size_t slot = static_cast<size_t>(hash_key(kptr)) & cap_mask;
        for (;;) {
            const uint8_t st = occupied[slot];
            if (st == 0u) {
                occupied[slot] = 2u; /* tentative */
                memcpy(keys + slot * kb, kptr, kb);
                break;
            }
            if (memcmp(keys + slot * kb, kptr, kb) == 0) {
                /* Duplicate detected: roll back all `0 .. i - 1` tentative slots cleanly! */
                for (size_t r = 0u; r < i; ++r) {
                    const uint8_t* const rk = batch_keys + r * kb;
                    size_t rslot = static_cast<size_t>(hash_key(rk)) & cap_mask;
                    for (;;) {
                        if (occupied[rslot] == 2u && memcmp(keys + rslot * kb, rk, kb) == 0) {
                            occupied[rslot] = 0u;
                            break;
                        }
                        rslot = (rslot + 1u) & cap_mask;
                    }
                }
                return OCELOT_DUPLICATE_KEY;
            }
            slot = (slot + 1u) & cap_mask;
        }
    }

    /* Commit tentative `2u -> 1u` */
    for (size_t i = 0u; i < count; ++i) {
        const uint8_t* const kptr = batch_keys + i * kb;
        size_t slot = static_cast<size_t>(hash_key(kptr)) & cap_mask;
        for (;;) {
            if (occupied[slot] == 2u && memcmp(keys + slot * kb, kptr, kb) == 0) {
                occupied[slot] = 1u;
                break;
            }
            slot = (slot + 1u) & cap_mask;
        }
    }
    return OCELOT_OK;
}

/* ==========================================================================
 * Fail-Closed Synchronous `ocelot_thread_fn_t` Parallel-For Runner
 * ========================================================================== */

namespace {

struct SyncParLaunchCtx {
    SyncWorkerBodyFn body_fn;
    void*            body_ctx;
    uint32_t         num_workers;
    uint32_t         claim_mask;
    uint32_t         done_mask;
    uint32_t         bad_call;
    uint32_t         worker_status[OCELOT_SYNC_MAX_THREADS];
};

extern "C" void ocelot_sync_par_trampoline_c(void* raw_ctx, uint32_t worker_idx, uint32_t thread_count);
extern "C" void ocelot_sync_par_trampoline_c(void* raw_ctx, uint32_t worker_idx, uint32_t thread_count) {
    SyncParLaunchCtx* const ctx = static_cast<SyncParLaunchCtx*>(raw_ctx);
    if (!ctx || worker_idx >= ctx->num_workers || thread_count != ctx->num_workers) {
        if (ctx) __atomic_store_n(&ctx->bad_call, 1u, __ATOMIC_RELEASE);
        return;
    }
    const uint32_t bit = 1u << worker_idx;
    const uint32_t prev = __atomic_fetch_or(&ctx->claim_mask, bit, __ATOMIC_ACQ_REL);
    if ((prev & bit) != 0u) {
        /* Duplicate worker index claim: reject before touching worker scratch! */
        __atomic_store_n(&ctx->worker_status[worker_idx], 2u, __ATOMIC_RELEASE);
        __atomic_store_n(&ctx->bad_call, 1u, __ATOMIC_RELEASE);
        return;
    }
    ctx->body_fn(ctx->body_ctx, worker_idx, ctx->num_workers);
    uint32_t exp_zero = 0u;
    (void)__atomic_compare_exchange_n(
        &ctx->worker_status[worker_idx], &exp_zero, 1u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    __atomic_fetch_or(&ctx->done_mask, bit, __ATOMIC_RELEASE);
}

} // namespace

ocelot_status_t sync_run_parallel(
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void* pool_ctx,
    SyncWorkerBodyFn body_fn,
    void* body_ctx) noexcept
{
    if (num_threads == 0u || num_threads > OCELOT_SYNC_MAX_THREADS) {
        return OCELOT_INVALID_INPUT;
    }
    if (num_threads == 1u) {
        body_fn(body_ctx, 0u, 1u);
        return OCELOT_OK;
    }
    if (!thread_fn) return OCELOT_INVALID_INPUT;

    SyncParLaunchCtx lctx{};
    lctx.body_fn     = body_fn;
    lctx.body_ctx    = body_ctx;
    lctx.num_workers = num_threads;
    lctx.claim_mask  = 0u;
    lctx.done_mask   = 0u;
    lctx.bad_call    = 0u;

    thread_fn(pool_ctx, num_threads, &ocelot_sync_par_trampoline_c, &lctx);

    const uint32_t exp_mask = (1u << num_threads) - 1u;
    const uint32_t bad      = __atomic_load_n(&lctx.bad_call, __ATOMIC_ACQUIRE);
    const uint32_t claimed  = __atomic_load_n(&lctx.claim_mask, __ATOMIC_ACQUIRE);
    const uint32_t done     = __atomic_load_n(&lctx.done_mask, __ATOMIC_ACQUIRE);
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

} // namespace ocelot
