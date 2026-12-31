/*
 * Ocelot Wave 2 (`OCSY` 1.0) Plane 1: SPLIT-HAAR-BCH3-G12/G24 Structures & Baseline GF(2^48)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef OCELOT_INTERNAL_SYNC_PLANE1_HPP
#define OCELOT_INTERNAL_SYNC_PLANE1_HPP

#include "ocelot_sync_wire.hpp"

namespace ocelot {

/* 32-byte Plane-1 leaf record used during sketch ingestion (`2 * 32,768 * 32 B = 2.0 MiB`) */
struct alignas(32) SyncP1LeafNode {
    uint64_t s1_t;
    uint64_t s3;
    uint64_t s5;
    uint64_t chk3;
};
static_assert(sizeof(SyncP1LeafNode) == 32u, "SyncP1LeafNode must be 32 bytes");

/* 32-byte Plane-1 decoder cell (`J` overlay: `2 * (S + 2) * 32 B`) */
struct alignas(32) SyncPlane1Cell {
    uint64_t r_s1_t;
    uint64_t r_s3;
    uint64_t r_s5     : 48;
    uint64_t r_parity : 1;
    uint64_t r_chk    : 3;
    uint64_t is_split : 1;
    uint64_t frozen   : 1;
    uint64_t in_q     : 1;
    uint64_t in_q3    : 1;
    uint64_t pad_bits : 8;
    int32_t  ev_tok;     /* generational event token ((gen << 22) | idx), or -1 */
    int32_t  item_head;  /* head index in SoA peeled-item list, or -1 */
};
static_assert(sizeof(SyncPlane1Cell) == 32u, "SyncPlane1Cell must be 32 bytes");

/* 20-byte generational peel event (`J` overlay: `(D + 64) * 20 B`, free-list recycled!) */
struct SyncPeelEvent {
    uint32_t cell_or_next; /* cell index when alive == 1; next free event index when alive == 0 */
    int32_t  item_ids[3];
    uint8_t  tree;
    uint8_t  deg;
    uint8_t  alive;
    uint8_t  gen;          /* 1..127 wrapping generation counter (prevents stale cell.ev_tok aliasing!) */
};
static_assert(sizeof(SyncPeelEvent) == 20u, "SyncPeelEvent must be 20 bytes");

/* Plane-1 incremental JTC decoder state (`J` overlay pointers live in `SyncDecoder`) */
struct SyncPlane1State {
    uint32_t        max_nodes_per_tree; /* S + 2 */
    uint32_t        max_cap_items;      /* D + 64 */
    uint32_t        q_cap;              /* 2 * (S + 2) */

    SyncPlane1Cell* cells[2];
    uint32_t*       q_buf;              /* [q_cap] circular FIFO */
    uint32_t*       q_deg3;             /* [q_cap] LIFO deferred odd stack */
    SyncPeelEvent*  events;             /* [D + 64] */

    /* 28-byte SoA peeled items (`(8 + 8 + 4 + 4 + 4) * (D + 64)`) */
    uint64_t*       item_u48_meta;      /* bits 0..47: u48, bits 48..50: chk3, bit 51: alive */
    uint64_t*       item_ut;            /* bits 0..47: pi1(u48) */
    int32_t*        item_ev_tok;        /* generational event token */
    int32_t*        item_next0;         /* next_in_cell[0] (or free list link) */
    int32_t*        item_next1;         /* next_in_cell[1] */

    uint32_t        splits_rx[2];
    uint64_t        w_head_S[24];
    uint64_t        r_head_S[24];
    uint32_t        head_moments_rx;
    uint8_t         w_root_parity;
    uint8_t         w_root_chk3;
    uint8_t         r_root_parity;
    uint8_t         r_root_chk3;
    uint8_t         root_init_done;
    uint8_t         head_hi_dirty;
    uint8_t         pad0[2];

    uint32_t        num_events_bump;
    int32_t         free_event_head;
    uint32_t        num_items_bump;
    int32_t         free_item_head;
    uint32_t        live_item_count;
    uint32_t        active_nonzero_leaves;
    uint32_t        rollbacks_used;
    uint32_t        max_rollbacks;

    uint32_t        q_head;
    uint32_t        q_tail;
    uint32_t        q_count;
    uint32_t        q_deg3_len;

    uint32_t        out_count;
    uint32_t        last_try_hm;
    uint32_t        last_try_splits;
    uint32_t        last_try_rb;
};

/* Pure baseline GPR GF(2^48) (`0x2D`) & BCH functions (`src/core/ocelot_sync_bch.cpp`) */
uint64_t sync_core_gf48_mul(uint64_t a, uint64_t b) noexcept;
uint64_t sync_core_gf48_sqr(uint64_t a) noexcept;
uint64_t sync_core_gf48_inv(uint64_t a) noexcept;
uint64_t sync_core_gf48_pow(uint64_t a, uint64_t e) noexcept;
uint64_t sync_core_bitrev48(uint64_t x) noexcept;
uint64_t sync_core_pi1(uint64_t u48) noexcept;
uint64_t sync_core_pi1_inv(uint64_t ut) noexcept;
bool     sync_core_solve_quad_unit(uint64_t c, uint64_t& z_out) noexcept;
bool     sync_core_solve_bch3_cell(
    uint8_t parity,
    uint64_t S1,
    uint64_t S3,
    uint64_t S5,
    uint64_t out_roots[3],
    uint8_t& out_deg) noexcept;
/* Per-call caller-arena scratch for degree 5..24 GF(2^48) Frobenius splitting (6,912 B, 0 stack tables) */
using SyncBchHeadScratch = uint8_t[48][24][6];

bool     sync_core_solve_bch_head(
    const uint64_t* S_odd,
    uint32_t num_odd_moments,
    uint8_t parity,
    uint32_t max_t,
    uint64_t* out_roots,
    uint32_t& out_count,
    SyncBchHeadScratch& xpow_scratch) noexcept;

} // namespace ocelot

#endif /* OCELOT_INTERNAL_SYNC_PLANE1_HPP */
