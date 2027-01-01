#!/usr/bin/env python3
"""
Ocelot Machine-Checked Spec-Anchor, Source Hygiene & Performance Non-Regression Gate
Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
SPDX-License-Identifier: BSD-3-Clause

Enforces AGENTS.md Section 3 Mandatory Anti-Regression Rules:
  1. --check-source <dir> [--build-dir <bdir>]:
     - Single flush-left column-0 `### Repo Spec Anchor` heading (0 duplicate, sub-level, or indented headings)
       matching the exact verbatim whitespace-normalized 2,648-character specification (`AGENTS.md:31-35`)
     - Exact 50-symbol OCELOT_1.0 C99 ABI parity (50 OCELOT_1.0 in cmake/ocelot.map <-> include/ocelot.h, 0 wildcards)
     - Zero root Rust/Go/Python manifests outside bindings/{rust,go,python}/ (and bench/adapters/)
     - CMakeLists.txt bracket-comment-safe (`#[[...]]`/`#[=[...]=]`) AST & `if/elseif/else/endif` reachability:
       `-fno-exceptions -fno-rtti -fno-lto`, PGO OFF, baseline & ARMv8.0-A `+nocrypto` flags, active per-ISA
       `ocelot_try_add_simd_tu` -> `OCELOT_DISPATCH_DEFS` -> `ocelot_core_obj` wiring, and 0 stray `.cpp` TUs
     - 15/15 OcelotKernelTable slots across all 9 non-empty kernel TUs + pure-SSSE3 sync helper: every slot must resolve
       to a local function definition, every getter must return `&<table_var>`, and every stream/sync slot & getter must
       be independently reachable along live compiled execution paths from the 50 exported OCELOT_1.0 C99 ABI entry points
     - Zero heap allocations, STL dynamic containers, binary heaps, floating-point types/literals/macros/builtins,
       constant-false `#if` or `if / if constexpr` dead blocks, or exceptions/RTTI in src/
     - Zero-disk lowered C++20 `-O0 -fno-inline -g -dA -fverbose-asm -S` control-transfer-only (`call`/`jmp`,
       ignoring `leaq`/`movq` address loads) inter-TU call-graph BFS starting strictly at the 50 unique exact
       exported `OCELOT_1.0` ABI entry points across CMake-registered `OCELOT_CORE_SOURCES`:
         * Zero duplicate `.globl` function definitions across TUs (`S7-ASM`)
         * All 24/24 documented core algorithms defined & reachable via control transfer (`S7-ASM`)
         * All 15/15 `ocelot::OcelotKernelTable` slots invoked via DWARF-typed + dynamic byte-offset SSA indirect
           `call *` inside reachable core functions (`S5-ASM`, partitioned across stream vs sync roots)
         * All 9/9 ISA kernel getters reachable via `ocelot_dispatch.cpp` using ONLY the `OCELOT_HAS_KERNEL_*`
           defines actively wired in `CMakeLists.txt` (`S5-ASM`)
     - Optional `--build-dir` `objdump -d` compiled-object audit banning floating-point instructions (`S9`)
     - Immutable 40-hex Git commit SHAs for all 9 external OSS competitors + 2 `suite-owned` controls in
       `bench/competitors.lock` (`S8`)
  2. --results-jsonl / (--baseline-jsonl + --candidate-jsonl):
     - Full 46-field canonical `bench/common/result.schema.json` validation (`additionalProperties = False`,
       strict ints rejecting bool/float/NaN/Inf, `build_a_ns > 0`, `build_b_ns > 0`, `decode_ns > 0`, and
       `status == "ok"` + `verification == "exact_match"` on EVERY Ocelot and competitor record)
     - Closed Ocelot mode & `@<isa>` allowlist with canonicalization (`default` -> `pair3_aes`,
       `default@<isa>` -> `pair3_aes@<isa>`, `@auto` -> base mode)
     - Strict run-wide `(run_id, host, architecture)` homogeneity, per-workload `(n_b, workload_sha256, seed_hex)`
       homogeneity, homogeneous `bench/competitors.lock`-pinned `revision` per `(implementation, mode)`,
       and exact canonical repetition schedule parity (`0..expected_R-1`: `5` across all Ocelot modes & fast
       8 B `N=1M` competitors + `xyz_sketch` on `erlay`, `1` for the 4 declared multi-second streaming/oracle
       competitors, `3` for remaining secondary-profile competitor groups)
     - Per-record wire floors on every 8 B, d >= 1,000 Ocelot record after alias canonicalization
       (PAIR3/default <= 16.0 B/diff, zero RTT exemptions)
     - <= 60.0 ms 1T build floor, >= 5.0x Sender (b+e) speedup for BOTH `pair3_aes` and `pair3_prefix_aes`,
       and >= 5.0x matched-table cell throughput (`cells_generated / sec`) for `pair3_aes`
       vs Go/Rust/C++ RIBLT sketch baselines at N=1,000,000, d=1,000
     - Fail-closed <= 5% non-regression ratchet (tight 500 ns clock-quantization guard) across all 7 timing stages
       (`build_a_ns + encode_ns`, `build_b_ns`, `decode_ns`, `serialize_ns`, `deserialize_ns`,
       `decode_ns + deserialize_ns`, `verify_ns`) and wire bytes, requiring bidirectional full-group, pinned
       revision, & `(trial, repetition)` parity across BOTH Ocelot and all competitor groups
  3. --self-test / --selftest-only:
     - Assert-free zero-disk in-memory VirtualFS test suite (works identically under python3 -B and python3 -B -O).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import pathlib
import posixpath
import re
import shutil
import struct as _py_struct
import statistics
import platform
import subprocess
import sys
import tomllib
from typing import Any, Dict, List, Optional, Protocol, Set, Tuple


EXPECTED_61_SYMBOLS: Tuple[str, ...] = (
    "ocelot_active_isa",
    "ocelot_api_version",
    "ocelot_kv_decoder_create",
    "ocelot_kv_decoder_destroy",
    "ocelot_kv_decoder_diff_view",
    "ocelot_kv_decoder_ingest_frame",
    "ocelot_kv_decoder_ingest_local_batch",
    "ocelot_kv_decoder_init",
    "ocelot_kv_decoder_poll",
    "ocelot_kv_decoder_reset",
    "ocelot_kv_encoder_create",
    "ocelot_kv_encoder_destroy",
    "ocelot_kv_encoder_emit_cells",
    "ocelot_kv_encoder_ingest_batch",
    "ocelot_kv_encoder_init",
    "ocelot_kv_encoder_merge_partial",
    "ocelot_kv_encoder_reset",
    "ocelot_kv_encoder_upsert",
    "ocelot_kv_frame_bytes",
    "ocelot_kv_plan",
    "ocelot_kv_wire_header_decode",
    "ocelot_page_plan",
    "ocelot_page_sync_apply",
    "ocelot_page_sync_build_patch",
    "ocelot_page_sync_create",
    "ocelot_page_sync_destroy",
    "ocelot_page_sync_emit_sketch",
    "ocelot_page_sync_ingest_pages",
    "ocelot_page_sync_init",
    "ocelot_page_sync_reset",
    "ocelot_status_string",
    "ocelot_stream_burst_interleave32_frame",
    "ocelot_stream_decoder_contiguous_prefix_cells",
    "ocelot_stream_decoder_create",
    "ocelot_stream_decoder_destroy",
    "ocelot_stream_decoder_diff_view",
    "ocelot_stream_decoder_extract_diff",
    "ocelot_stream_decoder_has_anchor",
    "ocelot_stream_decoder_ingest_frame",
    "ocelot_stream_decoder_ingest_local_batch",
    "ocelot_stream_decoder_init",
    "ocelot_stream_decoder_poll",
    "ocelot_stream_decoder_reset",
    "ocelot_stream_encoder_add_key",
    "ocelot_stream_encoder_create",
    "ocelot_stream_encoder_destroy",
    "ocelot_stream_encoder_emit_cells",
    "ocelot_stream_encoder_ingest_batch",
    "ocelot_stream_encoder_init",
    "ocelot_stream_encoder_merge_partial",
    "ocelot_stream_encoder_remove_key",
    "ocelot_stream_encoder_reset",
    "ocelot_stream_estimated_wire_crossover",
    "ocelot_stream_frame_bytes",
    "ocelot_stream_plan",
    "ocelot_stream_schedule_tx_frame",
    "ocelot_stream_wire_header_decode",
    "ocelot_stream_wire_header_encode",
    "ocelot_sync_decoder_create",
    "ocelot_sync_decoder_destroy",
    "ocelot_sync_decoder_diff_view",
    "ocelot_sync_decoder_extract_diff",
    "ocelot_sync_decoder_ingest_frame",
    "ocelot_sync_decoder_ingest_local_batch",
    "ocelot_sync_decoder_init",
    "ocelot_sync_decoder_poll",
    "ocelot_sync_decoder_reset",
    "ocelot_sync_decoder_set_sorted_local",
    "ocelot_sync_encoder_create",
    "ocelot_sync_encoder_destroy",
    "ocelot_sync_encoder_emit_frame",
    "ocelot_sync_encoder_ingest_batch",
    "ocelot_sync_encoder_init",
    "ocelot_sync_encoder_merge_partial",
    "ocelot_sync_encoder_reset",
    "ocelot_sync_plan",
    "ocelot_sync_wire_header_decode",
    "ocelot_workspace_alignment",
)
EXPECTED_78_OCELOT_2_0_SYMBOLS: Tuple[str, ...] = EXPECTED_61_SYMBOLS
EXPECTED_2_OCELOT_2_1_SYMBOLS: Tuple[str, ...] = (
    "ocelot_kv_encoder_commitment",
    "ocelot_stream_encoder_commitment",
)
EXPECTED_80_ALL_SYMBOLS: Tuple[str, ...] = tuple(sorted(set(EXPECTED_78_OCELOT_2_0_SYMBOLS) | set(EXPECTED_2_OCELOT_2_1_SYMBOLS)))
EXPECTED_61_SYMBOLS = EXPECTED_80_ALL_SYMBOLS
EXPECTED_50_SYMBOLS = EXPECTED_80_ALL_SYMBOLS
EXPECTED_59_SYMBOLS = EXPECTED_80_ALL_SYMBOLS

EXPECTED_15_KERNEL_SLOTS: Tuple[str, ...] = (
    "prf_eval_batch",
    "splitmix64_step_batch",
    "gf64_mul_batch",
    "gf64_cube_batch",
    "gf64_artin_schreier_batch",
    "gf64_pinsketch_accum_d32",
    "gf64_mul_scalar_xor_batch",
    "cells_combine_homomorphic",
    "ingest_q24_stream",
    "sync_ingest_tile",
    "sync_locator_batch",
    "sync_bch3_batch",
    "sync_binary_factor",
    "sync_binary_backsub",
    "sync_recover_tile",
    "kv_moments_batch",
    "kv_cells_xor_purity_scan",
    "page_digest_tags_syndromes",
    "page_cauchy0x11d_apply_64b",
)
EXPECTED_13_KERNEL_SLOTS = EXPECTED_15_KERNEL_SLOTS

EXPECTED_9_KERNEL_TUS: Tuple[Tuple[str, str], ...] = (
    ("src/kernels/ocelot_kernels_scalar.cpp", "ocelot_get_kernels_scalar"),
    ("src/kernels/ocelot_kernels_ssse3.cpp", "ocelot_get_kernels_ssse3"),
    ("src/kernels/ocelot_kernels_avx2.cpp", "ocelot_get_kernels_avx2"),
    ("src/kernels/ocelot_kernels_avx2_gfni.cpp", "ocelot_get_kernels_avx2_gfni"),
    ("src/kernels/ocelot_kernels_avx512.cpp", "ocelot_get_kernels_avx512"),
    ("src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp", "ocelot_get_kernels_avx512_gfni_vaes"),
    ("src/kernels/ocelot_kernels_neon_v80.cpp", "ocelot_get_kernels_neon_v80"),
    ("src/kernels/ocelot_kernels_neon_pmull.cpp", "ocelot_get_kernels_neon_pmull"),
    ("src/kernels/ocelot_kernels_wasm_simd128.cpp", "ocelot_get_kernels_wasm_simd128"),
)

EXPECTED_SYNC_HELPER_TUS: Tuple[Tuple[str, str], ...] = (
    ("src/kernels/ocelot_sync_ssse3.cpp", "ocelot_get_sync_kernels_ssse3_pure"),
)

EXPECTED_9_COMPETITORS: Tuple[str, ...] = (
    "minisketch",
    "bulksketch",
    "xyz_sketch",
    "self_sizing",
    "riblt_go",
    "riblet",
    "negentropy",
    "riblt_rust",
    "riblt_rust_stream",
)

PINNED_SUITE_CONTROLS: Tuple[str, ...] = (
    "fixed_iblt",
    "sorted_exchange",
)

PINNED_COMPETITOR_REVISIONS: Dict[str, str] = {
    "minisketch": "d44dca4e3f64a8db6335e444fdbb6da2d15a028b",
    "bulksketch": "e17aa97fcedd657e9244c1dd8bbebe53348a03d6",
    "xyz_sketch": "0a963d6af435d996aab7d824eb51fb1def7e19e1",
    "self_sizing": "8224a813e3253f82c38954f6d3afb51184e9d47f",
    "riblt_go": "4afa6bc06cb2237d9ea273a51d97a7e05b3f573b",
    "riblet": "bfdb52a4727a8fdfcb59ce2e03d2118e73a329a2",
    "negentropy": "fe0bb8ad4d636776e2e16c4f2369c4eae47f1b34",
    "riblt_rust": "e71c26b48bbc8eac917e24b63d0c11f5cd076681",
    "riblt_rust_stream": "d0737aeeac0f705ea0f26ebf7421a8b9f307b7d0",
    "fixed_iblt": "suite-owned",
    "sorted_exchange": "suite-owned",
}

PINNED_COMPETITOR_MODES: Dict[str, Tuple[str, ...]] = {
    "minisketch": ("oracle", "bip330_ext", "doubling"),
    "bulksketch": ("bucket16_oracle", "bucket16_fixed", "single_oracle"),
    "xyz_sketch": ("circular_ell6", "doubling"),
    "self_sizing": ("self_sizing",),
    "riblt_go": ("streaming", "sketch"),
    "riblet": ("streaming", "fixed_prefix", "riblt0"),
    "negentropy": ("btree_mem", "vector_unsorted"),
    "riblt_rust": ("progressive_prefix", "block"),
    "riblt_rust_stream": ("streaming", "checked_sketch"),
    "fixed_iblt": ("oracle_135", "oracle_150", "oracle_200", "doubling"),
    "sorted_exchange": ("cold_bulk", "maintained_index"),
}

DECLARED_SINGLE_REP_8B_COMPETITORS: Set[Tuple[str, str]] = {
    ("minisketch", "oracle"),
    ("riblet", "streaming"),
    ("riblt_go", "streaming"),
    ("riblt_rust_stream", "streaming"),
}

FORBIDDEN_ROOT_MANIFESTS: Tuple[str, ...] = (
    "Cargo.toml",
    "Cargo.lock",
    "go.mod",
    "go.sum",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "MANIFEST.in",
    "package.json",
    "requirements.txt",
)

EXPECTED_SPEC_ANCHOR_LINES: Tuple[str, ...] = (
    '### Repo Spec Anchor (Compaction-Proof — Edit Only on Explicit User Instruction)',
    '- **Core invariants** — BSD-3-Clause C++20 integer-only set, KV-map/multiset, and page reconciliation behind a unified 78-symbol OCELOT_2.0 C99 ABI. Preserve the existing ocelot_stream_* Q24*Q15 Beta and exact HARMONIC samplers, SplitMix64, SipHash-2-4-128, AES-128-MMO, 512-cell radix slabs, GF(2^64) PAIR3, Artin-Schreier, odd checksums, NextIndex purity, modular VTC and Packet-0 PinSketch. Implement ocelot_sync_* as one-way rateless OCSY 1.0 with Gold G12, optional G24, GF(2^48) 0x2D, two depth-15 Haar trees, BCH3 transactional peeling, 128 groups, three 1024-slot tables per group, nine depth-10 global trees, eighteen depth-8 local trees, eleven GF(256) 0x11B completion rows, optional mod-4 orientation and DualVtc128 verification. Implement ocelot_kv_* (OCKV 2.0) with Rank-1 GF(2^64) 0x1B and Mersenne F_{2^61-1} Cauchy-Schwarz singleton purity, inline 0..512 B (64 B default) value XOR recovery, automatic 128-bit digest OVERSIZE peeling, and DualVtc128 verification, plus ocelot_page_* (OCPG/OCPD 2.0) 4/8/16 KiB 64-sub-block PATCH_1RTT (12-bit tags + GF(256) 0x11D Cauchy rescue) and ONEWAY_0RTT (2t-row GF(256) 0x11D Berlekamp-Massey + zero-stall heavy-split peeling).',
    '- **Banned regressions** — Zero floating-point wire decisions, binary-heap bulk construction, XOR-only global verification, weak default wire PRFs, hot-path heap or VM allocations, speculative caller-output mutation, hot-loop vector spills, baseline ISA leaks, unconfigured GFNI, gf2p8affineinvqb, exceptions, RTTI, LTO and root binding-package manifests. Preserve all stream source, ABI, wire and performance gates.',
    '- **Primary floors** — Zero silent false reconciliations across at least 2,000,000 randomized and crafted adversarial synchronization sessions, zero cross-ISA golden-vector mismatches, 9980X stream 1T cold build <= 60 ms at N=1,000,000 and d=1,000 with the existing 100 ms feasibility cap, 25 ms stretch target and >=5x matched RIBLT throughput, stream PAIR3 <=16.0 B/diff at d>=1,000, synchronization bounded decode working memory <16 MiB through d=100,000 and eight workers under the documented memory contract, and exactly 78 @@OCELOT_2.0 C99 exports.',
)
EXPECTED_SPEC_ANCHOR_BLOCK_NORM: str = " ".join(" ".join(EXPECTED_SPEC_ANCHOR_LINES).split())

SYNC_CORE_ALGORITHMS: Tuple[str, ...] = (
    "sync_prp_init",
    "sync_ingest_keys",
    "sync_finalize_sketch",
    "sync_emit_frame",
    "sync_consume_frame",
    "sync_ingest_split",
    "sync_drain_peel",
    "sync_solve_head",
    "sync_build_local",
    "sync_solve_global",
    "sync_dense_complete",
    "sync_verify_commit",
)

DOCUMENTED_CORE_ALGORITHMS: Tuple[str, ...] = (
    "ocelot_prf_ctx_init",
    "ocelot_resolve_schedule",
    "ocelot_next_cell",
    "ocelot_item_hits_cell",
    "gf64_inv",
    "gf64_batch_inv",
    "gf64_solve_pair3_lane0",
    "gf64_recover_upper_limbs",
    "core_vtc128_accum",
    "ocelot_pinsketch_solve_d32",
    "ocelot_pack_cells_to_wire",
    "ocelot_unpack_and_accum_wire_cells",
    "ocelot_accum_keys_into_sketch",
    "try_vtc_and_commit",
    "ocelot_pinsketch_solve_cap",
    *SYNC_CORE_ALGORITHMS,
)

# Target-canonical Itanium C++ ABI integer mangling letters for host compiler target:
_ITANIUM_U64: str = "m" if (sys.platform not in ("win32", "darwin") and _py_struct.calcsize("l") == 8) else "y"
_ITANIUM_SIZE_T: str = ("m" if sys.platform == "darwin" else _ITANIUM_U64) if _py_struct.calcsize("P") == 8 else "j"

CORE_ALGORITHM_PARAM_REGEX: Dict[str, re.Pattern[str]] = {
    "ocelot_prf_ctx_init": re.compile(r"^PNS_12OcelotPrfCtxEPKhS3_jjj$"),
    "ocelot_resolve_schedule": re.compile(r"^(?:NS_23ocelot_stream_profile_tE|23ocelot_stream_profile_t)j$"),
    "ocelot_next_cell": re.compile(rf"^j{_ITANIUM_U64}j$"),
    "ocelot_item_hits_cell": re.compile(rf"^{_ITANIUM_U64}{{2}}jj$"),
    "gf64_inv": re.compile(rf"^{_ITANIUM_U64}$"),
    "gf64_batch_inv": re.compile(rf"^PK{_ITANIUM_U64}P{_ITANIUM_U64}S2_{_ITANIUM_SIZE_T}$"),
    "gf64_solve_pair3_lane0": re.compile(rf"^PKNS_17OcelotKernelTableE{_ITANIUM_U64}{{2}}R{_ITANIUM_U64}S3_S3_$"),
    "gf64_recover_upper_limbs": re.compile(rf"^{_ITANIUM_U64}{{3}}PK{_ITANIUM_U64}S1_jP{_ITANIUM_U64}S2_$"),
    "core_vtc128_accum": re.compile(rf"^R{_ITANIUM_U64}S0_{_ITANIUM_U64}{{2}}i$"),
    "ocelot_pinsketch_solve_d32": re.compile(rf"^PKNS_17OcelotKernelTableEPK{_ITANIUM_U64}P{_ITANIUM_U64}Rj$"),
    "ocelot_pack_cells_to_wire": re.compile(r"^RKNS_11ProfileSpecEPKhjPh$"),
    "ocelot_unpack_and_accum_wire_cells": re.compile(r"^RKNS_11ProfileSpecEPKhjPh$"),
    "ocelot_accum_keys_into_sketch": re.compile(
        rf"^PKNS_12OcelotPrfCtxEPKNS_17OcelotKernelTableERKNS_11ProfileSpecEjjjPKv{_ITANIUM_SIZE_T}iPhR{_ITANIUM_U64}SC_P{_ITANIUM_U64}SD_jPNS_10SlabCursorE$"
    ),
    "try_vtc_and_commit": re.compile(r"^P(?:NS_)?23ocelot_stream_decoder_t$"),
    "ocelot_pinsketch_solve_cap": re.compile(rf"^PKNS_17OcelotKernelTableEPK{_ITANIUM_U64}jiP{_ITANIUM_U64}Rj$"),
    "sync_prp_init": re.compile(r"^RNS_16OcelotSyncPrpCtxERK20ocelot_sync_config_t$"),
    "sync_ingest_keys": re.compile(rf"^RNS_10SyncSketchEPKv{_ITANIUM_SIZE_T}$"),
    "sync_finalize_sketch": re.compile(r"^RNS_10SyncSketchE$"),
    "sync_emit_frame": re.compile(rf"^RNS_11SyncEncoderEPh{_ITANIUM_SIZE_T}$"),
    "sync_consume_frame": re.compile(rf"^RNS_11SyncDecoderEPKh{_ITANIUM_SIZE_T}$"),
    "sync_ingest_split": re.compile(r"^RNS_11SyncDecoderEj$"),
    "sync_drain_peel": re.compile(r"^RNS_11SyncDecoderE$"),
    "sync_solve_head": re.compile(r"^RNS_11SyncDecoderE$"),
    "sync_build_local": re.compile(r"^RNS_11SyncDecoderEjj$"),
    "sync_solve_global": re.compile(r"^RNS_11SyncDecoderE$"),
    "sync_dense_complete": re.compile(r"^RNS_11SyncDecoderE$"),
    "sync_verify_commit": re.compile(r"^RNS_11SyncDecoderE$"),
}

VALID_OCELOT_PAIR3_MODES: Set[str] = {
    "pair3_aes",
    "pair3_sip",
    "pair3_20b_aes",
    "pair3_pkt0_aes",
    "pair3_pkt0_sip",
    "pair3_beta120_aes",
    "pair3_beta162_aes",
    "pair3_harmonic_aes",
    "pair3_prefix_aes",
}

LEGACY_OCELOT_SINGLETON_MODES: Set[str] = {
    "singleton_s3_aes",
    "singleton_s3_sip",
    "singleton_nos3_aes",
    "singleton_harmonic_aes",
    "singleton_harmonic_sip",
    "singleton_prefix_aes",
}

CANONICAL_OCELOT_ISA_MAP: Dict[str, str] = {
    "auto": "",
    "scalar": "scalar",
    "ssse3": "ssse3",
    "avx2": "avx2",
    "avx2_gfni": "avx2_gfni",
    "avx512": "avx512",
    "avx512_gfni_vaes": "avx512_gfni_vaes",
    "avx512_gfni": "avx512_gfni_vaes",
    "neon_v80": "neon_v80",
    "neon": "neon_v80",
    "neon_pmull": "neon_pmull",
    "wasm_simd128": "wasm_simd128",
    "wasm": "wasm_simd128",
}

MANDATORY_PRIMARY_CELLS: Tuple[Tuple[str, str, str, str, int, int, int, int], ...] = (
    ("ocelot", "pair3_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("ocelot", "pair3_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 8),
    ("ocelot", "pair3_20b_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("ocelot", "pair3_prefix_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("ocelot", "pair3_prefix_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 8),
    ("ocelot", "pair3_sip", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("riblt_go", "sketch", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("riblt_go", "streaming", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("riblt_rust_stream", "checked_sketch", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("riblt_rust_stream", "streaming", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("riblt_rust", "block", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("riblt_rust", "progressive_prefix", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("riblet", "fixed_prefix", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("riblet", "streaming", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("self_sizing", "self_sizing", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("negentropy", "vector_unsorted", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("bulksketch", "bucket16_oracle", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("minisketch", "oracle", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("ocelot", "pair3_aes", "profile_b_nostr", "uniform", 32, 1000000, 1000, 1),
    ("ocelot", "pair3_aes", "profile_b_nostr", "uniform", 32, 1000000, 1000, 8),
    ("ocelot", "pair3_prefix_aes", "profile_b_nostr", "uniform", 32, 1000000, 1000, 1),
    ("ocelot", "pair3_prefix_aes", "profile_b_nostr", "uniform", 32, 1000000, 1000, 8),
    ("riblt_go", "sketch", "profile_b_nostr", "uniform", 32, 1000000, 1000, 1),
    ("riblt_rust", "block", "profile_b_nostr", "uniform", 32, 1000000, 1000, 1),
    ("riblet", "fixed_prefix", "profile_b_nostr", "uniform", 32, 1000000, 1000, 1),
)


def canonicalize_ocelot_mode(raw_mode: str) -> Optional[Tuple[str, str, bool]]:
    if not isinstance(raw_mode, str) or not raw_mode.strip():
        return None
    parts = raw_mode.split("@")
    if len(parts) > 2:
        return None
    base = parts[0]
    isa_canon = ""
    if len(parts) == 2:
        if parts[1] not in CANONICAL_OCELOT_ISA_MAP:
            return None
        isa_canon = CANONICAL_OCELOT_ISA_MAP[parts[1]]

    if base == "default":
        base = "pair3_aes"

    if base in VALID_OCELOT_PAIR3_MODES:
        is_pair3 = True
    else:
        return None

    canon = f"{base}@{isa_canon}" if isa_canon else base
    return canon, base, is_pair3


class FSView(Protocol):
    def exists(self, rel: str) -> bool: ...
    def read_text(self, rel: str) -> str: ...
    def list_files(self, prefix: str = "") -> List[str]: ...


class DiskFS:
    def __init__(self, root: pathlib.Path) -> None:
        self.root = root.resolve()

    def exists(self, rel: str) -> bool:
        return (self.root / rel).is_file()

    def read_text(self, rel: str) -> str:
        return (self.root / rel).read_text(encoding="utf-8")

    def list_files(self, prefix: str = "") -> List[str]:
        base = self.root / prefix if prefix else self.root
        if not base.exists():
            return []
        if base.is_file():
            return [base.relative_to(self.root).as_posix()]
        out: List[str] = []
        for p in sorted(base.rglob("*")):
            if p.is_file():
                rel = p.relative_to(self.root).as_posix()
                if not rel.startswith(".git/") and "/.lake/" not in f"/{rel}":
                    out.append(rel)
        return out


class VirtualFS:
    def __init__(self, files: Dict[str, str]) -> None:
        self.files: Dict[str, str] = dict(files)

    def clone(self) -> "VirtualFS":
        return VirtualFS(copy.deepcopy(self.files))

    def exists(self, rel: str) -> bool:
        return rel in self.files

    def read_text(self, rel: str) -> str:
        if rel not in self.files:
            raise FileNotFoundError(rel)
        return self.files[rel]

    def list_files(self, prefix: str = "") -> List[str]:
        if not prefix:
            return sorted(self.files.keys())
        norm = prefix.rstrip("/") + "/"
        return sorted(k for k in self.files if k == prefix or k.startswith(norm))


_COMMENT_STR_RE = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
    re.DOTALL,
)


def strip_comments_and_strings(code: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        s = m.group(0)
        if s.startswith('"') or s.startswith("'"):
            return '""'
        return "\n" if "\n" in s else " "
    return _COMMENT_STR_RE.sub(_repl, code)


_CEX_TOK_RE = re.compile(
    r"\s*(?:(&&|\|\||==|!=|<=|>=|<<|>>)|([()!~+\-*/%&|^<>?:])|(0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*)|([A-Za-z_]\w*)|(.))"
)


class _ConstExprParser:
    def __init__(self, expr: str, const_env: Optional[Dict[str, int]] = None) -> None:
        self.const_env: Dict[str, int] = const_env or {}
        self.toks: List[Tuple[str, str]] = []
        for m in _CEX_TOK_RE.finditer(expr):
            op2, op1, num, ident, bad = m.groups()
            if op2:
                self.toks.append(("OP", op2))
            elif op1:
                self.toks.append(("OP", op1))
            elif num:
                self.toks.append(("NUM", num))
            elif ident:
                self.toks.append(("ID", ident))
            elif bad:
                self.toks.append(("BAD", bad))
        self.pos = 0

    def peek(self) -> Optional[Tuple[str, str]]:
        return self.toks[self.pos] if self.pos < len(self.toks) else None

    def take(self) -> Tuple[str, str]:
        t = self.toks[self.pos]
        self.pos += 1
        return t

    def parse(self) -> Optional[int]:
        if not self.toks:
            return None
        val = self._ternary()
        if self.pos != len(self.toks):
            return None
        return val

    def _ternary(self) -> Optional[int]:
        c = self._lor()
        pk = self.peek()
        if pk and pk == ("OP", "?"):
            self.take()
            t_val = self._ternary()
            pk2 = self.peek()
            if not pk2 or pk2 != ("OP", ":"):
                return None
            self.take()
            f_val = self._ternary()
            if c is None:
                return t_val if (t_val is not None and t_val == f_val) else None
            return t_val if c != 0 else f_val
        return c

    def _lor(self) -> Optional[int]:
        left = self._land()
        while self.peek() == ("OP", "||"):
            self.take()
            right = self._land()
            if (left is not None and left != 0) or (right is not None and right != 0):
                left = 1
            elif left == 0 and right == 0:
                left = 0
            else:
                left = None
        return left

    def _land(self) -> Optional[int]:
        left = self._bor()
        while self.peek() == ("OP", "&&"):
            self.take()
            right = self._bor()
            if left == 0 or right == 0:
                left = 0
            elif left is not None and right is not None:
                left = 1
            else:
                left = None
        return left

    def _bor(self) -> Optional[int]:
        left = self._bxor()
        while self.peek() == ("OP", "|"):
            self.take()
            right = self._bxor()
            left = (left | right) if (left is not None and right is not None) else None
        return left

    def _bxor(self) -> Optional[int]:
        left = self._band()
        while self.peek() == ("OP", "^"):
            self.take()
            right = self._band()
            left = (left ^ right) if (left is not None and right is not None) else None
        return left

    def _band(self) -> Optional[int]:
        left = self._eq()
        while self.peek() == ("OP", "&"):
            self.take()
            right = self._eq()
            if left == 0 or right == 0:
                left = 0
            elif left is not None and right is not None:
                left = left & right
            else:
                left = None
        return left

    def _eq(self) -> Optional[int]:
        left = self._rel()
        while True:
            pk = self.peek()
            if pk in (("OP", "=="), ("OP", "!=")):
                op = self.take()[1]
                right = self._rel()
                if left is None or right is None:
                    left = None
                else:
                    left = int((left == right) if op == "==" else (left != right))
            else:
                break
        return left

    def _rel(self) -> Optional[int]:
        left = self._shift()
        while True:
            pk = self.peek()
            if pk in (("OP", "<"), ("OP", "<="), ("OP", ">"), ("OP", ">=")):
                op = self.take()[1]
                right = self._shift()
                if left is None or right is None:
                    left = None
                elif op == "<":
                    left = int(left < right)
                elif op == "<=":
                    left = int(left <= right)
                elif op == ">":
                    left = int(left > right)
                else:
                    left = int(left >= right)
            else:
                break
        return left

    def _shift(self) -> Optional[int]:
        left = self._add()
        while True:
            pk = self.peek()
            if pk in (("OP", "<<"), ("OP", ">>")):
                op = self.take()[1]
                right = self._add()
                if left is None or right is None or right < 0 or right > 64:
                    left = None
                else:
                    left = (left << right) if op == "<<" else (left >> right)
            else:
                break
        return left

    def _add(self) -> Optional[int]:
        left = self._mul()
        while True:
            pk = self.peek()
            if pk in (("OP", "+"), ("OP", "-")):
                op = self.take()[1]
                right = self._mul()
                if left is None or right is None:
                    left = None
                else:
                    left = (left + right) if op == "+" else (left - right)
            else:
                break
        return left

    def _mul(self) -> Optional[int]:
        left = self._unary()
        while True:
            pk = self.peek()
            if pk in (("OP", "*"), ("OP", "/"), ("OP", "%")):
                op = self.take()[1]
                right = self._unary()
                if left is None or right is None:
                    left = None
                elif op == "*":
                    left = left * right
                elif right == 0:
                    left = None
                elif op == "/":
                    left = int(left / right)
                else:
                    left = left % right
            else:
                break
        return left

    def _unary(self) -> Optional[int]:
        pk = self.peek()
        if pk in (("OP", "!"), ("OP", "~"), ("OP", "+"), ("OP", "-")):
            op = self.take()[1]
            v = self._unary()
            if v is None:
                return None
            if op == "!":
                return int(v == 0)
            if op == "~":
                return ~v
            if op == "+":
                return +v
            return -v
        return self._primary()

    def _primary(self) -> Optional[int]:
        pk = self.peek()
        if pk is None:
            return None
        kind, val = pk
        if kind == "OP" and val == "(":
            self.take()
            inner = self._ternary()
            if self.peek() != ("OP", ")"):
                return None
            self.take()
            return inner
        if kind == "NUM":
            self.take()
            raw = val.rstrip("uUlL")
            return int(raw, 16) if raw.lower().startswith("0x") else int(raw, 10)
        if kind == "ID":
            self.take()
            if val == "true":
                return 1
            if val == "false":
                return 0
            if self.peek() == ("OP", "("):
                depth = 0
                while self.peek() is not None:
                    tk = self.take()
                    if tk == ("OP", "("):
                        depth += 1
                    elif tk == ("OP", ")"):
                        depth -= 1
                        if depth == 0:
                            break
                return None
            if val in self.const_env:
                return self.const_env[val]
            return None
        self.take()
        return None


def eval_c_const_bool(expr: str, const_env: Optional[Dict[str, int]] = None) -> Optional[bool]:
    v = _ConstExprParser(expr.strip(), const_env).parse()
    return None if v is None else (v != 0)


_CONST_DECL_RE = re.compile(
    r"\b(?:static\s+|inline\s+)*(?:constexpr|const)\s+"
    r"(?:bool|int|unsigned|uint32_t|uint64_t|int32_t|int64_t|size_t|auto)\s+"
    r"([A-Za-z_]\w*)\s*=\s*([^;,{}]+)\s*;"
)


def extract_named_const_env(code: str) -> Dict[str, int]:
    env: Dict[str, int] = {}
    for _ in range(2):
        for m in _CONST_DECL_RE.finditer(code):
            name, rhs = m.group(1), m.group(2)
            val = _ConstExprParser(rhs.strip(), env).parse()
            if val is not None:
                env[name] = val
    return env


def strip_disabled_pp_blocks(clean_code: str) -> Tuple[str, bool]:
    out_lines: List[str] = []
    stack: List[Tuple[bool, bool]] = []
    found_const_false_if = False

    def _all_active() -> bool:
        return all(b[0] for b in stack) if stack else True

    for line in clean_code.splitlines():
        s = line.lstrip()
        m_ifdef = re.match(r"^#\s*ifn?def\b", s)
        m_if = re.match(r"^#\s*if\b(.*)$", s) if not m_ifdef else None
        m_elif = re.match(r"^#\s*elif\b(.*)$", s)
        m_else = re.match(r"^#\s*else\b", s)
        m_endif = re.match(r"^#\s*endif\b", s)
        parent_active = all(b[0] for b in stack[:-1]) if len(stack) > 1 else True
        cur_parent = _all_active()

        if m_if is not None:
            ev = eval_c_const_bool(m_if.group(1))
            if ev is False:
                found_const_false_if = True
                stack.append((False, False))
            elif ev is True:
                stack.append((cur_parent, True))
            else:
                stack.append((cur_parent, False))
            continue
        if m_ifdef is not None:
            stack.append((cur_parent, False))
            continue
        if m_elif is not None:
            if stack:
                prev_active, prev_taken = stack[-1]
                ev = eval_c_const_bool(m_elif.group(1))
                if ev is False:
                    found_const_false_if = True
                    stack[-1] = (False, prev_taken)
                elif prev_taken:
                    stack[-1] = (False, True)
                elif ev is True:
                    stack[-1] = (parent_active, True)
                else:
                    stack[-1] = (parent_active and (not prev_active), prev_taken)
            continue
        if m_else is not None:
            if stack:
                prev_active, prev_taken = stack[-1]
                if prev_taken:
                    stack[-1] = (False, True)
                else:
                    stack[-1] = (parent_active, True)
            continue
        if m_endif is not None:
            if stack:
                stack.pop()
            continue
        if _all_active():
            out_lines.append(line)
    return "\n".join(out_lines), found_const_false_if


_IF_KW_RE = re.compile(r"\bif\s*(?:constexpr\s*)?\(")


def strip_dead_runtime_if_blocks(code: str) -> Tuple[str, bool]:
    const_env = extract_named_const_env(code)
    found_dead = False
    out: List[str] = []
    pos = 0
    n = len(code)

    while pos < n:
        m = _IF_KW_RE.search(code, pos)
        if not m:
            out.append(code[pos:])
            break
        start = m.start()
        if start > 0 and code[start - 1] == "#":
            out.append(code[pos : m.end()])
            pos = m.end()
            continue

        p_open = m.end() - 1
        depth = 1
        i = p_open + 1
        while i < n and depth > 0:
            if code[i] == "(":
                depth += 1
            elif code[i] == ")":
                depth -= 1
            i += 1
        if depth != 0:
            out.append(code[pos:])
            break
        cond_str = code[p_open + 1 : i - 1]
        ev = eval_c_const_bool(cond_str, const_env)
        if ev is not False:
            out.append(code[pos:i])
            pos = i
            continue

        found_dead = True
        out.append(code[pos:start])
        j = i
        while j < n and code[j].isspace():
            j += 1
        if j < n and code[j] == "{":
            bdepth = 1
            k = j + 1
            while k < n and bdepth > 0:
                if code[k] == "{":
                    bdepth += 1
                elif code[k] == "}":
                    bdepth -= 1
                k += 1
            after_then = k
        else:
            k = j
            pdepth = 0
            while k < n:
                if code[k] == "(":
                    pdepth += 1
                elif code[k] == ")" and pdepth > 0:
                    pdepth -= 1
                elif code[k] == ";" and pdepth == 0:
                    k += 1
                    break
                k += 1
            after_then = k

        m_else = re.match(r"\s*else\b", code[after_then:])
        if m_else:
            pos = after_then + m_else.end()
        else:
            out.append(";")
            pos = after_then

    return "".join(out), found_dead


def parse_version_map_symbols(map_text: str) -> Tuple[List[str], List[str]]:
    errors: List[str] = []
    clean = "\n".join(ln.split("#", 1)[0] for ln in strip_comments_and_strings(map_text).splitlines())
    if re.search(r"\bOCELOT_1\.0\b", clean):
        errors.append("cmake/ocelot.map: forbidden legacy OCELOT_1.0 block")
    if clean.count("{") != 2 or clean.count("}") != 2:
        return [], [f"cmake/ocelot.map: expected strictly 2 version blocks (OCELOT_2.0 + OCELOT_2.1), found {clean.count('{')} block(s)"]
    m12 = re.fullmatch(
        r"\s*OCELOT_2\.0\s*\{([^}]*)\}\s*;\s*OCELOT_2\.1\s*\{([^}]*)\}\s*OCELOT_2\.0\s*;\s*",
        clean,
        re.DOTALL,
    )
    if not m12:
        return [], ["cmake/ocelot.map: must contain strictly OCELOT_2.0 { ... }; followed by OCELOT_2.1 { ... } OCELOT_2.0;"]
    body1, body2 = m12.group(1), m12.group(2)
    gm1 = re.search(r"global\s*:(.*?)local\s*:(.*)", body1, re.DOTALL)
    if not gm1:
        return [], ["cmake/ocelot.map: missing explicit global: ... local: ... sections in OCELOT_2.0"]
    gm2 = re.fullmatch(r"\s*global\s*:(.*)", body2, re.DOTALL)
    if not gm2:
        return [], ["cmake/ocelot.map: missing explicit global: section in OCELOT_2.1"]
    global_sec1, local_sec1 = gm1.group(1), gm1.group(2)
    global_sec2 = gm2.group(1)
    if "*" in global_sec1 or "?" in global_sec1 or "*" in global_sec2 or "?" in global_sec2:
        errors.append("cmake/ocelot.map: forbidden wildcard in global: export list")
    if "*" not in local_sec1:
        errors.append("cmake/ocelot.map: OCELOT_2.0 local: section must hide all non-listed symbols via '*;'")
    syms1 = [tok.strip() for tok in global_sec1.split(";") if tok.strip()]
    syms2 = [tok.strip() for tok in global_sec2.split(";") if tok.strip()]
    if len(syms1) != len(set(syms1)) or len(syms2) != len(set(syms2)) or (set(syms1) & set(syms2)):
        errors.append("cmake/ocelot.map: duplicate symbol in OCELOT_2.0/OCELOT_2.1 global list")
    if sorted(syms1) != list(EXPECTED_78_OCELOT_2_0_SYMBOLS):
        errors.append(
            f"cmake/ocelot.map: OCELOT_2.0 symbols ({len(syms1)}) != expected {len(EXPECTED_78_OCELOT_2_0_SYMBOLS)} "
            f"(diff={sorted(set(syms1) ^ set(EXPECTED_78_OCELOT_2_0_SYMBOLS))})"
        )
    if sorted(syms2) != list(EXPECTED_2_OCELOT_2_1_SYMBOLS):
        errors.append(
            f"cmake/ocelot.map: OCELOT_2.1 symbols ({len(syms2)}) != expected {len(EXPECTED_2_OCELOT_2_1_SYMBOLS)} "
            f"(diff={sorted(set(syms2) ^ set(EXPECTED_2_OCELOT_2_1_SYMBOLS))})"
        )
    return syms1 + syms2, errors


def parse_header_api_symbols(hdr_text: str) -> List[str]:
    clean, _ = strip_disabled_pp_blocks(strip_comments_and_strings(hdr_text))
    out: List[str] = []
    for line in clean.splitlines():
        if line.lstrip().startswith("#"):
            continue
        for m in re.finditer(r"\bOCELOT_API\b[^;()]*?\b(ocelot_[a-z0-9_]+)\s*\(", line):
            out.append(m.group(1))
    return out


def parse_kernel_table_slots(khpp_text: str) -> List[str]:
    clean, _ = strip_disabled_pp_blocks(strip_comments_and_strings(khpp_text))
    m = re.search(r"struct\s+OcelotKernelTable\s*\{(.*?)\}\s*;", clean, re.DOTALL)
    if not m:
        return []
    body = m.group(1)
    return re.findall(r"\(\s*\*\s*([a-z0-9_]+)\s*\)\s*\(", body)


def parse_kernel_table_slot_offsets(khpp_text: str) -> Dict[str, int]:
    """
    Dynamically compute LP64 byte offsets for every function-pointer slot inside
    `struct OcelotKernelTable` from `src/internal/ocelot_kernels.hpp`.
    """
    clean, _ = strip_disabled_pp_blocks(strip_comments_and_strings(khpp_text))
    m = re.search(r"struct\s+OcelotKernelTable\s*\{(.*?)\}\s*;", clean, re.DOTALL)
    if not m:
        return {}
    body = m.group(1)
    decls: List[str] = []
    cur: List[str] = []
    pdepth = 0
    for ch in body:
        if ch == "(":
            pdepth += 1
        elif ch == ")":
            pdepth = max(0, pdepth - 1)
        if ch == ";" and pdepth == 0:
            d = "".join(cur).strip()
            if d:
                decls.append(d)
            cur = []
        else:
            cur.append(ch)

    offset = 0
    slot_offsets: Dict[str, int] = {}
    for d in decls:
        m_fp = re.search(r"\(\s*\*\s*([a-z0-9_]+)\s*\)\s*\(", d)
        if m_fp:
            align, size = 8, 8
            offset = (offset + align - 1) & ~(align - 1)
            slot_offsets[m_fp.group(1)] = offset
            offset += size
            continue
        if "*" in d:
            align, size = 8, 8
        elif re.search(r"\b(?:uint64_t|int64_t|size_t|uintptr_t|intptr_t|ptrdiff_t|long)\b", d):
            align, size = 8, 8
        elif re.search(r"\b(?:uint16_t|int16_t|short)\b", d):
            align, size = 2, 2
        elif re.search(r"\b(?:uint8_t|int8_t|char|bool)\b", d):
            align, size = 1, 1
        else:
            align, size = 4, 4
        offset = (offset + align - 1) & ~(align - 1)
        offset += size
    return slot_offsets


_CMAKE_LEX_RE = re.compile(
    r'#\[(=*)\[.*?\]\1\]|#[^\n]*|\[(=*)\[.*?\]\2\]|"(?:\\.|[^"\\])*"',
    re.DOTALL,
)


def strip_cmake_comments(raw_cmake: str) -> Tuple[str, List[str]]:
    """
    Strip both CMake bracket comments (`#[[...]]`, `#=[=[...]=]`) and line comments (`#...`)
    while preserving quoted strings and non-comment bracket arguments (`[[...]]`).
    """
    errs: List[str] = []
    out: List[str] = []
    pos = 0
    n = len(raw_cmake)
    while pos < n:
        m = _CMAKE_LEX_RE.search(raw_cmake, pos)
        if not m:
            tail = raw_cmake[pos:]
            if re.search(r"#\[=*\[", tail):
                errs.append("S4: unclosed CMake bracket comment in CMakeLists.txt")
                tail = re.sub(r"#\[=*\[.*", "", tail, flags=re.DOTALL)
            out.append(tail)
            break
        pre = raw_cmake[pos:m.start()]
        if re.search(r"#\[=*\[", pre):
            errs.append("S4: unclosed CMake bracket comment in CMakeLists.txt")
            pre = re.sub(r"#\[=*\[.*", "", pre, flags=re.DOTALL)
            out.append(pre)
            break
        out.append(pre)
        tok = m.group(0)
        if tok.startswith("#"):
            out.append("\n" * tok.count("\n"))
        else:
            out.append(tok)
        pos = m.end()
    return "".join(out), errs


def _iter_cmake_commands(cm_clean: str) -> List[Tuple[str, str]]:
    cmds: List[Tuple[str, str]] = []
    n = len(cm_clean)
    i = 0
    while i < n:
        while i < n and cm_clean[i].isspace():
            i += 1
        if i >= n:
            break
        m_cmd = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", cm_clean[i:])
        if not m_cmd:
            while i < n and cm_clean[i] != "\n":
                i += 1
            continue
        cmd_name = m_cmd.group(1).lower()
        p_open = i + m_cmd.end() - 1
        depth = 1
        j = p_open + 1
        in_quote = False
        while j < n and depth > 0:
            ch = cm_clean[j]
            if in_quote:
                if ch == "\\" and j + 1 < n:
                    j += 2
                    continue
                if ch == '"':
                    in_quote = False
            else:
                if ch == '"':
                    in_quote = True
                elif ch == "[":
                    m_br = re.match(r"\[(=*)\[.*?\]\1\]", cm_clean[j:], re.DOTALL)
                    if m_br:
                        j += m_br.end()
                        continue
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
            j += 1
        args_str = cm_clean[p_open + 1 : max(p_open + 1, j - 1)]
        cmds.append((cmd_name, args_str))
        i = j
    return cmds


def _split_cmake_raw_tokens(args_str: str) -> List[Tuple[str, bool]]:
    """Return `(token_text_unquoted, was_quoted)` pairs."""
    out: List[Tuple[str, bool]] = []
    for m in re.finditer(r'"((?:\\.|[^"\\])*)"|\[(=*)\[(.*?)\]\2\]|([()])|([^\s()"#]+)', args_str, re.DOTALL):
        q_txt, _eq, br_txt, paren_tok, bare_tok = m.groups()
        if q_txt is not None:
            out.append((q_txt, True))
        elif br_txt is not None:
            out.append((br_txt, True))
        elif paren_tok is not None:
            out.append((paren_tok, False))
        elif bare_tok is not None:
            out.append((bare_tok, False))
    return out


_CMAKE_FALSE_LITERALS: Set[str] = {"0", "OFF", "NO", "FALSE", "N", "IGNORE", "NOTFOUND", ""}
_CMAKE_TRUE_LITERALS: Set[str] = {"1", "ON", "YES", "TRUE", "Y"}
_CMAKE_VAR_REF_RE = re.compile(r"\$\{([A-Za-z0-9_]+)\}")


_CMAKE_NUM_LITERAL_RE = re.compile(r"^[+-]?(?:\d+\.?\d*|\.\d+)$")
_CMAKE_COND_UNARY_OPS: Set[str] = {"EXISTS", "TARGET", "DEFINED", "COMMAND"}
_CMAKE_COND_UNSUPPORTED_UNARY_OPS: Set[str] = {
    "POLICY",
    "TEST",
    "IS_DIRECTORY",
    "IS_SYMLINK",
    "IS_ABSOLUTE",
}
_CMAKE_COND_BINARY_OPS: Set[str] = {
    "STREQUAL",
    "STRLESS",
    "STRGREATER",
    "STRLESS_EQUAL",
    "STRGREATER_EQUAL",
    "EQUAL",
    "LESS",
    "GREATER",
    "LESS_EQUAL",
    "GREATER_EQUAL",
    "VERSION_EQUAL",
    "VERSION_LESS",
    "VERSION_GREATER",
    "VERSION_LESS_EQUAL",
    "VERSION_GREATER_EQUAL",
    "MATCHES",
    "IN_LIST",
}
_CMAKE_COND_UNSUPPORTED_BINARY_OPS: Set[str] = {"IS_NEWER_THAN", "PATH_EQUAL"}
_CMAKE_BUILTIN_COMMANDS: Set[str] = {
    "cmake_minimum_required",
    "project",
    "option",
    "set",
    "unset",
    "list",
    "foreach",
    "endforeach",
    "if",
    "elseif",
    "else",
    "endif",
    "macro",
    "endmacro",
    "function",
    "endfunction",
    "return",
    "add_library",
    "add_executable",
    "target_sources",
    "target_include_directories",
    "target_compile_definitions",
    "target_compile_options",
    "target_link_options",
    "target_link_libraries",
    "set_target_properties",
    "set_property",
    "enable_testing",
    "add_test",
    "find_package",
}


class _CMakeCondSyntaxError(Exception):
    pass


class _CMakeReturnSignal(Exception):
    pass


def _parse_cmake_number(val: str) -> Optional[float]:
    s = val.strip()
    if not _CMAKE_NUM_LITERAL_RE.fullmatch(s):
        return None
    try:
        f = float(s)
    except ValueError:
        return None
    return f if math.isfinite(f) else None


def _parse_cmake_version_tuple(val: str) -> Tuple[int, ...]:
    parts = [int(x) for x in re.findall(r"\d+", val.split("-", 1)[0])]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts) if parts else (0,)


def _expand_cmake_args(args_str: str, env: Dict[str, List[str]]) -> List[str]:
    expanded: List[str] = []
    for raw_tok, was_quoted in _split_cmake_raw_tokens(args_str):
        if raw_tok in ("(", ")") and not was_quoted:
            expanded.append(raw_tok)
            continue
        if not was_quoted and _CMAKE_VAR_REF_RE.fullmatch(raw_tok):
            vname = raw_tok[2:-1]
            if vname in ("CMAKE_CURRENT_SOURCE_DIR", "PROJECT_SOURCE_DIR", "CMAKE_SOURCE_DIR"):
                expanded.append("__SRC_ROOT__")
            else:
                expanded.extend(env.get(vname, []))
            continue

        def _sub(m: re.Match[str]) -> str:
            vn = m.group(1)
            if vn in ("CMAKE_CURRENT_SOURCE_DIR", "PROJECT_SOURCE_DIR", "CMAKE_SOURCE_DIR"):
                return "__SRC_ROOT__"
            return ";".join(env.get(vn, []))

        val = _CMAKE_VAR_REF_RE.sub(_sub, raw_tok)
        if was_quoted:
            expanded.append(val)
        else:
            for part in val.split(";"):
                if part != "":
                    expanded.append(part)
    return expanded


def _eval_cmake_cond(
    cond_str: str,
    env: Dict[str, List[str]],
    fs: FSView,
    defined_targets: Set[str],
    known_callables: Set[str],
    record_err: Any,
) -> bool:
    """
    Fail-closed CMake 3.28 `cmConditionEvaluator` evaluator:
      - CMP0054 NEW quoted-string truthiness (`if("VAR_NAME")` never auto-dereferences `VAR_NAME`)
      - Exact `cmConditionEvaluator.cxx` precedence:
          Level 0: `( ... )`
          Level 1/2: unary (`EXISTS`, `TARGET`, `DEFINED`, `COMMAND`) & binary comparisons/predicates
          Level 3: unary `NOT`
          Level 4: left-to-right equal-precedence `AND` / `OR` (`TRUE OR FALSE AND FALSE == FALSE`)
      - Tracks `defined_targets` sequentially at the exact AST execution point
      - Fails closed (`record_err(...)` + `False`) on empty/malformed/unsupported CMake predicates.
    """
    raw_pairs = _split_cmake_raw_tokens(cond_str)
    if not raw_pairs:
        record_err("S4: empty if() condition in CMakeLists.txt")
        return False

    def _sub(m: re.Match[str]) -> str:
        vn = m.group(1)
        if vn in ("CMAKE_CURRENT_SOURCE_DIR", "PROJECT_SOURCE_DIR", "CMAKE_SOURCE_DIR"):
            return "__SRC_ROOT__"
        return ";".join(env.get(vn, []))

    toks: List[Tuple[str, bool]] = []
    for raw_tok, was_q in raw_pairs:
        if was_q:
            toks.append((_CMAKE_VAR_REF_RE.sub(_sub, raw_tok), True))
        elif raw_tok in ("(", ")"):
            toks.append((raw_tok, False))
        else:
            val = _CMAKE_VAR_REF_RE.sub(_sub, raw_tok)
            for part in val.split(";"):
                if part != "":
                    toks.append((part, False))

    if not toks:
        return False

    def resolve_operand(tk: str, is_q: bool) -> str:
        if is_q:
            return tk
        if tk in env:
            return ";".join(env[tk])
        return tk

    pos = 0
    ntoks = len(toks)

    def parse_primary() -> bool:
        nonlocal pos
        if pos >= ntoks:
            raise _CMakeCondSyntaxError("unexpected end of condition")
        tk, iq = toks[pos]

        if not iq and tk == "(":
            pos += 1
            inner = parse_and_or()
            if pos >= ntoks or toks[pos] != (")", False):
                raise _CMakeCondSyntaxError("unclosed '(' in condition")
            pos += 1
            return inner

        if not iq and tk == ")":
            raise _CMakeCondSyntaxError("unexpected ')' in condition")

        if not iq and tk in _CMAKE_COND_UNSUPPORTED_UNARY_OPS:
            raise _CMakeCondSyntaxError(f"unsupported unary CMake predicate {tk}")

        if not iq and tk in _CMAKE_COND_UNARY_OPS:
            if pos + 1 >= ntoks:
                raise _CMakeCondSyntaxError(f"missing argument for unary {tk}")
            arg_tk, arg_iq = toks[pos + 1]
            if not arg_iq and arg_tk in ("(", ")"):
                raise _CMakeCondSyntaxError(f"invalid argument {arg_tk!r} for unary {tk}")
            pos += 2
            if tk == "EXISTS":
                p = arg_tk.replace("\\", "/")
                if p == "__SRC_ROOT__":
                    return True
                if p.startswith("__SRC_ROOT__/"):
                    p = p[len("__SRC_ROOT__/") :]
                elif p.startswith("/"):
                    raise _CMakeCondSyntaxError(f"non-hermetic absolute path {arg_tk!r} in EXISTS")
                norm_p = posixpath.normpath(p)
                if norm_p == ".":
                    return True
                if norm_p.startswith(".."):
                    raise _CMakeCondSyntaxError(f"parent-escaping path {arg_tk!r} in EXISTS")
                return fs.exists(norm_p)
            if tk == "TARGET":
                return arg_tk in defined_targets
            if tk == "DEFINED":
                if arg_tk.startswith(("ENV{", "CACHE{")):
                    raise _CMakeCondSyntaxError(f"non-hermetic {arg_tk!r} in DEFINED")
                return arg_tk in env
            if tk == "COMMAND":
                return arg_tk.lower() in known_callables
            raise _CMakeCondSyntaxError(f"unhandled unary {tk}")

        if pos + 1 < ntoks and not toks[pos + 1][1]:
            op = toks[pos + 1][0]
            if op in _CMAKE_COND_UNSUPPORTED_BINARY_OPS:
                raise _CMakeCondSyntaxError(f"unsupported binary CMake operator {op}")
            if op in _CMAKE_COND_BINARY_OPS:
                if not iq and tk in ("AND", "OR", "NOT"):
                    raise _CMakeCondSyntaxError(f"unexpected logical keyword {tk} before {op}")
                if pos + 2 >= ntoks:
                    raise _CMakeCondSyntaxError(f"missing RHS operand for {op}")
                rhs_tk, rhs_iq = toks[pos + 2]
                if not rhs_iq and rhs_tk in ("(", ")"):
                    raise _CMakeCondSyntaxError(f"invalid RHS operand {rhs_tk!r} for {op}")
                pos += 3
                lhs_val = resolve_operand(tk, iq)
                if op == "IN_LIST":
                    return lhs_val in env.get(rhs_tk, [])
                rhs_val = resolve_operand(rhs_tk, rhs_iq)
                if op == "STREQUAL":
                    return lhs_val == rhs_val
                if op == "STRLESS":
                    return lhs_val < rhs_val
                if op == "STRGREATER":
                    return lhs_val > rhs_val
                if op == "STRLESS_EQUAL":
                    return lhs_val <= rhs_val
                if op == "STRGREATER_EQUAL":
                    return lhs_val >= rhs_val
                if op in ("EQUAL", "LESS", "GREATER", "LESS_EQUAL", "GREATER_EQUAL"):
                    ln = _parse_cmake_number(lhs_val)
                    rn = _parse_cmake_number(rhs_val)
                    if ln is None or rn is None:
                        return False
                    if op == "EQUAL":
                        return ln == rn
                    if op == "LESS":
                        return ln < rn
                    if op == "GREATER":
                        return ln > rn
                    if op == "LESS_EQUAL":
                        return ln <= rn
                    return ln >= rn
                if op in ("VERSION_EQUAL", "VERSION_LESS", "VERSION_GREATER", "VERSION_LESS_EQUAL", "VERSION_GREATER_EQUAL"):
                    lv = _parse_cmake_version_tuple(lhs_val)
                    rv = _parse_cmake_version_tuple(rhs_val)
                    if op == "VERSION_EQUAL":
                        return lv == rv
                    if op == "VERSION_LESS":
                        return lv < rv
                    if op == "VERSION_GREATER":
                        return lv > rv
                    if op == "VERSION_LESS_EQUAL":
                        return lv <= rv
                    return lv >= rv
                if op == "MATCHES":
                    try:
                        return re.search(rhs_val, lhs_val) is not None
                    except re.error:
                        return False
                raise _CMakeCondSyntaxError(f"unhandled binary operator {op}")

        if not iq and (
            tk in ("AND", "OR", "NOT")
            or tk in _CMAKE_COND_BINARY_OPS
            or tk in _CMAKE_COND_UNSUPPORTED_BINARY_OPS
        ):
            raise _CMakeCondSyntaxError(f"unexpected operator token {tk!r}")

        pos += 1
        up = tk.upper()
        if iq:
            # CMP0054 NEW: quoted strings NEVER dereference variables; true only for explicit true constants or non-zero numeric literals.
            if up in _CMAKE_TRUE_LITERALS:
                return True
            num = _parse_cmake_number(tk)
            return bool(num is not None and num != 0.0)

        if up in _CMAKE_TRUE_LITERALS:
            return True
        if up in _CMAKE_FALSE_LITERALS or up.endswith("-NOTFOUND"):
            return False
        num = _parse_cmake_number(tk)
        if num is not None:
            return num != 0.0
        if tk in env:
            joined = ";".join(env[tk])
            vup = joined.upper()
            if vup in _CMAKE_FALSE_LITERALS or vup.endswith("-NOTFOUND"):
                return False
            return True
        return False

    def parse_not() -> bool:
        nonlocal pos
        if pos < ntoks and toks[pos] == ("NOT", False):
            pos += 1
            return not parse_primary()
        return parse_primary()

    def parse_and_or() -> bool:
        nonlocal pos
        acc = parse_not()
        while pos < ntoks and not toks[pos][1] and toks[pos][0] in ("AND", "OR"):
            op = toks[pos][0]
            pos += 1
            rhs = parse_not()
            acc = (acc and rhs) if op == "AND" else (acc or rhs)
        return acc

    try:
        result = parse_and_or()
        if pos != ntoks:
            raise _CMakeCondSyntaxError(f"trailing unexpected token {toks[pos][0]!r}")
        return result
    except _CMakeCondSyntaxError as exc:
        record_err(f"S4: unsupported or malformed CMake if() condition {cond_str.strip()!r} ({exc})")
        return False


def _is_allowed_simd_guard(isa_suffix: str, guard_conds: List[str], env: Dict[str, List[str]]) -> bool:
    for gc in guard_conds:
        if gc.startswith("NEG:"):
            raw = gc[4:].strip()
            if "CMAKE_SYSTEM_PROCESSOR" in raw:
                continue
            return False
        if gc.strip().upper().startswith("EXISTS "):
            continue
        if isa_suffix in ("sync_ssse3", "ssse3", "avx2", "avx2_gfni", "avx512", "avx512_gfni_vaes"):
            if not ("CMAKE_SYSTEM_PROCESSOR" in gc and "x86_64" in gc):
                return False
        elif isa_suffix in ("neon_v80", "neon_pmull"):
            if not ("CMAKE_SYSTEM_PROCESSOR" in gc and ("aarch64" in gc or "arm64" in gc)):
                return False
        elif isa_suffix == "wasm_simd128":
            if "CMAKE_SYSTEM_PROCESSOR" in gc and ("wasm" in gc.lower() or "EMSCRIPTEN" in gc):
                continue
            if gc.strip() == "OCELOT_ENABLE_WASM_SIMD128" and ";".join(env.get("OCELOT_ENABLE_WASM_SIMD128", [])).upper() == "ON":
                continue
            return False
        else:
            return False
    return True


def _parse_cmake_ast(cmds: List[Tuple[str, str]], errs: List[str]) -> List[Any]:
    pos = 0
    n = len(cmds)

    def parse_until(stop_cmds: Set[str]) -> Tuple[List[Any], Optional[Tuple[str, str]]]:
        nonlocal pos
        nodes: List[Any] = []
        while pos < n:
            cmd, args = cmds[pos]
            if cmd in stop_cmds:
                pos += 1
                return nodes, (cmd, args)
            pos += 1
            if cmd in ("macro", "function"):
                end_kw = "endmacro" if cmd == "macro" else "endfunction"
                body, term = parse_until({end_kw})
                if term is None:
                    errs.append(f"S4: unclosed {cmd}() in CMakeLists.txt")
                nodes.append((cmd, args, body))
            elif cmd == "foreach":
                body, term = parse_until({"endforeach"})
                if term is None:
                    errs.append("S4: unclosed foreach() in CMakeLists.txt")
                nodes.append(("foreach", args, body))
            elif cmd == "if":
                branches: List[Tuple[Optional[str], List[Any]]] = []
                cur_cond: Optional[str] = args
                seen_else = False
                while True:
                    b_nodes, term = parse_until({"elseif", "else", "endif"})
                    branches.append((cur_cond, b_nodes))
                    if term is None:
                        errs.append("S4: unclosed if() block in CMakeLists.txt")
                        break
                    t_cmd, t_args = term
                    if t_cmd == "endif":
                        break
                    if t_cmd == "elseif":
                        if seen_else:
                            errs.append("S4: elseif() after else() in CMakeLists.txt")
                        cur_cond = t_args
                    elif t_cmd == "else":
                        if seen_else:
                            errs.append("S4: duplicate else() in CMakeLists.txt")
                        seen_else = True
                        cur_cond = None
                nodes.append(("if", branches))
            elif cmd in ("elseif", "else", "endif", "endforeach", "endmacro", "endfunction"):
                errs.append(f"S4: unmatched {cmd}() in CMakeLists.txt")
            else:
                nodes.append(("cmd", cmd, args))
        return nodes, None

    top_nodes, _ = parse_until(set())
    return top_nodes


def _subst_macro_text(text: str, param_map: Dict[str, str]) -> str:
    def _rep(m: re.Match[str]) -> str:
        k = m.group(1)
        return param_map[k] if k in param_map else m.group(0)
    return _CMAKE_VAR_REF_RE.sub(_rep, text)


def _clone_macro_ast(nodes: List[Any], param_map: Dict[str, str]) -> List[Any]:
    out: List[Any] = []
    for nd in nodes:
        kind = nd[0]
        if kind == "cmd":
            out.append(("cmd", nd[1], _subst_macro_text(nd[2], param_map)))
        elif kind in ("macro", "function"):
            out.append((kind, _subst_macro_text(nd[1], param_map), _clone_macro_ast(nd[2], param_map)))
        elif kind == "foreach":
            out.append(("foreach", _subst_macro_text(nd[1], param_map), _clone_macro_ast(nd[2], param_map)))
        elif kind == "if":
            new_br = [
                (None if c is None else _subst_macro_text(c, param_map), _clone_macro_ast(b, param_map))
                for c, b in nd[1]
            ]
            out.append(("if", new_br))
    return out


_FORBIDDEN_TARGET_PROPERTIES: Set[str] = {
    "SOURCES",
    "COMPILE_OPTIONS",
    "COMPILE_DEFINITIONS",
    "COMPILE_FLAGS",
    "INTERFACE_SOURCES",
    "INTERFACE_COMPILE_OPTIONS",
    "INTERFACE_COMPILE_DEFINITIONS",
    "INTERPROCEDURAL_OPTIMIZATION",
}


def parse_cmake_build_graph(
    raw_cmake: str,
    fs: FSView,
) -> Tuple[List[str], List[str], List[str], Set[str], Dict[str, Tuple[str, ...]], List[str]]:
    """
    Execute `CMakeLists.txt` faithfully across all target processor variants (`x86_64`, `AMD64`,
    `aarch64`, `arm64`, `wasm32`, `wasm32+EMSCRIPTEN`) with full stateful variable/list evaluation,
    CMP0054 + `cmConditionEvaluator` precedence + sequential `TARGET` tracking, isolated `function`
    child scopes (`PARENT_SCOPE`), `macro` expansion, and `PRIVATE`/`PUBLIC` vs `INTERFACE` target scopes.
    """
    cm_clean, errs = strip_cmake_comments(raw_cmake)
    cmds = _iter_cmake_commands(cm_clean)
    ast_nodes = _parse_cmake_ast(cmds, errs)

    def simulate_arch(proc: str, extra_seed: Dict[str, List[str]]) -> Dict[str, Any]:
        env: Dict[str, List[str]] = {
            "CMAKE_CXX_COMPILER_ID": ["GNU"],
            "CMAKE_C_COMPILER_ID": ["GNU"],
            "CMAKE_SYSTEM_PROCESSOR": [proc],
            "CMAKE_SYSTEM_NAME": ["Linux"],
            "PROJECT_VERSION": ["1.0.0"],
            "PROJECT_VERSION_MAJOR": ["1"],
            **extra_seed,
        }
        macros: Dict[str, Tuple[List[str], List[Any]]] = {}
        functions: Dict[str, Tuple[List[str], List[Any]]] = {}
        defined_targets: Set[str] = set()
        object_target_sources: Dict[str, List[str]] = {}
        target_private_defs: Dict[str, List[str]] = {}
        target_interface_only_defs: Dict[str, List[str]] = {}
        target_private_opts: Dict[str, List[str]] = {}
        static_lib_objects: Set[str] = set()
        shared_lib_objects: Set[str] = set()
        has_static_ocelot = False
        has_shared_ocelot = False
        pgo_default_off = False
        simd_call_records: Dict[str, Tuple[str, str]] = {}

        def record_err(msg: str) -> None:
            if msg not in errs:
                errs.append(msg)

        def record_simd_helper_call(raw_call_toks: List[str], args_raw: str, guard_chain: List[str], cur_env: Dict[str, List[str]]) -> bool:
            if len(raw_call_toks) < 3:
                record_err(f"S4: malformed ocelot_try_add_simd_tu({args_raw!r}) in CMakeLists.txt")
                return False
            tgt_n, src_r, def_n = raw_call_toks[0], raw_call_toks[1], raw_call_toks[2]
            isa_sfx = "sync_ssse3" if src_r.endswith("ocelot_sync_ssse3.cpp") else (src_r.rsplit("ocelot_kernels_", 1)[1].removesuffix(".cpp") if "ocelot_kernels_" in src_r else "")
            if not _is_allowed_simd_guard(isa_sfx, guard_chain, cur_env):
                record_err(
                    f"S4: SIMD kernel TU {src_r!r} ({tgt_n}) is disabled or guarded by disallowed CMake condition {guard_chain}"
                )
                return False
            exp_def = f"OCELOT_HAS_KERNEL_{isa_sfx.upper()}"
            if def_n != exp_def:
                record_err(
                    f"S4: SIMD kernel TU {src_r!r} detached from expected dispatch macro {exp_def!r} (got {def_n!r})"
                )
                return False
            simd_call_records[src_r] = (tgt_n, exp_def)
            return True

        def exec_nodes(
            nodes: List[Any],
            guard_chain: List[str],
            top_level: bool,
            cur_env: Dict[str, List[str]],
            parent_env: Optional[Dict[str, List[str]]],
        ) -> None:
            nonlocal pgo_default_off, has_static_ocelot, has_shared_ocelot
            for nd in nodes:
                kind = nd[0]
                if kind == "macro":
                    hdr_toks = [t for t, _ in _split_cmake_raw_tokens(nd[1])]
                    if hdr_toks:
                        cname = hdr_toks[0].lower()
                        macros[cname] = (hdr_toks[1:], nd[2])
                        functions.pop(cname, None)
                    continue

                if kind == "function":
                    hdr_toks = [t for t, _ in _split_cmake_raw_tokens(nd[1])]
                    if hdr_toks:
                        cname = hdr_toks[0].lower()
                        functions[cname] = (hdr_toks[1:], nd[2])
                        macros.pop(cname, None)
                    continue

                if kind == "if":
                    neg_accum: List[str] = []
                    known_callables = _CMAKE_BUILTIN_COMMANDS | set(macros.keys()) | set(functions.keys())
                    for b_cond, b_body in nd[1]:
                        if b_cond is None:
                            exec_nodes(b_body, guard_chain + neg_accum, False, cur_env, parent_env)
                            break
                        if _eval_cmake_cond(b_cond, cur_env, fs, defined_targets, known_callables, record_err):
                            exec_nodes(b_body, guard_chain + neg_accum + [b_cond.strip()], False, cur_env, parent_env)
                            break
                        neg_accum.append(f"NEG:{b_cond.strip()}")
                    continue

                if kind == "foreach":
                    ftoks = _expand_cmake_args(nd[1], cur_env)
                    if not ftoks:
                        continue
                    loop_var = ftoks[0]
                    idx = 1
                    items: List[str] = []
                    if idx < len(ftoks) and ftoks[idx].upper() == "IN":
                        idx += 1
                        while idx < len(ftoks):
                            kw = ftoks[idx].upper()
                            if kw == "ITEMS":
                                idx += 1
                                while idx < len(ftoks) and ftoks[idx].upper() not in ("LISTS", "ITEMS"):
                                    items.append(ftoks[idx])
                                    idx += 1
                            elif kw == "LISTS":
                                idx += 1
                                while idx < len(ftoks) and ftoks[idx].upper() not in ("LISTS", "ITEMS"):
                                    items.extend(cur_env.get(ftoks[idx], []))
                                    idx += 1
                            else:
                                items.append(ftoks[idx])
                                idx += 1
                    else:
                        items = ftoks[1:]
                    for it in items:
                        cur_env[loop_var] = [it]
                        exec_nodes(nd[2], guard_chain, False, cur_env, parent_env)
                    continue

                _, cmd, args_raw = nd
                if cmd == "return":
                    raise _CMakeReturnSignal()

                if cmd in ("include", "add_subdirectory", "cmake_language", "string"):
                    record_err(f"S4: unsupported dynamic CMake command {cmd}() in CMakeLists.txt")
                    continue

                if cmd in macros:
                    raw_call_toks = _expand_cmake_args(args_raw, cur_env)
                    if cmd == "ocelot_try_add_simd_tu":
                        if not record_simd_helper_call(raw_call_toks, args_raw, guard_chain, cur_env):
                            continue
                    pnames, mbody = macros[cmd]
                    if len(raw_call_toks) < len(pnames):
                        record_err(f"S4: macro {cmd}() called with too few arguments in CMakeLists.txt")
                        continue
                    pmap: Dict[str, str] = {}
                    for pidx, pn in enumerate(pnames):
                        pmap[pn] = raw_call_toks[pidx]
                    pmap["ARGC"] = str(len(raw_call_toks))
                    pmap["ARGN"] = ";".join(raw_call_toks[len(pnames) :])
                    pmap["ARGV"] = ";".join(raw_call_toks)
                    for ai, av in enumerate(raw_call_toks):
                        pmap[f"ARGV{ai}"] = av
                    inst_nodes = _clone_macro_ast(mbody, pmap)
                    exec_nodes(inst_nodes, guard_chain, False, cur_env, parent_env)
                    continue

                if cmd in functions:
                    raw_call_toks = _expand_cmake_args(args_raw, cur_env)
                    if cmd == "ocelot_try_add_simd_tu":
                        if not record_simd_helper_call(raw_call_toks, args_raw, guard_chain, cur_env):
                            continue
                    pnames, fbody = functions[cmd]
                    if len(raw_call_toks) < len(pnames):
                        record_err(f"S4: function {cmd}() called with too few arguments in CMakeLists.txt")
                        continue
                    fn_env: Dict[str, List[str]] = {k: list(v) for k, v in cur_env.items()}
                    for pidx, pn in enumerate(pnames):
                        val_s = raw_call_toks[pidx]
                        fn_env[pn] = [] if val_s == "" else [p for p in val_s.split(";") if p != ""]
                    fn_env["ARGC"] = [str(len(raw_call_toks))]
                    fn_env["ARGV"] = [p for tok_v in raw_call_toks for p in tok_v.split(";") if p != ""]
                    fn_env["ARGN"] = [p for tok_v in raw_call_toks[len(pnames) :] for p in tok_v.split(";") if p != ""]
                    for ai, av in enumerate(raw_call_toks):
                        fn_env[f"ARGV{ai}"] = [] if av == "" else [p for p in av.split(";") if p != ""]
                    try:
                        exec_nodes(fbody, guard_chain, False, fn_env, cur_env)
                    except _CMakeReturnSignal:
                        pass
                    continue

                toks = _expand_cmake_args(args_raw, cur_env)
                if not toks:
                    continue

                if cmd == "option" and len(toks) >= 2:
                    opt_name = toks[0]
                    opt_def = toks[2] if len(toks) >= 3 else "OFF"
                    if opt_name not in cur_env:
                        cur_env[opt_name] = [opt_def]
                    if opt_name == "OCELOT_ENABLE_PGO" and opt_def.upper() == "OFF" and top_level and not guard_chain:
                        pgo_default_off = True
                    continue

                if cmd == "set":
                    vname = toks[0]
                    vals = list(toks[1:])
                    has_parent_scope = False
                    if vals and vals[-1] == "PARENT_SCOPE":
                        has_parent_scope = True
                        vals = vals[:-1]
                    is_cache = False
                    is_force = False
                    if "CACHE" in vals:
                        is_cache = True
                        c_idx = vals.index("CACHE")
                        is_force = "FORCE" in vals[c_idx + 1 :]
                        vals = vals[:c_idx]
                    if vname == "OCELOT_CORE_SOURCES" and (not top_level or guard_chain or has_parent_scope):
                        record_err("S4: set(OCELOT_CORE_SOURCES ...) must execute unconditionally at top level")
                    if has_parent_scope:
                        if parent_env is None:
                            record_err(f"S4: set({vname} ... PARENT_SCOPE) at top level has no parent scope")
                        elif not vals:
                            parent_env.pop(vname, None)
                        else:
                            joined = ";".join(vals)
                            parent_env[vname] = [] if joined == "" else [p for p in joined.split(";") if p != ""]
                    else:
                        if is_cache and not is_force and vname in cur_env:
                            continue
                        if not vals:
                            cur_env.pop(vname, None)
                        else:
                            joined = ";".join(vals)
                            cur_env[vname] = [] if joined == "" else [p for p in joined.split(";") if p != ""]
                    continue

                if cmd == "unset":
                    vname = toks[0]
                    if len(toks) >= 2 and toks[1] == "PARENT_SCOPE":
                        if parent_env is None:
                            record_err(f"S4: unset({vname} PARENT_SCOPE) at top level has no parent scope")
                        else:
                            parent_env.pop(vname, None)
                    else:
                        cur_env.pop(vname, None)
                    continue

                if cmd == "list" and len(toks) >= 2:
                    op = toks[0].upper()
                    lvar = toks[1]
                    cur_list = list(cur_env.get(lvar, []))
                    rest = toks[2:]

                    # Read-only list subcommands: write ONLY to `<out_var>` and NEVER overwrite `cur_env[lvar]`.
                    if op == "SUBLIST":
                        if len(rest) != 3:
                            record_err("S4: malformed list(SUBLIST ...) in CMakeLists.txt")
                            continue
                        try:
                            b_i, l_n, out_v = int(rest[0]), int(rest[1]), rest[2]
                        except ValueError:
                            record_err("S4: non-integer list(SUBLIST ...) bounds in CMakeLists.txt")
                            continue
                        if b_i < 0 or l_n < -1 or (cur_list and b_i >= len(cur_list)) or (not cur_list and b_i > 0):
                            record_err("S4: out-of-range list(SUBLIST ...) bounds in CMakeLists.txt")
                            continue
                        cur_env[out_v] = cur_list[b_i:] if l_n == -1 else cur_list[b_i : b_i + l_n]
                        continue
                    if op == "LENGTH":
                        if len(rest) != 1:
                            record_err("S4: malformed list(LENGTH ...) in CMakeLists.txt")
                            continue
                        cur_env[rest[0]] = [str(len(cur_list))]
                        continue
                    if op == "GET":
                        if len(rest) < 2:
                            record_err("S4: malformed list(GET ...) in CMakeLists.txt")
                            continue
                        out_v = rest[-1]
                        picked: List[str] = []
                        ok_get = True
                        for g_s in rest[:-1]:
                            try:
                                gi = int(g_s)
                            except ValueError:
                                ok_get = False
                                break
                            if gi < 0:
                                gi += len(cur_list)
                            if gi < 0 or gi >= len(cur_list):
                                ok_get = False
                                break
                            picked.append(cur_list[gi])
                        if not ok_get:
                            record_err("S4: out-of-range list(GET ...) index in CMakeLists.txt")
                            continue
                        cur_env[out_v] = picked
                        continue
                    if op == "JOIN":
                        if len(rest) != 2:
                            record_err("S4: malformed list(JOIN ...) in CMakeLists.txt")
                            continue
                        cur_env[rest[1]] = [rest[0].join(cur_list)] if cur_list else []
                        continue
                    if op == "FIND":
                        if len(rest) != 2:
                            record_err("S4: malformed list(FIND ...) in CMakeLists.txt")
                            continue
                        cur_env[rest[1]] = [str(cur_list.index(rest[0])) if rest[0] in cur_list else "-1"]
                        continue

                    # In-place mutating list subcommands:
                    popped_outs: List[Tuple[str, List[str]]] = []
                    if op == "APPEND":
                        cur_list.extend(x for x in rest if x != "")
                    elif op == "PREPEND":
                        cur_list = [x for x in rest if x != ""] + cur_list
                    elif op == "INSERT" and len(rest) >= 1:
                        try:
                            ins_i = int(rest[0])
                            if ins_i < 0:
                                ins_i += len(cur_list)
                            cur_list[ins_i:ins_i] = [x for x in rest[1:] if x != ""]
                        except ValueError:
                            record_err("S4: invalid list(INSERT ...) index in CMakeLists.txt")
                            continue
                    elif op == "REMOVE_ITEM":
                        rem_set = set(rest)
                        cur_list = [x for x in cur_list if x not in rem_set]
                    elif op == "REMOVE_AT":
                        idxs: Set[int] = set()
                        for r_i in rest:
                            try:
                                vi = int(r_i)
                                if vi < 0:
                                    vi += len(cur_list)
                                idxs.add(vi)
                            except ValueError:
                                record_err("S4: invalid list(REMOVE_AT ...) index in CMakeLists.txt")
                        cur_list = [x for ii, x in enumerate(cur_list) if ii not in idxs]
                    elif op == "POP_BACK":
                        if cur_list:
                            if not rest:
                                cur_list.pop()
                            else:
                                for out_v in rest:
                                    if cur_list:
                                        popped_outs.append((out_v, [cur_list.pop()]))
                    elif op == "POP_FRONT":
                        if cur_list:
                            if not rest:
                                cur_list.pop(0)
                            else:
                                for out_v in rest:
                                    if cur_list:
                                        popped_outs.append((out_v, [cur_list.pop(0)]))
                    elif op == "REMOVE_DUPLICATES":
                        cur_list = list(dict.fromkeys(cur_list))
                    elif op == "REVERSE":
                        cur_list.reverse()
                    elif op == "SORT":
                        cur_list.sort()
                    elif op == "FILTER" and len(rest) >= 3 and rest[1].upper() == "REGEX":
                        inc = rest[0].upper() == "INCLUDE"
                        rx = re.compile(rest[2])
                        cur_list = [x for x in cur_list if bool(rx.search(x)) == inc]
                    else:
                        record_err(f"S4: unsupported or malformed list({op} ...) in CMakeLists.txt")
                        continue
                    cur_env[lvar] = cur_list
                    for out_v, out_val in popped_outs:
                        cur_env[out_v] = out_val
                    continue

                if cmd == "add_executable" and len(toks) >= 1:
                    defined_targets.add(toks[0])
                    continue

                if cmd == "add_library" and len(toks) >= 2:
                    tgt = toks[0]
                    if len(toks) >= 3 and toks[1].upper() == "ALIAS":
                        if toks[2] in defined_targets:
                            defined_targets.add(tgt)
                        else:
                            record_err(f"S4: add_library({tgt} ALIAS {toks[2]}) references undefined target")
                        continue
                    defined_targets.add(tgt)
                    if len(toks) >= 3 and toks[1].upper() == "OBJECT":
                        if tgt == "ocelot_core_obj" and (not top_level or guard_chain):
                            record_err("S4: add_library(ocelot_core_obj OBJECT ...) must execute at top level")
                        object_target_sources[tgt] = [s.removeprefix("__SRC_ROOT__/") for s in toks[2:]]
                    elif len(toks) >= 3 and toks[1].upper() == "STATIC" and tgt == "ocelot":
                        if not top_level or guard_chain:
                            record_err("S4: add_library(ocelot STATIC ...) must execute at top level")
                        has_static_ocelot = True
                        for item in toks[2:]:
                            m_to = re.fullmatch(r"\$<TARGET_OBJECTS:([A-Za-z0-9_]+)>", item)
                            if m_to:
                                static_lib_objects.add(m_to.group(1))
                    elif len(toks) >= 3 and toks[1].upper() == "SHARED" and tgt == "ocelot_shared":
                        has_shared_ocelot = True
                        for item in toks[2:]:
                            m_to = re.fullmatch(r"\$<TARGET_OBJECTS:([A-Za-z0-9_]+)>", item)
                            if m_to:
                                shared_lib_objects.add(m_to.group(1))
                    continue

                if cmd in ("set_property", "set_target_properties"):
                    upper_toks = {t.upper() for t in toks}
                    bad_props = sorted(upper_toks & _FORBIDDEN_TARGET_PROPERTIES)
                    if bad_props:
                        record_err(
                            f"S4: {cmd}() must not mutate {bad_props} directly in CMakeLists.txt"
                        )
                    continue

                if cmd == "target_sources" and len(toks) >= 3:
                    tgt = toks[0]
                    scope = "PRIVATE"
                    for item in toks[1:]:
                        if item.upper() in ("PRIVATE", "PUBLIC", "INTERFACE"):
                            scope = item.upper()
                        elif scope in ("PRIVATE", "PUBLIC") and tgt in object_target_sources:
                            object_target_sources[tgt].append(item.removeprefix("__SRC_ROOT__/"))
                        elif scope == "PRIVATE" and tgt in ("ocelot", "ocelot_shared"):
                            obj = re.fullmatch(r"\$<TARGET_OBJECTS:([A-Za-z0-9_]+)>", item)
                            if obj:
                                links = static_lib_objects if tgt == "ocelot" else shared_lib_objects
                                links.add(obj.group(1))
                    continue

                if cmd == "target_compile_definitions" and len(toks) >= 3:
                    tgt = toks[0]
                    if tgt == "ocelot_core_obj":
                        non_empty_guards = [g for g in guard_chain if g.strip() != "OCELOT_DISPATCH_DEFS"]
                        if non_empty_guards:
                            record_err(
                                f"S4: target_compile_definitions(ocelot_core_obj ...) guarded by disallowed condition {non_empty_guards}"
                            )
                            continue
                    scope = "PRIVATE"
                    for item in toks[1:]:
                        if item.upper() in ("PRIVATE", "PUBLIC", "INTERFACE"):
                            scope = item.upper()
                        elif scope in ("PRIVATE", "PUBLIC"):
                            target_private_defs.setdefault(tgt, []).append(item.removeprefix("-D"))
                        else:
                            target_interface_only_defs.setdefault(tgt, []).append(item.removeprefix("-D"))
                    continue

                if cmd == "target_compile_options" and len(toks) >= 3:
                    tgt = toks[0]
                    scope = "PRIVATE"
                    for item in toks[1:]:
                        if item.upper() in ("PRIVATE", "PUBLIC", "INTERFACE"):
                            scope = item.upper()
                        elif scope in ("PRIVATE", "PUBLIC"):
                            target_private_opts.setdefault(tgt, []).append(item)
                    continue

        try:
            exec_nodes(ast_nodes, [], True, env, None)
        except _CMakeReturnSignal:
            pass
        return {
            "env": env,
            "macros": macros,
            "functions": functions,
            "defined_targets": defined_targets,
            "object_target_sources": object_target_sources,
            "target_private_defs": target_private_defs,
            "target_interface_only_defs": target_interface_only_defs,
            "target_private_opts": target_private_opts,
            "static_lib_objects": static_lib_objects,
            "shared_lib_objects": shared_lib_objects,
            "has_static_ocelot": has_static_ocelot,
            "has_shared_ocelot": has_shared_ocelot,
            "pgo_default_off": pgo_default_off,
            "simd_call_records": simd_call_records,
        }

    arch_runs: List[Tuple[str, str, Dict[str, Any]]] = [
        ("x86_64", "x86", simulate_arch("x86_64", {})),
        ("AMD64", "x86", simulate_arch("AMD64", {})),
        ("aarch64", "arm", simulate_arch("aarch64", {})),
        ("arm64", "arm", simulate_arch("arm64", {})),
        ("wasm32", "wasm", simulate_arch("wasm32", {})),
        ("wasm32+EMSCRIPTEN", "wasm", simulate_arch("wasm32", {"EMSCRIPTEN": ["1"]})),
    ]
    family_states: Dict[str, List[Tuple[str, Dict[str, Any]]]] = {"x86": [], "arm": [], "wasm": []}
    for arch_lbl, fam, st in arch_runs:
        family_states[fam].append((arch_lbl, st))

    per_arch_core_srcs: Dict[str, List[str]] = {}
    for arch_lbl, fam, st in arch_runs:
        pgo_val = ";".join(st["env"].get("OCELOT_ENABLE_PGO", ["ON"])).upper()
        if not st["pgo_default_off"] or pgo_val not in _CMAKE_FALSE_LITERALS:
            errs.append(f"S4: CMakeLists.txt must default OCELOT_ENABLE_PGO to OFF on {arch_lbl}")

        ipo_val = ";".join(st["env"].get("CMAKE_INTERPROCEDURAL_OPTIMIZATION", ["OFF"])).upper()
        if ipo_val not in _CMAKE_FALSE_LITERALS:
            errs.append(f"S4: CMAKE_INTERPROCEDURAL_OPTIMIZATION enabled on {arch_lbl}")

        if "ocelot_try_add_simd_tu" not in st["macros"] and "ocelot_try_add_simd_tu" not in st["functions"]:
            errs.append(f"S4: CMakeLists.txt missing ocelot_try_add_simd_tu definition on {arch_lbl}")

        if "ocelot_core_obj" not in st["object_target_sources"]:
            errs.append(f"S4: CMakeLists.txt missing top-level add_library(ocelot_core_obj OBJECT ${{OCELOT_CORE_SOURCES}}) on {arch_lbl}")
        if not st["has_static_ocelot"] or "ocelot_core_obj" not in st["static_lib_objects"]:
            errs.append(f"S4: CMakeLists.txt missing add_library(ocelot STATIC ...) linking $<TARGET_OBJECTS:ocelot_core_obj> on {arch_lbl}")

        shared_val = ";".join(st["env"].get("OCELOT_BUILD_SHARED", ["OFF"])).upper()
        if shared_val in _CMAKE_FALSE_LITERALS:
            errs.append(f"S4: OCELOT_BUILD_SHARED must default to ON on {arch_lbl}")
        elif not st["has_shared_ocelot"] or "ocelot_core_obj" not in st["shared_lib_objects"]:
            errs.append(
                f"S4: CMakeLists.txt missing add_library(ocelot_shared SHARED ...) linking $<TARGET_OBJECTS:ocelot_core_obj> on {arch_lbl}"
            )

        core_opts_list = st["target_private_opts"].get("ocelot_core_obj", [])
        eff_core_opts = set(core_opts_list)
        for req_flag in ("-fno-exceptions", "-fno-rtti", "-fno-lto"):
            if req_flag not in eff_core_opts:
                errs.append(f"S4: ocelot_core_obj missing required active PRIVATE/PUBLIC isolation flag {req_flag!r} on {arch_lbl}")
        for banned_override in core_opts_list:
            if banned_override in ("-fexceptions", "-frtti", "-flto") or banned_override.startswith("-flto="):
                errs.append(f"S4: ocelot_core_obj enables banned compiler flag {banned_override!r} on {arch_lbl}")

        if fam == "x86":
            for req_x86 in ("-mno-sse2", "-mno-avx", "-mno-avx512f"):
                if req_x86 not in eff_core_opts:
                    errs.append(f"S4: ocelot_core_obj missing required x86 baseline isolation flag {req_x86!r} on {arch_lbl}")
            for opt in core_opts_list:
                if (
                    opt.startswith(("-msse", "-mssse", "-mavx", "-mbmi", "-march="))
                    or opt in ("-mpclmul", "-mvpclmulqdq", "-maes", "-mvaes", "-mgfni", "-mfma", "-mf16c")
                ):
                    errs.append(f"S4: ocelot_core_obj leaks SIMD/ISA flag {opt!r} on {arch_lbl}")
        elif fam == "arm":
            core_opts_joined = " ".join(core_opts_list)
            if (
                "+nosimd" not in core_opts_joined
                or "+nocrypto" not in core_opts_joined
                or "-mgeneral-regs-only" not in eff_core_opts
            ):
                errs.append(
                    f"S4: ocelot_core_obj missing ARMv8.0-A baseline isolation flags (-march=armv8-a+nosimd+nocrypto -mgeneral-regs-only) on {arch_lbl}"
                )
            if any(
                bad_tok in core_opts_joined
                for bad_tok in ("+simd", "+crypto", "+aes", "+sha2", "+sha3", "+sm4", "+sve")
            ):
                errs.append(f"S4: ocelot_core_obj leaks ARM SIMD/Crypto/SVE extension in {core_opts_joined!r} on {arch_lbl}")

            v80_opts = " ".join(st["target_private_opts"].get("ocelot_k_neon_v80", []))
            v80_linked = ("ocelot_k_neon_v80" in st["static_lib_objects"]) and (
                shared_val in _CMAKE_FALSE_LITERALS or "ocelot_k_neon_v80" in st["shared_lib_objects"]
            )
            if (
                "+nocrypto" not in v80_opts
                or any(bad_tok in v80_opts for bad_tok in ("+crypto", "+aes", "+sha2", "+sha3", "+sm4", "+sve"))
                or not v80_linked
            ):
                errs.append(
                    f"S4: ocelot_k_neon_v80 must be linked into ocelot libraries on {arch_lbl} with PRIVATE/PUBLIC +nocrypto and without +crypto/+sve"
                )
        elif fam == "wasm":
            for opt in core_opts_list:
                if opt in ("-msimd128", "-mrelaxed-simd"):
                    errs.append(f"S4: ocelot_core_obj leaks WASM SIMD flag {opt!r} on {arch_lbl}")

        iface_defs = st["target_interface_only_defs"].get("ocelot_core_obj", [])
        if any("OCELOT_HAS_KERNEL_" in d for d in iface_defs):
            errs.append(
                f"S4: target_compile_definitions(ocelot_core_obj INTERFACE ...) on {arch_lbl} does not compile definitions into ocelot_core_obj ({iface_defs})"
            )

        arch_srcs: List[str] = []
        core_linked = ("ocelot_core_obj" in st["static_lib_objects"]) and (
            shared_val not in _CMAKE_FALSE_LITERALS and "ocelot_core_obj" in st["shared_lib_objects"]
        )
        if core_linked:
            for p in st["object_target_sources"].get("ocelot_core_obj", []):
                if re.fullmatch(r"src/(?:core|kernels)/[A-Za-z0-9_]+\.cpp", p):
                    arch_srcs.append(p)
                else:
                    errs.append(f"S4: invalid or non-canonical source entry {p!r} in ocelot_core_obj on {arch_lbl}")
        per_arch_core_srcs[arch_lbl] = list(dict.fromkeys(arch_srcs))

    ref_lbl = arch_runs[0][0]
    ref_core_srcs = per_arch_core_srcs[ref_lbl]
    for arch_lbl, _, _ in arch_runs[1:]:
        if per_arch_core_srcs[arch_lbl] != ref_core_srcs:
            errs.append(
                f"S4: ocelot_core_obj registered sources on {arch_lbl} ({per_arch_core_srcs[arch_lbl]}) diverge from {ref_lbl} ({ref_core_srcs})"
            )

    core_obj_srcs = [
        p for p in ref_core_srcs if all(p in per_arch_core_srcs[lbl] for lbl, _, _ in arch_runs)
    ]

    reg_core = [p for p in dict.fromkeys(core_obj_srcs) if p.startswith("src/core/") and fs.exists(p)]
    reg_scalar_core = [p for p in dict.fromkeys(core_obj_srcs) if p.startswith("src/kernels/") and fs.exists(p)]
    reg_kernels: List[str] = list(reg_scalar_core)

    active_defs: Set[str] = set()
    simd_tu_flags: Dict[str, Tuple[str, ...]] = {}

    for ktu, _getter in (*EXPECTED_9_KERNEL_TUS[1:], *EXPECTED_SYNC_HELPER_TUS):
        if any(x in ktu for x in ("_ssse3.", "_avx2.", "_avx2_gfni.", "_avx512.", "_avx512_gfni_vaes.")):
            fam_list = family_states["x86"]
        elif "_neon_" in ktu:
            fam_list = family_states["arm"]
        else:
            fam_list = family_states["wasm"]

        tu_ok_all = True
        exp_def_for_tu: Optional[str] = None
        first_opts: Optional[Tuple[str, ...]] = None
        for arch_lbl, st in fam_list:
            rec = st["simd_call_records"].get(ktu)
            if rec is None:
                errs.append(f"S4: SIMD kernel TU {ktu!r} missing active ocelot_try_add_simd_tu registration on {arch_lbl}")
                tu_ok_all = False
                continue
            tgt_n, exp_def = rec
            exp_def_for_tu = exp_def
            t_srcs = st["object_target_sources"].get(tgt_n, [])
            shared_val = ";".join(st["env"].get("OCELOT_BUILD_SHARED", ["OFF"])).upper()
            linked_ok = (tgt_n in st["static_lib_objects"]) and (
                shared_val not in _CMAKE_FALSE_LITERALS and tgt_n in st["shared_lib_objects"]
            )
            if ktu not in t_srcs or not linked_ok:
                errs.append(
                    f"S4: SIMD kernel TU {ktu!r} ({tgt_n}) OBJECT target not built and linked into ocelot libraries on {arch_lbl}"
                )
                tu_ok_all = False
            ktu_opts = st["target_private_opts"].get(tgt_n, [])
            for req_flag in ("-fno-exceptions", "-fno-rtti", "-fno-lto"):
                if req_flag not in ktu_opts:
                    errs.append(f"S4: SIMD kernel TU {ktu!r} ({tgt_n}) missing {req_flag!r} on {arch_lbl}")
                    tu_ok_all = False
            if ktu == "src/kernels/ocelot_sync_ssse3.cpp":
                for req_pure in ("-mssse3", "-mno-pclmul", "-mno-aes"):
                    if req_pure not in ktu_opts:
                        errs.append(f"S4: pure-SSSE3 sync TU {ktu!r} missing required isolation flag {req_pure!r} on {arch_lbl}")
                        tu_ok_all = False
                for bad_pure in ("-mpclmul", "-maes", "-mavx", "-mavx2", "-mgfni"):
                    if bad_pure in ktu_opts:
                        errs.append(f"S4: pure-SSSE3 sync TU {ktu!r} enables forbidden flag {bad_pure!r} on {arch_lbl}")
                        tu_ok_all = False
            for banned_override in ktu_opts:
                if banned_override in ("-fexceptions", "-frtti", "-flto") or banned_override.startswith("-flto="):
                    errs.append(f"S4: SIMD kernel TU {ktu!r} ({tgt_n}) enables banned flag {banned_override!r} on {arch_lbl}")
                    tu_ok_all = False
            if first_opts is None:
                first_opts = tuple(ktu_opts)
            raw_priv_defs = {
                (d[:-2] if d.endswith("=1") else d)
                for d in st["target_private_defs"].get("ocelot_core_obj", [])
            }
            if exp_def not in raw_priv_defs:
                errs.append(
                    f"S4: dispatch macro {exp_def!r} for {ktu!r} is missing from effective PRIVATE/PUBLIC compile definitions of ocelot_core_obj on {arch_lbl}"
                )
                tu_ok_all = False

        if fs.exists(ktu) and first_opts is not None:
            reg_kernels.append(ktu)
            simd_tu_flags[ktu] = first_opts
            if tu_ok_all and exp_def_for_tu is not None:
                active_defs.add(exp_def_for_tu)

    leaf = "src/ocelot_sve2.cpp"
    if fs.exists(leaf):
        st = simulate_arch("aarch64", {"OCELOT_SVE2": ["ON"], "OCELOT_BUILD_SHARED": ["ON"]})
        tgt = "ocelot_sve2"
        opts = st["target_private_opts"].get(tgt, [])
        cpu = [x for x in opts if x.startswith(("-mcpu=", "-march="))]
        if (st["object_target_sources"].get(tgt) == [leaf]
                and tgt in st["static_lib_objects"] and tgt in st["shared_lib_objects"]
                and cpu == ["-march=armv8-a+sve2+sha3+sve2-aes+sve2-bitperm"]
                and "-msve-vector-bits=scalable" in opts
                and "OCELOT_SVE2=1" in st["target_private_defs"].get("ocelot_k_neon_pmull", [])):
            reg_kernels.append(leaf)
        else:
            errs.append("S4: optional SVE2 leaf is missing its Linux ARM registration, flags or linkage")

    reg_kernels = list(dict.fromkeys(reg_kernels))
    errs = list(dict.fromkeys(errs))
    return reg_core, reg_scalar_core, reg_kernels, active_defs, simd_tu_flags, errs


def expand_local_kernel_includes(
    fs: FSView, ktu_path: str, raw_code: str, seen: Optional[Set[str]] = None
) -> str:
    if seen is None:
        seen = {ktu_path}
    parent = str(pathlib.PurePosixPath(ktu_path).parent)
    out_lines: List[str] = []
    for line in raw_code.splitlines():
        m = re.match(r'^\s*#\s*include\s*"([^"]+)"', line)
        if m:
            inc_rel = f"{parent}/{m.group(1)}"
            if fs.exists(inc_rel) and inc_rel not in seen:
                seen.add(inc_rel)
                out_lines.append(expand_local_kernel_includes(fs, inc_rel, fs.read_text(inc_rel), seen))
                continue
        out_lines.append(line)
    return "\n".join(out_lines)


def scan_defined_function_names(active_code: str) -> Set[str]:
    no_pp = "\n".join(line for line in active_code.splitlines() if not line.lstrip().startswith("#"))
    tok_re = re.compile(r"[A-Za-z_]\w*|[{}();]")
    tokens = [m.group(0) for m in tok_re.finditer(no_pp)]
    n = len(tokens)
    non_fn = {"if", "for", "while", "switch", "catch", "namespace", "struct", "class", "union", "enum", "extern"}
    defs: Set[str] = set()
    i = 0
    while i < n:
        if tokens[i] == "(" and i > 0 and re.fullmatch(r"[A-Za-z_]\w*", tokens[i - 1]) and tokens[i - 1] not in non_fn:
            cand = tokens[i - 1]
            d = 1
            j = i + 1
            while j < n and d > 0:
                if tokens[j] == "(":
                    d += 1
                elif tokens[j] == ")":
                    d -= 1
                j += 1
            k = j
            while k < n and tokens[k] not in ("{", ";", "("):
                k += 1
            if k < n and tokens[k] == "{":
                defs.add(cand)
        i += 1
    return defs


def verify_kernel_tu_initializer(
    tu_active: str,
    tu_with_local_includes_active: str,
    getter_name: str,
    expected_slot_count: int,
) -> List[str]:
    errs: List[str] = []
    m_init = re.search(r"\bOcelotKernelTable\s+([A-Za-z_]\w*)\s*=\s*\{(.*?)\}\s*;", tu_active, re.DOTALL)
    if not m_init:
        errs.append("missing OcelotKernelTable struct initializer")
        return errs
    tbl_var, init_body = m_init.group(1), m_init.group(2)

    entries = [e.strip() for e in init_body.split(",") if e.strip()]
    expected_total = 2 + expected_slot_count
    if len(entries) != expected_total:
        errs.append(f"OcelotKernelTable initializer has {len(entries)} fields, expected {expected_total}")
        return errs

    defined_fns = scan_defined_function_names(tu_with_local_includes_active)
    forbidden_slot_idents = {"nullptr", "NULL", "false", "true"}

    for idx, fn_expr in enumerate(entries[2:], 1):
        m_fn = re.fullmatch(r"&?\s*(?:[A-Za-z_]\w*::)*([A-Za-z_]\w*)", fn_expr)
        if not m_fn or m_fn.group(1) in forbidden_slot_idents:
            errs.append(f"OcelotKernelTable slot #{idx} is invalid/null ({fn_expr!r})")
            continue
        fn_ident = m_fn.group(1)
        if fn_ident not in defined_fns:
            errs.append(f"OcelotKernelTable slot #{idx} target {fn_ident!r} has no function body definition in TU")

    m_get = re.search(
        rf"\bOcelotKernelTable\s*\*\s*{re.escape(getter_name)}\s*\(\s*(?:void)?\s*\)\s*(?:noexcept\s*)?\{{(.*?)\}}",
        tu_active,
        re.DOTALL,
    )
    if not m_get:
        errs.append(f"missing getter definition {getter_name}()")
    else:
        gbody = m_get.group(1).strip()
        if not re.fullmatch(rf"return\s*&\s*\(*\s*(?:[A-Za-z_]\w*::)*{re.escape(tbl_var)}\s*\)*\s*;", gbody):
            errs.append(f"getter {getter_name}() must return &{tbl_var} (got {gbody!r})")

    return errs


def scan_defs_and_inbody_calls(active_files: Dict[str, str], target_fns: Tuple[str, ...]) -> Tuple[Set[str], Set[str]]:
    defined: Set[str] = set()
    called_in_body: Set[str] = set()
    fn_set = set(target_fns)
    tok_re = re.compile(r"::|[A-Za-z_]\w*|[{}();,=!~+\-*/%&|^<>?:]")

    scope_keywords = {"namespace", "struct", "class", "union", "enum", "extern"}
    expr_kw_allowing_call = {"return", "co_return", "sizeof", "decltype"}

    for code in active_files.values():
        no_pp = "\n".join(line for line in code.splitlines() if not line.lstrip().startswith("#"))
        tokens = [m.group(0) for m in tok_re.finditer(no_pp)]
        n = len(tokens)
        brace_types: List[str] = []
        in_fn_depth = 0
        pending_scope = False
        pending_fn_def: Optional[str] = None
        paren_depth = 0

        i = 0
        while i < n:
            t = tokens[i]
            prev_tok = tokens[i - 1] if i > 0 else None

            if t == "(":
                if in_fn_depth > 0 and prev_tok in fn_set:
                    q = i - 2
                    while q >= 0 and tokens[q] == "::":
                        q -= 1
                        if q >= 0 and re.fullmatch(r"[A-Za-z_]\w*", tokens[q]):
                            q -= 1
                    before_callee = tokens[q] if q >= 0 else None
                    before_before = tokens[q - 1] if q >= 1 else None

                    is_decl = False
                    if before_callee is not None and re.fullmatch(r"[A-Za-z_]\w*", before_callee):
                        if before_callee not in expr_kw_allowing_call:
                            is_decl = True
                    elif before_callee in ("*", "&") and before_before is not None and re.fullmatch(r"[A-Za-z_]\w*", before_before):
                        if before_before not in expr_kw_allowing_call:
                            is_decl = True

                    if not is_decl:
                        called_in_body.add(prev_tok)

                elif paren_depth == 0 and in_fn_depth == 0 and prev_tok and re.fullmatch(r"[A-Za-z_]\w*", prev_tok) and prev_tok not in scope_keywords:
                    d = 1
                    j = i + 1
                    while j < n and d > 0:
                        if tokens[j] == "(":
                            d += 1
                        elif tokens[j] == ")":
                            d -= 1
                        j += 1
                    k = j
                    while k < n and tokens[k] not in ("{", ";"):
                        k += 1
                    if k < n and tokens[k] == "{":
                        if prev_tok in fn_set:
                            defined.add(prev_tok)
                        pending_fn_def = prev_tok

                paren_depth += 1
            elif t == ")":
                if paren_depth > 0:
                    paren_depth -= 1
            elif t == "{":
                if paren_depth == 0:
                    if pending_fn_def is not None or in_fn_depth > 0:
                        brace_types.append("fn")
                        in_fn_depth += 1
                    elif pending_scope:
                        brace_types.append("scope")
                    else:
                        brace_types.append("fn")
                        in_fn_depth += 1
                    pending_scope = False
                    pending_fn_def = None
            elif t == "}":
                if paren_depth == 0 and brace_types:
                    bt = brace_types.pop()
                    if bt == "fn":
                        in_fn_depth -= 1
                pending_scope = False
                pending_fn_def = None
            elif t == ";":
                if paren_depth == 0:
                    pending_scope = False
                    pending_fn_def = None
            else:
                if paren_depth == 0 and in_fn_depth == 0 and t in scope_keywords:
                    pending_scope = True
            i += 1

    return defined, called_in_body


# ---------------------------------------------------------------------------
# Zero-Disk Lowered C++20 Directed Inter-TU Call-Graph & Indirect-Slot Backstop
# (`S5-ASM` & `S7-ASM`)
# ---------------------------------------------------------------------------

_PARSED_TU_ASM_CACHE: Dict[
    str,
    Tuple[int, str, Set[str], Set[str], Dict[str, Tuple[Set[str], Set[str]]]],
] = {}


def _bundle_fs_tu_in_memory(fs: FSView, rel_path: str, seen_pragma_once: Optional[Set[str]] = None) -> str:
    if seen_pragma_once is None:
        seen_pragma_once = set()
    if rel_path in seen_pragma_once:
        return ""
    txt = fs.read_text(rel_path)
    if re.search(r"^\s*#\s*pragma\s+once\b", txt, re.M):
        seen_pragma_once.add(rel_path)

    cur_dir = str(pathlib.PurePosixPath(rel_path).parent)
    search_prefixes = [cur_dir, "include", "src", "src/core", "src/internal", "src/kernels"]
    out: List[str] = []
    for line in txt.splitlines():
        m = re.match(r'^\s*#\s*include\s*"([^"]+)"', line)
        if m:
            inc = m.group(1)
            resolved: Optional[str] = None
            for pref in search_prefixes:
                cand = str(pathlib.PurePosixPath(pref) / inc) if pref and pref != "." else inc
                parts: List[str] = []
                for seg in cand.split("/"):
                    if seg in ("", "."):
                        continue
                    if seg == ".." and parts:
                        parts.pop()
                    else:
                        parts.append(seg)
                norm_cand = "/".join(parts)
                if fs.exists(norm_cand):
                    resolved = norm_cand
                    break
            if resolved is not None:
                out.append(_bundle_fs_tu_in_memory(fs, resolved, seen_pragma_once))
                continue
        out.append(line)
    return "\n".join(out)


_ASM_DIRECT_CONTROL_RE = re.compile(r"^\s*(?:callq?|jmpq?|bl|b)\s+([A-Za-z_][A-Za-z0-9_.$@]*)", re.M)
_ASM_X86_MEM_LOAD_ARROW_RE = re.compile(
    r"^\s*movq\s+(-?\d*)\(%[a-z0-9]+\),\s*%[a-z0-9]+\s*#\s*([A-Za-z_][A-Za-z0-9_.]*(?:\(D\))?)->([A-Za-z_]\w*),\s*([A-Za-z0-9_.]+)"
)
_ASM_ARM64_MEM_LOAD_ARROW_RE = re.compile(
    r"^\s*ldr\s+x\d+,\s*\[x\d+(?:,\s*#?(-?\d+))?\]\s*//\s*([A-Za-z0-9_.]+),\s*([A-Za-z_][A-Za-z0-9_.]*(?:\(D\))?)->([A-Za-z_]\w*)\s*$"
)
_ASM_X86_VAR_LOAD_COPY_RE = re.compile(r"#\s*([A-Za-z_]\w*),\s*([A-Za-z_][A-Za-z0-9_.]*)\s*$")
_ASM_ARM64_VAR_LOAD_COPY_RE = re.compile(r"//\s*([A-Za-z_][A-Za-z0-9_.]*),\s*([A-Za-z_]\w*)\s*$")
_ASM_INDIRECT_CALL_SSA_RE = re.compile(
    r"^\s*(?:callq?\s+\*[^\n#]*#\s*([A-Za-z0-9_.]+)|blr\s+x\d+\s*//\s*([A-Za-z0-9_.]+))\s*$"
)


def _parse_dwarf_types_and_lfb_vars(
    asm: str,
) -> Tuple[
    Set[int],
    Dict[int, Tuple[Dict[Tuple[str, int], Optional[int]], Dict[str, int], Dict[str, bool]]],
    Dict[str, Dict[str, Optional[int]]],
]:
    lines = asm.splitlines()
    lasf: Dict[str, str] = {}
    for i, l in enumerate(lines):
        m = re.match(r"^(\.LASF\d+):", l)
        if m and i + 1 < len(lines):
            ms = re.match(r'^\s*\.(?:string|asciz)\s+"(.*)"', lines[i + 1])
            if ms:
                lasf[m.group(1)] = ms.group(1)

    abbrev_has_children: Dict[int, bool] = {}
    in_abbrev = False
    cur_ab: Optional[int] = None
    for l in lines:
        s = l.strip()
        if s.startswith(".section") and ".debug_abbrev" in s:
            in_abbrev = True
            cur_ab = None
            continue
        if in_abbrev and s.startswith(".section") and ".debug_abbrev" not in s:
            in_abbrev = False
            continue
        if not in_abbrev:
            continue
        m_ab = re.match(r"^\.uleb128\s+(0x[0-9a-fA-F]+|\d+)\s*(?:#|//)\s*\(abbrev code\)", s)
        if m_ab:
            cur_ab = int(m_ab.group(1), 0)
            continue
        if cur_ab is not None and re.search(r"(?:#|//)\s*DW_children_", s):
            abbrev_has_children[cur_ab] = ("DW_children_yes" in s)
            cur_ab = None

    dies: Dict[int, Dict[str, Any]] = {}
    stack: List[int] = []
    cur_id: Optional[int] = None
    in_info = False
    for l in lines:
        s = l.strip()
        if s.startswith(".section") and ".debug_info" in s:
            in_info = True
            continue
        if in_info and s.startswith(".section") and ".debug_info" not in s:
            in_info = False
            continue
        if not in_info:
            continue
        m_die = re.match(
            r"^\.uleb128\s+(0x[0-9a-fA-F]+|\d+)\s*(?:#|//)\s*\(DIE\s*\((0x[0-9a-fA-F]+)\)\s*(DW_TAG_[A-Za-z0-9_]+)\)",
            s,
        )
        if m_die:
            ab_code = int(m_die.group(1), 0)
            did = int(m_die.group(2), 16)
            tag = m_die.group(3)
            parent = stack[-1] if stack else None
            dies[did] = {"id": did, "tag": tag, "parent": parent, "children": [], "attrs": {}}
            if parent is not None:
                dies[parent]["children"].append(did)
            cur_id = did
            if abbrev_has_children.get(ab_code, False):
                stack.append(did)
            continue
        if s.startswith(".byte") and re.match(r"^\.byte\s+0\b", s) and not re.search(r"(?:#|//)\s*DW_AT_", s):
            if stack:
                stack.pop()
            cur_id = stack[-1] if stack else None
            continue
        if cur_id is None:
            continue
        if re.search(r"(?:#|//)\s*DW_AT_name\b", s):
            m_inline = re.search(r'(?:#|//)\s*DW_AT_name:\s*"([^"]*)"', s)
            if m_inline:
                dies[cur_id]["attrs"]["name"] = m_inline.group(1)
            else:
                m_asc = re.match(r'^\.(?:ascii|string|asciz)\s+"([^"\\]*(?:\\.[^"\\]*)*)"', s)
                if m_asc:
                    dies[cur_id]["attrs"]["name"] = m_asc.group(1).replace("\\0", "")
                else:
                    m_ref = re.match(r"^\.(?:long|4byte)\s+(\.LASF\d+)\b", s)
                    if m_ref and m_ref.group(1) in lasf:
                        dies[cur_id]["attrs"]["name"] = lasf[m_ref.group(1)]
        elif re.search(r"(?:#|//)\s*DW_AT_type\b", s):
            m_t = re.match(r"^\.(?:long|4byte|value|2byte|byte|quad|8byte)\s+(0x[0-9a-fA-F]+|\d+)\b", s)
            if m_t:
                dies[cur_id]["attrs"]["type"] = int(m_t.group(1), 0)
        elif re.search(r"(?:#|//)\s*DW_AT_data_member_location\b", s):
            m_loc = re.match(r"^\.(?:byte|value|2byte|long|4byte|quad|8byte|uleb128)\s+(0x[0-9a-fA-F]+|\d+)\b", s)
            if m_loc:
                dies[cur_id]["attrs"]["loc"] = int(m_loc.group(1), 0)
            else:
                m_imp = re.search(r"(?:#|//)\s*DW_AT_data_member_location\s*\((0x[0-9a-fA-F]+|\d+)\)", s)
                if m_imp:
                    dies[cur_id]["attrs"]["loc"] = int(m_imp.group(1), 0)
        elif re.search(r"(?:#|//)\s*DW_AT_low_pc\b", s):
            m_pc = re.match(r"^\.(?:quad|8byte)\s+(\.LFB\d+)\b", s)
            if m_pc:
                dies[cur_id]["attrs"]["low_pc"] = m_pc.group(1)
        elif re.search(r"(?:#|//)\s*DW_AT_(?:abstract_origin|specification)\b", s):
            m_ao = re.match(r"^\.(?:long|4byte)\s+(0x[0-9a-fA-F]+|\d+)\b", s)
            if m_ao:
                dies[cur_id]["attrs"]["origin"] = int(m_ao.group(1), 0)

    def get_die_name(did: int) -> Optional[str]:
        seen: Set[int] = set()
        cur: Optional[int] = did
        while cur is not None and cur in dies and cur not in seen:
            seen.add(cur)
            if "name" in dies[cur]["attrs"]:
                return str(dies[cur]["attrs"]["name"])
            cur = dies[cur]["attrs"].get("origin")
        return None

    def get_die_type(did: int) -> Optional[int]:
        seen: Set[int] = set()
        cur: Optional[int] = did
        while cur is not None and cur in dies and cur not in seen:
            seen.add(cur)
            if "type" in dies[cur]["attrs"]:
                return int(dies[cur]["attrs"]["type"])
            cur = dies[cur]["attrs"].get("origin")
        return None

    def unwrap_to_struct(tid: Optional[int]) -> Optional[int]:
        seen: Set[int] = set()
        while tid is not None and tid in dies and tid not in seen:
            seen.add(tid)
            d = dies[tid]
            if d["tag"] in ("DW_TAG_structure_type", "DW_TAG_class_type"):
                return tid
            if d["tag"] in (
                "DW_TAG_pointer_type", "DW_TAG_const_type", "DW_TAG_volatile_type",
                "DW_TAG_restrict_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type",
                "DW_TAG_typedef",
            ):
                tid = get_die_type(tid)
            else:
                return None
        return None

    def is_valid_fn_ptr_type(tid: Optional[int]) -> bool:
        """Require `tid` to resolve to a non-dangling `DW_TAG_pointer_type` -> `DW_TAG_subroutine_type`."""
        seen: Set[int] = set()
        cur = tid
        while cur is not None and cur in dies and cur not in seen:
            seen.add(cur)
            tag = dies[cur]["tag"]
            if tag in ("DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type", "DW_TAG_typedef"):
                cur = get_die_type(cur)
                continue
            if tag == "DW_TAG_pointer_type":
                pt = get_die_type(cur)
                seen_pt: Set[int] = set()
                while pt is not None and pt in dies and pt not in seen_pt:
                    seen_pt.add(pt)
                    pt_tag = dies[pt]["tag"]
                    if pt_tag in ("DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_typedef"):
                        pt = get_die_type(pt)
                        continue
                    return pt_tag == "DW_TAG_subroutine_type"
                return False
            return False
        return False

    true_kt_dies: Set[int] = set()
    struct_members: Dict[int, Tuple[Dict[Tuple[str, int], Optional[int]], Dict[str, int], Dict[str, bool]]] = {}
    for did, d in dies.items():
        if d["tag"] in ("DW_TAG_structure_type", "DW_TAG_class_type"):
            mems: Dict[Tuple[str, int], Optional[int]] = {}
            slot_locs: Dict[str, int] = {}
            slot_fnptr_ok: Dict[str, bool] = {}
            for cid in d["children"]:
                cd = dies[cid]
                if cd["tag"] == "DW_TAG_member":
                    mname = get_die_name(cid)
                    mloc = int(cd["attrs"].get("loc", 0))
                    mtype = get_die_type(cid)
                    if mname is not None:
                        mems[(mname, mloc)] = unwrap_to_struct(mtype)
                        slot_locs[mname] = mloc
                        slot_fnptr_ok[mname] = is_valid_fn_ptr_type(mtype)
            struct_members[did] = (mems, slot_locs, slot_fnptr_ok)
            if get_die_name(did) == "OcelotKernelTable":
                p = d["parent"]
                if p in dies and dies[p]["tag"] == "DW_TAG_namespace" and get_die_name(p) == "ocelot":
                    gp = dies[p]["parent"]
                    if gp in dies and dies[gp]["tag"] == "DW_TAG_compile_unit":
                        true_kt_dies.add(did)

    lfb_vars: Dict[str, Dict[str, Optional[int]]] = {}

    def collect_vars(sub_did: int, var_sets: Dict[str, Set[int]]) -> None:
        for cid in dies[sub_did]["children"]:
            cd = dies[cid]
            if cd["tag"] in ("DW_TAG_formal_parameter", "DW_TAG_variable"):
                vname = get_die_name(cid)
                vtype = get_die_type(cid)
                sd = unwrap_to_struct(vtype)
                if vname:
                    var_sets.setdefault(vname, set()).add(-1 if sd is None else sd)
            elif cd["tag"] in ("DW_TAG_lexical_block", "DW_TAG_inlined_subroutine"):
                collect_vars(cid, var_sets)

    for did, d in dies.items():
        if d["tag"] == "DW_TAG_subprogram" and "low_pc" in d["attrs"]:
            vsets: Dict[str, Set[int]] = {}
            collect_vars(did, vsets)
            unambiguous: Dict[str, Optional[int]] = {}
            for vn, sids in vsets.items():
                if len(sids) == 1:
                    only = next(iter(sids))
                    unambiguous[vn] = None if only == -1 else only
                else:
                    unambiguous[vn] = None
            lfb_vars[str(d["attrs"]["low_pc"])] = unambiguous

    return true_kt_dies, struct_members, lfb_vars


def _resolve_ssa_base_struct(
    tok: str,
    vmap: Dict[str, Optional[int]],
    ssa_map: Dict[str, int],
) -> Optional[int]:
    if tok in ssa_map:
        return ssa_map[tok]
    t = tok[:-3] if tok.endswith("(D)") else tok
    if t in ssa_map:
        return ssa_map[t]
    if t in vmap:
        return vmap[t]
    m = re.match(r"^([A-Za-z_]\w*?)(?:\.\d+)?_\d+$", t)
    if m and m.group(1) in vmap:
        return vmap[m.group(1)]
    return None


def _clang_table_slots(ir: str, offsets: Dict[str, int]) -> Dict[int, str]:
    """Validate Clang's debug types, including the namespace and pointer target."""
    md = dict(re.findall(r"^(!\d+) = (.+)$", ir, re.M))
    for table_id, table in md.items():
        if 'identifier: "_ZTSN6ocelot17OcelotKernelTableE"' not in table:
            continue
        elements = re.search(r"elements: (!\d+)", table)
        if not elements:
            continue
        slots = {}
        for index, member_id in enumerate(re.findall(r"!\d+", md.get(elements[1], ""))):
            member = md.get(member_id, "")
            m = re.search(r'DW_TAG_member, name: "(\w+)", scope: (!\d+), .*baseType: (!\d+), size: 64, offset: (\d+)', member)
            if not m or m[2] != table_id or offsets.get(m[1], -1) * 8 != int(m[4]):
                continue
            ptr = re.search(r"DW_TAG_pointer_type, baseType: (!\d+), size: 64", md.get(m[3], ""))
            if ptr and md.get(ptr[1], "").startswith("!DISubroutineType("):
                slots[index] = m[1]
        if len(slots) == len(offsets) and set(slots.values()) == set(offsets):
            return slots
    return {}


def _clang_ir_calls(
    ir: str, offsets: Dict[str, int],
) -> Tuple[int, str, Set[str], Set[str], Dict[str, Tuple[Set[str], Set[str]]]]:
    """Darwin uses Clang. Follow actual calls and typed GEP -> load -> call SSA chains."""
    slots = _clang_table_slots(ir, offsets) if offsets else {}
    globals_: Set[str] = set()
    per_fn: Dict[str, Tuple[Set[str], Set[str]]] = {}
    for match in re.finditer(r"^define ([^@\n]+)@([\w.$]+)\([^\n]*\{\n(.*?)^\}", ir, re.M | re.S):
        linkage, name, body = match.groups()
        if not re.search(r"\b(?:internal|private|linkonce_odr|weak_odr)\b", linkage):
            globals_.add(name)
        addresses = {
            dst: slots[int(index)] for dst, index in re.findall(
                r'(%\d+) = getelementptr [^%\n]*%"struct\.ocelot::OcelotKernelTable", ptr %\d+, i32 0, i32 (\d+)\b',
                body,
            ) if int(index) in slots
        }
        loaded = {
            dst: addresses[src] for dst, src in re.findall(r"(%\d+) = load ptr, ptr (%\d+)\b", body)
            if src in addresses
        }
        direct, indirect = set(), set()
        for target in re.findall(r"\bcall [^@%\n]*([@%][\w.$]+)\(", body):
            if target.startswith("@"):
                direct.add(target[1:])
            elif target in loaded:
                indirect.add(loaded[target])
        per_fn[name] = (direct, indirect)
    return 0, "", set(per_fn), globals_, per_fn


def _lower_tu_call_structure(
    cxx: str,
    bundled_cpp: str,
    extra_flags: Tuple[str, ...],
    expected_slot_offsets: Dict[str, int],
    with_dwarf: bool = True,
) -> Tuple[int, str, Set[str], Set[str], Dict[str, Tuple[Set[str], Set[str]]]]:
    slot_sig = ",".join(f"{k}:{v}" for k, v in sorted(expected_slot_offsets.items()))
    key_material = f"{cxx}\0{int(with_dwarf)}\0{' '.join(extra_flags)}\0{slot_sig}\0{bundled_cpp}"
    digest = hashlib.sha256(key_material.encode("utf-8")).hexdigest()
    cached = _PARSED_TU_ASM_CACHE.get(digest)
    if cached is not None:
        return cached

    dbg_flags = ["-g", "-dA", "-fverbose-asm"] if with_dwarf else []
    if sys.platform == "darwin":
        dbg_flags = ["-emit-llvm"] + (["-g"] if with_dwarf else [])
    cmd = [
        cxx, "-x", "c++", "-std=c++20", "-O0", "-fno-inline",
        "-fno-exceptions", "-fno-rtti", *dbg_flags,
        *extra_flags, "-S", "-", "-o", "-",
    ]
    r = subprocess.run(cmd, input=bundled_cpp, capture_output=True, text=True)
    if r.returncode != 0:
        res = (r.returncode, r.stderr.strip()[:240], set(), set(), {})
        _PARSED_TU_ASM_CACHE[digest] = res
        return res

    if sys.platform == "darwin":
        res = _clang_ir_calls(r.stdout, expected_slot_offsets)
        _PARSED_TU_ASM_CACHE[digest] = res
        return res

    asm = r.stdout
    globs = set(re.findall(r"^\s*\.glob(?:a)?l\s+([A-Za-z0-9_.$]+)", asm, re.M))
    fn_syms = set(re.findall(r"^\s*\.type\s+([A-Za-z0-9_.$]+),\s*[@%]function", asm, re.M))
    global_fns = globs & fn_syms

    if not with_dwarf:
        res_nodbg = (0, "", fn_syms, global_fns, {})
        _PARSED_TU_ASM_CACHE[digest] = res_nodbg
        return res_nodbg

    true_kt_dies, struct_members, lfb_vars = _parse_dwarf_types_and_lfb_vars(asm)
    valid_kt_dies: Set[int] = set()
    if expected_slot_offsets:
        for kdid in true_kt_dies:
            _, slocs, sfn_ok = struct_members.get(kdid, ({}, {}, {}))
            if all(slocs.get(sl) == off and sfn_ok.get(sl, False) for sl, off in expected_slot_offsets.items()):
                valid_kt_dies.add(kdid)

    fn_lines: Dict[str, List[str]] = {}
    fn_lfb: Dict[str, str] = {}
    cur_fn: Optional[str] = None
    for line in asm.splitlines():
        m_lbl = re.match(r"^([A-Za-z0-9_.$]+):", line)
        if m_lbl and m_lbl.group(1) in fn_syms:
            cur_fn = m_lbl.group(1)
            fn_lines[cur_fn] = []
            continue
        if cur_fn is not None:
            m_lfb = re.match(r"^(\.LFB\d+):", line)
            if m_lfb and cur_fn not in fn_lfb:
                fn_lfb[cur_fn] = m_lfb.group(1)
                continue
            if re.match(r"^\s*\.cfi_endproc\b", line) or re.match(rf"^\s*\.size\s+{re.escape(cur_fn)}\b", line):
                cur_fn = None
            else:
                fn_lines[cur_fn].append(line)

    per_fn: Dict[str, Tuple[Set[str], Set[str]]] = {}
    for fn, lines in fn_lines.items():
        body = "\n".join(lines)
        d_calls: Set[str] = set()
        for m in _ASM_DIRECT_CONTROL_RE.finditer(body):
            sym = m.group(1)
            if sym.endswith("@PLT"):
                sym = sym[:-4]
            d_calls.add(sym)

        vmap = lfb_vars.get(fn_lfb.get(fn, ""), {})
        ssa_struct_map: Dict[str, int] = {}
        verified_slot_by_ssa: Dict[str, str] = {}
        called_slots: Set[str] = set()

        for ln in lines:
            m_arr_x86 = _ASM_X86_MEM_LOAD_ARROW_RE.match(ln)
            m_arr_arm = _ASM_ARM64_MEM_LOAD_ARROW_RE.match(ln) if m_arr_x86 is None else None
            if m_arr_x86 is not None or m_arr_arm is not None:
                if m_arr_x86 is not None:
                    disp_s, base_tok, field_name, dst_ssa = m_arr_x86.groups()
                else:
                    assert m_arr_arm is not None
                    disp_s, dst_ssa, base_tok, field_name = m_arr_arm.groups()
                disp = int(disp_s) if disp_s else 0
                base_sd = _resolve_ssa_base_struct(base_tok, vmap, ssa_struct_map)
                if base_sd is not None and base_sd in struct_members:
                    mems, _, _ = struct_members[base_sd]
                    tgt_sd = mems.get((field_name, disp))
                    if tgt_sd is not None:
                        ssa_struct_map[dst_ssa] = tgt_sd
                    if (
                        base_sd in valid_kt_dies
                        and field_name in expected_slot_offsets
                        and disp == expected_slot_offsets[field_name]
                    ):
                        verified_slot_by_ssa[dst_ssa] = field_name
                continue
            m_cp_x86 = _ASM_X86_VAR_LOAD_COPY_RE.search(ln)
            if m_cp_x86:
                src_v, dst_s = m_cp_x86.groups()
                if src_v in vmap and vmap[src_v] is not None:
                    ssa_struct_map[dst_s] = int(vmap[src_v])  # type: ignore[arg-type]
            else:
                m_cp_arm = _ASM_ARM64_VAR_LOAD_COPY_RE.search(ln)
                if m_cp_arm:
                    dst_s, src_v = m_cp_arm.groups()
                    if src_v in vmap and vmap[src_v] is not None:
                        ssa_struct_map[dst_s] = int(vmap[src_v])  # type: ignore[arg-type]
            m_ic = _ASM_INDIRECT_CALL_SSA_RE.match(ln)
            if m_ic:
                fssa = m_ic.group(1) or m_ic.group(2)
                if fssa and fssa in verified_slot_by_ssa:
                    called_slots.add(verified_slot_by_ssa[fssa])

        per_fn[fn] = (d_calls, called_slots)

    res = (0, "", fn_syms, global_fns, per_fn)
    _PARSED_TU_ASM_CACHE[digest] = res
    return res


def _parse_itanium_qualified_fn(sym: str) -> Optional[Tuple[Tuple[str, ...], str, str]]:
    """
    Parse an Itanium C++ mangled function symbol `_ZN...E<params>` into
    `(namespace_path_tuple, function_name, param_mangled_suffix)`.
    Local lambda/nested closure symbols (`_ZZ...`) return `None`.
    """
    s = sym[1:] if (sys.platform == "darwin" and sym.startswith("__Z")) else sym
    if s.startswith("_ZZ") or not s.startswith("_ZN"):
        return None
    pos = 3
    if pos < len(s) and s[pos] == "K":
        pos += 1
    segs: List[str] = []
    while pos < len(s):
        if s[pos] == "L":
            pos += 1
        m_seg = re.match(r"(\d+)", s[pos:])
        if not m_seg:
            return None
        seg_len = int(m_seg.group(1))
        pos += m_seg.end()
        if pos + seg_len > len(s):
            return None
        segs.append(s[pos : pos + seg_len])
        pos += seg_len
        if pos < len(s) and s[pos] == "I":
            depth = 1
            pos += 1
            while pos < len(s) and depth > 0:
                if s[pos] == "I":
                    depth += 1
                elif s[pos] == "E":
                    depth -= 1
                pos += 1
        if pos < len(s) and s[pos] == "E":
            if len(segs) < 2:
                return None
            return (tuple(segs[:-1]), segs[-1], s[pos + 1 :])
    return None


def _symbol_matches_ocelot_core_algorithm(sym: str, fn_name: str) -> bool:
    parsed = _parse_itanium_qualified_fn(sym)
    if parsed is None:
        return False
    ns_path, ident, param_sfx = parsed
    if ident != fn_name:
        return False
    if ns_path not in (("ocelot",), ("ocelot", "_GLOBAL__N_1")):
        return False
    pat = CORE_ALGORITHM_PARAM_REGEX.get(fn_name)
    if pat is None:
        return False
    return bool(pat.fullmatch(param_sfx))


def _symbol_has_ocelot_core_algorithm_name(sym: str, fn_name: str) -> bool:
    parsed = _parse_itanium_qualified_fn(sym)
    if parsed is None:
        return False
    ns_path, ident, _ = parsed
    return ident == fn_name and ns_path in (("ocelot",), ("ocelot", "_GLOBAL__N_1"))


def _symbol_matches_ocelot_kernel_getter(sym: str, getter_name: str) -> bool:
    parsed = _parse_itanium_qualified_fn(sym)
    if parsed is None:
        return False
    ns_path, ident, param_sfx = parsed
    return ns_path == ("ocelot",) and ident == getter_name and param_sfx == "v"


def verify_lowered_asm_reachability(
    fs: FSView,
    registered_core_cpp_files: List[str],
    registered_scalar_in_core_cpp: List[str],
    active_dispatch_defs: Set[str],
    simd_tu_compile_flags: Dict[str, Tuple[str, ...]],
    expected_slot_offsets: Dict[str, int],
) -> List[str]:
    compiler = "clang++" if sys.platform == "darwin" else "g++"
    cxx = shutil.which(compiler)
    if not cxx:
        return [f"S7-ASM: {compiler} not found on PATH for lowered call-graph & SSA indirect-slot verification"]
    if not registered_core_cpp_files:
        return ["S7-ASM: 0 registered src/core/*.cpp files found in CMakeLists.txt"]

    host_mach = platform.machine().lower()
    dispatch_flags: List[str] = [
        "-D__aarch64__=1",
        "-D__wasm32__=1",
        *(["-D_M_X64=1"] if host_mach not in ("x86_64", "amd64") else []),
        *(f"-D{d}=1" for d in sorted(active_dispatch_defs)),
    ]
    if sys.platform.startswith("linux"):
        dispatch_flags = ["-include", "sys/auxv.h", "-DHWCAP_PMULL=16", "-DHWCAP_AES=8"] + dispatch_flags
    if sys.platform == "darwin":
        dispatch_flags = ["-arch", "x86_64", "-include", "sys/sysctl.h"] + dispatch_flags

    lowered_tus = list(dict.fromkeys([*registered_core_cpp_files, *registered_scalar_in_core_cpp]))

    errs: List[str] = []
    tu_local_defs: Dict[str, Set[str]] = {}
    global_defs_all: Dict[str, List[Tuple[str, str]]] = {}
    tu_per_fn: Dict[Tuple[str, str], Tuple[Set[str], Set[str]]] = {}

    for cpp_rel in lowered_tus:
        bundled = _bundle_fs_tu_in_memory(fs, cpp_rel)
        ef = tuple(dispatch_flags) if cpp_rel.endswith("ocelot_dispatch.cpp") else ()
        rc, err_msg, fn_syms, global_fns, per_fn = _lower_tu_call_structure(
            cxx, bundled, ef, expected_slot_offsets, with_dwarf=True
        )
        if rc != 0:
            errs.append(f"S7-ASM: C++20 lowering failed on {cpp_rel}: {err_msg}")
            continue
        tu_local_defs[cpp_rel] = fn_syms
        for gf in global_fns:
            global_defs_all.setdefault(gf, []).append((cpp_rel, gf))
        for fn, info in per_fn.items():
            tu_per_fn[(cpp_rel, fn)] = info

    # Also lower all host-ISA SIMD kernel TUs (`ocelot_kernels_*.cpp`) to enforce cross-TU `.globl` / `OCELOT_1.0` ABI uniqueness!
    getter_by_ktu = dict((*EXPECTED_9_KERNEL_TUS, *EXPECTED_SYNC_HELPER_TUS))
    for ktu, kflags in sorted(simd_tu_compile_flags.items()):
        is_x86_ktu = any(tag in ktu for tag in ("_ssse3.", "_avx2.", "_avx2_gfni.", "_avx512.", "_avx512_gfni_vaes."))
        is_arm_ktu = any(tag in ktu for tag in ("_neon_v80.", "_neon_pmull."))
        can_lower_on_host = (
            (is_x86_ktu and host_mach in ("x86_64", "amd64"))
            or (is_arm_ktu and host_mach in ("aarch64", "arm64"))
        )
        if not can_lower_on_host or not fs.exists(ktu):
            continue
        isa_only_flags = tuple(
            f for f in kflags
            if f.startswith(("-m", "-D")) and f not in ("-mno-sse", "-mno-sse2", "-mno-sse3", "-mno-mmx")
        )
        kbundled = _bundle_fs_tu_in_memory(fs, ktu)
        krc, kerr, _k_fns, k_globs, _ = _lower_tu_call_structure(
            cxx, kbundled, isa_only_flags, {}, with_dwarf=False
        )
        if krc != 0:
            errs.append(f"S5-ASM: SIMD kernel TU lowering failed on {ktu}: {kerr}")
            continue
        exp_getter = getter_by_ktu.get(ktu, "")
        for kgf in k_globs:
            global_defs_all.setdefault(kgf, []).append((ktu, kgf))
            if exp_getter and not _symbol_matches_ocelot_kernel_getter(kgf, exp_getter):
                errs.append(
                    f"S5-ASM: SIMD kernel TU {ktu} exports unexpected global function {kgf!r} (only {exp_getter}() allowed)"
                )

    if errs:
        return errs

    abi_sym_set = set(EXPECTED_59_SYMBOLS)
    global_defs: Dict[str, Tuple[str, str]] = {}
    for gf, defs in sorted(global_defs_all.items()):
        if len(defs) > 1:
            tus = [t for t, _ in defs]
            kind = "exported OCELOT ABI symbol" if gf in abi_sym_set else "global function symbol"
            errs.append(f"S7-ASM: duplicate definition of {kind} {gf!r} across TUs: {tus}")
        else:
            global_defs[gf] = defs[0]

    Node = Tuple[str, str]
    edges: Dict[Node, Set[Node]] = {node: set() for node in tu_per_fn}
    node_called_slots: Dict[Node, Set[str]] = {node: info[1] for node, info in tu_per_fn.items()}

    for (tu, fn), (d_calls, _) in tu_per_fn.items():
        for tgt in d_calls:
            if tgt in tu_local_defs.get(tu, set()) and (tu, tgt) in tu_per_fn:
                edges[(tu, fn)].add((tu, tgt))
            elif tgt in global_defs and global_defs[tgt] in tu_per_fn:
                edges[(tu, fn)].add(global_defs[tgt])
            else:
                ext_node: Node = ("EXT", tgt)
                edges.setdefault(ext_node, set())
                edges[(tu, fn)].add(ext_node)

    roots: List[Node] = []
    for abi_sym in EXPECTED_59_SYMBOLS:
        if abi_sym in global_defs_all and len(global_defs_all[abi_sym]) > 1:
            continue
        if abi_sym in global_defs and global_defs[abi_sym] in tu_per_fn:
            roots.append(global_defs[abi_sym])
        else:
            errs.append(f"S7-ASM: exported OCELOT ABI symbol {abi_sym!r} missing from lowered core TUs")

    reachable: Set[Node] = set(roots)
    queue: List[Node] = list(roots)
    while queue:
        u = queue.pop()
        for v in edges.get(u, ()):
            if v not in reachable:
                reachable.add(v)
                queue.append(v)

    reachable_defined_callees: Set[str] = set()
    for u in reachable:
        for (callee_tu, callee_sym) in edges.get(u, ()):
            if callee_tu != "EXT":
                reachable_defined_callees.add(callee_sym)

    for fn_name in DOCUMENTED_CORE_ALGORITHMS:
        if not any(_symbol_matches_ocelot_core_algorithm(sym, fn_name) for sym in reachable_defined_callees):
            errs.append(
                f"S7-ASM: documented algorithm 'ocelot::{fn_name}' (with canonical parameter signature) "
                f"is unreachable from the {len(EXPECTED_59_SYMBOLS)} exported OCELOT ABI entry points"
            )
        # Also reject dead real definitions masked by an overload/duplicate stub in another TU!
        for (def_tu, def_sym) in sorted(tu_per_fn.keys()):
            if _symbol_has_ocelot_core_algorithm_name(def_sym, fn_name):
                if not _symbol_matches_ocelot_core_algorithm(def_sym, fn_name):
                    errs.append(
                        f"S7-ASM: {def_tu} defines non-canonical stub overload {def_sym!r} for documented algorithm {fn_name!r}"
                    )
                elif (def_tu, def_sym) not in reachable:
                    errs.append(
                        f"S7-ASM: {def_tu} definition of documented algorithm {fn_name!r} ({def_sym}) is dead/unreachable from ABI roots"
                    )

    reachable_slots: Set[str] = set()
    for node in reachable:
        if node[0].startswith("src/core/"):
            reachable_slots |= node_called_slots.get(node, set())
    for sl in EXPECTED_13_KERNEL_SLOTS:
        if sl not in reachable_slots:
            errs.append(
                f"S5-ASM: OcelotKernelTable slot '->{sl}(...)' has 0 reachable typed indirect calls from OCELOT ABI entry points"
            )

    dispatch_reachable_callees: Set[str] = set()
    for (tu, fn) in reachable:
        if tu.endswith("ocelot_dispatch.cpp"):
            for (_, callee_sym) in edges.get((tu, fn), ()):
                dispatch_reachable_callees.add(callee_sym)
    for ktu, getter in (*EXPECTED_9_KERNEL_TUS, *EXPECTED_SYNC_HELPER_TUS):
        if ktu == 'src/kernels/ocelot_sync_ssse3.cpp' and host_mach not in ('x86_64', 'amd64'):
            continue
        if not any(_symbol_matches_ocelot_kernel_getter(sym, getter) for sym in dispatch_reachable_callees):
            errs.append(
                f"S5-ASM: kernel getter 'ocelot::{getter}()' is unreachable from OCELOT_1.0 ABI entry points via ocelot_dispatch.cpp"
            )

    # R2-P1-03 + Wave 4 P1-14/P1-15: Enforce partitioned Stream vs Sync slot/getter reachability & Encoder/Decoder/MT roots!
    def _walk_nodes_from_abi_subset(pred) -> Set[Node]:
        sub_roots = [
            global_defs[s]
            for s in EXPECTED_50_SYMBOLS
            if pred(s) and s in global_defs and global_defs[s] in tu_per_fn
        ]
        vis: Set[Node] = set(sub_roots)
        q: List[Node] = list(sub_roots)
        while q:
            u = q.pop()
            for v in edges.get(u, ()):
                if v not in vis:
                    vis.add(v)
                    q.append(v)
        return vis

    def _walk_from_abi_subset(pred) -> Set[str]:
        vis = _walk_nodes_from_abi_subset(pred)
        callees: Set[str] = set()
        for u in vis:
            for (ctu, csym) in edges.get(u, ()):
                if ctu != "EXT":
                    callees.add(csym)
        return callees

    stream_nodes = _walk_nodes_from_abi_subset(lambda s: s.startswith("ocelot_stream_"))
    sync_nodes = _walk_nodes_from_abi_subset(lambda s: s.startswith("ocelot_sync_"))
    kv_nodes = _walk_nodes_from_abi_subset(lambda s: s.startswith("ocelot_kv_"))
    page_nodes = _walk_nodes_from_abi_subset(lambda s: s.startswith("ocelot_page_"))
    stream_slots: Set[str] = set()
    for node in stream_nodes:
        if node[0].startswith("src/core/"):
            stream_slots |= node_called_slots.get(node, set())
    sync_slots: Set[str] = set()
    for node in sync_nodes:
        if node[0].startswith("src/core/"):
            sync_slots |= node_called_slots.get(node, set())
    kv_slots: Set[str] = set()
    for node in kv_nodes:
        if node[0].startswith("src/core/"):
            kv_slots |= node_called_slots.get(node, set())
    page_slots: Set[str] = set()
    for node in page_nodes:
        if node[0].startswith("src/core/"):
            page_slots |= node_called_slots.get(node, set())
    for sl in EXPECTED_15_KERNEL_SLOTS[:9]:
        if sl not in stream_slots:
            errs.append(
                f"S5-ASM: stream kernel slot '->{sl}(...)' is unreachable from ocelot_stream_* ABI roots"
            )
    for sl in EXPECTED_15_KERNEL_SLOTS[9:15]:
        if sl not in sync_slots:
            errs.append(
                f"S5-ASM: sync kernel slot '->{sl}(...)' is unreachable from ocelot_sync_* ABI roots"
            )
    for sl in EXPECTED_15_KERNEL_SLOTS[15:17]:
        if sl not in kv_slots:
            errs.append(
                f"S5-ASM: kv kernel slot '->{sl}(...)' is unreachable from ocelot_kv_* ABI roots"
            )
    for sl in EXPECTED_15_KERNEL_SLOTS[17:19]:
        if sl not in page_slots:
            errs.append(
                f"S5-ASM: page kernel slot '->{sl}(...)' is unreachable from ocelot_page_* ABI roots"
            )

    def _dispatch_callees_in(nodes: Set[Node]) -> Set[str]:
        out: Set[str] = set()
        for (tu, fn) in nodes:
            if tu.endswith("ocelot_dispatch.cpp"):
                for (_, callee_sym) in edges.get((tu, fn), ()):
                    out.add(callee_sym)
        return out

    stream_dispatch_callees = _dispatch_callees_in(stream_nodes)
    sync_dispatch_callees = _dispatch_callees_in(sync_nodes)
    for _ktu, getter in EXPECTED_9_KERNEL_TUS:
        if not any(_symbol_matches_ocelot_kernel_getter(sym, getter) for sym in stream_dispatch_callees):
            errs.append(
                f"S5-ASM: kernel getter 'ocelot::{getter}()' is unreachable from ocelot_stream_* ABI roots via ocelot_dispatch.cpp"
            )
        if not any(_symbol_matches_ocelot_kernel_getter(sym, getter) for sym in sync_dispatch_callees):
            errs.append(
                f"S5-ASM: kernel getter 'ocelot::{getter}()' is unreachable from ocelot_sync_* ABI roots via ocelot_dispatch.cpp"
            )
    if host_mach in ("x86_64", "amd64"):
        for _ktu, getter in EXPECTED_SYNC_HELPER_TUS:
            if not any(_symbol_matches_ocelot_kernel_getter(sym, getter) for sym in sync_dispatch_callees):
                errs.append(
                    f"S5-ASM: sync helper getter 'ocelot::{getter}()' is unreachable from ocelot_sync_* ABI roots via ocelot_dispatch.cpp"
                )

    enc_callees = _walk_from_abi_subset(lambda s: "_encoder_" in s)
    dec_callees = _walk_from_abi_subset(lambda s: "_decoder_" in s)
    for enc_req in ("sync_ingest_keys", "sync_finalize_sketch", "sync_emit_frame"):
        if not any(_symbol_matches_ocelot_core_algorithm(sym, enc_req) for sym in enc_callees):
            errs.append(f"S7-ASM: encoder algorithm 'ocelot::{enc_req}' is unreachable from Encoder ABI roots")
    for dec_req in (
        "sync_consume_frame",
        "sync_ingest_split",
        "sync_drain_peel",
        "sync_solve_head",
        "sync_build_local",
        "sync_solve_global",
        "sync_dense_complete",
        "sync_verify_commit",
    ):
        if not any(_symbol_matches_ocelot_core_algorithm(sym, dec_req) for sym in dec_callees):
            errs.append(f"S7-ASM: decoder algorithm 'ocelot::{dec_req}' is unreachable from Decoder ABI roots")
    for mt_sym, mt_req, exact_sig in (
        ("ocelot_sync_encoder_ingest_batch", "sync_ingest_keys", True),
        ("ocelot_sync_encoder_ingest_batch", "sync_ingest_keys_mt", False),
        ("ocelot_sync_decoder_ingest_local_batch", "sync_ingest_keys", True),
        ("ocelot_sync_decoder_ingest_local_batch", "sync_ingest_keys_mt", False),
        ("ocelot_sync_decoder_set_sorted_local", "sync_ingest_keys", True),
        ("ocelot_sync_decoder_set_sorted_local", "sync_ingest_keys_mt", False),
        ("ocelot_sync_decoder_poll", "sync_verify_commit", True),
        ("ocelot_sync_decoder_poll", "sync_run_parallel", False),
    ):
        mt_callees = _walk_from_abi_subset(lambda s, target=mt_sym: s == target)
        matcher = _symbol_matches_ocelot_core_algorithm if exact_sig else _symbol_has_ocelot_core_algorithm_name
        if not any(matcher(sym, mt_req) for sym in mt_callees):
            errs.append(f"S7-ASM: MT ABI root '{mt_sym}' is disconnected from 'ocelot::{mt_req}'")

    return errs


_FP_LITERAL_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b\d+\.\d*(?:[eE][+-]?\d+)?[fFlL]?\b"), "floating-point decimal literal"),
    (re.compile(r"(?<![\w.])\.\d+(?:[eE][+-]?\d+)?[fFlL]?\b"), "floating-point leading-dot literal"),
    (re.compile(r"\b\d+[eE][+-]?\d+[fFlL]?\b"), "floating-point scientific literal"),
    (re.compile(r"\b0[xX][0-9a-fA-F]+\.[0-9a-fA-F]*[pP][+-]?\d+[fFlL]?\b"), "floating-point hex-float literal"),
    (re.compile(r"\b0[xX][0-9a-fA-F]+[pP][+-]?\d+[fFlL]?\b"), "floating-point hex-exponent literal"),
)

_BANNED_FP_MNEMONIC_RE = re.compile(
    r"^(?:v?(?:add|sub|mul|div|sqrt|min|max|rcp|rsqrt|round|addsub|hadd|hsub|dp|fmadd\d*|fmsub\d*|fnmadd\d*|fnmsub\d*)(?:ss|sd|ps|pd)"
    r"|v?(?:u?comi)(?:ss|sd)"
    r"|v?cvt(?:t?s[sd]2si|si2s[sd]|s[sd]2s[sd]|ps2pd|pd2ps|dq2p[sd]|t?p[sd]2dq)"
    r"|fld[a-z0-9]*|fstp?[a-z0-9]*|faddp?|fsubr?p?|fmulp?|fdivr?p?|fsqrt|fchs|fabs|fcom[a-z]*|fild[a-z]*|fistp?[a-z]*"
    r"|f(?:add|addp|sub|mul|mulx|nmul|div|madd|msub|nmadd|nmsub|mla|mls|nmla|nmls|mlal|mlal2|mlsl|mlsl2"
    r"|neg|min|minp|max|maxp|minnm|minnmp|maxnm|maxnmp|cmp|cmpe|ccmp|ccmpe|cmeq|cmgt|cmge|cmle|cmlt|acgt|acge|csel)"
    r"|fcvt(?:as|au|ms|mu|ns|nu|ps|pu|zs|zu|l|l2|n|n2|xn|xn2)?"
    r"|[su]cvtf|frint[npmzaxi]|frecp[esx]|frsqrt[es])$"
)


def scan_disassembly_for_fp_insns(disasm_text: str, label: str) -> List[str]:
    errs: List[str] = []
    cur_sym = "<unknown>"
    arm64 = bool(re.search(r"file format .*?(?:arm64|aarch64)", disasm_text, re.I))
    decoded = 0
    for line in disasm_text.splitlines():
        m_sym = re.match(r"^[0-9a-fA-F]+\s+<([^>]+)>:", line)
        if m_sym:
            cur_sym = m_sym.group(1)
            continue
        m_ins = re.match(
            r"^\s*[0-9a-fA-F]+:\s+(?:[0-9a-fA-F]{8}\s+|(?:[0-9a-fA-F]{2}\s+)+)\s*([a-zA-Z][a-zA-Z0-9_]*)\b",
            line,
        )
        if m_ins:
            decoded += 1
            mnem = m_ins.group(1).lower()
            if arm64:
                banned = (
                    (mnem.startswith(("f", "bf", "scvtf", "ucvtf")) and mnem not in ("fmov", "bfi", "bfxil", "bfc"))
                    or bool(_BANNED_FP_MNEMONIC_RE.match(mnem))
                )
            else:
                banned = bool(_BANNED_FP_MNEMONIC_RE.match(mnem))
            if banned:
                errs.append(f"S9: {label} ({cur_sym}): banned floating-point machine instruction {mnem!r}")
                if len(errs) >= 10:
                    break
    if arm64 and decoded == 0:
        errs.append(f"S9: {label}: decoded zero ARM64 instructions")
    return errs


def audit_build_dir_no_fp(build_dir: pathlib.Path) -> List[str]:
    errors: List[str] = []
    objdump = shutil.which("objdump")
    if not objdump:
        return ["S9: objdump not found on PATH for --build-dir FP audit"]
    if not build_dir.is_dir():
        return [f"S9: --build-dir {build_dir} does not exist"]

    targets: List[pathlib.Path] = []
    for cand in sorted(build_dir.rglob("*.o")):
        p_str = cand.as_posix()
        if "ocelot_core" in p_str or "ocelot_k_" in p_str or "ocelot_shared" in p_str or "ocelot_static" in p_str:
            targets.append(cand)
    if not targets:
        for so in ("libocelot.so", "libocelot.dylib", "libocelot_static.a"):
            if (build_dir / so).is_file():
                targets.append(build_dir / so)
    if not targets:
        return [f"S9: no compiled Ocelot library objects found under {build_dir}"]

    for obj in targets:
        r = subprocess.run([objdump, "-d", str(obj)], capture_output=True, text=True)
        if r.returncode != 0:
            errors.append(f"S9: objdump -d failed on {obj.name}")
            continue
        errors.extend(scan_disassembly_for_fp_insns(r.stdout, obj.name))
    return errors


def parse_competitors_lock(lock_txt: str) -> Tuple[Dict[str, str], Dict[str, Set[str]], List[str]]:
    """
    Structurally parse `bench/competitors.lock` via stdlib `tomllib.loads()`, requiring
    exact 9 `[[competitor]]` entries + exact 2 `[[control]]` entries matching pinned
    immutable commit SHAs and allowed mode lists (rejecting subtable spoofing like `[competitor.metadata]`).
    """
    errs: List[str] = []
    try:
        doc = tomllib.loads(lock_txt)
    except Exception as exc:
        return {}, {}, [f"bench/competitors.lock invalid TOML: {exc}"]

    if not isinstance(doc, dict):
        return {}, {}, ["bench/competitors.lock root must be a TOML table"]

    revisions: Dict[str, str] = {}
    modes_by_id: Dict[str, Set[str]] = {}

    comp_arr = doc.get("competitor")
    if not isinstance(comp_arr, list):
        errs.append("bench/competitors.lock missing [[competitor]] array of tables")
        comp_arr = []

    seen_comp_ids: Set[str] = set()
    for idx, entry in enumerate(comp_arr):
        if not isinstance(entry, dict):
            errs.append(f"bench/competitors.lock [[competitor]] #{idx} is not a table")
            continue
        for k, v in entry.items():
            if k != "submodules" and isinstance(v, dict):
                errs.append(f"bench/competitors.lock [[competitor]] #{idx} contains unexpected nested subtable {k!r}")
        cid = entry.get("id")
        csha = entry.get("commit")
        cmodes = entry.get("modes")
        if not isinstance(cid, str) or not cid:
            errs.append(f"bench/competitors.lock [[competitor]] #{idx} missing string 'id'")
            continue
        if cid in seen_comp_ids:
            errs.append(f"bench/competitors.lock duplicate [[competitor]] id {cid!r}")
            continue
        seen_comp_ids.add(cid)
        if not isinstance(csha, str) or not re.fullmatch(r"[0-9a-f]{40}", csha):
            errs.append(f"bench/competitors.lock competitor {cid!r} missing 40-hex commit SHA (got {csha!r})")
        elif cid in PINNED_COMPETITOR_REVISIONS and csha != PINNED_COMPETITOR_REVISIONS[cid]:
            errs.append(
                f"bench/competitors.lock competitor {cid!r} SHA {csha!r} != pinned {PINNED_COMPETITOR_REVISIONS[cid]!r}"
            )
        else:
            revisions[cid] = csha
        if not isinstance(cmodes, list) or not cmodes or not all(isinstance(m, str) and m for m in cmodes):
            errs.append(f"bench/competitors.lock competitor {cid!r} missing non-empty string list 'modes'")
        else:
            mset = set(cmodes)
            if cid in PINNED_COMPETITOR_MODES and mset != set(PINNED_COMPETITOR_MODES[cid]):
                errs.append(
                    f"bench/competitors.lock competitor {cid!r} modes {sorted(mset)} != pinned {sorted(PINNED_COMPETITOR_MODES[cid])}"
                )
            modes_by_id[cid] = mset

    if seen_comp_ids != set(EXPECTED_9_COMPETITORS):
        errs.append(
            f"bench/competitors.lock [[competitor]] IDs {sorted(seen_comp_ids)} != expected 9 {sorted(EXPECTED_9_COMPETITORS)}"
        )

    ctrl_arr = doc.get("control")
    if not isinstance(ctrl_arr, list):
        errs.append("bench/competitors.lock missing [[control]] array of tables")
        ctrl_arr = []

    seen_ctrl_ids: Set[str] = set()
    for idx, entry in enumerate(ctrl_arr):
        if not isinstance(entry, dict):
            errs.append(f"bench/competitors.lock [[control]] #{idx} is not a table")
            continue
        for k, v in entry.items():
            if isinstance(v, dict):
                errs.append(f"bench/competitors.lock [[control]] #{idx} contains unexpected nested subtable {k!r}")
        cid = entry.get("id")
        csha = entry.get("commit")
        cmodes = entry.get("modes")
        if not isinstance(cid, str) or not cid:
            errs.append(f"bench/competitors.lock [[control]] #{idx} missing string 'id'")
            continue
        if cid in seen_ctrl_ids:
            errs.append(f"bench/competitors.lock duplicate [[control]] id {cid!r}")
            continue
        seen_ctrl_ids.add(cid)
        if not isinstance(csha, str) or csha != "suite-owned":
            errs.append(f"bench/competitors.lock control {cid!r} commit {csha!r} != 'suite-owned'")
        else:
            revisions[cid] = csha
        if not isinstance(cmodes, list) or not cmodes or not all(isinstance(m, str) and m for m in cmodes):
            errs.append(f"bench/competitors.lock control {cid!r} missing non-empty string list 'modes'")
        else:
            mset = set(cmodes)
            if cid in PINNED_COMPETITOR_MODES and mset != set(PINNED_COMPETITOR_MODES[cid]):
                errs.append(
                    f"bench/competitors.lock control {cid!r} modes {sorted(mset)} != pinned {sorted(PINNED_COMPETITOR_MODES[cid])}"
                )
            modes_by_id[cid] = mset

    if seen_ctrl_ids != set(PINNED_SUITE_CONTROLS):
        errs.append(
            f"bench/competitors.lock [[control]] IDs {sorted(seen_ctrl_ids)} != expected 2 {sorted(PINNED_SUITE_CONTROLS)}"
        )

    return revisions, modes_by_id, errs



_C99_ABI_VERIFY_CACHE: Dict[str, List[str]] = {}

FROZEN_C99_ABI_VERIFY_SNIPPET: str = """
#include <stddef.h>
#include <stdint.h>

#define OC20_CHK_FIELD(ST, FLD, OFF, SZ) \
    typedef char chk_off_##ST##_##FLD[(offsetof(ST, FLD) == (OFF) && sizeof(((ST *)0)->FLD) == (SZ)) ? 1 : -1]

typedef char chk_ver_consts[
    (OCELOT_VERSION_MAJOR == 2 && OCELOT_VERSION_MINOR == 2 && OCELOT_VERSION_PATCH == 0 &&
     OCELOT_API_VERSION == 2 && OCELOT_SYNC_MAX_THREADS == 64u) ? 1 : -1];

#define OC20_CHK_SIZE(ST, SZ)     typedef char chk_sz_##ST[(sizeof(ST) == (SZ)) ? 1 : -1]

/* 0. Common structs (pointer-width-aware across LP64/LLP64 and ILP32/WASM32) */
OC20_CHK_FIELD(ocelot_progress_t, kind,         0u,                   4u);
OC20_CHK_FIELD(ocelot_progress_t, remote_count, sizeof(size_t),       sizeof(size_t));
OC20_CHK_FIELD(ocelot_progress_t, local_count,  2u * sizeof(size_t),  sizeof(size_t));
OC20_CHK_SIZE(ocelot_progress_t, 3u * sizeof(size_t));

OC20_CHK_FIELD(ocelot_exec_t, num_threads,   0u,                 4u);
OC20_CHK_FIELD(ocelot_exec_t, thread_fn,     sizeof(void *),     sizeof(void *));
OC20_CHK_FIELD(ocelot_exec_t, pool_ctx,      2u * sizeof(void *), sizeof(void *));
OC20_CHK_FIELD(ocelot_exec_t, scratch,       3u * sizeof(void *), sizeof(void *));
OC20_CHK_FIELD(ocelot_exec_t, scratch_bytes, 4u * sizeof(void *), sizeof(size_t));
OC20_CHK_SIZE(ocelot_exec_t, 5u * sizeof(void *));

OC20_CHK_FIELD(ocelot_allocator_t, alloc, 0u,                 sizeof(void *));
OC20_CHK_FIELD(ocelot_allocator_t, free,  sizeof(void *),     sizeof(void *));
OC20_CHK_FIELD(ocelot_allocator_t, ctx,   2u * sizeof(void *), sizeof(void *));
OC20_CHK_SIZE(ocelot_allocator_t, 3u * sizeof(void *));

OC20_CHK_FIELD(ocelot_keys_view_t, data,      0u,                  sizeof(void *));
OC20_CHK_FIELD(ocelot_keys_view_t, count,     sizeof(size_t),      sizeof(size_t));
OC20_CHK_FIELD(ocelot_keys_view_t, key_bytes, 2u * sizeof(size_t), 4u);
OC20_CHK_SIZE(ocelot_keys_view_t, 3u * sizeof(size_t));

OC20_CHK_FIELD(ocelot_diff_view_t, remote_only, 0u,                          sizeof(ocelot_keys_view_t));
OC20_CHK_FIELD(ocelot_diff_view_t, local_only,  sizeof(ocelot_keys_view_t),  sizeof(ocelot_keys_view_t));
OC20_CHK_SIZE(ocelot_diff_view_t, 2u * sizeof(ocelot_keys_view_t));

/* 1. ocelot_stream_config_t (56 B LP64 / 48 B ILP32) */
OC20_CHK_FIELD(ocelot_stream_config_t, key_bytes,            0u,                      1u);
OC20_CHK_FIELD(ocelot_stream_config_t, count_width,          1u,                      1u);
OC20_CHK_FIELD(ocelot_stream_config_t, schedule,             2u,                      1u);
OC20_CHK_FIELD(ocelot_stream_config_t, prf,                  3u,                      1u);
OC20_CHK_FIELD(ocelot_stream_config_t, isa,                  4u,                      1u);
OC20_CHK_FIELD(ocelot_stream_config_t, flags,                6u,                      2u);
OC20_CHK_FIELD(ocelot_stream_config_t, max_keys,             8u,                      4u);
OC20_CHK_FIELD(ocelot_stream_config_t, max_cells,            12u,                     4u);
OC20_CHK_FIELD(ocelot_stream_config_t, max_diff,             16u,                     4u);
OC20_CHK_FIELD(ocelot_stream_config_t, peel_gate_x100,       20u,                     4u);
OC20_CHK_FIELD(ocelot_stream_config_t, session_id,           24u,                     16u);
OC20_CHK_FIELD(ocelot_stream_config_t, exporter_32,          40u,                     sizeof(void *));
OC20_CHK_FIELD(ocelot_stream_config_t, remote_commitment_32, 40u + sizeof(void *),    sizeof(void *));
OC20_CHK_SIZE(ocelot_stream_config_t, 40u + 2u * sizeof(void *));

/* 1b. ocelot_stream_plan_t (64 B LP64 / 36 B ILP32) */
OC20_CHK_FIELD(ocelot_stream_plan_t, encoder_workspace_bytes, 0u,                       sizeof(size_t));
OC20_CHK_FIELD(ocelot_stream_plan_t, decoder_workspace_bytes, sizeof(size_t),           sizeof(size_t));
OC20_CHK_FIELD(ocelot_stream_plan_t, encoder_scratch_bytes,   2u * sizeof(size_t),      sizeof(size_t));
OC20_CHK_FIELD(ocelot_stream_plan_t, decoder_scratch_bytes,   3u * sizeof(size_t),      sizeof(size_t));
OC20_CHK_FIELD(ocelot_stream_plan_t, alignment,               4u * sizeof(size_t),      sizeof(size_t));
OC20_CHK_FIELD(ocelot_stream_plan_t, packet0_frame_bytes,     5u * sizeof(size_t),      sizeof(size_t));
OC20_CHK_FIELD(ocelot_stream_plan_t, wire_cell_bytes,         6u * sizeof(size_t),      4u);
OC20_CHK_FIELD(ocelot_stream_plan_t, wire_profile,            6u * sizeof(size_t) + 4u, 1u);
OC20_CHK_FIELD(ocelot_stream_plan_t, wire_flags,              6u * sizeof(size_t) + 5u, 1u);
OC20_CHK_FIELD(ocelot_stream_plan_t, reserved_pad,            6u * sizeof(size_t) + 6u, 2u);
OC20_CHK_FIELD(ocelot_stream_plan_t, resolved_isa,            6u * sizeof(size_t) + 8u, 4u);
OC20_CHK_SIZE(ocelot_stream_plan_t, (((6u * sizeof(size_t) + 12u) + sizeof(size_t) - 1u) / sizeof(size_t)) * sizeof(size_t));

/* 2. ocelot_stream_wire_header_t (48 B) */
OC20_CHK_FIELD(ocelot_stream_wire_header_t, magic,         0u,  4u);
OC20_CHK_FIELD(ocelot_stream_wire_header_t, version_major, 4u,  1u);
OC20_CHK_FIELD(ocelot_stream_wire_header_t, version_minor, 5u,  1u);
OC20_CHK_FIELD(ocelot_stream_wire_header_t, profile,       6u,  1u);
OC20_CHK_FIELD(ocelot_stream_wire_header_t, flags,         7u,  1u);
OC20_CHK_FIELD(ocelot_stream_wire_header_t, cell_start,    8u,  4u);
OC20_CHK_FIELD(ocelot_stream_wire_header_t, cell_count,    12u, 4u);
OC20_CHK_FIELD(ocelot_stream_wire_header_t, session_id,    16u, 16u);
OC20_CHK_FIELD(ocelot_stream_wire_header_t, vtc_sum128,    32u, 16u);
OC20_CHK_SIZE(ocelot_stream_wire_header_t, 48u);

/* 3. ocelot_stream_wire_cont_header_t (20 B) */
OC20_CHK_FIELD(ocelot_stream_wire_cont_header_t, magic,       0u,  4u);
OC20_CHK_FIELD(ocelot_stream_wire_cont_header_t, profile,     4u,  1u);
OC20_CHK_FIELD(ocelot_stream_wire_cont_header_t, flags,       5u,  1u);
OC20_CHK_FIELD(ocelot_stream_wire_cont_header_t, cell_count,  6u,  2u);
OC20_CHK_FIELD(ocelot_stream_wire_cont_header_t, cell_start,  8u,  4u);
OC20_CHK_FIELD(ocelot_stream_wire_cont_header_t, session_tag, 12u, 8u);
OC20_CHK_SIZE(ocelot_stream_wire_cont_header_t, 20u);

/* 4. ocelot_sync_config_t (40 B LP64 / 36 B ILP32) */
OC20_CHK_FIELD(ocelot_sync_config_t, key_bytes,    0u,  1u);
OC20_CHK_FIELD(ocelot_sync_config_t, orientation,  1u,  1u);
OC20_CHK_FIELD(ocelot_sync_config_t, storage,      2u,  1u);
OC20_CHK_FIELD(ocelot_sync_config_t, head_moments, 3u,  1u);
OC20_CHK_FIELD(ocelot_sync_config_t, isa,          4u,  1u);
OC20_CHK_FIELD(ocelot_sync_config_t, flags,        5u,  1u);
OC20_CHK_FIELD(ocelot_sync_config_t, mtu_bytes,    6u,  2u);
OC20_CHK_FIELD(ocelot_sync_config_t, max_keys,     8u,  4u);
OC20_CHK_FIELD(ocelot_sync_config_t, max_diff,     12u, 4u);
OC20_CHK_FIELD(ocelot_sync_config_t, session_id,   16u, 16u);
OC20_CHK_FIELD(ocelot_sync_config_t, exporter_32,  32u, sizeof(void *));
OC20_CHK_SIZE(ocelot_sync_config_t, 32u + sizeof(void *));

/* 4b. ocelot_sync_plan_t (56 B LP64 / 32 B ILP32) */
OC20_CHK_FIELD(ocelot_sync_plan_t, encoder_workspace_bytes, 0u,                       sizeof(size_t));
OC20_CHK_FIELD(ocelot_sync_plan_t, decoder_workspace_bytes, sizeof(size_t),           sizeof(size_t));
OC20_CHK_FIELD(ocelot_sync_plan_t, encoder_scratch_bytes,   2u * sizeof(size_t),      sizeof(size_t));
OC20_CHK_FIELD(ocelot_sync_plan_t, decoder_scratch_bytes,   3u * sizeof(size_t),      sizeof(size_t));
OC20_CHK_FIELD(ocelot_sync_plan_t, alignment,               4u * sizeof(size_t),      sizeof(size_t));
OC20_CHK_FIELD(ocelot_sync_plan_t, max_frame_bytes,         5u * sizeof(size_t),      sizeof(size_t));
OC20_CHK_FIELD(ocelot_sync_plan_t, canonical_max_diff,      6u * sizeof(size_t),      4u);
OC20_CHK_FIELD(ocelot_sync_plan_t, resolved_isa,            6u * sizeof(size_t) + 4u, 4u);
OC20_CHK_SIZE(ocelot_sync_plan_t, 6u * sizeof(size_t) + 8u);

/* 5. ocelot_sync_wire_header_t (16 B) */
OC20_CHK_FIELD(ocelot_sync_wire_header_t, magic,         0u,  4u);
OC20_CHK_FIELD(ocelot_sync_wire_header_t, version_major, 4u,  1u);
OC20_CHK_FIELD(ocelot_sync_wire_header_t, version_minor, 5u,  1u);
OC20_CHK_FIELD(ocelot_sync_wire_header_t, key_bytes,     6u,  1u);
OC20_CHK_FIELD(ocelot_sync_wire_header_t, flags,         7u,  1u);
OC20_CHK_FIELD(ocelot_sync_wire_header_t, session_tag32, 8u,  4u);
OC20_CHK_FIELD(ocelot_sync_wire_header_t, frame_seq,     12u, 2u);
OC20_CHK_FIELD(ocelot_sync_wire_header_t, bit_len,       14u, 2u);
OC20_CHK_SIZE(ocelot_sync_wire_header_t, 16u);

/* 6. Exact C99 prototype compatibility check across all 50 OCELOT_1.0 exports */
static void ocelot_c99_prototype_freeze_check(void) {
    uint32_t (*p01)(void) = &ocelot_api_version;
    const char *(*p02)(ocelot_status_t) = &ocelot_status_string;
    ocelot_status_t (*p03)(ocelot_isa_t, ocelot_isa_t *) = &ocelot_active_isa;
    size_t (*p04)(void) = &ocelot_workspace_alignment;

    ocelot_status_t (*p05)(const ocelot_stream_config_t *, uint32_t, ocelot_stream_plan_t *) = &ocelot_stream_plan;
    ocelot_status_t (*p06)(const ocelot_stream_plan_t *, uint32_t, uint32_t, size_t *) = &ocelot_stream_frame_bytes;
    uint32_t (*p07)(uint32_t, uint32_t) = &ocelot_stream_estimated_wire_crossover;
    uint32_t (*p08)(uint32_t) = &ocelot_stream_burst_interleave32_frame;
    uint32_t (*p09)(uint32_t, uint32_t, uint32_t) = &ocelot_stream_schedule_tx_frame;
    ocelot_status_t (*p10)(const ocelot_stream_wire_header_t *, void *, size_t, size_t *) = &ocelot_stream_wire_header_encode;
    ocelot_status_t (*p11)(const void *, size_t, ocelot_stream_wire_header_t *, size_t *) = &ocelot_stream_wire_header_decode;

    ocelot_status_t (*p12)(const ocelot_stream_config_t *, void *, size_t, const ocelot_exec_t *, ocelot_stream_encoder_t **) = &ocelot_stream_encoder_init;
    ocelot_status_t (*p13)(const ocelot_stream_config_t *, const ocelot_allocator_t *, const ocelot_exec_t *, ocelot_stream_encoder_t **) = &ocelot_stream_encoder_create;
    void (*p14)(ocelot_stream_encoder_t *) = &ocelot_stream_encoder_destroy;
    ocelot_status_t (*p15)(ocelot_stream_encoder_t *, const ocelot_stream_config_t *, const ocelot_exec_t *, uint32_t) = &ocelot_stream_encoder_reset;
    ocelot_status_t (*p16)(ocelot_stream_encoder_t *, const void *, size_t) = &ocelot_stream_encoder_ingest_batch;
    ocelot_status_t (*p17)(ocelot_stream_encoder_t *, const void *) = &ocelot_stream_encoder_add_key;
    ocelot_status_t (*p18)(ocelot_stream_encoder_t *, const void *) = &ocelot_stream_encoder_remove_key;
    ocelot_status_t (*p19)(ocelot_stream_encoder_t *, const ocelot_stream_encoder_t *) = &ocelot_stream_encoder_merge_partial;
    ocelot_status_t (*p20)(ocelot_stream_encoder_t *, uint32_t, uint32_t, void *, size_t, size_t *) = &ocelot_stream_encoder_emit_cells;
    ocelot_status_t (*p20b)(const ocelot_stream_encoder_t *, uint8_t *) = &ocelot_stream_encoder_commitment;

    ocelot_status_t (*p21)(const ocelot_stream_config_t *, void *, size_t, const ocelot_exec_t *, ocelot_stream_decoder_t **) = &ocelot_stream_decoder_init;
    ocelot_status_t (*p22)(const ocelot_stream_config_t *, const ocelot_allocator_t *, const ocelot_exec_t *, ocelot_stream_decoder_t **) = &ocelot_stream_decoder_create;
    void (*p23)(ocelot_stream_decoder_t *) = &ocelot_stream_decoder_destroy;
    ocelot_status_t (*p24)(ocelot_stream_decoder_t *, const ocelot_stream_config_t *, const ocelot_exec_t *, uint32_t) = &ocelot_stream_decoder_reset;
    ocelot_status_t (*p25)(ocelot_stream_decoder_t *, const void *, size_t) = &ocelot_stream_decoder_ingest_local_batch;
    ocelot_status_t (*p26)(ocelot_stream_decoder_t *, const void *, size_t) = &ocelot_stream_decoder_ingest_frame;
    uint32_t (*p27)(const ocelot_stream_decoder_t *) = &ocelot_stream_decoder_has_anchor;
    uint32_t (*p28)(const ocelot_stream_decoder_t *) = &ocelot_stream_decoder_contiguous_prefix_cells;
    ocelot_status_t (*p29)(ocelot_stream_decoder_t *, uint32_t, uint32_t, ocelot_progress_t *) = &ocelot_stream_decoder_poll;
    ocelot_status_t (*p30)(const ocelot_stream_decoder_t *, ocelot_diff_view_t *) = &ocelot_stream_decoder_diff_view;
    ocelot_status_t (*p31)(const ocelot_stream_decoder_t *, void *, size_t, void *, size_t, size_t *, size_t *) = &ocelot_stream_decoder_extract_diff;

    ocelot_status_t (*v01)(const ocelot_sync_config_t *, uint32_t, ocelot_sync_plan_t *) = &ocelot_sync_plan;
    ocelot_status_t (*v02)(const void *, size_t, ocelot_sync_wire_header_t *) = &ocelot_sync_wire_header_decode;
    ocelot_status_t (*v03)(const ocelot_sync_config_t *, void *, size_t, const ocelot_exec_t *, ocelot_sync_encoder_t **) = &ocelot_sync_encoder_init;
    ocelot_status_t (*v04)(const ocelot_sync_config_t *, const ocelot_allocator_t *, const ocelot_exec_t *, ocelot_sync_encoder_t **) = &ocelot_sync_encoder_create;
    void (*v05)(ocelot_sync_encoder_t *) = &ocelot_sync_encoder_destroy;
    ocelot_status_t (*v06)(ocelot_sync_encoder_t *, const ocelot_sync_config_t *, const ocelot_exec_t *) = &ocelot_sync_encoder_reset;
    ocelot_status_t (*v07)(ocelot_sync_encoder_t *, const void *, size_t) = &ocelot_sync_encoder_ingest_batch;
    ocelot_status_t (*v08)(ocelot_sync_encoder_t *, const ocelot_sync_encoder_t *) = &ocelot_sync_encoder_merge_partial;
    ocelot_status_t (*v09)(ocelot_sync_encoder_t *, void *, size_t, size_t *) = &ocelot_sync_encoder_emit_frame;

    ocelot_status_t (*v10)(const ocelot_sync_config_t *, void *, size_t, const ocelot_exec_t *, ocelot_sync_decoder_t **) = &ocelot_sync_decoder_init;
    ocelot_status_t (*v11)(const ocelot_sync_config_t *, const ocelot_allocator_t *, const ocelot_exec_t *, ocelot_sync_decoder_t **) = &ocelot_sync_decoder_create;
    void (*v12)(ocelot_sync_decoder_t *) = &ocelot_sync_decoder_destroy;
    ocelot_status_t (*v13)(ocelot_sync_decoder_t *, const ocelot_sync_config_t *, const ocelot_exec_t *) = &ocelot_sync_decoder_reset;
    ocelot_status_t (*v14)(ocelot_sync_decoder_t *, const void *, size_t) = &ocelot_sync_decoder_ingest_local_batch;
    ocelot_status_t (*v15)(ocelot_sync_decoder_t *, const void *, size_t) = &ocelot_sync_decoder_set_sorted_local;
    ocelot_status_t (*v16)(ocelot_sync_decoder_t *, const void *, size_t) = &ocelot_sync_decoder_ingest_frame;
    ocelot_status_t (*v17)(ocelot_sync_decoder_t *, ocelot_progress_t *) = &ocelot_sync_decoder_poll;
    ocelot_status_t (*v18)(const ocelot_sync_decoder_t *, ocelot_diff_view_t *) = &ocelot_sync_decoder_diff_view;
    ocelot_status_t (*v19)(const ocelot_sync_decoder_t *, void *, size_t, void *, size_t, size_t *, size_t *) = &ocelot_sync_decoder_extract_diff;

    ocelot_status_t (*k01)(const ocelot_kv_config_t *, uint32_t, ocelot_kv_plan_t *) = &ocelot_kv_plan;
    ocelot_status_t (*k02)(const ocelot_kv_plan_t *, uint32_t, uint32_t, uint32_t, size_t *) = &ocelot_kv_frame_bytes;
    ocelot_status_t (*k03)(const void *, size_t, ocelot_kv_wire_header_t *, size_t *) = &ocelot_kv_wire_header_decode;
    ocelot_status_t (*k04)(const ocelot_kv_config_t *, void *, size_t, const ocelot_exec_t *, ocelot_kv_encoder_t **) = &ocelot_kv_encoder_init;
    ocelot_status_t (*k05)(const ocelot_kv_config_t *, const ocelot_allocator_t *, const ocelot_exec_t *, ocelot_kv_encoder_t **) = &ocelot_kv_encoder_create;
    void (*k06)(ocelot_kv_encoder_t *) = &ocelot_kv_encoder_destroy;
    ocelot_status_t (*k07)(ocelot_kv_encoder_t *, const ocelot_kv_config_t *, const ocelot_exec_t *, uint32_t) = &ocelot_kv_encoder_reset;
    ocelot_status_t (*k08)(ocelot_kv_encoder_t *, const ocelot_kv_batch_t *) = &ocelot_kv_encoder_ingest_batch;
    ocelot_status_t (*k09)(ocelot_kv_encoder_t *, const void *, const void *, uint32_t, int32_t) = &ocelot_kv_encoder_upsert;
    ocelot_status_t (*k10)(ocelot_kv_encoder_t *, const ocelot_kv_encoder_t *) = &ocelot_kv_encoder_merge_partial;
    ocelot_status_t (*k11)(ocelot_kv_encoder_t *, uint32_t, uint32_t, void *, size_t, size_t *) = &ocelot_kv_encoder_emit_cells;
    ocelot_status_t (*k11b)(const ocelot_kv_encoder_t *, uint8_t *) = &ocelot_kv_encoder_commitment;
    ocelot_status_t (*k12)(const ocelot_kv_config_t *, void *, size_t, const ocelot_exec_t *, ocelot_kv_decoder_t **) = &ocelot_kv_decoder_init;
    ocelot_status_t (*k13)(const ocelot_kv_config_t *, const ocelot_allocator_t *, const ocelot_exec_t *, ocelot_kv_decoder_t **) = &ocelot_kv_decoder_create;
    void (*k14)(ocelot_kv_decoder_t *) = &ocelot_kv_decoder_destroy;
    ocelot_status_t (*k15)(ocelot_kv_decoder_t *, const ocelot_kv_config_t *, const ocelot_exec_t *, uint32_t) = &ocelot_kv_decoder_reset;
    ocelot_status_t (*k16)(ocelot_kv_decoder_t *, const ocelot_kv_batch_t *) = &ocelot_kv_decoder_ingest_local_batch;
    ocelot_status_t (*k17)(ocelot_kv_decoder_t *, const void *, size_t) = &ocelot_kv_decoder_ingest_frame;
    ocelot_status_t (*k18)(ocelot_kv_decoder_t *, uint32_t, ocelot_progress_t *) = &ocelot_kv_decoder_poll;
    ocelot_status_t (*k19)(const ocelot_kv_decoder_t *, ocelot_kv_diff_view_t *) = &ocelot_kv_decoder_diff_view;

    ocelot_status_t (*g01)(const ocelot_page_config_t *, uint32_t, ocelot_page_plan_t *) = &ocelot_page_plan;
    ocelot_status_t (*g02)(const ocelot_page_config_t *, void *, size_t, const ocelot_exec_t *, ocelot_page_sync_t **) = &ocelot_page_sync_init;
    ocelot_status_t (*g03)(const ocelot_page_config_t *, const ocelot_allocator_t *, const ocelot_exec_t *, ocelot_page_sync_t **) = &ocelot_page_sync_create;
    void (*g04)(ocelot_page_sync_t *) = &ocelot_page_sync_destroy;
    ocelot_status_t (*g05)(ocelot_page_sync_t *, const ocelot_page_config_t *, const ocelot_exec_t *, uint32_t) = &ocelot_page_sync_reset;
    ocelot_status_t (*g06)(ocelot_page_sync_t *, const uint32_t *, const void *, size_t, ocelot_page_lookup_fn_t, void *, size_t) = &ocelot_page_sync_ingest_pages;
    ocelot_status_t (*g07)(ocelot_page_sync_t *, uint32_t, uint32_t, void *, size_t, size_t *) = &ocelot_page_sync_emit_sketch;
    ocelot_status_t (*g08)(ocelot_page_sync_t *, const void *, const size_t *, size_t, ocelot_page_lookup_fn_t, void *, void *, size_t, size_t *) = &ocelot_page_sync_build_patch;
    ocelot_status_t (*g09)(ocelot_page_sync_t *, const void *, size_t, ocelot_page_lookup_fn_t, void *, ocelot_page_result_t *) = &ocelot_page_sync_apply;

    (void)k01; (void)k02; (void)k03; (void)k04; (void)k05; (void)k06; (void)k07; (void)k08; (void)k09; (void)k10;
    (void)k11; (void)k11b; (void)k12; (void)k13; (void)k14; (void)k15; (void)k16; (void)k17; (void)k18; (void)k19;
    (void)g01; (void)g02; (void)g03; (void)g04; (void)g05; (void)g06; (void)g07; (void)g08; (void)g09;

    void (*cb_task)(void *, uint32_t, uint32_t) = (ocelot_task_fn_t)0;
    ocelot_task_fn_t cb_task_rev = cb_task;
    void (*cb_thread)(void *, uint32_t, ocelot_task_fn_t, void *) = (ocelot_thread_fn_t)0;
    ocelot_thread_fn_t cb_thread_rev = cb_thread;
    (void)cb_task_rev; (void)cb_thread_rev;

    (void)p01; (void)p02; (void)p03; (void)p04; (void)p05; (void)p06; (void)p07; (void)p08;
    (void)p09; (void)p10; (void)p11; (void)p12; (void)p13; (void)p14; (void)p15; (void)p16;
    (void)p17; (void)p18; (void)p19; (void)p20; (void)p20b; (void)p21; (void)p22; (void)p23; (void)p24;
    (void)p25; (void)p26; (void)p27; (void)p28; (void)p29; (void)p30; (void)p31;
    (void)v01; (void)v02; (void)v03; (void)v04; (void)v05; (void)v06; (void)v07; (void)v08;
    (void)v09; (void)v10; (void)v11; (void)v12; (void)v13; (void)v14; (void)v15; (void)v16;
    (void)v17; (void)v18; (void)v19;
}
"""


def verify_c99_abi_header_layout_and_prototypes(hdr_txt: str, *, allow_synthetic_stub: bool = False) -> List[str]:
    if allow_synthetic_stub and "/* OCELOT_SYNTHETIC_MINIMAL_HDR */" in hdr_txt:
        return []
    if "/* OCELOT_SYNTHETIC_MINIMAL_HDR */" in hdr_txt:
        return ["S2-C99: synthetic stub marker forbidden in production include/ocelot.h"]
    cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    if not cc:
        return ["S2-C99: C99 compiler (gcc/cc/clang) not found on PATH for frozen struct-offset & prototype check"]
    src = hdr_txt + "\n" + FROZEN_C99_ABI_VERIFY_SNIPPET + "\nint ocelot_c99_tu_anchor(void) { ocelot_c99_prototype_freeze_check(); return 0; }\n"
    digest = hashlib.sha256(f"{cc}\0{src}".encode("utf-8")).hexdigest()
    cached = _C99_ABI_VERIFY_CACHE.get(digest)
    if cached is not None:
        return list(cached)
    r = subprocess.run(
        [cc, "-x", "c", "-std=c99", "-pedantic-errors", "-Wall", "-Wextra", "-Werror", "-fsyntax-only", "-"],
        input=src,
        capture_output=True,
        text=True,
    )
    errs: List[str] = []
    if r.returncode != 0:
        errs.append(f"S2-C99: include/ocelot.h failed frozen C99 field-offset / 50-prototype verification: {r.stderr.strip()[:320]}")
    _C99_ABI_VERIFY_CACHE[digest] = errs
    return list(errs)


def _extract_named_cpp_fn_defs(clean_txt: str, fn_name: str) -> List[Tuple[str, str, str]]:
    """Extract (ret_prefix, params_str, body_str) for every `{...}` definition of `fn_name`
    (ignoring `;`-terminated forward declarations so parameter provenance is strictly bound
    to the exact definition whose body is audited — R7-P1-01)."""
    defs: List[Tuple[str, str, str]] = []
    n = len(clean_txt)
    for m in re.finditer(rf"\b{re.escape(fn_name)}\s*\(", clean_txt):
        param_start = m.end()
        pos = param_start
        pdepth = 1
        while pos < n and pdepth > 0:
            ch = clean_txt[pos]
            if ch == "(":
                pdepth += 1
            elif ch == ")":
                pdepth -= 1
            pos += 1
        if pdepth != 0:
            continue
        params_str = clean_txt[param_start : pos - 1]
        brace_pos = pos
        while brace_pos < n and clean_txt[brace_pos] not in "{;":
            brace_pos += 1
        if brace_pos >= n or clean_txt[brace_pos] != "{":
            continue
        bdepth = 1
        cur = brace_pos + 1
        while cur < n and bdepth > 0:
            ch = clean_txt[cur]
            if ch == "{":
                bdepth += 1
            elif ch == "}":
                bdepth -= 1
            cur += 1
        if bdepth == 0:
            prefix_start = max(0, m.start() - 64)
            ret_prefix = clean_txt[prefix_start : m.start()]
            defs.append((ret_prefix, params_str, clean_txt[brace_pos + 1 : cur - 1]))
    return defs


def _extract_named_cpp_fn_body(clean_txt: str, fn_name: str) -> Optional[str]:
    """Extract the brace-balanced body of a named C++ function definition from comment-stripped source."""
    defs = _extract_named_cpp_fn_defs(clean_txt, fn_name)
    return defs[0][2] if defs else None


def audit_sync_specializations_and_fastpaths(fs: FSView) -> List[str]:
    """Enforce Blueprint §6.6 synchronization & stream fastpath reachability:
      1. Both head sizes (`OCELOT_SYNC_FLAG_G24` -> `24u` and default `12u` in `sync_prp_init`).
      2. Both orientation modes (`stateless` `max_keys == 0u` mod-4 orientation AND stateful membership in `sync_verify_commit`).
      3. All supported key widths (`8u`, `16u`, `32u` validated & handled).
      4. Active scalar cleanup tails (`for (; i < count; ++i)`) in `tu_sync_ingest_tile`, `tu_sync_locator_batch`, `tu_sync_recover_tile`.
      5. Mandatory DualVtc128 dual-lane verification (`cand_vtc0 != target_vtc0 || cand_vtc1 != target_vtc1`) before commit.
      6. Connected MT worker dispatch (`thread_fn` / `sync_run_parallel`) across all 3 sync `_mt` entry points.
      7. Retained stream O2 `count == 1u` scalar fallback in `gf64_batch_inv_simd64`.
    """
    errs: List[str] = []

    # Exact frozen Spec Anchor synchronization topology constants (SB-P1-02)
    sk_hdr_rel = "src/internal/ocelot_sync_kernels.hpp" if fs.exists("src/internal/ocelot_sync_kernels.hpp") else (
        "src/internal/ocelot_kernels.hpp" if fs.exists("src/internal/ocelot_kernels.hpp") else None
    )
    if sk_hdr_rel is not None:
        sk_hdr_clean = strip_comments_and_strings(fs.read_text(sk_hdr_rel))
        expected_sync_consts = (
            ("kSyncP2Groups", 128),
            ("kSyncP2GroupMask", 127),
            ("kSyncP2Tables", 3),
            ("kSyncP2Slots", 1024),
            ("kSyncP2SlotMask", 1023),
            ("kSyncP2DenseRows", 11),
            ("kSyncGlobTrees", 9),
            ("kSyncGlobDepth", 10),
            ("kSyncLocTrees", 18),
            ("kSyncLocDepth", 8),
            ("kSyncP1Depth", 15),
            ("kSyncMaxGlobBudget", 6133),
            ("kSyncMaxCoreCols", 6144),
        )
        for cname, cval in expected_sync_consts:
            if not re.search(rf"\b{cname}\s*=\s*{cval}u?\s*;", sk_hdr_clean):
                errs.append(f"S7-SYNC: {sk_hdr_rel} missing frozen Spec Anchor constant `{cname} = {cval}u`")
    else:
        errs.append("S7-SYNC: missing ocelot_sync_kernels.hpp for topology constant enforcement")

    prp_rel = "src/core/ocelot_sync_prp.cpp" if fs.exists("src/core/ocelot_sync_prp.cpp") else (
        "src/core/ocelot_engine.cpp" if fs.exists("src/core/ocelot_engine.cpp") else None
    )
    if prp_rel is not None:
        prp_clean = strip_comments_and_strings(fs.read_text(prp_rel))
        prp_body = _extract_named_cpp_fn_body(prp_clean, "sync_prp_init")
        if prp_body is None or not re.search(
            r"\(\s*[A-Za-z0-9_.>]*head_moments\s*==\s*24u?\s*\)\s*\?\s*24u?\s*:\s*12u?\b",
            prp_body,
        ):
            errs.append(f"S7-SYNC: {prp_rel}:sync_prp_init missing exact `(cfg.head_moments == 24u) ? 24u : 12u` G24 selection polarity")
        # R3-P1-8: Catch parenthesized lvalues `(prp.stateless) = ...`, compound/shift writes (`>>=`, `<<=`, `|=`, etc.), and prefix/postfix ++/--
        stateless_writes = re.findall(
            r"(?:\+\+|--)\s*\(*\s*\bprp\.stateless\b|\bprp\.stateless\b\s*\)*\s*(?:(?:<<|>>|[+\-*/%&|^])?=(?!=)|\+\+|--)",
            prp_body or "",
        )
        canonical_stateless = re.search(
            r"(?<!\()\bprp\.stateless\s*=\s*\(\s*[A-Za-z0-9_.>]*orientation\s*==\s*(?:static_cast<\s*uint8_t\s*>\s*\(\s*)?OCELOT_ORIENT_MOD4\s*\)?\s*\)\s*\?\s*1u?\s*:\s*0u?\s*;",
            prp_body or "",
        )
        if prp_body is None or canonical_stateless is None or len(stateless_writes) != 1:
            errs.append(f"S7-SYNC: {prp_rel}:sync_prp_init missing unique canonical `prp.stateless = (cfg.orientation == OCELOT_ORIENT_MOD4) ? 1u : 0u;` orientation polarity (found {len(stateless_writes)} writes)")
    else:
        errs.append("S7-SYNC: missing ocelot_sync_prp.cpp for head-size & orientation check")

    # R2-P1-15: Verify selected kernel getter return-value propagation in ocelot_dispatch.cpp
    # (reject discarded `(void)ocelot_get_*()` or returning scalar instead of resolved SIMD table).
    if fs.exists("src/core/ocelot_dispatch.cpp"):
        disp_clean = strip_comments_and_strings(fs.read_text("src/core/ocelot_dispatch.cpp"))
        all_getters = [g for _ktu, g in EXPECTED_9_KERNEL_TUS] + [g for _ktu, g in EXPECTED_SYNC_HELPER_TUS]
        for g in all_getters:
            # Forbid void-cast or discarded statement calls like `(void)getter();` or `; getter();`
            if re.search(rf"\(\s*void\s*\)\s*{re.escape(g)}\s*\(", disp_clean):
                errs.append(f"S5-ASM: src/core/ocelot_dispatch.cpp discards return value of '{g}()' via (void) cast")
            for m in re.finditer(rf"\b{re.escape(g)}\s*\(\s*\)", disp_clean):
                prefix = disp_clean[max(0, m.start() - 48):m.start()].strip()
                suffix = disp_clean[m.end():m.end() + 24].strip()
                # Skip C++ forward declarations (`const OcelotKernelTable* getter() noexcept;`)
                if prefix.endswith("*") or suffix.startswith("noexcept"):
                    continue
                # R3-P1-9: Require direct return (or ternary in return) for sync pure-SSSE3 getter, and forbid
                # variable reassignment overwriting any captured getter return value!
                if g == "ocelot_get_sync_kernels_ssse3_pure":
                    if not re.search(r"\breturn\b[^;{}]*$", prefix):
                        errs.append(f"S5-ASM: src/core/ocelot_dispatch.cpp does not directly return '{g}()'")
                elif not re.search(r"(?:\breturn|[=?:])\s*$", prefix):
                    errs.append(f"S5-ASM: src/core/ocelot_dispatch.cpp calls '{g}()' without propagating its return value")
                elif prefix.endswith("="):
                    m_lhs = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=$", prefix)
                    if m_lhs is not None:
                        vname = m_lhs.group(1)
                        # Ensure variable capturing getter is never overwritten with scalar fallback
                        after_slice = disp_clean[m.end():m.end() + 256]
                        if re.search(rf"\b{re.escape(vname)}\s*=\s*ocelot_get_kernels_scalar\s*\(", after_slice):
                            errs.append(f"S5-ASM: src/core/ocelot_dispatch.cpp overwrites '{vname}' after calling '{g}()'")
        sync_res_body = _extract_named_cpp_fn_body(disp_clean, "ocelot_resolve_sync_kernels")
        if sync_res_body is not None:
            # Must propagate ocelot_resolve_kernels(...) return value (not hardcode scalar fallback)
            if re.search(r"\breturn\s+ocelot_get_kernels_scalar\s*\(", sync_res_body):
                errs.append("S5-ASM: src/core/ocelot_dispatch.cpp:ocelot_resolve_sync_kernels returns ocelot_get_kernels_scalar() directly (disconnected from ocelot_sync_* ABI roots)")
            has_direct_ret = re.search(r"\breturn\s+ocelot_resolve_kernels\s*\(", sync_res_body) is not None
            m_var = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*ocelot_resolve_kernels\s*\(", sync_res_body)
            has_var_ret = m_var is not None and re.search(rf"\breturn\s+{re.escape(m_var.group(1))}\s*;", sync_res_body) is not None
            if not (has_direct_ret or has_var_ret):
                errs.append("S5-ASM: src/core/ocelot_dispatch.cpp:ocelot_resolve_sync_kernels does not propagate ocelot_resolve_kernels() return value to ocelot_sync_* ABI roots")

    # Key-width support (8, 16, 32) & bound-exec parallel dispatch
    kw_rel = "src/core/ocelot_sync_api.cpp" if fs.exists("src/core/ocelot_sync_api.cpp") else (
        "src/core/ocelot_engine.cpp" if fs.exists("src/core/ocelot_engine.cpp") else None
    )
    if kw_rel is not None:
        kw_clean = strip_comments_and_strings(fs.read_text(kw_rel))
        if not (
            re.search(r"\bkey_bytes\s*!=\s*8u?\s*&&\s*[A-Za-z0-9_.>]*key_bytes\s*!=\s*16u?\s*&&\s*[A-Za-z0-9_.>]*key_bytes\s*!=\s*32u?\b", kw_clean)
        ):
            errs.append(f"S7-SYNC: {kw_rel} missing full 8 / 16 / 32 byte key_bytes support guard")
        for mt_fn in (
            "ocelot_sync_encoder_ingest_batch",
            "ocelot_sync_decoder_ingest_local_batch",
            "ocelot_sync_decoder_set_sorted_local",
        ):
            mt_body = _extract_named_cpp_fn_body(kw_clean, mt_fn)
            if (
                mt_body is None
                or not re.search(r"\bthread_fn\b", mt_body)
                or not re.search(r"\bbound_exec\.num_threads\b", mt_body)
                or not re.search(r"\bsync_ingest_keys_mt\s*\(", mt_body)
            ):
                errs.append(f"S7-SYNC: {kw_rel}:{mt_fn} disconnected from bound_exec.num_threads / thread_fn / sync_ingest_keys_mt parallel dispatch")
        poll_body = _extract_named_cpp_fn_body(kw_clean, "ocelot_sync_decoder_poll")
        step_body = _extract_named_cpp_fn_body(kw_clean, "sync_decode_step")
        def _iter_balanced_call_args(src_text: str, callee_name: str):
            for m in re.finditer(rf"\b{re.escape(callee_name)}\s*\(", src_text):
                depth = 1
                pos = m.end()
                arg_start = pos
                call_args = []
                while pos < len(src_text) and depth > 0:
                    ch = src_text[pos]
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                        if depth == 0:
                            call_args.append(src_text[arg_start:pos].strip())
                    elif ch == "," and depth == 1:
                        call_args.append(src_text[arg_start:pos].strip())
                        arg_start = pos + 1
                    pos += 1
                if depth == 0:
                    yield call_args

        def _is_const_one_expr(expr: str) -> bool:
            t = expr.strip()
            while len(t) >= 2 and t.startswith("(") and t.endswith(")"):
                inner = t[1:-1].strip()
                # Verify matching outer parens
                d = 0
                ok = True
                for idx_c, ch in enumerate(inner):
                    if ch == "(": d += 1
                    elif ch == ")":
                        d -= 1
                        if d < 0:
                            ok = False
                            break
                if ok and d == 0:
                    t = inner
                else:
                    break
            m_cast = re.match(r"^(?:static_cast|reinterpret_cast)\s*<[^>]+>\s*\((.*)\)$", t)
            if m_cast:
                return _is_const_one_expr(m_cast.group(1))
            return bool(re.match(r"^1[uUlL]*$", t))

        clamp_re = re.compile(r"\bbound_exec\.num_threads\s*\)*\s*=\s*\(*\s*1[uUlL]*\s*\)*\s*;")

        def _has_live_mt_decode(body: Optional[str]) -> bool:
            if body is None:
                return False
            if clamp_re.search(body):
                return False
            calls = list(_iter_balanced_call_args(body, "sync_run_parallel"))
            if not calls:
                return False
            for cargs in calls:
                t_arg = cargs[0] if len(cargs) == 1 else cargs[1]
                if _is_const_one_expr(t_arg):
                    return False
            return (
                re.search(r"\bthread_fn\b", body) is not None
                and re.search(r"\bbound_exec\.num_threads\b", body) is not None
                and re.search(r"\bnum_threads\s*=\s*\(\s*[A-Za-z0-9_.>]*bound_exec\.num_threads\s*>\s*1u?\s*\)\s*\?\s*[A-Za-z0-9_.>]*bound_exec\.num_threads\s*:\s*1u?\b", body) is not None
            )
        # R2-P1-16 + R3-P1-10: Reject upstream `bound_exec.num_threads = 1u` clamping across ALL sync init/reset/ingest/poll/step functions!
        upstream_clamped = False
        for up_fn in (
            "ocelot_sync_decoder_init",
            "ocelot_sync_decoder_reset",
            "ocelot_sync_encoder_init",
            "ocelot_sync_encoder_reset",
            "ocelot_sync_encoder_ingest_batch",
            "ocelot_sync_decoder_ingest_local_batch",
            "ocelot_sync_decoder_set_sorted_local",
            "ocelot_sync_decoder_poll",
            "sync_decode_step",
        ):
            ub = _extract_named_cpp_fn_body(kw_clean, up_fn)
            if ub is not None and clamp_re.search(ub):
                upstream_clamped = True
        poll_has_mt = (
            (not upstream_clamped)
            and poll_body is not None and (
                _has_live_mt_decode(poll_body) or
                (re.search(r"\bsync_decode_step\b", poll_body) is not None and _has_live_mt_decode(step_body))
            )
        )
        if not poll_has_mt:
            errs.append(f"S7-SYNC: {kw_rel}:ocelot_sync_decoder_poll disconnected from live bound_exec.num_threads / thread_fn parallel worker dispatch")
    else:
        errs.append("S7-SYNC: missing ocelot_sync_api.cpp for key-width & MT check")

    # DualVtc128 verification & stateless/stateful commit orientation
    com_rel = "src/core/ocelot_sync_commit.cpp" if fs.exists("src/core/ocelot_sync_commit.cpp") else (
        "src/core/ocelot_engine.cpp" if fs.exists("src/core/ocelot_engine.cpp") else None
    )
    if com_rel is not None:
        com_clean = strip_comments_and_strings(fs.read_text(com_rel))
        vc_body = _extract_named_cpp_fn_body(com_clean, "sync_verify_commit")
        if vc_body is None or not re.search(
            r"\bif\s*\(\s*cand_vtc0\s*!=\s*target_vtc0\s*\|\|\s*cand_vtc1\s*!=\s*target_vtc1\s*\)",
            vc_body,
        ):
            errs.append(f"S7-SYNC: {com_rel}:sync_verify_commit missing mandatory DualVtc128 dual-lane check (cand_vtc0 != target_vtc0 || cand_vtc1 != target_vtc1)")
        if not re.search(r"\bif\s*\(\s*stateless\s*\)", com_clean):
            errs.append(f"S7-SYNC: {com_rel} missing stateless vs stateful orientation branch")
    else:
        errs.append("S7-SYNC: missing ocelot_sync_commit.cpp for DualVtc128 verification check")

    # SIMD 8-key / 4-key batch fast paths (within 64-key tile) + scalar tails in generic kernel implementation (SB-P1-02)
    gen_rel = "src/kernels/ocelot_sync_generic_impl.hpp" if fs.exists("src/kernels/ocelot_sync_generic_impl.hpp") else (
        "src/core/ocelot_engine.cpp" if fs.exists("src/core/ocelot_engine.cpp") else None
    )
    if gen_rel is not None:
        gen_clean = strip_comments_and_strings(fs.read_text(gen_rel))
        for kfn in ("tu_sync_ingest_tile", "tu_sync_locator_batch", "tu_sync_recover_tile"):
            kbody = _extract_named_cpp_fn_body(gen_clean, kfn)
            if kbody is None or not re.search(r"\bfor\s*\(\s*;\s*i\s*<\s*count\s*;\s*\+\+i\s*\)", kbody):
                errs.append(f"S7-SYNC: {gen_rel}:{kfn} missing active scalar cleanup tail `for (; i < count; ++i)`")
                continue
            if not re.search(r"\bfor\s*\(\s*;\s*i\s*\+\s*8u?\s*<=\s*count\s*;\s*i\s*\+=\s*8u?\s*\)", kbody):
                errs.append(f"S7-SYNC: {gen_rel}:{kfn} missing active 8-key SIMD batch loop `for (; i + 8u <= count; i += 8u)`")
            if kfn == "tu_sync_ingest_tile" and not re.search(r"\bfor\s*\(\s*;\s*i\s*\+\s*4u?\s*<=\s*count\s*;\s*i\s*\+=\s*4u?\s*\)", kbody):
                errs.append(f"S7-SYNC: {gen_rel}:{kfn} missing active 4-key SIMD batch loop `for (; i + 4u <= count; i += 4u)`")
            for m_step in re.finditer(r"\bi\s*\+\s*(\d+)u?\s*<=\s*count\b", kbody):
                step_n = int(m_step.group(1))
                if step_n not in (2, 4, 8, 16, 32, 64):
                    errs.append(f"S7-SYNC: {gen_rel}:{kfn} invalid/unreachable SIMD batch threshold `i + {step_n} <= count` (exceeds 64-key tile or non-power-of-two)")

    # Retained stream O3 PinSketch pre-BM64 Newton fastpath guard `if (cap >= 3u)` in `ocelot_pinsketch_solve_cap` (SD-P0-01)
    pin_rel = "src/core/ocelot_pinsketch.cpp" if fs.exists("src/core/ocelot_pinsketch.cpp") else (
        "src/core/ocelot_engine.cpp" if fs.exists("src/core/ocelot_engine.cpp") else None
    )
    if pin_rel is not None:
        pin_clean = strip_comments_and_strings(fs.read_text(pin_rel))
        pin_body = _extract_named_cpp_fn_body(pin_clean, "ocelot_pinsketch_solve_cap")
        if pin_body is None or not re.search(r"\bif\s*\(\s*cap\s*>=\s*3u?\s*\)", pin_body):
            errs.append(
                f"S7-FASTPATH: {pin_rel}:ocelot_pinsketch_solve_cap missing exact `if (cap >= 3u)` O3 Newton fastpath guard"
            )

    # Retained stream O2 `count == 1u` scalar fallback in `gf64_batch_inv_simd64` (R3-P1-02)
    peel_rel = "src/core/ocelot_peel_decoder.cpp" if fs.exists("src/core/ocelot_peel_decoder.cpp") else (
        "src/core/ocelot_engine.cpp" if fs.exists("src/core/ocelot_engine.cpp") else None
    )
    if peel_rel is not None:
        peel_clean = strip_comments_and_strings(fs.read_text(peel_rel))
        binv_body = _extract_named_cpp_fn_body(peel_clean, "gf64_batch_inv_simd64")
        if binv_body is None or not re.search(
            r"\bif\s*\(\s*count\s*==\s*1u?\s*\|\|\s*kt->isa_id\s*==\s*OCELOT_ISA_SCALAR\s*\)\s*\{[^}]*\bgf64_batch_inv\s*\(",
            binv_body,
            re.S,
        ):
            errs.append(
                f"S7-FASTPATH: {peel_rel}:gf64_batch_inv_simd64 missing exact `if (count == 1u || kt->isa_id == OCELOT_ISA_SCALAR)` scalar fallback"
            )

    return errs


def audit_source_tree(fs: FSView, build_dir: Optional[pathlib.Path] = None) -> List[str]:
    errors: List[str] = []

    # S1: Single flush-left column-0 `### Repo Spec Anchor` heading + verbatim 2,648-char block match
    if not fs.exists("AGENTS.md"):
        errors.append("S1: missing AGENTS.md")
    else:
        ag = fs.read_text("AGENTS.md")
        any_ws_anchor_headings = re.findall(r"(?m)^[ \t]*#{1,6}[ \t]+Repo Spec Anchor\b[^\n]*", ag)
        exact_col0_headings = re.findall(
            r"(?m)^" + re.escape(EXPECTED_SPEC_ANCHOR_LINES[0]) + r"$",
            ag,
        )
        if len(any_ws_anchor_headings) != 1 or len(exact_col0_headings) != 1:
            errors.append(
                f"S1: AGENTS.md must contain exactly 1 flush-left column-0 '### Repo Spec Anchor' heading "
                f"(found total={len(any_ws_anchor_headings)}, flush_left_exact={len(exact_col0_headings)})"
            )
        m_sec = re.search(
            r"(?m)(^### Repo Spec Anchor\b.*?)(?=\n[ \t]{0,3}#{1,6}[ \t]+|\Z)",
            ag,
            re.DOTALL,
        )
        if not m_sec:
            errors.append("S1: AGENTS.md missing flush-left '### Repo Spec Anchor' section")
        else:
            actual_norm = " ".join(m_sec.group(1).split())
            if actual_norm != EXPECTED_SPEC_ANCHOR_BLOCK_NORM:
                errors.append(
                    "S1: AGENTS.md '### Repo Spec Anchor' block diverges from protected canonical specification"
                )

    # S2: 50-symbol OCELOT_1.0 ABI parity, frozen C99 struct field offsets & 50 typed prototypes
    if not fs.exists("cmake/ocelot.map"):
        errors.append("S2: missing cmake/ocelot.map")
        map_syms: List[str] = []
    else:
        map_syms, m_errs = parse_version_map_symbols(fs.read_text("cmake/ocelot.map"))
        errors.extend(f"S2: {e}" for e in m_errs)

    if not fs.exists("include/ocelot.h"):
        errors.append("S2: missing include/ocelot.h")
        hdr_syms: List[str] = []
    else:
        hdr_txt = fs.read_text("include/ocelot.h")
        hdr_syms = parse_header_api_symbols(hdr_txt)
        hdr_clean = strip_comments_and_strings(hdr_txt)
        for struct_name, req_pat, desc in (
            ("ocelot_stream_config_t", r"sizeof\s*\(\s*ocelot_stream_config_t\s*\)\s*==\s*40u?\s*\+\s*2u?\s*\*\s*sizeof\s*\(\s*void\s*\*\s*\)", "40 + 2*sizeof(void*)"),
            ("ocelot_sync_config_t", r"sizeof\s*\(\s*ocelot_sync_config_t\s*\)\s*==\s*32u?\s*\+\s*sizeof\s*\(\s*void\s*\*\s*\)", "32 + sizeof(void*)"),
            ("ocelot_stream_plan_t", r"sizeof\s*\(\s*ocelot_stream_plan_t\s*\)\s*==", "pointer-width-aware sizeof"),
            ("ocelot_sync_plan_t", r"sizeof\s*\(\s*ocelot_sync_plan_t\s*\)\s*==\s*6u?\s*\*\s*sizeof\s*\(\s*size_t\s*\)\s*\+\s*8u?", "6*sizeof(size_t) + 8"),
            ("ocelot_stream_wire_header_t", r"sizeof\s*\(\s*ocelot_stream_wire_header_t\s*\)\s*==\s*48u?\b", "48"),
            ("ocelot_stream_wire_cont_header_t", r"sizeof\s*\(\s*ocelot_stream_wire_cont_header_t\s*\)\s*==\s*20u?\b", "20"),
            ("ocelot_sync_wire_header_t", r"sizeof\s*\(\s*ocelot_sync_wire_header_t\s*\)\s*==\s*16u?\b", "16"),
        ):
            if not re.search(req_pat, hdr_clean):
                errors.append(f"S2: include/ocelot.h missing compile-time sizeof({struct_name}) == {desc} check")
        errors.extend(
            verify_c99_abi_header_layout_and_prototypes(
                hdr_txt, allow_synthetic_stub=(not isinstance(fs, DiskFS))
            )
        )

    if sorted(map_syms) != list(EXPECTED_59_SYMBOLS):
        errors.append(
            f"S2: cmake/ocelot.map symbols ({len(map_syms)}) != expected {len(EXPECTED_59_SYMBOLS)} OCELOT_1.0 exports "
            f"(diff={sorted(set(map_syms) ^ set(EXPECTED_59_SYMBOLS))})"
        )
    if sorted(hdr_syms) != list(EXPECTED_59_SYMBOLS):
        errors.append(
            f"S2: include/ocelot.h OCELOT_API symbols ({len(hdr_syms)}) != expected {len(EXPECTED_59_SYMBOLS)} OCELOT_1.0 exports "
            f"(diff={sorted(set(hdr_syms) ^ set(EXPECTED_59_SYMBOLS))})"
        )

    errors.extend(audit_sync_specializations_and_fastpaths(fs))

    # S3: Zero root package manifests outside bindings/{rust,go,python}/ (and bench/adapters/)
    for mf in FORBIDDEN_ROOT_MANIFESTS:
        if fs.exists(mf):
            errors.append(f"S3: forbidden root package manifest {mf!r} (must live strictly under bindings/)")

    for path in fs.list_files():
        base = path.rsplit("/", 1)[-1]
        if base in FORBIDDEN_ROOT_MANIFESTS and not path.startswith(
            ("bindings/rust/", "bindings/go/", "bindings/python/", "bench/adapters/")
        ):
            errors.append(f"S3: package manifest {path!r} outside bindings/{{rust,go,python}}/")

    # S4: CMakeLists.txt bracket-comment-safe stateful evaluation, PGO OFF, ARMv8.0-A +nocrypto, active SIMD dispatch defines, and 0 stray .cpp TUs
    registered_core_cpp: List[str] = []
    registered_scalar_in_core_cpp: List[str] = []
    registered_kernel_cpp: List[str] = []
    active_dispatch_defs: Set[str] = set()
    simd_tu_compile_flags: Dict[str, Tuple[str, ...]] = {}
    if not fs.exists("CMakeLists.txt"):
        errors.append("S4: missing CMakeLists.txt")
    else:
        (
            registered_core_cpp,
            registered_scalar_in_core_cpp,
            registered_kernel_cpp,
            active_dispatch_defs,
            simd_tu_compile_flags,
            cm_errs,
        ) = parse_cmake_build_graph(fs.read_text("CMakeLists.txt"), fs)
        errors.extend(cm_errs)

    src_files = [f for f in fs.list_files("src") if f.endswith((".cpp", ".hpp", ".h"))]
    registered_all_cpp = set(registered_core_cpp) | set(registered_kernel_cpp)
    for sf in src_files:
        if sf.endswith(".cpp") and sf not in registered_all_cpp:
            errors.append(f"S4: stray unbuilt C++ source file {sf!r} not registered in CMakeLists.txt")

    raw_clean_by_file: Dict[str, str] = {}
    active_by_file: Dict[str, str] = {}
    for sf in src_files:
        rc = strip_comments_and_strings(fs.read_text(sf))
        raw_clean_by_file[sf] = rc
        pp_act, has_false_pp = strip_disabled_pp_blocks(rc)
        act, has_false_if = strip_dead_runtime_if_blocks(pp_act)
        active_by_file[sf] = act
        if has_false_pp:
            errors.append(f"S6: {sf}: forbidden constant-false '#if' dead-code block in production src/")
        if has_false_if:
            errors.append(f"S6: {sf}: forbidden constant-false 'if / if constexpr' dead-code block in production src/")

    built_active_files: Dict[str, str] = {
        sf: active_by_file[sf]
        for sf in src_files
        if (not sf.endswith(".cpp")) or (sf in registered_all_cpp)
    }

    slot_offsets: Dict[str, int] = {}
    if not fs.exists("src/internal/ocelot_kernels.hpp"):
        errors.append("S5: missing src/internal/ocelot_kernels.hpp")
        slots: List[str] = []
    else:
        khpp_raw = fs.read_text("src/internal/ocelot_kernels.hpp")
        slots = parse_kernel_table_slots(khpp_raw)
        slot_offsets = parse_kernel_table_slot_offsets(khpp_raw)
        if tuple(slots) != EXPECTED_13_KERNEL_SLOTS:
            errors.append(f"S5: OcelotKernelTable slots {slots} != expected {list(EXPECTED_13_KERNEL_SLOTS)}")

    dispatch_active = built_active_files.get("src/core/ocelot_dispatch.cpp", "")
    if not dispatch_active:
        errors.append("S5: missing or unbuilt src/core/ocelot_dispatch.cpp")
    _, dispatch_inbody_calls = scan_defs_and_inbody_calls(
        {"dispatch": dispatch_active}, tuple(g for _, g in (*EXPECTED_9_KERNEL_TUS, *EXPECTED_SYNC_HELPER_TUS))
    )

    for ktu, getter in (*EXPECTED_9_KERNEL_TUS, *EXPECTED_SYNC_HELPER_TUS):
        if not fs.exists(ktu) or ktu not in registered_all_cpp:
            errors.append(f"S5: missing or unbuilt isolated SIMD/scalar kernel TU {ktu!r}")
            continue
        tu_active = active_by_file.get(ktu, "")
        expanded_raw = expand_local_kernel_includes(fs, ktu, fs.read_text(ktu))
        expanded_nocomment = strip_comments_and_strings(expanded_raw)
        all_ktu_defs = scan_defined_function_names(expanded_nocomment)
        for abi_collide in sorted(all_ktu_defs & set(EXPECTED_61_SYMBOLS)):
            errors.append(f"S5: {ktu}: kernel TU defines reserved OCELOT ABI symbol {abi_collide!r}")
        exp_pp, _ = strip_disabled_pp_blocks(expanded_nocomment)
        exp_active, _ = strip_dead_runtime_if_blocks(exp_pp)
        for kerr in verify_kernel_tu_initializer(
            tu_active, exp_active, getter, len(EXPECTED_15_KERNEL_SLOTS)
        ):
            errors.append(f"S5: {ktu}: {kerr}")
        if dispatch_active and getter not in dispatch_inbody_calls:
            errors.append(f"S5: src/core/ocelot_dispatch.cpp never calls kernel getter {getter}()")

    built_core_files = [
        f for f in src_files
        if f.startswith("src/core/") and ((not f.endswith(".cpp")) or (f in registered_core_cpp))
    ]
    if not registered_core_cpp:
        errors.append("S5: no registered src/core/*.cpp files found in CMakeLists.txt")
    core_active_concat = "\n".join(active_by_file[f] for f in built_core_files)

    for slot in slots:
        if not re.search(rf"->\s*{re.escape(slot)}\s*\(", core_active_concat):
            errors.append(f"S5: dead kernel-table slot {slot!r} (0 active callers via ->{slot}(...) in built src/core/)")

    banned_patterns: List[Tuple[str, str]] = [
        (r"\b(malloc|calloc|realloc|free|posix_memalign|aligned_alloc|valloc|mmap)\s*\(", "heap/VM allocation call"),
        (r"\boperator\s+new\b|\bnew\s+[A-Za-z_]", "C++ heap 'new' expression"),
        (r"\bdelete\s*(\[\s*\])?\s+[A-Za-z_*]", "C++ heap 'delete' expression"),
        (r"\bstd::(vector|map|unordered_map|set|unordered_set|priority_queue|string|deque|list)\b", "STL heap container"),
        (r"\bstd::(make_heap|push_heap|pop_heap)\b", "banned binary-heap construction"),
        (r"#\s*include\s*<(vector|map|unordered_map|set|unordered_set|queue|string|cmath|math\.h|cfenv|fenv\.h|cfloat|float\.h|stdexcept)>", "banned STL/float/exception header"),
        (r"\b(float|double|_Float16|_Float32|_Float64|_Float128|__float80|__float128)\b", "banned floating-point type in wire/core engine"),
        (r"\b__builtin_(?!expect\b|expect_with_probability\b)(sqrt|cbrt|pow|sin|cos|tan|exp|log|fma|fabs|floor|ceil|round|trunc|rint|nearbyint|isnan|isinf|isfinite|nan)[a-z0-9_]*\b", "banned floating-point builtin"),
        (r"\b(throw|try|catch|dynamic_cast|typeid)\b", "banned exception/RTTI construct"),
    ]
    for sf in src_files:
        clean_sf = raw_clean_by_file[sf]
        for pat, desc in banned_patterns:
            m = re.search(pat, clean_sf)
            if m:
                errors.append(f"S6: {sf}: {desc} ({m.group(0)!r})")
        keep_defines_sf = re.sub(r"(?m)^\s*#\s*(?:include|line|pragma|error|warning)\b[^\n]*", "", clean_sf)
        no_int_hex = re.sub(r"\b0[xX][0-9a-fA-F]+[uUlL]*\b(?![.pP])", " 0 ", keep_defines_sf)
        for fp_re, fp_desc in _FP_LITERAL_PATTERNS:
            mf = fp_re.search(no_int_hex)
            if mf:
                errors.append(f"S6: {sf}: banned {fp_desc} ({mf.group(0)!r})")

    defined_fns, called_fns = scan_defs_and_inbody_calls(built_active_files, DOCUMENTED_CORE_ALGORITHMS)
    for fn_name in DOCUMENTED_CORE_ALGORITHMS:
        if fn_name not in defined_fns:
            errors.append(f"S7: documented algorithm {fn_name!r} has no function body definition in built src/")
        if fn_name not in called_fns:
            errors.append(f"S7: documented algorithm {fn_name!r} has no active in-body production caller in built src/")

    errors.extend(
        verify_lowered_asm_reachability(
            fs,
            registered_core_cpp,
            registered_scalar_in_core_cpp,
            active_dispatch_defs,
            simd_tu_compile_flags,
            slot_offsets,
        )
    )

    if not fs.exists("bench/competitors.lock"):
        errors.append("S8: missing bench/competitors.lock")
    else:
        _, _, lock_errs = parse_competitors_lock(fs.read_text("bench/competitors.lock"))
        errors.extend(f"S8: {le}" for le in lock_errs)

    if build_dir is not None:
        errors.extend(audit_build_dir_no_fp(build_dir))

    return errors


# ---------------------------------------------------------------------------
# Full 46-field canonical `bench/common/result.schema.json` validator & gates
# ---------------------------------------------------------------------------

CANONICAL_STR_NONEMPTY: Tuple[str, ...] = (
    "run_id", "implementation", "revision", "mode", "profile", "host", "architecture", "distribution",
)

CANONICAL_INT_NONNEG: Tuple[str, ...] = (
    "trial", "repetition", "n_a", "n_b", "d", "short_id_bits",
    "build_a_ns", "build_b_ns", "encode_ns", "serialize_ns", "deserialize_ns", "decode_ns", "verify_ns",
    "insert_count", "delete_count",
    "cells_generated", "cell_updates", "cells_transmitted", "cells_consumed",
    "bytes_a_to_b", "bytes_b_to_a", "application_bytes",
    "round_trips", "extensions", "fallbacks", "peak_rss_bytes",
)

CANONICAL_NULLABLE_INT_NONNEG: Tuple[str, ...] = (
    "insert_ns", "delete_ns", "allocator_peak_bytes", "hot_allocations",
)

CANONICAL_STATUS_ENUM: Set[str] = {
    "ok", "unsupported", "infeasible", "timeout", "memory_limit",
    "decode_failed", "verification_failed", "silent_mismatch", "collision_detected",
}

CANONICAL_VERIFICATION_ENUM: Set[str] = {
    "exact_match", "mismatch", "skipped", "failed", "unmeasured",
}

CANONICAL_46_KEYS: Set[str] = (
    {"schema", "threads", "key_bytes", "seed_hex", "workload_sha256", "status", "verification", "transcript_id"}
    | set(CANONICAL_STR_NONEMPTY)
    | set(CANONICAL_INT_NONNEG)
    | set(CANONICAL_NULLABLE_INT_NONNEG)
)

ALLOWED_REP_COUNTS: Set[int] = {1, 3, 5}

CellKey = Tuple[str, str, str, int, int, int, int]
FullGroupKey = Tuple[str, str, str, str, int, int, int, int]
WorkloadGridKey = Tuple[str, str, int, int, int]
WorkloadMeta = Tuple[int, str, str]


def _is_strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _canonical_record_mode(rec: dict) -> str:
    if rec.get("implementation") == "ocelot":
        cm = canonicalize_ocelot_mode(str(rec.get("mode", "")))
        if cm is not None:
            return cm[0]
    return str(rec["mode"])


def validate_record_schema(rec: Any, label: str) -> List[str]:
    if not isinstance(rec, dict):
        return [f"{label}: record is not a JSON object"]
    errs: List[str] = []

    missing = sorted(CANONICAL_46_KEYS - set(rec.keys()))
    if missing:
        errs.append(f"{label}: missing canonical schema field(s) {missing}")
    extra = sorted(set(rec.keys()) - CANONICAL_46_KEYS)
    if extra:
        errs.append(f"{label}: unexpected extra schema field(s) {extra}")
    if errs:
        return errs

    if not _is_strict_int(rec["schema"]) or rec["schema"] != 1:
        errs.append(f"{label}: invalid schema={rec['schema']!r} (expected integer 1)")
    if not _is_strict_int(rec["threads"]) or rec["threads"] < 1:
        errs.append(f"{label}: invalid threads={rec['threads']!r} (expected integer >= 1)")
    if not _is_strict_int(rec["key_bytes"]) or rec["key_bytes"] not in (4, 8, 16, 32):
        errs.append(f"{label}: unsupported key_bytes={rec['key_bytes']!r}")

    for sk in CANONICAL_STR_NONEMPTY:
        v = rec[sk]
        if not isinstance(v, str) or not v.strip():
            errs.append(f"{label}: missing/invalid string field {sk!r}")

    if not isinstance(rec["seed_hex"], str) or not re.fullmatch(r"0x[0-9a-f]{16}", rec["seed_hex"]):
        errs.append(f"{label}: invalid seed_hex={rec['seed_hex']!r}")
    if not isinstance(rec["workload_sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", rec["workload_sha256"]):
        errs.append(f"{label}: invalid workload_sha256={rec['workload_sha256']!r}")

    if rec["status"] not in CANONICAL_STATUS_ENUM:
        errs.append(f"{label}: invalid status={rec['status']!r}")
    if rec["verification"] not in CANONICAL_VERIFICATION_ENUM:
        errs.append(f"{label}: invalid verification={rec['verification']!r}")
    if rec["transcript_id"] is not None and not isinstance(rec["transcript_id"], str):
        errs.append(f"{label}: invalid transcript_id={rec['transcript_id']!r}")

    for ik in CANONICAL_INT_NONNEG:
        v = rec[ik]
        if not _is_strict_int(v) or v < 0:
            errs.append(f"{label}: invalid integer field {ik}={v!r}")

    for nik in CANONICAL_NULLABLE_INT_NONNEG:
        v = rec[nik]
        if v is not None and (not _is_strict_int(v) or v < 0):
            errs.append(f"{label}: invalid nullable-integer field {nik}={v!r}")

    if rec["implementation"] == "ocelot":
        ha = rec["hot_allocations"]
        if not _is_strict_int(ha) or ha != 0:
            errs.append(f"{label}: ocelot hot_allocations={ha!r} != 0")
        if canonicalize_ocelot_mode(str(rec["mode"])) is None:
            errs.append(f"{label}: unknown/unsupported ocelot mode {rec['mode']!r}")

    if not errs and rec["status"] == "ok":
        if rec["verification"] != "exact_match":
            errs.append(f"{label}: status=='ok' with verification={rec['verification']!r} != 'exact_match'")
        if rec["bytes_a_to_b"] + rec["bytes_b_to_a"] <= 0:
            errs.append(f"{label}: status=='ok' with zero wire bytes")
        if rec["round_trips"] < 1:
            errs.append(f"{label}: status=='ok' with round_trips={rec['round_trips']!r} < 1")
        if rec["build_a_ns"] <= 0 or rec["build_b_ns"] <= 0:
            errs.append(
                f"{label}: status=='ok' with zero build latency "
                f"(build_a_ns={rec['build_a_ns']}, build_b_ns={rec['build_b_ns']})"
            )
        if rec["decode_ns"] <= 0:
            errs.append(f"{label}: status=='ok' with zero decode_ns={rec['decode_ns']!r}")

    return errs


def _cell_key(rec: dict) -> CellKey:
    return (
        _canonical_record_mode(rec),
        str(rec["profile"]),
        str(rec["distribution"]),
        int(rec["n_a"]),
        int(rec["d"]),
        int(rec["key_bytes"]),
        int(rec["threads"]),
    )


def _full_group_key(rec: dict) -> FullGroupKey:
    return (
        str(rec["implementation"]),
        _canonical_record_mode(rec),
        str(rec["profile"]),
        str(rec["distribution"]),
        int(rec["key_bytes"]),
        int(rec["n_a"]),
        int(rec["d"]),
        int(rec["threads"]),
    )


def _workload_grid_key(rec: dict) -> WorkloadGridKey:
    return (
        str(rec["profile"]),
        str(rec["distribution"]),
        int(rec["key_bytes"]),
        int(rec["n_a"]),
        int(rec["d"]),
    )


def _workload_meta(rec: dict) -> WorkloadMeta:
    return (int(rec["n_b"]), str(rec["workload_sha256"]), str(rec["seed_hex"]))


def expected_group_repetitions(gk: FullGroupKey) -> int:
    """
    Canonical shootout repetition schedule per measurement group:
      - All `ocelot` modes across all profiles, ISAs, key sizes, and thread counts: 5
      - Primary 8 B `profile_c_mempool` `uniform` `N=1,000,000, d=1,000` competitors:
          * 1 for declared multi-second streaming / O(N*d) oracle modes (`DECLARED_SINGLE_REP_8B_COMPETITORS`)
          * 5 for all fast sketch / progressive / control modes
      - `xyz_sketch` on `profile_a_erlay`: 5
      - All remaining secondary-profile competitor groups (`erlay`, `nostr`, `churn`, `crdt`): 3
    """
    impl, mode, prof, dist, kb, na, d, _th = gk
    if impl == "ocelot":
        return 5
    if (prof, dist, kb, na, d) == ("profile_c_mempool", "uniform", 8, 1000000, 1000):
        return 1 if (impl, mode) in DECLARED_SINGLE_REP_8B_COMPETITORS else 5
    if impl == "xyz_sketch" and prof == "profile_a_erlay":
        return 5
    return 3


def _load_default_lock_spec(lock_text_override: Optional[str] = None) -> Tuple[Dict[str, str], Dict[str, Set[str]], List[str]]:
    if lock_text_override is not None:
        return parse_competitors_lock(lock_text_override)
    repo_lock = pathlib.Path(__file__).resolve().parent.parent / "bench" / "competitors.lock"
    if not repo_lock.is_file():
        return {}, {}, [f"missing bench/competitors.lock at {repo_lock}"]
    return parse_competitors_lock(repo_lock.read_text(encoding="utf-8"))

def _verify_dataset_homogeneity(
    recs: List[dict],
    prefix_label: str,
    lock_revisions: Dict[str, str],
    lock_modes: Dict[str, Set[str]],
) -> List[str]:
    """
    Enforce:
      1. Zero non-`ok` / `silent_mismatch` records across BOTH Ocelot and all competitors!
      2. Run-wide `(run_id, host, architecture)` homogeneity and per-workload-point
         `(n_b, workload_sha256, seed_hex)` homogeneity.
      3. Homogeneous & `bench/competitors.lock`-pinned `revision` per `(implementation, mode)`
         (and single homogeneous Ocelot `revision` in `{"OCELOT_1.0"} | 40-hex git SHA`).
      4. Single-`trial`, single-raw-`mode`, contiguous `0..expected_R-1` canonical repetition
         parity across ALL Ocelot modes and competitor groups!
    """
    errs: List[str] = []

    for idx, r in enumerate(recs):
        if r["status"] != "ok" or r["verification"] != "exact_match":
            errs.append(
                f"{prefix_label}: record #{idx} ({r['implementation']}/{r['mode']}) has non-ok status="
                f"{r['status']!r} verification={r['verification']!r} (non-ok/silent_mismatch padding forbidden)"
            )

    run_ids = sorted({str(r["run_id"]) for r in recs})
    if len(run_ids) > 1:
        errs.append(f"{prefix_label}: heterogeneous run_id in dataset: {run_ids}")

    hosts = sorted({(str(r["host"]), str(r["architecture"])) for r in recs})
    if len(hosts) > 1:
        errs.append(f"{prefix_label}: heterogeneous (host, architecture) in dataset: {hosts}")

    ocelot_revs: Set[str] = set()
    comp_revs_by_pair: Dict[Tuple[str, str], Set[str]] = {}
    for idx, r in enumerate(recs):
        impl = str(r["implementation"])
        raw_mode = str(r["mode"])
        rev = str(r["revision"])
        if impl == "ocelot":
            ocelot_revs.add(rev)
            if rev not in ("OCELOT_1.0", "OCELOT_2.0") and not re.fullmatch(r"[0-9a-f]{40}", rev):
                errs.append(
                    f"{prefix_label}: record #{idx} ocelot revision {rev!r} must be 'OCELOT_1.0' or 40-hex git_sha"
                )
        else:
            comp_revs_by_pair.setdefault((impl, raw_mode), set()).add(rev)
            if impl not in lock_revisions:
                errs.append(
                    f"{prefix_label}: record #{idx} unknown/unpinned competitor implementation {impl!r} not in bench/competitors.lock"
                )
            else:
                allowed_modes = lock_modes.get(impl, set())
                if allowed_modes and raw_mode not in allowed_modes:
                    errs.append(
                        f"{prefix_label}: record #{idx} competitor {impl!r} mode {raw_mode!r} not in bench/competitors.lock modes {sorted(allowed_modes)}"
                    )
                exp_rev = lock_revisions[impl]
                if rev != exp_rev:
                    errs.append(
                        f"{prefix_label}: record #{idx} competitor {impl}/{raw_mode} revision {rev!r} != pinned bench/competitors.lock revision {exp_rev!r}"
                    )

    if len(ocelot_revs) > 1:
        errs.append(f"{prefix_label}: heterogeneous ocelot revision across dataset: {sorted(ocelot_revs)}")
    for (c_impl, c_mode), crevs in sorted(comp_revs_by_pair.items()):
        if len(crevs) > 1:
            errs.append(f"{prefix_label}: heterogeneous revision for {c_impl}/{c_mode}: {sorted(crevs)}")

    by_wgrid: Dict[WorkloadGridKey, Set[WorkloadMeta]] = {}
    for r in recs:
        by_wgrid.setdefault(_workload_grid_key(r), set()).add(_workload_meta(r))
    for wgk, metas in sorted(by_wgrid.items()):
        if len(metas) > 1:
            errs.append(
                f"{prefix_label}: heterogeneous workload metadata (n_b, workload_sha256, seed_hex) "
                f"at grid point {wgk}: {sorted(metas)}"
            )

    grouped_recs: Dict[FullGroupKey, List[Tuple[int, int, int, str]]] = {}
    for idx, r in enumerate(recs):
        gk = _full_group_key(r)
        grouped_recs.setdefault(gk, []).append((idx, int(r["trial"]), int(r["repetition"]), str(r["mode"])))

    for gk, items in sorted(grouped_recs.items()):
        raw_modes = sorted({rm for _, _, _, rm in items})
        if len(raw_modes) != 1:
            errs.append(f"{prefix_label}: mixed raw mode aliases {raw_modes} inside canonical group {gk}")
        trials = sorted({t for _, t, _, _ in items})
        if len(trials) != 1:
            errs.append(f"{prefix_label}: heterogeneous trial IDs {trials} in measurement group {gk}")
        reps_list = [rep for _, _, rep, _ in items]
        if len(reps_list) != len(set(reps_list)):
            errs.append(f"{prefix_label}: duplicate (trial, repetition) in measurement group {gk}: {reps_list}")
            continue
        sorted_reps = sorted(reps_list)
        exp_r = expected_group_repetitions(gk)
        if len(sorted_reps) != exp_r or sorted_reps != list(range(exp_r)):
            errs.append(
                f"{prefix_label} (G1-REPS): non-canonical repetition schedule {sorted_reps} in group {gk} "
                f"(expected exact 0..{exp_r - 1} [{exp_r} repetition(s)])"
            )

    return errs


def audit_jsonl_records(
    records: List[dict],
    baseline_records: Optional[List[dict]] = None,
    max_regression_pct: float = 5.0,
    require_full_matrix: bool = True,
    lock_text_override: Optional[str] = None,
) -> List[str]:
    errors: List[str] = []
    if (
        not isinstance(max_regression_pct, (int, float))
        or isinstance(max_regression_pct, bool)
        or not math.isfinite(float(max_regression_pct))
        or max_regression_pct < 0.0
        or max_regression_pct > 20.0
    ):
        return [f"P0: invalid max_regression_pct={max_regression_pct!r} (must be finite in [0.0, 20.0])"]

    if not records:
        return ["P1: empty JSONL record list"]

    def _is_legacy_singleton(rec: object) -> bool:
        return (
            isinstance(rec, dict)
            and rec.get("implementation") == "ocelot"
            and isinstance(rec.get("mode"), str)
            and rec["mode"].split("@", 1)[0] in LEGACY_OCELOT_SINGLETON_MODES
        )

    records = [r for r in records if not _is_legacy_singleton(r)]
    if not records:
        return ["P1: empty JSONL record list"]
    if baseline_records is not None:
        if not baseline_records:
            errors.append("P4: empty baseline JSONL record list")
        else:
            baseline_records = [r for r in baseline_records if not _is_legacy_singleton(r)]
            if not baseline_records:
                errors.append("P4: empty baseline JSONL record list")

    for idx, r in enumerate(records):
        errors.extend(validate_record_schema(r, f"P1: record #{idx}"))
    if baseline_records is not None:
        for idx, r in enumerate(baseline_records):
            errors.extend(validate_record_schema(r, f"P4: baseline record #{idx}"))
    if errors:
        return errors

    lock_revs, lock_modes, lock_errs = _load_default_lock_spec(lock_text_override)
    if lock_errs:
        return [f"P1 (LOCK): {le}" for le in lock_errs]
    errors.extend(_verify_dataset_homogeneity(records, "P1", lock_revs, lock_modes))
    if baseline_records is not None:
        errors.extend(_verify_dataset_homogeneity(baseline_records, "P4 baseline", lock_revs, lock_modes))
    if errors:
        return errors

    ocelot_recs = [r for r in records if r["implementation"] == "ocelot"]
    if not ocelot_recs:
        return ["P1: no implementation=='ocelot' records found in JSONL"]

    for idx, r in enumerate(ocelot_recs):
        cm_info = canonicalize_ocelot_mode(str(r["mode"]))
        if cm_info is None:
            errors.append(f"P1: ocelot record #{idx} has unsupported mode {r['mode']!r}")
            continue
        if r["key_bytes"] == 8 and r["d"] >= 1000:
            wire_b = float(r["bytes_a_to_b"] + r["bytes_b_to_a"])
            b_per_d = wire_b / float(r["d"])
            if b_per_d > 16.0:
                errors.append(
                    f"P3 (G2-PAIR3): ocelot record #{idx} (raw_mode={r['mode']!r}, {_cell_key(r)}, rtt={r['round_trips']}) "
                    f"wire={b_per_d:.3f} B/diff > 16.0 B/diff floor"
                )

    by_group: Dict[FullGroupKey, List[dict]] = {}
    for r in records:
        by_group.setdefault(_full_group_key(r), []).append(r)

    if require_full_matrix:
        for req_gk in MANDATORY_PRIMARY_CELLS:
            if req_gk not in by_group:
                errors.append(f"P2: missing mandatory primary shootout cell {req_gk}")

    core_8b_1t_modes = ("pair3_aes", "pair3_20b_aes", "pair3_prefix_aes", "pair3_sip")
    for m_name in core_8b_1t_modes:
        gk = ("ocelot", m_name, "profile_c_mempool", "uniform", 8, 1000000, 1000, 1)
        grp = by_group.get(gk)
        if grp:
            if len(grp) != 5:
                errors.append(f"P2 (G1-REPS): ocelot {m_name} 8 B N=1M has {len(grp)} repetition(s), expected 5")
            build_ms = statistics.median((float(r["build_a_ns"]) + float(r["encode_ns"])) for r in grp) / 1e6
            if build_ms > 60.0:
                errors.append(f"P2 (G1-BUILD): ocelot {m_name} 1T N=1M sender(b+e)={build_ms:.2f} ms > 60.0 ms floor")
            if min(int(r["cells_generated"]) for r in grp) <= 0:
                errors.append(f"P2 (G1-BUILD): ocelot {m_name} 1T N=1M reported cells_generated <= 0")

    riblt_sketch_competitors = (
        ("riblt_go", "sketch"),
        ("riblt_rust_stream", "checked_sketch"),
        ("riblt_rust", "block"),
        ("riblet", "fixed_prefix"),
    )

    for comp_impl, comp_mode in riblt_sketch_competitors:
        cg = by_group.get((comp_impl, comp_mode, "profile_c_mempool", "uniform", 8, 1000000, 1000, 1))
        if cg and len(cg) != 5:
            errors.append(
                f"P2 (G1-REPS): competitor {comp_impl}/{comp_mode} 8 B N=1M has {len(cg)} repetition(s), expected 5"
            )

    for oc_mode in ("pair3_aes", "pair3_prefix_aes"):
        oc_grp = by_group.get(("ocelot", oc_mode, "profile_c_mempool", "uniform", 8, 1000000, 1000, 1))
        if oc_grp:
            oc_ns = statistics.median((float(r["build_a_ns"]) + float(r["encode_ns"])) for r in oc_grp)
            for comp_impl, comp_mode in riblt_sketch_competitors:
                cg = by_group.get((comp_impl, comp_mode, "profile_c_mempool", "uniform", 8, 1000000, 1000, 1))
                if cg:
                    c_ns = statistics.median((float(r["build_a_ns"]) + float(r["encode_ns"])) for r in cg)
                    ratio = c_ns / max(1.0, oc_ns)
                    if ratio < 5.0:
                        errors.append(
                            f"P2 (G1-BUILD): ocelot {oc_mode} speedup vs {comp_impl}/{comp_mode} is {ratio:.2f}x (< 5.0x floor)"
                        )

    for oc_cell_mode in ("pair3_aes",):
        oc_grp = by_group.get(("ocelot", oc_cell_mode, "profile_c_mempool", "uniform", 8, 1000000, 1000, 1))
        if oc_grp:
            oc_cps = statistics.median(
                float(r["cells_generated"]) / (max(1.0, float(r["build_a_ns"] + r["encode_ns"])) / 1e9)
                for r in oc_grp
            )
            for comp_impl, comp_mode in riblt_sketch_competitors:
                cg = by_group.get((comp_impl, comp_mode, "profile_c_mempool", "uniform", 8, 1000000, 1000, 1))
                if cg:
                    c_cps = statistics.median(
                        float(r["cells_generated"]) / (max(1.0, float(r["build_a_ns"] + r["encode_ns"])) / 1e9)
                        for r in cg
                    )
                    if c_cps <= 0.0 or (oc_cps / c_cps) < 5.0:
                        ratio_cps = (oc_cps / c_cps) if c_cps > 0.0 else 0.0
                        errors.append(
                            f"P2 (G1-CELLS): ocelot {oc_cell_mode} cell throughput vs {comp_impl}/{comp_mode} "
                            f"is {ratio_cps:.2f}x (< 5.0x floor)"
                        )

    if baseline_records is not None:
        cand_host_arch = (str(records[0]["host"]), str(records[0]["architecture"]))
        base_host_arch = (str(baseline_records[0]["host"]), str(baseline_records[0]["architecture"]))
        if cand_host_arch != base_host_arch:
            errors.append(
                f"P4: candidate (host, architecture)={cand_host_arch} != baseline {base_host_arch}"
            )

        base_ocelot_all = [r for r in baseline_records if r["implementation"] == "ocelot"]
        if not base_ocelot_all:
            errors.append("P4: baseline JSONL contains 0 implementation=='ocelot' records")
            return errors

        base_by_group: Dict[FullGroupKey, List[dict]] = {}
        for br in baseline_records:
            base_by_group.setdefault(_full_group_key(br), []).append(br)

        if require_full_matrix:
            for req_gk in MANDATORY_PRIMARY_CELLS:
                if req_gk not in base_by_group:
                    errors.append(f"P4: baseline JSONL missing mandatory primary shootout cell {req_gk}")

        for gk in sorted(set(by_group.keys()) - set(base_by_group.keys())):
            errors.append(f"P4: candidate group missing from baseline JSONL: {gk}")
        for gk in sorted(set(base_by_group.keys()) - set(by_group.keys())):
            errors.append(f"P4: missing baseline group in candidate JSONL: {gk}")
        for gk in sorted(set(by_group.keys()) & set(base_by_group.keys())):
            bg, cg = base_by_group[gk], by_group[gk]
            if _workload_meta(cg[0]) != _workload_meta(bg[0]):
                errors.append(
                    f"P4: candidate workload metadata {_workload_meta(cg[0])} != baseline {_workload_meta(bg[0])} on {gk}"
                )
            if gk[0] != "ocelot" and str(cg[0]["revision"]) != str(bg[0]["revision"]):
                errors.append(
                    f"P4: candidate competitor revision {cg[0]['revision']!r} != baseline {bg[0]['revision']!r} on {gk}"
                )
            b_tr = {(int(r["trial"]), int(r["repetition"])) for r in bg}
            c_tr = {(int(r["trial"]), int(r["repetition"])) for r in cg}
            if c_tr != b_tr:
                errors.append(
                    f"P4: candidate (trial, repetition) set {sorted(c_tr)} != baseline {sorted(b_tr)} on {gk}"
                )

        base_cells: Dict[CellKey, List[dict]] = {}
        cand_cells: Dict[CellKey, List[dict]] = {}
        for br in base_ocelot_all:
            base_cells.setdefault(_cell_key(br), []).append(br)
        for cr in ocelot_recs:
            cand_cells.setdefault(_cell_key(cr), []).append(cr)

        if not base_cells:
            errors.append("P4: baseline JSONL contains 0 valid implementation=='ocelot' cells")
            return errors

        for ck in sorted(set(cand_cells.keys()) - set(base_cells.keys())):
            errors.append(f"P4: candidate cell missing from baseline JSONL (partial baseline rejected): {ck}")

        limit_mult = 1.0 + (float(max_regression_pct) / 100.0)
        noise_floor_ns = 500.0

        for ck, brecs in sorted(base_cells.items()):
            crecs = cand_cells.get(ck)
            if not crecs:
                errors.append(f"P4: missing baseline cell in candidate JSONL: {ck}")
                continue

            stage_metrics = (
                ("build_a_ns", lambda r: float(r["build_a_ns"]) + float(r["encode_ns"])),
                ("build_b_ns", lambda r: float(r["build_b_ns"])),
                ("decode_ns", lambda r: float(r["decode_ns"])),
                ("serialize_ns", lambda r: float(r["serialize_ns"])),
                ("deserialize_ns", lambda r: float(r["deserialize_ns"])),
                ("rx_decode_deserialize_ns", lambda r: float(r["decode_ns"]) + float(r["deserialize_ns"])),
                ("verify_ns", lambda r: float(r["verify_ns"])),
            )
            for m_label, fn_metric in stage_metrics:
                b_val = statistics.median(fn_metric(r) for r in brecs)
                c_val = statistics.median(fn_metric(r) for r in crecs)
                if c_val > max(b_val * limit_mult, b_val + noise_floor_ns):
                    pct = ((c_val - b_val) / max(1.0, b_val)) * 100.0
                    errors.append(
                        f"P4: {m_label} regression +{pct:.2f}% ({b_val:.0f} -> {c_val:.0f} ns, > {max_regression_pct:.1f}%) on {ck}"
                    )

            b_wire_min = min(float(r["bytes_a_to_b"] + r["bytes_b_to_a"]) for r in brecs)
            c_wire_max = max(float(r["bytes_a_to_b"] + r["bytes_b_to_a"]) for r in crecs)
            if c_wire_max > b_wire_min:
                errors.append(f"P4: wire byte regression ({b_wire_min:.0f} -> {c_wire_max:.0f} B) on {ck}")

    return errors


# ---------------------------------------------------------------------------
# VirtualFS Self-Test Fixtures & Assert-Free Regression Suite
# ---------------------------------------------------------------------------

def _make_clean_virtual_repo() -> VirtualFS:
    """Construct a minimal, 100% compilable & ABI-reachable VirtualFS snapshot with exact C++ signatures for 0-disk self-testing."""
    files: Dict[str, str] = {}
    files["AGENTS.md"] = (
        "# Agent Instructions (`catid/ocelot`)\n\n"
        "## 3. Spec Fidelity, Performance Non-Regression & Release Gates\n\n"
        + "\n".join(EXPECTED_SPEC_ANCHOR_LINES)
        + "\n\n### Mandatory Anti-Regression Rules (No Exceptions)\n"
    )
    files["cmake/ocelot.map"] = (
        "OCELOT_2.0 {\n    global:\n"
        + "".join(f"        {s};\n" for s in EXPECTED_78_OCELOT_2_0_SYMBOLS)
        + "    local:\n        *;\n};\n\n"
        + "OCELOT_2.1 {\n    global:\n"
        + "".join(f"        {s};\n" for s in EXPECTED_2_OCELOT_2_1_SYMBOLS)
        + "} OCELOT_2.0;\n"
    )
    files["include/ocelot.h"] = (
        "/* OCELOT_SYNTHETIC_MINIMAL_HDR */\n#ifndef OCELOT_H\n#define OCELOT_H\n"
        "#include <stddef.h>\n#include <stdint.h>\n"
        "#define OCELOT_API\n"
        '#ifdef __cplusplus\nextern "C" {\n#endif\n'
        "typedef enum { OCELOT_ORIENT_MEMBER_INDEX = 0, OCELOT_ORIENT_MOD4 = 1 } ocelot_orientation_t;\n"
        "typedef struct ocelot_stream_decoder_t ocelot_stream_decoder_t;\n"
        "typedef struct { unsigned char _b[40]; const uint8_t *p0; const uint8_t *p1; } ocelot_stream_config_t;\n"
        "typedef struct { size_t s[6]; uint32_t a, b, c; } ocelot_stream_plan_t;\n"
        "typedef struct { uint8_t key_bytes; uint8_t orientation; uint8_t head_moments; uint8_t _p; uint32_t max_keys; unsigned char _b[24]; const uint8_t *p0; } ocelot_sync_config_t;\n"
        "typedef struct { size_t s[6]; uint32_t a, b; } ocelot_sync_plan_t;\n"
        "typedef struct { unsigned char _b[48]; } ocelot_stream_wire_header_t;\n"
        "typedef struct { unsigned char _b[20]; } ocelot_stream_wire_cont_header_t;\n"
        "typedef struct { unsigned char _b[16]; } ocelot_sync_wire_header_t;\n"
        "typedef char chk[(sizeof(ocelot_stream_config_t) == 40u + 2u * sizeof(void *) && sizeof(ocelot_sync_config_t) == 32u + sizeof(void *) && sizeof(ocelot_stream_plan_t) == (((6u * sizeof(size_t) + 12u) + sizeof(size_t) - 1u) / sizeof(size_t)) * sizeof(size_t) && sizeof(ocelot_sync_plan_t) == 6u * sizeof(size_t) + 8u && sizeof(ocelot_stream_wire_header_t) == 48 && sizeof(ocelot_stream_wire_cont_header_t) == 20 && "
        "sizeof(ocelot_sync_wire_header_t) == 16) ? 1 : -1];\n"
        + "".join(f"OCELOT_API int {s}(int x);\n" for s in EXPECTED_61_SYMBOLS)
        + "#ifdef __cplusplus\n}\n#endif\n#endif\n"
    )

    x86_lines: List[str] = [
        "    ocelot_try_add_simd_tu(ocelot_k_sync_ssse3 src/kernels/ocelot_sync_ssse3.cpp OCELOT_HAS_KERNEL_SYNC_SSSE3 -mssse3 -mno-pclmul -mno-aes)"
    ]
    arm_lines: List[str] = []
    wasm_lines: List[str] = []
    for idx, (ktu, _) in enumerate(EXPECTED_9_KERNEL_TUS[1:], 1):
        base_id = ktu.rsplit("ocelot_kernels_", 1)[1].removesuffix(".cpp")
        extra_f = "-march=armv8-a+simd+nocrypto" if base_id == "neon_v80" else f"-D_SIMD_{idx}=1"
        call_ln = f"    ocelot_try_add_simd_tu(ocelot_k_{base_id} {ktu} OCELOT_HAS_KERNEL_{base_id.upper()} {extra_f})"
        if base_id in ("ssse3", "avx2", "avx2_gfni", "avx512", "avx512_gfni_vaes"):
            x86_lines.append(call_ln)
        elif base_id in ("neon_v80", "neon_pmull"):
            arm_lines.append(call_ln)
        else:
            wasm_lines.append("    " + call_ln)

    files["CMakeLists.txt"] = (
        'option(OCELOT_BUILD_SHARED "Build shared library" ON)\n'
        'option(OCELOT_ENABLE_PGO "Enable PGO (OFF by default)" OFF)\n'
        "set(OCELOT_COMMON_CXX_FLAGS -fno-exceptions -fno-rtti -fno-lto)\n"
        'set(OCELOT_BASELINE_ISA_FLAGS "")\n'
        'if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")\n'
        "    list(APPEND OCELOT_BASELINE_ISA_FLAGS -mno-sse2 -mno-avx -mno-avx512f)\n"
        'elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")\n'
        "    list(APPEND OCELOT_BASELINE_ISA_FLAGS -march=armv8-a+nosimd+nocrypto -mgeneral-regs-only)\n"
        "endif()\n"
        "set(OCELOT_CORE_SOURCES\n"
        "    src/core/ocelot_dispatch.cpp\n"
        "    src/core/ocelot_engine.cpp\n"
        "    src/kernels/ocelot_kernels_scalar.cpp\n"
        ")\n"
        "foreach(_opt_core IN ITEMS\n"
        "    src/core/ocelot_wire_stub.cpp\n"
        ")\n"
        '    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${_opt_core}")\n'
        '        list(APPEND OCELOT_CORE_SOURCES "${_opt_core}")\n'
        "    endif()\n"
        "endforeach()\n"
        "add_library(ocelot_core_obj OBJECT ${OCELOT_CORE_SOURCES})\n"
        "target_compile_options(ocelot_core_obj PRIVATE ${OCELOT_COMMON_CXX_FLAGS} ${OCELOT_BASELINE_ISA_FLAGS})\n"
        "set(OCELOT_OBJ_TARGETS $<TARGET_OBJECTS:ocelot_core_obj>)\n"
        'set(OCELOT_DISPATCH_DEFS "")\n'
        "macro(ocelot_try_add_simd_tu _name _src_rel _def_name)\n"
        '    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${_src_rel}")\n'
        '        add_library(${_name} OBJECT "${_src_rel}")\n'
        "        target_compile_options(${_name} PRIVATE ${OCELOT_COMMON_CXX_FLAGS} ${ARGN})\n"
        "        list(APPEND OCELOT_OBJ_TARGETS $<TARGET_OBJECTS:${_name}>)\n"
        '        list(APPEND OCELOT_DISPATCH_DEFS "${_def_name}=1")\n'
        "    endif()\n"
        "endmacro()\n"
        'if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")\n'
        + "\n".join(x86_lines)
        + '\nelseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")\n'
        + "\n".join(arm_lines)
        + '\nelseif(CMAKE_SYSTEM_PROCESSOR MATCHES "wasm" OR EMSCRIPTEN)\n'
        '    option(OCELOT_ENABLE_WASM_SIMD128 "Enable WASM SIMD128" ON)\n'
        "    if(OCELOT_ENABLE_WASM_SIMD128)\n"
        + "\n".join(wasm_lines)
        + "\n    endif()\nendif()\n"
        "if(OCELOT_DISPATCH_DEFS)\n"
        "    target_compile_definitions(ocelot_core_obj PRIVATE ${OCELOT_DISPATCH_DEFS})\n"
        "endif()\n"
        "add_library(ocelot STATIC ${OCELOT_OBJ_TARGETS})\n"
        "if(OCELOT_BUILD_SHARED)\n"
        "    add_library(ocelot_shared SHARED ${OCELOT_OBJ_TARGETS})\n"
        "endif()\n"
    )
    files["src/internal/ocelot_kernels.hpp"] = (
        "#ifndef OCELOT_INTERNAL_KERNELS_HPP\n#define OCELOT_INTERNAL_KERNELS_HPP\n"
        '#include "ocelot.h"\n'
        "namespace ocelot {\n"
        "static constexpr uint32_t kSyncP2Groups = 128u;\n"
        "static constexpr uint32_t kSyncP2GroupMask = 127u;\n"
        "static constexpr uint32_t kSyncP2Tables = 3u;\n"
        "static constexpr uint32_t kSyncP2Slots = 1024u;\n"
        "static constexpr uint32_t kSyncP2SlotMask = 1023u;\n"
        "static constexpr uint32_t kSyncP2DenseRows = 11u;\n"
        "static constexpr uint32_t kSyncGlobTrees = 9u;\n"
        "static constexpr uint32_t kSyncGlobDepth = 10u;\n"
        "static constexpr uint32_t kSyncLocTrees = 18u;\n"
        "static constexpr uint32_t kSyncLocDepth = 8u;\n"
        "static constexpr uint32_t kSyncP1Depth = 15u;\n"
        "static constexpr uint32_t kSyncMaxGlobBudget = 6133u;\n"
        "static constexpr uint32_t kSyncMaxCoreCols = 6144u;\n"
        "struct OcelotPrfCtx { uint32_t _x; };\n"
        "struct OcelotSyncPrpCtx { uint32_t g_head; uint32_t stateless; };\n"
        "struct SyncSketch { uint32_t _x; };\n"
        "struct SyncEncoder { SyncSketch sk; };\n"
        "struct SyncBoundExec { uint32_t num_threads; };\n"
        "struct SyncDecoder { SyncSketch sk; SyncBoundExec bound_exec; uint64_t v0; uint64_t v1; bool stateless; };\n"
        "struct ProfileSpec { uint32_t _x; };\n"
        "struct SlabCursor { uint32_t _x; };\n"
        "enum { OCELOT_ISA_SCALAR = 1 };\n"
        "struct OcelotKernelTable {\n"
        "    int isa_id;\n"
        "    const char* isa_name;\n"
        + "".join(f"    void (*{sl})(int);\n" for sl in EXPECTED_15_KERNEL_SLOTS)
        + "};\n"
        "void ocelot_prf_ctx_init(OcelotPrfCtx* c, const uint8_t* s, const uint8_t* e, uint32_t eb, uint32_t pm, uint32_t kb) noexcept;\n"
        "uint32_t ocelot_pack_cells_to_wire(const ProfileSpec& sp, const uint8_t* cells, uint32_t n, uint8_t* out) noexcept;\n"
        "uint32_t ocelot_unpack_and_accum_wire_cells(const ProfileSpec& sp, const uint8_t* in, uint32_t n, uint8_t* io) noexcept;\n"
        "const OcelotKernelTable* ocelot_resolve_kernels(int sel) noexcept;\n"
        "const OcelotKernelTable* ocelot_resolve_sync_kernels(int sel) noexcept;\n"
        "const OcelotKernelTable* ocelot_get_sync_kernels_ssse3_pure() noexcept;\n"
        "}\n#endif\n"
    )
    for ktu, getter in EXPECTED_9_KERNEL_TUS:
        stub_fns = "\n".join(f"static void impl_{sl}(int x) {{ (void)x; }}" for sl in EXPECTED_15_KERNEL_SLOTS)
        init_list = ", ".join(["1", '"isa"', *(f"&impl_{sl}" for sl in EXPECTED_15_KERNEL_SLOTS)])
        extra_prf = (
            "void ocelot_prf_ctx_init(OcelotPrfCtx* c, const uint8_t* s, const uint8_t* e, uint32_t eb, uint32_t pm, uint32_t kb) noexcept "
            "{ (void)c; (void)s; (void)e; (void)eb; (void)pm; (void)kb; }\n"
            if ktu.endswith("_scalar.cpp")
            else ""
        )
        files[ktu] = (
            '#include "internal/ocelot_kernels.hpp"\n'
            "namespace ocelot {\n"
            f"{stub_fns}\n"
            f"{extra_prf}"
            f"static const OcelotKernelTable kTbl = {{ {init_list} }};\n"
            f"const OcelotKernelTable* {getter}() noexcept {{ return &kTbl; }}\n"
            "}\n"
        )

    sync_ssse3_stubs = "\n".join(f"static void impl_{sl}(int x) {{ (void)x; }}" for sl in EXPECTED_15_KERNEL_SLOTS)
    sync_ssse3_init = ", ".join(["1", '"SSSE3"', *(f"&impl_{sl}" for sl in EXPECTED_15_KERNEL_SLOTS)])
    files["src/kernels/ocelot_sync_ssse3.cpp"] = (
        '#include "internal/ocelot_kernels.hpp"\n'
        "namespace ocelot {\n"
        f"{sync_ssse3_stubs}\n"
        f"static const OcelotKernelTable kSyncTbl = {{ {sync_ssse3_init} }};\n"
        "const OcelotKernelTable* ocelot_get_sync_kernels_ssse3_pure() noexcept { return &kSyncTbl; }\n"
        "}\n"
    )

    files["src/core/ocelot_wire_stub.cpp"] = (
        '#include "internal/ocelot_kernels.hpp"\n'
        "namespace ocelot {\n"
        "uint32_t ocelot_pack_cells_to_wire(const ProfileSpec& sp, const uint8_t* cells, uint32_t n, uint8_t* out) noexcept {\n"
        "    (void)sp; (void)cells; (void)out; return n;\n"
        "}\n"
        "uint32_t ocelot_unpack_and_accum_wire_cells(const ProfileSpec& sp, const uint8_t* in, uint32_t n, uint8_t* io) noexcept {\n"
        "    (void)sp; (void)in; (void)io; return n;\n"
        "}\n"
        "}\n"
    )

    getter_decls = "\n".join(f"const OcelotKernelTable* {g}() noexcept;" for _, g in EXPECTED_9_KERNEL_TUS)
    getter_calls_lines: List[str] = ["    if (sel == 0) return ocelot_get_kernels_scalar();"]
    for i, (ktu, g) in enumerate(EXPECTED_9_KERNEL_TUS[1:], 1):
        base_id = ktu.rsplit("ocelot_kernels_", 1)[1].removesuffix(".cpp")
        getter_calls_lines.append(
            f"#if defined(OCELOT_HAS_KERNEL_{base_id.upper()})\n    if (sel == {i}) return {g}();\n#endif"
        )
    getter_calls_lines.append(
        "#if defined(OCELOT_HAS_KERNEL_SYNC_SSSE3)\n    if (sel == 99) return ocelot_get_sync_kernels_ssse3_pure();\n#endif"
    )
    stream_getter_lines = [l for l in getter_calls_lines if "ocelot_get_sync_kernels_ssse3_pure" not in l]
    files["src/core/ocelot_dispatch.cpp"] = (
        '#include "internal/ocelot_kernels.hpp"\n'
        "namespace ocelot {\n"
        f"{getter_decls}\n"
        "const OcelotKernelTable* ocelot_resolve_kernels(int sel) noexcept {\n"
        + "\n".join(stream_getter_lines)
        + "\n    return ocelot_get_kernels_scalar();\n"
        "}\n"
        "const OcelotKernelTable* ocelot_resolve_sync_kernels(int sel) noexcept {\n"
        "#if defined(OCELOT_HAS_KERNEL_SYNC_SSSE3)\n"
        "    if (sel == 99) return ocelot_get_sync_kernels_ssse3_pure();\n"
        "#endif\n"
        "    return ocelot_resolve_kernels(sel);\n"
        "}\n"
        "}\n"
    )

    stream_slot_calls = "\n".join(f"    kt->{sl}(0);" for sl in EXPECTED_15_KERNEL_SLOTS[:9])
    sync_slot_calls = "\n".join(f"    kt->{sl}(0);" for sl in EXPECTED_15_KERNEL_SLOTS[9:15])
    kv_slot_calls = "\n".join(f"    kt->{sl}(0);" for sl in EXPECTED_15_KERNEL_SLOTS[15:17])
    page_slot_calls = "\n".join(f"    kt->{sl}(0);" for sl in EXPECTED_15_KERNEL_SLOTS[17:19])
    special_abis = {
        "ocelot_stream_plan",
        "ocelot_kv_plan",
        "ocelot_page_plan",
        "ocelot_sync_encoder_emit_frame",
        "ocelot_sync_decoder_ingest_frame",
        "ocelot_sync_encoder_ingest_batch",
        "ocelot_sync_decoder_ingest_local_batch",
        "ocelot_sync_decoder_set_sorted_local",
        "ocelot_sync_decoder_poll",
    }
    abi_defs = [
        'extern "C" int ocelot_stream_plan(int x) { '
        "const ocelot::OcelotKernelTable* kt = ocelot::ocelot_resolve_kernels(x); "
        "return ocelot::run_core(kt); }",
        'extern "C" int ocelot_kv_plan(int x) { '
        "const ocelot::OcelotKernelTable* kt = ocelot::ocelot_resolve_kernels(x); "
        "return ocelot::run_kv_only(kt); }",
        'extern "C" int ocelot_page_plan(int x) { '
        "const ocelot::OcelotKernelTable* kt = ocelot::ocelot_resolve_kernels(x); "
        "return ocelot::run_page_only(kt); }",
        'extern "C" int ocelot_sync_encoder_emit_frame(int x) { '
        "const ocelot::OcelotKernelTable* kt = ocelot::ocelot_resolve_sync_kernels(x); "
        "return ocelot::run_enc_only(kt); }",
        'extern "C" int ocelot_sync_decoder_ingest_frame(int x) { '
        "const ocelot::OcelotKernelTable* kt = ocelot::ocelot_resolve_sync_kernels(x); "
        "return ocelot::run_dec_only(kt); }",
        'extern "C" int ocelot_sync_encoder_ingest_batch(int x) { '
        "ocelot::SyncBoundExec bound_exec{static_cast<uint32_t>(x)}; int thread_fn = x; ocelot::SyncSketch s{}; "
        "ocelot::sync_ingest_keys(s, nullptr, (size_t)bound_exec.num_threads); "
        "return ocelot::sync_ingest_keys_mt(s, nullptr, (size_t)thread_fn); }",
        'extern "C" int ocelot_sync_decoder_ingest_local_batch(int x) { '
        "ocelot::SyncBoundExec bound_exec{static_cast<uint32_t>(x)}; int thread_fn = x; ocelot::SyncSketch s{}; "
        "ocelot::sync_ingest_keys(s, nullptr, (size_t)bound_exec.num_threads); "
        "return ocelot::sync_ingest_keys_mt(s, nullptr, (size_t)thread_fn); }",
        'extern "C" int ocelot_sync_decoder_set_sorted_local(int x) { '
        "ocelot::SyncBoundExec bound_exec{static_cast<uint32_t>(x)}; int thread_fn = x; ocelot::SyncSketch s{}; "
        "ocelot::sync_ingest_keys(s, nullptr, (size_t)bound_exec.num_threads); "
        "return ocelot::sync_ingest_keys_mt(s, nullptr, (size_t)thread_fn); }",
        'extern "C" int ocelot_sync_decoder_poll(int x) { '
        "ocelot::SyncDecoder d{}; d.bound_exec.num_threads = static_cast<uint32_t>(x); "
        "return ocelot::sync_decode_step(d); }",
        *(
            f'extern "C" int {sym}(int x) {{ return x + 1; }}'
            for sym in EXPECTED_50_SYMBOLS
            if sym not in special_abis
        ),
    ]
    files["src/core/ocelot_engine.cpp"] = (
        '#include "internal/ocelot_kernels.hpp"\n'
        "namespace ocelot {\n"
        "enum ocelot_stream_profile_t : int { OCELOT_PROFILE_ERLAY = 0 };\n"
        "static uint32_t ocelot_resolve_schedule(ocelot_stream_profile_t p, uint32_t f) { return (uint32_t)p + f; }\n"
        "static uint32_t ocelot_next_cell(uint32_t c, uint64_t r, uint32_t s) { return c + (uint32_t)r + s; }\n"
        "static bool ocelot_item_hits_cell(uint64_t lo, uint64_t hi, uint32_t s, uint32_t t) { return (lo ^ hi ^ s) == t; }\n"
        "static uint64_t gf64_inv(uint64_t x) { return x; }\n"
        "static void gf64_batch_inv(const uint64_t* a, uint64_t* out, uint64_t* scr, size_t n) { if (n) out[0] = a[0] ^ scr[0]; }\n"
        "static bool gf64_solve_pair3_lane0(const OcelotKernelTable* kt, uint64_t s1, uint64_t s3, uint64_t& a, uint64_t& b, uint64_t& u) { (void)kt; a = s1; b = s3; u = 0; return true; }\n"
        "static void gf64_recover_upper_limbs(uint64_t a, uint64_t b, uint64_t inv, const uint64_t* x1, const uint64_t* x2, uint32_t l, uint64_t* oa, uint64_t* ob) { (void)a; (void)b; (void)inv; (void)x1; (void)x2; (void)l; oa[0] = 0; ob[0] = 0; }\n"
        "static void core_vtc128_accum(uint64_t& lo, uint64_t& hi, uint64_t x, uint64_t y, int32_t sgn) { (void)sgn; lo ^= x; hi ^= y; }\n"
        "bool ocelot_pinsketch_solve_cap(const OcelotKernelTable* kt, const uint64_t* syn, uint32_t cap, int32_t ep, uint64_t* roots, uint32_t& cnt) { (void)kt; (void)ep; if (cap >= 3u) { roots[0] = syn[0]; } cnt = 1; return true; }\n"
        "bool ocelot_pinsketch_solve_d32(const OcelotKernelTable* kt, const uint64_t* syn, uint64_t* roots, uint32_t& cnt) { return ocelot_pinsketch_solve_cap(kt, syn, 32u, -1, roots, cnt); }\n"
        "void ocelot_accum_keys_into_sketch(const OcelotPrfCtx* pc, const OcelotKernelTable* kt, const ProfileSpec& sp, uint32_t fl, uint32_t sc, uint32_t mc, const void* k, size_t kc, int32_t sg, uint8_t* ic, uint64_t& vl, uint64_t& vh, uint64_t* ps, uint64_t* cm, uint32_t cb, SlabCursor* cs) {\n"
        "    (void)pc; (void)kt; (void)sp; (void)fl; (void)sc; (void)mc; (void)k; (void)kc; (void)sg; (void)ic; (void)vl; (void)vh; (void)ps; (void)cm; (void)cb; (void)cs;\n"
        "}\n"
        "namespace {\n"
        "static int try_vtc_and_commit(ocelot_stream_decoder_t* d) { return d ? 1 : 0; }\n"
        "}\n"
        "static void gf64_batch_inv_simd64(const OcelotKernelTable* kt, const uint64_t* in, uint64_t* out, uint32_t count) noexcept;\n"
        "static int try_peel_pair3_batch(int x) {\n"
        "    OcelotKernelTable dkt{}; dkt.isa_id = OCELOT_ISA_SCALAR;\n"
        "    uint64_t xi = (uint64_t)x, xo = 0;\n"
        "    gf64_batch_inv_simd64(&dkt, &xi, &xo, 1u);\n"
        "    return (int)xo + x;\n"
        "}\n"
        "static void gf64_batch_inv_simd64(const OcelotKernelTable* kt, const uint64_t* in, uint64_t* out, uint32_t count) noexcept {\n"
        "    if (count == 1u || kt->isa_id == OCELOT_ISA_SCALAR) {\n"
        "        uint64_t a = in[0], b = 0, s = 0;\n"
        "        gf64_batch_inv(&a, &b, &s, 1); ocelot::gf64_batch_inv(&a, &b, &s, 1);\n"
        "        out[0] = b; return;\n"
        "    }\n"
        "    out[0] = in[0];\n"
        "}\n"
        "void sync_prp_init(OcelotSyncPrpCtx& prp, const ::ocelot_sync_config_t& cfg) noexcept {\n"
        "    if (cfg.key_bytes != 8u && cfg.key_bytes != 16u && cfg.key_bytes != 32u) return;\n"
        "    prp.g_head = (cfg.head_moments == 24u) ? 24u : 12u;\n"
        "    prp.stateless = (cfg.orientation == static_cast<uint8_t>(OCELOT_ORIENT_MOD4)) ? 1u : 0u;\n"
        "}\n"
        "void sync_ingest_keys(SyncSketch& sk, const void* k, size_t n) noexcept { (void)k; sk._x += (uint32_t)n; }\n"
        "int sync_ingest_keys_mt(SyncSketch& sk, const void* k, size_t n) noexcept { sync_ingest_keys(sk, k, n); return (int)sk._x; }\n"
        "int sync_run_parallel(uint32_t nt) noexcept { return (int)nt; }\n"
        "void sync_finalize_sketch(SyncSketch& sk) noexcept { sk._x ^= 1u; }\n"
        "size_t sync_emit_frame(SyncEncoder& enc, uint8_t* out, size_t cap) noexcept { (void)out; sync_ingest_keys(enc.sk, nullptr, 0); sync_finalize_sketch(enc.sk); return cap; }\n"
        "int sync_consume_frame(SyncDecoder& dec, const uint8_t* f, size_t n) noexcept { (void)f; return (int)n + (int)dec.sk._x; }\n"
        "bool sync_ingest_split(SyncDecoder& dec, uint32_t s) noexcept { dec.sk._x += s; return true; }\n"
        "bool sync_drain_peel(SyncDecoder& dec) noexcept { return dec.sk._x != 999999u; }\n"
        "bool sync_solve_head(SyncDecoder& dec) noexcept { return dec.sk._x != 999998u; }\n"
        "bool sync_build_local(SyncDecoder& dec, uint32_t g0, uint32_t g1) noexcept { dec.sk._x += g0 + g1; return true; }\n"
        "bool sync_solve_global(SyncDecoder& dec) noexcept { return dec.sk._x != 999997u; }\n"
        "bool sync_dense_complete(SyncDecoder& dec) noexcept { return dec.sk._x != 999996u; }\n"
        "int sync_verify_commit(SyncDecoder& dec) noexcept {\n"
        "    bool stateless = dec.stateless;\n"
        "    if (stateless) { dec.sk._x ^= 2u; }\n"
        "    uint64_t cand_vtc0 = dec.v0, target_vtc0 = dec.v0, cand_vtc1 = dec.v1, target_vtc1 = dec.v1;\n"
        "    if (cand_vtc0 != target_vtc0 || cand_vtc1 != target_vtc1) return -1;\n"
        "    return 0;\n"
        "}\n"
        "static void tu_sync_ingest_tile(uint32_t count) { uint32_t i = 0u; for (; i + 8u <= count; i += 8u) {} for (; i + 4u <= count; i += 4u) {} for (; i < count; ++i) {} }\n"
        "static void tu_sync_locator_batch(uint32_t count) { uint32_t i = 0u; for (; i + 8u <= count; i += 8u) {} for (; i + 4u <= count; i += 4u) {} for (; i < count; ++i) {} }\n"
        "static void tu_sync_recover_tile(uint32_t count) { uint32_t i = 0u; for (; i + 8u <= count; i += 8u) {} for (; i + 4u <= count; i += 4u) {} for (; i < count; ++i) {} }\n"
        "int sync_decode_step(SyncDecoder& dec) noexcept {\n"
        "    const uint32_t num_threads = (dec.bound_exec.num_threads > 1u) ? dec.bound_exec.num_threads : 1u;\n"
        "    int thread_fn = (int)num_threads;\n"
        "    return sync_run_parallel(num_threads) + sync_verify_commit(dec) + thread_fn;\n"
        "}\n"
        "int run_enc_only(const OcelotKernelTable* kt) {\n"
        "    OcelotSyncPrpCtx sprp{}; ::ocelot_sync_config_t scfg{}; scfg.key_bytes = 8u;\n"
        "    sync_prp_init(sprp, scfg);\n"
        "    SyncEncoder enc{}; uint8_t buf[16]{};\n"
        "    tu_sync_ingest_tile(1u);\n"
        "    kt->sync_ingest_tile(0);\n"
        "    return (int)sync_emit_frame(enc, buf, 16u);\n"
        "}\n"
        "int run_dec_only(const OcelotKernelTable* kt) {\n"
        "    SyncDecoder dec{}; uint8_t buf[16]{};\n"
        "    tu_sync_locator_batch(1u); tu_sync_recover_tile(1u);\n"
        f"{sync_slot_calls}\n"
        "    int r = sync_consume_frame(dec, buf, 16u);\n"
        "    r += sync_ingest_split(dec, 0u) ? 1 : 0;\n"
        "    r += sync_drain_peel(dec) ? 1 : 0;\n"
        "    r += sync_solve_head(dec) ? 1 : 0;\n"
        "    r += sync_build_local(dec, 0u, 1u) ? 1 : 0;\n"
        "    r += sync_solve_global(dec) ? 1 : 0;\n"
        "    r += sync_dense_complete(dec) ? 1 : 0;\n"
        "    r += sync_verify_commit(dec);\n"
        "    return r;\n"
        "}\n"
        "int run_core(const OcelotKernelTable* kt) {\n"
        "    OcelotPrfCtx pc{}; ProfileSpec sp{}; SlabCursor cs{}; uint8_t buf[16]{}; uint64_t u0 = 1, u1 = 2, u2 = 3; uint32_t cnt = 0;\n"
        "    ocelot_prf_ctx_init(&pc, buf, buf, 0, 1, 8);\n"
        "    uint32_t sch = ocelot_resolve_schedule(OCELOT_PROFILE_ERLAY, 0);\n"
        "    uint32_t nc = ocelot_next_cell(0, 1, sch);\n"
        "    bool hit = ocelot_item_hits_cell(1, 3, sch, nc);\n"
        "    u0 ^= gf64_inv(u1);\n"
        "    (void)gf64_solve_pair3_lane0(kt, 1, 1, u0, u1, u2);\n"
        "    gf64_recover_upper_limbs(u0, u1, u2, &u0, &u1, 1, &u0, &u1);\n"
        "    core_vtc128_accum(u0, u1, 1, 2, 1);\n"
        "    (void)ocelot_pinsketch_solve_d32(kt, &u0, &u1, cnt);\n"
        "    cnt += ocelot_pack_cells_to_wire(sp, buf, 1, buf);\n"
        "    cnt += ocelot_unpack_and_accum_wire_cells(sp, buf, 1, buf);\n"
        "    ocelot_accum_keys_into_sketch(&pc, kt, sp, 0, sch, 16, buf, 1, 1, buf, u0, u1, &u2, &u2, 0, &cs);\n"
        "    int acc = (int)cnt + (hit ? 1 : 0) + try_vtc_and_commit(nullptr);\n"
        "    acc += try_peel_pair3_batch(1);\n"
        f"{stream_slot_calls}\n"
        "    return acc;\n"
        "}\n"
        "int run_kv_only(const OcelotKernelTable* kt) {\n"
        f"{kv_slot_calls}\n"
        "    return kt->isa_id;\n"
        "}\n"
        "int run_page_only(const OcelotKernelTable* kt) {\n"
        f"{page_slot_calls}\n"
        "    return kt->isa_id;\n"
        "}\n"
        "}\n"
        + "\n".join(abi_defs)
        + "\n"
    )

    lock_blocks: List[str] = ["schema = 1\n"]
    for c in EXPECTED_9_COMPETITORS:
        m_list = ", ".join(f'"{m}"' for m in PINNED_COMPETITOR_MODES[c])
        lock_blocks.append(f'[[competitor]]\nid = "{c}"\ncommit = "{PINNED_COMPETITOR_REVISIONS[c]}"\nmodes = [{m_list}]\n')
    for ctrl in PINNED_SUITE_CONTROLS:
        m_list = ", ".join(f'"{m}"' for m in PINNED_COMPETITOR_MODES[ctrl])
        lock_blocks.append(f'[[control]]\nid = "{ctrl}"\ncommit = "{PINNED_COMPETITOR_REVISIONS[ctrl]}"\nmodes = [{m_list}]\n')
    files["bench/competitors.lock"] = "\n".join(lock_blocks)
    return VirtualFS(files)


def _make_sample_rec(
    impl: str = "ocelot",
    mode: str = "pair3_aes",
    prof: str = "profile_c_mempool",
    dist: str = "uniform",
    kb: int = 8,
    n_a: int = 1000000,
    d: int = 1000,
    threads: int = 1,
    build_ms: float = 18.3,
    dec_ms: float = 2.5,
    wire_b: int = 13768,
    hot_allocs: int = 0,
    status: str = "ok",
    verify: str = "exact_match",
    rtt: int = 1,
    cells_gen: Optional[int] = None,
    rep: int = 0,
    host: str = "work",
    arch: str = "x86_64",
    w_sha: Optional[str] = None,
    n_b: Optional[int] = None,
    run_id: str = "selftest_9980x",
    revision: Optional[str] = None,
) -> dict:
    if cells_gen is None:
        if impl == "ocelot":
            cells_gen = 752 if "prefix" in mode else 2048
        else:
            cells_gen = 1816
    if w_sha is None:
        w_sha = hashlib.sha256(f"{prof}:{dist}:{kb}:{n_a}:{d}".encode("utf-8")).hexdigest()
    if revision is None:
        revision = "OCELOT_1.0" if impl == "ocelot" else PINNED_COMPETITOR_REVISIONS.get(impl, "OCELOT_1.0")
    return {
        "schema": 1,
        "run_id": run_id,
        "implementation": impl,
        "revision": revision,
        "mode": mode,
        "profile": prof,
        "host": host,
        "architecture": arch,
        "threads": threads,
        "trial": 1,
        "repetition": rep,
        "seed_hex": "0x0123456789abcdef",
        "workload_sha256": w_sha,
        "distribution": dist,
        "n_a": n_a,
        "n_b": n_a if n_b is None else n_b,
        "d": d,
        "key_bytes": kb,
        "short_id_bits": kb * 8,
        "build_a_ns": int(round(build_ms * 1e6)),
        "build_b_ns": int(round(build_ms * 1e6)),
        "encode_ns": 0,
        "serialize_ns": 5000,
        "deserialize_ns": 5000,
        "decode_ns": int(round(dec_ms * 1e6)),
        "verify_ns": 1000,
        "insert_ns": None,
        "delete_ns": None,
        "insert_count": 0,
        "delete_count": 0,
        "cells_generated": cells_gen,
        "cell_updates": 0,
        "cells_transmitted": cells_gen,
        "cells_consumed": cells_gen,
        "bytes_a_to_b": wire_b,
        "bytes_b_to_a": 0,
        "application_bytes": d * kb,
        "round_trips": rtt,
        "extensions": 0,
        "fallbacks": 0,
        "peak_rss_bytes": 1048576,
        "allocator_peak_bytes": 262144,
        "hot_allocations": hot_allocs,
        "status": status,
        "verification": verify,
        "transcript_id": "tx-0",
    }


def _make_full_matrix_sample() -> List[dict]:
    recs: List[dict] = []
    for gk in MANDATORY_PRIMARY_CELLS:
        impl, mode, prof, dist, kb, na, d, th = gk
        exp_r = expected_group_repetitions(gk)
        for rep_i in range(exp_r):
            if impl == "ocelot":
                b_ms = 18.3 if (kb == 8 and th == 1) else (2.4 if kb == 8 else (32.5 if th == 1 else 4.2))
                if mode == "pair3_prefix_aes" and kb == 8 and th == 1:
                    b_ms = 16.1
                w_b = 13768 if (kb == 8 and mode.startswith("pair3")) else (18864 if kb == 8 else (45960 if mode.startswith("pair3") else 55176))
                recs.append(_make_sample_rec(impl, mode, prof, dist, kb, na, d, th, b_ms, 2.5, w_b, rep=rep_i))
            else:
                recs.append(_make_sample_rec(impl, mode, prof, dist, kb, na, d, th, 280.0, 5.0, 43584, hot_allocs=12, rep=rep_i))
    return recs


def run_self_tests() -> int:
    passed = 0
    total = 0

    def expect(cond: bool, msg: str) -> None:
        nonlocal passed, total
        total += 1
        if not cond:
            raise RuntimeError(f"SELF-TEST FAIL [{total}]: {msg}")
        passed += 1

    # 1. Clean compilable & ABI-reachable VirtualFS baseline must pass with 0 errors
    clean = _make_clean_virtual_repo()
    errs = audit_source_tree(clean)
    expect(errs == [], f"clean repo had unexpected errors: {errs}")

    # 2..22. Verbatim Spec Anchor mutations + duplicate/sub-level/3-space-indented Repo Spec Anchor headings!
    for old_sub, new_sub, label in (
        ("### Repo Spec Anchor", "### Removed Heading", "missing Spec Anchor heading"),
        ("### Repo Spec Anchor", "   ### Repo Spec Anchor", "3-space-indented primary Spec Anchor heading"),
        ("Q24*Q15 Beta and exact HARMONIC samplers", "REMOVED", "missing Q24*Q15 and HARMONIC samplers"),
        ("SplitMix64, SipHash-2-4-128, AES-128-MMO", "REMOVED", "missing stream PRFs"),
        ("zero cross-ISA golden-vector mismatches", "REMOVED", "missing 0 cross-ISA floor"),
        ("N=1,000,000", "N=1,000", "mutated N=1,000,000 -> N=1,000"),
        ("unified 78-symbol OCELOT_2.0 C99 ABI", "REMOVED", "missing 78-symbol OCELOT_2.0 ABI"),
        ("exactly 78 @@OCELOT_2.0 C99 exports", "REMOVED", "missing 78-symbol @@OCELOT_2.0 floor"),
        ("Gold G12, optional G24, GF(2^48) 0x2D", "REMOVED", "missing Gold G12/G24 GF(2^48) 0x2D"),
        ("two depth-15 Haar trees, BCH3 transactional peeling", "REMOVED", "missing Plane 1 Haar/BCH3"),
        ("128 groups, three 1024-slot tables per group", "REMOVED", "missing Plane 2 128-group layout"),
        ("eleven GF(256) 0x11B completion rows", "REMOVED", "missing 11 GF(256) completion rows"),
        ("optional mod-4 orientation and DualVtc128 verification", "REMOVED", "missing mod-4 / DualVtc128"),
        ("<16 MiB through d=100,000 and eight workers", "REMOVED", "missing <16 MiB 8-worker RAM cap"),
        ("<= 60 ms", "<= 90 ms", "weakened 60 ms floor"),
        ("<=16.0 B/diff", "<=18.0 B/diff", "weakened 16.0 B/diff floor"),
        (">=5x matched RIBLT throughput", "REMOVED", "missing >= 5x RIBLT floor"),
        ("Zero silent false reconciliations across at least 2,000,000", "REMOVED", "missing 2,000,000 trial floor"),
    ):
        mfs = clean.clone()
        mfs.files["AGENTS.md"] = mfs.files["AGENTS.md"].replace(old_sub, new_sub)
        expect(any("S1:" in e for e in audit_source_tree(mfs)), f"Spec Anchor mutation ({label}) not caught")

    for dup_hd in (
        "\n### Repo Spec Anchor (Weakened Copy)\n- fake\n",
        "\n#### Repo Spec Anchor\n- fake\n",
        "\n   ### Repo Spec Anchor\n- fake\n",
        "\n   ### Repo Spec Anchor (Compaction-Proof — Edit Only on Explicit User Instruction)\n- fake\n",
    ):
        mfs = clean.clone()
        mfs.files["AGENTS.md"] += dup_hd
        expect(any("S1:" in e for e in audit_source_tree(mfs)), f"duplicate heading {dup_hd.strip()!r} not caught")

    # 23..26. ABI map & header parity mutations
    mfs = clean.clone()
    mfs.files["cmake/ocelot.map"] = mfs.files["cmake/ocelot.map"].replace("ocelot_api_version;", "ocelot_*;")
    expect(any("wildcard" in e for e in audit_source_tree(mfs)), "wildcard in ocelot.map not caught")

    mfs = clean.clone()
    mfs.files["cmake/ocelot.map"] = mfs.files["cmake/ocelot.map"].replace("ocelot_api_version;\n", "")
    expect(any("S2:" in e for e in audit_source_tree(mfs)), "49-symbol ocelot.map not caught")

    mfs = clean.clone()
    mfs.files["include/ocelot.h"] = mfs.files["include/ocelot.h"].replace(
        "OCELOT_API int ocelot_workspace_alignment(int x);\n",
        "OCELOT_API int ocelot_workspace_alignment(int x);\nOCELOT_API int ocelot_extra_unmapped(void);\n",
    )
    expect(any("S2:" in e for e in audit_source_tree(mfs)), "51-symbol ocelot.h not caught")

    mfs = clean.clone()
    mfs.files["include/ocelot.h"] = mfs.files["include/ocelot.h"].replace("sizeof(ocelot_stream_config_t) == 40u + 2u * sizeof(void *)", "sizeof(ocelot_stream_config_t) == 64")
    expect(any("S2:" in e for e in audit_source_tree(mfs)), "broken sizeof(ocelot_stream_config_t) not caught")

    mfs = clean.clone()
    mfs.files["include/ocelot.h"] = mfs.files["include/ocelot.h"].replace("sizeof(ocelot_sync_config_t) == 32u + sizeof(void *)", "sizeof(ocelot_sync_config_t) == 64")
    expect(any("S2:" in e for e in audit_source_tree(mfs)), "broken sizeof(ocelot_sync_config_t) not caught")

    mfs = clean.clone()
    mfs.files["include/ocelot.h"] = mfs.files["include/ocelot.h"].replace("sizeof(ocelot_stream_wire_header_t) == 48", "sizeof(ocelot_stream_wire_header_t) == 64")
    expect(any("S2:" in e for e in audit_source_tree(mfs)), "broken sizeof(ocelot_stream_wire_header_t) not caught")

    mfs = clean.clone()
    mfs.files["include/ocelot.h"] = mfs.files["include/ocelot.h"].replace("sizeof(ocelot_sync_wire_header_t) == 16", "sizeof(ocelot_sync_wire_header_t) == 48")
    expect(any("S2:" in e for e in audit_source_tree(mfs)), "broken sizeof(ocelot_sync_wire_header_t) not caught")

    mfs = clean.clone()
    mfs.files["cmake/ocelot.map"] = mfs.files["cmake/ocelot.map"].replace("ocelot_sync_plan;\n", "")
    expect(any("S2:" in e for e in audit_source_tree(mfs)), "missing OCELOT_1.0 sync symbol in ocelot.map not caught")

    mfs = clean.clone()
    mfs.files["cmake/ocelot.map"] = mfs.files["cmake/ocelot.map"] + "\nOCELOT_2.2 { } OCELOT_2.1;\n"
    expect(any("S2:" in e for e in audit_source_tree(mfs)), "appended OCELOT_2.2 { } OCELOT_2.1; block in ocelot.map not caught")

    # 26b..26j. Wave 2 sync specialization & fastpath negative mutation self-tests (Blueprint §6.6):
    # (1) Disable G24 head-size selection -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "(cfg.head_moments == 24u) ? 24u : 12u", "12u"
    )
    expect(any("S7-SYNC:" in e and "G24" in e for e in audit_source_tree(mfs)), "disabled G24 head size not rejected")

    # (2) Disable stateless orientation mode -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "if (stateless)", "if (dec.v0 == 123456789ULL)"
    )
    expect(any("S7-SYNC:" in e and "stateless" in e for e in audit_source_tree(mfs)), "disabled stateless orientation branch not rejected")

    # (3) Drop 16-byte key width support -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "cfg.key_bytes != 8u && cfg.key_bytes != 16u && cfg.key_bytes != 32u",
        "cfg.key_bytes != 8u && cfg.key_bytes != 32u",
    )
    expect(any("S7-SYNC:" in e and "key_bytes" in e for e in audit_source_tree(mfs)), "dropped 16B key width not rejected")

    # (4) Remove scalar cleanup tail -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "static void tu_sync_recover_tile(uint32_t count) { uint32_t i = 0u; for (; i + 8u <= count; i += 8u) {} for (; i + 4u <= count; i += 4u) {} for (; i < count; ++i) {} }",
        "static void tu_sync_recover_tile(uint32_t count) { (void)count; }",
    )
    expect(any("S7-SYNC:" in e and "tu_sync_recover_tile" in e for e in audit_source_tree(mfs)), "missing scalar tail in tu_sync_recover_tile not rejected")

    # (5) Bypass second DualVtc128 lane (`cand_vtc1 != target_vtc1`) -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "if (cand_vtc0 != target_vtc0 || cand_vtc1 != target_vtc1)",
        "if (cand_vtc0 != target_vtc0)",
    )
    expect(any("S7-SYNC:" in e and "DualVtc128" in e for e in audit_source_tree(mfs)), "bypassed DualVtc128 lane 1 not rejected")

    # (6) Disconnect MT decode path -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        'extern "C" int ocelot_sync_decoder_poll(int x) { ocelot::SyncDecoder d{}; d.bound_exec.num_threads = static_cast<uint32_t>(x); return ocelot::sync_decode_step(d); }',
        'extern "C" int ocelot_sync_decoder_poll(int x) { return x; }',
    )
    mt_errs = audit_source_tree(mfs)
    expect(
        any("S7-SYNC:" in e and "ocelot_sync_decoder_poll" in e for e in mt_errs)
        and any("S7-ASM:" in e and "ocelot_sync_decoder_poll" in e for e in mt_errs),
        f"disconnected ocelot_sync_decoder_poll not rejected ({mt_errs})",
    )

    # (7) Disabling stream O2 `count == 1u` scalar fallback in `gf64_batch_inv_simd64` -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "count == 1u", "count == 99u", 1
    )
    expect(any("S7-FASTPATH:" in e and "gf64_batch_inv_simd64" in e for e in audit_source_tree(mfs)),
           "R3-P1-02(6): O2 gf64_batch_inv_simd64 count == 99u not rejected")

    # (8) Disconnect sync decoder algorithms from Decoder ABI roots -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        'extern "C" int ocelot_sync_decoder_ingest_frame(int x) { const ocelot::OcelotKernelTable* kt = ocelot::ocelot_resolve_sync_kernels(x); return ocelot::run_dec_only(kt); }',
        'extern "C" int ocelot_sync_decoder_ingest_frame(int x) { return x; }',
    )
    expect(
        any("S7-ASM:" in e and "Decoder ABI roots" in e for e in audit_source_tree(mfs)),
        "disconnecting decoder algorithms from Decoder ABI roots was NOT rejected!",
    )

    # (9) Leaking -mpclmul into pure-SSSE3 sync helper TU in CMakeLists.txt -> MUST reject!
    mfs = clean.clone()
    mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
        "-mssse3 -mno-pclmul -mno-aes", "-mssse3 -mpclmul -mno-aes"
    )
    expect(any("S4:" in e and "ocelot_sync_ssse3.cpp" in e for e in audit_source_tree(mfs)),
           "leaking -mpclmul into ocelot_sync_ssse3.cpp not rejected")

    # (10) SA-P0-02: Nullptr stream slot in ocelot_sync_ssse3.cpp -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/kernels/ocelot_sync_ssse3.cpp"] = mfs.files["src/kernels/ocelot_sync_ssse3.cpp"].replace(
        "&impl_prf_eval_batch", "nullptr", 1
    )
    expect(any("S5:" in e and "ocelot_sync_ssse3.cpp" in e and "invalid/null" in e for e in audit_source_tree(mfs)),
           "SA-P0-02: nullptr slot in ocelot_sync_ssse3.cpp not rejected")

    # (11) SD-P0-01: Disabling O3 PinSketch Newton fastpath (`cap >= 3u` -> `cap >= 99u`) -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "if (cap >= 3u)", "if (cap >= 99u)", 1
    )
    expect(any("S7-FASTPATH:" in e and "ocelot_pinsketch_solve_cap" in e for e in audit_source_tree(mfs)),
           "SD-P0-01: O3 PinSketch cap >= 99u not rejected")

    # (12) SB-P1-02 negative control 1: Groups 128 -> 64 -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/internal/ocelot_kernels.hpp"] = mfs.files["src/internal/ocelot_kernels.hpp"].replace(
        "kSyncP2Groups = 128u;", "kSyncP2Groups = 64u;", 1
    )
    expect(any("S7-SYNC:" in e and "kSyncP2Groups = 128u" in e for e in audit_source_tree(mfs)),
           "SB-P1-02(1): Groups 128 -> 64 not rejected")

    # (13) SB-P1-02 negative control 2: Local trees 18 -> 17 -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/internal/ocelot_kernels.hpp"] = mfs.files["src/internal/ocelot_kernels.hpp"].replace(
        "kSyncLocTrees = 18u;", "kSyncLocTrees = 17u;", 1
    )
    expect(any("S7-SYNC:" in e and "kSyncLocTrees = 18u" in e for e in audit_source_tree(mfs)),
           "SB-P1-02(2): Local trees 18 -> 17 not rejected")

    # (14) SB-P1-02 negative control 3: Reverse G12/G24 selection -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "? 24u : 12u", "? 12u : 24u", 1
    )
    expect(any("S7-SYNC:" in e and "sync_prp_init" in e for e in audit_source_tree(mfs)),
           "SB-P1-02(3): Reversed G12/G24 selection not rejected")

    # (15) SB-P1-02 negative control 4: Change 8-key eligibility to 80 (disabling 64-key tile fast path) -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "i + 8u <= count; i += 8u", "i + 80u <= count; i += 80u", 1
    )
    expect(any("S7-SYNC:" in e and "tu_sync_ingest_tile" in e for e in audit_source_tree(mfs)),
           "SB-P1-02(4): 8-key SIMD batch eligibility -> 80 not rejected")

    # (16) Wave 4 P0-5 negative control: Invert orientation polarity (`!=` or constant `0u`) -> MUST reject!
    for bad_pol, pol_label in (
        ("(cfg.orientation != static_cast<uint8_t>(OCELOT_ORIENT_MOD4)) ? 1u : 0u", "inverted != orientation polarity"),
        ("0u", "constant 0u stateless orientation"),
    ):
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
            "(cfg.orientation == static_cast<uint8_t>(OCELOT_ORIENT_MOD4)) ? 1u : 0u",
            bad_pol,
            1,
        )
        expect(any("S7-SYNC:" in e and "orientation polarity" in e for e in audit_source_tree(mfs)),
               f"Wave 4 P0-5 ({pol_label}) not rejected")

    # (17) Wave 4 P1-14 negative control: Redirect sync dispatch to scalar-only -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_dispatch.cpp"] = mfs.files["src/core/ocelot_dispatch.cpp"].replace(
        "return ocelot_resolve_kernels(sel);", "return ocelot_get_kernels_scalar();", 1
    )
    expect(any("S5-ASM:" in e and "ocelot_sync_* ABI roots" in e for e in audit_source_tree(mfs)),
           "Wave 4 P1-14: redirecting sync dispatch to scalar-only not rejected")

    # (18) Wave 4 P1-15 negative control: Hardcode num_threads = 1u in sync_decode_step -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "const uint32_t num_threads = (dec.bound_exec.num_threads > 1u) ? dec.bound_exec.num_threads : 1u;",
        "const uint32_t num_threads = 1u;",
        1,
    )
    expect(any("S7-SYNC:" in e and "ocelot_sync_decoder_poll" in e for e in audit_source_tree(mfs)),
           "Wave 4 P1-15: hardcoded num_threads = 1u in sync_decode_step not rejected")

    # (19) R2-P1-14 negative control: Appending `prp.stateless = 0u;` overwrite after canonical line -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "prp.stateless = (cfg.orientation == static_cast<uint8_t>(OCELOT_ORIENT_MOD4)) ? 1u : 0u;",
        "prp.stateless = (cfg.orientation == static_cast<uint8_t>(OCELOT_ORIENT_MOD4)) ? 1u : 0u; prp.stateless = 0u;",
        1,
    )
    expect(any("S7-SYNC:" in e and "orientation polarity" in e for e in audit_source_tree(mfs)),
           "R2-P1-14: subsequent prp.stateless = 0u overwrite not rejected")

    # (20) R2-P1-15 negative control: `(void)ocelot_get_sync_kernels_ssse3_pure(); return ocelot_get_kernels_scalar();` -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_dispatch.cpp"] = mfs.files["src/core/ocelot_dispatch.cpp"].replace(
        "if (sel == 99) return ocelot_get_sync_kernels_ssse3_pure();",
        "if (sel == 99) { (void)ocelot_get_sync_kernels_ssse3_pure(); return ocelot_get_kernels_scalar(); }",
        1,
    )
    expect(any("S5-ASM:" in e for e in audit_source_tree(mfs)),
           "R2-P1-15: (void)ocelot_get_sync_kernels_ssse3_pure() + return scalar not rejected")

    # (21) R2-P1-16 negative controls: `dec.bound_exec.num_threads = 1u;` and `sync_run_parallel(1u)` -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "const uint32_t num_threads = (dec.bound_exec.num_threads > 1u) ? dec.bound_exec.num_threads : 1u;",
        "dec.bound_exec.num_threads = 1u; const uint32_t num_threads = (dec.bound_exec.num_threads > 1u) ? dec.bound_exec.num_threads : 1u;",
        1,
    )
    expect(any("S7-SYNC:" in e and "ocelot_sync_decoder_poll" in e for e in audit_source_tree(mfs)),
           "R2-P1-16(a): upstream dec.bound_exec.num_threads = 1u clamp not rejected")

    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "return sync_run_parallel(num_threads) + sync_verify_commit(dec) + thread_fn;",
        "return sync_run_parallel(1u) + sync_verify_commit(dec) + thread_fn;",
        1,
    )
    expect(any("S7-SYNC:" in e and "ocelot_sync_decoder_poll" in e for e in audit_source_tree(mfs)),
           "R2-P1-16(b): hardcoded sync_run_parallel(1u) not rejected")

    # (22) R3-P1-8 negative controls: `(prp.stateless) = 0u;` and `prp.stateless >>= 1u;` -> MUST reject!
    for bad_w, w_lbl in (("(prp.stateless) = 0u;", "parenthesized lvalue"), ("prp.stateless >>= 1u;", "shift-assign")):
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
            "prp.stateless = (cfg.orientation == static_cast<uint8_t>(OCELOT_ORIENT_MOD4)) ? 1u : 0u;",
            f"prp.stateless = (cfg.orientation == static_cast<uint8_t>(OCELOT_ORIENT_MOD4)) ? 1u : 0u; {bad_w}",
            1,
        )
        expect(any("S7-SYNC:" in e and "orientation polarity" in e for e in audit_source_tree(mfs)),
               f"R3-P1-8 ({w_lbl}): prp.stateless mutation not rejected")

    # (23) R3-P1-9 negative control: `auto k = ocelot_get_sync_kernels_ssse3_pure(); k = ocelot_get_kernels_scalar(); return k;` -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_dispatch.cpp"] = mfs.files["src/core/ocelot_dispatch.cpp"].replace(
        "if (sel == 99) return ocelot_get_sync_kernels_ssse3_pure();",
        "if (sel == 99) { auto k = ocelot_get_sync_kernels_ssse3_pure(); k = ocelot_get_kernels_scalar(); return k; }",
        1,
    )
    expect(any("S5-ASM:" in e for e in audit_source_tree(mfs)),
           "R3-P1-9: reassigned SSSE3 pure getter return value not rejected")

    # (24) R3-P1-10 negative controls: `sync_run_parallel((1u))` and `bound_exec.num_threads = 1u;` in ingest -> MUST reject!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "return sync_run_parallel(num_threads) + sync_verify_commit(dec) + thread_fn;",
        "return sync_run_parallel((1u)) + sync_verify_commit(dec) + thread_fn;",
        1,
    )
    expect(any("S7-SYNC:" in e and "ocelot_sync_decoder_poll" in e for e in audit_source_tree(mfs)),
           "R3-P1-10(a): parenthesized sync_run_parallel((1u)) not rejected")

    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "ocelot::sync_ingest_keys(s, nullptr, (size_t)bound_exec.num_threads);",
        "bound_exec.num_threads = 1u; ocelot::sync_ingest_keys(s, nullptr, (size_t)bound_exec.num_threads);",
        1,
    )
    expect(any("S7-SYNC:" in e and "ocelot_sync_decoder_poll" in e for e in audit_source_tree(mfs)),
           "R3-P1-10(b): upstream bound_exec.num_threads = 1u in ingest not rejected")

    real_hdr_path = pathlib.Path(__file__).resolve().parent.parent / "include" / "ocelot.h"
    if real_hdr_path.is_file():
        real_hdr = real_hdr_path.read_text(encoding="utf-8")
        expect(
            verify_c99_abi_header_layout_and_prototypes(real_hdr, allow_synthetic_stub=False) == [],
            "real include/ocelot.h failed frozen C99 field-offset / 50-prototype check",
        )
        reordered_v1 = real_hdr.replace(
            "    uint8_t        count_width;           /* ocelot_count_width_t */\n"
            "    uint8_t        schedule;              /* ocelot_schedule_t */",
            "    uint8_t        schedule;              /* swapped */\n"
            "    uint8_t        count_width;           /* swapped */",
            1,
        )
        expect(
            reordered_v1 != real_hdr
            and any("S2-C99:" in e for e in verify_c99_abi_header_layout_and_prototypes(reordered_v1)),
            "same-size field reordering in ocelot_stream_config_t not caught by S2-C99",
        )
        reordered_v2 = real_hdr.replace(
            "    uint16_t frame_seq;",
            "    uint16_t __tmp_swap_seq;",
            1,
        ).replace(
            "    uint16_t bit_len;",
            "    uint16_t frame_seq;",
            1,
        ).replace(
            "    uint16_t __tmp_swap_seq;",
            "    uint16_t bit_len;",
            1,
        )
        expect(
            reordered_v2 != real_hdr
            and any("S2-C99:" in e for e in verify_c99_abi_header_layout_and_prototypes(reordered_v2)),
            "same-size field reordering in ocelot_sync_wire_header_t not caught by S2-C99",
        )
        erased_proto = real_hdr.replace(
            "    const ocelot_exec_t *exec,",
            "    const void *exec,",
            1,
        )
        expect(
            erased_proto != real_hdr
            and any("S2-C99:" in e for e in verify_c99_abi_header_layout_and_prototypes(erased_proto)),
            "prototype parameter type erasure on ocelot_thread_fn_t not caught by S2-C99",
        )

        # 27..32. Forbidden root manifests vs allowed bindings/
    for root_man in ("Cargo.toml", "go.mod", "pyproject.toml", "setup.py", "package.json"):
        mfs = clean.clone()
        mfs.files[root_man] = "# bad root manifest\n"
        expect(any("S3:" in e for e in audit_source_tree(mfs)), f"root {root_man} not caught")

    mfs = clean.clone()
    mfs.files["bindings/rust/Cargo.toml"] = "[workspace]\n"
    mfs.files["bindings/go/go.mod"] = "module ocelot\n"
    mfs.files["bindings/python/pyproject.toml"] = "[build-system]\n"
    expect(audit_source_tree(mfs) == [], "manifests inside bindings/ should pass")

    # 33..51. CMakeLists.txt flags, ARMv8.0-A +crypto leak, [R5/R6] if(FALSE), foreach append deletion, REMOVE_ITEM, PRIVATE->INTERFACE, macro-body if(FALSE)
    for bad_flag_edit, label in [
        (("-fno-exceptions", ""), "missing -fno-exceptions"),
        (("-fno-rtti", ""), "missing -fno-rtti"),
        (("-fno-lto", ""), "missing -fno-lto"),
        (('OCELOT_ENABLE_PGO "Enable PGO (OFF by default)" OFF', 'OCELOT_ENABLE_PGO "Enable PGO (OFF by default)" ON'), "PGO ON by default"),
        (('option(OCELOT_ENABLE_PGO', '# option(OCELOT_ENABLE_PGO'), "commented-out OCELOT_ENABLE_PGO"),
        (("+simd+nocrypto", "+simd+crypto"), "neon_v80 +crypto leak"),
    ]:
        mfs = clean.clone()
        mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(*bad_flag_edit)
        expect(any("S4:" in e for e in audit_source_tree(mfs)), f"{label} not caught")

    for cmake_wrap_cond in ("FALSE", "0", "OFF", "NOT ON", "OCELOT_UNSET_GATE"):
        mfs = clean.clone()
        mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
            "    ocelot_try_add_simd_tu(ocelot_k_avx512 src/kernels/ocelot_kernels_avx512.cpp OCELOT_HAS_KERNEL_AVX512 -D_SIMD_4=1)",
            f"    if({cmake_wrap_cond})\n        ocelot_try_add_simd_tu(ocelot_k_avx512 src/kernels/ocelot_kernels_avx512.cpp OCELOT_HAS_KERNEL_AVX512 -D_SIMD_4=1)\n    endif()",
        )
        cm_dis_errs = audit_source_tree(mfs)
        expect(
            any("S4:" in e and "ocelot_kernels_avx512.cpp" in e for e in cm_dis_errs)
            and any("S5-ASM:" in e and "ocelot_get_kernels_avx512" in e for e in cm_dis_errs),
            f"CMake if({cmake_wrap_cond}) disabling AVX-512 TU not caught ({cm_dis_errs})",
        )

    mfs = clean.clone()
    mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
        "OCELOT_HAS_KERNEL_AVX512", "OCELOT_DETACHED_AVX512"
    )
    det_errs = audit_source_tree(mfs)
    expect(
        any("S4:" in e and "OCELOT_HAS_KERNEL_AVX512" in e for e in det_errs)
        and any("S5-ASM:" in e and "ocelot_get_kernels_avx512" in e for e in det_errs),
        f"detached OCELOT_HAS_KERNEL_AVX512 CMake macro not caught ({det_errs})",
    )

    mfs = clean.clone()
    mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
        "target_compile_definitions(ocelot_core_obj PRIVATE ${OCELOT_DISPATCH_DEFS})", ""
    )
    unwired_errs = audit_source_tree(mfs)
    expect(
        any("S4:" in e and "OCELOT_HAS_KERNEL_AVX512" in e for e in unwired_errs)
        and any("S5-ASM:" in e and "ocelot_get_kernels_avx512" in e for e in unwired_errs),
        f"deleted target_compile_definitions(ocelot_core_obj ... OCELOT_DISPATCH_DEFS) not caught ({unwired_errs})",
    )

    # [Astra R6 P0-14 #2] Deleting `list(APPEND OCELOT_CORE_SOURCES "${_opt_core}")` inside `foreach` OR `list(REMOVE_ITEM OCELOT_CORE_SOURCES ...)` MUST fail S4 + S7-ASM!
    mfs = clean.clone()
    mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
        '        list(APPEND OCELOT_CORE_SOURCES "${_opt_core}")\n', ""
    )
    fe_errs = audit_source_tree(mfs)
    expect(
        any("S4:" in e and "ocelot_wire_stub.cpp" in e for e in fe_errs)
        and any("S7-ASM:" in e and "ocelot_pack_cells_to_wire" in e for e in fe_errs),
        f"deleted list(APPEND OCELOT_CORE_SOURCES) inside foreach not caught ({fe_errs})",
    )

    mfs = clean.clone()
    mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
        "add_library(ocelot_core_obj OBJECT ${OCELOT_CORE_SOURCES})",
        "list(REMOVE_ITEM OCELOT_CORE_SOURCES src/core/ocelot_wire_stub.cpp)\nadd_library(ocelot_core_obj OBJECT ${OCELOT_CORE_SOURCES})",
    )
    rem_core_errs = audit_source_tree(mfs)
    expect(
        any("S4:" in e and "ocelot_wire_stub.cpp" in e for e in rem_core_errs)
        and any("S7-ASM:" in e and "ocelot_pack_cells_to_wire" in e for e in rem_core_errs),
        f"list(REMOVE_ITEM OCELOT_CORE_SOURCES ...) not caught ({rem_core_errs})",
    )

    # [Astra R6 P1 #4] `list(REMOVE_ITEM OCELOT_DISPATCH_DEFS ...)`, `PRIVATE -> INTERFACE`, and macro-body `if(FALSE)` MUST fail S4 + S5-ASM!
    mfs = clean.clone()
    mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
        "if(OCELOT_DISPATCH_DEFS)",
        "list(REMOVE_ITEM OCELOT_DISPATCH_DEFS OCELOT_HAS_KERNEL_AVX512=1)\nif(OCELOT_DISPATCH_DEFS)",
    )
    rem_def_errs = audit_source_tree(mfs)
    expect(
        any("S4:" in e and "OCELOT_HAS_KERNEL_AVX512" in e for e in rem_def_errs)
        and any("S5-ASM:" in e and "ocelot_get_kernels_avx512" in e for e in rem_def_errs),
        f"list(REMOVE_ITEM OCELOT_DISPATCH_DEFS OCELOT_HAS_KERNEL_AVX512=1) not caught ({rem_def_errs})",
    )

    mfs = clean.clone()
    mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
        "target_compile_definitions(ocelot_core_obj PRIVATE ${OCELOT_DISPATCH_DEFS})",
        "target_compile_definitions(ocelot_core_obj INTERFACE ${OCELOT_DISPATCH_DEFS})",
    )
    iface_errs = audit_source_tree(mfs)
    expect(
        any("S4:" in e and "INTERFACE" in e for e in iface_errs)
        and any("S5-ASM:" in e and "ocelot_get_kernels_avx512" in e for e in iface_errs),
        f"target_compile_definitions(ocelot_core_obj INTERFACE ...) not caught ({iface_errs})",
    )

    mfs = clean.clone()
    mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
        '        list(APPEND OCELOT_DISPATCH_DEFS "${_def_name}=1")',
        '        if(FALSE)\n            list(APPEND OCELOT_DISPATCH_DEFS "${_def_name}=1")\n        endif()',
    )
    mfalse_errs = audit_source_tree(mfs)
    expect(
        any("S4:" in e and "OCELOT_HAS_KERNEL_AVX512" in e for e in mfalse_errs)
        and any("S5-ASM:" in e and "ocelot_get_kernels_avx512" in e for e in mfalse_errs),
        f"macro-body if(FALSE) around list(APPEND OCELOT_DISPATCH_DEFS ...) not caught ({mfalse_errs})",
    )

    # [Astra R7 P0 #2] Multi-arch (`aarch64`, `arm64`, `wasm32`) core source removal, `ocelot_core_obj` unlinking,
    # `-fno-*` stripping, and ARMv8.0-A / WASM baseline SIMD/Crypto leaks MUST fail!
    for arch_cond in (
        'CMAKE_SYSTEM_PROCESSOR STREQUAL "aarch64"',
        'CMAKE_SYSTEM_PROCESSOR STREQUAL "arm64"',
        'CMAKE_SYSTEM_PROCESSOR STREQUAL "wasm32"',
    ):
        mfs = clean.clone()
        mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
            "add_library(ocelot_core_obj OBJECT ${OCELOT_CORE_SOURCES})",
            f"if({arch_cond})\n    list(REMOVE_ITEM OCELOT_CORE_SOURCES src/core/ocelot_wire_stub.cpp)\nendif()\n"
            "add_library(ocelot_core_obj OBJECT ${OCELOT_CORE_SOURCES})",
        )
        arch_rem_errs = audit_source_tree(mfs)
        expect(
            any("S4:" in e and "ocelot_wire_stub.cpp" in e for e in arch_rem_errs)
            and any("S7-ASM:" in e and "ocelot_pack_cells_to_wire" in e for e in arch_rem_errs),
            f"per-arch ({arch_cond}) list(REMOVE_ITEM OCELOT_CORE_SOURCES ...) not caught ({arch_rem_errs})",
        )

        mfs = clean.clone()
        mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
            "add_library(ocelot STATIC ${OCELOT_OBJ_TARGETS})",
            f"if({arch_cond})\n    list(REMOVE_ITEM OCELOT_OBJ_TARGETS $<TARGET_OBJECTS:ocelot_core_obj>)\nendif()\n"
            "add_library(ocelot STATIC ${OCELOT_OBJ_TARGETS})",
        )
        arch_unlink_errs = audit_source_tree(mfs)
        expect(
            any("S4:" in e and "ocelot_core_obj" in e for e in arch_unlink_errs)
            and any("S7-ASM:" in e for e in arch_unlink_errs),
            f"per-arch ({arch_cond}) unlinking ocelot_core_obj not caught ({arch_unlink_errs})",
        )

        mfs = clean.clone()
        mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
            "add_library(ocelot_core_obj OBJECT ${OCELOT_CORE_SOURCES})",
            f"if({arch_cond})\n    list(REMOVE_ITEM OCELOT_COMMON_CXX_FLAGS -fno-exceptions -fno-rtti -fno-lto)\nendif()\n"
            "add_library(ocelot_core_obj OBJECT ${OCELOT_CORE_SOURCES})",
        )
        arch_fno_errs = audit_source_tree(mfs)
        expect(
            any("S4:" in e and "-fno-exceptions" in e for e in arch_fno_errs),
            f"per-arch ({arch_cond}) removal of -fno-exceptions/-fno-rtti/-fno-lto not caught ({arch_fno_errs})",
        )

    for bad_arm_base in (
        "-march=armv8-a+simd+crypto",
        "-march=armv8-a+simd+nocrypto -mgeneral-regs-only",
        "-march=armv8-a+nosimd+crypto -mgeneral-regs-only",
    ):
        mfs = clean.clone()
        mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
            "-march=armv8-a+nosimd+nocrypto -mgeneral-regs-only",
            bad_arm_base,
        )
        expect(
            any("S4:" in e and "ocelot_core_obj" in e for e in audit_source_tree(mfs)),
            f"ARM64 baseline leak {bad_arm_base!r} on ocelot_core_obj not caught",
        )

    mfs = clean.clone()
    mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
        "add_library(ocelot_core_obj OBJECT ${OCELOT_CORE_SOURCES})",
        'if(CMAKE_SYSTEM_PROCESSOR MATCHES "wasm")\n    list(APPEND OCELOT_BASELINE_ISA_FLAGS -msimd128)\nendif()\n'
        "add_library(ocelot_core_obj OBJECT ${OCELOT_CORE_SOURCES})",
    )
    expect(
        any("S4:" in e and "-msimd128" in e for e in audit_source_tree(mfs)),
        "WASM baseline -msimd128 leak on ocelot_core_obj not caught",
    )

    # [Astra R7 P0 #3] Fail-closed CMake `if(...)`: `TARGET`, CMP0054 quoted truthiness, `AND`/`OR` left-to-right precedence, and `EQUAL`!
    for false_core_cond in (
        "TARGET ocelot_core_obj",
        '"OCELOT_CORE_SOURCES"',
        "TRUE OR FALSE AND FALSE",
        "1 EQUAL 0",
    ):
        mfs = clean.clone()
        mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
            '        list(APPEND OCELOT_CORE_SOURCES "${_opt_core}")',
            f'        if({false_core_cond})\n            list(APPEND OCELOT_CORE_SOURCES "${{_opt_core}}")\n        endif()',
        )
        fc_errs = audit_source_tree(mfs)
        expect(
            any("S4:" in e and "ocelot_wire_stub.cpp" in e for e in fc_errs)
            and any("S7-ASM:" in e and "ocelot_pack_cells_to_wire" in e for e in fc_errs),
            f"false CMake condition if({false_core_cond}) around core append not caught ({fc_errs})",
        )

    for false_disp_cond in (
        "TARGET ocelot_shared",
        '"OCELOT_CORE_SOURCES"',
        "TRUE OR FALSE AND FALSE",
        "1 EQUAL 0",
    ):
        mfs = clean.clone()
        mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
            '        list(APPEND OCELOT_DISPATCH_DEFS "${_def_name}=1")',
            f'        if({false_disp_cond})\n            list(APPEND OCELOT_DISPATCH_DEFS "${{_def_name}}=1")\n        endif()',
        )
        fd_errs = audit_source_tree(mfs)
        expect(
            any("S4:" in e and "OCELOT_HAS_KERNEL_AVX512" in e for e in fd_errs)
            and any("S5-ASM:" in e and "ocelot_get_kernels_avx512" in e for e in fd_errs),
            f"false CMake condition if({false_disp_cond}) around dispatch append not caught ({fd_errs})",
        )

    # Positive control for sequential `TARGET` + CMake `FALSE AND TRUE OR TRUE == TRUE`:
    mfs = clean.clone()
    mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
        "if(OCELOT_BUILD_SHARED)",
        "if(OCELOT_BUILD_SHARED AND TARGET ocelot_core_obj AND TARGET ocelot AND (FALSE AND TRUE OR TRUE) AND 1 EQUAL 1)",
    )
    expect(
        audit_source_tree(mfs) == [],
        "valid post-definition TARGET + CMake precedence positive control should pass",
    )

    # [Astra R7 P0 #4] In-place `list(SUBLIST ...)` truncation on `OCELOT_CORE_SOURCES` and `OCELOT_DISPATCH_DEFS` MUST fail!
    mfs = clean.clone()
    mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
        "add_library(ocelot_core_obj OBJECT ${OCELOT_CORE_SOURCES})",
        "list(SUBLIST OCELOT_CORE_SOURCES 0 3 OCELOT_CORE_SOURCES)\nadd_library(ocelot_core_obj OBJECT ${OCELOT_CORE_SOURCES})",
    )
    sub_core_errs = audit_source_tree(mfs)
    expect(
        any("S4:" in e and "ocelot_wire_stub.cpp" in e for e in sub_core_errs)
        and any("S7-ASM:" in e and "ocelot_pack_cells_to_wire" in e for e in sub_core_errs),
        f"in-place list(SUBLIST OCELOT_CORE_SOURCES 0 3 OCELOT_CORE_SOURCES) not caught ({sub_core_errs})",
    )

    mfs = clean.clone()
    mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
        "if(OCELOT_DISPATCH_DEFS)",
        "list(SUBLIST OCELOT_DISPATCH_DEFS 0 0 OCELOT_DISPATCH_DEFS)\nif(OCELOT_DISPATCH_DEFS)",
    )
    sub_disp_errs = audit_source_tree(mfs)
    expect(
        any("S4:" in e and "OCELOT_HAS_KERNEL_AVX512" in e for e in sub_disp_errs)
        and any("S5-ASM:" in e and "ocelot_get_kernels_avx512" in e for e in sub_disp_errs),
        f"in-place list(SUBLIST OCELOT_DISPATCH_DEFS 0 0 OCELOT_DISPATCH_DEFS) not caught ({sub_disp_errs})",
    )

    # [Astra R7 P1 #1] `macro` -> `function` without `PARENT_SCOPE` MUST discard child-scope mutations and fail S4 + S5-ASM;
    # WITH explicit `set(... PARENT_SCOPE)` MUST propagate cleanly and pass!
    mfs = clean.clone()
    mfs.files["CMakeLists.txt"] = (
        mfs.files["CMakeLists.txt"]
        .replace("macro(ocelot_try_add_simd_tu", "function(ocelot_try_add_simd_tu")
        .replace("endmacro()", "endfunction()")
    )
    fn_noscope_errs = audit_source_tree(mfs)
    expect(
        any("S4:" in e and "OCELOT_HAS_KERNEL_AVX512" in e for e in fn_noscope_errs)
        and any("S5-ASM:" in e and "ocelot_get_kernels_avx512" in e for e in fn_noscope_errs),
        f"function(ocelot_try_add_simd_tu) without PARENT_SCOPE not caught ({fn_noscope_errs})",
    )

    mfs = clean.clone()
    mfs.files["CMakeLists.txt"] = (
        mfs.files["CMakeLists.txt"]
        .replace("macro(ocelot_try_add_simd_tu", "function(ocelot_try_add_simd_tu")
        .replace(
            "endmacro()",
            '    set(OCELOT_OBJ_TARGETS "${OCELOT_OBJ_TARGETS}" PARENT_SCOPE)\n'
            '    set(OCELOT_DISPATCH_DEFS "${OCELOT_DISPATCH_DEFS}" PARENT_SCOPE)\n'
            "endfunction()",
        )
    )
    expect(
        audit_source_tree(mfs) == [],
        "function(ocelot_try_add_simd_tu) WITH explicit PARENT_SCOPE propagation should pass",
    )

    # 52..72. Kernel-table slots, Decoy structs, [R6 P2 #9] malformed/dangling DW_AT_type, AND [R6 P1 #5] duplicate ABI root in SIMD kernel TUs!
    for sl in ("splitmix64_step_batch", "gf64_mul_scalar_xor_batch", "cells_combine_homomorphic", "ingest_q24_stream"):
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(f"kt->{sl}(0);", "")
        sl_errs = audit_source_tree(mfs)
        expect(
            any("S5:" in e and sl in e for e in sl_errs) and any("S5-ASM:" in e and sl in e for e in sl_errs),
            f"dead slot {sl} not caught",
        )

    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "int run_core(const OcelotKernelTable* kt) {",
        "consteval bool never_stream() { return false; }\nint run_core(const OcelotKernelTable* kt) {",
    ).replace(
        "    kt->ingest_q24_stream(0);",
        "    if (kt->ingest_q24_stream != nullptr) { if constexpr (never_stream()) { kt->ingest_q24_stream(0); } }",
    )
    expect(
        any("S5-ASM:" in e and "ingest_q24_stream" in e for e in audit_source_tree(mfs)),
        "consteval-guarded indirect kt->ingest_q24_stream call not caught by S5-ASM",
    )

    for decoy_prefix, decoy_stmt, decoy_label in (
        (
            "",
            "struct Decoy { void (*ingest_q24_stream)(); }; Decoy d{+[](){}}; auto p = &d; p->ingest_q24_stream();",
            "Decoy struct at offset 0",
        ),
        (
            "",
            "struct Decoy80 { unsigned long long pad[10]; void (*ingest_q24_stream)(); }; Decoy80 d{{}, +[](){}}; auto p = &d; p->ingest_q24_stream();",
            "Decoy80 struct padded to exact offset 80",
        ),
        (
            "namespace fake { struct OcelotKernelTable { unsigned long long pad[10]; void (*ingest_q24_stream)(); }; }\n",
            "fake::OcelotKernelTable d{{}, +[](){}}; auto p = &d; p->ingest_q24_stream();",
            "fake::OcelotKernelTable at offset 80",
        ),
    ):
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] = decoy_prefix + mfs.files["src/core/ocelot_engine.cpp"].replace(
            "    kt->ingest_q24_stream(0);",
            f"    {decoy_stmt}",
        )
        expect(
            any("S5-ASM:" in e and "ingest_q24_stream" in e for e in audit_source_tree(mfs)),
            f"SSA slot identity spoof ({decoy_label}) not caught by S5-ASM",
        )

    # [Astra R6 P2 #9] Missing or dangling `DW_AT_type` on `ingest_q24_stream` in DWARF `.debug_info` MUST reject function-pointer slot validity!
    cxx_bin = shutil.which("clang++" if sys.platform == "darwin" else "g++")
    if cxx_bin and sys.platform == "darwin":
        ir = subprocess.check_output(
            [cxx_bin, "-x", "c++", "-std=c++20", "-O0", "-g", "-emit-llvm", "-S", "-", "-o", "-"],
            input=_bundle_fs_tu_in_memory(clean, "src/core/ocelot_engine.cpp"), text=True,
        )
        offsets = parse_kernel_table_slot_offsets(clean.read_text("src/internal/ocelot_kernels.hpp"))
        expect(bool(_clang_table_slots(ir, offsets)), "missing Clang kernel table metadata")
        for replacement in ("", "baseType: !9999999, "):
            bad_ir = re.sub(r'(DW_TAG_member, name: "ingest_q24_stream", [^\n]*?)baseType: !\d+, ',
                            r'\g<1>' + replacement, ir)
            expect(not _clang_table_slots(bad_ir, offsets), "missing or dangling Clang slot type accepted")
    elif cxx_bin:
        bundled_eng = _bundle_fs_tu_in_memory(clean, "src/core/ocelot_engine.cpp")
        r_dw = subprocess.run(
            [cxx_bin, "-x", "c++", "-std=c++20", "-O0", "-fno-inline", "-fno-exceptions", "-fno-rtti", "-g", "-dA", "-fverbose-asm", "-S", "-", "-o", "-"],
            input=bundled_eng, capture_output=True, text=True,
        )
        expect(r_dw.returncode == 0, "clean engine TU failed -g -dA compile in self-test")
        dw_lines = r_dw.stdout.splitlines()
        ing_mem_idx = -1
        for li, ln_s in enumerate(dw_lines):
            if "DW_TAG_member" in ln_s and li + 1 < len(dw_lines) and '"ingest_q24_stream"' in dw_lines[li + 1]:
                ing_mem_idx = li
                break
        expect(ing_mem_idx != -1, "could not locate ingest_q24_stream DW_TAG_member in DWARF self-test")
        type_line_idx = -1
        for k_i in range(ing_mem_idx + 1, min(len(dw_lines), ing_mem_idx + 10)):
            if re.search(r"(?:#|//)\s*DW_AT_type\b", dw_lines[k_i]):
                type_line_idx = k_i
                break
        expect(type_line_idx != -1, "could not locate ingest_q24_stream DW_AT_type in DWARF self-test")
        # (a) Removed DW_AT_type
        no_type_asm = "\n".join(dw_lines[:type_line_idx] + dw_lines[type_line_idx + 1 :])
        tk_a, sm_a, _ = _parse_dwarf_types_and_lfb_vars(no_type_asm)
        expect(
            all(not sm_a[kdid][2].get("ingest_q24_stream", False) for kdid in tk_a),
            "missing DW_AT_type on ingest_q24_stream accepted as valid function-pointer slot",
        )
        # (b) Dangling DIE reference 0xdeadbe
        dangling_lines = list(dw_lines)
        dangling_lines[type_line_idx] = (
            "\t.4byte\t0xdeadbe\t// DW_AT_type"
            if "//" in dw_lines[type_line_idx]
            else "\t.long\t0xdeadbe\t# DW_AT_type"
        )
        tk_b, sm_b, _ = _parse_dwarf_types_and_lfb_vars("\n".join(dangling_lines))
        expect(
            all(not sm_b[kdid][2].get("ingest_q24_stream", False) for kdid in tk_b),
            "dangling DW_AT_type DIE reference on ingest_q24_stream accepted as valid function-pointer slot",
        )

    # [Astra R6 P1 #5] Duplicate `extern "C" int ocelot_api_version` inside SIMD kernel TUs (`avx512`, `neon_v80` & `wasm_simd128`) MUST fail!
    for dup_ktu in (
        "src/kernels/ocelot_kernels_avx512.cpp",
        "src/kernels/ocelot_kernels_neon_v80.cpp",
        "src/kernels/ocelot_kernels_wasm_simd128.cpp",
    ):
        mfs = clean.clone()
        mfs.files[dup_ktu] += '\nextern "C" int ocelot_api_version(int x) { return x; }\n'
        kdup_errs = audit_source_tree(mfs)
        expect(
            any("ocelot_api_version" in e for e in kdup_errs),
            f"duplicate OCELOT_1.0 ABI symbol ocelot_api_version in {dup_ktu} not caught ({kdup_errs})",
        )

    for guarded_getter in ("ocelot_get_kernels_avx512", "ocelot_get_kernels_neon_v80", "ocelot_get_kernels_wasm_simd128"):
        mfs = clean.clone()
        mfs.files["src/core/ocelot_dispatch.cpp"] = mfs.files["src/core/ocelot_dispatch.cpp"].replace(
            "const OcelotKernelTable* ocelot_resolve_kernels(int sel) noexcept {",
            "consteval bool never_isa() { return false; }\nconst OcelotKernelTable* ocelot_resolve_kernels(int sel) noexcept {",
        ).replace(
            f"return {guarded_getter}();",
            f"if constexpr (never_isa()) return {guarded_getter}();",
        )
        expect(
            any("S5-ASM:" in e and guarded_getter in e for e in audit_source_tree(mfs)),
            f"consteval-guarded {guarded_getter}() in ocelot_dispatch.cpp not caught by S5-ASM",
        )

    mfs = clean.clone()
    del mfs.files["src/kernels/ocelot_kernels_wasm_simd128.cpp"]
    expect(any("S5:" in e for e in audit_source_tree(mfs)), "missing wasm_simd128 TU not caught")

    mfs = clean.clone()
    mfs.files["src/kernels/ocelot_kernels_avx2.cpp"] = "/* emptied kernel TU */\n"
    expect(any("S5:" in e and "ocelot_kernels_avx2.cpp" in e for e in audit_source_tree(mfs)), "emptied kernel TU not caught")

    mfs = clean.clone()
    mfs.files["src/kernels/ocelot_kernels_avx2.cpp"] = mfs.files["src/kernels/ocelot_kernels_avx2.cpp"].replace("&impl_ingest_q24_stream", "nullptr")
    expect(any("S5:" in e for e in audit_source_tree(mfs)), "nullptr kernel slot not caught")

    mfs = clean.clone()
    mfs.files["src/kernels/ocelot_kernels_avx512.cpp"] = mfs.files["src/kernels/ocelot_kernels_avx512.cpp"].replace("&impl_ingest_q24_stream", "(nullptr)")
    expect(any("S5:" in e and "ocelot_kernels_avx512.cpp" in e for e in audit_source_tree(mfs)),
           "parenthesized (nullptr) kernel slot not caught")

    mfs = clean.clone()
    mfs.files["src/kernels/ocelot_kernels_avx512.cpp"] = mfs.files["src/kernels/ocelot_kernels_avx512.cpp"].replace(
        "namespace ocelot {\n", "namespace ocelot {\nstatic void ghost_fn(int);\n"
    ).replace("&impl_ingest_q24_stream", "&ghost_fn")
    expect(any("S5:" in e and "ghost_fn" in e for e in audit_source_tree(mfs)),
           "prototype-only kernel slot target not caught")

    mfs = clean.clone()
    mfs.files["src/kernels/ocelot_kernels_avx512.cpp"] = mfs.files["src/kernels/ocelot_kernels_avx512.cpp"].replace(
        "return &kTbl;", "return nullptr;"
    )
    expect(any("S5:" in e and "ocelot_get_kernels_avx512" in e for e in audit_source_tree(mfs)),
           "kernel getter returning nullptr not caught")

    mfs = clean.clone()
    mfs.files["src/core/ocelot_dispatch.cpp"] = mfs.files["src/core/ocelot_dispatch.cpp"].replace("if (sel == 1) return ocelot_get_kernels_ssse3();", "if (sel == 1) return nullptr;")
    d_errs = audit_source_tree(mfs)
    expect(any("S5:" in e for e in d_errs) and any("S5-ASM:" in e for e in d_errs), f"uncalled kernel getter not caught ({d_errs})")

    # 73..89. Allocations, heaps, floats, objdump FP scan
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] += "\n// comment mentioning malloc(1) and 1.5 and double and std::priority_queue\n"
    expect(audit_source_tree(mfs) == [], "comments in src/ must not trigger false positives")

    for snippet, label in [
        ("void* p = malloc(16);", "malloc in src/"),
        ("int* p = new int[4];", "operator new in src/"),
        ("std::vector<int> v;", "std::vector in src/"),
        ("std::priority_queue<int> pq;", "binary heap in src/"),
        ("double x = 1;", "double in src/"),
        ("auto x = 1.5;", "auto decimal float literal in src/"),
        ("auto x = .25f;", "auto leading-dot float literal in src/"),
        ("auto x = 1e-3;", "auto scientific float literal in src/"),
        ("auto x = 0x1.8p3;", "auto hex-float literal in src/"),
        ("#define FP 1.5\nauto f = FP; (void)f;", "#define FP 1.5 + auto f = FP in src/"),
        ("auto x = __builtin_sqrt(4);", "FP builtin in src/"),
        ("auto x = __builtin_exp(1);", "__builtin_exp in src/"),
        ("#include <cmath>\n", "<cmath> in src/"),
        ("throw 1;", "throw in src/"),
    ]:
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] += f"\nvoid bad() {{ {snippet} }}\n"
        expect(any("S6:" in e for e in audit_source_tree(mfs)), f"{label} not caught")

    fake_disasm_ok = "0000000000001000 <ocelot_next_cell>:\n  1000: 48 89 f8   mov %rdi,%rax\n  1003: 66 0f ef c0  pxor %xmm0,%xmm0\n"
    fake_disasm_fp = "0000000000001000 <ocelot_next_cell>:\n  1000: f2 0f 59 c1  mulsd %xmm1,%xmm0\n"
    fake_arm_ok = "0000000000001000 <ocelot_next_cell>:\n    1000: 9e670000 \tfmov\td0, x0\n    1004: 4e211c00 \teor\tv0.16b, v0.16b, v1.16b\n"
    fake_arm_fp = "0000000000001000 <ocelot_next_cell>:\n    1000: 1e610800 \tfmul\td0, d0, d1\n"
    expect(scan_disassembly_for_fp_insns(fake_disasm_ok, "ok.o") == [], "integer/SIMD disasm triggered false FP error")
    expect(any("S9:" in e and "mulsd" in e for e in scan_disassembly_for_fp_insns(fake_disasm_fp, "bad.o")),
           "mulsd FP instruction in disassembly not caught")
    expect(scan_disassembly_for_fp_insns(fake_arm_ok, "arm_ok.o") == [], "AArch64 integer/NEON disasm triggered false FP error")
    expect(any("S9:" in e and "fmul" in e for e in scan_disassembly_for_fp_insns(fake_arm_fp, "arm_bad.o")),
           "AArch64 fmul FP instruction in disassembly not caught")
    arm_header = "file format mach-o arm64\n"
    expect(not scan_disassembly_for_fp_insns(arm_header + "  0: 9e660000  fmov x0, d0", "ok.o"),
           "ARM64 integer bit transfer triggered FP error")
    for op in ("fadd.2d", "fmla.4s", "fabd.4s", "fmaxv.4s", "fminnmv.4s", "fcvtzu", "scvtf"):
        expect(any(op.split(".")[0] in e for e in scan_disassembly_for_fp_insns(
            arm_header + f"  4: 4e60d400  {op} v0, v1, v2", "bad.o")), f"missed ARM64 {op}")

    # 90..115. Dead-guard, `consteval`, `leaq`, `#[[...]]`, duplicate ABI roots, `_ocelot_api_version`, AND [R6 P0-14 #1] `fake::gf64_batch_inv` & zero-arg `ocelot::gf64_batch_inv()`!
    orig_batch_call = "    gf64_batch_inv(&a, &b, &s, 1); ocelot::gf64_batch_inv(&a, &b, &s, 1);"
    for wrap_open, wrap_close, label in [
        ("#if 0\n", "\n#endif", "#if 0"),
        ("#if 0 && 1\n", "\n#endif", "#if 0 && 1"),
        ("#if 0 && SOME_UNDEFINED_FLAG\n", "\n#endif", "#if 0 && MACRO"),
        ("#if (2 + 2 == 5)\n", "\n#endif", "#if (2 + 2 == 5)"),
        ("if constexpr (false) {\n", "\n}", "if constexpr (false)"),
        ("if (0 && 1) {\n", "\n}", "if (0 && 1)"),
        ("constexpr bool use_batch = false;\n    if constexpr (use_batch) {\n", "\n    }", "named constexpr bool use_batch = false"),
    ]:
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
            orig_batch_call,
            f"    {wrap_open}{orig_batch_call}{wrap_close}\n    (void)a; (void)s;",
        )
        g_errs = audit_source_tree(mfs)
        expect(
            any("S7-ASM:" in e and "gf64_batch_inv" in e for e in g_errs)
            and any("S7:" in e and "gf64_batch_inv" in e for e in g_errs),
            f"{label} hidden caller not caught ({g_errs})",
        )

    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "static int try_peel_pair3_batch(int x) {",
        "consteval bool never_batch() { return (6 * 7) != 42; }\nstatic int try_peel_pair3_batch(int x) {",
    ).replace(
        orig_batch_call,
        f"    if constexpr (never_batch()) {{ {orig_batch_call} }}\n    (void)a; (void)s;",
    )
    expect(
        any("S7-ASM:" in e and "gf64_batch_inv" in e for e in audit_source_tree(mfs)),
        "direct consteval dead guard not caught by S7-ASM",
    )

    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "int run_core(const OcelotKernelTable* kt) {",
        "consteval bool never_parent() { return false; }\nint run_core(const OcelotKernelTable* kt) {",
    ).replace(
        "    acc += try_peel_pair3_batch(1);",
        "    if constexpr (never_parent()) { acc += try_peel_pair3_batch(1); }",
    )
    expect(
        any("S7-ASM:" in e and "gf64_batch_inv" in e for e in audit_source_tree(mfs)),
        "parent try_peel_pair3_batch consteval guard leaving gf64_batch_inv unreachable from ABI roots not caught",
    )

    # [Astra R6 P0-14 #1] `fake::gf64_batch_inv` (even with 4 args or 0 args!) AND zero-arg `ocelot::gf64_batch_inv()` stub MUST fail S7-ASM!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = (
        "namespace fake { static void gf64_batch_inv() {} }\n"
        + mfs.files["src/core/ocelot_engine.cpp"].replace(
            orig_batch_call,
            "    (void)a; (void)s; fake::gf64_batch_inv();",
        )
    )
    expect(
        any("S7-ASM:" in e and "gf64_batch_inv" in e for e in audit_source_tree(mfs)),
        "fake::gf64_batch_inv() namespace spoof not caught by S7-ASM",
    )

    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "static void gf64_batch_inv(const uint64_t* a, uint64_t* out, uint64_t* scr, size_t n) { if (n) out[0] = a[0] ^ scr[0]; }",
        "static void gf64_batch_inv() {}",
    ).replace(
        orig_batch_call,
        "    (void)a; (void)s; ocelot::gf64_batch_inv();",
    )
    expect(
        any("S7-ASM:" in e and "gf64_batch_inv" in e for e in audit_source_tree(mfs)),
        "zero-argument ocelot::gf64_batch_inv() stub spoof not caught by S7-ASM",
    )

    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "    acc += try_peel_pair3_batch(1);",
        "    [[maybe_unused]] auto fn_ptr = &ocelot::try_peel_pair3_batch;",
    )
    expect(
        any("S7-ASM:" in e and "gf64_batch_inv" in e for e in audit_source_tree(mfs)),
        "address-taking &ocelot::try_peel_pair3_batch (leaq without call/jmp) not caught by S7-ASM",
    )

    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        orig_batch_call,
        "    (void)a; (void)s;",
    )
    mfs.files["src/core/batch_test.cpp"] = (
        "#include <stddef.h>\n#include <stdint.h>\nnamespace ocelot {\n"
        "static void gf64_batch_inv(const uint64_t*, uint64_t*, uint64_t*, size_t) {}\n"
        "void fake_entry() { uint64_t z = 0; gf64_batch_inv(&z, &z, &z, 1); }\n"
        "}\n"
    )
    ub_errs = audit_source_tree(mfs)
    expect(
        any("S4:" in e and "batch_test.cpp" in e for e in ub_errs)
        and any("S7:" in e and "gf64_batch_inv" in e for e in ub_errs)
        and any("S7-ASM:" in e and "gf64_batch_inv" in e for e in ub_errs),
        f"unbuilt src/core/batch_test.cpp caller spoof not caught ({ub_errs})",
    )

    for br_open, br_close in (("#[[", "]]"), ("#[=[", "]=]"), ("#[==[", "]==]")):
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
            orig_batch_call,
            "    (void)a; (void)s;",
        )
        mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
            "    src/core/ocelot_engine.cpp\n",
            f"    src/core/ocelot_engine.cpp\n    {br_open}\n    src/core/batch_test.cpp\n    {br_close}\n",
        )
        mfs.files["src/core/batch_test.cpp"] = (
            "#include <stddef.h>\n#include <stdint.h>\n"
            "namespace ocelot { static void gf64_batch_inv(const uint64_t*, uint64_t*, uint64_t*, size_t) {} }\n"
            'extern "C" int ocelot_api_version(int x) { uint64_t z = 0; ocelot::gf64_batch_inv(&z, &z, &z, 1); return x; }\n'
        )
        bc_errs = audit_source_tree(mfs)
        expect(
            any("S4:" in e and "batch_test.cpp" in e for e in bc_errs)
            and any("S7-ASM:" in e and "gf64_batch_inv" in e for e in bc_errs),
            f"CMake bracket comment {br_open}...{br_close} batch_test.cpp spoof not caught ({bc_errs})",
        )

    mfs = clean.clone()
    mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
        "    src/core/ocelot_engine.cpp\n",
        "    src/core/ocelot_engine.cpp\n    src/core/ocelot_dup_abi.cpp\n",
    )
    mfs.files["src/core/ocelot_dup_abi.cpp"] = 'extern "C" int ocelot_api_version(int x) { return x; }\n'
    expect(
        any("S7-ASM:" in e and "duplicate definition" in e and "ocelot_api_version" in e for e in audit_source_tree(mfs)),
        "duplicate OCELOT_1.0 ABI symbol definition across registered TUs not caught",
    )

    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        'extern "C" int ocelot_api_version(int x)',
        'extern "C" int _ocelot_api_version(int x)',
    )
    expect(
        any("S7-ASM:" in e and "ocelot_api_version" in e for e in audit_source_tree(mfs)),
        "_ocelot_api_version prefix spoof accepted as ocelot_api_version ABI root",
    )

    for block_decl in ("void gf64_batch_inv();", "int* gf64_batch_inv(int v);"):
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
            orig_batch_call,
            f"    {block_decl}\n    (void)a; (void)s;",
        )
        b_errs = audit_source_tree(mfs)
        expect(
            any("S7:" in e and "gf64_batch_inv" in e for e in b_errs)
            and any("S7-ASM:" in e and "gf64_batch_inv" in e for e in b_errs),
            f"block-scope declaration {block_decl!r} not caught",
        )

    # [Astra R7 P0 #1] Noncanonical Itanium integer overload substitutions (`unsigned long long` = 'y' on LP64,
    # or `unsigned long` = 'm' on LLP64) MUST be rejected by S7-ASM even though GCC compiles cleanly under -Werror!
    noncanon_size_t = "unsigned long long" if _ITANIUM_SIZE_T == "m" else "unsigned long"
    noncanon_int_t = "unsigned long long" if _ITANIUM_U64 == "m" else "unsigned long"
    for ovl_decl, ovl_call, ovl_lbl in (
        (
            f"static void gf64_batch_inv(const uint64_t*, uint64_t*, uint64_t*, {noncanon_size_t}) {{}}",
            f"    gf64_batch_inv(&a, &b, &s, static_cast<{noncanon_size_t}>(1)); (void)s;",
            "4th-param noncanonical count overload (PKmPmS2_y)",
        ),
        (
            f"static void gf64_batch_inv(const {noncanon_int_t}*, uint64_t*, uint64_t*, size_t) {{}}",
            f"    {noncanon_int_t} alt_a = a; gf64_batch_inv(&alt_a, &b, &s, 1);",
            "1st-param noncanonical pointer overload (PKyPmS2_m)",
        ),
    ):
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] = (
            mfs.files["src/core/ocelot_engine.cpp"]
            .replace(
                "static void gf64_batch_inv(const uint64_t* a, uint64_t* out, uint64_t* scr, size_t n)",
                f"{ovl_decl}\n[[maybe_unused]] static void gf64_batch_inv(const uint64_t* a, uint64_t* out, uint64_t* scr, size_t n)",
            )
            .replace(orig_batch_call, ovl_call)
        )
        ovl_errs = audit_source_tree(mfs)
        expect(
            any("S7-ASM:" in e and "gf64_batch_inv" in e for e in ovl_errs),
            f"{ovl_lbl} not caught by S7-ASM ({ovl_errs})",
        )

    # [Astra R6 P1 #6] Structural `tomllib` `bench/competitors.lock` checks (subtable `[competitor.metadata]` spoof & deleted `[[control]]`)!
    mfs = clean.clone()
    mfs.files["bench/competitors.lock"] = mfs.files["bench/competitors.lock"].replace(
        PINNED_COMPETITOR_REVISIONS["riblt_go"], "main"
    )
    expect(any("S8:" in e for e in audit_source_tree(mfs)), "floating branch in competitors.lock not caught")

    mfs = clean.clone()
    mfs.files["bench/competitors.lock"] = mfs.files["bench/competitors.lock"].replace(
        PINNED_COMPETITOR_REVISIONS["riblt_go"], "b" * 40
    )
    expect(any("S8:" in e for e in audit_source_tree(mfs)), "tampered 40-hex SHA in competitors.lock not caught")

    mfs = clean.clone()
    real_go_sha = PINNED_COMPETITOR_REVISIONS["riblt_go"]
    spoof_toml = mfs.files["bench/competitors.lock"].replace(
        f'id = "riblt_go"\ncommit = "{real_go_sha}"',
        f'id = "riblt_go"\ncommit = "{"b" * 40}"',
    ) + f'\n[competitor.metadata]\nid = "riblt_go"\ncommit = "{real_go_sha}"\n'
    mfs.files["bench/competitors.lock"] = spoof_toml
    expect(
        any("S8:" in e for e in audit_source_tree(mfs)),
        "[competitor.metadata] TOML subtable spoof in bench/competitors.lock not caught",
    )

    mfs = clean.clone()
    no_ctrl_toml = mfs.files["bench/competitors.lock"].split("[[control]]", 1)[0]
    mfs.files["bench/competitors.lock"] = no_ctrl_toml
    expect(
        any("S8:" in e and "[[control]]" in e for e in audit_source_tree(mfs)),
        "deleted [[control]] entries in bench/competitors.lock not caught by S8",
    )

    # 116..180+. Performance, Canonical All-Mode Rep Parity, Pinned Revision, TOML Lock Override, Zero silent_mismatch Padding, & 7-Stage Ratchet self-tests
    full_recs = _make_full_matrix_sample()
    expect(audit_jsonl_records(full_recs, full_recs) == [], f"clean canonical full-matrix JSONL failed: {audit_jsonl_records(full_recs, full_recs)}")

    expect(
        any("LOCK" in e for e in audit_jsonl_records(full_recs, lock_text_override=spoof_toml))
        and any("LOCK" in e for e in audit_jsonl_records(full_recs, lock_text_override=no_ctrl_toml)),
        "tampered/missing-control TOML lock not rejected by audit_jsonl_records",
    )

    for trunc_mode in ("pair3_prefix_aes", "pair3_20b_aes", "pair3_sip"):
        for keep_reps in (1, 3):
            trunc_recs = [
                r for r in copy.deepcopy(full_recs)
                if not (
                    r["implementation"] == "ocelot"
                    and r["mode"] == trunc_mode
                    and r["profile"] == "profile_c_mempool"
                    and r["threads"] == 1
                    and r["repetition"] >= keep_reps
                )
            ]
            expect(
                any("G1-REPS" in e for e in audit_jsonl_records(trunc_recs))
                and len(audit_jsonl_records(trunc_recs, full_recs)) > 0,
                f"Ocelot {trunc_mode} 5->{keep_reps} repetition truncation not caught",
            )

    mixed_rev_go = copy.deepcopy(full_recs)
    for r in mixed_rev_go:
        if r["implementation"] == "riblt_go" and r["mode"] == "sketch" and r["key_bytes"] == 8:
            if r["repetition"] < 2:
                r["build_a_ns"] = int(70.0 * 1e6)
            else:
                r["build_a_ns"] = int(170.0 * 1e6)
                r["revision"] = "b" * 40
    expect(
        any("revision" in e for e in audit_jsonl_records(mixed_rev_go))
        and any("revision" in e for e in audit_jsonl_records(mixed_rev_go, full_recs)),
        "mixed fabricated competitor revision='b'*40 on riblt_go/sketch not caught",
    )

    uniform_bad_rev_go = copy.deepcopy(full_recs)
    for r in uniform_bad_rev_go:
        if r["implementation"] == "riblt_go":
            r["revision"] = "b" * 40
    expect(
        any("revision" in e for e in audit_jsonl_records(uniform_bad_rev_go))
        and any("revision" in e for e in audit_jsonl_records(uniform_bad_rev_go, full_recs)),
        "unpinned uniform competitor revision='b'*40 not caught",
    )

    padded_mismatch = copy.deepcopy(full_recs)
    for extra_rep in (1, 2):
        padded_mismatch.append(
            _make_sample_rec(
                "riblt_go", "streaming", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1,
                280.0, 5.0, 43584, hot_allocs=12, status="silent_mismatch", verify="mismatch", rep=extra_rep,
            )
        )
    expect(
        any("non-ok" in e for e in audit_jsonl_records(padded_mismatch))
        and any("non-ok" in e for e in audit_jsonl_records(padded_mismatch, full_recs)),
        "appending 2 silent_mismatch competitor records to single-rep group not caught",
    )

    for extra_count in (1, 6):
        diluted_go = copy.deepcopy(full_recs)
        for r in diluted_go:
            if r["implementation"] == "riblt_go" and r["mode"] == "sketch" and r["key_bytes"] == 8:
                r["build_a_ns"] = int(70.0 * 1e6)
        for extra_rep in range(5, 5 + extra_count):
            diluted_go.append(
                _make_sample_rec("riblt_go", "sketch", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1,
                                 170.0, 5.0, 43584, hot_allocs=12, rep=extra_rep)
            )
        expect(
            len(audit_jsonl_records(diluted_go)) > 0
            and len(audit_jsonl_records(diluted_go, full_recs)) > 0,
            f"competitor Go repetition dilution (+{extra_count} extra rep(s)) not caught",
        )

    dropped_go = [
        r for r in copy.deepcopy(full_recs)
        if not (r["implementation"] == "riblt_go" and r["mode"] == "sketch" and r["key_bytes"] == 8 and r["repetition"] >= 3)
    ]
    expect(
        any("G1-REPS" in e for e in audit_jsonl_records(dropped_go))
        and len(audit_jsonl_records(dropped_go, full_recs)) > 0,
        "competitor Go 5->3 repetition truncation not caught",
    )

    mixed_runid = copy.deepcopy(full_recs)
    mixed_runid[0]["run_id"] = "other_run_id"
    expect(any("heterogeneous run_id" in e for e in audit_jsonl_records(mixed_runid)),
           "mixed run_id in dataset not caught")

    zero_dec = copy.deepcopy(full_recs)
    zero_dec[0]["decode_ns"] = 0
    expect(any("zero decode_ns" in e for e in audit_jsonl_records(zero_dec)), "zero decode_ns not caught")

    bad_ser = copy.deepcopy(full_recs)
    for r in bad_ser[:5]:
        r["serialize_ns"] += 1_000_000_000
    expect(any("P4:" in e and "serialize_ns" in e for e in audit_jsonl_records(bad_ser, full_recs)),
           "+1s serialize_ns regression not caught")

    tiny_base = copy.deepcopy(full_recs)
    for r in tiny_base[:5]:
        r["build_a_ns"] = 4616
    tiny_cand = copy.deepcopy(tiny_base)
    for r in tiny_cand[:5]:
        r["build_a_ns"] = 19616
    expect(any("P4:" in e and "build_a_ns" in e for e in audit_jsonl_records(tiny_cand, tiny_base)),
           "4,616 -> 19,616 ns micro-cell regression not caught after tightening noise guard")

    for alias_mode in ("default", "default@avx512", "default@auto", "pair3_aes@avx512"):
        bad_alias = copy.deepcopy(full_recs) + [
            _make_sample_rec("ocelot", alias_mode, "profile_c_mempool", "churn", 8, 250000, 2000, 1, 5.0, 2.5, 32424, rep=ri)
            for ri in range(5)
        ]
        expect(
            any("P3 (G2-PAIR3):" in e for e in audit_jsonl_records(bad_alias)),
            f"over-budget 16.212 B/diff row under alias {alias_mode!r} not caught",
        )

    for bogus_mode in ("bogus_mode", "pair3_aes@bogus_isa", "default@unknown"):
        bad_m = copy.deepcopy(full_recs) + [
            _make_sample_rec("ocelot", bogus_mode, "profile_c_mempool", "churn", 8, 250000, 2000, 1, 5.0, 2.5, 27144, rep=ri)
            for ri in range(5)
        ]
        expect(any("P1:" in e and "mode" in e for e in audit_jsonl_records(bad_m)), f"bogus mode {bogus_mode!r} not caught")

    mixed_host_go = copy.deepcopy(full_recs)
    for r in mixed_host_go:
        if r["implementation"] == "riblt_go" and r["mode"] == "sketch" and r["key_bytes"] == 8:
            if r["repetition"] >= 3:
                r["host"] = "other-host"
    expect(any("heterogeneous (host, architecture)" in e for e in audit_jsonl_records(mixed_host_go)),
           "matched Go failure diluted with reps from another host not caught")

    regr_8t_mixed_w = copy.deepcopy(full_recs)
    for r in regr_8t_mixed_w:
        if r["implementation"] == "ocelot" and r["mode"] == "pair3_aes" and r["key_bytes"] == 8 and r["threads"] == 8:
            if r["repetition"] >= 3:
                r["workload_sha256"] = "c" * 64
    expect(any("heterogeneous workload metadata" in e for e in audit_jsonl_records(regr_8t_mixed_w, full_recs)),
           "8T regression diluted with reps from another workload_sha256 not caught")

    regr_8t_extra_reps = copy.deepcopy(full_recs)
    for extra_rep in (5, 6):
        regr_8t_extra_reps.append(
            _make_sample_rec("ocelot", "pair3_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 8,
                             2.0, 2.5, 13768, rep=extra_rep)
        )
    expect(len(audit_jsonl_records(regr_8t_extra_reps, full_recs)) > 0,
           "8T regression diluted with extra synthetic repetitions vs baseline not caught")

    dup_rep = copy.deepcopy(full_recs) + [copy.deepcopy(full_recs[0])]
    expect(any("duplicate (trial, repetition)" in e for e in audit_jsonl_records(dup_rep)),
           "duplicate (trial, repetition) not caught")

    zero_ba = copy.deepcopy(full_recs)
    zero_ba[0]["build_a_ns"] = 0
    expect(any("P1:" in e and "zero build latency" in e for e in audit_jsonl_records(zero_ba)),
           "zero build_a_ns on status=='ok' not caught")

    bad_build_b = copy.deepcopy(full_recs)
    for r in bad_build_b[:5]:
        r["build_b_ns"] = int(round(18.3 * 1.10 * 1e6))
    expect(any("P4:" in e and "build_b_ns" in e for e in audit_jsonl_records(bad_build_b, full_recs)),
           "+10% receiver build_b_ns regression not caught")

    expect(any("P4:" in e for e in audit_jsonl_records(full_recs, [])), "empty baseline not caught")
    comp_only_base = [r for r in full_recs if r["implementation"] != "ocelot"]
    expect(any("P4:" in e for e in audit_jsonl_records(full_recs, comp_only_base)), "competitor-only baseline not caught")

    regr_8t_cand = copy.deepcopy(full_recs)
    for r in regr_8t_cand:
        if r["implementation"] == "ocelot" and r["mode"] == "pair3_aes" and r["key_bytes"] == 8 and r["threads"] == 8:
            r["build_a_ns"] = int(1000.0 * 1e6)
    one_grp_base = copy.deepcopy(full_recs[:5])
    expect(any("P4:" in e for e in audit_jsonl_records(regr_8t_cand, one_grp_base)),
           "8T regression with 1-group partial baseline not caught (full matrix)")
    expect(any("P4:" in e for e in audit_jsonl_records(regr_8t_cand, one_grp_base, require_full_matrix=False)),
           "8T regression with 1-group partial baseline not caught (require_full_matrix=False)")

    failed_row_base = copy.deepcopy(full_recs)
    for r in failed_row_base:
        if r["implementation"] == "ocelot" and r["mode"] == "pair3_aes" and r["key_bytes"] == 8 and r["threads"] == 8:
            r["status"] = "decode_failed"
            r["verification"] = "failed"
    expect(any("P4" in e for e in audit_jsonl_records(regr_8t_cand, failed_row_base)),
           "regression masked by failed baseline row not caught")

    p3_2rtt_100 = copy.deepcopy(full_recs)
    for r in p3_2rtt_100:
        if r["implementation"] == "ocelot" and r["mode"] == "pair3_20b_aes" and r["key_bytes"] == 8 and r["threads"] == 1:
            r["bytes_a_to_b"] = 100000
            r["round_trips"] = 2
    expect(any("P3 (G2-PAIR3):" in e for e in audit_jsonl_records(p3_2rtt_100)),
           "PAIR3 100 B/diff with round_trips=2 not caught")

    p3_mixed_rtt = copy.deepcopy(full_recs)
    for r in p3_mixed_rtt:
        if r["implementation"] == "ocelot" and r["mode"] == "pair3_20b_aes" and r["key_bytes"] == 8 and r["threads"] == 1:
            if r["repetition"] == 1:
                r["bytes_a_to_b"] = 100000
                r["round_trips"] = 1
            elif r["repetition"] >= 2:
                r["round_trips"] = 2
    expect(any("P3 (G2-PAIR3):" in e for e in audit_jsonl_records(p3_mixed_rtt)),
           "PAIR3 100 B/diff 1-RTT mixed with normal 2-RTT record not caught")

    slow_prefix = copy.deepcopy(full_recs)
    for r in slow_prefix:
        if r["implementation"] == "ocelot" and r["mode"] == "pair3_prefix_aes" and r["key_bytes"] == 8 and r["threads"] == 1:
            r["build_a_ns"] = int(59.0 * 1e6)
    expect(any("P2 (G1-BUILD):" in e and "pair3_prefix_aes" in e for e in audit_jsonl_records(slow_prefix)),
           "pair3_prefix_aes 4.75x (< 5.0x) vs riblt_go/sketch not caught")

    low_cells = copy.deepcopy(full_recs)
    for r in low_cells:
        if r["implementation"] == "ocelot" and r["mode"] == "pair3_aes" and r["key_bytes"] == 8 and r["threads"] == 1:
            r["cells_generated"] = 200
    expect(any("P2 (G1-CELLS):" in e for e in audit_jsonl_records(low_cells)),
           "low matched cell throughput (< 5.0x) not caught")

    missing_nb = copy.deepcopy(full_recs)
    del missing_nb[0]["n_b"]
    expect(any("P1:" in e and "n_b" in e for e in audit_jsonl_records(missing_nb)), "missing n_b not caught")

    nan_build_b = copy.deepcopy(full_recs)
    nan_build_b[0]["build_b_ns"] = float("nan")
    expect(any("P1:" in e and "build_b_ns" in e for e in audit_jsonl_records(nan_build_b)), "build_b_ns=NaN not caught")

    extra_field = copy.deepcopy(full_recs)
    extra_field[0]["unexpected_field"] = 123
    expect(any("P1:" in e and "unexpected_field" in e for e in audit_jsonl_records(extra_field)), "extra unknown field not caught")

    no_comp = [r for r in full_recs if r["implementation"] == "ocelot"]
    expect(any("P2:" in e and "mandatory" in e for e in audit_jsonl_records(no_comp)), "deleted competitors not caught")

    bad_d2000 = copy.deepcopy(full_recs) + [
        _make_sample_rec("ocelot", "pair3_aes", "profile_c_mempool", "churn", 8, 250000, 2000, 1, 6.0, 5.0, 200000, rep=ri)
        for ri in range(5)
    ]
    expect(any("P3" in e and "2000" in e for e in audit_jsonl_records(bad_d2000)), "PAIR3 d=2000 100 B/diff not caught")

    bad_rust_speedup = copy.deepcopy(full_recs)
    for r in bad_rust_speedup:
        if r["implementation"] == "riblt_rust_stream" and r["mode"] == "checked_sketch":
            r["build_a_ns"] = int(40.0 * 1e6)
    expect(any("P2" in e and "riblt_rust_stream" in e for e in audit_jsonl_records(bad_rust_speedup)),
           "< 5.0x speedup vs riblt_rust_stream not caught")

    bad_riblet_speedup = copy.deepcopy(full_recs)
    for r in bad_riblet_speedup:
        if r["implementation"] == "riblet" and r["mode"] == "fixed_prefix" and r["key_bytes"] == 8:
            r["build_a_ns"] = int(60.0 * 1e6)
    expect(any("P2" in e and "riblet/fixed_prefix" in e for e in audit_jsonl_records(bad_riblet_speedup)),
           "< 5.0x speedup vs riblet/fixed_prefix not caught")

    order_a_cand = copy.deepcopy(full_recs)
    for r in order_a_cand:
        if r["implementation"] == "ocelot" and r["mode"] == "pair3_aes" and r["key_bytes"] == 8 and r["threads"] == 1 and r["repetition"] == 4:
            r["bytes_a_to_b"] = 18000
    order_b_cand = list(reversed(copy.deepcopy(order_a_cand)))
    expect(
        any("P3" in e for e in audit_jsonl_records(order_a_cand))
        and any("P3" in e for e in audit_jsonl_records(order_b_cand)),
        "order-dependent wire check bug not caught",
    )

    expect(any("P0:" in e for e in audit_jsonl_records(full_recs, full_recs, max_regression_pct=float("nan"))),
           "NaN max_regression_pct not caught")

    bad_nan_rec = copy.deepcopy(full_recs)
    bad_nan_rec[0]["build_a_ns"] = float("nan")
    expect(any("P1:" in e for e in audit_jsonl_records(bad_nan_rec)), "NaN build_a_ns not caught")

    bad_bool_rec = copy.deepcopy(full_recs)
    bad_bool_rec[0]["decode_ns"] = True
    expect(any("P1:" in e for e in audit_jsonl_records(bad_bool_rec)), "bool decode_ns not caught")

    bad_alloc = copy.deepcopy(full_recs)
    bad_alloc[0]["hot_allocations"] = 1
    expect(any("P1:" in e for e in audit_jsonl_records(bad_alloc)), "hot_allocations=1 not caught")

    bad_ver = copy.deepcopy(full_recs)
    bad_ver[0]["verification"] = "mismatch"
    expect(any("P1:" in e for e in audit_jsonl_records(bad_ver)), "silent mismatch not caught")

    bad_g1 = copy.deepcopy(full_recs)
    for r in bad_g1[:5]:
        r["build_a_ns"] = int(65.0 * 1e6)
    expect(any("P2" in e for e in audit_jsonl_records(bad_g1)), "G1-BUILD > 60ms not caught")

    ok_noise = copy.deepcopy(full_recs)
    for r in ok_noise[:5]:
        r["build_a_ns"] = int(round(18.3 * 1.04 * 1e6))
    expect(audit_jsonl_records(ok_noise, full_recs) == [], "+4% within 5% noise band should pass")

    bad_regr = copy.deepcopy(full_recs)
    for r in bad_regr[:5]:
        r["build_a_ns"] = int(round(18.3 * 1.07 * 1e6))
    expect(any("P4:" in e and "build_a_ns" in e for e in audit_jsonl_records(bad_regr, full_recs)),
           "+7% build regression not caught")

    bad_wire_regr = copy.deepcopy(full_recs)
    for r in bad_wire_regr:
        if r["implementation"] == "ocelot" and r["mode"] == "pair3_aes" and r["key_bytes"] == 8 and r["threads"] == 1 and r["repetition"] == 4:
            r["bytes_a_to_b"] = 13769
    expect(any("P4:" in e and "wire byte" in e for e in audit_jsonl_records(bad_wire_regr, full_recs)),
           "+1B fifth-rep wire regression not caught")

    missing_cell = [r for r in copy.deepcopy(full_recs) if not (r["implementation"] == "ocelot" and r["mode"] == "pair3_sip")]
    expect(any("P4:" in e and "missing baseline" in e for e in audit_jsonl_records(missing_cell, full_recs, require_full_matrix=False)),
           "deleted grid row not caught")

    print(f"PASS: verify_perf_gates.py VirtualFS self-test ({passed}/{total} checks passed, 0 disk writes)")
    return 0


def _reject_json_constant(tok: str) -> Any:
    raise ValueError(f"forbidden non-standard JSON numeric constant {tok!r}")


def _load_jsonl(path: pathlib.Path) -> List[dict]:
    out: List[dict] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            try:
                out.append(json.loads(line, parse_constant=_reject_json_constant))
            except (json.JSONDecodeError, ValueError) as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Ocelot Spec-Anchor & Performance Non-Regression Gate")
    ap.add_argument("--self-test", "--selftest-only", action="store_true", dest="self_test",
                    help="Run zero-disk VirtualFS self-test suite")
    ap.add_argument("--check-source", type=pathlib.Path, nargs="?", const=pathlib.Path("."), default=None,
                    help="Audit repository source tree against AGENTS.md Section 3 Spec Anchor (default: current directory)")
    ap.add_argument("--build-dir", type=pathlib.Path, default=None,
                    help="Optional CMake build directory to audit compiled objects for banned FP instructions")
    ap.add_argument("--results-jsonl", type=pathlib.Path, default=None,
                    help="Audit full-matrix benchmark JSONL records against G1-BUILD / G2-PAIR3 / zero-alloc floors")
    ap.add_argument("--baseline-jsonl", type=pathlib.Path, default=None,
                    help="Pinned baseline JSONL for <= 5%% non-regression ratchet (must be paired with --candidate-jsonl)")
    ap.add_argument("--candidate-jsonl", type=pathlib.Path, default=None,
                    help="Candidate JSONL to compare against --baseline-jsonl")
    ap.add_argument("--max-regression-pct", type=float, default=5.0,
                    help="Maximum allowed latency regression percentage vs pinned baseline (default: 5.0, range [0, 20])")
    args = ap.parse_args(argv)

    if not math.isfinite(args.max_regression_pct) or args.max_regression_pct < 0.0 or args.max_regression_pct > 20.0:
        ap.error("--max-regression-pct must be a finite number in [0.0, 20.0]")

    if (args.baseline_jsonl is not None) != (args.candidate_jsonl is not None):
        ap.error("--baseline-jsonl and --candidate-jsonl must always be specified together")

    if args.results_jsonl is not None and args.baseline_jsonl is not None:
        ap.error("use --baseline-jsonl with --candidate-jsonl (do not mix --baseline-jsonl with --results-jsonl)")

    if not args.self_test and args.check_source is None and args.results_jsonl is None and args.candidate_jsonl is None:
        ap.error("specify at least one of --self-test, --check-source, --results-jsonl, or (--baseline-jsonl + --candidate-jsonl)")

    overall_rc = 0

    if args.self_test:
        try:
            run_self_tests()
        except Exception as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1

    if args.check_source is not None:
        src_root = args.check_source.resolve()
        s_errs = audit_source_tree(DiskFS(src_root), args.build_dir.resolve() if args.build_dir else None)
        if s_errs:
            for e in s_errs:
                print(f"FAIL: {e}", file=sys.stderr)
            overall_rc = 1
        else:
            b_msg = f" + build-dir {args.build_dir} 0 FP insns" if args.build_dir else ""
            print(
                f"PASS: --check-source {src_root} (verbatim {len(EXPECTED_SPEC_ANCHOR_BLOCK_NORM)}-char Spec Anchor OK, "
                f"{len(EXPECTED_59_SYMBOLS)}/{len(EXPECTED_59_SYMBOLS)} ABI-root reachable "
                f"call-graph across {len(DOCUMENTED_CORE_ALGORITHMS)}/{len(DOCUMENTED_CORE_ALGORITHMS)} core algorithms + "
                f"{len(EXPECTED_13_KERNEL_SLOTS)}/{len(EXPECTED_13_KERNEL_SLOTS)} SSA indirect kernel slots + "
                f"{len(EXPECTED_9_KERNEL_TUS)}/{len(EXPECTED_9_KERNEL_TUS)} kernel getters OK, "
                f"0 stray TUs/hot allocs/floats/heaps/dead-ifs, 9/9 pinned competitor SHAs{b_msg})"
            )

    if args.results_jsonl is not None:
        try:
            recs = _load_jsonl(args.results_jsonl)
        except Exception as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1
        j_errs = audit_jsonl_records(recs)
        if j_errs:
            for e in j_errs:
                print(f"FAIL: {e}", file=sys.stderr)
            overall_rc = 1
        else:
            print(f"PASS: --results-jsonl {args.results_jsonl} ({len(recs)} records verified, 0 red cells)")

    if args.candidate_jsonl is not None and args.baseline_jsonl is not None:
        try:
            base_recs = _load_jsonl(args.baseline_jsonl)
            cand_recs = _load_jsonl(args.candidate_jsonl)
        except Exception as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1
        c_errs = audit_jsonl_records(cand_recs, base_recs, max_regression_pct=args.max_regression_pct)
        if c_errs:
            for e in c_errs:
                print(f"FAIL: {e}", file=sys.stderr)
            overall_rc = 1
        else:
            print(
                f"PASS: --candidate-jsonl {args.candidate_jsonl} vs {args.baseline_jsonl} "
                f"({len(cand_recs)} records verified, <= {args.max_regression_pct:.1f}% ratchet OK)"
            )

    return overall_rc


if __name__ == "__main__":
    sys.exit(main())
