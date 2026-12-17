#!/usr/bin/env python3
"""
Ocelot Machine-Checked Spec-Anchor, Source Hygiene & Performance Non-Regression Gate
Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
SPDX-License-Identifier: BSD-3-Clause

Enforces AGENTS.md Section 3 Mandatory Anti-Regression Rules:
  1. --check-source <dir> [--build-dir <bdir>]:
     - Single flush-left column-0 `### Repo Spec Anchor` heading (0 duplicate, sub-level, or indented headings)
       matching the exact verbatim whitespace-normalized 2,102-character specification (`AGENTS.md:31-35`)
     - Exact 30-symbol OCELOT_1.0 C99 ABI parity (cmake/ocelot.map <-> include/ocelot.h, 0 wildcards)
     - Zero root Rust/Go/Python manifests outside bindings/{rust,go,python}/ (and bench/adapters/)
     - CMakeLists.txt bracket-comment-safe (`#[[...]]`/`#[=[...]=]`) AST & `if/elseif/else/endif` reachability:
       `-fno-exceptions -fno-rtti -fno-lto`, PGO OFF, baseline & ARMv8.0-A `+nocrypto` flags, active per-ISA
       `ocelot_try_add_simd_tu` -> `OCELOT_DISPATCH_DEFS` -> `ocelot_core_obj` wiring, and 0 stray `.cpp` TUs
     - 9/9 OcelotKernelTable slots across all 9 non-empty kernel TUs: every slot must resolve to a local
       function definition, every getter must return `&<table_var>`, and every slot & getter must be
       reachable along live compiled execution paths from the 30 exported OCELOT_1.0 C99 ABI entry points
     - Zero heap allocations, STL dynamic containers, binary heaps, floating-point types/literals/macros/builtins,
       constant-false `#if` or `if / if constexpr` dead blocks, or exceptions/RTTI in src/
     - Zero-disk lowered C++20 `-O0 -fno-inline -g -dA -fverbose-asm -S` control-transfer-only (`call`/`jmp`,
       ignoring `leaq`/`movq` address loads) inter-TU call-graph BFS starting strictly at the 30 unique exact
       exported `OCELOT_1.0` ABI entry points across CMake-registered `OCELOT_CORE_SOURCES`:
         * Zero duplicate `.globl` function definitions across TUs (`S7-ASM`)
         * All 14/14 documented core algorithms defined & reachable via control transfer (`S7-ASM`)
         * All 9/9 `ocelot::OcelotKernelTable` slots invoked via DWARF-typed + dynamic byte-offset SSA indirect
           `call *` inside reachable core functions (`S5-ASM`)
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
       (PAIR3/default <= 16.0 B/diff, SINGLETON <= 22.5 B/diff, zero RTT exemptions, >= 10% PAIR3 win)
     - <= 60.0 ms 1T build floor, >= 5.0x Sender (b+e) speedup for BOTH `pair3_aes` and `pair3_prefix_aes`,
       and >= 5.0x matched-table cell throughput (`cells_generated / sec`) for `pair3_aes` and `singleton_s3_aes`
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
import re
import shutil
import statistics
import subprocess
import sys
from typing import Any, Dict, List, Optional, Protocol, Set, Tuple


EXPECTED_30_SYMBOLS: Tuple[str, ...] = (
    "ocelot_active_isa",
    "ocelot_api_version",
    "ocelot_config_init",
    "ocelot_decoder_diff_counts",
    "ocelot_decoder_extract_diff",
    "ocelot_decoder_ingest_local_batch",
    "ocelot_decoder_ingest_remote_frame",
    "ocelot_decoder_init",
    "ocelot_decoder_reset",
    "ocelot_decoder_step_peel",
    "ocelot_decoder_try_packet0",
    "ocelot_decoder_try_s3_escape",
    "ocelot_decoder_workspace_bytes",
    "ocelot_encoder_add_key",
    "ocelot_encoder_emit_cells",
    "ocelot_encoder_emit_packet0",
    "ocelot_encoder_ingest_batch",
    "ocelot_encoder_ingest_batch_mt",
    "ocelot_encoder_init",
    "ocelot_encoder_merge_partial",
    "ocelot_encoder_remove_key",
    "ocelot_encoder_reset",
    "ocelot_encoder_workspace_bytes",
    "ocelot_frame_bytes_bound",
    "ocelot_pinsketch_workspace_bytes",
    "ocelot_recommended_max_diff",
    "ocelot_status_string",
    "ocelot_wire_header_decode",
    "ocelot_wire_header_encode",
    "ocelot_workspace_alignment",
)

EXPECTED_9_KERNEL_SLOTS: Tuple[str, ...] = (
    "prf_eval_batch",
    "splitmix64_step_batch",
    "gf64_mul_batch",
    "gf64_cube_batch",
    "gf64_artin_schreier_batch",
    "gf64_pinsketch_accum_d32",
    "gf64_mul_scalar_xor_batch",
    "cells_combine_homomorphic",
    "ingest_q24_stream",
)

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
    "### Repo Spec Anchor (Compaction-Proof — Edit Only on Explicit User Instruction)",
    "- **Core Invariants:** BSD-3-Clause C++20 hybrid rateless set reconciliation behind a frozen `30`-symbol `OCELOT_1.0` C99 ABI (`include/ocelot.h`), reconciling unordered `4 B`, `8 B`, `16 B`, and `32 B` key sets with unknown difference `d`: pure-integer monotonic Q24*Q15 clz64 skip sampler (Beta150/120/162) + exact integer telescoping skip sampler (HARMONIC) + `SplitMix64` inner stepping, `SipHash-2-4-128` (`PRF 0`) & 10-round FIPS-197 sequential-chained `AES-128-MMO` (`PRF 1`), heap-free `512`-cell L1D radix-slab builder (`1T` & lock-free `MT`), `GF(2^64)` (`0x1B`) degree-2 3-core / `+8 B` `S_3` Artin-Schreier recovery (`H_AS`), odd-forced modular per-cell checksums + `NextIndex` self-membership purity, `Z/2^128Z` wrapping-addition Verify-Then-Commit (`G_vtc`), and Packet-0 `PinSketch` (`d <= 32`), across 7 ISA families (9 TUs incl. baseline `ARMv8.0-A` NEON, runtime-gated `ARM64_PMULL`, and `WASM_SIMD128`).",
    "- **Banned Regressions:** Zero floating-point wire decisions, zero binary-heap bulk construction, zero `F_2`-XOR-only global checksums, zero weak non-cryptographic default wire PRFs, zero hot-path heap/VM allocations after arena init, zero speculative caller-output mutation on unverified decode, zero `%zmm` or ARM64 Q-register spills in hot loops, zero SVE/Crypto-PMULL64/AESE/SHA3 leaks in baseline `ARMv8.0-A` NEON TUs, zero root Rust/Go/Python package manifests outside `bindings/{rust,go,python}/`, zero exceptions/RTTI/LTO.",
    "- **Primary Floors:** `0` silent false reconciliations across `>= 1,000,000` randomized & crafted adversarial trials; `0` cross-ISA golden-vector mismatches; `9980X` `1T` cold build `<= 60 ms` (`<= 100 ms` hard feasibility cap, `<= 25 ms` stretch) at `N = 1,000,000, d = 1,000` (`>= 5x` matched Go/Rust `RIBLT` cell throughput); serialized wire cost `<= 22.5 B/diff` (`SINGLETON`) / `<= 16.0 B/diff` (`PAIR3`) at `d >= 1,000` (`8 B` keys); exact `30`-symbol `@@OCELOT_1.0` C99 ABI (`scripts/audit_isa.py --hooks-off --require-shared --check-linked-elfs` `exit == 0`).",
)
EXPECTED_SPEC_ANCHOR_BLOCK_NORM: str = " ".join(" ".join(EXPECTED_SPEC_ANCHOR_LINES).split())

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
)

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

VALID_OCELOT_SINGLETON_MODES: Set[str] = {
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
    ("ocelot", "singleton_s3_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1),
    ("ocelot", "singleton_s3_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 8),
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
    ("ocelot", "singleton_s3_aes", "profile_b_nostr", "uniform", 32, 1000000, 1000, 1),
    ("ocelot", "singleton_s3_aes", "profile_b_nostr", "uniform", 32, 1000000, 1000, 8),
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
    elif base in VALID_OCELOT_SINGLETON_MODES:
        is_pair3 = False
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
    clean = strip_comments_and_strings(map_text)
    m = re.search(r"OCELOT_1\.0\s*\{(.*?)\}\s*;", clean, re.DOTALL)
    if not m:
        return [], ["cmake/ocelot.map: missing OCELOT_1.0 { ... }; block"]
    body = m.group(1)
    gm = re.search(r"global\s*:(.*?)local\s*:(.*)", body, re.DOTALL)
    if not gm:
        return [], ["cmake/ocelot.map: missing explicit global: ... local: ... sections"]
    global_sec, local_sec = gm.group(1), gm.group(2)
    if "*" in global_sec or "?" in global_sec:
        errors.append("cmake/ocelot.map: forbidden wildcard in global: export list")
    if "*" not in local_sec:
        errors.append("cmake/ocelot.map: local: section must hide all non-listed symbols via '*;'")
    syms = [tok.strip() for tok in global_sec.split(";") if tok.strip()]
    if len(syms) != len(set(syms)):
        errors.append("cmake/ocelot.map: duplicate symbol in OCELOT_1.0 global list")
    return syms, errors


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


def _split_cmake_tokens(args_str: str) -> List[str]:
    return [
        m.group(0)
        for m in re.finditer(r'"(?:\\.|[^"\\])*"|\[(=*)\[.*?\]\1\]|[()]|[^\s()"#]+', args_str, re.DOTALL)
    ]


_CMAKE_FALSE_LITERALS: Set[str] = {"0", "OFF", "NO", "FALSE", "N", "IGNORE", "NOTFOUND", ""}
_CMAKE_TRUE_LITERALS: Set[str] = {"1", "ON", "YES", "TRUE", "Y"}


def _eval_cmake_const_bool(cond_str: str, cmake_vars: Dict[str, str]) -> Optional[bool]:
    toks = [
        (t[1:-1] if (len(t) >= 2 and t[0] == '"' and t[-1] == '"') else t)
        for t in _split_cmake_tokens(cond_str)
    ]
    if not toks:
        return False

    def eval_slice(ts: List[str]) -> Optional[bool]:
        while len(ts) >= 2 and ts[0] == "(" and ts[-1] == ")":
            d = 0
            balanced = True
            for idx, tk in enumerate(ts):
                if tk == "(":
                    d += 1
                elif tk == ")":
                    d -= 1
                    if d == 0 and idx < len(ts) - 1:
                        balanced = False
                        break
            if balanced and d == 0:
                ts = ts[1:-1]
            else:
                break
        if not ts:
            return False
        d = 0
        for idx, tk in enumerate(ts):
            if tk == "(":
                d += 1
            elif tk == ")":
                d -= 1
            elif d == 0 and tk.upper() == "OR":
                lv = eval_slice(ts[:idx])
                rv = eval_slice(ts[idx + 1 :])
                if lv is True or rv is True:
                    return True
                if lv is False and rv is False:
                    return False
                return None
        d = 0
        for idx, tk in enumerate(ts):
            if tk == "(":
                d += 1
            elif tk == ")":
                d -= 1
            elif d == 0 and tk.upper() == "AND":
                lv = eval_slice(ts[:idx])
                rv = eval_slice(ts[idx + 1 :])
                if lv is False or rv is False:
                    return False
                if lv is True and rv is True:
                    return True
                return None
        if ts[0].upper() == "NOT" and len(ts) >= 2:
            sub = eval_slice(ts[1:])
            return (not sub) if sub is not None else None
        if len(ts) == 1:
            tk = ts[0]
            up = tk.upper()
            if up in _CMAKE_FALSE_LITERALS or up.endswith("-NOTFOUND"):
                return False
            if up in _CMAKE_TRUE_LITERALS or re.fullmatch(r"[1-9]\d*", tk):
                return True
            if tk in cmake_vars:
                vup = cmake_vars[tk].upper()
                if vup in _CMAKE_FALSE_LITERALS or vup.endswith("-NOTFOUND"):
                    return False
                if vup in _CMAKE_TRUE_LITERALS or re.fullmatch(r"[1-9]\d*", cmake_vars[tk]):
                    return True
            return None
        return None

    return eval_slice(toks)


def _is_allowed_simd_guard(isa_suffix: str, guard_conds: List[str], cmake_vars: Dict[str, str]) -> bool:
    for gc in guard_conds:
        if gc.startswith("NEG:"):
            raw = gc[4:].strip()
            if "CMAKE_SYSTEM_PROCESSOR" in raw:
                continue
            return False
        if isa_suffix in ("ssse3", "avx2", "avx2_gfni", "avx512", "avx512_gfni_vaes"):
            if not ("CMAKE_SYSTEM_PROCESSOR" in gc and "x86_64" in gc):
                return False
        elif isa_suffix in ("neon_v80", "neon_pmull"):
            if not ("CMAKE_SYSTEM_PROCESSOR" in gc and ("aarch64" in gc or "arm64" in gc)):
                return False
        elif isa_suffix == "wasm_simd128":
            if "CMAKE_SYSTEM_PROCESSOR" in gc and ("wasm" in gc.lower() or "EMSCRIPTEN" in gc):
                continue
            if gc.strip() == "OCELOT_ENABLE_WASM_SIMD128" and cmake_vars.get("OCELOT_ENABLE_WASM_SIMD128", "").upper() == "ON":
                continue
            return False
        else:
            return False
    return True


def parse_cmake_build_graph(raw_cmake: str, fs: FSView) -> Tuple[List[str], List[str], List[str], Set[str], List[str]]:
    cm_clean, errs = strip_cmake_comments(raw_cmake)
    cmds = _iter_cmake_commands(cm_clean)

    cmake_vars: Dict[str, str] = {}
    if_stack: List[Tuple[bool, bool, List[str]]] = []
    in_macro: Optional[str] = None
    macro_cmds: Dict[str, List[Tuple[str, str]]] = {}

    pgo_default_off = False
    active_flag_text_parts: List[str] = []
    core_candidates: List[str] = []
    scalar_in_core: List[str] = []
    kernel_candidates: List[str] = []
    simd_tu_defs: Dict[str, str] = {}
    has_core_obj_target = False
    has_dispatch_defs_wired = False
    has_lib_obj_targets_wired = False
    neon_v80_seen_clean = False

    def _stack_reachable() -> bool:
        return all(frame[0] for frame in if_stack)

    def _active_guards() -> List[str]:
        out: List[str] = []
        for _, _, chain in if_stack:
            out.extend(chain)
        return out

    for cmd, args in cmds:
        if cmd in ("macro", "function"):
            toks = _split_cmake_tokens(args)
            mname = toks[0].lower() if toks else ""
            in_macro = mname
            macro_cmds[mname] = []
            continue
        if cmd in ("endmacro", "endfunction"):
            in_macro = None
            continue
        if in_macro is not None:
            macro_cmds[in_macro].append((cmd, args))
            continue

        if cmd == "if":
            parent_ok = _stack_reachable()
            ev = _eval_cmake_const_bool(args, cmake_vars)
            reach = parent_ok and (ev is not False)
            if_stack.append((reach, ev is True, [args.strip()]))
            continue
        if cmd == "elseif":
            if not if_stack:
                errs.append("S4: unmatched elseif() in CMakeLists.txt")
                continue
            prev_reach, prev_true, prev_chain = if_stack[-1]
            parent_ok = all(frame[0] for frame in if_stack[:-1])
            ev = _eval_cmake_const_bool(args, cmake_vars)
            neg_prev = [c if c.startswith("NEG:") else f"NEG:{c}" for c in prev_chain]
            reach = parent_ok and (not prev_true) and (ev is not False)
            if_stack[-1] = (reach, prev_true or (ev is True), neg_prev + [args.strip()])
            continue
        if cmd == "else":
            if not if_stack:
                errs.append("S4: unmatched else() in CMakeLists.txt")
                continue
            _, prev_true, prev_chain = if_stack[-1]
            parent_ok = all(frame[0] for frame in if_stack[:-1])
            neg_prev = [c if c.startswith("NEG:") else f"NEG:{c}" for c in prev_chain]
            if_stack[-1] = (parent_ok and (not prev_true), True, neg_prev)
            continue
        if cmd == "endif":
            if not if_stack:
                errs.append("S4: unmatched endif() in CMakeLists.txt")
                continue
            if_stack.pop()
            continue

        is_reach = _stack_reachable()
        toks_raw = _split_cmake_tokens(args)
        toks = [(t[1:-1] if (len(t) >= 2 and t[0] == '"' and t[-1] == '"') else t) for t in toks_raw]

        if cmd == "option" and is_reach and len(toks) >= 2:
            opt_name = toks[0]
            opt_def = toks[2] if len(toks) >= 3 else "OFF"
            cmake_vars[opt_name] = opt_def
            if opt_name == "OCELOT_ENABLE_PGO" and opt_def.upper() == "OFF" and len(if_stack) == 0:
                pgo_default_off = True

        if is_reach:
            active_flag_text_parts.append(args)

        if cmd == "set" and toks and toks[0] == "OCELOT_CORE_SOURCES":
            if not is_reach or len(if_stack) != 0:
                errs.append("S4: set(OCELOT_CORE_SOURCES ...) must be unconditionally active at top level in CMakeLists.txt")
            else:
                for p in toks[1:]:
                    if re.fullmatch(r"src/core/[A-Za-z0-9_]+\.cpp", p):
                        core_candidates.append(p)
                    elif re.fullmatch(r"src/kernels/[A-Za-z0-9_]+\.cpp", p):
                        kernel_candidates.append(p)
                        scalar_in_core.append(p)
                    else:
                        errs.append(f"S4: invalid or non-canonical source entry {p!r} in OCELOT_CORE_SOURCES")
        elif cmd == "set" and is_reach and len(toks) == 2 and re.fullmatch(r"[A-Za-z_]\w*", toks[0]):
            cmake_vars[toks[0]] = toks[1]

        if cmd == "foreach" and len(toks) >= 4 and toks[0] == "_opt_core" and toks[1].upper() == "IN" and toks[2].upper() == "ITEMS":
            if not is_reach or len(if_stack) != 0:
                errs.append("S4: foreach(_opt_core IN ITEMS ...) must be unconditionally active at top level in CMakeLists.txt")
            else:
                for p in toks[3:]:
                    if p.startswith("src/core/") and p.endswith(".cpp"):
                        core_candidates.append(p)

        if cmd == "add_library" and len(toks) >= 3 and toks[0] == "ocelot_core_obj":
            if is_reach and len(if_stack) == 0 and "OBJECT" in toks[1:] and "${OCELOT_CORE_SOURCES}" in args:
                has_core_obj_target = True

        if cmd == "add_library" and len(toks) >= 3 and toks[0] == "ocelot":
            if is_reach and len(if_stack) == 0 and "${OCELOT_OBJ_TARGETS}" in args:
                has_lib_obj_targets_wired = True

        if cmd == "target_compile_definitions" and len(toks) >= 3 and toks[0] == "ocelot_core_obj":
            guards = _active_guards()
            allowed_def_guard = (len(guards) == 0) or (len(guards) == 1 and guards[0].strip() == "OCELOT_DISPATCH_DEFS")
            if is_reach and allowed_def_guard and "${OCELOT_DISPATCH_DEFS}" in args:
                has_dispatch_defs_wired = True

        if cmd == "ocelot_try_add_simd_tu":
            if len(toks) < 3:
                errs.append(f"S4: malformed ocelot_try_add_simd_tu({args!r}) in CMakeLists.txt")
                continue
            tgt_name, src_rel, def_name = toks[0], toks[1], toks[2]
            isa_sfx = src_rel.rsplit("ocelot_kernels_", 1)[1].removesuffix(".cpp") if "ocelot_kernels_" in src_rel else ""
            guards = _active_guards()
            if (not is_reach) or (not _is_allowed_simd_guard(isa_sfx, guards, cmake_vars)):
                errs.append(
                    f"S4: SIMD kernel TU {src_rel!r} ({tgt_name}) is disabled or guarded by disallowed CMake condition {guards}"
                )
                continue
            expected_def = f"OCELOT_HAS_KERNEL_{isa_sfx.upper()}"
            if def_name != expected_def:
                errs.append(
                    f"S4: SIMD kernel TU {src_rel!r} detached from expected dispatch macro {expected_def!r} (got {def_name!r})"
                )
                continue
            if tgt_name == "ocelot_k_neon_v80" or isa_sfx == "neon_v80":
                rest_flags = " ".join(toks[3:])
                if "+crypto" not in rest_flags and "+nocrypto" in rest_flags:
                    neon_v80_seen_clean = True
            kernel_candidates.append(src_rel)
            simd_tu_defs[src_rel] = def_name
            mbody_cur = macro_cmds.get("ocelot_try_add_simd_tu", [])
            if any(c == "list" and "APPEND" in a and "OCELOT_DISPATCH_DEFS" in a and "_def_name}=1" in a for c, a in mbody_cur):
                prev_defs = cmake_vars.get("OCELOT_DISPATCH_DEFS", "")
                cmake_vars["OCELOT_DISPATCH_DEFS"] = f"{prev_defs};{def_name}=1" if prev_defs else f"{def_name}=1"

    if if_stack:
        errs.append("S4: unclosed if() block in CMakeLists.txt")

    if not pgo_default_off:
        errs.append("S4: CMakeLists.txt must default OCELOT_ENABLE_PGO to OFF at top level")

    active_flags_blob = "\n".join(active_flag_text_parts)
    for req_flag in ("-fno-exceptions", "-fno-rtti", "-fno-lto", "-mno-sse2", "-mno-avx", "-mno-avx512f"):
        if req_flag not in active_flags_blob:
            errs.append(f"S4: CMakeLists.txt missing required active isolation flag {req_flag!r}")

    if not neon_v80_seen_clean:
        errs.append("S4: ocelot_k_neon_v80 must be active with +nocrypto and must not enable +crypto")

    mbody = macro_cmds.get("ocelot_try_add_simd_tu")
    macro_wiring_ok = False
    if mbody is None:
        errs.append("S4: CMakeLists.txt missing macro(ocelot_try_add_simd_tu ...)")
    else:
        m_has_obj = any(c == "add_library" and "OBJECT" in a and "_src_rel}" in a for c, a in mbody)
        m_has_obj_list = any(c == "list" and "APPEND" in a and "OCELOT_OBJ_TARGETS" in a and "$<TARGET_OBJECTS:" in a for c, a in mbody)
        m_has_def_list = any(c == "list" and "APPEND" in a and "OCELOT_DISPATCH_DEFS" in a and "_def_name}=1" in a for c, a in mbody)
        if not (m_has_obj and m_has_obj_list and m_has_def_list):
            errs.append(
                "S4: macro(ocelot_try_add_simd_tu) must compile OBJECT library, append $<TARGET_OBJECTS:...>, and append ${_def_name}=1 to OCELOT_DISPATCH_DEFS"
            )
        else:
            macro_wiring_ok = True

    if not has_core_obj_target:
        errs.append("S4: CMakeLists.txt missing top-level add_library(ocelot_core_obj OBJECT ${OCELOT_CORE_SOURCES})")
    if not has_dispatch_defs_wired:
        errs.append("S4: CMakeLists.txt missing active target_compile_definitions(ocelot_core_obj ... ${OCELOT_DISPATCH_DEFS})")
    if not has_lib_obj_targets_wired:
        errs.append("S4: CMakeLists.txt missing top-level add_library(ocelot ... ${OCELOT_OBJ_TARGETS})")

    reg_core = [p for p in dict.fromkeys(core_candidates) if fs.exists(p)]
    reg_scalar_core = [p for p in dict.fromkeys(scalar_in_core) if fs.exists(p)]
    reg_kernels = [p for p in dict.fromkeys(kernel_candidates) if fs.exists(p)]

    active_defs: Set[str] = set()
    if macro_wiring_ok and has_core_obj_target and has_dispatch_defs_wired and has_lib_obj_targets_wired:
        for ksrc, dname in simd_tu_defs.items():
            if fs.exists(ksrc):
                active_defs.add(dname)

    return reg_core, reg_scalar_core, reg_kernels, active_defs, errs


def expand_local_kernel_includes(fs: FSView, ktu_path: str, raw_code: str) -> str:
    parent = str(pathlib.PurePosixPath(ktu_path).parent)
    out_lines: List[str] = []
    for line in raw_code.splitlines():
        m = re.match(r'^\s*#\s*include\s*"([^"]+)"', line)
        if m:
            inc_rel = f"{parent}/{m.group(1)}"
            if fs.exists(inc_rel):
                out_lines.append(fs.read_text(inc_rel))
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
_ASM_MEM_LOAD_ARROW_RE = re.compile(
    r"^\s*movq\s+(-?\d*)\(%[a-z0-9]+\),\s*%[a-z0-9]+\s*#\s*([A-Za-z_][A-Za-z0-9_.]*(?:\(D\))?)->([A-Za-z_]\w*),\s*([A-Za-z0-9_.]+)"
)
_ASM_VAR_LOAD_COPY_RE = re.compile(r"#\s*([A-Za-z_]\w*),\s*([A-Za-z_][A-Za-z0-9_.]*)\s*$")
_ASM_INDIRECT_CALL_SSA_RE = re.compile(r"^\s*callq?\s+\*[^\n#]*#\s*([A-Za-z0-9_.]+)")


def _parse_dwarf_types_and_lfb_vars(
    asm: str,
) -> Tuple[Set[int], Dict[int, Tuple[Dict[Tuple[str, int], Optional[int]], Dict[str, int]]], Dict[str, Dict[str, Optional[int]]]]:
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
        m_ab = re.match(r"^\.uleb128\s+(0x[0-9a-fA-F]+|\d+)\s*#\s*\(abbrev code\)", s)
        if m_ab:
            cur_ab = int(m_ab.group(1), 0)
            continue
        if cur_ab is not None and "# DW_children_" in s:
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
            r"^\.uleb128\s+(0x[0-9a-fA-F]+|\d+)\s*#\s*\(DIE\s*\((0x[0-9a-fA-F]+)\)\s*(DW_TAG_[A-Za-z0-9_]+)\)",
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
        if s.startswith(".byte") and re.match(r"^\.byte\s+0\b", s) and "# DW_AT_" not in s:
            if stack:
                stack.pop()
            cur_id = stack[-1] if stack else None
            continue
        if cur_id is None:
            continue
        if "# DW_AT_name" in s:
            m_inline = re.search(r'#\s*DW_AT_name:\s*"([^"]*)"', s)
            if m_inline:
                dies[cur_id]["attrs"]["name"] = m_inline.group(1)
            else:
                m_asc = re.match(r'^\.(?:ascii|string|asciz)\s+"([^"\\]*(?:\\.[^"\\]*)*)"', s)
                if m_asc:
                    dies[cur_id]["attrs"]["name"] = m_asc.group(1).replace("\\0", "")
                else:
                    m_ref = re.match(r"^\.long\s+(\.LASF\d+)\b", s)
                    if m_ref and m_ref.group(1) in lasf:
                        dies[cur_id]["attrs"]["name"] = lasf[m_ref.group(1)]
        elif "# DW_AT_type" in s:
            m_t = re.match(r"^\.(?:long|value|byte|quad)\s+(0x[0-9a-fA-F]+|\d+)\b", s)
            if m_t:
                dies[cur_id]["attrs"]["type"] = int(m_t.group(1), 0)
        elif "# DW_AT_data_member_location" in s:
            m_loc = re.match(r"^\.(?:byte|value|long|quad|uleb128)\s+(0x[0-9a-fA-F]+|\d+)\b", s)
            if m_loc:
                dies[cur_id]["attrs"]["loc"] = int(m_loc.group(1), 0)
            else:
                m_imp = re.search(r"#\s*DW_AT_data_member_location\s*\((0x[0-9a-fA-F]+|\d+)\)", s)
                if m_imp:
                    dies[cur_id]["attrs"]["loc"] = int(m_imp.group(1), 0)
        elif "# DW_AT_low_pc" in s:
            m_pc = re.match(r"^\.quad\s+(\.LFB\d+)\b", s)
            if m_pc:
                dies[cur_id]["attrs"]["low_pc"] = m_pc.group(1)
        elif "# DW_AT_abstract_origin" in s or "# DW_AT_specification" in s:
            m_ao = re.match(r"^\.long\s+(0x[0-9a-fA-F]+|\d+)\b", s)
            if m_ao:
                dies[cur_id]["attrs"]["origin"] = int(m_ao.group(1), 0)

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
                tid = d["attrs"].get("type")
            else:
                return None
        return None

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

    true_kt_dies: Set[int] = set()
    struct_members: Dict[int, Tuple[Dict[Tuple[str, int], Optional[int]], Dict[str, int]]] = {}
    for did, d in dies.items():
        if d["tag"] in ("DW_TAG_structure_type", "DW_TAG_class_type"):
            mems: Dict[Tuple[str, int], Optional[int]] = {}
            slot_locs: Dict[str, int] = {}
            for cid in d["children"]:
                cd = dies[cid]
                if cd["tag"] == "DW_TAG_member":
                    mname = get_die_name(cid)
                    mloc = int(cd["attrs"].get("loc", 0))
                    mtype = get_die_type(cid)
                    if mname is not None:
                        mems[(mname, mloc)] = unwrap_to_struct(mtype)
                        slot_locs[mname] = mloc
            struct_members[did] = (mems, slot_locs)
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


def _lower_tu_call_structure(
    cxx: str,
    bundled_cpp: str,
    extra_flags: Tuple[str, ...],
    expected_slot_offsets: Dict[str, int],
) -> Tuple[int, str, Set[str], Set[str], Dict[str, Tuple[Set[str], Set[str]]]]:
    slot_sig = ",".join(f"{k}:{v}" for k, v in sorted(expected_slot_offsets.items()))
    key_material = f"{cxx}\0{' '.join(extra_flags)}\0{slot_sig}\0{bundled_cpp}"
    digest = hashlib.sha256(key_material.encode("utf-8")).hexdigest()
    cached = _PARSED_TU_ASM_CACHE.get(digest)
    if cached is not None:
        return cached

    cmd = [
        cxx, "-x", "c++", "-std=c++20", "-O0", "-fno-inline",
        "-fno-exceptions", "-fno-rtti", "-g", "-dA", "-fverbose-asm",
        *extra_flags, "-S", "-", "-o", "-",
    ]
    r = subprocess.run(cmd, input=bundled_cpp, capture_output=True, text=True)
    if r.returncode != 0:
        res = (r.returncode, r.stderr.strip()[:240], set(), set(), {})
        _PARSED_TU_ASM_CACHE[digest] = res
        return res

    asm = r.stdout
    globs = set(re.findall(r"^\s*\.globl\s+([A-Za-z0-9_.$]+)", asm, re.M))
    fn_syms = set(re.findall(r"^\s*\.type\s+([A-Za-z0-9_.$]+),\s*@function", asm, re.M))
    global_fns = globs & fn_syms

    true_kt_dies, struct_members, lfb_vars = _parse_dwarf_types_and_lfb_vars(asm)
    valid_kt_dies: Set[int] = set()
    if expected_slot_offsets:
        for kdid in true_kt_dies:
            _, slocs = struct_members.get(kdid, ({}, {}))
            if all(slocs.get(sl) == off for sl, off in expected_slot_offsets.items()):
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
            m_arr = _ASM_MEM_LOAD_ARROW_RE.match(ln)
            if m_arr:
                disp_s, base_tok, field_name, dst_ssa = m_arr.groups()
                disp = int(disp_s) if disp_s else 0
                base_sd = _resolve_ssa_base_struct(base_tok, vmap, ssa_struct_map)
                if base_sd is not None and base_sd in struct_members:
                    mems, _ = struct_members[base_sd]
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
            m_cp = _ASM_VAR_LOAD_COPY_RE.search(ln)
            if m_cp:
                src_v, dst_s = m_cp.groups()
                if src_v in vmap and vmap[src_v] is not None:
                    ssa_struct_map[dst_s] = int(vmap[src_v])  # type: ignore[arg-type]
            m_ic = _ASM_INDIRECT_CALL_SSA_RE.match(ln)
            if m_ic:
                fssa = m_ic.group(1)
                if fssa in verified_slot_by_ssa:
                    called_slots.add(verified_slot_by_ssa[fssa])

        per_fn[fn] = (d_calls, called_slots)

    res = (0, "", fn_syms, global_fns, per_fn)
    _PARSED_TU_ASM_CACHE[digest] = res
    return res


def _symbol_matches_target_fn(sym: str, fn_name: str) -> bool:
    s = sym[1:] if (sys.platform == "darwin" and sym.startswith("__Z")) else sym
    if s.startswith("_ZZ"):
        return False
    if sym == fn_name or (sys.platform == "darwin" and sym == f"_{fn_name}"):
        return True
    n = len(fn_name)
    m_top = re.match(r"^_ZL?(\d+)", s)
    if m_top and not s.startswith("_ZN"):
        ln = int(m_top.group(1))
        start = m_top.end()
        return ln == n and s[start : start + ln] == fn_name
    if s.startswith("_ZN"):
        pos = 3
        if pos < len(s) and s[pos] == "K":
            pos += 1
        last_ident: Optional[str] = None
        while pos < len(s):
            if s[pos] == "L":
                pos += 1
            m_seg = re.match(r"(\d+)", s[pos:])
            if not m_seg:
                break
            seg_len = int(m_seg.group(1))
            pos += m_seg.end()
            last_ident = s[pos : pos + seg_len]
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
                return last_ident == fn_name
    return False


def verify_lowered_asm_reachability(
    fs: FSView,
    registered_core_cpp_files: List[str],
    registered_scalar_in_core_cpp: List[str],
    active_dispatch_defs: Set[str],
    expected_slot_offsets: Dict[str, int],
) -> List[str]:
    cxx = shutil.which("g++")
    if not cxx:
        return ["S7-ASM: g++ not found on PATH for lowered call-graph & SSA indirect-slot verification"]
    if not registered_core_cpp_files:
        return ["S7-ASM: 0 registered src/core/*.cpp files found in CMakeLists.txt"]

    dispatch_flags: List[str] = [
        "-D__aarch64__=1",
        "-D__wasm32__=1",
        *(f"-D{d}=1" for d in sorted(active_dispatch_defs)),
    ]
    if sys.platform.startswith("linux"):
        dispatch_flags = ["-include", "sys/auxv.h", "-DHWCAP_PMULL=16", "-DHWCAP_AES=8"] + dispatch_flags

    lowered_tus = list(dict.fromkeys([*registered_core_cpp_files, *registered_scalar_in_core_cpp]))

    errs: List[str] = []
    tu_local_defs: Dict[str, Set[str]] = {}
    global_defs_all: Dict[str, List[Tuple[str, str]]] = {}
    tu_per_fn: Dict[Tuple[str, str], Tuple[Set[str], Set[str]]] = {}

    for cpp_rel in lowered_tus:
        bundled = _bundle_fs_tu_in_memory(fs, cpp_rel)
        ef = tuple(dispatch_flags) if cpp_rel.endswith("ocelot_dispatch.cpp") else ()
        rc, err_msg, fn_syms, global_fns, per_fn = _lower_tu_call_structure(
            cxx, bundled, ef, expected_slot_offsets
        )
        if rc != 0:
            errs.append(f"S7-ASM: C++20 lowering failed on {cpp_rel}: {err_msg}")
            continue
        tu_local_defs[cpp_rel] = fn_syms
        for gf in global_fns:
            global_defs_all.setdefault(gf, []).append((cpp_rel, gf))
        for fn, info in per_fn.items():
            tu_per_fn[(cpp_rel, fn)] = info

    if errs:
        return errs

    abi_sym_set = set(EXPECTED_30_SYMBOLS)
    global_defs: Dict[str, Tuple[str, str]] = {}
    for gf, defs in sorted(global_defs_all.items()):
        if len(defs) > 1:
            tus = [t for t, _ in defs]
            kind = "exported OCELOT_1.0 ABI symbol" if gf in abi_sym_set else "global function symbol"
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
            elif tgt in global_defs:
                edges[(tu, fn)].add(global_defs[tgt])
            else:
                ext_node: Node = ("EXT", tgt)
                edges.setdefault(ext_node, set())
                edges[(tu, fn)].add(ext_node)

    roots: List[Node] = []
    for abi_sym in EXPECTED_30_SYMBOLS:
        if abi_sym in global_defs_all and len(global_defs_all[abi_sym]) > 1:
            continue
        if abi_sym in global_defs:
            roots.append(global_defs[abi_sym])
        elif sys.platform == "darwin" and f"_{abi_sym}" in global_defs:
            roots.append(global_defs[f"_{abi_sym}"])
        else:
            errs.append(f"S7-ASM: exported OCELOT_1.0 ABI symbol {abi_sym!r} missing from lowered core TUs")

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
        if not any(_symbol_matches_target_fn(sym, fn_name) for sym in reachable_defined_callees):
            errs.append(
                f"S7-ASM: documented algorithm {fn_name!r} is unreachable from the 30 exported OCELOT_1.0 ABI entry points"
            )

    reachable_slots: Set[str] = set()
    for node in reachable:
        if node[0].startswith("src/core/"):
            reachable_slots |= node_called_slots.get(node, set())
    for sl in EXPECTED_9_KERNEL_SLOTS:
        if sl not in reachable_slots:
            errs.append(
                f"S5-ASM: OcelotKernelTable slot '->{sl}(...)' has 0 reachable typed indirect calls from OCELOT_1.0 ABI entry points"
            )

    dispatch_reachable_callees: Set[str] = set()
    for (tu, fn) in reachable:
        if tu.endswith("ocelot_dispatch.cpp"):
            for (_, callee_sym) in edges.get((tu, fn), ()):
                dispatch_reachable_callees.add(callee_sym)
    for _, getter in EXPECTED_9_KERNEL_TUS:
        if not any(_symbol_matches_target_fn(sym, getter) for sym in dispatch_reachable_callees):
            errs.append(
                f"S5-ASM: kernel getter '{getter}()' is unreachable from OCELOT_1.0 ABI entry points via ocelot_dispatch.cpp"
            )

    return errs


_FP_LITERAL_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b\d+\.\d*(?:[eE][+-]?\d+)?[fFlL]?\b"), "floating-point decimal literal"),
    (re.compile(r"(?<![\w.])\.\d+(?:[eE][+-]?\d+)?[fFlL]?\b"), "floating-point leading-dot literal"),
    (re.compile(r"\b\d+[eE][+-]?\d+[fFlL]?\b"), "floating-point scientific literal"),
    (re.compile(r"\b0[xX][0-9a-fA-F]+\.[0-9a-fA-F]*[pP][+-]?\d+[fFlL]?\b"), "floating-point hex-float literal"),
    (re.compile(r"\b0[xX][0-9a-fA-F]+[pP][+-]?\d+[fFlL]?\b"), "floating-point hex-exponent literal"),
)

_BANNED_X86_FP_MNEMONIC_RE = re.compile(
    r"^(?:v?(?:add|sub|mul|div|sqrt|min|max|rcp|rsqrt|round|fmadd\d*|fmsub\d*|fnmadd\d*|fnmsub\d*)(?:ss|sd|ps|pd)"
    r"|v?(?:u?comi)(?:ss|sd)"
    r"|v?cvt(?:t?s[sd]2si|si2s[sd]|s[sd]2s[sd]|ps2pd|pd2ps|dq2p[sd]|t?p[sd]2dq)"
    r"|fld[a-z0-9]*|fstp?[a-z0-9]*|faddp?|fsubr?p?|fmulp?|fdivr?p?|fsqrt|fchs|fabs|fcom[a-z]*|fild[a-z]*|fistp?[a-z]*)$"
)


def scan_disassembly_for_fp_insns(disasm_text: str, label: str) -> List[str]:
    errs: List[str] = []
    cur_sym = "<unknown>"
    for line in disasm_text.splitlines():
        m_sym = re.match(r"^[0-9a-fA-F]+\s+<([^>]+)>:", line)
        if m_sym:
            cur_sym = m_sym.group(1)
            continue
        m_ins = re.match(r"^\s*[0-9a-fA-F]+:\s+(?:[0-9a-fA-F]{2}\s+)+\s*([a-zA-Z][a-zA-Z0-9_]*)\b", line)
        if m_ins:
            mnem = m_ins.group(1).lower()
            if _BANNED_X86_FP_MNEMONIC_RE.match(mnem):
                errs.append(f"S9: {label} ({cur_sym}): banned floating-point machine instruction {mnem!r}")
                if len(errs) >= 10:
                    break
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
        for so in ("libocelot.so", "libocelot_static.a"):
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


def parse_competitors_lock(lock_txt: str) -> Tuple[Dict[str, str], Dict[str, Set[str]]]:
    revisions: Dict[str, str] = {}
    modes_by_id: Dict[str, Set[str]] = {}
    cur_id: Optional[str] = None
    for raw_line in lock_txt.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[[") and line.endswith("]]"):
            cur_id = None
            continue
        m_id = re.match(r'^id\s*=\s*"([^"]+)"', line)
        if m_id:
            cur_id = m_id.group(1)
            continue
        m_sha = re.match(r'^(?:commit|sha|revision)\s*=\s*"([^"]+)"', line)
        if m_sha and cur_id:
            revisions[cur_id] = m_sha.group(1)
            continue
        m_modes = re.match(r"^modes\s*=\s*\[(.*)\]", line)
        if m_modes and cur_id:
            modes_by_id[cur_id] = set(re.findall(r'"([^"]+)"', m_modes.group(1)))
    return revisions, modes_by_id


def audit_source_tree(fs: FSView, build_dir: Optional[pathlib.Path] = None) -> List[str]:
    errors: List[str] = []

    # S1: Single flush-left column-0 `### Repo Spec Anchor` heading + verbatim 2,102-char block match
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

    # S2: 30-symbol OCELOT_1.0 ABI parity & frozen struct sizes
    # S2: 30-symbol OCELOT_1.0 ABI parity & frozen struct sizes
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
        for struct_name, req_sz in (
            ("ocelot_config_t", 128),
            ("ocelot_wire_header_t", 48),
            ("ocelot_wire_cont_header_t", 16),
        ):
            if not re.search(rf"sizeof\s*\(\s*{struct_name}\s*\)\s*==\s*{req_sz}u?\b", hdr_clean):
                errors.append(f"S2: include/ocelot.h missing compile-time sizeof({struct_name}) == {req_sz} check")

    if sorted(map_syms) != list(EXPECTED_30_SYMBOLS):
        errors.append(
            f"S2: cmake/ocelot.map symbols ({len(map_syms)}) != expected 30 OCELOT_1.0 exports "
            f"(diff={sorted(set(map_syms) ^ set(EXPECTED_30_SYMBOLS))})"
        )
    if sorted(hdr_syms) != list(EXPECTED_30_SYMBOLS):
        errors.append(
            f"S2: include/ocelot.h OCELOT_API symbols ({len(hdr_syms)}) != expected 30 OCELOT_1.0 exports "
            f"(diff={sorted(set(hdr_syms) ^ set(EXPECTED_30_SYMBOLS))})"
        )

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

    # S4: CMakeLists.txt bracket-comment-safe AST, PGO OFF, ARMv8.0-A +nocrypto, active SIMD dispatch defines, and 0 stray .cpp TUs
    registered_core_cpp: List[str] = []
    registered_scalar_in_core_cpp: List[str] = []
    registered_kernel_cpp: List[str] = []
    active_dispatch_defs: Set[str] = set()
    if not fs.exists("CMakeLists.txt"):
        errors.append("S4: missing CMakeLists.txt")
    else:
        (
            registered_core_cpp,
            registered_scalar_in_core_cpp,
            registered_kernel_cpp,
            active_dispatch_defs,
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
        if tuple(slots) != EXPECTED_9_KERNEL_SLOTS:
            errors.append(f"S5: OcelotKernelTable slots {slots} != expected {list(EXPECTED_9_KERNEL_SLOTS)}")

    dispatch_active = built_active_files.get("src/core/ocelot_dispatch.cpp", "")
    if not dispatch_active:
        errors.append("S5: missing or unbuilt src/core/ocelot_dispatch.cpp")
    _, dispatch_inbody_calls = scan_defs_and_inbody_calls(
        {"dispatch": dispatch_active}, tuple(g for _, g in EXPECTED_9_KERNEL_TUS)
    )

    for ktu, getter in EXPECTED_9_KERNEL_TUS:
        if not fs.exists(ktu) or ktu not in registered_all_cpp:
            errors.append(f"S5: missing or unbuilt isolated SIMD/scalar kernel TU {ktu!r}")
            continue
        tu_active = active_by_file.get(ktu, "")
        expanded_raw = expand_local_kernel_includes(fs, ktu, fs.read_text(ktu))
        exp_pp, _ = strip_disabled_pp_blocks(strip_comments_and_strings(expanded_raw))
        exp_active, _ = strip_dead_runtime_if_blocks(exp_pp)
        for kerr in verify_kernel_tu_initializer(tu_active, exp_active, getter, len(EXPECTED_9_KERNEL_SLOTS)):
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
            slot_offsets,
        )
    )

    if not fs.exists("bench/competitors.lock"):
        errors.append("S8: missing bench/competitors.lock")
    else:
        found_commits, _ = parse_competitors_lock(fs.read_text("bench/competitors.lock"))
        for comp in EXPECTED_9_COMPETITORS:
            sha = found_commits.get(comp, "")
            if not re.fullmatch(r"[0-9a-f]{40}", sha):
                errors.append(f"S8: bench/competitors.lock competitor {comp!r} missing 40-hex SHA (got {sha!r})")
            elif sha != PINNED_COMPETITOR_REVISIONS[comp]:
                errors.append(
                    f"S8: bench/competitors.lock competitor {comp!r} SHA {sha!r} != pinned {PINNED_COMPETITOR_REVISIONS[comp]!r}"
                )
        for ctrl in PINNED_SUITE_CONTROLS:
            if ctrl in found_commits and found_commits[ctrl] != PINNED_COMPETITOR_REVISIONS[ctrl]:
                errors.append(
                    f"S8: bench/competitors.lock control {ctrl!r} revision {found_commits[ctrl]!r} != 'suite-owned'"
                )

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


def _load_default_lock_spec() -> Tuple[Dict[str, str], Dict[str, Set[str]]]:
    repo_lock = pathlib.Path(__file__).resolve().parent.parent / "bench" / "competitors.lock"
    if repo_lock.is_file():
        revs, modes = parse_competitors_lock(repo_lock.read_text(encoding="utf-8"))
        if revs:
            merged_revs = dict(PINNED_COMPETITOR_REVISIONS)
            merged_revs.update(revs)
            merged_modes = {k: set(v) for k, v in PINNED_COMPETITOR_MODES.items()}
            for k, mset in modes.items():
                if mset:
                    merged_modes[k] = mset
            return merged_revs, merged_modes
    return dict(PINNED_COMPETITOR_REVISIONS), {k: set(v) for k, v in PINNED_COMPETITOR_MODES.items()}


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
            if rev != "OCELOT_1.0" and not re.fullmatch(r"[0-9a-f]{40}", rev):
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

    for idx, r in enumerate(records):
        errors.extend(validate_record_schema(r, f"P1: record #{idx}"))
    if baseline_records is not None:
        if not baseline_records:
            errors.append("P4: empty baseline JSONL record list")
        for idx, r in enumerate(baseline_records):
            errors.extend(validate_record_schema(r, f"P4: baseline record #{idx}"))
    if errors:
        return errors

    lock_revs, lock_modes = _load_default_lock_spec()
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
        _, _, is_pair3 = cm_info
        if r["key_bytes"] == 8 and r["d"] >= 1000:
            wire_b = float(r["bytes_a_to_b"] + r["bytes_b_to_a"])
            b_per_d = wire_b / float(r["d"])
            if is_pair3 and b_per_d > 16.0:
                errors.append(
                    f"P3 (G2-PAIR3): ocelot record #{idx} (raw_mode={r['mode']!r}, {_cell_key(r)}) "
                    f"wire={b_per_d:.3f} B/diff > 16.0 B/diff floor"
                )
            elif (not is_pair3) and b_per_d > 22.5:
                errors.append(
                    f"P3 (G2-SINGLETON): ocelot record #{idx} (raw_mode={r['mode']!r}, {_cell_key(r)}, rtt={r['round_trips']}) "
                    f"wire={b_per_d:.3f} B/diff > 22.5 B/diff floor"
                )

    by_group: Dict[FullGroupKey, List[dict]] = {}
    for r in records:
        by_group.setdefault(_full_group_key(r), []).append(r)

    if require_full_matrix:
        for req_gk in MANDATORY_PRIMARY_CELLS:
            if req_gk not in by_group:
                errors.append(f"P2: missing mandatory primary shootout cell {req_gk}")

    core_8b_1t_modes = ("pair3_aes", "pair3_20b_aes", "pair3_prefix_aes", "singleton_s3_aes", "pair3_sip")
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

    for oc_cell_mode in ("pair3_aes", "singleton_s3_aes"):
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

    for gk, grp in sorted(by_group.items()):
        impl, mode, prof, dist, kb, na, d, th = gk
        if impl != "ocelot" or kb != 8 or d < 1000 or not mode.startswith("singleton"):
            continue
        p_match = by_group.get(("ocelot", "pair3_aes", prof, dist, 8, na, d, th))
        if p_match:
            if len(grp) != len(p_match):
                errors.append(
                    f"P3 (G1-REPS): SINGLETON group {gk} has {len(grp)} rep(s) != PAIR3 {len(p_match)} rep(s)"
                )
            p_max_wire = max(float(r["bytes_a_to_b"] + r["bytes_b_to_a"]) for r in p_match)
            s_min_wire = min(float(r["bytes_a_to_b"] + r["bytes_b_to_a"]) for r in grp)
            if p_max_wire > 0.90 * s_min_wire:
                errors.append(
                    f"P3 (G2-PAIR3): PAIR3 wire ({p_max_wire:.0f} B) failed >= 10% byte win vs SINGLETON "
                    f"({s_min_wire:.0f} B) on {(prof, dist, na, d)}"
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
    """Construct a minimal, 100% compilable & ABI-reachable VirtualFS snapshot for 0-disk self-testing."""
    files: Dict[str, str] = {}
    files["AGENTS.md"] = (
        "# Agent Instructions (`catid/ocelot`)\n\n"
        "## 3. Spec Fidelity, Performance Non-Regression & Release Gates\n\n"
        + "\n".join(EXPECTED_SPEC_ANCHOR_LINES)
        + "\n\n### Mandatory Anti-Regression Rules (No Exceptions)\n"
    )
    files["cmake/ocelot.map"] = (
        "OCELOT_1.0 {\n    global:\n"
        + "".join(f"        {s};\n" for s in EXPECTED_30_SYMBOLS)
        + "    local:\n        *;\n};\n"
    )
    files["include/ocelot.h"] = (
        "#ifndef OCELOT_H\n#define OCELOT_H\n"
        "#define OCELOT_API\n"
        '#ifdef __cplusplus\nextern "C" {\n#endif\n'
        "typedef struct { unsigned char _b[128]; } ocelot_config_t;\n"
        "typedef struct { unsigned char _b[48]; } ocelot_wire_header_t;\n"
        "typedef struct { unsigned char _b[16]; } ocelot_wire_cont_header_t;\n"
        "typedef char chk[(sizeof(ocelot_config_t) == 128 && "
        "sizeof(ocelot_wire_header_t) == 48 && sizeof(ocelot_wire_cont_header_t) == 16) ? 1 : -1];\n"
        + "".join(f"OCELOT_API int {s}(int x);\n" for s in EXPECTED_30_SYMBOLS)
        + "#ifdef __cplusplus\n}\n#endif\n#endif\n"
    )

    x86_lines: List[str] = []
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
        'option(OCELOT_ENABLE_PGO "Enable PGO (OFF by default)" OFF)\n'
        "set(FLAGS -fno-exceptions -fno-rtti -fno-lto -mno-sse2 -mno-avx -mno-avx512f)\n"
        "set(OCELOT_CORE_SOURCES\n"
        "    src/core/ocelot_dispatch.cpp\n"
        "    src/core/ocelot_engine.cpp\n"
        "    src/kernels/ocelot_kernels_scalar.cpp\n"
        ")\n"
        "add_library(ocelot_core_obj OBJECT ${OCELOT_CORE_SOURCES})\n"
        "set(OCELOT_OBJ_TARGETS $<TARGET_OBJECTS:ocelot_core_obj>)\n"
        'set(OCELOT_DISPATCH_DEFS "")\n'
        "macro(ocelot_try_add_simd_tu _name _src_rel _def_name)\n"
        '    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${_src_rel}")\n'
        '        add_library(${_name} OBJECT "${_src_rel}")\n'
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
    )
    files["src/internal/ocelot_kernels.hpp"] = (
        "#ifndef OCELOT_INTERNAL_KERNELS_HPP\n#define OCELOT_INTERNAL_KERNELS_HPP\n"
        '#include "ocelot.h"\n'
        "namespace ocelot {\n"
        "struct OcelotKernelTable {\n"
        "    int isa_id;\n"
        "    const char* isa_name;\n"
        + "".join(f"    void (*{sl})(int);\n" for sl in EXPECTED_9_KERNEL_SLOTS)
        + "};\n"
        "const OcelotKernelTable* ocelot_resolve_kernels(int sel) noexcept;\n"
        "}\n#endif\n"
    )
    for ktu, getter in EXPECTED_9_KERNEL_TUS:
        stub_fns = "\n".join(f"static void impl_{sl}(int x) {{ (void)x; }}" for sl in EXPECTED_9_KERNEL_SLOTS)
        init_list = ", ".join(["1", '"isa"', *(f"&impl_{sl}" for sl in EXPECTED_9_KERNEL_SLOTS)])
        files[ktu] = (
            '#include "internal/ocelot_kernels.hpp"\n'
            "namespace ocelot {\n"
            f"{stub_fns}\n"
            f"static const OcelotKernelTable kTbl = {{ {init_list} }};\n"
            f"const OcelotKernelTable* {getter}() noexcept {{ return &kTbl; }}\n"
            "}\n"
        )

    getter_decls = "\n".join(f"const OcelotKernelTable* {g}() noexcept;" for _, g in EXPECTED_9_KERNEL_TUS)
    getter_calls_lines: List[str] = ["    if (sel == 0) return ocelot_get_kernels_scalar();"]
    for i, (ktu, g) in enumerate(EXPECTED_9_KERNEL_TUS[1:], 1):
        base_id = ktu.rsplit("ocelot_kernels_", 1)[1].removesuffix(".cpp")
        getter_calls_lines.append(
            f"#if defined(OCELOT_HAS_KERNEL_{base_id.upper()})\n    if (sel == {i}) return {g}();\n#endif"
        )
    files["src/core/ocelot_dispatch.cpp"] = (
        '#include "internal/ocelot_kernels.hpp"\n'
        "namespace ocelot {\n"
        f"{getter_decls}\n"
        "const OcelotKernelTable* ocelot_resolve_kernels(int sel) noexcept {\n"
        + "\n".join(getter_calls_lines)
        + "\n    return ocelot_get_kernels_scalar();\n"
        "}\n"
        "}\n"
    )

    alg_defs = "\n".join(f"static int {fn}(int v) {{ return v; }}" for fn in DOCUMENTED_CORE_ALGORITHMS)
    alg_calls_no_batch = "\n".join(
        f"    if (!{fn}(1)) acc += ocelot::{fn}(2);"
        for fn in DOCUMENTED_CORE_ALGORITHMS
        if fn != "gf64_batch_inv"
    )
    slot_calls = "\n".join(f"    kt->{sl}(0);" for sl in EXPECTED_9_KERNEL_SLOTS)
    abi_defs = [
        'extern "C" int ocelot_active_isa(int x) { '
        "const ocelot::OcelotKernelTable* kt = ocelot::ocelot_resolve_kernels(x); "
        "return ocelot::run_core(kt); }",
        *(
            f'extern "C" int {sym}(int x) {{ return x + 1; }}'
            for sym in EXPECTED_30_SYMBOLS
            if sym != "ocelot_active_isa"
        ),
    ]
    files["src/core/ocelot_engine.cpp"] = (
        '#include "internal/ocelot_kernels.hpp"\n'
        "namespace ocelot {\n"
        f"{alg_defs}\n"
        "static int try_peel_pair3_batch(int x) {\n"
        "    return gf64_batch_inv(x) + ocelot::gf64_batch_inv(x + 1);\n"
        "}\n"
        "int run_core(const OcelotKernelTable* kt) {\n"
        "    int acc = 0;\n"
        f"{alg_calls_no_batch}\n"
        "    acc += try_peel_pair3_batch(1);\n"
        f"{slot_calls}\n"
        "    return acc;\n"
        "}\n"
        "}\n"
        + "\n".join(abi_defs)
        + "\n"
    )

    lock_blocks: List[str] = []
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

    # 2..22. Verbatim Spec Anchor mutations + [R4/R5 P2] duplicate/sub-level/3-space-indented Repo Spec Anchor headings!
    for old_sub, new_sub, label in (
        ("### Repo Spec Anchor", "### Removed Heading", "missing Spec Anchor heading"),
        ("### Repo Spec Anchor", "   ### Repo Spec Anchor", "3-space-indented primary Spec Anchor heading"),
        ("pure-integer monotonic Q24*Q15 clz64 skip sampler (Beta150/120/162)", "REMOVED", "missing Q24*Q15 sampler"),
        ("exact integer telescoping skip sampler (HARMONIC)", "REMOVED", "missing HARMONIC sampler"),
        ("`0` cross-ISA golden-vector mismatches", "REMOVED", "missing 0 cross-ISA floor"),
        ("N = 1,000,000", "N = 1,000", "mutated N = 1,000,000 -> N = 1,000"),
        ("10-round FIPS-197 sequential-chained", "6-round", "mutated 10-round FIPS-197 -> 6-round"),
        ("(`1T` & lock-free `MT`)", "(`1T`)", "deleted lock-free MT requirement"),
        ("reconciling unordered `4 B`, `8 B`, `16 B`, and `32 B` key sets with unknown difference `d`",
         "reconciling `8 B` key sets", "deleted key-width / unknown-difference clause"),
        ("frozen `30`-symbol `OCELOT_1.0` C99 ABI", "REMOVED", "missing 30-symbol ABI"),
        ("`GF(2^64)` (`0x1B`)", "REMOVED", "missing GF(2^64) 0x1B"),
        ("`Z/2^128Z` wrapping-addition Verify-Then-Commit (`G_vtc`)", "REMOVED", "missing G_vtc"),
        ("baseline `ARMv8.0-A` NEON", "REMOVED", "missing ARMv8.0-A"),
        ("<= 60 ms", "<= 90 ms", "weakened 60 ms floor"),
        ("<= 16.0 B/diff", "<= 18.0 B/diff", "weakened 16.0 B/diff floor"),
        ("`>= 5x` matched Go/Rust `RIBLT` cell throughput", "REMOVED", "missing >= 5x RIBLT floor"),
        ("`0` silent false reconciliations", "REMOVED", "missing 0 silent false reconciliations"),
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
    expect(any("S2:" in e for e in audit_source_tree(mfs)), "29-symbol ocelot.map not caught")

    mfs = clean.clone()
    mfs.files["include/ocelot.h"] = mfs.files["include/ocelot.h"].replace(
        "OCELOT_API int ocelot_workspace_alignment(int x);\n",
        "OCELOT_API int ocelot_workspace_alignment(int x);\nOCELOT_API int ocelot_extra_unmapped(void);\n",
    )
    expect(any("S2:" in e for e in audit_source_tree(mfs)), "31-symbol ocelot.h not caught")

    mfs = clean.clone()
    mfs.files["include/ocelot.h"] = mfs.files["include/ocelot.h"].replace("== 128", "== 64")
    expect(any("S2:" in e for e in audit_source_tree(mfs)), "broken sizeof(ocelot_config_t) not caught")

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

    # 33..45. CMakeLists.txt flags, ARMv8.0-A +crypto leak, [R5 P1] if(FALSE)/if(0)/detached OCELOT_HAS_KERNEL_AVX512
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
        any("S4:" in e and "OCELOT_DISPATCH_DEFS" in e for e in unwired_errs)
        and any("S5-ASM:" in e and "ocelot_get_kernels_avx512" in e for e in unwired_errs),
        f"deleted target_compile_definitions(ocelot_core_obj ... OCELOT_DISPATCH_DEFS) not caught ({unwired_errs})",
    )

    # 46..62. Kernel-table slot, TU, `(nullptr)` slot, `return nullptr;` getter, [R4 P0-14] consteval, AND [R5 P0-14b] Decoy struct spoofing!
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

    # 63..79. Allocations, heaps, floats, objdump FP scan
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
    expect(scan_disassembly_for_fp_insns(fake_disasm_ok, "ok.o") == [], "integer/SIMD disasm triggered false FP error")
    expect(any("S9:" in e and "mulsd" in e for e in scan_disassembly_for_fp_insns(fake_disasm_fp, "bad.o")),
           "mulsd FP instruction in disassembly not caught")

    # 80..98. Dead-guard, `consteval`, [R5 P0-14a] `leaq` address-taking, [R5 P0-14c] `#[[...]]` & duplicate ABI roots, AND [R5 P1] `_ocelot_api_version`!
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
            "    return gf64_batch_inv(x) + ocelot::gf64_batch_inv(x + 1);",
            f"    {wrap_open}    return gf64_batch_inv(x) + ocelot::gf64_batch_inv(x + 1);{wrap_close}\n    return 0;",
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
        "    return gf64_batch_inv(x) + ocelot::gf64_batch_inv(x + 1);",
        "    if constexpr (never_batch()) { return gf64_batch_inv(x) + ocelot::gf64_batch_inv(x + 1); }\n    return 0;",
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

    # [Astra R5 P0-14a] Taking function address (`leaq` via `&ocelot::try_peel_pair3_batch`) without `call`/`jmp` MUST fail S7-ASM!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "    acc += try_peel_pair3_batch(1);",
        "    [[maybe_unused]] auto fn_ptr = &ocelot::try_peel_pair3_batch;",
    )
    expect(
        any("S7-ASM:" in e and "gf64_batch_inv" in e for e in audit_source_tree(mfs)),
        "address-taking &ocelot::try_peel_pair3_batch (leaq without call/jmp) not caught by S7-ASM",
    )

    # [Astra R4 P0-14 #1b] Unregistered `src/core/batch_test.cpp`
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "    return gf64_batch_inv(x) + ocelot::gf64_batch_inv(x + 1);",
        "    return x;",
    )
    mfs.files["src/core/batch_test.cpp"] = (
        "namespace ocelot {\n"
        "static int gf64_batch_inv(int v) { return v; }\n"
        "int fake_entry() { return gf64_batch_inv(1); }\n"
        "}\n"
    )
    ub_errs = audit_source_tree(mfs)
    expect(
        any("S4:" in e and "batch_test.cpp" in e for e in ub_errs)
        and any("S7:" in e and "gf64_batch_inv" in e for e in ub_errs)
        and any("S7-ASM:" in e and "gf64_batch_inv" in e for e in ub_errs),
        f"unbuilt src/core/batch_test.cpp caller spoof not caught ({ub_errs})",
    )

    # [Astra R5 P0-14c] CMake `#[[ src/core/batch_test.cpp ]]` / `#=[=[ ... ]=]` bracket comment + duplicate `ocelot_api_version` ABI root hijack!
    for br_open, br_close in (("#[[", "]]"), ("#[=[", "]=]"), ("#[==[", "]==]")):
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
            "    return gf64_batch_inv(x) + ocelot::gf64_batch_inv(x + 1);",
            "    return x;",
        )
        mfs.files["CMakeLists.txt"] = mfs.files["CMakeLists.txt"].replace(
            "    src/core/ocelot_engine.cpp\n",
            f"    src/core/ocelot_engine.cpp\n    {br_open}\n    src/core/batch_test.cpp\n    {br_close}\n",
        )
        mfs.files["src/core/batch_test.cpp"] = (
            "namespace ocelot { static int gf64_batch_inv(int v) { return v; } }\n"
            'extern "C" int ocelot_api_version(int x) { return ocelot::gf64_batch_inv(x); }\n'
        )
        bc_errs = audit_source_tree(mfs)
        expect(
            any("S4:" in e and "batch_test.cpp" in e for e in bc_errs)
            and any("S7-ASM:" in e and "gf64_batch_inv" in e for e in bc_errs),
            f"CMake bracket comment {br_open}...{br_close} batch_test.cpp spoof not caught ({bc_errs})",
        )

    # [Astra R5 P0-14c] Duplicate definition of an `OCELOT_1.0` ABI root across TWO registered TUs MUST fail S7-ASM!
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

    # [Astra R5 P1] Renaming ELF `ocelot_api_version` definition to `_ocelot_api_version` MUST fail S7-ASM on non-darwin!
    if sys.platform != "darwin":
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
            'extern "C" int ocelot_api_version(int x)',
            'extern "C" int _ocelot_api_version(int x)',
        )
        expect(
            any("S7-ASM:" in e and "ocelot_api_version" in e for e in audit_source_tree(mfs)),
            "ELF _ocelot_api_version prefix spoof accepted as ocelot_api_version ABI root",
        )

    for block_decl in ("void gf64_batch_inv();", "int* gf64_batch_inv(int v);"):
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
            "    return gf64_batch_inv(x) + ocelot::gf64_batch_inv(x + 1);",
            f"    {block_decl}\n    return 0;",
        )
        b_errs = audit_source_tree(mfs)
        expect(
            any("S7:" in e and "gf64_batch_inv" in e for e in b_errs)
            and any("S7-ASM:" in e and "gf64_batch_inv" in e for e in b_errs),
            f"block-scope declaration {block_decl!r} not caught",
        )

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

    # 99..160+. Performance, Canonical All-Mode Rep Parity, Pinned Revision, Zero silent_mismatch Padding, & 7-Stage Ratchet self-tests ([Astra R1..R5])
    full_recs = _make_full_matrix_sample()
    expect(audit_jsonl_records(full_recs, full_recs) == [], f"clean canonical full-matrix JSONL failed: {audit_jsonl_records(full_recs, full_recs)}")

    # [Astra R5 P0-13a] Truncating non-`pair3_aes` Ocelot modes (`singleton_s3_aes`, `pair3_prefix_aes`, `pair3_20b_aes`, `pair3_sip`) `5 -> 1` or `5 -> 3` MUST FAIL BOTH modes!
    for trunc_mode in ("singleton_s3_aes", "pair3_prefix_aes", "pair3_20b_aes", "pair3_sip"):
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

    # [Astra R5 P0-13b] Substituting fabricated `revision="b"*40` (`170 ms`) on Go reps `2..4` (or all 5 reps!) MUST FAIL BOTH modes!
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

    # [Astra R5 P1] Appending two `silent_mismatch` competitor records to single-rep `riblt_go/streaming` (`1 -> 3`) MUST FAIL BOTH modes!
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

    # [Astra R4 P0-13] 5 slow Go reps (`70 ms`, `< 5.0x`) diluted with +1 (`rep=5`) OR +6 (`rep=5..10`) fast `170 ms` Go reps MUST FAIL BOTH modes!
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

    sing_2rtt_100 = copy.deepcopy(full_recs)
    for r in sing_2rtt_100:
        if r["implementation"] == "ocelot" and r["mode"] == "singleton_s3_aes" and r["key_bytes"] == 8 and r["threads"] == 1:
            r["bytes_a_to_b"] = 100000
            r["round_trips"] = 2
    expect(any("P3 (G2-SINGLETON):" in e for e in audit_jsonl_records(sing_2rtt_100)),
           "SINGLETON 100 B/diff with round_trips=2 not caught")

    sing_mixed_rtt = copy.deepcopy(full_recs)
    for r in sing_mixed_rtt:
        if r["implementation"] == "ocelot" and r["mode"] == "singleton_s3_aes" and r["key_bytes"] == 8 and r["threads"] == 1:
            if r["repetition"] == 1:
                r["bytes_a_to_b"] = 100000
                r["round_trips"] = 1
            elif r["repetition"] >= 2:
                r["round_trips"] = 2
    expect(any("P3 (G2-SINGLETON):" in e for e in audit_jsonl_records(sing_mixed_rtt)),
           "SINGLETON 100 B/diff 1-RTT mixed with normal 2-RTT record not caught")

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
    ap.add_argument("--check-source", type=pathlib.Path, default=None,
                    help="Audit live repository source tree against AGENTS.md Section 3 Spec Anchor")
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
                f"PASS: --check-source {src_root} (verbatim 2102-char Spec Anchor OK, 30/30 ABI-root reachable "
                f"call-graph across 14/14 core algorithms + 9/9 SSA indirect kernel slots + 9/9 kernel getters OK, "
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
