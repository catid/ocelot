#!/usr/bin/env python3
"""
Ocelot Machine-Checked Spec-Anchor, Source Hygiene & Performance Non-Regression Gate
Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
SPDX-License-Identifier: BSD-3-Clause

Enforces AGENTS.md Section 3 Mandatory Anti-Regression Rules:
  1. --check-source <dir> [--build-dir <bdir>]:
     - Complete AGENTS.md Section 3 Repo Spec Anchor & numerical primary floor integrity
     - Exact 30-symbol OCELOT_1.0 C99 ABI parity (cmake/ocelot.map <-> include/ocelot.h, 0 wildcards)
     - Zero root Rust/Go/Python manifests outside bindings/{rust,go,python}/
     - CMakeLists.txt -fno-exceptions -fno-rtti -fno-lto, PGO OFF, baseline & ARMv8.0-A +nocrypto flags
     - 9/9 OcelotKernelTable slots across all 9 non-empty kernel TUs: every slot must resolve to a local
       function definition, every getter must return &<table_var>, dispatch must wire all 9 getters,
       and src/core/ must invoke all 9 slots actively
     - Zero heap allocations, STL dynamic containers, binary heaps, floating-point types/literals/macros/builtins,
       constant-false `#if` or `if / if constexpr` dead blocks, or exceptions/RTTI in src/
     - >= 1 non-test function definition AND >= 1 active in-body call expression (rejecting block-scope
       function declarations!) for every documented core algorithm
     - Real C++20 compiler preprocessor (`g++ -E` / `clang++ -E`) backstop on live DiskFS trees
     - Optional `--build-dir` `objdump -d` compiled-object audit banning floating-point instructions
     - Immutable 40-hex Git commit SHAs for all 9 external OSS competitors in bench/competitors.lock
  2. --results-jsonl / (--baseline-jsonl + --candidate-jsonl):
     - Full 44-field canonical `bench/common/result.schema.json` validation (`additionalProperties = False`,
       strict ints rejecting bool/float/NaN/Inf, regex & enum validation)
     - Mandatory full-shootout Ocelot & competitor cell coverage (unless require_full_matrix=False in micro-tests)
     - 100% status=="ok", verification=="exact_match", hot_allocations==0 on all Ocelot records (candidate & baseline)
     - Per-record wire floors on every 8 B, d >= 1,000 Ocelot record (PAIR3 <= 16.0 B/diff, SINGLETON <= 22.5 B/diff,
       zero RTT exemptions, zero mixed-RTT group suppression, >= 10% PAIR3 win vs SINGLETON)
     - <= 60.0 ms 1T build floor, >= 5.0x Sender (b+e) speedup for BOTH `pair3_aes` and `pair3_prefix_aes` vs
       Go/Rust/C++ RIBLT sketch baselines, and >= 5.0x matched-table cell throughput (`cells_generated / sec`)
       for `pair3_aes` and `singleton_s3_aes` vs Go/Rust/C++ RIBLT at N=1,000,000, d=1,000
     - Fail-closed <= 5% non-regression ratchet requiring complete bidirectional baseline/candidate cell coverage
  3. --self-test / --selftest-only:
     - Assert-free zero-disk in-memory VirtualFS test suite (works identically under python3 -B and python3 -B -O).
"""

from __future__ import annotations

import argparse
import copy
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

# Complete protected Repo Spec Anchor invariants (Core Invariants + Banned Regressions + Primary Floors)
SPEC_ANCHOR_TOKENS: Tuple[str, ...] = (
    "### Repo Spec Anchor",
    "BSD-3-Clause C++20 hybrid rateless set reconciliation",
    "frozen `30`-symbol `OCELOT_1.0` C99 ABI",
    "pure-integer monotonic Q24*Q15 clz64 skip sampler (Beta150/120/162)",
    "exact integer telescoping skip sampler (HARMONIC)",
    "`SplitMix64` inner stepping",
    "`SipHash-2-4-128` (`PRF 0`)",
    "`AES-128-MMO` (`PRF 1`)",
    "heap-free `512`-cell L1D radix-slab builder",
    "`GF(2^64)` (`0x1B`)",
    "Artin-Schreier recovery (`H_AS`)",
    "odd-forced modular per-cell checksums",
    "`NextIndex` self-membership purity",
    "`Z/2^128Z` wrapping-addition Verify-Then-Commit (`G_vtc`)",
    "Packet-0 `PinSketch` (`d <= 32`)",
    "7 ISA families (9 TUs incl. baseline `ARMv8.0-A` NEON, runtime-gated `ARM64_PMULL`, and `WASM_SIMD128`)",
    "Zero floating-point wire decisions",
    "zero binary-heap bulk construction",
    "zero `F_2`-XOR-only global checksums",
    "zero weak non-cryptographic default wire PRFs",
    "zero hot-path heap/VM allocations after arena init",
    "zero speculative caller-output mutation on unverified decode",
    "zero `%zmm` or ARM64 Q-register spills in hot loops",
    "zero SVE/Crypto-PMULL64/AESE/SHA3 leaks in baseline `ARMv8.0-A` NEON TUs",
    "zero root Rust/Go/Python package manifests outside `bindings/{rust,go,python}/`",
    "zero exceptions/RTTI/LTO",
    "`0` silent false reconciliations across `>= 1,000,000` randomized & crafted adversarial trials",
    "`0` cross-ISA golden-vector mismatches",
    "`9980X` `1T` cold build `<= 60 ms` (`<= 100 ms` hard feasibility cap",
    "`>= 5x` matched Go/Rust `RIBLT` cell throughput",
    "serialized wire cost `<= 22.5 B/diff` (`SINGLETON`) / `<= 16.0 B/diff` (`PAIR3`) at `d >= 1,000` (`8 B` keys)",
    "exact `30`-symbol `@@OCELOT_1.0` C99 ABI",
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
)

# Full-matrix mandatory primary benchmark cells (impl, mode, profile, dist, key_bytes, n_a, d, threads)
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


# ---------------------------------------------------------------------------
# Short-circuiting C/C++ constant integer/boolean expression evaluator
# Evaluates `#if 0 && 1`, `#if 0 && DEFINED_FOO`, `if constexpr (false)`,
# `if (1 == 2)`, etc. Unknown identifiers evaluate to `None`, while `0 && None`
# short-circuits to `0` and `1 || None` short-circuits to `1`.
# ---------------------------------------------------------------------------

_CEX_TOK_RE = re.compile(
    r"\s*(?:(&&|\|\||==|!=|<=|>=|<<|>>)|([()!~+\-*/%&|^<>?:])|(0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*)|([A-Za-z_]\w*)|(.))"
)


class _ConstExprParser:
    def __init__(self, expr: str) -> None:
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
            # Consume optional macro/defined call `defined(X)` or `FOO(a, b)` as unknown (None)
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
        self.take()
        return None


def eval_c_const_bool(expr: str) -> Optional[bool]:
    v = _ConstExprParser(expr.strip()).parse()
    return None if v is None else (v != 0)


def strip_disabled_pp_blocks(clean_code: str) -> Tuple[str, bool]:
    """Strip `#if <const-false> ...` dead preprocessor blocks and report whether any were found."""
    out_lines: List[str] = []
    # Each entry: (branch_active, any_branch_taken_so_far)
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
    """
    Strip dead `if (false) ...` / `if constexpr (false) ...` / `if (0 && 1) ...`
    controlled branches (while keeping any `else` branch!) and report whether any were found.
    """
    found_dead = False
    out: List[str] = []
    pos = 0
    n = len(code)

    while pos < n:
        m = _IF_KW_RE.search(code, pos)
        if not m:
            out.append(code[pos:])
            break
        # Ensure `if` is not `#if` or `elif`
        start = m.start()
        if start > 0 and code[start - 1] == "#":
            out.append(code[pos : m.end()])
            pos = m.end()
            continue

        # Find matching ')' for the condition `(`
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
        ev = eval_c_const_bool(cond_str)
        if ev is not False:
            out.append(code[pos:i])
            pos = i
            continue

        # Constant-false `if` / `if constexpr` detected!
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
            # Single-statement then-branch up to `;`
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

        # If followed by `else`, unwrap the `else` keyword so the live else-branch remains active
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


def expand_local_kernel_includes(fs: FSView, ktu_path: str, raw_code: str) -> str:
    """Inline local `#include "ocelot_*_impl.hpp"` headers from src/kernels/ so TU function defs are visible."""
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
    """Collect every function name that has a `{ ... }` body definition in `active_code`."""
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
        # Must be a direct function symbol `fn` or `&fn` (rejects `(nullptr)`, casts, ternaries, macros/0)
        m_fn = re.fullmatch(r"&?\s*(?:[A-Za-z_]\w*::)*([A-Za-z_]\w*)", fn_expr)
        if not m_fn or m_fn.group(1) in forbidden_slot_idents:
            errs.append(f"OcelotKernelTable slot #{idx} is invalid/null ({fn_expr!r})")
            continue
        fn_ident = m_fn.group(1)
        if fn_ident not in defined_fns:
            errs.append(f"OcelotKernelTable slot #{idx} target {fn_ident!r} has no function body definition in TU")

    # Verify getter exists AND its body actually returns `&<tbl_var>` (never `return nullptr;`)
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
    """
    Distinguish outer-scope function definitions `fn(...) ... {` from genuine in-body call
    expressions `fn(...)` / `ns::fn(...)` occurring inside an executable `{ ... }` function body.
    Rejects BOTH outer prototypes `void fn(...);` AND block-scope declarations `void fn();`!
    """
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
        brace_types: List[str] = []  # "scope" vs "fn"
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
                    # Walk backward across any `ns::` or `::` qualifier before `prev_tok`
                    q = i - 2
                    while q >= 0 and tokens[q] == "::":
                        q -= 1
                        if q >= 0 and re.fullmatch(r"[A-Za-z_]\w*", tokens[q]):
                            q -= 1
                    before_callee = tokens[q] if q >= 0 else None
                    before_before = tokens[q - 1] if q >= 1 else None

                    # Reject block-scope declarations like `void fn();`, `MyType fn(int);`,
                    # `uint64_t* fn();`, `const int& fn();`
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
    """Inspect `objdump -d` disassembly text for banned x86 floating-point arithmetic/conversion mnemonics."""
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


def _run_compiler_preprocessor_backstop(root: pathlib.Path) -> List[str]:
    """Run real `g++ -E -P -std=c++20` over `src/core/*.cpp` to backstop lexical reachability & FP checks."""
    cxx = shutil.which("g++") or shutil.which("clang++-20") or shutil.which("clang++")
    if not cxx:
        return []
    core_dir = root / "src" / "core"
    if not core_dir.is_dir():
        return []
    pp_files: Dict[str, str] = {}
    errs: List[str] = []
    for cpp in sorted(core_dir.glob("*.cpp")):
        rel = cpp.relative_to(root).as_posix()
        cmd = [cxx, "-E", "-P", "-std=c++20", f"-I{root / 'include'}", f"-I{root / 'src'}", str(cpp)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            errs.append(f"S7-PP: compiler preprocessor failed on {rel}: {r.stderr.strip()[:200]}")
            continue
        clean_pp = strip_comments_and_strings(r.stdout)
        active_pp, _ = strip_dead_runtime_if_blocks(clean_pp)
        pp_files[rel] = active_pp

    if errs or not pp_files:
        return errs

    defs_pp, calls_pp = scan_defs_and_inbody_calls(pp_files, DOCUMENTED_CORE_ALGORITHMS)
    for fn_name in DOCUMENTED_CORE_ALGORITHMS:
        if fn_name not in calls_pp:
            errs.append(f"S7-PP: preprocessed src/core/ has 0 active in-body calls to {fn_name!r}")
    return errs


def audit_source_tree(fs: FSView, build_dir: Optional[pathlib.Path] = None) -> List[str]:
    errors: List[str] = []

    # S1: Complete AGENTS.md Repo Spec Anchor & Numerical Primary Floors
    if not fs.exists("AGENTS.md"):
        errors.append("S1: missing AGENTS.md")
    else:
        ag = fs.read_text("AGENTS.md")
        for tok in SPEC_ANCHOR_TOKENS:
            if tok not in ag:
                errors.append(f"S1: AGENTS.md missing protected Spec Anchor invariant {tok!r}")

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

    # S3: Zero root package manifests outside bindings/{rust,go,python}/
    for mf in FORBIDDEN_ROOT_MANIFESTS:
        if fs.exists(mf):
            errors.append(f"S3: forbidden root package manifest {mf!r} (must live strictly under bindings/)")

    for path in fs.list_files():
        base = path.rsplit("/", 1)[-1]
        if base in FORBIDDEN_ROOT_MANIFESTS and not path.startswith(("bindings/rust/", "bindings/go/", "bindings/python/", "bench/adapters/")):
            errors.append(f"S3: package manifest {path!r} outside bindings/{{rust,go,python}}/")

    # S4: CMakeLists.txt flags, PGO OFF by default, and ARMv8.0-A +nocrypto isolation
    if not fs.exists("CMakeLists.txt"):
        errors.append("S4: missing CMakeLists.txt")
    else:
        cm = "\n".join(
            line.split("#", 1)[0]
            for line in fs.read_text("CMakeLists.txt").splitlines()
        )
        if not re.search(r'option\s*\(\s*OCELOT_ENABLE_PGO\s+\"[^\"]*\"\s+OFF\s*\)', cm):
            errors.append("S4: CMakeLists.txt must default OCELOT_ENABLE_PGO to OFF")
        for req_flag in ("-fno-exceptions", "-fno-rtti", "-fno-lto", "-mno-sse2", "-mno-avx", "-mno-avx512f"):
            if req_flag not in cm:
                errors.append(f"S4: CMakeLists.txt missing required isolation flag {req_flag!r}")
        m_v80 = re.search(r"ocelot_try_add_simd_tu\s*\(\s*ocelot_k_neon_v80\b(.*?)\)", cm, re.DOTALL)
        if not m_v80 or "+crypto" in m_v80.group(1):
            errors.append("S4: ocelot_k_neon_v80 must not enable +crypto")

    # Pre-clean all src/ files, rejecting constant-false `#if` and `if / if constexpr` dead blocks
    src_files = [f for f in fs.list_files("src") if f.endswith((".cpp", ".hpp", ".h"))]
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

    # S5: 9/9 OcelotKernelTable slots, 9/9 verified kernel TUs + getters, dispatch wiring, and active core callers
    if not fs.exists("src/internal/ocelot_kernels.hpp"):
        errors.append("S5: missing src/internal/ocelot_kernels.hpp")
        slots: List[str] = []
    else:
        slots = parse_kernel_table_slots(fs.read_text("src/internal/ocelot_kernels.hpp"))
        if tuple(slots) != EXPECTED_9_KERNEL_SLOTS:
            errors.append(f"S5: OcelotKernelTable slots {slots} != expected {list(EXPECTED_9_KERNEL_SLOTS)}")

    dispatch_active = active_by_file.get("src/core/ocelot_dispatch.cpp", "")
    if not dispatch_active:
        errors.append("S5: missing or empty src/core/ocelot_dispatch.cpp")

    for ktu, getter in EXPECTED_9_KERNEL_TUS:
        if not fs.exists(ktu):
            errors.append(f"S5: missing isolated SIMD/scalar kernel TU {ktu!r}")
            continue
        tu_active = active_by_file.get(ktu, "")
        expanded_raw = expand_local_kernel_includes(fs, ktu, fs.read_text(ktu))
        exp_pp, _ = strip_disabled_pp_blocks(strip_comments_and_strings(expanded_raw))
        exp_active, _ = strip_dead_runtime_if_blocks(exp_pp)
        for kerr in verify_kernel_tu_initializer(tu_active, exp_active, getter, len(EXPECTED_9_KERNEL_SLOTS)):
            errors.append(f"S5: {ktu}: {kerr}")
        if dispatch_active and not re.search(rf"\b{re.escape(getter)}\s*\(\s*\)", dispatch_active):
            errors.append(f"S5: src/core/ocelot_dispatch.cpp never calls kernel getter {getter}()")

    core_files = [f for f in src_files if f.startswith("src/core/")]
    if not core_files:
        errors.append("S5: no source files found under src/core/")
    core_active_concat = "\n".join(active_by_file[f] for f in core_files)

    for slot in slots:
        if not re.search(rf"->\s*{re.escape(slot)}\s*\(", core_active_concat):
            errors.append(f"S5: dead kernel-table slot {slot!r} (0 active callers via ->{slot}(...) in src/core/)")

    # S6: Zero heap allocations, STL dynamic containers, binary heaps, floats (types, literals, #define macros, builtins), or exceptions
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
        # Strip ONLY `#include`, `#line`, `#pragma`, `#error`, `#warning` — KEEP `#define` bodies so `#define FP 1.5` is caught!
        keep_defines_sf = re.sub(r"(?m)^\s*#\s*(?:include|line|pragma|error|warning)\b[^\n]*", "", clean_sf)
        no_int_hex = re.sub(r"\b0[xX][0-9a-fA-F]+[uUlL]*\b(?![.pP])", " 0 ", keep_defines_sf)
        for fp_re, fp_desc in _FP_LITERAL_PATTERNS:
            mf = fp_re.search(no_int_hex)
            if mf:
                errors.append(f"S6: {sf}: banned {fp_desc} ({mf.group(0)!r})")

    # S7: >= 1 real function definition AND >= 1 active in-body call expression for every documented core algorithm
    defined_fns, called_fns = scan_defs_and_inbody_calls(active_by_file, DOCUMENTED_CORE_ALGORITHMS)
    for fn_name in DOCUMENTED_CORE_ALGORITHMS:
        if fn_name not in defined_fns:
            errors.append(f"S7: documented algorithm {fn_name!r} has no function body definition in src/")
        if fn_name not in called_fns:
            errors.append(f"S7: documented algorithm {fn_name!r} has no active in-body production caller in src/")

    # S7-PP: Real C++20 compiler-preprocessor backstop when auditing a live DiskFS tree
    if isinstance(fs, DiskFS):
        errors.extend(_run_compiler_preprocessor_backstop(fs.root))

    # S8: bench/competitors.lock 9 pinned OSS competitors with immutable 40-hex commit SHAs
    if not fs.exists("bench/competitors.lock"):
        errors.append("S8: missing bench/competitors.lock")
    else:
        lock_txt = fs.read_text("bench/competitors.lock")
        found_commits: Dict[str, str] = {}
        cur_id: Optional[str] = None
        for raw_line in lock_txt.splitlines():
            line = raw_line.strip()
            m_id = re.match(r'^id\s*=\s*"([^"]+)"', line)
            if m_id:
                cur_id = m_id.group(1)
            m_sha = re.match(r'^(?:commit|sha|revision)\s*=\s*"([^"]+)"', line)
            if m_sha and cur_id:
                found_commits[cur_id] = m_sha.group(1)
        for comp in EXPECTED_9_COMPETITORS:
            sha = found_commits.get(comp, "")
            if not re.fullmatch(r"[0-9a-f]{40}", sha):
                errors.append(f"S8: bench/competitors.lock competitor {comp!r} missing 40-hex SHA (got {sha!r})")

    # S9: Optional compiled-object / shared-library floating-point instruction audit
    if build_dir is not None:
        errors.extend(audit_build_dir_no_fp(build_dir))

    return errors


# ---------------------------------------------------------------------------
# Full 44-field canonical `bench/common/result.schema.json` validator & gates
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

CANONICAL_44_KEYS: Set[str] = (
    {"schema", "threads", "key_bytes", "seed_hex", "workload_sha256", "status", "verification", "transcript_id"}
    | set(CANONICAL_STR_NONEMPTY)
    | set(CANONICAL_INT_NONNEG)
    | set(CANONICAL_NULLABLE_INT_NONNEG)
)

CellKey = Tuple[str, str, str, int, int, int, int]
FullGroupKey = Tuple[str, str, str, str, int, int, int, int]


def _is_strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def validate_record_schema(rec: Any, label: str) -> List[str]:
    if not isinstance(rec, dict):
        return [f"{label}: record is not a JSON object"]
    errs: List[str] = []

    missing = sorted(CANONICAL_44_KEYS - set(rec.keys()))
    if missing:
        errs.append(f"{label}: missing canonical schema field(s) {missing}")
    extra = sorted(set(rec.keys()) - CANONICAL_44_KEYS)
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

    if not errs and rec["status"] == "ok":
        if rec["verification"] != "exact_match":
            errs.append(f"{label}: status=='ok' with verification={rec['verification']!r} != 'exact_match'")
        if rec["bytes_a_to_b"] + rec["bytes_b_to_a"] <= 0:
            errs.append(f"{label}: status=='ok' with zero wire bytes")
        if rec["round_trips"] < 1:
            errs.append(f"{label}: status=='ok' with round_trips={rec['round_trips']!r} < 1")

    return errs


def _cell_key(rec: dict) -> CellKey:
    return (
        str(rec["mode"]),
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
        str(rec["mode"]),
        str(rec["profile"]),
        str(rec["distribution"]),
        int(rec["key_bytes"]),
        int(rec["n_a"]),
        int(rec["d"]),
        int(rec["threads"]),
    )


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

    ocelot_recs = [r for r in records if r["implementation"] == "ocelot"]
    if not ocelot_recs:
        return ["P1: no implementation=='ocelot' records found in JSONL"]

    # P1 & P3a: Every individual Ocelot record must succeed with exact_match, 0 hot allocs,
    # and satisfy per-record 8 B d >= 1,000 wire floors (ZERO RTT exemptions, ZERO group suppression!)
    for idx, r in enumerate(ocelot_recs):
        if r["status"] != "ok" or r["verification"] != "exact_match":
            errors.append(
                f"P1: ocelot record #{idx} ({r['mode']}) failed: "
                f"status={r['status']} verify={r['verification']}"
            )
            continue
        if r["key_bytes"] == 8 and r["d"] >= 1000:
            wire_b = float(r["bytes_a_to_b"] + r["bytes_b_to_a"])
            b_per_d = wire_b / float(r["d"])
            mode_s = str(r["mode"])
            if mode_s.startswith("pair3") and b_per_d > 16.0:
                errors.append(
                    f"P3 (G2-PAIR3): ocelot record #{idx} {_cell_key(r)} wire={b_per_d:.2f} B/diff > 16.0 B/diff floor"
                )
            elif mode_s.startswith("singleton") and b_per_d > 22.5:
                errors.append(
                    f"P3 (G2-SINGLETON): ocelot record #{idx} {_cell_key(r)} (rtt={r['round_trips']}) "
                    f"wire={b_per_d:.2f} B/diff > 22.5 B/diff floor"
                )

    # Group strictly by (implementation, mode, profile, distribution, key_bytes, n_a, d, threads)
    by_group: Dict[FullGroupKey, List[dict]] = {}
    for r in records:
        if r["status"] == "ok" and r["verification"] == "exact_match":
            by_group.setdefault(_full_group_key(r), []).append(r)

    if require_full_matrix:
        for req_gk in MANDATORY_PRIMARY_CELLS:
            if req_gk not in by_group:
                errors.append(f"P2: missing mandatory primary shootout cell {req_gk}")

    # P2: 1T cold build floors (<= 60.0 ms primary floor) & >= 5.0x speedup + matched cell throughput vs Go/Rust/C++ RIBLT
    core_8b_1t_modes = ("pair3_aes", "pair3_20b_aes", "pair3_prefix_aes", "singleton_s3_aes", "pair3_sip")
    for m_name in core_8b_1t_modes:
        gk = ("ocelot", m_name, "profile_c_mempool", "uniform", 8, 1000000, 1000, 1)
        grp = by_group.get(gk)
        if grp:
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

    # Enforce >= 5.0x Sender (b+e) speedup for BOTH `pair3_aes` AND `pair3_prefix_aes`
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

    # Enforce >= 5.0x matched-table cell throughput (`cells_generated / sec`) for matched ~2,000-cell modes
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

    # P3b: Order-independent >= 10% PAIR3 byte win vs SINGLETON across all matched 8 B, d >= 1,000 groups
    for gk, grp in sorted(by_group.items()):
        impl, mode, prof, dist, kb, na, d, th = gk
        if impl != "ocelot" or kb != 8 or d < 1000 or not mode.startswith("singleton"):
            continue
        p_match = by_group.get(("ocelot", "pair3_aes", prof, dist, 8, na, d, th))
        if p_match:
            p_max_wire = max(float(r["bytes_a_to_b"] + r["bytes_b_to_a"]) for r in p_match)
            s_min_wire = min(float(r["bytes_a_to_b"] + r["bytes_b_to_a"]) for r in grp)
            if p_max_wire > 0.90 * s_min_wire:
                errors.append(
                    f"P3 (G2-PAIR3): PAIR3 wire ({p_max_wire:.0f} B) failed >= 10% byte win vs SINGLETON "
                    f"({s_min_wire:.0f} B) on {(prof, dist, na, d)}"
                )

    # P4: Fail-closed non-regression ratchet vs complete, validated baseline JSONL
    if baseline_records is not None:
        base_ocelot_all = [r for r in baseline_records if r["implementation"] == "ocelot"]
        if not base_ocelot_all:
            errors.append("P4: baseline JSONL contains 0 implementation=='ocelot' records")
            return errors

        # Reject ANY failed/mismatched Ocelot row in baseline so failing a baseline row never masks a regression!
        for idx, br in enumerate(base_ocelot_all):
            if br["status"] != "ok" or br["verification"] != "exact_match":
                errors.append(
                    f"P4: baseline ocelot record #{idx} ({_cell_key(br)}) is not valid ok/exact_match "
                    f"(status={br['status']} verify={br['verification']})"
                )

        base_by_group: Dict[FullGroupKey, List[dict]] = {}
        for br in baseline_records:
            if br["status"] == "ok" and br["verification"] == "exact_match":
                base_by_group.setdefault(_full_group_key(br), []).append(br)

        if require_full_matrix:
            for req_gk in MANDATORY_PRIMARY_CELLS:
                if req_gk not in base_by_group:
                    errors.append(f"P4: baseline JSONL missing mandatory primary shootout cell {req_gk}")

        base_cells: Dict[CellKey, List[dict]] = {}
        cand_cells: Dict[CellKey, List[dict]] = {}
        for br in base_ocelot_all:
            if br["status"] == "ok" and br["verification"] == "exact_match":
                base_cells.setdefault(_cell_key(br), []).append(br)
        for cr in ocelot_recs:
            if cr["status"] == "ok" and cr["verification"] == "exact_match":
                cand_cells.setdefault(_cell_key(cr), []).append(cr)

        if not base_cells:
            errors.append("P4: baseline JSONL contains 0 valid implementation=='ocelot' cells")
            return errors

        # Bidirectional cell coverage: neither deleted baseline cells NOR partial 1-row baselines can pass!
        for ck in sorted(set(cand_cells.keys()) - set(base_cells.keys())):
            errors.append(f"P4: candidate cell missing from baseline JSONL (partial baseline rejected): {ck}")

        limit_mult = 1.0 + (float(max_regression_pct) / 100.0)
        noise_floor_ns = 15_000.0  # 15 us noise guard for sub-millisecond micro-cells

        for ck, brecs in sorted(base_cells.items()):
            crecs = cand_cells.get(ck)
            if not crecs:
                errors.append(f"P4: missing baseline cell in candidate JSONL: {ck}")
                continue
            b_build = statistics.median((float(r["build_a_ns"]) + float(r["encode_ns"])) for r in brecs)
            c_build = statistics.median((float(r["build_a_ns"]) + float(r["encode_ns"])) for r in crecs)
            if c_build > max(b_build * limit_mult, b_build + noise_floor_ns):
                pct = ((c_build - b_build) / max(1.0, b_build)) * 100.0
                errors.append(f"P4: build_a_ns regression +{pct:.2f}% (> {max_regression_pct:.1f}%) on {ck}")

            b_dec = statistics.median((float(r["decode_ns"]) + float(r["deserialize_ns"])) for r in brecs)
            c_dec = statistics.median((float(r["decode_ns"]) + float(r["deserialize_ns"])) for r in crecs)
            if c_dec > max(b_dec * limit_mult, b_dec + noise_floor_ns):
                pct = ((c_dec - b_dec) / max(1.0, b_dec)) * 100.0
                errors.append(f"P4: decode_ns regression +{pct:.2f}% (> {max_regression_pct:.1f}%) on {ck}")

            b_wire_min = min(float(r["bytes_a_to_b"] + r["bytes_b_to_a"]) for r in brecs)
            c_wire_max = max(float(r["bytes_a_to_b"] + r["bytes_b_to_a"]) for r in crecs)
            if c_wire_max > b_wire_min:
                errors.append(f"P4: wire byte regression ({b_wire_min:.0f} -> {c_wire_max:.0f} B) on {ck}")

    return errors


# ---------------------------------------------------------------------------
# VirtualFS Self-Test Fixtures & Assert-Free Regression Suite
# ---------------------------------------------------------------------------

def _make_clean_virtual_repo() -> VirtualFS:
    """Construct a minimal, 100% compliant VirtualFS snapshot for 0-disk self-testing."""
    files: Dict[str, str] = {}
    files["AGENTS.md"] = (
        "# Agent Instructions (`catid/ocelot`)\n"
        "### Repo Spec Anchor (Compaction-Proof — Edit Only on Explicit User Instruction)\n"
        + " ; ".join(SPEC_ANCHOR_TOKENS[1:])
        + "\n"
    )
    files["cmake/ocelot.map"] = (
        "OCELOT_1.0 {\n    global:\n"
        + "".join(f"        {s};\n" for s in EXPECTED_30_SYMBOLS)
        + "    local:\n        *;\n};\n"
    )
    files["include/ocelot.h"] = (
        "typedef char chk[(sizeof(ocelot_config_t) == 128 && "
        "sizeof(ocelot_wire_header_t) == 48 && sizeof(ocelot_wire_cont_header_t) == 16) ? 1 : -1];\n"
        + "".join(f"OCELOT_API int {s}(int x);\n" for s in EXPECTED_30_SYMBOLS)
    )
    files["CMakeLists.txt"] = (
        'option(OCELOT_ENABLE_PGO "Enable PGO (OFF by default)" OFF)\n'
        'set(FLAGS -fno-exceptions -fno-rtti -fno-lto -mno-sse2 -mno-avx -mno-avx512f)\n'
        'ocelot_try_add_simd_tu(ocelot_k_neon_v80 src/kernels/ocelot_kernels_neon_v80.cpp '
        'OCELOT_HAS_KERNEL_NEON_V80 -march=armv8-a+simd+nocrypto)\n'
    )
    files["src/internal/ocelot_kernels.hpp"] = (
        "struct OcelotKernelTable {\n"
        "    int isa_id;\n"
        "    const char* isa_name;\n"
        + "".join(f"    void (*{sl})(int);\n" for sl in EXPECTED_9_KERNEL_SLOTS)
        + "};\n"
    )
    for ktu, getter in EXPECTED_9_KERNEL_TUS:
        stub_fns = "\n".join(f"static void impl_{sl}(int x) {{ (void)x; }}" for sl in EXPECTED_9_KERNEL_SLOTS)
        init_list = ", ".join(["1", '"isa"', *(f"&impl_{sl}" for sl in EXPECTED_9_KERNEL_SLOTS)])
        files[ktu] = (
            f"{stub_fns}\n"
            f"static const OcelotKernelTable kTbl = {{ {init_list} }};\n"
            f"const OcelotKernelTable* {getter}() noexcept {{ return &kTbl; }}\n"
        )

    getter_decls = "\n".join(f"const OcelotKernelTable* {g}();" for _, g in EXPECTED_9_KERNEL_TUS)
    getter_calls = "\n".join(f"    if (sel == {i}) return {g}();" for i, (_, g) in enumerate(EXPECTED_9_KERNEL_TUS))
    files["src/core/ocelot_dispatch.cpp"] = (
        f"{getter_decls}\nconst OcelotKernelTable* pick(int sel) {{\n{getter_calls}\n    return 0;\n}}\n"
    )

    alg_defs = "\n".join(f"static int {fn}(int v) {{ return v; }}" for fn in DOCUMENTED_CORE_ALGORITHMS)
    alg_calls = "\n".join(f"    if (!{fn}(1)) acc += ocelot::{fn}(2);" for fn in DOCUMENTED_CORE_ALGORITHMS)
    slot_calls = "\n".join(f"    kt->{sl}(0);" for sl in EXPECTED_9_KERNEL_SLOTS)
    files["src/core/ocelot_engine.cpp"] = (
        f"namespace ocelot {{\n{alg_defs}\nint run_core(OcelotKernelTable* kt) {{\n"
        f"    int acc = 0;\n{alg_calls}\n{slot_calls}\n    return acc;\n}}\n}}\n"
    )

    sha40 = "a" * 40
    files["bench/competitors.lock"] = "\n".join(
        f'[[competitor]]\nid = "{c}"\ncommit = "{sha40}"\n' for c in EXPECTED_9_COMPETITORS
    )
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
) -> dict:
    if cells_gen is None:
        if impl == "ocelot":
            cells_gen = 752 if "prefix" in mode else 2048
        else:
            cells_gen = 1816
    return {
        "schema": 1,
        "run_id": "selftest_9980x",
        "implementation": impl,
        "revision": "OCELOT_1.0",
        "mode": mode,
        "profile": prof,
        "host": "work-9980x",
        "architecture": "x86_64",
        "threads": threads,
        "trial": 1,
        "repetition": 0,
        "seed_hex": "0x0123456789abcdef",
        "workload_sha256": "b" * 64,
        "distribution": dist,
        "n_a": n_a,
        "n_b": n_a,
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
    for impl, mode, prof, dist, kb, na, d, th in MANDATORY_PRIMARY_CELLS:
        if impl == "ocelot":
            b_ms = 18.3 if (kb == 8 and th == 1) else (2.4 if kb == 8 else (32.5 if th == 1 else 4.2))
            if mode == "pair3_prefix_aes" and kb == 8 and th == 1:
                b_ms = 16.1
            w_b = 13768 if (kb == 8 and mode.startswith("pair3")) else (18864 if kb == 8 else (45960 if mode.startswith("pair3") else 55176))
            recs.append(_make_sample_rec(impl, mode, prof, dist, kb, na, d, th, b_ms, 2.5, w_b))
        else:
            recs.append(_make_sample_rec(impl, mode, prof, dist, kb, na, d, th, 280.0, 5.0, 43584, hot_allocs=12))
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

    # 1. Clean VirtualFS baseline must pass with 0 errors
    clean = _make_clean_virtual_repo()
    errs = audit_source_tree(clean)
    expect(errs == [], f"clean repo had unexpected errors: {errs}")

    # 2..13. Complete Spec Anchor & Primary Floor token deletions (incl. Astra R2 P0-14 #1!)
    for tok in (
        "### Repo Spec Anchor",
        "pure-integer monotonic Q24*Q15 clz64 skip sampler (Beta150/120/162)",
        "exact integer telescoping skip sampler (HARMONIC)",
        "`0` cross-ISA golden-vector mismatches",
        "frozen `30`-symbol `OCELOT_1.0` C99 ABI",
        "`GF(2^64)` (`0x1B`)",
        "`AES-128-MMO` (`PRF 1`)",
        "`Z/2^128Z` wrapping-addition Verify-Then-Commit (`G_vtc`)",
        "baseline `ARMv8.0-A` NEON",
        "<= 60 ms",
        "<= 16.0 B/diff",
        "`>= 5x` matched Go/Rust `RIBLT` cell throughput",
        "`0` silent false reconciliations",
    ):
        mfs = clean.clone()
        mfs.files["AGENTS.md"] = mfs.files["AGENTS.md"].replace(tok, "REMOVED")
        expect(any("S1:" in e for e in audit_source_tree(mfs)), f"missing {tok!r} not caught")

    # 14..17. ABI map & header parity mutations
    mfs = clean.clone()
    mfs.files["cmake/ocelot.map"] = mfs.files["cmake/ocelot.map"].replace("ocelot_api_version;", "ocelot_*;")
    expect(any("wildcard" in e for e in audit_source_tree(mfs)), "wildcard in ocelot.map not caught")

    mfs = clean.clone()
    mfs.files["cmake/ocelot.map"] = mfs.files["cmake/ocelot.map"].replace("ocelot_api_version;\n", "")
    expect(any("S2:" in e for e in audit_source_tree(mfs)), "29-symbol ocelot.map not caught")

    mfs = clean.clone()
    mfs.files["include/ocelot.h"] += "\nOCELOT_API int ocelot_extra_unmapped(void);\n"
    expect(any("S2:" in e for e in audit_source_tree(mfs)), "31-symbol ocelot.h not caught")

    mfs = clean.clone()
    mfs.files["include/ocelot.h"] = mfs.files["include/ocelot.h"].replace("== 128", "== 64")
    expect(any("S2:" in e for e in audit_source_tree(mfs)), "broken sizeof(ocelot_config_t) not caught")

    # 18..23. Forbidden root manifests vs allowed bindings/
    for root_man in ("Cargo.toml", "go.mod", "pyproject.toml", "setup.py", "package.json"):
        mfs = clean.clone()
        mfs.files[root_man] = "# bad root manifest\n"
        expect(any("S3:" in e for e in audit_source_tree(mfs)), f"root {root_man} not caught")

    mfs = clean.clone()
    mfs.files["bindings/rust/Cargo.toml"] = "[workspace]\n"
    mfs.files["bindings/go/go.mod"] = "module ocelot\n"
    mfs.files["bindings/python/pyproject.toml"] = "[build-system]\n"
    expect(audit_source_tree(mfs) == [], "manifests inside bindings/ should pass")

    # 24..29. CMakeLists.txt flag & ARMv8.0-A +crypto leak checks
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

    # 30..40. Kernel-table slot, TU, `(nullptr)` slot, undeclared slot, `return nullptr;` getter ([Astra R2 P0-14 #4 & #5])
    for sl in ("splitmix64_step_batch", "gf64_mul_scalar_xor_batch", "cells_combine_homomorphic", "ingest_q24_stream"):
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(f"kt->{sl}(0);", "")
        expect(any("S5:" in e and sl in e for e in audit_source_tree(mfs)), f"dead slot {sl} not caught")

    mfs = clean.clone()
    del mfs.files["src/kernels/ocelot_kernels_wasm_simd128.cpp"]
    expect(any("S5:" in e for e in audit_source_tree(mfs)), "missing wasm_simd128 TU not caught")

    mfs = clean.clone()
    mfs.files["src/kernels/ocelot_kernels_avx2.cpp"] = "/* emptied kernel TU */\n"
    expect(any("S5:" in e and "ocelot_kernels_avx2.cpp" in e for e in audit_source_tree(mfs)), "emptied kernel TU not caught")

    mfs = clean.clone()
    mfs.files["src/kernels/ocelot_kernels_avx2.cpp"] = mfs.files["src/kernels/ocelot_kernels_avx2.cpp"].replace("&impl_ingest_q24_stream", "nullptr")
    expect(any("S5:" in e for e in audit_source_tree(mfs)), "nullptr kernel slot not caught")

    # [Astra R2 P0-14 #4] Parenthesized `(nullptr)` in AVX-512 Slot #9 MUST fail S5!
    mfs = clean.clone()
    mfs.files["src/kernels/ocelot_kernels_avx512.cpp"] = mfs.files["src/kernels/ocelot_kernels_avx512.cpp"].replace("&impl_ingest_q24_stream", "(nullptr)")
    expect(any("S5:" in e and "ocelot_kernels_avx512.cpp" in e for e in audit_source_tree(mfs)),
           "parenthesized (nullptr) kernel slot not caught")

    # Undeclared / prototype-only slot function in kernel table MUST fail S5!
    mfs = clean.clone()
    mfs.files["src/kernels/ocelot_kernels_avx512.cpp"] = (
        "static void ghost_fn(int);\n"
        + mfs.files["src/kernels/ocelot_kernels_avx512.cpp"].replace("&impl_ingest_q24_stream", "&ghost_fn")
    )
    expect(any("S5:" in e and "ghost_fn" in e for e in audit_source_tree(mfs)),
           "prototype-only kernel slot target not caught")

    # [Astra R2 P0-14 #5] Kernel getter returning `nullptr` MUST fail S5!
    mfs = clean.clone()
    mfs.files["src/kernels/ocelot_kernels_avx512.cpp"] = mfs.files["src/kernels/ocelot_kernels_avx512.cpp"].replace(
        "return &kTbl;", "return nullptr;"
    )
    expect(any("S5:" in e and "ocelot_get_kernels_avx512" in e for e in audit_source_tree(mfs)),
           "kernel getter returning nullptr not caught")

    mfs = clean.clone()
    mfs.files["src/core/ocelot_dispatch.cpp"] = mfs.files["src/core/ocelot_dispatch.cpp"].replace("ocelot_get_kernels_wasm_simd128()", "0")
    expect(any("S5:" in e and "ocelot_get_kernels_wasm_simd128" in e for e in audit_source_tree(mfs)), "uncalled kernel getter not caught")

    # 41..56. Allocations, heaps, floats (incl. `#define FP 1.5` + `auto f = FP`! [Astra R2 P0-14 #6]), objdump FP scan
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

    # Verify objdump FP scanner catches scalar/vector FP instructions and ignores GPR/SIMD integer instructions
    fake_disasm_ok = "0000000000001000 <ocelot_next_cell>:\n  1000: 48 89 f8   mov %rdi,%rax\n  1003: 66 0f ef c0  pxor %xmm0,%xmm0\n"
    fake_disasm_fp = "0000000000001000 <ocelot_next_cell>:\n  1000: f2 0f 59 c1  mulsd %xmm1,%xmm0\n"
    expect(scan_disassembly_for_fp_insns(fake_disasm_ok, "ok.o") == [], "integer/SIMD disasm triggered false FP error")
    expect(any("S9:" in e and "mulsd" in e for e in scan_disassembly_for_fp_insns(fake_disasm_fp, "bad.o")),
           "mulsd FP instruction in disassembly not caught")

    # 57..63. Dead-guard & declaration reachability bypasses ([Astra R2 P0-14 #2 & #3])
    for wrap_open, wrap_close, label in [
        ("#if 0\n", "\n#endif", "#if 0"),
        ("#if 0 && 1\n", "\n#endif", "#if 0 && 1"),
        ("#if 0 && SOME_UNDEFINED_FLAG\n", "\n#endif", "#if 0 && MACRO"),
        ("#if (2 + 2 == 5)\n", "\n#endif", "#if (2 + 2 == 5)"),
        ("if constexpr (false) {\n", "\n}", "if constexpr (false)"),
        ("if (0 && 1) {\n", "\n}", "if (0 && 1)"),
    ]:
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
            "    if (!gf64_batch_inv(1)) acc += ocelot::gf64_batch_inv(2);",
            f"{wrap_open}    if (!gf64_batch_inv(1)) acc += ocelot::gf64_batch_inv(2);{wrap_close}",
        )
        g_errs = audit_source_tree(mfs)
        expect(
            any("S6:" in e for e in g_errs) and any("S7:" in e and "gf64_batch_inv" in e for e in g_errs),
            f"{label} hidden caller not caught ({g_errs})",
        )

    # [Astra R2 P0-14 #3] Block-scope declarations (`void gf64_batch_inv();` and `int* gf64_batch_inv(int);`) MUST fail S7!
    for block_decl in ("void gf64_batch_inv();", "int* gf64_batch_inv(int v);", "static void gf64_batch_inv(int v);"):
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
            "    if (!gf64_batch_inv(1)) acc += ocelot::gf64_batch_inv(2);",
            f"    {block_decl}",
        )
        expect(
            any("S7:" in e and "gf64_batch_inv" in e for e in audit_source_tree(mfs)),
            f"block-scope declaration {block_decl!r} not caught",
        )

    mfs = clean.clone()
    mfs.files["bench/competitors.lock"] = mfs.files["bench/competitors.lock"].replace("a" * 40, "main")
    expect(any("S8:" in e for e in audit_source_tree(mfs)), "floating branch in competitors.lock not caught")

    # 68..96. Performance, Full Schema & Non-Regression JSONL Ratchet self-tests ([Astra R1 & R2 P0-13])
    full_recs = _make_full_matrix_sample()
    expect(audit_jsonl_records(full_recs, full_recs) == [], f"clean full-matrix JSONL failed: {audit_jsonl_records(full_recs, full_recs)}")

    # Empty / competitor-only / 1-row partial / failed-row baselines MUST all fail closed! ([Astra R2 P0-13 #1, #2])
    expect(any("P4:" in e for e in audit_jsonl_records(full_recs, [])), "empty baseline not caught")
    comp_only_base = [r for r in full_recs if r["implementation"] != "ocelot"]
    expect(any("P4:" in e for e in audit_jsonl_records(full_recs, comp_only_base)), "competitor-only baseline not caught")

    # 8T build 2.4 ms -> 1,000 ms with 1-row baseline MUST fail!
    regr_8t_cand = copy.deepcopy(full_recs)
    for r in regr_8t_cand:
        if r["implementation"] == "ocelot" and r["mode"] == "pair3_aes" and r["key_bytes"] == 8 and r["threads"] == 8:
            r["build_a_ns"] = int(1000.0 * 1e6)
    one_row_base = [copy.deepcopy(full_recs[0])]  # only 1T pair3_aes row!
    expect(any("P4:" in e for e in audit_jsonl_records(regr_8t_cand, one_row_base)),
           "8T regression with 1-row partial baseline not caught (full matrix)")
    expect(any("P4:" in e for e in audit_jsonl_records(regr_8t_cand, one_row_base, require_full_matrix=False)),
           "8T regression with 1-row partial baseline not caught (require_full_matrix=False)")

    # 8T build 2.4 ms -> 1,000 ms where corresponding baseline row has status='decode_failed' MUST fail!
    failed_row_base = copy.deepcopy(full_recs)
    for r in failed_row_base:
        if r["implementation"] == "ocelot" and r["mode"] == "pair3_aes" and r["key_bytes"] == 8 and r["threads"] == 8:
            r["status"] = "decode_failed"
            r["verification"] = "failed"
    expect(any("P4:" in e for e in audit_jsonl_records(regr_8t_cand, failed_row_base)),
           "regression masked by failed baseline row not caught")

    # [Astra R2 P0-13 #3 & #4] SINGLETON 100 B/diff two RTTs AND mixed 1-RTT (100 B/diff) + 2-RTT (normal) MUST both fail!
    sing_2rtt_100 = copy.deepcopy(full_recs)
    for r in sing_2rtt_100:
        if r["implementation"] == "ocelot" and r["mode"] == "singleton_s3_aes" and r["key_bytes"] == 8 and r["threads"] == 1:
            r["bytes_a_to_b"] = 100000
            r["round_trips"] = 2
    expect(any("P3 (G2-SINGLETON):" in e for e in audit_jsonl_records(sing_2rtt_100)),
           "SINGLETON 100 B/diff with round_trips=2 not caught")

    sing_mixed_rtt = copy.deepcopy(full_recs) + [
        _make_sample_rec("ocelot", "singleton_s3_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1, 18.3, 2.5, 100000, rtt=1),
        _make_sample_rec("ocelot", "singleton_s3_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1, 18.3, 2.5, 18864, rtt=2),
    ]
    expect(any("P3 (G2-SINGLETON):" in e for e in audit_jsonl_records(sing_mixed_rtt)),
           "SINGLETON 100 B/diff 1-RTT mixed with normal 2-RTT record not caught")

    # [Astra R2 P0-13 #5] `pair3_prefix_aes = 59 ms` vs Go sketch `280 ms` (4.75x < 5.0x) MUST fail!
    slow_prefix = copy.deepcopy(full_recs)
    for r in slow_prefix:
        if r["implementation"] == "ocelot" and r["mode"] == "pair3_prefix_aes" and r["key_bytes"] == 8 and r["threads"] == 1:
            r["build_a_ns"] = int(59.0 * 1e6)  # 280 / 59 = 4.745x < 5.0x
    expect(any("P2 (G1-BUILD):" in e and "pair3_prefix_aes" in e for e in audit_jsonl_records(slow_prefix)),
           "pair3_prefix_aes 4.75x (< 5.0x) vs riblt_go/sketch not caught")

    # Matched cell-throughput check: artificially dropping `cells_generated` on pair3_aes below 5x RIBLT cells/sec MUST fail!
    low_cells = copy.deepcopy(full_recs)
    for r in low_cells:
        if r["implementation"] == "ocelot" and r["mode"] == "pair3_aes" and r["key_bytes"] == 8 and r["threads"] == 1:
            r["cells_generated"] = 200  # 200 / 0.0183 = 10,929 cells/s vs 1816 / 0.280 = 6,486 cells/s -> 1.68x < 5.0x
    expect(any("P2 (G1-CELLS):" in e for e in audit_jsonl_records(low_cells)),
           "low matched cell throughput (< 5.0x) not caught")

    # [Astra R2 P0-13 #6] Missing `n_b`, `build_b_ns = NaN`, extra unknown field, bad `seed_hex` MUST all fail!
    missing_nb = copy.deepcopy(full_recs)
    del missing_nb[0]["n_b"]
    expect(any("P1:" in e and "n_b" in e for e in audit_jsonl_records(missing_nb)), "missing n_b not caught")

    nan_build_b = copy.deepcopy(full_recs)
    nan_build_b[0]["build_b_ns"] = float("nan")
    expect(any("P1:" in e and "build_b_ns" in e for e in audit_jsonl_records(nan_build_b)), "build_b_ns=NaN not caught")

    extra_field = copy.deepcopy(full_recs)
    extra_field[0]["unexpected_field"] = 123
    expect(any("P1:" in e and "unexpected_field" in e for e in audit_jsonl_records(extra_field)), "extra unknown field not caught")

    # Existing R1 P0-13 regression checks
    no_comp = [r for r in full_recs if r["implementation"] == "ocelot"]
    expect(any("P2:" in e and "mandatory" in e for e in audit_jsonl_records(no_comp)), "deleted competitors not caught")

    bad_d2000 = copy.deepcopy(full_recs) + [
        _make_sample_rec("ocelot", "pair3_aes", "profile_c_mempool", "churn", 8, 250000, 2000, 1, 6.0, 5.0, 200000)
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

    order_a = copy.deepcopy(full_recs) + [
        _make_sample_rec("ocelot", "pair3_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1, 18.3, 2.5, 18000)
    ]
    order_b = [
        _make_sample_rec("ocelot", "pair3_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1, 18.3, 2.5, 18000)
    ] + copy.deepcopy(full_recs)
    expect(any("P3" in e for e in audit_jsonl_records(order_a)) and any("P3" in e for e in audit_jsonl_records(order_b)),
           "order-dependent wire check bug not caught")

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
    bad_g1[0]["build_a_ns"] = int(65.0 * 1e6)
    expect(any("P2" in e for e in audit_jsonl_records(bad_g1)), "G1-BUILD > 60ms not caught")

    ok_noise = copy.deepcopy(full_recs)
    ok_noise[0]["build_a_ns"] = int(round(18.3 * 1.04 * 1e6))
    expect(audit_jsonl_records(ok_noise, full_recs) == [], "+4% within 5% noise band should pass")

    bad_regr = copy.deepcopy(full_recs)
    bad_regr[0]["build_a_ns"] = int(round(18.3 * 1.07 * 1e6))
    expect(any("P4:" in e and "build_a_ns" in e for e in audit_jsonl_records(bad_regr, full_recs)),
           "+7% build regression not caught")

    bad_wire_regr = copy.deepcopy(full_recs) + [
        _make_sample_rec("ocelot", "pair3_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1, 18.3, 2.5, 13769)
    ]
    expect(any("P4:" in e and "wire byte" in e for e in audit_jsonl_records(bad_wire_regr, full_recs)),
           "+1B second-rep wire regression not caught")

    missing_cell = copy.deepcopy(full_recs[1:])
    expect(any("P4:" in e and "missing baseline cell" in e for e in audit_jsonl_records(missing_cell, full_recs, require_full_matrix=False)),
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
                f"PASS: --check-source {src_root} (complete Spec Anchor OK, 30/30 OCELOT_1.0 symbols, "
                f"9/9 verified kernel TUs & getters, 0 hot allocs/floats/heaps/dead-ifs, C++20 -E backstop OK, "
                f"9/9 pinned competitor SHAs{b_msg})"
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
