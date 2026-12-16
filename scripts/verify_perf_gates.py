#!/usr/bin/env python3
"""
Ocelot Machine-Checked Spec-Anchor, Source Hygiene & Performance Non-Regression Gate
Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
SPDX-License-Identifier: BSD-3-Clause

Enforces AGENTS.md Section 3 Mandatory Anti-Regression Rules:
  1. --check-source <dir>:
     - AGENTS.md Section 3 Repo Spec Anchor & numerical primary floor integrity
     - Exact 30-symbol OCELOT_1.0 C99 ABI parity (cmake/ocelot.map <-> include/ocelot.h, 0 wildcards)
     - Zero root Rust/Go/Python manifests outside bindings/{rust,go,python}/
     - CMakeLists.txt -fno-exceptions -fno-rtti -fno-lto, PGO OFF, baseline & ARMv8.0-A +nocrypto flags
     - 9/9 OcelotKernelTable slots across all 9 non-empty kernel TUs, dispatch wiring, and >= 1 active caller in src/core/
     - Zero heap allocations, STL dynamic containers, binary heaps, floating-point types/literals/builtins, #if 0 dead blocks, or exceptions in src/
     - >= 1 non-test function definition AND >= 1 active in-body production call site for every documented core algorithm
     - Immutable 40-hex Git commit SHAs for all 9 external OSS competitors in bench/competitors.lock
  2. --results-jsonl / (--baseline-jsonl + --candidate-jsonl):
     - Strict finite typed record schema validation (rejects NaN/Inf, bools, negative timings, missing fields)
     - Mandatory full-shootout Ocelot & competitor cell coverage (unless require_full_matrix=False in micro-tests)
     - 100% status=="ok", verification=="exact_match", hot_allocations==0 on all Ocelot records
     - Order-independent all-record wire floors (<= 16.0 B/diff PAIR3, <= 22.5 B/diff 1-RTT SINGLETON, >= 10% PAIR3 win across all 8B d >= 1000 cells)
     - <= 60.0 ms 1T build floor & >= 5.0x speedup vs Go/Rust/C++ RIBLT baselines at N=1,000,000, d=1,000
     - Fail-closed <= 5% non-regression ratchet strictly against non-empty validated baseline JSONL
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
import statistics
import sys
from typing import Any, Dict, List, Optional, Set, Tuple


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

SPEC_ANCHOR_TOKENS: Tuple[str, ...] = (
    "### Repo Spec Anchor",
    "OCELOT_1.0",
    "@@OCELOT_1.0",
    "`30`-symbol",
    "0x1B",
    "SipHash-2-4-128",
    "AES-128-MMO",
    "512`-cell L1D",
    "H_AS",
    "G_vtc",
    "PinSketch",
    "ARMv8.0-A",
    "WASM_SIMD128",
    "`0` silent false reconciliations",
    ">= 1,000,000",
    "<= 60 ms",
    "<= 100 ms",
    ">= 5x",
    "<= 22.5 B/diff",
    "<= 16.0 B/diff",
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
    ("ocelot", "pair3_sip", "profile_b_nostr", "uniform", 32, 1000000, 1000, 1),
    ("riblt_go", "sketch", "profile_b_nostr", "uniform", 32, 1000000, 1000, 1),
    ("riblt_rust", "block", "profile_b_nostr", "uniform", 32, 1000000, 1000, 1),
    ("riblet", "fixed_prefix", "profile_b_nostr", "uniform", 32, 1000000, 1000, 1),
    ("negentropy", "vector_unsorted", "profile_b_nostr", "uniform", 32, 1000000, 1000, 1),
)


class FSView:
    """Abstract read-only filesystem interface backed by either disk or VirtualFS."""

    def exists(self, rel: str) -> bool:
        raise NotImplementedError

    def read_text(self, rel: str) -> str:
        raise NotImplementedError

    def list_files(self, prefix: str = "") -> List[str]:
        raise NotImplementedError


class DiskFS(FSView):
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
        out: List[str] = []
        for p in sorted(base.rglob("*")):
            if p.is_file():
                rel = p.relative_to(self.root).as_posix()
                if not any(part.startswith(".git") or part == "build" for part in rel.split("/")):
                    out.append(rel)
        return out


class VirtualFS(FSView):
    """Zero-disk in-memory filesystem for deterministic self-tests."""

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


def strip_disabled_pp_blocks(clean_code: str) -> Tuple[str, bool]:
    """Strip `#if 0 ... (#else ...)? #endif` dead blocks and report whether any were found."""
    out_lines: List[str] = []
    stack: List[bool] = []  # True = active, False = disabled
    found_if0 = False
    for line in clean_code.splitlines():
        s = line.lstrip()
        m_if = re.match(r"^#\s*if\b(.*)$", s)
        m_ifdef = re.match(r"^#\s*ifn?def\b", s)
        m_elif = re.match(r"^#\s*elif\b(.*)$", s)
        m_else = re.match(r"^#\s*else\b", s)
        m_endif = re.match(r"^#\s*endif\b", s)
        parent_active = all(stack) if stack else True
        if m_if and not m_ifdef:
            cond = m_if.group(1).strip()
            is_zero = bool(re.fullmatch(r"\(*\s*(?:0|0u|0U|0LL|false)\s*\)*", cond))
            if is_zero:
                found_if0 = True
            stack.append(parent_active and not is_zero)
            continue
        if m_ifdef:
            stack.append(parent_active)
            continue
        if m_elif:
            if stack:
                prev_parent = all(stack[:-1]) if len(stack) > 1 else True
                cond = m_elif.group(1).strip()
                is_zero = bool(re.fullmatch(r"\(*\s*(?:0|0u|0U|0LL|false)\s*\)*", cond))
                stack[-1] = prev_parent and (not stack[-1]) and (not is_zero)
            continue
        if m_else:
            if stack:
                prev_parent = all(stack[:-1]) if len(stack) > 1 else True
                stack[-1] = prev_parent and (not stack[-1])
            continue
        if m_endif:
            if stack:
                stack.pop()
            continue
        if all(stack):
            out_lines.append(line)
    return "\n".join(out_lines), found_if0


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


def verify_kernel_tu_initializer(tu_clean: str, getter_name: str, expected_slot_count: int) -> List[str]:
    errs: List[str] = []
    if not re.search(rf"\bOcelotKernelTable\s*\*\s*{re.escape(getter_name)}\s*\(\s*(?:void)?\s*\)", tu_clean):
        errs.append(f"missing getter definition {getter_name}()")
    m_init = re.search(r"\bOcelotKernelTable\s+\w+\s*=\s*\{(.*?)\}\s*;", tu_clean, re.DOTALL)
    if not m_init:
        errs.append("missing OcelotKernelTable struct initializer")
        return errs
    entries = [e.strip() for e in m_init.group(1).split(",") if e.strip()]
    # OcelotKernelTable has (isa_id, isa_name, 9 function pointers) = 11 entries
    expected_total = 2 + expected_slot_count
    if len(entries) != expected_total:
        errs.append(f"OcelotKernelTable initializer has {len(entries)} fields, expected {expected_total}")
        return errs
    for idx, fn_expr in enumerate(entries[2:], 1):
        if fn_expr in ("nullptr", "NULL", "0", "0u", "0ULL") or not re.search(r"[A-Za-z_]\w*", fn_expr):
            errs.append(f"OcelotKernelTable slot #{idx} is null/empty ({fn_expr!r})")
    return errs


def scan_defs_and_inbody_calls(active_files: Dict[str, str], target_fns: Tuple[str, ...]) -> Tuple[Set[str], Set[str]]:
    """
    Distinguish top-level/namespace function definitions `fn(...) ... {` from actual
    in-body call sites `fn(...)` occurring inside an executable `{ ... }` function body.
    Prototypes `void fn(...);` satisfy neither!
    """
    defined: Set[str] = set()
    called_in_body: Set[str] = set()
    fn_set = set(target_fns)
    tok_re = re.compile(r"[A-Za-z_]\w*|[{}();]")

    # Namespace / extern "C" / struct / class braces stay at outer scope; track function-body depth!
    scope_keywords = {"namespace", "struct", "class", "union", "enum", "extern"}

    for code in active_files.values():
        no_pp = "\n".join(line for line in code.splitlines() if not line.lstrip().startswith("#"))
        tokens = [m.group(0) for m in tok_re.finditer(no_pp)]
        n = len(tokens)
        brace_types: List[str] = []  # "scope" vs "fn"
        in_fn_depth = 0
        pending_scope = False
        pending_fn_def: Optional[str] = None
        paren_depth = 0
        last_ident: Optional[str] = None

        i = 0
        while i < n:
            t = tokens[i]
            if t == "(":
                if in_fn_depth > 0 and last_ident in fn_set:
                    called_in_body.add(last_ident)
                elif paren_depth == 0 and last_ident in fn_set:
                    if True:
                        # Candidate definition at outer scope: find matching ')'
                        d = 1
                        j = i + 1
                        while j < n and d > 0:
                            if tokens[j] == "(":
                                d += 1
                            elif tokens[j] == ")":
                                d -= 1
                            j += 1
                        # Scan qualifiers after ')' until '{' or ';'
                        k = j
                        while k < n and tokens[k] not in ("{", ";"):
                            k += 1
                        if k < n and tokens[k] == "{":
                            defined.add(last_ident)
                elif paren_depth == 0 and in_fn_depth == 0 and last_ident and last_ident not in scope_keywords:
                    # Any outer-scope function header `foo(...) {` opens an "fn" body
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
                        pending_fn_def = last_ident
                paren_depth += 1
                last_ident = None
            elif t == ")":
                if paren_depth > 0:
                    paren_depth -= 1
                last_ident = None
            elif t == "{":
                if paren_depth == 0:
                    if pending_fn_def is not None or (last_ident in fn_set and in_fn_depth == 0):
                        brace_types.append("fn")
                        in_fn_depth += 1
                    elif in_fn_depth > 0:
                        brace_types.append("fn")
                        in_fn_depth += 1
                    elif pending_scope:
                        brace_types.append("scope")
                    else:
                        # Could be `fn() noexcept {` where `last_ident` was `noexcept`
                        # Check if a target/outer function header preceded this `{`
                        brace_types.append("fn")
                        in_fn_depth += 1
                    pending_scope = False
                    pending_fn_def = None
                last_ident = None
            elif t == "}":
                if paren_depth == 0 and brace_types:
                    bt = brace_types.pop()
                    if bt == "fn":
                        in_fn_depth -= 1
                pending_scope = False
                pending_fn_def = None
                last_ident = None
            elif t == ";":
                if paren_depth == 0:
                    pending_scope = False
                    pending_fn_def = None
                last_ident = None
            else:
                if paren_depth == 0 and in_fn_depth == 0 and t in scope_keywords:
                    pending_scope = True
                last_ident = t
            i += 1

    return defined, called_in_body


_FP_LITERAL_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b\d+\.\d*(?:[eE][+-]?\d+)?[fFlL]?\b"), "floating-point decimal literal"),
    (re.compile(r"(?<![\w.])\.\d+(?:[eE][+-]?\d+)?[fFlL]?\b"), "floating-point leading-dot literal"),
    (re.compile(r"\b\d+[eE][+-]?\d+[fFlL]?\b"), "floating-point scientific literal"),
    (re.compile(r"\b0[xX][0-9a-fA-F]+\.[0-9a-fA-F]*[pP][+-]?\d+[fFlL]?\b"), "floating-point hex-float literal"),
    (re.compile(r"\b0[xX][0-9a-fA-F]+[pP][+-]?\d+[fFlL]?\b"), "floating-point hex-exponent literal"),
)


def audit_source_tree(fs: FSView) -> List[str]:
    errors: List[str] = []

    # S1: AGENTS.md Spec Anchor & Numerical Primary Floors
    if not fs.exists("AGENTS.md"):
        errors.append("S1: missing AGENTS.md")
    else:
        ag = fs.read_text("AGENTS.md")
        for tok in SPEC_ANCHOR_TOKENS:
            if tok not in ag:
                errors.append(f"S1: AGENTS.md missing Spec Anchor / Primary Floor token {tok!r}")

    # S2: 30-symbol OCELOT_1.0 ABI parity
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
        htxt = fs.read_text("include/ocelot.h")
        hdr_syms = parse_header_api_symbols(htxt)
        for req_check in (
            "sizeof(ocelot_config_t) == 128",
            "sizeof(ocelot_wire_header_t) == 48",
            "sizeof(ocelot_wire_cont_header_t) == 16",
        ):
            if req_check not in htxt:
                errors.append(f"S2: include/ocelot.h missing static layout check {req_check!r}")

    if sorted(map_syms) != list(EXPECTED_30_SYMBOLS):
        errors.append(f"S2: cmake/ocelot.map has {len(map_syms)} symbols, expected exact 30 OCELOT_1.0 symbols")
    if sorted(hdr_syms) != list(EXPECTED_30_SYMBOLS):
        errors.append(f"S2: include/ocelot.h declares {len(hdr_syms)} OCELOT_API symbols, expected exact 30")

    # S3: Zero root binding/package manifests
    for bad_root in FORBIDDEN_ROOT_MANIFESTS:
        if fs.exists(bad_root):
            errors.append(f"S3: forbidden root package manifest {bad_root!r} (must live under bindings/)")

    # S4: CMakeLists.txt isolation & flags
    if not fs.exists("CMakeLists.txt"):
        errors.append("S4: missing CMakeLists.txt")
    else:
        cm_nocomment = re.sub(r"#[^\n]*", " ", fs.read_text("CMakeLists.txt"))
        cm = strip_comments_and_strings(cm_nocomment)
        for flag in ("-fno-exceptions", "-fno-rtti", "-fno-lto", "-mno-sse2", "-mno-avx", "-mno-avx512f"):
            if flag not in cm:
                errors.append(f"S4: CMakeLists.txt missing mandatory flag {flag!r}")
        if not re.search(r"option\s*\(\s*OCELOT_ENABLE_PGO\b[^)]*\bOFF\s*\)", cm):
            errors.append("S4: CMakeLists.txt must default OCELOT_ENABLE_PGO to OFF")
        if "-march=armv8-a+simd+nocrypto" not in cm:
            errors.append("S4: CMakeLists.txt missing strict -march=armv8-a+simd+nocrypto on neon_v80 TU")
        m_v80 = re.search(r"ocelot_try_add_simd_tu\s*\(\s*ocelot_k_neon_v80\b(.*?)\)", cm, re.DOTALL)
        if not m_v80 or "+crypto" in m_v80.group(1):
            errors.append("S4: ocelot_k_neon_v80 must not enable +crypto")

    # Preprocess all src/ files (comment-stripped + #if 0 stripped)
    src_files = [f for f in fs.list_files("src") if f.endswith((".cpp", ".hpp", ".h"))]
    raw_clean_by_file: Dict[str, str] = {}
    active_by_file: Dict[str, str] = {}
    for sf in src_files:
        rc = strip_comments_and_strings(fs.read_text(sf))
        ac, had_if0 = strip_disabled_pp_blocks(rc)
        raw_clean_by_file[sf] = rc
        active_by_file[sf] = ac
        if had_if0:
            errors.append(f"S6: {sf}: forbidden '#if 0' / '#if false' disabled block in production src/")

    # S5: 9/9 OcelotKernelTable slots, 9/9 non-empty kernel TUs, dispatch wiring, and >= 1 active caller per slot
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
        for kerr in verify_kernel_tu_initializer(tu_active, getter, len(EXPECTED_9_KERNEL_SLOTS)):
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

    # S6: Zero heap allocations, STL dynamic containers, binary heaps, floats (types, literals, builtins), or exceptions in src/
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
        # Strip preprocessor lines and standard integer hex tokens `0x[0-9a-fA-F]+(u|ul|ull)?` before scanning FP literals
        no_pp_sf = "\n".join(line for line in clean_sf.splitlines() if not line.lstrip().startswith("#"))
        no_int_hex = re.sub(r"\b0[xX][0-9a-fA-F]+[uUlL]*\b(?![.pP])", " 0 ", no_pp_sf)
        for fp_re, fp_desc in _FP_LITERAL_PATTERNS:
            mf = fp_re.search(no_int_hex)
            if mf:
                errors.append(f"S6: {sf}: banned {fp_desc} ({mf.group(0)!r})")

    # S7: >= 1 real function definition AND >= 1 active in-body call site for every documented core algorithm
    defined_fns, called_fns = scan_defs_and_inbody_calls(active_by_file, DOCUMENTED_CORE_ALGORITHMS)
    for fn_name in DOCUMENTED_CORE_ALGORITHMS:
        if fn_name not in defined_fns:
            errors.append(f"S7: documented algorithm {fn_name!r} has no function body definition in src/")
        if fn_name not in called_fns:
            errors.append(f"S7: documented algorithm {fn_name!r} has no active in-body production caller in src/")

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

    return errors


CellKey = Tuple[str, str, str, int, int, int, int]
FullGroupKey = Tuple[str, str, str, str, int, int, int, int]


def _is_strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_finite_nonneg_num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v)) and float(v) >= 0.0


def validate_record_schema(rec: Any, label: str) -> List[str]:
    if not isinstance(rec, dict):
        return [f"{label}: record is not a JSON object"]
    errs: List[str] = []
    if not _is_strict_int(rec.get("schema")) or rec["schema"] != 1:
        errs.append(f"{label}: invalid schema={rec.get('schema')!r} (expected integer 1)")
    for sk in ("implementation", "mode", "profile", "distribution", "status", "verification"):
        v = rec.get(sk)
        if not isinstance(v, str) or not v.strip():
            errs.append(f"{label}: missing/invalid string field {sk!r}")
    for ik, min_v in (("n_a", 1), ("d", 0), ("key_bytes", 4), ("threads", 1)):
        v = rec.get(ik)
        if not _is_strict_int(v) or v < min_v:
            errs.append(f"{label}: invalid integer field {ik}={v!r}")
    if _is_strict_int(rec.get("key_bytes")) and rec["key_bytes"] not in (4, 8, 16, 32):
        errs.append(f"{label}: unsupported key_bytes={rec.get('key_bytes')!r}")
    if "round_trips" in rec:
        rt = rec.get("round_trips")
        if not _is_strict_int(rt) or rt < 1:
            errs.append(f"{label}: invalid round_trips={rt!r}")
    for nk in ("build_a_ns", "encode_ns", "decode_ns", "deserialize_ns", "bytes_a_to_b", "bytes_b_to_a"):
        if not _is_finite_nonneg_num(rec.get(nk)):
            errs.append(f"{label}: invalid/non-finite numeric field {nk}={rec.get(nk)!r}")
    if rec.get("implementation") == "ocelot":
        ha = rec.get("hot_allocations")
        if not _is_strict_int(ha) or ha != 0:
            errs.append(f"{label}: ocelot hot_allocations={ha!r} != 0")
    if not errs and rec.get("status") == "ok":
        if rec.get("verification") != "exact_match":
            errs.append(f"{label}: status=='ok' with verification={rec.get('verification')!r} != 'exact_match'")
        if float(rec["bytes_a_to_b"]) + float(rec["bytes_b_to_a"]) <= 0.0:
            errs.append(f"{label}: status=='ok' with zero wire bytes")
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
    if not isinstance(max_regression_pct, (int, float)) or isinstance(max_regression_pct, bool) or not math.isfinite(float(max_regression_pct)) or max_regression_pct < 0.0 or max_regression_pct > 20.0:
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

    ocelot_recs = [r for r in records if r.get("implementation") == "ocelot"]
    if not ocelot_recs:
        return ["P1: no implementation=='ocelot' records found in JSONL"]

    for idx, r in enumerate(ocelot_recs):
        if r.get("status") != "ok" or r.get("verification") != "exact_match":
            errors.append(
                f"P1: ocelot record #{idx} ({r.get('mode')}) failed: "
                f"status={r.get('status')} verify={r.get('verification')}"
            )

    # Group strictly by (implementation, mode, profile, distribution, key_bytes, n_a, d, threads)
    by_group: Dict[FullGroupKey, List[dict]] = {}
    for r in records:
        if r.get("status") == "ok" and r.get("verification") == "exact_match":
            by_group.setdefault(_full_group_key(r), []).append(r)

    if require_full_matrix:
        for req_gk in MANDATORY_PRIMARY_CELLS:
            if req_gk not in by_group:
                errors.append(f"P2: missing mandatory primary shootout cell {req_gk}")

    # P2: 1T cold build floors (<= 60.0 ms primary floor, <= 100.0 ms hard cap) & >= 5.0x vs Go/Rust/C++ RIBLT
    core_8b_1t_modes = ("pair3_aes", "pair3_20b_aes", "pair3_prefix_aes", "singleton_s3_aes", "pair3_sip")
    for m_name in core_8b_1t_modes:
        gk = ("ocelot", m_name, "profile_c_mempool", "uniform", 8, 1000000, 1000, 1)
        grp = by_group.get(gk)
        if grp:
            build_ms = statistics.median((float(r["build_a_ns"]) + float(r["encode_ns"])) for r in grp) / 1e6
            if build_ms > 60.0:
                errors.append(f"P2 (G1-BUILD): ocelot {m_name} 1T N=1M build_a={build_ms:.2f} ms > 60.0 ms floor")

    p3_1m = by_group.get(("ocelot", "pair3_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1))
    if p3_1m:
        oc_ns = statistics.median((float(r["build_a_ns"]) + float(r["encode_ns"])) for r in p3_1m)
        for comp_impl, comp_mode in (
            ("riblt_go", "sketch"),
            ("riblt_rust_stream", "checked_sketch"),
            ("riblt_rust", "block"),
            ("riblet", "fixed_prefix"),
        ):
            cg = by_group.get((comp_impl, comp_mode, "profile_c_mempool", "uniform", 8, 1000000, 1000, 1))
            if cg:
                c_ns = statistics.median((float(r["build_a_ns"]) + float(r["encode_ns"])) for r in cg)
                ratio = c_ns / max(1.0, oc_ns)
                if ratio < 5.0:
                    errors.append(
                        f"P2 (G1-BUILD): ocelot pair3_aes speedup vs {comp_impl}/{comp_mode} is {ratio:.2f}x (< 5.0x floor)"
                    )

    # P3: Order-independent ALL-record wire floors across EVERY 8B d >= 1000 Ocelot cell!
    for gk, grp in sorted(by_group.items()):
        impl, mode, prof, dist, kb, na, d, th = gk
        if impl != "ocelot" or kb != 8 or d < 1000:
            continue
        max_wire_b = max(float(r["bytes_a_to_b"]) + float(r["bytes_b_to_a"]) for r in grp)
        b_per_d = max_wire_b / float(d)
        if mode.startswith("pair3"):
            if b_per_d > 16.0:
                errors.append(
                    f"P3 (G2-PAIR3): {gk} max wire={b_per_d:.2f} B/diff > 16.0 B/diff floor"
                )
        elif mode.startswith("singleton"):
            max_rtt = max(int(r.get("round_trips", 1)) for r in grp)
            if max_rtt == 1 and b_per_d > 22.5:
                errors.append(
                    f"P3: {gk} 1-RTT max wire={b_per_d:.2f} B/diff > 22.5 B/diff floor"
                )
            p_match = by_group.get(("ocelot", "pair3_aes", prof, dist, 8, na, d, th))
            if p_match:
                p_max_wire = max(float(r["bytes_a_to_b"]) + float(r["bytes_b_to_a"]) for r in p_match)
                s_min_wire = min(float(r["bytes_a_to_b"]) + float(r["bytes_b_to_a"]) for r in grp)
                if p_max_wire > 0.90 * s_min_wire:
                    errors.append(
                        f"P3 (G2-PAIR3): PAIR3 wire ({p_max_wire:.0f} B) failed >= 10% byte win vs SINGLETON ({s_min_wire:.0f} B) on {(prof, dist, na, d)}"
                    )

    # P4: Fail-closed non-regression ratchet vs pinned baseline JSONL
    if baseline_records is not None:
        base_cells: Dict[CellKey, List[dict]] = {}
        cand_cells: Dict[CellKey, List[dict]] = {}
        for r in baseline_records:
            if r.get("implementation") == "ocelot" and r.get("status") == "ok" and r.get("verification") == "exact_match":
                base_cells.setdefault(_cell_key(r), []).append(r)
        if not base_cells:
            errors.append("P4: baseline JSONL contains 0 valid implementation=='ocelot' cells")
            return errors

        for r in ocelot_recs:
            if r.get("status") == "ok" and r.get("verification") == "exact_match":
                cand_cells.setdefault(_cell_key(r), []).append(r)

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

            b_dec = statistics.median(float(r["decode_ns"]) + float(r["deserialize_ns"]) for r in brecs)
            c_dec = statistics.median(float(r["decode_ns"]) + float(r["deserialize_ns"]) for r in crecs)
            if c_dec > max(b_dec * limit_mult, b_dec + noise_floor_ns):
                pct = ((c_dec - b_dec) / max(1.0, b_dec)) * 100.0
                errors.append(f"P4: decode_ns regression +{pct:.2f}% (> {max_regression_pct:.1f}%) on {ck}")

            # Order-independent worst-case wire non-regression across ALL repetitions
            b_wire_min = min(float(r["bytes_a_to_b"]) + float(r["bytes_b_to_a"]) for r in brecs)
            c_wire_max = max(float(r["bytes_a_to_b"]) + float(r["bytes_b_to_a"]) for r in crecs)
            if c_wire_max > b_wire_min:
                errors.append(f"P4: wire byte regression ({b_wire_min:.0f} -> {c_wire_max:.0f} B) on {ck}")

    return errors


def _make_clean_virtual_repo() -> VirtualFS:
    """Construct a minimal, 100% compliant VirtualFS snapshot for 0-disk self-testing."""
    files: Dict[str, str] = {}
    files["AGENTS.md"] = (
        "# Agent Instructions\n### Repo Spec Anchor\n"
        "OCELOT_1.0 @@OCELOT_1.0 `30`-symbol 0x1B SipHash-2-4-128 AES-128-MMO "
        "`512`-cell L1D H_AS G_vtc PinSketch ARMv8.0-A WASM_SIMD128 "
        "`0` silent false reconciliations >= 1,000,000 <= 60 ms <= 100 ms >= 5x "
        "<= 22.5 B/diff <= 16.0 B/diff\n"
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
        init_list = ", ".join(["1", '"isa"', *(f"impl_{sl}" for sl in EXPECTED_9_KERNEL_SLOTS)])
        files[ktu] = (
            f"{stub_fns}\n"
            f"static const OcelotKernelTable kTbl = {{ {init_list} }};\n"
            f"const OcelotKernelTable* {getter}() {{ return &kTbl; }}\n"
        )

    getter_decls = "\n".join(f"const OcelotKernelTable* {g}();" for _, g in EXPECTED_9_KERNEL_TUS)
    getter_calls = "\n".join(f"    if (sel == {i}) return {g}();" for i, (_, g) in enumerate(EXPECTED_9_KERNEL_TUS))
    files["src/core/ocelot_dispatch.cpp"] = (
        f"{getter_decls}\nconst OcelotKernelTable* pick(int sel) {{\n{getter_calls}\n    return 0;\n}}\n"
    )

    alg_defs = "\n".join(f"static void {fn}(int v) {{ (void)v; }}" for fn in DOCUMENTED_CORE_ALGORITHMS)
    alg_calls = "\n".join(f"    {fn}(1);" for fn in DOCUMENTED_CORE_ALGORITHMS)
    slot_calls = "\n".join(f"    kt->{sl}(0);" for sl in EXPECTED_9_KERNEL_SLOTS)
    files["src/core/ocelot_engine.cpp"] = (
        f"{alg_defs}\nvoid run_core(OcelotKernelTable* kt) {{\n{alg_calls}\n{slot_calls}\n}}\n"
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
    build_ms: float = 19.5,
    dec_ms: float = 2.5,
    wire_b: int = 13768,
    hot_allocs: int = 0,
    status: str = "ok",
    verify: str = "exact_match",
    rtt: int = 1,
) -> dict:
    return {
        "schema": 1,
        "implementation": impl,
        "mode": mode,
        "profile": prof,
        "distribution": dist,
        "n_a": n_a,
        "n_b": n_a,
        "d": d,
        "key_bytes": kb,
        "threads": threads,
        "round_trips": rtt,
        "build_a_ns": int(build_ms * 1e6),
        "build_b_ns": int(build_ms * 1e6),
        "encode_ns": 0,
        "serialize_ns": 5000,
        "deserialize_ns": 5000,
        "decode_ns": int(dec_ms * 1e6),
        "verify_ns": 1000,
        "bytes_a_to_b": wire_b,
        "bytes_b_to_a": 0,
        "hot_allocations": hot_allocs,
        "status": status,
        "verification": verify,
    }


def _make_full_matrix_sample() -> List[dict]:
    recs: List[dict] = []
    for impl, mode, prof, dist, kb, na, d, th in MANDATORY_PRIMARY_CELLS:
        if impl == "ocelot":
            b_ms = 19.4 if (kb == 8 and th == 1) else (2.7 if kb == 8 else (34.0 if th == 1 else 8.5))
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

    # 2..11. Spec Anchor & Numerical Primary Floor token deletions ([P0-14a])
    for tok in (
        "### Repo Spec Anchor", "OCELOT_1.0", "0x1B", "AES-128-MMO", "G_vtc", "ARMv8.0-A",
        "<= 60 ms", "<= 16.0 B/diff", ">= 5x", "`0` silent false reconciliations",
    ):
        mfs = clean.clone()
        mfs.files["AGENTS.md"] = mfs.files["AGENTS.md"].replace(tok, "REMOVED")
        expect(any("S1:" in e for e in audit_source_tree(mfs)), f"missing {tok} not caught")

    # 12..15. ABI map & header parity mutations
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

    # 16..21. Forbidden root manifests vs allowed bindings/
    for root_man in ("Cargo.toml", "go.mod", "pyproject.toml", "setup.py", "package.json"):
        mfs = clean.clone()
        mfs.files[root_man] = "# bad root manifest\n"
        expect(any("S3:" in e for e in audit_source_tree(mfs)), f"root {root_man} not caught")

    mfs = clean.clone()
    mfs.files["bindings/rust/Cargo.toml"] = "[workspace]\n"
    mfs.files["bindings/go/go.mod"] = "module ocelot\n"
    mfs.files["bindings/python/pyproject.toml"] = "[build-system]\n"
    expect(audit_source_tree(mfs) == [], "manifests inside bindings/ should pass")

    # 22..27. CMakeLists.txt flag & ARMv8.0-A +crypto leak checks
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

    # 28..35. Dead kernel-table slot, missing kernel TU, EMPTIED kernel TU ([P0-14d]), null slot pointer, uncalled getter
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
    mfs.files["src/kernels/ocelot_kernels_avx2.cpp"] = mfs.files["src/kernels/ocelot_kernels_avx2.cpp"].replace("impl_ingest_q24_stream", "nullptr")
    expect(any("S5:" in e and "nullptr" in e for e in audit_source_tree(mfs)), "nullptr kernel slot not caught")

    mfs = clean.clone()
    mfs.files["src/core/ocelot_dispatch.cpp"] = mfs.files["src/core/ocelot_dispatch.cpp"].replace("ocelot_get_kernels_wasm_simd128()", "0")
    expect(any("S5:" in e and "ocelot_get_kernels_wasm_simd128" in e for e in audit_source_tree(mfs)), "uncalled kernel getter not caught")

    # 36..49. Banned allocations, heaps, floats (incl. auto FP literals & builtins! [P0-14e]), #if 0 ([P0-14c]), exceptions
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
        ("auto x = __builtin_sqrt(4);", "FP builtin in src/"),
        ("#include <cmath>\n", "<cmath> in src/"),
        ("throw 1;", "throw in src/"),
    ]:
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] += f"\nvoid bad() {{ {snippet} }}\n"
        expect(any("S6:" in e for e in audit_source_tree(mfs)), f"{label} not caught")

    # [P0-14c] Call hidden inside #if 0 must fail both S6 (#if 0 ban) and S7 (inactive caller)!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "    gf64_batch_inv(1);", "#if 0\n    gf64_batch_inv(1);\n#endif"
    )
    if0_errs = audit_source_tree(mfs)
    expect(any("S6:" in e for e in if0_errs) and any("S7:" in e and "gf64_batch_inv" in e for e in if0_errs),
           "#if 0 hidden caller not caught")

    # [P0-14b] Replacing production caller with a prototype declaration MUST fail S7!
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(
        "    gf64_batch_inv(1);", ""
    ) + "\nstatic void gf64_batch_inv(int v);\n"
    expect(any("S7:" in e and "gf64_batch_inv" in e for e in audit_source_tree(mfs)),
           "declaration-only bypass of gf64_batch_inv not caught")

    mfs = clean.clone()
    mfs.files["bench/competitors.lock"] = mfs.files["bench/competitors.lock"].replace("a" * 40, "main")
    expect(any("S8:" in e for e in audit_source_tree(mfs)), "floating branch in competitors.lock not caught")

    # 53..70. Performance & Non-Regression JSONL Ratchet self-tests ([P0-13] 1..4)
    full_recs = _make_full_matrix_sample()
    expect(audit_jsonl_records(full_recs, full_recs) == [], f"clean full-matrix JSONL failed: {audit_jsonl_records(full_recs, full_recs)}")

    # [P0-13.1] Empty / failed-only / competitor-only baseline MUST fail closed!
    expect(any("P4:" in e for e in audit_jsonl_records(full_recs, [])), "empty baseline not caught")
    comp_only_base = [r for r in full_recs if r["implementation"] != "ocelot"]
    expect(any("P4:" in e for e in audit_jsonl_records(full_recs, comp_only_base)), "competitor-only baseline not caught")

    # [P0-13.2] Removing competitors or mandatory modes, or d=2000 100 B/diff wire spike, or < 5x Rust/C++ RIBLT speedup MUST fail!
    no_comp = [r for r in full_recs if r["implementation"] == "ocelot"]
    expect(any("P2:" in e and "mandatory" in e for e in audit_jsonl_records(no_comp)), "deleted competitors not caught")

    bad_d2000 = copy.deepcopy(full_recs) + [
        _make_sample_rec("ocelot", "pair3_aes", "profile_c_mempool", "churn", 8, 250000, 2000, 1, 6.0, 5.0, 200000)
    ]
    expect(any("P3" in e and "2000" in e for e in audit_jsonl_records(bad_d2000)), "PAIR3 d=2000 100 B/diff not caught")

    bad_rust_speedup = copy.deepcopy(full_recs)
    for r in bad_rust_speedup:
        if r["implementation"] == "riblt_rust_stream" and r["mode"] == "checked_sketch":
            r["build_a_ns"] = int(40.0 * 1e6)  # 40 / 19.4 = 2.06x < 5.0x
    expect(any("P2" in e and "riblt_rust_stream" in e for e in audit_jsonl_records(bad_rust_speedup)),
           "< 5.0x speedup vs riblt_rust_stream not caught")

    bad_riblet_speedup = copy.deepcopy(full_recs)
    for r in bad_riblet_speedup:
        if r["implementation"] == "riblet" and r["mode"] == "fixed_prefix" and r["key_bytes"] == 8:
            r["build_a_ns"] = int(60.0 * 1e6)  # 60 / 19.4 = 3.09x < 5.0x
    expect(any("P2" in e and "riblet/fixed_prefix" in e for e in audit_jsonl_records(bad_riblet_speedup)),
           "< 5.0x speedup vs riblet/fixed_prefix not caught")

    # [P0-13.3] Order-independent wire check: BOTH [14000, 18000] and [18000, 14000] MUST fail!
    order_a = copy.deepcopy(full_recs) + [
        _make_sample_rec("ocelot", "pair3_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1, 19.4, 2.5, 18000)
    ]
    order_b = [
        _make_sample_rec("ocelot", "pair3_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1, 19.4, 2.5, 18000)
    ] + copy.deepcopy(full_recs)
    expect(any("P3" in e for e in audit_jsonl_records(order_a)) and any("P3" in e for e in audit_jsonl_records(order_b)),
           "order-dependent wire check bug not caught")

    # [P0-13.4] NaN max_regression_pct, NaN timing, negative timing, bool timing MUST fail closed!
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
    ok_noise[0]["build_a_ns"] = int(19.4 * 1.04 * 1e6)  # +4% within 5% band
    expect(audit_jsonl_records(ok_noise, full_recs) == [], "+4% within 5% noise band should pass")

    bad_regr = copy.deepcopy(full_recs)
    bad_regr[0]["build_a_ns"] = int(19.4 * 1.07 * 1e6)  # +7% > 5% band
    expect(any("P4:" in e and "build_a_ns" in e for e in audit_jsonl_records(bad_regr, full_recs)),
           "+7% build regression not caught")

    bad_wire_regr = copy.deepcopy(full_recs) + [
        _make_sample_rec("ocelot", "pair3_aes", "profile_c_mempool", "uniform", 8, 1000000, 1000, 1, 19.4, 2.5, 13769)
    ]
    expect(any("P4:" in e and "wire byte" in e for e in audit_jsonl_records(bad_wire_regr, full_recs)),
           "+1B second-rep wire regression not caught")

    missing_cell = copy.deepcopy(full_recs[1:])
    expect(any("P4:" in e and "missing baseline cell" in e for e in audit_jsonl_records(missing_cell, full_recs, require_full_matrix=False)),
           "deleted grid row not caught")

    print(f"PASS: verify_perf_gates.py VirtualFS self-test ({passed}/{total} checks passed, 0 disk writes)")
    return 0


def _load_jsonl(path: pathlib.Path) -> List[dict]:
    out: List[dict] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Ocelot Spec-Anchor & Performance Non-Regression Gate")
    ap.add_argument("--self-test", "--selftest-only", action="store_true", dest="self_test",
                    help="Run zero-disk VirtualFS self-test suite")
    ap.add_argument("--check-source", type=pathlib.Path, default=None,
                    help="Audit live repository source tree against AGENTS.md Section 3 Spec Anchor")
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

    if not (args.self_test or args.check_source or args.results_jsonl or args.candidate_jsonl):
        ap.error("specify at least one of --self-test, --check-source, --results-jsonl, or (--baseline-jsonl + --candidate-jsonl)")

    if args.self_test:
        rc = run_self_tests()
        if rc != 0:
            return rc

    all_errors: List[str] = []

    if args.check_source is not None:
        src_errs = audit_source_tree(DiskFS(args.check_source))
        if src_errs:
            all_errors.extend(src_errs)
        else:
            print(
                f"PASS: --check-source {args.check_source} "
                f"(Spec Anchor OK, 30/30 OCELOT_1.0 symbols, 9/9 live kernel slots across 9 TUs, "
                f"0 hot allocs/floats/heaps/#if0, 9/9 pinned competitor SHAs)"
            )

    if args.results_jsonl is not None:
        recs = _load_jsonl(args.results_jsonl)
        j_errs = audit_jsonl_records(recs, None, args.max_regression_pct)
        if j_errs:
            all_errors.extend(j_errs)
        else:
            print(f"PASS: --results-jsonl {args.results_jsonl} ({len(recs)} records verified, 0 red cells)")

    if args.candidate_jsonl is not None and args.baseline_jsonl is not None:
        cand_recs = _load_jsonl(args.candidate_jsonl)
        base_recs = _load_jsonl(args.baseline_jsonl)
        c_errs = audit_jsonl_records(cand_recs, base_recs, args.max_regression_pct)
        if c_errs:
            all_errors.extend(c_errs)
        else:
            print(
                f"PASS: --candidate-jsonl {args.candidate_jsonl} vs {args.baseline_jsonl} "
                f"({len(cand_recs)} records verified, <= {args.max_regression_pct:.1f}% ratchet OK)"
            )

    if all_errors:
        for e in all_errors:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
