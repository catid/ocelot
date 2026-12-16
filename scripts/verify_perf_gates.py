#!/usr/bin/env python3
"""
Ocelot Machine-Checked Spec-Anchor, Source Hygiene & Performance Non-Regression Gate
Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
SPDX-License-Identifier: BSD-3-Clause

Enforces AGENTS.md Section 3 Mandatory Anti-Regression Rules:
  1. --check-source <dir>:
     - AGENTS.md Section 3 Repo Spec Anchor integrity
     - Exact 30-symbol OCELOT_1.0 C99 ABI parity (cmake/ocelot.map <-> include/ocelot.h, 0 wildcards)
     - Zero root Rust/Go/Python manifests outside bindings/{rust,go,python}/
     - CMakeLists.txt -fno-exceptions -fno-rtti -fno-lto, PGO OFF, baseline & ARMv8.0-A +nocrypto flags
     - 8/8 OcelotKernelTable slots across all 9 kernel TUs with >= 1 non-test caller in src/core/
     - Zero heap allocations, STL dynamic containers, binary heaps, floating-point, or exceptions in src/
     - >= 1 non-test production caller for every documented core algorithm
     - Immutable 40-hex Git commit SHAs for all 9 external OSS competitors in bench/competitors.lock
  2. --results-jsonl / --baseline-jsonl / --candidate-jsonl:
     - 100% status=="ok", verification=="exact_match", hot_allocations==0 on all Ocelot cells
     - G1-BUILD, G2-PAIR3 (<= 16.0 B/diff PAIR3, <= 22.5 B/diff SINGLETON, >= 10% PAIR3 byte win)
     - <= 5% non-regression ratchet strictly against pinned baseline JSONL
  3. --self-test / --selftest-only:
     - Zero-disk in-memory VirtualFS test suite exercising 50 positive & negative checks.
"""

from __future__ import annotations

import argparse
import copy
import json
import pathlib
import re
import statistics
import sys
from typing import Dict, List, Optional, Set, Tuple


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

EXPECTED_8_KERNEL_SLOTS: Tuple[str, ...] = (
    "prf_eval_batch",
    "splitmix64_step_batch",
    "gf64_mul_batch",
    "gf64_cube_batch",
    "gf64_artin_schreier_batch",
    "gf64_pinsketch_accum_d32",
    "gf64_mul_scalar_xor_batch",
    "cells_combine_homomorphic",
)

EXPECTED_9_KERNEL_TUS: Tuple[str, ...] = (
    "src/kernels/ocelot_kernels_scalar.cpp",
    "src/kernels/ocelot_kernels_ssse3.cpp",
    "src/kernels/ocelot_kernels_avx2.cpp",
    "src/kernels/ocelot_kernels_avx2_gfni.cpp",
    "src/kernels/ocelot_kernels_avx512.cpp",
    "src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp",
    "src/kernels/ocelot_kernels_neon_v80.cpp",
    "src/kernels/ocelot_kernels_neon_pmull.cpp",
    "src/kernels/ocelot_kernels_wasm_simd128.cpp",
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
    "0x1B",
    "SipHash-2-4-128",
    "AES-128-MMO",
    "512`-cell L1D",
    "H_AS",
    "G_vtc",
    "PinSketch",
    "ARMv8.0-A",
    "WASM_SIMD128",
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
        return " "
    return _COMMENT_STR_RE.sub(_repl, code)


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
    clean = strip_comments_and_strings(hdr_text)
    # Match `OCELOT_API <return-type> <func_name>(` excluding `#define OCELOT_API`
    out: List[str] = []
    for line in clean.splitlines():
        if line.lstrip().startswith("#"):
            continue
        for m in re.finditer(r"\bOCELOT_API\b[^;()]*?\b(ocelot_[a-z0-9_]+)\s*\(", line):
            out.append(m.group(1))
    return out


def parse_kernel_table_slots(khpp_text: str) -> List[str]:
    clean = strip_comments_and_strings(khpp_text)
    m = re.search(r"struct\s+OcelotKernelTable\s*\{(.*?)\}\s*;", clean, re.DOTALL)
    if not m:
        return []
    body = m.group(1)
    return re.findall(r"\(\s*\*\s*([a-z0-9_]+)\s*\)\s*\(", body)


def audit_source_tree(fs: FSView) -> List[str]:
    errors: List[str] = []

    # S1: AGENTS.md Spec Anchor
    if not fs.exists("AGENTS.md"):
        errors.append("S1: missing AGENTS.md")
    else:
        ag = fs.read_text("AGENTS.md")
        for tok in SPEC_ANCHOR_TOKENS:
            if tok not in ag:
                errors.append(f"S1: AGENTS.md missing Spec Anchor token {tok!r}")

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
        for req_check in ("sizeof(ocelot_config_t) == 128", "sizeof(ocelot_wire_header_t) == 48", "sizeof(ocelot_wire_cont_header_t) == 16"):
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
        # Ensure neon_v80 rule never enables +crypto
        m_v80 = re.search(r"ocelot_try_add_simd_tu\s*\(\s*ocelot_k_neon_v80\b(.*?)\)", cm, re.DOTALL)
        if not m_v80 or "+crypto" in m_v80.group(1):
            errors.append("S4: ocelot_k_neon_v80 must not enable +crypto")

    # S5: 8/8 OcelotKernelTable slots, 9/9 kernel TUs, and >= 1 non-test production caller per slot
    if not fs.exists("src/internal/ocelot_kernels.hpp"):
        errors.append("S5: missing src/internal/ocelot_kernels.hpp")
        slots: List[str] = []
    else:
        slots = parse_kernel_table_slots(fs.read_text("src/internal/ocelot_kernels.hpp"))
        expected_9 = EXPECTED_8_KERNEL_SLOTS + ("ingest_q24_stream",)
        if tuple(slots) not in (EXPECTED_8_KERNEL_SLOTS, expected_9):
            errors.append(f"S5: OcelotKernelTable slots {slots} != expected {list(EXPECTED_8_KERNEL_SLOTS)} (+ optional ingest_q24_stream)")

    for ktu in EXPECTED_9_KERNEL_TUS:
        if not fs.exists(ktu):
            errors.append(f"S5: missing isolated SIMD/scalar kernel TU {ktu!r}")

    core_files = [f for f in fs.list_files("src/core") if f.endswith((".cpp", ".hpp"))]
    if not core_files:
        errors.append("S5: no source files found under src/core/")
    core_clean_concat = "\n".join(strip_comments_and_strings(fs.read_text(f)) for f in core_files)

    for slot in slots:
        if not re.search(rf"->\s*{re.escape(slot)}\s*\(", core_clean_concat):
            errors.append(f"S5: dead kernel-table slot {slot!r} (0 callers via ->{slot}(...) in src/core/)")

    # S6: Zero heap allocations, STL dynamic containers, binary heaps, floats, or exceptions in src/
    banned_patterns: List[Tuple[str, str]] = [
        (r"\b(malloc|calloc|realloc|free|posix_memalign|aligned_alloc|valloc|mmap)\s*\(", "heap/VM allocation call"),
        (r"\boperator\s+new\b|\bnew\s+[A-Za-z_]", "C++ heap 'new' expression"),
        (r"\bdelete\s*(\[\s*\])?\s+[A-Za-z_*]", "C++ heap 'delete' expression"),
        (r"\bstd::(vector|map|unordered_map|set|unordered_set|priority_queue|string|deque|list)\b", "STL heap container"),
        (r"\bstd::(make_heap|push_heap|pop_heap)\b", "banned binary-heap construction"),
        (r"#\s*include\s*<(vector|map|unordered_map|set|unordered_set|queue|string|cmath|math\.h|stdexcept)>", "banned STL/float/exception header"),
        (r"\b(float|double)\b", "banned floating-point type in wire/core engine"),
        (r"\b(throw|try|catch|dynamic_cast|typeid)\b", "banned exception/RTTI construct"),
    ]
    src_files = [f for f in fs.list_files("src") if f.endswith((".cpp", ".hpp", ".h"))]
    for sf in src_files:
        clean_sf = strip_comments_and_strings(fs.read_text(sf))
        for pat, desc in banned_patterns:
            m = re.search(pat, clean_sf)
            if m:
                errors.append(f"S6: {sf}: {desc} ({m.group(0)!r})")

    # S7: >= 1 non-test production caller for every documented core algorithm
    all_src_clean = "\n".join(strip_comments_and_strings(fs.read_text(f)) for f in src_files)
    for fn_name in DOCUMENTED_CORE_ALGORITHMS:
        occurrences = len(re.findall(rf"\b{re.escape(fn_name)}\s*\(", all_src_clean))
        # Must appear at least twice across src/ (definition/declaration + >= 1 production call site)
        if occurrences < 2:
            errors.append(f"S7: documented algorithm {fn_name!r} has no production caller in src/ (count={occurrences})")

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


def audit_jsonl_records(
    records: List[dict],
    baseline_records: Optional[List[dict]] = None,
    max_regression_pct: float = 5.0,
) -> List[str]:
    errors: List[str] = []
    if not records:
        return ["P1: empty JSONL record list"]

    ocelot_recs = [r for r in records if r.get("implementation") == "ocelot"]
    if not ocelot_recs:
        errors.append("P1: no implementation=='ocelot' records found in JSONL")

    # P1: Zero-alloc & exact-match gate on every Ocelot record
    for idx, r in enumerate(ocelot_recs):
        if r.get("status") != "ok" or r.get("verification") != "exact_match":
            errors.append(f"P1: ocelot record #{idx} ({r.get('mode')}) failed: status={r.get('status')} verify={r.get('verification')}")
        if r.get("hot_allocations") != 0:
            errors.append(f"P1: ocelot record #{idx} ({r.get('mode')}) hot_allocations={r.get('hot_allocations')} != 0")

    # Group medians by (implementation, mode, key_bytes, n_a, d, threads)
    by_group: Dict[Tuple[str, str, int, int, int, int], List[dict]] = {}
    for r in records:
        if r.get("status") == "ok" and r.get("verification") == "exact_match":
            gk = (str(r["implementation"]), str(r["mode"]), int(r["key_bytes"]), int(r["n_a"]), int(r["d"]), int(r["threads"]))
            by_group.setdefault(gk, []).append(r)

    # P2 & P3: Check N=1,000,000 d=1,000 8B primary floors whenever present in dataset
    p3_1m = by_group.get(("ocelot", "pair3_aes", 8, 1000000, 1000, 1))
    s1_1m = by_group.get(("ocelot", "singleton_s3_aes", 8, 1000000, 1000, 1))
    p3_pref = by_group.get(("ocelot", "pair3_prefix_aes", 8, 1000000, 1000, 1))

    if p3_1m:
        build_ms = statistics.median(r["build_a_ns"] for r in p3_1m) / 1e6
        if build_ms > 100.0:
            errors.append(f"P2 (G1-BUILD): ocelot pair3_aes 1T N=1M build_a={build_ms:.2f} ms > 100.0 ms hard feasibility cap")
        wire_b = p3_1m[0]["bytes_a_to_b"] + p3_1m[0]["bytes_b_to_a"]
        b_per_d = wire_b / 1000.0
        if b_per_d > 16.0:
            errors.append(f"P3 (G2-PAIR3): ocelot pair3_aes 8B wire={b_per_d:.2f} B/diff > 16.0 B/diff floor")

    if p3_pref:
        pref_ms = statistics.median(r["build_a_ns"] for r in p3_pref) / 1e6
        if pref_ms > 60.0:
            errors.append(f"P2 (G1-BUILD): ocelot pair3_prefix_aes 1T N=1M build_a={pref_ms:.2f} ms > 60.0 ms floor")

    if s1_1m:
        s_wire = s1_1m[0]["bytes_a_to_b"] + s1_1m[0]["bytes_b_to_a"]
        sb_per_d = s_wire / 1000.0
        if sb_per_d > 22.5:
            errors.append(f"P3: ocelot singleton_s3_aes 8B wire={sb_per_d:.2f} B/diff > 22.5 B/diff floor")
        if p3_1m:
            p_wire = p3_1m[0]["bytes_a_to_b"] + p3_1m[0]["bytes_b_to_a"]
            if p_wire > 0.90 * s_wire:
                errors.append(f"P3 (G2-PAIR3): PAIR3 wire ({p_wire} B) failed >= 10% byte win vs SINGLETON+S3 ({s_wire} B)")

    # Competitor speedup check when riblt_go/riblet N=1M cells are present alongside ocelot
    riblt_go_sk = by_group.get(("riblt_go", "sketch", 8, 1000000, 1000, 1))
    if p3_pref and riblt_go_sk:
        oc_ns = statistics.median(r["build_a_ns"] for r in p3_pref)
        go_ns = statistics.median(r["build_a_ns"] for r in riblt_go_sk)
        if go_ns / max(1.0, oc_ns) < 5.0:
            errors.append(f"P2 (G1-BUILD): speedup vs riblt_go/sketch is {go_ns/max(1.0,oc_ns):.2f}x (< 5.0x)")

    riblet_fp = by_group.get(("riblet", "fixed_prefix", 8, 1000000, 1000, 1))
    if p3_pref and riblet_fp:
        oc_ns = statistics.median(r["build_a_ns"] for r in p3_pref)
        rb_ns = statistics.median(r["build_a_ns"] for r in riblet_fp)
        if rb_ns / max(1.0, oc_ns) < 2.5:
            errors.append(f"P2 (G1-BUILD): speedup vs riblet/fixed_prefix is {rb_ns/max(1.0,oc_ns):.2f}x (< 2.5x)")

    # P4: Strict non-regression ratchet vs pinned baseline JSONL
    if baseline_records is not None:
        base_cells: Dict[CellKey, List[dict]] = {}
        cand_cells: Dict[CellKey, List[dict]] = {}
        for r in baseline_records:
            if r.get("implementation") == "ocelot" and r.get("status") == "ok":
                base_cells.setdefault(_cell_key(r), []).append(r)
        for r in ocelot_recs:
            if r.get("status") == "ok":
                cand_cells.setdefault(_cell_key(r), []).append(r)

        limit_mult = 1.0 + (max_regression_pct / 100.0)
        noise_floor_ns = 15_000.0  # 15 us noise guard for sub-millisecond micro-cells

        for ck, brecs in sorted(base_cells.items()):
            crecs = cand_cells.get(ck)
            if not crecs:
                errors.append(f"P4: missing baseline cell in candidate JSONL: {ck}")
                continue
            b_build = statistics.median(r["build_a_ns"] for r in brecs)
            c_build = statistics.median(r["build_a_ns"] for r in crecs)
            if c_build > max(b_build * limit_mult, b_build + noise_floor_ns):
                pct = ((c_build - b_build) / max(1.0, b_build)) * 100.0
                errors.append(f"P4: build_a_ns regression +{pct:.2f}% (> {max_regression_pct:.1f}%) on {ck}")

            b_dec = statistics.median((r["decode_ns"] + r["deserialize_ns"]) for r in brecs)
            c_dec = statistics.median((r["decode_ns"] + r["deserialize_ns"]) for r in crecs)
            if c_dec > max(b_dec * limit_mult, b_dec + noise_floor_ns):
                pct = ((c_dec - b_dec) / max(1.0, b_dec)) * 100.0
                errors.append(f"P4: decode_ns regression +{pct:.2f}% (> {max_regression_pct:.1f}%) on {ck}")

            b_wire = brecs[0]["bytes_a_to_b"] + brecs[0]["bytes_b_to_a"]
            c_wire = crecs[0]["bytes_a_to_b"] + crecs[0]["bytes_b_to_a"]
            if c_wire > b_wire:
                errors.append(f"P4: wire byte regression ({b_wire} -> {c_wire} B) on {ck}")

    return errors


def _make_clean_virtual_repo() -> VirtualFS:
    """Construct a minimal, 100% compliant VirtualFS snapshot for 0-disk self-testing."""
    files: Dict[str, str] = {}
    files["AGENTS.md"] = (
        "# Agent Instructions\n### Repo Spec Anchor\n"
        "OCELOT_1.0 30-symbol 0x1B SipHash-2-4-128 AES-128-MMO "
        "`512`-cell L1D H_AS G_vtc PinSketch ARMv8.0-A WASM_SIMD128\n"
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
        + "".join(f"    void (*{sl})(int);\n" for sl in EXPECTED_8_KERNEL_SLOTS)
        + "};\n"
    )
    for ktu in EXPECTED_9_KERNEL_TUS:
        files[ktu] = "void dummy_kernel() {}\n"

    alg_defs = "\n".join(f"static void {fn}(int v) {{ (void)v; }}" for fn in DOCUMENTED_CORE_ALGORITHMS)
    alg_calls = "\n".join(f"    {fn}(1);" for fn in DOCUMENTED_CORE_ALGORITHMS)
    slot_calls = "\n".join(f"    kt->{sl}(0);" for sl in EXPECTED_8_KERNEL_SLOTS)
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
    kb: int = 8,
    n_a: int = 1000000,
    d: int = 1000,
    threads: int = 1,
    build_ms: float = 68.0,
    dec_ms: float = 2.5,
    wire_b: int = 13768,
    hot_allocs: int = 0,
    status: str = "ok",
    verify: str = "exact_match",
) -> dict:
    return {
        "schema": 1,
        "implementation": impl,
        "mode": mode,
        "profile": "profile_c_mempool",
        "distribution": "uniform",
        "n_a": n_a,
        "n_b": n_a,
        "d": d,
        "key_bytes": kb,
        "threads": threads,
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


def run_self_tests() -> int:
    passed = 0
    total = 0

    def expect(cond: bool, msg: str) -> None:
        nonlocal passed, total
        total += 1
        if not cond:
            raise AssertionError(f"SELF-TEST FAIL [{total}]: {msg}")
        passed += 1

    # 1. Clean VirtualFS baseline must pass with 0 errors
    clean = _make_clean_virtual_repo()
    errs = audit_source_tree(clean)
    expect(errs == [], f"clean repo had unexpected errors: {errs}")

    # 2..11. Spec Anchor token deletions
    for tok in ("### Repo Spec Anchor", "OCELOT_1.0", "0x1B", "AES-128-MMO", "G_vtc", "ARMv8.0-A"):
        mfs = clean.clone()
        mfs.files["AGENTS.md"] = mfs.files["AGENTS.md"].replace(tok, "REMOVED")
        expect(any("S1:" in e for e in audit_source_tree(mfs)), f"missing {tok} not caught")

    # 12..16. ABI map & header parity mutations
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

    # 17..22. Forbidden root manifests
    for root_man in ("Cargo.toml", "go.mod", "pyproject.toml", "setup.py", "package.json"):
        mfs = clean.clone()
        mfs.files[root_man] = "# bad root manifest\n"
        expect(any("S3:" in e for e in audit_source_tree(mfs)), f"root {root_man} not caught")

    # Allowed inside bindings/
    mfs = clean.clone()
    mfs.files["bindings/rust/Cargo.toml"] = "[workspace]\n"
    mfs.files["bindings/go/go.mod"] = "module ocelot\n"
    mfs.files["bindings/python/pyproject.toml"] = "[build-system]\n"
    expect(audit_source_tree(mfs) == [], "manifests inside bindings/ should pass")

    # 24..28. CMakeLists.txt flag & ARMv8.0-A +crypto leak checks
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

    # 29..32. Dead kernel-table slot & missing kernel TU checks
    for sl in ("splitmix64_step_batch", "gf64_mul_scalar_xor_batch", "cells_combine_homomorphic"):
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace(f"kt->{sl}(0);", "")
        expect(any("S5:" in e and sl in e for e in audit_source_tree(mfs)), f"dead slot {sl} not caught")

    mfs = clean.clone()
    del mfs.files["src/kernels/ocelot_kernels_wasm_simd128.cpp"]
    expect(any("S5:" in e for e in audit_source_tree(mfs)), "missing wasm_simd128 TU not caught")

    # 33..41. Banned allocations, heaps, floats, STL, exceptions in src/ (plus comment non-false-positive!)
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] += "\n// comment mentioning malloc(1) and double and std::priority_queue\n"
    expect(audit_source_tree(mfs) == [], "comments in src/ must not trigger false positives")

    for snippet, label in [
        ("void* p = malloc(16);", "malloc in src/"),
        ("int* p = new int[4];", "operator new in src/"),
        ("std::vector<int> v;", "std::vector in src/"),
        ("std::priority_queue<int> pq;", "binary heap in src/"),
        ("double x = 1.5;", "double in src/"),
        ("#include <cmath>\n", "<cmath> in src/"),
        ("throw 1;", "throw in src/"),
    ]:
        mfs = clean.clone()
        mfs.files["src/core/ocelot_engine.cpp"] += f"\nvoid bad() {{ {snippet} }}\n"
        expect(any("S6:" in e for e in audit_source_tree(mfs)), f"{label} not caught")

    # 42..43. Dead documented algorithm & floating competitor SHA
    mfs = clean.clone()
    mfs.files["src/core/ocelot_engine.cpp"] = mfs.files["src/core/ocelot_engine.cpp"].replace("gf64_batch_inv(1);", "")
    expect(any("S7:" in e and "gf64_batch_inv" in e for e in audit_source_tree(mfs)), "uncalled gf64_batch_inv not caught")

    mfs = clean.clone()
    mfs.files["bench/competitors.lock"] = mfs.files["bench/competitors.lock"].replace("a" * 40, "main")
    expect(any("S8:" in e for e in audit_source_tree(mfs)), "floating branch in competitors.lock not caught")

    # 44..52. Performance & Non-Regression JSONL Ratchet self-tests
    base_recs = [
        _make_sample_rec("ocelot", "pair3_aes", 8, 1000000, 1000, 1, 68.0, 2.6, 13768),
        _make_sample_rec("ocelot", "pair3_prefix_aes", 8, 1000000, 1000, 1, 49.0, 1.9, 15840),
        _make_sample_rec("ocelot", "singleton_s3_aes", 8, 1000000, 1000, 1, 68.0, 0.35, 18864),
        _make_sample_rec("riblt_go", "sketch", 8, 1000000, 1000, 1, 280.0, 1.0, 43584),
        _make_sample_rec("riblet", "fixed_prefix", 8, 1000000, 1000, 1, 590.0, 1.2, 60677),
    ]
    expect(audit_jsonl_records(base_recs, base_recs) == [], "clean JSONL baseline failed")

    bad_alloc = copy.deepcopy(base_recs)
    bad_alloc[0]["hot_allocations"] = 1
    expect(any("P1:" in e for e in audit_jsonl_records(bad_alloc)), "hot_allocations=1 not caught")

    bad_ver = copy.deepcopy(base_recs)
    bad_ver[0]["verification"] = "mismatch"
    expect(any("P1:" in e for e in audit_jsonl_records(bad_ver)), "silent mismatch not caught")

    bad_g1 = copy.deepcopy(base_recs)
    bad_g1[1]["build_a_ns"] = int(65.0 * 1e6)
    expect(any("P2" in e for e in audit_jsonl_records(bad_g1)), "G1-BUILD > 60ms not caught")

    bad_g2 = copy.deepcopy(base_recs)
    bad_g2[0]["bytes_a_to_b"] = 17500
    expect(any("P3" in e for e in audit_jsonl_records(bad_g2)), "G2-PAIR3 > 16.0 B/diff not caught")

    ok_noise = copy.deepcopy(base_recs)
    ok_noise[0]["build_a_ns"] = int(68.0 * 1.04 * 1e6)  # +4% within 5% band
    expect(audit_jsonl_records(ok_noise, base_recs) == [], "+4% within 5% noise band should pass")

    bad_regr = copy.deepcopy(base_recs)
    bad_regr[0]["build_a_ns"] = int(68.0 * 1.07 * 1e6)  # +7% > 5% band
    expect(any("P4:" in e and "build_a_ns" in e for e in audit_jsonl_records(bad_regr, base_recs)), "+7% build regression not caught")

    bad_wire_regr = copy.deepcopy(base_recs)
    bad_wire_regr[0]["bytes_a_to_b"] = 13769
    expect(any("P4:" in e and "wire byte" in e for e in audit_jsonl_records(bad_wire_regr, base_recs)), "+1B wire regression not caught")

    missing_cell = copy.deepcopy(base_recs[1:])
    expect(any("P4:" in e and "missing baseline cell" in e for e in audit_jsonl_records(missing_cell, base_recs)), "deleted grid row not caught")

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
                    help="Audit benchmark JSONL records against G1-BUILD / G2-PAIR3 / zero-alloc floors")
    ap.add_argument("--baseline-jsonl", type=pathlib.Path, default=None,
                    help="Pinned baseline JSONL for <= 5%% non-regression ratchet")
    ap.add_argument("--candidate-jsonl", type=pathlib.Path, default=None,
                    help="Candidate JSONL to compare against --baseline-jsonl")
    ap.add_argument("--max-regression-pct", type=float, default=5.0,
                    help="Maximum allowed latency regression percentage vs pinned baseline (default: 5.0)")
    args = ap.parse_args(argv)

    if not (args.self_test or args.check_source or args.results_jsonl or args.candidate_jsonl):
        ap.error("specify at least one of --self-test, --check-source, --results-jsonl, or --candidate-jsonl")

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
                f"(Spec Anchor OK, 30/30 OCELOT_1.0 symbols, 8/8 live kernel slots across 9 TUs, "
                f"0 hot-path allocs/heaps/floats/exceptions, 0 root manifests, 9/9 40-hex competitor SHAs)"
            )

    if args.results_jsonl is not None:
        recs = _load_jsonl(args.results_jsonl)
        j_errs = audit_jsonl_records(recs, None, args.max_regression_pct)
        if j_errs:
            all_errors.extend(j_errs)
        else:
            print(f"PASS: --results-jsonl {args.results_jsonl} ({len(recs)} records verified)")

    if args.candidate_jsonl is not None:
        if args.baseline_jsonl is None:
            ap.error("--candidate-jsonl requires --baseline-jsonl")
        base_recs = _load_jsonl(args.baseline_jsonl)
        cand_recs = _load_jsonl(args.candidate_jsonl)
        r_errs = audit_jsonl_records(cand_recs, base_recs, args.max_regression_pct)
        if r_errs:
            all_errors.extend(r_errs)
        else:
            print(
                f"PASS: non-regression ratchet {args.candidate_jsonl} vs {args.baseline_jsonl} "
                f"(<= {args.max_regression_pct:.1f}% band, 0 red cells)"
            )

    if all_errors:
        for e in all_errors:
            print(f"ERROR: {e}", file=sys.stderr)
        print(f"FAIL: {len(all_errors)} gate violation(s)", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
