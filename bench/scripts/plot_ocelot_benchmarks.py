#!/usr/bin/env python3
"""Generate publication-grade benchmark charts for catid/ocelot from validated JSONL.

Strictly 100% JSONL-driven (zero hardcoded benchmark numbers or measured captions),
fail-closed across all 46 OCELOT01 schema fields (mirroring bench/scripts/validate_results.py),
preflights all required groups and repetition completeness before writing any output,
verifies rendered text-to-bar clearance, and passes under -W error::UserWarning.

Usage:
    python3 -B -W error::UserWarning bench/scripts/plot_ocelot_benchmarks.py \
        --input /path/to/ocelot_shootout.jsonl \
        --out-dir docs/charts \
        --cpu-label "AMD Ryzen Threadripper PRO 9985WX (64C)"
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import statistics
import sys
from collections import defaultdict
from typing import Any, Dict, List, Set, Tuple

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import validate_sync_results  # noqa: E402

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
import numpy as np

# Exact 46-field schema matching bench/scripts/validate_results.py
REQUIRED_KEYS: Set[str] = {
    "schema", "run_id", "implementation", "revision", "mode", "profile",
    "host", "architecture", "threads", "trial", "repetition", "seed_hex",
    "workload_sha256", "distribution", "n_a", "n_b", "d", "key_bytes",
    "short_id_bits", "build_a_ns", "build_b_ns", "encode_ns", "serialize_ns",
    "deserialize_ns", "decode_ns", "verify_ns", "insert_ns", "delete_ns",
    "insert_count", "delete_count", "cells_generated", "cell_updates",
    "cells_transmitted", "cells_consumed", "bytes_a_to_b", "bytes_b_to_a",
    "application_bytes", "round_trips", "extensions", "fallbacks",
    "peak_rss_bytes", "allocator_peak_bytes", "hot_allocations",
    "status", "verification", "transcript_id",
}

INT_FIELDS: Set[str] = {
    "schema", "threads", "trial", "repetition", "n_a", "n_b", "d",
    "key_bytes", "short_id_bits", "build_a_ns", "build_b_ns", "encode_ns",
    "serialize_ns", "deserialize_ns", "decode_ns", "verify_ns",
    "insert_count", "delete_count", "cells_generated", "cell_updates",
    "cells_transmitted", "cells_consumed", "bytes_a_to_b", "bytes_b_to_a",
    "application_bytes", "round_trips", "extensions", "fallbacks",
    "peak_rss_bytes",
}

OPT_INT_FIELDS: Set[str] = {
    "insert_ns", "delete_ns", "allocator_peak_bytes", "hot_allocations",
}

STR_FIELDS: Set[str] = {
    "run_id", "implementation", "revision", "mode", "profile", "host",
    "architecture", "seed_hex", "workload_sha256", "distribution", "status",
    "verification",
}

VALID_STATUS: Set[str] = {
    "ok", "unsupported", "infeasible", "timeout", "memory_limit",
    "decode_failed", "verification_failed", "silent_mismatch", "collision_detected",
}
VALID_VERIFY: Set[str] = {"exact_match", "mismatch", "skipped", "failed", "unmeasured"}
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SEED_RE = re.compile(r"^0x[0-9a-f]{16}$")

# Okabe-Ito colorblind-safe palette
C_SYNC = "#047857"         # Deep emerald (Ocelot Sync 1-way rateless)
C_SYNC_TEXT = "#065F46"    # Dark emerald label emphasis
C_OCELOT = "#0072B2"       # Signature vivid blue (streaming PAIR3)
C_OCELOT_ALT = "#56B4E9"   # Sky blue (secondary Ocelot profiles)
C_OCELOT_DARK = "#004C77"  # Deep navy (8T / fastest ISA highlight)
C_COMP_1 = "#E69F00"       # Warm orange (RIBLT-Go / riblt-rs)
C_COMP_2 = "#D55E00"       # Vermilion (rateless_iblt / riblet)
C_COMP_3 = "#CC79A7"       # Muted magenta (negentropy / self_sizing)
C_ORACLE = "#7F8C8D"       # Neutral slate (fixed-capacity oracle-d)
C_GREEN = "#009E73"        # Teal-green (XYZ-Sketch)
C_EDGE = "#1F2933"         # Thin dark bar outline
C_TEXT = "#111827"
C_SUB = "#4B5563"
C_GRID = "#E5E7EB"


def setup_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 9.5,
            "axes.titlesize": 10.8,
            "axes.titleweight": "bold",
            "axes.labelsize": 9.3,
            "axes.labelweight": "bold",
            "axes.edgecolor": "#9CA3AF",
            "axes.linewidth": 0.8,
            "xtick.color": C_TEXT,
            "ytick.color": C_TEXT,
            "text.color": C_TEXT,
            "figure.facecolor": "white",
            "axes.facecolor": "white",
            "savefig.facecolor": "white",
            "savefig.dpi": 200,
        }
    )


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def load_and_validate_jsonl(path: pathlib.Path) -> Tuple[List[Dict[str, Any]], str, str]:
    """Fail-closed 46-field validation mirroring bench/scripts/validate_results.py."""
    if not path.is_file():
        raise SystemExit(f"ERROR: input JSONL not found: {path}")

    rows: List[Dict[str, Any]] = []
    hosts: Set[str] = set()
    archs: Set[str] = set()

    with path.open("r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SystemExit(f"ERROR: {path}:{lineno}: invalid JSON: {exc}") from exc

            if not isinstance(rec, dict):
                raise SystemExit(f"ERROR: {path}:{lineno}: record is not a JSON object")

            keys = set(rec.keys())
            missing = REQUIRED_KEYS - keys
            extra = keys - REQUIRED_KEYS
            if missing or extra:
                raise SystemExit(
                    f"ERROR: {path}:{lineno}: schema key mismatch missing={sorted(missing)} extra={sorted(extra)}"
                )

            if not _is_nonneg_int(rec["schema"]) or rec["schema"] != 1:
                raise SystemExit(f"ERROR: {path}:{lineno}: schema must be integer 1, got {rec['schema']!r}")

            for k in INT_FIELDS:
                if not _is_nonneg_int(rec[k]):
                    raise SystemExit(f"ERROR: {path}:{lineno}: field '{k}' invalid non-negative int: {rec[k]!r}")

            for k in OPT_INT_FIELDS:
                v = rec[k]
                if v is not None and not _is_nonneg_int(v):
                    raise SystemExit(f"ERROR: {path}:{lineno}: optional field '{k}' invalid: {v!r}")

            for k in STR_FIELDS:
                v = rec[k]
                if not isinstance(v, str) or not v:
                    raise SystemExit(f"ERROR: {path}:{lineno}: field '{k}' invalid non-empty string: {v!r}")

            tid = rec["transcript_id"]
            if tid is not None and (not isinstance(tid, str) or not tid):
                raise SystemExit(f"ERROR: {path}:{lineno}: invalid transcript_id: {tid!r}")

            if rec["key_bytes"] not in (4, 8, 16, 32):
                raise SystemExit(f"ERROR: {path}:{lineno}: invalid key_bytes={rec['key_bytes']}")
            if rec["threads"] < 1:
                raise SystemExit(f"ERROR: {path}:{lineno}: threads must be >= 1")
            if not SEED_RE.match(rec["seed_hex"]):
                raise SystemExit(f"ERROR: {path}:{lineno}: invalid seed_hex={rec['seed_hex']!r}")
            if not HEX64_RE.match(rec["workload_sha256"]):
                raise SystemExit(f"ERROR: {path}:{lineno}: invalid workload_sha256={rec['workload_sha256']!r}")
            if rec["status"] not in VALID_STATUS:
                raise SystemExit(f"ERROR: {path}:{lineno}: invalid status={rec['status']!r}")
            if rec["verification"] not in VALID_VERIFY:
                raise SystemExit(f"ERROR: {path}:{lineno}: invalid verification={rec['verification']!r}")

            if rec["status"] == "ok":
                if rec["verification"] != "exact_match":
                    raise SystemExit(
                        f"ERROR: {path}:{lineno}: status=ok requires verification=exact_match, got {rec['verification']!r}"
                    )
                if rec["round_trips"] < 1:
                    raise SystemExit(f"ERROR: {path}:{lineno}: status=ok requires round_trips >= 1")
                if rec["d"] > 0 and (rec["bytes_a_to_b"] + rec["bytes_b_to_a"]) == 0:
                    raise SystemExit(f"ERROR: {path}:{lineno}: status=ok has 0 wire bytes for d={rec['d']}")
                if rec["implementation"] == "ocelot":
                    if rec["hot_allocations"] != 0:
                        raise SystemExit(
                            f"ERROR: {path}:{lineno}: ocelot hot_allocations={rec['hot_allocations']} (must be 0)"
                        )
            hosts.add(rec["host"])
            archs.add(rec["architecture"])
            rows.append(rec)

    if not rows:
        raise SystemExit(f"ERROR: {path}: no JSONL rows loaded")
    if len(hosts) != 1:
        raise SystemExit(f"ERROR: mixed hosts in single JSONL input: {sorted(hosts)}")
    if len(archs) != 1:
        raise SystemExit(f"ERROR: mixed architectures in single JSONL input: {sorted(archs)}")
    return rows, next(iter(hosts)), next(iter(archs))


def aggregate_rows(
    rows: List[Dict[str, Any]],
) -> Dict[Tuple[Any, ...], Dict[str, Any]]:
    """Aggregate by group key, failing closed on mixed ok/non-ok status, non-contiguous reps, or mixed workloads."""
    raw_groups: Dict[Tuple[Any, ...], List[Dict[str, Any]]] = defaultdict(list)
    for r in rows:
        k = (
            r["profile"],
            r["distribution"],
            r["key_bytes"],
            r["n_a"],
            r["d"],
            r["implementation"],
            r["mode"],
            r["threads"],
        )
        raw_groups[k].append(r)

    agg: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    for k, grp in raw_groups.items():
        statuses = {x["status"] for x in grp}
        if statuses != {"ok"}:
            raise SystemExit(
                f"ERROR: group {k} contains non-ok status records: {sorted(statuses)}"
            )
        wls = {(x["workload_sha256"], x["trial"]) for x in grp}
        if len(wls) != 1:
            raise SystemExit(f"ERROR: group {k} mixes multiple (workload_sha256, trial): {wls}")
        revs = {x["revision"] for x in grp}
        if len(revs) != 1:
            raise SystemExit(f"ERROR: group {k} mixes multiple revisions: {revs}")

        reps = sorted(x["repetition"] for x in grp)
        expected_reps = list(range(len(grp)))
        if reps != expected_reps:
            raise SystemExit(
                f"ERROR: group {k} has non-contiguous repetitions {reps} (expected {expected_reps})"
            )

        rtts = {x["round_trips"] for x in grp}
        if len(rtts) != 1:
            raise SystemExit(f"ERROR: group {k} has inconsistent round_trips across reps: {sorted(rtts)}")

        d = max(1, k[4])
        wires = [x["bytes_a_to_b"] + x["bytes_b_to_a"] for x in grp]
        build_ms = statistics.median(x["build_a_ns"] for x in grp) / 1e6
        build_b_ms = statistics.median(x["build_b_ns"] for x in grp) / 1e6
        enc_ms = statistics.median(x["encode_ns"] for x in grp) / 1e6
        dec_ms = statistics.median(x["decode_ns"] for x in grp) / 1e6
        sender_ms = statistics.median(x["build_a_ns"] + x["encode_ns"] for x in grp) / 1e6
        sub3_ms = statistics.median(
            x["build_a_ns"] + x["encode_ns"] + x["decode_ns"] for x in grp
        ) / 1e6
        total7_ms = statistics.median(
            x["build_a_ns"] + x["build_b_ns"] + x["encode_ns"] + x["serialize_ns"]
            + x["deserialize_ns"] + x["decode_ns"] + x["verify_ns"]
            for x in grp
        ) / 1e6
        wire_b = statistics.median(wires)
        agg[k] = {
            "n_reps": len(grp),
            "build_ms": build_ms,
            "build_b_ms": build_b_ms,
            "enc_ms": enc_ms,
            "sender_ms": sender_ms,
            "dec_ms": dec_ms,
            "sub3_ms": sub3_ms,
            "total7_ms": total7_ms,
            "wire_b": wire_b,
            "wires_all": wires,
            "bpd": wire_b / d,
            "rtt": next(iter(rtts)),
        }
    return agg


def require_metric(
    agg: Dict[Tuple[Any, ...], Dict[str, Any]], key: Tuple[Any, ...], min_reps: int = 1
) -> Dict[str, Any]:
    if key not in agg:
        raise SystemExit(f"ERROR: required benchmark cell missing from JSONL: {key}")
    m = agg[key]
    if m["n_reps"] < min_reps:
        raise SystemExit(
            f"ERROR: cell {key} has n_reps={m['n_reps']} < required {min_reps}"
        )
    return m


def fmt_ms(v: float) -> str:
    if v >= 1000.0:
        return f"{v / 1000.0:.2f} s"
    if v >= 100.0:
        return f"{v:.0f} ms"
    if v >= 10.0:
        return f"{v:.1f} ms"
    if v >= 1.0:
        return f"{v:.2f} ms"
    return f"{v:.3f} ms"


def style_axes(ax: plt.Axes, grid_axis: str = "x") -> None:
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.set_axisbelow(True)
    ax.grid(axis=grid_axis, color=C_GRID, linestyle="-", linewidth=0.75)


def check_text_bar_clearance(
    fig: plt.Figure,
    texts: List[plt.Text],
    bars: List[Any],
    min_pad_px: float = 4.0,
) -> None:
    """Fail-closed Matplotlib renderer check ensuring no bar label intersects any non-parent bar patch."""
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    bar_boxes = [b.get_window_extent(renderer) for b in bars]
    for idx, txt in enumerate(texts):
        tb = txt.get_window_extent(renderer)
        for b_idx, bb in enumerate(bar_boxes):
            if b_idx == idx:
                continue
            # Check horizontal & vertical intersection with safety pad
            h_overlap = (tb.x1 + min_pad_px > bb.x0) and (tb.x0 - min_pad_px < bb.x1)
            v_overlap = (tb.y1 > bb.y0) and (tb.y0 < bb.y1)
            if h_overlap and v_overlap:
                raise SystemExit(
                    f"ERROR: rendered label {txt.get_text()!r} (bbox={tb.bounds}) collides with "
                    f"adjacent bar #{b_idx} (bbox={bb.bounds}) within {min_pad_px}px clearance!"
                )


def _label_box_extent(t: plt.Text, renderer: Any) -> Any:
    patch = t.get_bbox_patch()
    if patch is not None:
        return patch.get_window_extent(renderer)
    return mpl_text_extent(t, renderer)


def mpl_text_extent(t: plt.Text, renderer: Any) -> Any:
    return matplotlib.text.Text.get_window_extent(t, renderer)


def check_pareto_clearance(
    fig: plt.Figure,
    ax: plt.Axes,
    texts: List[plt.Text],
    marker_pts: List[Tuple[float, float, str]],
    extra_artists: List[Any],
    min_text_pad_px: float = 4.0,
    marker_rad_px: float = 6.5,
) -> None:
    """Fail-closed Matplotlib renderer check for 2D Pareto panels:
    - zero label-box vs label-box overlap (with min_text_pad_px margin),
    - zero label-box vs scatter-marker collision (with marker_rad_px margin),
    - zero label-box vs legend/extra-box collision,
    - zero label-box clipping outside panel axes bounds.
    """
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    ax_box = ax.get_window_extent(renderer)
    t_boxes = [(t, _label_box_extent(t, renderer)) for t in texts]
    e_boxes = [a.get_window_extent(renderer) for a in extra_artists if a is not None]
    errs: List[str] = []

    for idx, (t1, b1) in enumerate(t_boxes):
        if (
            b1.x0 < ax_box.x0 + 3.0
            or b1.x1 > ax_box.x1 - 3.0
            or b1.y0 < ax_box.y0 + 2.0
            or b1.y1 > ax_box.y1 - 3.0
        ):
            errs.append(
                f"CLIP: {t1.get_text()!r} box=({b1.x0:.1f},{b1.y0:.1f}..{b1.x1:.1f},{b1.y1:.1f}) "
                f"axes=({ax_box.x0:.1f},{ax_box.y0:.1f}..{ax_box.x1:.1f},{ax_box.y1:.1f})"
            )
        for jdx in range(idx + 1, len(t_boxes)):
            t2, b2 = t_boxes[jdx]
            if (
                b1.x1 + min_text_pad_px > b2.x0
                and b1.x0 - min_text_pad_px < b2.x1
                and b1.y1 + min_text_pad_px > b2.y0
                and b1.y0 - min_text_pad_px < b2.y1
            ):
                errs.append(
                    f"OVERLAP: {t1.get_text()!r} ({b1.x0:.1f},{b1.y0:.1f}..{b1.x1:.1f},{b1.y1:.1f}) "
                    f"vs {t2.get_text()!r} ({b2.x0:.1f},{b2.y0:.1f}..{b2.x1:.1f},{b2.y1:.1f})"
                )
        for eb in e_boxes:
            if (
                b1.x1 + min_text_pad_px > eb.x0
                and b1.x0 - min_text_pad_px < eb.x1
                and b1.y1 + min_text_pad_px > eb.y0
                and b1.y0 - min_text_pad_px < eb.y1
            ):
                errs.append(f"LEGEND_COLLIDE: {t1.get_text()!r}")
        for mx, my, mlbl in marker_pts:
            px, py = ax.transData.transform((mx, my))
            if (
                b1.x1 + marker_rad_px > px
                and b1.x0 - marker_rad_px < px
                and b1.y1 + marker_rad_px > py
                and b1.y0 - marker_rad_px < py
            ):
                errs.append(
                    f"MARKER_COVER: {t1.get_text()!r} ({b1.x0:.1f},{b1.y0:.1f}..{b1.x1:.1f},{b1.y1:.1f}) "
                    f"covers {mlbl!r} at px=({px:.1f},{py:.1f})"
                )
    if errs:
        raise SystemExit("ERROR: Pareto label clearance check failed:\n  " + "\n  ".join(errs))


def load_and_validate_sync_d1000(path: pathlib.Path) -> Dict[int, Dict[str, float]]:
    """Fail-closed validation of ocelot_sync_v1 JSONL and extraction of 1T & 8T d=1,000 N=1,000,000 metrics."""
    if not path.is_file():
        raise SystemExit(f"ERROR: sync input JSONL not found: {path}")
    errs, recs = validate_sync_results.validate_records(
        path.read_text(encoding="utf-8").splitlines(), str(path), require_pub_grid=True
    )
    if errs:
        raise SystemExit(f"ERROR: {path} failed validate_sync_results ({errs} error(s))")

    out: Dict[int, Dict[str, float]] = {}
    for kb in (8, 32):
        d1000_all = [
            r
            for r in recs
            if r["key_bytes"] == kb
            and r["d"] == 1000
            and r["n_shared"] == 999500
            and r["d_remote"] == 500
            and r["d_local"] == 500
            and r["mtu_bytes"] == validate_sync_results.PUB_MTU_BYTES
            and r.get("schedule_policy") == "blind_geom16"
            and r.get("max_diff") == 100000
        ]
        if not d1000_all:
            raise SystemExit(f"ERROR: missing canonical d=1000, kb={kb} records in {path}")
        dgrams = {r["datagram_bytes"] for r in d1000_all}
        pays = {r["payload_bytes"] for r in d1000_all}
        if len(dgrams) != 1 or len(pays) != 1:
            raise SystemExit(
                f"ERROR: sync d=1000 kb={kb} wire bytes not invariant across ISAs/modes: "
                f"datagram={sorted(dgrams)} payload={sorted(pays)}"
            )
        by_thr: Dict[int, Dict[str, Any]] = {}
        for thr in (1, 8):
            matches = [
                r
                for r in d1000_all
                if r["isa"] == "AVX512_GFNI_VAES"
                and r["head"] == "G12"
                and r["threads"] == thr
                and r["mode"] == "stateful_borrowed"
            ]
            if len(matches) != 1:
                raise SystemExit(
                    f"ERROR: expected exactly 1 G12 {thr}T stateful_borrowed AVX512_GFNI_VAES d=1000 kb={kb} row, got {len(matches)}"
                )
            by_thr[thr] = matches[0]
        r1 = by_thr[1]
        r8 = by_thr[8]
        out[kb] = {
            "wire_b": float(r8["datagram_bytes"]),
            "payload_b": float(r8["payload_bytes"]),
            "bpd": r8["datagram_bytes"] / 1000.0,
            "payload_bpd": r8["payload_bytes"] / 1000.0,
            "enc_1t_ms": r1["encode_median_ns"] / 1e6,
            "dec_1t_ms": r1["decode_median_ns"] / 1e6,
            "e2e_1t_ms": (r1["encode_median_ns"] + r1["decode_median_ns"]) / 1e6,
            "enc_8t_ms": r8["encode_median_ns"] / 1e6,
            "dec_8t_ms": r8["decode_median_ns"] / 1e6,
            "e2e_8t_ms": (r8["encode_median_ns"] + r8["decode_median_ns"]) / 1e6,
            "frames": float(r8["frames"]),
            "mtu_bytes": float(r8["mtu_bytes"]),
            "ram_mib": (r8["dec_engine_bytes"] + r8["dec_mt_scratch_bytes"]) / (1024.0 * 1024.0),
        }
    return out


def preflight_all_charts(agg: Dict[Tuple[Any, ...], Dict[str, Any]]) -> None:
    """Validate EVERY required group across all 4 charts before writing any PNG."""
    # Chart 1 & 2 (8B & 32B N=1M, d=1,000)
    req_keys: List[Tuple[Any, ...]] = [
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "minisketch", "oracle", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "bulksketch", "bucket16_oracle", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "pair3_20b_aes", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "pair3_aes", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "pair3_aes", 8),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "pair3_prefix_aes", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "pair3_prefix_aes", 8),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "singleton_s3_aes", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "singleton_s3_aes", 8),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "fixed_iblt", "oracle_135", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "fixed_iblt", "doubling", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_go", "streaming", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_rust_stream", "streaming", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_rust_stream", "checked_sketch", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_rust", "progressive_prefix", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_rust", "block", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_go", "sketch", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblet", "streaming", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblet", "fixed_prefix", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "self_sizing", "self_sizing", 1),
        ("profile_c_mempool", "uniform", 8, 1000000, 1000, "negentropy", "vector_unsorted", 1),
        ("profile_b_nostr", "uniform", 32, 1000000, 1000, "ocelot", "pair3_aes", 1),
        ("profile_b_nostr", "uniform", 32, 1000000, 1000, "ocelot", "pair3_aes", 8),
        ("profile_b_nostr", "uniform", 32, 1000000, 1000, "ocelot", "pair3_prefix_aes", 1),
        ("profile_b_nostr", "uniform", 32, 1000000, 1000, "ocelot", "pair3_prefix_aes", 8),
        ("profile_b_nostr", "uniform", 32, 1000000, 1000, "ocelot", "singleton_s3_aes", 1),
        ("profile_b_nostr", "uniform", 32, 1000000, 1000, "ocelot", "singleton_s3_aes", 8),
        ("profile_b_nostr", "uniform", 32, 1000000, 1000, "fixed_iblt", "oracle_135", 1),
        ("profile_b_nostr", "uniform", 32, 1000000, 1000, "riblt_go", "sketch", 1),
        ("profile_b_nostr", "uniform", 32, 1000000, 1000, "riblt_rust", "block", 1),
        ("profile_b_nostr", "uniform", 32, 1000000, 1000, "riblet", "fixed_prefix", 1),
        ("profile_b_nostr", "uniform", 32, 1000000, 1000, "negentropy", "vector_unsorted", 1),
        ("profile_b_nostr", "uniform", 32, 1000000, 1000, "negentropy", "btree_mem", 1),
        # Chart 3 (4 profiles)
        ("profile_a_erlay", "uniform", 4, 4096, 64, "xyz_sketch", "circular_ell6", 1),
        ("profile_a_erlay", "uniform", 4, 4096, 64, "minisketch", "bip330_ext", 1),
        ("profile_a_erlay", "uniform", 4, 4096, 64, "ocelot", "pair3_aes", 1),
        ("profile_a_erlay", "uniform", 4, 4096, 64, "ocelot", "pair3_pkt0_aes", 1),
        ("profile_a_erlay", "uniform", 4, 4096, 64, "riblt_go", "streaming", 1),
        ("profile_b_nostr", "10_hist_holes", 32, 100000, 1000, "ocelot", "pair3_aes", 1),
        ("profile_b_nostr", "recent_tail", 32, 100000, 1000, "ocelot", "pair3_aes", 1),
        ("profile_b_nostr", "uniform", 32, 100000, 1000, "ocelot", "pair3_aes", 1),
        ("profile_b_nostr", "10_hist_holes", 32, 100000, 1000, "negentropy", "btree_mem", 1),
        ("profile_b_nostr", "recent_tail", 32, 100000, 1000, "negentropy", "btree_mem", 1),
        ("profile_b_nostr", "uniform", 32, 100000, 1000, "negentropy", "btree_mem", 1),
        ("profile_c_mempool", "churn", 8, 250000, 2000, "ocelot", "pair3_aes", 8),
        ("profile_c_mempool", "churn", 8, 250000, 2000, "ocelot", "pair3_aes", 1),
        ("profile_c_mempool", "churn", 8, 250000, 2000, "ocelot", "singleton_s3_aes", 1),
        ("profile_c_mempool", "churn", 8, 250000, 2000, "riblt_go", "sketch", 1),
        ("profile_c_mempool", "churn", 8, 250000, 2000, "self_sizing", "self_sizing", 1),
        ("profile_d_crdt", "10_writer_bursts", 32, 100000, 500, "ocelot", "pair3_aes", 8),
        ("profile_d_crdt", "10_writer_bursts", 32, 100000, 500, "ocelot", "pair3_aes", 1),
        ("profile_d_crdt", "10_writer_bursts", 32, 100000, 500, "riblt_rust_stream", "streaming", 1),
    ]
    for mode in (
        "pair3_aes@scalar",
        "pair3_aes@ssse3",
        "pair3_aes@avx2",
        "pair3_aes@avx2_gfni",
        "pair3_aes@avx512",
        "pair3_aes@avx512_gfni_vaes",
    ):
        req_keys.append(("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", mode, 1))
        req_keys.append(("profile_b_nostr", "uniform", 32, 1000000, 1000, "ocelot", mode, 1))

    for k in req_keys:
        require_metric(agg, k)

    # Assert exact wire equality before combining Go & Rust streaming label in Chart 1
    go_s = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_go", "streaming", 1)]
    rs_s = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_rust_stream", "streaming", 1)]
    if go_s["wires_all"] != rs_s["wires_all"]:
        raise SystemExit(
            f"ERROR: cannot combine RIBLT-Go & riblt-rs streaming points: {go_s['wires_all']} != {rs_s['wires_all']}"
        )

    # Assert per-repetition ISA wire-byte invariance across all 6 ISAs for 8B & 32B
    for prof, kb in (("profile_c_mempool", 8), ("profile_b_nostr", 32)):
        all_wires: Set[int] = set()
        for mode in (
            "pair3_aes@scalar",
            "pair3_aes@ssse3",
            "pair3_aes@avx2",
            "pair3_aes@avx2_gfni",
            "pair3_aes@avx512",
            "pair3_aes@avx512_gfni_vaes",
        ):
            all_wires.update(agg[(prof, "uniform", kb, 1000000, 1000, "ocelot", mode, 1)]["wires_all"])
        if len(all_wires) != 1:
            raise SystemExit(
                f"ERROR: per-repetition ISA wire length mismatch for {kb}B: {sorted(all_wires)}"
            )


def plot_wire_efficiency(
    agg: Dict[Tuple[Any, ...], Dict[str, Any]],
    sync_d1000: Dict[int, Dict[str, float]],
    out_path: pathlib.Path,
    cpu_label: str,
) -> None:
    """Chart 1: 2-Panel 2D Pareto Frontier — Wire Bytes/Diff (Y) vs. End-to-End CPU Time (X, log ms)."""
    from matplotlib.lines import Line2D

    # --- Panel A (8 B, N = 1,000,000, d = 1,000) certified JSONL rows ---
    sy8 = sync_d1000[8]
    oc8_20b_1t = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "pair3_20b_aes", 1)]
    oc8_21b_1t = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "pair3_aes", 1)]
    oc8_21b_8t = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "pair3_aes", 8)]

    rg8_str = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_go", "streaming", 1)]
    rrs8_str = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_rust_stream", "streaming", 1)]
    rr8_prog = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_rust", "progressive_prefix", 1)]
    rb8_str = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblet", "streaming", 1)]
    fi8_dbl = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "fixed_iblt", "doubling", 1)]
    ss8 = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "self_sizing", "self_sizing", 1)]
    neg8 = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "negentropy", "vector_unsorted", 1)]

    ms8_ora = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "minisketch", "oracle", 1)]
    bs8_ora = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "bulksketch", "bucket16_oracle", 1)]
    fi8_ora = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "fixed_iblt", "oracle_135", 1)]
    rg8_sk = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_go", "sketch", 1)]
    rr8_blk = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_rust", "block", 1)]
    rb8_pre = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblet", "fixed_prefix", 1)]

    # --- Panel B (32 B, N = 1,000,000, d = 1,000) certified JSONL rows ---
    sy32 = sync_d1000[32]
    oc32_1t = agg[("profile_b_nostr", "uniform", 32, 1000000, 1000, "ocelot", "pair3_aes", 1)]
    oc32_8t = agg[("profile_b_nostr", "uniform", 32, 1000000, 1000, "ocelot", "pair3_aes", 8)]

    fi32_ora = agg[("profile_b_nostr", "uniform", 32, 1000000, 1000, "fixed_iblt", "oracle_135", 1)]
    rg32_sk = agg[("profile_b_nostr", "uniform", 32, 1000000, 1000, "riblt_go", "sketch", 1)]
    rr32_blk = agg[("profile_b_nostr", "uniform", 32, 1000000, 1000, "riblt_rust", "block", 1)]
    rb32_pre = agg[("profile_b_nostr", "uniform", 32, 1000000, 1000, "riblet", "fixed_prefix", 1)]
    neg32 = agg[("profile_b_nostr", "uniform", 32, 1000000, 1000, "negentropy", "vector_unsorted", 1)]

    # Derived speedup / wire ratios (100% JSONL-computed, fail-closed sanity bounds)
    wire_ratio_8 = rg8_str["bpd"] / sy8["bpd"]
    cpu_ratio_rg_8 = rg8_str["sub3_ms"] / sy8["e2e_8t_ms"]
    cpu_ratio_ms_8 = ms8_ora["sub3_ms"] / sy8["e2e_8t_ms"]
    wire_ratio_32 = rg32_sk["bpd"] / sy32["bpd"]
    cpu_ratio_rg_32 = rg32_sk["sub3_ms"] / sy32["e2e_8t_ms"]
    if not (3.0 <= wire_ratio_8 <= 4.0 and 250.0 <= cpu_ratio_rg_8 <= 400.0 and 300.0 <= cpu_ratio_ms_8 <= 400.0):
        raise SystemExit(
            f"ERROR: unexpected 8B Pareto ratios: wire={wire_ratio_8:.2f}x, "
            f"rg_cpu={cpu_ratio_rg_8:.1f}x, ms_cpu={cpu_ratio_ms_8:.1f}x"
        )

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.8, 7.15))

    def style_pareto_panel(
        ax: plt.Axes,
        raw_kb: float,
        ymax: float,
        title: str,
        stream_8t: Tuple[float, float],
        sync_8t: Tuple[float, float],
    ) -> List[plt.Text]:
        ax.set_facecolor("#FAFCFF")
        ax.set_xscale("log")
        ax.set_xlim(1.5, 9200.0)
        ax.set_ylim(0.0, ymax)
        ax.xaxis.set_major_locator(ticker.FixedLocator([2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000]))
        ax.xaxis.set_major_formatter(
            ticker.FuncFormatter(lambda x, _: f"{int(x/1000)} s" if x >= 1000 else f"{x:g} ms")
        )
        ax.xaxis.set_minor_formatter(ticker.NullFormatter())
        ax.grid(True, which="major", color="#E2E8F0", linestyle="-", linewidth=0.8, zorder=0)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.spines["left"].set_color("#64748B")
        ax.spines["bottom"].set_color("#64748B")
        ax.set_title(title, pad=10, fontsize=10.9, fontweight="bold", color="#0F172A")
        ax.set_xlabel("End-to-End CPU Time: Sender Build/Encode + Receiver Decode (log scale) — Faster ←", fontsize=9.1)
        ax.set_ylabel("Wire Bytes per Difference (B/diff) — Less Wire ↓", fontsize=9.2)

        # Information-theoretic raw key floor (< raw_kb is impossible without prior compression)
        ax.axhspan(0.0, raw_kb, facecolor="#E2E8F0", alpha=0.45, zorder=1)
        ax.axhline(raw_kb, color="#334155", linestyle=(0, (2.2, 2.2)), linewidth=1.35, zorder=2)

        # Soft Ocelot Unknown-d Pareto Frontier curve & shaded dominance corner
        x_p1, y_p1 = stream_8t
        x_p2, y_p2 = sync_8t
        xs_curve = np.geomspace(x_p1, x_p2, 40)
        ts = (np.log(xs_curve) - np.log(x_p1)) / (np.log(x_p2) - np.log(x_p1))
        ys_curve = y_p1 + (y_p2 - y_p1) * (1.0 - (1.0 - ts) ** 1.35)
        poly_x = [1.5, x_p1] + list(xs_curve) + [x_p2, 1.5]
        poly_y = [y_p1, y_p1] + list(ys_curve) + [raw_kb, raw_kb]
        ax.fill(poly_x, poly_y, facecolor="#CCFBF1", alpha=0.52, edgecolor="none", zorder=1.5)
        ax.plot(
            [x_p1] + list(xs_curve),
            [ymax * 0.28 if raw_kb < 16 else ymax * 0.44] + list(ys_curve),
            color="#0D9488",
            linestyle=(0, (4.0, 2.4)),
            linewidth=1.7,
            alpha=0.85,
            zorder=2.5,
        )
        return []

    def add_callout(
        ax: plt.Axes,
        texts_out: List[plt.Text],
        xy: Tuple[float, float],
        xytext: Tuple[float, float],
        label: str,
        color: str = C_TEXT,
        weight: str = "normal",
        ha: str = "left",
        va: str = "center",
        box_fc: str = "white",
        box_ec: str = "#CBD5E1",
        arrow: bool = True,
        fs: float = 8.05,
    ) -> plt.Text:
        ap = (
            {
                "arrowstyle": "-|>,head_length=0.35,head_width=0.2",
                "color": color if weight == "bold" else "#64748B",
                "lw": 0.95,
                "shrinkA": 2,
                "shrinkB": 5,
            }
            if arrow
            else None
        )
        ann = ax.annotate(
            label,
            xy=xy,
            xytext=xytext,
            ha=ha,
            va=va,
            fontsize=fs,
            fontweight=weight,
            color=color,
            bbox={
                "boxstyle": "round,pad=0.24",
                "facecolor": box_fc,
                "edgecolor": box_ec,
                "linewidth": 0.75,
                "alpha": 0.95,
            },
            arrowprops=ap,
            zorder=7,
        )
        texts_out.append(ann)
        return ann

    # =========================================================================
    # PANEL A: 8-Byte Keys (N = 1,000,000, d = 1,000)
    # =========================================================================
    txts_a = style_pareto_panel(
        ax1,
        raw_kb=8.0,
        ymax=82.0,
        title="A. 8-Byte Keys / 64-bit IDs  (N = 1,000,000, d = 1,000)",
        stream_8t=(oc8_21b_8t["sub3_ms"], oc8_21b_8t["bpd"]),
        sync_8t=(sy8["e2e_8t_ms"], sy8["bpd"]),
    )
    pts_a: List[Tuple[float, float, str]] = []

    txts_a.append(
        ax1.text(
            1.78,
            3.8,
            "8.00 B/diff Theoretical Raw-Key Floor (0% wire overhead)",
            ha="left",
            va="center",
            fontsize=7.9,
            fontweight="bold",
            color="#334155",
            zorder=6,
        )
    )
    txts_a.append(
        ax1.text(
            1.82,
            77.2,
            "↙ Better (Ocelot Frontier)",
            ha="left",
            va="center",
            fontsize=8.15,
            fontweight="bold",
            color="#0F766E",
            bbox={"boxstyle": "round,pad=0.25", "facecolor": "#F0FDFA", "edgecolor": "#5EEAD4", "lw": 0.9},
            zorder=6,
        )
    )

    # 1T -> 8T multi-core scaling arrows for Ocelot
    ax1.annotate(
        "",
        xy=(sy8["e2e_8t_ms"], sy8["bpd"]),
        xytext=(sy8["e2e_1t_ms"], sy8["bpd"]),
        arrowprops={"arrowstyle": "-|>,head_length=0.45,head_width=0.25", "color": C_SYNC, "lw": 1.6, "shrinkA": 5, "shrinkB": 7},
        zorder=4.5,
    )
    ax1.annotate(
        "",
        xy=(oc8_21b_8t["sub3_ms"], oc8_21b_8t["bpd"]),
        xytext=(oc8_21b_1t["sub3_ms"], oc8_21b_1t["bpd"]),
        arrowprops={"arrowstyle": "-|>,head_length=0.45,head_width=0.25", "color": C_OCELOT, "lw": 1.6, "shrinkA": 5, "shrinkB": 7},
        zorder=4.5,
    )

    # Plot Ocelot markers (Sync = emerald, Stream = blue; Star = 8T, Circle = 1T)
    ax1.scatter([sy8["e2e_8t_ms"]], [sy8["bpd"]], marker="*", s=250, facecolor=C_SYNC, edgecolor="#022C22", linewidth=1.1, zorder=6)
    ax1.scatter([sy8["e2e_1t_ms"]], [sy8["bpd"]], marker="o", s=86, facecolor="#10B981", edgecolor="#022C22", linewidth=1.0, zorder=5.8)
    ax1.scatter([oc8_21b_8t["sub3_ms"]], [oc8_21b_8t["bpd"]], marker="*", s=235, facecolor=C_OCELOT, edgecolor="#082F49", linewidth=1.1, zorder=6)
    ax1.scatter([oc8_21b_1t["sub3_ms"]], [oc8_21b_1t["bpd"]], marker="o", s=82, facecolor=C_OCELOT_ALT, edgecolor="#082F49", linewidth=1.0, zorder=5.8)
    ax1.scatter([oc8_20b_1t["sub3_ms"]], [oc8_20b_1t["bpd"]], marker="o", s=68, facecolor=C_OCELOT_ALT, edgecolor="#082F49", linewidth=0.9, zorder=5.7)
    pts_a.extend([
        (sy8["e2e_8t_ms"], sy8["bpd"], "Ocelot Sync 8T"),
        (sy8["e2e_1t_ms"], sy8["bpd"], "Ocelot Sync 1T"),
        (oc8_21b_8t["sub3_ms"], oc8_21b_8t["bpd"], "Ocelot Stream 8T"),
        (oc8_21b_1t["sub3_ms"], oc8_21b_1t["bpd"], "Ocelot Stream 21B 1T"),
        (oc8_20b_1t["sub3_ms"], oc8_20b_1t["bpd"], "Ocelot Stream 20B 1T"),
    ])

    # Plot OSS Rateless / Multi-RTT Unknown-d Competitors (filled warm squares)
    rateless_comp_a = [
        (rg8_str["sub3_ms"], rg8_str["bpd"], C_COMP_1, "RIBLT-Go streaming"),
        (rrs8_str["sub3_ms"], rrs8_str["bpd"], C_COMP_1, "riblt-rs streaming"),
        (rr8_prog["sub3_ms"], rr8_prog["bpd"], C_COMP_2, "rateless_iblt progressive"),
        (rb8_str["sub3_ms"], rb8_str["bpd"], C_COMP_2, "riblet streaming"),
        (fi8_dbl["sub3_ms"], fi8_dbl["bpd"], C_COMP_3, "Fixed-IBLT doubling"),
        (ss8["sub3_ms"], ss8["bpd"], C_COMP_3, "Self-Sizing IBLT"),
    ]
    for mx, my, mcol, mlbl in rateless_comp_a:
        ax1.scatter([mx], [my], marker="s", s=74, facecolor=mcol, edgecolor=C_EDGE, linewidth=0.95, zorder=5.2)
        pts_a.append((mx, my, mlbl))

    # Plot Oracle-d Baselines (hollow white-filled slate triangles)
    oracle_a = [
        (ms8_ora["sub3_ms"], ms8_ora["bpd"], "minisketch oracle*"),
        (bs8_ora["sub3_ms"], bs8_ora["bpd"], "BulkSketch oracle*"),
        (fi8_ora["sub3_ms"], fi8_ora["bpd"], "Fixed-IBLT oracle*"),
        (rg8_sk["sub3_ms"], rg8_sk["bpd"], "RIBLT-Go sketch*"),
        (rr8_blk["sub3_ms"], rr8_blk["bpd"], "rateless_iblt block*"),
        (rb8_pre["sub3_ms"], rb8_pre["bpd"], "riblet prefix*"),
    ]
    for mx, my, mlbl in oracle_a:
        ax1.scatter([mx], [my], marker="^", s=86, facecolor="white", edgecolor="#475569", linewidth=1.65, zorder=5.0)
        pts_a.append((mx, my, mlbl))

    # Panel A non-overlapping callouts (all verified by check_pareto_clearance)
    add_callout(
        ax1, txts_a,
        xy=(oc8_21b_8t["sub3_ms"], oc8_21b_8t["bpd"]),
        xytext=(1.75, 38.5),
        label=f"Ocelot Stream PAIR3 ({oc8_21b_8t['rtt']} RTT)\n{oc8_21b_8t['bpd']:.2f} B/d @ {fmt_ms(oc8_21b_8t['sub3_ms'])} (8T)\n{oc8_20b_1t['bpd']:.2f} B/d @ {fmt_ms(oc8_20b_1t['sub3_ms'])} (1T)",
        color=C_OCELOT_DARK, weight="bold", ha="left", box_fc="#EFF6FF", box_ec="#93C5FD",
    )
    add_callout(
        ax1, txts_a,
        xy=(sy8["e2e_1t_ms"], sy8["bpd"]),
        xytext=(74.0, 11.2),
        label=f"Ocelot Sync (0 RTT, 1-way)\n{sy8['bpd']:.2f} B/d @ {fmt_ms(sy8['e2e_8t_ms'])} (8T) / {fmt_ms(sy8['e2e_1t_ms'])} (1T)",
        color=C_SYNC_TEXT, weight="bold", ha="left", box_fc="#ECFDF5", box_ec="#6EE7B7",
    )
    add_callout(
        ax1, txts_a,
        xy=(bs8_ora["sub3_ms"], bs8_ora["bpd"]),
        xytext=(38.0, 21.8),
        label=f"BulkSketch (oracle d)*\n{bs8_ora['bpd']:.2f} B/d @ {fmt_ms(bs8_ora['sub3_ms'])}",
        color="#475569", ha="left", fs=7.8,
    )
    add_callout(
        ax1, txts_a,
        xy=(fi8_ora["sub3_ms"], fi8_ora["bpd"]),
        xytext=(3.2, 24.5),
        label=f"Fixed-IBLT (oracle)*\n{fi8_ora['bpd']:.1f} B/d @ {fmt_ms(fi8_ora['sub3_ms'])}",
        color="#475569", ha="left", fs=7.8,
    )
    add_callout(
        ax1, txts_a,
        xy=(ss8["sub3_ms"], ss8["bpd"]),
        xytext=(25.0, 68.0),
        label=f"Self-Sizing IBLT ({ss8['rtt']} RTT)\n{ss8['bpd']:.1f} B/d @ {fmt_ms(ss8['sub3_ms'])}",
        color=C_TEXT, ha="right", fs=7.85,
    )
    add_callout(
        ax1, txts_a,
        xy=(fi8_dbl["sub3_ms"], fi8_dbl["bpd"]),
        xytext=(66.0, 58.5),
        label=f"Fixed-IBLT doubling ({fi8_dbl['rtt']} RTT)\n{fi8_dbl['bpd']:.1f} B/d @ {fmt_ms(fi8_dbl['sub3_ms'])}",
        color=C_TEXT, ha="right", fs=7.85,
    )
    add_callout(
        ax1, txts_a,
        xy=(neg8["sub3_ms"], 81.2),
        xytext=(145.0, 76.8),
        label=f"↑ Negentropy ({neg8['rtt']} RTT): {neg8['bpd']:,.0f} B/d @ {fmt_ms(neg8['sub3_ms'])} (off-scale)",
        color="#701A75", ha="left", box_fc="#FDF4FF", box_ec="#F0ABFC", fs=7.8,
    )
    add_callout(
        ax1, txts_a,
        xy=(rg8_sk["sub3_ms"], rg8_sk["bpd"]),
        xytext=(132.0, 50.8),
        label=f"RIBLT-Go sketch*\n{rg8_sk['bpd']:.1f} B/d @ {fmt_ms(rg8_sk['sub3_ms'])}",
        color="#475569", ha="right", fs=7.8,
    )
    add_callout(
        ax1, txts_a,
        xy=(rr8_blk["sub3_ms"], rr8_blk["bpd"]),
        xytext=(315.0, 40.5),
        label=f"rateless_iblt block*: {rr8_blk['bpd']:.1f} B/d @ {fmt_ms(rr8_blk['sub3_ms'])}",
        color="#475569", ha="right", fs=7.8,
    )
    add_callout(
        ax1, txts_a,
        xy=(rb8_pre["sub3_ms"], rb8_pre["bpd"]),
        xytext=(640.0, 63.0),
        label=f"riblet prefix*: {rb8_pre['bpd']:.1f} B/d @ {fmt_ms(rb8_pre['sub3_ms'])}",
        color="#475569", ha="left", fs=7.8,
    )
    add_callout(
        ax1, txts_a,
        xy=(rr8_prog["sub3_ms"], rr8_prog["bpd"]),
        xytext=(355.0, 28.8),
        label=f"rateless_iblt ({rr8_prog['rtt']} RTT)\n{rr8_prog['bpd']:.1f} B/d @ {fmt_ms(rr8_prog['sub3_ms'])}",
        color="#9A3412", weight="bold", ha="right", box_fc="#FFF7ED", box_ec="#FDBA74", fs=7.85,
    )
    add_callout(
        ax1, txts_a,
        xy=(rb8_str["sub3_ms"], rb8_str["bpd"]),
        xytext=(7800.0, 52.8),
        label=f"riblet ({rb8_str['rtt']} RTT): {rb8_str['bpd']:.1f} B/d @ {fmt_ms(rb8_str['sub3_ms'])}",
        color="#9A3412", ha="right", box_fc="#FFF7ED", box_ec="#FDBA74", fs=7.85,
    )
    add_callout(
        ax1, txts_a,
        xy=(rg8_str["sub3_ms"], rg8_str["bpd"]),
        xytext=(7800.0, 40.0),
        label=f"RIBLT-Go / riblt-rs ({rg8_str['rtt']} RTT)\n{rg8_str['bpd']:.2f} B/d @ {fmt_ms(rg8_str['sub3_ms'])}",
        color="#92400E", weight="bold", ha="right", box_fc="#FEF3C7", box_ec="#FCD34D", fs=7.9,
    )
    add_callout(
        ax1, txts_a,
        xy=(ms8_ora["sub3_ms"], ms8_ora["bpd"]),
        xytext=(7800.0, 20.5),
        label=f"minisketch (oracle d)*\n{ms8_ora['bpd']:.2f} B/d @ {fmt_ms(ms8_ora['sub3_ms'])} ({cpu_ratio_ms_8:.0f}× slower;\nfails completely if true d > guess)",
        color="#334155", weight="bold", ha="right", box_fc="#F8FAFC", box_ec="#94A3B8", fs=7.8,
    )

    # =========================================================================
    # PANEL B: 32-Byte Keys / SHA-256 (N = 1,000,000, d = 1,000)
    # =========================================================================
    txts_b = style_pareto_panel(
        ax2,
        raw_kb=32.0,
        ymax=122.0,
        title="B. 32-Byte Keys / SHA-256  (N = 1,000,000, d = 1,000)",
        stream_8t=(oc32_8t["sub3_ms"], oc32_8t["bpd"]),
        sync_8t=(sy32["e2e_8t_ms"], sy32["bpd"]),
    )
    pts_b: List[Tuple[float, float, str]] = []

    txts_b.append(
        ax2.text(
            1.78,
            15.5,
            "32.00 B/diff Theoretical Raw-Key Floor (0% wire overhead)\n"
            "64-bit-only libraries (minisketch, BulkSketch, riblt-rs) cannot reconcile 32 B keys",
            ha="left",
            va="center",
            fontsize=7.85,
            fontweight="bold",
            color="#334155",
            zorder=6,
        )
    )
    txts_b.append(
        ax2.text(
            1.82,
            114.8,
            "↙ Better (Ocelot Frontier)",
            ha="left",
            va="center",
            fontsize=8.1,
            fontweight="bold",
            color="#0F766E",
            bbox={"boxstyle": "round,pad=0.25", "facecolor": "#F0FDFA", "edgecolor": "#5EEAD4", "lw": 0.9},
            zorder=6,
        )
    )

    # 1T -> 8T scaling arrows
    ax2.annotate(
        "",
        xy=(sy32["e2e_8t_ms"], sy32["bpd"]),
        xytext=(sy32["e2e_1t_ms"], sy32["bpd"]),
        arrowprops={"arrowstyle": "-|>,head_length=0.45,head_width=0.25", "color": C_SYNC, "lw": 1.6, "shrinkA": 5, "shrinkB": 7},
        zorder=4.5,
    )
    ax2.annotate(
        "",
        xy=(oc32_8t["sub3_ms"], oc32_8t["bpd"]),
        xytext=(oc32_1t["sub3_ms"], oc32_1t["bpd"]),
        arrowprops={"arrowstyle": "-|>,head_length=0.45,head_width=0.25", "color": C_OCELOT, "lw": 1.6, "shrinkA": 5, "shrinkB": 7},
        zorder=4.5,
    )

    ax2.scatter([sy32["e2e_8t_ms"]], [sy32["bpd"]], marker="*", s=250, facecolor=C_SYNC, edgecolor="#022C22", linewidth=1.1, zorder=6)
    ax2.scatter([sy32["e2e_1t_ms"]], [sy32["bpd"]], marker="o", s=86, facecolor="#10B981", edgecolor="#022C22", linewidth=1.0, zorder=5.8)
    ax2.scatter([oc32_8t["sub3_ms"]], [oc32_8t["bpd"]], marker="*", s=235, facecolor=C_OCELOT, edgecolor="#082F49", linewidth=1.1, zorder=6)
    ax2.scatter([oc32_1t["sub3_ms"]], [oc32_1t["bpd"]], marker="o", s=82, facecolor=C_OCELOT_ALT, edgecolor="#082F49", linewidth=1.0, zorder=5.8)
    pts_b.extend([
        (sy32["e2e_8t_ms"], sy32["bpd"], "Ocelot Sync 32B 8T"),
        (sy32["e2e_1t_ms"], sy32["bpd"], "Ocelot Sync 32B 1T"),
        (oc32_8t["sub3_ms"], oc32_8t["bpd"], "Ocelot Stream 32B 8T"),
        (oc32_1t["sub3_ms"], oc32_1t["bpd"], "Ocelot Stream 32B 1T"),
    ])

    oracle_b = [
        (fi32_ora["sub3_ms"], fi32_ora["bpd"], "Fixed-IBLT 32B oracle*"),
        (rg32_sk["sub3_ms"], rg32_sk["bpd"], "RIBLT-Go 32B sketch*"),
        (rr32_blk["sub3_ms"], rr32_blk["bpd"], "rateless_iblt 32B block*"),
        (rb32_pre["sub3_ms"], rb32_pre["bpd"], "riblet 32B prefix*"),
    ]
    for mx, my, mlbl in oracle_b:
        ax2.scatter([mx], [my], marker="^", s=86, facecolor="white", edgecolor="#475569", linewidth=1.65, zorder=5.0)
        pts_b.append((mx, my, mlbl))

    add_callout(
        ax2, txts_b,
        xy=(oc32_8t["sub3_ms"], oc32_8t["bpd"]),
        xytext=(5.8, 53.5),
        label=f"Ocelot Stream KEY256_PAIR3 ({oc32_8t['rtt']} RTT)\n{oc32_8t['bpd']:.2f} B/d @ {fmt_ms(oc32_8t['sub3_ms'])} (8T) / {fmt_ms(oc32_1t['sub3_ms'])} (1T)",
        color=C_OCELOT_DARK, weight="bold", ha="left", box_fc="#EFF6FF", box_ec="#93C5FD",
    )
    add_callout(
        ax2, txts_b,
        xy=(sy32["e2e_1t_ms"], sy32["bpd"]),
        xytext=(108.0, 39.2),
        label=f"Ocelot Sync (0 RTT, 1-way)\n{sy32['bpd']:.2f} B/d (+{(sy32['bpd']/32.0 - 1.0)*100:.0f}% framed / +{(sy32['payload_bpd']/32.0 - 1.0)*100:.1f}% payload)\n@ {fmt_ms(sy32['e2e_8t_ms'])} (8T) / {fmt_ms(sy32['e2e_1t_ms'])} (1T)",
        color=C_SYNC_TEXT, weight="bold", ha="left", box_fc="#ECFDF5", box_ec="#6EE7B7",
    )
    add_callout(
        ax2, txts_b,
        xy=(fi32_ora["sub3_ms"], fi32_ora["bpd"]),
        xytext=(24.0, 68.5),
        label=f"Fixed-IBLT (oracle 1.35x)*\n{fi32_ora['bpd']:.1f} B/d @ {fmt_ms(fi32_ora['sub3_ms'])}",
        color="#475569", ha="left", fs=7.9,
    )
    add_callout(
        ax2, txts_b,
        xy=(rg32_sk["sub3_ms"], rg32_sk["bpd"]),
        xytext=(225.0, 81.5),
        label=f"RIBLT-Go (fixed sketch)*\n{rg32_sk['bpd']:.2f} B/d @ {fmt_ms(rg32_sk['sub3_ms'])} ({wire_ratio_32:.2f}× more wire)",
        color="#475569", ha="right", fs=7.9,
    )
    add_callout(
        ax2, txts_b,
        xy=(rb32_pre["sub3_ms"], rb32_pre["bpd"]),
        xytext=(430.0, 105.0),
        label=f"riblet (fixed prefix)*\n{rb32_pre['bpd']:.1f} B/d @ {fmt_ms(rb32_pre['sub3_ms'])}",
        color="#475569", ha="right", fs=7.9,
    )
    add_callout(
        ax2, txts_b,
        xy=(rr32_blk["sub3_ms"], rr32_blk["bpd"]),
        xytext=(1120.0, 84.0),
        label=f"rateless_iblt (block)*\n{rr32_blk['bpd']:.2f} B/d @ {fmt_ms(rr32_blk['sub3_ms'])}",
        color="#475569", ha="left", fs=7.9,
    )
    add_callout(
        ax2, txts_b,
        xy=(neg32["sub3_ms"], 120.8),
        xytext=(180.0, 114.8),
        label=f"↑ Negentropy ({neg32['rtt']} RTT): {neg32['bpd']:,.0f} B/d @ {fmt_ms(neg32['sub3_ms'])} (off-scale)",
        color="#701A75", ha="left", box_fc="#FDF4FF", box_ec="#F0ABFC", fs=7.8,
    )

    # Shared top-level legend below suptitle (above panels -> zero collision with panel data!)
    legend_handles = [
        Line2D([0], [0], marker="*", color="none", markerfacecolor=C_SYNC, markeredgecolor="#022C22", markersize=12.5, label="Ocelot Sync 8T (0 RTT, 1-way, unknown d)"),
        Line2D([0], [0], marker="*", color="none", markerfacecolor=C_OCELOT, markeredgecolor="#082F49", markersize=12.5, label="Ocelot Stream 8T (1 RTT, live mutable)"),
        Line2D([0], [0], marker="o", color="none", markerfacecolor="#10B981", markeredgecolor="#022C22", markersize=7.5, label="Ocelot 1T (single-core → 8-core arrow)"),
        Line2D([0], [0], marker="s", color="none", markerfacecolor=C_COMP_1, markeredgecolor=C_EDGE, markersize=7.8, label="OSS Rateless / Multi-RTT (unknown d, 1T)"),
        Line2D([0], [0], marker="^", color="none", markerfacecolor="white", markeredgecolor="#475569", markeredgewidth=1.6, markersize=8.2, label="Oracle-d Baseline* (requires knowing d in advance, 1T)"),
    ]
    fig.legend(
        handles=legend_handles,
        loc="upper center",
        bbox_to_anchor=(0.5, 0.905),
        ncol=3,
        frameon=True,
        facecolor="#F8FAFC",
        edgecolor="#CBD5E1",
        fontsize=8.35,
        columnspacing=1.3,
        handletextpad=0.5,
    )

    fig.suptitle(
        f"Set-Reconciliation 2D Pareto Frontier: Wire Overhead vs. End-to-End CPU Time  (N = 1,000,000 Keys, d = 1,000)\n"
        f"Ocelot Sync uses {wire_ratio_8:.2f}× less wire & {cpu_ratio_rg_8:.0f}× less CPU than RIBLT-Go (8 B), and "
        f"{wire_ratio_32:.2f}× less wire & {cpu_ratio_rg_32:.0f}× less CPU than RIBLT-Go sketch* (32 B) — in 0 RTT with no d guess",
        fontsize=11.35,
        fontweight="bold",
        y=0.985,
        color="#0F172A",
    )
    fig.text(
        0.5,
        0.011,
        f"X-axis plots median end-to-end active CPU time: sender build + encode + receiver decode (OCELOT01 sub3_ms) and sender encode + receiver decode (ocelot_sync_v1, < {sy32['ram_mib']:.1f} MiB decoder+MT RAM).\n"
        f"Y-axis plots full transmitted wire bytes/diff (Ocelot Sync includes {int(sy8['mtu_bytes']):,} B-MTU OCSY 1.0 headers + DualVtc128: {sy8['bpd']:.2f} / {sy32['bpd']:.2f} B/d framed, "
        f"{sy8['payload_bpd']:.2f} / {sy32['payload_bpd']:.2f} B/d payload).  *Hollow triangles cheat with oracle d.  Host: {cpu_label}.",
        ha="center",
        va="bottom",
        fontsize=7.85,
        color=C_SUB,
    )
    fig.subplots_adjust(left=0.055, right=0.985, top=0.79, bottom=0.145, wspace=0.15)
    check_pareto_clearance(fig, ax1, txts_a, pts_a, [], min_text_pad_px=4.0, marker_rad_px=6.5)
    check_pareto_clearance(fig, ax2, txts_b, pts_b, [], min_text_pad_px=4.0, marker_rad_px=6.5)
    fig.savefig(out_path, dpi=200)
    plt.close(fig)


def plot_cpu_speed(
    agg: Dict[Tuple[Any, ...], Dict[str, Any]], out_path: pathlib.Path, cpu_label: str
) -> None:
    """Chart 2: 3-Stage Elapsed Subtotal (sender build + encode + receiver decode, ms, log scale)."""
    ss_8 = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "self_sizing", "self_sizing", 1)]
    ng_8 = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "negentropy", "vector_unsorted", 1)]
    ng_32u = agg[("profile_b_nostr", "uniform", 32, 1000000, 1000, "negentropy", "vector_unsorted", 1)]
    ng_32b = agg[("profile_b_nostr", "uniform", 32, 1000000, 1000, "negentropy", "btree_mem", 1)]

    spec_8b = [
        ("Ocelot SINGLETON+S3 (8T sender)", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "singleton_s3_aes", 8), C_OCELOT_DARK, True, ""),
        ("Ocelot PAIR3 prefix (8T sender)*", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "pair3_prefix_aes", 8), C_OCELOT_DARK, True, "//"),
        ("Ocelot PAIR3_21B (8T sender)", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "pair3_aes", 8), C_OCELOT_DARK, True, ""),
        ("Fixed-IBLT (oracle d, 1T)*", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "fixed_iblt", "oracle_135", 1), C_ORACLE, False, "//"),
        ("Ocelot PAIR3 prefix (1T)*", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "pair3_prefix_aes", 1), C_OCELOT, True, "//"),
        ("Ocelot PAIR3_21B (1T)", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "pair3_aes", 1), C_OCELOT, True, ""),
        ("BulkSketch (oracle d, 1T)*", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "bulksketch", "bucket16_oracle", 1), C_ORACLE, False, "//"),
        (f"Self-Sizing IBLT (1T, {ss_8['rtt']} RTT)", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "self_sizing", "self_sizing", 1), C_COMP_3, False, ""),
        (f"negentropy unsorted (1T, {ng_8['rtt']} RTT)", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "negentropy", "vector_unsorted", 1), C_COMP_3, False, ""),
        ("riblt-rs checked sketch (1T)*", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_rust_stream", "checked_sketch", 1), C_COMP_1, False, "//"),
        ("RIBLT-Go fixed sketch (1T)*", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_go", "sketch", 1), C_COMP_1, False, "//"),
        ("rateless_iblt block (1T)*", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_rust", "block", 1), C_COMP_2, False, "//"),
        ("riblet fixed_prefix (1T)*", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblet", "fixed_prefix", 1), C_COMP_2, False, "//"),
        ("riblt-rs streaming (1T)", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_rust_stream", "streaming", 1), C_COMP_1, False, ""),
        ("minisketch (oracle d, 1T)*", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "minisketch", "oracle", 1), C_ORACLE, False, "//"),
        ("RIBLT-Go streaming (1T)", ("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_go", "streaming", 1), C_COMP_1, False, ""),
    ]

    spec_32b = [
        ("Ocelot KEY256_40B+S3 (8T sender)", ("profile_b_nostr", "uniform", 32, 1000000, 1000, "ocelot", "singleton_s3_aes", 8), C_OCELOT_DARK, True, ""),
        ("Ocelot KEY256_PAIR3 prefix (8T)*", ("profile_b_nostr", "uniform", 32, 1000000, 1000, "ocelot", "pair3_prefix_aes", 8), C_OCELOT_DARK, True, "//"),
        ("Ocelot KEY256_PAIR3 (8T sender)", ("profile_b_nostr", "uniform", 32, 1000000, 1000, "ocelot", "pair3_aes", 8), C_OCELOT_DARK, True, ""),
        ("Fixed-IBLT (oracle d, 1T)*", ("profile_b_nostr", "uniform", 32, 1000000, 1000, "fixed_iblt", "oracle_135", 1), C_ORACLE, False, "//"),
        ("Ocelot KEY256_40B+S3 (1T)", ("profile_b_nostr", "uniform", 32, 1000000, 1000, "ocelot", "singleton_s3_aes", 1), C_OCELOT, True, ""),
        ("Ocelot KEY256_PAIR3 (1T)", ("profile_b_nostr", "uniform", 32, 1000000, 1000, "ocelot", "pair3_aes", 1), C_OCELOT, True, ""),
        (f"negentropy unsorted (1T, {ng_32u['rtt']} RTT)", ("profile_b_nostr", "uniform", 32, 1000000, 1000, "negentropy", "vector_unsorted", 1), C_COMP_3, False, ""),
        ("RIBLT-Go fixed sketch (1T)*", ("profile_b_nostr", "uniform", 32, 1000000, 1000, "riblt_go", "sketch", 1), C_COMP_1, False, "//"),
        (f"negentropy btree (1T, {ng_32b['rtt']} RTT)", ("profile_b_nostr", "uniform", 32, 1000000, 1000, "negentropy", "btree_mem", 1), C_COMP_3, False, ""),
        ("riblet fixed_prefix (1T)*", ("profile_b_nostr", "uniform", 32, 1000000, 1000, "riblet", "fixed_prefix", 1), C_COMP_2, False, "//"),
        ("rateless_iblt block (1T)*", ("profile_b_nostr", "uniform", 32, 1000000, 1000, "riblt_rust", "block", 1), C_COMP_2, False, "//"),
    ]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.6, 6.6), gridspec_kw={"width_ratios": [1.06, 1.0]})

    for ax, spec, title, xmax in (
        (ax1, spec_8b, "8-Byte Keys (N = 1M, d = 1,000)", 70000.0),
        (ax2, spec_32b, "32-Byte Keys (N = 1M, d = 1,000)", 28000.0),
    ):
        items = [(lbl, agg[key], col, is_oc, hatch) for lbl, key, col, is_oc, hatch in spec]
        items.sort(key=lambda x: x[1]["sub3_ms"])
        y = np.arange(len(items))
        totals = [it[1]["sub3_ms"] for it in items]
        cols = [it[2] for it in items]

        bars = ax.barh(y, totals, height=0.68, color=cols, edgecolor=C_EDGE, linewidth=0.7)
        for bar, (_, _, _, is_oc, hatch) in zip(bars, items):
            if hatch:
                bar.set_hatch(hatch)
                bar.set_alpha(0.78)
            if is_oc:
                bar.set_linewidth(1.1)

        ax.set_xscale("log")
        ax.set_xlim(1.0, xmax)
        ax.xaxis.set_major_formatter(ticker.FuncFormatter(lambda x, _: f"{x:g}"))
        ax.set_yticks(y)
        ax.set_yticklabels([it[0] for it in items], fontsize=8.4)
        for tick, (_, _, _, is_oc, _) in zip(ax.get_yticklabels(), items):
            if is_oc:
                tick.set_fontweight("bold")
                tick.set_color(C_OCELOT_DARK)

        ax.invert_yaxis()
        ax.set_xlabel("3-Stage Elapsed Subtotal: Sender Build+Enc + Decode (ms, log)")
        ax.set_title(title, pad=10)
        style_axes(ax, "x")

        for bar, (_, m, _, is_oc, _) in zip(bars, items):
            tot = m["sub3_ms"]
            snd = m["sender_ms"]
            dec = m["dec_ms"]
            txt = f"{fmt_ms(tot)}  ({fmt_ms(snd)} + {fmt_ms(dec)})"
            ax.text(
                tot * 1.13,
                bar.get_y() + bar.get_height() / 2.0,
                txt,
                va="center",
                ha="left",
                fontsize=7.7,
                fontweight="bold" if is_oc else "normal",
                color=C_OCELOT_DARK if is_oc else C_TEXT,
            )

    oc8_1t = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "pair3_aes", 1)]
    oc8_8t = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "pair3_aes", 8)]
    rg8_sk = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "riblt_go", "sketch", 1)]
    fig.suptitle(
        f"N = 1,000,000 3-Stage Elapsed Subtotal: Sender Build + Encode + Receiver Decode  (Lower is Better)\n"
        f"Ocelot PAIR3_21B runs in {fmt_ms(oc8_1t['sub3_ms'])} (1T) / {fmt_ms(oc8_8t['sub3_ms'])} (8T sender) "
        f"— {rg8_sk['sub3_ms'] / oc8_1t['sub3_ms']:.1f}x faster than RIBLT-Go fixed sketch at 1T",
        fontsize=11.5,
        fontweight="bold",
        y=0.98,
    )
    fig.text(
        0.5,
        0.014,
        f"Annotations show 3-stage subtotal (sender build+encode + receiver decode; excludes receiver build, ser/deser & verify — see BENCHMARKS.md for 7-stage totals).\n"
        f"*Hatched bars size their sketch/prefix from true d in the adapter. Ocelot hot_allocations = 0 on all runs.  Host: {cpu_label}.",
        ha="center",
        va="bottom",
        fontsize=8.1,
        color=C_SUB,
    )
    fig.subplots_adjust(left=0.22, right=0.975, top=0.85, bottom=0.15, wspace=0.58)
    fig.savefig(out_path, dpi=200)
    plt.close(fig)


def plot_profiles(
    agg: Dict[Tuple[Any, ...], Dict[str, Any]], out_path: pathlib.Path, cpu_label: str
) -> None:
    """Chart 3: 4 Real-World Protocol Profiles with renderer-verified label clearance."""
    fig, axes = plt.subplots(2, 2, figsize=(14.2, 8.9))
    ax_a, ax_b = axes[0]
    ax_c, ax_d = axes[1]

    # --- Panel A: Bitcoin Erlay (4B keys, N=4,096, d=64) ---
    ms_bip = agg[("profile_a_erlay", "uniform", 4, 4096, 64, "minisketch", "bip330_ext", 1)]
    oc_e = agg[("profile_a_erlay", "uniform", 4, 4096, 64, "ocelot", "pair3_aes", 1)]
    erlay_items = [
        ("XYZ-Sketch (GF(2^30))*", ("profile_a_erlay", "uniform", 4, 4096, 64, "xyz_sketch", "circular_ell6", 1), C_GREEN, False, "//"),
        (f"minisketch (BIP-330, {ms_bip['rtt']} RTT)", ("profile_a_erlay", "uniform", 4, 4096, 64, "minisketch", "bip330_ext", 1), C_ORACLE, False, ""),
        (f"Ocelot PAIR3_21B ({oc_e['rtt']} RTT)", ("profile_a_erlay", "uniform", 4, 4096, 64, "ocelot", "pair3_aes", 1), C_OCELOT, True, ""),
        ("Ocelot + Pkt-0 PinSketch", ("profile_a_erlay", "uniform", 4, 4096, 64, "ocelot", "pair3_pkt0_aes", 1), C_OCELOT_ALT, True, ""),
        ("RIBLT-Go (streaming)", ("profile_a_erlay", "uniform", 4, 4096, 64, "riblt_go", "streaming", 1), C_COMP_1, False, ""),
    ]
    y_a = np.arange(len(erlay_items))
    mets_a = [agg[k] for _, k, _, _, _ in erlay_items]
    vals_a = [m["wire_b"] for m in mets_a]
    bars_a = ax_a.barh(y_a, vals_a, height=0.62, color=[c for _, _, c, _, _ in erlay_items], edgecolor=C_EDGE, linewidth=0.75)
    for bar, (_, _, _, _, hatch) in zip(bars_a, erlay_items):
        if hatch:
            bar.set_hatch(hatch)
            bar.set_alpha(0.82)
    ax_a.set_yticks(y_a)
    ax_a.set_yticklabels([lbl for lbl, _, _, _, _ in erlay_items], fontsize=8.5)
    for t, (_, _, _, is_oc, _) in zip(ax_a.get_yticklabels(), erlay_items):
        if is_oc:
            t.set_fontweight("bold")
            t.set_color(C_OCELOT_DARK)
    ax_a.invert_yaxis()
    ax_a.set_xlim(0, max(vals_a) * 1.48)
    ax_a.set_xlabel("Total Wire Bytes (B) — Lower is Better")
    ax_a.set_title("A. Bitcoin Erlay (4 B Short IDs, N = 4,096, d = 64)", pad=8)
    style_axes(ax_a, "x")
    for bar, m, (_, _, _, is_oc, _) in zip(bars_a, mets_a, erlay_items):
        w = bar.get_width()
        ax_a.text(
            w + max(vals_a) * 0.02,
            bar.get_y() + bar.get_height() / 2.0,
            f"{w:.0f} B  ({fmt_ms(m['sub3_ms'])})",
            va="center",
            ha="left",
            fontsize=8.1,
            fontweight="bold" if is_oc else "normal",
            color=C_OCELOT_DARK if is_oc else C_TEXT,
        )

    # --- Panel B: Nostr NIP-77 (32B keys, N=100K, d=1,000, 3 distributions) ---
    dists = [
        ("10 Hist. Holes\n(Clustered)", "10_hist_holes"),
        ("Recent Tail\n(Semi-Clustered)", "recent_tail"),
        ("Uniform\n(Uncorrelated)", "uniform"),
    ]
    oc_b = [agg[("profile_b_nostr", d, 32, 100000, 1000, "ocelot", "pair3_aes", 1)] for _, d in dists]
    neg_b = [agg[("profile_b_nostr", d, 32, 100000, 1000, "negentropy", "btree_mem", 1)] for _, d in dists]
    oc_rtts = sorted({m["rtt"] for m in oc_b})
    ng_rtts = sorted({m["rtt"] for m in neg_b})
    oc_rtt_str = f"{oc_rtts[0]} RTT" if len(oc_rtts) == 1 else f"{oc_rtts[0]}-{oc_rtts[-1]} RTT"
    ng_rtt_str = f"{ng_rtts[0]} RTT" if len(ng_rtts) == 1 else f"{ng_rtts[0]}-{ng_rtts[-1]} RTT"

    x_b = np.arange(len(dists))
    w_b = 0.28
    sep_b = 0.20
    b_oc = ax_b.bar(x_b - sep_b, [m["bpd"] for m in oc_b], width=w_b, color=C_OCELOT, edgecolor=C_EDGE, linewidth=0.85, label=f"Ocelot KEY256_PAIR3 ({oc_rtt_str})")
    b_ng = ax_b.bar(x_b + sep_b, [m["bpd"] for m in neg_b], width=w_b, color=C_COMP_3, edgecolor=C_EDGE, linewidth=0.85, label=f"negentropy btree ({ng_rtt_str})")
    ax_b.set_yscale("log")
    ax_b.set_ylim(10.0, 2600.0)
    ax_b.yaxis.set_major_formatter(ticker.FuncFormatter(lambda v, _: f"{v:g}"))
    ax_b.set_xticks(x_b)
    ax_b.set_xticklabels([lbl for lbl, _ in dists], fontsize=8.5)
    ax_b.set_ylabel("Wire Bytes / Diff (log scale) — Lower is Better")
    ax_b.set_title("B. Nostr NIP-77 Relay Sync (32 B, N = 100K, d = 1,000)", pad=8)
    ax_b.legend(loc="upper left", frameon=True, facecolor="white", edgecolor="#D1D5DB", fontsize=8.1)
    style_axes(ax_b, "y")

    panel_b_texts: List[plt.Text] = []
    panel_b_bars: List[Any] = list(b_oc) + list(b_ng)
    for bar, m in zip(b_oc, oc_b):
        h = bar.get_height()
        t = ax_b.text(
            bar.get_x() + bar.get_width() / 2.0 - 0.03,
            h * 1.15,
            f"{h:.1f} B/d",
            ha="center",
            va="bottom",
            fontsize=7.4,
            fontweight="bold",
            color=C_OCELOT_DARK,
        )
        panel_b_texts.append(t)
    for bar, m in zip(b_ng, neg_b):
        h = bar.get_height()
        t = ax_b.text(
            bar.get_x() + bar.get_width() / 2.0 + 0.03,
            h * 1.15,
            f"{h:.1f} B/d",
            ha="center",
            va="bottom",
            fontsize=7.4,
            color=C_TEXT,
        )
        panel_b_texts.append(t)

    # --- Panel C: P2P Mempool Churn (8B keys, N=250K, d=2,000) ---
    s3_c = agg[("profile_c_mempool", "churn", 8, 250000, 2000, "ocelot", "singleton_s3_aes", 1)]
    ss_c = agg[("profile_c_mempool", "churn", 8, 250000, 2000, "self_sizing", "self_sizing", 1)]
    memp_items = [
        ("Ocelot PAIR3_21B (8T sender)", ("profile_c_mempool", "churn", 8, 250000, 2000, "ocelot", "pair3_aes", 8), C_OCELOT_DARK, True, ""),
        ("Ocelot PAIR3_21B (1T)", ("profile_c_mempool", "churn", 8, 250000, 2000, "ocelot", "pair3_aes", 1), C_OCELOT, True, ""),
        (f"Ocelot SINGLETON+S3 (1T, {s3_c['rtt']} RTT)", ("profile_c_mempool", "churn", 8, 250000, 2000, "ocelot", "singleton_s3_aes", 1), C_OCELOT_ALT, True, ""),
        ("RIBLT-Go fixed sketch (1T)*", ("profile_c_mempool", "churn", 8, 250000, 2000, "riblt_go", "sketch", 1), C_COMP_1, False, "//"),
        (f"Self-Sizing IBLT (1T, {ss_c['rtt']} RTT)", ("profile_c_mempool", "churn", 8, 250000, 2000, "self_sizing", "self_sizing", 1), C_COMP_3, False, ""),
    ]
    y_c = np.arange(len(memp_items))
    mets_c = [agg[k] for _, k, _, _, _ in memp_items]
    vals_c = [m["bpd"] for m in mets_c]
    bars_c = ax_c.barh(y_c, vals_c, height=0.62, color=[c for _, _, c, _, _ in memp_items], edgecolor=C_EDGE, linewidth=0.75)
    for bar, (_, _, _, _, hatch) in zip(bars_c, memp_items):
        if hatch:
            bar.set_hatch(hatch)
            bar.set_alpha(0.82)
    ax_c.set_yticks(y_c)
    ax_c.set_yticklabels([lbl for lbl, _, _, _, _ in memp_items], fontsize=8.5)
    for t, (_, _, _, is_oc, _) in zip(ax_c.get_yticklabels(), memp_items):
        if is_oc:
            t.set_fontweight("bold")
            t.set_color(C_OCELOT_DARK)
    ax_c.invert_yaxis()
    ax_c.set_xlim(0, max(vals_c) * 1.48)
    ax_c.set_xlabel("Wire Bytes / Difference (B/diff) — Lower is Better")
    ax_c.set_title("C. P2P Mempool Churn (8 B, N = 250K, d = 2,000)", pad=8)
    style_axes(ax_c, "x")
    for bar, m, (_, _, _, is_oc, _) in zip(bars_c, mets_c, memp_items):
        w = bar.get_width()
        ax_c.text(
            w + max(vals_c) * 0.02,
            bar.get_y() + bar.get_height() / 2.0,
            f"{w:.2f} B/d  ({fmt_ms(m['sub3_ms'])})",
            va="center",
            ha="left",
            fontsize=8.1,
            fontweight="bold" if is_oc else "normal",
            color=C_OCELOT_DARK if is_oc else C_TEXT,
        )

    # --- Panel D: CRDT Replica Sync (32B keys, N=100K, d=500, 10 writer bursts) ---
    crdt_items = [
        ("Ocelot KEY256_PAIR3 (8T sender)", ("profile_d_crdt", "10_writer_bursts", 32, 100000, 500, "ocelot", "pair3_aes", 8), C_OCELOT_DARK, True),
        ("Ocelot KEY256_PAIR3 (1T)", ("profile_d_crdt", "10_writer_bursts", 32, 100000, 500, "ocelot", "pair3_aes", 1), C_OCELOT, True),
        ("riblt-rs streaming (1T)", ("profile_d_crdt", "10_writer_bursts", 32, 100000, 500, "riblt_rust_stream", "streaming", 1), C_COMP_1, False),
    ]
    y_d = np.arange(len(crdt_items))
    mets_d = [agg[k] for _, k, _, _ in crdt_items]
    vals_d = [m["sub3_ms"] for m in mets_d]
    bars_d = ax_d.barh(y_d, vals_d, height=0.52, color=[c for _, _, c, _ in crdt_items], edgecolor=C_EDGE, linewidth=0.75)
    ax_d.set_xscale("log")
    ax_d.set_xlim(min(1.0, min(vals_d) * 0.4), max(vals_d) * 20.0)
    ax_d.xaxis.set_major_formatter(ticker.FuncFormatter(lambda v, _: f"{v:g}"))
    ax_d.set_yticks(y_d)
    ax_d.set_yticklabels([lbl for lbl, _, _, _ in crdt_items], fontsize=8.5)
    for t, (_, _, _, is_oc) in zip(ax_d.get_yticklabels(), crdt_items):
        if is_oc:
            t.set_fontweight("bold")
            t.set_color(C_OCELOT_DARK)
    ax_d.invert_yaxis()
    ax_d.set_xlabel("3-Stage Elapsed Subtotal: Build+Enc + Decode (ms, log)")
    ax_d.set_title("D. CRDT Replica Sync (32 B, N = 100K, d = 500, 10 Bursts)", pad=8)
    style_axes(ax_d, "x")
    for bar, m, (_, _, _, is_oc) in zip(bars_d, mets_d, crdt_items):
        w = bar.get_width()
        ax_d.text(
            w * 1.18,
            bar.get_y() + bar.get_height() / 2.0,
            f"{fmt_ms(w)}  |  {m['bpd']:.1f} B/d",
            va="center",
            ha="left",
            fontsize=8.2,
            fontweight="bold" if is_oc else "normal",
            color=C_OCELOT_DARK if is_oc else C_TEXT,
        )

    fig.suptitle(
        "Real-World Protocol Profiles: Measured Regime Tradeoffs  (Lower is Better)",
        fontsize=12.2,
        fontweight="bold",
        y=0.98,
    )
    fig.text(
        0.5,
        0.012,
        f"Timings in parentheses show 3-stage elapsed subtotal (sender build+encode + receiver decode). *Hatched bars size from true d in the adapter.\n"
        f"Tradeoffs: minisketch/XYZ-Sketch lead wire bytes on small 4 B sets (A); negentropy leads clustered holes at 3 RTT (B); Ocelot PAIR3 leads 1-RTT streaming, uniform, mempool & CRDT (B-D).\n"
        f"Host: {cpu_label}.",
        ha="center",
        va="bottom",
        fontsize=7.9,
        color=C_SUB,
    )
    fig.subplots_adjust(left=0.22, right=0.97, top=0.90, bottom=0.135, wspace=0.42, hspace=0.40)

    # Renderer-based bbox regression check on Panel B labels vs bars
    check_text_bar_clearance(fig, panel_b_texts, panel_b_bars, min_pad_px=6.0)
    fig.savefig(out_path, dpi=200)
    plt.close(fig)


def plot_isa_scaling(
    agg: Dict[Tuple[Any, ...], Dict[str, Any]], out_path: pathlib.Path, cpu_label: str
) -> None:
    """Chart 4: 6-ISA x86-64 Runtime Scaling on N=1M, d=1,000 (8B & 32B, 1T)."""
    isas = [
        ("Scalar (portable C++20)", "pair3_aes@scalar", "#94A3B8", False),
        ("SSSE3 (+PCLMUL)", "pair3_aes@ssse3", "#64748B", False),
        ("AVX2 (+AES-NI)", "pair3_aes@avx2", C_OCELOT_ALT, False),
        ("AVX2 + GFNI + VAES", "pair3_aes@avx2_gfni", "#2B8CBE", False),
        ("AVX-512 (+VPCLMUL)", "pair3_aes@avx512", C_OCELOT, False),
        ("AVX-512 + GFNI + VAES", "pair3_aes@avx512_gfni_vaes", C_OCELOT_DARK, True),
    ]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.8, 5.2))
    panels = (
        (ax1, "profile_c_mempool", 8, "8-Byte Keys (PAIR3_21B, N = 1M, d = 1,000, 1T)"),
        (ax2, "profile_b_nostr", 32, "32-Byte Keys (KEY256_PAIR3, N = 1M, d = 1,000, 1T)"),
    )

    wire_8 = agg[("profile_c_mempool", "uniform", 8, 1000000, 1000, "ocelot", "pair3_aes@scalar", 1)]["wires_all"][0]
    wire_32 = agg[("profile_b_nostr", "uniform", 32, 1000000, 1000, "ocelot", "pair3_aes@scalar", 1)]["wires_all"][0]

    max_speedups = []
    for ax, prof, kb, title in panels:
        mets = [
            agg[(prof, "uniform", kb, 1000000, 1000, "ocelot", mode, 1)]
            for _, mode, _, _ in isas
        ]
        y = np.arange(len(isas))
        vals = [m["build_ms"] for m in mets]
        base = vals[0]
        max_speedups.append(base / vals[-1])

        bars = ax.barh(
            y,
            vals,
            height=0.62,
            color=[c for _, _, c, _ in isas],
            edgecolor=C_EDGE,
            linewidth=0.8,
        )
        bars[-1].set_linewidth(1.2)
        ax.set_yticks(y)
        ax.set_yticklabels([lbl for lbl, _, _, _ in isas], fontsize=8.8)
        ax.get_yticklabels()[-1].set_fontweight("bold")
        ax.get_yticklabels()[-1].set_color(C_OCELOT_DARK)
        ax.invert_yaxis()
        ax.set_xlim(0, max(vals) * 1.38)
        ax.set_xlabel("Cold 1M-Key Sender Build Time (ms, 1 Thread) — Lower is Better")
        ax.set_title(title, pad=10)
        style_axes(ax, "x")

        for bar, v, (_, _, _, is_best) in zip(bars, vals, isas):
            sp = base / v
            ax.text(
                v + max(vals) * 0.02,
                bar.get_y() + bar.get_height() / 2.0,
                f"{fmt_ms(v)}  ({sp:.1f}x)",
                va="center",
                ha="left",
                fontsize=8.6,
                fontweight="bold" if is_best else "normal",
                color=C_OCELOT_DARK if is_best else C_TEXT,
            )

    fig.suptitle(
        f"Runtime ISA Dispatch Scaling Across 6 Isolated x86-64 Backends  (Lower is Better)\n"
        f"{max_speedups[0]:.1f}x speedup on 8 B keys & {max_speedups[1]:.1f}x on 32 B keys "
        f"with invariant wire lengths across all repetitions",
        fontsize=11.8,
        fontweight="bold",
        y=0.98,
    )
    fig.text(
        0.5,
        0.015,
        f"Recorded wire lengths are identical across every repetition ({wire_8:,} B on 8 B; {wire_32:,} B on 32 B); byte-for-byte cross-ISA parity is verified by test_simd_kats.\n"
        f"ARMv8.0-A NEON, ARM64 PMULL+AES, and WASM SIMD128 ship in separate isolated TUs.  Host: {cpu_label}.",
        ha="center",
        va="bottom",
        fontsize=8.1,
        color=C_SUB,
    )
    fig.subplots_adjust(left=0.19, right=0.97, top=0.83, bottom=0.17, wspace=0.45)
    fig.savefig(out_path, dpi=200)
    plt.close(fig)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate catid/ocelot benchmark charts from validated JSONL.")
    parser.add_argument(
        "--input",
        default=REPO_ROOT / "results" / "ocelot_shootout_9980x.jsonl",
        type=pathlib.Path,
        help="Validated OCELOT01 shootout JSONL file",
    )
    parser.add_argument(
        "--sync-input",
        default=REPO_ROOT / "results" / "ocelot_sync_9980x.jsonl",
        type=pathlib.Path,
        help="Validated ocelot_sync_v1 rateless sync JSONL file",
    )
    parser.add_argument(
        "--out-dir",
        default=REPO_ROOT / "docs" / "charts",
        type=pathlib.Path,
        help="Output directory for PNG charts",
    )
    parser.add_argument(
        "--cpu-label",
        default="AMD Ryzen Threadripper 9980X (Zen 5, Single-CCD 8T)",
        help="Host CPU label printed in chart footnotes",
    )
    args = parser.parse_args()

    setup_style()
    rows, host, arch = load_and_validate_jsonl(args.input)
    agg = aggregate_rows(rows)
    preflight_all_charts(agg)
    sync_d1000 = load_and_validate_sync_d1000(args.sync_input)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    label = f"{args.cpu_label} [{host}/{arch}]"

    outputs = [
        ("ocelot_wire_efficiency.png", lambda a, t, l: plot_wire_efficiency(a, sync_d1000, t, l)),
        ("ocelot_cpu_speed.png", plot_cpu_speed),
        ("ocelot_profiles.png", plot_profiles),
        ("ocelot_isa_scaling.png", plot_isa_scaling),
    ]
    for fname, fn in outputs:
        target = args.out_dir / fname
        fn(agg, target, label)
        print(f"wrote {target} ({target.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
