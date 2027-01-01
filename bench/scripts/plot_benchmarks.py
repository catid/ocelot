#!/usr/bin/env python3
"""Validate results/ocelot_page_repair.csv and render docs/charts/ocelot_page_repair.png.

Usage:
    python3 -B -W error::UserWarning bench/scripts/plot_benchmarks.py
    python3 -B -W error::UserWarning bench/scripts/plot_benchmarks.py --self-test
    python3 -B -W error::UserWarning bench/scripts/plot_benchmarks.py --all
"""

from __future__ import annotations

import argparse
import csv
from decimal import Decimal, ROUND_HALF_UP
import math
import pathlib
import re
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Tuple

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.transforms import Bbox

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent

EXPECTED_COLUMNS: Tuple[str, ...] = (
    "host",
    "arch",
    "cpu_model",
    "active_isa",
    "threads",
    "page_bytes",
    "subblock_bytes",
    "corrupted_subblocks",
    "correct_t",
    "pages_per_batch",
    "sketch_cell_bytes",
    "workspace_bytes",
    "median_cells_per_batch",
    "wire_sketch_bytes_per_page",
    "wire_fnv1a64",
    "trials",
    "median_us_per_page",
    "p95_us_per_page",
    "p99_us_per_page",
    "effective_gbps",
    "kpages_per_sec",
)

EXPECTED_HOSTS: Tuple[str, ...] = ("zen5_9980x", "grace_neoverse_v2")
EXPECTED_PAGE_BYTES: Tuple[int, ...] = (4096, 8192, 16384)
EXPECTED_CORRUPTIONS: Tuple[int, ...] = (0, 1, 2, 4, 8)
HEX16_RE = re.compile(r"^[0-9a-f]{16}$")


def load_and_validate_page_csv(
    csv_path: pathlib.Path,
) -> Dict[Tuple[str, int, int], Dict[str, Any]]:
    if not csv_path.is_file():
        raise ValueError(f"page-repair CSV not found: {csv_path}")

    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None:
            raise ValueError(f"{csv_path}: empty CSV header")
        if tuple(reader.fieldnames) != EXPECTED_COLUMNS:
            raise ValueError(
                f"{csv_path}: CSV columns {tuple(reader.fieldnames)} != expected {EXPECTED_COLUMNS}"
            )

        grid: Dict[Tuple[str, int, int], Dict[str, Any]] = {}
        for idx, raw in enumerate(reader, start=2):
            host = raw["host"].strip()
            arch = raw["arch"].strip()
            cpu_model = raw["cpu_model"].strip()
            active_isa = raw["active_isa"].strip()
            if not host or not arch or not cpu_model or not active_isa:
                raise ValueError(f"{csv_path}:{idx}: empty string metadata field")

            threads = int(raw["threads"])
            page_bytes = int(raw["page_bytes"])
            subblock_bytes = int(raw["subblock_bytes"])
            corrupted = int(raw["corrupted_subblocks"])
            correct_t = int(raw["correct_t"])
            pages_per_batch = int(raw["pages_per_batch"])
            sketch_cell_bytes = int(raw["sketch_cell_bytes"])
            workspace_bytes = int(raw["workspace_bytes"])
            median_cells = int(raw["median_cells_per_batch"])
            trials = int(raw["trials"])

            wire_bpp = float(raw["wire_sketch_bytes_per_page"])
            wire_fnv = raw["wire_fnv1a64"].strip()
            median_us = float(raw["median_us_per_page"])
            p95_us = float(raw["p95_us_per_page"])
            p99_us = float(raw["p99_us_per_page"])
            gbps = float(raw["effective_gbps"])
            kpages_s = float(raw["kpages_per_sec"])

            if threads != 1:
                raise ValueError(f"{csv_path}:{idx}: expected threads == 1, got {threads}")
            if page_bytes not in EXPECTED_PAGE_BYTES:
                raise ValueError(f"{csv_path}:{idx}: unexpected page_bytes={page_bytes}")
            if subblock_bytes != page_bytes // 64:
                raise ValueError(
                    f"{csv_path}:{idx}: subblock_bytes={subblock_bytes} != page_bytes//64"
                )
            if corrupted not in EXPECTED_CORRUPTIONS:
                raise ValueError(
                    f"{csv_path}:{idx}: unexpected corrupted_subblocks={corrupted}"
                )
            exp_t = 1 if corrupted == 0 else corrupted
            if correct_t != exp_t:
                raise ValueError(
                    f"{csv_path}:{idx}: correct_t={correct_t} != expected {exp_t}"
                )
            exp_cell_b = 44 + 2 * correct_t * subblock_bytes
            if sketch_cell_bytes != exp_cell_b:
                raise ValueError(
                    f"{csv_path}:{idx}: sketch_cell_bytes={sketch_cell_bytes} != {exp_cell_b}"
                )
            if pages_per_batch < 1 or workspace_bytes < page_bytes or median_cells < 16:
                raise ValueError(f"{csv_path}:{idx}: invalid batch/workspace/cell count")
            if trials < 50:
                raise ValueError(f"{csv_path}:{idx}: trials={trials} < 50 minimum")
            if not HEX16_RE.match(wire_fnv):
                raise ValueError(f"{csv_path}:{idx}: invalid wire_fnv1a64={wire_fnv!r}")
            if not (
                math.isfinite(wire_bpp)
                and wire_bpp > 0.0
                and math.isfinite(median_us)
                and 0.0 < median_us <= p95_us <= p99_us
                and math.isfinite(gbps)
                and gbps > 0.0
                and math.isfinite(kpages_s)
                and kpages_s > 0.0
            ):
                raise ValueError(f"{csv_path}:{idx}: invalid timing or rate values")

            calc_gbps = (page_bytes / 1e9) / (median_us * 1e-6)
            if abs(calc_gbps - gbps) / calc_gbps > 0.03:
                raise ValueError(
                    f"{csv_path}:{idx}: effective_gbps={gbps} inconsistent with median_us={median_us} (calc={calc_gbps:.3f})"
                )

            key = (host, page_bytes, corrupted)
            if key in grid:
                raise ValueError(f"{csv_path}:{idx}: duplicate cell {key}")
            grid[key] = {
                "host": host,
                "arch": arch,
                "cpu_model": cpu_model,
                "active_isa": active_isa,
                "page_bytes": page_bytes,
                "subblock_bytes": subblock_bytes,
                "corrupted_subblocks": corrupted,
                "correct_t": correct_t,
                "pages_per_batch": pages_per_batch,
                "sketch_cell_bytes": sketch_cell_bytes,
                "workspace_bytes": workspace_bytes,
                "median_cells_per_batch": median_cells,
                "wire_sketch_bytes_per_page": wire_bpp,
                "wire_fnv1a64": wire_fnv,
                "trials": trials,
                "median_us_per_page": median_us,
                "p95_us_per_page": p95_us,
                "p99_us_per_page": p99_us,
                "effective_gbps": gbps,
                "kpages_per_sec": kpages_s,
            }

    for host in EXPECTED_HOSTS:
        for pb in EXPECTED_PAGE_BYTES:
            for corr in EXPECTED_CORRUPTIONS:
                if (host, pb, corr) not in grid:
                    raise ValueError(
                        f"{csv_path}: missing required cell {(host, pb, corr)}"
                    )

    if len(grid) != len(EXPECTED_HOSTS) * len(EXPECTED_PAGE_BYTES) * len(EXPECTED_CORRUPTIONS):
        raise ValueError(f"{csv_path}: unexpected extra rows ({len(grid)} total)")

    # Verify cross-architecture wire bit-identity across x86_64 and aarch64
    for pb in EXPECTED_PAGE_BYTES:
        for corr in EXPECTED_CORRUPTIONS:
            z_row = grid[("zen5_9980x", pb, corr)]
            g_row = grid[("grace_neoverse_v2", pb, corr)]
            if z_row["wire_fnv1a64"] != g_row["wire_fnv1a64"]:
                raise ValueError(
                    f"{csv_path}: cross-ISA wire FNV-1a mismatch at ({pb}, t={corr}): "
                    f"{z_row['wire_fnv1a64']} vs {g_row['wire_fnv1a64']}"
                )
            if abs(z_row["wire_sketch_bytes_per_page"] - g_row["wire_sketch_bytes_per_page"]) > 1e-6:
                raise ValueError(
                    f"{csv_path}: cross-ISA wire bytes/page mismatch at ({pb}, t={corr})"
                )

    return grid


def _fmt2(val: float) -> str:
    return str(Decimal(f"{val:.6f}").quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def _boxes_overlap(a: Bbox, b: Bbox, pad_px: float = 1.5) -> bool:
    return not (
        a.x1 + pad_px <= b.x0
        or b.x1 + pad_px <= a.x0
        or a.y1 + pad_px <= b.y0
        or b.y1 + pad_px <= a.y0
    )


def _verify_layout_clearance(
    fig: plt.Figure,
    ax_texts: List[Tuple[plt.Axes, List[plt.Text], List[Any]]],
) -> None:
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    fig_bbox = fig.bbox

    for ax, texts, extra_artists in ax_texts:
        ax_bbox = ax.get_window_extent(renderer).expanded(1.01, 1.02)
        seen: List[Tuple[str, Bbox]] = []
        for artist in extra_artists:
            bb = artist.get_window_extent(renderer)
            seen.append((repr(artist), bb))

        # Also check X-tick labels do not collide with one another
        xtick_seen: List[Tuple[str, Bbox]] = []
        for xtl in ax.get_xticklabels():
            xs_txt = xtl.get_text().strip()
            if not xs_txt:
                continue
            xbb = xtl.get_window_extent(renderer)
            for prev_xl, prev_xbb in xtick_seen:
                if _boxes_overlap(xbb, prev_xbb, pad_px=4.0):
                    raise RuntimeError(
                        f"X-tick label overlap detected: {xs_txt!r} overlaps {prev_xl!r}"
                    )
            xtick_seen.append((xs_txt, xbb))

        for txt in texts:
            s = txt.get_text().strip()
            if not s:
                continue
            bb = txt.get_window_extent(renderer)
            if (
                bb.x0 < fig_bbox.x0 + 2.0
                or bb.x1 > fig_bbox.x1 - 2.0
                or bb.y0 < fig_bbox.y0 + 2.0
                or bb.y1 > fig_bbox.y1 - 2.0
            ):
                raise RuntimeError(f"Text clipped by figure boundary: {s!r}")
            if (
                bb.x0 < ax_bbox.x0 - 4.0
                or bb.x1 > ax_bbox.x1 + 6.0
                or bb.y0 < ax_bbox.y0 - 4.0
                or bb.y1 > ax_bbox.y1 + 4.0
            ):
                raise RuntimeError(f"Text overflows axes boundary: {s!r}")
            for prev_lbl, prev_bb in seen:
                if _boxes_overlap(bb, prev_bb, pad_px=1.5):
                    raise RuntimeError(f"Label overlap detected: {s!r} overlaps {prev_lbl}")
            seen.append((s, bb))


def render_page_repair_chart(
    grid: Dict[Tuple[str, int, int], Dict[str, Any]],
    out_png: pathlib.Path,
) -> None:
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.sans-serif": ["DejaVu Sans"],
            "axes.edgecolor": "#334155",
            "axes.linewidth": 0.9,
            "xtick.color": "#0F172A",
            "ytick.color": "#0F172A",
            "text.color": "#0F172A",
        }
    )

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.6, 5.9), dpi=200)
    fig.patch.set_facecolor("#FFFFFF")

    dash_pat = (0, (3.2, 2.2))
    xs = list(range(len(EXPECTED_CORRUPTIONS)))
    x_labels = [
        "t = 0\n(clean)",
        "t = 1\n(1 block)",
        "t = 2\n(2 blocks)",
        "t = 4\n(default)",
        "t = 8\n(dense)",
    ]

    page_styles = [
        (4096, "4 KiB (64 B blocks)", "#0072B2", "o"),
        (8192, "8 KiB (128 B blocks)", "#059669", "^"),
        (16384, "16 KiB (256 B blocks)", "#D55E00", "D"),
    ]

    # ------------------------------------------------------------------
    # Panel A: 1T Page-Repair Latency (µs/page) across t = 0, 1, 2, 4, 8
    # ------------------------------------------------------------------
    ax1.set_facecolor("#F8FAFC")
    ax1.grid(True, axis="both", color="#CBD5E1", linestyle="--", alpha=0.6, zorder=1)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    for pb, lbl, col, mk in page_styles:
        y_zen = [grid[("zen5_9980x", pb, c)]["median_us_per_page"] for c in EXPECTED_CORRUPTIONS]
        y_arm = [grid[("grace_neoverse_v2", pb, c)]["median_us_per_page"] for c in EXPECTED_CORRUPTIONS]

        ax1.plot(
            xs,
            y_zen,
            color=col,
            linestyle="-",
            linewidth=2.2,
            marker=mk,
            markersize=5.6,
            zorder=4,
            label=f"{lbl} — Zen 5 AVX-512",
        )
        ax1.plot(
            xs,
            y_arm,
            color=col,
            linestyle=dash_pat,
            linewidth=1.9,
            marker=mk,
            markersize=5.2,
            markerfacecolor="#FFFFFF",
            markeredgewidth=1.6,
            zorder=3,
            label=f"{lbl} — Grace ARMv8.0-A NEON",
        )

    max_lat = max(
        grid[(h, pb, c)]["median_us_per_page"]
        for h in EXPECTED_HOSTS
        for pb in EXPECTED_PAGE_BYTES
        for c in EXPECTED_CORRUPTIONS
    )
    ax1.set_xlim(-0.28, 4.74)
    ax1.set_ylim(-0.45, max_lat * 1.16)
    ax1.set_xticks(xs)
    ax1.set_xticklabels(x_labels, fontsize=8.7, fontweight="bold")
    ax1.set_xlabel("Corrupted Sub-Blocks per Page (64 Sub-Blocks / Page)", fontsize=9.5, fontweight="bold", labelpad=6)
    ax1.set_ylabel("Median 1-Thread Apply Latency (µs / page) — Lower is Better", fontsize=9.5, fontweight="bold")
    ax1.set_title("A. One-Way 0-RTT Page-Repair Latency (1T)", fontsize=10.8, fontweight="bold", pad=9)

    leg1 = ax1.legend(
        loc="upper left",
        fontsize=7.85,
        framealpha=0.95,
        edgecolor="#CBD5E1",
        handlelength=3.1,
    )

    ax1_texts: List[plt.Text] = []
    # Place clean verify callout cleanly in open whitespace above the t=0..1 curves and below the legend
    z0_min = grid[("zen5_9980x", 4096, 0)]["median_us_per_page"]
    g0_max = grid[("grace_neoverse_v2", 16384, 0)]["median_us_per_page"]
    t_clean = ax1.annotate(
        f"Clean verify (0 page reads):\n{z0_min:.3f}–{g0_max:.3f} µs/page",
        xy=(0.0, g0_max + 0.12),
        xytext=(0.08, max_lat * 0.45),
        fontsize=7.85,
        fontweight="bold",
        color="#0F172A",
        bbox=dict(boxstyle="round,pad=0.32", facecolor="#FFFFFF", edgecolor="#94A3B8", lw=0.85),
        arrowprops=dict(
            arrowstyle="->",
            color="#475569",
            lw=0.95,
            shrinkA=3,
            shrinkB=3,
            connectionstyle="arc3,rad=0.12",
        ),
        zorder=6,
    )
    ax1_texts.append(t_clean)

    # Endpoint value labels at t = 8 (x = 4) with vertical separation
    end_items: List[Tuple[float, str, str]] = []
    for pb, _, col, _ in page_styles:
        vz = grid[("zen5_9980x", pb, 8)]["median_us_per_page"]
        vg = grid[("grace_neoverse_v2", pb, 8)]["median_us_per_page"]
        end_items.append((vz, f"{_fmt2(vz)} µs", col))
        end_items.append((vg, f"{_fmt2(vg)} µs", col))

    end_items.sort(key=lambda item: item[0])
    min_dy = max_lat * 0.052
    placed_ys: List[float] = []
    for raw_y, txt_str, col in end_items:
        y_pos = raw_y
        if placed_ys and y_pos - placed_ys[-1] < min_dy:
            y_pos = placed_ys[-1] + min_dy
        placed_ys.append(y_pos)
        t_end = ax1.text(
            4.10,
            y_pos,
            txt_str,
            va="center",
            ha="left",
            fontsize=7.9,
            fontweight="bold",
            color=col,
            zorder=6,
        )
        ax1_texts.append(t_end)

    # Label t = 4 default points for 16 KiB offset to the upper-left of the curve segment
    z16_t4 = grid[("zen5_9980x", 16384, 4)]["median_us_per_page"]
    g16_t4 = grid[("grace_neoverse_v2", 16384, 4)]["median_us_per_page"]
    ax1_texts.append(
        ax1.text(
            2.90,
            g16_t4 + 0.55,
            f"{_fmt2(g16_t4)} µs",
            ha="right",
            va="bottom",
            fontsize=7.75,
            fontweight="bold",
            color="#D55E00",
            zorder=6,
        )
    )
    ax1_texts.append(
        ax1.text(
            2.90,
            z16_t4 + 0.45,
            f"{_fmt2(z16_t4)} µs",
            ha="right",
            va="bottom",
            fontsize=7.75,
            fontweight="bold",
            color="#D55E00",
            zorder=6,
        )
    )

    # ------------------------------------------------------------------
    # Panel B: Effective Page-Repair Throughput (GB/s, 1T) Grouped Bars
    # ------------------------------------------------------------------
    ax2.set_facecolor("#F8FAFC")
    ax2.grid(True, axis="y", color="#CBD5E1", linestyle="--", alpha=0.6, zorder=1)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    bar_specs = [
        ("zen5_9980x", 1, "Zen 5 AVX-512 — t = 1", "#0072B2", ""),
        ("grace_neoverse_v2", 1, "Grace ARMv8.0-A NEON — t = 1", "#7DD3FC", "//"),
        ("zen5_9980x", 4, "Zen 5 AVX-512 — t = 4 (default)", "#059669", ""),
        ("grace_neoverse_v2", 4, "Grace ARMv8.0-A NEON — t = 4", "#6EE7B7", "//"),
        ("zen5_9980x", 8, "Zen 5 AVX-512 — t = 8 (dense)", "#D97706", ""),
        ("grace_neoverse_v2", 8, "Grace ARMv8.0-A NEON — t = 8", "#FCD34D", "//"),
    ]

    group_xs = [0.0, 1.16, 2.32]
    bar_w = 0.138
    offsets = [(i - 2.5) * (bar_w + 0.014) for i in range(len(bar_specs))]

    max_gbps = max(
        grid[(h, pb, c)]["effective_gbps"]
        for h in EXPECTED_HOSTS
        for pb in EXPECTED_PAGE_BYTES
        for c in (1, 4, 8)
    )
    ax2.set_ylim(0.0, max_gbps * 1.28)
    ax2.set_xlim(-0.62, 2.94)

    ax2_texts: List[plt.Text] = []
    bar_handles: List[Any] = []
    bar_labels: List[str] = []
    for off, (host, corr, blabel, bcol, bhatch) in zip(offsets, bar_specs):
        bx = [gx + off for gx in group_xs]
        by = [grid[(host, pb, corr)]["effective_gbps"] for pb in EXPECTED_PAGE_BYTES]
        bars = ax2.bar(
            bx,
            by,
            width=bar_w,
            color=bcol,
            edgecolor="#1E293B",
            linewidth=0.85,
            hatch=bhatch,
            label=blabel,
            zorder=3,
        )
        bar_handles.append(bars[0])
        bar_labels.append(blabel)
        for rect, val in zip(bars, by):
            t_bar = ax2.text(
                rect.get_x() + rect.get_width() * 0.5,
                val + max_gbps * 0.016,
                f"{_fmt2(val)}",
                ha="center",
                va="bottom",
                fontsize=7.25,
                fontweight="bold",
                color="#0F172A",
                zorder=5,
            )
            ax2_texts.append(t_bar)

    w4_t4 = round(grid[("zen5_9980x", 4096, 4)]["wire_sketch_bytes_per_page"])
    w8_t4 = round(grid[("zen5_9980x", 8192, 4)]["wire_sketch_bytes_per_page"])
    w16_t4 = round(grid[("zen5_9980x", 16384, 4)]["wire_sketch_bytes_per_page"])
    ax2.set_xticks(group_xs)
    ax2.set_xticklabels(
        [
            f"4 KiB Page\n64 × 64 B blocks\n({w4_t4:,} B wire @ t=4)",
            f"8 KiB Page\n64 × 128 B blocks\n({w8_t4:,} B wire @ t=4)",
            f"16 KiB Page\n64 × 256 B blocks\n({w16_t4:,} B wire @ t=4)",
        ],
        fontsize=8.3,
        fontweight="bold",
    )
    ax2.set_xlabel("Database Page Size & Verified 0-RTT Wire Sketch Cost per Dirty Page", fontsize=9.5, fontweight="bold", labelpad=6)
    ax2.set_ylabel("Effective 1-Thread Repair Throughput (GB/s) — Higher is Better", fontsize=9.5, fontweight="bold")
    ax2.set_title("B. Effective Page-Repair Throughput (1T, Full Page Verified)", fontsize=10.8, fontweight="bold", pad=9)

    # Order legend columns symmetrically: Left = Zen 5 (t=1, 4, 8), Right = Grace (t=1, 4, 8)
    ordered_handles = [bar_handles[0], bar_handles[2], bar_handles[4], bar_handles[1], bar_handles[3], bar_handles[5]]
    ordered_labels = [bar_labels[0], bar_labels[2], bar_labels[4], bar_labels[1], bar_labels[3], bar_labels[5]]
    leg2 = ax2.legend(
        ordered_handles,
        ordered_labels,
        loc="upper left",
        ncol=2,
        fontsize=7.55,
        framealpha=0.95,
        edgecolor="#CBD5E1",
        columnspacing=1.0,
        handletextpad=0.5,
    )

    z_cpu = grid[("zen5_9980x", 4096, 1)]["cpu_model"]
    z_isa = grid[("zen5_9980x", 4096, 1)]["active_isa"]
    g_cpu = grid[("grace_neoverse_v2", 4096, 1)]["cpu_model"]
    g_isa = grid[("grace_neoverse_v2", 4096, 1)]["active_isa"]
    n_trials = grid[("zen5_9980x", 4096, 1)]["trials"]
    batch_pgs = grid[("zen5_9980x", 4096, 1)]["pages_per_batch"]

    fig.suptitle(
        "Ocelot One-Way 0-RTT Sub-Page Repair (ocelot_page_sync_apply, GF(256) 0x11D Shared-Locator Solver)",
        fontsize=12.0,
        fontweight="bold",
        y=0.975,
        color="#0F172A",
    )
    fig.text(
        0.5,
        0.012,
        f"Pinned 1-thread medians across {n_trials} trials ({batch_pgs} pages/batch, progressive 16+4-cell OCPG frames, 128-bit whole-page AES-128-MMO digest check).\n"
        f"Hosts: {z_cpu} ({z_isa}) vs. {g_cpu} ({g_isa}); emitted wire sketches are 100% bit-identical across x86-64 and ARM64.",
        ha="center",
        va="bottom",
        fontsize=8.0,
        color="#475569",
    )
    fig.subplots_adjust(left=0.055, right=0.985, top=0.885, bottom=0.185, wspace=0.19)

    _verify_layout_clearance(
        fig,
        [
            (ax1, ax1_texts, [leg1]),
            (ax2, ax2_texts, [leg2]),
        ],
    )

    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=200)
    plt.close(fig)


def run_self_test(default_csv: pathlib.Path) -> None:
    grid = load_and_validate_page_csv(default_csv)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = pathlib.Path(tmp)
        test_png = tmp_dir / "ocelot_page_repair.png"
        render_page_repair_chart(grid, test_png)
        if not test_png.is_file() or test_png.stat().st_size < 20_000:
            raise RuntimeError("self-test failed to write valid PNG")

        raw_lines = default_csv.read_text(encoding="utf-8").splitlines()

        # Negative test 1: missing row must fail closed
        trunc_csv = tmp_dir / "trunc.csv"
        trunc_csv.write_text("\n".join(raw_lines[:-1]) + "\n", encoding="utf-8")
        failed = False
        try:
            load_and_validate_page_csv(trunc_csv)
        except ValueError:
            failed = True
        if not failed:
            raise RuntimeError("self-test: truncated CSV was not rejected")

        # Negative test 2: cross-ISA FNV-1a mismatch must fail closed
        bad_fnv_lines = list(raw_lines)
        bad_fnv_lines[-1] = re.sub(r",[0-9a-f]{16},", ",0000000000000000,", bad_fnv_lines[-1], count=1)
        bad_fnv_csv = tmp_dir / "bad_fnv.csv"
        bad_fnv_csv.write_text("\n".join(bad_fnv_lines) + "\n", encoding="utf-8")
        failed = False
        try:
            load_and_validate_page_csv(bad_fnv_csv)
        except ValueError:
            failed = True
        if not failed:
            raise RuntimeError("self-test: cross-ISA FNV-1a mismatch was not rejected")

    print("SELF-TEST PASS: CSV schema, cross-ISA FNV-1a parity, negative tamper checks, and pixel clearance OK")


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate Ocelot benchmark CSVs and generate publication charts.")
    ap.add_argument(
        "--page-csv",
        type=pathlib.Path,
        default=REPO_ROOT / "results" / "ocelot_page_repair.csv",
        help="Path to ocelot_page_repair.csv",
    )
    ap.add_argument(
        "--out-dir",
        type=pathlib.Path,
        default=REPO_ROOT / "docs" / "charts",
        help="Output directory for generated charts",
    )
    ap.add_argument(
        "--out-png",
        type=pathlib.Path,
        default=None,
        help="Explicit output path for ocelot_page_repair.png (overrides --out-dir)",
    )
    ap.add_argument(
        "--all",
        action="store_true",
        help="Also regenerate stream shootout and rateless sync charts via companion plotters",
    )
    ap.add_argument(
        "--self-test",
        action="store_true",
        help="Run fail-closed schema and layout self-tests",
    )
    args = ap.parse_args()

    if args.self_test:
        run_self_test(args.page_csv)

    grid = load_and_validate_page_csv(args.page_csv)
    target_png = args.out_png if args.out_png is not None else (args.out_dir / "ocelot_page_repair.png")
    render_page_repair_chart(grid, target_png)
    print(f"wrote {target_png} ({target_png.stat().st_size:,} bytes)")

    if args.all:
        subprocess.run(
            [
                sys.executable,
                "-B",
                "-W",
                "error::UserWarning",
                str(SCRIPT_DIR / "plot_ocelot_benchmarks.py"),
                "--input",
                str(REPO_ROOT / "results" / "ocelot_shootout_9980x.jsonl"),
                "--sync-input",
                str(REPO_ROOT / "results" / "ocelot_sync_9980x.jsonl"),
                "--out-dir",
                str(args.out_dir),
            ],
            check=True,
        )
        subprocess.run(
            [
                sys.executable,
                "-B",
                "-W",
                "error::UserWarning",
                str(SCRIPT_DIR / "plot_sync_benchmarks.py"),
                str(REPO_ROOT / "results" / "ocelot_sync_9980x.jsonl"),
                "--out-png",
                str(args.out_dir / "ocelot_sync_rateless.png"),
            ],
            check=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
