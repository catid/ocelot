#!/usr/bin/env python3
"""Summary table & publication PNG chart generator for ocelot_sync_v1 JSONL benchmark records."""
import argparse
import pathlib
import sys

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import validate_sync_results  # noqa: E402

EXPECTED_PLOT_D = tuple(d for d in validate_sync_results.FULL_GRID_D if d >= 100)


def _select_pub_series(recs: list[dict], key_bytes: int, mode: str) -> list[dict]:
    matched = [
        r for r in recs
        if r["isa"] == "AVX512_GFNI_VAES"
        and r["head"] == "G12"
        and r["mtu_bytes"] == validate_sync_results.PUB_MTU_BYTES
        and r["threads"] == 8
        and r["key_bytes"] == key_bytes
        and r["mode"] == mode
        and r["d"] >= 100
        and validate_sync_results.is_canonical_pub_workload(r)
    ]
    matched.sort(key=lambda x: x["d"])
    ds = tuple(r["d"] for r in matched)
    if len(set(ds)) != len(ds):
        raise ValueError(f"ambiguous duplicate d points in plotted series ({key_bytes} B, {mode}): {ds}")
    if ds != EXPECTED_PLOT_D:
        raise ValueError(f"incomplete/unexpected d points in plotted series ({key_bytes} B, {mode}): {ds} != {EXPECTED_PLOT_D}")
    return matched


def render_chart(recs: list[dict], out_png: pathlib.Path, cpu_label: str) -> None:
    if not recs:
        raise ValueError("cannot render chart from empty record list")
    for idx, r in enumerate(recs):
        if not isinstance(r, dict):
            raise ValueError(f"row {idx}: record must be a dict")
        for sk in validate_sync_results.STR_KEYS:
            if sk not in r or not isinstance(r[sk], str):
                raise ValueError(f"row {idx}: invalid string field {sk!r}")
        for ik in validate_sync_results.INT_KEYS:
            if ik not in r or not isinstance(r[ik], int) or isinstance(r[ik], bool) or r[ik] < 0:
                raise ValueError(f"row {idx}: invalid integer field {ik!r}")
        if ("max_diff" in r) != ("schedule_policy" in r):
            raise ValueError(f"row {idx}: max_diff and schedule_policy must appear together or neither")
        if "max_diff" in r and (not isinstance(r["max_diff"], int) or isinstance(r["max_diff"], bool)):
            raise ValueError(f"row {idx}: invalid max_diff type")
        if "schedule_policy" in r and not isinstance(r["schedule_policy"], str):
            raise ValueError(f"row {idx}: invalid schedule_policy type")
    has_modern = any("max_diff" in r or "schedule_policy" in r for r in recs)
    if has_modern:
        if not all(r.get("schedule_policy") == "blind_geom16" and r.get("max_diff") == 100000 for r in recs):
            raise ValueError("modern publication chart requires schedule_policy == 'blind_geom16' and max_diff == 100000 on every row")
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    b8 = _select_pub_series(recs, 8, "stateful_borrowed")
    s8 = _select_pub_series(recs, 8, "stateless")
    b32 = _select_pub_series(recs, 32, "stateful_borrowed")
    s32 = _select_pub_series(recs, 32, "stateless")

    plt.rcParams.update({
        "font.sans-serif": ["DejaVu Sans"],
        "axes.edgecolor": "#334155",
        "axes.linewidth": 0.9,
        "grid.color": "#CBD5E1",
        "grid.linestyle": "--",
        "grid.alpha": 0.55,
    })

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 5.2), dpi=160)
    fig.patch.set_facecolor("#FFFFFF")

    dash_pat = (0, (2.6, 2.0))

    # Panel A: Normalized Wire Efficiency (Payload B/diff / Raw Key Bytes)
    ax1.set_facecolor("#F8FAFC")
    ax1.axhline(1.0, color="#0F172A", linestyle=":", linewidth=1.3, label="Raw key-width reference (1.00x = d * key_bytes)")
    ax1.plot([r["d"] for r in b8], [(r["payload_bytes"] / r["d"]) / 8.0 for r in b8],
             marker="o", markersize=4.2, linewidth=2.0, color="#0284C7", label="8 B keys — Borrowed sorted (payload / 8 B)")
    ax1.plot([r["d"] for r in s8], [(r["payload_bytes"] / r["d"]) / 8.0 for r in s8],
             marker="s", markersize=3.4, linewidth=1.7, linestyle=dash_pat, color="#0369A1", label="8 B keys — Stateless mod-4 (payload / 8 B)")
    ax1.plot([r["d"] for r in b32], [(r["payload_bytes"] / r["d"]) / 32.0 for r in b32],
             marker="^", markersize=4.5, linewidth=2.0, color="#059669", label="32 B keys — Borrowed sorted (payload / 32 B)")
    ax1.plot([r["d"] for r in s32], [(r["payload_bytes"] / r["d"]) / 32.0 for r in s32],
             marker="D", markersize=3.2, linewidth=1.7, linestyle=dash_pat, color="#047857", label="32 B keys — Stateless mod-4 (payload / 32 B)")

    ax1.set_xscale("log")
    ax1.set_ylim(0.95, 1.85)
    ax1.set_xlabel("Symmetric Difference Cardinality d = |A Δ B| (side cardinality N ≈ 1,000,000)", fontsize=9.3, fontweight="bold")
    ax1.set_ylabel("Wire Overhead vs. Raw Key Width (x)", fontsize=9.5, fontweight="bold")
    ax1.set_title("A. One-Way Rateless Wire Efficiency (OCSY 1.0, 0 Feedback Packets)", fontsize=10.5, fontweight="bold", pad=8)
    ax1.grid(True, which="both")
    ax1.legend(loc="upper right", fontsize=7.9, framealpha=0.94, handlelength=4.2)

    # Panel B: 8-Core Decode Time & Peak Decoder Memory across d = 100..100,000
    ax2.set_facecolor("#F8FAFC")
    ax2.plot([r["d"] for r in b8], [r["decode_median_ns"] / 1e6 for r in b8],
             marker="o", markersize=4.2, linewidth=2.0, color="#0284C7", label="8 B Borrowed — 8T Decode (ms)")
    ax2.plot([r["d"] for r in s8], [r["decode_median_ns"] / 1e6 for r in s8],
             marker="s", markersize=3.4, linewidth=1.7, linestyle=dash_pat, color="#7C3AED", label="8 B Stateless — 8T Decode (ms)")
    ax2.plot([r["d"] for r in b32], [r["decode_median_ns"] / 1e6 for r in b32],
             marker="^", markersize=4.5, linewidth=2.0, color="#059669", label="32 B Borrowed — 8T Decode (ms)")
    ax2.plot([r["d"] for r in s32], [r["decode_median_ns"] / 1e6 for r in s32],
             marker="D", markersize=3.2, linewidth=1.7, linestyle=dash_pat, color="#D97706", label="32 B Stateless — 8T Decode (ms)")

    ax2.set_xscale("log")
    ax2.set_yscale("log")
    ax2.set_xlabel("Symmetric Difference Cardinality d = |A Δ B| (side cardinality N ≈ 1,000,000)", fontsize=9.3, fontweight="bold")
    ax2.set_ylabel("Median 8-Core Decode + DualVtc128 Commit Latency (ms)", fontsize=9.5, fontweight="bold")
    ax2.set_title("B. 8-Core Rateless Decode Scaling (Peak Decoder + MT < 16 MiB)", fontsize=10.5, fontweight="bold", pad=8)
    ax2.grid(True, which="both")
    ax2.legend(loc="upper left", fontsize=8.1, framealpha=0.94, handlelength=4.2)

    fig.suptitle(f"Ocelot One-Way Rateless Sync (ocelot_sync_*) — {cpu_label}", fontsize=11.5, fontweight="bold", y=0.98)
    fig.tight_layout(rect=(0.0, 0.0, 1.0, 0.94))
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=160)
    plt.close(fig)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("input", help="Path to ocelot_sync_v1 JSONL results")
    ap.add_argument("--out-png", default=None, help="Optional output PNG path (always enforces full publication-grid validation)")
    ap.add_argument("--cpu-label", default="AMD Ryzen Threadripper 9980X (Zen 5, Single-CCD 8T)")
    ap.add_argument("--skip-pub-grid-check", action="store_true", help="Allow partial JSONL summary printing when --out-png is NOT set")
    args = ap.parse_args()

    if args.out_png and args.skip_pub_grid_check:
        print("ERROR: --skip-pub-grid-check cannot be combined with --out-png (publication chart requires full 194-cell grid validation)", file=sys.stderr)
        return 1

    in_path = pathlib.Path(args.input)
    require_grid = bool(args.out_png) or (not args.skip_pub_grid_check)
    errs, recs = validate_sync_results.validate_records(
        in_path.read_text().splitlines(), str(in_path), require_pub_grid=require_grid
    )
    if errs != 0:
        print(f"ERROR: refusing to plot invalid sync dataset ({errs} validation error(s))", file=sys.stderr)
        return 1

    for r in recs:
        bpd = (r["payload_bytes"] / r["d"]) if r["d"] > 0 else 0.0
        mem_mib = (r["dec_engine_bytes"] + r["dec_mt_scratch_bytes"]) / 1048576.0
        print(
            f"ISA={r['isa']:16s} K={r['key_bytes']:2d}B T={r['threads']} mode={r['mode']:17s} "
            f"d={r['d']:6d} enc={r['encode_median_ns']/1e6:7.3f}ms dec={r['decode_median_ns']/1e6:7.3f}ms "
            f"pay={r['payload_bytes']:8d}B ({bpd:6.3f} B/d) dec_mem={mem_mib:5.2f}MiB"
        )
    if args.out_png:
        try:
            render_chart(recs, pathlib.Path(args.out_png), args.cpu_label)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(f"Wrote {args.out_png}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
