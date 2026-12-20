#!/usr/bin/env python3
"""Summary table & publication PNG chart generator for ocelot_sync_v1 JSONL benchmark records."""
import argparse
import json
import pathlib
import sys


def render_chart(recs: list[dict], out_png: pathlib.Path, cpu_label: str) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({
        "font.sans-serif": ["DejaVu Sans"],
        "axes.edgecolor": "#334155",
        "axes.linewidth": 0.9,
        "grid.color": "#CBD5E1",
        "grid.linestyle": "--",
        "grid.alpha": 0.55,
    })

    b8 = sorted(
        [r for r in recs if r["isa"] == "AVX512_GFNI_VAES" and r["threads"] == 8
         and r["key_bytes"] == 8 and r["mode"] == "stateful_borrowed" and r["d"] >= 100],
        key=lambda x: x["d"],
    )
    s8 = sorted(
        [r for r in recs if r["isa"] == "AVX512_GFNI_VAES" and r["threads"] == 8
         and r["key_bytes"] == 8 and r["mode"] == "stateless" and r["d"] >= 100],
        key=lambda x: x["d"],
    )
    b32 = sorted(
        [r for r in recs if r["isa"] == "AVX512_GFNI_VAES" and r["threads"] == 8
         and r["key_bytes"] == 32 and r["mode"] == "stateful_borrowed" and r["d"] >= 100],
        key=lambda x: x["d"],
    )
    s32 = sorted(
        [r for r in recs if r["isa"] == "AVX512_GFNI_VAES" and r["threads"] == 8
         and r["key_bytes"] == 32 and r["mode"] == "stateless" and r["d"] >= 100],
        key=lambda x: x["d"],
    )

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 5.2), dpi=160)
    fig.patch.set_facecolor("#FFFFFF")

    # Panel A: Normalized Wire Efficiency (Payload B/diff / Raw Key Bytes)
    ax1.set_facecolor("#F8FAFC")
    ax1.axhline(1.0, color="#0F172A", linestyle=":", linewidth=1.3, label="Information-theoretic key-width floor (1.00x)")
    if b8:
        ax1.plot([r["d"] for r in b8], [(r["payload_bytes"] / r["d"]) / 8.0 for r in b8],
                 marker="o", markersize=4.5, linewidth=2.0, color="#0284C7", label="8 B keys — Borrowed sorted (payload / 8 B)")
    if s8:
        ax1.plot([r["d"] for r in s8], [(r["payload_bytes"] / r["d"]) / 8.0 for r in s8],
                 marker="s", markersize=4.0, linewidth=1.7, linestyle="--", color="#0369A1", label="8 B keys — Stateless mod-4 (payload / 8 B)")
    if b32:
        ax1.plot([r["d"] for r in b32], [(r["payload_bytes"] / r["d"]) / 32.0 for r in b32],
                 marker="^", markersize=4.8, linewidth=2.0, color="#059669", label="32 B keys — Borrowed sorted (payload / 32 B)")
    if s32:
        ax1.plot([r["d"] for r in s32], [(r["payload_bytes"] / r["d"]) / 32.0 for r in s32],
                 marker="D", markersize=3.8, linewidth=1.7, linestyle="--", color="#047857", label="32 B keys — Stateless mod-4 (payload / 32 B)")

    ax1.set_xscale("log")
    ax1.set_ylim(0.95, 1.85)
    ax1.set_xlabel("Symmetric Difference Cardinality d = |A Δ B| (N = 1,000,000 shared)", fontsize=9.5, fontweight="bold")
    ax1.set_ylabel("Wire Overhead vs. Raw Key Width (x)", fontsize=9.5, fontweight="bold")
    ax1.set_title("A. One-Way Rateless Wire Efficiency (OCSY 1.0, 0 Feedback Packets)", fontsize=10.5, fontweight="bold", pad=8)
    ax1.grid(True, which="both")
    ax1.legend(loc="upper right", fontsize=8.0, framealpha=0.94)

    # Panel B: 8-Core Decode Time & Peak Decoder Memory across d = 100..100,000
    ax2.set_facecolor("#F8FAFC")
    if b8:
        ax2.plot([r["d"] for r in b8], [r["decode_median_ns"] / 1e6 for r in b8],
                 marker="o", markersize=4.5, linewidth=2.0, color="#0284C7", label="8 B Borrowed — 8T Decode (ms)")
    if s8:
        ax2.plot([r["d"] for r in s8], [r["decode_median_ns"] / 1e6 for r in s8],
                 marker="s", markersize=4.0, linewidth=1.7, linestyle="--", color="#7C3AED", label="8 B Stateless — 8T Decode (ms)")
    if b32:
        ax2.plot([r["d"] for r in b32], [r["decode_median_ns"] / 1e6 for r in b32],
                 marker="^", markersize=4.8, linewidth=2.0, color="#059669", label="32 B Borrowed — 8T Decode (ms)")
    if s32:
        ax2.plot([r["d"] for r in s32], [r["decode_median_ns"] / 1e6 for r in s32],
                 marker="D", markersize=3.8, linewidth=1.7, linestyle="--", color="#D97706", label="32 B Stateless — 8T Decode (ms)")

    ax2.set_xscale("log")
    ax2.set_yscale("log")
    ax2.set_xlabel("Symmetric Difference Cardinality d = |A Δ B| (N = 1,000,000 shared)", fontsize=9.5, fontweight="bold")
    ax2.set_ylabel("Median 8-Core Decode + DualVtc128 Commit Latency (ms)", fontsize=9.5, fontweight="bold")
    ax2.set_title("B. 8-Core Rateless Decode Scaling (Peak Decoder + MT < 16 MiB)", fontsize=10.5, fontweight="bold", pad=8)
    ax2.grid(True, which="both")
    ax2.legend(loc="upper left", fontsize=8.2, framealpha=0.94)

    fig.suptitle(f"Ocelot One-Way Rateless Sync (ocelot_sync_*) — {cpu_label}", fontsize=11.5, fontweight="bold", y=0.98)
    fig.tight_layout(rect=(0.0, 0.0, 1.0, 0.94))
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=160)
    plt.close(fig)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("input", help="Path to ocelot_sync_v1 JSONL results")
    ap.add_argument("--out-png", default=None, help="Optional output PNG path")
    ap.add_argument("--cpu-label", default="AMD Ryzen Threadripper 9980X (Zen 5, Single-CCD 8T)")
    args = ap.parse_args()

    recs = [json.loads(ln) for ln in pathlib.Path(args.input).read_text().splitlines() if ln.strip()]
    for r in recs:
        bpd = (r["payload_bytes"] / r["d"]) if r["d"] > 0 else 0.0
        mem_mib = (r["dec_engine_bytes"] + r["dec_mt_scratch_bytes"]) / 1048576.0
        print(
            f"ISA={r['isa']:16s} K={r['key_bytes']:2d}B T={r['threads']} mode={r['mode']:17s} "
            f"d={r['d']:6d} enc={r['encode_median_ns']/1e6:7.3f}ms dec={r['decode_median_ns']/1e6:7.3f}ms "
            f"pay={r['payload_bytes']:8d}B ({bpd:6.3f} B/d) dec_mem={mem_mib:5.2f}MiB"
        )
    if args.out_png:
        render_chart(recs, pathlib.Path(args.out_png), args.cpu_label)
        print(f"Wrote {args.out_png}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
