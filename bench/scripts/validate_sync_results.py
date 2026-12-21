#!/usr/bin/env python3
"""Strict fail-closed validator for ocelot_sync_v1 JSONL benchmark records."""
import argparse
import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile

REQUIRED_KEYS = {
    "schema", "isa", "mode", "head", "threads", "key_bytes", "n_shared",
    "d", "d_remote", "d_local", "mtu_bytes", "frames", "datagram_bytes",
    "payload_bytes", "consumed_bits", "final_pad_bits",
    "encode_median_ns", "local_ingest_median_ns", "decode_median_ns",
    "enc_workspace_bytes", "dec_engine_bytes", "dec_index_bytes",
    "enc_mt_scratch_bytes", "dec_mt_scratch_bytes",
    "status", "verification",
}
OPTIONAL_KEYS = {"max_diff", "schedule_policy"}
STR_KEYS = {"schema", "isa", "mode", "head", "status", "verification"}
INT_KEYS = {
    "threads", "key_bytes", "n_shared", "d", "d_remote", "d_local",
    "mtu_bytes", "frames", "datagram_bytes", "payload_bytes",
    "consumed_bits", "final_pad_bits",
    "encode_median_ns", "local_ingest_median_ns", "decode_median_ns",
    "enc_workspace_bytes", "dec_engine_bytes", "dec_index_bytes",
    "enc_mt_scratch_bytes", "dec_mt_scratch_bytes",
}

VALID_ISAS = {
    "SCALAR", "SSSE3", "AVX2", "AVX2_GFNI", "AVX512",
    "AVX512_GFNI_VAES", "NEON_V80", "NEON_PMULL", "WASM_SIMD128",
}
VALID_MODES = {"stateful_borrowed", "stateful_owned", "stateless"}
VALID_HEADS = {"G12", "G24"}
VALID_SCHEDULES = {"blind_geom16", "oracle_d"}

PUB_N_BASE = 1_000_000
PUB_REMOTE_PCT = 50
PUB_MTU_BYTES = 1408

FULL_GRID_D = (
    0, 1, 2, 3, 10, 11, 12, 13, 22, 24, 25,
    100, 350, 700, 1000, 1500, 2048, 2186, 2400, 3000, 4096,
    10000, 36721, 50000, 75000, 100000,
)
QUICK_GRID_D = (0, 10, 100, 1000, 10000, 100000)
X86_ISAS = ("SCALAR", "SSSE3", "AVX2", "AVX2_GFNI", "AVX512", "AVX512_GFNI_VAES")


def canonical_pub_workload(d_total: int) -> tuple[int, int, int]:
    """Return canonical Million-Key (n_shared, d_remote, d_local) matching sync_dataset.hpp."""
    d_rem = (d_total * PUB_REMOTE_PCT + 50) // 100
    if d_rem > d_total:
        d_rem = d_total
    d_loc = d_total - d_rem
    max_side = d_rem if d_rem > d_loc else d_loc
    n_shared = (PUB_N_BASE - max_side) if PUB_N_BASE > max_side else 0
    return n_shared, d_rem, d_loc


def is_canonical_pub_workload(rec: dict) -> bool:
    exp_sh, exp_rem, exp_loc = canonical_pub_workload(rec["d"])
    return (
        rec["n_shared"] == exp_sh
        and rec["d_remote"] == exp_rem
        and rec["d_local"] == exp_loc
    )


def expected_pub_grid_keys() -> set[tuple]:
    expected: set[tuple] = set()
    for kb in (8, 32):
        for mode in ("stateful_borrowed", "stateless"):
            for d_pt in FULL_GRID_D:
                sh, dr, dl = canonical_pub_workload(d_pt)
                expected.add(("AVX512_GFNI_VAES", mode, "G12", 8, kb, sh, d_pt, dr, dl, PUB_MTU_BYTES))
    for isa in X86_ISAS:
        for kb in (8, 32):
            for d_pt in QUICK_GRID_D:
                sh, dr, dl = canonical_pub_workload(d_pt)
                expected.add((isa, "stateful_borrowed", "G12", 1, kb, sh, d_pt, dr, dl, PUB_MTU_BYTES))
    for mode, kb in (("stateless", 8), ("stateless", 32), ("stateful_owned", 8)):
        for d_pt in QUICK_GRID_D:
            sh, dr, dl = canonical_pub_workload(d_pt)
            expected.add(("AVX512_GFNI_VAES", mode, "G12", 1, kb, sh, d_pt, dr, dl, PUB_MTU_BYTES))
    return expected


def validate_records(lines: list[str], source_label: str = "<memory>", require_pub_grid: bool = False) -> tuple[int, list[dict]]:
    errs = 0
    recs: list[dict] = []
    seen_configs: dict[tuple, int] = {}
    seen_pub_cells: dict[tuple, int] = {}

    for lineno, raw in enumerate(lines, 1):
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError as exc:
            print(f"{source_label}:{lineno}: invalid JSON ({exc})", file=sys.stderr)
            errs += 1
            continue
        if not isinstance(rec, dict):
            print(f"{source_label}:{lineno}: JSON record must be an object", file=sys.stderr)
            errs += 1
            continue

        keys = set(rec.keys())
        missing = REQUIRED_KEYS - keys
        extra = keys - (REQUIRED_KEYS | OPTIONAL_KEYS)
        if missing or extra:
            print(f"{source_label}:{lineno}: key mismatch (missing={sorted(missing)}, extra={sorted(extra)})", file=sys.stderr)
            errs += 1
            continue

        bad_prim = False
        for k in sorted(STR_KEYS):
            v = rec[k]
            if not isinstance(v, str):
                print(f"{source_label}:{lineno}: invalid str {k}={v!r}", file=sys.stderr)
                errs += 1
                bad_prim = True
        for k in sorted(INT_KEYS):
            v = rec[k]
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                print(f"{source_label}:{lineno}: invalid int {k}={v!r}", file=sys.stderr)
                errs += 1
                bad_prim = True
        has_md = "max_diff" in rec
        has_sp = "schedule_policy" in rec
        if has_md != has_sp:
            print(
                f"{source_label}:{lineno}: max_diff and schedule_policy must either both be present (modern record) or both be omitted (historical record)",
                file=sys.stderr,
            )
            errs += 1
        if has_md:
            md = rec["max_diff"]
            if not isinstance(md, int) or isinstance(md, bool):
                print(f"{source_label}:{lineno}: invalid max_diff {md!r}", file=sys.stderr)
                errs += 1
                bad_prim = True
        if has_sp:
            sp = rec["schedule_policy"]
            if not isinstance(sp, str):
                print(f"{source_label}:{lineno}: invalid schedule_policy {sp!r}", file=sys.stderr)
                errs += 1
                bad_prim = True

        if bad_prim:
            continue

        if rec["schema"] != "ocelot_sync_v1":
            print(f"{source_label}:{lineno}: bad schema {rec['schema']!r}", file=sys.stderr)
            errs += 1
        if has_md:
            md = rec["max_diff"]
            if not (1 <= md <= 100000) or md < rec["d"]:
                print(f"{source_label}:{lineno}: invalid max_diff {md!r}", file=sys.stderr)
                errs += 1
        if has_sp and rec["schedule_policy"] not in VALID_SCHEDULES:
            print(f"{source_label}:{lineno}: invalid schedule_policy {rec['schedule_policy']!r}", file=sys.stderr)
            errs += 1

        if rec["isa"] not in VALID_ISAS:
            print(f"{source_label}:{lineno}: invalid isa {rec['isa']!r}", file=sys.stderr)
            errs += 1
        if rec["mode"] not in VALID_MODES:
            print(f"{source_label}:{lineno}: invalid mode {rec['mode']!r}", file=sys.stderr)
            errs += 1
        if rec["head"] not in VALID_HEADS:
            print(f"{source_label}:{lineno}: invalid head {rec['head']!r}", file=sys.stderr)
            errs += 1
        if not (1 <= rec["threads"] <= 8):
            print(f"{source_label}:{lineno}: invalid threads {rec['threads']}", file=sys.stderr)
            errs += 1
        if rec["key_bytes"] not in (8, 16, 32):
            print(f"{source_label}:{lineno}: invalid key_bytes {rec['key_bytes']}", file=sys.stderr)
            errs += 1
        if rec["d"] > 100000:
            print(f"{source_label}:{lineno}: d={rec['d']} exceeds OCELOT_SYNC_MAX_DIFF (100000)", file=sys.stderr)
            errs += 1
        if rec["d_remote"] + rec["d_local"] != rec["d"]:
            print(f"{source_label}:{lineno}: directional d sum mismatch", file=sys.stderr)
            errs += 1
        if not (96 <= rec["mtu_bytes"] <= 8192):
            print(f"{source_label}:{lineno}: invalid mtu_bytes {rec['mtu_bytes']} (expected 96..8192)", file=sys.stderr)
            errs += 1

        frames = rec["frames"]
        mtu = rec["mtu_bytes"]
        dgram = rec["datagram_bytes"]
        pay = rec["payload_bytes"]
        cbits = rec["consumed_bits"]
        pbits = rec["final_pad_bits"]
        if frames < 1:
            print(f"{source_label}:{lineno}: frames={frames} must be >= 1", file=sys.stderr)
            errs += 1
        else:
            exp_hdr_bytes = 32 + 16 * (frames - 1)
            max_pay = frames * (mtu - 16) - 16
            min_prev_pay = (frames - 1) * (mtu - 16) - 16 if frames > 1 else 0
            if pay <= 0 or pay > max_pay or (frames > 1 and pay <= min_prev_pay):
                print(f"{source_label}:{lineno}: inconsistent payload_bytes={pay} for frames={frames}, mtu={mtu}", file=sys.stderr)
                errs += 1
            if dgram != pay + exp_hdr_bytes or dgram > frames * mtu:
                print(f"{source_label}:{lineno}: datagram_bytes={dgram} != payload_bytes({pay}) + hdr({exp_hdr_bytes})", file=sys.stderr)
                errs += 1
        if not (0 <= pbits < 8) or cbits <= 0 or cbits + pbits != pay * 8:
            print(f"{source_label}:{lineno}: bit-count mismatch consumed_bits={cbits} + final_pad_bits={pbits} != {pay * 8}", file=sys.stderr)
            errs += 1

        for tk in ("encode_median_ns", "local_ingest_median_ns", "decode_median_ns"):
            if rec[tk] <= 0:
                print(f"{source_label}:{lineno}: non-positive {tk}={rec[tk]}", file=sys.stderr)
                errs += 1

        ews = rec["enc_workspace_bytes"]
        deng = rec["dec_engine_bytes"]
        didx = rec["dec_index_bytes"]
        emt = rec["enc_mt_scratch_bytes"]
        dmt = rec["dec_mt_scratch_bytes"]
        if ews < 65536 or (ews % 64) != 0:
            print(f"{source_label}:{lineno}: implausible enc_workspace_bytes={ews}", file=sys.stderr)
            errs += 1
        if deng < 65536 or (deng % 64) != 0:
            print(f"{source_label}:{lineno}: implausible dec_engine_bytes={deng}", file=sys.stderr)
            errs += 1
        if rec["threads"] == 1:
            if emt != 0 or dmt != 0:
                print(f"{source_label}:{lineno}: 1T record has nonzero MT scratch ({emt}, {dmt})", file=sys.stderr)
                errs += 1
        elif 2 <= rec["threads"] <= 8:
            exp_emt = (rec["threads"] - 1) * 131072
            exp_dmt = (rec["threads"] - 1) * 262144
            if emt != exp_emt or dmt != exp_dmt:
                print(f"{source_label}:{lineno}: MT scratch ({emt}, {dmt}) != expected ({exp_emt}, {exp_dmt})", file=sys.stderr)
                errs += 1
        if deng + dmt >= 16777216:
            print(f"{source_label}:{lineno}: decoder engine+MT ({deng + dmt}) >= 16 MiB!", file=sys.stderr)
            errs += 1

        if rec["mode"] == "stateful_owned":
            if didx <= 0 or (didx % 64) != 0:
                print(f"{source_label}:{lineno}: stateful_owned must report positive 64B-aligned dec_index_bytes (got {didx})", file=sys.stderr)
                errs += 1
        else:
            if didx != 0:
                print(f"{source_label}:{lineno}: {rec['mode']} must have dec_index_bytes == 0 (got {didx})", file=sys.stderr)
                errs += 1

        if rec["status"] != "ok" or rec["verification"] != "exact_match":
            print(f"{source_label}:{lineno}: failed status/verification", file=sys.stderr)
            errs += 1

        cfg_key = (
            rec["isa"], rec["mode"], rec["head"], rec["threads"],
            rec["key_bytes"], rec["n_shared"], rec["d"],
            rec["d_remote"], rec["d_local"], rec["mtu_bytes"],
        )
        if cfg_key in seen_configs:
            print(f"{source_label}:{lineno}: duplicate configuration (already at line {seen_configs[cfg_key]}): {cfg_key}", file=sys.stderr)
            errs += 1
        else:
            seen_configs[cfg_key] = lineno

        if require_pub_grid:
            exp_sh, exp_rem, exp_loc = canonical_pub_workload(rec["d"])
            if (rec["n_shared"], rec["d_remote"], rec["d_local"]) != (exp_sh, exp_rem, exp_loc):
                print(
                    f"{source_label}:{lineno}: non-canonical publication workload "
                    f"(n_shared={rec['n_shared']}, d_remote={rec['d_remote']}, d_local={rec['d_local']}) "
                    f"!= expected ({exp_sh}, {exp_rem}, {exp_loc}) for d={rec['d']}",
                    file=sys.stderr,
                )
                errs += 1
            pub_cell = (
                rec["isa"], rec["mode"], rec["head"], rec["threads"],
                rec["key_bytes"], rec["d"], rec["mtu_bytes"],
            )
            if pub_cell in seen_pub_cells:
                print(
                    f"{source_label}:{lineno}: duplicate publication cell (already at line {seen_pub_cells[pub_cell]}): {pub_cell}",
                    file=sys.stderr,
                )
                errs += 1
            else:
                seen_pub_cells[pub_cell] = lineno

        recs.append(rec)

    if not recs:
        if errs == 0:
            print(f"{source_label}: empty JSONL", file=sys.stderr)
            errs += 1
        return errs, recs

    # Enforce homogeneous scheduling & capacity metadata across all rows in one dataset (never mix blind, oracle, and historical!)
    sched_tags = {
        (
            r.get("schedule_policy"),
            "max_diff" in r,
            "schedule_policy" in r,
            r.get("max_diff") if r.get("schedule_policy") != "oracle_d" else "oracle_var",
        )
        for r in recs
    }
    if len(sched_tags) > 1:
        print(
            f"{source_label}: heterogeneous scheduling/capacity metadata across dataset: {sorted(str(x) for x in sched_tags)}",
            file=sys.stderr,
        )
        errs += 1
    if require_pub_grid and any(("max_diff" in r or "schedule_policy" in r) for r in recs):
        if any(r.get("schedule_policy") != "blind_geom16" or r.get("max_diff") != 100000 for r in recs):
            print(
                f"{source_label}: modern publication grid requires schedule_policy == 'blind_geom16' and fixed max_diff == 100000 on every row",
                file=sys.stderr,
            )
            errs += 1

    if require_pub_grid:
        expected_full = expected_pub_grid_keys()
        present_full = {
            (
                r["isa"], r["mode"], r["head"], r["threads"],
                r["key_bytes"], r["n_shared"], r["d"],
                r["d_remote"], r["d_local"], r["mtu_bytes"],
            )
            for r in recs
        }
        missing_cells = sorted(expected_full - present_full)
        unexpected_cells = sorted(present_full - expected_full)
        for mc in missing_cells:
            print(f"{source_label}: missing publication-grid cell {mc}", file=sys.stderr)
            errs += 1
        for uc in unexpected_cells:
            print(f"{source_label}: unexpected non-publication cell {uc}", file=sys.stderr)
            errs += 1

    return errs, recs


def validate_file(path: pathlib.Path, require_pub_grid: bool = False) -> int:
    errs, _ = validate_records(path.read_text().splitlines(), str(path), require_pub_grid=require_pub_grid)
    return errs


def _synth_pub_grid_records(schedule_policy=None) -> list[dict]:
    out: list[dict] = []
    for (isa, mode, head, thr, kb, sh, d_pt, dr, dl, mtu) in sorted(expected_pub_grid_keys()):
        rec = {
            "schema": "ocelot_sync_v1",
            "isa": isa,
            "mode": mode,
            "head": head,
            "threads": thr,
            "key_bytes": kb,
            "n_shared": sh,
            "d": d_pt,
            "d_remote": dr,
            "d_local": dl,
            "mtu_bytes": mtu,
            "frames": 1,
            "datagram_bytes": 160,
            "payload_bytes": 128,
            "consumed_bits": 1020,
            "final_pad_bits": 4,
            "encode_median_ns": 1000000,
            "local_ingest_median_ns": 1000000,
            "decode_median_ns": 1000000,
            "enc_workspace_bytes": 3276800,
            "dec_engine_bytes": 3293184,
            "dec_index_bytes": 16777216 if mode == "stateful_owned" else 0,
            "enc_mt_scratch_bytes": (thr - 1) * 131072 if thr > 1 else 0,
            "dec_mt_scratch_bytes": (thr - 1) * 262144 if thr > 1 else 0,
            "status": "ok",
            "verification": "exact_match",
        }
        if schedule_policy is not None:
            rec["max_diff"] = 100000
            rec["schedule_policy"] = schedule_policy
        out.append(rec)
    return out


def run_self_test() -> int:
    good = {
        "schema": "ocelot_sync_v1",
        "isa": "AVX512_GFNI_VAES",
        "mode": "stateful_borrowed",
        "head": "G12",
        "threads": 8,
        "key_bytes": 8,
        "n_shared": 999500,
        "d": 1000,
        "d_remote": 500,
        "d_local": 500,
        "mtu_bytes": 1408,
        "frames": 7,
        "datagram_bytes": 9856,
        "payload_bytes": 9728,
        "consumed_bits": 77820,
        "final_pad_bits": 4,
        "encode_median_ns": 25670000,
        "local_ingest_median_ns": 24440000,
        "decode_median_ns": 10220000,
        "enc_workspace_bytes": 3276800,
        "dec_engine_bytes": 3293184,
        "dec_index_bytes": 0,
        "enc_mt_scratch_bytes": 917504,
        "dec_mt_scratch_bytes": 1835008,
        "status": "ok",
        "verification": "exact_match",
    }
    e0, _ = validate_records([json.dumps(good)], "<selftest-good>", require_pub_grid=False)
    if e0 != 0:
        print("SELF-TEST FAIL: good record rejected", file=sys.stderr)
        return 1

    # Positive 194-cell historical baseline & 194-cell blind_geom16 publication grids
    hist_194 = _synth_pub_grid_records(schedule_policy=None)
    blind_194 = _synth_pub_grid_records(schedule_policy="blind_geom16")
    if validate_records([json.dumps(r) for r in hist_194], "<selftest-hist194>", require_pub_grid=True)[0] != 0:
        print("SELF-TEST FAIL: canonical historical 194-cell grid rejected", file=sys.stderr)
        return 1
    if validate_records([json.dumps(r) for r in blind_194], "<selftest-blind194>", require_pub_grid=True)[0] != 0:
        print("SELF-TEST FAIL: canonical blind_geom16 194-cell grid rejected", file=sys.stderr)
        return 1

    negatives = [
        ("duplicate_record", [json.dumps(good), json.dumps(good)]),
        ("mixed_sched_meta", [json.dumps(good), json.dumps({**good, "d": 100, "d_remote": 50, "d_local": 50, "n_shared": 999950, "max_diff": 100000, "schedule_policy": "blind_geom16"})]),
        ("zero_threads", [json.dumps({**good, "threads": 0})]),
        ("zero_frames", [json.dumps({**good, "frames": 0})]),
        ("zero_mtu", [json.dumps({**good, "mtu_bytes": 0})]),
        ("zero_decode_ns", [json.dumps({**good, "decode_median_ns": 0})]),
        ("invalid_isa", [json.dumps({**good, "isa": "BOGUS_ISA"})]),
        ("invalid_head", [json.dumps({**good, "head": "G99"})]),
        ("invalid_mode", [json.dumps({**good, "mode": "magic_oracle"})]),
        ("bad_bit_padding", [json.dumps({**good, "final_pad_bits": 7})]),
        ("bad_datagram_hdr", [json.dumps({**good, "datagram_bytes": 9800})]),
        ("missing_owned_idx", [json.dumps({**good, "mode": "stateful_owned", "dec_index_bytes": 0})]),
        ("nonzero_borrowed_idx", [json.dumps({**good, "dec_index_bytes": 65536})]),
        ("bad_mt_scratch", [json.dumps({**good, "dec_mt_scratch_bytes": 12345})]),
        ("max_diff_without_schedule_policy", [json.dumps({**good, "max_diff": 100000})]),
        ("schedule_policy_without_max_diff", [json.dumps({**good, "schedule_policy": "blind_geom16"})]),
    ]
    for name, payload in negatives:
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            ec, _ = validate_records(payload, f"<selftest-{name}>", require_pub_grid=False)
        if ec == 0:
            print(f"SELF-TEST FAIL: negative fixture {name} was accepted!", file=sys.stderr)
            return 1

    # R2-SD-P1-02 publication-grid negative fixtures
    idx_1000 = next(i for i, r in enumerate(hist_194) if r["d"] == 1000 and r["threads"] == 8 and r["key_bytes"] == 8 and r["mode"] == "stateful_borrowed")
    mut_shared = [dict(r) for r in hist_194]
    mut_shared[idx_1000] = {**mut_shared[idx_1000], "n_shared": 99500}

    mut_dir = [dict(r) for r in hist_194]
    mut_dir[idx_1000] = {**mut_dir[idx_1000], "d_remote": 1000, "d_local": 0}

    mut_append_card = [dict(r) for r in hist_194] + [{**hist_194[idx_1000], "n_shared": 99500}]
    mut_append_g24 = [dict(r) for r in hist_194] + [{**hist_194[idx_1000], "head": "G24"}]
    mut_mix_sched = [dict(r) for r in hist_194]
    mut_mix_sched[idx_1000] = {**mut_mix_sched[idx_1000], "max_diff": 100000, "schedule_policy": "blind_geom16"}

    # R3-SD-P1-01: 193 blind (max_diff=100000) + 1 oracle (max_diff=1250) with schedule_policy stripped throughout
    mut_omitted_sp_mixed_cap = []
    for i, r in enumerate(blind_194):
        rc = dict(r)
        rc.pop("schedule_policy", None)
        if i == idx_1000:
            rc["max_diff"] = 1250
        mut_omitted_sp_mixed_cap.append(rc)

    mut_blind_bad_cap = [dict(r) for r in blind_194]
    mut_blind_bad_cap[idx_1000] = {**mut_blind_bad_cap[idx_1000], "max_diff": 1250}

    pub_negatives = [
        ("incomplete_grid", [json.dumps(good)]),
        ("wrong_n_shared_99500", [json.dumps(r) for r in mut_shared]),
        ("wrong_1000_0_split", [json.dumps(r) for r in mut_dir]),
        ("appended_diff_cardinality", [json.dumps(r) for r in mut_append_card]),
        ("appended_g24_point", [json.dumps(r) for r in mut_append_g24]),
        ("mixed_blind_and_historical", [json.dumps(r) for r in mut_mix_sched]),
        ("omitted_schedule_policy_mixed_max_diff", [json.dumps(r) for r in mut_omitted_sp_mixed_cap]),
        ("blind_nonfixed_max_diff", [json.dumps(r) for r in mut_blind_bad_cap]),
    ]
    for name, payload in pub_negatives:
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            ec_g, _ = validate_records(payload, f"<selftest-pub-{name}>", require_pub_grid=True)
        if ec_g == 0:
            print(f"SELF-TEST FAIL: publication-grid negative fixture {name} was accepted!", file=sys.stderr)
            return 1

    # Verify plot_sync_benchmarks.py refuses --out-png when --skip-pub-grid-check or partial data is supplied
    plot_script = pathlib.Path(__file__).resolve().parent / "plot_sync_benchmarks.py"
    if plot_script.exists():
        with tempfile.TemporaryDirectory() as td:
            one_jsonl = pathlib.Path(td) / "one.jsonl"
            out_png = pathlib.Path(td) / "out.png"
            one_jsonl.write_text(json.dumps(good) + "\n")
            proc = subprocess.run(
                [sys.executable, "-B", str(plot_script), str(one_jsonl), "--out-png", str(out_png), "--skip-pub-grid-check"],
                capture_output=True,
                text=True,
            )
            if proc.returncode == 0 or out_png.exists():
                print("SELF-TEST FAIL: plot_sync_benchmarks.py rendered PNG on partial grid with --skip-pub-grid-check!", file=sys.stderr)
                return 1
            mixed_jsonl = pathlib.Path(td) / "mixed_no_sp.jsonl"
            mixed_png = pathlib.Path(td) / "mixed_no_sp.png"
            mixed_jsonl.write_text("\n".join(json.dumps(r) for r in mut_omitted_sp_mixed_cap) + "\n")
            proc2 = subprocess.run(
                [sys.executable, "-B", str(plot_script), str(mixed_jsonl), "--out-png", str(mixed_png)],
                capture_output=True,
                text=True,
            )
            if proc2.returncode == 0 or mixed_png.exists():
                print("SELF-TEST FAIL: plot_sync_benchmarks.py rendered PNG on omitted-schedule_policy mixed-capacity dataset!", file=sys.stderr)
                return 1

    # R4-S2B-P2-01: Exhaustive malformed-JSON primitive/container sweep across all 28 required & optional fields
    # (verifying 0 uncaught TypeError/ValueError exceptions under both require_pub_grid=False and require_pub_grid=True!)
    modern_good = {**good, "max_diff": 100000, "schedule_policy": "blind_geom16"}
    bad_vals_for_str = [None, True, False, 0, 42, 1.5, [], ["G12"], {}, {"k": 1}]
    bad_vals_for_int = [None, True, False, -1, 1.5, "100", [], [100], {}, {"k": 1}]
    malformed_cnt = 0
    for fk in sorted(STR_KEYS | {"schedule_policy"}):
        for bv in bad_vals_for_str:
            mut_rec = {**modern_good, fk: bv}
            buf_m = io.StringIO()
            with contextlib.redirect_stderr(buf_m):
                ec_m0, _ = validate_records([json.dumps(mut_rec)], f"<selftest-type-{fk}>", require_pub_grid=False)
                # Also mix with valid blind_194 row to exercise sched_tags & pub-grid set logic!
                ec_m1, _ = validate_records(
                    [json.dumps(mut_rec)] + [json.dumps(r) for r in blind_194[1:]],
                    f"<selftest-pub-type-{fk}>",
                    require_pub_grid=True,
                )
            if ec_m0 == 0 or ec_m1 == 0:
                print(f"SELF-TEST FAIL: malformed {fk}={bv!r} was accepted!", file=sys.stderr)
                return 1
            malformed_cnt += 1
    for fk in sorted(INT_KEYS | {"max_diff"}):
        for bv in bad_vals_for_int:
            mut_rec = {**modern_good, fk: bv}
            buf_m = io.StringIO()
            with contextlib.redirect_stderr(buf_m):
                ec_m0, _ = validate_records([json.dumps(mut_rec)], f"<selftest-type-{fk}>", require_pub_grid=False)
                ec_m1, _ = validate_records(
                    [json.dumps(mut_rec)] + [json.dumps(r) for r in blind_194[1:]],
                    f"<selftest-pub-type-{fk}>",
                    require_pub_grid=True,
                )
            if ec_m0 == 0 or ec_m1 == 0:
                print(f"SELF-TEST FAIL: malformed {fk}={bv!r} was accepted!", file=sys.stderr)
                return 1
            malformed_cnt += 1

    total_fx = 3 + len(negatives) + len(pub_negatives) + 2 + malformed_cnt
    print(f"PASS: validate_sync_results.py --self-test ({total_fx}/{total_fx} fixtures)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("inputs", nargs="*", help="Path(s) to ocelot_sync_v1 JSONL results")
    ap.add_argument("--require-pub-grid", action="store_true", help="Require complete 194-cell Million-Key publication grid")
    ap.add_argument("--self-test", action="store_true", help="Run built-in positive and negative validator fixtures")
    args = ap.parse_args()

    if args.self_test:
        rc = run_self_test()
        if rc != 0 or not args.inputs:
            return rc

    if not args.inputs:
        print("usage: validate_sync_results.py [--self-test] [--require-pub-grid] <sync_results.jsonl>", file=sys.stderr)
        return 2

    total_errs = 0
    for arg in args.inputs:
        total_errs += validate_file(pathlib.Path(arg), require_pub_grid=args.require_pub_grid)
    if total_errs != 0:
        return 1
    grid_tag = ", full 194-cell Million-Key publication grid verified" if args.require_pub_grid else ""
    print(f"PASS: validate_sync_results.py (all records valid, unique, homogeneous, exact_match, engine+MT < 16 MiB{grid_tag})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
