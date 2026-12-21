#!/usr/bin/env python3
"""Strict fail-closed validator for ocelot_sync_v1 JSONL benchmark records."""
import argparse
import contextlib
import io
import json
import pathlib
import sys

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

FULL_GRID_D = (
    0, 1, 2, 3, 10, 11, 12, 13, 22, 24, 25,
    100, 350, 700, 1000, 1500, 2048, 2186, 2400, 3000, 4096,
    10000, 36721, 50000, 75000, 100000,
)
QUICK_GRID_D = (0, 10, 100, 1000, 10000, 100000)
X86_ISAS = ("SCALAR", "SSSE3", "AVX2", "AVX2_GFNI", "AVX512", "AVX512_GFNI_VAES")


def validate_records(lines: list[str], source_label: str = "<memory>", require_pub_grid: bool = False) -> tuple[int, list[dict]]:
    errs = 0
    recs: list[dict] = []
    seen_configs: dict[tuple, int] = {}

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

        if rec["schema"] != "ocelot_sync_v1":
            print(f"{source_label}:{lineno}: bad schema {rec['schema']!r}", file=sys.stderr)
            errs += 1

        bad_int = False
        for k in INT_KEYS:
            v = rec[k]
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                print(f"{source_label}:{lineno}: invalid int {k}={v!r}", file=sys.stderr)
                errs += 1
                bad_int = True
        if "max_diff" in rec:
            md = rec["max_diff"]
            if not isinstance(md, int) or isinstance(md, bool) or not (1 <= md <= 100000) or md < rec.get("d", 0):
                print(f"{source_label}:{lineno}: invalid max_diff {md!r}", file=sys.stderr)
                errs += 1
        if "schedule_policy" in rec and rec["schedule_policy"] not in VALID_SCHEDULES:
            print(f"{source_label}:{lineno}: invalid schedule_policy {rec['schedule_policy']!r}", file=sys.stderr)
            errs += 1

        if bad_int:
            continue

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
            rec["key_bytes"], rec["n_shared"], rec["d"], rec["mtu_bytes"],
        )
        if cfg_key in seen_configs:
            print(f"{source_label}:{lineno}: duplicate configuration (already at line {seen_configs[cfg_key]}): {cfg_key}", file=sys.stderr)
            errs += 1
        else:
            seen_configs[cfg_key] = lineno

        recs.append(rec)

    if not recs:
        print(f"{source_label}: empty JSONL", file=sys.stderr)
        errs += 1
        return errs, recs

    if require_pub_grid:
        present = {
            (r["isa"], r["mode"], r["head"], r["threads"], r["key_bytes"], r["d"], r["mtu_bytes"])
            for r in recs
        }
        for kb in (8, 32):
            for mode in ("stateful_borrowed", "stateless"):
                for d_pt in FULL_GRID_D:
                    k = ("AVX512_GFNI_VAES", mode, "G12", 8, kb, d_pt, 1408)
                    if k not in present:
                        print(f"{source_label}: missing 8T publication-grid cell {k}", file=sys.stderr)
                        errs += 1
        for isa in X86_ISAS:
            for kb in (8, 32):
                for d_pt in QUICK_GRID_D:
                    k = (isa, "stateful_borrowed", "G12", 1, kb, d_pt, 1408)
                    if k not in present:
                        print(f"{source_label}: missing 1T ISA scaling cell {k}", file=sys.stderr)
                        errs += 1
        for mode, kb in (("stateless", 8), ("stateless", 32), ("stateful_owned", 8)):
            for d_pt in QUICK_GRID_D:
                k = ("AVX512_GFNI_VAES", mode, "G12", 1, kb, d_pt, 1408)
                if k not in present:
                    print(f"{source_label}: missing 1T membership baseline cell {k}", file=sys.stderr)
                    errs += 1

    return errs, recs


def validate_file(path: pathlib.Path, require_pub_grid: bool = False) -> int:
    errs, _ = validate_records(path.read_text().splitlines(), str(path), require_pub_grid=require_pub_grid)
    return errs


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

    negatives = [
        ("duplicate_record", [json.dumps(good), json.dumps(good)]),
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
    ]
    for name, payload in negatives:
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            ec, _ = validate_records(payload, f"<selftest-{name}>", require_pub_grid=False)
        if ec == 0:
            print(f"SELF-TEST FAIL: negative fixture {name} was accepted!", file=sys.stderr)
            return 1
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        ec_grid, _ = validate_records([json.dumps(good)], "<selftest-incomplete-grid>", require_pub_grid=True)
    if ec_grid == 0:
        print("SELF-TEST FAIL: incomplete publication grid was accepted!", file=sys.stderr)
        return 1
    print(f"PASS: validate_sync_results.py --self-test ({len(negatives) + 2}/{len(negatives) + 2} fixtures)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("inputs", nargs="*", help="Path(s) to ocelot_sync_v1 JSONL results")
    ap.add_argument("--require-pub-grid", action="store_true", help="Require complete 194-cell publication grid")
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
    grid_tag = ", full publication grid verified" if args.require_pub_grid else ""
    print(f"PASS: validate_sync_results.py (all records valid, unique, exact_match, engine+MT < 16 MiB{grid_tag})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
