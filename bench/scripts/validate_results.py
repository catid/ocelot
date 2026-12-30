#!/usr/bin/env python3
"""Strict validator for Ocelot Phase-0 unified JSONL benchmark records."""
import json
import pathlib
import re
import sys

REQUIRED_KEYS = {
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

INT_FIELDS = {
    "schema", "threads", "trial", "repetition", "n_a", "n_b", "d",
    "key_bytes", "short_id_bits", "build_a_ns", "build_b_ns", "encode_ns",
    "serialize_ns", "deserialize_ns", "decode_ns", "verify_ns",
    "insert_count", "delete_count", "cells_generated", "cell_updates",
    "cells_transmitted", "cells_consumed", "bytes_a_to_b", "bytes_b_to_a",
    "application_bytes", "round_trips", "extensions", "fallbacks",
    "peak_rss_bytes",
}

OPT_INT_FIELDS = {"insert_ns", "delete_ns", "allocator_peak_bytes", "hot_allocations"}
STR_FIELDS = {
    "run_id", "implementation", "revision", "mode", "profile", "host",
    "architecture", "seed_hex", "workload_sha256", "distribution", "status",
    "verification",
}
VALID_STATUS = {
    "ok", "unsupported", "infeasible", "timeout", "memory_limit",
    "decode_failed", "verification_failed", "silent_mismatch", "collision_detected",
}
VALID_VERIFY = {"exact_match", "mismatch", "skipped", "failed", "unmeasured"}
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SEED_RE = re.compile(r"^0x[0-9a-f]{16}$")


def validate_file(path: pathlib.Path, require_ok: bool = True) -> int:
    errors = 0
    count = 0
    for lineno, raw in enumerate(path.read_text().splitlines(), 1):
        if not raw.strip():
            continue
        count += 1
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError as exc:
            print(f"{path}:{lineno}: invalid JSON: {exc}", file=sys.stderr)
            errors += 1
            continue
        if not isinstance(rec, dict):
            print(f"{path}:{lineno}: record is not an object", file=sys.stderr)
            errors += 1
            continue
        keys = set(rec.keys())
        missing = REQUIRED_KEYS - keys
        extra = keys - REQUIRED_KEYS
        if missing or extra:
            print(f"{path}:{lineno}: key mismatch missing={sorted(missing)} extra={sorted(extra)}", file=sys.stderr)
            errors += 1
            continue
        if rec["schema"] != 1:
            print(f"{path}:{lineno}: schema != 1", file=sys.stderr)
            errors += 1
        for k in INT_FIELDS:
            v = rec[k]
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                print(f"{path}:{lineno}: field {k} invalid int: {v!r}", file=sys.stderr)
                errors += 1
        for k in OPT_INT_FIELDS:
            v = rec[k]
            if v is not None and (not isinstance(v, int) or isinstance(v, bool) or v < 0):
                print(f"{path}:{lineno}: field {k} invalid opt int: {v!r}", file=sys.stderr)
                errors += 1
        for k in STR_FIELDS:
            if not isinstance(rec[k], str) or not rec[k]:
                print(f"{path}:{lineno}: field {k} invalid string: {rec[k]!r}", file=sys.stderr)
                errors += 1
        if rec["key_bytes"] not in (4, 8, 16, 32):
            print(f"{path}:{lineno}: invalid key_bytes: {rec['key_bytes']}", file=sys.stderr)
            errors += 1
        if not SEED_RE.match(rec["seed_hex"]):
            print(f"{path}:{lineno}: invalid seed_hex: {rec['seed_hex']}", file=sys.stderr)
            errors += 1
        if not HEX64_RE.match(rec["workload_sha256"]):
            print(f"{path}:{lineno}: invalid workload_sha256: {rec['workload_sha256']}", file=sys.stderr)
            errors += 1
        if rec["status"] not in VALID_STATUS:
            print(f"{path}:{lineno}: invalid status: {rec['status']}", file=sys.stderr)
            errors += 1
        if rec["verification"] not in VALID_VERIFY:
            print(f"{path}:{lineno}: invalid verification: {rec['verification']}", file=sys.stderr)
            errors += 1
        if require_ok and (rec["status"] != "ok" or rec["verification"] != "exact_match"):
            print(
                f"{path}:{lineno}: {rec['implementation']}/{rec['mode']} failed: "
                f"status={rec['status']} verification={rec['verification']}",
                file=sys.stderr,
            )
            errors += 1
        if rec["status"] == "ok" and rec["d"] > 0 and (rec["bytes_a_to_b"] + rec["bytes_b_to_a"]) == 0:
            print(f"{path}:{lineno}: {rec['implementation']}/{rec['mode']} zero wire bytes for d={rec['d']}", file=sys.stderr)
            errors += 1
    if count == 0:
        print(f"{path}: empty JSONL file", file=sys.stderr)
        errors += 1
    print(f"validate_results: {path} records={count} errors={errors}")
    return errors


def main() -> int:
    args = sys.argv[1:]
    require_ok = True
    if "--allow-non-ok" in args:
        require_ok = False
        args.remove("--allow-non-ok")
    if not args:
        print("usage: validate_results.py [--allow-non-ok] <file.jsonl>...", file=sys.stderr)
        return 2
    total_errors = 0
    for a in args:
        total_errors += validate_file(pathlib.Path(a), require_ok=require_ok)
    return 1 if total_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
