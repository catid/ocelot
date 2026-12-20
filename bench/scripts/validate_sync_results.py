#!/usr/bin/env python3
"""Strict fail-closed validator for Wave 2 ocelot_sync_v1 JSONL benchmark records."""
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
INT_KEYS = {
    "threads", "key_bytes", "n_shared", "d", "d_remote", "d_local",
    "mtu_bytes", "frames", "datagram_bytes", "payload_bytes",
    "consumed_bits", "final_pad_bits",
    "encode_median_ns", "local_ingest_median_ns", "decode_median_ns",
    "enc_workspace_bytes", "dec_engine_bytes", "dec_index_bytes",
    "enc_mt_scratch_bytes", "dec_mt_scratch_bytes",
}


def validate_file(path: pathlib.Path) -> int:
    errs = 0
    rows = 0
    for lineno, raw in enumerate(path.read_text().splitlines(), 1):
        if not raw.strip():
            continue
        rows += 1
        rec = json.loads(raw)
        if set(rec.keys()) != REQUIRED_KEYS:
            print(f"{path}:{lineno}: key mismatch", file=sys.stderr)
            errs += 1
            continue
        if rec["schema"] != "ocelot_sync_v1":
            print(f"{path}:{lineno}: bad schema {rec['schema']!r}", file=sys.stderr)
            errs += 1
        for k in INT_KEYS:
            v = rec[k]
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                print(f"{path}:{lineno}: invalid int {k}={v!r}", file=sys.stderr)
                errs += 1
        if rec["key_bytes"] not in (8, 16, 32):
            print(f"{path}:{lineno}: invalid key_bytes {rec['key_bytes']}", file=sys.stderr)
            errs += 1
        if rec["d_remote"] + rec["d_local"] != rec["d"]:
            print(f"{path}:{lineno}: directional d sum mismatch", file=sys.stderr)
            errs += 1
        if rec["dec_engine_bytes"] + rec["dec_mt_scratch_bytes"] >= 16777216:
            print(f"{path}:{lineno}: decoder engine+MT exceeded 16 MiB!", file=sys.stderr)
            errs += 1
        if rec["status"] != "ok" or rec["verification"] != "exact_match":
            print(f"{path}:{lineno}: failed status/verification", file=sys.stderr)
            errs += 1
    if rows == 0:
        print(f"{path}: empty JSONL", file=sys.stderr)
        errs += 1
    return errs


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: validate_sync_results.py <sync_results.jsonl>", file=sys.stderr)
        return 2
    total_errs = 0
    for arg in sys.argv[1:]:
        total_errs += validate_file(pathlib.Path(arg))
    if total_errs != 0:
        return 1
    print("PASS: validate_sync_results.py (all records valid, exact_match, engine+MT < 16 MiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
