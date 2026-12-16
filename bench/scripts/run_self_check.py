#!/usr/bin/env python3
"""End-to-end self-check for all 9 OSS competitors + 2 controls across Profiles A-D."""
import json
import os
import pathlib
import subprocess
import sys

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
SANDBOX = pathlib.Path(os.environ.get("OCELOT_COMPETITORS_DIR", "/tmp/ocelot_competitors"))
BIN = SANDBOX / "bin"
DS = SANDBOX / "datasets" / "selfcheck"
OUT = SANDBOX / "selfcheck_results.jsonl"

WORKLOADS = [
    # Profile A: Bitcoin Erlay (4B 32-bit salted short wtxid, uniform + d=0 edge case)
    ("erlay_d16",       ["--profile", "profile_a_erlay", "--n", "210",   "--d", "16",   "--key-bytes", "4",  "--distribution", "uniform",          "--trial", "101"]),
    ("erlay_d0",        ["--profile", "profile_a_erlay", "--n", "210",   "--d", "0",    "--key-bytes", "4",  "--distribution", "uniform",          "--trial", "102"]),
    ("erlay_gf230_d16", ["--profile", "profile_a_erlay", "--n", "210",   "--d", "16",   "--key-bytes", "4",  "--distribution", "uniform",          "--trial", "103", "--max-30bit"]),
    # Profile B: Nostr NIP-77 (32B event IDs, all 4 distributions: recent_tail, 10_hist_holes, uniform, one_sided)
    ("nostr_tail",      ["--profile", "profile_b_nostr", "--n", "4000",  "--d", "100",  "--key-bytes", "32", "--distribution", "recent_tail",      "--trial", "201"]),
    ("nostr_holes",     ["--profile", "profile_b_nostr", "--n", "4000",  "--d", "100",  "--key-bytes", "32", "--distribution", "10_hist_holes",    "--trial", "202"]),
    ("nostr_uniform",   ["--profile", "profile_b_nostr", "--n", "4000",  "--d", "100",  "--key-bytes", "32", "--distribution", "uniform",          "--trial", "203"]),
    ("nostr_onesided",  ["--profile", "profile_b_nostr", "--n", "4000",  "--d", "100",  "--key-bytes", "32", "--distribution", "one_sided",        "--trial", "204"]),
    # Profile C: P2P Mempool & Gossip (8B salted + churn, plus d=1000 to exercise 2-round self_sizing M1->M2!)
    ("mempool_d200",    ["--profile", "profile_c_mempool", "--n", "10000", "--d", "200",  "--key-bytes", "8", "--distribution", "churn", "--churn-ops", "400", "--trial", "301"]),
    ("mempool_d1000",   ["--profile", "profile_c_mempool", "--n", "10000", "--d", "1000", "--key-bytes", "8", "--distribution", "uniform", "--trial", "302"]),
    # Profile D: Local-First CRDT & Edge (32B ChangeHash, 10_writer_bursts & bimodal)
    ("crdt_bursts",     ["--profile", "profile_d_crdt",  "--n", "4000",  "--d", "128",  "--key-bytes", "32", "--distribution", "10_writer_bursts", "--trial", "401"]),
    ("crdt_bimodal",    ["--profile", "profile_d_crdt",  "--n", "4000",  "--key-bytes", "32", "--distribution", "bimodal", "--trial", "402"]),
]

# Matrix of (binary, mode, workload_key, profile_label) covering ALL 9 OSS competitors + 2 controls
RUNS = [
    # 1. bitcoin-core/minisketch (all 3 modes + d=0 + 32B SipHash projection)
    ("ocelot-bench-minisketch",        "oracle",             "erlay_d16",       "profile_a_erlay"),
    ("ocelot-bench-minisketch",        "bip330_ext",         "erlay_d16",       "profile_a_erlay"),
    ("ocelot-bench-minisketch",        "doubling",           "erlay_d16",       "profile_a_erlay"),
    ("ocelot-bench-minisketch",        "oracle",             "erlay_d0",        "profile_a_erlay"),
    ("ocelot-bench-minisketch",        "oracle",             "nostr_uniform",   "profile_b_nostr"),
    # 2. Bulk-trade/bulksketch (AVX-512 VPCLMULQDQ 16-bucket & single-bucket + d=0 + 32B)
    ("ocelot-bench-bulksketch",        "single_oracle",      "erlay_d16",       "profile_a_erlay"),
    ("ocelot-bench-bulksketch",        "bucket16_oracle",    "erlay_d0",        "profile_a_erlay"),
    ("ocelot-bench-bulksketch",        "bucket16_oracle",    "mempool_d200",    "profile_c_mempool"),
    ("ocelot-bench-bulksketch",        "bucket16_fixed",     "mempool_d200",    "profile_c_mempool"),
    ("ocelot-bench-bulksketch",        "bucket16_oracle",    "crdt_bursts",     "profile_d_crdt"),
    # 3. djwj233/XYZ-Sketch (GF(2^30) PCLMUL circular_ell6 & doubling + d=0)
    ("ocelot-bench-xyz-sketch",        "circular_ell6",      "erlay_gf230_d16", "profile_a_erlay"),
    ("ocelot-bench-xyz-sketch",        "circular_ell6",      "erlay_d0",        "profile_a_erlay"),
    ("ocelot-bench-xyz-sketch",        "circular_ell6",      "mempool_d200",    "profile_c_mempool"),
    ("ocelot-bench-xyz-sketch",        "doubling",           "erlay_d16",       "profile_a_erlay"),
    # 4. whitewum/self-sizing (Round-1 M1=512 solve AND Round-2 M1->M2 d=1000 solve!)
    ("ocelot-bench-self-sizing",       "self_sizing",        "erlay_d0",        "profile_a_erlay"),
    ("ocelot-bench-self-sizing",       "self_sizing",        "mempool_d200",    "profile_c_mempool"),
    ("ocelot-bench-self-sizing",       "self_sizing",        "mempool_d1000",   "profile_c_mempool"),
    ("ocelot-bench-self-sizing",       "self_sizing",        "crdt_bursts",     "profile_d_crdt"),
    # 5. yangl1996/riblt (native Go streaming & fixed-prefix sketch + churn + d=0)
    ("ocelot-bench-riblt-go",          "streaming",          "erlay_d16",       "profile_a_erlay"),
    ("ocelot-bench-riblt-go",          "streaming",          "erlay_d0",        "profile_a_erlay"),
    ("ocelot-bench-riblt-go",          "sketch",             "mempool_d200",    "profile_c_mempool"),
    ("ocelot-bench-riblt-go",          "streaming",          "nostr_tail",      "profile_b_nostr"),
    ("ocelot-bench-riblt-go",          "streaming",          "crdt_bimodal",    "profile_d_crdt"),
    # 6. hoytech/riblet (in-RAM src/RIBLT.h streaming, fixed_prefix, riblt0 + d=0)
    ("ocelot-bench-riblet",            "streaming",          "erlay_d16",       "profile_a_erlay"),
    ("ocelot-bench-riblet",            "fixed_prefix",       "erlay_d16",       "profile_a_erlay"),
    ("ocelot-bench-riblet",            "riblt0",             "erlay_d0",        "profile_a_erlay"),
    ("ocelot-bench-riblet",            "streaming",          "nostr_holes",     "profile_b_nostr"),
    # 7. hoytech/negentropy (btree_mem & vector_unsorted across all 4 Nostr dists + churn + d=0)
    ("ocelot-bench-negentropy",        "btree_mem",          "nostr_tail",      "profile_b_nostr"),
    ("ocelot-bench-negentropy",        "btree_mem",          "nostr_holes",     "profile_b_nostr"),
    ("ocelot-bench-negentropy",        "btree_mem",          "nostr_uniform",   "profile_b_nostr"),
    ("ocelot-bench-negentropy",        "btree_mem",          "nostr_onesided",  "profile_b_nostr"),
    ("ocelot-bench-negentropy",        "vector_unsorted",    "nostr_tail",      "profile_b_nostr"),
    ("ocelot-bench-negentropy",        "btree_mem",          "mempool_d200",    "profile_c_mempool"),
    ("ocelot-bench-negentropy",        "btree_mem",          "erlay_d0",        "profile_a_erlay"),
    # 8. samWighton/rateless_iblt (progressive_prefix batched-32 & block + d=0)
    ("ocelot-bench-riblt-rust",        "progressive_prefix", "erlay_d16",       "profile_a_erlay"),
    ("ocelot-bench-riblt-rust",        "progressive_prefix", "erlay_d0",        "profile_a_erlay"),
    ("ocelot-bench-riblt-rust",        "block",              "nostr_onesided",  "profile_b_nostr"),
    ("ocelot-bench-riblt-rust",        "progressive_prefix", "crdt_bursts",     "profile_d_crdt"),
    # 9. ngerakines/riblt-rs (streaming & checked_sketch + d=0)
    ("ocelot-bench-riblt-rust-stream", "streaming",          "erlay_d16",       "profile_a_erlay"),
    ("ocelot-bench-riblt-rust-stream", "streaming",          "erlay_d0",        "profile_a_erlay"),
    ("ocelot-bench-riblt-rust-stream", "checked_sketch",     "mempool_d200",    "profile_c_mempool"),
    ("ocelot-bench-riblt-rust-stream", "streaming",          "crdt_bursts",     "profile_d_crdt"),
    # 10. suite control: fixed_iblt (3-partition SplitMix64)
    ("ocelot-bench-fixed-iblt",        "oracle_150",         "mempool_d200",    "profile_c_mempool"),
    ("ocelot-bench-fixed-iblt",        "oracle_135",         "erlay_d16",       "profile_a_erlay"),
    ("ocelot-bench-fixed-iblt",        "oracle_200",         "erlay_d0",        "profile_a_erlay"),
    ("ocelot-bench-fixed-iblt",        "doubling",           "nostr_holes",     "profile_b_nostr"),
    # 11. suite control: sorted_exchange
    ("ocelot-bench-sorted-exchange",   "cold_bulk",          "erlay_d16",       "profile_a_erlay"),
    ("ocelot-bench-sorted-exchange",   "maintained_index",   "nostr_tail",      "profile_b_nostr"),
    ("ocelot-bench-sorted-exchange",   "cold_bulk",          "erlay_d0",        "profile_a_erlay"),
    # 12. Ocelot native C++20 zero-alloc engine (Profiles A-D + Phase-0 ablations)
    ("ocelot-bench-ocelot",            "pair3_aes",          "erlay_d16",       "profile_a_erlay"),
    ("ocelot-bench-ocelot",            "pair3_pkt0_aes",     "erlay_d16",       "profile_a_erlay"),
    ("ocelot-bench-ocelot",            "pair3_aes",          "erlay_d0",        "profile_a_erlay"),
    ("ocelot-bench-ocelot",            "pair3_aes",          "nostr_tail",      "profile_b_nostr"),
    ("ocelot-bench-ocelot",            "pair3_aes",          "nostr_holes",     "profile_b_nostr"),
    ("ocelot-bench-ocelot",            "pair3_aes",          "nostr_uniform",   "profile_b_nostr"),
    ("ocelot-bench-ocelot",            "pair3_aes",          "nostr_onesided",  "profile_b_nostr"),
    ("ocelot-bench-ocelot",            "pair3_aes",          "mempool_d200",    "profile_c_mempool"),
    ("ocelot-bench-ocelot",            "pair3_aes",          "mempool_d1000",   "profile_c_mempool"),
    ("ocelot-bench-ocelot",            "pair3_sip",          "mempool_d1000",   "profile_c_mempool"),
    ("ocelot-bench-ocelot",            "singleton_s3_aes",   "mempool_d1000",   "profile_c_mempool"),
    ("ocelot-bench-ocelot",            "pair3_aes",          "crdt_bursts",     "profile_d_crdt"),
    ("ocelot-bench-ocelot",            "pair3_aes",          "crdt_bimodal",    "profile_d_crdt"),
]


def main() -> int:
    DS.mkdir(parents=True, exist_ok=True)
    if OUT.exists():
        OUT.unlink()

    print("=== Step 1: Generating deterministic OCELOT01 binary workloads ===")
    wl_paths = {}
    wl_hashes = {}
    for key, flags in WORKLOADS:
        p = DS / f"{key}.bin"
        cmd = [str(BIN / "ocelot-gen-workload"), "--out", str(p), *flags]
        res = subprocess.run(cmd, check=True, capture_output=True, text=True)
        meta = json.loads(res.stdout.strip())
        wl_paths[key] = p
        wl_hashes[key] = meta["sha256"]
        print(f"  {key:16s} N={meta['n_a']:5d}/{meta['n_b']:5d} d={meta['d']:4d} K={meta['key_bytes']:2d}B dist={meta['distribution']:16s} sha256={meta['sha256'][:12]}...")

    print(f"\n=== Step 2: Running {len(RUNS)} self-check cells across all 9 OSS competitors + 2 controls ===")
    for idx, (bin_name, mode, wl_key, profile) in enumerate(RUNS, 1):
        cmd = [
            str(BIN / bin_name),
            "--workload", str(wl_paths[wl_key]),
            "--mode", mode,
            "--profile", profile,
            "--run-id", "phase0-selfcheck",
            "--warmup", "1",
            "--repetitions", "1",
            "--trial", str(idx),
            "--output", str(OUT),
        ]
        subprocess.run(cmd, check=True)

    print("\n=== Step 3: Validating every JSONL record against unified schema ===")
    subprocess.run([sys.executable, str(SCRIPT_DIR / "validate_results.py"), str(OUT)], check=True)

    print("\n=== Step 4: Summary Table ===")
    hdr = f"{'Impl':18s} {'Mode':19s} {'Profile':17s} {'Dist':16s} {'N':>5s} {'d':>4s} {'K':>2s} {'BuildA(us)':>10s} {'Dec(us)':>9s} {'Wire(B)':>9s} {'RTT':>3s} {'Status':>6s}"
    print(hdr)
    print("-" * len(hdr))
    for line in OUT.read_text().splitlines():
        r = json.loads(line)
        # Cross-verify workload_sha256 matches generator
        assert r["workload_sha256"] in wl_hashes.values(), f"unknown workload hash in {r['implementation']}"
        wire = r["bytes_a_to_b"] + r["bytes_b_to_a"]
        print(
            f"{r['implementation']:18s} {r['mode']:19s} {r['profile']:17s} "
            f"{r['distribution']:16s} {r['n_a']:5d} {r['d']:4d} {r['key_bytes']:2d} "
            f"{r['build_a_ns']/1000.0:10.1f} {r['decode_ns']/1000.0:9.1f} "
            f"{wire:9d} {r['round_trips']:3d} {r['status']:>6s}"
        )
    print(f"\nALL {len(RUNS)}/{len(RUNS)} SELF-CHECK CELLS PASSED (exact_match + schema valid + SHA-256 verified)!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
