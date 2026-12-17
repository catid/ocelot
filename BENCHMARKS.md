# Ocelot Benchmark Report (`OCELOT_1.0`)

This report documents the complete multi-competitor set-reconciliation measurements supporting [`README.md`](README.md) and the four charts under `docs/charts/`. Every value is derived directly from validated `OCELOT01` JSONL records (`bench/scripts/validate_results.py`, `343` records, `0` errors, `100%` `verification == "exact_match"`, and `hot_allocations == 0` across all `215` Ocelot records).

---

## 1. Provenance, Methodology & Metric Definitions

- **Measured Host:** `AMD Ryzen Threadripper 9980X (Zen 5, 64-Core)` (`host=work`, `architecture=x86_64`, Linux, `loadavg_1m = 0.14`, pinned `taskset -c 16` for `1T` and single-CCD `taskset -c 16–23` for `8T`, GCC 13.3 `-O3 -DNDEBUG`, `PGO=OFF`, Rust `--release -C target-cpu=native`, Go `GOAMD64=v4 CGO_ENABLED=0`).
- **Ocelot Revision:** `OCELOT_1.0` (`7b458a050c25a6c2537877ee00c86692285a3152`, certified dataset [`results/ocelot_shootout_9980x.jsonl`](results/ocelot_shootout_9980x.jsonl)).
- **Timing Definitions (`steady_clock`):**
  - **Sender (`build_a + encode`):** Per-repetition median of `(build_a_ns + encode_ns)` on Peer A. For `8T` Ocelot entries, sender ingestion uses 8 threads (`ocelot_encoder_ingest_batch_mt`) while receiver ingestion (`build_b`) runs single-threaded.
  - **Receiver Build (`build_b`):** Cold local-set build time on Peer B.
  - **Decode (`decode`):** Peeling / algebraic decoding time on Peer B.
  - **3-Stage Elapsed Subtotal (`sub3`):** Per-repetition median of `(build_a_ns + encode_ns + decode_ns)` — plotted in `docs/charts/ocelot_cpu_speed.png` and `docs/charts/ocelot_profiles.png` (Panel D). Because each column is an independent median across repetitions, `median(build_a + encode) + median(decode)` can differ by `~0.1 ms` from `median(build_a + encode + decode)`.
  - **7-Stage Total (`total7`):** Per-repetition median of all seven recorded stages (`build_a + build_b + encode + serialize + deserialize + decode + verify`), capturing total single-machine sequential work across both peers (excluding network propagation).
- **Sizing Policies:**
  - **Streaming (unknown $`d`$):** Initial frame size does not read true $`d`$.
  - **Fixed Sketch / Prefix / Oracle $`d`$ (`*`):** Benchmark adapter passes true $`d`$ to size the fixed sketch or initial prefix (`ocelot/pair3_prefix_aes`, `riblt_go/sketch`, `riblt_rust_stream/checked_sketch`, `riblt_rust/block`, `riblet/fixed_prefix`, `xyz_sketch/circular_ell6`, `bulksketch/bucket16_oracle`, `minisketch/oracle`, `fixed_iblt/oracle_135`).
  - **Adaptive / Range:** Interactive multi-round sizing (`minisketch/bip330_ext`, `self_sizing`, `negentropy`).

---

## 2. `N = 1,000,000, d = 1,000` Uniform Shootout (`8 B` Keys)

`profile_c_mempool`, `distribution=uniform`, `key_bytes=8`, `n_a=1,000,000`, `d=1,000`. All times in `ms`.

| Implementation | Mode | Policy | Thr | `n` | Wire (`B/d`) | RTT | Sender (`b+e`) | Recv `build_b` | Decode | 3-Stage Sub | 7-Stage Total |
| :--- | :--- | :--- | :---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |
| `ocelot` | `pair3_20b_aes` | Streaming | `1T` | `5` | **13.14** | 1 | 18.20 | 18.72 | 2.56 | 20.76 | 39.48 |
| `ocelot` | `pair3_aes` | Streaming | `1T` | `5` | **13.77** | 1 | **19.10** | 18.15 | 2.57 | **21.67** | **39.83** |
| `ocelot` | `pair3_aes` | Streaming | `8T` | `5` | **13.77** | 1 | **2.34** | 18.45 | 2.58 | **4.92** | **23.37** |
| `ocelot` | `pair3_prefix_aes`\* | Prefix (oracle $`d`$) | `1T` | `5` | 15.84 | 1 | 17.01 | 15.95 | 1.77 | 18.78 | 34.74 |
| `ocelot` | `pair3_prefix_aes`\* | Prefix (oracle $`d`$) | `8T` | `5` | 15.84 | 1 | 2.09 | 16.32 | 1.79 | 3.88 | 20.20 |
| `ocelot` | `pair3_sip` | Streaming | `1T` | `5` | 14.47 | 1 | 21.87 | 22.15 | 2.24 | 24.11 | 46.28 |
| `ocelot` | `singleton_s3_aes` | Streaming | `1T` | `5` | 18.86 | 1 | 19.88 | 19.71 | **0.32** | 20.20 | 39.93 |
| `ocelot` | `singleton_s3_aes` | Streaming | `8T` | `5` | 18.86 | 1 | 2.52 | 19.95 | **0.32** | 2.85 | 22.82 |
| `ocelot` | `singleton_s3_sip` | Streaming | `1T` | `5` | 18.64 | 1 | 23.60 | 23.46 | 0.38 | 23.98 | 47.46 |
| `bulksketch` | `bucket16_oracle`\* | Oracle $`d`$ | `1T` | `5` | 12.22 | 1 | 23.03 | 23.00 | 1.86 | 24.90 | 48.09 |
| `minisketch` | `oracle`\* | Oracle $`d`$ | `1T` | `1` | 8.00 | 1 | 4,594.9 | 4,586.1 | 137.68 | 4,732.6 | 9,318.8 |
| `fixed_iblt` | `oracle_135`\* | Oracle $`d`$ | `1T` | `5` | 27.00 | 1 | 15.00 | 14.60 | 0.05 | 15.05 | 29.66 |
| `fixed_iblt` | `doubling` | Adaptive | `1T` | `5` | 61.01 | 7 | 94.85 | 94.88 | 0.07 | 94.92 | 189.86 |
| `riblt_go` | `streaming` | Streaming | `1T` | `1` | 33.42 | 1 | 2,108.5 | 39.47 | 2,052.1 | 4,160.5 | 4,200.1 |
| `riblt_go` | `sketch`\* | Fixed (oracle $`d`$) | `1T` | `5` | 43.58 | 1 | 151.14 | 151.27 | 0.60 | 151.73 | 303.12 |
| `riblt_rust_stream` | `streaming` | Streaming | `1T` | `1` | 33.42 | 1 | 2,126.5 | 16.82 | 2,045.0 | 4,171.5 | 4,188.4 |
| `riblt_rust_stream` | `checked_sketch`\* | Fixed (oracle $`d`$) | `1T` | `5` | 46.18 | 1 | 122.80 | 124.96 | 0.16 | 122.96 | 247.93 |
| `riblt_rust` | `progressive_prefix` | Streaming | `1T` | `5` | 33.80 | 1 | 264.61 | 23.43 | 249.70 | 514.43 | 538.14 |
| `riblt_rust` | `block`\* | Fixed (oracle $`d`$) | `1T` | `5` | 43.58 | 1 | 263.53 | 23.32 | 148.83 | 412.48 | 440.42 |
| `riblet` | `streaming` | Streaming | `1T` | `1` | 45.00 | 1 | 3,328.5 | 257.77 | 1.83 | 3,330.4 | 3,588.3 |
| `riblet` | `fixed_prefix`\* | Fixed (oracle $`d`$) | `1T` | `5` | 60.68 | 1 | 457.74 | 454.70 | 1.10 | 458.84 | 915.16 |
| `self_sizing` | `self_sizing` | Adaptive | `1T` | `5` | 70.19 | 2 | 37.52 | 37.45 | 0.07 | 37.59 | 75.48 |
| `negentropy` | `vector_unsorted`\*\* | Range | `1T` | `5` | 1,350.8 | 3 | 88.86 | 73.36 | 14.77 | 103.63 | 176.82 |
| `negentropy` | `btree_mem`\*\* | Range | `1T` | `5` | 1,350.8 | 3 | 340.24 | 314.64 | 28.39 | 368.58 | 682.48 |
| `sorted_exchange` | `cold_bulk` | Full transfer | `1T` | `5` | 8,004.0 | 1 | 111.94 | 116.99 | 2.49 | 114.43 | 241.81 |

*\*\*`negentropy` embeds 8-byte keys in 32-byte IDs on the 8 B dataset.*

---

## 3. `N = 1,000,000, d = 1,000` Uniform Shootout (`32 B` Keys)

`profile_b_nostr`, `distribution=uniform`, `key_bytes=32`, `n_a=1,000,000`, `d=1,000`. All times in `ms`.

| Implementation | Mode | Policy | Thr | `n` | Wire (`B/d`) | RTT | Sender (`b+e`) | Recv `build_b` | Decode | 3-Stage Sub | 7-Stage Total |
| :--- | :--- | :--- | :---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |
| `ocelot` | `pair3_aes` | Streaming | `1T` | `5` | **45.96** | 1 | **32.84** | 32.86 | 3.24 | **36.08** | **68.96** |
| `ocelot` | `pair3_aes` | Streaming | `8T` | `5` | **45.96** | 1 | **4.21** | 33.23 | 3.26 | **7.46** | **40.74** |
| `ocelot` | `pair3_prefix_aes`\* | Prefix (oracle $`d`$) | `1T` | `5` | 51.94 | 1 | 30.02 | 30.30 | 2.59 | 32.61 | 62.91 |
| `ocelot` | `pair3_prefix_aes`\* | Prefix (oracle $`d`$) | `8T` | `5` | 51.94 | 1 | 3.80 | 30.21 | 2.61 | 6.42 | 36.64 |
| `ocelot` | `pair3_sip` | Streaming | `1T` | `5` | 45.96 | 1 | 43.19 | 42.95 | 3.34 | 46.53 | 89.49 |
| `ocelot` | `singleton_s3_aes` | Streaming | `1T` | `5` | 55.18 | 1 | 31.52 | 31.54 | **0.67** | 32.18 | 63.77 |
| `ocelot` | `singleton_s3_aes` | Streaming | `8T` | `5` | 55.18 | 1 | 4.08 | 31.87 | **0.69** | 4.76 | 36.66 |
| `fixed_iblt` | `oracle_135`\* | Oracle $`d`$ | `1T` | `3` | 59.40 | 1 | 16.96 | 16.96 | 0.08 | 17.03 | 34.00 |
| `riblt_go` | `sketch`\* | Fixed (oracle $`d`$) | `1T` | `3` | 87.17 | 1 | 298.64 | 299.37 | 0.68 | 299.34 | 598.62 |
| `riblt_rust` | `block`\* | Fixed (oracle $`d`$) | `1T` | `3` | 87.17 | 1 | 504.04 | 53.98 | 331.58 | 836.19 | 890.06 |
| `riblet` | `fixed_prefix`\* | Fixed (oracle $`d`$) | `1T` | `3` | 104.26 | 1 | 624.79 | 625.96 | 1.31 | 626.10 | 1,254.4 |
| `negentropy` | `vector_unsorted` | Range | `1T` | `3` | 1,342.5 | 3 | 109.82 | 74.81 | 25.48 | 135.30 | 210.06 |
| `negentropy` | `btree_mem` | Range | `1T` | `3` | 1,342.5 | 3 | 352.09 | 328.14 | 27.52 | 379.61 | 707.74 |

---

## 4. Real-World Protocol Profiles (7 Additional Workloads)

| Profile & Workload | Implementation / Mode | Thr | `n` | Wire (`B` / `B/d`) | RTT | Sender (`ms`) | Decode (`ms`) | 3-Stage (`ms`) | 7-Stage (`ms`) |
| :--- | :--- | :---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: |
| **Erlay** (`4 B, N=210, d=16`) | `minisketch / oracle`\* | `1T` | `3` | `64 B` (`4.00`) | 1 | 0.01 | 0.02 | 0.03 | 0.05 |
| **Erlay** (`4 B, N=210, d=16`) | `minisketch / bip330_ext` | `1T` | `3` | `72 B` (`4.50`) | 2 | 0.01 | 0.03 | 0.04 | 0.06 |
| **Erlay** (`4 B, N=210, d=16`) | `bulksketch / single_oracle`\* | `1T` | `3` | `155 B` (`9.69`) | 1 | 0.00 | 0.02 | 0.02 | 0.02 |
| **Erlay** (`4 B, N=210, d=16`) | `xyz_sketch / circular_ell6`\* | `1T` | `5` | `184 B` (`11.50`) | 1 | 0.00 | 0.00 | 0.01 | 0.01 |
| **Erlay** (`4 B, N=210, d=16`) | `ocelot / pair3_aes` | `1T` | `5` | `384 B` (`24.00`) | 1 | 0.00 | 0.01 | 0.02 | 0.02 |
| **Erlay** (`4 B, N=210, d=16`) | `ocelot / pair3_pkt0_aes` | `1T` | `5` | `640 B` (`40.00`) | 1 | 0.01 | 0.16 | 0.17 | 0.17 |
| **Erlay** (`4 B, N=4K, d=64`) | `xyz_sketch / circular_ell6`\* | `1T` | `5` | `460 B` (`7.19`) | 1 | 0.08 | 0.02 | 0.09 | 0.17 |
| **Erlay** (`4 B, N=4K, d=64`) | `minisketch / bip330_ext` | `1T` | `3` | `680 B` (`10.62`) | 2 | 4.30 | 0.45 | 4.74 | 9.04 |
| **Erlay** (`4 B, N=4K, d=64`) | `ocelot / pair3_aes` | `1T` | `5` | `1,312 B` (`20.50`) | 1 | 0.08 | 0.07 | 0.15 | 0.23 |
| **Erlay** (`4 B, N=4K, d=64`) | `ocelot / pair3_pkt0_aes` | `1T` | `5` | `1,568 B` (`24.50`) | 1 | 0.10 | 0.25 | 0.35 | 0.46 |
| **Erlay** (`4 B, N=4K, d=64`) | `riblt_go / streaming` | `1T` | `3` | `1,908 B` (`29.81`) | 1 | 1.82 | 1.77 | 3.59 | 3.66 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `35,052 B` (`35.05`) | 3 | 20.01 | 0.41 | 20.42 | 40.19 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` / `8T` | `5` | `45,960 B` (`45.96`) | 1 | 3.11 / 0.41 | 3.16 / 3.18 | 6.27 / 3.60 | 9.42 / 6.74 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` / `8T` | `5` | `44,840 B` (`44.84`) | 1 | 3.12 / 0.41 | 3.27 / 3.29 | 6.39 / 3.70 | 9.51 / 6.87 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `123,505 B` (`123.50`) | 3 | 20.79 | 1.51 | 22.30 | 41.97 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` / `8T` | `5` | `48,200 B` (`48.20`) | 1 | 3.11 / 0.41 | 2.99 / 3.02 | 6.11 / 3.43 | 9.24 / 6.56 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `785,981 B` (`785.98`) | 2 | 24.14 | 6.46 | 30.60 | 50.35 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `ocelot / pair3_aes` | `1T` / `8T` | `5` | `27,144 B` (`13.57`) | 1 | 4.58 / 0.59 | 4.95 / 4.98 | 9.53 / 5.58 | 14.10 / 10.17 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `ocelot / singleton_s3_aes` | `1T` | `5` | `37,016 B` (`18.51`) | **2** | 10.81 | 0.82 | 11.64 | 22.37 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `riblt_go / sketch`\* | `1T` | `3` | `86,784 B` (`43.39`) | 1 | 40.86 | 1.21 | 42.07 | 83.00 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `self_sizing / self_sizing` | `1T` | `3` | `133,456 B` (`66.73`) | 2 | 9.41 | 0.14 | 9.56 | 19.48 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `ocelot / pair3_aes` | `1T` / `8T` | `5` | `23,560 B` (`47.12`) | 1 | 3.10 / 0.41 | 1.55 / 1.56 | 4.65 / 1.97 | 7.76 / 5.12 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `riblt_rust_stream / streaming` | `1T` | `3` | `32,264 B` (`64.53`) | 1 | 89.57 | 86.89 | 176.44 | 179.13 |

> [!NOTE]
> **Mempool Churn Observations:** On `N=250K, d=2,000` (`memp_250k_d2k.bin`), `PAIR3_21B` achieves `122.4 ns/insert` (`1.56×` faster than `riblt_go/sketch` `191.5 ns/insert`) and reconciles in `1 RTT` at **`13.57 B/diff`** (`27,144 B`). When `SINGLETON_13B+S3`'s initial `2,048`-cell prefix is below the 2-core peeling threshold for `d = 2,000`, Ocelot streams true rateless continuation cells over the same `session_id` without discarding Frame 0, finishing in `2 RTT` at **`18.51 B/diff`** (`37,016 B`, `0` hot-path allocations).

---

## 5. Runtime ISA Scaling (`N = 1,000,000, d = 1,000`, `1T`, `n = 5`)

| Runtime ISA (`OCELOT_ISA_*`) | `8 B` Sender Build (`ms`) | `8 B` Speedup | `8 B` Wire (`B`, all 5 reps) | `32 B` Sender Build (`ms`) | `32 B` Speedup | `32 B` Wire (`B`, all 5 reps) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SCALAR` | 338.30 | `1.0×` | `13,768` | 1,040.42 | `1.0×` | `45,960` |
| `SSSE3` (`+PCLMUL`) | 288.66 | `1.2×` | `13,768` | 819.51 | `1.3×` | `45,960` |
| `AVX2` (`+AES-NI`) | 43.95 | `7.7×` | `13,768` | 57.94 | `18.0×` | `45,960` |
| `AVX2 + GFNI + VAES` | 43.07 | `7.9×` | `13,768` | 53.84 | `19.3×` | `45,960` |
| `AVX-512` (`+VPCLMUL`) | 19.20 | `17.6×` | `13,768` | 36.34 | `28.6×` | `45,960` |
| **`AVX-512 + GFNI + VAES`** | **18.42** | **`18.4×`** | **`13,768`** | **32.98** | **`31.5×`** | **`45,960`** |

*Wire lengths are identical across every repetition; byte-for-byte cross-ISA equivalence is independently certified by `test_simd_kats` (`384` configurations × `6` x86-64 backends).*

---

## 6. Pinned Competitor Revisions & Chart Regeneration

All nine competitors are pinned to exact 40-hex commit SHAs in [`bench/competitors.lock`](bench/competitors.lock): `bitcoin-core/minisketch` (`d44dca4e`), `Bulk-trade/bulksketch` (`e17aa97f`), `djwj233/XYZ-Sketch` (`0a963d6a`), `whitewum/self-sizing` (`8224a813`), `yangl1996/riblt` (`4afa6bc0`), `hoytech/riblet` (`bfdb52a4`), `hoytech/negentropy` (`fe0bb8ad`), `samWighton/rateless_iblt` (`e71c26b4`), and `ngerakines/riblt-rs` (`d0737aee`).

To validate a new JSONL capture and regenerate all four charts fail-closed:

```bash
python3 -B bench/scripts/validate_results.py results/ocelot_shootout_9980x.jsonl
python3 -B -W error::UserWarning bench/scripts/plot_ocelot_benchmarks.py \
    --input results/ocelot_shootout_9980x.jsonl \
    --out-dir docs/charts \
    --cpu-label "AMD Ryzen Threadripper 9980X (Zen 5, 64-Core)"
```
