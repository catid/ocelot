# Ocelot Benchmark Report (`OCELOT_1.0`)

This report documents the complete multi-competitor set-reconciliation measurements supporting [`README.md`](README.md) and the four charts under `docs/charts/`. Every value is derived directly from validated `OCELOT01` JSONL records (`bench/scripts/validate_results.py`, `343` records, `0` errors, `100%` `verification == "exact_match"`, and `hot_allocations == 0` across all `215` Ocelot records).

---

## 1. Provenance, Methodology & Metric Definitions

- **Measured Host:** `AMD Ryzen Threadripper 9980X (Zen 5, 64-Core)` (`host=work`, `architecture=x86_64`, Linux, pinned `taskset -c 16` for `1T` and single-CCD `taskset -c 16–23` for `8T`, GCC 13.3 `-O3 -DNDEBUG`, `PGO=OFF`, Rust `--release -C target-cpu=native`, Go `GOAMD64=v4 CGO_ENABLED=0`).
- **Ocelot Revision:** `OCELOT_1.0` (`62c9412e7ae6acfe1c31e60092db69ed6368c01d`, certified dataset [`results/ocelot_shootout_9980x.jsonl`](results/ocelot_shootout_9980x.jsonl)).
- **Timing Definitions (`steady_clock`):**
  - **Sender (`build_a + encode`):** Per-repetition median of `(build_a_ns + encode_ns)` on Peer A. For `8T` Ocelot entries, sender ingestion uses 8 threads (`ocelot_encoder_ingest_batch_mt`) while receiver ingestion (`build_b`) runs single-threaded.
  - **Receiver Build (`build_b`):** Cold local-set build time on Peer B.
  - **Decode (`decode`):** Peeling / algebraic decoding time on Peer B (batch singleton + 24-cell / 48-key Montgomery/Itoh–Tsujii `PAIR3` solver with deferred 16-wide VTC flushing).
  - **3-Stage Elapsed Subtotal (`sub3`):** Per-repetition median of `(build_a_ns + encode_ns + decode_ns)` — plotted in `docs/charts/ocelot_cpu_speed.png` and `docs/charts/ocelot_profiles.png` (Panel D). Because each column is an independent median across repetitions, `median(build_a + encode) + median(decode)` can differ by `~0.05 ms` from `median(build_a + encode + decode)`.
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
| `ocelot` | `pair3_20b_aes` | Streaming | `1T` | `5` | **13.14** | 1 | 18.33 | 18.30 | 0.34 | 18.66 | 36.97 |
| `ocelot` | `pair3_aes` | Streaming | `1T` | `5` | **13.77** | 1 | **18.44** | 18.44 | **0.34** | **18.77** | **37.23** |
| `ocelot` | `pair3_aes` | Streaming | `8T` | `5` | **13.77** | 1 | **2.36** | 18.33 | **0.34** | **2.69** | **21.03** |
| `ocelot` | `pair3_prefix_aes`\* | Prefix (oracle $`d`$) | `1T` | `5` | 15.84 | 1 | 16.78 | 16.49 | 0.24 | 17.02 | 33.52 |
| `ocelot` | `pair3_prefix_aes`\* | Prefix (oracle $`d`$) | `8T` | `5` | 15.84 | 1 | 2.09 | 16.97 | 0.24 | 2.33 | 19.31 |
| `ocelot` | `pair3_sip` | Streaming | `1T` | `5` | 14.47 | 1 | 21.82 | 22.58 | 0.33 | 22.15 | 44.74 |
| `ocelot` | `singleton_s3_aes` | Streaming | `1T` | `5` | 18.86 | 1 | 20.01 | 19.73 | **0.20** | 20.22 | 39.96 |
| `ocelot` | `singleton_s3_aes` | Streaming | `8T` | `5` | 18.86 | 1 | 2.50 | 20.02 | **0.20** | 2.70 | 22.74 |
| `ocelot` | `singleton_s3_sip` | Streaming | `1T` | `5` | 18.64 | 1 | 23.39 | 23.59 | 0.22 | 23.60 | 47.21 |
| `bulksketch` | `bucket16_oracle`\* | Oracle $`d`$ | `1T` | `5` | 12.22 | 1 | 22.98 | 22.99 | 1.86 | 24.85 | 48.01 |
| `minisketch` | `oracle`\* | Oracle $`d`$ | `1T` | `1` | 8.00 | 1 | 4,586.5 | 4,586.0 | 138.15 | 4,724.7 | 9,310.8 |
| `fixed_iblt` | `oracle_135`\* | Oracle $`d`$ | `1T` | `5` | 27.00 | 1 | 14.63 | 14.59 | 0.05 | 14.67 | 29.27 |
| `fixed_iblt` | `doubling` | Adaptive | `1T` | `5` | 61.01 | 7 | 94.77 | 94.84 | 0.07 | 94.84 | 189.74 |
| `riblt_go` | `streaming` | Streaming | `1T` | `1` | 33.42 | 1 | 2,104.0 | 39.92 | 2,070.2 | 4,174.2 | 4,214.1 |
| `riblt_go` | `sketch`\* | Fixed (oracle $`d`$) | `1T` | `5` | 43.58 | 1 | 152.19 | 151.16 | 0.59 | 152.80 | 304.10 |
| `riblt_rust_stream` | `streaming` | Streaming | `1T` | `1` | 33.42 | 1 | 2,111.2 | 18.57 | 2,039.0 | 4,150.3 | 4,168.9 |
| `riblt_rust_stream` | `checked_sketch`\* | Fixed (oracle $`d`$) | `1T` | `5` | 46.18 | 1 | 122.86 | 124.71 | 0.16 | 123.02 | 247.72 |
| `riblt_rust` | `progressive_prefix` | Streaming | `1T` | `5` | 33.80 | 1 | 263.69 | 23.24 | 247.90 | 511.58 | 535.31 |
| `riblt_rust` | `block`\* | Fixed (oracle $`d`$) | `1T` | `5` | 43.58 | 1 | 263.51 | 23.29 | 148.67 | 412.10 | 435.45 |
| `riblet` | `streaming` | Streaming | `1T` | `1` | 45.00 | 1 | 3,306.0 | 262.27 | 1.85 | 3,307.8 | 3,570.3 |
| `riblet` | `fixed_prefix`\* | Fixed (oracle $`d`$) | `1T` | `5` | 60.68 | 1 | 456.29 | 454.44 | 1.10 | 457.38 | 911.89 |
| `self_sizing` | `self_sizing` | Adaptive | `1T` | `5` | 70.19 | 2 | 37.28 | 37.32 | 0.08 | 37.35 | 75.12 |
| `negentropy` | `vector_unsorted`\*\* | Range | `1T` | `5` | 1,350.8 | 3 | 89.55 | 73.80 | 14.75 | 104.34 | 178.07 |
| `negentropy` | `btree_mem`\*\* | Range | `1T` | `5` | 1,350.8 | 3 | 340.31 | 318.02 | 28.63 | 369.18 | 687.08 |
| `sorted_exchange` | `cold_bulk` | Full transfer | `1T` | `5` | 8,004.0 | 1 | 112.46 | 117.79 | 2.49 | 114.95 | 243.14 |

*\*\*`negentropy` embeds 8-byte keys in 32-byte IDs on the 8 B dataset.*

---

## 3. `N = 1,000,000, d = 1,000` Uniform Shootout (`32 B` Keys)

`profile_b_nostr`, `distribution=uniform`, `key_bytes=32`, `n_a=1,000,000`, `d=1,000`. All times in `ms`.

| Implementation | Mode | Policy | Thr | `n` | Wire (`B/d`) | RTT | Sender (`b+e`) | Recv `build_b` | Decode | 3-Stage Sub | 7-Stage Total |
| :--- | :--- | :--- | :---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |
| `ocelot` | `pair3_aes` | Streaming | `1T` | `5` | **45.96** | 1 | **32.30** | 32.27 | **0.42** | **32.72** | **65.02** |
| `ocelot` | `pair3_aes` | Streaming | `8T` | `5` | **45.96** | 1 | **4.11** | 32.71 | **0.43** | **4.54** | **37.27** |
| `ocelot` | `pair3_prefix_aes`\* | Prefix (oracle $`d`$) | `1T` | `5` | 51.94 | 1 | 29.52 | 29.56 | 0.33 | 29.86 | 59.43 |
| `ocelot` | `pair3_prefix_aes`\* | Prefix (oracle $`d`$) | `8T` | `5` | 51.94 | 1 | 3.71 | 29.58 | 0.34 | 4.05 | 33.64 |
| `ocelot` | `pair3_sip` | Streaming | `1T` | `5` | 45.96 | 1 | 42.14 | 41.94 | 0.45 | 42.59 | 84.54 |
| `ocelot` | `singleton_s3_aes` | Streaming | `1T` | `5` | 55.18 | 1 | 31.53 | 31.68 | **0.28** | 31.81 | 63.51 |
| `ocelot` | `singleton_s3_aes` | Streaming | `8T` | `5` | 55.18 | 1 | 4.05 | 32.00 | **0.29** | 4.33 | 36.36 |
| `fixed_iblt` | `oracle_135`\* | Oracle $`d`$ | `1T` | `3` | 59.40 | 1 | 16.96 | 16.97 | 0.08 | 17.04 | 34.01 |
| `riblt_go` | `sketch`\* | Fixed (oracle $`d`$) | `1T` | `3` | 87.17 | 1 | 298.66 | 299.43 | 0.68 | 299.34 | 598.80 |
| `riblt_rust` | `block`\* | Fixed (oracle $`d`$) | `1T` | `3` | 87.17 | 1 | 502.06 | 53.33 | 330.12 | 832.97 | 886.31 |
| `riblet` | `fixed_prefix`\* | Fixed (oracle $`d`$) | `1T` | `3` | 104.26 | 1 | 628.27 | 629.35 | 1.32 | 629.63 | 1,259.3 |
| `negentropy` | `vector_unsorted` | Range | `1T` | `3` | 1,342.5 | 3 | 109.42 | 74.69 | 25.47 | 134.89 | 209.42 |
| `negentropy` | `btree_mem` | Range | `1T` | `3` | 1,342.5 | 3 | 354.82 | 330.29 | 27.92 | 382.74 | 713.98 |

---

## 4. Real-World Protocol Profiles (7 Additional Workloads)

| Profile & Workload | Implementation / Mode | Thr | `n` | Wire (`B` / `B/d`) | RTT | Sender (`ms`) | Decode (`ms`) | 3-Stage (`ms`) | 7-Stage (`ms`) |
| :--- | :--- | :---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: |
| **Erlay** (`4 B, N=210, d=16`) | `minisketch / oracle`\* | `1T` | `3` | `64 B` (`4.00`) | 1 | 0.01 | 0.02 | 0.03 | 0.05 |
| **Erlay** (`4 B, N=210, d=16`) | `minisketch / bip330_ext` | `1T` | `3` | `72 B` (`4.50`) | 2 | 0.01 | 0.03 | 0.04 | 0.06 |
| **Erlay** (`4 B, N=210, d=16`) | `bulksketch / single_oracle`\* | `1T` | `3` | `155 B` (`9.69`) | 1 | 0.00 | 0.02 | 0.02 | 0.02 |
| **Erlay** (`4 B, N=210, d=16`) | `xyz_sketch / circular_ell6`\* | `1T` | `5` | `184 B` (`11.50`) | 1 | 0.00 | 0.00 | 0.01 | 0.01 |
| **Erlay** (`4 B, N=210, d=16`) | `ocelot / pair3_aes` | `1T` | `5` | `384 B` (`24.00`) | 1 | 0.00 | 0.00 | 0.01 | 0.01 |
| **Erlay** (`4 B, N=210, d=16`) | `ocelot / pair3_pkt0_aes` | `1T` | `5` | `640 B` (`40.00`) | 1 | 0.01 | 0.08 | 0.08 | 0.09 |
| **Erlay** (`4 B, N=4K, d=64`) | `xyz_sketch / circular_ell6`\* | `1T` | `5` | `460 B` (`7.19`) | 1 | 0.08 | 0.02 | 0.09 | 0.17 |
| **Erlay** (`4 B, N=4K, d=64`) | `minisketch / bip330_ext` | `1T` | `3` | `680 B` (`10.62`) | 2 | 4.29 | 0.45 | 4.74 | 9.03 |
| **Erlay** (`4 B, N=4K, d=64`) | `ocelot / pair3_aes` | `1T` | `5` | `1,312 B` (`20.50`) | 1 | 0.08 | 0.02 | 0.09 | 0.17 |
| **Erlay** (`4 B, N=4K, d=64`) | `ocelot / pair3_pkt0_aes` | `1T` | `5` | `1,568 B` (`24.50`) | 1 | 0.10 | 0.06 | 0.15 | 0.27 |
| **Erlay** (`4 B, N=4K, d=64`) | `riblt_go / streaming` | `1T` | `3` | `1,908 B` (`29.81`) | 1 | 1.83 | 1.77 | 3.61 | 3.68 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `35,052 B` (`35.05`) | 3 | 19.90 | 0.41 | 20.30 | 39.85 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` / `8T` | `5` | `45,960 B` (`45.96`) | 1 | 3.07 / 0.41 | 0.41 / 0.41 | 3.48 / 0.82 | 6.57 / 3.94 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` / `8T` | `5` | `44,840 B` (`44.84`) | 1 | 3.10 / 0.40 | 0.42 / 0.42 | 3.53 / 0.83 | 6.65 / 3.93 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `123,505 B` (`123.50`) | 3 | 21.00 | 1.51 | 22.49 | 42.28 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` / `8T` | `5` | `48,200 B` (`48.20`) | 1 | 3.09 / 0.43 | 0.42 / 0.45 | 3.51 / 0.88 | 6.61 / 4.22 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `785,981 B` (`785.98`) | 2 | 24.17 | 6.53 | 30.70 | 50.35 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `ocelot / pair3_aes` | `1T` / `8T` | `5` | `27,144 B` (`13.57`) | 1 | 4.59 / 0.59 | 0.67 / 0.67 | 5.26 / 1.27 | 9.82 / 5.87 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `ocelot / singleton_s3_aes` | `1T` | `5` | `37,016 B` (`18.51`) | **2** | 10.83 | 0.51 | 11.35 | 22.22 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `riblt_go / sketch`\* | `1T` | `3` | `86,784 B` (`43.39`) | 1 | 41.94 | 1.24 | 43.19 | 84.08 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `self_sizing / self_sizing` | `1T` | `3` | `133,456 B` (`66.73`) | 2 | 9.46 | 0.13 | 9.59 | 19.29 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `ocelot / pair3_aes` | `1T` / `8T` | `5` | `23,560 B` (`47.12`) | 1 | 3.06 / 0.41 | 0.20 / 0.20 | 3.26 / 0.62 | 6.33 / 3.71 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `riblt_rust_stream / streaming` | `1T` | `3` | `32,264 B` (`64.53`) | 1 | 89.88 | 86.95 | 176.98 | 179.84 |

> [!NOTE]
> **Mempool Churn Observations:** On `N=250K, d=2,000` (`memp_250k_d2k.bin`), `PAIR3_21B` achieves `121.3 ns/insert` (`1.54×` faster than `riblt_go/sketch` `187.2 ns/insert`) and reconciles in `1 RTT` at **`13.57 B/diff`** (`27,144 B`) with **`0.67 ms`** decode. When `SINGLETON_13B+S3`'s initial `2,048`-cell prefix is below the 2-core peeling threshold for `d = 2,000`, Ocelot streams true rateless continuation cells over the same `session_id` without discarding Frame 0, finishing in `2 RTT` at **`18.51 B/diff`** (`37,016 B`, `0.51 ms` decode, `0` hot-path allocations).

---

## 5. Runtime ISA Scaling (`N = 1,000,000, d = 1,000`, `1T`, `n = 5`)

| Runtime ISA (`OCELOT_ISA_*`) | `8 B` Build (`ms`) | `8 B` Speedup | `8 B` Decode (`ms`) | `32 B` Build (`ms`) | `32 B` Speedup | `32 B` Decode (`ms`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SCALAR` | 338.30 | `1.0×` | `1.44` | 1,037.4 | `1.0×` | `3.96` |
| `SSSE3` (`+PCLMUL`) | 296.80 | `1.1×` | `0.88` | 806.92 | `1.3×` | `3.06` |
| `AVX2` (`+AES-NI`) | 43.79 | `7.7×` | `0.37` | 57.85 | `17.9×` | `0.46` |
| `AVX2 + GFNI + VAES` | 42.98 | `7.9×` | `0.36` | 53.37 | `19.4×` | `0.44` |
| `AVX-512` (`+VPCLMUL`) | 19.74 | `17.1×` | `0.35` | 36.12 | `28.7×` | `0.45` |
| **`AVX-512 + GFNI + VAES`** | **18.32** | **`18.5×`** | **`0.35`** | **32.27** | **`32.1×`** | **`0.43`** |

*Wire lengths are identical across every ISA and repetition (`13,768 B` on `8 B` keys; `45,960 B` on `32 B` keys); byte-for-byte cross-ISA equivalence is independently certified by `test_simd_kats` (`384` configurations × `6` x86-64 backends).*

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
