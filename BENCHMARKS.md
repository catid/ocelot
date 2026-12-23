# Ocelot Benchmark Report

This report documents the set, key-value map, signed-multiplicity multiset, and sub-page B-tree reconciliation measurements supporting [`README.md`](README.md) and the six benchmark charts under `docs/charts/` across the unified `78`-symbol `OCELOT_2.0` C99 ABI (`42` machine-checked zero-Mathlib Lean 4 theorems across `11` modules in [`proofs/ocelot_bounds/`](proofs/ocelot_bounds/README.md)). Every open-source streaming shootout number is derived directly from validated `OCELOT01` JSONL records ([`results/ocelot_shootout_9980x.jsonl`](results/ocelot_shootout_9980x.jsonl), checked via `bench/scripts/validate_results.py`: `343` records, `0` validation errors, `100%` `verification == "exact_match"`, and `hot_allocations == 0` across all `215` Ocelot records), every one-way rateless synchronization number is derived directly from validated `ocelot_sync_v1` JSONL records ([`results/ocelot_sync_9980x.jsonl`](results/ocelot_sync_9980x.jsonl), checked via `bench/scripts/validate_sync_results.py --require-pub-grid`: `194` unique records, `0` validation errors, `100%` `verification == "exact_match"`, fixed `max_diff = 100,000` with `schedule_policy == "blind_geom16"`, and `dec_engine_bytes + dec_mt_scratch_bytes < 16 MiB`), and Sections 7–8 report `ocelot_kv_*` (`OCKV 2.0`) and `ocelot_page_*` (`OCPG` / `OCPD 2.0`) `AMD Ryzen Threadripper 9980X` benchmarks (`0` hot-path heap allocations, `100%` bit-exact cross-ISA parity).

---

## 1. Provenance, Methodology & Metric Definitions

- **Measured Host:** `AMD Ryzen Threadripper 9980X (Zen 5, 64-Core)` (`host=work`, `architecture=x86_64`, Linux, quiet pinned `taskset -c 2` for `1T` and single-CCD `taskset -c 56–63` for `8T`, GCC 13.3 `-O3 -DNDEBUG`, `PGO=OFF`, `-fno-lto`, Rust `--release -C target-cpu=native`, Go `GOAMD64=v4 CGO_ENABLED=0`).
- **Dataset Provenance:**
  - **Streaming Coded-Cell Shootout (`results/ocelot_shootout_9980x.jsonl`):** `343` canonical `OCELOT01` records (`run_id = ocelot_9980x_344f4348`) comparing `ocelot_stream_*` against nine pinned open-source implementations and two suite controls across Erlay, Nostr, Mempool, and CRDT profiles (`215` fresh pinned Ocelot records across `43` groups `× 5` repetitions with `20 B` session-tagged `OCLC` continuation headers spliced with `128` immutable pinned competitor records over identical SHA-256-verified `OCELOT01` workloads).
  - **One-Way Rateless Sync Dataset (`results/ocelot_sync_9980x.jsonl`):** `194` canonical `ocelot_sync_v1` records (`head_moments = 12` Gold G12, `mtu_bytes = 1,408 B`, `5` repetitions per cell, deterministic workload seed `0x6A09E667F3BCC909 + d`, `0` feedback packets) covering `4 × 26` single-CCD `8`-worker sweeps (`8 B` and `32 B` across `stateful_borrowed` and `stateless`) and `15 × 6` `1T` sweeps across all six x86-64 `OCELOT_ISA_*` tiers and membership modes. **Oracle-free scheduling & fixed capacity:** Every record uses workload-independent `--max-diff 100000` and receiver-observable `blind_geom16` retry scheduling (zero peeking at true $`d`$ for either arena sizing or decode triggering).
- **Timing Definitions (`steady_clock`):**
  - **Sender (`build_a + encode`):** Per-repetition median of `(build_a_ns + encode_ns)` on Peer A. For `8T` shootout entries, sender ingestion uses `8` threads (8-worker `ocelot_exec_t` bound to `ocelot_stream_encoder_ingest_batch`) while receiver ingestion (`build_b`) runs single-threaded (`1T`).
  - **Receiver Build (`build_b`):** Cold local-set ingestion time on Peer B.
  - **Decode (`decode`) & Extraction (`verify`):** `decode` measures peeling or algebraic solve plus Verify-Then-Commit (`VTC`) integrity checking on Peer B, while the benchmark adapter charges `ocelot_stream_decoder_extract_diff` output copying (`0.080–1.382 µs` observed across `d = 1,000` records; `0.130 µs` median on `8 B` AUTO AES) to `verify_ns` inside `total7`.
  - **Active Subtotal (`sub3`):** Per-repetition median of `(build_a_ns + encode_ns + decode_ns)` — plotted in `docs/charts/ocelot_cpu_speed.png` and `docs/charts/ocelot_profiles.png` (Panel D). Because each column is an independent median across repetitions, `median(build_a + encode) + median(decode)` can differ slightly from `median(build_a + encode + decode)` (typically `<= 0.05 ms` on sub-`50 ms` rows, and up to `0.782 ms` on multi-hundred-millisecond competitors such as `32 B` `riblt_rust / block` at `832.18 ms` vs `832.97 ms`).
  - **Full-Session Total (`total7`):** Per-repetition median of all seven recorded components (`build_a + build_b + encode + serialize + deserialize + decode + verify`), capturing total sequential CPU work across both peers.
- **Sizing Policies:**
  - **Streaming (unknown $`d`$):** Initial frame size does not read true $`d = \lvert A \triangle B \rvert`$.
  - **One-Way Rateless Sync (`ocelot_sync_*`, `OCSY` `1.0`):** Unidirectional datagram stream with zero feedback packets, workload-independent capacity `max_diff = 100,000`, and blind receiver-observable `blind_geom16` decode checkpoints.
  - **Fixed Sketch / Prefix / Oracle $`d`$ (`*`):** Benchmark adapter passes true $`d`$ to size the fixed sketch or initial prefix (`ocelot/pair3_prefix_aes`, `riblt_go/sketch`, `riblt_rust_stream/checked_sketch`, `riblt_rust/block`, `riblet/fixed_prefix`, `xyz_sketch/circular_ell6`, `bulksketch/bucket16_oracle`, `minisketch/oracle`, `fixed_iblt/oracle_135`).
  - **Adaptive / Range:** Interactive multi-round sizing (`minisketch/bip330_ext`, `fixed_iblt/doubling`, `self_sizing`, `negentropy`).

![Ocelot 2D Wire-vs-CPU Pareto Frontier vs. Open-Source Set-Reconciliation Libraries](docs/charts/ocelot_wire_efficiency.png)

*Chart note:* `docs/charts/ocelot_wire_efficiency.png` plots the joint `N = 1,000,000, d = 1,000` 2D Pareto frontier combining `results/ocelot_shootout_9980x.jsonl` (`sub3_ms = build_a_ns + encode_ns + decode_ns`) with `results/ocelot_sync_9980x.jsonl` (`encode_median_ns + decode_median_ns`, full `1,408 B`-MTU `OCSY 1.0` framed datagram bytes); `XYZ-Sketch` (`30`-bit field width) is evaluated in Section 5 at its target Erlay operating points (`N = 210` and `N = 4,096`).

![Ocelot CPU Speed vs. Open-Source Set-Reconciliation Competitors](docs/charts/ocelot_cpu_speed.png)

---

## 2. `N = 1,000,000, d = 1,000` Uniform Shootout (`8 B` Keys)

`profile_c_mempool`, `distribution=uniform`, `key_bytes=8`, `n_a=1,000,000`, `d=1,000` (`8,000 B` = `8.00 B/diff` raw key-width reference; Ocelot streaming wire totals include Peer A `->` B frames plus an `8 B` Peer B `->` A stop acknowledgment).

| Implementation | Sizing Policy | Threads | Reps | Wire (`B/diff`) | RTT | Sender (`ms`) | Rx Build (`ms`) | Decode (`ms`) | Active (`ms`) | Full Total (`ms`) |
| :--- | :--- | :---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |
| **`ocelot_stream` `PAIR3_20B`** (AES) | Streaming (unknown $`d`$) | `1T` | `5` | `13,296 B` (`13.30`) | 1 | 16.96 | 16.86 | 0.25 (`246.8 µs`) | 17.21 | 34.07 |
| **`ocelot_stream` `PAIR3_21B`** (AES) | Streaming (unknown $`d`$) | `1T` | `5` | `13,920 B` (`13.92`) | 1 | 17.09 | 17.31 | 0.24 (`243.0 µs`) | 17.34 | 34.65 |
| **`ocelot_stream` `PAIR3_21B`** (AES, `8T`) | Streaming (unknown $`d`$) | `8T` | `5` | `13,920 B` (`13.92`) | 1 | 2.36 | 18.28 | 0.26 (`258.5 µs`) | 2.62 | 20.90 |
| **`ocelot_stream` `PAIR3_21B`** (SipHash) | Streaming (unknown $`d`$) | `1T` | `5` | `14,632 B` (`14.63`) | 1 | 20.37 | 20.32 | 0.24 (`243.9 µs`) | 20.61 | 40.93 |
| **`ocelot_stream` `PAIR3` Prefix** (AES)\* | Fixed prefix (oracle $`d`$) | `1T` | `5` | `15,840 B` (`15.84`) | 1 | 15.58 | 14.77 | 0.20 (`195.3 µs`) | 15.78 | 30.56 |
| **`ocelot_stream` `PAIR3` Prefix** (AES, `8T`)\* | Fixed prefix (oracle $`d`$) | `8T` | `5` | `15,840 B` (`15.84`) | 1 | 2.04 | 16.19 | 0.21 (`209.1 µs`) | 2.25 | 18.45 |
| `minisketch / oracle`\* | Fixed `BCH` (oracle $`d`$) | `1T` | `1` | `8,000 B` (`8.00`) | 1 | 4586.54 | 4585.97 | 138.15 (`138145.1 µs`) | 4724.68 | 9310.77 |
| `bulksketch / bucket16_oracle`\* | Bucket `BCH` (oracle $`d`$) | `1T` | `5` | `12,218 B` (`12.22`) | 1 | 22.98 | 22.99 | 1.86 (`1855.1 µs`) | 24.85 | 48.01 |
| `fixed_iblt / oracle_135`\* | Fixed `IBLT` (oracle $`d`$) | `1T` | `5` | `27,000 B` (`27.00`) | 1 | 14.63 | 14.59 | 0.05 (`47.1 µs`) | 14.67 | 29.27 |
| `riblt_go / streaming` | Streaming (unknown $`d`$) | `1T` | `1` | `33,416 B` (`33.42`) | 1 | 2104.00 | 39.92 | 2070.16 (`2070162.4 µs`) | 4174.16 | 4214.13 |
| `riblt_rust_stream / streaming` | Streaming (unknown $`d`$) | `1T` | `1` | `33,416 B` (`33.42`) | 1 | 2111.21 | 18.57 | 2039.04 (`2039039.2 µs`) | 4150.25 | 4168.85 |
| `riblt_rust / progressive_prefix` | Progressive prefix | `1T` | `5` | `33,800 B` (`33.80`) | 1 | 263.69 | 23.24 | 247.90 (`247895.6 µs`) | 511.58 | 535.31 |
| `riblt_go / sketch`\* | Fixed sketch (oracle $`d`$) | `1T` | `5` | `43,584 B` (`43.58`) | 1 | 152.19 | 151.16 | 0.59 (`587.4 µs`) | 152.80 | 304.10 |
| `riblt_rust / block`\* | Fixed block (oracle $`d`$) | `1T` | `5` | `43,584 B` (`43.58`) | 1 | 263.51 | 23.29 | 148.67 (`148672.9 µs`) | 412.10 | 435.45 |
| `riblet / streaming` | Streaming (unknown $`d`$) | `1T` | `1` | `44,999 B` (`45.00`) | 1 | 3306.00 | 262.27 | 1.85 (`1850.3 µs`) | 3307.85 | 3570.33 |
| `riblt_rust_stream / checked_sketch`\* | Fixed sketch (oracle $`d`$) | `1T` | `5` | `46,176 B` (`46.18`) | 1 | 122.86 | 124.71 | 0.16 (`156.5 µs`) | 123.02 | 247.72 |
| `riblet / fixed_prefix`\* | Fixed prefix (oracle $`d`$) | `1T` | `5` | `60,677 B` (`60.68`) | 1 | 456.29 | 454.44 | 1.10 (`1099.3 µs`) | 457.38 | 911.89 |
| `fixed_iblt / doubling` | Adaptive doubling `IBLT` | `1T` | `5` | `61,008 B` (`61.01`) | 7 | 94.77 | 94.84 | 0.07 (`71.5 µs`) | 94.84 | 189.74 |
| `self_sizing / self_sizing` | 2-round self-sizing `IBLT` | `1T` | `5` | `70,192 B` (`70.19`) | 2 | 37.28 | 37.32 | 0.08 (`75.1 µs`) | 37.35 | 75.12 |
| `negentropy / vector_unsorted` | Range split (3-round) | `1T` | `5` | `1,350,773 B` (`1350.77`) | 3 | 89.55 | 73.80 | 14.75 (`14749.4 µs`) | 104.34 | 178.07 |
| `negentropy / btree_mem` | Range split (3-round) | `1T` | `5` | `1,350,773 B` (`1350.77`) | 3 | 340.31 | 318.02 | 28.63 (`28630.7 µs`) | 369.18 | 687.08 |
| `sorted_exchange / cold_bulk` | Full sorted ID exchange | `1T` | `5` | `8,004,016 B` (`8004.02`) | 1 | 112.46 | 117.79 | 2.49 (`2488.9 µs`) | 114.95 | 243.14 |

---

## 3. `N = 1,000,000, d = 1,000` Uniform Shootout (`32 B` Keys)

`profile_b_nostr`, `distribution=uniform`, `key_bytes=32`, `n_a=1,000,000`, `d=1,000` (`32,000 B` = `32.00 B/diff` raw key-width reference; Ocelot streaming wire totals include Peer A `->` B frames plus an `8 B` Peer B `->` A stop acknowledgment).

| Implementation | Sizing Policy | Threads | Reps | Wire (`B/diff`) | RTT | Sender (`ms`) | Rx Build (`ms`) | Decode (`ms`) | Active (`ms`) | Full Total (`ms`) |
| :--- | :--- | :---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |
| **`ocelot_stream` `KEY256_PAIR3`** (AES) | Streaming (unknown $`d`$) | `1T` | `5` | `44,996 B` (`45.00`) | 1 | 30.43 | 30.53 | 0.35 (`349.6 µs`) | 30.76 | 61.32 |
| **`ocelot_stream` `KEY256_PAIR3`** (AES, `8T`) | Streaming (unknown $`d`$) | `8T` | `5` | `44,996 B` (`45.00`) | 1 | 4.06 | 33.03 | 0.36 (`363.8 µs`) | 4.42 | 37.48 |
| **`ocelot_stream` `KEY256_PAIR3`** (SipHash) | Streaming (unknown $`d`$) | `1T` | `5` | `46,120 B` (`46.12`) | 1 | 40.35 | 40.24 | 0.35 (`351.6 µs`) | 40.70 | 80.96 |
| **`ocelot_stream` `KEY256_PAIR3` Prefix** (AES)\* | Fixed prefix (oracle $`d`$) | `1T` | `5` | `51,936 B` (`51.94`) | 1 | 27.89 | 27.84 | 0.29 (`286.5 µs`) | 28.17 | 56.03 |
| **`ocelot_stream` `KEY256_PAIR3` Prefix** (AES, `8T`)\* | Fixed prefix (oracle $`d`$) | `8T` | `5` | `51,936 B` (`51.94`) | 1 | 3.75 | 29.94 | 0.30 (`304.4 µs`) | 4.05 | 34.00 |
| `fixed_iblt / oracle_135`\* | Fixed `IBLT` (oracle $`d`$) | `1T` | `3` | `59,400 B` (`59.40`) | 1 | 16.96 | 16.97 | 0.08 (`77.3 µs`) | 17.04 | 34.01 |
| `riblt_go / sketch`\* | Fixed sketch (oracle $`d`$) | `1T` | `3` | `87,168 B` (`87.17`) | 1 | 298.66 | 299.43 | 0.68 (`678.0 µs`) | 299.34 | 598.80 |
| `riblt_rust / block`\* | Fixed block (oracle $`d`$) | `1T` | `3` | `87,168 B` (`87.17`) | 1 | 502.06 | 53.33 | 330.12 (`330121.1 µs`) | 832.97 | 886.31 |
| `riblet / fixed_prefix`\* | Fixed prefix (oracle $`d`$) | `1T` | `3` | `104,264 B` (`104.26`) | 1 | 628.27 | 629.35 | 1.32 (`1323.3 µs`) | 629.63 | 1259.35 |
| `negentropy / vector_unsorted` | Range split (3-round) | `1T` | `3` | `1,342,527 B` (`1342.53`) | 3 | 109.42 | 74.69 | 25.47 (`25471.7 µs`) | 134.89 | 209.42 |
| `negentropy / btree_mem` | Range split (3-round) | `1T` | `3` | `1,342,527 B` (`1342.53`) | 3 | 354.82 | 330.29 | 27.92 (`27921.1 µs`) | 382.74 | 713.98 |

---

## 4. One-Way Rateless Sync (`ocelot_sync_*`, `OCSY` `1.0`, Side Cardinality $`N \approx 1{,}000{,}000`$)

![Ocelot One-Way Rateless Sync Wire Efficiency and 8-Core Decode Scaling](docs/charts/ocelot_sync_rateless.png)

Measured through the `ocelot_sync_*` subset of the unified `78`-symbol `OCELOT_2.0` C99 ABI (`head_moments = 12` Gold G12, `mtu_bytes = 1,408 B`, fixed `max_diff = 100,000`, `blind_geom16` blind retry schedule, ordered contiguous-prefix `OCSY 1.0` frames, `0` feedback packets, `0` hot-path heap allocations, `100%` exact `DualVtc128`-verified recovery across all `194` unique records in [`results/ocelot_sync_9980x.jsonl`](results/ocelot_sync_9980x.jsonl)) on `AMD Ryzen Threadripper 9980X` (`1T` pinned `taskset -c 2`, `8T` pinned single-CCD `taskset -c 56–63`, `GCC 13.3 -O3 -fno-exceptions -fno-rtti -fno-lto`):

- **Separated Wire Accounting (`OCSY Frame B` vs `Payload B`):** Every `OCSY` `1.0` frame carries a `16 B` header (`+ 16 B` `DualVtc128` on Frame 0). The tables below report **both** full transmitted `OCSY 1.0` wire frame bytes (`Datagram` column = application-layer `OCSY` frames including `16 B` per-frame headers and Frame 0's `16 B` `DualVtc128`, excluding outer IP/UDP/QUIC transport headers) and **consumed payload prefix bytes** (`payload_bytes`, excluding `16 B` per-frame headers and Frame 0's `16 B` `DualVtc128` verifier). All measured `0 <= d <= 100` `8 B` configurations complete inside **one `1,408 B` datagram** (`1,376 B` payload). In borrowed mode at `d = 1,000 / 10,000 / 100,000`, `8 B` payload efficiency reaches **`9.728` / `9.325` / `9.187 B/diff`** (`8.718 B/diff` minimum observed at `d = 36,721`; stateless reaches a `d >= 1,000` local maximum of `10.197 B/diff` at `d = 1,500` and `9.187 B/diff` at `d = 100,000`), and `32 B` payload efficiency reaches **`34.784` / `34.102` / `33.046 B/diff`** (`1.033×` raw key width at `d = 100,000`; stateless also reaches `33.046 B/diff` at `d = 100,000`).
- **Separated Memory Accounting (`Engine + MT` vs `Owned Index`):** `Dec + 8T` reports the combined Plane-1/Plane-2 overlaid decoder engine arena (`dec_engine_bytes`) plus `8`-thread worker scratch (`dec_mt_scratch_bytes`), staying strictly below **`16 MiB`** across the entire `d = 0..100,000` range at fixed `max_diff = 100,000` (`12.42 MiB` on `8 B` borrowed, `12.51 MiB` on `8 B` stateless, `15.56 MiB` on `32 B` borrowed, and `15.75 MiB` on `32 B` stateless). When sorted-view mode (`OCELOT_STORAGE_SORTED_VIEW`, bound once in unsigned bytewise `memcmp` order via `ocelot_sync_decoder_set_sorted_local`) or stateless mod-4 mode (`OCELOT_ORIENT_MOD4` + `OCELOT_STORAGE_NONE`) is selected, internal key-index storage is **`0.00 MiB`**; optional owned-index mode (`OCELOT_STORAGE_OWNED_INDEX`, `N ≈ 1,000,000` with benchmark capacity `max_keys = 1,100,064`, sizing `4,194,304` open-addressed slots = `37,748,736 B`) reports its `36.00 MiB` full-key table separately under `Owned Index`.
- **Multi-Thread Worker Attribution (`threads = 8`):** In Section 4.1, sender ingestion (`Enc 8T`), local receiver ingestion (`Loc 8T`), and decoding (`Dec <=8T`) run across `8` pinned CCD-7 workers bound via `ocelot_exec_t` (the unified ABI supports `1..64` workers via `OCELOT_SYNC_MAX_THREADS = 64`, with parallel 32-shard owned-index insertion and `max_diff`-free HKDF session binding; decode sub-stages parallelize at $`d \ge 512`$ in local group elimination, $`\ge 2{,}048`$ items in global solution substitution, `2–4` workers on trailing M4RI slabs, and $`\ge 1{,}024`$ items in commit key recovery). Note that `Dec <=8T` includes all receiver-observable `blind_geom16` retry checkpoints accumulated up to convergence, and `README.md` quotes both payload and datagram `B/diff` when summarizing sync wire overhead.

### 4.1 Single-CCD `8`-Worker Configuration Across $`d = 0 \dots 100{,}000`$ ($`N \approx 1{,}000{,}000`$, `MTU = 1,408 B`, Fixed `max_diff = 100,000`)

| True $`d`$ | Key | Membership Mode | Frames | Datagram (`B/diff`) | Payload (`B/diff`) | Enc `8T` (`ms`) | Loc `8T` (`ms`) | Dec `<=8T` (`ms`) | `Dec + 8T` RAM |
| ---: | :---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `0` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 9.56 | 6.38 | 3.05 | `12.42 MiB` |
| `10` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 9.49 | 6.35 | 3.06 | `12.42 MiB` |
| `24` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 9.55 | 6.40 | 3.12 | `12.42 MiB` |
| `100` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (`14.080`) | `1,376 B` (`13.760`) | 9.54 | 6.38 | 3.31 | `12.42 MiB` |
| `350` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `3` | `4,224 B` (`12.069`) | `4,160 B` (`11.886`) | 9.81 | 6.43 | 3.47 | `12.42 MiB` |
| `1,000` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `7` | `9,856 B` (`9.856`) | `9,728 B` (`9.728`) | 9.25 | 6.38 | 4.43 | `12.42 MiB` |
| `2,048` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `14` | `19,712 B` (`9.625`) | `19,472 B` (`9.508`) | 9.32 | 6.39 | 5.70 | `12.42 MiB` |
| `4,096` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `27` | `38,016 B` (`9.281`) | `37,568 B` (`9.172`) | 9.34 | 6.38 | 6.78 | `12.42 MiB` |
| `10,000` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `67` | `94,336 B` (`9.434`) | `93,248 B` (`9.325`) | 9.79 | 6.36 | 15.70 | `12.42 MiB` |
| `36,721` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `230` | `323,840 B` (`8.819`) | `320,144 B` (`8.718`) | 10.49 | 6.37 | 30.67 | `12.42 MiB` |
| `50,000` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `335` | `471,680 B` (`9.434`) | `466,304 B` (`9.326`) | 10.93 | 6.38 | 33.01 | `12.42 MiB` |
| `75,000` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `485` | `682,880 B` (`9.105`) | `675,104 B` (`9.001`) | 11.92 | 6.39 | 75.84 | `12.42 MiB` |
| `100,000` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `660` | `929,280 B` (`9.293`) | `918,704 B` (`9.187`) | 12.62 | 6.38 | 63.15 | `12.42 MiB` |
| `0` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 10.39 | 6.72 | 3.38 | `12.51 MiB` |
| `10` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 10.44 | 6.79 | 3.62 | `12.51 MiB` |
| `24` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 10.43 | 6.73 | 3.60 | `12.51 MiB` |
| `100` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`14.080`) | `1,376 B` (`13.760`) | 10.55 | 6.78 | 3.75 | `12.51 MiB` |
| `350` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `3` | `4,224 B` (`12.069`) | `4,160 B` (`11.886`) | 10.36 | 6.80 | 4.13 | `12.51 MiB` |
| `1,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `7` | `9,856 B` (`9.856`) | `9,728 B` (`9.728`) | 10.15 | 6.70 | 4.98 | `12.51 MiB` |
| `2,048` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `14` | `19,712 B` (`9.625`) | `19,472 B` (`9.508`) | 10.31 | 6.72 | 6.16 | `12.51 MiB` |
| `4,096` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `27` | `38,016 B` (`9.281`) | `37,568 B` (`9.172`) | 10.44 | 6.75 | 7.24 | `12.51 MiB` |
| `10,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `67` | `94,336 B` (`9.434`) | `93,248 B` (`9.325`) | 10.53 | 6.74 | 15.88 | `12.51 MiB` |
| `36,721` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `245` | `344,960 B` (`9.394`) | `341,024 B` (`9.287`) | 11.30 | 6.73 | 45.20 | `12.51 MiB` |
| `50,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `335` | `471,680 B` (`9.434`) | `466,304 B` (`9.326`) | 11.77 | 6.74 | 33.31 | `12.51 MiB` |
| `75,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `485` | `682,880 B` (`9.105`) | `675,104 B` (`9.001`) | 12.70 | 6.74 | 48.72 | `12.51 MiB` |
| `100,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `660` | `929,280 B` (`9.293`) | `918,704 B` (`9.187`) | 13.33 | 6.74 | 62.41 | `12.51 MiB` |
| `0` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 12.25 | 8.34 | 4.65 | `15.56 MiB` |
| `10` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 12.26 | 8.36 | 4.69 | `15.56 MiB` |
| `24` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 11.93 | 8.36 | 4.70 | `15.56 MiB` |
| `100` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `4` | `5,632 B` (`56.320`) | `5,552 B` (`55.520`) | 12.35 | 8.36 | 4.88 | `15.56 MiB` |
| `350` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `9` | `12,672 B` (`36.206`) | `12,512 B` (`35.749`) | 13.24 | 8.72 | 5.63 | `15.56 MiB` |
| `1,000` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `25` | `35,200 B` (`35.200`) | `34,784 B` (`34.784`) | 11.99 | 8.41 | 6.67 | `15.56 MiB` |
| `2,048` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `51` | `71,808 B` (`35.062`) | `70,976 B` (`34.656`) | 12.18 | 8.37 | 8.59 | `15.56 MiB` |
| `4,096` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `100` | `140,800 B` (`34.375`) | `139,184 B` (`33.980`) | 12.44 | 8.32 | 10.80 | `15.56 MiB` |
| `10,000` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `245` | `344,960 B` (`34.496`) | `341,024 B` (`34.102`) | 13.36 | 8.68 | 17.79 | `15.56 MiB` |
| `36,721` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `896` | `1,261,568 B` (`34.355`) | `1,247,216 B` (`33.965`) | 16.02 | 8.31 | 50.56 | `15.56 MiB` |
| `50,000` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1216` | `1,712,128 B` (`34.243`) | `1,692,656 B` (`33.853`) | 17.52 | 8.38 | 40.21 | `15.56 MiB` |
| `75,000` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1861` | `2,620,288 B` (`34.937`) | `2,590,496 B` (`34.540`) | 21.17 | 8.34 | 85.69 | `15.56 MiB` |
| `100,000` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `2374` | `3,342,592 B` (`33.426`) | `3,304,592 B` (`33.046`) | 23.48 | 8.42 | 70.97 | `15.56 MiB` |
| `0` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 12.71 | 7.85 | 5.22 | `15.75 MiB` |
| `10` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 12.97 | 7.88 | 5.06 | `15.75 MiB` |
| `24` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 12.76 | 7.88 | 5.08 | `15.75 MiB` |
| `100` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `3` | `4,224 B` (`42.240`) | `4,160 B` (`41.600`) | 12.67 | 7.88 | 5.41 | `15.75 MiB` |
| `350` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `9` | `12,672 B` (`36.206`) | `12,512 B` (`35.749`) | 12.67 | 8.02 | 6.09 | `15.75 MiB` |
| `1,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `25` | `35,200 B` (`35.200`) | `34,784 B` (`34.784`) | 12.83 | 7.90 | 6.70 | `15.75 MiB` |
| `2,048` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `51` | `71,808 B` (`35.062`) | `70,976 B` (`34.656`) | 12.81 | 7.87 | 9.20 | `15.75 MiB` |
| `4,096` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `100` | `140,800 B` (`34.375`) | `139,184 B` (`33.980`) | 13.11 | 7.86 | 11.20 | `15.75 MiB` |
| `10,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `245` | `344,960 B` (`34.496`) | `341,024 B` (`34.102`) | 14.27 | 8.02 | 18.85 | `15.75 MiB` |
| `36,721` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `896` | `1,261,568 B` (`34.355`) | `1,247,216 B` (`33.965`) | 17.60 | 7.96 | 51.91 | `15.75 MiB` |
| `50,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1216` | `1,712,128 B` (`34.243`) | `1,692,656 B` (`33.853`) | 19.69 | 7.94 | 40.67 | `15.75 MiB` |
| `75,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1861` | `2,620,288 B` (`34.937`) | `2,590,496 B` (`34.540`) | 22.01 | 7.90 | 86.69 | `15.75 MiB` |
| `100,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `2374` | `3,342,592 B` (`33.426`) | `3,304,592 B` (`33.046`) | 24.63 | 7.91 | 72.71 | `15.75 MiB` |

### 4.2 Single-Thread (`1T`) Baseline & Membership Storage Breakdown ($`N \approx 1{,}000{,}000`$, Fixed `max_diff = 100,000`)

| True $`d`$ | Key | Membership Mode | Payload | Payload `B/diff` | Enc `1T` (`ms`) | Loc `1T` (`ms`) | Dec `1T` (`ms`) | Engine Arena | Owned Index |
| ---: | :---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `0` | `8 B` | Borrowed sorted (`s=0`) | `1,376 B` | — | 31.64 | 19.69 | 12.03 | `10.67 MiB` | `0.00 MiB` |
| `100` | `8 B` | Borrowed sorted (`s=0`) | `1,376 B` | `13.760` | 31.32 | 19.65 | 12.15 | `10.67 MiB` | `0.00 MiB` |
| `1,000` | `8 B` | Borrowed sorted (`s=0`) | `9,728 B` | `9.728` | 31.68 | 19.96 | 13.40 | `10.67 MiB` | `0.00 MiB` |
| `10,000` | `8 B` | Borrowed sorted (`s=0`) | `93,248 B` | `9.325` | 31.87 | 19.79 | 27.81 | `10.67 MiB` | `0.00 MiB` |
| `100,000` | `8 B` | Borrowed sorted (`s=0`) | `918,704 B` | `9.187` | 34.66 | 19.98 | 120.69 | `10.67 MiB` | `0.00 MiB` |
| `0` | `8 B` | Stateless mod-4 (`s=1`) | `1,376 B` | — | 35.51 | 22.90 | 13.18 | `10.76 MiB` | `0.00 MiB` |
| `100` | `8 B` | Stateless mod-4 (`s=1`) | `1,376 B` | `13.760` | 35.34 | 22.41 | 13.28 | `10.76 MiB` | `0.00 MiB` |
| `1,000` | `8 B` | Stateless mod-4 (`s=1`) | `9,728 B` | `9.728` | 35.36 | 22.32 | 14.37 | `10.76 MiB` | `0.00 MiB` |
| `10,000` | `8 B` | Stateless mod-4 (`s=1`) | `93,248 B` | `9.325` | 35.63 | 22.33 | 27.85 | `10.76 MiB` | `0.00 MiB` |
| `100,000` | `8 B` | Stateless mod-4 (`s=1`) | `918,704 B` | `9.187` | 38.44 | 22.59 | 109.98 | `10.76 MiB` | `0.00 MiB` |
| `0` | `8 B` | Owned hash index (`s=0`) | `1,376 B` | — | 31.51 | 37.53 | 12.00 | `10.67 MiB` | `36.00 MiB` |
| `100` | `8 B` | Owned hash index (`s=0`) | `1,376 B` | `13.760` | 31.45 | 37.60 | 12.11 | `10.67 MiB` | `36.00 MiB` |
| `1,000` | `8 B` | Owned hash index (`s=0`) | `9,728 B` | `9.728` | 31.54 | 38.50 | 13.24 | `10.67 MiB` | `36.00 MiB` |
| `10,000` | `8 B` | Owned hash index (`s=0`) | `93,248 B` | `9.325` | 31.82 | 37.51 | 27.11 | `10.67 MiB` | `36.00 MiB` |
| `100,000` | `8 B` | Owned hash index (`s=0`) | `918,704 B` | `9.187` | 34.38 | 37.85 | 115.56 | `10.67 MiB` | `36.00 MiB` |
| `0` | `32 B` | Borrowed sorted (`s=0`) | `1,376 B` | — | 43.86 | 27.89 | 17.36 | `13.81 MiB` | `0.00 MiB` |
| `100` | `32 B` | Borrowed sorted (`s=0`) | `5,552 B` | `55.520` | 43.05 | 27.91 | 17.33 | `13.81 MiB` | `0.00 MiB` |
| `1,000` | `32 B` | Borrowed sorted (`s=0`) | `34,784 B` | `34.784` | 43.34 | 27.77 | 18.97 | `13.81 MiB` | `0.00 MiB` |
| `10,000` | `32 B` | Borrowed sorted (`s=0`) | `341,024 B` | `34.102` | 44.91 | 27.65 | 34.67 | `13.81 MiB` | `0.00 MiB` |
| `100,000` | `32 B` | Borrowed sorted (`s=0`) | `3,304,592 B` | `33.046` | 54.89 | 27.81 | 136.16 | `13.81 MiB` | `0.00 MiB` |
| `0` | `32 B` | Stateless mod-4 (`s=1`) | `1,376 B` | — | 46.51 | 29.20 | 19.46 | `14.00 MiB` | `0.00 MiB` |
| `100` | `32 B` | Stateless mod-4 (`s=1`) | `4,160 B` | `41.600` | 47.34 | 29.41 | 19.71 | `14.00 MiB` | `0.00 MiB` |
| `1,000` | `32 B` | Stateless mod-4 (`s=1`) | `34,784 B` | `34.784` | 47.46 | 29.43 | 21.03 | `14.00 MiB` | `0.00 MiB` |
| `10,000` | `32 B` | Stateless mod-4 (`s=1`) | `341,024 B` | `34.102` | 48.62 | 29.52 | 35.13 | `14.00 MiB` | `0.00 MiB` |
| `100,000` | `32 B` | Stateless mod-4 (`s=1`) | `3,304,592 B` | `33.046` | 59.35 | 29.53 | 126.87 | `14.00 MiB` | `0.00 MiB` |

### 4.3 `ocelot_sync_*` Runtime `SIMD` Scaling ($`N \approx 1{,}000{,}000, d = 1{,}000`$, `1T`, Borrowed Mode)

| Runtime Tier (`ocelot_isa_t`) | `8 B` Enc (`ms`) | `8 B` Speedup | `8 B` Dec (`ms`) | `32 B` Enc (`ms`) | `32 B` Speedup | `32 B` Dec (`ms`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `OCELOT_ISA_SCALAR` | 171.93 | `1.0×` | 15.48 | 339.05 | `1.0×` | 21.32 |
| `OCELOT_ISA_SSSE3` (`+PCLMUL` on PCLMUL hosts; pure `SSSE3` fallback when absent) | 251.87 | `0.7×` | 15.00 | 259.91 | `1.3×` | 20.63 |
| `OCELOT_ISA_AVX2` (`+PCLMUL +AES-NI`) | 66.28 | `2.6×` | 13.34 | 73.51 | `4.6×` | 19.15 |
| `OCELOT_ISA_AVX2_GFNI` (`+GFNI +VAES +VPCLMUL`) | 55.85 | `3.1×` | 13.34 | 67.43 | `5.0×` | 19.03 |
| `OCELOT_ISA_AVX512` (`+VPCLMUL +AES-NI`) | 42.92 | `4.0×` | 13.26 | 49.39 | `6.9×` | 19.12 |
| **`OCELOT_ISA_AVX512_GFNI_VAES`** | 31.68 | `5.4×` | 13.40 | 43.34 | `7.8×` | 18.97 |

---

## 5. Application Workload Profiles

![Ocelot Multi-Workload Application Profiles](docs/charts/ocelot_profiles.png)

| Workload | Implementation | Threads | Reps | Wire (`B/diff`) | RTT | Sender (`ms`) | Decode (`ms`) | Active (`ms`) | Full Total (`ms`) |
| :--- | :--- | :---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: |
| **Erlay** (`4 B, N=210, d=16`) | `minisketch / oracle`\* | `1T` | `3` | `64 B` (`4.00`) | 1 | 0.01 | 0.02 | 0.03 | 0.05 |
| **Erlay** (`4 B, N=210, d=16`) | `minisketch / bip330_ext` | `1T` | `3` | `72 B` (`4.50`) | 2 | 0.01 | 0.03 | 0.04 | 0.06 |
| **Erlay** (`4 B, N=210, d=16`) | `bulksketch / single_oracle`\* | `1T` | `3` | `155 B` (`9.69`) | 1 | 0.00 | 0.02 | 0.02 | 0.02 |
| **Erlay** (`4 B, N=210, d=16`) | `xyz_sketch / circular_ell6`\* | `1T` | `5` | `184 B` (`11.50`) | 1 | 0.00 | 0.00 | 0.01 | 0.01 |
| **Erlay** (`4 B, N=210, d=16`) | `ocelot / pair3_aes` | `1T` | `5` | `384 B` (`24.00`) | 1 | 0.00 | 0.00 | 0.01 | 0.01 |
| **Erlay** (`4 B, N=4K, d=64`) | `xyz_sketch / circular_ell6`\* | `1T` | `5` | `460 B` (`7.19`) | 1 | 0.08 | 0.02 | 0.09 | 0.17 |
| **Erlay** (`4 B, N=4K, d=64`) | `minisketch / bip330_ext` | `1T` | `3` | `680 B` (`10.62`) | 2 | 4.29 | 0.45 | 4.74 | 9.03 |
| **Erlay** (`4 B, N=4K, d=64`) | `ocelot / pair3_aes` | `1T` | `5` | `1,332 B` (`20.81`) | 1 | 0.07 | 0.01 | 0.08 | 0.15 |
| **Erlay** (`4 B, N=4K, d=64`) | `ocelot / pair3_pkt0_aes` | `1T` | `5` | `1,588 B` (`24.81`) | 1 | 0.09 | 0.04 | 0.12 | 0.25 |
| **Erlay** (`4 B, N=4K, d=64`) | `riblt_go / streaming` | `1T` | `3` | `1,908 B` (`29.81`) | 1 | 1.83 | 1.77 | 3.61 | 3.68 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `35,052 B` (`35.05`) | 3 | 19.90 | 0.41 | 20.30 | 39.85 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` | `5` | `44,996 B` (`45.00`) | 1 | 2.84 | 0.31 | 3.15 | 6.01 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `8T` | `5` | `44,996 B` (`45.00`) | 1 | 0.41 | 0.34 | 0.75 | 3.87 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` | `5` | `46,120 B` (`46.12`) | 1 | 2.87 | 0.31 | 3.19 | 6.08 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `8T` | `5` | `46,120 B` (`46.12`) | 1 | 0.41 | 0.34 | 0.75 | 3.87 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `123,505 B` (`123.50`) | 3 | 21.00 | 1.51 | 22.49 | 42.28 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` | `5` | `43,872 B` (`43.87`) | 1 | 2.87 | 0.31 | 3.17 | 6.05 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `8T` | `5` | `43,872 B` (`43.87`) | 1 | 0.41 | 0.34 | 0.75 | 3.87 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `785,981 B` (`785.98`) | 2 | 24.17 | 6.53 | 30.70 | 50.35 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `ocelot / pair3_aes` | `1T` | `5` | `27,448 B` (`13.72`) | 1 | 4.27 | 0.48 | 4.75 | 9.01 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `ocelot / pair3_aes` | `8T` | `5` | `27,448 B` (`13.72`) | 1 | 0.59 | 0.52 | 1.11 | 5.72 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `riblt_go / sketch`\* | `1T` | `3` | `86,784 B` (`43.39`) | 1 | 41.94 | 1.24 | 43.19 | 84.08 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `self_sizing / self_sizing` | `1T` | `3` | `133,456 B` (`66.73`) | 2 | 9.46 | 0.13 | 9.59 | 19.29 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `ocelot / pair3_aes` | `1T` | `5` | `21,392 B` (`42.78`) | 1 | 2.88 | 0.15 | 3.03 | 5.91 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `ocelot / pair3_aes` | `8T` | `5` | `21,392 B` (`42.78`) | 1 | 0.41 | 0.16 | 0.57 | 3.70 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `riblt_rust_stream / streaming` | `1T` | `3` | `32,264 B` (`64.53`) | 1 | 89.88 | 86.95 | 176.98 | 179.84 |

> [!NOTE]
> **Mempool Churn & Continuation Streaming:** On `N = 250,000, d = 2,000` (`profile_c_mempool`, `churn`), `ocelot_stream` `PAIR3_21B` sustains `113.9 ns/insert` (`187.2 ns/insert` on `riblt_go/sketch`) and reconciles in `1 RTT` at **`13.72 B/diff`** (`27,448 B`, `0.48 ms` decode). Whenever an initial coded-cell prefix is below the 3-core peeling threshold for a larger unexpected $`d`$, Ocelot streams `20 B`-header continuation frames (`"OCLC"`) over the same `session_id` without discarding Frame 0.

---

### 5.5 Unknown-Difference Protocol Round-Trip & Bandwidth Distribution (`100,000` Sessions, `d` in `[1, 4096]`)

![Ocelot Bandwidth-Weighted Round-Trip PDF and Expected Bandwidth Summary](docs/charts/ocelot_protocol_rtt_bandwidth.png)

Fixed-$`d`$ microbenchmarks evaluate a single difference size, whereas production P2P gossip, database replication, and relay synchronization encounter an **unknown** difference cardinality $`d = \lvert A \triangle B \rvert`$ spanning routine single-item drift up to multi-thousand-key partition recoveries. `bench/scripts/plot_ocelot_benchmarks.py` (`plot_protocol_rtt_bandwidth`) evaluates six real protocol strategies over `100,000` deterministic sessions (`8 B` keys, $`N = 1{,}000{,}000`$, PRNG seed `0x0CE10720`) drawn from a 3-regime log-uniform mixture prior:

- **Routine gossip (`50%` of sessions, `d` in `[1, 64]`):** Steady-state inventory drift (`median d = 64` overall).
- **Lagging peer (`30%` of sessions, `d` in `[65, 512]`):** Brief disconnect or congested peer catch-up.
- **Partition burst (`20%` of sessions, `d` in `[513, 4096]`):** Reconnect after link outage (`mean d = 417.6`, `p90 d = 1,462`, `p99 d = 3,683`).

Every protocol's wire and round-trip law is calibrated directly to validated records in [`results/ocelot_sync_9980x.jsonl`](results/ocelot_sync_9980x.jsonl) and [`results/ocelot_shootout_9980x.jsonl`](results/ocelot_shootout_9980x.jsonl) and checked fail-closed for byte-exact equality at `d = 1,000` (`9,856 B` on `Ocelot Sync` `1,408 B`-MTU `OCSY 1.0`, `13,920 B` on `Ocelot Stream PAIR3_21B`, `33,416 B` on `RIBLT-Go streaming`, `8,000 B` on `minisketch` at capacity `1,000`, and `61,008 B` / `7 RTT` on `Fixed-IBLT doubling` from `m_0 = 24` cells). In Panel A, each trial at round-trip count $`r_i`$ contributes weight $`w_i / \sum_j d_j`$, so the **integrated shaded area under every curve equals its exact aggregate wire cost (`B/diff`)**:

| Protocol Strategy (`8 B` Keys, Unknown `d` in `[1, 4096]`) | Mean RTTs | `p99` / Max RTTs | Aggregate Wire (`B/diff`) | Mean Wire / Session | Key Behavior Across Regimes |
| :--- | :---: | :---: | ---: | ---: | :--- |
| **`Ocelot Sync` (`ocelot_sync_*`, `1,408 B` MTU)** | **`0.50`** (`1`-way) | **`0.5` / `0.5`** | **`12.51 B`** (`1.56×` raw) | **`5.10 KiB`** | `0` retries; single `1,408 B` datagram for all `d <= 100`, `9.28–9.86 B/d` for `d >= 700` |
| **`Ocelot Stream` (`PAIR3_21B` + stop ACK)** | **`1.00`** | **`1.0` / `1.0`** | **`14.47 B`** (`1.81×` raw) | **`5.90 KiB`** | `0` retries; `392 B` minimum frame, live mutable `add` / `remove` |
| `Minisketch` (`cap_0 = 16` doubling, nested ext.) | `3.84` | `9.0` / `9.0` | `11.21 B` (`1.40×` raw) | `4.57 KiB` | `71%` of wire bytes trapped in `7–9 RTT` tail (`22.05 B/d` if non-nested) + $`O(N\cdot d + d^2)`$ CPU |
| `Minisketch` (`cap_0 = 512` `4×` over-provisioned) | `1.40` | `4.0` / `4.0` | `17.04 B` (`2.13×` raw) | `6.95 KiB` | Wastes `4,096 B` (`78×` average session ratio) on small `d`, still retries when `d > 512` |
| `RIBLT-Go` / `riblt-rs` (rateless streaming) | `1.00` | `1.0` / `1.0` | `33.63 B` (`4.20×` raw) | `13.71 KiB` | `1` pass, but `2.69×` more bandwidth than `Ocelot Sync` and seconds of `1T` CPU at `d >= 1,000` |
| `Fixed-IBLT` (`m_0 = 24` table doubling) | `3.74` | `9.0` / `9.0` | `76.12 B` (`9.52×` raw) | `31.04 KiB` | Non-nested table resends trap `82%` of bytes in `7–9 RTT` mountain (`6.08×` `Ocelot Sync` wire) |

---

## 6. `ocelot_stream_*` Runtime `SIMD` Scaling & Cross-Architecture Parity (`N = 1,000,000, d = 1,000`, `1T`)

![Ocelot Runtime SIMD Scaling Across x86-64 Tiers](docs/charts/ocelot_isa_scaling.png)

| Runtime Tier (`ocelot_isa_t`) | `8 B` Build (`ms`) | `8 B` Speedup | `8 B` Decode | `32 B` Build (`ms`) | `32 B` Speedup | `32 B` Decode |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `OCELOT_ISA_SCALAR` | 305.99 | `1.0×` | `1342.4 µs` | 947.32 | `1.0×` | `3714.1 µs` |
| `OCELOT_ISA_SSSE3` (`+PCLMUL`) | 158.25 | `1.9×` | `594.5 µs` | 428.48 | `2.2×` | `1731.6 µs` |
| `OCELOT_ISA_AVX2` (`+AES-NI`) | 40.72 | `7.5×` | `303.9 µs` | 54.48 | `17.4×` | `389.0 µs` |
| `OCELOT_ISA_AVX2_GFNI` (`+GFNI +VAES`) | 38.90 | `7.9×` | `300.4 µs` | 47.70 | `19.9×` | `378.4 µs` |
| `OCELOT_ISA_AVX512` (`+VPCLMUL`) | 17.82 | `17.2×` | `271.7 µs` | 34.13 | `27.8×` | `378.1 µs` |
| **`OCELOT_ISA_AVX512_GFNI_VAES`** | 17.02 | `18.0×` | `240.9 µs` | 30.16 | `31.4×` | `336.7 µs` |

- **Bit-Exact Cross-ISA & Cross-Target Verification:** `test_simd_kats` verifies byte-for-byte wire, M4RI, and diff equivalence across all `6` live x86-64 tiers (`OCELOT_ISA_SCALAR`, `OCELOT_ISA_SSSE3` including both `+PCLMUL` `SSSE3` and pure-`SSSE3` Karatsuba fallback tables, `OCELOT_ISA_AVX2`, `OCELOT_ISA_AVX2_GFNI`, `OCELOT_ISA_AVX512`, `OCELOT_ISA_AVX512_GFNI_VAES`), while `ARM64` (`OCELOT_ISA_NEON_V80` baseline with `0` Crypto/SVE instructions and runtime-gated `OCELOT_ISA_NEON_PMULL`, verified on bare-metal `Neoverse-V2` `64 KiB`-page hardware and `qemu-aarch64`) and `OCELOT_ISA_WASM_SIMD128` (Node.js V8) are verified via cross-toolchain execution. `test_kv_sync` and `test_page_sync` additionally verify bit-exact cross-ISA wire and decoded payload equivalence across `ocelot_kv_*` (`OCKV 2.0`) and `ocelot_page_*` (`OCPG` / `OCPD 2.0`). Default `ctest` invokes `test_adversarial_fuzz --scale-div 10` (`300,000` stream/sync sessions + hostile `OCKV`/`OCPG` wire fuzzing), while full-scale qualification (`test_adversarial_fuzz --scale-div 1`) runs **`3,000,000` sessions** (`1,000,000` `ocelot_stream_*` + `2,000,000` `ocelot_sync_*`) with an armed hot-allocation guard (`0` observed silent false reconciliations, `0` unexpected valid rejections, `0` hot-path heap allocations).

---

## 7. Key-Value Map & Signed-Multiplicity Multiset Reconciliation (`ocelot_kv_*`, `OCKV` `2.0`, `9980X`)

Measured on `AMD Ryzen Threadripper 9980X (Zen 5)` (`GCC 13.3 -O3 -DNDEBUG -fno-exceptions -fno-rtti -fno-lto`, `1T` pinned `taskset -c 2`, `8T` single-CCD `taskset -c 56–63`, `0` hot-path heap allocations, `100%` bit-exact across all six x86-64 `OCELOT_ISA_*` tiers). Every unchanged `(key, value)` pair cancels identically to **`0 B`** on the wire; differing entries resolve `INSERT`, `DELETE`, and in-place `MUTATE` (`v_A` vs `v_B`) in one direction (`0.5 RTT`) via rank-1 Cauchy–Schwarz value-moment cells ($`S_1^2 = S_0 \cdot S_2`$ in $`\mathbb{F}_{2^{64}}`$ for maps; $`m_2 \cdot c \equiv m_1^2 \pmod{2^{61}-1}`$ plus dual polynomial moments in $`\mathbb{F}_{2^{61}-1}`$ for signed `±int32` multisets) with `VTC-128` verification:

| Workload (`OCKV 2.0`) | Store Cardinality $`N`$ | True $`d`$ | Wire (`B/diff`) | Enc `8T` (`1T`) | Loc `8T` (`ms`) | Dec `<=8T` (`ms`) | Key Behavior & Scaling |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **`KV_PinSketch32`** (`8 B` key-only, `1T`) | `250,000` | `24` | **`752 B`** (`31.33`) | — (`80.01 ms`) | `96.55` (`1T`) | **`0.06`** | Single Packet-0 anchor resolves $`d \le 32`$ |
| **`KV_MAP`** (`8 B` key + `64 B` inline, `72 MB`) | `1,000,000` | `256` | **`35,596 B`** (`139.05`) | **`37.21 ms`** (`274.93 ms`, `7.39×`) | `173.87` | **`1.12`** | **`2,022×` `<` `72 MB` raw**, `0.53 MiB` Enc RAM |
| **`KV_MAP`** (`8 B` key + `64 B` inline, `72 MB`) | `1,000,000` | `1,000` | **`131,448 B`** (`131.45`) | **`42.68 ms`** (`310.30 ms`, `7.27×`) | `193.23` | **`14.03`** | `0.5 RTT` inline `INSERT`/`DELETE`/`MUTATE`; `1T` SIMD up to `2.78×` Enc / `3.13×` Dec |
| **`KV_MAP`** (`8 B` key + `64 B` inline, `72 MB`) | `1,000,000` | `10,000` | **`1,257,000 B`** (`125.70`) | **`56.76 ms`** | `211.46` | `1,287.19` | Rateless continuation frames, `0` retries |
| **`KV_MAP`** (`32 B` key + `64 B` inline, `96 MB`) | `1,000,000` | `1,000` | **`160,228 B`** (`160.23`) | **`66.10 ms`** (`484.83 ms`, `7.33×`) | `249.46` | **`15.20`** | `1.67×` raw `(32 + 64) B` changed-entry size |
| **`KV_MAP`** (`16 B` key + `256 B` inline, `272 MB`) | `1,000,000` | `1,000` | **`384,464 B`** (`384.46`) | **`61.01 ms`** | `283.43` | **`10.79`** | `1.41×` raw `(16 + 256) B` changed-entry size |
| **`KV_OVERSIZE`** (`16 B + 64 B` slot + `80 MiB` blobs) | `100,000` | `1,000` | **`145,676 B`** (`145.68`) | **`43.34 ms`** | **`74.61`** | **`12.80`** | `10,000` unchanged `8 KiB` blobs (`80 MiB -> 0 B`); `800` inline + `200` `4–8 KiB` `OVERSIZE` (`0` stall) |
| **`KV_MULTISET`** ($`\mathbb{F}_{2^{61}-1}`$, `8 B` key, `±int32`) | `1,000,000` | `1,000` | **`49,848 B`** (`49.85`) | **`37.40 ms`** (`317.56 ms`, `8.49×`) | **`33.26`** | **`13.41`** | Exact signed multiplicities; live `upsert` **`407.0 ns/op`** |
| **`KV_MULTISET`** ($`\mathbb{F}_{2^{61}-1}`$, `32 B` key, `±int32`) | `1,000,000` | `1,000` | **`84,428 B`** (`84.43`) | **`44.28 ms`** | **`39.05`** | **`16.49`** | Exact signed multiplicities across `256`-bit keys |

---

## 8. SQLite & B-Tree Sub-Page Delta-Sync (`ocelot_page_*`, `OCPG` / `OCPD` `2.0`, `9980X`)

`ocelot_page_*` partitions each `4,096`, `8,192`, or `16,384 B` page into `64` sub-blocks (`64`, `128`, or `256 B`), cancelling every clean page in $`O(1)`$ wire bytes (`0 B`) via outer `ocelot_kv_*` reconciliation while transferring only modified sub-blocks on dirty pages (`libocelot` remains `100%` freestanding with zero `libsqlite3` runtime dependency; `libsqlite3.so.0` is linked strictly inside the benchmark harness to generate real SQLite B-tree + `.db-wal` workloads and verify `PRAGMA integrity_check == ok` on the healed replica):

### 8.1 Real `libsqlite3` OLTP B-Tree + `.db-wal` & `rsync` Shootout (`11,328 × 4 KiB` Pages = `44.25 MiB`)

`500` SQL `UPDATE` / `INSERT` transactions produce `488` dirty `4 KiB` pages (`667` dirty `64 B` sub-blocks including `10` full-page B-tree node splits), verified for byte-exact page equality and `PRAGMA integrity_check == ok`:

| Sync Method (`44.25 MiB` SQLite DB, `488` Dirty Pages) | Round Trips | Total Wire Bytes | Reduction vs `.db-wal` | Reduction vs `rsync -B 512` | End-to-End CPU (`9980X`) |
| :--- | :---: | ---: | ---: | ---: | ---: |
| **`ocelot_page` `PATCH_1RTT`** (`12`-bit tags + `4` `0x11D` Cauchy rows) | **`1.0 RTT`** | **`251,024 B` (`245.1 KiB`)** | **`8.6×` smaller** | **`5.4×` smaller** (`34.9×` vs `rsync -B 64`) | **`14.04 ms` (`8T`)** / `43.89 ms` (`1T`) |
| **`ocelot_page` `ONEWAY_0RTT`** ($`t = 8`$ inline + zero-stall heavy splits) | **`0.5 RTT`**\* | **`956,976 B`** (`997,936 B` w/ `10` splits) | **`2.2×` smaller** | **`1.37×` smaller** | **`28.56 ms` (`8T`)** (up to `4.87×` SIMD vs Scalar) |
| `rsync` (`512 B` rolling-checksum blocks) | `1.0 RTT` | `1,365,556 B` (`1,333.6 KiB`) | `1.57×` smaller | `1.0×` | `153.5 ms` |
| Raw SQLite `.db-wal` shipment | `0.5 RTT` | `2,150,672 B` (`2,100.3 KiB`) | `1.0×` | `0.63×` (`1.57×` larger) | File copy |
| `rsync` (`64 B` rolling-checksum blocks) | `1.0 RTT` | `8,748,884 B` (`8,543.8 KiB`) | `0.25×` (`4.07×` larger) | `0.16×` (`6.41×` larger) | Per-block checksum overhead |

\*In `ONEWAY_0RTT` ($`t = 8`$), `478 / 488` dirty pages heal immediately in `0.5 RTT` from inline `GF(256)` (`0x11D`) Cauchy/RS syndromes, while the `10` heavy B-tree split pages ($`\gt 8`$ dirty sub-blocks) are automatically split into sub-block entries inside the same `ocelot_kv_*` stream with **`0` cascade stall** (`4 / 8 / 16 KiB` pages achieve **`5.6× / 8.2× / 10.9×`** wire reduction vs raw dirty pages).

### 8.2 Database-Size-Invariant $`O(d)`$ B-Tree Scaling (`64 MiB` `->` `4 GiB` [`1,048,576 × 4 KiB` Pages], $`d = 512`$ Dirty Pages, `8T`)

Because `rsync` transmits per-block rolling checksums proportional to total database size $`O(N)`$ whereas `ocelot_page_*` cancels every unmodified page algebraically to `0 B`, Ocelot's wire footprint stays completely invariant (`~414.4 KiB`) from `64 MiB` up to **`4 GiB`** (`480` sparse `2`-sub-block pages + `32` full `64`-sub-block B-tree splits = `512` dirty pages):

| Total DB Size (`4 KiB` Pages) | Mode | Ocelot Wire | SQLite WAL | `rsync -B 512` Wire | Wire Advantage | `8T` Cold Scan (`A / B`) | `8T` Sync / Solve |
| :--- | :--- | ---: | ---: | ---: | :--- | ---: | ---: |
| **`64 MiB`** (`16,384` pages) | `PATCH_1RTT` | **`414.3 KiB`** | `2,060.0 KiB` | `2,148.8 KiB` | **`5.0×` `<` WAL, `5.2×` `<` `rsync`** | `8.23 / 8.40 ms` | **`3.24 ms`** |
| **`256 MiB`** (`65,536` pages) | `PATCH_1RTT` | **`414.4 KiB`** | `2,060.0 KiB` | `6,756.8 KiB` | **`5.0×` `<` WAL, `16.3×` `<` `rsync`** | `33.6 / 36.5 ms` | **`3.44 ms`** |
| **`1 GiB`** (`262,144` pages) | `PATCH_1RTT` | **`414.4 KiB`** | `2,060.0 KiB` | `25,188.8 KiB` | **`5.0×` `<` WAL, `60.8×` `<` `rsync`** | `158.7 / 158.8 ms` | **`3.73 ms`** |
| **`4 GiB`** (`1,048,576` pages) | **`PATCH_1RTT`** | **`414.4 KiB`** | `2,060.0 KiB` | `98,916.8 KiB` | **`5.0×` `<` WAL, `238.7×` `<` `rsync`** | **`656.7 / 652.4 ms`** (`6.24 GB/s`/peer) | **`4.61 ms`** |
| **`4 GiB`** (`1,048,576` pages) | **`ONEWAY_0RTT` ($`t = 4`$)** | **`725.9 KiB`** | `2,060.0 KiB` | `98,916.8 KiB` | **`2.8×` `<` WAL, `136.3×` `<` `rsync`** | `898.0 ms` | **`4.48 ms`** |

---

## 9. Pinned Competitor Revisions & Chart Regeneration

All nine open-source competitors are pinned to exact 40-hex commit SHAs in [`bench/competitors.lock`](bench/competitors.lock): `bitcoin-core/minisketch` (`d44dca4e`), `Bulk-trade/bulksketch` (`e17aa97f`), `djwj233/XYZ-Sketch` (`0a963d6a`), `whitewum/self-sizing` (`8224a813`), `yangl1996/riblt` (`4afa6bc0`), `hoytech/riblet` (`bfdb52a4`), `hoytech/negentropy` (`fe0bb8ad`), `samWighton/rateless_iblt` (`e71c26b4`), and `ngerakines/riblt-rs` (`d0737aee`).

To validate [`results/ocelot_shootout_9980x.jsonl`](results/ocelot_shootout_9980x.jsonl) and regenerate the five shootout and protocol charts fail-closed:

```bash
python3 -B bench/scripts/validate_results.py results/ocelot_shootout_9980x.jsonl
python3 -B -W error::UserWarning bench/scripts/plot_ocelot_benchmarks.py \
    --input results/ocelot_shootout_9980x.jsonl \
    --out-dir docs/charts \
    --cpu-label "AMD Ryzen Threadripper 9980X (Zen 5, Single-CCD 8T)"
```

To validate [`results/ocelot_sync_9980x.jsonl`](results/ocelot_sync_9980x.jsonl) (`194` unique configurations, `exact_match`, `dec_engine_bytes + dec_mt_scratch_bytes < 16 MiB`) and regenerate `docs/charts/ocelot_sync_rateless.png`:

```bash
python3 -B bench/scripts/validate_sync_results.py --self-test --require-pub-grid results/ocelot_sync_9980x.jsonl
python3 -B -W error::UserWarning bench/scripts/plot_sync_benchmarks.py \
    results/ocelot_sync_9980x.jsonl \
    --out-png docs/charts/ocelot_sync_rateless.png \
    --cpu-label "AMD Ryzen Threadripper 9980X (Zen 5, Single-CCD 8T)"
```
