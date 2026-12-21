# Ocelot Benchmark Report

This report documents the set-reconciliation measurements supporting [`README.md`](README.md) and the five benchmark charts under `docs/charts/`. Every open-source streaming shootout number is derived directly from validated `OCELOT01` JSONL records ([`results/ocelot_shootout_9980x.jsonl`](results/ocelot_shootout_9980x.jsonl), checked via `bench/scripts/validate_results.py`: `343` records, `0` validation errors, `100%` `verification == "exact_match"`, and `hot_allocations == 0` across all `215` Ocelot records), and every one-way rateless synchronization number is derived directly from validated `ocelot_sync_v1` JSONL records ([`results/ocelot_sync_9980x.jsonl`](results/ocelot_sync_9980x.jsonl), checked via `bench/scripts/validate_sync_results.py --require-pub-grid`: `194` unique records, `0` validation errors, `100%` `verification == "exact_match"`, fixed `max_diff = 100,000` with `schedule_policy == "blind_geom16"`, and `dec_engine_bytes + dec_mt_scratch_bytes < 16 MiB`). Both tracked `9980X` JSONL datasets capture the certified baseline prior to recent header/decoder updates and are pending fresh idle `9980X` recertification.

---

## 1. Provenance, Methodology & Metric Definitions

- **Measured Host:** `AMD Ryzen Threadripper 9980X (Zen 5, 64-Core)` (`host=work`, `architecture=x86_64`, Linux, quiet pinned `taskset -c 1` for `1T` and single-CCD `taskset -c 56–63` for `8T`, GCC 13.3 `-O3 -DNDEBUG`, `PGO=OFF`, `-fno-lto`, Rust `--release -C target-cpu=native`, Go `GOAMD64=v4 CGO_ENABLED=0`).
- **Dataset Provenance:**
  - **Streaming Coded-Cell Shootout (`results/ocelot_shootout_9980x.jsonl`):** `343` canonical `OCELOT01` records (`run_id = ocelot_9980x_344f4348`) comparing `ocelot_stream_*` against nine pinned open-source implementations and two suite controls across Erlay, Nostr, Mempool, and CRDT profiles (`215` pinned Ocelot records across `43` groups `× 5` repetitions spliced with `128` immutable pinned competitor records over identical SHA-256-verified `OCELOT01` workloads). *Continuation-header provenance:* these pinned shootout JSONL records were captured with the `16 B` `OCLC` continuation header prior to adding the `8 B` `session_tag`; the current `20 B` `OCLC` continuation header adds `+4 B` per continuation frame (e.g., `13,768 -> 13,920 B` / `13.77 -> 13.92 B/diff` on `8 B` `PAIR3_21B` at `d = 1,000`, and `44,840 -> 44,996 B` / `44.84 -> 45.00 B/diff` across `39` continuations on `32 B` `KEY256_PAIR3` at `d = 1,000`, or `45,960 -> 46,120 B` / `45.96 -> 46.12 B/diff` across `40` continuations with optional SipHash) pending fresh idle `9980X` certification.
  - **One-Way Rateless Sync Dataset (`results/ocelot_sync_9980x.jsonl`):** `194` canonical `ocelot_sync_v1` records (`head_moments = 12` Gold G12, `mtu_bytes = 1,408 B`, `5` repetitions per cell, deterministic workload seed `0x6A09E667F3BCC909 + d`, `0` feedback packets) covering `4 × 26` single-CCD `8`-worker sweeps (`8 B` and `32 B` across `stateful_borrowed` and `stateless`) and `15 × 6` `1T` sweeps across all six x86-64 `OCELOT_ISA_*` tiers and membership modes. **Oracle-free scheduling & fixed capacity:** Every record uses workload-independent `--max-diff 100000` and receiver-observable `blind_geom16` retry scheduling (zero peeking at true $`d`$ for either arena sizing or decode triggering); these tracked `9980X` records capture the pinned sync baseline pending fresh idle `9980X` recertification after recent decode and ingest optimizations.
- **Timing Definitions (`steady_clock`):**
  - **Sender (`build_a + encode`):** Per-repetition median of `(build_a_ns + encode_ns)` on Peer A. For `8T` shootout entries, sender ingestion uses `8` threads (8-worker `ocelot_exec_t` bound to `ocelot_stream_encoder_ingest_batch`) while receiver ingestion (`build_b`) runs single-threaded (`1T`).
  - **Receiver Build (`build_b`):** Cold local-set ingestion time on Peer B.
  - **Decode (`decode`) & Extraction (`verify`):** `decode` measures peeling or algebraic solve plus Verify-Then-Commit (`VTC`) integrity checking on Peer B, while the benchmark adapter charges `ocelot_stream_decoder_extract_diff` output copying (`0.090–1.322 µs` observed across `d = 1,000` records; `0.120 µs` median on `8 B` AUTO AES) to `verify_ns` inside `total7`.
  - **Active Subtotal (`sub3`):** Per-repetition median of `(build_a_ns + encode_ns + decode_ns)` — plotted in `docs/charts/ocelot_cpu_speed.png` and `docs/charts/ocelot_profiles.png` (Panel D). Because each column is an independent median across repetitions, `median(build_a + encode) + median(decode)` can differ slightly from `median(build_a + encode + decode)` (typically `<= 0.05 ms` on sub-`50 ms` rows, and up to `0.782 ms` on multi-hundred-millisecond competitors such as `32 B` `riblt_rust / block` at `832.18 ms` vs `832.97 ms`).
  - **Full-Session Total (`total7`):** Per-repetition median of all seven recorded components (`build_a + build_b + encode + serialize + deserialize + decode + verify`), capturing total sequential CPU work across both peers.
- **Sizing Policies:**
  - **Streaming (unknown $`d`$):** Initial frame size does not read true $`d = \lvert A \triangle B \rvert`$.
  - **One-Way Rateless Sync (`ocelot_sync_*`, `OCSY` `1.0`):** Unidirectional datagram stream with zero feedback packets, workload-independent capacity `max_diff = 100,000`, and blind receiver-observable `blind_geom16` decode checkpoints.
  - **Fixed Sketch / Prefix / Oracle $`d`$ (`*`):** Benchmark adapter passes true $`d`$ to size the fixed sketch or initial prefix (`ocelot/pair3_prefix_aes`, `riblt_go/sketch`, `riblt_rust_stream/checked_sketch`, `riblt_rust/block`, `riblet/fixed_prefix`, `xyz_sketch/circular_ell6`, `bulksketch/bucket16_oracle`, `minisketch/oracle`, `fixed_iblt/oracle_135`).
  - **Adaptive / Range:** Interactive multi-round sizing (`minisketch/bip330_ext`, `fixed_iblt/doubling`, `self_sizing`, `negentropy`).

![Ocelot Wire Efficiency vs. Open-Source Set-Reconciliation Competitors](docs/charts/ocelot_wire_efficiency.png)

*Chart note:* `XYZ-Sketch` is evaluated in Section 5 at its target Erlay operating points (`N = 210` and `N = 4,096`); the chart's `N = 1M` `GF(2^30)` birthday-collision footnote reflects its `30`-bit field width design parameter rather than a separate `N = 1M` JSONL run.

![Ocelot CPU Speed vs. Open-Source Set-Reconciliation Competitors](docs/charts/ocelot_cpu_speed.png)

---

## 2. `N = 1,000,000, d = 1,000` Uniform Shootout (`8 B` Keys)

`profile_c_mempool`, `distribution=uniform`, `key_bytes=8`, `n_a=1,000,000`, `d=1,000` (`8,000 B` = `8.00 B/diff` raw key-width reference; Ocelot streaming wire totals include Peer A `->` B frames plus an `8 B` Peer B `->` A stop acknowledgment).

| Implementation | Sizing Policy | Threads | Reps | Wire (`B/diff`) | RTT | Sender (`ms`) | Rx Build (`ms`) | Decode (`ms`) | Active (`ms`) | Full Total (`ms`) |
| :--- | :--- | :---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |
| **`ocelot_stream` `PAIR3_20B`** (AES) | Streaming (unknown $`d`$) | `1T` | `5` | `13,144 B` (`13.14`) | 1 | 16.96 | 16.93 | 0.25 (`247.1 µs`) | 17.22 | 34.14 |
| **`ocelot_stream` `PAIR3_21B`** (AES) | Streaming (unknown $`d`$) | `1T` | `5` | `13,768 B` (`13.77`) | 1 | 16.89 | 16.84 | 0.24 (`244.5 µs`) | 17.14 | 33.98 |
| **`ocelot_stream` `PAIR3_21B`** (AES, `8T`) | Streaming (unknown $`d`$) | `8T` | `5` | `13,768 B` (`13.77`) | 1 | 2.33 | 18.40 | 0.27 (`269.5 µs`) | 2.60 | 21.01 |
| **`ocelot_stream` `PAIR3_21B`** (SipHash) | Streaming (unknown $`d`$) | `1T` | `5` | `14,472 B` (`14.47`) | 1 | 20.62 | 20.52 | 0.25 (`254.0 µs`) | 20.88 | 41.40 |
| **`ocelot_stream` `PAIR3` Prefix** (AES)\* | Fixed prefix (oracle $`d`$) | `1T` | `5` | `15,840 B` (`15.84`) | 1 | 14.92 | 14.69 | 0.20 (`201.8 µs`) | 15.12 | 29.82 |
| **`ocelot_stream` `PAIR3` Prefix** (AES, `8T`)\* | Fixed prefix (oracle $`d`$) | `8T` | `5` | `15,840 B` (`15.84`) | 1 | 2.10 | 16.27 | 0.22 (`218.3 µs`) | 2.32 | 18.60 |
| **`ocelot_stream` `SINGLETON_13B+S3`** (AES) | Streaming (unknown $`d`$) | `1T` | `5` | `18,864 B` (`18.86`) | 1 | 18.46 | 18.31 | 0.20 (`195.3 µs`) | 18.65 | 36.98 |
| **`ocelot_stream` `SINGLETON_13B+S3`** (AES, `8T`) | Streaming (unknown $`d`$) | `8T` | `5` | `18,864 B` (`18.86`) | 1 | 2.49 | 19.89 | 0.21 (`211.4 µs`) | 2.70 | 22.60 |
| **`ocelot_stream` `SINGLETON_13B+S3`** (SipHash) | Streaming (unknown $`d`$) | `1T` | `5` | `18,640 B` (`18.64`) | 1 | 21.93 | 21.79 | 0.21 (`211.2 µs`) | 22.14 | 44.90 |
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
| **`ocelot_stream` `KEY256_PAIR3`** (AES) | Streaming (unknown $`d`$) | `1T` | `5` | `44,840 B` (`44.84`) | 1 | 30.00 | 30.24 | 0.34 (`340.8 µs`) | 30.34 | 60.60 |
| **`ocelot_stream` `KEY256_PAIR3`** (AES, `8T`) | Streaming (unknown $`d`$) | `8T` | `5` | `44,840 B` (`44.84`) | 1 | 4.09 | 32.43 | 0.36 (`361.0 µs`) | 4.46 | 36.91 |
| **`ocelot_stream` `KEY256_PAIR3`** (SipHash) | Streaming (unknown $`d`$) | `1T` | `5` | `45,960 B` (`45.96`) | 1 | 39.61 | 39.23 | 0.36 (`355.1 µs`) | 39.97 | 79.20 |
| **`ocelot_stream` `KEY256_PAIR3` Prefix** (AES)\* | Fixed prefix (oracle $`d`$) | `1T` | `5` | `51,936 B` (`51.94`) | 1 | 27.50 | 27.80 | 0.27 (`274.8 µs`) | 27.77 | 55.60 |
| **`ocelot_stream` `KEY256_PAIR3` Prefix** (AES, `8T`)\* | Fixed prefix (oracle $`d`$) | `8T` | `5` | `51,936 B` (`51.94`) | 1 | 3.75 | 29.10 | 0.30 (`303.7 µs`) | 4.05 | 33.16 |
| **`ocelot_stream` `KEY256_40B+S3`** (AES) | Streaming (unknown $`d`$) | `1T` | `5` | `57,800 B` (`57.80`) | 1 | 29.34 | 29.50 | 0.27 (`271.7 µs`) | 29.62 | 59.22 |
| **`ocelot_stream` `KEY256_40B+S3`** (AES, `8T`) | Streaming (unknown $`d`$) | `8T` | `5` | `57,800 B` (`57.80`) | 1 | 4.08 | 32.08 | 0.30 (`295.8 µs`) | 4.38 | 36.49 |
| `fixed_iblt / oracle_135`\* | Fixed `IBLT` (oracle $`d`$) | `1T` | `3` | `59,400 B` (`59.40`) | 1 | 16.96 | 16.97 | 0.08 (`77.3 µs`) | 17.04 | 34.01 |
| `riblt_go / sketch`\* | Fixed sketch (oracle $`d`$) | `1T` | `3` | `87,168 B` (`87.17`) | 1 | 298.66 | 299.43 | 0.68 (`678.0 µs`) | 299.34 | 598.80 |
| `riblt_rust / block`\* | Fixed block (oracle $`d`$) | `1T` | `3` | `87,168 B` (`87.17`) | 1 | 502.06 | 53.33 | 330.12 (`330121.1 µs`) | 832.97 | 886.31 |
| `riblet / fixed_prefix`\* | Fixed prefix (oracle $`d`$) | `1T` | `3` | `104,264 B` (`104.26`) | 1 | 628.27 | 629.35 | 1.32 (`1323.3 µs`) | 629.63 | 1259.35 |
| `negentropy / vector_unsorted` | Range split (3-round) | `1T` | `3` | `1,342,527 B` (`1342.53`) | 3 | 109.42 | 74.69 | 25.47 (`25471.7 µs`) | 134.89 | 209.42 |
| `negentropy / btree_mem` | Range split (3-round) | `1T` | `3` | `1,342,527 B` (`1342.53`) | 3 | 354.82 | 330.29 | 27.92 (`27921.1 µs`) | 382.74 | 713.98 |

---

## 4. One-Way Rateless Sync (`ocelot_sync_*`, `OCSY` `1.0`, Side Cardinality $`N \approx 1{,}000{,}000`$)

![Ocelot One-Way Rateless Sync Wire Efficiency and 8-Core Decode Scaling](docs/charts/ocelot_sync_rateless.png)

Measured through the `ocelot_sync_*` subset of the unified `50`-symbol `OCELOT_1.0` C99 ABI (`head_moments = 12` Gold G12, `mtu_bytes = 1,408 B`, fixed `max_diff = 100,000`, `blind_geom16` blind retry schedule, ordered contiguous-prefix `OCSY 1.0` frames, `0` feedback packets, `0` hot-path heap allocations, `100%` exact `DualVtc128`-verified recovery across all `194` unique records in [`results/ocelot_sync_9980x.jsonl`](results/ocelot_sync_9980x.jsonl)) on `AMD Ryzen Threadripper 9980X` (`1T` pinned `taskset -c 1`, `8T` pinned single-CCD `taskset -c 56–63`, `GCC 13.3 -O3 -fno-exceptions -fno-rtti -fno-lto`):

- **Separated Wire Accounting (`OCSY Frame B` vs `Payload B`):** Every `OCSY` `1.0` frame carries a `16 B` header (`+ 16 B` `DualVtc128` on Frame 0). The tables below report **both** full transmitted `OCSY 1.0` wire frame bytes (`Datagram` column = application-layer `OCSY` frames including `16 B` per-frame headers and Frame 0's `16 B` `DualVtc128`, excluding outer IP/UDP/QUIC transport headers) and **consumed payload prefix bytes** (`payload_bytes`, excluding `16 B` per-frame headers and Frame 0's `16 B` `DualVtc128` verifier). All measured `0 <= d <= 100` `8 B` configurations complete inside **one `1,408 B` datagram** (`1,376 B` payload). In borrowed mode at `d = 1,000 / 10,000 / 100,000`, `8 B` payload efficiency reaches **`9.728` / `9.325` / `9.187 B/diff`** (`8.718 B/diff` minimum observed at `d = 36,721`; stateless reaches a `d >= 1,000` local maximum of `10.197 B/diff` at `d = 1,500` and `9.187 B/diff` at `d = 100,000`), and `32 B` payload efficiency reaches **`34.784` / `34.102` / `33.046 B/diff`** (`1.033×` raw key width at `d = 100,000`; stateless reaches `34.669 B/diff` at `d = 100,000`).
- **Separated Memory Accounting (`Engine + MT` vs `Owned Index`):** `Dec + 8T` reports the combined Plane-1/Plane-2 overlaid decoder engine arena (`dec_engine_bytes`) plus `8`-thread worker scratch (`dec_mt_scratch_bytes`), staying strictly below **`16 MiB`** across the entire `d = 0..100,000` range at fixed `max_diff = 100,000` (`12.42 MiB` on `8 B` borrowed, `12.51 MiB` on `8 B` stateless, `15.56 MiB` on `32 B` borrowed, and `15.75 MiB` on `32 B` stateless). When sorted-view mode (`OCELOT_STORAGE_SORTED_VIEW`, bound once in unsigned bytewise `memcmp` order via `ocelot_sync_decoder_set_sorted_local`) or stateless mod-4 mode (`OCELOT_ORIENT_MOD4` + `OCELOT_STORAGE_NONE`) is selected, internal key-index storage is **`0.00 MiB`**; optional owned-index mode (`OCELOT_STORAGE_OWNED_INDEX`, `N ≈ 1,000,000` with benchmark capacity `max_keys = 1,100,064`, sizing `4,194,304` open-addressed slots = `37,748,736 B`) reports its `36.00 MiB` full-key table separately under `Owned Index`.
- **Multi-Thread Worker Attribution (`threads = 8`):** In Section 4.1, sender ingestion (`Enc 8T`), local receiver ingestion (`Loc 8T`), and decoding (`Dec <=8T`) run across `8` pinned CCD-7 workers bound via `ocelot_exec_t` (the unified ABI supports `1..64` workers via `OCELOT_SYNC_MAX_THREADS = 64`, with parallel 32-shard owned-index insertion and `max_diff`-free HKDF session binding; decode sub-stages parallelize at $`d \ge 512`$ in local group elimination, $`\ge 2{,}048`$ items in global solution substitution, `2–4` workers on trailing M4RI slabs, and $`\ge 1{,}024`$ items in commit key recovery). Note that `Dec <=8T` includes all receiver-observable `blind_geom16` retry checkpoints accumulated up to convergence, and `README.md` quotes both payload and datagram `B/diff` when summarizing sync wire overhead.

### 4.1 Single-CCD `8`-Worker Configuration Across $`d = 0 \dots 100{,}000`$ ($`N \approx 1{,}000{,}000`$, `MTU = 1,408 B`, Fixed `max_diff = 100,000`)

| True $`d`$ | Key | Membership Mode | Frames | Datagram (`B/diff`) | Payload (`B/diff`) | Enc `8T` (`ms`) | Loc `8T` (`ms`) | Dec `<=8T` (`ms`) | `Dec + 8T` RAM |
| ---: | :---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `0` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 28.60 | 14.65 | 15.00 | `12.42 MiB` |
| `10` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 28.34 | 14.59 | 14.85 | `12.42 MiB` |
| `24` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 28.95 | 14.64 | 14.83 | `12.42 MiB` |
| `100` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (`14.080`) | `1,376 B` (`13.760`) | 28.46 | 14.64 | 14.96 | `12.42 MiB` |
| `350` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `3` | `4,224 B` (`12.069`) | `4,160 B` (`11.886`) | 28.60 | 14.62 | 18.08 | `12.42 MiB` |
| `1,000` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `7` | `9,856 B` (`9.856`) | `9,728 B` (`9.728`) | 28.48 | 14.65 | 24.67 | `12.42 MiB` |
| `2,048` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `14` | `19,712 B` (`9.625`) | `19,472 B` (`9.508`) | 28.57 | 14.64 | 36.02 | `12.42 MiB` |
| `4,096` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `27` | `38,016 B` (`9.281`) | `37,568 B` (`9.172`) | 28.68 | 14.64 | 49.33 | `12.42 MiB` |
| `10,000` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `67` | `94,336 B` (`9.434`) | `93,248 B` (`9.325`) | 29.22 | 14.64 | 74.45 | `12.42 MiB` |
| `36,721` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `230` | `323,840 B` (`8.819`) | `320,144 B` (`8.718`) | 29.88 | 14.47 | 138.31 | `12.42 MiB` |
| `50,000` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `335` | `471,680 B` (`9.434`) | `466,304 B` (`9.326`) | 30.34 | 14.46 | 146.36 | `12.42 MiB` |
| `75,000` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `485` | `682,880 B` (`9.105`) | `675,104 B` (`9.001`) | 31.18 | 14.56 | 177.60 | `12.42 MiB` |
| `100,000` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `660` | `929,280 B` (`9.293`) | `918,704 B` (`9.187`) | 32.21 | 14.58 | 221.75 | `12.42 MiB` |
| `0` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 33.25 | 17.56 | 15.10 | `12.51 MiB` |
| `10` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 33.13 | 17.61 | 15.34 | `12.51 MiB` |
| `24` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 33.18 | 17.61 | 15.19 | `12.51 MiB` |
| `100` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`14.080`) | `1,376 B` (`13.760`) | 33.37 | 17.57 | 15.86 | `12.51 MiB` |
| `350` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `3` | `4,224 B` (`12.069`) | `4,160 B` (`11.886`) | 33.20 | 17.85 | 16.14 | `12.51 MiB` |
| `1,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `7` | `9,856 B` (`9.856`) | `9,728 B` (`9.728`) | 33.79 | 17.95 | 16.80 | `12.51 MiB` |
| `2,048` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `14` | `19,712 B` (`9.625`) | `19,472 B` (`9.508`) | 33.47 | 17.84 | 18.25 | `12.51 MiB` |
| `4,096` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `27` | `38,016 B` (`9.281`) | `37,568 B` (`9.172`) | 33.03 | 17.88 | 20.00 | `12.51 MiB` |
| `10,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `67` | `94,336 B` (`9.434`) | `93,248 B` (`9.325`) | 33.17 | 17.84 | 27.09 | `12.51 MiB` |
| `36,721` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `245` | `344,960 B` (`9.394`) | `341,024 B` (`9.287`) | 34.52 | 17.72 | 57.37 | `12.51 MiB` |
| `50,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `335` | `471,680 B` (`9.434`) | `466,304 B` (`9.326`) | 34.81 | 17.82 | 64.26 | `12.51 MiB` |
| `75,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `485` | `682,880 B` (`9.105`) | `675,104 B` (`9.001`) | 35.61 | 17.83 | 88.25 | `12.51 MiB` |
| `100,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `660` | `929,280 B` (`9.293`) | `918,704 B` (`9.187`) | 36.37 | 17.84 | 119.71 | `12.51 MiB` |
| `0` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 39.12 | 15.17 | 27.15 | `15.56 MiB` |
| `10` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 38.74 | 15.19 | 27.33 | `15.56 MiB` |
| `24` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 38.96 | 15.15 | 27.24 | `15.56 MiB` |
| `100` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `3` | `4,224 B` (`42.240`) | `4,160 B` (`41.600`) | 39.37 | 15.14 | 35.56 | `15.56 MiB` |
| `350` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `9` | `12,672 B` (`36.206`) | `12,512 B` (`35.749`) | 38.67 | 15.17 | 56.27 | `15.56 MiB` |
| `1,000` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `25` | `35,200 B` (`35.200`) | `34,784 B` (`34.784`) | 39.02 | 15.14 | 81.25 | `15.56 MiB` |
| `2,048` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `51` | `71,808 B` (`35.062`) | `70,976 B` (`34.656`) | 39.54 | 15.18 | 113.21 | `15.56 MiB` |
| `4,096` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `100` | `140,800 B` (`34.375`) | `139,184 B` (`33.980`) | 39.35 | 15.20 | 138.47 | `15.56 MiB` |
| `10,000` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `245` | `344,960 B` (`34.496`) | `341,024 B` (`34.102`) | 40.18 | 15.48 | 182.40 | `15.56 MiB` |
| `36,721` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `896` | `1,261,568 B` (`34.355`) | `1,247,216 B` (`33.965`) | 42.89 | 15.15 | 273.27 | `15.56 MiB` |
| `50,000` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1216` | `1,712,128 B` (`34.243`) | `1,692,656 B` (`33.853`) | 44.58 | 15.27 | 296.99 | `15.56 MiB` |
| `75,000` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1861` | `2,620,288 B` (`34.937`) | `2,590,496 B` (`34.540`) | 47.47 | 15.31 | 343.92 | `15.56 MiB` |
| `100,000` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `2374` | `3,342,592 B` (`33.426`) | `3,304,592 B` (`33.046`) | 50.32 | 15.21 | 389.56 | `15.56 MiB` |
| `0` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 44.36 | 18.37 | 25.08 | `15.75 MiB` |
| `10` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 43.87 | 18.41 | 24.89 | `15.75 MiB` |
| `24` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 43.89 | 18.41 | 24.92 | `15.75 MiB` |
| `100` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `3` | `4,224 B` (`42.240`) | `4,160 B` (`41.600`) | 43.80 | 18.48 | 25.03 | `15.75 MiB` |
| `350` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `9` | `12,672 B` (`36.206`) | `12,512 B` (`35.749`) | 44.19 | 18.39 | 25.49 | `15.75 MiB` |
| `1,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `25` | `35,200 B` (`35.200`) | `34,784 B` (`34.784`) | 43.75 | 18.40 | 26.72 | `15.75 MiB` |
| `2,048` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `51` | `71,808 B` (`35.062`) | `70,976 B` (`34.656`) | 44.17 | 18.43 | 28.24 | `15.75 MiB` |
| `4,096` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `100` | `140,800 B` (`34.375`) | `139,184 B` (`33.980`) | 44.10 | 18.40 | 30.43 | `15.75 MiB` |
| `10,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `245` | `344,960 B` (`34.496`) | `341,024 B` (`34.102`) | 44.89 | 18.42 | 37.88 | `15.75 MiB` |
| `36,721` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `896` | `1,261,568 B` (`34.355`) | `1,247,216 B` (`33.965`) | 48.64 | 18.42 | 78.20 | `15.75 MiB` |
| `50,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1216` | `1,712,128 B` (`34.243`) | `1,692,656 B` (`33.853`) | 49.88 | 18.34 | 88.85 | `15.75 MiB` |
| `75,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1861` | `2,620,288 B` (`34.937`) | `2,590,496 B` (`34.540`) | 53.26 | 18.38 | 117.18 | `15.75 MiB` |
| `100,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `2491` | `3,506,793 B` (`35.068`) | `3,466,921 B` (`34.669`) | 56.17 | 18.25 | 148.04 | `15.75 MiB` |

### 4.2 Single-Thread (`1T`) Baseline & Membership Storage Breakdown ($`N \approx 1{,}000{,}000`$, Fixed `max_diff = 100,000`)

| True $`d`$ | Key | Membership Mode | Payload | Payload `B/diff` | Enc `1T` (`ms`) | Loc `1T` (`ms`) | Dec `1T` (`ms`) | Engine Arena | Owned Index |
| ---: | :---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `0` | `8 B` | Borrowed sorted (`s=0`) | `1,376 B` | — | 36.64 | 22.93 | 13.76 | `10.67 MiB` | `0.00 MiB` |
| `100` | `8 B` | Borrowed sorted (`s=0`) | `1,376 B` | `13.760` | 36.81 | 23.43 | 14.08 | `10.67 MiB` | `0.00 MiB` |
| `1,000` | `8 B` | Borrowed sorted (`s=0`) | `9,728 B` | `9.728` | 35.99 | 22.89 | 22.91 | `10.67 MiB` | `0.00 MiB` |
| `10,000` | `8 B` | Borrowed sorted (`s=0`) | `93,248 B` | `9.325` | 36.70 | 22.94 | 73.88 | `10.67 MiB` | `0.00 MiB` |
| `100,000` | `8 B` | Borrowed sorted (`s=0`) | `918,704 B` | `9.187` | 39.59 | 23.00 | 295.10 | `10.67 MiB` | `0.00 MiB` |
| `0` | `8 B` | Stateless mod-4 (`s=1`) | `1,376 B` | — | 62.26 | 47.05 | 14.01 | `10.76 MiB` | `0.00 MiB` |
| `100` | `8 B` | Stateless mod-4 (`s=1`) | `1,376 B` | `13.760` | 62.23 | 46.72 | 14.38 | `10.76 MiB` | `0.00 MiB` |
| `1,000` | `8 B` | Stateless mod-4 (`s=1`) | `9,728 B` | `9.728` | 62.59 | 46.99 | 15.18 | `10.76 MiB` | `0.00 MiB` |
| `10,000` | `8 B` | Stateless mod-4 (`s=1`) | `93,248 B` | `9.325` | 62.90 | 47.30 | 28.99 | `10.76 MiB` | `0.00 MiB` |
| `100,000` | `8 B` | Stateless mod-4 (`s=1`) | `918,704 B` | `9.187` | 65.58 | 47.09 | 191.84 | `10.76 MiB` | `0.00 MiB` |
| `0` | `8 B` | Owned hash index (`s=0`) | `1,376 B` | — | 37.55 | 56.62 | 12.71 | `10.67 MiB` | `36.00 MiB` |
| `100` | `8 B` | Owned hash index (`s=0`) | `1,376 B` | `13.760` | 37.18 | 55.54 | 12.58 | `10.67 MiB` | `36.00 MiB` |
| `1,000` | `8 B` | Owned hash index (`s=0`) | `9,728 B` | `9.728` | 37.24 | 56.69 | 13.64 | `10.67 MiB` | `36.00 MiB` |
| `10,000` | `8 B` | Owned hash index (`s=0`) | `93,248 B` | `9.325` | 38.23 | 57.12 | 27.05 | `10.67 MiB` | `36.00 MiB` |
| `100,000` | `8 B` | Owned hash index (`s=0`) | `918,704 B` | `9.187` | 41.61 | 57.52 | 202.31 | `10.67 MiB` | `36.00 MiB` |
| `0` | `32 B` | Borrowed sorted (`s=0`) | `1,376 B` | — | 48.24 | 27.50 | 25.09 | `13.81 MiB` | `0.00 MiB` |
| `100` | `32 B` | Borrowed sorted (`s=0`) | `4,160 B` | `41.600` | 49.68 | 28.47 | 32.17 | `13.81 MiB` | `0.00 MiB` |
| `1,000` | `32 B` | Borrowed sorted (`s=0`) | `34,784 B` | `34.784` | 50.04 | 28.36 | 78.44 | `13.81 MiB` | `0.00 MiB` |
| `10,000` | `32 B` | Borrowed sorted (`s=0`) | `341,024 B` | `34.102` | 51.52 | 27.99 | 159.09 | `13.81 MiB` | `0.00 MiB` |
| `100,000` | `32 B` | Borrowed sorted (`s=0`) | `3,304,592 B` | `33.046` | 60.01 | 27.68 | 479.59 | `13.81 MiB` | `0.00 MiB` |
| `0` | `32 B` | Stateless mod-4 (`s=1`) | `1,376 B` | — | 74.27 | 52.01 | 23.07 | `14.00 MiB` | `0.00 MiB` |
| `100` | `32 B` | Stateless mod-4 (`s=1`) | `4,160 B` | `41.600` | 74.22 | 51.74 | 23.34 | `14.00 MiB` | `0.00 MiB` |
| `1,000` | `32 B` | Stateless mod-4 (`s=1`) | `34,784 B` | `34.784` | 74.62 | 52.10 | 24.69 | `14.00 MiB` | `0.00 MiB` |
| `10,000` | `32 B` | Stateless mod-4 (`s=1`) | `341,024 B` | `34.102` | 75.59 | 51.93 | 40.06 | `14.00 MiB` | `0.00 MiB` |
| `100,000` | `32 B` | Stateless mod-4 (`s=1`) | `3,466,921 B` | `34.669` | 86.58 | 51.96 | 228.05 | `14.00 MiB` | `0.00 MiB` |

### 4.3 `ocelot_sync_*` Runtime `SIMD` Scaling ($`N \approx 1{,}000{,}000, d = 1{,}000`$, `1T`, Borrowed Mode)

| Runtime Tier (`ocelot_isa_t`) | `8 B` Enc (`ms`) | `8 B` Speedup | `8 B` Dec (`ms`) | `32 B` Enc (`ms`) | `32 B` Speedup | `32 B` Dec (`ms`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `OCELOT_ISA_SCALAR` | 237.21 | `1.0×` | 25.26 | 404.36 | `1.0×` | 85.85 |
| `OCELOT_ISA_SSSE3` (`+PCLMUL` on PCLMUL hosts; pure `SSSE3` fallback when absent) | 275.89 | `0.9×` | 24.75 | 298.09 | `1.4×` | 79.02 |
| `OCELOT_ISA_AVX2` (`+PCLMUL +AES-NI`) | 98.21 | `2.4×` | 22.99 | 116.82 | `3.5×` | 76.41 |
| `OCELOT_ISA_AVX2_GFNI` (`+GFNI +VAES +VPCLMUL`) | 92.47 | `2.6×` | 22.92 | 109.14 | `3.7×` | 77.16 |
| `OCELOT_ISA_AVX512` (`+VPCLMUL +AES-NI`) | 44.01 | `5.4×` | 21.82 | 63.59 | `6.4×` | 78.41 |
| **`OCELOT_ISA_AVX512_GFNI_VAES`** | 35.99 | `6.6×` | 22.91 | 50.04 | `8.1×` | 78.44 |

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
| **Erlay** (`4 B, N=4K, d=64`) | `ocelot / pair3_aes` | `1T` | `5` | `1,312 B` (`20.50`) | 1 | 0.07 | 0.01 | 0.08 | 0.15 |
| **Erlay** (`4 B, N=4K, d=64`) | `ocelot / pair3_pkt0_aes` | `1T` | `5` | `1,568 B` (`24.50`) | 1 | 0.09 | 0.04 | 0.13 | 0.25 |
| **Erlay** (`4 B, N=4K, d=64`) | `riblt_go / streaming` | `1T` | `3` | `1,908 B` (`29.81`) | 1 | 1.83 | 1.77 | 3.61 | 3.68 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `35,052 B` (`35.05`) | 3 | 19.90 | 0.41 | 20.30 | 39.85 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` | `5` | `44,840 B` (`44.84`) | 1 | 2.84 | 0.31 | 3.15 | 6.02 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `8T` | `5` | `44,840 B` (`44.84`) | 1 | 0.40 | 0.34 | 0.74 | 3.85 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` | `5` | `45,960 B` (`45.96`) | 1 | 2.85 | 0.32 | 3.17 | 6.06 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `8T` | `5` | `45,960 B` (`45.96`) | 1 | 0.40 | 0.34 | 0.75 | 3.86 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `123,505 B` (`123.50`) | 3 | 21.00 | 1.51 | 22.49 | 42.28 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` | `5` | `43,720 B` (`43.72`) | 1 | 2.85 | 0.31 | 3.15 | 6.02 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `8T` | `5` | `43,720 B` (`43.72`) | 1 | 0.41 | 0.34 | 0.74 | 3.84 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `785,981 B` (`785.98`) | 2 | 24.17 | 6.53 | 30.70 | 50.35 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `ocelot / pair3_aes` | `1T` | `5` | `27,144 B` (`13.57`) | 1 | 4.26 | 0.49 | 4.75 | 8.97 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `ocelot / pair3_aes` | `8T` | `5` | `27,144 B` (`13.57`) | 1 | 0.62 | 0.53 | 1.14 | 5.73 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `ocelot / singleton_s3_aes` | `1T` | `5` | `37,016 B` (`18.51`) | 2 | 9.94 | 0.49 | 10.43 | 20.44 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `riblt_go / sketch`\* | `1T` | `3` | `86,784 B` (`43.39`) | 1 | 41.94 | 1.24 | 43.19 | 84.08 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `self_sizing / self_sizing` | `1T` | `3` | `133,456 B` (`66.73`) | 2 | 9.46 | 0.13 | 9.59 | 19.29 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `ocelot / pair3_aes` | `1T` | `5` | `21,320 B` (`42.64`) | 1 | 2.85 | 0.15 | 3.00 | 5.86 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `ocelot / pair3_aes` | `8T` | `5` | `21,320 B` (`42.64`) | 1 | 0.41 | 0.17 | 0.57 | 3.69 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `riblt_rust_stream / streaming` | `1T` | `3` | `32,264 B` (`64.53`) | 1 | 89.88 | 86.95 | 176.98 | 179.84 |

> [!NOTE]
> **Mempool Churn & Continuation Streaming:** On `N = 250,000, d = 2,000` (`profile_c_mempool`, `churn`), `ocelot_stream` `PAIR3_21B` sustains `113.3 ns/insert` (`187.2 ns/insert` on `riblt_go/sketch`) and reconciles in `1 RTT` at **`13.57 B/diff`** (`27,144 B`, `0.49 ms` decode). When `SINGLETON_13B+S3`'s initial `2,048`-cell prefix is below the 2-core peeling threshold for $`d = 2{,}000`$, Ocelot streams continuation cells over the same `session_id` without discarding Frame 0, finishing in `2 RTT` at **`18.51 B/diff`** (`37,016 B`, `0.49 ms` decode).

---

## 6. `ocelot_stream_*` Runtime `SIMD` Scaling & Cross-Architecture Parity (`N = 1,000,000, d = 1,000`, `1T`)

![Ocelot Runtime SIMD Scaling Across x86-64 Tiers](docs/charts/ocelot_isa_scaling.png)

| Runtime Tier (`ocelot_isa_t`) | `8 B` Build (`ms`) | `8 B` Speedup | `8 B` Decode | `32 B` Build (`ms`) | `32 B` Speedup | `32 B` Decode |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `OCELOT_ISA_SCALAR` | 303.22 | `1.0×` | `1332.1 µs` | 953.01 | `1.0×` | `3723.5 µs` |
| `OCELOT_ISA_SSSE3` (`+PCLMUL`) | 158.49 | `1.9×` | `586.0 µs` | 424.89 | `2.2×` | `1728.4 µs` |
| `OCELOT_ISA_AVX2` (`+AES-NI`) | 40.92 | `7.4×` | `300.1 µs` | 54.43 | `17.5×` | `401.2 µs` |
| `OCELOT_ISA_AVX2_GFNI` (`+GFNI +VAES`) | 39.15 | `7.7×` | `301.7 µs` | 48.11 | `19.8×` | `384.2 µs` |
| `OCELOT_ISA_AVX512` (`+VPCLMUL`) | 18.04 | `16.8×` | `280.7 µs` | 33.56 | `28.4×` | `385.7 µs` |
| **`OCELOT_ISA_AVX512_GFNI_VAES`** | 16.96 | `17.9×` | `247.6 µs` | 30.11 | `31.6×` | `340.3 µs` |

- **Bit-Exact Cross-ISA & Cross-Target Verification:** `test_simd_kats` verifies byte-for-byte wire, M4RI, and diff equivalence across all `6` live x86-64 tiers (`OCELOT_ISA_SCALAR`, `OCELOT_ISA_SSSE3` including both `+PCLMUL` `SSSE3` and pure-`SSSE3` Karatsuba fallback tables, `OCELOT_ISA_AVX2`, `OCELOT_ISA_AVX2_GFNI`, `OCELOT_ISA_AVX512`, `OCELOT_ISA_AVX512_GFNI_VAES`), while `ARM64` (`OCELOT_ISA_NEON_V80` baseline with `0` Crypto/SVE instructions and runtime-gated `OCELOT_ISA_NEON_PMULL`, verified on bare-metal `Neoverse-V2` `64 KiB`-page hardware and `qemu-aarch64`) and `OCELOT_ISA_WASM_SIMD128` (Node.js V8) are verified via cross-toolchain execution. Default `ctest` invokes `test_adversarial_fuzz --scale-div 10` (`300,000` sessions: `100,000` `ocelot_stream_*` + `200,000` `ocelot_sync_*`), while full-scale qualification (`test_adversarial_fuzz --scale-div 1`) runs **`3,000,000` sessions** (`1,000,000` `ocelot_stream_*` + `2,000,000` `ocelot_sync_*`) with an armed hot-allocation guard (`0` observed silent false reconciliations, `0` unexpected valid rejections, `0` hot-path heap allocations).

---

## 7. Pinned Competitor Revisions & Chart Regeneration

All nine open-source competitors are pinned to exact 40-hex commit SHAs in [`bench/competitors.lock`](bench/competitors.lock): `bitcoin-core/minisketch` (`d44dca4e`), `Bulk-trade/bulksketch` (`e17aa97f`), `djwj233/XYZ-Sketch` (`0a963d6a`), `whitewum/self-sizing` (`8224a813`), `yangl1996/riblt` (`4afa6bc0`), `hoytech/riblet` (`bfdb52a4`), `hoytech/negentropy` (`fe0bb8ad`), `samWighton/rateless_iblt` (`e71c26b4`), and `ngerakines/riblt-rs` (`d0737aee`).

To validate [`results/ocelot_shootout_9980x.jsonl`](results/ocelot_shootout_9980x.jsonl) and regenerate the four shootout charts fail-closed:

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
