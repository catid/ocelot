# Ocelot Benchmark Report

This report documents the set-reconciliation measurements supporting [`README.md`](README.md) and the four charts under `docs/charts/`. Every open-source streaming shootout number is derived directly from validated `OCELOT01` JSONL records ([`results/ocelot_shootout_9980x.jsonl`](results/ocelot_shootout_9980x.jsonl), checked via `bench/scripts/validate_results.py`: `343` records, `0` validation errors, `100%` `verification == "exact_match"`, and `hot_allocations == 0` across all `215` Ocelot records), and every one-way rateless synchronization number is derived directly from validated `ocelot_sync_v1` JSONL records ([`results/ocelot_sync_9980x.jsonl`](results/ocelot_sync_9980x.jsonl), checked via `bench/scripts/validate_sync_results.py --require-pub-grid`: `194` unique records, `0` validation errors, `100%` `verification == "exact_match"`, and `dec_engine_bytes + dec_mt_scratch_bytes < 16 MiB`).

---

## 1. Provenance, Methodology & Metric Definitions

- **Measured Host:** `AMD Ryzen Threadripper 9980X (Zen 5, 64-Core)` (`host=work`, `architecture=x86_64`, Linux, pinned `taskset -c 16` for `1T` and single-CCD `taskset -c 16–23` for `8T`, GCC 13.3 `-O3 -DNDEBUG`, `PGO=OFF`, `-fno-lto`, Rust `--release -C target-cpu=native`, Go `GOAMD64=v4 CGO_ENABLED=0`).
- **Dataset Provenance:**
  - **Streaming Coded-Cell Shootout (`results/ocelot_shootout_9980x.jsonl`):** `343` canonical `OCELOT01` records (`run_id = ocelot_9980x_2d89e0cd`) comparing `ocelot_stream_*` against nine pinned open-source implementations and two suite controls across Erlay, Nostr, Mempool, and CRDT profiles. On `profile_b_nostr` `32 B` `pair3_aes` `8T`, an initial pass observed a `5.196 ms` OS scheduling transient; the certified JSONL (`trial = 44`, lines `164–168`, five pinned repetitions `4.039–4.053 ms`) records the `4.045 ms` (`4.05 ms`) sender median.
  - **One-Way Rateless Sync Dataset (`results/ocelot_sync_9980x.jsonl`):** `194` canonical `ocelot_sync_v1` records (`OCELOT_SYNC_PROFILE_GOLD` / `G12`, `mtu_bytes = 1,408 B`, `5` repetitions per cell, deterministic workload seed `0x6A09E667F3BCC909 + d`, `0` feedback packets) covering `4 × 26` single-CCD `8`-worker sweeps (`8 B` and `32 B` across `stateful_borrowed` and `stateless`) and `15 × 6` `1T` sweeps across all six x86-64 `OCELOT_ISA_*` tiers and membership modes. **Scheduling & capacity disclosure:** This checked-in baseline was captured with oracle-provisioned capacity (`max_diff = 64` at `d = 0`, `min(100000, d + max(128, floor(d/4)))` for `d > 0`) and an oracle-seeded initial decode checkpoint (`d * key_bytes + floor(0.7 * d)` payload bytes followed by `+3.125%` retry increments). `bench_ocelot_sync` now defaults to workload-independent `--max-diff 100000` and receiver-observable `blind_geom16` retry scheduling (retaining `--oracle-schedule` strictly for baseline reproduction).
- **Timing Definitions (`steady_clock`):**
  - **Sender (`build_a + encode`):** Per-repetition median of `(build_a_ns + encode_ns)` on Peer A. For `8T` shootout entries, sender ingestion uses `8` threads (`ocelot_stream_encoder_ingest_batch_mt`) while receiver ingestion (`build_b`) runs single-threaded (`1T`).
  - **Receiver Build (`build_b`):** Cold local-set ingestion time on Peer B.
  - **Decode (`decode`) & Extraction (`verify`):** `decode` measures peeling or algebraic solve plus Verify-Then-Commit (`VTC`) integrity checking on Peer B, while the benchmark adapter charges `ocelot_stream_decoder_extract_diff` output copying (`0.090–1.362 µs` observed across `d = 1,000` records; `0.120 µs` median on `8 B` AUTO AES) to `verify_ns` inside `total7`.
  - **Active Subtotal (`sub3`):** Per-repetition median of `(build_a_ns + encode_ns + decode_ns)` — plotted in `docs/charts/ocelot_cpu_speed.png` and `docs/charts/ocelot_profiles.png` (Panel D). Because each column is an independent median across repetitions, `median(build_a + encode) + median(decode)` can differ slightly from `median(build_a + encode + decode)` (typically `<= 0.05 ms` on sub-`50 ms` rows, and up to `0.782 ms` on multi-hundred-millisecond competitors such as `32 B` `riblt_rust / block` at `832.18 ms` vs `832.97 ms`).
  - **Full-Session Total (`total7`):** Per-repetition median of all seven recorded components (`build_a + build_b + encode + serialize + deserialize + decode + verify`), capturing total sequential CPU work across both peers.
- **Sizing Policies:**
  - **Streaming (unknown $`d`$):** Initial frame size does not read true $`d = \lvert A \triangle B \rvert`$.
  - **One-Way Rateless Sync (`ocelot_sync_*`, `OCSY` `1.0`):** Unidirectional datagram stream with zero feedback packets; Section 4 reports the checked-in oracle-scheduled `9980X` baseline (`bench_ocelot_sync` defaults to blind receiver-observable retry scheduling at fixed `--max-diff`).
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
| **`ocelot_stream` `PAIR3_20B`** (AES) | Streaming (unknown $`d`$) | `1T` | `5` | `13,144 B` (`13.14`) | 1 | 18.66 | 18.49 | 0.26 (`261.0 µs`) | 18.92 | 37.43 |
| **`ocelot_stream` `PAIR3_21B`** (AES) | Streaming (unknown $`d`$) | `1T` | `5` | `13,768 B` (`13.77`) | 1 | 18.37 | 18.15 | 0.26 (`264.9 µs`) | 18.64 | 36.77 |
| **`ocelot_stream` `PAIR3_21B`** (AES, `8T`) | Streaming (unknown $`d`$) | `8T` | `5` | `13,768 B` (`13.77`) | 1 | 2.34 | 18.45 | 0.26 (`259.7 µs`) | 2.60 | 21.06 |
| **`ocelot_stream` `PAIR3_21B`** (SipHash) | Streaming (unknown $`d`$) | `1T` | `5` | `14,472 B` (`14.47`) | 1 | 21.85 | 21.82 | 0.26 (`255.7 µs`) | 22.10 | 43.92 |
| **`ocelot_stream` `PAIR3` Prefix** (AES)\* | Fixed prefix (oracle $`d`$) | `1T` | `5` | `15,840 B` (`15.84`) | 1 | 16.23 | 16.45 | 0.21 (`212.7 µs`) | 16.44 | 32.90 |
| **`ocelot_stream` `PAIR3` Prefix** (AES, `8T`)\* | Fixed prefix (oracle $`d`$) | `8T` | `5` | `15,840 B` (`15.84`) | 1 | 2.04 | 15.95 | 0.21 (`211.1 µs`) | 2.25 | 18.20 |
| **`ocelot_stream` `SINGLETON_13B+S3`** (AES) | Streaming (unknown $`d`$) | `1T` | `5` | `18,864 B` (`18.86`) | 1 | 19.85 | 19.77 | 0.21 (`206.1 µs`) | 20.05 | 39.84 |
| **`ocelot_stream` `SINGLETON_13B+S3`** (AES, `8T`) | Streaming (unknown $`d`$) | `8T` | `5` | `18,864 B` (`18.86`) | 1 | 2.53 | 20.00 | 0.21 (`206.0 µs`) | 2.73 | 22.74 |
| **`ocelot_stream` `SINGLETON_13B+S3`** (SipHash) | Streaming (unknown $`d`$) | `1T` | `5` | `18,640 B` (`18.64`) | 1 | 23.28 | 23.46 | 0.22 (`218.7 µs`) | 23.50 | 46.98 |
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
| **`ocelot_stream` `KEY256_PAIR3`** (AES) | Streaming (unknown $`d`$) | `1T` | `5` | `44,840 B` (`44.84`) | 1 | 32.20 | 32.20 | 0.36 (`361.9 µs`) | 32.57 | 64.78 |
| **`ocelot_stream` `KEY256_PAIR3`** (AES, `8T`) | Streaming (unknown $`d`$) | `8T` | `5` | `44,840 B` (`44.84`) | 1 | 4.05 | 32.71 | 0.36 (`359.0 µs`) | 4.41 | 37.13 |
| **`ocelot_stream` `KEY256_PAIR3`** (SipHash) | Streaming (unknown $`d`$) | `1T` | `5` | `45,960 B` (`45.96`) | 1 | 42.38 | 42.35 | 0.38 (`381.1 µs`) | 42.77 | 85.14 |
| **`ocelot_stream` `KEY256_PAIR3` Prefix** (AES)\* | Fixed prefix (oracle $`d`$) | `1T` | `5` | `51,936 B` (`51.94`) | 1 | 29.15 | 29.47 | 0.30 (`301.4 µs`) | 29.45 | 58.92 |
| **`ocelot_stream` `KEY256_PAIR3` Prefix** (AES, `8T`)\* | Fixed prefix (oracle $`d`$) | `8T` | `5` | `51,936 B` (`51.94`) | 1 | 3.73 | 30.00 | 0.31 (`306.3 µs`) | 4.04 | 34.06 |
| **`ocelot_stream` `KEY256_40B+S3`** (AES) | Streaming (unknown $`d`$) | `1T` | `5` | `57,800 B` (`57.80`) | 1 | 31.33 | 31.61 | 0.29 (`289.2 µs`) | 31.62 | 63.25 |
| **`ocelot_stream` `KEY256_40B+S3`** (AES, `8T`) | Streaming (unknown $`d`$) | `8T` | `5` | `57,800 B` (`57.80`) | 1 | 4.01 | 31.28 | 0.29 (`292.8 µs`) | 4.31 | 35.62 |
| `fixed_iblt / oracle_135`\* | Fixed `IBLT` (oracle $`d`$) | `1T` | `3` | `59,400 B` (`59.40`) | 1 | 16.96 | 16.97 | 0.08 (`77.3 µs`) | 17.04 | 34.01 |
| `riblt_go / sketch`\* | Fixed sketch (oracle $`d`$) | `1T` | `3` | `87,168 B` (`87.17`) | 1 | 298.66 | 299.43 | 0.68 (`678.0 µs`) | 299.34 | 598.80 |
| `riblt_rust / block`\* | Fixed block (oracle $`d`$) | `1T` | `3` | `87,168 B` (`87.17`) | 1 | 502.06 | 53.33 | 330.12 (`330121.1 µs`) | 832.97 | 886.31 |
| `riblet / fixed_prefix`\* | Fixed prefix (oracle $`d`$) | `1T` | `3` | `104,264 B` (`104.26`) | 1 | 628.27 | 629.35 | 1.32 (`1323.3 µs`) | 629.63 | 1259.35 |
| `negentropy / vector_unsorted` | Range split (3-round) | `1T` | `3` | `1,342,527 B` (`1342.53`) | 3 | 109.42 | 74.69 | 25.47 (`25471.7 µs`) | 134.89 | 209.42 |
| `negentropy / btree_mem` | Range split (3-round) | `1T` | `3` | `1,342,527 B` (`1342.53`) | 3 | 354.82 | 330.29 | 27.92 (`27921.1 µs`) | 382.74 | 713.98 |

---

## 4. One-Way Rateless Sync (`ocelot_sync_*`, `OCSY` `1.0`, Side Cardinality $`N \approx 1{,}000{,}000`$)

![Ocelot One-Way Rateless Sync Wire Efficiency and 8-Core Decode Scaling](docs/charts/ocelot_sync_rateless.png)

Measured through the public `22`-function `ocelot_sync_*` C99 API (`OCELOT_SYNC_PROFILE_GOLD` / `G12`, `mtu_bytes = 1,408 B`, `0` feedback packets, `0` hot-path heap allocations, `100%` exact `DualVtc128`-verified recovery across all `194` unique records in [`results/ocelot_sync_9980x.jsonl`](results/ocelot_sync_9980x.jsonl)) on `AMD Ryzen Threadripper 9980X` (`1T` pinned `taskset -c 16`, `8T` pinned single-CCD `taskset -c 16–23`, `GCC 13.3 -O3 -fno-exceptions -fno-rtti -fno-lto`):

- **Separated Wire Accounting (`Datagram B` vs `Payload B`):** Every `OCSY` `1.0` frame carries a `16 B` header (`+ 16 B` `DualVtc128` on Frame 0). The tables below report **both** full transmitted UDP/QUIC datagram bytes and **consumed payload prefix bytes** (`payload_bytes`, excluding `16 B` per-frame headers and Frame 0's `16 B` `DualVtc128` verifier). All `0 <= d <= 100` `8 B` reconciliations complete inside **one `1,408 B` datagram** (`1,376 B` payload). In borrowed mode at `d = 1,000 / 10,000 / 100,000`, `8 B` payload efficiency reaches **`9.728` / `9.046` / `8.992 B/diff`** (`8.704 B/diff` minimum observed at `d = 75,000`; stateless reaches `10.197 B/diff` at `d = 1,500`), and `32 B` payload efficiency reaches **`34.784` / `33.824` / `33.742 B/diff`** (`33.397 B/diff` minimum observed at `d = 1,500`).
- **Separated Memory Accounting (`Engine + MT` vs `Owned Index`):** `Dec + 8T` reports the combined Plane-1/Plane-2 overlaid decoder engine arena (`dec_engine_bytes`) plus `8`-thread worker scratch (`dec_mt_scratch_bytes`), staying strictly below **`16 MiB`** across the entire `d = 0..100,000` range (`12.42 MiB` on `8 B` borrowed, `15.56 MiB` on `32 B` borrowed, and `15.75 MiB` on `32 B` stateless at `d = 100,000`). When `OCELOT_SYNC_FLAG_BORROW_SORTED` (`max_keys > 0`) or stateless mod-4 mode (`max_keys == 0`) is selected, internal key-index storage is **`0.00 MiB`**; optional owned-index mode (`max_keys > 0` without `BORROW_SORTED`) reports its open-addressed full-key table separately under `Owned Index`.
- **Oracle Baseline & Worker Attribution Note:** As detailed in Section 1, the checked-in `results/ocelot_sync_9980x.jsonl` baseline used oracle-provisioned `max_diff` and an oracle-seeded initial retry threshold. In Section 4.1 (`threads = 8`), encoder ingestion (`Enc 8T`) ran across `8` workers on all rows, local receiver ingestion (`Loc`) ran across `8` workers on stateless rows and `1` worker on borrowed rows in this captured run (`bench_ocelot_sync` now invokes `ocelot_sync_decoder_ingest_local_batch_mt` for all membership modes when `threads > 1`), and `ocelot_sync_decoder_decode_mt` (`Dec <=8T`) was configured for up to `8` workers (running sub-stages serially below `d = 512` in local group elimination, `< 2,048` items in global solution substitution, and `< 1,024` items in commit key recovery).

### 4.1 Single-CCD `8`-Worker Configuration Across $`d = 0 \dots 100{,}000`$ ($`N \approx 1{,}000{,}000`$, `MTU = 1,408 B`)

| True $`d`$ | Key | Membership Mode | Frames | Datagram (`B/diff`) | Payload (`B/diff`) | Enc `8T` (`ms`) | Loc (`ms`) | Dec `<=8T` (`ms`) | `Dec + 8T` RAM |
| ---: | :---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `0` | `8 B` | Borrowed sorted (`s=0`, `1T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 34.82 | 24.02 | 8.04 | `4.89 MiB` |
| `10` | `8 B` | Borrowed sorted (`s=0`, `1T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 25.47 | 24.37 | 9.01 | `4.89 MiB` |
| `24` | `8 B` | Borrowed sorted (`s=0`, `1T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 35.82 | 24.49 | 8.14 | `4.89 MiB` |
| `100` | `8 B` | Borrowed sorted (`s=0`, `1T` Loc) | `1` | `1,408 B` (`14.080`) | `1,376 B` (`13.760`) | 27.67 | 24.24 | 8.49 | `4.89 MiB` |
| `350` | `8 B` | Borrowed sorted (`s=0`, `1T` Loc) | `3` | `4,224 B` (`12.069`) | `4,160 B` (`11.886`) | 25.44 | 24.23 | 8.43 | `4.89 MiB` |
| `1,000` | `8 B` | Borrowed sorted (`s=0`, `1T` Loc) | `7` | `9,856 B` (`9.856`) | `9,728 B` (`9.728`) | 25.67 | 24.44 | 10.22 | `4.89 MiB` |
| `2,048` | `8 B` | Borrowed sorted (`s=0`, `1T` Loc) | `14` | `19,712 B` (`9.625`) | `19,472 B` (`9.508`) | 29.07 | 24.45 | 18.09 | `4.90 MiB` |
| `4,096` | `8 B` | Borrowed sorted (`s=0`, `1T` Loc) | `27` | `38,016 B` (`9.281`) | `37,568 B` (`9.172`) | 26.18 | 24.00 | 17.69 | `4.92 MiB` |
| `10,000` | `8 B` | Borrowed sorted (`s=0`, `1T` Loc) | `65` | `91,520 B` (`9.152`) | `90,464 B` (`9.046`) | 27.70 | 24.99 | 24.24 | `4.99 MiB` |
| `36,721` | `8 B` | Borrowed sorted (`s=0`, `1T` Loc) | `230` | `323,840 B` (`8.819`) | `320,144 B` (`8.718`) | 31.39 | 26.23 | 57.04 | `9.03 MiB` |
| `50,000` | `8 B` | Borrowed sorted (`s=0`, `1T` Loc) | `323` | `454,784 B` (`9.096`) | `449,600 B` (`8.992`) | 32.03 | 25.78 | 67.32 | `9.62 MiB` |
| `75,000` | `8 B` | Borrowed sorted (`s=0`, `1T` Loc) | `469` | `660,352 B` (`8.805`) | `652,832 B` (`8.704`) | 32.62 | 26.07 | 87.75 | `11.78 MiB` |
| `100,000` | `8 B` | Borrowed sorted (`s=0`, `1T` Loc) | `646` | `909,568 B` (`9.096`) | `899,216 B` (`8.992`) | 33.82 | 26.01 | 119.49 | `12.42 MiB` |
| `0` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 25.57 | 18.92 | 6.56 | `5.26 MiB` |
| `10` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 25.60 | 18.75 | 6.60 | `5.26 MiB` |
| `24` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 25.61 | 18.79 | 6.62 | `5.26 MiB` |
| `100` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`14.080`) | `1,376 B` (`13.760`) | 25.61 | 18.71 | 6.68 | `5.26 MiB` |
| `350` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `3` | `4,224 B` (`12.069`) | `4,160 B` (`11.886`) | 25.48 | 18.73 | 6.96 | `5.26 MiB` |
| `1,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `7` | `9,856 B` (`9.856`) | `9,728 B` (`9.728`) | 25.69 | 18.80 | 7.70 | `5.26 MiB` |
| `2,048` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `14` | `19,712 B` (`9.625`) | `19,472 B` (`9.508`) | 30.85 | 18.72 | 14.81 | `5.28 MiB` |
| `4,096` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `27` | `38,016 B` (`9.281`) | `37,568 B` (`9.172`) | 31.21 | 18.91 | 16.52 | `5.30 MiB` |
| `10,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `65` | `91,520 B` (`9.152`) | `90,464 B` (`9.046`) | 32.61 | 18.89 | 23.46 | `5.37 MiB` |
| `36,721` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `238` | `335,104 B` (`9.126`) | `331,280 B` (`9.022`) | 36.20 | 18.86 | 55.16 | `9.12 MiB` |
| `50,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `323` | `454,784 B` (`9.096`) | `449,600 B` (`8.992`) | 36.62 | 18.84 | 66.85 | `9.74 MiB` |
| `75,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `484` | `681,472 B` (`9.086`) | `673,712 B` (`8.983`) | 37.88 | 18.90 | 83.07 | `11.87 MiB` |
| `100,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `646` | `909,568 B` (`9.096`) | `899,216 B` (`8.992`) | 38.56 | 19.01 | 115.57 | `12.51 MiB` |
| `0` | `32 B` | Borrowed sorted (`s=0`, `1T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 28.42 | 31.82 | 17.23 | `13.89 MiB` |
| `10` | `32 B` | Borrowed sorted (`s=0`, `1T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 28.36 | 31.61 | 17.06 | `13.89 MiB` |
| `24` | `32 B` | Borrowed sorted (`s=0`, `1T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 28.30 | 31.85 | 17.23 | `13.89 MiB` |
| `100` | `32 B` | Borrowed sorted (`s=0`, `1T` Loc) | `3` | `4,224 B` (`42.240`) | `4,160 B` (`41.600`) | 28.41 | 31.37 | 16.82 | `13.89 MiB` |
| `350` | `32 B` | Borrowed sorted (`s=0`, `1T` Loc) | `9` | `12,672 B` (`36.206`) | `12,512 B` (`35.749`) | 28.07 | 31.96 | 18.00 | `13.89 MiB` |
| `1,000` | `32 B` | Borrowed sorted (`s=0`, `1T` Loc) | `25` | `35,200 B` (`35.200`) | `34,784 B` (`34.784`) | 28.04 | 31.26 | 23.44 | `13.89 MiB` |
| `2,048` | `32 B` | Borrowed sorted (`s=0`, `1T` Loc) | `51` | `71,808 B` (`35.062`) | `70,976 B` (`34.656`) | 36.49 | 31.47 | 33.27 | `13.90 MiB` |
| `4,096` | `32 B` | Borrowed sorted (`s=0`, `1T` Loc) | `101` | `142,208 B` (`34.719`) | `140,576 B` (`34.320`) | 37.07 | 31.18 | 34.99 | `13.92 MiB` |
| `10,000` | `32 B` | Borrowed sorted (`s=0`, `1T` Loc) | `243` | `342,144 B` (`34.214`) | `338,240 B` (`33.824`) | 38.76 | 31.58 | 43.16 | `13.99 MiB` |
| `36,721` | `32 B` | Borrowed sorted (`s=0`, `1T` Loc) | `890` | `1,253,120 B` (`34.125`) | `1,238,864 B` (`33.737`) | 44.73 | 32.10 | 81.07 | `14.29 MiB` |
| `50,000` | `32 B` | Borrowed sorted (`s=0`, `1T` Loc) | `1212` | `1,706,496 B` (`34.130`) | `1,687,088 B` (`33.742`) | 46.82 | 32.09 | 91.48 | `14.44 MiB` |
| `75,000` | `32 B` | Borrowed sorted (`s=0`, `1T` Loc) | `1818` | `2,559,744 B` (`34.130`) | `2,530,640 B` (`33.742`) | 49.96 | 32.72 | 118.07 | `15.07 MiB` |
| `100,000` | `32 B` | Borrowed sorted (`s=0`, `1T` Loc) | `2424` | `3,412,992 B` (`34.130`) | `3,374,192 B` (`33.742`) | 53.49 | 32.72 | 149.93 | `15.56 MiB` |
| `0` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 33.21 | 19.25 | 13.44 | `14.26 MiB` |
| `10` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 32.82 | 19.24 | 13.37 | `14.26 MiB` |
| `24` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 33.03 | 19.34 | 13.48 | `14.26 MiB` |
| `100` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `3` | `4,224 B` (`42.240`) | `4,160 B` (`41.600`) | 33.00 | 19.24 | 13.55 | `14.26 MiB` |
| `350` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `9` | `12,672 B` (`36.206`) | `12,512 B` (`35.749`) | 32.98 | 19.24 | 13.81 | `14.26 MiB` |
| `1,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `25` | `35,200 B` (`35.200`) | `34,784 B` (`34.784`) | 32.71 | 19.26 | 14.71 | `14.26 MiB` |
| `2,048` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `51` | `71,808 B` (`35.062`) | `70,976 B` (`34.656`) | 41.87 | 19.27 | 25.24 | `14.28 MiB` |
| `4,096` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `101` | `142,208 B` (`34.719`) | `140,576 B` (`34.320`) | 42.35 | 19.27 | 27.03 | `14.30 MiB` |
| `10,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `243` | `342,144 B` (`34.214`) | `338,240 B` (`33.824`) | 44.27 | 19.25 | 35.56 | `14.37 MiB` |
| `36,721` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `890` | `1,253,120 B` (`34.125`) | `1,238,864 B` (`33.737`) | 51.01 | 19.35 | 72.84 | `14.67 MiB` |
| `50,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1212` | `1,706,496 B` (`34.130`) | `1,687,088 B` (`33.742`) | 52.95 | 19.53 | 83.78 | `14.82 MiB` |
| `75,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1818` | `2,559,744 B` (`34.130`) | `2,530,640 B` (`33.742`) | 56.09 | 19.36 | 109.62 | `15.53 MiB` |
| `100,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `2424` | `3,412,992 B` (`34.130`) | `3,374,192 B` (`33.742`) | 59.48 | 19.43 | 137.05 | `15.75 MiB` |

### 4.2 Single-Thread (`1T`) Baseline & Membership Storage Breakdown ($`N \approx 1{,}000{,}000`$)

| True $`d`$ | Key | Membership Mode | Payload | Payload `B/diff` | Enc `1T` (`ms`) | Loc `1T` (`ms`) | Dec `1T` (`ms`) | Engine Arena | Owned Index |
| ---: | :---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `0` | `8 B` | Borrowed sorted (`s=0`) | `1,376 B` | — | 27.49 | 22.18 | 6.39 | `3.14 MiB` | `0.00 MiB` |
| `100` | `8 B` | Borrowed sorted (`s=0`) | `1,376 B` | `13.760` | 27.59 | 22.22 | 6.53 | `3.14 MiB` | `0.00 MiB` |
| `1,000` | `8 B` | Borrowed sorted (`s=0`) | `9,728 B` | `9.728` | 27.97 | 22.55 | 7.67 | `3.14 MiB` | `0.00 MiB` |
| `10,000` | `8 B` | Borrowed sorted (`s=0`) | `90,464 B` | `9.046` | 34.32 | 23.05 | 27.62 | `3.24 MiB` | `0.00 MiB` |
| `100,000` | `8 B` | Borrowed sorted (`s=0`) | `899,216 B` | `8.992` | 40.81 | 24.04 | 208.67 | `10.67 MiB` | `0.00 MiB` |
| `0` | `8 B` | Stateless mod-4 (`s=1`) | `1,376 B` | — | 59.17 | 52.90 | 6.55 | `3.51 MiB` | `0.00 MiB` |
| `100` | `8 B` | Stateless mod-4 (`s=1`) | `1,376 B` | `13.760` | 57.85 | 52.82 | 6.71 | `3.51 MiB` | `0.00 MiB` |
| `1,000` | `8 B` | Stateless mod-4 (`s=1`) | `9,728 B` | `9.728` | 57.89 | 51.48 | 7.77 | `3.51 MiB` | `0.00 MiB` |
| `10,000` | `8 B` | Stateless mod-4 (`s=1`) | `90,464 B` | `9.046` | 65.63 | 51.92 | 28.23 | `3.62 MiB` | `0.00 MiB` |
| `100,000` | `8 B` | Stateless mod-4 (`s=1`) | `899,216 B` | `8.992` | 74.23 | 53.31 | 220.10 | `10.76 MiB` | `0.00 MiB` |
| `0` | `8 B` | Owned hash index (`s=0`) | `1,376 B` | — | 30.16 | 60.56 | 5.60 | `3.14 MiB` | `18.00 MiB` |
| `100` | `8 B` | Owned hash index (`s=0`) | `1,376 B` | `13.760` | 30.44 | 58.48 | 5.74 | `3.14 MiB` | `18.00 MiB` |
| `1,000` | `8 B` | Owned hash index (`s=0`) | `9,728 B` | `9.728` | 30.32 | 59.79 | 6.88 | `3.14 MiB` | `18.00 MiB` |
| `10,000` | `8 B` | Owned hash index (`s=0`) | `90,464 B` | `9.046` | 37.64 | 68.51 | 27.46 | `3.24 MiB` | `18.00 MiB` |
| `100,000` | `8 B` | Owned hash index (`s=0`) | `899,216 B` | `8.992` | 45.76 | 69.43 | 223.84 | `10.67 MiB` | `18.00 MiB` |
| `0` | `32 B` | Borrowed sorted (`s=0`) | `1,376 B` | — | 39.77 | 28.97 | 15.30 | `12.14 MiB` | `0.00 MiB` |
| `100` | `32 B` | Borrowed sorted (`s=0`) | `4,160 B` | `41.600` | 42.01 | 30.60 | 15.32 | `12.14 MiB` | `0.00 MiB` |
| `1,000` | `32 B` | Borrowed sorted (`s=0`) | `34,784 B` | `34.784` | 40.66 | 29.63 | 21.59 | `12.14 MiB` | `0.00 MiB` |
| `10,000` | `32 B` | Borrowed sorted (`s=0`) | `338,240 B` | `33.824` | 50.91 | 30.09 | 47.15 | `12.24 MiB` | `0.00 MiB` |
| `100,000` | `32 B` | Borrowed sorted (`s=0`) | `3,374,192 B` | `33.742` | 66.83 | 32.19 | 256.44 | `13.81 MiB` | `0.00 MiB` |
| `0` | `32 B` | Stateless mod-4 (`s=1`) | `1,376 B` | — | 107.81 | 88.55 | 14.11 | `12.51 MiB` | `0.00 MiB` |
| `100` | `32 B` | Stateless mod-4 (`s=1`) | `4,160 B` | `41.600` | 93.35 | 75.82 | 13.87 | `12.51 MiB` | `0.00 MiB` |
| `1,000` | `32 B` | Stateless mod-4 (`s=1`) | `34,784 B` | `34.784` | 116.08 | 103.47 | 16.80 | `12.51 MiB` | `0.00 MiB` |
| `10,000` | `32 B` | Stateless mod-4 (`s=1`) | `338,240 B` | `33.824` | 150.23 | 129.06 | 55.66 | `12.62 MiB` | `0.00 MiB` |
| `100,000` | `32 B` | Stateless mod-4 (`s=1`) | `3,374,192 B` | `33.742` | 192.50 | 139.70 | 314.79 | `14.00 MiB` | `0.00 MiB` |

### 4.3 `ocelot_sync_*` Runtime `SIMD` Scaling ($`N \approx 1{,}000{,}000, d = 1{,}000`$, `1T`, Borrowed Mode)

| Runtime Tier (`ocelot_isa_t`) | `8 B` Enc (`ms`) | `8 B` Speedup | `8 B` Dec (`ms`) | `32 B` Enc (`ms`) | `32 B` Speedup | `32 B` Dec (`ms`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `OCELOT_ISA_SCALAR` | 286.20 | `1.0×` | 18.57 | 514.67 | `1.0×` | 32.67 |
| `OCELOT_ISA_SSSE3` *(pure `-mssse3 -mno-pclmul -mno-aes`)* | 423.68 | `0.7×` | 13.94 | 392.79 | `1.3×` | 23.26 |
| `OCELOT_ISA_AVX2` (`+PCLMUL +AES-NI`) | 90.51 | `3.2×` | 7.67 | 98.97 | `5.2×` | 23.11 |
| `OCELOT_ISA_AVX2_GFNI` (`+GFNI +VAES +VPCLMUL`) | 85.96 | `3.3×` | 7.69 | 97.74 | `5.3×` | 21.17 |
| `OCELOT_ISA_AVX512` (`+VPCLMUL +AES-NI`) | 39.51 | `7.2×` | 7.98 | 45.11 | `11.4×` | 20.71 |
| **`OCELOT_ISA_AVX512_GFNI_VAES`** | 27.97 | `10.2×` | 7.67 | 40.66 | `12.7×` | 21.59 |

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
| **Erlay** (`4 B, N=4K, d=64`) | `ocelot / pair3_aes` | `1T` | `5` | `1,312 B` (`20.50`) | 1 | 0.08 | 0.01 | 0.09 | 0.16 |
| **Erlay** (`4 B, N=4K, d=64`) | `ocelot / pair3_pkt0_aes` | `1T` | `5` | `1,568 B` (`24.50`) | 1 | 0.09 | 0.04 | 0.14 | 0.27 |
| **Erlay** (`4 B, N=4K, d=64`) | `riblt_go / streaming` | `1T` | `3` | `1,908 B` (`29.81`) | 1 | 1.83 | 1.77 | 3.61 | 3.68 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `35,052 B` (`35.05`) | 3 | 19.90 | 0.41 | 20.30 | 39.85 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` | `5` | `44,840 B` (`44.84`) | 1 | 3.08 | 0.34 | 3.42 | 6.53 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `8T` | `5` | `44,840 B` (`44.84`) | 1 | 0.41 | 0.34 | 0.75 | 3.86 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` | `5` | `45,960 B` (`45.96`) | 1 | 3.06 | 0.34 | 3.41 | 6.50 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `8T` | `5` | `45,960 B` (`45.96`) | 1 | 0.41 | 0.34 | 0.75 | 3.87 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `123,505 B` (`123.50`) | 3 | 21.00 | 1.51 | 22.49 | 42.28 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` | `5` | `43,720 B` (`43.72`) | 1 | 3.07 | 0.33 | 3.40 | 6.49 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `8T` | `5` | `43,720 B` (`43.72`) | 1 | 0.40 | 0.33 | 0.74 | 3.85 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `785,981 B` (`785.98`) | 2 | 24.17 | 6.53 | 30.70 | 50.35 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `ocelot / pair3_aes` | `1T` | `5` | `27,144 B` (`13.57`) | 1 | 4.58 | 0.52 | 5.10 | 9.62 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `ocelot / pair3_aes` | `8T` | `5` | `27,144 B` (`13.57`) | 1 | 0.59 | 0.52 | 1.11 | 5.69 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `ocelot / singleton_s3_aes` | `1T` | `5` | `37,016 B` (`18.51`) | 2 | 10.69 | 0.51 | 11.20 | 21.92 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `riblt_go / sketch`\* | `1T` | `3` | `86,784 B` (`43.39`) | 1 | 41.94 | 1.24 | 43.19 | 84.08 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `self_sizing / self_sizing` | `1T` | `3` | `133,456 B` (`66.73`) | 2 | 9.46 | 0.13 | 9.59 | 19.29 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `ocelot / pair3_aes` | `1T` | `5` | `21,320 B` (`42.64`) | 1 | 3.16 | 0.16 | 3.32 | 6.44 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `ocelot / pair3_aes` | `8T` | `5` | `21,320 B` (`42.64`) | 1 | 0.41 | 0.17 | 0.57 | 3.69 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `riblt_rust_stream / streaming` | `1T` | `3` | `32,264 B` (`64.53`) | 1 | 89.88 | 86.95 | 176.98 | 179.84 |

> [!NOTE]
> **Mempool Churn & Continuation Streaming:** On `N = 250,000, d = 2,000` (`profile_c_mempool`, `churn`), `ocelot_stream` `PAIR3_21B` sustains `121.6 ns/insert` (`187.2 ns/insert` on `riblt_go/sketch`) and reconciles in `1 RTT` at **`13.57 B/diff`** (`27,144 B`, `0.52 ms` decode). When `SINGLETON_13B+S3`'s initial `2,048`-cell prefix is below the 2-core peeling threshold for $`d = 2{,}000`$, Ocelot streams continuation cells over the same `session_id` without discarding Frame 0, finishing in `2 RTT` at **`18.51 B/diff`** (`37,016 B`, `0.51 ms` decode).

---

## 6. `ocelot_stream_*` Runtime `SIMD` Scaling & Cross-Architecture Parity (`N = 1,000,000, d = 1,000`, `1T`)

![Ocelot Runtime SIMD Scaling Across x86-64 Tiers](docs/charts/ocelot_isa_scaling.png)

| Runtime Tier (`ocelot_isa_t`) | `8 B` Build (`ms`) | `8 B` Speedup | `8 B` Decode | `32 B` Build (`ms`) | `32 B` Speedup | `32 B` Decode |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `OCELOT_ISA_SCALAR` | 334.93 | `1.0×` | `1445.5 µs` | 1040.44 | `1.0×` | `4059.2 µs` |
| `OCELOT_ISA_SSSE3` (`+PCLMUL`) | 292.57 | `1.1×` | `828.3 µs` | 794.81 | `1.3×` | `3025.2 µs` |
| `OCELOT_ISA_AVX2` (`+AES-NI`) | 44.97 | `7.4×` | `320.5 µs` | 59.61 | `17.5×` | `437.7 µs` |
| `OCELOT_ISA_AVX2_GFNI` (`+GFNI +VAES`) | 41.91 | `8.0×` | `312.5 µs` | 51.76 | `20.1×` | `406.2 µs` |
| `OCELOT_ISA_AVX512` (`+PCLMUL`) | 19.14 | `17.5×` | `294.6 µs` | 35.82 | `29.0×` | `411.6 µs` |
| **`OCELOT_ISA_AVX512_GFNI_VAES`** | 18.47 | `18.1×` | `258.8 µs` | 32.37 | `32.1×` | `359.6 µs` |

- **Bit-Exact Cross-ISA & Cross-Target Verification:** `test_simd_kats` verifies byte-for-byte wire, M4RI, and diff equivalence across all `6` live x86-64 tiers (`OCELOT_ISA_SCALAR`, `OCELOT_ISA_SSSE3` including both `+PCLMUL` stream and pure-`SSSE3` sync tables, `OCELOT_ISA_AVX2`, `OCELOT_ISA_AVX2_GFNI`, `OCELOT_ISA_AVX512`, `OCELOT_ISA_AVX512_GFNI_VAES`), while `ARM64` (`OCELOT_ISA_NEON_V80` baseline with `0` Crypto/SVE instructions and runtime-gated `OCELOT_ISA_NEON_PMULL` under `qemu-aarch64`) and `OCELOT_ISA_WASM_SIMD128` (Node.js V8) are verified via cross-toolchain execution. Default `ctest` invokes `test_adversarial_fuzz --scale-div 10` (`300,000` sessions: `100,000` `ocelot_stream_*` + `200,000` `ocelot_sync_*`), while full-scale qualification (`test_adversarial_fuzz --scale-div 1`) runs **`3,000,000` sessions** (`1,000,000` `ocelot_stream_*` + `2,000,000` `ocelot_sync_*`) with an armed hot-allocation guard (`0` observed silent false reconciliations, `0` unexpected valid rejections, `0` hot-path heap allocations).

---

## 7. Pinned Competitor Revisions & Chart Regeneration

All nine open-source competitors are pinned to exact 40-hex commit SHAs in [`bench/competitors.lock`](bench/competitors.lock): `bitcoin-core/minisketch` (`d44dca4e`), `Bulk-trade/bulksketch` (`e17aa97f`), `djwj233/XYZ-Sketch` (`0a963d6a`), `whitewum/self-sizing` (`8224a813`), `yangl1996/riblt` (`4afa6bc0`), `hoytech/riblet` (`bfdb52a4`), `hoytech/negentropy` (`fe0bb8ad`), `samWighton/rateless_iblt` (`e71c26b4`), and `ngerakines/riblt-rs` (`d0737aee`).

To validate [`results/ocelot_shootout_9980x.jsonl`](results/ocelot_shootout_9980x.jsonl) and regenerate the three shootout charts fail-closed:

```bash
python3 -B bench/scripts/validate_results.py results/ocelot_shootout_9980x.jsonl
python3 -B -W error::UserWarning bench/scripts/plot_ocelot_benchmarks.py \
    --input results/ocelot_shootout_9980x.jsonl \
    --out-dir docs/charts \
    --cpu-label "AMD Ryzen Threadripper 9980X (Zen 5, 64-Core)"
```

To validate [`results/ocelot_sync_9980x.jsonl`](results/ocelot_sync_9980x.jsonl) (`194` unique configurations, `exact_match`, `dec_engine_bytes + dec_mt_scratch_bytes < 16 MiB`) and regenerate `docs/charts/ocelot_sync_rateless.png`:

```bash
python3 -B bench/scripts/validate_sync_results.py --self-test --require-pub-grid results/ocelot_sync_9980x.jsonl
python3 -B -W error::UserWarning bench/scripts/plot_sync_benchmarks.py \
    results/ocelot_sync_9980x.jsonl \
    --out-png docs/charts/ocelot_sync_rateless.png \
    --cpu-label "AMD Ryzen Threadripper 9980X (Zen 5, Single-CCD 8T)"
```
