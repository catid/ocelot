# Ocelot Benchmark Report (`OCELOT_1.0`)

This report documents the set-reconciliation measurements supporting [`README.md`](README.md) and the four charts under `docs/charts/`. Every open-source shootout number is derived directly from validated `OCELOT01` JSONL records ([`results/ocelot_shootout_9980x.jsonl`](results/ocelot_shootout_9980x.jsonl), checked via `bench/scripts/validate_results.py`: `343` records, `0` validation errors, `100%` `verification == "exact_match"`, and `hot_allocations == 0` across all `215` Ocelot records), alongside the pinned C99 measurements for `ocelot_sync_*` and parallel stateless receiver ingestion.

---

## 1. Provenance, Methodology & Metric Definitions

- **Measured Host:** `AMD Ryzen Threadripper 9980X (Zen 5, 64-Core)` (`host=work`, `architecture=x86_64`, Linux, pinned `taskset -c 16` for `1T` and single-CCD `taskset -c 16–23` for `8T`, GCC 13.3 `-O3 -DNDEBUG`, `PGO=OFF`, `-fno-lto`, Rust `--release -C target-cpu=native`, Go `GOAMD64=v4 CGO_ENABLED=0`).
- **Certified Dataset & Provenance:** `run_id = ocelot_9980x_2d89e0cd` ([`results/ocelot_shootout_9980x.jsonl`](results/ocelot_shootout_9980x.jsonl)), alongside the companion `9980X` algebraic-sync (`ocelot_v2_c99_api_9980x.csv`) and 20,440-trial zero-oracle grid (`15,000` common keys plus per-side differences, `ocelot_v2_waveb_20k_9980x.csv`) artifacts. Measurements were captured at certification revision `2d89e0cd` (under the pre-rename split `OCELOT_1.0 + OCELOT_2.0` ABI) and are reported below using the unified `OCELOT_1.0` (`ocelot_stream_*` / `ocelot_sync_*`) API names; all `5 / 5` GCC-13 x86-64 SIMD kernel `.text` sections (`ocelot_k_ssse3`, `ocelot_k_avx2`, `ocelot_k_avx2_gfni`, `ocelot_k_avx512`, and `ocelot_k_avx512_gfni_vaes`) are byte-for-byte identical between `2d89e0cd` and the unified `OCELOT_1.0` build. On `profile_b_nostr` `32 B` `pair3_aes` `8T` (`grp_10`), an initial pass hit a `5.196 ms` scheduling transient; the certified JSONL (`trial = 44`, lines `164–168`, five clean pinned repetitions `4.039–4.053 ms` on the identical `2d89e0cd` binary) records the `4.045 ms` (`4.05 ms`) sender median.
- **Timing Definitions (`steady_clock`):**
  - **Sender (`build_a + encode`):** Per-repetition median of `(build_a_ns + encode_ns)` on Peer A. For `8T` shootout entries, sender ingestion uses 8 threads (`ocelot_stream_encoder_ingest_batch_mt`) while receiver ingestion (`build_b`) runs single-threaded; Section 5 reports dedicated `8T` stateless receiver scaling via `ocelot_stream_decoder_ingest_local_batch_mt`.
  - **Receiver Build (`build_b`):** Cold local-set ingestion time on Peer B.
  - **Decode (`decode`) & Extraction (`verify`):** `decode` measures peeling or algebraic solve plus Verify-Then-Commit (`VTC`) integrity checking on Peer B, while the benchmark adapter charges `ocelot_stream_decoder_extract_diff` output copying (`0.090–1.362 µs` observed across `d = 1,000` records; `0.120 µs` median on `8 B` AUTO AES) to `verify_ns` inside `total7`.
  - **3-Stage Elapsed Subtotal (`sub3`):** Per-repetition median of `(build_a_ns + encode_ns + decode_ns)` — plotted in `docs/charts/ocelot_cpu_speed.png` and `docs/charts/ocelot_profiles.png` (Panel D). Because each column is an independent median across repetitions, `median(build_a + encode) + median(decode)` can differ from `median(build_a + encode + decode)` (typically `<= 0.05 ms` on sub-`50 ms` rows, and up to `0.782 ms` on multi-hundred-millisecond competitors such as `32 B` `riblt_rust / block` at `832.18 ms` vs `832.97 ms`).
  - **7-Stage Total (`total7`):** Per-repetition median of all seven recorded stages (`build_a + build_b + encode + serialize + deserialize + decode + verify`), capturing total sequential CPU work across both peers.
- **Sizing Policies:**
  - **Streaming (unknown $`d`$):** Initial frame size does not read true $`d = \lvert A \triangle B \rvert`$.
  - **Two-Flight Algebraic (`ocelot_sync_*`):** Flight 1 sends a compact summary and cardinality estimator without knowing $`d`$; if $`d`$ exceeds Flight 1's direct solve tier, Peer B returns a `16 B` feedback token sizing Flight 2.
  - **Fixed Sketch / Prefix / Oracle $`d`$ (`*`):** Benchmark adapter passes true $`d`$ to size the fixed sketch or initial prefix (`ocelot/pair3_prefix_aes`, `riblt_go/sketch`, `riblt_rust_stream/checked_sketch`, `riblt_rust/block`, `riblet/fixed_prefix`, `xyz_sketch/circular_ell6`, `bulksketch/bucket16_oracle`, `minisketch/oracle`, `fixed_iblt/oracle_135`).
  - **Adaptive / Range:** Interactive multi-round sizing (`minisketch/bip330_ext`, `fixed_iblt/doubling`, `self_sizing`, `negentropy`).

![Ocelot Wire Efficiency vs. Open-Source Set-Reconciliation Competitors](docs/charts/ocelot_wire_efficiency.png)

*Chart note:* `XYZ-Sketch` is evaluated in Section 6 at its target Erlay operating points (`N = 210` and `N = 4,096`); the chart's `N = 1M` `GF(2^30)` birthday-collision footnote reflects its `30`-bit field width design parameter rather than a separate `N = 1M` JSONL run.

![Ocelot CPU Speed vs. Open-Source Set-Reconciliation Competitors](docs/charts/ocelot_cpu_speed.png)

---

## 2. `N = 1,000,000, d = 1,000` Uniform Shootout (`8 B` Keys)

`profile_c_mempool`, `distribution=uniform`, `key_bytes=8`, `n_a=1,000,000`, `d=1,000` (`8,000 B` = `8.00 B/diff` raw key-width reference; Ocelot streaming wire totals include Peer A `->` B frames plus an `8 B` Peer B `->` A stop acknowledgment, while finite-universe algebraic sketches can compress slightly below `8.00 B/diff`, e.g. `7,946 B` on `SLPB8`).

| Implementation | Sizing Policy | Threads | Reps | Wire (`B/diff`) | RTT | Sender (`ms`) | Rx Build (`ms`) | Decode (`ms`) | 3-Stage (`ms`) | 7-Stage (`ms`) |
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

| Implementation | Sizing Policy | Threads | Reps | Wire (`B/diff`) | RTT | Sender (`ms`) | Rx Build (`ms`) | Decode (`ms`) | 3-Stage (`ms`) | 7-Stage (`ms`) |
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

## 4. Two-Flight Algebraic Sync (`ocelot_sync_*`, `N = 1,000,000`)

Measured through the public `ocelot_sync_*` C99 API (`OCELOT_SYNC_PROFILE_{SLPB8,INDEXED46,CYCLIC32,LOOKUP32}`) on `AMD Ryzen Threadripper 9980X` (`1T` pinned `taskset -c 16`, `8T` single-CCD `taskset -c 16–23`, `0` hot-path heap allocations, `100%` exact recovery across the `d = 0..10,000` `N = 1,000,000` table below). On the companion 196-cell zero-oracle evaluation grid (`15,000` common keys plus per-side differences — `16,000` keys per peer at balanced $`d = 2{,}000`$ — in `ocelot_v2_waveb_20k_9980x.csv`), `20,438 / 20,440` (`99.990%`) total trials solved exactly, including `120 / 120` across all `140` dense balanced cells and `100%` across both two-flight `SLPB8` grids (`T2_SLPB8_2FLIGHT` and `T2_SLPB8_2FLIGHT_JR_IRS`); the remaining two trials occurred in the progressive fixed-tier ladder `T2_SLPB8_FIXED_TIERS` cell at $`d = 2{,}000`$ (`5.00` avg RTT, `28 / 30` exact recoveries in the harness combined failure counter).

- **`OCELOT_SYNC_PROFILE_SLPB8` (`8 B` keys):** Flight 1 sends a `1,660 B` summary (`SR-IRS` or Cantor-basis transform + `GF(4)` Subspace-MUSIC estimator) that resolves $`0 \le d \le 24`$ directly in `1 RTT` without feedback (tabled below at $`d = 0`$ in `20.2 µs` and $`d = 16`$ in `71.7 µs`). Starting at $`d = 25`$, Peer B returns a `16 B` `OCSR` request sizing a banded `Ribbon` response (`7,946 B` = **`7.95 B/diff`** at $`d = 1{,}000`$, `7.00 ms` solve).
- **`OCELOT_SYNC_PROFILE_INDEXED46` (`8 B` stateful indexed receiver, `max_keys > 0`):** Uses compact 46-bit Stage-A locators backed by an arena-allocated full-key receiver hash table (`V2LocalKeyHt`); requires `max_keys >= local_key_count` (ingesting local keys with `max_keys == 0` returns `OCELOT_CAPACITY`) and reaches `10,562 B` = **`10.56 B/diff`** at $`d = 1{,}000`$ (`7.31 ms` solve).
- **`OCELOT_SYNC_PROFILE_CYCLIC32` & `OCELOT_SYNC_PROFILE_LOOKUP32` (`32 B` keys):** `CYCLIC32` reaches `33,202 B` = **`33.20 B/diff`** (`7.01 ms` solve) at $`d = 1{,}000`$ (`1,712 B` `1-RTT` confirmation at $`d = 0`$), while `LOOKUP32` resolves cold-database `32 B` inventories via `ocelot_sync_lookup_key_fn_t` callbacks at **`41.49 B/diff`** (`8.23 ms` solve).

| True $`d`$ | `ocelot_sync_*` Profile | Key Width | RTT | Total Wire | `B/diff` | Build `1T` (`ms`) | Build `8T` (`ms`) | Rx Build `1T` (`ms`) | Solve |
| ---: | :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `0` | `SLPB8` (`2-flight`) | `8 B` | 1 | `1,660 B` | — | 330.66 | 41.99 | 330.93 | `20.2 µs` |
| `0` | `SLPB8` (`2-flight`, `SR-IRS`) | `8 B` | 1 | `1,660 B` | — | 330.73 | 41.95 | 330.71 | `20.6 µs` |
| `0` | `SLPB8` (`1-RTT` fixed tier) | `8 B` | 1 | `7,858 B` | — | 155.88 | 19.59 | 155.89 | `20.7 µs` |
| `0` | `INDEXED46` (`2-flight`, `SR-IRS`) | `8 B` | 1 | `1,728 B` | — | 447.61 | 56.65 | 521.66 | `22.0 µs` |
| `0` | `CYCLIC32` (`2-flight`) | `32 B` | 1 | `1,712 B` | — | 479.05 | 60.70 | 481.66 | `22.2 µs` |
| `0` | `CYCLIC32` (`2-flight`, `SR-IRS`) | `32 B` | 1 | `1,712 B` | — | 479.06 | 60.67 | 481.37 | `22.2 µs` |
| `0` | `LOOKUP32` (`2-flight`, callback) | `32 B` | 1 | `1,808 B` | — | 3553.70 | 444.12 | 3560.83 | `21.6 µs` |
| `16` | `SLPB8` (`2-flight`) | `8 B` | 1 | `1,660 B` | `103.75` | 330.77 | 41.96 | 331.12 | `71.7 µs` |
| `16` | `SLPB8` (`2-flight`, `SR-IRS`) | `8 B` | 1 | `1,660 B` | `103.75` | 330.35 | 41.96 | 330.68 | `72.8 µs` |
| `16` | `SLPB8` (`1-RTT` fixed tier) | `8 B` | 1 | `7,858 B` | `491.12` | 156.49 | 19.63 | 156.79 | `70.0 µs` |
| `16` | `INDEXED46` (`2-flight`, `SR-IRS`) | `8 B` | 2 | `2,070 B` | `129.38` | 446.81 | 56.60 | 519.66 | `82.9 µs` |
| `16` | `CYCLIC32` (`2-flight`) | `32 B` | 2 | `3,408 B` | `213.00` | 478.29 | 60.68 | 479.66 | `83.3 µs` |
| `16` | `CYCLIC32` (`2-flight`, `SR-IRS`) | `32 B` | 2 | `3,408 B` | `213.00` | 479.05 | 60.69 | 480.18 | `82.7 µs` |
| `16` | `LOOKUP32` (`2-flight`, callback) | `32 B` | 2 | `3,664 B` | `229.00` | 3558.98 | 443.88 | 3561.65 | `100.0 µs` |
| `64` | `SLPB8` (`2-flight`) | `8 B` | 2 | `2,678 B` | `41.84` | 331.02 | 42.11 | 331.09 | `307.0 µs` |
| `64` | `SLPB8` (`2-flight`, `SR-IRS`) | `8 B` | 2 | `2,678 B` | `41.84` | 330.60 | 41.98 | 330.74 | `308.3 µs` |
| `64` | `SLPB8` (`1-RTT` fixed tier) | `8 B` | 1 | `7,858 B` | `122.78` | 155.58 | 19.64 | 156.57 | `1.90 ms` |
| `64` | `INDEXED46` (`2-flight`, `SR-IRS`) | `8 B` | 2 | `3,164 B` | `49.44` | 447.30 | 56.69 | 521.96 | `192.5 µs` |
| `64` | `CYCLIC32` (`2-flight`) | `32 B` | 2 | `5,962 B` | `93.16` | 479.07 | 60.76 | 480.83 | `194.2 µs` |
| `64` | `CYCLIC32` (`2-flight`, `SR-IRS`) | `32 B` | 2 | `5,962 B` | `93.16` | 478.67 | 60.79 | 481.39 | `195.7 µs` |
| `64` | `LOOKUP32` (`2-flight`, callback) | `32 B` | 2 | `6,538 B` | `102.16` | 3560.61 | 444.13 | 3563.01 | `246.0 µs` |
| `256` | `SLPB8` (`2-flight`) | `8 B` | 2 | `4,334 B` | `16.93` | 330.71 | 42.01 | 330.98 | `497.3 µs` |
| `256` | `SLPB8` (`2-flight`, `SR-IRS`) | `8 B` | 2 | `4,334 B` | `16.93` | 330.79 | 42.01 | 331.04 | `493.1 µs` |
| `256` | `SLPB8` (`1-RTT` fixed tier) | `8 B` | 1 | `7,858 B` | `30.70` | 155.82 | 19.64 | 155.76 | `559.1 µs` |
| `256` | `INDEXED46` (`2-flight`, `SR-IRS`) | `8 B` | 2 | `5,027 B` | `19.64` | 446.95 | 56.64 | 520.83 | `1.01 ms` |
| `256` | `CYCLIC32` (`2-flight`) | `32 B` | 2 | `12,502 B` | `48.84` | 478.45 | 60.86 | 479.50 | `715.9 µs` |
| `256` | `CYCLIC32` (`2-flight`, `SR-IRS`) | `32 B` | 2 | `12,502 B` | `48.84` | 478.25 | 60.76 | 479.68 | `713.7 µs` |
| `256` | `LOOKUP32` (`2-flight`, callback) | `32 B` | 2 | `14,820 B` | `57.89` | 3567.09 | 444.05 | 3554.54 | `1.26 ms` |
| `1,000` | `SLPB8` (`2-flight`) | `8 B` | 2 | `7,946 B` | `7.95` | 330.68 | 41.95 | 331.25 | `7.00 ms` |
| `1,000` | `SLPB8` (`2-flight`, `SR-IRS`) | `8 B` | 2 | `7,946 B` | `7.95` | 331.36 | 42.03 | 331.67 | `7.02 ms` |
| `1,000` | `SLPB8` (`1-RTT` fixed tier) | `8 B` | 1 | `84,175 B` | `84.17` | 330.54 | 42.01 | 331.11 | `2.11 ms` |
| `1,000` | `INDEXED46` (`2-flight`, `SR-IRS`) | `8 B` | 2 | `10,562 B` | `10.56` | 447.15 | 56.63 | 520.66 | `7.31 ms` |
| `1,000` | `CYCLIC32` (`2-flight`) | `32 B` | 2 | `33,202 B` | `33.20` | 478.19 | 60.71 | 480.03 | `7.01 ms` |
| `1,000` | `CYCLIC32` (`2-flight`, `SR-IRS`) | `32 B` | 2 | `33,202 B` | `33.20` | 478.36 | 60.83 | 479.85 | `7.01 ms` |
| `1,000` | `LOOKUP32` (`2-flight`, callback) | `32 B` | 2 | `41,490 B` | `41.49` | 3557.15 | 444.08 | 3559.91 | `8.23 ms` |
| `10,000` | `SLPB8` (`2-flight`) | `8 B` | 2 | `85,851 B` | `8.59` | 331.35 | 42.17 | 331.60 | `84.09 ms` |
| `10,000` | `SLPB8` (`2-flight`, `SR-IRS`) | `8 B` | 2 | `85,851 B` | `8.59` | 330.59 | 42.11 | 330.97 | `83.95 ms` |
| `10,000` | `SLPB8` (`1-RTT` fixed tier) | `8 B` | 1 | `84,175 B` | `8.42` | 330.80 | 41.99 | 331.48 | `85.11 ms` |
| `10,000` | `INDEXED46` (`2-flight`, `SR-IRS`) | `8 B` | 2 | `110,483 B` | `11.05` | 447.22 | 56.57 | 521.47 | `95.02 ms` |
| `10,000` | `CYCLIC32` (`2-flight`) | `32 B` | 2 | `345,736 B` | `34.57` | 478.54 | 60.82 | 480.28 | `96.04 ms` |
| `10,000` | `CYCLIC32` (`2-flight`, `SR-IRS`) | `32 B` | 2 | `345,736 B` | `34.57` | 479.22 | 60.69 | 480.46 | `95.19 ms` |
| `10,000` | `LOOKUP32` (`2-flight`, callback) | `32 B` | 2 | `432,328 B` | `43.23` | 3560.25 | 443.90 | 3564.45 | `107.86 ms` |

---

## 5. Parallel Stateless Receiver Ingest (`max_keys == 0`, `N = 1,000,000, d = 1,000`)

When `config.max_keys == 0`, `ocelot_stream_decoder_ingest_local_batch_mt` folds local receiver keys across worker threads using caller-supplied `mt_scratch` (`ocelot_stream_decoder_mt_scratch_bytes`) with zero hot-path allocations and deterministic ascending-worker merge order (`key_count < 131,072` delegates automatically to serial `1T` ingestion to avoid thread-wake overhead on small sets).

| `ocelot_stream_*` Profile | Key Width | Wire (`B/diff`) | Sender `1T` (`ms`) | Sender `8T` (Scaling) | Rx `1T` (`ms`) | Rx `8T` (Scaling) | Peel Decode |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `PAIR3_21B` (AES) | `8 B` | `14,816 B` (`14.82`) | 18.59 | 2.34 (`7.94×`) | 18.30 | **2.38** (**`7.69×`**) | `275.9 µs` |
| `PAIR3_20B` (AES) | `8 B` | `14,144 B` (`14.14`) | 18.60 | 2.34 (`7.94×`) | 18.31 | **2.38** (**`7.70×`**) | `274.7 µs` |
| `SINGLETON_13B` (AES) | `8 B` | `19,752 B` (`19.75`) | 20.18 | 2.53 (`7.96×`) | 19.94 | **2.51** (**`7.93×`**) | `241.2 µs` |
| `PAIR3_21B` (SipHash) | `8 B` | `14,464 B` (`14.46`) | 22.08 | 2.78 (`7.95×`) | 21.98 | **2.81** (**`7.82×`**) | `287.4 µs` |
| `KEY256_PAIR3` (AES) | `32 B` | `44,832 B` (`44.83`) | 32.15 | 4.22 (`7.62×`) | 32.35 | **4.19** (**`7.72×`**) | `387.2 µs` |
| `KEY256_40B` (AES) | `32 B` | `54,512 B` (`54.51`) | 31.86 | 4.11 (`7.76×`) | 31.82 | **4.13** (**`7.71×`**) | `320.4 µs` |

---

## 6. Application Workload Profiles & Lossy Transport Resilience

![Ocelot Multi-Workload Application Profiles](docs/charts/ocelot_profiles.png)

| Workload | Implementation | Threads | Reps | Wire (`B/diff`) | RTT | Sender (`ms`) | Decode (`ms`) | 3-Stage (`ms`) | 7-Stage (`ms`) |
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
> **Mempool Churn & Unidirectional Burst Loss Observations:** On `N = 250,000, d = 2,000` (`profile_c_mempool`, `churn`), `ocelot_stream` `PAIR3_21B` sustains `121.6 ns/insert` (`187.2 ns/insert` on `riblt_go/sketch`) and reconciles in `1 RTT` at **`13.57 B/diff`** (`27,144 B`, `0.52 ms` decode). When `SINGLETON_13B+S3`'s initial `2,048`-cell prefix is below the 2-core peeling threshold for $`d = 2{,}000`$, Ocelot streams continuation cells over the same `session_id` without discarding Frame 0, finishing in `2 RTT` at **`18.51 B/diff`** (`37,016 B`, `0.51 ms` decode). On unidirectional lossy links without feedback, pairing `ocelot_stream_burst_interleave32_frame` (`4×8` burst permutation) with `ocelot_stream_schedule_tx_frame` spaced anchor retry recovers **`256 / 256` sessions** across 4- and 8-frame packet-drop bursts starting at Frame 0.

---

## 7. Runtime `SIMD` Scaling & Cross-Architecture Parity (`N = 1,000,000, d = 1,000`, `1T`)

![Ocelot Runtime SIMD Scaling Across x86-64 Tiers](docs/charts/ocelot_isa_scaling.png)

| Runtime Tier (`OCELOT_ISA_*`) | `8 B` Build (`ms`) | `8 B` Speedup | `8 B` Decode | `32 B` Build (`ms`) | `32 B` Speedup | `32 B` Decode |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SCALAR` | 334.93 | `1.0×` | `1445.5 µs` | 1040.44 | `1.0×` | `4059.2 µs` |
| `SSSE3` (`+PCLMUL`) | 292.57 | `1.1×` | `828.3 µs` | 794.81 | `1.3×` | `3025.2 µs` |
| `AVX2` (`+AES-NI`) | 44.97 | `7.4×` | `320.5 µs` | 59.61 | `17.5×` | `437.7 µs` |
| `AVX2 + GFNI + VAES` | 41.91 | `8.0×` | `312.5 µs` | 51.76 | `20.1×` | `406.2 µs` |
| `AVX-512` (`+PCLMUL`) | 19.14 | `17.5×` | `294.6 µs` | 35.82 | `29.0×` | `411.6 µs` |
| **`AVX-512 + GFNI + VAES`** | 18.47 | `18.1×` | `258.8 µs` | 32.37 | `32.1×` | `359.6 µs` |

- **Bit-Exact Cross-ISA & Cross-Target Verification:** Native clean-HEAD `test_simd_kats` verifies byte-for-byte wire and diff equivalence across all `6` live x86-64 tiers (`SCALAR`, `SSSE3`, `AVX2`, `AVX2+GFNI+VAES`, `AVX-512`, `AVX-512+GFNI+VAES`), while `ARM64` (`ARMv8.0-A NEON` baseline with `0` Crypto/SVE leaks and runtime-gated `ARMv8-A NEON + Crypto` under `qemu-aarch64`, plus prior Apple M-series hardware intake) and `WASM SIMD128` (Node.js V8) are verified via cross-toolchain builds. `test_adversarial_fuzz` runs `100,000` trials per engine in default `ctest` (`--scale-div 10`) and `2,000,000` trials (`1,000,000` streaming + `1,000,000` algebraic sync, `0` silent false reconciliations, `0` hot-path allocations) at full `--scale-div 1`. Per-TU `scripts/audit_isa.py` checks enforce `0` loop-scoped `%zmm` (AVX-512) and `Q`-register (ARM64 NEON) spills and `<= 12,288 B` per-function `.su` stack frames, while `scripts/verify_perf_gates.py --check-source --build-dir` enforces `0` floating-point instructions across compiled objects.

---

## 8. Pinned Competitor Revisions & Chart Regeneration

All nine open-source competitors are pinned to exact 40-hex commit SHAs in [`bench/competitors.lock`](bench/competitors.lock): `bitcoin-core/minisketch` (`d44dca4e`), `Bulk-trade/bulksketch` (`e17aa97f`), `djwj233/XYZ-Sketch` (`0a963d6a`), `whitewum/self-sizing` (`8224a813`), `yangl1996/riblt` (`4afa6bc0`), `hoytech/riblet` (`bfdb52a4`), `hoytech/negentropy` (`fe0bb8ad`), `samWighton/rateless_iblt` (`e71c26b4`), and `ngerakines/riblt-rs` (`d0737aee`).

To validate [`results/ocelot_shootout_9980x.jsonl`](results/ocelot_shootout_9980x.jsonl) and regenerate all four charts fail-closed:

```bash
python3 -B bench/scripts/validate_results.py results/ocelot_shootout_9980x.jsonl
python3 -B -W error::UserWarning bench/scripts/plot_ocelot_benchmarks.py \
    --input results/ocelot_shootout_9980x.jsonl \
    --out-dir docs/charts \
    --cpu-label "AMD Ryzen Threadripper 9980X (Zen 5, 64-Core)"
```
