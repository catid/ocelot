# Ocelot Benchmark Report

This report documents the set, key-value map, signed-multiplicity multiset, and sub-page B-tree reconciliation measurements supporting [`README.md`](README.md) and the charts under `docs/charts/`:

- **Streaming Coded-Cell Shootout ([`results/ocelot_shootout_9980x.jsonl`](results/ocelot_shootout_9980x.jsonl)):** `313` validated `OCELOT01` records (`185` Ocelot records across `37` groups + `128` pinned open-source competitor records, `0` validation errors via `bench/scripts/validate_results.py`, `100%` `exact_match`, `0` hot-path heap allocations).
- **One-Way Rateless Sync ([`results/ocelot_sync_9980x.jsonl`](results/ocelot_sync_9980x.jsonl)):** `194` validated `ocelot_sync_v1` records (`0` validation errors via `bench/scripts/validate_sync_results.py --require-pub-grid`, `100%` `exact_match`, fixed `max_diff = 100,000` with blind `blind_geom16` checkpoints, and `< 16 MiB` combined decoder + 8-worker arena).
- **Key-Value, Multiset & Database Page Sync (Sections 7–8):** `ocelot_kv_*` and `ocelot_page_*` measurements on the same pinned `AMD Ryzen Threadripper 9980X` host (`0` hot-path allocations, bit-exact parity across all runtime SIMD tiers).

---

## 1. Methodology & Metric Definitions

- **Measured Host:** `AMD Ryzen Threadripper 9980X (Zen 5, 64-Core)` (`x86_64` Linux, quiet pinned `taskset -c 2` for `1T` and single-CCD `taskset -c 56–63` for `8T`, GCC 13.3 `-O3 -DNDEBUG -fno-lto`, `PGO=OFF`, Rust `--release -C target-cpu=native`, Go `GOAMD64=v4 CGO_ENABLED=0`).
- **Timing Definitions (`steady_clock`):**
  - **Sender (`build_a + encode`):** Median of `(build_a_ns + encode_ns)` on Peer A (`8T` entries bind an 8-worker `ocelot_exec_t` to sender ingestion while `build_b` runs `1T`).
  - **Rx Build (`build_b`):** Cold local-set ingestion time on Peer B.
  - **Decode (`decode`) & Extraction (`verify`):** Peeling or linear solve plus `VTC-128` verification on Peer B (`extract_diff` copy takes `0.070–1.402 µs` across `d = 1,000` Ocelot records and is included in `Full Total`).
  - **Active (`sub3`):** Median of `(build_a_ns + encode_ns + decode_ns)` — plotted in `docs/charts/ocelot_cpu_speed.png` and `docs/charts/ocelot_profiles.png`.
  - **Full Total (`total7`):** Median of all seven recorded phases (`build_a + build_b + encode + serialize + deserialize + decode + verify`) across both peers.
- **Sizing Policies:**
  - **Streaming / Rateless (unknown `d`):** Frame emission and arena sizing never read true `d = |A △ B|` (`ocelot_sync_*` fixes `max_diff = 100,000` and checks blind `blind_geom16` milestones with `0` feedback packets).
  - **Fixed Sketch / Prefix / Oracle `d` (`*`):** Benchmark adapter passes true `d` to size a fixed sketch or prefix (`pair3_prefix_aes`, `riblt_go/sketch`, `riblt_rust_stream/checked_sketch`, `riblt_rust/block`, `riblet/fixed_prefix`, `xyz_sketch/circular_ell6`, `bulksketch/bucket16_oracle`, `minisketch/oracle`, `fixed_iblt/oracle_135`).
  - **Adaptive / Range:** Interactive multi-round sizing (`minisketch/bip330_ext`, `fixed_iblt/doubling`, `self_sizing`, `negentropy`).

![Ocelot 2D Wire-vs-CPU Pareto Frontier vs. Open-Source Set-Reconciliation Libraries](docs/charts/ocelot_wire_efficiency.png)

![Ocelot CPU Speed vs. Open-Source Set-Reconciliation Competitors](docs/charts/ocelot_cpu_speed.png)

---

## 2. Million-Key Uniform Shootout — `8 B` Keys (`N = 1,000,000, d = 1,000`)

`profile_c_mempool`, `distribution=uniform`, `key_bytes=8`, `n_a=1,000,000`, `d=1,000` (`8,000 B` = `8.00 B/diff` raw key-width reference; Ocelot streaming wire totals include Peer A `->` B frames plus an `8 B` Peer B `->` A stop acknowledgment).

| Implementation | Sizing Policy | Threads | Reps | Wire (`B/diff`) | RTT | Sender (`ms`) | Rx Build (`ms`) | Decode (`ms`) | Active (`ms`) | Full Total (`ms`) |
| :--- | :--- | :---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |
| **`ocelot_stream` `PAIR3_20B`** (AES) | Streaming (unknown `d`) | `1T` | `5` | `13,296 B` (`13.30`) | 1 | 16.97 | 16.95 | 0.22 (`218.0 µs`) | 17.19 | 34.13 |
| **`ocelot_stream` `PAIR3_21B`** (AES) | Streaming (unknown `d`) | `1T` | `5` | `13,920 B` (`13.92`) | 1 | 17.39 | 17.19 | 0.22 (`216.2 µs`) | 17.60 | 34.80 |
| **`ocelot_stream` `PAIR3_21B`** (AES, `8T`) | Streaming (unknown `d`) | `8T` | `5` | `13,920 B` (`13.92`) | 1 | 2.19 | 17.21 | 0.22 (`217.9 µs`) | 2.40 | 19.62 |
| **`ocelot_stream` `PAIR3_21B`** (SipHash) | Streaming (unknown `d`) | `1T` | `5` | `14,632 B` (`14.63`) | 1 | 20.80 | 20.85 | 0.21 (`211.2 µs`) | 21.01 | 41.87 |
| **`ocelot_stream` `PAIR3` Prefix** (AES)\* | Fixed prefix (oracle `d`) | `1T` | `5` | `15,840 B` (`15.84`) | 1 | 14.92 | 15.08 | 0.17 (`171.2 µs`) | 15.09 | 30.17 |
| **`ocelot_stream` `PAIR3` Prefix** (AES, `8T`)\* | Fixed prefix (oracle `d`) | `8T` | `5` | `15,840 B` (`15.84`) | 1 | 1.95 | 15.02 | 0.17 (`168.5 µs`) | 2.12 | 17.15 |
| `minisketch / oracle`\* | Fixed `BCH` (oracle `d`) | `1T` | `1` | `8,000 B` (`8.00`) | 1 | 4586.54 | 4585.97 | 138.15 (`138145.1 µs`) | 4724.68 | 9310.77 |
| `bulksketch / bucket16_oracle`\* | Bucket `BCH` (oracle `d`) | `1T` | `5` | `12,218 B` (`12.22`) | 1 | 22.98 | 22.99 | 1.86 (`1855.1 µs`) | 24.85 | 48.01 |
| `fixed_iblt / oracle_135`\* | Fixed `IBLT` (oracle `d`) | `1T` | `5` | `27,000 B` (`27.00`) | 1 | 14.63 | 14.59 | 0.05 (`47.1 µs`) | 14.67 | 29.27 |
| `riblt_go / streaming` | Streaming (unknown `d`) | `1T` | `1` | `33,416 B` (`33.42`) | 1 | 2104.00 | 39.92 | 2070.16 (`2070162.4 µs`) | 4174.16 | 4214.13 |
| `riblt_rust_stream / streaming` | Streaming (unknown `d`) | `1T` | `1` | `33,416 B` (`33.42`) | 1 | 2111.21 | 18.57 | 2039.04 (`2039039.2 µs`) | 4150.25 | 4168.85 |
| `riblt_rust / progressive_prefix` | Progressive prefix | `1T` | `5` | `33,800 B` (`33.80`) | 1 | 263.69 | 23.24 | 247.90 (`247895.6 µs`) | 511.58 | 535.31 |
| `riblt_go / sketch`\* | Fixed sketch (oracle `d`) | `1T` | `5` | `43,584 B` (`43.58`) | 1 | 152.19 | 151.16 | 0.59 (`587.4 µs`) | 152.80 | 304.10 |
| `riblt_rust / block`\* | Fixed block (oracle `d`) | `1T` | `5` | `43,584 B` (`43.58`) | 1 | 263.51 | 23.29 | 148.67 (`148672.9 µs`) | 412.10 | 435.45 |
| `riblet / streaming` | Streaming (unknown `d`) | `1T` | `1` | `44,999 B` (`45.00`) | 1 | 3306.00 | 262.27 | 1.85 (`1850.3 µs`) | 3307.85 | 3570.33 |
| `riblt_rust_stream / checked_sketch`\* | Fixed sketch (oracle `d`) | `1T` | `5` | `46,176 B` (`46.18`) | 1 | 122.86 | 124.71 | 0.16 (`156.5 µs`) | 123.02 | 247.72 |
| `riblet / fixed_prefix`\* | Fixed prefix (oracle `d`) | `1T` | `5` | `60,677 B` (`60.68`) | 1 | 456.29 | 454.44 | 1.10 (`1099.3 µs`) | 457.38 | 911.89 |
| `fixed_iblt / doubling` | Adaptive doubling `IBLT` | `1T` | `5` | `61,008 B` (`61.01`) | 7 | 94.77 | 94.84 | 0.07 (`71.5 µs`) | 94.84 | 189.74 |
| `self_sizing / self_sizing` | 2-round self-sizing `IBLT` | `1T` | `5` | `70,192 B` (`70.19`) | 2 | 37.28 | 37.32 | 0.08 (`75.1 µs`) | 37.35 | 75.12 |
| `negentropy / vector_unsorted` | Range split (3-round) | `1T` | `5` | `1,350,773 B` (`1350.77`) | 3 | 89.55 | 73.80 | 14.75 (`14749.4 µs`) | 104.34 | 178.07 |
| `negentropy / btree_mem` | Range split (3-round) | `1T` | `5` | `1,350,773 B` (`1350.77`) | 3 | 340.31 | 318.02 | 28.63 (`28630.7 µs`) | 369.18 | 687.08 |
| `sorted_exchange / cold_bulk` | Full sorted ID exchange | `1T` | `5` | `8,004,016 B` (`8004.02`) | 1 | 112.46 | 117.79 | 2.49 (`2488.9 µs`) | 114.95 | 243.14 |

---

## 3. Million-Key Uniform Shootout — `32 B` Keys (`N = 1,000,000, d = 1,000`)

`profile_b_nostr`, `distribution=uniform`, `key_bytes=32`, `n_a=1,000,000`, `d=1,000` (`32,000 B` = `32.00 B/diff` raw key-width reference; Ocelot streaming wire totals include Peer A `->` B frames plus an `8 B` Peer B `->` A stop acknowledgment).

| Implementation | Sizing Policy | Threads | Reps | Wire (`B/diff`) | RTT | Sender (`ms`) | Rx Build (`ms`) | Decode (`ms`) | Active (`ms`) | Full Total (`ms`) |
| :--- | :--- | :---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |
| **`ocelot_stream` `KEY256_PAIR3`** (AES) | Streaming (unknown `d`) | `1T` | `5` | `44,996 B` (`45.00`) | 1 | 30.55 | 30.45 | 0.31 (`309.1 µs`) | 30.86 | 61.33 |
| **`ocelot_stream` `KEY256_PAIR3`** (AES, `8T`) | Streaming (unknown `d`) | `8T` | `5` | `44,996 B` (`45.00`) | 1 | 4.15 | 32.56 | 0.33 (`326.4 µs`) | 4.48 | 37.05 |
| **`ocelot_stream` `KEY256_PAIR3`** (SipHash) | Streaming (unknown `d`) | `1T` | `5` | `46,120 B` (`46.12`) | 1 | 39.94 | 39.63 | 0.31 (`312.1 µs`) | 40.25 | 79.84 |
| **`ocelot_stream` `KEY256_PAIR3` Prefix** (AES)\* | Fixed prefix (oracle `d`) | `1T` | `5` | `51,936 B` (`51.94`) | 1 | 27.86 | 27.53 | 0.24 (`236.9 µs`) | 28.09 | 55.62 |
| **`ocelot_stream` `KEY256_PAIR3` Prefix** (AES, `8T`)\* | Fixed prefix (oracle `d`) | `8T` | `5` | `51,936 B` (`51.94`) | 1 | 3.69 | 29.57 | 0.26 (`264.4 µs`) | 3.95 | 33.54 |
| `fixed_iblt / oracle_135`\* | Fixed `IBLT` (oracle `d`) | `1T` | `3` | `59,400 B` (`59.40`) | 1 | 16.96 | 16.97 | 0.08 (`77.3 µs`) | 17.04 | 34.01 |
| `riblt_go / sketch`\* | Fixed sketch (oracle `d`) | `1T` | `3` | `87,168 B` (`87.17`) | 1 | 298.66 | 299.43 | 0.68 (`678.0 µs`) | 299.34 | 598.80 |
| `riblt_rust / block`\* | Fixed block (oracle `d`) | `1T` | `3` | `87,168 B` (`87.17`) | 1 | 502.06 | 53.33 | 330.12 (`330121.1 µs`) | 832.97 | 886.31 |
| `riblet / fixed_prefix`\* | Fixed prefix (oracle `d`) | `1T` | `3` | `104,264 B` (`104.26`) | 1 | 628.27 | 629.35 | 1.32 (`1323.3 µs`) | 629.63 | 1259.35 |
| `negentropy / vector_unsorted` | Range split (3-round) | `1T` | `3` | `1,342,527 B` (`1342.53`) | 3 | 109.42 | 74.69 | 25.47 (`25471.7 µs`) | 134.89 | 209.42 |
| `negentropy / btree_mem` | Range split (3-round) | `1T` | `3` | `1,342,527 B` (`1342.53`) | 3 | 354.82 | 330.29 | 27.92 (`27921.1 µs`) | 382.74 | 713.98 |

---

## 4. One-Way Rateless Sync (`ocelot_sync_*`, `N ≈ 1,000,000`)

![Ocelot One-Way Rateless Sync Wire Efficiency and 8-Core Decode Scaling](docs/charts/ocelot_sync_rateless.png)

Measured across all `194` unique configurations in [`results/ocelot_sync_9980x.jsonl`](results/ocelot_sync_9980x.jsonl) (`head_moments = 12` Gold G12, `mtu_bytes = 1,408 B`, fixed `max_diff = 100,000`, blind `blind_geom16` retry schedule, `0` feedback packets, `0` hot-path allocations, `100%` `DualVtc128`-verified recovery):

- **Wire Accounting (`Datagram` vs `Payload`):** Every `OCSY 1.0` frame carries a `16 B` header (`+ 16 B` `DualVtc128` on Frame 0). Both full framed datagram bytes (`Datagram`) and unframed payload prefix bytes (`Payload`) are reported below. All `0 <= d <= 100` `8 B` runs complete in a single `1,408 B` datagram (`1,376 B` payload), converging to **`9.187 B/diff`** (`8 B` keys) and **`33.046 B/diff`** (`1.033×` raw `32 B` key size) at `d = 100,000`.
- **Memory Accounting (`Dec + 8T` vs `Owned Index`):** Combined decoder engine arena plus `8`-thread scratch stays strictly below **`16 MiB`** up to `max_diff = 100,000` (`12.42–12.51 MiB` on `8 B`, `15.56–15.75 MiB` on `32 B`). Borrowed sorted-slice mode (`OCELOT_STORAGE_SORTED_VIEW`) and stateless mod-4 mode (`OCELOT_ORIENT_MOD4`) use **`0.00 MiB`** of internal key-index RAM; optional owned-index mode (`OCELOT_STORAGE_OWNED_INDEX`, `max_keys = 1,100,064`) reports its `36.00 MiB` table separately.

### 4.1 Multi-Thread Performance (`8` Threads, `d = 0..100,000`, `MTU = 1,408 B`)

| True `d` | Key | Membership Mode | Frames | Datagram (`B/diff`) | Payload (`B/diff`) | Enc `8T` (`ms`) | Loc `8T` (`ms`) | Dec `<=8T` (`ms`) | `Dec + 8T` RAM |
| ---: | :---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `0` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 8.96 | 6.01 | 2.85 | `12.42 MiB` |
| `10` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 8.78 | 5.92 | 2.68 | `12.42 MiB` |
| `24` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 8.86 | 5.96 | 2.68 | `12.42 MiB` |
| `100` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (`14.080`) | `1,376 B` (`13.760`) | 8.96 | 5.96 | 2.99 | `12.42 MiB` |
| `350` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `3` | `4,224 B` (`12.069`) | `4,160 B` (`11.886`) | 8.80 | 5.92 | 3.21 | `12.42 MiB` |
| `1,000` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `7` | `9,856 B` (`9.856`) | `9,728 B` (`9.728`) | 8.57 | 5.94 | 4.03 | `12.42 MiB` |
| `2,048` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `14` | `19,712 B` (`9.625`) | `19,472 B` (`9.508`) | 8.67 | 5.92 | 5.40 | `12.42 MiB` |
| `4,096` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `27` | `38,016 B` (`9.281`) | `37,568 B` (`9.172`) | 9.39 | 6.12 | 6.02 | `12.42 MiB` |
| `10,000` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `67` | `94,336 B` (`9.434`) | `93,248 B` (`9.325`) | 8.91 | 5.96 | 14.51 | `12.42 MiB` |
| `36,721` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `230` | `323,840 B` (`8.819`) | `320,144 B` (`8.718`) | 9.58 | 6.01 | 29.12 | `12.42 MiB` |
| `50,000` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `335` | `471,680 B` (`9.434`) | `466,304 B` (`9.326`) | 10.00 | 5.99 | 30.98 | `12.42 MiB` |
| `75,000` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `485` | `682,880 B` (`9.105`) | `675,104 B` (`9.001`) | 10.62 | 5.95 | 70.53 | `12.42 MiB` |
| `100,000` | `8 B` | Borrowed sorted (`s=0`, `8T` Loc) | `660` | `929,280 B` (`9.293`) | `918,704 B` (`9.187`) | 11.80 | 5.98 | 60.03 | `12.42 MiB` |
| `0` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 10.11 | 6.66 | 3.34 | `12.51 MiB` |
| `10` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 10.06 | 6.71 | 3.34 | `12.51 MiB` |
| `24` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 10.00 | 6.67 | 3.37 | `12.51 MiB` |
| `100` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`14.080`) | `1,376 B` (`13.760`) | 9.91 | 6.63 | 3.45 | `12.51 MiB` |
| `350` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `3` | `4,224 B` (`12.069`) | `4,160 B` (`11.886`) | 9.71 | 6.64 | 3.72 | `12.51 MiB` |
| `1,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `7` | `9,856 B` (`9.856`) | `9,728 B` (`9.728`) | 9.71 | 6.64 | 4.66 | `12.51 MiB` |
| `2,048` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `14` | `19,712 B` (`9.625`) | `19,472 B` (`9.508`) | 9.77 | 6.66 | 5.72 | `12.51 MiB` |
| `4,096` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `27` | `38,016 B` (`9.281`) | `37,568 B` (`9.172`) | 9.86 | 6.67 | 7.17 | `12.51 MiB` |
| `10,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `67` | `94,336 B` (`9.434`) | `93,248 B` (`9.325`) | 10.00 | 6.67 | 15.65 | `12.51 MiB` |
| `36,721` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `245` | `344,960 B` (`9.394`) | `341,024 B` (`9.287`) | 11.06 | 6.69 | 45.06 | `12.51 MiB` |
| `50,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `335` | `471,680 B` (`9.434`) | `466,304 B` (`9.326`) | 11.45 | 6.67 | 33.18 | `12.51 MiB` |
| `75,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `485` | `682,880 B` (`9.105`) | `675,104 B` (`9.001`) | 12.41 | 6.68 | 48.93 | `12.51 MiB` |
| `100,000` | `8 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `660` | `929,280 B` (`9.293`) | `918,704 B` (`9.187`) | 12.84 | 6.68 | 62.25 | `12.51 MiB` |
| `0` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 12.03 | 8.36 | 4.36 | `15.56 MiB` |
| `10` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 11.96 | 8.27 | 4.53 | `15.56 MiB` |
| `24` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 11.79 | 8.29 | 4.43 | `15.56 MiB` |
| `100` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `4` | `5,632 B` (`56.320`) | `5,552 B` (`55.520`) | 11.93 | 8.27 | 4.72 | `15.56 MiB` |
| `350` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `9` | `12,672 B` (`36.206`) | `12,512 B` (`35.749`) | 11.84 | 8.27 | 5.03 | `15.56 MiB` |
| `1,000` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `25` | `35,200 B` (`35.200`) | `34,784 B` (`34.784`) | 11.72 | 8.27 | 6.40 | `15.56 MiB` |
| `2,048` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `51` | `71,808 B` (`35.062`) | `70,976 B` (`34.656`) | 11.93 | 8.27 | 8.37 | `15.56 MiB` |
| `4,096` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `100` | `140,800 B` (`34.375`) | `139,184 B` (`33.980`) | 12.17 | 8.28 | 10.49 | `15.56 MiB` |
| `10,000` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `245` | `344,960 B` (`34.496`) | `341,024 B` (`34.102`) | 13.12 | 8.24 | 17.62 | `15.56 MiB` |
| `36,721` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `896` | `1,261,568 B` (`34.355`) | `1,247,216 B` (`33.965`) | 15.96 | 8.26 | 50.05 | `15.56 MiB` |
| `50,000` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1216` | `1,712,128 B` (`34.243`) | `1,692,656 B` (`33.853`) | 17.40 | 8.31 | 40.25 | `15.56 MiB` |
| `75,000` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `1861` | `2,620,288 B` (`34.937`) | `2,590,496 B` (`34.540`) | 21.42 | 8.40 | 85.90 | `15.56 MiB` |
| `100,000` | `32 B` | Borrowed sorted (`s=0`, `8T` Loc) | `2374` | `3,342,592 B` (`33.426`) | `3,304,592 B` (`33.046`) | 23.13 | 8.38 | 71.25 | `15.56 MiB` |
| `0` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (—) | `1,376 B` (—) | 12.42 | 7.39 | 5.21 | `15.75 MiB` |
| `10` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`140.800`) | `1,376 B` (`137.600`) | 12.79 | 7.43 | 5.24 | `15.75 MiB` |
| `24` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1` | `1,408 B` (`58.667`) | `1,376 B` (`57.333`) | 12.69 | 7.36 | 5.30 | `15.75 MiB` |
| `100` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `3` | `4,224 B` (`42.240`) | `4,160 B` (`41.600`) | 12.50 | 7.40 | 5.36 | `15.75 MiB` |
| `350` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `9` | `12,672 B` (`36.206`) | `12,512 B` (`35.749`) | 12.44 | 7.46 | 6.09 | `15.75 MiB` |
| `1,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `25` | `35,200 B` (`35.200`) | `34,784 B` (`34.784`) | 12.29 | 7.42 | 6.89 | `15.75 MiB` |
| `2,048` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `51` | `71,808 B` (`35.062`) | `70,976 B` (`34.656`) | 12.60 | 7.38 | 8.89 | `15.75 MiB` |
| `4,096` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `100` | `140,800 B` (`34.375`) | `139,184 B` (`33.980`) | 12.97 | 7.42 | 10.89 | `15.75 MiB` |
| `10,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `245` | `344,960 B` (`34.496`) | `341,024 B` (`34.102`) | 13.39 | 7.43 | 17.58 | `15.75 MiB` |
| `36,721` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `896` | `1,261,568 B` (`34.355`) | `1,247,216 B` (`33.965`) | 16.44 | 7.40 | 48.10 | `15.75 MiB` |
| `50,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1216` | `1,712,128 B` (`34.243`) | `1,692,656 B` (`33.853`) | 17.97 | 7.43 | 38.41 | `15.75 MiB` |
| `75,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `1861` | `2,620,288 B` (`34.937`) | `2,590,496 B` (`34.540`) | 21.05 | 7.37 | 80.94 | `15.75 MiB` |
| `100,000` | `32 B` | Stateless mod-4 (`s=1`, `8T` Loc) | `2374` | `3,342,592 B` (`33.426`) | `3,304,592 B` (`33.046`) | 23.31 | 7.38 | 68.35 | `15.75 MiB` |

### 4.2 Single-Thread Performance & Memory Breakdown (`1T`, `max_diff = 100,000`)

| True `d` | Key | Membership Mode | Payload | Payload `B/diff` | Enc `1T` (`ms`) | Loc `1T` (`ms`) | Dec `1T` (`ms`) | Engine Arena | Owned Index |
| ---: | :---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `0` | `8 B` | Borrowed sorted (`s=0`) | `1,376 B` | — | 30.60 | 19.64 | 11.36 | `10.67 MiB` | `0.00 MiB` |
| `100` | `8 B` | Borrowed sorted (`s=0`) | `1,376 B` | `13.760` | 30.63 | 19.65 | 11.32 | `10.67 MiB` | `0.00 MiB` |
| `1,000` | `8 B` | Borrowed sorted (`s=0`) | `9,728 B` | `9.728` | 30.61 | 19.64 | 12.70 | `10.67 MiB` | `0.00 MiB` |
| `10,000` | `8 B` | Borrowed sorted (`s=0`) | `93,248 B` | `9.325` | 31.13 | 19.72 | 26.96 | `10.67 MiB` | `0.00 MiB` |
| `100,000` | `8 B` | Borrowed sorted (`s=0`) | `918,704 B` | `9.187` | 33.80 | 19.99 | 119.78 | `10.67 MiB` | `0.00 MiB` |
| `0` | `8 B` | Stateless mod-4 (`s=1`) | `1,376 B` | — | 34.67 | 22.13 | 12.64 | `10.76 MiB` | `0.00 MiB` |
| `100` | `8 B` | Stateless mod-4 (`s=1`) | `1,376 B` | `13.760` | 34.97 | 22.10 | 12.75 | `10.76 MiB` | `0.00 MiB` |
| `1,000` | `8 B` | Stateless mod-4 (`s=1`) | `9,728 B` | `9.728` | 35.51 | 22.15 | 13.89 | `10.76 MiB` | `0.00 MiB` |
| `10,000` | `8 B` | Stateless mod-4 (`s=1`) | `93,248 B` | `9.325` | 35.69 | 22.11 | 27.35 | `10.76 MiB` | `0.00 MiB` |
| `100,000` | `8 B` | Stateless mod-4 (`s=1`) | `918,704 B` | `9.187` | 37.79 | 22.22 | 109.57 | `10.76 MiB` | `0.00 MiB` |
| `0` | `8 B` | Owned hash index (`s=0`) | `1,376 B` | — | 31.28 | 38.19 | 11.26 | `10.67 MiB` | `36.00 MiB` |
| `100` | `8 B` | Owned hash index (`s=0`) | `1,376 B` | `13.760` | 31.35 | 37.83 | 11.37 | `10.67 MiB` | `36.00 MiB` |
| `1,000` | `8 B` | Owned hash index (`s=0`) | `9,728 B` | `9.728` | 31.45 | 37.87 | 12.52 | `10.67 MiB` | `36.00 MiB` |
| `10,000` | `8 B` | Owned hash index (`s=0`) | `93,248 B` | `9.325` | 31.74 | 38.27 | 26.87 | `10.67 MiB` | `36.00 MiB` |
| `100,000` | `8 B` | Owned hash index (`s=0`) | `918,704 B` | `9.187` | 34.33 | 37.89 | 114.21 | `10.67 MiB` | `36.00 MiB` |
| `0` | `32 B` | Borrowed sorted (`s=0`) | `1,376 B` | — | 42.65 | 28.05 | 16.59 | `13.81 MiB` | `0.00 MiB` |
| `100` | `32 B` | Borrowed sorted (`s=0`) | `5,552 B` | `55.520` | 43.45 | 28.25 | 16.88 | `13.81 MiB` | `0.00 MiB` |
| `1,000` | `32 B` | Borrowed sorted (`s=0`) | `34,784 B` | `34.784` | 44.62 | 29.15 | 18.83 | `13.81 MiB` | `0.00 MiB` |
| `10,000` | `32 B` | Borrowed sorted (`s=0`) | `341,024 B` | `34.102` | 44.79 | 28.43 | 34.60 | `13.81 MiB` | `0.00 MiB` |
| `100,000` | `32 B` | Borrowed sorted (`s=0`) | `3,304,592 B` | `33.046` | 53.82 | 28.24 | 135.77 | `13.81 MiB` | `0.00 MiB` |
| `0` | `32 B` | Stateless mod-4 (`s=1`) | `1,376 B` | — | 47.51 | 28.79 | 20.01 | `14.00 MiB` | `0.00 MiB` |
| `100` | `32 B` | Stateless mod-4 (`s=1`) | `4,160 B` | `41.600` | 48.18 | 28.95 | 20.34 | `14.00 MiB` | `0.00 MiB` |
| `1,000` | `32 B` | Stateless mod-4 (`s=1`) | `34,784 B` | `34.784` | 48.45 | 28.89 | 21.78 | `14.00 MiB` | `0.00 MiB` |
| `10,000` | `32 B` | Stateless mod-4 (`s=1`) | `341,024 B` | `34.102` | 49.46 | 28.78 | 35.95 | `14.00 MiB` | `0.00 MiB` |
| `100,000` | `32 B` | Stateless mod-4 (`s=1`) | `3,304,592 B` | `33.046` | 59.87 | 28.93 | 127.26 | `14.00 MiB` | `0.00 MiB` |

### 4.3 One-Way Sync SIMD Scaling (`N ≈ 1,000,000, d = 1,000`, `1T`, Borrowed Mode)

| Runtime Tier (`ocelot_isa_t`) | `8 B` Enc (`ms`) | `8 B` Speedup | `8 B` Dec (`ms`) | `32 B` Enc (`ms`) | `32 B` Speedup | `32 B` Dec (`ms`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `OCELOT_ISA_SCALAR` | 167.09 | `1.0×` | 14.64 | 329.10 | `1.0×` | 20.77 |
| `OCELOT_ISA_SSSE3` (`+PCLMUL` on PCLMUL hosts; pure `SSSE3` fallback when absent) | 251.43 | `0.7×` | 14.07 | 260.63 | `1.3×` | 20.06 |
| `OCELOT_ISA_AVX2` (`+PCLMUL +AES-NI`) | 65.48 | `2.6×` | 12.67 | 71.45 | `4.6×` | 18.51 |
| `OCELOT_ISA_AVX2_GFNI` (`+GFNI +VAES +VPCLMUL`) | 55.00 | `3.0×` | 12.52 | 67.74 | `4.9×` | 18.66 |
| `OCELOT_ISA_AVX512` (`+VPCLMUL +AES-NI`) | 42.30 | `3.9×` | 12.60 | 49.23 | `6.7×` | 18.74 |
| **`OCELOT_ISA_AVX512_GFNI_VAES`** | 30.61 | `5.5×` | 12.70 | 44.62 | `7.4×` | 18.83 |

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
| **Erlay** (`4 B, N=4K, d=64`) | `ocelot / pair3_pkt0_aes` | `1T` | `5` | `1,588 B` (`24.81`) | 1 | 0.09 | 0.04 | 0.12 | 0.24 |
| **Erlay** (`4 B, N=4K, d=64`) | `riblt_go / streaming` | `1T` | `3` | `1,908 B` (`29.81`) | 1 | 1.83 | 1.77 | 3.61 | 3.68 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `35,052 B` (`35.05`) | 3 | 19.90 | 0.41 | 20.30 | 39.85 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` | `5` | `44,996 B` (`45.00`) | 1 | 2.85 | 0.27 | 3.13 | 5.99 |
| **Nostr** `10_hist_holes` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `8T` | `5` | `44,996 B` (`45.00`) | 1 | 0.41 | 0.29 | 0.70 | 3.83 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` | `5` | `46,120 B` (`46.12`) | 1 | 2.86 | 0.28 | 3.13 | 6.00 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `8T` | `5` | `46,120 B` (`46.12`) | 1 | 0.41 | 0.30 | 0.71 | 3.82 |
| **Nostr** `recent_tail` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `123,505 B` (`123.50`) | 3 | 21.00 | 1.51 | 22.49 | 42.28 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `1T` | `5` | `43,872 B` (`43.87`) | 1 | 2.86 | 0.27 | 3.13 | 6.00 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `ocelot / pair3_aes` | `8T` | `5` | `43,872 B` (`43.87`) | 1 | 0.40 | 0.29 | 0.69 | 3.80 |
| **Nostr** `uniform` (`32 B, 100K, d=1K`) | `negentropy / btree_mem` | `1T` | `3` | `785,981 B` (`785.98`) | 2 | 24.17 | 6.53 | 30.70 | 50.35 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `ocelot / pair3_aes` | `1T` | `5` | `27,448 B` (`13.72`) | 1 | 4.28 | 0.42 | 4.71 | 8.95 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `ocelot / pair3_aes` | `8T` | `5` | `27,448 B` (`13.72`) | 1 | 0.59 | 0.45 | 1.04 | 5.65 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `riblt_go / sketch`\* | `1T` | `3` | `86,784 B` (`43.39`) | 1 | 41.94 | 1.24 | 43.19 | 84.08 |
| **Mempool Churn** (`8 B, 250K, d=2K`) | `self_sizing / self_sizing` | `1T` | `3` | `133,456 B` (`66.73`) | 2 | 9.46 | 0.13 | 9.59 | 19.29 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `ocelot / pair3_aes` | `1T` | `5` | `21,392 B` (`42.78`) | 1 | 2.87 | 0.13 | 3.00 | 5.87 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `ocelot / pair3_aes` | `8T` | `5` | `21,392 B` (`42.78`) | 1 | 0.41 | 0.14 | 0.55 | 3.67 |
| **CRDT Bursts** (`32 B, 100K, d=500`) | `riblt_rust_stream / streaming` | `1T` | `3` | `32,264 B` (`64.53`) | 1 | 89.88 | 86.95 | 176.98 | 179.84 |

> [!NOTE]
> **Mempool Churn & Continuation Streaming:** On `N = 250,000, d = 2,000` (`profile_c_mempool`, `churn`), `ocelot_stream` `PAIR3_21B` sustains `111.7 ns/insert` (`187.2 ns/insert` on `riblt_go/sketch`) and reconciles in `1 RTT` at **`13.72 B/diff`** (`27,448 B`, `0.42 ms` decode). Whenever an initial coded-cell prefix is below the peeling threshold for a larger unexpected `d`, Ocelot streams `20 B`-header continuation frames (`"OCLC"`) over the same `session_id` without discarding Frame 0.

---

### 5.5 Round-Trip & Bandwidth Distribution Across Unknown `d` (`100,000` Sessions)

![Ocelot Bandwidth-Weighted Round-Trip PDF and Expected Bandwidth Summary](docs/charts/ocelot_protocol_rtt_bandwidth.png)

Production gossip, database replication, and relay sync encounter an unknown difference cardinality `d = |A △ B|` spanning single-item drift up to multi-thousand-key partition recoveries. `bench/scripts/plot_ocelot_benchmarks.py` evaluates six protocol strategies across `100,000` deterministic sessions (`8 B` keys, `N = 1,000,000`, seed `0x0CE10720`) drawn from a 3-regime log-uniform mixture (`50%` routine gossip `d in [1, 64]`, `30%` lagging peer `d in [65, 512]`, `20%` partition burst `d in [513, 4096]`; `mean d = 417.6`, `p99 d = 3,683`). In Panel A, each session is weighted by `w_i / sum(d_j)`, so the **shaded area under each curve equals its aggregate wire cost (`B/diff`)**:

| Protocol Strategy (`8 B` Keys, Unknown `d` in `[1, 4096]`) | Mean RTTs | `p99` / Max RTTs | Aggregate Wire (`B/diff`) | Mean Wire / Session | Behavior Across Regimes |
| :--- | :---: | :---: | ---: | ---: | :--- |
| **`Ocelot Sync` (`ocelot_sync_*`, `1,408 B` MTU)** | **`0.50`** (`1`-way) | **`0.5` / `0.5`** | **`12.51 B`** (`1.56×` raw) | **`5.10 KiB`** | `0` retries; single `1,408 B` datagram for all `d <= 100`, `9.28–9.86 B/d` for `d >= 700` |
| **`Ocelot Stream` (`PAIR3_21B` + stop ACK)** | **`1.00`** | **`1.0` / `1.0`** | **`14.47 B`** (`1.81×` raw) | **`5.90 KiB`** | `0` retries; `392 B` minimum frame, live mutable `add` / `remove` |
| `Minisketch` (`cap_0 = 16` doubling, nested ext.) | `3.84` | `9.0` / `9.0` | `11.21 B` (`1.40×` raw) | `4.57 KiB` | `71%` of wire bytes trapped in `7–9 RTT` tail (`22.05 B/d` if non-nested) + `O(N·d + d²)` CPU |
| `Minisketch` (`cap_0 = 512` `4×` over-provisioned) | `1.40` | `4.0` / `4.0` | `17.04 B` (`2.13×` raw) | `6.95 KiB` | Wastes `4,096 B` (`78×` average session ratio) on small `d`, still retries when `d > 512` |
| `RIBLT-Go` / `riblt-rs` (rateless streaming) | `1.00` | `1.0` / `1.0` | `33.63 B` (`4.20×` raw) | `13.71 KiB` | `1` pass, but `2.69×` more bandwidth than `Ocelot Sync` and seconds of `1T` CPU at `d >= 1,000` |
| `Fixed-IBLT` (`m_0 = 24` table doubling) | `3.74` | `9.0` / `9.0` | `76.12 B` (`9.52×` raw) | `31.04 KiB` | Non-nested table resends trap `82%` of bytes in `7–9 RTT` mountain (`6.08×` `Ocelot Sync` wire) |

---

## 6. Streaming SIMD Scaling (`N = 1,000,000, d = 1,000`, `1T`)

![Ocelot Runtime SIMD Scaling Across x86-64 Tiers](docs/charts/ocelot_isa_scaling.png)

| Runtime Tier (`ocelot_isa_t`) | `8 B` Build (`ms`) | `8 B` Speedup | `8 B` Decode | `32 B` Build (`ms`) | `32 B` Speedup | `32 B` Decode |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `OCELOT_ISA_SCALAR` | 305.19 | `1.0×` | `1193.7 µs` | 971.38 | `1.0×` | `2497.8 µs` |
| `OCELOT_ISA_SSSE3` (`+PCLMUL`) | 157.76 | `1.9×` | `508.8 µs` | 425.23 | `2.3×` | `1036.9 µs` |
| `OCELOT_ISA_AVX2` (`+AES-NI`) | 40.86 | `7.5×` | `310.4 µs` | 54.39 | `17.9×` | `386.1 µs` |
| `OCELOT_ISA_AVX2_GFNI` (`+GFNI +VAES`) | 39.11 | `7.8×` | `265.2 µs` | 47.88 | `20.3×` | `344.3 µs` |
| `OCELOT_ISA_AVX512` (`+VPCLMUL`) | 17.82 | `17.1×` | `244.0 µs` | 33.18 | `29.3×` | `332.6 µs` |
| **`OCELOT_ISA_AVX512_GFNI_VAES`** | 16.95 | `18.0×` | `215.3 µs` | 30.27 | `32.1×` | `299.3 µs` |

`test_simd_kats`, `test_kv_sync`, and `test_page_sync` verify byte-for-byte wire, M4RI, and decoded-payload parity across all six x86-64 runtime tiers, baseline `ARMv8.0-A` NEON (`0` Crypto/SVE instructions), `NEON+PMULL`, and `WASM_SIMD128`. Default `ctest` runs `300,000` randomized sessions + hostile wire fuzzing under an armed hot-allocation guard (`3,000,000` sessions at `--scale-div 1` with `0` false reconciliations and `0` hot-path allocations).

---

## 7. Key-Value Map & Multiset Reconciliation (`ocelot_kv_*`)

Measured on `AMD Ryzen Threadripper 9980X` (`1T` pinned `taskset -c 2`, `8T` single-CCD `taskset -c 56–63`, `0` hot-path allocations). Every unchanged `(key, value)` pair cancels identically to **`0 B`** on the wire; differing entries resolve `INSERT`, `DELETE`, and in-place `MUTATE` (`v_A` vs `v_B`) in one direction (`0.5 RTT`) via rank-1 Cauchy–Schwarz value-moment cells (`S₁² = S₀·S₂` in `GF(2⁶⁴)` for maps; `m₂·c ≡ m₁² (mod 2⁶¹-1)` for signed `±int32` multisets) with `VTC-128` verification:

| Workload | Store Size `N` | True `d` | Wire (`B/diff`) | Enc `8T` (`1T`) | Loc `8T` (`ms`) | Dec `<=8T` (`ms`) | Key Behavior & Scaling |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **`KV_PinSketch32`** (`8 B` key-only, `1T`) | `250,000` | `24` | **`752 B`** (`31.33`) | — (`80.01 ms`) | `96.55` (`1T`) | **`0.06`** | Single Packet-0 anchor resolves `d <= 32` |
| **`KV_MAP`** (`8 B` key + `64 B` inline, `72 MB`) | `1,000,000` | `256` | **`35,596 B`** (`139.05`) | **`37.21 ms`** (`274.93 ms`, `7.39×`) | `173.87` | **`1.12`** | **`2,022×` `<` `72 MB` raw**, `0.53 MiB` Enc RAM |
| **`KV_MAP`** (`8 B` key + `64 B` inline, `72 MB`) | `1,000,000` | `1,000` | **`131,448 B`** (`131.45`) | **`42.68 ms`** (`310.30 ms`, `7.27×`) | `193.23` | **`14.03`** | `0.5 RTT` inline `INSERT`/`DELETE`/`MUTATE`; `1T` SIMD up to `2.78×` Enc / `3.13×` Dec |
| **`KV_MAP`** (`8 B` key + `64 B` inline, `72 MB`) | `1,000,000` | `10,000` | **`1,257,000 B`** (`125.70`) | **`56.76 ms`** | `211.46` | `1,287.19` | Rateless continuation frames, `0` retries |
| **`KV_MAP`** (`32 B` key + `64 B` inline, `96 MB`) | `1,000,000` | `1,000` | **`160,228 B`** (`160.23`) | **`66.10 ms`** (`484.83 ms`, `7.33×`) | `249.46` | **`15.20`** | `1.67×` raw `(32 + 64) B` changed-entry size |
| **`KV_MAP`** (`16 B` key + `256 B` inline, `272 MB`) | `1,000,000` | `1,000` | **`384,464 B`** (`384.46`) | **`61.01 ms`** | `283.43` | **`10.79`** | `1.41×` raw `(16 + 256) B` changed-entry size |
| **`KV_OVERSIZE`** (`16 B + 64 B` slot + `80 MiB` blobs) | `100,000` | `1,000` | **`145,676 B`** (`145.68`) | **`43.34 ms`** | **`74.61`** | **`12.80`** | `10,000` unchanged `8 KiB` blobs (`80 MiB -> 0 B`); `800` inline + `200` `4–8 KiB` `OVERSIZE` (`0` stall) |
| **`KV_MULTISET`** (`F_(2⁶¹-1)`, `8 B` key, `±int32`) | `1,000,000` | `1,000` | **`49,848 B`** (`49.85`) | **`37.40 ms`** (`317.56 ms`, `8.49×`) | **`33.26`** | **`13.41`** | Exact signed multiplicities; live `upsert` **`407.0 ns/op`** |
| **`KV_MULTISET`** (`F_(2⁶¹-1)`, `32 B` key, `±int32`) | `1,000,000` | `1,000` | **`84,428 B`** (`84.43`) | **`44.28 ms`** | **`39.05`** | **`16.49`** | Exact signed multiplicities across `256`-bit keys |

---

## 8. Database Page Delta-Sync (`ocelot_page_*`)

### 8.1 SQLite WAL Replica Sync (`44 MiB` DB = `11,264 × 4 KiB` Pages, `2,000` OLTP Mutations -> `488` Dirty Pages)

`10,776` unmodified pages cancel algebraically to `0 B` on the wire (`478` sparse `1..4`-sub-block OLTP leaf updates + `10` heavy B-tree page splits modifying `32..64` sub-blocks = `2,150,672 B` SQLite `.db-wal` file; `rsync 3.2.7 --no-whole-file --inplace`):

| Protocol / Engine | Round Trips | Total Wire Bytes | vs Raw `.db-wal` | vs `rsync -B 512` | End-to-End CPU (`9980X`) |
| :--- | :---: | ---: | ---: | ---: | ---: |
| **`ocelot_page` `PATCH_1RTT`** (`12`-bit tags + `4` `0x11D` Cauchy rows) | **`1.0 RTT`** | **`251,024 B` (`245.1 KiB`)** | **`8.6×` smaller** | **`5.4×` smaller** (`34.9×` vs `rsync -B 64`) | **`14.04 ms` (`8T`)** / `43.89 ms` (`1T`) |
| **`ocelot_page` `ONEWAY_0RTT`** (`t = 8` inline + zero-stall heavy splits) | **`0.5 RTT`**\* | **`956,976 B`** (`997,936 B` w/ `10` splits) | **`2.2×` smaller** | **`1.37×` smaller** | **`28.56 ms` (`8T`)** (up to `4.87×` SIMD vs Scalar) |
| `rsync` (`512 B` rolling-checksum blocks) | `1.0 RTT` | `1,365,556 B` (`1,333.6 KiB`) | `1.57×` smaller | `1.0×` | `153.5 ms` |
| Raw SQLite `.db-wal` shipment | `0.5 RTT` | `2,150,672 B` (`2,100.3 KiB`) | `1.0×` | `0.63×` (`1.57×` larger) | File copy |
| `rsync` (`64 B` rolling-checksum blocks) | `1.0 RTT` | `8,748,884 B` (`8,543.8 KiB`) | `0.25×` (`4.07×` larger) | `0.16×` (`6.41×` larger) | Per-block checksum overhead |

\*In `ONEWAY_0RTT` (`t = 8`), `478 / 488` dirty pages heal immediately in `0.5 RTT` from inline `GF(256)` (`0x11D`) Cauchy/RS syndromes, while the `10` heavy B-tree split pages (`> 8` dirty sub-blocks) split into sub-block entries inside the same `ocelot_kv_*` stream with **`0` cascade stall** (`4 / 8 / 16 KiB` pages achieve **`5.6× / 8.2× / 10.9×`** wire reduction vs raw dirty pages).

### 8.2 B-Tree Page Sync Scaling (`64 MiB` to `4 GiB`, `d = 512` Dirty Pages, `8T`)

Because `rsync` sends per-block rolling checksums proportional to total database size `O(N)` whereas `ocelot_page_*` cancels every unmodified page to `0 B`, Ocelot's wire footprint stays invariant (`~414.4 KiB`) from `64 MiB` up to **`4 GiB`** (`480` sparse `2`-sub-block pages + `32` full `64`-sub-block B-tree splits = `512` dirty pages):

| Total DB Size (`4 KiB` Pages) | Mode | Ocelot Wire | SQLite WAL | `rsync -B 512` Wire | Wire Advantage | `8T` Cold Scan (`A / B`) | `8T` Sync / Solve |
| :--- | :--- | ---: | ---: | ---: | :--- | ---: | ---: |
| **`64 MiB`** (`16,384` pages) | `PATCH_1RTT` | **`414.3 KiB`** | `2,060.0 KiB` | `2,148.8 KiB` | **`5.0×` `<` WAL, `5.2×` `<` `rsync`** | `8.23 / 8.40 ms` | **`3.24 ms`** |
| **`256 MiB`** (`65,536` pages) | `PATCH_1RTT` | **`414.4 KiB`** | `2,060.0 KiB` | `6,756.8 KiB` | **`5.0×` `<` WAL, `16.3×` `<` `rsync`** | `33.6 / 36.5 ms` | **`3.44 ms`** |
| **`1 GiB`** (`262,144` pages) | `PATCH_1RTT` | **`414.4 KiB`** | `2,060.0 KiB` | `25,188.8 KiB` | **`5.0×` `<` WAL, `60.8×` `<` `rsync`** | `158.7 / 158.8 ms` | **`3.73 ms`** |
| **`4 GiB`** (`1,048,576` pages) | **`PATCH_1RTT`** | **`414.4 KiB`** | `2,060.0 KiB` | `98,916.8 KiB` | **`5.0×` `<` WAL, `238.7×` `<` `rsync`** | **`656.7 / 652.4 ms`** (`6.24 GB/s`/peer) | **`4.61 ms`** |
| **`4 GiB`** (`1,048,576` pages) | **`ONEWAY_0RTT` (`t = 4`)** | **`725.9 KiB`** | `2,060.0 KiB` | `98,916.8 KiB` | **`2.8×` `<` WAL, `136.3×` `<` `rsync`** | `898.0 ms` | **`4.48 ms`** |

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
