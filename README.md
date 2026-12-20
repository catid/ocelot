# <img src="docs/logo.svg" alt="Ocelot logo" width="64" height="64" align="absmiddle">&nbsp; Ocelot

**Zero-allocation, SIMD-accelerated rateless set reconciliation in C99 / C++20.**

Two servers hold nearly identical sets of fixed-width IDs. **Ocelot** discovers which IDs each server is missing without sending both complete sets, streaming small coded summaries until the receiver has enough information — even when neither side knows how many IDs differ.

On a verified `N = 1,000,000` `8-byte` key workload with `d = 1,000` uniform differences (`AMD Ryzen Threadripper 9980X`, pinned `taskset -c 16` `1T` / `16–23` `8T`, `PAIR3_21B` with opt-in `AES-128-MMO`), Ocelot reconciles in **one round trip** using **`13.77 B/diff`** (`13,768 B` total), **`18.44 ms` sender build + `0.34 ms` decode** (`18.77 ms` 3-stage elapsed subtotal; `37.23 ms` across all 7 recorded stages including receiver build), or **`2.36 ms` sender build (`2.69 ms` 3-stage subtotal)** with 8 sender threads and **`0` hot-path heap allocations**. Ocelot supports `4 B`, `8 B`, `16 B`, and `32 B` keys (such as SHA-256 digests, Nostr event IDs, IPFS multihash digests, or mempool txids) and compiles across x86-64, ARM64, and WebAssembly.

---

## Why Ocelot Stands Out

1. **Sub-Millisecond Degree-2 Collision Solving (`PAIR3` 3-Core Cells):** Classical Rateless IBLTs only peel cells holding 1 unknown item. Each Ocelot `PAIR3` cell carries a cubic power sum $`s_3 = \bigoplus \tilde{x}^3`$ over $`\mathbb{F}_{2^{64}}`$, solving **2-item collisions in 24-cell / 48-key Montgomery + Itoh–Tsujii SIMD batches** via a `512 B` Artin–Schreier linear solver (`8` `VGF2P8AFFINEQB` instructions per `8` solves on `AVX-512+GFNI`). On `N = 1,000,000, d = 1,000` (`9980X`), `PAIR3` decodes in **`0.34 ms`** (`8 B`, **`13.77 B/diff`** / **`13.14 B/diff`** with `PAIR3_20B`) and **`0.42 ms`** (`32 B`, **`45.96 B/diff`**) — **`2.43×` smaller than `RIBLT-Go` streaming (`8 B`)** and **`1.90×` smaller than `RIBLT-Go` fixed sketch (`32 B`)**.
2. **Cache-Hot SIMD Ingestion (`AES-128-MMO` & `SipHash-2-4-128`):** Combines opt-in 10-round FIPS-197 `AES-128-MMO` (or default portable `SipHash-2-4-128`), pure-integer skip schedules, and dual zero-allocation ingestion: a 16-lane AVX-512 fused streaming kernel (`ingest_q24_stream`) for L2-resident sketches ($`\le 512\,\text{KiB}`$) backed by a two-pass 512-cell L1D radix slab for larger sketches.
3. **Verify-Then-Commit ($`\mathbb{Z}/2^{128}\mathbb{Z}`$ `G_vtc` Barrier):** Frame 0 carries a 128-bit wrapping modular-addition accumulator $`\sum H_{\mathrm{vtc}}(x) \pmod{2^{128}}`$ checked inside a 6-step zero-mutation barrier — rejecting corrupted or mismatched frames with `OCELOT_CORRUPT` before touching caller outputs. Supply a 32-byte secret `channel_exporter` (from TLS/QUIC/Noise) against active adversaries; optional `remote_commitment` is an unkeyed 256-bit whole-set consistency check against accidental set drift.

---

## Head-to-Head Competitor Comparison

Measured on an idle **`AMD Ryzen Threadripper 9980X (Zen 5, 64-Core)`** (`host=work`, `x86_64`, pinned `taskset -c 16` `1T` and single-CCD `taskset -c 16–23` `8T`, GCC-13 Release `PGO=OFF`) with cold builds, `100%` `exact_match`, `hot_allocations == 0` across all `215` Ocelot runs, and all 9 pinned open-source competitors built at `-O3` / `--release` / `GOAMD64=v4` (`bench/competitors.lock`). Full **7-stage** peer timings and all 9 workloads live in **[`BENCHMARKS.md`](BENCHMARKS.md)**.

### `8-Byte` Keys (`N = 1,000,000, d = 1,000` Uniform Differences)

| Implementation | Sizing Policy | RTT | Wire (`B/d`) | Build+Enc (`ms`) | Decode (`ms`) |
| :--- | :--- | :---: | ---: | ---: | ---: |
| **Ocelot `PAIR3_20B`** (`1T`, AES) | Streaming (unknown $`d`$) | **1** | **13.14** | **18.33** | **0.34** |
| **Ocelot `PAIR3_21B`** (`1T`, AES) | Streaming (unknown $`d`$) | **1** | **13.77** | **18.44** | **0.34** |
| **Ocelot `PAIR3_21B`** (`8T` sender, AES) | Streaming (unknown $`d`$) | **1** | **13.77** | **2.36** | **0.34** |
| **Ocelot `PAIR3` prefix** (`8T`, AES)\* | Fixed prefix (oracle $`d`$) | **1** | **15.84** | **2.09** | **0.24** |
| **Ocelot `SINGLETON_13B+S3`** (`8T`, AES) | Streaming (unknown $`d`$) | **1** | **18.86** | **2.50** | **0.20** |
| **Ocelot `PAIR3_21B`** (`1T`, `SipHash`) | Streaming (unknown $`d`$) | 1 | 14.47 | 21.82 | 0.33 |
| [`yangl1996/riblt`](https://github.com/yangl1996/riblt) (`streaming`, Go, `n=1`) | Streaming (unknown $`d`$) | 1 | 33.42 | 2,104.0 | 2,070.2 |
| [`yangl1996/riblt`](https://github.com/yangl1996/riblt) (`sketch`, Go)\* | Fixed sketch (oracle $`d`$) | 1 | 43.58 | 152.2 | 0.59 |
| [`ngerakines/riblt-rs`](https://github.com/ngerakines/riblt-rs) (`streaming`, Rust, `n=1`) | Streaming (unknown $`d`$) | 1 | 33.42 | 2,111.2 | 2,039.0 |
| [`ngerakines/riblt-rs`](https://github.com/ngerakines/riblt-rs) (`checked_sketch`, Rust)\* | Fixed sketch (oracle $`d`$) | 1 | 46.18 | 122.9 | 0.16 |
| [`samWighton/rateless_iblt`](https://github.com/samWighton/rateless_iblt) (`progressive`, Rust) | Streaming (unknown $`d`$) | 1 | 33.80 | 263.7 | 247.9 |
| [`hoytech/riblet`](https://github.com/hoytech/riblet) (`streaming`, C++, `n=1`) | Streaming (unknown $`d`$) | 1 | 45.00 | 3,306.0 | 1.85 |
| [`whitewum/self-sizing`](https://github.com/whitewum/self-sizing) (Go) | Adaptive 2-round | 2 | 70.19 | 37.28 | 0.08 |
| [`hoytech/negentropy`](https://github.com/hoytech/negentropy) (`vector_unsorted`, C++)\*\* | Range partitioning | 3 | 1,350.8 | 89.55 | 14.75 |
| [`Bulk-trade/bulksketch`](https://github.com/Bulk-trade/bulksketch) (`bucket16`, Rust)\* | Fixed BCH (oracle $`d`$) | 1 | 12.22 | 22.98 | 1.86 |
| [`bitcoin-core/minisketch`](https://github.com/bitcoin-core/minisketch) (`oracle`, C++, `n=1`)\* | Fixed BCH (oracle $`d`$) | 1 | 8.00 | 4,586.5 | 138.1 |
| [`djwj233/XYZ-Sketch`](https://github.com/djwj233/XYZ-Sketch) (`circular_ell6`, C++)\* | Fixed $`\mathbb{F}_{2^{30}}`$ (oracle $`d`$) | 1 | *(hits $`\mathbb{F}_{2^{30}}`$ collision)* | — | — |

### `32-Byte` Keys / SHA-256 (`N = 1,000,000, d = 1,000` Uniform Differences)

| Implementation | Sizing Policy | RTT | Wire (`B/d`) | Build+Enc (`ms`) | Decode (`ms`) |
| :--- | :--- | :---: | ---: | ---: | ---: |
| **Ocelot `KEY256_PAIR3`** (`1T`, AES) | Streaming (unknown $`d`$) | **1** | **45.96** | **32.30** | **0.42** |
| **Ocelot `KEY256_PAIR3`** (`8T` sender, AES) | Streaming (unknown $`d`$) | **1** | **45.96** | **4.11** | **0.43** |
| **Ocelot `KEY256_PAIR3` prefix** (`8T`, AES)\* | Fixed prefix (oracle $`d`$) | **1** | **51.94** | **3.71** | **0.34** |
| **Ocelot `KEY256_40B+S3`** (`8T`, AES) | Streaming (unknown $`d`$) | **1** | **55.18** | **4.05** | **0.29** |
| **Ocelot `KEY256_PAIR3`** (`1T`, `SipHash`) | Streaming (unknown $`d`$) | 1 | 45.96 | 42.14 | 0.45 |
| [`yangl1996/riblt`](https://github.com/yangl1996/riblt) (`sketch`, Go)\* | Fixed sketch (oracle $`d`$) | 1 | 87.17 | 298.7 | 0.68 |
| [`samWighton/rateless_iblt`](https://github.com/samWighton/rateless_iblt) (`block`, Rust)\* | Fixed block (oracle $`d`$) | 1 | 87.17 | 502.1 | 330.1 |
| [`hoytech/riblet`](https://github.com/hoytech/riblet) (`fixed_prefix`, C++)\* | Fixed prefix (oracle $`d`$) | 1 | 104.26 | 628.3 | 1.32 |
| [`hoytech/negentropy`](https://github.com/hoytech/negentropy) (`vector_unsorted`, C++) | Range partitioning | 3 | 1,342.5 | 109.4 | 25.47 |

*\*Modes marked with `*` size their initial sketch/prefix from true $`d`$ inside the benchmark adapter. \*\*`negentropy` embeds 8-byte keys in 32-byte IDs on the 8 B dataset.*

![Ocelot Wire Efficiency vs Competitors](docs/charts/ocelot_wire_efficiency.png)

![Ocelot 3-Stage Elapsed Subtotal vs Competitors](docs/charts/ocelot_cpu_speed.png)

### Honest Regime Guide — When Another Tool Wins

| Workload Regime | Best Choice | Measured Tradeoff (`9980X`, 3-Stage Subtotals) |
| :--- | :--- | :--- |
| **Tiny `4 B` sets with small $`d`$** (Bitcoin Erlay `N=210, d=16` / `N=4K, d=64`) | `minisketch` or `XYZ-Sketch` | `minisketch` sends **`64–72 B`** (`N=210`) and `680 B` (`2 RTT`, `4.74 ms` at `N=4K`); `XYZ-Sketch` sends **`184 B`** / **`460 B`** (`0.094 ms`). Ocelot `PAIR3_21B` sends `384 B` / `1,312 B` in **`0.092 ms`** (`51.4×` faster than `minisketch`) without $`\mathbb{F}_{2^{30}}`$ birthday collisions. |
| **Clustered range holes over timestamped keys** (Nostr `10_hist_holes`, `100K, d=1K`) | `hoytech/negentropy` | When diffs cluster in a few range gaps and `2–3` RTTs fit, `negentropy` (`btree_mem`) sends **`35.05 B/diff`** (`20.30 ms`) vs Ocelot's **`45.96 B/diff`** (**`3.48 ms` `1T` / `0.82 ms` `8T`** — **`5.8×` / `24.8×` faster** in `1 RTT`). On `recent_tail` and `uniform`, Ocelot uses **`2.75×` to `16.3×` less wire**. |
| **Known exact $`d`$ (`8 B` keys, non-rateless)** | `Bulk-trade/bulksketch` | With exact $`d`$ known, `bulksketch` sends `12.22 B/diff` (`24.85 ms`); Ocelot `PAIR3_20B` achieves **`13.14 B/diff`** (**`18.66 ms` `1T`**, `1.33×` faster) with no $`d`$-oracle. |
| **Unknown-$`d`$ streaming, P2P mempools, CRDTs, Nostr uniform/tail, `8 B`/`32 B` hashes** | **Ocelot** | **`1 RTT`** (`PAIR3_21B`: **`13.57–13.77 B/diff`** on `8 B` in `1.27–18.77 ms`; `KEY256_PAIR3`: **`44.8–48.2 B/diff`** on `32 B` in **`0.62–32.72 ms`**). On `N=250K, d=2K` churn, `SINGLETON_13B+S3` streams rateless continuations (`2 RTT`, **`18.51 B/diff`**, `0` discarded bytes). |

![Real-World Protocol Profiles](docs/charts/ocelot_profiles.png)

---

## Profile Picker & Configuration Defaults

Calling `ocelot_config_init(&cfg, sizeof(cfg))` initializes safe portable defaults: `profile = OCELOT_PROFILE_PAIR3_21B`, `key_bytes = 8`, `flags = OCELOT_FLAG_S3_ESCAPE` (default PRF is portable `SipHash-2-4-128`), `isa_override = OCELOT_ISA_AUTO`, `max_keys = 1024`, `max_cells = 2048`, `max_diff = 1024`.

| Key Width | Recommended Profile (`cfg.profile`) | Wire / Cell | When to Pick It |
| :--- | :--- | ---: | :--- |
| **`4` or `8 B`** | **`OCELOT_PROFILE_PAIR3_21B`** *(default)* | `21 B` | Best all-around choice (`13.77 B/diff`, **`0.34 ms`** decode on `8 B` AES). |
| **`4` or `8 B`** | `OCELOT_PROFILE_PAIR3_20B` | `20 B` | Tightest rateless bandwidth (`13.14 B/diff`, **`0.34 ms`** decode on `8 B` AES). |
| **`4` or `8 B`** | `OCELOT_PROFILE_PAIR3_24B` | `24 B` | 8-byte aligned cells with full `32-bit` counters (large sets / heavy churn). |
| **`4` or `8 B`** | `OCELOT_PROFILE_SINGLETON_13B` / `_16B` | `13 B` / `16 B` | Lowest decode latency (**`0.20 ms`** & `18.86 B/diff` on `SINGLETON_13B+S3`, `N=1M, d=1K`). |
| **`16 B`** | **`OCELOT_PROFILE_KEY128_PAIR3`** | `37 B` | Native 16-byte keys with 3-core degree-2 peeling (`KEY128_24B` for singleton). |
| **`32 B`** | **`OCELOT_PROFILE_KEY256_PAIR3`** | `69 B` | Native 32-byte keys (`45.96 B/diff`, **`0.42 ms`** decode; `KEY256_40B` for singleton). |

**Feature Flags (`ocelot_config_t::flags`):**
- `OCELOT_FLAG_PRF_AES128_MMO`: **Opt-in** 10-round FIPS-197 `AES-128-MMO` (recommended on x86-64 AES-NI/VAES & ARM64 Crypto); leave `0` for portable `SipHash-2-4-128`.
- `OCELOT_FLAG_PINSKETCH_D32`: Embeds a `256 B` odd-syndrome `PinSketch` (`4 B`/`8 B` keys) at offset `48` of Frame 0 alongside up to `min(16, max_cells)` coded cells (`640 B` Packet 0 for `PAIR3_21B`), solving up to `min(32, max_diff)` nonzero diffs (`min(33, max_diff)` with `key == 0`; detected overflow `d > max_diff` returns `OCELOT_CAPACITY`) in one datagram when `max_keys > 0` (local membership table) or when stateless (`max_keys == 0`) RREF+MitM orientation succeeds (`<= 16` cell-0-only items and `<= 8` positive-cell free variables across received Packet-0 cells).
- `OCELOT_FLAG_S3_ESCAPE`: Adds a Frame-0 global cubic `S_3` block on singleton profiles to break 2-item peeling deadlocks automatically (ignored on `PAIR3`).


---

## `OCELOT_2.0` (`OC20` / `OR20`) Ultra-Compact Profiles & Zero-Oracle 2-Flight API

In addition to the frozen `31`-symbol `OCELOT_1.0` rateless streaming API, `libocelot` exports **`28` additive `OCELOT_2.0` C99 functions** (`59` total exports under `SOVERSION 1`, available in C99, C++20, Python, Go, and Rust): `20` `OC20`/`OR20` functions for ultra-compact **1-RTT** and **zero-oracle 2-flight (`OC20 <-> OR20`)** reconciliation up to `d = 10,000`, plus `8` streaming schedule, stateless MT-receiver, and contiguous-prefix peel-gate functions:

| `OCELOT_2.0` Profile (`ocelot_v2_profile_t`) | Key | Mode | `1-RTT` (`max_diff = 996` / `997..1,098` / `2,500`) | `2-Flight` `OC20` (`max_diff = 1,000`: `1+0` / `500+500`) | When to Pick It |
| :--- | :---: | :---: | ---: | ---: | :--- |
| **`OCELOT_V2_PROFILE_SLPB8`** (`0x03`) | `8 B` | Stateless (`max_keys = 0`) | **`7,858 B`** / `41,231 B` / `41,231 B` | **`1,660 B`** / **`7,930 B`** (`42,891 B` if `10K` escalated) | Minimum wire bandwidth on `8 B` keys (`< 2 KiB` self-reciprocal RS `1 <= m <= 32` + literal Cantor-LCH Additive FFT with `72 B` Factored Frobenius bridge `33 <= m <= 255` + `GF(4)` Subspace-MUSIC + `PinSketch-24`). |
| **`OCELOT_V2_PROFILE_T3_INDEXED46`** (`0x04`) | `8 B` | Indexed (`max_keys > 0`) | **`8,147 B`** / `65,795 B` / `65,795 B` | **`2,049 B`** / **`10,546 B`** (`8,323 B` at `0+996`) | Local `46`-bit locator lookup (`16+30` / `20+26` Stage-A packing, odd Stage-B locator) + `18`-bit directional payload band (`24` $`\mathbb{F}_{2^{64}}`$ powers `1..24` heavy rows; ribbon nullity $`\nu \le 24`$ with $`\mathrm{rank}(V N) = \nu`$ or expanded `18`-bit $`\mathbb{F}_2`$ rank $`18\nu`$ following scalar failure for $`n_r \le 1,024`$ post-local-peel remote locators with $`\nu = n_r - \mathrm{rank}_{\mathbb{F}_2}(B)`$, $`0 \lt R_{\mathrm{send}} \le 10,800`$, $`0 \lt \nu \le 80`$) + `16 B` $`(S_1, S_3)`$ Vandermonde / `PinSketch-12` cancelled-pair healing (wide $`n_r \gt 23`$ span-dependent $`b(l_{\mathrm{hid}}) = B_{\mathrm{vis}} u`$ requires $`H_{\mathrm{send}} = 24`$, $`0 \lt R_{\mathrm{send}} \le 10,800`$, $`n_r \le 1,024`$, visible nullity $`k \le 11`$, full $`12 \times (k + 1)`$ Frobenius rank, exhaustive $`2^k`$ cosets at $`k \le 8`$ or base + $`k`$ toggles at $`k \in [9, 11]`$ for direct/complement weight $`\le 11`$, and first-$`\min(64, n_r)`$ `1`-flip weight-`12` / $`(n_r - 12)`$ probing on cosets $`\lt 16`$; fails closed outside). |
| **`OCELOT_V2_PROFILE_T5A_CYCLIC32`** (`0x05`) | `32 B` | Stateless (`max_keys = 0`) | **`33,067 B`** / `70,664 B` (`74,264 B` @ `1,099`) / `106,664 B` | **`3,200 B`** / **`33,186 B`** (`+16 B` `OR20`) | Compact stateless `32 B` digest reconciliation (`~28%` smaller wire than `KEY256_PAIR3` in `2-Flight` / `small` `1-RTT` with zero local index; requires ribbon nullity $`\nu \le 24`$ and full projected Vandermonde rank $`\mathrm{rank}(V N) = \nu`$, failing closed outside). |
| **`OCELOT_V2_PROFILE_T5C_LOOKUP32`** (`0x07`) | `32 B` | Arena index or Cold-DB Callback | **`41,355 B`** / `80,360 B` (`85,160 B` @ `1,099`) / `128,360 B` | **`3,584 B`** / **`41,474 B`** (`82,168 B` @ `1,000` / up to `432,312 B` @ `10,000` if `10K` escalated) | Peels $`B \setminus A`$ locally via `max_keys > 0` or `ocelot_v2_lookup_key_fn_t` (`OCELOT_V2_LOOKUP_ERROR` and malformed candidates abort immediately with `OCELOT_BAD_STATE`); heals `(0..2, 0..8)` single-prefix collisions (including zero-projection `(2, 2)` collisions) via a `96 B` $`\mathbb{F}_{2^{64}}[u]/(u^3 + u + 1)`$ $`(S_1, S_3, H_1, H_3)`$ zero-kernel anchor + `16`-point MDS directional lane under Stage-B ribbon nullity $`\nu \le 24`$ ($`\mathrm{rank}(V N) = \nu`$), non-vanishing aggregate anchor $`(S_1, S_3) \ne (0, 0)`$ on even colliding multiplicity, and — for wide $`m_{\mathrm{vis}} \gt 23`$ zero-heavy `191`-plane hidden-$`h_0`$ extraction when not resolved by a nonzero cubic anchor — both full visible binary ribbon column rank $`\mathrm{rank}(B_{\mathrm{vis}}) = m_{\mathrm{vis}}`$ and surviving active-row rank increase $`\mathrm{rank}(B_{\mathrm{act}}) \lt \mathrm{rank}([B_{\mathrm{act}} \mid b_{\mathrm{act}}(h_0)])`$ (failing closed with `0` output mutation outside). |

- **Piecewise `1-RTT` Planner (`<= 996` vs `997+`) & Zero-Oracle 2-Flight (`OCELOT_V2_FLAG_TWO_FLIGHT`):** Without feedback (`1-RTT`), `max_diff <= 996` selects `small` regimes (`SLPB-8` steps across **`48 / 408 / 1,175 / 2,927 / 7,858 B`** at `max_diff = 0 / 1..24 / 25..64 / 65..256 / 257..996`), whereas `max_diff >= 997` provisions the `10K` tier (`SLPB-8` and `T3` stay constant across `997..2,500`; `T5A` and `T5C` step their `10K` ribbon length through exact divisors of `10,800`, stepping at `max_diff = 1,099` and scaling to `2,500`). Indexed local ingestion rejects duplicates transactionally with `OCELOT_DUPLICATE_KEY` (`10`). With `OCELOT_V2_FLAG_TWO_FLIGHT`, reconciliation completes in **at most `2` sender `OC20` frames and at most `1` `16 B` `OR20` wire feedback request** (`32 B` is the decoded `ocelot_v2_wire_req_t` C struct; `32 B` wire requests fail closed with `OCELOT_CORRUPT`): `Flight-1` sends a fixed probe (`1,660 B` `SLPB-8`, `1,728 B` `T3`, `1,712 B` `T5A`, `1,808 B` `T5C`), and when needed, `process_frame` emits one `16 B` `OR20` request: direct Stage-B requests size capacity to `nr + 2` (`T3` and `T5C`, aligned to a multiple of `16` rows on `T5C` when `n_unk >= 24`), combined Stage-A+Stage-B requests bound total differences via `d_ub = min(1000, n_odd + 2 * nc_sa)` with directional `+4` headroom (`T3` and `T5C`, plus `n_odd + 2` floor and `16`-row alignment for `n_unk_est >= 24` on `T5C`; `T5A` uses `d_ub`), and `max_diff > 996` overflow escalates to `10K` (up to `432,312 B` on `T5C` at `max_diff = 10,000`).
- **Additive Streaming, Stateless MT-Receiver & Contiguous Peel-Gate Helpers (`@@OCELOT_2.0`):** `ocelot_burst_interleave32_frame` and `ocelot_schedule_tx_frame` interleave `16`-cell streaming frames across bursty links with optional spaced anchor duplication; `ocelot_decoder_mt_scratch_bytes` and `ocelot_decoder_ingest_local_batch_mt` parallelize stateless (`max_keys == 0`) receiver local-key ingestion (dispatching worker threads at `N >= 131,072` keys while charging `0 B` extra scratch on `1T` callers); and `ocelot_decoder_has_anchor`, `ocelot_decoder_contiguous_prefix_cells`, `ocelot_decoder_set_peel_gate`, and `ocelot_decoder_step_peel_gated` defer speculative peeling until a `128`-bit contiguous-prefix adjacent-count energy gate wakes (using overflow-free widened `int64_t(cnt32[i+1]) - int64_t(cnt32[i])` differences on `cnt32` profiles and `int8_t` wrap differences on `cnt8` profiles; per `include/ocelot.h`, `pop_budget == 0` performs non-committing corruption checks without mutating outputs or setting `reconciled`, whereas `pop_budget > 0` authorizes `Packet-0` `PinSketch` insertion, propagates residual `pop_budget` into nested cell-queue peeling, and returns `OCELOT_MORE_WORK` whenever queued or paused work remains; on out-of-order transports, leave gating disabled `0` or pass `force_final_peel = 1` once frames arrive).

---

## Hardware ISA Scaling

Ocelot compiles **9 isolated per-ISA translation units** (`scalar`, `ssse3`, `avx2`, `avx2_gfni`, `avx512`, `avx512_gfni_vaes`, baseline `ARMv8.0-A` NEON, `ARM64` `PMULL+AES`, and decoupled `WASM SIMD128`) with `-fno-exceptions -fno-rtti -fno-lto`, strict per-function stack budgets (`.su <= 12,288 B`), and automatic runtime dispatch (`OCELOT_ISA_AUTO`). Wire lengths are invariant across every ISA (`13,768 B` on `8 B`; `45,960 B` on `32 B`), certified byte-exact across `384` configs × `6` backends by `test_simd_kats`.

![Runtime ISA Dispatch Scaling](docs/charts/ocelot_isa_scaling.png)

---

## Building & Linking

Ocelot has **zero runtime dependencies** (only CMake `>= 3.22` and a C99 + C++20 compiler) and exports an exact **`59`-symbol C99 ABI** (`31` frozen `OCELOT_1.0` exports + `28` additive `OCELOT_2.0` exports in `cmake/ocelot.map`, `SOVERSION 1`).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

- **CMake `add_subdirectory()`:** Link `ocelot::ocelot` (static `libocelot_static.a`) or `ocelot::ocelot_shared` (shared `libocelot.so` / `.dylib`).
- **Direct CLI compile & link (Linux example, run from the repository root containing `./build`):**
  ```bash
  cc  -std=c99   -O3 app.c   -Iinclude -Lbuild -Wl,-rpath,./build -locelot -o app_c
  c++ -std=c++20 -O3 app.cpp -Iinclude -Lbuild -Wl,-rpath,./build -locelot -o app_cpp
  ```
- **Optional benchmark adapter** (requires OpenSSL `libcrypto`): pass `-DOCELOT_BUILD_BENCH=ON`.

---

## Quick Start (C99 / C++20)

This self-contained program compiles cleanly as both strict **C99** and **C++20** (`-Wall -Wextra -Wpedantic -Werror`). It reconciles `10,000` shared 8-byte keys plus `150` unknown differences (`|A\B| = 80`, `|B\A| = 70`) using caller-owned 64-byte-aligned arenas and streaming `PAIR3_21B` frames with **`0` hot-path allocations**:

```c
#include <ocelot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static void *alloc_aligned64(size_t bytes, void **raw_out) {
    uint8_t *raw = (uint8_t *)malloc(bytes + 64u);
    if (!raw) return NULL;
    *raw_out = raw;
    return (void *)(((uintptr_t)raw + 63u) & ~(uintptr_t)63u);
}

int main(void) {
    const size_t n_shared = 10000u, n_only_a = 80u, n_only_b = 70u;
    uint64_t *peer_a = (uint64_t *)malloc((n_shared + n_only_a) * sizeof(uint64_t));
    uint64_t *peer_b = (uint64_t *)malloc((n_shared + n_only_b) * sizeof(uint64_t));
    uint64_t only_a[256], only_b[256];
    ocelot_config_t cfg;
    size_t enc_ws = 0u, dec_ws = 0u, frame_cap = 0u, total_wire = 0u;
    void *enc_raw = NULL, *dec_raw = NULL, *enc_arena = NULL, *dec_arena = NULL;
    uint8_t *frame = NULL;
    ocelot_encoder_t *enc = NULL;
    ocelot_decoder_t *dec = NULL;
    uint32_t cell_start = 0u;
    const uint32_t chunk = 32u;
    size_t i, got_remote = 0u, got_local = 0u;

    if (!peer_a || !peer_b) return 1;
    for (i = 0u; i < n_shared; ++i) {
        uint64_t k = UINT64_C(0x1000000000000000) + (uint64_t)i * UINT64_C(0x9E3779B97F4A7C15);
        peer_a[i] = k;
        peer_b[i] = k;
    }
    for (i = 0u; i < n_only_a; ++i) peer_a[n_shared + i] = UINT64_C(0xAAAA000000000001) + i;
    for (i = 0u; i < n_only_b; ++i) peer_b[n_shared + i] = UINT64_C(0xBBBB000000000001) + i;

    if (ocelot_config_init(&cfg, sizeof(cfg)) != OCELOT_OK) return 1;
    cfg.profile       = OCELOT_PROFILE_PAIR3_21B;
    cfg.flags         = OCELOT_FLAG_PRF_AES128_MMO;
    cfg.key_bytes     = 8u;
    cfg.max_keys      = 16384u;
    cfg.max_cells     = 512u;
    cfg.max_diff      = 256u;
    cfg.session_id[0] = 0x42u;

    if (ocelot_encoder_workspace_bytes(&cfg, &enc_ws) != OCELOT_OK) return 1;
    if (ocelot_decoder_workspace_bytes(&cfg, &dec_ws) != OCELOT_OK) return 1;
    if (ocelot_frame_bytes_bound((ocelot_profile_t)cfg.profile, cfg.flags, 0u, chunk, &frame_cap) != OCELOT_OK) return 1;

    enc_arena = alloc_aligned64(enc_ws, &enc_raw);
    dec_arena = alloc_aligned64(dec_ws, &dec_raw);
    frame = (uint8_t *)malloc(frame_cap);
    if (!enc_arena || !dec_arena || !frame) return 1;

    /* Zero-allocation hot path */
    if (ocelot_encoder_init(&cfg, enc_arena, enc_ws, &enc) != OCELOT_OK) return 1;
    if (ocelot_decoder_init(&cfg, dec_arena, dec_ws, &dec) != OCELOT_OK) return 1;
    if (ocelot_encoder_ingest_batch(enc, peer_a, n_shared + n_only_a) != OCELOT_OK) return 1;
    if (ocelot_decoder_ingest_local_batch(dec, peer_b, n_shared + n_only_b) != OCELOT_OK) return 1;

    /* Stream rateless frames until verified decode completes (unknown d) */
    for (;;) {
        size_t n_bytes = 0u;
        ocelot_status_t st;
        if (ocelot_encoder_emit_cells(enc, cell_start, chunk, frame, frame_cap, &n_bytes) != OCELOT_OK) return 1;
        total_wire += n_bytes;
        if (ocelot_decoder_ingest_remote_frame(dec, frame, n_bytes) != OCELOT_OK) return 1;
        /* UINT32_MAX drains to quiescence; finite pop_budget (> 0; 0 is non-committing) returns OCELOT_MORE_WORK when paused */
        st = ocelot_decoder_step_peel(dec, UINT32_MAX);
        if (st == OCELOT_OK) break;
        if (st != OCELOT_NEED_MORE) return 1;
        cell_start += chunk;
    }

    if (ocelot_decoder_diff_counts(dec, &got_remote, &got_local) != OCELOT_OK) return 1;
    if (ocelot_decoder_extract_diff(dec, only_a, 256u, only_b, 256u) != OCELOT_OK) return 1;
    printf("Reconciled |A\\B|=%zu |B\\A|=%zu in %zu wire bytes (%.2f B/diff)\n",
           got_remote, got_local, total_wire, (double)total_wire / (double)(got_remote + got_local));

    free(frame); free(dec_raw); free(enc_raw); free(peer_b); free(peer_a);
    return (got_remote == n_only_a && got_local == n_only_b) ? 0 : 1;
}
```

**1-RTT Packet-0 Fastpath with Streaming Fallback:** When `OCELOT_FLAG_PINSKETCH_D32` is enabled, emit Packet 0 with `ocelot_encoder_emit_packet0()`, pass it to `ocelot_decoder_ingest_remote_frame()`, and call `ocelot_decoder_try_packet0()`. If it returns `OCELOT_OK`, reconciliation is finished in one datagram (see [`examples/reconcile_demo.c`](examples/reconcile_demo.c)); if it returns `OCELOT_NEED_MORE`, resume continuation frames starting at `cell_start = (cfg.max_cells < OCELOT_PACKET0_CELLS) ? cfg.max_cells : OCELOT_PACKET0_CELLS` (`min(16, max_cells)` — never re-send `cell_start = 0`); detected overflow `d > cfg.max_diff` returns `OCELOT_CAPACITY` (whereas an unresolved candidate that spends its cell budget before overflow is proven reports `OCELOT_STALLED` or `OCELOT_EXHAUSTED`); if `cfg.max_cells <= OCELOT_PACKET0_CELLS` and Packet 0 still cannot close the residual (for example, `d > 32` or stateless `max_keys == 0` with `max_cells == 1` exceeding cell-0 MitM capacity), it returns terminal `OCELOT_EXHAUSTED` (whereas `OCELOT_STALLED` is reported once received prefixes reach the peeling stall envelope — minimum `80` cells on `PAIR3`, `88` cells on singleton — without closing).

---

## Multi-Language Bindings (Rust, Go, Python)

All language bindings live strictly inside `bindings/{rust,go,python}/` (zero manifests in the repository root, designed for repository-local builds; CMake consumers request `find_package(ocelot 2.0 REQUIRED)` under `SameMajorVersion` while existing `OCELOT_1.0` ELF binaries continue linking `libocelot.so.1` unchanged) and bind all `59` C99 symbols (`31` frozen `OCELOT_1.0` + `28` additive `OCELOT_2.0`):

| Language | Path | Build, Test & Demo |
| :--- | :--- | :--- |
| **Rust** | [`bindings/rust/`](bindings/rust/) | `cd bindings/rust && cargo test --release && cargo run --release --example p2p_reconcile` |
| **Go** | [`bindings/go/`](bindings/go/) | `cd bindings/go && ./build_native.sh && go test -race -v ./... && go run ./cmd/demo` |
| **Python** | [`bindings/python/`](bindings/python/) | `cd bindings/python && python3 setup.py build_ext --inplace && python3 -m pytest -v && python3 demo.py` |

**Python Quick Start (`bindings/python/demo.py`, safe under `python3 -O`):**

```python
import struct, ocelot

pack = lambda xs: b"".join(struct.pack("<Q", v) for v in xs)
shared = [(0x1000000000000000 + i * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF for i in range(1000)]
cfg = ocelot.Config(
    profile=ocelot.Profile.PAIR3_21B, key_bytes=8, max_keys=2048, max_cells=512, max_diff=512,
    flags=ocelot.OCELOT_FLAG_PINSKETCH_D32 | ocelot.OCELOT_FLAG_PRF_AES128_MMO,
    session_id=b"\x42" * 16,
)
with ocelot.Encoder(cfg) as enc, ocelot.Decoder(cfg) as dec:
    enc.ingest_batch_mt(pack(shared + [0xAAAA000000000001 + i for i in range(6)]), num_threads=4)
    dec.ingest_local_batch(pack(shared + [0xBBBB000000000001 + i for i in range(4)]))
    pkt0 = enc.emit_packet0()
    dec.ingest_remote_frame(pkt0)
    progress = dec.try_packet0()
    if progress != ocelot.DecodeProgress.SOLVED:
        raise RuntimeError(f"Packet-0 decode returned {progress}")
    diff = dec.extract_diff()
    print(f"|A\\B|={len(diff.remote_keys())}, |B\\A|={len(diff.local_keys())} in {len(pkt0)} B")
```

**Rust Quick Start (excerpt from `bindings/rust/ocelot/examples/p2p_reconcile.rs`):**

```rust
let cfg = Config::new(Profile::Pair3_21B, 8, 2048, 512, 512)?
    .with_flags(OCELOT_FLAG_PINSKETCH_D32 | OCELOT_FLAG_PRF_AES128_MMO)
    .with_session_id([0x42; 16]);
let (mut enc, mut dec) = (Encoder::new(cfg)?, Decoder::new(cfg)?);
enc.ingest_batch(&peer_a_bytes)?;
dec.ingest_local_batch(&peer_b_bytes)?;
let mut pkt0 = vec![0u8; frame_bytes_bound(Profile::Pair3_21B, cfg.flags(), 0, OCELOT_PACKET0_CELLS)?];
let n = enc.emit_packet0(&mut pkt0)?;
dec.ingest_remote_frame(&pkt0[..n])?;
if dec.try_packet0()? == DecodeProgress::Solved {
    let diff = dec.extract_diff()?;
    println!("|A\\B|={}, |B\\A|={}", diff.remote_keys().count(), diff.local_keys().count());
}
```

**Go Quick Start (excerpt from `bindings/go/cmd/demo/main.go`):**

```go
cfg := ocelot.Config{
    Profile: ocelot.ProfilePair3_21B, Flags: ocelot.FlagPinSketchD32 | ocelot.FlagPRFAES128MMO,
    KeyBytes: 8, MaxKeys: 2048, MaxCells: 512, MaxDiff: 512,
}
cfg.SessionID[0] = 0x42
enc, _ := ocelot.NewEncoder(cfg); defer enc.Close()
dec, _ := ocelot.NewDecoder(cfg); defer dec.Close()
_ = enc.IngestBatchMT(peerABytes, 4)
_ = dec.IngestLocalBatch(peerBBytes)
capBytes, _ := ocelot.FrameBytesBound(cfg.Profile, cfg.Flags, 0, ocelot.Packet0Cells)
pkt0 := make([]byte, capBytes)
n, _ := enc.EmitPacket0(pkt0)
_ = dec.IngestRemoteFrame(pkt0[:n])
if prog, err := dec.TryPacket0(); err == nil && prog == ocelot.ProgressSolved {
    onlyRemote, onlyLocal, _ := dec.ExtractDiff()
    fmt.Printf("|A\\B|=%d, |B\\A|=%d\n", len(onlyRemote)/8, len(onlyLocal)/8)
}
```

---

## Documentation & Formal Proofs

- **[`BENCHMARKS.md`](BENCHMARKS.md)** — Full 7-stage benchmark ledger across all 9 workloads, sizing policies, repetition counts, and pinned competitor revisions.
- **[`math.md`](math.md)** — 5-minute mathematical overview of Ocelot's integer skip sampling, `PAIR3` degree-2 Artin–Schreier solver, Packet-0 `PinSketch`, and $`\mathbb{Z}/2^{128}\mathbb{Z}`$ verification.
- **[`math_details.md`](math_details.md)** — Full mathematical specification split into five chapters under `docs/math/`:
  1. [Integer Skip Samplers & Dual Cache-Hot SIMD Ingestion](docs/math/01-skip-samplers-and-radix-slab.md)
  2. [$`\mathbb{F}_{2^{64}}`$ Algebra, 3-Core `PAIR3` Cells & Artin–Schreier Recovery](docs/math/02-gf64-pair3-and-artin-schreier.md)
  3. [Packet-0 `PinSketch`, Peeling, `S_3` Escape & $`\mathbb{Z}/2^{128}\mathbb{Z}`$ VTC](docs/math/03-pinsketch-peeling-and-vtc.md)
  4. [33 Audited Lean 4 Theorems, ISA Primitives & Wire Layout](docs/math/04-lean4-theorems-isa-and-references.md)
  5. [`OCELOT_2.0` (`OC20`/`OR20`): `SLPB-8`, Hybrid Stage-1 Sketch & `GF(4)` Subspace-MUSIC](docs/math/05-ocelot20-slpb8-sr-irs-and-gf4.md)
- **[`code_math.md`](code_math.md)** — Exact code-to-mathematics mapping linking every `.rodata` table, KDF domain tag, wire offset, and kernel routine to its source file.
- **[`proofs/ocelot_bounds/README.md`](proofs/ocelot_bounds/README.md)** — **33 zero-`sorry`, zero-Mathlib Lean 4 theorems** (`30` primary + `3` supplemental, verified under `-DwarningAsError=true` with compile-time `AxiomAudit.lean` checking strictly `[propext, Quot.sound, Classical.choice]`).
- **[`bench/scripts/plot_ocelot_benchmarks.py`](bench/scripts/plot_ocelot_benchmarks.py)** — Regenerates all four charts directly from validated `OCELOT01` JSONL logs ([`results/ocelot_shootout_9980x.jsonl`](results/ocelot_shootout_9980x.jsonl), checked via `bench/scripts/validate_results.py`).

---

## Credits, Prior Art & References

Ocelot builds gratefully on decades of set-reconciliation research and open-source engineering:

- **Rateless IBLT:** Lei Yang, Yossi Gilad, and Mohammad Alizadeh, *"Practical Rateless Set Reconciliation"* (ACM SIGCOMM 2024; [`yangl1996/riblt`](https://github.com/yangl1996/riblt)), and open-source ecosystem implementations by Nick Gerakines ([`ngerakines/riblt-rs`](https://github.com/ngerakines/riblt-rs)), Sam Wighton ([`samWighton/rateless_iblt`](https://github.com/samWighton/rateless_iblt)), and Doug Hoyte ([`hoytech/riblet`](https://github.com/hoytech/riblet)).
- **Invertible Bloom Lookup Tables & Self-Sizing Extensions:** Michael T. Goodrich and Michael Mitzenmacher (*"Invertible Bloom Lookup Tables"*, Allerton 2011), David Eppstein, Michael T. Goodrich, Frank Uyeda, and George Varghese (*"What's the Difference? Efficient Set Reconciliation without Prior Context"*, ACM SIGCOMM 2011), and [`whitewum/self-sizing`](https://github.com/whitewum/self-sizing).
- **BCH / PinSketch & Algebraic Sketches:** Yaron Minsky, Ari Trachtenberg, and Richard Zippel (*"Set Reconciliation with Nearly Optimal Communication Complexity"*, IEEE Trans. Information Theory 2003), Yevgeniy Dodis, Leonid Reyzin, and Adam Smith (*"Fuzzy Extractors: How to Generate Strong Keys from Biometrics and Other Noisy Data"*, EUROCRYPT 2004) and expanded journal version with Rafail Ostrovsky (SIAM J. Comput. 2008), Gleb Naumenko, Gregory Maxwell, Pieter Wuille, Alexandra Fedorova, and Ivan Beschastnikh (*"Bandwidth-Efficient Transaction Relay for Bitcoin"*, ACM CCS 2019 / BIP-330 Erlay / [`bitcoin-core/minisketch`](https://github.com/bitcoin-core/minisketch)), [`Bulk-trade/bulksketch`](https://github.com/Bulk-trade/bulksketch), and [`djwj233/XYZ-Sketch`](https://github.com/djwj233/XYZ-Sketch).
- **`OCELOT_2.0` Hybrid Stage-1 Self-Reciprocal RS & Cantor-LCH Transforms:** `Correspondence with Jeff Reid <jeffareid@jeffareid.net>` for the `< 2 KiB` self-reciprocal Reed–Solomon remainder sketch (`SR-IRS`) and retimed `128 B` wide-plane division (`1 <= m <= 32`), and S.-J. Lin, W.-H. Chung, and Y. S. Han (*"Novel Polynomial Basis and Its Application to Reed-Solomon Erasure Codes"*, IEEE FOCS 2014) for the Cantor-basis Additive FFT (`33 <= m <= 255`, paired with `OCELOT_2.0`'s `72 B` (`sizeof == 72`) Factored Frobenius basis-change bridge).
- **Range-Based Set Reconciliation:** Aljoscha Meyer (*"Range-Based Set Reconciliation"*, `arXiv:2212.13567`) and Doug Hoyte ([`hoytech/negentropy`](https://github.com/hoytech/negentropy), Nostr NIP-77).
- **PRF & Compression Primitives:** Jean-Philippe Aumasson and Daniel J. Bernstein (*"SipHash: a fast short-input PRF"*, INDOCRYPT 2012), NIST FIPS 197 (AES-128), and Stephen M. Matyas, Carl H. Meyer, and Jonathan Oseas (*"Generating Strong One-Way Functions with Cryptographic Algorithm"*, IBM Technical Disclosure Bulletin 27(10A), 1985).

---

## License

BSD-3-Clause — Copyright (c) 2026 Christopher A. Taylor.
