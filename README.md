# Ocelot

> [!WARNING]
> **Work in Progress:** Ocelot is under active development — we are actively researching next-generation algorithms targeting `<= 8 B/diff` wire efficiency and sub-millisecond decode speeds alongside final release hardening. APIs and wire profiles may evolve before `v1.0.0` is tagged.

**Zero-allocation, SIMD-accelerated rateless set reconciliation in C99 / C++20.**

Two servers hold nearly identical sets of fixed-width IDs. **Ocelot** discovers which IDs each server is missing without sending both complete sets, streaming small coded summaries until the receiver has enough information — even when neither side knows how many IDs differ.

On a verified `N = 1,000,000` `8-byte` key workload with `d = 1,000` uniform differences (`AMD Ryzen Threadripper 9980X`, pinned `taskset -c 16` `1T` / `16–23` `8T`, `PAIR3_21B` with opt-in `AES-128-MMO`), Ocelot reconciles in **one round trip** using **`13.77 B/diff`** (`13,768 B` total), **`19.1 ms` sender build + `2.6 ms` decode** (`21.7 ms` 3-stage elapsed subtotal; `39.8 ms` across all 7 recorded stages including receiver build), or **`2.34 ms` sender build (`4.92 ms` 3-stage subtotal)** with 8 sender threads and **`0` hot-path heap allocations**. Ocelot supports `4 B`, `8 B`, `16 B`, and `32 B` keys (such as SHA-256 digests, Nostr event IDs, IPFS multihash digests, or mempool txids) and compiles across x86-64, ARM64, and WebAssembly.

---

## Why Ocelot Stands Out

1. **Solving Two-Item Collisions (`PAIR3` 3-Core Cells):** Classical Rateless IBLTs only peel cells holding 1 unknown item. Each Ocelot `PAIR3` cell also carries a cubic power sum $`s_3 = \bigoplus \tilde{x}^3`$ over $`\mathbb{F}_{2^{64}}`$, letting the decoder solve **2-item collisions directly** via a `512 B` Artin–Schreier linear solver (`8` `VGF2P8AFFINEQB` instructions per `8` solves on `AVX-512+GFNI`, `16` on `AVX2+GFNI`). On `N = 1,000,000, d = 1,000` (`9980X`), `PAIR3` transmits `624` cells (`13.77 B/diff`, or `13.14 B/diff` with `PAIR3_20B`) on `8 B` keys and `656` cells (`45.96 B/diff`) on `32 B` keys — **`2.43×` smaller than `RIBLT-Go` streaming (`8 B`)** and **`1.90×` smaller than `RIBLT-Go` fixed sketch (`32 B`)**.
2. **Building Sketches Efficiently (`AES-128-MMO` + Dual Cache-Hot SIMD Ingestion):** Instead of inserting items into a heap-allocated priority queue, Ocelot combines opt-in 10-round FIPS-197 `AES-128-MMO` (or default portable `SipHash-2-4-128`), pure-integer skip schedules, and dual zero-allocation ingestion: a 16-lane AVX-512 fused streaming kernel (`ingest_q24_stream`) for L2-resident sketches ($`\le 512\,\text{KiB}`$) backed by a two-pass 512-cell L1D radix slab for larger sketches and `HARMONIC` schedules.
3. **Verifying Results Before Output ($`\mathbb{Z}/2^{128}\mathbb{Z}`$ `G_vtc` Barrier):** Pure XOR checksums over $`\mathbb{F}_2`$ admit trivial cancellation patterns where forged item groups XOR to zero. Ocelot's `48 B` Frame-0 anchor carries a 128-bit wrapping modular-addition accumulator $`\sum H_{\mathrm{vtc}}(x) \pmod{2^{128}}`$ checked inside a 6-step zero-mutation verification barrier — rejecting corrupted frames with `OCELOT_CORRUPT` before touching caller output buffers. For authenticated transport against active adversaries, supply a 32-byte `channel_exporter` and/or trusted 32-byte `remote_commitment`.

---

## Head-to-Head Competitor Comparison

Measured on an idle **`AMD Ryzen Threadripper 9980X (Zen 5, 64-Core)`** (`host=work`, `x86_64`, `loadavg_1m = 0.14`, pinned `taskset -c 16` for `1T` and single-CCD `taskset -c 16–23` for `8T`, GCC-13 Release `PGO=OFF`) with cold builds, exact diff verification (`verification == exact_match`), `hot_allocations == 0` on all `215` Ocelot runs, and all 9 pinned open-source competitors built at `-O3` / `--release` / `GOAMD64=v4` (`bench/competitors.lock`).

Timing columns below report **Sender (`build_a + encode`)** and **Receiver `decode`** medians (`steady_clock`; per-repetition sums — independent medians need not sum identically to the 3-stage subtotal plotted in Chart 2). See **[`BENCHMARKS.md`](BENCHMARKS.md)** for full **7-stage** peer timings (including receiver `build_b`, `serialize`, `deserialize`, `verify`), exact repetition counts (`n = 5`, `n = 3`, or `n = 1` for multi-second streaming competitors), and all 9 workloads.

### `N = 1,000,000` Items, `d = 1,000` Uniform Differences (`8-Byte` & `32-Byte` Keys)

| Library / Implementation | Benchmark Sizing Policy | RTT | `8 B` Wire (`B/diff`) | `8 B` Build+Enc (`ms`) | `8 B` Decode (`ms`) | `32 B` Wire (`B/diff`) | `32 B` Build+Enc (`ms`) | `32 B` Decode (`ms`) |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Ocelot `PAIR3_20B` (`1T`, AES)** | Streaming (unknown $`d`$) | **1** | **13.14** | 18.20 | 2.56 | — | — | — |
| **Ocelot `PAIR3_21B` / `KEY256_PAIR3` (`1T`, AES)** | Streaming (unknown $`d`$) | **1** | **13.77** | **19.10** | 2.57 | **45.96** | **32.84** | 3.24 |
| **Ocelot `PAIR3_21B` / `KEY256_PAIR3` (`8T` sender, AES)** | Streaming (unknown $`d`$) | **1** | **13.77** | **2.34** | 2.58 | **45.96** | **4.21** | 3.26 |
| **Ocelot `PAIR3` prefix (`8T` sender, AES)\*** | Fixed prefix (oracle $`d`$) | 1 | 15.84 | **2.09** | 1.79 | 51.94 | **3.80** | 2.61 |
| **Ocelot `SINGLETON_13B+S3` / `KEY256_40B+S3` (`8T` sender, AES)** | Streaming (unknown $`d`$) | 1 | 18.86 | 2.52 | **0.32** | 55.18 | 4.08 | **0.69** |
| **Ocelot `PAIR3` (`1T`, `SipHash-2-4-128`)** | Streaming (unknown $`d`$) | 1 | 14.47 | 21.87 | 2.24 | 45.96 | 43.19 | 3.34 |
| [`yangl1996/riblt`](https://github.com/yangl1996/riblt) (`streaming`, Go, `n=1`) | Streaming (unknown $`d`$) | 1 | 33.42 | 2,108.5 | 2,052.1 | — | — | — |
| [`yangl1996/riblt`](https://github.com/yangl1996/riblt) (`sketch`, Go)\* | Fixed sketch (oracle $`d`$) | 1 | 43.58 | 151.1 | 0.60 | 87.17 | 298.6 | 0.68 |
| [`ngerakines/riblt-rs`](https://github.com/ngerakines/riblt-rs) (`streaming`, Rust, `n=1`) | Streaming (unknown $`d`$) | 1 | 33.42 | 2,126.5 | 2,045.0 | — | — | — |
| [`ngerakines/riblt-rs`](https://github.com/ngerakines/riblt-rs) (`checked_sketch`, Rust)\* | Fixed sketch (oracle $`d`$) | 1 | 46.18 | 122.8 | 0.16 | — | — | — |
| [`samWighton/rateless_iblt`](https://github.com/samWighton/rateless_iblt) (`progressive`, Rust) | Streaming (unknown $`d`$) | 1 | 33.80 | 264.6 | 249.7 | — | — | — |
| [`samWighton/rateless_iblt`](https://github.com/samWighton/rateless_iblt) (`block`, Rust)\* | Fixed block (oracle $`d`$) | 1 | 43.58 | 263.5 | 148.8 | 87.17 | 504.0 | 331.6 |
| [`hoytech/riblet`](https://github.com/hoytech/riblet) (`streaming`, C++, `n=1`) | Streaming (unknown $`d`$) | 1 | 45.00 | 3,328.5 | 1.83 | — | — | — |
| [`hoytech/riblet`](https://github.com/hoytech/riblet) (`fixed_prefix`, C++)\* | Fixed prefix (oracle $`d`$) | 1 | 60.68 | 457.7 | 1.10 | 104.26 | 624.8 | 1.31 |
| [`whitewum/self-sizing`](https://github.com/whitewum/self-sizing) (Go) | Adaptive 2-round | 2 | 70.19 | 37.52 | 0.07 | — | — | — |
| [`hoytech/negentropy`](https://github.com/hoytech/negentropy) (`vector_unsorted`, C++)\*\* | Range partitioning | 3 | 1,350.8 | 88.86 | 14.77 | 1,342.5 | 109.8 | 25.48 |
| [`Bulk-trade/bulksketch`](https://github.com/Bulk-trade/bulksketch) (`bucket16_oracle`, Rust)\* | Fixed BCH (oracle $`d`$) | 1 | 12.22 | 23.03 | 1.86 | — | — | — |
| [`bitcoin-core/minisketch`](https://github.com/bitcoin-core/minisketch) (`oracle`, C++, `n=1`)\* | Fixed BCH (oracle $`d`$) | 1 | 8.00 | 4,594.9 | 137.7 | — | — | — |
| [`djwj233/XYZ-Sketch`](https://github.com/djwj233/XYZ-Sketch) (`circular_ell6`, C++)\* | Fixed $`\mathbb{F}_{2^{30}}`$ (oracle $`d`$) | 1 | *(hits $`\mathbb{F}_{2^{30}}`$ collision at $`N=1\text{M}`$)* | — | — | — | — | — |

*\*Modes marked with `*` size their initial sketch/prefix from the true $`d`$ inside the benchmark adapter. \*\*`negentropy` embeds 8-byte keys inside 32-byte identifiers on the 8 B workload (`bench/competitors.lock`).*

![Ocelot Wire Efficiency vs Competitors](docs/charts/ocelot_wire_efficiency.png)

![Ocelot 3-Stage Elapsed Subtotal vs Competitors](docs/charts/ocelot_cpu_speed.png)

### Honest Regime Guide — When Another Tool Wins

No single set-reconciliation algorithm wins every corner of the design space. Pick the right tool for your workload:

| Workload Regime | Best Choice | Measured Tradeoff (`9980X`, 3-Stage Subtotals) |
| :--- | :--- | :--- |
| **Tiny `4 B` sets with small $`d`$** (e.g., Bitcoin Erlay `N = 210, d = 16` or `N = 4,096, d = 64`) | `bitcoin-core/minisketch` or `djwj233/XYZ-Sketch` | `minisketch` sends **`64–72 B`** (`N=210, d=16`, `1–2 RTT`) and `680 B` (`BIP-330 2 RTT` at `N=4,096, d=64`, `4.74 ms`), while `XYZ-Sketch` sends **`184 B`** / **`460 B`** (`0.094 ms` at `N=4,096`). Ocelot `PAIR3_21B` sends `384 B` / `1,312 B` in **`0.152 ms`** (`31.1×` faster than `minisketch`) while scaling to large configured capacities (`max_keys <= INT32_MAX`) without $`\mathbb{F}_{2^{30}}`$ birthday collisions ($`\sqrt{2^{30}} = 32{,}768`$, ~5% collision probability near `N = 10K`). |
| **Deeply clustered range holes over timestamp-ordered keys** (e.g., Nostr `10_hist_holes`, `N = 100K, d = 1,000`) | `hoytech/negentropy` | When missing items sit in a handful of contiguous range gaps and `2–3` RTTs are acceptable, `negentropy` (`btree_mem`) sends **`35.05 B/diff`** vs Ocelot's **`45.96 B/diff`** (while Ocelot finishes **`3.3×` faster at 1T / `5.7×` faster at 8T sender** in `1 RTT`). On `recent_tail` and `uniform` diffs, Ocelot uses **`2.75×` to `16.3×` less wire** than `negentropy`. |
| **Known exact $`d`$ (`8 B` keys, non-rateless)** | `Bulk-trade/bulksketch` | When both peers already know $`d`$ tightly, `bulksketch` (`bucket16_oracle`) sends `12.22 B/diff` (`24.90 ms` 3-stage); Ocelot `PAIR3_20B` achieves **`13.14 B/diff`** (`20.76 ms` `1T`, `1.20×` faster) with no $`d`$-oracle. |
| **General unknown-$`d`$ streaming, P2P mempools, CRDTs, Nostr uniform/tail sync, `8 B`/`32 B` hashes** | **Ocelot** | Typically **`1 RTT`** (`PAIR3_21B`: **`13.57–13.77 B/diff`** on `8 B` keys in `4.92–21.67 ms`; `KEY256_PAIR3`: **`44.8–48.2 B/diff`** on `32 B` keys in `1.97–36.08 ms`; `16 B` profiles share the same algebraic kernel with no separate shootout dataset yet). On `N=250K, d=2,000` churn, `SINGLETON_13B+S3` streams true rateless continuation cells over the same session (`2 RTT`, **`18.51 B/diff`**, zero discarded bytes — see [`BENCHMARKS.md`](BENCHMARKS.md)). |

![Real-World Protocol Profiles](docs/charts/ocelot_profiles.png)

---

## Profile Picker & Configuration Defaults

Calling `ocelot_config_init(&cfg, sizeof(cfg))` initializes safe portable defaults: `profile = OCELOT_PROFILE_PAIR3_21B`, `key_bytes = 8`, `flags = OCELOT_FLAG_S3_ESCAPE` (no extra payload on `PAIR3`; **default PRF is portable `SipHash-2-4-128`**), `isa_override = OCELOT_ISA_AUTO`, `max_keys = 1024`, `max_cells = 2048`, `max_diff = 1024`.

To switch key widths or opt into hardware `AES-128-MMO`, set **both** `cfg.profile` and `cfg.key_bytes` (plus `max_keys`, `max_cells`, `max_diff` to cover your expected set size and difference ceiling; call `ocelot_recommended_max_diff()` for a starting bound):

| Key Width (`cfg.key_bytes`) | Recommended Profile (`cfg.profile`) | Wire / Cell | When to Pick It |
| :--- | :--- | ---: | :--- |
| **`4` or `8`** | **`OCELOT_PROFILE_PAIR3_21B`** *(init default)* | `21 B` | Best all-around choice (`13.77 B/diff` on `8 B` AES, `tag32 + cnt8`). |
| **`4` or `8`** | `OCELOT_PROFILE_PAIR3_20B` | `20 B` | Tightest rateless bandwidth (`13.14 B/diff` on `8 B` AES, `tag24 + cnt8`). |
| **`4` or `8`** | `OCELOT_PROFILE_PAIR3_24B` | `24 B` | 8-byte aligned cells with full `32-bit` counters (large sets / heavy churn). |
| **`4` or `8`** | `OCELOT_PROFILE_SINGLETON_13B` / `OCELOT_PROFILE_SINGLETON_16B` | `13 B` / `16 B` | Lowest decode latency (`0.32 ms` & `18.86 B/diff` measured on `SINGLETON_13B` + `OCELOT_FLAG_S3_ESCAPE`, `N=1M, d=1,000`). |
| **`16`** | **`OCELOT_PROFILE_KEY128_PAIR3`** | `37 B` | Native 16-byte keys with 3-core degree-2 peeling (`OCELOT_PROFILE_KEY128_24B` for singleton). |
| **`32`** | **`OCELOT_PROFILE_KEY256_PAIR3`** | `69 B` | Native 32-byte keys (`45.96 B/diff` on `N=1M, d=1,000`; `OCELOT_PROFILE_KEY256_40B` for singleton). |

**Feature Flags (`ocelot_config_t::flags`):**
- `OCELOT_FLAG_PRF_AES128_MMO`: **Opt-in** hardware-accelerated 10-round FIPS-197 `AES-128-MMO` (recommended on x86-64 AES-NI/VAES & ARM64 Crypto). Leave unset (`0`) for universal portable `SipHash-2-4-128`.
- `OCELOT_FLAG_PINSKETCH_D32`: Embeds a `256 B` odd-syndrome `PinSketch` extension (`4 B`/`8 B` keys) at offset `48` of Frame 0 alongside up to `16` coded cells (`640 B` total Packet 0 for `PAIR3_21B`), solving up to `32` nonzero differences (`33` if `key == 0` is present) within configured `max_diff` in one datagram.
- `OCELOT_FLAG_S3_ESCAPE`: Includes a Frame-0 global cubic `S_3` extension block (preceding `cells[]`) on `SINGLETON_13B/16B`, `KEY128_24B`, and `KEY256_40B` profiles so the decoder breaks 2-item peeling deadlocks automatically (ignored on `PAIR3` profiles).

---

## Hardware ISA Scaling

Ocelot compiles **9 isolated per-ISA translation units** (`scalar`, `ssse3`, `avx2`, `avx2_gfni`, `avx512`, `avx512_gfni_vaes`, baseline `ARMv8.0-A` NEON, `ARM64` `PMULL+AES`, and decoupled `WASM SIMD128` live-verified on V8) with `-fno-exceptions -fno-rtti -fno-lto`, strict per-function stack budgets (`.su <= 12,288 B`), and automatic runtime dispatch via `OCELOT_ISA_AUTO`. Every x86-64 backend produces identical wire lengths across every benchmark repetition (`13,768 B` on `8 B` keys; `45,960 B` on `32 B` keys), and bit-exact cross-ISA wire identity is verified across `384` configurations × `6` live backends by `test_simd_kats`.

![Runtime ISA Dispatch Scaling](docs/charts/ocelot_isa_scaling.png)

---

## Building & Linking

Ocelot has **zero runtime dependencies** (only CMake `>= 3.22` and a C99 + C++20 compiler) and exports an exact **`30`-symbol `OCELOT_1.0` C99 ABI** (`cmake/ocelot.map`).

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

**1-RTT Packet-0 Fastpath with Streaming Fallback:** When `OCELOT_FLAG_PINSKETCH_D32` is enabled, emit Packet 0 with `ocelot_encoder_emit_packet0()`, pass it to `ocelot_decoder_ingest_remote_frame()`, and call `ocelot_decoder_try_packet0()`. If it returns `OCELOT_OK`, reconciliation is finished in one datagram (see [`examples/reconcile_demo.c`](examples/reconcile_demo.c)); if it returns `OCELOT_NEED_MORE`, resume continuation frames starting at `cell_start = (cfg.max_cells < OCELOT_PACKET0_CELLS) ? cfg.max_cells : OCELOT_PACKET0_CELLS` (`min(16, max_cells)` — never re-send `cell_start = 0`).

---

## Multi-Language Bindings (Rust, Go, Python)

All language bindings live strictly inside `bindings/{rust,go,python}/` (zero manifests in the repository root) and bind all `30` `OCELOT_1.0` C99 symbols:

| Language | Directory | Requirements | Build, Test & Run Demo |
| :--- | :--- | :--- | :--- |
| **Rust** | `bindings/rust/` | Rust 1.75+, C++20 compiler, zero crates.io deps | `cd bindings/rust && cargo test --release && cargo run --release --example p2p_reconcile` |
| **Go** | `bindings/go/` | Go 1.21+ (`cgo`), C++20 compiler | `cd bindings/go && ./build_native.sh && go test -race -v ./... && go run ./cmd/demo` |
| **Python** | `bindings/python/` | Python 3.9+, `setuptools` (`ctypes`), `pytest`, C++20 compiler | `cd bindings/python && python3 setup.py build_ext --inplace && pytest -v && python3 demo.py` |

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
- **[`math_details.md`](math_details.md)** — Full mathematical specification split into four chapters under `docs/math/`:
  1. [Integer Skip Samplers & Dual Cache-Hot SIMD Ingestion](docs/math/01-skip-samplers-and-radix-slab.md)
  2. [$`\mathbb{F}_{2^{64}}`$ Algebra, 3-Core `PAIR3` Cells & Artin–Schreier Recovery](docs/math/02-gf64-pair3-and-artin-schreier.md)
  3. [Packet-0 `PinSketch`, Peeling, `S_3` Escape & $`\mathbb{Z}/2^{128}\mathbb{Z}`$ VTC](docs/math/03-pinsketch-peeling-and-vtc.md)
  4. [28 Audited Lean 4 Theorems, ISA Primitives & Wire Layout](docs/math/04-lean4-theorems-isa-and-references.md)
- **[`code_math.md`](code_math.md)** — Exact code-to-mathematics mapping linking every `.rodata` table, KDF domain tag, wire offset, and kernel routine to its source file.
- **[`proofs/ocelot_bounds/README.md`](proofs/ocelot_bounds/README.md)** — **28 zero-`sorry`, zero-Mathlib Lean 4 theorems** (`25` primary + `3` supplemental, verified under `-DwarningAsError=true` with compile-time `AxiomAudit.lean` checking strictly `[propext, Quot.sound, Classical.choice]`).
- **[`bench/scripts/plot_ocelot_benchmarks.py`](bench/scripts/plot_ocelot_benchmarks.py)** — Regenerates all four charts directly from validated `OCELOT01` JSONL logs ([`results/ocelot_shootout_9980x.jsonl`](results/ocelot_shootout_9980x.jsonl), checked via `bench/scripts/validate_results.py`).

---

## Credits, Prior Art & References

Ocelot builds gratefully on decades of set-reconciliation research and open-source engineering:

- **Rateless IBLT:** Lei Yang, Yossi Gilad, and Mohammad Alizadeh, *"Practical Rateless Set Reconciliation"* (ACM SIGCOMM 2024; [`yangl1996/riblt`](https://github.com/yangl1996/riblt)), and open-source ecosystem implementations by Nick Gerakines ([`ngerakines/riblt-rs`](https://github.com/ngerakines/riblt-rs)), Sam Wighton ([`samWighton/rateless_iblt`](https://github.com/samWighton/rateless_iblt)), and Doug Hoyte ([`hoytech/riblet`](https://github.com/hoytech/riblet)).
- **Invertible Bloom Lookup Tables & Self-Sizing Extensions:** Michael T. Goodrich and Michael Mitzenmacher (*"Invertible Bloom Lookup Tables"*, Allerton 2011), David Eppstein, Michael T. Goodrich, Frank Uyeda, and George Varghese (*"What's the Difference? Efficient Set Reconciliation without Prior Context"*, ACM SIGCOMM 2011), and [`whitewum/self-sizing`](https://github.com/whitewum/self-sizing).
- **BCH / PinSketch & Algebraic Sketches:** Yaron Minsky, Ari Trachtenberg, and Richard Zippel (*"Set Reconciliation with Nearly Optimal Communication Complexity"*, IEEE Trans. Information Theory 2003), Yevgeniy Dodis, Leonid Reyzin, and Adam Smith (*"Fuzzy Extractors: How to Generate Strong Keys from Biometrics and Other Noisy Data"*, EUROCRYPT 2004) and expanded journal version with Rafail Ostrovsky (SIAM J. Comput. 2008), Gleb Naumenko, Gregory Maxwell, Pieter Wuille, Alexandra Fedorova, and Ivan Beschastnikh (*"Bandwidth-Efficient Transaction Relay for Bitcoin"*, ACM CCS 2019 / BIP-330 Erlay / [`bitcoin-core/minisketch`](https://github.com/bitcoin-core/minisketch)), [`Bulk-trade/bulksketch`](https://github.com/Bulk-trade/bulksketch), and [`djwj233/XYZ-Sketch`](https://github.com/djwj233/XYZ-Sketch).
- **Range-Based Set Reconciliation:** Aljoscha Meyer (*"Range-Based Set Reconciliation"*, `arXiv:2212.13567`) and Doug Hoyte ([`hoytech/negentropy`](https://github.com/hoytech/negentropy), Nostr NIP-77).
- **PRF & Compression Primitives:** Jean-Philippe Aumasson and Daniel J. Bernstein (*"SipHash: a fast short-input PRF"*, INDOCRYPT 2012), NIST FIPS 197 (AES-128), and Stephen M. Matyas, Carl H. Meyer, and Jonathan Oseas (*"Generating Strong One-Way Functions with Cryptographic Algorithm"*, IBM Technical Disclosure Bulletin 27(10A), 1985).

---

## License

BSD-3-Clause — Copyright (c) 2026 Christopher A. Taylor.
