# <img src="docs/logo.svg" alt="Ocelot logo" width="64" height="64" align="absmiddle">&nbsp; Ocelot — One-Way Set Reconciliation

Suppose two servers each hold a million transaction hashes, database keys, or event IDs that are 99.9% identical, and they want to find the handful of items that differ. Sending the full list wastes megabytes, walking a Merkle tree costs multiple round trips, and fixed-size sketches fail whenever you underestimate how far apart the two sets have drifted.

**Ocelot** reconciles fixed-width ID sets (`4`–`32` bytes), key-value maps, signed-multiplicity multisets, and `4`–`16 KiB` database pages **without guessing the difference size in advance**. Peer A streams compact algebraic frames; Peer B cancels its own items locally and recovers the exact missing and extra items at a few bytes per difference — implemented in zero-allocation C99/C++20 with SIMD acceleration across x86-64, ARM64/NEON, and WebAssembly, plus Rust, Go, Python, and SwiftPM bindings.

![Ocelot set reconciliation animation: Node A sends one compact algebraic sketch across the wire so matching items cancel and only the differences sync](docs/charts/ocelot_sync_demo.gif)

## How It Works

Both peers pass their local items through the same session-seeded linear maps. Because XOR and finite-field addition are linear, subtracting Peer B's local summary from Peer A's incoming frames cancels every shared item identically to zero — leaving a sketch of *only* the symmetric difference `A △ B`, whether the underlying sets hold a thousand items or ten million.

Ocelot provides four engines under one C99/C++20 library (`80` C99 exports, zero runtime dependencies):

- **`ocelot_sync_*` (One-Way Rateless Set Sync):** Permutes each key with an invertible `AESENC` Feistel cipher into a 48-bit locator plus residual payload bytes. Plane 1 peels two binary Haar trees using `BCH(3)` syndromes to find *which* locators differ, while Plane 2 solves small parallel `M4RI` and `GF(256)` linear systems near the information-theoretic wire limit in a single unidirectional stream (`0` feedback packets).
- **`ocelot_stream_*` (Interactive Coded-Cell Peeling):** Maps keys into rateless coded buckets using degree-2 `PAIR3` cells over `GF(2⁶⁴)` with an optional opening `PinSketch` packet. Supports `O(1)` live `add_key` / `remove_key` updates as a set mutates in memory.
- **`ocelot_kv_*` (Key-Value Maps & Signed Multisets):** Reconciles primary-key maps (`INSERT`, `DELETE`, `MUTATE`) in one direction via `GF(2⁶⁴)` Cauchy–Schwarz value-moment cells (`0` wire bytes for unchanged records, inline `v_A ⊕ v_B` recovery up to `512 B`, and 128-bit digest peeling for larger blobs), plus signed `int32` multisets over `F_(2⁶¹-1)`.
- **`ocelot_page_*` (SQLite & B-Tree Page Delta-Sync):** Splits `4`, `8`, or `16 KiB` pages into `64` sub-blocks for `1 RTT` sparse sub-block patches or `0.5 RTT` one-way inline sub-page healing over `GF(256)` without stalling on full-page B-tree splits.

Before publishing any key, value, or healed page, **Verify-Then-Commit (`VTC-128`)** checks the recovered discrepancy against an independent 128-bit modular checksum, bounding accidental false commits below **`2⁻¹²⁶`**.

## Choosing an Engine

| Engine | Best For | Item Sizes | Typical Wire Cost | `1M`-Item / `DB` Speed (`8` cores) | Live Updates |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`ocelot_sync_*`** | Lowest wire bandwidth & one-way links | `8, 16, 32 B` keys | `~9.2–9.9 B` / `~33–35 B` per diff (`8 B` / `32 B`) | `~8.6–11.8 ms` encode, `~2.8–60 ms` decode | Snapshot batch |
| **`ocelot_stream_*`** | Lowest CPU latency & mutable ID sets | `4, 8, 16, 32 B` keys | `~13.3–14.6 B` / `~45 B` per diff (`8 B` / `32 B`) | `~2.2–4.2 ms` encode, `< 0.4 ms` decode | `add_key` / `remove_key` |
| **`ocelot_kv_*`** | One-way KV maps (`MUTATE`) & multisets | `4–32 B` keys + `0..512 B` values | `0 B` unchanged; `~131 B/diff` (`8+64 B` map) / `~50 B/diff` (`8 B` multiset) | `~37–66 ms` encode (`1M` records), `~1–15 ms` decode | `upsert` (`±count`) |
| **`ocelot_page_*`** | SQLite / B-Tree page replicas | `4, 8, 16 KiB` pages | `8.6×` < SQLite WAL (`44 MiB` DB); `414 KiB` (`238.7×` < `rsync`) on `4 GiB` DB | `~14 ms` (`44 MiB` SQLite) / `~657 ms` scan + `4.6 ms` sync (`4 GiB` DB) | `reset(..., keep_pages)` |

- **Tiny set gaps (`d <= 36` on `4 B` or `8 B` keys):** Enable `OCELOT_STREAM_FLAG_PINSKETCH_D32` on `ocelot_stream_*` to resolve up to `32` differences in a single `640 B` opening packet.
- **Snapshot set sync (`d` up to `100,000`, `8`–`32 B` keys):** Use `ocelot_sync_*` for minimum wire bytes in one unidirectional stream inside a fixed `< 16 MiB` decoder arena.
- **Mutable in-memory sets or `d > 100,000`:** Use `ocelot_stream_*` to maintain live `add_key` / `remove_key` deltas without re-scanning the full set.

Receivers can reconcile against an owned hash index, a zero-copy sorted key slice (`0 B` extra index RAM), or statelessly when streaming keys off disk. See **[docs/USAGE.md](docs/USAGE.md)** for storage modes, multi-threading, and transport authentication.

## Benchmarks

![Ocelot 2D Wire-vs-CPU Pareto Frontier vs. Open-Source Set-Reconciliation Libraries](docs/charts/ocelot_wire_efficiency.png)

### Million-Key Comparison (`N = 1,000,000` keys/peer, `d = 1,000` uniform differences, Zen 5 `9980X`)

| Protocol | Needs `d` guess? | Wire / diff (`8 B` / `32 B`) | Round trips | End-to-End CPU (`8 B` / `32 B`) | Notes |
| :--- | :---: | :--- | :---: | :--- | :--- |
| **`Ocelot Sync` (`ocelot_sync_*`)** | **No** | **`9.86 B`** / **`35.20 B`** | **`0 RTT` (1-way)** | **`12.6 ms` / `18.1 ms`** (`8T`) | Lowest wire cost, `1`-way UDP/multicast, `< 16 MiB` arena |
| **`Ocelot Stream` (`PAIR3`)** | **No** | **`13.92 B`** / **`45.00 B`** | **`1 RTT`** | **`2.40 ms` / `4.48 ms`** (`8T`) | Lowest CPU latency & live `add`/`remove` updates |
| `RIBLT-Go` / `riblt-rs` (streaming) | No | `33.42 B` / `87.17 B`\* | `1 RTT` | `4,174 ms` / `299 ms`\* | Reference `1T` rateless IBLT (`3.39×` more wire) |
| `rateless_iblt` (progressive) | No | `33.80 B` / `87.17 B`\* | `1 RTT` | `512 ms` / `833 ms`\* | Progressive prefix IBLT (`3.43×` more wire) |
| `Fixed-IBLT` (doubling) | No | `61.01 B` / — | `7 RTT` | `94.8 ms` / — | Table doubling across multiple round trips |
| `Negentropy` (range split) | No | `1,351 B` / `1,343 B` | `3 RTT` | `104 ms` / `135 ms` | Compact when differences cluster in one timestamp tail |
| `minisketch` (`BCH`, oracle `d`)\* | **Yes (`>= d`)** | `8.00 B`\* / *no `32 B`* | `1 RTT`\* | `4,725 ms` / — | Recovers `0` keys if `d` exceeds capacity; `<= 64`-bit keys |

\*Oracle-`d` modes size their fixed sketch from true `d` (`32 B` `RIBLT-Go` and `rateless_iblt` rows use fixed sketch/block modes). `Ocelot Sync` wire totals include `1,408 B`-MTU framing headers (`9.73 B` / `34.78 B` unframed payload; single-core active CPU is `43.3 / 63.4 ms` for `Ocelot Sync` and `17.6 / 30.9 ms` for `Ocelot Stream`).

Across unknown gaps from `d = 0` (a single `1,408 B` frame) up to `d = 100,000` differences, `Ocelot Sync` converges to **`9.19 B/diff` payload (`8 B` keys)** and **`33.05 B/diff` payload (`1.033×` raw `32 B` key size)** inside a fixed **`< 16 MiB`** decoder + 8-thread arena:

![Ocelot One-Way Rateless Sync Wire Efficiency and 8-Core Decode Scaling](docs/charts/ocelot_sync_rateless.png)

Full methodology, `1T` vs. `8T` tables, round-trip distributions, KV/page benchmarks, and SIMD scaling live in **[BENCHMARKS.md](BENCHMARKS.md)**.

## Quick Start

Build and run the test suite with CMake (requires a C99 and C++20 compiler; zero external dependencies):

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build --parallel && ctest --test-dir build --output-on-failure
```

### C++20 Example (`<ocelot/ocelot.hpp>`)

Peer A holds `105` 8-byte IDs and Peer B holds `104` (`100` shared, `5` unique to A, `4` unique to B). Peer A streams frames until Peer B verifies the exact difference:

```cpp
#include <ocelot/ocelot.hpp>
#include <array>
#include <cstdint>
#include <cstdio>

int main() {
  std::array<uint64_t, 105> a{};
  std::array<uint64_t, 104> b{};
  std::array<uint8_t, 1408> frame{};
  for (size_t i = 0; i < 100; ++i) a[i] = b[i] = 0x1000000000000000ULL + i * 1315423911ULL;
  for (size_t i = 0; i < 5; ++i) a[100 + i] = 0xAAAA000000000001ULL + i;
  for (size_t i = 0; i < 4; ++i) b[100 + i] = 0xBBBB000000000001ULL + i;

  ocelot_sync_config_t cfg{};
  cfg.key_bytes = 8u;
  cfg.orientation = OCELOT_ORIENT_MOD4;
  cfg.storage = OCELOT_STORAGE_NONE;
  cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION; /* bind exporter_32 on untrusted links */
  cfg.mtu_bytes = static_cast<uint16_t>(frame.size());
  cfg.max_diff = 64u;
  for (size_t i = 0; i < 16; ++i) cfg.session_id[i] = static_cast<uint8_t>(i + 1u);

  auto enc = ocelot::SyncEncoder::create(cfg);
  auto dec = ocelot::SyncDecoder::create(cfg);
  if (!enc || !dec ||
      enc.value.ingest_batch(a.data(), a.size()) != OCELOT_OK ||
      dec.value.ingest_local_batch(b.data(), b.size()) != OCELOT_OK) return 1;

  size_t sent = 0u;
  ocelot_progress_t prog{OCELOT_PROGRESS_NEED_INPUT, 0u, 0u};
  while (prog.kind != OCELOT_PROGRESS_VERIFIED) {
    auto em = enc.value.emit_frame(frame);
    if (!em || dec.value.ingest_frame({frame.data(), em.value}) != OCELOT_OK) return 1;
    auto pr = dec.value.poll();
    if (!pr) return 1;
    prog = pr.value;
    sent += em.value;
  }

  auto diff = dec.value.diff_view();
  if (!diff || diff.value.remote_only.count != 5u || diff.value.local_only.count != 4u) return 1;
  std::printf("Reconciled |A\\B|=%zu |B\\A|=%zu in %zu wire B\n",
              diff.value.remote_only.count, diff.value.local_only.count, sent);
  return 0;
}
```

## Documentation & Formal Proofs

- **[docs/USAGE.md](docs/USAGE.md)** — Zero-allocation C99 workspaces (`<ocelot.h>`), `ocelot_sync_*` / `ocelot_stream_*` / `ocelot_kv_*` / `ocelot_page_*` guides, storage modes, worker pools, and TLS/QUIC session binding.
- **[bindings/README.md](bindings/README.md)** — **[Rust](bindings/rust)** (`purrfec-ocelot`), **[Go](bindings/go)**, **[Python](bindings/python)** (`purrfec-ocelot`), and **[WebAssembly](bindings/wasm)** bindings.
- **[BENCHMARKS.md](BENCHMARKS.md)** — Competitor shootouts, rateless wire-efficiency sweeps, KV/multiset & SQLite/B-tree (`44 MiB`–`4 GiB`) tables, memory breakdowns, and SIMD scaling.
- **[code_details.md](code_details.md)** — Visual matrix walkthrough of coded-cell peeling, Haar trees, and `M4RI` linear solves.
- **[math.md](math.md)**, **[math_details.md](math_details.md)** & **[code_math.md](code_math.md)** — 5-minute mathematical overview, full [`docs/math/`](docs/math/01-skip-samplers-and-radix-slab.md) derivations, and wire/kernel layouts.
- **[proofs/ocelot_bounds/](proofs/ocelot_bounds/README.md)** — `42` machine-checked Lean 4 theorems covering VTC verifier bounds, `BCH(3)` / `PAIR3` uniqueness, `GF(2⁶⁴)` & `F_(2⁶¹-1)` Cauchy–Schwarz purity, and `GF(256)` sub-page Cauchy recovery.
- **[Technical Whitepaper](docs/papers/03_algebraic_rateless_set_reconciliation.pdf)** ([TDCommons #14270](https://www.tdcommons.org/dpubs_series/14270), [Zenodo DOI 10.5281/zenodo.25497765](https://doi.org/10.5281/zenodo.25497765), [LaTeX](docs/papers/03_algebraic_rateless_set_reconciliation.tex)).

## Credits & License

Ocelot builds on foundational set-reconciliation research including Minsky, Trachtenberg & Zippel (PinSketch, 2003), Goodrich, Mitzenmacher & Eppstein et al. (IBLT, 2011), Naumenko, Maxwell, Wuille et al. (BIP-330 Erlay / `minisketch`, 2019), Meyer (Negentropy, 2022), and Yang, Gilad & Alizadeh (Rateless IBLT, 2024); full citations appear in [`docs/math/04-lean4-theorems-isa-and-references.md`](docs/math/04-lean4-theorems-isa-and-references.md). AI research tools assisted with algorithm exploration, proof search, and benchmarking; all theorems are machine-checked in Lean 4 and all implementations are independently tested and verified.

BSD-3-Clause — Copyright (c) 2026 Christopher A. Taylor. See **[LICENSE](LICENSE)** and **[PATENTS.md](PATENTS.md)**.
