# <img src="docs/logo.svg" alt="Ocelot logo" width="64" height="64" align="absmiddle">&nbsp; Ocelot — One-Way Set Reconciliation

Suppose two servers each hold a million transaction hashes, database keys, or event IDs that are 99.9% identical, and they want to discover the handful of items that differ. Sending the full list wastes megabytes, walking a Merkle tree costs multiple round trips, and fixed-size sketches fail whenever you underestimate how far apart the two sets have drifted.

**Ocelot** reconciles sets of fixed-width IDs (`4`–`32` bytes), mutable key-value maps, signed-multiplicity multisets, and `4`/`8`/`16 KiB` database pages **with no prior guess at the difference size**. Peer A streams compact algebraic frames; Peer B cancels its own items locally and recovers the exact missing and extra keys at just a few bytes per difference — implemented in zero-allocation C99/C++20 (`SIMD`-accelerated across x86-64, ARM64/NEON, and WebAssembly SIMD128) with Rust, Go, Python, SwiftPM, and WebAssembly bindings.

![Ocelot set reconciliation animation: Node A sends one compact algebraic sketch across the wire so matching items cancel and only the differences sync](docs/charts/ocelot_sync_demo.gif)

## How the Core Trick Works

Both peers pass their local IDs through the same session-seeded linear maps. Because XOR and finite-field addition are linear, subtracting Peer B's local summary from Peer A's incoming frames cancels every shared ID identically to zero — leaving a sketch of *only* the symmetric difference `A △ B`, whether the underlying sets hold a thousand keys or ten million.

Under one `OCELOT_2.0` API (`78` C99 exports, zero runtime dependencies), Ocelot provides four algebraic engines sharing a unified SIMD kernel layer:

- **`ocelot_stream_*` (Coded-Cell Set Peeling):** Maps keys into rateless coded buckets using degree-2 `PAIR3` cells over `GF(2⁶⁴)` (`0x1B`) with an optional opening `PinSketch` packet. Whenever a bucket narrows down to one or two remaining differences, the decoder solves them in microseconds and peels them out of every other bucket they touch.
- **`ocelot_sync_*` (Two-Plane Haar `BCH(3)` + `M4RI` Set Sync):** Permutes each key with an invertible `AESENC` Feistel cipher into a 48-bit locator plus residual payload bytes. Plane 1 peels two binary Haar trees using `BCH(3)` syndromes to find *which* locators differ, while Plane 2 solves small parallel `M4RI` and `GF(256)` linear systems near the information-theoretic wire limit.
- **`ocelot_kv_*` (Key-Value Map & Signed-Multiplicity Multiset Sync):** Reconciles primary-key maps (`INSERT`, `DELETE`, `MUTATE`) in one direction via `GF(2⁶⁴)` rank-1 Cauchy–Schwarz value-moment cells (`S₁² = S₀·S₂`) with inline `v_A ⊕ v_B` payload recovery (`64 B` default / `512 B` max) and automatic zero-stall `128-bit` digest peeling for oversized values, plus arbitrary signed `int32` multisets over Mersenne `F_(2⁶¹-1)`.
- **`ocelot_page_*` (`4` / `8` / `16 KiB` SQLite & B-Tree Page Delta-Sync):** Partitioned into `64` sub-blocks per page, supporting both `1.0 RTT` sparse sub-block delta patches (`OCELOT_PAGE_MODE_PATCH_1RTT`, `12`-bit sub-block tags + primitive `GF(256)` `0x11D` Cauchy collision rescue) and `0.5 RTT` one-way inline sub-page healing (`OCELOT_PAGE_MODE_ONEWAY_0RTT`) with zero cascade stall on full-page B-tree splits.
- **Verify-Then-Commit (`VTC-128` / `DualVtc128`):** Before publishing a single key, value, or healed page, Ocelot checks the recovered discrepancy against an independent 128-bit modular checksum (and per-page 128-bit target digests), pushing accidental false commits below **`2⁻¹²⁶`**.

## Which Mode Should I Pick?

| Engine | Optimize For | Key / Page Sizes | Typical Wire Cost | `1M`-Key / `DB` Speed (`8` cores) | Live Updates? |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`ocelot_stream_*`** | Lowest CPU latency & mutable ID sets | `4, 8, 16, 32 B` keys | `~14 B` / `~45 B` per diff (`8 B` / `32 B`) | `~2.4 ms` encode, `< 0.4 ms` decode | `add_key` / `remove_key` |
| **`ocelot_sync_*`** | Minimum wire bandwidth & `0.5 RTT` links | `8, 16, 32 B` keys | `~9.2–9.9 B` / `~33–35 B` per diff | `~9–13 ms` encode, `~4–63 ms` decode | Snapshot batch |
| **`ocelot_kv_*`** | `0.5 RTT` KV maps (`MUTATE`) & multisets | `4, 8, 16, 32 B` keys + `0..512 B` inline | `0 B` unchanged; `~131 B/diff` (`8+64 B` map) / `~50 B/diff` (`8 B` multiset) | `~37–66 ms` encode (`1M` records), `~1–15 ms` decode | `upsert` (`±multiplicity`) |
| **`ocelot_page_*`** | SQLite / B-Tree `4`–`16 KiB` page replicas | `4096, 8192, 16384 B` pages (`64` sub-blocks) | `8.6×` < SQLite WAL (`44 MiB` DB); `414 KiB` (`238.7×` < `rsync`) on `4 GiB` DB | `~14 ms` (`44 MiB` SQLite) / `~657 ms` scan + `4.6 ms` sync (`4 GiB` DB) | `reset(..., keep_pages)` |

- **Tiny gaps (`d <= 36`, `4 B` / `8 B` keys):** Use `ocelot_stream_*` with `OCELOT_STREAM_FLAG_PINSKETCH_D32`. In tracked receiver mode (`max_keys > 0`), a single `640 B` anchor packet resolves up to `32` differences at `20.0 B/diff` (`19.5 B/diff` with `624 B` `OCELOT_COUNT_PACKED8_TAG24`, versus `44.0 B/diff` for one `1,408 B` `ocelot_sync_*` frame), and stateful post-peel `PinSketch-32` closes `d = 20..36` once initial peeling trims the remaining gap to `32` or fewer items (`>= 600 B` continuation frames; stateless `max_keys == 0` uses bounded single-packet orientation and streams continuation cells on overflow).
- **One-shot snapshot sync (`36 < d <= 100,000`, `8`–`32 B` keys):** Use `ocelot_sync_*` (`OCSY 1.0`) for minimum wire traffic (`~8.8–9.9 B/diff` on `8 B` keys and `~33–35 B/diff` on `32 B` keys at `d >= 1,000`, or one `1,408 B` frame / `14.1 B/diff` at `d = 100` with `mtu_bytes` tunable down to `96 B`) and `~20 ns/key` batch ingestion (`4.2×–5.8×` less single-core CPU than streaming coded cells on `100K+`-key snapshots).
- **Live mutable sets (`add_key` / `remove_key` / `merge_partial`), lossy UDP, or `d > 100,000`:** Use `ocelot_stream_*` with the universal default `OCELOT_SCHED_AUTO` (`Beta = 1.50`), switching to `OCELOT_SCHED_BETA_120` (`Beta = 1.20`) only when `d >= 3,000` is known or estimated ahead of time.

Receivers can reconcile against an owned hash index, a zero-copy sorted key slice (`0 B` extra index RAM), or completely statelessly when streaming keys off disk. See **[docs/USAGE.md](docs/USAGE.md)** for storage modes, multi-threading, and transport authentication.

## Why This Is Hard (Breaking the Set-Reconciliation Trilemma)

Existing set-reconciliation protocols force you to pick at most two of three properties:

1. **Near-raw wire cost** (`~1.0–1.2×` the differing keys themselves)
2. **Rateless / unknown `d`** (`0–1 RTT` across `d = 0..100,000` with no prior guess and no retry cliff)
3. **Millisecond CPU, bounded RAM, and `32 B` (`SHA-256`) key support**

- **`minisketch` / `PinSketch` (BIP-330 Erlay):** Hits **#1** *only* when given an oracle capacity `>= d`. Breaks **#2** and **#3**: recovers `0` keys whenever true `d` exceeds capacity, supports `<= 64`-bit keys only, and spends **`4.72 s`** of CPU at `N = 1M, d = 1,000` (`O(N·d) + O(d²)` — hours at `d = 100K`).
- **Rateless IBLT (`RIBLT-Go`, `riblt-rs`, `rateless_iblt`, `riblet`):** Solves **#2** (rateless), but pays **`2.7×–5.6×` raw key size** and **`0.51–4.17 s`** of single-core CPU.
- **Range splitting (`Negentropy`):** Compact when missing items cluster in one recent timestamp tail, but balloons to **`1,343–1,351 B/d`** and **`3` round trips** on uniform differences.
- **How Ocelot gets all three at once:** **`ocelot_sync_*`** reconciles million-key sets in **one direction (`0 RTT`)** at **`1.03×–1.23×` raw key size** in **milliseconds** inside a fixed **`< 16 MiB`** arena, while **`ocelot_stream_*`** adds live `O(1)` `add` / `remove` in **`2.6 ms`** at **`2.4×` less wire** than `RIBLT-Go`.

## Performance at a Glance

![Ocelot 2D Wire-vs-CPU Pareto Frontier vs. Open-Source Set-Reconciliation Libraries](docs/charts/ocelot_wire_efficiency.png)

### How Protocols Compare (`N = 1,000,000` keys/peer, `d = 1,000` uniform differences, Zen 5 `9980X`)

| Protocol | Needs `d` guess? | Wire / diff (`8 B` / `32 B`) | Round trips | End-to-End CPU (`8 B` / `32 B`) | Practical Sweet Spot |
| :--- | :---: | :--- | :---: | :--- | :--- |
| **`Ocelot Sync` (`ocelot_sync_*`)** | **No** | **`9.86 B`** / **`35.20 B`** | **`0 RTT` (1-way)** | **`12.6 ms` / `18.1 ms`** (`8T`) | Lowest wire cost, `1`-way UDP/multicast, `d` up to `100K+` |
| **`Ocelot Stream` (`PAIR3`)** | **No** | **`13.92 B`** / **`45.00 B`** | **`1 RTT`** | **`2.40 ms` / `4.48 ms`** (`8T`) | Lowest CPU latency & live mutable `add`/`remove` |
| `RIBLT-Go` / `riblt-rs` (streaming) | No | `33.42 B` / `87.17 B`\* | `1 RTT` | `4,174 ms` / `299 ms`\* | Reference `1T` rateless IBLT (`3.39×` more wire, `331×` slower) |
| `rateless_iblt` (progressive) | No | `33.80 B` / `87.17 B`\* | `1 RTT` | `512 ms` / `833 ms`\* | Progressive prefix IBLT (`3.43×` more wire, `37×` slower) |
| `Fixed-IBLT` (doubling) | No | `61.01 B` / — | `7 RTT` | `94.8 ms` / — | Table doubling; pays multi-round WAN latency |
| `Negentropy` (range split) | No | `1,351 B` / `1,343 B` | `3 RTT` | `104 ms` / `135 ms` | Sorted timestamp logs where differences cluster in one tail |
| `minisketch` (`BCH`, oracle `d`)\* | **Yes (`>= d`)** | `8.00 B`\* / *no `32 B`* | `1 RTT`\* | `4,725 ms` / — | Tiny bounded `<= 64`-bit diffs (`d <= ~64`, e.g. Bitcoin Erlay) |

\*Oracle-`d` modes size their fixed sketch from true `d` in the benchmark adapter (`minisketch` recovers `0` keys if `d` exceeds its guess; on `32 B` keys at `N = 1M`, `RIBLT-Go` and `rateless_iblt` only expose fixed-sketch/block modes). `Ocelot Sync` wire totals include `1,408 B`-MTU `OCSY 1.0` headers (`9.73 B` / `34.78 B` unframed payload; single-core `Ocelot Sync` is `43.3 / 63.4 ms` and `Ocelot Stream` is `17.2 / 30.9 ms`).

When true `d` varies unpredictably from routine gossip (`d = 1..64`) to partition bursts (`d = 513..4096`), fixed-capacity codes either waste bandwidth over-provisioning every small sync or stall across `2–9` retry round trips. The bandwidth-weighted round-trip distribution below (shaded curve area = expected wire bytes per difference across `100,000` sessions) shows how Ocelot holds **100% of syncs to a single pass (`0.5 RTT` one-way / `1 RTT` streaming)** with compact wire usage:

![Ocelot Bandwidth-Weighted Round-Trip PDF and Expected Bandwidth Summary](docs/charts/ocelot_protocol_rtt_bandwidth.png)

Across unknown gaps from `d = 0` (a single `1,408 B` frame) up to `d = 100,000` differences, `Ocelot Sync` converges down to **`9.19 B/diff` payload (`8 B` keys)** and **`33.05 B/diff` payload (`1.033×` raw `32 B` key size)** inside a fixed **`< 16 MiB`** decoder + 8-thread arena:

![Ocelot One-Way Rateless Sync Wire Efficiency and 8-Core Decode Scaling](docs/charts/ocelot_sync_rateless.png)

Full benchmark methodology, `1T` vs. `8T` breakdowns, memory footprints, and `SIMD` scaling live in **[BENCHMARKS.md](BENCHMARKS.md)**.

## Where Ocelot Fits

- **P2P mempools & gossip networks:** Synchronize transaction or block inventories in a single pass instead of flooding full ID lists or exchanging multi-round set probes.
- **Relays, CRDTs & distributed KV stores:** Reconcile `32 B` content hashes (`Nostr` events, object stores, replicated logs) at ~`33–45 B` per missing item even across million-item replicas.
- **Memory-mapped & read-only storage:** Point the decoder directly at an immutable sorted SSTable or `mmap` slice without duplicating keys in memory.
- **Unidirectional & multicast downlinks:** Broadcast one rateless stream over UDP, radio, or satellite; each receiver stops listening as soon as its own local gap closes.

## Quick Start

Build and run the test suite with CMake (requires a C99 and C++20 compiler; zero external runtime dependencies):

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

For caller-owned zero-allocation C99 workspaces (`<ocelot.h>`), `ocelot_stream_*` live-set updates, Edge ARM64 builds (iOS/SwiftPM, Android 16 KiB pages, Raspberry Pi `ARMv8.0-A` & `FEAT_SHA3`), freestanding WebAssembly SIMD128 (`bindings/wasm/`), and **Rust / Go / Python** packages, see **[docs/USAGE.md](docs/USAGE.md)** and **[bindings/README.md](bindings/README.md)**.

## Documentation & Formal Proofs

- **[docs/USAGE.md](docs/USAGE.md)** — C99 zero-allocation quick starts (`ocelot_sync_*`, `ocelot_stream_*`, `ocelot_kv_*`, and `ocelot_page_*`), storage modes, worker-pool integration, and TLS/QUIC session binding.
- **[bindings/README.md](bindings/README.md)** — Self-contained **[Rust](bindings/rust)**, **[Go](bindings/go)**, **[Python](bindings/python)**, and freestanding **[WebAssembly SIMD128](bindings/wasm)** bindings.
- **[BENCHMARKS.md](BENCHMARKS.md)** — Competitor shootouts, rateless wire-efficiency curves, `ocelot_kv_*` map/multiset & `ocelot_page_*` SQLite/B-tree (`44 MiB`–`4 GiB`) tables, workspace memory breakdowns, and `SIMD` scaling.
- **[code_details.md](code_details.md)** — Visual matrix & peeling walkthrough showing how `ocelot_stream_*`, `ocelot_sync_*`, `ocelot_kv_*`, and `ocelot_page_*` walk through coded cells, Haar trees, and linear solves.
- **[math.md](math.md)**, **[math_details.md](math_details.md)** & **[code_math.md](code_math.md)** — 5-minute mathematical overview, full [`docs/math/`](docs/math/01-skip-samplers-and-radix-slab.md) derivations, and wire/kernel layouts.
- **[proofs/ocelot_bounds/](proofs/ocelot_bounds/README.md)** — `42` machine-checked Lean 4 theorems covering deterministic VTC verifier-collision reductions, `BCH(3)` / `PAIR3` uniqueness, `GF(2⁶⁴)` & `F_(2⁶¹-1)` Cauchy–Schwarz KV/multiset purity, `GF(256)` (`0x11D`) sub-page Cauchy recovery, and exact field/orientation invariants.
- **[Whitepaper / Defensive Prior Art](docs/papers/03_algebraic_rateless_set_reconciliation.pdf)** ([TDCommons #14270](https://www.tdcommons.org/dpubs_series/14270), [Zenodo DOI 10.5281/zenodo.25497765](https://doi.org/10.5281/zenodo.25497765), [LaTeX](docs/papers/03_algebraic_rateless_set_reconciliation.tex)) — Full algebraic rateless set-reconciliation technical whitepaper and defensive publication.

## Credits & Prior Art

Ocelot builds gratefully on foundational set-reconciliation research and open-source implementations:

- **Rateless IBLT:** Lei Yang, Yossi Gilad, and Mohammad Alizadeh, *"Practical Rateless Set Reconciliation"* (ACM SIGCOMM 2024; [`yangl1996/riblt`](https://github.com/yangl1996/riblt)), along with implementations by Nick Gerakines ([`ngerakines/riblt-rs`](https://github.com/ngerakines/riblt-rs)), Sam Wighton ([`samWighton/rateless_iblt`](https://github.com/samWighton/rateless_iblt)), and Doug Hoyte ([`hoytech/riblet`](https://github.com/hoytech/riblet)).
- **Invertible Bloom Lookup Tables:** Michael T. Goodrich and Michael Mitzenmacher (*"Invertible Bloom Lookup Tables"*, Allerton 2011), David Eppstein, Michael T. Goodrich, Frank Uyeda, and George Varghese (*"What's the Difference? Efficient Set Reconciliation without Prior Context"*, ACM SIGCOMM 2011), and [`whitewum/self-sizing`](https://github.com/whitewum/self-sizing).
- **BCH / PinSketch & Algebraic Sketches:** Yaron Minsky, Ari Trachtenberg, and Richard Zippel (*"Set Reconciliation with Nearly Optimal Communication Complexity"*, IEEE Trans. Information Theory 2003), Yevgeniy Dodis, Rafail Ostrovsky, Leonid Reyzin, and Adam Smith (*"Fuzzy Extractors"*, EUROCRYPT 2004 / SIAM J. Comput. 2008), Gleb Naumenko, Gregory Maxwell, Pieter Wuille, Alexandra Fedorova, and Ivan Beschastnikh (*"Bandwidth-Efficient Transaction Relay for Bitcoin"*, ACM CCS 2019 / BIP-330 Erlay / [`bitcoin-core/minisketch`](https://github.com/bitcoin-core/minisketch)), [`Bulk-trade/bulksketch`](https://github.com/Bulk-trade/bulksketch), and [`djwj233/XYZ-Sketch`](https://github.com/djwj233/XYZ-Sketch).
- **Finite-Field Inversion & `M4RI` Linear Algebra:** Toshiya Itoh and Shigeo Tsujii (*"A Fast Algorithm for Computing Multiplicative Inverses in GF(2^m) Using Normal Bases"*, Inform. and Comput. 1988) and Gregory V. Bard / Martin Albrecht (*Algebraic Cryptanalysis*, Springer 2009).
- **Range-Based Set Reconciliation & PRFs:** Aljoscha Meyer (*"Range-Based Set Reconciliation"*, `arXiv:2212.13567`), Doug Hoyte ([`hoytech/negentropy`](https://github.com/hoytech/negentropy)), Jean-Philippe Aumasson and Daniel J. Bernstein (*"SipHash: a fast short-input PRF"*, INDOCRYPT 2012), NIST FIPS 197 (AES-128), and Matyas–Meyer–Oseas (1985).

*Note: AI research tools (including Google Gemini and OpenAI models) assisted with algorithm exploration, proof search, and benchmarking; all formal theorems are machine-checked in Lean 4 and all implementations are independently tested and verified.*

## License

BSD-3-Clause — Copyright (c) 2026 Christopher A. Taylor. See **[LICENSE](LICENSE)** and **[PATENTS.md](PATENTS.md)** (irrevocable patent grant & non-assertion pledge).
