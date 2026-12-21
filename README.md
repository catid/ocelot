# <img src="docs/logo.svg" alt="Ocelot logo" width="64" height="64" align="absmiddle">&nbsp; Ocelot — One-Way Set Reconciliation

Suppose two servers each hold a million transaction hashes, database keys, or event IDs that are 99.9% identical, and they want to discover the handful of items that differ. Sending the full list wastes megabytes, walking a Merkle tree costs multiple round trips, and fixed-size sketches fail whenever you underestimate how far apart the two sets have drifted.

**Ocelot** reconciles sets of fixed-width IDs (`4`–`32` bytes) **in one direction with zero round trips** and **no prior guess at the difference size**. Peer A streams compact algebraic frames; Peer B cancels its own items locally and recovers the exact missing and extra keys at just a few bytes per difference — written in zero-allocation C99/C++20 (`SIMD`-accelerated across x86-64, ARM64, and WebAssembly) with Rust, Go, and Python bindings.

![Ocelot set reconciliation animation: Node A sends one compact algebraic sketch across the wire so matching items cancel and only the differences sync](docs/charts/ocelot_sync_demo.gif)

## How the Core Trick Works

Both peers pass their local IDs through the same session-seeded linear maps. Because XOR and finite-field addition are linear, subtracting Peer B's local summary from Peer A's incoming frames cancels every shared ID identically to zero — leaving a sketch of *only* the symmetric difference $`A \triangle B`$, regardless of whether the underlying sets contain a thousand keys or ten million.

Under one `OCELOT_1.0` API, Ocelot offers two rateless engines tailored to whether you care most about CPU speed or wire bytes:

- **`ocelot_stream_*` (Coded-Cell Peeling):** Maps keys into rateless coded buckets (building on Rateless Invertible Bloom Lookup Tables with degree-2 `PAIR3` cells over $`\mathbb{F}_{2^{64}}`$ and an optional opening `PinSketch` packet). Whenever a bucket narrows down to one or two remaining differences, the decoder solves them in microseconds and peels them out of every other bucket they touch.
- **`ocelot_sync_*` (Two-Plane Haar `BCH(3)` + `M4RI`):** Permutes each key with an invertible `AESENC` Feistel cipher into a 48-bit locator plus residual payload bytes. Plane 1 peels two binary Haar trees using `BCH(3)` algebraic syndromes to find *which* locators differ, while Plane 2 solves small parallel `M4RI` and `GF(256)` linear systems to reconstruct the remaining key bytes near the information-theoretic limit.
- **Verify-Then-Commit (`VTC-128`):** Before publishing a single key, Ocelot checks the recovered difference set against an independent 128-bit wrapping modular checksum, pushing accidental false reconciliations below $`2^{-126}`$.

## Which Mode Should I Pick?

| Engine | Optimize For | Key Sizes | Typical Wire Cost (`8 B` / `32 B` keys) | `1M`-Key Speed (`8` cores) | Live `add` / `remove`? |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`ocelot_stream_*`** | Lowest CPU latency & mutable sets | `4, 8, 16, 32 B` | `~14 B` / `~45 B` per diff | `~2.4 ms` encode, `< 0.4 ms` decode | Yes |
| **`ocelot_sync_*`** | Lowest wire bandwidth & one-way links | `8, 16, 32 B` | `~9.2–9.7 B` / `~33–35 B` per diff | `~9–13 ms` encode, `~4–63 ms` decode | Snapshot batch |

Receivers can reconcile against an owned hash index, a zero-copy sorted key slice (`0 B` extra index RAM), or completely statelessly when streaming keys off disk. See **[docs/USAGE.md](docs/USAGE.md)** for storage modes, multi-threading, and transport authentication.

## Performance at a Glance

Measured on `1,000,000` keys per peer against open-source set-reconciliation implementations (Rateless IBLT, Minisketch, and range-based Negentropy), Ocelot cuts wire traffic close to the raw key size while keeping encoding and decoding in milliseconds:

![Ocelot Wire Efficiency vs. Open-Source Set-Reconciliation Competitors](docs/charts/ocelot_wire_efficiency.png)

![Ocelot One-Way Rateless Sync Wire Efficiency and 8-Core Decode Scaling](docs/charts/ocelot_sync_rateless.png)

Full benchmark methodology, competitor tables, memory footprints, and `SIMD` scaling live in **[BENCHMARKS.md](BENCHMARKS.md)**.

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

For caller-owned zero-allocation C99 workspaces (`<ocelot.h>`), `ocelot_stream_*` live-set updates, and **Rust / Go / Python** packages, see **[docs/USAGE.md](docs/USAGE.md)** and **[bindings/README.md](bindings/README.md)**.

## Documentation & Formal Proofs

- **[docs/USAGE.md](docs/USAGE.md)** — C99 zero-allocation quick starts (`ocelot_sync_*` and `ocelot_stream_*`), storage modes, worker-pool integration, and TLS/QUIC session binding.
- **[bindings/README.md](bindings/README.md)** — Self-contained **[Rust](bindings/rust)**, **[Go](bindings/go)**, and **[Python](bindings/python)** bindings.
- **[BENCHMARKS.md](BENCHMARKS.md)** — Competitor shootouts, rateless wire-efficiency curves, workspace memory breakdowns, and `SIMD` scaling.
- **[math.md](math.md)**, **[math_details.md](math_details.md)** & **[code_math.md](code_math.md)** — 5-minute mathematical overview, full [`docs/math/`](docs/math/01-skip-samplers-and-radix-slab.md) derivations, and wire/kernel layouts.
- **[proofs/ocelot_bounds/](proofs/ocelot_bounds/README.md)** — `34` machine-checked Lean 4 theorems covering verifier collision probabilities, `BCH(3)` / `PAIR3` uniqueness, and information-theoretic bounds.
- **[Technical Whitepaper](docs/papers/03_algebraic_rateless_set_reconciliation.pdf)** ([Zenodo DOI 10.5281/zenodo.25497765](https://doi.org/10.5281/zenodo.25497765), [Markdown](docs/papers/03_algebraic_rateless_set_reconciliation.md), [LaTeX](docs/papers/03_algebraic_rateless_set_reconciliation.tex)) — Full algebraic rateless set-reconciliation paper.

## Credits & Prior Art

Ocelot builds gratefully on foundational set-reconciliation research and open-source implementations:

- **Rateless IBLT:** Lei Yang, Yossi Gilad, and Mohammad Alizadeh, *"Practical Rateless Set Reconciliation"* (ACM SIGCOMM 2024; [`yangl1996/riblt`](https://github.com/yangl1996/riblt)), along with implementations by Nick Gerakines ([`ngerakines/riblt-rs`](https://github.com/ngerakines/riblt-rs)), Sam Wighton ([`samWighton/rateless_iblt`](https://github.com/samWighton/rateless_iblt)), and Doug Hoyte ([`hoytech/riblet`](https://github.com/hoytech/riblet)).
- **Invertible Bloom Lookup Tables:** Michael T. Goodrich and Michael Mitzenmacher (*"Invertible Bloom Lookup Tables"*, Allerton 2011), David Eppstein, Michael T. Goodrich, Frank Uyeda, and George Varghese (*"What's the Difference? Efficient Set Reconciliation without Prior Context"*, ACM SIGCOMM 2011), and [`whitewum/self-sizing`](https://github.com/whitewum/self-sizing).
- **BCH / PinSketch & Algebraic Sketches:** Yaron Minsky, Ari Trachtenberg, and Richard Zippel (*"Set Reconciliation with Nearly Optimal Communication Complexity"*, IEEE Trans. Information Theory 2003), Yevgeniy Dodis, Rafail Ostrovsky, Leonid Reyzin, and Adam Smith (*"Fuzzy Extractors"*, EUROCRYPT 2004 / SIAM J. Comput. 2008), Gleb Naumenko, Gregory Maxwell, Pieter Wuille, Alexandra Fedorova, and Ivan Beschastnikh (*"Bandwidth-Efficient Transaction Relay for Bitcoin"*, ACM CCS 2019 / BIP-330 Erlay / [`bitcoin-core/minisketch`](https://github.com/bitcoin-core/minisketch)), [`Bulk-trade/bulksketch`](https://github.com/Bulk-trade/bulksketch), and [`djwj233/XYZ-Sketch`](https://github.com/djwj233/XYZ-Sketch).
- **Finite-Field Inversion & `M4RI` Linear Algebra:** Toshiya Itoh and Shigeo Tsujii (*"A Fast Algorithm for Computing Multiplicative Inverses in GF(2^m) Using Normal Bases"*, Inform. and Comput. 1988) and Gregory V. Bard / Martin Albrecht (*Algebraic Cryptanalysis*, Springer 2009).
- **Range-Based Set Reconciliation & PRFs:** Aljoscha Meyer (*"Range-Based Set Reconciliation"*, `arXiv:2212.13567`), Doug Hoyte ([`hoytech/negentropy`](https://github.com/hoytech/negentropy)), Jean-Philippe Aumasson and Daniel J. Bernstein (*"SipHash: a fast short-input PRF"*, INDOCRYPT 2012), NIST FIPS 197 (AES-128), and Matyas–Meyer–Oseas (1985).

## License

BSD-3-Clause — Copyright (c) 2026 Christopher A. Taylor.
