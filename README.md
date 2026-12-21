# <img src="docs/logo.svg" alt="Ocelot logo" width="64" height="64" align="absmiddle">&nbsp; Ocelot — Set Reconciliation

**Ocelot is a clean-room, zero-allocation C99/C++20 set-reconciliation library (with Rust, Go, and Python bindings) that synchronizes large sets of fixed-width IDs in one direction without sending both inventories.** It provides two one-way rateless engines in a single library: **streaming coded-cell peeling (`ocelot_stream_*`)** for ultra-fast CPU ingestion and live delta updates (`13.77 B/diff` on `8 B` keys, `2.33 ms` `8T` sender on `1,000,000` keys at `1,000` differences) and **two-plane rateless sync (`ocelot_sync_*`)** for near-minimum wire bandwidth with zero feedback packets and no prior difference-count oracle (on `~1,000,000`-key sides at fixed `max_diff = 100,000` in borrowed-slice mode: `9.73 B/diff` payload at `1,000` differences and `9.19 B/diff` at `100,000` differences on `8 B` keys, reaching `8.72 B/diff` at `36,721`; `34.78 B/diff` at `1,000` differences and `33.05 B/diff` at `100,000` differences on `32 B` keys).

![Ocelot set reconciliation animation: Node A sends one tiny algebraic sketch across the wire so matching items cancel and only the 3 differences sync](docs/charts/ocelot_sync_demo.gif)

## Choosing Between `ocelot_stream_*` and `ocelot_sync_*`

Both engines operate purely one-way without prior knowledge of the difference count and check a 128-bit wrapping modular verifier before writing a single byte to caller output buffers (in Lean `Summary.lean`, any accepted duplicate-free disjoint candidate either equals the exact directional difference or witnesses a nonzero wrapping 128-bit modular collision — idealized heuristic collision scale `~2^-128` for single-lane `VTC-128` in `ocelot_stream_*` and `~2^-126` for odd-forced two-lane `DualVtc128` in `ocelot_sync_*`; empirically `0` silent false reconciliations across `3,000,000` full-scale adversarial test sessions):

- **Choose `ocelot_stream_*` (`4 B`, `8 B`, `16 B`, `32 B` keys)** when sender/receiver CPU time or incremental `add_key` / `remove_key` maintenance dominates: `2.33 ms` (`8 B`) and `4.09 ms` (`32 B`) `8T` ingestion over `1,000,000` keys, `244–361 µs` peeling decode at `1,000` differences, an optional `640 B` opening-packet `PinSketch` solver up to `32` differences, and 32-slot burst-loss frame interleaving.
- **Choose `ocelot_sync_*` (`8 B`, `16 B`, `32 B` keys, `OCSY` wire stream)** when wire bandwidth dominates and you still want a strictly unidirectional datagram stream (`mtu_bytes` configurable from `96 B` to `8,192 B`, default `1,408 B`): resolves all measured `0 <= d <= 100` `8 B` configurations in a single `1,408 B` datagram (`1,376 B` payload). On `~1,000,000`-key sides (`9980X`, `8T`, fixed `max_diff = 100,000` with blind receiver-observable retry scheduling), `8 B` borrowed mode reaches `9.73 B/diff` at `1,000` differences (`28.5 ms` `8T` sender, `24.7 ms` `8T` decode; stateless mod-4 mode decodes in `16.8 ms` at `9.73 B/diff` at `d = 1,000`, reaching a `d >= 1,000` local maximum of `10.20 B/diff` at `d = 1,500` vs `13.76 B/diff` at `d = 100` and `9.19 B/diff` at `d = 100,000`) and `9.19 B/diff` at `100,000` differences (`32.2 ms` `8T` sender, `221.7 ms` `8T` decode; `119.7 ms` in stateless mode), while `32 B` borrowed mode reaches `34.78 B/diff` at `1,000` differences (`39.0 ms` `8T` sender, `81.2 ms` `8T` decode; `26.7 ms` in stateless mode) and `33.05 B/diff` at `100,000` differences (`50.3 ms` `8T` sender, `389.6 ms` `8T` decode; `148.0 ms` in stateless mode at `34.67 B/diff`). Combined decoder engine arena plus `8T` worker scratch stays strictly under `16 MiB` across the full `d = 0..100,000` range (`12.42 MiB` on `8 B` borrowed, `15.56 MiB` on `32 B` borrowed, and `15.75 MiB` on `32 B` stateless, excluding optional owned local-index storage).

## How It Works

Both peers summarize their IDs through the same session-seeded linear and modular maps. Subtracting Peer B's local summary from Peer A's streamed frames cancels every shared ID automatically, leaving only the symmetric difference to solve and verify — without exchanging full ID lists, guessing difference capacity up front, or walking multi-round Merkle trees.

- **`ocelot_stream_*` (Coded-Cell Peeling):** Folds `4 B`–`32 B` IDs into rateless coded cells in one `SIMD` pass using pure-integer skip tables (`0` floating-point instructions) and peels both single-key and two-key buckets (`PAIR3`) over a 64-bit binary field.
- **`ocelot_sync_*` (Two-Plane Haar `BCH(3)` + Grouped `M4RI`):** Applies a 4-round `AESENC`-based Feistel permutation across `8 B`, `16 B`, and `32 B` keys to split each key into a 48-bit locator and a `(key_bytes - 6)`-byte residual value payload. Plane 1 peels two decorrelated binary Haar trees up to degree-3 `BCH(3)` cells with zero-bit child parity/right-child inference and a global odd-moment endgame; Plane 2 partitions recovered locators across `128` parallel groups, eliminates residual corank via `512`-column slab-major Four-Russians (`M4RI`) binary elimination plus `11` dense `GF(256)` completion rows (contributing up to `88` binary orientation equations in stateless mode), and orients differences using an owned arena index, a borrowed sorted slice (`OCELOT_SYNC_FLAG_BORROW_SORTED`), or stateless 1-bit mod-4 counters (`max_keys == 0`). Formal derivations and `34` machine-checked Lean 4 theorems live in [`math.md`](math.md), [`math_details.md`](math_details.md), [`docs/math/`](docs/math/01-skip-samplers-and-radix-slab.md), and [`proofs/`](proofs/ocelot_bounds/README.md).

## Where It's Useful

Measurements come from the pinned `AMD Ryzen Threadripper 9980X` suite in **[BENCHMARKS.md](BENCHMARKS.md)**:

**Blockchain mempools & P2P transaction relay**

Full txid floods waste bandwidth, oracle Minisketch spends `4,587 ms` sender time on `1M` `8 B` txids (`1,000` differences), Rateless IBLT streams `33.4 B/diff` (`2,104 ms` sender), and doubling IBLT sends `61.0 B/diff` across seven round trips. `ocelot_stream_*` sends `13.8 B/diff` (`2.33 ms` `8T` / `16.9 ms` `1T` sender, `244 µs` single-threaded decode; `270 µs` with an `8T` sender), while one-way `ocelot_sync_*` (borrowed mode, blind `max_diff = 100,000`) drops wire payload to `9.73 B/diff` at `1,000` differences (`24.7 ms` `8T` decode; `16.8 ms` stateless) and `9.19 B/diff` at `100,000` differences (`221.7 ms` `8T` decode; `119.7 ms` stateless).

**Nostr relays, distributed KV stores & CRDT sync**

Merkle-tree walks and Negentropy range splits spend multiple round trips (`1,343 B/diff` over three round trips on `1M` uniform `32 B` IDs at `1,000` differences: `355 ms` B-tree / `109.4 ms` vector sender), while Rateless IBLT fixed sketches send `87.2 B/diff` (`299 ms` sender). `ocelot_stream_*` reconciles in `44.8 B/diff` (`4.09 ms` `8T` / `30.0 ms` `1T` sender, `341 µs` single-threaded decode; `361 µs` with an `8T` sender), and one-way `ocelot_sync_*` (borrowed mode, blind `max_diff = 100,000`) reaches `34.78 B/diff` payload at `1,000` differences (`81.2 ms` `8T` decode; `26.7 ms` stateless) and `33.05 B/diff` at `100,000` differences (`389.6 ms` `8T` decode; `148.0 ms` stateless at `34.67 B/diff`).

**Stateless & zero-index storage replicas**

Read-only storage replicas and memory-mapped SSTable engines can reconcile `1M+` keys without duplicating keys inside Ocelot: pass `max_keys = 0` for stateless reconciliation in either engine, or pass `OCELOT_SYNC_FLAG_BORROW_SORTED` to `ocelot_sync_*` to binary-search an existing sorted key view directly during `decode` with `0 B` internal index RAM.

**Unidirectional, multicast & lossy radio/satellite links**

Broadcast downlinks and high-BDP pipes cannot spare per-bucket feedback round trips. Both `ocelot_stream_*` and `ocelot_sync_*` emit rateless datagrams until the receiver verifies completion; `ocelot_stream_schedule_tx_frame` additionally pairs 32-slot burst interleaving with spaced anchor retry to tolerate multi-frame packet-drop bursts without per-frame feedback.

## Wire Efficiency & Rateless Scaling

![Ocelot Wire Efficiency vs. Open-Source Set-Reconciliation Competitors](docs/charts/ocelot_wire_efficiency.png)

![Ocelot One-Way Rateless Sync Wire Efficiency and 8-Core Decode Scaling](docs/charts/ocelot_sync_rateless.png)

Full `9980X` end-to-end timings, datagram vs payload wire accounting, separated workspace memory breakdowns, measured x86-64 `SIMD` scaling, and cross-target ARM64 (`NEON_V80`, `NEON_PMULL`) and WebAssembly (`WASM_SIMD128`) functional qualification live in **[BENCHMARKS.md](BENCHMARKS.md)**.

## Quick Start

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build --parallel && ctest --test-dir build --output-on-failure
```

Reconcile two `8`-byte ID sets over a one-way rateless `ocelot_sync_*` datagram stream with caller-owned workspaces and zero hot-path allocations:

```c
#include <ocelot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static void *align64(void *p) { return (void *)(((uintptr_t)p + 63u) & ~(uintptr_t)63u); }

int main(void) {
  uint64_t a[105], b[104], only_remote[16], only_local[16];
  uint8_t frame[1408];
  size_t ews = 0u, dws = 0u, flen = 0u, nr = 0u, nl = 0u, sent = 0u, i;
  void *er = NULL, *dr = NULL;
  ocelot_sync_config_t cfg;
  ocelot_sync_encoder_t *enc = NULL;
  ocelot_sync_decoder_t *dec = NULL;
  ocelot_status_t st = OCELOT_NEED_MORE;
  int rc = 1;

  for (i = 0u; i < 100u; ++i) a[i] = b[i] = UINT64_C(0x1000000000000000) + (uint64_t)i * 1315423911ULL;
  for (i = 0u; i < 5u; ++i) a[100u + i] = UINT64_C(0xAAAA000000000001) + (uint64_t)i;
  for (i = 0u; i < 4u; ++i) b[100u + i] = UINT64_C(0xBBBB000000000001) + (uint64_t)i;

  if (ocelot_sync_config_init(&cfg, sizeof(cfg)) != OCELOT_OK) return 1;
  cfg.key_bytes = 8u;
  cfg.max_keys = 0u; /* stateless mod-4 orientation (or >0 for owned/borrowed index) */
  cfg.max_diff = 64u;
  cfg.mtu_bytes = sizeof(frame);

  if (ocelot_sync_encoder_workspace_bytes(&cfg, &ews) != OCELOT_OK ||
      ocelot_sync_decoder_workspace_bytes(&cfg, &dws) != OCELOT_OK) goto done;
  er = malloc(ews + 64u);
  dr = malloc(dws + 64u);
  if (!er || !dr ||
      ocelot_sync_encoder_init(&cfg, align64(er), ews, &enc) != OCELOT_OK ||
      ocelot_sync_decoder_init(&cfg, align64(dr), dws, &dec) != OCELOT_OK ||
      ocelot_sync_encoder_ingest_batch(enc, a, 105u) != OCELOT_OK ||
      ocelot_sync_decoder_ingest_local_batch(dec, b, 104u) != OCELOT_OK) goto done;

  while (st == OCELOT_NEED_MORE) {
    if (ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen) != OCELOT_OK ||
        ocelot_sync_decoder_ingest_frame(dec, frame, flen) != OCELOT_OK) goto done;
    sent += flen;
    st = ocelot_sync_decoder_decode(dec, NULL, 0u);
  }
  if (st == OCELOT_OK &&
      ocelot_sync_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK && nr == 5u && nl == 4u &&
      ocelot_sync_decoder_extract_diff(dec, only_remote, 16u, only_local, 16u) == OCELOT_OK) {
    printf("Reconciled |A\\B|=%lu |B\\A|=%lu in %lu wire B\n",
           (unsigned long)nr, (unsigned long)nl, (unsigned long)sent);
    rc = 0;
  }
done:
  free(dr);
  free(er);
  return rc;
}
```

## Workspace Ownership & Transport Authentication

- **Zero-Allocation Caller Workspaces:** Ocelot never calls `malloc` or `new`. Size `64`-byte-aligned arenas once via `ocelot_*_workspace_bytes` (and optional multi-thread scratch via `ocelot_*_mt_scratch_bytes`), initialize handles in place, and reuse them across sessions via `ocelot_*_reset`. Unverified decoders never mutate caller count variables or output key buffers.
- **Authenticated Transport Requirement:** `VTC-128`, `DualVtc128`, and `session_tag32` are non-cryptographic algebraic reconciliation verifiers, not MACs, and do not defend against a peer that holds the active session keys. On untrusted networks, run Ocelot inside an authenticated encrypted transport (TLS 1.3, QUIC, Noise, or WireGuard) and bind a fresh per-session `session_id` plus a `32`-byte RFC 8446 / RFC 5705 transport secret via `channel_exporter` (see [`include/ocelot.h`](include/ocelot.h)) to prevent unauthenticated packet injection, cross-session replay, and precomputed offline hash or locator collision tables.

> **Production tips:**
> - **Reuse one workspace and MT scratch pool per worker group:** Pre-sizing arenas once eliminates steady-state allocations across C99, Rust/Go (`MtScratch` / `SyncMtScratch`), and Python (`StreamMtScratch` / `SyncMtScratch` + `*_into` PEP 3118 buffers).
> - **Pick the lightest receiver membership mode:** Use `OCELOT_SYNC_FLAG_BORROW_SORTED` when your storage engine already maintains a sorted ID view, `max_keys == 0` when streaming cold IDs without retaining them in RAM, or default owned mode (`max_keys > 0`) for unsorted in-memory batches.

- **[BENCHMARKS.md](BENCHMARKS.md)** — `9980X` open-source streaming shootout, `ocelot_sync_*` `d = 0..100,000` wire/memory/latency tables, application profiles, and `SIMD` scaling charts.
- **[bindings/README.md](bindings/README.md)** — Zero-allocation **[Rust](bindings/rust)** (`ocelot` / `ocelot-sys`), **[Go](bindings/go)** (`cgo`), and **[Python](bindings/python)** bindings for `ocelot_stream_*` and `ocelot_sync_*`.
- **[math.md](math.md)**, **[math_details.md](math_details.md)**, **[code_math.md](code_math.md)** & **[proofs/](proofs/ocelot_bounds/README.md)** — 5-minute overview, [`docs/math/`](docs/math/01-skip-samplers-and-radix-slab.md) chapters, wire/table/kernel mapping, and `34` Lean 4 theorems.
- **[Whitepaper / Defensive Prior Art](docs/papers/03_algebraic_rateless_set_reconciliation.pdf)** ([Zenodo DOI 10.5281/zenodo.25497765](https://doi.org/10.5281/zenodo.25497765), [Markdown](docs/papers/03_algebraic_rateless_set_reconciliation.md), [LaTeX](docs/papers/03_algebraic_rateless_set_reconciliation.tex)) — `47`-page algebraic rateless set reconciliation and two-plane dyadic-Haar technical whitepaper and open defensive publication (`INV-O1..O7`).

## Credits, Prior Art & References

Ocelot builds gratefully on decades of set-reconciliation research and open-source engineering:

- **Rateless IBLT:** Lei Yang, Yossi Gilad, and Mohammad Alizadeh, *"Practical Rateless Set Reconciliation"* (ACM SIGCOMM 2024; [`yangl1996/riblt`](https://github.com/yangl1996/riblt)), and open-source ecosystem implementations by Nick Gerakines ([`ngerakines/riblt-rs`](https://github.com/ngerakines/riblt-rs)), Sam Wighton ([`samWighton/rateless_iblt`](https://github.com/samWighton/rateless_iblt)), and Doug Hoyte ([`hoytech/riblet`](https://github.com/hoytech/riblet)).
- **Invertible Bloom Lookup Tables & Self-Sizing Extensions:** Michael T. Goodrich and Michael Mitzenmacher (*"Invertible Bloom Lookup Tables"*, Allerton 2011), David Eppstein, Michael T. Goodrich, Frank Uyeda, and George Varghese (*"What's the Difference? Efficient Set Reconciliation without Prior Context"*, ACM SIGCOMM 2011), and [`whitewum/self-sizing`](https://github.com/whitewum/self-sizing).
- **BCH / PinSketch & Algebraic Sketches:** Yaron Minsky, Ari Trachtenberg, and Richard Zippel (*"Set Reconciliation with Nearly Optimal Communication Complexity"*, IEEE Trans. Information Theory 2003), Yevgeniy Dodis, Leonid Reyzin, and Adam Smith (*"Fuzzy Extractors: How to Generate Strong Keys from Biometrics and Other Noisy Data"*, EUROCRYPT 2004) and expanded journal version with Rafail Ostrovsky (SIAM J. Comput. 2008), Gleb Naumenko, Gregory Maxwell, Pieter Wuille, Alexandra Fedorova, and Ivan Beschastnikh (*"Bandwidth-Efficient Transaction Relay for Bitcoin"*, ACM CCS 2019 / BIP-330 Erlay / [`bitcoin-core/minisketch`](https://github.com/bitcoin-core/minisketch)), [`Bulk-trade/bulksketch`](https://github.com/Bulk-trade/bulksketch), and [`djwj233/XYZ-Sketch`](https://github.com/djwj233/XYZ-Sketch).
- **Finite-Field Inversion & Four-Russians (`M4RI`) Linear Algebra:** Toshiya Itoh and Shigeo Tsujii (*"A Fast Algorithm for Computing Multiplicative Inverses in GF(2^m) Using Normal Bases"*, Inform. and Comput. 1988) and Gregory V. Bard / Martin Albrecht (*Algebraic Cryptanalysis*, Springer 2009, Method of Four Russians binary elimination).
- **Range-Based Set Reconciliation:** Aljoscha Meyer (*"Range-Based Set Reconciliation"*, `arXiv:2212.13567`) and Doug Hoyte ([`hoytech/negentropy`](https://github.com/hoytech/negentropy), Nostr NIP-77).
- **PRF & Compression Primitives:** Jean-Philippe Aumasson and Daniel J. Bernstein (*"SipHash: a fast short-input PRF"*, INDOCRYPT 2012), NIST FIPS 197 (AES-128), and Stephen M. Matyas, Carl H. Meyer, and Jonathan Oseas (*"Generating Strong One-Way Functions with Cryptographic Algorithm"*, IBM Technical Disclosure Bulletin 27(10A), 1985).

## License

BSD-3-Clause — Copyright (c) 2026 Christopher A. Taylor.
