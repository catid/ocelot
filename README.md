# <img src="docs/logo.svg" alt="Ocelot logo" width="64" height="64" align="absmiddle">&nbsp; Ocelot — Set Reconciliation

**Ocelot is a clean-room, zero-allocation C99/C++20 set-reconciliation library (with Rust, Go, and Python bindings) that synchronizes large sets of fixed-width IDs in one direction without sending both inventories.** Behind a unified `50`-symbol `OCELOT_1.0` C99 ABI (and zero-exception header-only C++20 wrapper `include/ocelot/ocelot.hpp`), it provides two one-way rateless engines in a single library: **streaming coded-cell peeling (`ocelot_stream_*`)** for ultra-fast CPU ingestion and live delta updates (`13.92 B/diff` with `20 B` session-tagged continuation headers on `8 B` keys, `2.36 ms` `8T` sender on `1,000,000` keys at `1,000` differences) and **two-plane rateless sync (`ocelot_sync_*`)** for near-minimum wire bandwidth with zero feedback packets and no prior difference-count oracle (on `~1,000,000`-key sides at fixed `max_diff = 100,000` in sorted-view mode: `9.73 B/diff` payload / `9.86 B/diff` `OCSY` frame at `1,000` differences and `9.19 B/diff` payload / `9.29 B/diff` `OCSY` frame at `100,000` differences on `8 B` keys, reaching `8.72 B/diff` payload at `36,721`; `34.78 B/diff` payload / `35.20 B/diff` `OCSY` frame at `1,000` differences and `33.05 B/diff` payload / `33.43 B/diff` `OCSY` frame at `100,000` differences on `32 B` keys).

![Ocelot set reconciliation animation: Node A sends one tiny algebraic sketch across the wire so matching items cancel and only the 3 differences sync](docs/charts/ocelot_sync_demo.gif)

## Choosing Between `ocelot_stream_*` and `ocelot_sync_*`

Both engines operate purely one-way without prior knowledge of the difference count and check a 128-bit wrapping modular verifier before publishing recovered keys (in the abstract residual-sketch Lean model `Summary.lean`, any accepted duplicate-free disjoint candidate either equals the exact directional difference or witnesses a nonzero wrapping 128-bit modular collision — under an idealized uniform-hash model, collision scale is $`\approx 2^{-128}`$ for single-lane `VTC-128` in `ocelot_stream_*` and $`\approx 2^{-126}`$ for any fixed, hash-independent, equal-parity discrepancy containing at least one odd-multiplicity key coefficient in odd-forced two-lane `DualVtc128` in `ocelot_sync_*` with deterministic parity rejection on opposite-parity mismatches; empirically `0` silent false reconciliations across `3,000,000` full-scale adversarial test sessions):

- **Choose `ocelot_stream_*` (`4 B`, `8 B`, `16 B`, `32 B` keys)** when sender/receiver CPU time or incremental `add_key` / `remove_key` maintenance dominates: `2.36 ms` (`8 B`) and `4.06 ms` (`32 B`) `8T` ingestion over `1,000,000` keys, `243–364 µs` peeling decode at `1,000` differences, an optional `640 B` opening-packet `PinSketch` solver up to `32` differences, `20 B` continuation headers with 64-bit session tags, and 32-slot burst-loss frame interleaving.
- **Choose `ocelot_sync_*` (`8 B`, `16 B`, `32 B` keys, `OCSY 1.0` ordered contiguous-prefix stream)** when wire bandwidth dominates and you want a strictly unidirectional frame stream (`mtu_bytes` configurable from `96 B` to `8,192 B`, default `1,408 B`, carrying `16 B` `OCSY` wire headers plus `16 B` `DualVtc128` on Frame 0, excluding outer UDP/QUIC transport headers): resolves all measured $`0 \le d \le 100`$ `8 B` configurations in a single `1,408 B` `OCSY` frame (`1,376 B` payload). On `~1,000,000`-key sides (`9980X`, `8T`, fixed `max_diff = 100,000` with blind receiver-observable retry scheduling), `8 B` sorted-view mode reaches `9.73 B/diff` payload (`9.86 B/diff` `OCSY` frame) at `1,000` differences (`9.25 ms` `8T` sender, `4.43 ms` `8T` decode; stateless mod-4 mode decodes in `4.98 ms` at `9.73 B/diff` payload at `d = 1,000`, reaching a $`d \ge 1{,}000`$ local maximum of `10.20 B/diff` at `d = 1,500` vs `13.76 B/diff` at `d = 100` and `9.19 B/diff` at `d = 100,000`) and `9.19 B/diff` payload (`9.29 B/diff` `OCSY` frame) at `100,000` differences (`12.62 ms` `8T` sender, `63.15 ms` `8T` decode; `62.41 ms` in stateless mode at `9.19 B/diff`), while `32 B` sorted-view mode reaches `34.78 B/diff` payload (`35.20 B/diff` `OCSY` frame) at `1,000` differences (`11.99 ms` `8T` sender, `6.67 ms` `8T` decode; `6.70 ms` in stateless mode) and `33.05 B/diff` payload (`33.43 B/diff` `OCSY` frame) at `100,000` differences (`23.48 ms` `8T` sender, `70.97 ms` `8T` decode; `72.71 ms` in stateless mode at `33.05 B/diff`). Combined decoder engine arena plus `8T` worker scratch stays strictly under `16 MiB` across the full `d = 0..100,000` range (`12.42 MiB` on `8 B` sorted-view, `15.56 MiB` on `32 B` sorted-view, and `15.75 MiB` on `32 B` stateless, excluding optional owned local-index storage).

## How It Works

Both peers summarize their IDs through the same session-seeded linear and modular maps. Subtracting Peer B's local summary from Peer A's streamed frames cancels every shared ID automatically, leaving only the symmetric difference to solve and verify — without exchanging full ID lists, guessing difference capacity up front, or walking multi-round Merkle trees.

- **`ocelot_stream_*` (Coded-Cell Peeling):** Folds `4 B`–`32 B` IDs into rateless coded cells in one `SIMD` pass using pure-integer skip tables (`0` floating-point instructions) and peels both single-key and two-key buckets (`PAIR3`) over a 64-bit binary field.
- **`ocelot_sync_*` (Two-Plane Haar `BCH(3)` + Grouped `M4RI`):** Applies a 4-round `AESENC`-based Feistel permutation across `8 B`, `16 B`, and `32 B` keys to split each key into a 48-bit locator and a `(key_bytes - 6)`-byte residual value payload. Plane 1 peels two decorrelated binary Haar trees up to degree-3 `BCH(3)` cells with zero-bit child parity/right-child inference and a global-moment endgame (closed-form quartic + deterministic 48-basis Frobenius splitting across up to `12` or `24` global moments), then Plane 2 recovers residual payload bytes across `128` parallel local groups, `512`-column `M4RI`, `11` dense `GF(256)` rows (with packed stateless orientation), and optional stateless 1-bit mod-4 orientation before checking `DualVtc128`.

## Where It's Useful

Measurements come from the pinned `AMD Ryzen Threadripper 9980X` suite in **[BENCHMARKS.md](BENCHMARKS.md)**:

**Blockchain mempools & P2P transaction relay**

Full txid floods waste bandwidth, oracle Minisketch spends `4,587 ms` sender time on `1M` `8 B` txids (`1,000` differences), Rateless IBLT streams `33.4 B/diff` (`2,104 ms` sender), and doubling IBLT sends `61.0 B/diff` across seven round trips. `ocelot_stream_*` sends `13.92 B/diff` (`2.36 ms` `8T` / `17.1 ms` `1T` sender, `243 µs` single-threaded decode; `258 µs` with an `8T` sender), while one-way `ocelot_sync_*` (sorted-view mode, blind `max_diff = 100,000`) drops wire payload to `9.73 B/diff` (`9.86 B/diff` `OCSY` frame) at `1,000` differences (`4.43 ms` `8T` decode; `4.98 ms` stateless) and `9.19 B/diff` (`9.29 B/diff` `OCSY` frame) at `100,000` differences (`63.15 ms` `8T` decode; `62.41 ms` stateless).

**Nostr relays, distributed KV stores & CRDT sync**

Merkle-tree walks and Negentropy range splits spend multiple round trips (`1,343 B/diff` over three round trips on `1M` uniform `32 B` IDs at `1,000` differences: `355 ms` B-tree / `109.4 ms` vector sender), while Rateless IBLT fixed sketches send `87.2 B/diff` (`299 ms` sender). `ocelot_stream_*` reconciles in `45.00 B/diff` (`4.06 ms` `8T` / `30.4 ms` `1T` sender, `350 µs` single-threaded decode; `364 µs` with an `8T` sender), and one-way `ocelot_sync_*` (sorted-view mode, blind `max_diff = 100,000`) reaches `34.78 B/diff` payload (`35.20 B/diff` `OCSY` frame) at `1,000` differences (`6.67 ms` `8T` decode; `6.70 ms` stateless) and `33.05 B/diff` payload (`33.43 B/diff` `OCSY` frame) at `100,000` differences (`70.97 ms` `8T` decode; `72.71 ms` in stateless mode at `33.05 B/diff`).

**Stateless & zero-index storage replicas**

Read-only storage replicas and memory-mapped SSTable engines can reconcile `1M+` keys without duplicating keys inside Ocelot: configure `OCELOT_ORIENT_MOD4` + `OCELOT_STORAGE_NONE` for stateless reconciliation in `ocelot_sync_*` (or `max_keys = 0` in `ocelot_stream_*`), or configure `OCELOT_ORIENT_MEMBER_INDEX` + `OCELOT_STORAGE_SORTED_VIEW` and bind a strictly ascending unsigned bytewise (`memcmp`) sorted key slice once via `ocelot_sync_decoder_set_sorted_local` for `0 B` internal index RAM.

**Unidirectional, multicast & lossy radio/satellite links**

Broadcast downlinks and high-BDP pipes cannot spare per-bucket feedback round trips. `ocelot_stream_*` emits rateless coded-cell frames (`ocelot_stream_schedule_tx_frame` pairs 32-slot burst interleaving with spaced anchor retry to tolerate multi-frame packet-drop bursts without per-frame feedback), while `ocelot_sync_*` streams ordered contiguous-prefix `OCSY 1.0` datagrams (`frame_seq = 0, 1, 2, ...`, independent of `max_diff` in the HKDF transcript so peers with different `max_diff` ceilings can reconcile when the receiver covers the sender's wire tier) until `ocelot_sync_decoder_poll` reports `OCELOT_PROGRESS_VERIFIED`.

## Wire Efficiency & Rateless Scaling

![Ocelot Wire Efficiency vs. Open-Source Set-Reconciliation Competitors](docs/charts/ocelot_wire_efficiency.png)

![Ocelot One-Way Rateless Sync Wire Efficiency and 8-Core Decode Scaling](docs/charts/ocelot_sync_rateless.png)

Full `9980X` end-to-end timings, `OCSY` frame vs payload wire accounting, separated workspace memory breakdowns, measured x86-64 `SIMD` scaling, and cross-target ARM64 (`NEON_V80`, `NEON_PMULL`) and WebAssembly (`WASM_SIMD128`) functional qualification live in **[BENCHMARKS.md](BENCHMARKS.md)**.

## Quick Start

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build --parallel && ctest --test-dir build --output-on-failure
```

### C99 (`<ocelot.h>`) — Caller-Owned Zero-Allocation Workspaces

```c
#include <ocelot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static void *align64(void *p) { return (void *)(((uintptr_t)p + 63u) & ~(uintptr_t)63u); }

int main(void) {
  uint64_t a[105], b[104];
  uint8_t frame[1408];
  size_t flen = 0u, sent = 0u, i;
  void *er = NULL, *dr = NULL;
  ocelot_sync_config_t cfg = {
      .key_bytes = 8u,
      .orientation = OCELOT_ORIENT_MOD4,
      .storage = OCELOT_STORAGE_NONE,
      .flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION, /* pass 32 B exporter_32 on untrusted links */
      .mtu_bytes = sizeof(frame),
      .max_diff = 64u,
      .session_id = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
  };
  ocelot_sync_plan_t plan;
  ocelot_sync_encoder_t *enc = NULL;
  ocelot_sync_decoder_t *dec = NULL;
  ocelot_progress_t prog = {OCELOT_PROGRESS_NEED_INPUT, 0u, 0u};
  ocelot_diff_view_t view;
  int rc = 1;

  for (i = 0u; i < 100u; ++i) a[i] = b[i] = UINT64_C(0x1000000000000000) + (uint64_t)i * 1315423911ULL;
  for (i = 0u; i < 5u; ++i) a[100u + i] = UINT64_C(0xAAAA000000000001) + (uint64_t)i;
  for (i = 0u; i < 4u; ++i) b[100u + i] = UINT64_C(0xBBBB000000000001) + (uint64_t)i;

  if (ocelot_sync_plan(&cfg, 1u, &plan) != OCELOT_OK) goto done;
  er = malloc(plan.encoder_workspace_bytes + 64u);
  dr = malloc(plan.decoder_workspace_bytes + 64u);
  if (!er || !dr ||
      ocelot_sync_encoder_init(&cfg, align64(er), plan.encoder_workspace_bytes, NULL, &enc) != OCELOT_OK ||
      ocelot_sync_decoder_init(&cfg, align64(dr), plan.decoder_workspace_bytes, NULL, &dec) != OCELOT_OK ||
      ocelot_sync_encoder_ingest_batch(enc, a, 105u) != OCELOT_OK ||
      ocelot_sync_decoder_ingest_local_batch(dec, b, 104u) != OCELOT_OK) goto done;

  while (prog.kind != OCELOT_PROGRESS_VERIFIED) {
    if (ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen) != OCELOT_OK ||
        ocelot_sync_decoder_ingest_frame(dec, frame, flen) != OCELOT_OK ||
        ocelot_sync_decoder_poll(dec, &prog) != OCELOT_OK) goto done;
    sent += flen;
  }
  if (ocelot_sync_decoder_diff_view(dec, &view) == OCELOT_OK &&
      view.remote_only.count == 5u && view.local_only.count == 4u) {
    printf("Reconciled |A\\B|=%lu |B\\A|=%lu in %lu wire B\n",
           (unsigned long)view.remote_only.count,
           (unsigned long)view.local_only.count, (unsigned long)sent);
    rc = 0;
  }
done:
  free(dr);
  free(er);
  return rc;
}
```

### C++20 (`<ocelot/ocelot.hpp>`) — Zero-Exception RAII Wrapper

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
  cfg.flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION; /* pass 32 B exporter_32 on untrusted links */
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

## Workspace Ownership & Transport Authentication

- **Zero-Allocation Caller Workspaces:** `libocelot` itself links zero heap symbols (`malloc`/`new`). Size `64`-byte-aligned arenas and optional multi-thread scratch (`1..64` workers via `ocelot_exec_t`) once via `ocelot_stream_plan` / `ocelot_sync_plan`, initialize handles in place with `*_init` (or allocate via caller-provided `ocelot_allocator_t` in `*_create`/`*_destroy`), inspect verified outputs zero-copy via `*_diff_view`, and reuse arenas across sessions via `*_reset`. On error or while unverified, `*_diff_view()` and `*_extract_diff()` leave caller output views, key buffers, and count variables untouched (whereas `*_poll()` zeroes `ocelot_progress_t` counts when returning `OCELOT_OK` with `NEED_INPUT`/`MORE_WORK` and leaves caller progress untouched on error returns).
- **Authenticated Transport & HKDF Session Binding:** `VTC-128`, `DualVtc128`, and `session_tag32` are non-cryptographic algebraic reconciliation verifiers, not MACs, and do not defend against a malicious peer holding the active session keys. On untrusted networks, run Ocelot inside an authenticated encrypted transport (TLS 1.3, QUIC, Noise, or WireGuard) against active network attackers, bind a fresh non-zero `session_id[16]` plus a `32`-byte RFC 8446 / RFC 5705 transport secret via `exporter_32` (`PRK = HKDF-Extract(session_id, exporter_32)`, `info = "OCSY" || 1 || 0 || mode_flags || key_bytes || 32` — strictly `max_diff`-free), and independently verify recovered diffs at the application layer against untrusted peers. In `ocelot_sync_*`, passing `exporter_32 == NULL` is rejected unless the caller explicitly sets `OCELOT_SYNC_FLAG_PUBLIC_SESSION`, which derives public session keys (`IKM = 0^32`, `exporter_bytes = 0`) that protect only against accidental corruption and offer no adversarial precomputation or collision resistance.
- **Ordered Prefix & Sorted-View Contracts:** `OCSY 1.0` requires ordered contiguous-prefix frame delivery (`frame_seq = 0, 1, 2, ...`). `OCELOT_STORAGE_SORTED_VIEW` (`ocelot_sync_decoder_set_sorted_local`) validates strictly ascending unsigned bytewise (`memcmp`) key order once at bind time and requires the caller to keep that slice immutable until `reset` or `destroy`.

> **Production tips:**
> - **Reuse one workspace and executor per worker group:** Pre-sizing arenas and binding a single `ocelot_exec_t` (`ThreadPool` in Rust/Go, `MtScratch` in Go/Python, up to `64` workers) eliminates steady-state native heap allocations across C99, C++20, Rust, Go, and Python (`extract_diff_into` writes into caller buffers; Python `diff_view()` returns lock-safe immutable `bytes` copies).
> - **Pick the lightest receiver membership mode:** Use `OCELOT_ORIENT_MEMBER_INDEX` + `OCELOT_STORAGE_SORTED_VIEW` when your storage engine already maintains a sorted bytewise ID view, `OCELOT_ORIENT_MOD4` + `OCELOT_STORAGE_NONE` when streaming cold IDs without retaining them in RAM, or `OCELOT_ORIENT_MEMBER_INDEX` + `OCELOT_STORAGE_OWNED_INDEX` for unsorted in-memory batches (backed by a SipHash-1-3 open-addressed index that switches to 32-shard layout at `>= 16,384` slots and parallel MT shard insertion at `>= 2,048` keys).

- **[BENCHMARKS.md](BENCHMARKS.md)** — `9980X` open-source streaming shootout, `ocelot_sync_*` `d = 0..100,000` wire/memory/latency tables, application profiles, and `SIMD` scaling charts.
- **[bindings/README.md](bindings/README.md)** — Pre-sized steady-state zero-native-alloc **[Rust](bindings/rust)** (`ocelot` / `ocelot-sys`), **[Go](bindings/go)** (`cgo`), and **[Python](bindings/python)** bindings for `ocelot_stream_*` and `ocelot_sync_*`.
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
