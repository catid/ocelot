# <img src="docs/logo.svg" alt="Ocelot logo" width="64" height="64" align="absmiddle">&nbsp; Ocelot — Set Reconciliation

**Ocelot is a clean-room, zero-allocation C99/C++20 set-reconciliation library (with Rust, Go, and Python bindings) that synchronizes large sets of fixed-width IDs without sending both inventories.** It offers two modes in one library: **one-way rateless streaming (`ocelot_stream_*`)** for unknown-difference unidirectional sync (`13.8 B/diff` on 8B keys, `2.34 ms` 8T on `1M` keys) and **two-flight algebraic sync (`ocelot_sync_*`)** for near-minimum bandwidth (`7.95 B/diff` on 8B keys, `33.20 B/diff` on 32B keys).

## How It Works

Both peers summarize their IDs in the same way. Subtracting the two summaries cancels every ID they share, leaving only the missing IDs on each side to recover and verify — without exchanging full ID lists or walking deep Merkle trees over multiple round trips.

Fixed-size Invertible Bloom Lookup Tables (`IBLT`) and `BCH`/`PinSketch` sketches must guess the difference count up front or spend extra round trips resizing, while classic Rateless IBLT streams peel only single-key buckets. `ocelot_stream_*` folds `4 B`–`32 B` IDs into rateless coded cells in one `SIMD` pass and resolves both single-key and two-key buckets directly (`PAIR3`), with an optional Frame-0 `PinSketch` extension (`OCELOT_STREAM_FLAG_PINSKETCH_D32`) that finishes small `4 B`/`8 B` differences in the opening packet.

When a link can spare one `16 B` feedback packet, `ocelot_sync_*` approaches the raw `8 B` and `32 B` ID-width reference (`7.95 B/diff` on `8 B`, `33.20 B/diff` on `32 B` at `1,000` differences). Flight 1 sends a compact algebraic summary that resolves up to `24` differences directly in `1,660 B` (`8 B` keys, `1 RTT`), or elicits a `16 B` request (`25+` differences) sizing a banded `Ribbon` response. Both modes run an atomic Verify-Then-Commit (`VTC`) checksum before writing caller outputs (`0` silent false reconciliations), returning `OCELOT_INCOMPLETE` on truncated headers or streaming frames and `OCELOT_CORRUPT` on corrupted or short sync payloads. Formal derivations and `33` Lean 4 theorems live in [`math.md`](math.md), [`math_details.md`](math_details.md), [`docs/math/`](docs/math/01-skip-samplers-and-radix-slab.md), and [`proofs/`](proofs/ocelot_bounds/README.md).

## Where It's Useful

Measurements come from the pinned `AMD Ryzen Threadripper 9980X` suite in **[BENCHMARKS.md](BENCHMARKS.md)**:
- **Bytes per Difference (`B/diff`):** Total wire bytes (including the `8 B` stop acknowledgment on streaming runs) divided by true difference count (`8.00 B` and `32.00 B` raw ID-width reference).
- **Sender Time (`ms`):** Median Peer A time (`build_a + encode`) to summarize `1M` IDs on `1` core (`1T`) or `8` single-CCD cores (`8T`).
- **Decode Time (`µs` or `ms`):** Median Peer B time to peel or solve and pass `VTC` (diff extraction is recorded in `verify_ns`).

**Blockchain mempools & P2P transaction relay**

Full txid floods waste bandwidth, oracle Minisketch spends 4,587 ms sender time on 1M 8B txids (`1,000` differences), Rateless IBLT streams 33.4 B/diff (2,104 ms sender), and doubling IBLT sends 61.0 B/diff across seven round trips. One-way `ocelot_stream` sends `13.8 B/diff` (2.34 ms 8T / 18.4 ms 1T sender, 265 µs decode); `ocelot_sync` sends `7.95 B/diff` (7.0 ms solve).

**Nostr relays, distributed KV stores & CRDT sync**

Merkle-tree walks and Negentropy range splits spend multiple round trips (1,343 B/diff over three round trips on 1M uniform 32B IDs at `1,000` differences: 355 ms B-tree / 109.4 ms vector sender), while Rateless IBLT fixed sketches send 87.2 B/diff (299 ms sender). `ocelot_stream` sends `44.8 B/diff` (4.05 ms 8T / 32.2 ms 1T, 362 µs decode); `ocelot_sync` sends `33.20 B/diff`.

**Multi-core stateless receivers & high-fanout gateways**

High-fanout aggregators and read-only storage replicas stream local IDs directly from memory-mapped indexes without retaining an in-memory key table (`max_keys == 0`). `ocelot_stream_decoder_ingest_local_batch_mt` partitions receiver ingestion across eight threads with zero hot-path allocations, finishing 1M-key local setup in `2.38 ms` (8B) and `4.19 ms` (32B) for `7.7×` multi-core scaling.

**Unreliable, broadcast & satellite links**

Unidirectional satellite downlinks, multicast feeds, and lossy radio links have no return channel to negotiate sketch capacity or request packet retransmissions. Rateless `ocelot_stream` adapts automatically to unknown difference counts, while `ocelot_stream_schedule_tx_frame` pairs 32-slot burst interleaving with spaced anchor retry to recover `256/256` sessions across multi-frame packet drops.

## Wire Efficiency vs. Open-Source Baselines

![Ocelot Wire Efficiency vs. Open-Source Set-Reconciliation Competitors](docs/charts/ocelot_wire_efficiency.png)

Full `9980X` 7-stage timings, `ocelot_sync_*` profiles, multi-workload comparisons, and `SIMD` scaling charts live in **[BENCHMARKS.md](BENCHMARKS.md)**.

## Quick Start

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build --parallel && ctest --test-dir build --output-on-failure
```

Reconcile two 8-byte ID sets in a single packet with `ocelot_stream_*`:

```c
#include <ocelot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static void *align64(void *p) { return (void *)(((uintptr_t)p + 63u) & ~(uintptr_t)63u); }

int main(void) {
  uint64_t a[105], b[104], oa[16], ob[16];
  size_t ews = 0u, dws = 0u, fcap = 0u, flen = 0u, nr = 0u, nl = 0u, i;
  void *er = NULL, *dr = NULL;
  uint8_t *frm = NULL;
  ocelot_stream_config_t cfg;
  ocelot_stream_encoder_t *enc = NULL;
  ocelot_stream_decoder_t *dec = NULL;
  int rc = 1;

  for (i = 0u; i < 100u; ++i) a[i] = b[i] = UINT64_C(0x1000000000000000) + (uint64_t)i * 1315423911ULL;
  for (i = 0u; i < 5u; ++i) a[100u + i] = UINT64_C(0xAAAA000000000001) + (uint64_t)i;
  for (i = 0u; i < 4u; ++i) b[100u + i] = UINT64_C(0xBBBB000000000001) + (uint64_t)i;

  if (ocelot_stream_config_init(&cfg, sizeof(cfg)) != OCELOT_OK) return 1;
  cfg.profile = OCELOT_STREAM_PROFILE_PAIR3_21B;
  cfg.flags = OCELOT_STREAM_FLAG_PINSKETCH_D32 | OCELOT_STREAM_FLAG_PRF_AES128_MMO;
  cfg.key_bytes = 8u; cfg.max_keys = 256u; cfg.max_cells = 128u; cfg.max_diff = 64u;
  if (ocelot_stream_encoder_workspace_bytes(&cfg, &ews) != OCELOT_OK ||
      ocelot_stream_decoder_workspace_bytes(&cfg, &dws) != OCELOT_OK ||
      ocelot_stream_frame_bytes_bound(OCELOT_STREAM_PROFILE_PAIR3_21B, cfg.flags,
                                      0u, OCELOT_STREAM_PACKET0_CELLS, &fcap) != OCELOT_OK) goto done;
  er = malloc(ews + 64u); dr = malloc(dws + 64u); frm = (uint8_t *)malloc(fcap);
  if (er && dr && frm &&
      ocelot_stream_encoder_init(&cfg, align64(er), ews, &enc) == OCELOT_OK &&
      ocelot_stream_decoder_init(&cfg, align64(dr), dws, &dec) == OCELOT_OK &&
      ocelot_stream_encoder_ingest_batch(enc, a, 105u) == OCELOT_OK &&
      ocelot_stream_decoder_ingest_local_batch(dec, b, 104u) == OCELOT_OK &&
      ocelot_stream_encoder_emit_packet0(enc, frm, fcap, &flen) == OCELOT_OK &&
      ocelot_stream_decoder_ingest_remote_frame(dec, frm, flen) == OCELOT_OK &&
      ocelot_stream_decoder_try_packet0(dec) == OCELOT_OK &&
      ocelot_stream_decoder_diff_counts(dec, &nr, &nl) == OCELOT_OK && nr == 5u && nl == 4u &&
      ocelot_stream_decoder_extract_diff(dec, oa, 16u, ob, 16u) == OCELOT_OK) {
    printf("Reconciled |A\\B|=%lu |B\\A|=%lu in %lu B\n", (unsigned long)nr, (unsigned long)nl, (unsigned long)flen);
    rc = 0;
  }
done:
  free(frm); free(dr); free(er);
  return rc;
}
```

> **Production notes:** Reuse one 64-byte-aligned workspace per worker thread for zero hot-path allocations (each compiled function frame stays within `<= 12 KiB` of stack). On untrusted networks, populate `channel_exporter` with 32 secret bytes from your TLS, QUIC, or Noise session and set `exporter_bytes = 32` (the default `0` leaves `channel_exporter` unused; see [`ocelot.h`](include/ocelot.h)) to key session hashes and `VTC` verification against active payload tampering (16-byte streaming continuation headers carry only an unauthenticated 32-bit session tag for demultiplexing, so transport AEAD remains recommended when active header spoofing is in scope).

- **[BENCHMARKS.md](BENCHMARKS.md)** — `9980X` 7-stage shootout tables, `ocelot_sync_*` two-flight profiles, parallel stateless receiver scaling, and `SIMD` charts.
- **[bindings/README.md](bindings/README.md)** — Zero-allocation **[Rust](bindings/rust)** (`ocelot` / `ocelot-sys`), **[Go](bindings/go)** (`cgo`), and **[Python](bindings/python)** bindings for `ocelot_stream_*` and `ocelot_sync_*`.
- **[math.md](math.md)**, **[math_details.md](math_details.md)**, **[code_math.md](code_math.md)** & **[proofs/](proofs/ocelot_bounds/README.md)** — 5-minute overview, [`docs/math/`](docs/math/01-skip-samplers-and-radix-slab.md) chapters, wire/table mapping, and `33` Lean 4 theorems.

## Credits, Prior Art & References

Ocelot builds gratefully on decades of set-reconciliation research and open-source engineering:

- **Rateless IBLT:** Lei Yang, Yossi Gilad, and Mohammad Alizadeh, *"Practical Rateless Set Reconciliation"* (ACM SIGCOMM 2024; [`yangl1996/riblt`](https://github.com/yangl1996/riblt)), and open-source ecosystem implementations by Nick Gerakines ([`ngerakines/riblt-rs`](https://github.com/ngerakines/riblt-rs)), Sam Wighton ([`samWighton/rateless_iblt`](https://github.com/samWighton/rateless_iblt)), and Doug Hoyte ([`hoytech/riblet`](https://github.com/hoytech/riblet)).
- **Invertible Bloom Lookup Tables & Self-Sizing Extensions:** Michael T. Goodrich and Michael Mitzenmacher (*"Invertible Bloom Lookup Tables"*, Allerton 2011), David Eppstein, Michael T. Goodrich, Frank Uyeda, and George Varghese (*"What's the Difference? Efficient Set Reconciliation without Prior Context"*, ACM SIGCOMM 2011), and [`whitewum/self-sizing`](https://github.com/whitewum/self-sizing).
- **BCH / PinSketch & Algebraic Sketches:** Yaron Minsky, Ari Trachtenberg, and Richard Zippel (*"Set Reconciliation with Nearly Optimal Communication Complexity"*, IEEE Trans. Information Theory 2003), Yevgeniy Dodis, Leonid Reyzin, and Adam Smith (*"Fuzzy Extractors: How to Generate Strong Keys from Biometrics and Other Noisy Data"*, EUROCRYPT 2004) and expanded journal version with Rafail Ostrovsky (SIAM J. Comput. 2008), Gleb Naumenko, Gregory Maxwell, Pieter Wuille, Alexandra Fedorova, and Ivan Beschastnikh (*"Bandwidth-Efficient Transaction Relay for Bitcoin"*, ACM CCS 2019 / BIP-330 Erlay / [`bitcoin-core/minisketch`](https://github.com/bitcoin-core/minisketch)), [`Bulk-trade/bulksketch`](https://github.com/Bulk-trade/bulksketch), and [`djwj233/XYZ-Sketch`](https://github.com/djwj233/XYZ-Sketch).
- **Hybrid Stage-1 Self-Reciprocal RS & Cantor-LCH Transforms:** `Correspondence with Jeff Reid <jeffareid@jeffareid.net>` for the `< 2 KiB` self-reciprocal Reed–Solomon remainder sketch (`SR-IRS`) and retimed `128 B` wide-plane division (`1 <= m <= 32`), and S.-J. Lin, W.-H. Chung, and Y. S. Han (*"Novel Polynomial Basis and Its Application to Reed-Solomon Erasure Codes"*, IEEE FOCS 2014) for the Cantor-basis Additive FFT (`33 <= m <= 255`, paired with Ocelot's `72 B` (`sizeof == 72`) Factored Frobenius basis-change bridge).
- **Range-Based Set Reconciliation:** Aljoscha Meyer (*"Range-Based Set Reconciliation"*, `arXiv:2212.13567`) and Doug Hoyte ([`hoytech/negentropy`](https://github.com/hoytech/negentropy), Nostr NIP-77).
- **PRF & Compression Primitives:** Jean-Philippe Aumasson and Daniel J. Bernstein (*"SipHash: a fast short-input PRF"*, INDOCRYPT 2012), NIST FIPS 197 (AES-128), and Stephen M. Matyas, Carl H. Meyer, and Jonathan Oseas (*"Generating Strong One-Way Functions with Cryptographic Algorithm"*, IBM Technical Disclosure Bulletin 27(10A), 1985).

## License

BSD-3-Clause — Copyright (c) 2026 Christopher A. Taylor.
