# <img src="docs/logo.svg" alt="Ocelot logo" width="64" height="64" align="absmiddle">&nbsp; Ocelot

*Part of the [PurrFEC](https://purrfec.com/) collection of open-source forward error correction and reconciliation releases.*

**Reconcile a million eight-byte IDs per peer in 9,856 bytes with zero feedback packets** when 500 IDs differ on each side (**9.86 bytes per difference** — **3.39× fewer wire bytes** and **323× faster** on eight workers than streaming `RIBLT-Go`). On a single Zen 5 core, Ocelot also repairs a 4 KiB database page with one damaged block in **1.52 µs** (`2.69 GB/s`) and verifies 16 KiB pages at up to **5.98 GB/s**.

[Live Demo](https://purrfec.com/demo/) · [Quick Start](#quick-start) · [Integration Guide](docs/USAGE.md) · [Bindings](bindings/README.md) · [Benchmarks](BENCHMARKS.md) · [Math & Proofs](math.md)

![Matching items cancel as the receiver compares two sketches](docs/charts/ocelot_sync_demo.gif)

## Why Ocelot?

- **Smaller on the wire and orders of magnitude faster:** Reconciles 1,000 differences across 1,000,000 keys in **9,856 B** one-way (`0` feedback packets, `12.92 ms` `8T` / `46.46 ms` `1T` sender + decode) or **13,300–13,920 B** streaming (`2.40 ms` `8T`), beating `RIBLT-Go`, `Minisketch` doubling, and `Negentropy` on bandwidth and CPU time.
- **Free to use and patent-clean:** Permissive [BSD-3-Clause](LICENSE) license with an irrevocable royalty-free [patent grant and non-assertion pledge](PATENTS.md) backed by public defensive disclosures — zero royalties and zero GPL copyleft.
- **Zero dependencies and compact footprint:** Integer-only finite-field core built with `-fno-exceptions -fno-rtti` (the eight-worker one-way sync decoder and scratch stay under **16 MiB** through 100,000 differences), plus freestanding zero-import WebAssembly modules.
- **Portable bit-exact SIMD and ready-to-use bindings:** Runtime-dispatched AVX-512 (+GFNI/VAES), AVX2 (+GFNI), SSSE3, ARMv8.0-A NEON (+PMULL/AES/SHA3 and opt-in ARMv9 SVE2), and WebAssembly SIMD128 (+ opt-in Relaxed SIMD) emit identical wire bytes across C99 (**80 exports**), C++20, and [Rust, Go, Python, Swift and WebAssembly](bindings/README.md).
- **Four algebraic engines and 42 Lean 4 proofs:** Covers one-way snapshots and live mutable sets, inline key-value maps, signed multisets, and 4–16 KiB database sub-page repair, backed by [42 machine-checked Lean 4 theorems](proofs/ocelot_bounds/README.md) (`0` `sorry`).

## Benchmarks

### Set reconciliation (`1,000,000` keys per peer, `1,000` differences)

![Wire bytes and processing time for set reconciliation on uniform inputs](docs/charts/ocelot_wire_efficiency.png)

Streaming `RIBLT-Go` used **3.39× the wire bytes** (`33,416 B`, including reply) and **323× the sender + decode time** of eight-worker Ocelot one-way sync (`90×` at one worker each). These Threadripper 9980X measurements exclude receiver local-index setup and network delay; the two suites use matching set sizes with separately generated keys ([full breakdown](BENCHMARKS.md#how-should-i-read-the-charts)).

| Method | Workers | Total wire | Sender + decode |
| --- | ---: | ---: | ---: |
| `RIBLT-Go` streaming (1 RTT) | 1 | 33,416 B | 4,174.165 ms |
| Ocelot one-way sync (`ocelot_sync_*`, 0 feedback) | 1 | 9,856 B | 46.461 ms |
| Ocelot one-way sync (`ocelot_sync_*`, 0 feedback) | 8 | 9,856 B | 12.924 ms |
| Ocelot interactive stream (`ocelot_stream_*`, 1 RTT) | 8 | 13,920 B | 2.404 ms |

![One-way sync wire cost and eight-thread decoding across different gap sizes](docs/charts/ocelot_sync_rateless.png)

### One-way 0-RTT database sub-page repair (`4`, `8` and `16 KiB` pages)

![Median receiver time and throughput by page size and number of damaged blocks](docs/charts/ocelot_page_repair.png)

Each page splits into 64 sub-blocks (`64`, `128` or `256 B`). `ocelot_page_sync_apply` peels changed pages from progressive sketch frames, solves a shared set of damaged block locations across byte columns over GF(256) (`0x11D`), and checks a 128-bit whole-page digest on a single core (16-page batches; [full table](BENCHMARKS.md#one-way-0-rtt-page-repair-ocelot_page_sync_apply)):

| Page | Damaged blocks (`t`) | Wire / page | 9980X Zen 5 1T (`p50` · rate) | NVIDIA Grace ARM64 1T (`p50` · rate) |
| --- | --- | ---: | --- | --- |
| 4 KiB | `0` (clean verify) | 175.00 B | `0.022 µs` · `45.6M pages/s` | `0.034 µs` · `29.4M pages/s` |
| | `1` / `4` / `8` | `307.75` / `979.75` / `1,875.75 B` | `1.52` / `2.42` / `3.92 µs` · `2.69` / `1.69` / `1.05 GB/s` | `1.95` / `3.46` / `5.92 µs` · `2.11` / `1.19` / `0.69 GB/s` |
| 8 KiB | `0` (clean verify) | 303.00 B | `0.037 µs` · `27.1M pages/s` | `0.046 µs` · `21.7M pages/s` |
| | `1` / `4` / `8` | `531.75` / `1,875.75` / `3,667.75 B` | `1.91` / `3.51` / `5.97 µs` · `4.28` / `2.34` / `1.37 GB/s` | `2.61` / `5.26` / `9.35 µs` · `3.14` / `1.56` / `0.88 GB/s` |
| 16 KiB | `0` (clean verify) | 559.00 B | `0.046 µs` · `21.6M pages/s` | `0.072 µs` · `13.9M pages/s` |
| | `1` / `4` / `8` | `979.75` / `3,667.75` / `7,251.75 B` | `2.74` / `5.83` / `9.94 µs` · `5.98` / `2.81` / `1.65 GB/s` | `3.93` / `9.07` / `16.08 µs` · `4.17` / `1.81` / `1.02 GB/s` |

## How It Works and Which API Fits

Both peers fold their items into a linear summary called a **sketch**. Subtracting one sketch from the other cancels every shared item, leaving only the differences to peel and solve.

| You have | Start with | What the receiver gets |
| --- | --- | --- |
| A snapshot of 8-, 16- or 32-byte IDs | `ocelot_sync_*` | Both difference lists from an ordered, one-way 0-RTT stream |
| A changing set of 4-, 8-, 16- or 32-byte IDs | `ocelot_stream_*` | Unordered cells and incremental sender updates (optional **PinSketch** solves up to 32 differences on 4- or 8-byte keys in one anchor) |
| A map with 4-, 8-, 16- or 32-byte keys | `ocelot_kv_*` | Inserts, deletes and mutations with inline values up to 512 B and verified 128-bit digests for oversize values |
| A signed count per key | `ocelot_kv_*` (multiset) | Exact signed multiplicity deltas modulo `2⁶¹ − 1`, including even changes |
| 4, 8 or 16 KiB database pages | `ocelot_page_*` | 1-RTT tagged sparse patches with GF(256) collision rescue, or 0-RTT one-way sub-page syndrome repairs |

## Quick Start

Build from the repository root with CMake 3.22 or newer, a C99 compiler and a C++20 compiler:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
./build/reconcile_demo
./build/sync_rateless_demo
ctest --test-dir build --output-on-failure
```

Save this minimal example as `diff.cpp` to reconcile `A = {1, 2, 5}` against `B = {1, 3}` in 90 wire bytes:

```cpp
#include <ocelot/ocelot.hpp>
#include <array>
#include <cstdio>

int main() {
    const uint8_t a[][8] = {{1}, {2}, {5}};
    const uint8_t b[][8] = {{1}, {3}};
    ocelot_stream_config_t cfg{};
    cfg.key_bytes = 8;
    cfg.max_keys = 8;
    cfg.max_diff = 8;
    cfg.max_cells = 16;
    cfg.session_id[0] = 1;  // Use fresh per-session randomness in production.

    auto enc = ocelot::StreamEncoder::create(cfg);
    auto dec = ocelot::StreamDecoder::create(cfg);
    if (!enc || !dec ||
        enc.value.ingest_batch(a, 3) != OCELOT_OK ||
        dec.value.ingest_local_batch(b, 2) != OCELOT_OK) return 1;

    std::array<uint8_t, 90> frame{};
    auto sent = enc.value.emit_cells(0, 2, frame);
    if (!sent || dec.value.ingest_frame({frame.data(), sent.value}) != OCELOT_OK)
        return 1;

    auto progress = dec.value.poll();
    if (!progress || progress.value.kind != OCELOT_PROGRESS_VERIFIED) return 1;
    auto diff = dec.value.diff_view();
    if (!diff) return 1;
    const auto& add = diff.value.remote_only;
    const auto& remove = diff.value.local_only;
    if (add.count != 2 || remove.count != 1) return 1;
    std::printf("Add %d and %d, remove %d (%zu bytes)\n",
                add.key(0)[0], add.key(1)[0], remove.key(0)[0], sent.value);
}
```

Compile and run against the static library (`Add 2 and 5, remove 3 (90 bytes)`):

```bash
c++ -std=c++20 -Iinclude diff.cpp build/libocelot_static.a -pthread -o diff
./diff
```

To keep heap allocations out of the hot path, initialize handles in reusable 64-byte-aligned workspaces with `*_init` and `*_reset` ([sizing and reuse](docs/USAGE.md#how-much-memory-do-i-need)).

## Integration

| Need | Documentation |
| --- | --- |
| **C99 & C++20 APIs (`80` C99 exports)** | [Integration guide (sizing, workspaces & sessions)](docs/USAGE.md) · [Scalar codec guide](codec_details.md) · [SIMD kernels & dispatch](simd_details.md) |
| **Language bindings** | [Rust, Go, Python, Swift & WebAssembly](bindings/README.md) |
| **Benchmarks, math & formal proofs** | [Benchmark report](BENCHMARKS.md) · [Math overview](math.md) · [42 Lean 4 theorems](proofs/ocelot_bounds/README.md) |

Christopher A. Taylor · [PurrFEC](https://purrfec.com/) · [BSD-3-Clause](LICENSE) · [Patent grant](PATENTS.md)
