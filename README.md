# <img src="docs/logo.svg" alt="Ocelot logo" width="64" height="64" align="absmiddle">&nbsp; Ocelot

*Part of the [PurrFEC](https://purrfec.com) collection of public-domain coding theory releases.*

Two servers each hold a million eight-byte IDs, with 500 unique to each side. Sending a full ID list takes 8 MB; Ocelot's one-way sync reconciles all 1,000 differences in **9,856 bytes** with zero feedback packets — **3.39× fewer wire bytes and 323× faster** than streaming RIBLT ([benchmark details](BENCHMARKS.md)).

Ocelot is a zero-allocation C++20 library with a C99 API for reconciling sets, key-value maps, signed counts and 4–16 KiB database pages across x86-64, ARM64 and WebAssembly.

[Overview](https://purrfec.com/#ocelot) · [Why Ocelot?](#why-ocelot) · [Benchmarks](#benchmarks) · [Quick Start](#quick-start) · [Integration guide](docs/USAGE.md) · [Bindings](bindings/README.md) · [Math](math.md)

![Matching items cancel as B compares A's sketch with its own](docs/charts/ocelot_sync_demo.gif)

## Why Ocelot?

- **Smaller on the wire and orders of magnitude faster:** Reconciles 1,000 differences across 1,000,000 keys at **9.86 B/diff** one-way (`0` feedback packets) or **13.30–13.92 B/diff** streaming (`2.40 ms` on 8 Zen 5 cores), beating RIBLT, Minisketch doubling and Negentropy on bandwidth and CPU time.
- **Free to use and patent-free:** Licensed under [BSD-3-Clause](LICENSE) with an irrevocable royalty-free [patent grant and non-assertion pledge](PATENTS.md) backed by published defensive disclosures ([TDCommons #14270](https://www.tdcommons.org/dpubs_series/14270), [TDCommons #14576](https://www.tdcommons.org/dpubs_series/14576)).
- **Zero dependencies and zero hot-path allocations:** Integer-only finite-field core built with `-fno-exceptions -fno-rtti`, caller-owned preallocated workspaces, and freestanding zero-import WebAssembly modules.
- **Portable bit-exact SIMD and ready-to-use bindings:** Runtime-dispatched AVX-512 (+GFNI/VAES), AVX2 (+GFNI), SSSE3, ARMv8.0-A NEON (+PMULL/AES/SHA3 and opt-in SVE2), and WASM SIMD128 emit identical wire bytes across C99, C++20, [Rust, Go, Python, Swift and WebAssembly](bindings/README.md).
- **Four algebraic engines + 42 machine-checked proofs:** Covers live mutable sets, inline key-value maps, signed multisets and 4–16 KiB database sub-page repair, backed by [42 Lean 4 theorems](proofs/ocelot_bounds/README.md) with zero `sorry` axioms.

## Benchmarks

### Set reconciliation (`1,000,000` keys per peer, `1,000` differences)

![Wire bytes and CPU time for set reconciliation on uniform inputs](docs/charts/ocelot_wire_efficiency.png)

![One-way sync wire cost and eight-thread decoding across different gap sizes](docs/charts/ocelot_sync_rateless.png)

On an AMD Ryzen Threadripper 9980X, the stream run used 8 workers to build A and 1 on B; one-way sync used 8 workers on both sides with a borrowed sorted array. Full methodology, competitor versions and single-thread tables are in [BENCHMARKS.md](BENCHMARKS.md).

| Key width | Measurement | `ocelot_stream_*` (1 RTT) | `ocelot_sync_*` (0 feedback) |
| --- | --- | ---: | ---: |
| 8 B | **Wire A → B** | **13,912 B** (+8 B reply) | **9,856 B** (7 frames) |
| | Sender / B setup / Decode | 2.19 ms / 17.21 ms / 0.22 ms | 8.97 ms / 6.36 ms / 3.95 ms |
| 32 B | **Wire A → B** | **44,988 B** (+8 B reply) | **35,200 B** (25 frames) |
| | Sender / B setup / Decode | 4.15 ms / 32.56 ms / 0.33 ms | 11.99 ms / 8.39 ms / 6.46 ms |

### One-way 0-RTT database sub-page repair (`4`, `8` and `16 KiB` pages)

![Ocelot Page Repair](docs/charts/ocelot_page_repair.png)

Each page splits into 64 sub-blocks (`64`, `128` or `256 B`). In one-way 0-RTT mode (`ocelot_page_sync_apply`), the receiver peels changed pages from progressive sketch frames, repairs up to `t` corrupted sub-blocks per page over GF(256) (`0x11D`), and verifies a 128-bit whole-page digest on one CPU core.

| Page | Corrupted blocks (`t`) | Wire / page | Zen 5 1T (`µs/page` · rate) | Grace ARM64 1T (`µs/page` · rate) |
| --- | --- | ---: | ---: | ---: |
| 4 KiB | `0` (clean verify) | 175 B | 0.022 µs · 45.6M pages/s | 0.034 µs · 29.4M pages/s |
| | `1` / `4` / `8` | 308 / 980 / 1,876 B | 1.52 / 2.42 / 3.92 µs · 2.69 / 1.69 / 1.05 GB/s | 1.95 / 3.46 / 5.92 µs · 2.11 / 1.19 / 0.69 GB/s |
| 8 KiB | `0` (clean verify) | 303 B | 0.037 µs · 27.1M pages/s | 0.046 µs · 21.7M pages/s |
| | `1` / `4` / `8` | 532 / 1,876 / 3,668 B | 1.91 / 3.51 / 5.97 µs · 4.28 / 2.34 / 1.37 GB/s | 2.61 / 5.26 / 9.35 µs · 3.14 / 1.56 / 0.88 GB/s |
| 16 KiB | `0` (clean verify) | 559 B | 0.046 µs · 21.6M pages/s | 0.072 µs · 13.9M pages/s |
| | `1` / `4` / `8` | 980 / 3,668 / 7,252 B | 2.74 / 5.83 / 9.94 µs · 5.98 / 2.81 / 1.65 GB/s | 3.93 / 9.07 / 16.08 µs · 4.17 / 1.81 / 1.02 GB/s |

## How it works and which API fits

Both peers fold their items into a linear summary called a **sketch**. Subtracting the local sketch cancels every shared item, leaving only the differences to peel out of single-item buckets or separate via GF(2⁶⁴) cubic sums ([walk through a 90-byte frame by hand](codec_details.md)).

| You have | Start with | What the receiver gets |
| --- | --- | --- |
| A snapshot of 8-, 16- or 32-byte IDs | `ocelot_sync_*` | Both difference lists from an ordered, one-way stream (up to 100,000 differences, `< 16 MiB` 8T decoder RAM) |
| A changing set of 4-, 8-, 16- or 32-byte IDs | `ocelot_stream_*` | Both difference lists from unordered cells, with incremental sender inserts/deletes and optional 32-key **PinSketch** |
| A key-value map (`4–32 B` keys) | `ocelot_kv_*` | Inserts, deletes and mutations with inline values up to 512 B and verified 128-bit digests for oversize values |
| A signed count per key | `ocelot_kv_*` (multiset) | Exact signed multiplicity deltas, including even changes |
| 4, 8 or 16 KiB database pages | `ocelot_page_*` | 1-RTT tagged sparse patches with `0x11D` collision rescue, or 0-RTT one-way sub-page syndrome repairs |

## Quick Start

Build from the repository root with CMake 3.22 or newer, a C99 compiler and a C++20 compiler:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
./build/reconcile_demo
./build/sync_rateless_demo
ctest --test-dir build --output-on-failure
```

Save this minimal example as `diff.cpp` to reconcile A = {1, 2, 5} against B = {1, 3} in 90 wire bytes:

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

Compile and run against the static library:

```bash
c++ -std=c++20 -Iinclude diff.cpp build/libocelot_static.a -pthread -o diff
./diff
```

This prints `Add 2 and 5, remove 3 (90 bytes)`. For unknown gaps, caller-owned workspaces and authenticated sessions, see the [integration guide](docs/USAGE.md).

## Where should I go next?

| I want to… | Read |
| --- | --- |
| Size arenas, stream unknown gaps or attach a worker pool | [Integration guide](docs/USAGE.md) |
| Use Rust, Go, Python, Swift or WebAssembly | [Bindings and build commands](bindings/README.md) |
| Follow the algorithms on paper | [Scalar codec guide](codec_details.md) · [Five-minute math overview](math.md) |
| Understand vectorization, layout and dispatch | [SIMD guide](simd_details.md) · [Wire and kernel reference](code_math.md) |
| Check the formal derivations and bounds | [Derivations](math_details.md) · [42 audited Lean statements](proofs/ocelot_bounds/README.md) |
| Reproduce every chart and benchmark | [Benchmark report](BENCHMARKS.md) · [Reproduction guide](bench/README.md) |

[Technical paper](docs/papers/03_algebraic_rateless_set_reconciliation.pdf) · [TDCommons #14270](https://www.tdcommons.org/dpubs_series/14270) · [Zenodo](https://doi.org/10.5281/zenodo.25497765) · [Delta Addendum](https://doi.org/10.5281/zenodo.25765389) ([TDCommons #14576](https://www.tdcommons.org/dpubs_series/14576))

BSD-3-Clause © 2026 Christopher A. Taylor. See [LICENSE](LICENSE) and [PATENTS.md](PATENTS.md).
