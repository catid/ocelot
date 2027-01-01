# <img src="docs/logo.svg" alt="Ocelot logo" width="64" height="64" align="absmiddle">&nbsp; Ocelot

*Part of the [PurrFEC](https://purrfec.com) collection of public-domain coding theory releases.*

Two servers each have a million IDs. Each has 500 that the other lacks. How much data does one server need to send for the other to find all 1,000 differences?

With eight-byte IDs a full list would take 8 MB. In the [one-way benchmark](BENCHMARKS.md), **seven frames totaling 9,856 bytes** were enough. The receiver learned both which IDs to add and which to remove.

Ocelot is a C++20 library with a C99 API for reconciling sets, key-value maps, signed counts and database pages. Your application supplies the two snapshots and transports the frames. Ocelot computes the changes.

[Quick Start](#quick-start) · [Integration guide](docs/USAGE.md) · [Bindings](bindings/README.md) · [How it works](codec_details.md) · [SIMD](simd_details.md) · [Benchmarks](BENCHMARKS.md)

![Matching items cancel as B compares A's sketch with its own](docs/charts/ocelot_sync_demo.gif)

## How can a small sketch describe a million keys?

Both peers make the same kind of summary, called a **sketch**. Subtract the receiver's sketch from the sender's and every shared item cancels. Only the differences remain in the equations.

Suppose a bucket holds `1, 5` on A and just `1` on B. XOR cancels the two copies of `1`, leaving `1 ⊕ 5 ⊕ 1 = 5`.

B can now remove 5 from the other buckets it visited. That may expose another key. This is **peeling**.

Ocelot can even separate two keys in one bucket using the XOR of their cubes. [Work through a real 90-byte frame by hand](codec_details.md), including the case where the counts match but the keys differ.

## Which API fits my data?

| You have | Start with | What the receiver gets |
| --- | --- | --- |
| A snapshot of 8-, 16- or 32-byte IDs | `ocelot_sync_*` | Both difference lists from an ordered, one-way stream |
| A changing set of 4-, 8-, 16- or 32-byte IDs | `ocelot_stream_*` | Both lists from numbered cells. The sender can update individual keys between snapshots. |
| A map with those same four key widths | `ocelot_kv_*` | Inserts, deletes and mutations. Inline values fit up to 512 bytes. Larger variable values need a separate fetch. |
| A signed count per key | `ocelot_kv_*` in multiset mode | The signed change in each count, including even changes |
| 4, 8 or 16 KiB pages | `ocelot_page_*` | A request and patch, or one-way repairs with a list of pages to fetch |

For tiny gaps on four- or eight-byte keys, **PinSketch** can recover up to 32 nonzero keys from the difference. With this option the default 16-cell anchor costs 640 bytes. A receiver that retains its local keys can tell directly which keys to add or remove. A stateless receiver may need more cells to determine direction.

For larger snapshots, one-way sync sends short locators first and solves for the remaining key bytes using the recovered addresses. It supports up to 100,000 differences. Use the set stream for larger limits or when frames can arrive out of order.

**Rateless** means you can extend the stream without knowing the exact gap up front. For one-way sync the sender chooses a transmission budget. Each receiver stops as soon as it verifies its own result. Both sides still choose a capacity and provide memory for it.

Both peers process their input, even when it all cancels. For unrelated sets a direct list can be cheaper.

## Quick Start

Build from the repository root with CMake 3.22 or newer, a C99 compiler and a C++20 compiler. The default top-level build includes two C demos.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
./build/reconcile_demo
./build/sync_rateless_demo
ctest --test-dir build --output-on-failure
```

### Can I see the actual keys?

Save this as `diff.cpp`. It sends two cells for A = {1, 2, 5} and B = {1, 3}. Each ID occupies eight bytes with only the first byte set.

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
    cfg.session_id[0] = 1;  // Fixed for this local example.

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

On Linux with the build above, run

```bash
c++ -std=c++20 -Iinclude diff.cpp build/libocelot_static.a -pthread -o diff
./diff
```

You should see `Add 2 and 5, remove 3 (90 bytes)`. Two cells suffice for this input. For an unknown gap, [handle progress and send further frames](docs/USAGE.md) until the receiver verifies the answer or reaches a limit.

The C++ `create` helpers allocate the handles. For caller-owned memory, use the planning and initialization APIs shown in the [C stream](examples/reconcile_demo.c) and [C sync](examples/sync_rateless_demo.c) examples. The core uses preallocated workspaces during reconciliation.

Use fresh session settings and authenticated transport between machines. Ocelot checks the proposed changes against the sketch. Your application decides which peer to trust and when to apply changes.

## What did the benchmarks measure?

Both peers held a million keys with 500 unique to each. On the Threadripper 9980X, the stream benchmark used eight workers to build A and one to build B. The sync benchmark used eight workers on both sides.

| Key | Measurement | Stream | Sync |
| --- | --- | ---: | ---: |
| 8 B | **A → B** | **13,912 B** | **9,856 B** |
| | Sender | 2.19 ms | 8.97 ms |
| | B setup | 17.21 ms | 6.36 ms |
| | Decode | 0.22 ms | 3.95 ms |
| 32 B | **A → B** | **44,988 B** | **35,200 B** |
| | Sender | 4.15 ms | 11.99 ms |
| | B setup | 32.56 ms | 8.39 ms |
| | Decode | 0.33 ms | 6.46 ms |

Times are medians. The stream sender and decode rows measure setup and polling, excluding frame writes and reads. Sync includes those operations and borrows a presorted local array.

The stream harness also counts an eight-byte reply outside the table.

![Wire bytes and CPU time for set reconciliation on uniform inputs](docs/charts/ocelot_wire_efficiency.png)

![One-way sync wire cost and eight-thread decoding across different gap sizes](docs/charts/ocelot_sync_rateless.png)

The first chart omits B's setup and includes several stream profiles. The second plots sync payload efficiency without frame headers. [See the exact byte counts, timing definitions and raw records](BENCHMARKS.md).

## Where should I go next?

| I want to… | Read |
| --- | --- |
| Size buffers, choose local storage or use a worker pool | [Usage](docs/USAGE.md) · [C API](include/ocelot.h) · [C++ API](include/ocelot/ocelot.hpp) |
| Use Rust, Go, Python, Swift or WebAssembly | [Bindings and build commands](bindings/README.md) |
| Follow the algorithms on paper | [Scalar codec guide](codec_details.md) · [Five-minute math overview](math.md) |
| Understand vectorization, layout and dispatch | [SIMD guide](simd_details.md) · [Wire and kernel reference](code_math.md) |
| Check the reasoning | [Derivations](math_details.md) · [42 audited Lean statements](proofs/ocelot_bounds/README.md) · [Research references](docs/math/04-lean4-theorems-isa-and-references.md) |
| Reproduce a measurement | [Results](BENCHMARKS.md) · [Benchmark tools](bench/README.md) |

[Technical paper](docs/papers/03_algebraic_rateless_set_reconciliation.pdf) · [LaTeX](docs/papers/03_algebraic_rateless_set_reconciliation.tex) · [TDCommons](https://www.tdcommons.org/dpubs_series/14270) · [Zenodo](https://doi.org/10.5281/zenodo.25497765) · [Delta Addendum](https://doi.org/10.5281/zenodo.25765389) ([TDCommons #14576](https://www.tdcommons.org/dpubs_series/14576))

BSD-3-Clause © 2026 Christopher A. Taylor. See [LICENSE](LICENSE) and [PATENTS.md](PATENTS.md).
