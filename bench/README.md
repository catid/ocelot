# How to reproduce an Ocelot measurement

Two peers each have a million eight-byte keys. There are 500 keys unique to each peer. Can you reproduce the **13,912 bytes** sent by the stream encoder and the **seven 1,408-byte frames** sent by one-way sync?

Start with the byte counts. They give you a way to check the workload and codec settings even on a machine with very different timings. The [benchmark report](../BENCHMARKS.md) explains the measurements.

[Build](#what-do-i-need-to-build) · [Stream](#how-do-i-reproduce-the-stream) · [Sync](#how-do-i-reproduce-one-way-sync) · [Page repair](#how-do-i-reproduce-one-way-page-repair) · [Other libraries](#how-do-i-build-the-comparisons) · [Charts](#how-do-i-check-the-results-and-redraw-the-charts)

## What do I need to build?

Run the examples in **one Bash session from the repository root**. The native setup uses CMake 3.22 or newer, C and C++20 compilers, threads, OpenSSL development headers and libraries, and Python 3. The stream workload tools use OpenSSL for file hashes.

```bash
out=$(mktemp -d)
cmake -S . -B "$out/build" -DCMAKE_BUILD_TYPE=Release \
  -DOCELOT_BUILD_TESTS=OFF -DOCELOT_ENABLE_PGO=OFF \
  -DOCELOT_BUILD_BENCH=ON -DOCELOT_BUILD_SYNC_SHOOTOUT=ON
cmake --build "$out/build" --parallel 4 \
  --target ocelot-bench-ocelot bench_ocelot_sync
c++ -O3 -DNDEBUG -std=c++20 -Ibench/common \
  bench/datasets/gen_workload.cpp -lcrypto -o "$out/ocelot-gen-workload"
```

Both benchmark programs append to `--output`. Use fresh paths for independent runs. The examples keep builds, generated data and results in the temporary directory.

## How do I reproduce the stream?

The generator's `--trial 1001` selects the input data. The adapter's `--trial 64` labels a particular test of that input. Using 64 in both places would change the keys.

```bash
"$out/ocelot-gen-workload" --out "$out/1001.bin" \
  --profile profile_c_mempool --distribution uniform --trial 1001 \
  --n 1000000 --d 1000 --key-bytes 8 --churn-ops 20000

"$out/build/ocelot-bench-ocelot" --workload "$out/1001.bin" \
  --profile profile_c_mempool --mode pair3_aes --threads 1 \
  --warmup 1 --repetitions 5 --trial 64 --run-id local \
  --output "$out/stream.jsonl"
python3 -B bench/scripts/validate_results.py "$out/stream.jsonl"
```

Look for a SHA-256 starting with `04923e597a5e`, `verification` equal to `exact_match`, 13,912 bytes from A to B and eight reply bytes. There is one JSON object per timed repetition. The separate update timers cover 10,000 inserts and 10,000 deletes on A after the solve.

### Which input should I use?

These are the nine synthetic datasets in [the stream results](../results/ocelot_shootout_9980x.jsonl). Use the values below as `--trial`, `--profile`, `--distribution`, `--n`, `--d`, `--key-bytes` and `--churn-ops`. Keep the generator's default split between peers.

| Trial | Profile | Distribution | N | d | Key B | Ops | SHA-256 prefix |
| ---: | --- | --- | ---: | ---: | ---: | ---: | --- |
| 1001 | `profile_c_mempool` | `uniform` | 1000000 | 1000 | 8 | 20000 | `04923e597a5e` |
| 1002 | `profile_b_nostr` | `uniform` | 1000000 | 1000 | 32 | 0 | `e07e59abeb2c` |
| 1003 | `profile_a_erlay` | `uniform` | 210 | 16 | 4 | 0 | `b34b2ed4e90e` |
| 1004 | `profile_a_erlay` | `uniform` | 4096 | 64 | 4 | 0 | `707020135c43` |
| 1005 | `profile_b_nostr` | `recent_tail` | 100000 | 1000 | 32 | 0 | `86294dbd7aa6` |
| 1006 | `profile_b_nostr` | `10_hist_holes` | 100000 | 1000 | 32 | 0 | `1fb07db3521e` |
| 1007 | `profile_b_nostr` | `uniform` | 100000 | 1000 | 32 | 0 | `724c07127b01` |
| 1008 | `profile_c_mempool` | `churn` | 250000 | 2000 | 8 | 2000 | `14fbf76cf257` |
| 1009 | `profile_d_crdt` | `10_writer_bursts` | 100000 | 500 | 32 | 0 | `0bc27b9af35e` |

The [generator](datasets/gen_workload.cpp) assigns timestamps and shuffles the two lists separately. `recent_tail` favors the newest 1% of the timeline. `10_hist_holes` puts differences in ten five-minute windows, and `10_writer_bursts` uses ten recent bursts.

<details>
<summary>What is in a workload file?</summary>

[The file format](common/workload.h) uses little-endian integers and a 64-byte header. The [seed functions](common/splitmix64.h) derive deterministic streams for the generator.

| Offset | Bytes | Contents |
| ---: | ---: | --- |
| 0 | 8 | ASCII `OCELOT01` |
| 8 | 2 + 1 + 1 | Format number 1, distribution ID, key width K |
| 12 | 4 | Flags for zero keys and 30-bit keys |
| 16 | 8 | Derived seed |
| 24 | 8 + 8 | A and B record counts |
| 40 | 8 + 8 | True difference count, update count |
| 56 | 8 | Reserved |

A's records come first, then B's. Each contains an eight-byte timestamp and K key bytes. Each optional update then uses 18 + K bytes for logical time (8), endpoint (1), operation (1), timestamp (8) and key (K).

The stream adapter uses just the keys for reconciliation. It applies the alternating insert/delete sequence to the encoder independently of the endpoint byte.

</details>

### What does a stream mode select?

| `--mode` | [Adapter](adapters/bench_adapter_ocelot.cpp) behavior |
| --- | --- |
| `pair3_aes` | Packed counts, automatic schedule, AES-128-MMO |
| `pair3_sip` | Same layout with SipHash-2-4-128 |
| `pair3_20b_aes` | 24-bit tags on four- and eight-byte keys, regular packed layout otherwise |
| `pair3_pkt0_aes`, `pair3_pkt0_sip` | Request PinSketch on four- and eight-byte keys. The adapter retains decoder keys for B of at most 16,384 entries in these cases. |
| `pair3_beta120_aes`, `pair3_beta162_aes`, `pair3_harmonic_aes` | Select a specific skip schedule |
| `pair3_prefix_aes` | Size one frame using the true difference count |

Append a tier such as `@scalar` or `@avx2` to test a specific [implementation](../simd_details.md). `--threads 8` parallelizes the sender build. The receiver still builds its local stream table on one thread.

<details>
<summary>When does the adapter send more cells?</summary>

The progressive modes build 2,048 cells, or 512 if neither input exceeds 512 keys. They send 16 cells first, then batches of eight for four-byte keys or 16 for wider keys. The receiver polls after each frame.

If it runs out of cells, the adapter quadruples capacity, rebuilds and replays the saved frames locally. It charges eight bytes for an extension and eight on successful completion beyond the anchor.

The fixed prefix starts with `max(16, ceil(0.74 · max(1, d)) + 12)` cells. After failure it doubles capacity and changes the session. Both strategies allow up to six attempts, including the first.

</details>

## How do I reproduce one-way sync?

[The sync program](sync/bench_ocelot_sync.cpp) generates its own inputs. This run fixes capacity at 100,000 differences, even though the test contains only 1,000.

```bash
"$out/build/bench_ocelot_sync" --n 1000000 --only-d 1000 \
  --key-bytes 8 --max-diff 100000 --mtu 1408 --threads 8 --reps 5 \
  --output "$out/sync.jsonl"
python3 -B bench/scripts/validate_sync_results.py "$out/sync.jsonl"
```

Expect **one** sync JSON record with separate medians for encoding, local preparation and decoding. Seven frames carry 9,728 payload bytes in 9,856 transmitted bytes. `blind_geom16` bases retry decisions on bytes received.

| To change | Option |
| --- | --- |
| Which gaps to try | Omit `--only-d` for the full 26-point list, or use `--quick` for 0, 10, 100, 1,000, 10,000 and 100,000. The blind schedule skips points above capacity. |
| Local membership | Default borrows sorted keys. `--owned` builds an index. `--stateless` carries orientation information on the wire. |
| Direction | `--remote-pct 50` splits differences evenly, rounding half up on A's side. |
| Format | `--key-bytes` 8, 16 or 32, `--mtu` 96–8,192, optional `--g24` |
| Parallelism | The executable accepts `--threads` 1–64. The [validator](scripts/validate_sync_results.py) accepts 1–8 and checks the decoder memory limit in that range. |
| CPU | `--isa 0` selects automatically. Other values are [`ocelot_isa_t`](../include/ocelot.h) numbers. |

<details>
<summary>How do I reproduce the full 194-configuration sync grid?</summary>

This requires an x86 host supporting every tier through `OCELOT_ISA_AVX512_GFNI_VAES`. The grid uses G12 and the default blind schedule. Leave `--oracle-schedule` off since that option uses the actual gap.

```bash
(
  set -e
  grid=$(mktemp "$out/grid.XXXXXXXX")
  run_sync_case() {
    "$out/build/bench_ocelot_sync" --n 1000000 --max-diff 100000 \
      --mtu 1408 --reps 5 --output "$grid" "$@"
  }
  for width in 8 32; do
    run_sync_case --key-bytes "$width" --threads 8 --isa 6
    run_sync_case --key-bytes "$width" --threads 8 --isa 6 --stateless
    for isa in 1 2 3 4 5 6; do
      run_sync_case --key-bytes "$width" --threads 1 --quick --isa "$isa"
    done
    run_sync_case --key-bytes "$width" --threads 1 --quick --isa 6 --stateless
  done
  run_sync_case --key-bytes 8 --threads 1 --quick --isa 6 --owned
  python3 -B bench/scripts/validate_sync_results.py --require-pub-grid "$grid"
  printf 'Results in %s\n' "$grid"
)
```

Use an idle machine for timings and pin each run to the appropriate physical cores. Keep the CPU model, affinity, compiler, flags, repetition counts and Git revision alongside your results. The JSONL files alone do not encode all of these settings.

</details>

## How do I reproduce one-way page repair?

[The page-repair driver](page/bench_ocelot_page_repair.cpp) links directly against `libocelot_static.a` without OpenSSL. Pin it to a single physical core on each target machine (`--append` merges a second host into the same CSV).

```bash
c++ -O3 -DNDEBUG -std=c++20 -Wall -Wextra -Werror -Iinclude \
  bench/page/bench_ocelot_page_repair.cpp "$out/build/libocelot_static.a" \
  -pthread -o "$out/bench_ocelot_page_repair"
"$out/bench_ocelot_page_repair" --host zen5_9980x \
  --cpu "AMD Ryzen Threadripper 9980X" --output "$out/page_repair.csv"
```

Expect 15 rows per host across 4, 8 and 16 KiB pages and `t = 0, 1, 2, 4, 8` corrupted sub-blocks per page, with a correction budget of one for clean pages and `t` for the others. Keep the default eight warm-up batches to obtain first-trial FNV-1a wire digests matching [`results/ocelot_page_repair.csv`](../results/ocelot_page_repair.csv).

## How do I build the comparisons?

The [lock file](competitors.lock) pins nine upstream repositories. The [build script](scripts/fetch_and_build_competitors.sh) also builds Ocelot, the `fixed_iblt` and `sorted_exchange` controls, and the generator. The [self-check](scripts/run_self_check.py) exercises all twelve adapters.

The script uses Git, Python 3.11 or newer, Ninja, Make, CMake, a C++20 toolchain, OpenSSL, Go and Rust with Cargo. It fetches dependencies and targets the build host, including `GOAMD64=v4` for Go. Use a suitable x86-64 host.

The default working directory is `/tmp/ocelot_competitors`. Choose a **fresh directory** with `OCELOT_COMPETITORS_DIR` because the script forces vendor checkouts to the pinned commits.

```bash
(
  set -e
  OCELOT_COMPETITORS_DIR=$(mktemp -d)
  export OCELOT_COMPETITORS_DIR
  export BUILD="$OCELOT_COMPETITORS_DIR/build"
  export OCELOT_BUILD_JOBS=8
  bash bench/scripts/fetch_and_build_competitors.sh
  python3 -B bench/scripts/run_self_check.py
)
```

`BUILD` supplies the path used by the native Ocelot step. The self-check uses small workloads and checks each result's workload hash. For a comparison of specific runs, match the full hash, key representation, sizing assumptions and thread count.

## How do I check the results and redraw the charts?

Use Python with NumPy and Matplotlib. The protocol chart reads both set datasets. The page chart reads the separate CSV. These commands keep the generated PNGs separate from the published files.

```bash
stream=results/ocelot_shootout_9980x.jsonl
sync=results/ocelot_sync_9980x.jsonl
page=results/ocelot_page_repair.csv
charts=$(mktemp -d)
python3 -B bench/scripts/validate_results.py "$stream"
python3 -B bench/scripts/validate_sync_results.py --self-test --require-pub-grid "$sync"
python3 -B -W error::UserWarning bench/scripts/plot_ocelot_benchmarks.py \
  --input "$stream" --sync-input "$sync" --out-dir "$charts"
python3 -B -W error::UserWarning bench/scripts/plot_sync_benchmarks.py \
  "$sync" --out-png "$charts/ocelot_sync_rateless.png"
python3 -B -W error::UserWarning bench/scripts/plot_benchmarks.py \
  --self-test --page-csv "$page" --out-png "$charts/ocelot_page_repair.png"
printf 'Charts in %s\n' "$charts"
```

Inspect the axes, legends and labels on all seven images. The [report](../BENCHMARKS.md) identifies which numbers are measured, derived or modeled.
