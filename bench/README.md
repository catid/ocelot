# Ocelot Competitor & Rateless Synchronization Benchmark Harness (`bench/`)

Reproducible, native, zero-FFI benchmark harness pinning **9 live 2026 OSS set-reconciliation implementations** by immutable 40-hex Git SHA plus **2 suite-owned C++20 controls** (`fixed_iblt`, `sorted_exchange`).

## Zero Third-Party Pollution Policy

All external competitor repositories, build trees, compiled executables, and generated `.bin` workloads live strictly outside the `catid/ocelot` Git tree inside `$OCELOT_COMPETITORS_DIR` (default: `/tmp/ocelot_competitors`). Only source adapters, `competitors.lock`, common headers/schema, workload generator, and scripts are tracked under `bench/`.

## Pinned Competitors (`bench/competitors.lock`)

| ID | Upstream Repository | Exact 40-Hex Commit | Language | License | Modes |
|---|---|---|---|---|---|
| `minisketch` | `bitcoin-core/minisketch` | `d44dca4e3f64a8db6335e444fdbb6da2d15a028b` | C++11/C99 | MIT | `oracle`, `bip330_ext`, `doubling` |
| `bulksketch` | `Bulk-trade/bulksketch` | `e17aa97fcedd657e9244c1dd8bbebe53348a03d6` | Rust | MIT | `bucket16_oracle`, `bucket16_fixed`, `single_oracle` |
| `xyz_sketch` | `djwj233/XYZ-Sketch` | `0a963d6af435d996aab7d824eb51fb1def7e19e1` | C++17 | MIT | `circular_ell6`, `doubling` |
| `self_sizing` | `whitewum/self-sizing` | `8224a813e3253f82c38954f6d3afb51184e9d47f` | Go | MIT | `self_sizing` (`M1=512 -> M2=ceil(1.824*d_hat)`) |
| `riblt_go` | `yangl1996/riblt` | `4afa6bc06cb2237d9ea273a51d97a7e05b3f573b` | Go | MIT | `streaming`, `sketch` |
| `riblet` | `hoytech/riblet` (`golpe` @ `111d13f...`) | `bfdb52a4727a8fdfcb59ce2e03d2118e73a329a2` | C++20 | MIT | `streaming`, `fixed_prefix`, `riblt0` |
| `negentropy` | `hoytech/negentropy` | `fe0bb8ad4d636776e2e16c4f2369c4eae47f1b34` | C++17 | MIT | `btree_mem`, `vector_unsorted` |
| `riblt_rust` | `samWighton/rateless_iblt` | `e71c26b48bbc8eac917e24b63d0c11f5cd076681` | Rust | MIT | `progressive_prefix` (batched-32), `block` |
| `riblt_rust_stream` | `ngerakines/riblt-rs` | `d0737aeeac0f705ea0f26ebf7421a8b9f307b7d0` | Rust | MIT | `streaming`, `checked_sketch` |
| `fixed_iblt` | Suite control (3-partition SplitMix64) | `suite-owned` | C++20 | MIT | `oracle_135`, `oracle_150`, `oracle_200`, `doubling` |
| `sorted_exchange` | Suite control (`B = 8 + K * N_A`) | `suite-owned` | C++20 | MIT | `cold_bulk`, `maintained_index` |

## Build & Self-Check

```bash
# 1. Clone, verify all 9 exact 40-hex SHAs, and build all 12 executables into $OCELOT_COMPETITORS_DIR
OCELOT_COMPETITORS_DIR=/tmp/ocelot_competitors OCELOT_BUILD_JOBS=8 \
  bench/scripts/fetch_and_build_competitors.sh

# 2. Generate canonical OCELOT01 binary streams for Profiles A-D and verify all 9+2 adapters
OCELOT_COMPETITORS_DIR=/tmp/ocelot_competitors \
  python3 bench/scripts/run_self_check.py
```

## Canonical Workload Format & Profiles

`ocelot-gen-workload` verifies all 5 `SplitMix64(0)` golden vectors on startup, derives deterministic domain-tagged streams (`"ocelot-audit-v1"`, master seed `0x6a09e667f3bcc909`), and writes the canonical 64-byte little-endian `OCELOT01` binary format shared across C++, Go, and Rust executables:

- **Profile A (`profile_a_erlay`):** Bitcoin Erlay (`N=210..4096`, `4 B` 32-bit salted short `wtxid` & `8 B` hybrid, uniform).
- **Profile B (`profile_b_nostr`):** Nostr NIP-77 (`N=10^4..10^6`, `32 B` event IDs, all 4 distributions: `recent_tail`, `10_hist_holes`, `uniform`, `one_sided`).
- **Profile C (`profile_c_mempool`):** P2P Mempool & Gossip (`N=250,000`, `8 B` salted / `32 B` native, sliding-window insert/delete `churn` stream).
- **Profile D (`profile_d_crdt`):** Local-First CRDT & Edge (`N=100,000`, `32 B` ChangeHash, `bimodal` unknown-`d` prior and `10_writer_bursts`).

## Verified Upstream Reproducibility Findings

1. **`hoytech/riblet` `src/ParseUtils.h:88` UB:** Upstream `getUint32LE` binds a `std::string_view` to a temporary `std::string` returned by `getBytes(encoded, 4)`. Without patching upstream vendor code, `adapters/riblet/main.cpp` reads `RIBLT0` 32-bit lengths safely in-memory via `safe_u32_le` while keeping byte-for-byte `RIBLT0` format compatibility.
2. **`ngerakines/riblt-rs` `src/sketch.rs` index-0 skip:** Upstream `Sketch::add_hashed_symbol` calls `mapping.next_index()` before updating `symbols[idx]`, leaving cell `0` unused (`d=1, m=1` fails while `m >= 2` succeeds at +1 cell overhead). Preserved faithfully in `checked_sketch` mode without modifying upstream.
3. **`whitewum/self-sizing` `internal/plain` module scope:** Upstream exposes `Plain IBLT` under `internal/plain`; `fetch_and_build_competitors.sh` builds the Go adapter inside an isolated staging copy under `$OCELOT_COMPETITORS_DIR/build/go_self_sizing` using `-mod=vendor`, leaving `$OCELOT_COMPETITORS_DIR/vendor/self_sizing` clean.
4. **Native field widths:** `minisketch` (`32`/`64`-bit), `bulksketch` (`64`-bit), and `xyz_sketch` (`30`-bit `GF(2^30)`) project wider keys via keyed `SipHash-2-4` with exact reverse-lookup + collision checks over `A union B` and explicitly record `short_id_bits` alongside `key_bytes`.

## Rateless Synchronization Benchmark (`bench/sync/bench_ocelot_sync.cpp`)

Build with `-DOCELOT_BUILD_SYNC_SHOOTOUT=ON` to measure `ocelot_sync_*` (`OCSY` 1.0) across the difference grid (`d = 0 .. 100,000`), key widths (`8 B`, `16 B`, `32 B`), worker counts (`1 .. 8`), and orientation modes (`stateful_borrowed`, `stateful_owned`, `stateless`) using a declared workload-independent capacity (`--max-diff`, default `100000`) and receiver-observable `blind_geom16` retry scheduling:

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DOCELOT_BUILD_SYNC_SHOOTOUT=ON
cmake --build build --target bench_ocelot_sync -j
./build/bench_ocelot_sync --n 1000000 --max-diff 100000 --key-bytes 8 --threads 8 --output /tmp/ocelot_sync.jsonl
python3 -B bench/scripts/validate_sync_results.py --self-test /tmp/ocelot_sync.jsonl
```

Every `ocelot_sync_v1` JSONL record reports configured `max_diff`, `schedule_policy`, transmitted datagram bytes, consumed payload bytes, final-frame padding bits, and separated memory budgets (`dec_engine_bytes`, `dec_index_bytes`, `enc_workspace_bytes`, `enc_mt_scratch_bytes`, and `dec_mt_scratch_bytes`).
