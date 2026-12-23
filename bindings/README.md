# Ocelot Language Bindings (`bindings/{rust,go,python,wasm}/`)

Self-contained repository-local bindings for **`catid/ocelot` (`78/78` `OCELOT_2.0` C99 ABI exports across `ocelot_stream_*`, `ocelot_sync_*`, `ocelot_kv_*`, and `ocelot_page_*`, `19` kernel dispatch slots)** with **zero** Rust/Go/Python manifests in the repository root and strict per-TU baseline ISA isolation (`-fno-exceptions -fno-rtti -fno-lto -fstack-usage -Werror`, `-mno-outline-atomics` across all non-Apple ARM64 TUs, `-mno-mmx -mno-sse -mno-sse2 ...` on core/scalar TUs, and automatic per-TU SIMD compilation of `src/kernels/ocelot_kernels_*.cpp` and `src/kernels/ocelot_sync_ssse3.cpp`).

## Shared Binding Architecture & Zero-Allocation Contract

All four bindings (Rust, Go, Python, and WebAssembly) expose all four `OCELOT_2.0` engines (`Stream`, `Sync`, `Kv`, and `Page`) with identical session validation, bit-for-bit wire compatibility (verified against the 28-vector 4-language `OCSY 1.0` KAT corpus in `tests/vectors/ocsy_4lang_kats.txt`), fail-closed multi-thread pool creation (`OCELOT_CAPACITY` if any requested worker fails to spawn), and zero-allocation steady-state hot paths:

1. **Interactive / Streaming Coded-Cell Engine (`StreamConfig`, `StreamEncoder`, `StreamDecoder`, `StreamPlan`):**
   - Orthogonal typed configuration (`key_bytes`, `count_width`, `schedule`, `prf`, `isa`, `flags`), 1-RTT `Packet-0` (`PinSketch` algebraic fastpath + rateless peeling cells), `20 B` continuation headers with 64-bit session tags, dynamic `add_key` / `remove_key` live deltas, unified `poll()` progress (`NeedInput` / `MoreWork` / `Verified`), borrowed `diff_view()` (Rust) / scoped `WithDiffView()` (Go) / lock-safe `bytes` `diff_view()` (Python) plus pre-allocated `extract_diff_into()`, and optional bound multi-threaded execution (`1..64` workers via `ocelot_exec_t`).
2. **One-Way Rateless Sync Engine (`SyncConfig`, `SyncEncoder`, `SyncDecoder`, `SyncPlan`, `SyncWireHeader`):**
   - Unidirectional ordered contiguous-prefix `OCSY 1.0` framing (`frame_seq = 0, 1, 2, ...`, `mtu_bytes` in `[96, 8192]`, `0` normalized to `1408 B`) over `8 B`, `16 B`, and `32 B` keys (`head_moments` = `12` default Gold G12 or `24` dense G24) with **`max_diff`-free HKDF-SHA-256 session derivation**.
   - **Hardened session-key defaults:** Callers construct authenticated sessions with a non-zero `session_id[16]` and `32 B` channel exporter (`SyncConfig::authenticated` in Rust, `NewSyncConfigAuthenticated` in Go, `SyncConfig.authenticated` in Python), or explicitly opt into unauthenticated public session keys (`SyncConfig::public_session` / `NewSyncConfigPublic` / `SyncConfig.public`, setting `OCELOT_SYNC_FLAG_PUBLIC_SESSION`, which provides accidental-corruption detection only and no adversarial precomputation resistance).
   - **Decoupled orientation & receiver storage:**
     - **Owned local index (`Orientation::MemberIndex`, `Storage::OwnedIndex`, `max_keys > 0`):** Receiver stores a SipHash-1-3 open-addressed hash table inside its pre-sized workspace (`ingest_local_batch`; switches to 32-shard layout at `>= 16,384` slots and parallel MT 32-shard insertion at `>= 2,048` keys).
     - **Immutable sorted local view (`Orientation::MemberIndex`, `Storage::SortedView`):** Receiver omits internal key storage (`0 B` index RAM) and binds a caller-owned strictly ascending unsigned bytewise (`memcmp`) sorted unique slice once via `set_sorted_local` (Rust enforces immutability via `&'a [u8]` borrow lifetimes; Python requires immutable `bytes` pinned via PEP 3118 until `reset` / `close`; Go pins the backing array via `runtime.Pinner` and requires callers not to mutate the slice until `Reset` / `Close`).
     - **Stateless mod-4 orientation (`Orientation::Mod4`, `Storage::None`):** Receiver resolves directional differences without retaining local keys (`s = 1` mod-4 counter plane).
   - **Steady-state zero-allocation & concurrency contract:** Caller-owned pre-sized buffers (`emit_frame_into`, `extract_diff_into`, Rust borrowed `diff_view()`, Go scoped `WithDiffView()`) and reusable serialized multi-thread pools (`ThreadPool` in Rust/Go with refcounted leases in Go, `MtScratch` in Go/Python, up to `64` workers using per-worker condition variables that wake strictly `num_threads - 1` auxiliary workers; Python requires C-contiguous buffers with zero strided `malloc` fallback and returns lock-safe immutable `bytes` snapshots from `diff_view()`) perform **zero** steady-state native heap allocations on pre-allocated hot paths, **zero** per-call thread creation, and **zero** speculative mutation of caller output slices prior to algebraic `DualVtc128` verification (`~2^-126` idealized two-lane collision scale for fixed, hash-independent, equal-parity discrepancies with at least one odd-multiplicity key coefficient; bind `exporter_32` over TLS 1.3 / QUIC / Noise / WireGuard on untrusted networks).

## Distribution & Standalone Packaging

- **Repository-local layout vs standalone registry publication:** Inside this repository, all three bindings compile the sibling C++ sources directly without duplicating `src/` or `include/` in git:
  1. **Go (`bindings/go/`):** Uses `module github.com/catid/ocelot/bindings/go`. Prior to standalone Go module publication, vendor `include/`, `src/`, and `cmake/ocelot.map` inside the module directory (updating `#cgo CFLAGS: -I${SRCDIR}/../../include` in `ocelot.go` to `-I${SRCDIR}/include` alongside `build_native.sh` source paths), and ship or build `./native/libocelot.a` prior to `go build` / `go test` because `go get` does not execute `./build_native.sh` automatically.
  2. **Rust (`bindings/rust/`):** In-repo `bindings/rust/ocelot-sys/build.rs` compiles directly from `CARGO_MANIFEST_DIR/../../..` (or links a prebuilt library via `OCELOT_LIB_DIR`). Prior to standalone `crates.io` publication, stage `include/` and `src/` into crate-local `bindings/rust/ocelot-sys/vendor/`, update `bindings/rust/ocelot-sys/build.rs` to check crate-local `./vendor` before falling back to `../../..`, and specify `version = "2.0.0"` alongside `path = "../ocelot-sys"` in `bindings/rust/ocelot/Cargo.toml`.
  3. **Python (`bindings/python/`):** Direct in-repo wheel builds (`pip wheel bindings/python`) compile directly against sibling `REPO_ROOT`. For standalone source distributions (`python3 -m build --sdist`), `bindings/python/setup.py` provides `SdistWithNative`, which copies `include/`, `src/`, and `cmake/ocelot.map` into `bindings/python/_ocelot_native/` inside the tarball so downstream isolated wheel builds compile outside a repository checkout.
- **CMake Integration:** C/C++ CMake projects use `find_package(ocelot 2.0 REQUIRED)` (or `2.0.0...<3.0.0`) under `SameMajorVersion`, linking `ocelot::ocelot` (static) or `ocelot::ocelot_shared` (`libocelot.so.2`, `SOVERSION 2`).

## Rust (`bindings/rust/`)

Zero external crates.io dependencies (`ocelot-sys` + safe `ocelot` crate exposing `StreamConfig` / `StreamEncoder` / `StreamDecoder`, `SyncConfig` / `SyncEncoder` / `SyncDecoder`, `ThreadPool`, `Progress`, `DiffView`, and `SyncWireHeader`, verified with `cargo clippy --all-targets -- -D warnings`, 4-language KAT parity, and `#[global_allocator]` `0`-allocation MT stream/sync tests):

```bash
cd bindings/rust
cargo test --release
cargo run --release --example p2p_reconcile
```

## Go (`bindings/go/`)

Static CGo build via `build_native.sh` (using refcounted C pool/scratch leases, scoped lock-held `WithDiffView`, overflow-checked integer and `ISA` conversions, `runtime.Pinner` for `SetSortedLocal`, and serialized per-worker condvars waking strictly active auxiliary workers; verified under `go vet` and `GOEXPERIMENT=cgocheck2 go test -race`, `0.00 allocs/run` in 4T stream & sync benchmarks):

```bash
cd bindings/go
./build_native.sh
GOEXPERIMENT=cgocheck2 go test -race -v ./...
go run ./cmd/demo
```

## Python (`bindings/python/`)

Self-contained wheel (`setup.py` builds both bundled `_libocelot.so` and the GIL-releasing C extension `_py_mt` with `os.fork()` safety, strict C-contiguous zero-`malloc` PEP 3118 buffer pinning requiring immutable `bytes` in `set_sorted_local`, lock-safe `bytes` snapshots in `diff_view()`, zero native payload-buffer allocation in `extract_diff_into()` (returning a small Python count tuple), per-worker condvars waking strictly `num_threads - 1` workers, `SyncWireHeader.decode` capped at `8,192 B`, and runtime ABI struct-size checks immune to `python -O`; verified in isolated wheel venvs with `pytest` and `python -O -m pytest` plus `tracemalloc` steady-state `< 4,096 B` peak-growth assertions):

```bash
pip install bindings/python
pytest bindings/python/tests
python3 -O -m pytest bindings/python/tests
python3 -P bindings/python/demo.py
```

### WebAssembly SIMD128 (`bindings/wasm/`)

Freestanding WebAssembly reactor build (`scripts/build_wasm.sh` -> `ocelot_simd128.wasm` + `ocelot_scalar.wasm`, exact `78/78` `OCELOT_2.0` C99 ABI exports + `malloc`/`free`/`memory`, `--stack-first` stack guard, single WebCrypto-compatible `wasi_snapshot_preview1.random_get` import) with a zero-copy ESM/TypeScript SDK (`bindings/wasm/ocelot.mjs`, `bindings/wasm/ocelot.d.ts`) covering `ocelot_stream_*`, `ocelot_sync_*`, `ocelot_kv_*`, and `ocelot_page_*`:

```bash
./scripts/build_wasm.sh build_wasm
node bindings/wasm/test_node.mjs build_wasm
```
