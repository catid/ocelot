# Ocelot Language Bindings (`bindings/{rust,go,python}/`)

Self-contained repository-local bindings for **`catid/ocelot` (`50/50` `OCELOT_1.0` C99 ABI exports across `ocelot_stream_*` and `ocelot_sync_*`, `15` kernel dispatch slots)** with **zero** Rust/Go/Python manifests in the repository root and strict per-TU baseline ISA isolation (`-fno-exceptions -fno-rtti -fno-lto -fstack-usage -Werror`, `-mno-outline-atomics` across all non-Apple ARM64 TUs, `-mno-mmx -mno-sse -mno-sse2 ...` on core/scalar TUs, and automatic per-TU SIMD compilation of `src/kernels/ocelot_kernels_*.cpp` and `src/kernels/ocelot_sync_ssse3.cpp`).

## Shared Binding Architecture & Zero-Allocation Contract

All three bindings expose both engines with identical session validation, bit-for-bit wire compatibility (verified against the 28-vector 4-language `OCSY 1.0` KAT corpus in `tests/vectors/ocsy_4lang_kats.txt`), fail-closed multi-thread pool creation (`OCELOT_CAPACITY` if any requested worker fails to spawn), and zero-allocation steady-state hot paths:

1. **Interactive / Streaming Coded-Cell Engine (`StreamConfig`, `StreamEncoder`, `StreamDecoder`, `StreamPlan`):**
   - Orthogonal typed configuration (`key_bytes`, `cell_kind`, `count_width`, `schedule`, `prf`, `isa`, `flags`), 1-RTT `Packet-0` (`PinSketch` algebraic fastpath + rateless peeling cells), `20 B` continuation headers with 64-bit session tags, dynamic `add_key` / `remove_key` live deltas, unified `poll()` progress (`NeedInput` / `MoreWork` / `Verified`), zero-copy `diff_view()` / `extract_diff_into()`, and optional bound multi-threaded execution (`1..64` workers via `ocelot_exec_t`).
2. **One-Way Rateless Sync Engine (`SyncConfig`, `SyncEncoder`, `SyncDecoder`, `SyncPlan`, `SyncWireHeader`):**
   - Unidirectional ordered contiguous-prefix `OCSY 1.0` framing (`frame_seq = 0, 1, 2, ...`, `mtu_bytes` in `[96, 8192]`, `0` normalized to `1408 B`) over `8 B`, `16 B`, and `32 B` keys (`head_moments` = `12` default Gold G12 or `24` dense G24) with **`max_diff`-free HKDF-SHA-256 session derivation**.
   - **Hardened session-key defaults:** Callers construct authenticated sessions with a non-zero `session_id[16]` and `32 B` channel exporter (`SyncConfig::authenticated` in Rust, `NewSyncConfigAuthenticated` in Go, `SyncConfig.authenticated` in Python), or explicitly opt into unauthenticated public session keys (`SyncConfig::public` / `NewSyncConfigPublic` / `SyncConfig.public`, setting `OCELOT_SYNC_FLAG_PUBLIC_SESSION`, which provides accidental-corruption detection only and no adversarial precomputation resistance).
   - **Decoupled orientation & receiver storage:**
     - **Owned local index (`Orientation::MemberIndex`, `Storage::OwnedIndex`, `max_keys > 0`):** Receiver stores a 32-shard SipHash-1-3 open-addressed hash table inside its pre-sized workspace (`ingest_local_batch`).
     - **Immutable sorted local view (`Orientation::MemberIndex`, `Storage::SortedView`):** Receiver omits internal key storage (`0 B` index RAM) and binds a caller-owned strictly ascending unsigned bytewise (`memcmp`) sorted unique slice once via `set_sorted_local` (enforced by Rust borrow lifetimes, Go `runtime.Pinner`, and Python PEP 3118 buffer pins until `reset` / `close`).
     - **Stateless mod-4 orientation (`Orientation::Mod4`, `Storage::None`):** Receiver resolves directional differences without retaining local keys (`s = 1` mod-4 counter plane).
   - **Steady-state zero-allocation contract:** Caller-owned pre-sized buffers (`emit_frame_into`, `diff_view`, `extract_diff_into`) and reusable multi-thread pools (`ThreadPool` in Rust, `MtScratch` in Go/Python, up to `64` workers using per-worker condition variables that wake strictly `num_threads - 1` auxiliary workers) perform **zero** steady-state native heap allocations, **zero** per-call thread creation, and **zero** speculative mutation of caller output slices prior to algebraic `DualVtc128` verification (`~2^-126` heuristic odd-forced two-lane collision scale; bind `exporter_32` over TLS 1.3 / QUIC / Noise / WireGuard on untrusted networks).

## Distribution & Standalone Packaging

- **Repository-local layout vs standalone registry publication:** Inside this repository, all three bindings compile the sibling C++ sources directly without duplicating `src/` or `include/` in git:
  1. **Go (`bindings/go/`):** Uses `module github.com/catid/ocelot/bindings/go`. Prior to standalone Go module publication, vendor `include/`, `src/`, and `cmake/ocelot.map` inside the module directory (updating `#cgo CFLAGS: -I${SRCDIR}/../../include` in `ocelot.go` to `-I${SRCDIR}/include` alongside `build_native.sh` source paths), and ship or build `./native/libocelot.a` prior to `go build` / `go test` because `go get` does not execute `./build_native.sh` automatically.
  2. **Rust (`bindings/rust/`):** In-repo `bindings/rust/ocelot-sys/build.rs` compiles directly from `CARGO_MANIFEST_DIR/../../..` (or links a prebuilt library via `OCELOT_LIB_DIR`). Prior to standalone `crates.io` publication, stage `include/` and `src/` into crate-local `bindings/rust/ocelot-sys/vendor/`, update `bindings/rust/ocelot-sys/build.rs` to check crate-local `./vendor` before falling back to `../../..`, and specify `version = "1.0.0"` alongside `path = "../ocelot-sys"` in `bindings/rust/ocelot/Cargo.toml`.
  3. **Python (`bindings/python/`):** Direct in-repo wheel builds (`pip wheel bindings/python`) compile directly against sibling `REPO_ROOT`. For standalone source distributions (`python3 -m build --sdist`), `bindings/python/setup.py` provides `SdistWithNative`, which copies `include/`, `src/`, and `cmake/ocelot.map` into `bindings/python/_ocelot_native/` inside the tarball so downstream isolated wheel builds compile outside a repository checkout.
- **CMake Integration:** C/C++ CMake projects use `find_package(ocelot 1.0 REQUIRED)` (or `1.0.0...<2.0.0`) under `SameMajorVersion`, linking `ocelot::ocelot` (static) or `ocelot::ocelot_shared` (`libocelot.so.1`, `SOVERSION 1`).

## Rust (`bindings/rust/`)

Zero external crates.io dependencies (`ocelot-sys` + safe `ocelot` crate exposing `StreamConfig` / `StreamEncoder` / `StreamDecoder`, `SyncConfig` / `SyncEncoder` / `SyncDecoder`, `ThreadPool`, `Progress`, `DiffView`, and `SyncWireHeader`, verified with `cargo clippy --all-targets -- -D warnings`, 4-language KAT parity, and `#[global_allocator]` `0`-allocation MT stream/sync tests):

```bash
cd bindings/rust
cargo test --release
cargo run --release --example p2p_reconcile
```

## Go (`bindings/go/`)

Static CGo build via `build_native.sh` (using a single packed C scratch allocation per handle, overflow-checked integer conversions, `runtime.Pinner` for `SetSortedLocal`, and per-worker condvars waking strictly active auxiliary workers; verified under `go vet` and `GOEXPERIMENT=cgocheck2 go test -race`, `0.00 allocs/run` in 4T stream & sync benchmarks):

```bash
cd bindings/go
./build_native.sh
GOEXPERIMENT=cgocheck2 go test -race -v ./...
go run ./cmd/demo
```

## Python (`bindings/python/`)

Self-contained wheel (`setup.py` builds both bundled `_libocelot.so` and the zero-copy GIL-releasing C extension `_py_mt` with `os.fork()` safety, PEP 3118 buffer pinning for `set_sorted_local`, zero-copy `SyncWireHeader.decode` capped at `8,192 B`, and runtime ABI struct-size checks immune to `python -O`; verified in isolated wheel venvs with `pytest` and `python -O -m pytest` plus `tracemalloc` zero-alloc steady-state assertions):

```bash
pip install bindings/python
pytest bindings/python/tests
python3 -O -m pytest bindings/python/tests
python3 -P bindings/python/demo.py
```
