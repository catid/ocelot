# Ocelot Language Bindings

Self-contained bindings for **`catid/ocelot`** covering all `80` `OCELOT_2.0` / `OCELOT_2.1` C99 ABI exports across `ocelot_stream_*`, `ocelot_sync_*`, `ocelot_kv_*`, and `ocelot_page_*`, with strict per-TU SIMD isolation (`-fno-exceptions -fno-rtti -fno-lto`) and zero steady-state hot-path allocations.

## Shared Binding Architecture

All four language bindings (Rust, Go, Python, and WebAssembly) expose all four engines (`Stream`, `Sync`, `Kv`, and `Page`) with bit-for-bit wire compatibility (verified against the 28-vector 4-language `OCSY 1.0` KAT corpus in `tests/vectors/ocsy_4lang_kats.txt`), fail-closed worker-pool creation, and caller-owned workspace arenas:

1. **Interactive Coded-Cell Engine (`StreamConfig`, `StreamEncoder`, `StreamDecoder`, `StreamPlan`):**
   - Typed configuration (`key_bytes`, `count_width`, `schedule`, `prf`, `isa`, `flags`), 1-RTT `Packet-0` (`PinSketch` algebraic fastpath + rateless peeling cells), `20 B` session-tagged continuation headers, live `add_key` / `remove_key` updates, unified `poll()` progress (`NeedInput` / `MoreWork` / `Verified`), zero-copy/lock-safe `diff_view()` + `extract_diff_into()`, and optional bound multi-threaded execution (`1..64` workers via `ocelot_exec_t`).
2. **One-Way Rateless Sync Engine (`SyncConfig`, `SyncEncoder`, `SyncDecoder`, `SyncPlan`, `SyncWireHeader`):**
   - Unidirectional ordered contiguous-prefix `OCSY 1.0` framing (`mtu_bytes` in `[96, 8192]`, `0` normalized to `1408 B`) over `8 B`, `16 B`, and `32 B` keys (`head_moments` = `12` default Gold G12 or `24` dense G24) with HKDF-SHA-256 session derivation.
   - **Authenticated vs. public sessions:** Callers construct authenticated sessions with a non-zero `session_id[16]` and `32 B` channel exporter (`SyncConfig::authenticated` in Rust, `NewSyncConfigAuthenticated` in Go, `SyncConfig.authenticated` in Python), or explicitly opt into unauthenticated public session keys (`OCELOT_SYNC_FLAG_PUBLIC_SESSION`).
   - **Receiver storage modes:**
     - **Owned local index (`Orientation::MemberIndex`, `Storage::OwnedIndex`):** Open-addressed SipHash-1-3 table inside the pre-sized workspace (`ingest_local_batch`, parallel 32-shard insertion at `>= 2,048` keys).
     - **Immutable sorted view (`Orientation::MemberIndex`, `Storage::SortedView`):** Zero internal index RAM (`0 B`), binding an ascending bytewise-sorted unique slice via `set_sorted_local` (Rust `&'a [u8]` borrow lifetime, Python pinned immutable `bytes`, Go `runtime.Pinner`).
     - **Stateless mod-4 orientation (`Orientation::Mod4`, `Storage::None`):** Resolves directional differences without retaining local keys.

## Packaging & CMake Integration

- **In-tree native compilation:** Inside a repository checkout, `bindings/rust/ocelot-sys/build.rs`, `bindings/go/build_native.sh`, and `pip install bindings/python` compile the sibling C++ sources directly (`bindings/python/setup.py` also bundles `include/`, `src/`, and `cmake/ocelot.map` into standalone `sdist` tarballs via `SdistWithNative`).
- **CMake (`C` / `C++20`):** Downstream CMake projects use `find_package(ocelot 2.0 REQUIRED)` and link `ocelot::ocelot` (static) or `ocelot::ocelot_shared` (`libocelot.so.2`).

## Rust (`purrfec-ocelot` & `purrfec-ocelot-sys`)

Zero external dependencies (`purrfec-ocelot-sys` FFI builder + safe `purrfec-ocelot` crate imported as `ocelot`, verified with `cargo clippy --all-targets -- -D warnings`, 4-language KAT parity, and `#[global_allocator]` zero-allocation multi-thread tests):

```bash
cd bindings/rust
cargo test --release
cargo run --release --example p2p_reconcile
```

## Go (`bindings/go/`)

Static CGo build via `build_native.sh` (verified under `go vet` and `GOEXPERIMENT=cgocheck2 go test -race`, `0.00 allocs/run` in 4-thread stream and sync benchmarks):

```bash
cd bindings/go
./build_native.sh
GOEXPERIMENT=cgocheck2 go test -race -v ./...
go run ./cmd/demo
```

## Python (`purrfec-ocelot`)

Self-contained wheel (`pip install purrfec-ocelot` or `pip install bindings/python`, imported as `ocelot`) bundling `_libocelot.so` and the GIL-releasing `_py_mt` worker pool with `os.fork()` safety and C-contiguous PEP 3118 buffer pinning:

```bash
pip install bindings/python
pytest bindings/python/tests
python3 -O -m pytest bindings/python/tests
python3 -P bindings/python/demo.py
```

## WebAssembly (`bindings/wasm/`)

WebAssembly reactor modules (`ocelot_simd128.wasm` and `ocelot_scalar.wasm`, exporting all `80` `OCELOT_2.0` / `OCELOT_2.1` C99 symbols) with a TypeScript/ESM wrapper (`bindings/wasm/ocelot.mjs`, `bindings/wasm/ocelot.d.ts`) covering all four engines:

```bash
./scripts/build_wasm.sh build_wasm
node bindings/wasm/test_node.mjs build_wasm
```
