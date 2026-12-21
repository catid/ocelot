# Ocelot Language Bindings (`bindings/{rust,go,python}/`)

Self-contained repository-local bindings for **`catid/ocelot` (`61/61` C99 ABI exports across `ocelot_stream_*` and `ocelot_sync_*`, `15` kernel dispatch slots)** with **zero** Rust/Go/Python manifests in the repository root and strict per-TU baseline ISA isolation (`-fno-exceptions -fno-rtti -fno-lto -fstack-usage -Werror`, `-mno-outline-atomics` across all non-Apple ARM64 TUs, `-mno-mmx -mno-sse -mno-sse2 ...` on core/scalar TUs, and automatic per-TU SIMD compilation of `src/kernels/ocelot_kernels_*.cpp` and `src/kernels/ocelot_sync_ssse3.cpp`).

## Shared Binding Architecture & Zero-Allocation Contract

All three bindings expose both engines with identical session validation, bit-for-bit wire compatibility, and zero-allocation steady-state hot paths:

1. **Interactive / Streaming Peeling IBLT (`StreamConfig`, `StreamEncoder`, `StreamDecoder`, plus `MtScratch` in Rust/Go or `StreamMtScratch` in Python):**
   - 1-RTT `Packet-0` (`PinSketch` algebraic fastpath + rateless peeling cells), dynamic `add_key` / `remove_key` live deltas, and multi-threaded ingestion.
2. **One-Way Rateless Reconciliation (`SyncConfig`, `SyncEncoder`, `SyncDecoder`, `SyncMtScratch`, `SyncWireHeader`):**
   - Single-flight rateless `OCSY` 1.0 framing (`mtu_bytes` in `[96, 8192]`, default `1408 B`) over `8 B`, `16 B`, and `32 B` keys (`SyncProfile::Gold` in Rust, `SyncProfileGold` in Go, `SyncProfile.GOLD` in Python; optional `G24` flag for dense regimes).
   - **Three local membership modes:**
     - **Owned local index (`max_keys > 0`, default flags):** Receiver stores an open-addressed local hash index inside its pre-sized workspace (`decode()` / `decode_mt()` take no external slice).
     - **Borrowed sorted slice (`max_keys > 0` with `BORROW_SORTED`):** Receiver omits internal key storage and borrows the caller's strictly sorted unique local key buffer during `decode(sorted_local)` / `decode_mt(..., sorted_local)`.
     - **Stateless mod-4 orientation (`max_keys == 0`):** Receiver resolves directional differences without retaining local keys (`s = 1` mod-4 counter plane).
   - **Steady-state zero-allocation contract:** Caller-owned pre-sized buffers (`emit_frame_into`, `extract_diff_into`) and reusable `SyncMtScratch` (`1..8` threads) perform **zero** steady-state native heap allocations, **zero** per-call thread creation, and **zero** speculative mutation of caller output slices prior to algebraic `DualVtc128` reconciliation verification (`DualVtc128` is an accidental/algebraic consistency verifier, not a cryptographic MAC; bind `channel_exporter` over TLS 1.3 / QUIC / Noise / WireGuard on untrusted networks).

## Distribution & Standalone Packaging

- **Repository-local layout vs standalone registry publication:** Inside this repository, all three bindings compile the sibling C++ sources directly without duplicating `src/` or `include/` in git:
  1. **Go (`bindings/go/`):** Uses `module github.com/catid/ocelot/bindings/go`. Prior to standalone Go module publication, vendor `include/`, `src/`, and `cmake/ocelot.map` inside the module directory (updating `#cgo CFLAGS: -I${SRCDIR}/../../include` in `ocelot.go` to `-I${SRCDIR}/include` alongside `build_native.sh` source paths), and ship or build `./native/libocelot.a` prior to `go build` / `go test` because `go get` does not execute `./build_native.sh` automatically.
  2. **Rust (`bindings/rust/`):** In-repo `bindings/rust/ocelot-sys/build.rs` compiles directly from `CARGO_MANIFEST_DIR/../../..` (or links a prebuilt library via `OCELOT_LIB_DIR`). Prior to standalone `crates.io` publication, stage `include/` and `src/` into crate-local `bindings/rust/ocelot-sys/vendor/`, update `bindings/rust/ocelot-sys/build.rs` to check crate-local `./vendor` before falling back to `../../..`, and specify `version = "1.0.0"` alongside `path = "../ocelot-sys"` in `bindings/rust/ocelot/Cargo.toml`.
  3. **Python (`bindings/python/`):** Direct in-repo wheel builds (`pip wheel bindings/python`) compile directly against sibling `REPO_ROOT`. For standalone source distributions (`python3 -m build --sdist`), `bindings/python/setup.py` provides `SdistWithNative`, which copies `include/`, `src/`, and `cmake/ocelot.map` into `bindings/python/_ocelot_native/` inside the tarball so downstream isolated wheel builds compile outside a repository checkout.
- **CMake Integration:** C/C++ CMake projects use `find_package(ocelot 1.0 REQUIRED)` (or `1.0.0...<2.0.0`) under `SameMajorVersion`, linking `ocelot::ocelot` (static) or `ocelot::ocelot_shared` (`libocelot.so.1`, `SOVERSION 1`).

## Rust (`bindings/rust/`)

Zero external crates.io dependencies (`ocelot-sys` + safe `ocelot` crate exposing `StreamConfig` / `StreamEncoder` / `StreamDecoder` / `MtScratch` and `SyncConfig` / `SyncEncoder` / `SyncDecoder` / `SyncMtScratch`, verified `0` hot-path heap allocations under a global counting allocator):

```bash
cd bindings/rust
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release
cargo run --release --example p2p_reconcile
```

## Go (`bindings/go/`)

CGo wrapper with `64`-byte-aligned native arenas, persistent pthread worker pools (`MtScratch` / `SyncMtScratch`), caller-slice `EmitFrameInto` & `ExtractDiffInto` (`0.0 allocs/op` verified by `testing.AllocsPerRun`), and `GOEXPERIMENT=cgocheck2 -race` safety:

```bash
cd bindings/go
./build_native.sh
go vet ./...
GOEXPERIMENT=cgocheck2 go test -race -count=1 -v ./...
go run ./cmd/demo
```

## Python (`bindings/python/`)

Self-contained `setuptools` shared extension (`-fvisibility=hidden -Wl,--version-script=cmake/ocelot.map`, exact `61/61` C99 exports) + C-level fork-safe `NativeArena` / `NativeScratch` (`ocelot._py_mt`, `0 B` `tracemalloc` PEP 3118 `METH_FASTCALL` hot paths, compatible with `python3 -O`):

```bash
cd bindings/python
python3 setup.py build_ext --inplace
python3 -B -m pytest -v
python3 -B -O -m pytest -v
python3 -B demo.py
```
