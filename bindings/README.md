# Ocelot Language Bindings (`bindings/{rust,go,python}/`)

Self-contained repository-local bindings for **`catid/ocelot` (`OCELOT_1.0`, exact `59/59` `@@OCELOT_1.0` C99 ABI exports across `ocelot_stream_*` and `ocelot_sync_*`, `13` kernel dispatch slots)** with **zero** Rust/Go/Python manifests in the repository root and strict per-TU baseline ISA isolation (`-fno-exceptions -fno-rtti -fno-lto -fstack-usage -Werror`, `-mno-outline-atomics` across all non-Apple ARM64 TUs, `-mno-mmx -mno-sse -mno-sse2 ...` on core/scalar TUs, and automatic per-TU SIMD compilation of `src/kernels/ocelot_kernels_*.cpp`).

## Distribution & Standalone Packaging

- **Repository-local layout vs standalone registry publication:** Inside this repository, all three bindings compile the sibling C++ sources directly without duplicating `src/` or `include/` in git:
  1. **Go (`bindings/go/`):** Uses `module github.com/catid/ocelot/bindings/go`. Prior to standalone Go module publication, vendor `include/`, `src/`, and `cmake/ocelot.map` inside the module directory (updating `#cgo CFLAGS: -I${SRCDIR}/../../include` in `ocelot.go` to `-I${SRCDIR}/include` alongside `build_native.sh` source paths), and ship or build `./native/libocelot.a` prior to `go build` / `go test` because `go get` does not execute `./build_native.sh` automatically.
  2. **Rust (`bindings/rust/`):** In-repo `bindings/rust/ocelot-sys/build.rs` compiles directly from `CARGO_MANIFEST_DIR/../../..` (or links a prebuilt library via `OCELOT_LIB_DIR`). Prior to standalone `crates.io` publication, stage `include/` and `src/` into crate-local `bindings/rust/ocelot-sys/vendor/`, update `bindings/rust/ocelot-sys/build.rs` to check crate-local `./vendor` before falling back to `../../..`, and specify `version = "1.0.0"` alongside `path = "../ocelot-sys"` in `bindings/rust/ocelot/Cargo.toml`.
  3. **Python (`bindings/python/`):** Direct in-repo wheel builds (`pip wheel bindings/python`) compile directly against sibling `REPO_ROOT`. For standalone source distributions (`python3 -m build --sdist`), `bindings/python/setup.py` provides `SdistWithNative`, which copies `include/`, `src/`, and `cmake/ocelot.map` into `bindings/python/_ocelot_native/` inside the tarball so downstream isolated wheel builds compile outside a repository checkout.
- **CMake Integration:** C/C++ CMake projects use `find_package(ocelot 1.0 REQUIRED)` (or `1.0.0...<2.0.0`) under `SameMajorVersion`, linking `ocelot::ocelot` (static) or `ocelot::ocelot_shared` (`libocelot.so.1`, `SOVERSION 1`).

## Rust (`bindings/rust/`)

Zero external crates.io dependencies (`ocelot-sys` + safe `ocelot` crate exposing `StreamConfig` / `StreamEncoder` / `StreamDecoder` and `SyncConfig` / `SyncEncoder` / `SyncDecoder`):

```bash
cd bindings/rust
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release
cargo run --release --example p2p_reconcile
```

## Go (`bindings/go/`)

CGo wrapper with `64`-byte-aligned native arenas, operation-scoped `cgo.Handle` `LOOKUP32` callbacks with top-of-entry panic containment, OS-thread-aware reentry/close protection, and pthread lock-free multi-threaded ingestion:

```bash
cd bindings/go
./build_native.sh
go vet ./...
GOEXPERIMENT=cgocheck2 go test -race -count=1 -v ./...
go run ./cmd/demo
```

## Python (`bindings/python/`)

Self-contained `setuptools` shared extension (`-fvisibility=hidden -Wl,--version-script=cmake/ocelot.map`, exact `59/59` `@@OCELOT_1.0` exports) + C-level atomic two-phase `NativeArena` lifecycle + `ctypes` safe wrapper (`Stream*` and `Sync*`, compatible with `python3 -O`):

```bash
cd bindings/python
python3 setup.py build_ext --inplace
python3 -B -m pytest -v
python3 -B -O -m pytest -v
python3 -B demo.py
```
