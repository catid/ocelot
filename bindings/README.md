# Ocelot Language Bindings (`bindings/{rust,go,python}/`)

Self-contained repository-local bindings for **`catid/ocelot` (`OCELOT_1.0 + OCELOT_2.0`, exact `59/59` C99 ABI exports: `31 @@OCELOT_1.0 + 28 @@OCELOT_2.0`, `13` kernel dispatch slots)** with **zero** Rust/Go/Python manifests in the repository root and strict per-TU baseline ISA isolation (`-fno-exceptions -fno-rtti -fno-lto -fstack-usage -Werror`, `-mno-outline-atomics` across all non-Apple ARM64 TUs, `-mno-mmx -mno-sse -mno-sse2 ...` on core/scalar TUs, automatic per-TU SIMD compilation of `src/kernels/ocelot_kernels_*.cpp`).

## Distribution, Standalone Registry Packaging & CMake Migration

- **Repository-local layout vs standalone registry publication:** Inside this repository, all three bindings compile the sibling C++ sources directly without duplicating `src/` or `include/` in git. Publishing any binding to an external package registry requires the following target-specific packaging steps:
  1. **Go (`bindings/go/`):** Update `bindings/go/go.mod` from `module github.com/catid/ocelot/bindings/go` to a `/v2` semantic import path (`module github.com/catid/ocelot/bindings/go/v2`) for `v2.x.y` tags, vendor `include/`, `src/`, and `cmake/ocelot.map` inside the Go module directory (updating `#cgo CFLAGS: -I${SRCDIR}/../../include` in `ocelot.go` to `-I${SRCDIR}/include` alongside `build_native.sh` source paths), and ship or build `./native/libocelot.a` prior to `go build` / `go test` because `go get` does not execute `./build_native.sh` automatically.
  2. **Rust (`bindings/rust/`):** In-repo `bindings/rust/ocelot-sys/build.rs` compiles directly from `CARGO_MANIFEST_DIR/../../..` (or links a prebuilt library via `OCELOT_LIB_DIR`). Prior to standalone `crates.io` publication, stage `include/` and `src/` into crate-local `bindings/rust/ocelot-sys/vendor/`, update `bindings/rust/ocelot-sys/build.rs` to check crate-local `./vendor` before falling back to `../../..`, and update `bindings/rust/ocelot/Cargo.toml` to specify `version = "2.0.0"` alongside `path = "../ocelot-sys"`.
  3. **Python (`bindings/python/`):** Direct in-repo wheel builds (`pip wheel bindings/python` / `python3 -m build --wheel`) compile directly against sibling `REPO_ROOT` without staging `_ocelot_native/`. For standalone source distributions (`python3 -m build --sdist`), `bindings/python/setup.py` provides `SdistWithNative` (`sdist`), which temporarily copies `include/`, `src/`, and `cmake/ocelot.map` into `bindings/python/_ocelot_native/` (`BUNDLED_ROOT`) inside the tarball and removes the staging directory afterward so downstream isolated wheel builds from that `sdist` (`pip wheel dist/*.tar.gz` inside an isolated `dist/` directory) compile outside a repository checkout.
- **CMake & Shared-Library Migration:** CMake package configs (`ocelotConfigVersion.cmake`) use `SameMajorVersion` (`2.x`), so C/C++ CMake projects targeting v2 (or upgrading from `1.x` CMake configs) use `find_package(ocelot 2.0 REQUIRED)` (or version range `2.0.0...<3.0.0`). At the ELF binary level, `libocelot.so.1` (`SOVERSION 1`) preserves all `31` `OCELOT_1.0` symbols unchanged (`OCELOT_2.0` inherits from `OCELOT_1.0` in `cmake/ocelot.map`), so precompiled `OCELOT_1.0` binaries run unmodified against `libocelot.so.1`.

## Rust (`bindings/rust/`)

Zero external crates.io dependencies (`ocelot-sys` + safe `ocelot` crate + `p2p_reconcile` demo):

```bash
cd bindings/rust
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release
cargo run --release --example p2p_reconcile
```

## Go (`bindings/go/`)

CGo wrapper with `64`-byte-aligned native arenas, operation-scoped `cgo.Handle` `T5C` lookup trampolines with top-of-entry panic containment, OS-thread-aware reentry/close protection, and pthread lock-free MT ingestion:

```bash
cd bindings/go
./build_native.sh
go vet ./...
GOEXPERIMENT=cgocheck2 go test -race -count=1 -v ./...
go run ./cmd/demo
```

## Python (`bindings/python/`)

Self-contained `setuptools` shared extension (`-fvisibility=hidden -Wl,--version-script=cmake/ocelot.map`, exact `59/59` `@@OCELOT_1.0 + @@OCELOT_2.0` exports) + C-level atomic two-phase `NativeArena` lifecycle + `ctypes` safe wrapper (compatible with `python3 -O`):

```bash
cd bindings/python
python3 setup.py build_ext --inplace
python3 -m pytest -v
python3 -B -O -m pytest -v
python3 demo.py
```
