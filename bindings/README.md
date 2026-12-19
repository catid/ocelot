# Ocelot Language Bindings (`bindings/{rust,go,python}/`)

Self-contained repository-local bindings for **`catid/ocelot` (`OCELOT_1.0 + OCELOT_2.0`, exact `51/51` C99 ABI exports: `31 @@OCELOT_1.0 + 20 @@OCELOT_2.0`, `13` kernel dispatch slots)** with **zero** Rust/Go/Python manifests in the repository root and strict per-TU baseline ISA isolation (`-fno-exceptions -fno-rtti -fno-lto -fstack-usage -Werror`, `-mno-mmx -mno-sse -mno-sse2 ...` on core/scalar TUs, automatic per-TU SIMD compilation of `src/kernels/ocelot_kernels_*.cpp`).

## Distribution & Package Migration Notes

- **Repository-local layout:** `bindings/rust/ocelot` depends on `../ocelot-sys` (which compiles `../../src` from the repository checkout), and `bindings/go` (`module github.com/catid/ocelot/bindings/go`) links `./native/libocelot.a` built by `./build_native.sh`. For standalone registry publication, vendor `include/` + `src/` + `cmake/ocelot.map` into the package root first (as `bindings/python/setup.py` does automatically for `sdist`/wheel builds).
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

CGo wrapper with `64`-byte-aligned native arenas, operation-scoped `cgo.Handle` `T5C` lookup trampolines with panic containment, and pthread lock-free MT ingestion:

```bash
cd bindings/go
./build_native.sh
go vet ./...
GOEXPERIMENT=cgocheck2 go test -race -count=1 -v ./...
go run ./cmd/demo
```

## Python (`bindings/python/`)

Self-contained `setuptools` shared extension (`-fvisibility=hidden -Wl,--version-script=cmake/ocelot.map`, exact `51/51` `@@OCELOT_1.0 + @@OCELOT_2.0` exports) + `ctypes` safe wrapper (compatible with `python3 -O`):

```bash
cd bindings/python
python3 setup.py build_ext --inplace
python3 -m pytest -v
python3 -B -O -m pytest -v
python3 demo.py
```
