# Ocelot Language Bindings (`bindings/{rust,go,python}/`)

Self-contained bindings for **`catid/ocelot` (`OCELOT_1.0 + OCELOT_2.0`, exact `51/51` C99 ABI exports: `31 @@OCELOT_1.0 + 20 @@OCELOT_2.0`)** with **zero** Rust/Go/Python manifests in the repository root and strict per-TU baseline ISA isolation (`-fno-exceptions -fno-rtti -fno-lto`, `-mno-mmx -mno-sse -mno-sse2 ...` on core/scalar TUs, automatic optional detection of `src/kernels/ocelot_kernels_*.cpp` SIMD TUs).

## Rust (`bindings/rust/`)

Zero external crates.io dependencies (`ocelot-sys` + safe `ocelot` crate + `p2p_reconcile` demo):

```bash
cd bindings/rust
cargo clippy --all-targets -- -D warnings
cargo test --release
cargo run --release --example p2p_reconcile
```

## Go (`bindings/go/`)

CGo wrapper with `64`-byte-aligned native arenas and pthread lock-free MT ingestion:

```bash
cd bindings/go
./build_native.sh
go vet ./...
go test -race -v ./...
GOEXPERIMENT=cgocheck2 go test -v ./...
go run ./cmd/demo
```

## Python (`bindings/python/`)

Self-contained `setuptools` shared extension (`-fvisibility=hidden -Wl,--version-script=cmake/ocelot.map`, exact `51/51` `@@OCELOT_1.0 + @@OCELOT_2.0` exports) + `ctypes` safe wrapper:

```bash
cd bindings/python
python3 setup.py build_ext --inplace
pytest -v
python3 demo.py
```
