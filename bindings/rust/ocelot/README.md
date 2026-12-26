# `purrfec-ocelot` & `purrfec-ocelot-sys` — Safe Rust Bindings for Ocelot (`OCELOT_2.0` / `OCELOT_2.1`)

Safe, zero-allocation Rust bindings (`v2.1.0`, `80`-symbol `OCELOT_2.0` / `OCELOT_2.1` ABI) for [Ocelot](https://github.com/catid/ocelot) SIMD hybrid rateless set reconciliation, key-value map/multiset reconciliation (`ocelot_kv_*`), and page-level database/SQLite synchronization (`ocelot_page_*`).

## Quick Start

```toml
[dependencies]
purrfec-ocelot = "2.1"
```

```rust,no_run
use purrfec_ocelot::{api_version, KvConfig, PageConfig};
```

## Highlights

- **Self-contained zero-CMake build:** Compiles bundled C++20 sources with strict per-TU SIMD isolation (`SSSE3`, `AVX2`, `AVX2+GFNI`, `AVX-512`, `AVX-512+GFNI+VAES`, `NEON`, `NEON+PMULL`, `WASM SIMD128`), or links a prebuilt library via `OCELOT_LIB_DIR`.
- **Zero steady-state heap allocations:** Pre-sized reusable scratch arenas across set, key-value, and page reconciliation engines.
