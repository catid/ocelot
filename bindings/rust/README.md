# Ocelot for Rust

If your application has two sets of IDs and needs the keys unique to each, start with [the safe crate](ocelot/README.md). It owns the native workspaces and exposes the two difference lists as borrowed slices.

| Cargo package | How to use it in Rust |
| --- | --- |
| [`purrfec-ocelot`](ocelot/README.md) | Import `purrfec_ocelot` for typed configurations, handles, worker pools and results. |
| [`purrfec-ocelot-sys`](ocelot-sys/README.md) | Import `purrfec_ocelot_sys` for direct access to C functions, callbacks and caller-managed memory. |

## Can I try it without installing a system library?

Yes. Use Cargo and a C++20 compiler with a compatible archiver. From the repository root, run

```bash
cd bindings/rust
cargo run --release --example p2p_reconcile
```

The [example](ocelot/examples/p2p_reconcile.rs) runs three exchanges. It first finds six remote-only and four local-only keys in a 640-byte frame with PinSketch. It then adds 100 unique keys on each side and reconciles the larger gap with both a numbered stream and one-way sync.

### How do I use the checkout in another project?

From a Cargo project next to the `ocelot` checkout, run

```bash
cargo add --path ../ocelot/bindings/rust/ocelot
```

Cargo resolves the adjacent `ocelot-sys` dependency. Its [build script](ocelot-sys/build.rs) compiles the native sources without CMake. To use an existing native build, set `OCELOT_LIB_DIR` to the absolute path of the directory containing the compatible library.

## What do the tests cover?

Run these commands from `bindings/rust` with Clippy installed.

```bash
cargo test --workspace --release
cargo clippy --workspace --all-targets -- -D warnings
```

The [integration tests](ocelot/tests/integration.rs) exercise stream, sync, map, multiset and page operations. Sync shares [28 wire cases](../../tests/vectors/ocsy_4lang_kats.txt) with C++, Go and Python.

The [allocation test](ocelot/tests/zero_alloc_mt.rs) measures multithreaded stream and sync loops after setup. Creating workspaces, worker pools and owned outputs can allocate. Use the [buffer and view APIs](ocelot/README.md#what-can-i-reuse) when that distinction matters.

<details>
<summary>How do I check what goes into a source package?</summary>

In a clean checkout, run the following from `bindings/rust`. [The staging script](stage_csrc.sh) refreshes `ocelot-sys/_csrc` from the repository's `include` and `src` directories and copies the license into each crate.

```bash
./stage_csrc.sh
cargo package -p purrfec-ocelot-sys --list
cargo package -p purrfec-ocelot --list
```

Check the native headers and sources in the first list and the example in the second. When developing against the live tree after staging, set `OCELOT_SRC_DIR` to the repository root so the build uses your working sources.

</details>

[Other languages](../README.md) · [Wire layouts](../../code_math.md) · [Scalar algorithms](../../codec_details.md) · [CPU dispatch](../../simd_details.md)
