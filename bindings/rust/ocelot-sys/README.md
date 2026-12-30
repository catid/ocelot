# Ocelot C bindings for Rust

Use `purrfec-ocelot-sys` when you need to supply native workspaces or callbacks directly. For Rust-owned handles, borrowed results and checked slices, start with [the safe crate](https://github.com/catid/ocelot/blob/main/bindings/rust/ocelot/README.md).

## How big is a frame?

The [raw declarations](https://github.com/catid/ocelot/blob/main/bindings/rust/ocelot-sys/src/lib.rs) mirror [`ocelot.h`](https://github.com/catid/ocelot/blob/main/include/ocelot.h). With the default eight-byte stream profile, a frame starting at cell zero with two cells needs **48 + 2 × 21 = 90 bytes**. You can ask the planner before allocating a workspace.

Add `purrfec-ocelot-sys` as a dependency. Cargo exposes the package as `purrfec_ocelot_sys`.

```rust
use purrfec_ocelot_sys as ffi;
use std::{mem::MaybeUninit, ptr};

fn main() {
    let cfg = ffi::ocelot_stream_config_t {
        key_bytes: 8,
        count_width: ffi::OCELOT_COUNT_PACKED8 as u8,
        schedule: ffi::OCELOT_SCHED_AUTO as u8,
        prf: ffi::OCELOT_PRF_AES128_MMO as u8,
        isa: ffi::OCELOT_ISA_AUTO as u8,
        flags: 0,
        max_keys: 8,
        max_cells: 16,
        max_diff: 8,
        peel_gate_x100: 0,
        session_id: [1; 16],
        exporter_32: ptr::null(),
        remote_commitment_32: ptr::null(),
    };
    let mut plan = MaybeUninit::uninit();
    let mut bytes = 0;
    // The planner writes a complete plan on success. All pointers stay live.
    unsafe {
        let status = ffi::ocelot_stream_plan(&cfg, 1, plan.as_mut_ptr());
        assert_eq!(status, ffi::OCELOT_OK);
        let plan = plan.assume_init();
        let status = ffi::ocelot_stream_frame_bytes(&plan, 0, 2, &mut bytes);
        assert_eq!(status, ffi::OCELOT_OK);
    }
    assert_eq!(bytes, 90);
}
```

The C layout and wire layout serve different purposes. Use [the serialization functions and frame sizes](https://github.com/catid/ocelot/blob/main/code_math.md) for transmitted bytes. Never send the backing bytes of a Rust structure.

## Who owns the memory?

For `*_init`, supply an allocation of the planned size with the requested alignment, currently 64 bytes. A `Vec<u8>` alone cannot guarantee this. Keep the allocation at a stable address for the handle's lifetime and reserve any worker scratch separately.

Check every status before reading outputs. A difference view borrows the decoder's workspace, so finish using it before reset, mutation or destruction. Keep callback contexts alive, complete worker tasks synchronously and keep panics inside Rust.

## Where does Cargo get the native library?

[`build.rs`](https://github.com/catid/ocelot/blob/main/bindings/rust/ocelot-sys/build.rs) uses these choices in order.

| Setting or location | Behavior |
| --- | --- |
| `OCELOT_LIB_DIR` | Skip compilation. Prefer `libocelot_static.a`, then `libocelot.a` or `ocelot.lib`, otherwise request dynamic linking with `ocelot`. |
| `OCELOT_SRC_DIR` with `include/ocelot.h` | Compile from that source root. |
| `_csrc`, then `native` beside `build.rs` | Use the first tree containing the public header. |
| Repository checkout | Compile the root `src` files using the root `include` directory. |

The source build uses a C++20 compiler and an archiver. It compiles each CPU implementation with [its own instruction flags](https://github.com/catid/ocelot/blob/main/simd_details.md).

For native builds, `CXX` and `AR` select the tools. Target-specific variables such as `CXX_aarch64_unknown_linux_gnu` and `AR_aarch64_unknown_linux_gnu` take precedence.

A dynamic build also needs the library on the runtime loader's search path. Use the same ABI as the declarations, including both commitment functions. The [ELF symbol map](https://github.com/catid/ocelot/blob/main/cmake/ocelot.map) assigns 78 functions to `OCELOT_2.0` and those two to `OCELOT_2.1`.

[Workspace tests and packaging](https://github.com/catid/ocelot/blob/main/bindings/rust/README.md) · [C API guide](https://github.com/catid/ocelot/blob/main/docs/USAGE.md)
