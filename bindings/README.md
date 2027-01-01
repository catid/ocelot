# Using Ocelot from other languages

Suppose a decoder has found two IDs to add and one to remove. Can you keep those bytes after you reset the decoder? **It depends on which result you requested.**

| Language | How to keep both lists |
| --- | --- |
| [Rust](rust/README.md) | `diff_view()` borrows the decoder. Use `extract_diff()` or `extract_diff_into` to copy. |
| [Go](#how-do-i-use-go) | `WithDiffView` lends slices during a callback. Use `ExtractDiff` or `ExtractDiffInto` for a copy. |
| [Python](python/README.md) | Keep the result of `diff_view()`. It already contains immutable `bytes`. To reuse buffers, use `extract_diff_into`. |
| [JavaScript and TypeScript](#how-do-i-use-webassembly) | `diffView()` refers to WebAssembly memory. Call `.slice()` on each `bytes` view while it is valid. |
| [Swift and native apps](#how-do-i-link-a-mobile-app) | C views borrow the workspace. Call the matching `*_decoder_extract_diff` before reusing it. |

The bindings share the [wire formats](../code_math.md). Their constructors, memory ownership and thread options differ. The [C integration guide](../docs/USAGE.md) covers limits, error handling and session setup.

## Which API should I use?

| Input | Start here | What to send |
| --- | --- | --- |
| Changing set | `StreamEncoder`, `StreamDecoder` | An anchor starting at cell zero, then more numbered cells as needed |
| One-way snapshot | `SyncEncoder`, `SyncDecoder` | A contiguous sequence of frames beginning with frame zero |
| Map or signed multiset | `KvEncoder`, `KvDecoder` | Numbered cells. Oversize values require a separate fetch. |
| Database pages | `PageSync` | A replica sketch and primary patch, or a one-way sketch from the primary |

The table uses the native wrapper class names. In JavaScript use the corresponding factory, such as `createKvEncoder`. Swift imports the [C header](../include/ocelot.h).

Use the same fixed key width, encoding and wire options on both peers. The small examples use a constant session for reproducibility. Live sessions should use a fresh 16-byte ID and a shared 32-byte exporter from an authenticated channel.

### Where do I start with Rust or Python?

- **Rust.** From `bindings/rust`, run `cargo run --release --example p2p_reconcile`. The [safe crate](rust/ocelot/README.md) imports as `purrfec_ocelot` and the [raw crate](rust/ocelot-sys/README.md) exposes C layouts and calls.
- **Python.** From the repository root in a virtual environment, run `python3 -m pip install ./bindings/python`, then `python3 -I bindings/python/demo.py`. The [Python guide](python/README.md) shows how to pack keys and inspect a mutation.

Both wrappers offer parallel stream and sync constructors. Their high-level KV and page handles use one thread. Allocating handles, preparing inputs and requesting owned results can all allocate even when a native computation reuses its workspace.

## How do I use Go?

The [Go module](go/go.mod) uses Go 1.21 or newer and cgo. Build the native archive from a full checkout with Bash, C and C++20 compilers and `ar`. From the repository root, run

```bash
cd bindings/go
./build_native.sh
CGO_ENABLED=1 go run ./cmd/demo
CGO_ENABLED=1 go vet ./...
CGO_ENABLED=1 GOEXPERIMENT=cgocheck2 go test -race ./...
```

The race test needs a target with race detector support.

[The build script](go/build_native.sh) creates `bindings/go/native/libocelot.a`. The [cgo directives](go/ocelot.go) refer to this file and the checkout's `include` directory. Rebuild the archive after native changes.

For an external application using a sibling checkout, run these commands in its Go module after building the archive.

```bash
go mod edit -replace github.com/catid/ocelot/bindings/go=../ocelot/bindings/go
go get github.com/catid/ocelot/bindings/go
```

<details>
<summary>How do I send the same two cells as the C++ Quick Start?</summary>

Save this as `main.go` in the application and run `CGO_ENABLED=1 go run .`. The example encodes each small integer in the first byte of an eight-byte key.

```go
package main

import (
    "fmt"
    "log"

    "github.com/catid/ocelot/bindings/go"
)

func reconcile() error {
    cfg := ocelot.NewStreamConfig(8, 8, 16, 8)
    cfg.SessionID[0] = 1
    enc, err := ocelot.NewStreamEncoder(cfg)
    if err != nil {
        return err
    }
    defer enc.Close()
    dec, err := ocelot.NewStreamDecoder(cfg)
    if err != nil {
        return err
    }
    defer dec.Close()

    a, b := make([]byte, 24), make([]byte, 16)
    a[0], a[8], a[16] = 1, 2, 5
    b[0], b[8] = 1, 3
    if err := enc.IngestBatch(a); err != nil {
        return err
    }
    if err := dec.IngestLocalBatch(b); err != nil {
        return err
    }
    frame, err := enc.EmitCells(0, 2)
    if err != nil {
        return err
    }
    if err := dec.IngestFrame(frame); err != nil {
        return err
    }
    progress, err := dec.Poll(^uint32(0), true)
    if err != nil {
        return err
    }
    if !progress.IsVerified() || progress.RemoteCount != 2 || progress.LocalCount != 1 {
        return fmt.Errorf("unexpected progress %+v", progress)
    }
    return dec.WithDiffView(func(v ocelot.DiffView) error {
        fmt.Printf("Add %d and %d, remove %d (%d bytes)\n",
            v.RemoteOnly[0], v.RemoteOnly[8], v.LocalOnly[0], len(frame))
        return nil
    })
}

func main() {
    if err := reconcile(); err != nil {
        log.Fatal(err)
    }
}
```

The output is `Add 2 and 5, remove 3 (90 bytes)`. The callback runs under the decoder's lock. Treat the slices as read-only and avoid calling back into the same decoder.

</details>

[The Go demo](go/cmd/demo/main.go) shows reusable scratch and the authenticated sync constructor. `SetSortedLocal` pins the underlying slice with `runtime.Pinner`. Keep the bytes unchanged while bound.

Go exposes `WithThreads` and `WithScratch` constructors for [stream](go/ocelot.go), [sync](go/sync.go), [KV](go/kv.go) and [pages](go/page.go). Close handles before releasing the scratch or pool they use.

## How do I use WebAssembly?

Use Clang and Clang++ with a matching WASI sysroot, compiler runtime, `wasm-ld`, `llvm-ar` and `llvm-ranlib`. Set `WASI_SYSROOT` to the sysroot or `WASI_SDK_PATH` to the SDK root. Put the matching tools on `PATH`.

Run these commands from the repository root with CMake and Node.js installed.

```bash
./scripts/build_wasm.sh build_wasm
node bindings/wasm/test_node.mjs build_wasm
```

The [script](../scripts/build_wasm.sh) builds `ocelot_simd128.wasm` and `ocelot_scalar.wasm` by default. Set `WASM_RELAXED_SIMD=ON` to add `ocelot_relaxed_simd128.wasm`. Use `loadOcelotWasmAuto(readBytes)` to try relaxed SIMD128, SIMD128 and scalar in order.

The [ES module](wasm/ocelot.mjs) supplies the `wasi_snapshot_preview1.random_get` import using Web Crypto. [TypeScript declarations](wasm/ocelot.d.ts) and [NodeNext declarations](wasm/ocelot.d.mts) describe the objects and buffers.

<details>
<summary>How do I run the two-cell example in Node?</summary>

Save this as `diff.mjs` in the repository root and run `node diff.mjs`. Use `ocelot_scalar.wasm` in the URL to run the same example without SIMD128.

```js
import { loadOcelotWasm, OcelotProgressKind } from "./bindings/wasm/ocelot.mjs";

const url = new URL("./build_wasm/ocelot_simd128.wasm", import.meta.url);
const codec = await loadOcelotWasm(url);
try {
  const sessionId = new Uint8Array(16);
  sessionId[0] = 1;
  const cfg = { keyBytes: 8, maxKeys: 8, maxCells: 16, maxDiff: 8, sessionId };
  const enc = codec.createStreamEncoder(cfg);
  const dec = codec.createStreamDecoder(cfg);
  const a = new Uint8Array(24);
  const b = new Uint8Array(16);
  a[0] = b[0] = 1;
  a[8] = 2;
  a[16] = 5;
  b[8] = 3;
  enc.ingestBatch(a);
  dec.ingestLocalBatch(b);
  const frame = enc.emitCells(0, 2);
  dec.ingestFrame(frame);
  if (dec.poll(0xffffffff, true).kind !== OcelotProgressKind.VERIFIED) {
    throw new Error("Expected a verified difference");
  }
  const { remoteOnly, localOnly } = dec.diffView();
  console.log(remoteOnly.bytes[0], remoteOnly.bytes[8], localOnly.bytes[0], frame.length);
} finally {
  codec.destroy();
}
```

Expect `2 5 3 90`. Destroying the module also destroys its live handles.

</details>

`emitCells` and `emitFrame` return independent copies. `emitCellsView` and `emitFrameView` reuse module storage. Copy a view before another write, reset, destruction or a call that can grow WebAssembly memory.

`setSortedLocal` copies a JavaScript array into module memory. `setSortedLocalFromWasm` borrows an existing region. Keep that region allocated and unchanged until the decoder releases it.

## How do I link a mobile app?

### Apple platforms

[Package.swift](../Package.swift) defines the `Ocelot` library with Swift tools 5.9. Add the package to the application target and use `import Ocelot` for the [C module](../include/module.modulemap). The manifest specifies iOS 14, macOS 11, tvOS 14, watchOS 7 and visionOS 1 as minimums.

For a binary framework, run `./scripts/build_ios_xcframework.sh` on macOS with Xcode and CMake. The [script](../scripts/build_ios_xcframework.sh) produces `build-ios/Ocelot.xcframework` with an arm64 device library and an arm64/x86_64 simulator library.

### Android

Set `ANDROID_NDK_HOME` to the NDK installation and run `./scripts/build_android.sh` from the root. The [script](../scripts/build_android.sh) defaults to API 24 and requests `arm64-v8a`, `armeabi-v7a` and `x86_64`. It checks each shared library's load segment alignment and then runs the [ABI and instruction audit](../scripts/audit_isa.py).

**Android build limitation**

With NDK `27.1.12297006` at API 24, all three targets build and pass the 16 KiB alignment check when tested individually. The script still exits with an error. Each shared library has the expected 78 + 2 exported functions, but its ELF version definitions omit the parent record from `OCELOT_2.1` to `OCELOT_2.0` required by the audit.

Use `OCELOT_ANDROID_ABIS=arm64-v8a ./scripts/build_android.sh` to check a single target. The default run stops at the first failed check.

## Which tests check compatibility?

The [sync vectors](../tests/vectors/ocsy_4lang_kats.txt) contain 18 successful cases, six header rejections and four decoder rejections. They are shared by [C++](../tests/test_sync_wire.cpp), [Rust](rust/ocelot/tests/integration.rs), [Go](go/ocelot_test.go) and [Python](python/tests/test_ocelot.py).

The separate [Node suite](wasm/test_node.mjs) compares the scalar and SIMD128 modules, checks their imports and exports, and exercises buffer lifetimes. The native [ELF symbol map](../cmake/ocelot.map) assigns 78 functions to `OCELOT_2.0` and two commitment functions to `OCELOT_2.1`. The WebAssembly modules export the 80 function names without ELF symbol versions.

[How the codec works](../codec_details.md) · [Platform dispatch](../simd_details.md) · [C and C++ builds](../docs/USAGE.md#how-do-i-link-it)
